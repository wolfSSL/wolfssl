/* test_tls.c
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

#include <tests/utils.h>
#include <tests/api/test_tls.h>
#include <wolfssl/internal.h>
#include <wolfssl/ssl_sess.h>
#include <wolfssl/ssl.h>
#include <stdlib.h>


#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)
static int test_tls_recv_transport_error(WOLFSSL* ssl, char* buf, int sz,
    void* ctx)
{
    (void)ssl;
    (void)buf;
    (void)sz;
    return *(const int*)ctx;
}
#endif

int test_tls_read_transport_errors(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)
    static const struct {
        int status;
        int readResult;
        int error;
    } cases[] = {
        {WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(SOCKET_ERROR_E)},
        {WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_CONN_RST), 0,
            WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E)},
        {WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_CONN_CLOSE), 0,
            WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E)},
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx testCtx;
        byte out;
        int status = cases[i].status;

        XMEMSET(&testCtx, 0, sizeof(testCtx));
        ExpectIntEQ(test_memio_setup(&testCtx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        if (EXPECT_SUCCESS()) {
            wolfSSL_SSLSetIORecv(ssl_c, test_tls_recv_transport_error);
            wolfSSL_SetIOReadCtx(ssl_c, &status);
            ExpectIntEQ(wolfSSL_read(ssl_c, &out, sizeof(out)),
                cases[i].readResult);
            ExpectIntEQ(ssl_c->error, cases[i].error);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

int test_utils_memio_move_message(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLS_client_method, wolfTLS_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_s), 1);
    /* start handshake, send first ClientHello */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* send server's flight */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* If the server responded with a HelloRetryRequest it is waiting on a new
     * ClientHello, so the buffered flight is just the HRR rather than the real
     * ServerHello flight. Drive another connect/accept round so the message
     * moving below operates on the real flight. */
    if (EXPECT_SUCCESS() && test_memio_msg_is_hello_retry_request(&test_ctx)) {
        /* client processes HRR and sends second ClientHello */
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        /* server processes second ClientHello and sends its flight */
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    }
    /* Move messages around but they should be the same at the end */
    ExpectIntEQ(test_memio_move_message(&test_ctx, 1, 1, 2), 0);
    ExpectIntEQ(test_memio_move_message(&test_ctx, 1, 2, 1), 0);
    ExpectIntEQ(test_memio_move_message(&test_ctx, 1, 1, 3), 0);
    ExpectIntEQ(test_memio_move_message(&test_ctx, 1, 3, 1), 0);
    ExpectIntEQ(test_memio_move_message(&test_ctx, 1, 0, 2), 0);
    ExpectIntEQ(test_memio_move_message(&test_ctx, 1, 2, 0), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_ASYNC_IO) && \
    !defined(NO_FILESYSTEM) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
#define TEST_TLS12_RETRY_AFTER_FAILED_SEND
static int retry_fail_state;
static int retry_fail_ret;

/* Returns retry_fail_ret for the first send in state retry_fail_state. */
static int retry_fail_write_cb(WOLFSSL* ssl, char* data, int sz, void* ctx)
{
    int state = (ssl->options.side == WOLFSSL_SERVER_END) ?
        ssl->options.acceptState : ssl->options.connectState;

    if (state == retry_fail_state) {
        retry_fail_state = -1;
        return retry_fail_ret;
    }
    return test_memio_write_cb(ssl, data, sz, ctx);
}

static int retry_accept_cert_cb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    (void)preverify;
    (void)store;
    return 1;
}
#endif

/* Calling connect or accept again completes the handshake after WANT_WRITE, and
 * fails with the same error after a fatal one, which freed the message. */
int test_tls12_retry_after_failed_send(void)
{
    EXPECT_DECLS;
#ifdef TEST_TLS12_RETRY_AFTER_FAILED_SEND
    static const struct {
        int server;
        int state;
        int fatal;
    } steps[] = {
        { 1, CERT_STATUS_SENT, 1 },     /* ServerKeyExchange */
        { 0, FIRST_REPLY_FIRST, 1 },    /* ClientKeyExchange */
        { 0, FIRST_REPLY_SECOND, 1 },   /* CertificateVerify */
        { 1, CERT_STATUS_SENT, 0 },
        { 0, FIRST_REPLY_SECOND, 0 }
    };
    /* Results that ask for a retry must not be returned again. */
    static const int retryErrs[] = {
        0,
        WC_NO_ERR_TRACE(WANT_READ),
        WC_NO_ERR_TRACE(WANT_WRITE),
        WC_NO_ERR_TRACE(MP_WOULDBLOCK),
    #ifdef WOLFSSL_ASYNC_CRYPT
        WC_NO_ERR_TRACE(WC_PENDING_E),
    #endif
    #ifdef WOLFSSL_NONBLOCK_OCSP
        WC_NO_ERR_TRACE(OCSP_WANT_READ),
    #endif
    #ifdef WOLFSSL_CHAIN_VERIFY_CB
        WC_NO_ERR_TRACE(CHAIN_VERIFY_WANT_E),
    #endif
    };
    byte key[4096];
    word32 keySz = 0;
    size_t i;
    size_t j;

    for (i = 0; i < XELEM_CNT(steps) && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        WOLFSSL* ssl;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        test_ctx.c_ciphers = test_ctx.s_ciphers = "ECDHE-RSA-AES128-GCM-SHA256";
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
        ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
            CERT_FILETYPE), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
            CERT_FILETYPE), WOLFSSL_SUCCESS);
        wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, retry_accept_cert_cb);

        ssl = steps[i].server ? ssl_s : ssl_c;
        /* Send each message on its own, so that the state names it. */
        ExpectIntEQ(wolfSSL_clear_group_messages(ssl), WOLFSSL_SUCCESS);
    #if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
        defined(HAVE_MEMCACHED)
        /* OPENSSL_COMPATIBLE_DEFAULTS repeats the send in the library. */
        if (EXPECT_SUCCESS())
            wolfSSL_CTX_clear_mode(ssl->ctx, WOLFSSL_MODE_AUTO_RETRY);
    #endif
        wolfSSL_SSLSetIOSend(ssl, retry_fail_write_cb);
        retry_fail_state = steps[i].state;
        retry_fail_ret = steps[i].fatal ? WOLFSSL_CBIO_ERR_GENERAL :
            WOLFSSL_CBIO_ERR_WANT_WRITE;

        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        if (!steps[i].server) {
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        }
        ExpectIntEQ(retry_fail_state, -1);
        ExpectIntEQ(wolfSSL_get_error(ssl, -1), steps[i].fatal ?
            (int)WC_NO_ERR_TRACE(SOCKET_ERROR_E) :
            (int)WOLFSSL_ERROR_WANT_WRITE);
        if (EXPECT_SUCCESS())
            ExpectIntEQ(ssl->options.buildingMsg, 1);

        if (steps[i].fatal) {
            if (EXPECT_SUCCESS()) {
                keySz = ssl->buffers.key->length;
                ExpectIntLE(keySz, sizeof(key));
            }
            if (EXPECT_SUCCESS())
                XMEMCPY(key, ssl->buffers.key->buffer, keySz);
            ExpectIntEQ(steps[i].server ? wolfSSL_accept(ssl) :
                wolfSSL_connect(ssl), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl, -1),
                WC_NO_ERR_TRACE(SOCKET_ERROR_E));
            /* A blinded key must stay blinded. */
            if (EXPECT_SUCCESS())
                ExpectBufEQ(key, ssl->buffers.key->buffer, keySz);

            for (j = 0; j < XELEM_CNT(retryErrs) && EXPECT_SUCCESS(); j++) {
                ssl->error = retryErrs[j];
                ExpectIntEQ(steps[i].server ? wolfSSL_accept(ssl) :
                    wolfSSL_connect(ssl), -1);
                ExpectIntEQ(wolfSSL_get_error(ssl, -1),
                    WC_NO_ERR_TRACE(BAD_STATE_E));
            }

            /* Both objects can be used again once cleared. */
            ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
            test_memio_clear_buffer(&test_ctx, 0);
            test_memio_clear_buffer(&test_ctx, 1);
        }
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_SECRET_CALLBACK)
#define TEST_TLS12_CKE_KEYLOG
#endif
#if defined(HAVE_PK_CALLBACKS) && defined(HAVE_EXTENDED_MASTER)
#define TEST_TLS12_CKE_SECRET
#endif
#if defined(TEST_TLS12_RETRY_AFTER_FAILED_SEND) && \
    (defined(TEST_TLS12_CKE_KEYLOG) || defined(TEST_TLS12_CKE_SECRET))
#define TEST_TLS12_CKE_ERROR
#endif

#ifdef TEST_TLS12_CKE_ERROR
#ifdef TEST_TLS12_CKE_SECRET
static int cke_secret_ret;

static int cke_master_secret_cb(WOLFSSL* ssl, byte* hash, word32 hashSz,
    void* ctx)
{
    (void)ssl;
    (void)hash;
    (void)hashSz;
    (void)ctx;
    return cke_secret_ret;
}
#endif

#ifdef TEST_TLS12_CKE_KEYLOG
static int cke_keylog_lines;

static void cke_keylog_cb(const WOLFSSL* ssl, const char* line)
{
    (void)ssl;
    if (XSTRNCMP(line, "CLIENT_RANDOM ", 14) == 0)
        cke_keylog_lines++;
}

static int cke_keylog_fail_cb(WOLFSSL* ssl, void* secret, int* secretSz,
    void* ctx)
{
    (void)ssl;
    (void)secret;
    (void)secretSz;
    (void)ctx;
    return WC_NO_ERR_TRACE(MEMORY_E);
}

static int cke_keylog_size_cb(WOLFSSL* ssl, void* secret, int* secretSz,
    void* ctx)
{
    (void)ssl;
    (void)secret;
    (void)ctx;
    *secretSz = 0;
    return 0;
}
#endif
#endif

#if defined(TEST_TLS12_CKE_ERROR) && defined(OPENSSL_EXTRA)
static int cke_info_calls;
static int cke_msg_calls;

static void cke_info_cb(const WOLFSSL* ssl, int type, int val)
{
    (void)val;
    if (type == WOLFSSL_CB_CONNECT_LOOP &&
            ssl->options.clientState == CLIENT_KEYEXCHANGE_COMPLETE) {
        cke_info_calls++;
    }
}

static void cke_msg_cb(int write_p, int version, int content_type,
    const void* buf, size_t len, WOLFSSL* ssl, void* arg)
{
    (void)version;
    (void)arg;
    /* The record header is included. */
    if (write_p && content_type == handshake && len > RECORD_HEADER_SZ &&
            ((const byte*)buf)[RECORD_HEADER_SZ] == client_key_exchange &&
            ssl->options.clientState == CLIENT_KEYEXCHANGE_COMPLETE) {
        cke_msg_calls++;
    }
}
#endif

/* An error in ClientKeyExchange is returned, also when connect is called again.
 * WANT_WRITE from the send is not one, and the handshake completes. */
int test_tls12_client_key_exchange_error(void)
{
    EXPECT_DECLS;
#ifdef TEST_TLS12_CKE_ERROR
    enum { KEYLOG_NONE, KEYLOG_OK, KEYLOG_FAIL, KEYLOG_SIZE };
    static const struct {
        int sendRet;
        int secretRet;
        int keylog;
        int group;
        int err;
        int lines;
    } cases[] = {
    #ifdef TEST_TLS12_CKE_KEYLOG
        /* Send blocks. */
        { WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE), 0, KEYLOG_OK, 0,
          WOLFSSL_ERROR_WANT_WRITE, 1 },
        /* Send fails. */
        { WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL), 0, KEYLOG_OK, 0,
          WC_NO_ERR_TRACE(SOCKET_ERROR_E), 0 },
        /* Send blocks and the key log callback fails. */
        { WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE), 0, KEYLOG_FAIL, 0,
          WC_NO_ERR_TRACE(SESSION_SECRET_CB_E), 0 },
        /* Key log callback changes the secret size. */
        { 0, 0, KEYLOG_SIZE, 0, WC_NO_ERR_TRACE(SESSION_SECRET_CB_E), 0 },
    #endif
    #if defined(TEST_TLS12_CKE_KEYLOG) && defined(TEST_TLS12_CKE_SECRET)
        /* Master secret fails with a key log callback set. */
        { 0, WC_NO_ERR_TRACE(WC_HW_E), KEYLOG_OK, 0, WC_NO_ERR_TRACE(WC_HW_E),
          0 },
    #endif
    #ifdef TEST_TLS12_CKE_SECRET
        /* Send blocks and the master secret fails. */
        { WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE),
          WC_NO_ERR_TRACE(WC_HW_E), KEYLOG_NONE, 0, WC_NO_ERR_TRACE(WC_HW_E),
          0 },
        /* Master secret fails with grouped messages. */
        { 0, WC_NO_ERR_TRACE(WC_HW_E), KEYLOG_NONE, 1,
          WC_NO_ERR_TRACE(WC_HW_E), 0 },
        /* Master secret fails with an error that asks for a retry. */
        { 0, WC_NO_ERR_TRACE(WC_PENDING_E), KEYLOG_NONE, 0,
          WC_NO_ERR_TRACE(BAD_STATE_E), 0 },
        { 0, WC_NO_ERR_TRACE(WANT_WRITE), KEYLOG_NONE, 0,
          WC_NO_ERR_TRACE(BAD_STATE_E), 0 },
        { 0, WC_NO_ERR_TRACE(WANT_READ), KEYLOG_NONE, 0,
          WC_NO_ERR_TRACE(BAD_STATE_E), 0 },
        { 0, WC_NO_ERR_TRACE(MP_WOULDBLOCK), KEYLOG_NONE, 0,
          WC_NO_ERR_TRACE(BAD_STATE_E), 0 },
    #endif
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        test_ctx.c_ciphers = test_ctx.s_ciphers = "ECDHE-RSA-AES128-GCM-SHA256";
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    #ifdef TEST_TLS12_CKE_SECRET
        cke_secret_ret = cases[i].secretRet;
        if (EXPECT_SUCCESS() && cases[i].secretRet != 0)
            wolfSSL_CTX_SetGenExtMasterSecretCb(ctx_c, cke_master_secret_cb);
    #endif
    #ifdef TEST_TLS12_CKE_KEYLOG
        cke_keylog_lines = 0;
        if (EXPECT_SUCCESS() && cases[i].keylog == KEYLOG_OK)
            wolfSSL_CTX_set_keylog_callback(ctx_c, cke_keylog_cb);
    #endif
    #if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
        defined(HAVE_MEMCACHED)
        if (EXPECT_SUCCESS())
            wolfSSL_CTX_clear_mode(ctx_c, WOLFSSL_MODE_AUTO_RETRY);
    #endif
        ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    #ifdef TEST_TLS12_CKE_KEYLOG
        if (EXPECT_SUCCESS() && cases[i].keylog == KEYLOG_FAIL)
            ssl_c->keyLogCb = cke_keylog_fail_cb;
        if (EXPECT_SUCCESS() && cases[i].keylog == KEYLOG_SIZE)
            ssl_c->keyLogCb = cke_keylog_size_cb;
    #endif
    #ifdef OPENSSL_EXTRA
        cke_info_calls = 0;
        cke_msg_calls = 0;
        wolfSSL_set_info_callback(ssl_c, cke_info_cb);
        ExpectIntEQ(wolfSSL_set_msg_callback(ssl_c, cke_msg_cb),
            WOLFSSL_SUCCESS);
    #endif
        wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
        wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
        ExpectIntEQ(cases[i].group ? wolfSSL_set_group_messages(ssl_c) :
            wolfSSL_clear_group_messages(ssl_c), WOLFSSL_SUCCESS);
        if (cases[i].sendRet != 0) {
            wolfSSL_SSLSetIOSend(ssl_c, retry_fail_write_cb);
            retry_fail_state = FIRST_REPLY_FIRST;
            retry_fail_ret = cases[i].sendRet;
        }

        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), cases[i].err);

    #ifdef OPENSSL_EXTRA
        ExpectIntEQ(cke_info_calls, 1);
        ExpectIntEQ(cke_msg_calls, 1);
    #endif

        if (cases[i].err == WOLFSSL_ERROR_WANT_WRITE) {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }
        else {
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), cases[i].err);
            if (EXPECT_SUCCESS()) {
                ExpectIntEQ(ssl_c->options.connectState, FIRST_REPLY_FIRST);
                ExpectIntLT(ssl_c->options.clientState,
                    CLIENT_KEYEXCHANGE_COMPLETE);
            }
        }
    #ifdef TEST_TLS12_CKE_KEYLOG
        ExpectIntEQ(cke_keylog_lines, cases[i].lines);
    #endif

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(HAVE_PK_CALLBACKS)
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER)
#define TEST_RETRY_STEP_TLS12
#endif
#if defined(WOLFSSL_TLS13) && defined(HAVE_HKDF) && !defined(NO_HMAC) && \
    !defined(HAVE_FIPS)
#define TEST_RETRY_STEP_TLS13
#endif
#endif

#ifdef TEST_RETRY_STEP_TLS12
static int retry_step_secret_cb(WOLFSSL* ssl, byte* hash, word32 hashSz,
    void* ctx)
{
    (void)hash;
    (void)hashSz;
    (void)ctx;
    ssl->options.peerAuthGood = 0;
    return 0;
}
#endif

#ifdef TEST_RETRY_STEP_TLS13
static int retry_step_extract_fail;

/* The server fails to make the master secret, and the client loses the result
 * of the peer authentication. */
static int retry_step_extract_cb(byte* prk, const byte* salt, word32 saltLen,
    byte* ikm, word32 ikmLen, int digest, void* ctx)
{
    WOLFSSL* ssl = (WOLFSSL*)ctx;

    if (ssl->options.side == WOLFSSL_CLIENT_END)
        ssl->options.peerAuthGood = 0;
    else if (retry_step_extract_fail &&
            ssl->options.acceptState == TLS13_CERT_VERIFY_SENT)
        return WC_NO_ERR_TRACE(WC_HW_E);
    return wc_Tls13_HKDF_Extract(prk, salt, saltLen, ikm, ikmLen, digest);
}
#endif

#if defined(TEST_RETRY_STEP_TLS13) && defined(WOLFSSL_DTLS13)
/* Blocks when the server sends its Finished. */
static int retry_step_write_cb(WOLFSSL* ssl, char* data, int sz, void* ctx)
{
    if (ssl->options.acceptState == TLS13_CERT_VERIFY_SENT)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    return test_memio_write_cb(ssl, data, sz, ctx);
}
#endif

/* A step that fails with output still buffered fails again when connect or
 * accept is called again. The server completes once its step works. */
int test_tls_retry_after_failed_step(void)
{
    EXPECT_DECLS;
#if defined(TEST_RETRY_STEP_TLS12) || defined(TEST_RETRY_STEP_TLS13)
    static const struct {
        method_provider client;
        method_provider server;
        int isServer;
        int blocked;
        int state;
        int err;
    } cases[] = {
    #ifdef TEST_RETRY_STEP_TLS12
        /* Client's check of the server with ClientKeyExchange buffered. */
        { wolfTLSv1_2_client_method, wolfTLSv1_2_server_method, 0, 0,
          FIRST_REPLY_SECOND, WC_NO_ERR_TRACE(NO_PEER_VERIFY) },
    #endif
    #ifdef TEST_RETRY_STEP_TLS13
        /* Server master secret with its flight buffered. */
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 1, 0,
          TLS13_CERT_VERIFY_SENT, WC_NO_ERR_TRACE(WC_HW_E) },
    #ifdef WOLFSSL_TLS13_MIDDLEBOX_COMPAT
        /* Client's check of the server with ChangeCipherSpec buffered. */
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 0, 0,
          FIRST_REPLY_SECOND, WC_NO_ERR_TRACE(NO_PEER_VERIFY) },
    #endif
    #ifdef WOLFSSL_DTLS13
        /* Server master secret after sending Finished blocked. */
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 1, 1,
          TLS13_CERT_VERIFY_SENT, WC_NO_ERR_TRACE(WC_HW_E) },
    #endif
    #endif
    };
    size_t i;
    int j;

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        WOLFSSL* ssl;
        int isServer = cases[i].isServer;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            cases[i].client, cases[i].server), 0);
        ssl = isServer ? ssl_s : ssl_c;
        ExpectIntEQ(wolfSSL_set_group_messages(ssl), WOLFSSL_SUCCESS);
    #if defined(TEST_RETRY_STEP_TLS13) && defined(HAVE_SUPPORTED_CURVES) && \
        defined(HAVE_ECC) && !defined(NO_ECC_SECP) && \
        (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 256
        /* A HelloRetryRequest would change what is buffered. */
        if (EXPECT_SUCCESS() && ssl_c->version.minor == TLSv1_3_MINOR)
            ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, WOLFSSL_ECC_SECP256R1),
                WOLFSSL_SUCCESS);
    #endif
    #if defined(TEST_RETRY_STEP_TLS13) && defined(WOLFSSL_DTLS13)
        if (cases[i].blocked)
            wolfSSL_SSLSetIOSend(ssl, retry_step_write_cb);
    #endif
    #if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
        defined(HAVE_MEMCACHED)
        if (EXPECT_SUCCESS())
            wolfSSL_CTX_clear_mode(ssl->ctx, WOLFSSL_MODE_AUTO_RETRY);
    #endif
    #ifdef TEST_RETRY_STEP_TLS12
        if (EXPECT_SUCCESS())
            wolfSSL_CTX_SetGenExtMasterSecretCb(ctx_c, retry_step_secret_cb);
    #endif
    #ifdef TEST_RETRY_STEP_TLS13
        if (EXPECT_SUCCESS()) {
            wolfSSL_CTX_SetHKDFExtractCb(ssl->ctx, retry_step_extract_cb);
            wolfSSL_SetHKDFExtractCtx(ssl, ssl);
        }
        retry_step_extract_fail = 1;
    #endif

        if (!isServer) {
            /* The ClientHello blocks and is sent by the next call. */
            test_memio_simulate_want_write(&test_ctx, 1, 1);
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);
            test_memio_simulate_want_write(&test_ctx, 1, 0);
        }
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        if (!isServer) {
            ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        }
        ExpectIntEQ(isServer ? wolfSSL_accept(ssl) : wolfSSL_connect(ssl), -1);
        if (isServer && wolfSSL_get_error(ssl, -1) == WOLFSSL_ERROR_WANT_READ) {
            /* The DTLS 1.3 server asked for a cookie. */
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
            ExpectIntEQ(wolfSSL_accept(ssl), -1);
        }
        ExpectIntEQ(wolfSSL_get_error(ssl, -1), cases[i].err);
        if (EXPECT_SUCCESS())
            ExpectIntGT(ssl->buffers.outputBuffer.length, 0);
        wolfSSL_SSLSetIOSend(ssl, test_memio_write_cb);

        test_memio_simulate_want_write(&test_ctx, !isServer, 1);
        ExpectIntEQ(isServer ? wolfSSL_accept(ssl) : wolfSSL_connect(ssl), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl, -1), WOLFSSL_ERROR_WANT_WRITE);
        test_memio_simulate_want_write(&test_ctx, !isServer, 0);

        for (j = 0; j < 2; j++) {
            ExpectIntEQ(isServer ? wolfSSL_accept(ssl) : wolfSSL_connect(ssl),
                -1);
            ExpectIntEQ(wolfSSL_get_error(ssl, -1), cases[i].err);
            if (EXPECT_SUCCESS()) {
                ExpectIntEQ(isServer ? ssl->options.acceptState :
                    ssl->options.connectState, cases[i].state);
            }
        }
    #ifdef TEST_RETRY_STEP_TLS13
        if (isServer) {
            char msg[] = "retry";
            char buf[sizeof(msg)];

            retry_step_extract_fail = 0;
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
                (int)sizeof(msg));
            ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
                (int)sizeof(msg));
            ExpectBufEQ(buf, msg, sizeof(msg));
        }
    #endif

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_RETRY_STEP_TLS13
static WOLFSSL* retry_derive_ssl;
static int retry_derive_left;
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_MTU)
static int retry_derive_fragment;

/* Makes the Finished too large for one record. */
static void retry_derive_small_mtu(void)
{
    const Options* opts = &retry_derive_ssl->options;

    if (retry_derive_fragment && (opts->side == WOLFSSL_CLIENT_END ?
            opts->serverState == SERVER_FINISHED_COMPLETE :
            opts->acceptState == TLS13_CERT_VERIFY_SENT))
        (void)wolfSSL_dtls_set_mtu(retry_derive_ssl, 60);
}

/* Blocks the first fragment of the Finished. */
static int retry_derive_write_cb(WOLFSSL* ssl, char* data, int sz, void* ctx)
{
    if (retry_derive_fragment && ssl->dtls13SendingFragments &&
            ssl->dtls13FragHandshakeType == finished) {
        retry_derive_fragment = 0;
        (void)wolfSSL_dtls_set_mtu(ssl, MAX_MTU);
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    }
    return test_memio_write_cb(ssl, data, sz, ctx);
}
#endif

/* Fails one key derivation or key setup call for EncryptedExtensions or
 * either Finished. A DTLS receive failure is fatal, so it is left out. */
static int retry_derive_fail(void)
{
    const Options* opts = &retry_derive_ssl->options;

    if (opts->side == WOLFSSL_CLIENT_END) {
        if (opts->connectState != FIRST_REPLY_FOURTH &&
                (opts->dtls || opts->serverState != SERVER_FINISHED_COMPLETE))
            return 0;
    }
    else if (opts->acceptState != TLS13_ACCEPT_THIRD_REPLY_DONE &&
            opts->acceptState != TLS13_CERT_VERIFY_SENT &&
            (opts->dtls || opts->clientState != CLIENT_FINISHED_COMPLETE)) {
        return 0;
    }
    return retry_derive_left > 0 && --retry_derive_left == 0;
}

static int retry_derive_extract_cb(byte* prk, const byte* salt, word32 saltLen,
    byte* ikm, word32 ikmLen, int digest, void* ctx)
{
    (void)ctx;
    if (retry_derive_fail())
        return WC_NO_ERR_TRACE(WC_HW_E);
    return wc_Tls13_HKDF_Extract(prk, salt, saltLen, ikm, ikmLen, digest);
}

static int retry_derive_expand_cb(byte* okm, word32 okmLen, const byte* prk,
    word32 prkLen, const byte* protocol, word32 protocolLen, const byte* label,
    word32 labelLen, const byte* info, word32 infoLen, int digest, int side)
{
    (void)side;
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_MTU)
    retry_derive_small_mtu();
#endif
    if (retry_derive_fail())
        return WC_NO_ERR_TRACE(WC_HW_E);
    return wc_Tls13_HKDF_Expand_Label(okm, okmLen, prk, prkLen, protocol,
        protocolLen, label, labelLen, info, infoLen, digest);
}

static int retry_derive_keys_cb(WOLFSSL* ssl, void* ctx)
{
    (void)ssl;
    (void)ctx;
    if (retry_derive_fail())
        return WC_NO_ERR_TRACE(WC_HW_E);
    return WC_NO_ERR_TRACE(PROTOCOLCB_UNAVAILABLE);
}
#endif

/* The handshake completes and data arrives after any one key derivation for
 * EncryptedExtensions or either Finished failed once. The session resumes. */
int test_tls13_retry_after_failed_derive(void)
{
    EXPECT_DECLS;
#ifdef TEST_RETRY_STEP_TLS13
    static const struct {
        method_provider client;
        method_provider server;
        int isServer;
        int fragment;
    } cases[] = {
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 0, 0 },
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 1, 0 },
    #ifdef WOLFSSL_DTLS13
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 0, 0 },
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 1, 0 },
    #ifdef WOLFSSL_DTLS_MTU
        /* The first of several Finished fragments also blocks. */
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 0, 1 },
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 1, 1 },
    #endif
    #endif
    };
    size_t i;
    int j;
    int n;
    int failed;
    int failing;
    int left;
    int blocked;
    int err;

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        failed = 1;
        for (n = 1; failed && EXPECT_SUCCESS(); n++) {
            struct test_memio_ctx test_ctx;
            WOLFSSL_CTX* ctx_c = NULL;
            WOLFSSL_CTX* ctx_s = NULL;
            WOLFSSL_CTX* ctx;
            WOLFSSL* ssl_c = NULL;
            WOLFSSL* ssl_s = NULL;
            char msg[] = "retry";
            char buf[sizeof(msg)];
        #if defined(HAVE_SESSION_TICKET) && \
            !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE)
            WOLFSSL_SESSION* session = NULL;
        #endif
            int ret_c = -1;
            int ret_s = -1;

            XMEMSET(&test_ctx, 0, sizeof(test_ctx));
            ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                &ssl_s, cases[i].client, cases[i].server), 0);
            ExpectIntEQ(wolfSSL_set_group_messages(ssl_c), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_set_group_messages(ssl_s), WOLFSSL_SUCCESS);
            ctx = cases[i].isServer ? ctx_s : ctx_c;
            if (EXPECT_SUCCESS()) {
                wolfSSL_CTX_SetHKDFExtractCb(ctx, retry_derive_extract_cb);
                wolfSSL_CTX_SetHKDFExpandLabelCb(ctx, retry_derive_expand_cb);
                wolfSSL_CTX_SetEncryptKeysCb(ctx, retry_derive_keys_cb);
            }
            retry_derive_ssl = cases[i].isServer ? ssl_s : ssl_c;
            retry_derive_left = n;
        #if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_MTU)
            retry_derive_fragment = cases[i].fragment;
            if (cases[i].fragment) {
                /* Keeps the messages before Finished out of its records. */
                ExpectIntEQ(wolfSSL_clear_group_messages(retry_derive_ssl),
                    WOLFSSL_SUCCESS);
                wolfSSL_SSLSetIOSend(retry_derive_ssl, retry_derive_write_cb);
            #if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
                defined(HAVE_MEMCACHED)
                if (EXPECT_SUCCESS())
                    wolfSSL_CTX_clear_mode(ctx, WOLFSSL_MODE_AUTO_RETRY);
            #endif
            }
        #endif

            for (j = 0; j < 20 && (ret_c != WOLFSSL_SUCCESS ||
                    ret_s != WOLFSSL_SUCCESS) && EXPECT_SUCCESS(); j++) {
                left = retry_derive_left;
            #if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_MTU)
                blocked = retry_derive_fragment;
            #else
                blocked = 0;
            #endif
                if (ret_c != WOLFSSL_SUCCESS)
                    ret_c = wolfSSL_connect(ssl_c);
                if (ret_s != WOLFSSL_SUCCESS)
                    ret_s = wolfSSL_accept(ssl_s);
                failing = (left > 0 && retry_derive_left == 0);
            #if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_MTU)
                blocked = blocked && !retry_derive_fragment;
            #endif
                err = failing ? (int)WC_NO_ERR_TRACE(WC_HW_E) :
                    blocked ? WOLFSSL_ERROR_WANT_WRITE :
                    WOLFSSL_ERROR_WANT_READ;
                if (ret_c != WOLFSSL_SUCCESS) {
                    ExpectIntEQ(wolfSSL_get_error(ssl_c, ret_c),
                        cases[i].isServer ? WOLFSSL_ERROR_WANT_READ : err);
                }
                if (ret_s != WOLFSSL_SUCCESS) {
                    ExpectIntEQ(wolfSSL_get_error(ssl_s, ret_s),
                        cases[i].isServer ? err : WOLFSSL_ERROR_WANT_READ);
                }
                if (failing)
                    ExpectIntNE(cases[i].isServer ? ret_s : ret_c,
                        WOLFSSL_SUCCESS);
            }
            ExpectIntEQ(ret_c, WOLFSSL_SUCCESS);
            ExpectIntEQ(ret_s, WOLFSSL_SUCCESS);
        #if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_MTU)
            ExpectIntEQ(retry_derive_fragment, 0);
        #endif
            failed = (retry_derive_left == 0);
            /* At least one call has to fail. */
            ExpectTrue(failed || n > 1);

            ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
                (int)sizeof(msg));
            ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
                (int)sizeof(msg));
            ExpectBufEQ(buf, msg, sizeof(msg));
            ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
                (int)sizeof(msg));
            ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
                (int)sizeof(msg));
            ExpectBufEQ(buf, msg, sizeof(msg));

        #if defined(HAVE_SESSION_TICKET) && \
            !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE)
            ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
            wolfSSL_free(ssl_c);
            wolfSSL_free(ssl_s);
            ssl_c = NULL;
            ssl_s = NULL;
            XMEMSET(&test_ctx, 0, sizeof(test_ctx));
            ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                &ssl_s, cases[i].client, cases[i].server), 0);
            retry_derive_ssl = cases[i].isServer ? ssl_s : ssl_c;
            retry_derive_left = 0;
            ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_session_reused(ssl_s), 1);
            wolfSSL_SESSION_free(session);
        #endif

            wolfSSL_free(ssl_c);
            wolfSSL_free(ssl_s);
            wolfSSL_CTX_free(ctx_c);
            wolfSSL_CTX_free(ctx_s);
        }
    }
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_ECC) && \
    !defined(NO_ECC256) && !defined(NO_ECC_SECP) && ECC_MIN_KEY_SZ <= 256
#define TEST_BLOCK_EXTENSIONS

/* Blocks when the server sends EncryptedExtensions. */
static int block_extensions_write_cb(WOLFSSL* ssl, char* data, int sz,
    void* ctx)
{
    if (ssl->options.acceptState == TLS13_ACCEPT_THIRD_REPLY_DONE)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    return test_memio_write_cb(ssl, data, sz, ctx);
}
#endif

/* A server cleared while EncryptedExtensions is blocked completes a handshake
 * with another client. */
int test_tls13_clear_after_blocked_extensions(void)
{
    EXPECT_DECLS;
#ifdef TEST_BLOCK_EXTENSIONS
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, WOLFSSL_ECC_SECP256R1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_s), WOLFSSL_SUCCESS);
#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
    defined(HAVE_MEMCACHED)
    if (EXPECT_SUCCESS())
        wolfSSL_CTX_clear_mode(ctx_s, WOLFSSL_MODE_AUTO_RETRY);
#endif
    wolfSSL_SSLSetIOSend(ssl_s, block_extensions_write_cb);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_WRITE);
    if (EXPECT_SUCCESS())
        ExpectIntGT(ssl_s->kdfDeriveStep, 0);

    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    wolfSSL_SSLSetIOSend(ssl_s, test_memio_write_cb);
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, NULL,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, WOLFSSL_ECC_SECP256R1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#ifdef HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES
static int retry_block_sends;

/* Every other send blocks. */
static int retry_block_write_cb(WOLFSSL* ssl, char* data, int sz, void* ctx)
{
    if ((++retry_block_sends & 1) != 0)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    return test_memio_write_cb(ssl, data, sz, ctx);
}
#endif

/* The handshake completes when each send blocks once, also when other calls
 * store an error in between. */
int test_tls_retry_after_blocked_send(void)
{
    EXPECT_DECLS;
#ifdef HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES
    static const struct {
        method_provider client;
        method_provider server;
        word16 mtu;
    } methods[] = {
    #ifndef WOLFSSL_NO_TLS12
        { wolfTLSv1_2_client_method, wolfTLSv1_2_server_method, 0 },
    #if defined(WOLFSSL_DTLS) && defined(WOLFSSL_ASYNC_IO)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method, 0 },
    #endif
    #endif
    #ifdef WOLFSSL_TLS13
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 0 },
    #ifdef WOLFSSL_DTLS13
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 0 },
    #ifdef WOLFSSL_DTLS_MTU
        /* EncryptedExtensions doesn't fit behind an ML-KEM ServerHello. */
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 1280 },
    #endif
    #endif
    #endif
    };
    size_t i;
    int j;

    for (i = 0; i < 2 * XELEM_CNT(methods) && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        int done[2] = { 0, 0 };

    #if !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_ASYNC_IO)
        /* A blocked ServerKeyExchange would be built with a new DH key. */
        if ((i & 1) == 0 && methods[i / 2].client == wolfTLSv1_2_client_method)
            continue;
    #endif
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            methods[i / 2].client, methods[i / 2].server), 0);
    #if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_MTU)
        if (methods[i / 2].mtu != 0) {
            ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_s, methods[i / 2].mtu),
                WOLFSSL_SUCCESS);
        }
    #endif
    #if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
        defined(HAVE_MEMCACHED)
        if (EXPECT_SUCCESS()) {
            wolfSSL_CTX_clear_mode(ctx_c, WOLFSSL_MODE_AUTO_RETRY);
            wolfSSL_CTX_clear_mode(ctx_s, WOLFSSL_MODE_AUTO_RETRY);
        }
    #endif
        if ((i & 1) != 0) {
            ExpectIntEQ(wolfSSL_set_group_messages(ssl_c), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_set_group_messages(ssl_s), WOLFSSL_SUCCESS);
        }
        else {
            ExpectIntEQ(wolfSSL_clear_group_messages(ssl_c), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_clear_group_messages(ssl_s), WOLFSSL_SUCCESS);
        }
        wolfSSL_SSLSetIOSend(ssl_c, retry_block_write_cb);
        wolfSSL_SSLSetIOSend(ssl_s, retry_block_write_cb);
        retry_block_sends = 0;

        for (j = 0; j < 100 && !(done[0] && done[1]) && EXPECT_SUCCESS(); j++) {
            WOLFSSL* ssl = (j & 1) ? ssl_s : ssl_c;
            int err;

            if (done[j & 1])
                continue;
            if (((j & 1) ? wolfSSL_accept(ssl) : wolfSSL_connect(ssl)) ==
                    WOLFSSL_SUCCESS) {
                done[j & 1] = 1;
                continue;
            }
            err = wolfSSL_get_error(ssl, -1);
            ExpectTrue(err == WOLFSSL_ERROR_WANT_WRITE ||
                err == WOLFSSL_ERROR_WANT_READ);
        #if defined(SESSION_CERTS) && defined(OPENSSL_EXTRA)
            /* Stores NO_PEER_CERT while the server still has to send. */
            if ((j & 1) && ssl->options.acceptState == (ssl->options.tls1_3 ?
                    (int)TLS13_SERVER_HELLO_SENT : (int)SERVER_HELLO_SENT))
                (void)wolfSSL_get0_peername(ssl);
        #endif
        }
        ExpectIntEQ(done[0], 1);
        ExpectIntEQ(done[1], 1);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* A ClientHello or session ticket that blocked and was sent by wolfSSL_write()
 * is not sent again by the next connect or accept. */
int test_tls13_write_after_blocked_send(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(WOLFSSL_TLS13_TICKET_BEFORE_FINISHED)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    char msg[] = "blocked";
    char buf[sizeof(msg)];
    int ret = -1;
    int len;
    int i;
#if defined(WOLFSSL_EARLY_DATA) && !defined(WOLFSSL_EARLY_DATA_GROUP) && \
    !defined(NO_SESSION_CACHE)
    WOLFSSL_SESSION* session = NULL;
    int n = 0;
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
#if defined(WOLFSSL_EARLY_DATA) && !defined(WOLFSSL_EARLY_DATA_GROUP) && \
    !defined(NO_SESSION_CACHE)
    ExpectIntGE(wolfSSL_set_max_early_data(ssl_s, 128), 0);
#endif
    for (i = 0; i < 10 && ret != WOLFSSL_SUCCESS && EXPECT_SUCCESS(); i++) {
        ret = wolfSSL_connect(ssl_c);
        if (ret != WOLFSSL_SUCCESS)
            ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    }
    ExpectIntEQ(ret, WOLFSSL_SUCCESS);

    /* The session ticket blocks. */
    test_memio_simulate_want_write(&test_ctx, 0, 1);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_WRITE);
    test_memio_simulate_want_write(&test_ctx, 0, 0);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), (int)sizeof(msg));
    len = test_ctx.c_len;
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, len);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectBufEQ(buf, msg, sizeof(msg));

#if defined(WOLFSSL_EARLY_DATA) && !defined(WOLFSSL_EARLY_DATA_GROUP) && \
    !defined(NO_SESSION_CACHE)
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    ssl_c = NULL;
    ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntGE(wolfSSL_set_max_early_data(ssl_s, 128), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);

    /* The ClientHello blocks. */
    test_memio_simulate_want_write(&test_ctx, 1, 1);
    ExpectIntEQ(wolfSSL_write_early_data(ssl_c, msg, (int)sizeof(msg), &n), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);
    test_memio_simulate_want_write(&test_ctx, 1, 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    len = test_ctx.s_len;
    /* Returns before reading because early data can be sent. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_ctx.s_len, len);

    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read_early_data(ssl_s, buf, (int)sizeof(buf), &n),
        (int)sizeof(msg));
    ExpectBufEQ(buf, msg, sizeof(msg));
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    wolfSSL_SESSION_free(session);
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_SESSION_CACHE)
#define TEST_BLOCKED_TICKETS

#if defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    !defined(WOLFSSL_NO_CLIENT_CERT_ERROR)
#define TEST_TICKET_CERT_REQUEST
#endif

#ifdef WOLFSSL_TLS13_TICKET_BEFORE_FINISHED
#define TEST_FIRST_TICKET_STATE TLS13_ACCEPT_FINISHED_SENT
#else
#define TEST_FIRST_TICKET_STATE TLS13_ACCEPT_FINISHED_DONE
#endif

static int block_ticket_sends;

/* Blocks the first send of a session ticket. */
static int block_ticket_write_cb(WOLFSSL* ssl, char* data, int sz, void* ctx)
{
    if (ssl->options.acceptState == TEST_FIRST_TICKET_STATE &&
            block_ticket_sends > 0) {
        block_ticket_sends--;
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    }
    return test_memio_write_cb(ssl, data, sz, ctx);
}
#endif

/* The client gets every session ticket due when sending the first blocked. */
int test_tls13_blocked_session_tickets(void)
{
    EXPECT_DECLS;
#ifdef TEST_BLOCKED_TICKETS
    static const struct {
        method_provider client;
        method_provider server;
        int write;
        int keyUpdate;
        int certRequest;
        int resume;
        word16 mtu;
    } cases[] = {
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 0, 0, 0, 0,
            0 },
    #ifndef WOLFSSL_TLS13_TICKET_BEFORE_FINISHED
        /* wolfSSL_write() sends the blocked ticket. */
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 1, 0, 0, 0,
            0 },
        /* wolfSSL_update_keys() sends the blocked ticket. */
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 0, 1, 0, 0,
            0 },
    #ifdef TEST_TICKET_CERT_REQUEST
        /* wolfSSL_request_certificate() sends the blocked ticket. */
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 0, 0, 1, 0,
            0 },
    #endif
    #endif
        /* A resumed session gets one ticket. */
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 0, 0, 0, 1,
            0 },
    #if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_MTU)
        /* The first fragment of the ticket blocks. */
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 0, 0, 0, 0,
            200 },
    #endif
    };
    size_t i;
    int j;

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        char msg[] = "ticket";
        char buf[sizeof(msg)];
        WOLFSSL_SESSION* session = NULL;
        int err = 0;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            cases[i].client, cases[i].server), 0);
        if (cases[i].resume) {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), -1);
            ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
            wolfSSL_free(ssl_c);
            wolfSSL_free(ssl_s);
            ssl_c = NULL;
            ssl_s = NULL;
            XMEMSET(&test_ctx, 0, sizeof(test_ctx));
            ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                &ssl_s, cases[i].client, cases[i].server), 0);
            ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);
            wolfSSL_SESSION_free(session);
        }
    #ifdef TEST_TICKET_CERT_REQUEST
        if (cases[i].certRequest)
            ExpectIntEQ(wolfSSL_allow_post_handshake_auth(ssl_c), 0);
    #endif
        if (EXPECT_SUCCESS())
            ssl_s->options.maxTicketTls13 = 3;
    #if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
        defined(HAVE_MEMCACHED)
        if (EXPECT_SUCCESS())
            wolfSSL_CTX_clear_mode(ctx_s, WOLFSSL_MODE_AUTO_RETRY);
    #endif
        wolfSSL_SSLSetIOSend(ssl_s, block_ticket_write_cb);
        block_ticket_sends = 1;
        for (j = 0; j < 10 && block_ticket_sends > 0 && EXPECT_SUCCESS(); j++) {
            (void)wolfSSL_connect(ssl_c);
        #if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_MTU)
            if (cases[i].mtu != 0 && ssl_s->options.acceptState >=
                    TLS13_ACCEPT_FINISHED_SENT) {
                ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_s, cases[i].mtu),
                    WOLFSSL_SUCCESS);
            }
        #endif
            ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
            err = wolfSSL_get_error(ssl_s, -1);
        }
        ExpectIntEQ(err, WOLFSSL_ERROR_WANT_WRITE);

        if (cases[i].keyUpdate)
            ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    #ifdef TEST_TICKET_CERT_REQUEST
        if (cases[i].certRequest)
            ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
    #endif
        if (cases[i].write) {
            ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
                (int)sizeof(msg));
            ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
                (int)sizeof(msg));
        }
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
            (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));
        /* The nonce counts the tickets from 0. */
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(ssl_c->msgsReceived.got_session_ticket, 1);
            ExpectIntEQ(ssl_c->session->ticketNonce.data[0],
                cases[i].resume ? 0 : 2);
        }
        ExpectIntEQ(wolfSSL_session_reused(ssl_s), cases[i].resume);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_BLOCKED_TICKETS) && \
    !defined(WOLFSSL_TLS13_TICKET_BEFORE_FINISHED)
#define TEST_TICKET_RETRY

static int fail_ticket_enc_cb(WOLFSSL* ssl,
    byte key_name[WOLFSSL_TICKET_NAME_SZ], byte iv[WOLFSSL_TICKET_IV_SZ],
    byte mac[WOLFSSL_TICKET_MAC_SZ], int enc, byte* ticket, int inLen,
    int* outLen, void* userCtx)
{
    (void)ssl;
    (void)key_name;
    (void)iv;
    (void)mac;
    (void)enc;
    (void)ticket;
    (void)inLen;
    (void)outLen;
    (void)userCtx;
    return WOLFSSL_TICKET_RET_FATAL;
}

#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_EARLY_DATA)
static int flush_read_early_data(WOLFSSL* ssl)
{
    char buf[8];
    int n;

    if (wolfSSL_read_early_data(ssl, buf, (int)sizeof(buf), &n) != 0)
        return WOLFSSL_FATAL_ERROR;
    return WOLFSSL_SUCCESS;
}
#endif
#endif

/* The client gets its session ticket when creating it fails at first and
 * another message blocks before the next wolfSSL_accept(). */
int test_tls13_session_ticket_retry(void)
{
    EXPECT_DECLS;
#ifdef TEST_TICKET_RETRY
    static const struct {
        method_provider client;
        method_provider server;
        int certRequest;
    } cases[] = {
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 0 },
    #ifdef TEST_TICKET_CERT_REQUEST
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 1 },
    #endif
    #ifdef WOLFSSL_DTLS13
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 0 },
    #endif
    };
    size_t i;
    int j;

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        SessionTicketEncCb encCb = NULL;
        char msg[] = "ticket";
        char buf[sizeof(msg)];
        int err = WOLFSSL_ERROR_WANT_READ;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            cases[i].client, cases[i].server), 0);
    #ifdef TEST_TICKET_CERT_REQUEST
        if (cases[i].certRequest)
            ExpectIntEQ(wolfSSL_allow_post_handshake_auth(ssl_c), 0);
    #endif
        if (EXPECT_SUCCESS()) {
            ssl_s->options.maxTicketTls13 = 1;
            encCb = ctx_s->ticketEncCb;
        }
        ExpectIntEQ(wolfSSL_CTX_set_TicketEncCb(ctx_s, fail_ticket_enc_cb),
            WOLFSSL_SUCCESS);
        for (j = 0; j < 10 && err == WOLFSSL_ERROR_WANT_READ &&
                EXPECT_SUCCESS(); j++) {
            (void)wolfSSL_connect(ssl_c);
            ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
            err = wolfSSL_get_error(ssl_s, -1);
        }
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(ssl_s->options.acceptState, TEST_FIRST_TICKET_STATE);
        }
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_set_TicketEncCb(ctx_s, encCb),
            WOLFSSL_SUCCESS);

        test_memio_simulate_want_write(&test_ctx, 0, 1);
    #ifdef TEST_TICKET_CERT_REQUEST
        if (cases[i].certRequest) {
            ExpectIntEQ(wolfSSL_request_certificate(ssl_s),
                WOLFSSL_ERROR_WANT_WRITE);
        }
        else
    #endif
        {
            ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_ERROR_WANT_WRITE);
        }
        test_memio_simulate_want_write(&test_ctx, 0, 0);
        ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
            (int)sizeof(msg));

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
            (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(ssl_c->msgsReceived.got_session_ticket, 1);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* The client gets one session ticket when a retransmission comes between the
 * blocked or failed ticket and the next wolfSSL_accept(). */
int test_dtls13_ticket_retransmit(void)
{
    EXPECT_DECLS;
#if defined(TEST_TICKET_RETRY) && defined(WOLFSSL_DTLS13)
    static const struct {
        int failed;
        int blocks;
        int write;
        int (*flush)(WOLFSSL* ssl);
    } cases[] = {
        { 0, 0, 1, NULL },
        { 0, 1, 0, NULL },
        { 0, 1, 1, NULL },
        { 0, 1, 1, wolfSSL_dtls13_do_scheduled_work },
        { 1, 1, 1, NULL },
        { 1, 1, 1, wolfSSL_dtls13_do_scheduled_work },
    #ifdef WOLFSSL_EARLY_DATA
        { 0, 1, 1, flush_read_early_data },
        { 1, 1, 1, flush_read_early_data },
    #endif
    };
    size_t i;
    int j;

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        SessionTicketEncCb encCb = NULL;
        char msg[] = "ticket";
        char buf[sizeof(msg)];
        int failed = cases[i].failed;
        int blocks = cases[i].blocks;
        int err = WOLFSSL_ERROR_WANT_READ;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        if (EXPECT_SUCCESS()) {
            ssl_s->options.maxTicketTls13 = 1;
            encCb = ctx_s->ticketEncCb;
        }
        if (failed) {
            ExpectIntEQ(wolfSSL_CTX_set_TicketEncCb(ctx_s, fail_ticket_enc_cb),
                WOLFSSL_SUCCESS);
        }
        wolfSSL_SSLSetIOSend(ssl_s, block_ticket_write_cb);
        block_ticket_sends = !failed;
        for (j = 0; j < 10 && err == WOLFSSL_ERROR_WANT_READ &&
                EXPECT_SUCCESS(); j++) {
            (void)wolfSSL_connect(ssl_c);
            ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
            err = wolfSSL_get_error(ssl_s, -1);
        }
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_set_TicketEncCb(ctx_s, encCb),
            WOLFSSL_SUCCESS);
        /* A failed ticket leaves nothing to retransmit. */
        if (failed)
            ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);

        block_ticket_sends = blocks;
        if (EXPECT_SUCCESS()) {
            ssl_s->dtls13FastTimeout = 0;
            ssl_s->dtls13Rtx.lastRtx = 0;
        }
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s),
            blocks ? (int)WOLFSSL_FATAL_ERROR : (int)WOLFSSL_SUCCESS);
        ExpectIntEQ(block_ticket_sends, 0);
        if (cases[i].flush != NULL) {
            block_ticket_sends = failed;
            ExpectIntEQ(cases[i].flush(ssl_s),
                failed ? (int)WOLFSSL_FATAL_ERROR : (int)WOLFSSL_SUCCESS);
            ExpectIntEQ(block_ticket_sends, 0);
        }

        if (cases[i].write) {
            ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
                (int)sizeof(msg));
        }
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
        if (!cases[i].write) {
            ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
                (int)sizeof(msg));
        }
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
            (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        /* The nonce counts the tickets from 0, including the failed one. */
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(ssl_c->msgsReceived.got_session_ticket, 1);
            ExpectIntEQ(ssl_c->session->ticketNonce.data[0], failed);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* The client gets a session ticket when a blocked retransmit of the server was
 * followed by a failed ticket and wolfSSL_accept() is called again. */
int test_dtls12_ticket_after_blocked_retransmit(void)
{
    EXPECT_DECLS;
#if defined(TEST_TICKET_RETRY) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(WOLFSSL_DTLS_RESEND_ONLY_TIMEOUT)
    int group;

    for (group = 0; group < 2 && EXPECT_SUCCESS(); group++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        SessionTicketEncCb encCb = NULL;
        char data[2048];
        int helloSz = (int)sizeof(data);
        int flightSz = 0;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
        ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_group_messages(ssl_c), WOLFSSL_SUCCESS);
        if (group)
            ExpectIntEQ(wolfSSL_set_group_messages(ssl_s), WOLFSSL_SUCCESS);
        if (EXPECT_SUCCESS())
            encCb = ctx_s->ticketEncCb;
        ExpectIntEQ(wolfSSL_CTX_set_TicketEncCb(ctx_s, fail_ticket_enc_cb),
            WOLFSSL_SUCCESS);

        /* ClientHello, HelloVerifyRequest, ClientHello, server's flight */
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, data, &helloSz, 0),
            0);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

        /* One datagram has the ClientHello again and the client's flight. */
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        flightSz = (int)sizeof(data) - helloSz;
        ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, data + helloSz,
            &flightSz, 0), 0);
        test_memio_clear_buffer(&test_ctx, 0);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, data,
            helloSz + flightSz), 0);
        test_memio_simulate_want_write(&test_ctx, 0, 1);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        if (EXPECT_SUCCESS()) {
            ExpectIntGT(ssl_s->buffers.outputBuffer.length, 0);
            ExpectIntEQ(ssl_s->options.acceptState, ACCEPT_SECOND_REPLY_DONE);
        }
        ExpectIntNE(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_WRITE);

        test_memio_simulate_want_write(&test_ctx, 0, 0);
        ExpectIntEQ(wolfSSL_CTX_set_TicketEncCb(ctx_s, encCb),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
        if (EXPECT_SUCCESS())
            ExpectIntGT(ssl_c->session->ticketLen, 0);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_TICKET_RETRY) && defined(WOLFSSL_DTLS13)
#define TEST_TICKET_BLOCKED_ACK

static int block_ack_sends;

/* Also blocks the ACK of the client's Finished. */
static int block_ack_write_cb(WOLFSSL* ssl, char* data, int sz, void* ctx)
{
    if (ssl->options.acceptState == TLS13_PRE_TICKET_SENT &&
            block_ack_sends > 0) {
        block_ack_sends--;
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    }
    return block_ticket_write_cb(ssl, data, sz, ctx);
}
#endif

/* The client gets one session ticket when the ACK of its Finished blocks,
 * wolfSSL_write() sends the ACK, and then the ticket blocks. */
int test_dtls13_ticket_after_blocked_ack(void)
{
    EXPECT_DECLS;
#ifdef TEST_TICKET_BLOCKED_ACK
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    char msg[] = "ticket";
    char buf[sizeof(msg)];
    int err = WOLFSSL_ERROR_WANT_READ;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    if (EXPECT_SUCCESS())
        ssl_s->options.maxTicketTls13 = 1;
    wolfSSL_SSLSetIOSend(ssl_s, block_ack_write_cb);
    block_ack_sends = 1;
    block_ticket_sends = 1;
    for (i = 0; i < 10 && err == WOLFSSL_ERROR_WANT_READ && EXPECT_SUCCESS();
            i++) {
        (void)wolfSSL_connect(ssl_c);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        err = wolfSSL_get_error(ssl_s, -1);
    }
    ExpectIntEQ(err, WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(block_ack_sends, 0);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), (int)sizeof(msg));
    if (EXPECT_SUCCESS())
        ExpectIntEQ(ssl_s->dtls13SendingAckOrRtx, 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(block_ticket_sends, 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectBufEQ(buf, msg, sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* The nonce counts the tickets from 0. */
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(ssl_c->msgsReceived.got_session_ticket, 1);
        ExpectIntEQ(ssl_c->session->ticketNonce.data[0], 0);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION) && \
    defined(HAVE_SERVER_RENEGOTIATION_INFO)
#define TEST_REHANDSHAKE_BLOCKED

static unsigned int rehandshake_block_mask;

/* Each bit tells whether that send blocks, starting with the lowest. */
static int rehandshake_block_write_cb(WOLFSSL* ssl, char* data, int sz,
    void* ctx)
{
    unsigned int blocked = rehandshake_block_mask & 1;

    rehandshake_block_mask >>= 1;
    if (blocked)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    return test_memio_write_cb(ssl, data, sz, ctx);
}
#endif

/* A renegotiation completes when wolfSSL_write() blocks before or during it,
 * and the written data arrives once. */
int test_tls12_rehandshake_after_blocked_write(void)
{
    EXPECT_DECLS;
#ifdef TEST_REHANDSHAKE_BLOCKED
    static const struct {
        int isServer;
        int writeFirst;
        int writeRet;
        unsigned int mask;
    } cases[] = {
        /* The write, its flush in the renegotiation and its retry block. */
        { 0, 1, -1, 0x7 },
        { 1, 1, -1, 0x7 },
        /* The ClientHello blocks, and the write can't send it either. */
        { 0, 0, -1, 0x3 },
        /* The ClientHello blocks, and the write sends it and then blocks. */
        { 0, 0, -1, 0x5 },
        /* A handshake message blocks, and the write sends it and its data. */
        { 0, 0, (int)sizeof("blocked"), 0x1 },
        { 1, 0, (int)sizeof("blocked"), 0x1 },
    };
    size_t i;
    int j;

    for (i = 0; i < 2 * XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        WOLFSSL* ssl;
        char msg[] = "blocked";
        char buf[2 * sizeof(msg)];
        int isServer = cases[i / 2].isServer;
        int received = 0;
        int ret = -1;
        int n;

    #ifndef WOLFSSL_DTLS
        if ((i & 1) != 0)
            continue;
    #endif
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(buf, 0, sizeof(buf));
    #ifdef WOLFSSL_DTLS
        if ((i & 1) != 0) {
            ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                &ssl_s, wolfDTLSv1_2_client_method,
                wolfDTLSv1_2_server_method), 0);
        }
        else
    #endif
        {
            ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                &ssl_s, wolfTLSv1_2_client_method, wolfTLSv1_2_server_method),
                0);
        }
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ssl = isServer ? ssl_s : ssl_c;
        wolfSSL_SSLSetIOSend(ssl, rehandshake_block_write_cb);
        rehandshake_block_mask = cases[i / 2].mask;

        if (cases[i / 2].writeFirst) {
            ExpectIntEQ(wolfSSL_write(ssl, msg, (int)sizeof(msg)), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl, -1), WOLFSSL_ERROR_WANT_WRITE);
        }
        ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), WOLFSSL_FATAL_ERROR);
        if (isServer)
            ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl, -1), WOLFSSL_ERROR_WANT_WRITE);
        ExpectIntEQ(wolfSSL_write(ssl, msg, (int)sizeof(msg)),
            cases[i / 2].writeRet);
        ExpectIntEQ(rehandshake_block_mask, 0);

        for (j = 0; j < 10 && ret != WOLFSSL_SUCCESS && EXPECT_SUCCESS(); j++) {
            n = 0;
            ret = wolfSSL_Rehandshake(ssl_c);
            if (!isServer)
                n = wolfSSL_read(ssl_s, buf, (int)sizeof(buf));
            else {
                if (ret != WOLFSSL_SUCCESS && wolfSSL_get_error(ssl_c, ret) ==
                        WC_NO_ERR_TRACE(APP_DATA_READY))
                    n = wolfSSL_read(ssl_c, buf, (int)sizeof(buf));
                (void)wolfSSL_read(ssl_s, buf + sizeof(msg), 1);
            }
            if (n > 0)
                received += n;
        }
        ExpectIntEQ(ret, WOLFSSL_SUCCESS);
        if (cases[i / 2].writeRet < 0) {
            /* Only sends the data when no earlier call did. */
            ExpectIntEQ(wolfSSL_write(ssl, msg, (int)sizeof(msg)),
                (int)sizeof(msg));
        }
        n = wolfSSL_read(isServer ? ssl_c : ssl_s, buf, (int)sizeof(buf));
        if (n > 0)
            received += n;
        ExpectIntEQ(received, (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_REHANDSHAKE_BLOCKED) && !defined(NO_SESSION_CACHE)
/* Blocks the first send after the handshake is done, the last Finished. */
static int rehandshake_block_finished_cb(WOLFSSL* ssl, char* data, int sz,
    void* ctx)
{
    if (rehandshake_block_mask != 0 &&
            ssl->options.handShakeState == HANDSHAKE_DONE) {
        rehandshake_block_mask = 0;
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    }
    return test_memio_write_cb(ssl, data, sz, ctx);
}
#endif

/* A renegotiation completes when the client's last Finished of a resumed
 * handshake is still unsent. */
int test_tls12_rehandshake_after_blocked_finished(void)
{
    EXPECT_DECLS;
#if defined(TEST_REHANDSHAKE_BLOCKED) && !defined(NO_SESSION_CACHE)
    static const struct {
        method_provider client;
        method_provider server;
    } methods[] = {
        { wolfTLSv1_2_client_method, wolfTLSv1_2_server_method },
    #ifdef WOLFSSL_DTLS
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method },
    #endif
    };
    size_t i;
    int j;

    for (i = 0; i < XELEM_CNT(methods) && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        WOLFSSL_SESSION* session = NULL;
        char buf[1];
        int ret = -1;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            methods[i].client, methods[i].server), 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        ssl_c = NULL;
        ssl_s = NULL;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            methods[i].client, methods[i].server), 0);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);

        wolfSSL_SSLSetIOSend(ssl_c, rehandshake_block_finished_cb);
        rehandshake_block_mask = 1;
        for (j = 0; j < 10 && rehandshake_block_mask != 0 &&
                EXPECT_SUCCESS(); j++) {
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
            if (rehandshake_block_mask != 0)
                ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        }
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);
        ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);

        for (j = 0; j < 10 && ret != WOLFSSL_SUCCESS && EXPECT_SUCCESS(); j++) {
            ret = wolfSSL_Rehandshake(ssl_c);
            (void)wolfSSL_read(ssl_s, buf, (int)sizeof(buf));
        }
        ExpectIntEQ(ret, WOLFSSL_SUCCESS);

        wolfSSL_SESSION_free(session);
        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* A renegotiation started by the client completes when a retransmit of the
 * server was blocked, whether or not a wolfSSL_write() sent it since. */
int test_dtls12_rehandshake_after_blocked_retransmit(void)
{
    EXPECT_DECLS;
#if defined(TEST_REHANDSHAKE_BLOCKED) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_DTLS_RESEND_ONLY_TIMEOUT)
    int doWrite;
    int j;

    for (doWrite = 0; doWrite < 2 && EXPECT_SUCCESS(); doWrite++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;
        char msg[] = "data";
        char buf[sizeof(msg)];
        int ret = -1;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
        for (j = 0; j < 10 && ret != WOLFSSL_SUCCESS && EXPECT_SUCCESS(); j++) {
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
            ret = wolfSSL_accept(ssl_s);
        }
        ExpectIntEQ(ret, WOLFSSL_SUCCESS);

        /* The client times out before it reads the server's last flight. */
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
        test_memio_simulate_want_write(&test_ctx, 0, 1);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), -1);
        if (EXPECT_SUCCESS())
            ExpectIntGT(ssl_s->buffers.outputBuffer.length, 0);
        test_memio_simulate_want_write(&test_ctx, 0, 0);

        if (doWrite) {
            ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
                (int)sizeof(msg));
        }
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
        if (doWrite) {
            ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
                (int)sizeof(msg));
            ExpectBufEQ(buf, msg, sizeof(msg));
        }

        ret = -1;
        for (j = 0; j < 10 && ret != WOLFSSL_SUCCESS && EXPECT_SUCCESS(); j++) {
            ret = wolfSSL_Rehandshake(ssl_c);
            (void)wolfSSL_read(ssl_s, buf, (int)sizeof(buf));
        }
        ExpectIntEQ(ret, WOLFSSL_SUCCESS);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

int test_tls12_unexpected_ccs(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
    const byte ccs[] = {
        0x14, /* ccs type */
        0x03, 0x03, /* version */
        0x00, 0x01, /* length */
        0x01, /* ccs value */
    };
    const byte badccs[] = {
        0x14, /* ccs type */
        0x03, 0x03, /* version */
        0x00, 0x01, /* length */
        0x99, /* wrong ccs value */
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    /* ccs in the wrong place */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    /* inject SH */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)ccs, sizeof(ccs)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            OUT_OF_ORDER_E);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;
    ssl_s = NULL;

    /* malformed ccs */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)badccs, sizeof(badccs)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            LENGTH_ERROR);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A TLS 1.2 client must not accept the server's ChangeCipherSpec before it has
 * sent ClientKeyExchange: no master secret exists yet, so the CCS would switch
 * the read side to all-zero keys and the expected Finished would be computed
 * from an all-zero master secret. Deliver the server's flight and a CCS in one
 * buffer so the client sees the CCS right behind ServerHelloDone. */
int test_tls12_early_server_ccs(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
    const byte ccs[] = {
        0x14, /* ccs type */
        0x03, 0x03, /* version */
        0x00, 0x01, /* length */
        0x01, /* ccs value */
    };
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* start handshake, send first ClientHello */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* send server's flight */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* hand the whole flight plus a CCS to the client in one go */
    ExpectIntGT(test_ctx.c_len, 0);
    ExpectIntEQ(wolfSSL_inject(ssl_c, test_ctx.c_buff, test_ctx.c_len),
            WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_inject(ssl_c, ccs, sizeof(ccs)), WOLFSSL_SUCCESS);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), OUT_OF_ORDER_E);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A TLS client refuses a HelloVerifyRequest ahead of and after ServerHello */
int test_tls12_hello_verify_request_out_of_order(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
    const byte hvr[] = {
        0x16, 0x03, 0x03, 0x00, 0x07, /* handshake record */
        0x03, 0x00, 0x00, 0x03, /* HelloVerifyRequest */
        0xfe, 0xfd, /* server version */
        0x00, /* cookie length */
    };
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int pos;

    for (pos = 0; pos < 2; pos++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

        /* Put the record first, or right behind the ServerHello */
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
            (const char*)hvr, sizeof(hvr)), 0);
        ExpectIntEQ(test_memio_move_message(&test_ctx, 1,
            test_ctx.c_msg_count - 1, pos), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1),
            WC_NO_ERR_TRACE(OUT_OF_ORDER_E));

        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        wolfSSL_free(ssl_s);
        ssl_s = NULL;
    }

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
/* Send a record to the client before the server's first flight. Expect it to
 * be ignored when expectErr is 0, otherwise expect that error. */
static int test_early_hello_request_ex(method_provider method_c,
    method_provider method_s, const byte* msg, int msgSz, int expectErr)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int flightSz = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    flightSz = test_ctx.s_len;

    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)msg,
                    msgSz), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    if (expectErr == 0) {
        /* No reply, no state, and the handshake still completes */
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_ctx.c_len, 0);
        ExpectIntEQ(test_ctx.s_len, flightSz);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        if (ssl_c != NULL) {
            ExpectIntEQ(ssl_c->msgsReceived.got_hello_request, 0);
        }
    }
    else {
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), expectErr);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A client ignores an empty HelloRequest before its first handshake is done,
 * and a server still refuses one. */
int test_tls12_early_hello_request(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
    static const byte hr[] = {
        0x16, 0x03, 0x03, 0x00, 0x04, /* handshake record */
        0x00, 0x00, 0x00, 0x00, /* empty HelloRequest */
    };
    static const byte hrBody[] = {
        0x16, 0x03, 0x03, 0x00, 0x05, /* handshake record */
        0x00, 0x00, 0x00, 0x01, 0x00, /* HelloRequest with a body */
    };
#ifdef WOLFSSL_DTLS
    static const byte dtlsHr[] = {
        0x16, 0xfe, 0xfd, /* handshake record */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, /* epoch, sequence */
        0x00, 0x0c, /* length */
        0x00, 0x00, 0x00, 0x00, /* empty HelloRequest */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* seq, fragment */
    };
#endif
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    ExpectIntEQ(test_early_hello_request_ex(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, hr, (int)sizeof(hr), 0), TEST_SUCCESS);
    ExpectIntEQ(test_early_hello_request_ex(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, hrBody, (int)sizeof(hrBody),
        WC_NO_ERR_TRACE(BUFFER_ERROR)), TEST_SUCCESS);
#ifdef WOLFSSL_DTLS
    ExpectIntEQ(test_early_hello_request_ex(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, dtlsHr, (int)sizeof(dtlsHr), 0),
        TEST_SUCCESS);
#endif

    /* A HelloRequest ahead of the ClientHello */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)hr,
                    (int)sizeof(hr)), 0);
    ExpectIntEQ(test_memio_move_message(&test_ctx, 0,
                    test_ctx.s_msg_count - 1, 0), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WC_NO_ERR_TRACE(SIDE_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_tls13_unexpected_ccs(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13)
    const byte ccs[] = {
        0x14, /* ccs type */
        0x03, 0x03, /* version */
        0x00, 0x01, /* length */
        0x01, /* ccs value */
    };
    const byte badccs[] = {
        0x14, /* ccs type */
        0x03, 0x03, /* version */
        0x00, 0x01, /* length */
        0x99, /* wrong ccs value */
    };
    const byte unexpectedAlert[] = {
        0x15, /* alert type */
        0x03, 0x03, /* version */
        0x00, 0x02, /* length */
        0x02, /* level: fatal */
        0x0a /* protocol version */
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    /* ccs can't appear before a CH */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)ccs, sizeof(ccs)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            UNKNOWN_RECORD_TYPE);
    ExpectIntEQ(test_ctx.c_len, sizeof(unexpectedAlert));
    ExpectBufEQ(test_ctx.c_buff, unexpectedAlert, sizeof(unexpectedAlert));
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;
    ssl_s = NULL;

    /* malformed ccs */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)badccs, sizeof(badccs)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            UNKNOWN_RECORD_TYPE);
    ExpectIntEQ(test_ctx.c_len, sizeof(unexpectedAlert));
    ExpectBufEQ(test_ctx.c_buff, unexpectedAlert, sizeof(unexpectedAlert));
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13)
/* Set up a client and server and run the first flight of each, leaving the
 * server's reply unread in the client's input. */
static int test_record_version_first_flight(struct test_memio_ctx *test_ctx,
    WOLFSSL_CTX **ctx_c, WOLFSSL_CTX **ctx_s, WOLFSSL **ssl_c, WOLFSSL **ssl_s,
    method_provider method_c, method_provider method_s)
{
    EXPECT_DECLS;

    XMEMSET(test_ctx, 0, sizeof(*test_ctx));
    ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
            method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_connect(*ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(*ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(*ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    /* The ServerHello record header leads the client's input. */
    ExpectIntGT(test_ctx->c_len, RECORD_HEADER_SZ);
    ExpectIntEQ(test_ctx->c_buff[0], handshake);

    return EXPECT_RESULT();
}
#endif

/* RFC 8446 5.1: a TLS 1.3 peer must ignore the minor version in
 * TLSPlaintext.legacy_record_version. Rewrite it on the ServerHello and on a
 * change_cipher_spec record and check that the handshake still completes. */
int test_tls13_plaintext_record_version_ignored(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13)
    const byte minors[] = { SSLv3_MINOR, TLSv1_MINOR, TLSv1_1_MINOR,
                            TLSv1_3_MINOR };
    const byte ccs[] = {
        change_cipher_spec, SSLv3_MAJOR, TLSv1_1_MINOR,
        0x00, 0x01, /* length */
        0x01        /* ccs value */
    };
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    size_t i;

    for (i = 0; i < sizeof(minors); i++) {
        ExpectIntEQ(test_record_version_first_flight(&test_ctx, &ctx_c,
                &ctx_s, &ssl_c, &ssl_s, wolfTLSv1_3_client_method,
                wolfTLSv1_3_server_method), TEST_SUCCESS);
        test_ctx.c_buff[2] = minors[i];
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
        ssl_c = NULL;
        ssl_s = NULL;
        ctx_c = NULL;
        ctx_s = NULL;
    }

    /* Client's change_cipher_spec: rewrite the middlebox compatibility one
     * when the build sends it, otherwise inject one ahead of the Finished. */
    ExpectIntEQ(test_record_version_first_flight(&test_ctx, &ctx_c, &ctx_s,
            &ssl_c, &ssl_s, wolfTLSv1_3_client_method,
            wolfTLSv1_3_server_method), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntGT(test_ctx.s_len, RECORD_HEADER_SZ);
    if (EXPECT_SUCCESS()) {
        if (test_ctx.s_buff[0] == change_cipher_spec) {
            test_ctx.s_buff[2] = TLSv1_1_MINOR;
        }
        else {
            ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                    (const char*)ccs, sizeof(ccs)), 0);
            ExpectIntEQ(test_memio_move_message(&test_ctx, 0,
                    test_ctx.s_msg_count - 1, 0), 0);
        }
    }
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The record version check that stays in place alongside the TLS 1.3
 * relaxation: once a downgrade-capable client has negotiated TLS 1.2, every
 * record must match the negotiated version. */
int test_tls_record_version_still_checked(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12)
    char buf[8];
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    /* The client starts at TLS 1.3 and drops to TLS 1.2, after which a
     * non-application_data record must match the negotiated version. */
    ExpectIntEQ(test_record_version_first_flight(&test_ctx, &ctx_c, &ctx_s,
            &ssl_c, &ssl_s, wolfTLS_client_method, wolfTLSv1_2_server_method),
            TEST_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntGT(test_ctx.c_len, RECORD_HEADER_SZ);
    ExpectIntEQ(test_ctx.c_buff[0], alert);
    test_ctx.c_buff[2] = TLSv1_1_MINOR;
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
            WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A record whose length field exceeds the protocol limit must be answered
 * with a record_overflow alert (RFC 8446 section 5.1, RFC 5246 section 6.2.1).
 * Before the fix the alert was only sent when HAVE_MAX_FRAGMENT was defined,
 * so a default build dropped the connection with no alert on the wire. */
int test_tls_record_overflow_alert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_TLS13))
    /* Record header only: handshake type, legacy version, length 0xFFFF.
     * 0xFFFF is past MAX_RECORD_SIZE + MAX_MSG_EXTRA, so GetRecordHeader()
     * returns LENGTH_ERROR before any body bytes are needed. The handshake
     * type keeps the server off the OLD_HELLO_ALLOWED SSLv2 detection path. */
    const byte oversized[] = {
        0x16,       /* handshake type */
        0x03, 0x03, /* legacy record version */
        0xFF, 0xFF  /* length 65535 */
    };
    /* Cleartext record_overflow alert the peer is expected to emit. */
    const byte overflowAlert[] = {
        0x15,       /* alert record */
        0x03, 0x03, /* version */
        0x00, 0x02, /* length */
        0x02,       /* level: fatal */
        0x16        /* description: record_overflow (22) */
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
#ifdef WOLFSSL_TLS13
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL_ALERT_HISTORY history;
    byte readBuf[64];
#endif

    /* Server side before negotiation: the alert is in the clear, so the exact
     * record can be matched on the wire. */
#ifndef WOLFSSL_NO_TLS12
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)oversized, sizeof(oversized)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR), LENGTH_ERROR);
    ExpectIntEQ(test_ctx.c_len, sizeof(overflowAlert));
    ExpectBufEQ(test_ctx.c_buff, overflowAlert, sizeof(overflowAlert));
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    ssl_s = NULL;
    ctx_s = NULL;
#endif /* !WOLFSSL_NO_TLS12 */

#ifdef WOLFSSL_TLS13
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)oversized, sizeof(oversized)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR), LENGTH_ERROR);
    ExpectIntEQ(test_ctx.c_len, sizeof(overflowAlert));
    ExpectBufEQ(test_ctx.c_buff, overflowAlert, sizeof(overflowAlert));
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    ssl_s = NULL;
    ctx_s = NULL;

    /* Client side after a completed TLS 1.3 handshake: the reported scenario.
     * The alert is encrypted now, so it is decoded by letting the server read
     * it and inspecting its received-alert history. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Drop any queued post-handshake traffic (session tickets) so only the
     * crafted record and the resulting alert remain in the buffers. */
    test_memio_clear_buffer(&test_ctx, 1);
    test_memio_clear_buffer(&test_ctx, 0);

    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
            (const char*)oversized, sizeof(oversized)), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)),
            WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR), LENGTH_ERROR);

    /* Server consumes the encrypted alert and records it. */
    ExpectIntLE(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 0);
    XMEMSET(&history, 0, sizeof(history));
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &history), WOLFSSL_SUCCESS);
    ExpectIntEQ(history.last_rx.code, record_overflow);
    ExpectIntEQ(history.last_rx.level, alert_fatal);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif /* WOLFSSL_TLS13 */
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && (!NO_TLS12 || TLS13) */
    return EXPECT_RESULT();
}

/* Must match the caller's guard exactly, or these functions compile unused. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_SHA256)

static int test_peer_name_cb_err = 0;
static int test_peer_name_cb_preverify = -1;

static int test_peer_name_verify_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    /* Only record the first failure - later certificates in the chain would
     * otherwise overwrite it. */
    if (!preverify && (test_peer_name_cb_err == 0)) {
        test_peer_name_cb_preverify = preverify;
        test_peer_name_cb_err = wolfSSL_X509_STORE_CTX_get_error(store);
    }
    return preverify;
}

/* mode: 0 = check_ip_address(), 1 = set1_ip_asc(), 2 = set1_host() */
static int test_peer_name_mismatch(int mode, const char* name, int expectErr)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    test_peer_name_cb_err = 0;
    test_peer_name_cb_preverify = -1;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, test_peer_name_verify_cb);

    if (mode == 0) {
        ExpectIntEQ(wolfSSL_check_ip_address(ssl_c, name), WOLFSSL_SUCCESS);
    }
    else if (mode == 1) {
        ExpectIntEQ(wolfSSL_X509_VERIFY_PARAM_set1_ip_asc(
            wolfSSL_get0_param(ssl_c), name), WOLFSSL_SUCCESS);
    }
    else {
        ExpectIntEQ(wolfSSL_X509_VERIFY_PARAM_set1_host(
            wolfSSL_get0_param(ssl_c), name, 0), WOLFSSL_SUCCESS);
    }

    if (expectErr == 0) {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(test_peer_name_cb_err, 0);
    }
    else {
        ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        /* The mismatch has to reach the application's verify callback so it
         * can apply its own policy, not just fail the handshake. */
        ExpectIntEQ(test_peer_name_cb_preverify, 0);
        ExpectIntEQ(test_peer_name_cb_err, expectErr);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}

static int test_peer_name_override_cb(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    (void)preverify;
    (void)store;
    /* The application accepts the certificate despite the mismatch. */
    return 1;
}

/* mode: 1 = set1_ip_asc(), 2 = set1_host() */
static int test_peer_name_override(int mode, const char* name, int expectRet)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, test_peer_name_override_cb);

    if (mode == 1) {
        ExpectIntEQ(wolfSSL_X509_VERIFY_PARAM_set1_ip_asc(
            wolfSSL_get0_param(ssl_c), name), WOLFSSL_SUCCESS);
    }
    else {
        ExpectIntEQ(wolfSSL_X509_VERIFY_PARAM_set1_host(
            wolfSSL_get0_param(ssl_c), name, 0), WOLFSSL_SUCCESS);
    }

    /* The callback overrides the mismatch, so the handshake completes... */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* ...but the result must still name it, or a certificate issued to
     * another name reads back as fully verified. */
    ExpectIntEQ((int)wolfSSL_get_verify_result(ssl_c), expectRet);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

/* An overridden X509_VERIFY_PARAM name mismatch must still be visible through
 * SSL_get_verify_result(). */
int test_tls_peer_name_mismatch_verify_result(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_SHA256)
#ifdef WOLFSSL_IP_ALT_NAME
    ExpectIntEQ(test_peer_name_override(1, "127.0.0.2",
        WOLFSSL_X509_V_ERR_IP_ADDRESS_MISMATCH), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_peer_name_override(2, "wrong.example.com",
        WOLFSSL_X509_V_ERR_HOSTNAME_MISMATCH), TEST_SUCCESS);
    /* A matching name still verifies clean. */
    ExpectIntEQ(test_peer_name_override(2, "example.com",
        WOLFSSL_X509_V_OK), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* SetupStoreCtxCallback() runs the handshake error through GetX509Error()
 * only under OPENSSL_COMPATIBLE_DEFAULTS. Everywhere else the callback sees
 * the internal code. */
#ifdef OPENSSL_COMPATIBLE_DEFAULTS
    #define TEST_PEER_NAME_IPADDR_ERR  WOLFSSL_X509_V_ERR_IP_ADDRESS_MISMATCH
    #define TEST_PEER_NAME_DOMAIN_ERR  WOLFSSL_X509_V_ERR_HOSTNAME_MISMATCH
#else
    #define TEST_PEER_NAME_IPADDR_ERR  WC_NO_ERR_TRACE(IPADDR_MISMATCH)
    #define TEST_PEER_NAME_DOMAIN_ERR  WC_NO_ERR_TRACE(DOMAIN_NAME_MISMATCH)
#endif

/* A peer name mismatch must be reported through SSL_set_verify()'s callback,
 * whichever API named the expected peer. */
int test_tls_peer_name_mismatch_verify_cb(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_SHA256)
#ifdef WOLFSSL_IP_ALT_NAME
    /* certs/server-cert.pem carries IP:127.0.0.1 and DNS:example.com. */
    ExpectIntEQ(test_peer_name_mismatch(0, "127.0.0.2",
        TEST_PEER_NAME_IPADDR_ERR), TEST_SUCCESS);
    ExpectIntEQ(test_peer_name_mismatch(1, "127.0.0.2",
        TEST_PEER_NAME_IPADDR_ERR), TEST_SUCCESS);
    ExpectIntEQ(test_peer_name_mismatch(0, "127.0.0.1", 0), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_peer_name_mismatch(2, "wrong.example.com",
        TEST_PEER_NAME_DOMAIN_ERR), TEST_SUCCESS);
    ExpectIntEQ(test_peer_name_mismatch(2, "example.com", 0), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    defined(HAVE_CRL) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_SHA256)
/* Handshake with verify param flags set on the client. No CRL is loaded, so
 * the handshake fails when the flags turn on CRL checks. */
static int test_param_flags_crl(unsigned long flags, int expectCrl)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_X509_VERIFY_PARAM_set_flags(wolfSSL_get0_param(ssl_c),
        flags), WOLFSSL_SUCCESS);

    if (expectCrl) {
        ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    }
    else {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    }
    if (ssl_c != NULL) {
        ExpectIntEQ(SSL_CM(ssl_c)->crlEnabled, expectCrl);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

/* X509_V_FLAG_USE_CHECK_TIME in a verify param must not turn on CRL checks.
 * It used to have the value of X509_V_FLAG_CRL_CHECK. */
int test_tls_param_flags_crl_check(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    defined(HAVE_CRL) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_SHA256)
    ExpectIntEQ(test_param_flags_crl(WOLFSSL_USE_CHECK_TIME, 0), TEST_SUCCESS);
    ExpectIntEQ(test_param_flags_crl(WOLFSSL_X509_V_FLAG_CRL_CHECK, 1),
        TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(WOLFSSL_PEM_TO_DER)
/* certs/test/server-garbage.pem is self-signed for the dNSName "garbage". */
static int test_single_label_host(const char* name, int expectRet,
    int expectErr)
{
    EXPECT_DECLS;
    const char* cert = "./certs/test/server-garbage.pem";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, cert, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_s, cert,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);

    ExpectIntEQ(wolfSSL_check_domain_name(ssl_c, name), expectRet);
    if (expectRet == WOLFSSL_SUCCESS) {
        if (expectErr == 0) {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }
        else {
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                expectErr);
        }
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

int test_tls_check_domain_name_single_label(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(WOLFSSL_PEM_TO_DER)
    ExpectIntEQ(test_single_label_host("12345",
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE), 0), TEST_SUCCESS);
#ifdef WOLFSSL_ALLOW_SINGLE_LABEL_HOSTNAME
    ExpectIntEQ(test_single_label_host("garbage", WOLFSSL_SUCCESS, 0),
        TEST_SUCCESS);
    ExpectIntEQ(test_single_label_host("rubbish", WOLFSSL_SUCCESS,
        WC_NO_ERR_TRACE(DOMAIN_NAME_MISMATCH)), TEST_SUCCESS);
#else
    ExpectIntEQ(test_single_label_host("garbage",
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE), 0), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_SHA256) && defined(WOLFSSL_PEM_TO_DER)
/* certs/test/server-goodaltwild.pem is self-signed for the dNSName
 * "*localhost". */
static int test_set1_host_flags(const char* name, unsigned int flags,
    int expectErr)
{
    EXPECT_DECLS;
    const char* cert = "./certs/test/server-goodaltwild.pem";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, cert, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_s, cert,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_X509_VERIFY_PARAM_set1_host(wolfSSL_get0_param(ssl_c),
        name, 0), WOLFSSL_SUCCESS);
    wolfSSL_X509_VERIFY_PARAM_set_hostflags(wolfSSL_get0_param(ssl_c), flags);

    if (expectErr == 0) {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    }
    else {
        ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR), expectErr);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

/* X509_VERIFY_PARAM_set_hostflags() applies to the set1_host() name check. */
int test_tls_set1_host_wildcard_flags(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_SHA256) && defined(WOLFSSL_PEM_TO_DER)
#ifdef WOLFSSL_ALLOW_PARTIAL_WILDCARDS
    ExpectIntEQ(test_set1_host_flags("localhost", 0, 0), TEST_SUCCESS);
    ExpectIntEQ(test_set1_host_flags("localhost", WOLFSSL_NO_PARTIAL_WILDCARDS,
        WC_NO_ERR_TRACE(DOMAIN_NAME_MISMATCH)), TEST_SUCCESS);
#else
    ExpectIntEQ(test_set1_host_flags("localhost", 0,
        WC_NO_ERR_TRACE(DOMAIN_NAME_MISMATCH)), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_set1_host_flags("localhost", WOLFSSL_NO_WILDCARDS,
        WC_NO_ERR_TRACE(DOMAIN_NAME_MISMATCH)), TEST_SUCCESS);
    /* With WOLFSSL_NO_WILDCARDS, '*' is an ordinary character. */
    ExpectIntEQ(test_set1_host_flags("*localhost", WOLFSSL_NO_WILDCARDS, 0),
        TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* One macro per group test_tls_get_peer_tmp_key() can exercise, so that the
 * helper below is never compiled without a caller. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_RSA) && !defined(NO_CERTS) && !defined(NO_SHA256)
    #if defined(HAVE_ECC) && !defined(NO_ECC_SECP) && \
        (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
        (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_TLS13))
        #define TEST_PEER_TMP_KEY_ECC
    #endif
    #if defined(WOLFSSL_TLS13) && defined(HAVE_CURVE25519) && !defined(HAVE_FIPS)
        #define TEST_PEER_TMP_KEY_X25519
    #endif
    #if defined(WOLFSSL_TLS13) && defined(HAVE_CURVE448) && !defined(HAVE_FIPS)
        #define TEST_PEER_TMP_KEY_X448
    #endif
#endif

#if defined(TEST_PEER_TMP_KEY_ECC) || defined(TEST_PEER_TMP_KEY_X25519) || \
    defined(TEST_PEER_TMP_KEY_X448)
static int test_peer_tmp_key_group(int group, int tls13, int expectedType)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    int groups[1];
    method_provider method_c = NULL, method_s = NULL;

    groups[0] = group;
    (void)tls13;

    /* Only one of the two versions may be compiled in, so the methods cannot
     * be picked with a plain conditional expression. */
#ifdef WOLFSSL_TLS13
    if (tls13) {
        method_c = wolfTLSv1_3_client_method;
        method_s = wolfTLSv1_3_server_method;
    }
#endif
#ifndef WOLFSSL_NO_TLS12
    if (!tls13) {
        method_c = wolfTLSv1_2_client_method;
        method_s = wolfTLSv1_2_server_method;
    }
#endif
    if ((method_c == NULL) || (method_s == NULL))
        return TEST_SKIPPED;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_KeepHandshakeResources(ssl_c), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(wolfSSL_get_peer_tmp_key(ssl_c, &pkey), WOLFSSL_SUCCESS);
    ExpectNotNull(pkey);
    /* The key must be of the negotiated group's type, not just any key.
     * EVP_PKEY_id() reports the stored type; EVP_PKEY_base_id() maps only the
     * classic types and returns NID_undef for X25519/X448. */
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), expectedType);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

/* The helper handshakes over TLS 1.3, so ECC alone needs it built. X25519 and
 * X448 already imply it. */
#if defined(TEST_PEER_TMP_KEY_X25519) || \
    (defined(TEST_PEER_TMP_KEY_ECC) && defined(WOLFSSL_TLS13))
/* Kept peer keys outlive the connection they came from. A reused object has to
 * report the key of the group it just negotiated, not the one before it. */
static int test_peer_tmp_key_reuse(int group1, int expected1, int group2,
    int expected2)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    int groups[1];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    groups[0] = group1;
    ExpectIntEQ(wolfSSL_KeepHandshakeResources(ssl_c), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_peer_tmp_key(ssl_c, &pkey), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), expected1);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    groups[0] = group2;
    ExpectIntEQ(wolfSSL_KeepHandshakeResources(ssl_c), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_peer_tmp_key(ssl_c, &pkey), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_EVP_PKEY_id(pkey), expected2);
    wolfSSL_EVP_PKEY_free(pkey);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

#if defined(TEST_PEER_TMP_KEY_X25519) || defined(TEST_PEER_TMP_KEY_X448) || \
    (defined(TEST_PEER_TMP_KEY_ECC) && defined(WOLFSSL_TLS13))
/* wolfSSL_clear() has to drop the kept peer key. Left in place, the next
 * handshake on the object - one that does no (EC)DH, TLS 1.3 psk_ke or a
 * PSK/RSA key exchange - would report the previous connection's key. */
static int test_peer_tmp_key_cleared(int group)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_EVP_PKEY* pkey = NULL;
    int groups[1];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    groups[0] = group;
    ExpectIntEQ(wolfSSL_KeepHandshakeResources(ssl_c), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_peer_tmp_key(ssl_c, &pkey), WOLFSSL_SUCCESS);
    ExpectNotNull(pkey);
    wolfSSL_EVP_PKEY_free(pkey);
    pkey = NULL;

    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_peer_tmp_key(ssl_c, &pkey), WOLFSSL_FAILURE);
    ExpectNull(pkey);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

/* SSL_get_peer_tmp_key() has to return the peer's ephemeral key for every key
 * exchange group, not just TLS 1.2 ECDHE. */
int test_tls_get_peer_tmp_key(void)
{
    EXPECT_DECLS;
#ifdef TEST_PEER_TMP_KEY_ECC
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_peer_tmp_key_group(WOLFSSL_ECC_SECP256R1, 0,
        WC_EVP_PKEY_EC), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_peer_tmp_key_group(WOLFSSL_ECC_SECP256R1, 1,
        WC_EVP_PKEY_EC), TEST_SUCCESS);
#endif
#endif
#ifdef TEST_PEER_TMP_KEY_X25519
    ExpectIntEQ(test_peer_tmp_key_group(WOLFSSL_ECC_X25519, 1,
        WC_EVP_PKEY_X25519), TEST_SUCCESS);
#endif
#ifdef TEST_PEER_TMP_KEY_X448
    ExpectIntEQ(test_peer_tmp_key_group(WOLFSSL_ECC_X448, 1,
        WC_EVP_PKEY_X448), TEST_SUCCESS);
#endif
#if defined(TEST_PEER_TMP_KEY_X25519) && defined(TEST_PEER_TMP_KEY_X448)
    ExpectIntEQ(test_peer_tmp_key_reuse(WOLFSSL_ECC_X25519, WC_EVP_PKEY_X25519,
        WOLFSSL_ECC_X448, WC_EVP_PKEY_X448), TEST_SUCCESS);
#endif
#if defined(TEST_PEER_TMP_KEY_X25519) && defined(TEST_PEER_TMP_KEY_ECC)
    ExpectIntEQ(test_peer_tmp_key_reuse(WOLFSSL_ECC_SECP256R1, WC_EVP_PKEY_EC,
        WOLFSSL_ECC_X25519, WC_EVP_PKEY_X25519), TEST_SUCCESS);
#endif
    /* Same group twice. wolfSSL_clear() clears the present flag but keeps the
     * key object, so the second handshake imports over the first one's key
     * instead of taking the ReuseKey() path. */
#if defined(TEST_PEER_TMP_KEY_ECC) && defined(WOLFSSL_TLS13)
    ExpectIntEQ(test_peer_tmp_key_reuse(WOLFSSL_ECC_SECP256R1, WC_EVP_PKEY_EC,
        WOLFSSL_ECC_SECP256R1, WC_EVP_PKEY_EC), TEST_SUCCESS);
#endif
#ifdef TEST_PEER_TMP_KEY_X25519
    ExpectIntEQ(test_peer_tmp_key_reuse(WOLFSSL_ECC_X25519, WC_EVP_PKEY_X25519,
        WOLFSSL_ECC_X25519, WC_EVP_PKEY_X25519), TEST_SUCCESS);
#endif
#ifdef TEST_PEER_TMP_KEY_X25519
    ExpectIntEQ(test_peer_tmp_key_cleared(WOLFSSL_ECC_X25519), TEST_SUCCESS);
#elif defined(TEST_PEER_TMP_KEY_X448)
    ExpectIntEQ(test_peer_tmp_key_cleared(WOLFSSL_ECC_X448), TEST_SUCCESS);
#elif defined(TEST_PEER_TMP_KEY_ECC) && defined(WOLFSSL_TLS13)
    ExpectIntEQ(test_peer_tmp_key_cleared(WOLFSSL_ECC_SECP256R1),
        TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* The group APIs are not EC-only, so each part of the test below carries just
 * the configuration it needs. The second condition is the one the APIs
 * themselves are built under - without an EC group or DH they do not exist. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_TLS13) && (defined(HAVE_ECC) || \
    defined(HAVE_CURVE25519) || defined(HAVE_CURVE448) || !defined(NO_DH))
    #define TEST_NEGOTIATED_GROUP
    #if defined(HAVE_ECC) && !defined(NO_ECC_SECP) && \
        (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES))
        #define TEST_NEGOTIATED_GROUP_P256
    #endif
    #if !defined(NO_DH) && defined(HAVE_FFDHE_2048)
        #define TEST_NEGOTIATED_GROUP_FFDHE
    #endif
    #ifndef NO_PSK
        #define TEST_NEGOTIATED_GROUP_PSK
    #endif
#endif

#ifdef TEST_NEGOTIATED_GROUP_PSK
static const byte test_tls_group_psk[] = { 0x1a, 0x2b, 0x3c, 0x4d };

static unsigned int test_tls_group_psk_client_cb(WOLFSSL* ssl,
    const char* hint, char* identity, unsigned int id_max_len,
    unsigned char* key, unsigned int key_max_len)
{
    (void)ssl;
    (void)hint;
    if ((id_max_len == 0) || (key_max_len < sizeof(test_tls_group_psk)))
        return 0;
    XSTRNCPY(identity, "group_client", id_max_len);
    XMEMCPY(key, test_tls_group_psk, sizeof(test_tls_group_psk));
    return (unsigned int)sizeof(test_tls_group_psk);
}

static unsigned int test_tls_group_psk_server_cb(WOLFSSL* ssl, const char* id,
    unsigned char* key, unsigned int key_max_len)
{
    (void)ssl;
    if ((id == NULL) || (key_max_len < sizeof(test_tls_group_psk)))
        return 0;
    if (XSTRCMP(id, "group_client") != 0)
        return 0;
    XMEMCPY(key, test_tls_group_psk, sizeof(test_tls_group_psk));
    return (unsigned int)sizeof(test_tls_group_psk);
}
#endif

/* SSL_get_negotiated_group() and SSL_group_to_name() report the group that was
 * negotiated, using the names OpenSSL gives the TLS supported groups. */
int test_tls_get_negotiated_group(void)
{
    EXPECT_DECLS;
#ifdef TEST_NEGOTIATED_GROUP

    ExpectIntEQ(wolfSSL_get_negotiated_group(NULL), 0);

#ifdef TEST_NEGOTIATED_GROUP_P256
    {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int group = 0;
        int p256[1];

        p256[0] = WOLFSSL_ECC_SECP256R1;
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method),
                    0);
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, p256, 1), WOLFSSL_SUCCESS);

        /* Nothing negotiated yet. */
        ExpectIntEQ(wolfSSL_get_negotiated_group(ssl_c), 0);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        ExpectIntNE((group = wolfSSL_get_negotiated_group(ssl_c)), 0);
        ExpectIntEQ(group, wolfSSL_get_negotiated_group(ssl_s));
        /* OpenSSL names this group secp256r1, not by its NIST name P-256. */
        ExpectStrEQ(wolfSSL_group_to_name(ssl_c, group), "secp256r1");

        /* A cleared object has negotiated nothing again. */
        ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_get_negotiated_group(ssl_c), 0);
        ExpectIntEQ(wolfSSL_get_negotiated_group(ssl_s), 0);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif

#ifdef TEST_NEGOTIATED_GROUP_PSK
    /* A psk_ke handshake exchanges no key share, so there is no group. */
    {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method),
                    0);
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
        wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
        wolfSSL_set_psk_client_callback(ssl_c, test_tls_group_psk_client_cb);
        wolfSSL_set_psk_server_callback(ssl_s, test_tls_group_psk_server_cb);
        ExpectIntEQ(wolfSSL_no_dhe_psk(ssl_c), 0);
        ExpectIntEQ(wolfSSL_no_dhe_psk(ssl_s), 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
        ExpectIntEQ(ssl_c->options.pskNegotiated, 1);
        ExpectIntEQ(wolfSSL_get_negotiated_group(ssl_c), 0);
        ExpectIntEQ(wolfSSL_get_negotiated_group(ssl_s), 0);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif

#ifdef TEST_NEGOTIATED_GROUP_FFDHE
    /* A finite field group is negotiated and named the same way. This block
     * is the only caller in an OPENSSL_EXTRA build with no EC group at all. */
    {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int group = 0;
        int ffdhe[1];

        ffdhe[0] = WOLFSSL_FFDHE_2048;
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method),
                    0);
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, ffdhe, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ((group = wolfSSL_get_negotiated_group(ssl_c)),
            WC_NID_ffdhe2048);
        ExpectIntEQ(group, wolfSSL_get_negotiated_group(ssl_s));
        ExpectStrEQ(wolfSSL_group_to_name(ssl_c, group), "ffdhe2048");

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif

    /* Groups can also be named directly by their IANA code point. */
#ifdef HAVE_ECC
    ExpectStrEQ(wolfSSL_group_to_name(NULL, WOLFSSL_ECC_SECP256R1),
        "secp256r1");
#endif
#ifdef HAVE_CURVE25519
    ExpectStrEQ(wolfSSL_group_to_name(NULL, WOLFSSL_ECC_X25519), "x25519");
#endif
#if !defined(NO_DH) && defined(HAVE_FFDHE_2048)
    ExpectStrEQ(wolfSSL_group_to_name(NULL, WOLFSSL_FFDHE_2048), "ffdhe2048");
    /* ...or by their NID, which RFC 7919 groups have just like curves do. */
    ExpectStrEQ(wolfSSL_group_to_name(NULL, WC_NID_ffdhe2048), "ffdhe2048");
#ifdef HAVE_ECC
    /* But they are not EC curves, so the EC lookups must not resolve them. */
    ExpectNull(wolfSSL_EC_curve_nid2nist(WC_NID_ffdhe2048));
    ExpectIntEQ(wolfSSL_EC_curve_nist2nid("ffdhe2048"), 0);
#endif
#endif
#ifdef HAVE_ECC
    /* A non-curve NID must not name a curve. WOLFSSL_FFDHE_3072 (257) is
     * WC_NID_md4, which is what made this table's NID column ambiguous. */
    ExpectNull(wolfSSL_EC_curve_nid2nist(WC_NID_md4));
#endif
#if defined(WOLFSSL_HAVE_MLKEM) && !defined(WOLFSSL_NO_ML_KEM) && \
    !defined(WOLFSSL_NO_ML_KEM_768)
    /* OpenSSL spells the standalone ML-KEM groups without underscores. */
    ExpectStrEQ(wolfSSL_group_to_name(NULL, WOLFSSL_ML_KEM_768), "MLKEM768");
#endif
#if defined(WOLFSSL_HAVE_MLKEM) && !defined(WOLFSSL_NO_ML_KEM) && \
    defined(WOLFSSL_EXTRA_PQC_HYBRIDS) && !defined(WOLFSSL_NO_ML_KEM_768) && \
    defined(HAVE_CURVE448) && ECC_MIN_KEY_SZ <= 448
    /* An extra hybrid is named from its code point, with or without ECC. */
    ExpectStrEQ(wolfSSL_group_to_name(NULL, WOLFSSL_X448MLKEM768),
        "X448MLKEM768");
#endif
    ExpectNull(wolfSSL_group_to_name(NULL, 9999));

/* wolfSSLv23_client_method() is built under !NO_TLS && !NO_WOLFSSL_CLIENT. */
#if defined(TEST_NEGOTIATED_GROUP_P256) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT)
    /* SSL_CTX_set_tmp_ecdh() seeds ctx->ecdhCurveOID, which InitSSL() copies
     * into the SSL. That is a configured preference, not a negotiated group,
     * so it must not be reported before a handshake has run. */
    {
        WOLFSSL_CTX* ctx_e = NULL;
        WOLFSSL* ssl_e = NULL;
        WOLFSSL_EC_KEY* ecKey = NULL;

        ExpectNotNull(ctx_e = wolfSSL_CTX_new(wolfSSLv23_client_method()));
        ExpectNotNull(ecKey = wolfSSL_EC_KEY_new_by_curve_name(
            WC_NID_X9_62_prime256v1));
        ExpectIntEQ(wolfSSL_SSL_CTX_set_tmp_ecdh(ctx_e, ecKey),
            WOLFSSL_SUCCESS);
        ExpectNotNull(ssl_e = wolfSSL_new(ctx_e));
        ExpectIntEQ(wolfSSL_get_negotiated_group(ssl_e), 0);
        /* SSL_clear() keeps the configured preference. */
        ExpectIntEQ(wolfSSL_clear(ssl_e), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl_e->ecdhCurveOID, ctx_e->ecdhCurveOID);
        ExpectIntEQ(wolfSSL_get_negotiated_group(ssl_e), 0);

        wolfSSL_EC_KEY_free(ecKey);
        wolfSSL_free(ssl_e);
        wolfSSL_CTX_free(ctx_e);
    }
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_RSA) && !defined(NO_CERTS) && !defined(NO_SHA256)
static int test_alert_cb_where[2];
static int test_alert_cb_ret[2];

static void test_alert_info_cb(const WOLFSSL* ssl, int where, int ret)
{
    int idx = (wolfSSL_is_server((WOLFSSL*)ssl) != 0);

    if (where & WOLFSSL_CB_ALERT) {
        test_alert_cb_where[idx] = where;
        test_alert_cb_ret[idx] = ret;
    }
}
#endif

int test_tls_alert_info_cb(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_RSA) && !defined(NO_CERTS) && !defined(NO_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char buf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(test_alert_cb_where, 0, sizeof(test_alert_cb_where));
    XMEMSET(test_alert_cb_ret, 0, sizeof(test_alert_cb_ret));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    wolfSSL_set_info_callback(ssl_c, test_alert_info_cb);
    wolfSSL_set_info_callback(ssl_s, test_alert_info_cb);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Client sends close_notify, server reads it. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntLE(wolfSSL_read(ssl_s, buf, sizeof(buf)), 0);

    /* Both directions report, and the alert is packed the way OpenSSL packs
     * it: (level << 8) | description. */
    ExpectIntEQ(test_alert_cb_where[0], WOLFSSL_CB_WRITE_ALERT);
    ExpectIntEQ(test_alert_cb_ret[0], (alert_warning << 8) | close_notify);
    ExpectIntEQ(test_alert_cb_where[1], WOLFSSL_CB_READ_ALERT);
    ExpectIntEQ(test_alert_cb_ret[1], (alert_warning << 8) | close_notify);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Shutting down a handshake that never completed has to fail and send nothing,
 * the way OpenSSL fails with SSL_R_SHUTDOWN_WHILE_IN_INIT. */
int test_tls_shutdown_in_init(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_RSA) && !defined(NO_CERTS) && !defined(NO_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int len = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfSSLv23_server_method), 0);

    /* Handshake not started. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(test_ctx.s_len, 0);

    /* Handshake in progress. */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT((len = test_ctx.s_len), 0);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_FATAL_ERROR);
    /* No close_notify appended to the ClientHello. */
    ExpectIntEQ(test_ctx.s_len, len);
    /* The refused shutdown must not have failed the handshake either. */
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    /* Refusing must not disable the guard: ssl->error is left alone, so a
     * second call still refuses rather than taking the failed-handshake
     * branch and sending the alert this exists to suppress. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(test_ctx.s_len, len);

#ifdef WOLFSSL_NONBLOCK_OCSP
    /* A pending non-blocking OCSP lookup is an in-flight handshake too.
     * ProcessPeerCerts() resumes off this error, so sending the alert - which
     * overwrites ssl->error - would strand the handshake. */
    if (ssl_c != NULL)
        ssl_c->error = WC_NO_ERR_TRACE(OCSP_WANT_READ);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(test_ctx.s_len, len);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->error, WC_NO_ERR_TRACE(OCSP_WANT_READ));
        ssl_c->error = WC_NO_ERR_TRACE(WANT_READ);
    }
#endif

#ifdef WOLFSSL_CERT_SETUP_CB
    /* A certificate setup callback that asked to be called again leaves the
     * handshake resumable as well. */
    if (ssl_c != NULL)
        ssl_c->error = WOLFSSL_ERROR_WANT_X509_LOOKUP;
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(test_ctx.s_len, len);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->error, WOLFSSL_ERROR_WANT_X509_LOOKUP);
        ssl_c->error = WC_NO_ERR_TRACE(WANT_READ);
    }
#endif

    /* Established connection still shuts down normally. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* With OLD_HELLO_ALLOWED a server awaiting its first ClientHello reads a record
 * whose first byte is neither handshake nor change_cipher_spec as an SSLv2
 * ClientHello, so these records never reach the ContentType check. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(OLD_HELLO_ALLOWED) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_TLS13))
/* Require a server built from `method` to reject `rec` with
 * UNKNOWN_RECORD_TYPE only after putting a fatal unexpected_message alert on
 * the wire. */
static int test_tls_unknown_record_type_case(method_provider method,
    const byte* rec, int recSz)
{
    EXPECT_DECLS;
    /* Cleartext alert the server is expected to emit. */
    const byte unexpectedAlert[] = {
        0x15, 0x03, 0x03, 0x00, 0x02,
        0x02, /* level: fatal */
        0x0a  /* description: unexpected_message (10) */
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
            recSz), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, method), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(UNKNOWN_RECORD_TYPE));
    ExpectIntEQ(test_ctx.c_len, sizeof(unexpectedAlert));
    ExpectBufEQ(test_ctx.c_buff, unexpectedAlert, sizeof(unexpectedAlert));

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && !OLD_HELLO_ALLOWED &&
        * (!NO_TLS12 || TLS13) */

/* An undefined outer record ContentType must be answered with a fatal
 * unexpected_message alert before the connection is torn down (RFC 8446/9846
 * section 5, RFC 5246 section 6).  Covers both rejection sites: the ContentType
 * whitelist in GetRecordHeader(), and the dispatch switch in DoProcessReplyEx()
 * for types the whitelist admits but no TLS connection handles.  The dispatch
 * switch is also reached from removeMsgInnerPadding(), which is not covered
 * here. */
int test_tls_unknown_record_type_alert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(OLD_HELLO_ALLOWED) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_TLS13))
    /* Undefined ContentType 32.  The length must be non-zero, or the zero
     * length check in GetRecordHeader() returns LENGTH_ERROR first. */
    const byte unknownType[] = {
        0x20, 0x03, 0x03, 0x00, 0x01, 0x00
    };
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID)
    /* dtls12_cid (25) passes the ContentType whitelist whenever the CID
     * feature is built, but has no handler on a TLS connection. */
    const byte cidType[] = {
        0x19, 0x03, 0x03, 0x00, 0x01, 0x00
    };
#endif
#ifdef WOLFSSL_DTLS13
    /* ack (26) likewise passes the whitelist but is only handled for
     * DTLS 1.3. */
    const byte ackType[] = {
        0x1a, 0x03, 0x03, 0x00, 0x01, 0x00
    };
#endif
#ifdef WOLFSSL_TLS13
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_ALERT_HISTORY history;
    byte readBuf[64];
#endif

/* Both sites are version independent, so each record runs against every
 * version the build has.  This also keeps the DTLS-only types used wherever
 * they are declared. */
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_tls_unknown_record_type_case(wolfTLSv1_2_server_method,
            unknownType, (int)sizeof(unknownType)), TEST_SUCCESS);
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID)
    ExpectIntEQ(test_tls_unknown_record_type_case(wolfTLSv1_2_server_method,
            cidType, (int)sizeof(cidType)), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(test_tls_unknown_record_type_case(wolfTLSv1_2_server_method,
            ackType, (int)sizeof(ackType)), TEST_SUCCESS);
#endif
#endif /* !WOLFSSL_NO_TLS12 */
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_tls_unknown_record_type_case(wolfTLSv1_3_server_method,
            unknownType, (int)sizeof(unknownType)), TEST_SUCCESS);
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID)
    ExpectIntEQ(test_tls_unknown_record_type_case(wolfTLSv1_3_server_method,
            cidType, (int)sizeof(cidType)), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(test_tls_unknown_record_type_case(wolfTLSv1_3_server_method,
            ackType, (int)sizeof(ackType)), TEST_SUCCESS);
#endif

    /* After a completed TLS 1.3 handshake the alert is encrypted, so it is
     * decoded by letting the peer read it and inspecting its received alert
     * history. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Drop any queued post-handshake traffic (session tickets) so only the
     * crafted record and the resulting alert remain in the buffers. */
    test_memio_clear_buffer(&test_ctx, 1);
    test_memio_clear_buffer(&test_ctx, 0);

    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
            (const char*)unknownType, (int)sizeof(unknownType)), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)),
            WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(UNKNOWN_RECORD_TYPE));

    /* Server consumes the encrypted alert and records it. */
    ExpectIntLE(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 0);
    XMEMSET(&history, 0, sizeof(history));
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &history), WOLFSSL_SUCCESS);
    ExpectIntEQ(history.last_rx.code, unexpected_message);
    ExpectIntEQ(history.last_rx.level, alert_fatal);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif /* WOLFSSL_TLS13 */
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && !OLD_HELLO_ALLOWED &&
        * (!NO_TLS12 || TLS13) */
    return EXPECT_RESULT();
}

int test_tls12_curve_intersection(void) {
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ECC) && \
    defined(HAVE_CURVE25519)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int ret;
    const char* curve_name;
    int test1[] = {WOLFSSL_ECC_SECP256R1};
    int test2[] = {WOLFSSL_ECC_SECP384R1};
    int test3[] = {WOLFSSL_ECC_SECP256R1, WOLFSSL_ECC_SECP384R1};
    int test4[] = {WOLFSSL_ECC_SECP384R1, WOLFSSL_ECC_SECP256R1};
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c,
                    test1, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Fix: Get curve name and compare with string comparison or use curve
     * ID function */
    curve_name = wolfSSL_get_curve_name(ssl_s);
    /* or use appropriate string comparison */
    ExpectStrEQ(curve_name, "SECP256R1");
    curve_name = wolfSSL_get_curve_name(ssl_c);
    ExpectStrEQ(curve_name, "SECP256R1");

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = NULL;
    ssl_s = NULL;
    ctx_c = NULL;
    ctx_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c,
                   test2, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s,
                    test1, 1), WOLFSSL_SUCCESS);
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ret = wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR);

    /* Fix: Use proper constant or define HANDSHAKE_FAILURE */
    ExpectTrue(ret == WC_NO_ERR_TRACE(ECC_CURVE_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = NULL;
    ssl_s = NULL;
    ctx_c = NULL;
    ctx_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c,
                    test3, 2),
                    WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s,
                    test4, 2),
                    WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    curve_name = wolfSSL_get_curve_name(ssl_s);
    ExpectStrEQ(curve_name, "SECP256R1");
    curve_name = wolfSSL_get_curve_name(ssl_c);
    ExpectStrEQ(curve_name, "SECP256R1");

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_tls12_dhe_rsa_pss_sigalg(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_DH) && !defined(NO_RSA) && \
    defined(WC_RSA_PSS) && !defined(NO_SHA256) && defined(HAVE_AESGCM) && \
    !defined(WOLFSSL_HARDEN_TLS) && defined(OPENSSL_EXTRA)
    /* Regression test for S1: SendServerKeyExchange had an inverted guard
     * (#ifndef WC_RSA_PSS) that compiled out the rsa_pss_sa_algo case in the
     * server-side signature self-check for the DHE key exchange path. This
     * test drives a DHE-RSA handshake restricted to RSA-PSS+SHA256 so the
     * server exercises that code path. The bug did not cause the handshake
     * to fail, so we verify by asserting the negotiated sig algorithm. */
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "DHE-RSA-AES128-GCM-SHA256"),
                    WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, "DHE-RSA-AES128-GCM-SHA256"),
                    WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_c, "RSA-PSS+SHA256"), 1);
    ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_s, "RSA-PSS+SHA256"), 1);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(ssl_s->options.sigAlgo, rsa_pss_sa_algo);
    ExpectIntEQ(ssl_c->options.peerSigAlgo, rsa_pss_sa_algo);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_tls12_dhe_renegotiate_larger_prime(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_DH) && !defined(NO_RSA) && !defined(NO_SHA256) && \
    defined(HAVE_AESGCM) && defined(HAVE_ECC) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_FFDHE_2048) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_HARDEN_TLS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte readBuf[16];
    byte p[256];
    byte g[1];
    word32 pSz = (word32)sizeof(p);
    word32 gSz = (word32)sizeof(g);
    int groups[1] = { WOLFSSL_ECC_SECP256R1 };

    ExpectIntEQ(wc_DhCopyNamedKey(WOLFSSL_FFDHE_2048, p, &pSz, g, &gSz, NULL,
        NULL), 0);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "DHE-RSA-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, "DHE-RSA-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    /* No FFDHE offer, so the server sends its own 1024-bit parameters. */
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_GetDhKey_Sz(ssl_c), 1024);

    ExpectIntEQ(wolfSSL_SetTmpDH(ssl_s, p, (int)pSz, g, (int)gSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_GetDhKey_Sz(ssl_c), 2048);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_DH) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(HAVE_AESGCM) && defined(HAVE_ECC) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_FFDHE_2048) && \
    !defined(WOLFSSL_REQUIRE_FFDHE) && !defined(WOLFSSL_OLD_PRIME_CHECK) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_HARDEN_TLS)
#define TEST_TLS12_DHE_REUSE_PRIME_CHECK
/* A reused client has to test the prime of every server it talks to, no matter
 * how the first handshake's parameters were checked. */
static int test_tls12_dhe_reuse_prime(int firstFfdhe)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte p[256];
    byte g[1];
    word32 pSz = (word32)sizeof(p);
    word32 gSz = (word32)sizeof(g);
    int groups[1] = { WOLFSSL_ECC_SECP256R1 };

    ExpectIntEQ(wc_DhCopyNamedKey(WOLFSSL_FFDHE_2048, p, &pSz, g, &gSz, NULL,
        NULL), 0);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "DHE-RSA-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, "DHE-RSA-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    /* No FFDHE offer, so the server sends its own parameters. */
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    if (firstFfdhe) {
        ExpectIntEQ(wolfSSL_SetTmpDH(ssl_s, p, (int)pSz, g, (int)gSz),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
        NULL, wolfTLSv1_2_server_method), 0);

    /* ffdhe2048 p is 2 mod 3, so p - 2 is an odd composite. */
    p[pSz - 1] -= 2;
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "DHE-RSA-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, "DHE-RSA-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetTmpDH(ssl_s, p, (int)pSz, g, (int)gSz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEnableDhKeyTest(ssl_s, 0), WOLFSSL_SUCCESS);
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(DH_CHECK_PUB_E));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

int test_tls12_dhe_reuse_prime_check(void)
{
    EXPECT_DECLS;
#ifdef TEST_TLS12_DHE_REUSE_PRIME_CHECK
    ExpectIntEQ(test_tls12_dhe_reuse_prime(0), TEST_SUCCESS);
    ExpectIntEQ(test_tls12_dhe_reuse_prime(1), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_tls12_ske_sig_param_binding(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_DH) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(HAVE_AESGCM) && \
    !defined(WOLFSSL_HARDEN_TLS) && defined(OPENSSL_EXTRA)
    /* Negative test for the client-side ServerKeyExchange signature-content
     * check in DoServerKeyExchange (classic rsa_sa_algo / PKCS#1 v1.5 path). */
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* msg = NULL;
    int msgSz = 0;
    int i;
    int skeIdx = -1;
    int off = 0;
    int len = 0;
    byte* b = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "DHE-RSA-AES128-GCM-SHA256"),
                    WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, "DHE-RSA-AES128-GCM-SHA256"),
                    WOLFSSL_SUCCESS);

    /* Force the classic RSA PKCS#1 v1.5 signature path (not RSA-PSS). */
    ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_c, "RSA+SHA256"), 1);
    ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_s, "RSA+SHA256"), 1);
    /* Send each handshake message in its own record so the ServerKeyExchange
     * can be located and tampered with individually. */
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_s), 1);

    /* Client sends ClientHello. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server sends ServerHello..ServerKeyExchange..ServerHelloDone. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* Locate the ServerKeyExchange record in the server->client queue. */
    for (i = 0; test_memio_get_message(&test_ctx, 1, &msg, &msgSz, i) == 0;
            i++) {
        if (msgSz > 10 && (byte)msg[0] == handshake &&
                (byte)msg[5] == server_key_exchange) {
            skeIdx = i;
            break;
        }
    }
    ExpectIntGE(skeIdx, 0);

    if (EXPECT_SUCCESS()) {
        /* Layout: record hdr[5] | hs hdr[4] | ServerDHParams. ServerDHParams
         * is dh_p, dh_g, dh_Ys, each opaque<1..2^16-1> (a 2-byte length
         * followed by that many bytes), then the signature. Walk to dh_Ys
         * and corrupt its last byte. */
        b = (byte*)msg;
        /* start of dh_p */
        off = 9;
        len = (b[off] << 8) | b[off + 1]; off += 2 + len;
        /* skip dh_p */
        ExpectIntLT(off + 2, msgSz);
    }
    if (EXPECT_SUCCESS()) {
        /* skip dh_g */
        len = (b[off] << 8) | b[off + 1]; off += 2 + len;
        ExpectIntLT(off + 2, msgSz);
    }
    if (EXPECT_SUCCESS()) {
        /* dh_Ys length */
        len = (b[off] << 8) | b[off + 1]; off += 2;
        ExpectIntGE(len, 1);
        ExpectIntLE(off + len, msgSz);
    }
    if (EXPECT_SUCCESS()) {
        /* corrupt server DH pub value */
        b[off + len - 1] ^= 0x01;
    }

    /* Client consumes the tampered flight. It must notice that
     * the signature no longer matches the parameters and fail. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    /* Confirm the classic PKCS#1 v1.5 path was exercised... */
    ExpectIntEQ(ssl_c->options.peerSigAlgo, rsa_sa_algo);
    /* ...and that the parameter/signature mismatch
     * was the reason for failure. */
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1),
            WC_NO_ERR_TRACE(VERIFY_SIGN_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_tls12_bad_cv_sig_content(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_DH) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(HAVE_AESGCM) && \
    !defined(WOLFSSL_HARDEN_TLS) && defined(OPENSSL_EXTRA) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    /* Negative test for the server-side CertificateVerify signature-content
     * check in DoCertificateVerify (classic rsa_sa_algo / PKCS#1 v1.5 path).
     * That XMEMCMP is the only proof the client holds the private key for the
     * certificate it presented; peerAuthGood is set from havePeerCert whenever
     * ret == 0, so it cannot catch a deleted compare. */
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* msg = NULL;
    int msgSz = 0;
    int i;
    int ckeIdx = -1;
    int off = 0;
    int len = 0;
    byte* b = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* Pin classic safe-prime DH params (no q) so
     * a one-byte change to the client's DH public value still passes
     * the server's range-only public-key check and
     * reaches the CertificateVerify content comparison. */
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                    WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
                    WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_SetTmpDH_file(ssl_s, dhParamFile, WOLFSSL_FILETYPE_PEM),
                    WOLFSSL_SUCCESS);

    /* Client presents an RSA certificate so its CertificateVerify is signed on
     * the classic rsa_sa_algo path. */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "DHE-RSA-AES128-GCM-SHA256"),
                    WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, "DHE-RSA-AES128-GCM-SHA256"),
                    WOLFSSL_SUCCESS);

    /* Force the classic RSA PKCS#1 v1.5 path for the CertificateVerify. */
    ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_c, "RSA+SHA256"), 1);
#ifdef HAVE_ECC
    ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_s, "RSA+SHA256:ECDSA+SHA256"), 1);
#else
    ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_s, "RSA+SHA256"), 1);
#endif
    /* Send each client handshake message in its own record so the
     * ClientKeyExchange can be located and tampered with individually. */
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_c), 1);

    /* Client sends ClientHello. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server sends ServerHello..CertificateRequest..ServerHelloDone. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Client sends Certificate, ClientKeyExchange, CertificateVerify, ... */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* Locate the ClientKeyExchange record in the client->server queue. */
    for (i = 0; test_memio_get_message(&test_ctx, 0, &msg, &msgSz, i) == 0;
            i++) {
        if (msgSz > 11 && (byte)msg[0] == handshake &&
                (byte)msg[5] == client_key_exchange) {
            ckeIdx = i;
            break;
        }
    }
    ExpectIntGE(ckeIdx, 0);

    if (EXPECT_SUCCESS()) {
        /* Layout: record hdr[5] | hs hdr[4] | dh_Yc (opaque<1..2^16-1>: a
         * 2-byte length followed by that many bytes). Corrupt the last byte of
         * the client's DH public value so the server hashes a transcript that
         * differs from the one the client signed in its CertificateVerify. */
        b = (byte*)msg;
        off = 9;
        len = (b[off] << 8) | b[off + 1]; off += 2;
        ExpectIntGE(len, 1);
        ExpectIntLE(off + len, msgSz);
    }
    if (EXPECT_SUCCESS()) {
        /* corrupt client DH pub value */
        b[off + len - 1] ^= 0x01;
    }

    /* Server consumes the client's flight, the CertificateVerify signature no
     * longer matches the transcript and must be rejected. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    /* Confirm the classic PKCS#1 v1.5 path was exercised... */
    ExpectIntEQ(ssl_s->options.peerSigAlgo, rsa_sa_algo);
    /* ...that the client was not accepted as authenticated... */
    ExpectIntEQ(ssl_s->options.peerAuthGood, 0);
    /* ...and that the content mismatch was the reason for failure. */
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1),
            WC_NO_ERR_TRACE(VERIFY_CERT_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_tls13_curve_intersection(void) {
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_ECC) && defined(HAVE_CURVE25519)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* curve_name;
    int test1[] ={WOLFSSL_ECC_SECP256R1};

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c,
                    test1, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    curve_name = wolfSSL_get_curve_name(ssl_s);
    ExpectStrEQ(curve_name, "SECP256R1");
    curve_name = wolfSSL_get_curve_name(ssl_c);
    ExpectStrEQ(curve_name, "SECP256R1");

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


int test_tls_certreq_order(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_AES_256) && defined(WOLFSSL_SHA384) && !defined(NO_RSA) && \
    defined(HAVE_ECC)
    /* This test checks that a certificate request message
     * received before server certificate message is properly detected.
     */
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int i = 0;
    const char* msg = NULL;
    int msgSz = 0;
    int certIdx = 0;
    int certReqIdx = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_s), 1);

    /* start handshake, send first ClientHello */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* send server's flight */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    for (i = 0; test_memio_get_message(&test_ctx, 1, &msg, &msgSz, i) == 0; i++) {
        if (msg[5] == 11) /* cert */
            certIdx = i;
        if (msg[5] == 13) /* certreq */
            certReqIdx = i;
    }
    ExpectIntNE(certIdx, 0);
    ExpectIntNE(certReqIdx, 0);
    ExpectIntEQ(test_memio_move_message(&test_ctx, 1, certReqIdx, certIdx), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), OUT_OF_ORDER_E);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A TLS 1.2 CertificateRequest carrying a supported_signature_algorithms
 * vector whose length is not a multiple of the 2-byte element size must be
 * rejected. We run a real handshake, locate the server's CertificateRequest
 * in the memio queue and make the sig-algs length odd before the client parses
 * it. The vector is shrunk by one byte and the
 * record, handshake and sig-algs length fields are all decremented so the
 * message stays self-consistent (only the sig-algs length parity is wrong).
 * Without the fix the client would silently ignore the odd trailing byte and
 * accept the message; with the fix it is rejected with BUFFER_ERROR. */
int test_tls12_certreq_odd_sigalgs(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* msg = NULL;
    int msgSz = 0;
    int i = 0;
    int certReqIdx = -1;
    int certTypesCnt = 0;
    int sigAlgsLenOff = 0;
    int sigAlgsLen = 0;
    int recAbs = 0;
    int removeAbs = 0;
    word32 val = 0;
    byte* b = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    /* Make the server send a CertificateRequest. */
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    /* Send each handshake message in its own record so the CertificateRequest
     * can be located and tampered with individually. */
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_s), 1);

    /* Client sends ClientHello. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server sends ServerHello..CertificateRequest..ServerHelloDone. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* Locate the CertificateRequest record in the server->client queue. */
    for (i = 0; test_memio_get_message(&test_ctx, 1, &msg, &msgSz, i) == 0;
            i++) {
        if (msgSz > 12 && (byte)msg[5] == certificate_request) {
            certReqIdx = i;
            break;
        }
    }
    ExpectIntGE(certReqIdx, 0);

    if (EXPECT_SUCCESS()) {
        /* Layout: record hdr[5] | hs hdr[4] | certTypesCount[1] | certTypes |
         * sigAlgsLen[2] | certTypes... The sig-algs length is even; shrink the
         * vector by one byte to make it odd while keeping all length fields
         * consistent. */
        certTypesCnt = (byte)msg[9];
        sigAlgsLenOff = 10 + certTypesCnt;
        ExpectIntLT(sigAlgsLenOff + 2, msgSz);
        if (EXPECT_SUCCESS()) {
            sigAlgsLen = ((byte)msg[sigAlgsLenOff] << 8) |
                          (byte)msg[sigAlgsLenOff + 1];
            /* Need at least two pairs so a valid pair remains after shrinking. */
            ExpectIntGE(sigAlgsLen, 2 * HELLO_EXT_SIGALGO_SZ);
        }
        if (EXPECT_SUCCESS()) {
            b = (byte*)msg;
            /* Decrement record length (bytes 3..4). */
            val = ((word32)b[3] << 8) | b[4];
            val--;
            b[3] = (byte)(val >> 8); b[4] = (byte)val;
            /* Decrement handshake length (bytes 6..8). */
            val = ((word32)b[6] << 16) | ((word32)b[7] << 8) | b[8];
            val--;
            b[6] = (byte)(val >> 16); b[7] = (byte)(val >> 8); b[8] = (byte)val;
            /* Decrement sig-algs length, making it odd. */
            val = (word32)sigAlgsLen - 1;
            b[sigAlgsLenOff] = (byte)(val >> 8);
            b[sigAlgsLenOff + 1] = (byte)val;
            /* Drop the last byte of the sig-algs vector from the buffer. */
            recAbs = (int)((const byte*)msg - test_ctx.c_buff);
            removeAbs = recAbs + 12 + certTypesCnt + sigAlgsLen - 1;
            ExpectIntEQ(test_memio_remove_from_buffer(&test_ctx, 1, removeAbs,
                1), 0);
        }
    }

    /* Client must reject the malformed CertificateRequest. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WC_NO_ERR_TRACE(BUFFER_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A signature_algorithms extension too short to hold its list length is
 * rejected. */
int test_tls12_short_sigalgs_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
    const byte hello[] = {
        0x16, 0x03, 0x03, 0x00, 0x33,
        0x01, 0x00, 0x00, 0x2f,
        0x03, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
        0x00, 0x02, 0xc0, 0x2f,
        0x01, 0x00,
        0x00, 0x04,
        0x00, 0x0d, 0x00, 0x00
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)hello,
            sizeof(hello)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(BUFFER_ERROR));

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    !defined(NO_FILESYSTEM)
/* Called when writing. */
static int CsSend(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    (void)ssl;
    (void)buf;
    (void)ctx;

    return sz;
}
/* Called when reading. */
static int CsRecv(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    WOLFSSL_BUFFER_INFO* msg = (WOLFSSL_BUFFER_INFO*)ctx;
    int len = (int)msg->length;

    (void)ssl;
    (void)sz;

    /* Pass back as much of message as will fit in buffer. */
    if (len > sz)
        len = sz;
    XMEMCPY(buf, msg->buffer, len);
    /* Move over returned data. */
    msg->buffer += len;
    msg->length -= len;

    /* Amount actually copied. */
    return len;
}
#endif

int test_tls12_bad_cv_sig_alg(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    !defined(NO_FILESYSTEM)
    byte clientMsgs[] = {
        /* Client Hello */
        0x16, 0x03, 0x03, 0x00, 0xe7,
        0x01, 0x00, 0x00, 0xe3, 0x03, 0x03, 0x65, 0x27,
        0x41, 0xdf, 0xd9, 0x17, 0xdb, 0x02, 0x5c, 0x2e,
        0xf8, 0x4b, 0x77, 0x86, 0x5a, 0x20, 0x57, 0x7f,
        0xc0, 0xe7, 0xef, 0x8f, 0x56, 0xef, 0xfa, 0x71,
        0x36, 0xec, 0x55, 0x1d, 0x4e, 0xa2, 0x00, 0x00,
        0x64, 0xc0, 0x2c, 0xc0, 0x2b, 0xc0, 0x30, 0xc0,
        0x2f, 0x00, 0x9f, 0x00, 0x9e, 0x00, 0xab, 0x00,
        0x34, 0x00, 0xa7, 0x00, 0xaa, 0xcc, 0xa9, 0xcc,
        0xa8, 0xcc, 0xaa, 0xc0, 0x27, 0xc0, 0x23, 0xc0,
        0x28, 0xc0, 0x24, 0xc0, 0x0a, 0xc0, 0x09, 0xc0,
        0x07, 0xc0, 0x14, 0xc0, 0x13, 0xc0, 0x11, 0xc0,
        0xac, 0xc0, 0xae, 0xc0, 0xaf, 0x00, 0x6b, 0x00,
        0x67, 0x00, 0x39, 0x00, 0x33, 0xcc, 0x14, 0xcc,
        0x13, 0xcc, 0x15, 0xc0, 0x06, 0x00, 0xb3, 0x00,
        0xb2, 0xc0, 0xa6, 0xc0, 0xa7, 0xcc, 0xab, 0xcc,
        0xac, 0xcc, 0xad, 0xc0, 0x37, 0xd0, 0x01, 0x00,
        0xb5, 0xc0, 0x3a, 0x00, 0xb4, 0x00, 0x45, 0x00,
        0x88, 0x00, 0xbe, 0x00, 0xc4, 0x01, 0x00, 0x00,
        0x56, 0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06,
        0x03, 0x05, 0x03, 0x04, 0x03, 0x08, 0x07, 0x08,
        0x08, 0x08, 0x06, 0x08, 0x0b, 0x08, 0x05, 0x08,
        0x0a, 0x08, 0x04, 0x08, 0x09, 0x06, 0x01, 0x05,
        0x01, 0x04, 0x01, 0x03, 0x01, 0x00, 0x0b, 0x00,
        0x02, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x1c, 0x00,
        0x1a, 0x00, 0x19, 0x00, 0x1c, 0x00, 0x18, 0x00,
        0x1b, 0x00, 0x1e, 0x00, 0x17, 0x00, 0x16, 0x00,
        0x1a, 0x00, 0x1d, 0x00, 0x15, 0x00, 0x14, 0x01,
        0x01, 0x01, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00,
        0x23, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00,
        /* Certificate */
        0x16, 0x03, 0x03, 0x05, 0x2b,
        0x0b, 0x00, 0x05, 0x27, 0x00, 0x05, 0x24, 0x00,
        0x05, 0x21, 0x30, 0x82, 0x05, 0x1d, 0x30, 0x82,
        0x04, 0x05, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02,
        0x14, 0x4f, 0x0d, 0x8c, 0xc5, 0xfa, 0xee, 0xa2,
        0x9b, 0xb7, 0x35, 0x9e, 0xe9, 0x4a, 0x17, 0x99,
        0xf0, 0xcc, 0x23, 0xf2, 0xec, 0x30, 0x0d, 0x06,
        0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01,
        0x01, 0x0b, 0x05, 0x00, 0x30, 0x81, 0x9e, 0x31,
        0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06,
        0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30, 0x0e,
        0x06, 0x03, 0x55, 0x04, 0x08, 0x0c, 0x07, 0x4d,
        0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31, 0x10,
        0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07, 0x0c,
        0x07, 0x42, 0x6f, 0x7a, 0x65, 0x6d, 0x61, 0x6e,
        0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04,
        0x0a, 0x0c, 0x0c, 0x77, 0x6f, 0x6c, 0x66, 0x53,
        0x53, 0x4c, 0x5f, 0x32, 0x30, 0x34, 0x38, 0x31,
        0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x0b,
        0x0c, 0x10, 0x50, 0x72, 0x6f, 0x67, 0x72, 0x61,
        0x6d, 0x6d, 0x69, 0x6e, 0x67, 0x2d, 0x32, 0x30,
        0x34, 0x38, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03,
        0x55, 0x04, 0x03, 0x0c, 0x0f, 0x77, 0x77, 0x77,
        0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73, 0x6c,
        0x2e, 0x63, 0x6f, 0x6d, 0x31, 0x1f, 0x30, 0x1d,
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
        0x01, 0x09, 0x01, 0x16, 0x10, 0x69, 0x6e, 0x66,
        0x6f, 0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73,
        0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x30, 0x1e, 0x17,
        0x0d, 0x32, 0x34, 0x31, 0x32, 0x31, 0x38, 0x32,
        0x31, 0x32, 0x35, 0x32, 0x39, 0x5a, 0x17, 0x0d,
        0x32, 0x37, 0x30, 0x39, 0x31, 0x34, 0x32, 0x31,
        0x32, 0x35, 0x32, 0x39, 0x5a, 0x30, 0x81, 0x9e,
        0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04,
        0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30,
        0x0e, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c, 0x07,
        0x4d, 0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31,
        0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07,
        0x0c, 0x07, 0x42, 0x6f, 0x7a, 0x65, 0x6d, 0x61,
        0x6e, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55,
        0x04, 0x0a, 0x0c, 0x0c, 0x77, 0x6f, 0x6c, 0x66,
        0x53, 0x53, 0x4c, 0x5f, 0x32, 0x30, 0x34, 0x38,
        0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04,
        0x0b, 0x0c, 0x10, 0x50, 0x72, 0x6f, 0x67, 0x72,
        0x61, 0x6d, 0x6d, 0x69, 0x6e, 0x67, 0x2d, 0x32,
        0x30, 0x34, 0x38, 0x31, 0x18, 0x30, 0x16, 0x06,
        0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x77, 0x77,
        0x77, 0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73,
        0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x31, 0x1f, 0x30,
        0x1d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x09, 0x01, 0x16, 0x10, 0x69, 0x6e,
        0x66, 0x6f, 0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73,
        0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x30, 0x82,
        0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86,
        0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
        0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82,
        0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xc3,
        0x03, 0xd1, 0x2b, 0xfe, 0x39, 0xa4, 0x32, 0x45,
        0x3b, 0x53, 0xc8, 0x84, 0x2b, 0x2a, 0x7c, 0x74,
        0x9a, 0xbd, 0xaa, 0x2a, 0x52, 0x07, 0x47, 0xd6,
        0xa6, 0x36, 0xb2, 0x07, 0x32, 0x8e, 0xd0, 0xba,
        0x69, 0x7b, 0xc6, 0xc3, 0x44, 0x9e, 0xd4, 0x81,
        0x48, 0xfd, 0x2d, 0x68, 0xa2, 0x8b, 0x67, 0xbb,
        0xa1, 0x75, 0xc8, 0x36, 0x2c, 0x4a, 0xd2, 0x1b,
        0xf7, 0x8b, 0xba, 0xcf, 0x0d, 0xf9, 0xef, 0xec,
        0xf1, 0x81, 0x1e, 0x7b, 0x9b, 0x03, 0x47, 0x9a,
        0xbf, 0x65, 0xcc, 0x7f, 0x65, 0x24, 0x69, 0xa6,
        0xe8, 0x14, 0x89, 0x5b, 0xe4, 0x34, 0xf7, 0xc5,
        0xb0, 0x14, 0x93, 0xf5, 0x67, 0x7b, 0x3a, 0x7a,
        0x78, 0xe1, 0x01, 0x56, 0x56, 0x91, 0xa6, 0x13,
        0x42, 0x8d, 0xd2, 0x3c, 0x40, 0x9c, 0x4c, 0xef,
        0xd1, 0x86, 0xdf, 0x37, 0x51, 0x1b, 0x0c, 0xa1,
        0x3b, 0xf5, 0xf1, 0xa3, 0x4a, 0x35, 0xe4, 0xe1,
        0xce, 0x96, 0xdf, 0x1b, 0x7e, 0xbf, 0x4e, 0x97,
        0xd0, 0x10, 0xe8, 0xa8, 0x08, 0x30, 0x81, 0xaf,
        0x20, 0x0b, 0x43, 0x14, 0xc5, 0x74, 0x67, 0xb4,
        0x32, 0x82, 0x6f, 0x8d, 0x86, 0xc2, 0x88, 0x40,
        0x99, 0x36, 0x83, 0xba, 0x1e, 0x40, 0x72, 0x22,
        0x17, 0xd7, 0x52, 0x65, 0x24, 0x73, 0xb0, 0xce,
        0xef, 0x19, 0xcd, 0xae, 0xff, 0x78, 0x6c, 0x7b,
        0xc0, 0x12, 0x03, 0xd4, 0x4e, 0x72, 0x0d, 0x50,
        0x6d, 0x3b, 0xa3, 0x3b, 0xa3, 0x99, 0x5e, 0x9d,
        0xc8, 0xd9, 0x0c, 0x85, 0xb3, 0xd9, 0x8a, 0xd9,
        0x54, 0x26, 0xdb, 0x6d, 0xfa, 0xac, 0xbb, 0xff,
        0x25, 0x4c, 0xc4, 0xd1, 0x79, 0xf4, 0x71, 0xd3,
        0x86, 0x40, 0x18, 0x13, 0xb0, 0x63, 0xb5, 0x72,
        0x4e, 0x30, 0xc4, 0x97, 0x84, 0x86, 0x2d, 0x56,
        0x2f, 0xd7, 0x15, 0xf7, 0x7f, 0xc0, 0xae, 0xf5,
        0xfc, 0x5b, 0xe5, 0xfb, 0xa1, 0xba, 0xd3, 0x02,
        0x03, 0x01, 0x00, 0x01, 0xa3, 0x82, 0x01, 0x4f,
        0x30, 0x82, 0x01, 0x4b, 0x30, 0x1d, 0x06, 0x03,
        0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x33,
        0xd8, 0x45, 0x66, 0xd7, 0x68, 0x87, 0x18, 0x7e,
        0x54, 0x0d, 0x70, 0x27, 0x91, 0xc7, 0x26, 0xd7,
        0x85, 0x65, 0xc0, 0x30, 0x81, 0xde, 0x06, 0x03,
        0x55, 0x1d, 0x23, 0x04, 0x81, 0xd6, 0x30, 0x81,
        0xd3, 0x80, 0x14, 0x33, 0xd8, 0x45, 0x66, 0xd7,
        0x68, 0x87, 0x18, 0x7e, 0x54, 0x0d, 0x70, 0x27,
        0x91, 0xc7, 0x26, 0xd7, 0x85, 0x65, 0xc0, 0xa1,
        0x81, 0xa4, 0xa4, 0x81, 0xa1, 0x30, 0x81, 0x9e,
        0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04,
        0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x10, 0x30,
        0x0e, 0x06, 0x03, 0x55, 0x04, 0x08, 0x0c, 0x07,
        0x4d, 0x6f, 0x6e, 0x74, 0x61, 0x6e, 0x61, 0x31,
        0x10, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x07,
        0x0c, 0x07, 0x42, 0x6f, 0x7a, 0x65, 0x6d, 0x61,
        0x6e, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55,
        0x04, 0x0a, 0x0c, 0x0c, 0x77, 0x6f, 0x6c, 0x66,
        0x53, 0x53, 0x4c, 0x5f, 0x32, 0x30, 0x34, 0x38,
        0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04,
        0x0b, 0x0c, 0x10, 0x50, 0x72, 0x6f, 0x67, 0x72,
        0x61, 0x6d, 0x6d, 0x69, 0x6e, 0x67, 0x2d, 0x32,
        0x30, 0x34, 0x38, 0x31, 0x18, 0x30, 0x16, 0x06,
        0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x77, 0x77,
        0x77, 0x2e, 0x77, 0x6f, 0x6c, 0x66, 0x73, 0x73,
        0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x31, 0x1f, 0x30,
        0x1d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x09, 0x01, 0x16, 0x10, 0x69, 0x6e,
        0x66, 0x6f, 0x40, 0x77, 0x6f, 0x6c, 0x66, 0x73,
        0x73, 0x6c, 0x2e, 0x63, 0x6f, 0x6d, 0x82, 0x14,
        0x4f, 0x0d, 0x8c, 0xc5, 0xfa, 0xee, 0xa2, 0x9b,
        0xb7, 0x35, 0x9e, 0xe9, 0x4a, 0x17, 0x99, 0xf0,
        0xcc, 0x23, 0xf2, 0xec, 0x30, 0x0c, 0x06, 0x03,
        0x55, 0x1d, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01,
        0x01, 0xff, 0x30, 0x1c, 0x06, 0x03, 0x55, 0x1d,
        0x11, 0x04, 0x15, 0x30, 0x13, 0x82, 0x0b, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63,
        0x6f, 0x6d, 0x87, 0x04, 0x7f, 0x00, 0x00, 0x01,
        0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04,
        0x16, 0x30, 0x14, 0x06, 0x08, 0x2b, 0x06, 0x01,
        0x05, 0x05, 0x07, 0x03, 0x01, 0x06, 0x08, 0x2b,
        0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02, 0x30,
        0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
        0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82,
        0x01, 0x01, 0x00, 0x46, 0xab, 0xe4, 0x6d, 0xae,
        0x49, 0x5b, 0x6a, 0x0b, 0xa9, 0x87, 0xe1, 0x95,
        0x32, 0xa6, 0xd7, 0xae, 0xde, 0x28, 0xdc, 0xc7,
        0x99, 0x68, 0xe2, 0x5f, 0xc9, 0x5a, 0x4c, 0x64,
        0xb8, 0xf5, 0x28, 0x42, 0x5a, 0xe8, 0x5c, 0x59,
        0x32, 0xfe, 0xd0, 0x1f, 0x0b, 0x55, 0x89, 0xdb,
        0x67, 0xe7, 0x78, 0xf3, 0x70, 0xcf, 0x18, 0x51,
        0x57, 0x8b, 0xf3, 0x2b, 0xa4, 0x66, 0x0b, 0xf6,
        0x03, 0x6e, 0x11, 0xac, 0x83, 0x52, 0x16, 0x7e,
        0xa2, 0x7c, 0x36, 0x77, 0xf6, 0xbb, 0x13, 0x19,
        0x40, 0x2c, 0xb8, 0x8c, 0xca, 0xd6, 0x7e, 0x79,
        0x7d, 0xf4, 0x14, 0x8d, 0xb5, 0xa4, 0x09, 0xf6,
        0x2d, 0x4c, 0xe7, 0xf9, 0xb8, 0x25, 0x41, 0x15,
        0x78, 0xf4, 0xca, 0x80, 0x41, 0xea, 0x3a, 0x05,
        0x08, 0xf6, 0xb5, 0x5b, 0xa1, 0x3b, 0x5b, 0x48,
        0xa8, 0x4b, 0x8c, 0x19, 0x8d, 0x6c, 0x87, 0x31,
        0x76, 0x74, 0x02, 0x16, 0x8b, 0xdd, 0x7f, 0xd1,
        0x11, 0x62, 0x27, 0x42, 0x39, 0xe0, 0x9a, 0x63,
        0x26, 0x31, 0x19, 0xce, 0x3d, 0x41, 0xd5, 0x24,
        0x47, 0x32, 0x0f, 0x76, 0xd6, 0x41, 0x37, 0x44,
        0xad, 0x73, 0xf1, 0xb8, 0xec, 0x2b, 0x6e, 0x9c,
        0x4f, 0x84, 0xc4, 0x4e, 0xd7, 0x92, 0x10, 0x7e,
        0x23, 0x32, 0xa0, 0x75, 0x6a, 0xe7, 0xfe, 0x55,
        0x95, 0x9f, 0x0a, 0xad, 0xdf, 0xf9, 0x2a, 0xa2,
        0x1a, 0x59, 0xd5, 0x82, 0x63, 0xd6, 0x5d, 0x7d,
        0x79, 0xf4, 0xa7, 0x2d, 0xdc, 0x8c, 0x04, 0xcd,
        0x98, 0xb0, 0x42, 0x0e, 0x84, 0xfa, 0x86, 0x50,
        0x10, 0x61, 0xac, 0x73, 0xcd, 0x79, 0x45, 0x30,
        0xe8, 0x42, 0xa1, 0x6a, 0xf6, 0x77, 0x55, 0xec,
        0x07, 0xdb, 0x52, 0x29, 0xca, 0x7a, 0xc8, 0xa2,
        0xda, 0xe9, 0xf5, 0x98, 0x33, 0x6a, 0xe8, 0xbc,
        0x89, 0xed, 0x01, 0xe2, 0xfe, 0x44, 0x86, 0x86,
        0x80, 0x39, 0xec,
        /* ClientKeyExchange */
        0x16, 0x03, 0x03, 0x00, 0x46,
        0x10, 0x00, 0x00, 0x42, 0x41, 0x04, 0xc5, 0xb9,
        0x0f, 0xbc, 0x84, 0xe6, 0x0c, 0x02, 0xa6, 0x8d,
        0x34, 0xa6, 0x3e, 0x1e, 0xb7, 0x88, 0xb8, 0x68,
        0x29, 0x2b, 0x85, 0x67, 0xe2, 0x62, 0x4d, 0xd9,
        0xa4, 0x38, 0xb3, 0xec, 0x33, 0xa1, 0xe5, 0xe1,
        0xae, 0xe9, 0x07, 0xd1, 0xea, 0x1b, 0xec, 0xa6,
        0xaf, 0x1f, 0x80, 0x87, 0x7c, 0x53, 0x80, 0x04,
        0xee, 0x20, 0xeb, 0x64, 0x0d, 0xa0, 0xf7, 0x62,
        0xb1, 0xcc, 0x73, 0x97, 0xf5, 0x80,
        /* CertificateVerify */
        0x16, 0x03, 0x03, 0x01, 0x08,
        /*                            0x04 - sha256, changed to 0x02 - sha1 */
        0x0f, 0x00, 0x01, 0x04, 0x08, 0x02, 0x01, 0x00,
        0x8b, 0x09, 0xa4, 0x58, 0x8d, 0x68, 0xd9, 0xc9,
        0xef, 0xe9, 0xa5, 0x98, 0x7f, 0xa3, 0xa9, 0x7b,
        0x56, 0xf7, 0xaa, 0x5f, 0x8f, 0x47, 0x7f, 0xd0,
        0x7b, 0xcf, 0x4f, 0x84, 0xe1, 0xa9, 0x0e, 0xa8,
        0x83, 0x19, 0xd8, 0xb3, 0x97, 0x23, 0x98, 0xc5,
        0x2b, 0x56, 0x82, 0x66, 0x94, 0xcc, 0xd7, 0x23,
        0xe6, 0x6e, 0x60, 0x83, 0x78, 0xfb, 0xaf, 0x8e,
        0x8b, 0xae, 0x1f, 0x3c, 0x34, 0x96, 0x3b, 0xd5,
        0x8d, 0x1e, 0xaf, 0x98, 0x1d, 0x27, 0x86, 0x97,
        0x42, 0xd4, 0xfc, 0x62, 0xbc, 0x43, 0x94, 0x98,
        0x19, 0x26, 0x87, 0xb0, 0x8c, 0xb5, 0x22, 0xa7,
        0x6a, 0x5e, 0x56, 0x73, 0x0a, 0x75, 0xc9, 0xb9,
        0x0e, 0xf7, 0x49, 0x4f, 0xa2, 0x0f, 0xfb, 0xdf,
        0x3e, 0xe4, 0xc8, 0x31, 0x26, 0xc5, 0x5c, 0x83,
        0x9f, 0x13, 0xcb, 0x4c, 0xdc, 0x21, 0xe6, 0x24,
        0x2d, 0xd3, 0xe8, 0x18, 0x04, 0xaf, 0x5c, 0x42,
        0x03, 0xa3, 0x0a, 0xb5, 0xfc, 0xb9, 0xbc, 0x8e,
        0xd3, 0xe0, 0x78, 0xdc, 0xef, 0xb9, 0x91, 0x9f,
        0x5b, 0xdc, 0xe3, 0x84, 0xd2, 0xca, 0x32, 0x33,
        0x00, 0x7c, 0x13, 0xd3, 0x2d, 0x85, 0x65, 0x00,
        0xc0, 0xb0, 0xde, 0x85, 0x37, 0x38, 0x18, 0xd2,
        0x81, 0xd4, 0x35, 0xeb, 0xf1, 0xfb, 0x9f, 0x6c,
        0x96, 0x95, 0xf5, 0xaa, 0xfd, 0x22, 0xca, 0x20,
        0xfd, 0x3b, 0xa9, 0xa7, 0xb6, 0x5a, 0x26, 0x02,
        0xb6, 0x0e, 0xdd, 0xaa, 0x0f, 0xa8, 0x96, 0x18,
        0xaa, 0xb1, 0x79, 0x9c, 0x17, 0xb0, 0x7e, 0xa7,
        0x4f, 0xc0, 0x98, 0x27, 0xbe, 0xac, 0x00, 0xda,
        0x3b, 0x2e, 0xd4, 0x11, 0x41, 0x54, 0x34, 0x53,
        0x5f, 0xc5, 0xcd, 0x72, 0xd7, 0x36, 0x04, 0xe1,
        0x7f, 0xcf, 0x1e, 0x01, 0x97, 0xec, 0xeb, 0xad,
        0x1c, 0xc6, 0x7f, 0x2d, 0x8c, 0x68, 0x29, 0xd1,
        0x93, 0x47, 0x59, 0xc0, 0xe2, 0x4a, 0x36, 0x6c
    };
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_BUFFER_INFO msg;

    /* Set up wolfSSL context. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
        CERT_FILETYPE));
    if (EXPECT_SUCCESS()) {
        wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
    }
    /* Read from 'msg'. */
    wolfSSL_SetIORecv(ctx, CsRecv);
    /* No where to send to - dummy sender. */
    wolfSSL_SetIOSend(ctx, CsSend);

    ExpectNotNull(ssl = wolfSSL_new(ctx));
    msg.buffer = clientMsgs;
    msg.length = (unsigned int)sizeof(clientMsgs);
    if (EXPECT_SUCCESS()) {
        wolfSSL_SetIOReadCtx(ssl, &msg);
    }
    /* Read all message  include CertificateVerify with invalid signature
     * algorithm. */
    ExpectIntEQ(wolfSSL_accept(ssl), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    /* Expect an invalid parameter error. */
    ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR), -425);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_tls12_no_null_compression(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
    /* ClientHello with compression list missing the required null method (RFC
     * 5246 7.4.1.2: the list MUST include the null compression method). */
    const byte badClientHello[] = {
        /* record header */
        0x16, 0x03, 0x03, 0x00, 0x2d,
        /* handshake header: ClientHello, length 41 */
        0x01, 0x00, 0x00, 0x29,
        /* client version: TLS 1.2 */
        0x03, 0x03,
        /* random: 32 bytes */
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        /* session id length: 0 */
        0x00,
        /* cipher suites length: 2, TLS_RSA_WITH_AES_128_CBC_SHA */
        0x00, 0x02, 0x00, 0x2f,
        /* compression methods: 1 entry, ZLIB only (null is absent) */
        0x01, 0xdd,
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)badClientHello, sizeof(badClientHello)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(COMPRESSION_ERROR));
#ifdef WOLFSSL_EXTRA_ALERTS
    {
        const byte illegalParamAlert[] = {
            0x15,             /* alert content type */
            0x03, 0x03,       /* version: TLS 1.2 */
            0x00, 0x02,       /* length: 2 */
            0x02,             /* level: fatal */
            0x2f,             /* description: illegal_parameter (47) */
        };
        ExpectIntEQ(test_ctx.c_len, (int)sizeof(illegalParamAlert));
        ExpectBufEQ(test_ctx.c_buff, illegalParamAlert,
                sizeof(illegalParamAlert));
    }
#endif
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* RFC 8422 Section 5.1.2: a client that sends an ec_point_formats extension
 * omitting the uncompressed (0) format while negotiating an ECC suite must be
 * rejected by the server with a fatal illegal_parameter alert. This drives a
 * real handshake all the way through DoClientHello so the abort path (not just
 * the parse-time detection) is exercised.
 *
 * Rather than hand-craft a ClientHello (which would pin the cipher suite, named
 * group and exact byte offsets, making the test fragile as extension handling
 * evolves), the client builds its own ClientHello and we only suppress the
 * uncompressed point format: TLSX_PopulateExtensions() adds the default
 * uncompressed format only when no ec_point_formats extension already exists,
 * so pre-seeding the client with a compressed-only list makes it advertise
 * exactly that. The curve is negotiated normally, so the test is independent of
 * which named groups are enabled. */
int test_tls12_ec_point_formats_no_uncompressed(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12) \
    && defined(HAVE_ECC) && defined(HAVE_SUPPORTED_CURVES) \
    && defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
    /* Pin an ECDHE (ECC) suite so the server negotiates an ECC key exchange;
     * gating on the BUILD_ macro skips the test in builds where the suite is
     * unavailable (e.g. --disable-aescbc) instead of failing with
     * MATCH_SUITE_ERROR. */
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "ECDHE-RSA-AES128-SHA"),
            WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, "ECDHE-RSA-AES128-SHA"),
            WOLFSSL_SUCCESS);
    /* Make the client advertise only the compressed point format (1 ==
     * ansiX962_compressed_prime), i.e. omit the uncompressed (0) format. */
    ExpectIntEQ(wolfssl_local_TLSX_UsePointFormat(&ssl_c->extensions, 1,
            ssl_c->heap), WOLFSSL_SUCCESS);
    /* The server must reject the handshake with a fatal illegal_parameter
     * alert (surfaced as INVALID_PARAMETER), not complete it. */
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(INVALID_PARAMETER));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* RFC 7507: a server that supports a version higher than the one offered by the
 * client MUST abort with a fatal inappropriate_fallback alert when the client
 * includes TLS_FALLBACK_SCSV (0x5600) in its cipher list.  This enforcement is
 * always compiled in, so it must hold in the default build.
 *
 * The ClientHello below offers TLS 1.2 with TLS_FALLBACK_SCSV present, against a
 * downgrade-capable server whose maximum is TLS 1.3 - i.e. a genuine downgrade.
 * The server must reject it with VERSION_ERROR and send inappropriate_fallback.
 */
int test_tls_fallback_scsv(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_TLS13)
    const byte clientHello[] = {
        /* record header: handshake, TLS 1.2, length 47 */
        0x16, 0x03, 0x03, 0x00, 0x2f,
        /* handshake header: ClientHello, length 43 */
        0x01, 0x00, 0x00, 0x2b,
        /* client version: TLS 1.2 (lower than the server's TLS 1.3 max) */
        0x03, 0x03,
        /* random: 32 bytes */
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        /* session id length: 0 */
        0x00,
        /* cipher suites length: 4 */
        0x00, 0x04,
        /* TLS_FALLBACK_SCSV, TLS_RSA_WITH_AES_128_CBC_SHA */
        0x56, 0x00, 0x00, 0x2f,
        /* compression methods: 1 entry, null */
        0x01, 0x00,
    };
    /* Expected fatal inappropriate_fallback (86) alert on the wire. */
    const byte fallbackAlert[] = {
        0x15,             /* alert content type */
        0x03, 0x03,       /* version: TLS 1.2 */
        0x00, 0x02,       /* length: 2 */
        0x02,             /* level: fatal */
        0x56,             /* description: inappropriate_fallback (86) */
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)clientHello, sizeof(clientHello)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    /* The first record on the wire must be the inappropriate_fallback alert.
     * The accept state machine then also queues a generic protocol_version
     * alert for the VERSION_ERROR, which RFC 7507 permits. */
    ExpectIntGE(test_ctx.c_len, (int)sizeof(fallbackAlert));
    ExpectBufEQ(test_ctx.c_buff, fallbackAlert, sizeof(fallbackAlert));

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* RFC 8422 Section 5.1.2 ties the missing-uncompressed-format abort to the
 * server actually negotiating an ECC cipher suite. A client that omits the
 * uncompressed point format but negotiates a NON-ECC suite (here DHE_RSA) must
 * NOT be rejected - the handshake completes. This is the complement of
 * test_tls12_ec_point_formats_no_uncompressed and guards against regressing
 * back to an advertised-groups (parse-time) abort.
 *
 * As in that test the client builds a real ClientHello and we only suppress the
 * uncompressed point format (see the comment there); the suite is pinned to a
 * DHE (non-ECC) suite. */
int test_tls12_ec_point_formats_no_uncompressed_non_ecc(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12) \
    && defined(HAVE_SUPPORTED_CURVES) && !defined(NO_DH) && defined(HAVE_FFDHE) \
    && !defined(NO_RSA) && defined(BUILD_TLS_DHE_RSA_WITH_AES_128_CBC_SHA)
    /* The negotiated suite must be non-ECC for the missing format to be
     * irrelevant. RFC 9325 / WOLFSSL_HARDEN_TLS disables all TLS_DHE_* suites
     * (NO_TLS_DH); gating on the BUILD_ macro skips the test there rather than
     * failing with MATCH_SUITE_ERROR. */
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "DHE-RSA-AES128-SHA"),
            WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, "DHE-RSA-AES128-SHA"),
            WOLFSSL_SUCCESS);
    /* Make the client advertise only the compressed point format (1 ==
     * ansiX962_compressed_prime), i.e. omit the uncompressed (0) format. */
    ExpectIntEQ(wolfssl_local_TLSX_UsePointFormat(&ssl_c->extensions, 1,
            ssl_c->heap), WOLFSSL_SUCCESS);
    /* The handshake must complete: the missing uncompressed format is
     * irrelevant for a non-ECC (DHE) suite. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Sanity: the server really did observe a point-format list without the
     * uncompressed format, yet proceeded. */
    ExpectIntEQ(ssl_s->options.peerNoUncompPF, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* DTLS counterpart of test_tls_fallback_scsv, exercising the DTLS branch of the
 * fallback-SCSV check.  DTLS version minors decrease as the version increases
 * (DTLS 1.0=0xff, 1.2=0xfd, 1.3=0xfc), so the downgrade comparison is inverted.
 *
 * The ClientHello offers DTLS 1.2 with TLS_FALLBACK_SCSV present, against a
 * downgrade-capable server whose maximum is DTLS 1.3 - i.e. a genuine
 * downgrade.  dtlsStateful is forced on so DoClientHello skips the stateless
 * cookie exchange (HelloVerifyRequest) and reaches the cipher-suite parsing.
 */
int test_dtls_fallback_scsv(void)
{
    EXPECT_DECLS;
/* The fallback is to DTLS 1.2, so the server needs that version to downgrade
 * to for the alert to be the one under test. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS13) && \
    !defined(WOLFSSL_NO_TLS12)
    const byte clientHello[] = {
        /* DTLS record header: handshake, DTLS 1.2, epoch 0, seq 0, length 56 */
        0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x38,
        /* DTLS handshake header: ClientHello, length 44, msg_seq 0,
         * fragment_offset 0, fragment_length 44 */
        0x01, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x2c,
        /* client version: DTLS 1.2 (lower than the server's DTLS 1.3 max) */
        0xfe, 0xfd,
        /* random: 32 bytes */
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        /* session id length: 0 */
        0x00,
        /* cookie length: 0 */
        0x00,
        /* cipher suites length: 4 */
        0x00, 0x04,
        /* TLS_FALLBACK_SCSV, TLS_RSA_WITH_AES_128_CBC_SHA */
        0x56, 0x00, 0x00, 0x2f,
        /* compression methods: 1 entry, null */
        0x01, 0x00,
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)clientHello, sizeof(clientHello)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfDTLS_server_method), 0);
    /* Skip the stateless cookie exchange so the suites are parsed directly. */
    if (ssl_s != NULL)
        ssl_s->options.dtlsStateful = 1;
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    /* The first record on the wire must be a fatal inappropriate_fallback alert.
     * Check by offset to stay robust against the DTLS epoch/sequence bytes. */
    ExpectIntGE(test_ctx.c_len, 15);
    ExpectIntEQ((byte)test_ctx.c_buff[0], 0x15);   /* alert content type */
    ExpectIntEQ((byte)test_ctx.c_buff[1], 0xfe);   /* DTLS 1.2 */
    ExpectIntEQ((byte)test_ctx.c_buff[2], 0xfd);
    ExpectIntEQ((byte)test_ctx.c_buff[11], 0x00);  /* record length: 2 */
    ExpectIntEQ((byte)test_ctx.c_buff[12], 0x02);
    ExpectIntEQ((byte)test_ctx.c_buff[13], 0x02);  /* level: fatal */
    ExpectIntEQ((byte)test_ctx.c_buff[14], 0x56);  /* inappropriate_fallback */

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* DTLS negative control mirroring test_tls_fallback_scsv_no_downgrade, guarding
 * the inverted DTLS comparison (maxMinor < pv.minor).  A DTLS 1.2 ClientHello
 * carrying TLS_FALLBACK_SCSV against a DTLS 1.2-max server offers the server's
 * highest supported version - not a downgrade - so RFC 7507 requires the
 * handshake to proceed (no inappropriate_fallback).  An inverted-operator or
 * off-by-one regression on the DTLS branch would wrongly reject this.
 */
int test_dtls_fallback_scsv_no_downgrade(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12)
    /* DTLS 1.2 ClientHello with TLS_FALLBACK_SCSV against a DTLS 1.2 server,
     * i.e. the client offers the server's maximum version - not a downgrade. */
    const byte clientHello[] = {
        /* DTLS record header: handshake, DTLS 1.2, epoch 0, seq 0, length 56 */
        0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x38,
        /* DTLS handshake header: ClientHello, length 44, msg_seq 0,
         * fragment_offset 0, fragment_length 44 */
        0x01, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x2c,
        /* client version: DTLS 1.2 (== server max) */
        0xfe, 0xfd,
        /* random: 32 bytes */
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        /* session id length: 0 */
        0x00,
        /* cookie length: 0 */
        0x00,
        /* cipher suites length: 4 */
        0x00, 0x04,
        /* TLS_FALLBACK_SCSV, TLS_RSA_WITH_AES_128_CBC_SHA */
        0x56, 0x00, 0x00, 0x2f,
        /* compression methods: 1 entry, null */
        0x01, 0x00,
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)clientHello, sizeof(clientHello)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfDTLSv1_2_server_method), 0);
    /* Skip the stateless cookie exchange so the suites are parsed directly. */
    if (ssl_s != NULL)
        ssl_s->options.dtlsStateful = 1;
    /* The handshake must not be rejected for the fallback reason: no
     * VERSION_ERROR and no inappropriate_fallback alert on the wire.  Whatever
     * happens afterwards (suite match or not) is not under test here. */
    (void)wolfSSL_accept(ssl_s);
    ExpectIntNE(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    ExpectFalse(test_ctx.c_len >= 15 && (byte)test_ctx.c_buff[0] == 0x15 &&
            (byte)test_ctx.c_buff[14] == 0x56 /* inappropriate_fallback */);

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Negative control for the fallback-SCSV check: a ClientHello that carries
 * TLS_FALLBACK_SCSV but offers the server's highest supported version is NOT a
 * downgrade, so RFC 7507 requires the handshake to proceed (no
 * inappropriate_fallback).  Guards against over-aggressive enforcement now that
 * the check is always compiled in.
 */
int test_tls_fallback_scsv_no_downgrade(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
    /* TLS 1.2 ClientHello with TLS_FALLBACK_SCSV against a TLS 1.2 server, i.e.
     * the client offers the server's maximum version - not a downgrade. */
    const byte clientHello[] = {
        /* record header: handshake, TLS 1.2, length 47 */
        0x16, 0x03, 0x03, 0x00, 0x2f,
        /* handshake header: ClientHello, length 43 */
        0x01, 0x00, 0x00, 0x2b,
        /* client version: TLS 1.2 (== server max) */
        0x03, 0x03,
        /* random: 32 bytes */
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        /* session id length: 0 */
        0x00,
        /* cipher suites length: 4 */
        0x00, 0x04,
        /* TLS_FALLBACK_SCSV, TLS_RSA_WITH_AES_128_CBC_SHA */
        0x56, 0x00, 0x00, 0x2f,
        /* compression methods: 1 entry, null */
        0x01, 0x00,
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)clientHello, sizeof(clientHello)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfTLSv1_2_server_method), 0);
    /* The handshake must not be rejected for the fallback reason: no
     * VERSION_ERROR and no inappropriate_fallback alert on the wire.  Whatever
     * happens afterwards (suite match or not) is not under test here. */
    (void)wolfSSL_accept(ssl_s);
    ExpectIntNE(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    ExpectFalse(test_ctx.c_len >= 7 && (byte)test_ctx.c_buff[0] == 0x15 &&
            (byte)test_ctx.c_buff[6] == 0x56 /* inappropriate_fallback */);

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Negative control for runtime max version handling: the fallback-SCSV ceiling
 * must honor a runtime-disabled version, not the compiled method version.  A
 * TLS 1.3 capable method (wolfSSLv23_server_method) has SSL_OP_NO_TLSv1_3
 * applied at runtime, so its effective maximum is TLS 1.2.  A client that
 * legitimately offers TLS 1.2 with TLS_FALLBACK_SCSV is therefore NOT
 * downgrading and must not be rejected with inappropriate_fallback (RFC 7507).
 * Before the fix the check compared against ssl->ctx->method->version.minor
 * (still TLS 1.3), wrongly aborting.
 */
int test_tls_fallback_scsv_no_downgrade_runtime_max(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12)
    /* TLS 1.2 ClientHello with TLS_FALLBACK_SCSV.  The server's compiled max is
     * TLS 1.3 but TLS 1.3 is disabled at runtime, so TLS 1.2 == effective max -
     * not a downgrade. */
    const byte clientHello[] = {
        /* record header: handshake, TLS 1.2, length 47 */
        0x16, 0x03, 0x03, 0x00, 0x2f,
        /* handshake header: ClientHello, length 43 */
        0x01, 0x00, 0x00, 0x2b,
        /* client version: TLS 1.2 (== server effective max) */
        0x03, 0x03,
        /* random: 32 bytes */
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        /* session id length: 0 */
        0x00,
        /* cipher suites length: 4 */
        0x00, 0x04,
        /* TLS_FALLBACK_SCSV, TLS_RSA_WITH_AES_128_CBC_SHA */
        0x56, 0x00, 0x00, 0x2f,
        /* compression methods: 1 entry, null */
        0x01, 0x00,
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)clientHello, sizeof(clientHello)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfSSLv23_server_method), 0);
    /* Lower the effective max to TLS 1.2 at runtime; this updates
     * ssl->version.minor but leaves ssl->ctx->method->version.minor at TLS 1.3,
     * which is exactly the condition that triggered the false positive.
     * Confirm the NO_TLSv1_3 bit actually took effect rather than just that the
     * returned mask is nonzero. */
    if (ssl_s != NULL) {
        wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TLSv1_3);
        ExpectIntNE(wolfSSL_get_options(ssl_s) & WOLFSSL_OP_NO_TLSv1_3, 0);
    }
    /* The handshake must not be rejected for the fallback reason: no
     * VERSION_ERROR and no inappropriate_fallback alert on the wire.  Whatever
     * happens afterwards (suite match or not) is not under test here. */
    (void)wolfSSL_accept(ssl_s);
    ExpectIntNE(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    ExpectFalse(test_ctx.c_len >= 7 && (byte)test_ctx.c_buff[0] == 0x15 &&
            (byte)test_ctx.c_buff[6] == 0x56 /* inappropriate_fallback */);

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA)
/* A maximum or minimum past a fixed TLS method fails and never moves it. */
static int test_tls_max_proto_fixed_case(method_provider method, int ver)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    long mask = 0;
    long verBit = (ver == TLS1_3_VERSION) ? WOLFSSL_OP_NO_TLSv1_3 :
        WOLFSSL_OP_NO_TLSv1_2;
    int minProto = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        method, wolfSSLv23_server_method), 0);
    if (ctx_c != NULL) {
        mask = wolfSSL_CTX_get_options(ctx_c);
        minProto = wolfSSL_CTX_get_min_proto_version(ctx_c);
    }
    if (ver == TLS1_3_VERSION) {
        ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, TLS1_2_VERSION),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_CTX_get_options(ctx_c), mask);
    }
    else {
        ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx_c, TLS1_3_VERSION),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_CTX_get_options(ctx_c), mask);
        ExpectIntEQ(wolfSSL_CTX_get_min_proto_version(ctx_c), minProto);
    }
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, TLS1_1_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_CTX_get_options(ctx_c), mask);
    ExpectIntEQ(wolfSSL_CTX_get_min_proto_version(ctx_c), minProto);
    ExpectIntEQ(ctx_c != NULL ? ctx_c->method->version.minor : 0, ver & 0xff);
    ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx_c, ver), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, TLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_get_max_proto_version(ctx_c), ver);
    if (ctx_c != NULL) {
        wolfSSL_CTX_set_options(ctx_c, verBit);
        ExpectIntEQ(wolfSSL_CTX_get_max_proto_version(ctx_c), 0);
        wolfSSL_CTX_clear_options(ctx_c, verBit);
    }
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method, wolfSSLv23_server_method), 0);
    if (ssl_c != NULL)
        mask = wolfSSL_get_options(ssl_c);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, TLS1_1_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_options(ssl_c), mask);
    if (ver == TLS1_2_VERSION) {
        ExpectIntEQ(wolfSSL_set_min_proto_version(ssl_c, TLS1_3_VERSION),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_get_options(ssl_c), mask);
    }
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl_c), ver);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s), ver);
#ifdef WOLFSSL_TLS13
    if (ver == TLS1_2_VERSION) {
        ExpectIntEQ(wolfSSL_CTX_SetMinVersion(ctx_c, WOLFSSL_TLSV1_3),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_get_max_proto_version(ctx_c), 0);
    }
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_CLIENT)
/* require_psk and SetVersion pin a v23 object, so a lower maximum fails. */
static int test_tls_max_proto_pinned(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx = NULL;
    WOLFSSL *ssl = NULL;
    long mask = 0;
#if defined(HAVE_SESSION_TICKET) || !defined(NO_PSK)

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(wolfSSL_CTX_require_psk(ctx), 0);
    if (ctx != NULL)
        mask = wolfSSL_CTX_get_options(ctx);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_CTX_get_options(ctx), mask);
    ExpectIntEQ(ctx != NULL ? ctx->method->version.minor : 0, TLSv1_3_MINOR);
    ExpectIntEQ(wolfSSL_CTX_get_max_proto_version(ctx), TLS1_3_VERSION);
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_require_psk(ssl), 0);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, TLS1_2_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_version(ssl), TLS1_3_VERSION);
    wolfSSL_free(ssl);
    ssl = NULL;
#else
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
#endif

    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_3), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, TLS1_2_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, TLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl), TLS1_3_VERSION);
    wolfSSL_free(ssl);
    ssl = NULL;
#ifndef WOLFSSL_NO_TLS12
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_2), WOLFSSL_SUCCESS);
    if (ssl != NULL)
        mask = wolfSSL_get_options(ssl);
    ExpectIntEQ(wolfSSL_set_min_proto_version(ssl, TLS1_3_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_options(ssl), mask);
    ExpectIntEQ(wolfSSL_version(ssl), TLS1_2_VERSION);
    wolfSSL_free(ssl);
#endif
    wolfSSL_CTX_free(ctx);
    (void)mask;
    return EXPECT_RESULT();
}
#endif

#if defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_TLS12)
/* A failed minimum or maximum on a v23 CTX keeps its version settings. */
static int test_tls_ctx_proto_failed_keeps_options(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx = NULL;
    long mask = 0;
    int minProto = 0;
    int i;
    static const int badMax[] = {
        TLS1_3_VERSION + 1,
#ifdef WOLFSSL_DTLS
        DTLS1_2_VERSION,
#endif
#ifndef WOLFSSL_ALLOW_SSLV3
        SSL3_VERSION,
#endif
    };

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_method()));
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    if (ctx != NULL) {
        mask = wolfSSL_CTX_get_options(ctx);
        minProto = wolfSSL_CTX_get_min_proto_version(ctx);
    }
    for (i = 0; i < (int)(sizeof(badMax) / sizeof(badMax[0])); i++) {
        ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx, badMax[i]),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_CTX_get_options(ctx), mask);
        ExpectIntEQ(ctx != NULL ? ctx->method->version.minor : 0,
            TLSv1_2_MINOR);
        ExpectIntEQ(wolfSSL_CTX_get_max_proto_version(ctx), TLS1_2_VERSION);
    }
    ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION + 1),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_CTX_get_options(ctx), mask);
    ExpectIntEQ(wolfSSL_CTX_get_min_proto_version(ctx), minProto);
    ExpectIntEQ(wolfSSL_CTX_get_max_proto_version(ctx), TLS1_2_VERSION);
    wolfSSL_CTX_free(ctx);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12)
/* A TLS 1.3 option cleared again before the handshake does not cap it, also
 * when the CTX set it and the SSL clears it. */
static int test_tls_options_lift(int onServer, int onCtx)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL* ssl;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    if (onCtx) {
        (void)wolfSSL_CTX_set_options(onServer ? ctx_s : ctx_c,
            WOLFSSL_OP_NO_TLSv1_3);
    }
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ssl = onServer ? ssl_s : ssl_c;
    if (onCtx)
        ExpectIntEQ(wolfSSL_version(ssl), TLS1_2_VERSION);
    if (ssl != NULL) {
        if (!onCtx)
            (void)wolfSSL_set_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
        (void)wolfSSL_clear_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_3_VERSION);
    ExpectIntEQ(wolfSSL_version(ssl_s), TLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12)
/* A wolfSSL_SetVersion() maximum still holds with a minimum set. */
static int test_tls_set_version_with_min(int onServer, int minFirst)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL* ssl;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ssl = onServer ? ssl_s : ssl_c;
    if (minFirst) {
        ExpectIntEQ(wolfSSL_SetMinVersion(ssl, WOLFSSL_TLSV1_2),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_2), WOLFSSL_SUCCESS);
    if (!minFirst) {
        ExpectIntEQ(wolfSSL_SetMinVersion(ssl, WOLFSSL_TLSV1_2),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_version(ssl_s), TLS1_2_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_SESSION_CACHE)
/* A session with no recorded version keeps the client resuming. */
static int test_tls_session_no_version(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    if (ssl_c != NULL && ssl_c->session != NULL) {
        ssl_c->session->version.major = 0;
        ssl_c->session->version.minor = 0;
    }
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c != NULL ? ssl_c->options.resuming : 0, 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
/* A TLS 1.3 session that the client's options, wolfSSL_SetVersion() maximum,
 * set before or after it, or CTX maximum rule out is not resumed. */
static int test_tls_session_over_cap(int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    char buf[64];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_3_VERSION);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

#ifdef OPENSSL_EXTRA
    if (mode == 2) {
        ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, TLS1_2_VERSION),
            WOLFSSL_SUCCESS);
    }
#endif
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    if (mode == 1) {
        ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3);
    }
    else if (mode == 4) {
        ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_SetVersion(ssl_c, WOLFSSL_TLSV1_2),
            WOLFSSL_SUCCESS);
    }
    else if (mode == 3) {
        ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, WOLFSSL_TLSV1_2),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_SetVersion(ssl_c, WOLFSSL_TLSV1_2),
            WOLFSSL_SUCCESS);
    }
    else {
        if (mode == 0) {
            ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, WOLFSSL_TLSV1_2),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_SetVersion(ssl_c, WOLFSSL_TLSV1_2),
                WOLFSSL_SUCCESS);
        }
#ifdef OPENSSL_EXTRA
        else {
            (void)wolfSSL_clear_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3);
        }
#endif
        ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_FAILURE);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_version(ssl_s), TLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#if defined(OPENSSL_EXTRA)
/* A TLS 1.3 session set on a client created under a CTX option that masked
 * TLS 1.3 and lifted again brings back the TLS 1.3 suites. */
static int test_tls_session_after_lift(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    char buf[64];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    (void)wolfSSL_CTX_set_options(ctx_c, WOLFSSL_OP_NO_TLSv1_3);
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    (void)wolfSSL_clear_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_3_VERSION);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13)
/* A TLS 1.3 server whose options leave no version refuses the handshake with
 * a protocol_version alert, also in a build without TLS 1.2. */
static int test_tls13_server_masked(int fixed)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, fixed ? wolfTLSv1_3_server_method :
        wolfSSLv23_server_method), 0);
    (void)wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TLSv1_3 |
        WOLFSSL_OP_NO_TLSv1_2 | WOLFSSL_OP_NO_TLSv1_1 | WOLFSSL_OP_NO_TLSv1 |
        WOLFSSL_OP_NO_SSLv3);
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERSION_ERROR));
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_c), 0);
    ExpectIntGE(test_ctx.c_len, 7);
    ExpectIntEQ((byte)test_ctx.c_buff[0], 0x15);
    ExpectIntEQ((byte)test_ctx.c_buff[6], 0x46);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12)
/* A server with every version masked refuses the handshake with a
 * protocol_version alert. */
static int test_tls_server_no_version(int variant)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, variant == 2 ? wolfTLSv1_3_server_method :
        variant == 3 ? wolfTLSv1_2_server_method : wolfSSLv23_server_method),
        0);
    if (variant == 3 || variant == 4) {
        if (variant == 4) {
            ExpectIntEQ(wolfSSL_SetVersion(ssl_s, WOLFSSL_TLSV1_2),
                WOLFSSL_SUCCESS);
        }
        (void)wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TLSv1_2);
    }
    else if (variant == 0) {
        ExpectIntEQ(wolfSSL_SetMinVersion(ssl_s, WOLFSSL_TLSV1_2),
            WOLFSSL_SUCCESS);
        (void)wolfSSL_set_options(ssl_s,
            WOLFSSL_OP_NO_TLSv1_3 | WOLFSSL_OP_NO_TLSv1_2);
    }
    else {
        if (variant == 1) {
            ExpectIntEQ(wolfSSL_SetMinVersion(ssl_s, WOLFSSL_TLSV1_3),
                WOLFSSL_SUCCESS);
        }
        (void)wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TLSv1_3);
    }
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERSION_ERROR));
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_c), 0);
    ExpectIntGE(test_ctx.c_len, 7);
    ExpectIntEQ((byte)test_ctx.c_buff[0], 0x15);
    ExpectIntEQ((byte)test_ctx.c_buff[6], 0x46);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* wolfSSL_write(), wolfSSL_read() and wolfSSL_connect_TLSv13() settle a masked
 * version as wolfSSL_connect() and wolfSSL_accept() do. */
static int test_tls_rw_starts_masked(int onServer, int direct)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL, *ctx_r = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl_r = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx ref_ctx;
    char buf[16];
    int i;
    int ret = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    (void)wolfSSL_set_options(onServer ? ssl_s : ssl_c, WOLFSSL_OP_NO_TLSv1_3);
    if (!onServer) {
        /* The ClientHello matches the one wolfSSL_connect() sends. */
        XMEMSET(&ref_ctx, 0, sizeof(ref_ctx));
        ExpectIntEQ(test_memio_setup(&ref_ctx, &ctx_r, NULL, &ssl_r, NULL,
            wolfSSLv23_client_method, NULL), 0);
        (void)wolfSSL_set_options(ssl_r, WOLFSSL_OP_NO_TLSv1_3);
        ExpectIntEQ(wolfSSL_connect(ssl_r), WOLFSSL_FATAL_ERROR);
        if (direct) {
            ExpectIntEQ(wolfSSL_connect_TLSv13(ssl_c), WOLFSSL_FATAL_ERROR);
        }
        else {
            ExpectIntEQ(wolfSSL_write(ssl_c, "x", 1), WOLFSSL_FATAL_ERROR);
        }
        ExpectIntGT(ref_ctx.s_len, 0);
        ExpectIntEQ(test_ctx.s_len, ref_ctx.s_len);
        wolfSSL_free(ssl_r);
        wolfSSL_CTX_free(ctx_r);
    }
    for (i = 0; EXPECT_SUCCESS() && i < 10 && ret != 1; i++) {
        (void)wolfSSL_write(ssl_c, "x", 1);
        ret = wolfSSL_read(ssl_s, buf, sizeof(buf));
    }
    ExpectIntEQ(ret, 1);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_version(ssl_s), TLS1_2_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
/* A fixed TLS 1.3 client that took a TLS 1.2 session still takes a TLS 1.3
 * one, and does a full TLS 1.3 handshake when its options disable TLS 1.2 or
 * its minimum is raised to TLS 1.3 afterwards. */
static int test_tls_session_fixed_after_lower(int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess12 = NULL;
    WOLFSSL_SESSION* sess13 = NULL;
    struct test_memio_ctx test_ctx;
    char buf[64];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess12 = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess13 = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfSSLv23_server_method), 0);
    if (mode == 1)
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_2);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess12), WOLFSSL_SUCCESS);
    if (mode == 0)
        ExpectIntEQ(wolfSSL_set_session(ssl_c, sess13), WOLFSSL_SUCCESS);
    if (mode == 2) {
        ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, WOLFSSL_TLSV1_3),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_3_VERSION);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), mode == 0);

    wolfSSL_SESSION_free(sess12);
    wolfSSL_SESSION_free(sess13);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_SESSION_CACHE) && defined(HAVE_EXTENDED_MASTER)
/* A session refused for its version leaves the client's extended master
 * secret setting alone. */
static int test_tls_session_refused_keeps_ems(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfSSLv23_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_DisableExtendedMasterSecret(ctx_s),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, WOLFSSL_TLSV1_3),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_FAILURE);
    ExpectIntEQ(ssl_c != NULL ? ssl_c->options.haveEMS : 0, 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12)
/* An SSL option does not lift an SSL past the CTX maximum it was created
 * with, also after the CTX maximum is raised. */
static int test_tls_lift_past_ctx_max(int onServer, int raiseCtx)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(onServer ? ctx_s : ctx_c,
        TLS1_2_VERSION), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    if (raiseCtx) {
        ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(onServer ? ctx_s :
            ctx_c, TLS1_3_VERSION), WOLFSSL_SUCCESS);
    }
    (void)wolfSSL_clear_options(onServer ? ssl_s : ssl_c,
        WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_version(ssl_s), TLS1_2_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A TLS 1.3-only client whose option masks TLS 1.3 fails with
 * VERSION_ERROR instead of offering no version. */
static int test_tls_fixed_version_masked(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfSSLv23_server_method), 0);
    (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERSION_ERROR));
    ExpectIntEQ(test_ctx.s_len, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_EARLY_DATA
/* wolfSSL_read_early_data() starts a server lifted to TLS 1.3, also from an
 * SSL with no side set yet. */
static int test_tls_read_early_data_lifted(method_provider method)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char buf[16];
    int outSz = -1;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfSSLv23_client_method, method), 0);
    (void)wolfSSL_CTX_set_options(ctx_s, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, method), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s), TLS1_2_VERSION);
    (void)wolfSSL_clear_options(ssl_s, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_read_early_data(ssl_s, buf, sizeof(buf), &outSz),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_version(ssl_s), TLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* wolfSSL_read_early_data() on an SSL with no side and no version left sends
 * the protocol_version alert like a server does. */
static int test_tls_read_early_data_no_version(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char buf[16];
    int outSz = -1;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_method), 0);
    ExpectIntEQ(wolfSSL_SetMinVersion(ssl_s, WOLFSSL_TLSV1_2),
        WOLFSSL_SUCCESS);
    (void)wolfSSL_set_options(ssl_s,
        WOLFSSL_OP_NO_TLSv1_3 | WOLFSSL_OP_NO_TLSv1_2);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_read_early_data(ssl_s, buf, sizeof(buf), &outSz),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(outSz, 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERSION_ERROR));
    ExpectIntGE(test_ctx.c_len, 7);
    ExpectIntEQ((byte)test_ctx.c_buff[0], 0x15);
    ExpectIntEQ((byte)test_ctx.c_buff[6], 0x46);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12)
/* A side whose options disable TLS 1.3 completes TLS 1.2 through repeated
 * direct TLS 1.3 handshake calls when each flight first gets WANT_WRITE. */
static int test_tls13_api_masked_want_write(int onServer)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL* peer = NULL;
    struct test_memio_ctx test_ctx;
    int i;
    int j;
    int ret;
    int err;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ssl = onServer ? ssl_s : ssl_c;
    peer = onServer ? ssl_c : ssl_s;
    (void)wolfSSL_set_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
    for (i = 0; EXPECT_SUCCESS() && i < 10 &&
            (!wolfSSL_is_init_finished(ssl_c) ||
             !wolfSSL_is_init_finished(ssl_s)); i++) {
        err = WOLFSSL_ERROR_WANT_WRITE;
        for (j = 0; EXPECT_SUCCESS() && j < 2 &&
                err == WOLFSSL_ERROR_WANT_WRITE; j++) {
            test_memio_simulate_want_write(&test_ctx, !onServer, j == 0);
            ret = onServer ? wolfSSL_accept_TLSv13(ssl) :
                wolfSSL_connect_TLSv13(ssl);
            err = wolfSSL_get_error(ssl, ret);
            ExpectTrue(ret == WOLFSSL_SUCCESS ||
                err == WOLFSSL_ERROR_WANT_READ ||
                (j == 0 && err == WOLFSSL_ERROR_WANT_WRITE));
        }
        if (EXPECT_SUCCESS() && !wolfSSL_is_init_finished(peer)) {
            ret = onServer ? wolfSSL_connect(peer) : wolfSSL_accept(peer);
            if (ret != WOLFSSL_SUCCESS) {
                ExpectIntEQ(wolfSSL_get_error(peer, ret),
                    WOLFSSL_ERROR_WANT_READ);
            }
        }
    }
    ExpectTrue(wolfSSL_is_init_finished(ssl_c));
    ExpectTrue(wolfSSL_is_init_finished(ssl_s));
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_version(ssl_s), TLS1_2_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(OLD_HELLO_ALLOWED) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12)
/* A server whose options disable every version, or its fixed version, refuses
 * an SSLv2 ClientHello. */
static int test_tls_old_hello_masked(int fixed)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte hello[2 + 9 + 3 + RAN_LEN];
    const byte hdr[] = {
        0x80, (byte)(sizeof(hello) - 2), OLD_HELLO_ID,
        SSLv3_MAJOR, TLSv1_2_MINOR, 0, 3, 0, 0, 0, RAN_LEN,
        0x00, 0xC0, 0x2F
    };

    XMEMCPY(hello, hdr, sizeof(hdr));
    XMEMSET(hello + sizeof(hdr), 0x5a, RAN_LEN);
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s, NULL,
        fixed ? wolfTLSv1_2_server_method : wolfSSLv23_server_method), 0);
    (void)wolfSSL_set_options(ssl_s, fixed ? WOLFSSL_OP_NO_TLSv1_2 :
        WOLFSSL_OP_NO_TLSv1_3 | WOLFSSL_OP_NO_TLSv1_2 |
        WOLFSSL_OP_NO_TLSv1_1 | WOLFSSL_OP_NO_TLSv1 | WOLFSSL_OP_NO_SSLv3);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)hello,
        (int)sizeof(hello)), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERSION_ERROR));

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

int test_tls_max_proto_fixed(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA)
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_tls_max_proto_fixed_case(wolfTLSv1_3_client_method,
        TLS1_3_VERSION), TEST_SUCCESS);
#endif
#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12)
    ExpectIntEQ(test_tls_options_lift(0, 0), TEST_SUCCESS);
    ExpectIntEQ(test_tls_options_lift(1, 0), TEST_SUCCESS);
    ExpectIntEQ(test_tls_options_lift(0, 1), TEST_SUCCESS);
    ExpectIntEQ(test_tls_options_lift(1, 1), TEST_SUCCESS);
    ExpectIntEQ(test_tls_lift_past_ctx_max(0, 0), TEST_SUCCESS);
    ExpectIntEQ(test_tls_lift_past_ctx_max(1, 0), TEST_SUCCESS);
    ExpectIntEQ(test_tls_lift_past_ctx_max(0, 1), TEST_SUCCESS);
    ExpectIntEQ(test_tls_lift_past_ctx_max(1, 1), TEST_SUCCESS);
    ExpectIntEQ(test_tls_fixed_version_masked(), TEST_SUCCESS);
#ifdef WOLFSSL_EARLY_DATA
    ExpectIntEQ(test_tls_read_early_data_lifted(wolfSSLv23_server_method),
        TEST_SUCCESS);
    ExpectIntEQ(test_tls_read_early_data_lifted(wolfSSLv23_method),
        TEST_SUCCESS);
    ExpectIntEQ(test_tls_read_early_data_no_version(), TEST_SUCCESS);
#endif
#endif
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_tls_max_proto_fixed_case(wolfTLSv1_2_client_method,
        TLS1_2_VERSION), TEST_SUCCESS);
#endif
#endif
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_CLIENT)
    ExpectIntEQ(test_tls_max_proto_pinned(), TEST_SUCCESS);
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_TLS12)
    ExpectIntEQ(test_tls_ctx_proto_failed_keeps_options(), TEST_SUCCESS);
#endif
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12)
    ExpectIntEQ(test_tls_set_version_with_min(0, 0), TEST_SUCCESS);
    ExpectIntEQ(test_tls_set_version_with_min(0, 1), TEST_SUCCESS);
    ExpectIntEQ(test_tls_set_version_with_min(1, 0), TEST_SUCCESS);
    ExpectIntEQ(test_tls_set_version_with_min(1, 1), TEST_SUCCESS);
#ifndef NO_SESSION_CACHE
    ExpectIntEQ(test_tls_session_no_version(), TEST_SUCCESS);
#endif
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_tls_session_over_cap(1), TEST_SUCCESS);
    ExpectIntEQ(test_tls_session_over_cap(0), TEST_SUCCESS);
    ExpectIntEQ(test_tls_session_over_cap(3), TEST_SUCCESS);
    ExpectIntEQ(test_tls_session_over_cap(4), TEST_SUCCESS);
#ifdef OPENSSL_EXTRA
    ExpectIntEQ(test_tls_session_over_cap(2), TEST_SUCCESS);
#endif
#ifdef OPENSSL_EXTRA
    ExpectIntEQ(test_tls_session_after_lift(), TEST_SUCCESS);
#endif
#endif
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_tls_session_fixed_after_lower(0), TEST_SUCCESS);
    ExpectIntEQ(test_tls_session_fixed_after_lower(1), TEST_SUCCESS);
    ExpectIntEQ(test_tls_session_fixed_after_lower(2), TEST_SUCCESS);
#endif
#if !defined(NO_SESSION_CACHE) && defined(HAVE_EXTENDED_MASTER)
    ExpectIntEQ(test_tls_session_refused_keeps_ems(), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_tls_server_no_version(0), TEST_SUCCESS);
    ExpectIntEQ(test_tls_server_no_version(1), TEST_SUCCESS);
    ExpectIntEQ(test_tls_server_no_version(2), TEST_SUCCESS);
    ExpectIntEQ(test_tls_server_no_version(3), TEST_SUCCESS);
    ExpectIntEQ(test_tls_server_no_version(4), TEST_SUCCESS);
    ExpectIntEQ(test_tls_rw_starts_masked(0, 0), TEST_SUCCESS);
    ExpectIntEQ(test_tls_rw_starts_masked(0, 1), TEST_SUCCESS);
    ExpectIntEQ(test_tls_rw_starts_masked(1, 0), TEST_SUCCESS);
    ExpectIntEQ(test_tls13_api_masked_want_write(0), TEST_SUCCESS);
    ExpectIntEQ(test_tls13_api_masked_want_write(1), TEST_SUCCESS);
#endif
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(OLD_HELLO_ALLOWED) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12)
    ExpectIntEQ(test_tls_old_hello_masked(0), TEST_SUCCESS);
    ExpectIntEQ(test_tls_old_hello_masked(1), TEST_SUCCESS);
#endif
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13)
    ExpectIntEQ(test_tls13_server_masked(0), TEST_SUCCESS);
    ExpectIntEQ(test_tls13_server_masked(1), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* RFC 5246 Section 7.2.2 and RFC 8446 Section 4.1.3: a server that cannot
 * negotiate any version at or below ClientHello.client_version MUST abort with
 * a fatal protocol_version alert.
 *
 * The dead end comes from runtime restrictions: a downgrade-capable method
 * with a minimum of TLS 1.2 but both TLS 1.3 and TLS 1.2 masked off. Masking
 * TLS 1.3 also keeps the ClientHello on the TLS 1.2 message path, since the
 * TLS 1.3 handler alerts on its own and would hide the defect.
 *
 * Built only without WOLFSSL_EXTRA_ALERTS; with it the SendFatalAlertOnly()
 * fallback emits the same alert and the test would pass either way. See
 * test_tls_version_error_alert_mapping() for that build.
 */
int test_tls_no_acceptable_version_alert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_EXTRA_ALERTS)
    const byte clientHello[] = {
        /* record header: handshake, TLS 1.2, length 45 */
        0x16, 0x03, 0x03, 0x00, 0x2d,
        /* handshake header: ClientHello, length 41 */
        0x01, 0x00, 0x00, 0x29,
        /* client version: TLS 1.2 */
        0x03, 0x03,
        /* random: 32 bytes */
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        /* session id length: 0 */
        0x00,
        /* cipher suites length: 2, TLS_RSA_WITH_AES_128_CBC_SHA */
        0x00, 0x02, 0x00, 0x2f,
        /* compression methods: 1 entry, null */
        0x01, 0x00,
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)clientHello, sizeof(clientHello)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfSSLv23_server_method), 0);
    /* Minimum TLS 1.2, but both TLS 1.3 and TLS 1.2 are disabled, so the
     * server has no version left at or below the offered TLS 1.2. */
    ExpectIntEQ(wolfSSL_SetMinVersion(ssl_s, WOLFSSL_TLSV1_2), WOLFSSL_SUCCESS);
    if (ssl_s != NULL) {
        wolfSSL_set_options(ssl_s,
                WOLFSSL_OP_NO_TLSv1_3 | WOLFSSL_OP_NO_TLSv1_2);
        ExpectIntNE(wolfSSL_get_options(ssl_s) & WOLFSSL_OP_NO_TLSv1_2, 0);
        ExpectIntNE(wolfSSL_get_options(ssl_s) & WOLFSSL_OP_NO_TLSv1_3, 0);
    }
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    /* A fatal protocol_version (70) alert must be on the wire.  Check by
     * offset rather than comparing the whole record: the version in the alert
     * record header follows whatever the downgrade logic last settled on. */
    ExpectIntGE(test_ctx.c_len, 7);
    ExpectIntEQ((byte)test_ctx.c_buff[0], 0x15); /* alert content type */
    ExpectIntEQ((byte)test_ctx.c_buff[5], 0x02); /* level: fatal */
    ExpectIntEQ((byte)test_ctx.c_buff[6], 0x46); /* protocol_version (70) */

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_EXTRA_ALERTS)
/* Drive a raw ClientHello offering client_version TLS 1.<clientMinor> at a
 * server built from `method`, with `minVersion` as its minimum version (0 for
 * the method default), and require a fatal protocol_version alert back.
 *
 * `noTls13` masks TLS 1.3 off.  A TLS 1.3 capable server routes the
 * ClientHello to the TLS 1.3 handler, which refuses it there and never gets to
 * the version checks in DoClientHello; masking TLS 1.3 keeps the message on
 * the TLS 1.2 path, like test_tls_no_acceptable_version_alert does. */
static int test_tls_lesser_version_alert_case(byte clientMinor,
    method_provider method, int minVersion, int noTls13)
{
    EXPECT_DECLS;
    byte clientHello[] = {
        /* record header: handshake, TLS 1.2, length 45.  The record version
         * is not what is under test; only client_version below is. */
        0x16, 0x03, 0x03, 0x00, 0x2d,
        /* handshake header: ClientHello, length 41 */
        0x01, 0x00, 0x00, 0x29,
        /* client version: minor patched below */
        0x03, 0x03,
        /* random: 32 bytes */
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        /* session id length: 0 */
        0x00,
        /* cipher suites length: 2, TLS_RSA_WITH_AES_128_CBC_SHA */
        0x00, 0x02, 0x00, 0x2f,
        /* compression methods: 1 entry, null */
        0x01, 0x00,
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    clientHello[10] = clientMinor;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)clientHello, sizeof(clientHello)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, method), 0);
    if (minVersion != 0) {
        ExpectIntEQ(wolfSSL_SetMinVersion(ssl_s, minVersion),
                WOLFSSL_SUCCESS);
    }
    if (noTls13 && ssl_s != NULL) {
        wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TLSv1_3);
        ExpectIntNE(wolfSSL_get_options(ssl_s) & WOLFSSL_OP_NO_TLSv1_3, 0);
    }
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    /* A fatal protocol_version (70) alert must be on the wire.  Check by
     * offset rather than comparing the whole record: the version in the alert
     * record header follows whatever the server settled on. */
    ExpectIntGE(test_ctx.c_len, 7);
    ExpectIntEQ((byte)test_ctx.c_buff[0], 0x15); /* alert content type */
    ExpectIntEQ((byte)test_ctx.c_buff[5], 0x02); /* level: fatal */
    ExpectIntEQ((byte)test_ctx.c_buff[6], 0x46); /* protocol_version (70) */

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* DoClientHello refuses a client_version it cannot come down to at four
 * points; each must alert with protocol_version (RFC 5246 7.2.2).  This covers
 * the two that reject the offered version outright - the server does not
 * downgrade at all, and the offer is below its minimum - while
 * test_tls_no_acceptable_version_alert covers the one where the version mask
 * lowers the server below its own minimum.
 *
 * The remaining one, behind WOLFSSL_OP_NO_SSLv3, is left out on purpose: it is
 * only reached once the downgrade logic has settled on SSLv3, which no build
 * of the test suite negotiates.
 *
 * Built only without WOLFSSL_EXTRA_ALERTS, for the reason given on
 * test_tls_no_acceptable_version_alert.
 */
int test_tls_lesser_version_alerts(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_EXTRA_ALERTS)
    /* A method fixed to TLS 1.2 does not downgrade, so a client offering
     * TLS 1.1 has to be refused outright. */
    ExpectIntEQ(test_tls_lesser_version_alert_case(TLSv1_1_MINOR,
            wolfTLSv1_2_server_method, 0, 0), TEST_SUCCESS);
    /* A downgrade-capable server can come down, but not below its configured
     * minimum of TLS 1.2.  TLS 1.3 is masked off only where it exists, to
     * keep the ClientHello on the TLS 1.2 message path. */
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_tls_lesser_version_alert_case(TLSv1_1_MINOR,
            wolfSSLv23_server_method, WOLFSSL_TLSV1_2, 1), TEST_SUCCESS);
#else
    ExpectIntEQ(test_tls_lesser_version_alert_case(TLSv1_1_MINOR,
            wolfSSLv23_server_method, WOLFSSL_TLSV1_2, 0), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* Two properties of the alert DoClientHello sends when the version mask walks
 * the server below its own minimum, both invisible to the tests above:
 *
 *  - The record carries the TLS 1.2 the client offered, not the TLS 1.1 the
 *    mask walk stepped down to before giving up.  A peer is entitled to
 *    discard a record announcing a version it never proposed, which would
 *    leave it unable to tell a version mismatch from a dropped connection -
 *    the whole point of alerting here.
 *
 *  - Exactly one fatal alert goes out.  DoClientHello alerts itself, so the
 *    generic handler it returns through must not append a second one.
 *
 * The server is TLS 1.3 capable and only TLS 1.2 is masked off, so the TLS 1.3
 * handler hands the TLS 1.2 ClientHello down to DoClientHello - which is also
 * what puts a second alert within reach.  Masking TLS 1.3 as well, the way the
 * tests above do, would keep the message off that path and cover neither.
 */
int test_tls_version_mask_alert_record(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12)
    const byte clientHello[] = {
        /* record header: handshake, TLS 1.2, length 45 */
        0x16, 0x03, 0x03, 0x00, 0x2d,
        /* handshake header: ClientHello, length 41 */
        0x01, 0x00, 0x00, 0x29,
        /* client version: TLS 1.2 */
        0x03, 0x03,
        /* random: 32 bytes */
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        /* session id length: 0 */
        0x00,
        /* cipher suites length: 2, TLS_RSA_WITH_AES_128_CBC_SHA */
        0x00, 0x02, 0x00, 0x2f,
        /* compression methods: 1 entry, null */
        0x01, 0x00,
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)clientHello, sizeof(clientHello)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfSSLv23_server_method), 0);
    /* Only TLS 1.2 is masked off.  The server's version is still TLS 1.3 when
     * the mask is applied, so nothing is lowered until DoClientHello has
     * downgraded to the offered TLS 1.2 - which is what makes the mask walk
     * run there and step down to TLS 1.1, below the TLS 1.2 minimum.
     *
     * The minimum is pinned rather than left at the build default: without
     * NO_OLD_TLS that default is TLS 1.0, so the walk would settle on TLS 1.1
     * and negotiate instead of failing. */
    if (ssl_s != NULL) {
        ExpectIntEQ(wolfSSL_SetMinVersion(ssl_s, WOLFSSL_TLSV1_2),
                WOLFSSL_SUCCESS);
        wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TLSv1_2);
        ExpectIntNE(wolfSSL_get_options(ssl_s) & WOLFSSL_OP_NO_TLSv1_2, 0);
    }
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    /* One fatal alert record and nothing else: 5 byte header plus level and
     * description.  Nothing is encrypted this early, so a second alert would
     * show up as another 7 bytes. */
    ExpectIntEQ(test_ctx.c_len, 7);
    ExpectIntEQ((byte)test_ctx.c_buff[0], 0x15); /* alert content type */
    ExpectIntEQ((byte)test_ctx.c_buff[1], 0x03); /* record version: TLS 1.2, */
    ExpectIntEQ((byte)test_ctx.c_buff[2], 0x03); /* not the TLS 1.1 walked to */
    ExpectIntEQ((byte)test_ctx.c_buff[5], 0x02); /* level: fatal */
    ExpectIntEQ((byte)test_ctx.c_buff[6], 0x46); /* protocol_version (70) */

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Companion to test_tls_no_acceptable_version_alert covering the
 * SendFatalAlertOnly() fallback (WOLFSSL_EXTRA_ALERTS builds only): a
 * VERSION_ERROR must map to protocol_version, not handshake_failure.
 *
 * Reaching the mapping takes a rejection that does not alert on its own, and
 * DTLS is where one is left.  The TLS version checks all alert first, and
 * SendFatalAlertOnly() bails out once a fatal alert has been sent.
 * DoHelloVerifyRequest() does not alert: a HelloVerifyRequest carrying a
 * non-DTLS version returns VERSION_ERROR straight up to ProcessReply.
 */
int test_tls_version_error_alert_mapping(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_EXTRA_ALERTS) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12)
    const byte helloVerifyRequest[] = {
        /* record header: handshake, DTLS 1.0, epoch 0, sequence 0, length 15.
         * A handshake record's version is not checked by GetRecordHeader(). */
        0x16, 0xfe, 0xff,
        0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x0f,
        /* handshake header: HelloVerifyRequest, length 3, message_seq 0,
         * fragment offset 0, fragment length 3 */
        0x03, 0x00, 0x00, 0x03,
        0x00, 0x00,
        0x00, 0x00, 0x00,
        0x00, 0x00, 0x03,
        /* server version: TLS 1.2, i.e. not a DTLS version at all */
        0x03, 0x03,
        /* cookie length: 0 */
        0x00,
    };
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL *ssl_c = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_ALERT_HISTORY h;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
                    wolfDTLSv1_2_client_method, NULL), 0);

    /* First call sends the ClientHello and blocks with nothing to read. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
            (const char*)helloVerifyRequest, sizeof(helloVerifyRequest)), 0);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));

    /* The mapping is what picks the description here. */
    XMEMSET(&h, 0, sizeof(h));
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_tx.level, alert_fatal);
    ExpectIntEQ(h.last_tx.code, 70); /* protocol_version */

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* Test that set_curves_list correctly resolves ECC curve names that fall
 * through the kNistCurves table and reach the wc_ecc_get_curve_idx_from_name
 * fallback path.  The kNistCurves lookup uses a case-sensitive XSTRNCMP, so
 * uppercase names like "SECP384R1" do not match the lowercase "secp384r1"
 * entry; they fall through to the wolfCrypt ECC look-up which uses
 * XSTRCASECMP. */
/* Regression test for the encrypt-then-MAC silent-disable bug.
 *
 * Before the fix, when a client sent a 32-byte session ID in its ClientHello
 * (so the server set ssl->options.resuming = 1) but the server's session
 * cache did not contain that session, DoClientHello would run an
 * encrypt_then_mac decision *before* MatchSuite/SetCipherSpecs had populated
 * ssl->specs.cipher_type.  Because cipher_type was zero-initialized
 * (== stream, not block), the ETM block cleared encThenMac to 0, and the
 * post-MatchSuite block could not re-enable it.  The connection then
 * silently negotiated MAC-then-encrypt instead of encrypt-then-MAC.
 *
 * This test forces a stale-resumption ClientHello against a server with an
 * empty session cache, using a CBC-mode cipher suite, and asserts that the
 * server still negotiates encrypt-then-MAC. */
int test_tls12_etm_failed_resumption(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ENCRYPT_THEN_MAC) && \
    !defined(WOLFSSL_AEAD_ONLY) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && !defined(NO_SHA256) && \
    defined(HAVE_SESSION_TICKET) && defined(HAVE_ECC)
    /* TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 - a CBC suite, where ETM applies. */
    const char* cbcSuite = "ECDHE-RSA-AES128-SHA256";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;

    /* First handshake: establish a session-ID-based session on the client.
     * Disable TLS 1.2 session tickets on both sides so resumption uses the
     * session ID path (not tickets), which is the path the bug lives on. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, cbcSuite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, cbcSuite), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Sanity: the first handshake itself must use ETM. */
    ExpectIntEQ(ssl_s->options.encThenMac, 1);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c); ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s); ctx_s = NULL;

    /* Second handshake against a *fresh* server context (empty cache).  The
     * client offers the saved session, so the server's ClientHello parser
     * sets options.resuming = 1, but HandleTlsResumption then fails to find
     * the session and clears resuming.  Pre-fix, ETM was silently dropped
     * here. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    /* The internal session cache is process-global, so the saved session is
     * still findable via the cache.  Disable lookups on this server SSL
     * directly so that HandleTlsResumption hits its "session lookup failed"
     * path - exactly the scenario the bug fix targets. */
    if (ssl_s != NULL)
        ssl_s->options.sessionCacheOff = 1;
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, cbcSuite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, cbcSuite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_s != NULL) {
        /* The server should NOT have actually resumed (fresh ctx, empty
         * cache). */
        ExpectIntEQ(ssl_s->options.resuming, 0);
        /* And - the regression check - encrypt-then-MAC must still be
         * active. */
        ExpectIntEQ(ssl_s->options.encThenMac, 1);
    }
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->options.encThenMac, 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* RFC 5246 7.4.1.3: a server resuming a TLS 1.2 session ticket MUST reuse the
 * session's cipher suite. The ticket is opaque to the client, so the client
 * cannot rely on the suite being bound inside it and must compare the
 * ServerHello suite against the suite retained in the cached session (F-5811
 * does this for session-ID resumption; it must hold for tickets too). This
 * test establishes a ticket-based session on suite A, rewrites the cached
 * session's suite to B to emulate a server that resumes the ticket under a
 * different suite, and asserts the client aborts the resumption with
 * MATCH_SUITE_ERROR. The client offers both A and B, so it still resumes (a
 * client that does not offer the session's suite does a full handshake,
 * RFC 5246 7.4.1.2). The same server CTX is reused for the second handshake
 * so its ticket key persists. */
int test_tls12_resume_ticket_wrong_suite(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    const char* suite = "ECDHE-RSA-AES128-GCM-SHA256";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL *ssl_c3 = NULL, *ssl_s3 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
#ifdef BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    const char* suiteAB =
        "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384";
    struct test_memio_ctx test_ctx2;
    int ret;
#endif
    struct test_memio_ctx test_ctx3;

    /* First handshake: establish a ticket-based TLS 1.2 session. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, suite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, suite), WOLFSSL_SUCCESS);
    /* Opt the client into TLS 1.2 session tickets so the server issues one. */
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    /* Must be a ticket session to exercise the ticket path. */
    ExpectIntGT(sess->ticketLen, 0);

#ifdef BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    /* Case 1 - downgrading server: change the cached suite from A to B so it
     * no longer matches the suite the server reuses from the ticket (A). B is
     * in the client's list, so the client still offers the ticket. The value
     * only feeds the comparison (the real keys come from the ServerHello
     * suite), so rewriting it is sufficient and safe. The client must reject
     * the resumption against the same server CTX (ticket key persists). */
    ExpectIntEQ(sess != NULL ? sess->cipherSuite : 0,
                TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
    if (sess != NULL)
        sess->cipherSuite = TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384;

    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c2, suiteAB), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s2, suite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ret = test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL);
    ExpectIntNE(ret, 0);
    ExpectIntEQ(ssl_c2->error, WC_NO_ERR_TRACE(MATCH_SUITE_ERROR));
#endif /* BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 */

    /* Case 2 - session that retained no suite (cipherSuite0/cipherSuite both
     * zero), as for an EAP-FAST PAC whose keys come from the session-secret
     * callback. There is nothing to compare against, so the check must be
     * skipped and the resumption must still succeed. */
    if (sess != NULL) {
        sess->cipherSuite0 = 0;
        sess->cipherSuite  = 0;
    }

    XMEMSET(&test_ctx3, 0, sizeof(test_ctx3));
    ExpectIntEQ(test_memio_setup(&test_ctx3, &ctx_c, &ctx_s, &ssl_c3, &ssl_s3,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c3, suite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s3, suite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c3), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c3, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c3, ssl_s3, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c3), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_free(ssl_c3);
    wolfSSL_free(ssl_s3);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_PSK) && \
    (defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256) || \
     defined(WOLFSSL_TLS13))
static const byte test_clear_psk[] = { 0x5a, 0x6b, 0x7c, 0x8d };

static unsigned int test_clear_psk_client_cb(WOLFSSL* ssl, const char* hint,
    char* identity, unsigned int id_max_len, unsigned char* key,
    unsigned int key_max_len)
{
    (void)ssl;
    (void)hint;
    if ((id_max_len == 0) || (key_max_len < sizeof(test_clear_psk)))
        return 0;
    XSTRNCPY(identity, "clear_client", id_max_len);
    XMEMCPY(key, test_clear_psk, sizeof(test_clear_psk));
    return (unsigned int)sizeof(test_clear_psk);
}

static unsigned int test_clear_psk_server_cb(WOLFSSL* ssl, const char* id,
    unsigned char* key, unsigned int key_max_len)
{
    (void)ssl;
    if ((id == NULL) || (key_max_len < sizeof(test_clear_psk)))
        return 0;
    if (XSTRCMP(id, "clear_client") != 0)
        return 0;
    XMEMCPY(key, test_clear_psk, sizeof(test_clear_psk));
    return (unsigned int)sizeof(test_clear_psk);
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
static int test_tls12_clear_resets_options_ex(int psk)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *fresh = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "test";
    char reply[sizeof(msg)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
#if !defined(NO_PSK) && defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)
    if (psk) {
        /* On the CTXs, so the fresh object below is configured alike. */
        wolfSSL_CTX_set_psk_client_callback(ctx_c, test_clear_psk_client_cb);
        wolfSSL_CTX_set_psk_server_callback(ctx_s, test_clear_psk_server_cb);
        ExpectIntEQ(wolfSSL_CTX_set_cipher_list(ctx_c,
                        "ECDHE-PSK-AES128-GCM-SHA256"), WOLFSSL_SUCCESS);
    }
#else
    (void)psk;
#endif
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
#if !defined(NO_PSK) && defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)
    /* The CTX suite list predates the callback; this rebuilds the object's. */
    if (psk)
        wolfSSL_set_psk_server_callback(ssl_s, test_clear_psk_server_cb);
#endif
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Data both ways and a bidirectional close, so record-layer and shutdown
     * state is covered too, not just the handshake. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
                (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
                (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)), 0);
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SUCCESS);
    /* Same CTX, never handshaked, so its Options is what a reset should
     * produce. Created after the handshake so the CTX is fully configured. */
    ExpectNotNull(fresh = wolfSSL_new(ctx_s));
    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);

    if ((ssl_s != NULL) && (fresh != NULL)) {
        /* Negotiated results, kept on purpose for the accessors. */
        ssl_s->options.cipherSuite0 = fresh->options.cipherSuite0;
        ssl_s->options.cipherSuite  = fresh->options.cipherSuite;
        ssl_s->options.hashAlgo     = fresh->options.hashAlgo;
        ssl_s->options.sigAlgo      = fresh->options.sigAlgo;
        ssl_s->options.haveDH       = fresh->options.haveDH;
        /* wolfSSL_get_shutdown() reports a completed bidirectional shutdown
         * from this after a clear, by documented intent. */
        ssl_s->options.shutdownDone = fresh->options.shutdownDone;
        /* Reset only under WOLFSSL_ASYNC_CRYPT. */
        ssl_s->options.asyncState   = fresh->options.asyncState;
        /* Same condition the fields are declared under. */
#if !defined(NO_DH) && !defined(WOLFSSL_OLD_PRIME_CHECK) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
        ssl_s->options.dhDoKeyTest  = fresh->options.dhDoKeyTest;
        ssl_s->options.dhKeyTested  = fresh->options.dhKeyTested;
#endif
        /* // NOLINTNEXTLINE(bugprone-suspicious-memory-comparison) */
        ExpectIntEQ(XMEMCMP(&ssl_s->options, &fresh->options, sizeof(Options)),
                    0);
        if (EXPECT_FAIL()) {
            /* Offsets rather than names: Options is mostly bitfields. */
            const byte* a = (const byte*)&ssl_s->options;
            const byte* b = (const byte*)&fresh->options;
            word32 k;
            for (k = 0; k < (word32)sizeof(Options); k++) {
                if (a[k] != b[k]) {
                    fprintf(stderr, "Options differ at byte %u:"
                            " reused=0x%02x fresh=0x%02x\n", k, a[k], b[k]);
                }
            }
        }
    }

    wolfSSL_free(fresh);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Catches per-connection Options state that wolfSSL_clear() forgets, rather
 * than one field at a time. Every Options is born inside
 * XMEMSET(ssl, 0, sizeof(WOLFSSL)), so padding and bitfield slack are zero in
 * both objects and only written fields can differ. */
int test_tls12_clear_resets_options(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_tls12_clear_resets_options_ex(0), TEST_SUCCESS);
#if !defined(NO_PSK) && defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)
    /* A PSK suite leaves different state behind. */
    ExpectIntEQ(test_tls12_clear_resets_options_ex(1), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* usingPSK_cipher and pskNegotiated describe the suite in use, so a reused
 * object must not carry the previous connection's into a handshake whose
 * policy excuses only PSK suites from presenting a certificate. */
int test_tls_clear_resets_psk_flags(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_PSK) && \
    (defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256) || \
     defined(WOLFSSL_TLS13))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

#if !defined(WOLFSSL_NO_TLS12) && \
    defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_set_psk_client_callback(ssl_c, test_clear_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_clear_psk_server_cb);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "ECDHE-PSK-AES128-GCM-SHA256"),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->options.usingPSK_cipher, 1);
    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->options.usingPSK_cipher, 0);

#ifndef WOLFSSL_NO_CLIENT_AUTH
    /* A client with neither a certificate nor a PSK, on the reused server
     * under a policy that excuses only PSK suites. */
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, NULL,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    if (ssl_s != NULL) {
        wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
        wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    }
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_EXCEPT_PSK, NULL);
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(NO_PEER_CERT));
#endif
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;
#endif /* !WOLFSSL_NO_TLS12 && BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256 */

#ifdef WOLFSSL_TLS13
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_clear_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_clear_psk_server_cb);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->options.pskNegotiated, 1);
    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->options.pskNegotiated, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && \
    ((!defined(NO_PSK) && \
      defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)) || \
     defined(BUILD_TLS_DH_anon_WITH_AES_128_CBC_SHA))
/* Put a genuine server Certificate behind the ServerHello of a suite that
 * sends none, and expect the client to refuse it. */
static int test_tls12_server_cert_no_cert_suite_ex(const char* suite, int psk)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char cert[8192];
    int certSz = 0;
    const char* msg = NULL;
    int msgSz = 0;
    int i;

    /* Copy the Certificate record out of an ordinary server flight */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_s), 1);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    for (i = 0; test_memio_get_message(&test_ctx, 1, &msg, &msgSz, i) == 0;
            i++) {
        if (msgSz > RECORD_HEADER_SZ && msg[RECORD_HEADER_SZ] == certificate) {
            certSz = (int)sizeof(cert);
            ExpectIntEQ(test_memio_copy_message(&test_ctx, 1, cert, &certSz,
                            i), 0);
        }
    }
    ExpectIntGT(certSz, 0);
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    if (psk) {
#if !defined(NO_PSK) && defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)
        wolfSSL_CTX_set_psk_client_callback(ctx_c, test_clear_psk_client_cb);
        wolfSSL_CTX_set_psk_server_callback(ctx_s, test_clear_psk_server_cb);
#endif
    }
    else {
#ifdef BUILD_TLS_DH_anon_WITH_AES_128_CBC_SHA
        ExpectIntEQ(wolfSSL_CTX_allow_anon_cipher(ctx_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_allow_anon_cipher(ctx_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_SetTmpDH_file(ctx_s, dhParamFile,
                        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    }
    ExpectIntEQ(wolfSSL_CTX_set_cipher_list(ctx_c, suite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_cipher_list(ctx_s, suite), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_s), 1);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    for (i = 0; test_memio_get_message(&test_ctx, 1, &msg, &msgSz, i) == 0;
            i++) {
        ExpectFalse(msgSz > RECORD_HEADER_SZ &&
                    msg[RECORD_HEADER_SZ] == certificate);
    }
    /* i is now the message count, the index of the injected record */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, cert, certSz), 0);
    ExpectIntEQ(test_memio_move_message(&test_ctx, 1, i, 1), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WC_NO_ERR_TRACE(OUT_OF_ORDER_E));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

int test_tls12_server_cert_no_cert_suite(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
#if !defined(NO_PSK) && defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)
    ExpectIntEQ(test_tls12_server_cert_no_cert_suite_ex(
                    "ECDHE-PSK-AES128-GCM-SHA256", 1), TEST_SUCCESS);
#endif
#ifdef BUILD_TLS_DH_anon_WITH_AES_128_CBC_SHA
    ExpectIntEQ(test_tls12_server_cert_no_cert_suite_ex("ADH-AES128-SHA", 0),
                TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* The server takes a client Certificate or ClientKeyExchange only in a full
 * handshake, after it has sent ServerHelloDone. */
int test_tls12_client_flight_state(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE)
    static const byte cke[] = {
        0x16, 0x03, 0x03, 0x00, 0x06, /* handshake record */
        0x10, 0x00, 0x00, 0x02, 0x01, 0x04 /* ClientKeyExchange */
    };
    static const byte cert[] = {
        0x16, 0x03, 0x03, 0x00, 0x07, /* handshake record */
        0x0b, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00 /* empty Certificate */
    };
    static const struct {
        int isCert;
        int resume;
        int afterFlight;
    } cases[] = {
        { 0, 0, 0 }, /* behind the ClientHello of a full handshake */
        { 1, 0, 0 },
        { 0, 1, 0 }, /* behind the ClientHello of a resumption */
        { 0, 1, 1 }, /* after the server's abbreviated flight */
        { 1, 1, 1 },
    };
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    const byte* msg;
    int msgSz;
    size_t i;

    for (i = 0; i < XELEM_CNT(cases); i++) {
        msg = cases[i].isCert ? cert : cke;
        msgSz = cases[i].isCert ? (int)sizeof(cert) : (int)sizeof(cke);

        if (cases[i].resume) {
            /* A new session each time, the fatal alert invalidates it */
            XMEMSET(&test_ctx, 0, sizeof(test_ctx));
            ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                &ssl_s, wolfTLSv1_2_client_method, wolfTLSv1_2_server_method),
                0);
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
            wolfSSL_free(ssl_c);
            ssl_c = NULL;
            wolfSSL_free(ssl_s);
            ssl_s = NULL;
        }

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
        if (cases[i].resume) {
            ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        if (cases[i].afterFlight) {
            ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(wolfSSL_session_reused(ssl_s), 1);
            ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                (const char*)msg, msgSz), 0);
        }
        else {
            /* Both records are buffered before the server replies */
            ExpectIntEQ(wolfSSL_inject(ssl_s, test_ctx.s_buff, test_ctx.s_len),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_inject(ssl_s, msg, msgSz), WOLFSSL_SUCCESS);
            test_memio_clear_buffer(&test_ctx, 0);
        }
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1),
            WC_NO_ERR_TRACE(OUT_OF_ORDER_E));

        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        wolfSSL_free(ssl_s);
        ssl_s = NULL;
        wolfSSL_SESSION_free(sess);
        sess = NULL;
    }

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_get_session() hands the application a pointer without taking a
 * reference, so a server reusing the object must not free the session out
 * from under it. */
int test_tls12_clear_keeps_borrowed_session(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_SESSION_CACHE) && \
    defined(WOLFSSL_PEM_TO_DER) && \
    (!defined(WOLFSSL_BLIND_PRIVATE_KEY) || defined(OPENSSL_EXTRA) || \
     defined(WOLFSSL_WPAS_SMALL) || defined(WOLFSSL_COPY_CERT) || \
     defined(WOLFSSL_COPY_KEY))
    /* Loads PEM credentials, and needs wolfSSL_get_session() and a server
     * whose key outlives the handshake: FreeHandshakeResources() unloads a
     * key the object owns, which with blinding is its own copy, and
     * wolfSSL_clear() then has none to re-arm the suites with. */
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* borrowed = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(borrowed = wolfSSL_get_session(ssl_s));
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->session->peerAuthOk, 1);

    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    /* Still the application's to read, and holding nothing of the connection
     * that ended. */
    if (ssl_s != NULL)
        ExpectPtrEq(ssl_s->session, borrowed);
    ExpectIntEQ(borrowed->peerAuthOk, 0);
    ExpectIntEQ(borrowed->haveAltSessionID, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* An external PSK means this client is not asked for a certificate. Left to
 * stand, the next client on a reused object is not asked either, and then
 * fails the check that one was presented. */
int test_tls13_psk_clear_restores_verify_peer(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    !defined(NO_PSK) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    /* Only a PSK suite excuses the certificate. */
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_EXCEPT_PSK, NULL);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_clear_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_clear_psk_server_cb);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->options.usingPSK_cipher, 1);
        /* The configured mode outlives the connection. */
        ExpectIntEQ(ssl_s->options.verifyPeer, 1);
    }

    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->options.usingPSK_cipher, 0);

    /* A second client, with a certificate and no PSK, on the reused object. */
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, NULL,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    if (ssl_s != NULL) {
        wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
        wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->options.havePeerCert, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE)
/* Puts id into the empty session ID of a captured ClientHello */
static void test_hello_add_session_id(byte* hello, int* helloSz,
                                      const byte* id, int dtls)
{
    int recHdr = dtls ? DTLS_RECORD_HEADER_SZ : RECORD_HEADER_SZ;
    int sidOff = recHdr + (dtls ? DTLS_HANDSHAKE_HEADER_SZ :
                           HANDSHAKE_HEADER_SZ) + VERSION_SZ + RAN_LEN;
    word16 recSz = 0;
    word32 hsSz = 0;

    XMEMMOVE(hello + sidOff + 1 + ID_LEN, hello + sidOff + 1,
             (size_t)(*helloSz - sidOff - 1));
    hello[sidOff] = ID_LEN;
    XMEMCPY(hello + sidOff + 1, id, ID_LEN);
    *helloSz += ID_LEN;
    ato16(hello + recHdr - OPAQUE16_LEN, &recSz);
    c16toa((word16)(recSz + ID_LEN), hello + recHdr - OPAQUE16_LEN);
    ato24(hello + recHdr + 1, &hsSz);
    c32to24(hsSz + ID_LEN, hello + recHdr + 1);
    if (dtls) {
        /* fragment length */
        ato24(hello + recHdr + 9, &hsSz);
        c32to24(hsSz + ID_LEN, hello + recHdr + 9);
    }
}

static int test_ticket_declined_no_id_resumption_ex(int dtls,
                                                    int noTicketTls12,
                                                    int noEncCb,
                                                    int blankTicket)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL *ssl_c3 = NULL, *ssl_s3 = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    method_provider method_c = wolfTLSv1_2_client_method;
    method_provider method_s = wolfTLSv1_2_server_method;
    int recHdr = dtls ? DTLS_RECORD_HEADER_SZ : RECORD_HEADER_SZ;
    int sidOff = recHdr + (dtls ? DTLS_HANDSHAKE_HEADER_SZ :
                           HANDSHAKE_HEADER_SZ) + VERSION_SZ + RAN_LEN;
    byte ticket[SESSION_TICKET_LEN];
    word32 ticketSz = 64;
    byte hello[2048];
    int helloSz = (int)sizeof(hello) - ID_LEN;

#ifdef WOLFSSL_DTLS
    if (dtls) {
        method_c = wolfDTLSv1_2_client_method;
        method_s = wolfDTLSv1_2_server_method;
    }
#endif
    XMEMSET(ticket, 0x5a, sizeof(ticket));

    /* No ticket, so the server keeps the session in its cache. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    method_c, method_s), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntEQ(sess != NULL ? sess->sessionIDSz : 0, ID_LEN);

    /* A ticket the server can decrypt, so only noTicketTls12 declines it */
    if (noTicketTls12) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c3,
                        &ssl_s3, method_c, method_s), 0);
        ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c3), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c3, ssl_s3, 10, NULL), 0);
        ticketSz = (word32)sizeof(ticket);
        ExpectIntEQ(wolfSSL_get_SessionTicket(ssl_c3, ticket, &ticketSz),
                    WOLFSSL_SUCCESS);
        ExpectIntGT(ticketSz, 0);
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    method_c, method_s), 0);
    if (noTicketTls12)
        ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s2), WOLFSSL_SUCCESS);
    if (noEncCb)
        ExpectIntEQ(wolfSSL_CTX_set_TicketEncCb(ctx_s, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    if (blankTicket) {
        ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    }
    else {
        ExpectIntEQ(wolfSSL_set_SessionTicket(ssl_c2, ticket, ticketSz),
                    WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);

    ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, (char*)hello, &helloSz,
                    0), 0);
    ExpectIntGT(helloSz, sidOff);
    ExpectIntEQ(helloSz > sidOff ? hello[sidOff] : -1,
                blankTicket ? ID_LEN : 0);
    if (EXPECT_SUCCESS() && sess != NULL && !blankTicket)
        test_hello_add_session_id(hello, &helloSz, sess->sessionID, dtls);
    test_memio_clear_buffer(&test_ctx, 0);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (char*)hello,
                    helloSz), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s2), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s2, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), 0);
    /* The DTLS server still asks for a cookie */
    if (dtls) {
        ExpectIntGT(test_ctx.c_len, recHdr);
        ExpectIntEQ(test_ctx.c_buff[recHdr], hello_verify_request);
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_free(ssl_c3);
    wolfSSL_free(ssl_s3);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A server given a ticket does not resume by the session ID next to it (RFC
 * 5077 Section 3.4). A wolfSSL client sends none, so the test adds one. */
int test_tls12_ticket_declined_no_id_resumption(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE)
    ExpectIntEQ(test_ticket_declined_no_id_resumption_ex(0, 0, 0, 0),
                TEST_SUCCESS);
    ExpectIntEQ(test_ticket_declined_no_id_resumption_ex(0, 1, 0, 0),
                TEST_SUCCESS);
    ExpectIntEQ(test_ticket_declined_no_id_resumption_ex(0, 0, 1, 0),
                TEST_SUCCESS);
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_NO_HVR_ON_RESUME)
    /* Only the stateless check can resume before the cookie exchange */
    ExpectIntEQ(test_ticket_declined_no_id_resumption_ex(1, 0, 0, 0),
                TEST_SUCCESS);
    ExpectIntEQ(test_ticket_declined_no_id_resumption_ex(1, 1, 0, 0),
                TEST_SUCCESS);
    ExpectIntEQ(test_ticket_declined_no_id_resumption_ex(1, 0, 1, 0),
                TEST_SUCCESS);
    ExpectIntEQ(test_ticket_declined_no_id_resumption_ex(1, 0, 0, 1),
                TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* mutual_auth is an alternative to failNoCert in the full handshake, so
 * resumption has to agree. */
int test_tls12_resume_ticket_mutual_auth(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s2, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_mutual_auth(ssl_s2, 1), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    test_memio_do_handshake(ssl_c2, ssl_s2, 20, NULL);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), 0);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A post-handshake-auth server records no outcome, so it must still resume.
 * Authenticating afterwards is an outcome, and a session written then
 * records it even though the connection was resumed. */
int test_tls13_resume_psk_post_handshake_auth(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "hello wolfssl!";
    char readBuf[sizeof(msg)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_allow_post_handshake_auth(ctx_c), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT | WOLFSSL_VERIFY_POST_HANDSHAKE,
        NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->session->peerAuthOk, 0);

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT | WOLFSSL_VERIFY_POST_HANDSHAKE,
        NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 1);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* The server's write carries the CertificateRequest, the client's reply
     * the certificate. */
    ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg) - 1),
        (int)sizeof(msg) - 1);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf) - 1),
        (int)sizeof(msg) - 1);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg) - 1),
        (int)sizeof(msg) - 1);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf) - 1),
        (int)sizeof(msg) - 1);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->options.havePeerVerify, 1);
    /* A session written now records the authentication. */
    ExpectIntEQ(wolfSSL_send_SessionTicket(ssl_s), WOLFSSL_SUCCESS);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->session->peerAuthOk, 1);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* TLS 1.3: a PSK must not stand in for the required client certificate. */
int test_tls13_resume_psk_client_auth(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_SESSION_CACHE) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    byte readBuf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Drives the NewSessionTicket onto the client session. */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->session->peerAuthOk, 0);

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    /* The skipped PSK becomes a full handshake. */
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(NO_PEER_CERT));

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* failNoCertxPSK excuses a PSK, not a ticket. A ticket minted by a
 * certificate session that never authenticated its client must not resume
 * under it, matching TLS 1.2 and the full handshake the same client gets. */
int test_tls13_resume_ticket_fail_except_psk(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_SESSION_CACHE) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    byte readBuf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Drives the NewSessionTicket onto the client session. */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    /* Nothing authenticated the client. */
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->session->peerAuthOk, 0);

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_EXCEPT_PSK, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    /* Premise: the exempting flag is the only one set. */
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->options.failNoCertxPSK, 1);
        ExpectIntEQ(ssl_s->options.failNoCert, 0);
        ExpectIntEQ(ssl_s->options.mutualAuth, 0);
    }
    /* The skipped PSK becomes a full handshake, which the certificate-less
     * client cannot satisfy either. */
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(NO_PEER_CERT));

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* With post-handshake auth the ticket's missing client auth is deferred, not
 * excused: the later empty Certificate must still fail failNoCertxPSK. */
int test_tls13_resume_ticket_fail_except_psk_post_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "hello wolfssl!";
    char readBuf[sizeof(msg)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_allow_post_handshake_auth(ctx_c), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->session->peerAuthOk, 0);

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_EXCEPT_PSK | WOLFSSL_VERIFY_POST_HANDSHAKE, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 1);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* The certificate-less client answers with an empty Certificate. */
    ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg) - 1),
        (int)sizeof(msg) - 1);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf) - 1),
        (int)sizeof(msg) - 1);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg) - 1),
        (int)sizeof(msg) - 1);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf) - 1),
        WOLFSSL_FATAL_ERROR);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(NO_PEER_CERT));

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A ticket from an external-PSK connection keeps its exemption through
 * post-handshake auth. */
int test_tls13_resume_psk_ticket_fail_except_psk_post_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_PSK) && !defined(NO_CERTS) && !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "hello wolfssl!";
    char readBuf[sizeof(msg)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_allow_post_handshake_auth(ctx_c), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_clear_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_clear_psk_server_cb);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    /* Only the ticket is offered this time. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_EXCEPT_PSK | WOLFSSL_VERIFY_POST_HANDSHAKE, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 1);
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->options.usingPSK_cipher, 1);
        ExpectIntEQ(ssl_s->session->isPSK, 1);
    }
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* The certificate-less client answers with an empty Certificate. */
    ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg) - 1),
        (int)sizeof(msg) - 1);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf) - 1),
        (int)sizeof(msg) - 1);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg) - 1),
        (int)sizeof(msg) - 1);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf) - 1),
        (int)sizeof(msg) - 1);
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->error, 0);
        ExpectIntEQ(ssl_s->options.havePeerCert, 0);
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The other half: a ticket from an external-PSK session carries the PSK, so
 * failNoCertxPSK still excuses it, and so does the ticket that resumption
 * issues in turn. */
int test_tls13_resume_psk_ticket_fail_except_psk_ok(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_SESSION_CACHE) && !defined(NO_PSK) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL, *sess2 = NULL;
    struct test_memio_ctx test_ctx;
    byte readBuf[16];
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_clear_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_clear_psk_server_cb);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    /* The PSK authenticated the client, so no certificate was recorded. */
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->session->isPSK, 1);
        ExpectIntEQ(ssl_s->session->peerAuthOk, 0);
    }

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    /* The first resumption, then one from the ticket it issued. */
    for (i = 0; i < 2; i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                        &ssl_s, wolfTLSv1_3_client_method,
                        wolfTLSv1_3_server_method), 0);
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
        wolfSSL_set_verify(ssl_s,
            WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_EXCEPT_PSK, NULL);
        wolfSSL_set_psk_client_callback(ssl_c, test_clear_psk_client_cb);
        wolfSSL_set_psk_server_callback(ssl_s, test_clear_psk_server_cb);
        ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
        ExpectIntEQ(wolfSSL_session_reused(ssl_s), 1);
        ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectNotNull(sess2 = wolfSSL_get1_session(ssl_c));
        wolfSSL_SESSION_free(sess);
        sess = sess2;
        sess2 = NULL;
        wolfSSL_free(ssl_c); ssl_c = NULL;
        wolfSSL_free(ssl_s); ssl_s = NULL;
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A session that did authenticate the client must still resume. */
int test_tls13_resume_psk_client_auth_ok(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_SESSION_CACHE) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    byte readBuf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    /* CTXs first: credentials must precede the objects inheriting them. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->session->peerAuthOk, 1);

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The outcome has to survive an i2d/d2i external cache. No internal cache and
 * no ticket, so only the deserialized session can carry it. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(OPENSSL_EXTRA) && \
    defined(HAVE_EXT_CACHE) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
static byte test_extcache_der[2048];
static int  test_extcache_derSz = 0;
static int  test_extcache_gets  = 0;

static int test_extcache_new_cb(WOLFSSL* ssl, WOLFSSL_SESSION* sess)
{
    unsigned char* p = test_extcache_der;
    int sz;

    (void)ssl;
    sz = wolfSSL_i2d_SSL_SESSION(sess, NULL);
    if ((sz > 0) && (sz <= (int)sizeof(test_extcache_der))) {
        sz = wolfSSL_i2d_SSL_SESSION(sess, &p);
        if (sz > 0)
            test_extcache_derSz = sz;
    }
    return 0;
}

static WOLFSSL_SESSION* test_extcache_get_cb(WOLFSSL* ssl,
    const unsigned char* id, int len, int* ref)
{
    const unsigned char* p = test_extcache_der;

    (void)ssl;
    (void)id;
    (void)len;
    test_extcache_gets++;
    /* A fresh object each time, so wolfSSL owns it. */
    *ref = 0;
    if (test_extcache_derSz <= 0)
        return NULL;
    return wolfSSL_d2i_SSL_SESSION(NULL, &p, (long)test_extcache_derSz);
}
#endif

int test_tls12_ext_cache_client_auth_resume(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(OPENSSL_EXTRA) && \
    defined(HAVE_EXT_CACHE) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;

    test_extcache_derSz = 0;
    test_extcache_gets  = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    /* CTXs first: credentials must precede the objects inheriting them. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                WOLFSSL_SUCCESS);
    /* Only the external cache answers. */
    if (ctx_s != NULL) {
        wolfSSL_CTX_set_session_cache_mode(ctx_s,
            WOLFSSL_SESS_CACHE_SERVER | WOLFSSL_SESS_CACHE_NO_INTERNAL);
        wolfSSL_CTX_sess_set_new_cb(ctx_s, test_extcache_new_cb);
        wolfSSL_CTX_sess_set_get_cb(ctx_s, test_extcache_get_cb);
    }
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->session->peerAuthOk, 1);
    ExpectIntGT(test_extcache_derSz, 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    /* The server can only get it back through d2i. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_set_verify(ssl_s2,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntGT(test_extcache_gets, 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A ticket minted under VERIFY_NONE, replayed on the same CTX against a
 * connection requiring a client certificate, must be declined. */
int test_tls12_resume_ticket_client_auth(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntGT(sess->ticketLen, 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->session->peerAuthOk, 0);

    /* Same CTX, so the ticket decrypts. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s2,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);

    /* The decline becomes a full handshake. */
    ExpectIntNE(test_memio_do_handshake(ssl_c2, ssl_s2, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), 0);
    if (ssl_s2 != NULL) {
        ExpectIntEQ(ssl_s2->options.resuming, 0);
        /* Rejected for the certificate, not accepted off the ticket. */
        ExpectIntEQ(ssl_s2->error, WC_NO_ERR_TRACE(NO_PEER_CERT));
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Which server policies require a client certificate. The client holds none,
 * so only the server's policy ends the handshake. WOLFSSL_VERIFY_NONE waives
 * client auth as it does in OpenSSL, and wolfSSL_mutual_auth() turns
 * verifyPeer on so the certificate it requires is actually asked for. Every
 * site deciding this goes through ClientAuthRequired(), so they cannot drift
 * apart; see test_wolfSSL_verify_tls13_failnocert_only for the TLS 1.3 half. */
int test_tls12_client_auth_flags_enforced(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_RSA)
    int i;

    for (i = 0; i < 10; i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int wantCert = (i < 4) || (i == 7) || (i == 8);

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method),
                    0);
        if (i >= 8) {
            /* Inherited by the objects created below. */
            ExpectIntEQ(wolfSSL_CTX_mutual_auth(ctx_s, 1), 0);
            if (i == 9)
                ExpectIntEQ(wolfSSL_CTX_mutual_auth(ctx_s, 0), 0);
        }
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method),
                    0);
        switch (i) {
            case 0:
                ExpectIntEQ(wolfSSL_mutual_auth(ssl_s, 1), 0);
                /* Asks for the certificate; the requirement itself stays
                 * in mutualAuth, so nothing else is disturbed. */
                if (ssl_s != NULL) {
                    ExpectIntEQ(ssl_s->options.verifyPeer, 1);
                    ExpectIntEQ(ssl_s->options.verifyNone, 0);
                    ExpectIntEQ(ssl_s->options.failNoCert, 0);
                    ExpectIntEQ(ssl_s->options.mutualAuth, 1);
                }
#if defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA) || defined(HAVE_STUNNEL) || \
    defined(WOLFSSL_NGINX) || defined(WOLFSSL_HAPROXY) || defined(HAVE_LIGHTY)
                ExpectIntEQ(wolfSSL_get_verify_mode(ssl_s),
                    WOLFSSL_VERIFY_PEER);
#endif
                break;
            case 1:
                wolfSSL_set_verify(ssl_s,
                    WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
                break;
            case 2:
                wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
                    WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
                break;
            case 3:
                /* Not a PSK suite, so the PSK exemption does not apply. */
                wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
                    WOLFSSL_VERIFY_FAIL_EXCEPT_PSK, NULL);
                break;
            case 4:
                wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
                break;
            case 5:
                /* An explicit WOLFSSL_VERIFY_NONE afterwards waives it. */
                ExpectIntEQ(wolfSSL_mutual_auth(ssl_s, 1), 0);
                wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
                break;
            case 6:
                /* Turned off again, nothing of it remains. */
                ExpectIntEQ(wolfSSL_mutual_auth(ssl_s, 1), 0);
                ExpectIntEQ(wolfSSL_mutual_auth(ssl_s, 0), 0);
                break;
            case 7:
                /* Turning it off leaves a requirement set separately. */
                wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
                    WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
                ExpectIntEQ(wolfSSL_mutual_auth(ssl_s, 1), 0);
                ExpectIntEQ(wolfSSL_mutual_auth(ssl_s, 0), 0);
                break;
            default:
                /* Configured on the CTX above. */
                break;
        }

        if (wantCert) {
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
            if (ssl_s != NULL)
                ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(NO_PEER_CERT));
        }
        else {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
            if (ssl_s != NULL)
                ExpectIntEQ(ssl_s->error, 0);
        }
        if (ssl_s != NULL)
            ExpectIntEQ(ssl_s->options.havePeerCert, 0);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* failNoCertxPSK requires a client certificate on a non-PSK suite, so a ticket
 * minted without client auth must not resume into it either. The suite judged
 * is the resumed session's, which is why the gate is given it explicitly. */
int test_tls12_resume_ticket_fail_except_psk(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntGT(sess->ticketLen, 0);

    /* Same CTX, so the ticket decrypts. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s2, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_EXCEPT_PSK, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    /* Premise: the exempting flag is the only one set. */
    if (ssl_s2 != NULL) {
        ExpectIntEQ(ssl_s2->options.failNoCertxPSK, 1);
        ExpectIntEQ(ssl_s2->options.failNoCert, 0);
        ExpectIntEQ(ssl_s2->options.mutualAuth, 0);
    }

    ExpectIntNE(test_memio_do_handshake(ssl_c2, ssl_s2, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), 0);
    if (ssl_s2 != NULL) {
        ExpectIntEQ(ssl_s2->options.resuming, 0);
        ExpectIntEQ(ssl_s2->options.peerAuthGood, 0);
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* An empty client Certificate is rejected at the Certificate message from
 * TLS 1.2 on, but before that the rejection is left to the later
 * DoClientKeyExchange check, so the server reads one more message first. Both
 * end in NO_PEER_CERT, so only the message count shows which fired. */
int test_tls1x_empty_cert_reject_point(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    !defined(NO_RSA) && !defined(NO_SHA)
    int i;

    for (i = 0; i < 2; i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        i ? wolfTLSv1_2_client_method
                          : wolfTLSv1_1_client_method,
                        i ? wolfTLSv1_2_server_method
                          : wolfTLSv1_1_server_method), 0);
        /* verifyPeer so the CertificateRequest is sent; the client holds no
         * certificate, so it answers with an empty one. */
        wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
            WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

        ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
        if (ssl_s != NULL) {
            ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(NO_PEER_CERT));
            ExpectIntEQ(ssl_s->msgsReceived.got_certificate, 1);
            /* TLS 1.2 stops at the Certificate; TLS 1.1 reads on. */
            ExpectIntEQ(ssl_s->msgsReceived.got_client_key_exchange, !i);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* verifyPostHandshake defers when the certificate is demanded, so the
 * enclosing handshake sends no CertificateRequest and completes without one.
 * It must not also excuse an empty Certificate that arrives anyway: nothing
 * rejects an unsolicited one before ProcessPeerCerts, so its empty-cert rule
 * has to stay independent of the deferral. */
int test_tls13_pha_unsolicited_blank_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_POST_HANDSHAKE | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT,
        NULL);
    /* No conforming client sends this, so ask for it directly. */
    if (ssl_c != NULL)
        ssl_c->options.sendVerify = SEND_BLANK_CERT;

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    if (ssl_s != NULL) {
        /* It reached the rule rather than being refused earlier. */
        ExpectIntEQ(ssl_s->msgsReceived.got_certificate, 1);
        ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(NO_PEER_CERT));
        ExpectIntEQ(ssl_s->options.havePeerCert, 0);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A certificate the server did not ask for is parsed but not verified, so it
 * is not client auth and must not be recorded as such for resumption. */
int test_tls13_unsolicited_cert_not_recorded(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_SESSION_CACHE) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    byte readBuf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    /* No conforming client sends these unasked, so ask for them directly.
     * The hash is normally taken from the CertificateRequest. */
    if (ssl_c != NULL) {
        ssl_c->options.sendVerify = SEND_CERT;
        ssl_c->options.hashAlgo = sha256_mac;
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    if (ssl_s != NULL) {
        /* Premise: the certificate and its proof were accepted. */
        ExpectIntEQ(ssl_s->options.havePeerCert, 1);
        ExpectIntEQ(ssl_s->options.havePeerVerify, 1);
        ExpectIntEQ(ssl_s->session->peerAuthOk, 0);
    }
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    /* Requiring a certificate now means a full handshake. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->options.havePeerCert, 1);
        /* Asked for and verified this time, so it counts. */
        ExpectIntEQ(ssl_s->session->peerAuthOk, 1);
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* verifyPostHandshake defers the request only in TLS 1.3. A TLS 1.2 full
 * handshake still demands the certificate, so resumption must not read the
 * flag as a waiver. */
int test_tls12_resume_ticket_post_handshake_auth(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntGT(sess->ticketLen, 0);

    /* Same CTX, so the ticket decrypts. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s2, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT | WOLFSSL_VERIFY_POST_HANDSHAKE,
        NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    /* Premise: the flag really is set on a TLS 1.2 connection. */
    if (ssl_s2 != NULL)
        ExpectIntEQ(ssl_s2->options.verifyPostHandshake, 1);

    /* The decline becomes a full handshake. */
    ExpectIntNE(test_memio_do_handshake(ssl_c2, ssl_s2, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), 0);
    if (ssl_s2 != NULL) {
        ExpectIntEQ(ssl_s2->options.resuming, 0);
        ExpectIntEQ(ssl_s2->error, WC_NO_ERR_TRACE(NO_PEER_CERT));
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A client that does present its certificate must still abbreviate. */
int test_tls12_resume_ticket_client_auth_ok(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    /* CTXs first: credentials must precede the objects inheriting them. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->session->peerAuthOk, 1);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s2,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* useTicket and peerAuthOk are per-handshake: an object reused with
 * wolfSSL_clear() must not carry either into the next ClientHello, or the
 * retained session is resumed for a client that never held it. The id offered
 * below is dropped from the cache, so only stale state could resume it. */
int test_tls12_reuse_clears_use_ticket(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_CERTS) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL, *ctx_s2 = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_c2 = NULL, *ssl_c3 = NULL;
    WOLFSSL *ssl_s = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL, *sessS = NULL;
    struct test_memio_ctx test_ctx;
    int useTicketAfterClear = -1;
    int peerAuthAfterClear = -1;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    /* CTXs first: credentials must precede the objects inheriting them. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->options.useTicket, 1);
#ifndef WOLFSSL_NO_CLIENT_AUTH
        ExpectIntEQ(ssl_s->session->peerAuthOk, 1);
#endif
    }
    /* A different statement on the client, and unread there. */
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->session->peerAuthOk, 0);

    /* From a server issuing no tickets, so the next ClientHello carries a
     * session id only. Not modified in place: it may be cache-backed. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s2, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c2));
    /* Premise, not the fix: a ticket would resume legitimately. */
    ExpectIntEQ(sess->ticketLen, 0);
    /* The two ends share one cache in-process. */
    ExpectIntEQ(wolfSSL_SSL_CTX_remove_session(ctx_s2, sess), 1);

    ExpectNotNull(sessS = wolfSSL_get1_session(ssl_s));
    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    /* The object starts over with a session of its own; what the
     * application holds is left alone. */
    if (ssl_s != NULL)
        ExpectTrue(ssl_s->session != sessS);
#ifndef WOLFSSL_NO_CLIENT_AUTH
    ExpectIntEQ(sessS->peerAuthOk, 1);
#endif
    /* Assert last, or a failure here skips the behavioural half. */
    if (ssl_s != NULL) {
        useTicketAfterClear = ssl_s->options.useTicket;
        peerAuthAfterClear = ssl_s->session->peerAuthOk;
    }

    /* Point the reused server at the new transport. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c3, NULL,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    if (ssl_s != NULL) {
        wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
        wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    }
    ExpectIntEQ(wolfSSL_set_session(ssl_c3, sess), WOLFSSL_SUCCESS);
    /* May fail; what matters is it did not hand over the retained session. */
    if ((ssl_c3 != NULL) && (ssl_s != NULL))
        test_memio_do_handshake(ssl_c3, ssl_s, 10, NULL);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->options.resuming, 0);
    ExpectIntEQ(useTicketAfterClear, 0);
    ExpectIntEQ(peerAuthAfterClear, 0);

    wolfSSL_SESSION_free(sess);
    wolfSSL_SESSION_free(sessS);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_c3);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_s2);
#endif
    return EXPECT_RESULT();
}

/* Without the compat layer a server unloads the credentials it owns when a
 * handshake ends, and these builds give each object its own copy, so such a
 * server cannot be cleared for reuse. */
#if !defined(NO_CERTS) && !defined(OPENSSL_EXTRA) && \
    !defined(WOLFSSL_WPAS_SMALL) && (defined(WOLFSSL_BLIND_PRIVATE_KEY) || \
    defined(WOLFSSL_COPY_KEY) || defined(WOLFSSL_COPY_CERT))
    #define TEST_CLEAR_SERVER_UNLOADS_CREDS
#endif

#ifdef HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES
#define TEST_CLEAR_PSK     0x01 /* ECDHE-PSK suite */
#define TEST_CLEAR_TICKET  0x02 /* client asks for a session ticket */
#define TEST_CLEAR_ALPN    0x04 /* client offers ALPN */
#define TEST_CLEAR_SCR     0x08 /* secure renegotiation on both sides */
#define TEST_CLEAR_STOP_C  0x10 /* client stops with its ClientHello unsent */
#define TEST_CLEAR_STOP_S  0x20 /* server stops, its whole flight unsent */
#define TEST_CLEAR_BAD_CA  0x40 /* client does not trust the server */
#define TEST_CLEAR_CA_NAMES 0x80 /* both sides list CA names */
#define TEST_CLEAR_DHE     0x100 /* DHE-RSA suite */

/* Compare an object reused with wolfSSL_clear() against one that never
 * connected. Words that differ between two never-connected objects (pointers
 * to their own allocations, generated values) say nothing and are skipped. */
static int test_clear_cmp(const WOLFSSL* reused, const WOLFSSL* fresh,
    const WOLFSSL* fresh2)
{
    EXPECT_DECLS;
    WOLFSSL* r = NULL;
    const byte* a;
    const byte* b;
    const byte* c;
    word32 k;
    int diffs = 0;

    ExpectNotNull(r = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if ((r == NULL) || (reused == NULL) || (fresh == NULL) ||
            (fresh2 == NULL)) {
        XFREE(r, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return EXPECT_RESULT();
    }
    XMEMCPY(r, reused, sizeof(WOLFSSL));

    /* Negotiated results, kept on purpose for the accessors. */
    r->options.cipherSuite0 = fresh->options.cipherSuite0;
    r->options.cipherSuite  = fresh->options.cipherSuite;
    r->options.hashAlgo     = fresh->options.hashAlgo;
    r->options.sigAlgo      = fresh->options.sigAlgo;
    r->options.peerHashAlgo = fresh->options.peerHashAlgo;
    r->options.peerSigAlgo  = fresh->options.peerSigAlgo;
#ifndef NO_DH
    r->options.dhKeySz      = fresh->options.dhKeySz;
#endif
    /* wolfSSL_get_shutdown() reports a completed bidirectional shutdown
     * from this after a clear, by documented intent. */
    r->options.shutdownDone = fresh->options.shutdownDone;
    /* Reset only under WOLFSSL_ASYNC_CRYPT. */
    r->options.asyncState   = fresh->options.asyncState;
#if !defined(NO_DH) && !defined(WOLFSSL_OLD_PRIME_CHECK) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* The parameters were checked, and are the same ones. */
    r->options.dhKeyTested  = fresh->options.dhKeyTested;
#endif
#ifndef NO_DH
    /* Not reset by wolfSSL_clear() yet. A server's own parameters may already
     * be gone, freed at the end of a handshake or replaced by a client's FFDHE
     * group, so what is left depends on the last connection. */
    r->buffers.serverDH_P   = fresh->buffers.serverDH_P;
    r->buffers.serverDH_G   = fresh->buffers.serverDH_G;
    r->buffers.weOwnDH      = fresh->buffers.weOwnDH;
    r->options.haveDH       = fresh->options.haveDH;
#if !defined(WOLFSSL_OLD_PRIME_CHECK) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    r->options.dhDoKeyTest  = fresh->options.dhDoKeyTest;
#endif
#endif
    /* A client keeps its session for resumption. */
#ifndef NO_CLIENT_CACHE
    r->clientSession = fresh->clientSession;
#endif
    /* Configuration, but a client also takes the ticket lifetime into it. */
    r->timeout = fresh->timeout;
    /* Rebuilt in an allocation of its own. */
    r->suites = fresh->suites;
    /* Unfiltered list, kept once a version has filtered it. */
    r->suitesUser = fresh->suitesUser;
    /* Kept for wolfSSL_get_client_ciphers() until the next ClientHello. */
    r->clSuites = fresh->clSuites;
#ifdef OPENSSL_EXTRA
    r->clSuitesStack = fresh->clSuitesStack;
#endif
    /* Released with the handshake and made again by the next one. */
    r->options.weOwnRng = fresh->options.weOwnRng;
    r->buffers.sig.length = fresh->buffers.sig.length;
#if defined(HAVE_PK_CALLBACKS) && !defined(NO_RSA)
    r->buffers.peerRsaKey.length = fresh->buffers.peerRsaKey.length;
#endif
    r->hsType = fresh->hsType;
    r->curSize = fresh->curSize;
    r->curStartIdx = fresh->curStartIdx;
    XMEMCPY(&r->curRL, &fresh->curRL, sizeof(r->curRL));
    XMEMCPY(&r->chVersion, &fresh->chVersion, sizeof(r->chVersion));
#ifdef OPENSSL_EXTRA
    r->cbmode = fresh->cbmode;
#endif

    a = (const byte*)r;
    b = (const byte*)fresh;
    c = (const byte*)fresh2;
    for (k = 0; k + sizeof(void*) <= sizeof(WOLFSSL); k += sizeof(void*)) {
        if ((XMEMCMP(b + k, c + k, sizeof(void*)) == 0) &&
                (XMEMCMP(a + k, b + k, sizeof(void*)) != 0)) {
            word32 i;
            /* Offsets rather than names, as for the Options bitfields. */
            fprintf(stderr, "%s WOLFSSL differs at offset %u: reused",
                (reused->options.side == WOLFSSL_CLIENT_END) ? "client" :
                "server", k);
            for (i = 0; i < (word32)sizeof(void*); i++)
                fprintf(stderr, " %02x", a[k + i]);
            fprintf(stderr, " fresh");
            for (i = 0; i < (word32)sizeof(void*); i++)
                fprintf(stderr, " %02x", b[k + i]);
            fprintf(stderr, "\n");
            diffs++;
        }
    }
    ExpectIntEQ(diffs, 0);

    XFREE(r, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}

static void test_clear_cfg(WOLFSSL* ssl_c, WOLFSSL* ssl_s, int flags)
{
#if !defined(NO_PSK) && defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)
    /* The CTX suite list predates the callback; this rebuilds the object's. */
    if ((flags & TEST_CLEAR_PSK) && (ssl_s != NULL))
        wolfSSL_set_psk_server_callback(ssl_s, test_clear_psk_server_cb);
#endif
#ifdef HAVE_ALPN
    /* On the objects only, as wolfSSL_clear() drops extensions. */
    if (flags & TEST_CLEAR_ALPN) {
        (void)wolfSSL_UseALPN(ssl_c, (char*)"first-proto", 11,
            WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
        (void)wolfSSL_UseALPN(ssl_s, (char*)"other-proto", 11,
            WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
    }
#endif
#if !defined(NO_DH) && !defined(NO_FILESYSTEM)
    /* For every connection: a server's own DH parameters are freed when its
     * handshake ends, and the harness default is too small for FIPS. */
    if (ssl_s != NULL)
        (void)wolfSSL_SetTmpDH_file(ssl_s, dhParamFile, CERT_FILETYPE);
#endif
    (void)ssl_c;
    (void)ssl_s;
    (void)flags;
}

static int test_clear_reuse(method_provider cm, method_provider sm, int flags)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *fresh_c = NULL, *fresh_s = NULL, *fresh_c2 = NULL;
    WOLFSSL *fresh_s2 = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "test";
    char reply[sizeof(msg)];
#ifdef OPENSSL_ALL
    WOLF_STACK_OF(WOLFSSL_CIPHER)* clCiphers = NULL;
    int clCiphersNum = 0;
    const char* cipherName = NULL;
#endif
#if defined(OPENSSL_EXTRA) && defined(SESSION_CERTS)
    WOLF_STACK_OF(WOLFSSL_X509)* peerChain = NULL;
    int peerChainNum = 0;
#endif
    const char* verC = NULL;
    const char* verS = NULL;
    byte reuseS = 1;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    cm, sm), 0);
    /* On the CTXs, so the never-connected objects are configured alike. */
#if !defined(NO_PSK) && defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)
    if (flags & TEST_CLEAR_PSK) {
        wolfSSL_CTX_set_psk_client_callback(ctx_c, test_clear_psk_client_cb);
        wolfSSL_CTX_set_psk_server_callback(ctx_s, test_clear_psk_server_cb);
        ExpectIntEQ(wolfSSL_CTX_set_cipher_list(ctx_c,
                        "ECDHE-PSK-AES128-GCM-SHA256"), WOLFSSL_SUCCESS);
    }
#endif
#if !defined(NO_DH) && defined(BUILD_TLS_DHE_RSA_WITH_AES_128_GCM_SHA256)
    if (flags & TEST_CLEAR_DHE) {
        ExpectIntEQ(wolfSSL_CTX_set_cipher_list(ctx_c,
                        "DHE-RSA-AES128-GCM-SHA256"), WOLFSSL_SUCCESS);
    }
#endif
    /* So the whole flight, key exchange included, is made before the stop. */
    if (flags & TEST_CLEAR_STOP_S)
        ExpectIntEQ(wolfSSL_CTX_set_group_messages(ctx_s), WOLFSSL_SUCCESS);
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    if (flags & TEST_CLEAR_TICKET)
        ExpectIntEQ(wolfSSL_CTX_UseSessionTicket(ctx_c), WOLFSSL_SUCCESS);
#endif
#ifdef HAVE_SECURE_RENEGOTIATION
    if (flags & TEST_CLEAR_SCR) {
        ExpectIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx_c),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx_s),
            WOLFSSL_SUCCESS);
    }
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_CA_NAMES) && \
    !defined(NO_BIO) && !defined(NO_FILESYSTEM)
    if (flags & TEST_CLEAR_CA_NAMES) {
        /* The server's go in its CertificateRequest, so it asks for one. */
        wolfSSL_CTX_set_verify(ctx_s, WOLFSSL_VERIFY_PEER, NULL);
        wolfSSL_CTX_set_client_CA_list(ctx_s,
            wolfSSL_load_client_CA_file(caCertFile));
        wolfSSL_CTX_set0_CA_list(ctx_c,
            wolfSSL_load_client_CA_file(caCertFile));
    }
#endif
#if !defined(NO_RSA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION)
    if (flags & TEST_CLEAR_BAD_CA) {
        /* Self-signed, so the client finds no signer. */
        ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_s, cliCertFile,
            CERT_FILETYPE), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, cliKeyFile,
            CERT_FILETYPE), WOLFSSL_SUCCESS);
        wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_PEER, NULL);
    }
#endif
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    cm, sm), 0);
    test_clear_cfg(ssl_c, ssl_s, flags);

    if (flags & TEST_CLEAR_STOP_C) {
        test_memio_simulate_want_write(&test_ctx, 1, 1);
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_WRITE);
        test_memio_simulate_want_write(&test_ctx, 1, 0);
    }
    else if (flags & TEST_CLEAR_STOP_S) {
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
        test_memio_simulate_want_write(&test_ctx, 0, 1);
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_WRITE);
        test_memio_simulate_want_write(&test_ctx, 0, 0);
        /* Left for wolfSSL_clear() alone to release. */
    #ifndef NO_DH
        if ((flags & TEST_CLEAR_DHE) && (ssl_s != NULL))
            ExpectNotNull(ssl_s->buffers.serverDH_Priv.buffer);
    #endif
    #if defined(HAVE_ECC) || defined(HAVE_CURVE25519) || \
        defined(HAVE_CURVE448)
        if (!(flags & TEST_CLEAR_DHE) && (ssl_s != NULL))
            ExpectNotNull(ssl_s->eccTempKey);
    #endif
    }
    else if (flags & TEST_CLEAR_BAD_CA) {
        int err;
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), -1);
        /* Some builds report the certificate as self-signed instead. */
        err = wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR);
        ExpectTrue((err == WC_NO_ERR_TRACE(ASN_NO_SIGNER_E)) ||
                   (err == WC_NO_ERR_TRACE(ASN_SELF_SIGNED_E)));
    }
    else {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        /* Fill what the accessors cache. */
    #if defined(OPENSSL_EXTRA) && defined(SESSION_CERTS)
        if (!(flags & TEST_CLEAR_PSK)) {
            ExpectNotNull(peerChain = wolfSSL_get_peer_cert_chain(ssl_c));
            ExpectIntGT(peerChainNum = wolfSSL_sk_X509_num(peerChain), 0);
        }
    #endif
        verC = wolfSSL_get_version(ssl_c);
        verS = wolfSSL_get_version(ssl_s);
    #ifdef OPENSSL_ALL
        ExpectNotNull(clCiphers = wolfSSL_get_client_ciphers(ssl_s));
        clCiphersNum = wolfSSL_sk_SSL_CIPHER_num(clCiphers);
        ExpectIntGT(clCiphersNum, 0);
        ExpectNotNull(cipherName = wolfSSL_get_cipher_name(ssl_c));
    #endif
        /* Data both ways and a bidirectional close, so record-layer and
         * shutdown state is covered too, not just the handshake. */
        ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
            (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
            (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
            (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
        ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)), 0);
        ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SUCCESS);
        /* Still queryable after the shutdown, until the clear. */
        ExpectStrEQ(wolfSSL_get_version(ssl_c), verC);
        ExpectStrEQ(wolfSSL_get_version(ssl_s), verS);
    #if defined(OPENSSL_EXTRA) && defined(SESSION_CERTS)
        if (peerChain != NULL) {
            ExpectPtrEq(wolfSSL_get_peer_cert_chain(ssl_c), peerChain);
            ExpectIntEQ(wolfSSL_sk_X509_num(peerChain), peerChainNum);
        }
    #endif
    }

    /* Created after the connection so the CTXs are fully configured. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &fresh_c, &fresh_s,
                    cm, sm), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &fresh_c2,
                    &fresh_s2, cm, sm), 0);
#ifdef TEST_CLEAR_SERVER_UNLOADS_CREDS
    if ((ssl_s != NULL) && (ssl_s->buffers.key == NULL))
        reuseS = 0;
#endif
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    if (reuseS)
        ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
        /* Both before asserting, so a failure reports both sides. */
        int cmpC = test_clear_cmp(ssl_c, fresh_c, fresh_c2);
        int cmpS = reuseS ? test_clear_cmp(ssl_s, fresh_s, fresh_s2) :
            TEST_SUCCESS;
        ExpectIntEQ(cmpC, TEST_SUCCESS);
        ExpectIntEQ(cmpS, TEST_SUCCESS);
    }
#ifdef OPENSSL_ALL
    /* Still valid after the shutdown and the clear, as in OpenSSL. */
    if (clCiphers != NULL) {
        ExpectPtrEq(wolfSSL_get_client_ciphers(ssl_s), clCiphers);
        ExpectIntEQ(wolfSSL_sk_SSL_CIPHER_num(clCiphers), clCiphersNum);
    }
    /* The next client offers one suite. */
    if (cipherName != NULL)
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, cipherName),
            WOLFSSL_SUCCESS);
#endif

    if (!(flags & TEST_CLEAR_BAD_CA)) {
        /* Nothing of the last connection reaches the next one's peer. */
        WOLFSSL* next_s = reuseS ? ssl_s : fresh_s2;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        test_clear_cfg(NULL, next_s, flags & TEST_CLEAR_PSK);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, next_s, 10, NULL), 0);
    }
#ifdef OPENSSL_ALL
    if (cipherName != NULL) {
        /* What a never-connected server reports for the same client. */
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        test_clear_cfg(NULL, fresh_s, flags & TEST_CLEAR_PSK);
        ExpectIntEQ(wolfSSL_set_cipher_list(fresh_c, cipherName),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(fresh_c, fresh_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_sk_SSL_CIPHER_num(
            wolfSSL_get_client_ciphers(ssl_s)), wolfSSL_sk_SSL_CIPHER_num(
            wolfSSL_get_client_ciphers(fresh_s)));
    }
#endif

    wolfSSL_free(fresh_c);
    wolfSSL_free(fresh_s);
    wolfSSL_free(fresh_c2);
    wolfSSL_free(fresh_s2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(TEST_CLEAR_SERVER_UNLOADS_CREDS)
/* A version the application turned off stays off on reuse. */
static int test_clear_keeps_version_mask(void)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl_s2 = NULL;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    if (ssl_s != NULL)
        (void)wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TLSv1_3);
    for (i = 0; i < 2; i++) {
        /* A new client each time, so none offers a TLS 1.2 session. */
        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, NULL,
            wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        if (ssl_s != NULL)
            ExpectIntEQ(ssl_s->version.minor, TLSv1_2_MINOR);
        ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
        if (ssl_s != NULL)
            ExpectIntEQ(ssl_s->version.minor, TLSv1_2_MINOR);
    }
    /* The downgraded client starts from its own version again, and a
     * setting made after that is not undone by another clear. */
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->version.minor, TLSv1_2_MINOR);
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->version.minor, TLSv1_3_MINOR);
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, &ssl_s2,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_3_VERSION);
    (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->version.minor, TLSv1_2_MINOR);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION)
static int test_clear_verify_accept(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    (void)preverify;
    (void)store;
    return 1;
}

/* The shutdown keeps the verify result and alert history for the
 * application, and the next connection starts without them. */
static int test_shutdown_keeps_peer_results(void)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL, *ctx_s2 = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl_s2 = NULL;
    WOLFSSL_ALERT_HISTORY h;
    long verifyRet = 0;
    char buf[1];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    /* Self-signed, so the client finds no signer. */
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_s, cliCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, cliKeyFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_PEER,
        test_clear_verify_accept);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntNE(verifyRet = wolfSSL_get_verify_result(ssl_c), X509_V_OK);

    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 0);
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_verify_result(ssl_c), verifyRet);
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_tx.code, close_notify);
    ExpectIntEQ(h.last_rx.code, close_notify);

    /* Reused without wolfSSL_clear(), with a server the client trusts. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s2, NULL, &ssl_s2,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_verify_result(ssl_c), X509_V_OK);
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_tx.code, -1);
    ExpectIntEQ(h.last_rx.code, -1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_s2);
    return EXPECT_RESULT();
}

#ifndef NO_SESSION_CACHE
/* A resumed connection verifies no certificate, so it reports the result
 * stored with the session. */
static int test_resumed_keeps_verify_result(void)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION* sess = NULL;
    long verifyRet = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    /* Self-signed, so the client finds no signer. */
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_s, cliCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, cliKeyFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_PEER,
        test_clear_verify_accept);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntNE(verifyRet = wolfSSL_get_verify_result(ssl_c), X509_V_OK);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 1);
    ExpectIntEQ(wolfSSL_get_verify_result(ssl_c2), verifyRet);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif
#endif

/* Catches per-connection state that wolfSSL_clear() forgets, rather than one
 * field at a time, after connections that end in different ways. Every
 * WOLFSSL is born inside XMEMSET(ssl, 0, sizeof(WOLFSSL)), so padding and
 * bitfield slack are zero in both objects and only written fields can
 * differ. */
int test_tls_clear_resets_state(void)
{
    EXPECT_DECLS;
#ifdef HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_clear_reuse(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method,
        TEST_CLEAR_TICKET | TEST_CLEAR_ALPN | TEST_CLEAR_CA_NAMES),
        TEST_SUCCESS);
#if !defined(NO_PSK) && defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256)
    /* A PSK suite leaves different state behind. */
    ExpectIntEQ(test_clear_reuse(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, TEST_CLEAR_PSK), TEST_SUCCESS);
#endif
#ifdef HAVE_SECURE_RENEGOTIATION
    /* Keeps handshake resources past the handshake. */
    ExpectIntEQ(test_clear_reuse(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, TEST_CLEAR_SCR), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_clear_reuse(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, TEST_CLEAR_STOP_S), TEST_SUCCESS);
#if !defined(NO_DH) && defined(BUILD_TLS_DHE_RSA_WITH_AES_128_GCM_SHA256)
    /* Stopped with the server's DH key pair made. */
    ExpectIntEQ(test_clear_reuse(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, TEST_CLEAR_DHE | TEST_CLEAR_STOP_S),
        TEST_SUCCESS);
#ifdef HAVE_SECURE_RENEGOTIATION
    ExpectIntEQ(test_clear_reuse(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, TEST_CLEAR_DHE | TEST_CLEAR_SCR),
        TEST_SUCCESS);
#endif
#endif
#ifdef WOLFSSL_TLS13
#ifndef TEST_CLEAR_SERVER_UNLOADS_CREDS
    ExpectIntEQ(test_clear_keeps_version_mask(), TEST_SUCCESS);
#endif
    /* Each side with a peer that only does TLS 1.2. */
    ExpectIntEQ(test_clear_reuse(wolfSSLv23_client_method,
        wolfTLSv1_2_server_method, 0), TEST_SUCCESS);
    ExpectIntEQ(test_clear_reuse(wolfTLSv1_2_client_method,
        wolfSSLv23_server_method, 0), TEST_SUCCESS);
#endif
#endif /* !WOLFSSL_NO_TLS12 */
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_clear_reuse(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, TEST_CLEAR_ALPN | TEST_CLEAR_CA_NAMES),
        TEST_SUCCESS);
#endif
    ExpectIntEQ(test_clear_reuse(wolfSSLv23_client_method,
        wolfSSLv23_server_method, TEST_CLEAR_STOP_C), TEST_SUCCESS);
#if !defined(NO_RSA) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION)
    /* Apple native validation decides trust itself. */
    ExpectIntEQ(test_clear_reuse(wolfSSLv23_client_method,
        wolfSSLv23_server_method, TEST_CLEAR_BAD_CA), TEST_SUCCESS);
#endif
#if defined(OPENSSL_EXTRA) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_TEST_APPLE_NATIVE_CERT_VALIDATION)
    ExpectIntEQ(test_shutdown_keeps_peer_results(), TEST_SUCCESS);
#ifndef NO_SESSION_CACHE
    ExpectIntEQ(test_resumed_keeps_verify_result(), TEST_SUCCESS);
#endif
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12)
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && \
    defined(HAVE_SUPPORTED_CURVES) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
    #define TEST_SCR_FRESH_ECDHE
#endif
#if !defined(NO_DH) && !defined(NO_FILESYSTEM) && \
    defined(BUILD_TLS_DHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_DHE_RSA_WITH_AES_256_GCM_SHA384)
    #define TEST_SCR_FRESH_DHE
#endif
#endif

#if defined(TEST_SCR_FRESH_ECDHE) || defined(TEST_SCR_FRESH_DHE)
/* The server's ephemeral public key, once its flight is out. */
static int test_scr_server_pub(WOLFSSL* ssl, byte* pub, word32* pubSz)
{
    EXPECT_DECLS;

    ExpectNotNull(ssl);
    if (ssl == NULL)
        return EXPECT_RESULT();
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT)
    if (ssl->specs.kea == ecc_diffie_hellman_kea) {
        /* The client offers only P-256. */
        ExpectIntEQ(ssl->eccTempKeyPresent, DYNAMIC_TYPE_ECC);
        if (EXPECT_SUCCESS())
            ExpectIntEQ(wc_ecc_export_x963(ssl->eccTempKey, pub, pubSz), 0);
    }
    else
#endif
#ifndef NO_DH
    if (ssl->specs.kea == diffie_hellman_kea) {
        ExpectNotNull(ssl->buffers.serverDH_Pub.buffer);
        ExpectIntLE(ssl->buffers.serverDH_Pub.length, *pubSz);
        if (EXPECT_SUCCESS()) {
            *pubSz = ssl->buffers.serverDH_Pub.length;
            XMEMCPY(pub, ssl->buffers.serverDH_Pub.buffer, *pubSz);
        }
    }
    else
#endif
    {
        ExpectTrue(0);
    }
    return EXPECT_RESULT();
}

/* Nothing of a handshake's key exchange is left once it is over. */
static int test_scr_no_ephemeral(WOLFSSL* ssl)
{
    EXPECT_DECLS;

    ExpectNotNull(ssl);
    if (ssl != NULL) {
    #if defined(HAVE_ECC) || defined(HAVE_CURVE25519) || \
        defined(HAVE_CURVE448)
        ExpectNull(ssl->eccTempKey);
    #endif
    #ifndef NO_DH
        ExpectNull(ssl->buffers.serverDH_Priv.buffer);
        ExpectNull(ssl->buffers.serverDH_Key);
    #endif
    }
    return EXPECT_RESULT();
}

/* first lists two suites, second one of them. keep retains the handshake
 * resources, so only a new handshake can free the keys. */
static int test_tls12_scr_fresh_state_ex(const char* first, const char* second,
    byte keep)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    byte pub1[1024];
    byte pub2[1024];
    word32 pub1Sz = (word32)sizeof(pub1);
    word32 pub2Sz = (word32)sizeof(pub2);
    byte buf[1];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = first;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
#if !defined(NO_DH) && !defined(NO_FILESYSTEM)
    ExpectIntEQ(wolfSSL_SetTmpDH_file(ssl_s, dhParamFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
#endif
#if defined(HAVE_ECC) && defined(HAVE_SUPPORTED_CURVES) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES))
    ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl_c, WOLFSSL_ECC_SECP256R1),
        WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    if (keep)
        ExpectIntEQ(wolfSSL_KeepHandshakeResources(ssl_s), 0);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_scr_server_pub(ssl_s, pub1, &pub1Sz), TEST_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (!keep)
        ExpectIntEQ(test_scr_no_ephemeral(ssl_s), TEST_SUCCESS);
#ifdef OPENSSL_ALL
    ExpectIntEQ(wolfSSL_sk_SSL_CIPHER_num(wolfSSL_get_client_ciphers(ssl_s)),
        2);
#endif
#if !defined(NO_SESSION_CACHE) && !defined(NO_CLIENT_CACHE)
    /* The renegotiated session is not cached. */
    if (ssl_c != NULL) {
        ExpectNotNull(ssl_c->clientSession);
        ssl_c->options.sessionCacheOff = 1;
    }
#endif

    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, second), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_scr_server_pub(ssl_s, pub2, &pub2Sz), TEST_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (!keep)
        ExpectIntEQ(test_scr_no_ephemeral(ssl_s), TEST_SUCCESS);
#ifdef OPENSSL_ALL
    /* The renegotiating hello's list, not the first one's. */
    ExpectIntEQ(wolfSSL_sk_SSL_CIPHER_num(wolfSSL_get_client_ciphers(ssl_s)),
        1);
#endif
#if !defined(NO_SESSION_CACHE) && !defined(NO_CLIENT_CACHE)
    if (ssl_c != NULL)
        ExpectNull(ssl_c->clientSession);
#endif
    /* A DH public value can be a byte shorter. */
    ExpectTrue((pub2Sz != pub1Sz) || (XMEMCMP(pub2, pub1, pub1Sz) != 0));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A renegotiation is a new handshake: the server makes new ephemeral keys
 * for it, keeps none between handshakes, and reports the new hello. */
int test_tls12_scr_fresh_state(void)
{
    EXPECT_DECLS;
#ifdef TEST_SCR_FRESH_ECDHE
    ExpectIntEQ(test_tls12_scr_fresh_state_ex(
        "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384", 0), TEST_SUCCESS);
    ExpectIntEQ(test_tls12_scr_fresh_state_ex(
        "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384", 1), TEST_SUCCESS);
#endif
#ifdef TEST_SCR_FRESH_DHE
    ExpectIntEQ(test_tls12_scr_fresh_state_ex(
        "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384",
        "DHE-RSA-AES256-GCM-SHA384", 0), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A full handshake on an object reused with wolfSSL_clear() makes a new
 * session. The last connection's ticket must not stay beside the new secret,
 * and a session held from before the clear must still resume. */
int test_tls13_clear_full_handshake_session(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_SESSION_CACHE)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL, *ctx_s2 = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl_s2 = NULL;
    WOLFSSL *ssl_c3 = NULL, *ssl_s3 = NULL;
    WOLFSSL_SESSION* held = NULL;
    WOLFSSL_SESSION* after = NULL;
    struct test_memio_ctx test_ctx;
    char buf[8];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Takes the server's ticket. */
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(held = wolfSSL_get1_session(ssl_c));
    if (held != NULL)
        ExpectIntNE(held->ticketLen, 0);
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);

    /* A server with other ticket keys, whose ticket is not read. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s2, NULL, &ssl_s2,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->session->ticketLen, 0);
        ExpectIntEQ(ssl_c->session->sessionIDSz, 0);
    }
    ExpectNotNull(after = wolfSSL_get1_session(ssl_c));

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c3, &ssl_s3,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c3, held), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c3, ssl_s3, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c3), 1);
    wolfSSL_free(ssl_c3);
    ssl_c3 = NULL;
    wolfSSL_free(ssl_s3);
    ssl_s3 = NULL;

    /* Nothing to resume, so a full handshake rather than a failed one. Not
     * set up until a ticket arrives, as on a new object. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c3, &ssl_s3,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c3, after), WOLFSSL_FAILURE);
    ExpectIntEQ(test_memio_do_handshake(ssl_c3, ssl_s3, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c3), 0);

    wolfSSL_SESSION_free(held);
    wolfSSL_SESSION_free(after);
    wolfSSL_free(ssl_c3);
    wolfSSL_free(ssl_s3);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_s2);
#endif
    return EXPECT_RESULT();
}

/* A client keeps a session it may resume through wolfSSL_clear(): after a
 * clean close, where the compat layer's shutdown already cleared it, and when
 * it was set before any connection. It is offered only once the application
 * sets it again, and its peer is not reported for the next connection. */
int test_tls12_clear_keeps_resumable_session(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c3 = NULL, *ssl_s3 = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    byte id[ID_LEN];
    char buf[1];

    XMEMSET(id, 0, sizeof(id));
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->session->sessionIDSz, ID_LEN);
        XMEMCPY(id, ssl_c->session->sessionID, ID_LEN);
    }
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 0);
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SUCCESS);
#if defined(SESSION_CERTS) && defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
    ExpectNotNull(wolfSSL_get_peer_cert_chain(ssl_c));
#endif
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->session->sessionIDSz, ID_LEN);
        ExpectBufEQ(ssl_c->session->sessionID, id, ID_LEN);
    }
#if defined(SESSION_CERTS) && defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
    ExpectNull(wolfSSL_get_peer_cert_chain(ssl_c));
    /* The next connection has started, but no peer has sent a chain. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectNull(wolfSSL_get_peer_cert_chain(ssl_c));
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c3, &ssl_s3,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c3, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_clear(ssl_c3), WOLFSSL_SUCCESS);
    if (ssl_c3 != NULL) {
        ExpectIntEQ(ssl_c3->session->sessionIDSz, ID_LEN);
        ExpectBufEQ(ssl_c3->session->sessionID, id, ID_LEN);
    }
    ExpectIntEQ(wolfSSL_session_reused(ssl_c3), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c3, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c3, ssl_s3, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c3), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c3);
    wolfSSL_free(ssl_s3);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* An external PSK handshake on a reused client is not a resumption of the
 * last connection's session, so its ticket must not stay beside the new
 * secret. */
int test_tls13_clear_external_psk_session(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_PSK)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL, *ctx_s2 = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl_s2 = NULL;
    struct test_memio_ctx test_ctx;
    char buf[8];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Takes the server's ticket. */
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    if (ssl_c != NULL)
        ExpectIntGT(ssl_c->session->ticketLen, 0);
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);

    /* A server with other ticket keys, whose ticket is not read. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s2, NULL, &ssl_s2,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_psk_client_callback(ssl_c, my_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s2, my_psk_server_cb);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s2, 10, NULL), 0);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->options.pskNegotiated, 1);
        ExpectIntEQ(ssl_c->session->ticketLen, 0);
        ExpectIntEQ(ssl_c->session->sessionIDSz, 0);
    #ifdef SESSION_CERTS
        /* No certificate in this handshake, so no peer chain. */
        ExpectIntEQ(ssl_c->session->chain.count, 0);
    #endif
    }
#if defined(SESSION_CERTS) && defined(OPENSSL_EXTRA) && !defined(NO_CERTS)
    ExpectNull(wolfSSL_get_peer_cert_chain(ssl_c));
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_s2);
#endif
    return EXPECT_RESULT();
}

/* Clearing a server whose key generation is still pending leaves no event
 * queued for the freed key, and the object can be used again. */
int test_tls12_clear_pending_key(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_ASYNC_ENABLE_ECC) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ECC) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl_c2 = NULL;
    struct test_memio_ctx test_ctx;
    WOLF_EVENT* events[4];
    int count = -1;
    int devId = INVALID_DEVID;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "ECDHE-RSA-AES128-GCM-SHA256";
    ExpectIntGE(wolfAsync_DevOpen(&devId), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_s, devId), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(WC_PENDING_E));
    if (ssl_s != NULL) {
        ExpectNotNull(ssl_s->asyncDev);
        ExpectNotNull(ssl_s->eccTempKey);
    }

    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    if (ssl_s != NULL)
        ExpectNull(ssl_s->asyncDev);
    ExpectIntEQ(wolfSSL_CTX_AsyncPoll(ctx_s, events, 4,
        WOLF_POLL_FLAG_CHECK_HW, &count), 0);
    ExpectIntEQ(count, 0);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c2, NULL,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    /* Nonblocking math pends at every step. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s, 100000, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfAsync_DevClose(&devId);
#endif
    return EXPECT_RESULT();
}

/* A ticket the server can't honor must fall back to a full handshake (RFC 5077
 * 3.4), even under a different suite than the cached ticket session - the
 * F-5811 suite check must not abort it. The second handshake uses a fresh
 * server CTX (new ticket key -> decline) offering only suite B while the client
 * offers B and the session's suite A. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
static int test_tls12_resume_ticket_decline_fallback_ex(int soleRef)
{
    EXPECT_DECLS;
    const char* suiteA  = "ECDHE-RSA-AES128-GCM-SHA256";
    const char* suiteB  = "ECDHE-RSA-AES256-GCM-SHA384";
    const char* suiteBA =
        "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL, *ctx_s2 = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL *ssl_c3 = NULL, *ssl_s3 = NULL;
    WOLFSSL_SESSION *sess = NULL, *sess2 = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;
    struct test_memio_ctx test_ctx3;

    /* First handshake: establish a ticket-based TLS 1.2 session on suite A. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, suiteA), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, suiteA), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    /* A ticket with an empty session ID gives the client a made-up ID */
    if (soleRef && ssl_s != NULL)
        ssl_s->options.sessionCacheOff = 1;
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntGT(sess->ticketLen, 0);

    /* Second handshake: fresh server CTX (NULL ctx_s2 -> new ticket key) so the
     * ticket is declined and the server does a full handshake on suite B. */
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s2, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c2, suiteBA), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s2, suiteB), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    if (soleRef) {
        /* The fallback then changes the only copy of the session */
        wolfSSL_SESSION_free(sess);
        sess = NULL;
        wolfSSL_free(ssl_c);
        ssl_c = NULL;
    }
    /* Fallback must succeed (no MATCH_SUITE_ERROR), not resume, and use B. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 0);
    ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c2), suiteB);
    /* The declining server offered a session ID for stateful resumption */
    ExpectIntEQ(wolfSSL_get_session(ssl_s2) != NULL ?
                wolfSSL_get_session(ssl_s2)->sessionIDSz : 0, ID_LEN);

    /* The client dropped the declined ticket and resumes by session ID. */
    ExpectNotNull(sess2 = wolfSSL_get1_session(ssl_c2));
    ExpectIntEQ(sess2 != NULL ? (int)sess2->ticketLen : -1, 0);
    XMEMSET(&test_ctx3, 0, sizeof(test_ctx3));
    ExpectIntEQ(test_memio_setup(&test_ctx3, &ctx_c, &ctx_s2, &ssl_c3, &ssl_s3,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s3, suiteB), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c3, sess2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c3, ssl_s3, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c3), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_SESSION_free(sess2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_free(ssl_c3);
    wolfSSL_free(ssl_s3);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_s2);
    return EXPECT_RESULT();
}
#endif

int test_tls12_resume_ticket_decline_fallback(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
    ExpectIntEQ(test_tls12_resume_ticket_decline_fallback_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_tls12_resume_ticket_decline_fallback_ex(1), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
/* One case of test_tls12_resume_suite_not_offered. The first connection
 * establishes a session on suite B. The second sets that session and a suite
 * list, in the order given by sessionFirst, that offers only A, or A and B when
 * offerSessionSuite is set. */
static int test_tls12_resume_suite_not_offered_ex(int useTicket,
    int sessionFirst, int offerSessionSuite)
{
    EXPECT_DECLS;
    const char* suiteA  = "ECDHE-RSA-AES128-GCM-SHA256";
    const char* suiteB  = "ECDHE-RSA-AES256-GCM-SHA384";
    const char* suiteAB =
        "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384";
    const char* list2 = offerSessionSuite ? suiteAB : suiteA;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    WOLFSSL_SESSION *sess2 = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;
    /* legacy session_id length byte: record and handshake headers, version,
     * random */
    const int idLenOff = RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ + VERSION_SZ +
                         RAN_LEN;

    /* First connection: a session on suite B. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, suiteB), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, suiteAB), WOLFSSL_SUCCESS);
#ifdef HAVE_SESSION_TICKET
    if (useTicket)
        ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntEQ(sess != NULL ? sess->cipherSuite : 0,
                TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384);
#ifdef HAVE_SESSION_TICKET
    if (useTicket)
        ExpectIntGT(sess != NULL ? sess->ticketLen : 0, 0);
#endif

    /* Second connection, against the same server CTX (cache and ticket key
     * persist). */
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s2, suiteAB), WOLFSSL_SUCCESS);
    /* useTicket 1: no wolfSSL_UseSessionTicket(ssl_c2), the session's ticket
     * alone makes the client offer it. useTicket 2: the client also opts in
     * to tickets. */
#ifdef HAVE_SESSION_TICKET
    if (useTicket == 2)
        ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
#endif
    if (sessionFirst) {
        ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c2, list2), WOLFSSL_SUCCESS);
    }
    else {
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c2, list2), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    }

    /* The ClientHello offers the session ID only when it offers the suite. A
     * ticket resumption sends no session ID either way. */
    ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_ctx2.s_len, idLenOff);
    ExpectIntEQ(test_ctx2.s_buff[idLenOff],
                (offerSessionSuite && !useTicket) ? ID_LEN : 0);

    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), offerSessionSuite ? 1 : 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), offerSessionSuite ? 1 : 0);
    ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->options.cipherSuite : 0,
                offerSessionSuite ? TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 :
                                    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
#ifdef HAVE_SESSION_TICKET
    /* The full handshake still requests, and gets, a new ticket, whether or
     * not this connection opted in to tickets. */
    if (useTicket && !offerSessionSuite) {
        ExpectNotNull(sess2 = wolfSSL_get1_session(ssl_c2));
        ExpectIntEQ(sess2 != NULL ? sess2->cipherSuite : 0,
                    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
        ExpectIntGT(sess2 != NULL ? sess2->ticketLen : 0, 0);
        /* Not the old ticket that wolfSSL_set_session() copied in. */
        ExpectTrue(sess != NULL && sess2 != NULL &&
                   (sess2->ticketLen != sess->ticketLen ||
                    XMEMCMP(sess2->ticket, sess->ticket,
                            sess->ticketLen) != 0));
    }
#endif

    wolfSSL_SESSION_free(sess2);
    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) && \
    defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256)
/* A downgrade-capable client holding a TLS 1.2 session on suite B connects to
 * a TLS 1.3 capable server, which holds the session (sameServer) or misses
 * it. wolfSSL_connect() moves the client to the session's TLS 1.2 only when it
 * keeps the session. When the client declines the session because it offers
 * only A, it must also offer its full version range: a TLS 1.2 only
 * ClientHello without resumption gets a ServerHello with the TLS 1.3
 * downgrade sentinel (RFC 8446 4.1.3), which the client rejects. */
static int test_tls12_resume_suite_not_offered_downgrade_ex(int sameServer,
    int offerSessionSuite)
{
    EXPECT_DECLS;
    const char* list2 = offerSessionSuite ?
        "TLS13-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES256-GCM-SHA384" :
        "TLS13-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256";
    WOLFSSL_CTX *ctx_c12 = NULL, *ctx_c = NULL, *ctx_s = NULL, *ctx_s2 = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    /* First connection: a TLS 1.2 session on suite B. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c12, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "ECDHE-RSA-AES256-GCM-SHA384"),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    /* Second connection: a downgrade-capable client. The session cache is
     * global, so turn it off on the server to make it miss the session. */
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c,
                    sameServer ? &ctx_s : &ctx_s2, &ssl_c2, &ssl_s2,
                    wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    if (!sameServer && ssl_s2 != NULL)
        ssl_s2->options.sessionCacheOff = 1;
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c2, list2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2),
                (offerSessionSuite && sameServer) ? 1 : 0);
    /* Declined: a full handshake at the client's highest version. Offered:
     * the session's TLS 1.2, chosen at connect. */
    ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->version.minor : 0,
                offerSessionSuite ? TLSv1_2_MINOR : TLSv1_3_MINOR);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c12);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_s2);
    return EXPECT_RESULT();
}

/* A ClientHello below TLS 1.3 leaves TLS 1.3 suites out, so it cannot offer a
 * session whose suite is one, even when the suite list has it. A real TLS 1.2
 * session never has a TLS 1.3 suite, so the session's suite is rewritten, as
 * for a session imported with inconsistent fields. The client must decline it
 * and do a full handshake over its whole version range. */
static int test_tls12_resume_suite_not_offered_tls13_suite(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c12 = NULL, *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c12, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "ECDHE-RSA-AES256-GCM-SHA384"),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    if (sess != NULL) {
        sess->cipherSuite0 = TLS13_BYTE;
        sess->cipherSuite  = TLS_AES_128_GCM_SHA256;
    }

    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c2,
                    "TLS13-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
    /* The ClientHello sent does not resume and offers TLS 1.3 again. */
    ExpectIntGT(test_ctx2.s_len, 0);
    ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->options.resuming : 1, 0);
    ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->version.minor : 0, TLSv1_3_MINOR);

    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 0);
    ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->version.minor : 0, TLSv1_3_MINOR);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c12);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) && \
    defined(HAVE_SECRET_CALLBACK) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
/* Supplies the session's master secret, as an EAP-FAST peer would. */
static int test_tls12_resume_suite_secret_cb(WOLFSSL* ssl, void* secret,
    int* secretSz, void* ctx)
{
    (void)ssl;
    if (*secretSz < SECRET_LEN)
        return -1;
    XMEMCPY(secret, ((WOLFSSL_SESSION*)ctx)->masterSecret, SECRET_LEN);
    *secretSz = SECRET_LEN;
    return 0;
}

/* A session secret callback (EAP-FAST) does not exempt a session that retained
 * its suite: the server must pick an offered suite and the client rejects a
 * resumption under another one, so a client whose list does not have the
 * session's suite does a full handshake. */
static int test_tls12_resume_suite_not_offered_secret_cb(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "ECDHE-RSA-AES256-GCM-SHA384"),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntGT(sess != NULL ? sess->ticketLen : 0, 0);

    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c2, "ECDHE-RSA-AES128-GCM-SHA256"),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session_secret_cb(ssl_c2,
                    test_tls12_resume_suite_secret_cb, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);

    /* The first flight already gave up the session. */
    ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->options.resuming : 1, 0);

    /* The full handshake completes on the offered suite. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), 0);
    ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c2),
                "ECDHE-RSA-AES128-GCM-SHA256");

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) && \
    ((defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256)) || \
     defined(HAVE_EXTENDED_MASTER) || defined(WOLFSSL_DTLS))
#define RESUME_DECLINE_MASK 0 /* TLS 1.3 disabled with the options mask */
#define RESUME_DECLINE_EMS  1 /* session without EMS, client allows EMS */
#define RESUME_DECLINE_DTLS 2 /* DTLS 1.2, server sends HelloVerifyRequest */

/* A declined session takes the same path as one whose version the options
 * rule out (SslReconcileVersion()), so the full handshake honors the version
 * mask, negotiates EMS afresh, and stays declined in the second ClientHello
 * after a HelloVerifyRequest. The first connection establishes a session on
 * suite B; the second client offers only suite A. */
static int test_tls12_resume_suite_declined_ex(int kind)
{
    EXPECT_DECLS;
    method_provider client1 = wolfTLSv1_2_client_method;
    method_provider client2 = wolfTLSv1_2_client_method;
    method_provider server = wolfSSLv23_server_method;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_c2 = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    if (kind == RESUME_DECLINE_MASK)
        client2 = wolfSSLv23_client_method;
#ifdef WOLFSSL_DTLS
    if (kind == RESUME_DECLINE_DTLS) {
        client1 = wolfDTLSv1_2_client_method;
        client2 = wolfDTLSv1_2_client_method;
        server = wolfDTLSv1_2_server_method;
    }
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    client1, server), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "ECDHE-RSA-AES256-GCM-SHA384"),
                WOLFSSL_SUCCESS);
#ifdef HAVE_EXTENDED_MASTER
    if (kind == RESUME_DECLINE_EMS) {
        ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c),
                    WOLFSSL_SUCCESS);
    }
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
#ifdef HAVE_EXTENDED_MASTER
    if (kind == RESUME_DECLINE_EMS)
        ExpectIntEQ(sess != NULL ? sess->haveEMS : 1, 0);
#endif

    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c2, &ctx_s, &ssl_c2, &ssl_s2,
                    client2, server), 0);
    /* The mask case also offers a TLS 1.3 suite, so only the mask keeps the
     * client at TLS 1.2. */
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c2, kind == RESUME_DECLINE_MASK ?
                    "TLS13-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256" :
                    "ECDHE-RSA-AES128-GCM-SHA256"), WOLFSSL_SUCCESS);
    if (kind == RESUME_DECLINE_MASK) {
        ExpectIntEQ(wolfSSL_set_options(ssl_c2, WOLFSSL_OP_NO_TLSv1_3) &
                    WOLFSSL_OP_NO_TLSv1_3, WOLFSSL_OP_NO_TLSv1_3);
    }
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
#ifdef HAVE_EXTENDED_MASTER
    /* wolfSSL_set_session() took the session's EMS state. */
    if (kind == RESUME_DECLINE_EMS)
        ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->options.haveEMS : 1, 0);
#endif

    ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->options.resuming : 1, 0);
    if (kind == RESUME_DECLINE_MASK) {
        /* The ClientHello is built for TLS 1.2, not the method's TLS 1.3. */
        ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->version.minor : 0,
                    TLSv1_2_MINOR);
    }
#ifdef WOLFSSL_DTLS
    if (kind == RESUME_DECLINE_DTLS) {
        const int idLenOff = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
                             VERSION_SZ + RAN_LEN;

        /* The server answers with a HelloVerifyRequest... */
        ExpectIntEQ(wolfSSL_accept(ssl_s2), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s2, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_READ);
        ExpectIntGT(test_ctx2.c_len, DTLS_RECORD_HEADER_SZ);
        ExpectIntEQ(test_ctx2.c_buff[DTLS_RECORD_HEADER_SZ],
                    hello_verify_request);
        /* ...and the second ClientHello still sends no session ID. */
        ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_READ);
        ExpectIntGT(test_ctx2.s_len, idLenOff);
        ExpectIntEQ(test_ctx2.s_buff[idLenOff], 0);
        ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->options.resuming : 1, 0);
    }
#endif

    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), 0);
    ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c2),
                "ECDHE-RSA-AES128-GCM-SHA256");
    if (kind == RESUME_DECLINE_MASK) {
        /* Not raised to TLS 1.3, which the mask disables. */
        ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->version.minor : 0,
                    TLSv1_2_MINOR);
    }
#ifdef HAVE_EXTENDED_MASTER
    if (kind == RESUME_DECLINE_EMS) {
        /* The full handshake negotiates EMS: the declined session's state
         * no longer applies. */
        ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->options.haveEMS : 0, 1);
        ExpectIntEQ(ssl_s2 != NULL ? ssl_s2->options.haveEMS : 0, 1);
    }
#endif

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_c2);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
/* A TLS 1.3 session on a client with TLS 1.3 masked off is declined and the
 * client does a TLS 1.2 full handshake. A TLS 1.3 server sends tickets without
 * being asked, so the session's ticket does not mean the application opted in
 * to TLS 1.2 tickets: the ClientHello requests one only when requested. */
static int test_tls13_session_declined_ticket_ex(int requestTicket)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_c2 = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    WOLFSSL_SESSION *sess2 = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;
    byte readBuf[16];

    /* First connection: a TLS 1.3 session with a ticket. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Drain the NewSessionTicket post-handshake message. */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntEQ(sess != NULL ? sess->version.minor : 0, TLSv1_3_MINOR);
    ExpectIntGT(sess != NULL ? sess->ticketLen : 0, 0);

    /* Second connection: TLS 1.3 masked off, so the session is declined. */
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c2, &ctx_s, &ssl_c2,
                    &ssl_s2, wolfSSLv23_client_method,
                    wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_set_options(ssl_c2, WOLFSSL_OP_NO_TLSv1_3) &
                WOLFSSL_OP_NO_TLSv1_3, WOLFSSL_OP_NO_TLSv1_3);
    if (requestTicket)
        ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 0);
    ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->version.minor : 0, TLSv1_2_MINOR);
    /* The server issues a TLS 1.2 ticket only when the ClientHello asked. */
    ExpectNotNull(sess2 = wolfSSL_get1_session(ssl_c2));
    if (requestTicket)
        ExpectIntGT(sess2 != NULL ? sess2->ticketLen : 0, 0);
    else
        ExpectIntEQ(sess2 != NULL ? sess2->ticketLen : 1, 0);

    wolfSSL_SESSION_free(sess2);
    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_c2);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) && \
    defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256)
#define RESUME_FIXED_DECLINED 0 /* suite not offered */
#define RESUME_FIXED_OFFERED  1 /* suite offered */
#define RESUME_FIXED_MASKED   2 /* suite offered, TLS 1.2 masked off */

/* A fixed TLS 1.3 client method does not resume a TLS 1.2 session, whether
 * its suite is offered, not offered, or TLS 1.2 is masked off: the session
 * gives way to the method's version and the client does a TLS 1.3 full
 * handshake. */
static int test_tls12_resume_fixed_method_ex(int mode)
{
    EXPECT_DECLS;
    const char* list2 = (mode == RESUME_FIXED_DECLINED) ?
        "TLS13-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256" :
        "TLS13-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES256-GCM-SHA384";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_c2 = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    /* First connection: a TLS 1.2 session on suite B. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "ECDHE-RSA-AES256-GCM-SHA384"),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c2, &ctx_s, &ssl_c2,
                    &ssl_s2, wolfTLSv1_3_client_method,
                    wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c2, list2), WOLFSSL_SUCCESS);
    if (mode == RESUME_FIXED_MASKED) {
        ExpectIntEQ(wolfSSL_set_options(ssl_c2, WOLFSSL_OP_NO_TLSv1_2) &
                    WOLFSSL_OP_NO_TLSv1_2, WOLFSSL_OP_NO_TLSv1_2);
    }
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 0);
    ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->version.minor : 0, TLSv1_3_MINOR);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_c2);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_CLIENT)
/* Returns 1 when the client's ClientHello asks for a new ticket with an empty
 * SessionTicket extension, 0 when it has no SessionTicket extension and -1
 * when it offers a ticket. */
static WC_MAYBE_UNUSED int test_empty_ticket_requested(WOLFSSL* ssl)
{
    TLSX* ext;

    for (ext = (ssl != NULL) ? ssl->extensions : NULL; ext != NULL;
            ext = ext->next) {
        if (ext->type == TLSX_SESSION_TICKET)
            return (ext->data == NULL) ? 1 : -1;
    }
    return 0;
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) && \
    defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
#if defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(XMALLOC_USER) && !defined(XMALLOC_OVERRIDE) && \
    !defined(WOLFSSL_LINUXKM) && !defined(WOLFSSL_CHECK_MEM_ZERO)
/* Memory-zero checking adds a header to the size seen by the allocator,
 * preventing the sizeof(Suites) allocation match below. */
#define RESUME_SUITES_ALLOC_FAIL
/* Fails allocations of resume_suites_fail_sz bytes while armed. Only malloc
 * is wrapped: other allocations go to the allocator that was installed, so
 * the installed free and realloc stay valid for every block. */
static int resume_suites_fail_armed;
static int resume_suites_fail_count;
static size_t resume_suites_fail_sz;
static wolfSSL_Malloc_cb resume_suites_orig_malloc;
static void* resume_suites_malloc(size_t sz)
{
    if (resume_suites_fail_armed && sz == resume_suites_fail_sz) {
        resume_suites_fail_count++;
        return NULL;
    }
    if (resume_suites_orig_malloc != NULL)
        return resume_suites_orig_malloc(sz);
    /* No allocator installed: wolfSSL_Malloc() uses the native heap. */
    return malloc(sz);
}
#endif

#define DECLINED_UPGRADE      0 /* the session is declined */
#define DECLINED_FAIL_SUITES  1 /* offered; allocating the suites fails */
#define DECLINED_FAIL_TICKET  2 /* declined; adding the extension fails */

/* A downgrade capable client with its suite list on the CTX declines a
 * TLS 1.2 ticket session and stays at TLS 1.3. Its TLS 1.3 ClientHello still
 * asks for a new ticket with an empty SessionTicket extension, as the server
 * may pick TLS 1.2. With DECLINED_FAIL_SUITES the suite is offered, so the
 * client moves to the session's TLS 1.2 and allocating the SSL's own suites
 * for it fails. With DECLINED_FAIL_TICKET adding the extension fails. Either
 * way wolfSSL_connect() fails before sending anything, and freeing the SSL
 * releases what it allocated. */
static int test_tls12_resume_declined_upgrade_ex(int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_c2 = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    /* First connection: a TLS 1.2 session on suite B with a ticket. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "ECDHE-RSA-AES256-GCM-SHA384"),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntGT(sess != NULL ? sess->ticketLen : 0, 0);

    /* The suite list on the CTX leaves the SSL without suites of its own
     * until the version changes. */
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    test_ctx2.c_ciphers = (mode == DECLINED_FAIL_SUITES) ?
        "TLS13-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES256-GCM-SHA384" :
        "TLS13-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256";
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c2, &ctx_s, &ssl_c2,
                    &ssl_s2, wolfSSLv23_client_method,
                    wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ExpectNull(ssl_c2 != NULL ? ssl_c2->suites : (Suites*)1);

    if (mode != DECLINED_UPGRADE) {
#if defined(RESUME_SUITES_ALLOC_FAIL) && defined(USE_WOLFSSL_MEMORY)
        wolfSSL_Free_cb fc = NULL;
        wolfSSL_Realloc_cb rc = NULL;

        resume_suites_orig_malloc = NULL;
        ExpectIntEQ(wolfSSL_GetAllocators(&resume_suites_orig_malloc, &fc,
                        &rc), 0);
        ExpectIntEQ(wolfSSL_SetAllocators(resume_suites_malloc, fc, rc), 0);
        resume_suites_fail_sz = (mode == DECLINED_FAIL_SUITES) ?
            sizeof(Suites) : sizeof(TLSX);
        resume_suites_fail_count = 0;
        resume_suites_fail_armed = 1;
        ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
        resume_suites_fail_armed = 0;
        (void)wolfSSL_SetAllocators(resume_suites_orig_malloc, fc, rc);
        ExpectIntEQ(resume_suites_fail_count, 1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
                    WC_NO_ERR_TRACE(MEMORY_E));
        ExpectIntEQ(test_ctx2.s_len, 0);
        /* Pins the failure: moving to TLS 1.2 vs. adding the extension. */
        ExpectIntEQ(ssl_c2 != NULL && ssl_c2->suites != NULL,
                    mode == DECLINED_FAIL_TICKET);
        ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->version.minor : 0,
                    (mode == DECLINED_FAIL_SUITES) ? TLSv1_2_MINOR :
                                                     TLSv1_3_MINOR);
        ExpectIntEQ(test_empty_ticket_requested(ssl_c2), 0);
        ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->options.resuming : 0, 1);
#endif
    }
    else {
        ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_READ);
        /* The TLS 1.3 ClientHello asks for a new TLS 1.2 ticket. */
        ExpectIntEQ(test_empty_ticket_requested(ssl_c2), 1);
        ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 0);
        ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->version.minor : 0,
                    TLSv1_3_MINOR);
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_c2);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384) && \
    !defined(NO_DH) && defined(BUILD_TLS_DHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_DHE_RSA_WITH_AES_256_GCM_SHA384)
/* A suite whose first byte is zero (DHE-RSA here) is still checked: only a
 * session with no suite at all (both bytes zero) is offered regardless. */
static int test_tls12_resume_suite_not_offered_dhe(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;
    const char* suites =
        "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "DHE-RSA-AES256-GCM-SHA384"),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, suites), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntEQ(sess != NULL ? sess->cipherSuite0 : 1, 0);

    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s2, suites), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c2, "DHE-RSA-AES128-GCM-SHA256"),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 0);
    ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c2), "DHE-RSA-AES128-GCM-SHA256");

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* RFC 5246 7.4.1.2: a ClientHello that resumes a session MUST offer the
 * session's cipher suite. A client whose suite list no longer has it, set
 * before or after wolfSSL_set_session(), must do a full handshake instead of
 * sending a ClientHello the server rejects (GitHub issue #12203). With the
 * suite still offered, the session resumes. */
int test_tls12_resume_suite_not_offered(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_RESUME_SUITE_CHECK) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
    int useTicket;
    int sessionFirst;
    int offer;
    int maxTicket = 0;
#if defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256)
    int sameServer;
#endif

#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    maxTicket = 2;
#endif
    for (useTicket = 0; useTicket <= maxTicket; useTicket++) {
        for (sessionFirst = 0; sessionFirst <= 1; sessionFirst++) {
            for (offer = 0; offer <= 1; offer++) {
                ExpectIntEQ(test_tls12_resume_suite_not_offered_ex(useTicket,
                                sessionFirst, offer), TEST_SUCCESS);
            }
        }
    }
#if defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256)
    for (sameServer = 0; sameServer <= 1; sameServer++) {
        for (offer = 0; offer <= 1; offer++) {
            ExpectIntEQ(test_tls12_resume_suite_not_offered_downgrade_ex(
                            sameServer, offer), TEST_SUCCESS);
        }
    }
    ExpectIntEQ(test_tls12_resume_suite_not_offered_tls13_suite(),
                TEST_SUCCESS);
    ExpectIntEQ(test_tls12_resume_suite_declined_ex(RESUME_DECLINE_MASK),
                TEST_SUCCESS);
#endif
#ifdef HAVE_EXTENDED_MASTER
    ExpectIntEQ(test_tls12_resume_suite_declined_ex(RESUME_DECLINE_EMS),
                TEST_SUCCESS);
#endif
#ifdef WOLFSSL_DTLS
    ExpectIntEQ(test_tls12_resume_suite_declined_ex(RESUME_DECLINE_DTLS),
                TEST_SUCCESS);
#endif
#if defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_tls13_session_declined_ticket_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_tls13_session_declined_ticket_ex(1), TEST_SUCCESS);
#endif
#if defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256)
    ExpectIntEQ(test_tls12_resume_fixed_method_ex(RESUME_FIXED_DECLINED),
                TEST_SUCCESS);
    ExpectIntEQ(test_tls12_resume_fixed_method_ex(RESUME_FIXED_OFFERED),
                TEST_SUCCESS);
    ExpectIntEQ(test_tls12_resume_fixed_method_ex(RESUME_FIXED_MASKED),
                TEST_SUCCESS);
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_tls12_resume_declined_upgrade_ex(DECLINED_UPGRADE),
        TEST_SUCCESS);
#ifdef RESUME_SUITES_ALLOC_FAIL
    ExpectIntEQ(test_tls12_resume_declined_upgrade_ex(DECLINED_FAIL_SUITES),
        TEST_SUCCESS);
    ExpectIntEQ(test_tls12_resume_declined_upgrade_ex(DECLINED_FAIL_TICKET),
        TEST_SUCCESS);
#endif
#endif
#endif
#if !defined(NO_DH) && defined(BUILD_TLS_DHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_DHE_RSA_WITH_AES_256_GCM_SHA384)
    ExpectIntEQ(test_tls12_resume_suite_not_offered_dhe(), TEST_SUCCESS);
#endif
#if defined(HAVE_SECRET_CALLBACK) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_tls12_resume_suite_not_offered_secret_cb(), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_SESSION_CACHE)
enum {
    SESSION_FIXED_SESS_THEN_13,  /* set_session, then SetVersion(TLS 1.3) */
    SESSION_FIXED_13_THEN_SESS,  /* SetVersion(TLS 1.3), then set_session */
    SESSION_FIXED_12,            /* SetVersion(TLS 1.2): the session resumes */
    SESSION_FIXED_12_MASKED,     /* SetVersion(TLS 1.2) with TLS 1.2 masked */
    SESSION_FIXED_13_REQUIRE_PSK, /* SetVersion(TLS 1.3) and require_psk */
    SESSION_FIXED_REQUIRE_PSK    /* require_psk alone */
};

/* One case of test_tls_session_fixed_version. A v23 client holding a TLS 1.2
 * session is fixed to one version, which it keeps against a server that
 * allows TLS 1.2 and TLS 1.3. */
static int test_tls_session_fixed_version_ex(int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    int requirePsk = (mode == SESSION_FIXED_13_REQUIRE_PSK) ||
                     (mode == SESSION_FIXED_REQUIRE_PSK);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    /* The suites SetVersion() builds, so SESSION_FIXED_12 offers this one. */
    ExpectIntEQ(wolfSSL_SetVersion(ssl_c, WOLFSSL_TLSV1_2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;

    /* Same server CTX, so its cache holds the session. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
#ifndef NO_PSK
    if (requirePsk)
        wolfSSL_set_psk_client_callback(ssl_c, test_clear_psk_client_cb);
#endif
    switch (mode) {
        case SESSION_FIXED_SESS_THEN_13:
            ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_SetVersion(ssl_c, WOLFSSL_TLSV1_3),
                WOLFSSL_SUCCESS);
            break;
        case SESSION_FIXED_12:
        case SESSION_FIXED_12_MASKED:
            ExpectIntEQ(wolfSSL_SetVersion(ssl_c, WOLFSSL_TLSV1_2),
                WOLFSSL_SUCCESS);
            if (mode == SESSION_FIXED_12_MASKED)
                (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_2);
            ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
            break;
        default:
            if (mode != SESSION_FIXED_REQUIRE_PSK) {
                ExpectIntEQ(wolfSSL_SetVersion(ssl_c, WOLFSSL_TLSV1_3),
                    WOLFSSL_SUCCESS);
            }
            if (requirePsk)
                ExpectIntEQ(wolfSSL_require_psk(ssl_c), 0);
            ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
            break;
    }

    if (mode == SESSION_FIXED_12_MASKED) {
        /* No version is left. */
        ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    }
    else if (requirePsk) {
        /* The PSK is still required: the server negotiates none, and the
         * session's TLS 1.2 handshake must not stand in for it. */
        ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(PSK_MISSING_ERROR));
        ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_3_VERSION);
        ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);
    }
    else {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_version(ssl_c), mode == SESSION_FIXED_12 ?
            TLS1_2_VERSION : TLS1_3_VERSION);
        ExpectIntEQ(wolfSSL_version(ssl_s), mode == SESSION_FIXED_12 ?
            TLS1_2_VERSION : TLS1_3_VERSION);
        ExpectIntEQ(wolfSSL_session_reused(ssl_c), mode == SESSION_FIXED_12);
        ExpectIntEQ(wolfSSL_session_reused(ssl_s), mode == SESSION_FIXED_12);
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A client whose wolfSSL_SetVersion() or wolfSSL_require_psk() fixes its
 * version, before or after wolfSSL_set_session(), resumes a session only at
 * that version. A TLS 1.2 session on a client fixed to TLS 1.3 gets a full
 * TLS 1.3 handshake, so a required PSK stays required. */
int test_tls_session_fixed_version(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_SESSION_CACHE)
    ExpectIntEQ(test_tls_session_fixed_version_ex(SESSION_FIXED_SESS_THEN_13),
        TEST_SUCCESS);
    ExpectIntEQ(test_tls_session_fixed_version_ex(SESSION_FIXED_13_THEN_SESS),
        TEST_SUCCESS);
    ExpectIntEQ(test_tls_session_fixed_version_ex(SESSION_FIXED_12),
        TEST_SUCCESS);
    ExpectIntEQ(test_tls_session_fixed_version_ex(SESSION_FIXED_12_MASKED),
        TEST_SUCCESS);
#ifndef NO_PSK
    ExpectIntEQ(test_tls_session_fixed_version_ex(
        SESSION_FIXED_13_REQUIRE_PSK), TEST_SUCCESS);
    ExpectIntEQ(test_tls_session_fixed_version_ex(SESSION_FIXED_REQUIRE_PSK),
        TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(WOLFSSL_NO_TICKET_EXPIRE) && !defined(NO_ASN_TIME)
enum {
    TICKET_DECLINE_EXPIRED,      /* expired, the server allows TLS 1.3 */
    TICKET_DECLINE_EXPIRED_12,   /* expired, the server allows TLS 1.2 only */
    TICKET_DECLINE_EXPIRED_FIXED_12, /* expired, client fixed to TLS 1.2 */
    TICKET_DECLINE_FIXED_13,     /* client fixed to TLS 1.3 */
    TICKET_DECLINE_NO_12,        /* client with all below TLS 1.3 masked off */
    TICKET_KEEP_NO_BORN_ON,      /* unknown lifetime: no birth time */
    TICKET_KEEP_NO_TIMEOUT       /* unknown lifetime: no timeout */
};

/* One case of test_tls12_resume_ticket_declined. A v23 client declines a
 * TLS 1.2 ticket session and does a full handshake. It asks for a new ticket
 * when TLS 1.2 can still be negotiated, and only then. A ticket with an
 * unknown lifetime never expires: it is offered and the session resumes. */
static int test_tls12_resume_ticket_declined_ex(int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    int expired = (mode == TICKET_DECLINE_EXPIRED) ||
                  (mode == TICKET_DECLINE_EXPIRED_12) ||
                  (mode == TICKET_DECLINE_EXPIRED_FIXED_12);
    int keep = (mode == TICKET_KEEP_NO_BORN_ON) ||
               (mode == TICKET_KEEP_NO_TIMEOUT);
    int tls12 = (mode == TICKET_DECLINE_EXPIRED_12) ||
                (mode == TICKET_DECLINE_EXPIRED_FIXED_12) || keep;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    ExpectIntGT(sess != NULL ? sess->ticketLen : 0, 0);
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    if (mode == TICKET_DECLINE_EXPIRED_12) {
        /* A new server CTX: the ticket key goes with the old one. */
        wolfSSL_CTX_free(ctx_s);
        ctx_s = NULL;
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfSSLv23_client_method, mode == TICKET_DECLINE_EXPIRED_12 ?
        wolfTLSv1_2_server_method : wolfSSLv23_server_method), 0);
    if (mode == TICKET_DECLINE_EXPIRED_FIXED_12) {
        ExpectIntEQ(wolfSSL_SetVersion(ssl_c, WOLFSSL_TLSV1_2),
            WOLFSSL_SUCCESS);
    }
    else if (mode == TICKET_DECLINE_FIXED_13) {
        ExpectIntEQ(wolfSSL_SetVersion(ssl_c, WOLFSSL_TLSV1_3),
            WOLFSSL_SUCCESS);
    }
    else if (mode == TICKET_DECLINE_NO_12) {
        /* Nothing below TLS 1.3 is left. */
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_2 |
            WOLFSSL_OP_NO_TLSv1_1 | WOLFSSL_OP_NO_TLSv1 | WOLFSSL_OP_NO_SSLv3);
    }
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    if ((expired || keep) && ssl_c != NULL)
        ssl_c->session->bornOn -= ssl_c->session->timeout + 1;
    if (mode == TICKET_KEEP_NO_BORN_ON && ssl_c != NULL)
        ssl_c->session->bornOn = 0;
    if (mode == TICKET_KEEP_NO_TIMEOUT && ssl_c != NULL)
        ssl_c->session->timeout = 0;

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    /* An expired ticket no longer holds the client to TLS 1.2. */
    ExpectIntEQ(ssl_c != NULL ? ssl_c->version.minor : 0,
        (mode == TICKET_DECLINE_EXPIRED_FIXED_12 || keep) ? TLSv1_2_MINOR :
                                                            TLSv1_3_MINOR);
    ExpectIntEQ(test_empty_ticket_requested(ssl_c),
        keep ? -1 : (expired ? 1 : 0));

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), keep);
    ExpectIntEQ(wolfSSL_version(ssl_c), tls12 ? TLS1_2_VERSION :
                                                TLS1_3_VERSION);
    if (tls12 && !keep && ssl_c != NULL && sess != NULL) {
        /* The TLS 1.2 server sent a new ticket in place of the old one. */
        ExpectIntGT(ssl_c->session->ticketLen, 0);
        ExpectTrue(ssl_c->session->ticketLen != sess->ticketLen ||
            XMEMCMP(ssl_c->session->ticket, sess->ticket,
                sess->ticketLen) != 0);
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A declined TLS 1.2 ticket session asks for a new ticket while TLS 1.2 can
 * still be negotiated, from a TLS 1.3 ClientHello too. An expired ticket is
 * declined before the version is chosen, so a downgrade capable client
 * offers TLS 1.3. A ticket of unknown lifetime is kept. */
int test_tls12_resume_ticket_declined(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(WOLFSSL_NO_TICKET_EXPIRE) && !defined(NO_ASN_TIME)
    int mode;

    for (mode = TICKET_DECLINE_EXPIRED; mode <= TICKET_KEEP_NO_TIMEOUT;
            mode++) {
        ExpectIntEQ(test_tls12_resume_ticket_declined_ex(mode), TEST_SUCCESS);
    }
#endif
    return EXPECT_RESULT();
}

/* A client whose CTX disables TLS 1.3 and TLS 1.2 starts at TLS 1.1, with
 * suites for it. Once wolfSSL_clear_options() allows TLS 1.2 again, a
 * TLS 1.2 session on a TLS 1.2 only suite still resumes: the suite is
 * checked against the list for the version the client moves to. */
int test_tls12_resume_suite_after_clear_options(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_OLD_TLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_SESSION_CACHE) && !defined(NO_RESUME_SUITE_CHECK) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_c2 = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = "ECDHE-RSA-AES128-GCM-SHA256";
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c2, &ctx_s, &ssl_c2,
        &ssl_s2, wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    /* A new SSL takes the CTX's mask and starts at TLS 1.1. */
    ExpectIntEQ(wolfSSL_CTX_SetMinVersion(ctx_c2, WOLFSSL_TLSV1_1),
        WOLFSSL_SUCCESS);
    (void)wolfSSL_CTX_set_options(ctx_c2,
        WOLFSSL_OP_NO_TLSv1_3 | WOLFSSL_OP_NO_TLSv1_2);
    wolfSSL_free(ssl_c2);
    ssl_c2 = NULL;
    ExpectNotNull(ssl_c2 = wolfSSL_new(ctx_c2));
    wolfSSL_SetIOWriteCtx(ssl_c2, &test_ctx2);
    wolfSSL_SetIOReadCtx(ssl_c2, &test_ctx2);
    ExpectIntEQ(ssl_c2 != NULL ? ssl_c2->version.minor : 0, TLSv1_1_MINOR);
    (void)wolfSSL_clear_options(ssl_c2,
        WOLFSSL_OP_NO_TLSv1_3 | WOLFSSL_OP_NO_TLSv1_2);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 1);
    ExpectIntEQ(wolfSSL_version(ssl_c2), TLS1_2_VERSION);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_c2);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A TLS 1.2 client that rejects the server Finished keeps no ticket, and
 * leaves none in the cache for a later connection. */
int test_tls12_ticket_dropped_on_bad_finished(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_CLIENT_CACHE) && !defined(NO_SESSION_CACHE_REF) && \
    !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER)
    const byte serverID[] = "tls12-ticket-cache-test";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl_c2 = NULL;
    struct test_memio_ctx test_ctx;
    const char* msg = NULL;
    int msgSz = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    /* Register the session under a server ID so a later connection can look it
     * up in the client cache. */
    ExpectIntEQ(wolfSSL_SetServerID(ssl_c, serverID, (int)sizeof(serverID), 1),
        WOLFSSL_SUCCESS);

    /* ClientHello */
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    /* ServerHello .. ServerHelloDone */
    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    /* ClientKeyExchange, ChangeCipherSpec, Finished */
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    /* NewSessionTicket, ChangeCipherSpec, Finished */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);

    /* Flip the last byte of the plaintext NewSessionTicket record. */
    ExpectIntEQ(test_memio_get_message(&test_ctx, 1, &msg, &msgSz, 0), 0);
    ExpectIntGT(msgSz, RECORD_HEADER_SZ);
    if (EXPECT_SUCCESS()) {
        int off = (int)(msg - (const char*)test_ctx.c_buff);
        word16 recSz = 0;

        ExpectIntEQ((byte)msg[0], handshake);
        ExpectIntEQ((byte)msg[RECORD_HEADER_SZ], session_ticket);
        ato16((const byte*)msg + 3, &recSz);
        ExpectIntGT(recSz, 0);
        ExpectIntGE(msgSz, RECORD_HEADER_SZ + (int)recSz);
        if (EXPECT_SUCCESS())
            test_ctx.c_buff[off + RECORD_HEADER_SZ + recSz - 1] ^= 0xFF;
    }

    /* Client takes the ticket, then rejects the Finished and sends a fatal
     * alert. */
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERIFY_FINISHED_ERROR));
    /* Not a vacuous pass: the ticket really was processed. */
    ExpectIntEQ(ssl_c->msgsReceived.got_session_ticket, 1);
    /* The unverified ticket is dropped from the session too. */
    ExpectIntEQ(ssl_c->session->ticketLen, 0);

    /* The failed handshake must leave no ticket for the next connection. */
    ExpectNotNull(ssl_c2 = wolfSSL_new(ctx_c));
    ExpectIntEQ(wolfSSL_SetServerID(ssl_c2, serverID, (int)sizeof(serverID), 0),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ssl_c2->session);
    ExpectIntEQ(ssl_c2->session->ticketLen, 0);

    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A TLS 1.2 client that completes the handshake leaves its ticket session in
 * the cache for a later connection. */
int test_tls12_ticket_cached_after_finished(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_CLIENT_CACHE) && !defined(NO_SESSION_CACHE_REF) && \
    !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER)
    const byte serverID[] = "tls12-ticket-cache-ok";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl_c2 = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetServerID(ssl_c, serverID, (int)sizeof(serverID), 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntGT(ssl_c->session->ticketLen, 0);
    /* Cached under a generated ID, not under the ticket bytes. */
    ExpectIntEQ(ssl_c->session->haveAltSessionID, 1);

    ExpectNotNull(ssl_c2 = wolfSSL_new(ctx_c));
    ExpectIntEQ(wolfSSL_SetServerID(ssl_c2, serverID, (int)sizeof(serverID), 0),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ssl_c2->session);
    ExpectIntGT(ssl_c2->session->ticketLen, 0);

    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A resumed TLS 1.2 handshake in which the server sends an empty
 * NewSessionTicket leaves the client's cached ticket in place. */
int test_tls12_empty_ticket_keeps_cached(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_SESSION_CACHE) && \
    !defined(NO_CLIENT_CACHE) && !defined(NO_SESSION_CACHE_REF) && \
    !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_TICKET_DECRYPT_NO_CREATE)
    const byte serverID[] = "tls12-empty-ticket-test";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL, *ssl_c3 = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    /* Full handshake, so the client caches a session holding a ticket. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetServerID(ssl_c, serverID, (int)sizeof(serverID), 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntGT(ssl_c->session->ticketLen, 0);

    /* A hint of half the ticket key lifetime or more makes the server send an
     * empty ticket instead of renewing. */
    ExpectIntEQ(wolfSSL_CTX_set_TicketHint(ctx_s, WOLFSSL_TICKET_KEY_LIFETIME),
        WOLFSSL_SUCCESS);

    /* Resume against the same server CTX, so the ticket is accepted. */
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetServerID(ssl_c2, serverID, (int)sizeof(serverID), 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 1);
    /* The empty ticket cleared this connection's copy. */
    ExpectIntEQ(ssl_c2->msgsReceived.got_session_ticket, 1);
    ExpectIntEQ(ssl_c2->session->ticketLen, 0);

    /* The cached ticket must not have been overwritten. */
    ExpectNotNull(ssl_c3 = wolfSSL_new(ctx_c));
    ExpectIntEQ(wolfSSL_SetServerID(ssl_c3, serverID, (int)sizeof(serverID), 0),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ssl_c3->session);
    ExpectIntGT(ssl_c3->session->ticketLen, 0);

    wolfSSL_free(ssl_c3);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE) && \
    !defined(MICRO_SESSION_CACHE) && defined(SESSIONS_PER_ROW) && \
    SESSIONS_PER_ROW <= 3 && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER)
/* Full TLS 1.2 handshake on session IDs; row is where the ID hashes. */
static int test_tls12_cache_row_conn(WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s,
    WOLFSSL_SESSION** sess, word32* row)
{
    EXPECT_DECLS;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int error = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, ctx_c, ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (EXPECT_SUCCESS()) {
        *row = SessionCacheHash(ssl_s->session->sessionID, ID_LEN, &error) %
            SESSION_ROWS;
        ExpectIntEQ(error, 0);
    }
    if (sess != NULL)
        ExpectNotNull(*sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    return EXPECT_RESULT();
}
#endif

/* With client and server in one process, a later connection whose session ID
 * hashes to the same cache row must not evict the server's entry. */
int test_tls12_session_cache_shared_row(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SESSION_CACHE) && \
    !defined(MICRO_SESSION_CACHE) && defined(SESSIONS_PER_ROW) && \
    SESSIONS_PER_ROW <= 3 && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    word32 row1 = 0;
    word32 row2 = 1;
    int skip = 0;
    int i;

    for (i = 0; i < 64 && row1 != row2 && EXPECT_SUCCESS(); i++) {
        wolfSSL_SESSION_free(sess);
        sess = NULL;
        ExpectIntEQ(test_tls12_cache_row_conn(&ctx_c, &ctx_s, &sess, &row1),
            TEST_SUCCESS);
        ExpectIntEQ(test_tls12_cache_row_conn(&ctx_c, &ctx_s, NULL, &row2),
            TEST_SUCCESS);
    }

    if (EXPECT_SUCCESS() && row1 != row2)
        skip = 1;

    if (!skip) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method),
            0);
    #ifdef HAVE_SESSION_TICKET
        ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
    #endif
        ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    if (skip)
        return TEST_SKIPPED;
#endif
    return EXPECT_RESULT();
}

/* A TLS 1.2 ServerHello must not be able to select a TLS 1.3-only suite. The
 * suite was offered, so DoServerHello() accepted it, and the TLS 1.2 key block
 * of TLS_SHA384_SHA384 (2 * (48 + 48 + 48)) overran key_dig[MAX_PRF_DIG] in
 * DeriveTlsKeys(). Rewrite the suite in the server's ServerHello and expect
 * the client to refuse it before any key derivation: UNSUPPORTED_SUITE after a
 * full ClientHello, which offers the TLS 1.3 suites, and MATCH_SUITE_ERROR
 * when resuming a TLS 1.2 session, whose ClientHello does not offer them. */
int test_tls12_server_hello_tls13_suite(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_TLS13) && \
    !defined(NO_SESSION_CACHE) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    !defined(WOLFSSL_NO_STRICT_CIPHER_SUITE) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
    const char* suite12 = "ECDHE-RSA-AES128-GCM-SHA256";
    const char* suites_c =
#if defined(HAVE_NULL_CIPHER) && defined(BUILD_TLS_SHA384_SHA384)
        "TLS13-SHA384-SHA384:"
#endif
        "TLS13-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256";
    const byte tls13Suites[][SUITE_LEN] = {
#if defined(HAVE_NULL_CIPHER) && defined(BUILD_TLS_SHA384_SHA384)
        { ECC_BYTE, TLS_SHA384_SHA384 },
#endif
        { TLS13_BYTE, TLS_AES_128_GCM_SHA256 },
    };
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    word32 i;
    int resume;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, suites_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, suite12), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    for (resume = 0; resume <= 1; resume++) {
        for (i = 0; i < sizeof(tls13Suites) / sizeof(tls13Suites[0]); i++) {
            int sidOff = RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ + VERSION_SZ +
                         RAN_LEN;
            int suiteOff = 0;

            XMEMSET(&test_ctx, 0, sizeof(test_ctx));
            ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                            &ssl_s, wolfSSLv23_client_method,
                            wolfTLSv1_2_server_method), 0);
            ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, suites_c),
                        WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, suite12),
                        WOLFSSL_SUCCESS);
            if (resume)
                ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                        WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                        WOLFSSL_ERROR_WANT_READ);

            ExpectIntGT(test_ctx.c_len, sidOff + ENUM_LEN);
            ExpectIntEQ(test_ctx.c_buff[0], handshake);
            ExpectIntEQ(test_ctx.c_buff[RECORD_HEADER_SZ], server_hello);
            if (EXPECT_SUCCESS()) {
                suiteOff = sidOff + ENUM_LEN + test_ctx.c_buff[sidOff];
                ExpectIntGT(test_ctx.c_len, suiteOff + SUITE_LEN);
            }
            if (EXPECT_SUCCESS()) {
                ExpectIntEQ(test_ctx.c_buff[suiteOff], ECC_BYTE);
                ExpectIntEQ(test_ctx.c_buff[suiteOff + 1],
                            TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
                test_ctx.c_buff[suiteOff]     = tls13Suites[i][0];
                test_ctx.c_buff[suiteOff + 1] = tls13Suites[i][1];
            }

            ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
            /* wolfSSL_get_error() maps MATCH_SUITE_ERROR with OPENSSL_EXTRA. */
            ExpectIntEQ(ssl_c != NULL ? ssl_c->error : 0, resume ?
                        WC_NO_ERR_TRACE(MATCH_SUITE_ERROR) :
                        WC_NO_ERR_TRACE(UNSUPPORTED_SUITE));

            wolfSSL_free(ssl_c);
            ssl_c = NULL;
            wolfSSL_free(ssl_s);
            ssl_s = NULL;
        }
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_TLS13) && \
    !defined(NO_SESSION_CACHE) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
/* Count occurrences of suite in the cipher_suites list of the ClientHello in
 * buf, or -1 if the message is not a parseable ClientHello. */
static int test_client_hello_count_suite(const byte* buf, int len,
    const byte* suite)
{
    int idx = RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ + VERSION_SZ + RAN_LEN;
    int suiteSz;
    int found = 0;

    if (len < idx + ENUM_LEN || buf[0] != handshake ||
            buf[RECORD_HEADER_SZ] != client_hello) {
        return -1;
    }
    idx += ENUM_LEN + buf[idx];
    if (len < idx + OPAQUE16_LEN)
        return -1;
    suiteSz = (buf[idx] << 8) | buf[idx + 1];
    idx += OPAQUE16_LEN;
    if (suiteSz <= 0 || len < idx + suiteSz)
        return -1;

    for (; suiteSz >= SUITE_LEN; suiteSz -= SUITE_LEN, idx += SUITE_LEN) {
        if (buf[idx] == suite[0] && buf[idx + 1] == suite[1])
            found++;
    }
    return found;
}
#endif

/* A ClientHello pinned below TLS 1.3 by wolfSSL_set_session() must not offer
 * TLS 1.3-only suites, which the server can only answer with a suite the
 * negotiated version cannot use. */
int test_tls12_client_hello_no_tls13_suites(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_TLS13) && \
    !defined(NO_SESSION_CACHE) && !defined(NO_RSA) && defined(HAVE_ECC) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(NO_SHA256) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
    const char* suite12 = "ECDHE-RSA-AES128-GCM-SHA256";
    const char* suites_c =
#if defined(HAVE_NULL_CIPHER) && defined(BUILD_TLS_SHA384_SHA384)
        "TLS13-SHA384-SHA384:"
#endif
        "TLS13-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256";
    const byte suite13[SUITE_LEN] = { TLS13_BYTE, TLS_AES_128_GCM_SHA256 };
#if defined(HAVE_NULL_CIPHER) && defined(BUILD_TLS_SHA384_SHA384)
    const byte suiteNull[SUITE_LEN] = { ECC_BYTE, TLS_SHA384_SHA384 };
#endif
    const byte suiteEcc[SUITE_LEN] =
        { ECC_BYTE, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 };
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, suites_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, suite12), WOLFSSL_SUCCESS);
    /* Not pinned: the TLS 1.3 suites are offered. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_client_hello_count_suite(test_ctx.s_buff, test_ctx.s_len,
                    suite13), 1);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, suites_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, suite12), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_client_hello_count_suite(test_ctx.s_buff, test_ctx.s_len,
                    suite13), 0);
#if defined(HAVE_NULL_CIPHER) && defined(BUILD_TLS_SHA384_SHA384)
    ExpectIntEQ(test_client_hello_count_suite(test_ctx.s_buff, test_ctx.s_len,
                    suiteNull), 0);
#endif
    ExpectIntEQ(test_client_hello_count_suite(test_ctx.s_buff, test_ctx.s_len,
                    suiteEcc), 1);
    /* The resumption itself must still work. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_set_session() must reject a TLS 1.2 session when minDowngrade is
 * set to TLS 1.3. */
int test_tls_set_session_min_downgrade(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SESSION_TICKET)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c); ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s); ctx_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLS_client_method, wolfTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, WOLFSSL_TLSV1_3),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_FAILURE);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->options.resuming, 0);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(HAVE_SNI) && \
    !defined(NO_SESSION_CACHE) && (!defined(WOLFSSL_NO_TLS12) || \
    (defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET)))
/* Accept-all SNI callback. */
static int accept_any_sni_cb(WOLFSSL* ssl, int* ret, void* arg)
{
    (void)ssl; (void)ret; (void)arg;
    return 0; /* accept */
}
#endif

/* TLS resumption must proceed with full handshake to establish new session if
 * SNI/ALPN does not match previously established session. */
int test_tls12_session_id_resumption_sni_mismatch(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SNI) && \
    !defined(NO_SESSION_CACHE)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    const char* sniA = "public.example";
    const char* sniB = "admin.example";

    /* Step 1: full TLS 1.2 handshake under SNI=public.example, with the
     * session ticket path disabled so resumption can only happen via the
     * server's session-ID cache. The server-side SNI callback ensures
     * ssl->extensions retains the client's SNI in builds that don't
     * compile in WOLFSSL_ALWAYS_KEEP_SNI. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_CTX_set_servername_callback(ctx_s, accept_any_sni_cb);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                    sniA, (word16)XSTRLEN(sniA)), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Sanity: the first handshake was not a resumption. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    /* Step 2: new SSL objects on the SAME WOLFSSL_CTX (so the server's
     * session cache still holds the entry from step 1). The client offers
     * the saved session but advertises a *different* SNI. The server's
     * cache lookup will match by session ID, but per RFC 6066 Section 3 the
     * server MUST NOT resume because the SNI differs from the original. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                    sniB, (word16)XSTRLEN(sniB)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Post-fix expected behavior: server falls back to a full handshake
     * because the SNI in the ClientHello does not match the SNI bound to
     * the cached session. Pre-fix, the server silently resumes - which is
     * the bug. Both sides should report no resumption. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Declined session ID resumption must not keep the cached peer cert. */
int test_tls12_session_id_sni_mismatch_peer_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SNI) && \
    !defined(NO_SESSION_CACHE) && defined(SESSION_CERTS) && \
    defined(KEEP_PEER_CERT) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    WOLFSSL_X509* peer = NULL;
    struct test_memio_ctx test_ctx;
    const char* sniA = "private.example";
    const char* sniB = "public.example";

    /* Full handshake with client auth under SNI A. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_CTX_set_servername_callback(ctx_s, accept_any_sni_cb);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                    WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
                    WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                    sniA, (word16)XSTRLEN(sniA)), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(peer = wolfSSL_get_peer_certificate(ssl_s));
    wolfSSL_X509_free(peer);
    peer = NULL;
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    /* Offer the session under SNI B to a server not asking for a cert. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                    sniB, (word16)XSTRLEN(sniB)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    ExpectNull(peer = wolfSSL_get_peer_certificate(ssl_s));
    wolfSSL_X509_free(peer);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A TLS 1.2 ticket that decrypts is copied to the session before it can be
 * declined, and the server writes its next ticket before SetupSession()
 * resets that. The new ticket must record only what the full handshake
 * proved, or it carries the declined ticket's client auth. */
int test_tls12_declined_ticket_auth_not_reminted(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SNI) && \
    defined(HAVE_SESSION_TICKET) && !defined(NO_SESSION_CACHE) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    defined(WOLFSSL_PEM_TO_DER)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL, *sess2 = NULL;
    struct test_memio_ctx test_ctx;
    const char* sniA = "public.example";
    const char* sniB = "admin.example";

    /* 1: the client authenticates. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_servername_callback(ctx_s, accept_any_sni_cb);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                    sniA, (word16)XSTRLEN(sniA)), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    /* 2: under another SNI the ticket decrypts, is declined, and the full
     * handshake that follows, on a lax server, authenticates nothing. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                    sniB, (word16)XSTRLEN(sniB)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    ExpectNotNull(sess2 = wolfSSL_get1_session(ssl_c));
    if (sess2 != NULL)
        ExpectIntGT(sess2->ticketLen, 0);
    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    /* 3: that ticket must not satisfy a server requiring a certificate. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                    sniB, (word16)XSTRLEN(sniB)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess2), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(NO_PEER_CERT));

    wolfSSL_SESSION_free(sess);
    wolfSSL_SESSION_free(sess2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* TLS 1.3 PSK resumption must fall back to a full handshake if the SNI in
 * the resumed ClientHello does not match the SNI bound to the original
 * session (RFC 6066 Section 3 / RFC 8446 Section 4.6.1). */
int test_tls13_session_resumption_sni_mismatch(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SNI) && defined(HAVE_SESSION_TICKET) && \
    !defined(NO_SESSION_CACHE)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    const char* sniA = "public.example";
    const char* sniB = "admin.example";
    byte readBuf[16];

    /* Step 1: full TLS 1.3 handshake under SNI=public.example to obtain a
     * session ticket. The server-side SNI callback ensures ssl->extensions
     * retains the client's SNI in builds that don't compile in
     * WOLFSSL_ALWAYS_KEEP_SNI. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_CTX_set_servername_callback(ctx_s, accept_any_sni_cb);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                    sniA, (word16)XSTRLEN(sniA)), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Sanity: the first handshake was not a resumption. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    /* Drive the post-handshake NewSessionTicket through to the client so
     * the saved session is a real resumption ticket. */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    /* Step 2: new SSL objects on the SAME WOLFSSL_CTX (so the server's
     * ticket key still matches). The client offers the saved session but
     * advertises a *different* SNI. The server MUST NOT resume because the
     * SNI differs from the original. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                    sniB, (word16)XSTRLEN(sniB)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Desired behavior: server falls back to a full handshake because the
     * SNI in the ClientHello does not match the SNI bound to the cached
     * ticket. Both sides should report no resumption. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    (defined(HAVE_SNI) || defined(WOLFSSL_CERT_SETUP_CB)) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    #define TEST_CB_CTX_CERT_LOAD
#endif

#ifdef TEST_CB_CTX_CERT_LOAD
enum {
    CB_SNI,
    CB_CERT_SETUP
};

enum {
    CB_LOAD_CTX_CERT,
    CB_LOAD_CTX_KEY,
    CB_LOAD_SSL_CERT,
    CB_SWITCH_CTX
};

typedef struct CbLoadCase {
    WOLFSSL_CTX* ctx2;
    int action;
    int retry;
    int loadRet;
} CbLoadCase;

static void cb_load_run(WOLFSSL* ssl, CbLoadCase* c)
{
    WOLFSSL_CTX* ctx = wolfSSL_get_SSL_CTX(ssl);

    switch (c->action) {
        case CB_LOAD_CTX_CERT:
            c->loadRet = wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
                CERT_FILETYPE);
            break;
        case CB_LOAD_CTX_KEY:
            c->loadRet = wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
                CERT_FILETYPE);
            break;
    #ifdef OPENSSL_EXTRA
        case CB_SWITCH_CTX:
            c->loadRet = (wolfSSL_set_SSL_CTX(ssl, c->ctx2) == c->ctx2) ?
                WOLFSSL_SUCCESS : WOLFSSL_FAILURE;
            break;
    #endif
        default:
            c->loadRet = wolfSSL_use_certificate_file(ssl, svrCertFile,
                CERT_FILETYPE);
            break;
    }
}

#ifdef HAVE_SNI
static int sni_load_cb(WOLFSSL* ssl, int* ad, void* arg)
{
    CbLoadCase* c = (CbLoadCase*)arg;

    (void)ad;
    cb_load_run(ssl, c);
    return c->retry ? warning_return : 0;
}
#endif

#ifdef WOLFSSL_CERT_SETUP_CB
static int cert_setup_load_cb(WOLFSSL* ssl, void* arg)
{
    CbLoadCase* c = (CbLoadCase*)arg;

    cb_load_run(ssl, c);
    return c->retry ? -1 : 1;
}
#endif

static int test_cb_ctx_cert_load_one(int cb, method_provider client,
    method_provider server, int action, int retry, int err)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    CbLoadCase c;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&c, 0, sizeof(c));
    c.action = action;
    c.retry = retry;
    ExpectNotNull(c.ctx2 = wolfSSL_CTX_new(server()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(c.ctx2, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(c.ctx2, svrKeyFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#ifndef NO_DH
    /* Switching contexts takes the DH state from the new one. */
    SetDHCtx(c.ctx2);
#endif
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        client, server), 0);
#ifdef HAVE_SNI
    if (cb == CB_SNI) {
        const char* host = "example.com";

        wolfSSL_CTX_set_servername_callback(ctx_s, sni_load_cb);
        ExpectIntEQ(wolfSSL_CTX_set_servername_arg(ctx_s, &c),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, host,
            (word16)XSTRLEN(host)), WOLFSSL_SUCCESS);
    }
#endif
#ifdef WOLFSSL_CERT_SETUP_CB
    if (cb == CB_CERT_SETUP) {
        wolfSSL_CTX_set_cert_cb(ctx_s, cert_setup_load_cb, &c);
    }
#endif
    if (err == 0) {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    }
    else {
        ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR), err);
    }
    ExpectIntEQ(c.loadRet, WOLFSSL_SUCCESS);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(c.ctx2);
    return EXPECT_RESULT();
}
#endif /* TEST_CB_CTX_CERT_LOAD */

/* Replacing the certificate or key on the context from the SNI or certificate
 * setup callback fails the handshake. Loading one on the session is allowed. */
int test_tls_cb_ctx_cert_load(void)
{
    EXPECT_DECLS;
#ifdef TEST_CB_CTX_CERT_LOAD
    static const int cbs[] = {
    #ifdef HAVE_SNI
        CB_SNI,
    #endif
    #ifdef WOLFSSL_CERT_SETUP_CB
        CB_CERT_SETUP,
    #endif
    };
    static const struct {
        method_provider client;
        method_provider server;
    } methods[] = {
    #ifndef WOLFSSL_NO_TLS12
        { wolfTLSv1_2_client_method, wolfTLSv1_2_server_method },
    #endif
    #ifdef WOLFSSL_TLS13
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method },
    #endif
    };
    static const struct {
        int action;
        int retry; /* callback returns its warning or retry value */
        int err;
    } cases[] = {
    #ifdef WOLFSSL_COPY_CERT
        { CB_LOAD_CTX_CERT, 0, 0 },
    #else
        { CB_LOAD_CTX_CERT, 0, WC_NO_ERR_TRACE(BAD_STATE_E) },
        { CB_LOAD_CTX_CERT, 1, WC_NO_ERR_TRACE(BAD_STATE_E) },
    #endif
    #if defined(WOLFSSL_COPY_KEY) || defined(WOLFSSL_BLIND_PRIVATE_KEY)
        { CB_LOAD_CTX_KEY, 0, 0 },
    #else
        { CB_LOAD_CTX_KEY, 0, WC_NO_ERR_TRACE(BAD_STATE_E) },
    #endif
        { CB_LOAD_SSL_CERT, 0, 0 },
    #ifdef OPENSSL_EXTRA
        { CB_SWITCH_CTX, 0, 0 },
    #endif
    };
    size_t i;
    size_t j;
    size_t k;

    for (k = 0; k < XELEM_CNT(cbs); k++) {
        for (i = 0; i < XELEM_CNT(methods); i++) {
            for (j = 0; j < XELEM_CNT(cases); j++) {
                ExpectIntEQ(test_cb_ctx_cert_load_one(cbs[k],
                    methods[i].client, methods[i].server, cases[j].action,
                    cases[j].retry, cases[j].err), TEST_SUCCESS);
            }
        }
    }
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_DUAL_ALG_CERTS) && defined(HAVE_ECC) && \
    !defined(WOLFSSL_COPY_KEY) && !defined(WOLFSSL_BLIND_PRIVATE_KEY)
    #define TEST_SSL_CTX_ALT_KEY
#endif

/* The buffers the SSL shares with its context are checked by pointer and by
 * chain count. */
int test_tls_ssl_ctx_certs_check(void)
{
    EXPECT_DECLS;
#if (defined(HAVE_SNI) || defined(WOLFSSL_CERT_SETUP_CB)) && \
    !defined(NO_CERTS) && !defined(NO_TLS) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_FILESYSTEM) && defined(WOLFSSL_PEM_TO_DER) && \
    !defined(NO_RSA) && !defined(WOLFSSL_COPY_CERT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
#ifdef TEST_SSL_CTX_ALT_KEY
    byte* altKey = NULL;
    size_t altKeySz = 0;
#endif

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_file(ctx, svrCertFile),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#ifdef TEST_SSL_CTX_ALT_KEY
    ExpectIntEQ(wolfSSL_CTX_use_AltPrivateKey_file(ctx, eccKeyFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfssl_local_CheckSSL_CTX_CertsAndKeys(ssl), 0);

    /* Chain replaced at the same address with a different count. */
    if (ctx != NULL) {
        ctx->certChainCnt++;
    }
    ExpectIntEQ(wolfssl_local_CheckSSL_CTX_CertsAndKeys(ssl),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    if (ctx != NULL) {
        ctx->certChainCnt--;
    }

#ifdef TEST_SSL_CTX_ALT_KEY
    /* Alternative key replaced in the CTX. */
    ExpectIntEQ(wolfSSL_CTX_use_AltPrivateKey_file(ctx, eccKeyFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfssl_local_CheckSSL_CTX_CertsAndKeys(ssl),
        WC_NO_ERR_TRACE(BAD_STATE_E));

    /* An alternative key the SSL owns is not checked against the CTX. */
    ExpectIntEQ(load_file("./certs/ecc-key.der", &altKey, &altKeySz), 0);
    ExpectIntEQ(wolfSSL_use_AltPrivateKey_buffer(ssl, altKey, (long)altKeySz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfssl_local_CheckSSL_CTX_CertsAndKeys(ssl), 0);
    XFREE(altKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_COPY_CERT) && defined(WOLFSSL_COPY_KEY) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA) && \
    defined(HAVE_ECC) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    defined(WOLFSSL_PEM_TO_DER)
    #define TEST_SSL_KEEPS_CTX_CERTS
#endif

/* The conditions are spelled out again for check-api-guards.py, which reads
 * the guard around each call site. */
#if defined(TEST_SSL_KEEPS_CTX_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS)
/* Takes a copy of what "der" holds, to compare against later. */
static int test_ssl_keeps_ctx_certs_save(const DerBuffer* der, byte** copy,
    word32* copySz)
{
    EXPECT_DECLS;

    ExpectNotNull(der);
    if (der != NULL) {
        ExpectNotNull(*copy = (byte*)XMALLOC(der->length, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        if (*copy != NULL) {
            XMEMCPY(*copy, der->buffer, der->length);
            *copySz = der->length;
        }
    }
    return EXPECT_RESULT();
}

/* Checks "der" still holds what was saved. */
static int test_ssl_keeps_ctx_certs_check(const DerBuffer* der,
    const byte* copy, word32 copySz)
{
    EXPECT_DECLS;

    ExpectNotNull(der);
    ExpectNotNull(copy);
    if ((der != NULL) && (copy != NULL)) {
        ExpectIntEQ(der->length, copySz);
        if (der->length == copySz) {
            ExpectBufEQ(der->buffer, copy, copySz);
        }
    }
    return EXPECT_RESULT();
}

static int test_ssl_keeps_ctx_certs_one(method_provider client,
    method_provider server)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte* cert = NULL;
    byte* chain = NULL;
    byte* key = NULL;
    word32 certSz = 0;
    word32 chainSz = 0;
    word32 keySz = 0;
#ifdef WOLFSSL_DUAL_ALG_CERTS
    byte* altKey = NULL;
    word32 altKeySz = 0;
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        client, server), 0);
    /* RSA leaf with its CA as the chain, so the SSL has all three to keep. */
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_file(ctx_s,
        "./certs/server-cert.pem"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s,
        "./certs/server-key.pem", WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
#ifdef WOLFSSL_DUAL_ALG_CERTS
    /* Not used by the handshake. Only kept. */
    ExpectIntEQ(wolfSSL_CTX_use_AltPrivateKey_file(ctx_s,
        "./certs/client-key.pem", WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        client, server), 0);
    ExpectNotNull(ssl_s);

    if (ssl_s != NULL) {
    #ifdef WOLFSSL_DER_REFCOUNT
        /* Shared with the CTX until the CTX lets go of them. */
        ExpectTrue(ssl_s->buffers.certificate == ctx_s->certificate);
        ExpectTrue(ssl_s->buffers.certChain == ctx_s->certChain);
        #ifndef WOLFSSL_BLIND_PRIVATE_KEY
        ExpectTrue(ssl_s->buffers.key == ctx_s->privateKey);
        #ifdef WOLFSSL_DUAL_ALG_CERTS
        ExpectTrue(ssl_s->buffers.altKey == ctx_s->altPrivateKey);
        #endif
        #endif
    #endif
        ExpectIntEQ(test_ssl_keeps_ctx_certs_save(ssl_s->buffers.certificate,
            &cert, &certSz), TEST_SUCCESS);
        ExpectIntEQ(test_ssl_keeps_ctx_certs_save(ssl_s->buffers.certChain,
            &chain, &chainSz), TEST_SUCCESS);
        ExpectIntEQ(test_ssl_keeps_ctx_certs_save(ssl_s->buffers.key,
            &key, &keySz), TEST_SUCCESS);
    #ifdef WOLFSSL_DUAL_ALG_CERTS
        ExpectIntNE(ssl_s->buffers.weOwnAltKey, 0);
        ExpectIntEQ(test_ssl_keeps_ctx_certs_save(ssl_s->buffers.altKey,
            &altKey, &altKeySz), TEST_SUCCESS);
    #endif
    }
    /* Another SSL on the same CTX comes and goes. Letting go of what it held
     * must leave the buffers it shared with ssl_s alone. */
    wolfSSL_free(wolfSSL_new(ctx_s));

    /* The CTX moves to an ECC leaf, chain and key, none of which the client
     * trusts, and the application then lets go of the CTX. The SSL still
     * holds a reference to it. */
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_file(ctx_s,
        "./certs/intermediate/server-chain-ecc.pem"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, "./certs/ecc-key.pem",
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
#ifdef WOLFSSL_DUAL_ALG_CERTS
    ExpectIntEQ(wolfSSL_CTX_use_AltPrivateKey_file(ctx_s,
        "./certs/ca-key.pem", WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
#endif
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;

    /* What the SSL holds was neither freed (ASan) nor wiped. */
    if (ssl_s != NULL) {
        ExpectIntEQ(test_ssl_keeps_ctx_certs_check(ssl_s->buffers.certificate,
            cert, certSz), TEST_SUCCESS);
        ExpectIntEQ(test_ssl_keeps_ctx_certs_check(ssl_s->buffers.certChain,
            chain, chainSz), TEST_SUCCESS);
        ExpectIntEQ(test_ssl_keeps_ctx_certs_check(ssl_s->buffers.key, key,
            keySz), TEST_SUCCESS);
    #ifdef WOLFSSL_DUAL_ALG_CERTS
        ExpectIntEQ(test_ssl_keeps_ctx_certs_check(ssl_s->buffers.altKey,
            altKey, altKeySz), TEST_SUCCESS);
    #endif
    }

    /* And it is what the handshake runs on: the client only trusts the RSA
     * CA, and the server has to sign with the RSA key. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The SSL holds on to them after the handshake, until told to unload. */
    if (ssl_s != NULL) {
        ExpectNotNull(ssl_s->buffers.certificate);
        ExpectNotNull(ssl_s->buffers.certChain);
        ExpectNotNull(ssl_s->buffers.key);
        ExpectIntEQ(wolfSSL_UnloadCertsKeys(ssl_s), WOLFSSL_SUCCESS);
        ExpectNull(ssl_s->buffers.certificate);
        ExpectNull(ssl_s->buffers.certChain);
        ExpectNull(ssl_s->buffers.key);
    #ifdef WOLFSSL_DUAL_ALG_CERTS
        ExpectNull(ssl_s->buffers.altKey);
    #endif
    }

    /* Freed here, as the checks above are skipped once one fails. */
    XFREE(cert, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(chain, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#ifdef WOLFSSL_DUAL_ALG_CERTS
    XFREE(altKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    return EXPECT_RESULT();
}
#endif /* TEST_SSL_KEEPS_CTX_CERTS */

/* With WOLFSSL_COPY_CERT and WOLFSSL_COPY_KEY an SSL keeps the certificate,
 * chain and key its CTX had when the SSL was made, as OpenSSL does, whatever
 * the CTX does with them afterwards. With WOLFSSL_DER_REFCOUNT the SSL holds
 * the CTX's own buffers, so this also checks that the CTX replacing them and
 * being freed neither frees nor wipes them under the SSL. */
int test_tls_ssl_keeps_ctx_certs(void)
{
    EXPECT_DECLS;
#ifdef TEST_SSL_KEEPS_CTX_CERTS
    static const struct {
        method_provider client;
        method_provider server;
    } methods[] = {
    #ifndef WOLFSSL_NO_TLS12
        { wolfTLSv1_2_client_method, wolfTLSv1_2_server_method },
    #endif
    #ifdef WOLFSSL_TLS13
        { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method },
    #endif
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(methods); i++) {
        ExpectIntEQ(test_ssl_keeps_ctx_certs_one(methods[i].client,
            methods[i].server), TEST_SUCCESS);
    }
#endif
    return EXPECT_RESULT();
}

/* Regression test for the post-ALPN_Select PSK-head check.
 * When ALPN_Select runs before CheckPreSharedKeys (so the per-PSK
 * binding check has the negotiated ALPN available), TLSX_SetALPN
 * prepends a new ALPN entry to ssl->extensions, displacing the PSK
 * extension from the head of the list. The "PSK was last in
 * ClientHello" check therefore must run right after wolfssl_local_TLSX_Parse,
 * not inside CheckPreSharedKeys. This test exercises that path
 * (TLS 1.3 PSK resumption with ALPN, no SNI callback -- the grpc
 * server scenario). */
int test_tls13_resumption_with_alpn(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SNI) && defined(HAVE_ALPN) && defined(HAVE_SESSION_TICKET) && \
    !defined(NO_SESSION_CACHE)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    const char* sni = "foo.test.google.fr";
    const char alpn[] = "h2";
    byte readBuf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                    sni, (word16)XSTRLEN(sni)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseALPN(ssl_c, (char*)alpn, (word32)XSTRLEN(alpn),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseALPN(ssl_s, (char*)alpn, (word32)XSTRLEN(alpn),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                    sni, (word16)XSTRLEN(sni)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseALPN(ssl_c, (char*)alpn, (word32)XSTRLEN(alpn),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseALPN(ssl_s, (char*)alpn, (word32)XSTRLEN(alpn),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 1);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* TLS 1.2 stateful (session-ID) resumption must fall back to a full
 * handshake if the ALPN protocol negotiated for the resumed connection
 * does not match the ALPN bound to the original session. Mirrors
 * test_tls12_session_id_resumption_sni_mismatch but varies ALPN instead
 * of SNI. */
int test_tls12_session_id_resumption_alpn_mismatch(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ALPN) && \
    !defined(NO_SESSION_CACHE)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    const char alpnA[] = "h2";
    const char alpnB[] = "http/1.1";

    /* Step 1: full TLS 1.2 handshake negotiating ALPN=h2, with the
     * session ticket path disabled so resumption can only happen via the
     * server's session-ID cache. The negotiated ALPN is retained on
     * ssl->extensions by ALPN_Select, so SetupSession binds its hash to
     * the cached session. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_UseALPN(ssl_c, (char*)alpnA, (word32)XSTRLEN(alpnA),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseALPN(ssl_s, (char*)alpnA, (word32)XSTRLEN(alpnA),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Sanity: the first handshake was not a resumption. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    /* Step 2: new SSL objects on the SAME WOLFSSL_CTX (so the server's
     * session cache still holds the entry from step 1). The client offers
     * the saved session but both sides now advertise a *different* ALPN
     * (http/1.1), so the handshake negotiates http/1.1. The server's cache
     * lookup matches by session ID, but the server MUST NOT resume because
     * the negotiated ALPN differs from the one bound to the original
     * session. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_UseALPN(ssl_c, (char*)alpnB, (word32)XSTRLEN(alpnB),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseALPN(ssl_s, (char*)alpnB, (word32)XSTRLEN(alpnB),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Expected behavior: server falls back to a full handshake because the
     * negotiated ALPN does not match the ALPN bound to the cached session.
     * Both sides should report no resumption. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(OLD_HELLO_ALLOWED) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SNI) && defined(HAVE_ALPN) && !defined(NO_SESSION_CACHE)
/* Resume a TLS 1.2 session ID with an SSLv2 ClientHello (no extensions). */
static int test_tls12_old_hello_resume(int useSni, int useAlpn)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* sni = "public.example";
    const char alpn[] = "h2";
    byte hello[2 + 9 + 3 + ID_LEN + RAN_LEN];
    /* SSLv2 header, ClientHello, TLS 1.2, suite/ID/random lengths */
    const byte hdr[] = {
        0x80, (byte)(sizeof(hello) - 2), OLD_HELLO_ID,
        SSLv3_MAJOR, TLSv1_2_MINOR, 0, 3, 0, ID_LEN, 0, RAN_LEN
    };
    int idx = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_CTX_set_servername_callback(ctx_s, accept_any_sni_cb);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
#endif
#ifdef HAVE_EXTENDED_MASTER
    /* An SSLv2 ClientHello cannot request EMS. */
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c), WOLFSSL_SUCCESS);
#endif
    if (useSni) {
        ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, sni,
                        (word16)XSTRLEN(sni)), WOLFSSL_SUCCESS);
    }
    if (useAlpn) {
        ExpectIntEQ(wolfSSL_UseALPN(ssl_c, (char*)alpn, (word32)XSTRLEN(alpn),
                        WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseALPN(ssl_s, (char*)alpn, (word32)XSTRLEN(alpn),
                        WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->session->sessionIDSz, ID_LEN);

    if (EXPECT_SUCCESS()) {
        XMEMCPY(hello, hdr, sizeof(hdr));
        idx = (int)sizeof(hdr);
        hello[idx++] = 0; /* TLS suite in SSLv2 three byte form */
        hello[idx++] = ssl_c->options.cipherSuite0;
        hello[idx++] = ssl_c->options.cipherSuite;
        XMEMCPY(hello + idx, ssl_c->session->sessionID, ID_LEN);
        idx += ID_LEN;
        XMEMSET(hello + idx, 0x5a, RAN_LEN);
    }

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    if (useAlpn) {
        ExpectIntEQ(wolfSSL_UseALPN(ssl_s, (char*)alpn, (word32)XSTRLEN(alpn),
                        WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)hello,
                    (int)sizeof(hello)), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), !useSni && !useAlpn);

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* SSLv2 ClientHello resumption must not bypass the SNI/ALPN binding. */
int test_tls12_old_hello_resumption_binding(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(OLD_HELLO_ALLOWED) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SNI) && defined(HAVE_ALPN) && !defined(NO_SESSION_CACHE)
    /* { useSni, useAlpn } */
    static const byte cases[][2] = { { 0, 0 }, { 1, 0 }, { 0, 1 } };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        ExpectIntEQ(test_tls12_old_hello_resume(cases[i][0], cases[i][1]),
                    TEST_SUCCESS);
    }
#endif
    return EXPECT_RESULT();
}

/* TLS 1.3 PSK resumption must fall back to a full handshake if the ALPN
 * protocol negotiated for the resumed connection does not match the ALPN
 * bound to the original session. Mirrors
 * test_tls13_session_resumption_sni_mismatch but varies ALPN instead of
 * SNI. */
int test_tls13_session_resumption_alpn_mismatch(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_ALPN) && defined(HAVE_SESSION_TICKET) && \
    !defined(NO_SESSION_CACHE)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    const char alpnA[] = "h2";
    const char alpnB[] = "http/1.1";
    byte readBuf[16];

    /* Step 1: full TLS 1.3 handshake negotiating ALPN=h2 to obtain a
     * session ticket. The negotiated ALPN is retained on ssl->extensions
     * by ALPN_Select and bound to the ticket. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_UseALPN(ssl_c, (char*)alpnA, (word32)XSTRLEN(alpnA),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseALPN(ssl_s, (char*)alpnA, (word32)XSTRLEN(alpnA),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Sanity: the first handshake was not a resumption. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    /* Drive the post-handshake NewSessionTicket through to the client so
     * the saved session is a real resumption ticket. */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    /* Step 2: new SSL objects on the SAME WOLFSSL_CTX (so the server's
     * ticket key still matches). The client offers the saved session but
     * both sides now advertise a *different* ALPN (http/1.1). The server
     * MUST NOT resume because the negotiated ALPN differs from the one
     * bound to the original ticket. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    ExpectIntEQ(wolfSSL_UseALPN(ssl_c, (char*)alpnB, (word32)XSTRLEN(alpnB),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseALPN(ssl_s, (char*)alpnB, (word32)XSTRLEN(alpnB),
                    WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Expected behavior: server falls back to a full handshake because the
     * negotiated ALPN does not match the ALPN bound to the cached ticket.
     * Both sides should report no resumption. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_tls_set_curves_list_ecc_fallback(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && defined(HAVE_ECC) && \
    (defined(OPENSSL_EXTRA) || defined(HAVE_CURL)) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 384
#ifndef NO_WOLFSSL_CLIENT
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL*     ssl = NULL;

    /* "SECP384R1" (uppercase) is NOT in kNistCurves (case-sensitive table),
     * so set_curves_list must use the wc_ecc_get_curve_idx_from_name fallback.
     */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));

    /* CTX-level: set single curve via its wolfCrypt name (uppercase) */
    ExpectIntEQ(wolfSSL_CTX_set1_curves_list(ctx, "SECP384R1"),
                WOLFSSL_SUCCESS);

    /* Verify the correct curve was stored, not ecc_sets[0] */
    ExpectIntEQ(ctx->numGroups, 1);
    ExpectIntEQ(ctx->group[0], WOLFSSL_ECC_SECP384R1);

    /* SSL-level: same check via wolfSSL_set1_curves_list */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set1_curves_list(ssl, "SECP384R1"), WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl->numGroups, 1);
    ExpectIntEQ(ssl->group[0], WOLFSSL_ECC_SECP384R1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif /* NO_WOLFSSL_CLIENT */
#endif
    return EXPECT_RESULT();
}

#if !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
static int test_tls12_find_client_finished(const struct test_memio_ctx* test_ctx,
    int* finishedMsgPos, int* finishedOffInMsg, int* finishedLen)
{
    int i;
    const char* msg = NULL;
    int msgSz = 0;
    int ccsPos = -1;

    *finishedMsgPos = -1;
    *finishedOffInMsg = -1;
    *finishedLen = 0;

    for (i = 0; i < test_ctx->s_msg_count; i++) {
        if (test_memio_get_message(test_ctx, 0, &msg, &msgSz, i) != 0 ||
                msgSz < RECORD_HEADER_SZ) {
            return -1;
        }

        if ((byte)msg[0] == change_cipher_spec) {
            ccsPos = i;
            break;
        }
    }

    if (ccsPos >= 0 &&
            test_memio_get_message(test_ctx, 0, &msg, &msgSz, ccsPos + 1) == 0 &&
            msgSz >= RECORD_HEADER_SZ && (byte)msg[0] == handshake) {
        *finishedMsgPos = ccsPos + 1;
        *finishedOffInMsg = 0;
        *finishedLen = msgSz;
        return 0;
    }

    if (test_ctx->s_msg_count == 1) {
        int off = 0;

        while (off + RECORD_HEADER_SZ <= test_ctx->s_len) {
            word16 recLen;
            int totalLen;

            ato16(test_ctx->s_buff + off + 3, &recLen);
            totalLen = RECORD_HEADER_SZ + recLen;
            if (off + totalLen > test_ctx->s_len) {
                return -1;
            }

            if (test_ctx->s_buff[off] == change_cipher_spec) {
                int nextOff = off + totalLen;

                if (nextOff + RECORD_HEADER_SZ > test_ctx->s_len ||
                        test_ctx->s_buff[nextOff] != handshake) {
                    return -1;
                }

                ato16(test_ctx->s_buff + nextOff + 3, &recLen);
                totalLen = RECORD_HEADER_SZ + recLen;
                if (nextOff + totalLen > test_ctx->s_len) {
                    return -1;
                }

                *finishedMsgPos = 0;
                *finishedOffInMsg = nextOff;
                *finishedLen = totalLen;
                return 0;
            }

            off += totalLen;
        }
    }

    return -1;
}
#endif

/* Test that a corrupted TLS 1.2 Finished verify_data is properly rejected
 * with VERIFY_FINISHED_ERROR. We let the client queue its second flight,
 * remove the Finished record from the memio queue, allow the server to
 * process up through CCS, then inject a corrupted Finished record. */
int test_tls12_corrupted_finished(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char finishedMsg[1024];
    int finishedSz = (int)sizeof(finishedMsg);
    int finishedMsgPos = -1;
    int finishedOffInMsg = -1;
    int finishedLen = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* Step 1: Client sends ClientHello */
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    /* Step 2: Server sends ServerHello..ServerHelloDone */
    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    /* Step 3: Client processes server flight and queues its second flight. */
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(test_tls12_find_client_finished(&test_ctx, &finishedMsgPos,
            &finishedOffInMsg, &finishedLen), 0);
        ExpectIntGT(finishedLen, 0);

        if (finishedOffInMsg == 0) {
            ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, finishedMsg,
                &finishedSz, finishedMsgPos), 0);
            ExpectIntEQ(test_memio_drop_message(&test_ctx, 0, finishedMsgPos), 0);
        }
        else {
            ExpectIntGE(finishedSz, finishedLen);
            if (EXPECT_SUCCESS()) {
                XMEMCPY(finishedMsg, test_ctx.s_buff + finishedOffInMsg, finishedLen);
            }
            finishedSz = finishedLen;
            ExpectIntEQ(test_memio_modify_message_len(&test_ctx, 0,
                finishedMsgPos, finishedOffInMsg), 0);
        }
    }

    /* Step 4: Server processes up through CCS but blocks waiting for Finished. */
    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(ssl_s->msgsReceived.got_change_cipher, 1);
        ExpectNotNull(ssl_s->hsHashes);
        XMEMSET(&ssl_s->hsHashes->verifyHashes, 0xA5,
            sizeof(ssl_s->hsHashes->verifyHashes));
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, finishedMsg,
            finishedSz), 0);
    }

    /* Step 5: Server processes corrupted Finished and must reject it. */
    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERIFY_FINISHED_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_alert_type_string(void)
{
    EXPECT_DECLS;
#if !defined(NO_TLS) && defined(OPENSSL_EXTRA)
    ExpectStrEQ(wolfSSL_alert_type_string(alert_warning), "W");
    ExpectStrEQ(wolfSSL_alert_type_string(alert_fatal), "F");
    ExpectStrEQ(wolfSSL_alert_type_string(0), "U");
    ExpectStrEQ(wolfSSL_alert_type_string(-1), "U");
    ExpectStrEQ(wolfSSL_alert_type_string(99), "U");
    /* packed info-callback value: (level << 8) | code */
    ExpectStrEQ(wolfSSL_alert_type_string((alert_warning << 8) | close_notify), "W");
    ExpectStrEQ(wolfSSL_alert_type_string((alert_fatal << 8) | handshake_failure), "F");
    ExpectStrEQ(wolfSSL_alert_type_string_long((alert_fatal << 8) | handshake_failure), "handshake_failure");
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_get_shared_ciphers(void)
{
    EXPECT_DECLS;
#if !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL*     ssl = NULL;
    char         buf[32];

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectNull(wolfSSL_get_shared_ciphers(NULL, buf, sizeof(buf)));
    ExpectNull(wolfSSL_get_shared_ciphers(ssl, NULL, sizeof(buf)));
    ExpectNull(wolfSSL_get_shared_ciphers(ssl, buf, 0));
#ifndef NO_ERROR_STRINGS
    ExpectPtrEq(wolfSSL_get_shared_ciphers(ssl, buf, sizeof(buf)), buf);
#else
    ExpectNull(wolfSSL_get_shared_ciphers(ssl, buf, sizeof(buf)));
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test the TLS 1.2 peerAuthGood fail-safe checks directly on both sides. Each
 * fails with NO_PEER_VERIFY, the server before sending its Finished. */
int test_tls12_peerauth_failsafe(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    if (EXPECT_SUCCESS()) {
        ssl_c->options.connectState = FIRST_REPLY_SECOND;
        ssl_c->options.peerAuthGood = 0;
        ssl_c->options.sendVerify = 0;
        ret = wolfSSL_connect(ssl_c);
        ExpectIntEQ(ret, WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, ret),
            WC_NO_ERR_TRACE(NO_PEER_VERIFY));
        ExpectIntEQ(ssl_c->options.connectState, FIRST_REPLY_SECOND);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ctx_c = NULL;
    ctx_s = NULL;
    ssl_c = NULL;
    ssl_s = NULL;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    if (EXPECT_SUCCESS()) {
        ssl_s->options.acceptState = TICKET_SENT;
        ssl_s->options.peerAuthGood = 0;
        ret = wolfSSL_accept(ssl_s);
        ExpectIntEQ(ret, WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, ret),
            WC_NO_ERR_TRACE(NO_PEER_VERIFY));
        ExpectIntEQ(ssl_s->options.acceptState, TICKET_SENT);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* TLS 1.2 mutual auth: an ECDHE-ECDSA server (ECDSA certificate) accepting an
 * RSA client certificate. */
int test_tls12_ecdhe_ecdsa_rsa_client_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12) \
    && defined(HAVE_ECC) && !defined(NO_RSA) && !defined(NO_SHA256) \
    && defined(HAVE_AESGCM) && defined(KEEP_PEER_CERT) \
    && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) \
    && !defined(WOLFSSL_NO_CLIENT_AUTH) \
    && !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_X509* peer = NULL;
    const char* cipher = "ECDHE-ECDSA-AES128-GCM-SHA256";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* Server: ECDSA certificate (=> ECDHE-ECDSA suite), require client
     * authentication, and trust the (self-signed) RSA client certificate. */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_s, eccCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, eccKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                    WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
                    WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, cipher), WOLFSSL_SUCCESS);

    /* Client: RSA certificate/key, and trust the ECC CA that signed the
     * server's ECDSA certificate. */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caEccCertFile, NULL),
                    WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, cipher), WOLFSSL_SUCCESS);

    /* Mutual authentication completes and the server obtains the client's
     * RSA certificate even though the negotiated suite is ECDHE-ECDSA. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c), cipher);
    ExpectNotNull(peer = wolfSSL_get_peer_certificate(ssl_s));
    wolfSSL_X509_free(peer);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* TLS 1.2 mutual auth: an ECDHE-RSA server (RSA certificate) accepting an
 * ECDSA client certificate. */
int test_tls12_ecdhe_rsa_ecdsa_client_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12) \
    && defined(HAVE_ECC) && !defined(NO_RSA) && !defined(NO_SHA256) \
    && defined(HAVE_AESGCM) && defined(KEEP_PEER_CERT) \
    && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) \
    && !defined(WOLFSSL_NO_CLIENT_AUTH) \
    && !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_X509* peer = NULL;
    const char* cipher = "ECDHE-RSA-AES128-GCM-SHA256";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* Server: default RSA certificate (=> ECDHE-RSA), require client
     * authentication, and trust the (self-signed) ECDSA client certificate. */
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliEccCertFile, NULL),
                    WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
                    WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, cipher), WOLFSSL_SUCCESS);

    /* Client: ECDSA certificate/key. The default client CTX already trusts
     * the RSA CA that signed the server's certificate. */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliEccCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliEccKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, cipher), WOLFSSL_SUCCESS);

    /* Mutual authentication completes and the server obtains the client's
     * ECDSA certificate even though the negotiated suite is ECDHE-RSA. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c), cipher);
    ExpectNotNull(peer = wolfSSL_get_peer_certificate(ssl_s));
    wolfSSL_X509_free(peer);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_alert_desc_string(void)
{
    EXPECT_DECLS;
#if !defined(NO_TLS) && defined(OPENSSL_EXTRA)
    ExpectStrEQ(wolfSSL_alert_desc_string(close_notify), "CN");
    ExpectStrEQ(wolfSSL_alert_desc_string(unexpected_message), "UM");
    ExpectStrEQ(wolfSSL_alert_desc_string(bad_record_mac), "BM");
    ExpectStrEQ(wolfSSL_alert_desc_string(record_overflow), "RO");
    ExpectStrEQ(wolfSSL_alert_desc_string(decompression_failure), "DF");
    ExpectStrEQ(wolfSSL_alert_desc_string(handshake_failure), "HF");
    ExpectStrEQ(wolfSSL_alert_desc_string(no_certificate), "NC");
    ExpectStrEQ(wolfSSL_alert_desc_string(bad_certificate), "BC");
    ExpectStrEQ(wolfSSL_alert_desc_string(unsupported_certificate), "UC");
    ExpectStrEQ(wolfSSL_alert_desc_string(certificate_revoked), "CR");
    ExpectStrEQ(wolfSSL_alert_desc_string(certificate_expired), "CE");
    ExpectStrEQ(wolfSSL_alert_desc_string(certificate_unknown), "CU");
    ExpectStrEQ(wolfSSL_alert_desc_string(illegal_parameter), "IP");
    ExpectStrEQ(wolfSSL_alert_desc_string(unknown_ca), "CA");
    ExpectStrEQ(wolfSSL_alert_desc_string(access_denied), "AD");
    ExpectStrEQ(wolfSSL_alert_desc_string(decode_error), "DE");
    ExpectStrEQ(wolfSSL_alert_desc_string(decrypt_error), "DC");
    ExpectStrEQ(wolfSSL_alert_desc_string(wolfssl_alert_protocol_version), "PV");
    ExpectStrEQ(wolfSSL_alert_desc_string(insufficient_security), "IS");
    ExpectStrEQ(wolfSSL_alert_desc_string(internal_error), "IE");
    ExpectStrEQ(wolfSSL_alert_desc_string(inappropriate_fallback), "IF");
    ExpectStrEQ(wolfSSL_alert_desc_string(user_canceled), "US");
    ExpectStrEQ(wolfSSL_alert_desc_string(no_renegotiation), "NR");
    ExpectStrEQ(wolfSSL_alert_desc_string(missing_extension), "ME");
    ExpectStrEQ(wolfSSL_alert_desc_string(unsupported_extension), "UE");
    ExpectStrEQ(wolfSSL_alert_desc_string(unrecognized_name), "UN");
    ExpectStrEQ(wolfSSL_alert_desc_string(bad_certificate_status_response), "BR");
    ExpectStrEQ(wolfSSL_alert_desc_string(unknown_psk_identity), "UP");
    ExpectStrEQ(wolfSSL_alert_desc_string(certificate_required), "CQ");
    ExpectStrEQ(wolfSSL_alert_desc_string(no_application_protocol), "AP");
    /* Unknown alert description returns "UK" */
    ExpectStrEQ(wolfSSL_alert_desc_string(255), "UK");
    /* packed info-callback value: (level << 8) | code */
    ExpectStrEQ(wolfSSL_alert_desc_string((alert_fatal << 8) | close_notify), "CN");
    ExpectStrEQ(wolfSSL_alert_desc_string((alert_warning << 8) | handshake_failure), "HF");
    ExpectStrEQ(wolfSSL_alert_desc_string_long((alert_fatal << 8) | close_notify), "close_notify");
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
/* Cipher-name substrings that need extra setup (PSK callback, ECDSA cert,
 * SRP, etc.) which the default test_memio_setup() doesn't provide. */
static int record_size_skip_cipher(const char *name)
{
    /* "ECDH-" matches static-ECDH ciphers ("ECDH-RSA-*", "ECDH-ECDSA-*")
     * and not ECDHE-* because of the trailing '-'. RENEGOTIATION-INFO is the
     * TLS_EMPTY_RENEGOTIATION_INFO_SCSV signaling value, not a real cipher. */
    static const char* const deny[] = {
        "PSK", "SRP", "ANON", "NULL", "ECDSA", "ECDH-", "SM",
        "RENEGOTIATION-INFO"
    };
    size_t i;
    for (i = 0; i < XELEM_CNT(deny); i++) {
        if (XSTRSTR(name, deny[i]) != NULL)
            return 1;
    }
    return 0;
}

/* Cross-check wolfssl_local_GetRecordSize() against
 * wolfssl_local_BuildMessage(sizeOnly=1) with the cache cold, then call it a
 * second time and assert both calls return the same size - that exercises the
 * cached path for AEAD ciphers without duplicating the
 * wolfssl_local_BuildMessage arithmetic. */
static int record_size_check_ssl(WOLFSSL *ssl)
{
    EXPECT_DECLS;
    static const int payloads[] = { 1, 16, 256, 1300, 4096 };
    size_t k;

    for (k = 0; k < XELEM_CNT(payloads); k++) {
        int payloadSz = payloads[k];
        int expectedSz = wolfssl_local_BuildMessage(ssl, NULL, 0, NULL,
            payloadSz, application_data, 0, 1, 0, CUR_ORDER);
        int firstSz, secondSz;

        ssl->recordSzOverhead = 0;
        firstSz = wolfssl_local_GetRecordSize(ssl, payloadSz, 1);
        secondSz = wolfssl_local_GetRecordSize(ssl, payloadSz, 1);
        ExpectIntEQ(firstSz, expectedSz);
        ExpectIntEQ(secondSz, expectedSz);
    }
    return EXPECT_RESULT();
}

/* Returns 1 if `suite` is selectable for the given client/server method
 * pair, 0 otherwise. wolfSSL rejects some ciphers for DTLS at
 * set_cipher_list time (e.g. RFC 7465 forbids RC4 in DTLS); skip those
 * silently rather than failing the cross-check. */
static int record_size_cipher_selectable(method_provider client_method,
        method_provider server_method, const char *suite)
{
    WOLFSSL_CTX *ctx_c = wolfSSL_CTX_new(client_method());
    WOLFSSL_CTX *ctx_s = wolfSSL_CTX_new(server_method());
    int ok = (ctx_c != NULL && ctx_s != NULL &&
              wolfSSL_CTX_set_cipher_list(ctx_c, suite) == WOLFSSL_SUCCESS &&
              wolfSSL_CTX_set_cipher_list(ctx_s, suite) == WOLFSSL_SUCCESS);
    if (ctx_c) wolfSSL_CTX_free(ctx_c);
    if (ctx_s) wolfSSL_CTX_free(ctx_s);
    return ok;
}

/* Run the cross-check on a memio pair using the given (de)multiplexing
 * methods and cipher suite. Optionally enable DTLS-CID with peer CIDs of
 * different sizes so the test covers CID-extended record framing. */
static int record_size_run_pair(method_provider client_method,
        method_provider server_method, const char *suite, int useCid)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    (void)useCid;
    if (!record_size_cipher_selectable(client_method, server_method, suite))
        return TEST_SUCCESS; /* not valid for this protocol -- skip */

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = suite;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            client_method, server_method), 0);
#ifdef WOLFSSL_DTLS_CID
    if (useCid) {
        /* Different sizes on each side to exercise asymmetric framing. */
        static unsigned char client_cid[] = { 1, 2, 3, 4, 5, 6 };
        static unsigned char server_cid[] = { 7, 8, 9 };
        ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
        ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, server_cid,
                sizeof(server_cid)), 1);
        ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), 1);
        ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, client_cid,
                sizeof(client_cid)), 1);
    }
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 30, NULL), 0);
    ExpectIntEQ(record_size_check_ssl(ssl_c), TEST_SUCCESS);
    ExpectIntEQ(record_size_check_ssl(ssl_s), TEST_SUCCESS);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES */

int test_record_size_matches_build_message(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    const CipherSuiteInfo *suites = wolfssl_local_GetCipherNames();
    int n = wolfssl_local_GetCipherNamesSize();
    int i;

    for (i = 0; i < n; i++) {
        const char *name = suites[i].name;
        /* Names prefixed "TLS13-" are TLS 1.3 suites regardless of
         * cipherSuite0, which may be either TLS13_BYTE or ECC_BYTE (for
         * the integrity-only TLS_SHA*_SHA* suites). */
        int isTls13 = (XSTRNCMP(name, "TLS13-", 6) == 0);
        if (record_size_skip_cipher(name))
            continue;

        if (isTls13) {
#ifdef WOLFSSL_TLS13
            ExpectIntEQ(record_size_run_pair(wolfTLSv1_3_client_method,
                    wolfTLSv1_3_server_method, name, 0), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_DTLS13
            ExpectIntEQ(record_size_run_pair(wolfDTLSv1_3_client_method,
                    wolfDTLSv1_3_server_method, name, 0), TEST_SUCCESS);
#if defined(WOLFSSL_DTLS_CID)
            ExpectIntEQ(record_size_run_pair(wolfDTLSv1_3_client_method,
                    wolfDTLSv1_3_server_method, name, 1), TEST_SUCCESS);
#endif
#endif
        }
        else {
#ifndef WOLFSSL_NO_TLS12
            ExpectIntEQ(record_size_run_pair(wolfTLSv1_2_client_method,
                    wolfTLSv1_2_server_method, name, 0), TEST_SUCCESS);
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
            ExpectIntEQ(record_size_run_pair(wolfDTLSv1_2_client_method,
                    wolfDTLSv1_2_server_method, name, 0), TEST_SUCCESS);
#if defined(WOLFSSL_DTLS_CID)
            ExpectIntEQ(record_size_run_pair(wolfDTLSv1_2_client_method,
                    wolfDTLSv1_2_server_method, name, 1), TEST_SUCCESS);
#endif
#endif
        }
    }
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES */
    return EXPECT_RESULT();
}

/* MC/DC decision coverage for wolfssl_local_BuildMessage()'s two defensive
 * argument checks.  Both sit in the common prologue, before any TLS-version
 * branch:
 *
 *   if (!sizeOnly && (output == NULL || input == NULL))  return BAD_FUNC_ARG;
 *   if (sizeOnly && (output || input))                   return BAD_FUNC_ARG;
 *
 * Every operand is a direct parameter, so each true/false row of both
 * decisions is driven without a malformed handshake.  A negotiated
 * (post-handshake) ssl backs the two rows that fall through to the builder:
 * the sizeOnly sizing row and the full record-build row. */
int test_internal_BuildMessage_DecisionCoverage(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte payload[16];
    byte out[512];
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(payload, 0xA5, sizeof(payload));
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    if (ssl_c != NULL && ssl_s != NULL) {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 30, NULL), 0);

        /* !sizeOnly && (output == NULL || input == NULL):
         * output NULL -> cond1 true, the || short-circuits. */
        ret = wolfssl_local_BuildMessage(ssl_c, NULL, 0, payload,
                (int)sizeof(payload), application_data, 0, 0, 0, CUR_ORDER);
        ExpectIntEQ(ret, BAD_FUNC_ARG);
        /* input NULL -> cond1 false, cond2 true. */
        ret = wolfssl_local_BuildMessage(ssl_c, out, (int)sizeof(out), NULL, 0,
                application_data, 0, 0, 0, CUR_ORDER);
        ExpectIntEQ(ret, BAD_FUNC_ARG);
        /* both present -> cond1 false, cond2 false; builds the record. */
        ret = wolfssl_local_BuildMessage(ssl_c, out, (int)sizeof(out), payload,
                (int)sizeof(payload), application_data, 0, 0, 0, CUR_ORDER);
        ExpectIntGT(ret, 0);

        /* sizeOnly && (output || input):
         * output set -> cond1 true. */
        ret = wolfssl_local_BuildMessage(ssl_c, out, (int)sizeof(out), NULL, 0,
                application_data, 0, 1, 0, CUR_ORDER);
        ExpectIntEQ(ret, BAD_FUNC_ARG);
        /* input set -> cond1 false, cond2 true. */
        ret = wolfssl_local_BuildMessage(ssl_c, NULL, 0, payload,
                (int)sizeof(payload), application_data, 0, 1, 0, CUR_ORDER);
        ExpectIntEQ(ret, BAD_FUNC_ARG);
        /* both NULL -> cond1 false, cond2 false; sizes the record. */
        ret = wolfssl_local_BuildMessage(ssl_c, NULL, 0, NULL,
                (int)sizeof(payload), application_data, 0, 1, 0, CUR_ORDER);
        ExpectIntGT(ret, 0);

        /* TLS write sequence-wrap guard: !sizeOnly && !dtls && hi==MAX &&
         * lo==MAX. All four operands true refuses the wrap and returns
         * SEQUENCE_NUMBER_E from an early check, before record state is
         * touched - a normal handshake never drives the sequence to max. */
        ssl_c->keys.sequence_number_hi = 0xFFFFFFFFU;
        ssl_c->keys.sequence_number_lo = 0xFFFFFFFFU;
        ret = wolfssl_local_BuildMessage(ssl_c, out, (int)sizeof(out), payload,
                (int)sizeof(payload), application_data, 0, 0, 0, CUR_ORDER);
        ExpectIntEQ(ret, SEQUENCE_NUMBER_E);
        /* First operand false (sizeOnly): the guard short-circuits before the
         * sequence operands, so sizing still succeeds at max sequence. */
        ret = wolfssl_local_BuildMessage(ssl_c, NULL, 0, NULL,
                (int)sizeof(payload), application_data, 0, 1, 0, CUR_ORDER);
        ExpectIntGT(ret, 0);
        /* sequence_number_hi below max: guard false, the record builds and
         * the sequence post-increments, so no wrap is reported. */
        ssl_c->keys.sequence_number_hi = 0x00000000U;
        ssl_c->keys.sequence_number_lo = 0xFFFFFFFFU;
        ret = wolfssl_local_BuildMessage(ssl_c, out, (int)sizeof(out), payload,
                (int)sizeof(payload), application_data, 0, 0, 0, CUR_ORDER);
        ExpectIntGT(ret, 0);
        /* sequence_number_lo below max: guard false, the record builds. */
        ssl_c->keys.sequence_number_hi = 0xFFFFFFFFU;
        ssl_c->keys.sequence_number_lo = 0x00000000U;
        ret = wolfssl_local_BuildMessage(ssl_c, out, (int)sizeof(out), payload,
                (int)sizeof(payload), application_data, 0, 0, 0, CUR_ORDER);
        ExpectIntGT(ret, 0);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && !WOLFSSL_NO_TLS12 */
    return EXPECT_RESULT();
} /* END test_internal_BuildMessage_DecisionCoverage */

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        defined(WOLFSSL_ASYNC_CRYPT)
/* SendData() sizes the output buffer on every retry, including while an
 * asynchronous wolfssl_local_BuildMessage is suspended part way through a
 * record. Sizing runs the same build state machine, so the probe must not
 * re-enter it: it would rewind buildMsgState, clear buildArgsSet, and the
 * resumed record would be sized a second time. Check that a suspended build
 * survives a probe, and that a probe from a clean state still returns the exact
 * record size. */
static int record_size_state_check(method_provider client_method,
        method_provider server_method)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int expectedSz = 0, cleanSz = 0, busySz = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            client_method, server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    if (ssl_c != NULL) {
        expectedSz = wolfssl_local_BuildMessage(ssl_c, NULL, 0, NULL, 256,
                application_data, 0, 1, 0, CUR_ORDER);
        ssl_c->options.buildMsgState = BUILD_MSG_BEGIN;
        ssl_c->options.buildArgsSet = 0;
        ExpectIntGT(expectedSz, 256);

        /* Clearing the cache is what forces the wolfssl_local_BuildMessage
         * path; an AEAD suite would otherwise answer from ssl->recordSzOverhead
         * and the assertions below would hold no matter what the probe did. */
        ssl_c->recordSzOverhead = 0;
        cleanSz = wolfssl_local_GetRecordSize(ssl_c, 256, 1);
        ExpectIntEQ(cleanSz, expectedSz);

        /* Same probe with a build suspended mid-record. */
        ssl_c->recordSzOverhead = 0;
        ssl_c->options.buildMsgState = BUILD_MSG_ENCRYPT;
        ssl_c->options.buildArgsSet = 1;

        busySz = wolfssl_local_GetRecordSize(ssl_c, 256, 1);

        ExpectIntEQ(ssl_c->options.buildMsgState, BUILD_MSG_ENCRYPT);
        ExpectIntEQ(ssl_c->options.buildArgsSet, 1);
        /* Still exact: wolfssl_local_GetMaxPlaintextSize() sizes DTLS
         * fragments from this, so it may not degrade to an upper bound. */
        ExpectIntEQ(busySz, expectedSz);

        ssl_c->options.buildMsgState = BUILD_MSG_BEGIN;
        ssl_c->options.buildArgsSet = 0;
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && WOLFSSL_ASYNC_CRYPT */

int test_record_size_preserves_build_msg_state(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        defined(WOLFSSL_ASYNC_CRYPT)
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(record_size_state_check(wolfTLSv1_2_client_method,
            wolfTLSv1_2_server_method), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_TLS13
    /* BuildTls13Message() clobbers buildMsgState by a different route: its
     * sizeOnly return bypasses exit_buildmsg entirely. */
    ExpectIntEQ(record_size_state_check(wolfTLSv1_3_client_method,
            wolfTLSv1_3_server_method), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

int test_record_size_cache_invalidated_on_renegotiation(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte readBuf[16];
    int sz;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    sz = wolfssl_local_GetRecordSize(ssl_c, 256, 1);
    ExpectIntEQ(sz, wolfssl_local_BuildMessage(ssl_c, NULL, 0, NULL, 256,
            application_data, 0, 1, 0, CUR_ORDER));
    ExpectIntNE(ssl_c->recordSzOverhead, 0);

    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* SetKeysSide() during renegotiation must have cleared the cache. */
    sz = wolfssl_local_GetRecordSize(ssl_c, 256, 1);
    ExpectIntEQ(sz, wolfssl_local_BuildMessage(ssl_c, NULL, 0, NULL, 256,
            application_data, 0, 1, 0, CUR_ORDER));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Number of application records written while checking nonce uniqueness. */
#define TEST_TLS12_NONCE_RECS 4
/* Payload size - above WC_ASYNC_THRESH_AES_GCM for every async backend so an
 * async build actually offloads the record encryption. */
#define TEST_TLS12_NONCE_PAYLOAD 256
/* Drive the record cipher through the software async simulator where the build
 * has one. Non-blocking math livelocks the async re-drive - see
 * test_tls13_pqc_hybrid_async_server() - so those builds run the test on the
 * synchronous path, where it pins the same invariant. */
#if defined(WOLFSSL_ASYNC_CRYPT) && !defined(WC_ECC_NONBLOCK) && \
    !defined(WOLFSSL_SP_NONBLOCK)
    #define TEST_TLS12_NONCE_ASYNC
    /* Handshake attempts, about 1ms apart, so a hardware device has at least
     * 1 second to answer. */
    #define TEST_TLS12_NONCE_HS_RETRIES 1000
    #define TEST_TLS12_NONCE_HS_CAN_RETRY(e) \
        ((e) == 0 || (e) == WC_NO_ERR_TRACE(WC_PENDING_E) || \
         (e) == WOLFSSL_ERROR_WANT_READ || (e) == WOLFSSL_ERROR_WANT_WRITE)
#endif

/*
 * A TLS 1.2 AES-GCM sender must never reuse a nonce under one traffic key
 * (RFC 5288 section 3, NIST SP 800-38D section 8.3). The 8-byte explicit part
 * of the nonce is carried in the clear at the front of each record, so a
 * repeat is directly observable on the wire - and a repeat hands an on-path
 * attacker the GHASH subkey H and with it the ability to forge records.
 *
 * The explicit nonce comes from ssl->encrypt.nonce, which wc_AesGcmEncrypt_ex()
 * fills from its internal counter. That counter used to advance only when the
 * cipher returned a literal 0, so an asynchronous backend - which reports a
 * successful submission with WC_PENDING_E - left it parked and every record
 * went out under the same nonce.
 *
 * Writes several records, then reads the explicit nonces straight out of the
 * memio wire buffer and requires them to be pairwise distinct. Runs in
 * synchronous builds too, where it pins the same invariant end to end.
 */
int test_tls12_aesgcm_record_nonce_unique(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(BUILD_AESGCM) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(HAVE_ECC) && !defined(NO_RSA) && defined(WOLFSSL_AES_128) && \
    !defined(NO_PUBLIC_GCM_SET_IV) && \
    ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || \
     (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)))
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    byte payload[TEST_TLS12_NONCE_PAYLOAD];
    byte readBuf[TEST_TLS12_NONCE_PAYLOAD];
    byte nonces[TEST_TLS12_NONCE_RECS][AESGCM_EXP_IV_SZ];
    int devId = INVALID_DEVID;
    int off = 0;
    int recLen = 0;
    int ret = 0;
    int err = 0;
    int i;
    int j;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(nonces, 0, sizeof(nonces));
    XMEMSET(payload, 0x5a, sizeof(payload));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "ECDHE-RSA-AES128-GCM-SHA256";

#ifdef TEST_TLS12_NONCE_ASYNC
    /* Offload the record cipher so the WC_PENDING_E path is taken. A hardware
     * device returns its devId, so any non-negative value is a good open. */
    ExpectIntGE(wolfAsync_DevOpen(&devId), 0);
#endif

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
#ifdef TEST_TLS12_NONCE_ASYNC
    ExpectIntEQ(wolfSSL_SetDevId(ssl_c, devId), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_s, devId), WOLFSSL_SUCCESS);

    /* QAT adapter is async. So we wait up to a second for operations to
     * complete. */
    for (i = 0; i < TEST_TLS12_NONCE_HS_RETRIES && EXPECT_SUCCESS(); i++) {
        ret = test_memio_do_handshake(ssl_c, ssl_s, 10, NULL);
        if (ret == 0) {
            break;
        }
        err = wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR);
        if (!TEST_TLS12_NONCE_HS_CAN_RETRY(err)) {
            break;
        }
        err = wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR);
        if (!TEST_TLS12_NONCE_HS_CAN_RETRY(err)) {
            break;
        }
        XSLEEP_MS(1);
    }
    err = 0;
    ExpectIntEQ(ret, 0);
#else
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
#endif
    ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c), "ECDHE-RSA-AES128-GCM-SHA256");

    /* Drop the handshake traffic so the buffer holds only application data.
     * The client writes into s_buff - the buffer the server reads from. */
    if (EXPECT_SUCCESS()) {
        test_memio_clear_buffer(&test_ctx, 0);
    }

    for (i = 0; i < TEST_TLS12_NONCE_RECS && EXPECT_SUCCESS(); i++) {
        do {
        #ifdef WOLFSSL_ASYNC_CRYPT
            if (err == WC_NO_ERR_TRACE(WC_PENDING_E)) {
                ret = wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW);
                if (ret < 0)
                    break;
            }
        #endif
            ret = wolfSSL_write(ssl_c, payload, (int)sizeof(payload));
            err = (ret > 0) ? 0 : wolfSSL_get_error(ssl_c, ret);
        } while (err == WC_NO_ERR_TRACE(WC_PENDING_E));
        ExpectIntEQ(ret, (int)sizeof(payload));
    }

    /* Walk the wire buffer record by record and lift the explicit nonce out
     * of each one: [type][version][length][8-byte explicit nonce][...]. */
    for (i = 0; i < TEST_TLS12_NONCE_RECS && EXPECT_SUCCESS(); i++) {
        ExpectIntGE(test_ctx.s_len - off,
            RECORD_HEADER_SZ + AESGCM_EXP_IV_SZ);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(test_ctx.s_buff[off], application_data);
            recLen = (test_ctx.s_buff[off + 3] << 8) |
                      test_ctx.s_buff[off + 4];
            ExpectIntGE(recLen, AESGCM_EXP_IV_SZ);
        }
        if (EXPECT_SUCCESS()) {
            XMEMCPY(nonces[i], test_ctx.s_buff + off + RECORD_HEADER_SZ,
                AESGCM_EXP_IV_SZ);
            off += RECORD_HEADER_SZ + recLen;
        }
    }
    ExpectIntEQ(off, test_ctx.s_len);

    /* No explicit nonce may repeat under this traffic key. */
    for (i = 1; i < TEST_TLS12_NONCE_RECS; i++) {
        for (j = 0; j < i; j++) {
            ExpectIntNE(XMEMCMP(nonces[i], nonces[j], AESGCM_EXP_IV_SZ), 0);
        }
    }

    /* The records are still valid: the peer authenticates and decrypts each. */
    for (i = 0; i < TEST_TLS12_NONCE_RECS && EXPECT_SUCCESS(); i++) {
    #ifdef WOLFSSL_ASYNC_CRYPT
        /* Clear any pending state left by the previous record so the first
         * pass reads rather than polls. */
        err = 0;
    #endif
        do {
        #ifdef WOLFSSL_ASYNC_CRYPT
            if (err == WC_NO_ERR_TRACE(WC_PENDING_E)) {
                ret = wolfSSL_AsyncPoll(ssl_s, WOLF_POLL_FLAG_CHECK_HW);
                if (ret < 0)
                    break;
            }
        #endif
            XMEMSET(readBuf, 0, sizeof(readBuf));
            ret = wolfSSL_read(ssl_s, readBuf, (int)sizeof(readBuf));
            err = (ret > 0) ? 0 : wolfSSL_get_error(ssl_s, ret);
        } while (err == WC_NO_ERR_TRACE(WC_PENDING_E));
        ExpectIntEQ(ret, (int)sizeof(payload));
        ExpectIntEQ(XMEMCMP(readBuf, payload, sizeof(payload)), 0);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#ifdef TEST_TLS12_NONCE_ASYNC
    wolfAsync_DevClose(&devId);
#endif
    (void)devId;
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_PSK) && \
    !defined(NO_DH) && !defined(WOLFSSL_NO_TLS12) && \
    defined(BUILD_TLS_DHE_PSK_WITH_AES_128_GCM_SHA256) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_ECC) && \
    !defined(NO_ECC_SECP) && (MAX_DHKEY_SZ >= 256) && \
    (ECC_MIN_KEY_SZ <= 256) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES))
/* The overflow is about the largest prime the build accepts, so use the
 * parameters that match MAX_DHKEY_SZ rather than pinning 4096 bits. */
#if MAX_DHKEY_SZ >= 512
    #define TEST_DHE_PSK_MAX_DH_FILE "certs/dh4096.pem"
    #define TEST_DHE_PSK_MAX_DH_BITS 4096
#elif MAX_DHKEY_SZ >= 384
    #define TEST_DHE_PSK_MAX_DH_FILE "certs/dh3072.pem"
    #define TEST_DHE_PSK_MAX_DH_BITS 3072
#else
    #define TEST_DHE_PSK_MAX_DH_FILE "certs/dh2048.pem"
    #define TEST_DHE_PSK_MAX_DH_BITS 2048
#endif

static unsigned int test_dhe_psk_max_client_cb(WOLFSSL* ssl, const char* hint,
    char* identity, unsigned int id_max, unsigned char* key,
    unsigned int key_max)
{
    (void)ssl;
    (void)hint;

    if ((id_max < sizeof("Client_identity")) || (key_max < MAX_PSK_KEY_LEN))
        return 0;

    XSTRLCPY(identity, "Client_identity", id_max);
    XMEMSET(key, 0xA5, MAX_PSK_KEY_LEN);

    return MAX_PSK_KEY_LEN;
}

static unsigned int test_dhe_psk_max_server_cb(WOLFSSL* ssl,
    const char* identity, unsigned char* key, unsigned int key_max)
{
    (void)ssl;
    (void)identity;

    if (key_max < MAX_PSK_KEY_LEN)
        return 0;

    XMEMSET(key, 0xA5, MAX_PSK_KEY_LEN);

    return MAX_PSK_KEY_LEN;
}
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static unsigned int test_dhe_psk_invalid_key_cb(WOLFSSL* ssl, const char* hint,
    char* id, unsigned int id_max, unsigned char* key, unsigned int key_max)
{
    const int* oversized = (const int*)wolfSSL_get_psk_callback_ctx(ssl);
    (void)hint;
    (void)id;
    (void)id_max;
    (void)key;
    return oversized != NULL && *oversized ? key_max + 1 : 0;
}
#endif

#endif

/* A DHE-PSK exchange fills the pre-master secret buffer with a two byte
 * length, the DH shared secret, another two byte length and the PSK. With the
 * largest DH parameters the build accepts and a maximum length PSK that is
 * more than ENCRYPT_LEN, which the buffer used to be sized with, so the last
 * two bytes of the key landed outside it.
 *
 * The client asks for a named group that is not FFDHE so that the server keeps
 * the 4096 bit parameters it was given rather than negotiating a smaller
 * group.
 */
int test_dhe_psk_max_premaster(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_PSK) && \
    !defined(NO_DH) && !defined(WOLFSSL_NO_TLS12) && \
    defined(BUILD_TLS_DHE_PSK_WITH_AES_128_GCM_SHA256) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_ECC) && \
    !defined(NO_ECC_SECP) && (MAX_DHKEY_SZ >= 256) && \
    (ECC_MIN_KEY_SZ <= 256) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int groups[1] = { WOLFSSL_ECC_SECP256R1 };
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    int oversized;
#endif

    /* Both lengths, the largest secret the peer can pick and the longest key
     * have to fit. */
    ExpectTrue(MAX_PREMASTER_SZ >=
        OPAQUE16_LEN + MAX_DHKEY_SZ + OPAQUE16_LEN + MAX_PSK_KEY_LEN);
    /* The exchange this test drives has to fit as well. */
    ExpectTrue(MAX_PREMASTER_SZ >= OPAQUE16_LEN +
        (TEST_DHE_PSK_MAX_DH_BITS / 8) + OPAQUE16_LEN + MAX_PSK_KEY_LEN);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "DHE-PSK-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, "DHE-PSK-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
        wolfSSL_set_psk_client_callback(ssl_c, test_dhe_psk_max_client_cb);
        wolfSSL_set_psk_server_callback(ssl_s, test_dhe_psk_max_server_cb);
    }
    ExpectIntEQ(wolfSSL_SetTmpDH_file(ssl_s, TEST_DHE_PSK_MAX_DH_FILE,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* The peer picked the parameters that make the secret its largest. */
    ExpectIntEQ(wolfSSL_GetDhKey_Sz(ssl_c), TEST_DHE_PSK_MAX_DH_BITS);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    for (oversized = 0; oversized <= 1 && EXPECT_SUCCESS(); oversized++) {
        ctx_c = ctx_s = NULL;
        ssl_c = ssl_s = NULL;
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "DHE-PSK-AES128-GCM-SHA256"),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, "DHE-PSK-AES128-GCM-SHA256"),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_psk_callback_ctx(ssl_c, &oversized),
            WOLFSSL_SUCCESS);
        if (EXPECT_SUCCESS()) {
            wolfSSL_set_psk_client_callback(ssl_c, test_dhe_psk_invalid_key_cb);
            wolfSSL_set_psk_server_callback(ssl_s, test_dhe_psk_max_server_cb);
        }
        ExpectIntEQ(wolfSSL_SetTmpDH_file(ssl_s, TEST_DHE_PSK_MAX_DH_FILE,
            WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
            WC_NO_ERR_TRACE(PSK_KEY_ERROR));
        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
#endif
    return EXPECT_RESULT();
}

#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ECC) && \
    defined(WOLF_PRIVATE_KEY_ID) && defined(WOLF_CRYPTO_CB) && \
    !defined(NO_CHECK_PRIVATE_KEY) && !defined(WOLFSSL_BLIND_PRIVATE_KEY) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM)
    #if defined(HAVE_ED25519) && defined(HAVE_ED25519_SIGN) && \
        defined(HAVE_ED25519_VERIFY) && defined(HAVE_ED25519_KEY_IMPORT) && \
        defined(ED25519_MAX_ID_LEN)
        #define TEST_TLS12_ED25519_DEV_KEY
    #endif
    #if defined(HAVE_ED448) && defined(HAVE_ED448_SIGN) && \
        defined(HAVE_ED448_VERIFY) && defined(HAVE_ED448_KEY_IMPORT) && \
        defined(ED448_MAX_ID_LEN)
        #define TEST_TLS12_ED448_DEV_KEY
    #endif
#endif

#if defined(TEST_TLS12_ED25519_DEV_KEY) || defined(TEST_TLS12_ED448_DEV_KEY)
#define TEST_TLS12_ED_DEV_DEVID 0x45444b59

static const char testTls12EdDevKeyLabel[] = "ed-device-key";

typedef struct TestTls12EdDevCtx {
#ifdef TEST_TLS12_ED25519_DEV_KEY
    ed25519_key ed25519;
#endif
#ifdef TEST_TLS12_ED448_DEV_KEY
    ed448_key ed448;
#endif
    int signs;
    int checks;
} TestTls12EdDevCtx;

/* Device holding the server private key: signs with it and checks it against
 * the public key it is handed. */
static int test_tls12_ed_dev_cb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    TestTls12EdDevCtx* dev = (TestTls12EdDevCtx*)ctx;
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    (void)devIdArg;

    if (info->algo_type != WC_ALGO_TYPE_PK) {
        return ret;
    }
#ifdef TEST_TLS12_ED25519_DEV_KEY
    if (info->pk.type == WC_PK_TYPE_ED25519_SIGN) {
        ret = wc_ed25519_sign_msg_ex(info->pk.ed25519sign.in,
            info->pk.ed25519sign.inLen, info->pk.ed25519sign.out,
            info->pk.ed25519sign.outLen, &dev->ed25519,
            info->pk.ed25519sign.type, info->pk.ed25519sign.context,
            info->pk.ed25519sign.contextLen);
        dev->signs++;
    }
    else if (info->pk.type == WC_PK_TYPE_ED25519_CHECK_KEY) {
        ret = 0;
        if ((info->pk.ed25519checkkey.pubKeySz != ED25519_PUB_KEY_SIZE) ||
                (XMEMCMP(info->pk.ed25519checkkey.pubKey, dev->ed25519.p,
                    ED25519_PUB_KEY_SIZE) != 0)) {
            ret = PUBLIC_KEY_E;
        }
        dev->checks++;
    }
#endif
#ifdef TEST_TLS12_ED448_DEV_KEY
    if (info->pk.type == WC_PK_TYPE_ED448) {
        ret = wc_ed448_sign_msg_ex(info->pk.ed448sign.in,
            info->pk.ed448sign.inLen, info->pk.ed448sign.out,
            info->pk.ed448sign.outLen, &dev->ed448, info->pk.ed448sign.type,
            info->pk.ed448sign.context, info->pk.ed448sign.contextLen);
        dev->signs++;
    }
    else if (info->pk.type == WC_PK_TYPE_ED448_CHECK_KEY) {
        ret = 0;
        if ((info->pk.ed448checkkey.pubKeySz != ED448_PUB_KEY_SIZE) ||
                (XMEMCMP(info->pk.ed448checkkey.pubKey, dev->ed448.p,
                    ED448_PUB_KEY_SIZE) != 0)) {
            ret = PUBLIC_KEY_E;
        }
        dev->checks++;
    }
#endif

    return ret;
}

/* TLS 1.2 server key exchange signed by a device key named by its label. */
static int test_tls12_ed_dev_key_round(TestTls12EdDevCtx* dev,
    const char* caFile, const char* certFile)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_TLS12_ED_DEV_DEVID,
        test_tls12_ed_dev_cb, dev), 0);

    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_2_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_file(ctx_s, certFile),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Label(ctx_s, testTls12EdDevKeyLabel,
        TEST_TLS12_ED_DEV_DEVID), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_check_private_key(ctx_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(dev->checks, 1);
    if (EXPECT_SUCCESS()) {
        wolfSSL_SetIORecv(ctx_s, test_memio_read_cb);
        wolfSSL_SetIOSend(ctx_s, test_memio_write_cb);
    }

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caFile, NULL),
        WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
        wolfSSL_SetIORecv(ctx_c, test_memio_read_cb);
        wolfSSL_SetIOSend(ctx_c, test_memio_write_cb);
    }

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        NULL, NULL), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    ExpectIntGE(dev->signs, 1);
    /* The handshake does not check the pair again. */
    ExpectIntEQ(dev->checks, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wc_CryptoCb_UnRegisterDevice(TEST_TLS12_ED_DEV_DEVID);

    return EXPECT_RESULT();
}
#endif /* TEST_TLS12_ED25519_DEV_KEY || TEST_TLS12_ED448_DEV_KEY */

int test_tls12_ed25519_dev_private_key(void)
{
    EXPECT_DECLS;
#ifdef TEST_TLS12_ED25519_DEV_KEY
    TestTls12EdDevCtx dev;
    byte* der = NULL;
    size_t derSz = 0;
    word32 idx = 0;

    XMEMSET(&dev, 0, sizeof(dev));
    ExpectIntEQ(wc_ed25519_init(&dev.ed25519), 0);
    ExpectIntEQ(load_file("./certs/ed25519/server-ed25519-priv.der", &der,
        &derSz), 0);
    ExpectIntEQ(wc_Ed25519PrivateKeyDecode(der, &idx, &dev.ed25519,
        (word32)derSz), 0);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    der = NULL;
    idx = 0;
    ExpectIntEQ(load_file("./certs/ed25519/server-ed25519-key.der", &der,
        &derSz), 0);
    ExpectIntEQ(wc_Ed25519PublicKeyDecode(der, &idx, &dev.ed25519,
        (word32)derSz), 0);

    ExpectIntEQ(test_tls12_ed_dev_key_round(&dev, caEdCertFile, edCertFile),
        TEST_SUCCESS);

    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_ed25519_free(&dev.ed25519);
#endif
    return EXPECT_RESULT();
}

int test_tls12_ed448_dev_private_key(void)
{
    EXPECT_DECLS;
#ifdef TEST_TLS12_ED448_DEV_KEY
    TestTls12EdDevCtx dev;
    byte* der = NULL;
    size_t derSz = 0;
    word32 idx = 0;

    XMEMSET(&dev, 0, sizeof(dev));
    ExpectIntEQ(wc_ed448_init(&dev.ed448), 0);
    ExpectIntEQ(load_file("./certs/ed448/server-ed448-priv.der", &der,
        &derSz), 0);
    ExpectIntEQ(wc_Ed448PrivateKeyDecode(der, &idx, &dev.ed448,
        (word32)derSz), 0);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    der = NULL;
    idx = 0;
    ExpectIntEQ(load_file("./certs/ed448/server-ed448-key.der", &der,
        &derSz), 0);
    ExpectIntEQ(wc_Ed448PublicKeyDecode(der, &idx, &dev.ed448,
        (word32)derSz), 0);

    ExpectIntEQ(test_tls12_ed_dev_key_round(&dev, caEd448CertFile,
        ed448CertFile), TEST_SUCCESS);

    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_ed448_free(&dev.ed448);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_CHAIN_VERIFY_CB) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
#define HAVE_CHAIN_VERIFY_CB_TESTS
#endif

#ifdef HAVE_CHAIN_VERIFY_CB_TESTS

/* State shared with the chain verify callbacks below. */
typedef struct test_chain_verify_cb_ctx {
    int  calls;       /* how many times the callback ran */
    int  deferrals;   /* how many times to answer CHAIN_VERIFY_WANT_E first */
    int  reject;      /* non-zero to reject the chain */
    int  rejectRet;   /* value to reject with, 0 for the default -1 */
    int  certsSeen;   /* certsSz of the last call */
    int  leafMatched; /* certs[0] matched the expected leaf DER */
    /* A copy of the expected leaf: the peer may unload its own certificate
     * buffer once its side of the handshake completes, which in TLS 1.3 is
     * before the server has processed it. */
    unsigned char leafDer[2048];
    unsigned int  leafDerSz;
} test_chain_verify_cb_ctx;

/* Remember the certificate the peer will present as certs[0]. */
static int test_chain_verify_cb_set_leaf(test_chain_verify_cb_ctx* cbCtx,
    const DerBuffer* cert)
{
    if ((cert == NULL) || (cert->length > sizeof(cbCtx->leafDer)))
        return -1;
    XMEMCPY(cbCtx->leafDer, cert->buffer, cert->length);
    cbCtx->leafDerSz = cert->length;
    return 0;
}

static int test_chain_verify_cb(WOLFSSL* ssl, const WOLFSSL_BUFFER_INFO* certs,
    int certsSz, void* ctx)
{
    test_chain_verify_cb_ctx* cbCtx = (test_chain_verify_cb_ctx*)ctx;

    (void)ssl;

    cbCtx->calls++;
    cbCtx->certsSeen = certsSz;

    if ((certsSz > 0) && (cbCtx->leafDerSz > 0) &&
            (certs[0].length == cbCtx->leafDerSz) &&
            (XMEMCMP(certs[0].buffer, cbCtx->leafDer, cbCtx->leafDerSz) == 0)) {
        cbCtx->leafMatched = 1;
    }

    if (cbCtx->calls <= cbCtx->deferrals)
        return WC_NO_ERR_TRACE(CHAIN_VERIFY_WANT_E);
    if (cbCtx->reject)
        return (cbCtx->rejectRet != 0) ? cbCtx->rejectRet : -1;

    return 0;
}

/* F5: the ordinary verify callback must not run while the chain verify
 * callback owns the verdict. This one rejects, so being called at all fails
 * the handshake as well as showing up in the count. */
static int test_chain_verify_cb_verify_calls;

static int test_chain_verify_cb_verify(int preverify,
    WOLFSSL_X509_STORE_CTX* store)
{
    (void)preverify;
    (void)store;
    test_chain_verify_cb_verify_calls++;
    return 0;
}

/* Which end of the connection verifies with the callback. */
#define TEST_CVC_CLIENT 0
#define TEST_CVC_SERVER 1

/* Set up a handshake that the verifying end cannot complete on its own.
 * Client side: the client's CA store is emptied, so verifying the server's
 * certificate fails with ASN_NO_SIGNER_E. Server side: the client presents a
 * certificate the server has no CA for, and the server insists on one.
 * Installing the chain verify callback on that end is then the only thing
 * that can make the handshake succeed. Leaves the objects allocated so the
 * caller can inspect them. Pass cbCtx as NULL to install no callback
 * (negative control). */
static int test_chain_verify_cb_run(test_chain_verify_cb_ctx* cbCtx, int side,
    method_provider client_method, method_provider server_method,
    WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c, WOLFSSL** ssl_s,
    struct test_memio_ctx* test_ctx)
{
    EXPECT_DECLS;
    WOLFSSL* verifier = NULL;
    WOLFSSL* peer = NULL;
    /* Only when the chain verify callback is installed: the negative control
     * relies on wolfSSL's own verification failing. */
    VerifyCallback verifyCb = (cbCtx != NULL) ? test_chain_verify_cb_verify
                                              : NULL;

    test_chain_verify_cb_verify_calls = 0;
    XMEMSET(test_ctx, 0, sizeof(*test_ctx));
    ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
        client_method, server_method), 0);

    if (side == TEST_CVC_CLIENT) {
        ExpectIntEQ(wolfSSL_CTX_UnloadCAs(*ctx_c), WOLFSSL_SUCCESS);
        /* explicit, since OPENSSL_COMPATIBLE_DEFAULTS turns verification off
         * on clients by default */
        wolfSSL_set_verify(*ssl_c, WOLFSSL_VERIFY_PEER, verifyCb);
        verifier = *ssl_c;
        peer = *ssl_s;
    }
    else {
        ExpectIntEQ(wolfSSL_use_certificate_file(*ssl_c, cliCertFile,
            WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_PrivateKey_file(*ssl_c, cliKeyFile,
            WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
        wolfSSL_set_verify(*ssl_s,
            WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT,
            verifyCb);
        verifier = *ssl_s;
        peer = *ssl_c;
    }

    if (EXPECT_SUCCESS() && (cbCtx != NULL)) {
        if (side == TEST_CVC_CLIENT) {
            /* context-level callback, object-level user context */
            ExpectIntEQ(wolfSSL_CTX_SetChainVerifyCb(*ctx_c,
                test_chain_verify_cb), WOLFSSL_SUCCESS);
            wolfSSL_SetChainVerifyCtx(verifier, cbCtx);
        }
        else {
            /* object-level callback, context-level user context */
            ExpectIntEQ(wolfSSL_SetChainVerifyCb(verifier,
                test_chain_verify_cb), WOLFSSL_SUCCESS);
            wolfSSL_CTX_SetChainVerifyCtx(*ctx_s, cbCtx);
        }
        ExpectPtrEq(wolfSSL_GetChainVerifyCtx(verifier), cbCtx);

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
        /* Seed a stale result, so the callback's verdict has to replace it
         * rather than being reported as this earlier failure. */
        wolfSSL_set_verify_result(verifier,
            WOLFSSL_X509_V_ERR_CERT_HAS_EXPIRED);
#endif

        /* certs[0] must be the peer's own certificate. */
        ExpectIntEQ(test_chain_verify_cb_set_leaf(cbCtx,
            peer->buffers.certificate), 0);
    }

    return EXPECT_RESULT();
}

static void test_chain_verify_cb_free(WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s,
    WOLFSSL** ssl_c, WOLFSSL** ssl_s)
{
    wolfSSL_free(*ssl_c);
    wolfSSL_free(*ssl_s);
    wolfSSL_CTX_free(*ctx_c);
    wolfSSL_CTX_free(*ctx_s);
    *ssl_c = NULL;
    *ssl_s = NULL;
    *ctx_c = NULL;
    *ctx_s = NULL;
}

/* Negative control first, then the callback accepting after the given number
 * of deferrals. */
static int test_chain_verify_cb_accept(int side, int deferrals,
    method_provider client_method, method_provider server_method)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    test_chain_verify_cb_ctx cbCtx;
    int err;

    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    cbCtx.deferrals = deferrals;

    /* Negative control: without the callback this same setup must fail, so the
     * success below can only come from the callback replacing verification. */
    ExpectIntEQ(test_chain_verify_cb_run(NULL, side, client_method,
        server_method, &ctx_c, &ctx_s, &ssl_c, &ssl_s, &test_ctx),
        TEST_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), -1);
    /* The client certificate is self-signed, which some builds report as
     * such rather than as having no signer. */
    err = wolfSSL_get_error((side == TEST_CVC_CLIENT) ? ssl_c : ssl_s,
        WOLFSSL_FATAL_ERROR);
    ExpectTrue((err == WC_NO_ERR_TRACE(ASN_NO_SIGNER_E)) ||
               (err == WC_NO_ERR_TRACE(ASN_SELF_SIGNED_E)));
    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);

    ExpectIntEQ(test_chain_verify_cb_run(&cbCtx, side, client_method,
        server_method, &ctx_c, &ctx_s, &ssl_c, &ssl_s, &test_ctx),
        TEST_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Deferred the requested number of times, then accepted, every call
     * seeing the same chain. */
    ExpectIntEQ(cbCtx.calls, deferrals + 1);
    ExpectIntGT(cbCtx.certsSeen, 0);
    ExpectIntEQ(cbCtx.leafMatched, 1);

    /* The callback replaces wolfSSL's decision entirely, so the verify
     * callback set with wolfSSL_set_verify() is never consulted. */
    ExpectIntEQ(test_chain_verify_cb_verify_calls, 0);
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    /* Accepting reports success even though wolfSSL verified nothing: this
     * records the callback's verdict, not a check wolfSSL made. */
    ExpectIntEQ(wolfSSL_get_verify_result(
        (side == TEST_CVC_CLIENT) ? ssl_c : ssl_s), WOLFSSL_X509_V_OK);
#endif

    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);
    return EXPECT_RESULT();
}

#if !defined(WOLFSSL_NO_TLS12) || defined(HAVE_CERTIFICATE_STATUS_REQUEST)
/* The verifying end fails before the callback is consulted, with the given
 * error, and the callback is never called. */
static int test_chain_verify_cb_expect_fail(test_chain_verify_cb_ctx* cbCtx,
    WOLFSSL* verifier, WOLFSSL* ssl_c, WOLFSSL* ssl_s, int err)
{
    EXPECT_DECLS;

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), -1);
    ExpectIntEQ(wolfSSL_get_error(verifier, WOLFSSL_FATAL_ERROR), err);
    ExpectIntEQ(cbCtx->calls, 0);

    return EXPECT_RESULT();
}
#endif

#endif /* HAVE_CHAIN_VERIFY_CB_TESTS */

int test_tls12_chain_verify_cb(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && !defined(WOLFSSL_NO_TLS12)
    ExpectIntEQ(test_chain_verify_cb_accept(TEST_CVC_CLIENT, 0,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_tls12_chain_verify_cb_server(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    /* Client authentication: the server verifies, deferring twice. */
    ExpectIntEQ(test_chain_verify_cb_accept(TEST_CVC_SERVER, 2,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_tls13_chain_verify_cb_defer(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && defined(WOLFSSL_TLS13)
    ExpectIntEQ(test_chain_verify_cb_accept(TEST_CVC_CLIENT, 3,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_tls13_chain_verify_cb_server(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && defined(WOLFSSL_TLS13)
    ExpectIntEQ(test_chain_verify_cb_accept(TEST_CVC_SERVER, 2,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_tls13_chain_verify_cb_reject(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && defined(WOLFSSL_TLS13)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    test_chain_verify_cb_ctx cbCtx;
    WOLFSSL_ALERT_HISTORY h;
#ifndef WOLFSSL_ASYNC_CRYPT
    int sLen = 0;
#endif

    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    XMEMSET(&h, 0, sizeof(h));
    cbCtx.deferrals = 1;
    cbCtx.reject = 1;

    ExpectIntEQ(test_chain_verify_cb_run(&cbCtx, TEST_CVC_CLIENT,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method,
        &ctx_c, &ctx_s, &ssl_c, &ssl_s, &test_ctx), TEST_SUCCESS);

#ifndef WOLFSSL_ASYNC_CRYPT
    /* Shutting down while the verdict is deferred leaves the handshake in
     * flight: nothing is sent and the suspend error is kept. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_WANT_E));
    ExpectIntEQ(cbCtx.calls, 1);
    sLen = test_ctx.s_len;
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(test_ctx.s_len, sLen);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_WANT_E));
#endif

    /* Handshake must fail, and only after the deferral was honoured. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), -1);
    ExpectIntEQ(cbCtx.calls, 2);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_CB_E));

    /* A single generic certificate alert is sent - the callback's reason is
     * never leaked to the peer. */
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_tx.level, alert_fatal);
    ExpectIntEQ(h.last_tx.code, bad_certificate);
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    ExpectIntEQ(wolfSSL_get_verify_result(ssl_c),
        WOLFSSL_X509_V_ERR_CERT_REJECTED);
#endif

    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_tls13_chain_verify_cb_success_rejects(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && defined(WOLFSSL_TLS13)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    test_chain_verify_cb_ctx cbCtx;

    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    cbCtx.reject = 1;
    /* Every other wolfSSL verify callback accepts with WOLFSSL_SUCCESS. This
     * one accepts on 0 only, so 1 has to reject. */
    cbCtx.rejectRet = WOLFSSL_SUCCESS;

    ExpectIntEQ(test_chain_verify_cb_run(&cbCtx, TEST_CVC_CLIENT,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method,
        &ctx_c, &ctx_s, &ssl_c, &ssl_s, &test_ctx), TEST_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), -1);
    ExpectIntEQ(cbCtx.calls, 1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_CB_E));

    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_tls12_chain_verify_cb_bad_der(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    test_chain_verify_cb_ctx cbCtx;

    XMEMSET(&cbCtx, 0, sizeof(cbCtx));

    ExpectIntEQ(test_chain_verify_cb_run(&cbCtx, TEST_CVC_CLIENT,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method,
        &ctx_c, &ctx_s, &ssl_c, &ssl_s, &test_ctx), TEST_SUCCESS);

    /* Break the length of the leaf's outer SEQUENCE. The Certificate message
     * still frames correctly, but the certificate no longer decodes. */
    ExpectNotNull(ssl_s->buffers.certificate);
    ExpectIntGT(ssl_s->buffers.certificate->length, 4);
    if (EXPECT_SUCCESS()) {
        ssl_s->buffers.certificate->buffer[2] = 0xFF;
        ssl_s->buffers.certificate->buffer[3] = 0xFF;
    }

    /* wolfSSL rejects it on its own - the callback is never consulted. */
    ExpectIntEQ(test_chain_verify_cb_expect_fail(&cbCtx, ssl_c, ssl_c, ssl_s,
        WC_NO_ERR_TRACE(ASN_PARSE_E)), TEST_SUCCESS);

    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_tls12_chain_verify_cb_bad_chain(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    test_chain_verify_cb_ctx cbCtx;

    /* First with the chain intact: the callback sees both the server's
     * certificate and the issuer it sends along. */
    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    ExpectIntEQ(test_chain_verify_cb_run(&cbCtx, TEST_CVC_CLIENT,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method,
        &ctx_c, &ctx_s, &ssl_c, &ssl_s, &test_ctx), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_use_certificate_chain_file(ssl_s, svrCertFile),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_chain_verify_cb_set_leaf(&cbCtx,
        ssl_s->buffers.certificate), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(cbCtx.calls, 1);
    ExpectIntEQ(cbCtx.certsSeen, 2);
    ExpectIntEQ(cbCtx.leafMatched, 1);
    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);

    /* Now break the issuer's outer SEQUENCE length. A chain entry is a 3-byte
     * length followed by the DER, so the message still frames. */
    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    ExpectIntEQ(test_chain_verify_cb_run(&cbCtx, TEST_CVC_CLIENT,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method,
        &ctx_c, &ctx_s, &ssl_c, &ssl_s, &test_ctx), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_use_certificate_chain_file(ssl_s, svrCertFile),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ssl_s->buffers.certChain);
    ExpectIntGT(ssl_s->buffers.certChain->length, OPAQUE24_LEN + 4);
    if (EXPECT_SUCCESS()) {
        ssl_s->buffers.certChain->buffer[OPAQUE24_LEN + 2] = 0xFF;
        ssl_s->buffers.certChain->buffer[OPAQUE24_LEN + 3] = 0xFF;
    }

    ExpectIntEQ(test_chain_verify_cb_expect_fail(&cbCtx, ssl_c, ssl_c, ssl_s,
        WC_NO_ERR_TRACE(ASN_PARSE_E)), TEST_SUCCESS);

    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_tls13_chain_verify_cb_postauth(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    test_chain_verify_cb_ctx cbCtx;
    char buf[8];
#ifdef HAVE_WRITE_DUP
    WOLFSSL* ssl_w = NULL;
#endif

    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    cbCtx.deferrals = 2;

    /* Client: has a certificate and allows post-handshake authentication.
     * The certificate is loaded on the context: without OPENSSL_EXTRA a
     * certificate loaded on the SSL object is unloaded when the handshake
     * completes, and the post-handshake Certificate would be empty. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_c, cliCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_c, cliKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_allow_post_handshake_auth(ssl_c), 0);

    /* Server: no CA for the client, the callback verifies instead, and only
     * after the handshake. Message grouping (on by default with
     * OPENSSL_COMPATIBLE_DEFAULTS) would hold the CertificateRequest back in
     * the output buffer. */
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_POST_HANDSHAKE, NULL);
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetChainVerifyCb(ssl_s, test_chain_verify_cb),
        WOLFSSL_SUCCESS);
    wolfSSL_SetChainVerifyCtx(ssl_s, &cbCtx);
    ExpectIntEQ(test_chain_verify_cb_set_leaf(&cbCtx,
        ssl_c->buffers.certificate), 0);

    /* No certificate during the handshake, so no callback yet. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(cbCtx.calls, 0);

    /* The server asks; the client answers with its certificate from inside
     * wolfSSL_read(). */
    ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* The certificate arrives inside wolfSSL_read(); the callback defers. */
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_WANT_E));
    ExpectIntEQ(cbCtx.calls, 1);

    /* Only wolfSSL_read() resumes it: a write is refused, and the callback
     * is not asked. */
    ExpectIntEQ(wolfSSL_write(ssl_s, "hi", 2), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_WANT_E));
    ExpectIntEQ(cbCtx.calls, 1);

    /* wolfSSL_accept() meanwhile must leave the suspended message alone. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);

#ifdef HAVE_WRITE_DUP
    ExpectNotNull(ssl_w = wolfSSL_write_dup(ssl_s));
#endif

    /* Reading again asks the callback again: still deferred. */
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_WANT_E));
    ExpectIntEQ(cbCtx.calls, 2);

#ifdef HAVE_WRITE_DUP
    /* The deferral is not a read error handed to the write duplicate. */
    ExpectIntEQ(wolfSSL_write(ssl_w, "hi", 2), 2);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), 2);
#endif

    /* Accepted; CertificateVerify and Finished follow, then nothing to read. */
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(cbCtx.calls, 3);
    ExpectIntEQ(cbCtx.certsSeen, 1);
    ExpectIntEQ(cbCtx.leafMatched, 1);

    /* The connection is intact: application data flows. */
    ExpectIntEQ(wolfSSL_write(ssl_c, "hi", 2), 2);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), 2);

#ifdef HAVE_WRITE_DUP
    wolfSSL_free(ssl_w);
#endif
    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_chain_verify_cb_min_key(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && !defined(NO_RSA) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_TLS13))
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    test_chain_verify_cb_ctx cbCtx;
    WOLFSSL_ALERT_HISTORY h;
#ifndef WOLFSSL_NO_TLS12
    method_provider client_method = wolfTLSv1_2_client_method;
    method_provider server_method = wolfTLSv1_2_server_method;
#else
    method_provider client_method = wolfTLSv1_3_client_method;
    method_provider server_method = wolfTLSv1_3_server_method;
#endif

    XMEMSET(&h, 0, sizeof(h));

    /* The callback accepts, but the handshake uses the server's key directly,
     * so the minimum key size still applies - even with verification turned
     * off, which is not the callback's concern. */
    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    ExpectIntEQ(test_chain_verify_cb_run(&cbCtx, TEST_CVC_CLIENT,
        client_method, server_method, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        &test_ctx), TEST_SUCCESS);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(wolfSSL_SetMinRsaKey_Sz(ssl_c, 4096), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(RSA_KEY_SIZE_E));
    ExpectIntEQ(cbCtx.calls, 1);
    /* The peer is told why the connection ends. */
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_tx.level, alert_fatal);
    ExpectIntEQ(h.last_tx.code, bad_certificate);

    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_chain_verify_cb_dtls(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    test_chain_verify_cb_ctx cbCtx;

    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_UnloadCAs(ctx_c), WOLFSSL_SUCCESS);

    /* DTLS is not supported with the callback: the setters refuse it. */
    ExpectIntEQ(wolfSSL_CTX_SetChainVerifyCb(ctx_c, test_chain_verify_cb),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E));
    ExpectIntEQ(wolfSSL_SetChainVerifyCb(ssl_c, test_chain_verify_cb),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E));
    ExpectNull(wolfSSL_GetChainVerifyCtx(ssl_c));

    /* A callback that got in regardless fails the handshake before it is
     * consulted. */
    if (EXPECT_SUCCESS()) {
        ssl_c->chainVerifyCb  = test_chain_verify_cb;
        ssl_c->chainVerifyCtx = &cbCtx;
    }
    ExpectIntEQ(test_chain_verify_cb_expect_fail(&cbCtx, ssl_c, ssl_c, ssl_s,
        WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E)), TEST_SUCCESS);

    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_chain_verify_cb_stapling(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CHAIN_VERIFY_CB_TESTS) && \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_TLS13))
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    test_chain_verify_cb_ctx cbCtx;
#ifndef WOLFSSL_NO_TLS12
    method_provider client_method = wolfTLSv1_2_client_method;
    method_provider server_method = wolfTLSv1_2_server_method;
#else
    method_provider client_method = wolfTLSv1_3_client_method;
    method_provider server_method = wolfTLSv1_3_server_method;
#endif

    /* Stapling requested before the callback: the setters refuse it, on the
     * object and on the context. The server side is not affected, since a
     * server's stapling is about its own certificate. */
    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    ExpectIntEQ(test_chain_verify_cb_run(NULL, TEST_CVC_CLIENT,
        client_method, server_method, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        &test_ctx), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_UseOCSPStapling(ssl_c, WOLFSSL_CSR_OCSP, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetChainVerifyCb(ssl_c, test_chain_verify_cb),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E));
    ExpectIntEQ(wolfSSL_CTX_UseOCSPStapling(ctx_c, WOLFSSL_CSR_OCSP, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_SetChainVerifyCb(ctx_c, test_chain_verify_cb),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E));
    ExpectIntEQ(wolfSSL_CTX_SetChainVerifyCb(ctx_s, test_chain_verify_cb),
        WOLFSSL_SUCCESS);
    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);

    /* Stapling requested after the callback: the handshake fails before the
     * callback is consulted, whether or not the server staples. */
    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    ExpectIntEQ(test_chain_verify_cb_run(&cbCtx, TEST_CVC_CLIENT,
        client_method, server_method, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        &test_ctx), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_UseOCSPStapling(ssl_c, WOLFSSL_CSR_OCSP, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_chain_verify_cb_expect_fail(&cbCtx, ssl_c, ssl_c, ssl_s,
        WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E)), TEST_SUCCESS);
    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);

#ifdef HAVE_OCSP
    /* So is must-staple on its own, both ways round. */
    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    ExpectIntEQ(test_chain_verify_cb_run(NULL, TEST_CVC_CLIENT,
        client_method, server_method, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        &test_ctx), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_EnableOCSPMustStaple(ctx_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_SetChainVerifyCb(ctx_c, test_chain_verify_cb),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E));
    ExpectIntEQ(wolfSSL_SetChainVerifyCb(ssl_c, test_chain_verify_cb),
        WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E));
    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);

    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    ExpectIntEQ(test_chain_verify_cb_run(&cbCtx, TEST_CVC_CLIENT,
        client_method, server_method, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        &test_ctx), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_EnableOCSPMustStaple(ctx_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_chain_verify_cb_expect_fail(&cbCtx, ssl_c, ssl_c, ssl_s,
        WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E)), TEST_SUCCESS);
    test_chain_verify_cb_free(&ctx_c, &ctx_s, &ssl_c, &ssl_s);
#endif
#endif
    return EXPECT_RESULT();
}
#if !defined(NO_PSK) && !defined(NO_CERTS) && !defined(NO_DH)
/* Decision-coverage driver for the internal SetSSL_CTX() (src/internal.c).
 * SetSSL_CTX() runs on every wolfSSL_new() and wolfSSL_write_dup() and on
 * explicit context switches; the guards below are reached through those
 * entry points plus direct calls with crafted state. */
int test_internal_SetSSL_CTX_DecisionCoverage(void)
{
    EXPECT_DECLS;
    /* Refs WOLFSSL_LOCAL SetSSL_CTX(), hidden from the .so - shared builds
     * compile this out; WOLFSSL_TEST_STATIC_BUILD is set for static-only
     * builds (configure) and by the MC/DC variant. */
#if defined(WOLFSSL_TEST_STATIC_BUILD) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_DH) && !defined(NO_FILESYSTEM)
    WOLFSSL_CTX *ctx = NULL;
    WOLFSSL_CTX *ctxHint = NULL;
    WOLFSSL *ssl = NULL;

    ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    ExpectNotNull(ctx);

    /* 7864: !ssl || !ctx */
    ExpectIntEQ(SetSSL_CTX(NULL, ctx, 0), BAD_FUNC_ARG); /* cond0 T, cond1 F */
    ssl = wolfSSL_new(ctx);
    ExpectNotNull(ssl);
    ExpectIntEQ(SetSSL_CTX(ssl, NULL, 0), BAD_FUNC_ARG); /* cond0 F, cond1 T */
    ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS); /* both F */

    /* 7870: ctx->server_hint[0] && ssl->arrays == NULL && !writeDup.
     * ssl->arrays is allocated by ReinitSSL() before SetSSL_CTX() in the
     * wolfSSL_new() path, so the guard's arrays-NULL half is only reached
     * on the writeDup path; a zeroed WOLFSSL stands in for that state.
     * With writeDup 1 the body never touches ssl->arrays. */
    ctxHint = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    ExpectNotNull(ctxHint);
    /* The guard (7870) tests only server_hint[0]; a single store keeps the
     * state minimal and stays clear of strncpy range analysis on the
     * macro-sized member. */
    if (EXPECT_SUCCESS())
        ctxHint->server_hint[0] = 'h';
    {
        WOLFSSL *raw = (WOLFSSL *)XMALLOC(sizeof(WOLFSSL), NULL,
                DYNAMIC_TYPE_SSL);
        ExpectNotNull(raw);
        XMEMSET(raw, 0, sizeof(WOLFSSL));
        /* all T: hint set + arrays NULL + writeDup 0 -> rejected */
        ExpectIntEQ(SetSSL_CTX(raw, ctxHint, 0), BAD_FUNC_ARG);
        /* cond0 F: hint unset, same state -> accepted */
        XMEMSET(raw, 0, sizeof(WOLFSSL));
        ExpectIntEQ(SetSSL_CTX(raw, ctx, 0), WOLFSSL_SUCCESS);
        /* This raw object bypasses wolfSSL_free(), so release the context
         * reference SetSSL_CTX acquired before clearing its fields. */
        wolfSSL_CTX_free(raw->ctx);
#ifdef WOLFSSL_HAPROXY
        wolfSSL_CTX_free(raw->initial_ctx);
#endif
        /* cond2 F: writeDup 1 skips the guard */
        XMEMSET(raw, 0, sizeof(WOLFSSL));
        ExpectIntEQ(SetSSL_CTX(raw, ctxHint, 1), WOLFSSL_SUCCESS);
        wolfSSL_CTX_free(raw->ctx);
#ifdef WOLFSSL_HAPROXY
        wolfSSL_CTX_free(raw->initial_ctx);
#endif
        XFREE(raw, NULL, DYNAMIC_TYPE_SSL);
        /* cond1 F: hint set + arrays set -> accepted */
        ExpectIntEQ(SetSSL_CTX(ssl, ctxHint, 0), WOLFSSL_SUCCESS);
    }

    /* 7910: !got_client_hello && !got_server_hello -> version from ctx. */
#ifndef WOLFSSL_NO_TLS12
    {
        WOLFSSL_CTX *ctx2 = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
        ExpectNotNull(ctx2);
        /* cond0 T / cond1 T: no hellos received -> version taken from ctx */
        ExpectIntEQ(SetSSL_CTX(ssl, ctx2, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->version.minor, TLSv1_2_MINOR);
        /* cond0 F: client hello received -> version untouched */
        ssl->msgsReceived.got_client_hello = 1;
        ExpectIntEQ(SetSSL_CTX(ssl, ctx2, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->version.minor, TLSv1_2_MINOR);
        ssl->msgsReceived.got_client_hello = 0;
        /* cond1 F: server hello received -> version untouched */
        ssl->msgsReceived.got_server_hello = 1;
        ExpectIntEQ(SetSSL_CTX(ssl, ctx2, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->version.minor, TLSv1_2_MINOR);
        ssl->msgsReceived.got_server_hello = 0;
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        wolfSSL_CTX_free(ctx2);
    }
#endif

    /* 7944: newSSL || ctx->method->side != WOLFSSL_NEITHER_END */
    {
        WOLFSSL_CTX *ctxNoSide = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
        ExpectNotNull(ctxNoSide);
        /* cond0 F / cond1 T: existing SSL, ctx with a defined side */
        ssl->options.side = WOLFSSL_NEITHER_END;
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.side, WOLFSSL_CLIENT_END);
        /* cond1 F: existing SSL, ctx side poked to NEITHER */
        if (EXPECT_SUCCESS())
            ctxNoSide->method->side = WOLFSSL_NEITHER_END;
        ssl->options.side = WOLFSSL_CLIENT_END;
        ExpectIntEQ(SetSSL_CTX(ssl, ctxNoSide, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.side, WOLFSSL_CLIENT_END);
        /* cond0 T: newSSL (ctx poked NULL) with NEITHER side ctx: side
         * still taken from the ctx method */
        ssl->options.side = WOLFSSL_NEITHER_END;
        /* Simulate a new SSL without losing the current context reference. */
        wolfSSL_CTX_free(ssl->ctx);
        ssl->ctx = NULL;
        ExpectIntEQ(SetSSL_CTX(ssl, ctxNoSide, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.side, WOLFSSL_NEITHER_END);
        wolfSSL_CTX_free(ctxNoSide);
    }

    /* 7955: haveDH && P.buffer && G.buffer. The condition reads
     * ssl->options.haveDH, which was just assigned from ctx->haveDH, so the
     * pairs poke ctx->haveDH (not the ssl field, which would be clobbered).
     * Lengths stay 0 so the 8051 CopySSL_CTX_DhParams reads nothing. */
    {
        byte dummy[4];
        XMEMSET(dummy, 0, sizeof(dummy));
        ctx->serverDH_P.length = 0;
        ctx->serverDH_G.length = 0;
        /* all T: haveDH on, both buffers set -> suites re-initialized */
        ctx->haveDH = 1;
        ctx->serverDH_P.buffer = dummy;
        ctx->serverDH_G.buffer = dummy;
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        /* cond0 F: haveDH off, buffers fixed set */
        ctx->haveDH = 0;
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        /* cond1 F: P NULL, haveDH on + G fixed set */
        ctx->haveDH = 1;
        ctx->serverDH_P.buffer = NULL;
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        /* cond2 F: G NULL, haveDH on + P fixed set */
        ctx->serverDH_P.buffer = dummy;
        ctx->serverDH_G.buffer = NULL;
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        ctx->serverDH_P.buffer = NULL;
        ctx->serverDH_G.buffer = NULL;
        ctx->haveDH = 0;
    }

    /* 8066: cacheMessages = side == SERVER || keyType ed25519/ed448/sm2.
     * SetSSL_CTX() takes the side from the ctx method (7944) and the keyType
     * from the key loaded in the ctx (SetSSL_CTX_CertsAndKeys), so each pair
     * is a ctx with the matching key loaded. */
#if defined(HAVE_ED25519) && defined(HAVE_ED448) && !defined(NO_RSA) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    !defined(NO_ED25519_CLIENT_AUTH) && !defined(NO_ED448_CLIENT_AUTH)
    {
        WOLFSSL_CTX *ctxSrv = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
        ExpectNotNull(ctxSrv);
        /* a server ctx without a key makes SetSSL_CTX_CertsAndKeys return
         * NO_PRIVATE_KEY before the 8066 assignment runs */
        ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctxSrv, svrKeyFile,
                CERT_FILETYPE), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctxSrv, svrCertFile,
                CERT_FILETYPE), WOLFSSL_SUCCESS);
        /* F for all four: client side, no key loaded */
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.cacheMessages, 0);
        /* cond0 T: server-side ctx */
        ExpectIntEQ(SetSSL_CTX(ssl, ctxSrv, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.cacheMessages, 1);
        /* cond1 T: ed25519 key */
        ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx,
            edKeyFile, CERT_FILETYPE),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx,
            edCertFile, CERT_FILETYPE),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UnloadCertsKeys(ssl), 1);
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.cacheMessages, 1);
        /* cond2 T: ed448 key */
        ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx,
            ed448KeyFile, CERT_FILETYPE),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx,
            ed448CertFile, CERT_FILETYPE),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UnloadCertsKeys(ssl), 1);
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.cacheMessages, 1);
        /* cond3 T: sm2 key (structural gap when WOLFSSL_SM2 is off: no sm2
         * key can load, so keyType can never be sm2_sa_algo) */
#if defined(WOLFSSL_SM2) && defined(WOLFSSL_SM3)
#ifdef WOLFSSL_PEM_TO_DER
#define MCDC_SM2_KEY_FILE "certs/sm2/server-sm2-priv.pem"
#define MCDC_SM2_CERT_FILE "certs/sm2/server-sm2-cert.pem"
#else
#define MCDC_SM2_KEY_FILE "certs/sm2/server-sm2-priv.der"
#define MCDC_SM2_CERT_FILE "certs/sm2/server-sm2-cert.der"
#endif
        ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx,
            MCDC_SM2_KEY_FILE, CERT_FILETYPE),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx,
            MCDC_SM2_CERT_FILE, CERT_FILETYPE),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UnloadCertsKeys(ssl), 1);
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.cacheMessages, 1);
#undef MCDC_SM2_KEY_FILE
#undef MCDC_SM2_CERT_FILE
#endif
        wolfSSL_CTX_free(ctxSrv);
    }
#endif

    /* 8099: ctx->mask != 0 && wolfSSL_set_options(ssl, mask) == 0.
     * wolfSSL_set_options returns the resulting mask (old | op), which is
     * nonzero whenever ctx->mask != 0, so the "== 0" half is a dead check;
     * the "!= 0" half needs that dead half to be T to pair, so both halves
     * are structurally uncoverable here. The pair below is left to exercise
     * the mask!=0 path for robustness. */
    {
        /* cond0 F: mask 0 -> set_options not called */
        ctx->mask = 0;
        ExpectIntEQ(wolfSSL_UnloadCertsKeys(ssl), 1);
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        /* cond0 T / cond1 F: mask set, set_options returns nonzero */
        (void)wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_NO_TICKET);
        ExpectTrue(ctx->mask != 0);
        ExpectIntEQ(wolfSSL_UnloadCertsKeys(ssl), 1);
        ExpectIntEQ(SetSSL_CTX(ssl, ctx, 0), WOLFSSL_SUCCESS);
        ctx->mask = 0;
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    wolfSSL_CTX_free(ctxHint);
#endif
    return EXPECT_RESULT();
}

/* Decision-coverage driver for CheckVersion() (src/internal.c), called with
 * crafted protocol versions and poked option state. The version pairs are
 * chosen so that lowerVersion/higherVersion land exactly where each target
 * condition needs them. */
int test_internal_CheckVersion_DecisionCoverage(void)
{
    EXPECT_DECLS;
    /* Refs WOLFSSL_LOCAL CheckVersion(), hidden from the .so - shared
     * builds compile this out; WOLFSSL_TEST_STATIC_BUILD is set for
     * static-only builds (configure) and by the MC/DC variant. */
#if defined(WOLFSSL_TEST_STATIC_BUILD) && defined(HAVE_SECURE_RENEGOTIATION) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS) && !defined(WOLFCRYPT_ONLY)
    WOLFSSL_CTX *ctx = NULL;
    WOLFSSL *ssl = NULL;
    ProtocolVersion pv;
    SecureRenegotiation scr;

    ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    ExpectNotNull(ctx);
    ssl = wolfSSL_new(ctx);
    ExpectNotNull(ssl);

    XMEMSET(&pv, 0, sizeof(pv));
    XMEMSET(&scr, 0, sizeof(scr));

    /* 35145: pv.major != DTLS_MAJOR || pv.minor == DTLS_BOGUS_MINOR */
    ssl->options.dtls = 1;
    ssl->version.minor = DTLSv1_2_MINOR;
    pv.major = SSLv3_MAJOR;
    pv.minor = DTLSv1_2_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), VERSION_ERROR); /* cond0 T */
    pv.major = DTLS_MAJOR;
    pv.minor = DTLS_BOGUS_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), VERSION_ERROR); /* cond0 F, cond1 T */
    pv.minor = DTLSv1_2_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), 0); /* both F */

    /* 35175: (!dtls && pv.minor < minDowngrade) ||
     *        (dtls && pv.minor > minDowngrade) */
    ssl->options.downgrade = 1;
    /* TLS direction: version 1.2, pv 1.0 -> lowerVersion */
    ssl->options.dtls = 0;
    ssl->version.minor = TLSv1_2_MINOR;
    pv.major = SSLv3_MAJOR;
    pv.minor = TLSv1_MINOR;
    /* cond0 T / cond1 F: not dtls, pv.minor >= minDowngrade */
    ssl->options.minDowngrade = TLSv1_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* cond1 T: not dtls, pv.minor < minDowngrade (reset version: the
     * previous call downgraded it) */
    ssl->version.minor = TLSv1_2_MINOR;
    ssl->options.minDowngrade = TLSv1_2_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), VERSION_ERROR);
    ssl->version.minor = TLSv1_2_MINOR;
    ssl->options.minDowngrade = TLSv1_MINOR;
    /* exercise the second disjunct's pv>minDowngrade path in the TLS
     * direction (pv above minDowngrade, version above pv so lowerVersion
     * holds); the dtls term itself is the negation of the leading !dtls
     * term, so the tool cannot credit it independently */
    ssl->version.minor = TLSv1_2_MINOR;
    pv.minor = TLSv1_MINOR;
    ssl->options.minDowngrade = SSLv3_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    ssl->version.minor = TLSv1_2_MINOR;
    ssl->options.minDowngrade = TLSv1_MINOR;
    /* DTLS direction: version 1.2, pv 1.0 -> lowerVersion (DTLS minors are
     * inverted: 1.0 = 0xff > 1.2 = 0xfd) */
    ssl->options.dtls = 1;
    ssl->version.minor = DTLSv1_2_MINOR;
    pv.major = DTLS_MAJOR;
    pv.minor = DTLS_MINOR;
    /* cond2 T / cond3 F: dtls, pv.minor <= minDowngrade */
    ssl->options.minDowngrade = DTLS_MINOR;
#if defined(NO_OLD_TLS) && defined(WOLFSSL_DTLS)
    /* NO_OLD_TLS compiles the DTLS 1.0 arm out of DtlsMaskAllowedMinor(),
     * so the version-mask check in CheckVersion() rejects DTLS 1.0 here. */
    ExpectIntEQ(CheckVersion(ssl, pv), VERSION_ERROR);
#else
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
#endif
    /* cond3 T: dtls, pv.minor > minDowngrade (reset version: the
     * previous call downgraded it) */
    ssl->version.minor = DTLSv1_2_MINOR;
    ssl->options.minDowngrade = DTLSv1_2_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), VERSION_ERROR);
    ssl->version.minor = DTLSv1_2_MINOR;
    ssl->options.minDowngrade = DTLSv1_2_MINOR;

    /* 35183: secure_renegotiation && ->enabled && handShakeDone */
    ssl->options.dtls = 0;
    pv.major = SSLv3_MAJOR;
    pv.minor = TLSv1_MINOR;
    ssl->options.minDowngrade = TLSv1_MINOR;
    /* cond0 F: no secure renegotiation state */
    ssl->version.minor = TLSv1_2_MINOR;
    ssl->secure_renegotiation = NULL;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* cond0 T / cond1 F: state present, not enabled */
    ssl->version.minor = TLSv1_2_MINOR;
    scr.enabled = 0;
    ssl->secure_renegotiation = &scr;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* cond1 T / cond2 F: enabled, handshake not done */
    ssl->version.minor = TLSv1_2_MINOR;
    scr.enabled = 1;
    ssl->options.handShakeDone = 0;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* all T: enabled + handshake done -> version change rejected */
    ssl->version.minor = TLSv1_2_MINOR;
    ssl->options.handShakeDone = 1;
    ExpectIntEQ(CheckVersion(ssl, pv), VERSION_ERROR);
    ssl->options.handShakeDone = 0;
    ssl->secure_renegotiation = NULL;

    /* 35227: !dtls && downgrade && mask > 0 (pv == version: no lower) */
    ssl->version.minor = DTLSv1_2_MINOR;
    pv.major = DTLS_MAJOR;
    pv.minor = DTLSv1_2_MINOR;
    /* cond0 F: dtls on -> whole block skipped. Use NO_TLSv1_1, not
     * NO_TLSv1_2: with dtls on, the NO_TLSv1_2 bit makes the DTLS
     * version-mask check in CheckVersion() reject DTLSv1_2. */
    ssl->options.dtls = 1;
    ssl->options.downgrade = 1;
    ssl->options.mask = WOLFSSL_OP_NO_TLSv1_1;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* cond0 T / cond1 F: not dtls, downgrade off */
    ssl->options.dtls = 0;
    ssl->options.downgrade = 0;
    ssl->version.minor = TLSv1_2_MINOR;
    pv.major = SSLv3_MAJOR;
    pv.minor = TLSv1_2_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* cond1 T / cond2 F: downgrade on, mask 0 */
    ssl->options.downgrade = 1;
    ssl->options.mask = 0;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* all T: block entered */
    ssl->options.mask = WOLFSSL_OP_NO_TLSv1_2;

    /* 35230: version.minor == TLSv1_2 && (mask & OP_NO_TLSv1_2) */
    ExpectIntEQ(CheckVersion(ssl, pv), 0); /* both T: downgrade to 1.1 */
    ExpectIntEQ(ssl->version.minor, TLSv1_1_MINOR);
    /* cond1 F: version 1.2 again, mask lacks the NO_TLSv1_2 bit */
    ssl->version.minor = TLSv1_2_MINOR;
    pv.minor = TLSv1_2_MINOR;
    ssl->options.mask = WOLFSSL_OP_NO_TLSv1_1;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* cond0 F: version no longer 1.2 */
    ssl->version.minor = TLSv1_1_MINOR;
    pv.minor = TLSv1_1_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* 35237: version.minor == TLSv1_1 && (mask & OP_NO_TLSv1_1) */
    /* reset version: the cond0-F call above downgraded it to 1.0, which
     * would make pv a higher version */
    ssl->version.minor = TLSv1_1_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), 0); /* both T: downgrade to 1.0 */
    ExpectIntEQ(ssl->version.minor, TLSv1_MINOR);
    ssl->options.mask = 0;
    /* cond0 F for 35237: version 1.0, not 1.1 */
    pv.minor = TLSv1_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* 35245: version.minor == TLSv1 && (mask & OP_NO_TLSv1) */
    ssl->options.mask = WOLFSSL_OP_NO_TLSv1;
    /* the downgrade to SSLv3 must survive the 35254 minDowngrade check */
    ssl->options.minDowngrade = SSLv3_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), 0); /* both T: downgrade to SSLv3 */
    ExpectIntEQ(ssl->version.minor, SSLv3_MINOR);
    ssl->options.mask = 0;
    ssl->options.minDowngrade = TLSv1_MINOR;
    /* cond0 F for 35245: version SSLv3, not 1.0 */
    pv.minor = SSLv3_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* 35254: version.minor == SSLv3 && (mask & OP_NO_SSLv3) */
    ssl->options.mask = WOLFSSL_OP_NO_SSLv3;
    ExpectIntEQ(CheckVersion(ssl, pv), VERSION_ERROR); /* both T */
    /* cond0 F: version no longer SSLv3 */
    pv.minor = TLSv1_MINOR;
    ssl->version.minor = TLSv1_MINOR;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);
    /* cond1 F: SSLv3 version, mask bit clear */
    pv.minor = SSLv3_MINOR;
    ssl->version.minor = SSLv3_MINOR;
    ssl->options.mask = 0;
    ExpectIntEQ(CheckVersion(ssl, pv), 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}
#else
int test_internal_SetSSL_CTX_DecisionCoverage(void)
{
    return TEST_SKIPPED;
}

int test_internal_CheckVersion_DecisionCoverage(void)
{
    return TEST_SKIPPED;
}
#endif /* !NO_PSK && !NO_CERTS && !NO_DH */

/*
 * MC/DC decision coverage for the wolfSSL_SetTlsHmacInner content/CID
 * guard (master drift, 2026-10-06). The dtls and cidTxSize clauses are
 * only compiled under WOLFSSL_DTLS + WOLFSSL_DTLS_CID, so this test must
 * run in the campaign's DTLS_CID variant to complete the pairs.
 */
int test_tls_hmac_inner_cid_decision_coverage(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CID) && !defined(WOLFSSL_NO_TLS12) && \
    defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *dctx = NULL;
    WOLFSSL     *dssl = NULL;
    ConnectionID *txCid = NULL;
    byte         cid[4] = { 1, 2, 3, 4 };
#endif
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx = NULL;
    WOLFSSL     *ssl = NULL;
    byte         inner[WOLFSSL_TLS_HMAC_INNER_SZ];

    ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    if (ctx == NULL)
        return EXPECT_RESULT();
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return EXPECT_RESULT();
    }
    /* content != dtls12_cid, dtls F: the dtls clause's false side. */
    ExpectIntEQ(wolfSSL_SetTlsHmacInner(ssl, inner, 0, application_data, 0),
                0);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);

#if defined(WOLFSSL_DTLS_CID) && !defined(WOLFSSL_NO_TLS12)
    dctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());
    if (dctx == NULL)
        return EXPECT_RESULT();
    dssl = wolfSSL_new(dctx);
    if (dssl == NULL) {
        wolfSSL_CTX_free(dctx);
        return EXPECT_RESULT();
    }
    /* content != dtls12_cid, dtls T, cidTxSize F. */
    ExpectIntEQ(wolfSSL_SetTlsHmacInner(dssl, inner, 0, application_data, 0),
                0);
    /* dtls T, cidTxSize T. */
    ExpectIntEQ(wolfSSL_dtls_cid_use(dssl), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_cid_set(dssl, cid, sizeof(cid)), WOLFSSL_SUCCESS);
    /* Only a receive CID: verifying uses it, sending does not. */
    ExpectIntEQ(wolfSSL_SetTlsHmacInner(dssl, inner, 0, application_data, 1),
                BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_SetTlsHmacInner(dssl, inner, 0, application_data, 0),
                0);
    /* Model the peer CID installed by the CID extension parser. The parser
     * is library-local and cannot be linked from the API test binary. The
     * SSL extension owns this allocation and frees it with dssl. */
    txCid = (ConnectionID*)XMALLOC(sizeof(ConnectionID) + sizeof(cid),
                                  dssl->heap, DYNAMIC_TYPE_TLSX);
    ExpectNotNull(txCid);
    if (txCid != NULL) {
        txCid->length = (byte)sizeof(cid);
        XMEMCPY(txCid->id, cid, sizeof(cid));
        dssl->dtlsCidInfo->tx = txCid;
    }
    {
        unsigned int txSize = 0;

        ExpectIntEQ(wolfSSL_dtls_cid_get_tx_size(dssl, &txSize),
            WOLFSSL_SUCCESS);
        if (txCid != NULL)
            ExpectIntEQ(txSize, sizeof(cid));
    }
    if (txCid != NULL)
        ExpectIntEQ(wolfSSL_SetTlsHmacInner(dssl, inner, 0,
                                           application_data, 0), BAD_FUNC_ARG);
    /* content == dtls12_cid: the first clause's true side. */
    ExpectIntEQ(wolfSSL_SetTlsHmacInner(dssl, inner, 0, dtls12_cid, 0),
                BAD_FUNC_ARG);
    wolfSSL_free(dssl);
    dssl = NULL;

    /* Only a transmit CID: sending uses it, verifying does not. */
    dssl = wolfSSL_new(dctx);
    ExpectNotNull(dssl);
    ExpectIntEQ(wolfSSL_dtls_cid_use(dssl), WOLFSSL_SUCCESS);
    txCid = NULL;
    if (dssl != NULL && dssl->dtlsCidInfo != NULL) {
        txCid = (ConnectionID*)XMALLOC(sizeof(ConnectionID) + sizeof(cid),
                                      dssl->heap, DYNAMIC_TYPE_TLSX);
    }
    ExpectNotNull(txCid);
    if (txCid != NULL) {
        txCid->length = (byte)sizeof(cid);
        XMEMCPY(txCid->id, cid, sizeof(cid));
        dssl->dtlsCidInfo->tx = txCid;
        ExpectIntEQ(wolfSSL_SetTlsHmacInner(dssl, inner, 0,
                                           application_data, 1), 0);
        ExpectIntEQ(wolfSSL_SetTlsHmacInner(dssl, inner, 0,
                                           application_data, 0), BAD_FUNC_ARG);
    }
    wolfSSL_free(dssl);
    wolfSSL_CTX_free(dctx);
#endif /* WOLFSSL_DTLS_CID */
#endif /* WOLFSSL_DTLS */
    return EXPECT_RESULT();
} /* END test_tls_hmac_inner_cid_decision_coverage */

int test_tls_unset_fd_no_stdin_io(void)
{
    EXPECT_DECLS;
    /* skip this test under valgrind, otherwise --track-fds=yes gives false
     * positive on the duped-over fd 0. */
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    defined(USE_WOLFSSL_IO) && (defined(__unix__) || defined(__APPLE__)) && \
    !defined(WOLFSSL_LEANPSK) && !defined(HAVE_VALGRIND)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int sv[2] = { -1, -1 };
    int wr[2] = { -1, -1 };
    int savedStdin = -1;
    byte buf[1] = { 0 };

    /* Put a socket on fd 0 so that any I/O on it is visible. */
    ExpectIntEQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);
    ExpectIntEQ(socketpair(AF_UNIX, SOCK_STREAM, 0, wr), 0);
    ExpectIntEQ(fcntl(sv[0], F_SETFL, O_NONBLOCK), 0);
    ExpectIntEQ(fcntl(sv[1], F_SETFL, O_NONBLOCK), 0);
    ExpectIntEQ(fcntl(wr[0], F_SETFL, O_NONBLOCK), 0);
    ExpectIntGE(savedStdin = dup(0), 0);
    ExpectIntEQ(dup2(sv[0], 0), 0);
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));

    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectPtrEq(wolfSSL_GetIOReadCtx(ssl), &ssl->rfd);
    ExpectPtrEq(wolfSSL_GetIOWriteCtx(ssl), &ssl->wfd);
    ExpectIntEQ(wolfSSL_connect(ssl), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(SOCKET_ERROR_E));
    ExpectIntEQ(recv(sv[1], buf, sizeof(buf), 0), -1);
    wolfSSL_free(ssl);
    ssl = NULL;

    ExpectIntEQ(send(sv[1], buf, sizeof(buf), 0), 1);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_write_fd(ssl, wr[0]), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(SOCKET_ERROR_E));
    ExpectIntEQ(recv(sv[0], buf, sizeof(buf), MSG_PEEK), 1);
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

#ifdef WOLFSSL_DTLS
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectPtrEq(wolfSSL_GetIOReadCtx(ssl), &ssl->buffers.dtlsCtx);
    ExpectPtrEq(wolfSSL_GetIOWriteCtx(ssl), &ssl->buffers.dtlsCtx);
#endif

    if (savedStdin >= 0) {
        (void)dup2(savedStdin, 0);
        close(savedStdin);
    }
    if (sv[0] >= 0)
        close(sv[0]);
    if (sv[1] >= 0)
        close(sv[1]);
    if (wr[0] >= 0)
        close(wr[0]);
    if (wr[1] >= 0)
        close(wr[1]);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Non-blocking math stretches the handshake to thousands of rounds. */
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLFSSL_ASYNC_CRYPT_SW) && \
    defined(WC_ASYNC_ENABLE_AES) && \
    !defined(WC_ECC_NONBLOCK) && !defined(WOLFSSL_SP_NONBLOCK) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    ((!defined(WOLFSSL_NO_TLS12) && \
      defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)) || \
     (defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256)))
#define TEST_TLS_ASYNC_SW_RW

#if !defined(WOLFSSL_NO_TLS12) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
/* Record header, then in the clear: the explicit nonce, the text and zeros
 * in place of the AES-GCM tag. */
static const byte test_tls12_forged[] = {
    0x17, 0x03, 0x03, 0x00, 0x1e,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    'f', 'o', 'r', 'g', 'e', 'd',
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};
#endif
#if defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256)
/* Record header, then in the clear: the text, the inner content type
 * (application_data) and zeros in place of the AES-GCM tag. */
static const byte test_tls13_forged[] = {
    0x17, 0x03, 0x03, 0x00, 0x17,
    'f', 'o', 'r', 'g', 'e', 'd', 0x17,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};
#endif

typedef struct {
    method_provider client;
    method_provider server;
    const char* suite;
    const byte* forged;
    int forgedSz;
} TestTlsAsyncVersion;

static const TestTlsAsyncVersion test_tls_async_versions[] = {
#if !defined(WOLFSSL_NO_TLS12) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    { wolfTLSv1_2_client_method, wolfTLSv1_2_server_method,
      "ECDHE-RSA-AES128-GCM-SHA256",
      test_tls12_forged, (int)sizeof(test_tls12_forged) },
#endif
#if defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256)
    { wolfTLSv1_3_client_method, wolfTLSv1_3_server_method,
      "TLS13-AES128-GCM-SHA256",
      test_tls13_forged, (int)sizeof(test_tls13_forged) },
#endif
};

/* Connect with the async simulator on both sides, then read any session
 * tickets so the next record is the one tested. */
static int test_tls_async_sw_connect(struct test_memio_ctx* test_ctx,
    const TestTlsAsyncVersion* ver, int devId, WOLFSSL_CTX** ctx_c,
    WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c, WOLFSSL** ssl_s)
{
    EXPECT_DECLS;
    char buf[16];

    XMEMSET(test_ctx, 0, sizeof(*test_ctx));
    ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
                    ver->client, ver->server), 0);
    ExpectIntEQ(wolfSSL_SetDevId(*ssl_c, devId), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(*ssl_s, devId), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(*ssl_c, ver->suite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(*ssl_s, ver->suite), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(*ssl_c, *ssl_s, 40, NULL), 0);
    ExpectIntEQ(test_async_read_retry(*ssl_c, buf, (int)sizeof(buf)),
                WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);

    return EXPECT_RESULT();
}
#endif

/* A read during a suspended write must wait for the write, then refuse a
 * forged record and deliver genuine ones. */
int test_tls_async_read_pending_write(void)
{
    EXPECT_DECLS;
#ifdef TEST_TLS_ASYNC_SW_RW
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    const TestTlsAsyncVersion* ver;
    int devId = INVALID_DEVID;
    /* Large enough for the simulator to suspend AES-GCM. */
    char msg[512];
    char buf[sizeof(msg)];
    size_t i;
    int forge;
    int err;

    XMEMSET(msg, 'w', sizeof(msg));
    ExpectIntEQ(wolfAsync_DevOpen(&devId), 0);

    for (i = 0; i < XELEM_CNT(test_tls_async_versions); i++) {
        ver = &test_tls_async_versions[i];
        for (forge = 1; forge >= 0; forge--) {
            ExpectIntEQ(test_tls_async_sw_connect(&test_ctx, ver, devId,
                            &ctx_c, &ctx_s, &ssl_c, &ssl_s), TEST_SUCCESS);

            /* Suspend the client's write and complete its encryption,
             * without retrying the write. */
            ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
                        WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                        WC_NO_ERR_TRACE(WC_PENDING_E));
            ExpectIntGE(wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW), 0);

            if (forge) {
                ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
                                (const char*)ver->forged, ver->forgedSz), 0);
            }
            else {
                /* One record decrypted synchronously, one that pends. */
                ExpectIntEQ(wolfSSL_write(ssl_s, "hello", 5), 5);
                ExpectIntEQ(test_async_write_retry(ssl_s, msg,
                                (int)sizeof(msg)), (int)sizeof(msg));
            }

            /* The pending event is the write's, so nothing is read yet. */
            ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
                        WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                        WC_NO_ERR_TRACE(WC_PENDING_E));

            /* The write finishes and its record is the next the server
             * reads. */
            ExpectIntEQ(test_async_write_retry(ssl_c, msg, (int)sizeof(msg)),
                        (int)sizeof(msg));
            XMEMSET(buf, 0, sizeof(buf));
            ExpectIntEQ(test_async_read_retry(ssl_s, buf, (int)sizeof(buf)),
                        (int)sizeof(msg));
            ExpectBufEQ(buf, msg, sizeof(msg));

            /* Now the record is decrypted and authenticated. */
            if (forge) {
                ExpectIntEQ(test_async_read_retry(ssl_c, buf,
                                (int)sizeof(buf)), WOLFSSL_FATAL_ERROR);
                /* ssl->error: OPENSSL_EXTRA maps it to WOLFSSL_ERROR_SSL. */
                err = (ssl_c != NULL) ? ssl_c->error : 0;
                ExpectTrue((err == WC_NO_ERR_TRACE(VERIFY_MAC_ERROR)) ||
                           (err == WC_NO_ERR_TRACE(AES_GCM_AUTH_E)) ||
                           (err == WC_NO_ERR_TRACE(DECRYPT_ERROR)));
            }
            else {
                XMEMSET(buf, 0, sizeof(buf));
                ExpectIntEQ(test_async_read_retry(ssl_c, buf,
                                (int)sizeof(buf)), 5);
                ExpectBufEQ(buf, "hello", 5);
                ExpectIntEQ(test_async_read_retry(ssl_c, buf,
                                (int)sizeof(buf)), (int)sizeof(msg));
                ExpectBufEQ(buf, msg, sizeof(msg));
            }

            wolfSSL_free(ssl_c);
            ssl_c = NULL;
            wolfSSL_CTX_free(ctx_c);
            ctx_c = NULL;
            wolfSSL_free(ssl_s);
            ssl_s = NULL;
            wolfSSL_CTX_free(ctx_s);
            ctx_s = NULL;
        }
    }

    wolfAsync_DevClose(&devId);
#endif
    return EXPECT_RESULT();
}

/* A write during a suspended read must wait for the read, then both records
 * go through intact. */
int test_tls_async_write_pending_read(void)
{
    EXPECT_DECLS;
#ifdef TEST_TLS_ASYNC_SW_RW
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    int devId = INVALID_DEVID;
    /* Under the simulator's AES-GCM threshold, so it is not suspended. */
    const char small[] = "0123456789abcdef";
    /* Both large enough for the simulator to suspend AES-GCM. */
    char reply[600];
    char msg[1500];
    char buf[sizeof(msg)];
    size_t i;

    XMEMSET(reply, 's', sizeof(reply));
    XMEMSET(msg, 'c', sizeof(msg));
    ExpectIntEQ(wolfAsync_DevOpen(&devId), 0);

    for (i = 0; i < XELEM_CNT(test_tls_async_versions); i++) {
        ExpectIntEQ(test_tls_async_sw_connect(&test_ctx,
                        &test_tls_async_versions[i], devId, &ctx_c, &ctx_s,
                        &ssl_c, &ssl_s), TEST_SUCCESS);

        /* A completed write leaves its build arguments behind. */
        ExpectIntEQ(wolfSSL_write(ssl_c, small, (int)sizeof(small)),
                    (int)sizeof(small));
        ExpectIntEQ(test_async_read_retry(ssl_s, buf, (int)sizeof(buf)),
                    (int)sizeof(small));

        /* Suspend the client's read and complete its decryption, without
         * retrying the read. */
        ExpectIntEQ(test_async_write_retry(ssl_s, reply, (int)sizeof(reply)),
                    (int)sizeof(reply));
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
                    WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                    WC_NO_ERR_TRACE(WC_PENDING_E));
        ExpectIntGE(wolfSSL_AsyncPoll(ssl_c, WOLF_POLL_FLAG_CHECK_HW), 0);

        /* The pending event is the read's, so nothing is written yet. */
        ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
                    WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                    WC_NO_ERR_TRACE(WC_PENDING_E));

        /* The read finishes, then the write goes out unchanged. */
        XMEMSET(buf, 0, sizeof(buf));
        ExpectIntEQ(test_async_read_retry(ssl_c, buf, (int)sizeof(buf)),
                    (int)sizeof(reply));
        ExpectBufEQ(buf, reply, sizeof(reply));
        ExpectIntEQ(test_async_write_retry(ssl_c, msg, (int)sizeof(msg)),
                    (int)sizeof(msg));
        XMEMSET(buf, 0, sizeof(buf));
        ExpectIntEQ(test_async_read_retry(ssl_s, buf, (int)sizeof(buf)),
                    (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));

        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        wolfSSL_CTX_free(ctx_c);
        ctx_c = NULL;
        wolfSSL_free(ssl_s);
        ssl_s = NULL;
        wolfSSL_CTX_free(ctx_s);
        ctx_s = NULL;
    }

    wolfAsync_DevClose(&devId);
#endif
    return EXPECT_RESULT();
}

int test_tls12_record_size_limit(void)
{
    EXPECT_DECLS;
/* Deliberately not gated on WOLFSSL_TLS13: RFC 8449 covers TLS 1.2, where the
 * server answers in the ServerHello, so the extension has to work in a build
 * with TLS 1.3 compiled out. The TLS 1.3 specific cases live in
 * test_tls13_record_size_limit(). */
#if defined(HAVE_RECORD_SIZE_LIMIT) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_FILESYSTEM)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL     *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    /* TLS 1.2 has no content type byte and caps at 2^14, so the default is
     * trimmed on the way out and the peer learns the smaller value. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->peerRecordSizeLimit, MAX_RECORD_SIZE);
    ExpectIntEQ(wolfSSL_GetMaxOutputSize(ssl_c), MAX_RECORD_SIZE);

    wolfSSL_free(ssl_c);     ssl_c = NULL;
    wolfSSL_free(ssl_s);     ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c); ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s); ctx_s = NULL;

    /* RFC 8449 covers TLS 1.2 too, where the server answers in the
     * ServerHello and the limit counts no content type byte, so the whole
     * limit is available to the payload. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseRecordSizeLimit(ssl_c, 512), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseRecordSizeLimit(ssl_s, 1024), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->peerRecordSizeLimit, 1024);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->peerRecordSizeLimit, 512);
    /* No content type byte to allow for at this version. */
    ExpectIntEQ(wolfSSL_GetMaxOutputSize(ssl_s), 512);
    ExpectIntEQ(wolfSSL_GetMaxOutputSize(ssl_c), 1024);

    wolfSSL_free(ssl_c);     ssl_c = NULL;
    wolfSSL_free(ssl_s);     ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c); ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s); ctx_s = NULL;

#ifdef HAVE_MAX_FRAGMENT
    /* RFC 8449 Sect. 5: a server answering with record_size_limit ignores a
     * max_fragment_length sent alongside it, so the smaller record_size_limit
     * governs rather than the 2048 byte fragment class. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseMaxFragment(ssl_c, WOLFSSL_MFL_2_11),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseRecordSizeLimit(ssl_c, 512), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseRecordSizeLimit(ssl_s, 900), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->peerRecordSizeLimit, 512);
        ExpectIntEQ(ssl_s->max_fragment, MAX_RECORD_SIZE);
    }
    ExpectIntEQ(wolfSSL_GetMaxOutputSize(ssl_s), 512);

    wolfSSL_free(ssl_c);     ssl_c = NULL;
    wolfSSL_free(ssl_s);     ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c); ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s); ctx_s = NULL;

    /* The same, with max_fragment_length set on the context, which is not
     * copied to ssl->extensions. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_free(ssl_c); ssl_c = NULL;
    ExpectIntEQ(wolfSSL_CTX_UseMaxFragment(ctx_c, WOLFSSL_MFL_2_11),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* No record_size_limit was offered, so the peer learned none and the
     * fragment length the application asked for is the one in force. */
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->peerRecordSizeLimit, 0);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->max_fragment, 2048);
    ExpectIntEQ(wolfSSL_GetMaxOutputSize(ssl_c), 2048);

    wolfSSL_free(ssl_c);     ssl_c = NULL;
    wolfSSL_free(ssl_s);     ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c); ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s); ctx_s = NULL;
#endif /* HAVE_MAX_FRAGMENT */
    /* Set on the context, inherited by every object made from it. The
     * inheritance is version independent code on purpose - keeping it in the
     * TLS 1.3 only path left a TLS 1.2 build advertising the default here
     * instead of what the application asked for. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;
    ExpectIntEQ(wolfSSL_CTX_UseRecordSizeLimit(ctx_c, 512), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_UseRecordSizeLimit(ctx_s, 1024), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    /* Rebuilt by hand rather than by test_memio_setup(), so the memio
     * contexts the harness would have attached have to be attached here. */
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->recordSizeLimit, 512);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->recordSizeLimit, 1024);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->peerRecordSizeLimit, 1024);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->peerRecordSizeLimit, 512);

    wolfSSL_free(ssl_c);     ssl_c = NULL;
    wolfSSL_free(ssl_s);     ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c); ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s); ctx_s = NULL;
#endif
    return EXPECT_RESULT();
}
/* A renegotiation is encrypted throughout, so every handshake message has to
 * fit the peer's limit: the hellos, CertificateRequest and ClientKeyExchange
 * as well as those that were always split. 64 is the smallest limit. */
int test_tls12_record_size_limit_renegotiation(void)
{
    EXPECT_DECLS;
#if defined(HAVE_RECORD_SIZE_LIMIT) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SECURE_RENEGOTIATION) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_FILESYSTEM)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL     *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte readBuf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseRecordSizeLimit(ssl_c, 64), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseRecordSizeLimit(ssl_s, 64), WOLFSSL_SUCCESS);
    /* Client authentication: CertificateRequest and CertificateVerify. */
    ExpectTrue(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, 0)
        == WOLFSSL_SUCCESS);
    if (ssl_s != NULL)
        wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectTrue(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        CERT_FILETYPE) == WOLFSSL_SUCCESS);
    ExpectTrue(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
        CERT_FILETYPE) == WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->peerRecordSizeLimit, 64);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->peerRecordSizeLimit, 64);

    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(wolfSSL_write(ssl_c, "hello", 5), 5);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 5);
    ExpectIntEQ(wolfSSL_write(ssl_s, "world", 5), 5);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), 5);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}
