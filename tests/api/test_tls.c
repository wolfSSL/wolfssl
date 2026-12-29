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

/* Several helpers below are shared by tests whose guards differ, so no single
 * condition describes "is anything that uses this compiled in". Mark them
 * rather than trying to track the union by hand - the same approach
 * test_tls_bounds.c takes with TEST_TLS_BOUNDS_UNUSED. */
#if defined(__GNUC__) || defined(__clang__)
    #define TEST_TLS_UNUSED __attribute__((unused))
#else
    #define TEST_TLS_UNUSED
#endif
#include <wolfssl/ssl.h>
#include <stdlib.h>
#if defined(OPENSSL_EXTRA) && !defined(OPENSSL_COEXIST)
    /* For SSL_set_mode(), which is the wolfSSL_ctrl() entry point under
     * test. */
    #include <wolfssl/openssl/ssl.h>
#endif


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

#if defined(OLD_HELLO_ALLOWED) && defined(WOLFSSL_CERT_SETUP_CB) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_FILESYSTEM)
/* Cert callback that defers once, the way an application fetching a
 * certificate asynchronously does, then installs one. */
static int test_tls_old_hello_defers;
static int test_tls_old_hello_calls;
static int test_tls_old_hello_install_cb(WOLFSSL* ssl, void* arg)
{
    (void)arg;
    test_tls_old_hello_calls++;
    if (test_tls_old_hello_defers && (test_tls_old_hello_calls == 1))
        return WOLFSSL_ERROR_WANT_X509_LOOKUP_E;
    if (wolfSSL_use_certificate_file(ssl, svrCertFile,
            TEST_CERT_FILETYPE) != WOLFSSL_SUCCESS)
        return 0;
    if (wolfSSL_use_PrivateKey_file(ssl, svrKeyFile,
            TEST_CERT_FILETYPE) != WOLFSSL_SUCCESS)
        return 0;
    return 1;
}
#endif

/* A ClientHello in the SSLv2 record format has to go through the certificate
 * setup callback like any other.
 *
 * ProcessOldClientHello() called MatchSuite() directly instead of finishing
 * through CompleteClientHello(). An application that picks its certificate in
 * the cert setup callback had not supplied one at that point, so haveRSA was
 * still clear, VerifyServerSuite() turned down every suite needing it, and the
 * handshake died with MATCH_SUITE_ERROR even though both ends shared a suite.
 * Both callback shapes are exercised: installing immediately, and deferring
 * once first.
 *
 * This covers the routing only. A callback that defers also needed the record
 * closed out, or the next ProcessReply() re-entered the old-hello state and
 * re-parsed a consumed buffer - reverting that leaves this test passing,
 * because reaching it needs the peer's next flight to arrive afterwards.
 * BoGo's SendV2ClientHello-Async is the coverage for that half.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_tls_old_hello_cert_cb(void)
{
    EXPECT_DECLS;
/* The crafted hello offers only AES128-SHA and RC4-SHA, both static-RSA
 * suites. Without one of them built the server has nothing to match and stops
 * with a suite error, which is the very thing this test asserts does not
 * happen - so it has to skip rather than fail. */
#if defined(OLD_HELLO_ALLOWED) && defined(WOLFSSL_CERT_SETUP_CB) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && \
    (defined(BUILD_TLS_RSA_WITH_AES_128_CBC_SHA) || \
     defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256))
    int defer;

    for (defer = 0; defer <= 1 && EXPECT_SUCCESS(); defer++) {
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int ret, err, i;
        /* SSLv2-format ClientHello offering TLS_RSA_WITH_AES_128_CBC_SHA
         * (0x00002F), TLS_RSA_WITH_RC4_128_SHA (0x000005) and
         * TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0x00C02F). The first two are
         * static-RSA suites that an ordinary build does not have, so the third
         * is what lets this run outside a WOLFSSL_STATIC_RSA configuration -
         * the server only has to match one of them. */
        byte hello[] = {
            0x80, 0x32,             /* 2-byte length header, high bit set */
            0x01,                   /* msg type: client hello */
            0x03, 0x03,             /* version: TLS 1.2 */
            0x00, 0x09,             /* cipher spec length (3 x 3 bytes) */
            0x00, 0x00,             /* session id length */
            0x00, 0x20,             /* challenge length (32) */
            0x00, 0x00, 0x2f,       /* AES128-SHA */
            0x00, 0x00, 0x05,       /* RC4-SHA */
            0x00, 0xc0, 0x2f,       /* ECDHE-RSA-AES128-GCM-SHA256 */
            /* 32-byte challenge */
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
            0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
        };

        test_tls_old_hello_defers = defer;
        test_tls_old_hello_calls  = 0;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                (const char*)hello, sizeof(hello)), 0);
        ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
            NULL, wolfTLSv1_2_server_method), 0);
        /* No certificate up front: the callback is the only source of one,
         * which is the case that used to fail. */
        if (EXPECT_SUCCESS())
            wolfSSL_CTX_set_cert_cb(ctx_s, test_tls_old_hello_install_cb, NULL);

        /* Drive the server. It cannot finish - there is no real client - but it
         * must get past the hello and be waiting for the rest of the client's
         * flight, not stopped on a suite or buffer error. */
        for (i = 0; i < 4; i++) {
            ret = wolfSSL_accept(ssl_s);
            err = wolfSSL_get_error(ssl_s, ret);
            if (err != WOLFSSL_ERROR_WANT_X509_LOOKUP)
                break;
        }
        ExpectIntNE(ret, WOLFSSL_SUCCESS);
        ExpectIntEQ(err, WOLFSSL_ERROR_WANT_READ);
        /* The callback really was consulted, and deferral really deferred. */
        ExpectIntGT(test_tls_old_hello_calls, defer ? 1 : 0);

        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* The cipher-list exclusion test and its helper need the OpenSSL-compat
 * cipher-list API, a client, TLS 1.2, and the algorithms whose exclusion is
 * under test compiled in. The baseline needs the static-RSA suites the RC4
 * and MD5 suites live in. */
#if defined(OPENSSL_EXTRA) && !defined(NO_RC4) && !defined(NO_DES3) && \
    !defined(NO_MD5) && !defined(NO_WOLFSSL_CLIENT) && \
    defined(WOLFSSL_STATIC_RSA) && !defined(WOLFSSL_NO_TLS12)
#define TEST_TLS_CIPHER_LIST_EXCL
#endif

#ifdef TEST_TLS_CIPHER_LIST_EXCL

/* What a cipher list leaves on offer, by algorithm.
 *
 * Which suites a build has depends on more than the algorithms being
 * compiled in - NO_OLD_TLS drops RC4-MD5 and RC4-SHA, NO_DES3_TLS_SUITES
 * drops the 3DES suites - so the test reads the baseline rather than
 * assuming it.
 */
typedef struct CipherListSeen {
    /* Number of suites the list leaves on offer. */
    int suites;
    /* An RC4 suite is offered. */
    int rc4;
    /* An MD5-MAC suite is offered. */
    int md5;
    /* A 3DES suite is offered. */
    int des3;
    /* An RC4 suite that is not also an MD5 suite is offered. */
    int rc4NoMd5;
    /* An MD5 suite that is not also an RC4 suite is offered. */
    int md5NoRc4;
    /* A SHA-1-MAC suite is offered. */
    int sha1;
    /* An AES-128 suite is offered. */
    int aes128;
} CipherListSeen;

/* Set a cipher list and record what it leaves on offer.
 *
 * Reads the result back through wolfSSL_get_ciphers_compat(), which is what
 * would go on the wire, by the name an OpenSSL caller sees.
 *
 * @param [out] seen  What the resulting list offers.
 * @param [in]  list  Cipher list string to set.
 *
 * @return  The wolfSSL_CTX_set_cipher_list() return value.
 * @return  -1 when a CTX or SSL could not be created.
 */
static int test_tls_cipher_list_offer(CipherListSeen* seen, const char* list)
{
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLF_STACK_OF(WOLFSSL_CIPHER)* sk = NULL;
    int ret = -1;
    int n;
    int k;

    XMEMSET(seen, 0, sizeof(*seen));

    ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    if (ctx == NULL)
        return -1;

    ret = wolfSSL_CTX_set_cipher_list(ctx, list);

    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return -1;
    }

    sk = wolfSSL_get_ciphers_compat(ssl);
    n = (sk != NULL) ? wolfSSL_sk_num(sk) : 0;
    for (k = 0; k < n; k++) {
        const char* nm = wolfSSL_CIPHER_get_name(
                (WOLFSSL_CIPHER*)wolfSSL_sk_value(sk, k));
        int isRC4;
        int isMD5;
        size_t nmLen;

        if (nm == NULL)
            continue;

        nmLen = XSTRLEN(nm);
        isRC4 = XSTRSTR(nm, "RC4") != NULL;
        isMD5 = XSTRSTR(nm, "MD5") != NULL;

        seen->suites++;
        if (isRC4)
            seen->rc4 = 1;
        if (isMD5)
            seen->md5 = 1;
        if (isRC4 && (!isMD5))
            seen->rc4NoMd5 = 1;
        if (isMD5 && (!isRC4))
            seen->md5NoRc4 = 1;
        if ((XSTRSTR(nm, "DES-CBC3") != NULL) ||
                (XSTRSTR(nm, "3DES") != NULL)) {
            seen->des3 = 1;
        }
        /* wolfSSL_CIPHER_get_name() gives IANA names here, so the MAC is the
         * tail: "_SHA" is SHA-1, while "_SHA256" and "_SHA384" are not. */
        if (nmLen >= 4) {
            if (XSTRCMP(nm + nmLen - 4, "_SHA") == 0)
                seen->sha1 = 1;
        }
        if (XSTRSTR(nm, "AES_128") != NULL)
            seen->aes128 = 1;
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);

    return ret;
}

#endif /* TEST_TLS_CIPHER_LIST_EXCL */

/* "!RC4" in a cipher string has to actually remove RC4.
 *
 * The algorithm-name keywords were compiled only under
 * WOLFSSL_SYS_CRYPTO_POLICY, so in a normal build "!RC4" was not recognised:
 * the token fell through to the cipher-suite-name lookup, matched nothing and
 * was dropped, while wolfSSL_CTX_set_cipher_list() still returned success. An
 * application asking for "DEFAULT:!RC4" - the ordinary way to disable RC4 in an
 * nginx or Apache configuration - kept offering it and had no way to tell.
 *
 * "!aNULL" and "!eNULL" were handled separately and did work, which is what
 * made this easy to miss: part of the exclusion syntax functioned.
 *
 * The baseline is read from "DEFAULT" rather than assumed, because which of
 * these suites a build has varies: NO_OLD_TLS leaves "RC4-MD5" and "RC4-SHA"
 * as recognised names that build an empty list, and NO_DES3_TLS_SUITES drops
 * the 3DES suites while 3DES itself stays compiled in. An algorithm the
 * baseline does not offer has nothing to exclude, so its case is skipped.
 *
 * Algorithm:
 *  1. Read the baseline from "DEFAULT".
 *  2. For each algorithm the baseline offers, exclude it from "DEFAULT" and
 *     from the other list-building keywords, and check it is gone while the
 *     list is not emptied.
 *  3. Check the exclusion does not take the other algorithms with it, beyond
 *     what the suites shared between them force.
 *  4. Check an exclusion on its own fails closed rather than quietly becoming
 *     "everything except this".
 *
 * @return  TEST_SUCCESS on success.
 */
int test_tls_cipher_list_exclusions(void)
{
    EXPECT_DECLS;
#ifdef TEST_TLS_CIPHER_LIST_EXCL
    CipherListSeen base;
    CipherListSeen seen;

    /* 1. Read the baseline from "DEFAULT". */
    ExpectIntEQ(test_tls_cipher_list_offer(&base, "DEFAULT"), 1);
    ExpectIntGT(base.suites, 0);

    /* 2. Each exclusion removes its own algorithm and does not empty the
     *    list. 3. It leaves the others, except where the only suite carrying
     *    one is also carrying the other - RC4-MD5 is both. */
    if (EXPECT_SUCCESS() && base.rc4) {
        ExpectIntEQ(test_tls_cipher_list_offer(&seen, "DEFAULT:!RC4"), 1);
        ExpectIntEQ(seen.rc4, 0);
        ExpectIntGT(seen.suites, 0);
        ExpectIntEQ(seen.md5, base.md5NoRc4);
        ExpectIntEQ(seen.des3, base.des3);

        ExpectIntEQ(test_tls_cipher_list_offer(&seen, "ALL:!RC4"), 1);
        ExpectIntEQ(seen.rc4, 0);
        ExpectIntGT(seen.suites, 0);

        /* HIGH additionally drops static RSA, so only the exclusion itself
         * is checked here. */
        ExpectIntEQ(test_tls_cipher_list_offer(&seen, "HIGH:!RC4"), 1);
        ExpectIntEQ(seen.rc4, 0);
    }
    if (EXPECT_SUCCESS() && base.md5) {
        ExpectIntEQ(test_tls_cipher_list_offer(&seen, "DEFAULT:!MD5"), 1);
        ExpectIntEQ(seen.md5, 0);
        ExpectIntGT(seen.suites, 0);
        ExpectIntEQ(seen.rc4, base.rc4NoMd5);
        ExpectIntEQ(seen.des3, base.des3);

        ExpectIntEQ(test_tls_cipher_list_offer(&seen, "ALL:!MD5"), 1);
        ExpectIntEQ(seen.md5, 0);
        ExpectIntGT(seen.suites, 0);
    }
    if (EXPECT_SUCCESS() && base.des3) {
        ExpectIntEQ(test_tls_cipher_list_offer(&seen, "DEFAULT:!3DES"), 1);
        ExpectIntEQ(seen.des3, 0);
        ExpectIntGT(seen.suites, 0);
        /* No 3DES suite carries RC4 or an MD5 MAC, so both survive whole. */
        ExpectIntEQ(seen.rc4, base.rc4);
        ExpectIntEQ(seen.md5, base.md5);

        ExpectIntEQ(test_tls_cipher_list_offer(&seen, "ALL:!3DES"), 1);
        ExpectIntEQ(seen.des3, 0);
        ExpectIntGT(seen.suites, 0);
    }

    /* "SHA" and "SHA1" are one token to OpenSSL, so both spellings have to
     * drop the SHA-1 suites. Matching only "SHA1" left "DEFAULT:!SHA" falling
     * through to the suite-name lookup, dropped while the call still reported
     * success - the same silent failure the keywords were added to fix. */
    if (EXPECT_SUCCESS() && base.sha1) {
        ExpectIntEQ(test_tls_cipher_list_offer(&seen, "DEFAULT:!SHA1"), 1);
        ExpectIntEQ(seen.sha1, 0);
        ExpectIntGT(seen.suites, 0);

        ExpectIntEQ(test_tls_cipher_list_offer(&seen, "DEFAULT:!SHA"), 1);
        ExpectIntEQ(seen.sha1, 0);
        ExpectIntGT(seen.suites, 0);
    }
    if (EXPECT_SUCCESS() && base.aes128) {
        ExpectIntEQ(test_tls_cipher_list_offer(&seen, "DEFAULT:!AES128"), 1);
        ExpectIntEQ(seen.aes128, 0);
        ExpectIntGT(seen.suites, 0);
    }

    /* 4. An exclusion on its own builds nothing, and fails closed. */
    ExpectIntEQ(test_tls_cipher_list_offer(&seen, "!RC4"), 0);
    ExpectIntEQ(test_tls_cipher_list_offer(&seen, "!MD5"), 0);
    ExpectIntEQ(test_tls_cipher_list_offer(&seen, "!3DES"), 0);
    ExpectIntEQ(test_tls_cipher_list_offer(&seen, "!SHA"), 0);

    /* A suite named outright is offered, unless an exclusion also names its
     * algorithm, which OpenSSL applies to the explicit list as well. Only
     * checked where the build has the suite: NO_OLD_TLS leaves "RC4-SHA" a
     * recognised name that builds an empty list. */
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(test_tls_cipher_list_offer(&seen, "RC4-SHA"), 1);
        if (EXPECT_SUCCESS() && (seen.suites > 0)) {
            ExpectIntEQ(seen.rc4, 1);
            ExpectIntEQ(test_tls_cipher_list_offer(&seen, "RC4-SHA:!RC4"), 0);
            ExpectIntEQ(seen.suites, 0);
        }
    }
#endif
    return EXPECT_RESULT();
}

/* WOLFSSL_OP_STRICT_EXTENSIONS: a ServerHello must not repeat an extension
 * type, nor carry one the client never offered (RFC 5246 7.4.1.4, RFC 8446
 * 4.2). Both are opt-in, so the default build must accept what it always did.
 *
 * The extension block is built by hand because no wolfSSL server produces
 * either shape; wolfssl_local_TLSX_Parse() is driven directly, which is where
 * both checks live.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_tls_strict_extensions(void)
{
    EXPECT_DECLS;
#if defined(HAVE_TLS_EXTENSIONS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CERTS) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    /* Two blocks of the same *unrecognized* type, each empty. A type wolfSSL
     * knows is already caught by the semaphore check in
     * wolfssl_local_TLSX_Parse() whatever
     * the option says; the gap this option closes is the unknown one. */
    static const byte dupExt[] = { 0x7a, 0x7a, 0x00, 0x00,
                                   0x7a, 0x7a, 0x00, 0x00 };
    /* One extension the client never sent. */
    static const byte unofferedExt[] = { 0x7a, 0x7b, 0x00, 0x00 };

    /* Default build: neither is rejected, so turning the option on is the only
     * thing that changes behaviour. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (EXPECT_SUCCESS()) {
        ExpectIntNE(wolfssl_local_TLSX_Parse(ssl, dupExt,
            (word16)sizeof(dupExt), server_hello, NULL),
            DUPLICATE_TLS_EXT_E);
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    ctx = NULL; ssl = NULL;

    /* With the option set, a repeated type is refused... */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (EXPECT_SUCCESS()) {
        ssl->options.mask |= (unsigned long)WOLFSSL_OP_STRICT_EXTENSIONS;
        ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, dupExt,
            (word16)sizeof(dupExt), server_hello, NULL),
            DUPLICATE_TLS_EXT_E);
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    ctx = NULL; ssl = NULL;

    /* ...and so is one the ClientHello never offered. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (EXPECT_SUCCESS()) {
        ssl->options.mask |= (unsigned long)WOLFSSL_OP_STRICT_EXTENSIONS;
        ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, unofferedExt,
            (word16)sizeof(unofferedExt), server_hello, NULL),
            EXT_NOT_ALLOWED);
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_set_mode() must change the mode of one connection.
 *
 * SSL_set_mode() is defined as a wolfSSL_ctrl() call, and wolfSSL_ctrl() had no
 * SSL_CTRL_MODE case, so it fell through to "Case not implemented" and returned
 * failure without touching anything. Only the WOLFSSL_CTX form worked, which
 * left no way to set a mode for a single connection.
 *
 * WOLFSSL_MODE_ENABLE_PARTIAL_WRITE is used here because it is visible through
 * the public API: wolfSSL_write_ex() treats a short write as a failure unless
 * the mode is set, and internally only one record goes out per call.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_tls_set_mode_partial_write(void)
{
    EXPECT_DECLS;
/* wolfSSL_set_mode()/wolfSSL_clear_mode() are compiled under the same
 * condition as the WOLFSSL_CTX pair they mirror. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    (defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
     defined(HAVE_MEMCACHED))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    /* Bigger than one record, so a partial write is a short one. */
    static byte payload[20000];
    size_t wr = 0;

    XMEMSET(payload, 'A', sizeof(payload));
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The CTX was never told to enable partial writes, so this connection
     * starts without it and writes everything in one call. */
    ExpectIntEQ(wolfSSL_write_ex(ssl_c, payload, sizeof(payload), &wr), 1);
    ExpectIntEQ(wr, sizeof(payload));
    test_memio_clear_buffer(&test_ctx, 0);

    /* Now set the mode on the connection alone, through the same entry point an
     * OpenSSL-compatible caller uses. SSL_set_mode() is a macro and is only
     * defined for OPENSSL_ALL and friends, so test for it directly rather than
     * trying to restate its condition. */
#ifdef SSL_set_mode
    ExpectIntEQ(SSL_set_mode(ssl_c, SSL_MODE_ENABLE_PARTIAL_WRITE),
        WOLFSSL_MODE_ENABLE_PARTIAL_WRITE);
#else
    ExpectIntEQ(wolfSSL_set_mode(ssl_c, WOLFSSL_MODE_ENABLE_PARTIAL_WRITE),
        WOLFSSL_MODE_ENABLE_PARTIAL_WRITE);
#endif
    wr = 0;
    ExpectIntEQ(wolfSSL_write_ex(ssl_c, payload, sizeof(payload), &wr), 1);
    /* One record went out rather than the whole buffer, and the short write is
     * reported as success because the mode says to expect it. */
    ExpectIntGT(wr, 0);
    ExpectIntLT(wr, sizeof(payload));
    test_memio_clear_buffer(&test_ctx, 0);

    /* The CTX is untouched, so a second connection made from it still writes
     * everything - this is per-connection state, not a back door to the CTX.
     * test_memio_setup() reuses a CTX that is already non-NULL. */
    if (EXPECT_SUCCESS()) {
        WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
        struct test_memio_ctx test_ctx2;
        size_t wr2 = 0;

        XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
        ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2,
            &ssl_s2, wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_write_ex(ssl_c2, payload, sizeof(payload), &wr2),
            1);
        ExpectIntEQ(wr2, sizeof(payload));
        wolfSSL_free(ssl_c2);
        wolfSSL_free(ssl_s2);
    }

    /* And clearing it puts the connection back. */
    ExpectIntEQ(wolfSSL_clear_mode(ssl_c, WOLFSSL_MODE_ENABLE_PARTIAL_WRITE),
        0);
    wr = 0;
    ExpectIntEQ(wolfSSL_write_ex(ssl_c, payload, sizeof(payload), &wr), 1);
    ExpectIntEQ(wr, sizeof(payload));

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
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

/* The keying-material exporter is not capped at 224 bytes below TLS 1.2.
 *
 * wc_PRF_TLSv1() rejected any digLen above MAX_PRF_DIG, the constant sizing the
 * fixed buffer that holds the SHA half of its XOR. That turned a buffer bound
 * into a limit on exporter output: RFC 5705 sets none, and TLS 1.2 - which uses
 * a different PRF path - had no such ceiling, so the same call succeeded at
 * TLS 1.2 and failed at TLS 1.0/1.1.
 *
 * Exports on both ends and compares, so a silently wrong answer fails too, not
 * just a refused one.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_tls_export_keying_material_large(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(HAVE_KEYING_MATERIAL) && !defined(NO_OLD_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    /* 1024 is what BoGo asks for; well past the old 224-byte bound. */
    static byte outC[1024];
    static byte outS[1024];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_1_client_method, wolfTLSv1_1_server_method), 0);
    /* The exporter needs the handshake randoms kept. */
    if (EXPECT_SUCCESS()) {
        wolfSSL_KeepArrays(ssl_c);
        wolfSSL_KeepArrays(ssl_s);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    XMEMSET(outC, 0, sizeof(outC));
    XMEMSET(outS, 0, sizeof(outS));
    ExpectIntEQ(wolfSSL_export_keying_material(ssl_c, outC, sizeof(outC),
            "label", 5, (const unsigned char*)"context", 7, 1),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_export_keying_material(ssl_s, outS, sizeof(outS),
            "label", 5, (const unsigned char*)"context", 7, 1),
                WOLFSSL_SUCCESS);
    /* Both ends derive the same material, and it is not left as zeros. */
    ExpectIntEQ(XMEMCMP(outC, outS, sizeof(outC)), 0);
    if (EXPECT_SUCCESS()) {
        static byte zeros[1024];
        XMEMSET(zeros, 0, sizeof(zeros));
        ExpectIntNE(XMEMCMP(outC, zeros, sizeof(outC)), 0);
    }

    /* A small request still works, so the fixed-buffer path is intact. */
    ExpectIntEQ(wolfSSL_export_keying_material(ssl_c, outC, 32,
            "label", 5, (const unsigned char*)"context", 7, 1),
                WOLFSSL_SUCCESS);

#if defined(WOLFSSL_ALLOW_SSLV3) && !defined(NO_OLD_TLS)
    /* SSL 3.0 has no exporter, so it must be refused at any size. Before the
     * PRF bound was lifted, a 1024-byte request happened to fail here for the
     * wrong reason; a small one succeeded and returned meaningless bytes. */
    if (EXPECT_SUCCESS()) {
        WOLFSSL_CTX *ctx_c3 = NULL, *ctx_s3 = NULL;
        WOLFSSL *ssl_c3 = NULL, *ssl_s3 = NULL;
        struct test_memio_ctx test_ctx3;

        XMEMSET(&test_ctx3, 0, sizeof(test_ctx3));
        ExpectIntEQ(test_memio_setup(&test_ctx3, &ctx_c3, &ctx_s3, &ssl_c3,
            &ssl_s3, wolfSSLv3_client_method, wolfSSLv3_server_method), 0);
        if (EXPECT_SUCCESS()) {
            wolfSSL_KeepArrays(ssl_c3);
            wolfSSL_KeepArrays(ssl_s3);
        }
        ExpectIntEQ(test_memio_do_handshake(ssl_c3, ssl_s3, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_export_keying_material(ssl_c3, outC, 32,
                "label", 5, (const unsigned char*)"context", 7, 1),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_export_keying_material(ssl_c3, outC, sizeof(outC),
                "label", 5, (const unsigned char*)"context", 7, 1),
            WOLFSSL_FAILURE);
        wolfSSL_free(ssl_c3);
        wolfSSL_CTX_free(ctx_c3);
        wolfSSL_free(ssl_s3);
        wolfSSL_CTX_free(ctx_s3);
    }
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A ClientHello naming a version newer than the server knows gets the server's
 * highest, not a refusal.
 *
 * RFC 5246 E.1: "A TLS server can also receive a ClientHello containing a
 * version number greater than the highest version supported by the server. ...
 * the server MUST reply according to the highest version it supports."
 *
 * wolfSSL rejected every client_version whose major was not 3. That check was
 * added for a real bug - a client_version of 0x0200 fell through to minor-only
 * downgrade logic and got negotiated as SSL 3.0 - but it is only correct in the
 * downward direction. A client offering 0x0400 could not connect at all.
 *
 * Both directions are checked here: 0x0400 negotiates, 0x0200 is still refused.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_tls_client_version_major(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
    size_t i;
    /* {client_version, expect the server to answer} */
    struct {
        byte major;
        byte minor;
        int  accept;
    } cases[] = {
        { 0x04, 0x00, 1 },   /* newer than anything: answer with our highest */
        { 0x02, 0x00, 0 },   /* SSLv2: no common version, refuse */
    };

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL_CTX *ctx_s = NULL;
        WOLFSSL *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        /* Minimal ClientHello: one suite, no extensions, no session id. */
        byte hello[] = {
            0x16, 0x03, 0x01, 0x00, 0x2d,             /* record header */
            0x01, 0x00, 0x00, 0x29,                   /* client_hello, len 41 */
            0x00, 0x00,
                /* client_version <- set */
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,   /* random */
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
            0x00,                                     /* session id len */
            0x00, 0x02, 0x00, 0x2f,                   /* suites: AES128-SHA */
            0x01, 0x00                                /* compression: null */
        };
        int ret;

        hello[9]  = cases[i].major;
        hello[10] = cases[i].minor;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                (const char*)hello, sizeof(hello)), 0);
        ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
            NULL, wolfTLSv1_2_server_method), 0);

        ret = wolfSSL_accept(ssl_s);
        /* Either way the handshake cannot finish - there is no real client -
         * but a refused version fails with VERSION_ERROR where an accepted one
         * runs on and stops for want of the rest of the client's flight. */
        ExpectIntNE(ret, WOLFSSL_SUCCESS);
        if (cases[i].accept) {
            ExpectIntNE(wolfSSL_get_error(ssl_s, ret),
                        WC_NO_ERR_TRACE(VERSION_ERROR));
            /* Answered at the server's own maximum. */
            ExpectIntEQ(ssl_s->version.minor, TLSv1_2_MINOR);
        }
        else {
            ExpectIntEQ(wolfSSL_get_error(ssl_s, ret),
                        WC_NO_ERR_TRACE(VERSION_ERROR));
        }

        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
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
     * handshake resumable as well. The negative internal code is what gets
     * stored: CertSetupCbWrapper() and CompleteCertificateRequest() have to
     * return something a caller testing for < 0 reads as an error, and
     * wolfSSL_get_error() maps it back to the positive
     * WOLFSSL_ERROR_WANT_X509_LOOKUP for the application. */
    if (ssl_c != NULL)
        ssl_c->error = WC_NO_ERR_TRACE(WOLFSSL_ERROR_WANT_X509_LOOKUP_E);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(test_ctx.s_len, len);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->error,
            WC_NO_ERR_TRACE(WOLFSSL_ERROR_WANT_X509_LOOKUP_E));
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

int test_tls12_zero_length_peer_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && !defined(WOLFSSL_NO_CLIENT_AUTH)
    /* RFC 5246 Section 7.4.2 declares the certificate in a certificate_list as
     * opaque ASN.1Cert<1..2^24-1>, so an entry of length 0 is below the
     * declared minimum. RFC 5246 Section 7.2.2 defines decode_error as the
     * alert for a field outside its specified range, which is what tlsfuzzer's
     * test-certificate-malformed.py "sanity - empty client cert" probe expects.
     *
     * Before ProcessPeerCerts() checked the lower bound, the zero-length entry
     * was handed to the ASN.1 parser, whose content error became the generic
     * handshake_failure. An empty certificate_list is a different message and
     * stays legal - listSz of 0 never enters the loop - so this pins the
     * distinction rather than "the handshake failed somehow". */
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* msg = NULL;
    int msgSz = 0;
    int i;
    int certIdx = -1;
    int off = 0;
    byte* b = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* Server asks for a client certificate so the client sends the message
     * this test rewrites. */
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                    WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
                    WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
                    TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
                    TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);

    /* One handshake message per record, so the Certificate can be rewritten
     * without disturbing the messages around it. */
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_c), 1);

    /* ClientHello. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* ServerHello .. CertificateRequest .. ServerHelloDone. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Certificate, ClientKeyExchange, CertificateVerify, CCS, Finished. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* Locate the client's Certificate record. */
    for (i = 0; test_memio_get_message(&test_ctx, 0, &msg, &msgSz, i) == 0;
            i++) {
        if ((msgSz >= 15) && ((byte)msg[0] == handshake) &&
                ((byte)msg[5] == certificate)) {
            certIdx = i;
            break;
        }
    }
    ExpectIntGE(certIdx, 0);

    if (EXPECT_SUCCESS()) {
        b = (byte*)msg;
        off = (int)(b - test_ctx.s_buff);
        /* record hdr[5] | hs hdr[4] | certificate_list len[3] | cert len[3].
         * All three lengths agree - 6 bytes of handshake body holding a
         * 3-byte list that holds one 3-byte header declaring a 0-byte
         * certificate - so nothing but the lower bound rejects this. */
        b[3] = 0x00; b[4] = 0x0A;               /* record length 10 */
        b[5] = certificate;
        b[6] = 0x00; b[7] = 0x00; b[8] = 0x06;  /* handshake length 6 */
        b[9] = 0x00; b[10] = 0x00; b[11] = 0x03;/* certificate_list length 3 */
        b[12] = 0x00; b[13] = 0x00; b[14] = 0x00;/* certificate length 0 */
        /* Drop the rest of the flight: the server must reject the Certificate
         * before it reaches the CCS and Finished that followed it. */
        test_ctx.s_len = off + 15;
    }

    /* The message is rejected... */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    /* ...as a malformed message rather than a bad certificate... */
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WC_NO_ERR_TRACE(BUFFER_ERROR));
    /* ...the peer was not authenticated... */
    ExpectIntEQ(ssl_s->options.peerAuthGood, 0);

    /* ...and the alert on the wire is decode_error, not handshake_failure. */
    if (EXPECT_SUCCESS()) {
        int found = 0;
        for (i = 0; test_memio_get_message(&test_ctx, 1, &msg, &msgSz, i) == 0;
                i++) {
            if ((msgSz >= 7) && ((byte)msg[0] == alert)) {
                ExpectIntEQ((byte)msg[5], alert_fatal);
                ExpectIntEQ((byte)msg[6], decode_error);
                found = 1;
            }
        }
        ExpectIntEQ(found, 1);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_tls12_malformed_peer_cert_alert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    (defined(WOLFSSL_EXTRA_ALERTS) || defined(OPENSSL_EXTRA) || \
     defined(OPENSSL_EXTRA_X509_SMALL))
    /* A Certificate message whose TLS lengths are all consistent but whose
     * certificate is not valid ASN.1. RFC 5246 Section 7.2.2 reserves
     * decode_error for a field out of range or a message of incorrect length;
     * "a certificate was corrupt" is bad_certificate, which is what the
     * tlsfuzzer probes "fuzz empty certificate - overall 8, certs 5, cert 2"
     * and "overall 7, certs 4, cert 1" expect.
     *
     * ProcessPeerCerts() parses the peer certificate twice - once early for
     * the trusted-peer/untrusted-depth check and once for real - and only the
     * second reported the failure through DoCertFatalAlert(). The first fell
     * through to the generic mapping and said decode_error, so the alert the
     * peer saw depended on which parse ran first; that is why those probes
     * were intermittent rather than steadily wrong. */
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* msg = NULL;
    int msgSz = 0;
    int i;
    int certIdx = -1;
    int off = 0;
    byte* b = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                    WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
                    WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
                    TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
                    TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_c), 1);

    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    for (i = 0; test_memio_get_message(&test_ctx, 0, &msg, &msgSz, i) == 0;
            i++) {
        if ((msgSz >= 17) && ((byte)msg[0] == handshake) &&
                ((byte)msg[5] == certificate)) {
            certIdx = i;
            break;
        }
    }
    ExpectIntGE(certIdx, 0);

    if (EXPECT_SUCCESS()) {
        b = (byte*)msg;
        off = (int)(b - test_ctx.s_buff);
        /* record hdr[5] | hs hdr[4] | list len[3] | cert len[3] | cert[2].
         * 2 + 3 = 5 = certificate_list length, 3 + 5 = 8 = handshake length,
         * 4 + 8 = 12 = record length: every length agrees, so the only thing
         * wrong is that 0x00 0x00 is not a certificate. */
        b[3] = 0x00; b[4] = 0x0C;                 /* record length 12 */
        b[5] = certificate;
        b[6] = 0x00; b[7] = 0x00; b[8] = 0x08;    /* handshake length 8 */
        b[9] = 0x00; b[10] = 0x00; b[11] = 0x05;  /* certificate_list len 5 */
        b[12] = 0x00; b[13] = 0x00; b[14] = 0x02; /* certificate length 2 */
        b[15] = 0x00; b[16] = 0x00;               /* not ASN.1 */
        test_ctx.s_len = off + 17;
    }

    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(ssl_s->options.peerAuthGood, 0);

    /* The alert names the certificate, not the encoding. */
    if (EXPECT_SUCCESS()) {
        int found = 0;
        for (i = 0; test_memio_get_message(&test_ctx, 1, &msg, &msgSz, i) == 0;
                i++) {
            if ((msgSz >= 7) && ((byte)msg[0] == alert)) {
                ExpectIntEQ((byte)msg[5], alert_fatal);
                ExpectIntEQ((byte)msg[6], bad_certificate);
                found = 1;
            }
        }
        ExpectIntEQ(found, 1);
    }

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

/* wolfSSL_clear() must not move a fixed-version object to another version.
 *
 * The clear recomputes the version so a lowering done by
 * SetAlertVersionToPeer() does not outlive the connection. For an object that
 * cannot downgrade that recomputation has to be able to raise the version
 * only, because the two values it is built from are both wrong for such an
 * object in the other direction: SslAllowedMinor() walks down to minDowngrade,
 * and SslMaxMinor() reads options.methodMinor, which wolfSSL_SetVersion() does
 * not update.
 *
 * Algorithm:
 *   1. A fixed TLS 1.2 object with TLS 1.2 masked off keeps TLS 1.2, rather
 *      than being stepped down to a version it was never configured for.
 *   2. A version raised with wolfSSL_SetVersion() survives a clear.
 *
 * @return  EXPECT_RESULT() of the checks.
 */
int test_tls_clear_keeps_fixed_version(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_TLS12) \
    && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    /* 1. The object's own version is masked off. Walking down from it would
     *    connect at a lower version, where an object that had not been
     *    cleared fails with VERSION_ERROR. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_options(ssl, WOLFSSL_OP_NO_TLSv1_2) &
        WOLFSSL_OP_NO_TLSv1_2, WOLFSSL_OP_NO_TLSv1_2);
    ExpectIntEQ(wolfSSL_clear(ssl), WOLFSSL_SUCCESS);
    if (ssl != NULL)
        ExpectIntEQ(ssl->version.minor, TLSv1_2_MINOR);
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

#ifdef WOLFSSL_TLS13
    /* 2. wolfSSL_SetVersion() raised the version above the method's. It sets
     *    maxVersionMinor and clears downgrade, but leaves methodMinor, so a
     *    recomputation that trusted methodMinor would undo it. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_3), WOLFSSL_SUCCESS);
    if (ssl != NULL)
        ExpectIntEQ(ssl->version.minor, TLSv1_3_MINOR);
    ExpectIntEQ(wolfSSL_clear(ssl), WOLFSSL_SUCCESS);
    if (ssl != NULL)
        ExpectIntEQ(ssl->version.minor, TLSv1_3_MINOR);
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
#endif
#endif
    return EXPECT_RESULT();
}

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
        *row = HashObject(ssl_s->session->sessionID, ID_LEN, &error) %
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

#ifdef WOLFSSL_TLS12_ALPN_BINDS_SESSION
    /* With ALPN bound to the session, the server falls back to a full
     * handshake because the negotiated ALPN does not match the ALPN bound to
     * the cached session. Both sides report no resumption. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);
#else
    /* Default: ALPN does not bind the session. RFC 7301 3.1 - the extension
     * "does not establish properties of the session, only of the connection",
     * and on resumption "the previous contents of this extension are
     * irrelevant". The session resumes and the connection simply uses the newly
      * negotiated protocol. Contrast
      * test_tls12_session_id_resumption_sni_mismatch,
     * where RFC 6066 3 does require the full handshake. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 1);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);
#endif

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

/* Test the TLS 1.2 peerAuthGood fail-safe checks directly on both sides.
 * The client branch sets NO_PEER_VERIFY; the server branch returns a generic
 * fatal error from TICKET_SENT before sending its Finished. */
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

/* RFC 5246 7.4.1.3 / F.1.4: an abbreviated handshake reuses the session's
 * master secret without a fresh key exchange, so the ServerHello must name the
 * same protocol version the session was established with. Accepting a
 * different one lets an active attacker move a TLS 1.2 session down to TLS 1.0
 * or SSL 3.0 and inherit its secret. OpenSSL reports this as
 * OLD_SESSION_VERSION_NOT_RETURNED.
 *
 * The mismatch is staged the way test_tls12_resume_ticket_wrong_suite() stages
 * a suite mismatch: set the session, start the handshake, then move the cached
 * version. The ClientHello and ServerHello are both still TLS 1.2, but the
 * session now claims TLS 1.1 - exactly the state a downgraded resumption
 * produces. */
/* A ticket resumption is a property of one connection, not of the object that
 * served it. ticketResumed is set in TLSX_SessionTicket_Parse() beside
 * useTicket, and the decisions that read it - whether to look the offered
 * session ID up in the cache, or to resume from ssl->session - have to see
 * this hello's answer, not the last one's. Left set on a reused server, a
 * plain session-ID offer resumes the previous peer's session instead of the
 * cache entry the client named.
 *
 * Both reset sites are covered: wolfSSL_clear(), and the per-hello clear in
 * DoClientHello() that an SCR deliberately skips.
 */
/* State that belongs to one connection and must not reach the next one on a
 * reused object.
 *
 * The lifetime DoS budgets survive everything inside a connection - that is
 * what makes them work - but a wolfSSL_clear() hands the object to a new peer,
 * and with WOLFSSL_ALERT_COUNT_MAX at its default of 5 the bounds are 50
 * warning alerts and 5 refused renegotiations. Carried over, a long-lived
 * reused object would start failing connections that had done nothing.
 *
 * The certificate callback deferral markers are the same kind of thing: they
 * say a callback asked to be called again during the handshake that just
 * ended. Left set, the retry blocks in wolfSSL_accept()/wolfSSL_connect() run
 * the tail of DoClientHello() or DoCertificateRequest() on the next handshake,
 * before the message those tails belong to has been received.
 */
int test_tls_clear_resets_per_connection_state(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && !defined(NO_AES) && \
    !defined(NO_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* As a peer that spent the connection misbehaving would leave them. */
    if (ssl_s != NULL) {
        ssl_s->options.alertCount = 1;
        ssl_s->options.alertCountTotal = WOLFSSL_ALERT_COUNT_MAX * 10;
        ssl_s->options.renegRefuseCount = WOLFSSL_ALERT_COUNT_MAX;
    #ifdef WOLFSSL_CERT_SETUP_CB
        /* As an object cleared while a certificate callback was still
         * deferring would be left. */
        ssl_s->options.certSetupCbPending = 1;
        ssl_s->options.certReqCbPending = 1;
    #endif
    }

    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->options.alertCount, 0);
        ExpectIntEQ(ssl_s->options.alertCountTotal, 0);
        ExpectIntEQ(ssl_s->options.renegRefuseCount, 0);
    #ifdef WOLFSSL_CERT_SETUP_CB
        ExpectIntEQ(ssl_s->options.certSetupCbPending, 0);
        ExpectIntEQ(ssl_s->options.certReqCbPending, 0);
    #endif
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A fatal alert is sent at a version the peer will understand, which
 * SetAlertVersionToPeer() arranges by lowering ssl->version - and on a
 * version-mismatch error it is still lowered when the error returns. A
 * fixed-version object must not carry that into its next connection: the
 * version it offers is its own configuration, not the one a peer named while
 * being rejected for it.
 *
 * The lowering is applied here rather than driven through a handshake. For it
 * to come from a peer, a ServerHello body has to name a version the record
 * layer's own version check accepts, since that check runs first and returns
 * VERSION_ERROR on its own - a well-behaved server never sends that
 * combination, and the ones that do are BoGo's crafted peers rather than
 * anything test_memio can build from a wolfSSL server.
 */
int test_tls_alert_version_not_kept(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS) && \
    !defined(NO_RSA) && !defined(NO_AES) && !defined(NO_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    /* A client fixed at TLS 1.2: no downgrade, so its version is settled by
     * its configuration and nothing a peer says may move it. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->options.downgrade, 0);

    /* As SetAlertVersionToPeer() leaves it after a rejected ServerHello. */
    if (ssl_c != NULL)
        ssl_c->version.minor = TLSv1_1_MINOR;

    /* Clearing for reuse puts the configured version back ... */
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->version.minor, TLSv1_2_MINOR);

    /* ... and the next ClientHello offers it, so the TLS 1.2-only server -
     * which would reject a TLS 1.1 hello - completes the handshake. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_tls12_ticket_resumed_reset(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_RSA) && \
    !defined(NO_AES) && !defined(NO_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL *ssl_c3 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    /* First handshake: establish a ticket-based TLS 1.2 session. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    /* Second handshake resumes from the ticket, so the server records it. */
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 1);
    if (ssl_s2 != NULL)
        ExpectIntEQ(ssl_s2->options.ticketResumed, 1);

    /* Clearing the server for reuse has to forget it. */
    ExpectIntEQ(wolfSSL_clear(ssl_s2), WOLFSSL_SUCCESS);
    if (ssl_s2 != NULL)
        ExpectIntEQ(ssl_s2->options.ticketResumed, 0);

    /* And so does the next ClientHello, for an object handed on without a
     * clear. Forced back on here so this covers the DoClientHello() reset
     * rather than the one just checked above. The third client is a fresh
     * one that never asked for a ticket: its hello cannot set the flag, so
     * only the reset can clear it. */
    if (ssl_s2 != NULL)
        ssl_s2->options.ticketResumed = 1;
#ifdef WOLFSSL_BLIND_PRIVATE_KEY
    /* The handshake unloaded the object-owned blinded key: reload it so the
     * object can be reused. */
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s2, svrKeyFile, CERT_FILETYPE),
            WOLFSSL_SUCCESS);
#endif
#ifndef NO_DH
    /* The handshake released the DH params: re-arm like test_memio_setup. */
    if (ssl_s2 != NULL)
        SetDH(ssl_s2);
#endif
    test_memio_clear_buffer(&test_ctx2, 0);
    test_memio_clear_buffer(&test_ctx2, 1);
    ExpectNotNull(ssl_c3 = wolfSSL_new(ctx_c));
    wolfSSL_SetIOWriteCtx(ssl_c3, &test_ctx2);
    wolfSSL_SetIOReadCtx(ssl_c3, &test_ctx2);
    ExpectIntEQ(test_memio_do_handshake(ssl_c3, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c3), 0);
    if (ssl_s2 != NULL)
        ExpectIntEQ(ssl_s2->options.ticketResumed, 0);

    wolfSSL_SESSION_free(sess);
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

int test_tls12_resume_version_mismatch(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_RSA) && \
    !defined(NO_AES) && !defined(NO_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL *ssl_c3 = NULL, *ssl_s3 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;
    struct test_memio_ctx test_ctx3;
    int ret;

    /* First handshake: establish a ticket-based TLS 1.2 session. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    /* Case 1 - session records a different version than the one negotiated on
     * the resumed connection. Must be refused. */
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    /* Put the ClientHello on the wire before moving the cached version. The
     * version reconciliation that runs once at the start of the handshake
     * (SslReconcileVersion()) declines a session whose version this connection
     * is not going to offer, so a session moved to TLS 1.1 beforehand makes
     * the client simply do a full handshake - no resumption, nothing for the
     * check below to catch. Moving it afterwards leaves the state a downgraded
     * resumption actually produces: the hello went out as TLS 1.2 and the
     * server answers an abbreviated handshake at a version the session was
     * never established with. That is the half a hostile server controls, and
     * the half the client has to refuse. */
    ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
    if ((ssl_c2 != NULL) && (ssl_c2->session != NULL))
        ssl_c2->session->version.minor = TLSv1_1_MINOR;
    ret = test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL);
    ExpectIntNE(ret, 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));

    /* Case 2 - an untouched session still resumes, so the new check does not
     * break ordinary resumption. ssl_c2 holds a reference to the very same
     * session object, so put the version back first. */
    if (sess != NULL)
        sess->version.minor = TLSv1_2_MINOR;

    XMEMSET(&test_ctx3, 0, sizeof(test_ctx3));
    ExpectIntEQ(test_memio_setup(&test_ctx3, &ctx_c, &ctx_s, &ssl_c3, &ssl_s3,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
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

/* A cipher suite may only be used with the versions it is defined for. AEAD
 * suites (RFC 5288 / RFC 5289) and the SHA-256 / SHA-384 HMAC suites (RFC 5246
 * A.5) are TLS 1.2 and later only. A server answering with a TLS 1.1
 * ServerHello that names one of them is offering a suite whose record
 * protection and PRF are undefined for that version; the client must refuse
 * rather than derive keys anyway.
 *
 * The ServerHello is injected so the peer can misbehave in a way a wolfSSL
 * server never would. The suite is one the client really did offer, so the
 * existing "suite must come from our ClientHello" check passes first and this
 * isolates the version binding. */
int test_tls12_suite_version_mismatch(void)
{
    EXPECT_DECLS;
/* Skipped where the build opts into pre-TLS-1.2 AEAD or SHA-2 suites: there
 * the suite this offers is one the build advertises, so it is not refused.
 * Needs TLS 1.1 to be built: the crafted ServerHello names it, and
 * wolfSSL_SetMinVersion() has to accept it for the suite check to be what
 * fires. NO_OLD_TLS builds have no TLS 1.1 to allow. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) &&                          \
    !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_RSA) && !defined(NO_AES) && defined(HAVE_AESGCM) && \
    !defined(NO_SHA256) && defined(HAVE_ECC) && !defined(NO_OLD_TLS) && \
    !defined(WOLFSSL_OLDTLS_AEAD_CIPHERSUITES) && \
    !defined(WOLFSSL_OLDTLS_SHA2_CIPHERSUITES) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    /* ServerHello: version TLS 1.1, suite ECDHE_RSA_AES128_GCM_SHA256. */
    const byte badServerHello[] = {
        /* record header: handshake, TLS 1.1, length 0x31 (4 + 45) */
        0x16, 0x03, 0x02, 0x00, 0x31,
        /* handshake header: ServerHello, body length 45 */
        0x02, 0x00, 0x00, 0x2d,
        /* server version: TLS 1.1 */
        0x03, 0x02,
        /* random: 32 bytes */
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        /* session id length: 0 */
        0x00,
        /* cipher suite: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 */
        0xc0, 0x2f,
        /* compression method: null */
        0x00,
        /* extensions, total length 5: empty renegotiation_info. Required or
         * the client rejects the ServerHello with SECURE_RENEGOTIATION_E
         * before the suite is ever looked at (RFC 5746). */
        0x00, 0x05,
        0xff, 0x01, 0x00, 0x01, 0x00,
    };
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL *ssl_c = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
                    wolfSSLv23_client_method, NULL), 0);
    /* Allow the TLS 1.1 ServerHello through the version check so the suite
     * check is what has to fire. Set it on the SSL, not the CTX: ssl_c already
     * exists, so a CTX-level change would not reach it. */
    ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, WOLFSSL_TLSV1_1),
            WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c,
            "ECDHE-RSA-AES128-GCM-SHA256"), WOLFSSL_SUCCESS);

    /* Queue the crafted ServerHello, then let the client write its
     * ClientHello and read the reply in one go. */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
            (const char*)badServerHello, sizeof(badServerHello)), 0);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ssl_c->error, WC_NO_ERR_TRACE(MATCH_SUITE_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* RFC 4492 5.4 / RFC 8422 5.4: the curve named in the ServerKeyExchange must
 * be one the client advertised in supported_groups. Validating only that
 * wolfSSL knows the curve would let a server ignore the client's configured
 * preferences and pick anything it liked.
 *
 * A well-behaved wolfSSL server always honours the client's list, so the
 * mismatch is staged from the client side: let the ClientHello go out
 * normally, then rewrite the names in the client's own advertised-group list
 * so that whatever curve the server picks from the real ClientHello is no
 * longer one this client claims to have offered. The ServerKeyExchange parser
 * then has to reject it. */
/* A peer's ECDSA certificate must sit on a curve we advertised.
 *
 * RFC 4492 5.1 scopes supported_groups to the curves we accept for ECDH and
 * for the ECDSA keys in the peer's certificates. The sibling test below covers
 * the ServerKeyExchange curve; this covers the certificate, a different path
 * (ProcessPeerCertDecodeKey).
 *
 * The two have to be separated deliberately, because both report
 * ECC_CURVE_ERROR: the client advertises only P-384, so the key exchange has a
 * curve it can legitimately use, while the server's certificate is on P-256 and
 * only the certificate check can object. Rewriting the advertised list after
 * the fact - what the sibling test does - would trip both.
 */
int test_tls12_peer_cert_curve_not_advertised(void)
{
    EXPECT_DECLS;
/* wolfSSL_set1_groups_list() is declared under OPENSSL_EXTRA. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ECC) && \
    defined(HAVE_SUPPORTED_CURVES) && !defined(NO_AES) && \
    !defined(NO_SHA256) && defined(HAVE_AESGCM) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && defined(HAVE_ECC384) && \
    defined(OPENSSL_EXTRA) && \
    defined(BUILD_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
    const char* suite = "ECDHE-ECDSA-AES128-GCM-SHA256";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    /* Server certificate is ECDSA on P-256 (certs/server-ecc). */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_s, eccCertFile,
                    TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, eccKeyFile,
                    TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caEccCertFile, NULL),
                    WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, suite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, suite), WOLFSSL_SUCCESS);
    /* Advertise P-384 only: usable for the key exchange, but not the curve the
     * server's certificate is on. set1_groups_list() replaces the list, which
     * UseSupportedCurve() does not - it appends, leaving P-256 on offer. */
    ExpectIntEQ(wolfSSL_set1_groups_list(ssl_c, "P-384"), WOLFSSL_SUCCESS);
    /* Verify the chain too, so the handshake fails on the curve rather than
     * on an untrusted certificate. The check itself does not depend on this. */
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(ECC_CURVE_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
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

int test_tls12_ske_curve_not_advertised(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ECC) && \
    defined(HAVE_SUPPORTED_CURVES) && !defined(NO_RSA) && !defined(NO_AES) && \
    !defined(NO_SHA256) && defined(HAVE_AESGCM) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    const char* suite = "ECDHE-RSA-AES128-GCM-SHA256";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    TLSX* ext = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, suite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, suite), WOLFSSL_SUCCESS);

    /* Send the ClientHello with the real group list. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

    /* Now make the client's record of what it advertised disagree with the
     * ClientHello already on the wire: 0xFFFF is not a real group, so no
     * curve the server can choose will match. */
    if (EXPECT_SUCCESS() && (ssl_c != NULL)) {
        for (ext = ssl_c->extensions; ext != NULL; ext = ext->next) {
            if (ext->type == TLSX_SUPPORTED_GROUPS) {
                SupportedCurves* curves = (SupportedCurves*)ext->data;
                word16 ci;
                for (ci = 0; curves != NULL && ci < curves->count; ci++) {
                    curves->name[ci] = 0xFFFF;
                }
            }
        }
    }

    /* Server answers the original ClientHello, picking a curve it really did
     * offer, and waits for the ClientKeyExchange. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

    /* The client must refuse the ServerKeyExchange curve. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(ECC_CURVE_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* RFC 5246 7.2.2: a ClientHello naming a version the server cannot negotiate
 * must be refused with a fatal protocol_version alert. The major number has to
 * be checked before the minor number means anything - a client_version of
 * 0x0200 (major 2) was previously carried into the downgrade logic, which
 * compares minor numbers only, and was negotiated as SSL 3.0 because 0x00
 * happens to be SSLv3_MINOR. */
int test_tls_client_version_bad_major(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS)
    /* ClientHello carrying client_version 0x0200. */
    const byte badClientHello[] = {
        /* record header: handshake, TLS 1.2, length 0x2d (4 + 41). The record
         * layer version is a separate field from client_version below and has
         * to be one the server will accept, or the record is dropped before
         * version negotiation is ever reached. */
        0x16, 0x03, 0x03, 0x00, 0x2d,
        /* handshake header: ClientHello, body length 41 */
        0x01, 0x00, 0x00, 0x29,
        /* client version 0x0202. Major 2 is not a protocol family we
         * speak. The minor (2) deliberately matches TLSv1_1_MINOR: with no
         * major check the downgrade logic compares only the minor and
         * negotiates TLS 1.1, so this value separates the fix from the
         * pre-existing minimum-version rejection. */
        0x02, 0x02,
        /* random: 32 bytes */
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        /* session id length: 0 */
        0x00,
        /* cipher suites length 2: TLS_RSA_WITH_AES_128_CBC_SHA */
        0x00, 0x02, 0x00, 0x2f,
        /* compression methods: 1 entry, null */
        0x01, 0x00,
    };
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)badClientHello, sizeof(badClientHello)), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
                    NULL, wolfSSLv23_server_method), 0);
    /* Permit a TLS 1.1 downgrade, so a server without the major check would
     * take 0x0202 for TLS 1.1 instead of stopping at the configured minimum
     * version. */
    ExpectIntEQ(wolfSSL_SetMinVersion(ssl_s, WOLFSSL_TLSV1_1),
            WOLFSSL_SUCCESS);
    /* Cap at TLS 1.2 so the record version above is the one the server
     * expects for its initial state. */
    ExpectIntNE(wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TLSv1_3), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(VERSION_ERROR));

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12)
/* Pull the offered cipher suites out of a ClientHello sitting in a memio
 * buffer. Returns the ClientHello's client_version, or 0 if the buffer does
 * not hold a parseable ClientHello. The suites are written to the caller's
 * array with the count returned through suiteCnt.
 *
 * The suite list is what actually goes on the wire, so this is the honest
 * place to assert what a client offered - ssl->suites can be rebuilt after
 * the hello is composed. */
TEST_TLS_UNUSED
static word16 test_tls_parse_client_hello_suites(const byte* buf, int len,
    word16* suites, int suiteMax, int* suiteCnt)
{
    word16 vers;
    word16 listLen;
    int    idx;
    int    i;

    *suiteCnt = 0;
    /* record(5) + hs hdr(4) + version(2) + random(32) + session id len(1) */
    if (len < 5 + 4 + 2 + RAN_LEN + 1)
        return 0;
    if ((buf[0] != handshake) || (buf[5] != client_hello))
        return 0;

    vers = (word16)((buf[9] << 8) | buf[10]);
    idx  = 5 + 4 + 2 + RAN_LEN;
    idx += 1 + buf[idx];                 /* skip session id */
    if (idx + 2 > len)
        return 0;
    listLen = (word16)((buf[idx] << 8) | buf[idx + 1]);
    idx += 2;
    if (idx + listLen > len)
        return 0;

    for (i = 0; i + 1 < listLen && *suiteCnt < suiteMax; i += 2) {
        suites[(*suiteCnt)++] =
            (word16)((buf[idx + i] << 8) | buf[idx + i + 1]);
    }
    return vers;
}

/* Guarded to match its two callers, test_tls12_hello_sigalgs_present() and
 * test_tls_hello_no_sigalgs_below_tls12(), rather than the wider block around
 * it, whose sibling parser has callers that block still covers. Both callers
 * need !NO_CERTS and !WOLFSSL_NO_SIGALG; past that their conditions differ, so
 * this is their disjunction - the helper has to exist whenever either one
 * does, and must not be left behind when both are compiled out. */
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_SIGALG) && \
    (defined(HAVE_TLS_EXTENSIONS) || \
     (!defined(NO_OLD_TLS) && defined(HAVE_SESSION_TICKET) && \
      !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_RSA) && \
      !defined(NO_AES) && !defined(NO_SHA256) && \
      (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL))))
/* Does the ClientHello in the buffer carry the given extension type? Returns
 * -1 if the buffer does not hold a parseable ClientHello. */
static int test_tls_client_hello_has_ext(const byte* buf, int len, word16 want)
{
    int    idx;
    word16 listLen;
    word16 extsLen;
    int    end;

    if (len < 5 + 4 + 2 + RAN_LEN + 1)
        return -1;
    if ((buf[0] != handshake) || (buf[5] != client_hello))
        return -1;

    idx  = 5 + 4 + 2 + RAN_LEN;
    idx += 1 + buf[idx];                 /* session id */
    if (idx + 2 > len)
        return -1;
    listLen = (word16)((buf[idx] << 8) | buf[idx + 1]);
    idx += 2 + listLen;                  /* cipher suites */
    if (idx >= len)
        return -1;
    idx += 1 + buf[idx];                 /* compression methods */
    if (idx + 2 > len)
        return 0;                        /* no extension block at all */
    extsLen = (word16)((buf[idx] << 8) | buf[idx + 1]);
    idx += 2;
    end = idx + extsLen;
    if (end > len)
        return -1;

    while (idx + 4 <= end) {
        word16 type = (word16)((buf[idx] << 8) | buf[idx + 1]);
        word16 sz   = (word16)((buf[idx + 2] << 8) | buf[idx + 3]);
        if (type == want)
            return 1;
        idx += 4 + sz;
    }
    return 0;
}
#endif /* !NO_OLD_TLS && HAVE_SESSION_TICKET && ... */

/* Is this suite one that is only defined for TLS 1.2 and later? The AEAD
 * suites (RFC 5288 / RFC 5289) and the SHA-256 / SHA-384 HMAC suites
 * (RFC 5246 A.5).
 *
 * Marked rather than guarded: its callers' conditions differ and change, so no
 * single #if describes "is anything using this compiled in". */
TEST_TLS_UNUSED
static int test_tls_suite_is_tls12_only(word16 suite)
{
    switch (suite) {
    case 0x009C: /* TLS_RSA_WITH_AES_128_GCM_SHA256      */
    case 0x009D: /* TLS_RSA_WITH_AES_256_GCM_SHA384      */
    case 0x003C: /* TLS_RSA_WITH_AES_128_CBC_SHA256      */
    case 0x003D: /* TLS_RSA_WITH_AES_256_CBC_SHA256      */
    case 0xC02B: /* ECDHE_ECDSA_AES_128_GCM_SHA256       */
    case 0xC02C: /* ECDHE_ECDSA_AES_256_GCM_SHA384       */
    case 0xC02F: /* ECDHE_RSA_AES_128_GCM_SHA256         */
    case 0xC030: /* ECDHE_RSA_AES_256_GCM_SHA384         */
    case 0xC023: /* ECDHE_ECDSA_AES_128_CBC_SHA256       */
    case 0xC027: /* ECDHE_RSA_AES_128_CBC_SHA256         */
    case 0x009E: /* DHE_RSA_AES_128_GCM_SHA256           */
    case 0x009F: /* DHE_RSA_AES_256_GCM_SHA384           */
        return 1;
    default:
        return 0;
    }
}
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && !WOLFSSL_NO_TLS12 */

/* Guard: an explicitly configured cipher list must survive onto the wire.
 *
 * wolfSSL_CTX_set_cipher_list() marks the suite list as user-set, and
 * InitSuites() then deliberately leaves it alone. Any version-based filtering
 * added on top of that must narrow the list to what the offered version
 * allows, never discard the user's selection or drop suites that are perfectly
 * legal at the version being offered. This pins both halves at TLS 1.2. */
int test_tls12_hello_suite_list_honoured(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AESGCM) && !defined(NO_SHA256) && defined(HAVE_ECC) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL *ssl_c = NULL;
    struct test_memio_ctx test_ctx;
    word16 suites[128];
    int cnt = 0;
    word16 vers = 0;
    int i;
    int found = 0;
    int offered = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
                    wolfTLSv1_2_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_CTX_set_cipher_list(ctx_c,
            "ECDHE-RSA-AES128-GCM-SHA256"), WOLFSSL_SUCCESS);

    /* Emit the ClientHello. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

    vers = test_tls_parse_client_hello_suites((const byte*)test_ctx.s_buff,
            test_ctx.s_len, suites, 128, &cnt);
    ExpectIntEQ(vers, 0x0303);
    /* Exactly the one suite that was asked for, and nothing else.
     *
     * TLS_EMPTY_RENEGOTIATION_INFO_SCSV does not count: RFC 5746 3.4 has the
     * client signal with it in cipher_suites without offering it as a suite,
     * and ParseCipherList() appends it in a HAVE_RENEGOTIATION_INDICATION
     * build. */
    for (i = 0; i < cnt; i++) {
        if (suites[i] == ((CIPHER_BYTE << 8) |
                TLS_EMPTY_RENEGOTIATION_INFO_SCSV)) {
            continue;
        }
        offered++;
        if (suites[i] == 0xC02F)
            found = 1;
    }
    ExpectIntEQ(offered, 1);
    ExpectIntEQ(found, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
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

/* A resumed connection must not advertise suites the version it is offering
 * cannot carry.
 *
 * wolfSSL_SetSession() adopts the session's protocol version, but the suite
 * list was built for whatever version the connection started out at. With a
 * user-set cipher list InitSuites() deliberately leaves that list alone, so
 * the two disagreed: a ClientHello announcing TLS 1.1 still offered TLS 1.2
 * only suites (AEAD and the SHA-256/384 HMAC suites). RFC 5246 does not allow
 * that and a strict peer rejects the hello outright.
 *
 * Establish a session at TLS 1.1 against a TLS 1.1 server, then start a fresh
 * connection with that session and inspect the ClientHello that goes on the
 * wire. The cipher list is set explicitly because that is what turns off
 * InitSuites()' re-derivation and exposes the bug. */
int test_tls_resume_hello_suites_match_version(void)
{
    EXPECT_DECLS;
/* wolfSSL_set_max_proto_version() is declared under
 * OPENSSL_EXTRA/OPENSSL_ALL. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_RSA) && !defined(NO_AES) && !defined(NO_SHA256) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;
    word16 suites[128];
    int cnt = 0;
    int i;
    int tls12Only = 0;
    word16 vers = 0;

    /* Session established at TLS 1.1. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfTLSv1_1_server_method), 0);
    /* Marks the list user-set, which is what stops InitSuites() rebuilding
     * it for the version later adopted from the session. */
    ExpectIntEQ(wolfSSL_CTX_set_cipher_list(ctx_c, "ALL"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_1_VERSION);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    /* Fresh connection resuming it: the hello must announce TLS 1.1 and offer
     * only suites TLS 1.1 can carry. */
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfSSLv23_client_method, wolfTLSv1_1_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    /* Ask for TLS 1.1 outright rather than leaning on wolfSSL_SetSession()
     * happening to pull the version down to the session's, which is incidental
     * to what this test checks. */
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c2, TLS1_1_VERSION),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

    vers = test_tls_parse_client_hello_suites((const byte*)test_ctx2.s_buff,
            test_ctx2.s_len, suites, 128, &cnt);
    ExpectIntEQ(vers, 0x0302);
    ExpectIntGT(cnt, 0);
    for (i = 0; i < cnt; i++) {
        if (test_tls_suite_is_tls12_only(suites[i]))
            tls12Only++;
    }
    ExpectIntEQ(tls12Only, 0);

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

/* Guard: signature_algorithms must still be offered at TLS 1.2.
 *
 * RFC 5246 7.4.1.4.1 introduced the extension in TLS 1.2 and clients are
 * expected to send it there. Any version-based suppression added for older
 * versions must not reach back and strip it from a TLS 1.2 hello, which would
 * leave the server guessing at the client's signature preferences. */
int test_tls12_hello_sigalgs_present(void)
{
    EXPECT_DECLS;
/* HAVE_TLS_EXTENSIONS as well: TLSX_SIGNATURE_ALGORITHMS is declared inside
 * the extension enum, which that macro gates. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && \
    defined(HAVE_TLS_EXTENSIONS) && !defined(WOLFSSL_NO_SIGALG)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL *ssl_c = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
                    wolfTLSv1_2_client_method, NULL), 0);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

    ExpectIntEQ(test_tls_client_hello_has_ext((const byte*)test_ctx.s_buff,
            test_ctx.s_len, TLSX_SIGNATURE_ALGORITHMS), 1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* A hello offering below TLS 1.2 must not carry signature_algorithms.
 *
 * RFC 5246 7.4.1.4.1: clients "MUST NOT offer it if they are offering prior
 * versions". The extension was suppressed only when the hash/sig list was
 * empty, with no version test, so a connection whose version had been lowered
 * still advertised it - and a strict peer rejects the hello outright.
 *
 * Same shape as test_tls_resume_hello_suites_match_version(): take a session
 * established at TLS 1.1, resume it, and read the ClientHello off the wire. */
int test_tls_hello_no_sigalgs_below_tls12(void)
{
    EXPECT_DECLS;
/* wolfSSL_set_max_proto_version() is declared under
 * OPENSSL_EXTRA/OPENSSL_ALL. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_SIGALG) && \
    !defined(NO_RSA) && !defined(NO_AES) && !defined(NO_SHA256) && \
    (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;
    word16 suites[128];
    int cnt = 0;
    word16 vers = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfTLSv1_1_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_1_VERSION);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfSSLv23_client_method, wolfTLSv1_1_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    /* Ask for TLS 1.1 outright rather than leaning on wolfSSL_SetSession()
     * happening to pull the version down to the session's, which is incidental
     * to what this test checks. */
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c2, TLS1_1_VERSION),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

    /* Offering TLS 1.1 ... */
    vers = test_tls_parse_client_hello_suites((const byte*)test_ctx2.s_buff,
            test_ctx2.s_len, suites, 128, &cnt);
    ExpectIntEQ(vers, 0x0302);
    /* ... so no signature_algorithms. */
    ExpectIntEQ(test_tls_client_hello_has_ext((const byte*)test_ctx2.s_buff,
            test_ctx2.s_len, TLSX_SIGNATURE_ALGORITHMS), 0);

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

/* Guard: a server must still resume a session offered at the same version it
 * was established with. Any version check added to the server's resume path
 * must reject only genuine mismatches, never ordinary resumption. */
int test_tls12_server_resume_same_version(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && !defined(NO_RSA) && \
    !defined(NO_AES) && !defined(NO_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);

    /* Both ends agree the session was reused. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 1);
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

/* A server must not resume a session at a version other than the one it was
 * established with, and must not lower the connection to the session's version
 * in order to do so.
 *
 * An abbreviated handshake reuses the session's master secret without a fresh
 * key exchange. Honouring a stale ticket by dropping the connection to that
 * ticket's version lets an attacker replay an old ticket to drag a fresh
 * connection down to an older protocol and hand it the old secret -- the
 * server-side mirror of what CheckResumptionConsistency() refuses on the
 * client. RFC 5077 3.4 lets a server decline a ticket and fall back to a full
 * handshake, so that is what has to happen.
 *
 * A session is taken at TLS 1.1, then offered to a TLS 1.2 connection on the
 * same server CTX (the ticket key persists, so the ticket really does decrypt
 * and only the version differs). */
int test_tls_server_no_resume_across_versions(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_RSA) && !defined(NO_AES) && !defined(NO_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    /* The second connection needs its own client CTX: test_memio_setup() only
     * builds one when the pointer it is given is NULL, so reusing ctx_c would
     * silently ignore the TLS 1.2 method and hand back another TLS 1.1 client.
     * The server CTX is deliberately shared, so the ticket key persists and
     * the ticket really does decrypt. */
    WOLFSSL_CTX *ctx_c2 = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    /* Session at TLS 1.1 against a downgrade-capable server. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_1_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s), TLS1_1_VERSION);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    /* Offer that TLS 1.1 session on a TLS 1.2 connection. Same server CTX, so
     * the ticket decrypts; only the version disagrees. The session version is
     * lifted to TLS 1.2 because wolfSSL_SetSession() copies the session's
     * version into ssl->version, which would otherwise pin this ClientHello
     * back down to TLS 1.1 and leave no mismatch for the server to catch. The
     * ticket itself still records TLS 1.1, and that is what the server
     * checks. */
    if (sess != NULL)
        sess->version.minor = TLSv1_2_MINOR;

    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c2, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfTLSv1_2_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    /* Drive the ClientHello out and let the server decide on it. The server
     * answers and then waits for the client's key exchange, so WANT_READ here
     * means it chose a full handshake. Only the server's decision is under
     * test, so the handshake is not run to completion. */
    ExpectIntEQ(wolfSSL_connect(ssl_c2), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c2, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s2), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s2, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

    /* Resumption refused, and the connection stayed at the version actually
     * negotiated rather than being pulled down to the ticket's. */
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s2), TLS1_2_VERSION);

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

/* Guards both the ServerHello blob and test_tls_split_server_hello() below,
 * which is its only user: the guard matches that helper's callers,
 * test_tls12_split_handshake_header() and test_tls12_split_server_hello_body(),
 * since an unguarded static is -Wunused-function elsewhere. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ECC) && !defined(NO_RSA) && \
    !defined(NO_AES) && !defined(NO_SHA) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
/* A ServerHello the client will accept: TLS 1.2, a suite it offers by default,
 * and an empty renegotiation_info (without which the client rejects the hello
 * before anything else is looked at). Handshake message only - the record
 * framing is added by the splitter below. */
static const byte kTestServerHelloMsg[] = {
    /* handshake header: ServerHello, body length 45 */
    0x02, 0x00, 0x00, 0x2d,
    /* server version: TLS 1.2 */
    0x03, 0x03,
    /* random: 32 bytes */
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    /* session id length: 0 */
    0x00,
    /* cipher suite: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA */
    0xc0, 0x13,
    /* compression: null */
    0x00,
    /* extensions: empty renegotiation_info */
    0x00, 0x05,
    0xff, 0x01, 0x00, 0x01, 0x00,
};

/* Feed kTestServerHelloMsg to a client as two handshake records, split at
 * splitAt bytes into the message. RFC 5246 6.2.1 allows a handshake message to
 * be fragmented across records at any point, so any split has to work -
 * including one that lands inside the four byte handshake header.
 *
 * Returns whatever wolfSSL_get_error() reports after the client has consumed
 * both records. WOLFSSL_ERROR_WANT_READ means the ServerHello was accepted and
 * the client is waiting for the rest of the server's flight. */
static int test_tls_split_server_hello(int splitAt)
{
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL *ssl_c = NULL;
    struct test_memio_ctx test_ctx;
    byte rec[128];
    int err;
    int len1 = splitAt;
    int len2 = (int)sizeof(kTestServerHelloMsg) - splitAt;
    int idx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    if (test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
                         wolfTLSv1_2_client_method, NULL) != 0) {
        return -1;
    }

    /* ClientHello out. */
    if ((wolfSSL_connect(ssl_c) != WOLFSSL_FATAL_ERROR) ||
            (wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR) !=
                WOLFSSL_ERROR_WANT_READ)) {
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        return -1;
    }

    /* record 1 */
    idx = 0;
    rec[idx++] = 0x16; rec[idx++] = 0x03; rec[idx++] = 0x03;
    rec[idx++] = (byte)(len1 >> 8); rec[idx++] = (byte)(len1 & 0xff);
    XMEMCPY(rec + idx, kTestServerHelloMsg, (size_t)len1);
    idx += len1;
    /* record 2 */
    rec[idx++] = 0x16; rec[idx++] = 0x03; rec[idx++] = 0x03;
    rec[idx++] = (byte)(len2 >> 8); rec[idx++] = (byte)(len2 & 0xff);
    XMEMCPY(rec + idx, kTestServerHelloMsg + len1, (size_t)len2);
    idx += len2;

    if (test_memio_inject_message(&test_ctx, 1, (const char*)rec, idx) != 0) {
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        return -1;
    }

    wolfSSL_connect(ssl_c);
    err = wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    return err;
}
#endif

/* Guard: a handshake message split across records *after* its header is
 * already reassembled correctly (ssl->pendingMsg). Pin that, so the header
 * handling added alongside it cannot disturb the body path. */
int test_tls12_split_handshake_body(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ECC) && !defined(NO_RSA) && \
    !defined(NO_AES) && !defined(NO_SHA) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
    /* Split right after the 4 byte header, and again mid-body. */
    ExpectIntEQ(test_tls_split_server_hello(4), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_tls_split_server_hello(20), WOLFSSL_ERROR_WANT_READ);
#endif
    return EXPECT_RESULT();
}

/* A handshake message split inside its four byte header must reassemble.
 *
 * RFC 5246 6.2.1: "a single message may be fragmented across several records".
 * Nothing exempts the header, and a peer that sends one byte per record - as
 * BoGo's MaxHandshakeRecordLength=1 does - splits it every time.
 * GetHandshakeHeader() used to fail outright when fewer than four bytes were
 * left in the record, so such a peer could not complete a handshake at all.
 *
 * Every split point inside the header is covered: after 1, 2 and 3 bytes. */
int test_tls12_split_handshake_header(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ECC) && !defined(NO_RSA) && \
    !defined(NO_AES) && !defined(NO_SHA) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
    ExpectIntEQ(test_tls_split_server_hello(1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_tls_split_server_hello(2), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_tls_split_server_hello(3), WOLFSSL_ERROR_WANT_READ);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_PSK) && \
    defined(WOLFSSL_STATIC_PSK) && !defined(NO_AES) && !defined(NO_SHA) && \
    defined(BUILD_TLS_PSK_WITH_AES_128_CBC_SHA)
static const byte kTestPskKey[] = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};
static const char kTestPskId[] = "wolfssl psk test";

static unsigned int test_tls_psk_client_cb(WOLFSSL* ssl, const char* hint,
    char* identity, unsigned int id_max_len, unsigned char* key,
    unsigned int key_max_len)
{
    (void)ssl;
    (void)hint;
    if ((id_max_len <= XSTRLEN(kTestPskId)) ||
            (key_max_len < sizeof(kTestPskKey)))
        return 0;
    XSTRNCPY(identity, kTestPskId, id_max_len);
    XMEMCPY(key, kTestPskKey, sizeof(kTestPskKey));
    return (unsigned int)sizeof(kTestPskKey);
}

static unsigned int test_tls_psk_server_cb(WOLFSSL* ssl, const char* id,
    unsigned char* key, unsigned int key_max_len)
{
    (void)ssl;
    if ((id == NULL) || (key_max_len < sizeof(kTestPskKey)))
        return 0;
    if (XSTRCMP(id, kTestPskId) != 0)
        return 0;
    XMEMCPY(key, kTestPskKey, sizeof(kTestPskKey));
    return (unsigned int)sizeof(kTestPskKey);
}

/* Run a plain-PSK (psk_kea) handshake at the given method pair. */
static int test_tls_psk_handshake(method_provider cm, method_provider sm)
{
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    if (test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s, cm, sm)
            != 0) {
        return -1;
    }
    wolfSSL_set_psk_client_callback(ssl_c, test_tls_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls_psk_server_cb);
    if ((wolfSSL_set_cipher_list(ssl_c, "PSK-AES128-CBC-SHA") !=
                WOLFSSL_SUCCESS) ||
            (wolfSSL_set_cipher_list(ssl_s, "PSK-AES128-CBC-SHA") !=
                WOLFSSL_SUCCESS)) {
        ret = -1;
        goto done;
    }

    ret = test_memio_do_handshake(ssl_c, ssl_s, 10, NULL);
done:
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return ret;
}
#endif

/* Guard: a plain-PSK handshake at TLS 1.2 works. The PSK identity in the
 * ClientKeyExchange is an opaque psk_identity<0..2^16-1> (RFC 4279 2), so it
 * carries a two byte length; pin that the length handling stays correct at the
 * versions that already work. */
int test_tls12_psk_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_PSK) && \
    defined(WOLFSSL_STATIC_PSK) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_AES) && !defined(NO_SHA) && \
    defined(BUILD_TLS_PSK_WITH_AES_128_CBC_SHA)
    ExpectIntEQ(test_tls_psk_handshake(wolfTLSv1_2_client_method,
                                       wolfTLSv1_2_server_method), 0);
#endif
    return EXPECT_RESULT();
}

/* The PSK identity in a ClientKeyExchange is an opaque psk_identity<0..2^16-1>
 * (RFC 4279 2), so it is always preceded by its two byte length. wolfSSL
 * omitted that length under SSL 3.0, because the SSL 3.0 exception for the
 * bare RSA encrypted premaster secret was applied to every key exchange. The
 * server side always reads the length, so wolfSSL's own client and server
 * disagreed and the handshake failed with CLIENT_ID_ERROR.
 *
 * The cipher list is pinned to the PSK suite so the suite really is negotiated
 * at SSL 3.0 (wolfSSL does not offer PSK there by default, RFC 4279 being
 * TLS-only) and the encoding path is exercised. */
int test_ssl3_psk_client_key_exchange(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_PSK) && \
    defined(WOLFSSL_STATIC_PSK) && defined(WOLFSSL_ALLOW_SSLV3) && \
    !defined(NO_OLD_TLS) && !defined(NO_AES) && !defined(NO_SHA) && \
    defined(BUILD_TLS_PSK_WITH_AES_128_CBC_SHA)
    ExpectIntEQ(test_tls_psk_handshake(wolfSSLv3_client_method,
                                       wolfSSLv3_server_method), 0);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && !defined(NO_RSA)
static int test_tls_verify_cb_calls = 0;

/* Mirrors SSL_CTX_set_cert_verify_callback: replaces chain verification
 * wholesale. Zero means the application rejected the chain. */
static int test_tls_reject_chain_cb(WOLFSSL_X509_STORE_CTX* store, void* arg)
{
    (void)arg;
    test_tls_verify_cb_calls++;
    wolfSSL_X509_STORE_CTX_set_error(store,
        WOLFSSL_X509_V_ERR_APPLICATION_VERIFICATION);
    return 0;
}
#endif

/* An application verify callback that rejects the chain must not fail the
 * handshake when the peer is not being verified.
 *
 * SSL_CTX_set_cert_verify_callback() replaces chain verification, and under
 * WOLFSSL_VERIFY_NONE OpenSSL completes the handshake anyway and leaves the
 * reason to be read back with SSL_get_verify_result(). That is what lets an
 * application observe, or apply a policy of its own, without the library
 * enforcing one. wolfSSL failed the handshake with VERIFY_CERT_ERROR whatever
 * the verify mode said, so the callback could not be used to watch without
 * also enforcing - and the reason was never recorded, so
 * SSL_get_verify_result() had nothing to report either.
 */
int test_tls_verify_callback_soft_fail(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(OPENSSL_ALL) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_tls_verify_cb_calls = 0;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_CTX_set_cert_verify_callback(ctx_c, test_tls_reject_chain_cb, NULL);
    /* Not verifying the peer: the callback's verdict is information, not
     * policy. */
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntGT(test_tls_verify_cb_calls, 0);
    /* ... and the reason is there to be read. */
    ExpectIntEQ(wolfSSL_get_verify_result(ssl_c),
        WOLFSSL_X509_V_ERR_APPLICATION_VERIFICATION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    /* Same again with a chain, which is what a real server sends. The
     * callback is consulted for every certificate, not just the leaf
     * (OPENSSL_EXTRA defines WOLFSSL_VERIFY_CB_ALL_CERTS), and a rejection on
     * an intermediate used to be folded into a fatal error at the leaf before
     * the not-verifying exemption could clear it - so the handshake failed on
     * any peer sending more than a bare leaf, while the single-certificate
     * case above passed. The chain has to go on the WOLFSSL, not the CTX: the
     * CTX has already been used by wolfSSL_new() here. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ctx_c = NULL; ctx_s = NULL; ssl_c = NULL; ssl_s = NULL;
    test_tls_verify_cb_calls = 0;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_CTX_set_cert_verify_callback(ctx_c, test_tls_reject_chain_cb, NULL);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(wolfSSL_use_certificate_chain_file(ssl_s,
        "./certs/intermediate/server-chain.pem"), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Every certificate in the chain was offered to the callback... */
    ExpectIntGT(test_tls_verify_cb_calls, 1);
    /* ...and the rejection is still readable afterwards. */
    ExpectIntEQ(wolfSSL_get_verify_result(ssl_c),
        WOLFSSL_X509_V_ERR_APPLICATION_VERIFICATION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    /* With WOLFSSL_VERIFY_PEER the same rejection is enforced. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ctx_c = NULL; ctx_s = NULL; ssl_c = NULL; ssl_s = NULL;
    test_tls_verify_cb_calls = 0;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_CTX_set_cert_verify_callback(ctx_c, test_tls_reject_chain_cb, NULL);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_PEER, NULL);

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntGT(test_tls_verify_cb_calls, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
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

/* A TLS 1.3 capable client must still be able to resume a session it
 * established at an earlier version.
 *
 * TLS 1.3 has no session-ID resumption - it resumes with a PSK - but the
 * ClientHello still carries legacy_session_id, and a server that answers with
 * TLS 1.2 or lower can resume from it. OpenSSL relies on exactly that.
 *
 * SendTls13ClientHello() used to give up instead: on finding a session older
 * than the version it was about to offer it cleared ssl->options.resuming,
 * pulled ssl->version down to the session's version and sent a legacy
 * ClientHello - throwing the resumption away even though the hello it then
 * sent could have carried the session ID.
 *
 * The effect was hidden because wolfSSL_SetSession() separately pins
 * ssl->version to the session's version, so the TLS 1.3 path was rarely
 * reached. This test drives it directly by restoring the client's own maximum
 * after setting the session, which is what that pinning would otherwise
 * prevent.
 */
int test_tls13_client_resumes_tls12_session(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(NO_SESSION_CACHE)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    /* Session established at TLS 1.2 with a TLS 1.3 capable client. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    /* Offer it again from a client that is still willing to speak TLS 1.3.
     * The ClientHello goes out at TLS 1.3 with the TLS 1.2 session's ID in
     * legacy_session_id; the TLS 1.2 server resumes from it. */
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfSSLv23_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    /* Undo the version pinning wolfSSL_SetSession() applies, so the TLS 1.3
     * ClientHello path is the one under test. */
    if (ssl_c2 != NULL) {
        ssl_c2->version.major = SSLv3_MAJOR;
        ssl_c2->version.minor = TLSv1_3_MINOR;
    }

    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c2), TLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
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
#if defined(WOLFSSL_TEST_STATIC_BUILD) &&                                     \
    defined(HAVE_SECURE_RENEGOTIATION) && \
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
    if ((dssl != NULL) && (dssl->dtlsCidInfo != NULL)) {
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
/* The drain that runs after a fatal handshake alert must not wait on the peer.
 *
 * DrainBeforeClose() reads and discards what the peer is still sending so that
 * the peer reaches its own read() and sees the alert instead of ECONNRESET.
 * The byte budget bounds how much it will read, but not how long it will wait:
 * on a blocking socket recv() waits for the next segment, so a peer that goes
 * quiet while holding the connection open held this thread indefinitely. The
 * drain now sets MSG_DONTWAIT on its reads, which is the only thing that makes
 * the loop's stop-on-unready-read test true for a blocking transport too.
 *
 * Driven entirely through wolfSSL_accept(), which is where
 * SendAlertForHandshakeError() runs. The socket is deliberately left blocking.
 * SO_RCVTIMEO bounds a regression to the timeout rather than letting it hang
 * the suite: without MSG_DONTWAIT this test takes the full ten seconds and
 * fails on elapsed time, instead of never returning.
 *
 * A TLS 1.3 server, which is not incidental. On the TLS 1.2 path every
 * handshake message error goes through SendFatalAlertOnly() in
 * DoProcessReplyEx(), so by the time SendAlertForHandshakeError() runs a fatal
 * alert has already gone out and its first check returns before the drain. The
 * TLS 1.3 handshake path leaves the alert to that function, which is how the
 * drain is reached at all.
 */
int test_tls_drain_before_close_no_wait(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DRAIN_BEFORE_CLOSE) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_TLS) && defined(USE_WOLFSSL_IO) && !defined(NO_ASN_TIME) && \
    (defined(__unix__) || defined(__APPLE__)) && !defined(NO_RSA) && \
    defined(WOLFSSL_TLS13) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int sv[2] = { -1, -1 };
    struct timeval rcvto;
    time_t start = 0;
    time_t done = 0;
    /* A handshake header announcing a message far larger than
     * MAX_HANDSHAKE_SZ. That is the case this feature was written for: the
     * server gives up on the message mid-stream while the peer is still
     * writing. HANDSHAKE_SIZE_ERROR sends no alert where it is raised and maps
     * to internal_error, so the alert comes from SendAlertForHandshakeError()
     * - which is the only path that reaches the drain. A malformed body does
     * not work here: those paths alert where they fail, and the
     * already-sent-a-fatal-alert check at the top of that function then skips
     * the drain. */
    static const byte hugeHello[] = {
        0x16, 0x03, 0x03, 0x00, 0x04,   /* handshake record, 4 bytes */
        0x01, 0xff, 0xff, 0xff          /* ClientHello, length 16MB */
    };

    ExpectIntEQ(socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);

    /* Left blocking on purpose - that is the case under test. The timeout only
     * keeps a regression finite. */
    rcvto.tv_sec = 10;
    rcvto.tv_usec = 0;
    ExpectIntEQ(setsockopt(sv[0], SOL_SOCKET, SO_RCVTIMEO, &rcvto,
                    (socklen_t)sizeof(rcvto)), 0);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
                    TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
                    TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_fd(ssl, sv[0]), WOLFSSL_SUCCESS);

    /* The peer sends what it has and then goes quiet without closing. */
    ExpectIntEQ((int)send(sv[1], hugeHello, sizeof(hugeHello), 0),
                    (int)sizeof(hugeHello));

    start = XTIME(0);
    ExpectIntEQ(wolfSSL_accept(ssl), WOLFSSL_FATAL_ERROR);
    done = XTIME(0);

    /* A fatal alert went out, so the drain ran rather than being skipped for
     * want of anything for the peer to read. */
    if (ssl != NULL)
        ExpectIntEQ(ssl->alert_history.last_tx.level, alert_fatal);

    /* Nowhere near the ten second receive timeout: the drain took what had
     * arrived and stopped. */
    ExpectIntLE((int)(done - start), 2);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    if (sv[0] >= 0)
        close(sv[0]);
    if (sv[1] >= 0)
        close(sv[1]);
#endif
    return EXPECT_RESULT();
}

/* SSL 3.0 has no extension mechanism, so an extended master secret cannot have
 * been negotiated on an SSL 3.0 connection.
 *
 * ssl->options.haveEMS is set optimistically when the extension is offered and
 * is only cleared while parsing the peer's extensions - which never happens
 * under SSL 3.0. The session was therefore stored claiming EMS when the
 * connection had none, and since RFC 7627 5.3 requires the two to agree on
 * resumption, the resumption was refused with EXT_MASTER_SECRET_NEEDED_E. The
 * effect was that an SSL 3.0 session could never be resumed at all.
 *
 * Note this test guards the behaviour but does not reproduce the fault on its
 * own: between two wolfSSL peers haveEMS is already clear by the time the
 * session is stored, so it passes with or without the fix. The failing case
  * needs the peer configuration BoGo uses;
  * SSL3-{RC4-SHA,RC4-MD5,3DES-SHA}-client
 * are what actually discriminate.
 *
 * The client is left TLS 1.3 capable on purpose: its ClientHello goes out at
 * TLS 1.3 carrying the SSL 3.0 session's ID in legacy_session_id, and the
 * SSL 3.0 server resumes from it.
 */
int test_ssl3_session_resumption(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_ALLOW_SSLV3) && !defined(NO_OLD_TLS) && \
    defined(HAVE_EXTENDED_MASTER) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(NO_SESSION_CACHE) && defined(WOLFSSL_STATIC_RSA) && \
    !defined(NO_AES) && !defined(NO_SHA) && \
    defined(BUILD_TLS_RSA_WITH_AES_256_CBC_SHA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL, *ssl_s2 = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;
    struct test_memio_ctx test_ctx2;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "AES256-SHA";
    /* The client has to arrive at SSL 3.0 by downgrade, offering the extended
     * master secret extension on the way: that is what sets haveEMS
     * optimistically. An SSL 3.0 only client never offers it and so never hit
     * this. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfSSLv3_server_method), 0);
    ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, WOLFSSL_SSLV3), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), SSL3_VERSION);

    /* The session must not claim an extended master secret it cannot have. */
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    if (sess != NULL)
        ExpectIntEQ(sess->haveEMS, 0);

    /* And it must be resumable. */
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    test_ctx2.c_ciphers = test_ctx2.s_ciphers = "AES256-SHA";
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c, &ctx_s, &ssl_c2, &ssl_s2,
                    wolfSSLv23_client_method, wolfSSLv3_server_method), 0);
    ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c2, WOLFSSL_SSLV3), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, ssl_s2, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c2), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* SSL 3.0 has no empty Certificate message. A client that has no certificate
 * to offer answers a CertificateRequest with a no_certificate warning alert
 * instead; TLS 1.0 replaced that with an empty Certificate message.
 *
 * wolfSSL's client sends the alert but its server ignored it, went on waiting
 * for a Certificate, and then rejected the ClientKeyExchange that followed
 * with OUT_OF_ORDER_E. Both ends of this test are wolfSSL, so the gap broke
 * wolfSSL against its own client.
 */
int test_ssl3_no_certificate_alert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_ALLOW_SSLV3) && !defined(NO_OLD_TLS) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && defined(OPENSSL_EXTRA) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && defined(WOLFSSL_STATIC_RSA) && \
    !defined(NO_AES) && !defined(NO_SHA) && \
    defined(BUILD_TLS_RSA_WITH_AES_256_CBC_SHA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "AES256-SHA";

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv3_client_method, wolfSSLv3_server_method), 0);

    /* Server asks for a client certificate but does not insist on one, so an
     * anonymous client is allowed. The client has none loaded, so it answers
     * with the SSL 3.0 no_certificate alert. */
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), SSL3_VERSION);

    /* The handshake completed with no client certificate. */
    /* OPENSSL_EXTRA brings KEEP_PEER_CERT with it unless the build has
     * explicitly opted out with NO_KEEP_PEER_CERT, and only a build that keeps
     * the peer certificate compiles wolfSSL_get_peer_certificate(). */
#ifdef KEEP_PEER_CERT
    ExpectNull(wolfSSL_get_peer_certificate(ssl_s));
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The suites with a SHA-256 or SHA-384 MAC, and the AEAD suites, were
 * introduced by TLS 1.2 (RFC 5246 A.5) and are not defined below it. A server
 * that has negotiated an older version must therefore skip them when picking
 * from the client's list rather than select one and fail later.
 *
 * wolfSSL selected the TLS 1.2 only suite, committed to it in the ServerHello,
 * and only then noticed in SetCipherSpecs() - which rejects a MAC larger than
 * SHA-1 under SSL 3.0 - so the handshake died with UNSUPPORTED_SUITE even
 * though the client had offered a suite that works perfectly well there.
 *
 * The cipher list puts the TLS 1.2 only suite first so that a server which
 * does not apply the version rule really does pick it.
 */
int test_ssl3_server_suite_version(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_ALLOW_SSLV3) && !defined(NO_OLD_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    defined(WOLFSSL_STATIC_RSA) && !defined(NO_AES) && !defined(NO_SHA) && \
    !defined(NO_SHA256) && defined(BUILD_TLS_RSA_WITH_AES_256_CBC_SHA) && \
    defined(BUILD_TLS_RSA_WITH_AES_256_CBC_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* cipher = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* A TLS 1.2 capable client against a server that only speaks SSL 3.0. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfSSLv23_client_method, wolfSSLv3_server_method), 0);
    ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, WOLFSSL_SSLV3), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c,
                    "AES256-SHA256:AES256-SHA"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s,
                    "AES256-SHA256:AES256-SHA"), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), SSL3_VERSION);

    /* The SHA-1 suite is the only one defined at SSL 3.0, so it must be the
     * one negotiated. */
    ExpectNotNull(cipher = wolfSSL_get_cipher_name(ssl_c));
    if (cipher != NULL)
        ExpectStrEQ(cipher, "AES256-SHA");

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_CERTS) && \
    defined(OPENSSL_EXTRA)
static int test_tls_hs_done_client = 0;
static int test_tls_hs_done_server = 0;

static void test_tls_hs_done_cb(const WOLFSSL* ssl, int type, int val)
{
    (void)val;
    if (type == WOLFSSL_CB_HANDSHAKE_DONE) {
        if (wolfSSL_is_server((WOLFSSL*)ssl))
            test_tls_hs_done_server++;
        else
            test_tls_hs_done_client++;
    }
}

static int test_tls_hs_done_run(method_provider client_method,
        method_provider server_method)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_tls_hs_done_client = 0;
    test_tls_hs_done_server = 0;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    client_method, server_method), 0);
    wolfSSL_set_info_callback(ssl_c, test_tls_hs_done_cb);
    wolfSSL_set_info_callback(ssl_s, test_tls_hs_done_cb);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Both peers reach the end of the same handshake, so both are told about
     * it, exactly once. */
    ExpectIntEQ(test_tls_hs_done_client, 1);
    ExpectIntEQ(test_tls_hs_done_server, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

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

/* WOLFSSL_CB_HANDSHAKE_DONE was raised only from SendFinished(), so only the
 * peer that sends the last Finished ever saw it: the server on a full
 * handshake and the client on a resumed one. The peer that completes by
 * *receiving* the peer's Finished got WOLFSSL_CB_CONNECT_LOOP /
 * WOLFSSL_CB_ACCEPT_LOOP instead and no end-of-handshake event at all. Under
 * TLS 1.3 neither peer saw it, the event never having been raised there.
 *
 * OpenSSL raises SSL_CB_HANDSHAKE_DONE on both peers at the end of every
 * handshake, and an application that waits for it - as it must when it never
 * calls SSL_connect()/SSL_accept() and lets the handshake happen implicitly on
 * the first read - hangs or misreports without it.
 */
int test_tls_handshake_done_callback(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_CERTS) && \
    defined(OPENSSL_EXTRA)
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_tls_hs_done_run(wolfTLSv1_2_client_method,
                                     wolfTLSv1_2_server_method), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_tls_hs_done_run(wolfTLSv1_3_client_method,
                                     wolfTLSv1_3_server_method), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* A post-handshake re-authentication is not a new handshake, so neither peer
 * should be told the handshake finished a second time. The server side was
 * already guarded; the client side was not, because
 * DoTls13CertificateRequest() winds connectState back to FIRST_REPLY_DONE and
 * leaves handShakeDone set, which sends the client's flight - Finished
 * included - back through SendTls13Finished().
 *
 * An application that drives the handshake implicitly and waits for
 * WOLFSSL_CB_HANDSHAKE_DONE sees a repeat as a renegotiation that never
 * happened.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_tls13_hs_done_post_handshake_auth(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_CERTS) && \
    defined(OPENSSL_EXTRA) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "ping";
    char buf[sizeof(msg)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_tls_hs_done_client = 0;
    test_tls_hs_done_server = 0;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_info_callback(ssl_c, test_tls_hs_done_cb);
    wolfSSL_set_info_callback(ssl_s, test_tls_hs_done_cb);
    /* The client has to have offered post_handshake_auth for the server to be
     * allowed to ask later. */
    ExpectIntEQ(wolfSSL_allow_post_handshake_auth(ssl_c), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                    WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(test_tls_hs_done_client, 1);
    ExpectIntEQ(test_tls_hs_done_server, 1);

    /* Re-authenticate. The server's write carries the CertificateRequest, the
     * client's read answers it with Certificate, CertificateVerify and
     * Finished, and the server's read takes that Finished in - so both peers
     * run the code that raises the event, for the second time. */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
                    TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
                    TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
                    WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
                    (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
                    (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
                    (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
                    (int)sizeof(msg));
    /* The server did take a certificate in, so the re-authentication really
     * happened rather than the request being dropped - without which both
     * counters would read 1 for the wrong reason. The flag rather than
     * wolfSSL_get_peer_certificate(), which only exists under
     * KEEP_PEER_CERT. */
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->options.havePeerCert, 1);
        ExpectIntEQ(ssl_s->options.havePeerVerify, 1);
    }

    ExpectIntEQ(test_tls_hs_done_client, 1);
    ExpectIntEQ(test_tls_hs_done_server, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_CERT_SETUP_CB) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_CERTS)
static int test_tls_cert_cb_defers = 0;
static int test_tls_cert_cb_calls  = 0;

/* Mirrors the OpenSSL SSL_CTX_set_cert_cb contract: 1 means the certificate is
 * set up, 0 is a fatal error, and a negative return asks to be called again
 * (SSL_ERROR_WANT_X509_LOOKUP). */
static int test_tls_cert_setup_cb(WOLFSSL* ssl, void* arg)
{
    (void)ssl;
    (void)arg;
    test_tls_cert_cb_calls++;
    if (test_tls_cert_cb_defers > 0) {
        test_tls_cert_cb_defers--;
        return -1;
    }
    return 1;
}
#endif

/* Guard: a cert setup callback that is ready straight away completes the
 * handshake, and is consulted exactly once. */
int test_tls12_cert_cb_ready(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_CERT_SETUP_CB) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_CERTS) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    test_tls_cert_cb_defers = 0;
    test_tls_cert_cb_calls = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_CTX_set_cert_cb(ctx_s, test_tls_cert_setup_cb, NULL);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(test_tls_cert_cb_calls, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A cert setup callback that asks to be called again must surface as
 * SSL_ERROR_WANT_X509_LOOKUP.
 *
 * Two things were wrong. CertSetupCbWrapper() returned the positive
 * WOLFSSL_ERROR_WANT_X509_LOOKUP - a wolfSSL_get_error() value - where callers
 * detect errors with < 0, so the deferral was read as success and the
 * handshake continued without a certificate, failing later in
 * SendCertificate() with a buffer error. And wolfSSL_get_error() did not
 * convert the internal WOLFSSL_ERROR_WANT_X509_LOOKUP_E (-4) to the
 * OpenSSL-style value the way it does for WANT_READ and friends, so an
 * application could not recognise the condition even once it propagated. */
int test_tls12_cert_cb_want_x509_lookup(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_CERT_SETUP_CB) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_CERTS) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    test_tls_cert_cb_defers = 1;   /* defer on the first call */
    test_tls_cert_cb_calls = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_CTX_set_cert_cb(ctx_s, test_tls_cert_setup_cb, NULL);

    /* ClientHello out. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

    /* The server consults the callback, which defers. That must reach the
     * caller as a want-lookup, not be mistaken for success. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(test_tls_cert_cb_calls, 1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_X509_LOOKUP);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_CERT_SETUP_CB) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_CERTS) && !defined(NO_RSA)
/* Drive a full TLS 1.2 handshake where the server's cert setup callback defers
 * `defers` times before installing the certificate, then exchange application
 * data over the result. Returns 0 when everything succeeded. */
static int test_tls_cert_cb_deferred_handshake(int defers)
{
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char msg[] = "cert cb deferred";
    char buf[64];
    int ret = -1;
    int i;

    test_tls_cert_cb_defers = defers;
    test_tls_cert_cb_calls = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    if (test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                         wolfTLSv1_2_client_method,
                         wolfTLSv1_2_server_method) != 0) {
        goto done;
    }
    wolfSSL_CTX_set_cert_cb(ctx_s, test_tls_cert_setup_cb, NULL);

    /* ClientHello out. */
    if ((wolfSSL_connect(ssl_c) != WOLFSSL_FATAL_ERROR) ||
            (wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR) !=
                WOLFSSL_ERROR_WANT_READ)) {
        goto done;
    }

    /* Each deferral has to come back as a want-lookup and leave the
     * connection usable, however many times the application asks. */
    for (i = 0; i < defers; i++) {
        if ((wolfSSL_accept(ssl_s) != WOLFSSL_FATAL_ERROR) ||
                (wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR) !=
                    WOLFSSL_ERROR_WANT_X509_LOOKUP)) {
            goto done;
        }
        if (test_tls_cert_cb_calls != i + 1)
            goto done;
    }

    /* The certificate is available now: the handshake has to run to
     * completion from where it left off. */
    if (test_memio_do_handshake(ssl_c, ssl_s, 10, NULL) != 0)
        goto done;
    /* One call per deferral plus the one that succeeded. */
    if (test_tls_cert_cb_calls != defers + 1)
        goto done;

    /* And the connection genuinely works. */
    if (wolfSSL_write(ssl_c, msg, (int)sizeof(msg)) != (int)sizeof(msg))
        goto done;
    XMEMSET(buf, 0, sizeof(buf));
    if (wolfSSL_read(ssl_s, buf, (int)sizeof(buf)) != (int)sizeof(msg))
        goto done;
    if (XMEMCMP(buf, msg, sizeof(msg)) != 0)
        goto done;

    ret = 0;
done:
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return ret;
}
#endif

/* A handshake must complete through a cert setup callback that defers.
 *
 * DoClientHello() marks the ClientHello complete as soon as it has parsed the
 * random, so the message is never replayed; the tail of it - the callback and
 * the suite selection that depends on the certificate - is re-run by
 * wolfSSL_accept() through CompleteClientHello(). Getting there also needed
 * the deferral to stop being mistaken for success, to reach the application as
 * SSL_ERROR_WANT_X509_LOOKUP, to stop raising a fatal alert, and to leave the
 * record layer ready for the peer's next flight.
 *
 * Repeated deferrals are covered too: the application may need several
 * attempts before the certificate is available. */
int test_tls12_cert_cb_deferred_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_CERT_SETUP_CB) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_CERTS) && !defined(NO_RSA)
    ExpectIntEQ(test_tls_cert_cb_deferred_handshake(1), 0);
    ExpectIntEQ(test_tls_cert_cb_deferred_handshake(3), 0);
#endif
    return EXPECT_RESULT();
}

/* The client consults the cert setup callback while it is handling the
 * server's CertificateRequest, which happens inside ProcessReply(). A callback
 * that deferred there was never consulted again and wolfSSL_connect() returned
 * WOLFSSL_ERROR_WANT_X509_LOOKUP forever:
 *
 *   - ProcessReply() refuses to run while ssl->error is set, and its list of
 *     conditions that may be retried (WC_PENDING_E, OCSP_WANT_READ, ...) did
 *     not include the deferral, so the connect state machine could never get
 *     past CLIENT_HELLO_SENT; and
 *   - the CertificateRequest is marked received as it is parsed and is never
 *     replayed, so the tail of its handler - the callback, and the sendVerify
 *     decision that depends on what the callback supplies - had no way to run
 *     a second time. sendVerify was therefore left unset, so the client would
 *     not have sent a certificate even if it had got that far.
 */
/* A TLS 1.3-capable server that is handed a TLS 1.2 ClientHello runs the
 * downgrade path inside DoTls13ClientHello(). If its certificate setup callback
 * defers there, DoClientHello() deliberately keeps ssl->clSuites alive for the
 * retry - but the TLS 1.3 exit path frees it on the way out, and the retry then
 * reaches MatchSuite() with a NULL suite list. */
int test_tls13_downgrade_cert_cb_deferred(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_CERT_SETUP_CB) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_tls_cert_cb_defers = 1;
    test_tls_cert_cb_calls = 0;

    /* Server can do TLS 1.3; the client only asks for TLS 1.2. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfSSLv23_server_method), 0);
    wolfSSL_CTX_set_cert_cb(ctx_s, test_tls_cert_setup_cb, NULL);

    /* A deferral surfaces as WANT_X509_LOOKUP, which the memio helper will not
     * tolerate, so drive both ends by hand. */
    for (i = 0; i < 20; i++) {
        (void)wolfSSL_negotiate(ssl_c);
        (void)wolfSSL_negotiate(ssl_s);
        if (wolfSSL_is_init_finished(ssl_c) &&
                wolfSSL_is_init_finished(ssl_s))
            break;
    }
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_c), 1);
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_s), 1);
    /* Deferred once and then satisfied. */
    ExpectIntEQ(test_tls_cert_cb_calls, 2);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_set_mode()/wolfSSL_clear_mode(): every branch, including the two
 * that only report a state change through ssl->options and the NULL-argument
 * guard. An unimplemented or unknown mode still returns the mode it was given
 * and must leave the other flags alone. */
int test_tls_set_clear_mode(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectIntEQ(wolfSSL_set_mode(NULL, WOLFSSL_MODE_AUTO_RETRY),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_clear_mode(NULL, WOLFSSL_MODE_AUTO_RETRY),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    if (EXPECT_SUCCESS()) {
        /* Start from a known state rather than assuming the defaults - a
         * WOLFSSL inherits autoRetry from its CTX, which an application or
         * build may already have turned on. */
        wolfSSL_clear_mode(ssl, WOLFSSL_MODE_ENABLE_PARTIAL_WRITE);
        wolfSSL_clear_mode(ssl, WOLFSSL_MODE_AUTO_RETRY);
        ExpectIntEQ(ssl->options.partialWrite, 0);
        ExpectIntEQ(ssl->options.autoRetry, 0);

        ExpectIntEQ(wolfSSL_set_mode(ssl, WOLFSSL_MODE_ENABLE_PARTIAL_WRITE),
                    WOLFSSL_MODE_ENABLE_PARTIAL_WRITE);
        ExpectIntEQ(ssl->options.partialWrite, 1);
        ExpectIntEQ(ssl->options.autoRetry, 0);   /* untouched */

        ExpectIntEQ(wolfSSL_set_mode(ssl, WOLFSSL_MODE_AUTO_RETRY),
                    WOLFSSL_MODE_AUTO_RETRY);
        ExpectIntEQ(ssl->options.autoRetry, 1);
        ExpectIntEQ(ssl->options.partialWrite, 1); /* still set */

        /* An unknown mode is accepted and changes nothing. */
        ExpectIntEQ(wolfSSL_set_mode(ssl, 0x40000000L), 0x40000000L);
        ExpectIntEQ(ssl->options.partialWrite, 1);
        ExpectIntEQ(ssl->options.autoRetry, 1);

        ExpectIntEQ(wolfSSL_clear_mode(ssl,
            WOLFSSL_MODE_ENABLE_PARTIAL_WRITE), 0);
        ExpectIntEQ(ssl->options.partialWrite, 0);
        ExpectIntEQ(ssl->options.autoRetry, 1);   /* untouched */

        ExpectIntEQ(wolfSSL_clear_mode(ssl, WOLFSSL_MODE_AUTO_RETRY), 0);
        ExpectIntEQ(ssl->options.autoRetry, 0);

        ExpectIntEQ(wolfSSL_clear_mode(ssl, 0x40000000L), 0);
        ExpectIntEQ(ssl->options.partialWrite, 0);
        ExpectIntEQ(ssl->options.autoRetry, 0);
    }

#if defined(OPENSSL_ALL) || defined(WOLFSSL_QT)
    /* Recognised but not implemented: accepted, touches nothing. */
    ExpectIntEQ(wolfSSL_set_mode(ssl, SSL_MODE_RELEASE_BUFFERS),
                SSL_MODE_RELEASE_BUFFERS);
    ExpectIntEQ(wolfSSL_clear_mode(ssl, SSL_MODE_RELEASE_BUFFERS), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(ssl->options.partialWrite, 0);
        ExpectIntEQ(ssl->options.autoRetry, 0);
    }
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* RFC 5246 7.4.1.4: an extension type must not appear in the ServerHello unless
 * the same type appeared in the ClientHello, and the RFC names
 * unsupported_extension for a violation. WOLFSSL_OP_STRICT_EXTENSIONS turns
 * that MUST into an enforced check on the client.
 *
 * Driven at handshake level rather than through wolfssl_local_TLSX_Parse()
 * directly, so the
 * "did we offer it" lookup runs against a real connection - it has to consider
 * ssl->extensions, ctx->extensions and the few types emitted straight from
 * connection state without a TLSX node at all. */
int test_tls_strict_extensions_unsolicited(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ECC) && !defined(NO_RSA) && \
    !defined(NO_AES) && !defined(NO_SHA) && !defined(NO_FILESYSTEM) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA)
    int strict;

    /* kTestServerHelloMsg with one extension the client never offered: an
     * unassigned type, so nothing type-specific can account for the result.
     * Body length and the extensions block both grow by its four bytes. */
    const byte shUnsolicited[] = {
        0x02, 0x00, 0x00, 0x31,             /* ServerHello, body length 49 */
        0x03, 0x03,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x00,                               /* session id length */
        0xc0, 0x13,                         /* ECDHE-RSA-AES128-CBC-SHA */
        0x00,                               /* compression: null */
        0x00, 0x09,                         /* extensions length */
        0xff, 0x01, 0x00, 0x01, 0x00,       /* empty renegotiation_info */
        0x42, 0x42, 0x00, 0x00              /* unsolicited, unassigned type */
    };

    /* The same ServerHello carrying extended_master_secret as well. The client
     * offers EMS from connection state rather than through a TLSX node, so
     * TLSX_Find() does not see it and the strict check accepts it only because
     * TLSX_IsImplicitlyOffered() reports ssl->options.haveEMS. */
    const byte shImplicitOnly[] = {
        0x02, 0x00, 0x00, 0x31,             /* ServerHello, body length 49 */
        0x03, 0x03,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x00,
        0xc0, 0x13,
        0x00,
        0x00, 0x09,                         /* extensions length */
        0xff, 0x01, 0x00, 0x01, 0x00,       /* empty renegotiation_info */
        0x00, 0x17, 0x00, 0x00              /* extended_master_secret */
    };

    /* strict=0 is the control: the same hello must NOT be refused for this
     * reason when the option is off, so the rejection is attributable to the
     * option and not to the hello being malformed. strict=2 runs the
     * implicitly-offered hello with the option on. */
    for (strict = 0; strict <= 2; strict++) {
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL* ssl_c = NULL;
        struct test_memio_ctx test_ctx;
        byte rec[256];
        int idx = 0, err;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
                        wolfTLSv1_2_client_method, NULL), 0);
        if ((strict != 0) && EXPECT_SUCCESS())
            wolfSSL_set_options(ssl_c, WOLFSSL_OP_STRICT_EXTENSIONS);

        /* ClientHello out. */
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_READ);

        if (EXPECT_SUCCESS()) {
            const byte* sh = (strict == 2) ? shImplicitOnly : shUnsolicited;
            word16 shSz = (word16)((strict == 2) ? sizeof(shImplicitOnly)
                                                 : sizeof(shUnsolicited));
            rec[idx++] = 0x16; rec[idx++] = 0x03; rec[idx++] = 0x03;
            rec[idx++] = (byte)(shSz >> 8);
            rec[idx++] = (byte)(shSz & 0xff);
            XMEMCPY(rec + idx, sh, (size_t)shSz);
            idx += (int)shSz;
        }
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)rec,
                    idx), 0);

        wolfSSL_connect(ssl_c);
        err = wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR);

        if (strict == 1) {
            ExpectIntEQ(err, WC_NO_ERR_TRACE(EXT_NOT_ALLOWED));
        }
        else {
            /* strict == 0: option off. strict == 2: option on but every
             * extension present was offered, implicitly or otherwise. */
            ExpectIntNE(err, WC_NO_ERR_TRACE(EXT_NOT_ALLOWED));
        }

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
    }
#endif
    return EXPECT_RESULT();
}

/* The TLS 1.3 twin of test_tls12_split_handshake_header(): a handshake message
 * split inside its four byte header must reassemble there too. TLS 1.3 has its
 * own copy of the pendingHdr machinery in DoTls13HandShakeMsg(), and a server
 * built with wolfTLSv1_3_server_method() runs the initial ClientHello through
 * it - the hello is still in the clear, so the split can be built here.
 * Every split point inside the header is covered: after 1, 2 and 3 bytes. */
int test_tls13_split_handshake_header(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) \
    && !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    int splitAt;

    for (splitAt = 1; splitAt <= 3 && EXPECT_SUCCESS(); splitAt++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        byte ch[TEST_MEMIO_BUF_SZ];
        byte rec[TEST_MEMIO_BUF_SZ];
        int chSz = 0, bodySz, len2, idx = 0;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method),
                    0);

        /* Take a real ClientHello, then rebuild it as two records. */
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_READ);
        ExpectIntGT(chSz = test_ctx.s_msg_sizes[0], RECORD_HEADER_SZ + 4);
        ExpectIntLE(chSz, (int)sizeof(ch));

        if (EXPECT_SUCCESS()) {
            XMEMCPY(ch, test_ctx.s_buff, (size_t)chSz);
            test_ctx.s_len = 0;
            test_ctx.s_msg_count = 0;
            test_ctx.s_msg_pos = 0;

            /* The handshake message, without its record header. */
            bodySz = chSz - RECORD_HEADER_SZ;
            len2 = bodySz - splitAt;

            rec[idx++] = 0x16; rec[idx++] = 0x03; rec[idx++] = 0x03;
            rec[idx++] = 0x00; rec[idx++] = (byte)splitAt;
            XMEMCPY(rec + idx, ch + RECORD_HEADER_SZ, (size_t)splitAt);
            idx += splitAt;

            rec[idx++] = 0x16; rec[idx++] = 0x03; rec[idx++] = 0x03;
            rec[idx++] = (byte)(len2 >> 8); rec[idx++] = (byte)(len2 & 0xff);
            XMEMCPY(rec + idx, ch + RECORD_HEADER_SZ + splitAt, (size_t)len2);
            idx += len2;
        }
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
                    idx), 0);

        /* Reassembled and acted on: the server answers and then waits for the
         * client's next flight, rather than failing to parse. */
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_READ);
        ExpectIntGT(test_ctx.c_len, 0);

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* A TLS 1.3 client whose certificate setup callback asks to be called again
 * is called again, and the handshake completes. DoTls13CertificateRequest()
 * keeps the request's signature algorithms on ssl and its tail is re-run from
 * wolfSSL_connect_TLSv13(), as the TLS 1.2 path does from wolfSSL_connect().
 *
 * The server half has no such machinery and is refused instead - that is
 * test_tls13_cert_cb_deferral_refused() below. */
int test_tls13_cert_cb_deferral_retry(void)
{
    EXPECT_DECLS;
/* !WOLFSSL_NO_TLS12 although this is a TLS 1.3 test: it drives the shared
 * test_tls_cert_setup_cb helper above, which is compiled under that guard. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) \
    && defined(WOLFSSL_CERT_SETUP_CB) && !defined(NO_CERTS) \
    && !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT) \
    && !defined(NO_WOLFSSL_SERVER) \
    && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int j;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    /* Defer once, then be ready. */
    test_tls_cert_cb_defers = 1;
    test_tls_cert_cb_calls  = 0;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    /* On the client this time, so the CertificateRequest path is the one that
     * has to honour the deferral. */
    wolfSSL_CTX_set_cert_cb(ctx_c, test_tls_cert_setup_cb, NULL);
    /* Make the server ask for a client certificate, or the callback is never
     * reached, and let it accept the one the client holds. */
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    /* The shared callback reports readiness without installing anything, so
     * the credential itself is loaded here: what is under test is that the
     * deferral is honoured, not how the callback supplies a certificate. */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
        TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);

    /* A deferral surfaces as an error the memio driver will not tolerate, so
     * drive both ends by hand. */
    for (j = 0; j < 20; j++) {
        (void)wolfSSL_negotiate(ssl_c);
        (void)wolfSSL_negotiate(ssl_s);
        if (wolfSSL_is_init_finished(ssl_c) &&
                wolfSSL_is_init_finished(ssl_s))
            break;
    }

    /* Called twice - deferred, then asked again - and the handshake finished,
     * rather than being refused as it was before the retry existed. */
    ExpectIntEQ(test_tls_cert_cb_calls, 2);
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_c), 1);
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_s), 1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Only the TLS 1.2 paths carry the certificate-setup-callback resume
 * machinery. Under TLS 1.3 a callback that asks to be called again cannot be,
 * so the request is refused outright with a fatal internal_error rather than
 * being taken as success and stalling the handshake with no certificate. */
int test_tls13_cert_cb_deferral_refused(void)
{
    EXPECT_DECLS;
/* !WOLFSSL_NO_TLS12 although this is a TLS 1.3 test: it drives the shared
 * test_tls_cert_setup_cb helper above, which is compiled under that guard. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) \
    && defined(WOLFSSL_CERT_SETUP_CB) && !defined(NO_CERTS) \
    && !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT) \
    && !defined(NO_WOLFSSL_SERVER) \
    && !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    int i;

    /* i=0: the callback defers, which TLS 1.3 cannot honour. i=1: the same
     * callback ready straight away, which must still complete - without it a
     * callback that always failed would pass the case above. */
    for (i = 0; i < 2; i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int j;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        test_tls_cert_cb_defers = (i == 0) ? 1 : 0;
        test_tls_cert_cb_calls  = 0;

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method),
                    0);
        wolfSSL_CTX_set_cert_cb(ctx_s, test_tls_cert_setup_cb, NULL);

        /* A deferral surfaces as an error the memio driver will not tolerate,
         * so drive both ends by hand. */
        for (j = 0; j < 20; j++) {
            (void)wolfSSL_negotiate(ssl_c);
            (void)wolfSSL_negotiate(ssl_s);
            if (wolfSSL_is_init_finished(ssl_c) &&
                    wolfSSL_is_init_finished(ssl_s))
                break;
        }

        if (i == 0) {
            WOLFSSL_ALERT_HISTORY history;
            XMEMSET(&history, 0, sizeof(history));
            ExpectIntNE(wolfSSL_is_init_finished(ssl_s), 1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1),
                        WC_NO_ERR_TRACE(CLIENT_CERT_CB_ERROR));
            /* And the peer is told, rather than left waiting. */
            ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &history),
                        WOLFSSL_SUCCESS);
            ExpectIntEQ(history.last_tx.level, alert_fatal);
            ExpectIntEQ(history.last_tx.code, internal_error);
        }
        else {
            ExpectIntEQ(wolfSSL_is_init_finished(ssl_c), 1);
            ExpectIntEQ(wolfSSL_is_init_finished(ssl_s), 1);
            ExpectIntEQ(test_tls_cert_cb_calls, 1);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_set_max_proto_version() must refuse a version from the wrong protocol
 * family, and must refuse it before touching ssl->options.mask - the DTLS cases
 * stopped being no-ops once they started writing the mask. Two consequences the
 * check prevents: on a TLS object a DTLS version latched WOLFSSL_OP_NO_TLSv1_3
 * while still reporting success, silently capping the connection at TLS 1.2;
 * and "no maximum" (0) searches protoVerTbl backwards, so DTLS1_2_VERSION is
 * tried first and must not match a TLS object at all. */
int test_tls_set_max_proto_version_family(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSL_CLIENT) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    long maskBefore;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* A DTLS version on a TLS object: refused, and the option mask is left
     * exactly as it was rather than half-written. */
    if (EXPECT_SUCCESS()) {
        maskBefore = (long)wolfSSL_get_options(ssl);
        ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_2_VERSION),
                    WOLFSSL_FAILURE);
        ExpectIntEQ((long)wolfSSL_get_options(ssl), maskBefore);
        ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_VERSION),
                    WOLFSSL_FAILURE);
        ExpectIntEQ((long)wolfSSL_get_options(ssl), maskBefore);
    }

    /* wolfSSL does not support SSLv2, whatever the object. */
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, SSL2_VERSION),
                WOLFSSL_FAILURE);

    /* "No maximum" is accepted and must not disable TLS 1.3 on the way past
     * the DTLS entries in protoVerTbl. */
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_options(ssl) & WOLFSSL_OP_NO_TLSv1_3, 0);

    /* Right family still works. */
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, TLS1_2_VERSION),
                WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_get_options(ssl) & WOLFSSL_OP_NO_TLSv1_3, 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    ssl = NULL;
    ctx = NULL;

    /* And the mirror image: a TLS version on a DTLS object. */
#ifdef WOLFSSL_DTLS
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (EXPECT_SUCCESS()) {
        maskBefore = (long)wolfSSL_get_options(ssl);
        ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, TLS1_2_VERSION),
                    WOLFSSL_FAILURE);
        ExpectIntEQ((long)wolfSSL_get_options(ssl), maskBefore);
    }
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_2_VERSION),
                WOLFSSL_SUCCESS);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    ssl = NULL;
    ctx = NULL;

#ifdef WOLFSSL_DTLS13
    /* "No maximum" on a DTLS 1.3 object must leave it at DTLS 1.3. The search
     * walks protoVerTbl backwards, so before DTLS1_3_VERSION was in the table
     * the first entry it met was DTLS1_2_VERSION - which matched the major and
     * silently capped the object one version low. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, 0), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS())
        ExpectIntEQ(ssl->version.minor, DTLSv1_3_MINOR);
    /* And naming it explicitly is accepted rather than refused as a
     * wrong-family version. */
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_3_VERSION),
                WOLFSSL_SUCCESS);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    ssl = NULL;
    ctx = NULL;

    /* The CTX-side twin: objects created from it must not start life capped
     * at DTLS 1.2 either. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method()));
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx, 0), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (EXPECT_SUCCESS())
        ExpectIntEQ(ssl->version.minor, DTLSv1_3_MINOR);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
#endif
#endif
    return EXPECT_RESULT();
}

/* Not with OLD_HELLO_ALLOWED. Before the handshake completes, that build routes
 * any record whose type is neither handshake nor change_cipher_spec to the
 * SSLv2-hello parser, which rejects it with PARSE_ERROR before the check under
 * test is reached. The alert records below are exactly such a record, so the
 * result would say nothing about what this is checking. */
/* Warning alerts are bounded two ways. alertCount is the consecutive run,
 * reset by any record that shows progress, which stops a flood without
 * punishing a long connection that sees the occasional warning.
 * alertCountTotal is never reset, so a peer cannot sit just under the run
 * limit forever by interleaving one useful record between bursts. close_notify
 * is exempt from both - it is how a peer is supposed to leave.
 *
 * The lifetime bound is staged rather than reached by sending fifty alerts:
 * what is under test is that the total fires on its own, with the consecutive
 * run nowhere near its limit. */
int test_tls_alert_flood_bounds(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(OLD_HELLO_ALLOWED)
    int i;
    /* warning alert, user_canceled. */
    const byte warnAlert[]   = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5A };
    /* warning alert, close_notify. */
    const byte closeNotify[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00 };

    for (i = 0; i < 3; i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int err, j;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method),
                    0);

        if (i == 0) {
            /* The consecutive run on its own. */
            for (j = 0; j < WOLFSSL_ALERT_COUNT_MAX; j++) {
                ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                            (const char*)warnAlert, 7), 0);
            }
        }
        else {
            /* One short of the lifetime bound, with the run at zero. */
            if (EXPECT_SUCCESS()) {
                ssl_s->options.alertCount = 0;
                ssl_s->options.alertCountTotal =
                    (word16)(WOLFSSL_ALERT_COUNT_MAX * 10) - 1;
            }
            ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                        (const char*)((i == 1) ? warnAlert : closeNotify), 7),
                        0);
        }

        ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
        err = wolfSSL_get_error(ssl_s, -1);

        if (i == 2) {
            /* close_notify is exempt: it must not be what trips the bound,
             * even sitting right on it. */
            ExpectIntNE(err, WC_NO_ERR_TRACE(ALERT_COUNT_E));
        }
        else {
            ExpectIntEQ(err, WC_NO_ERR_TRACE(ALERT_COUNT_E));
        }

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* Not with OLD_HELLO_ALLOWED. Before the handshake completes, that build routes
 * any record whose type is neither handshake nor change_cipher_spec to the
 * SSLv2-hello parser, which rejects it with PARSE_ERROR before the check under
 * test is reached. The alert records below are exactly such a record, so the
 * result would say nothing about what this is checking. */
/* A record of another type must not arrive while part of a handshake message
 * header is still being held. Splicing one in lets the two halves of a header
 * be attributed to different records, so the rule is refused in every version -
 * unlike the fragmented-message half of the same check, which is TLS 1.3 only
 * because application data during a TLS 1.2 renegotiation is normal.
 *
 * The interleaved record here is a warning alert, which is otherwise accepted
 * at this point in the handshake - so a rejection can only come from the
 * interleaving itself, not from the record being unwelcome on its own. */
int test_tls_record_between_handshake_fragments(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(OLD_HELLO_ALLOWED)
    int i;
    /* handshake record carrying only 2 of the 4 header bytes: type
     * client_hello, then the first byte of the 24-bit length. */
    const byte partialHdr[] = { 0x16, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00 };
    /* warning alert, user_canceled - benign on its own. */
    const byte warnAlert[]  = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x5A };
    /* the remaining 2 header bytes, as a handshake record. */
    const byte restOfHdr[]  = { 0x16, 0x03, 0x03, 0x00, 0x02, 0x00, 0x00 };

    for (i = 0; i < 2; i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        const byte* second = (i == 0) ? warnAlert : restOfHdr;
        int err;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method),
                    0);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                    (const char*)partialHdr, (int)sizeof(partialHdr)), 0);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                    (const char*)second, 7), 0);

        ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
        err = wolfSSL_get_error(ssl_s, -1);

        if (i == 0) {
            WOLFSSL_ALERT_HISTORY history;
            XMEMSET(&history, 0, sizeof(history));
            /* Refused, and the peer is told why rather than being left to see
             * only the application's close_notify. */
            ExpectIntEQ(err, WC_NO_ERR_TRACE(OUT_OF_ORDER_E));
            ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &history),
                        WOLFSSL_SUCCESS);
            ExpectIntEQ(history.last_tx.level, alert_fatal);
            ExpectIntEQ(history.last_tx.code, unexpected_message);
        }
        else {
            /* Two handshake records carrying one header between them is not
             * the interleaving case, so whatever happens next it is not this
             * rejection. */
            ExpectIntNE(err, WC_NO_ERR_TRACE(OUT_OF_ORDER_E));
        }

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* RFC 9846 5.1, and RFC 5246 6.2.1 before it, caps a TLSPlaintext at 2^14
 * bytes: "The record layer fragments information blocks into TLSPlaintext
 * records carrying data in chunks of 2^14 bytes or less." The extra allowances
 * for a MAC, an IV and padding belong to a TLSCiphertext, so a record arriving
 * while the read side is still in the clear does not get them - announcing more
 * than 2^14 there is a record_overflow, which LENGTH_ERROR produces.
 *
 * Only the record header is injected: GetRecordHeader() decides on the
 * announced length before any of the body is read, so a 5-byte header is the
 * whole input the check needs. */
int test_tls_plaintext_record_length_bound(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_CERTS) && !defined(NO_RSA)
    int i;
    /* 2^14 + 1: one byte past the TLSPlaintext ceiling. Before the read-side
     * allowances were scoped to ciphertext this sat inside the old bound of
     * 2^14 + MAX_MSG_EXTRA + MAX_PAD_SIZE and was accepted. */
    const byte tooBig[]  = { 0x16, 0x03, 0x03, 0x40, 0x01 };
    /* Exactly 2^14: still legal, so the server waits for the body rather than
     * rejecting. This is the control - without it a bound that refused
     * everything would pass the case above. */
    const byte atLimit[] = { 0x16, 0x03, 0x03, 0x40, 0x00 };

    for (i = 0; i < 2; i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        const byte* rec = (i == 0) ? tooBig : atLimit;
        int ret, err;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method),
                    0);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
                    5), 0);

        ret = wolfSSL_accept(ssl_s);
        err = wolfSSL_get_error(ssl_s, ret);
        ExpectIntNE(ret, WOLFSSL_SUCCESS);
        if (i == 0) {
            /* Refused on the length alone. */
            ExpectIntEQ(err, WC_NO_ERR_TRACE(LENGTH_ERROR));
        }
        else {
            /* Accepted as a length; only the body is missing. */
            ExpectIntEQ(err, WOLFSSL_ERROR_WANT_READ);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

int test_tls12_client_cert_cb_deferred(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_CERT_SETUP_CB) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_CERTS) && !defined(NO_RSA) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_FILESYSTEM)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
#ifdef KEEP_PEER_CERT
    WOLFSSL_X509* peer = NULL;
#endif
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_tls_cert_cb_defers = 2;
    test_tls_cert_cb_calls = 0;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* The SSL objects already exist, so anything that is copied out of the
     * CTX at wolfSSL_new() time has to be set on them directly. The cert
     * callback is read through ssl->ctx when it is needed, so the CTX is the
     * right place for that one. */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
        TEST_CERT_FILETYPE), WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_cert_cb(ctx_c, test_tls_cert_setup_cb, NULL);

    /* Server asks for a client certificate and can verify it. */
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s,
        WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

    /* The memio helper only tolerates WANT_READ/WANT_WRITE, so drive the two
     * ends by hand: a deferral surfaces as WANT_X509_LOOKUP and the loop has
     * to keep going. */
    {
        int i;
        for (i = 0; i < 20; i++) {
            (void)wolfSSL_negotiate(ssl_c);
            (void)wolfSSL_negotiate(ssl_s);
            if (wolfSSL_is_init_finished(ssl_c) &&
                    wolfSSL_is_init_finished(ssl_s))
                break;
        }
    }
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_c), 1);
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_s), 1);

    /* Deferred twice and then satisfied, so consulted three times - which it
     * can only be if the connect state machine kept coming back to it. */
    ExpectIntEQ(test_tls_cert_cb_calls, 3);
    ExpectIntEQ(test_tls_cert_cb_defers, 0);

    /* And the client really did send its certificate, rather than carrying on
     * with sendVerify left unset. */
    /* wolfSSL_get_peer_certificate() is compiled only under KEEP_PEER_CERT,
     * which --enable-certsetupcb does not imply, so the rest of this test still
     * runs without it. */
#ifdef KEEP_PEER_CERT
    peer = wolfSSL_get_peer_certificate(ssl_s);
    ExpectNotNull(peer);
    /* A duplicate, owned by this caller. */
    wolfSSL_X509_free(peer);
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A deferred cert setup callback has to be retryable when the handshake is
 * being driven implicitly - the application never calls wolfSSL_accept(), it
 * just reads, and wolfSSL runs the handshake from inside wolfSSL_read().
 *
 * ReceiveData() refuses to run when ssl->error is set, forgiving only a short
 * list of retryable conditions (WANT_READ, WANT_WRITE, WC_PENDING_E,
 * APP_DATA_READY). WOLFSSL_ERROR_WANT_X509_LOOKUP_E was not on that list, so
 * once the callback deferred, every later wolfSSL_read() bounced straight back
 * out with the stored error and the callback was never called a second time:
 * the handshake could not make progress and the peer waited forever.
 * wolfSSL_accept() was unaffected, which is why this only showed up on the
 * implicit path.
 */
int test_tls12_cert_cb_deferred_implicit(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_CERT_SETUP_CB) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_CERTS) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char msg[] = "implicit handshake";
    char buf[64];
    int i;
    int readRet = -1;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_tls_cert_cb_defers = 2;
    test_tls_cert_cb_calls = 0;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_CTX_set_cert_cb(ctx_s, test_tls_cert_setup_cb, NULL);

    /* The server never calls wolfSSL_accept(): it only ever reads, so the
     * handshake has to be driven from inside wolfSSL_read(). */
    for (i = 0; i < 40 && EXPECT_SUCCESS(); i++) {
        int cret = wolfSSL_connect(ssl_c);
        if (cret != WOLFSSL_SUCCESS) {
            int cerr = wolfSSL_get_error(ssl_c, cret);
            if ((cerr != WOLFSSL_ERROR_WANT_READ) &&
                    (cerr != WOLFSSL_ERROR_WANT_WRITE)) {
                ExpectIntEQ(cerr, WOLFSSL_ERROR_WANT_READ);
                break;
            }
        }
        readRet = wolfSSL_read(ssl_s, buf, (int)sizeof(buf));
        if (readRet > 0)
            break;
        if (wolfSSL_is_init_finished(ssl_c) && (cret == WOLFSSL_SUCCESS)) {
            /* Handshake done - send something for the server to read. */
            ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
                    (int)sizeof(msg));
        }
    }

    /* The callback deferred twice and then succeeded, so it ran three times,
     * which it can only do if wolfSSL_read() kept driving the handshake. */
    ExpectIntEQ(test_tls_cert_cb_calls, 3);
    ExpectIntEQ(test_tls_cert_cb_defers, 0);
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_s), 1);
    ExpectIntEQ(readRet, (int)sizeof(msg));
    ExpectStrEQ(buf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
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

/* Guard: version negotiation still works across the range, and the connection
 * carries data afterwards. The record layer version of the initial ClientHello
 * is a compatibility field, so lowering it must not disturb which version is
 * actually negotiated. */
int test_tls_version_negotiation_still_works(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS) && !defined(NO_RSA) && \
    !defined(NO_AES) && !defined(NO_SHA256)
    struct {
        method_provider cm;
        method_provider sm;
        int             expect;
    } cases[] = {
        { wolfTLSv1_2_client_method, wolfTLSv1_2_server_method,
          TLS1_2_VERSION },
        { wolfTLSv1_1_client_method, wolfTLSv1_1_server_method,
          TLS1_1_VERSION },
        { wolfSSLv23_client_method,  wolfTLSv1_1_server_method,
          TLS1_1_VERSION },
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        const char msg[] = "version negotiation";
        char buf[64];

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        cases[i].cm, cases[i].sm), 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_version(ssl_c), cases[i].expect);
        ExpectIntEQ(wolfSSL_version(ssl_s), cases[i].expect);

        ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
                (int)sizeof(msg));
        XMEMSET(buf, 0, sizeof(buf));
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
                (int)sizeof(msg));
        ExpectBufEQ(buf, msg, sizeof(msg));

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* The record layer version of the first ClientHello must be the lowest version
 * the client might negotiate, capped at TLS 1.0.
 *
 * RFC 5246 E.1: that field is a compatibility hint, not the version being
 * proposed - ClientHello.client_version carries the proposal. Servers that are
 * intolerant of a higher record version drop the record outright, so every
 * implementation sends 0x0301 (or lower, if that is all it supports). wolfSSL
 * stamped its own maximum.
 *
 * A renegotiation also returns connectState to CONNECT_BEGIN, so the cap is
 * checked to apply only to the first hello: by then a version is agreed and the
 * records are encrypted, and lowering it would have the peer reject them. */
int test_tls_client_hello_record_version(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS) && !defined(NO_RSA)
    struct {
        method_provider cm;
        word16          expectRecord;   /* record layer version */
        word16          expectClient;   /* ClientHello.client_version */
    } cases[] = {
        /* TLS 1.2 client: proposes 1.2, stamps the record 1.0. */
        { wolfTLSv1_2_client_method, 0x0301, 0x0303 },
        /* TLS 1.1 client: same cap. */
        { wolfTLSv1_1_client_method, 0x0301, 0x0302 },
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        WOLFSSL_CTX *ctx_c = NULL;
        WOLFSSL *ssl_c = NULL;
        struct test_memio_ctx test_ctx;
        const byte* rec;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
                        cases[i].cm, NULL), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);

        ExpectIntGT(test_ctx.s_len, 5 + 4 + 2);
        rec = (const byte*)test_ctx.s_buff;
        ExpectIntEQ(rec[0], handshake);
        ExpectIntEQ((rec[1] << 8) | rec[2], cases[i].expectRecord);
        /* The proposal itself is untouched. */
        ExpectIntEQ(rec[5], client_hello);
        ExpectIntEQ((rec[9] << 8) | rec[10], cases[i].expectClient);

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
    }
#endif
    return EXPECT_RESULT();
}
