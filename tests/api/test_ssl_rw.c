/* test_ssl_rw.c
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
/* For the SSL_set_max_send_fragment() compatibility names. */
#include <wolfssl/openssl/ssl.h>
#ifdef OPENSSL_EXTRA
    #include <wolfssl/openssl/buffer.h>
#endif

#include <tests/utils.h>
#include <tests/api/test_ssl_rw.h>

/* Tests for the application read/write APIs in src/ssl_api_rw.c (moved from
 * ssl.c). These cover functions not already exercised elsewhere in api.c. */

int test_wolfSSL_BUF_MEM_resize(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    WOLFSSL_BUF_MEM* buf = NULL;
    size_t tooLarge = (size_t)WC_MAX_SINT_OF(int) + 1U;

    ExpectIntEQ(wolfSSL_BUF_MEM_resize(NULL, 4), 0);
    ExpectIntEQ(wolfSSL_BUF_MEM_grow(NULL, 4), 0);
    ExpectNotNull(buf = wolfSSL_BUF_MEM_new());
    ExpectIntEQ(wolfSSL_BUF_MEM_grow(buf, 0), 0);
    ExpectIntEQ(wolfSSL_BUF_MEM_grow(buf, 4), 4);
    if (EXPECT_SUCCESS()) {
        XMEMCPY(buf->data, "abcd", 4);
        /* Resizing within the allocation preserves the tail. Growing
         * with zero fill clears only the newly exposed bytes. */
        ExpectIntEQ(wolfSSL_BUF_MEM_grow(buf, 2), 2);
        ExpectIntEQ(wolfSSL_BUF_MEM_resize(buf, 4), 4);
        ExpectBufEQ(buf->data, "abcd", 4);
        ExpectIntEQ(wolfSSL_BUF_MEM_grow(buf, 2), 2);
        ExpectIntEQ(wolfSSL_BUF_MEM_grow(buf, 4), 4);
        ExpectBufEQ(buf->data, "ab\0\0", 4);
        ExpectIntEQ(wolfSSL_BUF_MEM_resize(buf, 0), 0);
        ExpectIntEQ(wolfSSL_BUF_MEM_resize(buf, tooLarge), 0);
        ExpectIntEQ(wolfSSL_BUF_MEM_grow(buf, tooLarge), 0);
        ExpectIntEQ(buf->length, 4);
        ExpectIntEQ(wolfSSL_BUF_MEM_resize(buf, 4), 4);
        ExpectIntEQ(wolfSSL_BUF_MEM_resize(buf, 2), 2);
        ExpectBufEQ(buf->data, "ab", 2);
    }
    wolfSSL_BUF_MEM_free(buf);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && !defined(NO_BIO) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#define TEST_SSL_BIO_RETRY
/* Stop the operation before the BIO can consume data or change retry flags. */
static long test_bio_block(WOLFSSL_BIO* bio, int cmd, const char* argp,
    int argi, long argl, long ret)
{
    (void)bio;
    (void)argp;
    (void)argi;
    (void)argl;
    if (cmd == WOLFSSL_BIO_CB_READ || cmd == WOLFSSL_BIO_CB_WRITE)
        return 0;
    return ret;
}
#endif

int test_wolfSSL_BioReplace(void)
{
    EXPECT_DECLS;
#ifdef TEST_SSL_BIO_RETRY
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_BIO* head = NULL;
    WOLFSSL_BIO* tail = NULL;
    WOLFSSL_BIO* rd = NULL;
    WOLFSSL_BIO* shared = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectNotNull(head = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectNotNull(tail = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectNotNull(rd = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectNotNull(shared = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    if (EXPECT_SUCCESS()) {
        /* Replacing a read-only BIO must preserve explicit I/O callbacks.
         * A BIO used in both directions is released just once. */
        wolfSSL_set_rbio(ssl, rd);
        rd = NULL;
        wolfSSL_SSLSetIORecv(ssl, wolfSSL_BioReceive);
        wolfSSL_SSLSetIOSend(ssl, wolfSSL_BioSend);
        wolfSSL_BIO_set_flags(shared,
            WOLFSSL_BIO_FLAG_READ | WOLFSSL_BIO_FLAG_WRITE);
        wolfSSL_set_bio(ssl, shared, shared);
        shared = NULL;
        ExpectTrue(ssl->CBIORecv == wolfSSL_BioReceive);
        ExpectTrue(ssl->CBIOSend == wolfSSL_BioSend);
        ExpectTrue(ssl->biord == ssl->biowr);

        /* The chain owns its tail even while SSL uses it for writes. */
        ExpectTrue(wolfSSL_BIO_push(head, tail) == head);
        wolfSSL_set_bio(ssl, wolfSSL_BIO_new(wolfSSL_BIO_s_mem()), tail);
        ExpectNotNull(ssl->biord);
        wolfSSL_set_bio(ssl, NULL, NULL);
        ExpectNull(ssl->biord);
        ExpectNull(ssl->biowr);
        ExpectTrue(wolfSSL_BIO_next(head) == tail);
        ExpectIntEQ(wolfSSL_BIO_write(tail, "a", 1), 1);
        tail = NULL;
    }
    wolfSSL_free(ssl);
    wolfSSL_BIO_free_all(head);
    wolfSSL_BIO_free(tail);
    wolfSSL_BIO_free(rd);
    wolfSSL_BIO_free(shared);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_BioRetry(void)
{
    EXPECT_DECLS;
#ifdef TEST_SSL_BIO_RETRY
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_BIO* rd = NULL;
    WOLFSSL_BIO* wr = NULL;
    WOLFSSL_BIO* peer = NULL;
    char ch = 'x';

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectNotNull(rd = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    ExpectNotNull(wr = wolfSSL_BIO_new(wolfSSL_BIO_s_mem()));
    if (ssl != NULL)
        wolfSSL_set_bio(ssl, rd, wr);
    if (EXPECT_SUCCESS()) {
        wolfSSL_BIO_set_callback(rd, test_bio_block);
        wolfSSL_BIO_set_callback(wr, test_bio_block);
        wolfSSL_BIO_clear_flags(rd, WOLFSSL_BIO_FLAG_RETRY);
        wolfSSL_BIO_clear_flags(wr, WOLFSSL_BIO_FLAG_RETRY);
        ExpectIntEQ(wolfSSL_BioReceive(ssl, &ch, 1, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL));
        ExpectIntEQ(wolfSSL_BioSend(ssl, &ch, 1, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL));
        wolfSSL_BIO_set_flags(rd, WOLFSSL_BIO_FLAG_RETRY);
        wolfSSL_BIO_set_flags(wr, WOLFSSL_BIO_FLAG_RETRY);
        ExpectIntEQ(wolfSSL_BioReceive(ssl, &ch, 1, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ));
        ExpectIntEQ(wolfSSL_BioSend(ssl, &ch, 1, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE));
        wolfSSL_BIO_clear_flags(rd, WOLFSSL_BIO_FLAG_READ);
        wolfSSL_BIO_clear_flags(wr, WOLFSSL_BIO_FLAG_WRITE);
        ExpectIntEQ(wolfSSL_BioReceive(ssl, &ch, 1, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL));
        ExpectIntEQ(wolfSSL_BioSend(ssl, &ch, 1, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL));
    }

    /* A pending write takes priority only if the read side can report
     * pending bytes and is empty. The SSL owns each installed BIO. */
    if (EXPECT_SUCCESS()) {
        wolfSSL_BIO_set_retry_read(rd);
        wolfSSL_set_wbio(ssl, NULL);
        ExpectIntEQ(wolfSSL_BioReceive(ssl, &ch, 1, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ));
        wr = NULL;
        ExpectNotNull(wr = wolfSSL_BIO_new(wolfSSL_BIO_s_bio()));
        wolfSSL_set_wbio(ssl, wr);
        ExpectNotNull(peer = wolfSSL_BIO_new(wolfSSL_BIO_s_bio()));
        ExpectIntEQ(wolfSSL_BIO_make_bio_pair(wr, peer), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_BioReceive(ssl, &ch, 1, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ));
        ExpectIntEQ(wolfSSL_BIO_write(peer, &ch, 1), 1);
        ExpectIntEQ(wolfSSL_BioReceive(ssl, &ch, 1, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE));
        wolfSSL_BIO_set_callback(rd, NULL);
        ExpectIntEQ(wolfSSL_BIO_write(rd, &ch, 1), 1);
        wolfSSL_BIO_set_callback(rd, test_bio_block);
        wolfSSL_BIO_set_retry_read(rd);
        ExpectIntEQ(wolfSSL_BioReceive(ssl, &ch, 1, NULL),
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ));
    }
    if (EXPECT_SUCCESS()) {
        rd = NULL;
        ExpectNotNull(rd = wolfSSL_BIO_new(wolfSSL_BIO_s_null()));
        wolfSSL_set_rbio(ssl, rd);
        if (rd != NULL) {
            wolfSSL_BIO_set_callback(rd, test_bio_block);
            wolfSSL_BIO_set_retry_read(rd);
            ExpectIntEQ(wolfSSL_BioReceive(ssl, &ch, 1, NULL),
                WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ));
        }
    }
    wolfSSL_free(ssl);
    wolfSSL_BIO_free(peer);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(USE_WINDOWS_API) && !defined(_WIN32) && !defined(NO_WRITEV) && \
    !defined(WOLFSSL_NO_TLS12)
/* Read exactly want bytes of application data from ssl into out.
 *
 * wolfSSL_read() returns at most one record's worth, so a payload larger than
 * a record needs several calls.
 *
 * @param [in, out] ssl   SSL/TLS object to read from.
 * @param [out]     out   Buffer to hold the data read.
 * @param [in]      want  Number of bytes expected.
 * @return  want on success.
 * @return  -1 when a read fails or returns no data.
 */
static int test_ssl_rw_read_all(WOLFSSL* ssl, byte* out, int want)
{
    int ret = want;
    int got = 0;

    while (got < want) {
        int rd = wolfSSL_read(ssl, out + got, want - got);

        if (rd <= 0) {
            ret = -1;
            break;
        }
        got += rd;
    }

    return ret;
}
#endif

/* Test wolfSSL_send().
 *
 * Covers parameter validation, that data written with socket flags reaches
 * the peer, and that the caller's write flags are restored afterwards.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_send(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) \
    && !defined(WOLFSSL_LEANPSK) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "hello wolfssl send";
    char reply[64];

    /* NULL SSL object is rejected before anything is sent. */
    ExpectIntEQ(wolfSSL_send(NULL, msg, (int)sizeof(msg), 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* NULL data and a negative length are rejected. */
    ExpectIntEQ(wolfSSL_send(ssl_c, NULL, (int)sizeof(msg), 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_send(ssl_c, msg, -1, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Mark the write flags so the restore can be observed. The memio write
     * callback ignores them, so any value is safe here. */
    if (ssl_c != NULL) {
        ssl_c->wflags = 0x5a;
    }

    /* Data sent with flags reaches the peer unchanged. */
    ExpectIntEQ(wolfSSL_send(ssl_c, msg, (int)sizeof(msg), 0),
        (int)sizeof(msg));
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_recv(ssl_s, reply, (int)sizeof(reply), 0),
        (int)sizeof(msg));
    ExpectBufEQ(reply, msg, sizeof(msg));

    /* The caller's write flags are put back after the send. */
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->wflags, 0x5a);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test wolfSSL_writev().
 *
 * Covers the length overflow check, the stack/static gather buffer path, the
 * heap gather buffer path taken when the total exceeds FILE_BUFFER_SIZE, and
 * an empty vector.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_writev(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(USE_WINDOWS_API) && !defined(_WIN32) && !defined(NO_WRITEV) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    /* Enough to push the total past FILE_BUFFER_SIZE and onto the heap. */
    byte  msg[FILE_BUFFER_SIZE + 64];
    byte  reply[FILE_BUFFER_SIZE + 64];
    struct iovec iov[3];
    int   i;
    int   small_sz;
    int   large_sz;

    for (i = 0; i < (int)sizeof(msg); i++) {
        msg[i] = (byte)(i * 7 + 13);
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* A total length that overflows is rejected. The buffers are never read
     * so the bogus length is safe. */
    iov[0].iov_base = (void*)msg;
    iov[0].iov_len  = (size_t)-1;
    iov[1].iov_base = (void*)msg;
    iov[1].iov_len  = 2;
    ExpectIntEQ(wolfSSL_writev(ssl_c, iov, 2), WC_NO_ERR_TRACE(BUFFER_E));

    /* Arguments are validated before anything is read from the object. */
    ExpectIntEQ(wolfSSL_writev(NULL, iov, 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_writev(ssl_c, NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_writev(ssl_c, iov, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* An empty vector writes nothing and is not an error, with or without a
     * vector array. */
    ExpectIntEQ(wolfSSL_writev(ssl_c, iov, 0), 0);
    ExpectIntEQ(wolfSSL_writev(ssl_c, NULL, 0), 0);

    /* Segments totalling less than FILE_BUFFER_SIZE use the static buffer. */
    small_sz = 96;
    iov[0].iov_base = (void*)msg;
    iov[0].iov_len  = 32;
    iov[1].iov_base = (void*)(msg + 32);
    iov[1].iov_len  = 32;
    iov[2].iov_base = (void*)(msg + 64);
    iov[2].iov_len  = 32;
    ExpectIntEQ(wolfSSL_writev(ssl_c, iov, 3), small_sz);
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(test_ssl_rw_read_all(ssl_s, reply, small_sz), small_sz);
    ExpectBufEQ(reply, msg, small_sz);

    /* Segments totalling more than FILE_BUFFER_SIZE allocate from the heap. */
    large_sz = (int)sizeof(msg);
    iov[0].iov_base = (void*)msg;
    iov[0].iov_len  = 64;
    iov[1].iov_base = (void*)(msg + 64);
    iov[1].iov_len  = (size_t)large_sz - 64;
    ExpectIntEQ(wolfSSL_writev(ssl_c, iov, 2), large_sz);
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(test_ssl_rw_read_all(ssl_s, reply, large_sz), large_sz);
    ExpectBufEQ(reply, msg, large_sz);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test wolfSSL_get_shutdown().
 *
 * Covers the NULL object case and each stage of a bidirectional shutdown:
 * nothing exchanged, close_notify sent, close_notify received, and the
 * completed shutdown.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get_shutdown(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char reply[16];

    /* NULL object reports no shutdown state. */
    ExpectIntEQ(wolfSSL_get_shutdown(NULL), 0);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Nothing has been sent or received on an open connection. */
    ExpectIntEQ(wolfSSL_get_shutdown(ssl_c), 0);
    ExpectIntEQ(wolfSSL_get_shutdown(ssl_s), 0);

    /* The client sends its close_notify but has not seen the peer's. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(wolfSSL_get_shutdown(ssl_c), WOLFSSL_SENT_SHUTDOWN);

    /* The server reads the alert and reports it as received. */
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)), 0);
    ExpectIntEQ(wolfSSL_get_shutdown(ssl_s), WOLFSSL_RECEIVED_SHUTDOWN);

    /* The server replies, completing the exchange on its side. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_shutdown(ssl_s),
        WOLFSSL_SENT_SHUTDOWN | WOLFSSL_RECEIVED_SHUTDOWN);

    /* The client processes the reply and is done too. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_shutdown(ssl_c),
        WOLFSSL_SENT_SHUTDOWN | WOLFSSL_RECEIVED_SHUTDOWN);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test wolfSSL_want(), wolfSSL_want_read() and wolfSSL_want_write().
 *
 * Drives the SSL object into a WANT_READ state (read with nothing to read)
 * and a WANT_WRITE state (write with the transport blocked) and checks what
 * each accessor reports.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_want(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "hello wolfssl want";
    char reply[64];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* A completed handshake leaves nothing outstanding. */
    ExpectIntEQ(wolfSSL_want_read(ssl_c), 0);
    ExpectIntEQ(wolfSSL_want_write(ssl_c), 0);
#ifdef OPENSSL_EXTRA
    ExpectIntEQ(wolfSSL_want(NULL), WOLFSSL_NOTHING);
    ExpectIntEQ(wolfSSL_want(ssl_c), WOLFSSL_NOTHING);
    /* The per-direction variants take NULL too. */
    ExpectIntEQ(wolfSSL_want_read(NULL), 0);
    ExpectIntEQ(wolfSSL_want_write(NULL), 0);
#endif

    /* Reading with no record available reports a wanted read. */
    ExpectIntLT(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, 0), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_want_read(ssl_c), 1);
    ExpectIntEQ(wolfSSL_want_write(ssl_c), 0);
#ifdef OPENSSL_EXTRA
    ExpectIntEQ(wolfSSL_want(ssl_c), WOLFSSL_READING);
#endif

    /* Writing with the transport blocked reports a wanted write. */
    test_memio_simulate_want_write(&test_ctx, 1, 1);
    ExpectIntLT(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, 0), WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(wolfSSL_want_write(ssl_c), 1);
    ExpectIntEQ(wolfSSL_want_read(ssl_c), 0);
#ifdef OPENSSL_EXTRA
    ExpectIntEQ(wolfSSL_want(ssl_c), WOLFSSL_WRITING);
#endif
    test_memio_simulate_want_write(&test_ctx, 1, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test wolfSSL_pending() and wolfSSL_has_pending().
 *
 * Leaves part of a record undelivered by reading less than was written and
 * checks that both report the buffered remainder, then that draining it
 * clears the report.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_pending_api(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte msg[32];
    byte reply[32];
    int i;

    for (i = 0; i < (int)sizeof(msg); i++) {
        msg[i] = (byte)i;
    }

    /* NULL object is rejected by both. */
    ExpectIntEQ(wolfSSL_pending(NULL), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_has_pending(NULL), WOLFSSL_FAILURE);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Nothing buffered on an idle connection. */
    ExpectIntEQ(wolfSSL_pending(ssl_c), 0);
    ExpectIntEQ(wolfSSL_has_pending(ssl_c), 0);

    /* Read less than the record holds - the rest stays buffered. */
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
        (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, 8), 8);
    ExpectBufEQ(reply, msg, 8);
    ExpectIntEQ(wolfSSL_pending(ssl_c), (int)sizeof(msg) - 8);
    ExpectIntEQ(wolfSSL_has_pending(ssl_c), 1);

    /* Draining the remainder clears the buffered data. */
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(msg) - 8),
        (int)sizeof(msg) - 8);
    ExpectBufEQ(reply, msg + 8, sizeof(msg) - 8);
    ExpectIntEQ(wolfSSL_pending(ssl_c), 0);
    ExpectIntEQ(wolfSSL_has_pending(ssl_c), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test wolfSSL_has_pending() with two DTLS records in one datagram.
 *
 * A DTLS read takes the whole datagram, so the second record is still
 * buffered, though not decrypted, after the first one is read.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_has_pending_dtls_datagram(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13))
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte reply[1];
    size_t i;
    struct {
        method_provider client_meth;
        method_provider server_meth;
        const char* cipher;
    } params[] = {
#ifndef WOLFSSL_NO_TLS12
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method, NULL },
#if !defined(WOLFSSL_AEAD_ONLY) && !defined(NO_RSA) && !defined(NO_AES) && \
    defined(HAVE_AES_CBC) && !defined(NO_SHA256) && defined(HAVE_ECC)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
          "ECDHE-RSA-AES128-SHA256" },
#endif
#endif
#ifdef WOLFSSL_DTLS13
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, NULL },
#endif
    };

    for (i = 0; i < XELEM_CNT(params) && !EXPECT_FAIL(); i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, params[i].client_meth, params[i].server_meth), 0);
        if (params[i].cipher != NULL) {
            ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, params[i].cipher),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, params[i].cipher),
                WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        test_memio_clear_buffer(&test_ctx, 1);

        ExpectIntEQ(wolfSSL_write(ssl_s, "A", 1), 1);
        ExpectIntEQ(wolfSSL_write(ssl_s, "B", 1), 1);

        /* Deliver both records in one datagram */
        ExpectIntEQ(test_ctx.c_msg_count, 2);
        if (EXPECT_SUCCESS()) {
            test_ctx.c_msg_sizes[0] += test_ctx.c_msg_sizes[1];
            test_ctx.c_msg_count = 1;
        }

        ExpectIntEQ(wolfSSL_read(ssl_c, reply, sizeof(reply)), 1);
        ExpectIntEQ(reply[0], 'A');
        ExpectIntEQ(wolfSSL_pending(ssl_c), 0);
        ExpectIntEQ(wolfSSL_has_pending(ssl_c), 1);

        ExpectIntEQ(wolfSSL_read(ssl_c, reply, sizeof(reply)), 1);
        ExpectIntEQ(reply[0], 'B');
        ExpectIntEQ(wolfSSL_has_pending(ssl_c), 0);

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

/* Test parameter validation across the read/write APIs.
 *
 * Every entry point in ssl_api_rw.c rejects a NULL object, a NULL buffer or a
 * negative length before touching the connection.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_rw_bad_args(void)
{
    EXPECT_DECLS;
/* wolfSSL_recv() below is only defined when WOLFSSL_LEANPSK is not, as in
 * test_wolfSSL_send(). */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_LEANPSK)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char buf[16];
    size_t rd = 0;
    size_t wr = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* wolfSSL_write() and wolfSSL_read(). */
    ExpectIntEQ(wolfSSL_write(NULL, buf, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_write(ssl_c, NULL, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_write(ssl_c, buf, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_read(NULL, buf, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_read(ssl_c, NULL, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, -1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wolfSSL_peek() shares the read path. */
    ExpectIntEQ(wolfSSL_peek(NULL, buf, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_peek(ssl_c, buf, -1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wolfSSL_recv() validates before setting the socket flags. */
    ExpectIntEQ(wolfSSL_recv(NULL, buf, (int)sizeof(buf), 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_recv(ssl_c, NULL, (int)sizeof(buf), 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_recv(ssl_c, buf, -1, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wolfSSL_shutdown() and wolfSSL_SendUserCanceled() report their own
     * failure codes for a NULL object. */
    ExpectIntEQ(wolfSSL_shutdown(NULL), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_SendUserCanceled(NULL),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    /* wolfSSL_inject() rejects a non-positive length as well. */
    ExpectIntEQ(wolfSSL_inject(NULL, buf, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_inject(ssl_c, NULL, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_inject(ssl_c, buf, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* The _ex variants report a write or read failure as 0, but a NULL object
     * is surfaced as an error code by both so it cannot be mistaken for one.
     * Seed the counts with a value neither call could produce, so what each
     * does to its own is visible. */
    wr = 0x5a5a;
    rd = 0x5a5a;
    /* write_ex clears the count before validating anything, so it reads as
     * zero even though nothing was written. */
    ExpectIntEQ(wolfSSL_write_ex(NULL, buf, sizeof(buf), &wr),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wr, 0);
    /* read_ex only sets the count when data was read, so it is left alone. */
    ExpectIntEQ(wolfSSL_read_ex(NULL, buf, sizeof(buf), &rd),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(rd, 0x5a5a);
    /* Neither writes through a NULL count. */
    ExpectIntEQ(wolfSSL_write_ex(NULL, buf, sizeof(buf), NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_read_ex(NULL, buf, sizeof(buf), NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_TLS12)
/* Number of times the info callback below has been invoked. */
static int test_ssl_rw_info_calls = 0;
/* Type reported by the most recent info callback invocation. */
static int test_ssl_rw_info_type  = 0;

/* Info callback recording what the read/write APIs report.
 *
 * @param [in] ssl   SSL/TLS object reporting the state. Unused.
 * @param [in] type  State being reported.
 * @param [in] val   Value associated with the state. Unused.
 */
static void test_ssl_rw_info_cb(const WOLFSSL* ssl, int type, int val)
{
    (void)ssl;
    (void)val;

    test_ssl_rw_info_calls++;
    test_ssl_rw_info_type = type;
}
#endif

/* Test that the read/write APIs invoke the info callback.
 *
 * wolfSSL_write() reports WOLFSSL_CB_WRITE and wolfSSL_read()/wolfSSL_read_ex()
 * report WOLFSSL_CB_READ when an info callback is installed.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_rw_info_callback(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "hello wolfssl info cb";
    char reply[64];
    size_t rd = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Install after the handshake so only the data calls are counted. */
    test_ssl_rw_info_calls = 0;
    test_ssl_rw_info_type = 0;
    wolfSSL_set_info_callback(ssl_c, test_ssl_rw_info_cb);
    wolfSSL_set_info_callback(ssl_s, test_ssl_rw_info_cb);

    /* Writing reports WOLFSSL_CB_WRITE. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        (int)sizeof(msg));
    ExpectIntEQ(test_ssl_rw_info_calls, 1);
    ExpectIntEQ(test_ssl_rw_info_type, WOLFSSL_CB_WRITE);

    /* Reading reports WOLFSSL_CB_READ. */
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        (int)sizeof(msg));
    ExpectBufEQ(reply, msg, sizeof(msg));
    ExpectIntEQ(test_ssl_rw_info_calls, 2);
    ExpectIntEQ(test_ssl_rw_info_type, WOLFSSL_CB_READ);

    /* wolfSSL_read_ex() reports it too. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        (int)sizeof(msg));
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read_ex(ssl_s, reply, sizeof(reply), &rd), 1);
    ExpectIntEQ(rd, sizeof(msg));
    ExpectIntEQ(test_ssl_rw_info_calls, 4);
    ExpectIntEQ(test_ssl_rw_info_type, WOLFSSL_CB_READ);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
static int test_rw_send_error(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    int row = *(int*)ctx;
    (void)buf;
    (void)sz;
    if (row == 0)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    if (row == 1)
        return WOLFSSL_CBIO_ERR_CONN_RST;
    if (row == 2)
        ssl->options.isClosed = 1;
    return WOLFSSL_CBIO_ERR_GENERAL;
}
#endif

/* Fail the send of a new application record on an established connection. */
int test_wolfSSL_write_transport_error(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    int row;
    for (row = 0; row < 4 && EXPECT_SUCCESS(); row++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx io;
        int closed = row == 1 || row == 2;
        int expected = closed ? WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E) :
            (row == 0 ? WC_NO_ERR_TRACE(WANT_WRITE) :
                WC_NO_ERR_TRACE(SOCKET_ERROR_E));

        XMEMSET(&io, 0, sizeof(io));
        ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        if (EXPECT_SUCCESS()) {
            wolfSSL_SSLSetIOSend(ssl_c, test_rw_send_error);
            wolfSSL_SetIOWriteCtx(ssl_c, &row);
            ExpectIntEQ(wolfSSL_write(ssl_c, "A", 1),
                closed ? 0 : WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
            ExpectIntEQ(ssl_c->error, expected);
            ExpectIntEQ(ssl_c->buffers.plainSz, 1);
        }
        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx_c);
    }
#endif
    return EXPECT_RESULT();
}

/* Test wolfSSL_write_ex() partial write handling.
 *
 * With partial writes enabled a zero-length write reports failure rather than
 * success; with them disabled a full write reports success.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_write_ex_partial(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "hello wolfssl write_ex";
    size_t wr = 1;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Writing everything reports success and the length written. */
    ExpectIntEQ(wolfSSL_write_ex(ssl_c, msg, sizeof(msg), &wr), 1);
    ExpectIntEQ(wr, sizeof(msg));

    /* The ordinary mode also accepts a zero-length write. */
    wr = 1;
    ExpectIntEQ(wolfSSL_write_ex(ssl_c, msg, 0, &wr), 1);
    ExpectIntEQ(wr, 0);

    /* With partial writes enabled, writing nothing is reported as a failure
     * even though no error occurred. */
    if (ssl_c != NULL) {
        ssl_c->options.partialWrite = 1;
    }
    wr = 1;
    ExpectIntEQ(wolfSSL_write_ex(ssl_c, msg, 0, &wr), 0);
    ExpectIntEQ(wr, 0);
    if (ssl_c != NULL) {
        ssl_c->options.partialWrite = 0;
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that wolfSSL_inject() refuses to grow the input buffer while decrypted
 * application data is still waiting to be read.
 *
 * Growing the input buffer would invalidate clearOutputBuffer, which points
 * into it, so the pending data must be drained first.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_inject_app_data_ready(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte msg[32];
    byte reply[32];
    int usedLength = 0;
    int maxLength = 0;
    int i;
    byte* big = NULL;

    for (i = 0; i < (int)sizeof(msg); i++) {
        msg[i] = (byte)i;
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Leave application data buffered by reading less than was written. */
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
        (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, 8), 8);
    ExpectIntGT(wolfSSL_pending(ssl_c), 0);

    /* Anything that needs more room than the input buffer has is refused
     * while data is pending. Back the length with a buffer of that size: the
     * call is expected to compare it and stop, but the test should not be
     * what keeps the read in bounds if it ever does not. */
    if (ssl_c != NULL) {
        usedLength = (int)(ssl_c->buffers.inputBuffer.length -
                           ssl_c->buffers.inputBuffer.idx);
        maxLength  = (int)(ssl_c->buffers.inputBuffer.bufferSize -
                           (word32)usedLength);
        ExpectNotNull(big = (byte*)XMALLOC((size_t)maxLength + 1, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        if (big != NULL) {
            XMEMSET(big, 0, (size_t)maxLength + 1);
            ExpectIntEQ(wolfSSL_inject(ssl_c, big, maxLength + 1),
                WC_NO_ERR_TRACE(APP_DATA_READY));
        }
    }

    /* Once the pending data is drained the same call is accepted: the input
     * buffer can be grown now that nothing points into it. */
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(msg) - 8),
        (int)sizeof(msg) - 8);
    ExpectIntEQ(wolfSSL_pending(ssl_c), 0);
    if ((ssl_c != NULL) && (big != NULL)) {
        ExpectIntEQ(wolfSSL_inject(ssl_c, big, maxLength + 1),
            WOLFSSL_SUCCESS);
        /* Discard the synthetic input and reuse the allocated storage. */
        if (EXPECT_SUCCESS()) {
            word32 capacity = ssl_c->buffers.inputBuffer.bufferSize;

            ssl_c->buffers.inputBuffer.length = 0;
            ssl_c->buffers.inputBuffer.idx = 0;
            ExpectIntEQ(wolfSSL_inject(ssl_c, msg, sizeof(msg)),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(ssl_c->buffers.inputBuffer.bufferSize, capacity);
            ExpectIntEQ(ssl_c->buffers.inputBuffer.length, sizeof(msg));
        }
    }

    XFREE(big, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that application data decrypted from an injected record is returned
 * before a partial record queued behind it is processed.
 *
 * clearOutputBuffer points into the input buffer. Reading the rest of the
 * partial record grows, and so reallocates, the input buffer, which must not
 * happen while decrypted data is still waiting to be read.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_inject_app_data_partial_record(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte msg1[32];
    byte msg2[2000];
    byte reply[sizeof(msg2)];
    byte* records = NULL;
    int rec1Sz = 0;
    int recordsSz = 0;
    int injectSz = 0;
    int i;

    for (i = 0; i < (int)sizeof(msg1); i++) {
        msg1[i] = (byte)i;
    }
    for (i = 0; i < (int)sizeof(msg2); i++) {
        msg2[i] = (byte)(0xA5 ^ i);
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* A small record followed by one larger than the input buffer will be
     * once the pair has been injected. */
    ExpectIntEQ(wolfSSL_write(ssl_s, msg1, (int)sizeof(msg1)),
        (int)sizeof(msg1));
    rec1Sz = test_ctx.c_len;
    ExpectIntEQ(wolfSSL_write(ssl_s, msg2, (int)sizeof(msg2)),
        (int)sizeof(msg2));
    recordsSz = test_ctx.c_len;
    ExpectIntGT(recordsSz, rec1Sz + RECORD_HEADER_SZ + 16);

    /* Take the records off the transport so they only arrive by injection. */
    ExpectNotNull(records = (byte*)XMALLOC((size_t)recordsSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (records != NULL) {
        XMEMCPY(records, test_ctx.c_buff, (size_t)recordsSz);
    }
    test_memio_clear_buffer(&test_ctx, 1);

    /* Inject the first record whole and only the start of the second. */
    injectSz = rec1Sz + RECORD_HEADER_SZ + 16;
    if (records != NULL) {
        ExpectIntEQ(wolfSSL_inject(ssl_c, records, injectSz), WOLFSSL_SUCCESS);
    }

    /* The first record's data is returned without waiting for the second. */
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
        (int)sizeof(msg1));
    ExpectBufEQ(reply, msg1, sizeof(msg1));
    ExpectIntEQ(wolfSSL_pending(ssl_c), 0);

    /* The partial record stays buffered and completes once the rest arrives.
     */
    if (records != NULL) {
        ExpectIntEQ(wolfSSL_inject(ssl_c, records + injectSz,
            recordsSz - injectSz), WOLFSSL_SUCCESS);
    }
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
        (int)sizeof(msg2));
    ExpectBufEQ(reply, msg2, sizeof(msg2));

    XFREE(records, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that wolfSSL_clear() drops application data left unread by the
 * previous connection.
 *
 * clearOutputBuffer points into the input buffer. If it survived the clear,
 * the next handshake would report APP_DATA_READY forever, and a later read
 * would return the old connection's data from a freed buffer.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_clear_app_data_pending(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char msg1[] = "hello world";
    const char msg2[] = "second connection";
    char reply[64];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Read only part of the data so the rest is left pending. */
    ExpectIntEQ(wolfSSL_write(ssl_s, msg1, (int)sizeof(msg1)),
        (int)sizeof(msg1));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, 1), 1);
    ExpectIntEQ(wolfSSL_pending(ssl_c), (int)sizeof(msg1) - 1);

    /* Reuse the client object for a new connection to a new server. */
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_pending(ssl_c), 0);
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

    /* The handshake is not blocked by the old data. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Only the new connection's data is returned. */
    ExpectIntEQ(wolfSSL_write(ssl_s, msg2, (int)sizeof(msg2)),
        (int)sizeof(msg2));
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
        (int)sizeof(msg2));
    ExpectBufEQ(reply, msg2, sizeof(msg2));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that a retried write does not send again the record that
 * wolfSSL_update_keys() flushed ahead of its KeyUpdate. */
int test_wolfSSL_write_retry_flushed_by_update_keys(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) \
    && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char msg[] = "queued while blocked";
    char reply[64];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    test_memio_simulate_want_write(&test_ctx, 1, 1);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_WRITE);
    test_memio_simulate_want_write(&test_ctx, 1, 0);

    /* The KeyUpdate goes out with the queued record ahead of it. */
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->buffers.outputBuffer.length, 0);
    }
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));

    /* One copy only. */
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        (int)sizeof(msg));
    ExpectBufEQ(reply, msg, sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that a write left blocked on one connection does not change the first
 * write after wolfSSL_clear() reuses the object. */
int test_wolfSSL_clear_write_pending(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char msg1[] = "blocked";
    const char msg2[] = "first write on the new connection";
    char reply[64];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The write blocks, then the shutdown flushes its record. */
    test_memio_simulate_want_write(&test_ctx, 1, 1);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg1, (int)sizeof(msg1)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_WRITE);
    test_memio_simulate_want_write(&test_ctx, 1, 0);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->buffers.outputBuffer.length, 0);
    }

    /* Reuse the client object for a new connection to a new server. */
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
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

    /* The whole of the new write arrives. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg2, (int)sizeof(msg2)),
        (int)sizeof(msg2));
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        (int)sizeof(msg2));
    ExpectBufEQ(reply, msg2, sizeof(msg2));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
struct test_write_retry_block_ctx {
    struct test_memio_ctx* test_ctx;
    int calls;
};

/* Return WANT_WRITE on the first and third send, pass the rest to memio. */
static int test_write_retry_block_send_cb(WOLFSSL* ssl, char* data, int sz,
    void* ctx)
{
    struct test_write_retry_block_ctx* wctx =
        (struct test_write_retry_block_ctx*)ctx;

    wctx->calls++;
    if (wctx->calls == 1 || wctx->calls == 3) {
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    }
    return test_memio_write_cb(ssl, data, sz, wctx->test_ctx);
}
#endif

/* Test that a retried write does not send again a record that went out before
 * the deferred KeyUpdate reply blocked.
 *
 * Not with HAVE_IO_POOL: its one output buffer per thread can't hold the
 * client's queued record while the server, on the same thread, writes. */
int test_wolfSSL_write_retry_keyupdate_blocked(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(HAVE_IO_POOL)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    struct test_write_retry_block_ctx wctx;
    const char msg[] = "sent before the KeyUpdate reply";
    char reply[64];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&wctx, 0, sizeof(wctx));
    wctx.test_ctx = &test_ctx;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    wolfSSL_SSLSetIOSend(ssl_c, test_write_retry_block_send_cb);
    wolfSSL_SetIOWriteCtx(ssl_c, &wctx);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_WRITE);

    /* The read leaves the KeyUpdate reply to the next write. */
    ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->options.sendKeyUpdate, 1);
    }

    /* The record goes out, then the KeyUpdate reply blocks. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    /* Record, record, KeyUpdate, KeyUpdate: no new record. */
    ExpectIntEQ(wctx.calls, 4);

    /* One copy only. */
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        (int)sizeof(msg));
    ExpectBufEQ(reply, msg, sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that a retried write does not send again a record that went out before
 * a pending alert blocked. */
int test_wolfSSL_write_retry_alert_blocked(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    struct test_write_retry_block_ctx wctx;
    const char msg[] = "sent before the pending alert";
    char reply[64];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&wctx, 0, sizeof(wctx));
    wctx.test_ctx = &test_ctx;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    wolfSSL_SSLSetIOSend(ssl_c, test_write_retry_block_send_cb);
    wolfSSL_SetIOWriteCtx(ssl_c, &wctx);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_WRITE);

    /* A warning alert that leaves the connection open is waiting to go. */
    if (ssl_c != NULL) {
        ssl_c->pendingAlert.code = user_canceled;
        ssl_c->pendingAlert.level = alert_warning;
    }

    /* The record goes out, then the alert blocks. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    /* Record, record, alert, alert: no new record. */
    ExpectIntEQ(wctx.calls, 4);

    /* One copy only. */
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        (int)sizeof(msg));
    ExpectBufEQ(reply, msg, sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that a renegotiation does not read input while decrypted application
 * data is still waiting to be read.
 *
 * clearOutputBuffer points into the input buffer. Receiving the server's
 * flight would write over it or reallocate it, so the handshake reports
 * APP_DATA_READY until the pending data has been read, then carries on.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_rehandshake_app_data_pending(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte msg[32];
    byte reply[sizeof(msg)];
    int i;

    for (i = 0; i < (int)sizeof(msg); i++) {
        msg[i] = (byte)i;
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Leave application data buffered by reading less than was written. */
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
        (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, 8), 8);
    ExpectIntGT(wolfSSL_pending(ssl_c), 0);

    /* The ClientHello goes out but no reply is read over the pending data. */
    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(APP_DATA_READY));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    /* With the server's flight waiting, the client still holds off. */
    ExpectIntGT(test_ctx.c_len, 0);
    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(APP_DATA_READY));

    /* The pending data is intact and can be read mid-renegotiation. */
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
        (int)sizeof(msg) - 8);
    ExpectBufEQ(reply, msg + 8, sizeof(msg) - 8);
    ExpectIntEQ(wolfSSL_pending(ssl_c), 0);

    /* Once drained the renegotiation completes and data flows again. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
        (int)sizeof(msg));
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
        (int)sizeof(msg));
    ExpectBufEQ(reply, msg, sizeof(msg));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION)
/* Read into out until data is returned, allowing APP_DATA_READY from a
 * handshake that is carried forward by the read.
 *
 * @param [in, out] ssl  SSL/TLS object to read from.
 * @param [out]     out  Buffer to hold the data read.
 * @param [in]      sz   Size of out in bytes.
 * @return  Number of bytes read on success.
 * @return  Negative on any other error.
 */
static int test_ssl_rw_read_app_data(WOLFSSL* ssl, byte* out, int sz)
{
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);
    int tries;

    for (tries = 0; tries < 3; tries++) {
        ret = wolfSSL_read(ssl, out, sz);
        if ((ret > 0) || (wolfSSL_get_error(ssl, ret) !=
                WC_NO_ERR_TRACE(APP_DATA_READY))) {
            break;
        }
    }

    return ret;
}
#endif

/* Test that a renegotiation started over pending application data, with a
 * partial record buffered behind it, stops without alerting the peer.
 *
 * The record header is already buffered, so the handshake would go straight
 * to reading the record body. It must report APP_DATA_READY before that
 * instead of treating the pending data as a bad record.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_rehandshake_app_data_partial_record(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) \
    && !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte msg1[32];
    byte msg2[2000];
    byte reply[sizeof(msg2)];
    byte* records = NULL;
    int rec1Sz = 0;
    int recordsSz = 0;
    int injectSz = 0;
    int off;
    int handshakeRecs = 0;
    int alertRecs = 0;
    int i;

    for (i = 0; i < (int)sizeof(msg1); i++) {
        msg1[i] = (byte)i;
    }
    for (i = 0; i < (int)sizeof(msg2); i++) {
        msg2[i] = (byte)(0xA5 ^ i);
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(wolfSSL_write(ssl_s, msg1, (int)sizeof(msg1)),
        (int)sizeof(msg1));
    rec1Sz = test_ctx.c_len;
    ExpectIntEQ(wolfSSL_write(ssl_s, msg2, (int)sizeof(msg2)),
        (int)sizeof(msg2));
    recordsSz = test_ctx.c_len;
    ExpectNotNull(records = (byte*)XMALLOC((size_t)recordsSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (records != NULL) {
        XMEMCPY(records, test_ctx.c_buff, (size_t)recordsSz);
    }
    test_memio_clear_buffer(&test_ctx, 1);

    /* The first record whole, then the header and part of the second. */
    injectSz = rec1Sz + RECORD_HEADER_SZ + 16;
    if (records != NULL) {
        ExpectIntEQ(wolfSSL_inject(ssl_c, records, injectSz), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, 8), 8);
    ExpectIntGT(wolfSSL_pending(ssl_c), 0);

    /* The ClientHello goes out and the handshake stops for the pending data
     * without an alert. */
    ExpectIntEQ(test_ctx.s_len, 0);
    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(APP_DATA_READY));
    for (off = 0; (off + RECORD_HEADER_SZ) <= test_ctx.s_len;
            off += RECORD_HEADER_SZ + ((test_ctx.s_buff[off + 3] << 8) |
                                        test_ctx.s_buff[off + 4])) {
        if (test_ctx.s_buff[off] == handshake) {
            handshakeRecs++;
        }
        else if (test_ctx.s_buff[off] == alert) {
            alertRecs++;
        }
    }
    ExpectIntEQ(handshakeRecs, 1);
    ExpectIntEQ(alertRecs, 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    /* The pending data is intact. */
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
        (int)sizeof(msg1) - 8);
    ExpectBufEQ(reply, msg1 + 8, sizeof(msg1) - 8);

    /* The rest of the second record arrives and is delivered mid
     * renegotiation, then the renegotiation completes. */
    if (records != NULL) {
        ExpectIntEQ(wolfSSL_inject(ssl_c, records + injectSz,
            recordsSz - injectSz), WOLFSSL_SUCCESS);
    }
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(test_ssl_rw_read_app_data(ssl_c, reply, (int)sizeof(reply)),
        (int)sizeof(msg2));
    ExpectBufEQ(reply, msg2, sizeof(msg2));
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    XFREE(records, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that a TLS 1.3 server asked to finish the handshake while early data
 * is still unread reports APP_DATA_READY, lets the data be read and then
 * finishes.
 *
 * The EndOfEarlyData and Finished messages would be read over the pending
 * early data. APP_DATA_READY must not be a sticky error in builds without
 * secure renegotiation or DTLS 1.3.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_accept_early_data_pending(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_TLS13) && defined(WOLFSSL_EARLY_DATA) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    const char earlyMsg[] = "0123456789abcdefghi";
    const char msg[] = "after the handshake";
    char buf[64];
    int written = 0;
    int rd = 0;

    /* Full handshake to get a ticket that allows early data. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "TLS13-AES128-GCM-SHA256";
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntGE(wolfSSL_set_max_early_data(ssl_s, MAX_EARLY_DATA_SZ), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    /* Resume with early data and read only part of it. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "TLS13-AES128-GCM-SHA256";
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntGE(wolfSSL_set_max_early_data(ssl_s, MAX_EARLY_DATA_SZ), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_write_early_data(ssl_c, earlyMsg,
        (int)XSTRLEN(earlyMsg), &written), (int)XSTRLEN(earlyMsg));
    ExpectIntEQ(wolfSSL_read_early_data(ssl_s, buf, 4, &rd), 4);
    ExpectIntEQ(rd, 4);
    ExpectIntEQ(wolfSSL_pending(ssl_s), (int)XSTRLEN(earlyMsg) - 4);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);

    /* The server holds off until the early data has been read. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(APP_DATA_READY));
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)),
        (int)XSTRLEN(earlyMsg) - 4);
    ExpectBufEQ(buf, earlyMsg + 4, XSTRLEN(earlyMsg) - 4);

    /* Then the handshake finishes and data flows. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), (int)sizeof(msg));
    ExpectBufEQ(buf, msg, sizeof(msg));

    /* 0-RTT is accepted once per ticket. Use the reissued ticket. */
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    wolfSSL_SESSION_free(sess);
    sess = NULL;
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    /* Same again, but drain the rest with wolfSSL_read_early_data(). The
     * APP_DATA_READY left by wolfSSL_accept() must not hide the byte count. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "TLS13-AES128-GCM-SHA256";
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntGE(wolfSSL_set_max_early_data(ssl_s, MAX_EARLY_DATA_SZ), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_write_early_data(ssl_c, earlyMsg,
        (int)XSTRLEN(earlyMsg), &written), (int)XSTRLEN(earlyMsg));
    ExpectIntEQ(wolfSSL_read_early_data(ssl_s, buf, 4, &rd), 4);
    ExpectIntEQ(rd, 4);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(APP_DATA_READY));
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read_early_data(ssl_s, buf, sizeof(buf), &rd),
        (int)XSTRLEN(earlyMsg) - 4);
    ExpectIntEQ(rd, (int)XSTRLEN(earlyMsg) - 4);
    ExpectBufEQ(buf, earlyMsg + 4, XSTRLEN(earlyMsg) - 4);

    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), (int)sizeof(msg));
    ExpectBufEQ(buf, msg, sizeof(msg));

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_QUIC) && defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
/* QUIC secret callback. Only send_alert below matters to this test.
 *
 * @return  1 always, which the QUIC layer reads as success.
 */
static int test_ssl_rw_quic_secrets(WOLFSSL* ssl,
    WOLFSSL_ENCRYPTION_LEVEL level, const uint8_t* rx, const uint8_t* tx,
    size_t len)
{
    (void)ssl;
    (void)level;
    (void)rx;
    (void)tx;
    (void)len;
    return 1;
}

/* QUIC handshake data sink.
 *
 * @return  1 always, which the QUIC layer reads as success.
 */
static int test_ssl_rw_quic_add_hs(WOLFSSL* ssl,
    WOLFSSL_ENCRYPTION_LEVEL level, const uint8_t* data, size_t len)
{
    (void)ssl;
    (void)level;
    (void)data;
    (void)len;
    return 1;
}

/* QUIC flight flush.
 *
 * @return  1 always, which the QUIC layer reads as success.
 */
static int test_ssl_rw_quic_flush(WOLFSSL* ssl)
{
    (void)ssl;
    return 1;
}

/* QUIC alert send that refuses. SendAlert() negates this, so ssl->error
 * becomes a positive 1 - neither zero nor a negative error code.
 *
 * @return  0 always, which the QUIC layer reads as failure.
 */
static int test_ssl_rw_quic_send_alert_fail(WOLFSSL* ssl,
    WOLFSSL_ENCRYPTION_LEVEL level, uint8_t alertType)
{
    (void)ssl;
    (void)level;
    (void)alertType;
    return 0;
}

static const WOLFSSL_QUIC_METHOD test_ssl_rw_quic_method = {
    test_ssl_rw_quic_secrets,
    test_ssl_rw_quic_add_hs,
    test_ssl_rw_quic_flush,
    test_ssl_rw_quic_send_alert_fail
};
#endif

/* Test that a refused close_notify send does not undo a shutdown the peer
 * already completed.
 *
 * The peer's close_notify has arrived but this side has not sent one. The
 * QUIC send_alert callback refuses, which SendAlert() reports as a positive
 * value, so sentNotify stays clear while the shutdown is none the less
 * complete. The result must remain WOLFSSL_SUCCESS.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_shutdown_quic_alert_refused(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_QUIC) && defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectIntEQ(wolfSSL_CTX_set_quic_method(ctx, &test_ssl_rw_quic_method),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL) {
        /* The peer's close_notify arrived, so the connection was established. */
        ssl->options.handShakeDone = 1;
        ssl->options.closeNotify = 1;
        ExpectIntEQ(wolfSSL_shutdown(ssl), WOLFSSL_SUCCESS);
        /* The exchange really did complete. */
        ExpectIntEQ(ssl->options.shutdownDone, 1);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Test calling wolfSSL_shutdown() again after the shutdown has completed.
 *
 * The exchange is over, so there is nothing left to do and nothing has gone
 * wrong. The call reports failure all the same, and records no error for
 * wolfSSL_get_error() to return - the one case where a failing shutdown
 * leaves the caller without a reason. Only reachable where wolfSSL_clear()
 * is not compiled in to reset the flags after a successful shutdown.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_shutdown_repeat_after_done(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_SHUTDOWNONCE) && \
    !defined(OPENSSL_EXTRA) && !defined(WOLFSSL_WPAS_SMALL)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Complete the shutdown in both directions. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SUCCESS);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->options.sentNotify, 1);
        ExpectIntEQ(ssl_c->options.closeNotify, 1);
    }

    /* Calling again reports failure with no error recorded. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->error, WOLFSSL_ERROR_NONE);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that a shutdown which flushes a buffered write but can never send
 * close_notify still reports failure.
 *
 * A write that hit WANT_WRITE leaves data buffered without setting
 * sentNotify. If the connection is closed before the shutdown runs, the
 * buffered data flushes successfully but no close_notify can follow, so the
 * exchange can never complete. This used to report the flush's success as
 * the shutdown's, returning 0 - which is WOLFSSL_SHUTDOWN_NOT_DONE under
 * WOLFSSL_ERROR_CODE_OPENSSL, so a caller looping while the result is 0
 * never terminated.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_shutdown_flush_no_notify(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_SHUTDOWNONCE)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char msg[] = "buffered by a failed write";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Leave application data in the output buffer. sentNotify stays clear
     * because no close_notify has been attempted. */
    test_memio_simulate_want_write(&test_ctx, 1, 1);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, 0), WOLFSSL_ERROR_WANT_WRITE);
    if (ssl_c != NULL) {
        ExpectIntGT(ssl_c->buffers.outputBuffer.length, 0);
        ExpectIntEQ(ssl_c->options.sentNotify, 0);
    }

    /* Let the flush succeed, but close the connection so no close_notify can
     * follow it. */
    test_memio_simulate_want_write(&test_ctx, 1, 0);
    if (ssl_c != NULL) {
        ssl_c->options.isClosed = 1;

        ExpectIntEQ(wolfSSL_shutdown(ssl_c),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        /* The flush really did happen. */
        ExpectIntEQ(ssl_c->buffers.outputBuffer.length, 0);
        /* And the caller has a reason to query. */
        ExpectIntEQ(ssl_c->error, WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E));
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that a shutdown which can never send close_notify reports why.
 *
 * When the connection is already closed no close_notify can be sent, so the
 * exchange can never complete. The call fails, and the reason must be
 * available from wolfSSL_get_error() rather than leaving the caller with a
 * failure and no error to query.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_shutdown_no_notify(void)
{
    EXPECT_DECLS;
#if !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_SHUTDOWNONCE)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL) {
        /* The connection went away before a close_notify could be sent. */
        ssl->options.handShakeDone = 1;
        ssl->options.isClosed = 1;
        ssl->options.sentNotify = 0;
        ssl->error = WOLFSSL_ERROR_NONE;

        ExpectIntEQ(wolfSSL_shutdown(ssl),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        /* Check the recorded error rather than the value reported, which
         * wolfSSL_get_error() translates for OpenSSL compatibility. */
        ExpectIntEQ(ssl->error, WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E));
        /* The caller is not left with a failure and nothing to query. */
        ExpectIntNE(wolfSSL_get_error(ssl, 0), 0);
    }
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    /* An error already recorded is more specific, so it is kept. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL) {
        ssl->options.handShakeDone = 1;
        ssl->options.connReset = 1;
        ssl->options.sentNotify = 0;
        ssl->error = WC_NO_ERR_TRACE(SOCKET_ERROR_E);

        ExpectIntEQ(wolfSSL_shutdown(ssl),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        /* The more specific error already recorded is left in place. */
        ExpectIntEQ(ssl->error, WC_NO_ERR_TRACE(SOCKET_ERROR_E));
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_TLS13))
/* Shut a connection down when the peer's next record cannot be processed.
 *
 * @param [in] method_c   Client method.
 * @param [in] method_s   Server method.
 * @param [in] peerAlert  0 to corrupt a record from the server, 1 to have the
 *                        server send a fatal alert instead.
 * @return  TEST_SUCCESS on success.
 */
static int test_ssl_rw_shutdown_bad_record(method_provider method_c,
    method_provider method_s, int peerAlert)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char buf[16];
    int sentLen = 0;
    int retryRet = WOLFSSL_FATAL_ERROR;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Read any session tickets so the next record is the bad one. */
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    if (peerAlert) {
        /* An unknown record type gets a fatal alert with any cipher. */
        ExpectIntEQ(wolfSSL_write(ssl_c, "hello", 5), 5);
        ExpectIntEQ(test_ctx.s_buff[0], application_data);
        if (EXPECT_SUCCESS()) {
            test_ctx.s_buff[0] = no_type;
        }
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
            WOLFSSL_FATAL_ERROR);
        ExpectIntGT(test_ctx.c_len, 0);
    }
    else {
        ExpectIntEQ(wolfSSL_write(ssl_s, "hello", 5), 5);
        if (EXPECT_SUCCESS()) {
            test_ctx.c_buff[test_ctx.c_len - 1] ^= 0xff;
        }
    }

    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    /* The record cannot be processed, so the shutdown fails. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntLT(ssl_c->error, 0);
    ExpectIntNE(ssl_c->error, WC_NO_ERR_TRACE(WANT_READ));
    sentLen = test_ctx.s_len;
#ifdef WOLFSSL_SHUTDOWNONCE
    if ((ssl_c != NULL) &&
            (ssl_c->options.isClosed || ssl_c->options.connReset)) {
        retryRet = WC_NO_ERR_TRACE(SSL_SHUTDOWN_ALREADY_DONE_E);
    }
#endif
    /* Trying again still fails and sends nothing more. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), retryRet);
    ExpectIntLT(ssl_c->error, 0);
    ExpectIntEQ(test_ctx.s_len, sentLen);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Test that a shutdown fails when the peer's next record is bad.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_shutdown_bad_record(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS)
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_ssl_rw_shutdown_bad_record(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, 0), TEST_SUCCESS);
    ExpectIntEQ(test_ssl_rw_shutdown_bad_record(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, 1), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_ssl_rw_shutdown_bad_record(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, 0), TEST_SUCCESS);
    ExpectIntEQ(test_ssl_rw_shutdown_bad_record(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, 1), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_read_ex_optional_count(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12)
    static const byte msg[] = {1, 2, 3};
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx io;
    byte out[sizeof(msg)];
    size_t count = 42;

    XMEMSET(&io, 0, sizeof(io));
    ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* An empty nonblocking read leaves the count untouched. */
    ExpectIntEQ(wolfSSL_read_ex(ssl_c, out, sizeof(out), &count), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, 0), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(count, 42);

    ExpectIntEQ(wolfSSL_write(ssl_s, msg, sizeof(msg)), sizeof(msg));
    ExpectIntEQ(wolfSSL_read_ex(ssl_c, out, sizeof(out), NULL), 1);
    ExpectBufEQ(out, msg, sizeof(msg));
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, sizeof(msg)), sizeof(msg));
    ExpectIntEQ(wolfSSL_read_ex(ssl_c, out, sizeof(out), &count), 1);
    ExpectIntEQ(count, sizeof(msg));
    ExpectBufEQ(out, msg, sizeof(msg));

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12)
static int test_ssl_rw_fail_transport(WOLFSSL* ssl, char* buf, int size,
    void* ctx)
{
    (void)ssl;
    (void)buf;
    (void)size;
    (void)ctx;
    return WOLFSSL_CBIO_ERR_GENERAL;
}
#endif

int test_wolfSSL_shutdown_transport_outcomes(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12)
    int failSend;
    for (failSend = 0; failSend < 2; failSend++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx io;

        XMEMSET(&io, 0, sizeof(io));
        ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        if (EXPECT_SUCCESS() && failSend) {
            wolfSSL_SSLSetIOSend(ssl_c, test_ssl_rw_fail_transport);
            ExpectIntEQ(wolfSSL_shutdown(ssl_c),
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
            ExpectIntEQ(ssl_c->options.sentNotify, 0);
            ExpectIntEQ(ssl_c->error, WC_NO_ERR_TRACE(SOCKET_ERROR_E));
        }
        else if (EXPECT_SUCCESS()) {
            /* WANT_WRITE marks the alert queued. Retrying the same shutdown
             * flushes it before the connection waits for the reply. */
            test_memio_simulate_want_write(&io, 1, 1);
            ExpectIntEQ(wolfSSL_shutdown(ssl_c),
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
            ExpectIntEQ(wolfSSL_get_error(ssl_c, 0), WOLFSSL_ERROR_WANT_WRITE);
            ExpectIntEQ(ssl_c->options.sentNotify, 1);
            test_memio_simulate_want_write(&io, 1, 0);
            ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);

            /* Once the alert is sent, a transport error ends the receive
             * half of shutdown even when no peer alert is available. */
            wolfSSL_SSLSetIORecv(ssl_c, test_ssl_rw_fail_transport);
            ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SUCCESS);
        }

        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx_c);
    }
#endif
    return EXPECT_RESULT();
}

/* Test the paths wolfSSL_SendUserCanceled() takes once the alert is sent.
 *
 * The NULL case is covered by test_wolfSSL_rw_bad_args(). This drives the
 * rest: the alert goes out and the shutdown it delegates to then decides the
 * result, including the case where no close_notify can ever be sent.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_SendUserCanceled_paths(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char reply[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The alert goes out and the shutdown starts, which cannot complete
     * until the peer replies. */
    ExpectIntEQ(wolfSSL_SendUserCanceled(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(wolfSSL_get_shutdown(ssl_c), WOLFSSL_SENT_SHUTDOWN);

    /* The server reads both alerts; the close_notify is what it reports. */
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)), 0);
    ExpectIntEQ(wolfSSL_get_shutdown(ssl_s), WOLFSSL_RECEIVED_SHUTDOWN);

    /* The server replies and the exchange completes on both sides. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;

#ifndef WOLFSSL_SHUTDOWNONCE
    /* With the connection already closed and no close_notify sent, the
     * shutdown can never complete, so the failure is reported rather than
     * the 0 an application could mistake for progress. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (ssl_c != NULL) {
        ssl_c->options.isClosed = 1;
        ssl_c->options.sentNotify = 0;
        ssl_c->error = WOLFSSL_ERROR_NONE;

        ExpectIntEQ(wolfSSL_SendUserCanceled(ssl_c),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        /* Check the recorded error rather than the value reported, which
         * wolfSSL_get_error() translates for OpenSSL compatibility. */
        ExpectIntEQ(ssl_c->error, WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E));
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
struct test_ssl_rw_block_after_cancel {
    struct test_memio_ctx* io;
    int calls;
};

static int test_ssl_rw_send_after_cancel(WOLFSSL* ssl, char* data, int size,
    void* ctx)
{
    struct test_ssl_rw_block_after_cancel* transport =
        (struct test_ssl_rw_block_after_cancel*)ctx;

    transport->calls++;
    if (transport->calls == 2 || transport->calls == 3)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    return test_memio_write_cb(ssl, data, size, transport->io);
}
#endif

int test_wolfSSL_SendUserCanceled_retry_quiet(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx io;
    struct test_ssl_rw_block_after_cancel transport = { &io, 0 };
    char reply[16];

    XMEMSET(&io, 0, sizeof(io));
    ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (EXPECT_SUCCESS()) {
        ssl_c->options.quietShutdown = 1;
        wolfSSL_SetIOWriteCtx(ssl_c, &transport);
        wolfSSL_SSLSetIOSend(ssl_c, test_ssl_rw_send_after_cancel);

        ExpectIntEQ(wolfSSL_SendUserCanceled(ssl_c),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(ssl_c, 0), WOLFSSL_ERROR_WANT_WRITE);
        ExpectIntEQ(ssl_c->options.quietShutdown, 0);

        ExpectIntEQ(wolfSSL_shutdown(ssl_c),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(ssl_c, 0), WOLFSSL_ERROR_WANT_WRITE);
        ExpectIntEQ(ssl_c->options.quietShutdown, 0);

        ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
        ExpectIntEQ(ssl_c->options.quietShutdown, 1);
        ExpectIntEQ(wolfSSL_read(ssl_s, reply, sizeof(reply)), 0);
        ExpectIntEQ(wolfSSL_get_shutdown(ssl_s), WOLFSSL_RECEIVED_SHUTDOWN);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that an error the read side recorded is the one the write reports.
 *
 * With a write duplicate in use the read side hands errors over through
 * ssl->dupWrite->dupErr. The write collects that under the lock and acts on
 * it once the lock is released, in preference to carrying on with the work
 * the read side delegated.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_write_dup_err(void)
{
    EXPECT_DECLS;
#if defined(HAVE_WRITE_DUP) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL* ssl_w = NULL;
    struct test_memio_ctx test_ctx;
    const char msg[] = "hello";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The original becomes read only; the duplicate is the write side. */
    ExpectNotNull(ssl_w = wolfSSL_write_dup(ssl_c));

    /* Writing works while the read side has reported nothing. */
    ExpectIntEQ(wolfSSL_write(ssl_w, msg, (int)sizeof(msg)),
        (int)sizeof(msg));

    if (ssl_w != NULL) {
        /* The read side hands an error over. */
        ssl_w->dupWrite->dupErr = WC_NO_ERR_TRACE(DECRYPT_ERROR);

        ExpectIntEQ(wolfSSL_write(ssl_w, msg, (int)sizeof(msg)),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        /* Surfaced as the read side's error rather than one of the write's
         * own, and recorded so wolfSSL_get_error() can report it. */
        ExpectIntEQ(ssl_w->error, WC_NO_ERR_TRACE(DECRYPT_ERROR));
    }

    wolfSSL_free(ssl_w);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test the wolfSSL_set_max_send_fragment() setters.
 *
 * As in OpenSSL: 512 to 16384 is accepted, 1 is returned on success and 0 on
 * failure, unset means no cap, and wolfSSL_new() copies the WOLFSSL_CTX value
 * so a later change of it does not reach the object.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_set_max_send_fragment(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_CTX* ctx2 = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL* ssl2 = NULL;

    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(NULL, 512),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_set_max_send_fragment(NULL, 512),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    if (ctx != NULL) {
        ExpectIntEQ(ctx->maxSendFragment, 0);
    }

    /* Out of range values fail and leave the setting alone. 0x10200 would
     * wrap to 512 if narrowed before the range check. */
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx, -1),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx, 511),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx, 16385),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx, 0x10200),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    if (ctx != NULL) {
        ExpectIntEQ(ctx->maxSendFragment, 0);
    }
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx, 16384),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx, 512), WOLFSSL_SUCCESS);
    if (ctx != NULL) {
        ExpectIntEQ(ctx->maxSendFragment, 512);
    }

    /* The object starts with the WOLFSSL_CTX value. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL) {
        ExpectIntEQ(ssl->maxSendFragment, 512);
    }
    ExpectIntEQ(wolfSSL_set_max_send_fragment(ssl, 0),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_set_max_send_fragment(ssl, 511),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_set_max_send_fragment(ssl, 16385),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_set_max_send_fragment(ssl, 0x10200),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    if (ssl != NULL) {
        ExpectIntEQ(ssl->maxSendFragment, 512);
    }
    ExpectIntEQ(wolfSSL_set_max_send_fragment(ssl, 16384), WOLFSSL_SUCCESS);
    if (ssl != NULL) {
        ExpectIntEQ(ssl->maxSendFragment, 16384);
    }

    /* A WOLFSSL_CTX change only applies to objects created after it. */
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx, 1024), WOLFSSL_SUCCESS);
    if (ssl != NULL) {
        ExpectIntEQ(ssl->maxSendFragment, 16384);
    }
    ExpectNotNull(ssl2 = wolfSSL_new(ctx));
    if (ssl2 != NULL) {
        ExpectIntEQ(ssl2->maxSendFragment, 1024);
    }

    /* Neither switching the WOLFSSL_CTX nor wolfSSL_clear() resets the
     * object value, as in OpenSSL. */
    ExpectNotNull(ctx2 = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx2, 2048),
        WOLFSSL_SUCCESS);
    ExpectPtrEq(wolfSSL_set_SSL_CTX(ssl, ctx2), ctx2);
    ExpectIntEQ(wolfSSL_clear(ssl), WOLFSSL_SUCCESS);
    if (ssl != NULL) {
        ExpectIntEQ(ssl->maxSendFragment, 16384);
    }

    /* OpenSSL names. */
    ExpectIntEQ(SSL_CTX_set_max_send_fragment(ctx, 511), 0);
    ExpectIntEQ(SSL_CTX_set_max_send_fragment(ctx, 512), 1);
    ExpectIntEQ(SSL_set_max_send_fragment(ssl2, 16385), 0);
    ExpectIntEQ(SSL_set_max_send_fragment(ssl2, 16384), 1);

    wolfSSL_free(ssl2);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx2);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_TLS)
#define TEST_SEND_FRAG_SZ   2048

/* Send sz bytes from wr to rd and check each record carries at most fragSz
 * bytes of plaintext, both on the wire and as read back.
 *
 * @param [in, out] test_ctx  memio context of the connection.
 * @param [in, out] wr        Object to write with.
 * @param [in, out] rd        Object to read with.
 * @param [in]      sz        Number of bytes to send.
 * @param [in]      fragSz    Most plaintext expected in one record.
 * @return  TEST_SUCCESS on success.
 */
static int test_send_frag_xfer(struct test_memio_ctx* test_ctx, WOLFSSL* wr,
    WOLFSSL* rd, int sz, int fragSz)
{
    EXPECT_DECLS;
    byte out[TEST_SEND_FRAG_SZ];
    byte in[TEST_SEND_FRAG_SZ];
    /* Where the records of the writer land. */
    int toServer = (wolfSSL_GetSide(wr) == WOLFSSL_CLIENT_END);
    const byte* buf = toServer ? test_ctx->s_buff : test_ctx->c_buff;
    const int* len = toServer ? &test_ctx->s_len : &test_ctx->c_len;
    int idx = *len;
    int recMax = 0;
    int records = 0;
    int got = 0;
    int i;

    for (i = 0; i < sz; i++)
        out[i] = (byte)i;

    ExpectIntGT(recMax = wolfSSL_GetOutputSize(wr, fragSz), 0);
    ExpectIntEQ(wolfSSL_write(wr, out, sz), sz);

    /* TLS record header: type, version and 16-bit length. */
    while (EXPECT_SUCCESS() && idx + RECORD_HEADER_SZ <= *len) {
        int recSz = RECORD_HEADER_SZ + ((buf[idx + 3] << 8) | buf[idx + 4]);

        ExpectIntEQ(buf[idx], application_data);
        ExpectIntLE(recSz, recMax);
        idx += recSz;
        records++;
    }
    ExpectIntEQ(idx, *len);
    ExpectIntEQ(records, (sz + fragSz - 1) / fragSz);

    /* wolfSSL_read() returns one record at most. */
    while (EXPECT_SUCCESS() && got < sz) {
        int want = (sz - got < fragSz) ? (sz - got) : fragSz;

        ExpectIntEQ(wolfSSL_read(rd, in + got, sz - got), want);
        got += want;
    }
    ExpectBufEQ(in, out, sz);

    return EXPECT_RESULT();
}

/* Check the send cap on one protocol version.
 *
 * @param [in] client_method  Client method.
 * @param [in] server_method  Server method.
 * @return  TEST_SUCCESS on success.
 */
static int test_send_frag_records(method_provider client_method,
    method_provider server_method)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    /* Nothing set: no cap, the data goes in one record. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        client_method, server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(test_send_frag_xfer(&test_ctx, ssl_c, ssl_s,
        TEST_SEND_FRAG_SZ, MAX_RECORD_SIZE), TEST_SUCCESS);
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    /* Cap set on the WOLFSSL_CTX before the objects are made. The server one
     * also splits its handshake messages. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx_c, 1024),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx_s, 512),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        client_method, server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_GetMaxOutputSize(ssl_c), 1024);
    ExpectIntEQ(wolfSSL_GetMaxOutputSize(ssl_s), 512);
    ExpectIntEQ(test_send_frag_xfer(&test_ctx, ssl_c, ssl_s,
        TEST_SEND_FRAG_SZ, 1024), TEST_SUCCESS);
    ExpectIntEQ(test_send_frag_xfer(&test_ctx, ssl_s, ssl_c,
        TEST_SEND_FRAG_SZ, 512), TEST_SUCCESS);

    /* The object value replaces the WOLFSSL_CTX one, larger or smaller, from
     * the next write on. */
    ExpectIntEQ(wolfSSL_set_max_send_fragment(ssl_c, 2048), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_send_frag_xfer(&test_ctx, ssl_c, ssl_s,
        TEST_SEND_FRAG_SZ, 2048), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_send_fragment(ssl_c, 512), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_send_frag_xfer(&test_ctx, ssl_c, ssl_s,
        TEST_SEND_FRAG_SZ, 512), TEST_SUCCESS);

    /* A WOLFSSL_CTX change does not reach an existing object. */
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx_c, 16384),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_send_frag_xfer(&test_ctx, ssl_c, ssl_s,
        TEST_SEND_FRAG_SZ, 512), TEST_SUCCESS);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Test that sent records honour wolfSSL_set_max_send_fragment().
 *
 * Covers no cap by default, the cap copied from the WOLFSSL_CTX, the object
 * override and a WOLFSSL_CTX change after the object was made. Records are
 * checked on the wire and as read back.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_max_send_fragment_records(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_TLS)
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_send_frag_records(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_send_frag_records(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(HAVE_MAX_FRAGMENT) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS)
/* Check the send cap with a negotiated max_fragment_length on one version.
 *
 * @param [in] client_method  Client method.
 * @param [in] server_method  Server method.
 * @return  TEST_SUCCESS on success.
 */
static int test_send_frag_mfl(method_provider client_method,
    method_provider server_method)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        client_method, server_method), 0);
    /* 1024 bytes in both directions. */
    ExpectIntEQ(wolfSSL_UseMaxFragment(ssl_c, WOLFSSL_MFL_2_10),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_send_fragment(ssl_c, 512), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_send_fragment(ssl_s, 2048), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Cap below the negotiated length: the cap applies. */
    ExpectIntEQ(test_send_frag_xfer(&test_ctx, ssl_c, ssl_s,
        TEST_SEND_FRAG_SZ, 512), TEST_SUCCESS);
    /* Cap above it: the negotiated length applies. The client still takes
     * records larger than its own cap. */
    ExpectIntEQ(test_send_frag_xfer(&test_ctx, ssl_s, ssl_c,
        TEST_SEND_FRAG_SZ, 1024), TEST_SUCCESS);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Test the send cap together with a negotiated max_fragment_length.
 *
 * The smaller limit applies to what is sent. OpenSSL instead uses the
 * negotiated length in place of the cap, so with a cap below it OpenSSL sends
 * larger records. The peer accepts both.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_max_send_fragment_mfl(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_MAX_FRAGMENT) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS)
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_send_frag_mfl(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_TLS13
    ExpectIntEQ(test_send_frag_mfl(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_DTLS) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
/* Check the send cap on one DTLS version.
 *
 * @param [in] client_method  Client method.
 * @param [in] server_method  Server method.
 * @return  TEST_SUCCESS on success.
 */
static int test_send_frag_dtls(method_provider client_method,
    method_provider server_method)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte buf[1024];
    int ret;

    XMEMSET(buf, 0x42, sizeof(buf));
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        client_method, server_method), 0);
    /* The server handshake messages are split to fit. */
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx_s, 512),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        client_method, server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    /* No cap by default: one record. */
    ExpectIntEQ(wolfSSL_write(ssl_c, buf, (int)sizeof(buf)), (int)sizeof(buf));
    ExpectIntEQ(test_ctx.s_msg_count, 1);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), (int)sizeof(buf));

    /* A write at the cap is one record. */
    ExpectIntEQ(wolfSSL_set_max_send_fragment(ssl_c, 512), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_GetMaxOutputSize(ssl_c), 512);
    ExpectIntEQ(wolfSSL_write(ssl_c, buf, 512), 512);
    ExpectIntEQ(test_ctx.s_msg_count, 1);
    ExpectIntEQ(test_ctx.s_len, wolfSSL_GetOutputSize(ssl_c, 512));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 512);

    /* A write is one datagram, so one over the cap is refused like one over
     * the MTU, or split when size checks are off. Unlike OpenSSL, where this
     * is fatal, the connection stays usable. */
    ret = wolfSSL_write(ssl_c, buf, 513);
#ifndef WOLFSSL_NO_DTLS_SIZE_CHECK
    ExpectIntLT(ret, 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, ret),
        WC_NO_ERR_TRACE(DTLS_SIZE_ERROR));
    ExpectIntEQ(test_ctx.s_len, 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, buf, 512), 512);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 512);
#else
    ExpectIntEQ(ret, 513);
    ExpectIntEQ(test_ctx.s_msg_count, 2);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 512);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 1);
#endif

    /* Same for the server, capped from its WOLFSSL_CTX. */
    ExpectIntEQ(wolfSSL_GetMaxOutputSize(ssl_s), 512);
    ExpectIntEQ(wolfSSL_write(ssl_s, buf, 512), 512);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), 512);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Test the send cap with DTLS.
 *
 * Handshake messages are split to fit. A write is sent as one record, so a
 * write over the cap fails with DTLS_SIZE_ERROR, like one over the MTU.
 * OpenSSL fails it too.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_max_send_fragment_dtls(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_DTLS) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_send_frag_dtls(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(test_send_frag_dtls(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* Test that a write duplicate sends with the cap of the object it was made
 * from, including one set on the object rather than its WOLFSSL_CTX.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_max_send_fragment_write_dup(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_WRITE_DUP) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL* ssl_w = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_max_send_fragment(ctx_c, 1024),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_max_send_fragment(ssl_c, 512), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectNotNull(ssl_w = wolfSSL_write_dup(ssl_c));
    ExpectIntEQ(test_send_frag_xfer(&test_ctx, ssl_w, ssl_s,
        TEST_SEND_FRAG_SZ, 512), TEST_SUCCESS);

    wolfSSL_free(ssl_w);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Test that the write side of a write duplicate keeps to a negotiated maximum
 * fragment length.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_write_dup_max_fragment(void)
{
    EXPECT_DECLS;
#if defined(HAVE_WRITE_DUP) && defined(HAVE_MAX_FRAGMENT) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL* ssl_w = NULL;
    struct test_memio_ctx test_ctx;
    byte msg[1024];
    byte buf[sizeof(msg)];

    XMEMSET(msg, 'a', sizeof(msg));
    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseMaxFragment(ssl_c, WOLFSSL_MFL_2_9),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The original becomes read only; the duplicate is the write side. */
    ExpectNotNull(ssl_w = wolfSSL_write_dup(ssl_c));
    ExpectIntEQ(wolfSSL_write(ssl_w, msg, (int)sizeof(msg)),
        (int)sizeof(msg));

    /* Two 512 byte records; the server rejects a larger one. */
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 512);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf + 512, (int)sizeof(buf) - 512), 512);
    ExpectBufEQ(buf, msg, sizeof(msg));

    wolfSSL_free(ssl_w);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    ((!defined(WOLFSSL_NO_TLS12) && \
      (defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) || \
       defined(BUILD_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256) || \
       defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256))) || \
     (defined(WOLFSSL_TLS13) && \
      (defined(BUILD_TLS_AES_128_GCM_SHA256) || \
       defined(BUILD_TLS_AES_128_CCM_SHA256) || \
       defined(BUILD_TLS_CHACHA20_POLY1305_SHA256))))
    #define TEST_BAD_RECORD_MEMIO
#endif

#ifdef TEST_BAD_RECORD_MEMIO
/* The server reads a record from the client that fails authentication or
 * decryption, and reports err.
 *
 * @param [in] method_c  Client method.
 * @param [in] method_s  Server method.
 * @param [in] cipher    Cipher suite to use.
 * @param [in] trunc     Drop the last byte of the record instead of changing
 *                       it. Encrypt-then-MAC is off, so the length is checked.
 * @param [in] err       Error the server reports.
 * @return  TEST_SUCCESS on success.
 */
static int test_get_error_bad_record(method_provider method_c,
    method_provider method_s, const char* cipher, int trunc, int err)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char msg[] = "corrupt record";
    char buf[sizeof(msg)];
    int rec = 0;
    int len;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = cipher;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
#ifdef HAVE_ENCRYPT_THEN_MAC
    if (trunc) {
        ExpectIntEQ(wolfSSL_AllowEncryptThenMac(ssl_c, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_AllowEncryptThenMac(ssl_s, 0), WOLFSSL_SUCCESS);
    }
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    rec = test_ctx.s_len;
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        (int)sizeof(msg));
    if (EXPECT_SUCCESS() && trunc) {
        len = ((int)test_ctx.s_buff[rec + 3] << 8) | test_ctx.s_buff[rec + 4];
        len--;
        test_ctx.s_buff[rec + 3] = (byte)(len >> 8);
        test_ctx.s_buff[rec + 4] = (byte)len;
        test_ctx.s_len--;
    }
    else if (EXPECT_SUCCESS()) {
        test_ctx.s_buff[test_ctx.s_len - 1] ^= 0x01;
    }

#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_HAVE_ERROR_QUEUE)
    wolfSSL_ERR_clear_error();
#endif
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        TEST_RECORD_ERR(err));
    ExpectIntEQ(wolfSSL_state(ssl_s), err);
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_HAVE_ERROR_QUEUE)
    /* The detail is on the error queue. */
    ExpectIntEQ(wolfSSL_ERR_GET_REASON(wolfSSL_ERR_peek_last_error()), err);
    wolfSSL_ERR_clear_error();
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* With the OpenSSL compatibility layer, wolfSSL_get_error() reports
 * SSL_ERROR_SSL for a record that fails authentication or decryption, as
 * OpenSSL does. wolfSSL_state() still returns the error. Other errors, DTLS
 * and builds without the compatibility layer are not changed.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_get_error_bad_record(void)
{
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    static const int bad_record[] = {
        WC_NO_ERR_TRACE(VERIFY_MAC_ERROR),
        WC_NO_ERR_TRACE(DECRYPT_ERROR),
        WC_NO_ERR_TRACE(SANITY_CIPHER_E),
        WC_NO_ERR_TRACE(AES_GCM_AUTH_E),
        WC_NO_ERR_TRACE(AES_CCM_AUTH_E),
        WC_NO_ERR_TRACE(MAC_CMP_FAILED_E),
        WC_NO_ERR_TRACE(SM4_GCM_AUTH_E),
        WC_NO_ERR_TRACE(SM4_CCM_AUTH_E)
    };
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    size_t i;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    for (i = 0; EXPECT_SUCCESS() &&
            (i < sizeof(bad_record) / sizeof(bad_record[0])); i++) {
        ssl->error = bad_record[i];
        ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
            TEST_RECORD_ERR(bad_record[i]));
        ExpectIntEQ(wolfSSL_state(ssl), bad_record[i]);
    }
    if (EXPECT_SUCCESS()) {
        ssl->error = WC_NO_ERR_TRACE(FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(FATAL_ERROR));
        ssl->error = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
        ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ssl->error = WC_NO_ERR_TRACE(WANT_READ);
        ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_get_error(ssl, 1), WOLFSSL_ERROR_NONE);
    }
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

#ifdef WOLFSSL_DTLS
    /* DTLS drops a bad record and goes on, so it keeps reporting the error. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    for (i = 0; EXPECT_SUCCESS() &&
            (i < sizeof(bad_record) / sizeof(bad_record[0])); i++) {
        ssl->error = bad_record[i];
        ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
            bad_record[i]);
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
#endif

#ifdef TEST_BAD_RECORD_MEMIO
#if !defined(WOLFSSL_NO_TLS12) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    /* TLS 1.2 reports an AEAD tag failure as VERIFY_MAC_ERROR. */
    ExpectIntEQ(test_get_error_bad_record(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, "ECDHE-RSA-AES128-GCM-SHA256", 0,
        WC_NO_ERR_TRACE(VERIFY_MAC_ERROR)), TEST_SUCCESS);
#endif
#if !defined(WOLFSSL_NO_TLS12) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
    ExpectIntEQ(test_get_error_bad_record(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, "ECDHE-RSA-CHACHA20-POLY1305", 0,
        WC_NO_ERR_TRACE(VERIFY_MAC_ERROR)), TEST_SUCCESS);
#endif
#if !defined(WOLFSSL_NO_TLS12) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256)
    ExpectIntEQ(test_get_error_bad_record(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, "ECDHE-RSA-AES128-SHA256", 0,
        WC_NO_ERR_TRACE(DECRYPT_ERROR)), TEST_SUCCESS);
    ExpectIntEQ(test_get_error_bad_record(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, "ECDHE-RSA-AES128-SHA256", 1,
        WC_NO_ERR_TRACE(SANITY_CIPHER_E)), TEST_SUCCESS);
#endif
#if defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256)
    ExpectIntEQ(test_get_error_bad_record(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, "TLS13-AES128-GCM-SHA256", 0,
        WC_NO_ERR_TRACE(AES_GCM_AUTH_E)), TEST_SUCCESS);
#endif
#if defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_CCM_SHA256)
    ExpectIntEQ(test_get_error_bad_record(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, "TLS13-AES128-CCM-SHA256", 0,
        WC_NO_ERR_TRACE(AES_CCM_AUTH_E)), TEST_SUCCESS);
#endif
#if defined(WOLFSSL_TLS13) && defined(BUILD_TLS_CHACHA20_POLY1305_SHA256)
    ExpectIntEQ(test_get_error_bad_record(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, "TLS13-CHACHA20-POLY1305-SHA256", 0,
        WC_NO_ERR_TRACE(VERIFY_MAC_ERROR)), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_TLS) && \
    !defined(WOLFSSL_THREADED_CRYPT) && !defined(HAVE_IO_POOL) && \
    ((defined(WOLFSSL_TLS13) && !defined(WOLFSSL_RW_THREADED)) || \
     (!defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION) && \
      !defined(WOLFSSL_SECURE_RENEGOTIATION_ON_BY_DEFAULT)))
#define TEST_SSL_RW_WRITE_RETRY
/* A full record and a short one. */
#define TEST_SSL_RW_RETRY_SZ (MAX_RECORD_SIZE + 64)

struct test_ssl_rw_block_ctx {
    struct test_memio_ctx* test_ctx;
    int calls;
    int block;
};

/* Refuse the send numbered block, counted from 1. */
static int test_ssl_rw_block_write_cb(WOLFSSL* ssl, char* data, int sz,
    void* ctx)
{
    struct test_ssl_rw_block_ctx* c = (struct test_ssl_rw_block_ctx*)ctx;

    if (++c->calls == c->block)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    return test_memio_write_cb(ssl, data, sz, c->test_ctx);
}

/* Read application data until there is none left.
 *
 * @param [in, out] ssl  SSL/TLS object to read from.
 * @param [out]     out  Buffer to hold the data read.
 * @param [in]      sz   Size of out in bytes.
 * @return  Number of bytes read.
 */
static int test_ssl_rw_drain(WOLFSSL* ssl, byte* out, int sz)
{
    int total = 0;
    int tries = 0;

    while (total < sz) {
        int ret = wolfSSL_read(ssl, out + total, sz - total);
        if (ret > 0) {
            total += ret;
            tries = 0;
        }
        else if ((wolfSSL_get_error(ssl, ret) !=
                WC_NO_ERR_TRACE(APP_DATA_READY)) || (++tries == 3)) {
            break;
        }
    }

    return total;
}

/* The second record of a write is refused and then sent by something other
 * than the retry of that write. The retry must not send the data again.
 *
 * @param [in] method_c      Client method.
 * @param [in] method_s      Server method.
 * @param [in] helloRequest  Flush with the alert that answers a HelloRequest
 *                           rather than with a KeyUpdate.
 * @return  TEST_SUCCESS on success.
 */
static int test_ssl_rw_write_retry_flushed(method_provider method_c,
    method_provider method_s, int helloRequest)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    struct test_ssl_rw_block_ctx blockCtx;
    static byte msg[TEST_SSL_RW_RETRY_SZ];
    static byte reply[2 * TEST_SSL_RW_RETRY_SZ];
    int i;

    for (i = 0; i < (int)sizeof(msg); i++) {
        msg[i] = (byte)i;
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&blockCtx, 0, sizeof(blockCtx));
    blockCtx.test_ctx = &test_ctx;
    blockCtx.block = 2;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION)
    if (helloRequest) {
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    }
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (EXPECT_SUCCESS()) {
        wolfSSL_SSLSetIOSend(ssl_c, test_ssl_rw_block_write_cb);
        wolfSSL_SetIOWriteCtx(ssl_c, &blockCtx);
    }

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, 0), WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(blockCtx.calls, 2);
    if (EXPECT_SUCCESS()) {
        ExpectIntGT(ssl_c->buffers.outputBuffer.length, 0);
    }

    if (helloRequest) {
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION)
        /* The HelloRequest is sent and the server stops at the first
         * record of the write. The client did not opt in and answers with
         * no_renegotiation. */
        ExpectIntEQ(wolfSSL_Rehandshake(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(APP_DATA_READY));
        ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
            WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
#endif
    }
    else {
#ifdef WOLFSSL_TLS13
        ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
#endif
    }
    ExpectIntEQ(blockCtx.calls, 3);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(ssl_c->buffers.outputBuffer.length, 0);
    }

    /* Nothing is left of the write for the retry to send. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(blockCtx.calls, 3);

    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(test_ssl_rw_drain(ssl_s, reply, (int)sizeof(reply)),
        (int)sizeof(msg));
    ExpectBufEQ(reply, msg, sizeof(msg));

    /* The next write starts from its first byte. */
    if (!helloRequest) {
        ExpectIntEQ(wolfSSL_write(ssl_c, msg, 16), 16);
        XMEMSET(reply, 0, sizeof(reply));
        ExpectIntEQ(test_ssl_rw_drain(ssl_s, reply, (int)sizeof(reply)), 16);
        ExpectBufEQ(reply, msg, 16);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif /* TEST_SSL_RW_WRITE_RETRY */

/* Test that a wolfSSL_write() retried after WANT_WRITE carries on from where
 * it stopped when the record it left in the output buffer was sent by
 * another message.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_write_retry_flushed(void)
{
    EXPECT_DECLS;
#ifdef TEST_SSL_RW_WRITE_RETRY
#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_RW_THREADED)
    ExpectIntEQ(test_ssl_rw_write_retry_flushed(wolfTLSv1_3_client_method,
        wolfTLSv1_3_server_method, 0), TEST_SUCCESS);
#endif
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION) && \
    !defined(WOLFSSL_SECURE_RENEGOTIATION_ON_BY_DEFAULT)
    ExpectIntEQ(test_ssl_rw_write_retry_flushed(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, 1), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}
