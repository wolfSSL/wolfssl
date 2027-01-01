/* test_tls_ext.c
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

#include <wolfssl/internal.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
/* Must precede certs_test.h: defines USE_CERT_BUFFERS_2048. */
#include <tests/api/api.h>
#include <wolfssl/certs_test.h>
#include <tests/utils.h>
#include <tests/api/test_tls_ext.h>

int test_tls_ems_downgrade(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION* session = NULL;
    /* TLS EMS extension in binary form */
    const char ems_ext[] = { 0x00, 0x17, 0x00, 0x00 };
    char data = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLS_client_method, wolfTLS_server_method), 0);

    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* Verify that the EMS extension is present in Client's message */
    ExpectNotNull(mymemmem(test_ctx.s_buff, test_ctx.s_len,
            ems_ext, sizeof(ems_ext)));

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_3_VERSION);

    /* Do a round of reads to exchange the ticket message */
    ExpectIntEQ(wolfSSL_read(ssl_s, &data, sizeof(data)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_c, &data, sizeof(data)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectTrue(session->haveEMS);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLS_client_method, wolfTLS_server_method), 0);

    /* Resuming the connection */
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* Verify that the EMS extension is still present in the resumption CH
     * even though we used TLS 1.3 */
    ExpectNotNull(mymemmem(test_ctx.s_buff, test_ctx.s_len,
            ems_ext, sizeof(ems_ext)));

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_3_VERSION);

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


/* F-2915: resumption of an EMS session without EMS must abort with
 * EXT_MASTER_SECRET_NEEDED_E (RFC 7627 Section 5.3). */
int test_tls_ems_resumption_downgrade(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION *session = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);
    /* Drop EMS from the resumption ClientHello to simulate a downgrade. */
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c), WOLFSSL_SUCCESS);

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, 0),
            WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E));

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE)
/* Remove the extended_master_secret extension from the ServerHello record at
 * the head of the server-to-client memio buffer, patching up the record,
 * handshake and extension-block lengths so the message still parses.
 * Returns 0 on success. */
static int StripEmsFromServerHello(struct test_memio_ctx* test_ctx)
{
    byte* buf = test_ctx->c_buff;
    int   len = test_ctx->c_len;
    int   recLen;
    int   hsLen;
    int   extsLenIdx;
    int   extsLen;
    int   idx;
    int   extsEnd;

    /* Record header: type(1) version(2) length(2) */
    if (len < 5 || buf[0] != handshake)
        return -1;
    recLen = (buf[3] << 8) | buf[4];
    if (5 + recLen > len)
        return -1;
    /* Handshake header: type(1) length(3) */
    if (recLen < HANDSHAKE_HEADER_SZ || buf[5] != server_hello)
        return -1;
    hsLen = (buf[6] << 16) | (buf[7] << 8) | buf[8];
    /* Skip version(2), random(32) to the session ID length, then skip the
     * session ID, cipher suite(2) and compression(1) to the extensions
     * length. */
    extsLenIdx = 5 + HANDSHAKE_HEADER_SZ + OPAQUE16_LEN + RAN_LEN +
                 OPAQUE8_LEN + buf[5 + HANDSHAKE_HEADER_SZ + OPAQUE16_LEN +
                                    RAN_LEN] +
                 OPAQUE16_LEN + OPAQUE8_LEN;
    if (extsLenIdx + OPAQUE16_LEN > 5 + recLen)
        return -1;
    extsLen = (buf[extsLenIdx] << 8) | buf[extsLenIdx + 1];
    idx = extsLenIdx + OPAQUE16_LEN;
    extsEnd = idx + extsLen;
    if (extsEnd > 5 + recLen)
        return -1;
    while (idx + 4 <= extsEnd) {
        int extType = (buf[idx] << 8) | buf[idx + 1];
        int extLen = (buf[idx + 2] << 8) | buf[idx + 3];
        int rmLen = 4 + extLen;

        if (idx + rmLen > extsEnd)
            return -1;
        if (extType == HELLO_EXT_EXTMS) {
            XMEMMOVE(buf + idx, buf + idx + rmLen,
                     (size_t)(len - idx - rmLen));
            recLen -= rmLen;
            hsLen -= rmLen;
            extsLen -= rmLen;
            buf[3] = (byte)(recLen >> 8);
            buf[4] = (byte)recLen;
            buf[6] = (byte)(hsLen >> 16);
            buf[7] = (byte)(hsLen >> 8);
            buf[8] = (byte)hsLen;
            buf[extsLenIdx] = (byte)(extsLen >> 8);
            buf[extsLenIdx + 1] = (byte)extsLen;
            test_ctx->c_len -= rmLen;
            /* The ServerHello record sits wholly inside the first buffered
             * message. */
            test_ctx->c_msg_sizes[0] -= rmLen;
            return 0;
        }
        idx += rmLen;
    }
    return -1;
}

/* Full handshake with EMS, then resume and strip the EMS extension from the
 * ServerHello in transit. The client must catch the downgrade and abort
 * (RFC 7627 Section 5.3). useTicket selects session-ticket resumption
 * instead of session-ID resumption. */
static int test_tls_ems_resumption_server_downgrade_ex(int useTicket)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION *session = NULL;

#ifndef HAVE_SESSION_TICKET
    (void)useTicket;
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
#ifdef HAVE_SESSION_TICKET
    if (useTicket)
        ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectTrue(session->haveEMS);
#ifdef HAVE_SESSION_TICKET
    if (useTicket)
        ExpectIntGT(session->ticketLen, 0);
#endif

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);

    /* ClientHello */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server flight accepting the resumption */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Drop EMS from the ServerHello to simulate a downgrading server. */
    ExpectIntEQ(StripEmsFromServerHello(&test_ctx), 0);
    /* The client must refuse to resume without EMS. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1),
            WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E));

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* F-5807: a server that resumes an EMS session but omits the
 * extended_master_secret extension from its ServerHello must be rejected by
 * the client with EXT_MASTER_SECRET_NEEDED_E (RFC 7627 Section 5.3), on both
 * session-ID and session-ticket resumption. */
int test_tls_ems_resumption_server_downgrade(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE)
    ExpectIntEQ(test_tls_ems_resumption_server_downgrade_ex(0), TEST_SUCCESS);
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_tls_ems_resumption_server_downgrade_ex(1), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}


/* wolfSSL_DisableExtendedMasterSecret must disable EMS on the server as well
 * as the client. When the server disables EMS it ignores the client's
 * extended_master_secret extension and both peers fall back to a standard
 * master secret while the handshake still completes. */
int test_tls_ems_server_disable(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* The client still advertises EMS; the server disables it. */
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_s), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Neither side ends up using EMS. */
    ExpectIntEQ(ssl_s->options.haveEMS, 0);
    ExpectIntEQ(ssl_c->options.haveEMS, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE)
/* A server that disables EMS declines resumption of a session that used EMS
 * from an EMS-offering client: full handshake instead of a fatal alert.
 * useTicket selects session-ticket resumption instead of session-ID
 * resumption. */
static int test_tls_ems_server_disable_resumption_ex(int useTicket)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION *session = NULL;

#ifndef HAVE_SESSION_TICKET
    (void)useTicket;
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Establish a session that uses EMS. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
#ifdef HAVE_SESSION_TICKET
    if (useTicket)
        ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectTrue(session->haveEMS);
#ifdef HAVE_SESSION_TICKET
    if (useTicket)
        ExpectIntGT(session->ticketLen, 0);
#endif

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_s), WOLFSSL_SUCCESS);
    /* Verify the peer so the fallback's client auth cannot be satisfied by
     * anything but the full handshake itself. */
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);

    /* ClientHello */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server flight declining the resumption: the declined session or ticket
     * must not count as peer auth for the full handshake. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.resuming, 0);
    ExpectIntEQ(ssl_s->options.peerAuthGood, 0);

    /* The handshake completes as a full handshake without EMS. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->options.haveEMS, 0);
    ExpectIntEQ(ssl_s->options.haveEMS, 0);

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Server-side EMS disable declines EMS-session resumption gracefully, on
 * both session-ID and session-ticket resumption. */
int test_tls_ems_server_disable_resumption(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE)
    ExpectIntEQ(test_tls_ems_server_disable_resumption_ex(0), TEST_SUCCESS);
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_tls_ems_server_disable_resumption_ex(1), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}


/* A client that disables EMS must not offer an EMS-bound session: the session
 * is declined at wolfSSL_set_session and a full handshake is done instead of
 * an offer the server is required to reject (RFC 7627 5.3). */
int test_tls_ems_client_disable_resumption(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION *session = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Establish a session that uses EMS. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectTrue(session->haveEMS);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c), WOLFSSL_SUCCESS);
    /* The EMS session is declined rather than offered without EMS. */
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_FAILURE);
    ExpectIntEQ(ssl_c->options.resuming, 0);

    /* The handshake completes as a full handshake without EMS. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_s->options.resuming, 0);
    ExpectIntEQ(ssl_c->options.haveEMS, 0);
    ExpectIntEQ(ssl_s->options.haveEMS, 0);

#ifdef WOLFSSL_TLS13
    /* A flexible client must not adopt the declined session's version: the
     * full handshake negotiates TLS 1.3, not the session's TLS 1.2. The
     * session object is shared with the previous handshake and was
     * overwritten by its non-EMS result, so establish a fresh EMS session. */
    wolfSSL_SESSION_free(session);
    session = NULL;
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectTrue(session->haveEMS);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLS_client_method, wolfTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_FAILURE);
    ExpectIntEQ(ssl_c->options.resuming, 0);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_3_VERSION);
#endif

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


/* wolfSSL_clear must reset the negotiated EMS state while keeping the EMS
 * policy: a reused client re-arms advertising and a reused server forgets the
 * previous peer's EMS. */
int test_tls_ems_clear_reuse(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* First handshake without EMS (server disabled): the client's negotiated
     * state ends at 0. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->options.haveEMS, 0);
    ExpectIntEQ(ssl_s->options.haveEMS, 0);

    /* Reuse re-arms the client and clears the server. */
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
#ifdef WOLFSSL_BLIND_PRIVATE_KEY
    /* The handshake unloaded the object-owned blinded key: reload it so the
     * object can be reused. */
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, svrKeyFile, CERT_FILETYPE),
            WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);
#ifndef NO_DH
    /* The handshake released the DH params: re-arm like test_memio_setup. */
    SetDH(ssl_s);
#endif
    ExpectIntEQ(ssl_c->options.haveEMS, 1);
    ExpectIntEQ(ssl_s->options.haveEMS, 0);

    /* With the server's EMS re-enabled, the reused pair negotiates EMS. */
    ExpectIntEQ(wolfSSL_EnableExtendedMasterSecret(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->options.haveEMS, 1);
    ExpectIntEQ(ssl_s->options.haveEMS, 1);

    /* Reuse again with the client now disabling EMS: the server must forget
     * the previous peer's EMS rather than echo it unsolicited. */
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
#ifdef WOLFSSL_BLIND_PRIVATE_KEY
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, svrKeyFile, CERT_FILETYPE),
            WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);
#ifndef NO_DH
    SetDH(ssl_s);
#endif
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->options.haveEMS, 0);
    ExpectIntEQ(ssl_s->options.haveEMS, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_clear must drop the record size limit and encrypt-then-MAC that
 * the previous peer negotiated. */
int test_tls_ext_clear_negotiated(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256) && \
        (defined(HAVE_MAX_FRAGMENT) || defined(HAVE_ENCRYPT_THEN_MAC))
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    /* A CBC suite, so encrypt-then-MAC applies. */
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "ECDHE-RSA-AES128-SHA256"),
            WOLFSSL_SUCCESS);
#ifdef HAVE_MAX_FRAGMENT
    ExpectIntEQ(wolfSSL_UseMaxFragment(ssl_c, WOLFSSL_MFL_2_9),
            WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (EXPECT_SUCCESS()) {
    #ifdef HAVE_MAX_FRAGMENT
        ExpectIntEQ(ssl_c->max_fragment, 512);
        ExpectIntEQ(ssl_s->max_fragment, 512);
    #endif
    #ifdef HAVE_ENCRYPT_THEN_MAC
        ExpectIntEQ(ssl_c->options.encThenMac, 1);
        ExpectIntEQ(ssl_s->options.encThenMac, 1);
    #endif
    }

    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
#ifdef WOLFSSL_BLIND_PRIVATE_KEY
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, svrKeyFile, CERT_FILETYPE),
            WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
    #ifdef HAVE_MAX_FRAGMENT
        ExpectIntEQ(ssl_c->max_fragment, MAX_RECORD_SIZE);
        ExpectIntEQ(ssl_s->max_fragment, MAX_RECORD_SIZE);
    #endif
    #ifdef HAVE_ENCRYPT_THEN_MAC
        ExpectIntEQ(ssl_c->options.encThenMac, 0);
        ExpectIntEQ(ssl_s->options.encThenMac, 0);
        ExpectIntEQ(ssl_c->options.startedETMRead, 0);
        ExpectIntEQ(ssl_c->options.startedETMWrite, 0);
        ExpectIntEQ(ssl_s->options.startedETMRead, 0);
        ExpectIntEQ(ssl_s->options.startedETMWrite, 0);
    #endif
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


/* A non-EMS ticket presented by an EMS-offering client is declined into a
 * full handshake (RFC 7627 5.3): the discarded ticket must not count as peer
 * auth for that full handshake. */
int test_tls_ems_upgrade_resumption(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE) && defined(HAVE_SESSION_TICKET) && \
        !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION *session = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Establish a session with a ticket that does not use EMS. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectFalse(session->haveEMS);
    ExpectIntGT(session->ticketLen, 0);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);
    /* Offer EMS alongside the non-EMS ticket. */
    ExpectIntEQ(wolfSSL_EnableExtendedMasterSecret(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl_c->options.haveEMS, 1);

    /* ClientHello */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* The negotiated state is locked once the handshake starts. */
    ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(ssl_c),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wolfSSL_EnableExtendedMasterSecret(ssl_c),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    /* Server flight declining the resumption. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.resuming, 0);
    ExpectIntEQ(ssl_s->options.peerAuthGood, 0);

    /* The handshake completes as a full handshake using EMS. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->options.haveEMS, 1);
    ExpectIntEQ(ssl_s->options.haveEMS, 1);

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
/* serverSide selects which side requires EMS. peerDisables makes the other
 * side disable EMS, so the requiring side must abort. */
static int test_tls_require_ems_ex(int serverSide, int peerDisables)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    if (serverSide)
        ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(ssl_s),
                WOLFSSL_SUCCESS);
    else
        ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(ssl_c),
                WOLFSSL_SUCCESS);

    if (peerDisables) {
        if (serverSide)
            ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c),
                    WOLFSSL_SUCCESS);
        else
            ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_s),
                    WOLFSSL_SUCCESS);

        /* EMS cannot be negotiated so the requiring side must abort. */
        ret = test_memio_do_handshake(ssl_c, ssl_s, 10, NULL);
        ExpectIntNE(ret, 0);
        if (serverSide)
            ExpectIntEQ(wolfSSL_get_error(ssl_s, ret),
                    WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E));
        else
            ExpectIntEQ(wolfSSL_get_error(ssl_c, ret),
                    WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E));
    }
    else {
        /* Peer supports EMS so the handshake completes using EMS. */
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(ssl_c->options.haveEMS, 1);
        ExpectIntEQ(ssl_s->options.haveEMS, 1);
        /* The setters are refused once the handshake has run. */
        ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(ssl_c),
                WC_NO_ERR_TRACE(BAD_STATE_E));
        ExpectIntEQ(wolfSSL_EnableExtendedMasterSecret(ssl_c),
                WC_NO_ERR_TRACE(BAD_STATE_E));
        ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c),
                WC_NO_ERR_TRACE(BAD_STATE_E));
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* wolfSSL_RequireExtendedMasterSecret: the handshake succeeds when the peer
 * supports EMS and aborts with EXT_MASTER_SECRET_NEEDED_E otherwise. */
int test_tls_require_ems(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    /* Client requires EMS, server supports it -> success. */
    ExpectIntEQ(test_tls_require_ems_ex(0, 0), TEST_SUCCESS);
    /* Client requires EMS, server disabled it -> abort. */
    ExpectIntEQ(test_tls_require_ems_ex(0, 1), TEST_SUCCESS);
    /* Server requires EMS, client offers it -> success. */
    ExpectIntEQ(test_tls_require_ems_ex(1, 0), TEST_SUCCESS);
    /* Server requires EMS, client disabled it -> abort. */
    ExpectIntEQ(test_tls_require_ems_ex(1, 1), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}


#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE)
/* Resume a non-EMS session without EMS while one side requires EMS: that side
 * must abort with EXT_MASTER_SECRET_NEEDED_E. serverSide selects whether the
 * server (context level) or the client (object level) requires EMS. */
static int test_tls_require_ems_resumption_ex(int serverSide)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION *session = NULL;
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Establish a session that does not use EMS. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectFalse(session->haveEMS);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    if (serverSide) {
        /* Set on the context so the new server object must inherit it. */
        ExpectIntEQ(wolfSSL_CTX_RequireExtendedMasterSecret(ctx_s),
                WOLFSSL_SUCCESS);
    }

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    if (serverSide) {
        ExpectIntEQ(ssl_s->options.requireEMS, 1);
        /* Client presents the non-EMS session without offering EMS. */
        ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c),
                WOLFSSL_SUCCESS);
    }
    else {
        /* Server ignores the offered extension and resumes without EMS. */
        ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(ssl_c),
                WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_s),
                WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);
    if (!serverSide) {
        /* Require keeps EMS advertised despite the non-EMS session. */
        ExpectIntEQ(ssl_c->options.haveEMS, 1);
    }

    /* The requiring side must catch the missing EMS and abort. */
    ret = test_memio_do_handshake(ssl_c, ssl_s, 10, NULL);
    ExpectIntNE(ret, 0);
    if (serverSide)
        ExpectIntEQ(wolfSSL_get_error(ssl_s, ret),
                WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E));
    else
        ExpectIntEQ(wolfSSL_get_error(ssl_c, ret),
                WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E));
    /* Server took the abbreviated path, so the resumption check fired. */
    ExpectIntEQ(ssl_s->options.resuming, 1);

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Requiring EMS is enforced on TLS 1.2 abbreviated handshakes, both sides. */
int test_tls_require_ems_resumption(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE)
    ExpectIntEQ(test_tls_require_ems_resumption_ex(1), TEST_SUCCESS);
    ExpectIntEQ(test_tls_require_ems_resumption_ex(0), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}


/* A wolfSSLv23_method object gains its side in InitSSL_Side, which used to
 * re-arm EMS advertising and undo a previous disable. Disable must survive
 * becoming a client, and require must arm advertising then. */
int test_tls_ems_disable_v23(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        defined(OPENSSL_EXTRA)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfSSLv23_method, wolfTLSv1_2_server_method), 0);

    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c), WOLFSSL_SUCCESS);
    wolfSSL_set_connect_state(ssl_c);
    ExpectIntEQ(ssl_c->options.haveEMS, 0);

    /* Handshake completes without EMS. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    ExpectIntEQ(ssl_c->options.haveEMS, 0);
    ExpectIntEQ(ssl_s->options.haveEMS, 0);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    /* Requiring EMS on a side-less object arms advertising at connect. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfSSLv23_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(ssl_c), WOLFSSL_SUCCESS);
    wolfSSL_set_connect_state(ssl_c);
    ExpectIntEQ(ssl_c->options.haveEMS, 1);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
    ExpectIntEQ(ssl_c->options.haveEMS, 1);
    ExpectIntEQ(ssl_s->options.haveEMS, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE) && defined(HAVE_SECRET_CALLBACK) && \
        defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
/* Supplies the captured session's master secret, as an EAP-FAST peer would. */
static int test_tls_ems_secret_cb(WOLFSSL* ssl, void* secret, int* secretSz,
                                  void* ctx)
{
    (void)ssl;
    if (*secretSz < SECRET_LEN)
        return -1;
    XMEMCPY(secret, ((WOLFSSL_SESSION*)ctx)->masterSecret, SECRET_LEN);
    *secretSz = SECRET_LEN;
    return 0;
}

/* A session-secret callback (EAP-FAST) must not bypass a required EMS: the
 * requiring side aborts with EXT_MASTER_SECRET_NEEDED_E before the callback
 * can supply a secret for a non-EMS ticket resumption. serverSide selects
 * which side has the callback and requires EMS. */
static int test_tls_require_ems_secret_cb_ex(int serverSide)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION *session = NULL;
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Establish a ticket session that does not use EMS. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectFalse(session->haveEMS);
    ExpectIntGT(session->ticketLen, 0);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    if (serverSide) {
        ExpectIntEQ(wolfSSL_set_session_secret_cb(ssl_s,
                test_tls_ems_secret_cb, session), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(ssl_s),
                WOLFSSL_SUCCESS);
        /* Client presents the non-EMS ticket without offering EMS. */
        ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c),
                WOLFSSL_SUCCESS);
    }
    else {
        ExpectIntEQ(wolfSSL_set_session_secret_cb(ssl_c,
                test_tls_ems_secret_cb, session), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_RequireExtendedMasterSecret(ssl_c),
                WOLFSSL_SUCCESS);
        /* Server ignores the offered EMS and resumes the non-EMS ticket. */
        ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_s),
                WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);

    ret = test_memio_do_handshake(ssl_c, ssl_s, 10, NULL);
    ExpectIntNE(ret, 0);
    if (serverSide) {
        ExpectIntEQ(wolfSSL_get_error(ssl_s, ret),
                WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E));
        /* The ticket was accepted, so the callback branch was armed. */
        ExpectIntEQ(ssl_s->options.useTicket, 1);
    }
    else {
        ExpectIntEQ(wolfSSL_get_error(ssl_c, ret),
                WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E));
    }

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Requiring EMS is enforced ahead of the session-secret callback on both the
 * server and the client. */
int test_tls_require_ems_secret_cb(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE) && defined(HAVE_SECRET_CALLBACK) && \
        defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_tls_require_ems_secret_cb_ex(1), TEST_SUCCESS);
    ExpectIntEQ(test_tls_require_ems_secret_cb_ex(0), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}


/* A server that disables EMS must decline an EMS ticket ahead of its
 * session-secret callback, even with callbacks on both peers: full handshake
 * instead of a resumption that mismatches the ticket's EMS state. */
int test_tls_ems_server_disable_secret_cb(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_EXTENDED_MASTER) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_SESSION_CACHE) && defined(HAVE_SECRET_CALLBACK) && \
        defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION *session = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Establish a ticket session that uses EMS. */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectTrue(session->haveEMS);
    ExpectIntGT(session->ticketLen, 0);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session_secret_cb(ssl_s, test_tls_ems_secret_cb,
            session), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session_secret_cb(ssl_c, test_tls_ems_secret_cb,
            session), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);

    /* The handshake completes as a full handshake without EMS. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_s->options.resuming, 0);
    ExpectIntEQ(ssl_c->options.haveEMS, 0);
    ExpectIntEQ(ssl_s->options.haveEMS, 0);

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


#if !defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
static int test_chacha_bad_tag_trigger = 0;

static int test_chacha_bad_tag_io_recv(WOLFSSL* ssl, char* buf, int sz,
        void* ctx)
{
    int ret = test_memio_read_cb(ssl, buf, sz, ctx);
    /* Tamper with a byte from the encrypted record payload on the first
     * read that spans past the 5-byte TLS record header, so the Poly1305
     * authentication check no longer matches. */
    if (test_chacha_bad_tag_trigger && ret > 5) {
        buf[ret - 1] ^= 0xFF;
        test_chacha_bad_tag_trigger = 0;
    }
    return ret;
}
#endif

/* F-2921: TLS 1.2 ChaCha20-Poly1305 must surface VERIFY_MAC_ERROR when
 * the Poly1305 tag is corrupted. */
int test_tls12_chacha20_poly1305_bad_tag(void)
{
    EXPECT_DECLS;
#if !defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    const char msg[] = "tamper me";
    char recvBuf[32];
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers =
        "ECDHE-RSA-CHACHA20-POLY1305";

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_SSLSetIORecv(ssl_s, test_chacha_bad_tag_io_recv);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)XSTRLEN(msg)),
            (int)XSTRLEN(msg));

    test_chacha_bad_tag_trigger = 1;
    ret = wolfSSL_read(ssl_s, recvBuf, sizeof(recvBuf));
    ExpectIntLE(ret, 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, ret),
            TEST_RECORD_ERR(WC_NO_ERR_TRACE(VERIFY_MAC_ERROR)));
    ExpectIntEQ(wolfSSL_state(ssl_s), WC_NO_ERR_TRACE(VERIFY_MAC_ERROR));

    test_chacha_bad_tag_trigger = 0;
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


#if defined(WOLFSSL_TLS13) && defined(HAVE_NULL_CIPHER) && \
        defined(BUILD_TLS_SHA256_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
static int test_tls13_null_bad_hmac_trigger = 0;

static int test_tls13_null_bad_hmac_io_recv(WOLFSSL* ssl, char* buf, int sz,
        void* ctx)
{
    int ret = test_memio_read_cb(ssl, buf, sz, ctx);
    /* Tamper with a byte from the encrypted record payload on the first
     * read that spans past the 5-byte TLS record header, so the HMAC tag
     * check in Tls13IntegrityOnly_Decrypt no longer matches. */
    if (test_tls13_null_bad_hmac_trigger && ret > 5) {
        buf[ret - 1] ^= 0xFF;
        test_tls13_null_bad_hmac_trigger = 0;
    }
    return ret;
}
#endif

/* F-2916: TLS 1.3 integrity-only decryption must surface DECRYPT_ERROR
 * when the HMAC tag is corrupted. */
int test_tls13_null_cipher_bad_hmac(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && defined(HAVE_NULL_CIPHER) && \
        defined(BUILD_TLS_SHA256_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    const char msg[] = "integrity only";
    char recvBuf[32];
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "TLS13-SHA256-SHA256";

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_SSLSetIORecv(ssl_s, test_tls13_null_bad_hmac_io_recv);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)XSTRLEN(msg)),
            (int)XSTRLEN(msg));

    test_tls13_null_bad_hmac_trigger = 1;
    ret = wolfSSL_read(ssl_s, recvBuf, sizeof(recvBuf));
    ExpectIntLE(ret, 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, ret),
            TEST_RECORD_ERR(WC_NO_ERR_TRACE(DECRYPT_ERROR)));
    ExpectIntEQ(wolfSSL_state(ssl_s), WC_NO_ERR_TRACE(DECRYPT_ERROR));

    test_tls13_null_bad_hmac_trigger = 0;
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


/* F-2913 and F-2914: the TLSX_SecureRenegotiation_Parse
 * ConstantCompare against the cached Finished verify_data must reject
 * a mismatch on both the client and server sides. */
int test_scr_verify_data_mismatch(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    int side;

    for (side = 0; side < 2; side++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL;
        WOLFSSL_CTX *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL;
        WOLFSSL *ssl_s = NULL;
        WOLFSSL *failing;
        byte data;
        int ret;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        test_ctx.c_ciphers = test_ctx.s_ciphers =
                "ECDHE-RSA-AES128-GCM-SHA256";

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                &ssl_s, wolfTLSv1_2_client_method,
                wolfTLSv1_2_server_method), 0);
        ExpectIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx_c),
                WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx_s),
                WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        /* side 0: corrupt the client's copy; side 1: corrupt the
         * server's copy. */
        if (side == 0) {
            if (ssl_c != NULL && ssl_c->secure_renegotiation != NULL)
                ssl_c->secure_renegotiation->server_verify_data[0] ^= 0xFF;
            failing = ssl_c;
        }
        else {
            if (ssl_s != NULL && ssl_s->secure_renegotiation != NULL)
                ssl_s->secure_renegotiation->client_verify_data[0] ^= 0xFF;
            failing = ssl_s;
        }

        ret = wolfSSL_Rehandshake(ssl_c);
        (void)ret;
        (void)wolfSSL_read(ssl_s, &data, 1);
        (void)wolfSSL_read(ssl_c, &data, 1);
        ExpectIntEQ(wolfSSL_get_error(failing, 0),
                WC_NO_ERR_TRACE(SECURE_RENEGOTIATION_E));

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        defined(WOLFSSL_CERT_GEN) && defined(USE_CERT_BUFFERS_2048) && \
        !defined(NO_RSA) && !defined(NO_SHA256) && !defined(NO_ASN_TIME)
/* Make a server certificate for subjKey signed by the 2048-bit test CA, with
 * the subject of the test server certificate, or that subject with commonName
 * cn when cn is not NULL. Returns the DER length, or < 0 on failure. */
static int gen_scr_server_cert(byte* out, int outSz, RsaKey* subjKey,
    RsaKey* caKey, WC_RNG* rng, const char* cn)
{
    Cert cert;

    if (wc_InitCert(&cert) != 0)
        return -1;
    cert.sigType = CTC_SHA256wRSA;
    if (wc_SetSubjectBuffer(&cert, server_cert_der_2048,
            (int)sizeof_server_cert_der_2048) != 0)
        return -1;
    if (cn != NULL)
        XSTRNCPY(cert.subject.commonName, cn, CTC_NAME_SIZE - 1);
    if (wc_SetIssuerBuffer(&cert, ca_cert_der_2048,
            (int)sizeof_ca_cert_der_2048) != 0)
        return -1;
    if (wc_MakeCert(&cert, out, (word32)outSz, subjKey, NULL, rng) < 0)
        return -1;
    return wc_SignCert(cert.bodySz, cert.sigType, out, (word32)outSz, caKey,
        NULL, rng);
}
#endif

/* During a TLS 1.2 secure renegotiation the peer must present the same
 * certificate as in the initial handshake. A certificate with the same
 * subject but a different key, or a re-issued certificate, must be refused
 * with SCR_DIFFERENT_CERT_E just like one with a different subject. */
int test_scr_different_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        defined(WOLFSSL_CERT_GEN) && defined(USE_CERT_BUFFERS_2048) && \
        !defined(NO_RSA) && !defined(NO_SHA256) && !defined(NO_ASN_TIME)
    enum { SCR_SAME, SCR_OTHER_DN, SCR_OTHER_KEY, SCR_REISSUED, SCR_NUM };
    WC_RNG rng;
    RsaKey caKey, srvKey, altKey;
    int rngI = 0, caI = 0, srvI = 0, altI = 0;
    word32 idx;
    byte* certs[SCR_NUM] = { NULL, NULL, NULL, NULL };
    int certSz[SCR_NUM] = { 0, 0, 0, 0 };
    int i;

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngI = 1;
    ExpectIntEQ(wc_InitRsaKey(&caKey, NULL), 0);
    if (EXPECT_SUCCESS()) caI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &caKey,
        sizeof_ca_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&srvKey, NULL), 0);
    if (EXPECT_SUCCESS()) srvI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &srvKey,
        sizeof_server_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&altKey, NULL), 0);
    if (EXPECT_SUCCESS()) altI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &altKey,
        sizeof_client_key_der_2048), 0);

    for (i = 0; i < SCR_NUM; i++) {
        ExpectNotNull(certs[i] = (byte*)XMALLOC(FOURK_BUF, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
    }
    /* SCR_SAME is the initial certificate; the others replace it. */
    ExpectIntGT(certSz[SCR_SAME] = gen_scr_server_cert(certs[SCR_SAME],
        FOURK_BUF, &srvKey, &caKey, &rng, NULL), 0);
    ExpectIntGT(certSz[SCR_OTHER_DN] = gen_scr_server_cert(certs[SCR_OTHER_DN],
        FOURK_BUF, &srvKey, &caKey, &rng, "other.wolfssl.com"), 0);
    ExpectIntGT(certSz[SCR_OTHER_KEY] = gen_scr_server_cert(
        certs[SCR_OTHER_KEY], FOURK_BUF, &altKey, &caKey, &rng, NULL), 0);
    ExpectIntGT(certSz[SCR_REISSUED] = gen_scr_server_cert(certs[SCR_REISSUED],
        FOURK_BUF, &srvKey, &caKey, &rng, NULL), 0);

    for (i = 0; i < SCR_NUM && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL;
        WOLFSSL_CTX *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL;
        WOLFSSL *ssl_s = NULL;
        byte data;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        test_ctx.c_ciphers = test_ctx.s_ciphers =
                "ECDHE-RSA-AES128-GCM-SHA256";

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                &ssl_s, wolfTLSv1_2_client_method,
                wolfTLSv1_2_server_method), 0);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_certificate_buffer(ssl_s, certs[SCR_SAME],
            certSz[SCR_SAME], WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_PrivateKey_buffer(ssl_s, server_key_der_2048,
            sizeof_server_key_der_2048, WOLFSSL_FILETYPE_ASN1),
            WOLFSSL_SUCCESS);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        /* Server switches certificate before the renegotiation. */
        ExpectIntEQ(wolfSSL_use_certificate_buffer(ssl_s, certs[i], certSz[i],
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        if (i == SCR_OTHER_KEY) {
            ExpectIntEQ(wolfSSL_use_PrivateKey_buffer(ssl_s,
                client_key_der_2048, sizeof_client_key_der_2048,
                WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        }

        ExpectIntEQ(wolfSSL_Rehandshake(ssl_c),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_read(ssl_s, &data, 1), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        if (i == SCR_SAME) {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }
        else {
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, 0),
                WC_NO_ERR_TRACE(SCR_DIFFERENT_CERT_E));
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }

    for (i = 0; i < SCR_NUM; i++)
        XFREE(certs[i], NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (altI) wc_FreeRsaKey(&altKey);
    if (srvI) wc_FreeRsaKey(&srvKey);
    if (caI)  wc_FreeRsaKey(&caKey);
    if (rngI) wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        defined(WOLFSSL_CERT_GEN) && defined(USE_CERT_BUFFERS_2048) && \
        !defined(NO_RSA) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
        !defined(NO_SESSION_CACHE)
/* How a test of renegotiating a resumed session is run. */
typedef struct ScrResumeCase {
    byte  useTicket;   /* resume with a session ticket, not a session ID */
    byte  checkServer; /* 0: client checks the server cert, 1: the reverse */
    byte  serialize;   /* resume from an i2d/d2i copy of the session */
    byte  forget;      /* the session does not record the peer cert */
    const byte* cert;  /* cert of the checked side, NULL for none */
    int   certSz;
    const byte* key;
    int   keySz;
    const byte* renegCert; /* cert of the checked side when renegotiating */
    int   renegCertSz;
    const byte* renegKey;
    int   renegKeySz;
    int   expErr;      /* 0 for success, else the error expected */
} ScrResumeCase;

/* Load the checked side's certificate and key, and on a server have it ask for
 * the client's certificate. Returns 0 on success. */
static int scr_resume_load(WOLFSSL* ssl_c, WOLFSSL* ssl_s, byte checkServer,
    const byte* cert, int certSz, const byte* key, int keySz)
{
    EXPECT_DECLS;
    WOLFSSL* ssl = checkServer ? ssl_c : ssl_s;

    if (cert != NULL) {
        ExpectIntEQ(wolfSSL_use_certificate_buffer(ssl, cert, certSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_PrivateKey_buffer(ssl, key, keySz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    }
    if (checkServer) {
        wolfSSL_set_verify(ssl_s, (cert != NULL) ? WOLFSSL_VERIFY_PEER :
            WOLFSSL_VERIFY_NONE, NULL);
    }
    return EXPECT_SUCCESS() ? 0 : -1;
}

/* Do a full handshake, resume it on a new connection and then renegotiate that
 * connection, the checked side presenting renegCert. */
static int scr_resume_run(const ScrResumeCase* tc)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION *session = NULL;
    byte data;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "ECDHE-RSA-AES128-GCM-SHA256";

    /* The first connection does a full handshake, the second resumes it. */
    for (i = 0; i < 2 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
        if (i == 0 && tc->checkServer) {
            ExpectIntEQ(wolfSSL_CTX_load_verify_buffer(ctx_s, ca_cert_der_2048,
                sizeof_ca_cert_der_2048, WOLFSSL_FILETYPE_ASN1),
                WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    #ifdef HAVE_SESSION_TICKET
        if (tc->useTicket)
            ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    #endif
        ExpectIntEQ(scr_resume_load(ssl_c, ssl_s, tc->checkServer, tc->cert,
            tc->certSz, tc->key, tc->keySz), 0);
        if (i == 1)
            ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_session_reused(ssl_c), i);

        if (i == 0) {
            ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
        #ifdef HAVE_SESSION_TICKET
            if (tc->useTicket)
                ExpectIntGT(session->ticketLen, 0);
        #endif
        #if defined(OPENSSL_EXTRA) && defined(HAVE_EXT_CACHE)
            if (tc->serialize) {
                WOLFSSL_SESSION* copy = NULL;
                unsigned char* der = NULL;
                const unsigned char* p;
                int sz = 0;

                ExpectIntGT(sz = wolfSSL_i2d_SSL_SESSION(session, &der), 0);
                p = der;
                ExpectNotNull(copy = wolfSSL_d2i_SSL_SESSION(NULL, &p, sz));
                XFREE(der, NULL, DYNAMIC_TYPE_OPENSSL);
                wolfSSL_SESSION_free(session);
                session = copy;
            }
        #endif
            if (tc->forget && session != NULL)
                session->scrPeerCertState = SCR_PEER_CERT_UNKNOWN;
            wolfSSL_free(ssl_c);
            ssl_c = NULL;
            wolfSSL_free(ssl_s);
            ssl_s = NULL;
            test_memio_clear_buffer(&test_ctx, 0);
            test_memio_clear_buffer(&test_ctx, 1);
        }
    }

    ExpectIntEQ(scr_resume_load(ssl_c, ssl_s, tc->checkServer, tc->renegCert,
        tc->renegCertSz, tc->renegKey, tc->renegKeySz), 0);
    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, &data, 1), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    if (tc->expErr == 0) {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    }
    else {
        ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_get_error(tc->checkServer ? ssl_s : ssl_c, 0),
            tc->expErr);
    }

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A resumed handshake has no Certificate message, so the certificate a
 * renegotiation of it must match is the one of the session resumed. */
int test_scr_resumed_different_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        defined(WOLFSSL_CERT_GEN) && defined(USE_CERT_BUFFERS_2048) && \
        !defined(NO_RSA) && !defined(NO_SHA256) && !defined(NO_ASN_TIME) && \
        !defined(NO_SESSION_CACHE)
    enum { SCR_SAME, SCR_OTHER_DN, SCR_OTHER_KEY, SCR_NUM };
    WC_RNG rng;
    RsaKey caKey, srvKey, altKey;
    int rngI = 0, caI = 0, srvI = 0, altI = 0;
    word32 idx;
    byte* certs[SCR_NUM] = { NULL, NULL, NULL };
    int certSz[SCR_NUM] = { 0, 0, 0 };
    const byte* srvK = server_key_der_2048;
    int srvKSz = (int)sizeof_server_key_der_2048;
    const byte* altK = client_key_der_2048;
    int altKSz = (int)sizeof_client_key_der_2048;
    const int diff = WC_NO_ERR_TRACE(SCR_DIFFERENT_CERT_E);
    int t;
    int c;

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) rngI = 1;
    ExpectIntEQ(wc_InitRsaKey(&caKey, NULL), 0);
    if (EXPECT_SUCCESS()) caI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(ca_key_der_2048, &idx, &caKey,
        sizeof_ca_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&srvKey, NULL), 0);
    if (EXPECT_SUCCESS()) srvI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(server_key_der_2048, &idx, &srvKey,
        sizeof_server_key_der_2048), 0);
    ExpectIntEQ(wc_InitRsaKey(&altKey, NULL), 0);
    if (EXPECT_SUCCESS()) altI = 1;
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &altKey,
        sizeof_client_key_der_2048), 0);

    for (c = 0; c < SCR_NUM; c++) {
        ExpectNotNull(certs[c] = (byte*)XMALLOC(FOURK_BUF, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
    }
    ExpectIntGT(certSz[SCR_SAME] = gen_scr_server_cert(certs[SCR_SAME],
        FOURK_BUF, &srvKey, &caKey, &rng, NULL), 0);
    ExpectIntGT(certSz[SCR_OTHER_DN] = gen_scr_server_cert(certs[SCR_OTHER_DN],
        FOURK_BUF, &srvKey, &caKey, &rng, "other.wolfssl.com"), 0);
    ExpectIntGT(certSz[SCR_OTHER_KEY] = gen_scr_server_cert(
        certs[SCR_OTHER_KEY], FOURK_BUF, &altKey, &caKey, &rng, NULL), 0);

    /* Session ID and ticket resumption, the client and the server checking. */
    for (t = 0; t < 4 && EXPECT_SUCCESS(); t++) {
        ScrResumeCase tc;
        byte useTicket = (byte)(t & 1);
        byte checkServer = (byte)(t >> 1);

    #ifndef HAVE_SESSION_TICKET
        if (useTicket)
            continue;
    #endif
        for (c = 0; c < SCR_NUM && EXPECT_SUCCESS(); c++) {
            XMEMSET(&tc, 0, sizeof(tc));
            tc.useTicket = useTicket;
            tc.checkServer = checkServer;
            tc.cert = certs[SCR_SAME];
            tc.certSz = certSz[SCR_SAME];
            tc.key = srvK;
            tc.keySz = srvKSz;
            tc.renegCert = certs[c];
            tc.renegCertSz = certSz[c];
            tc.renegKey = (c == SCR_OTHER_KEY) ? altK : srvK;
            tc.renegKeySz = (c == SCR_OTHER_KEY) ? altKSz : srvKSz;
            tc.expErr = (c == SCR_SAME) ? 0 : diff;
            ExpectIntEQ(scr_resume_run(&tc), TEST_SUCCESS);
        }

        /* No client cert at first: one may be asked for when renegotiating. */
        if (checkServer) {
            XMEMSET(&tc, 0, sizeof(tc));
            tc.useTicket = useTicket;
            tc.checkServer = checkServer;
            tc.renegCert = certs[SCR_SAME];
            tc.renegCertSz = certSz[SCR_SAME];
            tc.renegKey = srvK;
            tc.renegKeySz = srvKSz;
            ExpectIntEQ(scr_resume_run(&tc), TEST_SUCCESS);
        }
    }

#if defined(OPENSSL_EXTRA) && defined(HAVE_EXT_CACHE)
    /* The certificate survives serializing the session. */
    if (EXPECT_SUCCESS()) {
        ScrResumeCase tc;

        XMEMSET(&tc, 0, sizeof(tc));
        tc.serialize = 1;
        tc.cert = certs[SCR_SAME];
        tc.certSz = certSz[SCR_SAME];
        tc.key = srvK;
        tc.keySz = srvKSz;
        tc.renegCert = certs[SCR_OTHER_KEY];
        tc.renegCertSz = certSz[SCR_OTHER_KEY];
        tc.renegKey = altK;
        tc.renegKeySz = altKSz;
        tc.expErr = diff;
        ExpectIntEQ(scr_resume_run(&tc), TEST_SUCCESS);
    }
#endif

    /* A session that does not record the certificate can't be checked, so
     * even the same certificate is refused. */
    if (EXPECT_SUCCESS()) {
        ScrResumeCase tc;

        XMEMSET(&tc, 0, sizeof(tc));
        tc.forget = 1;
        tc.cert = certs[SCR_SAME];
        tc.certSz = certSz[SCR_SAME];
        tc.key = srvK;
        tc.keySz = srvKSz;
        tc.renegCert = certs[SCR_SAME];
        tc.renegCertSz = certSz[SCR_SAME];
        tc.renegKey = srvK;
        tc.renegKeySz = srvKSz;
        tc.expErr = diff;
        ExpectIntEQ(scr_resume_run(&tc), TEST_SUCCESS);
    }

    for (c = 0; c < SCR_NUM; c++)
        XFREE(certs[c], NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (altI) wc_FreeRsaKey(&altKey);
    if (srvI) wc_FreeRsaKey(&srvKey);
    if (caI)  wc_FreeRsaKey(&caKey);
    if (rngI) wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* F-4144: WOLFSSL_OP_NO_RENEGOTIATION on the server must refuse a
 * client-initiated renegotiation with a no_renegotiation *warning* while
 * keeping the established connection alive, rather than aborting it. */
int test_scr_no_renegotiation_option(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_ALERT_HISTORY history;
    byte readBuf[16];
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&history, 0, sizeof(history));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "ECDHE-RSA-AES128-GCM-SHA256";

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfTLSv1_2_client_method,
            wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);

    /* Server opts into rejecting peer-initiated renegotiation. */
    wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_RENEGOTIATION);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Client initiates renegotiation: it sends a ClientHello and waits for a
     * ServerHello that never comes. */
    ExpectIntLT(wolfSSL_Rehandshake(ssl_c), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* Server processes the renegotiation ClientHello. It must refuse without
     * aborting: the read returns WANT_READ (connection still alive), not a
     * SECURE_RENEGOTIATION_E fatal error. */
    ExpectIntLT(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* The refusal was a warning-level no_renegotiation alert. */
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &history), WOLFSSL_SUCCESS);
    ExpectIntEQ(history.last_tx.level, alert_warning);
    ExpectIntEQ(history.last_tx.code, no_renegotiation);

    /* The connection is still active and passes data: the server sends
     * application data which the client receives and decrypts correctly, even
     * though the client's renegotiation attempt was refused. The client
     * surfaces the data once it has processed the no_renegotiation warning. */
    ExpectIntEQ(wolfSSL_write(ssl_s, "hello", 5), 5);
    for (i = 0; i < 10 && ret != 5; i++)
        ret = wolfSSL_read(ssl_c, readBuf, sizeof(readBuf));
    ExpectIntEQ(ret, 5);
    ExpectIntEQ(XMEMCMP(readBuf, "hello", 5), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* F-4144: WOLFSSL_OP_NO_RENEGOTIATION on the client must refuse a
 * server-initiated renegotiation (HelloRequest) with a no_renegotiation
 * *warning* while keeping the established connection alive, rather than
 * starting a secure renegotiation. */
int test_helloRequest_no_renegotiation_option(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_ALERT_HISTORY history;
    byte readBuf[16];
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&history, 0, sizeof(history));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "ECDHE-RSA-AES128-GCM-SHA256";

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfTLSv1_2_client_method,
            wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);

    /* Client opts into rejecting peer-initiated renegotiation. */
    wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_RENEGOTIATION);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Server asks the client to renegotiate by sending a HelloRequest, then
     * waits for the ClientHello that never comes. */
    ExpectIntLT(wolfSSL_Rehandshake(ssl_s), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* Client processes the HelloRequest. It must refuse without starting a
     * renegotiation: the read returns WANT_READ (connection still alive). */
    ExpectIntLT(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* The refusal was a warning-level no_renegotiation alert. */
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &history), WOLFSSL_SUCCESS);
    ExpectIntEQ(history.last_tx.level, alert_warning);
    ExpectIntEQ(history.last_tx.code, no_renegotiation);

    /* The connection is still active and passes data: the client sends
     * application data which the server receives and decrypts correctly, even
     * though its renegotiation request was refused. */
    ExpectIntEQ(wolfSSL_write(ssl_c, "hello", 5), 5);
    for (i = 0; i < 10 && ret != 5; i++)
        ret = wolfSSL_read(ssl_s, readBuf, sizeof(readBuf));
    ExpectIntEQ(ret, 5);
    ExpectIntEQ(XMEMCMP(readBuf, "hello", 5), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SECURE_RENEGOTIATION) && defined(HAVE_EXTENDED_MASTER) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
/* first and second say whether the client offers extended master secret in the
 * handshake and in the renegotiation. */
static int test_scr_ems_ex(method_provider client_method,
    method_provider server_method, int first, int second)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_ALERT_HISTORY history;
    byte data;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&history, 0, sizeof(history));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        client_method, server_method), 0);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    if (!first) {
        ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_c),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(ssl_s->options.haveEMS, first);
        /* The API is closed to an established connection. */
        ssl_c->options.disableEMS = !second;
        ssl_c->options.haveEMS = (second != 0);
    }

    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, &data, 1), -1);
    if (first && !second) {
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1),
            WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E));
        ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &history),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(history.last_tx.level, alert_fatal);
        ExpectIntEQ(history.last_tx.code, handshake_failure);
    }
    else {
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(ssl_s->options.haveEMS, second);
        }
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A renegotiation negotiates extended master secret again. It can add the
 * extension to the connection but not take it away. */
int test_scr_ems(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && defined(HAVE_EXTENDED_MASTER) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    int first;
    int second;

    for (first = 0; first <= 1; first++) {
        for (second = 0; second <= 1; second++) {
            ExpectIntEQ(test_scr_ems_ex(wolfTLSv1_2_client_method,
                wolfTLSv1_2_server_method, first, second), TEST_SUCCESS);
        #ifdef WOLFSSL_DTLS
            ExpectIntEQ(test_scr_ems_ex(wolfDTLSv1_2_client_method,
                wolfDTLSv1_2_server_method, first, second), TEST_SUCCESS);
        #endif
        }
    }
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
/* Take an extension out of the list an object sends or answers from. */
static TLSX* scr_ext_unlink(WOLFSSL* ssl, TLSX_Type type)
{
    TLSX** next = &ssl->extensions;
    TLSX* ext = TLSX_Find(ssl->extensions, type);

    while (ext != NULL && *next != ext)
        next = &(*next)->next;
    if (ext != NULL) {
        *next = ext->next;
        ext->next = NULL;
    }

    return ext;
}

/* Offer type in the handshake, and in the renegotiation only if keep is set.
 * err is what the server must refuse the renegotiation with, or 0. */
static int test_scr_offered_ext_ex(method_provider client_method,
    method_provider server_method, TLSX_Type type, int keep, int err)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_ALERT_HISTORY history;
    TLSX* dropped = NULL;
    TLSX* ext = NULL;
#ifdef HAVE_RPK
    static const char certTypes[] = {
        WOLFSSL_CERT_TYPE_RPK, WOLFSSL_CERT_TYPE_X509
    };
#endif
#ifdef HAVE_ALPN
    char* protocol = NULL;
    word16 protocolSz = 0;
#endif
#ifdef HAVE_MAX_FRAGMENT
    byte big[4096];
#endif
#ifdef WOLFSSL_SRTP
    word16 srtpProfiles = 0;
#endif
#ifdef HAVE_RPK
    RpkConfig rpkConfig;
    RpkState rpkState;
#endif
    byte data;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&history, 0, sizeof(history));
#ifdef HAVE_RPK
    XMEMSET(&rpkConfig, 0, sizeof(rpkConfig));
    XMEMSET(&rpkState, 0, sizeof(rpkState));
#endif

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        client_method, server_method), 0);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    switch ((int)type) {
    #ifdef HAVE_SESSION_TICKET
        case TLSX_SESSION_TICKET:
            ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
            break;
    #endif
    #ifdef HAVE_ALPN
        case TLSX_APPLICATION_LAYER_PROTOCOL:
            ExpectIntEQ(wolfSSL_UseALPN(ssl_c, (char*)"h2", 2,
                WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_UseALPN(ssl_s, (char*)"h2", 2,
                WOLFSSL_ALPN_FAILED_ON_MISMATCH), WOLFSSL_SUCCESS);
            break;
    #endif
    #ifdef HAVE_SNI
        case TLSX_SERVER_NAME:
            ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                "example.com", 11), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME,
                "example.com", 11), WOLFSSL_SUCCESS);
            break;
    #endif
    #ifdef HAVE_MAX_FRAGMENT
        case TLSX_MAX_FRAGMENT_LENGTH:
            ExpectIntEQ(wolfSSL_UseMaxFragment(ssl_c, WOLFSSL_MFL_2_11),
                WOLFSSL_SUCCESS);
            break;
    #endif
    #ifdef HAVE_CERTIFICATE_STATUS_REQUEST
        case TLSX_STATUS_REQUEST:
            ExpectIntEQ(wolfSSL_CTX_EnableOCSPStapling(ctx_c),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_UseOCSPStapling(ssl_c, WOLFSSL_CSR_OCSP, 0),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CTX_EnableOCSPStapling(ctx_s),
                WOLFSSL_SUCCESS);
            break;
    #endif
    #ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
        case TLSX_STATUS_REQUEST_V2:
            ExpectIntEQ(wolfSSL_CTX_EnableOCSPStapling(ctx_c),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_UseOCSPStaplingV2(ssl_c, WOLFSSL_CSR2_OCSP, 0),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CTX_EnableOCSPStapling(ctx_s),
                WOLFSSL_SUCCESS);
            break;
    #endif
    #ifdef WOLFSSL_SRTP
        case TLSX_USE_SRTP:
            ExpectIntEQ(wolfSSL_set_tlsext_use_srtp(ssl_c,
                "SRTP_AES128_CM_SHA1_80"), 0);
            ExpectIntEQ(wolfSSL_set_tlsext_use_srtp(ssl_s,
                "SRTP_AES128_CM_SHA1_80"), 0);
            break;
    #endif
    #ifdef HAVE_RPK
        case TLSX_SERVER_CERTIFICATE_TYPE:
            ExpectIntEQ(wolfSSL_set_server_cert_type(ssl_c, certTypes, 2),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_set_server_cert_type(ssl_s, certTypes + 1, 1),
                WOLFSSL_SUCCESS);
            break;
    #endif
    #ifdef WOLFSSL_DTLS_CID
        case TLSX_CONNECTION_ID:
            ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, (byte*)"client", 6),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, (byte*)"server", 6),
                WOLFSSL_SUCCESS);
            break;
    #endif
        default:
            break;
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

#ifdef HAVE_TRUNCATED_HMAC
    /* The client side does not accept the answer, so only set the server. */
    if (EXPECT_SUCCESS() && type == TLSX_TRUNCATED_HMAC) {
        ssl_s->truncated_hmac = 1;
    }
    else
#endif
    /* The server answered it the first time. */
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(ext = TLSX_Find(ssl_s->extensions, type));
        if (ext != NULL) {
            ExpectIntEQ(ext->resp, 1);
        }
        if (!keep) {
            ExpectNotNull(dropped = scr_ext_unlink(ssl_c, type));
        #ifdef WOLFSSL_SRTP
            srtpProfiles = ssl_c->dtlsSrtpProfiles;
            if (type == TLSX_USE_SRTP)
                ssl_c->dtlsSrtpProfiles = 0;
        #endif
        #ifdef HAVE_RPK
            rpkConfig = ssl_c->options.rpkConfig;
            rpkState = ssl_c->options.rpkState;
            if (type == TLSX_SERVER_CERTIFICATE_TYPE) {
                ssl_c->options.rpkConfig.preferred_ServerCertTypeCnt = 0;
                ssl_c->options.rpkState.sending_ServerCertTypeCnt = 0;
                /* Offering this one takes a raw public key on the client. */
                ssl_s->options.rpkState.sending_ClientCertTypeCnt = 1;
                ssl_s->options.rpkState.received_ClientCertTypeCnt = 1;
            }
        #endif
        }
    }

    /* wolfSSL_Rehandshake() would put the session ticket extension back. */
    ExpectIntEQ(wolfSSL_SecureResume(ssl_c),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, &data, 1), -1);
    if (err != 0) {
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), err);
        ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &history),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(history.last_tx.level, alert_fatal);
        ExpectIntEQ(history.last_tx.code, handshake_failure);
    }
    else {
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        if (EXPECT_SUCCESS()) {
            ExpectNotNull(ext = TLSX_Find(ssl_s->extensions, type));
            if (ext != NULL) {
                ExpectIntEQ(ext->resp, keep);
            }
        #ifdef HAVE_SESSION_TICKET
            if (type == TLSX_SESSION_TICKET) {
                ExpectIntEQ(ssl_s->options.createTicket, keep);
                ExpectIntEQ(ssl_s->options.useTicket, keep);
            }
        #endif
        #ifdef HAVE_ALPN
            if (type == TLSX_APPLICATION_LAYER_PROTOCOL) {
                ExpectIntEQ(ssl_s->alpn_peer_requested != NULL, keep);
                ExpectIntEQ(wolfSSL_ALPN_GetProtocol(ssl_s, &protocol,
                    &protocolSz) == WOLFSSL_SUCCESS, keep);
                ExpectIntEQ(protocolSz, keep ? 2 : 0);
            }
        #endif
        #ifdef HAVE_MAX_FRAGMENT
            if (type == TLSX_MAX_FRAGMENT_LENGTH) {
                ExpectIntEQ(ssl_c->max_fragment, keep ? 2048 : MAX_RECORD_SIZE);
                ExpectIntEQ(ssl_s->max_fragment, keep ? 2048 : MAX_RECORD_SIZE);
                XMEMSET(big, 0xA5, sizeof(big));
                ExpectIntEQ(wolfSSL_write(ssl_c, big, (int)sizeof(big)),
                    (int)sizeof(big));
                ExpectIntEQ(wolfSSL_read(ssl_s, big, (int)sizeof(big)),
                    keep ? 2048 : (int)sizeof(big));
                if (keep) {
                    ExpectIntEQ(wolfSSL_read(ssl_s, big, (int)sizeof(big)),
                        2048);
                }
                ExpectIntEQ(wolfSSL_write(ssl_s, big, (int)sizeof(big)),
                    (int)sizeof(big));
                ExpectIntEQ(wolfSSL_read(ssl_c, big, (int)sizeof(big)),
                    keep ? 2048 : (int)sizeof(big));
                if (keep) {
                    ExpectIntEQ(wolfSSL_read(ssl_c, big, (int)sizeof(big)),
                        2048);
                }
            }
        #endif
        #ifdef WOLFSSL_SRTP
            if (type == TLSX_USE_SRTP) {
                ExpectIntEQ(wolfSSL_get_selected_srtp_profile(ssl_s) != NULL,
                    keep);
                ExpectIntEQ(wolfSSL_get_selected_srtp_profile(ssl_c) != NULL,
                    keep);
            }
        #endif
        #ifdef HAVE_RPK
            if (type == TLSX_SERVER_CERTIFICATE_TYPE) {
                ExpectIntEQ(ssl_s->options.rpkState.sending_ServerCertTypeCnt,
                    keep);
                ExpectIntEQ(
                    ssl_s->options.rpkState.received_ServerCertTypeCnt != 0,
                    keep);
                ExpectIntEQ(ssl_s->options.rpkState.sending_ClientCertTypeCnt,
                    0);
                ExpectIntEQ(ssl_s->options.rpkState.received_ClientCertTypeCnt,
                    0);
                ExpectIntEQ(ssl_c->options.rpkState.received_ServerCertTypeCnt,
                    keep);
            }
        #endif
        #ifdef HAVE_CERTIFICATE_STATUS_REQUEST
            if (type == TLSX_STATUS_REQUEST) {
                ExpectIntEQ(ssl_s->status_request != 0, keep);
            }
        #endif
        #ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
            if (type == TLSX_STATUS_REQUEST_V2) {
                ExpectIntEQ(ssl_s->status_request_v2 != 0, keep);
            }
        #endif
        }
    }

    if (dropped != NULL) {
        dropped->next = ssl_c->extensions;
        ssl_c->extensions = dropped;
    }

    /* Offering it again later gets it answered again. */
    if (EXPECT_SUCCESS() && dropped != NULL && err == 0) {
    #ifdef WOLFSSL_SRTP
        ssl_c->dtlsSrtpProfiles = srtpProfiles;
    #endif
    #ifdef HAVE_RPK
        ssl_c->options.rpkConfig = rpkConfig;
        ssl_c->options.rpkState = rpkState;
    #endif
        ExpectIntEQ(wolfSSL_SecureResume(ssl_c),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_read(ssl_s, &data, 1), -1);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectNotNull(ext = TLSX_Find(ssl_s->extensions, type));
        if (ext != NULL) {
            ExpectIntEQ(ext->resp, 1);
        }
    #ifdef HAVE_SESSION_TICKET
        if (type == TLSX_SESSION_TICKET) {
            ExpectIntEQ(ssl_s->options.createTicket, 1);
            ExpectIntEQ(ssl_s->options.useTicket, 1);
        }
    #endif
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* The ServerHello of a renegotiation answers only what the new ClientHello
 * offered (RFC 5246 7.4.1.4), not what an earlier one did. */
int test_scr_offered_ext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    static const TLSX_Type types[] = {
    #ifdef HAVE_SESSION_TICKET
        TLSX_SESSION_TICKET,
    #endif
    #ifdef HAVE_ALPN
        TLSX_APPLICATION_LAYER_PROTOCOL,
    #endif
    #ifdef HAVE_SNI
        TLSX_SERVER_NAME,
    #endif
    #ifdef HAVE_MAX_FRAGMENT
        TLSX_MAX_FRAGMENT_LENGTH,
    #endif
    #ifdef HAVE_CERTIFICATE_STATUS_REQUEST
        TLSX_STATUS_REQUEST,
    #endif
    #ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
        TLSX_STATUS_REQUEST_V2,
    #endif
    #ifdef HAVE_RPK
        TLSX_SERVER_CERTIFICATE_TYPE,
    #endif
        TLSX_RENEGOTIATION_INFO
    };
    size_t i;
    int keep;

    /* The last entry only keeps the array from being empty. */
    for (i = 0; i < XELEM_CNT(types) - 1; i++) {
        for (keep = 0; keep <= 1; keep++) {
            ExpectIntEQ(test_scr_offered_ext_ex(wolfTLSv1_2_client_method,
                wolfTLSv1_2_server_method, types[i], keep, 0), TEST_SUCCESS);
        }
    }

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_SRTP)
    for (keep = 0; keep <= 1; keep++) {
        ExpectIntEQ(test_scr_offered_ext_ex(wolfDTLSv1_2_client_method,
            wolfDTLSv1_2_server_method, TLSX_USE_SRTP, keep, 0), TEST_SUCCESS);
    }
#endif

    /* The record layer cannot stop using these mid-connection. */
#ifdef HAVE_TRUNCATED_HMAC
    ExpectIntEQ(test_scr_offered_ext_ex(wolfTLSv1_2_client_method,
        wolfTLSv1_2_server_method, TLSX_TRUNCATED_HMAC, 0,
        WC_NO_ERR_TRACE(EXT_MISSING)), TEST_SUCCESS);
#endif
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID)
    ExpectIntEQ(test_scr_offered_ext_ex(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, TLSX_CONNECTION_ID, 0,
        WC_NO_ERR_TRACE(EXT_MISSING)), TEST_SUCCESS);
    ExpectIntEQ(test_scr_offered_ext_ex(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, TLSX_CONNECTION_ID, 1, 0), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SNI) && !defined(NO_WOLFSSL_SERVER) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
static int scr_sni_cb(WOLFSSL* ssl, int* ret, void* arg)
{
    (void)ssl;
    (void)ret;
    (void)arg;
    return 0;
}
#endif

/* What a server asks of the server name holds for a renegotiation too. */
int test_scr_sni(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SNI) && !defined(NO_WOLFSSL_SERVER) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    enum { SAME, ABSENT, CHANGED };
    static const char* const offers[] = { "example.com", NULL, "changed.com" };
    static const struct {
        const char* name;    /* the server's own, NULL if it has a callback */
        byte        options;
        byte        onCtx;   /* set on the context, not the connection */
        byte        offer;   /* what the first renegotiation offers */
        byte        status;  /* what the server makes of that */
        int         err;     /* or what it refuses it with */
        int         alert;
    } cases[] = {
        { "example.com", WOLFSSL_SNI_ABORT_ON_ABSENCE, 0, SAME,
          WOLFSSL_SNI_REAL_MATCH, 0, 0 },
        { "example.com", WOLFSSL_SNI_ABORT_ON_ABSENCE, 0, ABSENT, 0,
          WC_NO_ERR_TRACE(SNI_ABSENT_ERROR), handshake_failure },
        { "example.com", WOLFSSL_SNI_ABORT_ON_ABSENCE, 1, SAME,
          WOLFSSL_SNI_REAL_MATCH, 0, 0 },
        { "example.com", WOLFSSL_SNI_ABORT_ON_ABSENCE, 1, ABSENT, 0,
          WC_NO_ERR_TRACE(SNI_ABSENT_ERROR), handshake_failure },
        { "example.com", 0, 0, CHANGED, 0,
          WC_NO_ERR_TRACE(UNKNOWN_SNI_HOST_NAME_E), unrecognized_name },
        { "example.com", WOLFSSL_SNI_CONTINUE_ON_MISMATCH, 0, CHANGED,
          WOLFSSL_SNI_NO_MATCH, 0, 0 },
        { "other.com", WOLFSSL_SNI_ANSWER_ON_MISMATCH, 0, SAME,
          WOLFSSL_SNI_FAKE_MATCH, 0, 0 },
        { "other.com", WOLFSSL_SNI_ANSWER_ON_MISMATCH, 0, ABSENT,
          WOLFSSL_SNI_NO_MATCH, 0, 0 },
        { "other.com", WOLFSSL_SNI_ANSWER_ON_MISMATCH, 1, CHANGED,
          WOLFSSL_SNI_FAKE_MATCH, 0, 0 },
        { "example.com", WOLFSSL_SNI_ANSWER_ON_MISMATCH, 0, CHANGED,
          WOLFSSL_SNI_FAKE_MATCH, 0, 0 },
        { "example.com", WOLFSSL_SNI_ANSWER_ON_MISMATCH, 1, CHANGED,
          WOLFSSL_SNI_FAKE_MATCH, 0, 0 },
        { "changed.com", WOLFSSL_SNI_ANSWER_ON_MISMATCH, 0, CHANGED,
          WOLFSSL_SNI_REAL_MATCH, 0, 0 },
        { NULL, 0, 0, SAME, WOLFSSL_SNI_FORCE_KEEP, 0, 0 },
        { NULL, 0, 0, ABSENT, WOLFSSL_SNI_NO_MATCH, 0, 0 },
        { NULL, 0, 0, CHANGED, WOLFSSL_SNI_FORCE_KEEP, 0, 0 },
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL;
        WOLFSSL_CTX *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL;
        WOLFSSL *ssl_s = NULL;
        WOLFSSL_ALERT_HISTORY history;
        const char* offer = offers[cases[i].offer];
        TLSX* dropped = NULL;
        TLSX* ext = NULL;
        void* name = NULL;
        byte first = 0;
        byte data;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(&history, 0, sizeof(history));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, offers[SAME],
            11), WOLFSSL_SUCCESS);
        if (cases[i].name == NULL) {
            wolfSSL_CTX_set_servername_callback(ctx_s, scr_sni_cb);
        }
        else if (cases[i].onCtx) {
            ExpectIntEQ(wolfSSL_CTX_UseSNI(ctx_s, WOLFSSL_SNI_HOST_NAME,
                cases[i].name, (word16)XSTRLEN(cases[i].name)),
                WOLFSSL_SUCCESS);
            wolfSSL_CTX_SNI_SetOptions(ctx_s, WOLFSSL_SNI_HOST_NAME,
                cases[i].options);
        }
        else {
            ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME,
                cases[i].name, (word16)XSTRLEN(cases[i].name)),
                WOLFSSL_SUCCESS);
            wolfSSL_SNI_SetOptions(ssl_s, WOLFSSL_SNI_HOST_NAME,
                cases[i].options);
        }
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntNE(first = wolfSSL_SNI_Status(ssl_s, WOLFSSL_SNI_HOST_NAME),
            WOLFSSL_SNI_NO_MATCH);

        if (EXPECT_SUCCESS() && cases[i].offer == ABSENT) {
            ExpectNotNull(dropped = scr_ext_unlink(ssl_c, TLSX_SERVER_NAME));
        }
        else {
            ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, offer,
                11), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_Rehandshake(ssl_c),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_read(ssl_s, &data, 1), -1);
        if (cases[i].err != 0) {
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), cases[i].err);
            ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &history),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(history.last_tx.level, alert_fatal);
            ExpectIntEQ(history.last_tx.code, cases[i].alert);
        }
        else {
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_SNI_Status(ssl_s, WOLFSSL_SNI_HOST_NAME),
                cases[i].status);
            ExpectIntEQ(wolfSSL_SNI_GetRequest(ssl_s, WOLFSSL_SNI_HOST_NAME,
                &name), cases[i].status != WOLFSSL_SNI_NO_MATCH ? 11 : 0);
            if (cases[i].status != WOLFSSL_SNI_NO_MATCH && name != NULL) {
                ExpectStrEQ((char*)name, offer);
            }
            if (EXPECT_SUCCESS()) {
                ExpectNotNull(ext = TLSX_Find(ssl_s->extensions,
                    TLSX_SERVER_NAME));
                if (ext != NULL) {
                    ExpectIntEQ(ext->resp,
                        cases[i].status == WOLFSSL_SNI_REAL_MATCH ||
                        cases[i].status == WOLFSSL_SNI_FAKE_MATCH);
                }
            }
        }

        if (dropped != NULL) {
            dropped->next = ssl_c->extensions;
            ssl_c->extensions = dropped;
        }
        /* The first name gets the result it had at first. */
        if (cases[i].err == 0) {
            ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME,
                offers[SAME], 11), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_Rehandshake(ssl_c),
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
            ExpectIntEQ(wolfSSL_read(ssl_s, &data, 1), -1);
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_SNI_GetRequest(ssl_s, WOLFSSL_SNI_HOST_NAME,
                &name), 11);
            ExpectIntEQ(wolfSSL_SNI_Status(ssl_s, WOLFSSL_SNI_HOST_NAME),
                first);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* A connection that uses Encrypt-Then-MAC cannot renegotiate it away, whichever
 * side stops using it (RFC 7366 3.1). */
int test_scr_encrypt_then_mac(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_ENCRYPT_THEN_MAC) && !defined(WOLFSSL_AEAD_ONLY) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    enum { SCR_KEEP, SCR_CLIENT_DROPS, SCR_SERVER_DROPS, SCR_NEVER,
    #ifdef BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
           SCR_AFTER_AEAD,
    #endif
           SCR_NUM };
    static const struct {
        method_provider client_method;
        method_provider server_method;
    } methods[] = {
        { wolfTLSv1_2_client_method, wolfTLSv1_2_server_method },
    #ifdef WOLFSSL_DTLS
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method },
    #endif
    };
    size_t run;

    for (run = 0; run < XELEM_CNT(methods) * SCR_NUM && EXPECT_SUCCESS();
            run++) {
        int i = (int)(run % SCR_NUM);
        size_t m = run / SCR_NUM;
        int used = (i != SCR_NEVER);
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL;
        WOLFSSL_CTX *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL;
        WOLFSSL *ssl_s = NULL;
        WOLFSSL* refuses = NULL;
        WOLFSSL_ALERT_HISTORY history;
        TLSX* dropped = NULL;
        byte data;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(&history, 0, sizeof(history));
        test_ctx.c_ciphers = test_ctx.s_ciphers = "ECDHE-RSA-AES128-SHA256";
    #ifdef BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        if (i == SCR_AFTER_AEAD) {
            used = 0;
            test_ctx.c_ciphers = "ECDHE-RSA-AES128-GCM-SHA256";
            test_ctx.s_ciphers =
                "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA256";
        }
    #endif

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, methods[m].client_method, methods[m].server_method), 0);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
        if (i == SCR_NEVER) {
            ExpectIntEQ(wolfSSL_AllowEncryptThenMac(ssl_s, 0),
                WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(ssl_c->options.startedETMWrite, used);
            ExpectIntEQ(ssl_s->options.startedETMWrite, used);
        }

    #ifdef BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        if (i == SCR_AFTER_AEAD && EXPECT_SUCCESS()) {
            /* Stand in for having used a block cipher before this one. */
            ssl_c->options.usedEncThenMac = 1;
            ssl_s->options.usedEncThenMac = 1;
            /* Renegotiating the AEAD cipher does not forget that. */
            ExpectIntEQ(wolfSSL_Rehandshake(ssl_c),
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
            ExpectIntEQ(wolfSSL_read(ssl_s, &data, 1), -1);
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(ssl_c->options.usedEncThenMac, 1);
            ExpectIntEQ(ssl_s->options.usedEncThenMac, 1);
            /* A renegotiation offers and accepts the suite in use. */
            ssl_c->options.cipherSuite = TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256;
            ssl_s->options.cipherSuite = TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256;
            i = SCR_CLIENT_DROPS;
        }
    #endif
        if (i == SCR_CLIENT_DROPS) {
            refuses = ssl_s;
            ExpectIntEQ(wolfSSL_AllowEncryptThenMac(ssl_c, 0),
                WOLFSSL_SUCCESS);
            if (EXPECT_SUCCESS()) {
                ExpectNotNull(dropped = scr_ext_unlink(ssl_c,
                    TLSX_ENCRYPT_THEN_MAC));
            }
        }
        else if (i == SCR_SERVER_DROPS) {
            refuses = ssl_c;
            ExpectIntEQ(wolfSSL_AllowEncryptThenMac(ssl_s, 0),
                WOLFSSL_SUCCESS);
            /* Stand in for a server that does not keep to the rule. */
            if (EXPECT_SUCCESS())
                ssl_s->options.usedEncThenMac = 0;
        }

        ExpectIntEQ(wolfSSL_Rehandshake(ssl_c),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_read(ssl_s, &data, 1), -1);
        if (i != SCR_CLIENT_DROPS) {
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        }
        if (refuses != NULL) {
            if (i == SCR_SERVER_DROPS) {
                ExpectIntEQ(wolfSSL_Rehandshake(ssl_c),
                    WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
            }
            ExpectIntEQ(wolfSSL_get_error(refuses, -1),
                WC_NO_ERR_TRACE(EXT_MISSING));
            ExpectIntEQ(wolfSSL_get_alert_history(refuses, &history),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(history.last_tx.level, alert_fatal);
            ExpectIntEQ(history.last_tx.code, handshake_failure);
        }
        else {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            if (EXPECT_SUCCESS()) {
                ExpectIntEQ(ssl_c->options.startedETMWrite, used);
                ExpectIntEQ(ssl_s->options.startedETMWrite, used);
            }
        }

        if (dropped != NULL) {
            dropped->next = ssl_c->extensions;
            ssl_c->extensions = dropped;
        }
        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* The server keeps one status_request_v2 selection, however often the
 * connection renegotiates. */
int test_scr_status_request_v2(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    TLSX* ext = NULL;
    CertificateStatusRequestItemV2* item;
    byte data;
    int count;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_EnableOCSPStapling(ctx_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_EnableOCSPStapling(ctx_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseOCSPStaplingV2(ssl_c, WOLFSSL_CSR2_OCSP, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    for (i = 0; i < 4 && EXPECT_SUCCESS(); i++) {
        ext = NULL;
        if (i > 0) {
            ExpectIntEQ(wolfSSL_Rehandshake(ssl_c),
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
            ExpectIntEQ(wolfSSL_read(ssl_s, &data, 1), -1);
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }
        if (EXPECT_SUCCESS()) {
            ExpectNotNull(ext = TLSX_Find(ssl_s->extensions,
                TLSX_STATUS_REQUEST_V2));
        }
        count = 0;
        if (ext != NULL) {
            for (item = (CertificateStatusRequestItemV2*)ext->data;
                    item != NULL; item = item->next) {
                count++;
            }
            ExpectIntEQ(ext->resp, 1);
        }
        ExpectIntEQ(count, 1);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A client that advertises renegotiation_info only for the RFC 5746 initial
 * handshake check (the default, with no wolfSSL_UseSecureRenegotiation() opt-in)
 * must still refuse a server-initiated renegotiation rather than perform one,
 * even without WOLFSSL_OP_NO_RENEGOTIATION. */
int test_helloRequest_advertise_only_refused(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_ALERT_HISTORY history;
    byte readBuf[16];
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&history, 0, sizeof(history));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "ECDHE-RSA-AES128-GCM-SHA256";

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfTLSv1_2_client_method,
            wolfTLSv1_2_server_method), 0);
    /* Server opts into secure renegotiation so it can send a HelloRequest. The
     * client does NOT opt in: it only advertises renegotiation_info by default
     * for the RFC 5746 check. */
    ExpectIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The client negotiated renegotiation_info (the RFC 5746 check passed) but
     * must not be willing to renegotiate on the server's request. */
    ExpectIntNE(0, (int)wolfSSL_SSL_get_secure_renegotiation_support(ssl_c));

    /* advertiseOnly clients do not retain handshake resources for a
     * renegotiation that will never happen. Unless the build deliberately
     * keeps the arrays for another reason (saveArrays, e.g. keying material),
     * the master secret and arrays are released after the handshake. */
    if (ssl_c != NULL && ssl_c->options.saveArrays == 0) {
        ExpectNull(ssl_c->arrays);
    }

    /* Server asks the client to renegotiate, then waits for a ClientHello. */
    ExpectIntLT(wolfSSL_Rehandshake(ssl_s), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* Client processes the HelloRequest and refuses without renegotiating. */
    ExpectIntLT(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* The refusal was a warning-level no_renegotiation alert. */
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &history), WOLFSSL_SUCCESS);
    ExpectIntEQ(history.last_tx.level, alert_warning);
    ExpectIntEQ(history.last_tx.code, no_renegotiation);

    /* The connection is still active and passes data. */
    ExpectIntEQ(wolfSSL_write(ssl_c, "hello", 5), 5);
    for (i = 0; i < 10 && ret != 5; i++)
        ret = wolfSSL_read(ssl_s, readBuf, sizeof(readBuf));
    ExpectIntEQ(ret, 5);
    ExpectIntEQ(XMEMCMP(readBuf, "hello", 5), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* F-2126: DoTls13ClientHello must reject a second ClientHello whose
 * cipher suite does not match the server's HelloRetryRequest. The
 * client offers two suites in CH1 and only a different one in CH2. */
int test_tls13_hrr_cipher_suite_mismatch(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
        defined(BUILD_TLS_AES_128_GCM_SHA256) && \
        defined(BUILD_TLS_AES_256_GCM_SHA384)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    /* Both suites supported on both ends; server prefers the first
     * offered suite, which will be the one committed in the HRR. */
    test_ctx.c_ciphers = test_ctx.s_ciphers =
            "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384";

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    /* Force HRR by withholding key_share entries in CH1. */
    ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);

    /* CH1 / HRR */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, 0), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, 0), WOLFSSL_ERROR_WANT_READ);

    /* Restrict the client to a different suite than the one the
     * server committed to in the HRR, so CH2 offers only that. */
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "TLS13-AES256-GCM-SHA384"),
            WOLFSSL_SUCCESS);

    if (EXPECT_SUCCESS()) {
        /* CH2 */
        (void)wolfSSL_connect(ssl_c);
        (void)wolfSSL_accept(ssl_s);
        (void)wolfSSL_connect(ssl_c);
        /* The cipher-suite mismatch is caught server-side; the server's
         * alert reaches the client, so either peer can surface it. */
        ret = wolfSSL_get_error(ssl_s, 0);
        if (ret != WC_NO_ERR_TRACE(INVALID_PARAMETER))
            ret = wolfSSL_get_error(ssl_c, 0);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(INVALID_PARAMETER));
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


/* F-1824: DoClientTicketCheck must reject a PSK whose obfuscated age
 * falls outside the [-1000, MAX_TICKET_AGE_DIFF*1000+1000] ms window. */
int test_tls13_ticket_age_out_of_window(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET) && \
        defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
        !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION *session = NULL;
    byte tmp;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Pump post-handshake reads so the NewSessionTicket reaches the
     * client. */
    (void)wolfSSL_read(ssl_c, &tmp, sizeof(tmp));
    (void)wolfSSL_read(ssl_s, &tmp, sizeof(tmp));
    (void)wolfSSL_read(ssl_c, &tmp, sizeof(tmp));

    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    /* The test only exercises the age window check if the client actually
     * received a NewSessionTicket and the session carries ticket material. */
    ExpectIntGT(session->ticketLen, 0);

    /* Flip the high bit to push the unobfuscated age out of window. */
    if (session != NULL)
        session->ticketAdd ^= 0x80000000U;

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);

    /* PSK rejected, full handshake must still succeed. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_DisableExtendedMasterSecret(void)
{
    EXPECT_DECLS;
#if defined(HAVE_EXTENDED_MASTER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS)
    WOLFSSL_CTX *ctx = NULL;
    WOLFSSL     *ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* error cases */
    ExpectIntNE(WOLFSSL_SUCCESS, wolfSSL_CTX_DisableExtendedMasterSecret(NULL));
    ExpectIntNE(WOLFSSL_SUCCESS, wolfSSL_DisableExtendedMasterSecret(NULL));

    /* success cases */
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_CTX_DisableExtendedMasterSecret(ctx));
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_DisableExtendedMasterSecret(ssl));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_RequireExtendedMasterSecret(void)
{
    EXPECT_DECLS;
#if defined(HAVE_EXTENDED_MASTER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx = NULL;
    WOLFSSL     *ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* error cases */
    ExpectIntNE(WOLFSSL_SUCCESS,
            wolfSSL_CTX_RequireExtendedMasterSecret(NULL));
    ExpectIntNE(WOLFSSL_SUCCESS, wolfSSL_RequireExtendedMasterSecret(NULL));
    ExpectIntNE(WOLFSSL_SUCCESS, wolfSSL_CTX_EnableExtendedMasterSecret(NULL));
    ExpectIntNE(WOLFSSL_SUCCESS, wolfSSL_EnableExtendedMasterSecret(NULL));

    /* Disable first so require has to restore state. */
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_CTX_DisableExtendedMasterSecret(ctx));
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_DisableExtendedMasterSecret(ssl));
    ExpectIntEQ(ctx->haveEMS, 0);
    ExpectIntEQ(ssl->options.haveEMS, 0);
    ExpectIntEQ(ctx->disableEMS, 1);
    ExpectIntEQ(ssl->options.disableEMS, 1);

    /* Require clears the disable and re-enables client advertising. */
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_CTX_RequireExtendedMasterSecret(ctx));
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_RequireExtendedMasterSecret(ssl));
    ExpectIntEQ(ctx->haveEMS, 1);
    ExpectIntEQ(ssl->options.haveEMS, 1);
    ExpectIntEQ(ctx->disableEMS, 0);
    ExpectIntEQ(ssl->options.disableEMS, 0);
    ExpectIntEQ(ctx->requireEMS, 1);
    ExpectIntEQ(ssl->options.requireEMS, 1);

    /* Enable clears the requirement, keeps EMS on. */
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_CTX_EnableExtendedMasterSecret(ctx));
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_EnableExtendedMasterSecret(ssl));
    ExpectIntEQ(ctx->requireEMS, 0);
    ExpectIntEQ(ssl->options.requireEMS, 0);
    ExpectIntEQ(ctx->haveEMS, 1);
    ExpectIntEQ(ssl->options.haveEMS, 1);

    /* Enable also undoes a disable. */
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_DisableExtendedMasterSecret(ssl));
    ExpectIntEQ(ssl->options.disableEMS, 1);
    ExpectIntEQ(ssl->options.haveEMS, 0);
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_EnableExtendedMasterSecret(ssl));
    ExpectIntEQ(ssl->options.disableEMS, 0);
    ExpectIntEQ(ssl->options.requireEMS, 0);
    ExpectIntEQ(ssl->options.haveEMS, 1);

    /* Disabling EMS clears the requirement (mutually exclusive). */
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_RequireExtendedMasterSecret(ssl));
    ExpectIntEQ(ssl->options.requireEMS, 1);
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_DisableExtendedMasterSecret(ssl));
    ExpectIntEQ(ssl->options.requireEMS, 0);
    ExpectIntEQ(ssl->options.disableEMS, 1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}


#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_CA_NAMES) && !defined(NO_BIO) && \
    !defined(NO_CERTS) && !defined(NO_TLS) && (defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_EXTRA_X509_SMALL)) && (defined(OPENSSL_ALL) || \
    defined(WOLFSSL_NGINX) || defined(HAVE_LIGHTY)) && \
    (defined(WOLFSSL_TLS13) || !defined(WOLFSSL_NO_TLS12)) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
struct client_cb_arg {
    WOLF_STACK_OF(X509_NAME) *names1;
    WOLF_STACK_OF(X509_NAME) *names2;
};

static int certificate_authorities_client_cb(WOLFSSL *ssl, void *_arg) {
    struct client_cb_arg *arg = (struct client_cb_arg *)_arg;
    arg->names1 = wolfSSL_get_client_CA_list(ssl);
    arg->names2 = wolfSSL_get0_peer_CA_list(ssl);

    if (!wolfSSL_use_certificate_file(ssl, cliCertFile, SSL_FILETYPE_PEM))
        return 0;
    if (!wolfSSL_use_PrivateKey_file(ssl, cliKeyFile, SSL_FILETYPE_PEM))
        return 0;
    return 1;
}
#endif

int test_certificate_authorities_certificate_request(void) {
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_CA_NAMES) && !defined(NO_BIO) && \
    !defined(NO_CERTS) && !defined(NO_TLS) && (defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_EXTRA_X509_SMALL)) && (defined(OPENSSL_ALL) || \
    defined(WOLFSSL_NGINX) || defined(HAVE_LIGHTY)) && \
    (defined(WOLFSSL_TLS13) || !defined(WOLFSSL_NO_TLS12)) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_params {
        method_provider client_meth;
        method_provider server_meth;
        int             doUdp;
    } params[] = {
#ifdef WOLFSSL_TLS13
        /* TLS 1.3 uses certificate_authorities extension */
        {wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 0},
#endif
#if !defined(WOLFSSL_NO_TLS12) && (defined(OPENSSL_ALL) || \
            defined(WOLFSSL_NGINX) || defined(HAVE_LIGHTY))
        /* TLS 1.2 directly embeds CA names in CertificateRequest */
        {wolfTLSv1_2_client_method, wolfTLSv1_2_server_method, 0},
#endif
#ifdef WOLFSSL_DTLS13
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 1},
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
            (defined(OPENSSL_ALL) || defined(WOLFSSL_NGINX) || \
             defined(HAVE_LIGHTY))
        {wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method, 1},
#endif
    };
    size_t i;

    for (i = 0; i < sizeof(params) / sizeof(*params); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_srv = NULL;
        WOLFSSL *ssl_srv = NULL;
        WOLFSSL_CTX *ctx_cli = NULL;
        WOLFSSL *ssl_cli = NULL;
        WOLF_STACK_OF(X509_NAME) *names1 = NULL, *names2 = NULL;
        X509_NAME *name = NULL;
        struct client_cb_arg cb_arg = { NULL, NULL };
        const char *expected_names[] = {
            "/C=US/ST=Montana/L=Bozeman/O=wolfSSL_2048/OU=Programming-2048"
                "/CN=www.wolfssl.com/emailAddress=facts@wolfssl.com",
            "/C=US/ST=Montana/L=Bozeman/O=Sawtooth/OU=Consulting"
                "/CN=www.wolfssl.com/emailAddress=facts@wolfssl.com"
        };

        if (EXPECT_FAIL())
            break;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(0, test_memio_setup(&test_ctx, &ctx_cli, &ctx_srv,
                    &ssl_cli, NULL, params[i].client_meth,
                    params[i].server_meth));

        wolfSSL_CTX_set_verify(ctx_srv,
                SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        ExpectIntEQ(WOLFSSL_SUCCESS,
                wolfSSL_CTX_load_verify_locations(ctx_srv, cliCertFile, NULL));

        ExpectNotNull(ssl_srv = wolfSSL_new(ctx_srv));
        wolfSSL_SetIOReadCtx(ssl_srv, &test_ctx);
        wolfSSL_SetIOWriteCtx(ssl_srv, &test_ctx);

        names1 = wolfSSL_load_client_CA_file(cliCertFile);
        ExpectNotNull(names1);
        names2 = wolfSSL_load_client_CA_file(caCertFile);
        ExpectNotNull(names2);
        ExpectNotNull(name = wolfSSL_sk_X509_NAME_value(names2, 0));
        ExpectIntEQ(2, wolfSSL_sk_X509_NAME_push(names1, name));
        if (EXPECT_FAIL()) {
            wolfSSL_X509_NAME_free(name);
            name = NULL;
        }
        wolfSSL_sk_X509_NAME_free(names2);
        names2 = wolfSSL_load_client_CA_file(caCertFile);
        ExpectNotNull(names2);

        /* Check that client_CA_list and CA_list are separate internally */
        wolfSSL_CTX_set_client_CA_list(ctx_srv, names1);
        wolfSSL_CTX_set0_CA_list(ctx_srv, names2);
        ExpectNotNull(names1 = wolfSSL_CTX_get_client_CA_list(ctx_srv));
        ExpectNotNull(names2 = wolfSSL_CTX_get0_CA_list(ctx_srv));
        ExpectIntEQ(2, wolfSSL_sk_X509_NAME_num(names1));
        ExpectIntEQ(1, wolfSSL_sk_X509_NAME_num(names2));

        /* Check that get_client_CA_list and get0_CA_list on ssl return same as
         * ctx when not set */
        ExpectNotNull(names1 = wolfSSL_get_client_CA_list(ssl_srv));
        ExpectNotNull(names2 = wolfSSL_get0_CA_list(ssl_srv));
        ExpectIntEQ(2, wolfSSL_sk_X509_NAME_num(names1));
        ExpectIntEQ(1, wolfSSL_sk_X509_NAME_num(names2));

        /* Same checks as before, but on ssl rather than ctx */
        names1 = wolfSSL_load_client_CA_file(cliCertFile);
        ExpectNotNull(names1);
        names2 = wolfSSL_load_client_CA_file(caCertFile);
        ExpectNotNull(names2);
        ExpectNotNull(name = wolfSSL_sk_X509_NAME_value(names2, 0));
        ExpectIntEQ(2, wolfSSL_sk_X509_NAME_push(names1, name));
        if (EXPECT_FAIL()) {
            wolfSSL_X509_NAME_free(name);
            name = NULL;
        }
        wolfSSL_sk_X509_NAME_free(names2);
        names2 = wolfSSL_load_client_CA_file(caCertFile);
        ExpectNotNull(names2);

        wolfSSL_set_client_CA_list(ssl_srv, names1);
        wolfSSL_set0_CA_list(ssl_srv, names2);
        ExpectNotNull(names1 = wolfSSL_get_client_CA_list(ssl_srv));
        ExpectNotNull(names2 = wolfSSL_get0_CA_list(ssl_srv));
        ExpectIntEQ(2, wolfSSL_sk_X509_NAME_num(names1));
        ExpectIntEQ(1, wolfSSL_sk_X509_NAME_num(names2));

#if !defined(NO_DH)
        SetDH(ssl_srv);
#endif

        /* Certs will be loaded in callback */
        wolfSSL_CTX_set_cert_cb(ctx_cli,
                certificate_authorities_client_cb, &cb_arg);

        ExpectIntEQ(0, test_memio_do_handshake(ssl_cli, ssl_srv, 10, NULL));

        ExpectNotNull(cb_arg.names1);
        ExpectNotNull(cb_arg.names2);
        ExpectIntEQ(2, wolfSSL_sk_X509_NAME_num(cb_arg.names1));
        ExpectIntEQ(2, wolfSSL_sk_X509_NAME_num(cb_arg.names2));

        if (EXPECT_SUCCESS()) {
            ExpectStrEQ(wolfSSL_sk_X509_NAME_value(cb_arg.names1, 0)->name,
                    expected_names[0]);
            ExpectStrEQ(wolfSSL_sk_X509_NAME_value(cb_arg.names1, 1)->name,
                    expected_names[1]);
        }

        wolfSSL_shutdown(ssl_cli);
        wolfSSL_free(ssl_cli);
        wolfSSL_CTX_free(ctx_cli);
        wolfSSL_free(ssl_srv);
        wolfSSL_CTX_free(ctx_srv);
    }
#endif
    return EXPECT_RESULT();
}


#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_CA_NAMES) && !defined(NO_BIO) && \
    !defined(NO_CERTS) && (defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_EXTRA_X509_SMALL)) && (defined(OPENSSL_ALL) || \
    defined(WOLFSSL_NGINX) || defined(HAVE_LIGHTY)) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
static int certificate_authorities_server_cb(WOLFSSL *ssl, void *_arg) {
    WOLF_STACK_OF(X509_NAME) **names_out = (WOLF_STACK_OF(X509_NAME) **)_arg;
    WOLF_STACK_OF(X509_NAME) *names = wolfSSL_get0_peer_CA_list(ssl);
    *names_out = names;
    if (!wolfSSL_use_certificate_file(ssl, svrCertFile, SSL_FILETYPE_PEM))
        return 0;
    if (!wolfSSL_use_PrivateKey_file(ssl, svrKeyFile, SSL_FILETYPE_PEM))
        return 0;
    return 1;
}
#endif

#if defined(HAVE_TRUSTED_CA) && !defined(NO_SHA) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12)
/* Walk the TLSX list to find an extension by type. Avoids calling the
 * WOLFSSL_LOCAL TLSX_Find which is not available in shared library builds. */
static TLSX* test_TLSX_find_ext(TLSX* list, TLSX_Type type)
{
    while (list) {
        if (list->type == type)
            return list;
        list = list->next;
    }
    return NULL;
}
#endif

int test_TLSX_TCA_Find(void)
{
    EXPECT_DECLS;
#if defined(HAVE_TRUSTED_CA) && !defined(NO_SHA) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12)
    /* Two different 20-byte SHA1 ids */
    byte id_A[WC_SHA_DIGEST_SIZE];
    byte id_B[WC_SHA_DIGEST_SIZE];
    TLSX* ext;

    XMEMSET(id_A, 0xAA, sizeof(id_A));
    XMEMSET(id_B, 0xBB, sizeof(id_B));

    /* Test 1: Exact match - same type and same id should match */
    {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

        /* Server has KEY_SHA1 with id_A */
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl_s, WOLFSSL_TRUSTED_CA_KEY_SHA1,
            id_A, sizeof(id_A)), WOLFSSL_SUCCESS);
        /* Client sends KEY_SHA1 with id_A (same) */
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl_c, WOLFSSL_TRUSTED_CA_KEY_SHA1,
            id_A, sizeof(id_A)), WOLFSSL_SUCCESS);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        /* Server should have found a match and responded */
        ext = test_TLSX_find_ext(ssl_c ? ssl_c->extensions : NULL,
            TLSX_TRUSTED_CA_KEYS);
        ExpectNotNull(ext);
        if (EXPECT_SUCCESS())
            ExpectIntEQ(ext->resp, 1);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }

    /* Test 2: Same type, different id - should NOT match.
     * This is the key test that exposes the logic bug in TLSX_TCA_Find
     * where matching on type alone (without checking id content) causes
     * a false positive. */
    {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

        /* Server has KEY_SHA1 with id_A */
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl_s, WOLFSSL_TRUSTED_CA_KEY_SHA1,
            id_A, sizeof(id_A)), WOLFSSL_SUCCESS);
        /* Client sends KEY_SHA1 with id_B (different!) */
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl_c, WOLFSSL_TRUSTED_CA_KEY_SHA1,
            id_B, sizeof(id_B)), WOLFSSL_SUCCESS);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        /* Server should NOT have found a match - ids differ */
        ext = test_TLSX_find_ext(ssl_c ? ssl_c->extensions : NULL,
            TLSX_TRUSTED_CA_KEYS);
        ExpectNotNull(ext);
        if (EXPECT_SUCCESS())
            ExpectIntEQ(ext->resp, 0);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }

    /* Test 3: PRE_AGREED should match any server entry */
    {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

        /* Server has KEY_SHA1 with id_A */
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl_s, WOLFSSL_TRUSTED_CA_KEY_SHA1,
            id_A, sizeof(id_A)), WOLFSSL_SUCCESS);
        /* Client sends PRE_AGREED (no id needed) */
        ExpectIntEQ(wolfSSL_UseTrustedCA(ssl_c, WOLFSSL_TRUSTED_CA_PRE_AGREED,
            NULL, 0), WOLFSSL_SUCCESS);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        /* Server should have matched (PRE_AGREED matches anything) */
        ext = test_TLSX_find_ext(ssl_c ? ssl_c->extensions : NULL,
            TLSX_TRUSTED_CA_KEYS);
        ExpectNotNull(ext);
        if (EXPECT_SUCCESS())
            ExpectIntEQ(ext->resp, 1);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

int test_certificate_authorities_client_hello(void) {
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_CA_NAMES) && !defined(NO_BIO) && \
    !defined(NO_CERTS) && (defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_EXTRA_X509_SMALL)) && (defined(OPENSSL_ALL) || \
    defined(WOLFSSL_NGINX) || defined(HAVE_LIGHTY)) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)

    struct test_params {
        method_provider client_meth;
        method_provider server_meth;
        int             doUdp;
    } params[] = {
    /* TLS >= 1.3 only */
#ifdef WOLFSSL_TLS13
        {wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 0},
#endif
#ifdef WOLFSSL_DTLS13
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 1},
#endif
    };
    size_t i;

    for (i = 0; i < sizeof(params) / sizeof(*params); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_srv = NULL;
        WOLFSSL *ssl_srv = NULL;
        WOLFSSL_CTX *ctx_cli = NULL;
        WOLFSSL *ssl_cli = NULL;
        WOLF_STACK_OF(X509_NAME) *cb_arg = NULL;
        WOLF_STACK_OF(X509_NAME) *names1 = NULL, *names2 = NULL;
        X509_NAME *name = NULL;
        const char *expected_names[] = {
            "/C=US/ST=Montana/L=Bozeman/O=Sawtooth/OU=Consulting"
                "/CN=www.wolfssl.com/emailAddress=facts@wolfssl.com",
            "/C=US/ST=Montana/L=Bozeman/O=wolfSSL_2048/OU=Programming-2048"
                "/CN=www.wolfssl.com/emailAddress=facts@wolfssl.com"
        };

        if (EXPECT_FAIL())
            break;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(0, test_memio_setup(&test_ctx, &ctx_cli, &ctx_srv,
                    &ssl_cli, &ssl_srv, params[i].client_meth,
                    params[i].server_meth));

        wolfSSL_CTX_set_cert_cb(ctx_srv, certificate_authorities_server_cb,
                &cb_arg);

        names1 = wolfSSL_load_client_CA_file(caCertFile);
        ExpectNotNull(names1);
        names2 = wolfSSL_load_client_CA_file(cliCertFile);
        ExpectNotNull(names2);
        ExpectNotNull(name = wolfSSL_sk_X509_NAME_value(names2, 0));
        ExpectIntEQ(2, wolfSSL_sk_X509_NAME_push(names1, name));
        if (EXPECT_FAIL()) {
            wolfSSL_X509_NAME_free(name);
            name = NULL;
        }
        wolfSSL_sk_X509_NAME_free(names2);
        names2 = wolfSSL_load_client_CA_file(cliCertFile);
        ExpectNotNull(names2);

        /* verify that set0_CA_list takes precedence */
        wolfSSL_set0_CA_list(ssl_cli, names1);
        wolfSSL_CTX_set0_CA_list(ctx_cli, names2);

        ExpectIntEQ(0, test_memio_do_handshake(ssl_cli, ssl_srv, 10, NULL));

        ExpectIntEQ(wolfSSL_sk_X509_NAME_num(cb_arg), 2);

        if (EXPECT_SUCCESS()) {
            ExpectStrEQ(wolfSSL_sk_X509_NAME_value(cb_arg, 0)->name,
                    expected_names[0]);
            ExpectStrEQ(wolfSSL_sk_X509_NAME_value(cb_arg, 1)->name,
                    expected_names[1]);
        }

        wolfSSL_shutdown(ssl_cli);
        wolfSSL_free(ssl_cli);
        wolfSSL_CTX_free(ctx_cli);
        wolfSSL_free(ssl_srv);
        wolfSSL_CTX_free(ctx_srv);
    }
#endif
    return EXPECT_RESULT();
}

/* Same rule as above, but for the CertificateRequest a server sends. This
 * used to let the handshake succeed and leave the client holding a
 * present-but-empty CA name list. */
int test_certificate_authorities_empty_cert_request(void) {
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_CA_NAMES) && !defined(NO_BIO) && \
    !defined(NO_CERTS) && !defined(NO_TLS) && (defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_EXTRA_X509_SMALL)) && (defined(OPENSSL_ALL) || \
    defined(WOLFSSL_NGINX) || defined(HAVE_LIGHTY)) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_srv = NULL, *ctx_cli = NULL;
    WOLFSSL *ssl_srv = NULL, *ssl_cli = NULL;
    WOLF_STACK_OF(X509_NAME) *empty = NULL;
    struct client_cb_arg cb_arg = { NULL, NULL };

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(0, test_memio_setup(&test_ctx, &ctx_cli, &ctx_srv,
                &ssl_cli, NULL, wolfTLSv1_3_client_method,
                wolfTLSv1_3_server_method));

    /* Ask the client for a certificate so the server sends a
     * CertificateRequest. */
    wolfSSL_CTX_set_verify(ctx_srv,
            SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(WOLFSSL_SUCCESS,
            wolfSSL_CTX_load_verify_locations(ctx_srv, cliCertFile, NULL));

    ExpectNotNull(ssl_srv = wolfSSL_new(ctx_srv));
    wolfSSL_SetIOReadCtx(ssl_srv, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_srv, &test_ctx);
#if !defined(NO_DH)
    SetDH(ssl_srv);
#endif

    /* ssl_srv takes ownership of the empty stack. */
    ExpectNotNull(empty = wolfSSL_sk_X509_NAME_new(NULL));
    wolfSSL_set0_CA_list(ssl_srv, empty);

    wolfSSL_CTX_set_cert_cb(ctx_cli, certificate_authorities_client_cb,
            &cb_arg);

    ExpectIntEQ(0, test_memio_do_handshake(ssl_cli, ssl_srv, 10, NULL));

    /* NULL means the server sent no extension. Before the fix this was a
     * present-but-empty list. */
    ExpectNull(cb_arg.names2);

    wolfSSL_free(ssl_cli);
    wolfSSL_CTX_free(ctx_cli);
    wolfSSL_free(ssl_srv);
    wolfSSL_CTX_free(ctx_srv);
#endif
    return EXPECT_RESULT();
}

/* A certificate_authorities list shorter than 3 bytes must be rejected on
 * receive. wolfssl_local_TLSX_Parse only size-checks ClientHello and
 * ServerHello, so a CertificateRequest used to slip an empty list through. */
int test_certificate_authorities_short_parse(void) {
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CA_NAMES) && defined(OPENSSL_EXTRA) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    Suites suites;
    /* type = 0x002f, size = 2, authorities list length = 0 */
    const byte emptyList[] = { 0x00, 0x2f, 0x00, 0x02, 0x00, 0x00 };

    XMEMSET(&suites, 0, sizeof(suites));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, emptyList,
                                         (word16)sizeof(emptyList),
                                         certificate_request, &suites),
                WC_NO_ERR_TRACE(BUFFER_ERROR));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* An empty CA list must send no certificate_authorities extension at all.
 * RFC 8446 section 4.2.4 requires at least one authority, so a present-but-empty
 * extension is malformed; a strict peer would reject it with decode_error. Both
 * peers here are wolfSSL, which accepts the empty extension and completes the
 * handshake, so rather than a handshake failure this verifies the send-side fix:
 * with an empty CA list the client sends no extension, so the server's callback
 * sees none (cb_arg stays NULL). */
int test_certificate_authorities_empty_client_hello(void) {
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_CA_NAMES) && !defined(NO_BIO) && \
    !defined(NO_CERTS) && (defined(OPENSSL_EXTRA) || \
    defined(OPENSSL_EXTRA_X509_SMALL)) && (defined(OPENSSL_ALL) || \
    defined(WOLFSSL_NGINX) || defined(HAVE_LIGHTY)) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)

    struct test_params {
        method_provider client_meth;
        method_provider server_meth;
        int             doUdp;
    } params[] = {
    /* TLS >= 1.3 only */
#ifdef WOLFSSL_TLS13
        {wolfTLSv1_3_client_method, wolfTLSv1_3_server_method, 0},
#endif
#ifdef WOLFSSL_DTLS13
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 1},
#endif
    };
    size_t i;

    for (i = 0; i < sizeof(params) / sizeof(*params); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_srv = NULL;
        WOLFSSL *ssl_srv = NULL;
        WOLFSSL_CTX *ctx_cli = NULL;
        WOLFSSL *ssl_cli = NULL;
        WOLF_STACK_OF(X509_NAME) *cb_arg = NULL;
        WOLF_STACK_OF(X509_NAME) *empty = NULL;

        if (EXPECT_FAIL())
            break;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(0, test_memio_setup(&test_ctx, &ctx_cli, &ctx_srv,
                    &ssl_cli, &ssl_srv, params[i].client_meth,
                    params[i].server_meth));

        wolfSSL_CTX_set_cert_cb(ctx_srv, certificate_authorities_server_cb,
                &cb_arg);

        /* ssl_cli takes ownership of the empty stack. */
        ExpectNotNull(empty = wolfSSL_sk_X509_NAME_new(NULL));
        wolfSSL_set0_CA_list(ssl_cli, empty);

        ExpectIntEQ(0, test_memio_do_handshake(ssl_cli, ssl_srv, 10, NULL));

        /* The peer list is only built while reading the extension, so NULL
         * here means the client never sent one. */
        ExpectNull(cb_arg);

        wolfSSL_shutdown(ssl_cli);
        wolfSSL_free(ssl_cli);
        wolfSSL_CTX_free(ctx_cli);
        wolfSSL_free(ssl_srv);
        wolfSSL_CTX_free(ctx_srv);
    }
#endif
    return EXPECT_RESULT();
}

/* Test that the SNI size calculation returns 0 on overflow instead of
 * wrapping around to a small value (integer overflow vulnerability). */
int test_TLSX_SNI_GetSize_overflow(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SNI) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    TLSX* sni_ext = NULL;
    SNI* head = NULL;
    SNI* sni = NULL;
    int i;
    /* Each SNI adds ENUM_LEN(1) + OPAQUE16_LEN(2) + hostname_len to the size.
     * With a 1-byte hostname, each entry adds 4 bytes. Starting from
     * OPAQUE16_LEN(2) base, we need enough entries to exceed UINT16_MAX. */
    const int num_sni = (0xFFFF / 4) + 2;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Add initial SNI via public API */
    ExpectIntEQ(WOLFSSL_SUCCESS,
                wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, "a", 1));

    /* Find the SNI extension and manually build a long chain */
    if (EXPECT_SUCCESS()) {
        sni_ext = TLSX_Find(ssl->extensions, TLSX_SERVER_NAME);
        ExpectNotNull(sni_ext);
    }

    if (EXPECT_SUCCESS()) {
        head = (SNI*)sni_ext->data;
        ExpectNotNull(head);
    }

    /* Append many SNI nodes to force overflow in the size calculation */
    for (i = 1; EXPECT_SUCCESS() && i < num_sni; i++) {
        sni = (SNI*)XMALLOC(sizeof(SNI) + 2, NULL, DYNAMIC_TYPE_TLSX);
        ExpectNotNull(sni);
        if (sni != NULL) {
            XMEMSET(sni, 0, sizeof(SNI) + 2);
            sni->type = WOLFSSL_SNI_HOST_NAME;
            sni->host_name[0] = 'a';
            sni->next = head->next;
            head->next = sni;
        }
    }

    if (EXPECT_SUCCESS()) {
        /* The fixed calculation should return 0 (overflow detected) */
        ExpectIntEQ(TLSX_SNI_GetSize((SNI*)sni_ext->data), 0);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* ECH is only valid in ClientHello, EncryptedExtensions, or
 * HelloRetryRequest per RFC 9460. Feeding it in a Finished message must
 * be rejected with EXT_NOT_ALLOWED rather than being silently accepted. */
int test_TLSX_ECH_msg_type_validation(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && defined(HAVE_ECH) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    /* type = TLSX_ECH (0xfe0d), size = 0x0000 */
    const byte extBytes[] = { 0xfe, 0x0d, 0x00, 0x00 };

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes), finished,
                                         NULL),
                WC_NO_ERR_TRACE(EXT_NOT_ALLOWED));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* ---- Application-defined ("custom") client extensions ------------------- */
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && \
    (!defined(WOLFSSL_NO_TLS12) || \
     (defined(WOLFSSL_TLS13) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)))

#define TEST_CUSTOM_EXT_TYPE  0x4242
static int test_custom_add_arg_obj;
static int test_custom_parse_arg_obj;
#define TEST_CUSTOM_ADD_ARG   ((void*)&test_custom_add_arg_obj)
#define TEST_CUSTOM_PARSE_ARG ((void*)&test_custom_parse_arg_obj)

static const unsigned char test_custom_ext_data[] = { 'w', 'o', 'l', 'f' };

static int test_custom_ext_add_called;
static int test_custom_ext_free_called;
static int test_custom_ext_parse_called;
static int test_custom_ext_add_bad;
static int test_custom_ext_parse_bad;

static int test_custom_ext_add_cb(WOLFSSL* ssl, unsigned int ext_type,
        const unsigned char** out, size_t* outlen, int* al, void* add_arg)
{
    (void)ssl;
    (void)al;
    test_custom_ext_add_called++;
    if (ext_type != TEST_CUSTOM_EXT_TYPE || add_arg != TEST_CUSTOM_ADD_ARG)
        test_custom_ext_add_bad++;
    *out = test_custom_ext_data;
    *outlen = sizeof(test_custom_ext_data);
    return 1;
}

static void test_custom_ext_free_cb(WOLFSSL* ssl, unsigned int ext_type,
        const unsigned char* out, void* add_arg)
{
    (void)ssl;
    (void)ext_type;
    (void)out;
    (void)add_arg;
    test_custom_ext_free_called++;
}

static int test_custom_ext_parse_cb(WOLFSSL* ssl, unsigned int ext_type,
        const unsigned char* in, size_t inlen, int* al, void* parse_arg)
{
    (void)ssl;
    (void)al;
    test_custom_ext_parse_called++;
    if (ext_type != TEST_CUSTOM_EXT_TYPE || parse_arg != TEST_CUSTOM_PARSE_ARG)
        test_custom_ext_parse_bad++;
    if (inlen != sizeof(test_custom_ext_data) ||
            XMEMCMP(in, test_custom_ext_data, inlen) != 0)
        test_custom_ext_parse_bad++;
    return 1;
}

#ifndef WOLFSSL_NO_TLS12
static int test_custom_ext_add_null_cb(WOLFSSL* ssl, unsigned int ext_type,
        const unsigned char** out, size_t* outlen, int* al, void* add_arg)
{
    (void)ssl;
    (void)ext_type;
    (void)al;
    (void)add_arg;
    *out = NULL;
    *outlen = 4;
    return 1;
}
#endif /* !WOLFSSL_NO_TLS12 */

static void test_custom_ext_reset(void)
{
    test_custom_ext_add_called = 0;
    test_custom_ext_free_called = 0;
    test_custom_ext_parse_called = 0;
    test_custom_ext_add_bad = 0;
    test_custom_ext_parse_bad = 0;
}

#ifdef HAVE_SSL_MEMIO_TESTS_DEPENDENCIES
static int test_custom_ext_handshake_ctx_ready(WOLFSSL_CTX* ctx)
{
    EXPECT_DECLS;
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, TEST_CUSTOM_EXT_TYPE,
        test_custom_ext_add_cb, test_custom_ext_free_cb, TEST_CUSTOM_ADD_ARG,
        test_custom_ext_parse_cb, TEST_CUSTOM_PARSE_ARG), WOLFSSL_SUCCESS);
    return EXPECT_RESULT();
}
#endif
#endif

/* Validates the registration contract of wolfSSL_CTX_add_client_custom_ext. */
int test_wolfSSL_CTX_add_client_custom_ext(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));

    /* NULL ctx is rejected. */
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(NULL, TEST_CUSTOM_EXT_TYPE,
        test_custom_ext_add_cb, test_custom_ext_free_cb, NULL,
        test_custom_ext_parse_cb, NULL), 0);

    /* A type wolfSSL handles internally (server_name) is rejected. */
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, 0x0000,
        test_custom_ext_add_cb, test_custom_ext_free_cb, NULL,
        test_custom_ext_parse_cb, NULL), 0);
#ifdef HAVE_SIGNED_CERT_TIMESTAMP
    /* And signed_certificate_timestamp, when built in. */
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, 0x0012,
        test_custom_ext_add_cb, test_custom_ext_free_cb, NULL,
        test_custom_ext_parse_cb, NULL), 0);
#endif
#ifdef HAVE_RECORD_SIZE_LIMIT
    /* As is record_size_limit (RFC 8449), when wolfSSL handles it. */
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, 0x001c,
        test_custom_ext_add_cb, test_custom_ext_free_cb, NULL,
        test_custom_ext_parse_cb, NULL), 0);
#endif

    /* free_cb without add_cb is rejected. */
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, TEST_CUSTOM_EXT_TYPE,
        NULL, test_custom_ext_free_cb, NULL,
        test_custom_ext_parse_cb, NULL), 0);

    /* ext_type larger than a 16-bit value is rejected. */
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, 0x10000,
        test_custom_ext_add_cb, test_custom_ext_free_cb, NULL,
        test_custom_ext_parse_cb, NULL), 0);

    /* A valid registration succeeds. */
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, TEST_CUSTOM_EXT_TYPE,
        test_custom_ext_add_cb, test_custom_ext_free_cb, TEST_CUSTOM_ADD_ARG,
        test_custom_ext_parse_cb, TEST_CUSTOM_PARSE_ARG), WOLFSSL_SUCCESS);

    /* Registering the same type twice is rejected. */
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, TEST_CUSTOM_EXT_TYPE,
        test_custom_ext_add_cb, test_custom_ext_free_cb, NULL,
        test_custom_ext_parse_cb, NULL), 0);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* wolfssl_local_TLSX_CustomExt_BuildRequest must reject NULL arguments, and an
 * add_cb that returns a non-zero length with a NULL data pointer must fail
 * cleanly (running free_cb) instead of crashing. */
int test_wolfSSL_custom_ext_add_null(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    word16 builtSz = 0;

    test_custom_ext_reset();

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, TEST_CUSTOM_EXT_TYPE,
        test_custom_ext_add_null_cb, test_custom_ext_free_cb, NULL,
        NULL, NULL), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfssl_local_TLSX_CustomExt_BuildRequest(NULL, &builtSz),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfssl_local_TLSX_CustomExt_BuildRequest(ssl, NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntNE(wolfssl_local_TLSX_CustomExt_BuildRequest(ssl, &builtSz), 0);
    ExpectIntEQ(test_custom_ext_free_called, 1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Drives a TLS 1.2 handshake and checks the client's custom-extension add and
 * free callbacks run while building the ClientHello. */
int test_wolfSSL_custom_ext_handshake(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
    test_ssl_cbf client_cbf;
    test_ssl_cbf server_cbf;

    XMEMSET(&client_cbf, 0, sizeof(client_cbf));
    XMEMSET(&server_cbf, 0, sizeof(server_cbf));
    test_custom_ext_reset();

    client_cbf.method = wolfTLSv1_2_client_method;
    client_cbf.ctx_ready = test_custom_ext_handshake_ctx_ready;
    server_cbf.method = wolfTLSv1_2_server_method;

    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbf,
        &server_cbf, NULL), TEST_SUCCESS);

    /* add_cb must have run at least once, free_cb must balance it, and no
     * callback observed an unexpected type or argument. */
    ExpectIntGE(test_custom_ext_add_called, 1);
    ExpectIntEQ(test_custom_ext_free_called, test_custom_ext_add_called);
    ExpectIntEQ(test_custom_ext_add_bad, 0);
#endif
    return EXPECT_RESULT();
}

/* A flexible client method (whose pre-handshake version is the maximum, e.g.
 * TLS 1.3) must still offer the legacy custom extension so it works when the
 * connection negotiates TLS 1.2. */
int test_wolfSSL_custom_ext_flexible_handshake(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
    test_ssl_cbf client_cbf;
    test_ssl_cbf server_cbf;

    XMEMSET(&client_cbf, 0, sizeof(client_cbf));
    XMEMSET(&server_cbf, 0, sizeof(server_cbf));
    test_custom_ext_reset();

    /* Flexible client (offers up to its max version), server pinned to TLS 1.2
     * so the handshake negotiates down. */
    client_cbf.method = wolfSSLv23_client_method;
    client_cbf.ctx_ready = test_custom_ext_handshake_ctx_ready;
    server_cbf.method = wolfTLSv1_2_server_method;

    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbf,
        &server_cbf, NULL), TEST_SUCCESS);

    /* The extension was offered despite the client's pre-handshake max version
     * being above TLS 1.2. */
    ExpectIntGE(test_custom_ext_add_called, 1);
    ExpectIntEQ(test_custom_ext_free_called, test_custom_ext_add_called);
    ExpectIntEQ(test_custom_ext_add_bad, 0);
#endif
    return EXPECT_RESULT();
}

/* Offering the legacy custom extension in a ClientHello that negotiates TLS 1.3
 * must not break the handshake (the server ignores the unknown extension). */
int test_wolfSSL_custom_ext_tls13_handshake(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
    test_ssl_cbf client_cbf;
    test_ssl_cbf server_cbf;

    XMEMSET(&client_cbf, 0, sizeof(client_cbf));
    XMEMSET(&server_cbf, 0, sizeof(server_cbf));
    test_custom_ext_reset();

    client_cbf.method = wolfTLSv1_3_client_method;
    client_cbf.ctx_ready = test_custom_ext_handshake_ctx_ready;
    server_cbf.method = wolfTLSv1_3_server_method;

    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbf,
        &server_cbf, NULL), TEST_SUCCESS);

    /* Sent in the ClientHello; the TLS 1.3 server ignores it and never echoes
     * it, so parse never runs. */
    ExpectIntGE(test_custom_ext_add_called, 1);
    ExpectIntEQ(test_custom_ext_free_called, test_custom_ext_add_called);
    ExpectIntEQ(test_custom_ext_parse_called, 0);
#endif
    return EXPECT_RESULT();
}

/* Feeds a ServerHello extension matching a registered custom type and checks
 * the parse callback is invoked with the right data. */
int test_wolfSSL_custom_ext_parse(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    word16 builtSz = 0;
    /* type = 0x4242, len = 0x0004, data = "wolf" */
    const byte extBytes[] = { 0x42, 0x42, 0x00, 0x04, 'w', 'o', 'l', 'f' };

    test_custom_ext_reset();

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, TEST_CUSTOM_EXT_TYPE,
        test_custom_ext_add_cb, test_custom_ext_free_cb, TEST_CUSTOM_ADD_ARG,
        test_custom_ext_parse_cb, TEST_CUSTOM_PARSE_ARG), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Emit the extension first (records it as sent) so the server's echo is
     * accepted rather than rejected as unsolicited. */
    ExpectIntEQ(wolfssl_local_TLSX_CustomExt_BuildRequest(ssl, &builtSz), 0);

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes), server_hello,
                                         NULL), 0);
    ExpectIntEQ(test_custom_ext_parse_called, 1);
    ExpectIntEQ(test_custom_ext_parse_bad, 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* A ServerHello extension whose type was never emitted in the ClientHello
 * (add_cb declined) must be rejected as unsolicited, without invoking parse. */
int test_wolfSSL_custom_ext_unsolicited(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    const byte extBytes[] = { 0x42, 0x42, 0x00, 0x04, 'w', 'o', 'l', 'f' };

    test_custom_ext_reset();

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, TEST_CUSTOM_EXT_TYPE,
        test_custom_ext_add_cb, test_custom_ext_free_cb, TEST_CUSTOM_ADD_ARG,
        test_custom_ext_parse_cb, TEST_CUSTOM_PARSE_ARG), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* No BuildRequest: nothing was sent, so the echo is unsolicited. */
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes), server_hello,
                                         NULL),
                WC_NO_ERR_TRACE(UNSUPPORTED_EXTENSION));
    ExpectIntEQ(test_custom_ext_parse_called, 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* A ServerHello carrying the same registered custom extension twice must abort
 * with DUPLICATE_TLS_EXT_E (matching the built-in duplicate handling). */
int test_wolfSSL_custom_ext_duplicate(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    word16 builtSz = 0;
    /* Two copies of type 0x4242. */
    const byte extBytes[] = { 0x42, 0x42, 0x00, 0x04, 'w', 'o', 'l', 'f',
                              0x42, 0x42, 0x00, 0x04, 'w', 'o', 'l', 'f' };

    test_custom_ext_reset();

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, TEST_CUSTOM_EXT_TYPE,
        test_custom_ext_add_cb, test_custom_ext_free_cb, TEST_CUSTOM_ADD_ARG,
        test_custom_ext_parse_cb, TEST_CUSTOM_PARSE_ARG), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfssl_local_TLSX_CustomExt_BuildRequest(ssl, &builtSz), 0);

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes), server_hello,
                                         NULL),
                WC_NO_ERR_TRACE(DUPLICATE_TLS_EXT_E));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* On a resumed handshake the legacy custom extension is ignored (OpenSSL's
 * SSL_EXT_IGNORE_ON_RESUMPTION): a server echo neither invokes parse nor
 * aborts. */
int test_wolfSSL_custom_ext_resumption_ignored(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    word16 builtSz = 0;
    const byte extBytes[] = { 0x42, 0x42, 0x00, 0x04, 'w', 'o', 'l', 'f' };

    test_custom_ext_reset();

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, TEST_CUSTOM_EXT_TYPE,
        test_custom_ext_add_cb, test_custom_ext_free_cb, TEST_CUSTOM_ADD_ARG,
        test_custom_ext_parse_cb, TEST_CUSTOM_PARSE_ARG), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfssl_local_TLSX_CustomExt_BuildRequest(ssl, &builtSz), 0);

    /* Simulate a confirmed resumption: the server echoes our session ID, the
     * signal the parse gate keys on. */
    if (ssl != NULL && ssl->arrays != NULL && ssl->session != NULL) {
        ssl->options.resuming = 1;
        ssl->options.haveSessionId = 1;
        ssl->arrays->sessionIDSz = ID_LEN;
        ssl->session->sessionIDSz = ID_LEN;
        XMEMSET(ssl->arrays->sessionID, 0xA5, ID_LEN);
        XMEMSET(ssl->session->sessionID, 0xA5, ID_LEN);
    }

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes), server_hello,
                                         NULL), 0);
    ExpectIntEQ(test_custom_ext_parse_called, 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* When resumption was attempted but the server falls back to a full handshake
 * (session ID not echoed), custom extensions must still be validated: an
 * unsolicited type is rejected, not silently ignored. */
int test_wolfSSL_custom_ext_resumption_fallback(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    const byte extBytes[] = { 0x42, 0x42, 0x00, 0x04, 'w', 'o', 'l', 'f' };

    test_custom_ext_reset();

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, TEST_CUSTOM_EXT_TYPE,
        test_custom_ext_add_cb, test_custom_ext_free_cb, TEST_CUSTOM_ADD_ARG,
        test_custom_ext_parse_cb, TEST_CUSTOM_PARSE_ARG), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Resumption attempted, but no matching session ID => full handshake. The
     * extension was never sent (no BuildRequest), so it is unsolicited and must
     * be rejected rather than ignored on the optimistic resuming flag. */
    if (ssl != NULL) {
        ssl->options.resuming = 1;
        ssl->options.haveSessionId = 0;
    }

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes), server_hello,
                                         NULL),
                WC_NO_ERR_TRACE(UNSUPPORTED_EXTENSION));
    ExpectIntEQ(test_custom_ext_parse_called, 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* A cached session ticket present during a resumption attempt must NOT by
 * itself suppress custom-extension handling: if the server does not echo our
 * session ID (it fell back to a full handshake or will issue a new ticket), the
 * extension is still validated, so an unsolicited one is rejected. */
int test_wolfSSL_custom_ext_ticket_fallback(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SESSION_TICKET)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    const byte extBytes[] = { 0x42, 0x42, 0x00, 0x04, 'w', 'o', 'l', 'f' };

    test_custom_ext_reset();

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_add_client_custom_ext(ctx, TEST_CUSTOM_EXT_TYPE,
        test_custom_ext_add_cb, test_custom_ext_free_cb, TEST_CUSTOM_ADD_ARG,
        test_custom_ext_parse_cb, TEST_CUSTOM_PARSE_ARG), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* A ticket is cached and resumption is attempted, but the server did not
     * echo our session ID. ticketLenAlloc stays 0 so no buffer is freed. */
    if (ssl != NULL && ssl->session != NULL) {
        ssl->options.resuming = 1;
        ssl->options.haveSessionId = 0;
        ssl->session->ticketLen = 16;
    }

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes), server_hello,
                                         NULL),
                WC_NO_ERR_TRACE(UNSUPPORTED_EXTENSION));
    ExpectIntEQ(test_custom_ext_parse_called, 0);

    /* Avoid the test teardown treating the bogus length as a real ticket. */
    if (ssl != NULL && ssl->session != NULL)
        ssl->session->ticketLen = 0;

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* RFC 8446 Section 4.4.2.1: status_request_v2 is not used in TLS 1.3. Only a
 * ClientHello may still carry it, since the peer can negotiate a lower version
 * where it does apply - every other message type is rejected, so that
 * TLSX_CSR2_Parse() never gets to set ssl->status_request_v2 on a TLS 1.3
 * connection. */
int test_TLSX_CSR2_tls13_msg_type_validation(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    /* type = TLSX_STATUS_REQUEST_V2 (0x0011), size = 0x0000 */
    const byte extBytes[] = { 0x00, 0x11, 0x00, 0x00 };
    Suites suites;

    XMEMSET(&suites, 0, sizeof(suites));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes),
                                         encrypted_extensions, NULL),
                WC_NO_ERR_TRACE(EXT_NOT_ALLOWED));
    /* certificate_request is parsed as a request, so it needs a suites list. */
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes),
                                         certificate_request, &suites),
                WC_NO_ERR_TRACE(EXT_NOT_ALLOWED));
    /* In a Certificate message the earlier RFC 8446 4.4.2 gate fires first,
     * because nothing offered status_request_v2 in the ClientHello. Either way
     * it never reaches TLSX_CSR2_Parse(). */
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes), certificate,
                                         NULL),
                WC_NO_ERR_TRACE(UNSUPPORTED_EXTENSION));

    /* Nothing was recorded on the way out. */
    if (ssl != NULL) {
        ExpectIntEQ(ssl->status_request_v2, 0);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* use_srtp is only valid in ClientHello/ServerHello (pre-TLS 1.3) or
 * ClientHello/EncryptedExtensions (TLS 1.3) per RFC 5764. Feeding it in a
 * Finished message must be rejected with EXT_NOT_ALLOWED. */
int test_TLSX_SRTP_msg_type_validation(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SRTP) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    /* type = TLSX_USE_SRTP (0x000e), size = 0x0000 */
    const byte extBytes[] = { 0x00, 0x0e, 0x00, 0x00 };

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes), finished,
                                         NULL),
                WC_NO_ERR_TRACE(EXT_NOT_ALLOWED));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* trusted_ca_keys is not used in TLS 1.3. It is still tolerated (ignored) in a
 * ClientHello, since a version-negotiating client may legitimately offer it,
 * but must be rejected with EXT_NOT_ALLOWED in any other message type. */
int test_TLSX_TCA_tls13_msg_type_validation(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    Suites* suites = NULL;
    /* type = TLSX_TRUSTED_CA_KEYS (0x0003), size = 0x0002,
     * empty trusted_authorities_list (meets the ClientHello minimum size) */
    const byte extBytes[] = { 0x00, 0x03, 0x00, 0x02, 0x00, 0x00 };

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes), client_hello,
                                         suites), 0);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes),
                                         encrypted_extensions, NULL),
                WC_NO_ERR_TRACE(EXT_NOT_ALLOWED));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* RFC 9001 Section 8.2: an endpoint that receives quic_transport_parameters on
 * a connection that is not using QUIC must abort with an unsupported_extension
 * alert, rather than the illegal_parameter implied by EXT_NOT_ALLOWED. */
int test_TLSX_QUIC_TP_non_quic(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_QUIC) && defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_ALERT_HISTORY history;
    /* type = TLSX_KEY_QUIC_TP_PARAMS (0x0039), size = 0x0000 */
    const byte extBytes[] = { 0x00, 0x39, 0x00, 0x00 };

    /* No wolfSSL_set_quic_method(): this is a plain TLS connection. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes),
                                         encrypted_extensions, NULL),
                WC_NO_ERR_TRACE(UNSUPPORTED_EXTENSION));
    ExpectIntEQ(wolfSSL_get_alert_history(ssl, &history), WOLFSSL_SUCCESS);
    ExpectIntEQ(history.last_tx.level, alert_fatal);
    ExpectIntEQ(history.last_tx.code, unsupported_extension);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* RFC 7301 Section 3.1: the server's ProtocolNameList in its ALPN response
 * MUST contain exactly one ProtocolName. A ServerHello carrying two entries
 * must be rejected rather than silently accepted. */
int test_TLSX_ALPN_server_response_count(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ALPN) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    /* ServerHello-style ALPN extension whose ProtocolNameList contains
     * two entries ("h2" and "http/1.1"). */
    static const byte extBytes[] = {
        0x00, 0x10,                         /* extension type = ALPN (16) */
        0x00, 0x0E,                         /* extension length = 14    */
        0x00, 0x0C,                         /* ProtocolNameList length  */
        0x02, 'h', '2',                     /* entry 1: "h2"            */
        0x08, 'h', 't', 't', 'p', '/', '1', '.', '1' /* entry 2         */
    };
    static char alpn_h2[] = "h2";

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfSSL_UseALPN(ssl, alpn_h2, (unsigned int)XSTRLEN(alpn_h2),
                                WOLFSSL_ALPN_FAILED_ON_MISMATCH),
                WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, extBytes,
                                         (word16)sizeof(extBytes), server_hello,
                                         NULL), WC_NO_ERR_TRACE(BUFFER_ERROR));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Regression test for the supported_groups (a.k.a. supported curves) parsing.
 *
 * A client that explicitly sends a supported_groups extension restricts the
 * groups the server may use. An empty list, or a list that contains only
 * groups the server does not support, must NOT be silently treated as if the
 * extension was absent (which would impose no restriction and let the server
 * pick an ECDHE suite/curve the client never advertised).
 *
 *  - An empty named group list is malformed and must be rejected.
 *  - A list of only-unsupported groups must still leave a supported_groups
 *    node behind so suite selection sees the restriction.
 */
int test_TLSX_SupportedCurve_empty_or_unsupported(void)
{
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    defined(HAVE_SUPPORTED_CURVES) && !defined(WOLFSSL_NO_TLS12) && \
    (!defined(NO_WOLFSSL_SERVER) || (defined(WOLFSSL_TLS13) && \
                                     !defined(WOLFSSL_NO_SERVER_GROUPS_EXT)))
    /* This exercises the server's parsing of a received ClientHello: the
     * relevant code path (TLSX_SupportedCurve_Parse) is selected by the
     * message type passed to wolfssl_local_TLSX_Parse (client_hello =>
     * isRequest), not by the side of the WOLFSSL object. A client-side WOLFSSL
     * is used purely as the parse vehicle because creating a server-side
     * WOLFSSL would require a certificate to be loaded first (NO_PRIVATE_KEY
     * otherwise). */
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    Suites* suites = NULL;
    /* supported_groups (0x000a), ext len 0x0002, named_group_list len 0x0000 */
    const byte emptyList[] = { 0x00, 0x0a, 0x00, 0x02, 0x00, 0x00 };
    /* supported_groups (0x000a), ext len 0x0004, list len 0x0002,
     * group 0xeeee (private-use value we do not support) */
    const byte unsupportedOnly[] = { 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02,
                                     0xee, 0xee };

    /* An empty named group list is malformed and must be rejected. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, emptyList,
                                         (word16)sizeof(emptyList),
                                         client_hello, suites),
                WC_NO_ERR_TRACE(BUFFER_ERROR));
    wolfSSL_free(ssl);
    ssl = NULL;

    /* A list with only unsupported groups must still record a supported_groups
     * node so that ECC/ECDHE suite selection sees the (now empty) restriction
     * instead of treating the extension as absent. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    /* Precondition: server has not preconfigured supported groups. */
    ExpectNull(TLSX_Find(ssl->extensions, TLSX_SUPPORTED_GROUPS));
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, unsupportedOnly,
                                         (word16)sizeof(unsupportedOnly),
                                         client_hello, suites), 0);
    /* The fix records an (empty) supported_groups node. */
    ExpectNotNull(TLSX_Find(ssl->extensions, TLSX_SUPPORTED_GROUPS));
    wolfSSL_free(ssl);
    ssl = NULL;

    wolfSSL_CTX_free(ctx);

#if defined(WOLFSSL_TLS13) && !defined(NO_WOLFSSL_CLIENT)
    /* An empty named group list is equally malformed in a TLS 1.3
     * EncryptedExtensions message (named_group_list<2..2^16-1>) and must be
     * rejected with the same decode_error (BUFFER_ERROR), not silently
     * accepted as the server advertising no groups. */
    {
        WOLFSSL_CTX* ctx13 = NULL;
        WOLFSSL* ssl13 = NULL;
        const byte emptyListEE[] = { 0x00, 0x0a, 0x00, 0x02, 0x00, 0x00 };

        ExpectNotNull(ctx13 = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
        ExpectNotNull(ssl13 = wolfSSL_new(ctx13));
        /* Ensure the connection is treated as TLS 1.3 so EncryptedExtensions
         * is a valid context for the extension. */
        if (ssl13 != NULL) {
            ssl13->version.major = SSLv3_MAJOR;
            ssl13->version.minor = TLSv1_3_MINOR;
        }
        ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl13, emptyListEE,
                                             (word16)sizeof(emptyListEE),
                                             encrypted_extensions, NULL),
                    WC_NO_ERR_TRACE(BUFFER_ERROR));
        wolfSSL_free(ssl13);
        wolfSSL_CTX_free(ctx13);
    }
#endif
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_WOLFSSL_CLIENT) && defined(HAVE_SUPPORTED_CURVES) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ECC) && \
    defined(HAVE_ECC_BRAINPOOL) && ECC_MIN_KEY_SZ <= 256 && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES))
static const word16 test_bp_tls13[] = {
    WOLFSSL_ECC_BRAINPOOLP256R1TLS13,
#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 384
    WOLFSSL_ECC_BRAINPOOLP384R1TLS13,
#endif
#if (defined(HAVE_ECC512) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 512
    WOLFSSL_ECC_BRAINPOOLP512R1TLS13,
#endif
};
static const word16 test_bp_tls12[] = {
    WOLFSSL_ECC_BRAINPOOLP256R1,
#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 384
    WOLFSSL_ECC_BRAINPOOLP384R1,
#endif
#if (defined(HAVE_ECC512) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 512
    WOLFSSL_ECC_BRAINPOOLP512R1,
#endif
};
#define TEST_BP_CNT \
    ((int)(sizeof(test_bp_tls13) / sizeof(test_bp_tls13[0])))

static void test_brainpool_count(TLSX* ext, int* tls13Cnt, int* tls12Cnt)
{
    SupportedCurves* curves = NULL;
    int i;
    int j;

    *tls13Cnt = 0;
    *tls12Cnt = 0;
    if (ext != NULL)
        curves = (SupportedCurves*)ext->data;
    for (j = 0; curves != NULL && j < curves->count; j++) {
        for (i = 0; i < TEST_BP_CNT; i++) {
            if (curves->name[j] == test_bp_tls13[i])
                (*tls13Cnt)++;
            else if (curves->name[j] == test_bp_tls12[i])
                (*tls12Cnt)++;
        }
    }
}

/* Counts the brainpool codepoints of each kind in a client's supported_groups
 * list. */
static int test_brainpool_offer(method_provider method, int ctxMinVersion,
    int minVersion, long opts, int* tls13Cnt, int* tls12Cnt)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL* ssl_c = NULL;
    TLSX* ext = NULL;

    *tls13Cnt = 0;
    *tls12Cnt = 0;
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, NULL, NULL,
                method, NULL), 0);
    if (ctxMinVersion != 0) {
        ExpectIntEQ(wolfSSL_CTX_SetMinVersion(ctx_c, ctxMinVersion),
                    WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
                method, NULL), 0);
    if (minVersion != 0) {
        ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, minVersion),
                    WOLFSSL_SUCCESS);
    }
    if ((opts != 0) && (ssl_c != NULL))
        (void)wolfSSL_set_options(ssl_c, opts);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    if (ssl_c != NULL)
        ext = TLSX_Find(ssl_c->extensions, TLSX_SUPPORTED_GROUPS);
    ExpectNotNull(ext);
    test_brainpool_count(ext, tls13Cnt, tls12Cnt);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    return EXPECT_RESULT();
}

#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_SERVER_GROUPS_EXT)
/* Counts the brainpool codepoints of each kind in the supported_groups list a
 * TLS 1.3 server sends when the client lacks the server's first group. */
static int test_brainpool_server_offer(int* tls13Cnt, int* tls12Cnt)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    TLSX* ext = NULL;

    *tls13Cnt = 0;
    *tls12Cnt = 0;
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl_c,
                WOLFSSL_ECC_BRAINPOOLP256R1TLS13), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, WOLFSSL_ECC_BRAINPOOLP256R1TLS13),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_version(ssl_s), TLS1_3_VERSION);

    if (ssl_s != NULL)
        ext = TLSX_Find(ssl_s->extensions, TLSX_SUPPORTED_GROUPS);
    ExpectNotNull(ext);
    if (ext != NULL)
        ExpectIntEQ(ext->resp, 1);
    test_brainpool_count(ext, tls13Cnt, tls12Cnt);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && !defined(NO_WOLFSSL_SERVER)
/* Counts the brainpool codepoints in the ECH inner ClientHello as the server
 * parsed it, or in the list the client uses after a TLS 1.2 ServerHello. */
static int test_brainpool_ech_offer(method_provider serverMethod,
    int* tls13Cnt, int* tls12Cnt)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    TLSX* ext = NULL;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);
    int tls12Server = (serverMethod == wolfTLSv1_2_server_method);

    *tls13Cnt = 0;
    *tls12Cnt = 0;
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                wolfSSLv23_client_method, serverMethod), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
                (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    if (tls12Server) {
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_version(ssl_c), TLS1_2_VERSION);
        if (ssl_c != NULL)
            ext = TLSX_Find(ssl_c->extensions, TLSX_SUPPORTED_GROUPS);
    }
    else {
        ExpectIntEQ(wolfSSL_GetEchStatus(ssl_s),
                    WOLFSSL_ECH_STATUS_ACCEPTED);
        if (ssl_s != NULL)
            ext = TLSX_Find(ssl_s->extensions, TLSX_SUPPORTED_GROUPS);
        if (ext != NULL)
            ExpectIntEQ(ext->resp, 0);
    }
    ExpectNotNull(ext);
    test_brainpool_count(ext, tls13Cnt, tls12Cnt);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#define TEST_BP_MAX_EXTS 64

/* Lists a ClientHello's extension types, less those allowed to change after a
 * HelloRetryRequest and supported_versions, and finds supported_groups. */
static int test_bp_parse_ch(const byte* buf, int len, word16* types,
    int* typeCnt, const byte** groups, word16* groupsLen)
{
    int idx = 0;
    int end;
    word16 recLen;
    word16 extLen;
    word16 type;

    *typeCnt = 0;
    *groups = NULL;
    *groupsLen = 0;
    while (idx + RECORD_HEADER_SZ <= len && buf[idx] != handshake) {
        ato16(buf + idx + 3, &recLen);
        idx += RECORD_HEADER_SZ + recLen;
    }
    if (idx + RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ > len ||
            buf[idx + RECORD_HEADER_SZ] != client_hello) {
        return -1;
    }
    ato16(buf + idx + 3, &recLen);
    end = idx + RECORD_HEADER_SZ + recLen;
    if (end > len)
        return -1;
    idx += RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ + VERSION_SZ + RAN_LEN;
    if (idx >= end)
        return -1;
    idx += 1 + buf[idx];
    if (idx + OPAQUE16_LEN > end)
        return -1;
    ato16(buf + idx, &extLen);
    idx += OPAQUE16_LEN + extLen;
    if (idx >= end)
        return -1;
    idx += 1 + buf[idx];
    idx += OPAQUE16_LEN;
    while (idx + 2 * OPAQUE16_LEN <= end && *typeCnt < TEST_BP_MAX_EXTS) {
        ato16(buf + idx, &type);
        ato16(buf + idx + OPAQUE16_LEN, &extLen);
        if (idx + 2 * OPAQUE16_LEN + extLen > end)
            return -1;
        if (type == TLSXT_SUPPORTED_GROUPS) {
            *groups = buf + idx + 2 * OPAQUE16_LEN;
            *groupsLen = extLen;
        }
        if (type != TLSXT_KEY_SHARE && type != TLSXT_EARLY_DATA &&
                type != TLSXT_COOKIE && type != TLSXT_PRE_SHARED_KEY &&
                type != TLSXT_ECH && type != TLSXT_SUPPORTED_VERSIONS) {
            types[(*typeCnt)++] = type;
        }
        idx += 2 * OPAQUE16_LEN + extLen;
    }
    return (*groups != NULL && idx == end) ? 0 : -1;
}

/* Compares the ClientHellos before and after a HelloRetryRequest with ECH and
 * counts the brainpool codepoints in the second one. */
static int test_brainpool_ech_hrr(int accept, int* tls13Cnt, int* tls12Cnt)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL_CTX* ctx_o = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);
    byte ch1[TEST_MEMIO_BUF_SZ];
    int ch1Len = 0;
    word16 types1[TEST_BP_MAX_EXTS];
    word16 types2[TEST_BP_MAX_EXTS];
    int cnt1 = 0;
    int cnt2 = 0;
    const byte* groups1 = NULL;
    const byte* groups2 = NULL;
    word16 groupsLen1 = 0;
    word16 groupsLen2 = 0;
    word16 name;
    int innerTls13Cnt = 0;
    int innerTls12Cnt = 0;
    int i;
    int j;

    *tls13Cnt = 0;
    *tls12Cnt = 0;
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
                WOLFSSL_SUCCESS);
    if (accept) {
        ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
                    WOLFSSL_SUCCESS);
    }
    else {
        /* Keys the server does not hold, so it rejects ECH. */
        ExpectNotNull(ctx_o = wolfSSL_CTX_new(wolfSSLv23_server_method()));
        ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_o, pubName, 0, 0, 0),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_o, configs, &configsLen),
                    WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
                (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    if (EXPECT_SUCCESS()) {
        ch1Len = test_ctx.s_len;
        XMEMCPY(ch1, test_ctx.s_buff, (size_t)ch1Len);
    }
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->options.serverState,
                    SERVER_HELLO_RETRY_REQUEST_COMPLETE);
    }

    ExpectIntEQ(test_bp_parse_ch(ch1, ch1Len, types1, &cnt1, &groups1,
                &groupsLen1), 0);
    ExpectIntEQ(test_bp_parse_ch(test_ctx.s_buff, test_ctx.s_len, types2,
                &cnt2, &groups2, &groupsLen2), 0);
    ExpectIntEQ(cnt1, cnt2);
    if (EXPECT_SUCCESS())
        ExpectIntEQ(XMEMCMP(types1, types2, (size_t)cnt1 * sizeof(word16)), 0);
    ExpectIntEQ(groupsLen1, groupsLen2);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(XMEMCMP(groups1, groups2, groupsLen1), 0);
        for (i = OPAQUE16_LEN; i + OPAQUE16_LEN <= groupsLen2;
                i += OPAQUE16_LEN) {
            ato16(groups2 + i, &name);
            for (j = 0; j < TEST_BP_CNT; j++) {
                if (name == test_bp_tls13[j])
                    (*tls13Cnt)++;
                else if (name == test_bp_tls12[j])
                    (*tls12Cnt)++;
            }
        }
    }

    if (accept) {
        if (ssl_c != NULL) {
            test_brainpool_count(TLSX_Find(ssl_c->extensions,
                TLSX_SUPPORTED_GROUPS), &innerTls13Cnt, &innerTls12Cnt);
        }
        ExpectIntEQ(innerTls13Cnt, TEST_BP_CNT);
        ExpectIntEQ(innerTls12Cnt, 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_GetEchStatus(ssl_c), WOLFSSL_ECH_STATUS_ACCEPTED);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_o);
    return EXPECT_RESULT();
}

/* Lists the extension types of the first ClientHello with real ECH, or with
 * GREASE ECH when real is 0. */
static int test_bp_ech_ch_types(int real, word16* types, int* typeCnt)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);
    const byte* groups = NULL;
    word16 groupsLen = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    if (real) {
        ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
                    WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
                (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_bp_parse_ch(test_ctx.s_buff, test_ctx.s_len, types,
                typeCnt, &groups, &groupsLen), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A real ECH outer ClientHello orders its extensions like a GREASE one. */
static int test_brainpool_ech_order(void)
{
    EXPECT_DECLS;
    word16 realTypes[TEST_BP_MAX_EXTS];
    word16 greaseTypes[TEST_BP_MAX_EXTS];
    int realCnt = 0;
    int greaseCnt = 0;

    ExpectIntEQ(test_bp_ech_ch_types(1, realTypes, &realCnt), TEST_SUCCESS);
    ExpectIntEQ(test_bp_ech_ch_types(0, greaseTypes, &greaseCnt),
                TEST_SUCCESS);
    ExpectIntEQ(realCnt, greaseCnt);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(XMEMCMP(realTypes, greaseTypes,
                    (size_t)realCnt * sizeof(word16)), 0);
    }
    return EXPECT_RESULT();
}
#endif
#endif

/* The RFC 7027 brainpool codepoints are offered only when TLS 1.2 or older can
 * still be negotiated; TLS 1.3 uses the RFC 8734 ones. */
int test_TLSX_SupportedCurve_brainpool_downgrade(void)
{
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && defined(HAVE_SUPPORTED_CURVES) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_TLS13) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_ECC) && \
    defined(HAVE_ECC_BRAINPOOL) && ECC_MIN_KEY_SZ <= 256 && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES))
    int tls13Cnt = 0;
    int tls12Cnt = 0;

    ExpectIntEQ(test_brainpool_offer(wolfSSLv23_client_method, 0, 0, 0,
                &tls13Cnt, &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, TEST_BP_CNT);

    ExpectIntEQ(test_brainpool_offer(wolfSSLv23_client_method, 0,
                WOLFSSL_TLSV1_2, 0, &tls13Cnt, &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, TEST_BP_CNT);

    ExpectIntEQ(test_brainpool_offer(wolfSSLv23_client_method, 0,
                WOLFSSL_TLSV1_3, 0, &tls13Cnt, &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, 0);

    ExpectIntEQ(test_brainpool_offer(wolfSSLv23_client_method,
                WOLFSSL_TLSV1_3, 0, 0, &tls13Cnt, &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, 0);

    ExpectIntEQ(test_brainpool_offer(wolfTLSv1_3_client_method, 0, 0, 0,
                &tls13Cnt, &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, 0);

    ExpectIntEQ(test_brainpool_offer(wolfTLSv1_2_client_method, 0, 0, 0,
                &tls13Cnt, &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, 0);
    ExpectIntEQ(tls12Cnt, TEST_BP_CNT);

#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
    defined(WOLFSSL_WPAS_SMALL)
    ExpectIntEQ(test_brainpool_offer(wolfSSLv23_client_method, 0, 0,
                WOLFSSL_OP_NO_TLSv1 | WOLFSSL_OP_NO_TLSv1_1 |
                WOLFSSL_OP_NO_TLSv1_2, &tls13Cnt, &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, 0);
#ifndef NO_OLD_TLS
    ExpectIntEQ(test_brainpool_offer(wolfSSLv23_client_method, 0,
                WOLFSSL_TLSV1_1, WOLFSSL_OP_NO_TLSv1_2, &tls13Cnt, &tls12Cnt),
                TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, TEST_BP_CNT);
#ifdef WOLFSSL_ALLOW_TLSV10
    ExpectIntEQ(test_brainpool_offer(wolfSSLv23_client_method, 0,
                WOLFSSL_TLSV1, WOLFSSL_OP_NO_TLSv1_1 | WOLFSSL_OP_NO_TLSv1_2,
                &tls13Cnt, &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, TEST_BP_CNT);
#endif
#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(test_brainpool_offer(wolfDTLS_client_method, 0,
                WOLFSSL_DTLSV1, WOLFSSL_OP_NO_TLSv1_2, &tls13Cnt, &tls12Cnt),
                TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, TEST_BP_CNT);
#endif
#endif
#endif

#ifdef WOLFSSL_DTLS
    ExpectIntEQ(test_brainpool_offer(wolfDTLS_client_method, 0,
                WOLFSSL_DTLSV1_2, 0, &tls13Cnt, &tls12Cnt), TEST_SUCCESS);
#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
#else
    ExpectIntEQ(tls13Cnt, 0);
#endif
    ExpectIntEQ(tls12Cnt, TEST_BP_CNT);
#endif

#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(test_brainpool_offer(wolfDTLS_client_method, 0,
                WOLFSSL_DTLSV1_3, 0, &tls13Cnt, &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, 0);
#if defined(OPENSSL_EXTRA) || defined(HAVE_WEBSERVER) || \
    defined(WOLFSSL_WPAS_SMALL)
    ExpectIntEQ(test_brainpool_offer(wolfDTLS_client_method, 0, 0,
                WOLFSSL_OP_NO_TLSv1_3, &tls13Cnt, &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, 0);
    ExpectIntEQ(tls12Cnt, TEST_BP_CNT);
#endif
#endif

#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_SERVER_GROUPS_EXT)
    ExpectIntEQ(test_brainpool_server_offer(&tls13Cnt, &tls12Cnt),
                TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, 0);
#endif

#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && !defined(NO_WOLFSSL_SERVER)
    ExpectIntEQ(test_brainpool_ech_offer(wolfSSLv23_server_method, &tls13Cnt,
                &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, 0);

    ExpectIntEQ(test_brainpool_ech_offer(wolfTLSv1_2_server_method, &tls13Cnt,
                &tls12Cnt), TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, TEST_BP_CNT);

    ExpectIntEQ(test_brainpool_ech_hrr(1, &tls13Cnt, &tls12Cnt),
                TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, TEST_BP_CNT);

    ExpectIntEQ(test_brainpool_ech_hrr(0, &tls13Cnt, &tls12Cnt),
                TEST_SUCCESS);
    ExpectIntEQ(tls13Cnt, TEST_BP_CNT);
    ExpectIntEQ(tls12Cnt, TEST_BP_CNT);

    ExpectIntEQ(test_brainpool_ech_order(), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* The signature_algorithms_cert list is allocated only when a peer sends the
 * extension: first list, replacement, truncation, and release. */
int test_TLSX_SignatureAlgorithmsCert_parse(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS) && !defined(NO_CERTS) && !defined(WOLFSSL_NO_SIGALG) && \
    defined(HAVE_TLS_EXTENSIONS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    /* A local: WOLFSSL_SUITES() would resolve to the CTX suites all the
     * WOLFSSL objects share. */
    Suites suites;
    word16 i;
    /* Two more algorithms than the parser will keep. */
    byte tooLong[OPAQUE16_LEN + OPAQUE16_LEN + OPAQUE16_LEN +
                 WOLFSSL_MAX_SIGALGO + 2];
    /* signature_algorithms_cert (0x0032): ext len 6, list len 4, 2 algos. */
    const byte first[] = { 0x00, 0x32, 0x00, 0x06, 0x00, 0x04,
                           0x04, 0x03, 0x08, 0x04 };
    /* The same extension carrying three algorithms. */
    const byte second[] = { 0x00, 0x32, 0x00, 0x08, 0x00, 0x06,
                            0x08, 0x04, 0x04, 0x03, 0x02, 0x01 };

    XMEMSET(&suites, 0, sizeof(suites));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL) {
        ExpectNull(ssl->certHashSigAlgo);
        ExpectIntEQ(ssl->certHashSigAlgoSz, 0);
    }

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, first, (word16)sizeof(first),
                                         client_hello, &suites), 0);
    if (ssl != NULL) {
        ExpectNotNull(ssl->certHashSigAlgo);
        ExpectIntEQ(ssl->certHashSigAlgoSz, 4);
    }
    if ((ssl != NULL) && (ssl->certHashSigAlgo != NULL)) {
        ExpectIntEQ(XMEMCMP(ssl->certHashSigAlgo, first + 6, 4), 0);
    }

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, second, (word16)sizeof(second),
                                         client_hello, &suites), 0);
    if (ssl != NULL) {
        ExpectNotNull(ssl->certHashSigAlgo);
        ExpectIntEQ(ssl->certHashSigAlgoSz, 6);
    }
    if ((ssl != NULL) && (ssl->certHashSigAlgo != NULL)) {
        ExpectIntEQ(XMEMCMP(ssl->certHashSigAlgo, second + 6, 6), 0);
    }

    /* The clamp and the allocation size have to agree, or the copy runs off
     * the block. */
    tooLong[0] = 0x00;
    tooLong[1] = 0x32;
    c16toa((word16)(OPAQUE16_LEN + WOLFSSL_MAX_SIGALGO + 2), tooLong + 2);
    c16toa((word16)(WOLFSSL_MAX_SIGALGO + 2), tooLong + 4);
    for (i = 0; i < WOLFSSL_MAX_SIGALGO + 2; i++) {
        tooLong[OPAQUE16_LEN + OPAQUE16_LEN + OPAQUE16_LEN + i] = (byte)i;
    }
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, tooLong, (word16)sizeof(tooLong),
                                         client_hello, &suites), 0);
    if (ssl != NULL) {
        ExpectNotNull(ssl->certHashSigAlgo);
        ExpectIntEQ(ssl->certHashSigAlgoSz, WOLFSSL_MAX_SIGALGO);
    }
    if ((ssl != NULL) && (ssl->certHashSigAlgo != NULL)) {
        ExpectIntEQ(XMEMCMP(ssl->certHashSigAlgo,
            tooLong + OPAQUE16_LEN + OPAQUE16_LEN + OPAQUE16_LEN,
            WOLFSSL_MAX_SIGALGO), 0);
    }

    ExpectIntEQ(wolfSSL_clear(ssl), WOLFSSL_SUCCESS);
    if (ssl != NULL) {
        ExpectNull(ssl->certHashSigAlgo);
        ExpectIntEQ(ssl->certHashSigAlgoSz, 0);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* The formats live in a counted array that doubles when it fills. No in-tree
 * caller reaches the growth path, so drive wolfssl_local_TLSX_UsePointFormat()
 * directly. */
int test_TLSX_PointFormat_list(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && \
    (defined(HAVE_ECC) || defined(HAVE_CURVE25519) || \
     defined(HAVE_CURVE448))
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    TLSX** exts = NULL;
    TLSX* extension = NULL;
    PointFormats* formats = NULL;
    void* heap = NULL;
    int ret;
    int i;

#ifndef WOLFSSL_NO_TLS12
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
#else
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL) {
        exts = &ssl->extensions;
        heap = ssl->heap;
        ExpectNull(TLSX_Find(ssl->extensions, TLSX_EC_POINT_FORMATS));
    }
    if (exts == NULL) {
        /* ssl is NULL too, so there is nothing else to release. */
        wolfSSL_CTX_free(ctx);
        return EXPECT_RESULT();
    }

    /* The three formats RFC 8422 defines, then a repeat of the first. */
    ExpectIntEQ(wolfssl_local_TLSX_UsePointFormat(exts,
        WOLFSSL_EC_PF_UNCOMPRESSED, heap), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfssl_local_TLSX_UsePointFormat(exts, 1, heap),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfssl_local_TLSX_UsePointFormat(exts, 2, heap),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfssl_local_TLSX_UsePointFormat(exts,
        WOLFSSL_EC_PF_UNCOMPRESSED, heap), WOLFSSL_SUCCESS);
    ExpectNotNull(extension = TLSX_Find(*exts, TLSX_EC_POINT_FORMATS));
    if (extension != NULL)
        formats = (PointFormats*)extension->data;
    ExpectNotNull(formats);
    /* The repeat is dropped, and four is still enough. */
    ExpectIntEQ(formats == NULL ? -1 : (int)formats->count, 3);
    ExpectIntEQ(formats == NULL ? -1 : (int)formats->cap, 4);
    if (formats != NULL) {
        ExpectIntEQ(formats->format[0], WOLFSSL_EC_PF_UNCOMPRESSED);
        ExpectIntEQ(formats->format[1], 1);
        ExpectIntEQ(formats->format[2], 2);
    }

    /* Past the initial capacity the list grows and keeps what it held. */
    for (i = 3; EXPECT_SUCCESS() && (i < 10); i++) {
        ExpectIntEQ(wolfssl_local_TLSX_UsePointFormat(exts, (byte)i, heap),
                    WOLFSSL_SUCCESS);
    }
    if (extension != NULL)
        formats = (PointFormats*)extension->data;
    ExpectNotNull(formats);
    ExpectIntEQ(formats == NULL ? -1 : (int)formats->count, 10);
    ExpectIntGE(formats == NULL ? -1 : (int)formats->cap, 10);
    if (formats != NULL) {
        ExpectIntEQ(formats->format[0], WOLFSSL_EC_PF_UNCOMPRESSED);
        ExpectIntEQ(formats->format[9], 9);
    }

    /* The bound is internal to src/tls.c, so discover it. 256 values exceed
     * any bound a byte capacity can hold. */
    ret = WOLFSSL_SUCCESS;
    for (i = 10; (ret == WOLFSSL_SUCCESS) && (i < 256); i++)
        ret = wolfssl_local_TLSX_UsePointFormat(exts, (byte)i, heap);
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    if (extension != NULL)
        formats = (PointFormats*)extension->data;
    ExpectNotNull(formats);
    /* The refused insert leaves the list full. */
    if (formats != NULL)
        ExpectIntEQ((int)formats->count, (int)formats->cap);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* The requested code is held in the extension and a response must match. */
int test_TLSX_MaxFragment_value(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MAX_FRAGMENT) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_TLS) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_OLD_UNSUPPORTED_EXTENSION)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    TLSX* extension = NULL;
    Suites* suites = NULL;
    /* max_fragment_length (0x0001), ext len 0x0001, code 2 (2^10 bytes) */
    const byte match[] = { 0x00, 0x01, 0x00, 0x01, 0x02 };
    /* Same extension carrying a code the client never asked for. */
    const byte differs[] = { 0x00, 0x01, 0x00, 0x01, 0x03 };

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_UseMaxFragment(ssl, WOLFSSL_MFL_2_10),
                WOLFSSL_SUCCESS);

    if (ssl != NULL)
        extension = TLSX_Find(ssl->extensions, TLSX_MAX_FRAGMENT_LENGTH);
    ExpectNotNull(extension);
    ExpectIntEQ(extension == NULL ? -1 : (int)(byte)extension->val,
                WOLFSSL_MFL_2_10);
    ExpectNull(extension == NULL ? (void*)1 : extension->data);

    /* A server response carrying the requested code is accepted. */
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, match, (word16)sizeof(match),
                                         server_hello, suites), 0);
    if (ssl != NULL) {
        ExpectIntEQ(ssl->max_fragment, 1024);
        if (ssl->session != NULL)
            ExpectIntEQ(ssl->session->mfl, WOLFSSL_MFL_2_10);
    }
    wolfSSL_free(ssl);
    ssl = NULL;

    /* One carrying a different code is rejected. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_UseMaxFragment(ssl, WOLFSSL_MFL_2_10),
                WOLFSSL_SUCCESS);
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, differs, (word16)sizeof(differs),
                                         server_hello, suites),
                WC_NO_ERR_TRACE(UNKNOWN_MAX_FRAG_LEN_E));
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    /* The same lookup finds a request configured on the context. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_UseMaxFragment(ctx, WOLFSSL_MFL_2_10),
                WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, match, (word16)sizeof(match),
                                         server_hello, suites), 0);
    wolfSSL_free(ssl);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Appending keeps every group the build accepts, in order, and drops a
 * repeat. */
int test_TLSX_SupportedCurve_append(void)
{
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_TLS_EXTENSIONS)
    /* Every standalone group the API knows; a build rejects the rest. */
    static const word16 known[] = {
        WOLFSSL_ECC_SECP160K1, WOLFSSL_ECC_SECP160R1, WOLFSSL_ECC_SECP160R2,
        WOLFSSL_ECC_SECP192K1, WOLFSSL_ECC_SECP192R1, WOLFSSL_ECC_SECP224K1,
        WOLFSSL_ECC_SECP224R1, WOLFSSL_ECC_SECP256K1, WOLFSSL_ECC_SECP256R1,
        WOLFSSL_ECC_SECP384R1, WOLFSSL_ECC_SECP521R1,
        WOLFSSL_ECC_BRAINPOOLP256R1, WOLFSSL_ECC_BRAINPOOLP384R1,
        WOLFSSL_ECC_BRAINPOOLP512R1, WOLFSSL_ECC_SM2P256V1,
        WOLFSSL_ECC_X25519, WOLFSSL_ECC_X448,
        WOLFSSL_FFDHE_2048, WOLFSSL_FFDHE_3072, WOLFSSL_FFDHE_4096,
        WOLFSSL_FFDHE_6144, WOLFSSL_FFDHE_8192,
        WOLFSSL_ML_KEM_512, WOLFSSL_ML_KEM_768, WOLFSSL_ML_KEM_1024,
        WOLFSSL_KYBER_LEVEL1, WOLFSSL_KYBER_LEVEL3, WOLFSSL_KYBER_LEVEL5
    };
    word16 added[sizeof(known) / sizeof(known[0])];
    word16 addedCnt = 0;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    TLSX* extension = NULL;
    SupportedCurves* curves = NULL;
    word16 i;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    for (i = 0; (ssl != NULL) && (i < sizeof(known) / sizeof(known[0])); i++) {
        if (wolfSSL_UseSupportedCurve(ssl, known[i]) == WOLFSSL_SUCCESS)
            added[addedCnt++] = known[i];
    }
    ExpectIntGT(addedCnt, 0);
    /* A repeat is dropped rather than appended. */
    if (addedCnt > 0) {
        ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl, added[0]),
                    WOLFSSL_SUCCESS);
    }

    if (ssl != NULL)
        extension = TLSX_Find(ssl->extensions, TLSX_SUPPORTED_GROUPS);
    ExpectNotNull(extension);
    if (extension != NULL)
        curves = (SupportedCurves*)extension->data;
    ExpectNotNull(curves);
    ExpectIntEQ(curves == NULL ? -1 : (int)curves->count, (int)addedCnt);
    ExpectIntLE(curves == NULL ? 1 : (int)curves->count,
                curves == NULL ? 0 : (int)curves->cap);
    for (i = 0; (curves != NULL) && (i < addedCnt); i++) {
        ExpectIntEQ(curves->name[i], added[i]);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Growing past the initial capacity, driven through the RFC 7919 rule: an
 * FFDHE codepoint is kept even when this build has no such group. */
int test_TLSX_SupportedCurve_grow(void)
{
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_TLS_EXTENSIONS) && \
    !defined(NO_DH) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_SERVER)
    /* FFDHE range (256..511) codepoints no build implements, so every one
     * of them takes the keep path. */
    #define TEST_GROW_CNT 128
    #define TEST_GROW_FIRST 0x0140
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    Suites* suites = NULL;
    TLSX* extension = NULL;
    SupportedCurves* curves = NULL;
    byte peerList[6 + TEST_GROW_CNT * 2];
    const byte oneName[] = { 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x01, 0x40 };
    int initCap = -1;
    word16 i;

    /* supported_groups (0x000a), extension length, list length, names. */
    peerList[0] = 0x00;
    peerList[1] = 0x0a;
    peerList[2] = (byte)(((2 + TEST_GROW_CNT * 2) >> 8) & 0xff);
    peerList[3] = (byte)((2 + TEST_GROW_CNT * 2) & 0xff);
    peerList[4] = (byte)(((TEST_GROW_CNT * 2) >> 8) & 0xff);
    peerList[5] = (byte)((TEST_GROW_CNT * 2) & 0xff);
    for (i = 0; i < TEST_GROW_CNT; i++) {
        peerList[6 + i * 2] = (byte)(((TEST_GROW_FIRST + i) >> 8) & 0xff);
        peerList[7 + i * 2] = (byte)((TEST_GROW_FIRST + i) & 0xff);
    }

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));

    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, oneName, (word16)sizeof(oneName),
                                         client_hello, suites), 0);
    if (ssl != NULL)
        extension = TLSX_Find(ssl->extensions, TLSX_SUPPORTED_GROUPS);
    ExpectNotNull(extension);
    if (extension != NULL)
        curves = (SupportedCurves*)extension->data;
    ExpectNotNull(curves);
    if (curves != NULL)
        initCap = (int)curves->cap;
    ExpectIntGT(initCap, 0);
    wolfSSL_free(ssl);
    ssl = NULL;
    extension = NULL;
    curves = NULL;

    /* No list of our own, so the peer's names are the ones stored. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, peerList,
                                         (word16)sizeof(peerList), client_hello,
                                         suites), 0);

    if (ssl != NULL)
        extension = TLSX_Find(ssl->extensions, TLSX_SUPPORTED_GROUPS);
    ExpectNotNull(extension);
    if (extension != NULL)
        curves = (SupportedCurves*)extension->data;
    ExpectNotNull(curves);

    ExpectIntEQ(curves == NULL ? -1 : (int)curves->count, TEST_GROW_CNT);
    ExpectIntGE(curves == NULL ? -1 : (int)curves->cap, TEST_GROW_CNT);
    ExpectIntGT(curves == NULL ? -1 : (int)curves->cap, initCap);
    for (i = 0; (curves != NULL) && (i < TEST_GROW_CNT); i++) {
        ExpectIntEQ(curves->name[i], TEST_GROW_FIRST + i);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    #undef TEST_GROW_CNT
    #undef TEST_GROW_FIRST
#endif
    return EXPECT_RESULT();
}

/* The intersection a server keeps when it has its own list: common groups in
 * the peer's order, repeats and unknown groups dropped. */
int test_TLSX_SupportedCurve_intersection(void)
{
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS) && \
    defined(HAVE_SUPPORTED_CURVES) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_ECC) && !defined(NO_ECC_SECP) && ECC_MIN_KEY_SZ <= 256 && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
    (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
    (!defined(NO_WOLFSSL_SERVER) || (defined(WOLFSSL_TLS13) && \
                                     !defined(WOLFSSL_NO_SERVER_GROUPS_EXT)))
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    Suites* suites = NULL;
    TLSX* extension = NULL;
    SupportedCurves* curves = NULL;
    /* supported_groups: secp384r1 (0x0018), an unknown 0xeeee, secp384r1
     * again, secp256r1 (0x0017) */
    const byte peerList[] = { 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08,
                              0x00, 0x18, 0xee, 0xee, 0x00, 0x18, 0x00, 0x17 };
    /* supported_groups (0x000a), ext len 0x0004, list len 0x0002, 0xeeee */
    const byte noCommon[] = { 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0xee, 0xee };
#ifdef WOLFSSL_TLS13
    /* The same plus a key_share (0x0033) with no shares, which TLS 1.3
     * requires alongside supported_groups. */
    const byte noCommon13[] = { 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0xee, 0xee,
                                0x00, 0x33, 0x00, 0x02, 0x00, 0x00 };
#endif
    /* FFDHE codepoints this build lacks, interleaved with common groups. */
    const byte ffdheMix[] = { 0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08,
                              0x00, 0x18, 0x01, 0x03, 0x00, 0x17, 0x01, 0x04 };

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    /* Our own list, least preferred group of the two last. */
    ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl, WOLFSSL_ECC_SECP256R1),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl, WOLFSSL_ECC_SECP384R1),
                WOLFSSL_SUCCESS);
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, peerList,
                                         (word16)sizeof(peerList), client_hello,
                                         suites), 0);
    if (ssl != NULL)
        extension = TLSX_Find(ssl->extensions, TLSX_SUPPORTED_GROUPS);
    ExpectNotNull(extension);
    if (extension != NULL)
        curves = (SupportedCurves*)extension->data;
    ExpectNotNull(curves);
    /* Both common groups kept, in the peer's order, the repeat dropped. */
    ExpectIntEQ(curves == NULL ? -1 : (int)curves->count, 2);
    ExpectIntEQ(curves == NULL ? 0 : curves->name[0], WOLFSSL_ECC_SECP384R1);
    ExpectIntEQ(curves == NULL ? 0 : curves->name[1], WOLFSSL_ECC_SECP256R1);
    wolfSSL_free(ssl);
    ssl = NULL;

    /* No group in common is fatal before TLS 1.3, which has no HRR. */
    extension = NULL;
    curves = NULL;
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl, WOLFSSL_ECC_SECP256R1),
                WOLFSSL_SUCCESS);
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, noCommon,
                                         (word16)sizeof(noCommon), client_hello,
                                         suites),
                WC_NO_ERR_TRACE(ECC_CURVE_ERROR));
    wolfSSL_free(ssl);
    ssl = NULL;

    /* RFC 7919 Section 4: the first FFDHE codepoint this build lacks is kept,
     * in the peer's order. */
    extension = NULL;
    curves = NULL;
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl, WOLFSSL_ECC_SECP256R1),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl, WOLFSSL_ECC_SECP384R1),
                WOLFSSL_SUCCESS);
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, ffdheMix,
                                         (word16)sizeof(ffdheMix), client_hello,
                                         suites), 0);
    if (ssl != NULL)
        extension = TLSX_Find(ssl->extensions, TLSX_SUPPORTED_GROUPS);
    ExpectNotNull(extension);
    if (extension != NULL)
        curves = (SupportedCurves*)extension->data;
    ExpectNotNull(curves);
#if !defined(NO_DH) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(HAVE_FFDHE_6144)
    ExpectIntEQ(curves == NULL ? -1 : (int)curves->count, 3);
    ExpectIntEQ(curves == NULL ? 0 : curves->name[0], WOLFSSL_ECC_SECP384R1);
    ExpectIntEQ(curves == NULL ? 0 : curves->name[1], WOLFSSL_FFDHE_6144);
    ExpectIntEQ(curves == NULL ? 0 : curves->name[2], WOLFSSL_ECC_SECP256R1);
#else
    /* Otherwise the FFDHE entry depends on the build, but both ECC groups
     * are kept and secp384r1 leads. */
    ExpectIntGE(curves == NULL ? -1 : (int)curves->count, 2);
    ExpectIntEQ(curves == NULL ? 0 : curves->name[0], WOLFSSL_ECC_SECP384R1);
    if (curves != NULL) {
        word16 j;
        for (j = 0; j < curves->count; j++) {
            if (curves->name[j] == WOLFSSL_ECC_SECP256R1)
                break;
        }
        ExpectIntLT(j, curves->count);
    }
#endif
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

#ifdef WOLFSSL_TLS13
    /* TLS 1.3 can answer with an HRR, so no common group is not an error. */
    extension = NULL;
    curves = NULL;
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl, WOLFSSL_ECC_SECP256R1),
                WOLFSSL_SUCCESS);
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, noCommon13,
                                         (word16)sizeof(noCommon13),
                                         client_hello, suites), 0);
    if (ssl != NULL)
        extension = TLSX_Find(ssl->extensions, TLSX_SUPPORTED_GROUPS);
    ExpectNotNull(extension);
    if (extension != NULL)
        ExpectNull(extension->data);
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
#endif
#endif
    return EXPECT_RESULT();
}

/* The server keeps the first group in its own preference order that the client
 * also offered, within the configured DH bounds. */
int test_TLSX_SupportedFFDHE_Set(void)
{
    EXPECT_DECLS;
#if !defined(NO_TLS) && !defined(NO_DH) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SUPPORTED_CURVES) && \
    defined(HAVE_TLS_EXTENSIONS) && defined(HAVE_FFDHE) && \
    defined(HAVE_FFDHE_2048) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    WOLFSSL_MIN_DHKEY_BITS <= 2048 && WOLFSSL_MAX_DHKEY_BITS >= 2048
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    Suites* suites = NULL;
    /* supported_groups (0x000a), ext len 0x0004, list len 0x0002,
     * ffdhe2048 (0x0100) */
    const byte ffdheOnly[] = { 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02,
                               0x01, 0x00 };
    /* The same extension carrying secp256r1 (0x0017) instead. */
    const byte noFfdhe[] = { 0x00, 0x0a, 0x00, 0x04, 0x00, 0x02,
                             0x00, 0x17 };
#if defined(HAVE_FFDHE_3072) && WOLFSSL_MAX_DHKEY_BITS >= 3072
    /* ffdhe2048 then ffdhe3072 (0x0101). */
    const byte ffdheBoth[] = { 0x00, 0x0a, 0x00, 0x06, 0x00, 0x04,
                               0x01, 0x00, 0x01, 0x01 };
#ifdef WOLFSSL_TLS13
    int setGroups[] = { WOLFSSL_FFDHE_2048, WOLFSSL_FFDHE_3072 };
#endif
#endif

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
                CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
                CERT_FILETYPE), WOLFSSL_SUCCESS);

    /* The one group both sides have is selected. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, ffdheOnly,
                                         (word16)sizeof(ffdheOnly),
                                         client_hello, suites), 0);
    ExpectIntEQ(wolfssl_local_TLSX_SupportedFFDHE_Set(ssl), 0);
    if (ssl != NULL) {
        ExpectIntEQ(ssl->namedGroup, WOLFSSL_FFDHE_2048);
        ExpectIntEQ(ssl->options.haveDH, 1);
        ExpectIntEQ((int)ssl->buffers.serverDH_P.length, 2048 / 8);
        ExpectNotNull(ssl->buffers.serverDH_G.buffer);
        /* Without public FFDHE parameters the group's P and G are copied. */
#ifdef HAVE_PUBLIC_FFDHE
        ExpectIntEQ(ssl->buffers.weOwnDH, 0);
#else
        ExpectIntEQ(ssl->buffers.weOwnDH, 1);
#endif
    }
    wolfSSL_free(ssl);
    ssl = NULL;
    suites = NULL;

    /* A floor above the only common group selects nothing, and that is
     * success. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_SetMinDhKey_Sz(ssl, 8192), WOLFSSL_SUCCESS);
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, ffdheOnly,
                                         (word16)sizeof(ffdheOnly),
                                         client_hello, suites), 0);
    ExpectIntEQ(wolfssl_local_TLSX_SupportedFFDHE_Set(ssl), 0);
    if (ssl != NULL) {
        ExpectIntEQ(ssl->options.haveDH, 0);
        ExpectNull(ssl->buffers.serverDH_P.buffer);
    }
    wolfSSL_free(ssl);
    ssl = NULL;
    suites = NULL;

#if defined(HAVE_FFDHE_3072) && WOLFSSL_MAX_DHKEY_BITS >= 3072
    /* The server's order decides: 3072 wins though the client lists it
     * second. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, ffdheBoth,
                                         (word16)sizeof(ffdheBoth),
                                         client_hello, suites), 0);
    ExpectIntEQ(wolfssl_local_TLSX_SupportedFFDHE_Set(ssl), 0);
    if (ssl != NULL)
        ExpectIntEQ(ssl->namedGroup, WOLFSSL_FFDHE_3072);
    wolfSSL_free(ssl);
    ssl = NULL;
    suites = NULL;

#ifdef WOLFSSL_TLS13
    /* A list from wolfSSL_set_groups() replaces the default order. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_groups(ssl, setGroups,
                (int)(sizeof(setGroups) / sizeof(setGroups[0]))),
                WOLFSSL_SUCCESS);
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, ffdheBoth,
                                         (word16)sizeof(ffdheBoth),
                                         client_hello, suites), 0);
    ExpectIntEQ(wolfssl_local_TLSX_SupportedFFDHE_Set(ssl), 0);
    if (ssl != NULL)
        ExpectIntEQ(ssl->namedGroup, WOLFSSL_FFDHE_2048);
    wolfSSL_free(ssl);
    ssl = NULL;
    suites = NULL;
#endif
#endif

    /* No FFDHE codepoint on offer: nothing touches the DH state. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, noFfdhe, (word16)sizeof(noFfdhe),
                                         client_hello, suites), 0);
    ExpectIntEQ(wolfssl_local_TLSX_SupportedFFDHE_Set(ssl), 0);
    if (ssl != NULL) {
        ExpectIntEQ(ssl->options.haveDH, 0);
        ExpectIntEQ(ssl->namedGroup, 0);
    }
    wolfSSL_free(ssl);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* When the client does not offer the group this build prefers, the server swaps
 * its own list in and marks it for sending back in EncryptedExtensions. */
int test_TLSX_SupportedCurve_check_priority(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_SERVER_GROUPS_EXT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && \
    !defined(NO_TLS) && defined(HAVE_SUPPORTED_CURVES) && \
    defined(HAVE_ECC) && !defined(NO_ECC_SECP) && ECC_MIN_KEY_SZ <= 256 && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES))
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    TLSX* extension = NULL;
    SupportedCurves* curves = NULL;
    word16 preferred = 0;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, eccCertFile,
                CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, eccKeyFile,
                CERT_FILETYPE), WOLFSSL_SUCCESS);

    /* The client offers only a private-use codepoint, so our own list goes
     * back. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL) {
        ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl, WOLFSSL_ECC_SECP256R1),
                    WOLFSSL_SUCCESS);
        extension = TLSX_Find(ssl->extensions, TLSX_SUPPORTED_GROUPS);
    }
    ExpectNotNull(extension);
    if (extension != NULL)
        curves = (SupportedCurves*)extension->data;
    ExpectNotNull(curves);
    /* The public API rejects an unsupported name, so store it directly. */
    if (curves != NULL)
        curves->name[0] = 0xeeee;
    ExpectIntEQ(wolfssl_local_TLSX_SupportedCurve_CheckPriority(ssl), 0);
    if (extension != NULL)
        ExpectIntEQ(extension->resp, 1);
    if ((extension != NULL) && (extension->data != NULL)) {
        curves = (SupportedCurves*)extension->data;
        /* Our own list replaced the client's, so the codepoint is gone. */
        ExpectIntGT((int)curves->count, 0);
        if (curves->count > 0)
            preferred = curves->name[0];
        ExpectIntNE(preferred, 0xeeee);
    }
    wolfSSL_free(ssl);
    ssl = NULL;

    /* The client now offers the preferred group, so nothing is sent back. */
    extension = NULL;
    curves = NULL;
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL) {
        ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl, WOLFSSL_ECC_SECP256R1),
                    WOLFSSL_SUCCESS);
        extension = TLSX_Find(ssl->extensions, TLSX_SUPPORTED_GROUPS);
    }
    ExpectNotNull(extension);
    if (extension != NULL)
        curves = (SupportedCurves*)extension->data;
    ExpectNotNull(curves);
    if ((curves != NULL) && (preferred != 0))
        curves->name[0] = preferred;
    ExpectIntEQ(wolfssl_local_TLSX_SupportedCurve_CheckPriority(ssl), 0);
    if (extension != NULL)
        ExpectIntEQ(extension->resp, 0);
    if ((extension != NULL) && (extension->data != NULL)) {
        curves = (SupportedCurves*)extension->data;
        ExpectIntEQ((int)curves->count, 1);
        ExpectIntEQ(curves->name[0], preferred);
    }
    wolfSSL_free(ssl);
    ssl = NULL;

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_ECC_BRAINPOOL) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
static int test_tls_ext_group_count(WOLFSSL* ssl, word16 name)
{
    TLSX* ext = TLSX_Find(ssl->extensions, TLSX_SUPPORTED_GROUPS);
    SupportedCurves* curves = NULL;
    int cnt = 0;
    word16 i;

    if (ext != NULL)
        curves = (SupportedCurves*)ext->data;
    for (i = 0; (curves != NULL) && (i < curves->count); i++) {
        if (curves->name[i] == name)
            cnt++;
    }
    return cnt;
}
#endif

/* The default list follows the version: RFC 7027 brainpool groups for TLS 1.2,
 * RFC 8734 ones for TLS 1.3, both when TLS 1.3 may fall back to TLS 1.2, and
 * no ML-KEM groups for TLS 1.2. */
int test_TLSX_SupportedGroups_default_filter(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_ECC_BRAINPOOL) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
    const method_provider methods[] = { wolfTLSv1_2_client_method,
        wolfTLSv1_3_client_method, wolfSSLv23_client_method };
    const int want12[] = { 1, 0, 1 };
    const int want13[] = { 0, 1, 1 };
    int m;

    for (m = 0; m < (int)(sizeof(methods) / sizeof(methods[0])); m++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_c = NULL;
        WOLFSSL_CTX* ctx_s = NULL;
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* ssl_s = NULL;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s, methods[m], wolfSSLv23_server_method), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        if (ssl_c != NULL) {
            ExpectIntEQ(test_tls_ext_group_count(ssl_c,
                        WOLFSSL_ECC_BRAINPOOLP256R1), want12[m]);
            ExpectIntEQ(test_tls_ext_group_count(ssl_c,
                        WOLFSSL_ECC_BRAINPOOLP256R1TLS13), want13[m]);
            if (want13[m] == 0) {
                ExpectIntEQ(test_tls_ext_group_count(ssl_c,
                            WOLFSSL_ML_KEM_768), 0);
                ExpectIntEQ(test_tls_ext_group_count(ssl_c,
                            WOLFSSL_X25519MLKEM768), 0);
                ExpectIntEQ(test_tls_ext_group_count(ssl_c,
                            WOLFSSL_SECP256R1MLKEM768), 0);
            }
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* RFC 8422 Section 5.1.2: a client that sends the ec_point_formats extension
 * MUST include the uncompressed (0) point format. When the uncompressed format
 * is omitted the server records this (ssl->options.peerNoUncompPF) during
 * parsing so the handshake can be aborted with an illegal_parameter alert if
 * the client also advertised ECC named groups.
 *
 *  - A list that contains the uncompressed format must clear the flag.
 *  - A list that omits the uncompressed format must set the flag.
 */
int test_TLSX_PointFormat_uncompressed_required(void)
{
    EXPECT_DECLS;
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_TLS) && defined(HAVE_SUPPORTED_CURVES) && \
    defined(HAVE_TLS_EXTENSIONS) && !defined(WOLFSSL_NO_TLS12)
    /* This exercises the server's parsing of a received ClientHello: the
     * relevant code path (TLSX_PointFormat_Parse) is selected by the message
     * type passed to wolfssl_local_TLSX_Parse (client_hello => isRequest), not
     * by the side of the WOLFSSL object. A client-side WOLFSSL is used purely
     * as the parse vehicle because creating a server-side WOLFSSL would require
     * a certificate to be loaded first (NO_PRIVATE_KEY otherwise). The server
     * build is required because TLSX_PointFormat_Parse (the PF_PARSE dispatch
     * macro) is compiled to a no-op when NO_WOLFSSL_SERVER is defined. */
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    Suites* suites = NULL;
    /* ec_point_formats (0x000b), ext len 0x0002, list len 0x01,
     * format 0x00 (uncompressed) */
    const byte withUncomp[]  = { 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00 };
    /* ec_point_formats (0x000b), ext len 0x0002, list len 0x01,
     * format 0x01 (ansiX962_compressed_prime, uncompressed omitted) */
    const byte noUncomp[]    = { 0x00, 0x0b, 0x00, 0x02, 0x01, 0x01 };
    /* As above but with two compressed formats and no uncompressed. */
    const byte noUncomp2[]   = { 0x00, 0x0b, 0x00, 0x03, 0x02, 0x01, 0x02 };

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));

    /* A list containing the uncompressed format leaves the flag clear and
     * still adds the uncompressed format to the response. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, withUncomp,
                                         (word16)sizeof(withUncomp),
                                         client_hello, suites), 0);
    if (ssl != NULL)
        ExpectIntEQ(ssl->options.peerNoUncompPF, 0);
    ExpectNotNull(TLSX_Find(ssl->extensions, TLSX_EC_POINT_FORMATS));
    wolfSSL_free(ssl);
    ssl = NULL;

    /* A single-entry list that omits the uncompressed format sets the flag. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, noUncomp,
                                         (word16)sizeof(noUncomp), client_hello,
                                         suites), 0);
    if (ssl != NULL)
        ExpectIntEQ(ssl->options.peerNoUncompPF, 1);
    wolfSSL_free(ssl);
    ssl = NULL;

    /* A multi-entry list that omits the uncompressed format sets the flag. */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    if (ssl != NULL)
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, noUncomp2,
                                         (word16)sizeof(noUncomp2),
                                         client_hello, suites), 0);
    if (ssl != NULL)
        ExpectIntEQ(ssl->options.peerNoUncompPF, 1);
    wolfSSL_free(ssl);
    ssl = NULL;

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* ------------------------------------------------------------------------- */
/* Tests for the native certificate_authorities API                          */
/* ------------------------------------------------------------------------- */

#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && defined(WOLFSSL_TLS13)

/* Minimal valid DER X.509 Name contents: RDN set containing CN=<byte>. 12 bytes.
 * The outer SEQUENCE header is added by the library on the wire. Varying byte
 * 11 yields a unique, parseable DN without touching the outer length. */
static const byte kMinDnTemplate[] = {
    0x31, 0x0A, 0x30, 0x08, 0x06, 0x03,
    0x55, 0x04, 0x03, 0x0C, 0x01, 0x41
};

static void make_min_dn(byte* out, byte tag)
{
    XMEMCPY(out, kMinDnTemplate, sizeof(kMinDnTemplate));
    out[11] = tag;
}

#endif

int test_wolfSSL_UseCertificateAuthority_args(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && defined(WOLFSSL_TLS13)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte dn[sizeof(kMinDnTemplate)];

    make_min_dn(dn, 'X');

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL ssl / ctx */
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(NULL, dn, sizeof(dn)),
            BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(NULL, dn, sizeof(dn)),
            BAD_FUNC_ARG);

    /* NULL dn */
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, NULL, 5), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx, NULL, 5),
            BAD_FUNC_ARG);

    /* dnSz == 0 */
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, dn, 0), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx, dn, 0), BAD_FUNC_ARG);

    /* dnSz above the content limit */
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, dn, 0xFFFCU),
            BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, dn, 0x10000U),
            BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, dn, 0xFFFFFFFFU),
            BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx, dn, 0x10000U),
            BAD_FUNC_ARG);

    /* Valid */
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, dn, sizeof(dn)), 0);
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx, dn, sizeof(dn)), 0);

    /* Clear accepts NULL and may be called repeatedly */
    wolfSSL_ClearCertificateAuthorities(NULL);
    wolfSSL_CTX_ClearCertificateAuthorities(NULL);
    wolfSSL_ClearCertificateAuthorities(ssl);
    wolfSSL_ClearCertificateAuthorities(ssl);
    wolfSSL_CTX_ClearCertificateAuthorities(ctx);
    wolfSSL_CTX_ClearCertificateAuthorities(ctx);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_UseCertificateAuthority_size_limits(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && defined(WOLFSSL_TLS13)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte* bigDn = NULL;
    byte oneByte = 0x30;
    unsigned int maxSz = WOLFSSL_MAX_16BIT - MAX_SEQ_SZ;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Minimum: 1 byte */
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, &oneByte, 1), 0);
    wolfSSL_ClearCertificateAuthorities(ssl);

    /* The API caps content at WOLFSSL_MAX_16BIT - MAX_SEQ_SZ (wire entry
     * length is word16 and must include the DER SEQUENCE header added by
     * the library). */
    ExpectNotNull(bigDn =
            (byte*)XMALLOC(maxSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (bigDn != NULL)
        XMEMSET(bigDn, 0x42, maxSz);

    /* Just under the limit */
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, bigDn, maxSz - 1), 0);
    wolfSSL_ClearCertificateAuthorities(ssl);

    /* Exactly at the limit */
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, bigDn, maxSz), 0);
    wolfSSL_ClearCertificateAuthorities(ssl);

    /* Just over the limit */
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, bigDn, maxSz + 1),
            BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl, bigDn, 0x10000U),
            BAD_FUNC_ARG);

    /* Same checks on the CTX */
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx, bigDn, maxSz), 0);
    wolfSSL_CTX_ClearCertificateAuthorities(ctx);
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx, bigDn, maxSz + 1),
            BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx, bigDn, 0x10000U),
            BAD_FUNC_ARG);

    XFREE(bigDn, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_UseCertificateAuthority_counts(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    /* Add many names through the public API, run a handshake, and verify
     * the server's peer count matches what the client added. */
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_cli = NULL;
    WOLFSSL_CTX* ctx_srv = NULL;
    WOLFSSL* ssl_cli = NULL;
    WOLFSSL* ssl_srv = NULL;
    byte dn[sizeof(kMinDnTemplate)];
    int i;
    const int count = 200;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(0, test_memio_setup(&test_ctx, &ctx_cli, &ctx_srv,
            &ssl_cli, &ssl_srv, wolfTLSv1_3_client_method,
            wolfTLSv1_3_server_method));

    for (i = 0; i < count; i++) {
        make_min_dn(dn, (byte)(i & 0x7F));
        ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl_cli, dn, sizeof(dn)),
                0);
    }

    /* Clear wipes the list: a handshake started fresh afterward sends zero
     * names. We verify the full cycle below. */
    wolfSSL_ClearCertificateAuthorities(ssl_cli);
    wolfSSL_ClearCertificateAuthorities(ssl_cli); /* idempotent */

    /* Re-populate with the final count. */
    for (i = 0; i < count; i++) {
        make_min_dn(dn, (byte)(i & 0x7F));
        ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl_cli, dn, sizeof(dn)),
                0);
    }

    ExpectIntEQ(0, test_memio_do_handshake(ssl_cli, ssl_srv, 10, NULL));
    ExpectIntEQ(wolfSSL_GetPeerCertificateAuthorityCount(ssl_srv), count);

    wolfSSL_free(ssl_cli);
    wolfSSL_CTX_free(ctx_cli);
    wolfSSL_free(ssl_srv);
    wolfSSL_CTX_free(ctx_srv);
#endif
    return EXPECT_RESULT();
}

/* RFC 8446 4.2.4: authorities is a DistinguishedName<3..2^16-1>, so a
 * certificate_authorities extension carrying an empty vector is a framing
 * error rather than a request with no authorities. */
int test_TLSX_certificate_authorities_empty_vector(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && defined(WOLFSSL_TLS13)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    Suites* suites = NULL;
    /* certificate_authorities with a zero-length authorities vector. */
    static const byte emptyVector[] = {
        0x00, 0x2F,                 /* extension type = 47              */
        0x00, 0x02,                 /* extension length = 2             */
        0x00, 0x00                  /* authorities length = 0           */
    };

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    /* The extension is only parsed on a TLS 1.3 connection. */
    if (ssl != NULL) {
        ssl->version.major = SSLv3_MAJOR;
        ssl->version.minor = TLSv1_3_MINOR;
        suites = (Suites*)WOLFSSL_SUITES(ssl);
    }

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl, emptyVector,
                                         (word16)sizeof(emptyVector),
                                         certificate_request, suites),
                WC_NO_ERR_TRACE(BUFFER_ERROR));
    ExpectIntEQ(wolfSSL_GetPeerCertificateAuthorityCount(ssl), 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_GetPeerCertificateAuthority_empty(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && defined(WOLFSSL_TLS13)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    unsigned char buf[16];

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL ssl */
    ExpectIntEQ(wolfSSL_GetPeerCertificateAuthorityCount(NULL), 0);
    ExpectIntLT(
            wolfSSL_GetPeerCertificateAuthority(NULL, 0, buf, sizeof(buf)), 0);
    ExpectIntLT(wolfSSL_GetPeerCertificateAuthority(NULL, 0, NULL, 0), 0);

    /* Empty peer list */
    ExpectIntEQ(wolfSSL_GetPeerCertificateAuthorityCount(ssl), 0);
    ExpectIntLT(
            wolfSSL_GetPeerCertificateAuthority(ssl, 0, buf, sizeof(buf)), 0);
    ExpectIntLT(wolfSSL_GetPeerCertificateAuthority(ssl, 0, NULL, 0), 0);

    /* Negative indices always fail */
    ExpectIntLT(
            wolfSSL_GetPeerCertificateAuthority(ssl, -1, buf, sizeof(buf)), 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertificateAuthority_handshake(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    /* Exercise the full send/parse pipeline at several name counts,
     * including empty, one, a handful, and enough to force many list nodes. */
    const int counts[] = { 0, 1, 3, 17 };
    size_t ci;

    for (ci = 0; ci < sizeof(counts) / sizeof(*counts); ci++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_cli = NULL;
        WOLFSSL_CTX* ctx_srv = NULL;
        WOLFSSL* ssl_cli = NULL;
        WOLFSSL* ssl_srv = NULL;
        byte dn[sizeof(kMinDnTemplate)];
        int i;
        const int count = counts[ci];
        int peerCount;

        if (EXPECT_FAIL())
            break;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(0, test_memio_setup(&test_ctx, &ctx_cli, &ctx_srv,
                &ssl_cli, &ssl_srv, wolfTLSv1_3_client_method,
                wolfTLSv1_3_server_method));

        for (i = 0; i < count; i++) {
            make_min_dn(dn, (byte)('A' + i));
            ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl_cli, dn,
                    sizeof(dn)), 0);
        }

        ExpectIntEQ(0, test_memio_do_handshake(ssl_cli, ssl_srv, 10, NULL));

        /* Empty set: the extension should not have been emitted, so the
         * server's peer list stays empty. */
        peerCount = wolfSSL_GetPeerCertificateAuthorityCount(ssl_srv);
        ExpectIntEQ(peerCount, count);

        if (count > 0 && peerCount == count) {
            /* Each Add appends, and the parser preserves wire order, so the
             * server sees the DNs in the order the client added them. */
            for (i = 0; i < count; i++) {
                byte expected[sizeof(kMinDnTemplate)];
                byte buf[sizeof(kMinDnTemplate)];

                make_min_dn(expected, (byte)('A' + i));
                ExpectIntEQ(wolfSSL_GetPeerCertificateAuthority(ssl_srv, i,
                        buf, (unsigned int)sizeof(buf)),
                        (int)sizeof(expected));
                ExpectBufEQ(buf, expected, (int)sizeof(expected));
            }

            /* Sizing query on index 0: NULL buf returns the DN length. */
            ExpectIntEQ(wolfSSL_GetPeerCertificateAuthority(ssl_srv, 0,
                    NULL, 0), (int)sizeof(kMinDnTemplate));

            /* Too-small buffer returns BUFFER_E and leaves the out buffer
             * untouched. */
            {
                byte buf[sizeof(kMinDnTemplate)];
                byte guard[sizeof(kMinDnTemplate)];
                XMEMSET(buf, 0xCD, sizeof(buf));
                XMEMSET(guard, 0xCD, sizeof(guard));
                ExpectIntEQ(wolfSSL_GetPeerCertificateAuthority(ssl_srv, 0,
                        buf, (unsigned int)sizeof(buf) - 1), BUFFER_E);
                ExpectIntEQ(XMEMCMP(buf, guard, sizeof(buf)), 0);
            }

            /* Exact-size buffer succeeds. */
            {
                byte buf[sizeof(kMinDnTemplate)];
                ExpectIntEQ(wolfSSL_GetPeerCertificateAuthority(ssl_srv, 0,
                        buf, (unsigned int)sizeof(buf)),
                        (int)sizeof(kMinDnTemplate));
            }

            /* Out-of-range idx returns BAD_FUNC_ARG. */
            {
                byte buf[sizeof(kMinDnTemplate)];
                ExpectIntLT(wolfSSL_GetPeerCertificateAuthority(ssl_srv,
                        peerCount, buf, sizeof(buf)), 0);
                ExpectIntLT(wolfSSL_GetPeerCertificateAuthority(ssl_srv,
                        peerCount + 100, buf, sizeof(buf)), 0);
            }
        }

        /* Clearing the sent list on an already-handshook SSL is still
         * valid. */
        wolfSSL_ClearCertificateAuthorities(ssl_cli);

        wolfSSL_free(ssl_cli);
        wolfSSL_CTX_free(ctx_cli);
        wolfSSL_free(ssl_srv);
        wolfSSL_CTX_free(ctx_srv);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CertificateAuthority_ctx_handshake(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    /* CA names set on the CTX (not the SSL) must still be emitted on the
     * wire via the WS_CA_NAMES(ssl) fallback. */
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_cli = NULL;
    WOLFSSL_CTX* ctx_srv = NULL;
    WOLFSSL* ssl_cli = NULL;
    WOLFSSL* ssl_srv = NULL;
    byte dn[sizeof(kMinDnTemplate)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(0, test_memio_setup(&test_ctx, &ctx_cli, &ctx_srv,
            &ssl_cli, &ssl_srv, wolfTLSv1_3_client_method,
            wolfTLSv1_3_server_method));

    /* Two names on the CTX; SSL has none of its own. */
    make_min_dn(dn, 'P');
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx_cli, dn, sizeof(dn)), 0);
    make_min_dn(dn, 'Q');
    ExpectIntEQ(wolfSSL_CTX_UseCertificateAuthority(ctx_cli, dn, sizeof(dn)), 0);

    ExpectIntEQ(0, test_memio_do_handshake(ssl_cli, ssl_srv, 10, NULL));

    /* Server's peer list has both CTX entries. */
    ExpectIntEQ(wolfSSL_GetPeerCertificateAuthorityCount(ssl_srv), 2);

    wolfSSL_free(ssl_cli);
    wolfSSL_CTX_free(ctx_cli);
    wolfSSL_free(ssl_srv);
    wolfSSL_CTX_free(ctx_srv);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_CERT_SETUP_CB) && !defined(NO_FILESYSTEM) && \
    defined(USE_CERT_BUFFERS_2048) && \
    (!defined(IGNORE_NAME_CONSTRAINTS) || defined(WOLFSSL_CERT_EXT))

#define SVR_DN_MAX 1024

struct cert_cb_arg {
    int     peerCount;
    byte    firstDn[SVR_DN_MAX];
    int     firstDnSz;
    int     loadedCert;
};

/* Server cert_cb: record the peer CA list seen via the native getters,
 * then load the server cert. */
static int native_ca_cert_cb(WOLFSSL* ssl, void* arg)
{
    struct cert_cb_arg* out = (struct cert_cb_arg*)arg;
    int sz;

    out->peerCount = wolfSSL_GetPeerCertificateAuthorityCount(ssl);
    if (out->peerCount > 0) {
        sz = wolfSSL_GetPeerCertificateAuthority(ssl, 0, out->firstDn,
                (unsigned int)sizeof(out->firstDn));
        if (sz > 0)
            out->firstDnSz = sz;
    }

    if (wolfSSL_use_certificate_file(ssl, svrCertFile, SSL_FILETYPE_PEM)
            != WOLFSSL_SUCCESS)
        return 0;
    if (wolfSSL_use_PrivateKey_file(ssl, svrKeyFile, SSL_FILETYPE_PEM)
            != WOLFSSL_SUCCESS)
        return 0;
    out->loadedCert = 1;
    return 1;
}
#endif

int test_wolfSSL_CertificateAuthority_cert_cb(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CA_NAMES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_CERT_SETUP_CB) && !defined(NO_FILESYSTEM) && \
    defined(USE_CERT_BUFFERS_2048) && \
    (!defined(IGNORE_NAME_CONSTRAINTS) || defined(WOLFSSL_CERT_EXT))
    /* Announce the actual subject DN of the server cert as an acceptable CA,
     * then verify the server's cert_cb sees it via the native getters. */
    struct test_params {
        method_provider client_meth;
        method_provider server_meth;
    } params[] = {
        {wolfTLSv1_3_client_method, wolfTLSv1_3_server_method},
#ifdef WOLFSSL_DTLS13
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method},
#endif
    };
    size_t i;
    DecodedCert decoded;
    const byte* subject = NULL;
    int         subjectSz = 0;

    wc_InitDecodedCert(&decoded, server_cert_der_2048,
            (word32)sizeof_server_cert_der_2048, NULL);
    ExpectIntEQ(wc_ParseCert(&decoded, CERT_TYPE, NO_VERIFY, NULL), 0);
    ExpectIntEQ(wc_GetDecodedCertSubjectRaw(&decoded, &subject, &subjectSz), 0);
    ExpectIntGT(subjectSz, 0);

    for (i = 0; i < sizeof(params) / sizeof(*params) && !EXPECT_FAIL(); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX* ctx_cli = NULL;
        WOLFSSL_CTX* ctx_srv = NULL;
        WOLFSSL* ssl_cli = NULL;
        WOLFSSL* ssl_srv = NULL;
        struct cert_cb_arg cb_arg;

        XMEMSET(&cb_arg, 0, sizeof(cb_arg));
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(0, test_memio_setup(&test_ctx, &ctx_cli, &ctx_srv,
                &ssl_cli, &ssl_srv, params[i].client_meth,
                params[i].server_meth));

        wolfSSL_CTX_set_cert_cb(ctx_srv, native_ca_cert_cb, &cb_arg);

        ExpectIntEQ(wolfSSL_UseCertificateAuthority(ssl_cli, subject,
                (unsigned int)subjectSz), 0);

        ExpectIntEQ(0, test_memio_do_handshake(ssl_cli, ssl_srv, 10, NULL));

        ExpectIntEQ(cb_arg.loadedCert, 1);
        ExpectIntEQ(cb_arg.peerCount, 1);
        ExpectIntEQ(cb_arg.firstDnSz, subjectSz);
        ExpectBufEQ(cb_arg.firstDn, subject, subjectSz);

        wolfSSL_free(ssl_cli);
        wolfSSL_CTX_free(ctx_cli);
        wolfSSL_free(ssl_srv);
        wolfSSL_CTX_free(ctx_srv);
    }

    wc_FreeDecodedCert(&decoded);
#endif
    return EXPECT_RESULT();
}
