/* test_tls13_features.c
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

/* MC/DC vectors for src/tls13.c's FEATURE-FLAG decisions (ISO 26262 Part 7,
 * Track B): the rows that test ssl->options.* state, extension presence and
 * PSK / ticket / early-data negotiation results.
 *
 * An ssl->options.X operand that is stuck on one row usually means no test
 * ever turns X on -- a fixture gap, not a hard condition. Each test here
 * negotiates a feature combination the tls13 group did not previously
 * negotiate at all, and is paired with the ordinary handshakes that group
 * already runs so that both rows of the independence pair exist in the same
 * unit.test binary.
 *
 * Everything is driven over the tests/utils.c memio transport. The only
 * non-WOLFSSL_API symbol used is BuildTls13Message(), which is declared
 * WOLFSSL_TEST_VIS (exported for tests) and is already used the same way by
 * test_tls13_zero_inner_content_type(), so this file links in a shared build.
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
#include <tests/api/api.h>
#include <tests/utils.h>
#include <tests/api/test_tls13_features.h>

#if defined(WOLFSSL_TLS13) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)

/* -------------------------------------------------------------------------
 * Optional client authentication: the server asks for a certificate but does
 * not insist on one, and the client has none configured.
 * ---------------------------------------------------------------------- */

/* wolfSSL_accept_TLSv13() TLS13_ACCEPT_FINISHED_DONE:
 *
 *   if (!resuming && verifyPeer && !verifyPostHandshake &&
 *       !havePeerCert && !failNoCert)
 *       peerAuthGood = 1;
 *
 * needs a server that set WOLFSSL_VERIFY_PEER *without*
 * WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT and a client that answers the
 * CertificateRequest with an empty Certificate. The group's other
 * client-auth handshakes all supply a certificate (havePeerCert = 1), so
 * this decision had never been true.
 *
 * The same handshake leaves the server with
 * msgsReceived.got_certificate = 1 and got_certificate_verify = 0, which is
 * the state test_tls13_feat_post_handshake_unexpected_msg() below needs. */
int test_tls13_feat_optional_client_cert(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    /* Request a client certificate but accept the handshake without one. */
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The client had no certificate to send, so the server saw an empty
     * Certificate message and no CertificateVerify, and still accepted. */
    ExpectIntEQ(ssl_s->msgsReceived.got_certificate, 1);
    ExpectIntEQ(ssl_s->msgsReceived.got_certificate_verify, 0);
    ExpectIntEQ(ssl_s->options.havePeerCert, 0);
    ExpectIntEQ(ssl_s->options.peerAuthGood, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* -------------------------------------------------------------------------
 * Unsolicited client Certificate in a PSK-authenticated handshake.
 * ---------------------------------------------------------------------- */

/* RFC 8446 Section 4.4.2: a client sends Certificate only in answer to a
 * CertificateRequest. A server authenticating with a PSK sends no
 * CertificateRequest during the handshake, so a Certificate arriving there
 * must be refused before it is parsed. Otherwise the connection ends up
 * carrying a peer certificate whose private key the client never proved it
 * holds: SanityCheckTls13MsgReceived() let the message through, and the
 * "Certificate but no CertificateVerify" check at Finished is skipped for a
 * PSK handshake.
 *
 * The server's flight is delivered to the client without its Finished, so the
 * client stops with its handshake write keys still installed. The Certificate
 * record is then built with those keys via BuildTls13Message() and handed to
 * the server, which is waiting for the client's second flight. */
int test_tls13_feat_psk_unsolicited_client_cert(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(HAVE_SESSION_TICKET) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    byte flight[4096];
    byte* record = NULL;
    byte* certMsg = NULL;
    byte certDer[2048];
    int  certDerSz = 0;
    int  flightSz = 0;
    int  keepSz = 0;
    int  certMsgSz = 0;
    int  recordSz = 0;
    int  off;
    XFILE f = XBADFILE;

    /* The certificate the client attaches without ever proving possession. */
    ExpectTrue((f = XFOPEN("./certs/client-cert.der", "rb")) != XBADFILE);
    ExpectIntGT(certDerSz = (int)XFREAD(certDer, 1, sizeof(certDer), f), 0);
    if (f != XBADFILE)
        XFCLOSE(f);

    /* --- connection 1: full handshake, take the session ticket --- */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    /* The server trusts the client CA and asks for, but does not require, a
     * client certificate. */
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_verify(ctx_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Let the NewSessionTicket through. */
    if (EXPECT_SUCCESS()) {
        char buf[16];
        (void)wolfSSL_read(ssl_c, buf, (int)sizeof(buf));
    }
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    /* --- connection 2: resume, then attach a certificate --- */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    if (EXPECT_SUCCESS()) {
        wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
        wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
        wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
        wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    }
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.pskNegotiated, 1);

    /* Hold back the last record of the server's flight, its Finished. */
    ExpectIntGT(test_ctx.c_len, 0);
    ExpectIntLE(test_ctx.c_len, (int)sizeof(flight));
    if (EXPECT_SUCCESS()) {
        flightSz = test_ctx.c_len;
        XMEMCPY(flight, test_ctx.c_buff, (size_t)flightSz);
        for (off = 0; off + 5 <= flightSz; ) {
            keepSz = off;
            off += 5 + ((flight[off + 3] << 8) | flight[off + 4]);
        }
        test_memio_clear_buffer(&test_ctx, 1);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
            (const char*)flight, keepSz), 0);
    }

    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Stopped before the server Finished, so the client's write keys are
     * still the handshake traffic keys. */
    ExpectIntEQ(ssl_c->options.serverState,
        SERVER_ENCRYPTED_EXTENSIONS_COMPLETE);
    ExpectIntEQ(ssl_c->options.resuming, 1);

    /* Certificate: empty request context, one entry, no extensions. */
    if (EXPECT_SUCCESS()) {
        int listSz = 3 + certDerSz + 2;
        int bodySz = 1 + 3 + listSz;
        certMsgSz = 4 + bodySz;
        ExpectNotNull(certMsg = (byte*)XMALLOC((size_t)certMsgSz, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
    }
    if (EXPECT_SUCCESS()) {
        int listSz = 3 + certDerSz + 2;
        int bodySz = 1 + 3 + listSz;
        int i = 0;
        certMsg[i++] = certificate;
        certMsg[i++] = (byte)(bodySz >> 16);
        certMsg[i++] = (byte)(bodySz >> 8);
        certMsg[i++] = (byte)bodySz;
        certMsg[i++] = 0x00;                        /* request context */
        certMsg[i++] = (byte)(listSz >> 16);
        certMsg[i++] = (byte)(listSz >> 8);
        certMsg[i++] = (byte)listSz;
        certMsg[i++] = (byte)(certDerSz >> 16);
        certMsg[i++] = (byte)(certDerSz >> 8);
        certMsg[i++] = (byte)certDerSz;
        XMEMCPY(certMsg + i, certDer, (size_t)certDerSz);
        i += certDerSz;
        certMsg[i++] = 0x00;                        /* extensions */
        certMsg[i++] = 0x00;
        ExpectIntEQ(i, certMsgSz);
    }
    if (EXPECT_SUCCESS()) {
        ExpectNotNull(record = (byte*)XMALLOC((size_t)certMsgSz + 128, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
    }
    if (EXPECT_SUCCESS()) {
        recordSz = BuildTls13Message(ssl_c, record, certMsgSz + 128, certMsg,
            certMsgSz, handshake, 0, 0, 0);
        ExpectIntGT(recordSz, 0);
    }
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)record, recordSz), 0);
    }

    /* The server must refuse the message outright. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WC_NO_ERR_TRACE(SANITY_MSG_E));
    ExpectIntEQ(ssl_s->options.havePeerCert, 0);

    XFREE(certMsg, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(record, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* -------------------------------------------------------------------------
 * A handshake message of a type that is not legal after the handshake.
 * ---------------------------------------------------------------------- */

/* DoTls13HandShakeMsgType():
 *
 *   if (handShakeState == HANDSHAKE_DONE &&
 *       type != session_ticket && type != certificate_request &&
 *       type != certificate && type != key_update && type != finished
 *       && type != request_connection_id && type != new_connection_id)
 *
 * The group already produces every "false" row of this chain: a client
 * receiving a post-handshake NewSessionTicket, a post-handshake auth
 * CertificateRequest / Certificate / Finished, a KeyUpdate, and the DTLS
 * connection-id messages. What no test ever produced is the row where the
 * whole chain is TRUE -- a post-handshake handshake message of some other
 * type -- so none of the eight operands had a pair.
 *
 * CertificateVerify is the type that reaches the check: on a server,
 * SanityCheckTls13MsgReceived() lets it through once the server has sent
 * its Finished, has seen a ClientHello and a Certificate, and has not yet
 * seen a CertificateVerify. Optional client authentication (the test above)
 * leaves exactly that state.
 *
 * The message is built with the client's own application-data keys via
 * BuildTls13Message() and handed to the server with wolfSSL_inject(), so
 * this is a real record on the real connection, not a poke at internals. */
int test_tls13_feat_post_handshake_unexpected_msg(void)
{
    EXPECT_DECLS;
#if !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_ALERT_HISTORY h;
    /* handshake header for a 4-byte CertificateVerify body, plus a body the
     * server never gets as far as parsing */
    byte hsMsg[8] = { certificate_verify, 0x00, 0x00, 0x04,
                      0x08, 0x04, 0x00, 0x00 };
    byte record[128];
    char readBuf[16];
    int recordSz = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&h, 0, sizeof(h));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    /* Optional client auth: server sees an empty Certificate and no
     * CertificateVerify, so a later CertificateVerify is not a duplicate. */
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    /* Keep the post-handshake flight to just our injected message. */
    ExpectIntEQ(wolfSSL_no_ticket_TLSv13(ssl_s), 0);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_s->options.handShakeState, HANDSHAKE_DONE);
    ExpectIntEQ(ssl_s->msgsReceived.got_certificate, 1);
    ExpectIntEQ(ssl_s->msgsReceived.got_certificate_verify, 0);

    if (EXPECT_SUCCESS()) {
        recordSz = BuildTls13Message(ssl_c, record, (int)sizeof(record), hsMsg,
            (int)sizeof(hsMsg), handshake, 0, 0, 0);
        ExpectIntGT(recordSz, 0);
    }
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfSSL_inject(ssl_s, record, recordSz),
            WOLFSSL_SUCCESS);
    }

    /* RFC 8446 Section 4.6: an unexpected handshake message after the
     * handshake is a fatal unexpected_message alert. */
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, (int)sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WC_NO_ERR_TRACE(OUT_OF_ORDER_E));
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_tx.code, unexpected_message);
    ExpectIntEQ(h.last_tx.level, alert_fatal);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* -------------------------------------------------------------------------
 * External PSK negotiated in psk_ke mode -- no (EC)DHE, no key_share.
 * ---------------------------------------------------------------------- */

#if !defined(NO_PSK)

static const byte test_tls13_feat_psk[] = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};
static const char test_tls13_feat_psk_id[] = "feat_psk_client";

#ifdef HAVE_SUPPORTED_CURVES
static unsigned int test_tls13_feat_psk_client_cb(WOLFSSL* ssl,
    const char* hint, char* identity, unsigned int id_max_len,
    unsigned char* key, unsigned int key_max_len)
{
    (void)ssl;
    (void)hint;
    if (id_max_len <= XSTRLEN(test_tls13_feat_psk_id) ||
            key_max_len < sizeof(test_tls13_feat_psk))
        return 0;
    XSTRNCPY(identity, test_tls13_feat_psk_id, id_max_len);
    XMEMCPY(key, test_tls13_feat_psk, sizeof(test_tls13_feat_psk));
    return (unsigned int)sizeof(test_tls13_feat_psk);
}
#endif /* HAVE_SUPPORTED_CURVES */

static unsigned int test_tls13_feat_psk_server_cb(WOLFSSL* ssl,
    const char* id, unsigned char* key, unsigned int key_max_len)
{
    (void)ssl;
    if (id == NULL || key_max_len < sizeof(test_tls13_feat_psk))
        return 0;
    if (XSTRCMP(id, test_tls13_feat_psk_id) != 0)
        return 0;
    XMEMCPY(key, test_tls13_feat_psk, sizeof(test_tls13_feat_psk));
    return (unsigned int)sizeof(test_tls13_feat_psk);
}

#endif /* !NO_PSK */

/* SetupPskKey() and CheckPreSharedKeys() both branch on whether the peer
 * offered psk_dhe_ke and on whether a key_share entry is present:
 *
 *   if (((modes & (1 << PSK_DHE_KE)) != 0) && !noPskDheKe &&
 *        kse != NULL && kse->derived)              [SetupPskKey]
 *   if (((modes & (1 << PSK_DHE_KE)) != 0 && !noPskDheKe && ext != NULL)
 *        || usingCertWithExternPsk)                [CheckPreSharedKeys]
 *
 * Every PSK handshake in the group runs psk_dhe_ke, so the kse == NULL /
 * ext == NULL rows were unreachable. wolfSSL_no_dhe_psk() on both ends
 * negotiates plain psk_ke: no key_share is offered and preMasterSz is
 * zeroed. The group's existing psk_dhe_ke handshakes are the partner row. */
int test_tls13_feat_psk_ke_no_dhe(void)
{
    EXPECT_DECLS;
#if !defined(NO_PSK) && defined(HAVE_SUPPORTED_CURVES)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char appMsg[] = "psk_ke";
    char readBuf[sizeof(appMsg)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);

    /* psk_ke only: the ClientHello carries no key_share extension. */
    ExpectIntEQ(wolfSSL_no_dhe_psk(ssl_c), 0);
    ExpectIntEQ(wolfSSL_no_dhe_psk(ssl_s), 0);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->options.pskNegotiated, 1);
    ExpectIntEQ(ssl_s->options.pskNegotiated, 1);
    ExpectIntEQ(ssl_c->options.noPskDheKe, 1);
    ExpectIntEQ(ssl_s->options.noPskDheKe, 1);

    ExpectIntEQ(wolfSSL_write(ssl_c, appMsg, (int)XSTRLEN(appMsg)),
        (int)XSTRLEN(appMsg));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, (int)sizeof(readBuf)),
        (int)XSTRLEN(appMsg));

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The declining partner of the vector above, for the onlyPskDheKe arm of
 * PskModesUsable(): a server that insists on forward secrecy
 * (wolfSSL_only_dhe_psk) facing a client that offers psk_ke only. No mode is
 * usable, so the PSK is ignored and a certificate handshake runs instead.
 * onlyPskDheKe had never been set on a live handshake -- the group only
 * exercised it through the argument-validation API test. */
int test_tls13_feat_psk_only_dhe_ignores_psk_ke(void)
{
    EXPECT_DECLS;
#if !defined(NO_PSK) && defined(HAVE_SUPPORTED_CURVES)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);

    ExpectIntEQ(wolfSSL_no_dhe_psk(ssl_c), 0);
    ExpectIntEQ(wolfSSL_only_dhe_psk(ssl_s), 0);

    /* RFC 9846 Section 4.3.11: no advertised mode is usable, so the server
     * ignores the PSK and runs a certificate handshake instead of aborting. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->options.pskNegotiated, 0);
    ExpectIntEQ(ssl_s->options.pskNegotiated, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_accept_TLSv13() TLS13_ACCEPT_FINISHED_DONE:
 *
 *   if (!noTicketTls13 && ctx->ticketEncCb != NULL)
 *       SendTls13NewSessionTicket(ssl);
 *
 * HAVE_SESSION_TICKET installs a default ticket encryption callback, so
 * ticketEncCb is non-NULL on every handshake the group runs and operand 1
 * had no false row. Clearing the callback keeps tickets enabled
 * (noTicketTls13 stays 0, so operand 0 is still true) but leaves the server
 * with no way to protect one, and it silently sends none. The group's
 * ordinary ticketed handshakes are the partner row. */
int test_tls13_feat_no_ticket_enc_cb(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SESSION_TICKET) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    /* Tickets stay enabled; there is just no callback to encrypt one. */
    ExpectIntEQ(wolfSSL_CTX_set_TicketEncCb(ctx_s, NULL), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_s->options.noTicketTls13, 0);
    ExpectNull(ctx_s->ticketEncCb);
    ExpectIntEQ(ssl_c->msgsReceived.got_session_ticket, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


int test_tls13_feat_ech_config_rotation(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_RSA) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    static const char publicName[] = "example.com";
    static const char privateName[] = "private.example.com";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL, *previous = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx io;
    byte oldConfig[512], newConfig[512], retry[512];
    word32 oldLen = sizeof(oldConfig), newLen = sizeof(newConfig);
    word32 retryLen = sizeof(retry);

    XMEMSET(&io, 0, sizeof(io));
    ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    /* Simulate receiver key rotation with two independently generated
     * configs. The server now advertises only the current config. */
    ExpectNotNull(previous = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(previous, publicName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(previous, oldConfig, &oldLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, publicName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, newConfig, &newLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, oldConfig, oldLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privateName,
        sizeof(privateName) - 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_check_domain_name(ssl_c, publicName), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_GetEchStatus(ssl_s), WOLFSSL_ECH_STATUS_NOT_OFFERED);
    ExpectIntEQ(wolfSSL_GetEchRetryConfigs(ssl_c, retry, &retryLen),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(ECH_REQUIRED_E));
    ExpectIntEQ(wolfSSL_GetEchStatus(ssl_c), WOLFSSL_ECH_STATUS_REJECTED);
    ExpectIntEQ(wolfSSL_GetEchStatus(ssl_s), WOLFSSL_ECH_STATUS_REJECTED);
    retryLen = sizeof(retry);
    ExpectIntEQ(wolfSSL_GetEchRetryConfigs(ssl_c, retry, &retryLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(retryLen, newLen);
    ExpectBufEQ(retry, newConfig, newLen);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(previous);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* -------------------------------------------------------------------------
 * A PSK ClientHello that offers psk_dhe_ke but carries no key_share entry.
 * ---------------------------------------------------------------------- */

/* CheckPreSharedKeys():
 *
 *   if (((modes & (1 << PSK_DHE_KE)) != 0 && !noPskDheKe && ext != NULL)
 *        || usingCertWithExternPsk)
 *
 * and SetupPskKey():
 *
 *   if (((modes & (1 << PSK_DHE_KE)) != 0) && !noPskDheKe &&
 *        kse != NULL && kse->derived)
 *
 * both need a client that advertises psk_dhe_ke with an EMPTY key_share
 * list. wolfSSL_NoKeyShares() produces exactly that (it is how the group
 * forces a HelloRetryRequest), but until now it was only ever combined with
 * cert_with_extern_psk, which takes the other arm of the || and hides the
 * ext == NULL row. Here it is combined with a plain external PSK, so the
 * left conjunct is false while usingCertWithExternPsk is also false and the
 * decision comes out false -- the partner of
 * test_tls13_cert_with_extern_psk_requires_key_share(). */
int test_tls13_feat_psk_ke_empty_key_share(void)
{
    EXPECT_DECLS;
#if !defined(NO_PSK) && defined(HAVE_SUPPORTED_CURVES)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);

    /* psk_dhe_ke is still offered; the key_share list is empty. */
    ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);

    /* CH1 has no key share, so the server answers with a HelloRetryRequest
     * and the PSK is only bound on CH2. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(ssl_c->options.pskNegotiated, 1);
    ExpectIntEQ(ssl_s->options.pskNegotiated, 1);
    ExpectIntEQ(ssl_s->msgsReceived.got_client_hello, 2);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* CheckPreSharedKeys(), on the branch taken when the ClientHello has no
 * pre_shared_key extension at all:
 *
 *   if (ssl->options.havePSK && ssl->options.failNoPSK)
 *       return PSK_MISSING_ERROR;
 *
 * havePSK is only set by installing an external-PSK callback, and every
 * handshake in the group that installs one also sends a PSK, so operand 1
 * was only ever evaluated with failNoPSK set (the
 * test_tls13_fail_if_no_psk_* family). This is the same server -- external
 * PSK callback installed, so havePSK is true -- but with failNoPSK left off
 * and a client that offers no PSK, so the server falls back to certificate
 * authentication instead of refusing. */
int test_tls13_feat_optional_psk_falls_back_to_cert(void)
{
    EXPECT_DECLS;
#if !defined(NO_PSK) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    /* Server accepts an external PSK but does not require one. The client
     * has no PSK callback, so its ClientHello carries no pre_shared_key. */
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_s->options.havePSK, 1);
    ExpectIntEQ(ssl_s->options.failNoPSK, 0);
    ExpectIntEQ(ssl_s->options.pskNegotiated, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* -------------------------------------------------------------------------
 * Post-handshake client authentication, run to completion, with the
 * status_request extension held on the CTX.
 * ---------------------------------------------------------------------- */

/* Guard must match test_tls13_feat_pha_ctx_status_request() below exactly: these
 * are its only callers, and a narrower guard leaves them defined-but-unused
 * under -Werror=unused-function. */
#if defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST) && defined(HAVE_OCSP) && \
    defined(KEEP_PEER_CERT) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
static int test_tls13_feat_ocsp_io_cb(void* ioCtx, const char* url, int urlSz,
    unsigned char* req, int reqSz, unsigned char** resp)
{
    (void)ioCtx;
    (void)url;
    (void)urlSz;
    (void)req;
    (void)reqSz;
    *resp = NULL;
    return 0;
}

static void test_tls13_feat_ocsp_free_cb(void* ioCtx, unsigned char* resp)
{
    (void)ioCtx;
    (void)resp;
}
#endif

/* SetupOcspResp():
 *
 *   if (extension == NULL && side == WOLFSSL_CLIENT_END &&
 *       handShakeDone &&
 *       TLSX_Find(ssl->ctx->extensions, TLSX_STATUS_REQUEST) != NULL)
 *
 * is the post-handshake-auth path where the client has to rebuild the
 * status_request extension it offered in its ClientHello, because that
 * extension no longer lives on ssl->extensions. The group's existing PHA
 * stapling test offers status_request with wolfSSL_UseOCSPStapling() on the
 * *SSL*, so ssl->ctx->extensions is empty, the last operand is false and
 * the decision was never true -- leaving all four operands unpaired.
 *
 * This test offers it with wolfSSL_CTX_UseOCSPStapling() instead, so the
 * extension is on the CTX and the rebuild actually happens, and then runs
 * the post-handshake authentication all the way to the server accepting the
 * client certificate. */
int test_tls13_feat_pha_ctx_status_request(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST) && defined(HAVE_OCSP) && \
    defined(KEEP_PEER_CERT) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_X509* peer = NULL;
    const char msg[] = "ping";
    char buf[8];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* --- Client CTX ------------------------------------------------ */
    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caCertFile, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_c, cliCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_c, cliKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_allow_post_handshake_auth(ctx_c), 0);
    ExpectIntEQ(wolfSSL_CTX_EnableOCSPStapling(ctx_c), WOLFSSL_SUCCESS);
    /* The whole point of this vector: status_request is offered from the
     * CTX, so ssl->ctx->extensions holds it and the post-handshake rebuild
     * in SetupOcspResp() finds it. */
    ExpectIntEQ(wolfSSL_CTX_UseOCSPStapling(ctx_c, WOLFSSL_CSR_OCSP, 0),
        WOLFSSL_SUCCESS);
    wolfSSL_SetIORecv(ctx_c, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_c, test_memio_write_cb);

    /* --- Server CTX ------------------------------------------------ */
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, caCertFile, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s,
        "./certs/client-ca.pem", 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_EnableOCSPStapling(ctx_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_SetOCSP_Cb(ctx_s, test_tls13_feat_ocsp_io_cb,
        test_tls13_feat_ocsp_free_cb, NULL), WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_verify(ctx_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_SetIORecv(ctx_s, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_s, test_memio_write_cb);

    /* --- SSL objects ----------------------------------------------- */
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNull(wolfSSL_get_peer_certificate(ssl_s));

    /* Trigger post-handshake authentication. */
    if (EXPECT_SUCCESS()) {
        wolfSSL_set_verify(ssl_s,
            WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
    }

    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg) - 1),
        (int)sizeof(msg) - 1);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf) - 1),
        (int)sizeof(msg) - 1);

    /* The client's reply carries Certificate (with the rebuilt staple),
     * CertificateVerify and Finished ahead of the application data. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg) - 1),
        (int)sizeof(msg) - 1);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf) - 1),
        (int)sizeof(msg) - 1);

    ExpectNotNull(peer = wolfSSL_get_peer_certificate(ssl_s));
    wolfSSL_X509_free(peer);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* -------------------------------------------------------------------------
 * A server that answers an external PSK with psk_ke, so the client's own
 * key share is never used.
 * ---------------------------------------------------------------------- */

/* SetupPskKey() runs on the CLIENT while it processes the ServerHello:
 *
 *   if (((modes & (1 << PSK_DHE_KE)) != 0) && !noPskDheKe &&
 *        kse != NULL && kse->derived)
 *   else if (onlyPskDheKe || (failNoPSK && !psk->resumption))
 *
 * Reaching the kse rows needs a client that offered psk_dhe_ke (so the
 * first two operands are true) whose key share was nevertheless not used.
 * Every PSK handshake in the group had both ends agree on psk_dhe_ke, so
 * kse was always a derived entry. Here only the SERVER is restricted to
 * psk_ke (wolfSSL_no_dhe_psk on the server), which is a configuration the
 * group never built: the client still offers psk_dhe_ke and a key share,
 * the server confirms psk_ke, and the client's key share stays underived.
 *
 * `variant` selects what the client offered:
 *   0 - a real key share (kse != NULL, kse->derived == 0)
 *   1 - an empty key_share list via wolfSSL_NoKeyShares (kse == NULL) */
static int test_tls13_feat_psk_ke_server_side(int variant)
{
    EXPECT_DECLS;
#if !defined(NO_PSK) && defined(HAVE_SUPPORTED_CURVES)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);

    /* Only the server refuses (EC)DHE with a PSK. */
    ExpectIntEQ(wolfSSL_no_dhe_psk(ssl_s), 0);
    if (variant == 1)
        ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->options.pskNegotiated, 1);
    ExpectIntEQ(ssl_s->options.pskNegotiated, 1);
    ExpectIntEQ(ssl_s->options.noPskDheKe, 1);
    /* The client offered psk_dhe_ke; only the server said no. */
    ExpectIntEQ(ssl_c->options.onlyPskDheKe, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#else
    (void)variant;
#endif
    return EXPECT_RESULT();
}

int test_tls13_feat_psk_ke_server_key_share_unused(void)
{
    return test_tls13_feat_psk_ke_server_side(0);
}

int test_tls13_feat_psk_ke_server_no_key_share(void)
{
    return test_tls13_feat_psk_ke_server_side(1);
}

/* The same else-if, one operand further along:
 *
 *   else if (onlyPskDheKe || (failNoPSK && !psk->resumption))
 *
 * test_tls13_fail_if_no_psk_client_requires_dhe() supplies the row where a
 * client with a mandatory EXTERNAL PSK refuses a psk_ke ServerHello
 * (failNoPSK true, !psk->resumption true, decision true). Its partner --
 * failNoPSK still true but the PSK being a session-ticket RESUMPTION, which
 * RFC 8446 exempts -- never existed, because no test combined
 * wolfSSL_require_psk() on the client with a resumed session. */
int test_tls13_feat_psk_ke_client_require_psk_resumption(void)
{
    EXPECT_DECLS;
#if defined(HAVE_SESSION_TICKET) && !defined(NO_PSK) && \
    defined(HAVE_SUPPORTED_CURVES) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    byte readBuf[16];

    /* First connection: mint a session ticket. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Drain the post-handshake NewSessionTicket. */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    /* Second connection: resume with psk_ke while the CLIENT insists on a
     * PSK. The resumption exemption means this must succeed. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_require_psk(ssl_c);
    ExpectIntEQ(wolfSSL_no_dhe_psk(ssl_c), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(ssl_c->options.resuming, 1);
    ExpectIntEQ(ssl_s->options.resuming, 1);
    ExpectIntEQ(ssl_c->options.failNoPSK, 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


/* -------------------------------------------------------------------------
 * A TLS 1.3 HelloRetryRequest carrying a stateless cookie, accepted.
 * ---------------------------------------------------------------------- */

/* The tail of DoTls13ClientHello() is one block guarded by
 * ssl->options.sendCookie, and inside it three decisions branch on
 * ssl->options.cookieGood:
 *
 *   if (cookieGood && acceptState == TLS13_ACCEPT_FIRST_REPLY_DONE)
 *   if (cookieGood && serverState == SERVER_HELLO_RETRY_REQUEST_COMPLETE)
 *   if (!cookieGood && serverState != SERVER_HELLO_RETRY_REQUEST_COMPLETE)
 *
 * wolfSSL_send_hrr_cookie() had only ever been called by the argument-check
 * test and by test_tls13_hrr_bad_cookie(), which corrupts the cookie so
 * cookieGood never becomes 1. No test in the group had ever completed a
 * TLS 1.3 handshake through an accepted cookie, so all six operands sat on
 * one row. This drives both ClientHellos: CH1 with no key share (cookieGood
 * still 0, the server emits the HelloRetryRequest and the cookie) and CH2
 * echoing that cookie back (cookieGood 1). */
static int test_tls13_feat_hrr_cookie_round(int emptyKeyShare)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SEND_HRR_COOKIE) && defined(HAVE_SUPPORTED_CURVES) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    /* Stateless HelloRetryRequest: the server puts a cookie in the HRR and
     * validates the echo in CH2. NULL/0 lets it generate its own secret. */
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, NULL, 0), WOLFSSL_SUCCESS);
    /* emptyKeyShare == 1: CH1 carries an empty key_share list, so the server
     * is already committed to a HelloRetryRequest by the time the cookie
     * block runs (serverState == SERVER_HELLO_RETRY_REQUEST_COMPLETE).
     * emptyKeyShare == 0: CH1 carries a usable key share, so serverState is
     * still NULL_STATE there and it is the cookie alone that forces the
     * retry -- that is the only way :8188's decision comes out true. */
    if (emptyKeyShare)
        ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(ssl_s->options.sendCookie, 1);
    ExpectIntEQ(ssl_s->options.cookieGood, 1);
    ExpectIntEQ(ssl_s->msgsReceived.got_client_hello, 2);
    ExpectIntEQ(ssl_c->msgsReceived.got_hello_retry_request, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#else
    (void)emptyKeyShare;
#endif
    return EXPECT_RESULT();
}

int test_tls13_feat_hrr_cookie_handshake(void)
{
    return test_tls13_feat_hrr_cookie_round(1);
}

int test_tls13_feat_hrr_cookie_forces_retry(void)
{
    return test_tls13_feat_hrr_cookie_round(0);
}

/* -------------------------------------------------------------------------
 * Encrypted ClientHello: the feature-flag operands next to the ECH pointers.
 * ---------------------------------------------------------------------- */

#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)

/* An ECH handshake that also does client authentication and delivers a
 * session ticket, so the ECH guards in DoTls13CertificateRequest() and
 * DoTls13NewSessionTicket() -- which the group's ECH tests never reach,
 * because they neither request a certificate nor read the post-handshake
 * ticket -- are evaluated too.
 *
 * Every one of those guards has the shape
 *
 *   if (ssl->echConfigs != NULL && !ssl->options.disableECH && <third>)
 *
 * and `echEnabled == 0` supplies the row the group never had: the ECH
 * configuration is present (operand 0 true) but ECH is switched off at
 * run time, so operand 1 is false. wolfSSL_SetEchEnable() had never been
 * called from the tls13 group at all. `echEnabled == 1` is the partner row
 * on the same code path. */
static int test_tls13_feat_ech_round(int echEnabled)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);
    byte readBuf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);

    /* Client authentication, so the server sends a CertificateRequest. */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);

    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
        WOLFSSL_SUCCESS);
    /* wolfSSL_SetEchEnable(ssl, 0) frees any ECHConfig already installed, so
     * the switch has to be thrown BEFORE the configs are handed over for the
     * (echConfigs != NULL && disableECH) state to exist at all. That is the
     * state every `echConfigs != NULL && !disableECH && ...` guard in
     * src/tls13.c needs in order to evaluate its second operand false. */
    if (!echEnabled)
        wolfSSL_SetEchEnable(ssl_c, 0);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);

    ExpectNotNull(ssl_c->echConfigs);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(ssl_c->options.disableECH, echEnabled ? 0 : 1);
    ExpectIntEQ(wolfSSL_GetEchStatus(ssl_c), echEnabled ?
        WOLFSSL_ECH_STATUS_ACCEPTED : WOLFSSL_ECH_STATUS_NOT_OFFERED);
    ExpectIntEQ(ssl_c->msgsReceived.got_certificate_request, 1);
    ExpectIntEQ(ssl_s->options.havePeerCert, 1);

    /* Drain the post-handshake NewSessionTicket so DoTls13NewSessionTicket()
     * runs with the ECH state still attached. A build can enable ECH without
     * session tickets (--enable-ech alone leaves "Session Ticket: no"), and
     * then the server sends nothing after the handshake: the read still
     * reports WANT_READ, but there is no ticket to have received. */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(ssl_c->msgsReceived.got_session_ticket, 1);
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif /* HAVE_ECH && HAVE_SNI && certs */

int test_tls13_feat_ech_full_handshake(void)
{
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    return test_tls13_feat_ech_round(1);
#else
    return TEST_SKIPPED;
#endif
}

int test_tls13_feat_ech_disabled_client(void)
{
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    return test_tls13_feat_ech_round(0);
#else
    return TEST_SKIPPED;
#endif
}

/* The server side of the same switch:
 *
 *   DoTls13ClientHello():  if (ssl->ctx->echConfigs != NULL &&
 *                              !ssl->options.disableECH)
 *   SendTls13ServerHello(): the same pair
 *
 * The server holds an ECHConfig (operand 0 true) but has ECH switched off,
 * so it never opens the client's outer ClientHello and answers against the
 * public name. RFC 9849 6.1.7 then makes the client abort with
 * ECH_REQUIRED_E once it sees the retry configs. The group's existing
 * ECH-rejection vector corrupts the config's public key instead, which
 * leaves disableECH false on both ends. */
int test_tls13_feat_ech_disabled_server(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);

    /* Client authentication as well, so the ECH-rejected client still runs
     * DoTls13CertificateRequest() -- whose ECH guard sends a blank
     * Certificate per RFC 9849 6.1.7 and is only ever true on this path. */
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);

    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME, pubName,
        (word16)XSTRLEN(pubName)), WOLFSSL_SUCCESS);

    /* Server keeps its ECHConfig but refuses to use it. */
    wolfSSL_SetEchEnable(ssl_s, 0);

    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(ECH_REQUIRED_E));
    ExpectIntEQ(ssl_s->options.disableECH, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


/* CheckPreSharedKeys():
 *
 *   if (((modes & (1 << PSK_DHE_KE)) != 0 && !noPskDheKe && ext != NULL)
 *        || usingCertWithExternPsk)
 *
 * Operand 3 is only ever *evaluated* when the left conjunct is false, and
 * every cert_with_extern_psk handshake the group runs has it true (the
 * client offers psk_dhe_ke, the server does not set noPskDheKe and a
 * key_share is present), so the || short-circuits before reaching it.
 * A server that refuses (EC)DHE with a PSK makes the second conjunct false
 * and leaves RFC 9973's own arm to carry the decision. */
int test_tls13_feat_cert_with_extern_psk_psk_ke_server(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_CERT_WITH_EXTERN_PSK) && !defined(NO_PSK) && \
    defined(HAVE_SUPPORTED_CURVES) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);
    ExpectIntEQ(wolfSSL_set_cert_with_extern_psk(ssl_c, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cert_with_extern_psk(ssl_s, 1), WOLFSSL_SUCCESS);
    /* The server refuses psk_dhe_ke, so the left conjunct of the decision
     * is false; RFC 9973's own arm then carries it and the handshake still
     * completes with an (EC)DHE key share, as RFC 9973 Section 3 requires. */
    ExpectIntEQ(wolfSSL_no_dhe_psk(ssl_s), 0);

    /* DoTls13ClientHello() clears options.noPskDheKe again once RFC 9973's
     * arm has taken the decision, so only the negotiated result is asserted
     * here. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(ssl_s->options.certWithExternPsk, 1);
    ExpectIntEQ(ssl_c->options.certWithExternPsk, 1);
    ExpectIntEQ(ssl_c->options.pskNegotiated, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


/* The disabled ECH client uses its ordinary PSK path. */
int test_tls13_feat_ech_psk_disabled_client(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    defined(HAVE_SUPPORTED_CURVES) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);

    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
        WOLFSSL_SUCCESS);
    /* echConfigs stays non-NULL while disableECH is set. */
    wolfSSL_SetEchEnable(ssl_c, 0);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(ssl_c->options.pskNegotiated, 1);
    ExpectIntEQ(ssl_c->options.echAccepted, 0);
    ExpectIntEQ(ssl_c->options.disableECH, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#else
#endif
    return EXPECT_RESULT();
}

/* RFC 9849 Section 6.1.2: a ServerHello selecting a PSK when ECH was
 * rejected must make the client abort with illegal_parameter. A normal
 * wolfSSL server first produces a valid PSK ServerHello. Changing its ECH
 * acceptance confirmation lets the client exercise the rejection guard. */
int test_tls13_feat_ech_rejected_with_psk(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_ALERT_HISTORY h;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);
    int confirmOffset = RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ + VERSION_SZ +
        RAN_LEN - ECH_ACCEPT_CONFIRMATION_SZ;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);

    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.pskNegotiated, 1);
    ExpectIntGT(test_ctx.c_len, confirmOffset + ECH_ACCEPT_CONFIRMATION_SZ);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(test_ctx.c_buff[0], handshake);
        ExpectIntEQ(test_ctx.c_buff[RECORD_HEADER_SZ], server_hello);
    }
    if (EXPECT_SUCCESS())
        test_ctx.c_buff[confirmOffset] ^= 1;

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(INVALID_PARAMETER));
    ExpectIntEQ(ssl_c->options.echAccepted, 0);
    ExpectIntEQ(ssl_c->options.pskNegotiated, 0);
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_tx.level, alert_fatal);
    ExpectIntEQ(h.last_tx.code, illegal_parameter);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* ECH together with an external PSK.
 *
 * RFC 9849 Section 6.1 rule 6: when the ClientHelloInner offers
 * "pre_shared_key", the ClientHelloOuter MUST NOT advertise a PSK to the
 * client-facing server; Section 6.1.2 has it carry a GREASE extension of the
 * same shape instead. The real identities and their binders belong to the
 * ClientHelloInner, where the binders cover the inner transcript.
 *
 * The four tests below take one handshake each:
 *   - the first flight alone, read off the wire,
 *   - a full handshake in which ECH is accepted and the PSK negotiated,
 *   - the same through a HelloRetryRequest,
 *   - the same with RFC 9973 certificate authentication and a mandatory PSK.
 */
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
/* Index of the first occurrence of needle in hay, or -1. */
static int test_tls13_feat_find(const byte* hay, int haySz, const char* needle)
{
    int needleSz = (int)XSTRLEN(needle);
    int i;

    for (i = 0; i + needleSz <= haySz; i++) {
        if (XMEMCMP(hay + i, needle, (size_t)needleSz) == 0)
            return i;
    }
    return -1;
}

/* The first identity of the pre_shared_key extension in the ClientHello
 * record at rec. Returns its length and points *id at it, or returns -1. */
static int test_tls13_feat_outer_psk_id(const byte* rec, int recSz,
    const byte** id)
{
    int idx = RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ + VERSION_SZ + RAN_LEN;
    int end;
    word16 type;
    word16 len;
    word16 idsLen;
    word16 idLen;

    if (recSz < idx + ENUM_LEN || rec[0] != handshake ||
            rec[RECORD_HEADER_SZ] != client_hello)
        return -1;
    /* legacy_session_id, cipher_suites, legacy_compression_methods */
    idx += ENUM_LEN + rec[idx];
    if (idx + OPAQUE16_LEN > recSz)
        return -1;
    ato16(rec + idx, &len);
    idx += OPAQUE16_LEN + len;
    if (idx + ENUM_LEN > recSz)
        return -1;
    idx += ENUM_LEN + rec[idx];
    if (idx + OPAQUE16_LEN > recSz)
        return -1;
    ato16(rec + idx, &len);
    idx += OPAQUE16_LEN;
    end = idx + len;
    if (end > recSz)
        return -1;

    while (idx + OPAQUE16_LEN + OPAQUE16_LEN <= end) {
        ato16(rec + idx, &type);
        ato16(rec + idx + OPAQUE16_LEN, &len);
        idx += OPAQUE16_LEN + OPAQUE16_LEN;
        if (idx + len > end)
            return -1;
        if (type == TLSXT_PRE_SHARED_KEY) {
            /* identities length, then the first identity's length */
            if (len < OPAQUE16_LEN + OPAQUE16_LEN + OPAQUE32_LEN +
                    OPAQUE16_LEN)
                return -1;
            ato16(rec + idx, &idsLen);
            if (idsLen > len - OPAQUE16_LEN - OPAQUE16_LEN)
                return -1;
            ato16(rec + idx + OPAQUE16_LEN, &idLen);
            if (idsLen < OPAQUE16_LEN + idLen + OPAQUE32_LEN)
                return -1;
            *id = rec + idx + OPAQUE16_LEN + OPAQUE16_LEN;
            return (int)idLen;
        }
        idx += len;
    }
    return -1;
}

/* Read a generated outer PSK identity by position. */
static int test_tls13_feat_outer_psk_id_at(const byte* rec, int recSz,
    int position, const byte** id)
{
    const byte* first;
    const byte* p;
    const byte* end;
    word16 idsLen;
    word16 len;
    int i;

    if (position < 0 || test_tls13_feat_outer_psk_id(rec, recSz,
            &first) < 0)
        return -1;
    p = first - OPAQUE16_LEN;
    ato16(p - OPAQUE16_LEN, &idsLen);
    end = p + idsLen;
    if (end > rec + recSz)
        return -1;
    for (i = 0; i <= position && p + OPAQUE16_LEN <= end; i++) {
        ato16(p, &len);
        p += OPAQUE16_LEN;
        if (end - p < OPAQUE32_LEN ||
                len > (word32)(end - p - OPAQUE32_LEN))
            return -1;
        if (i == position) {
            *id = p;
            return len;
        }
        p += len + OPAQUE32_LEN;
    }
    return -1;
}

static const char test_tls13_feat_psk_sha256_id[] = "feat-psk-256";
static const char test_tls13_feat_psk_sha384_id[] =
    "feat-psk-for-sha384-with-a-different-length";

static unsigned int test_tls13_feat_psk_multi_client_cb(WOLFSSL* ssl,
    const char* hint, char* identity, unsigned int idMax, unsigned char* key,
    unsigned int keyMax, const char* suite)
{
    const char* name = NULL;

    (void)ssl;
    (void)hint;
#ifdef WOLFSSL_PSK_MULTI_ID_PER_CS
    if (identity[0] != 0)
        return 0;
#endif
    if (XSTRCMP(suite, "TLS13-AES128-GCM-SHA256") == 0)
        name = test_tls13_feat_psk_sha256_id;
    if (XSTRCMP(suite, "TLS13-AES256-GCM-SHA384") == 0)
        name = test_tls13_feat_psk_sha384_id;
    if (name == NULL || idMax <= XSTRLEN(name) ||
            keyMax < sizeof(test_tls13_feat_psk))
        return 0;
    XSTRNCPY(identity, name, idMax);
    XMEMCPY(key, test_tls13_feat_psk, sizeof(test_tls13_feat_psk));
    return (unsigned int)sizeof(test_tls13_feat_psk);
}

static unsigned int test_tls13_feat_psk_multi_drop_client_cb(WOLFSSL* ssl,
    const char* hint, char* identity, unsigned int idMax, unsigned char* key,
    unsigned int keyMax, const char* suite)
{
    if (ssl->options.serverState == SERVER_HELLO_RETRY_REQUEST_COMPLETE &&
            XSTRCMP(suite, "TLS13-AES128-GCM-SHA256") == 0)
        return 0;
    return test_tls13_feat_psk_multi_client_cb(ssl, hint, identity,
        idMax, key, keyMax, suite);
}

#if defined(HAVE_SUPPORTED_CURVES) && defined(WOLFSSL_SHA384) && \
    !defined(WOLFSSL_PSK_ONE_ID) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_AES_256_GCM_SHA384)
/* Offers no PSK in the first ClientHello and one after HelloRetryRequest. */
static unsigned int test_tls13_feat_psk_multi_late_client_cb(WOLFSSL* ssl,
    const char* hint, char* identity, unsigned int idMax, unsigned char* key,
    unsigned int keyMax, const char* suite)
{
    if (ssl->options.serverState != SERVER_HELLO_RETRY_REQUEST_COMPLETE)
        return 0;
    return test_tls13_feat_psk_multi_client_cb(ssl, hint, identity,
        idMax, key, keyMax, suite);
}
#endif

static unsigned int test_tls13_feat_psk_multi_server_cb(WOLFSSL* ssl,
    const char* identity, unsigned char* key, unsigned int keyMax,
    const char** suite)
{
    (void)ssl;
    if (XSTRCMP(identity, test_tls13_feat_psk_sha384_id) != 0 ||
            keyMax < sizeof(test_tls13_feat_psk))
        return 0;
    *suite = "TLS13-AES256-GCM-SHA384";
    XMEMCPY(key, test_tls13_feat_psk, sizeof(test_tls13_feat_psk));
    return (unsigned int)sizeof(test_tls13_feat_psk);
}

/* mode bit 0: no key share in the first ClientHello (HelloRetryRequest).
 * mode bit 1: RFC 9973 cert_with_extern_psk and wolfSSL_require_psk().
 * mode bit 2: two PSK identities with different lengths and hash types.
 * mode bit 3: drop the first identity after the retry chooses SHA-384. */
static int test_tls13_feat_ech_psk_accepted_ex(int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);
    if ((mode & 4) != 0) {
        wolfSSL_set_psk_client_cs_callback(ssl_c,
            (mode & 8) != 0 ? test_tls13_feat_psk_multi_drop_client_cb :
                              test_tls13_feat_psk_multi_client_cb);
        wolfSSL_set_psk_server_tls13_callback(ssl_s,
            test_tls13_feat_psk_multi_server_cb);
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c,
            "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s,
            "TLS13-AES256-GCM-SHA384"), WOLFSSL_SUCCESS);
    }
#ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
    if ((mode & 2) != 0) {
        ExpectIntEQ(wolfSSL_set_cert_with_extern_psk(ssl_c, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_cert_with_extern_psk(ssl_s, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_require_psk(ssl_c), 0);
        ExpectIntEQ(wolfSSL_require_psk(ssl_s), 0);
    }
    else
#endif
    {
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
        wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    }

    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
#ifdef HAVE_SUPPORTED_CURVES
    if ((mode & 1) != 0) {
        const byte* id = NULL;
        byte firstId[sizeof(test_tls13_feat_psk_id)];
        byte secondId[sizeof(test_tls13_feat_psk_sha384_id)];
        int idSz;
        int secondSz = 0;

        ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);

        /* First ClientHello, HelloRetryRequest, second ClientHello. The
         * GREASE identity of the outer hello has the length of the real one
         * and is the same in both: RFC 8446 Section 4.1.2 does not let a
         * second ClientHello offer other identities. */
        XMEMSET(firstId, 0, sizeof(firstId));
        ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
        idSz = test_tls13_feat_outer_psk_id_at(test_ctx.s_buff,
            test_ctx.s_len, 0, &id);
        ExpectIntEQ(idSz, (int)XSTRLEN((mode & 4) != 0 ?
            test_tls13_feat_psk_sha256_id : test_tls13_feat_psk_id));
        if (EXPECT_SUCCESS())
            XMEMCPY(firstId, id, (size_t)idSz);
        if ((mode & 4) != 0) {
            secondSz = test_tls13_feat_outer_psk_id_at(test_ctx.s_buff,
                test_ctx.s_len, 1, &id);
            ExpectIntEQ(secondSz,
                (int)XSTRLEN(test_tls13_feat_psk_sha384_id));
            if (EXPECT_SUCCESS())
                XMEMCPY(secondId, id, (size_t)secondSz);
        }
        ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl_s->options.serverState,
            SERVER_HELLO_RETRY_REQUEST_COMPLETE);
        ExpectIntEQ(test_ctx.s_len, 0);
        ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_tls13_feat_outer_psk_id_at(test_ctx.s_buff,
            test_ctx.s_len, 0, &id),
            (mode & 8) != 0 ? secondSz : idSz);
        if (EXPECT_SUCCESS())
            ExpectIntEQ(XMEMCMP((mode & 8) != 0 ? secondId : firstId, id,
                (size_t)((mode & 8) != 0 ? secondSz : idSz)), 0);
        if ((mode & 4) != 0) {
            int len = test_tls13_feat_outer_psk_id_at(test_ctx.s_buff,
                test_ctx.s_len, 1, &id);
            ExpectIntEQ(len, (mode & 8) != 0 ? -1 : secondSz);
            if (EXPECT_SUCCESS() && (mode & 8) == 0)
                ExpectIntEQ(XMEMCMP(secondId, id, (size_t)secondSz), 0);
        }
    }
#endif

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_GetEchStatus(ssl_c), WOLFSSL_ECH_STATUS_ACCEPTED);
    ExpectIntEQ(wolfSSL_GetEchStatus(ssl_s), WOLFSSL_ECH_STATUS_ACCEPTED);
    ExpectIntEQ(ssl_c->options.pskNegotiated, 1);
    ExpectIntEQ(ssl_s->options.pskNegotiated, 1);
#ifdef HAVE_SUPPORTED_CURVES
    if ((mode & 1) != 0) {
        ExpectIntEQ(ssl_c->options.serverState,
            SERVER_FINISHED_COMPLETE);
        ExpectIntEQ(ssl_c->options.hrrSentKeyShare, 1);
    }
#endif
#ifdef WOLFSSL_CERT_WITH_EXTERN_PSK
    if ((mode & 2) != 0) {
        ExpectIntEQ(ssl_c->options.certWithExternPsk, 1);
        ExpectIntEQ(ssl_s->options.certWithExternPsk, 1);
    }
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* The outer ClientHello must not carry the real PSK identity. The first
 * flight is taken off the wire before the server reads it. The public name
 * has to be there and the private name must not be, which shows that the
 * bytes searched are the outer ClientHello of an ECH offer. */
int test_tls13_feat_ech_psk_outer_identity(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);

    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);

    /* The client's first flight only. */
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_ctx.s_len, 0);

    ExpectIntGE(test_tls13_feat_find(test_ctx.s_buff, test_ctx.s_len,
        pubName), 0);
    ExpectIntEQ(test_tls13_feat_find(test_ctx.s_buff, test_ctx.s_len,
        privName), -1);
    /* RFC 9849 Section 6.1 rule 6. */
    ExpectIntEQ(test_tls13_feat_find(test_ctx.s_buff, test_ctx.s_len,
        test_tls13_feat_psk_id), -1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* ECH accepted and the external PSK negotiated in the same handshake. */
int test_tls13_feat_ech_psk_accepted(void)
{
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    return test_tls13_feat_ech_psk_accepted_ex(0);
#else
    return TEST_SKIPPED;
#endif
}

/* The same through a HelloRetryRequest: the second ClientHelloInner needs a
 * binder over the transcript that holds the first one's message hash. */
int test_tls13_feat_ech_psk_accepted_hrr(void)
{
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    defined(HAVE_SUPPORTED_CURVES)
    return test_tls13_feat_ech_psk_accepted_ex(1);
#else
    return TEST_SKIPPED;
#endif
}

/* The server selects the second of two differently sized identities after
 * HRR. Both outer GREASE identities must remain unchanged across the retry. */
int test_tls13_feat_ech_psk_multi_identity_hrr(void)
{
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(WOLFSSL_SHA384) && \
    !defined(WOLFSSL_PSK_ONE_ID) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_AES_256_GCM_SHA384)
    return test_tls13_feat_ech_psk_accepted_ex(5);
#else
    return TEST_SKIPPED;
#endif
}

int test_tls13_feat_ech_psk_drop_identity_hrr(void)
{
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(WOLFSSL_SHA384) && \
    !defined(WOLFSSL_PSK_ONE_ID) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_AES_256_GCM_SHA384)
    return test_tls13_feat_ech_psk_accepted_ex(13);
#else
    return TEST_SKIPPED;
#endif
}

/* RFC 8446 Section 4.1.2: a second ClientHello may drop PSKs but not offer
 * new ones. A client whose first ClientHello had no "pre_shared_key" must
 * not gain one, GREASE in the outer hello and real in the inner, after
 * HelloRetryRequest. */
int test_tls13_feat_ech_psk_added_after_hrr(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(WOLFSSL_SHA384) && \
    !defined(WOLFSSL_PSK_ONE_ID) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_AES_256_GCM_SHA384)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    const byte* id = NULL;
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_psk_client_cs_callback(ssl_c,
        test_tls13_feat_psk_multi_late_client_cb);
    wolfSSL_set_psk_server_tls13_callback(ssl_s,
        test_tls13_feat_psk_multi_server_cb);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c,
        "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, "TLS13-AES256-GCM-SHA384"),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);

    /* The first ClientHello has no "pre_shared_key" extension. */
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntGT(test_ctx.s_len, 0);
    ExpectIntEQ(test_tls13_feat_outer_psk_id(test_ctx.s_buff, test_ctx.s_len,
        &id), -1);
    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl_s->options.serverState,
        SERVER_HELLO_RETRY_REQUEST_COMPLETE);
    ExpectIntEQ(test_ctx.s_len, 0);

    /* The callback now offers one. The second ClientHello is refused. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(INVALID_PARAMETER));
    ExpectIntEQ(test_ctx.s_len, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The same with RFC 9973 certificate authentication and a mandatory PSK. */
int test_tls13_feat_ech_cert_with_extern_psk(void)
{
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    defined(WOLFSSL_CERT_WITH_EXTERN_PSK)
    return test_tls13_feat_ech_psk_accepted_ex(2);
#else
    return TEST_SKIPPED;
#endif
}

/* The binder in the inner hello is checked: a client holding the wrong key
 * gets as far as ECH acceptance and is then refused on the binder. */
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
static unsigned int test_tls13_feat_psk_client_wrong_key_cb(WOLFSSL* ssl,
    const char* hint, char* identity, unsigned int id_max_len,
    unsigned char* key, unsigned int key_max_len)
{
    unsigned int sz = test_tls13_feat_psk_client_cb(ssl, hint, identity,
        id_max_len, key, key_max_len);

    if (sz > 0)
        key[0] ^= 0x01;
    return sz;
}
#endif

int test_tls13_feat_ech_psk_bad_binder(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c,
        test_tls13_feat_psk_client_wrong_key_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);

    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_GetEchStatus(ssl_s), WOLFSSL_ECH_STATUS_ACCEPTED);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(BAD_BINDER));
    ExpectIntEQ(ssl_s->options.pskNegotiated, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* ECH rejected by a server that holds the PSK. The outer ClientHello offers
 * it no PSK, so the server cannot negotiate one on the outer handshake and
 * the client ends on the ECH rejection itself. With mode 1 the rejection
 * comes after a HelloRetryRequest, and the second ClientHelloOuter is checked
 * for the identity as well. */
static int test_tls13_feat_ech_psk_rejected_ex(int mode)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);

    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME, pubName,
        (word16)XSTRLEN(pubName)), WOLFSSL_SUCCESS);
    /* The server keeps its ECHConfig but refuses to use it. */
    wolfSSL_SetEchEnable(ssl_s, 0);

#ifdef HAVE_SUPPORTED_CURVES
    if (mode == 1) {
        const byte* id = NULL;
        byte firstId[sizeof(test_tls13_feat_psk_id)];
        int idSz;

        ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);
        /* First ClientHello, HelloRetryRequest, second ClientHello. */
        XMEMSET(firstId, 0, sizeof(firstId));
        ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_tls13_feat_find(test_ctx.s_buff, test_ctx.s_len,
            test_tls13_feat_psk_id), -1);
        idSz = test_tls13_feat_outer_psk_id(test_ctx.s_buff, test_ctx.s_len,
            &id);
        ExpectIntEQ(idSz, (int)XSTRLEN(test_tls13_feat_psk_id));
        if (EXPECT_SUCCESS())
            XMEMCPY(firstId, id, (size_t)idSz);
        ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl_s->options.serverState,
            SERVER_HELLO_RETRY_REQUEST_COMPLETE);
        ExpectIntEQ(test_ctx.s_len, 0);
        ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntGT(test_ctx.s_len, 0);
        ExpectIntGE(test_tls13_feat_find(test_ctx.s_buff, test_ctx.s_len,
            pubName), 0);
        ExpectIntEQ(test_tls13_feat_find(test_ctx.s_buff, test_ctx.s_len,
            test_tls13_feat_psk_id), -1);
        /* The outer handshake goes on as an ordinary one: its second
         * ClientHello offers the identity its first one did. */
        ExpectIntEQ(test_tls13_feat_outer_psk_id(test_ctx.s_buff,
            test_ctx.s_len, &id), idSz);
        if (EXPECT_SUCCESS())
            ExpectIntEQ(XMEMCMP(firstId, id, (size_t)idSz), 0);
    }
#endif

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(ECH_REQUIRED_E));
    ExpectIntEQ(ssl_c->options.echAccepted, 0);
    ExpectIntEQ(ssl_s->options.pskNegotiated, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#else
    (void)mode;
#endif
    return EXPECT_RESULT();
}

int test_tls13_feat_ech_psk_rejected_no_outer_psk(void)
{
    return test_tls13_feat_ech_psk_rejected_ex(0);
}

int test_tls13_feat_ech_psk_rejected_hrr_outer_identity(void)
{
#ifdef HAVE_SUPPORTED_CURVES
    return test_tls13_feat_ech_psk_rejected_ex(1);
#else
    return TEST_SKIPPED;
#endif
}

/* A client that requires a PSK holds a stale ECHConfig: the server has
 * rotated its ECH key. The outer ClientHello offers the server no PSK, so
 * none is negotiated. The requirement must not end the handshake at the
 * ServerHello: the client goes on to the retry configs and ends on the ECH
 * rejection itself. No connection is established without the PSK. */
int test_tls13_feat_ech_psk_required_stale_config(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_RSA) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    static const char publicName[] = "example.com";
    static const char privateName[] = "private.example.com";
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL_CTX* previous = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte oldConfig[512];
    byte newConfig[512];
    byte retry[512];
    word32 oldLen = (word32)sizeof(oldConfig);
    word32 newLen = (word32)sizeof(newConfig);
    word32 retryLen = (word32)sizeof(retry);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);
    ExpectIntEQ(wolfSSL_require_psk(ssl_c), 0);
    ExpectIntEQ(ssl_c->options.havePSK, 1);
    ExpectIntEQ(ssl_c->options.failNoPSK, 1);

    /* The client holds the config of the key the server has replaced. */
    ExpectNotNull(previous = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(previous, publicName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(previous, oldConfig, &oldLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, publicName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, newConfig, &newLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, oldConfig, oldLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privateName,
        sizeof(privateName) - 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_check_domain_name(ssl_c, publicName), WOLFSSL_SUCCESS);

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Not PSK_MISSING_ERROR, which would leave no retry configs. */
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(ECH_REQUIRED_E));
    ExpectIntEQ(wolfSSL_GetEchStatus(ssl_c), WOLFSSL_ECH_STATUS_REJECTED);
    ExpectIntEQ(wolfSSL_GetEchStatus(ssl_s), WOLFSSL_ECH_STATUS_REJECTED);
    ExpectIntEQ(ssl_c->options.pskNegotiated, 0);
    ExpectIntEQ(ssl_s->options.pskNegotiated, 0);
    ExpectIntEQ(wolfSSL_GetEchRetryConfigs(ssl_c, retry, &retryLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(retryLen, newLen);
    ExpectBufEQ(retry, newConfig, newLen);
    /* The requirement stands: nothing can be sent on this connection. */
    ExpectIntNE(wolfSSL_write(ssl_c, "x", 1), 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(previous);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A session ticket is a PSK too. Resuming under ECH, the outer ClientHello
 * must carry neither the ticket nor the session ID wolfSSL derives from it,
 * and the handshake must resume with ECH accepted. */
int test_tls13_feat_ech_ticket_resumption(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && \
    defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_SESSION_CACHE) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);
    byte readBuf[16];
    int i;
    int j;
    int found;

    for (i = 0; i < 2; i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
        if (i == 0) {
            ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0,
                0), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs,
                &configsLen), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
            (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME, privName,
            (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);

        if (i == 1) {
            ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);

            /* The first flight, before the server reads it. */
            ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
            ExpectIntGT(test_ctx.s_len, 0);
            ExpectIntEQ(ssl_c->options.resuming, 1);
            ExpectIntEQ(ssl_c->session->sessionIDSz, ID_LEN);
            ExpectIntGE(ssl_c->session->ticketLen, ID_LEN);
            /* An ECH offer serializes an empty legacy_session_id even
             * though the resumed session stores one internally. */
            ExpectIntGT(test_ctx.s_len, RECORD_HEADER_SZ +
                HANDSHAKE_HEADER_SZ + VERSION_SZ + RAN_LEN);
            if (EXPECT_SUCCESS()) {
                ExpectIntEQ(test_ctx.s_buff[RECORD_HEADER_SZ +
                    HANDSHAKE_HEADER_SZ + VERSION_SZ + RAN_LEN], 0);
            }
            /* Neither the session ID nor the head of the ticket. */
            found = 0;
            for (j = 0; EXPECT_SUCCESS() && j + ID_LEN <= test_ctx.s_len;
                    j++) {
                if (XMEMCMP(test_ctx.s_buff + j, ssl_c->session->sessionID,
                        ID_LEN) == 0 ||
                    XMEMCMP(test_ctx.s_buff + j, ssl_c->session->ticket,
                        ID_LEN) == 0) {
                    found = 1;
                    break;
                }
            }
            ExpectIntEQ(found, 0);
        }

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
        ExpectIntEQ(wolfSSL_GetEchStatus(ssl_c), WOLFSSL_ECH_STATUS_ACCEPTED);
        ExpectIntEQ(wolfSSL_GetEchStatus(ssl_s), WOLFSSL_ECH_STATUS_ACCEPTED);
        ExpectIntEQ(ssl_c->options.resuming, i);
        ExpectIntEQ(ssl_s->options.resuming, i);

        if (i == 0) {
            /* Drain the post-handshake NewSessionTicket. */
            ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1),
                WOLFSSL_ERROR_WANT_READ);
            ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
        }
        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        wolfSSL_free(ssl_s);
        ssl_s = NULL;
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* 0-RTT under ECH. A resumed session's early data keys come from the
 * transcript of the ClientHello. With ECH accepted that is the
 * ClientHelloInner, the only one the server has once it opens the extension:
 * keys taken from the ClientHelloOuter would not open the early data. */
int test_tls13_feat_ech_ticket_early_data(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && \
    defined(WOLFSSL_EARLY_DATA) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    !defined(NO_SESSION_CACHE) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    static const char earlyMsg[] = "early data under ECH";
    static const char msg[] = "after the handshake";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);
    char buf[64];
    int written = 0;
    int rd = 0;
    int i;

    for (i = 0; i < 2; i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
        ExpectIntGE(wolfSSL_set_max_early_data(ssl_s, MAX_EARLY_DATA_SZ), 0);
        if (i == 0) {
            ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0,
                0), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs,
                &configsLen), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
            (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME, privName,
            (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);

        if (i == 1) {
            ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);

            /* The first flight and the early data behind it. */
            ExpectIntEQ(wolfSSL_write_early_data(ssl_c, earlyMsg,
                (int)sizeof(earlyMsg), &written), (int)sizeof(earlyMsg));
            ExpectIntEQ(written, (int)sizeof(earlyMsg));

            /* The server opens it with keys from the inner transcript. */
            XMEMSET(buf, 0, sizeof(buf));
            ExpectIntEQ(wolfSSL_read_early_data(ssl_s, buf, sizeof(buf), &rd),
                (int)sizeof(earlyMsg));
            ExpectIntEQ(rd, (int)sizeof(earlyMsg));
            ExpectBufEQ(buf, earlyMsg, sizeof(earlyMsg));
        }

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
        ExpectIntEQ(wolfSSL_GetEchStatus(ssl_c), WOLFSSL_ECH_STATUS_ACCEPTED);
        ExpectIntEQ(wolfSSL_GetEchStatus(ssl_s), WOLFSSL_ECH_STATUS_ACCEPTED);
        ExpectIntEQ(ssl_c->options.resuming, i);
        ExpectIntEQ(ssl_s->options.resuming, i);

        if (i == 0) {
            /* Drain the post-handshake NewSessionTicket. */
            ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1),
                WOLFSSL_ERROR_WANT_READ);
            ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
        }
        else {
            ExpectIntEQ(wolfSSL_get_early_data_status(ssl_c),
                WOLFSSL_EARLY_DATA_ACCEPTED);
            ExpectIntEQ(wolfSSL_get_early_data_status(ssl_s),
                WOLFSSL_EARLY_DATA_ACCEPTED);

            /* The handshake keys took over from the early data keys. */
            ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
                (int)sizeof(msg));
            XMEMSET(buf, 0, sizeof(buf));
            ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)),
                (int)sizeof(msg));
            ExpectBufEQ(buf, msg, sizeof(msg));
        }
        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        wolfSSL_free(ssl_s);
        ssl_s = NULL;
    }

    wolfSSL_SESSION_free(sess);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The same with an external PSK in place of a ticket: the early data keys
 * of the first flight come from the PSK and the ClientHelloInner. A server
 * built with session tickets and the session cache accepts early data for a
 * cached ticket only, with or without ECH, so this runs without them. */
int test_tls13_feat_ech_psk_early_data(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECH) && defined(HAVE_SNI) && !defined(NO_PSK) && \
    defined(WOLFSSL_EARLY_DATA) && \
    (!defined(HAVE_SESSION_TICKET) || defined(NO_SESSION_CACHE)) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static const char pubName[] = "ech-public-name.com";
    static const char privName[] = "ech-private-name.com";
    static const char earlyMsg[] = "early data under ECH";
    static const char msg[] = "after the handshake";
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);
    char buf[64];
    int written = 0;
    int rd = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    wolfSSL_set_psk_client_callback(ssl_c, test_tls13_feat_psk_client_cb);
    wolfSSL_set_psk_server_callback(ssl_s, test_tls13_feat_psk_server_cb);
    wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_NONE, NULL);
    ExpectIntGE(wolfSSL_set_max_early_data(ssl_s, MAX_EARLY_DATA_SZ), 0);

    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_s, WOLFSSL_SNI_HOST_NAME, privName,
        (word16)XSTRLEN(privName)), WOLFSSL_SUCCESS);

    /* The first flight and the early data behind it. The real identity
     * stays out of the outer hello. */
    ExpectIntEQ(wolfSSL_write_early_data(ssl_c, earlyMsg,
        (int)sizeof(earlyMsg), &written), (int)sizeof(earlyMsg));
    ExpectIntEQ(written, (int)sizeof(earlyMsg));
    ExpectIntEQ(test_tls13_feat_find(test_ctx.s_buff, test_ctx.s_len,
        test_tls13_feat_psk_id), -1);

    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read_early_data(ssl_s, buf, sizeof(buf), &rd),
        (int)sizeof(earlyMsg));
    ExpectIntEQ(rd, (int)sizeof(earlyMsg));
    ExpectBufEQ(buf, earlyMsg, sizeof(earlyMsg));

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_GetEchStatus(ssl_c), WOLFSSL_ECH_STATUS_ACCEPTED);
    ExpectIntEQ(wolfSSL_GetEchStatus(ssl_s), WOLFSSL_ECH_STATUS_ACCEPTED);
    ExpectIntEQ(ssl_c->options.pskNegotiated, 1);
    ExpectIntEQ(ssl_s->options.pskNegotiated, 1);
    ExpectIntEQ(wolfSSL_get_early_data_status(ssl_c),
        WOLFSSL_EARLY_DATA_ACCEPTED);
    ExpectIntEQ(wolfSSL_get_early_data_status(ssl_s),
        WOLFSSL_EARLY_DATA_ACCEPTED);

    /* The handshake keys took over from the early data keys. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), (int)sizeof(msg));
    ExpectBufEQ(buf, msg, sizeof(msg));

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_PSK) && !defined(WOLFSSL_PSK_ONE_ID) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(WOLFSSL_SHA384) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_AES_256_GCM_SHA384)
static int test_tls13_feat_psk_suite_change_calls;

/* Names a SHA-256 cipher suite on its first call and a SHA-384 one after. */
static unsigned int test_tls13_feat_psk_suite_change_cb(WOLFSSL* ssl,
    const char* hint, char* identity, unsigned int idMax, unsigned char* key,
    unsigned int keyMax, const char** suite)
{
    (void)ssl;
    (void)hint;
    if (idMax <= XSTRLEN(test_tls13_feat_psk_id) ||
            keyMax < sizeof(test_tls13_feat_psk))
        return 0;
    XSTRNCPY(identity, test_tls13_feat_psk_id, idMax);
    XMEMCPY(key, test_tls13_feat_psk, sizeof(test_tls13_feat_psk));
    *suite = (test_tls13_feat_psk_suite_change_calls++ == 0) ?
        "TLS13-AES128-GCM-SHA256" : "TLS13-AES256-GCM-SHA384";
    return (unsigned int)sizeof(test_tls13_feat_psk);
}
#endif

/* The TLS 1.3 PSK callback is asked once when the pre_shared_key extension
 * is built and again when its binder is derived. The extension reserves the
 * binder's space from the first answer. A callback that then names a cipher
 * suite with a longer hash gets a binder that does not fit: the client must
 * refuse it and not write past the reserved space. No ECH is involved. */
int test_tls13_feat_psk_binder_len_suite_change(void)
{
    EXPECT_DECLS;
#if !defined(NO_PSK) && !defined(WOLFSSL_PSK_ONE_ID) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && defined(WOLFSSL_SHA384) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_AES_256_GCM_SHA384)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    test_tls13_feat_psk_suite_change_calls = 0;
    wolfSSL_set_psk_client_tls13_callback(ssl_c,
        test_tls13_feat_psk_suite_change_cb);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(test_tls13_feat_psk_suite_change_calls, 2);
    /* The ClientHello was not sent. */
    ExpectIntEQ(test_ctx.s_len, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* -------------------------------------------------------------------------
 * wolfssl_local_TLSX_Parse() certificate_authorities message-type gate
 * (src/tls.c :19604):
 *
 *   if (msgType != client_hello && msgType != certificate_request)
 *       return EXT_NOT_ALLOWED;
 *
 * The group only ever parses this extension out of a ClientHello, so neither
 * of the two reject rows ever existed. wolfssl_local_TLSX_Parse is
 * WOLFSSL_TEST_VIS and callable from tests/api (the campaign notes say so for
 * this module), so the rows are driven directly with a hand-built extension
 * list:
 *
 *   client_hello        -> parsed (both operands false)
 *   certificate_request -> parsed (second operand false)
 *   server_hello        -> EXT_NOT_ALLOWED (both operands true)
 * ---------------------------------------------------------------------- */
int test_tls13_tlsx_parse_ca_names_msgtype(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CA_NAMES) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    /* One distinguished name with a countryName RDN. */
    static const byte ext[] = {
        0x00, 0x2f,                      /* TLSXT_CERTIFICATE_AUTHORITIES */
        0x00, 0x13,                      /* Extension body length */
        0x00, 0x11,                      /* Authorities vector length */
        0x00, 0x0f,                      /* DistinguishedName length */
        0x30, 0x0d,                      /* Name SEQUENCE */
        0x31, 0x0b,                      /* RDN SET */
        0x30, 0x09,                      /* AttributeTypeAndValue SEQUENCE */
        0x06, 0x03, 0x55, 0x04, 0x06,    /* OID 2.5.4.6 (countryName) */
        0x13, 0x02, 0x49, 0x54           /* PrintableString "IT" */
    };
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL *ssl_c = NULL;
    struct test_memio_ctx test_ctx;
    Suites suites;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
        wolfTLSv1_3_client_method, NULL), 0);
    XMEMSET(&suites, 0, sizeof(suites));

    /* The two allowed message types parse. */
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_c, (const byte*)ext, sizeof(ext),
        client_hello, &suites), 0);
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_c, (const byte*)ext, sizeof(ext),
        certificate_request, &suites), 0);

    /* Anything else is rejected. */
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_c, (const byte*)ext, sizeof(ext),
        server_hello, NULL), WC_NO_ERR_TRACE(EXT_NOT_ALLOWED));

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* wolfssl_local_TLSX_Parse() unknown-extension message-type gate (src/tls.c
 * :19794):
 *
 *   if (IsAtLeastTLSv1_3(ssl->version) &&
 *       (msgType == server_hello || msgType == hello_retry_request ||
 *        msgType == encrypted_extensions || msgType == certificate))
 *       -> UNSUPPORTED_EXTENSION
 *
 * The group's messages either carry no unknown extension at all or carry it
 * out of a ClientHello (where the condition is false), so the reject rows
 * never existed. Drive the three reachable rows directly: a Certificate
 * message with an extension never offered in CH/CR is rejected earlier by
 * the :19100 pre-check, so the msgType == certificate operand cannot be
 * reached from the outside (needs a custom-registered extension, i.e.
 * OPENSSL_EXTRA -- not in this config). The session_ticket call pins the
 * false row: NST extensions are deliberately exempt (GREASE, RFC 8701), so
 * the unknown extension is ignored there.
 *
 * The unknown type 0xffaa sits above the semaphore range, so duplicate
 * detection does not interfere across the repeated calls.
 */
int test_tls13_tlsx_parse_unknown_ext_msgtype(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    /* An extension type nobody knows, with a two-byte body. */
    static const byte ext[] = {
        0xff, 0xaa,                      /* unknown type */
        0x00, 0x02,                      /* length */
        0x00, 0x00                       /* body */
    };
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL *ssl_c = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
        wolfTLSv1_3_client_method, NULL), 0);

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_c, (const byte*)ext, sizeof(ext),
        server_hello, NULL), WC_NO_ERR_TRACE(UNSUPPORTED_EXTENSION));
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_c, (const byte*)ext, sizeof(ext),
        hello_retry_request, NULL), WC_NO_ERR_TRACE(UNSUPPORTED_EXTENSION));
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_c, (const byte*)ext, sizeof(ext),
        encrypted_extensions, NULL), WC_NO_ERR_TRACE(UNSUPPORTED_EXTENSION));
    /* Ignored, not rejected: NST extensions are not CH responses. */
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_c, (const byte*)ext, sizeof(ext),
        session_ticket, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* Both accept entry points reject an enabled ECH configuration on DTLS
 * before consuming the ClientHello. */
int test_tls13_feat_accept_dtls_ech_guard(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS13) && defined(HAVE_ECH) && \
    defined(HAVE_SNI) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && \
    !defined(NO_RSA) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    static const char pubName[] = "public.example.com";
    static const struct {
        int (*accept)(WOLFSSL*);
        byte configured;
        byte enabled;
    } cases[] = {
        { wolfSSL_accept,        1, 1 },
        { wolfSSL_accept,        1, 0 },
        { wolfSSL_accept_TLSv13, 1, 1 },
        { wolfSSL_accept_TLSv13, 1, 0 },
        { wolfSSL_accept_TLSv13, 0, 1 }
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int helloSz;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        wolfSSL_set_verify(ssl_c, WOLFSSL_VERIFY_NONE, NULL);

        if (cases[i].configured) {
            ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, pubName, 0, 0, 0),
                WOLFSSL_SUCCESS);
        }
        wolfSSL_SetEchEnable(ssl_s, cases[i].enabled);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        helloSz = test_ctx.s_len;
        ExpectIntGT(helloSz, 0);
        ExpectIntEQ(cases[i].accept(ssl_s), -1);
        if (cases[i].configured && cases[i].enabled) {
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1),
                WC_NO_ERR_TRACE(BAD_STATE_E));
            ExpectIntEQ(test_ctx.s_len, helloSz);
        }
        else {
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

#else /* !WOLFSSL_TLS13 || !HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES */

int test_tls13_feat_optional_client_cert(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_psk_unsolicited_client_cert(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_post_handshake_unexpected_msg(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_psk_ke_no_dhe(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_psk_only_dhe_ignores_psk_ke(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_no_ticket_enc_cb(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_psk_ke_empty_key_share(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_optional_psk_falls_back_to_cert(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_pha_ctx_status_request(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_psk_ke_server_key_share_unused(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_psk_ke_server_no_key_share(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_psk_ke_client_require_psk_resumption(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_hrr_cookie_handshake(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_hrr_cookie_forces_retry(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_cert_with_extern_psk_psk_ke_server(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_full_handshake(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_disabled_client(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_disabled_server(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_rejected_with_psk(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_disabled_client(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_outer_identity(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_accepted(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_accepted_hrr(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_multi_identity_hrr(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_drop_identity_hrr(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_added_after_hrr(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_cert_with_extern_psk(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_bad_binder(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_rejected_no_outer_psk(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_rejected_hrr_outer_identity(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_required_stale_config(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_ticket_resumption(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_ticket_early_data(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_psk_early_data(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_psk_binder_len_suite_change(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_ech_config_rotation(void)
{
    return TEST_SKIPPED;
}
int test_tls13_tlsx_parse_ca_names_msgtype(void)
{
    return TEST_SKIPPED;
}
int test_tls13_tlsx_parse_unknown_ext_msgtype(void)
{
    return TEST_SKIPPED;
}
int test_tls13_feat_accept_dtls_ech_guard(void)
{
    return TEST_SKIPPED;
}

#endif
