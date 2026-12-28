/* test_ssl_hs_whitebox.c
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#include <wolfssl/internal.h>
#define WB_DTLS_ACK
enum { WB_ACK_TLS, WB_ACK_LEGACY, WB_ACK_OFF, WB_ACK_NO_HEADER, WB_ACK_SEND };
static WOLFSSL* wb_ack_client;
static int wb_ack_case;
static int wb_replies;
static int wb_acks;

/* Model the state after the first reply. Stop the receive loop when
 * another record is requested, independently of datagram timing. */
static int wb_process_reply(WOLFSSL* ssl)
{
    if (ssl != wb_ack_client)
        return ProcessReply(ssl);
    if (++wb_replies > 1)
        return WANT_READ;
    ssl->options.dtls = wb_ack_case != WB_ACK_TLS;
    ssl->version = wb_ack_case == WB_ACK_TLS ? MakeTLSv1_3() :
        wb_ack_case == WB_ACK_LEGACY ? MakeDTLSv1_2() : MakeDTLSv1_3();
    ssl->dtls13Rtx.sendAcks = wb_ack_case != WB_ACK_OFF;
    ssl->options.seenUnifiedHdr = wb_ack_case != WB_ACK_NO_HEADER;
    return 0;
}

static int wb_send_ack(WOLFSSL* ssl)
{
    if (ssl != wb_ack_client)
        return SendDtls13Ack(ssl);
    ++wb_acks;
    return WANT_WRITE;
}
#ifdef WOLFSSL_EXTRA_ALERTS
static int wb_key_error;
static int wb_alerts;
static int wb_alert(WOLFSSL* ssl, int level, int desc)
{
    if (!wb_key_error)
        return SendAlert(ssl, level, desc);
    wb_alerts += level == alert_fatal && desc == handshake_failure ? 1 : -1;
    return 0;
}
#define SendAlert wb_alert
#define SendClientKeyExchange(s) \
    (wb_key_error ? wb_key_error : SendClientKeyExchange(s))
#endif

#if defined(HAVE_SESSION_TICKET) && !defined(NO_PSK) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
#define WB_AUTH_TICKET
static WOLFSSL* wb_auth_server;
static int wb_tickets;
#define SendTicket(s) ((s) == wb_auth_server ? \
    (++wb_tickets, WANT_WRITE) : SendTicket(s))
#endif
#define ProcessReply wb_process_reply
#define SendDtls13Ack wb_send_ack
#endif

#include <src/ssl.c>
#ifdef WB_DTLS_ACK
#undef ProcessReply
#undef SendDtls13Ack
#ifdef WOLFSSL_EXTRA_ALERTS
#undef SendClientKeyExchange
#undef SendAlert

static int wb_key_alerts(void)
{
    static const int errors[] = { NO_PEER_KEY, PSK_KEY_ERROR, MEMORY_E };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    size_t i;
    int failed = 0;

    if (ctx == NULL)
        return 1;
    for (i = 0; i < XELEM_CNT(errors); i++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        if (ssl == NULL) {
            failed = 1;
            break;
        }
        ssl->options.connectState = FIRST_REPLY_FIRST;
        wb_key_error = errors[i];
        wb_alerts = 0;
        if (wolfSSL_connect(ssl) != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
                ssl->error != errors[i] || wb_alerts != (i < 2))
            failed = 1;
        wb_key_error = 0;
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#ifdef WB_AUTH_TICKET
#undef SendTicket
/* Stop on a pending session ticket or at the client authentication check.
 * Both precede ChangeCipherSpec, so neither needs a live transport. */
static int wb_auth_ticket(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());
    int row;
    int failed = 0;

    if (ctx == NULL)
        return 1;
    for (row = 0; row < 3; row++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        if (ssl == NULL) {
            failed = 1;
            break;
        }
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.havePSK = 1;
        ssl->options.acceptState = ACCEPT_SECOND_REPLY_DONE;
        ssl->options.verifyPeer = 1;
        ssl->options.verifyNone = 0;
        ssl->options.failNoCert = row != 0;
        ssl->options.peerAuthGood = 0;
        ssl->options.createTicket = 1;
        ssl->options.noTicketTls12 = row == 2;
#ifdef WOLFSSL_SCTP
        ssl->options.dtlsSctp = row == 2;
#endif
        wb_auth_server = ssl;
        wb_tickets = 0;
        if (wolfSSL_accept(ssl) != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
                ssl->options.peerAuthGood != (row == 0) ||
                wb_tickets != (row != 2) ||
                (row != 2 && ssl->error != WC_NO_ERR_TRACE(WANT_WRITE)) ||
                (row == 2 && ssl->options.acceptState != TICKET_SENT))
            failed = 1;
        wb_auth_server = NULL;
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

static int wb_ack_after_reply(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());
    int failed = 0;

    if (ctx == NULL)
        return 1;
    for (wb_ack_case = WB_ACK_TLS; wb_ack_case <= WB_ACK_SEND; wb_ack_case++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int sendAck = wb_ack_case == WB_ACK_SEND;
        int ret;

        if (ssl == NULL) {
            failed = 1;
            break;
        }
        ssl->options.connectState = CLIENT_HELLO_SENT;
        wb_replies = wb_acks = 0;
        wb_ack_client = ssl;
        ret = wolfSSL_connect(ssl);
        wb_ack_client = NULL;
        if (ret != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
                ssl->error != (sendAck ? WC_NO_ERR_TRACE(WANT_WRITE) :
                                         WC_NO_ERR_TRACE(WANT_READ)) ||
                wb_replies != (sendAck ? 1 : 2) || wb_acks != sendAck ||
                ssl->dtls13SendingAckOrRtx != sendAck ||
                ssl->dtls13Rtx.sendAcks !=
                    (!sendAck && wb_ack_case != WB_ACK_OFF)) {
            printf("ACK row %d returned %d, error %d, replies %d, ACKs %d\n",
                wb_ack_case, ret, ssl->error, wb_replies, wb_acks);
            failed = 1;
        }
        ssl->options.dtls = 1;
        ssl->version = MakeDTLSv1_2();
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#if !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)

static int wb_flush_send(WOLFSSL* ssl, char* data, int size, void* context)
{
    int* sent = (int*)context;

    (void)ssl;
    if (size != 1 || data[0] != 'T')
        return WOLFSSL_CBIO_ERR_GENERAL;
    *sent += size;
    return size;
}

/* The flush helpers see the stored phase after a previous call filled the
 * output buffer. Use a transport mock to verify which phase follows. */
static int wb_accept_flush(WOLFSSL* ssl)
{
    static const byte advances[] = {
        ACCEPT_FIRST_REPLY_DONE, SERVER_HELLO_SENT, CERT_SENT,
        CERT_STATUS_SENT, KEY_EXCHANGE_SENT, CERT_REQ_SENT,
        ACCEPT_SECOND_REPLY_DONE, TICKET_SENT, CHANGE_CIPHER_SENT
    };
    size_t i;

    for (i = 0; i < sizeof(advances) / sizeof(advances[0]); i++) {
        ssl->options.acceptState = advances[i];
        ssl->buffers.outputBuffer.length = 1;
        if (wolfssl_accept_flush(ssl) != 0 ||
            ssl->options.acceptState != advances[i] + 1 ||
            ssl->buffers.outputBuffer.length != 0)
            return 1;
    }

    ssl->options.acceptState = ACCEPT_BEGIN;
    ssl->buffers.outputBuffer.length = 1;
    if (wolfssl_accept_flush(ssl) != 0 ||
        ssl->options.acceptState != ACCEPT_BEGIN)
        return 1;

    ssl->options.acceptState = CERT_SENT;
    ssl->fragOffset = 1;
    ssl->buffers.outputBuffer.length = 1;
    if (wolfssl_accept_flush(ssl) != 0 || ssl->options.acceptState != CERT_SENT)
        return 1;
    ssl->fragOffset = 0;
    ssl->options.buildingMsg = 1;
    ssl->buffers.outputBuffer.length = 1;
    if (wolfssl_accept_flush(ssl) != 0 || ssl->options.acceptState != CERT_SENT)
        return 1;
    ssl->options.buildingMsg = 0;
    return 0;
}

static int wb_connect_flush(WOLFSSL* ssl)
{
    ssl->options.connectState = CONNECT_BEGIN;
    ssl->fragOffset = 1;
    ssl->buffers.outputBuffer.length = 1;
    if (wolfssl_connect_flush(ssl) != 0 ||
        ssl->options.connectState != CONNECT_BEGIN)
        return 1;
    ssl->fragOffset = 0;
    ssl->options.buildingMsg = 1;
    ssl->buffers.outputBuffer.length = 1;
    if (wolfssl_connect_flush(ssl) != 0 ||
        ssl->options.connectState != CONNECT_BEGIN)
        return 1;
    ssl->options.buildingMsg = 0;

#ifdef WOLFSSL_DTLS13
    ssl->version = MakeDTLSv1_3();
    ssl->options.dtls = 1;
    ssl->dtls13SendingAckOrRtx = 1;
    ssl->buffers.outputBuffer.length = 1;
    if (wolfssl_connect_flush(ssl) != 0 ||
        ssl->options.connectState != CONNECT_BEGIN ||
        ssl->dtls13SendingAckOrRtx != 0)
        return 1;
#endif
    ssl->buffers.outputBuffer.length = 1;
    if (wolfssl_connect_flush(ssl) != 0 ||
        ssl->options.connectState != CONNECT_BEGIN + 1)
        return 1;
    return 0;
}

#if defined(WOLF_PRIVATE_KEY_ID) && defined(HAVE_PK_CALLBACKS) && \
    defined(HAVE_ECC) && !defined(NO_CERTS)
#define WB_EXTERNAL_KEY
/* Credential selection only checks that a signing provider is installed. */
static int wb_external_sign(WOLFSSL* ssl, const byte* in, unsigned int inSz,
    byte* out, word32* outSz, const byte* key, unsigned int keySz, void* ctx)
{
    (void)ssl;
    (void)in;
    (void)inSz;
    (void)out;
    (void)outSz;
    (void)key;
    (void)keySz;
    (void)ctx;
    return NOT_COMPILED_IN;
}
#endif

static int wb_handshake_limits(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    int failed = 0;
    int fatal = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);

    wolfSSL_CTX_free(ctx);
    if (ssl == NULL)
        return 1;
#if defined(OPENSSL_ALL) || defined(WOLFSSL_NGINX) || \
    defined(WOLFSSL_HAPROXY) || defined(OPENSSL_EXTRA) || defined(HAVE_LIGHTY)
    ssl->options.side = WOLFSSL_SERVER_END;
    ssl->options.acceptState = ACCEPT_BEGIN;
    if (wolfSSL_SSL_in_connect_init(ssl) != 0)
        failed = 1;
    ssl->options.acceptState = ACCEPT_BEGIN + 1;
    if (wolfSSL_SSL_in_connect_init(ssl) != 1)
        failed = 1;
    ssl->options.acceptState = ACCEPT_THIRD_REPLY_DONE;
    if (wolfSSL_SSL_in_connect_init(ssl) != 0)
        failed = 1;
    ssl->options.acceptState = ACCEPT_BEGIN;
#endif

#if !defined(NO_DH) && (defined(OPENSSL_EXTRA) || defined(WOLFSSL_WPAS_SMALL))
    {
        byte borrowed = 1;
        ssl->buffers.weOwnDH = 0;
        ssl->buffers.serverDH_P.buffer = &borrowed;
        ssl->buffers.serverDH_G.buffer = &borrowed;
        wolfSSL_set_connect_state(ssl);
        if (ssl->buffers.serverDH_P.buffer != NULL ||
                ssl->buffers.serverDH_G.buffer != NULL)
            failed = 1;
        ssl->buffers.weOwnDH = 1;
        ssl->buffers.serverDH_P.buffer =
            (byte*)XMALLOC(1, ssl->heap, DYNAMIC_TYPE_PUBLIC_KEY);
        ssl->buffers.serverDH_G.buffer =
            (byte*)XMALLOC(1, ssl->heap, DYNAMIC_TYPE_PUBLIC_KEY);
        if (ssl->buffers.serverDH_P.buffer == NULL ||
                ssl->buffers.serverDH_G.buffer == NULL)
            failed = 1;
        wolfSSL_set_connect_state(ssl);
        if (ssl->buffers.serverDH_P.buffer != NULL ||
                ssl->buffers.serverDH_G.buffer != NULL)
            failed = 1;
    }
#endif
    ssl->options.side = WOLFSSL_NEITHER_END;
    if (wolfSSL_negotiate(NULL) != fatal || wolfSSL_negotiate(ssl) != fatal)
        failed = 1;
    /* A fixed version masked by the caller fails before any transport I/O. */
    ssl->options.side = WOLFSSL_CLIENT_END;
    ssl->options.downgrade = 0;
    ssl->version = MakeTLSv1_2();
    ssl->options.mask |= WOLFSSL_OP_NO_TLSv1_2;
    if (wolfSSL_negotiate(ssl) != fatal ||
            ssl->error != WC_NO_ERR_TRACE(VERSION_ERROR))
        failed = 1;
#ifndef NO_CERTS
    /* Check successful version reconciliation with the server side
     * stopping before any transport I/O. */
    ssl->options.mask &= ~WOLFSSL_OP_NO_TLSv1_2;
    ssl->options.side = WOLFSSL_SERVER_END;
#ifdef WOLFSSL_TLS13
    ssl->options.tls1_3 = 0;
#endif
    ssl->error = 0;
#ifndef NO_PSK
    ssl->options.havePSK = 0;
#endif
#ifdef HAVE_ANON
    ssl->options.useAnon = 0;
#endif
#ifdef WOLFSSL_MULTICAST
    ssl->options.haveMcast = 0;
#endif
#ifdef WB_EXTERNAL_KEY
    {
        DerBuffer cert;
        byte data = 0;
        XMEMSET(&cert, 0, sizeof(cert));
        cert.buffer = &data;
        cert.length = sizeof(data);
        ssl->buffers.certificate = &cert;
        ssl->devId = INVALID_DEVID;
        if (wolfssl_accept_check_creds(ssl) != fatal ||
                ssl->error != WC_NO_ERR_TRACE(NO_PRIVATE_KEY))
            failed = 1;
        ssl->error = 0;
        ssl->devId = 1;
        if (wolfssl_accept_check_creds(ssl) != 0)
            failed = 1;
        ssl->devId = INVALID_DEVID;
        wolfSSL_CTX_SetEccSignCb(ssl->ctx, wb_external_sign);
        if (wolfssl_accept_check_creds(ssl) != 0)
            failed = 1;
        wolfSSL_CTX_SetEccSignCb(ssl->ctx, NULL);
        ssl->buffers.certificate = NULL;
    }
#endif
#ifdef HAVE_SECURE_RENEGOTIATION
    {
        SecureRenegotiation scr;
        XMEMSET(&scr, 0, sizeof(scr));
        scr.enabled = 1;
        ssl->secure_renegotiation = &scr;
        ssl->options.side = WOLFSSL_CLIENT_END;
        if (_Rehandshake(ssl) != WC_NO_ERR_TRACE(SECURE_RENEGOTIATION_E))
            failed = 1;
        ssl->options.side = WOLFSSL_SERVER_END;
        if (_Rehandshake(ssl) != WC_NO_ERR_TRACE(SECURE_RENEGOTIATION_E))
            failed = 1;
        /* A ClientHello already processed by the server skips preparation. */
        ssl->options.acceptState = ACCEPT_FIRST_REPLY_DONE;
        if (_Rehandshake(ssl) != fatal ||
                ssl->error != WC_NO_ERR_TRACE(NO_PRIVATE_KEY))
            failed = 1;
        ssl->secure_renegotiation = NULL;
    }
#else
    /* A prior fatal alert stops accept immediately after reconciliation. */
    ssl->options.fatalAlert = 1;
    if (wolfSSL_negotiate(ssl) != fatal ||
            ssl->error != WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E))
        failed = 1;
#endif
#endif
    wolfSSL_free(ssl);
    return failed;
}

int main(void)
{
    WOLFSSL* ssl;
    byte payload = 'T';
    int sent = 0;
    int failed;

    ssl = (WOLFSSL*)XMALLOC(sizeof(*ssl), NULL, DYNAMIC_TYPE_SSL);
    if (ssl == NULL)
        return 1;
    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->pendingAlert.level = alert_none;
    ssl->buffers.outputBuffer.buffer = &payload;
    ssl->buffers.outputBuffer.bufferSize = 1;
    ssl->CBIOSend = wb_flush_send;
    ssl->IOCB_WriteCtx = &sent;

    failed = wb_handshake_limits();
    failed |= wb_accept_flush(ssl);
    failed |= wb_connect_flush(ssl);
    if (sent == 0)
        failed = 1;
    XFREE(ssl, NULL, DYNAMIC_TYPE_SSL);
#ifdef WB_DTLS_ACK
    failed |= wb_ack_after_reply();
#ifdef WOLFSSL_EXTRA_ALERTS
    failed |= wb_key_alerts();
#endif
#ifdef WB_AUTH_TICKET
    failed |= wb_auth_ticket();
#endif
#endif
    if (failed)
        puts("ssl_api_hs white-box: unexpected buffered handshake state");
    return failed;
}

#else

int main(void)
{
    return 0;
}

#endif
