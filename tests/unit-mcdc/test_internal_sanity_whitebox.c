/* test_internal_sanity_whitebox.c -- MC/DC white-box driver for
 * SanityCheckMsgReceived in src/internal.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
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

/* WHY A WHITE-BOX, AND WHY IT NEEDS NO HANDSHAKE.
 *
 * SanityCheckMsgReceived is the handshake ordering police: for each of the
 * fourteen message types it refuses the message if it arrives on the wrong
 * side, arrives twice, or arrives before or after a message it must follow or
 * precede. It is the densest uncovered cluster in internal.c after the suite
 * table, and every condition in it is a rejection -- which is to say, every
 * condition in it is a check that only a malformed or hostile peer triggers.
 *
 * That is exactly why the handshake tests cannot cover it. A conforming peer
 * walks the one accepted ordering, so on every call from tests/api each of
 * these decisions is taken false, and MC/DC's independence pair -- the operand
 * changing value AND the outcome changing with it -- never exists. Reaching
 * the line is not the same as pairing the operand, and running more handshakes
 * produces more of the same vector.
 *
 * The fixture is the whole trick, and it is smaller than it looks. The
 * function touches ssl->options, ssl->msgsReceived and ssl->specs, and reads
 * ssl->arrays and ssl->status_request only after NULL-guarding them. The one
 * thing it dereferences unguarded is SSL_CM(ssl), which is ssl->ctx->cm. So
 * the fixture is a zeroed WOLFSSL with its ctx pointed at a real CTX -- and
 * nothing else. No certificate, no key, no transport, no peer, and in
 * particular no wolfSSL_new, which returns NULL for a server CTX with no
 * certificate loaded and which is what silently turned an earlier white-box in
 * this campaign into a no-op that still exited 0. Both sides are swept from
 * one client CTX, because options.side is a field, not a constructor argument.
 *
 * The vectors are one-at-a-time sweeps from both saturated baselines, the same
 * construct as the InitSuites driver. For a decision `!A || B || C`, the
 * all-set and all-clear states take it both ways, and the state differing in
 * exactly one bit gives that operand its pair -- for every operand of every
 * decision, from O(n) calls instead of O(2^n). Both sides are swept because
 * roughly half the arms open with a side check, and both message-state and
 * option-state are swept against each other's saturated ends so an operand is
 * never masked by a short-circuit that never varies.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 *   - Bail paths print, so "covered nothing" differs from "nothing to say".
 */

#include <wolfssl/options.h>

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/internal.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
#ifdef WOLFSSL_TLS13
/* The real parser rejects the version that selects this dispatcher.
 * Model a successful handoff for just the control connection. */
static WOLFSSL* wb_accepted;
static int wb_hello_result(WOLFSSL* ssl, const byte* input, word32* idx,
    word32 sz, byte* type)
{
    if (ssl == wb_accepted) {
        *idx += sz;
        return 0;
    }
    return DoTls13ServerHello(ssl, input, idx, sz, type);
}
#define DoTls13ServerHello wb_hello_result
#endif
#ifdef WOLFSSL_DTLS
/* Intercept only the call with the literal change_cipher_hs argument.
 * Keep the static definition and all other callers unchanged. */
static int wb_ccs_check(WOLFSSL* ssl, byte type);
#define WB_CCS_change_cipher_hs unused, wb_ccs_check,
#define WB_CHECK_NAME(first, name, ...) name
#define WB_CHECK_SELECT(arg) WB_CHECK_NAME(arg, SanityCheckMsgReceived, unused)
#define SanityCheckMsgReceived(s, t) WB_CHECK_SELECT(WB_CCS_ ## t)(s, t)
#endif
#endif

#include <src/internal.c>
#ifdef DoTls13ServerHello
#undef DoTls13ServerHello
#endif
#ifdef WB_CCS_change_cipher_hs
#undef SanityCheckMsgReceived
#undef WB_CHECK_SELECT
#undef WB_CHECK_NAME
#undef WB_CCS_change_cipher_hs
#define WB_CCS_CHECK
static WOLFSSL* wb_ccs_fault;
static int wb_ccs_check(WOLFSSL* ssl, byte type)
{
    if (ssl == wb_ccs_fault)
        return WC_NO_ERR_TRACE(SANITY_MSG_E);
    return SanityCheckMsgReceived(ssl, type);
}
#endif

#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)

static int g_calls;

/* ------------------------------------------------------ message-state bits */

enum {
    M_HELLO_REQUEST = 0, M_CLIENT_HELLO, M_SERVER_HELLO, M_HELLO_VERIFY,
    M_SESSION_TICKET, M_HELLO_RETRY, M_CERTIFICATE, M_CERT_STATUS,
    M_SERVER_KEY_EXCH, M_CERT_REQUEST, M_SERVER_HELLO_DONE, M_CERT_VERIFY,
    M_CLIENT_KEY_EXCH, M_FINISHED, M_CHANGE_CIPHER, M_COUNT
};

/* Set ssl->msgsReceived from a bit mask. The struct is a bitfield, so it
 * cannot be indexed; the switch is the price of sweeping it generically. */
static void wb_set_msgs(WOLFSSL* ssl, word32 mask)
{
    int i;

    XMEMSET(&ssl->msgsReceived, 0, sizeof(ssl->msgsReceived));
    for (i = 0; i < M_COUNT; i++) {
        if ((mask & (1U << i)) == 0)
            continue;
        switch (i) {
            case M_HELLO_REQUEST:    ssl->msgsReceived.got_hello_request = 1;
                                     break;
            case M_CLIENT_HELLO:     ssl->msgsReceived.got_client_hello = 1;
                                     break;
            case M_SERVER_HELLO:     ssl->msgsReceived.got_server_hello = 1;
                                     break;
            case M_HELLO_VERIFY:
                    ssl->msgsReceived.got_hello_verify_request = 1;
                    break;
            case M_SESSION_TICKET:   ssl->msgsReceived.got_session_ticket = 1;
                                     break;
            case M_HELLO_RETRY:
                    ssl->msgsReceived.got_hello_retry_request = 1;
                    break;
            case M_CERTIFICATE:      ssl->msgsReceived.got_certificate = 1;
                                     break;
            case M_CERT_STATUS:
                    ssl->msgsReceived.got_certificate_status = 1;
                    break;
            case M_SERVER_KEY_EXCH:
                    ssl->msgsReceived.got_server_key_exchange = 1;
                    break;
            case M_CERT_REQUEST:
                    ssl->msgsReceived.got_certificate_request = 1;
                    break;
            case M_SERVER_HELLO_DONE:
                    ssl->msgsReceived.got_server_hello_done = 1;
                    break;
            case M_CERT_VERIFY:
                    ssl->msgsReceived.got_certificate_verify = 1;
                    break;
            case M_CLIENT_KEY_EXCH:
                    ssl->msgsReceived.got_client_key_exchange = 1;
                    break;
            case M_FINISHED:         ssl->msgsReceived.got_finished = 1;
                                     break;
            case M_CHANGE_CIPHER:    ssl->msgsReceived.got_change_cipher = 1;
                                     break;
            default: break;
        }
    }
}

/* ------------------------------------------------------- option-state bits */

enum {
    O_RESUMING = 0, O_VERIFY_PEER, O_PSK_CIPHER, O_ANON_CIPHER,
    O_HAVE_PEER_CERT, O_HAVE_PEER_VERIFY, O_DTLS, O_COUNT
};

static void wb_set_opts(WOLFSSL* ssl, word32 mask)
{
    ssl->options.resuming        = (mask & (1U << O_RESUMING))   ? 1 : 0;
    ssl->options.verifyPeer      = (mask & (1U << O_VERIFY_PEER)) ? 1 : 0;
    ssl->options.usingPSK_cipher = (mask & (1U << O_PSK_CIPHER)) ? 1 : 0;
    ssl->options.usingAnon_cipher= (mask & (1U << O_ANON_CIPHER)) ? 1 : 0;
    ssl->options.havePeerCert    = (mask & (1U << O_HAVE_PEER_CERT)) ? 1 : 0;
    ssl->options.havePeerVerify  = (mask & (1U << O_HAVE_PEER_VERIFY)) ? 1 : 0;
#ifdef WOLFSSL_DTLS
    ssl->options.dtls            = (mask & (1U << O_DTLS)) ? 1 : 0;
#endif
}

/* --------------------------------------------------------------- one call */

/* Reset only what the function reads, then call it. Nothing here is allocated
 * or owned, so there is no teardown and no ordering between vectors. */
static void wb_call(WOLFSSL* ssl, byte type, int side, word32 msgs,
                    word32 opts, byte kea, byte staticEcdh)
{
    ssl->options.side = (byte)side;
    /* A server past ServerHelloDone, so the client flight checks are reached */
    ssl->options.acceptState = SERVER_HELLO_DONE;
    wb_set_msgs(ssl, msgs);
    wb_set_opts(ssl, opts);
    ssl->specs.kea = kea;
    ssl->specs.static_ecdh = staticEcdh;

    (void)SanityCheckMsgReceived(ssl, type);
    g_calls++;
}

/* For one message type on one side: sweep the message state one bit at a time
 * from each saturated end against each saturated option state, then the option
 * state the same way against each saturated message state, then the key
 * exchange values that server_hello_done and certificate_request test. */
static void wb_sweep_type(WOLFSSL* ssl, byte type, int side)
{
    const word32 msgAll = (1U << M_COUNT) - 1U;
    const word32 optAll = (1U << O_COUNT) - 1U;
    word32 optEnds[2];
    int i, e;

    optEnds[0] = 0;
    optEnds[1] = optAll;

    /* message bits, one at a time from both ends, under both option ends */
    for (e = 0; e < 2; e++) {
        wb_call(ssl, type, side, 0,      optEnds[e], rsa_kea, 0);
        wb_call(ssl, type, side, msgAll, optEnds[e], rsa_kea, 0);
        for (i = 0; i < M_COUNT; i++) {
            wb_call(ssl, type, side, 1U << i,          optEnds[e], rsa_kea, 0);
            wb_call(ssl, type, side, msgAll & ~(1U << i), optEnds[e],
                    rsa_kea, 0);
        }
    }

    /* option bits, one at a time from both ends, under both message ends */
    for (e = 0; e < 2; e++) {
        word32 msgs = e ? msgAll : 0;
        for (i = 0; i < O_COUNT; i++) {
            wb_call(ssl, type, side, msgs, 1U << i,          rsa_kea, 0);
            wb_call(ssl, type, side, msgs, optAll & ~(1U << i), rsa_kea, 0);
        }
    }

    /* `ssl->specs.kea != rsa_kea && ... static_ecdh` in certificate_request
     * and server_hello_done: each operand needs a pair, and a build only ever
     * negotiates one kea per connection. The message state omits
     * server_key_exchange so the enclosing decision is entered. */
    {
        const word32 msgs = msgAll & ~(1U << M_SERVER_KEY_EXCH);
        static const byte keas[3] = { rsa_kea, psk_kea, ecc_diffie_hellman_kea };
        size_t k;

        for (k = 0; k < sizeof(keas) / sizeof(keas[0]); k++) {
            wb_call(ssl, type, side, msgs, 0, keas[k], 0);
            wb_call(ssl, type, side, msgs, 0, keas[k], 1);
        }
    }
}


/* ------------------------------------------------ accepting baselines

 * The saturated sweeps above are not enough on their own, and the reason is
 * worth stating because it cost a measurement to find. Most arms are a
 * sequence: first a prerequisite check that returns early, then the
 * out-of-order chain. Sweeping from an all-clear state never reaches the
 * chain, because the prerequisite is missing; sweeping from an all-set state
 * never reaches it either, because the duplicate check fires first. Both ends
 * are refused at the door, and the chain -- which is where the multi-operand
 * decisions actually live -- is evaluated by neither.
 *
 * So each arm gets the state in which its message is ACCEPTED: prerequisites
 * present, its own bit clear, every forbidden successor clear. From there one
 * flipped bit puts exactly one operand of the chain true with the rest false,
 * and the baseline itself is the partner where all of them are false. That is
 * the independence pair, per operand, and the baseline is what a conforming
 * peer produces -- the flips are what an attacker sends.
 */
typedef struct {
    byte   type;
    int    side;
    word32 base;
    const char* what;
} SanityBase;

#define B(x) (1U << (x))

static const SanityBase kBases[] = {
    { hello_request, WOLFSSL_CLIENT_END, 0, "HelloRequest" },
    { client_hello,  WOLFSSL_SERVER_END, 0, "ClientHello" },
    { server_hello,  WOLFSSL_CLIENT_END, 0, "ServerHello" },
    { hello_verify_request, WOLFSSL_CLIENT_END, 0, "HelloVerifyRequest" },

    /* ServerHello seen, ServerHelloDone seen, nothing after it yet. */
    { session_ticket, WOLFSSL_CLIENT_END,
      B(M_SERVER_HELLO) | B(M_SERVER_HELLO_DONE), "SessionTicket" },

    { certificate, WOLFSSL_CLIENT_END, B(M_SERVER_HELLO), "Certificate/client" },
    { certificate, WOLFSSL_SERVER_END, B(M_CLIENT_HELLO), "Certificate/server" },

    { certificate_status, WOLFSSL_CLIENT_END,
      B(M_SERVER_HELLO) | B(M_CERTIFICATE), "CertificateStatus" },

    { server_key_exchange, WOLFSSL_CLIENT_END,
      B(M_SERVER_HELLO) | B(M_CERTIFICATE), "ServerKeyExchange" },

    { certificate_request, WOLFSSL_CLIENT_END,
      B(M_SERVER_HELLO) | B(M_CERTIFICATE) | B(M_SERVER_KEY_EXCH),
      "CertificateRequest" },

    { server_hello_done, WOLFSSL_CLIENT_END,
      B(M_SERVER_HELLO) | B(M_CERTIFICATE) | B(M_SERVER_KEY_EXCH) |
      B(M_CERT_STATUS), "ServerHelloDone" },

    { certificate_verify, WOLFSSL_SERVER_END,
      B(M_CLIENT_HELLO) | B(M_CERTIFICATE) | B(M_CLIENT_KEY_EXCH),
      "CertificateVerify" },

    { client_key_exchange, WOLFSSL_SERVER_END,
      B(M_CLIENT_HELLO) | B(M_CERTIFICATE), "ClientKeyExchange" },

    { finished, WOLFSSL_CLIENT_END,
      B(M_SERVER_HELLO) | B(M_SERVER_HELLO_DONE) | B(M_CHANGE_CIPHER),
      "Finished/client" },
    { finished, WOLFSSL_SERVER_END,
      B(M_CLIENT_HELLO) | B(M_CLIENT_KEY_EXCH) | B(M_CHANGE_CIPHER),
      "Finished/server" },

    { change_cipher_hs, WOLFSSL_CLIENT_END,
      B(M_SERVER_HELLO) | B(M_SERVER_HELLO_DONE), "ChangeCipher/client" },
    { change_cipher_hs, WOLFSSL_SERVER_END,
      B(M_CLIENT_HELLO) | B(M_CLIENT_KEY_EXCH) | B(M_CERT_VERIFY),
      "ChangeCipher/server" },
};

static void wb_sweep_baselines(WOLFSSL* ssl)
{
    const word32 optAll = (1U << O_COUNT) - 1U;
    size_t r;
    int i;

    for (r = 0; r < sizeof(kBases) / sizeof(kBases[0]); r++) {
        const SanityBase* b = &kBases[r];

        /* the accepting vector: every chain operand false */
        wb_call(ssl, b->type, b->side, b->base, 0, rsa_kea, 0);

        /* one operand true at a time, the rest still false */
        for (i = 0; i < M_COUNT; i++)
            wb_call(ssl, b->type, b->side, b->base ^ (1U << i), 0, rsa_kea, 0);

        /* the option operands in the same chains -- resuming, verifyPeer,
         * usingPSK_cipher, usingAnon_cipher, havePeerCert, havePeerVerify,
         * dtls -- paired against the accepting baseline. */
        for (i = 0; i < O_COUNT; i++) {
            wb_call(ssl, b->type, b->side, b->base, 1U << i, rsa_kea, 0);
            wb_call(ssl, b->type, b->side, b->base, optAll & ~(1U << i),
                    rsa_kea, 0);
        }

        /* `kea != rsa_kea && !static_ecdh && !psk-without-hint` decides
         * whether a missing ServerKeyExchange is an error. A build negotiates
         * one kea, so these operands have no pair outside this loop. */
        {
            static const byte keas[3] = { rsa_kea, psk_kea,
                                          ecc_diffie_hellman_kea };
            word32 noSkex = b->base & ~B(M_SERVER_KEY_EXCH);
            size_t k;

            for (k = 0; k < sizeof(keas) / sizeof(keas[0]); k++) {
                wb_call(ssl, b->type, b->side, noSkex, 0, keas[k], 0);
                wb_call(ssl, b->type, b->side, noSkex, 0, keas[k], 1);
            }
        }
    }
}


/* ------------------------------------------------- DoHandShakeMsgType

 * The other half of the ordering police: before a handshake message is
 * dispatched to its parser, this function refuses it if the handshake is
 * already complete, if it is the first message from a server and is not a
 * ServerHello, if it is the first message from a client and is not a
 * ClientHello, or -- for DTLS -- if a ServerHelloDone arrives before the
 * ServerHello. Those are four state guards on top of the length check, and
 * like SanityCheckMsgReceived they are all rejections that a conforming peer
 * never triggers.
 *
 * Two things make it drivable without a handshake. The guards run before any
 * dispatch, so no message body has to parse -- the input can be zeros. And
 * every guard calls SendAlert on its way out, which is the only reason this
 * needs more than the zeroed fixture: a send callback that consumes and
 * discards. Without one the alert path dereferences a NULL CBIOSend.
 *
 * The vectors again sweep one field at a time from a state that is ACCEPTED,
 * because from a saturated state the first guard fires and the rest are never
 * evaluated.
 */

static int wb_send_sink(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    (void)ssl; (void)buf; (void)ctx;
    return sz;              /* swallow the alert, report it fully written */
}

static void wb_msgtype(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
{
    static byte input[64];
    static const byte kTypes[] = {
        client_hello, server_hello, server_hello_done, hello_request,
        certificate, finished, session_ticket, 200
    };
    /* Each row is a handshake state. The first is the accepting one for a
     * client receiving a ServerHello; the rest each differ from an accepting
     * state in one field, so that field's operand gets its pair. */
    static const struct {
        int  side;
        byte dtls;
        byte handShakeDone;
        byte handShakeState;
        byte serverState;
        byte clientState;
        const char* what;
    } rows[] = {
        { WOLFSSL_CLIENT_END, 0, 0, NULL_STATE, NULL_STATE, NULL_STATE,
          "client, nothing received yet" },
        { WOLFSSL_CLIENT_END, 0, 0, HANDSHAKE_DONE, SERVER_HELLO_COMPLETE,
          NULL_STATE, "client, handshake already complete" },
        { WOLFSSL_CLIENT_END, 0, 1, NULL_STATE, SERVER_HELLO_COMPLETE,
          NULL_STATE, "client, handShakeDone set" },
        { WOLFSSL_CLIENT_END, 0, 0, NULL_STATE, SERVER_HELLO_COMPLETE,
          NULL_STATE, "client, server hello seen" },
        { WOLFSSL_CLIENT_END, 1, 0, NULL_STATE, NULL_STATE, NULL_STATE,
          "DTLS client, nothing received yet" },
        { WOLFSSL_CLIENT_END, 1, 0, NULL_STATE, SERVER_HELLO_COMPLETE,
          NULL_STATE, "DTLS client, server hello seen" },
        { WOLFSSL_SERVER_END, 0, 0, NULL_STATE, NULL_STATE, NULL_STATE,
          "server, nothing received yet" },
        { WOLFSSL_SERVER_END, 0, 0, NULL_STATE, NULL_STATE,
          CLIENT_HELLO_COMPLETE, "server, client hello seen" },
        { WOLFSSL_SERVER_END, 0, 1, HANDSHAKE_DONE, NULL_STATE,
          CLIENT_HELLO_COMPLETE, "server, handshake complete" },
        { WOLFSSL_SERVER_END, 1, 0, NULL_STATE, NULL_STATE, NULL_STATE,
          "DTLS server, nothing received yet" },
    };
    size_t r, t;

    XMEMSET(input, 0, sizeof(input));

    for (r = 0; r < sizeof(rows) / sizeof(rows[0]); r++) {
        for (t = 0; t < sizeof(kTypes) / sizeof(kTypes[0]); t++) {
            word32 idx = 0;

            XMEMSET(ssl, 0, sizeof(*ssl));
            ssl->ctx = ctx;
            ssl->CBIOSend = wb_send_sink;
            ssl->version.major = SSLv3_MAJOR;
            ssl->version.minor = TLSv1_2_MINOR;
            ssl->options.side = (byte)rows[r].side;
            ssl->options.handShakeDone = rows[r].handShakeDone;
            ssl->options.handShakeState = rows[r].handShakeState;
            ssl->options.serverState = rows[r].serverState;
            ssl->options.clientState = rows[r].clientState;
#ifdef WOLFSSL_DTLS
            ssl->options.dtls = rows[r].dtls;
#endif
            /* size fits inside totalSz: the length guard is taken false so
             * the state guards below it are reached at all */
            (void)DoHandShakeMsgType(ssl, input, &idx, kTypes[t], 4,
                                     (word32)sizeof(input));
            g_calls++;

            /* an empty HelloRequest, which a client before its first
             * handshake is done skips */
            if (kTypes[t] == hello_request) {
                idx = 0;
                ssl->options.side = (byte)rows[r].side;
                ssl->options.handShakeDone = rows[r].handShakeDone;
                (void)DoHandShakeMsgType(ssl, input, &idx, kTypes[t], 0,
                                         (word32)sizeof(input));
                g_calls++;
            }

            /* and once with size past totalSz, which is the other half of
             * the `*inOutIdx + size > totalSz` pair */
            idx = 0;
            XMEMSET(ssl, 0, sizeof(*ssl));
            ssl->ctx = ctx;
            ssl->CBIOSend = wb_send_sink;
            ssl->options.side = (byte)rows[r].side;
            (void)DoHandShakeMsgType(ssl, input, &idx, kTypes[t], 4096, 8);
            g_calls++;
        }
    }
}

/* ---------------------------------------------------------------- main */

#ifndef NO_WOLFSSL_CLIENT
static int wb_server_flight(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
{
    /* A server certificate is optional with PSK or anonymous suites. Only
     * plain PSK with an empty identity hint can omit ServerKeyExchange. */
    static const struct { byte kea; int needsCert, needsExchange; } rows[] = {
        { rsa_kea, 1, 0 }, { diffie_hellman_kea, 1, 1 },
#ifndef NO_PSK
        { psk_kea, 0, 0 }, { dhe_psk_kea, 0, 1 }, { ecdhe_psk_kea, 0, 1 }
#endif
    };
    Arrays arrays;
    size_t i;
    unsigned int mask;
    XMEMSET(&arrays, 0, sizeof(arrays));
    for (i = 0; i < XELEM_CNT(rows); i++) {
        for (mask = 0; mask < 32; mask++) {
            int cert = (mask & 1) != 0;
            int exchange = (mask & 2) != 0;
            int anon = (mask & 4) != 0;
            int needExchange = rows[i].needsExchange;
            int expected = 0;
            XMEMSET(ssl, 0, sizeof(*ssl));
            ssl->ctx = ctx;
            ssl->options.side = WOLFSSL_CLIENT_END;
            ssl->specs.kea = rows[i].kea;
            ssl->msgsReceived.got_certificate = cert;
            ssl->msgsReceived.got_server_key_exchange = exchange;
            ssl->options.usingAnon_cipher = anon;
            ssl->arrays = (mask & 8) ? &arrays : NULL;
#ifndef NO_PSK
            arrays.server_hint[0] = (mask & 16) ? 'h' : 0;
            if (rows[i].kea == psk_kea)
                needExchange = ssl->arrays == NULL || arrays.server_hint[0];
#endif
            if ((!cert && rows[i].needsCert && !anon) ||
                (!exchange && needExchange))
                expected = WC_NO_ERR_TRACE(OUT_OF_ORDER_E);
            if (SanityCheckMsgReceived(ssl, server_hello_done) != expected) {
                printf("server flight failed for row %u mask %u\n",
                       (unsigned)i, mask);
                ssl->arrays = NULL;
                return 1;
            }
        }
    }
    ssl->arrays = NULL;
    return 0;
}
#endif

#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_CLIENT_AUTH)
static int wb_client_auth_flight(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
{
    unsigned int mask;
    for (mask = 0; mask < 16; mask++) {
        int expected = mask == 1 ? WC_NO_ERR_TRACE(OUT_OF_ORDER_E) : 0;
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->ctx = ctx;
        ssl->options.side = WOLFSSL_SERVER_END;
        /* A server past ServerHelloDone in a full handshake */
        ssl->options.acceptState = SERVER_HELLO_DONE;
        ssl->msgsReceived.got_client_hello = 1;
        ssl->options.verifyPeer = (mask & 1) != 0;
        ssl->options.usingPSK_cipher = (mask & 2) != 0;
        ssl->options.usingAnon_cipher = (mask & 4) != 0;
        ssl->msgsReceived.got_certificate = (mask & 8) != 0;
        if (SanityCheckMsgReceived(ssl, client_key_exchange) != expected)
            return 1;
    }
    return 0;
}
#endif

#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT)
typedef struct {
    int writes;
    int bytes;
    int wouldBlock;
} WbFlightSink;

static int wb_capture_flight(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    WbFlightSink* sink = (WbFlightSink*)ctx;
    (void)ssl;
    (void)buf;
    ++sink->writes;
    if (sink->wouldBlock)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    sink->bytes += sz;
    return sz;
}

/* A future flight waits for the missing message. Old messages and
 * premature Finished messages must leave the reassembly queue empty. */
static int wb_dtls_order(WOLFSSL_CTX* ctx)
{
    static const struct {
        byte type, seq, sentFinished, complete, queued;
    } rows[] = {
        { finished, 0, 0, 0, 0 },
        { finished, 1, 0, 0, 0 },
        { finished, 2, 0, 0, 0 },
        { finished, 2, 1, 0, 1 },
        { finished, 2, 1, 1, 0 },
        { server_hello, 0, 0, 0, 0 },
#ifdef WOLFSSL_SCTP
        { server_hello, 0, 0, 1, 0 },
#endif
        { server_hello, 2, 0, 0, 1 },
        { server_hello_done, 1, 0, 0, 0 },
        { server_hello_done, 2, 0, 0, 1 }
    };
    size_t i;
    for (i = 0; i < XELEM_CNT(rows); ++i) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        byte msg[DTLS_HANDSHAKE_HEADER_SZ + TLS_FINISHED_SZ] = { 0 };
        word32 idx = 0;
        int ret, queued;
        byte sz = rows[i].type == finished ? TLS_FINISHED_SZ :
                  (byte)(rows[i].type == server_hello);
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_sink;
        ssl->curRL.pvMajor = ssl->version.major;
        ssl->curRL.pvMinor = ssl->version.minor;
        ssl->keys.dtls_expected_peer_handshake_number = 1;
        ssl->keys.curEpoch = ssl->keys.dtls_epoch = 1;
        ssl->options.connectState = rows[i].sentFinished ? FINISHED_DONE :
                                    CLIENT_HELLO_SENT;
        if (rows[i].complete)
            ssl->options.handShakeState = HANDSHAKE_DONE;
#ifdef WOLFSSL_SCTP
        if (rows[i].complete && rows[i].type == server_hello &&
                wolfSSL_dtls_set_sctp(ssl) != WOLFSSL_SUCCESS) {
            wolfSSL_free(ssl);
            return 1;
        }
#endif
        msg[0] = rows[i].type;
        msg[3] = msg[11] = sz;
        msg[5] = rows[i].seq;
        ret = DoDtlsHandShakeMsg(ssl, msg, &idx, DTLS_HANDSHAKE_HEADER_SZ + sz);
        queued = ssl->dtls_rx_msg_list != NULL;
        wolfSSL_free(ssl);
        /* The in-order ServerHelloDone reaches the message-order check
         * before the client has received a ServerHello. */
        if (ret != (rows[i].type == server_hello_done && rows[i].seq == 1 ?
                WC_NO_ERR_TRACE(OUT_OF_ORDER_E) : 0) || queued != rows[i].queued) {
            printf("DTLS order row %u returned %d, queued %d\n",
                   (unsigned)i, ret, queued);
            return 1;
        }
    }
    return 0;
}

static int wb_resend_flight(WOLFSSL_CTX* ctx)
{
    enum { HEADER_SZ = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ };
    static const struct {
        byte server, firstOnly, group, block, writes, records;
    } cases[] = {
        { 0, 0, 0, 0, 2, 2 },
        { 0, 1, 0, 0, 2, 2 },
        { 0, 0, 1, 0, 1, 2 },
#ifndef NO_WOLFSSL_SERVER
        { 1, 1, 0, 0, 1, 1 },
        { 1, 0, 0, 0, 2, 2 },
        { 1, 1, 1, 0, 1, 1 },
        { 1, 1, 0, 1, 1, 0 },
#endif
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        WbFlightSink sink;
        byte record[HEADER_SZ + 3];
        int n, ret = 0, expectedBytes = 0;

        if (ssl == NULL)
            return 1;
        ssl->options.side = cases[i].server ? WOLFSSL_SERVER_END :
                                              WOLFSSL_CLIENT_END;
        ssl->options.acceptState = SERVER_HELLO_DONE;
        ssl->options.connectState = CLIENT_HELLO_SENT;
        ssl->options.groupMessages = cases[i].group;
        ssl->CBIOSend = wb_capture_flight;
        ssl->IOCB_WriteCtx = &sink;
        XMEMSET(&sink, 0, sizeof(sink));
        sink.wouldBlock = cases[i].block;
        for (n = 0; n < 2; ++n) {
            /* Empty PSK hint and ServerHelloDone, or empty client certificate
             * list and a zero-length PSK identity. */
            enum HandShakeType type = cases[i].server ?
                (n == 0 ? server_key_exchange : server_hello_done) :
                (n == 0 ? certificate : client_key_exchange);
            word32 sz = cases[i].server ? (n == 0 ? 2 : 0) : (n == 0 ? 3 : 2);
            XMEMSET(record, 0, sizeof(record));
            AddHeaders(record, sz, (byte)type, ssl);
            ret = DtlsMsgPoolSave(ssl, record, HEADER_SZ + sz, type);
            if (ret != 0)
                break;
            if (n < cases[i].records)
                expectedBytes += HEADER_SZ + (int)sz;
        }
        if (ret == 0)
            ret = DtlsMsgPoolSend(ssl, cases[i].firstOnly);
        wolfSSL_free(ssl);
        if (ret != (cases[i].block ? WC_NO_ERR_TRACE(WANT_WRITE) : 0) ||
                sink.writes != cases[i].writes || sink.bytes != expectedBytes) {
            printf("DTLS retransmit row %u failed (ret %d, writes %d, "
                   "bytes %d)\n", (unsigned)i, ret, sink.writes, sink.bytes);
            return 1;
        }
    }
    return 0;
}
#endif

#ifndef NO_WOLFSSL_CLIENT
/* Finished authenticates the incoming flight before publishing the session. */
static int wb_finished(WOLFSSL_CTX* ctx)
{
    enum {
        SERVER = 1, RESUME = 2, RENEW = 4, EMPTY = 8, PASSIVE = 16,
        WRONG_HASH = 32, ECH_REJECTED = 64
    };
    static const struct {
        unsigned flags;
        byte published, complete, discarded;
    } cases[] = {
        { 0,                             1, 1, 0 },
        { PASSIVE,                       0, 1, 0 },
        { RESUME,                        0, 0, 0 },
#ifndef NO_WOLFSSL_SERVER
        { SERVER,                        0, 0, 0 },
        { SERVER | RESUME,               0, 1, 0 },
#endif
        { WRONG_HASH,                    0, 0, 0 },
#ifdef HAVE_SESSION_TICKET
        { RENEW | RESUME,                1, 0, 0 },
        { RENEW | RESUME | EMPTY,        0, 0, 0 },
        { RENEW | WRONG_HASH,            0, 0, 1 },
#ifndef NO_WOLFSSL_SERVER
        { SERVER | RENEW | WRONG_HASH,   0, 0, 0 },
#endif
#if defined(WOLFSSL_TLS13) && defined(HAVE_ECH)
        { RENEW | ECH_REJECTED,                0, 1, 0 },
        { RENEW | WRONG_HASH | ECH_REJECTED,   0, 0, 0 },
#endif
#endif
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        static const byte verify[TLS_FINISHED_SZ] = { 0x43, 0x75, 0xc3 };
        unsigned flags = cases[i].flags;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        byte input[1 + TLS_FINISHED_SZ];
        word32 idx = 1;
        int ret, failed;
#if defined(HAVE_SESSION_TICKET) && defined(WOLFSSL_TLS13) && defined(HAVE_ECH)
        WOLFSSL_EchConfig config;
        WOLFSSL_EchConfig* savedConfig;
#endif

        if (ssl == NULL)
            return 1;
        ssl->options.tls = 1;
        ssl->options.side = (flags & SERVER) ? WOLFSSL_SERVER_END :
                                               WOLFSSL_CLIENT_END;
        ssl->options.resuming = (flags & RESUME) != 0;
        ssl->options.sessionCacheOff = 1;
        ssl->arrays->sessionIDSz = 1;
        ssl->arrays->sessionID[0] = 0xa5;
        ssl->session->sessionIDSz = 0;
        XMEMCPY(&ssl->hsHashes->verifyHashes, verify, sizeof(verify));
        input[0] = 0;
        XMEMCPY(input + 1, verify, sizeof(verify));
        if (flags & WRONG_HASH)
            input[1] ^= 1;
#ifdef HAVE_SESSION_TICKET
        ssl->msgsReceived.got_session_ticket = (flags & RENEW) != 0;
        if (!(flags & EMPTY) && SetSessionTicket(ssl->session, verify, 1) != 0) {
            wolfSSL_free(ssl);
            return 1;
        }
#if defined(WOLFSSL_TLS13) && defined(HAVE_ECH)
        savedConfig = ssl->echConfigs;
        if (flags & ECH_REJECTED) {
            XMEMSET(&config, 0, sizeof(config));
            ssl->echConfigs = &config;
            ssl->options.disableECH = 0;
            ssl->options.echAccepted = 0;
        }
#endif
#endif
#ifdef WOLFSSL_DTLS
        ssl->keys.dtls_handshake_number = 7;
        ssl->keys.dtls_expected_peer_handshake_number = 8;
#endif
        ret = DoFinished(ssl, input, &idx, sizeof(verify), sizeof(input),
                (flags & PASSIVE) ? SNIFF : NO_SNIFF);
        failed = (ret != ((flags & WRONG_HASH) ?
                    WC_NO_ERR_TRACE(VERIFY_FINISHED_ERROR) : 0)) ||
                 idx != ((flags & WRONG_HASH) ? 1 : sizeof(input)) ||
                 ssl->options.handShakeDone != cases[i].complete ||
                 ssl->session->sessionIDSz != cases[i].published ||
                 (cases[i].published && ssl->session->sessionID[0] != 0xa5);
#ifdef HAVE_SESSION_TICKET
        if (ssl->session->ticketLen != ((flags & EMPTY) || cases[i].discarded ?
                                        0 : 1))
            failed = 1;
#if defined(WOLFSSL_TLS13) && defined(HAVE_ECH)
        ssl->echConfigs = savedConfig;
#endif
#endif
#ifdef WOLFSSL_DTLS
        if (ssl->options.dtls &&
                (ssl->keys.dtls_handshake_number != (cases[i].complete ? 0 : 7)
                 || ssl->keys.dtls_expected_peer_handshake_number !=
                    (cases[i].complete ? 0 : 8)))
            failed = 1;
#endif
        wolfSSL_free(ssl);
        if (failed) {
            printf("Finished row %u failed (ret %d)\n", (unsigned)i, ret);
            return 1;
        }
    }
    return 0;
}
#endif

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CERTS) && !defined(NO_RSA)
static int wb_message_order(WOLFSSL_CTX* ctx, int datagram)
{
    WOLFSSL* ssl;
    int row;
    int failed = 0;

#ifdef HAVE_SESSION_TICKET
    /* A ticket without a session ID gets a separate cache ID only if
     * the RNG succeeds. The ticket itself is retained either way. */
    for (row = 0; !datagram && row < 2; row++) {
        const byte ticket[] = { 1, 2, 3 };
        WC_RNG* rng;
        int ret;
        ssl = wolfSSL_new(ctx);
        if (ssl == NULL)
            return 1;
        rng = ssl->rng;
        if (row)
            ssl->rng = NULL;
        ret = SetTicket(ssl, ticket, sizeof(ticket));
        ssl->rng = rng;
        if (ret != 0 || ssl->session->haveAltSessionID != !row ||
                ssl->session->ticketLen != sizeof(ticket) ||
                XMEMCMP(ssl->session->ticket, ticket, sizeof(ticket)) != 0) {
            printf("ticket cache ID row %d returned %d\n", row, ret);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
#endif
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_TICKET_EXPIRE) && \
    !defined(NO_ASN_TIME)
    /* A missing timestamp or an unlimited lifetime suppresses expiry. */
    for (row = 0; !datagram && row < 3; ++row) {
        const byte ticket[] = { 1 };
        ssl = wolfSSL_new(ctx);
        if (ssl == NULL || wolfSSL_set_SessionTicket(ssl, ticket,
                sizeof(ticket)) != WOLFSSL_SUCCESS) {
            wolfSSL_free(ssl);
            return 1;
        }
        ssl->CBIOSend = wb_send_sink;
        ssl->options.resuming = 1;
        ssl->session->bornOn = row == 0 ? 0 : LowResTimer() - 10;
        ssl->session->timeout = row == 1 ? 0 : 1;
        if (SendClientHello(ssl) != 0 || ssl->options.resuming != (row != 2)) {
            printf("ticket expiration row %d failed\n", row);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
#endif
#ifdef HAVE_SECURE_RENEGOTIATION
#if defined(HAVE_SERVER_RENEGOTIATION_INFO) && !defined(NO_WOLFSSL_SERVER) && \
    defined(WOLFSSL_DTLS)
    /* A second ClientHello is a duplicate unless renegotiation is enabled.
     * Refuse a new flight before either epoch can wrap. */
    for (row = 0; datagram && row < 6; ++row) {
        byte msg[DTLS_HANDSHAKE_HEADER_SZ] = { 0 };
        word32 idx = sizeof(msg);
        SecureRenegotiation* saved;
        int ret;
        ssl = wolfSSL_new(ctx);
        if (ssl == NULL ||
                wolfSSL_UseSecureRenegotiation(ssl) != WOLFSSL_SUCCESS ||
                ssl->secure_renegotiation == NULL) {
            wolfSSL_free(ssl);
            return 1;
        }
        saved = ssl->secure_renegotiation;
        saved->enabled = row >= 2;
        if (row == 0)
            ssl->secure_renegotiation = NULL;
        ssl->CBIOSend = wb_send_sink;
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.handShakeDone = 1;
        ssl->msgsReceived.got_client_hello = 1;
        ssl->options.dtlsStateful = 1;
        ssl->keys.dtls_epoch = row == 2 ? 0xFFFF : 1;
        ssl->keys.peerSeq[0].nextEpoch = row == 3 ? 0xFFFF : 1;
        if (row == 4)
            ssl->options.mask |= WOLFSSL_OP_NO_RENEGOTIATION;
        ret = DoHandShakeMsgType(ssl, msg, &idx, client_hello, 0, sizeof(msg));
        /* Without either guard, the empty hello reaches the parser. */
        if ((row < 2 && ret != WC_NO_ERR_TRACE(DUPLICATE_MSG_E)) ||
                (row == 5 && ret != WC_NO_ERR_TRACE(BUFFER_ERROR)) ||
                (row >= 2 && row < 5 && (ret != 0 ||
                    ssl->alert_history.last_tx.code != no_renegotiation))) {
            printf("DTLS renegotiation row %d returned %d\n", row, ret);
            failed = 1;
        }
        ssl->secure_renegotiation = saved;
        wolfSSL_free(ssl);
    }
#endif
    /* A client declines HelloRequest unless renegotiation was negotiated. */
    for (row = 0; row < 3; row++) {
        SecureRenegotiation* saved;
        ssl = wolfSSL_new(ctx);
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_sink;
        if (wolfSSL_UseSecureRenegotiation(ssl) != WOLFSSL_SUCCESS ||
                ssl->secure_renegotiation == NULL) {
            wolfSSL_free(ssl);
            return 1;
        }
        saved = ssl->secure_renegotiation;
        saved->enabled = row == 2;
        saved->advertiseOnly = 0;
        if (row == 0)
            ssl->secure_renegotiation = NULL;
        if (DoHelloRequest(ssl, 0) != 0 ||
                (ssl->alert_history.last_tx.code == no_renegotiation) !=
                (row != 2))
            failed = 1;
        ssl->secure_renegotiation = saved;
        wolfSSL_free(ssl);
    }
#endif
    for (row = 0; row < 3; row++) {
        byte input[DTLS_HANDSHAKE_HEADER_SZ + 1] = { 0 };
        word32 idx = datagram ? DTLS_HANDSHAKE_HEADER_SZ : HANDSHAKE_HEADER_SZ;
        byte type = row == 2 ? certificate_request : server_hello_done;
        int ret;
        ssl = wolfSSL_new(ctx);
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_sink;
        ssl->msgsReceived.got_server_hello = 1;
        ssl->msgsReceived.got_certificate = 1;
        ssl->specs.kea = (byte)rsa_kea;
        if (row != 0 || !datagram)
            ssl->options.serverState = SERVER_HELLO_COMPLETE;
        /* The parsed-message flag is set before completion of ServerHello.
         * DTLS must still reject an early ServerHelloDone. */
        ret = DoHandShakeMsgType(ssl, input, &idx, type, 0, sizeof(input));
        if (ret != (row == 2 ? WC_NO_ERR_TRACE(BUFFER_ERROR) :
            (row == 0 && datagram ? WC_NO_ERR_TRACE(OUT_OF_ORDER_E) : 0))) {
            printf("message order row %d dtls %d returned %d\n",
                row, datagram, ret);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_WPAS)
    /* A full flight after an attempted resumption is allowed for tickets.
     * A nonempty, echoed session ID alone commits the peer to resume. */
    for (row = 0; row < 3; row++) {
        byte input[DTLS_HANDSHAKE_HEADER_SZ + 1] = { 0 };
        word32 idx = datagram ? DTLS_HANDSHAKE_HEADER_SZ : HANDSHAKE_HEADER_SZ;
        int ret;

        ssl = wolfSSL_new(ctx);
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_sink;
        ssl->msgsReceived.got_server_hello = 1;
        ssl->msgsReceived.got_certificate = 1;
        ssl->specs.kea = (byte)rsa_kea;
        ssl->options.serverState = SERVER_HELLO_COMPLETE;
        ssl->options.resuming = 1;
        ssl->arrays->sessionIDSz = (byte)(row != 0);
        if (row == 2 && SetSessionTicket(ssl->session, input, 1) != 0)
            failed = 1;
        ret = DoHandShakeMsgType(ssl, input, &idx, server_hello_done, 0,
                                 sizeof(input));
        if (ret != (row == 1 ? WC_NO_ERR_TRACE(OUT_OF_ORDER_E) : 0) ||
                ssl->options.resuming != (row == 1)) {
            printf("resumption row %d dtls %d returned %d\n", row, datagram,
                ret);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
#endif
    for (row = 0; row < 3; row++) {
        int ret;
        ssl = wolfSSL_new(ctx);
        if (ssl == NULL)
            return 1;
        ssl->msgsReceived.got_server_hello = 1;
        ssl->msgsReceived.got_certificate = 1;
        ssl->specs.kea = row == 0 ? ecc_static_diffie_hellman_kea :
            diffie_hellman_kea;
        ssl->msgsReceived.got_server_key_exchange = row == 2;
        ret = SanityCheckMsgReceived(ssl, certificate_request);
        if (ret != (row == 1 ? WC_NO_ERR_TRACE(OUT_OF_ORDER_E) : 0))
            failed = 1;
        wolfSSL_free(ssl);
    }
#if !defined(NO_PSK) && (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2))
    /* A missing staple is fatal for a certificate or anonymous suite.
     * With only a PSK there is no certificate to check. */
    for (row = 0; row < 3; row++) {
        int ret;
        int expected = row == 0 ? 0 : WC_NO_ERR_TRACE(OCSP_CERT_UNKNOWN);
        int saved;
        ssl = wolfSSL_new(ctx);
        if (ssl == NULL)
            return 1;
        saved = SSL_CM(ssl)->ocspMustStaple;
        SSL_CM(ssl)->ocspMustStaple = 1;
        ssl->msgsReceived.got_server_hello = 1;
        ssl->msgsReceived.got_certificate = row == 1;
        ssl->msgsReceived.got_server_key_exchange = 1;
        ssl->options.usingAnon_cipher = row == 2;
        ssl->specs.kea = row == 0 ? psk_kea : diffie_hellman_kea;
        ret = SanityCheckMsgReceived(ssl, server_hello_done);
        SSL_CM(ssl)->ocspMustStaple = saved;
        if (ret != expected)
            failed = 1;
        wolfSSL_free(ssl);
    }
#ifdef HAVE_CERTIFICATE_STATUS_REQUEST
    /* With PSK there is no peer certificate to trigger the initial missing
     * staple check. If a pending status request falls back to a lookup with
     * OCSP disabled, only a required staple makes the lookup error fatal. */
    for (row = 0; row < 2; row++) {
        int ret;
        int saved;
        ssl = wolfSSL_new(ctx);
        if (ssl == NULL)
            return 1;
        ssl->msgsReceived.got_server_hello = 1;
        ssl->msgsReceived.got_server_key_exchange = 1;
        ssl->specs.kea = psk_kea;
        if (wolfSSL_UseOCSPStapling(ssl, WOLFSSL_CSR_OCSP, 0) !=
                WOLFSSL_SUCCESS) {
            wolfSSL_free(ssl);
            return 1;
        }
        ssl->status_request = WOLFSSL_CSR_OCSP;
        saved = SSL_CM(ssl)->ocspMustStaple;
        SSL_CM(ssl)->ocspMustStaple = (byte)row;
        ret = SanityCheckMsgReceived(ssl, server_hello_done);
        SSL_CM(ssl)->ocspMustStaple = saved;
        if (ret != (row ? WC_NO_ERR_TRACE(OCSP_LOOKUP_FAIL) : 0)) {
            printf("PSK status fallback row %d returned %d\n", row, ret);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
#endif
#endif
#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_CLIENT_AUTH)
    /* Distinguish seeing the ClientHello header from completing its
     * handler. Only after completion may we process a Certificate. */
    for (row = 0; !datagram && row < 3; row++) {
        byte input[HANDSHAKE_HEADER_SZ + 1] = { 0 };
        word32 idx = HANDSHAKE_HEADER_SZ;
        byte type = row == 2 ? client_hello : certificate;
        int expected = row == 0 ? WC_NO_ERR_TRACE(OUT_OF_ORDER_E) :
            WC_NO_ERR_TRACE(BUFFER_ERROR);
        int ret;
        ssl = wolfSSL_new(ctx);
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_sink;
        ssl->options.side = WOLFSSL_SERVER_END;
        if (type == certificate) {
            ssl->msgsReceived.got_client_hello = 1;
            ssl->options.acceptState = SERVER_HELLO_DONE;
        }
        if (row == 1)
            ssl->options.clientState = CLIENT_HELLO_COMPLETE;
        ret = DoHandShakeMsgType(ssl, input, &idx, type, 0, sizeof(input));
        if (ret != expected) {
            printf("client message order row %d returned %d\n", row, ret);
            failed = 1;
        }
        ssl->options.side = WOLFSSL_CLIENT_END;
        wolfSSL_free(ssl);
    }
#endif
    return failed;
}

#if defined(WOLFSSL_TLS13) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    ((defined(HAVE_ED25519) && !defined(NO_ED25519_CLIENT_AUTH)) || \
     (defined(HAVE_ED448) && !defined(NO_ED448_CLIENT_AUTH)))
/* On a failed Hello the legacy dispatcher still owns the cached transcript.
 * TLS 1.3 no longer needs those bytes for a direct signature. */
#define WB_HELLO_CACHE
static int wb_hello_cache(WOLFSSL_CTX* ctx)
{
    int row;
    int failed = 0;
    for (row = 0; row < 4; row++) {
        byte type = row < 2 ? server_hello : client_hello;
        byte msg[HANDSHAKE_HEADER_SZ] = { 0 };
        word32 idx = HANDSHAKE_HEADER_SZ;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int ret;
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_sink;
        ssl->options.side = row < 2 ? WOLFSSL_CLIENT_END : WOLFSSL_SERVER_END;
        ssl->options.verifyPeer = 1;
        ssl->options.cacheMessages = 1;
        if (row & 1)
            ssl->version.minor = TLSv1_3_MINOR;
        msg[0] = type;
        ret = DoHandShakeMsgType(ssl, msg, &idx, type, 0, sizeof(msg));
        if (ret != WC_NO_ERR_TRACE(BUFFER_ERROR) ||
                ssl->options.cacheMessages != !(row & 1)) {
            printf("cached Hello row %d returned %d, cache %d\n", row, ret,
                ssl->options.cacheMessages);
            failed = 1;
        }
        ssl->options.side = WOLFSSL_CLIENT_END;
        wolfSSL_free(ssl);
    }
    return failed;
}
#endif

#ifdef WOLFSSL_TLS13
/* A TLS 1.3 version in the legacy version field routes the message to
 * DoTls13ServerHello, which requires the legacy TLS 1.2 encoding. Only
 * send an alert for its failure if no fatal alert was already sent. */
static int wb_server_hello_alert(WOLFSSL_CTX* ctx)
{
    int row;
    int failed = 0;
    for (row = 0; row < 3; row++) {
        byte msg[2 + RAN_LEN + 1] = { SSLv3_MAJOR, TLSv1_3_MINOR };
        word32 idx = 0;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int ret;
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_sink;
        ssl->version.minor = TLSv1_3_MINOR;
        if (row == 1) {
            ssl->alert_history.last_tx.level = alert_fatal;
            ssl->alert_history.last_tx.code = handshake_failure;
        }
        wb_accepted = row == 2 ? ssl : NULL;
        ret = DoServerHello(ssl, msg, &idx, sizeof(msg));
        wb_accepted = NULL;
        if (row == 2) {
            if (ret != 0 || idx != sizeof(msg) ||
                    ssl->alert_history.last_tx.level != -1)
                failed = 1;
        }
        else if (ret != WC_NO_ERR_TRACE(VERSION_ERROR) ||
                ssl->alert_history.last_tx.level != alert_fatal ||
                ssl->alert_history.last_tx.code !=
                    (row ? handshake_failure :
                           wolfssl_alert_protocol_version)) {
            printf("ServerHello alert row %d returned %d, code %d\n", row,
                ret, ssl->alert_history.last_tx.code);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
    return failed;
}
#endif

#ifdef BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
static int wb_hello_options(WOLFSSL_CTX* ctx)
{
    int row;
    int failed = 0;
#if defined(HAVE_SERVER_RENEGOTIATION_INFO) && \
    defined(HAVE_SECURE_RENEGOTIATION) && \
    !defined(WOLFSSL_HARDEN_TLS_NO_SCR_CHECK)
    /* Omit renegotiation_info. Check both a missing extension object
     * and an offered extension that the peer did not acknowledge. */
    for (row = 0; row < 4; row++) {
        byte msg[2 + RAN_LEN + 1 + 2 + 1] = { SSLv3_MAJOR, TLSv1_2_MINOR };
        word32 idx = 0;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int ret;
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_sink;
        ssl->scr_check_enabled = row != 0;
        if (row == 1)
            ssl->secure_renegotiation = NULL;
        if (row == 3) {
            /* The SSL 3.0 exemption uses the negotiated version. */
            ssl->version.minor = msg[1] = SSLv3_MINOR;
        }
        if (row == 2 && wolfSSL_UseSecureRenegotiation(ssl) !=
                WOLFSSL_SUCCESS) {
            wolfSSL_free(ssl);
            return 1;
        }
        msg[sizeof(msg) - 3] = ECC_BYTE;
        msg[sizeof(msg) - 2] = TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
        ret = DoServerHello(ssl, msg, &idx, sizeof(msg));
        if (ret != (row == 1 || row == 2 ?
                WC_NO_ERR_TRACE(SECURE_RENEGOTIATION_E) : 0)) {
            printf("ServerHello SCR row %d returned %d\n", row, ret);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
#endif
    for (row = 0; row < 9; row++) {
        byte msg[2 + RAN_LEN + 1 + 2 + 1 + 7] = { SSLv3_MAJOR, TLSv1_2_MINOR };
        word32 len = sizeof(msg) - 7;
        word32 idx = 0;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int expected = 0;
        int ret;

        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_sink;
        msg[len - 3] = ECC_BYTE;
        msg[len - 2] = TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
        msg[len - 1] = (row == 1 || row == 3) ? ZLIB_COMPRESSION : 0;
        ssl->options.usingCompression = row == 2 || row == 3;
        if (row == 1)
            expected = WC_NO_ERR_TRACE(COMPRESSION_ERROR);
        /* Check both marker bytes and the unmarked server random when
         * the client supports TLS 1.2. */
        if (row == 4 || row == 5) {
            XMEMCPY(msg + 2 + RAN_LEN - 8, "DOWNGRD", 7);
            msg[2 + RAN_LEN - 1] = (byte)(row == 5);
            if (row == 4)
                expected = WC_NO_ERR_TRACE(VERSION_ERROR);
        }
#if defined(WOLFSSL_TLS13) && defined(HAVE_ECH)
        ssl->options.echAccepted = row == 6 || row == 7;
        ssl->msgsReceived.got_hello_retry_request = row == 7 || row == 8;
        if (row == 7)
            expected = WC_NO_ERR_TRACE(INVALID_PARAMETER);
#endif
#ifdef HAVE_SERVER_RENEGOTIATION_INFO
        /* Initial empty renegotiation_info extension. */
        msg[len + 1] = 5;
        msg[len + 2] = 0xff;
        msg[len + 3] = 1;
        msg[len + 5] = 1;
        len += 7;
#endif
        ret = DoServerHello(ssl, msg, &idx, len);
        if (ret != expected || (ret == 0 &&
                ssl->options.usingCompression != (row == 3))) {
            printf("hello options row %d returned %d expected %d\n", row,
                ret, expected);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(NO_FORCE_SCR_SAME_SUITE) && \
    !defined(WOLFSSL_NO_STRICT_CIPHER_SUITE)
    /* The comparison precedes the compression check. Stop there on a
     * match to avoid needing a renegotiation_info extension. */
    for (row = 0; row < 3; ++row) {
        byte msg[2 + RAN_LEN + 1 + 2 + 1] = { SSLv3_MAJOR, TLSv1_2_MINOR };
        WOLFSSL* ssl = wolfSSL_new(ctx);
        word32 idx = 0;
        int ret;
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_sink;
        if (wolfSSL_UseSecureRenegotiation(ssl) != WOLFSSL_SUCCESS ||
                ssl->secure_renegotiation == NULL) {
            wolfSSL_free(ssl);
            return 1;
        }
        ssl->options.handShakeDone = 1;
        ssl->secure_renegotiation->enabled = 1;
        ssl->options.cipherSuite0 = ECC_BYTE;
        ssl->options.cipherSuite = TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
        msg[sizeof(msg) - 3] = (byte)(ssl->options.cipherSuite0 ^ (row == 1));
        msg[sizeof(msg) - 2] = (byte)(ssl->options.cipherSuite ^ (row == 2));
        msg[sizeof(msg) - 1] = ZLIB_COMPRESSION;
        ret = DoServerHello(ssl, msg, &idx, sizeof(msg));
        if (ret != (row == 0 ? WC_NO_ERR_TRACE(COMPRESSION_ERROR) :
                               WC_NO_ERR_TRACE(MATCH_SUITE_ERROR))) {
            printf("renegotiated suite row %d returned %d\n", row, ret);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
#endif
    return failed;
}
#endif
#endif

#ifdef WB_CCS_CHECK
/* DTLS ignores duplicates and out-of-order CCS messages. Any other
 * failure from the ordering check must reach the caller. */
static int wb_ccs_errors(WOLFSSL_CTX* ctx)
{
    int row;
    int failed = 0;
    for (row = 0; row < 3; row++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int ret;
        if (ssl == NULL || GrowInputBuffer(ssl, 1, 0) != 0) {
            wolfSSL_free(ssl);
            return 1;
        }
        ssl->buffers.inputBuffer.buffer[0] = 1;
        ssl->buffers.inputBuffer.length = ssl->curSize = 1;
        ssl->msgsReceived.got_change_cipher = row == 0;
        wb_ccs_fault = row == 2 ? ssl : NULL;
        ret = DoChangeCipherSpecTls12(ssl);
        wb_ccs_fault = NULL;
        if (ret != (row == 2 ? WC_NO_ERR_TRACE(SANITY_MSG_E) : 0) ||
                ssl->buffers.inputBuffer.idx != 1 ||
                ssl->msgsReceived.got_change_cipher != (row == 0)) {
            printf("DTLS CCS row %d returned %d\n", row, ret);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
    return failed;
}
#endif

int main(void)
{
    /* Every message type with an arm, plus one with none, for the default. */
    static const byte kTypes[] = {
        hello_request, client_hello, server_hello, hello_verify_request,
        session_ticket, certificate, certificate_status, server_key_exchange,
        certificate_request, server_hello_done, certificate_verify,
        client_key_exchange, finished, change_cipher_hs, 200
    };
    const int sides[2] = { WOLFSSL_CLIENT_END, WOLFSSL_SERVER_END };
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    size_t t;
    int s;
    int failed = 0;

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal sanity white-box: wolfSSL_Init failed\n");
        failed = 1;
        goto done;
    }

    /* The CTX exists only so SSL_CM(ssl) resolves: the server_hello_done arm
     * reads SSL_CM(ssl)->ocspMustStaple without a NULL guard, which is the one
     * field outside the WOLFSSL that the function reaches for. A client method
     * needs no certificate, and the side under test is a field on the ssl. */
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL) {
        printf("internal sanity white-box: CTX_new failed\n");
        failed = 1;
        goto done;
    }

    /* A zeroed WOLFSSL, not a constructed one. wolfSSL_new would allocate
     * buffers, suites and hashes that this function never reads. */
    ssl = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL, DYNAMIC_TYPE_SSL);
    if (ssl == NULL) {
        printf("internal sanity white-box: out of memory\n");
        goto done;
    }
    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;

    for (t = 0; t < sizeof(kTypes) / sizeof(kTypes[0]); t++)
        for (s = 0; s < 2; s++)
            wb_sweep_type(ssl, kTypes[t], sides[s]);

    wb_sweep_baselines(ssl);
#ifndef NO_WOLFSSL_CLIENT
    if (wb_server_flight(ssl, ctx)) {
        puts("server flight: done (with failures)");
        failed = 1;
    }
#endif
#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_CLIENT_AUTH)
    if (wb_client_auth_flight(ssl, ctx)) {
        puts("client auth flight: done (with failures)");
        failed = 1;
    }
#endif
    wb_msgtype(ssl, ctx);
#ifndef NO_WOLFSSL_CLIENT
    {
        WOLFSSL_CTX* tlsCtx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
        if (tlsCtx == NULL || wb_finished(tlsCtx)) {
            puts("TLS Finished: done (with failures)");
            failed = 1;
        }
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && !defined(NO_CERTS) && \
    !defined(NO_RSA)
        if (tlsCtx != NULL) {
            failed |= wb_message_order(tlsCtx, 0);
#ifdef WOLFSSL_TLS13
            failed |= wb_server_hello_alert(tlsCtx);
#ifdef WB_HELLO_CACHE
            failed |= wb_hello_cache(tlsCtx);
#endif
#endif
#ifdef BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            failed |= wb_hello_options(tlsCtx);
#endif
        }
#endif
        wolfSSL_CTX_free(tlsCtx);
    }
#ifdef WOLFSSL_DTLS
    {
        WOLFSSL_CTX* dtlsCtx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());
        if (dtlsCtx == NULL || wb_finished(dtlsCtx) ||
                wb_resend_flight(dtlsCtx) || wb_dtls_order(dtlsCtx)) {
            puts("DTLS flights: done (with failures)");
            failed = 1;
        }
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && !defined(NO_CERTS) && \
    !defined(NO_RSA)
        if (dtlsCtx != NULL)
            failed |= wb_message_order(dtlsCtx, 1);
#endif
#ifdef WB_CCS_CHECK
        if (dtlsCtx != NULL)
            failed |= wb_ccs_errors(dtlsCtx);
#endif
        wolfSSL_CTX_free(dtlsCtx);
    }
#endif
#endif

    printf("internal sanity white-box: %d SanityCheckMsgReceived calls\n",
           g_calls);

done:
    /* XFREE, not wolfSSL_free: nothing here was constructed, and the ctx
     * pointer was assigned without taking a reference. */
    XFREE(ssl, NULL, DYNAMIC_TYPE_SSL);
    if (ctx != NULL)
        wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    return failed;
}

#else

int main(void)
{
    printf("internal sanity white-box: skipped (TLS 1.2 not built)\n");
    return 0;
}

#endif
