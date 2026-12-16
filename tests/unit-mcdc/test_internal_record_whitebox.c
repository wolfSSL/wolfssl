/* test_internal_record_whitebox.c -- MC/DC white-box driver for
 * GetRecordHeader in src/internal.c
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

/* GetRecordHeader is the first thing that looks at bytes off the wire: five
 * bytes of type, version and length, before any key or MAC is involved. Its
 * decisions are the version-mismatch tolerance rules -- which peer, in which
 * handshake state, is allowed to send which version -- and the length and
 * record-type checks that follow.
 *
 * From tests/api, the header always arrives from wolfSSL's own record writer,
 * so rh->pvMajor and rh->pvMinor equal ssl->version on every call and the
 * entire mismatch block is dead. Its operands -- downgrade, connectState,
 * acceptState, dtls, the alert-before-negotiation carve-out -- are only
 * evaluated for a header the local writer would never produce. That is the
 * definition of a condition the black box cannot pair.
 *
 * The fixture is five bytes and a struct. ssl->buffers.inputBuffer.buffer is
 * just a pointer, so it can point at a local array; GetRecordHeader reads
 * RECORD_HEADER_SZ bytes from it and writes only through its out-parameters.
 * Nothing is allocated, nothing is owned, nothing is freed -- which is what
 * distinguishes this from the fixtures in this campaign that crashed: those
 * handed stack objects to a callee that stored them.
 *
 * Vectors are one flip at a time from an ACCEPTING baseline -- a well-formed
 * record for the configured version -- because that is what gives each operand
 * its pair. Sweeping from saturated ends measured a third as much on the
 * sibling driver: both ends get refused before the interesting decision is
 * reached.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 *   - Bail paths print, so "covered nothing" differs from "nothing to say".
 */

#include <wolfssl/options.h>

#include <src/internal.c>

#include <stdio.h>
#include <string.h>

#include "mcdc_fault_alloc.h"

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS)

static int g_calls;

/* Room for a DTLS record header (13 bytes) as well as a TLS one (5). */
static byte g_input[64];

/* The mutable state GetRecordHeader consults, as data rather than as a
 * sequence of assignments, so a vector is one row and one changed field. */
typedef struct {
    byte type;          /* rh->type            */
    byte pvMajor;       /* rh->pvMajor         */
    byte pvMinor;       /* rh->pvMinor         */
    word16 len;         /* rh->length          */
    byte verMinor;      /* ssl->version.minor  */
    byte side;
    byte downgrade;
    byte handShakeDone;
    byte dtls;
    byte usingCompression;
    byte connectState;
    byte acceptState;
    byte curEpoch;
    byte dtlsEpoch;
    const char* what;
} Rec;

static int wb_record(const Rec* r, WOLFSSL* ssl)
{
    RecordLayerHeader rh;
    word32 idx = 0;
    word16 size = 0;

    XMEMSET(g_input, 0, sizeof(g_input));
    g_input[0] = r->type;
    g_input[1] = r->pvMajor;
    g_input[2] = r->pvMinor;
#ifdef WOLFSSL_DTLS
    if (r->dtls) {
        /* RFC 6347 4.1: epoch at 3-4 and a 48-bit sequence at 5-10 sit
         * between the version and the length, so a DTLS row must put the
         * length at 11-12. Writing it at 3-4 made every DTLS row declare a
         * zero length and carry the intended length as an epoch. */
        g_input[3]  = 0;
        g_input[4]  = r->curEpoch;   /* the epoch the record claims */
        g_input[11] = (byte)(r->len >> 8);
        g_input[12] = (byte)(r->len & 0xff);
    }
    else
#endif
    {
        g_input[3] = (byte)(r->len >> 8);
        g_input[4] = (byte)(r->len & 0xff);
    }

    ssl->buffers.inputBuffer.buffer = g_input;
    ssl->buffers.inputBuffer.bufferSize = (word32)sizeof(g_input);
    ssl->buffers.inputBuffer.length = (word32)sizeof(g_input);
    ssl->buffers.inputBuffer.idx = 0;

    ssl->version.major = SSLv3_MAJOR;
    ssl->version.minor = r->verMinor;
    ssl->options.side = r->side;
    ssl->options.downgrade = r->downgrade;
    ssl->options.handShakeDone = r->handShakeDone;
    ssl->options.usingCompression = r->usingCompression;
    ssl->options.connectState = r->connectState;
    ssl->options.acceptState = r->acceptState;
#ifdef WOLFSSL_DTLS
    if (r->dtls)
        ssl->version.major = DTLS_MAJOR;
    ssl->options.dtls = r->dtls;
    ssl->keys.curEpoch = r->curEpoch;
    ssl->keys.dtls_epoch = r->dtlsEpoch;
#else
    (void)r->dtls; (void)r->curEpoch; (void)r->dtlsEpoch;
#endif

    XMEMSET(&rh, 0, sizeof(rh));
    g_calls++;
    return GetRecordHeader(ssl, &idx, &rh, &size);
}

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
struct wb_transport {
    int remaining;
    int calls;
};

static int wb_send_retry(WOLFSSL* ssl, char* data, int size, void* context)
{
    struct wb_transport* test = (struct wb_transport*)context;

    (void)ssl;
    test->calls++;
    if (test->remaining-- > 0)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    return size == 1 && data[0] == 'T' ? size : WOLFSSL_CBIO_ERR_GENERAL;
}

static int wb_receive_retry(WOLFSSL* ssl, char* data, int size, void* context)
{
    struct wb_transport* test = (struct wb_transport*)context;

    (void)ssl;
    test->calls++;
    if (test->remaining-- > 0)
        return WOLFSSL_CBIO_ERR_WANT_READ;
    if (size != 1)
        return WOLFSSL_CBIO_ERR_GENERAL;
    data[0] = 'T';
    return size;
}

static int wb_transport_retry(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    static const struct {
        byte autoRetry;
        byte handshakeDone;
        byte dtls;
        int blocked;
        int calls;
        int succeeds;
    } cases[] = {
        { 1, 0, 0, 1, 2, 1 },
        { 0, 0, 0, 1, 1, 0 },
        { 1, 1, 0, 1, 1, 0 },
#ifdef WOLFSSL_DTLS
        { 1, 0, 1, 1, 1, 0 },
#endif
        { 1, 0, 0, WOLFSSL_MODE_AUTO_RETRY_ATTEMPTS + 1,
            WOLFSSL_MODE_AUTO_RETRY_ATTEMPTS + 1, 0 }
    };
    int saved = ctx->autoRetry;
    int failed = 0;
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct wb_transport send = { cases[i].blocked, 0 };
        struct wb_transport receive = { cases[i].blocked, 0 };
        byte payload = 'T';
        byte result = 0;

        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->ctx = ctx;
        ctx->autoRetry = cases[i].autoRetry;
        ssl->options.handShakeDone = cases[i].handshakeDone;
        ssl->options.dtls = cases[i].dtls;
        ssl->CBIOSend = wb_send_retry;
        ssl->CBIORecv = wb_receive_retry;
        ssl->IOCB_WriteCtx = &send;
        ssl->IOCB_ReadCtx = &receive;
        ssl->buffers.outputBuffer.buffer = &payload;
        ssl->buffers.outputBuffer.length = 1;
        ssl->buffers.outputBuffer.bufferSize = 1;

        if (SendBuffered(ssl) !=
            (cases[i].succeeds ? 0 : WC_NO_ERR_TRACE(WANT_WRITE)) ||
            send.calls != cases[i].calls ||
            ssl->buffers.outputBuffer.length != (cases[i].succeeds ? 0 : 1))
            failed = 1;
        if (wolfSSLReceive(ssl, &result, 1) !=
            (cases[i].succeeds ? 1 : WC_NO_ERR_TRACE(WANT_READ)) ||
            receive.calls != cases[i].calls ||
            result != (cases[i].succeeds ? 'T' : 0))
            failed = 1;
    }
    ctx->autoRetry = (byte)saved;
    return failed;
}
static int wb_input_buffer(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    static const byte data[] = { 0x31, 0x32, 0x33 };
    bufferStatic* input = &ssl->buffers.inputBuffer;
    int failed = 1;

    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
    ssl->options.processReply = doProcessInit;
    input->buffer = input->staticBuffer;
    input->bufferSize = STATIC_BUFFER_LEN;
    if (STATIC_BUFFER_LEN < sizeof(data))
        return 0;
    XMEMCPY(input->buffer, data, sizeof(data));
    input->length = sizeof(data);
    input->idx = 1;

    if (GrowInputBuffer(ssl, 1, -1) != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        GrowInputBuffer(ssl, -1, 1) != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        GrowInputBuffer(ssl, STATIC_BUFFER_LEN, sizeof(data) - 1) != 0)
        goto done;
    if (!input->dynamicFlag || input->idx != 0 ||
        input->length != sizeof(data) - 1 ||
        XMEMCMP(input->buffer, data + 1, sizeof(data) - 1) != 0)
        goto done;

    /* Moving buffered input while processing its record would change the
     * offsets that the parser still owns. */
    ssl->options.processReply = getRecordLayerHeader;
    ShrinkInputBuffer(ssl, NO_FORCED_FREE);
    if (!input->dynamicFlag)
        goto done;

    ssl->options.processReply = doProcessInit;
    ShrinkInputBuffer(ssl, NO_FORCED_FREE);
    if (input->dynamicFlag || input->buffer != input->staticBuffer ||
        input->length != sizeof(data) - 1 ||
        XMEMCMP(input->buffer, data + 1, sizeof(data) - 1) != 0)
        goto done;
    failed = 0;

done:
    if (input->dynamicFlag)
        ShrinkInputBuffer(ssl, FORCED_FREE);
    return failed;
}

/* SendHandshakeMsgSplit: every caller passes an object and a message, and over
 * DTLS 1.2 no handshake message with encryption on comes near the peer's
 * record_size_limit from tests/api. The TLS rows count allocations: the
 * records are queued after one output buffer grow, and each allocation can
 * fail. */
static int wb_split_rows(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    static byte msg[DTLS_RECORD_HEADER_SZ + 2000];
    int failed = 0;

    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
    if (SendHandshakeMsgSplit(NULL, msg, sizeof(msg), client_hello, "wb",
            1) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (SendHandshakeMsgSplit(ssl, NULL, sizeof(msg), client_hello, "wb",
            1) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    /* Both present: refused only for being shorter than the headers. */
    if (SendHandshakeMsgSplit(ssl, msg, 1, client_hello, "wb", 1) !=
            WC_NO_ERR_TRACE(BUFFER_E))
        failed = 1;

#if defined(WOLFSSL_DTLS) && defined(HAVE_RECORD_SIZE_LIMIT)
    {
        /* The message is over the MTU in every row, so the limit decides.
         * Baseline: a limit below the message, encryption on: refused. */
        static const struct {
            word16 limit;
            byte   encrypt;
            int    expect;
            const char* name;
        } rows[] = {
            { 1000, 1, WC_NO_ERR_TRACE(DTLS_SIZE_ERROR), "over the limit" },
            {    0, 1, 0,               "no limit" },
            { 1000, 0, 0,               "not encrypted" },
            { 4000, 1, 0,               "under the limit" },
        };
        size_t i;

        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            int ret;

            XMEMSET(ssl, 0, sizeof(*ssl));
            ssl->ctx = ctx;
            ssl->options.dtls = 1;
            ssl->version.major = DTLS_MAJOR;
            ssl->version.minor = DTLSv1_2_MINOR;
        #ifdef WOLFSSL_DTLS_MTU
            ssl->dtlsMtuSz = MAX_MTU;
        #endif
            ssl->peerRecordSizeLimit = rows[i].limit;
            ssl->keys.encryptionOn = rows[i].encrypt;
            ssl->encrypt.setup = rows[i].encrypt;
            ret = SendHandshakeMsgSplit(ssl, msg, sizeof(msg), client_hello,
                "wb", 1);
            if (ret != rows[i].expect) {
                printf("internal record white-box: split %s: %d\n",
                    rows[i].name, ret);
                failed = 1;
            }
        }
    }
#endif
#if defined(HAVE_MAX_FRAGMENT) && !defined(MCDC_FA_UNAVAILABLE) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_NO_MALLOC)
    {
        /* A 2000 byte body plus handshake header, 512 bytes a record: four
         * records, each with a record header. Allocation 1 is the copy and 2
         * the output buffer. */
        static const struct {
            int failAt;
            int expect;
            const char* name;
        } rows[] = {
            { 1000, 1,                          "queued" },
            {    1, WC_NO_ERR_TRACE(MEMORY_E),  "copy fails" },
            {    2, WC_NO_ERR_TRACE(MEMORY_E),  "grow fails" },
        };
        static byte tlsMsg[RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ + 2000];
        size_t i;

        mcdc_fa_install();
        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            unsigned long allocs;
            int ret;

            XMEMSET(ssl, 0, sizeof(*ssl));
            ssl->ctx = ctx;
            ssl->version.major = SSLv3_MAJOR;
            ssl->version.minor = TLSv1_2_MINOR;
            ssl->max_fragment = 512;
            ssl->buffers.outputBuffer.buffer =
                ssl->buffers.outputBuffer.staticBuffer;
            ssl->buffers.outputBuffer.bufferSize = STATIC_BUFFER_LEN;
            if (rows[i].failAt == 1000)
                mcdc_fa_arm(rows[i].failAt);
            else
                mcdc_fa_arm_only(rows[i].failAt);
            ret = SendHandshakeMsgSplit(ssl, tlsMsg, sizeof(tlsMsg),
                certificate_request, "wb", 0);
            allocs = mcdc_fa_count;
            mcdc_fa_disarm();
            if (ret != rows[i].expect) {
                printf("internal record white-box: split %s: %d\n",
                    rows[i].name, ret);
                failed = 1;
            }
            if ((ret == 1) && ((allocs != 2) ||
                    (ssl->buffers.outputBuffer.length !=
                     HANDSHAKE_HEADER_SZ + 2000 + 4 * RECORD_HEADER_SZ))) {
                printf("internal record white-box: split %s: %lu allocations,"
                    " %u bytes queued\n", rows[i].name, allocs,
                    ssl->buffers.outputBuffer.length);
                failed = 1;
            }
            ShrinkOutputBuffer(ssl);
        }
        mcdc_fa_restore();
    }
#endif
    XMEMSET(ssl, 0, sizeof(*ssl));
    return failed;
}

#endif

static int wb_closed_write(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    static const struct {
        int error;
        byte replace, recordError;
    } rows[] = {
        { 0, 1, 0 },
        { WC_NO_ERR_TRACE(WANT_READ), 1, 0 },
        { WOLFSSL_ERROR_WANT_READ, 1, 0 },
        { WC_NO_ERR_TRACE(WANT_WRITE), 1, 0 },
        { WC_NO_ERR_TRACE(VERIFY_MAC_ERROR), 0, 1 },
        { WC_NO_ERR_TRACE(DECRYPT_ERROR), 0, 1 },
        { WC_NO_ERR_TRACE(MEMORY_E), 0, 0 }
    };
    byte data = 1;
    size_t i;
    int dtls, fatal;

    for (dtls = 0; dtls <= 1; dtls++) {
#ifndef WOLFSSL_DTLS
        if (dtls)
            break;
#endif
        for (fatal = 0; fatal <= 1; fatal++) {
            for (i = 0; i < XELEM_CNT(rows); i++) {
                int ret, expected = rows[i].error;
                XMEMSET(ssl, 0, sizeof(*ssl));
                ssl->ctx = ctx;
                ssl->options.handShakeDone = 1;
                ssl->options.handShakeState = HANDSHAKE_DONE;
                ssl->options.dtls = (byte)dtls;
                ssl->options.sentNotify = !fatal;
                ssl->options.fatalAlert = (byte)fatal;
                ssl->error = rows[i].error;
                if (rows[i].replace || (rows[i].recordError && dtls))
                    expected = fatal ? WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E) :
                        WC_NO_ERR_TRACE(SSL_SHUTDOWN_ALREADY_DONE_E);
#if defined(WOLFSSL_RW_THREADED) && defined(WOLFSSL_DTLS13)
                if (dtls && wc_InitMutex(&ssl->dtls13Rtx.mutex) != 0)
                    return 1;
#endif
                ret = SendData(ssl, &data, sizeof(data));
#if defined(WOLFSSL_RW_THREADED) && defined(WOLFSSL_DTLS13)
                if (dtls)
                    wc_FreeMutex(&ssl->dtls13Rtx.mutex);
#endif
                if (ret != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
                        ssl->error != expected)
                    return 1;
            }
        }
    }
    return 0;
}

static int wb_buffered_read(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    static const struct {
        int error;
        int tls, dtls;
    } rows[] = {
        { 0, 1, 1 },
        { WC_NO_ERR_TRACE(WANT_READ), 1, 1 },
        { WOLFSSL_ERROR_WANT_READ, 1, 1 },
        { WC_NO_ERR_TRACE(SSL_SHUTDOWN_ALREADY_DONE_E), 1, 1 },
        { WC_NO_ERR_TRACE(APP_DATA_READY), 1, 1 },
        { WC_NO_ERR_TRACE(WANT_WRITE), 1, 1 },
        { WC_NO_ERR_TRACE(VERIFY_MAC_ERROR), 0, 1 },
        { WC_NO_ERR_TRACE(DECRYPT_ERROR), 0, 1 },
        { WC_NO_ERR_TRACE(DTLS_SIZE_ERROR), 0, 1 },
        { WC_NO_ERR_TRACE(MEMORY_E), 0, 0 }
    };
    byte pending[] = {1, 2, 3};
    size_t i;
    unsigned int sz;
    int dtls, peek;

    for (dtls = 0; dtls <= 1; dtls++) {
#ifndef WOLFSSL_DTLS
        if (dtls)
            break;
#endif
        for (i = 0; i < XELEM_CNT(rows); i++) {
            for (peek = 0; peek <= 1; peek++) {
                for (sz = 0; sz <= sizeof(pending) + 1; sz++) {
                    byte out[sizeof(pending) + 1];
                    int allowed = dtls ? rows[i].dtls : rows[i].tls;
                    unsigned int copied = sz < sizeof(pending) ? sz :
                                                         sizeof(pending);
                    unsigned int consumed = allowed && !peek ? copied : 0;
                    int expected = allowed ? (int)copied : rows[i].error;
                    XMEMSET(out, 0xee, sizeof(out));
                    XMEMSET(ssl, 0, sizeof(*ssl));
                    ssl->ctx = ctx;
                    ssl->options.handShakeDone = 1;
                    ssl->options.handShakeState = HANDSHAKE_DONE;
                    ssl->options.dtls = (byte)dtls;
                    ssl->error = rows[i].error;
                    ssl->buffers.clearOutputBuffer.buffer = pending;
                    ssl->buffers.clearOutputBuffer.length = sizeof(pending);
                    if (ReceiveData(ssl, out, sz, peek) != expected ||
                            ssl->buffers.clearOutputBuffer.length !=
                                sizeof(pending) - consumed ||
                            ssl->buffers.clearOutputBuffer.buffer !=
                                pending + consumed ||
                            XMEMCMP(out, pending, allowed ? copied : 0) != 0 ||
                            out[allowed ? copied : 0] != 0xee)
                        return 1;
                }
            }
        }
    }
    return 0;
}

/* Pending plaintext makes an allowed retry observable without socket I/O. */
static int wb_reply_retry(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    static const struct {
        int error, retry, retryWithSocketErr;
    } rows[] = {
        { 0, 1, 1 },
        { WC_NO_ERR_TRACE(WANT_READ), 1, 1 },
        { WC_NO_ERR_TRACE(WANT_WRITE), 1, 1 },
        { WC_NO_ERR_TRACE(APP_DATA_READY), 1, 1 },
        { WC_NO_ERR_TRACE(SOCKET_ERROR_E), 0, 1 },
        { WC_NO_ERR_TRACE(MEMORY_E), 0, 0 }
    };
    byte pending = 0x5a;
    size_t i;
    int allow;
    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
    ssl->buffers.clearOutputBuffer.buffer = &pending;
    ssl->buffers.clearOutputBuffer.length = 1;
    for (i = 0; i < XELEM_CNT(rows); i++) {
        for (allow = 0; allow <= 1; allow++) {
            int retry = allow ? rows[i].retryWithSocketErr : rows[i].retry;
            ssl->error = rows[i].error;
            if (DoProcessReplyEx(ssl, allow) !=
                    (retry ? WC_NO_ERR_TRACE(APP_DATA_READY) : rows[i].error) ||
                    ssl->buffers.clearOutputBuffer.length != 1)
                return 1;
        }
    }
    return 0;
}

#if !defined(NO_WOLFSSL_CLIENT) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_TLS13))
static int wb_alert_write(WOLFSSL* ssl, char* data, int length, void* context)
{
    (void)ssl;
    (void)data;
    (void)context;
    return length;
}

#endif

#if defined(WOLFSSL_TLS13) && !defined(NO_WOLFSSL_CLIENT)
static int wb_ccs13(WOLFSSL_CTX* ctx)
{
    enum {
        SERVER = 1, HELLO = 2, DONE = 4, PROTECTED = 8, LIMIT = 16, DTLS = 32
    };
    static const struct {
        unsigned flags;
        byte size, value, ok, consumed, counted;
    } cases[] = {
        { 0,              1, 1, 1, 1, 1 },
        { 0,              2, 1, 0, 0, 0 },
        { 0,              1, 0, 0, 0, 0 },
        { DONE,           1, 1, 0, 0, 0 },
        { SERVER,         1, 1, 0, 1, 0 },
        { SERVER | HELLO, 1, 1, 1, 1, 1 },
        { PROTECTED,      1, 1, 0, 1, 1 },
        { LIMIT,          1, 1, 0, 1, 0 },
#ifdef WOLFSSL_DTLS13
        { DTLS,           1, 1, 1, 1, 0 },
#endif
    };
    size_t i;
    for (i = 0; i < XELEM_CNT(cases); ++i) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        unsigned flags = cases[i].flags;
        byte* savedBuffer;
        byte input[3] = {0, 0, 0};
        unsigned limit = (flags & LIMIT) ? WOLFSSL_MAX_TLS13_CCS_RECORDS : 0;
        int ret, failed;

        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_alert_write;
        ssl->version = MakeTLSv1_3();
        ssl->options.tls1_3 = 1;
        ssl->options.dtls = (flags & DTLS) != 0;
        ssl->options.side = (flags & SERVER) ? WOLFSSL_SERVER_END :
                                               WOLFSSL_CLIENT_END;
        ssl->options.handShakeState = (flags & DONE) ? HANDSHAKE_DONE :
                                                       NULL_STATE;
        ssl->msgsReceived.got_client_hello = (flags & HELLO) != 0;
        ssl->keys.decryptedCur = (flags & PROTECTED) != 0;
        ssl->options.ccsIgnoredCount = (byte)limit;
        ssl->curSize = cases[i].size;
        ssl->buffers.inputBuffer.idx = 1;
        savedBuffer = ssl->buffers.inputBuffer.buffer;
        input[1] = cases[i].value;
        ssl->buffers.inputBuffer.buffer = input;
        ret = DoChangeCipherSpecTls13(ssl);
        ssl->buffers.inputBuffer.buffer = savedBuffer;
        failed = ret != (cases[i].ok ? 0 : WC_NO_ERR_TRACE(UNKNOWN_RECORD_TYPE))
            || ssl->buffers.inputBuffer.idx != 1U + cases[i].consumed
            || ssl->options.ccsIgnoredCount != limit + cases[i].counted
            || (!cases[i].ok && ssl->alert_history.last_tx.code !=
                                 unexpected_message);
        wolfSSL_free(ssl);
        if (failed)
            return 1;
    }
    return 0;
}
#endif

#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
/* Compare both octets of the selected suite against the resumed session. */
static int wb_client_resume(WOLFSSL_CTX* ctx)
{
    static const struct {
        byte oldFirst, oldSecond, newFirst, newSecond, oldEMS, newEMS;
        int expected;
    } cases[] = {
        { 0x00, 0x00, 0xc0, 0x2f, 0, 0, 0 },
        { 0x00, 0x9c, 0x00, 0x9c, 1, 1, 0 },
        { 0xc0, 0x2f, 0xc0, 0x2f, 0, 0, 0 },
#ifndef NO_RESUME_SUITE_CHECK
        { 0x00, 0x9c, 0xc0, 0x9c, 0, 0, WC_NO_ERR_TRACE(MATCH_SUITE_ERROR) },
        { 0xc0, 0x2f, 0xc0, 0x30, 0, 0, WC_NO_ERR_TRACE(MATCH_SUITE_ERROR) },
#endif
        { 0xc0, 0x2f, 0xc0, 0x2f, 0, 1,
            WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E) },
        { 0xc0, 0x2f, 0xc0, 0x2f, 1, 0,
            WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E) }
    };
    size_t i;
    for (i = 0; i < XELEM_CNT(cases); ++i) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int failed;
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_alert_write;
        ssl->version = MakeTLSv1_2();
        ssl->options.tls1_3 = 0;
        ssl->session->cipherSuite0 = cases[i].oldFirst;
        ssl->session->cipherSuite = cases[i].oldSecond;
        ssl->options.cipherSuite0 = cases[i].newFirst;
        ssl->options.cipherSuite = cases[i].newSecond;
        ssl->session->haveEMS = cases[i].oldEMS;
        ssl->options.haveEMS = cases[i].newEMS;
        failed = CheckResumptionConsistency(ssl) != cases[i].expected;
        if (cases[i].expected != 0 && (ssl->alert_history.last_tx.level !=
                alert_fatal || ssl->alert_history.last_tx.code !=
                (cases[i].expected == WC_NO_ERR_TRACE(MATCH_SUITE_ERROR) ?
                 illegal_parameter : handshake_failure)))
            failed = 1;
        wolfSSL_free(ssl);
        if (failed)
            return 1;
    }
    return 0;
}

static int wb_ccs12(WOLFSSL* ssl)
{
    static const struct {
        byte available, size, value, duplicate, dtls, consumed;
        int expected;
    } rows[] = {
        {0, 1, 1, 0, 0, 0, WC_NO_ERR_TRACE(LENGTH_ERROR)},
        {1, 0, 1, 0, 0, 0, WC_NO_ERR_TRACE(LENGTH_ERROR)},
        {1, 1, 0, 0, 0, 0, WC_NO_ERR_TRACE(LENGTH_ERROR)},
        {2, 2, 1, 0, 0, 0, WC_NO_ERR_TRACE(LENGTH_ERROR)},
        {1, 1, 1, 0, 0, 1, WC_NO_ERR_TRACE(OUT_OF_ORDER_E)},
        {1, 1, 1, 1, 0, 1, WC_NO_ERR_TRACE(DUPLICATE_MSG_E)},
#ifdef WOLFSSL_DTLS
        {1, 1, 1, 0, 1, 1, 0},
        {1, 1, 1, 1, 1, 1, 0},
#endif
    };
    size_t i;
    for (i = 0; i < XELEM_CNT(rows); ++i) {
        byte data[3] = {0, 1, 0};
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->options.side = WOLFSSL_CLIENT_END;
        ssl->options.dtls = rows[i].dtls;
        ssl->msgsReceived.got_change_cipher = rows[i].duplicate;
        ssl->buffers.inputBuffer.buffer = data;
        ssl->buffers.inputBuffer.idx = 1;
        ssl->buffers.inputBuffer.length = 1U + rows[i].available;
        ssl->curSize = rows[i].size;
        data[1] = rows[i].value;
        if (DoChangeCipherSpecTls12(ssl) != rows[i].expected ||
                ssl->buffers.inputBuffer.idx != 1U + rows[i].consumed ||
                ssl->keys.encryptionOn)
            return 1;
    }
    return 0;
}
#endif

#ifdef WOLFSSL_EARLY_DATA
static int wb_early_data_budget(WOLFSSL* ssl)
{
    static const struct {
        byte used, limit, length, allowed;
    } cases[] = {
        { 0, 2, 1, 1 }, { 1, 2, 1, 1 }, { 2, 2, 0, 1 },
        { 2, 2, 1, 0 }, { 3, 2, 0, 0 }, { 1, 2, 2, 0 }
    };
    size_t i;
    for (i = 0; i < XELEM_CNT(cases); ++i) {
        byte input[] = {0, 'a', 'b'};
        word32 idx = 1;
        int accepted = cases[i].allowed;
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->options.tls1_3 = 1;
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.clientState = CLIENT_HELLO_COMPLETE;
        ssl->earlyData = expecting_early_data;
        ssl->earlyDataSz = cases[i].used;
        ssl->options.maxEarlyDataSz = cases[i].limit;
        ssl->curSize = cases[i].length;
        if (DoApplicationData(ssl, input, &idx, SNIFF) !=
                (accepted ? 0 : WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) ||
                ssl->earlyDataSz != cases[i].used +
                    (accepted ? (word32)cases[i].length : 0U) ||
                idx != 1U + (accepted ? (word32)cases[i].length : 0U) ||
                ssl->buffers.clearOutputBuffer.length !=
                    (accepted ? (word32)cases[i].length : 0U))
            return 1;
    }
    return 0;
}
#endif

#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_EARLY_DATA)
static int wb_application_epochs(WOLFSSL* ssl)
{
    static const struct {
        byte epoch, server, complete, accepted, hello, acknowledged;
        byte delivered;
        int result;
    } rows[] = {
        {0, 1, 0, 1, 1, 0, 0, WC_NO_ERR_TRACE(SANITY_MSG_E)},
        {2, 1, 0, 1, 1, 0, 0, WC_NO_ERR_TRACE(SANITY_MSG_E)},
        {1, 1, 0, 1, 1, 0, 1, 0},
        {1, 1, 0, 0, 1, 0, 0, 0},
        {1, 1, 0, 1, 0, 0, 0, 0},
        {1, 0, 0, 0, 0, 0, 0, 0},
        {3, 0, 0, 0, 0, 1, 0, 0},
        {3, 1, 0, 1, 1, 1, 0, 0},
        {3, 0, 1, 0, 0, 0, 1, 0},
        {3, 1, 1, 0, 0, 0, 1, 0}
    };
    byte input[] = {0, 1, 2};
    size_t i;

    for (i = 0; i < XELEM_CNT(rows); i++) {
        word32 idx = 1;
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->version.major = DTLS_MAJOR;
        ssl->version.minor = DTLSv1_3_MINOR;
        ssl->options.dtls = ssl->options.tls1_3 = 1;
        ssl->options.handShakeDone = rows[i].complete;
        ssl->options.side = rows[i].server ? WOLFSSL_SERVER_END :
                                             WOLFSSL_CLIENT_END;
        ssl->earlyData = rows[i].accepted ? expecting_early_data :
                                            no_early_data;
        ssl->options.clientState = rows[i].hello ? CLIENT_HELLO_COMPLETE :
                                                   NULL_STATE;
        ssl->options.maxEarlyDataSz = 2;
        ssl->keys.curEpoch64 = w64From32(0, rows[i].epoch);
        ssl->curSize = 2;
        ssl->buffers.inputBuffer.length = sizeof(input);
        if (DoApplicationData(ssl, input, &idx, SNIFF) != rows[i].result ||
                idx != (rows[i].result == 0 ? sizeof(input) : 1U) ||
                ssl->dtls13Rtx.sendAcks != rows[i].acknowledged ||
                ssl->buffers.clearOutputBuffer.length !=
                    (rows[i].delivered ? 2U : 0U) ||
                (rows[i].delivered &&
                    ssl->buffers.clearOutputBuffer.buffer != input + 1)) {
            printf("application data epoch row %u failed\n", (unsigned)i);
            return 1;
        }
    }
    return 0;
}
#endif

#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    WOLFSSL_ALERT_COUNT_MAX > 2
static int wb_received_alerts(WOLFSSL* ssl)
{
    static const struct {
        byte tls13, decrypted, level, code, closes;
    } cases[] = {
        {0, 0, alert_warning, user_canceled, 0},
        {0, 0, alert_fatal,   user_canceled, 1},
        {0, 0, alert_warning, close_notify, 0},
        {0, 0, alert_fatal,   close_notify, 1},
        {1, 1, alert_warning, user_canceled, 0},
        {1, 1, alert_fatal,   user_canceled, 0},
        {1, 0, alert_fatal,   user_canceled, 1},
        {1, 1, alert_warning, internal_error, 1},
        {1, 1, alert_fatal,   internal_error, 1},
        {1, 1, alert_warning, close_notify, 0}
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(cases); i++) {
        byte input[] = {0, 0, alert_warning, close_notify};
        word32 idx = 0;
        int code = 0;

        XMEMSET(ssl, 0, sizeof(*ssl));
        input[0] = cases[i].level;
        input[1] = cases[i].code;
        ssl->options.tls1_3 = cases[i].tls13;
        ssl->version = cases[i].tls13 ? MakeTLSv1_3() : MakeTLSv1_2();
        ssl->keys.decryptedCur = cases[i].decrypted;
        ssl->curSize = ALERT_SIZE;
        ssl->buffers.inputBuffer.length = sizeof(input);
        if (DoAlert(ssl, input, &idx, &code) != cases[i].level ||
                idx != ALERT_SIZE || code != cases[i].code ||
                ssl->alert_history.last_rx.code != code ||
                ssl->alert_history.last_rx.level != cases[i].level ||
                ssl->options.fatalAlert != cases[i].closes ||
                ssl->options.isClosed != cases[i].closes ||
                ssl->options.closeNotify != (code == close_notify))
            return 1;
        /* An authenticated user_canceled is advisory in TLS 1.3, even
         * at fatal level. The following close_notify still takes effect. */
        if (cases[i].tls13 && cases[i].decrypted && code == user_canceled &&
                (DoAlert(ssl, input, &idx, &code) != alert_warning ||
                 idx != sizeof(input) || code != close_notify ||
                 !ssl->options.closeNotify || ssl->options.fatalAlert))
            return 1;
    }
    return 0;
}
#endif

#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
typedef struct {
    int sendError;
    int alertCount;
    byte level;
    byte code;
} WbAlertIo;

static int wb_send_datagram(WOLFSSL* ssl, char* data, int size, void* context)
{
    WbAlertIo* io = (WbAlertIo*)context;
    byte* record = (byte*)data;

    (void)ssl;
    if (io->sendError != 0)
        return io->sendError;
    if (size == DTLS_RECORD_HEADER_SZ + ALERT_SIZE && record[0] == alert) {
        io->alertCount++;
        io->level = record[DTLS_RECORD_HEADER_SZ];
        io->code = record[DTLS_RECORD_HEADER_SZ + 1];
    }
    return size;
}

static int wb_pending_alerts(void)
{
    static const struct {
        byte oldLevel, newLevel;
        int full, sendError;
        byte retained, wireCount;
    } cases[] = {
        {alert_warning, alert_warning, 0, WOLFSSL_CBIO_ERR_WANT_WRITE, 0, 2},
        {alert_warning, alert_warning, 1, WOLFSSL_CBIO_ERR_WANT_WRITE, 1, 1},
        {alert_warning, alert_fatal,   1, WOLFSSL_CBIO_ERR_WANT_WRITE, 0, 1},
        {alert_fatal,   alert_warning, 1, WOLFSSL_CBIO_ERR_WANT_WRITE, 0, 2},
        {alert_fatal,   alert_warning, 1, WOLFSSL_CBIO_ERR_GENERAL,    1, 1},
        {alert_fatal,   alert_fatal,   1, WOLFSSL_CBIO_ERR_GENERAL,    1, 1}
    };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());
    int failed = 0;
    size_t i;

    if (ctx == NULL)
        return 1;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        WbAlertIo io = {0, 0, 0, 0};
        byte oldCode = cases[i].oldLevel == alert_warning ?
            user_canceled : handshake_failure;
        byte newCode = cases[i].newLevel == alert_warning ?
            close_notify : internal_error;
        byte level = cases[i].retained ? cases[i].oldLevel : cases[i].newLevel;
        byte code = cases[i].retained ? oldCode : newCode;
        int expected = cases[i].sendError ==
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL) ?
            WC_NO_ERR_TRACE(SOCKET_ERROR_E) : WC_NO_ERR_TRACE(WANT_WRITE);
        int ret;

        if (ssl == NULL) {
            failed = 1;
            break;
        }
        wolfSSL_SSLSetIOSend(ssl, wb_send_datagram);
        wolfSSL_SetIOWriteCtx(ssl, &io);
        if (cases[i].full) {
            /* Queue one datagram that must be flushed to make room for an
             * alert. An alert blocked here is still pending serialization. */
            int mtu = MAX_MTU;
#if defined(WOLFSSL_DTLS_MTU) || defined(WOLFSSL_SCTP)
            mtu = ssl->dtlsMtuSz;
#endif
            if (CheckAvailableSize(ssl, mtu) != 0) {
                wolfSSL_free(ssl);
                failed = 1;
                break;
            }
            XMEMSET(ssl->buffers.outputBuffer.buffer, 0, (size_t)mtu);
            AddRecordHeader(ssl->buffers.outputBuffer.buffer,
                (word16)(mtu - DTLS_RECORD_HEADER_SZ), application_data, ssl,
                CUR_ORDER);
            DtlsSEQIncrement(ssl, CUR_ORDER);
            ssl->buffers.outputBuffer.length = (word32)mtu;
        }
        io.sendError = cases[i].sendError;
        ssl->pendingAlert.level = cases[i].oldLevel;
        ssl->pendingAlert.code = oldCode;
        ret = SendAlert(ssl, cases[i].newLevel, newCode);
        if (ret != expected || ssl->pendingAlert.level != level ||
                ssl->pendingAlert.code != code || io.alertCount != 0)
            failed = 1;

        /* Release backpressure and check the alert encoded on the wire. */
        io.sendError = 0;
        if (SendBuffered(ssl) != 0 || RetrySendAlert(ssl) != 0 ||
                io.alertCount != cases[i].wireCount ||
                io.level != level || io.code != code ||
                ssl->pendingAlert.level != alert_none ||
                RetrySendAlert(ssl) != 0)
            failed = 1;
        if (failed)
            printf("pending DTLS alert row %u failed\n", (unsigned)i);
        wolfSSL_free(ssl);
        if (failed)
            break;
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#ifdef WOLFSSL_SESSION_EXPORT
/* Check that ImportPeerInfo() accepts each export version and no other.
 *
 * Empty peer info returns before the buffer is used, so the result shows only
 * whether the version was accepted. Each accepted version and the unsupported
 * one differ in a single condition of the version check.
 *
 * @return  0 when every version gives the expected result.
 * @return  1 otherwise.
 */
static int wb_import_peer_versions(void)
{
    /* Version to import with and the result expected. */
    static const struct {
        byte ver;    /* export version */
        int  expect; /* 0 when accepted, BAD_FUNC_ARG when refused */
    } rows[] = {
        { WOLFSSL_EXPORT_VERSION,       0 },
        { WOLFSSL_EXPORT_VERSION_7,     0 },
        { WOLFSSL_EXPORT_VERSION_6,     0 },
        { WOLFSSL_EXPORT_VERSION_5,     0 },
        { WOLFSSL_EXPORT_VERSION_4,     0 },
        { WOLFSSL_EXPORT_VERSION_3,     0 },
        { WOLFSSL_EXPORT_VERSION_3 - 1, BAD_FUNC_ARG },
    };
    size_t i;
    int failed = 0;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        if (ImportPeerInfo(NULL, NULL, 0, rows[i].ver) != rows[i].expect) {
            printf("import peer info version %d failed\n", rows[i].ver);
            failed = 1;
        }
    }
    return failed;
}
#endif

int main(void)
{
    int failed = 0;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    size_t i;

    /* The accepting baseline: a well-formed TLS 1.2 handshake record. Every
     * row below is this with one field changed, so each operand it flips has
     * this row as its independence partner. */
    const Rec base = { handshake, SSLv3_MAJOR, TLSv1_2_MINOR, 16,
                       TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0, 0, 0, 0, 0, 0,
                       0, 0, "baseline" };

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal record white-box: wolfSSL_Init failed\n");
        goto done;
    }
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL) {
        printf("internal record white-box: CTX_new failed\n");
        goto done;
    }
    ssl = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL, DYNAMIC_TYPE_SSL);
    if (ssl == NULL) {
        printf("internal record white-box: out of memory\n");
        goto done;
    }

#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
    if (wb_client_resume(ctx) || wb_ccs12(ssl)) {
        puts("TLS 1.2 resumption or ChangeCipherSpec failed");
        failed = 1;
    }
#endif
#if defined(WOLFSSL_TLS13) && !defined(NO_WOLFSSL_CLIENT)
    if (wb_ccs13(ctx)) {
        puts("TLS 1.3 compatibility ChangeCipherSpec failed");
        failed = 1;
    }
#endif
#ifdef WOLFSSL_EARLY_DATA
    if (wb_early_data_budget(ssl)) {
        puts("early data byte budget failed");
        failed = 1;
    }
#endif
#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    WOLFSSL_ALERT_COUNT_MAX > 2
    if (wb_received_alerts(ssl)) {
        puts("received alert history or closure state failed");
        failed = 1;
    }
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_pending_alerts())
        failed = 1;
#endif
    if (wb_closed_write(ctx, ssl)) {
        puts("write after alert failed");
        failed = 1;
    }
    if (wb_buffered_read(ctx, ssl)) {
        puts("buffered application read failed");
        failed = 1;
    }
    if (wb_reply_retry(ctx, ssl)) {
        puts("record processing retry state failed");
        failed = 1;
    }
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_EARLY_DATA)
    if (wb_application_epochs(ssl))
        failed = 1;
#endif
#ifdef WOLFSSL_DTLS
    /* An initial alert may carry the peer's DTLS record version. A plaintext
     * record that must be protected passes the header checks, whatever its
     * version, and is dropped once read; others meet the negotiated version. */
    {
        static const struct {
            byte type, major, minor, finishedHs, epoch, localEpoch;
            int expected;
            int drop;
        } rows[] = {
            { alert, DTLS_MAJOR, DTLS_MINOR, 0, 0, 0, 0, 0 },
            { alert, DTLS_MAJOR, DTLS_MINOR, 1, 0, 0,
              WC_NO_ERR_TRACE(VERSION_ERROR), 0 },
            { alert, DTLS_MAJOR, DTLS_MINOR, 1, 0, 1, 0, 1 },
            { alert, DTLS_MAJOR, DTLSv1_2_MINOR, 1, 0, 1, 0, 1 },
            { alert, DTLS_MAJOR, DTLSv1_2_MINOR, 1, 1, 1, 0, 0 },
            { alert, DTLS_MAJOR, DTLS_MINOR, 1, 1, 1,
              WC_NO_ERR_TRACE(VERSION_ERROR), 0 },
            { alert, SSLv3_MAJOR, DTLS_MINOR, 0, 0, 0,
              WC_NO_ERR_TRACE(VERSION_ERROR), 0 },
            { handshake, DTLS_MAJOR, DTLS_MINOR, 0, 0, 0, 0, 0 },
            { application_data, DTLS_MAJOR, DTLSv1_2_MINOR, 1, 0, 1, 0, 1 },
            { application_data, DTLS_MAJOR, DTLS_MINOR, 0, 0, 0, 0, 1 },
            { application_data, DTLS_MAJOR, DTLS_MINOR, 0, 1, 1,
              WC_NO_ERR_TRACE(VERSION_ERROR), 0 }
        };
        Rec row = base;
        row.dtls = 1;
        row.verMinor = DTLSv1_2_MINOR;
        row.connectState = FIRST_REPLY_DONE;
        for (i = 0; i < XELEM_CNT(rows); i++) {
            XMEMSET(ssl, 0, sizeof(*ssl));
            ssl->ctx = ctx;
            ssl->keys.peerSeq[0].nextEpoch = rows[i].localEpoch;
            row.type = rows[i].type;
            row.pvMajor = rows[i].major;
            row.pvMinor = rows[i].minor;
            row.handShakeDone = rows[i].finishedHs;
            row.curEpoch = rows[i].epoch;
            row.dtlsEpoch = rows[i].localEpoch;
            if (wb_record(&row, ssl) != rows[i].expected ||
                    DtlsEpoch0RecordDropped(ssl, rows[i].type) !=
                        rows[i].drop) {
                printf("DTLS record header row %u failed\n", (unsigned)i);
                failed = 1;
            }
        }
    }
#endif
    {
        /* Each row names the operand it exists to flip. A row is the baseline
         * with one field changed; where a decision needs two fields to be
         * reached at all (a mismatched version AND a state), the row says so. */
        Rec rows[] = {
            /* record type: the switch, and each accepted arm */
            { change_cipher_spec, SSLv3_MAJOR, TLSv1_2_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0, "ccs" },
            { application_data, SSLv3_MAJOR, TLSv1_2_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0, "app data" },
            { alert, SSLv3_MAJOR, TLSv1_2_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0, "alert" },
            { no_type, SSLv3_MAJOR, TLSv1_2_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0, "no_type" },
            { 0x47 /* 'G', a plain HTTP GET */, 0x45, 0x54, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0, "HTTP GET" },

            /* zero length: refused for everything except application data,
             * which is the partner for that operand */
            { handshake, SSLv3_MAJOR, TLSv1_2_MINOR, 0,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0, "0-len hs" },
            { application_data, SSLv3_MAJOR, TLSv1_2_MINOR, 0,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0, "0-len app" },

            /* over-length, with and without compression, which changes the
             * allowance the comparison is made against */
            { handshake, SSLv3_MAJOR, TLSv1_2_MINOR, 0xFFFF,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0, "too long" },
            { handshake, SSLv3_MAJOR, TLSv1_2_MINOR, 0xFFFF,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,1,0,0,0,0,
              "too long, compressed" },

            /* --- the version-mismatch block, unreachable from tests/api --- */

            /* major differs: the first operand alone */
            { handshake, 0x7F, TLSv1_2_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0,
              "major mismatch" },
            /* minor differs, we are not TLS 1.3: no carve-out applies */
            { handshake, SSLv3_MAJOR, TLSv1_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0,
              "minor mismatch" },
            /* minor differs but equals tls12minor while we are TLS 1.3: the
             * partner that makes the third operand of the mismatch decision
             * matter */
            { handshake, SSLv3_MAJOR, TLSv1_2_MINOR, 16,
              TLSv1_3_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0,
              "1.3 accepting a 1.2 record version" },
            { handshake, SSLv3_MAJOR, TLSv1_MINOR, 16,
              TLSv1_3_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0,
              "1.3 refusing an older record version" },

            /* server before its first reply is allowed a different version */
            { handshake, SSLv3_MAJOR, TLSv1_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_SERVER_END, 0,0,0,0,0,0,0,0,
              "server, acceptState 0" },
            { handshake, SSLv3_MAJOR, TLSv1_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_SERVER_END, 0,0,0,0,0,
              ACCEPT_THIRD_REPLY_DONE, 0,0, "server, past first reply" },

            /* client with downgrade before its first reply likewise; the two
             * rows below pair the downgrade operand and the state operand */
            { handshake, SSLv3_MAJOR, TLSv1_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 1,0,0,0,0,0,0,0,
              "client downgrade, connectState 0" },
            { handshake, SSLv3_MAJOR, TLSv1_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,0,0,0,0,
              "client without downgrade" },
            { handshake, SSLv3_MAJOR, TLSv1_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 1,0,0,0,
              FIRST_REPLY_DONE, 0,0,0, "client downgrade, past first reply" },

            /* the alert carve-out: an alert sent back before the version is
             * negotiated is tolerated. Four operands, one row each. */
            { alert, SSLv3_MAJOR, TLSv1_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,
              CLIENT_HELLO_SENT, 0,0,0, "alert after ClientHello" },
            { alert, SSLv3_MAJOR, TLSv1_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,
              CONNECT_BEGIN, 0,0,0, "alert in the wrong state" },
            { alert, 0x7F, TLSv1_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,
              CLIENT_HELLO_SENT, 0,0,0, "alert, major also differs" },
            { handshake, SSLv3_MAJOR, TLSv1_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,
              CLIENT_HELLO_SENT, 0,0,0, "not an alert" },
            { alert, SSLv3_MAJOR, TLSv1_3_MINOR, 16,
              TLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,0,0,
              CLIENT_HELLO_SENT, 0,0,0, "alert, minor not lower" },

#ifdef WOLFSSL_DTLS
            /* DTLS: the replay window and epoch checks, which have no pair on
             * a TLS connection at all. The header bytes are re-read by
             * GetDtlsRecordHeader from the same buffer. */
            { handshake, DTLS_MAJOR, DTLSv1_2_MINOR, 16,
              DTLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,1,0,0,0,0,0, "dtls hs" },
            { application_data, DTLS_MAJOR, DTLSv1_2_MINOR, 16,
              DTLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,1,0,0,0,0,0,
              "dtls app data, epoch 0" },
            { application_data, DTLS_MAJOR, DTLSv1_2_MINOR, 16,
              DTLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,1,0,0,0,1,1,
              "dtls app data, epoch 1" },
            { alert, DTLS_MAJOR, DTLSv1_2_MINOR, 16,
              DTLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,1,1,0,0,0,0,1,
              "dtls alert after handshake, epoch 0" },
            { alert, DTLS_MAJOR, DTLSv1_2_MINOR, 16,
              DTLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,1,0,0,0,0,1,
              "dtls alert during handshake" },
            { handshake, DTLS_MAJOR, DTLS_MINOR, 16,
              DTLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,1,0,0,0,0,0,
              "dtls 1.3 record version" },
            { handshake, 0x7F, DTLSv1_2_MINOR, 16,
              DTLSv1_2_MINOR, WOLFSSL_CLIENT_END, 0,0,1,0,0,0,0,0,
              "dtls major mismatch" },
#endif
        };

        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->ctx = ctx;
        wb_record(&base, ssl);

        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            /* A fresh zeroed ssl per row: GetRecordHeader advances the DTLS
             * replay window, so a row must not inherit the last row's state. */
            XMEMSET(ssl, 0, sizeof(*ssl));
            ssl->ctx = ctx;
            wb_record(&rows[i], ssl);
            /* the baseline again, so every row has its partner adjacent in
             * the trace as well as in the argument */
            XMEMSET(ssl, 0, sizeof(*ssl));
            ssl->ctx = ctx;
            wb_record(&base, ssl);
        }
    }

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_transport_retry(ctx, ssl)) {
        puts("internal record white-box: unexpected transport retry result");
        failed = 1;
    }
    if (wb_input_buffer(ctx, ssl)) {
        puts("internal record white-box: unexpected input buffer result");
        failed = 1;
    }
    if (wb_split_rows(ctx, ssl)) {
        puts("internal record white-box: unexpected handshake split result");
        failed = 1;
    }
#endif
#ifdef WOLFSSL_SESSION_EXPORT
    if (wb_import_peer_versions()) {
        puts("internal record white-box: unexpected peer info version result");
        failed = 1;
    }
#endif

    printf("internal record white-box: %d GetRecordHeader calls\n", g_calls);

done:
    XFREE(ssl, NULL, DYNAMIC_TYPE_SSL);
    if (ctx != NULL)
        wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    return failed;
}

#else

int main(void)
{
    printf("internal record white-box: skipped (TLS not built)\n");
    return 0;
}

#endif
