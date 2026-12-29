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

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/internal.h>

#if defined(WOLFSSL_DTLS13) && !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_RW_THREADED) && defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    !defined(WOLFSSL_ASYNC_CRYPT)
#define WB_HANDSHAKE_RESULT
/* Simulate a size-only callback that reports no record overhead. Keep the
 * real builder for every write, including the control measurement. */
static WOLFSSL* wb_sizing_ssl;
static int wb_size_calls;
static int wb_size_probe(WOLFSSL* ssl, byte* out, int outSz, const byte* in,
    int inSz, int type, int hash, int sizeOnly, int async)
{
    if (ssl == wb_sizing_ssl && sizeOnly) {
        wb_size_calls++;
        return inSz;
    }
    return BuildTls13Message(ssl, out, outSz, in, inSz, type, hash, sizeOnly,
        async);
}
#undef BuildTls13Message
#define BuildTls13Message wb_size_probe

static WOLFSSL* wb_reply_ssl;
static int wb_reply_result;
static int wb_reply_reset;

static int wb_tls_message(WOLFSSL*, byte*, word32*, word32);
static int wb_dtls_message(WOLFSSL*, byte*, word32*, word32);
#define DoTls13HandShakeMsg wb_tls_message
#define wolfssl_local_Dtls13HandshakeRecv wb_dtls_message
#endif

#if defined(HAVE_SECURE_RENEGOTIATION) && defined(WOLFSSL_DTLS13) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_RW_THREADED)
#define WB_SCR_READ
static WOLFSSL* wb_scr_ssl;
static int wb_scr_calls;

/* Leave renegotiation in progress while ReceiveData consumes the queued
 * warning. Observe any request to advance it after processing the record. */
static int wb_negotiate(WOLFSSL* ssl)
{
    if (ssl != wb_scr_ssl)
        return wolfSSL_negotiate(ssl);
    wb_scr_calls++;
    if (wb_scr_calls == 1)
        return WOLFSSL_SUCCESS;
    ssl->error = WC_NO_ERR_TRACE(WANT_WRITE);
    return WOLFSSL_FATAL_ERROR;
}
#define wolfSSL_negotiate wb_negotiate
#endif

#ifdef WB_SCR_READ
/* Simulate a provider that advertises support without creating a local
 * extension. An ordinary call still uses the real extension setup. */
static WOLFSSL* wb_reneg_ssl;
static int wb_reneg_calls;
static int wb_use_reneg(WOLFSSL* ssl)
{
    if (ssl != wb_reneg_ssl)
        return wolfSSL_UseSecureRenegotiation(ssl);
    wb_reneg_calls++;
    return WOLFSSL_SUCCESS;
}
#define wolfSSL_UseSecureRenegotiation wb_use_reneg
#endif

#include <src/internal.c>
#ifdef WB_SCR_READ
#undef wolfSSL_negotiate
#undef wolfSSL_UseSecureRenegotiation
#endif
#ifdef WB_HANDSHAKE_RESULT
#undef BuildTls13Message
#undef DoTls13HandShakeMsg
#undef wolfssl_local_Dtls13HandshakeRecv

/* Model the return from a handler which consumed one message. The outer
 * record loop owns the remaining bytes and the retry position. */
static int wb_tls_message(WOLFSSL* ssl, byte* input, word32* idx, word32 end)
{
    if (ssl != wb_reply_ssl)
        return DoTls13HandShakeMsg(ssl, input, idx, end);
    *idx += HANDSHAKE_HEADER_SZ;
    if (wb_reply_reset)
        ssl->options.processReply = doProcessInit;
    return wb_reply_result;
}

static int wb_dtls_message(WOLFSSL* ssl, byte* input, word32* idx, word32 end)
{
    if (ssl != wb_reply_ssl)
        return wolfssl_local_Dtls13HandshakeRecv(ssl, input, idx, end);
    *idx = end;
    return wb_reply_result;
}
#endif

#include <stdio.h>
#include <string.h>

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
#ifdef WOLFSSL_DTLS
static int wb_timeout_once(WOLFSSL* ssl, char* data, int size, void* context)
{
    int* calls = (int*)context;

    (void)ssl;
    if (++*calls == 1)
        return WOLFSSL_CBIO_ERR_TIMEOUT;
    if (size != 1)
        return WOLFSSL_CBIO_ERR_GENERAL;
    data[0] = 'T';
    return 1;
}

static int wb_receive_timeout(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    int row;
    int failed = 0;

    for (row = 0; row < 6; row++) {
        int calls = 0;
        byte result = 0;
        int retry = row == 1;
        DtlsMsg queued;

        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->ctx = ctx;
        ssl->version.major = DTLS_MAJOR;
        ssl->version.minor = DTLSv1_2_MINOR;
        ssl->options.dtls = row != 0;
        ssl->options.side = WOLFSSL_CLIENT_END;
        ssl->dtls_timeout = 1;
        ssl->dtls_timeout_max = row == 3 ? 1 : 4;
        ssl->CBIORecv = wb_timeout_once;
        ssl->IOCB_ReadCtx = &calls;
        if (row == 2)
            ssl->options.handShakeState = HANDSHAKE_DONE;
        if (row == 4) {
            /* The client has not finished transmitting this flight. */
            XMEMSET(&queued, 0, sizeof(queued));
            ssl->dtls_tx_msg_list = &queued;
            ssl->options.connectState = CONNECT_BEGIN;
        }
        if (row == 5) {
#ifdef WOLFSSL_DTLS13
            ssl->version.minor = DTLSv1_3_MINOR;
            ssl->dtls13FastTimeout = 1;
            retry = 1;
#else
            break;
#endif
        }
        if (wolfSSLReceive(ssl, &result, 1) !=
                (retry ? 1 : WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) ||
            calls != 1 + retry || result != (retry ? 'T' : 0) ||
            ssl->dtls_timeout != ((row == 1 || row == 4) ?
                DTLS_TIMEOUT_MULTIPLIER : 1))
            failed = 1;
        ssl->dtls_tx_msg_list = NULL;
    }
    return failed;
}

static int wb_dtls_versions(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    static const struct {
        byte type, minor, done, epoch, current;
        int expected;
    } cases[] = {
        { change_cipher_spec, DTLS_MINOR, 0, 0, 0,
            WC_NO_ERR_TRACE(VERSION_ERROR) },
        { alert, DTLS_MINOR, 0, 0, 0, 0 },
        { alert, DTLS_MINOR, 1, 0, 0, 0 },
        { alert, DTLSv1_2_MINOR, 1, 0, 1, WC_NO_ERR_TRACE(SEQUENCE_ERROR) },
        { alert, DTLSv1_2_MINOR, 1, 1, 1, 0 },
        { alert, DTLSv1_2_MINOR, 1, 0, 0, 0 },
        { alert, DTLSv1_2_MINOR - 1, 1, 0, 0, WC_NO_ERR_TRACE(VERSION_ERROR) },
        { application_data, DTLSv1_2_MINOR, 1, 0, 0,
            WC_NO_ERR_TRACE(SEQUENCE_ERROR) },
        { application_data, DTLSv1_2_MINOR, 1, 1, 1, 0 },
        { application_data, DTLSv1_2_MINOR, 1, 0, 1,
            WC_NO_ERR_TRACE(SEQUENCE_ERROR) },
        { application_data, DTLSv1_2_MINOR, 0, 1, 1, 0 },
        { alert, DTLSv1_2_MINOR, 1, 1, 2, 0 }
    };
    size_t i;
    int failed = 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        Rec r = { 0, DTLS_MAJOR, 0, 2, DTLSv1_2_MINOR, WOLFSSL_CLIENT_END,
            0, 0, 1, 0, CLIENT_HELLO_SENT, 0, 0, 0, NULL };
        int ret;
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->ctx = ctx;
        r.type = cases[i].type;
        r.pvMinor = cases[i].minor;
        r.handShakeDone = cases[i].done;
        r.curEpoch = cases[i].epoch;
        r.dtlsEpoch = cases[i].current;
        ssl->keys.peerSeq[0].nextEpoch = r.dtlsEpoch;
        ret = wb_record(&r, ssl);
        if (ret != cases[i].expected) {
            printf("DTLS header %u returned %d\n", (unsigned)i, ret);
            failed = 1;
        }
    }
    return failed;
}
#endif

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
/* One byte read after a buffered prefix. Exercise both compaction and
 * the two reasons a partial input buffer can be inconsistent. */
static int wb_partial_read(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    struct wb_transport io;
    byte data[4];
    bufferStatic* in = &ssl->buffers.inputBuffer;
    int pos;

    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
    ssl->CBIORecv = wb_receive_retry;
    ssl->IOCB_ReadCtx = &io;
    in->buffer = data;
    in->bufferSize = sizeof(data);
    XMEMSET(&io, 0, sizeof(io));
    in->idx = 1;
    if (GetInputData_ex(ssl, 1, 0) != WC_NO_ERR_TRACE(BUFFER_ERROR))
        return 1;
    in->length = sizeof(data) + 2;
    if (GetInputData_ex(ssl, 1, 0) != WC_NO_ERR_TRACE(BUFFER_ERROR) ||
            io.calls != 0)
        return 1;
    for (pos = -1; pos <= 1; pos++) {
        word32 used = pos >= 0 ? 1 : 0;
        in->idx = pos == 0 ? 0 : 1;
        in->length = in->idx + used;
        data[0] = 'A';
        data[1] = 'B';
        if (GetInputData_ex(ssl, used + 1, 0) != 0 ||
                in->idx != 0 || in->length != used + 1 ||
                data[used] != 'T' || io.calls != pos + 2 ||
                (used && data[0] != (pos ? 'B' : 'A')))
            return 1;
    }
    return 0;
}

static int wb_record_limits(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
#if defined(WOLFSSL_TLS13) || \
    (defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID))
    {
        byte data[] = {application_data, 0, 0};
        ssl->buffers.inputBuffer.buffer = data;
        ssl->buffers.inputBuffer.length = sizeof(data);
        ssl->specs.cipher_type = aead;
        ssl->specs.aead_mac_size = 16;
        ssl->curSize = 16;
        if (removeMsgInnerPadding(ssl) != WC_NO_ERR_TRACE(BUFFER_ERROR))
            return 1;
        ssl->curSize = 16 + sizeof(data) + 1;
        if (removeMsgInnerPadding(ssl) != WC_NO_ERR_TRACE(BUFFER_ERROR))
            return 1;
        ssl->curSize--;
        if (removeMsgInnerPadding(ssl) != 0 ||
                ssl->curRL.type != application_data ||
                ssl->keys.padSz != ssl->curSize)
            return 1;
    }
#endif
#if defined(HAVE_ENCRYPT_THEN_MAC) && !defined(WOLFSSL_AEAD_ONLY)
    ssl->specs.cipher_type = block;
    ssl->specs.block_size = 16;
    ssl->specs.hash_size = 32;
    ssl->options.startedETMRead = 1;
    if (SanityCheckCipherText(ssl, 16) != WC_NO_ERR_TRACE(SANITY_CIPHER_E) ||
        SanityCheckCipherText(ssl, 47) != WC_NO_ERR_TRACE(SANITY_CIPHER_E) ||
        SanityCheckCipherText(ssl, 48) != 0)
        return 1;
#endif
#ifdef WOLFSSL_BUILD_MSG_ZERO_COPY
    {
        static const byte algorithms[] = {
            wolfssl_aes_gcm, wolfssl_aes_ccm, wolfssl_chacha,
            wolfssl_cipher_null
        };
        size_t i;
        ssl->specs.cipher_type = aead;
        for (i = 0; i < XELEM_CNT(algorithms); i++) {
            ssl->specs.bulk_cipher_algorithm = algorithms[i];
            if (BuildMsgZeroCopyOk(ssl, application_data) !=
                    (algorithms[i] != wolfssl_cipher_null))
                return 1;
        }
    }
#endif
    return 0;
}

#ifndef WOLFSSL_NO_TLS12
static int wb_handshake_limits(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    byte data[64];
    int i;
    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
    ssl->version = MakeTLSv1_2();
    if (SendBuffered(ssl) != WC_NO_ERR_TRACE(SOCKET_ERROR_E))
        return 1;
    ssl->CBIOSend = wb_send_retry;
    if (SendBuffered(ssl) != 0)
        return 1;
#ifndef WOLFSSL_DISABLE_EARLY_SANITY_CHECKS
    if (MsgCheckEncryption(ssl, client_hello, 0) != 0)
        return 1;
    ssl->options.handShakeDone = 1;
    if (MsgCheckEncryption(ssl, client_hello, 0) !=
            WC_NO_ERR_TRACE(OUT_OF_ORDER_E) ||
            MsgCheckEncryption(ssl, client_hello, 1) != 0)
        return 1;
#endif
    /* All pointers belong to one allocation. Only the middle eight bytes
     * are the output buffer. Resume after the final fragment. */
    ssl->buffers.outputBuffer.buffer = data + 8;
    ssl->buffers.outputBuffer.bufferSize = 8;
    for (i = 0; i <= 16; i += 8) {
        ssl->options.buildingMsg = 1;
        ssl->fragOffset = HANDSHAKE_HEADER_SZ;
        if (SendHandshakeMsg(ssl, data + i, 0, client_hello, "boundary") !=
                (i == 8 ? WC_NO_ERR_TRACE(BAD_FUNC_ARG) : 0))
            return 1;
    }
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_MTU)
    ssl->options.dtls = 1;
    ssl->version = MakeDTLSv1_2();
    ssl->dtlsMtuSz = DTLS_RECORD_HEADER_SZ;
    if (SendHandshakeMsg(ssl, data, 0, client_hello, "mtu") !=
            WC_NO_ERR_TRACE(BUFFER_E))
        return 1;
    ssl->CBIOSend = wb_send_retry;
    ssl->dtlsMtuSz = 7;
    if (CheckAvailableSize(ssl, 7) != 0 ||
        CheckAvailableSize(ssl, 8) != WC_NO_ERR_TRACE(DTLS_SIZE_ERROR))
        return 1;
    #ifdef WOLFSSL_DTLS13
    ssl->version.minor = DTLSv1_3_MINOR;
    if (CheckAvailableSize(ssl, 8) != 0)
        return 1;
    #endif
#endif
    return 0;
}
#endif

#if !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(XMALLOC_USER) && \
    !defined(NO_WOLFSSL_MEMORY) && !defined(WOLFSSL_TRACK_MEMORY)
#define WB_REUSE_INPUT
/* A one-block pool can return the storage the input buffer already owns. */
static byte wb_slot[4];

static void* wb_same_slot(size_t size)
{
    return size == sizeof(wb_slot) ? wb_slot : NULL;
}

static int wb_reuse_input(void)
{
    wolfSSL_Malloc_cb alloc;
    wolfSSL_Free_cb release;
    wolfSSL_Realloc_cb resize;
    bufferStatic in;
    int clear, offset, failed = 0;

    XMEMSET(&in, 0, sizeof(in));
    in.buffer = wb_slot;
    in.length = sizeof(wb_slot);
    if (wolfSSL_GetAllocators(&alloc, &release, &resize) != 0 ||
        wolfSSL_SetAllocators(wb_same_slot, release, resize) != 0)
        return 1;
    for (clear = 0; clear <= 1; clear++) {
        for (offset = 0; offset <= 1; offset++) {
            byte* out = NULL;
            XMEMCPY(wb_slot, "ABCD", sizeof(wb_slot));
            in.idx = (word32)offset;
            if (ResizeInputBufferStorage(NULL, &in, in.length - in.idx,
                    in.length, 0, 0, clear, &out) != 0 || out != wb_slot ||
                    XMEMCMP(out, offset ? "BCD" : "ABC", 3) != 0 ||
                    out[3] != (clear && offset ? 0 : 'D'))
                failed = 1;
        }
    }
    if (wolfSSL_SetAllocators(alloc, release, resize) != 0)
        failed = 1;
    return failed;
}
#endif

#ifndef WOLFSSL_NO_TLS12
static int wb_iv_ownership(WOLFSSL* ssl)
{
    BuildMsgArgs args;
    int i;
    XMEMSET(ssl, 0, sizeof(*ssl));
    XMEMSET(&args, 0, sizeof(args));
    for (i = 0; i < 3; i++) {
    #ifdef WOLFSSL_ASYNC_CRYPT
        ssl->options.buildArgsSet = 1;
    #endif
        if (i == 1)
            args.iv = args.staticIvBuffer;
        else if (i == 2) {
            args.iv = (byte*)XMALLOC(MAX_IV_SZ, NULL, DYNAMIC_TYPE_SALT);
            if (args.iv == NULL)
                return 1;
        }
        FreeBuildMsgArgs(ssl, &args);
    #ifdef WOLFSSL_ASYNC_CRYPT
        if (ssl->options.buildArgsSet)
            return 1;
    #endif
    }
    return 0;
}
#endif

#if !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_AEAD_ONLY) && \
    !defined(NO_SHA256) && !defined(WOLFSSL_OLD_TIMINGPADVERIFY)
#define WB_RECORD_MAC
static int wb_mac_status;
static int wb_mac_calls;

static int wb_record_hmac(WOLFSSL* ssl, byte* out, const byte* input,
    word32 size, int pad, int content, int verify, int order)
{
    (void)input;
    (void)size;
    (void)pad;
    (void)content;
    (void)verify;
    (void)order;
    XMEMSET(out, 0, ssl->specs.hash_size);
    wb_mac_calls++;
    return wb_mac_status;
}

#if defined(HAVE_PK_CALLBACKS) && !defined(NO_CERTS)
static int wb_mac_verify(WOLFSSL* ssl, const byte* message, word32 size,
    word32 macSz, word32 content, void* ctx)
{
    (void)ssl;
    if (message == NULL || size != 15 || macSz != WC_SHA256_DIGEST_SIZE ||
            content != application_data || ctx == NULL)
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    return *(const int*)ctx;
}
#endif

/* Isolate the record layer's treatment of a refused operation, a definitive
 * callback error and a successful callback. Only refusal uses the fallback. */
static int wb_record_mac(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    byte data[48];
    word32 pad = 0;
    int failed = 0;

    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
    ssl->specs.cipher_type = block;
    ssl->specs.hash_size = WC_SHA256_DIGEST_SIZE;
    ssl->hmac = wb_record_hmac;
    XMEMSET(data, 0, sizeof(data));
    wb_mac_status = 0;
    if (VerifyMac(ssl, data, sizeof(data), application_data, &pad) != 0 ||
            pad != 1)
        failed = 1;
    wb_mac_status = WC_NO_ERR_TRACE(BAD_STATE_E);
    if (VerifyMac(ssl, data, sizeof(data), application_data, &pad) !=
            WC_NO_ERR_TRACE(VERIFY_MAC_ERROR))
        failed = 1;
    wb_mac_status = 0;
    data[sizeof(data) - 1] = 16;
    if (VerifyMac(ssl, data, sizeof(data), application_data, &pad) !=
            WC_NO_ERR_TRACE(VERIFY_MAC_ERROR))
        failed = 1;
#if defined(HAVE_PK_CALLBACKS) && !defined(NO_CERTS)
    {
        static const int status[] = {0, WC_NO_ERR_TRACE(PROTOCOLCB_UNAVAILABLE),
                                     WC_NO_ERR_TRACE(BAD_STATE_E)};
        CallbackVerifyMac saved = ctx->VerifyMacCb;
        size_t i;
        data[sizeof(data) - 1] = 0;
        ssl->options.tls = 1;
        for (i = 0; i < XELEM_CNT(status); i++) {
            int result = status[i];
            int fallback = result == WC_NO_ERR_TRACE(PROTOCOLCB_UNAVAILABLE);
            wolfSSL_CTX_SetVerifyMacCb(ctx, wb_mac_verify);
            wolfSSL_SetVerifyMacCtx(ssl, &result);
            wb_mac_calls = 0;
            if (VerifyMac(ssl, data, sizeof(data), application_data, &pad) !=
                    (fallback ? 0 : result) || wb_mac_calls != fallback)
                failed = 1;
        }
        wolfSSL_SetVerifyMacCtx(ssl, NULL);
        wolfSSL_CTX_SetVerifyMacCb(ctx, NULL);
        wb_mac_calls = 0;
        if (VerifyMac(ssl, data, sizeof(data), application_data, &pad) != 0 ||
                wb_mac_calls != 1)
            failed = 1;
        wolfSSL_CTX_SetVerifyMacCb(ctx, saved);
    }
#endif
    return failed;
}
#endif

#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    WOLFSSL_ALERT_COUNT_MAX > 2
static int wb_alert_dispatch(WOLFSSL* ssl)
{
    static const struct {
        byte level, code, decrypted;
        int result;
    } cases[] = {
        {alert_fatal, user_canceled, 1, 0},
        {alert_fatal, internal_error, 1, WC_NO_ERR_TRACE(FATAL_ERROR)},
        {alert_warning, internal_error, 1, WC_NO_ERR_TRACE(FATAL_ERROR)},
        {alert_warning, user_canceled, 1, 0},
    #ifdef WOLFSSL_TLS13_IGNORE_PT_ALERT_ON_ENC
        {alert_warning, internal_error, 0, 0},
    #endif
    };
    size_t i;
    for (i = 0; i < XELEM_CNT(cases); ++i) {
        byte input[ALERT_SIZE];
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->version = MakeTLSv1_3();
        ssl->options.tls1_3 = 1;
        ssl->keys.decryptedCur = cases[i].decrypted;
        ssl->keys.encryptionOn = ssl->decrypt.setup = 1;
        input[0] = cases[i].level;
        input[1] = cases[i].code;
        ssl->curSize = sizeof(input);
        ssl->buffers.inputBuffer.buffer = input;
        ssl->buffers.inputBuffer.length = sizeof(input);
        if (DoProcessAlertRecord(ssl) != cases[i].result ||
                ssl->buffers.inputBuffer.idx != sizeof(input))
            return 1;
    }
    return 0;
}
#endif

#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_RW_THREADED)
static int wb_update_response(WOLFSSL* ssl)
{
    int i;
    for (i = 0; i < 4; ++i) {
        byte input[] = {42};
        int blocked = i == 1;
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->version = MakeTLSv1_3();
        ssl->options.tls1_3 = 1;
        ssl->options.handShakeDone = 1;
        ssl->keys.keyUpdateRespond = i & 1;
        ssl->options.sendKeyUpdate = i >> 1;
        ssl->buffers.inputBuffer.buffer = input;
        ssl->buffers.inputBuffer.length = ssl->curSize = sizeof(input);
        if (DoProcessAppDataRecord(ssl) !=
                (blocked ? WC_NO_ERR_TRACE(SANITY_MSG_E) : 0) ||
            ssl->buffers.clearOutputBuffer.length != (blocked ? 0U : 1U))
            return 1;
    }
    return 0;
}
#endif

#ifdef WOLFSSL_DTLS13
static int wb_epoch_headers(WOLFSSL* ssl)
{
    byte input[DTLS_RECORD_HEADER_SZ] = {0};
    RecordLayerHeader rh;
    word16 sz;
    word32 idx;
    int i;
    for (i = 0; i < 3; i++) {
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->options.dtls = ssl->options.tls1_3 = 1;
        ssl->options.side = WOLFSSL_CLIENT_END;
        ssl->version.major = DTLS_MAJOR;
        ssl->version.minor = DTLSv1_3_MINOR;
        ssl->buffers.inputBuffer.buffer = input;
        ssl->buffers.inputBuffer.length = sizeof(input);
        /* No saved keys for epoch 1 or 2. A client awaiting ServerHello
         * requests an ACK for a record whose keys it cannot select. */
        input[0] = (byte)(0x20 | (i == 2 ? 2 : 1));
        ssl->dtls13PeerEpoch = w64From32(0, i == 2 ? 2 : 1);
        ssl->options.handShakeDone = i != 0;
        idx = 0;
        if (GetDtlsRecordHeader(ssl, &idx, &rh, &sz) !=
                WC_NO_ERR_TRACE(SEQUENCE_ERROR))
            return 1;
    #ifndef NO_WOLFSSL_CLIENT
        if (ssl->dtls13Rtx.sendAcks != (i == 0))
            return 1;
    #endif
    }
    /* A plaintext header needs epoch zero. Switch back from another
     * epoch, retain an active zero epoch, or initialize the pointer. */
    XMEMSET(input, 0, sizeof(input));
    input[0] = handshake;
    input[1] = DTLS_MAJOR;
    input[2] = DTLSv1_2_MINOR;
    for (i = 0; i < 3; ++i) {
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->options.dtls = ssl->options.tls1_3 = 1;
        ssl->version.major = DTLS_MAJOR;
        ssl->version.minor = DTLSv1_3_MINOR;
        ssl->buffers.inputBuffer.buffer = input;
        ssl->buffers.inputBuffer.length = sizeof(input);
        ssl->dtls13Epochs[0].isValid = 1;
        ssl->dtls13Epochs[0].side = DECRYPT_SIDE_ONLY;
        ssl->dtls13Epochs[1].epochNumber = w64From32(0, 2);
        if (i != 0)
            ssl->dtls13DecryptEpoch = &ssl->dtls13Epochs[i - 1];
        idx = 0;
        if (GetDtlsRecordHeader(ssl, &idx, &rh, &sz) != 0 ||
            ssl->dtls13DecryptEpoch != &ssl->dtls13Epochs[0] ||
            idx != DTLS_RECORD_HEADER_SZ || sz != 0)
            return 1;
    }
    return 0;
}
#endif

#if defined(WB_RECORD_MAC) && defined(WOLFSSL_DTLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CERTS)
/* A pool that cannot retain another flight must stop a send before the
 * record MAC is requested. Compare with a writable pool and with TLS,
 * where the provider returns a distinct error after the pool decision. */
static int wb_flight_pool(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());
    int op, i, failed = 0;
    int count = 3;
#if defined(HAVE_SECURE_RENEGOTIATION) && !defined(NO_WOLFSSL_SERVER)
    count++;
#endif
    if (ctx == NULL)
        return 1;
    for (op = 0; op < count && !failed; ++op) {
        for (i = 0; i < 3 && !failed; ++i) {
            WOLFSSL* ssl = wolfSSL_new(ctx);
            byte data[256] = {0};
            int size = sizeof(data);
            int ret;
            int full = i == 2;
            if (ssl == NULL) {
                failed = 1;
                break;
            }
            ssl->options.dtls = i != 0;
            if (i == 0)
                ssl->version = MakeTLSv1_2();
            ssl->options.tls1_3 = 0;
            ssl->options.tls = 1;
            ssl->options.handShakeDone = 1;
            ssl->keys.encryptionOn = ssl->encrypt.setup = 1;
            ssl->specs.cipher_type = block;
            ssl->specs.block_size = 16;
            ssl->specs.hash_size = WC_SHA256_DIGEST_SIZE;
            ssl->hmac = wb_record_hmac;
            wb_mac_calls = 0;
            wb_mac_status = WC_NO_ERR_TRACE(BAD_STATE_E);
#ifdef WOLFSSL_TLS13
            /* An initial compatibility CCS stays plaintext even when
             * the write keys are ready. Compare the protected send below. */
            if (op == 0 && i == 0) {
                ssl->version.minor = TLSv1_3_MINOR;
                ssl->options.tls1_3 = 1;
                ssl->options.groupMessages = 1;
                ssl->options.handShakeDone = 0;
                if (SendChangeCipher(ssl) != 0 || wb_mac_calls != 0 ||
                        ssl->buffers.outputBuffer.length !=
                            RECORD_HEADER_SZ + ENUM_LEN ||
                        ssl->buffers.outputBuffer.buffer[0] != change_cipher_spec)
                    failed = 1;
                ssl->buffers.outputBuffer.length = 0;
                ssl->version = MakeTLSv1_2();
                ssl->options.tls1_3 = 0;
                ssl->options.groupMessages = 0;
                ssl->options.handShakeDone = 1;
            }
#endif
            ssl->dtls_tx_msg_list_sz = full ? DTLS_POOL_SZ + 1 : 0;
            if (op == 0)
                ret = SendChangeCipher(ssl);
            else if (op == 1) {
                ssl->options.buildingMsg = 1;
                ret = SendHandshakeMsg(ssl, data, 1, certificate,
                    "Certificate");
            }
        #if defined(HAVE_SECURE_RENEGOTIATION) && !defined(NO_WOLFSSL_SERVER)
            else if (op == 3)
                ret = SendHelloRequest(ssl);
        #endif
            else
                ret = BuildMsgOrHashOutput(ssl, data, &size, 32,
                    certificate_request, "CertificateRequest");
            if (ret != (full ? WC_NO_ERR_TRACE(DTLS_POOL_SZ_E) :
                               WC_NO_ERR_TRACE(BAD_STATE_E)) ||
                    wb_mac_calls != !full ||
                    (!full && ssl->dtls_tx_msg_list_sz != (i == 1))) {
                printf("flight pool operation %d row %d returned %d, MACs %d\n",
                    op, i, ret, wb_mac_calls);
                failed = 1;
            }
            wb_mac_status = 0;
            if (full)
                ssl->dtls_tx_msg_list_sz = 0;
            ssl->options.dtls = 1;
            wolfSSL_free(ssl);
        }
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#if defined(BUILD_AESGCM) && defined(HAVE_PK_CALLBACKS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(NO_AES_128) && !defined(NO_AES_DECRYPT) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_CHECK_MEM_ZERO) && !defined(WOLF_CRYPTO_CB_ONLY_AES)
#define WB_RECORD_PROVIDER
static int wb_record_calls;
static int wb_record_provider(WOLFSSL* ssl, int encrypt, byte* out,
    const byte* in, word32 size, const byte* iv, word32 ivSz, byte* tag,
    word32 tagSz, const byte* aad, word32 aadSz)
{
    if (ssl == NULL || out == NULL || in == NULL || size != 1 ||
        iv == NULL || ivSz != AESGCM_NONCE_SZ || tag == NULL || tagSz != 16 ||
        aad == NULL || aadSz != SEQ_SZ + RECORD_HEADER_SZ)
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    wb_record_calls |= encrypt ? 1 : 2;
    return WC_NO_ERR_TRACE(WC_HW_E);
}

/* Check dispatch and propagation in the operation helpers. The outer
 * decrypt wrapper translates provider failures to VERIFY_MAC_ERROR. */
static int wb_record_processing(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    CallbackPerformTlsRecordProcessing saved =
        ctx->PerformTlsRecordProcessingCb;
    byte testKey[16] = {0};
    byte iv[AESGCM_NONCE_SZ] = {0};
    byte aad[AEAD_AUTH_DATA_SZ];
    byte input[AESGCM_EXP_IV_SZ + 1 + 16] = {0};
    byte record[sizeof(input)], result[sizeof(input)];
    Aes aes;
    int i, failed = 0;
    for (i = 0; i < 3 && !failed; ++i) {
        int expected = i == 2 ? WC_NO_ERR_TRACE(WC_HW_E) : 0;
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->ctx = i == 0 ? NULL : ctx;
        ssl->version = MakeTLSv1_2();
        ssl->curRL.pvMajor = ssl->version.major;
        ssl->curRL.pvMinor = ssl->version.minor;
        ssl->curRL.type = application_data;
        ssl->specs.bulk_cipher_algorithm = wolfssl_aes_gcm;
        ssl->specs.aead_mac_size = 16;
        ssl->encrypt.nonce = ssl->decrypt.nonce = iv;
        ssl->encrypt.additional = ssl->decrypt.additional = aad;
        ssl->encrypt.aes = ssl->decrypt.aes = &aes;
        if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0) {
            failed = 1;
            break;
        }
        input[0] = (byte)(i + 1);
        iv[0] = input[0];
        ssl->keys.aead_dec_imp_IV[0] = input[0];
        wb_record_calls = 0;
        wolfSSL_CTX_SetPerformTlsRecordProcessingCb(ctx,
            i == 2 ? wb_record_provider : NULL);
        XMEMSET(record, 0, sizeof(record));
        if (wc_AesGcmSetKey(&aes, testKey, sizeof(testKey)) != 0)
            failed = 1;
#ifndef NO_GCM_ENCRYPT_EXTRA
        else if (wc_AesGcmSetExtIV(&aes, iv, sizeof(iv)) != 0)
            failed = 1;
#endif
        else {
            int enc = EncryptDo(ssl, record, input, sizeof(record), 0,
                application_data);
            int dec = DecryptDo(ssl, result, record, sizeof(record));
            if (enc != expected || dec != expected ||
                wb_record_calls != (i == 2 ? 3 : 0) ||
                (i < 2 && result[AESGCM_EXP_IV_SZ] != input[0])) {
                printf("record row %d returned %d and %d, callbacks %d\n",
                    i, enc, dec, wb_record_calls);
                failed = 1;
            }
        }
        wc_AesFree(&aes);
    }
    wolfSSL_CTX_SetPerformTlsRecordProcessingCb(ctx, saved);
    XMEMSET(ssl, 0, sizeof(*ssl));
    return failed;
}
#endif

#if !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(HAVE_ARIA) && !defined(WOLFSSL_CHECK_MEM_ZERO) && \
    !defined(WOLFSSL_CIPHER_TEXT_CHECK) && \
    (defined(BUILD_AESGCM) || defined(HAVE_AESCCM))
#define WB_RECORD_UNAVAILABLE
static int wb_record_unavailable(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    int i;
    byte data[32] = {0};
    /* ARIA-GCM needs AEAD workspace even in a build whose backend
     * rejects the operation. Compare an unsupported non-AEAD selector. */
    for (i = 0; i < 2; i++) {
        int failed;
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->ctx = ctx;
        ssl->specs.bulk_cipher_algorithm = i ? wolfssl_aria_gcm : wolfssl_rc2;
        ssl->encrypt.setup = ssl->decrypt.setup = 1;
        failed = Encrypt(ssl, data, data, sizeof(data), 0, application_data)
                    != WC_NO_ERR_TRACE(ENCRYPT_ERROR) ||
            DecryptTls(ssl, data, data, sizeof(data)) !=
                    WC_NO_ERR_TRACE(DECRYPT_ERROR) ||
            (ssl->encrypt.additional != NULL) != i ||
            (ssl->decrypt.additional != NULL) != i ||
            (ssl->encrypt.nonce != NULL) != i ||
            (ssl->decrypt.nonce != NULL) != i;
        XFREE(ssl->encrypt.additional, ssl->heap, DYNAMIC_TYPE_CIPHER);
        XFREE(ssl->decrypt.additional, ssl->heap, DYNAMIC_TYPE_CIPHER);
        XFREE(ssl->encrypt.nonce, ssl->heap, DYNAMIC_TYPE_CIPHER);
        XFREE(ssl->decrypt.nonce, ssl->heap, DYNAMIC_TYPE_CIPHER);
        if (failed)
            return 1;
    }
    return 0;
}
#endif

#if defined(WB_RECORD_MAC) && defined(HAVE_TRUNCATED_HMAC) && \
    defined(BUILD_AES) && defined(HAVE_AES_CBC) && !defined(NO_AES_128) && \
    !defined(WOLFSSL_ASYNC_CRYPT) && !defined(WOLFSSL_CHECK_MEM_ZERO) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES)
#define WB_TRUNCATED_RECORD
static int wb_truncated_record(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    byte input[1] = {42};
    byte output[128];
    byte key[AES_BLOCK_SIZE] = {0};
    byte iv[AES_BLOCK_SIZE] = {0};
    int i, count = 3;
    int failed = 0;
    Aes aes;
#ifdef HAVE_ENCRYPT_THEN_MAC
    count = 6;
#endif
    for (i = 0; i < count && !failed; i++) {
        int size;
        int macSz = i % 3 == 0 ? WC_SHA256_DIGEST_SIZE : TRUNCATED_HMAC_SZ;
        int body = (i >= 3 ? 0 : macSz) + (int)sizeof(input) + 1;
        int blocks = (body + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE;
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->ctx = ctx;
        ssl->version = MakeTLSv1_2();
        ssl->options.tls = 1;
        ssl->specs.cipher_type = block;
        ssl->specs.bulk_cipher_algorithm = wolfssl_aes;
        ssl->specs.block_size = AES_BLOCK_SIZE;
        ssl->specs.hash_size = i % 3 == 2 ? TRUNCATED_HMAC_SZ :
            WC_SHA256_DIGEST_SIZE;
        ssl->truncated_hmac = i % 3 != 0;
#ifdef HAVE_ENCRYPT_THEN_MAC
        ssl->options.startedETMWrite = i >= 3;
#endif
        ssl->encrypt.setup = ssl->keys.encryptionOn = 1;
        ssl->encrypt.aes = &aes;
        ssl->hmac = wb_record_hmac;
        wb_mac_status = wb_mac_calls = 0;
        if (wc_AesInit(&aes, NULL, INVALID_DEVID) != 0)
            return 1;
        iv[0] = (byte)i;
        if (wc_AesSetKey(&aes, key, sizeof(key), iv, AES_ENCRYPTION) != 0)
            failed = 1;
        else {
            size = wolfssl_local_BuildMessage(ssl, output, sizeof(output),
                input, sizeof(input), application_data, 0, 0, 0, CUR_ORDER);
            if (size != RECORD_HEADER_SZ + blocks * AES_BLOCK_SIZE +
                    (i >= 3 ? macSz : 0) || wb_mac_calls != 1) {
                printf("truncated HMAC row %d returned %d\n", i, size);
                failed = 1;
            }
        }
        wc_AesFree(&aes);
    }
    XMEMSET(ssl, 0, sizeof(*ssl));
    return failed;
}
#endif

#if defined(WOLFSSL_DTLS13) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_ASYNC_CRYPT)
#define WB_ALERT_EPOCH
/* Exhaust the active write sequence to stop before encryption. A change
 * to an unavailable epoch must fail earlier, during key selection. */
static int wb_alert_epoch(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    int i, failed = 0;
    if (ctx == NULL)
        return 1;
    for (i = 0; i < 4 && !failed; ++i) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int ret;
        if (ssl == NULL) {
            failed = 1;
            break;
        }
        ssl->options.dtls = i != 0;
        ssl->options.tls1_3 = i != 1;
        if (!ssl->options.dtls)
            ssl->version = MakeTLSv1_3();
        else if (!ssl->options.tls1_3)
            ssl->version.minor = DTLSv1_2_MINOR;
        ssl->keys.encryptionOn = ssl->encrypt.setup = 1;
        ssl->keys.sequence_number_hi = ssl->keys.sequence_number_lo =
            WOLFSSL_MAX_32BIT;
        ssl->keys.dtls_sequence_number_hi = WOLFSSL_MAX_16BIT;
        ssl->keys.dtls_sequence_number_lo = WOLFSSL_MAX_32BIT;
        ssl->dtls13EncryptEpoch = &ssl->dtls13Epochs[0];
        ssl->dtls13EncryptEpoch->nextSeqNumber = TLS13_SEQ_MAX;
        ssl->dtls13Epoch = w64From32(0, i == 3 ? 3 : 2);
        ssl->dtls13EncryptEpoch->epochNumber = w64From32(0, 2);
        ret = SendAlert_ex(ssl, alert_warning, user_canceled);
        if (ret != (i == 3 ? WC_NO_ERR_TRACE(BAD_STATE_E) :
                             WC_NO_ERR_TRACE(BUILD_MSG_ERROR)) ||
            ssl->buffers.outputBuffer.length != 0) {
            printf("alert epoch row %d returned %d\n", i, ret);
            failed = 1;
        }
        ssl->options.dtls = 1;
        ssl->options.tls1_3 = 1;
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#if defined(WOLFSSL_DTLS) && defined(HAVE_SECURE_RENEGOTIATION) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
#define WB_RETAIN_FLIGHT
static int wb_retain_flight(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());
    int i, failed = 0;
    if (ctx == NULL)
        return 1;
    for (i = 0; i < 3 && !failed; ++i) {
        SecureRenegotiation scr;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        SecureRenegotiation* saved;
        if (ssl == NULL) {
            failed = 1;
            break;
        }
        XMEMSET(&scr, 0, sizeof(scr));
        saved = ssl->secure_renegotiation;
        ssl->secure_renegotiation = &scr;
        ssl->keys.dtls_epoch = 1;
        scr.tmp_keys.dtls_epoch = (word16)i;
        ssl->options.dtlsHsRetain = 1;
        ssl->options.handShakeDone = 1;
        ssl->options.handShakeState = HANDSHAKE_DONE;
        ssl->buffers.inputBuffer.buffer[0] = 42;
        ssl->buffers.inputBuffer.length = ssl->curSize = 1;
        /* Until the write epoch catches up, retain the prior flight. */
        if (DoProcessAppDataRecord(ssl) != 0 ||
            ssl->options.dtlsHsRetain != (i == 2) ||
            ssl->buffers.clearOutputBuffer.length != 1)
            failed = 1;
        ssl->secure_renegotiation = saved;
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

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

#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_RW_THREADED)
static int wb_no_more_records(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    (void)ssl;
    (void)buf;
    (void)sz;
    (void)ctx;
    return WOLFSSL_CBIO_ERR_WANT_READ;
}

#ifdef WB_SCR_READ
static int wb_reneg_setup(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    WOLFSSL* ssl;
    int failed;

    if (ctx == NULL)
        return 1;
    ctx->useSecureReneg = 1;
    wb_reneg_ssl = ssl = wolfSSL_new(ctx);
    wolfSSL_CTX_free(ctx);
    if (ssl == NULL)
        return 1;
    wb_reneg_calls = 0;
    ssl->secure_renegotiation = NULL;
    failed = SetupClientSecureRenegotiation(ssl) != WOLFSSL_SUCCESS ||
        wb_reneg_calls != 1 || ssl->secure_renegotiation != NULL;
    wb_reneg_ssl = NULL;
    if (SetupClientSecureRenegotiation(ssl) != WOLFSSL_SUCCESS ||
            ssl->secure_renegotiation == NULL ||
            ssl->secure_renegotiation->advertiseOnly)
        failed = 1;
    wolfSSL_free(ssl);
    return failed;
}

/* An alert can leave a secure renegotiation in progress with no pending
 * plaintext. Once close_notify has been sent no more writes are allowed. */
static int wb_scr_read(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    int failed = 0;
    int row;

    if (ctx == NULL)
        return 1;
    for (row = 0; row < 3; row++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        SecureRenegotiation scr;
        SecureRenegotiation* saved;
        byte out = 0;
        int ret;
        int advance = row == 1;

        if (ssl == NULL) {
            failed = 1;
            break;
        }
        saved = ssl->secure_renegotiation;
        XMEMSET(&scr, 0, sizeof(scr));
        scr.enabled = 1;
        ssl->secure_renegotiation = &scr;
        ssl->options.handShakeDone = 1;
        ssl->options.connectState = SECOND_REPLY_DONE;
        ssl->options.handShakeState = row == 0 ? HANDSHAKE_DONE : NULL_STATE;
        ssl->options.sentNotify = row == 2;
        ssl->options.processReply = runProcessingOneMessage;
        ssl->curRL.type = alert;
        ssl->curSize = 2;
        ssl->buffers.inputBuffer.buffer[0] = alert_warning;
        ssl->buffers.inputBuffer.buffer[1] = user_canceled;
        ssl->buffers.inputBuffer.length = 2;
        ssl->CBIORecv = wb_no_more_records;
        ssl->CBIOSend = wb_alert_write;
        wb_scr_calls = 0;
        wb_scr_ssl = ssl;
        ret = ReceiveData(ssl, &out, 1, 0);
        wb_scr_ssl = NULL;
        if (ret != (advance ? WOLFSSL_FATAL_ERROR : WC_NO_ERR_TRACE(WANT_READ))
                || wb_scr_calls != (advance ? 2 : 0) ||
                ssl->error != (advance ? WC_NO_ERR_TRACE(WANT_WRITE) :
                    WC_NO_ERR_TRACE(WANT_READ)) ||
                ssl->buffers.clearOutputBuffer.length != 0) {
            printf("SCR read row %d returned %d, error %d, calls %d\n",
                row, ret, ssl->error, wb_scr_calls);
            failed = 1;
        }
        ssl->secure_renegotiation = saved;
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#if defined(WB_RECORD_MAC) && defined(BUILD_AES) && defined(HAVE_AES_CBC) && \
    !defined(NO_AES_128) && !defined(NO_AES_DECRYPT) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_ASYNC_CRYPT) && !defined(WOLF_CRYPTO_CB_ONLY_AES) && \
    defined(HAVE_SECURE_RENEGOTIATION)
#ifdef HAVE_ENCRYPT_THEN_MAC
#ifdef ATOMIC_USER
static int wb_atomic_calls;
static int wb_atomic_error(WOLFSSL* ssl, byte* out, const byte* in,
    unsigned int sz, int content, int verify, unsigned int* padSz, void* ctx)
{
    (void)ssl;
    (void)out;
    (void)in;
    (void)sz;
    (void)content;
    (void)verify;
    (void)padSz;
    (void)ctx;
    wb_atomic_calls++;
    return WC_NO_ERR_TRACE(DECRYPT_ERROR);
}
#endif

/* Re-enter at the two MAC stages with a completed operation. A record
 * whose MAC was already verified must not be checked twice. Use a failing
 * HMAC callback to detect any extra work and for the unverified controls. */
static int wb_record_mac_resume(void)
{
    static const struct {
        byte stage;
        byte etm;
        byte decrypted;
        int macCalls;
        byte atomicUser;
    } cases[] = {
        { verifyEncryptedMessage, 1, 0, 1, 0 },
        { verifyEncryptedMessage, 1, 1, 0, 0 },
        { verifyMessage,          0, 0, 1, 0 },
        { verifyMessage,          1, 0, 0, 0 },
#ifdef ATOMIC_USER
        /* ETM dispatches to the combined callback. On return from a
         * completed decrypt-and-verify, neither MAC should run again. */
        { verifyEncryptedMessage, 1, 0, 0, 1 },
        { verifyMessage,          0, 0, 0, 1 },
#endif
    };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    int failed = ctx == NULL;
    unsigned i;

    for (i = 0; i < XELEM_CNT(cases) && !failed; i++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int atomicCall = cases[i].atomicUser &&
            cases[i].stage == verifyEncryptedMessage;
        int reject = cases[i].macCalls || atomicCall;
        int ret;

        if (ssl == NULL || GrowInputBuffer(ssl, 48, 0) != 0) {
            wolfSSL_free(ssl);
            failed = 1;
            break;
        }
        ssl->options.handShakeDone = 1;
        ssl->options.handShakeState = HANDSHAKE_DONE;
        ssl->options.processReply = cases[i].stage;
        ssl->options.startedETMRead = cases[i].etm;
        ssl->keys.decryptedCur = cases[i].decrypted;
        ssl->decrypt.setup = ssl->keys.encryptionOn = 1;
        ssl->specs.cipher_type = block;
        ssl->specs.hash_size = WC_SHA256_DIGEST_SIZE;
        ssl->curRL.type = application_data;
        ssl->curSize = 48;
        ssl->buffers.inputBuffer.length = ssl->curSize;
        XMEMSET(ssl->buffers.inputBuffer.buffer, 0, ssl->curSize);
        ssl->CBIOSend = wb_alert_write;
        ssl->CBIORecv = wb_no_more_records;
        ssl->hmac = wb_record_hmac;
#ifdef ATOMIC_USER
        wb_atomic_calls = 0;
        ctx->DecryptVerifyCb = cases[i].atomicUser ? wb_atomic_error : NULL;
        ctx->VerifyDecryptCb = ctx->DecryptVerifyCb;
        if (atomicCall)
            ssl->specs.block_size = AES_BLOCK_SIZE;
        else if (cases[i].atomicUser)
            /* The completed callback counted the MAC as padding. */
            ssl->keys.padSz = ssl->specs.hash_size;
#endif
        wb_mac_status = BAD_STATE_E;
        wb_mac_calls = 0;
        ret = DoProcessReplyEx(ssl, 0);
        wb_mac_status = 0;
        if (wb_mac_calls != cases[i].macCalls ||
#ifdef ATOMIC_USER
                wb_atomic_calls != atomicCall ||
#endif
                ret != (reject ? WC_NO_ERR_TRACE(DECRYPT_ERROR) : 0) ||
                ssl->buffers.clearOutputBuffer.length !=
                    (reject ? 0U : 16U)) {
            printf("MAC resume row %u got %d, calls %d, bytes %u\n",
                i, ret, wb_mac_calls, (unsigned)ssl->buffers.clearOutputBuffer.length);
            failed = 1;
        }
        ssl->decrypt.setup = ssl->keys.encryptionOn = 0;
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

/* Use the same test keys in both directions. Check the receive offset with
 * an implicit IV and with a separate IV block. For DTLS, retransmit with
 * the previous epoch before and after the current write keys change. */
static int wb_cbc_record(void)
{
    WOLFSSL_CTX* tls = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    WOLFSSL_CTX* dtls = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());
    int failed = tls == NULL || dtls == NULL;
    int i;

#ifdef HAVE_ENCRYPT_THEN_MAC
    failed |= wb_record_mac_resume();
#endif
    for (i = 0; i < 4 && !failed; i++) {
        WOLFSSL* ssl = wolfSSL_new(i < 2 ? tls : dtls);
        SecureRenegotiation scr;
        SecureRenegotiation* saved;
        byte record[128];
        byte plaintext = 42;
        int n;

        if (ssl == NULL) {
            failed = 1;
            break;
        }
        ssl->options.handShakeDone = 1;
        ssl->options.handShakeState = HANDSHAKE_DONE;
        ssl->options.tls = 1;
        ssl->options.tls1_1 = i != 0;
        ssl->specs.cipher_type = block;
        ssl->specs.bulk_cipher_algorithm = wolfssl_aes;
        ssl->specs.key_size = AES_BLOCK_SIZE;
        ssl->specs.block_size = AES_BLOCK_SIZE;
        ssl->specs.iv_size = AES_BLOCK_SIZE;
        ssl->specs.hash_size = WC_SHA256_DIGEST_SIZE;
        ssl->hmac = wb_record_hmac;
        wb_mac_status = wb_mac_calls = 0;
        if (SetKeysSide(ssl, ENCRYPT_AND_DECRYPT_SIDE) != 0) {
            wolfSSL_free(ssl);
            failed = 1;
            break;
        }
        ssl->keys.encryptionOn = 1;
        saved = ssl->secure_renegotiation;
        if (i >= 2) {
            XMEMSET(&scr, 0, sizeof(scr));
            ssl->secure_renegotiation = &scr;
            scr.tmp_keys.dtls_epoch = i == 2 ? 3 : 2;
            ssl->keys.dtls_epoch = 2;
            ssl->keys.dtls_sequence_number_lo = 23;
            ssl->keys.dtls_prev_sequence_number_lo = 7;
        }
        n = wolfssl_local_BuildMessage(ssl, record, sizeof(record), &plaintext,
            1, application_data, 0, 0, 0, i < 2 ? CUR_ORDER : PREV_ORDER);
        if (n <= RECORD_HEADER_SZ || wb_mac_calls != 1)
            failed = 1;
        else if (i >= 2) {
            /* Until the write epoch catches up, PREV_ORDER is CUR_ORDER. */
            if (ssl->keys.dtls_epoch != 2 ||
                    ssl->keys.dtls_sequence_number_lo != (i == 2 ? 24U : 23U) ||
                    ssl->keys.dtls_prev_sequence_number_lo != (i == 2 ? 7U : 8U))
                failed = 1;
        }
        else {
            bufferStatic* in = &ssl->buffers.inputBuffer;
            word32 len = (word32)n - RECORD_HEADER_SZ;
            ssl->curRL.type = application_data;
            ssl->curSize = (word16)len;
            ssl->options.processReply = decryptMessage;
            if (GrowInputBuffer(ssl, (int)len, 0) != 0)
                failed = 1;
            else {
                XMEMCPY(in->buffer, record + RECORD_HEADER_SZ, len);
                in->length = len;
                n = DoProcessReplyEx(ssl, 0);
                if (n != 0 || wb_mac_calls != 2 ||
                        ssl->buffers.clearOutputBuffer.length != 1 ||
                        ssl->buffers.clearOutputBuffer.buffer[0] != plaintext)
                    failed = 1;
            }
        }
        if (failed)
            printf("CBC record row %d returned %d, MAC calls %d\n",
                i, n, wb_mac_calls);
        ssl->secure_renegotiation = saved;
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(dtls);
    wolfSSL_CTX_free(tls);
    return failed;
}
#else
static int wb_cbc_record(void) { return 0; }
#endif

#ifdef WB_HANDSHAKE_RESULT
static int wb_size_cache(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    int failed;
    int size;

    wolfSSL_CTX_free(ctx);
    if (ssl == NULL)
        return 1;
    ssl->specs.cipher_type = aead;
    ssl->options.tls1_3 = 1;
    ssl->specs.aead_mac_size = 16;
    wb_size_calls = 0;
    wb_sizing_ssl = ssl;
    size = wolfssl_local_GetRecordSize(ssl, 32, 1);
    wb_sizing_ssl = NULL;
    failed = size != 32 || wb_size_calls != 1 || ssl->recordSzOverhead != 0;
    size = wolfssl_local_GetRecordSize(ssl, 32, 1);
    if (size != 32 + RECORD_HEADER_SZ + 1 + 16 ||
            ssl->recordSzOverhead != (word32)(size - 32))
        failed = 1;
    wolfSSL_free(ssl);
    return failed;
}

static int wb_reply_position(void)
{
    enum { TLS_RETRY, TLS_RETAIN, TLS_READ, TLS_KDF, DTLS_RETRY, DTLS_GROWN,
           DTLS_OK, DTLS_ERROR, DTLS_OCSP, DTLS_PENDING };
    static const struct {
        byte mode;
        int handler;
        int expected;
        byte state;
    } cases[] = {
        { TLS_RETRY, WANT_WRITE, WANT_WRITE, runProcessingOneMessage },
        { TLS_RETAIN, WANT_WRITE, WANT_WRITE, runProcessingOneMessage },
        { TLS_READ, WANT_READ, WANT_READ, doProcessInit },
        { DTLS_RETRY, WANT_WRITE, WANT_READ, doProcessInit },
        { DTLS_GROWN, WANT_WRITE, WANT_READ, doProcessInit },
        { DTLS_OK, 0, WANT_READ, doProcessInit },
        { DTLS_ERROR, MEMORY_E, MEMORY_E, runProcessingOneMessage },
        { DTLS_PENDING, WC_PENDING_E, WC_PENDING_E, runProcessingOneMessage },
        { TLS_KDF, WANT_WRITE, WANT_WRITE, doProcessInit },
    #ifdef WOLFSSL_NONBLOCK_OCSP
        { DTLS_OCSP, OCSP_WANT_READ, OCSP_WANT_READ, doProcessInit },
    #endif
    };
    WOLFSSL_CTX* tls = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    WOLFSSL_CTX* dtls = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    int failed = tls == NULL || dtls == NULL;
    unsigned i;

    for (i = 0; i < XELEM_CNT(cases) && !failed; i++) {
        int datagram = cases[i].mode >= DTLS_RETRY;
        int grown = cases[i].mode == DTLS_GROWN || cases[i].mode == DTLS_OK;
        WOLFSSL* ssl = wolfSSL_new(datagram ? dtls : tls);
        word16 len = datagram ? DTLS_HANDSHAKE_HEADER_SZ :
            2 * HANDSHAKE_HEADER_SZ;
        int ret;

        if (ssl == NULL || (grown && GrowInputBuffer(ssl, 32, 0) != 0)) {
            wolfSSL_free(ssl);
            failed = 1;
            break;
        }
        ssl->CBIORecv = wb_no_more_records;
        ssl->CBIOSend = wb_alert_write;
        ssl->options.processReply = runProcessingOneMessage;
        ssl->curSize = len;
        ssl->curRL.type = handshake;
        /* TLS has another message in this record. DTLS has one byte of
         * the next record, so only a completed record may be compacted. */
        ssl->buffers.inputBuffer.length = len + datagram;
        XMEMSET(ssl->buffers.inputBuffer.buffer, 0, len + datagram);
        /* A pending handshake resets the datagram timer. In the TLS
         * case a suspended key derivation owns the completed record. */
        ssl->dtls_timeout_init = 2;
        ssl->dtls_timeout = 8;
        if (cases[i].mode == TLS_KDF)
            ssl->kdfMsgStep = TLS13_MSG_KDF_SH_ENTERED;
        wb_reply_ssl = ssl;
        wb_reply_reset = cases[i].mode != TLS_RETAIN;
        wb_reply_result = WC_NO_ERR_TRACE(cases[i].handler);
        ret = DoProcessReplyEx(ssl, 0);
        wb_reply_ssl = NULL;
        if (ret != WC_NO_ERR_TRACE(cases[i].expected) ||
                (cases[i].mode == DTLS_PENDING && ssl->dtls_timeout != 2) ||
                (!datagram && ssl->buffers.inputBuffer.idx !=
                    HANDSHAKE_HEADER_SZ) ||
                ssl->options.processReply != cases[i].state) {
            printf("reply position row %u got %d at %u, state %d\n", i, ret,
                (unsigned)ssl->buffers.inputBuffer.idx,
                ssl->options.processReply);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(dtls);
    wolfSSL_CTX_free(tls);
    return failed;
}
#endif

#if defined(WOLFSSL_EARLY_DATA) && !defined(NO_WOLFSSL_SERVER)
/* Even if a rejected early-data indication remains set, the discard
 * window ends at Finished. A record shorter than the tag fails the
 * ciphertext length check before any cipher operation. */
static int wb_early_data_window(WOLFSSL_CTX* ctx)
{
    int done;

    for (done = 0; done < 2; done++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int failed;
        int ret;

        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_alert_write;
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->options.processReply = decryptMessage;
        ssl->options.clientState = done ? CLIENT_FINISHED_COMPLETE :
            CLIENT_HELLO_COMPLETE;
        ssl->options.tls1_3 = 1;
        ssl->earlyData = expecting_early_data;
        ssl->options.maxEarlyDataSz = 1;
        ssl->keys.encryptionOn = ssl->decrypt.setup = 1;
        ssl->specs.cipher_type = aead;
        ssl->specs.aead_mac_size = 16;
        ssl->keys.peer_sequence_number_lo = 1;
        ssl->curRL.type = application_data;
        ssl->curSize = 1;
        ssl->buffers.inputBuffer.length = 1;
        ret = DoProcessReplyEx(ssl, 0);
        failed = ret != (done ? WC_NO_ERR_TRACE(SANITY_CIPHER_E) : 0) ||
            ssl->earlyDataSz != (word32)!done ||
            ssl->buffers.inputBuffer.idx != (word32)!done ||
            ssl->keys.peer_sequence_number_lo != (word32)done;
        wolfSSL_free(ssl);
        if (failed) {
            printf("early data window %d returned %d\n", done, ret);
            return 1;
        }
    }
    return 0;
}
#endif

#if defined(WOLFSSL_EARLY_DATA) && defined(WOLFSSL_EARLY_DATA_GROUP) && \
    defined(BUILD_AESGCM) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
/* A zero-length early write must leave the grouped ClientHello queued.
 * A retry with a credited byte instead flushes the queue exactly once. */
static int wb_grouped_write(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    struct wb_transport io = { 0, 0 };
    byte msg = 'T';
    int failed;

    if (ssl == NULL)
        return 1;
    ssl->CBIOSend = wb_send_retry;
    ssl->IOCB_WriteCtx = &io;
    ssl->specs.bulk_cipher_algorithm = wolfssl_aes_gcm;
    ssl->earlyData = expecting_early_data;
    ssl->buffers.outputBuffer.buffer[0] = msg;
    ssl->buffers.outputBuffer.length = 1;
    failed = SendData(ssl, &msg, 0) != 0 || io.calls != 0 ||
        ssl->buffers.outputBuffer.length != 1;
    ssl->buffers.plainSz = 1;
    if (SendData(ssl, &msg, 1) != 1 || io.calls != 1 ||
            ssl->buffers.outputBuffer.length != 0 || ssl->buffers.plainSz != 0)
        failed = 1;
    wolfSSL_free(ssl);
    if (failed)
        puts("grouped early write credit failed");
    return failed;
}
#endif

/* A following partial header must stay buffered. An empty application
 * record allows the loop to continue, while a nonempty one returns its
 * plaintext first. Exercise both inline and grown receive buffers. */
static int wb_stream_tail(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    int failed = 0;
    int i;

    if (ctx == NULL)
        return 1;
#if defined(WOLFSSL_EARLY_DATA) && !defined(NO_WOLFSSL_SERVER)
    failed |= wb_early_data_window(ctx);
#endif
#if defined(WOLFSSL_EARLY_DATA) && defined(WOLFSSL_EARLY_DATA_GROUP) && \
    defined(BUILD_AESGCM) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    failed |= wb_grouped_write(ctx);
#endif
    for (i = 0; i < 4; i++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        unsigned int content = i & 1;
        bufferStatic* in;
        int ret;

        if (ssl == NULL || (i >= 2 && GrowInputBuffer(ssl, 32, 0) != 0)) {
            wolfSSL_free(ssl);
            failed = 1;
            break;
        }
        in = &ssl->buffers.inputBuffer;
        ssl->CBIORecv = wb_no_more_records;
        ssl->options.handShakeDone = 1;
        ssl->options.handShakeState = HANDSHAKE_DONE;
        ssl->options.processReply = runProcessingOneMessage;
        ssl->curRL.type = application_data;
        ssl->curSize = (word16)content;
        in->buffer[0] = 42;
        in->buffer[content] = handshake;
        in->length = content + 1;
        ret = DoProcessReplyEx(ssl, 0);
        if (ret != (content ? 0 : WC_NO_ERR_TRACE(WANT_READ)) ||
                ssl->buffers.clearOutputBuffer.length != content ||
                (content && ssl->buffers.clearOutputBuffer.buffer[0] != 42) ||
                in->length != in->idx + 1 || in->buffer[in->idx] != handshake) {
            printf("stream tail row %d returned %d, input %u/%u\n", i, ret,
                (unsigned)in->idx, (unsigned)in->length);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}

/* Resume with a complete plaintext span. DTLS 1.2 applies the plaintext
 * limit before dispatch and has no ACK handler. DTLS 1.3 checks ACK lengths
 * in the handler. A zero-byte peek drains a pending ACK without reading. */
static int wb_record_dispatch(void)
{
    enum { NORMAL, MORE, PENDING, SCTP_PARTIAL };
    static const struct {
        byte version, mode;
        int peekSz;
        word32 length;
        int expected;
    } cases[] = {
        { DTLSv1_2_MINOR, NORMAL, -1, MAX_PLAINTEXT_SZ + 1,
          WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { DTLSv1_2_MINOR, NORMAL, -1, MAX_PLAINTEXT_SZ,
          WC_NO_ERR_TRACE(UNKNOWN_RECORD_TYPE) },
        { DTLSv1_3_MINOR, NORMAL, -1, MAX_PLAINTEXT_SZ + 1,
          WC_NO_ERR_TRACE(PARSE_ERROR) },
        { DTLSv1_3_MINOR, NORMAL, -1, 1, WC_NO_ERR_TRACE(BUFFER_ERROR) },
        { DTLSv1_3_MINOR, NORMAL, 0, 2, 0 },
        { DTLSv1_3_MINOR, NORMAL, 1, 2, WC_NO_ERR_TRACE(WANT_READ) },
        /* A partial header follows the ACK in the same receive buffer. */
        { DTLSv1_3_MINOR, MORE, -1, 2, WC_NO_ERR_TRACE(WANT_READ) },
        { DTLSv1_3_MINOR, PENDING, 0, 2, WC_NO_ERR_TRACE(WANT_READ) },
#ifdef WOLFSSL_SCTP
        { DTLSv1_3_MINOR, SCTP_PARTIAL, -1, 2, WC_NO_ERR_TRACE(WANT_READ) },
#endif
    };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
    int failed = 0;
    size_t i;
    if (ctx == NULL)
        return 1;
    for (i = 0; i < XELEM_CNT(cases); ++i) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        word32 available = cases[i].length + (cases[i].mode != NORMAL);
        byte out = 0;
        int ret;
        if (ssl == NULL || GrowInputBuffer(ssl, (int)available, 0)) {
            wolfSSL_free(ssl);
            failed = 1;
            break;
        }
        ssl->CBIOSend = wb_alert_write;
        ssl->CBIORecv = wb_no_more_records;
        ssl->version.minor = cases[i].version;
        ssl->options.tls1_3 = cases[i].version == DTLSv1_3_MINOR;
        ssl->options.handShakeDone = 1;
        ssl->options.connectState = FINISHED_DONE;
        ssl->options.serverState = SERVER_FINISHED_COMPLETE;
        ssl->options.handShakeState = HANDSHAKE_DONE;
        ssl->options.processReply = runProcessingOneMessage;
        ssl->curRL.type = ack;
        ssl->curSize = (word16)cases[i].length;
        ssl->buffers.inputBuffer.length = available;
        if (cases[i].mode == PENDING) {
            /* The write side is closed while waiting for the peer flight. */
            ssl->options.sentNotify = 1;
            ssl->options.handShakeState = NULL_STATE;
        }
#ifdef WOLFSSL_SCTP
        if (cases[i].mode == SCTP_PARTIAL &&
                wolfSSL_dtls_set_sctp(ssl) != WOLFSSL_SUCCESS)
            failed = 1;
#endif
        XMEMSET(ssl->buffers.inputBuffer.buffer, 0, available);
        if (cases[i].length > OPAQUE16_LEN)
            ssl->buffers.inputBuffer.buffer[1] = 1;
        ret = cases[i].peekSz >= 0 ?
            ReceiveData(ssl, &out, (size_t)cases[i].peekSz, 1) :
            DoProcessReplyEx(ssl, 0);
        if (ret != cases[i].expected) {
            printf("record dispatch row %u returned %d, error %d\n",
                   (unsigned)i, ret, ssl->error);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_NO_TLS12) && WOLFSSL_ALERT_COUNT_MAX > 1
static int wb_alert_limits(WOLFSSL_CTX* ctx)
{
    static const struct {
        byte size, available, level, code;
    } cases[] = {
        {1, 2, alert_warning, close_notify},
        {2, 1, alert_warning, close_notify},
        {2, 2, alert_warning, close_notify},
        {2, 2, alert_fatal,   close_notify},
        {2, 2, alert_warning, user_canceled}
    };
    size_t i;
    for (i = 0; i < XELEM_CNT(cases); ++i) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        byte msg[ALERT_SIZE];
        word32 idx = 0;
        int code = 0, ret;
        int complete = cases[i].size == ALERT_SIZE &&
                       cases[i].available == ALERT_SIZE;
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_alert_write;
        ssl->version = MakeTLSv1_2();
        ssl->options.tls1_3 = 0;
        ssl->options.alertCount = WOLFSSL_ALERT_COUNT_MAX - 1;
        ssl->curSize = cases[i].size;
        ssl->buffers.inputBuffer.length = cases[i].available;
        msg[0] = cases[i].level;
        msg[1] = cases[i].code;
        ret = DoAlert(ssl, msg, &idx, &code);
        wolfSSL_free(ssl);
        if (ret != (complete ? WC_NO_ERR_TRACE(ALERT_COUNT_E) :
                WC_NO_ERR_TRACE(BUFFER_E)) || idx != (complete ? ALERT_SIZE : 0)
                || (complete && code != cases[i].code))
            return 1;
    }
    return 0;
}
#endif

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
        {alert_warning, alert_warning, 0,
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE), 0, 2},
        {alert_warning, alert_warning, 1,
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE), 1, 1},
        {alert_warning, alert_fatal,   1,
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE), 0, 1},
        {alert_fatal,   alert_warning, 1,
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE), 0, 2},
        {alert_fatal,   alert_warning, 1,
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL), 1, 1},
        {alert_fatal,   alert_fatal,   1,
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL), 1, 1}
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
        failed = 1;
        goto done;
    }
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL) {
        printf("internal record white-box: CTX_new failed\n");
        failed = 1;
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
    if (wb_received_alerts(ssl) || wb_alert_dispatch(ssl)) {
        puts("received alert history or closure state failed");
        failed = 1;
    }
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_pending_alerts())
        failed = 1;
#endif
#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_RW_THREADED)
    if (wb_update_response(ssl)) {
        puts("application record after key update failed");
        failed = 1;
    }
#endif
#ifdef WOLFSSL_DTLS13
    if (wb_epoch_headers(ssl)) {
        puts("DTLS epoch selection failed");
        failed = 1;
    }
#endif
#if defined(WB_RECORD_MAC) && defined(WOLFSSL_DTLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_CERTS)
    if (wb_flight_pool())
        failed = 1;
#endif
#ifdef WB_RECORD_PROVIDER
    if (wb_record_processing(ctx, ssl)) {
        puts("record provider or software fallback failed");
        failed = 1;
    }
#endif
#ifdef WB_RECORD_UNAVAILABLE
    if (wb_record_unavailable(ctx, ssl)) {
        puts("unsupported record cipher failed");
        failed = 1;
    }
#endif
#ifdef WB_TRUNCATED_RECORD
    if (wb_truncated_record(ctx, ssl))
        failed = 1;
#endif
#ifdef WB_ALERT_EPOCH
    if (wb_alert_epoch())
        failed = 1;
#endif
#ifdef WB_RETAIN_FLIGHT
    if (wb_retain_flight()) {
        puts("DTLS retained handshake state failed");
        failed = 1;
    }
#endif
    if (wb_closed_write(ctx, ssl)) {
        puts("write after alert failed");
        failed = 1;
    }
#if !defined(NO_WOLFSSL_CLIENT) && defined(WOLFSSL_DTLS13) &&     !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_RW_THREADED)
    failed |= wb_record_dispatch();
    failed |= wb_stream_tail();
    failed |= wb_cbc_record();
#ifdef WB_SCR_READ
    failed |= wb_scr_read();
    failed |= wb_reneg_setup();
#endif
#ifdef WB_HANDSHAKE_RESULT
    failed |= wb_reply_position();
    failed |= wb_size_cache();
#endif
#endif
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
    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
    ssl->options.dtls = 1;
    ssl->version.major = DTLS_MAJOR;
    ssl->version.minor = DTLSv1_2_MINOR;
#ifdef WOLFSSL_DTLS_CID
    /* With an empty transmit CID the length stays at its original offset. */
    {
        CIDInfo info = { 0 };
        byte hdr[DTLS_RECORD_HEADER_SZ + 1] = { 0 };
        ConnectionID* tx = (ConnectionID*)XMALLOC(sizeof(*tx) + 1, NULL,
                                                DYNAMIC_TYPE_TMP_BUFFER);
        ssl->dtlsCidInfo = &info;
        AddRecordHeader(hdr, 7, dtls12_cid, ssl, CUR_ORDER);
        if (hdr[DTLS12_CID_OFFSET] != 0 || hdr[DTLS12_CID_OFFSET + 1] != 7)
            failed = 1;
        if (tx == NULL)
            failed = 1;
        else {
            tx->length = 1;
            tx->id[0] = 9;
            info.tx = tx;
            AddRecordHeader(hdr, 7, dtls12_cid, ssl, CUR_ORDER);
            if (hdr[DTLS12_CID_OFFSET] != 9 ||
                    hdr[DTLS12_CID_OFFSET + 1] != 0 ||
                    hdr[DTLS12_CID_OFFSET + 2] != 7)
                failed = 1;
            XFREE(tx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
        ssl->dtlsCidInfo = NULL;
    }
#endif
#ifndef NO_WOLFSSL_SERVER
    /* Only a plaintext header error is ignored on a stateless server. */
    ssl->options.side = WOLFSSL_SERVER_END;
    ssl->keys.curEpoch = 1;
    ssl->decrypt.setup = 1;
    if (!DtlsShouldDropHandshake(ssl, WC_NO_ERR_TRACE(PARSE_ERROR)))
        failed = 1;
    ssl->keys.encryptionOn = 1;
    if (DtlsShouldDropHandshake(ssl, WC_NO_ERR_TRACE(PARSE_ERROR)))
        failed = 1;
#endif
    /* An initial alert may carry the peer's DTLS record version. Once the
     * session is established a plaintext alert from an old epoch is dropped;
     * a protected record is compared with the negotiated version instead. */
    {
        static const struct {
            byte type, major, minor, finishedHs, epoch, localEpoch;
            int expected;
        } rows[] = {
            { alert, DTLS_MAJOR, DTLS_MINOR, 0, 0, 0, 0 },
            { alert, DTLS_MAJOR, DTLS_MINOR, 1, 0, 0,
              WC_NO_ERR_TRACE(VERSION_ERROR) },
            { alert, DTLS_MAJOR, DTLS_MINOR, 1, 0, 1,
              WC_NO_ERR_TRACE(SEQUENCE_ERROR) },
            { alert, DTLS_MAJOR, DTLSv1_2_MINOR, 1, 0, 1,
              WC_NO_ERR_TRACE(SEQUENCE_ERROR) },
            { alert, DTLS_MAJOR, DTLSv1_2_MINOR, 1, 1, 1, 0 },
            { alert, DTLS_MAJOR, DTLS_MINOR, 1, 1, 1,
              WC_NO_ERR_TRACE(VERSION_ERROR) },
            { alert, SSLv3_MAJOR, DTLS_MINOR, 0, 0, 0,
              WC_NO_ERR_TRACE(VERSION_ERROR) },
            { handshake, DTLS_MAJOR, DTLS_MINOR, 0, 0, 0, 0 },
            { application_data, DTLS_MAJOR, DTLSv1_2_MINOR, 1, 0, 1,
              WC_NO_ERR_TRACE(SEQUENCE_ERROR) }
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
            if (wb_record(&row, ssl) != rows[i].expected) {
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
#ifdef WOLFSSL_DTLS
    if (wb_receive_timeout(ctx, ssl) || wb_dtls_versions(ctx, ssl)) {
        puts("DTLS timeout or record header failed");
        failed = 1;
    }
#endif
    if (wb_transport_retry(ctx, ssl)) {
        puts("internal record white-box: unexpected transport retry result");
        failed = 1;
    }
    if (wb_partial_read(ctx, ssl) || wb_record_limits(ctx, ssl)) {
        puts("record buffer or cipher length check failed");
        failed = 1;
    }
#ifndef WOLFSSL_NO_TLS12
#if !defined(NO_WOLFSSL_CLIENT) && WOLFSSL_ALERT_COUNT_MAX > 1
    if (wb_alert_limits(ctx)) {
        puts("alert size or count check failed");
        failed = 1;
    }
#endif
    if (wb_iv_ownership(ssl) || wb_handshake_limits(ctx, ssl)) {
        puts("handshake record limits failed");
        failed = 1;
    }
#endif
#ifdef WB_REUSE_INPUT
    if (wb_reuse_input()) {
        puts("reused input buffer check failed");
        failed = 1;
    }
#endif
#ifdef WB_RECORD_MAC
    if (wb_record_mac(ctx, ssl)) {
        puts("record MAC callback or padding check failed");
        failed = 1;
    }
#endif
    if (wb_input_buffer(ctx, ssl)) {
        puts("internal record white-box: unexpected input buffer result");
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
