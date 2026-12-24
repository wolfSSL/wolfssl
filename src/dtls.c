/* dtls.c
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

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

/*
 * WOLFSSL_DTLS_NO_HVR_ON_RESUME
 * WOLFSSL_DTLS13_NO_HRR_ON_RESUME
 *     If defined, a DTLS server will not do a cookie exchange on successful
 *     client resumption: the resumption will be faster (one RTT less) and
 *     will consume less bandwidth (one ClientHello and one
 *     HelloVerifyRequest/HelloRetryRequest less). On the other hand, if a valid
 *     SessionID/ticket/psk is collected, forged clientHello messages will
 *     consume resources on the server. For DTLS 1.3, using this option also
 *     allows for the server to process Early Data/0-RTT Data. Without this, the
 *     Early Data would be dropped since the server doesn't enter stateful
 *     processing until receiving a verified ClientHello with the cookie.
 *     Skipping the cookie exchange means that the address of the peer is not
 *     verified. A captured ClientHello can be replayed from any address. The
 *     server then keeps state for it and sends its flight to that address
 *     until the handshake times out. See RFC 9147 Section 5.1. For DTLS 1.3
 *     the PSK binder is only checked once stateful. A ClientHello with a
 *     known identity and a bad binder is a fatal error for the WOLFSSL object.
 *
 *     To allow DTLS 1.3 resumption without the cookie exchange:
 *     - Compile wolfSSL with WOLFSSL_DTLS13_NO_HRR_ON_RESUME defined
 *     - Call wolfSSL_dtls13_no_hrr_on_resume(ssl, 1) on the WOLFSSL object to
 *       disable the cookie exchange on resumption
 *     - Continue like with a normal connection
 * WOLFSSL_DTLS_CH_FRAG
 *     DTLS 1.3 ClientHello fragmentation. Server: reassemble a fragmented
 *     ClientHello, before its cookie is verified too (RFC 9147 Section 5.5: a
 *     receiver must buffer or process a fragment). Unverified fragments are
 *     held in a pool per WOLFSSL_CTX, keyed on the remote address and bounded
 *     by WOLFSSL_DTLS_RX_UNVERIFIED_MAX_BYTES, or the budget
 *     wolfSSL_CTX_dtls13_set_ch_pool_max_bytes() sets at runtime, so any
 *     stateless server of the context can complete them. A server turns
 *     stateful as soon as the bytes held from the start of a ClientHello
 *     carry a cookie that verifies. A server without the peer's address
 *     holds nothing before that: it checks the cookie on a first fragment as
 *     it arrives. On by default: wolfSSL_dtls13_allow_ch_frag() turns the
 *     holding off for a server.
 *     Client: send an empty key share when the first ClientHello would not fit
 *     one datagram, at the cost of a HelloRetryRequest round trip.
 *     wolfSSL_dtls13_allow_send_ch1_fragmented() sends it fragmented instead.
 *     With the cookie exchange disabled the server is stateful from the first
 *     datagram and reassembles any ClientHello.
 * WOLFSSL_COOKIE_MAX_AGE
 *     Both cookies, the DTLS 1.2 HelloVerifyRequest one and the DTLS 1.3
 *     HelloRetryRequest one, carry their issue time under the MAC and stop
 *     verifying this many seconds later (RFC 9147 Section 5.1), so a captured
 *     cookie cannot be replayed once the interval has passed. A stale cookie
 *     is treated as a bad one: a new HelloVerifyRequest in DTLS 1.2, an
 *     illegal_parameter alert in DTLS 1.3. Default 60; 0 disables the age
 *     check. Without a clock (NO_ASN_TIME) the time sent is 0 and the age is
 *     not checked. With SHA-256 the DTLS 1.2 cookie stays 32 bytes, the time
 *     and a truncated HMAC, since clients accept no more than
 *     WOLFSSL_COOKIE_LEN.
 *     The time is real time, wc_Time(), so servers that share a cookie
 *     secret can check each other's cookies. Their clocks must agree: a
 *     cookie from a clock that is more than WOLFSSL_COOKIE_MAX_SKEW ahead is
 *     rejected as from the future, one from a clock that is behind expires
 *     that much sooner. A NO_ASN build has no wc_Time() and uses
 *     LowResTimer().
 * WOLFSSL_COOKIE_MAX_SKEW
 *     Seconds the issue time of a cookie may be ahead of the clock of the
 *     server that checks it: servers that share a cookie secret do not have
 *     equal clocks. Such a cookie verifies that much longer. Not added to
 *     WOLFSSL_COOKIE_MAX_AGE: raise that for a clock that is behind.
 *     Default 5; 0 allows none. Not used when WOLFSSL_COOKIE_MAX_AGE is 0.
 * WOLFSSL_DTLS_RX_MAX_BYTES
 *     Bound on the bytes the receive list of one WOLFSSL retains for
 *     out-of-order and fragmented handshake messages, DTLS 1.2 and 1.3,
 *     metadata included. A byte bound rather than a message count because
 *     MAX_HANDSHAKE_SZ varies a lot between builds, by an order of magnitude
 *     with post-quantum certificates, while a flight has at most one message
 *     that large. The default is one such message plus 16 KiB for the rest.
 *     A message has at most WOLFSSL_DTLS_FRAG_POOL_SZ disjoint fragment
 *     ranges, since every store walks them: a fragment past that is dropped
 *     without an ACK. Past the byte bound a plaintext fragment evicts the
 *     plaintext messages that least recently gained bytes, never the one the
 *     handshake waits for, and is dropped without an ACK if it still does
 *     not fit; an authenticated record past the byte bound evicts nothing
 *     and ends the connection. With WOLFSSL_DTLS_CH_FRAG the bound must have
 *     room for a message of MAX_HANDSHAKE_SZ bytes in
 *     WOLFSSL_DTLS_FRAG_POOL_SZ ranges, the most the ClientHello pool hands
 *     a server: a smaller one does not compile.
 *     A fragment that contradicts the message held, with another type,
 *     another length or other bytes where they overlap, ends the connection
 *     from an authenticated record. From a plaintext one the newest wins: it
 *     replaces a message of another type or length, and its bytes go over
 *     the ones held.
 */

#ifndef WOLFCRYPT_ONLY

#include <wolfssl/error-ssl.h>
#include <wolfssl/internal.h>
#include <wolfssl/ssl.h>
#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#define ERROR_OUT(err, eLabel) { ret = (err); goto eLabel; }

#ifdef WOLFSSL_DTLS

void DtlsResetState(WOLFSSL* ssl)
{
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID) && \
    defined(WOLFSSL_RW_THREADED)
    int locked;
#endif

    /* Reset the state so that we can statelessly await the
     * ClientHello that contains the cookie. Don't gate on IsAtLeastTLSv1_3
     * to handle the edge case when the peer wants a lower version. */

    /* Reset DTLS window */
#ifdef WOLFSSL_DTLS13
    w64Zero(&ssl->dtls13Epochs[0].nextSeqNumber);
    w64Zero(&ssl->dtls13Epochs[0].nextPeerSeqNumber);
    XMEMSET(ssl->dtls13Epochs[0].window, 0,
        sizeof(ssl->dtls13Epochs[0].window));
    Dtls13FreeFsmResources(ssl);
#endif
    ssl->keys.dtls_expected_peer_handshake_number = 0;
    ssl->keys.dtls_handshake_number = 0;
    ssl->keys.dtls_sequence_number_hi = 0;
    ssl->keys.dtls_sequence_number_lo = 0;

    /* Forget any alert this object sent for the ClientHello being abandoned.
     * DoClientHello() can send a fatal alert on the stateless path and then
     * swallow the error (DtlsIgnoreError) so the object stays up waiting for
     * the next ClientHello. A leftover alert_fatal in the history makes the
     * "already sent a more specific fatal alert" guards suppress every later
     * alert on this object, so a single malformed ClientHello from a spoofed
     * address would mute alerts for every peer that follows. */
    ssl->alert_history.last_tx.code  = -1;
    ssl->alert_history.last_tx.level = -1;

    /* Reset states */
    ssl->options.serverState = NULL_STATE;
    ssl->options.clientState = NULL_STATE;
    ssl->options.connectState = CONNECT_BEGIN;
    ssl->options.acceptState = ACCEPT_BEGIN;
    ssl->options.handShakeState = NULL_STATE;
    ssl->options.seenUnifiedHdr = 0;
    ssl->msgsReceived.got_client_hello = 0;
    ssl->keys.dtls_handshake_number = 0;
    ssl->keys.dtls_expected_peer_handshake_number = 0;
    XMEMSET(ssl->keys.peerSeq, 0, sizeof(ssl->keys.peerSeq));
    ssl->options.tls = 0;
    ssl->options.tls1_1 = 0;
    ssl->options.tls1_3 = 0;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID)
#ifdef WOLFSSL_RW_THREADED
    /* wolfSSL_dtls_set_pending_peer() may run on another thread, so take the
     * lock the record layer uses for these two fields before dropping what
     * that call left behind. Callers must not already hold peerLock:
     * re-acquiring a write lock is undefined and deadlocks rather than fails,
     * so the only failure this can report is a broken or uninitialised lock.
     * Clear the fields anyway in that case, since resetting the state is the
     * whole point of this call and leaving a pending peer behind is worse than
     * the race. dtlsProcessPendingPeer() and ProcessReplyEx() do the same. */
    locked = (wc_LockRwLock_Wr(&ssl->buffers.dtlsCtx.peerLock) == 0);
#endif
    ssl->buffers.dtlsCtx.processingPendingRecord = 0;
    /* Clear the pending peer in case user set */
    XFREE(ssl->buffers.dtlsCtx.pendingPeer.sa, ssl->heap,
          DYNAMIC_TYPE_SOCKADDR);
    ssl->buffers.dtlsCtx.pendingPeer.sa = NULL;
    ssl->buffers.dtlsCtx.pendingPeer.sz = 0;
    ssl->buffers.dtlsCtx.pendingPeer.bufSz = 0;
#ifdef WOLFSSL_RW_THREADED
    if (locked)
        (void)wc_UnLockRwLock(&ssl->buffers.dtlsCtx.peerLock);
#endif
#endif
}

int DtlsIgnoreError(int err)
{
    /* Whitelist of errors not to ignore */
    switch (err) {
    case WC_NO_ERR_TRACE(MEMORY_E):
    case WC_NO_ERR_TRACE(MEMORY_ERROR):
    case WC_NO_ERR_TRACE(ASYNC_INIT_E):
    case WC_NO_ERR_TRACE(ASYNC_OP_E):
    case WC_NO_ERR_TRACE(SOCKET_ERROR_E):
    case WC_NO_ERR_TRACE(WANT_READ):
    case WC_NO_ERR_TRACE(WANT_WRITE):
    case WC_NO_ERR_TRACE(COOKIE_ERROR):
        return 0;
    default:
        return 1;
    }
}

void DtlsSetSeqNumForReply(WOLFSSL* ssl)
{
    /* We cover both DTLS 1.2 and 1.3 cases because we may be negotiating
     * protocols. */
    /* We should continue with the same sequence number as the
     * Client Hello. */
    ssl->keys.dtls_sequence_number_hi = ssl->keys.curSeq_hi;
    ssl->keys.dtls_sequence_number_lo = ssl->keys.curSeq_lo;
#ifdef WOLFSSL_DTLS13
    if (ssl->dtls13EncryptEpoch != NULL) {
        ssl->dtls13EncryptEpoch->nextSeqNumber =
                w64From32(ssl->keys.curSeq_hi, ssl->keys.curSeq_lo);
    }
#endif
    /* We should continue with the same handshake number as the
     * Client Hello. */
    ssl->keys.dtls_handshake_number =
            ssl->keys.dtls_peer_handshake_number;
}

#if !defined(NO_WOLFSSL_SERVER)

#if defined(NO_SHA) && defined(NO_SHA256)
#error "DTLS needs either SHA or SHA-256"
#endif /* NO_SHA && NO_SHA256 */

#if !defined(NO_SHA) && defined(NO_SHA256)
#define DTLS_COOKIE_TYPE WC_SHA
#define DTLS_COOKIE_MAC_SZ WC_SHA_DIGEST_SIZE
#endif /* !NO_SHA && NO_SHA256 */

#ifndef NO_SHA256
#define DTLS_COOKIE_TYPE WC_SHA256
#define DTLS_COOKIE_MAC_SZ WC_SHA256_DIGEST_SIZE
#endif /* !NO_SHA256 */

/* DTLS 1.2 cookie = issue time (4 bytes, big endian seconds) | HMAC over the
 * time, peer address, version, random, session ID, cipher suites and
 * compression. CreateDtls12Cookie writes both parts. */
#ifndef NO_SHA256
/* Only the leftmost 28 bytes of HMAC-SHA256 go in the cookie (SP 800-107):
 * clients cap the cookie at WOLFSSL_COOKIE_LEN, 32, and the time takes 4 */
#define DTLS_COOKIE_MAC_USED_SZ 28
#else
#define DTLS_COOKIE_MAC_USED_SZ DTLS_COOKIE_MAC_SZ
#endif
#define DTLS_COOKIE_SZ (OPAQUE32_LEN + DTLS_COOKIE_MAC_USED_SZ)

#if defined(WOLFSSL_DTLS13) && (defined(HAVE_SESSION_TICKET) || \
                                !defined(NO_PSK))
typedef struct PskInfo {
    byte cipherSuite0;
    byte cipherSuite;
    byte isValid:1;
} PskInfo;
#endif

typedef struct WolfSSL_ConstVector {
    word32 size;
    const byte* elements;
} WolfSSL_ConstVector;

typedef struct WolfSSL_CH {
    ProtocolVersion* pv;
    const byte* random;
    WolfSSL_ConstVector sessionId;
    WolfSSL_ConstVector cookie;
    WolfSSL_ConstVector cipherSuite;
    WolfSSL_ConstVector compression;
    WolfSSL_ConstVector extension;
    WolfSSL_ConstVector cookieExt;
    const byte* raw;
    word32 length;
#ifdef WOLFSSL_DTLS_NO_HVR_ON_RESUME
    byte hvrSkipped;
#endif
} WolfSSL_CH;

static word32 ReadVector8(const byte* input, WolfSSL_ConstVector* v)
{
    v->size = *input;
    v->elements = input + OPAQUE8_LEN;
    return v->size + OPAQUE8_LEN;
}

static word32 ReadVector16(const byte* input, WolfSSL_ConstVector* v)
{
    word16 size16;
    ato16(input, &size16);
    v->size = (word32)size16;
    v->elements = input + OPAQUE16_LEN;
    return v->size + OPAQUE16_LEN;
}

/* Write a DTLS_COOKIE_SZ byte cookie: the issue time then the MAC over it and
 * the ClientHello */
static int CreateDtls12Cookie(const WOLFSSL* ssl, const WolfSSL_CH* ch,
                              const byte* secret, word32 secretSz,
                              word32 issued, byte* cookie)
{
    int ret;
    /* The whole MAC. The cookie has room for less. */
    byte mac[DTLS_COOKIE_MAC_SZ];
    WC_DECLARE_VAR(cookieHmac, Hmac, 1, ssl->heap);

    if (secret == NULL || secretSz == 0) {
        WOLFSSL_MSG("Missing DTLS 1.2 cookie secret");
        return COOKIE_ERROR;
    }

    WC_ALLOC_VAR_EX(cookieHmac, Hmac, 1, ssl->heap, DYNAMIC_TYPE_HMAC,
                    return MEMORY_E);

    ret = wc_HmacInit(cookieHmac, ssl->heap, ssl->devId);
    if (ret == 0) {
        ret = wc_HmacSetKey(cookieHmac, DTLS_COOKIE_TYPE, secret, secretSz);
        if (ret == 0) {
            c32toa(issued, cookie);
            ret = wc_HmacUpdate(cookieHmac, cookie, OPAQUE32_LEN);
        }
        if (ret == 0) {
            /* peerLock not necessary. Still in handshake phase. */
            ret = wc_HmacUpdate(cookieHmac,
                   (const byte*)ssl->buffers.dtlsCtx.peer.sa,
                                ssl->buffers.dtlsCtx.peer.sz);
        }
        if (ret == 0)
            ret = wc_HmacUpdate(cookieHmac, (byte*)ch->pv, OPAQUE16_LEN);
        if (ret == 0)
            ret = wc_HmacUpdate(cookieHmac, (byte*)ch->random, RAN_LEN);
        if (ret == 0) {
            ret = wc_HmacUpdate(cookieHmac, (byte*)ch->sessionId.elements,
                    ch->sessionId.size);
        }
        if (ret == 0) {
            ret = wc_HmacUpdate(cookieHmac, (byte*)ch->cipherSuite.elements,
                ch->cipherSuite.size);
        }
        if (ret == 0) {
            ret = wc_HmacUpdate(cookieHmac, (byte*)ch->compression.elements,
                ch->compression.size);
        }
        if (ret == 0)
            ret = wc_HmacFinal(cookieHmac, mac);
        wc_HmacFree(cookieHmac);
    }
    if (ret == 0) {
        XMEMCPY(cookie + DTLS_COOKIE_SZ - DTLS_COOKIE_MAC_USED_SZ, mac,
                DTLS_COOKIE_MAC_USED_SZ);
    }

    WC_FREE_VAR_EX(cookieHmac, ssl->heap, DYNAMIC_TYPE_HMAC);
    return ret;
}

static int CheckDtlsCookie(const WOLFSSL* ssl, WolfSSL_CH* ch,
                           byte isTls13, byte* cookieGood)
{
    int ret = 0;

    (void)isTls13;

    *cookieGood = 0;
#ifdef WOLFSSL_DTLS13
    if (isTls13) {
        word16  len;
        if (ch->cookieExt.size < OPAQUE16_LEN + 1)
            return BUFFER_E;
        ato16(ch->cookieExt.elements, &len);
        if (ch->cookieExt.size - OPAQUE16_LEN != len)
            return BUFFER_E;
        ret = wolfssl_local_TlsCheckCookie(ssl,
                ch->cookieExt.elements + OPAQUE16_LEN,
                (word16)(ch->cookieExt.size - OPAQUE16_LEN));
        if (ret < 0 && ret != WC_NO_ERR_TRACE(HRR_COOKIE_ERROR))
            return ret;
        *cookieGood = ret > 0;
        ret = 0;
    }
    else
#endif
    {
        CookieSecrets cs;
        byte cookie[DTLS_COOKIE_SZ];
        word32 issued = 0;

        if (ch->cookie.size != DTLS_COOKIE_SZ)
            return 0;
        ret = wolfssl_local_CookieSecretGet(ssl, CTX_COOKIE_DTLS12, &cs);
        if (ret != 0)
            return ret;
        /* Rebuild with the issue time the peer echoes, its age is checked
         * after */
        ato32(ch->cookie.elements, &issued);
        ret = CreateDtls12Cookie(ssl, ch, cs.pri, cs.priSz, issued, cookie);
        if (ret == 0) {
            *cookieGood = ConstantCompare(ch->cookie.elements, cookie,
                                          DTLS_COOKIE_SZ) == 0;
        }
        /* The secondary, verify only, keeps cookies issued before a rotation
         * of the secret valid */
        if (ret == 0 && !*cookieGood && cs.sec != NULL) {
            ret = CreateDtls12Cookie(ssl, ch, cs.sec, cs.secSz, issued,
                                     cookie);
            if (ret == 0) {
                *cookieGood = ConstantCompare(ch->cookie.elements, cookie,
                                              DTLS_COOKIE_SZ) == 0;
            }
        }
        wolfssl_local_CookieSecretsClear(&cs);
        if (ret == 0 && *cookieGood && CookieExpired(ch->cookie.elements)) {
            WOLFSSL_MSG("DTLS 1.2 cookie too old");
            *cookieGood = 0;
        }
    }
    return ret;
}

static int ParseClientHello(const byte* input, word32 helloSz, WolfSSL_CH* ch,
        byte isFirstCHFrag)
{
    word32 idx = 0;

    (void)isFirstCHFrag;

    /* protocol version, random and session id length check */
    if (OPAQUE16_LEN + RAN_LEN + OPAQUE8_LEN > helloSz)
        return BUFFER_ERROR;

    ch->raw = input;
    ch->pv = (ProtocolVersion*)(input + idx);
    idx += OPAQUE16_LEN;
    ch->random = (byte*)(input + idx);
    idx += RAN_LEN;
    idx += ReadVector8(input + idx, &ch->sessionId);
    if (idx > helloSz - OPAQUE8_LEN)
        return BUFFER_ERROR;
    idx += ReadVector8(input + idx, &ch->cookie);
    if (idx > helloSz - OPAQUE16_LEN)
        return BUFFER_ERROR;
    idx += ReadVector16(input + idx, &ch->cipherSuite);
    if (idx > helloSz - OPAQUE8_LEN)
        return BUFFER_ERROR;
    idx += ReadVector8(input + idx, &ch->compression);
    if (idx < helloSz - OPAQUE16_LEN) {
        /* Extensions are optional */
#ifdef WOLFSSL_DTLS_CH_FRAG
        word32 extStart = idx + OPAQUE16_LEN;
#endif
        idx += ReadVector16(input + idx, &ch->extension);
        if (idx > helloSz) {
#ifdef WOLFSSL_DTLS_CH_FRAG
            idx = helloSz;
            /* Allow incomplete extensions if we are parsing a fragment */
            if (isFirstCHFrag && extStart < helloSz)
                ch->extension.size = helloSz - extStart;
            else
#endif
                return BUFFER_ERROR;
        }
    }
    if (idx != helloSz)
        return BUFFER_ERROR;
    ch->length = idx;
    return 0;
}

#if defined(WOLFSSL_DTLS_NO_HVR_ON_RESUME) || defined(WOLFSSL_DTLS13)
WC_MAYBE_UNUSED static int FindExtByType(WolfSSL_ConstVector* ret,
    word16 extType, WolfSSL_ConstVector exts, int* tlsxFound)
{
    word32 len, idx = 0;
    word16 type;
    WolfSSL_ConstVector ext;

    XMEMSET(ret, 0, sizeof(*ret));
    len = exts.size;
    *tlsxFound = FALSE;
    /* type + len */
    while (len >= OPAQUE16_LEN + OPAQUE16_LEN) {
        ato16(exts.elements + idx, &type);
        idx += OPAQUE16_LEN;
        idx += ReadVector16(exts.elements + idx, &ext);
        if (idx > exts.size ||
                ext.elements + ext.size > exts.elements + exts.size)
            return BUFFER_ERROR;
        if (type == extType) {
            XMEMCPY(ret, &ext, sizeof(ext));
            *tlsxFound = TRUE;
            return 0;
        }
        len = exts.size - idx;
    }
    return 0;
}
#endif

#if defined(WOLFSSL_DTLS_NO_HVR_ON_RESUME)
/* What decides whether a session is resumed for a ClientHello. */
typedef struct TlsResumeInfo {
#ifdef HAVE_SNI
    const byte* sniHash;
#endif
#ifdef HAVE_ALPN
    const byte* alpnHash;
#endif
    word32 bornOn;
    byte minor;
    byte suite[SUITE_LEN];
    byte haveEMS;
    byte peerAuthOk;
} TlsResumeInfo;

#if defined(HAVE_SNI) || defined(HAVE_ALPN)
/* Whether the server name or ALPN protocol is still the one the session is
 * bound to. used: the server takes the extension. skip: bytes before the
 * first name. Of several names it is not known yet which one is taken. */
static int TlsResumeNameHolds(WolfSSL_ConstVector exts, word16 type,
    word32 skip, int used, const byte* bound)
{
    WolfSSL_ConstVector ext;
    byte hash[TICKET_BINDING_HASH_SZ];
    int found;

    XMEMSET(hash, 0, sizeof(hash));
    if (FindExtByType(&ext, type, exts, &found) != 0)
        return 0;
    if (found) {
        if (used) {
            if (ext.size <= skip)
                return 0;
            if (ext.elements[skip - 1] != ext.size - skip)
                return 0;
            if (wc_Hash(TICKET_BINDING_HASH_TYPE, ext.elements + skip,
                    ext.size - skip, hash, sizeof(hash)) != 0) {
                return 0;
            }
        }
    }
    return XMEMCMP(hash, bound, sizeof(hash)) == 0;
}

static int TlsResumeExtUsed(const WOLFSSL* ssl, TLSX_Type type)
{
    if (TLSX_Find(ssl->extensions, type) != NULL)
        return 1;
    return TLSX_Find(ssl->ctx->extensions, type) != NULL;
}
#endif

/* Returns 1 when the server is sure to resume the session for this
 * ClientHello, by the rules of HandleTlsResumption(). 0 only costs the peer a
 * cookie exchange, after which the session can still be resumed. */
static int TlsResumeAccepted(const WOLFSSL* ssl, const WolfSSL_CH* ch,
    const TlsResumeInfo* info)
{
    byte minor = ch->pv->minor;
    byte peerAuthOk = info->peerAuthOk;
    int psk = CipherRequires(info->suite[0], info->suite[1], REQUIRES_PSK);
    int used = 0;
#ifdef HAVE_EXTENDED_MASTER
    WolfSSL_ConstVector ext;
    int ems = 0;
#endif

    /* DTLS minor versions count down. */
    if (minor < ssl->version.minor)
        minor = ssl->version.minor;
    if (ssl->options.downgrade)
        minor = DtlsAllowedMinor(ssl, minor, ssl->options.minDowngrade);
    if (info->minor != minor)
        return 0;
#if !defined(WOLFSSL_NO_TICKET_EXPIRE) && !defined(NO_ASN_TIME)
    if (LowResTimer() > info->bornOn + ssl->timeout)
        return 0;
#endif
#ifdef HAVE_EXTENDED_MASTER
    if (!ssl->options.disableEMS) {
        if (FindExtByType(&ext, HELLO_EXT_EXTMS, ch->extension, &ems) != 0)
            return 0;
    }
    if (ems != info->haveEMS)
        return 0;
#endif
#ifdef HAVE_SECRET_CALLBACK
    /* The callback is yet to say whether it takes the ticket. */
    if (ssl->ticketParseCb != NULL)
        return 0;
    /* A secret from the callback says nothing about client authentication. */
    if (ssl->sessionSecretCb != NULL) {
        peerAuthOk = 0;
        psk = 0;
    }
#endif
    if (!peerAuthOk) {
        if (ClientAuthRequired(ssl, psk))
            return 0;
    }
#ifdef HAVE_SNI
    used = TlsResumeExtUsed(ssl, TLSX_SERVER_NAME);
#ifdef WOLFSSL_ALWAYS_KEEP_SNI
    used = 1;
#endif
    if (ssl->ctx->sniRecvCb != NULL)
        used = 1;
    /* List length, name type and name length come first. */
    if (!TlsResumeNameHolds(ch->extension, TLSX_SERVER_NAME,
            OPAQUE16_LEN + OPAQUE8_LEN + OPAQUE16_LEN, used, info->sniHash)) {
        return 0;
    }
#endif
#ifdef HAVE_ALPN
    used = TlsResumeExtUsed(ssl, TLSX_APPLICATION_LAYER_PROTOCOL);
#if defined(OPENSSL_ALL) || defined(WOLFSSL_NGINX) || \
    defined(WOLFSSL_HAPROXY) || defined(WOLFSSL_QUIC)
    if (ssl->alpnSelect != NULL)
        used = 1;
#endif
    /* List length and protocol length come first. */
    if (!TlsResumeNameHolds(ch->extension, TLSX_APPLICATION_LAYER_PROTOCOL,
            OPAQUE16_LEN + OPAQUE8_LEN, used, info->alpnHash)) {
        return 0;
    }
#endif
    (void)used;
    return 1;
}

#ifdef HAVE_SESSION_TICKET
static int TlsTicketIsValid(const WOLFSSL* ssl, const WolfSSL_CH* ch,
                            int* resume, int* skipSessionIdCheck)
{
    TlsResumeInfo info;
    WolfSSL_ConstVector tlsxSessionTicket;
    byte tempTicket[SESSION_TICKET_LEN];
    InternalTicket* it = NULL;
    int ret = 0;
    int tlsxFound;

    *resume = FALSE;

    ret = FindExtByType(&tlsxSessionTicket, TLSX_SESSION_TICKET, ch->extension,
                         &tlsxFound);
    if (ret != 0)
        return ret;
    if (tlsxSessionTicket.size == 0) {
        /* The server answers a blank ticket with a new one, not resumption */
        if (tlsxFound && ssl->ctx->ticketEncCb != NULL &&
                !ssl->options.noTicketTls12)
            *skipSessionIdCheck = TRUE;
        return 0;
    }
    *skipSessionIdCheck = TRUE;
    if (ssl->options.noTicketTls12 ||
            tlsxSessionTicket.size > SESSION_TICKET_LEN)
        return 0;
    XMEMCPY(tempTicket, tlsxSessionTicket.elements, tlsxSessionTicket.size);
    ret = DoDecryptTicket(ssl, tempTicket, (word32)tlsxSessionTicket.size, &it);
    if (ret == WOLFSSL_TICKET_RET_OK || ret == WOLFSSL_TICKET_RET_CREATE) {
        /* This logic is only for TLS <= 1.2 tickets. Don't accept TLS 1.3. */
        if (!IsAtLeastTLSv1_3(it->pv)) {
            info.minor = it->pv.minor;
            XMEMCPY(info.suite, it->suite, SUITE_LEN);
            info.haveEMS = it->haveEMS;
            info.peerAuthOk = it->peerAuthOk;
            ato32(it->timestamp, &info.bornOn);
        #ifdef HAVE_SNI
            info.sniHash = it->sniHash;
        #endif
        #ifdef HAVE_ALPN
            info.alpnHash = it->alpnHash;
        #endif
            *resume = TlsResumeAccepted(ssl, ch, &info);
        }
    }
    /* `it` points into tempTicket on successful decryption so clearing it will
     * also satisfy the WOLFSSL_CHECK_MEM_ZERO check. */
    ForceZero(tempTicket, SESSION_TICKET_LEN);
    return 0;
}
#endif /* HAVE_SESSION_TICKET */

WC_MAYBE_UNUSED static int TlsSessionAccepted(const WOLFSSL* ssl,
    const WolfSSL_CH* ch, const WOLFSSL_SESSION* sess)
{
    TlsResumeInfo info;

#ifdef OPENSSL_EXTRA
    if (ssl->sessionCtxSz > 0) {
        if (ssl->sessionCtxSz != sess->sessionCtxSz)
            return 0;
        if (XMEMCMP(ssl->sessionCtx, sess->sessionCtx, sess->sessionCtxSz) != 0)
            return 0;
    }
#endif
    if (LowResTimer() >= sess->bornOn + sess->timeout)
        return 0;
    XMEMSET(&info, 0, sizeof(info));
    info.bornOn = sess->bornOn;
    info.minor = sess->version.minor;
#if defined(SESSION_CERTS) || !defined(NO_RESUME_SUITE_CHECK) || \
    (defined(WOLFSSL_TLS13) && defined(HAVE_SESSION_TICKET))
    info.suite[0] = sess->cipherSuite0;
    info.suite[1] = sess->cipherSuite;
#endif
    info.haveEMS = (sess->haveEMS != 0);
    info.peerAuthOk = sess->peerAuthOk;
#ifdef HAVE_SNI
    info.sniHash = sess->sniHash;
#endif
#ifdef HAVE_ALPN
    info.alpnHash = sess->alpnHash;
#endif
    return TlsResumeAccepted(ssl, ch, &info);
}

static int TlsSessionIdIsValid(const WOLFSSL* ssl, const WolfSSL_CH* ch,
                               int* resume)
{
    WolfSSL_ConstVector sessionID = ch->sessionId;
#ifndef NO_SESSION_CACHE
    const WOLFSSL_SESSION* sess;
    word32 sessRow;
    int ret;
#endif
#ifdef HAVE_EXT_CACHE
    int copy = 1;
#endif
    *resume = FALSE;

    if (ssl->options.sessionCacheOff)
        return 0;
    if (sessionID.size != ID_LEN)
        return 0;

#ifdef HAVE_EXT_CACHE
    if (ssl->ctx->get_sess_cb != NULL) {
        WOLFSSL_SESSION* extSess =
            ssl->ctx->get_sess_cb((WOLFSSL*)ssl, sessionID.elements, ID_LEN,
                                  &copy);
        if (extSess != NULL) {
#if defined(SESSION_CERTS) || (defined(WOLFSSL_TLS13) && \
                           defined(HAVE_SESSION_TICKET))
            /* This logic is only for TLS <= 1.2 tickets. Don't accept
             * TLS 1.3. */
            if (!IsAtLeastTLSv1_3(extSess->version))
#endif
                *resume = TlsSessionAccepted(ssl, ch, extSess);
            if (!copy)
                wolfSSL_FreeSession(ssl->ctx, extSess);
            if (*resume)
                return 0;
        }
    }
    if (ssl->ctx->internalCacheLookupOff)
        return 0;
#endif


#ifndef NO_SESSION_CACHE
    ret = TlsSessionCacheGetAndRdLock(sessionID.elements, &sess, &sessRow,
            ssl->options.side);
    if (ret == 0 && sess != NULL) {
#if defined(SESSION_CERTS) || (defined(WOLFSSL_TLS13) && \
                               defined(HAVE_SESSION_TICKET))
        /* This logic is only for TLS <= 1.2 tickets. Don't accept
         * TLS 1.3. */
        if (!IsAtLeastTLSv1_3(sess->version))
#endif
            *resume = TlsSessionAccepted(ssl, ch, sess);
        TlsSessionCacheUnlockRow(sessRow);
    }
#endif /* !NO_SESSION_CACHE */

    return 0;
}

static int TlsResumptionIsValid(const WOLFSSL* ssl, WolfSSL_CH* ch,
                                int* resume)
{
    int ret;
#ifdef HAVE_SESSION_TICKET
    int skipSessionIdCheck = FALSE;

    ret = TlsTicketIsValid(ssl, ch, resume, &skipSessionIdCheck);
    if (ret != 0)
        return ret;
    if (*resume || skipSessionIdCheck)
        return 0;
#endif /* HAVE_SESSION_TICKET */
    ret = TlsSessionIdIsValid(ssl, ch, resume);
    return ret;
}
#endif /* WOLFSSL_DTLS13 || WOLFSSL_DTLS_NO_HVR_ON_RESUME */

#ifdef WOLFSSL_DTLS13
static int TlsCheckSupportedVersion(const WOLFSSL* ssl,
        WolfSSL_CH* ch, byte *isTls13)
{
    WolfSSL_ConstVector tlsxSupportedVersions;
    int ret;
    ProtocolVersion pv = ssl->version;
    int tlsxFound;

    ret = FindExtByType(&tlsxSupportedVersions, TLSX_SUPPORTED_VERSIONS,
                         ch->extension, &tlsxFound);
    if (ret != 0)
        return ret;
    if (!tlsxFound || tlsxSupportedVersions.elements == NULL) {
        *isTls13 = 0;
        return 0;
    }
    ret = TLSX_SupportedVersions_Parse(ssl, tlsxSupportedVersions.elements,
            (word16)tlsxSupportedVersions.size, client_hello, &pv, NULL, NULL);
    if (ret != 0)
        return ret;
    if (IsAtLeastTLSv1_3(pv))
        *isTls13 = 1;
    else
        *isTls13 = 0;

    return 0;
}
#endif

#if defined(WOLFSSL_DTLS13) && \
        (!defined(NO_PSK) || defined(HAVE_SESSION_TICKET))
/* Very simplified version of CheckPreSharedKeys to find the current suite */
static void FindPskSuiteFromExt(const WOLFSSL* ssl, TLSX* extensions,
                                PskInfo* pskInfo, Suites* suites)
{
    TLSX* pskExt = TLSX_Find(extensions, TLSX_PRE_SHARED_KEY);
    PreSharedKey* current;
    int i;
    int ret;

    if (pskExt == NULL)
        return;

    for (i = 0; i < suites->suiteSz; i += 2) {
        for (current = (PreSharedKey*)pskExt->data; current != NULL;
                current = current->next) {
#ifdef HAVE_SESSION_TICKET
            {
                /* Decode the identity. */
                switch (current->decryptRet) {
                    case PSK_DECRYPT_NONE:
                        ret = DoClientTicket_ex(ssl, current, 0);
                        break;
                    case PSK_DECRYPT_OK:
                        ret = WOLFSSL_TICKET_RET_OK;
                        break;
                    case PSK_DECRYPT_CREATE:
                        ret = WOLFSSL_TICKET_RET_CREATE;
                        break;
                    case PSK_DECRYPT_FAIL:
                    default:
                        ret = WOLFSSL_TICKET_RET_REJECT;
                        break;
                }
                if (ret == WOLFSSL_TICKET_RET_OK) {
                    if (DoClientTicketCheck(ssl, current, ssl->timeout,
                            suites->suites + i) != 0) {
                        continue;
                    }

                    pskInfo->cipherSuite0 = current->it->suite[0];
                    pskInfo->cipherSuite  = current->it->suite[1];
                    pskInfo->isValid      = 1;
                    goto cleanup;
                }
            }
#endif
#ifndef NO_PSK
            {
                int found = 0;
                byte psk_key[MAX_PSK_KEY_LEN];
                word32 psk_keySz;
                byte foundSuite[SUITE_LEN];
            #ifdef WOLFSSL_CHECK_MEM_ZERO
                /* Register before the key is populated so any future path that
                 * fails to clear it before scope exit is caught. Baseline the
                 * buffer so it is defined at registration time. */
                XMEMSET(psk_key, 0, sizeof(psk_key));
                wc_MemZero_Add("FindPskSuiteFromExt psk_key", psk_key,
                    sizeof(psk_key));
            #endif
                ret = FindPskSuite(ssl, current, psk_key, &psk_keySz,
                        suites->suites + i, &found, foundSuite);
                /* Clear the key just in case */
                ForceZero(psk_key, sizeof(psk_key));
            #ifdef WOLFSSL_CHECK_MEM_ZERO
                wc_MemZero_Check(psk_key, sizeof(psk_key));
            #endif
                if (ret == 0 && found) {
                    pskInfo->cipherSuite0 = foundSuite[0];
                    pskInfo->cipherSuite  = foundSuite[1];
                    pskInfo->isValid      = 1;
                    goto cleanup;
                }
            }
#endif
        }
    }

    /* Empty return necessary so we can have both the label and macro guard */
cleanup:
#ifdef HAVE_SESSION_TICKET
    CleanupClientTickets((PreSharedKey*)pskExt->data);
#endif
    return;
}
#endif

#ifdef WOLFSSL_DTLS13

#ifndef WOLFSSL_SEND_HRR_COOKIE
#error "WOLFSSL_SEND_HRR_COOKIE has to be defined to use DTLS 1.3 server"
#endif

#ifdef WOLFSSL_PSK_ONE_ID
#error WOLFSSL_PSK_ONE_ID is not compatible with stateless DTLS 1.3 server. \
        wolfSSL needs to be able to make multiple calls for the same PSK.
#endif

static int SendStatelessReplyDtls13(const WOLFSSL* ssl, WolfSSL_CH* ch)
{
    int ret = -1;
    TLSX* parsedExts = NULL;
    WolfSSL_ConstVector tlsx;
    int tlsxFound;
    Suites suites;
    byte haveSA = 0;
    byte haveKS = 0;
    byte haveSG = 0;
#if defined(HAVE_SESSION_TICKET) || !defined(NO_PSK)
    byte usePSK = 0;
    byte doKE = 0;
#endif
    CipherSuite cs;
    CipherSpecs specs;
    byte cookieHash[WC_MAX_DIGEST_SIZE];
    int cookieHashSz;
#if defined(HAVE_SESSION_TICKET) || !defined(NO_PSK)
    PskInfo pskInfo;
    XMEMSET(&pskInfo, 0, sizeof(pskInfo));
#endif

#ifndef HAVE_SUPPORTED_CURVES
    (void)doKE;
#endif /* !HAVE_SUPPORTED_CURVES */

    XMEMSET(&cs, 0, sizeof(cs));

    if (ch->sessionId.size > ID_LEN) {
        /* Too large */
        ERROR_OUT(INVALID_PARAMETER, dtls13_cleanup);
    }

    /* Populate the suites struct to find a common ciphersuite */
    XMEMSET(&suites, 0, sizeof(suites));
    suites.suiteSz = (word16)ch->cipherSuite.size;
    if ((suites.suiteSz % 2) != 0)
        ERROR_OUT(INVALID_PARAMETER, dtls13_cleanup);
    if (suites.suiteSz > WOLFSSL_MAX_SUITE_SZ)
        ERROR_OUT(BUFFER_ERROR, dtls13_cleanup);
    XMEMCPY(suites.suites, ch->cipherSuite.elements, suites.suiteSz);

    /* Populate extensions */

    /* Supported versions always need to be present. Has to appear after
     * key share as that is the order we reconstruct it in
     * RestartHandshakeHashWithCookie. */
    ret = TLSX_Push(&parsedExts,
              TLSX_SUPPORTED_VERSIONS, ssl, ssl->heap);
    if (ret != 0)
        goto dtls13_cleanup;
    /* Set that this is a response extension */
    parsedExts->resp = 1;

#if defined(HAVE_SUPPORTED_CURVES)
    ret = TLSX_SupportedCurve_Copy(ssl->extensions, &parsedExts, ssl->heap);
    if (ret != 0)
        goto dtls13_cleanup;
#endif

#if !defined(NO_CERTS)
    /* Signature algs */
    ret = FindExtByType(&tlsx, TLSX_SIGNATURE_ALGORITHMS,
                         ch->extension, &tlsxFound);
    if (ret != 0)
        goto dtls13_cleanup;
    if (tlsxFound) {
        WolfSSL_ConstVector sigAlgs;
        if (tlsx.size < OPAQUE16_LEN)
            ERROR_OUT(BUFFER_ERROR, dtls13_cleanup);
        ReadVector16(tlsx.elements, &sigAlgs);
        if (sigAlgs.size != tlsx.size - OPAQUE16_LEN)
            ERROR_OUT(BUFFER_ERROR, dtls13_cleanup);
        if ((sigAlgs.size % 2) != 0)
            ERROR_OUT(BUFFER_ERROR, dtls13_cleanup);
        if (sigAlgs.size > WOLFSSL_MAX_SIGALGO)
            ERROR_OUT(BUFFER_ERROR, dtls13_cleanup);
        suites.hashSigAlgoSz = (word16)sigAlgs.size;
        XMEMCPY(suites.hashSigAlgo, sigAlgs.elements, sigAlgs.size);
        haveSA = 1;
    }
#endif /* !defined(NO_CERTS) */

#ifdef HAVE_SUPPORTED_CURVES
    /* Supported groups */
    ret = FindExtByType(&tlsx, TLSX_SUPPORTED_GROUPS,
                         ch->extension, &tlsxFound);
    if (ret != 0)
        goto dtls13_cleanup;
    if (tlsxFound) {
        ret = TLSX_SupportedCurve_Parse(ssl, tlsx.elements,
                                     (word16)tlsx.size, 1, &parsedExts);
        if (ret != 0)
            goto dtls13_cleanup;
        haveSG = 1;
    }

    /* Key share */
    ret = FindExtByType(&tlsx, TLSX_KEY_SHARE,
                         ch->extension, &tlsxFound);
    if (ret != 0)
        goto dtls13_cleanup;
    if (tlsxFound) {
        ret = TLSX_KeyShare_Parse_ClientHello(ssl, tlsx.elements,
                                        (word16)tlsx.size, &parsedExts);
        if (ret != 0)
            goto dtls13_cleanup;
        haveKS = 1;
    }
#endif /* HAVE_SUPPORTED_CURVES */

#if defined(HAVE_SESSION_TICKET) || !defined(NO_PSK)
    /* Pre-shared key */
    ret = FindExtByType(&tlsx, TLSX_PRE_SHARED_KEY, ch->extension, &tlsxFound);
    if (ret != 0)
        goto dtls13_cleanup;
    if (tlsxFound) {
        /* Let's just assume that the binders are correct here. We will
         * actually verify this in the stateful part of the processing
         * and if they don't match we will error out there anyway. */
        byte modes;

        /* TLSX_PreSharedKey_Parse_ClientHello uses word16 length */
        if (tlsx.size > WOLFSSL_MAX_16BIT) {
            ERROR_OUT(BUFFER_ERROR, dtls13_cleanup);
        }

        /* Ask the user for the ciphersuite matching this identity */
        if (TLSX_PreSharedKey_Parse_ClientHello(&parsedExts,
                tlsx.elements, (word16)tlsx.size, ssl->heap) == 0) {
            /* suites only needs to be refined when searching for a PSK.
             * MatchSuite_ex handles refining internally. */
            refineSuites(WOLFSSL_SUITES(ssl), &suites, &suites,
                    ssl->options.useClientOrder);
            FindPskSuiteFromExt(ssl, parsedExts, &pskInfo, &suites);
        }
        /* Revert to full handshake if PSK parsing failed */

        if (pskInfo.isValid) {
            ret = FindExtByType(&tlsx, TLSX_PSK_KEY_EXCHANGE_MODES,
                                 ch->extension, &tlsxFound);
            if (ret != 0)
                goto dtls13_cleanup;
            if (!tlsxFound)
                ERROR_OUT(PSK_KEY_ERROR, dtls13_cleanup);
            ret = TLSX_PskKeyModes_Parse_Modes(tlsx.elements, (word16)tlsx.size,
                                               client_hello, &modes);
            if (ret != 0)
                goto dtls13_cleanup;
            if ((modes & (1 << PSK_DHE_KE)) &&
                    !ssl->options.noPskDheKePolicy) {
                if (!haveKS)
                    ERROR_OUT(PSK_KEY_ERROR, dtls13_cleanup);
                doKE = 1;
                usePSK = 1;
            }
            else if ((modes & (1 << PSK_KE)) != 0 &&
                    !ssl->options.onlyPskDheKe) {
                usePSK = 1;
            }
            else if (!haveKS || !haveSA || !haveSG) {
                /* No usable mode and nothing to fall back to. */
                ERROR_OUT(PSK_KEY_ERROR, dtls13_cleanup);
            }
            else {
                /* RFC 9846 Section 4.3.11: ignore the PSK and do a full
                 * handshake. Mirrors PskModesUsable() so this stateless reply
                 * and the stateful ClientHello agree on the cipher suite. */
                WOLFSSL_MSG("psk_key_exchange_modes offer no usable mode, "
                            "ignoring PSK");
            }
        }
    }
#endif

#if defined(HAVE_SESSION_TICKET) || !defined(NO_PSK)
    if (usePSK && pskInfo.isValid) {
        cs.cipherSuite0 = pskInfo.cipherSuite0;
        cs.cipherSuite = pskInfo.cipherSuite;

        /* https://datatracker.ietf.org/doc/html/rfc8446#section-9.2 */
        if (haveSG ^ haveKS) {
            WOLFSSL_MSG("Client needs to send both or none of KeyShare and "
                        "SupportedGroups");
            ERROR_OUT(INCOMPLETE_DATA, dtls13_cleanup);
        }

#ifdef HAVE_SUPPORTED_CURVES
        if (doKE) {
            byte searched = 0;
            ret = TLSX_KeyShare_Choose(ssl, parsedExts, cs.cipherSuite0,
                    cs.cipherSuite, &cs.clientKSE, &searched);
            if (ret != 0)
                goto dtls13_cleanup;
            if (cs.clientKSE == NULL && searched)
                cs.doHelloRetry = 1;
        }
#endif /* HAVE_SUPPORTED_CURVES */
    }
    else
#endif /* defined(HAVE_SESSION_TICKET) || !defined(NO_PSK) */
    {
#if defined(HAVE_SESSION_TICKET) || !defined(NO_PSK)
        /* Not using a PSK, so a key share is needed. DoTls13ClientHello() does
         * the same for the stateful pass. Without it a no-(EC)DHE-with-PSK
         * server omits key_share from the HelloRetryRequest while the cookie
         * still records the group, and the two transcripts diverge. The
         * configured policy is kept in noPskDheKePolicy. */
        ((WOLFSSL*)ssl)->options.noPskDheKe = 0;
#endif
        /* https://datatracker.ietf.org/doc/html/rfc8446#section-9.2 */
        if (!haveKS || !haveSA || !haveSG) {
            WOLFSSL_MSG("Client didn't send KeyShare or SigAlgs or "
                        "SupportedGroups.");
            ERROR_OUT(INCOMPLETE_DATA, dtls13_cleanup);
        }
        /* TLSX_KeyShare_Choose is done deep inside MatchSuite_ex */
        ret = MatchSuite_ex(ssl, &suites, &cs, parsedExts);
        if (ret < 0) {
            WOLFSSL_MSG("Unsupported cipher suite, ClientHello DTLS 1.3");
            ERROR_OUT(INCOMPLETE_DATA, dtls13_cleanup);
        }
    }

#ifdef WOLFSSL_DTLS13_NO_HRR_ON_RESUME
    if (ssl->options.dtls13NoHrrOnResume && usePSK && pskInfo.isValid &&
            !cs.doHelloRetry) {
        /* Skip HRR on resumption */
        ((WOLFSSL*)ssl)->options.dtlsStateful = 1;
        goto dtls13_cleanup;
    }
#endif

#ifdef HAVE_SUPPORTED_CURVES
    if (cs.doHelloRetry) {
        ret = TLSX_KeyShare_SetSupported(ssl, &parsedExts);
        if (ret != 0)
            goto dtls13_cleanup;
    }
    else {
        /* Need to remove the keyshare ext if we found a common group
         * and are not doing curve negotiation. */
        TLSX_Remove(&parsedExts, TLSX_KEY_SHARE, ssl->heap);
    }
#endif /* HAVE_SUPPORTED_CURVES */

    /* This is required to correctly generate the hash */
    ret = GetCipherSpec(WOLFSSL_SERVER_END, cs.cipherSuite0,
                         cs.cipherSuite, &specs, NULL);
    if (ret != 0)
        goto dtls13_cleanup;

    /* Calculate the cookie hash */
    ret = Dtls13HashClientHello(ssl, cookieHash, &cookieHashSz, ch->raw,
                                ch->length, &specs);
    if (ret != 0)
        goto dtls13_cleanup;

    /* Push the cookie to extensions */
    ret = wolfssl_local_CreateCookieExt(ssl, cookieHash, (word16)cookieHashSz,
                                        &parsedExts, cs.cipherSuite0,
                                        cs.cipherSuite);
    if (ret != 0)
        goto dtls13_cleanup;

    {
        WOLFSSL* nonConstSSL = (WOLFSSL*)ssl;
        TLSX* sslExts = nonConstSSL->extensions;

        nonConstSSL->options.tls = 1;
        nonConstSSL->options.tls1_1 = 1;
        nonConstSSL->options.tls1_3 = 1;

#ifdef WOLFSSL_DTLS13_ECHO_LEGACY_SESSION_ID
        nonConstSSL->session->sessionIDSz = (byte)ch->sessionId.size;
        if (ch->sessionId.size > 0)
            XMEMCPY(nonConstSSL->session->sessionID, ch->sessionId.elements,
                ch->sessionId.size);
#else
        /* RFC 9147 Section 5: "DTLS servers MUST NOT echo the
         * legacy_session_id value from the client." */
        nonConstSSL->session->sessionIDSz = 0;
#endif
        nonConstSSL->options.cipherSuite0 = cs.cipherSuite0;
        nonConstSSL->options.cipherSuite = cs.cipherSuite;
        nonConstSSL->extensions = parsedExts;

        ret = SendTls13ServerHello(nonConstSSL, hello_retry_request);

        /* Can be modified inside SendTls13ServerHello */
        parsedExts = nonConstSSL->extensions;

        nonConstSSL->session->sessionIDSz = 0;
        nonConstSSL->options.cipherSuite0 = 0;
        nonConstSSL->options.cipherSuite = 0;
        nonConstSSL->extensions = sslExts;

        nonConstSSL->options.tls = 0;
        nonConstSSL->options.tls1_1 = 0;
        nonConstSSL->options.tls1_3 = 0;
    }
dtls13_cleanup:
    TLSX_FreeAll(parsedExts, ssl->heap);
    return ret;
}
#endif

static int SendStatelessReply(const WOLFSSL* ssl, WolfSSL_CH* ch, byte isTls13)
{
    int ret;
    (void)isTls13;
#ifdef WOLFSSL_DTLS13
    if (isTls13) {
        ret = SendStatelessReplyDtls13(ssl, ch);
    }
    else
#endif
    {
#if !defined(WOLFSSL_NO_TLS12)
        CookieSecrets cs;
        byte cookie[DTLS_COOKIE_SZ];

        ret = wolfssl_local_CookieSecretGet(ssl, CTX_COOKIE_DTLS12, &cs);
        if (ret == 0) {
            ret = CreateDtls12Cookie(ssl, ch, cs.pri, cs.priSz, CookieTime(),
                                     cookie);
            wolfssl_local_CookieSecretsClear(&cs);
        }
        if (ret != 0)
            return ret;
        ret = SendHelloVerifyRequest((WOLFSSL*)ssl, cookie, DTLS_COOKIE_SZ);
#else
        WOLFSSL_MSG("DTLS1.2 disabled with WOLFSSL_NO_TLS12");
        WOLFSSL_ERROR_VERBOSE(NOT_COMPILED_IN);
        ret = NOT_COMPILED_IN;
#endif
    }
    return ret;
}

static int ClientHelloSanityCheck(WolfSSL_CH* ch, byte isTls13)
{
    /* Do basic checks on the basic fields */

    /* Check the protocol version */
    if (ch->pv->major != DTLS_MAJOR)
        return VERSION_ERROR;
    if (ch->pv->minor != DTLSv1_2_MINOR && ch->pv->minor != DTLS_MINOR)
        return VERSION_ERROR;
    if (isTls13) {
        if (ch->cookie.size != 0)
            return INVALID_PARAMETER;
        if (ch->compression.size != COMP_LEN)
            return INVALID_PARAMETER;
        if (ch->compression.elements[0] != NO_COMPRESSION)
            return INVALID_PARAMETER;
    }

    return 0;
}

/* The stateless verdict on the first helloSz bytes of a ClientHello, a
 * prefix when isFirstCHFrag. Reads ssl only; ch holds what was parsed.
 * 0: cookie verified. COOKIE_ERROR: no cookie, or a bad DTLS 1.2 one.
 * INVALID_PARAMETER: a bad DTLS 1.3 cookie. BUFFER_ERROR: the prefix ends
 * before a field checked. */
static int ClientHelloStatelessVerdict(const WOLFSSL* ssl, const byte* input,
        word32 helloSz, byte isFirstCHFrag, WolfSSL_CH* ch, byte* isTls13)
{
    int ret;

    WOLFSSL_ENTER("ClientHelloStatelessVerdict");
    *isTls13 = 0;
    if (isFirstCHFrag) {
#ifdef WOLFSSL_DTLS_CH_FRAG
        WOLFSSL_MSG("\tProcessing fragmented ClientHello");
#else
        WOLFSSL_MSG("\tProcessing fragmented ClientHello but "
                "WOLFSSL_DTLS_CH_FRAG is not defined. This should not happen.");
        return BAD_STATE_E;
#endif
    }
    XMEMSET(ch, 0, sizeof(*ch));

    ret = ParseClientHello(input, helloSz, ch, isFirstCHFrag);
    if (ret != 0)
        return ret;

#ifdef WOLFSSL_DTLS13
    if (IsAtLeastTLSv1_3(ssl->version)) {
        ret = TlsCheckSupportedVersion(ssl, ch, isTls13);
        if (ret != 0)
            return ret;
        if (*isTls13) {
            int tlsxFound;
            ret = FindExtByType(&ch->cookieExt, TLSX_COOKIE, ch->extension,
                                 &tlsxFound);
            if (ret != 0) {
                if (isFirstCHFrag) {
                    WOLFSSL_MSG("\t\tCookie probably missing from first "
                                "fragment. Dropping.");
                }
                return ret;
            }
        }
    }
#endif

    ret = ClientHelloSanityCheck(ch, *isTls13);
    if (ret != 0)
        return ret;

#ifdef WOLFSSL_DTLS_NO_HVR_ON_RESUME
    if (!*isTls13 && !isFirstCHFrag) {
        int resume = FALSE;
        /* A peer that returns a cookie has been asked for it. */
        if (ch->cookie.size == 0) {
            ret = TlsResumptionIsValid(ssl, ch, &resume);
            if (ret != 0)
                return ret;
        }
        if (resume) {
            ch->hvrSkipped = 1;
            return 0;
        }
    }
#endif

    if (ch->cookie.size == 0 && ch->cookieExt.size == 0)
        return COOKIE_ERROR;
    else {
        byte cookieGood;
        ret = CheckDtlsCookie(ssl, ch, *isTls13, &cookieGood);
        if (ret != 0)
            return ret;
        if (!cookieGood) {
#ifdef WOLFSSL_DTLS13
            /* Invalid cookie for DTLS 1.3 results in an alert. Alert to be sent
             * in DoTls13ClientHello. */
            if (*isTls13)
                return INVALID_PARAMETER;
#endif
            return COOKIE_ERROR;
        }
    }

    return 0;
}

/* Turn ssl stateful on a verified ClientHello. The record it came in, and
 * every one before it, counts as read. */
void ClientHelloStatelessCommit(WOLFSSL* ssl, byte isTls13)
{
    (void)isTls13;
    ssl->options.dtlsStateful = 1;
#ifdef WOLFSSL_DTLS_NO_HVR_ON_RESUME
    ssl->options.dtlsHvrSkipped = 0;
#endif
#ifdef WOLFSSL_DTLS13
    /* A DTLS 1.3 peer can be sent ACKs before the ServerHello */
    ssl->options.dtls13ChVerified = !!isTls13;
    if (isTls13) {
        Dtls13Epoch* e;
        /* Cannot fail: a ClientHello's record is in epoch 0, whose window
         * is not updated */
        (void)Dtls13UpdateWindowRecordRecvd(ssl);
        e = Dtls13GetEpoch(ssl, ssl->keys.curEpoch64);
        if (e != NULL)
            XMEMSET(e->window, 0xFF, sizeof(e->window));
    }
    else
#endif
        DtlsUpdateWindow(ssl);
    XMEMSET(ssl->keys.peerSeq->window, 0xFF,
            sizeof(ssl->keys.peerSeq->window));
}

/* Tell the application that a ClientHello verified on a stateless server,
 * which has turned stateful. Returns WOLFSSL_FATAL_ERROR, with the callback's
 * result in ssl->error, when it stops the handshake. */
int DtlsChGoodCb(WOLFSSL* ssl)
{
    if (ssl->chGoodCb != NULL) {
        int cbret = ssl->chGoodCb(ssl, ssl->chGoodCtx);
        if (cbret < 0) {
            ssl->error = cbret;
            WOLFSSL_MSG("ClientHello Good Cb don't continue error");
            return WOLFSSL_FATAL_ERROR;
        }
    }
    return 0;
}

/* input holds the first fragSz bytes of a msgSz byte ClientHello. They are
 * equal when input is the whole message, which is answered when it has no
 * cookie or a bad DTLS 1.2 one. A prefix is checked as far as it goes:
 * BUFFER_ERROR or COOKIE_ERROR when it ends before the cookie, and the
 * caller decides what becomes of the message it belongs to. */
int DoClientHelloStateless(WOLFSSL* ssl, const byte* input, word32 fragSz,
        word32 msgSz)
{
    byte isFrag = fragSz < msgSz;
    byte isTls13 = 0;
    WolfSSL_CH ch;
    int ret;

    if (fragSz > msgSz)
        return BAD_FUNC_ARG;
    ssl->options.dtlsStateful = 0;
    ret = ClientHelloStatelessVerdict(ssl, input, fragSz, isFrag, &ch,
        &isTls13);
    if (ret == 0) {
        ClientHelloStatelessCommit(ssl, isTls13);
#ifdef WOLFSSL_DTLS_NO_HVR_ON_RESUME
        ssl->options.dtlsHvrSkipped = ch.hvrSkipped;
#endif
    }
    else if (ret == WC_NO_ERR_TRACE(COOKIE_ERROR) && !isFrag)
        ret = SendStatelessReply(ssl, &ch, isTls13);
    return ret;
}

#if defined(WOLFSSL_DTLS_NO_HVR_ON_RESUME) && !defined(WOLFSSL_NO_TLS12)
/* For a ClientHello let in with no cookie whose session is not resumed after
 * all. Always returns COOKIE_ERROR: this object takes no other ClientHello. A
 * send that stalls counts as a lost datagram, after which the peer retries. */
int wolfssl_local_DtlsCookieOwed(WOLFSSL* ssl, const byte* input,
        word32 helloSz)
{
    WolfSSL_CH ch;
    int ret;

    XMEMSET(&ch, 0, sizeof(ch));
    ret = ParseClientHello(input, helloSz, &ch, 0);
    if (ret == 0)
        ret = SendStatelessReply(ssl, &ch, 0);
    if (ret != 0)
        WOLFSSL_MSG("HelloVerifyRequest not sent");
    WOLFSSL_ERROR_VERBOSE(COOKIE_ERROR);
    return COOKIE_ERROR;
}
#endif

#ifdef WOLFSSL_DTLS_CH_FRAG
/* The verdict on the first headSz bytes of a msgSz byte ClientHello, headSz
 * below msgSz. Nothing is sent, written to ssl or read from the pool, so it
 * may run with the pool locked: it takes only the cookie secret's lock.
 * On 0, isTls13 is what ClientHelloStatelessCommit() takes. */
int DoClientHelloStatelessHead(const WOLFSSL* ssl, const byte* head,
        word32 headSz, word32 msgSz, byte* isTls13)
{
    WolfSSL_CH ch;

    if (headSz >= msgSz)
        return BAD_FUNC_ARG;
    return ClientHelloStatelessVerdict(ssl, head, headSz, 1, &ch, isTls13);
}
#endif
#endif /* !defined(NO_WOLFSSL_SERVER) */

#if defined(WOLFSSL_DTLS_CID)

static ConnectionID* DtlsCidNew(const byte* cid, byte size, void* heap)
{
    ConnectionID* ret;

    ret = (ConnectionID*)XMALLOC(sizeof(ConnectionID) + size, heap,
        DYNAMIC_TYPE_TLSX);
    if (ret == NULL)
        return NULL;

    ret->length = size;
    XMEMCPY(ret->id, cid, size);

    return ret;
}

static WC_INLINE CIDInfo* DtlsCidGetInfo(WOLFSSL* ssl)
{
    return ssl->dtlsCidInfo;
}

static int DtlsCidGetSize(WOLFSSL* ssl, unsigned int* size, int rx)
{
    ConnectionID* id;
    CIDInfo* info;

    if (ssl == NULL || size == NULL)
        return BAD_FUNC_ARG;

    info = DtlsCidGetInfo(ssl);
    if (info == NULL)
        return WOLFSSL_FAILURE;

    id = rx ? info->rx : info->tx;
    if (id == NULL) {
        *size = 0;
        return WOLFSSL_SUCCESS;
    }

    *size = id->length;
    return WOLFSSL_SUCCESS;
}

static int DtlsCidGet(WOLFSSL* ssl, unsigned char* buf, int bufferSz, int rx)
{
    ConnectionID* id;
    CIDInfo* info;

    if (ssl == NULL || buf == NULL)
        return BAD_FUNC_ARG;

    info = DtlsCidGetInfo(ssl);
    if (info == NULL)
        return WOLFSSL_FAILURE;

    id = rx ? info->rx : info->tx;
    if (id == NULL || id->length == 0)
        return WOLFSSL_SUCCESS;

    if (id->length > bufferSz)
        return LENGTH_ERROR;

    XMEMCPY(buf, id->id, id->length);
    return WOLFSSL_SUCCESS;
}

static int DtlsCidGet0(WOLFSSL* ssl, unsigned char** cid, int rx)
{
    ConnectionID* id;
    CIDInfo* info;

    if (ssl == NULL || cid == NULL)
        return BAD_FUNC_ARG;

    info = DtlsCidGetInfo(ssl);
    if (info == NULL)
        return WOLFSSL_FAILURE;

    id = rx ? info->rx : info->tx;
    if (id == NULL || id->length == 0)
        return WOLFSSL_SUCCESS;

    *cid = id->id;
    return WOLFSSL_SUCCESS;
}

static CIDInfo* DtlsCidGetInfoFromExt(byte* ext)
{
    WOLFSSL** sslPtr;
    WOLFSSL* ssl;

    if (ext == NULL)
        return NULL;
    sslPtr = (WOLFSSL**)ext;
    ssl = *sslPtr;
    if (ssl == NULL)
        return NULL;
    return ssl->dtlsCidInfo;
}

static void DtlsCidUnsetInfoFromExt(byte* ext)
{
    WOLFSSL** sslPtr;
    WOLFSSL* ssl;

    if (ext == NULL)
        return;
    sslPtr = (WOLFSSL**)ext;
    ssl = *sslPtr;
    if (ssl == NULL)
        return;
    ssl->dtlsCidInfo = NULL;
}

void TLSX_ConnectionID_Free(byte* ext, void* heap)
{
    CIDInfo* info;
    (void)heap;

    info = DtlsCidGetInfoFromExt(ext);
    if (info == NULL)
        return;
    XFREE(info->rx, heap, DYNAMIC_TYPE_TLSX);
    XFREE(info->tx, heap, DYNAMIC_TYPE_TLSX);
    XFREE(info, heap, DYNAMIC_TYPE_TLSX);
    DtlsCidUnsetInfoFromExt(ext);
    XFREE(ext, heap, DYNAMIC_TYPE_TLSX);
}

word16 TLSX_ConnectionID_Write(byte* ext, byte* output)
{
    CIDInfo* info;

    info = DtlsCidGetInfoFromExt(ext);
    if (info == NULL)
        return 0;

    /* empty CID */
    if (info->rx == NULL) {
        *output = 0;
        return OPAQUE8_LEN;
    }

    *output = info->rx->length;
    XMEMCPY(output + OPAQUE8_LEN, info->rx->id, info->rx->length);
    return OPAQUE8_LEN + info->rx->length;
}

word16 TLSX_ConnectionID_GetSize(byte* ext)
{
    CIDInfo* info = DtlsCidGetInfoFromExt(ext);
    if (info == NULL)
        return 0;
    return info->rx == NULL ? OPAQUE8_LEN : OPAQUE8_LEN + info->rx->length;
}

int TLSX_ConnectionID_Use(WOLFSSL* ssl)
{
    CIDInfo* info;
    WOLFSSL** ext;
    int ret;

    ext = (WOLFSSL**)TLSX_Find(ssl->extensions, TLSX_CONNECTION_ID);
    if (ext != NULL)
        return 0;

    info = (CIDInfo*)XMALLOC(sizeof(CIDInfo), ssl->heap, DYNAMIC_TYPE_TLSX);
    if (info == NULL)
        return MEMORY_ERROR;
    ext = (WOLFSSL**)XMALLOC(sizeof(WOLFSSL*), ssl->heap, DYNAMIC_TYPE_TLSX);
    if (ext == NULL) {
        XFREE(info, ssl->heap, DYNAMIC_TYPE_TLSX);
        return MEMORY_ERROR;
    }
    XMEMSET(info, 0, sizeof(CIDInfo));
    /* CIDInfo needs to be accessed every time we send or receive a record. To
     * avoid the cost of the extension lookup save a pointer to the structure
     * inside the SSL object itself, and save a pointer to the SSL object in the
     * extension. The extension freeing routine uses the pointer to the SSL
     * object to find the structure and to set ssl->dtlsCidInfo pointer to NULL
     * after freeing the structure. */
    ssl->dtlsCidInfo = info;
    *ext = ssl;
    ret =
        TLSX_Push(&ssl->extensions, TLSX_CONNECTION_ID, (void*)ext, ssl->heap);
    if (ret != 0) {
        XFREE(info, ssl->heap, DYNAMIC_TYPE_TLSX);
        XFREE(ext, ssl->heap, DYNAMIC_TYPE_TLSX);
        ssl->dtlsCidInfo = NULL;
        return ret;
    }

    return 0;
}

int TLSX_ConnectionID_Parse(WOLFSSL* ssl, const byte* input, word16 length,
    byte isRequest)
{
    CIDInfo* info;
    byte cidSz;
    TLSX* ext;

    ext = TLSX_Find(ssl->extensions, TLSX_CONNECTION_ID);
    if (ext == NULL) {
        /* CID not enabled */
        if (isRequest) {
            WOLFSSL_MSG("Received CID ext but it's not enabled, ignoring");
            return 0;
        }
        else {
            WOLFSSL_MSG("CID ext not requested by the Client, aborting");
            return UNSUPPORTED_EXTENSION;
        }
    }

    if (length < OPAQUE8_LEN)
        return BUFFER_ERROR;

    cidSz = *input;
    if (cidSz + OPAQUE8_LEN > length)
        return BUFFER_ERROR;

#if DTLS_CID_MAX_SIZE < 255
    /* Only a Hello whose version pre-scan selected DTLS 1.3 can use a TX CID
     * beyond the DTLS_CID_MAX_SIZE. DTLS 1.2 doesn't support longer TX CID */
    if (cidSz > DTLS_CID_MAX_SIZE
#ifdef WOLFSSL_DTLS13
            && (!ssl->options.haveSupportedVersions ||
                !IsAtLeastTLSv1_3(ssl->version))
#endif
            ) {
        WOLFSSL_MSG("Peer CID larger than DTLS_CID_MAX_SIZE");
        WOLFSSL_ERROR_VERBOSE(DTLS_CID_ERROR);
        return DTLS_CID_ERROR;
    }
#endif

    info = DtlsCidGetInfo(ssl);
    if (info == NULL)
        return BAD_STATE_E;

    /* it may happen if we process two ClientHello because the server sent an
     * HRR/HVR request */
    if (info->tx != NULL || info->negotiated) {
        if (ssl->options.side != WOLFSSL_SERVER_END &&
            ssl->options.serverState != SERVER_HELLO_RETRY_REQUEST_COMPLETE &&
            !IsSCR(ssl))
            return BAD_STATE_E;

        /* Should not be null if negotiated */
        if (info->tx == NULL)
            return BAD_STATE_E;

        /* For now we don't support changing the CID on a rehandshake */
        if (cidSz != info->tx->length ||
                XMEMCMP(info->tx->id, input + OPAQUE8_LEN, cidSz) != 0)
            return DTLS_CID_ERROR;
    }
    else if (cidSz > 0) {
        ConnectionID* id = (ConnectionID*)XMALLOC(sizeof(*id) + cidSz,
                ssl->heap, DYNAMIC_TYPE_TLSX);
        if (id == NULL)
            return MEMORY_ERROR;
        XMEMCPY(id->id, input + OPAQUE8_LEN, cidSz);
        id->length = cidSz;
        info->tx = id;
        /* Invalidate the cached AEAD record overhead because the TX CID
         * changes record framing. Today this only fires during the initial
         * extension exchange (before the cache can be populated). When
         * mid-connection CID change is added (DTLS 1.3), add a regression
         * test that primes the cache, changes the CID, and re-asserts that
         * wolfssl_local_GetRecordSize() agrees with
         * wolfssl_local_BuildMessage(sizeOnly=1) after the change. */
        ssl->recordSzOverhead = 0;
    }

    info->negotiated = 1;
    if (isRequest)
        ext->resp = 1;

    return 0;
}

void DtlsCIDOnExtensionsParsed(WOLFSSL* ssl)
{
    CIDInfo* info;

    info = DtlsCidGetInfo(ssl);
    if (info == NULL)
        return;

    if (!info->negotiated) {
        TLSX_Remove(&ssl->extensions, TLSX_CONNECTION_ID, ssl->heap);
        return;
    }
}

byte DtlsCIDIsNegotiated(WOLFSSL* ssl)
{
    CIDInfo* info = DtlsCidGetInfo(ssl);

    return (byte)(info != NULL && info->negotiated);
}

byte DtlsCIDCheck(WOLFSSL* ssl, const byte* input, word16 inputSize)
{
    CIDInfo* info;
    info = DtlsCidGetInfo(ssl);
    if (info == NULL || info->rx == NULL || info->rx->length == 0)
        return 0;
    if (inputSize < info->rx->length)
        return 0;
    return XMEMCMP(input, info->rx->id, info->rx->length) == 0;
}

int wolfSSL_dtls_cid_use(WOLFSSL* ssl)
{
    int ret;

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->options.useDtlsCID = 1;
    ret = TLSX_ConnectionID_Use(ssl);
    if (ret != 0)
        return ret;
    return WOLFSSL_SUCCESS;
}

int wolfSSL_dtls_cid_is_enabled(WOLFSSL* ssl)
{
    if (ssl == NULL)
        return 0;
    return DtlsCidGetInfo(ssl) != NULL;
}

int wolfSSL_dtls_cid_set(WOLFSSL* ssl, unsigned char* cid, unsigned int size)
{
    ConnectionID* newCid;
    CIDInfo* cidInfo;

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    if (!ssl->options.useDtlsCID)
        return WOLFSSL_FAILURE;

    cidInfo = DtlsCidGetInfo(ssl);
    if (cidInfo == NULL)
        return WOLFSSL_FAILURE;

    if (cidInfo->rx != NULL) {
        WOLFSSL_MSG("wolfSSL doesn't support changing the CID during a "
                    "connection");
        return WOLFSSL_FAILURE;
    }

    /* empty CID */
    if (size == 0)
        return WOLFSSL_SUCCESS;

    if (cid == NULL)
        return BAD_FUNC_ARG;

    if (size > DTLS_CID_MAX_SIZE)
        return LENGTH_ERROR;

    newCid = DtlsCidNew(cid, (byte)size, ssl->heap);
    if (newCid == NULL)
        return MEMORY_ERROR;
    cidInfo->rx = newCid;
    return WOLFSSL_SUCCESS;
}

/* Replace the CID we use when sending records, after the peer provided a new
 * one in a NewConnectionId message (RFC 9147 Section 9). */
int DtlsCidReplaceTx(WOLFSSL* ssl, const byte* cid, byte size)
{
    CIDInfo* cidInfo;
    ConnectionID* newCid;

    if (ssl == NULL || cid == NULL || size == 0)
        return BAD_FUNC_ARG;

    cidInfo = DtlsCidGetInfo(ssl);
    if (cidInfo == NULL)
        return BAD_STATE_E;

    newCid = DtlsCidNew(cid, size, ssl->heap);
    if (newCid == NULL)
        return MEMORY_ERROR;
    XFREE(cidInfo->tx, ssl->heap, DYNAMIC_TYPE_TLSX);
    cidInfo->tx = newCid;
    ssl->recordSzOverhead = 0;
    return 0;
}

int wolfSSL_dtls_cid_get_rx_size(WOLFSSL* ssl, unsigned int* size)
{
    return DtlsCidGetSize(ssl, size, 1);
}

int wolfSSL_dtls_cid_get_rx(WOLFSSL* ssl, unsigned char* buf,
    unsigned int bufferSz)
{
    return DtlsCidGet(ssl, buf, bufferSz, 1);
}

int wolfSSL_dtls_cid_get0_rx(WOLFSSL* ssl, unsigned char** cid)
{
    return DtlsCidGet0(ssl, cid, 1);
}

int wolfSSL_dtls_cid_get_tx_size(WOLFSSL* ssl, unsigned int* size)
{
    return DtlsCidGetSize(ssl, size, 0);
}

int wolfSSL_dtls_cid_get_tx(WOLFSSL* ssl, unsigned char* buf,
    unsigned int bufferSz)
{
    return DtlsCidGet(ssl, buf, bufferSz, 0);
}

int wolfSSL_dtls_cid_get0_tx(WOLFSSL* ssl, unsigned char** cid)
{
    return DtlsCidGet0(ssl, cid, 0);
}

int wolfSSL_dtls_cid_max_size(void)
{
    return DTLS_CID_MAX_SIZE;
}

const unsigned char* wolfSSL_dtls_cid_parse(const unsigned char* msg,
        unsigned int msgSz, unsigned int cidSz)
{
    /* we need at least the first byte to check version */
    if (msg == NULL || cidSz == 0 || msgSz < OPAQUE8_LEN + cidSz)
        return NULL;
    if (msg[0] == dtls12_cid) {
        /* DTLS 1.2 CID packet */
        if (msgSz < DTLS_RECORD_HEADER_SZ + cidSz)
            return NULL;
        /* content type(1) + version(2) + epoch(2) + sequence(6) */
        return msg + ENUM_LEN + VERSION_SZ + OPAQUE16_LEN + OPAQUE16_LEN +
                OPAQUE32_LEN;
    }
#ifdef WOLFSSL_DTLS13
    else if (Dtls13UnifiedHeaderCIDPresent(msg[0])) {
        /* DTLS 1.3 CID packet */
        if (msgSz < OPAQUE8_LEN + cidSz)
            return NULL;
        return msg + OPAQUE8_LEN;
    }
#endif
    return NULL;
}

#ifdef WOLFSSL_SESSION_EXPORT
/* Sizes of the ids DtlsCidExport() writes. The ids of an extension the peer
 * never agreed to are no part of the connection, so only a negotiated one has
 * any. */
static void DtlsCidExportIdSizes(const CIDInfo* info, byte* rxSz, byte* txSz)
{
    *rxSz = 0;
    *txSz = 0;
    if (info->negotiated) {
        *rxSz = (info->rx != NULL) ? info->rx->length : 0;
        *txSz = (info->tx != NULL) ? info->tx->length : 0;
    }
}

/* Size of the section DtlsCidExport() writes, zero without a CID extension */
word32 DtlsCidExportSize(WOLFSSL* ssl)
{
    CIDInfo* info;
    byte rxSz, txSz;

    info = DtlsCidGetInfo(ssl);
    if (info == NULL)
        return 0;

    DtlsCidExportIdSizes(info, &rxSz, &txSz);
    return (3 * OPAQUE8_LEN) + rxSz + txSz;
}

int DtlsCidExport(WOLFSSL* ssl, byte* exp, word32 len)
{
    CIDInfo* info;
    word32 idx = 0;
    byte rxSz, txSz;

    if (ssl == NULL || exp == NULL)
        return BAD_FUNC_ARG;

    info = DtlsCidGetInfo(ssl);
    if (info == NULL)
        return BAD_STATE_E;

    DtlsCidExportIdSizes(info, &rxSz, &txSz);

    if ((word32)((3 * OPAQUE8_LEN) + rxSz + txSz) > len)
        return BUFFER_E;

    exp[idx++] = info->negotiated;

    exp[idx++] = rxSz;
    if (rxSz > 0) {
        XMEMCPY(exp + idx, info->rx->id, rxSz);
        idx += rxSz;
    }

    exp[idx++] = txSz;
    if (txSz > 0) {
        XMEMCPY(exp + idx, info->tx->id, txSz);
        idx += txSz;
    }

    return (int)idx;
}

int DtlsCidImport(WOLFSSL* ssl, const byte* exp, word32 len)
{
    CIDInfo* info;
    word32 idx = 0;
    byte negotiated, rxSz, txSz;
    int ret;

    if (ssl == NULL || exp == NULL)
        return BAD_FUNC_ARG;

    if ((2 * OPAQUE8_LEN) > len)
        return BUFFER_E;

    negotiated = exp[idx++];
    rxSz = exp[idx++];
    if (rxSz > DTLS_CID_MAX_SIZE || idx + rxSz > len)
        return BUFFER_E;
    idx += rxSz;

    /* the tx id is the peer's choice, bounded only by its length field */
    if (idx + OPAQUE8_LEN > len)
        return BUFFER_E;
    txSz = exp[idx++];
    if (idx + txSz > len)
        return BUFFER_E;

    if (!negotiated) {
        if (rxSz > 0 || txSz > 0)
            return BUFFER_E;
        DtlsCidClear(ssl);
        return (int)idx;
    }

    ret = TLSX_ConnectionID_Use(ssl);
    if (ret != 0)
        return ret;

    info = DtlsCidGetInfo(ssl);
    if (info == NULL)
        return BAD_STATE_E;

    XFREE(info->rx, ssl->heap, DYNAMIC_TYPE_TLSX);
    info->rx = NULL;
    XFREE(info->tx, ssl->heap, DYNAMIC_TYPE_TLSX);
    info->tx = NULL;

    if (rxSz > 0) {
        info->rx = DtlsCidNew(exp + (2 * OPAQUE8_LEN), rxSz, ssl->heap);
        if (info->rx == NULL)
            return MEMORY_ERROR;
    }
    if (txSz > 0) {
        info->tx = DtlsCidNew(exp + idx, txSz, ssl->heap);
        if (info->tx == NULL)
            return MEMORY_ERROR;
    }
    idx += txSz;

    info->negotiated = 1;
    ssl->options.useDtlsCID = 1;

    return (int)idx;
}

void DtlsCidClear(WOLFSSL* ssl)
{
    if (ssl == NULL || DtlsCidGetInfo(ssl) == NULL)
        return;

    TLSX_Remove(&ssl->extensions, TLSX_CONNECTION_ID, ssl->heap);
    ssl->options.useDtlsCID = 0;
}
#endif /* WOLFSSL_SESSION_EXPORT */

#endif /* WOLFSSL_DTLS_CID */

byte DtlsGetCidTxSize(WOLFSSL* ssl)
{
#ifdef WOLFSSL_DTLS_CID
    unsigned int cidSz;
    int ret;
    ret = wolfSSL_dtls_cid_get_tx_size(ssl, &cidSz);
    if (ret != WOLFSSL_SUCCESS)
        return 0;
    return (byte)cidSz;
#else
    (void)ssl;
    return 0;
#endif
}

byte DtlsGetCidRxSize(WOLFSSL* ssl)
{
#ifdef WOLFSSL_DTLS_CID
    unsigned int cidSz;
    int ret;
    ret = wolfSSL_dtls_cid_get_rx_size(ssl, &cidSz);
    if (ret != WOLFSSL_SUCCESS)
        return 0;
    return (byte)cidSz;
#else
    (void)ssl;
    return 0;
#endif
}

byte wolfSSL_is_stateful(WOLFSSL* ssl)
{
    return (byte)(ssl != NULL ? ssl->options.dtlsStateful : 0);
}

#endif /* WOLFSSL_DTLS */

#endif /* WOLFCRYPT_ONLY */
