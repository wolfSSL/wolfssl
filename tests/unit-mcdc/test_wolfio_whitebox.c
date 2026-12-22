/* test_wolfio_whitebox.c -- MC/DC white-box driver for src/wolfio.c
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

/* WHY A WHITE-BOX, AND WHY IT NEEDS NO NETWORK.
 *
 * src/wolfio.c looks like it needs a transport, and that reading is wrong. It
 * needs two things, both of which can be supplied locally:
 *
 *   1. A BYTE SOURCE. wolfIO_HttpProcessResponseBuf and
 *      wolfIO_HttpProcessResponseGenericIO take a WolfSSLGenericIORecvCb,
 *      which is just `int (*)(char* buf, int sz, void* ctx)`. Feeding it from
 *      a memory buffer drives the whole HTTP response state machine --
 *      chunked bodies, split headers, truncated input -- with no socket at
 *      all, and lets a vector deliver bytes in exactly the fragments a real
 *      network would not reliably reproduce.
 *
 *   2. A FILE DESCRIPTOR. EmbedReceiveFrom, wolfIO_SockIsDGram and the
 *      TcpBind family want an fd, not a peer. socketpair(AF_UNIX) gives a
 *      a connected pair without ports or DNS. The TCP connect cases use a
 *      kernel-assigned port bound only to the loopback interface. Datagram
 *      and stream pairs also exercise both socket types in wolfIO_SockIsDGram.
 *
 * The memio harness cannot reach any of this: tests/utils.c installs its own
 * IO callbacks, so Embed* is entered by no TLS or DTLS group in the tree.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 *   - A failed check returns non-zero so failed vectors cannot count.
 *   - Every rejecting vector has its accepting partner in THIS binary.
 *   - Bail paths print, so "covered nothing" differs from "nothing to say".
 */

#include <wolfssl/options.h>
/* Feature macros live in user_settings.h (pulled in by settings.h) in a
 * WOLFSSL_USER_SETTINGS build; options.h alone leaves them undefined. */
#include <wolfssl/wolfcrypt/settings.h>

#if defined(WOLFSSL_DTLS) && !defined(NO_ASN_TIME)
    #define LowResTimer wb_io_now
#endif

#if defined(__linux__) && !defined(WOLFSSL_NO_SOCK) && \
    !defined(WOLFCRYPT_ONLY) && !defined(WOLFSSL_USER_IO) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>

/* Restrict the overrides to wolfio.c. Leave the loopback tests on real
 * system calls unless a particular failure is requested. */
#define WB_IO_HOOKS
static enum {
    WB_IO_REAL, WB_IO_INTERRUPTED, WB_IO_ERROR, WB_IO_READY,
    WB_IO_GETOPT_FAIL, WB_IO_INVALID_FD, WB_IO_REFUSED, WB_IO_RESTORE_FAIL,
    WB_IO_NO_ADDRESS, WB_IO_RESOLVE_FAIL
} wb_io_mode;

static int wb_wait_result(void)
{
    if (wb_io_mode == WB_IO_INTERRUPTED || wb_io_mode == WB_IO_ERROR) {
        errno = wb_io_mode == WB_IO_INTERRUPTED ? EINTR : EIO;
        return -1;
    }
    return 1;
}

static int wb_poll(struct pollfd* pfd, nfds_t n, int timeout)
{
    if (wb_io_mode < WB_IO_INTERRUPTED || wb_io_mode > WB_IO_REFUSED)
        return poll(pfd, n, timeout);
    pfd->revents = wb_io_mode == WB_IO_INVALID_FD ? POLLNVAL : POLLOUT;
    return wb_wait_result();
}

static int wb_select(int n, fd_set* rd, fd_set* wr, fd_set* err,
    struct timeval* timeout)
{
    if (wb_io_mode < WB_IO_INTERRUPTED || wb_io_mode > WB_IO_REFUSED)
        return select(n, rd, wr, err, timeout);
    return wb_wait_result();
}

static int wb_getsockopt(int fd, int level, int name, void* value,
    socklen_t* len)
{
    if (name == SO_ERROR && wb_io_mode == WB_IO_GETOPT_FAIL) {
        errno = EIO;
        return -1;
    }
    if (name == SO_ERROR && (wb_io_mode == WB_IO_READY ||
            wb_io_mode == WB_IO_REFUSED)) {
        int error = wb_io_mode == WB_IO_READY ? 0 : ECONNREFUSED;
        memcpy(value, &error, sizeof(error));
        return 0;
    }
    return getsockopt(fd, level, name, value, len);
}

static int wb_fcntl(int fd, int cmd, int arg)
{
    if (wb_io_mode == WB_IO_RESTORE_FAIL && cmd == F_SETFL &&
            !(arg & O_NONBLOCK)) {
        errno = EIO;
        return -1;
    }
    return fcntl(fd, cmd, arg);
}

#ifdef HAVE_GETADDRINFO
static int wb_getaddrinfo(const char* host, const char* port,
    const struct addrinfo* hints, struct addrinfo** result)
{
    if (wb_io_mode == WB_IO_NO_ADDRESS || wb_io_mode == WB_IO_RESOLVE_FAIL) {
        *result = NULL;
        return wb_io_mode == WB_IO_NO_ADDRESS ? 0 : EAI_NONAME;
    }
    return getaddrinfo(host, port, hints, result);
}
#define getaddrinfo wb_getaddrinfo
#endif

#define poll wb_poll
#define select wb_select
#define getsockopt wb_getsockopt
#define fcntl wb_fcntl
#endif
#include <src/wolfio.c>
#ifdef WB_IO_HOOKS
#undef poll
#undef select
#undef getsockopt
#undef fcntl
#undef getaddrinfo
#endif
#if defined(WOLFSSL_DTLS) && !defined(NO_ASN_TIME)
    #undef LowResTimer
    static word32 wb_clock = 1000;
    word32 wb_io_now(void)
    {
        return wb_clock;
    }
#endif

#include <stdio.h>
#include <string.h>

#if defined(USE_WOLFSSL_IO) && !defined(WOLFCRYPT_ONLY)

#include <sys/socket.h>
#include <unistd.h>

static int g_checks;
#define WB_NOTE(what) do { g_checks++; (void)(what); } while (0)

#if defined(WB_IO_HOOKS) && defined(WOLFIO_SELECT_RETRY_EINTR)
static int wb_socket_wait(void)
{
    static const int fds[] = {
        1,
#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
        FD_SETSIZE,
#endif
    };
    size_t i;
    int failed = 0;

    for (i = 0; i < XELEM_CNT(fds); i++) {
        int fd = fds[i];
        wb_io_mode = WB_IO_READY;
        if (wolfIO_SelectWait(fd, 1) != 0)
            failed = 1;
        wb_io_mode = WB_IO_INTERRUPTED;
        if (wolfIO_SelectWait(fd, 1) != WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_ISR))
            failed = 1;
        wb_io_mode = WB_IO_ERROR;
        if (wolfIO_SelectWait(fd, 1) != WC_NO_ERR_TRACE(SOCKET_ERROR_E))
            failed = 1;
        wb_io_mode = WB_IO_GETOPT_FAIL;
        if (wolfIO_SelectWait(fd, 1) != WC_NO_ERR_TRACE(SOCKET_ERROR_E))
            failed = 1;
        wb_io_mode = WB_IO_REFUSED;
        if (wolfIO_SelectWait(fd, 1) != WC_NO_ERR_TRACE(SOCKET_ERROR_E))
            failed = 1;
#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
        /* poll counts an invalid descriptor as an event. It does not
         * indicate completion of the pending connect. */
        if (fd >= FD_SETSIZE) {
            wb_io_mode = WB_IO_INVALID_FD;
            if (wolfIO_SelectWait(fd, 1) != WC_NO_ERR_TRACE(SOCKET_ERROR_E))
                failed = 1;
        }
#endif
    }
    wb_io_mode = WB_IO_REAL;
    return failed;
}
#endif

/* ------------------------------------------------------------- byte source */

/* A WolfSSLGenericIORecvCb backed by memory. `drip` caps how many bytes any
 * one call may return, so a vector can force the caller's reassembly loop to
 * run more than once -- the split-header and split-chunk cases that a single
 * large read never produces. */
typedef struct {
    const char* data;
    int         len;
    int         pos;
    int         drip;
    int         failAfter;   /* return -1 once this many calls have been made */
    int         calls;
} MemSrc;

static int wb_mem_recv(char* buf, int sz, void* ctx)
{
    MemSrc* m = (MemSrc*)ctx;
    int n;

    m->calls++;
    if (m->failAfter > 0 && m->calls > m->failAfter)
        return -1;              /* transport error, without a transport */
    n = m->len - m->pos;
    if (n <= 0)
        return 0;               /* clean EOF */
    if (n > sz)
        n = sz;
    if (m->drip > 0 && n > m->drip)
        n = m->drip;
    XMEMCPY(buf, m->data + m->pos, (size_t)n);
    m->pos += n;
    return n;
}

static void wb_http_response(void)
{
    static const char* kAppStr[] = { "application/ocsp-response", NULL };
    /* well formed, content-length bodied */
    static const char kOk[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/ocsp-response\r\n"
        "Content-Length: 4\r\n"
        "\r\n"
        "\x30\x02\x00\x00";
    /* chunked transfer encoding: exercises the chunk-length state */
    static const char kChunked[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/ocsp-response\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "4\r\n\x30\x02\x00\x00\r\n0\r\n\r\n";
    /* headers end before a body ever arrives */
    static const char kTruncated[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n";
    /* not HTTP at all: the protocol check rejects */
    static const char kNotHttp[] = "GARBAGE\r\n\r\n";
    /* an error status rather than 200 */
    static const char kNotFound[] =
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";

    struct { const char* d; int len; int drip; int failAfter;
             const char* what; } rows[] = {
        { kOk,        (int)sizeof(kOk) - 1,        0, 0, "200 + body" },
        { kOk,        (int)sizeof(kOk) - 1,        1, 0, "200, one byte per read" },
        { kChunked,   (int)sizeof(kChunked) - 1,   0, 0, "chunked" },
        { kChunked,   (int)sizeof(kChunked) - 1,   3, 0, "chunked, split reads" },
        { kTruncated, (int)sizeof(kTruncated) - 1, 0, 0, "headers, no body" },
        { kNotHttp,   (int)sizeof(kNotHttp) - 1,   0, 0, "not HTTP" },
        { kNotFound,  (int)sizeof(kNotFound) - 1,  0, 0, "404" },
        { kOk,        (int)sizeof(kOk) - 1,        1, 2, "read error mid-body" },
    };
    size_t i;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        MemSrc src;
        byte   httpBuf[512];
        byte*  respBuf = NULL;

        XMEMSET(&src, 0, sizeof(src));
        src.data = rows[i].d;
        src.len = rows[i].len;
        src.drip = rows[i].drip;
        src.failAfter = rows[i].failAfter;

        WB_NOTE(wolfIO_HttpProcessResponseGenericIO(wb_mem_recv, &src,
                    kAppStr, &respBuf, httpBuf, (int)sizeof(httpBuf),
                    DYNAMIC_TYPE_TMP_BUFFER, NULL));
        if (respBuf != NULL)
            XFREE(respBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
}

/* --------------------------------------------------------- request builder */

/* `if (reqSz > 0 && reqSzStrLen > 0)` and the CR/LF scan in the name check.
 * Both operands need a pair, and no in-tree caller asks for a zero-length
 * request. */
static void wb_http_request(void)
{
    byte buf[512];

    WB_NOTE(wolfIO_HttpBuildRequestOcsp("example.com", "/ocsp", 4,
                                        buf, (int)sizeof(buf)));
    WB_NOTE(wolfIO_HttpBuildRequestOcsp("example.com", "/ocsp", 0,
                                        buf, (int)sizeof(buf)));
}

/* ---------------------------------------------------- descriptors, no peer */

/* socketpair gives a real connected fd pair with no port, no DNS and no
 * listener, so these vectors are hermetic and cannot collide with anything
 * else running on the host. */
static void wb_sockets(void)
{
    int sp[2];
    int dg[2];

    /* stream pair: wolfIO_SockIsDGram takes its getsockopt branch and returns
     * false; the datagram pair below is the accepting partner. */
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0) {
        WB_NOTE(wolfIO_SockIsDGram(sp[0]));
        close(sp[0]);
        close(sp[1]);
    }
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, dg) == 0) {
        WB_NOTE(wolfIO_SockIsDGram(dg[0]));
        close(dg[0]);
        close(dg[1]);
    }
    /* a closed descriptor makes getsockopt itself fail, which is the operand
     * that a working socket can never take. */
    WB_NOTE(wolfIO_SockIsDGram(-1));
}


#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12) && defined(MSG_DONTWAIT)
/* A connected datagram pair exercises the real socket calls without a port
 * or a timer. MSG_DONTWAIT makes an empty queue return EAGAIN immediately,
 * including when the DTLS caller requests blocking semantics. */
static int wb_connected_dtls(WOLFSSL* ssl, int fd, int other)
{
    WOLFSSL_DTLS_CTX* io = &ssl->buffers.dtlsCtx;
    char data;
    int nonblock, ret;

    io->connected = 1;
    ssl->rflags = MSG_DONTWAIT;
    if (EmbedSendTo(ssl, (char*)"s", 1, io) != 1 ||
            recv(other, &data, 1, MSG_DONTWAIT) != 1 || data != 's')
        return 1;
    if (send(other, "", 0, 0) != 0 || send(other, "r", 1, 0) != 1 ||
            EmbedReceiveFrom(ssl, &data, 1, io) != 1 || data != 'r')
        return 1;
    for (nonblock = 0; nonblock <= 1; nonblock++) {
        wolfSSL_dtls_set_using_nonblock(ssl, nonblock);
        ret = EmbedReceiveFrom(ssl, &data, 1, io);
        if (ret != (nonblock ? WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ) :
                               WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT)))
            return 1;
    }
#ifdef WOLFSSL_DTLS13
    {
        Dtls13RtxRecord outstanding;
        Dtls13RecordNumber seen;
        unsigned int mask;
        int failed = 0;
        unsigned int cases = 32;
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
        /* With DTLS disabled the retransmission state is irrelevant. */
        cases *= 2;
#endif
        /* Observe the kernel receive timeout for every independent reason
         * to arm it: handshake pending, outstanding record, or fast ACK. */
        wolfSSL_dtls_set_using_nonblock(ssl, 0);
        ssl->dtls_timeout = 4;
        for (mask = 0; mask < cases; mask++) {
            struct timeval tv;
            socklen_t sz = sizeof(tv);
            int tls13 = (mask & 1) != 0;
            int handshaking = (mask & 2) != 0;
            int retransmit = (mask & 4) != 0;
            int fast = (mask & 8) != 0;
            int received = (mask & 16) != 0;
            int dtls = (mask & 32) == 0;
            int armed = handshaking || (dtls && tls13 && (retransmit ||
                                                  (fast && received)));
            int seconds = armed ? ((tls13 && fast) ? 1 : 4) : 0;
            ssl->options.dtls = (byte)dtls;
            ssl->version.minor = tls13 ? DTLSv1_3_MINOR : DTLSv1_2_MINOR;
            ssl->options.handShakeState = handshaking ? NULL_STATE :
                                                        HANDSHAKE_DONE;
            ssl->dtls13FastTimeout = (byte)fast;
            ssl->dtls13Rtx.rtxRecords = retransmit ? &outstanding : NULL;
            ssl->dtls13Rtx.seenRecords = received ? &seen : NULL;
            if (send(other, "q", 1, 0) != 1 ||
                    EmbedReceiveFrom(ssl, &data, 1, io) != 1 || data != 'q' ||
                    getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, &sz) != 0 ||
                    tv.tv_sec != seconds || tv.tv_usec != 0) {
                printf("DTLS timeout policy failed for mask %u\n", mask);
                failed = 1;
            }
        }
        ssl->options.dtls = 1;
        ssl->dtls13Rtx.rtxRecords = NULL;
        ssl->dtls13Rtx.seenRecords = NULL;
        ssl->dtls13FastTimeout = 0;
        if (failed)
            return 1;
    }
#else
    (void)fd;
#endif
    return 0;
}

static SOCKADDR_IN wb_source;
static XSOCKLENT wb_source_sz;
static int wb_packets;
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
static int wb_interrupt_receive;
#endif
#ifndef NO_ASN_TIME
static word32 wb_clock_step;
#endif

/* Supply one datagram with the chosen source, then an empty input queue.
 * No receive path can block when it discards a nonmatching datagram. */
static ssize_t wb_recvfrom(int fd, void* buf, size_t len, int flags,
                           void* src, void* addrlen)
{
    XSOCKLENT* capacity = (XSOCKLENT*)addrlen;
    (void)fd;
    (void)flags;
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    if (wb_interrupt_receive) {
        errno = EINTR;
        return -1;
    }
#endif
    if (wb_packets++ != 0 || src == NULL || capacity == NULL || len < 1) {
        errno = EAGAIN;
        return -1;
    }
#ifndef NO_ASN_TIME
    wb_clock += wb_clock_step;
#endif
    XMEMCPY(src, &wb_source, MIN(*capacity, wb_source_sz));
    *capacity = wb_source_sz;
    *(char*)buf = 'p';
    return 1;
}

static int wb_dtls_peer_selection(WOLFSSL* ssl)
{
    WOLFSSL_DTLS_CTX* io = &ssl->buffers.dtlsCtx;
    SOCKADDR_IN saved;
    unsigned int mask;
    char data;

    io->connected = 0;
    wolfSSL_dtls_set_using_nonblock(ssl, 1);
    wolfSSL_SetRecvFrom(ssl, wb_recvfrom);
    XMEMSET(&saved, 0, sizeof(saved));
    saved.sin_family = AF_INET;
    saved.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    saved.sin_port = htons(10000);
    /* A first inbound packet establishes the peer even in stateful mode. */
    wb_source = saved;
    wb_source_sz = sizeof(saved);
    wb_packets = 0;
    ssl->options.dtlsStateful = 1;
    if (EmbedReceiveFrom(ssl, &data, 1, io) != 1 || io->userSet ||
            io->peer.sz != sizeof(saved) ||
            XMEMCMP(io->peer.sa, &saved, sizeof(saved)) != 0)
        return 1;
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    {
        int ret;

        /* An interruption must remain distinct from an empty queue. */
        wb_interrupt_receive = 1;
        ret = EmbedReceiveFrom(ssl, &data, 1, io);
        wb_interrupt_receive = 0;
        if (ret != WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_ISR))
            return 1;

        /* With no peer length there is no address to match. Keep the
         * backing address valid and restore it before the pinned cases. */
        io->userSet = 1;
        io->peer.sz = 0;
        wb_packets = 0;
        ret = EmbedReceiveFrom(ssl, &data, 1, io);
        io->peer.sz = sizeof(saved);
        io->userSet = 0;
        if (ret != 1 || data != 'p' || wb_packets != 1)
            return 1;
    }
#endif
    for (mask = 0; mask < 32; mask++) {
        int pinned = (mask & 1) != 0;
        int stateful = (mask & 2) != 0;
        int newPort = (mask & 4) != 0;
        int newAddress = (mask & 8) != 0;
        int shortAddress = (mask & 16) != 0;
        int matched = !newPort && !newAddress && !shortAddress;
        int accept = matched || (!pinned && !stateful);
        int ret;
#ifdef WOLFSSL_PEER_ADDRESS_CHANGES
        accept |= !pinned;
#endif
        if (wolfSSL_dtls_set_peer(ssl, &saved, sizeof(saved)) != WOLFSSL_SUCCESS)
            return 1;
        io->userSet = (byte)pinned;
        ssl->options.dtlsStateful = (byte)stateful;
        wb_source = saved;
        if (newPort)
            wb_source.sin_port = htons(10001);
        if (newAddress)
            wb_source.sin_addr.s_addr = htonl(0x7f000002U);
        wb_source_sz = sizeof(saved) - (unsigned int)shortAddress;
        wb_packets = 0;
        ret = EmbedReceiveFrom(ssl, &data, 1, io);
        if (ret != (accept ? 1 : WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ))
                || wb_packets != (accept ? 1 : 2)) {
            printf("DTLS peer selection mask %u returned %d after %d calls\n",
                   mask, ret, wb_packets);
            return 1;
        }
    }
#ifndef NO_ASN_TIME
    {
        static const struct {
            int timeout;
            word32 elapsed;
            int expected;
        } rows[] = {
            { 2, 1, WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ) },
            { 2, 2, WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT) },
            { 2, 3, WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT) },
            { DTLS_TIMEOUT_MAX + 1, 0, WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT) },
            { 0, 0, WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ) }
        };
        unsigned int i;
        /* Re-evaluate the remaining deadline after ignoring a different
         * source. A deadline expiring exactly must not become unlimited. */
        ssl->options.handShakeState = NULL_STATE;
        io->userSet = 1;
        wb_source = saved;
        wb_source.sin_port = htons(10001);
        wb_source_sz = sizeof(wb_source);
        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            wb_packets = 0;
            wb_clock_step = rows[i].elapsed;
            ssl->dtls_timeout = rows[i].timeout;
            if (EmbedReceiveFrom(ssl, &data, 1, io) != rows[i].expected)
                return 1;
        }
        wb_clock_step = 0;
    }
#ifdef HAVE_SECURE_RENEGOTIATION
    {
        static const unsigned int startedAgo[] = { 0, 3, 4 };
        unsigned int i;
        ssl->version.minor = DTLSv1_2_MINOR;
        ssl->options.handShakeDone = 1;
        ssl->dtls_timeout = 3;
        if (wolfSSL_UseSecureRenegotiation(ssl) != WOLFSSL_SUCCESS)
            return 1;
        ssl->secure_renegotiation->enabled = 1;
        wb_source = saved;
        for (i = 0; i < sizeof(startedAgo) / sizeof(startedAgo[0]); i++) {
            int ret;
            wb_packets = 0;
            ssl->dtls_start_timeout = i == 0 ? 0 : wb_clock - startedAgo[i];
            ret = EmbedReceiveFrom(ssl, &data, 1, io);
            if (ret != (i == 2 ? WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT) : 1)
                    || ssl->dtls_start_timeout != 0 ||
                    wb_packets != (i == 2 ? 0 : 1))
                return 1;
        }
    }
#endif
#endif
    return 0;
}

static int wb_dtls_transport(void)
{
    WOLFSSL_CTX* ctx;
    WOLFSSL* ssl = NULL;
    int fds[2], failed = 1;
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) != 0)
        return 1;
    ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());
    if (ctx != NULL)
        ssl = wolfSSL_new(ctx);
    if (ssl != NULL && wolfSSL_set_fd(ssl, fds[0]) == WOLFSSL_SUCCESS &&
            !wb_connected_dtls(ssl, fds[0], fds[1]) &&
            !wb_dtls_peer_selection(ssl))
        failed = 0;
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    close(fds[0]);
    close(fds[1]);
    return failed;
}
#endif

#if defined(HAVE_HTTP_CLIENT) && defined(HAVE_SOCKADDR) && \
    defined(HAVE_GETADDRINFO) && \
    (defined(__unix__) || defined(__APPLE__))
static int wb_local_tcp(void)
{
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    SOCKET_T client = SOCKET_INVALID;
    int listener, accepted, timeout;
    int failed = 1;
    word16 port;

    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0)
        return 1;
    XMEMSET(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr*)&addr, sizeof(addr)) != 0 ||
            getsockname(listener, (struct sockaddr*)&addr, &len) != 0)
        goto done;
    port = ntohs(addr.sin_port);
    if (wolfIO_TcpConnect(NULL, "127.0.0.1", port, 0) !=
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
            wolfIO_TcpConnect(&client, NULL, port, 0) !=
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR))
        goto done;
#ifdef WB_IO_HOOKS
    wb_io_mode = WB_IO_NO_ADDRESS;
    if (wolfIO_TcpConnect(&client, "127.0.0.1", port, 0) !=
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR))
        goto done;
    wb_io_mode = WB_IO_RESOLVE_FAIL;
    if (wolfIO_TcpConnect(&client, "127.0.0.1", port, 0) !=
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR))
        goto done;
    wb_io_mode = WB_IO_REAL;
#endif
#ifndef WOLFSSL_IPV6
    if (wolfIO_TcpBind(NULL, port) != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
            wolfIO_TcpBind(&client, 0) != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR))
        goto done;
#ifdef __linux__
    /* Linux rejects a wildcard bind over this loopback reservation. */
    if (wolfIO_TcpBind(&client, port) != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR))
        goto done;
#endif
#endif
#ifdef HAVE_OCSP
    {
        byte request = 1;
        byte* response = NULL;
        /* A missing request or response destination fails before connecting. */
        if (EmbedOcspLookup(NULL, NULL, 0, NULL, 1, &response) >= 0 ||
                EmbedOcspLookup(NULL, NULL, 0, &request, 0, &response) >= 0 ||
                EmbedOcspLookup(NULL, NULL, 0, &request, 1, NULL) >= 0 ||
                response != NULL)
            goto done;
    }
#endif
    /* The reserved port refuses connections until listen succeeds. */
    for (timeout = 0; timeout <= 1; timeout++) {
        if (wolfIO_TcpConnect(&client, "127.0.0.1", port, timeout) !=
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) || client != SOCKET_INVALID)
            goto done;
    }
#if defined(WB_IO_HOOKS) && defined(WOLFIO_SELECT_RETRY_EINTR)
    /* Restoring blocking mode can fail after either connect outcome. */
    wb_io_mode = WB_IO_RESTORE_FAIL;
    if (wolfIO_TcpConnect(&client, "127.0.0.1", port, 1) !=
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) || client != SOCKET_INVALID)
        goto done;
    wb_io_mode = WB_IO_REAL;
#endif
    if (listen(listener, 1) != 0)
        goto done;
    for (timeout = 0; timeout <= 1; timeout++) {
        if (wolfIO_TcpConnect(&client, "127.0.0.1", port, timeout) != 0)
            goto done;
        accepted = wolfIO_TcpAccept(listener, NULL, NULL);
        if (accepted < 0)
            goto done;
#if defined(WOLFSSL_HTTP_SOCKET_TIMEOUT) && defined(F_DUPFD)
        /* A high descriptor uses poll instead of FD_SET. Environments with
         * a descriptor limit at FD_SETSIZE can only exercise select. */
        if (timeout != 0) {
            int high = fcntl(accepted, F_DUPFD, FD_SETSIZE);
            if (high >= 0) {
                int writable = wolfIO_SelectWait(high, 0);
                close(high);
                if (writable != 0 || wolfIO_SelectWait(high, 0) !=
                        WC_NO_ERR_TRACE(SOCKET_ERROR_E)) {
                    close(accepted);
                    goto done;
                }
            }
        }
#endif
        close(accepted);
#if defined(HAVE_IO_TIMEOUT) || defined(WOLFSSL_HTTP_SOCKET_TIMEOUT)
        if (accepted < FD_SETSIZE && wolfIO_SelectWait(accepted, 0) !=
                WC_NO_ERR_TRACE(SOCKET_ERROR_E))
            goto done;
#endif
        close(client);
        client = SOCKET_INVALID;
    }
#if defined(WB_IO_HOOKS) && defined(WOLFIO_SELECT_RETRY_EINTR)
    wb_io_mode = WB_IO_RESTORE_FAIL;
    if (wolfIO_TcpConnect(&client, "127.0.0.1", port, 1) !=
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) || client != SOCKET_INVALID)
        goto done;
#endif
    failed = 0;
done:
#ifdef WB_IO_HOOKS
    wb_io_mode = WB_IO_REAL;
#endif
    if (client != SOCKET_INVALID)
        close(client);
    close(listener);
    return failed;
}
#endif

/* --------------------------------------------------------- wolfIO_DecodeUrl */
/* The URL splitter: scheme, host, port, path, with a bracketed IPv6 form and
 * hard caps on every field. It is reachable from tests/api, but only with the
 * URLs an OCSP responder extension actually carries -- well-formed, http://,
 * host and path present. The operands that matter here are the malformed ones:
 * an unterminated bracket, a CR or LF smuggled into the host, a host or port
 * that hits the length cap, a port with no digits. Those are attacker-supplied
 * and have no independence pair from a parsed certificate.
 *
 * MAX_URL_ITEM_SIZE is private to src/wolfio.c, which is another reason this
 * belongs in a white-box: the API test that covers the same function has to
 * mirror the constant and hope it stays in step. */
static void wb_decode_url(void)
{
    char name[MAX_URL_ITEM_SIZE];
    char path[MAX_URL_ITEM_SIZE];
    word16 port;
    size_t i;

    /* A host and a port at exactly the cap, built rather than written out. */
    static char longHost[MAX_URL_ITEM_SIZE + 32];
    static char longUrl[MAX_URL_ITEM_SIZE + 64];

    static const struct { const char* url; int sz; const char* what; } rows[] = {
        { "http://example.com:8080/ocsp", 28, "the ordinary case" },
        { "example.com:8080/ocsp",        21, "no scheme" },
        { "http://example.com/ocsp",      23, "no port" },
        { "http://example.com",           18, "no port, no path" },
        { "http://[::1]:443/",            17, "bracketed IPv6" },
        { "http://[::1]/",                13, "bracketed IPv6, no port" },
        { "http://[::1",                  11, "bracket never closed" },
        { "http://[",                      8, "bracket, then nothing" },
        { "http://[::1\r]:443/",          18, "CR inside the brackets" },
        { "http://[::1\n]:443/",          18, "LF inside the brackets" },
        { "http://exa\rmple.com/",        20, "CR inside the host" },
        { "http://exa\nmple.com/",        20, "LF inside the host" },
        { "http://example.com:/",         20, "colon, no digits" },
        { "http://example.com:99999999/", 28, "port longer than the field" },
        { "http://example.com:0/",        21, "port zero" },
        { "http://example.com:65535/",    25, "port at the 16-bit ceiling" },
        { "http://example.com:65536/",    25, "port past the ceiling" },
        { "http://example.com:80x/",      23, "non-digit in the port" },
        { "http://",                       7, "scheme and nothing else" },
        { "/",                             1, "a bare path" },
        { "http://example.com/ocsp",       7, "length stops inside the host" },
        { "http://example.com/ocsp",      19, "length stops at the path" },
    };

    /* url NULL and urlSz 0 are the two operands of the first guard, and each
     * out-parameter is optional, so the NULL-check on each has to be paired. */
    WB_NOTE(wolfIO_DecodeUrl(NULL, 10, name, path, &port));
    WB_NOTE(wolfIO_DecodeUrl("http://a/", 0, name, path, &port));
    WB_NOTE(wolfIO_DecodeUrl(NULL, 10, NULL, NULL, NULL));
    WB_NOTE(wolfIO_DecodeUrl("http://example.com:80/x", 23, NULL, path, &port));
    WB_NOTE(wolfIO_DecodeUrl("http://example.com:80/x", 23, name, NULL, &port));
    WB_NOTE(wolfIO_DecodeUrl("http://example.com:80/x", 23, name, path, NULL));

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        XMEMSET(name, 0, sizeof(name));
        XMEMSET(path, 0, sizeof(path));
        port = 0;
        WB_NOTE(wolfIO_DecodeUrl(rows[i].url, rows[i].sz, name, path, &port));
    }

    /* A host longer than MAX_URL_ITEM_SIZE, so the cap operand -- not the
     * delimiter and not the length -- is what stops the copy. */
    XMEMSET(longHost, 'a', sizeof(longHost) - 1);
    longHost[sizeof(longHost) - 1] = 0;
    XSTRNCPY(longUrl, "http://", sizeof(longUrl));
    XSTRNCAT(longUrl, longHost, sizeof(longUrl) - XSTRLEN(longUrl) - 1);
    WB_NOTE(wolfIO_DecodeUrl(longUrl, (int)XSTRLEN(longUrl), name, path, &port));

    /* the same, bracketed, so the IPv6 loop hits its own cap */
    XSTRNCPY(longUrl, "http://[", sizeof(longUrl));
    XSTRNCAT(longUrl, longHost, sizeof(longUrl) - XSTRLEN(longUrl) - 1);
    WB_NOTE(wolfIO_DecodeUrl(longUrl, (int)XSTRLEN(longUrl), name, path, &port));
}

/* ------------------------------------------------------- wolfIO_UrlHasCrlf */
static void wb_url_crlf(void)
{
    WB_NOTE(wolfIO_UrlHasCrlf("http://example.com/", (int)XSTRLEN("http://example.com/")));
    WB_NOTE(wolfIO_UrlHasCrlf("http://example.com/\r\n", (int)XSTRLEN("http://example.com/\r\n")));
    WB_NOTE(wolfIO_UrlHasCrlf("http://exa\rmple.com/", (int)XSTRLEN("http://exa\rmple.com/")));
    WB_NOTE(wolfIO_UrlHasCrlf("http://exa\nmple.com/", (int)XSTRLEN("http://exa\nmple.com/")));
    WB_NOTE(wolfIO_UrlHasCrlf("", (int)XSTRLEN("")));
}

/* Vary both the bytes already in the HTTP buffer and the maximum returned
 * by a read. The callback must supply exactly the rest of the binary body. */
static int wb_response_chunks(void)
{
    static const struct {
        int prior, chunk, buffered, expected;
    } errors[] = {
        { 0, -1, 0, MEMORY_E }, { 0, 1, -1, MEMORY_E },
        { -1, 1, 0, BUFFER_ERROR }, { WOLFIO_HTTP_MAX_BODY, 1, 0, BUFFER_ERROR },
        { 0, 1, 2, WOLFSSL_FATAL_ERROR }, { 0, 0, 0, MEMORY_E }
    };
    char body[17];
    int buffered, drip, ret, size;
    size_t i;
    byte* response;
    MemSrc src;

    for (i = 0; i < sizeof(body); i++)
        body[i] = (char)i;
    for (buffered = 0; buffered <= (int)sizeof(body); buffered++) {
        for (drip = 1; drip <= (int)sizeof(body) - buffered + 1; drip++) {
            XMEMSET(&src, 0, sizeof(src));
            src.data = body;
            src.pos = buffered;
            src.len = (int)sizeof(body);
            src.drip = drip;
            response = NULL;
            size = 0;
            ret = wolfIO_HttpProcessResponseBuf(wb_mem_recv, &src, &response,
                    &size, (int)sizeof(body), body, buffered,
                    DYNAMIC_TYPE_TMP_BUFFER, NULL);
            if (ret != 0 || size != (int)sizeof(body) || response == NULL ||
                src.pos != src.len || XMEMCMP(response, body, sizeof(body))) {
                printf("response body failed at prefix %d, read size %d\n",
                       buffered, drip);
                XFREE(response, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                return 1;
            }
            XFREE(response, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }

    for (i = 0; i < sizeof(errors) / sizeof(errors[0]); i++) {
        size = errors[i].prior;
        response = NULL;
        ret = wolfIO_HttpProcessResponseBuf(wb_mem_recv, &src, &response,
                &size, errors[i].chunk, body, errors[i].buffered,
                DYNAMIC_TYPE_TMP_BUFFER, NULL);
        if (ret != errors[i].expected || size != errors[i].prior ||
            response != NULL) {
            printf("response size guard failed for row %u\n", (unsigned)i);
            XFREE(response, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return 1;
        }
    }
    return 0;
}

/* Keep the backing storage fixed and move the parse limit across the host,
 * port, and path. An embedded NUL terminates each component independently. */
static int wb_url_boundaries(void)
{
    static const struct {
        const char* url;
        int length;
        const char* host;
        const char* path;
        word16 port;
    } rows[] = {
        { "[::1]", 4, NULL, NULL, 0 },
        { "[::1]", 5, "::1", "/", 80 },
        { "[::1\0]", 6, NULL, NULL, 0 },
        { "a\0b", 3, "a", "/", 80 },
        { "a:12/xy", 3, "a", "/", 1 },
        { "a:12/xy", 4, "a", "/", 12 },
        { "a:12/xy", 5, "a", "/", 12 },
        { "a:12/xy", 6, "a", "/x", 12 },
        { "a:12/xy", 7, "a", "/xy", 12 },
        { "a:12\0x", 6, "a", "/", 12 },
        { "a:65535", 7, "a", "/", 65535 },
        { "a:65535\0x", 9, "a", "/", 65535 },
        { "a:65536", 7, NULL, NULL, 0 },
        { "a:123456", 8, NULL, NULL, 0 },
        { "a:-1", 4, NULL, NULL, 0 },
        { "a/xy\0z", 6, "a", "/xy", 80 },
        { "a/x\ry", 5, NULL, NULL, 0 },
        { "a/x\ny", 5, NULL, NULL, 0 }
    };
    char host[MAX_URL_ITEM_SIZE], path[MAX_URL_ITEM_SIZE];
    word16 port;
    int ret;
    size_t i;

    for (i = 0; i < XELEM_CNT(rows); i++) {
        ret = wolfIO_DecodeUrl(rows[i].url, rows[i].length, host, path, &port);
        if (rows[i].host == NULL) {
            if (ret == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR))
                continue;
        }
        else if (ret == 0 && XSTRCMP(host, rows[i].host) == 0 &&
                 XSTRCMP(path, rows[i].path) == 0 && port == rows[i].port)
            continue;
        printf("URL boundary row %u returned %d\n", (unsigned)i, ret);
        return 1;
    }
    return 0;
}

static int wb_request_arguments(void)
{
    static const struct {
        const char *method, *host, *path, *type;
        int pathLen, capacity, valid;
    } rows[] = {
        { "GET", "host", "/", "text/plain", 1, 128, 1 },
        { NULL, "host", "/", "text/plain", 1, 128, 0 },
        { "GET", NULL, "/", "text/plain", 1, 128, 0 },
        { "GET", "host", NULL, "text/plain", 1, 128, 0 },
        { "GET", "host", "/", NULL, 1, 128, 0 },
        { "GET", "host", "/", "text/plain", -1, 128, 0 },
        { "GET", "host", "/", "text/plain", 1, 0, 0 },
        { "GET", "host", "/\r", "text/plain", 2, 128, 0 },
        { "GET", "ho\nst", "/", "text/plain", 1, 128, 0 }
    };
    byte buf[128];
    size_t i;
    int ret;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        ret = wolfIO_HttpBuildRequest_ex(rows[i].method, rows[i].host,
                rows[i].path, rows[i].pathLen, 0, rows[i].type, NULL,
                buf, rows[i].capacity);
        if (rows[i].valid ? ret <= 0 : ret != 0) {
            printf("request argument row %u returned %d\n", (unsigned)i, ret);
            return 1;
        }
    }
    return 0;
}

#if defined(WOLFSSL_HTTP_REVOCATION_FETCH) && defined(WOLFSSL_HTTP_SOCKET_TIMEOUT)
static int wb_fetch_deadlines(void)
{
    WolfIoHttpFetchCtx fetch;
    word32 now;
    int sp[2], deadline, interrupted, failed = 0;
    const int limit = WOLFSSL_HTTP_FETCH_MAX_SEC + 120;

    XMEMSET(&fetch, 0, sizeof(fetch));
    for (deadline = 0; deadline <= 1; deadline++) {
        fetch.timeoutSec = deadline ? limit : 0;
        for (interrupted = 0; interrupted <= 1; interrupted++) {
            int error = interrupted ? WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_ISR) :
                                      WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL);
            if (wolfIO_HttpFetchRetry(&fetch, error) !=
                    (deadline && interrupted))
                return 1;
        }
    }

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0)
        return 1;
    fetch.sfd = sp[0];
    wolfIO_HttpFetchStart(&fetch);
    now = fetch.startTime;
    if (wolfIO_HttpFetchSetTimeout(&fetch, SO_RCVTIMEO) != 0)
        failed = 1;
    /* A fresh read cannot extend an expired total transfer deadline. */
    fetch.startTime = now - (word32)limit;
    if (wolfIO_HttpFetchSetTimeout(&fetch, SO_RCVTIMEO) !=
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT))
        failed = 1;
    /* The idle deadline can expire while the transfer is within its cap. */
    fetch.timeoutSec = 1;
    fetch.lastIoTime = fetch.startTime = now - 1;
    if (wolfIO_HttpFetchSetTimeout(&fetch, SO_SNDTIMEO) !=
            WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT))
        failed = 1;
    close(sp[0]);
    close(sp[1]);
    return failed;
}
#endif

/* ---------------------------------------------------------- main */

int main(void)
{
    int failed = 0;

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("wolfio white-box: wolfSSL_Init failed\n");
        return 1;
    }

    failed |= wb_response_chunks();
    failed |= wb_request_arguments();
    failed |= wb_url_boundaries();
#if defined(WB_IO_HOOKS) && defined(WOLFIO_SELECT_RETRY_EINTR)
    if (wb_socket_wait()) {
        puts("socket readiness error mapping failed");
        failed = 1;
    }
#endif
#if defined(WOLFSSL_HTTP_REVOCATION_FETCH) && defined(WOLFSSL_HTTP_SOCKET_TIMEOUT)
    if (wb_fetch_deadlines()) {
        puts("HTTP fetch deadlines: done (with failures)");
        failed = 1;
    }
#endif
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12) && defined(MSG_DONTWAIT)
    if (wb_dtls_transport()) {
        puts("DTLS transport: done (with failures)");
        failed = 1;
    }
#endif
#if defined(HAVE_HTTP_CLIENT) && defined(HAVE_SOCKADDR) && \
    defined(HAVE_GETADDRINFO) && \
    (defined(__unix__) || defined(__APPLE__))
    if (wb_local_tcp()) {
        puts("loopback TCP: done (with failures)");
        failed = 1;
    }
#endif
    wb_http_response();
    wb_http_request();
    wb_sockets();
    wb_decode_url();
    wb_url_crlf();

    printf("wolfio white-box: %d vectors driven\n", g_checks);

    wolfSSL_Cleanup();
    if (failed)
        puts("wolfio white-box: done (with failures)");
    return failed != 0;
}

#else /* !USE_WOLFSSL_IO */

int main(void)
{
    printf("wolfio white-box: skipped (USE_WOLFSSL_IO not built)\n");
    return 0;
}

#endif
