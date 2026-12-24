/* wolfio.c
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


#ifndef WOLFSSL_STRERROR_BUFFER_SIZE
#define WOLFSSL_STRERROR_BUFFER_SIZE 256
#endif

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#ifndef WOLFCRYPT_ONLY

#if defined(HAVE_ERRNO_H) && defined(WOLFSSL_NO_SOCK) && \
    (defined(USE_WOLFSSL_IO) || defined(HAVE_HTTP_CLIENT))
    /* error codes are needed for TranslateIoReturnCode() and
     * wolfIO_TcpConnect() even if defined(WOLFSSL_NO_SOCK), which inhibits
     * inclusion of errno.h by wolfio.h.
     */
    #include <errno.h>
#endif

#include <wolfssl/internal.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfio.h>
#include <wolfssl/wolfcrypt/logging.h>


#ifdef NUCLEUS_PLUS_2_3
/* Holds last Nucleus networking error number */
int Nucleus_Net_Errno;
#endif

#if defined(USE_WOLFSSL_IO) || defined(HAVE_HTTP_CLIENT)
    #ifdef USE_WINDOWS_API
        #include <winsock2.h>
    #else
        #if defined(WOLFSSL_LWIP)
        #elif defined(ARDUINO)
        #elif defined(FREESCALE_MQX)
        #elif defined(FREESCALE_KSDK_MQX)
        #elif (defined(WOLFSSL_MDK_ARM) || defined(WOLFSSL_KEIL_TCP_NET))
        #elif defined(WOLFSSL_CMSIS_RTOS)
        #elif defined(WOLFSSL_CMSIS_RTOSv2)
        #elif defined(WOLFSSL_TIRTOS)
        #elif defined(FREERTOS_TCP)
        #elif defined(WOLFSSL_IAR_ARM)
        #elif defined(HAVE_NETX_BSD)
        #elif defined(WOLFSSL_VXWORKS)
        #elif defined(WOLFSSL_NUCLEUS_1_2)
        #elif defined(WOLFSSL_LINUXKM)
            /* the requisite linux/net.h is included in wc_port.h, with incompatible warnings masked out. */
        #elif defined(WOLFSSL_ATMEL)
        #elif defined(INTIME_RTOS)
            #include <netdb.h>
        #elif defined(WOLFSSL_PRCONNECT_PRO)
            #include <netdb.h>
            #include <sys/ioctl.h>
        #elif defined(WOLFSSL_SGX)
        #elif defined(WOLFSSL_DEOS)
        #elif defined(WOLFSSL_ZEPHYR)
        #elif defined(MICROCHIP_PIC32)
        #elif defined(HAVE_NETX)
        #elif defined(FUSION_RTOS)
        #elif !defined(WOLFSSL_NO_SOCK)
            #if defined(HAVE_RTP_SYS)
            #elif defined(EBSNET)
            #elif defined(NETOS)
            #elif !defined(DEVKITPRO) \
                    && !defined(WOLFSSL_WICED) \
                    && !defined(WOLFSSL_GNRC) && !defined(WOLFSSL_RIOT_OS)
                #ifdef HAVE_NETDB_H
                    #include <netdb.h>
                #endif
                #ifdef __PPU
                    #include <netex/errno.h>
                #else
                    #ifdef HAVE_SYS_IOCTL_H
                        #include <sys/ioctl.h>
                    #endif
                #endif
            #endif
        #endif

    #endif /* USE_WINDOWS_API */
#endif /* defined(USE_WOLFSSL_IO) || defined(HAVE_HTTP_CLIENT) */


#if defined(HAVE_HTTP_CLIENT)
    #include <stdlib.h>   /* strtol() */
#endif

/*
Possible IO enable options:
 * WOLFSSL_USER_IO:     Disables default Embed* callbacks and     default: off
                        allows user to define their own using
                        wolfSSL_CTX_SetIORecv and wolfSSL_CTX_SetIOSend
 * USE_WOLFSSL_IO:      Enables the wolfSSL IO functions          default: on
 * HAVE_HTTP_CLIENT:    Enables HTTP client API's                 default: off
                                     (unless HAVE_OCSP or HAVE_CRL_IO defined)
 * HAVE_IO_TIMEOUT:     Enables support for connect timeout       default: off
 *
 * DTLS_RECEIVEFROM_NO_TIMEOUT_ON_INVALID_PEER: This flag has effect only if
 * ASN_NO_TIME is enabled. If enabled invalid peers messages are ignored
 * indefinitely. If not enabled EmbedReceiveFrom will return timeout after
 * DTLS_RECEIVEFROM_MAX_INVALID_PEER number of packets from invalid peers. When
 * enabled, without a timer, EmbedReceivefrom can't check if the timeout is
 * expired and it may never return under a continuous flow of invalid packets.
 *                                                                default: off
 */


/* if user writes own I/O callbacks they can define WOLFSSL_USER_IO to remove
   automatic setting of default I/O functions EmbedSend() and EmbedReceive()
   but they'll still need SetCallback xxx() at end of file
*/

#if defined(NO_ASN_TIME) && !defined(DTLS_RECEIVEFROM_NO_TIMEOUT_ON_INVALID_PEER) \
  && !defined(DTLS_RECEIVEFROM_MAX_INVALID_PEER)
#define DTLS_RECEIVEFROM_MAX_INVALID_PEER 10
#endif

#if defined(USE_WOLFSSL_IO) || defined(HAVE_HTTP_CLIENT)

static WC_INLINE int wolfSSL_LastError(int err, SOCKET_T sd)
{
    (void)sd;

    if (err > 0)
        return 0;

#ifdef USE_WINDOWS_API
    return WSAGetLastError();
#elif defined(EBSNET)
    return xn_getlasterror();
#elif defined(WOLFSSL_LINUXKM)
    return -err; /* Return provided error value with corrected sign. */
#elif defined(WOLFSSL_EMNET)
    /* Any negative recv/send return is a SOCKET_ERROR sentinel under
     * emNET; the canonical IP_ERR_* lives in the socket SO_ERROR.
     * Retrieving it via IP_SOCK_getsockopt works across both emNET
     * integrator conventions (native: recv returns IP_ERR_* directly;
     * POSIX facade: recv returns -1 with errno set). If the lookup
     * itself fails, fall back to IP_ERR_FAULT rather than returning
     * the raw -1 sentinel - the latter matches no SOCKET_E* constant
     * and would regress into WOLFSSL_CBIO_ERR_GENERAL. */
    if (err < 0) {
        int sock_err = err;
        if (IP_SOCK_getsockopt(sd, SOL_SOCKET, SO_ERROR, &sock_err,
                               (int)sizeof(sock_err)) == 0) {
            err = sock_err;
        }
        else if (err == -1) {
            err = IP_ERR_FAULT;
        }
    }
    return err;
#elif defined(FUSION_RTOS)
    #include <fclerrno.h>
    return FCL_GET_ERRNO;
#elif defined(NUCLEUS_PLUS_2_3)
    return Nucleus_Net_Errno;
#elif defined(FREESCALE_MQX) || defined(FREESCALE_KSDK_MQX)
    if ((err == 0) || (err == -SOCKET_EWOULDBLOCK)) {
        return SOCKET_EWOULDBLOCK; /* convert to BSD style wouldblock */
    } else {
        err = RTCS_geterror(sd);
        if ((err == RTCSERR_TCP_CONN_CLOSING) ||
            (err == RTCSERR_TCP_CONN_RLSD))
        {
            err = SOCKET_ECONNRESET;
        }
        return err;
    }
#else
    return errno;
#endif
}

/* Translates return codes returned from
 * send(), recv(), and other network I/O calls.
 */
static int TranslateIoReturnCode(int err, SOCKET_T sd, int direction)
{
#if defined(_WIN32) && !defined(__WATCOMC__) && !defined(_WIN32_WCE) && \
    !defined(INTIME_RTOS)
    size_t errstr_offset;
    char errstr[WOLFSSL_STRERROR_BUFFER_SIZE];
#endif /* _WIN32 */

#if defined(FREESCALE_MQX) || defined(FREESCALE_KSDK_MQX)
    if (err > 0)
        return err;
#else
    if (err >= 0)
        return err;
#endif

    err = wolfSSL_LastError(err, sd);

#if SOCKET_EWOULDBLOCK != SOCKET_EAGAIN
    if ((err == SOCKET_EWOULDBLOCK) || (err == SOCKET_EAGAIN))
#else
    if (err == SOCKET_EWOULDBLOCK)
#endif
    {
        WOLFSSL_MSG("\tWould block");
        if (direction == SOCKET_SENDING)
            return WOLFSSL_CBIO_ERR_WANT_WRITE;
        else if (direction == SOCKET_RECEIVING)
            return WOLFSSL_CBIO_ERR_WANT_READ;
        else
            return WOLFSSL_CBIO_ERR_GENERAL;
    }

#ifdef SOCKET_ETIMEDOUT
    else if (err == SOCKET_ETIMEDOUT) {
        WOLFSSL_MSG("\tTimed out");
        if (direction == SOCKET_SENDING)
            return WOLFSSL_CBIO_ERR_WANT_WRITE;
        else if (direction == SOCKET_RECEIVING)
            return WOLFSSL_CBIO_ERR_WANT_READ;
        else
            return WOLFSSL_CBIO_ERR_TIMEOUT;
    }
#endif /* SOCKET_ETIMEDOUT */

    else if (err == SOCKET_ECONNRESET) {
        WOLFSSL_MSG("\tConnection reset");
        return WOLFSSL_CBIO_ERR_CONN_RST;
    }
    else if (err == SOCKET_EINTR) {
        WOLFSSL_MSG("\tSocket interrupted");
        return WOLFSSL_CBIO_ERR_ISR;
    }
    else if (err == SOCKET_EPIPE) {
        WOLFSSL_MSG("\tBroken pipe");
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    }
    else if (err == SOCKET_ECONNABORTED) {
        WOLFSSL_MSG("\tConnection aborted");
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    }

#if defined(_WIN32) && !defined(__WATCOMC__) && !defined(_WIN32_WCE) && \
    !defined(INTIME_RTOS)
    strcpy_s(errstr, sizeof(errstr), "\tGeneral error: ");
    errstr_offset = strlen(errstr);
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL,
        err,
        MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        (LPSTR)(errstr + errstr_offset),
        (DWORD)(sizeof(errstr) - errstr_offset),
        NULL);
    WOLFSSL_MSG(errstr);
#else
    WOLFSSL_MSG_EX("\tGeneral error: %d", err);
#endif
    return WOLFSSL_CBIO_ERR_GENERAL;
}
#endif /* USE_WOLFSSL_IO || HAVE_HTTP_CLIENT */

#if defined(USE_WOLFSSL_IO) && defined(WOLFSSL_DTLS)
#if defined(HAVE_SYS_UN_H) && !defined(WOLFSSL_NO_SOCKADDR_UN)
/* Length of the name in a Unix-domain address of addrSz bytes: its path, or
 * every byte of an abstract name, zeros included. 0 when unnamed. */
static word32 DtlsUnixNameLen(const SOCKADDR_UN* addr, XSOCKLENT addrSz)
{
    word32 off = (word32)WC_OFFSETOF(SOCKADDR_UN, sun_path);
    word32 max = 0;
    word32 len = 0;

    if ((word32)addrSz > off) {
        max = (word32)addrSz - off;
    }
    if (max > (word32)sizeof(addr->sun_path)) {
        max = (word32)sizeof(addr->sun_path);
    }
    if ((max > 0) && (addr->sun_path[0] == '\0')) {
        len = max;
    }
    else {
        while ((len < max) && (addr->sun_path[len] != '\0')) {
            len++;
        }
    }
    return len;
}

/* Whether a names the Unix-domain socket b does. A caller may give a path at
 * any length, so the names are compared, not the address lengths. A name is
 * only found past the family, so neither family is read before one is. */
static int DtlsUnixAddrEqual(const SOCKADDR_S* a, XSOCKLENT aSz,
    const SOCKADDR_S* b, XSOCKLENT bSz)
{
    word32 nameLen = DtlsUnixNameLen((const SOCKADDR_UN*)a, aSz);

    return (nameLen > 0) &&
        (DtlsUnixNameLen((const SOCKADDR_UN*)b, bSz) == nameLen) &&
        (a->ss_family == AF_UNIX) && (b->ss_family == AF_UNIX) &&
        (XMEMCMP(((const SOCKADDR_UN*)a)->sun_path,
            ((const SOCKADDR_UN*)b)->sun_path, nameLen) == 0);
}
#endif

/* Returns 1 when from is the DTLS peer. sockAddrEqual() knows only IP
 * addresses, so another family is compared by name or byte for byte. */
static int DtlsFromPeer(const WOLFSSL_DTLS_CTX* dtlsCtx, SOCKADDR_S* from,
    XSOCKLENT fromSz)
{
    SOCKADDR_S* peer = (SOCKADDR_S*)dtlsCtx->peer.sa;
    XSOCKLENT peerSz = (XSOCKLENT)dtlsCtx->peer.sz;
    int ipFrom = (from->ss_family == WOLFSSL_IP4);

#ifdef WOLFSSL_IPV6
    ipFrom |= (from->ss_family == WOLFSSL_IP6);
#endif
    if ((peer == NULL) || (peerSz == 0) || (fromSz == 0)) {
        return 0;
    }
#if defined(HAVE_SYS_UN_H) && !defined(WOLFSSL_NO_SOCKADDR_UN)
    if (from->ss_family == AF_UNIX) {
        return DtlsUnixAddrEqual(from, fromSz, peer, peerSz);
    }
#endif
    if (ipFrom) {
        return sockAddrEqual(from, fromSz, peer, peerSz);
    }
    return (fromSz == peerSz) && (XMEMCMP(from, peer, (size_t)fromSz) == 0);
}

/* The peer rules for a datagram read while not connected, sent from from:
 * 0 takes it, 1 drops it as from another peer, else an error. Until the
 * handshake is stateful a peer the caller did not set is learned from it. */
static int DtlsCheckSender(WOLFSSL* ssl, SOCKADDR_S* from, XSOCKLENT fromSz,
    int fromBio)
{
    WOLFSSL_DTLS_CTX* dtlsCtx = &ssl->buffers.dtlsCtx;
    int pending = 0;
    int ret = 0;

#ifdef WOLFSSL_RW_THREADED
    if (wc_LockRwLock_Wr(&dtlsCtx->peerLock) != 0)
        return WOLFSSL_CBIO_ERR_GENERAL;
#endif
#ifdef WOLFSSL_DTLS_SENDER
    /* A staged peer becomes the peer once a record from it deprotects, also
     * one staged while records of this datagram wait to be read. */
    if (fromBio) {
        if (wolfssl_local_SockAddrSet(&dtlsCtx->sender, from,
                (unsigned int)fromSz, ssl->heap) != WOLFSSL_SUCCESS) {
            ret = WOLFSSL_CBIO_ERR_GENERAL;
        }
        dtlsCtx->senderKnown = 1;
        pending = wolfssl_local_DtlsFromPendingPeer(dtlsCtx);
    }
#endif
    if ((ret != 0) || pending) {
        /* Nothing to check. */
    }
    else if (dtlsCtx->userSet) {
        if ((dtlsCtx->peer.sz > 0) && !DtlsFromPeer(dtlsCtx, from, fromSz)) {
            WOLFSSL_MSG("    Ignored packet from invalid peer");
            ret = 1;
        }
    }
    else if ((dtlsCtx->peer.sa == NULL) || !ssl->options.dtlsStateful) {
        /* Learned under the lock, so a peer set meanwhile wins. A client on a
         * BIO takes its peer from where the BIO was aimed, not a sender. */
        if (fromBio && (ssl->options.side == WOLFSSL_CLIENT_END)) {
            /* Nothing to learn. */
        }
        else if (wolfssl_local_SockAddrSet(&dtlsCtx->peer, from,
                (unsigned int)fromSz, ssl->heap) != WOLFSSL_SUCCESS) {
            ret = WOLFSSL_CBIO_ERR_GENERAL;
        }
        else {
            dtlsCtx->userSet = 0;
        }
    }
#ifndef WOLFSSL_PEER_ADDRESS_CHANGES
    else if (!DtlsFromPeer(dtlsCtx, from, fromSz)) {
        WOLFSSL_MSG("    Ignored packet from invalid peer");
        ret = 1;
    }
#endif
#ifdef WOLFSSL_RW_THREADED
    if (wc_UnLockRwLock(&dtlsCtx->peerLock) != 0)
        return WOLFSSL_CBIO_ERR_GENERAL;
#endif
    return ret;
}

/* Whether a flight waits on the peer, so a read is bounded by the retransmit
 * timer: 1 when one does, 0 when not, else an error. */
static int DtlsFlightWaiting(WOLFSSL* ssl)
{
    /* Not handShakeDone, which is also set during a renegotiation. */
    int ret = (ssl->options.handShakeState != HANDSHAKE_DONE);

#ifdef WOLFSSL_DTLS13
    if ((ret == 0) && ssl->options.dtls && IsAtLeastTLSv1_3(ssl->version)) {
    #ifdef WOLFSSL_RW_THREADED
        /* Any failure is negative here, so it is never read as a flight. */
        if (wc_LockMutex(&ssl->dtls13Rtx.mutex) != 0)
            return WOLFSSL_CBIO_ERR_GENERAL;
    #endif
        ret = (ssl->dtls13Rtx.rtxRecords != NULL) ||
            (ssl->dtls13FastTimeout && (ssl->dtls13Rtx.seenRecords != NULL));
    #ifdef WOLFSSL_RW_THREADED
        wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
    #endif
    }
#endif
    return ret;
}
#endif /* USE_WOLFSSL_IO && WOLFSSL_DTLS */

#ifdef OPENSSL_EXTRA
#ifndef NO_BIO

int wolfSSL_BioSend(WOLFSSL* ssl, char *buf, int sz, void *ctx)
{
    return SslBioSend(ssl, buf, sz, ctx);
}

int wolfSSL_BioReceive(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    return SslBioReceive(ssl, buf, sz, ctx);
}

/* Datagrams one receive has dropped, those from an invalid peer, and when the
 * receive started. */
typedef struct BioDgramDrops {
    word32 start;
    int    count;
    int    invalidPeer;
} BioDgramDrops;

#if defined(WOLFSSL_HAVE_BIO_ADDR) && defined(WOLFSSL_DTLS) && \
    defined(USE_WOLFSSL_IO)
/* Datagrams a receive that does not wait drops before it gives WANT_READ back
 * to the caller, so that a stream of them cannot hold the call. */
#define BIO_DGRAM_MAX_DROPPED 10

/* The BIO at the end of bio's chain, as wolfSSL_BIO_read() finds it. */
static WOLFSSL_BIO* BioChainEnd(WOLFSSL_BIO* bio)
{
    while ((bio != NULL) && (bio->next != NULL) &&
            (bio->type != WOLFSSL_BIO_SSL)) {
        bio = bio->next;
    }
    return bio;
}

/* Whether a receive through biord does not wait for data. */
static int BioDgramNonblock(WOLFSSL* ssl, WOLFSSL_BIO* biord)
{
    int ret = 0;
#ifdef XFCNTL
    WOLFSSL_BIO* end;
    int flags;
#endif

    if ((ssl != NULL) && wolfSSL_dtls_get_using_nonblock(ssl)) {
        ret = 1;
    }
#ifdef XFCNTL
    else {
        end = BioChainEnd(biord);
        if (end != NULL) {
            flags = XFCNTL(end->num.fd, F_GETFL, 0);
            ret = (flags != -1) && ((flags & O_NONBLOCK) != 0);
        }
    }
#else
    (void)biord;
#endif
    return ret;
}

/* Count a datagram dropped by a receive through the datagram BIO biord ends in,
 * from an invalid peer when invalidPeer. Returns 0 to read the next one, else
 * WANT_READ past the limit or TIMEOUT once a handshake's retransmit is due. */
static int BioDgramDropped(WOLFSSL* ssl, WOLFSSL_BIO* biord,
    BioDgramDrops* drops, int invalidPeer)
{
    int ret = 0;
    int hs = 0;
#ifndef NO_ASN_TIME
    word32 timeout;
#endif

    if ((ssl != NULL) && ssl->options.dtls) {
        hs = DtlsFlightWaiting(ssl);
        if (hs < 0)
            return hs;
    }
    if (drops->count < BIO_DGRAM_MAX_DROPPED) {
        drops->count++;
    }
    else if (BioDgramNonblock(ssl, biord)) {
        ret = WOLFSSL_CBIO_ERR_WANT_READ;
    }
    /* As in EmbedReceiveFrom(), they cannot hold off the retransmit timer. */
    if ((ret == 0) && hs) {
    #ifndef NO_ASN_TIME
        timeout = (word32)wolfSSL_dtls_get_current_timeout(ssl);
        if ((timeout != 0) && (LowResTimer() - drops->start >= timeout)) {
            ret = WOLFSSL_CBIO_ERR_TIMEOUT;
        }
    #elif !defined(DTLS_RECEIVEFROM_NO_TIMEOUT_ON_INVALID_PEER)
        if (invalidPeer &&
                (++drops->invalidPeer > DTLS_RECEIVEFROM_MAX_INVALID_PEER)) {
            ret = BioDgramNonblock(ssl, biord) ? WOLFSSL_CBIO_ERR_WANT_READ :
                WOLFSSL_CBIO_ERR_TIMEOUT;
        }
    #endif
    }
    (void)invalidPeer;
    return ret;
}
#endif

static int BioReceiveDropping(WOLFSSL* ssl, WOLFSSL_BIO* biord,
    WOLFSSL_BIO* biowr, char* buf, int sz, BioDgramDrops* drops)
{
#if defined(WOLFSSL_HAVE_BIO_ADDR) && defined(WOLFSSL_DTLS) && \
    defined(USE_WOLFSSL_IO)
    int ret;
#endif
    int recvd = WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL);

    WOLFSSL_ENTER("SslBioReceive");

    if (biord == NULL) {
        WOLFSSL_MSG("WOLFSSL biord not set");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }

    recvd = wolfSSL_BIO_read(biord, buf, sz);
#if defined(WOLFSSL_HAVE_BIO_ADDR) && defined(WOLFSSL_DTLS) && \
    defined(USE_WOLFSSL_IO)
    /* An empty datagram carries no record: read the next one, as
     * EmbedReceiveFrom() does. */
    while ((recvd == 0) && biord->readEmpty) {
        WOLFSSL_MSG("Ignoring 0-length datagram");
        ret = BioDgramDropped(ssl, biord, drops, 0);
        if (ret != 0)
            return ret;
        recvd = wolfSSL_BIO_read(biord, buf, sz);
    }
#else
    (void)ssl;
    (void)drops;
#endif
    if (recvd <= 0) {
        if (biowr != NULL &&
            /* ssl->biowr->wrIdx is checked for Bind9 */
            wolfSSL_BIO_method_type(biowr) == WOLFSSL_BIO_BIO &&
            wolfSSL_BIO_wpending(biowr) != 0 &&
            /* Not sure this pending check is necessary but let's double
             * check that the read BIO is empty before we signal a write
             * need */
            wolfSSL_BIO_supports_pending(biord) &&
            wolfSSL_BIO_ctrl_pending(biord) == 0) {
            /* Let's signal to the app layer that we have
             * data pending that needs to be sent. */
            return WOLFSSL_CBIO_ERR_WANT_WRITE;
        }
        else if (biord->type == WOLFSSL_BIO_SOCKET) {
            if (recvd == 0) {
                WOLFSSL_MSG("SslBioReceive connection closed");
                return WOLFSSL_CBIO_ERR_CONN_CLOSE;
            }
        #ifdef USE_WOLFSSL_IO
            recvd = TranslateIoReturnCode(recvd, biord->num.fd,
                                          SOCKET_RECEIVING);
        #endif
            return recvd;
        }

        /* If retry and read flags are set, return WANT_READ */
        if ((biord->flags & WOLFSSL_BIO_FLAG_READ) &&
            (biord->flags & WOLFSSL_BIO_FLAG_RETRY)) {
            return WOLFSSL_CBIO_ERR_WANT_READ;
        }

        WOLFSSL_MSG("BIO general error");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }

    return recvd;
}

int BioReceiveInternal(WOLFSSL_BIO* biord, WOLFSSL_BIO* biowr, char* buf,
                       int sz)
{
    BioDgramDrops drops;

    XMEMSET(&drops, 0, sizeof(drops));
    return BioReceiveDropping(NULL, biord, biowr, buf, sz, &drops);
}

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_HAVE_BIO_ADDR) && \
    defined(USE_WOLFSSL_IO)
#ifdef WOLFSSL_DTLS_CID
/* Whether the records in the input buffer may have come from the staged peer:
 * they did, or nothing tells who sent them. Called with the peer lock held. */
int wolfssl_local_DtlsFromPendingPeer(const WOLFSSL_DTLS_CTX* dtlsCtx)
{
    SOCKADDR_S* from = (SOCKADDR_S*)dtlsCtx->sender.sa;
    XSOCKLENT fromSz = (XSOCKLENT)dtlsCtx->sender.sz;
    SOCKADDR_S* staged = (SOCKADDR_S*)dtlsCtx->pendingPeer.sa;
    XSOCKLENT stagedSz = (XSOCKLENT)dtlsCtx->pendingPeer.sz;

    if (!dtlsCtx->senderKnown) {
        return 1;
    }
    if ((staged == NULL) || (stagedSz == 0) || (from == NULL) ||
            (fromSz == 0)) {
        return 0;
    }
#if defined(HAVE_SYS_UN_H) && !defined(WOLFSSL_NO_SOCKADDR_UN)
    if (from->ss_family == AF_UNIX) {
        return DtlsUnixAddrEqual(from, fromSz, staged, stagedSz);
    }
#endif
    return sockAddrEqual(from, fromSz, staged, stagedSz);
}
#endif /* WOLFSSL_DTLS_CID */

/* Apply EmbedReceiveFrom()'s peer rules to a datagram read from an unconnected
 * BIO, so the DTLS cookie is bound to the address the datagram came from.
 * Returns 1 when the datagram is to be dropped. */
static int SslBioDgramPeer(WOLFSSL* ssl, WOLFSSL_BIO* bio)
{
    XSOCKLENT fromSz = (bio->peer_addr_sz > 0) ?
        (XSOCKLENT)bio->peer_addr_sz :
        (XSOCKLENT)wolfSSL_BIO_ADDR_size(&bio->peer_addr);

    return DtlsCheckSender(ssl, (SOCKADDR_S*)&bio->peer_addr, fromSz, 1);
}

/* The unconnected datagram BIO at the end of bio's chain, the one that reads
 * and writes datagrams for wolfSSL_BIO_read() and wolfSSL_BIO_write(). One
 * with a read callback of its own does not learn who sent what it reads. */
static WOLFSSL_BIO* SslBioDgramNode(WOLFSSL_BIO* bio)
{
    bio = BioChainEnd(bio);
    if ((bio != NULL) && ((bio->type != WOLFSSL_BIO_DGRAM) || bio->connected ||
            ((bio->method != NULL) && (bio->method->readCb != NULL)))) {
        bio = NULL;
    }
    return bio;
}

/* Unless wolfSSL_dtls_set_peer() set one, a client's peer is where the caller
 * aimed its write BIO, last: a sender that answers first does not become the
 * peer, and aiming the BIO elsewhere, also after wolfSSL_clear(), moves it. */
static int SslBioDgramClientPeer(WOLFSSL* ssl, WOLFSSL_BIO* bio)
{
    WOLFSSL_DTLS_CTX* dtlsCtx = &ssl->buffers.dtlsCtx;
    int ret = 0;

#ifdef WOLFSSL_RW_THREADED
    if (wc_LockRwLock_Wr(&dtlsCtx->peerLock) != 0)
        return WOLFSSL_CBIO_ERR_GENERAL;
#endif
    if (!dtlsCtx->userSet || dtlsCtx->peerFromBio) {
        if (wolfssl_local_SockAddrSet(&dtlsCtx->peer, &bio->peer_addr,
                (unsigned int)wolfSSL_BIO_ADDR_size(&bio->peer_addr),
                ssl->heap) == WOLFSSL_SUCCESS) {
            dtlsCtx->userSet = 1;
            dtlsCtx->peerFromBio = 1;
        }
        else {
            dtlsCtx->userSet = 0;
            dtlsCtx->peerFromBio = 0;
            ret = WOLFSSL_CBIO_ERR_GENERAL;
        }
    }
#ifdef WOLFSSL_RW_THREADED
    if (wc_UnLockRwLock(&dtlsCtx->peerLock) != 0)
        return WOLFSSL_CBIO_ERR_GENERAL;
#endif
    return ret;
}

/* Where a write through an unconnected datagram BIO goes, in to, leaving the
 * BIO as it is. A client's go to its peer, as on a socket. A server's go to it
 * through a BIO its reads share, aimed at each sender, unless aimed since. */
static int SslBioDgramAim(WOLFSSL* ssl, WOLFSSL_BIO_ADDR* to, word32* toSz)
{
    WOLFSSL_DTLS_CTX* dtlsCtx = &ssl->buffers.dtlsCtx;
    WOLFSSL_BIO* bio = NULL;
    int callerSet;
    int ret;

    *toSz = 0;
    if (ssl->options.dtls)
        bio = SslBioDgramNode(ssl->biowr);
    if (bio == NULL)
        return 0;
    callerSet = (bio->peer_addr_sz == 0) &&
        (bio->peer_addr.sa.sa_family != AF_UNSPEC);
    if (ssl->options.side == WOLFSSL_CLIENT_END) {
        if (callerSet) {
            ret = SslBioDgramClientPeer(ssl, bio);
            if (ret != 0)
                return ret;
        }
    }
    else if (callerSet || (bio != SslBioDgramNode(ssl->biord))) {
        return 0;
    }
#ifdef WOLFSSL_RW_THREADED
    if (wc_LockRwLock_Rd(&dtlsCtx->peerLock) != 0)
        return WOLFSSL_CBIO_ERR_GENERAL;
#endif
    if ((dtlsCtx->peer.sz > 0) &&
            ((size_t)dtlsCtx->peer.sz <= sizeof(*to))) {
        wolfSSL_BIO_ADDR_clear(to);
        XMEMCPY(to, dtlsCtx->peer.sa, (size_t)dtlsCtx->peer.sz);
        *toSz = (word32)dtlsCtx->peer.sz;
    }
#ifdef WOLFSSL_RW_THREADED
    if (wc_UnLockRwLock(&dtlsCtx->peerLock) != 0)
        return WOLFSSL_CBIO_ERR_GENERAL;
#endif
    return 0;
}
#endif

/* Use the WOLFSSL read BIO for receiving data. This is set by the function
 * wolfSSL_set_bio and can also be set by wolfSSL_CTX_SetIORecv.
 *
 * ssl  WOLFSSL struct passed in that has this function set as the receive
 *      callback.
 * buf  buffer to fill with data read
 * sz   size of buf buffer
 * ctx  a user set context
 *
 * returns the amount of data read or want read. See WOLFSSL_CBIO_ERR_* values.
 */
int SslBioReceive(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    int recvd;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_HAVE_BIO_ADDR) && \
    defined(USE_WOLFSSL_IO)
    WOLFSSL_BIO* dgram = NULL;
    int ret;
#endif
    BioDgramDrops drops;

    WOLFSSL_ENTER("SslBioReceive");
    (void)ctx;
    XMEMSET(&drops, 0, sizeof(drops));
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_HAVE_BIO_ADDR) && \
    defined(USE_WOLFSSL_IO) && !defined(NO_ASN_TIME)
    /* As in EmbedReceiveFrom(), time spent waiting counts from the start. */
    if (ssl->options.dtls)
        drops.start = LowResTimer();
#endif
    recvd = BioReceiveDropping(ssl, ssl->biord, ssl->biowr, buf, sz, &drops);
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_HAVE_BIO_ADDR) && \
    defined(USE_WOLFSSL_IO)
    /* A dropped datagram is followed by a read of the next one, as in
     * EmbedReceiveFrom(), within the bound empty ones count against too. */
    while ((recvd > 0) && ssl->options.dtls &&
            ((dgram = SslBioDgramNode(ssl->biord)) != NULL)) {
        ret = SslBioDgramPeer(ssl, dgram);
        if (ret != 1) {
            if (ret != 0)
                recvd = ret;
            break;
        }
        ret = BioDgramDropped(ssl, ssl->biord, &drops, 1);
        if (ret != 0) {
            recvd = ret;
            break;
        }
        recvd = BioReceiveDropping(ssl, ssl->biord, ssl->biowr, buf, sz,
            &drops);
    }
#endif
    return recvd;
}


/* Use the WOLFSSL write BIO for sending data. This is set by the function
 * wolfSSL_set_bio and can also be set by wolfSSL_CTX_SetIOSend.
 *
 * ssl  WOLFSSL struct passed in that has this function set as the send callback.
 * buf  buffer with data to write out
 * sz   size of buf buffer
 * ctx  a user set context
 *
 * returns the amount of data sent or want send. See WOLFSSL_CBIO_ERR_* values.
 */
int SslBioSend(WOLFSSL* ssl, char *buf, int sz, void *ctx)
{
    int sent = WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL);
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_HAVE_BIO_ADDR) && \
    defined(USE_WOLFSSL_IO)
    WOLFSSL_BIO_ADDR to;
    word32 toSz = 0;
#endif

    WOLFSSL_ENTER("SslBioSend");

    if (ssl->biowr == NULL) {
        WOLFSSL_MSG("WOLFSSL biowr not set");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_HAVE_BIO_ADDR) && \
    defined(USE_WOLFSSL_IO)
    if (SslBioDgramAim(ssl, &to, &toSz) != 0)
        return WOLFSSL_CBIO_ERR_GENERAL;
    sent = wolfssl_local_BIO_write_to(ssl->biowr, buf, sz,
        (toSz > 0) ? &to : NULL, toSz);
#else
    sent = wolfSSL_BIO_write(ssl->biowr, buf, sz);
#endif
    if (sent <= 0) {
        if (ssl->biowr->type == WOLFSSL_BIO_SOCKET) {
        #ifdef USE_WOLFSSL_IO
            sent = TranslateIoReturnCode(sent, ssl->biowr->num.fd,
                                         SOCKET_SENDING);
        #endif
            return sent;
        }
        else if (ssl->biowr->type == WOLFSSL_BIO_BIO) {
            if (sent == WOLFSSL_BIO_ERROR) {
                WOLFSSL_MSG("\tWould Block");
                return WOLFSSL_CBIO_ERR_WANT_WRITE;
            }
        }

        /* If retry and write flags are set, return WANT_WRITE */
        if ((ssl->biowr->flags & WOLFSSL_BIO_FLAG_WRITE) &&
            (ssl->biowr->flags & WOLFSSL_BIO_FLAG_RETRY)) {
            return WOLFSSL_CBIO_ERR_WANT_WRITE;
        }

        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    (void)ctx;

    return sent;
}
#endif /* !NO_BIO */
#endif /* OPENSSL_EXTRA */


#ifdef USE_WOLFSSL_IO

#ifndef WOLFSSL_DTLS_ONLY
/* The receive embedded callback
 *  return : nb bytes read, or error
 */
int EmbedReceive(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
    int recvd;
#ifndef WOLFSSL_LINUXKM
    int sd = *(int*)ctx;
#else
    struct socket *sd = (struct socket*)ctx;
#endif

    recvd = wolfIO_Recv(sd, buf, sz, ssl->rflags);
    if (recvd < 0) {
        WOLFSSL_MSG("Embed Receive error");
    }
    else if (recvd == 0) {
        WOLFSSL_MSG("Embed receive connection closed");
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    }

    return recvd;
}

/* The send embedded callback
 *  return : nb bytes sent, or error
 */
int EmbedSend(WOLFSSL* ssl, char *buf, int sz, void *ctx)
{
    int sent;
#ifndef WOLFSSL_LINUXKM
    int sd = *(int*)ctx;
#else
    struct socket *sd = (struct socket*)ctx;
#endif

#ifdef WOLFSSL_MAX_SEND_SZ
    if (sz > WOLFSSL_MAX_SEND_SZ)
        sz = WOLFSSL_MAX_SEND_SZ;
#endif

    sent = wolfIO_Send(sd, buf, sz, ssl->wflags);
    if (sent < 0) {
        WOLFSSL_MSG("Embed Send error");
    }

    return sent;
}
#endif /* !WOLFSSL_DTLS_ONLY */


#ifdef WOLFSSL_DTLS

#include <wolfssl/wolfcrypt/sha.h>

#if defined(NUCLEUS_PLUS_2_3)
STATIC INT32 nucyassl_recv(INT sd, CHAR *buf, UINT16 sz, INT16 flags)
{
    int recvd;

    /* Read data from socket */
    recvd = NU_Recv(sd, buf, sz, flags);
    if (recvd < 0) {
        if (recvd == NU_NOT_CONNECTED) {
            recvd = 0;
        } else {
            Nucleus_Net_Errno = recvd;
            recvd = WOLFSSL_FATAL_ERROR;
        }
    } else {
        Nucleus_Net_Errno = 0;
    }

    return (recvd);
}


STATIC int nucyassl_send(INT sd, CHAR *buf, UINT16 sz, INT16 flags)
{
    int sent;

    /* Write data to socket */
    sent = NU_Send(sd, buf, sz, flags);

    if (sent < 0) {
        Nucleus_Net_Errno = sent;
        sent = WOLFSSL_FATAL_ERROR;
    } else {
        Nucleus_Net_Errno = 0;
    }

    return sent;
}

#define SELECT_FUNCTION     nucyassl_select

int nucyassl_select(INT sd, UINT32 timeout)
{
    FD_SET readfs;
    STATUS status;

    /* Init fs data for socket */
    NU_FD_Init(&readfs);
    NU_FD_Set(sd, &readfs);

    /* Wait for data to arrive */
    status = NU_Select((sd + 1), &readfs, NU_NULL, NU_NULL,
                            (timeout * NU_TICKS_PER_SECOND));

    if (status < 0) {
        Nucleus_Net_Errno = status;
        status = WOLFSSL_FATAL_ERROR;
    }

    return status;
}

#define sockaddr_storage    addr_struct
#define sockaddr            addr_struct

STATIC INT32 nucyassl_recvfrom(INT sd, CHAR *buf, UINT16 sz, INT16 flags,
                              SOCKADDR *peer, XSOCKLENT *peersz)
{
    int recvd;

    XMEMSET(peer, 0, sizeof(struct addr_struct));

    recvd = NU_Recv_From(sd, buf, sz, flags, (struct addr_struct *) peer,
                            (INT16*) peersz);
    if (recvd < 0) {
        Nucleus_Net_Errno = recvd;
        recvd = WOLFSSL_FATAL_ERROR;
    } else {
        Nucleus_Net_Errno = 0;
    }

    return recvd;

}

STATIC int nucyassl_sendto(INT sd, CHAR *buf, UINT16 sz, INT16 flags,
                          const SOCKADDR *peer, INT16 peersz)
{
    int sent;

    sent = NU_Send_To(sd, buf, sz, flags, (const struct addr_struct *) peer,
                            peersz);

    if (sent < 0) {
        Nucleus_Net_Errno = sent;
        sent = WOLFSSL_FATAL_ERROR;
    } else {
        Nucleus_Net_Errno = 0;
    }

    return sent;
}
#endif /* NUCLEUS_PLUS_2_3 */

#ifndef DTLS_SENDTO_FUNCTION
    #define DTLS_SENDTO_FUNCTION sendto
#endif
#ifndef DTLS_RECVFROM_FUNCTION
    #define DTLS_RECVFROM_FUNCTION recvfrom
#endif

int sockAddrEqual(
    SOCKADDR_S *a, XSOCKLENT aLen, SOCKADDR_S *b, XSOCKLENT bLen)
{
    if (aLen != bLen)
        return 0;

    if (a->ss_family != b->ss_family)
        return 0;

    if (a->ss_family == WOLFSSL_IP4) {

        if (aLen < (XSOCKLENT)sizeof(SOCKADDR_IN))
            return 0;

        if (((SOCKADDR_IN*)a)->sin_port != ((SOCKADDR_IN*)b)->sin_port)
            return 0;

        if (((SOCKADDR_IN*)a)->sin_addr.s_addr !=
            ((SOCKADDR_IN*)b)->sin_addr.s_addr)
            return 0;

        return 1;
    }

#ifdef WOLFSSL_IPV6
    if (a->ss_family == WOLFSSL_IP6) {
        SOCKADDR_IN6 *a6, *b6;

        if (aLen < (XSOCKLENT)sizeof(SOCKADDR_IN6))
            return 0;

        a6 = (SOCKADDR_IN6*)a;
        b6 = (SOCKADDR_IN6*)b;

        if (((SOCKADDR_IN6*)a)->sin6_port != ((SOCKADDR_IN6*)b)->sin6_port)
            return 0;

        if (XMEMCMP((void*)&a6->sin6_addr, (void*)&b6->sin6_addr,
                sizeof(a6->sin6_addr)) != 0)
            return 0;

        return 1;
    }
#endif /* WOLFSSL_IPV6 */

    return 0;
}

#ifndef WOLFSSL_IPV6
static int PeerIsIpv6(const SOCKADDR_S *peer, XSOCKLENT len)
{
    if (len < (XSOCKLENT)sizeof(peer->ss_family))
        return 0;
    return peer->ss_family == WOLFSSL_IP6;
}
#endif /* !WOLFSSL_IPV6 */

/* Return non-zero iff sfd is a SOCK_DGRAM socket. A descriptor's type is
 * fixed for its lifetime, so the probe runs where dtlsCtx.rfd/wfd is
 * assigned and the result is stored alongside the descriptor, keeping the
 * getsockopt() syscall out of the I/O callbacks. */
int wolfIO_SockIsDGram(int sfd)
{
    int type = 0;
    /* optvalue 'type' is of size int */
    XSOCKLENT length = (XSOCKLENT)sizeof(type);

    if (XSOCKET_GETSOCKOPT(sfd, SOL_SOCKET, SO_TYPE,
            (XSOCKOPT_TYPE_OPTVAL_TYPE)&type, &length) == 0 &&
            type != SOCK_DGRAM) {
        return 0;
    }
    else {
        return 1;
    }
}

void wolfSSL_SetRecvFrom(WOLFSSL* ssl, WolfSSLRecvFrom recvFrom)
{
    if (ssl != NULL)
        ssl->buffers.dtlsCtx.recvfrom = recvFrom;
}

void wolfSSL_SetSendTo(WOLFSSL* ssl, WolfSSLSento sendTo)
{
    if (ssl != NULL)
        ssl->buffers.dtlsCtx.sendto = sendTo;
}

/* The receive embedded callback
 *  return : nb bytes read, or error
 */
int EmbedReceiveFrom(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
    WOLFSSL_DTLS_CTX* dtlsCtx = (WOLFSSL_DTLS_CTX*)ctx;
    int recvd;
    int sd = dtlsCtx->rfd;
    int dtls_timeout = wolfSSL_dtls_get_current_timeout(ssl);
    byte doDtlsTimeout;
    SOCKADDR_S lclPeer;
    SOCKADDR_S* peer;
    XSOCKLENT peerSz = 0;
#ifndef NO_ASN_TIME
    word32 start = 0;
    byte timeoutArmed = (byte)(dtls_timeout > 0);
#elif !defined(DTLS_RECEIVEFROM_NO_TIMEOUT_ON_INVALID_PEER)
    word32 invalidPeerPackets = 0;
#endif
    int ret = 0;

    WOLFSSL_ENTER("EmbedReceiveFrom");
    (void)ret; /* possibly unused */

    if (sz < 0)
        return WOLFSSL_CBIO_ERR_GENERAL;

    XMEMSET(&lclPeer, 0, sizeof(lclPeer));

#ifdef WOLFSSL_RW_THREADED
    if (wc_LockRwLock_Rd(&ssl->buffers.dtlsCtx.peerLock) != 0)
        return WOLFSSL_CBIO_ERR_GENERAL;
#endif

    if (dtlsCtx->connected) {
        peer = NULL;
    }
    else if (dtlsCtx->userSet) {
#ifndef WOLFSSL_IPV6
        if (PeerIsIpv6((SOCKADDR_S*)dtlsCtx->peer.sa, dtlsCtx->peer.sz)) {
            WOLFSSL_MSG("ipv6 dtls peer set but no ipv6 support compiled");
            ret = WOLFSSL_CBIO_ERR_GENERAL;
        }
#endif
        peer = &lclPeer;
        peerSz = sizeof(lclPeer);
    }
    else {
        /* Store the peer address. It is used to calculate the DTLS cookie. */
        peer = &lclPeer;
        peerSz = sizeof(lclPeer);
    }

#ifdef WOLFSSL_RW_THREADED
    /* We make a copy above to avoid holding the lock for the entire function */
    if (wc_UnLockRwLock(&ssl->buffers.dtlsCtx.peerLock) != 0)
        return WOLFSSL_CBIO_ERR_GENERAL;
#endif

    if (ret != 0)
        return ret;

    ret = DtlsFlightWaiting(ssl);
    if (ret < 0)
        return ret;
    doDtlsTimeout = (byte)ret;

    do {
        int ignore = 0;

        if (!doDtlsTimeout) {
            dtls_timeout = 0;
        }
        else {
#ifndef NO_ASN_TIME
            if (start == 0) {
                start = LowResTimer();
            }
            else {
                dtls_timeout -= (int) (LowResTimer() - start);
                start = LowResTimer();
                /* An armed timeout that ran out exactly would otherwise become
                 * a zero SO_RCVTIMEO, which waits with no timeout at all. */
                if (dtls_timeout < 0 || dtls_timeout > DTLS_TIMEOUT_MAX ||
                        (dtls_timeout == 0 && timeoutArmed))
                    return WOLFSSL_CBIO_ERR_TIMEOUT;
            }
#endif
        }

        if (!wolfSSL_get_using_nonblock(ssl)) {
        #ifdef USE_WINDOWS_API
            DWORD timeout = dtls_timeout * 1000;
            #ifdef WOLFSSL_DTLS13
            if (wolfSSL_dtls13_use_quick_timeout(ssl) &&
                IsAtLeastTLSv1_3(ssl->version))
                timeout /= 4;
            #endif /* WOLFSSL_DTLS13 */
        #else
            struct timeval timeout;
            XMEMSET(&timeout, 0, sizeof(timeout));
            #ifdef WOLFSSL_DTLS13
            if (wolfSSL_dtls13_use_quick_timeout(ssl) &&
                IsAtLeastTLSv1_3(ssl->version)) {
                if (dtls_timeout >= 4)
                    timeout.tv_sec = dtls_timeout / 4;
                else
                    timeout.tv_usec = dtls_timeout * 1000000 / 4;
            }
            else
            #endif /* WOLFSSL_DTLS13 */
                timeout.tv_sec = dtls_timeout;
        #endif /* USE_WINDOWS_API */
            if (XSOCKET_SETSOCKOPT(sd, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout,
                    sizeof(timeout)) != 0) {
                WOLFSSL_MSG("setsockopt rcvtimeo failed");
            }
        }
#ifndef NO_ASN_TIME
        else if (IsSCR(ssl)) {
            if (ssl->dtls_start_timeout &&
                LowResTimer() - ssl->dtls_start_timeout >
                    (word32)dtls_timeout) {
                ssl->dtls_start_timeout = 0;
                return WOLFSSL_CBIO_ERR_TIMEOUT;
            }
            else if (!ssl->dtls_start_timeout) {
                ssl->dtls_start_timeout = LowResTimer();
            }
        }
#endif /* !NO_ASN_TIME */

        {
            XSOCKLENT inPeerSz = peerSz;
            if (dtlsCtx->recvfrom == NULL) {
                recvd = (int)DTLS_RECVFROM_FUNCTION(sd, buf, (size_t)sz,
                        ssl->rflags, (SOCKADDR*)peer,
                        peer != NULL ? &inPeerSz : NULL);
            }
            else {
                recvd = (int)dtlsCtx->recvfrom(sd, buf, (size_t) sz,
                        ssl->rflags, (SOCKADDR*) peer,
                        peer != NULL ? &inPeerSz : NULL);
            }
            /* Truncate peerSz. From the RECV(2) man page
             * The returned address is truncated if the buffer provided is too
             * small; in this case, addrlen will return a value greater than was
             * supplied to the call.
             */
            peerSz = MIN(peerSz, inPeerSz);
        }

        recvd = TranslateIoReturnCode(recvd, sd, SOCKET_RECEIVING);

        if (recvd < 0) {
            WOLFSSL_MSG("Embed Receive From error");
            if (recvd == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ) &&
                !wolfSSL_dtls_get_using_nonblock(ssl)) {
                recvd = WOLFSSL_CBIO_ERR_TIMEOUT;
            }
            return recvd;
        }
        else if (recvd == 0) {
            if (!dtlsCtx->rfdIsDGram) {
                /* Closed TCP connection */
                recvd = WOLFSSL_CBIO_ERR_CONN_CLOSE;
            }
            else {
                WOLFSSL_MSG("Ignoring 0-length datagram");
                continue;
            }
            return recvd;
        }
        else if (dtlsCtx->connected) {
            /* Nothing to do */
        }
        else {
            ret = DtlsCheckSender(ssl, peer, peerSz, 0);
            if (ret < 0)
                return ret;
            ignore = ret;
        }

        if (ignore) {
#if defined(NO_ASN_TIME) &&                                                    \
    !defined(DTLS_RECEIVEFROM_NO_TIMEOUT_ON_INVALID_PEER)
            if (doDtlsTimeout) {
                invalidPeerPackets++;
                if (invalidPeerPackets > DTLS_RECEIVEFROM_MAX_INVALID_PEER)
                    return wolfSSL_dtls_get_using_nonblock(ssl)
                               ? WOLFSSL_CBIO_ERR_WANT_READ
                               : WOLFSSL_CBIO_ERR_TIMEOUT;
            }
#endif /* NO_ASN_TIME && !DTLS_RECEIVEFROM_NO_TIMEOUT_ON_INVALID_PEER */
            continue;
        }
#ifndef NO_ASN_TIME
        ssl->dtls_start_timeout = 0;
#endif /* !NO_ASN_TIME */
        break;
    } while (1);

    return recvd;
}


/* The send embedded callback
 *  return : nb bytes sent, or error
 */
int EmbedSendTo(WOLFSSL* ssl, char *buf, int sz, void *ctx)
{
    WOLFSSL_DTLS_CTX* dtlsCtx = (WOLFSSL_DTLS_CTX*)ctx;
    int sd = dtlsCtx->wfd;
    int sent;
    const SOCKADDR_S* peer = NULL;
    XSOCKLENT peerSz = 0;

    WOLFSSL_ENTER("EmbedSendTo");

    if (sz < 0)
        return WOLFSSL_CBIO_ERR_GENERAL;

    if (!dtlsCtx->wfdIsDGram) {
        /* Probably a TCP socket. peer and peerSz MUST be NULL and 0 */
    }
    else if (!dtlsCtx->connected) {
        peer   = (const SOCKADDR_S*)dtlsCtx->peer.sa;
        peerSz = dtlsCtx->peer.sz;
#ifndef WOLFSSL_IPV6
        if (PeerIsIpv6(peer, peerSz)) {
            WOLFSSL_MSG("ipv6 dtls peer set but no ipv6 support compiled");
            return NOT_COMPILED_IN;
        }
#endif
    }

    if (dtlsCtx->sendto == NULL) {
        sent = (int)DTLS_SENDTO_FUNCTION(sd, buf, (size_t)sz, ssl->wflags,
                (const SOCKADDR*)peer, peerSz);
    }
    else {
        sent = (int)dtlsCtx->sendto(sd, buf, (size_t)sz, ssl->wflags,
                (const SOCKADDR*)peer, peerSz);
    }

    sent = TranslateIoReturnCode(sent, sd, SOCKET_SENDING);

    if (sent < 0) {
        WOLFSSL_MSG("Embed Send To error");
    }

    return sent;
}


#ifdef WOLFSSL_MULTICAST

/* The alternate receive embedded callback for Multicast
 *  return : nb bytes read, or error
 */
int EmbedReceiveFromMcast(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
    WOLFSSL_DTLS_CTX* dtlsCtx = (WOLFSSL_DTLS_CTX*)ctx;
    int recvd;
    int sd = dtlsCtx->rfd;

    WOLFSSL_ENTER("EmbedReceiveFromMcast");

    if (sz < 0)
        return WOLFSSL_CBIO_ERR_GENERAL;

    recvd = (int)DTLS_RECVFROM_FUNCTION(sd, buf, (size_t)sz, ssl->rflags, NULL, NULL);

    recvd = TranslateIoReturnCode(recvd, sd, SOCKET_RECEIVING);

    if (recvd < 0) {
        WOLFSSL_MSG("Embed Receive From error");
        if (recvd == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ) &&
            !wolfSSL_dtls_get_using_nonblock(ssl)) {
            recvd = WOLFSSL_CBIO_ERR_TIMEOUT;
        }
    }

    return recvd;
}
#endif /* WOLFSSL_MULTICAST */


/* The DTLS Generate Cookie callback
 *  return : number of bytes copied into buf, or error
 */
int EmbedGenerateCookie(WOLFSSL* ssl, byte *buf, int sz, void *ctx)
{
    int sd = ssl->wfd;
    SOCKADDR_S peer;
    XSOCKLENT peerSz = sizeof(peer);
    byte digest[WC_SHA256_DIGEST_SIZE];
    int  ret = 0;

    (void)ctx;

    if (sz < 0)
        return BAD_FUNC_ARG;

    XMEMSET(&peer, 0, sizeof(peer));
    if (XSOCKET_GETPEERNAME(sd, (SOCKADDR*)&peer, &peerSz) != 0) {
        WOLFSSL_MSG("getpeername failed in EmbedGenerateCookie");
        return GEN_COOKIE_E;
    }

    ret = wc_Sha256Hash((byte*)&peer, peerSz, digest);
    if (ret != 0)
        return ret;

    if (sz > WC_SHA256_DIGEST_SIZE)
        sz = WC_SHA256_DIGEST_SIZE;
    XMEMCPY(buf, digest, (size_t)sz);

    return sz;
}
#endif /* WOLFSSL_DTLS */

#ifdef WOLFSSL_SESSION_EXPORT

#ifdef WOLFSSL_DTLS
    static int EmbedGetPeerDTLS(WOLFSSL* ssl, char* ip, int* ipSz,
                                                 unsigned short* port, int* fam)
    {
        SOCKADDR_S peer;
        word32     peerSz;
        int        ret;

        /* get peer information stored in ssl struct */
        peerSz = sizeof(SOCKADDR_S);
        if ((ret = wolfSSL_dtls_get_peer(ssl, (void*)&peer, &peerSz))
                                                               != WOLFSSL_SUCCESS) {
            return ret;
        }

        /* extract family, ip, and port */
        *fam = ((SOCKADDR_S*)&peer)->ss_family;
        switch (*fam) {
            case WOLFSSL_IP4:
                if (XINET_NTOP(*fam, &(((SOCKADDR_IN*)&peer)->sin_addr),
                                                           ip, *ipSz) == NULL) {
                    WOLFSSL_MSG("XINET_NTOP error");
                    return SOCKET_ERROR_E;
                }
                *port = XNTOHS(((SOCKADDR_IN*)&peer)->sin_port);
                break;

            case WOLFSSL_IP6:
            #ifdef WOLFSSL_IPV6
                if (XINET_NTOP(*fam, &(((SOCKADDR_IN6*)&peer)->sin6_addr),
                                                           ip, *ipSz) == NULL) {
                    WOLFSSL_MSG("XINET_NTOP error");
                    return SOCKET_ERROR_E;
                }
                *port = XNTOHS(((SOCKADDR_IN6*)&peer)->sin6_port);
            #endif /* WOLFSSL_IPV6 */
                break;

            default:
                WOLFSSL_MSG("Unknown family type");
                return SOCKET_ERROR_E;
        }
        ip[*ipSz - 1] = '\0'; /* make sure has terminator */
        *ipSz = (word16)XSTRLEN(ip);

        return WOLFSSL_SUCCESS;
    }

    static int EmbedSetPeerDTLS(WOLFSSL* ssl, char* ip, int ipSz,
                                                   unsigned short port, int fam)
    {
        int    ret;
        SOCKADDR_S addr;

        /* sanity checks on arguments */
        if (ssl == NULL || ip == NULL || ipSz < 0 || ipSz > MAX_EXPORT_IP) {
            return BAD_FUNC_ARG;
        }

        addr.ss_family = fam;
        switch (addr.ss_family) {
            case WOLFSSL_IP4:
                if (XINET_PTON(addr.ss_family, ip,
                                     &(((SOCKADDR_IN*)&addr)->sin_addr)) <= 0) {
                    WOLFSSL_MSG("XINET_PTON error");
                    return SOCKET_ERROR_E;
                }
                ((SOCKADDR_IN*)&addr)->sin_port = XHTONS(port);

                /* peer sa is free'd in wolfSSL_ResourceFree */
                if ((ret = wolfSSL_dtls_set_peer(ssl, (SOCKADDR_IN*)&addr,
                                          sizeof(SOCKADDR_IN)))!= WOLFSSL_SUCCESS) {
                    WOLFSSL_MSG("Import DTLS peer info error");
                    return ret;
                }
                break;

            case WOLFSSL_IP6:
            #ifdef WOLFSSL_IPV6
                if (XINET_PTON(addr.ss_family, ip,
                                   &(((SOCKADDR_IN6*)&addr)->sin6_addr)) <= 0) {
                    WOLFSSL_MSG("XINET_PTON error");
                    return SOCKET_ERROR_E;
                }
                ((SOCKADDR_IN6*)&addr)->sin6_port = XHTONS(port);

                /* peer sa is free'd in wolfSSL_ResourceFree */
                if ((ret = wolfSSL_dtls_set_peer(ssl, (SOCKADDR_IN6*)&addr,
                                         sizeof(SOCKADDR_IN6)))!= WOLFSSL_SUCCESS) {
                    WOLFSSL_MSG("Import DTLS peer info error");
                    return ret;
                }
            #endif /* WOLFSSL_IPV6 */
                break;

            default:
                WOLFSSL_MSG("Unknown address family");
                return BUFFER_E;
        }

        return WOLFSSL_SUCCESS;
    }
#endif /* WOLFSSL_DTLS */

    /* get the peer information in human readable form (ip, port, family)
     * default function assumes BSD sockets
     * can be overridden with wolfSSL_CTX_SetIOGetPeer
     */
    int EmbedGetPeer(WOLFSSL* ssl, char* ip, int* ipSz,
                                                 unsigned short* port, int* fam)
    {
        if (ssl == NULL || ip == NULL || ipSz == NULL ||
                                                  port == NULL || fam == NULL) {
            return BAD_FUNC_ARG;
        }

        if (ssl->options.dtls) {
        #ifdef WOLFSSL_DTLS
            return EmbedGetPeerDTLS(ssl, ip, ipSz, port, fam);
        #else
            return NOT_COMPILED_IN;
        #endif
        }
        else {
            *port = wolfSSL_get_fd(ssl);
            ip[0] = '\0';
            *ipSz = 0;
            *fam  = 0;
            return WOLFSSL_SUCCESS;
        }
    }

    /* set the peer information in human readable form (ip, port, family)
     * default function assumes BSD sockets
     * can be overridden with wolfSSL_CTX_SetIOSetPeer
     */
    int EmbedSetPeer(WOLFSSL* ssl, char* ip, int ipSz,
                                                   unsigned short port, int fam)
    {
        /* sanity checks on arguments */
        if (ssl == NULL || ip == NULL || ipSz < 0 || ipSz > MAX_EXPORT_IP) {
            return BAD_FUNC_ARG;
        }

        if (ssl->options.dtls) {
        #ifdef WOLFSSL_DTLS
            return EmbedSetPeerDTLS(ssl, ip, ipSz, port, fam);
        #else
            return NOT_COMPILED_IN;
        #endif
        }
        else {
            wolfSSL_set_fd(ssl, port);
            (void)fam;
            return WOLFSSL_SUCCESS;
        }
    }
#endif /* WOLFSSL_SESSION_EXPORT */

#ifdef WOLFSSL_LINUXKM
static int linuxkm_send(struct socket *socket, void *buf, int size,
    unsigned int flags)
{
    size_t len;
    int ret;
    struct kvec vec;
    struct msghdr msg = { .msg_flags = flags };

    if (size < 0)
        return -EINVAL;
    if (size == 0)
        return 0;

    len = (size_t)size;
    vec.iov_base = buf;
    vec.iov_len  = len;

    ret = kernel_sendmsg(socket, &msg, &vec, 1, len);
    return ret;
}

static int linuxkm_recv(struct socket *socket, void *buf, int size,
    unsigned int flags)
{
    size_t len;
    int ret;
    struct kvec vec;
    struct msghdr msg = { .msg_flags = flags };

    if (size < 0)
        return -EINVAL;
    if (size == 0)
        return 0;

    len = (size_t)size;
    vec.iov_base = buf;
    vec.iov_len  = len;

    ret = kernel_recvmsg(socket, &msg, &vec, 1, len, msg.msg_flags);
    return ret;
}
#endif /* WOLFSSL_LINUXKM */


int wolfIO_Recv(SOCKET_T sd, char *buf, int sz, int rdFlags)
{
    int recvd;

    if (sz < 0)
        return WOLFSSL_CBIO_ERR_GENERAL;

    recvd = (int)RECV_FUNCTION(sd, buf, (size_t)sz, rdFlags);
    recvd = TranslateIoReturnCode(recvd, sd, SOCKET_RECEIVING);

    return recvd;
}

int wolfIO_Send(SOCKET_T sd, char *buf, int sz, int wrFlags)
{
    int sent;

    if (sz < 0)
        return WOLFSSL_CBIO_ERR_GENERAL;

    sent = (int)SEND_FUNCTION(sd, buf, (size_t)sz, wrFlags);
    sent = TranslateIoReturnCode(sent, sd, SOCKET_SENDING);

    return sent;
}

#if defined(WOLFSSL_HAVE_BIO_ADDR) && defined(WOLFSSL_DTLS) && defined(OPENSSL_EXTRA)

/* As wolfIO_RecvFrom(), also giving the length of the sender's address in
 * addrSz when it is not NULL. */
int wolfssl_local_IORecvFrom(SOCKET_T sd, WOLFSSL_BIO_ADDR* addr,
    word32* addrSz, char* buf, int sz, int rdFlags)
{
    int recvd;
    socklen_t addr_len = (socklen_t)sizeof(*addr);

    if (sz < 0)
        return WOLFSSL_CBIO_ERR_GENERAL;

    recvd = (int)DTLS_RECVFROM_FUNCTION(sd, buf, (size_t)sz, rdFlags,
                                            addr ? &addr->sa : NULL,
                                            addr ? &addr_len : 0);
    recvd = TranslateIoReturnCode(recvd, sd, SOCKET_RECEIVING);
    if ((addrSz != NULL) && (addr != NULL) && (recvd >= 0)) {
        *addrSz = ((size_t)addr_len < sizeof(*addr)) ? (word32)addr_len :
            (word32)sizeof(*addr);
    }

    return recvd;
}

int wolfIO_RecvFrom(SOCKET_T sd, WOLFSSL_BIO_ADDR *addr, char *buf, int sz, int rdFlags)
{
    return wolfssl_local_IORecvFrom(sd, addr, NULL, buf, sz, rdFlags);
}

/* As wolfIO_SendTo(), to an address addrSz long, or as long as its family's
 * when addrSz is 0: the length is part of an abstract Unix-domain name. */
int wolfssl_local_IOSendTo(SOCKET_T sd, WOLFSSL_BIO_ADDR* addr, word32 addrSz,
    char* buf, int sz, int wrFlags)
{
    int sent;
    socklen_t addr_len = (addr == NULL) ? 0 : (addrSz > 0) ?
        (socklen_t)addrSz : wolfSSL_BIO_ADDR_size(addr);

    if (sz < 0)
        return WOLFSSL_CBIO_ERR_GENERAL;

    sent = (int)DTLS_SENDTO_FUNCTION(sd, buf, (size_t)sz, wrFlags,
                                         addr ? &addr->sa : NULL,
                                         addr_len);
    sent = TranslateIoReturnCode(sent, sd, SOCKET_SENDING);

    return sent;
}

int wolfIO_SendTo(SOCKET_T sd, WOLFSSL_BIO_ADDR *addr, char *buf, int sz, int wrFlags)
{
    return wolfssl_local_IOSendTo(sd, addr, 0, buf, sz, wrFlags);
}

#endif /* WOLFSSL_HAVE_BIO_ADDR && WOLFSSL_DTLS && OPENSSL_EXTRA */

#endif /* USE_WOLFSSL_IO */


#ifdef HAVE_HTTP_CLIENT

#if defined(HAVE_OCSP) || (defined(HAVE_CRL) && defined(HAVE_CRL_IO))
    #define WOLFSSL_HTTP_REVOCATION_FETCH
#endif

#if defined(WOLFSSL_HTTP_SOCKET_TIMEOUT) && !defined(USE_WINDOWS_API)
    #include <limits.h>
    #include <poll.h>
    /* select(), fd_set and struct timeval. Strict POSIX builds on musl do not
     * get these from <sys/types.h>. */
    #include <sys/select.h>
#endif

    #ifndef DEFAULT_TIMEOUT_SEC
        #ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
            #define DEFAULT_TIMEOUT_SEC 10
        #else
            #define DEFAULT_TIMEOUT_SEC 0
        #endif
    #endif

#if defined(WOLFSSL_HTTP_SOCKET_TIMEOUT) && !defined(WOLFSSL_HTTP_FETCH_MAX_SEC)
    #define WOLFSSL_HTTP_FETCH_MAX_SEC 120
#endif

#if defined(HAVE_IO_TIMEOUT) || defined(WOLFSSL_HTTP_SOCKET_TIMEOUT)
    static int io_timeout_sec = DEFAULT_TIMEOUT_SEC;
#else
    #define io_timeout_sec 0
#endif

#if defined(HAVE_IO_TIMEOUT) || defined(WOLFSSL_HTTP_SOCKET_TIMEOUT)
    void wolfIO_SetTimeout(int to_sec)
    {
        io_timeout_sec = to_sec;
    }
#endif

#if defined(HAVE_IO_TIMEOUT) || defined(WOLFSSL_HTTP_SOCKET_TIMEOUT)
#if !defined(USE_WINDOWS_API) && !defined(NO_ASN_TIME) && \
    (defined(__unix__) || defined(__APPLE__))
    #define WOLFIO_SELECT_RETRY_EINTR
#endif

#if defined(WOLFSSL_HTTP_SOCKET_TIMEOUT) || defined(WOLFIO_SELECT_RETRY_EINTR)
/* Default LowResTimer() is the POSIX wall clock, which can step mid fetch.
 * Only libcs that ship clock_gettime() in libc get the monotonic clock, and an
 * application clock (USER_TICKS, USER_TIME, TIME_OVERRIDES) is kept. */
#if !defined(USER_TICKS) && !defined(USER_TIME) && !defined(TIME_OVERRIDES) && \
    defined(CLOCK_MONOTONIC) && (defined(__APPLE__) || (defined(__linux__) && \
    (!defined(__GLIBC__) || (__GLIBC__ > 2) || \
     (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 17))))
    #define WOLFIO_TIMEOUT_MONOTONIC
#endif

static word32 wolfIO_TimeoutNow(void)
{
#ifdef WOLFIO_TIMEOUT_MONOTONIC
    struct timespec ts;

    XMEMSET(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return LowResTimer();
    return (word32)ts.tv_sec;
#else
    return LowResTimer();
#endif
}
#endif

#ifndef HAVE_IO_TIMEOUT
    static
#endif
    int wolfIO_SetBlockingMode(SOCKET_T sockfd, int non_blocking)
    {
        int ret = 0;

    #ifdef USE_WINDOWS_API
        unsigned long blocking = non_blocking;
        ret = ioctlsocket(sockfd, FIONBIO, &blocking);
        if (ret == SOCKET_ERROR)
            ret = WOLFSSL_FATAL_ERROR;
    #elif defined(__WATCOMC__) && defined(__OS2__)
        if (ioctl(sockfd, FIONBIO, &non_blocking) == -1)
            ret = WOLFSSL_FATAL_ERROR;
    #else
        ret = fcntl(sockfd, F_GETFL, 0);
        if (ret >= 0) {
            if (non_blocking)
                ret |= O_NONBLOCK;
            else
                ret &= ~O_NONBLOCK;
            ret = fcntl(sockfd, F_SETFL, ret);
        }
    #endif
        if (ret < 0) {
            WOLFSSL_MSG("wolfIO_SetBlockingMode failed");
        }

        return ret;
    }

    static int wolfIO_SelectWait(SOCKET_T sockfd, int to_sec)
    {
        fd_set wfds;
#ifdef USE_WINDOWS_API
        fd_set efds;
#endif
#if defined(WOLFSSL_HTTP_SOCKET_TIMEOUT) && !defined(USE_WINDOWS_API)
        struct pollfd pfd;
#endif
        int nfds = 0;
        struct timeval timeout;
        int ret;
        int soErr = 0;
        XSOCKLENT soErrSz = (XSOCKLENT)sizeof(soErr);

        timeout.tv_sec = (to_sec > 0) ? to_sec : 0;
        timeout.tv_usec = 0;

    #ifndef USE_WINDOWS_API
        nfds = (int)sockfd + 1;

        if (sockfd < 0) {
            WOLFSSL_MSG("socket fd out of FDSET range");
            return WOLFSSL_FATAL_ERROR;
        }
#if defined(WOLFSSL_HTTP_SOCKET_TIMEOUT) && !defined(USE_WINDOWS_API)
        if (sockfd >= FD_SETSIZE) {
            pfd.fd = sockfd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            ret = poll(&pfd, 1, (to_sec <= 0) ? 0 :
                (to_sec > INT_MAX / 1000) ? INT_MAX : to_sec * 1000);
            if (ret == 0)
                return HTTP_TIMEOUT;
        #ifdef WOLFIO_SELECT_RETRY_EINTR
            if (ret < 0 && errno == EINTR)
                return WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_ISR);
        #endif
            if (ret > 0 && (pfd.revents & (POLLOUT | POLLERR | POLLHUP)) &&
                XSOCKET_GETSOCKOPT(sockfd, SOL_SOCKET, SO_ERROR,
                    (char*)&soErr, &soErrSz) == 0 && soErr == 0)
                return 0;
            return SOCKET_ERROR_E;
        }
#else
        if (sockfd >= FD_SETSIZE) {
            WOLFSSL_MSG("socket fd out of FDSET range");
            return WOLFSSL_FATAL_ERROR;
        }
#endif
    #endif

        FD_ZERO(&wfds);
        FD_SET(sockfd, &wfds);

    #ifdef USE_WINDOWS_API
        /* Winsock reports a failed non-blocking connect in exceptfds. */
        FD_ZERO(&efds);
        FD_SET(sockfd, &efds);
        ret = select(nfds, NULL, &wfds, &efds, &timeout);
    #else
        ret = select(nfds, NULL, &wfds, NULL, &timeout);
    #endif
        if (ret == 0) {
    #ifdef DEBUG_HTTP
            fprintf(stderr, "Timeout: %d\n", ret);
    #endif
            return HTTP_TIMEOUT;
        }
    #ifdef WOLFIO_SELECT_RETRY_EINTR
        else if (ret < 0 && errno == EINTR) {
            return WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_ISR);
        }
    #endif
    #ifdef USE_WINDOWS_API
        else if (ret > 0 && FD_ISSET(sockfd, &efds)) {
            WOLFSSL_MSG("Select connect failed");
            return SOCKET_ERROR_E;
        }
    #endif
        else if (ret > 0 && FD_ISSET(sockfd, &wfds)) {
            if (XSOCKET_GETSOCKOPT(sockfd, SOL_SOCKET, SO_ERROR,
                    (char*)&soErr, &soErrSz) == 0 && soErr == 0)
                return 0;
        }

        WOLFSSL_MSG("Select error");
        return SOCKET_ERROR_E;
    }

#ifndef HAVE_IO_TIMEOUT
    static
#endif
    int wolfIO_Select(SOCKET_T sockfd, int to_sec)
    {
        int ret;
        int waitSec = (to_sec > 0) ? to_sec : 0;
    #ifdef WOLFIO_SELECT_RETRY_EINTR
        word32 start = wolfIO_TimeoutNow();
        word32 elapsed;
    #endif

        ret = wolfIO_SelectWait(sockfd, waitSec);
    #ifdef WOLFIO_SELECT_RETRY_EINTR
        /* select() and poll() are never restarted after a signal handler. */
        while (ret == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_ISR)) {
            elapsed = wolfIO_TimeoutNow() - start;
            ret = (elapsed >= (word32)waitSec) ? HTTP_TIMEOUT :
                wolfIO_SelectWait(sockfd, waitSec - (int)elapsed);
        }
    #endif
        return ret;
    }
#endif /* HAVE_IO_TIMEOUT || WOLFSSL_HTTP_SOCKET_TIMEOUT */

#ifdef WOLFSSL_HTTP_REVOCATION_FETCH
typedef struct WolfIoHttpFetchCtx {
    SOCKET_T sfd;
    int timeoutSec;
    word32 startTime;
    word32 lastIoTime;
} WolfIoHttpFetchCtx;

#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
static void wolfIO_HttpFetchStart(WolfIoHttpFetchCtx* fetch)
{
    fetch->startTime = wolfIO_TimeoutNow();
    fetch->lastIoTime = fetch->startTime;
}

static int wolfIO_HttpFetchSetTimeout(WolfIoHttpFetchCtx* fetch,
    int option)
{
    word32 now;
    word32 idle;
    word32 total;
    word32 maxSec;
    word32 remaining;
#ifdef USE_WINDOWS_API
    DWORD timeout;
#else
    struct timeval timeout;
#endif

    if (fetch->timeoutSec <= 0)
        return 0;

    /* timeoutSec bounds each stall; the total cap still bounds a slow drip. */
    maxSec = (word32)fetch->timeoutSec;
    if (maxSec < (word32)WOLFSSL_HTTP_FETCH_MAX_SEC)
        maxSec = (word32)WOLFSSL_HTTP_FETCH_MAX_SEC;
    now = wolfIO_TimeoutNow();
    idle = now - fetch->lastIoTime;
    total = now - fetch->startTime;
    if (idle >= (word32)fetch->timeoutSec || total >= maxSec)
        return WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT);
    remaining = (word32)fetch->timeoutSec - idle;
    if (remaining > maxSec - total)
        remaining = maxSec - total;
    if (remaining > 86400U)
        remaining = 86400U;

#ifdef USE_WINDOWS_API
    timeout = remaining * 1000U;
#else
    XMEMSET(&timeout, 0, sizeof(timeout));
    timeout.tv_sec = (time_t)remaining;
#endif
    if (XSOCKET_SETSOCKOPT(fetch->sfd, SOL_SOCKET, option,
            (char*)&timeout, sizeof(timeout)) != 0)
        return WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL);
    return 0;
}
#endif /* WOLFSSL_HTTP_SOCKET_TIMEOUT */

/* A socket with a send/receive timeout set is not restarted after a signal
 * handler, even under SA_RESTART; each retry re-checks the fetch deadlines. */
static int wolfIO_HttpFetchRetry(const WolfIoHttpFetchCtx* fetch, int ret)
{
#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
    return (ret == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_ISR)) &&
        (fetch->timeoutSec > 0);
#else
    (void)fetch;
    (void)ret;
    return 0;
#endif
}

static int wolfIO_HttpFetchSend(WolfIoHttpFetchCtx* fetch, char* buf, int sz)
{
    int ret;
    int sent = 0;

    while (sent < sz) {
#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
        ret = wolfIO_HttpFetchSetTimeout(fetch, SO_SNDTIMEO);
        if (ret != 0)
            return ret;
#endif
        ret = wolfIO_Send(fetch->sfd, buf + sent, sz - sent, 0);
        if (wolfIO_HttpFetchRetry(fetch, ret))
            continue;
        if (ret == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE))
            return WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT);
        if (ret < 0)
            return ret;
        if (ret == 0)
            return WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL);
        sent += ret;
#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
        fetch->lastIoTime = wolfIO_TimeoutNow();
#endif
    }
    return sent;
}

static int wolfIO_HttpFetchRecv(char* buf, int sz, void* ctx)
{
    WolfIoHttpFetchCtx* fetch = (WolfIoHttpFetchCtx*)ctx;
    int ret;

    do {
#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
        ret = wolfIO_HttpFetchSetTimeout(fetch, SO_RCVTIMEO);
        if (ret != 0)
            return ret;
#endif
        ret = wolfIO_Recv(fetch->sfd, buf, sz, 0);
    } while (wolfIO_HttpFetchRetry(fetch, ret));
    if (ret == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ))
        ret = WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT);
#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
    if (ret > 0)
        fetch->lastIoTime = wolfIO_TimeoutNow();
#endif
    return ret;
}
#endif /* WOLFSSL_HTTP_REVOCATION_FETCH */

static word32 wolfIO_Word16ToString(char* d, word16 number)
{
    word32 i = 0;
    word16 order = 10000;
    word16 digit;

    if (d == NULL)
        return i;

    if (number == 0)
        d[i++] = '0';
    else {
        while (order) {
            digit = number / order;
            if (i > 0 || digit != 0)
                d[i++] = (char)digit + '0';
            if (digit != 0)
                number = (word16) (number % (digit * order));

            order = (order > 1) ? order / 10 : 0;
        }
    }
    d[i] = 0; /* null terminate */

    return i;
}

int wolfIO_TcpConnect(SOCKET_T* sockfd, const char* ip, word16 port, int to_sec)
{
#ifdef HAVE_SOCKADDR
    int ret = 0;
    SOCKADDR_S addr;
    socklen_t sockaddr_len;
#if defined(HAVE_GETADDRINFO)
    /* use getaddrinfo */
    ADDRINFO hints;
    ADDRINFO* answer = NULL;
    char strPort[6];
#else
    /* use gethostbyname */
#if defined(__GLIBC__) && (__GLIBC__ >= 2) && defined(__USE_MISC) && \
    !defined(SINGLE_THREADED)
    HOSTENT entry_buf, *entry = NULL;
    char *ghbn_r_buf = NULL;
    int ghbn_r_errno;
#else
    HOSTENT *entry;
#endif
#ifdef WOLFSSL_IPV6
    SOCKADDR_IN6 *sin;
#else
    SOCKADDR_IN *sin;
#endif /* WOLFSSL_IPV6 */
#endif /* HAVE_GETADDRINFO */

    if (sockfd == NULL || ip == NULL) {
        return WOLFSSL_FATAL_ERROR;
    }

#if !defined(HAVE_GETADDRINFO)
#ifdef WOLFSSL_IPV6
    sockaddr_len = sizeof(SOCKADDR_IN6);
#else
    sockaddr_len = sizeof(SOCKADDR_IN);
#endif /* WOLFSSL_IPV6 */
#endif /* !HAVE_GETADDRINFO */
    XMEMSET(&addr, 0, sizeof(addr));

#ifdef WOLFIO_DEBUG
    printf("TCP Connect: %s:%d\n", ip, port);
#endif

    /* use gethostbyname for c99 */
#if defined(HAVE_GETADDRINFO)
    XMEMSET(&hints, 0, sizeof(hints));
#ifdef WOLFSSL_IPV6
    hints.ai_family = AF_UNSPEC; /* detect IPv4 or IPv6 */
#else
    hints.ai_family = AF_INET;   /* detect only IPv4 */
#endif
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    if (wolfIO_Word16ToString(strPort, port) == 0) {
        WOLFSSL_MSG("invalid port number for responder");
        return WOLFSSL_FATAL_ERROR;
    }

    if (getaddrinfo(ip, strPort, &hints, &answer) < 0 || answer == NULL) {
        WOLFSSL_MSG("no addr info for responder");
        return WOLFSSL_FATAL_ERROR;
    }

    sockaddr_len = answer->ai_addrlen;
    XMEMCPY(&addr, answer->ai_addr, (size_t)sockaddr_len);
    freeaddrinfo(answer);
#else
#if defined(__GLIBC__) && (__GLIBC__ >= 2) && defined(__USE_MISC) && \
    !defined(SINGLE_THREADED)
    /* 2048 is a magic number that empirically works.  the header and
     * documentation provide no guidance on appropriate buffer size other than
     * "if buf is too small, the functions will return ERANGE, and the call
     * should be retried with a larger buffer."
     */
    ghbn_r_buf = (char *)XMALLOC(2048, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (ghbn_r_buf != NULL) {
        gethostbyname_r(ip, &entry_buf, ghbn_r_buf, 2048, &entry, &ghbn_r_errno);
    }
#else
    entry = gethostbyname(ip);
#endif

    if (entry) {
        char* hAddr;

        /* macOS does not align h_addr_list, so copy the pointer out. */
        XMEMCPY(&hAddr, entry->h_addr_list, sizeof(hAddr));
    #ifdef WOLFSSL_IPV6
        sin = (SOCKADDR_IN6 *)&addr;
        sin->sin6_family = AF_INET6;
        sin->sin6_port = XHTONS(port);
        XMEMCPY(&sin->sin6_addr, hAddr, entry->h_length);
    #else
        sin = (SOCKADDR_IN *)&addr;
        sin->sin_family = AF_INET;
        sin->sin_port = XHTONS(port);
        XMEMCPY(&sin->sin_addr.s_addr, hAddr, (size_t)entry->h_length);
    #endif
    }

#if defined(__GLIBC__) && (__GLIBC__ >= 2) && defined(__USE_MISC) && \
    !defined(SINGLE_THREADED)
    XFREE(ghbn_r_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    if (entry == NULL) {
        WOLFSSL_MSG("no addr info for responder");
        return WOLFSSL_FATAL_ERROR;
    }
#endif

    *sockfd = (SOCKET_T)wc_socket_cloexec(addr.ss_family, SOCK_STREAM, 0);
#ifdef USE_WINDOWS_API
    if (*sockfd == SOCKET_INVALID)
#else
    if (*sockfd <= SOCKET_INVALID)
#endif
    {
        WOLFSSL_MSG("bad socket fd, out of fds?");
        *sockfd = SOCKET_INVALID;
        return WOLFSSL_FATAL_ERROR;
    }

#if defined(HAVE_IO_TIMEOUT) || defined(WOLFSSL_HTTP_SOCKET_TIMEOUT)
    /* if timeout value provided then set socket non-blocking */
    if (to_sec > 0) {
        if (wolfIO_SetBlockingMode(*sockfd, 1) < 0) {
            CloseSocket(*sockfd);
            *sockfd = SOCKET_INVALID;
            return WOLFSSL_FATAL_ERROR;
        }
    }
#else
    (void)to_sec;
#endif /* HAVE_IO_TIMEOUT || WOLFSSL_HTTP_SOCKET_TIMEOUT */

    ret = XSOCKET_CONNECT(*sockfd, (SOCKADDR *)&addr, sockaddr_len);
#if defined(HAVE_IO_TIMEOUT) || defined(WOLFSSL_HTTP_SOCKET_TIMEOUT)
    if ((ret != 0) && (to_sec > 0)) {
#ifdef USE_WINDOWS_API
        if ((ret == SOCKET_ERROR) &&
            (wolfSSL_LastError(ret, *sockfd) == SOCKET_EWOULDBLOCK))
#else
        if (errno == EINPROGRESS)
#endif
        {
            /* wait for connect to complete */
            ret = wolfIO_Select(*sockfd, to_sec);
        }
    }
    if (to_sec > 0 && wolfIO_SetBlockingMode(*sockfd, 0) < 0 && ret == 0)
        ret = WOLFSSL_FATAL_ERROR;
#endif /* HAVE_IO_TIMEOUT || WOLFSSL_HTTP_SOCKET_TIMEOUT */
    if (ret != 0) {
        WOLFSSL_MSG("Responder tcp connect failed");
        CloseSocket(*sockfd);
        *sockfd = SOCKET_INVALID;
        return (ret == WC_NO_ERR_TRACE(HTTP_TIMEOUT)) ?
            WC_NO_ERR_TRACE(HTTP_TIMEOUT) : WOLFSSL_FATAL_ERROR;
    }
    return ret;
#else
    (void)sockfd;
    (void)ip;
    (void)port;
    (void)to_sec;
    return WOLFSSL_FATAL_ERROR;
#endif /* HAVE_SOCKADDR */
}

int wolfIO_TcpBind(SOCKET_T* sockfd, word16 port)
{
#ifdef HAVE_SOCKADDR
    int ret = 0;
    SOCKADDR_S addr;
#ifdef WOLFSSL_IPV6
    socklen_t sockaddr_len = sizeof(SOCKADDR_IN6);
    SOCKADDR_IN6 *sin = (SOCKADDR_IN6 *)&addr;
#else
    socklen_t sockaddr_len = sizeof(SOCKADDR_IN);
    SOCKADDR_IN *sin = (SOCKADDR_IN *)&addr;
#endif

    if (sockfd == NULL || port < 1) {
        return WOLFSSL_FATAL_ERROR;
    }

    XMEMSET(&addr, 0, sizeof(addr));

#ifdef WOLFSSL_IPV6
    sin->sin6_family = AF_INET6;
    sin->sin6_addr = in6addr_any;
    sin->sin6_port = XHTONS(port);
    *sockfd = (SOCKET_T)wc_socket_cloexec(AF_INET6, SOCK_STREAM, 0);
#else
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = INADDR_ANY;
    sin->sin_port = XHTONS(port);
    *sockfd = (SOCKET_T)wc_socket_cloexec(AF_INET, SOCK_STREAM, 0);
#endif

#ifdef USE_WINDOWS_API
    if (*sockfd == SOCKET_INVALID)
#else
    if (*sockfd <= SOCKET_INVALID)
#endif
    {
        WOLFSSL_MSG("socket failed");
        *sockfd = SOCKET_INVALID;
        return WOLFSSL_FATAL_ERROR;
    }

#if !defined(USE_WINDOWS_API) && !defined(WOLFSSL_MDK_ARM)\
                   && !defined(WOLFSSL_KEIL_TCP_NET) && !defined(WOLFSSL_ZEPHYR)
    {
        int optval  = 1;
        XSOCKLENT optlen = sizeof(optval);
        ret = XSOCKET_SETSOCKOPT(*sockfd, SOL_SOCKET, SO_REUSEADDR, &optval,
                                 optlen);
    }
#endif

    if (ret == 0)
        ret = XSOCKET_BIND(*sockfd, (SOCKADDR *)sin, sockaddr_len);
    if (ret == 0)
        ret = XSOCKET_LISTEN(*sockfd, SOMAXCONN);

    if (ret != 0) {
        WOLFSSL_MSG("wolfIO_TcpBind failed");
        CloseSocket(*sockfd);
        *sockfd = SOCKET_INVALID;
        ret = WOLFSSL_FATAL_ERROR;
    }

    return ret;
#else
    (void)sockfd;
    (void)port;
    return WOLFSSL_FATAL_ERROR;
#endif /* HAVE_SOCKADDR */
}

#ifdef HAVE_SOCKADDR
int wolfIO_TcpAccept(SOCKET_T sockfd, SOCKADDR* peer_addr, XSOCKLENT* peer_len)
{
    return (int)wc_accept_cloexec((int)sockfd, peer_addr, peer_len);
}
#endif /* HAVE_SOCKADDR */

#ifndef HTTP_SCRATCH_BUFFER_SIZE
    #define HTTP_SCRATCH_BUFFER_SIZE 512
#endif
#ifndef MAX_URL_ITEM_SIZE
    #define MAX_URL_ITEM_SIZE   80
#endif

int wolfIO_DecodeUrl(const char* url, int urlSz, char* outName, char* outPath,
    word16* outPort)
{
    int result = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);

    if (url == NULL || urlSz == 0) {
        if (outName)
            *outName = 0;
        if (outPath)
            *outPath = 0;
        if (outPort)
            *outPort = 0;
    }
    else {
        int i, cur;

        /* need to break the url down into scheme, address, and port */
        /*     "http://example.com:8080/" */
        /*     "http://[::1]:443/"        */
        if (XSTRNCMP(url, "http://", 7) == 0) {
            cur = 7;
        } else cur = 0;

        i = 0;
        if (url[cur] == '[') {
            cur++;
            /* copy until ']' */
            while (i < MAX_URL_ITEM_SIZE-1 && cur < urlSz && url[cur] != 0 &&
                    url[cur] != ']') {
                if (url[cur] == '\r' || url[cur] == '\n')
                    return WOLFSSL_FATAL_ERROR;
                if (outName)
                    outName[i] = url[cur];
                i++; cur++;
            }
            /* A bracketed IPv6 literal must be terminated by ']'. The loop
             * above can also stop on end-of-buffer, NUL, or the length cap,
             * none of which represent a well-formed host. Reject those cases
             * rather than accepting the unterminated tail as the hostname. */
            if (cur >= urlSz || url[cur] != ']')
                return WOLFSSL_FATAL_ERROR;
            cur++; /* skip ']' */
        }
        else {
            while (i < MAX_URL_ITEM_SIZE-1 && cur < urlSz && url[cur] != 0 &&
                    url[cur] != ':' && url[cur] != '/') {
                if (url[cur] == '\r' || url[cur] == '\n')
                    return WOLFSSL_FATAL_ERROR;
                if (outName)
                    outName[i] = url[cur];
                i++; cur++;
            }
        }
        if (outName)
            outName[i] = 0;
        /* Need to pick out the path after the domain name */

        if (cur < urlSz && url[cur] == ':') {
            char port[5];
            int j;
            word32 bigPort = 0;
            i = 0;
            cur++;

            XMEMSET(port, 0, sizeof(port));

            while (i < 5 && cur < urlSz && url[cur] != 0 && url[cur] != '/') {
                port[i] = url[cur];
                i++; cur++;
            }

            /* A valid port is at most 5 digits; if more characters remain
             * before the path/terminator the port field is malformed (e.g.
             * a 6-digit port) and must be rejected rather than parsed from a
             * truncated digit string. */
            if (cur < urlSz && url[cur] != 0 && url[cur] != '/')
                return WOLFSSL_FATAL_ERROR;

            for (j = 0; j < i; j++) {
                if (port[j] < '0' || port[j] > '9') return WOLFSSL_FATAL_ERROR;
                bigPort = (bigPort * 10) + (word32)(port[j] - '0');
            }
            /* Reject out-of-range ports rather than silently truncating to
             * word16, which would otherwise wrap (e.g. 65536 -> 0) and
             * connect to an unintended port. */
            if (bigPort > WOLFSSL_MAX_16BIT)
                return WOLFSSL_FATAL_ERROR;
            if (outPort)
                *outPort = (word16)bigPort;
        }
        else if (outPort)
            *outPort = 80;


        if (cur < urlSz && url[cur] == '/') {
            i = 0;
            while (i < MAX_URL_ITEM_SIZE-1 && cur < urlSz && url[cur] != 0) {
                if (url[cur] == '\r' || url[cur] == '\n')
                    return WOLFSSL_FATAL_ERROR;
                if (outPath)
                    outPath[i] = url[cur];
                i++; cur++;
            }
            if (outPath)
                outPath[i] = 0;
        }
        else if (outPath) {
            outPath[0] = '/';
            outPath[1] = 0;
        }

        result = 0;
    }

    return result;
}

#ifndef WOLFIO_HTTP_MAX_BODY
/* Upper bound on an HTTP body that will be buffered in memory. */
#define WOLFIO_HTTP_MAX_BODY (32 * 1024 * 1024)
#endif

static int wolfIO_HttpProcessResponseBuf(WolfSSLGenericIORecvCb ioCb,
    void* ioCbCtx, byte **recvBuf, int* recvBufSz, int chunkSz, char* start,
    int len, int dynType, void* heap)
{
    byte* newRecvBuf = NULL;
    int newRecvSz;
    int pos = 0;

    WOLFSSL_MSG("Processing HTTP response");
#ifdef WOLFIO_DEBUG
    printf("HTTP Chunk %d->%d\n", *recvBufSz, chunkSz);
#endif

    (void)heap;
    (void)dynType;

    if (chunkSz < 0 || len < 0) {
        WOLFSSL_MSG("wolfIO_HttpProcessResponseBuf invalid chunk or length size");
        return MEMORY_E;
    }

    if (chunkSz > WOLFIO_HTTP_MAX_BODY) {
        WOLFSSL_MSG("wolfIO_HttpProcessResponseBuf chunk too large");
        return BUFFER_ERROR;
    }

    if (*recvBufSz < 0 || *recvBufSz > WOLFIO_HTTP_MAX_BODY - chunkSz) {
        WOLFSSL_MSG("wolfIO_HttpProcessResponseBuf aggregate body too large");
        return BUFFER_ERROR;
    }

    if (len > chunkSz) {
        WOLFSSL_MSG("wolfIO_HttpProcessResponseBuf len exceeds chunk size");
        return WOLFSSL_FATAL_ERROR;
    }

    newRecvSz = *recvBufSz + chunkSz;

    if (newRecvSz <= 0) {
        WOLFSSL_MSG("wolfIO_HttpProcessResponseBuf new receive size overflow");
        return MEMORY_E;
    }

    newRecvBuf = (byte*)XMALLOC((size_t)newRecvSz, heap, dynType);
    if (newRecvBuf == NULL) {
        WOLFSSL_MSG("wolfIO_HttpProcessResponseBuf malloc failed");
        return MEMORY_E;
    }

    /* if buffer already exists, then we are growing it */
    if (*recvBuf) {
        XMEMCPY(&newRecvBuf[pos], *recvBuf, (size_t) *recvBufSz);
        XFREE(*recvBuf, heap, dynType);
        pos += *recvBufSz;
        *recvBuf = NULL;
    }

    /* copy the remainder of the httpBuf into the respBuf */
    if (len != 0) {
        if (pos + len <= newRecvSz) {
            XMEMCPY(&newRecvBuf[pos], start, (size_t)len);
            pos += len;
        }
        else {
            WOLFSSL_MSG("wolfIO_HttpProcessResponseBuf bad size");
            XFREE(newRecvBuf, heap, dynType);
            return WOLFSSL_FATAL_ERROR;
        }
    }

    /* receive the remainder of chunk */
    while (len < chunkSz) {
        int rxSz = ioCb((char*)&newRecvBuf[pos], chunkSz-len, ioCbCtx);
        if (rxSz > 0) {
            len += rxSz;
            pos += rxSz;
        }
        else {
            WOLFSSL_MSG("wolfIO_HttpProcessResponseBuf recv failed");
            XFREE(newRecvBuf, heap, dynType);
            /* The body parse is not resumable, so WANT_READ is fatal here. */
            if (rxSz == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT))
                return HTTP_TIMEOUT;
            return WOLFSSL_FATAL_ERROR;
        }
    }

    *recvBuf = newRecvBuf;
    *recvBufSz = newRecvSz;

    return 0;
}

int wolfIO_HttpProcessResponseGenericIO(WolfSSLGenericIORecvCb ioCb,
    void* ioCbCtx, const char** appStrList, unsigned char** respBuf,
    unsigned char* httpBuf, int httpBufSz, int dynType, void* heap)
{
    static const char HTTP_PROTO[] = "HTTP/1.";
    static const char HTTP_STATUS_200[] = "200";
    int result = 0;
    int len = 0;
    char *start, *end;
    int respBufSz = 0;
    int isChunked = 0, chunkSz = 0;
    enum phr_state { phr_init, phr_http_start, phr_have_length, phr_have_type,
                     phr_wait_end, phr_get_chunk_len, phr_get_chunk_data,
                     phr_http_end
    } state = phr_init;

    WOLFSSL_ENTER("wolfIO_HttpProcessResponse");

    *respBuf = NULL;
    start = end = NULL;
    do {
        if (state == phr_get_chunk_data) {
            /* get chunk of data */
            result = wolfIO_HttpProcessResponseBuf(ioCb, ioCbCtx, respBuf,
                &respBufSz, chunkSz, start, len, dynType, heap);
            if (result != 0) {
                XFREE(*respBuf, heap, dynType);
                *respBuf = NULL;
                WOLFSSL_ERROR(result);
                return result;
            }

            state = phr_get_chunk_len;
            end = NULL;
            len = 0;
        }

        /* read data if no \r\n or first time */
        if ((start == NULL) || (end == NULL)) {
            if (httpBufSz < len + 1) {
                return BUFFER_ERROR; /* can't happen, but Coverity thinks it
                                      * can.
                                      */
            }
            result = ioCb((char*)httpBuf+len, httpBufSz-len-1, ioCbCtx);
            if (result > 0) {
                len += result;
                start = (char*)httpBuf;
                start[len] = 0;
            }
            else {
                if (result == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ)) {
                    return OCSP_WANT_READ;
                }
                if (result == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_TIMEOUT)) {
                    return HTTP_TIMEOUT;
                }

                WOLFSSL_MSG("wolfIO_HttpProcessResponse recv http from peer failed");
                return HTTP_RECV_ERR;
            }
        }
        end = XSTRSTR(start, "\r\n"); /* locate end */

        /* handle incomplete rx */
        if (end == NULL) {
            if (len != 0)
                XMEMMOVE(httpBuf, start, (size_t)len);
            start = end = NULL;
        }
        /* when start is "\r\n" */
        else if (end == start) {
            /* if waiting for end or need chunk len */
            if (state == phr_wait_end || state == phr_get_chunk_len) {
                state = (isChunked) ? phr_get_chunk_len : phr_http_end;
                len -= 2; start += 2; /* skip \r\n */
             }
             else {
                WOLFSSL_MSG("wolfIO_HttpProcessResponse header ended early");
                return HTTP_HEADER_ERR;
             }
        }
        else {
            *end = 0; /* null terminate */
            len -= (int)(end - start) + 2;
                /* adjust len to remove the first line including the /r/n */

        #ifdef WOLFIO_DEBUG
            printf("HTTP Resp: %s\n", start);
        #endif

            switch (state) {
                case phr_init:
                    /* length of "HTTP/1.x 200" == 12*/
                    if (XSTRLEN(start) < 12) {
                        WOLFSSL_MSG("wolfIO_HttpProcessResponse HTTP header "
                            "too short.");
                        return HTTP_HEADER_ERR;
                    }
                    if (XSTRNCASECMP(start, HTTP_PROTO,
                                     sizeof(HTTP_PROTO) - 1) != 0) {
                        WOLFSSL_MSG("wolfIO_HttpProcessResponse HTTP header "
                            "doesn't start with HTTP/1.");
                        return HTTP_PROTO_ERR;
                    }
                    /* +2 for HTTP minor version and space between version and
                     * status code. */
                    start += sizeof(HTTP_PROTO) - 1 + 2 ;
                    if (XSTRNCASECMP(start, HTTP_STATUS_200,
                                     sizeof(HTTP_STATUS_200) - 1) != 0) {
                        WOLFSSL_MSG("wolfIO_HttpProcessResponse HTTP header "
                            "doesn't have status code 200.");
                        return HTTP_STATUS_ERR;
                    }
                    state = phr_http_start;
                    break;
                case phr_http_start:
                case phr_have_length:
                case phr_have_type:
                    if (XSTRNCASECMP(start, "Content-Type:", 13) == 0) {
                        int i;

                        start += 13;
                        while (*start == ' ') start++;

                        /* try and match against appStrList */
                        i = 0;
                        while (appStrList[i] != NULL) {
                            if (XSTRNCASECMP(start, appStrList[i],
                                                XSTRLEN(appStrList[i])) == 0) {
                                break;
                            }
                            i++;
                        }
                        if (appStrList[i] == NULL) {
                            WOLFSSL_MSG("wolfIO_HttpProcessResponse appstr mismatch");
                            return HTTP_APPSTR_ERR;
                        }
                        state = (state == phr_http_start) ? phr_have_type : phr_wait_end;
                    }
                    else if (XSTRNCASECMP(start, "Content-Length:", 15) == 0) {
                        start += 15;
                        while (*start == ' ') start++;
                        chunkSz = XATOI(start);
                        state = (state == phr_http_start) ? phr_have_length : phr_wait_end;
                    }
                    else if (XSTRNCASECMP(start, "Transfer-Encoding:", 18) == 0) {
                        start += 18;
                        while (*start == ' ') start++;
                        if (XSTRNCASECMP(start, "chunked", 7) == 0) {
                            isChunked = 1;
                            state = (state == phr_http_start) ? phr_have_length : phr_wait_end;
                        }
                    }
                    break;
                case phr_get_chunk_len:
                    chunkSz = (int)strtol(start, NULL, 16); /* hex format */
                    state = (chunkSz == 0) ? phr_http_end : phr_get_chunk_data;
                    break;
                case phr_get_chunk_data:
                    /* processing for chunk data done above, since \r\n isn't required */
                case phr_wait_end:
                case phr_http_end:
                    /* do nothing */
                    break;
            } /* switch (state) */

            /* skip to end plus \r\n */
            start = end + 2;
        }
    } while (state != phr_http_end);

    if (!isChunked) {
        result = wolfIO_HttpProcessResponseBuf(ioCb, ioCbCtx, respBuf,
                &respBufSz, chunkSz, start, len, dynType, heap);
    }

    if (result >= 0) {
        result = respBufSz;
    }
    else {
        WOLFSSL_ERROR(result);
    }

    return result;
}

static int httpResponseIoCb(char* buf, int sz, void* ctx)
{
    /* Double cast to silence the compiler int/pointer width msg */
    return wolfIO_Recv((SOCKET_T)(uintptr_t)ctx, buf, sz, 0);
}

int wolfIO_HttpProcessResponse(int sfd, const char** appStrList,
    byte** respBuf, byte* httpBuf, int httpBufSz, int dynType, void* heap)
{
    return wolfIO_HttpProcessResponseGenericIO(httpResponseIoCb,
            /* Double cast to silence the compiler int/pointer width msg */
            (void*)(uintptr_t)sfd, appStrList, respBuf, httpBuf, httpBufSz,
            dynType, heap);
}

int wolfIO_HttpBuildRequest(const char *reqType, const char *domainName,
                               const char *path, int pathLen, int reqSz, const char *contentType,
                               byte *buf, int bufSize)
{
    return wolfIO_HttpBuildRequest_ex(reqType, domainName, path, pathLen, reqSz, contentType, "", buf, bufSize);
}

/* Returns 1 if the buffer contains a CR or LF byte, 0 otherwise. Used to
 * reject attacker-controlled URL components that would allow HTTP header
 * injection or request splitting. */
static int wolfIO_UrlHasCrlf(const char* in, int inSz)
{
    int i = 0;
    if (in == NULL)
        return 0;
    for (i = 0; i < inSz; i++) {
        if (in[i] == '\r' || in[i] == '\n')
            return 1;
    }
    return 0;
}

int wolfIO_HttpBuildRequest_ex(const char *reqType, const char *domainName,
                                const char *path, int pathLen, int reqSz, const char *contentType,
                                const char *exHdrs, byte *buf, int bufSize)
    {
    word32 reqTypeLen, domainNameLen, reqSzStrLen, contentTypeLen, exHdrsLen, maxLen;
    char reqSzStr[6];
    char* req = (char*)buf;
    const char* blankStr = " ";
    const char* http11Str = " HTTP/1.1";
    const char* hostStr = "\r\nHost: ";
    const char* contentLenStr = "\r\nContent-Length: ";
    const char* contentTypeStr = "\r\nContent-Type: ";
    const char* singleCrLfStr = "\r\n";
    const char* doubleCrLfStr = "\r\n\r\n";
    word32 blankStrLen, http11StrLen, hostStrLen, contentLenStrLen,
        contentTypeStrLen, singleCrLfStrLen, doubleCrLfStrLen;

    /* reject NULL pointers and invalid lengths before any deref or length
     * math: the XSTRLEN/copy calls below assume non-NULL inputs */
    if (reqType == NULL || domainName == NULL || path == NULL ||
            contentType == NULL || pathLen < 0 || bufSize <= 0)
        return 0;

    reqTypeLen = (word32)XSTRLEN(reqType);
    domainNameLen = (word32)XSTRLEN(domainName);
    reqSzStrLen = wolfIO_Word16ToString(reqSzStr, (word16)reqSz);
    contentTypeLen = (word32)XSTRLEN(contentType);

    /* reject CR/LF in the path or host to prevent HTTP header injection or
     * request splitting from attacker-controlled URL components */
    if (wolfIO_UrlHasCrlf(path, pathLen) ||
            wolfIO_UrlHasCrlf(domainName, (int)domainNameLen)) {
        return 0;
    }

    blankStrLen = (word32)XSTRLEN(blankStr);
    http11StrLen = (word32)XSTRLEN(http11Str);
    hostStrLen = (word32)XSTRLEN(hostStr);
    contentLenStrLen = (word32)XSTRLEN(contentLenStr);
    contentTypeStrLen = (word32)XSTRLEN(contentTypeStr);

    if(exHdrs){
        singleCrLfStrLen = (word32)XSTRLEN(singleCrLfStr);
        exHdrsLen = (word32)XSTRLEN(exHdrs);
    } else {
        singleCrLfStrLen = 0;
        exHdrsLen = 0;
    }

    doubleCrLfStrLen = (word32)XSTRLEN(doubleCrLfStr);

    /* determine max length and check it */
    maxLen =
        reqTypeLen +
        blankStrLen +
        (word32)pathLen +
        http11StrLen +
        hostStrLen +
        domainNameLen +
        contentLenStrLen +
        reqSzStrLen +
        contentTypeStrLen +
        contentTypeLen +
        singleCrLfStrLen +
        exHdrsLen +
        doubleCrLfStrLen +
        (word32)1 /* null term */;
    if (maxLen > (word32)bufSize)
        return 0;

    XSTRNCPY((char*)buf, reqType, (size_t)bufSize);
    buf += reqTypeLen; bufSize -= (int)reqTypeLen;
    XSTRNCPY((char*)buf, blankStr, (size_t)bufSize);
    buf += blankStrLen; bufSize -= (int)blankStrLen;
    /* path may not be NUL terminated (CRL raw-URL case passes a pointer into
     * the certificate with only pathLen valid bytes), so bound the copy to
     * pathLen rather than scanning for a NUL */
    XMEMCPY((char*)buf, path, (size_t)pathLen);
    buf += pathLen; bufSize -= (int)pathLen;
    XSTRNCPY((char*)buf, http11Str, (size_t)bufSize);
    buf += http11StrLen; bufSize -= (int)http11StrLen;
    if (domainNameLen > 0) {
        XSTRNCPY((char*)buf, hostStr, (size_t)bufSize);
        buf += hostStrLen; bufSize -= (int)hostStrLen;
        XSTRNCPY((char*)buf, domainName, (size_t)bufSize);
        buf += domainNameLen; bufSize -= (int)domainNameLen;
    }
    if (reqSz > 0 && reqSzStrLen > 0) {
        XSTRNCPY((char*)buf, contentLenStr, (size_t)bufSize);
        buf += contentLenStrLen; bufSize -= (int)contentLenStrLen;
        XSTRNCPY((char*)buf, reqSzStr, (size_t)bufSize);
        buf += reqSzStrLen; bufSize -= (int)reqSzStrLen;
    }
    if (contentTypeLen > 0) {
        XSTRNCPY((char*)buf, contentTypeStr, (size_t)bufSize);
        buf += contentTypeStrLen; bufSize -= (int)contentTypeStrLen;
        XSTRNCPY((char*)buf, contentType, (size_t)bufSize);
        buf += contentTypeLen; bufSize -= (int)contentTypeLen;
    }
    if (exHdrsLen > 0)
    {
        XSTRNCPY((char *)buf, singleCrLfStr, (size_t)bufSize);
        buf += singleCrLfStrLen;
        bufSize -= (int)singleCrLfStrLen;
        XSTRNCPY((char *)buf, exHdrs, (size_t)bufSize);
        buf += exHdrsLen;
        bufSize -= (int)exHdrsLen;
    }
    XSTRNCPY((char*)buf, doubleCrLfStr, (size_t)bufSize);
    buf += doubleCrLfStrLen;

#ifdef WOLFIO_DEBUG
    printf("HTTP %s: %s", reqType, req);
#endif

    /* calculate actual length based on original and new pointer */
    return (int)((char*)buf - req);
}


#ifdef HAVE_OCSP

int wolfIO_HttpBuildRequestOcsp(const char* domainName, const char* path,
                                    int ocspReqSz, byte* buf, int bufSize)
{
    const char *cacheCtl = "Cache-Control: no-cache";
    return wolfIO_HttpBuildRequest_ex("POST", domainName, path, (int)XSTRLEN(path),
        ocspReqSz, "application/ocsp-request", cacheCtl, buf, bufSize);
}

static const char* ocspAppStrList[] = {
    "application/ocsp-response",
    NULL
};

int wolfIO_HttpProcessResponseOcspGenericIO(
    WolfSSLGenericIORecvCb ioCb, void* ioCbCtx, unsigned char** respBuf,
    unsigned char* httpBuf, int httpBufSz, void* heap)
{
    return wolfIO_HttpProcessResponseGenericIO(ioCb, ioCbCtx,
          ocspAppStrList, respBuf, httpBuf, httpBufSz, DYNAMIC_TYPE_OCSP, heap);
}

/* return: >0 OCSP Response Size
 *         -1 error */
int wolfIO_HttpProcessResponseOcsp(int sfd, byte** respBuf,
                                       byte* httpBuf, int httpBufSz, void* heap)
{
    return wolfIO_HttpProcessResponse(sfd, ocspAppStrList,
        respBuf, httpBuf, httpBufSz, DYNAMIC_TYPE_OCSP, heap);
}

#if defined(WOLFSSL_OCSP_SCREEN_RESPONDER) && defined(HAVE_SOCKADDR)

/* Return 1 if the given IPv4 address (4 octets, network byte order) falls in a
 * loopback/private/link-local/reserved range that an OCSP responder must not
 * live in, else 0. */
static int wolfIO_OcspIPv4Blocked(const unsigned char a[4])
{
    if (a[0] == 0)                                 /* 0.0.0.0/8    "this" net */
        return 1;
    if (a[0] == 127)                               /* 127.0.0.0/8  loopback */
        return 1;
    if (a[0] == 10)                                /* 10.0.0.0/8   private */
        return 1;
    if (a[0] == 172 && (a[1] & 0xF0) == 16)        /* 172.16.0.0/12 private */
        return 1;
    if (a[0] == 192 && a[1] == 168)                /* 192.168.0.0/16 private */
        return 1;
    if (a[0] == 169 && a[1] == 254)                /* 169.254.0.0/16 link-local
                                                    * (incl. cloud metadata) */
        return 1;
    if (a[0] == 100 && (a[1] & 0xC0) == 64)        /* 100.64.0.0/10 CGNAT */
        return 1;
    if (a[0] >= 224)                               /* 224.0.0.0/4 multicast,
                                                    * 240.0.0.0/4 reserved,
                                                    * 255.255.255.255 bcast */
        return 1;
    return 0;
}

/* Only the getaddrinfo resolver path yields AF_INET6 results; the gethostbyname
 * fallback is IPv4-only. Guard on HAVE_GETADDRINFO so this is not compiled as an
 * unused function in a WOLFSSL_IPV6 + gethostbyname-fallback build. */
#if defined(WOLFSSL_IPV6) && defined(HAVE_GETADDRINFO)
/* Return 1 if the given IPv6 address (16 octets, network byte order) falls in a
 * loopback/unspecified/unique-local/link-local/multicast range, else 0.
 * IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::a.b.c.d), and NAT64
 * (64:ff9b::/96) embeddings are unwrapped and screened as IPv4. */
static int wolfIO_OcspIPv6Blocked(const unsigned char a[16])
{
    static const unsigned char v4mapped[12] =
        { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
    int i;
    int zeroPrefix = 1;  /* bytes 0..11 all zero (IPv4-compatible prefix) */

    for (i = 0; i < 12; i++) {
        if (a[i] != 0) {
            zeroPrefix = 0;
            break;
        }
    }
    if ((a[0] & 0xFE) == 0xFC)                     /* fc00::/7 unique local */
        return 1;
    if (a[0] == 0xFE && (a[1] & 0xC0) == 0x80)     /* fe80::/10 link-local */
        return 1;
    if (a[0] == 0xFF)                              /* ff00::/8 multicast */
        return 1;
    if (XMEMCMP(a, v4mapped, sizeof(v4mapped)) == 0) /* ::ffff:0:0/96 mapped */
        return wolfIO_OcspIPv4Blocked(a + 12);
    /* :: unspecified, ::1 loopback, and deprecated IPv4-compatible ::a.b.c.d
     * all have 96 zero leading bits; screen the embedded IPv4 (covers them,
     * since 0.0.0.0/8 is blocked). No public unicast address looks like this. */
    if (zeroPrefix)
        return wolfIO_OcspIPv4Blocked(a + 12);
    if (a[0] == 0x00 && a[1] == 0x64 && a[2] == 0xFF && a[3] == 0x9B) {
        /* NAT64 well-known prefix 64:ff9b::/96 -> screen embedded IPv4 */
        int zeroMid = 1;
        for (i = 4; i < 12; i++) {
            if (a[i] != 0) {
                zeroMid = 0;
                break;
            }
        }
        if (zeroMid)
            return wolfIO_OcspIPv4Blocked(a + 12);
    }
    return 0;
}
#endif /* WOLFSSL_IPV6 && HAVE_GETADDRINFO */

#endif /* WOLFSSL_OCSP_SCREEN_RESPONDER && HAVE_SOCKADDR */

#ifdef WOLFSSL_OCSP_SCREEN_RESPONDER

/* Screen an OCSP responder host before connecting, so that a certificate-
 * supplied AIA URL cannot steer the request at an internal/reserved address
 * (SSRF, CWE-918). The host is resolved and every returned address is checked;
 * the destination is rejected if ANY resolved address is in a blocked range.
 * Returns 1 if the destination is permitted, 0 if it must be blocked.
 *
 * This is a best-effort guard performed at the integration boundary; a host
 * that cannot be resolved is treated as not permitted. Note that the connect
 * resolves the name again, so this does not by itself defeat a DNS-rebinding
 * responder -- deployments that need a hard guarantee should install a custom
 * OCSP IO callback with wolfSSL_CTX_SetOCSP_Cb.
 *
 * This screening is OPT-IN: it is compiled and active only when
 * WOLFSSL_OCSP_SCREEN_RESPONDER is defined. It is off by default because many
 * deployments legitimately run an OCSP responder on loopback or an internal
 * network (the in-tree OCSP tests use http://127.0.0.1, for example), and an
 * operator-configured override responder (wolfSSL_CTX_SetOCSP_OverrideURL) is
 * delivered to this same default callback and would be screened identically. */
int wolfIO_OcspDestAllowed(const char* host)
{
#ifdef HAVE_SOCKADDR
    int blocked = 0;
#if defined(HAVE_GETADDRINFO)
    ADDRINFO  hints;
    ADDRINFO* answer = NULL;
    ADDRINFO* cur;

    if (host == NULL)
        return 0;

    XMEMSET(&hints, 0, sizeof(hints));
#ifdef WOLFSSL_IPV6
    hints.ai_family = AF_UNSPEC;
#else
    hints.ai_family = AF_INET;
#endif
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    if (getaddrinfo(host, NULL, &hints, &answer) != 0 || answer == NULL) {
        /* cannot resolve -> cannot verify destination -> deny */
        return 0;
    }

    for (cur = answer; cur != NULL && !blocked; cur = cur->ai_next) {
        if (cur->ai_family == AF_INET) {
            SOCKADDR_IN* s = (SOCKADDR_IN*)cur->ai_addr;
            blocked = wolfIO_OcspIPv4Blocked(
                (const unsigned char*)&s->sin_addr.s_addr);
        }
    #ifdef WOLFSSL_IPV6
        else if (cur->ai_family == AF_INET6) {
            SOCKADDR_IN6* s = (SOCKADDR_IN6*)cur->ai_addr;
            blocked = wolfIO_OcspIPv6Blocked(
                (const unsigned char*)&s->sin6_addr);
        }
    #endif
    }
    freeaddrinfo(answer);
#else /* !HAVE_GETADDRINFO: gethostbyname fallback */
    /* gethostbyname() returns non-reentrant static storage; on multi-threaded
     * glibc use gethostbyname_r() with a heap buffer, matching the resolver
     * pattern in wolfIO_TcpConnect(). */
#if defined(__GLIBC__) && (__GLIBC__ >= 2) && defined(__USE_MISC) && \
    !defined(SINGLE_THREADED)
    #define WOLFSSL_OCSP_GHBN_R
#endif
#ifdef WOLFSSL_OCSP_GHBN_R
    HOSTENT  entry_buf, *entry = NULL;
    char*    ghbn_r_buf;
    int      ghbn_r_errno;
#else
    HOSTENT* entry;
#endif
    int i;

    if (host == NULL)
        return 0;

#ifdef WOLFSSL_OCSP_GHBN_R
    /* 2048 is the same empirically-chosen buffer size used in
     * wolfIO_TcpConnect(). */
    ghbn_r_buf = (char*)XMALLOC(2048, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (ghbn_r_buf != NULL) {
        gethostbyname_r(host, &entry_buf, ghbn_r_buf, 2048, &entry,
                        &ghbn_r_errno);
    }
#else
    entry = gethostbyname(host);
#endif
    if (entry == NULL) {
#ifdef WOLFSSL_OCSP_GHBN_R
        XFREE(ghbn_r_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
        return 0;
    }

    /* gethostbyname()/gethostbyname_r() resolve only IPv4 (h_addrtype
     * AF_INET); IPv6 would require gethostbyname2()/getipnodebyname(), which
     * are not used here, so screen each returned address as IPv4. */
    for (i = 0; !blocked; i++) {
        char* hAddr;

        /* macOS does not align h_addr_list, so copy each pointer out. */
        XMEMCPY(&hAddr, entry->h_addr_list + i, sizeof(hAddr));
        if (hAddr == NULL) {
            break;
        }
        if (entry->h_addrtype == AF_INET) {
            blocked = wolfIO_OcspIPv4Blocked((const unsigned char*)hAddr);
        }
    }
#ifdef WOLFSSL_OCSP_GHBN_R
    XFREE(ghbn_r_buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    #undef WOLFSSL_OCSP_GHBN_R
#endif
#endif /* HAVE_GETADDRINFO */

    return blocked ? 0 : 1;
#else /* !HAVE_SOCKADDR: no address support to screen */
    (void)host;
    return 1;
#endif /* HAVE_SOCKADDR */
}

#endif /* WOLFSSL_OCSP_SCREEN_RESPONDER */

/* in default wolfSSL callback ctx is the heap pointer */
int EmbedOcspLookup(void* ctx, const char* url, int urlSz,
                        byte* ocspReqBuf, int ocspReqSz, byte** ocspRespBuf)
{
    SOCKET_T sfd = SOCKET_INVALID;
    WolfIoHttpFetchCtx fetch;
    word16   port;
    int      ret = -1;
#ifdef WOLFSSL_SMALL_STACK
    char*    path;
    char*    domainName;
#else
    char     path[MAX_URL_ITEM_SIZE];
    char     domainName[MAX_URL_ITEM_SIZE];
#endif

#ifdef WOLFSSL_SMALL_STACK
    path = (char*)XMALLOC(MAX_URL_ITEM_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (path == NULL)
        return MEMORY_E;

    domainName = (char*)XMALLOC(MAX_URL_ITEM_SIZE, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
    if (domainName == NULL) {
        XFREE(path, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return MEMORY_E;
    }
#endif

    XMEMSET(&fetch, 0, sizeof(fetch));
    fetch.timeoutSec = io_timeout_sec;
#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
    /* Started before name resolution so it counts against the total cap. */
    wolfIO_HttpFetchStart(&fetch);
#endif

    if (ocspReqBuf == NULL || ocspReqSz == 0) {
        WOLFSSL_MSG("OCSP request is required for lookup");
    }
    else if (ocspRespBuf == NULL) {
        WOLFSSL_MSG("Cannot save OCSP response");
    }
    else if (wolfIO_DecodeUrl(url, urlSz, domainName, path, &port) < 0) {
        WOLFSSL_MSG("Unable to decode OCSP URL");
    }
#ifdef WOLFSSL_OCSP_SCREEN_RESPONDER
    /* Opt-in: reject responders that resolve to private/loopback/link-local
     * ranges to keep a certificate-supplied AIA URL from forcing an internal
     * request (SSRF, CWE-918). */
    else if (!wolfIO_OcspDestAllowed(domainName)) {
        WOLFSSL_MSG("OCSP responder destination not permitted");
    }
#endif
    else {
        /* Note, the library uses the EmbedOcspRespFree() callback to
         * free this buffer. */
        int   httpBufSz = HTTP_SCRATCH_BUFFER_SIZE;
        byte* httpBuf   = (byte*)XMALLOC((size_t)httpBufSz, ctx, DYNAMIC_TYPE_OCSP);

        *ocspRespBuf = NULL;
        if (httpBuf == NULL) {
            WOLFSSL_MSG("Unable to create OCSP response buffer");
        }
        else {
            httpBufSz = wolfIO_HttpBuildRequestOcsp(domainName, path, ocspReqSz,
                                                            httpBuf, httpBufSz);

            if (httpBufSz <= 0) {
                WOLFSSL_MSG("Unable to build OCSP request");
            }
            else if ((ret = wolfIO_TcpConnect(&sfd, domainName, port,
                                              fetch.timeoutSec)) != 0) {
                WOLFSSL_MSG("OCSP Responder connection failed");
            }
            else {
                fetch.sfd = sfd;
#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
                fetch.lastIoTime = wolfIO_TimeoutNow();
#endif
                ret = wolfIO_HttpFetchSend(&fetch, (char*)httpBuf, httpBufSz);
                if (ret != httpBufSz) {
                    WOLFSSL_MSG("OCSP http request failed");
                    if (ret >= 0)
                        ret = WOLFSSL_FATAL_ERROR;
                }
                else {
                    ret = wolfIO_HttpFetchSend(&fetch, (char*)ocspReqBuf,
                        ocspReqSz);
                    if (ret != ocspReqSz) {
                        WOLFSSL_MSG("OCSP ocsp request failed");
                        if (ret >= 0)
                            ret = WOLFSSL_FATAL_ERROR;
                    }
                    else {
                        ret = wolfIO_HttpProcessResponseOcspGenericIO(
                            wolfIO_HttpFetchRecv, &fetch, ocspRespBuf, httpBuf,
                            HTTP_SCRATCH_BUFFER_SIZE, ctx);
                    }
                }
            }
            if (sfd != SOCKET_INVALID)
                CloseSocket(sfd);
            if (ret < 0 && *ocspRespBuf != NULL) {
                XFREE(*ocspRespBuf, ctx, DYNAMIC_TYPE_OCSP);
                *ocspRespBuf = NULL;
            }
            if (ret == WC_NO_ERR_TRACE(HTTP_TIMEOUT))
                ret = WOLFSSL_CBIO_ERR_TIMEOUT;
            XFREE(httpBuf, ctx, DYNAMIC_TYPE_OCSP);
        }
    }

    WC_FREE_VAR_EX(path, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    WC_FREE_VAR_EX(domainName, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

/* in default callback ctx is heap hint */
void EmbedOcspRespFree(void* ctx, byte *resp)
{
    XFREE(resp, ctx, DYNAMIC_TYPE_OCSP);

    (void)ctx;
}
#endif /* HAVE_OCSP */


#if defined(HAVE_CRL) && defined(HAVE_CRL_IO)

int wolfIO_HttpBuildRequestCrl(const char* url, int urlSz,
    const char* domainName, byte* buf, int bufSize)
{
    const char *cacheCtl = "Cache-Control: no-cache";
    return wolfIO_HttpBuildRequest_ex("GET", domainName, url, urlSz, 0, "",
                                   cacheCtl, buf, bufSize);
}

static int wolfIO_HttpProcessResponseCrlGenericIO(WOLFSSL_CRL* crl,
    WolfSSLGenericIORecvCb ioCb, void* ioCbCtx, byte* httpBuf, int httpBufSz)
{
    int ret;
    byte *respBuf = NULL;

    const char* appStrList[] = {
        "application/pkix-crl",
        "application/x-pkcs7-crl",
        NULL
    };


    ret = wolfIO_HttpProcessResponseGenericIO(ioCb, ioCbCtx, appStrList,
        &respBuf, httpBuf, httpBufSz, DYNAMIC_TYPE_CRL, crl->heap);
    if (ret >= 0) {
        ret = BufferLoadCRL(crl, respBuf, ret, WOLFSSL_FILETYPE_ASN1, 0);
    }
    XFREE(respBuf, crl->heap, DYNAMIC_TYPE_CRL);

    return ret;
}

int wolfIO_HttpProcessResponseCrl(WOLFSSL_CRL* crl, int sfd, byte* httpBuf,
    int httpBufSz)
{
    return wolfIO_HttpProcessResponseCrlGenericIO(crl, httpResponseIoCb,
        (void*)(uintptr_t)sfd, httpBuf, httpBufSz);
}

int EmbedCrlLookup(WOLFSSL_CRL* crl, const char* url, int urlSz)
{
    SOCKET_T sfd = SOCKET_INVALID;
    WolfIoHttpFetchCtx fetch;
    word16   port;
    int      ret = -1;
    WC_DECLARE_VAR(domainName, char, MAX_URL_ITEM_SIZE, 0);

#ifdef WOLFSSL_SMALL_STACK
    domainName = (char*)XMALLOC(MAX_URL_ITEM_SIZE, crl->heap,
                                                       DYNAMIC_TYPE_TMP_BUFFER);
    if (domainName == NULL) {
        return MEMORY_E;
    }
#endif

    XMEMSET(&fetch, 0, sizeof(fetch));
    fetch.timeoutSec = io_timeout_sec;
#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
    wolfIO_HttpFetchStart(&fetch);
#endif

    if (wolfIO_DecodeUrl(url, urlSz, domainName, NULL, &port) < 0) {
        WOLFSSL_MSG("Unable to decode CRL URL");
    }
    else {
        int   httpBufSz = HTTP_SCRATCH_BUFFER_SIZE;
        byte* httpBuf   = (byte*)XMALLOC((size_t)httpBufSz, crl->heap,
                                                              DYNAMIC_TYPE_CRL);
        if (httpBuf == NULL) {
            WOLFSSL_MSG("Unable to create CRL response buffer");
        }
        else {
            httpBufSz = wolfIO_HttpBuildRequestCrl(url, urlSz, domainName,
                httpBuf, httpBufSz);

            if (httpBufSz <= 0) {
                WOLFSSL_MSG("Unable to build CRL request");
            }
            else if ((ret = wolfIO_TcpConnect(&sfd, domainName, port,
                                              fetch.timeoutSec)) != 0) {
                WOLFSSL_MSG("CRL connection failed");
            }
            else {
                fetch.sfd = sfd;
#ifdef WOLFSSL_HTTP_SOCKET_TIMEOUT
                fetch.lastIoTime = wolfIO_TimeoutNow();
#endif
                ret = wolfIO_HttpFetchSend(&fetch, (char*)httpBuf, httpBufSz);
                if (ret != httpBufSz) {
                    WOLFSSL_MSG("CRL http get failed");
                    if (ret >= 0)
                        ret = WOLFSSL_FATAL_ERROR;
                }
                else {
                    ret = wolfIO_HttpProcessResponseCrlGenericIO(crl,
                        wolfIO_HttpFetchRecv, &fetch, httpBuf,
                        HTTP_SCRATCH_BUFFER_SIZE);
                }
            }
            if (sfd != SOCKET_INVALID)
                CloseSocket(sfd);
            if (ret == WC_NO_ERR_TRACE(HTTP_TIMEOUT))
                ret = WOLFSSL_CBIO_ERR_TIMEOUT;
            XFREE(httpBuf, crl->heap, DYNAMIC_TYPE_CRL);
        }
    }

    WC_FREE_VAR_EX(domainName, crl->heap, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}
#endif /* HAVE_CRL && HAVE_CRL_IO */

#endif /* HAVE_HTTP_CLIENT */



void wolfSSL_CTX_SetIORecv(WOLFSSL_CTX *ctx, CallbackIORecv CBIORecv)
{
    if (ctx) {
        ctx->CBIORecv = CBIORecv;
    #ifdef OPENSSL_EXTRA
        ctx->cbioFlag |= WOLFSSL_CBIO_RECV;
    #endif
    }
}


void wolfSSL_CTX_SetIOSend(WOLFSSL_CTX *ctx, CallbackIOSend CBIOSend)
{
    if (ctx) {
        ctx->CBIOSend = CBIOSend;
    #ifdef OPENSSL_EXTRA
        ctx->cbioFlag |= WOLFSSL_CBIO_SEND;
    #endif
    }
}


/* sets the IO callback to use for receives at WOLFSSL level */
void wolfSSL_SSLSetIORecv(WOLFSSL *ssl, CallbackIORecv CBIORecv)
{
    if (ssl) {
        ssl->CBIORecv = CBIORecv;
    #ifdef OPENSSL_EXTRA
        ssl->cbioFlag |= WOLFSSL_CBIO_RECV;
    #endif
    }
}


/* sets the IO callback to use for sends at WOLFSSL level */
void wolfSSL_SSLSetIOSend(WOLFSSL *ssl, CallbackIOSend CBIOSend)
{
    if (ssl) {
        ssl->CBIOSend = CBIOSend;
    #ifdef OPENSSL_EXTRA
        ssl->cbioFlag |= WOLFSSL_CBIO_SEND;
    #endif
    }
}

void wolfSSL_SSLDisableRead(WOLFSSL *ssl)
{
    if (ssl) {
        ssl->options.disableRead = 1;
    }
}

void wolfSSL_SSLEnableRead(WOLFSSL *ssl)
{
    if (ssl) {
        ssl->options.disableRead = 0;
    }
}


void wolfSSL_SetIOReadCtx(WOLFSSL* ssl, void *rctx)
{
    if (ssl)
        ssl->IOCB_ReadCtx = rctx;
}


void wolfSSL_SetIOWriteCtx(WOLFSSL* ssl, void *wctx)
{
    if (ssl)
        ssl->IOCB_WriteCtx = wctx;
}


void* wolfSSL_GetIOReadCtx(WOLFSSL* ssl)
{
    if (ssl)
        return ssl->IOCB_ReadCtx;

    return NULL;
}


void* wolfSSL_GetIOWriteCtx(WOLFSSL* ssl)
{
    if (ssl)
        return ssl->IOCB_WriteCtx;

    return NULL;
}


void wolfSSL_SetIOReadFlags(WOLFSSL* ssl, int flags)
{
    if (ssl)
        ssl->rflags = flags;
}


void wolfSSL_SetIOWriteFlags(WOLFSSL* ssl, int flags)
{
    if (ssl)
        ssl->wflags = flags;
}


#ifdef WOLFSSL_DTLS

void wolfSSL_CTX_SetGenCookie(WOLFSSL_CTX* ctx, CallbackGenCookie cb)
{
    if (ctx)
        ctx->CBIOCookie = cb;
}


void wolfSSL_SetCookieCtx(WOLFSSL* ssl, void *ctx)
{
    if (ssl)
        ssl->IOCB_CookieCtx = ctx;
}


void* wolfSSL_GetCookieCtx(WOLFSSL* ssl)
{
    if (ssl)
        return ssl->IOCB_CookieCtx;

    return NULL;
}
#endif /* WOLFSSL_DTLS */

#ifdef WOLFSSL_SESSION_EXPORT

void wolfSSL_CTX_SetIOGetPeer(WOLFSSL_CTX* ctx, CallbackGetPeer cb)
{
    if (ctx)
        ctx->CBGetPeer = cb;
}


void wolfSSL_CTX_SetIOSetPeer(WOLFSSL_CTX* ctx, CallbackSetPeer cb)
{
    if (ctx)
        ctx->CBSetPeer = cb;
}

#endif /* WOLFSSL_SESSION_EXPORT */


#ifdef HAVE_NETX

/* Map a failing NetX status onto a wolfSSL CBIO error code.
 * Transient conditions must not be reported as fatal, otherwise a non
 * blocking (or short wait option) setup cannot retry the operation. */
static int NetX_TranslateReturnCode(UINT status, int direction)
{
    int ret;

    switch (status) {
        /* Receive queue empty, packet pool exhausted, peer receive window
         * full or transmit queue at max depth. All clear on their own. */
        case NX_NO_PACKET:
        case NX_WINDOW_OVERFLOW:
        case NX_TX_QUEUE_DEPTH:
            WOLFSSL_MSG("\tWould block");
            ret = (direction == SOCKET_SENDING) ? WOLFSSL_CBIO_ERR_WANT_WRITE
                                                : WOLFSSL_CBIO_ERR_WANT_READ;
            break;

        /* A suspended wait was aborted, treated like an interrupted call. */
        case NX_WAIT_ABORTED:
            WOLFSSL_MSG("\tSocket interrupted");
            ret = WOLFSSL_CBIO_ERR_ISR;
            break;

        /* NetX has no separate reset status, so a peer reset also lands
         * here and is reported as a close. */
        case NX_NOT_CONNECTED:
            WOLFSSL_MSG("\tConnection closed");
            ret = WOLFSSL_CBIO_ERR_CONN_CLOSE;
            break;

        default:
            WOLFSSL_MSG_EX("\tGeneral error: %u", (unsigned int)status);
            ret = WOLFSSL_CBIO_ERR_GENERAL;
            break;
    }

    return ret;
}

/* The NetX receive callback for TLS
 *  return :  bytes read, or error
 */
int NetX_Receive(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
    NetX_Ctx* nxCtx = (NetX_Ctx*)ctx;
    ULONG left;
    ULONG total;
    ULONG copied = 0;
    UINT  status;

    (void)ssl;

    if (nxCtx == NULL || nxCtx->nxTcpSocket == NULL) {
        WOLFSSL_MSG("NetX Recv NULL parameters");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }

    if (nxCtx->nxPacket == NULL) {
        status = nx_tcp_socket_receive(nxCtx->nxTcpSocket, &nxCtx->nxPacket,
                                       nxCtx->nxWait);
        if (status != NX_SUCCESS) {
            WOLFSSL_MSG("NetX Recv receive error");
            return NetX_TranslateReturnCode(status, SOCKET_RECEIVING);
        }
    }

    if (nxCtx->nxPacket) {
        status = nx_packet_length_get(nxCtx->nxPacket, &total);
        if (status != NX_SUCCESS) {
            WOLFSSL_MSG("NetX Recv length get error");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }

        left = total - nxCtx->nxOffset;
        status = nx_packet_data_extract_offset(nxCtx->nxPacket, nxCtx->nxOffset,
                                               buf, sz, &copied);
        if (status != NX_SUCCESS) {
            WOLFSSL_MSG("NetX Recv data extract offset error");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }

        nxCtx->nxOffset += copied;

        if (copied == left) {
            WOLFSSL_MSG("NetX Recv Drained packet");
            nx_packet_release(nxCtx->nxPacket);
            nxCtx->nxPacket = NULL;
            nxCtx->nxOffset = 0;
        }
    }

    return copied;
}


/* The NetX send callback for TLS
 *  return : bytes sent, or error
 */
int NetX_Send(WOLFSSL* ssl, char *buf, int sz, void *ctx)
{
    NetX_Ctx*       nxCtx = (NetX_Ctx*)ctx;
    NX_PACKET*      packet;
    NX_PACKET_POOL* pool;   /* shorthand */
    UINT            status;

    (void)ssl;

    if (nxCtx == NULL || nxCtx->nxTcpSocket == NULL) {
        WOLFSSL_MSG("NetX Send NULL parameters");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }

    pool = nxCtx->nxTcpSocket->nx_tcp_socket_ip_ptr->nx_ip_default_packet_pool;
    status = nx_packet_allocate(pool, &packet, NX_TCP_PACKET,
                                nxCtx->nxWait);
    if (status != NX_SUCCESS) {
        WOLFSSL_MSG("NetX Send packet alloc error");
        return NetX_TranslateReturnCode(status, SOCKET_SENDING);
    }

    status = nx_packet_data_append(packet, buf, sz, pool, nxCtx->nxWait);
    if (status != NX_SUCCESS) {
        nx_packet_release(packet);
        WOLFSSL_MSG("NetX Send data append error");
        return NetX_TranslateReturnCode(status, SOCKET_SENDING);
    }

    status = nx_tcp_socket_send(nxCtx->nxTcpSocket, packet, nxCtx->nxWait);
    if (status != NX_SUCCESS) {
        nx_packet_release(packet);
        WOLFSSL_MSG("NetX Send socket send error");
        return NetX_TranslateReturnCode(status, SOCKET_SENDING);
    }

    return sz;
}

/* like set_fd, but for default NetX context */
void wolfSSL_SetIO_NetX(WOLFSSL* ssl, NX_TCP_SOCKET* nxsocket, ULONG waitoption)
{
    if (ssl) {
        ssl->nxCtx.nxTcpSocket  = nxsocket;
        ssl->nxCtx.nxWait       = waitoption;
    }
}

/* WOLFSSL_NETX_DUO: requires ThreadX NetX Duo (NXD_ADDRESS, nxd_udp_socket_send) */
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_NETX_DUO)
static void NetX_ResetPacket(NetX_Ctx* nxCtx)
{
    if (nxCtx->nxPacket != NULL) {
        nx_packet_release(nxCtx->nxPacket);
        nxCtx->nxPacket = NULL;
    }
    nxCtx->nxOffset = 0;
}

static int NetX_PeerAddrEqual(const NXD_ADDRESS* left, const NXD_ADDRESS* right)
{
    if (left->nxd_ip_version != right->nxd_ip_version)
        return 0;

    /* NXD_ADDRESS only carries the union member for the families the NetX Duo
     * build was configured with, so guard each access. NX_DISABLE_IPV4 and
     * NX_DISABLE_IPV6 are set in nx_user.h, FEATURE_NX_IPV6 is derived from
     * NX_DISABLE_IPV6 by nx_api.h. */
#ifndef NX_DISABLE_IPV4
    if (left->nxd_ip_version == NX_IP_VERSION_V4)
        return left->nxd_ip_address.v4 == right->nxd_ip_address.v4;
#endif
#ifdef FEATURE_NX_IPV6
    if (left->nxd_ip_version == NX_IP_VERSION_V6) {
        return left->nxd_ip_address.v6[0] == right->nxd_ip_address.v6[0] &&
               left->nxd_ip_address.v6[1] == right->nxd_ip_address.v6[1] &&
               left->nxd_ip_address.v6[2] == right->nxd_ip_address.v6[2] &&
               left->nxd_ip_address.v6[3] == right->nxd_ip_address.v6[3];
    }
#endif

    /* Unknown or unsupported address family, do not treat it as our peer. */
    return 0;
}

/* The NetX receive callback for DTLS
 *  return :  bytes read, or error
 */
int NetX_ReceiveFrom(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
    NetX_Ctx* nxCtx = (NetX_Ctx*)ctx;
    NXD_ADDRESS srcIp;
    ULONG left;
    ULONG total;
    ULONG copied = 0;
    UINT  srcPort;
    UINT  status;
    ULONG waitOption;
    int   dtls_timeout;
    int   usingNonblock;
    byte  doDtlsTimeout;
    word32 invalidPeerPackets = 0;
#if defined(DTLS_RECEIVEFROM_MAX_INVALID_PEER)
    const word32 maxInvalidPeerPackets = DTLS_RECEIVEFROM_MAX_INVALID_PEER;
#else
    const word32 maxInvalidPeerPackets = 10;
#endif

    if (nxCtx == NULL || nxCtx->nxUdpSocket == NULL) {
        WOLFSSL_MSG("NetX Recv NULL parameters");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }

    if (sz < 0)
        return WOLFSSL_CBIO_ERR_GENERAL;

    usingNonblock = wolfSSL_dtls_get_using_nonblock(ssl);

    /* Don't use ssl->options.handShakeDone since it is true even if
     * we are in the process of renegotiation. */
    doDtlsTimeout = ssl->options.handShakeState != HANDSHAKE_DONE;
#ifdef WOLFSSL_DTLS13
    if (ssl->options.dtls && IsAtLeastTLSv1_3(ssl->version)) {
        doDtlsTimeout =
            doDtlsTimeout || ssl->dtls13Rtx.rtxRecords != NULL ||
            (ssl->dtls13FastTimeout && ssl->dtls13Rtx.seenRecords != NULL);
    }
#endif /* WOLFSSL_DTLS13 */

    do {
        if (nxCtx->nxPacket == NULL) {
            /* Compute wait ticks from the DTLS retransmit timeout while a
             * handshake/RTX timer is active, otherwise honor nxWait. */
            if (!usingNonblock) {
                dtls_timeout = wolfSSL_dtls_get_current_timeout(ssl);
                if (!doDtlsTimeout)
                    dtls_timeout = 0;
#ifdef WOLFSSL_DTLS13
                if (dtls_timeout > 0 && wolfSSL_dtls13_use_quick_timeout(ssl) &&
                    IsAtLeastTLSv1_3(ssl->version)) {
                    if (dtls_timeout > 4)
                        dtls_timeout /= 4;
                    else
                        dtls_timeout = 1;
                }
#endif /* WOLFSSL_DTLS13 */
                waitOption = (dtls_timeout > 0)
                             ? (ULONG)dtls_timeout * NX_IP_PERIODIC_RATE
                             : nxCtx->nxWait;
            }
            else {
                waitOption = NX_NO_WAIT; /* non-blocking */
            }

            status = nx_udp_socket_receive(nxCtx->nxUdpSocket, &nxCtx->nxPacket,
                                           waitOption);
            if (status != NX_SUCCESS) {
                if (status == NX_NO_PACKET) {
                    /* Normal receive timeout - allow DTLS to retransmit */
                    WOLFSSL_MSG("NetX Recv timeout");
                    return usingNonblock
                           ? WOLFSSL_CBIO_ERR_WANT_READ
                           : WOLFSSL_CBIO_ERR_TIMEOUT;
                }
                WOLFSSL_MSG("NetX Recv receive error");
                return NetX_TranslateReturnCode(status, SOCKET_RECEIVING);
            }

            status = nxd_udp_source_extract(nxCtx->nxPacket, &srcIp, &srcPort);
            if (status != NX_SUCCESS) {
                NetX_ResetPacket(nxCtx);
                WOLFSSL_MSG("NetX Recv source extract error");
                return WOLFSSL_CBIO_ERR_GENERAL;
            }

            if (nxCtx->nxPort != 0 &&
                (nxCtx->nxdIp.nxd_ip_version == NX_IP_VERSION_V4 ||
                 nxCtx->nxdIp.nxd_ip_version == NX_IP_VERSION_V6)) {
                if ((USHORT)srcPort != nxCtx->nxPort ||
                    !NetX_PeerAddrEqual(&srcIp, &nxCtx->nxdIp)) {
                    WOLFSSL_MSG("NetX Recv ignored packet from invalid peer");
                    NetX_ResetPacket(nxCtx);
                    /* Intentional: bound discard only during handshake/RTX
                     * window (doDtlsTimeout). Post-handshake, spoofed-source
                     * packets loop until a valid one arrives. This matches
                     * the EmbedReceiveFrom behavior. */
                    if (doDtlsTimeout) {
                        invalidPeerPackets++;
                        if (invalidPeerPackets > maxInvalidPeerPackets) {
                            return usingNonblock
                                   ? WOLFSSL_CBIO_ERR_WANT_READ
                                   : WOLFSSL_CBIO_ERR_TIMEOUT;
                        }
                    }
                    continue;
                }
            }
            else {
                /* No peer preset: accept first datagram and lock onto source. */
                nxCtx->nxdIp = srcIp;
                nxCtx->nxPort = (USHORT)srcPort;
            }
        }

        status = nx_packet_length_get(nxCtx->nxPacket, &total);
        if (status != NX_SUCCESS) {
            NetX_ResetPacket(nxCtx);
            WOLFSSL_MSG("NetX Recv length get error");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }

        if (total == 0) {
            WOLFSSL_MSG("Ignoring 0-length datagram");
            NetX_ResetPacket(nxCtx);
            /* Intentional: same discard-bound semantics as invalid-peer
             * handling above and EmbedReceiveFrom: only bounded during
             * handshake, loops post-handshake until a valid datagram
             * arrives. */
            if (doDtlsTimeout) {
                invalidPeerPackets++;
                if (invalidPeerPackets > maxInvalidPeerPackets) {
                    return usingNonblock
                           ? WOLFSSL_CBIO_ERR_WANT_READ
                           : WOLFSSL_CBIO_ERR_TIMEOUT;
                }
            }
            continue;
        }

        if (nxCtx->nxOffset > total) {
            NetX_ResetPacket(nxCtx);
            WOLFSSL_MSG("NetX Recv invalid packet offset");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }

        left = total - nxCtx->nxOffset;
        status = nx_packet_data_extract_offset(nxCtx->nxPacket, nxCtx->nxOffset,
                                               buf, sz, &copied);
        if (status != NX_SUCCESS) {
            NetX_ResetPacket(nxCtx);
            WOLFSSL_MSG("NetX Recv data extract offset error");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }

        /* DTLS datagram semantics: always release the full datagram after one
         * read. If the caller's buffer (sz) is smaller than the datagram,
         * the excess bytes are discarded here, matching EmbedReceiveFrom /
         * recvfrom behavior. Partial-datagram retention would re-introduce
         * TCP stream semantics and could mis-frame DTLS records. */
        if (copied < left) {
            WOLFSSL_MSG("NetX Recv datagram truncated, discarding remainder");
        }
        NetX_ResetPacket(nxCtx);

        return (int)copied;
    } while (1);
}

/* The NetX send callback for DTLS
 *  return : bytes sent, or error
 */
int NetX_SendTo(WOLFSSL* ssl, char *buf, int sz, void *ctx)
{
    NetX_Ctx*       nxCtx = (NetX_Ctx*)ctx;
    NX_PACKET*      packet;
    NX_PACKET_POOL* pool;   /* shorthand */
    UINT            status;

    (void)ssl;

    if (nxCtx == NULL || nxCtx->nxUdpSocket == NULL) {
        WOLFSSL_MSG("NetX Send NULL parameters");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }

    if (sz < 0)
        return WOLFSSL_CBIO_ERR_GENERAL;

    pool = nxCtx->nxUdpSocket->nx_udp_socket_ip_ptr->nx_ip_default_packet_pool;
    status = nx_packet_allocate(pool, &packet, NX_UDP_PACKET,
                                nxCtx->nxWait);
    if (status != NX_SUCCESS) {
        WOLFSSL_MSG("NetX Send packet alloc error");
        return NetX_TranslateReturnCode(status, SOCKET_SENDING);
    }

    status = nx_packet_data_append(packet, buf, sz, pool, nxCtx->nxWait);
    if (status != NX_SUCCESS) {
        nx_packet_release(packet);
        WOLFSSL_MSG("NetX Send data append error");
        return NetX_TranslateReturnCode(status, SOCKET_SENDING);
    }

    /* nxd_udp_socket_send() takes the NXD_ADDRESS itself and dispatches on
     * nxd_ip_version, so it serves IPv4 and IPv6 without reaching into the
     * nxd_ip_address union, which is only partly populated when the NetX Duo
     * build disables a family. */
    status = nxd_udp_socket_send(nxCtx->nxUdpSocket, packet,
                                 &nxCtx->nxdIp, (UINT)nxCtx->nxPort);
    if (status != NX_SUCCESS) {
        nx_packet_release(packet);
        WOLFSSL_MSG("NetX Send socket send error");
        return NetX_TranslateReturnCode(status, SOCKET_SENDING);
    }

    return sz;
}

/* like set_fd, but for default NetX Duo UDP context */
void wolfSSL_SetIO_NetX_Dtls(WOLFSSL* ssl, NX_UDP_SOCKET* nxsocket,
                              NXD_ADDRESS nxdip, USHORT nxport,
                              ULONG waitoption)
{
    if (ssl) {
        ssl->nxCtx.nxUdpSocket = nxsocket;
        ssl->nxCtx.nxdIp       = nxdip;
        ssl->nxCtx.nxPort      = nxport;
        ssl->nxCtx.nxWait      = waitoption;
    }
}
#endif /* WOLFSSL_DTLS && WOLFSSL_NETX_DUO */

#endif /* HAVE_NETX */


#ifdef MICRIUM

/* Micrium uTCP/IP port, using the NetSock API
 * TCP and UDP are currently supported with the callbacks below.
 *
 * WOLFSSL_SESSION_EXPORT is not yet supported, would need EmbedGetPeer()
 * and EmbedSetPeer() callbacks implemented.
 *
 * HAVE_CRL is not yet supported, would need an EmbedCrlLookup()
 * callback implemented.
 *
 * HAVE_OCSP is not yet supported, would need an EmbedOCSPLookup()
 * callback implemented.
 */

/* The Micrium uTCP/IP send callback
 * return : bytes sent, or error
 */
int MicriumSend(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    NET_SOCK_ID sd = *(int*)ctx;
    NET_SOCK_RTN_CODE ret;
    NET_ERR err;

    ret = NetSock_TxData(sd, buf, sz, ssl->wflags, &err);
    if (ret < 0) {
        WOLFSSL_MSG("Embed Send error");

        if (err == NET_ERR_TX) {
            WOLFSSL_MSG("\tWould block");
            return WOLFSSL_CBIO_ERR_WANT_WRITE;

        } else {
            WOLFSSL_MSG("\tGeneral error");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }
    }

    return ret;
}

/* The Micrium uTCP/IP receive callback
 *  return : nb bytes read, or error
 */
int MicriumReceive(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
    NET_SOCK_ID sd = *(int*)ctx;
    NET_SOCK_RTN_CODE ret;
    NET_ERR err;

    #ifdef WOLFSSL_DTLS
    {
        int dtls_timeout = wolfSSL_dtls_get_current_timeout(ssl);
        /* Don't use ssl->options.handShakeDone since it is true even if
         * we are in the process of renegotiation */
        byte doDtlsTimeout = ssl->options.handShakeState != HANDSHAKE_DONE;
        #ifdef WOLFSSL_DTLS13
        if (ssl->options.dtls && IsAtLeastTLSv1_3(ssl->version)) {
            doDtlsTimeout =
                doDtlsTimeout || ssl->dtls13Rtx.rtxRecords != NULL ||
                (ssl->dtls13FastTimeout && ssl->dtls13Rtx.seenRecords != NULL);
        }
        #endif /* WOLFSSL_DTLS13 */

        if (!doDtlsTimeout)
            dtls_timeout = 0;

        if (!wolfSSL_dtls_get_using_nonblock(ssl)) {
            /* needs timeout in milliseconds */
            #ifdef WOLFSSL_DTLS13
            if (wolfSSL_dtls13_use_quick_timeout(ssl) &&
                IsAtLeastTLSv1_3(ssl->version)) {
                dtls_timeout = (1000 * dtls_timeout) / 4;
            } else
            #endif /* WOLFSSL_DTLS13 */
                dtls_timeout = 1000 * dtls_timeout;
            NetSock_CfgTimeoutRxQ_Set(sd, dtls_timeout, &err);
            if (err != NET_SOCK_ERR_NONE) {
                WOLFSSL_MSG("NetSock_CfgTimeoutRxQ_Set failed");
            }
        }
    }
    #endif /* WOLFSSL_DTLS */

    ret = NetSock_RxData(sd, buf, sz, ssl->rflags, &err);
    if (ret < 0) {
        WOLFSSL_MSG("Embed Receive error");

        if (err == NET_ERR_RX || err == NET_SOCK_ERR_RX_Q_EMPTY ||
            err == NET_ERR_FAULT_LOCK_ACQUIRE) {
            if (!wolfSSL_dtls(ssl) || wolfSSL_dtls_get_using_nonblock(ssl)) {
                WOLFSSL_MSG("\tWould block");
                return WOLFSSL_CBIO_ERR_WANT_READ;
            }
            else {
                WOLFSSL_MSG("\tSocket timeout");
                return WOLFSSL_CBIO_ERR_TIMEOUT;
            }

        } else if (err == NET_SOCK_ERR_CLOSED) {
            WOLFSSL_MSG("Embed receive connection closed");
            return WOLFSSL_CBIO_ERR_CONN_CLOSE;

        } else {
            WOLFSSL_MSG("\tGeneral error");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }
    }

    return ret;
}

/* The Micrium uTCP/IP receivefrom callback
 *  return : nb bytes read, or error
 */
int MicriumReceiveFrom(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
    WOLFSSL_DTLS_CTX* dtlsCtx = (WOLFSSL_DTLS_CTX*)ctx;
    NET_SOCK_ID       sd = dtlsCtx->rfd;
    NET_SOCK_ADDR     peer;
    NET_SOCK_ADDR_LEN peerSz = sizeof(peer);
    NET_SOCK_RTN_CODE ret;
    NET_ERR err;

    WOLFSSL_ENTER("MicriumReceiveFrom");

#ifdef WOLFSSL_DTLS
    {
        int dtls_timeout = wolfSSL_dtls_get_current_timeout(ssl);
        /* Don't use ssl->options.handShakeDone since it is true even if
         * we are in the process of renegotiation */
        byte doDtlsTimeout = ssl->options.handShakeState != HANDSHAKE_DONE;

        #ifdef WOLFSSL_DTLS13
        if (ssl->options.dtls && IsAtLeastTLSv1_3(ssl->version)) {
            doDtlsTimeout =
                doDtlsTimeout || ssl->dtls13Rtx.rtxRecords != NULL ||
                (ssl->dtls13FastTimeout && ssl->dtls13Rtx.seenRecords != NULL);
        }
        #endif /* WOLFSSL_DTLS13 */

        if (!doDtlsTimeout)
            dtls_timeout = 0;

        if (!wolfSSL_dtls_get_using_nonblock(ssl)) {
            /* needs timeout in milliseconds */
            #ifdef WOLFSSL_DTLS13
            if (wolfSSL_dtls13_use_quick_timeout(ssl) &&
                IsAtLeastTLSv1_3(ssl->version)) {
                dtls_timeout = (1000 * dtls_timeout) / 4;
            } else
            #endif /* WOLFSSL_DTLS13 */
                dtls_timeout = 1000 * dtls_timeout;
            NetSock_CfgTimeoutRxQ_Set(sd, dtls_timeout, &err);
            if (err != NET_SOCK_ERR_NONE) {
                WOLFSSL_MSG("NetSock_CfgTimeoutRxQ_Set failed");
            }
        }
    }
#endif /* WOLFSSL_DTLS */

    ret = NetSock_RxDataFrom(sd, buf, sz, ssl->rflags, &peer, &peerSz,
                             0, 0, 0, &err);
    if (ret < 0) {
        WOLFSSL_MSG("Embed Receive From error");

        if (err == NET_ERR_RX || err == NET_SOCK_ERR_RX_Q_EMPTY ||
            err == NET_ERR_FAULT_LOCK_ACQUIRE) {
            if (wolfSSL_dtls_get_using_nonblock(ssl)) {
                WOLFSSL_MSG("\tWould block");
                return WOLFSSL_CBIO_ERR_WANT_READ;
            }
            else {
                WOLFSSL_MSG("\tSocket timeout");
                return WOLFSSL_CBIO_ERR_TIMEOUT;
            }
        } else {
            WOLFSSL_MSG("\tGeneral error");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }
    }
    else {
        if (dtlsCtx->peer.sz > 0) {
            NET_SOCK_ADDR_LEN expectedPeerSz =
                (NET_SOCK_ADDR_LEN)dtlsCtx->peer.sz;
            if (dtlsCtx->peer.sa == NULL ||
                peerSz != expectedPeerSz ||
                XMEMCMP(&peer, dtlsCtx->peer.sa, expectedPeerSz) != 0) {
                WOLFSSL_MSG("\tIgnored packet from invalid peer");
                return WOLFSSL_CBIO_ERR_WANT_READ;
            }
        }
    }

    return ret;
}

/* The Micrium uTCP/IP sendto callback
 *  return : nb bytes sent, or error
 */
int MicriumSendTo(WOLFSSL* ssl, char *buf, int sz, void *ctx)
{
    WOLFSSL_DTLS_CTX* dtlsCtx = (WOLFSSL_DTLS_CTX*)ctx;
    NET_SOCK_ID sd = dtlsCtx->wfd;
    NET_SOCK_RTN_CODE ret;
    NET_ERR err;

    WOLFSSL_ENTER("MicriumSendTo");

    ret = NetSock_TxDataTo(sd, buf, sz, ssl->wflags,
                           (NET_SOCK_ADDR*)dtlsCtx->peer.sa,
                           (NET_SOCK_ADDR_LEN)dtlsCtx->peer.sz,
                           &err);
    if (err < 0) {
        WOLFSSL_MSG("Embed Send To error");

        if (err == NET_ERR_TX) {
            WOLFSSL_MSG("\tWould block");
            return WOLFSSL_CBIO_ERR_WANT_WRITE;

        } else {
            WOLFSSL_MSG("\tGeneral error");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }
    }

    return ret;
}

/* Micrium DTLS Generate Cookie callback
 *  return : number of bytes copied into buf, or error
 */
#if defined(NO_SHA) && !defined(NO_SHA256)
    #define MICRIUM_COOKIE_DIGEST_SIZE WC_SHA256_DIGEST_SIZE
#elif !defined(NO_SHA)
    #define MICRIUM_COOKIE_DIGEST_SIZE WC_SHA_DIGEST_SIZE
#else
    #error Must enable either SHA-1 or SHA256 (or both) for Micrium.
#endif
int MicriumGenerateCookie(WOLFSSL* ssl, byte *buf, int sz, void *ctx)
{
    NET_SOCK_ADDR peer;
    NET_SOCK_ADDR_LEN peerSz = sizeof(peer);
    byte digest[MICRIUM_COOKIE_DIGEST_SIZE];
    int  ret = 0;

    (void)ctx;

    XMEMSET(&peer, 0, sizeof(peer));
    if (wolfSSL_dtls_get_peer(ssl, (void*)&peer,
                              (unsigned int*)&peerSz) != WOLFSSL_SUCCESS) {
        WOLFSSL_MSG("getpeername failed in MicriumGenerateCookie");
        return GEN_COOKIE_E;
    }

#if defined(NO_SHA) && !defined(NO_SHA256)
    ret = wc_Sha256Hash((byte*)&peer, peerSz, digest);
#else
    ret = wc_ShaHash((byte*)&peer, peerSz, digest);
#endif
    if (ret != 0)
        return ret;

    if (sz > MICRIUM_COOKIE_DIGEST_SIZE)
        sz = MICRIUM_COOKIE_DIGEST_SIZE;
    XMEMCPY(buf, digest, sz);

    return sz;
}

#endif /* MICRIUM */


#ifdef WOLFSSL_GNRC

#include <net/sock.h>
#include <net/sock/tcp.h>
#include <stdio.h>

/* GNRC TCP/IP port, using the native tcp/udp socket api.
 * TCP and UDP are currently supported with the callbacks below.
 *
 */
/* The GNRC tcp send callback
 * return : bytes sent, or error
 */

int GNRC_SendTo(WOLFSSL* ssl, char* buf, int sz, void* _ctx)
{
    sock_tls_t *ctx = (sock_tls_t *)_ctx;
    int ret = 0;
    (void)ssl;
    if (!ctx)
        return WOLFSSL_CBIO_ERR_GENERAL;
    ret = sock_udp_send(&ctx->conn.udp, (unsigned char *)buf, sz, &ctx->peer_addr);
    if (ret == 0)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    return ret;
}

/* The GNRC TCP/IP receive callback
 *  return : nb bytes read, or error
 */
int GNRC_ReceiveFrom(WOLFSSL *ssl, char *buf, int sz, void *_ctx)
{
    sock_udp_ep_t ep;
    int ret;
    word32 timeout = wolfSSL_dtls_get_current_timeout(ssl) * 1000000;
    sock_tls_t *ctx = (sock_tls_t *)_ctx;
    if (!ctx)
        return WOLFSSL_CBIO_ERR_GENERAL;
    (void)ssl;
    if (wolfSSL_get_using_nonblock(ctx->ssl)) {
        timeout = 0;
    }
    ret = sock_udp_recv(&ctx->conn.udp, buf, sz, timeout, &ep);
    if (ret > 0) {
        if (ctx->peer_addr.port == 0)
            XMEMCPY(&ctx->peer_addr, &ep, sizeof(sock_udp_ep_t));
    }
    if (ret == -ETIMEDOUT) {
        return WOLFSSL_CBIO_ERR_WANT_READ;
    }
    return ret;
}

/* GNRC DTLS Generate Cookie callback
 *  return : number of bytes copied into buf, or error
 */
#define GNRC_MAX_TOKEN_SIZE 32
#if defined(NO_SHA) && !defined(NO_SHA256)
    #define GNRC_COOKIE_DIGEST_SIZE WC_SHA256_DIGEST_SIZE
#elif !defined(NO_SHA)
    #define GNRC_COOKIE_DIGEST_SIZE WC_SHA_DIGEST_SIZE
#else
    #error Must enable either SHA-1 or SHA256 (or both) for GNRC.
#endif
int GNRC_GenerateCookie(WOLFSSL* ssl, byte *buf, int sz, void *_ctx)
{
    sock_tls_t *ctx = (sock_tls_t *)_ctx;
    if (!ctx)
        return WOLFSSL_CBIO_ERR_GENERAL;
    byte token[GNRC_MAX_TOKEN_SIZE];
    byte digest[GNRC_COOKIE_DIGEST_SIZE];
    int  ret = 0;
    size_t token_size = sizeof(sock_udp_ep_t);
    (void)ssl;
    if (token_size > GNRC_MAX_TOKEN_SIZE)
        token_size = GNRC_MAX_TOKEN_SIZE;
    XMEMSET(token, 0, GNRC_MAX_TOKEN_SIZE);
    XMEMCPY(token, &ctx->peer_addr, token_size);
#if defined(NO_SHA) && !defined(NO_SHA256)
    ret = wc_Sha256Hash(token, token_size, digest);
#else
    ret = wc_ShaHash(token, token_size, digest);
#endif
    if (ret != 0)
        return ret;
    if (sz > GNRC_COOKIE_DIGEST_SIZE)
        sz = GNRC_COOKIE_DIGEST_SIZE;
    XMEMCPY(buf, digest, sz);
    return sz;
}

#endif /* WOLFSSL_GNRC */

#ifdef WOLFSSL_LWIP_NATIVE
int LwIPNativeSend(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    err_t ret;
    WOLFSSL_LWIP_NATIVE_STATE* nlwip = (WOLFSSL_LWIP_NATIVE_STATE*)ctx;

    if (sz < 0 || sz > (int)WOLFSSL_MAX_16BIT) {
        return BAD_FUNC_ARG;
    }

    ret = tcp_write(nlwip->pcb, buf, (u16_t)sz, TCP_WRITE_FLAG_COPY);
    if (ret != ERR_OK) {
        sz = WOLFSSL_FATAL_ERROR;
    }

    return sz;
}


int LwIPNativeReceive(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    struct pbuf *current, *head;
    WOLFSSL_LWIP_NATIVE_STATE* nlwip;
    int ret = 0;

    if (ctx == NULL) {
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    nlwip = (WOLFSSL_LWIP_NATIVE_STATE*)ctx;

    current = nlwip->pbuf;
    if (current == NULL || sz > current->tot_len) {
        WOLFSSL_MSG("LwIP native pbuf list is null or not enough data, want read");
        ret = WOLFSSL_CBIO_ERR_WANT_READ;
    }
    else {
        int read = 0; /* total amount read */
        head = nlwip->pbuf; /* save pointer to current head */

        /* loop through buffers reading data */
        while (current != NULL) {
            int len; /* current amount to be read */

            len = (current->len - nlwip->pulled < sz) ?
                                            (current->len - nlwip->pulled) : sz;

            if (read + len > sz) {
                /* should never be hit but have sanity check before use */
                return WOLFSSL_CBIO_ERR_GENERAL;
            }

            /* check if is a partial read from before */
            XMEMCPY(&buf[read],
                   (const char *)&(((char *)(current->payload))[nlwip->pulled]),

                    len);
            nlwip->pulled = nlwip->pulled + len;
            if (nlwip->pulled >= current->len) {
                WOLFSSL_MSG("Native LwIP read full pbuf");
                nlwip->pbuf = current->next;
                current = nlwip->pbuf;
                nlwip->pulled = 0;
            }
            read = read + len;
            ret  = read;

            /* read enough break out */
            if (read >= sz) {
                /* if more pbuf's are left in the chain then increment the
                 * ref count for next in chain and free all from beginning till
                 * next */
                if (current != NULL) {
                    pbuf_ref(current);
                }

                /* ack and start free'ing from the current head of the chain */
                pbuf_free(head);
                break;
            }
        }
    }
    WOLFSSL_LEAVE("LwIPNativeReceive", ret);
    return ret;
}


static err_t LwIPNativeReceiveCB(void* cb, struct tcp_pcb* pcb,
                                struct pbuf* pbuf, err_t err)
{
    WOLFSSL_LWIP_NATIVE_STATE* nlwip;

    if (cb == NULL || pcb == NULL) {
        WOLFSSL_MSG("Expected callback was null, abort");
        return ERR_ABRT;
    }

    nlwip = (WOLFSSL_LWIP_NATIVE_STATE*)cb;
    if (pbuf == NULL && err == ERR_OK) {
        return ERR_OK;
    }

    if (nlwip->pbuf == NULL) {
        nlwip->pbuf = pbuf;
    }
    else {
        if (nlwip->pbuf != pbuf) {
            tcp_recved(nlwip->pcb, pbuf->tot_len);
            pbuf_cat(nlwip->pbuf, pbuf); /* add chain to head */
        }
    }

    if (nlwip->recv_fn) {
        return nlwip->recv_fn(nlwip->arg, pcb, pbuf, err);
    }

    WOLFSSL_LEAVE("LwIPNativeReceiveCB", nlwip->pbuf->tot_len);
    return ERR_OK;
}


static err_t LwIPNativeSentCB(void* cb, struct tcp_pcb* pcb, u16_t len)
{
    WOLFSSL_LWIP_NATIVE_STATE* nlwip;

    if (cb == NULL || pcb == NULL) {
        WOLFSSL_MSG("Expected callback was null, abort");
        return ERR_ABRT;
    }

    nlwip = (WOLFSSL_LWIP_NATIVE_STATE*)cb;
    if (nlwip->sent_fn) {
        return nlwip->sent_fn(nlwip->arg, pcb, len);
    }
    return ERR_OK;
}


int wolfSSL_SetIO_LwIP(WOLFSSL* ssl, void* pcb,
                          tcp_recv_fn recv_fn, tcp_sent_fn sent_fn, void *arg)
{
    if (ssl == NULL || pcb == NULL)
        return BAD_FUNC_ARG;

    ssl->lwipCtx.pcb = (struct tcp_pcb *)pcb;
    ssl->lwipCtx.recv_fn = recv_fn; /*  recv user callback */
    ssl->lwipCtx.sent_fn = sent_fn; /*  sent user callback */
    ssl->lwipCtx.arg  = arg;
    ssl->lwipCtx.pbuf = 0;
    ssl->lwipCtx.pulled = 0;
    ssl->lwipCtx.wait   = 0;

    /* wolfSSL_LwIP_recv/sent_cb invokes recv/sent user callback in them. */
    tcp_recv(pcb, LwIPNativeReceiveCB);
    tcp_sent(pcb, LwIPNativeSentCB);
    tcp_arg (pcb, (void *)&ssl->lwipCtx);
    wolfSSL_SetIOReadCtx(ssl, &ssl->lwipCtx);
    wolfSSL_SetIOWriteCtx(ssl, &ssl->lwipCtx);

    return ERR_OK;
}
#endif /* WOLFSSL_LWIP_NATIVE */

#ifdef WOLFSSL_ISOTP
static int isotp_send_single_frame(struct isotp_wolfssl_ctx *ctx, char *buf,
        word16 length)
{
    /* Length will be at most 7 bytes to get here. Packet is length and type
     * for the first byte, then up to 7 bytes of data */
    ctx->frame.data[0] = ((byte)length) | (ISOTP_FRAME_TYPE_SINGLE << 4);
    XMEMCPY(&ctx->frame.data[1], buf, length);
    ctx->frame.length = length + 1;
    return ctx->send_fn(&ctx->frame, ctx->arg);
}

static int isotp_send_flow_control(struct isotp_wolfssl_ctx *ctx,
        byte overflow)
{
    int ret;
    /* Overflow is set it if we have been asked to receive more data than the
     * user allocated a buffer for */
    if (overflow) {
        ctx->frame.data[0] = ISOTP_FLOW_CONTROL_ABORT |
            (ISOTP_FRAME_TYPE_CONTROL << 4);
    } else {
        ctx->frame.data[0] = ISOTP_FLOW_CONTROL_CTS |
            (ISOTP_FRAME_TYPE_CONTROL << 4);
    }
    /* Set the number of frames between flow control to infinite */
    ctx->frame.data[1] = ISOTP_FLOW_CONTROL_FRAMES;
    /* User specified frame delay */
    ctx->frame.data[2] = ctx->receive_delay;
    ctx->frame.length = ISOTP_FLOW_CONTROL_PACKET_SIZE;
    ret = ctx->send_fn(&ctx->frame, ctx->arg);
    return ret;
}

static int isotp_receive_flow_control(struct isotp_wolfssl_ctx *ctx)
{
    int ret;
    enum isotp_frame_type type;
    enum isotp_flow_control flow_control;
    ret = ctx->recv_fn(&ctx->frame, ctx->arg, ISOTP_DEFAULT_TIMEOUT);
    if (ret == 0) {
        return WOLFSSL_CBIO_ERR_TIMEOUT;
    } else if (ret < 0) {
        WOLFSSL_MSG("ISO-TP error receiving flow control packet");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    /* Flow control is the frame type and flow response for the first byte,
     * number of frames until the next flow control packet for the second
     * byte, time between frames for the third byte */
    type = ctx->frame.data[0] >> 4;

    if (type != ISOTP_FRAME_TYPE_CONTROL) {
        WOLFSSL_MSG("ISO-TP frames out of sequence");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }

    flow_control = ctx->frame.data[0] & 0xf;

    ctx->flow_counter = 0;
    ctx->flow_packets = ctx->frame.data[1];
    ctx->frame_delay = ctx->frame.data[2];

    return flow_control;
}

static int isotp_send_consecutive_frame(struct isotp_wolfssl_ctx *ctx)
{
    /* Sequence is 0 - 15 and then starts again, the first frame has an
     * implied sequence of '0' */
    ctx->sequence += 1;
    if (ctx->sequence > ISOTP_MAX_SEQUENCE_COUNTER) {
        ctx->sequence = 0;
    }
    ctx->flow_counter++;
    /* First byte it type and sequence number, up to 7 bytes of data */
    ctx->frame.data[0] = ctx->sequence | (ISOTP_FRAME_TYPE_CONSECUTIVE << 4);
    if (ctx->buf_length > ISOTP_MAX_CONSECUTIVE_FRAME_DATA_SIZE) {
        XMEMCPY(&ctx->frame.data[1], ctx->buf_ptr,
                ISOTP_MAX_CONSECUTIVE_FRAME_DATA_SIZE);
        ctx->buf_ptr += ISOTP_MAX_CONSECUTIVE_FRAME_DATA_SIZE;
        ctx->buf_length -= ISOTP_MAX_CONSECUTIVE_FRAME_DATA_SIZE;
        ctx->frame.length = ISOTP_CAN_BUS_PAYLOAD_SIZE;
    } else {
        XMEMCPY(&ctx->frame.data[1], ctx->buf_ptr, ctx->buf_length);
        ctx->frame.length = ctx->buf_length + 1;
        ctx->buf_length = 0;
    }
    return ctx->send_fn(&ctx->frame, ctx->arg);

}

static int isotp_send_first_frame(struct isotp_wolfssl_ctx *ctx, char *buf,
        word16 length)
{
    int ret;
    ctx->sequence = 0;
    /* Set to 1 to trigger a flow control straight away, the flow control
     * packet will set these properly */
    ctx->flow_packets = ctx->flow_counter = 1;
    /* First frame has 1 nibble for type, 3 nibbles for length followed by
     * 6 bytes for data*/
    ctx->frame.data[0] = (length >> 8) | (ISOTP_FRAME_TYPE_FIRST << 4);
    ctx->frame.data[1] = length & 0xff;
    XMEMCPY(&ctx->frame.data[2], buf, ISOTP_FIRST_FRAME_DATA_SIZE);
    ctx->buf_ptr = buf + ISOTP_FIRST_FRAME_DATA_SIZE;
    ctx->buf_length = length - ISOTP_FIRST_FRAME_DATA_SIZE;
    ctx->frame.length = ISOTP_CAN_BUS_PAYLOAD_SIZE;
    ret = ctx->send_fn(&ctx->frame, ctx->arg);
    if (ret <= 0) {
        WOLFSSL_MSG("ISO-TP error sending first frame");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    while(ctx->buf_length) {
        /* The receiver can set how often to get a flow control packet. If it
         * is time, then get the packet. Note that this will always happen
         * after the first packet */
        if ((ctx->flow_packets > 0) &&
                (ctx->flow_counter == ctx->flow_packets)) {
            ret = isotp_receive_flow_control(ctx);
        }
        /* Frame delay <= 0x7f is in ms, 0xfX is X * 100 us */
        if (ctx->frame_delay) {
            if (ctx->frame_delay <= ISOTP_MAX_MS_FRAME_DELAY) {
                ctx->delay_fn(ctx->frame_delay * 1000);
            } else {
                ctx->delay_fn((ctx->frame_delay & 0xf) * 100);
            }
        }
        switch (ret) {
            /* Clear to send */
            case ISOTP_FLOW_CONTROL_CTS:
                if (isotp_send_consecutive_frame(ctx) < 0) {
                    WOLFSSL_MSG("ISO-TP error sending consecutive frame");
                    return WOLFSSL_CBIO_ERR_GENERAL;
                }
                break;
            /* Receiver says "WAIT", so we wait for another flow control
             * packet, or abort if we have waited too long */
            case ISOTP_FLOW_CONTROL_WAIT:
                ctx->wait_counter += 1;
                if (ctx->wait_counter > ISOTP_DEFAULT_WAIT_COUNT) {
                    WOLFSSL_MSG("ISO-TP receiver told us to wait too many"
                            " times");
                    return WOLFSSL_CBIO_ERR_WANT_WRITE;
                }
                break;
            /* Receiver is not ready to receive packet, so abort */
            case ISOTP_FLOW_CONTROL_ABORT:
                WOLFSSL_MSG("ISO-TP receiver aborted transmission");
                return WOLFSSL_CBIO_ERR_WANT_WRITE;
            default:
                WOLFSSL_MSG("ISO-TP got unexpected flow control packet");
                return WOLFSSL_CBIO_ERR_GENERAL;
        }
    }
    return 0;
}

int ISOTP_Send(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    int ret;
    struct isotp_wolfssl_ctx *isotp_ctx;
    (void) ssl;

    if (!ctx) {
        WOLFSSL_MSG("ISO-TP requires wolfSSL_SetIO_ISOTP to be called first");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    isotp_ctx = (struct isotp_wolfssl_ctx*) ctx;

    /* ISO-TP cannot send more than 4095 bytes, this limits the packet size
     * and wolfSSL will try again with the remaining data */
    if (sz > ISOTP_MAX_DATA_SIZE) {
        sz = ISOTP_MAX_DATA_SIZE;
    }
    /* Can't send whilst we are receiving */
    if (isotp_ctx->state != ISOTP_CONN_STATE_IDLE) {
        return WOLFSSL_ERROR_WANT_WRITE;
    }
    isotp_ctx->state = ISOTP_CONN_STATE_SENDING;

    /* Assuming normal addressing */
    if (sz <= ISOTP_SINGLE_FRAME_DATA_SIZE) {
        ret = isotp_send_single_frame(isotp_ctx, buf, (word16)sz);
    } else {
        ret = isotp_send_first_frame(isotp_ctx, buf, (word16)sz);
    }
    isotp_ctx->state = ISOTP_CONN_STATE_IDLE;

    if (ret == 0) {
        return sz;
    }
    return ret;
}

static int isotp_receive_single_frame(struct isotp_wolfssl_ctx *ctx)
{
    byte data_size;

    /* 1 nibble for data size which will be 1 - 7 in a regular 8 byte CAN
     * packet */
    data_size = (byte)ctx->frame.data[0] & 0xf;
    if (data_size > ISOTP_SINGLE_FRAME_DATA_SIZE) {
        WOLFSSL_MSG("Data size is too large for ISO-TP single frame");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    if (ctx->receive_buffer_size < (int)data_size) {
        WOLFSSL_MSG("ISO-TP buffer is too small to receive data");
        return BUFFER_E;
    }
    XMEMCPY(ctx->receive_buffer, &ctx->frame.data[1], data_size);
    return data_size;
}

static int isotp_receive_multi_frame(struct isotp_wolfssl_ctx *ctx)
{
    int ret;
    word16 data_size;
    byte delay = 0;

    /* Increase receive timeout for enforced ms delay */
    if (ctx->receive_delay <= ISOTP_MAX_MS_FRAME_DELAY) {
        delay = ctx->receive_delay;
    }
    /* Still processing first frame.
     * Full data size is lower nibble of first byte for the most significant
     * followed by the second byte for the rest. Last 6 bytes are data */
    data_size = ((ctx->frame.data[0] & 0xf) << 8) + ctx->frame.data[1];
    if ((ctx->frame.length != ISOTP_CAN_BUS_PAYLOAD_SIZE) ||
            (data_size <= ISOTP_SINGLE_FRAME_DATA_SIZE)) {
        WOLFSSL_MSG("ISO-TP first frame is malformed");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    /* Need to send a flow control packet to either cancel or continue
     * transmission of data */
    if (ctx->receive_buffer_size < data_size) {
        isotp_send_flow_control(ctx, TRUE);
        WOLFSSL_MSG("ISO-TP buffer is too small to receive data");
        return BUFFER_E;
    }
    XMEMCPY(ctx->receive_buffer, &ctx->frame.data[2], ISOTP_FIRST_FRAME_DATA_SIZE);
    isotp_send_flow_control(ctx, FALSE);

    ctx->buf_length = ISOTP_FIRST_FRAME_DATA_SIZE;
    ctx->buf_ptr = ctx->receive_buffer + ISOTP_FIRST_FRAME_DATA_SIZE;
    data_size -= ISOTP_FIRST_FRAME_DATA_SIZE;
    ctx->sequence = 1;

    while(data_size) {
        enum isotp_frame_type type;
        byte sequence;
        byte frame_len;
        ret = ctx->recv_fn(&ctx->frame, ctx->arg, ISOTP_DEFAULT_TIMEOUT +
                (delay / 1000));
        if (ret == 0) {
            return WOLFSSL_CBIO_ERR_TIMEOUT;
        } else if (ret < 0) {
            WOLFSSL_MSG("ISO-TP error receiving consecutive frame");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }
        type = ctx->frame.data[0] >> 4;
        /* Consecutive frames have sequence number as lower nibble */
        sequence = ctx->frame.data[0] & 0xf;
        if (type != ISOTP_FRAME_TYPE_CONSECUTIVE) {
            WOLFSSL_MSG("ISO-TP frames out of sequence");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }
        if (sequence != ctx->sequence) {
            WOLFSSL_MSG("ISO-TP frames out of sequence");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }
        /* A consecutive frame carries the sequence byte and at least one byte
         * of data */
        if ((ctx->frame.length < 2) ||
                (ctx->frame.length > ISOTP_CAN_BUS_PAYLOAD_SIZE)) {
            WOLFSSL_MSG("ISO-TP consecutive frame is malformed");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }
        /* Last 7 bytes or whatever we got after the first byte is data, the
         * final frame can be padded beyond the data we are still owed */
        frame_len = ctx->frame.length - 1;
        if (frame_len > data_size) {
            frame_len = (byte)data_size;
        }
        XMEMCPY(ctx->buf_ptr, &ctx->frame.data[1], frame_len);
        ctx->buf_ptr += frame_len;
        ctx->buf_length += frame_len;
        data_size -= frame_len;

        /* Sequence is 0 - 15 (first 0 is implied for first packet */
        ctx->sequence++;
        if (ctx->sequence > ISOTP_MAX_SEQUENCE_COUNTER) {
            ctx->sequence = 0;
        }
    }
    return ctx->buf_length;

}

/* The wolfSSL receive callback, needs to buffer because we need to grab all
 * incoming data, even if wolfSSL doesn't want it all yet */
int ISOTP_Receive(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    enum isotp_frame_type type;
    int ret;
    struct isotp_wolfssl_ctx *isotp_ctx;
    (void) ssl;

    if (!ctx) {
        WOLFSSL_MSG("ISO-TP requires wolfSSL_SetIO_ISOTP to be called first");
        return WOLFSSL_CBIO_ERR_TIMEOUT;
    }
    isotp_ctx = (struct isotp_wolfssl_ctx*)ctx;

    /* Is buffer empty? If so, fill it */
    if (!isotp_ctx->receive_buffer_len) {
        /* Can't send whilst we are receiving */
        if (isotp_ctx->state != ISOTP_CONN_STATE_IDLE) {
            return WOLFSSL_ERROR_WANT_READ;
        }
        isotp_ctx->state = ISOTP_CONN_STATE_RECEIVING;
        /* Each poll waits ISOTP_DEFAULT_TIMEOUT ms, but nothing bounds
         * the wait for a message to start, so keep polling. */
        do {
            ret = isotp_ctx->recv_fn(&isotp_ctx->frame, isotp_ctx->arg,
                    ISOTP_DEFAULT_TIMEOUT);
        } while (ret == 0);
        if (ret < 0) {
            isotp_ctx->state = ISOTP_CONN_STATE_IDLE;
            WOLFSSL_MSG("ISO-TP receive error");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }

        type = (enum isotp_frame_type) isotp_ctx->frame.data[0] >> 4;

        if (type == ISOTP_FRAME_TYPE_SINGLE) {
            isotp_ctx->receive_buffer_len =
                isotp_receive_single_frame(isotp_ctx);
        } else if (type == ISOTP_FRAME_TYPE_FIRST) {
            isotp_ctx->receive_buffer_len =
                isotp_receive_multi_frame(isotp_ctx);
        } else {
            /* Should never get here */
            isotp_ctx->state = ISOTP_CONN_STATE_IDLE;
            WOLFSSL_MSG("ISO-TP frames out of sequence");
            return WOLFSSL_CBIO_ERR_GENERAL;
        }
        if (isotp_ctx->receive_buffer_len <= 1) {
            isotp_ctx->state = ISOTP_CONN_STATE_IDLE;
            return isotp_ctx->receive_buffer_len;
        } else {
            isotp_ctx->receive_buffer_ptr = isotp_ctx->receive_buffer;
        }
        isotp_ctx->state = ISOTP_CONN_STATE_IDLE;
    }

    /* Return from the buffer */
    if (isotp_ctx->receive_buffer_len >= sz) {
        XMEMCPY(buf, isotp_ctx->receive_buffer_ptr, sz);
        isotp_ctx->receive_buffer_ptr+= sz;
        isotp_ctx->receive_buffer_len-= sz;
        return sz;
    } else {
        XMEMCPY(buf, isotp_ctx->receive_buffer_ptr,
                isotp_ctx->receive_buffer_len);
        sz = isotp_ctx->receive_buffer_len;
        isotp_ctx->receive_buffer_len = 0;
        return sz;
    }
}

int wolfSSL_SetIO_ISOTP(WOLFSSL *ssl, isotp_wolfssl_ctx *ctx,
        can_recv_fn recv_fn, can_send_fn send_fn, can_delay_fn delay_fn,
        word32 receive_delay, char *receive_buffer, int receive_buffer_size,
        void *arg)
{
    if (!ctx || !recv_fn || !send_fn || !delay_fn || !receive_buffer) {
        WOLFSSL_MSG("ISO-TP has missing required parameter");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    ctx->recv_fn = recv_fn;
    ctx->send_fn = send_fn;
    ctx->arg = arg;
    ctx->delay_fn = delay_fn;
    ctx->frame_delay = 0;
    ctx->receive_buffer = receive_buffer;
    ctx->receive_buffer_size = receive_buffer_size;
    ctx->receive_buffer_len = 0;
    ctx->state = ISOTP_CONN_STATE_IDLE;

    wolfSSL_SetIOReadCtx(ssl, ctx);
    wolfSSL_SetIOWriteCtx(ssl, ctx);

    /* Delay of 100 - 900us is 0xfX where X is value / 100. Delay of
     * >= 1000 is divided by 1000. > 127ms is invalid */
    if (receive_delay < 1000) {
        ctx->receive_delay = 0xf0 + (receive_delay / 100);
    } else if (receive_delay <= ISOTP_MAX_MS_FRAME_DELAY * 1000) {
        ctx->receive_delay = receive_delay / 1000;
    } else {
        WOLFSSL_MSG("ISO-TP delay parameter out of bounds");
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    return 0;
}
#endif /* WOLFSSL_ISOTP */
#endif /* WOLFCRYPT_ONLY */
