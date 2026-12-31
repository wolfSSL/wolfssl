/* ssl_api_dtls.c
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

#if !defined(WOLFSSL_SSL_API_DTLS_INCLUDED)
    #ifndef WOLFSSL_IGNORE_FILE_WARN
        #warning ssl_api_dtls.c does not need to be compiled separately from ssl.c
    #endif
#else

#ifndef WOLFCRYPT_ONLY

#ifdef WOLFSSL_DTLS
/* Set the file descriptor for an already connected DTLS object.
 *
 * @param [in] ssl  SSL/TLS object.
 * @param [in] fd   Connected socket file descriptor.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl is NULL.
 */
int wolfSSL_set_dtls_fd_connected(WOLFSSL* ssl, int fd)
{
    int ret;

    WOLFSSL_ENTER("wolfSSL_set_dtls_fd_connected");

    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = wolfSSL_set_fd(ssl, fd);
    if (ret == WOLFSSL_SUCCESS)
        ssl->buffers.dtlsCtx.connected = 1;

    return ret;
}
#endif

#if defined(WOLFSSL_DTLS) && defined(WOLFCRYPT_HAVE_ECJPAKE)
/* Set the EC-JPAKE password on a context, restrict it to the EC-JPAKE cipher
 * suite and turn session resumption off. Objects created from the context get a
 * copy.
 *
 * @param [in, out] ctx   SSL/TLS context using a DTLS 1.2 method.
 * @param [in]      pw    Password octets.
 * @param [in]      pwSz  Length of the password in octets.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ctx or pw is NULL or pwSz is zero.
 * @return  VERSION_ERROR when ctx is not using a DTLS 1.2 method.
 * @return  WOLFSSL_FAILURE when the cipher suite cannot be set.
 * @return  MEMORY_E when allocation fails.
 * @return  NOT_COMPILED_IN when the cipher suite is not in this build.
 */
int wolfSSL_CTX_set_ecjpake_password(WOLFSSL_CTX* ctx, const unsigned char* pw,
                                     unsigned int pwSz)
{
#ifdef WOLFSSL_DTLS_ECJPAKE
    byte* newPw = NULL;
    word32 newPwSz = 0;

    WOLFSSL_ENTER("wolfSSL_CTX_set_ecjpake_password");

    if (ctx == NULL || pw == NULL || pwSz == 0) {
        return BAD_FUNC_ARG;
    }
    if (ctx->method->version.major != DTLS_MAJOR || ctx->method->downgrade ||
            ctx->method->version.minor != DTLSv1_2_MINOR) {
        WOLFSSL_MSG("EC-JPAKE requires a DTLS 1.2 method");
        return VERSION_ERROR;
    }

    if (EcJpakeSetPassword(ctx->heap, &newPw, &newPwSz, pw, pwSz) != 0) {
        return MEMORY_E;
    }
    if (wolfSSL_CTX_set_cipher_list(ctx, "ECJPAKE-AES128-CCM-8") !=
            WOLFSSL_SUCCESS) {
        EcJpakeFreePassword(ctx->heap, &newPw, &newPwSz);
        return WOLFSSL_FAILURE;
    }
    EcJpakeFreePassword(ctx->heap, &ctx->ecJpakePw, &ctx->ecJpakePwSz);
    ctx->ecJpakePw = newPw;
    ctx->ecJpakePwSz = newPwSz;
    /* No session resumption. */
    ctx->sessionCacheOff = 1;
#ifdef HAVE_SESSION_TICKET
    ctx->noTicketTls12 = 1;
#endif
    return WOLFSSL_SUCCESS;
#else
    (void)ctx;
    (void)pw;
    (void)pwSz;
    return NOT_COMPILED_IN;
#endif /* WOLFSSL_DTLS_ECJPAKE */
}

/* Set the EC-JPAKE password on an object, replacing one copied from its
 * context, restrict it to the EC-JPAKE cipher suite and turn session resumption
 * off.
 *
 * @param [in, out] ssl   SSL/TLS object using a DTLS 1.2 method.
 * @param [in]      pw    Password octets.
 * @param [in]      pwSz  Length of the password in octets.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl or pw is NULL or pwSz is zero.
 * @return  VERSION_ERROR when ssl is not using a DTLS 1.2 method.
 * @return  BAD_STATE_E when the exchange has already started.
 * @return  WOLFSSL_FAILURE when the cipher suite cannot be set.
 * @return  MEMORY_E when allocation fails.
 * @return  NOT_COMPILED_IN when the cipher suite is not in this build.
 */
int wolfSSL_set_ecjpake_password(WOLFSSL* ssl, const unsigned char* pw,
                                 unsigned int pwSz)
{
#ifdef WOLFSSL_DTLS_ECJPAKE
    byte* newPw = NULL;
    word32 newPwSz = 0;

    WOLFSSL_ENTER("wolfSSL_set_ecjpake_password");

    if (ssl == NULL || pw == NULL || pwSz == 0) {
        return BAD_FUNC_ARG;
    }
    if (!ssl->options.dtls || ssl->options.downgrade ||
            ssl->version.minor != DTLSv1_2_MINOR) {
        WOLFSSL_MSG("EC-JPAKE requires a DTLS 1.2 method");
        return VERSION_ERROR;
    }
    if (ssl->ecJpake != NULL) {
        WOLFSSL_MSG("EC-JPAKE exchange already started");
        return BAD_STATE_E;
    }

    if (EcJpakeSetPassword(ssl->heap, &newPw, &newPwSz, pw, pwSz) != 0) {
        return MEMORY_E;
    }
    if (wolfSSL_set_cipher_list(ssl, "ECJPAKE-AES128-CCM-8") !=
            WOLFSSL_SUCCESS) {
        EcJpakeFreePassword(ssl->heap, &newPw, &newPwSz);
        return WOLFSSL_FAILURE;
    }
    EcJpakeFreePassword(ssl->heap, &ssl->ecJpakePw, &ssl->ecJpakePwSz);
    ssl->ecJpakePw = newPw;
    ssl->ecJpakePwSz = newPwSz;
    /* No session resumption. */
    ssl->options.sessionCacheOff = 1;
#ifdef HAVE_SESSION_TICKET
    ssl->options.noTicketTls12 = 1;
#endif
    return WOLFSSL_SUCCESS;
#else
    (void)ssl;
    (void)pw;
    (void)pwSz;
    return NOT_COMPILED_IN;
#endif /* WOLFSSL_DTLS_ECJPAKE */
}
#endif /* WOLFSSL_DTLS && WOLFCRYPT_HAVE_ECJPAKE */

/* Determine whether the object is configured for DTLS.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  1 when using DTLS.
 * @return  0 otherwise, or when ssl is NULL.
 */
int wolfSSL_dtls(WOLFSSL* ssl)
{
    int dtlsOpt = 0;
    if (ssl)
        dtlsOpt = ssl->options.dtls;
    return dtlsOpt;
}

#ifndef WOLFSSL_LEANPSK
#if defined(WOLFSSL_DTLS) && defined(XINET_PTON) && \
    !defined(WOLFSSL_NO_SOCK) && defined(HAVE_SOCKADDR)
/* Create a DTLS peer address from a port and IPv4 address string.
 *
 * The returned object must be freed with wolfSSL_dtls_free_peer().
 *
 * @param [in] port  Port number.
 * @param [in] ip    Dotted-decimal IPv4 address string.
 * @return  Newly allocated peer address on success.
 * @return  NULL on allocation error or when the address is invalid.
 */
void* wolfSSL_dtls_create_peer(int port, char* ip)
{
    SOCKADDR_IN *addr;
    addr = (SOCKADDR_IN*)XMALLOC(sizeof(*addr), NULL,
            DYNAMIC_TYPE_SOCKADDR);
    if (addr == NULL) {
        return NULL;
    }

    XMEMSET(addr, 0, sizeof(*addr));
    addr->sin_family = AF_INET;
    addr->sin_port = XHTONS((word16)port);
    if (XINET_PTON(AF_INET, ip, &addr->sin_addr) < 1) {
        XFREE(addr, NULL, DYNAMIC_TYPE_SOCKADDR);
        return NULL;
    }

    return addr;
}

/* Free a DTLS peer address created with wolfSSL_dtls_create_peer().
 *
 * @param [in] addr  Peer address to free.
 * @return  WOLFSSL_SUCCESS always.
 */
int wolfSSL_dtls_free_peer(void* addr)
{
    XFREE(addr, NULL, DYNAMIC_TYPE_SOCKADDR);
    return WOLFSSL_SUCCESS;
}
#endif

#ifdef WOLFSSL_DTLS
/* Store a socket address into a socket address holder, resizing as needed.
 *
 * A NULL or zero-length peer frees the holder's buffer. An address that fits
 * the buffer already there is copied over it rather than reallocated:
 * EmbedSendTo reads peer.sa without taking peerLock, so freeing it on every
 * update would widen that race rather than leave it as it is.
 *
 * The record layer promotes a pending peer through this while already holding
 * peerLock, so it takes no lock of its own.
 *
 * @param [in, out] sockAddr  Socket address holder.
 * @param [in]      peer      Socket address data, may be NULL to free.
 * @param [in]      peerSz    Length of socket address data in bytes.
 * @param [in]      heap      Heap hint for dynamic memory allocation.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FAILURE on allocation error.
 */
int wolfssl_local_SockAddrSet(WOLFSSL_SOCKADDR* sockAddr, void* peer,
                              unsigned int peerSz, void* heap)
{
    if (peer == NULL || peerSz == 0) {
        if (sockAddr->sa != NULL)
            XFREE(sockAddr->sa, heap, DYNAMIC_TYPE_SOCKADDR);
        sockAddr->sa = NULL;
        sockAddr->sz = 0;
        sockAddr->bufSz = 0;
        return WOLFSSL_SUCCESS;
    }

    if (peerSz > sockAddr->bufSz) {
        if (sockAddr->sa != NULL)
            XFREE(sockAddr->sa, heap, DYNAMIC_TYPE_SOCKADDR);
        sockAddr->sa =
                (void*)XMALLOC(peerSz, heap, DYNAMIC_TYPE_SOCKADDR);
        if (sockAddr->sa == NULL) {
            sockAddr->sz = 0;
            sockAddr->bufSz = 0;
            return WOLFSSL_FAILURE;
        }
        sockAddr->bufSz = peerSz;
    }
    XMEMCPY(sockAddr->sa, peer, peerSz);
    sockAddr->sz = peerSz;
    return WOLFSSL_SUCCESS;
}
#endif

/* Set the DTLS peer address on the object.
 *
 * @param [in] ssl     SSL/TLS object.
 * @param [in] peer    Peer socket address, may be NULL to clear.
 * @param [in] peerSz  Length of peer address in bytes.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FAILURE when ssl is NULL or on error.
 * @return  WOLFSSL_NOT_IMPLEMENTED when DTLS is not compiled in.
 */
int wolfSSL_dtls_set_peer(WOLFSSL* ssl, void* peer, unsigned int peerSz)
{
#ifdef WOLFSSL_DTLS
    int ret;

    if (ssl == NULL)
        return WOLFSSL_FAILURE;
#ifdef WOLFSSL_RW_THREADED
    if (wc_LockRwLock_Wr(&ssl->buffers.dtlsCtx.peerLock) != 0)
        return WOLFSSL_FAILURE;
#endif
    ret = wolfssl_local_SockAddrSet(&ssl->buffers.dtlsCtx.peer, peer, peerSz,
            ssl->heap);
    if (ret == WOLFSSL_SUCCESS && !(peer == NULL || peerSz == 0))
        ssl->buffers.dtlsCtx.userSet = 1;
    else
        ssl->buffers.dtlsCtx.userSet = 0;
#ifdef WOLFSSL_RW_THREADED
    if (wc_UnLockRwLock(&ssl->buffers.dtlsCtx.peerLock) != 0)
        ret = WOLFSSL_FAILURE;
#endif
    return ret;
#else
    (void)ssl;
    (void)peer;
    (void)peerSz;
    return WOLFSSL_NOT_IMPLEMENTED;
#endif
}

#if defined(WOLFSSL_DTLS_CID) && !defined(WOLFSSL_NO_SOCK)
/* Set the pending DTLS peer address on the object.
 *
 * Used with connection ID to stage a change of peer address.
 *
 * @param [in] ssl     SSL/TLS object.
 * @param [in] peer    Peer socket address.
 * @param [in] peerSz  Length of peer address in bytes.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FAILURE when ssl is NULL or on error.
 * @return  WOLFSSL_NOT_IMPLEMENTED when DTLS is not compiled in.
 */
int wolfSSL_dtls_set_pending_peer(WOLFSSL* ssl, void* peer, unsigned int peerSz)
{
#ifdef WOLFSSL_DTLS
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);

    if (ssl == NULL)
        return WOLFSSL_FAILURE;
#ifdef WOLFSSL_RW_THREADED
    if (wc_LockRwLock_Wr(&ssl->buffers.dtlsCtx.peerLock) != 0)
        return WOLFSSL_FAILURE;
#endif
    if (ssl->buffers.dtlsCtx.peer.sa != NULL &&
            ssl->buffers.dtlsCtx.peer.sz == peerSz &&
            sockAddrEqual((SOCKADDR_S*)ssl->buffers.dtlsCtx.peer.sa,
                    (XSOCKLENT)ssl->buffers.dtlsCtx.peer.sz, (SOCKADDR_S*)peer,
                    (XSOCKLENT)peerSz)) {
        /* Already the current peer. */
        if (ssl->buffers.dtlsCtx.pendingPeer.sa != NULL) {
            /* Clear any other pendingPeer */
            XFREE(ssl->buffers.dtlsCtx.pendingPeer.sa, ssl->heap,
                  DYNAMIC_TYPE_SOCKADDR);
            ssl->buffers.dtlsCtx.pendingPeer.sa = NULL;
            ssl->buffers.dtlsCtx.pendingPeer.sz = 0;
            ssl->buffers.dtlsCtx.pendingPeer.bufSz = 0;
        }
        ret = WOLFSSL_SUCCESS;
    }
    else {
        ret = wolfssl_local_SockAddrSet(&ssl->buffers.dtlsCtx.pendingPeer,
                peer, peerSz, ssl->heap);
    }
    if (ret == WOLFSSL_SUCCESS)
        ssl->buffers.dtlsCtx.processingPendingRecord = 0;
#ifdef WOLFSSL_RW_THREADED
    if (wc_UnLockRwLock(&ssl->buffers.dtlsCtx.peerLock) != 0)
        ret = WOLFSSL_FAILURE;
#endif
    return ret;
#else
    (void)ssl;
    (void)peer;
    (void)peerSz;
    return WOLFSSL_NOT_IMPLEMENTED;
#endif
}
#endif /* WOLFSSL_DTLS_CID && !WOLFSSL_NO_SOCK */

/* Get a copy of the DTLS peer address from the object.
 *
 * @param [in]      ssl     SSL/TLS object.
 * @param [out]     peer    Buffer to hold the peer address.
 * @param [in, out] peerSz  In: size of buffer. Out: length of address.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FAILURE when ssl is NULL or the buffer is too small.
 * @return  WOLFSSL_NOT_IMPLEMENTED when DTLS is not compiled in.
 */
int wolfSSL_dtls_get_peer(WOLFSSL* ssl, void* peer, unsigned int* peerSz)
{
#ifdef WOLFSSL_DTLS
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    if (ssl == NULL)
        return WOLFSSL_FAILURE;
#ifdef WOLFSSL_RW_THREADED
    if (wc_LockRwLock_Rd(&ssl->buffers.dtlsCtx.peerLock) != 0)
        return WOLFSSL_FAILURE;
#endif
    if (peer != NULL && peerSz != NULL
            && *peerSz >= ssl->buffers.dtlsCtx.peer.sz
            && ssl->buffers.dtlsCtx.peer.sa != NULL) {
        *peerSz = ssl->buffers.dtlsCtx.peer.sz;
        XMEMCPY(peer, ssl->buffers.dtlsCtx.peer.sa, *peerSz);
        ret = WOLFSSL_SUCCESS;
    }
#ifdef WOLFSSL_RW_THREADED
    if (wc_UnLockRwLock(&ssl->buffers.dtlsCtx.peerLock) != 0)
        ret = WOLFSSL_FAILURE;
#endif
    return ret;
#else
    (void)ssl;
    (void)peer;
    (void)peerSz;
    return WOLFSSL_NOT_IMPLEMENTED;
#endif
}

/* Get a pointer to the DTLS peer address stored on the object.
 *
 * @param [in]  ssl     SSL/TLS object.
 * @param [out] peer    Pointer to the stored peer address.
 * @param [out] peerSz  Length of the peer address in bytes.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FAILURE when an argument is NULL.
 * @return  WOLFSSL_NOT_IMPLEMENTED when DTLS is not compiled in or threaded.
 */
int wolfSSL_dtls_get0_peer(WOLFSSL* ssl, const void** peer,
                           unsigned int* peerSz)
{
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_RW_THREADED)
    if (ssl == NULL)
        return WOLFSSL_FAILURE;

    if (peer == NULL || peerSz == NULL)
        return WOLFSSL_FAILURE;

    *peer = ssl->buffers.dtlsCtx.peer.sa;
    *peerSz = ssl->buffers.dtlsCtx.peer.sz;
    return WOLFSSL_SUCCESS;
#else
    (void)ssl;
    (void)peer;
    (void)peerSz;
    return WOLFSSL_NOT_IMPLEMENTED;
#endif
}

#if defined(WOLFSSL_SCTP) && defined(WOLFSSL_DTLS)

/* Enable DTLS over SCTP mode on the context.
 *
 * @param [in] ctx  SSL/TLS context object.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ctx is NULL.
 */
int wolfSSL_CTX_dtls_set_sctp(WOLFSSL_CTX* ctx)
{
    WOLFSSL_ENTER("wolfSSL_CTX_dtls_set_sctp");

    if (ctx == NULL)
        return BAD_FUNC_ARG;

    ctx->dtlsSctp = 1;
    return WOLFSSL_SUCCESS;
}

/* Enable DTLS over SCTP mode on the object.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl is NULL.
 */
int wolfSSL_dtls_set_sctp(WOLFSSL* ssl)
{
    WOLFSSL_ENTER("wolfSSL_dtls_set_sctp");

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->options.dtlsSctp = 1;
    return WOLFSSL_SUCCESS;
}

#endif /* WOLFSSL_DTLS && WOLFSSL_SCTP */

#if (defined(WOLFSSL_SCTP) || defined(WOLFSSL_DTLS_MTU)) && \
                                                           defined(WOLFSSL_DTLS)

/* Set the DTLS path MTU on the context.
 *
 * @param [in] ctx     SSL/TLS context object.
 * @param [in] newMtu  Maximum transmission unit in bytes.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ctx is NULL or newMtu is too large.
 */
int wolfSSL_CTX_dtls_set_mtu(WOLFSSL_CTX* ctx, word16 newMtu)
{
    if (ctx == NULL || newMtu > MAX_RECORD_SIZE)
        return BAD_FUNC_ARG;

    ctx->dtlsMtuSz = newMtu;
    return WOLFSSL_SUCCESS;
}

/* Set the DTLS path MTU on the object.
 *
 * @param [in] ssl     SSL/TLS object.
 * @param [in] newMtu  Maximum transmission unit in bytes.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl is NULL.
 * @return  WOLFSSL_FAILURE when newMtu is too large.
 */
int wolfSSL_dtls_set_mtu(WOLFSSL* ssl, word16 newMtu)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;

    if (newMtu > MAX_RECORD_SIZE) {
        ssl->error = BAD_FUNC_ARG;
        return WOLFSSL_FAILURE;
    }

    ssl->dtlsMtuSz = newMtu;
    return WOLFSSL_SUCCESS;
}

#ifdef OPENSSL_EXTRA
/* Set the DTLS path MTU on the object.
 *
 * Maps to the compatibility API SSL_set_mtu. Same as wolfSSL_dtls_set_mtu()
 * but returns only success or failure.
 *
 * @param [in] ssl  SSL/TLS object.
 * @param [in] mtu  Maximum transmission unit in bytes.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FAILURE on error.
 */
int wolfSSL_set_mtu_compat(WOLFSSL* ssl, unsigned short mtu)
{
    if (wolfSSL_dtls_set_mtu(ssl, mtu) == WOLFSSL_SUCCESS)
        return WOLFSSL_SUCCESS;
    else
        return WOLFSSL_FAILURE;
}
#endif /* OPENSSL_EXTRA */

#endif /* WOLFSSL_DTLS && (WOLFSSL_SCTP || WOLFSSL_DTLS_MTU) */

#ifdef WOLFSSL_SRTP

static const WOLFSSL_SRTP_PROTECTION_PROFILE gSrtpProfiles[] = {
    /* AES CCM 128, Salt:112-bits, Auth HMAC-SHA1 Tag: 80-bits
     * (master_key:128bits + master_salt:112bits) * 2 = 480 bits (60) */
    {"SRTP_AES128_CM_SHA1_80", SRTP_AES128_CM_SHA1_80,
     (((128 + 112) * 2) / 8) },
    /* AES CCM 128, Salt:112-bits, Auth HMAC-SHA1 Tag: 32-bits
     * (master_key:128bits + master_salt:112bits) * 2 = 480 bits (60) */
    {"SRTP_AES128_CM_SHA1_32", SRTP_AES128_CM_SHA1_32,
     (((128 + 112) * 2) / 8) },
    /* NULL Cipher, Salt:112-bits, Auth HMAC-SHA1 Tag 80-bits */
    {"SRTP_NULL_SHA1_80", SRTP_NULL_SHA1_80, ((112 * 2) / 8)},
    /* NULL Cipher, Salt:112-bits, Auth HMAC-SHA1 Tag 32-bits */
    {"SRTP_NULL_SHA1_32", SRTP_NULL_SHA1_32, ((112 * 2) / 8)},
    /* AES GCM 128, Salt: 96-bits, Auth GCM Tag 128-bits
     * (master_key:128bits + master_salt:96bits) * 2 = 448 bits (56) */
    {"SRTP_AEAD_AES_128_GCM", SRTP_AEAD_AES_128_GCM, (((128 + 96) * 2) / 8) },
    /* AES GCM 256, Salt: 96-bits, Auth GCM Tag 128-bits
     * (master_key:256bits + master_salt:96bits) * 2 = 704 bits (88) */
    {"SRTP_AEAD_AES_256_GCM", SRTP_AEAD_AES_256_GCM, (((256 + 96) * 2) / 8) },
};

/* Find an SRTP protection profile by name or by id.
 *
 * @param [in] profile_str      Profile name, or NULL to search by id.
 * @param [in] profile_str_len  Length of profile name in bytes.
 * @param [in] id               Profile id to search for when name is NULL.
 * @return  Matching SRTP protection profile on success.
 * @return  NULL when no profile matches.
 */
static const WOLFSSL_SRTP_PROTECTION_PROFILE* DtlsSrtpFindProfile(
    const char* profile_str, word32 profile_str_len, unsigned long id)
{
    int i;
    const WOLFSSL_SRTP_PROTECTION_PROFILE* profile = NULL;
    for (i=0;
         i<(int)(sizeof(gSrtpProfiles)/sizeof(WOLFSSL_SRTP_PROTECTION_PROFILE));
         i++) {
        if (profile_str != NULL) {
            word32 srtp_profile_len = (word32)XSTRLEN(gSrtpProfiles[i].name);
            if (srtp_profile_len == profile_str_len &&
                XMEMCMP(gSrtpProfiles[i].name, profile_str, profile_str_len)
                                                                         == 0) {
                profile = &gSrtpProfiles[i];
                break;
            }
        }
        else if (id != 0 && gSrtpProfiles[i].id == id) {
            profile = &gSrtpProfiles[i];
            break;
        }
    }
    return profile;
}

/* Select SRTP protection profiles from a colon-separated name list.
 *
 * @param [out] id           Bitmask of selected profile ids.
 * @param [in]  profile_str  Colon-separated list of SRTP profile names.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FAILURE when profile_str is NULL.
 */
static int DtlsSrtpSelProfiles(word16* id, const char* profile_str)
{
    const WOLFSSL_SRTP_PROTECTION_PROFILE* profile;
    const char *current, *next = NULL;
    word32 length = 0, current_length;

    *id = 0; /* reset destination ID's */

    if (profile_str == NULL) {
        return WOLFSSL_FAILURE;
    }

    /* loop on end of line or colon ":" */
    next = profile_str;
    length = (word32)XSTRLEN(profile_str);
    do {
        current = next;
        next = XSTRSTR(current, ":");
        if (next) {
            current_length = (word32)(next - current);
            ++next; /* ++ needed to skip ':' */
        } else {
            current_length = (word32)XSTRLEN(current);
        }
        if (current_length < length)
            length = current_length;
        profile = DtlsSrtpFindProfile(current, current_length, 0);
        if (profile != NULL) {
            *id |= (1 << profile->id); /* selected bit based on ID */
        }
    } while (next != NULL);
    return WOLFSSL_SUCCESS;
}

/* Set the SRTP protection profiles for DTLS on the context.
 *
 * @param [in] ctx          SSL/TLS context object.
 * @param [in] profile_str  Colon-separated list of SRTP profile names.
 * @return  0 on success, to match OpenSSL.
 * @return  1 on error, to match OpenSSL.
 */
int wolfSSL_CTX_set_tlsext_use_srtp(WOLFSSL_CTX* ctx, const char* profile_str)
{
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    if (ctx != NULL) {
        ret = DtlsSrtpSelProfiles(&ctx->dtlsSrtpProfiles, profile_str);
    }

    if (ret == WC_NO_ERR_TRACE(WOLFSSL_FAILURE)) {
        ret = 1;
    } else {
        ret = 0;
    }

    return ret;
}

/* Set the SRTP protection profiles for DTLS on the object.
 *
 * @param [in] ssl          SSL/TLS object.
 * @param [in] profile_str  Colon-separated list of SRTP profile names.
 * @return  0 on success, to match OpenSSL.
 * @return  1 on error, to match OpenSSL.
 */
int wolfSSL_set_tlsext_use_srtp(WOLFSSL* ssl, const char* profile_str)
{
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    if (ssl != NULL) {
        ret = DtlsSrtpSelProfiles(&ssl->dtlsSrtpProfiles, profile_str);
    }

    if (ret == WC_NO_ERR_TRACE(WOLFSSL_FAILURE)) {
        ret = 1;
    } else {
        ret = 0;
    }

    return ret;
}

/* Get the SRTP protection profile selected for the object.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  Selected SRTP protection profile on success.
 * @return  NULL when ssl is NULL or none is selected.
 */
const WOLFSSL_SRTP_PROTECTION_PROFILE* wolfSSL_get_selected_srtp_profile(
    WOLFSSL* ssl)
{
    const WOLFSSL_SRTP_PROTECTION_PROFILE* profile = NULL;
    if (ssl) {
        profile = DtlsSrtpFindProfile(NULL, 0, ssl->dtlsSrtpId);
    }
    return profile;
}
#ifndef NO_WOLFSSL_STUB
/* Get the list of SRTP protection profiles set on the object.
 *
 * Not implemented - stub.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  NULL always.
 */
WOLF_STACK_OF(WOLFSSL_SRTP_PROTECTION_PROFILE)* wolfSSL_get_srtp_profiles(
    WOLFSSL* ssl)
{
    /* Not yet implemented - should return list of available SRTP profiles
     * ssl->dtlsSrtpProfiles */
    (void)ssl;
    return NULL;
}
#endif

#define DTLS_SRTP_KEYING_MATERIAL_LABEL "EXTRACTOR-dtls_srtp"

/* Export the DTLS-SRTP keying material for the object.
 *
 * When out is NULL, the length required is returned in olen.
 *
 * @param [in]      ssl   SSL/TLS object.
 * @param [out]     out   Buffer to hold keying material. May be NULL.
 * @param [in, out] olen  In: size of buffer. Out: length of keying material.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl or olen is NULL.
 * @return  EXT_MISSING when DTLS-SRTP is not in use.
 * @return  LENGTH_ONLY_E when out is NULL and olen has been set.
 * @return  BUFFER_E when the buffer is too small.
 */
int wolfSSL_export_dtls_srtp_keying_material(WOLFSSL* ssl,
    unsigned char* out, size_t* olen)
{
    const WOLFSSL_SRTP_PROTECTION_PROFILE* profile = NULL;

    if (ssl == NULL || olen == NULL) {
        return BAD_FUNC_ARG;
    }

    profile = DtlsSrtpFindProfile(NULL, 0, ssl->dtlsSrtpId);
    if (profile == NULL) {
        WOLFSSL_MSG("Not using DTLS SRTP");
        return EXT_MISSING;
    }
    if (out == NULL) {
        *olen = (size_t)profile->kdfBits;
        return WC_NO_ERR_TRACE(LENGTH_ONLY_E);
    }

    if (*olen < (size_t)profile->kdfBits) {
        return BUFFER_E;
    }

    return wolfSSL_export_keying_material(ssl, out, (size_t)profile->kdfBits,
            DTLS_SRTP_KEYING_MATERIAL_LABEL,
            XSTR_SIZEOF(DTLS_SRTP_KEYING_MATERIAL_LABEL), NULL, 0, 0);
}

#endif /* WOLFSSL_SRTP */

#ifdef WOLFSSL_DTLS_DROP_STATS

/* Get the DTLS dropped-record statistics for the object.
 *
 * @param [in]  ssl              SSL/TLS object.
 * @param [out] macDropCount     Number of records dropped on MAC failure.
 * @param [out] replayDropCount  Number of records dropped as replays.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl is NULL.
 */
int wolfSSL_dtls_get_drop_stats(WOLFSSL* ssl,
                                word32* macDropCount, word32* replayDropCount)
{
    int ret;

    WOLFSSL_ENTER("wolfSSL_dtls_get_drop_stats");

    if (ssl == NULL)
        ret = BAD_FUNC_ARG;
    else {
        ret = WOLFSSL_SUCCESS;
        if (macDropCount != NULL)
            *macDropCount = ssl->macDropCount;
        if (replayDropCount != NULL)
            *replayDropCount = ssl->replayDropCount;
    }

    WOLFSSL_LEAVE("wolfSSL_dtls_get_drop_stats", ret);
    return ret;
}

#endif /* WOLFSSL_DTLS_DROP_STATS */

#if defined(WOLFSSL_MULTICAST)

/* Set the multicast member id on the context and enable multicast.
 *
 * @param [in] ctx  SSL/TLS context object.
 * @param [in] id   Multicast member id.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ctx is NULL or id is out of range.
 */
int wolfSSL_CTX_mcast_set_member_id(WOLFSSL_CTX* ctx, word16 id)
{
    int ret = 0;

    WOLFSSL_ENTER("wolfSSL_CTX_mcast_set_member_id");

    if (ctx == NULL || id > WOLFSSL_MAX_8BIT)
        ret = BAD_FUNC_ARG;

    if (ret == 0) {
        ctx->haveEMS = 0;
        ctx->haveMcast = 1;
        ctx->mcastID = (byte)id;
#ifndef WOLFSSL_USER_IO
        ctx->CBIORecv = EmbedReceiveFromMcast;
#endif /* WOLFSSL_USER_IO */

        ret = WOLFSSL_SUCCESS;
    }
    WOLFSSL_LEAVE("wolfSSL_CTX_mcast_set_member_id", ret);
    return ret;
}

/* Get the maximum number of multicast peers supported.
 *
 * @return  Maximum number of multicast peers.
 */
int wolfSSL_mcast_get_max_peers(void)
{
    return WOLFSSL_MULTICAST_PEERS;
}

#ifdef WOLFSSL_DTLS
/* Determine the next highwater mark from the current sequence number.
 *
 * @param [in] cur     Current sequence number.
 * @param [in] first   First highwater threshold.
 * @param [in] second  Second highwater threshold.
 * @param [in] high    Maximum highwater threshold.
 * @return  Next highwater mark, or 0 when cur is at or above high.
 */
static WC_INLINE word32 UpdateHighwaterMark(word32 cur, word32 first,
                                         word32 second, word32 high)
{
    word32 newCur = 0;

    if (cur < first)
        newCur = first;
    else if (cur < second)
        newCur = second;
    else if (cur < high)
        newCur = high;

    return newCur;
}
#endif /* WOLFSSL_DTLS */

/* Set the master secret and derived keys directly on the object.
 *
 * Used with multicast to install externally derived keys.
 *
 * @param [in, out] ssl              SSL/TLS object.
 * @param [in]      epoch            DTLS epoch to use.
 * @param [in]      preMasterSecret  Pre-master secret data.
 * @param [in]      preMasterSz      Length of pre-master secret in bytes.
 * @param [in]      clientRandom     Client random data (RAN_LEN bytes).
 * @param [in]      serverRandom     Server random data (RAN_LEN bytes).
 * @param [in]      suite            Cipher suite bytes (2).
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FATAL_ERROR on error, including invalid arguments, a
 *          secret longer than MAX_PREMASTER_SZ, and handshake arrays that
 *          have already been released. The specific code is recorded in
 *          ssl->error and can be read with wolfSSL_get_error().
 */
int wolfSSL_set_secret(WOLFSSL* ssl, word16 epoch,
                       const byte* preMasterSecret, word32 preMasterSz,
                       const byte* clientRandom, const byte* serverRandom,
                       const byte* suite)
{
    int ret = 0;

    WOLFSSL_ENTER("wolfSSL_set_secret");

    if (ssl == NULL || preMasterSecret == NULL ||
        preMasterSz == 0 || preMasterSz > MAX_PREMASTER_SZ ||
        clientRandom == NULL || serverRandom == NULL || suite == NULL) {

        ret = BAD_FUNC_ARG;
    }

    /* The handshake arrays are released once the handshake resources are
     * freed, so a reused object may not have them any more. */
    if (ret == 0 && ssl->arrays == NULL) {
        WOLFSSL_MSG("Handshake arrays not available");
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        XMEMCPY(ssl->arrays->preMasterSecret, preMasterSecret, preMasterSz);
        if (preMasterSz < MAX_PREMASTER_SZ) {
            XMEMSET(ssl->arrays->preMasterSecret + preMasterSz, 0,
                MAX_PREMASTER_SZ - preMasterSz);
        }
        ssl->arrays->preMasterSz = preMasterSz;
        XMEMCPY(ssl->arrays->clientRandom, clientRandom, RAN_LEN);
        XMEMCPY(ssl->arrays->serverRandom, serverRandom, RAN_LEN);
        ssl->options.cipherSuite0 = suite[0];
        ssl->options.cipherSuite = suite[1];

        ret = SetCipherSpecs(ssl);
    }

    if (ret == 0)
        ret = MakeTlsMasterSecret(ssl);

    /* MakeTlsMasterSecret() does not clean it and the buffer now lives as
     * long as the object. This is the multicast entry point, so what was
     * copied in is a long-lived group secret. */
    if (ssl != NULL && ssl->arrays != NULL) {
        ForceZero(ssl->arrays->preMasterSecret, MAX_PREMASTER_SZ);
        ssl->arrays->preMasterSz = 0;
    }

    if (ret == 0) {
        ssl->keys.encryptionOn = 1;
        ret = SetKeysSide(ssl, ENCRYPT_AND_DECRYPT_SIDE);
    }

    if (ret == 0) {
        if (ssl->options.dtls) {
        #ifdef WOLFSSL_DTLS
            WOLFSSL_DTLS_PEERSEQ* peerSeq;
            int i;

            ssl->keys.dtls_epoch = epoch;
            for (i = 0, peerSeq = ssl->keys.peerSeq;
                 i < WOLFSSL_DTLS_PEERSEQ_SZ;
                 i++, peerSeq++) {

                peerSeq->nextEpoch = epoch;
                peerSeq->prevSeq_lo = peerSeq->nextSeq_lo;
                peerSeq->prevSeq_hi = peerSeq->nextSeq_hi;
                peerSeq->nextSeq_lo = 0;
                peerSeq->nextSeq_hi = 0;
                XMEMCPY(peerSeq->prevWindow, peerSeq->window, DTLS_SEQ_SZ);
                XMEMSET(peerSeq->window, 0, DTLS_SEQ_SZ);
                peerSeq->highwaterMark = UpdateHighwaterMark(0,
                        ssl->ctx->mcastFirstSeq,
                        ssl->ctx->mcastSecondSeq,
                        ssl->ctx->mcastMaxSeq);
            }
        #else
            (void)epoch;
        #endif
        }
        FreeHandshakeResources(ssl);
        ret = WOLFSSL_SUCCESS;
    }
    else {
        if (ssl)
            ssl->error = ret;
        ret = WOLFSSL_FATAL_ERROR;
    }
    WOLFSSL_LEAVE("wolfSSL_set_secret", ret);
    return ret;
}

#ifdef WOLFSSL_DTLS

/* Add or remove a peer from the multicast peer list.
 *
 * @param [in] ssl     SSL/TLS object.
 * @param [in] peerId  Peer id to add or remove.
 * @param [in] sub     0 to add the peer, non-zero to remove it.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl is NULL or peerId is out of range.
 * @return  WOLFSSL_FATAL_ERROR when the peer list is full.
 */
int wolfSSL_mcast_peer_add(WOLFSSL* ssl, word16 peerId, int sub)
{
    WOLFSSL_DTLS_PEERSEQ* p = NULL;
    int ret = WOLFSSL_SUCCESS;
    int i;

    WOLFSSL_ENTER("wolfSSL_mcast_peer_add");
    if (ssl == NULL || peerId > WOLFSSL_MAX_8BIT)
        return BAD_FUNC_ARG;

    if (!sub) {
        /* Make sure it isn't already present, while keeping the last
         * open spot. */
        for (i = 0; i < WOLFSSL_DTLS_PEERSEQ_SZ; i++) {
            if (ssl->keys.peerSeq[i].peerId == INVALID_PEER_ID)
                p = &ssl->keys.peerSeq[i];
            if (ssl->keys.peerSeq[i].peerId == peerId) {
                WOLFSSL_MSG("Peer ID already in multicast peer list.");
                p = NULL;
            }
        }

        if (p != NULL) {
            XMEMSET(p, 0, sizeof(WOLFSSL_DTLS_PEERSEQ));
            p->peerId = peerId;
            p->highwaterMark = UpdateHighwaterMark(0,
                ssl->ctx->mcastFirstSeq,
                ssl->ctx->mcastSecondSeq,
                ssl->ctx->mcastMaxSeq);
        }
        else {
            WOLFSSL_MSG("No room in peer list.");
            ret = WOLFSSL_FATAL_ERROR;
        }
    }
    else {
        for (i = 0; i < WOLFSSL_DTLS_PEERSEQ_SZ; i++) {
            if (ssl->keys.peerSeq[i].peerId == peerId)
                p = &ssl->keys.peerSeq[i];
        }

        if (p != NULL) {
            p->peerId = INVALID_PEER_ID;
        }
        else {
            WOLFSSL_MSG("Peer not found in list.");
        }
    }

    WOLFSSL_LEAVE("wolfSSL_mcast_peer_add", ret);
    return ret;
}

/* Determine whether a multicast peer is known and active.
 *
 * @param [in] ssl     SSL/TLS object.
 * @param [in] peerId  Peer id to look up.
 * @return  1 when the peer is in the list with a non-zero sequence number.
 * @return  0 when the peer is not known or has not sent data.
 * @return  BAD_FUNC_ARG when ssl is NULL or peerId is out of range.
 */
int wolfSSL_mcast_peer_known(WOLFSSL* ssl, unsigned short peerId)
{
    int known = 0;
    int i;

    WOLFSSL_ENTER("wolfSSL_mcast_peer_known");

    if (ssl == NULL || peerId > WOLFSSL_MAX_8BIT) {
        return BAD_FUNC_ARG;
    }

    for (i = 0; i < WOLFSSL_DTLS_PEERSEQ_SZ; i++) {
        if (ssl->keys.peerSeq[i].peerId == peerId) {
            if (ssl->keys.peerSeq[i].nextSeq_hi ||
                ssl->keys.peerSeq[i].nextSeq_lo) {

                known = 1;
            }
            break;
        }
    }

    WOLFSSL_LEAVE("wolfSSL_mcast_peer_known", known);
    return known;
}

/* Set the multicast highwater callback and thresholds on the context.
 *
 * @param [in] ctx     SSL/TLS context object.
 * @param [in] maxSeq  Maximum sequence number threshold.
 * @param [in] first   First sequence number threshold.
 * @param [in] second  Second sequence number threshold.
 * @param [in] cb      Highwater callback.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when an argument is NULL or thresholds are invalid.
 */
int wolfSSL_CTX_mcast_set_highwater_cb(WOLFSSL_CTX* ctx, word32 maxSeq,
                                       word32 first, word32 second,
                                       CallbackMcastHighwater cb)
{
    if (ctx == NULL || (second && first > second) ||
        first > maxSeq || second > maxSeq || cb == NULL) {

        return BAD_FUNC_ARG;
    }

    ctx->mcastHwCb = cb;
    ctx->mcastFirstSeq = first;
    ctx->mcastSecondSeq = second;
    ctx->mcastMaxSeq = maxSeq;

    return WOLFSSL_SUCCESS;
}

/* Set the user context passed to the multicast highwater callback.
 *
 * @param [in] ssl  SSL/TLS object.
 * @param [in] ctx  User context for the highwater callback.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl or ctx is NULL.
 */
int wolfSSL_mcast_set_highwater_ctx(WOLFSSL* ssl, void* ctx)
{
    if (ssl == NULL || ctx == NULL)
        return BAD_FUNC_ARG;

    ssl->mcastHwCbCtx = ctx;

    return WOLFSSL_SUCCESS;
}

#endif /* WOLFSSL_DTLS */

#endif /* WOLFSSL_MULTICAST */

#endif /* WOLFSSL_LEANPSK */

#ifndef NO_TLS
#ifdef WOLFSSL_MULTICAST

/* Read application data from a multicast DTLS object.
 *
 * @param [in]  ssl   SSL/TLS object.
 * @param [out] id    Peer id the data was received from. May be NULL.
 * @param [out] data  Buffer to hold the data read.
 * @param [in]  sz    Size of the buffer in bytes.
 * @return  Number of bytes read on success.
 * @return  BAD_FUNC_ARG when ssl is NULL or sz is negative.
 * @return  Negative value on error.
 */
int wolfSSL_mcast_read(WOLFSSL* ssl, word16* id, void* data, int sz)
{
    int ret = 0;

    WOLFSSL_ENTER("wolfSSL_mcast_read");

    if ((ssl == NULL) || (sz < 0))
        return BAD_FUNC_ARG;

    ret = wolfSSL_read_internal(ssl, data, (size_t)sz, FALSE);
    if (ssl->options.dtls && ssl->options.haveMcast && id != NULL)
        *id = ssl->keys.curPeerId;
    return ret;
}

#endif /* WOLFSSL_MULTICAST */
#endif /* !NO_TLS */

#ifdef WOLFSSL_DTLS
/* Get the DTLS MAC secret for the requested side and epoch.
 *
 * @param [in] ssl         SSL/TLS object.
 * @param [in] verify      1 for the verify (read) secret, 0 for the write one.
 * @param [in] epochOrder  Epoch order: PEER_ORDER, PREV_ORDER or CUR_ORDER.
 * @return  MAC secret on success.
 * @return  NULL when ssl is NULL, AEAD-only build, or epoch order is unknown.
 */
const byte* wolfSSL_GetDtlsMacSecret(WOLFSSL* ssl, int verify, int epochOrder)
{
#ifndef WOLFSSL_AEAD_ONLY
    Keys* keys = NULL;

    (void)epochOrder;

    if (ssl == NULL)
        return NULL;

#ifdef HAVE_SECURE_RENEGOTIATION
    switch (epochOrder) {
    case PEER_ORDER:
        if (IsDtlsMsgSCRKeys(ssl))
            keys = &ssl->secure_renegotiation->tmp_keys;
        else
            keys = &ssl->keys;
        break;
    case PREV_ORDER:
        keys = &ssl->keys;
        break;
    case CUR_ORDER:
        if (DtlsUseSCRKeys(ssl))
            keys = &ssl->secure_renegotiation->tmp_keys;
        else
            keys = &ssl->keys;
        break;
    default:
        WOLFSSL_MSG("Unknown epoch order");
        return NULL;
    }
#else
    keys = &ssl->keys;
#endif

    if ( (ssl->options.side == WOLFSSL_CLIENT_END && !verify) ||
         (ssl->options.side == WOLFSSL_SERVER_END &&  verify) )
        return keys->client_write_MAC_secret;
    else
        return keys->server_write_MAC_secret;
#else
    (void)ssl;
    (void)verify;
    (void)epochOrder;

    return NULL;
#endif
}
#endif /* WOLFSSL_DTLS */

/* Get whether the DTLS object is using non-blocking I/O.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  1 when non-blocking I/O is enabled.
 * @return  0 when disabled or not a DTLS object.
 * @return  WOLFSSL_FAILURE when ssl is NULL.
 */
int wolfSSL_dtls_get_using_nonblock(WOLFSSL* ssl)
{
    int useNb = 0;

    if (ssl == NULL)
        return WOLFSSL_FAILURE;

    WOLFSSL_ENTER("wolfSSL_dtls_get_using_nonblock");
    if (ssl->options.dtls) {
#ifdef WOLFSSL_DTLS
        useNb = ssl->options.dtlsUseNonblock;
#endif
    }
    else {
        WOLFSSL_MSG("wolfSSL_dtls_get_using_nonblock() is "
                    "DEPRECATED for non-DTLS use.");
    }
    return useNb;
}

#ifndef WOLFSSL_LEANPSK

/* Set whether the DTLS object uses non-blocking I/O.
 *
 * @param [in] ssl       SSL/TLS object.
 * @param [in] nonblock  1 to use non-blocking I/O, 0 otherwise.
 */
void wolfSSL_dtls_set_using_nonblock(WOLFSSL* ssl, int nonblock)
{
    (void)nonblock;

    WOLFSSL_ENTER("wolfSSL_dtls_set_using_nonblock");

    if (ssl == NULL)
        return;

    if (ssl->options.dtls) {
#ifdef WOLFSSL_DTLS
        ssl->options.dtlsUseNonblock = (nonblock != 0);
#endif
    }
    else {
        WOLFSSL_MSG("wolfSSL_dtls_set_using_nonblock() is "
                    "DEPRECATED for non-DTLS use.");
    }
}

#ifdef WOLFSSL_DTLS

/* Get the current DTLS receive timeout, in seconds.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  Current timeout in seconds, or 0 when ssl is NULL.
 */
int wolfSSL_dtls_get_current_timeout(WOLFSSL* ssl)
{
    int timeout = 0;
    if (ssl)
        timeout = ssl->dtls_timeout;

    WOLFSSL_LEAVE("wolfSSL_dtls_get_current_timeout", timeout);
    return timeout;
}

#ifdef WOLFSSL_DTLS13

/* Determine whether a short receive timeout should be used.
 *
 * Recommended to be at most 1/4 of wolfSSL_dtls_get_current_timeout().
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  1 when a short timeout should be used.
 * @return  0 otherwise, or when ssl is NULL.
 */
int wolfSSL_dtls13_use_quick_timeout(WOLFSSL* ssl)
{
    return ssl != NULL && ssl->dtls13FastTimeout;
}

/* Set whether a DTLS 1.3 connection sends acks immediately on a disruption.
 *
 * Sending more acks may increase traffic but can speed up the handshake.
 *
 * @param [in] ssl    SSL/TLS object.
 * @param [in] value  Non-zero to send more acks, 0 otherwise.
 */
void wolfSSL_dtls13_set_send_more_acks(WOLFSSL* ssl, int value)
{
    if (ssl != NULL)
        ssl->options.dtls13SendMoreAcks = !!value;
}
#endif /* WOLFSSL_DTLS13 */

#ifndef NO_ASN_TIME
/* Check whether a sent flight waits for the peer's reply.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  1 when a flight waits.
 * @return  0 otherwise.
 */
static int DtlsFlightWaits(WOLFSSL* ssl)
{
    if (!IsDtlsNotSctpMode(ssl) || ssl->dtls_timeout <= 0 ||
            ssl->options.isClosed || ssl->options.connReset ||
            ssl->options.sentNotify || ssl->options.closeNotify ||
            ssl->buffers.outputBuffer.length > 0)
        return 0;
#ifdef HAVE_WRITE_DUP
    if (ssl->dupWrite != NULL)
        return 0;
#endif
#ifdef WOLFSSL_HAVE_HS_SUSPEND
    if (IsHsSuspendErr(ssl->error))
        return 0;
#endif
#ifdef WOLFSSL_DTLS13
    if (IsAtLeastTLSv1_3(ssl->version))
        return ssl->dtls13Rtx.rtxRecords != NULL;
#endif
    return ssl->options.handShakeState != HANDSHAKE_DONE &&
        (ssl->dtls_tx_msg_list != NULL || ssl->dtls_tx_msg != NULL);
}

/* Start the retransmission timer for the current flight.
 *
 * @param [in] ssl  SSL/TLS object.
 */
static void DtlsTimerRestart(WOLFSSL* ssl)
{
    ssl->dtls_timer_start = LowResTimer();
    /* Round up a second so a whole-second clock never expires it early. */
    ssl->dtls_timer_len = (word32)ssl->dtls_timeout + 1;
    ssl->dtls_timer_seq = ssl->keys.dtls_handshake_number;
}
#endif /* !NO_ASN_TIME */

/* Get the seconds left until the retransmission timer expires.
 *
 * @param [in]  ssl   SSL/TLS object.
 * @param [out] left  Seconds left, 0 once the timer expired.
 * @return  1 when the timer runs.
 * @return  0 when no timer runs.
 */
static int DtlsTimerLeft(WOLFSSL* ssl, word32* left)
{
#ifndef NO_ASN_TIME
    word32 elapsed;

    if (!DtlsFlightWaits(ssl)) {
        ssl->dtls_timer_len = 0;
        return 0;
    }
    if (ssl->dtls_timer_len == 0 ||
            ssl->dtls_timer_seq != ssl->keys.dtls_handshake_number)
        DtlsTimerRestart(ssl);

    elapsed = LowResTimer() - ssl->dtls_timer_start;
    *left = (elapsed < ssl->dtls_timer_len) ?
        ssl->dtls_timer_len - elapsed : 0;
    return 1;
#else
    (void)ssl;
    (void)left;
    return 0;
#endif
}

/* Get the time left until the DTLS retransmission timer expires.
 *
 * The timer starts on the first call after a flight was sent.
 *
 * @param [in]  ssl       SSL/TLS object.
 * @param [out] timeleft  Time left, zero once the timer expired.
 * @return  1 when the timer runs.
 * @return  0 when no timer runs, or ssl or timeleft is NULL.
 */
int wolfSSL_DTLSv1_get_timeout(WOLFSSL* ssl, WOLFSSL_TIMEVAL* timeleft)
{
    word32 left = 0;

    if (ssl == NULL || timeleft == NULL)
        return 0;

    XMEMSET(timeleft, 0, sizeof(WOLFSSL_TIMEVAL));
    if (!DtlsTimerLeft(ssl, &left))
        return 0;

    timeleft->tv_sec = left;
    return 1;
}

/* Retransmit the last flight when the DTLS retransmission timer expired.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  1 when the timer expired and the flight was retransmitted.
 * @return  0 when no timer runs or it has not expired yet.
 * @return  WOLFSSL_FATAL_ERROR when ssl is NULL or retransmitting failed.
 */
int wolfSSL_DTLSv1_handle_timeout(WOLFSSL* ssl)
{
    word32 left = 0;

    if (ssl == NULL)
        return WOLFSSL_FATAL_ERROR;
    if (!DtlsTimerLeft(ssl, &left) || left > 0)
        return 0;
#ifdef WOLFSSL_DTLS13
    ssl->dtls13FastTimeout = 0;
#endif
    if (wolfSSL_dtls_got_timeout(ssl) != WOLFSSL_SUCCESS) {
#ifndef NO_ASN_TIME
        ssl->dtls_timer_len = 0;
#endif
        return WOLFSSL_FATAL_ERROR;
    }
#ifndef NO_ASN_TIME
    DtlsTimerRestart(ssl);
#endif

    return 1;
}

#ifndef NO_WOLFSSL_STUB
/* Set the initial DTLS timeout duration.
 *
 * Not implemented - stub for OpenSSL compatibility.
 *
 * @param [in] ssl          SSL/TLS object.
 * @param [in] duration_ms  Initial timeout duration in milliseconds.
 */
void wolfSSL_DTLSv1_set_initial_timeout_duration(WOLFSSL* ssl,
    word32 duration_ms)
{
    WOLFSSL_STUB("SSL_DTLSv1_set_initial_timeout_duration");
    (void)ssl;
    (void)duration_ms;
}
#endif

/* Set the initial DTLS receive timeout, in seconds, on the object.
 *
 * @param [in] ssl      SSL/TLS object.
 * @param [in] timeout  Initial timeout in seconds.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl is NULL, timeout is negative or greater than
 *          the maximum timeout.
 */
int wolfSSL_dtls_set_timeout_init(WOLFSSL* ssl, int timeout)
{
    if (ssl == NULL || timeout < 0)
        return BAD_FUNC_ARG;

    if (timeout > ssl->dtls_timeout_max) {
        WOLFSSL_MSG("Can't set dtls timeout init greater than dtls timeout "
                    "max");
        return BAD_FUNC_ARG;
    }

    ssl->dtls_timeout_init = timeout;
    ssl->dtls_timeout = timeout;

    return WOLFSSL_SUCCESS;
}

/* Set the maximum DTLS receive timeout, in seconds, on the object.
 *
 * @param [in] ssl      SSL/TLS object.
 * @param [in] timeout  Maximum timeout in seconds.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl is NULL, timeout is negative or less than
 *          the initial timeout.
 */
int wolfSSL_dtls_set_timeout_max(WOLFSSL* ssl, int timeout)
{
    if (ssl == NULL || timeout < 0)
        return BAD_FUNC_ARG;

    if (timeout < ssl->dtls_timeout_init) {
        WOLFSSL_MSG("Can't set dtls timeout max less than dtls timeout init");
        return BAD_FUNC_ARG;
    }

    ssl->dtls_timeout_max = timeout;

    return WOLFSSL_SUCCESS;
}

/* Process a DTLS timeout, retransmitting messages as needed.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FATAL_ERROR when ssl is NULL, not DTLS, or on error.
 */
int wolfSSL_dtls_got_timeout(WOLFSSL* ssl)
{
    int result = WOLFSSL_SUCCESS;
    WOLFSSL_ENTER("wolfSSL_dtls_got_timeout");

    if (ssl == NULL || !ssl->options.dtls)
        return WOLFSSL_FATAL_ERROR;

#ifdef WOLFSSL_DTLS13
    if (IsAtLeastTLSv1_3(ssl->version)) {
        result = Dtls13RtxTimeout(ssl);
        if (result < 0) {
            if (result == WC_NO_ERR_TRACE(WANT_WRITE))
                ssl->dtls13SendingAckOrRtx = 1;
            ssl->error = result;
            WOLFSSL_ERROR(result);
            return WOLFSSL_FATAL_ERROR;
        }

        return WOLFSSL_SUCCESS;
    }
#endif /* WOLFSSL_DTLS13 */

    /* Do we have any 1.2 messages stored? */
    if (ssl->dtls_tx_msg_list != NULL || ssl->dtls_tx_msg != NULL) {
        if (DtlsMsgPoolTimeout(ssl) < 0){
            ssl->error = SOCKET_ERROR_E;
            WOLFSSL_ERROR(ssl->error);
            result = WOLFSSL_FATAL_ERROR;
        }
        else if ((result = DtlsMsgPoolSend(ssl, 0)) < 0)  {
            ssl->error = result;
            WOLFSSL_ERROR(result);
            result = WOLFSSL_FATAL_ERROR;
        }
        else {
            /* Reset return value to success */
            result = WOLFSSL_SUCCESS;
        }
    }

    WOLFSSL_LEAVE("wolfSSL_dtls_got_timeout", result);
    return result;
}

/* Retransmit all stored DTLS handshake messages.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FATAL_ERROR when ssl is NULL or on error.
 */
int wolfSSL_dtls_retransmit(WOLFSSL* ssl)
{
    WOLFSSL_ENTER("wolfSSL_dtls_retransmit");

    if (ssl == NULL)
        return WOLFSSL_FATAL_ERROR;

    if (!ssl->options.handShakeDone) {
        int result;
#ifdef WOLFSSL_DTLS13
        if (IsAtLeastTLSv1_3(ssl->version))
            result = wolfssl_local_Dtls13DoScheduledWork(ssl);
        else
#endif
            result = DtlsMsgPoolSend(ssl, 0);
        if (result < 0) {
            ssl->error = result;
            WOLFSSL_ERROR(result);
            return WOLFSSL_FATAL_ERROR;
        }
    }

    return WOLFSSL_SUCCESS;
}

#ifdef WOLFSSL_DTLS13
/* Is this object the kind the scheduled-work API operates on?
 *
 * A write-dup pair parks the read side's scheduled work in the shared WriteDup
 * struct, and only wolfSSL_write() reconciles it back onto the write side.
 * Such applications already have a working drain and are deliberately out of
 * scope here, on either side of the pair.
 */
static int Dtls13ScheduledWorkObject(WOLFSSL* ssl)
{
    if (!ssl->options.dtls || !IsAtLeastTLSv1_3(ssl->version))
        return 0;
#ifdef HAVE_WRITE_DUP
    if (ssl->dupWrite != NULL)
        return 0;
#endif

    return 1;
}

/* Is there any point running the scheduled work now?
 *
 * While the handshake runs, wolfSSL_connect()/wolfSSL_accept() and
 * wolfSSL_dtls_retransmit() already drive it. Kept separate from the object
 * check above so the pump can tell a caller error, which it reports, from
 * simply having nothing to do yet, which it does not.
 */
static int Dtls13ScheduledWorkReady(WOLFSSL* ssl)
{
    return Dtls13ScheduledWorkObject(ssl) && ssl->options.handShakeDone;
}

/* Can a key update be sent right now?
 *
 * DTLS must not have two in flight, so not while one of ours is still
 * unacknowledged. This governs both an update we scheduled ourselves and
 * answering one the peer asked for, because Tls13UpdateKeys() silently drops
 * the former in that state. Both entry points ask this same question: the
 * predicate must not report work the pump then declines or discards, or a
 * drain loop over the pair never terminates and the caller is misled about
 * what was done.
 */
static int Dtls13CanSendKeyUpdate(WOLFSSL* ssl)
{
    return !ssl->dtls13WaitKeyUpdateAck;
}

/* Check whether the object has DTLS 1.3 work waiting to be sent.
 *
 * Only meaningful with WOLFSSL_RW_THREADED, where the read path does not
 * transmit. The answer is advisory: it can change as soon as it is returned,
 * and wolfSSL_dtls13_do_scheduled_work() is safe to call regardless.
 *
 * Reports only work that wolfSSL_dtls13_do_scheduled_work() can carry out, so
 * that a drain loop over the pair terminates.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  1 when there is work to send, or when it could not be determined.
 * @return  0 when there is nothing to do, or ssl is not supported here.
 */
int wolfSSL_dtls13_pending_work(WOLFSSL* ssl)
{
    int pending = 0;

    WOLFSSL_ENTER("wolfSSL_dtls13_pending_work");

    if (ssl == NULL || !Dtls13ScheduledWorkReady(ssl))
        return 0;

    /* A record this API built but could only write in part. The pump retries
     * it, so a drain loop has to be told the retry is still owed. */
    if (ssl->buffers.outputBuffer.length > 0 && ssl->dtls13SendingAckOrRtx)
        pending = 1;

    /* dtls13WaitKeyUpdateAck deliberately does not count as work: it says we
     * are waiting on the peer, not that we have anything to send. */
    if (!pending && (ssl->dtls13DoKeyUpdate || ssl->options.sendKeyUpdate) &&
            !IsWriteClosed(ssl) && Dtls13CanSendKeyUpdate(ssl)) {
        pending = 1;
    }

    if (!pending) {
    #ifdef WOLFSSL_RW_THREADED
        if (wc_LockMutex(&ssl->dtls13Rtx.mutex) != 0) {
            /* Report work rather than nothing, so a drain loop calls the pump
             * and surfaces the error instead of stopping silently. */
            return 1;
        }
    #endif
        pending = ssl->dtls13Rtx.sendAcks || ssl->dtls13Rtx.retransmit;
    #ifdef WOLFSSL_RW_THREADED
        (void)wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
    #endif
    }

    WOLFSSL_LEAVE("wolfSSL_dtls13_pending_work", pending);

    return pending;
}

/* Send any DTLS 1.3 work that was scheduled while reading.
 *
 * Covers pending ACKs, retransmissions and key updates, including the
 * KeyUpdate response a peer asked for. With WOLFSSL_RW_THREADED the read path
 * never transmits, because doing so would race the write thread over the
 * output buffer and the sending key schedule, so this work is only performed
 * from the write side. An application that reads without writing has to call
 * this or those messages are never sent, and the peer keeps retransmitting
 * what it is waiting to have acknowledged.
 *
 * Call it from the same thread used for writing. Calling it concurrently with
 * a write on another thread has the same effect as two concurrent writes.
 *
 * Not for write-dup applications: those park the read side's work in the
 * shared WriteDup struct, which only wolfSSL_write() reconciles, so they
 * already have a drain and get WOLFSSL_FATAL_ERROR here rather than a call
 * that quietly does nothing.
 *
 * Note that a key update started from our own side still needs the peer's ACK
 * to be processed before it completes, and that processing rotates the sending
 * keys, so it cannot run here.
 *
 * A send that only wrote part of a record reports WANT_WRITE through
 * wolfSSL_get_error(). The record is held and the next call sends the rest,
 * so that is a retry rather than a reason to stop draining.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  WOLFSSL_SUCCESS on success, including when there was nothing to do.
 * @return  WOLFSSL_FATAL_ERROR when ssl is NULL, unsupported, or on error.
 */
int wolfSSL_dtls13_do_scheduled_work(WOLFSSL* ssl)
{
    int ret;

    WOLFSSL_ENTER("wolfSSL_dtls13_do_scheduled_work");

    if (ssl == NULL)
        return WOLFSSL_FATAL_ERROR;

    /* Rejecting the object is a usage error, not something that happened to
     * the connection, so leave ssl->error alone. It is sticky: SendData()
     * only clears it for WANT_WRITE, WC_PENDING_E and the DTLS MAC/decrypt
     * cases, and wolfSSL_write() skips the write-dup drain entirely while it
     * is set, so recording one here would disable the very drain a write-dup
     * application relies on. */
#ifdef HAVE_WRITE_DUP
    if (ssl->dupWrite != NULL) {
        WOLFSSL_MSG("Write dup objects drain through wolfSSL_write");
        WOLFSSL_LEAVE("wolfSSL_dtls13_do_scheduled_work", WOLFSSL_FATAL_ERROR);
        return WOLFSSL_FATAL_ERROR;
    }
#endif

    if (!Dtls13ScheduledWorkObject(ssl)) {
        WOLFSSL_MSG("Not a DTLS 1.3 object this API handles");
        WOLFSSL_LEAVE("wolfSSL_dtls13_do_scheduled_work", WOLFSSL_FATAL_ERROR);
        return WOLFSSL_FATAL_ERROR;
    }

    if (!Dtls13ScheduledWorkReady(ssl))
        return WOLFSSL_SUCCESS;

    /* An earlier call may have left a record only partly written. Retry it
     * first: the request that produced it has already been consumed, so
     * nothing else would send it, and every other caller of
     * wolfssl_local_Dtls13DoScheduledWork() pairs it with this same flush. Only
     * a record this API built is retried here, which is what
     * dtls13SendingAckOrRtx marks, so a partly written application record is
     * left to the wolfSSL_write() the caller has to repeat anyway. */
    if (ssl->buffers.outputBuffer.length > 0 && ssl->dtls13SendingAckOrRtx) {
        ret = SendBuffered(ssl);
        if (ret != 0) {
            ssl->error = ret;
            WOLFSSL_ERROR(ret);
            return WOLFSSL_FATAL_ERROR;
        }
        ssl->dtls13SendingAckOrRtx = 0;
    }

    ret = wolfssl_local_Dtls13DoScheduledWork(ssl);
    if (ret < 0) {
        ssl->error = ret;
        WOLFSSL_ERROR(ret);
        return WOLFSSL_FATAL_ERROR;
    }

    if (IsWriteClosed(ssl))
        ssl->options.sendKeyUpdate = 0;

    /* Answer a KeyUpdate the peer requested. The read path defers this the
     * same way, and SendData() is otherwise the only thing that clears it.
     * Skip it while one of ours is still unacknowledged: DTLS must not have
     * two KeyUpdates in flight, and wolfssl_local_Dtls13DoScheduledWork() above
     * may have just started one. */
    if (ssl->options.sendKeyUpdate && Dtls13CanSendKeyUpdate(ssl)) {
        /* Drop the request before sending, as SendData() does. DTLS commits
         * the record to the retransmit queue and consumes the handshake
         * number on WANT_WRITE as well, and sets dtls13WaitKeyUpdateAck
         * unconditionally, so the update is under way from that point on.
         * Leaving the request set would send a second one once the peer
         * acknowledges the first. */
        ssl->options.sendKeyUpdate = 0;
        /* Mark the record as ours so a short write is retried by the flush
         * above rather than waiting for a retransmission timer. */
        ssl->dtls13SendingAckOrRtx = 1;
        ret = SendTls13KeyUpdate(ssl);
        if (ret != 0) {
            /* Keep the mark only while there is something left to send, so a
             * failure that wrote nothing does not leave it standing. */
            ssl->dtls13SendingAckOrRtx =
                (ssl->buffers.outputBuffer.length > 0);
            ssl->error = ret;
            WOLFSSL_ERROR(ret);
            return WOLFSSL_FATAL_ERROR;
        }
        ssl->dtls13SendingAckOrRtx = 0;
    }

    WOLFSSL_LEAVE("wolfSSL_dtls13_do_scheduled_work", WOLFSSL_SUCCESS);

    return WOLFSSL_SUCCESS;
}
#endif /* WOLFSSL_DTLS13 */

#endif /* DTLS */
#endif /* LEANPSK */

#if (defined(WOLFSSL_DTLS) || defined(WOLFSSL_SEND_HRR_COOKIE)) && \
    !defined(NO_WOLFSSL_SERVER)

/* Securely erase and free a cookie secret.
 *
 * @param [in]      ssl     SSL/TLS object.
 * @param [in, out] secret  Cookie secret buffer, left empty.
 */
void FreeCookieSecret(WOLFSSL* ssl, buffer* secret)
{
    if (secret->buffer != NULL) {
        ForceZero(secret->buffer, secret->length);
#ifdef WOLFSSL_CHECK_MEM_ZERO
        /* Drop the entry InstallCookieSecret() added */
        wc_MemZero_Check(secret->buffer, secret->length);
#endif
        XFREE(secret->buffer, ssl->heap, DYNAMIC_TYPE_COOKIE_PWD);
        secret->buffer = NULL;
        secret->length = 0;
    }
}

/* Build a cookie secret in a buffer the SSL object does not own yet.
 *
 * @param [in]  ssl       SSL/TLS object.
 * @param [out] out       New secret. Left empty on failure.
 * @param [in]  secret    Secret data to copy.
 * @param [in]  secretSz  Length of the secret in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when secret is NULL or secretSz is 0.
 * @return  MEMORY_ERROR on allocation failure.
 */
static int NewCookieSecret(WOLFSSL* ssl, buffer* out, const byte* secret,
                           word32 secretSz)
{
    out->buffer = NULL;
    out->length = 0;

    if (secret == NULL || secretSz == 0) {
        WOLFSSL_MSG("Cookie secret must not be empty");
        return BAD_FUNC_ARG;
    }

    out->buffer = (byte*)XMALLOC(secretSz, ssl->heap, DYNAMIC_TYPE_COOKIE_PWD);
    if (out->buffer == NULL) {
        WOLFSSL_MSG("couldn't allocate new cookie secret");
        return MEMORY_ERROR;
    }
    out->length = secretSz;
    XMEMCPY(out->buffer, secret, secretSz);
    return 0;
}

/* Install a secret built by NewCookieSecret(), freeing the one it replaces.
 * Cannot fail.
 *
 * @param [in]      ssl   SSL/TLS object.
 * @param [in, out] dst   Secret in the SSL object to replace.
 * @param [in, out] src   New secret. Left empty.
 * @param [in]      name  Name of dst, for the memory-zero check.
 */
static void InstallCookieSecret(WOLFSSL* ssl, buffer* dst, buffer* src,
                                const char* name)
{
    FreeCookieSecret(ssl, dst);
    dst->buffer = src->buffer;
    dst->length = src->length;
    src->buffer = NULL;
    src->length = 0;
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add(name, dst->buffer, dst->length);
#else
    (void)name;
#endif
}

/* Atomically replace one cookie secret.
 *
 * The replacement is built in its own allocation and only swapped in once it
 * holds the new secret, so a failure leaves the secret the object already had
 * in place rather than none at all.
 *
 * @param [in]      ssl       SSL/TLS object.
 * @param [in, out] dst       Secret in the SSL object to replace.
 * @param [in]      secret    Secret data to copy. Never NULL.
 * @param [in]      secretSz  Length of the secret in bytes. Never 0.
 * @param [in]      name      Name of dst, for the memory-zero check.
 * @return  0 on success.
 * @return  MEMORY_ERROR on allocation failure. The object is left as it was
 *          found.
 */
int SetCookieSecret(WOLFSSL* ssl, buffer* dst, const byte* secret,
                    word32 secretSz, const char* name)
{
    buffer newSecret;
    int    ret;

    ret = NewCookieSecret(ssl, &newSecret, secret, secretSz);
    if (ret != 0)
        return ret;

    /* Swap: the old secret is only dropped once the new one is ready. */
    InstallCookieSecret(ssl, dst, &newSecret, name);
    return 0;
}

#endif /* (WOLFSSL_DTLS || WOLFSSL_SEND_HRR_COOKIE) && !NO_WOLFSSL_SERVER */

#if (defined(WOLFSSL_DTLS) || defined(WOLFSSL_SEND_HRR_COOKIE)) && \
    !defined(NO_WOLFSSL_SERVER)

/* A context's cookie secret is a leaf lock: hold it only for memcpy and field
 * updates, never with another lock held. Readers share it. */
static int CookieSecretLockRd(CookieSecretCtx* cs)
{
#ifndef SINGLE_THREADED
    if (cs->lock != NULL && wc_LockRwLock_Rd(cs->lock) != 0)
        return BAD_MUTEX_E;
#else
    (void)cs;
#endif
    return 0;
}

static int CookieSecretLockWr(CookieSecretCtx* cs)
{
#ifndef SINGLE_THREADED
    if (cs->lock != NULL && wc_LockRwLock_Wr(cs->lock) != 0)
        return BAD_MUTEX_E;
#else
    (void)cs;
#endif
    return 0;
}

static void CookieSecretUnlock(CookieSecretCtx* cs)
{
#ifndef SINGLE_THREADED
    if (cs->lock != NULL)
        wc_UnLockRwLock(cs->lock);
#else
    (void)cs;
#endif
}

/* Prepare the cookie secret of a new server context. It starts empty. */
int CookieSecretCtxInit(WOLFSSL_CTX* ctx)
{
#ifndef SINGLE_THREADED
    if (wc_InitRwLock(&ctx->cookieSecretLock) != 0) {
        WOLFSSL_MSG("Bad rwlock init");
        WOLFSSL_ERROR_VERBOSE(BAD_MUTEX_E);
        return BAD_MUTEX_E;
    }
    ctx->cookieSecret.lock = &ctx->cookieSecretLock;
#endif
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("ctx cookie hvr keys", ctx->cookieSecret.hvrKey,
        sizeof(ctx->cookieSecret.hvrKey));
    wc_MemZero_Add("ctx cookie hrr keys", ctx->cookieSecret.hrrKey,
        sizeof(ctx->cookieSecret.hrrKey));
#endif
    (void)ctx;
    return 0;
}

/* Erase the cookie secret of a context no object uses any more */
void CookieSecretCtxFree(WOLFSSL_CTX* ctx)
{
    ForceZero(ctx->cookieSecret.hvrKey, sizeof(ctx->cookieSecret.hvrKey));
    ForceZero(ctx->cookieSecret.hrrKey, sizeof(ctx->cookieSecret.hrrKey));
    ctx->cookieSecret.keySz[0] = 0;
    ctx->cookieSecret.keySz[1] = 0;
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(ctx->cookieSecret.hvrKey,
        sizeof(ctx->cookieSecret.hvrKey));
    wc_MemZero_Check(ctx->cookieSecret.hrrKey,
        sizeof(ctx->cookieSecret.hrrKey));
#endif
#ifndef SINGLE_THREADED
    if (ctx->cookieSecret.lock != NULL) {
        wc_FreeRwLock(ctx->cookieSecret.lock);
        ctx->cookieSecret.lock = NULL;
    }
#endif
}

/* The secrets a cookie of type uses. An own primary rules the context out for
 * the type; an own secondary wins over the context's. Both of the context's
 * are read under one lock. COOKIE_ERROR: no primary anywhere. */
int wolfssl_local_CookieSecretGet(const WOLFSSL* ssl, int type,
    CookieSecrets* cs)
{
    const buffer* own = NULL;
    const buffer* ownSec = NULL;
    CookieSecretCtx* ctxCs;

    XMEMSET(cs, 0, sizeof(*cs));
#ifdef WOLFSSL_SEND_HRR_COOKIE
    if (type == CTX_COOKIE_HRR) {
        own = &ssl->buffers.tls13CookieSecret;
        ownSec = &ssl->buffers.tls13CookieSecretSecondary;
    }
#endif
#ifdef WOLFSSL_DTLS
    if (type == CTX_COOKIE_DTLS12) {
        own = &ssl->buffers.dtlsCookieSecret;
        ownSec = &ssl->buffers.dtlsCookieSecretSecondary;
    }
#endif
    if (own == NULL)
        return BAD_FUNC_ARG;
    if (ownSec->buffer != NULL) {
        cs->sec = ownSec->buffer;
        cs->secSz = ownSec->length;
    }
    if (own->buffer != NULL) {
        cs->pri = own->buffer;
        cs->priSz = own->length;
        return 0;
    }
    if (ssl->ctx == NULL)
        return COOKIE_ERROR;
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("cookie secret keys", cs->key, sizeof(cs->key));
#endif
    ctxCs = &ssl->ctx->cookieSecret;
    if (CookieSecretLockRd(ctxCs) != 0) {
        wolfssl_local_CookieSecretsClear(cs);
        return BAD_MUTEX_E;
    }
    if (ctxCs->keySz[0] != 0) {
        const byte* pri = (type == CTX_COOKIE_HRR) ? ctxCs->hrrKey[0] :
                                                     ctxCs->hvrKey[0];
        const byte* sec = (type == CTX_COOKIE_HRR) ? ctxCs->hrrKey[1] :
                                                     ctxCs->hvrKey[1];

        XMEMCPY(cs->key[0], pri, CTX_COOKIE_KEY_SZ);
        cs->pri = cs->key[0];
        cs->priSz = ctxCs->keySz[0];
        if (cs->sec == NULL && ctxCs->keySz[1] != 0) {
            XMEMCPY(cs->key[1], sec, CTX_COOKIE_KEY_SZ);
            cs->sec = cs->key[1];
            cs->secSz = ctxCs->keySz[1];
        }
    }
    CookieSecretUnlock(ctxCs);
    if (cs->pri == NULL) {
        WOLFSSL_MSG("No cookie secret on the object or its context");
        wolfssl_local_CookieSecretsClear(cs);
        return COOKIE_ERROR;
    }
    return 0;
}

/* Erase the copies of the context's keys */
void wolfssl_local_CookieSecretsClear(CookieSecrets* cs)
{
    ForceZero(cs->key, sizeof(cs->key));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(cs->key, sizeof(cs->key));
#endif
}

#define CTX_COOKIE_SET       0
#define CTX_COOKIE_SECONDARY 1
#define CTX_COOKIE_ROTATE    2
#define CTX_COOKIE_DEFAULT   3 /* a random primary, only if there is none */

/* Generate a random cookie secret of sz bytes with a temporary RNG */
static int CtxCookieSecretGenerate(WOLFSSL_CTX* ctx, byte* out, word32 sz)
{
    int ret;
    WC_DECLARE_VAR(rng, WC_RNG, 1, ctx->heap);

    WC_ALLOC_VAR_EX(rng, WC_RNG, 1, ctx->heap, DYNAMIC_TYPE_RNG,
        return MEMORY_E);
    /* Unused when the RNG is on the stack and FIPS takes no heap */
    (void)ctx;
#ifdef HAVE_FIPS
    ret = wc_InitRng(rng);
#else
    ret = wc_InitRng_ex(rng, ctx->heap, ctx->devId);
#endif
    if (ret == 0) {
        ret = wc_RNG_GenerateBlock(rng, out, sz);
        wc_FreeRng(rng);
    }
    WC_FREE_VAR_EX(rng, ctx->heap, DYNAMIC_TYPE_RNG);
    return ret;
}

static const char ctxCookieLabelDtls12[] =
    "wolfSSL DTLS HelloVerifyRequest cookie";
static const char ctxCookieLabelHrr[] =
    "wolfSSL HelloRetryRequest cookie";

/* Wait out a hardware HMAC, as HKDF does. A crypto callback pending is
 * returned: the context is unchanged and the call can be made again. */
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_HMAC) && \
    (defined(HAVE_INTEL_QA) || defined(HAVE_CAVIUM))
    #define CTX_COOKIE_HMAC_WAIT(ret, hmac)                                    \
        (ret) = wc_AsyncWait((ret), &(hmac)->asyncDev, WC_ASYNC_FLAG_NONE)
#else
    #define CTX_COOKIE_HMAC_WAIT(ret, hmac) WC_DO_NOTHING
#endif

/* Make the key of each cookie type: an HMAC of a label per type under the
 * secret, so a cookie of one type cannot pass as the other. */
static int CtxCookieKeysMake(WOLFSSL_CTX* ctx, const byte* secret,
                             word32 secretSz, byte* hvrKey, byte* hrrKey)
{
    int ret = 0;
    int i;
    WC_DECLARE_VAR(hmac, Hmac, 1, ctx->heap);

    WC_ALLOC_VAR_EX(hmac, Hmac, 1, ctx->heap, DYNAMIC_TYPE_HMAC,
        return MEMORY_E);
    for (i = 0; i < 2 && ret == 0; i++) {
        const char* label = (i == CTX_COOKIE_HRR) ? ctxCookieLabelHrr :
                                                    ctxCookieLabelDtls12;
        byte* key = (i == CTX_COOKIE_HRR) ? hrrKey : hvrKey;

        ret = wc_HmacInit(hmac, ctx->heap, ctx->devId);
        if (ret == 0) {
            ret = wc_HmacSetKey(hmac, CTX_COOKIE_KEY_TYPE, secret, secretSz);
            CTX_COOKIE_HMAC_WAIT(ret, hmac);
            if (ret == 0) {
                ret = wc_HmacUpdate(hmac, (const byte*)label,
                                    (word32)XSTRLEN(label));
                CTX_COOKIE_HMAC_WAIT(ret, hmac);
            }
            if (ret == 0) {
                ret = wc_HmacFinal(hmac, key);
                CTX_COOKIE_HMAC_WAIT(ret, hmac);
            }
            wc_HmacFree(hmac);
        }
    }
    WC_FREE_VAR_EX(hmac, ctx->heap, DYNAMIC_TYPE_HMAC);
    return ret;
}

/* Change the cookie secret of a server context: CTX_COOKIE_SET, _SECONDARY,
 * _ROTATE or _DEFAULT. NULL generates a secret, or clears the secondary. */
static int CtxCookieSecretUpdate(WOLFSSL_CTX* ctx, int op,
                                 const byte* secret, word32 secretSz)
{
    int ret = 0;
    int slot = (op == CTX_COOKIE_SECONDARY) ? 1 : 0;
    CookieSecretCtx* cs;
    const byte* src = secret;
    byte buf[CTX_COOKIE_KEY_SZ];
    byte hvr[CTX_COOKIE_KEY_SZ];
    byte hrr[CTX_COOKIE_KEY_SZ];

    if (ctx == NULL)
        return BAD_FUNC_ARG;
    if (ctx->method->side == WOLFSSL_CLIENT_END)
        return SIDE_ERROR;
    if (op == CTX_COOKIE_SECONDARY && (secret == NULL || secretSz == 0)) {
        secretSz = 0;
    }
    else if (secret == NULL) {
        /* A random secret as long as the keys made from it */
        secretSz = (word32)sizeof(buf);
    }
    else if (secretSz == 0) {
        WOLFSSL_MSG("Cookie secret without a size");
        return BAD_FUNC_ARG;
    }

    XMEMSET(hvr, 0, sizeof(hvr));
    XMEMSET(hrr, 0, sizeof(hrr));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(buf, 0, sizeof(buf));
    wc_MemZero_Add("ctx cookie secret new", buf, sizeof(buf));
    wc_MemZero_Add("ctx cookie hvr key new", hvr, sizeof(hvr));
    wc_MemZero_Add("ctx cookie hrr key new", hrr, sizeof(hrr));
#endif
    if (secret == NULL && secretSz != 0) {
        ret = CtxCookieSecretGenerate(ctx, buf, secretSz);
        src = buf;
    }
    if (ret == 0 && secretSz != 0)
        ret = CtxCookieKeysMake(ctx, src, secretSz, hvr, hrr);

    cs = &ctx->cookieSecret;
    if (ret == 0 && CookieSecretLockWr(cs) != 0)
        ret = BAD_MUTEX_E;
    if (ret == 0) {
        /* Of racing defaults, the first one installed stays */
        if (op != CTX_COOKIE_DEFAULT || cs->keySz[0] == 0) {
            if (op == CTX_COOKIE_ROTATE) {
                XMEMCPY(cs->hvrKey[1], cs->hvrKey[0], CTX_COOKIE_KEY_SZ);
                XMEMCPY(cs->hrrKey[1], cs->hrrKey[0], CTX_COOKIE_KEY_SZ);
                cs->keySz[1] = cs->keySz[0];
            }
            XMEMCPY(cs->hvrKey[slot], hvr, CTX_COOKIE_KEY_SZ);
            XMEMCPY(cs->hrrKey[slot], hrr, CTX_COOKIE_KEY_SZ);
            cs->keySz[slot] = (secretSz != 0) ? CTX_COOKIE_KEY_SZ : 0;
        }
        CookieSecretUnlock(cs);
        ret = WOLFSSL_SUCCESS;
    }

    ForceZero(buf, sizeof(buf));
    ForceZero(hvr, sizeof(hvr));
    ForceZero(hrr, sizeof(hrr));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(buf, sizeof(buf));
    wc_MemZero_Check(hvr, sizeof(hvr));
    wc_MemZero_Check(hrr, sizeof(hrr));
#endif
    return ret;
}

/* Give a context without a cookie secret a random one, so its servers' cookies
 * verify at each other. Returns 0 when it has one. */
int CookieSecretCtxDefault(WOLFSSL_CTX* ctx)
{
    CookieSecretCtx* cs;
    word32 sz;
    int ret;

    if (ctx == NULL)
        return BAD_FUNC_ARG;
    cs = &ctx->cookieSecret;
    if (CookieSecretLockRd(cs) != 0)
        return BAD_MUTEX_E;
    sz = cs->keySz[0];
    CookieSecretUnlock(cs);
    if (sz != 0)
        return 0;
    ret = CtxCookieSecretUpdate(ctx, CTX_COOKIE_DEFAULT, NULL, 0);
    return (ret == WOLFSSL_SUCCESS) ? 0 : ret;
}

int wolfSSL_CTX_set_cookie_secret(WOLFSSL_CTX* ctx,
    const unsigned char* secret, unsigned int secretSz)
{
    WOLFSSL_ENTER("wolfSSL_CTX_set_cookie_secret");
    return CtxCookieSecretUpdate(ctx, CTX_COOKIE_SET, secret, secretSz);
}

int wolfSSL_CTX_set_cookie_secret_secondary(WOLFSSL_CTX* ctx,
    const unsigned char* secret, unsigned int secretSz)
{
    WOLFSSL_ENTER("wolfSSL_CTX_set_cookie_secret_secondary");
    return CtxCookieSecretUpdate(ctx, CTX_COOKIE_SECONDARY, secret, secretSz);
}

int wolfSSL_CTX_rotate_cookie_secret(WOLFSSL_CTX* ctx,
    const unsigned char* secret, unsigned int secretSz)
{
    WOLFSSL_ENTER("wolfSSL_CTX_rotate_cookie_secret");
    return CtxCookieSecretUpdate(ctx, CTX_COOKIE_ROTATE, secret, secretSz);
}

#endif /* (WOLFSSL_DTLS || WOLFSSL_SEND_HRR_COOKIE) && !NO_WOLFSSL_SERVER */

#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_SERVER)

/* Set the DTLS cookie secret used to generate HelloVerifyRequest cookies.
 *
 * A secret given here wins over the context's. NULL drops the object's own
 * and uses the context's secret, made now if the context has none. This is
 * not an SSL function.
 *
 * @param [in] ssl       SSL/TLS object.
 * @param [in] secret    Cookie secret data, or NULL to use the context's.
 * @param [in] secretSz  Length of secret in bytes. Not used with NULL.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when ssl is NULL or secret is set with size 0.
 * @return  BAD_MUTEX_E when the context cannot be locked.
 * @return  MEMORY_ERROR on allocation failure. The secret in use is unchanged.
 * @return  A negative error code when the context's secret cannot be made.
 */
int wolfSSL_DTLS_SetCookieSecret(WOLFSSL* ssl,
                                 const byte* secret, word32 secretSz)
{
    int ret;

    WOLFSSL_ENTER("wolfSSL_DTLS_SetCookieSecret");

    if (ssl == NULL) {
        WOLFSSL_MSG("need a SSL object");
        return BAD_FUNC_ARG;
    }

    if (secret == NULL) {
        ret = CookieSecretCtxDefault(ssl->ctx);
        if (ret == 0)
            FreeCookieSecret(ssl, &ssl->buffers.dtlsCookieSecret);
        WOLFSSL_LEAVE("wolfSSL_DTLS_SetCookieSecret", ret);
        return ret;
    }

    if (secretSz == 0) {
        WOLFSSL_MSG("can't have a new secret without a size");
        return BAD_FUNC_ARG;
    }

    ret = SetCookieSecret(ssl, &ssl->buffers.dtlsCookieSecret, secret, secretSz,
                          "wolfSSL_DTLS_SetCookieSecret secret");

    WOLFSSL_LEAVE("wolfSSL_DTLS_SetCookieSecret", ret);
    return ret;
}

struct chGoodDisableReadCbCtx {
    ClientHelloGoodCb userCb;
    void*             userCtx;
};

/* ClientHello good callback that stops reading.
 *
 * Wraps the user's callback so that reading is disabled once a ClientHello
 * with a valid cookie has been received. Used by wolfDTLS_accept_stateless().
 *
 * @param [in] ssl  SSL/TLS object.
 * @param [in] ctx  Context with user callback and its context.
 * @return  0 on success or when no user callback set.
 * @return  Value returned by the user callback when negative.
 */
static int chGoodDisableReadCB(WOLFSSL* ssl, void* ctx)
{
    struct chGoodDisableReadCbCtx* cb = (struct chGoodDisableReadCbCtx*)ctx;
    int ret = 0;
    if (cb->userCb != NULL)
        ret = cb->userCb(ssl, cb->userCtx);
    if (ret >= 0)
        wolfSSL_SSLDisableRead(ssl);
    return ret;
}

/**
 * Statelessly listen for a connection
 * @param ssl The ssl object to use for listening to connections
 * @return WOLFSSL_SUCCESS - ClientHello containing a valid cookie was received
 *                           The connection can be continued with wolfSSL_accept
 *         WOLFSSL_FAILURE - The I/O layer returned WANT_READ. This is either
 *                           because there is no data to read and we are using
 *                           non-blocking sockets or we sent a cookie request
 *                           and we are waiting for a reply. The user should
 *                           call wolfDTLS_accept_stateless again after data
 *                           becomes available in the I/O layer.
 *         WOLFSSL_FATAL_ERROR - A fatal error occurred. The ssl object should
 *                           be free'd and allocated again to continue.
 */
int wolfDTLS_accept_stateless(WOLFSSL* ssl)
{
    byte disableRead;
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);
    struct chGoodDisableReadCbCtx cb;

    WOLFSSL_ENTER("wolfDTLS_SetChGoodCb");

    if (ssl == NULL)
        return WOLFSSL_FATAL_ERROR;

    /* A general-purpose object is promoted by the wolfSSL_accept() below, as
     * it has always been; only a client is rejected here. That is what
     * wolfSSL_accept() itself does with one, so the outcome is unchanged. */
    if (ssl->options.side == WOLFSSL_CLIENT_END) {
        WOLFSSL_MSG("wolfDTLS_accept_stateless cannot be used on a client");
        ssl->error = SIDE_ERROR;
        WOLFSSL_ERROR(ssl->error);
        return WOLFSSL_FATAL_ERROR;
    }

    if (ssl->options.dtls && !ssl->options.sendCookie) {
        WOLFSSL_MSG("wolfDTLS_accept_stateless requires cookies enabled; "
                    "use wolfSSL_accept");
        ssl->error = BAD_STATE_E;
        WOLFSSL_ERROR(ssl->error);
        return WOLFSSL_FATAL_ERROR;
    }

    /* Save this to restore it later */
    disableRead = (byte)ssl->options.disableRead;
    cb.userCb = ssl->chGoodCb;
    cb.userCtx = ssl->chGoodCtx;

    /* Register our own callback so that we can disable reading */
    if (wolfDTLS_SetChGoodCb(ssl, chGoodDisableReadCB, &cb) != WOLFSSL_SUCCESS)
        return WOLFSSL_FATAL_ERROR;

    ssl->options.returnOnGoodCh = 1;
    ret = wolfSSL_accept(ssl);
    ssl->options.returnOnGoodCh = 0;
    /* restore user options */
    ssl->options.disableRead = disableRead;
    (void)wolfDTLS_SetChGoodCb(ssl, cb.userCb, cb.userCtx);
    if (ret == WOLFSSL_SUCCESS) {
        WOLFSSL_MSG("should not happen. maybe the user called "
                    "wolfDTLS_accept_stateless instead of wolfSSL_accept");
    }
    else if (ssl->error == WC_NO_ERR_TRACE(WANT_READ) ||
             ssl->error == WC_NO_ERR_TRACE(WANT_WRITE)) {
        ssl->error = 0;
        if (ssl->options.dtlsStateful)
            ret = WOLFSSL_SUCCESS;
        else
            ret = WOLFSSL_FAILURE;
    }
    else {
        ret = WOLFSSL_FATAL_ERROR;
    }
    return ret;
}

/* Notify after cookie verification, or, with cookies disabled, after complete
 * successful ClientHello processing (once per connection). When the cookie
 * exchange is skipped on resumption, notify without cookie verification. For
 * DTLS 1.3 this is before the PSK binder is checked.
 *
 * WC_NO_INLINE: wolfDTLS_accept_stateless passes the address of a stack-local
 * context here; the restore call before return clears it again. Preventing
 * inlining hides that cross-frame assignment from GCC's -Wdangling-pointer
 * analysis, which otherwise flags a false positive on GCC 14+.
 *
 * @param [in] ssl       SSL/TLS object.
 * @param [in] cb        Callback to call. NULL to clear.
 * @param [in] user_ctx  Context to pass to the callback.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl is NULL.
 */
WC_NO_INLINE
int wolfDTLS_SetChGoodCb(WOLFSSL* ssl, ClientHelloGoodCb cb, void* user_ctx)
{
    WOLFSSL_ENTER("wolfDTLS_SetChGoodCb");

    if (ssl == NULL)
        return BAD_FUNC_ARG;

    ssl->chGoodCb  = cb;
    ssl->chGoodCtx = user_ctx;

    return WOLFSSL_SUCCESS;
}

/* Notify the ClientHello good callback when cookies are disabled.
 *
 * Called by the accept functions once a complete first ClientHello has been
 * processed. With cookies enabled the stateless ClientHello processing calls
 * it instead. A negative return stops the accept call before its state
 * advances, so the next accept call asks again.
 *
 * @param [in, out] ssl  SSL/TLS object.
 * @return  0 when the callback is not called or succeeds.
 * @return  The callback's negative error code otherwise.
 */
int DtlsNoCookieChGood(WOLFSSL* ssl)
{
    int ret = 0;

    if (ssl->options.dtls && !ssl->options.sendCookie &&
            ssl->chGoodCb != NULL) {
        ret = ssl->chGoodCb(ssl, ssl->chGoodCtx);
        if (ret > 0)
            ret = 0;
    }

    return ret;
}

/* Set a secondary DTLS 1.2 cookie secret used only when verifying a received
 * HelloVerifyRequest cookie, and only if the primary secret (set by
 * wolfSSL_DTLS_SetCookieSecret()) fails to verify it. On an object that uses
 * its context's secret, the secret it holds becomes its own.
 *
 * This supports an application-driven cookie-secret rotation on a stateless
 * server: after rotating the primary secret, install the previous secret here
 * so that cookies already issued under it are still accepted for an overlap
 * window.  It is never used to issue cookies.
 *
 * This is the DTLS 1.2 counterpart of wolfSSL_set_hrr_cookie_secret_secondary()
 * (which covers the DTLS 1.3 HelloRetryRequest cookie); the two cookie
 * mechanisms keep separate secrets, so a server that handles both versions sets
 * both secondary secrets.
 *
 * @param [in] ssl       SSL/TLS object.
 * @param [in] secret    Secondary secret to verify cookies against.  A value
 *                       of NULL (or a secretSz of 0) clears any previously set
 *                       secondary secret.
 * @param [in] secretSz  Size of secret data in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when ssl is NULL.
 * @return  MEMORY_ERROR on allocation failure. The secondary secret in use is
 *          unchanged.
 */
int wolfSSL_DTLS_SetCookieSecretSecondary(WOLFSSL* ssl,
                                          const byte* secret, word32 secretSz)
{
    int ret;

    WOLFSSL_ENTER("wolfSSL_DTLS_SetCookieSecretSecondary");

    if (ssl == NULL) {
        WOLFSSL_MSG("need a SSL object");
        return BAD_FUNC_ARG;
    }

    /* A NULL/empty secret just clears the secondary secret. */
    if (secret == NULL || secretSz == 0) {
        FreeCookieSecret(ssl, &ssl->buffers.dtlsCookieSecretSecondary);
        WOLFSSL_LEAVE("wolfSSL_DTLS_SetCookieSecretSecondary", 0);
        return 0;
    }

    ret = SetCookieSecret(ssl, &ssl->buffers.dtlsCookieSecretSecondary, secret,
                          secretSz, "wolfSSL_DTLS_SetCookieSecretSecondary "
                          "secret");

    WOLFSSL_LEAVE("wolfSSL_DTLS_SetCookieSecretSecondary", ret);
    return ret;
}

#endif /* WOLFSSL_DTLS && !NO_WOLFSSL_SERVER */

#if (defined(WOLFSSL_DTLS) || defined(WOLFSSL_SEND_HRR_COOKIE)) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS)
static int CheckCookieSide(WOLFSSL* ssl)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;
#ifdef WOLFSSL_DTLS
    if (!ssl->options.dtls)
#endif
    {
#ifdef WOLFSSL_SEND_HRR_COOKIE
        if (!IsAtLeastTLSv1_3(ssl->version))
#endif
            return BAD_FUNC_ARG;
    }
    /* A general-purpose object from DTLS_method()/TLS_method() has not chosen
     * a side yet. The policy it is given here survives the promotion to the
     * server side - see InitSSL() - so only a client is rejected, which is
     * what wolfSSL_send_hrr_cookie() and wolfSSL_disable_hrr_cookie() have
     * always done. */
    if (ssl->options.side == WOLFSSL_CLIENT_END)
        return SIDE_ERROR;
    return WOLFSSL_SUCCESS;
}

/* Reject a cookie policy change once the DTLS handshake has committed to
 * stateful processing, when it can no longer take effect.
 *
 * @param [in] ssl  SSL/TLS object.
 * @return  WOLFSSL_SUCCESS when the policy can still be changed.
 * @return  BAD_STATE_E when the handshake has already committed.
 */
int CheckCookieState(WOLFSSL* ssl)
{
#ifdef WOLFSSL_DTLS
    if (ssl->options.dtls && ssl->options.dtlsStateful) {
        WOLFSSL_MSG("Cookie policy is fixed once the handshake starts");
        return BAD_STATE_E;
    }
#else
    (void)ssl;
#endif
    return WOLFSSL_SUCCESS;
}

int wolfSSL_disable_cookie(WOLFSSL* ssl)
{
    int ret;

    WOLFSSL_ENTER("wolfSSL_disable_cookie");

    ret = CheckCookieSide(ssl);
    if (ret != WOLFSSL_SUCCESS)
        return ret;
    ret = CheckCookieState(ssl);
    if (ret != WOLFSSL_SUCCESS)
        return ret;

#ifdef WOLFSSL_DTLS
    if (ssl->options.dtls) {
        FreeCookieSecret(ssl, &ssl->buffers.dtlsCookieSecret);
        FreeCookieSecret(ssl, &ssl->buffers.dtlsCookieSecretSecondary);
    }
#endif
#ifdef WOLFSSL_SEND_HRR_COOKIE
    FreeCookieSecret(ssl, &ssl->buffers.tls13CookieSecret);
    FreeCookieSecret(ssl, &ssl->buffers.tls13CookieSecretSecondary);
#endif
    ssl->options.sendCookie = 0;
    return WOLFSSL_SUCCESS;
}

#ifdef WOLFSSL_SEND_HRR_COOKIE
/* Default HelloRetryRequest cookie secret size: the digest the cookie MAC is
 * built with. */
#ifndef NO_SHA256
    #define TLS13_COOKIE_SECRET_SZ WC_SHA256_DIGEST_SIZE
#elif defined(WOLFSSL_SHA384)
    #define TLS13_COOKIE_SECRET_SZ WC_SHA384_DIGEST_SIZE
#elif defined(WOLFSSL_TLS13_SHA512)
    #define TLS13_COOKIE_SECRET_SZ WC_SHA512_DIGEST_SIZE
#elif defined(WOLFSSL_SM3)
    #define TLS13_COOKIE_SECRET_SZ WC_SM3_DIGEST_SIZE
#else
    #error "No digest to available to use with HMAC for cookies."
#endif
#endif /* WOLFSSL_SEND_HRR_COOKIE */

/* Turn the cookie policy on, optionally replacing the HelloRetryRequest
 * cookie secret.
 *
 * A secret given is the object's own. A cookie type the object has no secret
 * of its own for uses the context's, made now if the context has none. The
 * handshake state is not checked here: the public entry points check it, and
 * InitSSL_DtlsServer() runs before it matters.
 *
 * @param [in, out] ssl          SSL/TLS object.
 * @param [in]      hrrSecret    HRR cookie secret to install, or NULL to use
 *                               the context's.
 * @param [in]      hrrSecretSz  Length of hrrSecret in bytes, 0 for the
 *                               default size.
 * @param [in]      replaceHrr   Replace an HRR secret that is already set.
 *                               When 0, an application-supplied secret is kept.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when ssl is NULL or the protocol has no cookie.
 * @return  SIDE_ERROR when called on a client.
 * @return  A negative error code when a secret cannot be stored or the
 *          context's made. The object is left as it was found.
 */
int CookiePolicySet(WOLFSSL* ssl, const byte* hrrSecret, word32 hrrSecretSz,
                    int replaceHrr)
{
    int ret;
    int needCtx = 0;
#ifdef WOLFSSL_SEND_HRR_COOKIE
    buffer newTls13Secret;
    int dropHrr = 0;

    XMEMSET(&newTls13Secret, 0, sizeof(newTls13Secret));
#endif

    ret = CheckCookieSide(ssl);
    if (ret != WOLFSSL_SUCCESS)
        return ret;

#ifdef WOLFSSL_SEND_HRR_COOKIE
    if (IsAtLeastTLSv1_3(ssl->version)) {
        if (hrrSecret != NULL) {
            if (replaceHrr || ssl->buffers.tls13CookieSecret.buffer == NULL) {
                ret = NewCookieSecret(ssl, &newTls13Secret, hrrSecret,
                                      (hrrSecretSz != 0) ? hrrSecretSz
                                          : (word32)TLS13_COOKIE_SECRET_SZ);
                if (ret != 0)
                    return ret;
            }
        }
        else if (replaceHrr) {
            dropHrr = 1;
            needCtx = 1;
        }
        else if (ssl->buffers.tls13CookieSecret.buffer == NULL) {
            needCtx = 1;
        }
    }
#endif
#ifdef WOLFSSL_DTLS
    /* DTLS 1.3 also needs this secret for DTLS 1.2 fallback. */
    if (ssl->options.dtls && ssl->buffers.dtlsCookieSecret.buffer == NULL)
        needCtx = 1;
#endif
    if (needCtx) {
        ret = CookieSecretCtxDefault(ssl->ctx);
        if (ret != 0) {
#ifdef WOLFSSL_SEND_HRR_COOKIE
            FreeCookieSecret(ssl, &newTls13Secret);
#endif
            return ret;
        }
    }

    /* Install. Nothing below this point can fail. */
#ifdef WOLFSSL_SEND_HRR_COOKIE
    if (newTls13Secret.buffer != NULL) {
        InstallCookieSecret(ssl, &ssl->buffers.tls13CookieSecret,
                            &newTls13Secret, "tls13CookieSecret");
    }
    else if (dropHrr) {
        FreeCookieSecret(ssl, &ssl->buffers.tls13CookieSecret);
    }
#endif
    ssl->options.sendCookie = 1;

    (void)hrrSecret;
    (void)hrrSecretSz;
    (void)replaceHrr;
    return WOLFSSL_SUCCESS;
}

/* Prepare missing secrets without replacing application-supplied secrets.
 *
 * @param [in, out] ssl  SSL/TLS object.
 * @return  The result of CookiePolicySet().
 */
int CookiePolicyEnable(WOLFSSL* ssl)
{
    return CookiePolicySet(ssl, NULL, 0, 0);
}

int wolfSSL_enable_cookie(WOLFSSL* ssl)
{
    int ret;

    WOLFSSL_ENTER("wolfSSL_enable_cookie");

    ret = CheckCookieSide(ssl);
    if (ret != WOLFSSL_SUCCESS)
        return ret;
    ret = CheckCookieState(ssl);
    if (ret != WOLFSSL_SUCCESS)
        return ret;

    return CookiePolicyEnable(ssl);
}
#endif /* (WOLFSSL_DTLS || WOLFSSL_SEND_HRR_COOKIE) && !NO_WOLFSSL_SERVER && */
       /* !NO_TLS                                                            */

#endif /* !WOLFCRYPT_ONLY */

#endif /* !WOLFSSL_SSL_API_DTLS_INCLUDED */
