/* dtls13.c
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

#ifdef WOLFSSL_DTLS13

#include <wolfssl/error-ssl.h>
#include <wolfssl/internal.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/kdf.h>

#ifdef NO_INLINE
#include <wolfssl/wolfcrypt/misc.h>
#else
#define WOLFSSL_MISC_INCLUDED
#include <wolfcrypt/src/misc.c>
#endif

/**
 * enum rnDirection - distinguish between RecordNumber Enc/Dec
 * PROTECT: encrypt the Record Number
 * DEPROTECT: decrypt the Record Number
 */
enum rnDirection {
    PROTECT = 0,
    DEPROTECT,
};

/**
 * struct Dtls13HandshakeHeader: represent DTLS Handshake header
 * @msg_type: type of message (client_hello,server_hello,etc)
 * @length: length of the message
 * @messageSeq: message sequence number (used for reordering and retransmission)
 * @fragmentOffset: this is the offset of the data in the complete message. For
 * an unfragmented message this is always zero
 * @fragmentLength: length of this fragment (if not fragmented @fragmentLength
 * is always equal to @length)
 */
typedef struct Dtls13HandshakeHeader {
    byte msg_type;
    byte length[3];
    byte messageSeq[2];
    byte fragmentOffset[3];
    byte fragmentLength[3];
} Dtls13HandshakeHeader;

wc_static_assert(sizeof(Dtls13HandshakeHeader) == DTLS13_HANDSHAKE_HEADER_SZ);

/**
 * struct Dtls13Recordplaintextheader: represent header of unprotected DTLSv1.3
 * record
 * @contentType: content type of the record (handshake, applicationData, etc)
 * @legacyversionrecord: legacy version field
 * @epoch: epoch number (lower 16 bits)
 * @sequenceNumber: sequence number (lower 16 bits)
 * @length: length of the record
 */
typedef struct Dtls13RecordPlaintextHeader {
    byte contentType;
    ProtocolVersion legacyVersionRecord;
    byte epoch[2];
    byte sequenceNumber[6];
    byte length[2];
} Dtls13RecordPlaintextHeader;

/* size of the len field in the unified header */
#define DTLS13_LEN_SIZE 2
/* size of the flags in the unified header */
#define DTLS13_HDR_FLAGS_SIZE 1
/* size of the sequence number where SEQ_LEN_BIT is present */
#define DTLS13_SEQ_16_LEN 2
/* size of the sequence number where SEQ_LEN_BIT is not present */
#define DTLS13_SEQ_8_LEN 1

/* fixed bits mask to detect unified header  */
#define DTLS13_FIXED_BITS_MASK (0x7 << 5)
/* fixed bits value to detect unified header  */
#define DTLS13_FIXED_BITS (0x1 << 5)
/* ConnectionID present bit in the unified header flags */
#define DTLS13_CID_BIT (0x1 << 4)
/* Sequence number is 16 bits if this bit is into unified header flags */
#define DTLS13_SEQ_LEN_BIT (0x1 << 3)
/* Length field is present if this bit is into unified header flags */
#define DTLS13_LEN_BIT (0x1 << 2)

/* For now, the size of the outgoing DTLSv1.3 record header is fixed to 5 bytes
   (8 bit header flags + 16bit record number + 16 bit length). In the future, we
   can dynamically choose to remove the length from the header to save
   space. Also it will need to account for client connection ID when
   supported. */
#define DTLS13_UNIFIED_HEADER_SIZE 5
#define DTLS13_MIN_CIPHERTEXT 16
#ifndef DTLS13_MIN_RTX_INTERVAL
#define DTLS13_MIN_RTX_INTERVAL (DTLS_TIMEOUT_INIT * 1000)
#endif

#ifndef NO_WOLFSSL_CLIENT
WOLFSSL_METHOD* wolfDTLSv1_3_client_method_ex(void* heap)
{
    WOLFSSL_METHOD* method;

    WOLFSSL_ENTER("DTLSv1_3_client_method_ex");
    (void)heap;

    method = (WOLFSSL_METHOD*)XMALLOC(sizeof(WOLFSSL_METHOD), heap,
        DYNAMIC_TYPE_METHOD);
    if (method)
        InitSSL_Method(method, MakeDTLSv1_3());

    return method;
}

WOLFSSL_METHOD* wolfDTLSv1_3_client_method(void)
{
    return wolfDTLSv1_3_client_method_ex(NULL);
}
#endif /* !NO_WOLFSSL_CLIENT */


#ifndef NO_WOLFSSL_SERVER
WOLFSSL_METHOD* wolfDTLSv1_3_server_method_ex(void* heap)
{
    WOLFSSL_METHOD* method;

    WOLFSSL_ENTER("DTLSv1_3_server_method_ex");
    (void)heap;

    method = (WOLFSSL_METHOD*)XMALLOC(sizeof(WOLFSSL_METHOD), heap,
        DYNAMIC_TYPE_METHOD);
    if (method) {
        InitSSL_Method(method, MakeDTLSv1_3());
        method->side = WOLFSSL_SERVER_END;
    }

    return method;
}

WOLFSSL_METHOD* wolfDTLSv1_3_server_method(void)
{
    return wolfDTLSv1_3_server_method_ex(NULL);
}
#endif /* !NO_WOLFSSL_SERVER */

int Dtls13RlAddPlaintextHeader(WOLFSSL* ssl, byte* out,
    enum ContentType content_type, word16 length)
{
    Dtls13RecordPlaintextHeader* hdr;
    word32 seq[2];
    int ret;

    hdr = (Dtls13RecordPlaintextHeader*)out;
    hdr->contentType = content_type;
    hdr->legacyVersionRecord.major = DTLS_MAJOR;
    hdr->legacyVersionRecord.minor = DTLSv1_2_MINOR;

    ret = Dtls13GetSeq(ssl, CUR_ORDER, seq, 1);
    if (ret != 0)
        return ret;

    /* seq[0] combines the epoch and 16 MSB of sequence number. We write on the
       epoch field and will overflow to the first two bytes of the sequence
       number */
    c16toa((word16)(seq[0] >> 16), hdr->epoch);
    c16toa((word16)seq[0], hdr->sequenceNumber);
    c32toa(seq[1], &hdr->sequenceNumber[2]);

    c16toa(length, hdr->length);

    return 0;
}

static int Dtls13HandshakeAddHeaderFrag(WOLFSSL* ssl, byte* output,
    enum HandShakeType msg_type, word32 frag_offset, word32 frag_length,
    word32 msg_length)
{
    Dtls13HandshakeHeader* hdr;

    hdr = (Dtls13HandshakeHeader*)output;

    hdr->msg_type = msg_type;
    c32to24((word32)msg_length, hdr->length);
    c16toa(ssl->keys.dtls_handshake_number, hdr->messageSeq);

    c32to24(frag_offset, hdr->fragmentOffset);
    c32to24(frag_length, hdr->fragmentLength);

    return 0;
}

static byte Dtls13TypeIsEncrypted(enum HandShakeType hs_type)
{
    byte ret = 0;

    switch (hs_type) {
    case hello_request:
    case hello_verify_request:
    case client_hello:
    case hello_retry_request:
    case server_hello:
        break;
    case encrypted_extensions:
    case session_ticket:
    case end_of_early_data:
    case certificate:
    case server_key_exchange:
    case certificate_request:
    case server_hello_done:
    case certificate_verify:
    case client_key_exchange:
    case finished:
    case certificate_status:
    case key_update:
    case request_connection_id:
    case new_connection_id:
    case change_cipher_hs:
    case message_hash:
    case no_shake:
        ret = 1;
    }

    return ret;
}

static int Dtls13GetRnMask(WOLFSSL* ssl, const byte* ciphertext, byte* mask,
    enum rnDirection dir)
{
    RecordNumberCiphers* c;

    if (dir == PROTECT)
        c = &ssl->dtlsRecordNumberEncrypt;
    else
        c = &ssl->dtlsRecordNumberDecrypt;

#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM)
    if (ssl->specs.bulk_cipher_algorithm == wolfssl_aes_gcm ||
        ssl->specs.bulk_cipher_algorithm == wolfssl_aes_ccm) {

        if (c->aes == NULL)
            return BAD_STATE_E;
#if !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || (defined(FIPS_VERSION_GE) && FIPS_VERSION_GE(5,3)) \
    || defined(WOLFSSL_KERNEL_MODE))
        return wc_AesEncryptDirect(c->aes, mask, ciphertext);
#else
        wc_AesEncryptDirect(c->aes, mask, ciphertext);
        return 0;
#endif
    }
#endif /* HAVE_AESGCM || HAVE_AESCCM */

#ifdef HAVE_CHACHA
    if (ssl->specs.bulk_cipher_algorithm == wolfssl_chacha) {
        word32 counter;
        int ret;

        if (c->chacha == NULL)
            return BAD_STATE_E;

        /* assuming CIPHER[0..3] should be interpreted as little endian 32-bits
           integer. The draft rfc isn't really clear on that. See sec 4.2.3 of
           the draft. See also Section 2.3 of the Chacha RFC. */
        ato32le(ciphertext, &counter);

        ret = wc_Chacha_SetIV(c->chacha, &ciphertext[4], counter);
        if (ret != 0)
            return ret;

        XMEMSET(mask, 0, DTLS13_RN_MASK_SIZE);

        return wc_Chacha_Process(c->chacha, mask, mask, DTLS13_RN_MASK_SIZE);
    }
#endif /* HAVE_CHACHA */

    return NOT_COMPILED_IN;
}

static int Dtls13EncryptDecryptRecordNumber(WOLFSSL* ssl, byte* seq,
    int SeqLength, const byte* ciphertext, enum rnDirection dir)
{
    byte mask[DTLS13_RN_MASK_SIZE];
    int ret;

#ifdef HAVE_NULL_CIPHER
    /* Do not encrypt record numbers with null cipher. See RFC 9150 Sec 9 */
    if (ssl->specs.bulk_cipher_algorithm == wolfssl_cipher_null)
        return 0;
#endif /*HAVE_NULL_CIPHER */

    ret = Dtls13GetRnMask(ssl, ciphertext, mask, dir);
    if (ret != 0)
        return ret;

    xorbuf(seq, mask, SeqLength);

    return 0;
}

static byte Dtls13RtxMsgNeedsAck(WOLFSSL* ssl, enum HandShakeType hs)
{

#ifndef NO_WOLFSSL_SERVER
    /* we send an ACK when processing the finished message. In this case either
       we already sent an ACK for client's Certificate/CertificateVerify or they
       are in our list of seen records and will be included in the ACK
       message */
    if (ssl->options.side == WOLFSSL_SERVER_END && (hs == finished))
        return 1;
#else
    (void)ssl;
#endif /* NO_WOLFSSL_SERVER */

    if (hs == session_ticket || hs == key_update)
        return 1;

#ifdef WOLFSSL_DTLS_CID
    if (hs == request_connection_id || hs == new_connection_id)
        return 1;
#endif

    return 0;
}

static void Dtls13MsgWasProcessed(WOLFSSL* ssl, enum HandShakeType hs)
{
    if (ssl->options.dtlsStateful)
        ssl->keys.dtls_expected_peer_handshake_number++;

    /* The sender of a hello waits for the answer before it goes on: what is
     * held in the clear when one is processed is stale. Not for a DTLS 1.2
     * server, whose flight goes on in the clear. */
    if (hs == client_hello ||
            (hs == server_hello && IsAtLeastTLSv1_3(ssl->version))) {
        DtlsMsgRxListDropPlaintext(ssl);
    }

#ifdef WOLFSSL_RW_THREADED
    if (wc_LockMutex(&ssl->dtls13Rtx.mutex) == 0)
#endif
    {
        /* we need to send ACKs on the last message of a flight that needs
         * explicit acknowledgment */
        ssl->dtls13Rtx.sendAcks = Dtls13RtxMsgNeedsAck(ssl, hs);
    #ifdef WOLFSSL_RW_THREADED
        wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
    #endif
    }
}

/* Process one complete buffered handshake message. *processed is set when the
 * message was consumed and its entry can be removed from the list. */
static int Dtls13ProcessBufferedMsg(WOLFSSL* ssl, DtlsMsg* msg, int* processed)
{
    word32 idx = 0;
    int downgraded = 0;
    int ret;

    *processed = 0;

#ifndef WOLFSSL_DISABLE_EARLY_SANITY_CHECKS
    ret = MsgCheckEncryption(ssl, msg->type, msg->encrypted);
    if (ret != 0) {
        SendAlert(ssl, alert_fatal, unexpected_message);
        return ret;
    }
#endif

    /* We may have DTLS <=1.2 msgs stored from before we knew which version
     * we were going to use. Interpret correctly. */
    if (IsAtLeastTLSv1_3(ssl->version)) {
        ret = DoTls13HandShakeMsgType(ssl, msg->fullMsg, &idx, msg->type,
                msg->sz, msg->sz);
        if (!IsAtLeastTLSv1_3(ssl->version))
            downgraded = 1;
    }
    else {
#if !defined(WOLFSSL_NO_TLS12)
        ret = DoHandShakeMsgType(ssl, msg->fullMsg, &idx, msg->type,
                msg->sz, msg->sz);
#else
        WOLFSSL_MSG("DTLS1.2 disabled with WOLFSSL_NO_TLS12");
        WOLFSSL_ERROR_VERBOSE(NOT_COMPILED_IN);
        ret = NOT_COMPILED_IN;
#endif
    }

    /* processing certificate_request triggers a connect. The error came
     * from there, the message can be considered processed successfully.
     * WANT_WRITE means that we are done with processing the msg and we are
     * waiting to flush the output buffer. */
    if ((ret == 0 || ret == WC_NO_ERR_TRACE(WANT_WRITE)) ||
                    (msg->type == certificate_request &&
                     ssl->options.handShakeDone &&
                     ret == WC_NO_ERR_TRACE(WC_PENDING_E))) {
        if (IsAtLeastTLSv1_3(ssl->version))
            Dtls13MsgWasProcessed(ssl, (enum HandShakeType)msg->type);
        else if (downgraded) {
            /* DoHandShakeMsgType normally handles the hs number but if
             * DoTls13HandShakeMsgType processed 1.2 msgs then this wasn't
             * incremented. */
            ssl->keys.dtls_expected_peer_handshake_number++;
            if (msg->type == client_hello)
                DtlsMsgRxListDropPlaintext(ssl);
        }
        *processed = 1;
    }

    return ret;
}

int Dtls13ProcessBufferedMessages(WOLFSSL* ssl)
{
    DtlsMsg* msg;
    int processed;
    int ret = 0;

    WOLFSSL_ENTER("Dtls13ProcessBufferedMessages");

    wolfssl_local_DtlsMsgListPurge(ssl);

    while ((msg = wolfssl_local_DtlsMsgListNextReady(ssl)) != NULL) {
        /* A handler may read records and re-enter this loop (post-handshake
         * auth runs a connect). The entry must not be found or freed there. */
        DtlsMsgRxListDetach(ssl, msg);
        ret = Dtls13ProcessBufferedMsg(ssl, msg, &processed);
        /* A server still stateless keeps nothing of a ClientHello */
        if (processed || (ssl->options.side == WOLFSSL_SERVER_END &&
                !ssl->options.dtlsStateful)) {
            DtlsMsgDelete(msg, ssl->heap);
            wolfssl_local_DtlsMsgListPurge(ssl);
        }
        else
            DtlsMsgRxListInsert(ssl, msg);

        if (ret != 0)
            break;
    }

    WOLFSSL_LEAVE("dtls13_process_buffered_messages()", ret);

    return ret;
}

static int Dtls13NextMessageComplete(WOLFSSL* ssl)
{
    wolfssl_local_DtlsMsgListPurge(ssl);
    return wolfssl_local_DtlsMsgListNextReady(ssl) != NULL;
}

#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
/* Whether type is a plaintext ClientHello that a server receives before a
 * cookie verifies */
static int Dtls13ChBeforeCookie(WOLFSSL* ssl, enum HandShakeType type)
{
    return ssl->options.side == WOLFSSL_SERVER_END &&
        !ssl->options.dtlsStateful &&
        type == client_hello && !IsEncryptionOn(ssl, 0);
}

/* Whether this server pools such fragments: reassembly before the cookie is
 * on and the peer has an address to key them on */
static int Dtls13ChPooled(const WOLFSSL* ssl)
{
    return ssl->options.dtls13ChFrag && ssl->buffers.dtlsCtx.peer.sz > 0;
}

/* A fragment's cookie failed. Answered as a whole ClientHello's is, by
 * DoTls13HandShakeMsgType(). */
static int Dtls13ChBadCookie(WOLFSSL* ssl)
{
    if (ssl->alert_history.last_tx.level != alert_fatal) {
        DtlsSetSeqNumForReply(ssl);
        if (SendAlert(ssl, alert_fatal, illegal_parameter) ==
                WC_NO_ERR_TRACE(SOCKET_ERROR_E)) {
            return SOCKET_ERROR_E;
        }
    }
    DtlsResetState(ssl);
    return 0;
}
#endif /* WOLFSSL_DTLS_CH_FRAG && !NO_WOLFSSL_SERVER */

static WC_INLINE int FragIsInOutputBuffer(WOLFSSL* ssl, const byte* frag)
{
    const byte* OutputBuffer = ssl->buffers.outputBuffer.buffer;
    word32 OutputBufferSize = ssl->buffers.outputBuffer.bufferSize;

    return frag >= OutputBuffer && frag < OutputBuffer + OutputBufferSize;
}

static int Dtls13SendFragFromBuffer(WOLFSSL* ssl, byte* output, word16 length)
{
    byte* buf;
    int ret;

    if (FragIsInOutputBuffer(ssl, output))
        return BAD_FUNC_ARG;

    ret = CheckAvailableSize(ssl, length);
    if (ret != 0)
        return ret;

    buf = GetOutputBuffer(ssl);

    XMEMCPY(buf, output, length);

    ssl->buffers.outputBuffer.length += length;

    return SendBuffered(ssl);
}

static int Dtls13SendNow(WOLFSSL* ssl, enum HandShakeType handshakeType)
{
    if (!ssl->options.groupMessages || ssl->dtls13SendingFragments)
        return 1;

    if (handshakeType == client_hello || handshakeType == hello_retry_request ||
        handshakeType == finished || handshakeType == session_ticket ||
        handshakeType == key_update ||
        (handshakeType == certificate_request &&
            ssl->options.handShakeState == HANDSHAKE_DONE))
        return 1;

    return 0;
}

/* Handshake header DTLS only fields are not included in the transcript hash.
 * body points to the body of the DTLSHandshake message. */
int Dtls13HashClientHello(const WOLFSSL* ssl, byte* hash, int* hashSz,
        const byte* body, word32 length, CipherSpecs* specs)
{
    /* msg_type(1) + length (3) */
    byte header[OPAQUE32_LEN];
    int ret;
    WC_DECLARE_VAR(hashCtx, wc_HashAlg, 1, ssl->heap);
    int type = wolfSSL_GetHmacType_ex(specs);

    if (type < 0)
        return type;

    WC_ALLOC_VAR_EX(hashCtx, wc_HashAlg, 1, ssl->heap, DYNAMIC_TYPE_HASHES,
                    return MEMORY_E);

    header[0] = (byte)client_hello;
    c32to24(length, header + 1);

    ret = wc_HashInit_ex(hashCtx, (enum wc_HashType)type, ssl->heap, ssl->devId);
    if (ret == 0) {
        ret = wc_HashUpdate(hashCtx, (enum wc_HashType)type, header, OPAQUE32_LEN);
        if (ret == 0)
            ret = wc_HashUpdate(hashCtx, (enum wc_HashType)type, body, length);
        if (ret == 0)
            ret = wc_HashFinal(hashCtx, (enum wc_HashType)type, hash);
        if (ret == 0) {
            *hashSz = wc_HashGetDigestSize((enum wc_HashType)type);
            if (*hashSz < 0)
                ret = *hashSz;
        }
        wc_HashFree(hashCtx, (enum wc_HashType)type);
    }
    WC_FREE_VAR_EX(hashCtx, ssl->heap, DYNAMIC_TYPE_HASHES);
    return ret;
}

/* Handshake header DTLS only fields are not included in the transcript hash */
int Dtls13HashHandshake(WOLFSSL* ssl, const byte* input, word32 length)
{
    int ret;

    if (length < DTLS_HANDSHAKE_HEADER_SZ)
        return BAD_FUNC_ARG;

    /* msg_type(1) + length (3) */
    ret = HashRaw(ssl, input, OPAQUE32_LEN);
    if (ret != 0)
        return ret;

    input += OPAQUE32_LEN;
    length -= OPAQUE32_LEN;

    /* message_seq(2) + fragment_offset(3) + fragment_length(3) */
    input += OPAQUE64_LEN;
    length -= OPAQUE64_LEN;

    return HashRaw(ssl, input, (int)length);
}

static int Dtls13SendFragment(WOLFSSL* ssl, byte* output, word16 output_size,
    word16 length, enum HandShakeType handshakeType, int hashOutput,
    int sendImmediately)
{
    word16 recordHeaderLength;
    word16 recordLength;
    byte isProtected;
    int sendLength;
    byte* msg;
    int ret;

    if (output_size < length)
        return BUFFER_ERROR;

    isProtected = Dtls13TypeIsEncrypted(handshakeType);
    recordHeaderLength = Dtls13GetRlHeaderLength(ssl, isProtected);

    if (length <= recordHeaderLength)
        return BUFFER_ERROR;

    recordLength = length - recordHeaderLength;

    if (!isProtected) {
        ret = Dtls13RlAddPlaintextHeader(ssl, output, handshake, recordLength);
        if (ret != 0)
            return ret;
    }
    else {
        msg = output + recordHeaderLength;

        if (hashOutput) {
            ret = Dtls13HashHandshake(ssl, msg, recordLength);
            if (ret != 0)
                return ret;
        }

        sendLength = BuildTls13Message(ssl, output, output_size, msg,
            recordLength, handshake, 0, 0, 0);
        if (sendLength < 0)
            return sendLength;

        length = (word16)sendLength;
    }

    if (!FragIsInOutputBuffer(ssl, output))
        return Dtls13SendFragFromBuffer(ssl, output, length);

    ssl->buffers.outputBuffer.length += length;

    ret = 0;
    if (sendImmediately)
        ret = SendBuffered(ssl);

    return ret;
}

static void Dtls13FreeFragmentsBuffer(WOLFSSL* ssl)
{
    XFREE(ssl->dtls13FragmentsBuffer.buffer, ssl->heap,
        DYNAMIC_TYPE_TMP_BUFFER);
    ssl->dtls13FragmentsBuffer.buffer = NULL;
    ssl->dtls13SendingFragments = 0;
    ssl->dtls13MessageLength = ssl->dtls13FragOffset = 0;
}

static WC_INLINE void Dtls13FreeRtxBufferRecord(WOLFSSL* ssl,
    Dtls13RtxRecord* r)
{
    (void)ssl;

    XFREE(r->data, ssl->heap, DYNAMIC_TYPE_DTLS_MSG);
    XFREE(r, ssl->heap, DYNAMIC_TYPE_DTLS_MSG);
}

static Dtls13RtxRecord* Dtls13RtxNewRecord(WOLFSSL* ssl, byte* data,
    word16 length, enum HandShakeType handshakeType, w64wrapper seq)
{
    w64wrapper epochNumber;
    Dtls13RtxRecord* r;

    WOLFSSL_ENTER("Dtls13RtxNewRecord");

    if (ssl->dtls13EncryptEpoch == NULL)
        return NULL;

    epochNumber = ssl->dtls13EncryptEpoch->epochNumber;

    r = (Dtls13RtxRecord*)XMALLOC(sizeof(*r), ssl->heap, DYNAMIC_TYPE_DTLS_MSG);
    if (r == NULL)
        return NULL;

    r->data = (byte*)XMALLOC(length, ssl->heap, DYNAMIC_TYPE_DTLS_MSG);
    if (r->data == NULL) {
        XFREE(r, ssl->heap, DYNAMIC_TYPE_DTLS_MSG);
        return NULL;
    }

    XMEMCPY(r->data, data, length);
    r->epoch = epochNumber;
    r->length = length;
    r->next = NULL;
    r->handshakeType = handshakeType;
    r->seq[0] = seq;
    r->rnIdx = 1;

    return r;
}

static void Dtls13RtxAddRecord(Dtls13Rtx* fsm, Dtls13RtxRecord* r)
{
    WOLFSSL_ENTER("Dtls13RtxAddRecord");

    *fsm->rtxRecordTailPtr = r;
    fsm->rtxRecordTailPtr = &r->next;
    r->next = NULL;
}

static void Dtls13RtxRecordUnlink(WOLFSSL* ssl, Dtls13RtxRecord** prevNext,
    Dtls13RtxRecord* r)
{
    /* if r was at the tail of the list, update the tail pointer */
    if (r->next == NULL) {
    #ifdef WOLFSSL_RW_THREADED
        if (wc_LockMutex(&ssl->dtls13Rtx.mutex) == 0)
    #endif
        {
            ssl->dtls13Rtx.rtxRecordTailPtr = prevNext;
        #ifdef WOLFSSL_RW_THREADED
            wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
        #endif
        }
    }

    /* unlink */
    *prevNext = r->next;
}

void Dtls13RtxFlushBuffered(WOLFSSL* ssl, byte keepNewSessionTicket)
{
    Dtls13RtxRecord *r, **prevNext;

    WOLFSSL_ENTER("Dtls13RtxFlushBuffered");

    prevNext = &ssl->dtls13Rtx.rtxRecords;
    r = ssl->dtls13Rtx.rtxRecords;

    /* we process the head at the end */
    while (r != NULL) {

        if (keepNewSessionTicket && r->handshakeType == session_ticket) {
            prevNext = &r->next;
            r = r->next;
            continue;
        }

        *prevNext = r->next;
        Dtls13FreeRtxBufferRecord(ssl, r);
        r = *prevNext;
    }

    ssl->dtls13Rtx.rtxRecordTailPtr = prevNext;
}

static Dtls13RecordNumber* Dtls13NewRecordNumber(w64wrapper epoch,
    w64wrapper seq, void* heap)
{
    Dtls13RecordNumber* rn;

    (void)heap;

    rn = (Dtls13RecordNumber*)XMALLOC(sizeof(*rn), heap,
        DYNAMIC_TYPE_DTLS_MSG);
    if (rn == NULL)
        return NULL;

    rn->next = NULL;
    rn->epoch = epoch;
    rn->seq = seq;

    return rn;
}

#ifndef DTLS13_MAX_ACK_RECORDS
#define DTLS13_MAX_ACK_RECORDS 512
#endif

int Dtls13RtxAddAck(WOLFSSL* ssl, w64wrapper epoch, w64wrapper seq)
{
    Dtls13RecordNumber* rn;
    int count;

    WOLFSSL_ENTER("Dtls13RtxAddAck");

#ifdef WOLFSSL_RW_THREADED
    if (wc_LockMutex(&ssl->dtls13Rtx.mutex) == 0)
#endif
    {
        /* Find location to insert new record */
        Dtls13RecordNumber** prevNext = &ssl->dtls13Rtx.seenRecords;
        Dtls13RecordNumber* cur = ssl->dtls13Rtx.seenRecords;

        if (ssl->dtls13Rtx.seenRecordsCount >= DTLS13_ACK_MAX_RECORDS) {
    #ifdef WOLFSSL_RW_THREADED
            wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
    #endif
            return 0; /* list full, silently drop */
        }

        count = 0;
        for (; cur != NULL; prevNext = &cur->next, cur = cur->next) {
            count++;
            if (w64Equal(cur->epoch, epoch) && w64Equal(cur->seq, seq)) {
                /* already in list. no duplicates. */
    #ifdef WOLFSSL_RW_THREADED
                wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
    #endif
                return 0;
            }
            else if (w64LT(epoch, cur->epoch)
                    || (w64Equal(epoch, cur->epoch)
                            && w64LT(seq, cur->seq))) {
                break;
            }
        }

        /* Cap the ACK list to prevent word16 overflow in
         * Dtls13GetAckListLength and bound memory consumption */
        if (count >= DTLS13_MAX_ACK_RECORDS) {
            WOLFSSL_MSG("DTLS 1.3 ACK list full, dropping record");
        #ifdef WOLFSSL_RW_THREADED
            wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
        #endif
            return 0;
        }

        rn = Dtls13NewRecordNumber(epoch, seq, ssl->heap);
        if (rn == NULL) {
    #ifdef WOLFSSL_RW_THREADED
            wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
    #endif
            return MEMORY_E;
        }

        *prevNext = rn;
        rn->next = cur;
        ssl->dtls13Rtx.seenRecordsCount++;
    #ifdef WOLFSSL_RW_THREADED
        wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
    #endif
    }

    return 0;
}

/* RFC 9147 Sec 7: only ack a record whose message we processed or buffered.
 * Acking a dropped message stops the peer retransmitting it and deadlocks. */
static void Dtls13RtxAddAckForCurRecord(WOLFSSL* ssl)
{
    /* Stateless processing must not touch the ssl object. */
    if (!ssl->options.dtlsStateful)
        return;

    if (Dtls13RtxAddAck(ssl, ssl->keys.curEpoch64, ssl->keys.curSeq) != 0)
        WOLFSSL_MSG("can't save ack fragment");
}

static void Dtls13RtxFlushAcks(WOLFSSL* ssl)
{
    Dtls13RecordNumber *list, *rn;

    (void)ssl;

    WOLFSSL_ENTER("Dtls13RtxFlushAcks");

#ifdef WOLFSSL_RW_THREADED
    if (wc_LockMutex(&ssl->dtls13Rtx.mutex) == 0)
#endif
    {
        list = ssl->dtls13Rtx.seenRecords;

        while (list != NULL) {
            rn = list;
            list = rn->next;
            XFREE(rn, ssl->heap, DYNAMIC_TYPE_DTLS_MSG);
        }

        ssl->dtls13Rtx.seenRecords = NULL;
        ssl->dtls13Rtx.seenRecordsCount = 0;
    #ifdef WOLFSSL_RW_THREADED
        wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
    #endif
    }
}

static int Dtls13DetectDisruption(WOLFSSL* ssl, word32 fragOffset)
{
    /* retransmission. The other peer may have lost our flight or our ACKs. We
       don't account this as a disruption */
    if (ssl->keys.dtls_peer_handshake_number <
        ssl->keys.dtls_expected_peer_handshake_number)
        return 0;

    /* out of order message */
    if (ssl->keys.dtls_peer_handshake_number >
        ssl->keys.dtls_expected_peer_handshake_number) {
        return 1;
    }

    /* first fragment of in-order message */
    if (fragOffset == 0)
        return 0;

    /* is not the next fragment in the message (the check is not 100% perfect,
       in the worst case, we don't detect the disruption and wait for the other
       peer retransmission) */
    wolfssl_local_DtlsMsgListPurge(ssl);
    if (ssl->dtls_rx_msg_list != NULL) {
        DtlsFragBucket* last = ssl->dtls_rx_msg_list->fragBucketList;
        while (last != NULL && last->m.m.next != NULL)
            last = last->m.m.next;
        /* Does this fragment start right after the last fragment we
         * have stored? */
        if (last != NULL && (last->m.m.offset + last->m.m.sz) != fragOffset)
            return 1;
    }
    else {
        /* ssl->dtls_rx_msg_list is NULL and fragOffset != 0 so this is not in
         * order */
        return 1;
    }

    return 0;
}

static void Dtls13RtxRemoveCurAck(WOLFSSL* ssl)
{
    Dtls13RecordNumber *rn, **prevNext;

#ifdef WOLFSSL_RW_THREADED
    if (wc_LockMutex(&ssl->dtls13Rtx.mutex) != 0)
        return;
#endif

    prevNext = &ssl->dtls13Rtx.seenRecords;
    rn = ssl->dtls13Rtx.seenRecords;

    while (rn != NULL) {
        if (w64Equal(rn->epoch, ssl->keys.curEpoch64) &&
            w64Equal(rn->seq, ssl->keys.curSeq)) {
            *prevNext = rn->next;
            XFREE(rn, ssl->heap, DYNAMIC_TYPE_DTLS_MSG);
            if (ssl->dtls13Rtx.seenRecordsCount > 0)
                ssl->dtls13Rtx.seenRecordsCount--;
#ifdef WOLFSSL_RW_THREADED
            wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
#endif
            return;
        }

        prevNext = &rn->next;
        rn = rn->next;
    }

#ifdef WOLFSSL_RW_THREADED
    wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
#endif
}

static void Dtls13SaveOrFlushClientHello(WOLFSSL* ssl)
{
    Dtls13RtxRecord *r, **prev_next;

    r = ssl->dtls13Rtx.rtxRecords;
    prev_next = &ssl->dtls13Rtx.rtxRecords;

    if (ssl->options.side == WOLFSSL_CLIENT_END &&
        ssl->options.connectState >= CLIENT_HELLO_SENT &&
        ssl->options.connectState <= HELLO_AGAIN_REPLY) {
        while (r != NULL) {
            if (r->handshakeType == client_hello) {
                Dtls13RtxRecordUnlink(ssl, prev_next, r);
                if (ssl->options.downgrade &&
                        ssl->options.minDowngrade >= DTLSv1_2_MINOR) {
                    XFREE(ssl->dtls13ClientHello, ssl->heap,
                        DYNAMIC_TYPE_DTLS_MSG);
                    ssl->dtls13ClientHello = r->data;
                    ssl->dtls13ClientHelloSz = r->length;
                    r->data = NULL;
                }
                Dtls13FreeRtxBufferRecord(ssl, r);
                return;
            }
            prev_next = &r->next;
            r = r->next;
        }
    }
}

/* RFC 9147 Sec 7: an ACK is for a peer known to speak DTLS 1.3, which the
 * ServerHello settles. Before it a client goes by a unified header: its
 * ServerHello may be lost. A server goes by the cookie of a DTLS 1.3
 * ClientHello having verified, or by its HelloRetryRequest. */
static int Dtls13PeerTakesAcks(const WOLFSSL* ssl)
{
    if (ssl->options.serverState >= SERVER_HELLO_COMPLETE)
        return 1;
    if (ssl->options.side == WOLFSSL_CLIENT_END)
        return ssl->options.seenUnifiedHdr;
    return ssl->options.dtls13ChVerified ||
        ssl->options.serverState == SERVER_HELLO_RETRY_REQUEST_COMPLETE;
}

/* implicitAck is set when the flight we send already acks this record. */
static int Dtls13RtxMsgRecvd(WOLFSSL* ssl, enum HandShakeType hs,
    word32 fragOffset, byte* implicitAck)
{
    /* A server schedules no ACK for a peer that may not speak DTLS 1.3 */
    int mayAck = ssl->options.side == WOLFSSL_CLIENT_END ||
        Dtls13PeerTakesAcks(ssl);

    WOLFSSL_ENTER("Dtls13RtxMsgRecvd");

    if (!ssl->options.handShakeDone &&
        ssl->keys.dtls_peer_handshake_number >=
            ssl->keys.dtls_expected_peer_handshake_number) {

        if (hs == server_hello)
            Dtls13SaveOrFlushClientHello(ssl);

        /* In the handshake, receiving part of the next flight, acknowledge the
         * sent flight. */
        /* On the server side, receiving the last client flight does not ACK any
         * sent new_session_ticket messages. */
        /* The client doesn't want to clear the buffer until it has done
         * version negotiation in the SH or has received a unified header in
         * the DTLS record. */
        if (ssl->options.side == WOLFSSL_SERVER_END ||
                    ssl->options.serverState >= SERVER_HELLO_COMPLETE ||
                    ssl->options.seenUnifiedHdr)
            /* Use 1.2 API to clear 1.2 buffers too */
            DtlsMsgPoolReset(ssl);
    }

    if (ssl->keys.dtls_peer_handshake_number <
        ssl->keys.dtls_expected_peer_handshake_number) {

        /* retransmission detected. */
        ssl->dtls13Rtx.retransmit = 1;

        /* Already processed, so acking is allowed. It stops a peer that
         * retransmitted because our earlier ack was lost. */
        Dtls13RtxAddAckForCurRecord(ssl);

        /* the other peer may have retransmitted because an ACK for a flight
           that needs explicit ACK was lost.*/
        if (ssl->dtls13Rtx.seenRecords != NULL && mayAck)
            ssl->dtls13Rtx.sendAcks = 1;
    }

    if (ssl->keys.dtls_peer_handshake_number ==
            ssl->keys.dtls_expected_peer_handshake_number &&
        ssl->options.handShakeDone && hs == certificate_request) {

        /* the current record, containing a post-handshake certificate request,
           is implicitly acknowledged by the
           certificate/certificate_verify/finished flight we are about to
           send. Please note that if the certificate request came out-of-order
           and we didn't send an ACK (sendMoreAcks == 0 and the missing
           packet(s) arrive before that fast timeout expired), then we will send
           both the ACK and the flight. While unnecessary this it's harmless, it
           should be rare and simplifies the code. Otherwise, it would be
           necessary to track which record number contained a CertificateRequest
           with a particular context id */
        *implicitAck = 1;
        Dtls13RtxRemoveCurAck(ssl);
    }

    if (ssl->options.dtls13SendMoreAcks && mayAck &&
        Dtls13DetectDisruption(ssl, fragOffset)) {
        WOLFSSL_MSG("Disruption detected");
        ssl->dtls13Rtx.sendAcks = 1;
    }

    return 0;
}

void Dtls13FreeFsmResources(WOLFSSL* ssl)
{
    Dtls13RtxFlushAcks(ssl);
    /* Use 1.2 API to clear 1.2 buffers too */
    DtlsMsgPoolReset(ssl);
    Dtls13RtxFlushBuffered(ssl, 0);
    Dtls13FreeFragmentsBuffer(ssl);
}

static int Dtls13SendOneFragmentRtx(WOLFSSL* ssl,
    enum HandShakeType handshakeType, word16 outputSize, byte* message,
    word32 length, int hashOutput)
{
    Dtls13RtxRecord* rtxRecord = NULL;
    word16 recordHeaderLength;
    byte isProtected;
    int ret;

    isProtected = Dtls13TypeIsEncrypted(handshakeType);
    recordHeaderLength = Dtls13GetRlHeaderLength(ssl, isProtected);

    if (handshakeType != hello_retry_request || ssl->options.dtlsStateful) {
        rtxRecord = Dtls13RtxNewRecord(ssl, message + recordHeaderLength,
            (word16)(length - recordHeaderLength), handshakeType,
            ssl->dtls13EncryptEpoch->nextSeqNumber);
        if (rtxRecord == NULL)
            return MEMORY_E;
    }

    ret = Dtls13SendFragment(ssl, message, outputSize, (word16)length,
        handshakeType, hashOutput, Dtls13SendNow(ssl, handshakeType));

    if (rtxRecord != NULL) {
        if (ret == 0 || ret == WC_NO_ERR_TRACE(WANT_WRITE))
            Dtls13RtxAddRecord(&ssl->dtls13Rtx, rtxRecord);
        else
            Dtls13FreeRtxBufferRecord(ssl, rtxRecord);
    }

    return ret;
}

static int Dtls13SendFragmentedInternal(WOLFSSL* ssl)
{
    int fragLength, rlHeaderLength;
    word32 remainingSize;
    int maxFragment;
    int recordLength, outputSz;
    byte isEncrypted;
    byte* output;
    int ret;

    isEncrypted = Dtls13TypeIsEncrypted(
        (enum HandShakeType)ssl->dtls13FragHandshakeType);
    rlHeaderLength = Dtls13GetRlHeaderLength(ssl, isEncrypted);
    maxFragment = wolfssl_local_GetMaxPlaintextSize(ssl);
    if (maxFragment <= DTLS_HANDSHAKE_HEADER_SZ ||
            maxFragment > MAX_RECORD_SIZE ||
            ssl->dtls13FragOffset > ssl->dtls13MessageLength) {
        Dtls13FreeFragmentsBuffer(ssl);
        return BUFFER_E;
    }
    remainingSize = ssl->dtls13MessageLength - ssl->dtls13FragOffset;

    while (remainingSize > 0) {

        fragLength = maxFragment - DTLS_HANDSHAKE_HEADER_SZ;
        if (fragLength > (int)remainingSize)
            fragLength = (int)remainingSize;

        recordLength = fragLength + rlHeaderLength + DTLS_HANDSHAKE_HEADER_SZ;
        outputSz = wolfssl_local_GetRecordSize(ssl,
            fragLength + DTLS_HANDSHAKE_HEADER_SZ, isEncrypted);
        if (outputSz < 0) {
            Dtls13FreeFragmentsBuffer(ssl);
            return outputSz;
        }
        if ((word32)outputSz > WOLFSSL_MAX_16BIT) {
            Dtls13FreeFragmentsBuffer(ssl);
            return BUFFER_E;
        }

        ret = CheckAvailableSize(ssl, outputSz);
        if (ret != 0) {
            Dtls13FreeFragmentsBuffer(ssl);
            return ret;
        }

        output = GetOutputBuffer(ssl);

        ret = Dtls13HandshakeAddHeaderFrag(ssl, output + rlHeaderLength,
            (enum HandShakeType)ssl->dtls13FragHandshakeType,
            ssl->dtls13FragOffset, fragLength, ssl->dtls13MessageLength);
        if (ret != 0) {
            Dtls13FreeFragmentsBuffer(ssl);
            return ret;
        }

        XMEMCPY(output + rlHeaderLength + DTLS_HANDSHAKE_HEADER_SZ,
            ssl->dtls13FragmentsBuffer.buffer + ssl->dtls13FragOffset,
            fragLength);

        ret = Dtls13SendOneFragmentRtx(ssl,
            (enum HandShakeType)ssl->dtls13FragHandshakeType,
            (word16)outputSz, output, (word32)recordLength, 0);
        if (ret == WC_NO_ERR_TRACE(WANT_WRITE)) {
            ssl->dtls13FragOffset += fragLength;
            return ret;
        }

        if (ret != 0) {
            Dtls13FreeFragmentsBuffer(ssl);
            return ret;
        }

        ssl->dtls13FragOffset += fragLength;
        remainingSize -= (word32)fragLength;
    }

    /* we sent all fragments */
    Dtls13FreeFragmentsBuffer(ssl);
    return 0;
}

static int Dtls13SendFragmented(WOLFSSL* ssl, byte* message, word16 length,
    enum HandShakeType handshake_type, int hash_output)
{
    int rlHeaderLength;
    byte isEncrypted;
    int messageSize;
    int ret;

    if (ssl->dtls13SendingFragments != 0) {
        WOLFSSL_MSG(
            "dtls13_send_fragmented() invoked while already sending fragments");
        return BAD_STATE_E;
    }

    isEncrypted = Dtls13TypeIsEncrypted(handshake_type);
    rlHeaderLength = Dtls13GetRlHeaderLength(ssl, isEncrypted);

    if (length < rlHeaderLength + DTLS_HANDSHAKE_HEADER_SZ)
        return INCOMPLETE_DATA;

    /* DTLSv1.3 do not consider fragmentation for hash transcript. Build the
       hash now pretending fragmentation will not happen */
    if (hash_output) {
        ret = Dtls13HashHandshake(ssl, message + rlHeaderLength,
            length - (word16)rlHeaderLength);
        if (ret != 0)
            return ret;
    }

    messageSize = length - rlHeaderLength - DTLS_HANDSHAKE_HEADER_SZ;

    /* This copies the whole message body into a second full-size buffer,
     * alongside the caller's output buffer that still holds the assembled
     * message - a transient ~2x peak. For a large post-quantum
     * CertificateVerify signature (SLH-DSA, ML-DSA) that body dominates RAM.
     * A future optimization could have the caller assemble the body directly
     * into this buffer (or sign into it) so the copy is avoided, cutting the
     * peak toward ~1x. See the TLS 1.3 streamed CertificateVerify path
     * (WOLFSSL_TLS13_STREAM_CERT_VERIFY) for the equivalent idea over TCP;
     * note the retransmission copy (Dtls13RtxNewRecord) must remain regardless,
     * so ~1x retained until ACK is the DTLS floor. */
    ssl->dtls13FragmentsBuffer.buffer =
        (byte*)XMALLOC(messageSize, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);

    if (ssl->dtls13FragmentsBuffer.buffer == NULL)
        return MEMORY_E;

    XMEMCPY(ssl->dtls13FragmentsBuffer.buffer,
        message + rlHeaderLength + DTLS_HANDSHAKE_HEADER_SZ, messageSize);

    ssl->dtls13MessageLength = messageSize;
    ssl->dtls13FragHandshakeType = handshake_type;
    ssl->dtls13FragEpoch = ssl->dtls13EncryptEpoch->epochNumber;
    ssl->dtls13SendingFragments = 1;

    return Dtls13SendFragmentedInternal(ssl);
}

static WC_INLINE word8 Dtls13GetEpochBits(w64wrapper epoch)
{
    return w64GetLow32(epoch) & EE_MASK;
}

#ifdef WOLFSSL_DTLS_CID

static int Dtls13AddCID(WOLFSSL* ssl, byte* flags, byte* out, word16* idx)
{
    byte cidSz;
    int ret;

    if (!wolfSSL_dtls_cid_is_enabled(ssl))
        return 0;

    cidSz = DtlsGetCidTxSize(ssl);

    /* no cid */
    if (cidSz == 0)
        return 0;
    *flags |= DTLS13_CID_BIT;
    /* we know that we have at least cidSz of space */
    ret = wolfSSL_dtls_cid_get_tx(ssl, out + *idx, cidSz);
    if (ret != WOLFSSL_SUCCESS)
        return ret;
    *idx += cidSz;
    return 0;
}

static int Dtls13UnifiedHeaderParseCID(WOLFSSL* ssl, byte flags,
    const byte* input, word16 inputSize, word16* idx)
{
    unsigned int _cidSz;
    int ret;

    if (flags & DTLS13_CID_BIT) {
        if (!wolfSSL_dtls_cid_is_enabled(ssl)) {
            WOLFSSL_MSG("CID while no negotiated CID, ignoring");
            return DTLS_CID_ERROR;
        }

        if (!DtlsCIDCheck(ssl, input + *idx, inputSize - *idx)) {
            WOLFSSL_MSG("Not matching or wrong CID, ignoring");
            return DTLS_CID_ERROR;
        }

        ret = wolfSSL_dtls_cid_get_rx_size(ssl, &_cidSz);
        if (ret != WOLFSSL_SUCCESS)
            return ret;

        *idx += (word16)_cidSz;
        return 0;
    }

    /* CID not present */
    if (wolfSSL_dtls_cid_is_enabled(ssl)) {
        ret = wolfSSL_dtls_cid_get_rx_size(ssl, &_cidSz);
        if (ret != WOLFSSL_SUCCESS)
            return ret;

        if (_cidSz != 0) {
            WOLFSSL_MSG("expecting CID, ignoring");
            return DTLS_CID_ERROR;
        }
    }

    return 0;
}

int Dtls13UnifiedHeaderCIDPresent(byte flags)
{
    return Dtls13IsUnifiedHeader(flags) && (flags & DTLS13_CID_BIT);
}

#else
#define Dtls13AddCID(a, b, c, d) 0
#define Dtls13UnifiedHeaderParseCID(a, b, c, d, e) 0
#endif /* WOLFSSL_DTLS_CID */

/**
 * dtls13RlAddCiphertextHeader() - add record layer header in the buffer
 * @ssl: ssl object
 * @out: output buffer where to put the header
 * @length: length of the record
 */
int Dtls13RlAddCiphertextHeader(WOLFSSL* ssl, byte* out, word16 length)
{
    word16 seqNumber, idx;
    byte* flags;
    int ret;

    if (out == NULL)
        return BAD_FUNC_ARG;

    if (ssl->dtls13EncryptEpoch == NULL)
        return BAD_STATE_E;

    flags = out;

    /* header fixed bits */
    *flags = DTLS13_FIXED_BITS;
    /* epoch bits */
    *flags |= Dtls13GetEpochBits(ssl->dtls13EncryptEpoch->epochNumber);

    idx = DTLS13_HDR_FLAGS_SIZE;
    ret = Dtls13AddCID(ssl, flags, out, &idx);
    if (ret != 0)
        return ret;

    /* include 16-bit seq */
    *flags |= DTLS13_SEQ_LEN_BIT;
    /* include 16-bit length */
    *flags |= DTLS13_LEN_BIT;

    seqNumber = (word16)w64GetLow32(ssl->dtls13EncryptEpoch->nextSeqNumber);
    c16toa(seqNumber, out + idx);
    idx += OPAQUE16_LEN;
    c16toa(length, out + idx);

    return 0;
}

/**
 * Dtls13HandshakeAddHeader() - add handshake layer header
 * @ssl: ssl object
 * @output: output buffer
 * @msg_type: handshake type
 * @length: length of the message
 */
int Dtls13HandshakeAddHeader(WOLFSSL* ssl, byte* output,
    enum HandShakeType msg_type, word32 length)
{
    Dtls13HandshakeHeader* hdr;

    hdr = (Dtls13HandshakeHeader*)output;

    hdr->msg_type = msg_type;
    c32to24((word32)length, hdr->length);
    c16toa(ssl->keys.dtls_handshake_number, hdr->messageSeq);

    /* send unfragmented first */
    c32to24(0, hdr->fragmentOffset);
    c32to24((word32)length, hdr->fragmentLength);

    return 0;
}

int Dtls13MinimumRecordLength(WOLFSSL* ssl)
{
    return Dtls13GetRlHeaderLength(ssl, 1) + DTLS13_MIN_CIPHERTEXT;
}

/**
 * Dtls13EncryptRecordNumber() - encrypt record number in the header
 * @ssl: ssl object
 * @hdr: header
 *
 * Further info rfc draft 43 sec 4.2.3
 */
int Dtls13EncryptRecordNumber(WOLFSSL* ssl, byte* hdr, word16 recordLength)
{
    int seqLength;
    int hdrLength;
    int cidSz;

    if (ssl == NULL || hdr == NULL)
        return BAD_FUNC_ARG;

#ifdef HAVE_NULL_CIPHER
    /* Do not encrypt record numbers with null cipher. See RFC 9150 Sec 9 */
    if (ssl->specs.bulk_cipher_algorithm == wolfssl_cipher_null)
        return 0;
#endif /*HAVE_NULL_CIPHER */

    /* we need at least a 16 bytes of ciphertext to encrypt record number see
       4.2.3*/
    if (recordLength < Dtls13MinimumRecordLength(ssl))
        return BUFFER_ERROR;

    seqLength = (*hdr & DTLS13_SEQ_LEN_BIT) ? DTLS13_SEQ_16_LEN : DTLS13_SEQ_8_LEN;

    cidSz = DtlsGetCidTxSize(ssl);
    /* header flags + seq number + CID size*/
    hdrLength = OPAQUE8_LEN + seqLength + cidSz;

    /* length present */
    if (*hdr & DTLS13_LEN_BIT)
        hdrLength += DTLS13_LEN_SIZE;

    return Dtls13EncryptDecryptRecordNumber(ssl,
        /* seq number offset */
        hdr + OPAQUE8_LEN + cidSz,
        /* seq size */
        seqLength,
        /* cipher text */
        hdr + hdrLength, PROTECT);
}

/**
 * Dtls13GetRlHeaderLength() - get record layer header length
 * @ssl: ssl object
 * @isEncrypted: whether the record will be protected or not
 *
 * returns the length of the record layer header in bytes.
 */
word16 Dtls13GetRlHeaderLength(WOLFSSL* ssl, byte isEncrypted)
{
    (void)ssl;

    if (!isEncrypted)
        return DTLS_RECORD_HEADER_SZ;

    return DTLS13_UNIFIED_HEADER_SIZE + DtlsGetCidTxSize(ssl);
}

/**
 * Dtls13GetHeadersLength() - return length of record + handshake header
 * @ssl: ssl object
 * @type: type of handshake in the message
 */
word16 Dtls13GetHeadersLength(WOLFSSL* ssl, enum HandShakeType type)
{
    byte isEncrypted;

    isEncrypted = Dtls13TypeIsEncrypted(type);

    return Dtls13GetRlHeaderLength(ssl, isEncrypted) + DTLS_HANDSHAKE_HEADER_SZ;
}

/**
 * Dtls13IsUnifiedHeader() - check if header is a DTLS unified header
 * @header_flags: first byte of the header
 *
 * Further info: dtls v1.3 draft43 section 4
 */
int Dtls13IsUnifiedHeader(byte hdrFirstByte)
{
    if (hdrFirstByte == alert || hdrFirstByte == handshake ||
        hdrFirstByte == ack)
        return 0;

    return ((hdrFirstByte & DTLS13_FIXED_BITS_MASK) == DTLS13_FIXED_BITS);
}

int Dtls13ReconstructSeqNumber(WOLFSSL* ssl, Dtls13UnifiedHdrInfo* hdrInfo,
    w64wrapper* out)
{
    word16 expectedLowBits;
    word16 seqLowBits;
    w64wrapper temp;
    word32 out32;
    word32 shift;
    word16 mask;
    byte wrap = 0;

    if (hdrInfo->seqHiPresent) {
        seqLowBits = (hdrInfo->seqHi << 8) | hdrInfo->seqLo;
        mask = 0xffff;
        shift = (1 << 16);
    }
    else {
        seqLowBits = hdrInfo->seqLo;
        mask = 0xff;
        shift = (1 << 8);
    }

    /* *out = (nextPeerSeqNumber & ~mask) | seqLowbits */
    out32 = w64GetLow32(ssl->dtls13DecryptEpoch->nextPeerSeqNumber);
    expectedLowBits = out32 & mask;
    out32 = (out32 & ~mask) | seqLowBits;
    *out = ssl->dtls13DecryptEpoch->nextPeerSeqNumber;
    w64SetLow32(out, out32);
    if (seqLowBits >= expectedLowBits) {
        if ((word32)(seqLowBits - expectedLowBits) > shift / 2) {
            temp = w64Sub32(*out, shift, &wrap);
            if (!wrap)
                *out = temp;
            return 0;
        }
    }
    else {
        /*  seqLowbits < expectedLowBits */
        if ((word32)(expectedLowBits - seqLowBits) > shift / 2) {
            temp = w64Add32(*out, shift, &wrap);
            if (!wrap)
                *out = temp;
            return 0;
        }
    }

    return 0;
}

int Dtls13ReconstructEpochNumber(WOLFSSL* ssl, byte epochBits,
    w64wrapper* epoch)
{
    w64wrapper _epoch;
    Dtls13Epoch* e;
    byte found = 0;
    int i;

    if (Dtls13GetEpochBits(ssl->dtls13PeerEpoch) == epochBits) {
        *epoch = ssl->dtls13PeerEpoch;
        return 0;
    }

    w64Zero(&_epoch);

    for (i = 0; i < DTLS13_EPOCH_SIZE; ++i) {
        e = &ssl->dtls13Epochs[i];

        if (!e->isValid)
            continue;

        /* consider only epoch that can decrypt */
        if (e->side == ENCRYPT_SIDE_ONLY)
            continue;

        if (Dtls13GetEpochBits(e->epochNumber) != epochBits)
            continue;

        if (w64GT(e->epochNumber, _epoch)) {
            found = 1;
            _epoch = e->epochNumber;
        }
    }

    if (found) {
        *epoch = _epoch;
        return 0;
    }

    return SEQUENCE_ERROR;
}

int Dtls13GetUnifiedHeaderSize(WOLFSSL* ssl, const byte input, word16* size)
{
    (void)ssl;

    if (size == NULL)
        return BAD_FUNC_ARG;

    /* flags (1) + CID + seq 8bit (1) */
    *size = OPAQUE8_LEN + DtlsGetCidRxSize(ssl) + OPAQUE8_LEN;
    if (input & DTLS13_SEQ_LEN_BIT)
        *size += OPAQUE8_LEN;
    if (input & DTLS13_LEN_BIT)
        *size += OPAQUE16_LEN;

    return 0;
}

/**
 * Dtls13ParseUnifiedRecordLayer() - parse DTLS unified header
 * @ssl: [in] ssl object
 * @input: [in] buffer where the header is
 * @inputSize: [in] size of the input buffer
 * @hdrInfo: [out] header info struct
 *
 * It parse the header and put the relevant information inside @hdrInfo. Further
 * info: draft43 section 4
 *
 * return 0 on success
 */
int Dtls13ParseUnifiedRecordLayer(WOLFSSL* ssl, const byte* input,
    word16 inputSize, Dtls13UnifiedHdrInfo* hdrInfo)
{
    byte seqLen, hasLength;
    byte* seqNum;
    byte flags;
    word16 idx;
    int ret;

    if (input == NULL || inputSize < DTLS13_HDR_FLAGS_SIZE)
        return BAD_FUNC_ARG;

    flags = *input;
    idx = DTLS13_HDR_FLAGS_SIZE;
    ret = Dtls13UnifiedHeaderParseCID(ssl, flags, input, inputSize, &idx);
    if (ret != 0)
        return ret;

    seqNum = (byte*)input + idx;
    seqLen = (flags & DTLS13_SEQ_LEN_BIT) != 0 ? DTLS13_SEQ_16_LEN
                                               : DTLS13_SEQ_8_LEN;
    hasLength = flags & DTLS13_LEN_BIT;
    hdrInfo->epochBits = flags & EE_MASK;

    idx += seqLen;

    if (inputSize < idx)
        return BUFFER_ERROR;

    if (hasLength) {
        if (inputSize < idx + DTLS13_LEN_SIZE)
            return BUFFER_ERROR;

        ato16(input + idx, &hdrInfo->recordLength);
        idx += DTLS13_LEN_SIZE;
    }
    else {
        /* length not present. The size of the record is the all the remaining
           data received with this datagram */
        hdrInfo->recordLength = inputSize - idx;
    }

    /* Do not encrypt record numbers with null cipher. See RFC 9150 Sec 9 */
    if (ssl->specs.bulk_cipher_algorithm != wolfssl_cipher_null)
    {
        /* minimum size for a dtls1.3 packet is 16 bytes (to have enough
         * ciphertext to create record number xor mask).
         * (draft 43 - Sec 4.2.3) */
        if (hdrInfo->recordLength < DTLS13_RN_MASK_SIZE)
            return LENGTH_ERROR;
        if (inputSize < idx + DTLS13_RN_MASK_SIZE)
            return BUFFER_ERROR;

        ret = Dtls13EncryptDecryptRecordNumber(ssl, seqNum, seqLen, input + idx,
            DEPROTECT);
        if (ret != 0)
            return ret;
    }

    if (seqLen == DTLS13_SEQ_16_LEN) {
        hdrInfo->seqHiPresent = 1;
        hdrInfo->seqHi = seqNum[0];
        hdrInfo->seqLo = seqNum[1];
    }
    else {
        hdrInfo->seqHiPresent = 0;
        hdrInfo->seqLo = seqNum[0];
    }

    return 0;
}

int Dtls13RecordRecvd(WOLFSSL* ssl)
{
    if (ssl->curRL.type != handshake)
        return 0;

    if (!ssl->options.dtls13SendMoreAcks)
        ssl->dtls13FastTimeout = 1;

    /* Acking happens in Dtls13RtxAddAckForCurRecord(). */
    return 0;
}

static void Dtls13RtxMoveToEndOfList(WOLFSSL* ssl, Dtls13RtxRecord** prevNext,
    Dtls13RtxRecord* r)
{
    /* already at the end */
    if (r->next == NULL)
        return;

    Dtls13RtxRecordUnlink(ssl, prevNext, r);
    /* add to the end */
    Dtls13RtxAddRecord(&ssl->dtls13Rtx, r);
}

static int Dtls13RtxSendRecords(WOLFSSL* ssl)
{
    word16 headerLength;
    Dtls13RtxRecord *r, **prevNext;
    w64wrapper seq;
    byte* output;
    int isLast;
    int sendSz;
#ifdef WOLFSSL_HAVE_MILLI_TIME
#ifdef WOLFSSL_32BIT_MILLI_TIME
    word32 now;
#else
    sword64 now;
#endif
#endif
    int ret;

    WOLFSSL_ENTER("Dtls13RtxSendBuffered");

#ifdef WOLFSSL_HAVE_MILLI_TIME
    now = TimeNowInMilliseconds();
    if (ssl->dtls13Rtx.lastRtx != 0 &&
            (word32)(now - ssl->dtls13Rtx.lastRtx) <
            (word32)DTLS13_MIN_RTX_INTERVAL) {
#ifdef WOLFSSL_DEBUG_TLS
        WOLFSSL_MSG("Avoid too fast retransmission");
#endif /* WOLFSSL_DEBUG_TLS */
        return 0;
    }
    ssl->dtls13Rtx.lastRtx = now;
#endif

    r = ssl->dtls13Rtx.rtxRecords;
    prevNext = &ssl->dtls13Rtx.rtxRecords;
    while (r != NULL) {
        isLast = r->next == NULL;
        WOLFSSL_MSG("Dtls13Rtx One Record");

        headerLength = Dtls13GetRlHeaderLength(ssl, !w64IsZero(r->epoch));

        sendSz = r->length + headerLength;

        if (!w64IsZero(r->epoch))
            sendSz += MAX_MSG_EXTRA;

        if ((word32)sendSz > WOLFSSL_MAX_16BIT) {
            return BUFFER_E;
        }

        ret = CheckAvailableSize(ssl, sendSz);
        if (ret != 0)
            return ret;

        output = GetOutputBuffer(ssl);

        XMEMCPY(output + headerLength, r->data, r->length);

        if (!w64Equal(ssl->dtls13EncryptEpoch->epochNumber, r->epoch)) {
            ret = Dtls13SetEpochKeys(ssl, r->epoch, ENCRYPT_SIDE_ONLY);
            if (ret != 0)
                return ret;
        }

        seq = ssl->dtls13EncryptEpoch->nextSeqNumber;

        ret = Dtls13SendFragment(ssl, output, (word16)sendSz, r->length + headerLength,
            (enum HandShakeType)r->handshakeType, 0,
            isLast || !ssl->options.groupMessages);
        if (ret != 0 && ret != WC_NO_ERR_TRACE(WANT_WRITE))
            return ret;

        if (r->rnIdx >= DTLS13_RETRANS_RN_SIZE)
            r->rnIdx = 0;

#ifdef WOLFSSL_DEBUG_TLS
        WOLFSSL_MSG_EX("tracking r hs: %d with seq: %ld", r->handshakeType,
            seq);
#endif /* WOLFSSL_DEBUG_TLS */

        r->seq[r->rnIdx] = seq;
        r->rnIdx++;

        if (ret == WC_NO_ERR_TRACE(WANT_WRITE)) {
            /* this fragment will be sent eventually. Move it to the end of the
               list so next time we start with a new one. */
            Dtls13RtxMoveToEndOfList(ssl, prevNext, r);
            return ret;
        }

        prevNext = &r->next;
        r = r->next;
    }

    return 0;
}

static int Dtls13RtxSendBuffered(WOLFSSL* ssl)
{
    int  ret;
    byte sendBlocked = ssl->options.sendBlocked;

    ret = Dtls13RtxSendRecords(ssl);
    /* A retransmission isn't a step of connect or accept. */
    ssl->options.sendBlocked = sendBlocked;

    return ret;
}

static int Dtls13AcceptFragmented(WOLFSSL *ssl, enum HandShakeType type)
{
    if (IsEncryptionOn(ssl, 0))
        return 1;
    if (ssl->options.side == WOLFSSL_CLIENT_END && type == server_hello)
        return 1;
#ifdef WOLFSSL_DTLS_CH_FRAG
    if (ssl->options.side == WOLFSSL_SERVER_END && type == client_hello &&
            ssl->options.dtlsStateful)
        return 1;
#endif
    return 0;
}

/* Whether the peer's hello that settles DTLS 1.3 is processed: the
 * ServerHello, or a ClientHello no HelloRetryRequest answers */
static int Dtls13HelloDone(const WOLFSSL* ssl)
{
    if (!IsAtLeastTLSv1_3(ssl->version))
        return 0;
    if (ssl->options.side == WOLFSSL_CLIENT_END)
        return ssl->options.serverState >= SERVER_HELLO_COMPLETE;
    return ssl->options.clientState >= CLIENT_HELLO_COMPLETE;
}

/* RFC 9147 4.5.2: an invalid record is discarded without an alert. Whether
 * that goes for the current record: one that did not authenticate. Not over
 * SCTP, where records are hard to forge. A stateless server drops them on its
 * own. */
int Dtls13ShouldDropInvalidRecord(WOLFSSL* ssl)
{
    return IsAtLeastTLSv1_3(ssl->version) && IsDtlsNotSctpMode(ssl) &&
        ssl->options.dtlsStateful && !IsEncryptionOn(ssl, 0);
}

/* The current record, of size bytes, is invalid. Consumes it and returns 0
 * when it is to be dropped, else returns err. */
static int Dtls13InvalidRecord(WOLFSSL* ssl, int err, word32 size,
    word32* processedSize)
{
    if (Dtls13ShouldDropInvalidRecord(ssl)) {
        WOLFSSL_MSG_EX("Dropping invalid plaintext record: %d", err);
        *processedSize = size;
        return 0;
    }
    WOLFSSL_ERROR(err);
    return err;
}

int Dtls13CheckEpoch(WOLFSSL* ssl, enum HandShakeType type)
{
    w64wrapper plainEpoch = w64From32(0x0, 0x0);
    w64wrapper hsEpoch = w64From32(0x0, DTLS13_EPOCH_HANDSHAKE);
    w64wrapper t0Epoch = w64From32(0x0, DTLS13_EPOCH_TRAFFIC0);

    if (IsAtLeastTLSv1_3(ssl->version)) {
        switch (type) {
            case client_hello:
            case server_hello:
            case hello_verify_request:
            case hello_retry_request:
            case hello_request:
                if (!w64Equal(ssl->keys.curEpoch64, plainEpoch)) {
                    WOLFSSL_MSG("Msg should be epoch 0");
                    WOLFSSL_ERROR_VERBOSE(SANITY_MSG_E);
                    return SANITY_MSG_E;
                }
                break;
            case encrypted_extensions:
            case server_key_exchange:
            case server_hello_done:
            case client_key_exchange:
                if (!w64Equal(ssl->keys.curEpoch64, hsEpoch)) {
                    if (ssl->options.side == WOLFSSL_CLIENT_END &&
                            ssl->options.serverState < SERVER_HELLO_COMPLETE) {
                        /* before processing SH we don't know which version
                         * will be negotiated.  */
                        if (!w64Equal(ssl->keys.curEpoch64, plainEpoch)) {
                            WOLFSSL_MSG("Msg should be epoch 2 or 0");
                            WOLFSSL_ERROR_VERBOSE(SANITY_MSG_E);
                            return SANITY_MSG_E;
                        }
                    }
                    else {
                        WOLFSSL_MSG("Msg should be epoch 2");
                        WOLFSSL_ERROR_VERBOSE(SANITY_MSG_E);
                        return SANITY_MSG_E;
                    }
                }
                break;
            case certificate_request:
            case certificate:
            case certificate_verify:
            case finished:
                if (!ssl->options.handShakeDone) {
                    if (!w64Equal(ssl->keys.curEpoch64, hsEpoch)) {
                        if (ssl->options.side == WOLFSSL_CLIENT_END &&
                            ssl->options.serverState < SERVER_HELLO_COMPLETE) {
                            /* before processing SH we don't know which version
                             * will be negotiated.  */
                            if (!w64Equal(ssl->keys.curEpoch64, plainEpoch)) {
                                WOLFSSL_MSG("Msg should be epoch 2 or 0");
                                WOLFSSL_ERROR_VERBOSE(SANITY_MSG_E);
                                return SANITY_MSG_E;
                            }
                        }
                        else {
                            WOLFSSL_MSG("Msg should be epoch 2");
                            WOLFSSL_ERROR_VERBOSE(SANITY_MSG_E);
                            return SANITY_MSG_E;
                        }
                    }
                }
                else {
                    /* Allow epoch 2 in case of rtx */
                    if (!w64GTE(ssl->keys.curEpoch64, hsEpoch)) {
                        WOLFSSL_MSG("Msg should be epoch 2+");
                        WOLFSSL_ERROR_VERBOSE(SANITY_MSG_E);
                        return SANITY_MSG_E;
                    }
                }
                break;
            case certificate_status:
            case change_cipher_hs:
            case key_update:
            case session_ticket:
            case request_connection_id:
            case new_connection_id:
                if (!w64GTE(ssl->keys.curEpoch64, t0Epoch)) {
                    WOLFSSL_MSG("Msg should be epoch 3+");
                    WOLFSSL_ERROR_VERBOSE(SANITY_MSG_E);
                    return SANITY_MSG_E;
                }
                break;
            case end_of_early_data:
                /* RFC 9147 5.6.1: EndOfEarlyData is not used in DTLS 1.3. Its
                 * receipt must terminate the connection with an
                 * unexpected_message alert. */
                WOLFSSL_MSG("EndOfEarlyData not valid in DTLS 1.3");
                if (!Dtls13ShouldDropInvalidRecord(ssl))
                    SendAlert(ssl, alert_fatal, unexpected_message);
                WOLFSSL_ERROR_VERBOSE(SANITY_MSG_E);
                return SANITY_MSG_E;
            case message_hash:
            case no_shake:
            default:
                WOLFSSL_MSG("Unknown message type");
                WOLFSSL_ERROR_VERBOSE(SANITY_MSG_E);
                return SANITY_MSG_E;
        }
    }
    return 0;
}

#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
/* Pool a fragment of a ClientHello whose cookie has not verified, see
 * wolfssl_local_DtlsChPoolStore(). When the cookie verifies there, the server
 * turns stateful and takes every fragment held to its receive list. A message
 * the fragment completes is processed like any other. */
static int Dtls13ChFragToPool(WOLFSSL* ssl, const byte* frag, word32 msgSz,
        word32 fragOff, word32 fragSz)
{
    DtlsMsg* out = NULL;
    byte isTls13 = 0;
    int ret;

    WOLFSSL_MSG("Buffering fragment of an unverified ClientHello");
    ret = wolfssl_local_DtlsChPoolStore(&ssl->ctx->dtlsChPool, ssl->ctx->heap,
        &ssl->buffers.dtlsCtx.peer, ssl->keys.dtls_peer_handshake_number,
        frag, msgSz, fragOff, fragSz, ssl->heap, &out, ssl, &isTls13);
    /* The entry is gone: nothing of this peer is held */
    if (ret == WC_NO_ERR_TRACE(INVALID_PARAMETER))
        return Dtls13ChBadCookie(ssl);
    if (out != NULL && !out->ready) {
        /* The head verified. Stateful before the entry moves, as on a whole
         * message */
        ClientHelloStatelessCommit(ssl, isTls13);
        /* The receive list is empty until here: the entry fits */
        DtlsMsgRxListInsert(ssl, out);
        /* This record's fragment is part of the head */
        Dtls13RtxAddAckForCurRecord(ssl);
        WOLFSSL_MSG("ClientHello verified from its pooled head");
        ret = DtlsChGoodCb(ssl);
        if (ret != 0)
            return ret;
    }
    else if (out != NULL)
        DtlsMsgRxListInsert(ssl, out);
    if (Dtls13NextMessageComplete(ssl))
        return Dtls13ProcessBufferedMessages(ssl);
    return 0;
}
#endif /* WOLFSSL_DTLS_CH_FRAG && !NO_WOLFSSL_SERVER */

/**
 * _Dtls13HandshakeRecv() - process a handshake message. Deal with
 * fragmentation if needed
 * @ssl: [in] ssl object
 * @input: [in] input buffer
 * @size: [in] input buffer size
 * @processedSize: [out] number of bytes processed
 *
 * returns 0 on success
 */
static int _Dtls13HandshakeRecv(WOLFSSL* ssl, byte* input, word32 size,
    word32* processedSize)
{
    word32 fragOff, fragLength;
    byte isComplete, isFirst;
    byte usingAsyncCrypto;
    word32 messageLength;
    byte handshakeType;
    byte implicitAck;
    word32 idx;
    int ret;

    idx = 0;
    implicitAck = 0;
    ret = GetDtlsHandShakeHeader(ssl, input, &idx, &handshakeType,
        &messageLength, &fragOff, &fragLength, size);
    if (ret != 0)
        return Dtls13InvalidRecord(ssl, PARSE_ERROR, size, processedSize);

    /* Need idx + fragLength as we don't advance the inputBuffer idx value */
    ret = EarlySanityCheckMsgReceived(ssl, handshakeType, idx + fragLength);
    if (ret != 0)
        return Dtls13InvalidRecord(ssl, ret, size, processedSize);

    ret = Dtls13CheckEpoch(ssl, (enum HandShakeType)handshakeType);
    /* The type does not belong in this record's epoch */
    if (ret != 0)
        return Dtls13InvalidRecord(ssl, ret, size, processedSize);

    if (ssl->options.side == WOLFSSL_SERVER_END &&
            ssl->options.acceptState < TLS13_ACCEPT_FIRST_REPLY_DONE) {
        if (handshakeType != client_hello) {
            WOLFSSL_MSG("Ignoring other messages before we verify a ClientHello");
            *processedSize = size;
            return 0;
        }
        if (!ssl->options.dtlsStateful) {
            /* To be able to operate in stateless mode, we assume the
             * ClientHello is in order and we use its Handshake Message number
             * and Sequence Number for our Tx. */
            ssl->keys.dtls_expected_peer_handshake_number =
                ssl->keys.dtls_handshake_number =
                    ssl->keys.dtls_peer_handshake_number;
            ssl->dtls13Epochs[0].nextSeqNumber = ssl->keys.curSeq;
        }
    }

    if (idx + fragLength > size) {
        return Dtls13InvalidRecord(ssl, INCOMPLETE_DATA, size,
            processedSize);
    }

    /* Cap the handshake message size before it can be buffered for reassembly,
     * matching the DTLSv1.2 path (DoDtlsHandShakeMsg()). RFC 9147 Sec 4.5.2
     * says invalid records SHOULD be silently discarded, so only error out once
     * the record is authenticated (received in an encrypted epoch); a plaintext
     * message is just dropped. */
    if (messageLength > MAX_HANDSHAKE_SZ) {
        WOLFSSL_MSG("Handshake message too large");
        if (IsEncryptionOn(ssl, 0)) {
            WOLFSSL_ERROR_VERBOSE(HANDSHAKE_SIZE_ERROR);
            return HANDSHAKE_SIZE_ERROR;
        }
        *processedSize = idx + fragLength;
        return 0;
    }

    /* A fragment reaching past the end of its message: like the size cap,
     * error out only on an authenticated record. */
    if (fragOff + fragLength > messageLength) {
        WOLFSSL_MSG("Fragment outside of the handshake message");
        if (IsEncryptionOn(ssl, 0)) {
            WOLFSSL_ERROR_VERBOSE(LENGTH_ERROR);
            return LENGTH_ERROR;
        }
        *processedSize = idx + fragLength;
        return 0;
    }

    /* A server opens with a ServerHello, or with a HelloVerifyRequest when
     * DTLS 1.2 is an option. A client drops any other plaintext message
     * numbered as that one. */
    if (ssl->options.side == WOLFSSL_CLIENT_END &&
            ssl->options.serverState < SERVER_HELLO_COMPLETE &&
            ssl->keys.dtls_peer_handshake_number ==
                ssl->keys.dtls_expected_peer_handshake_number &&
            handshakeType != server_hello &&
#ifndef WOLFSSL_NO_TLS12
            handshakeType != hello_verify_request &&
#endif
            Dtls13ShouldDropInvalidRecord(ssl)) {
        WOLFSSL_MSG("Dropping plaintext message: not a ServerHello");
        *processedSize = idx + fragLength;
        return 0;
    }

    /* The hello that settles DTLS 1.3 is the last message its sender has in
     * the clear: the ServerHello, and the ClientHello it answers. Drop what
     * follows it there. */
    if (!IsEncryptionOn(ssl, 0) && Dtls13HelloDone(ssl)) {
        WOLFSSL_MSG("Dropping plaintext message: after the hello");
        *processedSize = idx + fragLength;
        return 0;
    }

    ret = Dtls13RtxMsgRecvd(ssl, (enum HandShakeType)handshakeType, fragOff,
        &implicitAck);
    if (ret != 0)
        return ret;

    if (ssl->keys.dtls_peer_handshake_number <
        ssl->keys.dtls_expected_peer_handshake_number) {

#ifdef WOLFSSL_DEBUG_TLS
        WOLFSSL_MSG(
            "DTLS1.3 retransmission detected - discard and schedule a rtx");
#endif /* WOLFSSL_DEBUG_TLS */

        /* ignore the message */
        *processedSize = idx + fragLength;

        return 0;
    }

    isFirst = fragOff == 0;
    isComplete = isFirst && fragLength == messageLength;

#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    /* A fragment of a ClientHello whose cookie has not verified */
    if (!isComplete &&
            Dtls13ChBeforeCookie(ssl, (enum HandShakeType)handshakeType)) {
        if (Dtls13ChPooled(ssl)) {
            *processedSize = idx + fragLength;
            return Dtls13ChFragToPool(ssl, input + idx, messageLength,
                fragOff, fragLength);
        }
        /* A server that pools nothing judges a first fragment as it arrives
         * and holds nothing before one verifies */
        if (!isFirst) {
            *processedSize = idx + fragLength;
            return 0;
        }
        ret = DoClientHelloStateless(ssl, input + idx, fragLength,
            messageLength);
        if (ret != 0) {
            /* A bad cookie, or none in this fragment */
            *processedSize = idx + fragLength;
            if (ret == WC_NO_ERR_TRACE(INVALID_PARAMETER))
                return Dtls13ChBadCookie(ssl);
            return 0;
        }
        /* Stateful from here on, a DTLS 1.2 ClientHello included: the
         * fragment is stored below like any other. Not consumed when the
         * callback stops the handshake here. */
        ret = DtlsChGoodCb(ssl);
        if (ret != 0)
            return ret;
        WOLFSSL_MSG("ClientHello fragment verified");
    }
    else
#endif
    if (!isComplete &&
            !Dtls13AcceptFragmented(ssl, (enum HandShakeType)handshakeType)) {
#ifdef WOLFSSL_DEBUG_TLS
        WOLFSSL_MSG("DTLS1.3 not accepting fragmented plaintext message");
#endif /* WOLFSSL_DEBUG_TLS */
        /* ignore the message */
        *processedSize = idx + fragLength;
        return 0;
    }

    usingAsyncCrypto = ssl->devId != INVALID_DEVID;

    /* store the message if any of the following: (a) incomplete message, (b)
     * out of order message or (c) if using async crypto. In (c) the processing
     * of the message can return WC_PENDING_E, it's easier to handle this error
     * if the message is stored in the buffer.
     */
    if (!isComplete ||
        ssl->keys.dtls_peer_handshake_number >
            ssl->keys.dtls_expected_peer_handshake_number ||
        usingAsyncCrypto) {
        wolfssl_local_DtlsMsgListPurge(ssl);
        ret = DtlsMsgStore(ssl, (word16)w64GetLow32(ssl->keys.curEpoch64),
            ssl->keys.dtls_peer_handshake_number,
            input + DTLS_HANDSHAKE_HEADER_SZ, messageLength, handshakeType,
            fragOff, fragLength, ssl->heap);
        if (ret < 0)
            return ret;
        /* Only ack a fragment we really buffered: the peer does not resend an
         * acknowledged record. */
        if (ret == 0)
            Dtls13RtxAddAckForCurRecord(ssl);

        *processedSize = idx + fragLength;
        if (Dtls13NextMessageComplete(ssl))
            return Dtls13ProcessBufferedMessages(ssl);

        return 0;
    }

    ret = DoTls13HandShakeMsgType(ssl, input, &idx, handshakeType,
        messageLength, size);
    *processedSize = idx;
#ifdef WOLFSSL_HAVE_HS_SUSPEND
    /* The retry parses a blocked message again from its DTLS header. */
    if (IsHsSuspendErr(ret))
        *processedSize = 0;
#endif
    /* on WANT_WRITE the msg was processed, proceed even if buffered */
    if (ret != 0 && ret != WC_NO_ERR_TRACE(WANT_WRITE))
        return ret;

    if (!implicitAck)
        Dtls13RtxAddAckForCurRecord(ssl);

    Dtls13MsgWasProcessed(ssl, (enum HandShakeType)handshakeType);

    /* check if we have buffered some message */
    if (ret == 0 && Dtls13NextMessageComplete(ssl))
        return Dtls13ProcessBufferedMessages(ssl);

    return ret;
}

/**
 * wolfssl_local_Dtls13HandshakeRecv() - process the handshake message at
 * *inOutIdx in the input buffer
 * @ssl: [in] ssl object
 * @input: [in] input buffer
 * @inOutIdx: [in/out] offset of the message, advanced by the bytes processed
 * @totalSz: [in] offset of the end of the data in the input buffer
 *
 * returns 0 on success
 */
int wolfssl_local_Dtls13HandshakeRecv(WOLFSSL* ssl, byte* input,
    word32* inOutIdx, word32 totalSz)
{
    word32 maxSize, processedSize = 0;
    byte* message;
    int ret;

    message = input + *inOutIdx;
    maxSize = totalSz - *inOutIdx;

    ret = _Dtls13HandshakeRecv(ssl, message, maxSize, &processedSize);

    *inOutIdx += processedSize;

    return ret;
}

/**
 * Dtls13FragmentsContinue() - keep sending pending fragments
 * @ssl: ssl object
 */
int Dtls13FragmentsContinue(WOLFSSL* ssl)
{
    int ret;

    if (ssl->dtls13EncryptEpoch == NULL)
        return BAD_STATE_E;

    /* The epoch may have changed since the message was started. */
    if (!w64Equal(ssl->dtls13EncryptEpoch->epochNumber, ssl->dtls13FragEpoch)) {
        ret = Dtls13SetEpochKeys(ssl, ssl->dtls13FragEpoch, ENCRYPT_SIDE_ONLY);
        if (ret != 0) {
            Dtls13FreeFragmentsBuffer(ssl);
            return ret;
        }
    }

    ret = Dtls13SendFragmentedInternal(ssl);
    if (ret == 0)
        ssl->keys.dtls_handshake_number++;

    return ret;
}

/**
 * Dtls13AddHeaders() - setup handshake header
 * @output: output buffer at the start of the record
 * @length: length of the full message, included headers
 * @hsType: handshake type
 * @ssl: ssl object
 *
 * This function add the handshake headers and leaves space for the record
 * layer. The real record layer will be added in dtls_send() for unprotected
 * messages and in BuildTls13message() for protected messages.
 *
 * returns 0 on success, -1 otherwise
 */
int Dtls13AddHeaders(byte* output, word32 length, enum HandShakeType hsType,
    WOLFSSL* ssl)
{
    word16 handshakeOffset;
    byte isEncrypted;

    isEncrypted = Dtls13TypeIsEncrypted(hsType);
    handshakeOffset = Dtls13GetRlHeaderLength(ssl, isEncrypted);

    /* The record header is placed by either Dtls13HandshakeSend() or
       BuildTls13Message() */

    return Dtls13HandshakeAddHeader(ssl, output + handshakeOffset, hsType,
        length);
}

/**
 * Dtls13HandshakeSend() - send an handshake message. Fragment if necessary.
 *
 * @ssl: ssl object
 * @message: message where the buffer is in. Handshake header already in place.
 * @output_size: size of the @message buffer
 * @length: length of the message including headers
 * @handshakeType: handshake type of the message
 * @hashOutput: if true add the message to the transcript hash
 *
 */
int Dtls13HandshakeSend(WOLFSSL* ssl, byte* message, word16 outputSize,
    word16 length, enum HandShakeType handshakeType, int hashOutput)
{
    int maxFrag;
    int maxLen;
    int ret;

    if (ssl->dtls13EncryptEpoch == NULL)
        return BAD_STATE_E;

    /* if we are here, the message is built */
    ssl->options.buildingMsg = 0;

    /* message_seq cannot wrap otherwise old messages could be received */
    if (ssl->keys.dtls_handshake_number == WOLFSSL_MAX_16BIT) {
        WOLFSSL_MSG("DTLS 1.3 handshake message_seq would wrap");
        WOLFSSL_ERROR_VERBOSE(DTLS_MSG_SEQUENCE_E);
        return DTLS_MSG_SEQUENCE_E;
    }

    if (!ssl->options.handShakeDone) {

        /* during the handshake, if we are sending a new flight, we can flush
           our ACK list. When sending client
           [certificate/certificate_verify]/finished flight, we may flush an ACK
           for a newSessionticket message, sent by the server just after sending
           its finished message. This should not be a problem. That message
           arrived out-of-order (before the server finished) so likely an ACK
           was already sent. In the worst case we will ACK the server
           retranmission*/
        if (handshakeType == certificate || handshakeType == finished ||
            handshakeType == server_hello || handshakeType == client_hello ||
            handshakeType == hello_retry_request)
            Dtls13RtxFlushAcks(ssl);
    }

    /* we want to send always with the highest epoch  */
    if (!w64Equal(ssl->dtls13EncryptEpoch->epochNumber, ssl->dtls13Epoch)) {
        ret = Dtls13SetEpochKeys(ssl, ssl->dtls13Epoch, ENCRYPT_SIDE_ONLY);
        if (ret != 0)
            return ret;
    }

    maxFrag = wolfssl_local_GetMaxPlaintextSize(ssl);
    maxLen = length - Dtls13GetRlHeaderLength(ssl,
        Dtls13TypeIsEncrypted(handshakeType));

    if (handshakeType == key_update) {
        ssl->dtls13WaitKeyUpdateAck = 1;
#ifdef HAVE_WRITE_DUP
        /* Notify the read side so it can watch for the ACK on our behalf. */
        if (ssl->dupWrite != NULL && ssl->dupSide == WRITE_DUP_SIDE) {
            if (wc_LockMutex(&ssl->dupWrite->dupMutex) != 0)
                return BAD_MUTEX_E;
            ssl->dupWrite->keyUpdateEpoch = ssl->dtls13Epoch;
            ssl->dupWrite->keyUpdateSeq =
                ssl->dtls13EncryptEpoch->nextSeqNumber;
            ssl->dupWrite->keyUpdateWaiting = 1;
            wc_UnLockMutex(&ssl->dupWrite->dupMutex);
        }
#endif /* HAVE_WRITE_DUP */
    }

    if (maxLen <= maxFrag) {
        ret = Dtls13SendOneFragmentRtx(ssl, handshakeType, outputSize, message,
            length, hashOutput);
        if (ret == 0 || ret == WC_NO_ERR_TRACE(WANT_WRITE))
            ssl->keys.dtls_handshake_number++;
    }
    else {
        ret = Dtls13SendFragmented(ssl, message, length, handshakeType,
            hashOutput);
        if (ret == 0)
            ssl->keys.dtls_handshake_number++;
    }

    return ret;
}

#define SN_LABEL_SZ 2
static const byte snLabel[SN_LABEL_SZ + 1] = "sn";

/**
 * Dtls13DeriveSnKeys() - derive the key used to encrypt the record number
 * @ssl: ssl object
 * @provision: which side (CLIENT or SERVER) to provision
 */
int Dtls13DeriveSnKeys(WOLFSSL* ssl, int provision)
{
    int ret = 0;
    WC_DECLARE_VAR(key_dig, byte, MAX_PRF_DIG, ssl->heap);
    WC_ALLOC_VAR_EX(key_dig, byte, MAX_PRF_DIG, ssl->heap, DYNAMIC_TYPE_DIGEST,
                    return MEMORY_E);

    if (provision & PROVISION_CLIENT) {
        WOLFSSL_MSG("Derive SN Client key");
        ret = Tls13DeriveKey(ssl, key_dig, ssl->specs.key_size,
            ssl->clientSecret, snLabel, SN_LABEL_SZ, ssl->specs.mac_algorithm,
            0, WOLFSSL_CLIENT_END);
        if (ret != 0)
            goto end;

        XMEMCPY(ssl->keys.client_sn_key, key_dig, ssl->specs.key_size);
    }

    if (provision & PROVISION_SERVER) {
        WOLFSSL_MSG("Derive SN Server key");
        ret = Tls13DeriveKey(ssl, key_dig, ssl->specs.key_size,
            ssl->serverSecret, snLabel, SN_LABEL_SZ, ssl->specs.mac_algorithm,
            0, WOLFSSL_SERVER_END);
        if (ret != 0)
            goto end;

        XMEMCPY(ssl->keys.server_sn_key, key_dig, ssl->specs.key_size);
    }

end:
    ForceZero(key_dig, MAX_PRF_DIG);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(key_dig, MAX_PRF_DIG);
#endif
    WC_FREE_VAR_EX(key_dig, ssl->heap, DYNAMIC_TYPE_DIGEST);
    return ret;
}

static int Dtls13InitAesCipher(WOLFSSL* ssl, RecordNumberCiphers* cipher,
    const byte* key, word16 keySize)
{
    int ret;
    if (cipher->aes == NULL) {
        cipher->aes = WC_ALLOC_AES(ssl->heap);
        if (cipher->aes == NULL)
            return MEMORY_E;
    }
    else {
        wc_AesFree(cipher->aes);
    }

    XMEMSET(cipher->aes, 0, sizeof(*cipher->aes));

    ret = wc_AesInit(cipher->aes, ssl->heap, INVALID_DEVID);
    if (ret != 0) {
        WC_FREE_AES(cipher->aes, ssl->heap);
        cipher->aes = NULL;
        return ret;
    }

    ret = wc_AesSetKey(cipher->aes, key, keySize, NULL, AES_ENCRYPTION);
    if (ret != 0) {
        wc_AesFree(cipher->aes);
        WC_FREE_AES(cipher->aes, ssl->heap);
        cipher->aes = NULL;
    }

    return ret;
}

#ifdef HAVE_CHACHA
static int Dtls13InitChaChaCipher(RecordNumberCiphers* c, byte* key,
    word16 keySize, void* heap)
{
    int ret;
    (void)heap;

    if (c->chacha == NULL) {
        c->chacha = (ChaCha*)XMALLOC(sizeof(ChaCha), heap, DYNAMIC_TYPE_CIPHER);

        if (c->chacha == NULL)
            return MEMORY_E;
    }

    ret = wc_Chacha_SetKey(c->chacha, key, keySize);
    if (ret != 0) {
        ForceZero(c->chacha, sizeof(ChaCha));
        XFREE(c->chacha, heap, DYNAMIC_TYPE_CIPHER);
        c->chacha = NULL;
    }

    return ret;
}
#endif /* HAVE_CHACHA */

struct Dtls13Epoch* Dtls13GetEpoch(WOLFSSL* ssl, w64wrapper epochNumber)
{
    Dtls13Epoch* e;
    int i;

    for (i = 0; i < DTLS13_EPOCH_SIZE; ++i) {
        e = &ssl->dtls13Epochs[i];
        if (w64Equal(e->epochNumber, epochNumber) && e->isValid)
            return e;
    }

    return NULL;
}

void Dtls13SetOlderEpochSide(WOLFSSL* ssl, w64wrapper epochNumber,
                                    int side)
{
    Dtls13Epoch* e;
    int i;

    for (i = 0; i < DTLS13_EPOCH_SIZE; ++i) {
        e = &ssl->dtls13Epochs[i];
        if (e->isValid && w64LT(e->epochNumber, epochNumber)) {
            e->side = (byte)side;
        }
    }
}

static void Dtls13EpochCopyKeys(WOLFSSL* ssl, Dtls13Epoch* e, Keys* k, int side)
{
    byte clientWrite, serverWrite;
    byte enc, dec;

    WOLFSSL_ENTER("Dtls13EpochCopyKeys");

    clientWrite = serverWrite = 0;
    enc = dec = 0;
    switch (side) {

    case ENCRYPT_SIDE_ONLY:
        if (ssl->options.side == WOLFSSL_CLIENT_END)
            clientWrite = 1;
        if (ssl->options.side == WOLFSSL_SERVER_END)
            serverWrite = 1;
        enc = 1;
        break;

    case DECRYPT_SIDE_ONLY:
        if (ssl->options.side == WOLFSSL_CLIENT_END)
            serverWrite = 1;
        if (ssl->options.side == WOLFSSL_SERVER_END)
            clientWrite = 1;
        dec = 1;
        break;

    case ENCRYPT_AND_DECRYPT_SIDE:
        clientWrite = serverWrite = 1;
        enc = dec = 1;
        break;
    }

    if (clientWrite) {
        XMEMCPY(e->client_write_key, k->client_write_key,
            sizeof(e->client_write_key));

        XMEMCPY(e->client_write_IV, k->client_write_IV,
            sizeof(e->client_write_IV));

        XMEMCPY(e->client_sn_key, k->client_sn_key, sizeof(e->client_sn_key));
    }

    if (serverWrite) {
        XMEMCPY(e->server_write_key, k->server_write_key,
            sizeof(e->server_write_key));
        XMEMCPY(e->server_write_IV, k->server_write_IV,
            sizeof(e->server_write_IV));
        XMEMCPY(e->server_sn_key, k->server_sn_key, sizeof(e->server_sn_key));
    }

    if (enc)
        XMEMCPY(e->aead_enc_imp_IV, k->aead_enc_imp_IV,
            sizeof(e->aead_enc_imp_IV));

    if (dec)
        XMEMCPY(e->aead_dec_imp_IV, k->aead_dec_imp_IV,
            sizeof(e->aead_dec_imp_IV));
}

/* For storing the sequence number we use a word32[2] array here, instead of
   word64. This is to reuse existing code */
int Dtls13GetSeq(WOLFSSL* ssl, int order, word32* seq, byte increment)
{
    w64wrapper* nativeSeq;

    if (order == PEER_ORDER) {
        nativeSeq = &ssl->keys.curSeq;
        /* never increment seq number for current record. In DTLS seq number are
           explicit */
        increment = 0;
    }
    else if (order == CUR_ORDER) {

        if (ssl->dtls13EncryptEpoch == NULL) {
            return BAD_STATE_E;
        }

        nativeSeq = &ssl->dtls13EncryptEpoch->nextSeqNumber;
    }
    else {
        return BAD_FUNC_ARG;
    }

    seq[0] = w64GetHigh32(*nativeSeq);
    seq[1] = w64GetLow32(*nativeSeq);

#ifdef WOLFSSL_DEBUG_TLS
    WOLFSSL_MSG_EX("Dtls13GetSeq(): using seq: %ld", *nativeSeq);
#endif /* WOLFSSL_DEBUG_TLS */

    if (increment) {
        w64Increment(nativeSeq);

        /* seq number wrapped up */
        if (w64IsZero(*nativeSeq))
            return BAD_STATE_E;
    }

    return 0;
}

static Dtls13Epoch* Dtls13NewEpochSlot(WOLFSSL* ssl)
{
    Dtls13Epoch *e, *oldest = NULL;
    w64wrapper oldestNumber, prevPeerEpoch;
    int i;

    oldestNumber = w64From32((word32)-1, (word32)-1);
    oldest = NULL;

    /* local peer advances the remote peer epoch when receiving KeyUpdate but
     * the remote peer advances its own sending epoch only after receiving our
     * ACK. Preserve peer epoch - 1 in case the ACK gets lost */
    prevPeerEpoch = ssl->dtls13PeerEpoch;
    if (!w64IsZero(prevPeerEpoch))
        w64Decrement(&prevPeerEpoch);

    for (i = 0; i < DTLS13_EPOCH_SIZE; ++i) {
        e = &ssl->dtls13Epochs[i];
        if (!e->isValid)
            return e;

        if (!w64Equal(e->epochNumber, ssl->dtls13Epoch) &&
            !w64Equal(e->epochNumber, ssl->dtls13PeerEpoch) &&
            !w64Equal(e->epochNumber, prevPeerEpoch) &&
            w64LT(e->epochNumber, oldestNumber)) {
            oldest = e;
            oldestNumber = e->epochNumber;
        }
    }

    if (oldest == NULL)
        return NULL;

    e = oldest;

#ifdef WOLFSSL_DEBUG_TLS
    WOLFSSL_MSG_EX("Delete epoch: %d", e->epochNumber);
#endif /* WOLFSSL_DEBUG_TLS */

    /* invalidate dtls13DecryptEpoch if pointing to the evicted slot */
    if (ssl->dtls13DecryptEpoch == e)
        ssl->dtls13DecryptEpoch = NULL;

    /* The slot we are reusing holds the previous epoch's symmetric keys, IVs,
     * and sn-keys; use ForceZero so the wipe cannot be elided by the
     * optimizer when the slot is later overwritten. */
    ForceZero(e, sizeof(*e));

    return e;
}

int wolfssl_local_Dtls13NewEpoch(WOLFSSL* ssl, w64wrapper epochNumber, int side)
{
    Dtls13Epoch* e;

#ifdef WOLFSSL_DEBUG_TLS
    WOLFSSL_MSG_EX("New epoch: %d", w64GetLow32(epochNumber));
#endif /* WOLFSSL_DEBUG_TLS */

    e = Dtls13GetEpoch(ssl, epochNumber);
    if (e == NULL) {
        e = Dtls13NewEpochSlot(ssl);
        if (e == NULL)
            return BAD_STATE_E;
    }

    Dtls13EpochCopyKeys(ssl, e, &ssl->keys, side);

    if (!e->isValid) {
        /* fresh epoch, initialize fields */
        e->epochNumber = epochNumber;
        e->isValid = 1;
        e->side = (byte)side;
    }
    else if (e->side != side) {
        /* epoch used for the other side already. update side */
        e->side = ENCRYPT_AND_DECRYPT_SIDE;
    }

    /* Once handshake is done. Mark epochs older than the last one as encrypt
     * only so that they can't be used for decryption. */
    if (ssl->options.handShakeDone && (e->side == ENCRYPT_AND_DECRYPT_SIDE ||
            e->side == DECRYPT_SIDE_ONLY)) {
        w64Decrement(&epochNumber);
        Dtls13SetOlderEpochSide(ssl, epochNumber, ENCRYPT_SIDE_ONLY);
    }

    return 0;
}

int Dtls13SetEpochKeys(WOLFSSL* ssl, w64wrapper epochNumber,
    enum encrypt_side side)
{
    byte clientWrite, serverWrite;
    Dtls13Epoch* e;
    byte enc, dec;

    WOLFSSL_ENTER("Dtls13SetEpochKeys");

    clientWrite = serverWrite = 0;
    enc = dec = 0;
    switch (side) {

    case ENCRYPT_SIDE_ONLY:
        if (ssl->options.side == WOLFSSL_CLIENT_END)
            clientWrite = 1;
        if (ssl->options.side == WOLFSSL_SERVER_END)
            serverWrite = 1;
        enc = 1;
        break;

    case DECRYPT_SIDE_ONLY:
        if (ssl->options.side == WOLFSSL_CLIENT_END)
            serverWrite = 1;
        if (ssl->options.side == WOLFSSL_SERVER_END)
            clientWrite = 1;
        dec = 1;
        break;

    case ENCRYPT_AND_DECRYPT_SIDE:
        clientWrite = serverWrite = 1;
        enc = dec = 1;
        break;
    }

    e = Dtls13GetEpoch(ssl, epochNumber);
    /* we don't have the requested key */
    if (e == NULL)
        return BAD_STATE_E;

    if (e->side != ENCRYPT_AND_DECRYPT_SIDE && e->side != side)
        return BAD_STATE_E;

    if (enc)
        ssl->dtls13EncryptEpoch = e;
    if (dec)
        ssl->dtls13DecryptEpoch = e;

    /* epoch 0 has no key to copy */
    if (w64IsZero(epochNumber))
        return 0;

    if (clientWrite) {
        XMEMCPY(ssl->keys.client_write_key, e->client_write_key,
            sizeof(ssl->keys.client_write_key));

        XMEMCPY(ssl->keys.client_write_IV, e->client_write_IV,
            sizeof(ssl->keys.client_write_IV));

        XMEMCPY(ssl->keys.client_sn_key, e->client_sn_key,
            sizeof(ssl->keys.client_sn_key));
    }

    if (serverWrite) {
        XMEMCPY(ssl->keys.server_write_key, e->server_write_key,
            sizeof(ssl->keys.server_write_key));

        XMEMCPY(ssl->keys.server_write_IV, e->server_write_IV,
            sizeof(ssl->keys.server_write_IV));

        XMEMCPY(ssl->keys.server_sn_key, e->server_sn_key,
            sizeof(ssl->keys.server_sn_key));
    }

    if (enc)
        XMEMCPY(ssl->keys.aead_enc_imp_IV, e->aead_enc_imp_IV,
            sizeof(ssl->keys.aead_enc_imp_IV));
    if (dec)
        XMEMCPY(ssl->keys.aead_dec_imp_IV, e->aead_dec_imp_IV,
            sizeof(ssl->keys.aead_dec_imp_IV));

    return SetKeysSide(ssl, side);
}

int Dtls13SetRecordNumberKeys(WOLFSSL* ssl, enum encrypt_side side)
{
    RecordNumberCiphers* enc = NULL;
    RecordNumberCiphers* dec = NULL;
    byte *encKey = NULL, *decKey = NULL;
    int ret;

    if (ssl == NULL) {
        return BAD_FUNC_ARG;
    }

    switch (side) {
    case ENCRYPT_SIDE_ONLY:
        enc = &ssl->dtlsRecordNumberEncrypt;
        break;
    case DECRYPT_SIDE_ONLY:
        dec = &ssl->dtlsRecordNumberDecrypt;
        break;
    case ENCRYPT_AND_DECRYPT_SIDE:
        enc = &ssl->dtlsRecordNumberEncrypt;
        dec = &ssl->dtlsRecordNumberDecrypt;
        break;
    }

    if (enc) {
        if (ssl->options.side == WOLFSSL_CLIENT_END)
            encKey = ssl->keys.client_sn_key;
        else
            encKey = ssl->keys.server_sn_key;
    }

    if (dec) {
        if (ssl->options.side == WOLFSSL_CLIENT_END)
            decKey = ssl->keys.server_sn_key;
        else
            decKey = ssl->keys.client_sn_key;
    }

    /* DTLSv1.3 supports only AEAD algorithm.  */
#if defined(BUILD_AESGCM) || defined(HAVE_AESCCM)
    if (ssl->specs.bulk_cipher_algorithm == wolfssl_aes_gcm ||
        ssl->specs.bulk_cipher_algorithm == wolfssl_aes_ccm) {

        if (enc) {
            ret = Dtls13InitAesCipher(ssl, enc, encKey, ssl->specs.key_size);
            if (ret != 0)
                return ret;
#ifdef WOLFSSL_DEBUG_TLS
            WOLFSSL_DEBUG_TLS_SECRET(
                "Provisioning AES Record Number enc key:", encKey,
                ssl->specs.key_size);
#endif /* WOLFSSL_DEBUG_TLS */
        }

        if (dec) {
            ret = Dtls13InitAesCipher(ssl, dec, decKey, ssl->specs.key_size);
            if (ret != 0)
                return ret;
#ifdef WOLFSSL_DEBUG_TLS
            WOLFSSL_DEBUG_TLS_SECRET(
                "Provisioning AES Record Number dec key:", decKey,
                ssl->specs.key_size);
#endif /* WOLFSSL_DEBUG_TLS */
        }

        return 0;
    }
#endif /* BUILD_AESGCM || HAVE_AESCCM */

#ifdef HAVE_CHACHA
    if (ssl->specs.bulk_cipher_algorithm == wolfssl_chacha) {
        if (enc) {
            ret = Dtls13InitChaChaCipher(enc, encKey, ssl->specs.key_size,
                ssl->heap);
            if (ret != 0)
                return ret;
#ifdef WOLFSSL_DEBUG_TLS
            WOLFSSL_DEBUG_TLS_SECRET(
                "Provisioning CHACHA Record Number enc key:", encKey,
                ssl->specs.key_size);
#endif /* WOLFSSL_DEBUG_TLS */
        }

        if (dec) {
            ret = Dtls13InitChaChaCipher(dec, decKey, ssl->specs.key_size,
                ssl->heap);
            if (ret != 0)
                return ret;
#ifdef WOLFSSL_DEBUG_TLS
            WOLFSSL_DEBUG_TLS_SECRET(
                "Provisioning CHACHA Record Number dec key:", decKey,
                ssl->specs.key_size);
#endif /* WOLFSSL_DEBUG_TLS */
        }

        return 0;
    }
#endif /* HAVE_CHACHA */

#ifdef HAVE_NULL_CIPHER
    if (ssl->specs.bulk_cipher_algorithm == wolfssl_cipher_null) {
#ifdef WOLFSSL_DEBUG_TLS
        WOLFSSL_MSG("Skipping Record Number key provisioning with null cipher");
#endif /* WOLFSSL_DEBUG_TLS */
        return 0;
    }
#endif /* HAVE_NULL_CIPHER */

    return NOT_COMPILED_IN;
}

#ifdef WOLFSSL_SESSION_EXPORT
/* Derive the key material of an imported epoch from the traffic secret held in
 * ssl->clientSecret/serverSecret, imported from the TLS 1.3 section the blob
 * carries ahead of the epochs, so that none of it has to be serialized. */
static int Dtls13DeriveEpochKeys(WOLFSSL* ssl, Dtls13Epoch* e, int side)
{
    int provision;
    int ret;

    if (ssl->specs.key_size > MAX_SYM_KEY_SIZE ||
            ssl->specs.iv_size > MAX_WRITE_IV_SZ)
        return BAD_STATE_E;

    if (side == ENCRYPT_AND_DECRYPT_SIDE)
        provision = PROVISION_CLIENT_SERVER;
    else
        provision = ((ssl->options.side != WOLFSSL_CLIENT_END) ^
                     (side == ENCRYPT_SIDE_ONLY)) ? PROVISION_CLIENT :
                                                    PROVISION_SERVER;

    ret = Tls13DeriveRecordKeys(ssl, provision);
    if (ret != 0)
        return ret;

    /* fills in the implicit AEAD IVs from the write IVs */
    ret = SetKeysSide(ssl, (enum encrypt_side)side);
    if (ret != 0)
        return ret;

    Dtls13EpochCopyKeys(ssl, e, &ssl->keys, side);

    return 0;
}

/* Serialize the write key, record number key and write IV of the direction the
 * peer sends in. Only the previous peer epoch needs this, its keys being the
 * one set that can not be derived again on import.
 * Returns the number of bytes written to 'exp' or a negative value. */
static int Dtls13ExportEpochKeys(const WOLFSSL* ssl, const Dtls13Epoch* e,
    byte* exp, word32 len)
{
    const byte *writeKey, *writeIV, *snKey;
    word32 idx = 0;
    byte keySz, ivSz;

    if (ssl->specs.key_size > MAX_SYM_KEY_SIZE ||
            ssl->specs.iv_size > MAX_WRITE_IV_SZ)
        return BAD_STATE_E;
    keySz = (byte)ssl->specs.key_size;
    ivSz  = (byte)ssl->specs.iv_size;

    if ((2u * OPAQUE8_LEN) + (2u * keySz) + ivSz > len)
        return BUFFER_E;

    if (ssl->options.side == WOLFSSL_CLIENT_END) {
        writeKey = e->server_write_key;
        writeIV  = e->server_write_IV;
        snKey    = e->server_sn_key;
    }
    else {
        writeKey = e->client_write_key;
        writeIV  = e->client_write_IV;
        snKey    = e->client_sn_key;
    }

    exp[idx++] = keySz;
    XMEMCPY(exp + idx, writeKey, keySz); idx += keySz;
    XMEMCPY(exp + idx, snKey, keySz);    idx += keySz;
    exp[idx++] = ivSz;
    XMEMCPY(exp + idx, writeIV, ivSz);   idx += ivSz;

    return (int)idx;
}

/* Install the key material written by Dtls13ExportEpochKeys() into an epoch
 * slot. Returns the number of bytes read from 'exp' or a negative value. */
static int Dtls13ImportEpochKeys(WOLFSSL* ssl, Dtls13Epoch* e, const byte* exp,
    word32 len)
{
    byte *writeKey, *writeIV, *snKey;
    word32 idx = 0;
    byte keySz, ivSz;
    int ret;

    if (OPAQUE8_LEN > len)
        return BUFFER_E;
    keySz = exp[idx++];
    if (keySz != ssl->specs.key_size || keySz > MAX_SYM_KEY_SIZE ||
            idx + (2u * keySz) + OPAQUE8_LEN > len)
        return BUFFER_E;

    if (ssl->options.side == WOLFSSL_CLIENT_END) {
        writeKey = ssl->keys.server_write_key;
        writeIV  = ssl->keys.server_write_IV;
        snKey    = ssl->keys.server_sn_key;
    }
    else {
        writeKey = ssl->keys.client_write_key;
        writeIV  = ssl->keys.client_write_IV;
        snKey    = ssl->keys.client_sn_key;
    }

    XMEMCPY(writeKey, exp + idx, keySz); idx += keySz;
    XMEMCPY(snKey, exp + idx, keySz);    idx += keySz;
    ivSz = exp[idx++];
    if (ivSz != ssl->specs.iv_size || ivSz > MAX_WRITE_IV_SZ ||
            idx + ivSz > len)
        return BUFFER_E;
    XMEMCPY(writeIV, exp + idx, ivSz);   idx += ivSz;

    ret = SetKeysSide(ssl, DECRYPT_SIDE_ONLY);
    if (ret != 0)
        return ret;

    Dtls13EpochCopyKeys(ssl, e, &ssl->keys, DECRYPT_SIDE_ONLY);

    return (int)idx;
}

/* Serialize one Dtls13Epoch entry. Key material is left out, as is the side,
 * which follows from the position of the entry in the blob.
 * Returns the number of bytes written to 'exp' or a negative value. */
static int Dtls13ExportEpoch(const Dtls13Epoch* e, byte* exp, word32 len)
{
    word32 idx = 0;
    word32 i;

    if (DTLS_EXPORT_DTLS13_EPOCH_SZ > len)
        return BUFFER_E;

    c64toa(&e->epochNumber, exp + idx);       idx += OPAQUE64_LEN;
    c64toa(&e->nextSeqNumber, exp + idx);     idx += OPAQUE64_LEN;
    c64toa(&e->nextPeerSeqNumber, exp + idx); idx += OPAQUE64_LEN;

#ifndef WOLFSSL_TLS13_IGNORE_AEAD_LIMITS
    c64toa(&e->dropCount, exp + idx);
#else
    XMEMSET(exp + idx, 0, OPAQUE64_LEN);
#endif
    idx += OPAQUE64_LEN;

    c16toa(WOLFSSL_DTLS_WINDOW_WORDS, exp + idx); idx += OPAQUE16_LEN;
    for (i = 0; i < WOLFSSL_DTLS_WINDOW_WORDS; i++) {
        c32toa(e->window[i], exp + idx); idx += OPAQUE32_LEN;
    }

    return (int)idx;
}

/* Parse one serialized epoch entry into an epoch slot of 'ssl'. 'side' is the
 * direction it is used in, 'hasKeys' says it carries its own key material and
 * 'number' is the epoch it has to be for.
 * Returns the number of bytes read from 'exp' or a negative value. */
static int Dtls13ImportEpoch(WOLFSSL* ssl, const byte* exp, word32 len,
    int side, int hasKeys, w64wrapper number)
{
    Dtls13Epoch* e;
    w64wrapper epochNumber;
    word32 idx = 0;
    word32 wordAdj = 0;
    word16 wordCount;
    word16 i;
    int ret = 0;

    if ((4 * OPAQUE64_LEN) + OPAQUE16_LEN > len)
        return BUFFER_E;

    ato64(exp + idx, &epochNumber); idx += OPAQUE64_LEN;
    if (!w64Equal(epochNumber, number))
        return BAD_STATE_E;
    e = Dtls13NewEpochSlot(ssl);
    if (e == NULL)
        return BAD_STATE_E;
    e->epochNumber = epochNumber;
    e->side = (byte)side;

    ato64(exp + idx, &e->nextSeqNumber);     idx += OPAQUE64_LEN;
    ato64(exp + idx, &e->nextPeerSeqNumber); idx += OPAQUE64_LEN;
#ifndef WOLFSSL_TLS13_IGNORE_AEAD_LIMITS
    ato64(exp + idx, &e->dropCount);
#endif
    idx += OPAQUE64_LEN;

    /* window size may differ from ours, skip any extra words */
    ato16(exp + idx, &wordCount); idx += OPAQUE16_LEN;
    if (wordCount > WOLFSSL_DTLS_WINDOW_WORDS) {
        wordAdj = (wordCount - WOLFSSL_DTLS_WINDOW_WORDS) * OPAQUE32_LEN;
        wordCount = WOLFSSL_DTLS_WINDOW_WORDS;
    }
    if (idx + (wordCount * OPAQUE32_LEN) + wordAdj > len)
        return BUFFER_E;
    /* words the peer never tracked count as already received */
    XMEMSET(e->window, 0xFF, sizeof(e->window));
    for (i = 0; i < wordCount; i++) {
        ato32(exp + idx, &e->window[i]); idx += OPAQUE32_LEN;
    }
    idx += wordAdj;

    if (hasKeys) {
        ret = Dtls13ImportEpochKeys(ssl, e, exp + idx, len - idx);
        if (ret < 0)
            return ret;
        idx += (word32)ret;
    }
    else {
        ret = Dtls13DeriveEpochKeys(ssl, e, side);
        if (ret != 0)
            return ret;
    }

    e->isValid = 1;

    return (int)idx;
}

/* Write one length prefixed epoch field: the state of 'state' when it is not
 * NULL, then the key material of 'keys' when it is not NULL. Both NULL writes
 * the empty field of an epoch the connection does not have.
 * Returns the number of bytes written to 'exp' or a negative value. */
static int Dtls13ExportEpochField(const WOLFSSL* ssl, const Dtls13Epoch* state,
    const Dtls13Epoch* keys, byte* exp, word32 len)
{
    word32 idx = WOLFSSL_EXPORT_LEN;
    int ret;

    if (WOLFSSL_EXPORT_LEN > len)
        return BUFFER_E;

    if (state != NULL) {
        ret = Dtls13ExportEpoch(state, exp + idx, len - idx);
        if (ret < 0)
            return ret;
        idx += (word32)ret;
    }
    if (keys != NULL) {
        ret = Dtls13ExportEpochKeys(ssl, keys, exp + idx, len - idx);
        if (ret < 0)
            return ret;
        idx += (word32)ret;
    }

    c16toa((word16)(idx - WOLFSSL_EXPORT_LEN), exp);

    return (int)idx;
}

/* Read the length prefix of an epoch field, returning its body in 'payload'
 * and 'payloadSz'.
 * Returns the number of bytes the field takes up or a negative value. */
static int Dtls13ImportEpochField(const byte* exp, word32 len,
    const byte** payload, word32* payloadSz)
{
    word16 fieldSz;

    if (WOLFSSL_EXPORT_LEN > len)
        return BUFFER_E;

    ato16(exp, &fieldSz);
    if ((word32)fieldSz > len - WOLFSSL_EXPORT_LEN)
        return BUFFER_E;

    *payload = exp + WOLFSSL_EXPORT_LEN;
    *payloadSz = fieldSz;

    return (int)(WOLFSSL_EXPORT_LEN + fieldSz);
}

/* Serialize the DTLS 1.3 record layer state: the current, peer and invalidate
 * before epoch numbers and three length prefixed epoch fields - the sending
 * epoch, the peer epoch and the previous peer epoch - a field being empty when
 * the connection does not have that epoch. The traffic secrets the epoch keys
 * are derived from on import, the KeyUpdate response the peer owes and the
 * ticket nonce are in the TLS 1.3 section the blob carries ahead of this one,
 * written by ExportTls13State().
 * Returns the number of bytes written to 'exp' or a negative value. */
int ExportDtls13State(WOLFSSL* ssl, byte* exp, word32 len)
{
    const Dtls13Epoch* sendEpoch;
    const Dtls13Epoch* recvEpoch;
    const Dtls13Epoch* prevEpoch;
    const Dtls13RtxRecord* r;
    w64wrapper prevEpochNumber;
    word32 idx = 0;
    int ret;

    WOLFSSL_ENTER("ExportDtls13State");

    if (ssl == NULL || exp == NULL)
        return BAD_FUNC_ARG;

    /* handShakeDone is set when the client sends its Finished and when the
     * server receives it; before that either an epoch below the traffic ones
     * is still in use, which the importer rejects, or, on a server between the
     * client's Certificate and its Finished, the peer's flight is still due
     * while the checks below see nothing pending, the Certificate having
     * implicitly acknowledged the server's flight out of the rtx list */
    if (!ssl->options.handShakeDone) {
        WOLFSSL_MSG("Can not export before the handshake is done");
        return BAD_STATE_E;
    }

    if (ssl->dtls13WaitKeyUpdateAck || ssl->dtls13DoKeyUpdate ||
            ssl->options.sendKeyUpdate) {
        WOLFSSL_MSG("Can not export with a KeyUpdate in progress");
        return BAD_STATE_E;
    }

    /* the rest of a half sent message is in ssl->dtls13FragmentsBuffer, which
     * the blob has no section for */
    if (ssl->dtls13SendingFragments) {
        WOLFSSL_MSG("Can not export with a half sent fragmented message");
        return BAD_STATE_E;
    }

    /* everything still waiting for the peer's ACK is lost on import; only a
     * NewSessionTicket can go missing without changing the connection */
    for (r = ssl->dtls13Rtx.rtxRecords; r != NULL; r = r->next) {
        if (r->handshakeType != session_ticket) {
            WOLFSSL_MSG("Can not export with an unacknowledged message");
            return BAD_STATE_E;
        }
    }

    /* a post-handshake CertificateRequest was acknowledged but not answered
     * yet: the transcript its answer is verified against is not in the blob */
    if (ssl->options.handShakeDone && !ssl->msgsReceived.got_finished) {
        WOLFSSL_MSG("Can not export with a post-handshake auth in progress");
        return BAD_STATE_E;
    }

    sendEpoch = Dtls13GetEpoch(ssl, ssl->dtls13Epoch);
    recvEpoch = Dtls13GetEpoch(ssl, ssl->dtls13PeerEpoch);
    if (sendEpoch == NULL || recvEpoch == NULL)
        return BAD_STATE_E;

    /* the peer keeps retransmitting in the epoch before dtls13PeerEpoch until
     * it sees our ACK of its KeyUpdate; before the first KeyUpdate that is the
     * handshake epoch, which the peer does not fall back to */
    prevEpoch = NULL;
    prevEpochNumber = ssl->dtls13PeerEpoch;
    if (w64GT(prevEpochNumber, w64From32(0, DTLS13_EPOCH_TRAFFIC0))) {
        w64Decrement(&prevEpochNumber);
        prevEpoch = Dtls13GetEpoch(ssl, prevEpochNumber);
        /* an epoch already retired for decryption is of no use to the peer */
        if (prevEpoch != NULL && prevEpoch->side == ENCRYPT_SIDE_ONLY)
            prevEpoch = NULL;
    }

    if ((3 * OPAQUE64_LEN) > len)
        return BUFFER_E;

    c64toa(&ssl->dtls13Epoch, exp + idx);     idx += OPAQUE64_LEN;
    c64toa(&ssl->dtls13PeerEpoch, exp + idx); idx += OPAQUE64_LEN;
    /* the epochs below it stop decrypting once the peer is seen using it
     * (RFC 9147 Section 4.5.3) */
    c64toa(&ssl->dtls13InvalidateBefore, exp + idx); idx += OPAQUE64_LEN;

    /* the sending epoch */
    ret = Dtls13ExportEpochField(ssl, sendEpoch, NULL, exp + idx, len - idx);
    if (ret < 0)
        return ret;
    idx += (word32)ret;

    /* the peer epoch, empty when it is the sending epoch */
    ret = Dtls13ExportEpochField(ssl,
            (recvEpoch != sendEpoch) ? recvEpoch : NULL, NULL,
            exp + idx, len - idx);
    if (ret < 0)
        return ret;
    idx += (word32)ret;

    /* the previous peer epoch, with its key material; its state is left out
     * when it is our own sending epoch, which the first field already holds */
    ret = Dtls13ExportEpochField(ssl,
            (prevEpoch != sendEpoch) ? prevEpoch : NULL, prevEpoch,
            exp + idx, len - idx);
    if (ret < 0)
        return ret;
    idx += (word32)ret;

    WOLFSSL_LEAVE("ExportDtls13State", (int)idx);
    return (int)idx;
}

/* Parse the DTLS 1.3 record layer state written by ExportDtls13State and
 * activate the imported epochs.
 * Returns the number of bytes read from 'exp' or a negative value. */
int ImportDtls13State(WOLFSSL* ssl, const byte* exp, word32 len)
{
    w64wrapper traffic0;
    const byte* field;
    word32 fieldSz;
    word32 idx = 0;
    int ret;

    WOLFSSL_ENTER("ImportDtls13State");

    if (ssl == NULL || exp == NULL)
        return BAD_FUNC_ARG;

    /* an import replaces the record layer wholesale; the unprotected epoch is
     * not put back, an imported connection being past its handshake */
    ForceZero(ssl->dtls13Epochs, sizeof(ssl->dtls13Epochs));
    ssl->dtls13EncryptEpoch = NULL;
    ssl->dtls13DecryptEpoch = NULL;

    if ((3 * OPAQUE64_LEN) > len)
        return BUFFER_E;

    ato64(exp + idx, &ssl->dtls13Epoch);     idx += OPAQUE64_LEN;
    ato64(exp + idx, &ssl->dtls13PeerEpoch); idx += OPAQUE64_LEN;
    ato64(exp + idx, &ssl->dtls13InvalidateBefore); idx += OPAQUE64_LEN;

    /* an exported connection is past its handshake, so both epochs it names are
     * traffic epochs; Dtls13SetEpochKeys() installs no key for epoch 0 */
    traffic0 = w64From32(0, DTLS13_EPOCH_TRAFFIC0);
    if (w64LT(ssl->dtls13Epoch, traffic0) ||
            w64LT(ssl->dtls13PeerEpoch, traffic0))
        return BAD_STATE_E;

    /* the sending epoch, which every exported connection has */
    ret = Dtls13ImportEpochField(exp + idx, len - idx, &field, &fieldSz);
    if (ret < 0)
        return ret;
    idx += (word32)ret;
    if (fieldSz == 0)
        return BUFFER_E;
    ret = Dtls13ImportEpoch(ssl, field, fieldSz,
            w64Equal(ssl->dtls13Epoch, ssl->dtls13PeerEpoch) ?
                ENCRYPT_AND_DECRYPT_SIDE : ENCRYPT_SIDE_ONLY,
            0, ssl->dtls13Epoch);
    if (ret < 0)
        return ret;

    /* the peer epoch, empty when the field above is already for it */
    ret = Dtls13ImportEpochField(exp + idx, len - idx, &field, &fieldSz);
    if (ret < 0)
        return ret;
    idx += (word32)ret;
    if (w64Equal(ssl->dtls13Epoch, ssl->dtls13PeerEpoch)) {
        if (fieldSz != 0)
            return BUFFER_E;
    }
    else {
        if (fieldSz == 0)
            return BUFFER_E;
        ret = Dtls13ImportEpoch(ssl, field, fieldSz, DECRYPT_SIDE_ONLY, 0,
                ssl->dtls13PeerEpoch);
        if (ret < 0)
            return ret;
    }

    /* The previous peer epoch, the one epoch of the blob that the header does
     * not name. It only exists once the peer has updated its keys. */
    ret = Dtls13ImportEpochField(exp + idx, len - idx, &field, &fieldSz);
    if (ret < 0)
        return ret;
    idx += (word32)ret;
    if (fieldSz > 0) {
        w64wrapper prevNumber = ssl->dtls13PeerEpoch;

        if (!w64GT(ssl->dtls13PeerEpoch, traffic0))
            return BAD_STATE_E;
        w64Decrement(&prevNumber);

        if (w64Equal(prevNumber, ssl->dtls13Epoch)) {
            /* our own sending epoch, imported above: the field repeats none of
             * its state, only the keys the derivation can not reach */
            Dtls13Epoch* e = Dtls13GetEpoch(ssl, prevNumber);

            if (e == NULL)
                return BAD_STATE_E;
            ret = Dtls13ImportEpochKeys(ssl, e, field, fieldSz);
            if (ret < 0)
                return ret;
            e->side = ENCRYPT_AND_DECRYPT_SIDE;
        }
        else {
            ret = Dtls13ImportEpoch(ssl, field, fieldSz, DECRYPT_SIDE_ONLY, 1,
                    prevNumber);
            if (ret < 0)
                return ret;
        }
    }

    /* Activate the imported epochs: refills ssl->keys from the epoch entries
     * and re-keys the record and record number ciphers (SetKeysSide). */
    if (w64Equal(ssl->dtls13Epoch, ssl->dtls13PeerEpoch)) {
        ret = Dtls13SetEpochKeys(ssl, ssl->dtls13Epoch,
            ENCRYPT_AND_DECRYPT_SIDE);
    }
    else {
        ret = Dtls13SetEpochKeys(ssl, ssl->dtls13Epoch, ENCRYPT_SIDE_ONLY);
        if (ret == 0)
            ret = Dtls13SetEpochKeys(ssl, ssl->dtls13PeerEpoch,
                DECRYPT_SIDE_ONLY);
    }
    if (ret != 0)
        return ret;

    WOLFSSL_LEAVE("ImportDtls13State", (int)idx);
    return (int)idx;
}
#endif /* WOLFSSL_SESSION_EXPORT */


int Dtls13WriteAckMessage(WOLFSSL* ssl,
    Dtls13RecordNumber* recordNumberList, word16 recordsCount, word32* length)
{
    word16 msgSz, headerLength;
    byte *output, *ackMessage;
    word32 sendSz;
    word32 written;
    int ret;

    sendSz = 0;
    written = 0;

    if (ssl->dtls13EncryptEpoch == NULL)
        return BAD_STATE_E;

    if (recordsCount > DTLS13_ACK_MAX_RECORDS)
        return BUFFER_E;
    msgSz = (word16)(DTLS13_RN_SIZE * recordsCount);

    if (w64IsZero(ssl->dtls13EncryptEpoch->epochNumber)) {
        /* unprotected ACK */
        headerLength = DTLS_RECORD_HEADER_SZ;
    }
    else {
        headerLength = Dtls13GetRlHeaderLength(ssl, 1);
        sendSz += MAX_MSG_EXTRA;
    }

    sendSz += headerLength;

    /* ACK list 2 bytes length field */
    sendSz += OPAQUE16_LEN;

    /* ACK list */
    sendSz += msgSz;

    ret = CheckAvailableSize(ssl, sendSz);
    if (ret != 0)
        return ret;

    output = GetOutputBuffer(ssl);

    ackMessage = output + headerLength;

    c16toa(msgSz, ackMessage);
    ackMessage += OPAQUE16_LEN;

    WOLFSSL_MSG("write ack records");

    /* The list may go on: the rest goes in another ACK. */
    while (recordNumberList != NULL && written < msgSz) {
        if (written + DTLS13_RN_SIZE > msgSz)
            return BUFFER_E;
        WOLFSSL_MSG_EX("epoch %d seq %d", recordNumberList->epoch,
                recordNumberList->seq);
        c64toa(&recordNumberList->epoch, ackMessage);
        ackMessage += OPAQUE64_LEN;
        c64toa(&recordNumberList->seq, ackMessage);
        ackMessage += OPAQUE64_LEN;
        recordNumberList = recordNumberList->next;
        written += DTLS13_RN_SIZE;
    }

    if (written != msgSz)
        return BUFFER_E;

    *length = msgSz + OPAQUE16_LEN;

    return 0;
}

static int Dtls13RtxIsTrackedByRn(const Dtls13RtxRecord* r, w64wrapper epoch,
    w64wrapper seq)
{
    int i;
    if (!w64Equal(r->epoch, epoch))
        return 0;

    for (i = 0; i < r->rnIdx; ++i) {
        if (w64Equal(r->seq[i], seq))
            return 1;
    }

    return 0;
}

static int Dtls13KeyUpdateAckReceived(WOLFSSL* ssl)
{
    int ret;
    /* Validate on a local copy so ssl->dtls13Epoch is left untouched when a
     * check fails. */
    w64wrapper newEpoch = ssl->dtls13Epoch;

    ret = DeriveTls13Keys(ssl, update_traffic_key, ENCRYPT_SIDE_ONLY, 1);
    if (ret != 0)
        return ret;

    w64Increment(&newEpoch);

    /* Epoch wrapped up */
    if (w64IsZero(newEpoch))
        return BAD_STATE_E;

    /* RFC 9147 Section 4.2.1: the epoch must not exceed 2^48-1. */
    if (w64GT(newEpoch,
              w64From32(DTLS13_EPOCH_MAX_HI32, DTLS13_EPOCH_MAX_LO32)))
        return BAD_STATE_E;

    ssl->dtls13Epoch = newEpoch;

    return Dtls13SetEpochKeys(ssl, ssl->dtls13Epoch, ENCRYPT_SIDE_ONLY);
}

#ifdef WOLFSSL_DEBUG_TLS
static void Dtls13PrintRtxRecord(Dtls13RtxRecord* r)
{
    int i;

    WOLFSSL_MSG_EX("r: hs: %d epoch: %ld", r->handshakeType, r->epoch);
    for (i = 0; i < r->rnIdx; i++)
        WOLFSSL_MSG_EX("seq: %ld", r->seq[i]);
}
#endif /* WOLFSSL_DEBUG_TLS */

void Dtls13RtxRemoveRecord(WOLFSSL* ssl, w64wrapper epoch,
    w64wrapper seq)
{
    Dtls13RtxRecord *r, **prevNext;

    prevNext = &ssl->dtls13Rtx.rtxRecords;
    r = ssl->dtls13Rtx.rtxRecords;

    while (r != NULL) {
#ifdef WOLFSSL_DEBUG_TLS
        Dtls13PrintRtxRecord(r);
#endif /* WOLFSSL_DEBUG_TLS */

        if (Dtls13RtxIsTrackedByRn(r, epoch, seq)) {
#ifdef WOLFSSL_DEBUG_TLS
            WOLFSSL_MSG("removing record");
#endif /* WOLFSSL_DEBUG_TLS */
            Dtls13RtxRecordUnlink(ssl, prevNext, r);
            Dtls13FreeRtxBufferRecord(ssl, r);
            return;
        }
        prevNext = &r->next;
        r = r->next;
    }

    return;
}

/* Drop every record sent in epoch, all of which the peer has shown it got. */
void wolfssl_local_Dtls13RtxRemoveEpoch(WOLFSSL* ssl, w64wrapper epoch)
{
    Dtls13RtxRecord *r, **prevNext;

    prevNext = &ssl->dtls13Rtx.rtxRecords;
    r = ssl->dtls13Rtx.rtxRecords;
    while (r != NULL) {
        if (w64Equal(r->epoch, epoch)) {
            Dtls13RtxRecordUnlink(ssl, prevNext, r);
            Dtls13FreeRtxBufferRecord(ssl, r);
            r = *prevNext;
        }
        else {
            prevNext = &r->next;
            r = r->next;
        }
    }
}

int wolfssl_local_Dtls13DoScheduledWork(WOLFSSL* ssl)
{
    int ret;
    int sendAcks;

    WOLFSSL_ENTER("wolfssl_local_Dtls13DoScheduledWork");

    ssl->dtls13SendingAckOrRtx = 1;

#ifdef WOLFSSL_RW_THREADED
    ret = wc_LockMutex(&ssl->dtls13Rtx.mutex);
    if (ret < 0)
        return ret;
#endif
    sendAcks = ssl->dtls13Rtx.sendAcks;
    if (sendAcks) {
        ssl->dtls13Rtx.sendAcks = 0;
    }
#ifdef WOLFSSL_RW_THREADED
    ret = wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
#endif
    if (sendAcks) {
#ifdef HAVE_WRITE_DUP
        /* The read side cannot encrypt.  Transfer the seenRecords list to the
         * shared WriteDup struct so the write side sends the ACK instead. */
        if (ssl->dupWrite != NULL && ssl->dupSide == READ_DUP_SIDE) {
            struct Dtls13RecordNumber** tail = NULL;
            int count = 0;
            if (wc_LockMutex(&ssl->dupWrite->dupMutex) != 0)
                return BAD_MUTEX_E;
            /* Walk to the tail, counting what is already queued. */
            tail = (struct Dtls13RecordNumber**)&ssl->dupWrite->sendAckList;
            while (*tail != NULL) {
                tail = &(*tail)->next;
                count++;
            }
            /* Each transferred batch is already capped at
             * DTLS13_ACK_MAX_RECORDS. Only splice a new batch while the queue
             * is below the cap so repeated scheduled-work cycles cannot grow
             * it without bound (aggregate stays under 2 *
             * DTLS13_ACK_MAX_RECORDS). Otherwise drop the batch: ACKs are
             * best-effort and the peer retransmits if one is lost. */
            if (count < DTLS13_ACK_MAX_RECORDS) {
                *tail = ssl->dtls13Rtx.seenRecords;
                ssl->dtls13Rtx.seenRecords = NULL;
                ssl->dtls13Rtx.seenRecordsCount = 0;
            }
            else {
                /* Queue already at the cap: drop this batch. */
                Dtls13RtxFlushAcks(ssl);
            }
            ssl->dupWrite->sendAcks = 1;
            wc_UnLockMutex(&ssl->dupWrite->dupMutex);
        }
        else
#endif /* HAVE_WRITE_DUP */
        {
            ret = SendDtls13Ack(ssl);
            if (ret != 0)
                return ret;
        }
    }

    if (ssl->dtls13Rtx.retransmit) {
        ssl->dtls13Rtx.retransmit = 0;
        ret = Dtls13RtxSendBuffered(ssl);
        if (ret != 0)
            return ret;
    }

    ssl->dtls13SendingAckOrRtx = 0;

    if (ssl->dtls13DoKeyUpdate) {
        ssl->dtls13DoKeyUpdate = 0;
        if (!IsWriteClosed(ssl)) {
            ret = Tls13UpdateKeys(ssl);
            if (ret != 0)
                return ret;
        }
    }

    return 0;
}

/* Send the ACKs scheduled and not yet sent, as when a flush to make room cut
 * them short, and none of the other scheduled work: a KeyUpdate must not go
 * out in the middle of a flight.
 *
 * ssl  The SSL/TLS object.
 * returns 0 on success, otherwise failure.
 */
int Dtls13SendPendingAcks(WOLFSSL* ssl)
{
    int sendAcks;
    int ret;

#ifdef HAVE_WRITE_DUP
    /* The read side cannot encrypt: its scheduled work hands ACKs over. */
    if (ssl->dupWrite != NULL && ssl->dupSide == READ_DUP_SIDE)
        return 0;
#endif

#ifdef WOLFSSL_RW_THREADED
    ret = wc_LockMutex(&ssl->dtls13Rtx.mutex);
    if (ret < 0)
        return ret;
#endif
    sendAcks = ssl->dtls13Rtx.sendAcks;
    ssl->dtls13Rtx.sendAcks = 0;
#ifdef WOLFSSL_RW_THREADED
    wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
#endif
    if (!sendAcks)
        return 0;

    ssl->dtls13SendingAckOrRtx = 1;
    ret = SendDtls13Ack(ssl);
    if (ret == 0)
        ssl->dtls13SendingAckOrRtx = 0;

    return ret;
}

/* Send ACKs when available after a timeout but only retransmit the last
 * flight after a long timeout */
int Dtls13RtxTimeout(WOLFSSL* ssl)
{
    int ret = 0;

    if (ssl->dtls13Rtx.seenRecords != NULL && Dtls13PeerTakesAcks(ssl)) {
        ssl->dtls13Rtx.sendAcks = 0;
        ret = SendDtls13Ack(ssl);
        if (ret != 0)
            return ret;
    }

    /* we have two timeouts, a shorter (dtls13FastTimeout = 1) and a longer
       one. When the shorter expires we only send ACKs, as it normally means
       that some messages we are waiting for don't arrive yet. But we
       retransmit our buffered messages only if the longer timeout
       expires. fastTimeout is 1/4 of the longer timeout */
    if (ssl->dtls13FastTimeout) {
        ssl->dtls13FastTimeout = 0;
        return 0;
    }

    /* Increase timeout on long timeout */
    if (DtlsMsgPoolTimeout(ssl) != 0)
        return WOLFSSL_FATAL_ERROR;

    return Dtls13RtxSendBuffered(ssl);
}

static int Dtls13RtxHasKeyUpdateBuffered(WOLFSSL* ssl)
{
    Dtls13RtxRecord* r = ssl->dtls13Rtx.rtxRecords;

    while (r != NULL) {
        if (r->handshakeType == key_update)
            return 1;

        r = r->next;
    }

    return 0;
}

int DoDtls13KeyUpdateAck(WOLFSSL* ssl)
{
    int ret = 0;

    if (!Dtls13RtxHasKeyUpdateBuffered(ssl)) {
        /* we removed the KeyUpdate message because it was ACKed */
        ssl->dtls13WaitKeyUpdateAck = 0;
        ret = Dtls13KeyUpdateAckReceived(ssl);
    }

    return ret;
}

#ifdef WOLFSSL_DTLS_CID
/* RequestConnectionId: struct { uint8 num_cids; } (RFC 9147 Section 9).
 * Responding with NewConnectionId is a SHOULD; we never send records with a
 * CID of our choosing, so we ignore the request. */
int DoDtls13RequestConnectionId(WOLFSSL* ssl, const byte* input,
    word32* inOutIdx, word32 size)
{
    (void)ssl;
    (void)input;

    if (size != OPAQUE8_LEN) {
        WOLFSSL_ERROR_VERBOSE(BUFFER_ERROR);
        return BUFFER_ERROR;
    }

    *inOutIdx += size;
    return 0;
}

/* NewConnectionId:
 * struct {
 *     ConnectionId cids<0..2^16-1>;
 *     ConnectionIdUsage usage;
 * } (RFC 9147 Section 9), where ConnectionId is opaque<0..2^8-1>. */
int DoDtls13NewConnectionId(WOLFSSL* ssl, const byte* input,
    word32* inOutIdx, word32 size)
{
    word32 idx = *inOutIdx;
    const byte* newCid = NULL;
    byte newCidLen = 0;
    word16 cidsLen;
    word32 i;
    byte usage;
    int ret;

    if (size < OPAQUE16_LEN + OPAQUE8_LEN) {
        WOLFSSL_ERROR_VERBOSE(BUFFER_ERROR);
        return BUFFER_ERROR;
    }

    ato16(input + idx, &cidsLen);
    idx += OPAQUE16_LEN;

    if ((word32)cidsLen + OPAQUE16_LEN + OPAQUE8_LEN != size) {
        WOLFSSL_ERROR_VERBOSE(BUFFER_ERROR);
        return BUFFER_ERROR;
    }

    /* walk the cids list, remembering the first CID we can use. */
    for (i = 0; i < cidsLen;) {
        byte cidLen = input[idx + i];

        i += OPAQUE8_LEN;
        if (i + cidLen > cidsLen) {
            WOLFSSL_ERROR_VERBOSE(BUFFER_ERROR);
            return BUFFER_ERROR;
        }
        if (newCid == NULL && cidLen > 0) {
            newCid = input + idx + i;
            newCidLen = cidLen;
        }
        i += cidLen;
    }
    idx += cidsLen;

    usage = input[idx];
    idx += OPAQUE8_LEN;

    if (usage != cid_immediate && usage != cid_spare) {
        WOLFSSL_ERROR_VERBOSE(INVALID_PARAMETER);
        return INVALID_PARAMETER;
    }

    if (usage == cid_immediate) {
        /* one of the new CIDs MUST be used immediately for all future
         * records */
        if (newCid == NULL) {
            WOLFSSL_ERROR_VERBOSE(INVALID_PARAMETER);
            return INVALID_PARAMETER;
        }
        /* replace before the ACK for this record is sent so that the ACK
         * already uses the new CID */
        ret = DtlsCidReplaceTx(ssl, newCid, newCidLen);
        if (ret != 0)
            return ret;
    }
    /* cid_spare: we MAY simply discard the CIDs and keep using the
     * current one */

    *inOutIdx = idx;
    return 0;
}
#endif /* WOLFSSL_DTLS_CID */

int DoDtls13Ack(WOLFSSL* ssl, const byte* input, word32 inputSize,
    word32* processedSize)
{
    const byte* ackMessage;
    w64wrapper epoch, seq;
    word16 length;
#ifndef WOLFSSL_RW_THREADED
    int ret;
#endif
    int i;

    /* an epoch 0 ACK once encrypted only triggers retransmission */
    if (w64IsZero(ssl->keys.curEpoch64) && !w64IsZero(ssl->dtls13Epoch)) {
        *processedSize = inputSize;
        if (ssl->dtls13Rtx.rtxRecords != NULL)
            ssl->dtls13Rtx.retransmit = 1;
        return 0;
    }

    if (inputSize < OPAQUE16_LEN)
        return BUFFER_ERROR;

    ato16(input, &length);

    if (inputSize < (word32)(OPAQUE16_LEN + length))
        return BUFFER_ERROR;

    if (length % (DTLS13_RN_SIZE) != 0)
        return PARSE_ERROR;

    WOLFSSL_MSG("read ack records");

    ackMessage = input + OPAQUE16_LEN;
    for (i = 0; i < length; i += DTLS13_RN_SIZE) {
        ato64(ackMessage + i, &epoch);
        ato64(ackMessage + i + OPAQUE64_LEN, &seq);
        WOLFSSL_MSG_EX("epoch %d seq %d", epoch, seq);
        Dtls13RtxRemoveRecord(ssl, epoch, seq);
#ifdef HAVE_WRITE_DUP
        /* Read side: check if this ACK covers the write side's pending KeyUpdate.
         * Match on both epoch AND seq to avoid false positives from data records
         * in the same epoch (sent while dtls13WaitKeyUpdateAck == 1). */
        if (ssl->dupWrite != NULL && ssl->dupSide == READ_DUP_SIDE) {
            if (wc_LockMutex(&ssl->dupWrite->dupMutex) != 0)
                return BAD_MUTEX_E;
            if (ssl->dupWrite->keyUpdateWaiting &&
                    w64Equal(epoch, ssl->dupWrite->keyUpdateEpoch) &&
                    w64Equal(seq,   ssl->dupWrite->keyUpdateSeq)) {
                ssl->dupWrite->keyUpdateAcked = 1;
                ssl->dupWrite->keyUpdateWaiting = 0;
            }
            wc_UnLockMutex(&ssl->dupWrite->dupMutex);
        }
#endif /* HAVE_WRITE_DUP */
    }

    /* last client flight was completely acknowledged by the server. Handshake
       is complete. */
    if (ssl->options.side == WOLFSSL_CLIENT_END &&
        ssl->options.connectState == WAIT_FINISHED_ACK &&
        ssl->dtls13Rtx.rtxRecords == NULL) {
        ssl->options.serverState = SERVER_FINISHED_ACKED;
    }

#ifndef WOLFSSL_RW_THREADED
    if (ssl->dtls13WaitKeyUpdateAck) {
        ret = DoDtls13KeyUpdateAck(ssl);
        if (ret != 0)
            return ret;
    }
#endif

    *processedSize = length + OPAQUE16_LEN;

    /* After the handshake, not retransmitting here may incur in some extra time
       in case a post-handshake authentication message is lost, because the ACK
       mechanism does not shortcut the retransmission timer. If, on the other
       hand, we retransmit we may do extra retransmissions of unrelated messages
       in the queue. ex: we send KeyUpdate, CertificateRequest that are
       unrelated between each other, receiving the ACK for the KeyUpdate will
       trigger re-sending the CertificateRequest before the timeout.*/
    /* TODO: be more smart about when doing retransmission looking in the
       retransmission queue or based on the type of message removed from the
       seen record list */
    if (ssl->dtls13Rtx.rtxRecords != NULL)
        ssl->dtls13Rtx.retransmit = 1;

    return 0;
}

static int SendDtls13AckMsg(WOLFSSL* ssl)
{
    word32 outputSize;
    int headerSize;
    word32 length;
    byte* output;
    Dtls13RecordNumber* rn;
    word16 left;
    word16 perAck;
    word16 n;
    int maxPlain;
    int ret;

    if (ssl->dtls13EncryptEpoch == NULL)
        return BAD_STATE_E;

    WOLFSSL_ENTER("SendDtls13Ack");

    ret = 0;

    /* The handshake is not complete and the client didn't setup the TRAFFIC0
       epoch yet */
    if (ssl->options.side == WOLFSSL_SERVER_END &&
        !ssl->options.handShakeDone &&
        w64GTE(ssl->dtls13Epoch, w64From32(0, DTLS13_EPOCH_TRAFFIC0))) {
        ret = Dtls13SetEpochKeys(ssl, w64From32(0, DTLS13_EPOCH_HANDSHAKE),
            ENCRYPT_SIDE_ONLY);
    }
    else if (!w64Equal(ssl->dtls13Epoch,
                 ssl->dtls13EncryptEpoch->epochNumber)) {
        ret = Dtls13SetEpochKeys(ssl, ssl->dtls13Epoch, ENCRYPT_SIDE_ONLY);
    }

    if (ret != 0)
        return ret;

    /* As many record numbers as fit in what the peer accepts in a record,
     * its record_size_limit or the MTU. The rest go in more ACKs. */
    maxPlain = wolfssl_local_GetMaxPlaintextSize(ssl);
    if (maxPlain < 0)
        return maxPlain;
    perAck = 1;
    if (maxPlain > OPAQUE16_LEN + DTLS13_RN_SIZE)
        perAck = (word16)((maxPlain - OPAQUE16_LEN) / DTLS13_RN_SIZE);

#ifdef WOLFSSL_RW_THREADED
    ret = wc_LockMutex(&ssl->dtls13Rtx.mutex);
    if (ret < 0)
        return ret;
#endif
    rn = ssl->dtls13Rtx.seenRecords;
    left = ssl->dtls13Rtx.seenRecordsCount;
    do {
        n = (left < perAck) ? left : perAck;
        ret = Dtls13WriteAckMessage(ssl, rn, n, &length);
        if (ret != 0)
            break;

        output = GetOutputBuffer(ssl);

        if (w64IsZero(ssl->dtls13EncryptEpoch->epochNumber)) {
            ret = Dtls13RlAddPlaintextHeader(ssl, output, ack, (word16)length);
            if (ret != 0)
                break;

            ssl->buffers.outputBuffer.length += length + DTLS_RECORD_HEADER_SZ;
        }
        else {
            outputSize = ssl->buffers.outputBuffer.bufferSize -
                         ssl->buffers.outputBuffer.idx -
                         ssl->buffers.outputBuffer.length;

            headerSize = Dtls13GetRlHeaderLength(ssl, 1);

            ret = BuildTls13Message(ssl, output, (int)outputSize,
                output + headerSize, (int)length, ack, 0, 0, 0);
            if (ret < 0)
                break;

            ssl->buffers.outputBuffer.length += (word32)ret;
            ret = 0;
        }

        left = (word16)(left - n);
        while (n-- > 0 && rn != NULL)
            rn = rn->next;
    } while (left > 0);
    /* A flush to make room cut the ACKs short. Those already built wait in
     * the output buffer; keep the record numbers not yet in one, for when
     * the output drains. */
    if (ret == WC_NO_ERR_TRACE(WANT_WRITE)) {
        Dtls13RecordNumber* sent = ssl->dtls13Rtx.seenRecords;

        while (sent != NULL && sent != rn) {
            Dtls13RecordNumber* next = sent->next;

            XFREE(sent, ssl->heap, DYNAMIC_TYPE_DTLS_MSG);
            sent = next;
        }
        ssl->dtls13Rtx.seenRecords = rn;
        ssl->dtls13Rtx.seenRecordsCount = left;
        ssl->dtls13Rtx.sendAcks = 1;
    }
#ifdef WOLFSSL_RW_THREADED
    wc_UnLockMutex(&ssl->dtls13Rtx.mutex);
#endif
    if (ret != 0)
        return ret;

    Dtls13RtxFlushAcks(ssl);

    return SendBuffered(ssl);
}

int SendDtls13Ack(WOLFSSL* ssl)
{
    int  ret;
    byte sendBlocked = ssl->options.sendBlocked;

    ret = SendDtls13AckMsg(ssl);
    /* An ACK isn't a step of connect or accept. */
    ssl->options.sendBlocked = sendBlocked;

    return ret;
}

static int Dtls13RtxRecordMatchesReqCtx(Dtls13RtxRecord* r, byte* ctx,
    byte ctxLen)
{
    /* r->data points at the 12-byte Dtls13HandshakeHeader (set by
     * Dtls13RtxNewRecord from message + recordHeaderLength); the
     * CertificateRequest body starts at r->data[DTLS13_HANDSHAKE_HEADER_SZ]
     * with a 1-byte request_context length followed by ctxLength bytes. */
    if (r->handshakeType != certificate_request)
        return 0;
    if (r->length < (word16)(DTLS13_HANDSHAKE_HEADER_SZ + 1 + ctxLen))
        return 0;
    if (r->data[DTLS13_HANDSHAKE_HEADER_SZ] != ctxLen)
        return 0;
    return XMEMCMP(ctx, r->data + DTLS13_HANDSHAKE_HEADER_SZ + 1, ctxLen) == 0;
}

int Dtls13RtxProcessingCertificate(WOLFSSL* ssl, byte* input, word32 inputSize)
{
    Dtls13RtxRecord* rtxRecord = ssl->dtls13Rtx.rtxRecords;
    Dtls13RtxRecord** prevNext = &ssl->dtls13Rtx.rtxRecords;
    byte ctxLength;

    WOLFSSL_ENTER("Dtls13RtxProcessingCertificate");

    if (inputSize <= 1) {
        WOLFSSL_MSG("Malformed Certificate");
        return BAD_FUNC_ARG;
    }

    ctxLength = *input;

    if (inputSize < (word32)ctxLength + OPAQUE8_LEN) {
        WOLFSSL_MSG("Malformed Certificate");
        return BAD_FUNC_ARG;
    }

    while (rtxRecord != NULL) {
        if (Dtls13RtxRecordMatchesReqCtx(rtxRecord, input + 1, ctxLength)) {
            Dtls13RtxRecordUnlink(ssl, prevNext, rtxRecord);
            Dtls13FreeRtxBufferRecord(ssl, rtxRecord);
            return 0;
        }
        prevNext = &rtxRecord->next;
        rtxRecord = rtxRecord->next;
    }

    /* This isn't an error since we just can't find a Dtls13RtxRecord that
     * matches the Request Context. Request Context validity is checked
     * later. */
    WOLFSSL_MSG("Can't find any previous Certificate Request");
    return 0;
}

int wolfSSL_dtls13_has_pending_msg(WOLFSSL* ssl)
{
    return (ssl != NULL) && (ssl->dtls13Rtx.rtxRecords != NULL);
}

#ifndef WOLFSSL_TLS13_IGNORE_AEAD_LIMITS
/* Limits specified by
 * https://www.rfc-editor.org/rfc/rfc9147.html#name-aead-limits
 * We specify the limit by which we need to do a key update as the halfway point
 * to the hard decryption fail limit. */
int Dtls13CheckAEADFailLimit(WOLFSSL* ssl)
{
    w64wrapper keyUpdateLimit;
    w64wrapper hardLimit;
    switch (ssl->specs.bulk_cipher_algorithm) {
#if defined(BUILD_AESGCM) || (defined(HAVE_CHACHA) && defined(HAVE_POLY1305))
        case wolfssl_aes_gcm:
        case wolfssl_chacha:
            hardLimit = DTLS_AEAD_AES_GCM_CHACHA_FAIL_LIMIT;
            keyUpdateLimit = DTLS_AEAD_AES_GCM_CHACHA_FAIL_KU_LIMIT;
            break;
#endif
#ifdef HAVE_AESCCM
        case wolfssl_aes_ccm:
            if (ssl->specs.aead_mac_size == AES_CCM_8_AUTH_SZ) {
                /* Limit is 2^7. The RFC recommends that
                 * "TLS_AES_128_CCM_8_SHA256 is not suitable for general use".
                 * We still should enforce the limit. */
                hardLimit = DTLS_AEAD_AES_CCM_8_FAIL_LIMIT;
                keyUpdateLimit = DTLS_AEAD_AES_CCM_8_FAIL_KU_LIMIT;
            }
            else {
                /* Limit is 2^23.5.
                 * Without the fraction is 11863283 (0x00B504F3)
                 * Half of this value is    5931641 (0x005A8279) */
                hardLimit = DTLS_AEAD_AES_CCM_FAIL_LIMIT;
                keyUpdateLimit = DTLS_AEAD_AES_CCM_FAIL_KU_LIMIT;
            }
            break;
#endif
        case wolfssl_cipher_null:
            /* No encryption being done. The MAC check must have failed. */
            return 0;
        default:
            WOLFSSL_MSG("Unrecognized ciphersuite for AEAD limit check");
            WOLFSSL_ERROR_VERBOSE(DECRYPT_ERROR);
            return DECRYPT_ERROR;
    }
    if (ssl->dtls13DecryptEpoch == NULL) {
        WOLFSSL_MSG("Dtls13CheckAEADFailLimit: ssl->dtls13DecryptEpoch should "
                    "not be NULL");
        WOLFSSL_ERROR_VERBOSE(BAD_STATE_E);
        return BAD_STATE_E;
    }
    w64Increment(&ssl->dtls13DecryptEpoch->dropCount);
    if (w64GT(ssl->dtls13DecryptEpoch->dropCount, hardLimit)) {
        /* We have reached the hard limit for failed decryptions. */
        WOLFSSL_MSG("Connection exceeded hard AEAD limit");
        WOLFSSL_ERROR_VERBOSE(DECRYPT_ERROR);
        return DECRYPT_ERROR;
    }
    else if (w64GT(ssl->dtls13DecryptEpoch->dropCount, keyUpdateLimit)) {
        WOLFSSL_MSG("Connection exceeded key update limit. Issuing key update");
        /* If not waiting for a response then request a key update. */
        if (!ssl->keys.updateResponseReq) {
            ssl->dtls13DoKeyUpdate = 1;
            ssl->dtls13InvalidateBefore = ssl->dtls13PeerEpoch;
            w64Increment(&ssl->dtls13InvalidateBefore);
        }
    }
    return 0;
}
#endif

#ifdef WOLFSSL_DTLS_CH_FRAG
int wolfSSL_dtls13_allow_ch_frag(WOLFSSL *ssl, int enabled)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;
    if (ssl->options.side == WOLFSSL_CLIENT_END) {
        return WOLFSSL_FAILURE;
    }
    ssl->options.dtls13ChFrag = !!enabled;
    return WOLFSSL_SUCCESS;
}

int wolfSSL_dtls13_allow_send_ch1_fragmented(WOLFSSL* ssl, int enabled)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;
    if (ssl->options.side == WOLFSSL_SERVER_END)
        return WOLFSSL_FAILURE;
    ssl->options.dtls13SendCh1Frag = !!enabled;
    return WOLFSSL_SUCCESS;
}

int wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(WOLFSSL_CTX* ctx,
    size_t maxBytes)
{
    if (ctx == NULL)
        return BAD_FUNC_ARG;
    if (ctx->method->side == WOLFSSL_CLIENT_END)
        return WOLFSSL_FAILURE;
#ifndef NO_WOLFSSL_SERVER
    if (DtlsChPoolSetMaxBytes(&ctx->dtlsChPool, ctx->heap, maxBytes) != 0)
        return BAD_FUNC_ARG;
    return WOLFSSL_SUCCESS;
#else
    /* No server, no pool to size */
    (void)maxBytes;
    return WOLFSSL_FAILURE;
#endif
}
#endif

#ifdef WOLFSSL_DTLS13_NO_HRR_ON_RESUME
int wolfSSL_dtls13_no_hrr_on_resume(WOLFSSL *ssl, int enabled)
{
    if (ssl == NULL)
        return BAD_FUNC_ARG;
    if (ssl->options.side == WOLFSSL_CLIENT_END) {
        return WOLFSSL_FAILURE;
    }
    ssl->options.dtls13NoHrrOnResume = !!enabled;
    return WOLFSSL_SUCCESS;
}
#endif

#endif /* WOLFSSL_DTLS13 */
