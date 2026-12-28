/* test_internal_async_whitebox.c -- MC/DC white-box driver for
 * wolfssl_local_AsyncSlotBusy and wolfSSL_AsyncPush in src/internal.c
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

/* From the API, no event is pending while the cipher has no object of that
 * type, and wolfSSL_AsyncPush() never meets an occupied slot. The rows here
 * reach both. */

#include <wolfssl/options.h>

#include <src/internal.c>

#include <stdio.h>

#if defined(WOLFSSL_ASYNC_CRYPT) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_TLS)

static WOLFSSL g_ssl;
static WOLFSSL_CTX g_ctx;
static WC_ASYNC_DEV g_queued;
static WC_ASYNC_DEV g_other;
#if defined(BUILD_AES) || defined(BUILD_AESGCM)
static Aes g_aes;
#endif
#ifdef BUILD_DES3
static Des3 g_des3;
#endif
static int g_rows;
static int g_failed;

typedef struct {
    WC_ASYNC_DEV* slot;  /* ssl->asyncDev */
    int useAes;          /* cipher->aes set */
    int useDes3;         /* cipher->des3 set */
    int busy;            /* expected result */
    const char* what;
} Row;

static void wb_check(int ok, const char* what)
{
    if (!ok) {
        printf("internal async white-box: row \"%s\" failed\n", what);
        g_failed++;
    }
    g_rows++;
}

static void wb_slot_busy_rows(void)
{
    size_t i;
    Ciphers cipher;
    const Row tbl[] = {
        { NULL,     1, 1, 0, "empty slot" },
        { &g_other, 1, 1, 1, "foreign device" },
    #if defined(BUILD_AES) || defined(BUILD_AESGCM)
        { &g_aes.asyncDev, 1, 0, 0, "own AES device" },
        { &g_aes.asyncDev, 0, 0, 1, "AES device, cipher without AES" },
    #endif
    #ifdef BUILD_DES3
        { &g_des3.asyncDev, 0, 1, 0, "own 3DES device" },
        { &g_des3.asyncDev, 0, 0, 1, "3DES device, cipher without 3DES" },
    #endif
    };

    for (i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
        XMEMSET(&cipher, 0, sizeof(cipher));
    #if defined(BUILD_AES) || defined(BUILD_AESGCM)
        if (tbl[i].useAes)
            cipher.aes = &g_aes;
    #endif
    #ifdef BUILD_DES3
        if (tbl[i].useDes3)
            cipher.des3 = &g_des3;
    #endif
        g_ssl.asyncDev = tbl[i].slot;
        wb_check(wolfssl_local_AsyncSlotBusy(&g_ssl, &cipher) == tbl[i].busy,
                 tbl[i].what);
    }
    g_ssl.asyncDev = NULL;
}

/* A rejected push leaves the slot and the queue as they were. */
static void wb_push_rows(void)
{
    WOLF_EVENT_QUEUE* queue = &g_ctx.event_queue;

    if (wolfEventQueue_Init(queue) != 0) {
        wb_check(0, "event queue init");
        return;
    }
    g_ssl.ctx = &g_ctx;
    g_ssl.asyncDev = NULL;

    wb_check(wolfSSL_AsyncPush(NULL, &g_queued) ==
                 WC_NO_ERR_TRACE(BAD_FUNC_ARG),
             "push without ssl");
    wb_check(wolfSSL_AsyncPush(&g_ssl, NULL) ==
                 WC_NO_ERR_TRACE(BAD_FUNC_ARG),
             "push without device");

    wb_check((wolfSSL_AsyncInit(&g_ssl, &g_queued, 0) == 0) &&
             (wolfSSL_AsyncPush(&g_ssl, &g_queued) ==
                 WC_NO_ERR_TRACE(WC_PENDING_E)) &&
             (g_ssl.asyncDev == &g_queued) &&
             (wolfEventQueue_Count(queue) == 1),
             "push into empty slot");
    wb_check((wolfSSL_AsyncInit(&g_ssl, &g_other, 0) == 0) &&
             (wolfSSL_AsyncPush(&g_ssl, &g_other) ==
                 WC_NO_ERR_TRACE(BAD_STATE_E)) &&
             (g_ssl.asyncDev == &g_queued) &&
             (wolfEventQueue_Count(queue) == 1),
             "push over another device's event");
    wb_check((wolfSSL_AsyncPush(&g_ssl, &g_queued) ==
                 WC_NO_ERR_TRACE(BAD_STATE_E)) &&
             (g_ssl.asyncDev == &g_queued) &&
             (wolfEventQueue_Count(queue) == 1),
             "push of the queued event again");

    (void)wolfEventQueue_Remove(queue, &g_queued.event);
    g_ssl.asyncDev = NULL;
    g_ssl.ctx = NULL;
    wolfEventQueue_Free(queue);
}

#if !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_CERTS) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_RW_THREADED)
static int wb_async_send(WOLFSSL* ssl, char* data, int length, void* ctx)
{
    (void)ssl;
    (void)data;
    (void)ctx;
    return length;
}

/* Resume verification with a previously reported leaf verdict. The same
 * error must not be reported twice. A different late error is reported. */
static int wb_leaf_calls;
static int wb_leaf_cb(int ok, WOLFSSL_X509_STORE_CTX* store)
{
    (void)store;
    wb_leaf_calls++;
    return ok;
}

static void wb_leaf_completion(WOLFSSL_CTX* ctx)
{
    int row;

    for (row = 0; row < 3; row++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        WC_ASYNC_DEV dev;
        ProcPeerCertArgs* args;
        byte msg[OPAQUE24_LEN] = { 0 };
        word32 idx = 0;
        int ret;
        int expected = row ? WC_NO_ERR_TRACE(ASN_VERSION_E) : 0;
        int calls = row == 2;

        if (ssl != NULL && ssl->async == NULL)
            ssl->async = (struct WOLFSSL_ASYNC*)XMALLOC(sizeof(*ssl->async),
                ssl->heap, DYNAMIC_TYPE_ASYNC);
        if (ssl == NULL || ssl->async == NULL) {
            wb_check(0, "leaf completion setup");
            wolfSSL_free(ssl);
            return;
        }
        wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, wb_leaf_cb);
        ssl->CBIOSend = wb_async_send;
        XMEMSET(ssl->async, 0, sizeof(*ssl->async));
        args = (ProcPeerCertArgs*)ssl->async->args;
        args->lastErr = expected;
        args->leafVerifyErr = row == 2 ? WC_NO_ERR_TRACE(ASN_AFTER_DATE_E) :
                                        expected;
        XMEMSET(&dev, 0, sizeof(dev));
        dev.event.type = WOLF_EVENT_TYPE_ASYNC_WOLFSSL;
        dev.event.state = WOLF_EVENT_STATE_DONE;
        ssl->asyncDev = &dev;
        ssl->options.asyncState = TLS_ASYNC_VERIFY;
        wb_leaf_calls = 0;
        ret = ProcessPeerCerts(ssl, msg, &idx, sizeof(msg));
#ifdef WOLFSSL_ALWAYS_VERIFY_CB
        if (!row)
            calls = 1;
#endif
        wb_check(ret == expected && ssl->asyncDev == NULL &&
            wb_leaf_calls == calls, "leaf callback delivery after completion");
        ssl->asyncDev = NULL;
        wolfSSL_free(ssl);
    }
}

#if defined(WOLFSSL_TRUST_PEER_CERT) && !defined(IGNORE_KEY_EXTENSIONS) && \
    !defined(WOLFSSL_ASYNC_CERT_YIELD) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && !defined(WOLFSSL_SMALL_CERT_VERIFY)
#ifndef USE_CERT_BUFFERS_2048
    #define USE_CERT_BUFFERS_2048
#endif
#include <wolfssl/certs_test.h>
#define WB_SAVED_LEAF
/* Model a provider completing a trusted leaf with a saved chain rejection.
 * If its error code was lost, the rejection must still prevent the peer
 * copy. Use an incompatible key usage to give the later check a distinct
 * error. The control has no saved rejection. */
static void wb_saved_leaf(WOLFSSL_CTX* ctx)
{
    int row;

    for (row = 0; row < 3; row++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        WC_ASYNC_DEV dev;
        ProcPeerCertArgs* args;
        DecodedCert cert;
        buffer der;
        byte msg[OPAQUE24_LEN] = { 0 };
        word32 idx = 0;
        int ret;

        if (ssl != NULL && ssl->async == NULL)
            ssl->async = (struct WOLFSSL_ASYNC*)XMALLOC(sizeof(*ssl->async),
                ssl->heap, DYNAMIC_TYPE_ASYNC);
        if (ssl == NULL || ssl->async == NULL) {
            wb_check(0, "saved leaf setup");
            wolfSSL_free(ssl);
            return;
        }
        wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, NULL);
        ssl->CBIOSend = wb_async_send;
        ssl->specs.kea = rsa_kea;
        XMEMSET(ssl->async, 0, sizeof(*ssl->async));
        args = (ProcPeerCertArgs*)ssl->async->args;
        XMEMSET(&der, 0, sizeof(der));
        der.buffer = (byte*)server_cert_der_2048;
        der.length = sizeof_server_cert_der_2048;
        InitDecodedCert(&cert, der.buffer, der.length, ssl->heap);
        ret = ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL);
        if (ret != 0) {
            wb_check(0, "decode saved leaf");
            FreeDecodedCert(&cert);
            wolfSSL_free(ssl);
            return;
        }
        cert.extKeyUsageSet = 1;
        cert.extKeyUsage = KEYUSE_DIGITAL_SIG;
        args->certs = &der;
        args->dCert = &cert;
        args->dCertInit = 1;
        args->count = args->totalCerts = 1;
        args->haveTrustPeer = 1;
        args->verifyErr = row != 0;
        args->lastErr = row == 2 ? WC_NO_ERR_TRACE(ASN_VERSION_E) : 0;
        XMEMSET(&dev, 0, sizeof(dev));
        dev.event.type = WOLF_EVENT_TYPE_ASYNC_WOLFSSL;
        dev.event.state = WOLF_EVENT_STATE_DONE;
        ssl->asyncDev = &dev;
        ssl->options.asyncState = TLS_ASYNC_BUILD;
        ret = ProcessPeerCerts(ssl, msg, &idx, sizeof(msg));
        wb_check(ret == (row == 2 ? WC_NO_ERR_TRACE(ASN_VERSION_E) :
                                   WC_NO_ERR_TRACE(KEYUSE_ENCIPHER_E)) &&
            ssl->options.havePeerCert == (row == 0),
            "saved rejection and key usage error precedence");
        ssl->asyncDev = NULL;
        FreeDecodedCert(&cert);
        wolfSSL_free(ssl);
    }
}
#endif

/* A pending verification replays from the handshake header. A replay
 * already at offset zero must not rewind the cursor a second time. */
static void wb_pending_certificate(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method());
    int row;

    if (ctx == NULL) {
        wb_check(0, "DTLS certificate setup");
        return;
    }
    for (row = 0; row < 4; row++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        WC_ASYNC_DEV dev;
        byte* msg;
        int ret;

        if (ssl == NULL || GrowInputBuffer(ssl, 32, 0) != 0) {
            wb_check(0, "DTLS certificate buffer");
            wolfSSL_free(ssl);
            break;
        }
        ssl->CBIOSend = wb_async_send;
        ssl->options.serverState = SERVER_HELLO_COMPLETE;
        ssl->msgsReceived.got_server_hello = 1;
        ssl->options.processReply = runProcessingOneMessage;
        ssl->curRL.type = handshake;
        ssl->curRL.pvMajor = ssl->version.major;
        ssl->curRL.pvMinor = ssl->version.minor;
        ssl->curSize = DTLS_HANDSHAKE_HEADER_SZ + OPAQUE24_LEN;
        ssl->buffers.inputBuffer.length = ssl->curSize;
        msg = ssl->buffers.inputBuffer.buffer;
        XMEMSET(msg, 0, ssl->curSize);
        msg[0] = certificate;
        msg[3] = msg[11] = OPAQUE24_LEN;
        XMEMSET(&dev, 0, sizeof(dev));
        dev.event.type = WOLF_EVENT_TYPE_ASYNC_WOLFSSL;
        dev.event.state = WOLF_EVENT_STATE_PENDING;
        ssl->asyncDev = &dev;
        ssl->dtls_timeout_init = 2;
        ssl->dtls_timeout = 8;
        if (row < 2) {
            word32 idx = row ? DTLS_HANDSHAKE_HEADER_SZ : 0;
            ssl->error = WC_NO_ERR_TRACE(WC_PENDING_E);
            ret = DoHandShakeMsgType(ssl, msg, &idx, certificate, OPAQUE24_LEN,
                                      ssl->curSize);
            wb_check(ret == WC_NO_ERR_TRACE(WC_PENDING_E) && idx == 0,
                     "suspended message cursor");
        }
        else {
            if (row == 3) {
                dev.event.state = WOLF_EVENT_STATE_DONE;
                dev.event.ret = WC_NO_ERR_TRACE(MEMORY_E);
            }
            ret = DoProcessReplyEx(ssl, 0);
            wb_check(ret == (row == 2 ? WC_NO_ERR_TRACE(WC_PENDING_E) :
                                       WC_NO_ERR_TRACE(MEMORY_E)) &&
                     ssl->dtls_timeout == (row == 2 ? 2 : 8),
                     "pending and failed certificate timeout");
        }
        ssl->asyncDev = NULL;
        wolfSSL_free(ssl);
    }
    wb_leaf_completion(ctx);
#ifdef WB_SAVED_LEAF
    wb_saved_leaf(ctx);
#endif
    wolfSSL_CTX_free(ctx);
}
#endif

int main(void)
{
    wb_slot_busy_rows();
    wb_push_rows();
#if !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_CERTS) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_RW_THREADED)
    wb_check(wolfSSL_Init() == WOLFSSL_SUCCESS, "wolfSSL_Init");
    wb_pending_certificate();
    wolfSSL_Cleanup();
#endif

    printf("internal async white-box: %d rows%s\n", g_rows,
           (g_failed != 0) ? ", with failures" : "");
    return g_failed != 0;
}

#else

int main(void)
{
    printf("internal async white-box: skipped (async crypt not built)\n");
    return 0;
}

#endif
