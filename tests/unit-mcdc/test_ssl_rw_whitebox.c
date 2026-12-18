/* test_ssl_rw_whitebox.c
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

/* White-box MC/DC supplement for the cover traffic helpers in
 * src/ssl_api_rw.c, which src/ssl.c includes.
 *
 * wolfSSL_send_cover_traffic() refuses every state these helpers guard
 * against before calling them, and wolfSSL_write_internal() turns every
 * send failure into WOLFSSL_FATAL_ERROR. The helpers are called directly
 * here, with wolfssl_local_SendData_ex() replaced by a stub that returns
 * the result under test.
 *
 * main() returns 0 unless a check does not hold. */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/internal.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && \
    defined(WOLFSSL_TLS13) && !defined(WOLFSSL_THREADED_CRYPT) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(HAVE_WRITE_DUP)

#include <stdio.h>

static int wbSendRet;
static int wbSendErr;

/* Stand in for wolfssl_local_SendData_ex(): set ssl->error and return the
 * result under test.
 *
 * @return  wbSendRet.
 */
static int wb_send_data(WOLFSSL* ssl, const void* data, size_t sz, int padSz)
{
    (void)data;
    (void)sz;
    (void)padSz;
    ssl->error = wbSendErr;
    return wbSendRet;
}
#define wolfssl_local_SendData_ex wb_send_data

#include <src/ssl.c>

/* Run wolfssl_cover_traffic_send() with the stubbed send result.
 *
 * @return  1 when the result is the one expected, otherwise 0.
 */
static int wb_cover_send(WOLFSSL* ssl, int sendRet, int sendErr, int expect)
{
    wbSendRet = sendRet;
    wbSendErr = sendErr;
    ssl->error = 0;
    return wolfssl_cover_traffic_send(ssl, 0) == expect;
}

/* Set or clear the state wolfssl_local_InHandshakeForSend() reads.
 *
 * @return  0.
 */
static int wb_set_handshake_done(WOLFSSL* ssl, int done)
{
    ssl->options.handShakeState = done ? HANDSHAKE_DONE : NULL_STATE;
    ssl->options.connectState = done ? FINISHED_DONE : CONNECT_BEGIN;
    return 0;
}

int main(void)
{
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int failed = 0;
    int maxPad;

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        puts("ssl_rw white-box: wolfSSL_Init failed, skipped");
        return 0;
    }
    ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (ctx != NULL)
        ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        puts("ssl_rw white-box: fixture setup failed, skipped");
        wolfSSL_CTX_free(ctx);
        wolfSSL_Cleanup();
        return 0;
    }

    /* The send failure is reported from ssl->error, unless none was set. */
    (void)wb_set_handshake_done(ssl, 1);
    if (!wb_cover_send(ssl, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(SOCKET_ERROR_E), WC_NO_ERR_TRACE(SOCKET_ERROR_E)))
        failed = 1;
    if (!wb_cover_send(ssl, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR), 0,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)))
        failed = 1;
    /* A blocked record is WANT_WRITE; a blocked handshake flight is not
     * for this call to finish. */
    if (!wb_cover_send(ssl, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(WANT_WRITE), WC_NO_ERR_TRACE(WANT_WRITE)))
        failed = 1;
    (void)wb_set_handshake_done(ssl, 0);
    if (!wb_cover_send(ssl, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(WANT_WRITE), WC_NO_ERR_TRACE(BAD_STATE_E)))
        failed = 1;
    (void)wb_set_handshake_done(ssl, 1);
#ifdef WOLFSSL_QUIC
    /* An error wolfSSL_write_internal() returns as is. */
    ssl->quic.method = (const WOLFSSL_QUIC_METHOD*)ctx;
    if (!wb_cover_send(ssl, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR), 0,
            WC_NO_ERR_TRACE(BAD_FUNC_ARG)))
        failed = 1;
    ssl->quic.method = NULL;
#endif

#ifdef HAVE_MAX_FRAGMENT
    /* No fragment limit recorded: the send fragment size bounds padding. */
    ssl->max_fragment = 0;
    if (wolfssl_cover_traffic_max_pad(ssl) !=
            wolfssl_local_GetMaxSendFragSize(ssl))
        failed = 1;
    /* A negotiated limit keeps a byte for the content type. */
    ssl->max_fragment = 1024;
    maxPad = wolfssl_cover_traffic_max_pad(ssl);
    if (maxPad != 1024 - 1)
        failed = 1;
    ssl->max_fragment = MAX_RECORD_SIZE;
#endif
    (void)maxPad;

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();

    if (failed)
        puts("ssl_rw white-box: unexpected cover traffic result");
    return failed;
}

#else
int main(void)
{
    return 0;
}
#endif
