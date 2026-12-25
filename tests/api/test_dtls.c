/* test_dtls.c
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

#include <tests/unit.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
#include <wolfssl/wolfcrypt/hmac.h>

#include <tests/utils.h>
#include <tests/api/api.h>
#include <tests/api/test_dtls.h>

/* Cast used to make send()/recv() buffer arguments portable between
 * Windows (char*) and POSIX (void*). Mirrors the private macro in
 * tests/api.c so the DTLS plaintext/fragments tests moved out of api.c
 * still build here. */
#ifdef USE_WINDOWS_API
    #define MESSAGE_TYPE_CAST char*
#else
    #define MESSAGE_TYPE_CAST void*
#endif

int test_dtls12_basic_connection_id(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS_CID) && !defined(WOLFSSL_NO_TLS12)
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    unsigned char server_cid[] = { 0, 1, 2, 3, 4, 5 };
    unsigned char readBuf[40];
    void *        cid = NULL;
    const char* params[] = {
#ifndef NO_RSA
#ifndef NO_SHA256
#if defined(WOLFSSL_AES_128) && defined(WOLFSSL_STATIC_RSA)
        "AES128-SHA256",
#ifdef HAVE_AESCCM
        "AES128-CCM8",
#endif
#endif /* WOLFSSL_AES_128 && WOLFSSL_STATIC_RSA */
#if defined(WOLFSSL_AES_128)
#ifndef NO_DH
        "DHE-RSA-AES128-SHA256",
#endif
        "ECDHE-RSA-AES128-SHA256",
#ifdef HAVE_AESGCM
#ifndef NO_DH
        "DHE-RSA-AES128-GCM-SHA256",
#endif
        "ECDHE-RSA-AES128-GCM-SHA256",
#endif
#endif /* WOLFSSL_AES_128 */
#endif /* NO_SHA256 */
#endif /* NO_RSA */
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305) && !defined(HAVE_FIPS)
#ifndef NO_DH
        "DHE-RSA-CHACHA20-POLY1305",
        "DHE-RSA-CHACHA20-POLY1305-OLD",
#endif
        "ECDHE-RSA-CHACHA20-POLY1305",
        "ECDHE-RSA-CHACHA20-POLY1305-OLD",
#endif
#ifndef NO_DH
#ifndef NO_PSK
        "DHE-PSK-AES128-CBC-SHA256",
    #ifdef WOLFSSL_AES_256
        "DHE-PSK-AES256-GCM-SHA384",
    #endif
#ifdef HAVE_NULL_CIPHER
        "DHE-PSK-NULL-SHA256",
#endif
        "DHE-PSK-AES128-CCM",
#endif
#endif /* !NO_DH */
    };
    size_t i;
    struct {
        byte drop:1;
        byte changeCID:1;
    } run_params[] = {
        { .drop = 0, .changeCID = 0 },
        { .drop = 1, .changeCID = 0 },
        { .drop = 0, .changeCID = 1 },
    };

    /* We check if the side included the CID in their output */
#define CLIENT_CID() mymemmem(test_ctx.s_buff, test_ctx.s_len, \
                              client_cid, sizeof(client_cid))
#define SERVER_CID() mymemmem(test_ctx.c_buff, test_ctx.c_len, \
                              server_cid, sizeof(server_cid))
#define RESET_CID(cid) if ((cid) != NULL) { \
                           ((char*)(cid))[0] = -1; \
                       }


    printf("\n");
    for (i = 0; i < XELEM_CNT(params) && EXPECT_SUCCESS(); i++) {
        size_t j;
        for (j = 0; j < XELEM_CNT(run_params); j++) {
            WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
            WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
            struct test_memio_ctx test_ctx;

            printf("Testing %s run #%ld ... ", params[i], (long int)j);

            XMEMSET(&test_ctx, 0, sizeof(test_ctx));

            ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                &ssl_s, wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method),
                0);

            ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, params[i]), 1);
            ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, params[i]), 1);

            ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
            ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, server_cid,
                    sizeof(server_cid)), 1);
            ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), 1);
            ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, client_cid,
                    sizeof(client_cid)), 1);

#ifndef NO_PSK
            if (XSTRSTR(params[i], "-PSK-") != NULL) {
                wolfSSL_set_psk_client_callback(ssl_c, my_psk_client_cb);
                wolfSSL_set_psk_server_callback(ssl_s, my_psk_server_cb);
            }
#endif

#ifdef HAVE_SECURE_RENEGOTIATION
            ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), 1);
            ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), 1);
#endif

            /* CH1 */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectNull(CLIENT_CID());
            if (run_params[j].drop) {
                test_memio_clear_buffer(&test_ctx, 0);
                test_memio_clear_buffer(&test_ctx, 1);
                ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), 1);
                ExpectNull(CLIENT_CID());
            }
            /* HVR */
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectNull(SERVER_CID());
            /* No point dropping HVR */
            /* CH2 */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectNull(CLIENT_CID());
            if (run_params[j].drop) {
                test_memio_clear_buffer(&test_ctx, 0);
                test_memio_clear_buffer(&test_ctx, 1);
                ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), 1);
                ExpectNull(CLIENT_CID());
            }
            /* Server first flight */
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectNull(SERVER_CID());
            if (run_params[j].drop) {
                test_memio_clear_buffer(&test_ctx, 0);
                test_memio_clear_buffer(&test_ctx, 1);
                ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), 1);
                ExpectNull(SERVER_CID());
            }
            /* Client second flight */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectNotNull(CLIENT_CID());
            if (run_params[j].drop) {
                test_memio_clear_buffer(&test_ctx, 0);
                test_memio_clear_buffer(&test_ctx, 1);
                ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), 1);
                ExpectNotNull(CLIENT_CID());
            }
            /* Server second flight */
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_negotiate(ssl_s), 1);
            ExpectNotNull(SERVER_CID());
            if (run_params[j].drop) {
                test_memio_clear_buffer(&test_ctx, 0);
                test_memio_clear_buffer(&test_ctx, 1);
                ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), 1);
                ExpectNotNull(SERVER_CID());
            }
            /* Client complete connection */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), 1);
            ExpectNull(CLIENT_CID());

            /* Write some data */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_write(ssl_c, params[i],
                    (int)XSTRLEN(params[i])), XSTRLEN(params[i]));
            ExpectNotNull(CLIENT_CID());
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_write(ssl_s, params[i],
                    (int)XSTRLEN(params[i])), XSTRLEN(params[i]));
            ExpectNotNull(SERVER_CID());
            /* Read the data */
            wolfSSL_SetLoggingPrefix("client");
            XMEMSET(readBuf, 0, sizeof(readBuf));
            ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)),
                    XSTRLEN(params[i]));
            ExpectStrEQ(readBuf, params[i]);
            XMEMSET(readBuf, 0, sizeof(readBuf));
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)),
                    XSTRLEN(params[i]));
            ExpectStrEQ(readBuf, params[i]);
            /* Write short data */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_write(ssl_c, params[i], 1), 1);
            ExpectNotNull(CLIENT_CID());
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_write(ssl_s, params[i], 1), 1);
            ExpectNotNull(SERVER_CID());
            /* Read the short data */
            XMEMSET(readBuf, 0, sizeof(readBuf));
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), 1);
            ExpectIntEQ(readBuf[0], params[i][0]);
            XMEMSET(readBuf, 0, sizeof(readBuf));
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 1);
            ExpectIntEQ(readBuf[0], params[i][0]);
            /* Write some data but with wrong CID */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_write(ssl_c, params[i],
                    (int)XSTRLEN(params[i])), XSTRLEN(params[i]));
            /* Reset client cid. */
            ExpectNotNull(cid = CLIENT_CID());
            RESET_CID(cid);
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_write(ssl_s, params[i],
                    (int)XSTRLEN(params[i])), XSTRLEN(params[i]));
            /* Reset server cid. */
            ExpectNotNull(cid = SERVER_CID());
            RESET_CID(cid);
            /* Try to read the data but it shouldn't be there */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

#ifdef HAVE_SECURE_RENEGOTIATION
            /* do two SCR's */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            /* SCR's after the first one have extra internal logic */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

            if (run_params[j].changeCID) {
                ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, client_cid,
                        sizeof(client_cid)), 0);
                /* Forcefully change the CID */
                ssl_c->dtlsCidInfo->rx->id[0] = -1;
                /* We need to init the rehandshake from the client, otherwise
                 * we won't be able to test changing the CID. It would be
                 * rejected by the record CID matching code. */
                wolfSSL_SetLoggingPrefix("client");
                ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), -1);
                ExpectIntEQ(wolfSSL_get_error(ssl_c, -1),
                        WOLFSSL_ERROR_WANT_READ);
                ExpectNotNull(CLIENT_CID());
                ExpectIntEQ(wolfSSL_SSL_renegotiate_pending(ssl_c), 1);
                /* Server first flight */
                wolfSSL_SetLoggingPrefix("server");
                ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
                /* We expect the server to reject the CID change. */
                ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), DTLS_CID_ERROR);
                goto loop_exit;
            }
            /* Server init'd SCR */
            /* Server request */
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_Rehandshake(ssl_s), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectNotNull(SERVER_CID());
            ExpectIntEQ(wolfSSL_SSL_renegotiate_pending(ssl_s), 1);
            if (run_params[j].drop) {
                test_memio_clear_buffer(&test_ctx, 0);
                test_memio_clear_buffer(&test_ctx, 1);
                ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), 1);
                ExpectNotNull(SERVER_CID());
            }
            /* Init SCR on client side with the server's request */
            /* CH no HVR on SCR */
            XMEMSET(readBuf, 0, sizeof(readBuf));
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectNotNull(CLIENT_CID());
            ExpectIntEQ(wolfSSL_SSL_renegotiate_pending(ssl_c), 1);
            if (run_params[j].drop) {
                test_memio_clear_buffer(&test_ctx, 0);
                test_memio_clear_buffer(&test_ctx, 1);
                ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), 1);
                ExpectNotNull(CLIENT_CID());
            }
            /* Server first flight */
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectNotNull(SERVER_CID());
            if (run_params[j].drop) {
                test_memio_clear_buffer(&test_ctx, 0);
                test_memio_clear_buffer(&test_ctx, 1);
                ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), 1);
                ExpectNotNull(SERVER_CID());
            }
            /* Client second flight */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectNotNull(CLIENT_CID());
            if (run_params[j].drop) {
                test_memio_clear_buffer(&test_ctx, 0);
                test_memio_clear_buffer(&test_ctx, 1);
                ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), 1);
                ExpectNotNull(CLIENT_CID());
            }
            ExpectIntEQ(wolfSSL_write(ssl_c, params[i],
                    (int)XSTRLEN(params[i])), XSTRLEN(params[i]));
            /* Server second flight */
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_negotiate(ssl_s), 1);
            XMEMSET(readBuf, 0, sizeof(readBuf));
            ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)),
                    XSTRLEN(params[i]));
            ExpectStrEQ(readBuf, params[i]);
            if (!run_params[j].drop) {
                ExpectIntEQ(wolfSSL_write(ssl_s, params[i],
                        (int)XSTRLEN(params[i])), XSTRLEN(params[i]));
            }
            /* Test loading old epoch */
            /* Client complete connection */
            wolfSSL_SetLoggingPrefix("client");
            if (!run_params[j].drop) {
                ExpectIntEQ(wolfSSL_negotiate(ssl_c), 1);
                XMEMSET(readBuf, 0, sizeof(readBuf));
                ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)),
                        XSTRLEN(params[i]));
                ExpectStrEQ(readBuf, params[i]);
            }
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), 1);
            ExpectNull(CLIENT_CID());
            ExpectIntEQ(wolfSSL_SSL_renegotiate_pending(ssl_c), 0);
            ExpectIntEQ(wolfSSL_SSL_renegotiate_pending(ssl_s), 0);
#endif
            /* Close connection */
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
            ExpectNotNull(CLIENT_CID());
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SHUTDOWN_NOT_DONE);
            ExpectNotNull(SERVER_CID());
            wolfSSL_SetLoggingPrefix("client");
            ExpectIntEQ(wolfSSL_shutdown(ssl_c), 1);
            wolfSSL_SetLoggingPrefix("server");
            ExpectIntEQ(wolfSSL_shutdown(ssl_s), 1);

#ifdef HAVE_SECURE_RENEGOTIATION
loop_exit:
#endif
            wolfSSL_SetLoggingPrefix(NULL);
            wolfSSL_free(ssl_c);
            wolfSSL_CTX_free(ctx_c);
            wolfSSL_free(ssl_s);
            wolfSSL_CTX_free(ctx_s);

            if (EXPECT_SUCCESS())
                printf("ok\n");
            else
                printf("failed\n");
        }

    }

#undef CLIENT_CID
#undef SERVER_CID
#undef RESET_CID
#endif
    return EXPECT_RESULT();
}

/* Only one side gives the other a CID, so the other side's records carry none */
int test_dtls12_one_sided_connection_id(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS_CID) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_RSA) && !defined(NO_SHA256) && defined(WOLFSSL_AES_128) && \
    defined(HAVE_ECC) && ((defined(HAVE_AES_CBC) && \
    !defined(WOLFSSL_AEAD_ONLY)) || defined(HAVE_AESGCM))
    unsigned char cid[] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    const char* params[] = {
#if defined(HAVE_AES_CBC) && !defined(WOLFSSL_AEAD_ONLY)
        "ECDHE-RSA-AES128-SHA256",
#endif
#ifdef HAVE_AESGCM
        "ECDHE-RSA-AES128-GCM-SHA256",
#endif
    };
    unsigned char readBuf[40];
    size_t i;
    int side;

    for (i = 0; i < XELEM_CNT(params) && EXPECT_SUCCESS(); i++) {
        for (side = 0; side < 2 && EXPECT_SUCCESS(); side++) {
            WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
            WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
            struct test_memio_ctx test_ctx;
            int len = (int)XSTRLEN(params[i]);

            XMEMSET(&test_ctx, 0, sizeof(test_ctx));
            ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                &ssl_s, wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method),
                0);
            ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, params[i]), 1);
            ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, params[i]), 1);
            ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
            ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), 1);
            ExpectIntEQ(wolfSSL_dtls_cid_set(side == 0 ? ssl_c : ssl_s, cid,
                    sizeof(cid)), 1);

            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl_c), 1);
            ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl_s), 1);

            ExpectIntEQ(wolfSSL_write(ssl_c, params[i], len), len);
            XMEMSET(readBuf, 0, sizeof(readBuf));
            ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), len);
            ExpectStrEQ(readBuf, params[i]);
            ExpectIntEQ(wolfSSL_write(ssl_s, params[i], len), len);
            XMEMSET(readBuf, 0, sizeof(readBuf));
            ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), len);
            ExpectStrEQ(readBuf, params[i]);

            wolfSSL_free(ssl_c);
            wolfSSL_free(ssl_s);
            wolfSSL_CTX_free(ctx_c);
            wolfSSL_CTX_free(ctx_s);
        }
    }
#endif
    return EXPECT_RESULT();
}


/** Test DTLS 1.3 behavior when server hits WANT_WRITE during HRR
 * The test sets up a DTLS 1.3 connection where the server is forced to
 * return WANT_WRITE when sending the HelloRetryRequest. After the handshake,
 * application data is exchanged in both directions to verify the connection
 * works as expected.
 */

/** Test DTLS 1.3 behavior when every other write returns WANT_WRITE
 * The test sets up a DTLS 1.3 connection where both client and server
 * alternate between WANT_WRITE and successful writes. After the handshake,
 * application data is exchanged in both directions to verify the connection
 * works as expected.
 *
 * Data exchanged after the handshake is also tested with simulated WANT_WRITE
 * conditions to ensure the connection remains functional.
 */

int test_wolfSSL_dtls_cid_parse(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID)
    /* Taken from Wireshark. Right-click -> copy -> ... as escaped string */
    /* Plaintext ServerHelloDone. No CID. */
    byte noCid[] =
            "\x16\xfe\xfd\x00\x00\x00\x00\x00\x00\x00\x04\x00\x0c\x0e\x00\x00" \
            "\x00\x00\x04\x00\x00\x00\x00\x00\x00";
    /* 1.2 app data containing CID */
    byte cid12[] =
            "\x19\xfe\xfd\x00\x01\x00\x00\x00\x00\x00\x01\x77\xa3\x79\x34\xb3" \
            "\xf1\x1f\x34\x00\x1f\xdb\x8c\x28\x25\x9f\xe1\x02\x26\x77\x1c\x3a" \
            "\x50\x1b\x50\x99\xd0\xb5\x20\xd8\x2c\x2e\xaa\x36\x36\xe0\xb7\xb7" \
            "\xf7\x7d\xff\xb0";
#ifdef WOLFSSL_DTLS13
    /* 1.3 app data containing CID */
    byte cid13[] =
            "\x3f\x70\x64\x04\xc6\xfb\x97\x21\xd9\x28\x27\x00\x17\xc1\x01\x86" \
            "\xe7\x23\x2c\xad\x65\x83\xa8\xf4\xbf\xbf\x7b\x25\x16\x80\x19\xc3" \
            "\x81\xda\xf5\x3f";
#endif

    ExpectPtrEq(wolfSSL_dtls_cid_parse(noCid, sizeof(noCid), 8), NULL);
    ExpectPtrEq(wolfSSL_dtls_cid_parse(cid12, sizeof(cid12), 8), cid12 + 11);
#ifdef WOLFSSL_DTLS13
    ExpectPtrEq(wolfSSL_dtls_cid_parse(cid13, sizeof(cid13), 8), cid13 + 1);
#endif
#endif
    return EXPECT_RESULT();
}

/* Argument validation for the ConnectionID APIs. */
int test_wolfSSL_dtls_cid_args(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    unsigned char cid[] = { 0xC1, 0xC2, 0xC3, 0xC4 };
    unsigned char buf[sizeof(cid)];
    unsigned char* cid0 = NULL;
    unsigned int cidSz = 0;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL ssl is rejected by every entry point. */
    ExpectIntEQ(wolfSSL_dtls_cid_use(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(NULL), 0);
    ExpectIntEQ(wolfSSL_dtls_cid_set(NULL, cid, sizeof(cid)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_cid_get_rx_size(NULL, &cidSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_cid_get_rx(NULL, buf, sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_cid_get0_rx(NULL, &cid0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_cid_get_tx_size(NULL, &cidSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_cid_get_tx(NULL, buf, sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_cid_get0_tx(NULL, &cid0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Setting a CID before enabling the extension fails. */
    ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl), 0);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl, cid, sizeof(cid)),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));

    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl), 1);
    /* A NULL buffer with a non-zero size is rejected, while (NULL, 0) is an
     * empty CID. */
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl, NULL, sizeof(cid)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl, NULL, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl, cid,
        (unsigned int)wolfSSL_dtls_cid_max_size() + 1),
        WC_NO_ERR_TRACE(LENGTH_ERROR));
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl, cid, sizeof(cid)), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_set_pending_peer(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char peer[10];
    unsigned int peerSz;
    unsigned char readBuf[10];
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    unsigned char server_cid[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Setup DTLS contexts */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLS_client_method, wolfDTLS_server_method), 0);

    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, server_cid,
            sizeof(server_cid)), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, client_cid,
            sizeof(client_cid)), 1);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    peerSz = sizeof(peer);
    /* Fail since no peer set */
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl_s, peer, &peerSz), 0);
    ExpectIntEQ(wolfSSL_dtls_set_pending_peer(ssl_s, (void*)"123", 4), 1);
    ExpectIntEQ(wolfSSL_write(ssl_c, "test", 5), 5);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 5);
    ExpectStrEQ(readBuf, "test");
    peerSz = sizeof(peer);
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl_s, peer, &peerSz), 1);
    ExpectIntEQ(peerSz, 4);
    ExpectStrEQ(peer, "123");

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID) && \
    !defined(WOLFSSL_NO_SOCK) && defined(XINET_PTON) && \
    defined(HAVE_SOCKADDR) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT)
    {
        /* Exercise the "already the current peer" branch, which needs real
         * AF_INET addresses (sockAddrEqual() validates the sockaddr). */
        WOLFSSL_CTX* ctx = NULL;
        WOLFSSL* ssl = NULL;
        void* cur = NULL;
        void* other = NULL;
        unsigned int addrSz = (unsigned int)sizeof(SOCKADDR_IN);

        ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
        ExpectNotNull(ssl = wolfSSL_new(ctx));
        ExpectNotNull(cur =
            wolfSSL_dtls_create_peer(11111, (char*)"127.0.0.1"));
        ExpectNotNull(other =
            wolfSSL_dtls_create_peer(22222, (char*)"127.0.0.1"));

        /* NULL object fails. */
        ExpectIntEQ(wolfSSL_dtls_set_pending_peer(NULL, cur, addrSz),
            WOLFSSL_FAILURE);

        /* Make 'cur' the current peer. */
        ExpectIntEQ(wolfSSL_dtls_set_peer(ssl, cur, addrSz), WOLFSSL_SUCCESS);

        /* A different address goes to the pending slot (SockAddrSet path). */
        ExpectIntEQ(wolfSSL_dtls_set_pending_peer(ssl, other, addrSz),
            WOLFSSL_SUCCESS);
        /* The current address matches: the staged pending peer is cleared. */
        ExpectIntEQ(wolfSSL_dtls_set_pending_peer(ssl, cur, addrSz),
            WOLFSSL_SUCCESS);
        /* Matches again with no pending peer left to clear. */
        ExpectIntEQ(wolfSSL_dtls_set_pending_peer(ssl, cur, addrSz),
            WOLFSSL_SUCCESS);

        wolfSSL_dtls_free_peer(cur);
        wolfSSL_dtls_free_peer(other);
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID)
/* Capture the single client->server record currently buffered, then reset the
 * server's incoming buffer so the next record can be captured independently. */
static int test_dtls_capture_record(struct test_memio_ctx* test_ctx,
        byte* out, int* outLen)
{
    EXPECT_DECLS;
    ExpectIntEQ(test_ctx->s_msg_count, 1);
    if (EXPECT_SUCCESS()) {
        *outLen = test_ctx->s_len;
        XMEMCPY(out, test_ctx->s_buff, (size_t)test_ctx->s_len);
        test_ctx->s_len = 0;
        test_ctx->s_msg_count = 0;
        test_ctx->s_msg_pos = 0;
    }
    return EXPECT_RESULT();
}

/* Deliver a previously captured record to the server's incoming buffer. */
static void test_dtls_inject_record(struct test_memio_ctx* test_ctx,
        const byte* rec, int recLen)
{
    XMEMCPY(test_ctx->s_buff, rec, (size_t)recLen);
    test_ctx->s_len = recLen;
    test_ctx->s_msg_sizes[0] = recLen;
    test_ctx->s_msg_count = 1;
    test_ctx->s_msg_pos = 0;
}

static int test_dtls_pending_peer_not_newest(method_provider method_c,
        method_provider method_s)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char peer[10];
    unsigned int peerSz;
    unsigned char readBuf[10];
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    unsigned char server_cid[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    byte recA[512], recB[512], recC[512];
    int lenA = 0, lenB = 0, lenC = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            method_c, method_s), 0);

    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, server_cid, sizeof(server_cid)), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, client_cid, sizeof(client_cid)), 1);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Capture three consecutive client records with increasing seq numbers. */
    ExpectIntEQ(wolfSSL_write(ssl_c, "msgA", 5), 5);
    ExpectIntEQ(test_dtls_capture_record(&test_ctx, recA, &lenA), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_write(ssl_c, "msgB", 5), 5);
    ExpectIntEQ(test_dtls_capture_record(&test_ctx, recB, &lenB), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_write(ssl_c, "msgC", 5), 5);
    ExpectIntEQ(test_dtls_capture_record(&test_ctx, recC, &lenC), TEST_SUCCESS);

    /* Deliver the newer record (B) first to advance the receive window. */
    test_dtls_inject_record(&test_ctx, recB, lenB);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 5);
    ExpectStrEQ(readBuf, "msgB");
    peerSz = sizeof(peer);
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl_s, peer, &peerSz), 0);

    /* Nominate a pending peer, then deliver the older record (A). It is a valid
     * CID record but not newer than B, so the peer must NOT be updated. */
    ExpectIntEQ(wolfSSL_dtls_set_pending_peer(ssl_s, (void*)"123", 4), 1);
    test_dtls_inject_record(&test_ctx, recA, lenA);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 5);
    ExpectStrEQ(readBuf, "msgA");
    peerSz = sizeof(peer);
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl_s, peer, &peerSz), 0);

    /* Nominate again, then deliver the newest record (C). Now the peer must be
     * updated. */
    ExpectIntEQ(wolfSSL_dtls_set_pending_peer(ssl_s, (void*)"456", 4), 1);
    test_dtls_inject_record(&test_ctx, recC, lenC);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 5);
    ExpectStrEQ(readBuf, "msgC");
    peerSz = sizeof(peer);
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl_s, peer, &peerSz), 1);
    ExpectIntEQ(peerSz, 4);
    ExpectStrEQ(peer, "456");

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);

    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_dtls_set_pending_peer_not_newest(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID)
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_dtls_pending_peer_not_newest(wolfDTLSv1_2_client_method,
            wolfDTLSv1_2_server_method), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(test_dtls_pending_peer_not_newest(wolfDTLSv1_3_client_method,
            wolfDTLSv1_3_server_method), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* Test that a pending peer survives a handshake call that returns early
 * because application data is still waiting to be read.
 *
 * No record is read in that call, so the pending peer must still be there for
 * the next record, which moves the connection to the new address.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_wolfSSL_dtls_pending_peer_app_data_pending(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID) && \
    defined(HAVE_SECURE_RENEGOTIATION) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char peer[10];
    unsigned int peerSz;
    byte msg[32];
    byte reply[sizeof(msg)];
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    unsigned char server_cid[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    int i;

    for (i = 0; i < (int)sizeof(msg); i++) {
        msg[i] = (byte)i;
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, server_cid, sizeof(server_cid)), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, client_cid, sizeof(client_cid)), 1);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Leave application data buffered by reading less than was written. */
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)),
        (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, 8), 8);
    ExpectIntGT(wolfSSL_pending(ssl_c), 0);

    /* The peer moves. The renegotiation stops before reading any record. */
    ExpectIntEQ(wolfSSL_dtls_set_pending_peer(ssl_c, (void*)"123", 4), 1);
    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(APP_DATA_READY));
    if (ssl_c != NULL) {
        ExpectNotNull(ssl_c->buffers.dtlsCtx.pendingPeer.sa);
    }
    peerSz = sizeof(peer);
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl_c, peer, &peerSz), 0);

    /* The server answers the ClientHello. */
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    /* Read the pending data, then let the renegotiation complete. */
    XMEMSET(reply, 0, sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
        (int)sizeof(msg) - 8);
    ExpectBufEQ(reply, msg + 8, sizeof(msg) - 8);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The first record read after the data was drained moved the peer. */
    peerSz = sizeof(peer);
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl_c, peer, &peerSz), 1);
    ExpectIntEQ(peerSz, 4);
    ExpectStrEQ(peer, "123");

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_CID)
/* Set up a DTLS 1.3 connection, optionally negotiating CID, and drain all
 * post-handshake messages (session tickets, ACKs) so both buffers are empty. */
static int test_dtls13_cid_setup(struct test_memio_ctx* test_ctx,
        WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c,
        WOLFSSL** ssl_s, const byte* serverCid, word32 serverCidSz)
{
    EXPECT_DECLS;
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    byte readBuf[16];
    int i;

    XMEMSET(test_ctx, 0, sizeof(*test_ctx));

    ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    if (serverCid != NULL) {
        ExpectIntEQ(wolfSSL_dtls_cid_use(*ssl_c), 1);
        ExpectIntEQ(wolfSSL_dtls_cid_set(*ssl_c, (unsigned char*)serverCid,
                serverCidSz), 1);
        ExpectIntEQ(wolfSSL_dtls_cid_use(*ssl_s), 1);
        ExpectIntEQ(wolfSSL_dtls_cid_set(*ssl_s, client_cid,
                sizeof(client_cid)), 1);
    }

    ExpectIntEQ(test_memio_do_handshake(*ssl_c, *ssl_s, 10, NULL), 0);

    for (i = 0; i < 5 && EXPECT_SUCCESS() &&
            (test_ctx->c_len > 0 || test_ctx->s_len > 0); i++) {
        if (test_ctx->c_len > 0)
            ExpectIntEQ(wolfSSL_read(*ssl_c, readBuf, sizeof(readBuf)), -1);
        if (test_ctx->s_len > 0)
            ExpectIntEQ(wolfSSL_read(*ssl_s, readBuf, sizeof(readBuf)), -1);
    }
    ExpectIntEQ(test_ctx->c_len, 0);
    ExpectIntEQ(test_ctx->s_len, 0);

    return EXPECT_RESULT();
}

/* Build a post-handshake handshake message of type hsType with the given body
 * and encrypt it with the client's current traffic keys. The message sequence
 * number is the one the server expects next. */
static int test_dtls13_build_post_hs_msg(WOLFSSL* ssl_c, WOLFSSL* ssl_s,
        byte hsType, const byte* body, word16 bodyLen, byte* rec, int* recSz)
{
    EXPECT_DECLS;
    /* largest body a caller builds: a cid_immediate with the longest CID the
     * wire format allows (RFC 9146 Section 3: opaque<0..2^8-1>) */
    byte msg[DTLS_HANDSHAKE_HEADER_SZ + 2 + 1 + 255 + 1];
    size_t idx = 0;

    if (DTLS_HANDSHAKE_HEADER_SZ + bodyLen > (int)sizeof(msg)) {
        ExpectFail();
        return EXPECT_RESULT();
    }

    msg[idx++] = hsType;
    c32to24(bodyLen, msg + idx);
    idx += 3;
    c16toa(ssl_s->keys.dtls_expected_peer_handshake_number, msg + idx);
    idx += 2;
    /* fragment_offset */
    c32to24(0, msg + idx);
    idx += 3;
    /* fragment_length */
    c32to24(bodyLen, msg + idx);
    idx += 3;
    XMEMCPY(msg + idx, body, bodyLen);
    idx += bodyLen;

    ExpectIntGT(*recSz = BuildTls13Message(ssl_c, rec, *recSz, msg, (int)idx,
            handshake, 0, 0, 0), 0);

    return EXPECT_RESULT();
}

/* Inject a crafted post-handshake message into the server, expect it to fail
 * with expErr and to alert the client with a fatal alert of type expAlert. */
static int test_dtls13_post_hs_cid_msg_err(byte hsType, const byte* body,
        word16 bodyLen, int useCid, int expErr, int expAlert)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_ALERT_HISTORY h;
    const byte serverCid[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    byte rec[256];
    int recSz = (int)sizeof(rec);
    byte readBuf[16];

    ExpectIntEQ(test_dtls13_cid_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, useCid ? serverCid : NULL,
            useCid ? (word32)sizeof(serverCid) : 0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_build_post_hs_msg(ssl_c, ssl_s, hsType, body,
            bodyLen, rec, &recSz), TEST_SUCCESS);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
            recSz), 0);

    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), expErr);

    /* the server must send a fatal alert */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    XMEMSET(&h, 0, sizeof(h));
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_rx.level, alert_fatal);
    ExpectIntEQ(h.last_rx.code, expAlert);

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);

    return EXPECT_RESULT();
}
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && WOLFSSL_DTLS13 &&
        * WOLFSSL_DTLS_CID */

int test_dtls13_new_connection_id(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_CID)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char server_cid[] = { 0, 1, 2, 3 };
    /* one 3-byte CID, usage cid_spare */
    const byte spareBody[] = { 0x00, 0x04, 0x03, 0xaa, 0xbb, 0xcc, 0x01 };
    /* NewConnectionId(cid_immediate) carrying a CID longer than the negotiated
     * one, so a stale AEAD record-size cache would under-allocate. This ensures
     * the cache is cleared when setting the CID.
     * The cids list holds a leading empty CID (must be skipped) followed by the
     * new CID. */
    byte newCid[8];
    byte immBody[2 + 1 + 1 + sizeof(newCid) + 1];
    word16 immBodyLen = 0;
    unsigned char cidBuf[64];
    unsigned int cidSz = 0;
    word16 i;
    int grsOld = 0, grsNew = 0;
    byte rec[256];
    int recSz = (int)sizeof(rec);
    byte readBuf[16];
    const byte* parsedCid = NULL;

    for (i = 0; i < (word16)sizeof(newCid); i++)
        newCid[i] = (byte)(0xA0 + i);
    immBody[immBodyLen++] = 0x00;                              /* cidsLen hi */
    immBody[immBodyLen++] = (byte)(1 + 1 + sizeof(newCid));    /* cidsLen lo */
    immBody[immBodyLen++] = 0x00;                 /* leading empty CID */
    immBody[immBodyLen++] = (byte)sizeof(newCid); /* CID length */
    XMEMCPY(immBody + immBodyLen, newCid, sizeof(newCid));
    immBodyLen += (word16)sizeof(newCid);
    immBody[immBodyLen++] = 0x00;                 /* usage cid_immediate */

    /* usage cid_spare: the new CID may be discarded, ours must not change */
    ExpectIntEQ(test_dtls13_cid_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, server_cid, sizeof(server_cid)), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_build_post_hs_msg(ssl_c, ssl_s, new_connection_id,
            spareBody, sizeof(spareBody), rec, &recSz), TEST_SUCCESS);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
            recSz), 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    TEST_DTLS13_PUMP(ssl_s);
    /* the server ACKed the message */
    ExpectIntGT(test_ctx.c_len, 0);
    ExpectIntEQ(wolfSSL_dtls_cid_get_tx_size(ssl_s, &cidSz), 1);
    ExpectIntEQ(cidSz, sizeof(server_cid));
    ExpectIntEQ(wolfSSL_dtls_cid_get_tx(ssl_s, cidBuf, sizeof(cidBuf)), 1);
    ExpectBufEQ(cidBuf, server_cid, sizeof(server_cid));

    /* duplicate delivery: the retransmitted record must be dropped */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
            recSz), 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* connection must still work in both directions */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_write(ssl_c, "test", 5), 5);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 5);
    ExpectStrEQ(readBuf, "test");
    ExpectIntEQ(wolfSSL_write(ssl_s, "back", 5), 5);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), 5);
    ExpectStrEQ(readBuf, "back");

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
    ssl_c = ssl_s = NULL;
    ctx_c = ctx_s = NULL;

    /* usage cid_immediate: the first non-empty CID must be used for all
     * records sent from now on, including the ACK of this message */
    ExpectIntEQ(test_dtls13_cid_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, server_cid, sizeof(server_cid)), TEST_SUCCESS);
    /* Exchange application data first so the server's traffic-epoch keys are
     * fully installed. Otherwise the injected NewConnectionId would be the
     * first epoch-3 record the server decrypts, which installs keys and
     * incidentally clears the record-size cache. */
    ExpectIntEQ(wolfSSL_write(ssl_c, "hi", 3), 3);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 3);
    /* prime the record-size overhead cache while the negotiated CID is
     * still in use */
    ExpectIntGT(grsOld = wolfssl_local_GetRecordSize(ssl_s, 200, 1), 0);
    recSz = (int)sizeof(rec);
    ExpectIntEQ(test_dtls13_build_post_hs_msg(ssl_c, ssl_s, new_connection_id,
            immBody, immBodyLen, rec, &recSz), TEST_SUCCESS);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
            recSz), 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    TEST_DTLS13_PUMP(ssl_s);
    cidSz = 0;
    ExpectIntEQ(wolfSSL_dtls_cid_get_tx_size(ssl_s, &cidSz), 1);
    ExpectIntEQ(cidSz, sizeof(newCid));
    ExpectIntEQ(wolfSSL_dtls_cid_get_tx(ssl_s, cidBuf, sizeof(cidBuf)), 1);
    ExpectBufEQ(cidBuf, newCid, sizeof(newCid));
    /* the ACK record already carries the new CID */
    ExpectIntGT(test_ctx.c_len, 0);
    ExpectNotNull(parsedCid = wolfSSL_dtls_cid_parse(test_ctx.c_buff,
            (unsigned int)test_ctx.c_len, sizeof(newCid)));
    if (parsedCid != NULL)
        ExpectBufEQ(parsedCid, newCid, sizeof(newCid));
    /* the cached record-size overhead must now reflect the longer CID */
    ExpectIntGT(grsNew = wolfssl_local_GetRecordSize(ssl_s, 200, 1), 0);
    ExpectIntEQ(grsNew - grsOld,
            (int)sizeof(newCid) - (int)sizeof(server_cid));

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_new_connection_id_long_cid(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_CID)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char server_cid[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    /* RFC 9146 Section 3: ConnectionId is opaque<0..2^8-1> */
    byte newCid[255];
    byte immBody[2 + 1 + sizeof(newCid) + 1];
    word16 immBodyLen = 0;
    unsigned char cidBuf[sizeof(newCid)];
    unsigned int cidSz = 0;
    const unsigned char* parsedCid = NULL;
    int grsOld = 0, grsNew = 0;
    byte rec[512];
    int recSz = (int)sizeof(rec);
    byte readBuf[16];
    word16 i;

    for (i = 0; i < (word16)sizeof(newCid); i++)
        newCid[i] = (byte)i;
    immBody[immBodyLen++] = (byte)((1 + sizeof(newCid)) >> 8); /* cidsLen hi */
    immBody[immBodyLen++] = (byte)(1 + sizeof(newCid));        /* cidsLen lo */
    immBody[immBodyLen++] = (byte)sizeof(newCid);              /* CID length */
    XMEMCPY(immBody + immBodyLen, newCid, sizeof(newCid));
    immBodyLen += (word16)sizeof(newCid);
    immBody[immBodyLen++] = 0x00;                 /* usage cid_immediate */

    /* The peer chooses the CID that we put in the records we send, and it can
     * be as long as 255 bytes. DTLS_CID_MAX_SIZE bounds only the CID that we
     * ask to receive, thus it must not limit this one. */
    ExpectIntEQ(test_dtls13_cid_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, server_cid, sizeof(server_cid)), TEST_SUCCESS);
    /* Exchange application data first so the server's traffic-epoch keys are
     * fully installed, then prime the record-size overhead cache while the
     * negotiated CID is still in use. */
    ExpectIntEQ(wolfSSL_write(ssl_c, "hi", 3), 3);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 3);
    ExpectIntGT(grsOld = wolfssl_local_GetRecordSize(ssl_s, 200, 1), 0);

    ExpectIntEQ(test_dtls13_build_post_hs_msg(ssl_c, ssl_s, new_connection_id,
            immBody, immBodyLen, rec, &recSz), TEST_SUCCESS);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
            recSz), 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    TEST_DTLS13_PUMP(ssl_s);

    ExpectIntEQ(wolfSSL_dtls_cid_get_tx_size(ssl_s, &cidSz), 1);
    ExpectIntEQ(cidSz, (unsigned int)sizeof(newCid));
    ExpectIntEQ(wolfSSL_dtls_cid_get_tx(ssl_s, cidBuf, sizeof(cidBuf)), 1);
    ExpectBufEQ(cidBuf, newCid, sizeof(newCid));
    /* the ACK of that message already carries the whole new CID */
    ExpectIntGT(test_ctx.c_len, 0);
    ExpectNotNull(parsedCid = wolfSSL_dtls_cid_parse(test_ctx.c_buff,
            (unsigned int)test_ctx.c_len, sizeof(newCid)));
    if (parsedCid != NULL)
        ExpectBufEQ(parsedCid, newCid, sizeof(newCid));
    /* the record framing must have grown with the CID */
    ExpectIntGT(grsNew = wolfssl_local_GetRecordSize(ssl_s, 200, 1), 0);
    ExpectIntEQ(grsNew - grsOld,
            (int)sizeof(newCid) - (int)sizeof(server_cid));

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_new_connection_id_not_negotiated(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_CID)
    /* one 3-byte CID, usage cid_spare */
    const byte body[] = { 0x00, 0x04, 0x03, 0xaa, 0xbb, 0xcc, 0x01 };

    /* RFC 9147 Section 9: receiving a CID message when CIDs were not
     * negotiated must be answered with an unexpected_message alert */
    ExpectIntEQ(test_dtls13_post_hs_cid_msg_err(new_connection_id, body,
            sizeof(body), 0, WC_NO_ERR_TRACE(SANITY_MSG_E),
            unexpected_message), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_post_hs_cid_msg_err(request_connection_id,
            (const byte*)"\x02", 1, 0, WC_NO_ERR_TRACE(SANITY_MSG_E),
            unexpected_message), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A DTLS 1.3 handshake message that fails the early check inside an
 * encrypted record comes from the authenticated peer, so it stays fatal with
 * an alert. Only plaintext records are dropped. */
int test_dtls13_encrypted_bad_hs_msg_fatal(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_CID)
    /* A ServerHello, which DTLS 1.3 never encrypts. */
    ExpectIntEQ(test_dtls13_post_hs_cid_msg_err(server_hello,
            (const byte*)"\x00", 1, 0, WC_NO_ERR_TRACE(OUT_OF_ORDER_E),
            unexpected_message), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_request_connection_id(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_CID)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const byte body[] = { 0x02 }; /* num_cids */
    const byte serverCid[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    byte rec[256];
    int recSz = (int)sizeof(rec);
    byte readBuf[16];

    /* the request is ACKed but ignored: we never send NewConnectionId */
    ExpectIntEQ(test_dtls13_cid_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, serverCid, sizeof(serverCid)), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_build_post_hs_msg(ssl_c, ssl_s,
            request_connection_id, body, sizeof(body), rec, &recSz),
            TEST_SUCCESS);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
            recSz), 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    TEST_DTLS13_PUMP(ssl_s);
    ExpectIntGT(test_ctx.c_len, 0);
    /* nothing but the ACK reaches the client */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_ctx.s_len, 0);

    /* connection must still work in both directions */
    ExpectIntEQ(wolfSSL_write(ssl_c, "test", 5), 5);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 5);
    ExpectStrEQ(readBuf, "test");
    ExpectIntEQ(wolfSSL_write(ssl_s, "back", 5), 5);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), 5);
    ExpectStrEQ(readBuf, "back");

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS_CID) && defined(HAVE_ECC) && !defined(NO_RSA) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && DTLS_CID_MAX_SIZE < 255
/* Rewrite the first, unfragmented Hello in a captured datagram. Keep the
 * generated cipher suites/key share, replace CID and supported_versions, and
 * discard any following records. minor == 0 omits supported_versions.
 * The output is separate from input so increasing the CID cannot overwrite
 * extensions that have not yet been copied. */
static int test_dtls_cid_rewrite_hello(const byte* input, int inputSz,
        byte* output, int outputSz, byte minor, int cidFirst, byte cidSz,
        byte legacyMinor)
{
    int off = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    int end, extLenOff, idx, cidWritten = 0;
    word32 bodySz, fragSz, fragOff;
    word16 len;
    byte cid[4 + 1 + 255];
    int cidExtSz = 5 + cidSz;
    int isClient;

    if (inputSz < off + VERSION_SZ + RAN_LEN + 1 || input[0] != handshake)
        return -1;
    isClient = input[DTLS_RECORD_HEADER_SZ] == client_hello;
    if (!isClient && input[DTLS_RECORD_HEADER_SZ] != server_hello)
        return -1;
    ato24(input + DTLS_RECORD_HEADER_SZ + 1, &bodySz);
    ato24(input + DTLS_RECORD_HEADER_SZ + 6, &fragOff);
    ato24(input + DTLS_RECORD_HEADER_SZ + 9, &fragSz);
    ato16(input + DTLS_RECORD_HEADER_SZ - 2, &len);
    if (fragOff != 0 || fragSz != bodySz || bodySz < VERSION_SZ + RAN_LEN + 1 ||
            bodySz > (word32)(inputSz - off) ||
            len > inputSz - DTLS_RECORD_HEADER_SZ ||
            bodySz + DTLS_HANDSHAKE_HEADER_SZ > len)
        return -1;
    end = off + (int)bodySz;
    off += VERSION_SZ + RAN_LEN;
    off += 1 + input[off]; /* session ID */
    if (off >= end)
        return -1;
    if (isClient) {
        off += 1 + input[off]; /* legacy cookie */
        if (off + 2 > end)
            return -1;
        ato16(input + off, &len);
        off += 2 + len; /* cipher suites */
        if (off >= end)
            return -1;
        off += 1 + input[off]; /* compression methods */
    }
    else
        off += 3; /* cipher suite and compression method */
    if (off + 2 > end)
        return -1;
    extLenOff = off;
    ato16(input + off, &len);
    off += 2;
    if (off + len != end || end + cidExtSz + 7 > outputSz)
        return -1;

    XMEMCPY(output, input, (size_t)off);
    output[DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + 1] = legacyMinor;
    idx = off;
    c16toa(TLSXT_CONNECTION_ID, cid);
    c16toa((word16)(1 + cidSz), cid + 2);
    cid[4] = cidSz;
    XMEMSET(cid + 5, 0x5A, cidSz);
    if (cidFirst || minor == 0) {
        XMEMCPY(output + idx, cid, (size_t)cidExtSz);
        idx += cidExtSz;
        cidWritten = 1;
    }
    while (off < end) {
        word16 type;
        if (off + 4 > end)
            return -1;
        ato16(input + off, &type);
        ato16(input + off + 2, &len);
        if (off + 4 + len > end)
            return -1;
        if (type == TLSXT_SUPPORTED_VERSIONS) {
            if (minor != 0) {
                c16toa(type, output + idx);
                c16toa((word16)(isClient ? 3 : 2), output + idx + 2);
                idx += 4;
                if (isClient)
                    output[idx++] = 2;
                output[idx++] = DTLS_MAJOR;
                output[idx++] = minor;
                if (!cidWritten) {
                    XMEMCPY(output + idx, cid, (size_t)cidExtSz);
                    idx += cidExtSz;
                    cidWritten = 1;
                }
            }
        }
        else if (type != TLSXT_CONNECTION_ID) {
            XMEMCPY(output + idx, input + off, (size_t)(4 + len));
            idx += 4 + len;
        }
        off += 4 + len;
    }
    if (!cidWritten)
        return -1;
    c16toa((word16)(idx - extLenOff - 2), output + extLenOff);
    bodySz = (word32)(idx - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ);
    c32to24(bodySz, output + DTLS_RECORD_HEADER_SZ + 1);
    c32to24(bodySz, output + DTLS_RECORD_HEADER_SZ + 9);
    c16toa((word16)(idx - DTLS_RECORD_HEADER_SZ),
            output + DTLS_RECORD_HEADER_SZ - 2);
    return idx;
}

/* Drive the real Hello handlers using only public wolfSSL APIs. Changing a
 * Hello changes the transcript, so stop after the receiving endpoint processes
 * it rather than trying to finish with the unmodified sender. */
static int test_dtls_cid_wire(byte msgType, byte minor, int cidFirst,
        byte cidSz, byte legacyMinor, int retry, int expected)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *receiver;
    struct test_memio_ctx test_ctx;
    byte input[4096], output[4096], cid[255], wantCid[255];
    int inputSz, outputSz, ret, round;
#ifdef HAVE_SUPPORTED_CURVES
    int group = WOLFSSL_ECC_SECP256R1;
#endif
    unsigned int txSz = 0;
    int toClient = msgType == server_hello;
    method_provider clientMethod = wolfDTLS_client_method;

#ifndef WOLFSSL_NO_TLS12
    /* Exercise the legacy client handler directly. */
    if (toClient && minor == 0)
        clientMethod = wolfDTLSv1_2_client_method;
#endif
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            clientMethod, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), WOLFSSL_SUCCESS);
#ifdef HAVE_SUPPORTED_CURVES
    /* Keep the generated Hello unfragmented, including in PQ-enabled builds. */
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s, &group, 1), WOLFSSL_SUCCESS);
#endif
#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
    if (retry)
        ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);
#else
    (void)retry;
#endif
    receiver = toClient ? ssl_c : ssl_s;

    for (round = 0; round <= retry && EXPECT_SUCCESS(); round++) {
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
#ifndef WOLFSSL_DTLS13
        /* Complete the mandatory HelloVerifyRequest exchange before mutating
         * the verified ClientHello or generating the real ServerHello. */
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
#endif
        if (toClient) {
            ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_READ);
        }
        inputSz = (int)sizeof(input);
        ExpectIntEQ(test_memio_copy_message(&test_ctx, toClient,
                (char*)input, &inputSz, 0), 0);
        ExpectIntGT(inputSz, DTLS_RECORD_HEADER_SZ);
        if (!EXPECT_SUCCESS())
            break;
        /* On the retry round, this must be another ClientHello, proving the
         * client processed an HRR rather than a normal server flight. */
        ExpectIntEQ(input[DTLS_RECORD_HEADER_SZ], msgType);
        outputSz = test_dtls_cid_rewrite_hello(input, inputSz, output,
                (int)sizeof(output),
                retry && round == 0 ? (byte)DTLSv1_3_MINOR : minor, cidFirst, cidSz,
                retry && round == 0 ? (byte)DTLSv1_2_MINOR : legacyMinor);
        ExpectIntGT(outputSz, 0);
        if (!EXPECT_SUCCESS())
            break;
        test_memio_clear_buffer(&test_ctx, toClient);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, toClient,
                (const char*)output, outputSz), 0);
        ret = toClient ? wolfSSL_connect(ssl_c) : wolfSSL_accept(ssl_s);
        ExpectIntEQ(ret, WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(receiver, ret),
                round < retry ? WOLFSSL_ERROR_WANT_READ : expected);
        if (round < retry || expected == WOLFSSL_ERROR_WANT_READ) {
            ExpectIntEQ(wolfSSL_version(receiver),
                    round < retry || minor == DTLSv1_3_MINOR ?
                    DTLS1_3_VERSION : DTLS1_2_VERSION);
        }
        ExpectIntEQ(wolfSSL_dtls_cid_get_tx_size(receiver, &txSz),
                WOLFSSL_SUCCESS);
        ExpectIntEQ(txSz,
                expected == WOLFSSL_ERROR_WANT_READ || retry ? cidSz : 0);
        if (txSz > 0 && EXPECT_SUCCESS()) {
            XMEMSET(wantCid, 0x5A, cidSz);
            ExpectIntEQ(wolfSSL_dtls_cid_get_tx(receiver, cid, sizeof(cid)),
                    WOLFSSL_SUCCESS);
            ExpectBufEQ(cid, wantCid, cidSz);
        }
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

int test_dtls_cid_negotiate_oversize(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS_CID) && defined(HAVE_ECC) && !defined(NO_RSA) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && DTLS_CID_MAX_SIZE < 255
#ifdef WOLFSSL_DTLS13
    int order;
#endif
    byte msgType;
    for (msgType = client_hello; msgType <= (byte)server_hello; msgType++) {
#ifndef WOLFSSL_NO_TLS12
        /* A legacy ServerHello and a DTLS 1.3 server falling back on CH. */
        ExpectIntEQ(test_dtls_cid_wire(msgType, 0, 0, DTLS_CID_MAX_SIZE + 1,
                DTLSv1_2_MINOR, 0, WC_NO_ERR_TRACE(DTLS_CID_ERROR)),
                TEST_SUCCESS);
        ExpectIntEQ(test_dtls_cid_wire(msgType, 0, 0, DTLS_CID_MAX_SIZE,
                DTLSv1_2_MINOR, 0, WOLFSSL_ERROR_WANT_READ), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_DTLS13
        for (order = 0; order < 2; order++) {
            ExpectIntEQ(test_dtls_cid_wire(msgType, DTLSv1_3_MINOR, order, 255,
                    DTLSv1_2_MINOR, 0, WOLFSSL_ERROR_WANT_READ), TEST_SUCCESS);
#ifndef WOLFSSL_NO_TLS12
            if (msgType == client_hello) {
                ExpectIntEQ(test_dtls_cid_wire(msgType, DTLSv1_2_MINOR, order,
                        DTLS_CID_MAX_SIZE + 1, DTLSv1_2_MINOR, 0,
                        WC_NO_ERR_TRACE(DTLS_CID_ERROR)), TEST_SUCCESS);
            }
#endif
        }
#endif
    }
#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_NO_TLS12)
    /* Absent supported_versions with an invalid legacy 1.3 value: the Hello is
     * refused for its version. Also repeat after a stateful HRR, so the
     * previous Hello really did negotiate 1.3 and install the same TX CID. */
    ExpectIntEQ(test_dtls_cid_wire(client_hello, 0, 0, DTLS_CID_MAX_SIZE + 1,
            DTLSv1_3_MINOR, 0, WC_NO_ERR_TRACE(VERSION_ERROR)), TEST_SUCCESS);
    ExpectIntEQ(test_dtls_cid_wire(client_hello, 0, 0, DTLS_CID_MAX_SIZE + 1,
            DTLSv1_3_MINOR, 1, WC_NO_ERR_TRACE(VERSION_ERROR)), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* A DTLS ClientHello whose legacy_version is newer than DTLS 1.2, or is not
 * a DTLS version, is refused rather than negotiated. */
int test_dtls13_ch_legacy_version(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    static const byte badVersions[][2] = {
        { DTLS_MAJOR, DTLSv1_3_MINOR },
        { SSLv3_MAJOR, DTLSv1_2_MINOR }
    };
    const int verOff = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    size_t i;
#ifndef WOLFSSL_NO_TLS12
    method_provider clientMethod = wolfDTLSv1_2_client_method;
#else
    method_provider clientMethod = wolfDTLSv1_3_client_method;
#endif

#ifndef WOLFSSL_NO_TLS12
    /* A DTLS 1.2 legacy_version still negotiates DTLS 1.2. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_disable_cookie(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_2_VERSION);
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;
#endif

    for (i = 0; EXPECT_SUCCESS() &&
            i < sizeof(badVersions) / sizeof(badVersions[0]); i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, clientMethod, wolfDTLS_server_method), 0);
        ExpectIntEQ(wolfSSL_disable_cookie(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
        ExpectIntGT(test_ctx.s_len, verOff + 1);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(test_ctx.s_buff[verOff], DTLS_MAJOR);
            ExpectIntEQ(test_ctx.s_buff[verOff + 1], DTLSv1_2_MINOR);
            test_ctx.s_buff[verOff] = badVersions[i][0];
            test_ctx.s_buff[verOff + 1] = badVersions[i][1];
        }
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));

        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        wolfSSL_free(ssl_s);
        ssl_s = NULL;
        wolfSSL_CTX_free(ctx_c);
        ctx_c = NULL;
        wolfSSL_CTX_free(ctx_s);
        ctx_s = NULL;
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_cid_msg_malformed(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_CID)
    /* cids length exceeding the body */
    const byte truncated[] = { 0x00, 0x10, 0x03, 0x11, 0x22, 0x33, 0x01 };
    /* CID length exceeding the cids vector */
    const byte innerOverrun[] = { 0x00, 0x03, 0x05, 0x11, 0x22, 0x01 };
    /* RequestConnectionId must be exactly one byte */
    const byte reqTooLong[] = { 0x02, 0x00 };
    /* invalid usage */
    const byte badUsage[] = { 0x00, 0x04, 0x03, 0x11, 0x22, 0x33, 0x02 };
    /* cid_immediate with no CID to use */
    const byte immEmpty[] = { 0x00, 0x00, 0x00 };
    const byte immZeroLenCid[] = { 0x00, 0x01, 0x00, 0x00 };

    ExpectIntEQ(test_dtls13_post_hs_cid_msg_err(new_connection_id, truncated,
            sizeof(truncated), 1, WC_NO_ERR_TRACE(BUFFER_ERROR),
            decode_error), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_post_hs_cid_msg_err(new_connection_id,
            innerOverrun, sizeof(innerOverrun), 1,
            WC_NO_ERR_TRACE(BUFFER_ERROR), decode_error), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_post_hs_cid_msg_err(request_connection_id,
            reqTooLong, sizeof(reqTooLong), 1, WC_NO_ERR_TRACE(BUFFER_ERROR),
            decode_error), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_post_hs_cid_msg_err(new_connection_id, badUsage,
            sizeof(badUsage), 1, WC_NO_ERR_TRACE(INVALID_PARAMETER),
            illegal_parameter), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_post_hs_cid_msg_err(new_connection_id, immEmpty,
            sizeof(immEmpty), 1, WC_NO_ERR_TRACE(INVALID_PARAMETER),
            illegal_parameter), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_post_hs_cid_msg_err(new_connection_id,
            immZeroLenCid, sizeof(immZeroLenCid), 1,
            WC_NO_ERR_TRACE(INVALID_PARAMETER), illegal_parameter),
            TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_cid_oversized_tx(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_CID)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    const int serverCidSz = 255;
    ConnectionID* serverCid = NULL;
    unsigned int cidSz = 0;
    int protectedRecords = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, client_cid, sizeof(client_cid)), 1);

    /* The connection_id extension carries the CID that its sender wants to
     * receive, and an implementation "MUST still be able to send CIDs of
     * different lengths to other parties" (RFC 9146 Section 3).
     * DTLS_CID_MAX_SIZE only bounds the CID that we ask for, so a peer can
     * make us send one of up to 255 bytes. wolfSSL_dtls_cid_set() applies our
     * own bound, thus bypass the API and build the client CID directly. */
    ExpectNotNull(ssl_c->dtlsCidInfo);
    ExpectNotNull(serverCid = (ConnectionID*)XMALLOC(
            sizeof(*serverCid) + (size_t)serverCidSz, ssl_c->heap,
            DYNAMIC_TYPE_TLSX));
    if (EXPECT_SUCCESS()) {
        serverCid->length = (byte)serverCidSz;
        for (i = 0; i < serverCidSz; i++)
            serverCid->id[i] = (byte)i;
        ssl_c->dtlsCidInfo->rx = serverCid;
    }

    /* Drive the handshake until the server has sent its Finished. The number of
     * rounds depends on the build, thus loop while the server answers. */
    while (EXPECT_SUCCESS() &&
            ssl_s->options.acceptState < TLS13_ACCEPT_FINISHED_SENT) {
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        /* stop if the server does not answer, do not loop forever */
        ExpectIntGT(test_ctx.c_len, 0);
    }

    /* the server must keep the CID that the client asked for ... */
    ExpectIntEQ(wolfSSL_dtls_cid_get_tx_size(ssl_s, &cidSz), 1);
    ExpectIntEQ(cidSz, (unsigned int)serverCidSz);

    /* ... and put all of it in each protected record of the flight */
    for (i = 0; EXPECT_SUCCESS() && i < test_ctx.c_msg_count; i++) {
        const char* msg = NULL;
        const unsigned char* wireCid = NULL;
        int msgSz = 0;

        ExpectIntEQ(test_memio_get_message(&test_ctx, 1, &msg, &msgSz, i), 0);
        if (EXPECT_SUCCESS()) {
            wireCid = wolfSSL_dtls_cid_parse((const unsigned char*)msg,
                    (unsigned int)msgSz, (unsigned int)serverCidSz);
        }
        if (wireCid == NULL)
            continue; /* plaintext record, it carries no CID */
        ExpectBufEQ(wireCid, serverCid->id, serverCidSz);
        protectedRecords++;
    }
    ExpectIntGT(protectedRecords, 0);

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_cid_oversized_tx_post_hs(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS_CID)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char server_cid[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    const int newCidSz = 255;
    ConnectionID* newCid = NULL;
    const unsigned char* wireCid = NULL;
    const char* msg = NULL;
    int msgSz = 0;
    int i;

    ExpectIntEQ(test_dtls13_cid_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, server_cid, sizeof(server_cid)), TEST_SUCCESS);

    /* A peer can give us a longer CID after the handshake with a
     * NewConnectionId message (RFC 9147 Section 9); install the new CID
     * directly to keep this test focused on the post-handshake framing. */
    ExpectNotNull(ssl_s->dtlsCidInfo);
    ExpectNotNull(newCid = (ConnectionID*)XMALLOC(
            sizeof(*newCid) + (size_t)newCidSz, ssl_s->heap,
            DYNAMIC_TYPE_TLSX));
    if (EXPECT_SUCCESS()) {
        newCid->length = (byte)newCidSz;
        for (i = 0; i < newCidSz; i++)
            newCid->id[i] = (byte)i;
        XFREE(ssl_s->dtlsCidInfo->tx, ssl_s->heap, DYNAMIC_TYPE_TLSX);
        ssl_s->dtlsCidInfo->tx = newCid;
        /* the CID changes the record framing, drop the cached overhead */
        ssl_s->recordSzOverhead = 0;
    }

    /* the server must build its KeyUpdate with the whole CID in the header */
    ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_get_message(&test_ctx, 1, &msg, &msgSz, 0), 0);
    ExpectNotNull(wireCid = wolfSSL_dtls_cid_parse((const unsigned char*)msg,
            (unsigned int)msgSz, (unsigned int)newCidSz));
    ExpectBufEQ(wireCid, newCid->id, newCidSz);

    /* and the same for the close_notify alert */
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(test_memio_get_message(&test_ctx, 1, &msg, &msgSz, 1), 0);
    ExpectNotNull(wireCid = wolfSSL_dtls_cid_parse((const unsigned char*)msg,
            (unsigned int)msgSz, (unsigned int)newCidSz));
    ExpectBufEQ(wireCid, newCid->id, newCidSz);

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

int test_dtls_version_checking(void)
{
/* The test drives a DTLS 1.2 handshake, which needs TLS 1.2. */
#ifndef WOLFSSL_NO_TLS12
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method),
        0);

    /* CH */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    /* modify CH DTLS header to have version 1.1 (0xfe, 0xfe) */
    ExpectIntGE(test_ctx.s_len, 3);
    if (EXPECT_SUCCESS()) {
        test_ctx.s_buff[1] = 0xfe;
        test_ctx.s_buff[2] = 0xfe;
    }

    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    /* server should drop the message */
    ExpectIntEQ(test_ctx.c_len, 0);

    wolfSSL_free(ssl_c);
    ssl_c = wolfSSL_new(ctx_c);
    ExpectNotNull(ssl_c);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);

    /* try again */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && WOLFSSL_DTLS */
    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
static int test_dtls_shutdown(WOLFSSL *s, WOLFSSL *c, WOLFSSL_CTX *cc, WOLFSSL_CTX *cs)
{
    EXPECT_DECLS;
    /* Cleanup */
    wolfSSL_SetLoggingPrefix("client");
    ExpectIntEQ(wolfSSL_shutdown(c), WOLFSSL_SHUTDOWN_NOT_DONE);
    wolfSSL_SetLoggingPrefix("server");
    ExpectIntEQ(wolfSSL_shutdown(s), WOLFSSL_SHUTDOWN_NOT_DONE);
    wolfSSL_SetLoggingPrefix("client");
    ExpectIntEQ(wolfSSL_shutdown(c), 1);
    wolfSSL_SetLoggingPrefix("server");
    ExpectIntEQ(wolfSSL_shutdown(s), 1);

    wolfSSL_SetLoggingPrefix(NULL);
    wolfSSL_free(c);
    wolfSSL_CTX_free(cc);
    wolfSSL_free(s);
    wolfSSL_CTX_free(cs);
    return EXPECT_RESULT();
}

static int test_dtls_communication(WOLFSSL *s, WOLFSSL *c)
{
    EXPECT_DECLS;
    unsigned char readBuf[50];

    wolfSSL_SetLoggingPrefix("client");
    ExpectIntEQ(wolfSSL_write(c, "client message", 14), 14);

    wolfSSL_SetLoggingPrefix("server");
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(s, readBuf, sizeof(readBuf)), 14);
    ExpectStrEQ(readBuf, "client message");

    wolfSSL_SetLoggingPrefix("server");
    ExpectIntEQ(wolfSSL_write(s, "server message", 14), 14);

    wolfSSL_SetLoggingPrefix("client");
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(c, readBuf, sizeof(readBuf)), 14);
    ExpectStrEQ(readBuf, "server message");

    /* this extra round is consuming newSessionTicket and acks */
    wolfSSL_SetLoggingPrefix("client");
    ExpectIntEQ(wolfSSL_write(c, "client message 2", 16), 16);

    wolfSSL_SetLoggingPrefix("server");
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(s, readBuf, sizeof(readBuf)), 16);
    ExpectStrEQ(readBuf, "client message 2");

    wolfSSL_SetLoggingPrefix("server");
    ExpectIntEQ(wolfSSL_write(s, "server message 2", 16), 16);

    wolfSSL_SetLoggingPrefix("client");
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(c, readBuf, sizeof(readBuf)), 16);
    ExpectStrEQ(readBuf, "server message 2");

    return EXPECT_RESULT();
}

/* Drive a DTLS handshake until the dropping peer reads a genuine flight record,
 * corrupt its header, confirm the peer silently discards it, then re-deliver
 * the record and confirm the handshake still completes. */
static int test_dtls_drop_invalid_record(method_provider method_c,
    method_provider method_s, int dropServer, int unknownType)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    /* Holds one cookie-exchange/HRR/ClientHello datagram. Pinning a classical
     * group below keeps that flight small, and the ExpectIntLE(recSz) guard
     * fails loudly rather than overflowing. */
    unsigned char rec[2048];
    unsigned char* recBuf;
    int recSz = 0;
    int readIsClient = dropServer ? 0 : 1;
#if defined(HAVE_SUPPORTED_CURVES) && !defined(NO_ECC_SECP) && \
    !defined(NO_ECC256)
    int groups[1] = { WOLFSSL_ECC_SECP256R1 };
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    recBuf = readIsClient ? test_ctx.c_buff : test_ctx.s_buff;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    method_c, method_s), 0);

#if defined(HAVE_SUPPORTED_CURVES) && !defined(NO_ECC_SECP) && \
    !defined(NO_ECC256)
    /* Pin a classical group so a PQC-default build cannot fragment the first
     * flight across datagrams and break the corrupt/replay model. Set it on the
     * WOLFSSL objects, which test_memio_setup() has already created. */
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s, groups, 1), WOLFSSL_SUCCESS);
#endif

    /* Client sends the ClientHello into the server's buffer. */
    wolfSSL_SetLoggingPrefix("client");
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    /* When dropping at the client, let the server produce its first flight into
     * the client's buffer. */
    if (!dropServer) {
        wolfSSL_SetLoggingPrefix("server");
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    }

    /* Corrupt then replay the datagram the dropping peer is about to read. This
     * assumes a single-datagram flight (asserted below) so re-injecting cannot
     * merge record boundaries or drop other queued datagrams. */
    ExpectIntEQ(readIsClient ? test_ctx.c_msg_count : test_ctx.s_msg_count, 1);
    recSz = readIsClient ? test_ctx.c_len : test_ctx.s_len;
    ExpectIntGT(recSz, DTLS_RECORD_HEADER_SZ);
    ExpectIntLE(recSz, (int)sizeof(rec));
    if (EXPECT_SUCCESS()) {
        XMEMCPY(rec, recBuf, (size_t)recSz);
        if (unknownType) {
            /* Not a valid ContentType, and not a DTLS 1.3 unified-header byte
             * (those have top bits 001, i.e. 0x20-0x3F). */
            recBuf[0] = 0x63;
        }
        else {
            recBuf[DTLS_RECORD_HEADER_SZ - 2] = 0xff;
            recBuf[DTLS_RECORD_HEADER_SZ - 1] = 0xff;
        }
    }

    /* The dropping peer must silently discard the datagram: no fatal error and
     * nothing sent back to the other peer. */
    if (dropServer) {
        wolfSSL_SetLoggingPrefix("server");
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_ctx.c_len, 0);
    }
    else {
        wolfSSL_SetLoggingPrefix("client");
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_ctx.s_len, 0);
    }

    /* Re-deliver the genuine record and finish the handshake to prove the
     * association was preserved. */
    test_memio_clear_buffer(&test_ctx, readIsClient);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, readIsClient,
                    (const char*)rec, recSz),
        0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(test_dtls_communication(ssl_s, ssl_c), TEST_SUCCESS);

    wolfSSL_SetLoggingPrefix(NULL);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}

/* A DTLS peer must silently discard a handshake record whose header fails
 * validation (UNKNOWN_RECORD_TYPE, LENGTH_ERROR) and still finish the handshake.
 * Cover client and server paths for DTLS 1.2 and 1.3. */
int test_dtls_drop_invalid_record_during_handshake(void)
{
    EXPECT_DECLS;

#ifndef WOLFSSL_NO_TLS12
    /* Client drops a corrupted server flight: unknown type, then over-length. */
    ExpectIntEQ(test_dtls_drop_invalid_record(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, 0, 1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls_drop_invalid_record(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, 0, 0), TEST_SUCCESS);
    /* Server drops a ClientHello with a bad record header: over-length, then
     * unknown ContentType (dropped by the new UNKNOWN_RECORD_TYPE clause, which
     * precedes the server-side non-stateful drop branch). */
    ExpectIntEQ(test_dtls_drop_invalid_record(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, 1, 0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls_drop_invalid_record(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, 1, 1), TEST_SUCCESS);
#endif

#ifdef WOLFSSL_DTLS13
    /* Same silent-drop behavior on the DTLS 1.3 receive path (all four
     * side/corruption combinations). */
    ExpectIntEQ(test_dtls_drop_invalid_record(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method, 0, 1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls_drop_invalid_record(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method, 0, 0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls_drop_invalid_record(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method, 1, 0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls_drop_invalid_record(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method, 1, 1), TEST_SUCCESS);
#endif

    return EXPECT_RESULT();
}

/* Plaintext handshake records at epoch 0, sequence 7, each carrying a
 * corrupted handshake header. */

/* Message type that is not a handshake type. */
static const byte test_dtls_bad_hs_unknown_type[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
    0x00, 0x0c,
    0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* Finished, which only makes sense once encryption is on. */
static const byte test_dtls_bad_hs_plaintext_finished[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
    0x00, 0x0c,
    0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* Record body too short to hold a handshake header. */
static const byte test_dtls_bad_hs_truncated[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
    0x00, 0x05,
    0x01, 0x00, 0x00, 0x00, 0x00
};

/* ClientHello followed by a trailing byte, so it is not the last message
 * in its record. */
static const byte test_dtls_bad_hs_ch_not_last[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
    0x00, 0x0d,
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00
};

/* ClientKeyExchange claiming a size above the handshake size cap. */
static const byte test_dtls_bad_hs_size_over_cap[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
    0x00, 0x0c,
    0x10, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

/* ClientKeyExchange whose 16 byte fragment runs past the end of the
 * record. */
static const byte test_dtls_bad_hs_frag_past_record[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
    0x00, 0x0c,
    0x10, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

/* ClientKeyExchange of size 0 carrying a 1 byte fragment, so the fragment
 * runs past the end of the message. */
static const byte test_dtls_bad_hs_frag_past_message[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
    0x00, 0x0d,
    0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00
};

/* Each sample, with the error it ends a connection with where it is not
 * dropped, or 0 for the Finished, whose header is fine once encryption is
 * on. */
static const struct {
    const byte* dgram;
    int sz;
    int err;
} test_dtls_bad_hs_hdrs[] = {
    { test_dtls_bad_hs_unknown_type,
      (int)sizeof(test_dtls_bad_hs_unknown_type),
      WC_NO_ERR_TRACE(SANITY_MSG_E) },
    { test_dtls_bad_hs_plaintext_finished,
      (int)sizeof(test_dtls_bad_hs_plaintext_finished), 0 },
    { test_dtls_bad_hs_truncated,
      (int)sizeof(test_dtls_bad_hs_truncated),
      WC_NO_ERR_TRACE(PARSE_ERROR) },
    { test_dtls_bad_hs_ch_not_last,
      (int)sizeof(test_dtls_bad_hs_ch_not_last),
      WC_NO_ERR_TRACE(OUT_OF_ORDER_E) },
    { test_dtls_bad_hs_size_over_cap,
      (int)sizeof(test_dtls_bad_hs_size_over_cap),
      WC_NO_ERR_TRACE(HANDSHAKE_SIZE_ERROR) },
    { test_dtls_bad_hs_frag_past_record,
      (int)sizeof(test_dtls_bad_hs_frag_past_record),
      WC_NO_ERR_TRACE(INCOMPLETE_DATA) },
    { test_dtls_bad_hs_frag_past_message,
      (int)sizeof(test_dtls_bad_hs_frag_past_message),
      WC_NO_ERR_TRACE(LENGTH_ERROR) }
};

/* Room for the largest sample, a record header, a handshake header and one
 * more byte. */
#define TEST_DTLS_BAD_HS_MAX_SZ \
    (DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + 1)

#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS)
/* Copies sample i into rec with the DTLS 1.0 record version. The samples
 * carry the DTLS 1.2 one, and a DTLS 1.0 endpoint stops such a record at the
 * version check, which stays fatal, before the handshake header checks.
 * Returns the size, or 0 when rec is too small. */
static int test_dtls_bad_hs_dtls10(byte* rec, int recSz, size_t i)
{
    int sz = test_dtls_bad_hs_hdrs[i].sz;

    if (sz > recSz)
        return 0;
    XMEMCPY(rec, test_dtls_bad_hs_hdrs[i].dgram, (size_t)sz);
    /* The minor byte of the record version */
    rec[2] = DTLS_MINOR;
    return sz;
}
#endif

/* Deliver one datagram to a DTLS server that has not yet verified a
 * ClientHello and require that it is dropped without disturbing a later
 * handshake. */
static int test_dtls_drop_invalid_hs_header(method_provider method_c,
    method_provider method_s, const byte* dgram, int dgramSz)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    method_c, method_s), 0);

    /* The server has received nothing so far, so the datagram must be
     * discarded. */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)dgram,
                    dgramSz), 0);
    wolfSSL_SetLoggingPrefix("server");
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.c_len, 0);
    wolfSSL_SetLoggingPrefix(NULL);

    /* The object was preserved, so a genuine client still gets through. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}

/* A DTLS server that has not verified a ClientHello must silently discard a
 * handshake record whose handshake header is malformed. */
int test_dtls_drop_invalid_hs_header_when_unverified(void)
{
    EXPECT_DECLS;
    size_t i;
#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS)
    byte rec[TEST_DTLS_BAD_HS_MAX_SZ];
    int sz;
#endif

    for (i = 0; i < XELEM_CNT(test_dtls_bad_hs_hdrs); i++) {
#ifndef WOLFSSL_NO_TLS12
        ExpectIntEQ(test_dtls_drop_invalid_hs_header(wolfDTLSv1_2_client_method,
                    wolfDTLSv1_2_server_method, test_dtls_bad_hs_hdrs[i].dgram,
                    test_dtls_bad_hs_hdrs[i].sz), TEST_SUCCESS);
#ifndef NO_OLD_TLS
        sz = test_dtls_bad_hs_dtls10(rec, (int)sizeof(rec), i);
        ExpectIntGT(sz, 0);
        ExpectIntEQ(test_dtls_drop_invalid_hs_header(wolfDTLSv1_client_method,
                    wolfDTLSv1_server_method, rec, sz), TEST_SUCCESS);
#endif
#endif
#ifdef WOLFSSL_DTLS13
        ExpectIntEQ(test_dtls_drop_invalid_hs_header(wolfDTLSv1_3_client_method,
                    wolfDTLSv1_3_server_method, test_dtls_bad_hs_hdrs[i].dgram,
                    test_dtls_bad_hs_hdrs[i].sz), TEST_SUCCESS);
#endif
    }

    return EXPECT_RESULT();
}

/* Send one bad datagram to a stateful endpoint, mid handshake or just after,
 * and check it is dropped with no alert, the expected message number
 * unchanged, and the connection still working. Mid handshake means a server
 * just past the cookie check, a client just past the server flight. */
static int test_dtls_drop_invalid_hs_header_stateful(method_provider method_c,
    method_provider method_s, const byte* dgram, int dgramSz, int toClient,
    int afterHandshake)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_ALERT_HISTORY h;
    word16 expectedHs = 0;
    int beforeDtls13 = 0;
    char buf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&h, 0, sizeof(h));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                method_c, method_s), 0);
    ssl = toClient ? ssl_c : ssl_s;
    if (EXPECT_SUCCESS())
        beforeDtls13 = wolfSSL_version(ssl) != DTLS1_3_VERSION;

    if (!afterHandshake) {
        ExpectIntEQ(test_dtls_to_server_flight(&test_ctx, ssl_c, ssl_s),
                TEST_SUCCESS);
        if (toClient) {
            /* The client processes the server flight and sends its own. */
            ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_READ);
        }
        ExpectFalse(wolfSSL_is_init_finished(ssl));
    }
    else {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        /* A DTLS 1.2 or 1.0 endpoint still takes plaintext until the peer
         * sends application data. */
        if (EXPECT_SUCCESS() && beforeDtls13)
            ExpectIntEQ(ssl->options.dtlsHsRetain, 1);

    }
    if (EXPECT_SUCCESS())
        expectedHs = ssl->keys.dtls_expected_peer_handshake_number;

    ExpectIntEQ(test_memio_inject_message(&test_ctx, toClient,
                (const char*)dgram, dgramSz), 0);
    wolfSSL_SetLoggingPrefix(toClient ? "client" : "server");
    if (afterHandshake)
        ExpectIntEQ(wolfSSL_read(ssl, buf, sizeof(buf)),
                WOLFSSL_FATAL_ERROR);
    else if (toClient)
        ExpectIntEQ(wolfSSL_connect(ssl), WOLFSSL_FATAL_ERROR);
    else
        ExpectIntEQ(wolfSSL_accept(ssl), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    wolfSSL_SetLoggingPrefix(NULL);

    /* Dropped means no alert and no trace. */
    ExpectIntEQ(wolfSSL_get_alert_history(ssl, &h), WOLFSSL_SUCCESS);
    ExpectIntNE(h.last_tx.level, alert_fatal);
    if (EXPECT_SUCCESS() && beforeDtls13) {
        ExpectIntEQ(ssl->keys.dtls_expected_peer_handshake_number,
                expectedHs);
    }

    /* The genuine peers still get a working connection. */
    if (!afterHandshake)
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(test_dtls_communication(ssl_s, ssl_c), TEST_SUCCESS);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}

/* Run every malformed header against a stateful server. DTLS 1.3 runs first
 * as the control, so a DTLS 1.2 or 1.0 failure does not hide it. */
static int test_dtls_drop_invalid_hs_header_stateful_all(int afterHandshake)
{
#if !defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13)
    EXPECT_DECLS;
    size_t i;
    int toClient;
#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS)
    byte rec[TEST_DTLS_BAD_HS_MAX_SZ];
    int sz;
#endif

#ifdef WOLFSSL_DTLS13
    for (toClient = 0; toClient <= 1; toClient++) {
        for (i = 0; i < XELEM_CNT(test_dtls_bad_hs_hdrs); i++) {
            ExpectIntEQ(test_dtls_drop_invalid_hs_header_stateful(
                wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method,
                test_dtls_bad_hs_hdrs[i].dgram, test_dtls_bad_hs_hdrs[i].sz,
                toClient, afterHandshake), TEST_SUCCESS);
        }
    }
#endif
#ifndef WOLFSSL_NO_TLS12
    for (toClient = 0; toClient <= 1; toClient++) {
        for (i = 0; i < XELEM_CNT(test_dtls_bad_hs_hdrs); i++) {
            ExpectIntEQ(test_dtls_drop_invalid_hs_header_stateful(
                wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
                test_dtls_bad_hs_hdrs[i].dgram, test_dtls_bad_hs_hdrs[i].sz,
                toClient, afterHandshake), TEST_SUCCESS);
        }
    }
#ifndef NO_OLD_TLS
    for (toClient = 0; toClient <= 1; toClient++) {
        for (i = 0; i < XELEM_CNT(test_dtls_bad_hs_hdrs); i++) {
            sz = test_dtls_bad_hs_dtls10(rec, (int)sizeof(rec), i);
            ExpectIntGT(sz, 0);
            ExpectIntEQ(test_dtls_drop_invalid_hs_header_stateful(
                wolfDTLSv1_client_method, wolfDTLSv1_server_method, rec, sz,
                toClient, afterHandshake), TEST_SUCCESS);
        }
    }
#endif
#endif

    return EXPECT_RESULT();
#else
    (void)afterHandshake;
    return TEST_SKIPPED;
#endif
}

/* A DTLS server that checked the cookie must silently discard a plaintext
 * handshake record whose handshake header is malformed. */
int test_dtls_drop_invalid_hs_header_when_stateful(void)
{
    return test_dtls_drop_invalid_hs_header_stateful_all(0);
}

/* The same right after the handshake, before the client sends any
 * application data. */
int test_dtls_drop_invalid_hs_header_after_handshake(void)
{
    return test_dtls_drop_invalid_hs_header_stateful_all(1);
}
/* A well formed plaintext message numbered as the one the server waits for is
 * processed for real, so a type the server does not expect there stays fatal.
 * Only a broken header is dropped. */
int test_dtls_invalid_hs_msg_stays_fatal(void)
{
#ifndef WOLFSSL_NO_TLS12
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte rec[sizeof(test_dtls_bad_hs_plaintext_finished)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(test_dtls_to_server_flight(&test_ctx, ssl_c, ssl_s),
            TEST_SUCCESS);

    /* An empty CertificateVerify, before any ClientKeyExchange. */
    XMEMCPY(rec, test_dtls_bad_hs_plaintext_finished, sizeof(rec));
    rec[DTLS_RECORD_HEADER_SZ] = certificate_verify;
    if (EXPECT_SUCCESS()) {
        c16toa(ssl_s->keys.dtls_expected_peer_handshake_number,
                rec + DTLS_RECORD_HEADER_SZ + 1 + OPAQUE24_LEN);
    }
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
                (int)sizeof(rec)), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(OUT_OF_ORDER_E));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}

/* A dropped record must leave the retransmit timer as it was, or a stream of
 * forged records would keep a dead handshake retrying. The same goes for the
 * DTLS 1.3 quick timeout, after which a timeout only sends acks. The client
 * waits for the ServerHello with its timer backed off once. */
static int test_dtls_drop_keeps_timeout_ex(method_provider method_c,
    method_provider method_s, const byte* dgram, int dgramSz)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_ALERT_HISTORY h;
    int timeout = 0;
    int sent = 0;
#ifdef WOLFSSL_DTLS13
    int quick = 0;
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&h, 0, sizeof(h));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                method_c, method_s), 0);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    timeout = wolfSSL_dtls_get_current_timeout(ssl_c);
    /* The timer backed off, so a reset would show. */
    if (EXPECT_SUCCESS())
        ExpectIntGT(timeout, ssl_c->dtls_timeout_init);

#ifdef WOLFSSL_DTLS13
    quick = wolfSSL_dtls13_use_quick_timeout(ssl_c);
#endif

    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)dgram,
                dgramSz), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

    /* Dropped, no alert, and the timer kept its backoff. */
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
    ExpectIntNE(h.last_tx.level, alert_fatal);
    ExpectIntEQ(wolfSSL_dtls_get_current_timeout(ssl_c), timeout);
#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(ssl_c), quick);
#endif

    /* The next timeout still backs off and sends the flight again. DTLS 1.3
     * skips a resend too close to the last one, so forget that one. */
#ifdef WOLFSSL_DTLS13
    if (ssl_c != NULL)
        ssl_c->dtls13Rtx.lastRtx = 0;
#endif
    sent = test_ctx.s_msg_count;
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntGT(wolfSSL_dtls_get_current_timeout(ssl_c), timeout);
    ExpectIntGT(test_ctx.s_msg_count, sent);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}

int test_dtls_drop_keeps_timeout(void)
{
#if !defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13)
    EXPECT_DECLS;
    size_t i;
#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_OLD_TLS)
    byte rec[TEST_DTLS_BAD_HS_MAX_SZ];
    int sz;
#endif

    for (i = 0; i < XELEM_CNT(test_dtls_bad_hs_hdrs); i++) {
#ifdef WOLFSSL_DTLS13
        ExpectIntEQ(test_dtls_drop_keeps_timeout_ex(
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method,
            test_dtls_bad_hs_hdrs[i].dgram, test_dtls_bad_hs_hdrs[i].sz),
            TEST_SUCCESS);
#endif
#ifndef WOLFSSL_NO_TLS12
        /* Before the ServerHello, a DTLS 1.2 or 1.0 client processes a
         * plaintext Finished numbered as the message it waits for as a real
         * message, and that stays fatal. */
        if (test_dtls_bad_hs_hdrs[i].dgram !=
                test_dtls_bad_hs_plaintext_finished) {
            ExpectIntEQ(test_dtls_drop_keeps_timeout_ex(
                wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
                test_dtls_bad_hs_hdrs[i].dgram, test_dtls_bad_hs_hdrs[i].sz),
                TEST_SUCCESS);
#ifndef NO_OLD_TLS
            sz = test_dtls_bad_hs_dtls10(rec, (int)sizeof(rec), i);
            ExpectIntGT(sz, 0);
            ExpectIntEQ(test_dtls_drop_keeps_timeout_ex(
                wolfDTLSv1_client_method, wolfDTLSv1_server_method, rec, sz),
                TEST_SUCCESS);
#endif
        }
#endif
    }

    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}

/* A record the server ignores must also leave the retransmit timer as it
 * was. A stateful server has sent its flight, so a timeout backs it off. One
 * before the cookie check stores nothing, so its timer is raised by hand. */
static int test_dtls_ignored_hs_keeps_timeout_ex(method_provider method_c,
    method_provider method_s, byte minor, byte type, int seqAhead,
    int fragmented, int stateful)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_ALERT_HISTORY h;
    byte rec[sizeof(test_dtls_bad_hs_plaintext_finished)];
    byte* hs = rec + DTLS_RECORD_HEADER_SZ;
    int timeout = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&h, 0, sizeof(h));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                method_c, method_s), 0);

    if (stateful) {
        ExpectIntEQ(test_dtls_to_server_flight(&test_ctx, ssl_c, ssl_s),
                TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    }
    else if (EXPECT_SUCCESS()) {
        ssl_s->dtls_timeout = ssl_s->dtls_timeout_init * 2;
    }
    timeout = wolfSSL_dtls_get_current_timeout(ssl_s);
    if (EXPECT_SUCCESS())
        ExpectIntGT(timeout, ssl_s->dtls_timeout_init);

    /* An empty message of type, or the empty first fragment of a 1 byte
     * one, numbered seqAhead after the one the server waits for. */
    XMEMCPY(rec, test_dtls_bad_hs_plaintext_finished, sizeof(rec));
    rec[2] = minor;
    hs[0] = type;
    if (fragmented)
        c32to24(1, hs + OPAQUE8_LEN);
    if (EXPECT_SUCCESS()) {
        c16toa((word16)(ssl_s->keys.dtls_expected_peer_handshake_number +
            seqAhead), hs + OPAQUE8_LEN + OPAQUE24_LEN);
    }
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
                (int)sizeof(rec)), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

    /* Ignored, no alert, and the timer kept its backoff. */
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &h), WOLFSSL_SUCCESS);
    ExpectIntNE(h.last_tx.level, alert_fatal);
    ExpectIntEQ(wolfSSL_dtls_get_current_timeout(ssl_s), timeout);

    /* The genuine peers still finish. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}

#ifndef WOLFSSL_NO_TLS12
/* The records a DTLS 1.2 or 1.0 server ignores. */
static int test_dtls12_ignored_hs_keeps_timeout(method_provider method_c,
    method_provider method_s, byte minor)
{
    EXPECT_DECLS;

    /* Anything but a ClientHello before the cookie check */
    ExpectIntEQ(test_dtls_ignored_hs_keeps_timeout_ex(method_c, method_s,
        minor, server_hello, 0, 0, 0), TEST_SUCCESS);
    /* A ClientHello fragment numbered after the message it waits for */
    ExpectIntEQ(test_dtls_ignored_hs_keeps_timeout_ex(method_c, method_s,
        minor, client_hello, 1, 1, 1), TEST_SUCCESS);
    /* A ClientHello fragment numbered as the message it waits for */
    ExpectIntEQ(test_dtls_ignored_hs_keeps_timeout_ex(method_c, method_s,
        minor, client_hello, 0, 1, 1), TEST_SUCCESS);

    return EXPECT_RESULT();
}
#endif

int test_dtls_ignored_hs_keeps_timeout(void)
{
#if !defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13)
    EXPECT_DECLS;

#ifdef WOLFSSL_DTLS13
    /* Anything but a ClientHello before the cookie check */
    ExpectIntEQ(test_dtls_ignored_hs_keeps_timeout_ex(
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method,
        DTLSv1_2_MINOR, server_hello, 0, 0, 0), TEST_SUCCESS);
#endif
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_dtls12_ignored_hs_keeps_timeout(
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
        DTLSv1_2_MINOR), TEST_SUCCESS);
#ifndef NO_OLD_TLS
    ExpectIntEQ(test_dtls12_ignored_hs_keeps_timeout(
        wolfDTLSv1_client_method, wolfDTLSv1_server_method, DTLS_MINOR),
        TEST_SUCCESS);
#endif
#endif

    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}

/* A forged plaintext record with a valid header that does not move the
 * handshake on must also leave the timers as they were. It is numbered as a
 * message seen before, or held for one still to come, far enough ahead that
 * the handshake never reaches it. */
int test_dtls_forged_hs_keeps_timeout(void)
{
#if !defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13)
    EXPECT_DECLS;
    byte rec[sizeof(test_dtls_bad_hs_plaintext_finished)];
    byte* hs = rec + DTLS_RECORD_HEADER_SZ;

    /* An empty Certificate held by a client waiting for the ServerHello */
    XMEMCPY(rec, test_dtls_bad_hs_plaintext_finished, sizeof(rec));
    hs[0] = certificate;
    c16toa(10, hs + OPAQUE8_LEN + OPAQUE24_LEN);
#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(test_dtls_drop_keeps_timeout_ex(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method, rec, (int)sizeof(rec)), TEST_SUCCESS);
#endif
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_dtls_drop_keeps_timeout_ex(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method, rec, (int)sizeof(rec)), TEST_SUCCESS);
    /* The ClientHello a stateful server has seen before */
    ExpectIntEQ(test_dtls_ignored_hs_keeps_timeout_ex(
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
        DTLSv1_2_MINOR, client_hello, -1, 0, 1), TEST_SUCCESS);
    /* A ClientKeyExchange the server holds for later */
    ExpectIntEQ(test_dtls_ignored_hs_keeps_timeout_ex(
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
        DTLSv1_2_MINOR, client_key_exchange, 10, 0, 1), TEST_SUCCESS);
#endif

    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}

#ifndef WOLFSSL_NO_TLS12
/* Where the drop rule does not apply, a malformed header still ends the DTLS
 * 1.2 connection with its own error. With sctp the sample goes over SCTP to a
 * client waiting for the ServerHello, else the keys of the client protect it
 * and it goes to the server after the handshake. */
static int test_dtls12_bad_hs_stays_fatal_ex(const byte* dgram, int dgramSz,
    int expErr, int sctp)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *ssl = NULL;
    struct test_memio_ctx test_ctx;
    byte msg[TEST_DTLS_BAD_HS_MAX_SZ];
    byte rec[TEST_DTLS_BAD_HS_MAX_SZ + MAX_MSG_EXTRA];
    int msgSz = dgramSz - DTLS_RECORD_HEADER_SZ;
    int recSz = 0;
    char buf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.sctp = (byte)sctp;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);

    if (sctp) {
#ifdef WOLFSSL_SCTP
        ExpectIntEQ(wolfSSL_dtls_set_sctp(ssl_c), WOLFSSL_SUCCESS);
#endif
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
                    (const char*)dgram, dgramSz), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ssl = ssl_c;
    }
    else {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        XMEMCPY(msg, dgram + DTLS_RECORD_HEADER_SZ, (size_t)msgSz);
        /* A ClientKeyExchange is never encrypted, so that check would stop
         * it before the header checks. A Finished is. */
        if (msg[0] == client_key_exchange)
            msg[0] = finished;
        ExpectIntGT(recSz = wolfssl_local_BuildMessage(ssl_c, rec,
                    (int)sizeof(rec), msg, msgSz, handshake, 0, 0, 0,
                    CUR_ORDER), 0);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
                    recSz), 0);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
                WOLFSSL_FATAL_ERROR);
        ssl = ssl_s;
    }
    ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR), expErr);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

/* A malformed header is dropped only from a plaintext record over UDP. In an
 * encrypted record, or over SCTP, it stays fatal. */
int test_dtls12_bad_hs_stays_fatal(void)
{
#ifndef WOLFSSL_NO_TLS12
    EXPECT_DECLS;
    size_t i;

    for (i = 0; i < XELEM_CNT(test_dtls_bad_hs_hdrs); i++) {
        if (test_dtls_bad_hs_hdrs[i].err == 0)
            continue;
        ExpectIntEQ(test_dtls12_bad_hs_stays_fatal_ex(
            test_dtls_bad_hs_hdrs[i].dgram, test_dtls_bad_hs_hdrs[i].sz,
            test_dtls_bad_hs_hdrs[i].err, 0), TEST_SUCCESS);
#ifdef WOLFSSL_SCTP
        ExpectIntEQ(test_dtls12_bad_hs_stays_fatal_ex(
            test_dtls_bad_hs_hdrs[i].dgram, test_dtls_bad_hs_hdrs[i].sz,
            test_dtls_bad_hs_hdrs[i].err, 1), TEST_SUCCESS);
#endif
    }

    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}

#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_DTLS_RECORDS_CAN_SPAN_DATAGRAMS)
int test_dtls13_longer_length(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char readBuf[50];
    int seq16bit = 0;
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Setup DTLS contexts */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
        0);

    /* Complete handshake */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Create good record with length mismatch */
    wolfSSL_SetLoggingPrefix("client");
    ExpectIntEQ(wolfSSL_write(ssl_c, "client message", 14), 14);

    /* check client wrote the record */
    ExpectIntGT(test_ctx.s_len, 14);
    /* check length is included  in the record header */
    ExpectIntGT(test_ctx.s_buff[0x0] & (1 << 2), 0);
    seq16bit = (test_ctx.s_buff[0x0] & (1 << 3)) != 0;
    /* big endian, modify LSB byte */
    seq16bit *= 2;
    /* modify length to be bigger */
    test_ctx.s_buff[0x2 + seq16bit] = 0xff;

    /* Try to read the malformed record */
    wolfSSL_SetLoggingPrefix("server");
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.s_len, 0);

    ExpectIntEQ(test_dtls_communication(ssl_s, ssl_c), TEST_SUCCESS);
    ret = test_dtls_shutdown(ssl_s, ssl_c, ctx_c, ctx_s);
    ExpectIntEQ(ret, TEST_SUCCESS);

    return EXPECT_RESULT();
}
#else
int test_dtls13_longer_length(void)
{
    return TEST_SKIPPED;
}
#endif /* WOLFSSL_DTLS13 && !defined(WOLFSSL_DTLS_RECORDS_CAN_SPAN_DATAGRAMS) */

#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_DTLS_RECORDS_CAN_SPAN_DATAGRAMS)
int test_dtls13_short_read(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char readBuf[50];
    int i;
    int ret;

    /* we setup two test, in the first one the server reads just two bytes of
     * the header, in the second one it reads just the header (5) */
    for (i = 0; i < 2; i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        /* Setup DTLS contexts */
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
            0);

        /* Complete handshake */
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        /* create a good record in the buffer */
        wolfSSL_SetLoggingPrefix("client");
        ExpectIntEQ(wolfSSL_write(ssl_c, "client message", 14), 14);

        /* check client wrote the record */
        ExpectIntGT(test_ctx.s_len, 14);
        /* return less data */
        ExpectIntEQ(
            test_memio_modify_message_len(&test_ctx, 0, 0, i == 0 ? 2 : 5), 0);
        /* Try to read the malformed record */
        wolfSSL_SetLoggingPrefix("server");
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_ctx.s_len, 0);

        ExpectIntEQ(test_dtls_communication(ssl_s, ssl_c), TEST_SUCCESS);
        ret = test_dtls_shutdown(ssl_s, ssl_c, ctx_c, ctx_s);
        ExpectIntEQ(ret, TEST_SUCCESS);
        ssl_c = ssl_s = NULL;
        ctx_c = ctx_s = NULL;
    }

    return EXPECT_RESULT();
}
#else
int test_dtls13_short_read(void)
{
    return TEST_SKIPPED;
}
#endif /* WOLFSSL_DTLS13 && !defined(WOLFSSL_DTLS_RECORDS_CAN_SPAN_DATAGRAMS) */

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
/* A plaintext (epoch 0) handshake message whose handshake message_length claims
 * more than MAX_HANDSHAKE_SZ must not be buffered for reassembly. We use the
 * server's plaintext ServerHello: the client accepts a fragmented ServerHello
 * (Dtls13AcceptFragmented()), so an incomplete one is normally stored for
 * reassembly. Without the message_length cap in _Dtls13HandshakeRecv() the
 * spoofed message would be added to the rx list; with it the unauthenticated
 * message is silently dropped. */
int test_dtls13_oversized_msg_length(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char sh[TEST_MEMIO_BUF_SZ];
    int shSz = (int)sizeof(sh);
    int recLen = 0;
    byte hsMsg[DTLS_HANDSHAKE_HEADER_SZ + 1];
    word32 idx = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* CH1 -> server, then server emits its first flight (plaintext ServerHello
     * is the first record). */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_ctx.c_msg_count, 0);
    ExpectIntEQ(test_memio_copy_message(&test_ctx, 1, sh, &shSz, 0), 0);
    ExpectIntGE(shSz, DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ);
    /* First record is a plaintext handshake ServerHello. */
    ExpectIntEQ((byte)sh[0], handshake);
    ExpectIntEQ((byte)sh[DTLS_RECORD_HEADER_SZ], server_hello);
    if (EXPECT_SUCCESS())
        recLen = (((byte)sh[DTLS_RECORD_HEADER_SZ - 2]) << 8) |
                  (byte)sh[DTLS_RECORD_HEADER_SZ - 1];
    /* the ServerHello record must be fully contained in the copied message */
    ExpectIntLE(DTLS_RECORD_HEADER_SZ + recLen, shSz);

    /* Spoof only the handshake message_length of the ServerHello record,
     * leaving the record length and fragment_length intact so it clears record
     * parsing and looks like the first fragment of an oversized message. */
    c32to24((word32)MAX_HANDSHAKE_SZ + 1,
            (byte*)sh + DTLS_RECORD_HEADER_SZ + 1);
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, sh,
            DTLS_RECORD_HEADER_SZ + recLen), 0);

    /* The client must reject the oversized ServerHello without buffering it. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNull(ssl_c->dtls_rx_msg_list);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;

    /* Stretching the test suite a bit, ideally we should not test using
     * internal state, but we have no way to forge encrypted packet yet */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (EXPECT_SUCCESS()) {
        ssl_c->keys.curEpoch64 = w64From32(0x0, DTLS13_EPOCH_TRAFFIC0);
        ssl_c->keys.decryptedCur = 1;
        ssl_c->curRL.pvMajor = ssl_c->version.major;
        ssl_c->curRL.pvMinor = DTLSv1_2_MINOR;
    }
    XMEMSET(hsMsg, 0, sizeof(hsMsg));
    hsMsg[0] = key_update;
    /* oversized message_length, single-byte first fragment of it */
    c32to24((word32)MAX_HANDSHAKE_SZ + 1, hsMsg + 1);
    hsMsg[DTLS_HANDSHAKE_HEADER_SZ - 1] = 1;
    ExpectIntEQ(wolfssl_local_Dtls13HandshakeRecv(ssl_c, hsMsg, &idx,
        (word32)sizeof(hsMsg)), HANDSHAKE_SIZE_ERROR);
    ExpectNull(ssl_c->dtls_rx_msg_list);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#else
int test_dtls13_oversized_msg_length(void)
{
    return TEST_SKIPPED;
}
#endif /* HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES && WOLFSSL_DTLS13 */

#if !defined(WOLFSSL_DTLS_RECORDS_CAN_SPAN_DATAGRAMS)
int test_dtls12_short_read(void)
{
/* The test drives a DTLS 1.2 handshake, which needs TLS 1.2. */
#ifndef WOLFSSL_NO_TLS12
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char readBuf[50];
    int i;
    int ret;

    for (i = 0; i < 3; i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        /* Setup DTLS contexts */
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method),
            0);
        /* Complete handshake */
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        /* create a good record in the buffer */
        wolfSSL_SetLoggingPrefix("client");
        ExpectIntEQ(wolfSSL_write(ssl_c, "bad", 3), 3);

        /* check client wrote the record */
        ExpectIntGT(test_ctx.s_len, 13 + 3);
        /* return less data */
        switch (i) {
        case 0:
            ExpectIntEQ(test_memio_modify_message_len(&test_ctx, 0, 0, 2), 0);
            break;
        case 1:
            ExpectIntEQ(test_memio_modify_message_len(&test_ctx, 0, 0, 13), 0);
            break;
        case 2:
            ExpectIntEQ(test_memio_modify_message_len(&test_ctx, 0, 0, 15), 0);
            break;
        }

        /* Try to read the malformed record */
        wolfSSL_SetLoggingPrefix("server");
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_ctx.s_len, 0);

        ExpectIntEQ(test_dtls_communication(ssl_s, ssl_c), TEST_SUCCESS);
        ret = test_dtls_shutdown(ssl_s, ssl_c, ctx_c, ctx_s);
        ExpectIntEQ(ret, TEST_SUCCESS);
        ssl_c = ssl_s = NULL;
        ctx_c = ctx_s = NULL;
    }

    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}
#else
int test_dtls12_short_read(void)
{
    return TEST_SKIPPED;
}
#endif /* !defined(WOLFSSL_DTLS_RECORDS_CAN_SPAN_DATAGRAMS) */

#if !defined(WOLFSSL_DTLS_RECORDS_CAN_SPAN_DATAGRAMS)
int test_dtls12_record_length_mismatch(void)
{
/* The test drives a DTLS 1.2 handshake, which needs TLS 1.2. */
#ifndef WOLFSSL_NO_TLS12
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char readBuf[50];
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Setup DTLS contexts */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method),
        0);

    /* Complete handshake */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* write a message from client */
    ExpectIntEQ(wolfSSL_write(ssl_c, "bad", 3), 3);

    /* check that the message is written in the buffer */
    ExpectIntGT(test_ctx.s_len, 14);
    /* modify the length field to be bigger than the content */
    test_ctx.s_buff[12] = 0xff;

    /* Try to read the malformed record */
    wolfSSL_SetLoggingPrefix("server");
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.s_len, 0);

    ExpectIntEQ(test_dtls_communication(ssl_s, ssl_c), TEST_SUCCESS);
    ret = test_dtls_shutdown(ssl_s, ssl_c, ctx_c, ctx_s);
    ExpectIntEQ(ret, TEST_SUCCESS);

    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}

int test_dtls_record_cross_boundaries(void)
{
/* A record must not span datagrams in either DTLS version, so run whichever
 * one the build has. */
#if !defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13)
    EXPECT_DECLS;
#ifdef WOLFSSL_NO_TLS12
    #define TEST_DTLS_CLIENT_METHOD wolfDTLSv1_3_client_method
    #define TEST_DTLS_SERVER_METHOD wolfDTLSv1_3_server_method
#else
    #define TEST_DTLS_CLIENT_METHOD wolfDTLSv1_2_client_method
    #define TEST_DTLS_SERVER_METHOD wolfDTLSv1_2_server_method
#endif
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char readBuf[256];
    int rec0_len, rec1_len;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Setup DTLS contexts */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    TEST_DTLS_CLIENT_METHOD, TEST_DTLS_SERVER_METHOD),
        0);

    /* Complete handshake */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* The handshake does not drain the transport, and DTLS 1.3 can leave an
     * ACK behind, so start from an empty buffer to keep the two records that
     * follow at indices 0 and 1. DTLS 1.2 leaves nothing, and that is still
     * worth checking rather than clearing away. */
#ifdef WOLFSSL_NO_TLS12
    test_memio_clear_buffer(&test_ctx, 0);
#else
    ExpectIntEQ(test_ctx.s_len, 0);
#endif

    /* create a first record in the buffer */
    wolfSSL_SetLoggingPrefix("client");
    ExpectIntEQ(wolfSSL_write(ssl_c, "test0", 5), 5);
    rec0_len = test_ctx.s_msg_sizes[0];

    /* create a second record in the buffer */
    ExpectIntEQ(wolfSSL_write(ssl_c, "test1", 5), 5);
    rec1_len = test_ctx.s_msg_sizes[1];

    ExpectIntLE(rec0_len + rec1_len, sizeof(readBuf));
    if (EXPECT_SUCCESS())
        XMEMCPY(readBuf, test_ctx.s_buff, rec0_len + rec1_len);

    /* clear buffer */
    test_memio_clear_buffer(&test_ctx, 0);

    /* inject first record + 1 bytes of second record */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)readBuf,
                    rec0_len + 1),
        0);

    /* inject second record */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                    (const char*)readBuf + rec0_len + 1, rec1_len - 1),
        0);
    ExpectIntEQ(test_ctx.s_len, rec0_len + rec1_len);

    /* reading the record should return just the first message*/
    wolfSSL_SetLoggingPrefix("server");
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 5);
    ExpectBufEQ(readBuf, "test0", 5);

    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* cleanup */
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);

#undef TEST_DTLS_CLIENT_METHOD
#undef TEST_DTLS_SERVER_METHOD
    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}
#else
int test_dtls12_record_length_mismatch(void)
{
    return TEST_SKIPPED;
}
int test_dtls_record_cross_boundaries(void)
{
    return TEST_SKIPPED;
}
#endif /* !defined(WOLFSSL_DTLS_RECORDS_CAN_SPAN_DATAGRAMS) */

int test_dtls_short_ciphertext(void)
{
/* The test drives a DTLS 1.2 handshake, which needs TLS 1.2. */
#ifndef WOLFSSL_NO_TLS12
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char readBuf[50];
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Setup DTLS contexts */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method),
        0);

    /* Complete handshake */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Create a message, that looks encrypted but shorter than minimum ciphertext length */
    /* create the data in the buffer */
    ExpectIntEQ(wolfSSL_write(ssl_c, "bad", 3), 3);

    /* check client wrote the record */
    ExpectIntGT(test_ctx.s_len, 14);

    /* modify the length field to be smaller than the content */
    test_ctx.s_buff[11] = 0x00;
    test_ctx.s_buff[12] = 0x02;
    /* modify the amount of data to send */
    ExpectIntEQ(test_memio_modify_message_len(&test_ctx, 0, 0, 15), 0);

    /* Try to read the malformed record */
    wolfSSL_SetLoggingPrefix("server");
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.s_len, 0);

    ExpectIntEQ(test_dtls_communication(ssl_s, ssl_c), TEST_SUCCESS);

    ret = test_dtls_shutdown(ssl_s, ssl_c, ctx_c, ctx_s);
    ExpectIntEQ(ret, TEST_SUCCESS);

    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}
#else
int test_dtls_drop_invalid_record_during_handshake(void)
{
    return TEST_SKIPPED;
}
int test_dtls_drop_invalid_hs_header_when_unverified(void)
{
    return TEST_SKIPPED;
}
int test_dtls_short_ciphertext(void)
{
    return TEST_SKIPPED;
}
int test_dtls12_record_length_mismatch(void)
{
    return TEST_SKIPPED;
}
int test_dtls12_short_read(void)
{
    return TEST_SKIPPED;
}
int test_dtls13_short_read(void)
{
    return TEST_SKIPPED;
}
int test_dtls13_longer_length(void)
{
    return TEST_SKIPPED;
}
int test_dtls13_oversized_msg_length(void)
{
    return TEST_SKIPPED;
}
int test_dtls_record_cross_boundaries(void)
{
    return TEST_SKIPPED;
}
int test_dtls_drop_invalid_hs_header_when_stateful(void)
{
    return TEST_SKIPPED;
}
int test_dtls_drop_invalid_hs_header_after_handshake(void)
{
    return TEST_SKIPPED;
}
int test_dtls_invalid_hs_msg_stays_fatal(void)
{
    return TEST_SKIPPED;
}
int test_dtls_drop_keeps_timeout(void)
{
    return TEST_SKIPPED;
}
int test_dtls_ignored_hs_keeps_timeout(void)
{
    return TEST_SKIPPED;
}
int test_dtls12_bad_hs_stays_fatal(void)
{
    return TEST_SKIPPED;
}
int test_dtls_forged_hs_keeps_timeout(void)
{
    return TEST_SKIPPED;
}
#endif /* defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) */

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SHA256)
/* This test that the DTLS record boundary check doesn't interfere with TLS
 * records processing */
int test_records_span_network_boundaries(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char readBuf[256];
    int record_len;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Setup DTLS contexts */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfTLSv1_2_client_method, wolfTLSv1_2_server_method),
        0);

    /* Complete handshake */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* create a good record in the buffer */
    wolfSSL_SetLoggingPrefix("client");
    ExpectIntEQ(wolfSSL_write(ssl_c, "test", 4), 4);
    ExpectIntLE(test_ctx.s_len, sizeof(readBuf));
    ExpectIntGT(test_ctx.s_len, 10);
    record_len = test_ctx.s_len;
    if (EXPECT_SUCCESS())
        XMEMCPY(readBuf, test_ctx.s_buff, record_len);

    /* drop record and simulate a split write */
    ExpectIntEQ(test_memio_drop_message(&test_ctx, 0, 0), 0);
    ExpectIntEQ(test_ctx.s_msg_count, 0);

    /* inject first record header */
    ExpectIntEQ(
        test_memio_inject_message(&test_ctx, 0, (const char*)readBuf, 5), 0);
    ExpectIntEQ(test_ctx.s_msg_count, 1);
    ExpectIntEQ(test_ctx.s_msg_sizes[0], 5);

    /* inject another 5 bytes of the record */
    ExpectIntEQ(
        test_memio_inject_message(&test_ctx, 0, (const char*)readBuf + 5, 5),
        0);
    ExpectIntEQ(test_ctx.s_msg_count, 2);
    ExpectIntEQ(test_ctx.s_msg_sizes[1], 5);

    /* inject the rest of the record */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                    (const char*)readBuf + 10, record_len - 10),
        0);
    ExpectIntEQ(test_ctx.s_msg_count, 3);
    ExpectIntEQ(test_ctx.s_msg_sizes[2], record_len - 10);

    /* read the record */
    wolfSSL_SetLoggingPrefix("server");
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 4);
    ExpectIntEQ(test_ctx.s_len, 0);

    ExpectBufEQ(readBuf, "test", 4);

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);

    return EXPECT_RESULT();
}
#else
int test_records_span_network_boundaries(void)
{
    return TEST_SKIPPED;
}
#endif /* defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) &&                     \
          !defined(WOLFSSL_NO_TLS12) */

int test_dtls_mtu_fragment_headroom(void)
{
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) &&                           \
    defined(WOLFSSL_DTLS_MTU) && defined(HAVE_AESGCM) && defined(HAVE_ECC) &&  \
    !defined(WOLFSSL_NO_DTLS_SIZE_CHECK)
    EXPECT_DECLS;
    struct {
        method_provider client_meth;
        method_provider server_meth;
        const char* cipher;
        int use_cid;
    } params[] = {
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_TLS13)
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method,
          "TLS13-AES128-GCM-SHA256", 0 },
#ifdef WOLFSSL_DTLS_CID
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method,
          "TLS13-AES128-GCM-SHA256", 1 },
#endif
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
          "ECDHE-RSA-AES128-GCM-SHA256", 0 },
#ifdef WOLFSSL_DTLS_CID
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
          "ECDHE-RSA-AES128-GCM-SHA256", 1 },
#endif
#if !defined(WOLFSSL_AEAD_ONLY) && !defined(NO_AES) && !defined(NO_SHA)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
          "ECDHE-RSA-AES128-SHA", 0 },
#ifdef WOLFSSL_DTLS_CID
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
          "ECDHE-RSA-AES128-SHA", 1 },
#endif
#endif
#endif
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(params) && EXPECT_SUCCESS(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        unsigned char payload[33];
        word16 mtu;
        int recordLen;
        int overhead;
        int ret;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(payload, 'A', sizeof(payload));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        params[i].client_meth, params[i].server_meth),
            0);

        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, params[i].cipher), 1);
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, params[i].cipher), 1);

#ifdef WOLFSSL_DTLS_CID
        if (params[i].use_cid) {
            unsigned char cid_c[] = { 0,1,2,3 };
            unsigned char cid_s[] = { 4,5,6,7,8,9 };
            ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
            ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), 1);
            ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, cid_s, (int)sizeof(cid_s)),
                1);
            ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, cid_c, (int)sizeof(cid_c)),
                1);
        }
#endif

        /* Complete handshake and clear any leftover records. */
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        test_memio_clear_buffer(&test_ctx, 1);
        test_memio_clear_buffer(&test_ctx, 0);

        /* Measure application-data record overhead. */
        ExpectIntEQ(wolfSSL_write(ssl_c, payload, 32), 32);
        ExpectIntEQ(test_ctx.s_msg_count, 1);
        recordLen = test_ctx.s_len;
        ExpectIntGT(recordLen, 32);
        overhead = recordLen - 32;

        /* Reset buffers before MTU-limited send. */
        test_memio_clear_buffer(&test_ctx, 0);
        test_memio_clear_buffer(&test_ctx, 1);

        /* Set MTU to overhead + 32 bytes of payload. */
        mtu = (word16)(overhead + 32);
        ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c, mtu), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_s, mtu), WOLFSSL_SUCCESS);

        /* With the tightened MTU, we should still be able to send 32 bytes. */
        ExpectIntEQ(wolfSSL_write(ssl_c, payload, 32), 32);
        ExpectIntEQ(test_ctx.s_msg_count, 1);
        recordLen = test_ctx.s_len;
        ExpectIntEQ(recordLen, overhead + 32);
        ExpectIntLE(recordLen, mtu);

        /* Underestimation: drop MTU by 1 and expect DTLS_SIZE_ERROR. */
        test_memio_clear_buffer(&test_ctx, 0);
        test_memio_clear_buffer(&test_ctx, 1);
        ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c, mtu - 1), WOLFSSL_SUCCESS);
        ret = wolfSSL_write(ssl_c, payload, 32);
        ExpectIntNE(ret, 32);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, ret), DTLS_SIZE_ERROR);

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}

int test_dtls_rtx_across_epoch_change(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) &&                           \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
#if defined(WOLFSSL_HAVE_MLKEM)
    /* When ML-KEM is used in the key share, the hello messages are fragmented
     *into two messages */
    int helloMsgCount = 2;
    int groups[2] = {
    #if defined(HAVE_CURVE25519) && defined(WOLFSSL_PQC_HYBRIDS) && \
        !defined(WOLFSSL_NO_ML_KEM) && !defined(WOLFSSL_NO_ML_KEM_768) && \
        ECC_MIN_KEY_SZ <= 256
        WOLFSSL_X25519MLKEM768,
    #elif defined(HAVE_ECC) && !defined(NO_ECC_SECP) && \
        defined(WOLFSSL_PQC_HYBRIDS) && \
        !defined(WOLFSSL_NO_ML_KEM) && !defined(WOLFSSL_NO_ML_KEM_768) && \
        (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 256
        WOLFSSL_SECP256R1MLKEM768,
    #elif defined(HAVE_ECC) && !defined(NO_ECC_SECP) && \
        defined(WOLFSSL_PQC_HYBRIDS) && \
        !defined(WOLFSSL_NO_ML_KEM) && !defined(WOLFSSL_NO_ML_KEM_1024) && \
        (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 384
        WOLFSSL_SECP384R1MLKEM1024,
    #elif !defined(WOLFSSL_NO_ML_KEM_1024) && !defined(WOLFSSL_NO_ML_KEM) && \
                                       !defined(WOLFSSL_TLS_NO_MLKEM_STANDALONE)
        WOLFSSL_ML_KEM_1024,
    #elif !defined(WOLFSSL_NO_ML_KEM_768) && !defined(WOLFSSL_NO_ML_KEM) && \
                                       !defined(WOLFSSL_TLS_NO_MLKEM_STANDALONE)
        WOLFSSL_ML_KEM_768,
    #elif !defined(WOLFSSL_NO_ML_KEM_512) && \
                                       !defined(WOLFSSL_TLS_NO_MLKEM_STANDALONE)
        WOLFSSL_ML_KEM_512,
    #elif defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_KYBER1024)
        WOLFSSL_KYBER_LEVEL5,
    #elif defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_KYBER768)
        WOLFSSL_KYBER_LEVEL3,
    #elif defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_KYBER512)
        WOLFSSL_KYBER_LEVEL1,
    #endif
        WOLFSSL_ECC_SECP256R1,
    };
#else
    /* When ECC is used in the key share, the hello messages are not
     * fragmented */
    int helloMsgCount = 1;
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Setup DTLS contexts */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
        0);

#if defined(WOLFSSL_HAVE_MLKEM)
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s, groups, 2), WOLFSSL_SUCCESS);
#endif

    /* CH0 */
    wolfSSL_SetLoggingPrefix("client:");
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* HRR */
    wolfSSL_SetLoggingPrefix("server:");
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* CH1 */
    wolfSSL_SetLoggingPrefix("client:");
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* SH ... FINISHED */
    wolfSSL_SetLoggingPrefix("server:");
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* we should have now SH ... FINISHED messages in the buffer*/
    ExpectIntGE(test_ctx.c_msg_count, 2);

    /* drop everything but the SH */
    while (test_ctx.c_msg_count > helloMsgCount && EXPECT_SUCCESS()) {
        ExpectIntEQ(test_memio_drop_message(&test_ctx, 1, test_ctx.c_msg_count - 1), 0);
    }

    /* Read the SH */
    wolfSSL_SetLoggingPrefix("client:");
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* trigger client timeout */
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    /* this should have triggered a rtx */
    ExpectIntGT(test_ctx.s_msg_count, 0);

    /* finish the handshake */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Test communication works correctly */
    ExpectIntEQ(test_dtls_communication(ssl_s, ssl_c), TEST_SUCCESS);

    /* Cleanup */
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif /* defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) &&                     \
          defined(WOLFSSL_DTLS13) */
    return EXPECT_RESULT();
}




int test_dtls_drop_client_ack(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) &&                           \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char data[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Setup DTLS contexts */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
        0);

    /* disable new session ticket to simplify testing */
    ExpectIntEQ(wolfSSL_no_ticket_TLSv13(ssl_s), 0);

    /* CH0 */
    wolfSSL_SetLoggingPrefix("client:");
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* HRR */
    wolfSSL_SetLoggingPrefix("server:");
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* CH1 */
    wolfSSL_SetLoggingPrefix("client:");
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* SH ... FINISHED */
    wolfSSL_SetLoggingPrefix("server:");
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* ... FINISHED */
    wolfSSL_SetLoggingPrefix("client:");
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* init is finished should return false at this point */
    ExpectFalse(wolfSSL_is_init_finished(ssl_c));

    /* ACK */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    /* Drop the ack */
    test_memio_clear_buffer(&test_ctx, 1);

    /* trigger client timeout, finished should be rtx */
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    /* this should have triggered a rtx */
    ExpectIntGT(test_ctx.s_msg_count, 0);

    /* this should re-send the ack immediately */
    ExpectIntEQ(wolfSSL_read(ssl_s, data, 32), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    TEST_DTLS13_PUMP(ssl_s);
    ExpectIntEQ(test_ctx.c_msg_count, 1);

    /* This should advance the connection on the client */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), WOLFSSL_SUCCESS);

    /* Test communication works correctly */
    ExpectIntEQ(test_dtls_communication(ssl_s, ssl_c), TEST_SUCCESS);

    /* Cleanup */
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif /* defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) &&                     \
          defined(WOLFSSL_DTLS13) */
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
/* A quick timeout that sends ACKs with nothing to retransmit doesn't back
 * off, also when the timeout is already at its maximum. */
static int test_dtls13_quick_timeout_no_backoff_ex(int atMax)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    int timeout = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    wolfSSL_dtls13_set_send_more_acks(ssl_s, 0);
    if (atMax) {
        ExpectIntEQ(wolfSSL_dtls_set_timeout_max(ssl_s,
            wolfSSL_dtls_get_current_timeout(ssl_s)), WOLFSSL_SUCCESS);
    }

    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* The server only gets the first record of the client's flight. */
    ExpectIntGE(test_ctx.s_msg_count, 2);
    while (EXPECT_SUCCESS() && test_ctx.s_msg_count > 1)
        ExpectIntEQ(test_memio_drop_message(&test_ctx, 0, 1), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.c_msg_count, 0);
    ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(ssl_s), 1);
    timeout = wolfSSL_dtls_get_current_timeout(ssl_s);

    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_ctx.c_msg_count, 1);
    ExpectIntEQ(wolfSSL_dtls_get_current_timeout(ssl_s), timeout);
    ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(ssl_s), 0);

    if (!atMax) {
        /* The next full timeout still backs off. */
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_get_current_timeout(ssl_s),
            timeout * DTLS_TIMEOUT_MULTIPLIER);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

int test_dtls13_quick_timeout_no_backoff(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && !defined(NO_RSA) && !defined(NO_FILESYSTEM) && \
    !defined(WOLFSSL_NO_CLIENT_AUTH)
    ExpectIntEQ(test_dtls13_quick_timeout_no_backoff_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_quick_timeout_no_backoff_ex(1), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_dtls_bogus_finished_epoch_zero(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_AES_CBC) && \
    defined(WOLFSSL_AES_128) && !defined(NO_SHA256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int error;

    /* bogus Finished message bytes from the original bug report (epoch 0)
     * https://github.com/wolfSSL/wolfssl/issues/9188 */
    static const unsigned char bogus_finished[] = {
        0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x18, 0x14, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0xd9, 0xc6, 0xe3, 0x01, 0x59, 0xf2, 0xc2, 0x4f, 0xfa, 0xfd, 0x20,
        0xd7
    };

    /* serverHelloDone message bytes */
    static const unsigned char server_hello_done_message[] = {
        0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x0c, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00
    };

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* setting up dtls 1.2 contexts */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);

    /* start handshake, send first ClientHelloDone */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* clearing server buffer to inject the wrong Finished packet */
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
            (const char*)bogus_finished, sizeof(bogus_finished)), 0);

    /* continue client handshake to process it */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);

    /* client should terminate with dtls sequence error */
    error = wolfSSL_get_error(ssl_c, -1);

    /* check if the error is SEQUENCE_ERROR, handshake should not
     * expect a finished packet in that moment, in particular should not
     * be in epoch = 0 (should be epoch = 1) */
    ExpectTrue(error == WC_NO_ERR_TRACE(SEQUENCE_ERROR) ||
               error == WC_NO_ERR_TRACE(WOLFSSL_ERROR_WANT_READ));

    /* forcing injection ServerHelloDone to test if client would replay
     * ClientHello */
    test_memio_clear_buffer(&test_ctx, 0);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
            (const char*)server_hello_done_message, sizeof(server_hello_done_message)), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);

    /* verifying no ClientHello replay occurred,
     * buffer should empty since we exit early on
     * because of the bogus finished packet */
    ExpectIntLE(test_ctx.s_len, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_dtls_replay(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
    size_t i;
    struct {
        method_provider client_meth;
        method_provider server_meth;
        const char* tls_version;
    } params[] = {
#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_DTLS13)
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, "DTLSv1_3" },
#endif
#if !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method, "DTLSv1_2" },
#endif
#if !defined(NO_OLD_TLS) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_client_method, wolfDTLSv1_server_method, "DTLSv1_0" },
#endif
    };
    for (i = 0; i < XELEM_CNT(params) && !EXPECT_FAIL(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;

        char msg_buf[256];
        int msg_len = sizeof(msg_buf);
        byte app_data[8];

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        /* Setup DTLS contexts */
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                params[i].client_meth, params[i].server_meth), 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        ExpectIntEQ(wolfSSL_write(ssl_c, "test", 4), 4);
        ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, msg_buf, &msg_len, 0), 0);
        ExpectIntEQ(wolfSSL_read(ssl_s, app_data, sizeof(app_data)), 4);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, msg_buf, msg_len), 0);
        ExpectIntEQ(wolfSSL_read(ssl_s, app_data, sizeof(app_data)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}


int test_dtls_timeout(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
    size_t i;
    struct {
        method_provider client_meth;
        method_provider server_meth;
    } params[] = {
#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_DTLS13)
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method },
#endif
#if !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method },
#endif
#if !defined(NO_OLD_TLS) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_client_method, wolfDTLSv1_server_method },
#endif
    };

    for (i = 0; i < XELEM_CNT(params) && !EXPECT_FAIL(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                params[i].client_meth, params[i].server_meth), 0);
        ExpectIntEQ(wolfSSL_dtls_set_timeout_max(ssl_c, 2), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_DTLS13)
        /* will return 0 when not 1.3 */
        if (wolfSSL_dtls13_use_quick_timeout(ssl_c))
            ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
#endif
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_get_current_timeout(ssl_c), 2);
        ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_dtls_get_current_timeout(ssl_c), 1);
#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_DTLS13)
        /* will return 0 when not 1.3 */
        if (wolfSSL_dtls13_use_quick_timeout(ssl_c))
            ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
#endif
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_get_current_timeout(ssl_c), 2);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx_c);
    }
#endif
    return EXPECT_RESULT();
}

int test_dtls_certreq_order(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_AES_128) && !defined(NO_SHA256) && !defined(NO_RSA) && \
    !defined(NO_DH)
    /* This test checks that a certificate request message
     * received before server certificate message is properly detected.
     * The binary is taken from https://github.com/wolfSSL/wolfssl/issues/9198
     */
    static const unsigned char certreq_before_cert_bin[] = {
      0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x39, 0x02, 0x00, 0x00, 0x2d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x2d, 0xfe, 0xfd, 0x48, 0xc0, 0xd5, 0xf2, 0x60, 0xb4, 0x20, 0xbb, 0x38,
      0x51, 0xd9, 0xd4, 0x7a, 0xcb, 0x93, 0x3d, 0xbe, 0x70, 0x39, 0x9b, 0xf6,
      0xc9, 0x2d, 0xa3, 0x3a, 0xf0, 0x1d, 0x4f, 0xb7, 0x70, 0xe9, 0x8c, 0x00,
      0x00, 0x9e, 0x00, 0x00, 0x05, 0x00, 0x0f, 0x00, 0x01, 0x01, 0x16, 0xfe,
      0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x3a, 0x0d,
      0x00, 0x00, 0x2e, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2e, 0x01,
      0x01, 0x00, 0x28, 0x02, 0x02, 0x03, 0x02, 0x04, 0x02, 0x05, 0x02, 0x06,
      0x02, 0x01, 0x01, 0x02, 0x01, 0x03, 0x01, 0x04, 0x01, 0x05, 0x01, 0x06,
      0x01, 0x02, 0x03, 0x03, 0x03, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08,
      0x04, 0x08, 0x05, 0x08, 0x06, 0x07, 0x08, 0x00, 0x00, 0x16, 0xfe, 0xfd,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0x2b, 0x0b, 0x00,
      0x03, 0x1f, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x03, 0x1f, 0x00, 0x03,
      0x1c, 0x00, 0x03, 0x19, 0x30, 0x82, 0x03, 0x15, 0x30, 0x82, 0x01, 0xfd,
      0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x40, 0xe7, 0x6e, 0x85, 0x66,
      0x7c, 0x3f, 0x04, 0x87, 0x4c, 0x3f, 0x94, 0x21, 0x6d, 0x21, 0x65, 0xa5,
      0x28, 0xa7, 0x38, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
      0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x30, 0x1a, 0x31, 0x18, 0x30, 0x16,
      0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x64, 0x74, 0x6c, 0x73, 0x2d,
      0x66, 0x75, 0x7a, 0x7a, 0x65, 0x72, 0x2e, 0x63, 0x6f, 0x6d, 0x30, 0x1e,
      0x17, 0x0d, 0x32, 0x34, 0x30, 0x36, 0x30, 0x36, 0x31, 0x32, 0x31, 0x33,
      0x30, 0x33, 0x5a, 0x17, 0x0d, 0x33, 0x38, 0x30, 0x32, 0x31, 0x33, 0x31,
      0x32, 0x31, 0x33, 0x30, 0x33, 0x5a, 0x30, 0x1a, 0x31, 0x18, 0x30, 0x16,
      0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0f, 0x64, 0x74, 0x6c, 0x73, 0x2d,
      0x66, 0x75, 0x7a, 0x7a, 0x65, 0x72, 0x2e, 0x63, 0x6f, 0x6d, 0x30, 0x82,
      0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d,
      0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82,
      0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xbb, 0x2a, 0x06, 0xfa, 0xaf,
      0x9c, 0xb7, 0xeb, 0x33, 0xce, 0xde, 0xf6, 0xb6, 0x0a, 0x93, 0xb3, 0x97,
      0x7a, 0x36, 0x55, 0x89, 0xc2, 0xf5, 0x45, 0x84, 0x6d, 0x45, 0x25, 0x5c,
      0x4f, 0xa8, 0x8a, 0x41, 0x29, 0x5b, 0x71, 0x98, 0x6c, 0x63, 0xe7, 0xcf,
      0x7f, 0xb4, 0x9d, 0x06, 0x76, 0x60, 0x8c, 0x6a, 0x26, 0x47, 0x65, 0x5d,
      0x74, 0x7a, 0xb5, 0x40, 0x33, 0x61, 0xe0, 0x28, 0xed, 0xa6, 0x66, 0x6a,
      0x4b, 0x97, 0xaf, 0xae, 0x6c, 0xa1, 0xf2, 0xfc, 0xd0, 0xf1, 0x61, 0x98,
      0x05, 0x2a, 0x02, 0x42, 0x13, 0x06, 0x7c, 0x4a, 0x7e, 0x53, 0x01, 0x87,
      0x27, 0x6c, 0x41, 0xe8, 0xed, 0x6e, 0xb2, 0x45, 0x90, 0xe8, 0x93, 0xc0,
      0x20, 0xff, 0x64, 0xdf, 0x48, 0x57, 0xb9, 0x62, 0x8c, 0x14, 0x88, 0xc9,
      0x4a, 0x56, 0x3f, 0x5d, 0x9f, 0xeb, 0x1d, 0x79, 0x75, 0xfd, 0x24, 0xad,
      0xb6, 0x65, 0x1d, 0x53, 0x81, 0x5c, 0x67, 0xbe, 0x3a, 0x9d, 0xcd, 0xe1,
      0x47, 0xab, 0x8d, 0xd4, 0xa5, 0xbd, 0xa6, 0xd7, 0x60, 0xf9, 0x5c, 0x32,
      0x51, 0x65, 0x7e, 0x8b, 0xd6, 0xa1, 0x5b, 0xa2, 0xf5, 0x60, 0xaf, 0x29,
      0xff, 0x9f, 0x3a, 0xa4, 0xd0, 0x5d, 0x6e, 0x96, 0x09, 0xe8, 0xcf, 0xc3,
      0xe1, 0xe8, 0x5a, 0x82, 0xce, 0x9a, 0x3c, 0xc6, 0xbb, 0xe5, 0x4c, 0xa8,
      0xa4, 0xb0, 0xfd, 0x86, 0x06, 0x8b, 0x3f, 0x7e, 0x38, 0xe4, 0x06, 0xdf,
      0xf7, 0x9c, 0xc6, 0x8b, 0x1d, 0xb5, 0xad, 0x7a, 0x91, 0x5f, 0x64, 0xa5,
      0x69, 0xc8, 0x7b, 0x77, 0x32, 0x71, 0x8f, 0x73, 0x82, 0xd2, 0x21, 0xe8,
      0xa8, 0x81, 0xfe, 0x76, 0x7f, 0x20, 0xd1, 0xb6, 0x42, 0x9e, 0xaf, 0x60,
      0x85, 0x47, 0xf5, 0xfe, 0x9f, 0x85, 0xbf, 0xb0, 0x11, 0xb7, 0xf7, 0x83,
      0x0d, 0x80, 0x63, 0xa0, 0xf7, 0x0c, 0x2c, 0x83, 0x12, 0xa9, 0x0f, 0x02,
      0x03, 0x01, 0x00, 0x01, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06, 0x03,
      0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x2a, 0xb5, 0x00, 0x45, 0x06,
      0x08, 0xef, 0xe5, 0xfa, 0x78, 0x19, 0x47, 0x5b, 0x04, 0x40, 0x18, 0xf3,
      0xeb, 0xab, 0x99, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18,
      0x30, 0x16, 0x80, 0x14, 0x2a, 0xb5, 0x00, 0x45, 0x06, 0x08, 0xef, 0xe5,
      0xfa, 0x78, 0x19, 0x47, 0x5b, 0x04, 0x40, 0x18, 0xf3, 0xeb, 0xab, 0x99,
      0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05,
      0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48,
      0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01,
      0x00, 0xa7, 0x58, 0x65, 0xfc, 0x60, 0x3e, 0xb7, 0x34, 0x82, 0xde, 0x04,
      0x06, 0x3d, 0x69, 0x62, 0x8a, 0x4c, 0xcc, 0xd6, 0x54, 0x72, 0x81, 0xcb,
      0x31, 0xdf, 0x63, 0xaf, 0x84, 0x27, 0x62, 0xbf, 0xe8, 0x6b, 0xf9, 0x81,
      0xd4, 0x5a, 0x98, 0x88, 0xae, 0x05, 0x5b, 0x2c, 0xa3, 0xf8, 0xb0, 0xde,
      0x9b, 0x44, 0xc7, 0x1d, 0x19, 0x52, 0x02, 0x02, 0xd9, 0x0e, 0x66, 0x7b,
      0x25, 0xdf, 0x95, 0x03, 0x5e, 0x4b, 0x15, 0xef, 0xda, 0x86, 0x2e, 0x8b,
      0xc4, 0xe7, 0x2d, 0x3f, 0x5f, 0xea, 0x1f, 0x13, 0x81, 0x2e, 0x6e, 0xf8,
      0x7f, 0x0b, 0x3b, 0x95, 0x4f, 0xb6, 0xb3, 0x91, 0xcf, 0x89, 0x52, 0xdb,
      0xb7, 0xb1, 0x5d, 0x79, 0xdf, 0x3a, 0xf3, 0xe2, 0x46, 0xc4, 0x04, 0xf3,
      0xf4, 0xf1, 0xc3, 0xf3, 0xa4, 0x98, 0x47, 0xae, 0x46, 0x99, 0x43, 0x4b,
      0x20, 0xba, 0x33, 0xaa, 0x7e, 0x2e, 0x80, 0x88, 0x25, 0x84, 0x73, 0x6d,
      0x44, 0x5f, 0x48, 0x57, 0x0a, 0xc4, 0x4a, 0x4d, 0xc4, 0xd1, 0x47, 0x5f,
      0x4f, 0xd5, 0xdb, 0x3e, 0x90, 0xbd, 0xe1, 0x6a, 0xcb, 0xe4, 0xf3, 0xe6,
      0x64, 0x26, 0xbd, 0xb6, 0x0b, 0x95, 0x6f, 0x4e, 0x1b, 0x09, 0x25, 0x68,
      0x93, 0xb6, 0xd0, 0xc2, 0xfc, 0xce, 0x8f, 0x64, 0xf5, 0x75, 0x50, 0x58,
      0xe5, 0x3e, 0x00, 0x01, 0xfd, 0x62, 0x37, 0xe1, 0x37, 0x1e, 0x9f, 0x97,
      0x88, 0xb1, 0xa9, 0x6f, 0xad, 0x93, 0x41, 0x01, 0xfb, 0x38, 0x24, 0xc8,
      0x08, 0xa0, 0x68, 0x4b, 0x34, 0x8b, 0x76, 0xea, 0x01, 0x62, 0x9d, 0xfa,
      0xdc, 0x91, 0x50, 0x47, 0x98, 0xec, 0x0c, 0x44, 0x58, 0xb6, 0x16, 0xa0,
      0x05, 0xf2, 0x94, 0x34, 0x6d, 0xcb, 0xbc, 0xe4, 0x58, 0xd6, 0x97, 0x9d,
      0x57, 0xa5, 0x5a, 0x65, 0xfa, 0xab, 0x94, 0x24, 0xbf, 0x06, 0x64, 0xc0,
      0xe5, 0x89, 0xe4, 0x2e, 0x46, 0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x03, 0x03, 0x17, 0x0c, 0x00, 0x03, 0x0b, 0x00, 0x03,
      0x00, 0x00, 0x00, 0x00, 0x03, 0x0b, 0x01, 0x00, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xad, 0xf8, 0x54, 0x58, 0xa2, 0xbb, 0x4a, 0x9a,
      0xaf, 0xdc, 0x56, 0x20, 0x27, 0x3d, 0x3c, 0xf1, 0xd8, 0xb9, 0xc5, 0x83,
      0xce, 0x2d, 0x36, 0x95, 0xa9, 0xe1, 0x36, 0x41, 0x14, 0x64, 0x33, 0xfb,
      0xcc, 0x93, 0x9d, 0xce, 0x24, 0x9b, 0x3e, 0xf9, 0x7d, 0x2f, 0xe3, 0x63,
      0x63, 0x0c, 0x75, 0xd8, 0xf6, 0x81, 0xb2, 0x02, 0xae, 0xc4, 0x61, 0x7a,
      0xd3, 0xdf, 0x1e, 0xd5, 0xd5, 0xfd, 0x65, 0x61, 0x24, 0x33, 0xf5, 0x1f,
      0x5f, 0x06, 0x6e, 0xd0, 0x85, 0x63, 0x65, 0x55, 0x3d, 0xed, 0x1a, 0xf3,
      0xb5, 0x57, 0x13, 0x5e, 0x7f, 0x57, 0xc9, 0x35, 0x98, 0x4f, 0x0c, 0x70,
      0xe0, 0xe6, 0x8b, 0x77, 0xe2, 0xa6, 0x89, 0xda, 0xf3, 0xef, 0xe8, 0x72,
      0x1d, 0xf1, 0x58, 0xa1, 0x36, 0xad, 0xe7, 0x35, 0x30, 0xac, 0xca, 0x4f,
      0x48, 0x3a, 0x79, 0x7a, 0xbc, 0x0a, 0xb1, 0x82, 0xb3, 0x24, 0xfb, 0x61,
      0xd1, 0x08, 0xa9, 0x4b, 0xb2, 0xc8, 0xe3, 0xfb, 0xb9, 0x6a, 0xda, 0xb7,
      0x60, 0xd7, 0xf4, 0x68, 0x1d, 0x4f, 0x42, 0xa3, 0xde, 0x39, 0x4d, 0xf4,
      0xae, 0x56, 0xed, 0xe7, 0x63, 0x72, 0xbb, 0x19, 0x0b, 0x07, 0xa7, 0xc8,
      0xee, 0x0a, 0x6d, 0x70, 0x9e, 0x02, 0xfc, 0xe1, 0xcd, 0xf7, 0xe2, 0xec,
      0xc0, 0x34, 0x04, 0xcd, 0x28, 0x34, 0x2f, 0x61, 0x91, 0x72, 0xfe, 0x9c,
      0xe9, 0x85, 0x83, 0xff, 0x8e, 0x4f, 0x12, 0x32, 0xee, 0xf2, 0x81, 0x83,
      0xc3, 0xfe, 0x3b, 0x1b, 0x4c, 0x6f, 0xad, 0x73, 0x3b, 0xb5, 0xfc, 0xbc,
      0x2e, 0xc2, 0x20, 0x05, 0xc5, 0x8e, 0xf1, 0x83, 0x7d, 0x16, 0x83, 0xb2,
      0xc6, 0xf3, 0x4a, 0x26, 0xc1, 0xb2, 0xef, 0xfa, 0x88, 0x6b, 0x42, 0x38,
      0x61, 0x28, 0x5c, 0x97, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0x00, 0x01, 0x02, 0x01, 0x00, 0xea, 0x10, 0x0e, 0xb8, 0xc4, 0xc9, 0xc9,
      0x9a, 0x8c, 0x03, 0x04, 0x56, 0x4f, 0x3d, 0x2d, 0x64, 0x51, 0xc9, 0x1e,
      0xf7, 0x63, 0x06, 0x81, 0xca, 0x89, 0x5c, 0x81, 0xb9, 0x78, 0xe0, 0xf5,
      0x43, 0xe4, 0x47, 0x40, 0x8f, 0x0e, 0xab, 0x0e, 0xd0, 0xb4, 0x43, 0x92,
      0x2a, 0x03, 0x4a, 0x1f, 0x69, 0x7b, 0xc3, 0x0c, 0x13, 0x0d, 0xf3, 0xd8,
      0xaa, 0xd7, 0x1e, 0x0e, 0xf5, 0x09, 0x7d, 0xda, 0xc9, 0x7c, 0x16, 0xfd,
      0xe6, 0xbb, 0x2d, 0xc1, 0x12, 0x20, 0xad, 0x8f, 0x1b, 0x64, 0x79, 0xb9,
      0xbc, 0x26, 0x11, 0xec, 0x3d, 0x20, 0xa6, 0x18, 0x6c, 0xb3, 0x27, 0xbe,
      0x86, 0xde, 0x0e, 0x49, 0x8f, 0xc2, 0x0e, 0x86, 0x8b, 0x2a, 0xc7, 0x4c,
      0xb5, 0x09, 0xed, 0x94, 0x6d, 0xb6, 0x50, 0xfb, 0xc1, 0x8e, 0xd7, 0xce,
      0x58, 0xf8, 0xb0, 0x68, 0xbc, 0xcf, 0x28, 0xc5, 0x1c, 0xf3, 0x99, 0x17,
      0x22, 0xaa, 0x40, 0x28, 0x90, 0x78, 0x34, 0xe2, 0x0f, 0x28, 0x0d, 0x22,
      0xe1, 0x55, 0xcd, 0x90, 0x26, 0x84, 0xa0, 0xd8, 0xea, 0xd9, 0xe8, 0x83,
      0x43, 0x24, 0xef, 0x66, 0xa6, 0x7f, 0x9f, 0x56, 0x10, 0x6f, 0xc9, 0x13,
      0x2f, 0xb1, 0x00, 0x49, 0xc7, 0x88, 0x8d, 0xec, 0x55, 0xc1, 0xdb, 0x39,
      0xa2, 0x5e, 0xbd, 0xde, 0xb6, 0x0a, 0x1c, 0x1f, 0xa4, 0x1a, 0x93, 0xc2,
      0xee, 0x9c, 0x63, 0x3b, 0x09, 0xcf, 0xf6, 0x93, 0x83, 0xfe, 0xd7, 0x4d,
      0x35, 0xd3, 0x15, 0x74, 0x23, 0x5a, 0x33, 0xdc, 0x64, 0x9d, 0xba, 0x2a,
      0xb0, 0x63, 0x26, 0x17, 0x44, 0xe2, 0xfa, 0x41, 0xb1, 0xb2, 0xf2, 0x63,
      0xb2, 0x51, 0x50, 0xfc, 0x31, 0xc2, 0xd6, 0xda, 0x01, 0x18, 0xcf, 0xe8,
      0x9b, 0xed, 0x4c, 0x69, 0x38, 0xe1, 0xe2, 0x69, 0x53, 0xdc, 0x85, 0x40,
      0x4e, 0x9a, 0x1d, 0xe8, 0x2a, 0xe1, 0x27, 0xad, 0x8e, 0x03, 0x01, 0x01,
      0x00, 0xad, 0x55, 0xc0, 0xac, 0xbb, 0x32, 0x93, 0x86, 0xc6, 0xdf, 0x5d,
      0x58, 0x94, 0xba, 0x35, 0x81, 0x32, 0x54, 0x98, 0xdc, 0x85, 0x6f, 0x1e,
      0x41, 0xe4, 0x3d, 0x1e, 0x0d, 0x37, 0x85, 0x05, 0xd1, 0xf7, 0xb2, 0x3a,
      0xd5, 0xb1, 0x8c, 0x93, 0x20, 0x8a, 0x42, 0xf0, 0xc9, 0x86, 0xcc, 0xf4,
      0xa1, 0x17, 0x8d, 0x65, 0xd0, 0xea, 0x23, 0x9f, 0xf7, 0xcf, 0x3e, 0x7b,
      0x51, 0x55, 0xfe, 0x3d, 0x6c, 0x9e, 0x3e, 0x51, 0x39, 0xd8, 0xa0, 0xa0,
      0x8a, 0x6b, 0xd8, 0x4d, 0x41, 0x7f, 0x97, 0x5c, 0x8e, 0x25, 0x7b, 0x24,
      0x72, 0x1a, 0x46, 0xac, 0x8f, 0x8e, 0xd7, 0xe8, 0xa6, 0x31, 0x1e, 0x7c,
      0xd0, 0xa9, 0x31, 0x84, 0xa6, 0x60, 0x73, 0xb3, 0xb9, 0x26, 0xa3, 0x4e,
      0xd5, 0x03, 0x3f, 0xef, 0xaa, 0x5a, 0x41, 0x8d, 0x1f, 0x0b, 0xb6, 0x37,
      0x63, 0x9b, 0xa1, 0xfe, 0x43, 0x5b, 0x73, 0xa2, 0x5b, 0xce, 0x53, 0x61,
      0x05, 0x1f, 0x75, 0x35, 0xf1, 0x71, 0x5b, 0xf6, 0x60, 0x1e, 0xcc, 0x62,
      0xae, 0xca, 0xe3, 0x4f, 0xc0, 0xc0, 0xfd, 0xe1, 0x42, 0xc3, 0xbc, 0x29,
      0x84, 0x74, 0x30, 0x0a, 0x22, 0x69, 0x10, 0x3d, 0xb6, 0x7c, 0x54, 0xc7,
      0x54, 0xe2, 0xaf, 0x3a, 0xee, 0xa3, 0x05, 0xd4, 0x89, 0xa2, 0xc3, 0xa1,
      0x51, 0x45, 0x25, 0x8e, 0xc5, 0x5a, 0xc8, 0x75, 0x50, 0xd9, 0x98, 0x67,
      0x3c, 0xd2, 0xfa, 0x96, 0x6a, 0xaa, 0x1b, 0x0a, 0x29, 0x15, 0xfe, 0xd0,
      0xbb, 0x1a, 0xf5, 0xa4, 0xcd, 0xbe, 0xce, 0xa2, 0x3e, 0x0c, 0x03, 0x9c,
      0xab, 0x3a, 0x34, 0xe2, 0x0e, 0x0e, 0xa0, 0xb3, 0x9a, 0x2a, 0x3f, 0xa2,
      0x1e, 0xd3, 0x33, 0x38, 0x42, 0x6e, 0x65, 0xf8, 0xda, 0xfa, 0x90, 0x73,
      0xa5, 0x66, 0x84, 0xe0, 0xfe, 0x99, 0xe9, 0xc1, 0x94, 0x24, 0x04, 0x7f,
      0x05, 0xda, 0xc7, 0xcd, 0xce, 0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x04, 0x00, 0x0c, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x04,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL *ssl_c = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
            wolfDTLSv1_2_client_method, NULL), 0);

#if defined(HAVE_SERVER_RENEGOTIATION_INFO) && \
    !defined(WOLFSSL_HARDEN_TLS_NO_SCR_CHECK)
    /* This fixed capture predates renegotiation_info advertising, so its
     * ServerHello omits the extension. Disable the RFC 5746 check so the test
     * exercises message ordering rather than renegotiation_info enforcement. */
    ExpectIntEQ(WOLFSSL_SUCCESS, wolfSSL_set_scr_check_enabled(ssl_c, 0));
#endif

    /* start handshake, send first ClientHello */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
            (const char*)certreq_before_cert_bin,
            sizeof(certreq_before_cert_bin)), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), OUT_OF_ORDER_E);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
struct {
    struct test_memio_ctx* test_ctx;
    WOLFSSL* ssl_s;
    int fd;
    SOCKADDR_S peer_addr;
} test_memio_wolfio_ctx;

static ssize_t test_memio_wolfio_recvfrom(int sockfd, void* buf,
        size_t len, int flags, void* src_addr, void* addrlen)
{
    int ret;
    (void)flags;
    if (sockfd != test_memio_wolfio_ctx.fd) {
        errno = EINVAL;
        return -1;
    }
    ret = test_memio_read_cb(test_memio_wolfio_ctx.ssl_s,
            (char*)buf, (int)len, test_memio_wolfio_ctx.test_ctx);
    if (ret <= 0) {
        if (ret == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_READ))
            errno = EAGAIN;
        else
            errno = EINVAL;
        return -1;
    }
    XMEMCPY(src_addr, &test_memio_wolfio_ctx.peer_addr,
            MIN(sizeof(test_memio_wolfio_ctx.peer_addr),
                *(word32*)addrlen));
    *(word32*)addrlen = sizeof(test_memio_wolfio_ctx.peer_addr);
    return ret;
}

static ssize_t test_memio_wolfio_sendto(int sockfd, const void* buf,
        size_t len, int flags, const void* dest_addr, word32 addrlen)
{
    int ret;
    (void) flags;
    (void) dest_addr;
    (void) addrlen;
    if (sockfd != test_memio_wolfio_ctx.fd) {
        errno = EINVAL;
        return -1;
    }
    if (dest_addr != NULL && addrlen != 0 &&
            (sizeof(test_memio_wolfio_ctx.peer_addr) != addrlen ||
            XMEMCMP(dest_addr, &test_memio_wolfio_ctx.peer_addr,
                    addrlen) != 0)) {
        errno = EINVAL;
        return -1;
    }
    ret = test_memio_write_cb(test_memio_wolfio_ctx.ssl_s, (char*)buf,
            (int)len, test_memio_wolfio_ctx.test_ctx);
    if (ret <= 0) {
        if (ret == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE))
            errno = EAGAIN;
        else
            errno = EINVAL;
        return -1;
    }
    return ret;
}
#endif

/* Test stateless API with wolfio */
int test_dtls_memio_wolfio(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
    size_t i;
    struct {
        method_provider client_meth;
        method_provider server_meth;
    } params[] = {
#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_DTLS13)
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method },
#endif
#if !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method },
#endif
#if !defined(NO_OLD_TLS) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_client_method, wolfDTLSv1_server_method },
#endif
    };
    XMEMSET(&test_memio_wolfio_ctx, 0, sizeof(test_memio_wolfio_ctx));
    for (i = 0; i < XELEM_CNT(params) && !EXPECT_FAIL(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                params[i].client_meth, params[i].server_meth), 0);

        test_memio_wolfio_ctx.test_ctx = &test_ctx;
        test_memio_wolfio_ctx.ssl_s = ssl_s;
        /* Large number to error out if any syscalls are called with it */
        test_memio_wolfio_ctx.fd = 6000;
        XMEMSET(&test_memio_wolfio_ctx.peer_addr, 0,
                sizeof(test_memio_wolfio_ctx.peer_addr));
        test_memio_wolfio_ctx.peer_addr.ss_family = AF_INET;

        wolfSSL_dtls_set_using_nonblock(ssl_s, 1);
        wolfSSL_SetRecvFrom(ssl_s, test_memio_wolfio_recvfrom);
        wolfSSL_SetSendTo(ssl_s, test_memio_wolfio_sendto);
        /* Restore default functions */
        wolfSSL_SSLSetIORecv(ssl_s, EmbedReceiveFrom);
        wolfSSL_SSLSetIOSend(ssl_s, EmbedSendTo);
        ExpectIntEQ(wolfSSL_set_fd(ssl_s, test_memio_wolfio_ctx.fd),
                    WOLFSSL_SUCCESS);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx_c);
    }
#endif
    return EXPECT_RESULT();
}

/* DTLS using stateless API handling new addresses with wolfio */
int test_dtls_memio_wolfio_stateless(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
    size_t i, j;
    struct {
        method_provider client_meth;
        method_provider server_meth;
    } params[] = {
#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_DTLS13)
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method },
#endif
#if !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method },
#endif
#if !defined(NO_OLD_TLS) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_client_method, wolfDTLSv1_server_method },
#endif
    };
    XMEMSET(&test_memio_wolfio_ctx, 0, sizeof(test_memio_wolfio_ctx));
    for (i = 0; i < XELEM_CNT(params) && !EXPECT_FAIL(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        char chBuf[1000];
        int chSz = sizeof(chBuf);

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                params[i].client_meth, params[i].server_meth), 0);

        test_memio_wolfio_ctx.test_ctx = &test_ctx;
        test_memio_wolfio_ctx.ssl_s = ssl_s;
        /* Large number to error out if any syscalls are called with it */
        test_memio_wolfio_ctx.fd = 6000;
        XMEMSET(&test_memio_wolfio_ctx.peer_addr, 0,
                sizeof(test_memio_wolfio_ctx.peer_addr));
        test_memio_wolfio_ctx.peer_addr.ss_family = AF_INET;

        wolfSSL_dtls_set_using_nonblock(ssl_s, 1);
        wolfSSL_SetRecvFrom(ssl_s, test_memio_wolfio_recvfrom);
        /* Restore default functions */
        wolfSSL_SSLSetIORecv(ssl_s, EmbedReceiveFrom);
        ExpectIntEQ(wolfSSL_set_read_fd(ssl_s, test_memio_wolfio_ctx.fd),
                    WOLFSSL_SUCCESS);

        /* start handshake, send first ClientHello */
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, chBuf, &chSz, 0), 0);
        ExpectIntGT(chSz, 0);
        test_memio_clear_buffer(&test_ctx, 0);

        /* Send CH from different addresses */
        for (j = 0; j < 10 && !EXPECT_FAIL(); j++,
            (((SOCKADDR_IN*)&test_memio_wolfio_ctx.peer_addr))->sin_port++) {
            const char* hrrBuf = NULL;
            int hrrSz = 0;
            ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, chBuf, chSz), 0);
            ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s), 0);
            ExpectIntEQ(test_memio_get_message(&test_ctx, 1, &hrrBuf, &hrrSz, 0), 0);
            ExpectNotNull(hrrBuf);
            ExpectIntGT(hrrSz, 0);
            test_memio_clear_buffer(&test_ctx, 0);
        }
        test_memio_clear_buffer(&test_ctx, 1);
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), 1);
        ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s), 1);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx_c);
    }
#endif
    return EXPECT_RESULT();
}

/* LowResTimer() reads wc_Time() only on the hosted POSIX timer path. */
#if defined(WOLFSSL_DTLS) && defined(USE_WOLFSSL_IO) && !defined(NO_ASN) && \
    !defined(NO_ASN_TIME) && !defined(USE_WINDOWS_API) && \
    !defined(USER_TICKS) && !defined(WOLFSSL_OPTEE) && \
    !defined(WOLFSSL_ZEPHYR) && !defined(WOLFSSL_LINUXKM) && \
    (defined(__unix__) || defined(__APPLE__)) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
#define TEST_DTLS_RECVFROM_TIMEOUT
static time_t test_dtls_rf_now;
static int test_dtls_rf_calls;
static int test_dtls_rf_untimed;
static int test_dtls_rf_peerOnCall;

static time_t test_dtls_rf_time_cb(time_t* t)
{
    if (t != NULL)
        *t = test_dtls_rf_now;
    return test_dtls_rf_now;
}

/* Answer a read with a datagram from a stranger once the whole receive timeout
 * armed on the socket has passed, or from the peer on call peerOnCall. */
static ssize_t test_dtls_rf_recvfrom(int sockfd, void* buf, size_t len,
    int flags, void* src_addr, void* addrlen)
{
    struct timeval tv;
    socklen_t tvLen = (socklen_t)sizeof(tv);
    SOCKADDR_IN* from = (SOCKADDR_IN*)src_addr;

    (void)flags;
    test_dtls_rf_calls++;
    XMEMSET(&tv, 0, sizeof(tv));
    if ((getsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, &tvLen) != 0) ||
            (test_dtls_rf_calls > 8) || (len == 0) || (from == NULL) ||
            (addrlen == NULL)) {
        errno = EINVAL;
        return -1;
    }
    if ((tv.tv_sec == 0) && (tv.tv_usec == 0)) {
        /* A real socket would now wait forever. */
        test_dtls_rf_untimed = 1;
        if (test_dtls_rf_peerOnCall == 0) {
            errno = EAGAIN;
            return -1;
        }
    }
    test_dtls_rf_now += tv.tv_sec;
    XMEMSET(from, 0, sizeof(*from));
    from->sin_family = AF_INET;
    from->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    from->sin_port = htons(
        (test_dtls_rf_calls == test_dtls_rf_peerOnCall) ? 2 : 1);
    *(socklen_t*)addrlen = (socklen_t)sizeof(*from);
    ((byte*)buf)[0] = 0;
    return 1;
}
#endif /* TEST_DTLS_RECVFROM_TIMEOUT */

/* A blocking DTLS read whose receive timeout runs out exactly while datagrams
 * from other peers are dropped reports the timeout instead of waiting on the
 * socket with no timeout. A timeout configured as zero still waits. */
int test_dtls_recvfrom_timeout_expired(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_RECVFROM_TIMEOUT) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    SOCKET_T fd = SOCKET_INVALID;
    SOCKADDR_IN peer;
    char buf[64];

    test_dtls_rf_now = 1000;
    test_dtls_rf_calls = 0;
    test_dtls_rf_untimed = 0;
    test_dtls_rf_peerOnCall = 0;
    XMEMSET(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET;
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    peer.sin_port = htons(2);

    fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ExpectIntNE(fd, SOCKET_INVALID);
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_fd(ssl, fd), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_set_peer(ssl, &peer, (unsigned int)sizeof(peer)),
        WOLFSSL_SUCCESS);
    if (ssl != NULL)
        wolfSSL_SetRecvFrom(ssl, test_dtls_rf_recvfrom);
    ExpectIntEQ(wc_SetTimeCb(test_dtls_rf_time_cb), 0);

    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(EmbedReceiveFrom(ssl, buf, (int)sizeof(buf),
            wolfSSL_GetIOReadCtx(ssl)), WOLFSSL_CBIO_ERR_TIMEOUT);
    }
    ExpectIntEQ(test_dtls_rf_untimed, 0);
    ExpectIntEQ(test_dtls_rf_calls, 1);

    test_dtls_rf_calls = 0;
    test_dtls_rf_peerOnCall = 2;
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(ssl, 0), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(EmbedReceiveFrom(ssl, buf, (int)sizeof(buf),
            wolfSSL_GetIOReadCtx(ssl)), 1);
    }
    ExpectIntEQ(test_dtls_rf_calls, 2);
    ExpectIntEQ(test_dtls_rf_untimed, 1);

    wc_SetTimeCb(NULL);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    if (fd != SOCKET_INVALID)
        CloseSocket(fd);
#endif
    return EXPECT_RESULT();
}

/* A datagram from an address other than the learned peer is dropped and the
 * session stays usable. */
int test_dtls_memio_wolfio_invalid_peer(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_PEER_ADDRESS_CHANGES)
    size_t i;
    struct {
        method_provider client_meth;
        method_provider server_meth;
    } params[] = {
#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_DTLS13)
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method },
#endif
#if !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method },
#endif
#if !defined(NO_OLD_TLS) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_client_method, wolfDTLSv1_server_method },
#endif
    };
    XMEMSET(&test_memio_wolfio_ctx, 0, sizeof(test_memio_wolfio_ctx));
    for (i = 0; i < XELEM_CNT(params) && !EXPECT_FAIL(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        char readBuf[16];

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                params[i].client_meth, params[i].server_meth), 0);

        test_memio_wolfio_ctx.test_ctx = &test_ctx;
        test_memio_wolfio_ctx.ssl_s = ssl_s;
        /* Large number to error out if any syscalls are called with it */
        test_memio_wolfio_ctx.fd = 6000;
        XMEMSET(&test_memio_wolfio_ctx.peer_addr, 0,
                sizeof(test_memio_wolfio_ctx.peer_addr));
        test_memio_wolfio_ctx.peer_addr.ss_family = AF_INET;

        wolfSSL_dtls_set_using_nonblock(ssl_s, 1);
        wolfSSL_SetRecvFrom(ssl_s, test_memio_wolfio_recvfrom);
        wolfSSL_SetSendTo(ssl_s, test_memio_wolfio_sendto);
        /* Restore default functions */
        wolfSSL_SSLSetIORecv(ssl_s, EmbedReceiveFrom);
        wolfSSL_SSLSetIOSend(ssl_s, EmbedSendTo);
        /* No wolfSSL_dtls_set_peer(): wolfio learns the peer address */
        ExpectIntEQ(wolfSSL_set_fd(ssl_s, test_memio_wolfio_ctx.fd),
                    WOLFSSL_SUCCESS);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        /* Serve the next datagram as coming from a different address */
        ExpectIntEQ(wolfSSL_write(ssl_c, "test", 5), 5);
        ((SOCKADDR_IN*)&test_memio_wolfio_ctx.peer_addr)->sin_port++;
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ((SOCKADDR_IN*)&test_memio_wolfio_ctx.peer_addr)->sin_port--;

        ExpectIntEQ(wolfSSL_write(ssl_c, "test", 5), 5);
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 5);
        ExpectStrEQ(readBuf, "test");

        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx_c);
    }
#endif
    return EXPECT_RESULT();
}

/* Once stateful, the default receive callback pins the peer address. A
 * datagram from another address is dropped, not a fatal error or processed. */
int test_dtls_memio_wolfio_foreign_peer(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_PEER_ADDRESS_CHANGES)
    size_t i;
    struct {
        method_provider client_meth;
        method_provider server_meth;
    } params[] = {
#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_DTLS13)
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method },
#endif
#if !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method },
#endif
    };
    XMEMSET(&test_memio_wolfio_ctx, 0, sizeof(test_memio_wolfio_ctx));
    for (i = 0; i < XELEM_CNT(params) && !EXPECT_FAIL(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        SOCKADDR_IN* peer = (SOCKADDR_IN*)&test_memio_wolfio_ctx.peer_addr;
        const char foreign[] = "not from the pinned peer";
        byte* flight = NULL;
        int flightSz = 0;
        int flightMsgs = 0;
        int flightSizes[TEST_MEMIO_MAX_MSGS];

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                params[i].client_meth, params[i].server_meth), 0);

        test_memio_wolfio_ctx.test_ctx = &test_ctx;
        test_memio_wolfio_ctx.ssl_s = ssl_s;
        /* Large number to error out if any syscalls are called with it */
        test_memio_wolfio_ctx.fd = 6000;
        XMEMSET(&test_memio_wolfio_ctx.peer_addr, 0,
                sizeof(test_memio_wolfio_ctx.peer_addr));
        test_memio_wolfio_ctx.peer_addr.ss_family = AF_INET;
        peer->sin_port = 1;

        wolfSSL_dtls_set_using_nonblock(ssl_s, 1);
        wolfSSL_SetRecvFrom(ssl_s, test_memio_wolfio_recvfrom);
        wolfSSL_SetSendTo(ssl_s, test_memio_wolfio_sendto);
        /* Restore default functions */
        wolfSSL_SSLSetIORecv(ssl_s, EmbedReceiveFrom);
        wolfSSL_SSLSetIOSend(ssl_s, EmbedSendTo);
        ExpectIntEQ(wolfSSL_set_fd(ssl_s, test_memio_wolfio_ctx.fd),
                    WOLFSSL_SUCCESS);

        /* First ClientHello, cookie request, second ClientHello: the server
         * verifies the cookie, turns stateful and pins the peer address. */
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_s->options.dtlsStateful, 1);

        /* A datagram from another address is dropped */
        peer->sin_port = 2;
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, foreign,
                sizeof(foreign)), 0);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_ctx.s_len, 0);

        /* So is the client's genuine final flight from another address */
        (void)wolfSSL_connect(ssl_c);
        ExpectIntGT(flightSz = test_ctx.s_len, 0);
        ExpectNotNull(flight = (byte*)XMALLOC((size_t)flightSz, NULL,
                DYNAMIC_TYPE_TMP_BUFFER));
        if (EXPECT_SUCCESS()) {
            XMEMCPY(flight, test_ctx.s_buff, (size_t)flightSz);
            flightMsgs = test_ctx.s_msg_count;
            XMEMCPY(flightSizes, test_ctx.s_msg_sizes, sizeof(flightSizes));
        }
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectFalse(wolfSSL_is_init_finished(ssl_s));
        ExpectIntEQ(test_ctx.s_len, 0);

        /* The pinned peer's flight completes the handshake */
        peer->sin_port = 1;
        if (EXPECT_SUCCESS()) {
            XMEMCPY(test_ctx.s_buff, flight, (size_t)flightSz);
            test_ctx.s_len = flightSz;
            test_ctx.s_msg_count = flightMsgs;
            test_ctx.s_msg_pos = 0;
            XMEMCPY(test_ctx.s_msg_sizes, flightSizes, sizeof(flightSizes));
        }
        XFREE(flight, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx_c);
    }
#endif
    return EXPECT_RESULT();
}

int test_dtls_mtu_split_messages(void)
{
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS_MTU) && defined(WOLFSSL_NO_DTLS_SIZE_CHECK) && \
    defined(HAVE_AESGCM) && defined(HAVE_ECC)
    EXPECT_DECLS;
    struct {
        method_provider client_meth;
        method_provider server_meth;
        const char* cipher;
    } params[] = {
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_TLS13)
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method,
          "TLS13-AES128-GCM-SHA256" },
#endif
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
          "ECDHE-RSA-AES128-GCM-SHA256" },
#if !defined(WOLFSSL_AEAD_ONLY) && !defined(NO_AES) && !defined(NO_SHA)
        /* Block cipher test */
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
          "ECDHE-RSA-AES128-SHA" },
#endif
#endif
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(params) && EXPECT_SUCCESS(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        /* Payload larger than typical MTU to force splitting */
        unsigned char payload[200];
        unsigned char readBuf[200];
        word16 mtu;
        int recordLen;
        int overhead;
        int totalRead;
        int ret;
        int j;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(payload, 'A', sizeof(payload));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        params[i].client_meth, params[i].server_meth),
            0);

        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, params[i].cipher), 1);
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, params[i].cipher), 1);

        /* Complete handshake and clear any leftover records. */
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        test_memio_clear_buffer(&test_ctx, 1);
        test_memio_clear_buffer(&test_ctx, 0);

        /* Measure application-data record overhead with small payload. */
        ExpectIntEQ(wolfSSL_write(ssl_c, payload, 32), 32);
        ExpectIntEQ(test_ctx.s_msg_count, 1);
        recordLen = test_ctx.s_len;
        ExpectIntGT(recordLen, 32);
        overhead = recordLen - 32;

        /* Reset buffers before MTU-limited send. */
        test_memio_clear_buffer(&test_ctx, 0);
        test_memio_clear_buffer(&test_ctx, 1);

        /* Set MTU to allow only ~50 bytes of payload per record.
         * This ensures a 200-byte payload must be split into multiple msgs. */
        mtu = (word16)(overhead + 50);
        ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c, mtu), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_s, mtu), WOLFSSL_SUCCESS);

        /* Write payload larger than MTU allows in single record.
         * With WOLFSSL_NO_DTLS_SIZE_CHECK, this should split into multiple
         * messages instead of returning DTLS_SIZE_ERROR. */
        ExpectIntEQ(wolfSSL_write(ssl_c, payload, (int)sizeof(payload)),
            (int)sizeof(payload));

        /* Verify multiple messages were sent */
        ExpectIntGT(test_ctx.s_msg_count, 1);

        /* Each record should fit within MTU */
        for (j = 0; j < test_ctx.s_msg_count && EXPECT_SUCCESS(); j++) {
            ExpectIntLE(test_ctx.s_msg_sizes[j], mtu);
        }

        /* Read all data on server side and verify it matches */
        totalRead = 0;
        while (totalRead < (int)sizeof(payload) && EXPECT_SUCCESS()) {
            ret = wolfSSL_read(ssl_s, readBuf + totalRead,
                (int)sizeof(readBuf) - totalRead);
            if (ret > 0) {
                totalRead += ret;
            }
            else {
                break;
            }
        }
        ExpectIntEQ(totalRead, (int)sizeof(payload));
        ExpectIntEQ(XMEMCMP(payload, readBuf, sizeof(payload)), 0);

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
    return EXPECT_RESULT();
#else
    return TEST_SKIPPED;
#endif
}

/* Test DTLS 1.3 minimum retransmission interval. This test calls
 * wolfSSL_dtls_got_timeout() to simulate timeouts and verify that
 * retransmissions are spaced at least DTLS13_MIN_RTX_INTERVAL apart.
 * This tests relies on timing of the retransmission logic so it may be
 * flaky on very slow systems.
 */

/* RFC 9147 Section 5.3: DTLS 1.3 ServerHello must have empty
 * legacy_session_id_echo, even if the ClientHello had a non-empty
 * legacy_session_id. */

/* Test that a server built with WOLFSSL_DTLS13_ECHO_LEGACY_SESSION_ID echoes the
 * client's legacy_session_id in both the direct ServerHello path and the
 * stateless HRR path (which also exercises RestartHandshakeHashWithCookie). */

/* Test that a DTLS 1.3 handshake with an oversized certificate chain does
 * not crash or cause out-of-bounds access in SendTls13Certificate. */

/* DTLS counterpart to test_tls_set_session_min_downgrade. Exercises the
 * inverted DTLS minor-version comparison (DTLS 1.2 minor 0xFD is "below"
 * floor 0xFC = DTLS 1.3). */
int test_dtls_set_session_min_downgrade(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_DTLS13) && defined(HAVE_SESSION_TICKET) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c); ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s); ctx_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, WOLFSSL_DTLSV1_3),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_FAILURE);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->options.resuming, 0);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*----------------------------------------------------------------------------*/
/* DTLS session export / import                                               */
/*----------------------------------------------------------------------------*/

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_SESSION_EXPORT)
/* canned export of a session using older version 3 */
static unsigned char version_3[] = {
    0xA5, 0xA3, 0x01, 0x88, 0x00, 0x3c, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x80, 0x0C, 0x00, 0x00, 0x00,
    0x00, 0x80, 0x00, 0x1C, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x30,
    0x05, 0x09, 0x0A, 0x01, 0x01, 0x00, 0x0D, 0x05,
    0xFE, 0xFD, 0x01, 0x25, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x06, 0x00, 0x05, 0x00, 0x06, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x06, 0x00, 0x01, 0x00, 0x07, 0x00, 0x00,
    0x00, 0x30, 0x00, 0x00, 0x00, 0x10, 0x01, 0x01,
    0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x3F,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, 0x05,
    0x12, 0xCF, 0x22, 0xA1, 0x9F, 0x1C, 0x39, 0x1D,
    0x31, 0x11, 0x12, 0x1D, 0x11, 0x18, 0x0D, 0x0B,
    0xF3, 0xE1, 0x4D, 0xDC, 0xB1, 0xF1, 0x39, 0x98,
    0x91, 0x6C, 0x48, 0xE5, 0xED, 0x11, 0x12, 0xA0,
    0x00, 0xF2, 0x25, 0x4C, 0x09, 0x26, 0xD1, 0x74,
    0xDF, 0x23, 0x40, 0x15, 0x6A, 0x42, 0x2A, 0x26,
    0xA5, 0xAC, 0x56, 0xD5, 0x4A, 0x20, 0xB7, 0xE9,
    0xEF, 0xEB, 0xAF, 0xA8, 0x1E, 0x23, 0x7C, 0x04,
    0xAA, 0xA1, 0x6D, 0x92, 0x79, 0x7B, 0xFA, 0x80,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x0C, 0x79, 0x7B, 0xFA, 0x80, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0xAA, 0xA1, 0x6D,
    0x92, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x10, 0x00, 0x20, 0x00, 0x04, 0x00,
    0x10, 0x00, 0x10, 0x08, 0x02, 0x05, 0x08, 0x01,
    0x30, 0x28, 0x00, 0x00, 0x0F, 0x00, 0x02, 0x00,
    0x09, 0x31, 0x32, 0x37, 0x2E, 0x30, 0x2E, 0x30,
    0x2E, 0x31, 0xED, 0x4F
};
#endif /* defined(WOLFSSL_DTLS) && defined(WOLFSSL_SESSION_EXPORT) */

/* A DH ceiling above what this build's math supports is clamped and a
 * negotiated size above it is rejected, while the floor is carried over as it
 * stands. The fields are found by value, not by offset, so the export layout
 * is not encoded twice.
 */
int test_wolfSSL_dtls_import_dh_key_sz(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_SESSION_EXPORT) && \
    !defined(NO_DH) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte blob[sizeof(version_3)];
    word16 minSz = 0;
    word16 maxSz = 0;
    word16 keySz = 0;
    int at = -1;
    int hits = 0;
    unsigned int i;

    /* version_3 is shared and mutable, so fail loudly if it was poisoned. */
    ExpectIntEQ(version_3[0], 0xA5);
    ExpectIntEQ(version_3[1], 0xA3);

    /* Import the blob as it stands to learn the three values it carries. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_server_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntGE(wolfSSL_dtls_import(ssl, version_3, sizeof(version_3)), 0);
    if (ssl != NULL) {
        minSz = ssl->options.minDhKeySz;
        maxSz = ssl->options.maxDhKeySz;
        keySz = ssl->options.dhKeySz;
    }
    wolfSSL_free(ssl);
    ssl = NULL;

    /* Refuse to guess if the triple is not unique. The ceiling may have been
     * clamped on import, so match it either way. */
    for (i = 0; i + 6 <= sizeof(version_3); i++) {
        word16 rawMax = (word16)((version_3[i + 2] << 8) | version_3[i + 3]);

        if (((version_3[i + 0] << 8) | version_3[i + 1]) != minSz)
            continue;
        if (((version_3[i + 4] << 8) | version_3[i + 5]) != keySz)
            continue;
        if ((rawMax != maxSz) &&
                !((rawMax > MAX_DHKEY_SZ) && (maxSz == MAX_DHKEY_SZ)))
            continue;
        at = (int)i;
        hits++;
    }
    ExpectIntEQ(hits, 1);
    if (at < 0)
        goto done;

    /* A ceiling this build cannot honour is clamped, and the import stands. */
    XMEMCPY(blob, version_3, sizeof(blob));
    blob[at + 2] = (byte)((MAX_DHKEY_SZ + 1) >> 8);
    blob[at + 3] = (byte)((MAX_DHKEY_SZ + 1) & 0xff);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntGE(wolfSSL_dtls_import(ssl, blob, sizeof(blob)), 0);
    if (ssl != NULL)
        ExpectIntEQ(ssl->options.maxDhKeySz, MAX_DHKEY_SZ);
    wolfSSL_free(ssl);
    ssl = NULL;

    /* The floor bounds no buffer, so it stands even above the ceiling: it
     * only refuses more keys, which is the policy the peer exported. */
    XMEMCPY(blob, version_3, sizeof(blob));
    blob[at + 0] = (byte)((MAX_DHKEY_SZ + 1) >> 8);
    blob[at + 1] = (byte)((MAX_DHKEY_SZ + 1) & 0xff);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntGE(wolfSSL_dtls_import(ssl, blob, sizeof(blob)), 0);
    if (ssl != NULL)
        ExpectIntEQ(ssl->options.minDhKeySz, MAX_DHKEY_SZ + 1);
    wolfSSL_free(ssl);
    ssl = NULL;

    /* The negotiated size this build cannot represent is rejected. */
    XMEMCPY(blob, version_3, sizeof(blob));
    blob[at + 4] = (byte)((MAX_DHKEY_SZ + 1) >> 8);
    blob[at + 5] = (byte)((MAX_DHKEY_SZ + 1) & 0xff);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntLT(wolfSSL_dtls_import(ssl, blob, sizeof(blob)), 0);
    wolfSSL_free(ssl);
    ssl = NULL;

done:
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_export(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_SESSION_EXPORT)
    tcp_ready ready;
    func_args client_args;
    func_args server_args;
    THREAD_TYPE serverThread;
    callback_functions server_cbf;
    callback_functions client_cbf;
#ifdef WOLFSSL_TIRTOS
    fdOpenSession(Task_self());
#endif

    InitTcpReady(&ready);

    /* set using dtls */
    XMEMSET(&client_args, 0, sizeof(func_args));
    XMEMSET(&server_args, 0, sizeof(func_args));
    XMEMSET(&server_cbf, 0, sizeof(callback_functions));
    XMEMSET(&client_cbf, 0, sizeof(callback_functions));
    server_cbf.method = wolfDTLSv1_2_server_method;
    client_cbf.method = wolfDTLSv1_2_client_method;
    server_args.callbacks = &server_cbf;
    client_args.callbacks = &client_cbf;

    server_args.signal = &ready;
    client_args.signal = &ready;

    start_thread(run_wolfssl_server, &server_args, &serverThread);
    wait_tcp_ready(&server_args);
    run_wolfssl_client(&client_args);
    join_thread(serverThread);

    ExpectTrue(client_args.return_code);
    ExpectTrue(server_args.return_code);

    FreeTcpReady(&ready);

#ifdef WOLFSSL_TIRTOS
    fdOpenSession(Task_self());
#endif

    if (EXPECT_SUCCESS()) {
        SOCKET_T sockfd = 0;
        WOLFSSL_CTX* ctx = NULL;
        WOLFSSL*     ssl = NULL;
        char msg[64] = "hello wolfssl!";
        char reply[1024];
        int  msgSz = (int)XSTRLEN(msg);
        byte *session, *window;
        unsigned int sessionSz = 0;
        unsigned int windowSz = 0;

#ifndef TEST_IPV6
        struct sockaddr_in peerAddr;
#else
        struct sockaddr_in6 peerAddr;
#endif /* TEST_IPV6 */

        int i;


        /* Set ctx to DTLS 1.2 */
        ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_server_method()));
        ExpectNotNull(ssl = wolfSSL_new(ctx));

        /* test importing version 3 */
        ExpectIntGE(wolfSSL_dtls_import(ssl, version_3, sizeof(version_3)), 0);

        /* test importing bad length and bad version */
        version_3[2]++;
        ExpectIntLT(wolfSSL_dtls_import(ssl, version_3, sizeof(version_3)), 0);
        version_3[2]--; version_3[1] = 0XA0;
        ExpectIntLT(wolfSSL_dtls_import(ssl, version_3, sizeof(version_3)), 0);
        /* Shared with every later test, so put the version byte back. */
        version_3[1] = 0xA3;
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);


    /* check storing client state after connection and storing window only */
#ifdef WOLFSSL_TIRTOS
    fdOpenSession(Task_self());
#endif

    InitTcpReady(&ready);

    /* set using dtls */
    XMEMSET(&server_args, 0, sizeof(func_args));
    XMEMSET(&server_cbf, 0, sizeof(callback_functions));
    server_cbf.method = wolfDTLSv1_2_server_method;
    server_cbf.doUdp = 1;
    server_args.callbacks = &server_cbf;
    server_args.argc = 3; /* set loop_count to 3 */


    server_args.signal = &ready;
    start_thread(test_server_nofail, &server_args, &serverThread);
    wait_tcp_ready(&server_args);

    /* create and connect with client */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectIntEQ(WOLFSSL_SUCCESS,
            wolfSSL_CTX_load_verify_locations(ctx, caCertFile, 0));
    ExpectIntEQ(WOLFSSL_SUCCESS,
          wolfSSL_CTX_use_certificate_file(ctx, cliCertFile, SSL_FILETYPE_PEM));
    ExpectIntEQ(WOLFSSL_SUCCESS,
            wolfSSL_CTX_use_PrivateKey_file(ctx, cliKeyFile, SSL_FILETYPE_PEM));
    tcp_connect(&sockfd, wolfSSLIP, server_args.signal->port, 1, 0, NULL);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_fd(ssl, sockfd), WOLFSSL_SUCCESS);

    /* store server information connected too */
    XMEMSET(&peerAddr, 0, sizeof(peerAddr));
#ifndef TEST_IPV6
    peerAddr.sin_family = AF_INET;
    ExpectIntEQ(XINET_PTON(AF_INET, wolfSSLIP, &peerAddr.sin_addr),1);
    peerAddr.sin_port = XHTONS(server_args.signal->port);
#else
    peerAddr.sin6_family = AF_INET6;
    ExpectIntEQ(
        XINET_PTON(AF_INET6, wolfSSLIP, &peerAddr.sin6_addr),1);
    peerAddr.sin6_port = XHTONS(server_args.signal->port);
#endif

    ExpectIntEQ(wolfSSL_dtls_set_peer(ssl, &peerAddr, sizeof(peerAddr)),
                    WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_connect(ssl), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_export(ssl, NULL, &sessionSz), 0);
    session = (byte*)XMALLOC(sessionSz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectIntGT(wolfSSL_dtls_export(ssl, session, &sessionSz), 0);
    ExpectIntEQ(wolfSSL_write(ssl, msg, msgSz), msgSz);
    ExpectIntGT(wolfSSL_read(ssl, reply, sizeof(reply)), 0);
    ExpectIntEQ(wolfSSL_dtls_export_state_only(ssl, NULL, &windowSz), 0);
    window = (byte*)XMALLOC(windowSz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectIntGT(wolfSSL_dtls_export_state_only(ssl, window, &windowSz), 0);
    wolfSSL_free(ssl);

    for (i = 1; EXPECT_SUCCESS() && i < server_args.argc; i++) {
        /* restore state */
        ExpectNotNull(ssl = wolfSSL_new(ctx));
        ExpectIntGT(wolfSSL_dtls_import(ssl, session, sessionSz), 0);
        ExpectIntGT(wolfSSL_dtls_import(ssl, window, windowSz), 0);
        ExpectIntEQ(wolfSSL_set_fd(ssl, sockfd), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_set_peer(ssl, &peerAddr, sizeof(peerAddr)),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_write(ssl, msg, msgSz), msgSz);
        ExpectIntGE(wolfSSL_read(ssl, reply, sizeof(reply)), 0);
        ExpectIntGT(wolfSSL_dtls_export_state_only(ssl, window, &windowSz), 0);
        wolfSSL_free(ssl);
    }
    XFREE(session, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(window, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_CTX_free(ctx);

    fprintf(stderr, "done and waiting for server\n");
    join_thread(serverThread);
    ExpectIntEQ(server_args.return_code, TEST_SUCCESS);

    FreeTcpReady(&ready);

#ifdef WOLFSSL_TIRTOS
    fdOpenSession(Task_self());
#endif
    }
#endif

    return EXPECT_RESULT();
}

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_SESSION_EXPORT) && \
    defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
/* Dummy peer functions to satisfy the exporter/importer */
static int test_wolfSSL_dtls_export_peers_get_peer(WOLFSSL* ssl, char* ip,
        int* ipSz, unsigned short* port, int* fam)
{
    (void)ssl;
    ip[0] = -1;
    *ipSz = 1;
    *port = 1;
    *fam = 2;
    return 1;
}

static int test_wolfSSL_dtls_export_peers_set_peer(WOLFSSL* ssl, char* ip,
        int ipSz, unsigned short port, int fam)
{
    (void)ssl;
    if (ip[0] != (char)-1 || ipSz != 1 || port != 1 || fam != 2)
        return 0;
    return 1;
}

static int test_wolfSSL_dtls_export_peers_on_handshake(WOLFSSL_CTX **ctx,
        WOLFSSL **ssl)
{
    EXPECT_DECLS;
    unsigned char* sessionBuf = NULL;
    unsigned int sessionSz = 0;
    void* ioWriteCtx = wolfSSL_GetIOWriteCtx(*ssl);
    void* ioReadCtx = wolfSSL_GetIOReadCtx(*ssl);

    wolfSSL_CTX_SetIOGetPeer(*ctx, test_wolfSSL_dtls_export_peers_get_peer);
    wolfSSL_CTX_SetIOSetPeer(*ctx, test_wolfSSL_dtls_export_peers_set_peer);
    ExpectIntGE(wolfSSL_dtls_export(*ssl, NULL, &sessionSz), 0);
    ExpectNotNull(sessionBuf =
        (unsigned char*)XMALLOC(sessionSz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntGE(wolfSSL_dtls_export(*ssl, sessionBuf, &sessionSz), 0);
    wolfSSL_free(*ssl);
    *ssl = NULL;
    ExpectNotNull(*ssl = wolfSSL_new(*ctx));
    ExpectIntGE(wolfSSL_dtls_import(*ssl, sessionBuf, sessionSz), 0);
    wolfSSL_SetIOWriteCtx(*ssl, ioWriteCtx);
    wolfSSL_SetIOReadCtx(*ssl, ioReadCtx);

    XFREE(sessionBuf, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_dtls_export_peers(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_SESSION_EXPORT) && \
    defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES)
    test_ssl_cbf client_cbf;
    test_ssl_cbf server_cbf;
    size_t i, j;
    struct test_params {
        method_provider client_meth;
        method_provider server_meth;
        const char* dtls_version;
    } params[] = {
#ifndef NO_OLD_TLS
        {wolfDTLSv1_client_method, wolfDTLSv1_server_method, "1.0"},
#endif
        {wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method, "1.2"},
#ifdef WOLFSSL_DTLS13
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, "1.3"},
#endif
    };

    for (i = 0; i < sizeof(params)/sizeof(*params); i++) {
        for (j = 0; j <= 3; j++) {
            XMEMSET(&client_cbf, 0, sizeof(client_cbf));
            XMEMSET(&server_cbf, 0, sizeof(server_cbf));

            printf("\n\tTesting DTLS %s connection;", params[i].dtls_version);

            client_cbf.method = params[i].client_meth;
            server_cbf.method = params[i].server_meth;

            if (j & 0x1) {
                client_cbf.on_handshake =
                        test_wolfSSL_dtls_export_peers_on_handshake;
                printf(" With client export;");
            }
            if (j & 0x2) {
                server_cbf.on_handshake =
                        test_wolfSSL_dtls_export_peers_on_handshake;
                printf(" With server export;");
            }

            printf("\n");

            ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbf,
                &server_cbf, NULL), TEST_SUCCESS);
            if (!EXPECT_SUCCESS())
                break;
        }
    }
#endif
    return EXPECT_RESULT();
}

/* Test that ImportKeyState correctly skips extra window words when importing
 * state from a peer compiled with a larger WOLFSSL_DTLS_WINDOW_WORDS. */
int test_wolfSSL_dtls_import_state_extra_window_words(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_SESSION_EXPORT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL*     ssl = NULL;
    unsigned int stateSz = 0;
    byte*        state = NULL;
    byte*        modified = NULL;
    unsigned int modifiedSz;
    word16       origKeyLen;
    word16       origTotalLen;
    /* Offset from start of key state data to the first wordCount field.
     * Layout: 4 sequence numbers (16 bytes) + DTLS-specific fields (42 bytes) +
     * encryptSz(4) + padSz(4) + encryptionOn(1) + decryptedCur(1) = 68 */
    const int keyStateWindowOffset = 68;
    /* Buffer header: 2 proto + 2 total_len + 2 key_len = 6 */
    const int headerSz = 6;
    int idx, modIdx;
    int extraPerWindow = 2 * (int)sizeof(word32); /* 8 bytes extra per window */
    int totalExtra = extraPerWindow * 2; /* 16 bytes extra total */

    /* Create DTLS context and SSL object */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_server_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Get required buffer size and export state-only */
    ExpectIntEQ(wolfSSL_dtls_export_state_only(ssl, NULL, &stateSz), 0);
    ExpectIntGT((int)stateSz, 0);
    state = (byte*)XMALLOC(stateSz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(state);
    ExpectIntGT(wolfSSL_dtls_export_state_only(ssl, state, &stateSz), 0);

    /* Build a modified buffer that simulates a peer with
     * WOLFSSL_DTLS_WINDOW_WORDS = WOLFSSL_DTLS_WINDOW_WORDS + 2.
     * Each window section gets 2 extra word32 values (8 bytes).
     * Two windows => 16 extra bytes total. */
    modifiedSz = stateSz + totalExtra;
    modified = (byte*)XMALLOC(modifiedSz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(modified);

    if (EXPECT_SUCCESS()) {
        int windowWords = WOLFSSL_DTLS_WINDOW_WORDS;
        int windowDataSz = windowWords * (int)sizeof(word32);

        XMEMSET(modified, 0, modifiedSz);

        /* Copy protocol/version bytes (first 2 bytes) */
        XMEMCPY(modified, state, 2);

        /* Read original total length and key state length */
        ato16(state + 2, &origTotalLen);
        ato16(state + 4, &origKeyLen);

        /* Write updated total length and key state length */
        c16toa((word16)(origTotalLen + totalExtra), modified + 2);
        c16toa((word16)(origKeyLen + totalExtra), modified + 4);

        /* Copy key state data up to first window section */
        idx = headerSz;
        modIdx = headerSz;
        XMEMCPY(modified + modIdx, state + idx, keyStateWindowOffset);
        idx += keyStateWindowOffset;
        modIdx += keyStateWindowOffset;

        /* First window: write increased wordCount */
        c16toa((word16)(windowWords + 2), modified + modIdx);
        idx += OPAQUE16_LEN;
        modIdx += OPAQUE16_LEN;

        /* Copy original window data */
        XMEMCPY(modified + modIdx, state + idx, windowDataSz);
        idx += windowDataSz;
        modIdx += windowDataSz;

        /* Insert 2 extra word32 padding values */
        XMEMSET(modified + modIdx, 0, extraPerWindow);
        modIdx += extraPerWindow;

        /* Second window (prevWindow): same transformation */
        c16toa((word16)(windowWords + 2), modified + modIdx);
        idx += OPAQUE16_LEN;
        modIdx += OPAQUE16_LEN;

        XMEMCPY(modified + modIdx, state + idx, windowDataSz);
        idx += windowDataSz;
        modIdx += windowDataSz;

        XMEMSET(modified + modIdx, 0, extraPerWindow);
        modIdx += extraPerWindow;

        /* Copy remainder of key state (after both windows) */
        XMEMCPY(modified + modIdx, state + idx, stateSz - idx);
    }

    /* Import the modified state - should succeed with the fix */
    wolfSSL_free(ssl);
    ssl = NULL;
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntGT(wolfSSL_dtls_import(ssl, modified, modifiedSz), 0);

    XFREE(state, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(modified, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/*----------------------------------------------------------------------------*/
/* DTLS either-side method and cookie generation                              */
/*----------------------------------------------------------------------------*/

int test_wolfSSL_DTLS_either_side(void)
{
    EXPECT_DECLS;
#if (defined(OPENSSL_EXTRA) || defined(WOLFSSL_EITHER_SIDE)) && \
    defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
    test_ssl_cbf client_cb;
    test_ssl_cbf server_cb;

    XMEMSET(&client_cb, 0, sizeof(client_cb));
    XMEMSET(&server_cb, 0, sizeof(server_cb));

    /* Use different CTX for client and server */
    client_cb.ctx = wolfSSL_CTX_new(wolfDTLS_method());
    ExpectNotNull(client_cb.ctx);
    server_cb.ctx = wolfSSL_CTX_new(wolfDTLS_method());
    ExpectNotNull(server_cb.ctx);
    /* we are responsible for free'ing WOLFSSL_CTX */
    server_cb.isSharedCtx = client_cb.isSharedCtx = 1;

    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cb,
        &server_cb, NULL), TEST_SUCCESS);

    wolfSSL_CTX_free(client_cb.ctx);
    wolfSSL_CTX_free(server_cb.ctx);
#endif
    return EXPECT_RESULT();
}

int test_generate_cookie(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(OPENSSL_EXTRA) && defined(USE_WOLFSSL_IO)
    SSL_CTX* ctx = NULL;
    SSL* ssl = NULL;
    byte    buf[FOURK_BUF] = {0};

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_method()));
    ExpectNotNull(ssl = SSL_new(ctx));

    /* Test unconnected */
    ExpectIntEQ(EmbedGenerateCookie(ssl, buf, FOURK_BUF, NULL), WC_NO_ERR_TRACE(GEN_COOKIE_E));

    wolfSSL_CTX_SetGenCookie(ctx, EmbedGenerateCookie);

    wolfSSL_SetCookieCtx(ssl, ctx);

    ExpectNotNull(wolfSSL_GetCookieCtx(ssl));

    ExpectNull(wolfSSL_GetCookieCtx(NULL));

    SSL_free(ssl);
    SSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/*----------------------------------------------------------------------------*/
/* DTLS handshake: MTU, plaintext, fragments, bad records, AEAD, stateless    */
/*----------------------------------------------------------------------------*/

int test_wolfSSL_dtls_set_mtu(void)
{
    EXPECT_DECLS;
#if (defined(WOLFSSL_DTLS_MTU) || defined(WOLFSSL_SCTP)) && \
    !defined(NO_WOLFSSL_SERVER) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL*     ssl = NULL;
    const char* testCertFile;
    const char* testKeyFile;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_server_method()));
#ifndef NO_RSA
        testCertFile = svrCertFile;
        testKeyFile = svrKeyFile;
#elif defined(HAVE_ECC)
        testCertFile = eccCertFile;
        testKeyFile = eccKeyFile;
#endif
    if  (testCertFile != NULL && testKeyFile != NULL) {
        ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx, testCertFile,
                                                    WOLFSSL_FILETYPE_PEM));
        ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx, testKeyFile,
                                                   WOLFSSL_FILETYPE_PEM));
    }
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfSSL_CTX_dtls_set_mtu(NULL, 1488), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_set_mtu(NULL, 1488), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_dtls_set_mtu(ctx, 20000), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl, 20000), WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_get_error(ssl, WC_NO_ERR_TRACE(WOLFSSL_FAILURE)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_dtls_set_mtu(ctx, 1488), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl, 1488), WOLFSSL_SUCCESS);

#ifdef OPENSSL_EXTRA
    ExpectIntEQ(SSL_set_mtu(ssl, 1488), WOLFSSL_SUCCESS);
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif

    return EXPECT_RESULT();
}

#if defined(HAVE_IO_TESTS_DEPENDENCIES) && !defined(SINGLE_THREADED) && \
    defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)

static WC_INLINE void generateDTLSMsg(byte* out, int outSz, word32 seq,
        enum HandShakeType hsType, word16 length)
{
    size_t idx = 0;
    byte* l;

    /* record layer */
    /* handshake type */
    out[idx++] = handshake;
    /* protocol version */
    out[idx++] = 0xfe;
    out[idx++] = 0xfd; /* DTLS 1.2 */
    /* epoch 0 */
    XMEMSET(out + idx, 0, 2);
    idx += 2;
    /* sequence number */
    XMEMSET(out + idx, 0, 6);
    c32toa(seq, out + idx + 2);
    idx += 6;
    /* length in BE */
    if (length)
        c16toa(length, out + idx);
    else
        c16toa(outSz - idx - 2, out + idx);
    idx += 2;

    /* handshake layer */
    /* handshake type */
    out[idx++] = (byte)hsType;
    /* length */
    l = out + idx;
    idx += 3;
    /* message seq */
    c16toa(0, out + idx);
    idx += 2;
    /* frag offset */
    c32to24(0, out + idx);
    idx += 3;
    /* frag length */
    c32to24((word32)outSz - (word32)idx - 3, l);
    c32to24((word32)outSz - (word32)idx - 3, out + idx);
    idx += 3;
    XMEMSET(out + idx, 0, outSz - idx);
}

static void test_wolfSSL_dtls_plaintext_server(WOLFSSL* ssl)
{
    byte msg[] = "This is a msg for the client";
    byte reply[40];
    AssertIntGT(wolfSSL_read(ssl, reply, sizeof(reply)),0);
    reply[sizeof(reply) - 1] = '\0';
    fprintf(stderr, "Client message: %s\n", reply);
    AssertIntEQ(wolfSSL_write(ssl, msg, sizeof(msg)), sizeof(msg));
}

static void test_wolfSSL_dtls_plaintext_client(WOLFSSL* ssl)
{
    byte ch[50];
    int fd = wolfSSL_get_wfd(ssl);
    byte msg[] = "This is a msg for the server";
    byte reply[40];

    AssertIntGE(fd, 0);
    generateDTLSMsg(ch, sizeof(ch), 20, client_hello, 0);
    /* Server should ignore this datagram */
    AssertIntEQ(send(fd, (MESSAGE_TYPE_CAST)ch, sizeof(ch), 0), sizeof(ch));
    generateDTLSMsg(ch, sizeof(ch), 20, client_hello, 10000);
    /* Server should ignore this datagram */
    AssertIntEQ(send(fd, (MESSAGE_TYPE_CAST)ch, sizeof(ch), 0), sizeof(ch));

    AssertIntEQ(wolfSSL_write(ssl, msg, sizeof(msg)), sizeof(msg));
    AssertIntGT(wolfSSL_read(ssl, reply, sizeof(reply)),0);
    reply[sizeof(reply) - 1] = '\0';
    fprintf(stderr, "Server response: %s\n", reply);
}

int test_wolfSSL_dtls_plaintext(void)
{
    callback_functions func_cb_client;
    callback_functions func_cb_server;
    size_t i;
    struct test_params {
        method_provider client_meth;
        method_provider server_meth;
        ssl_callback on_result_server;
        ssl_callback on_result_client;
    } params[] = {
        {wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
                test_wolfSSL_dtls_plaintext_server,
                test_wolfSSL_dtls_plaintext_client},
    };

    for (i = 0; i < sizeof(params)/sizeof(*params); i++) {
        XMEMSET(&func_cb_client, 0, sizeof(callback_functions));
        XMEMSET(&func_cb_server, 0, sizeof(callback_functions));

        func_cb_client.doUdp = func_cb_server.doUdp = 1;
        func_cb_server.method = params[i].server_meth;
        func_cb_client.method = params[i].client_meth;
        func_cb_client.on_result = params[i].on_result_client;
        func_cb_server.on_result = params[i].on_result_server;

        test_wolfSSL_client_server_nofail(&func_cb_client, &func_cb_server);

        if (!func_cb_client.return_code)
            return TEST_FAIL;
        if (!func_cb_server.return_code)
            return TEST_FAIL;
    }

    return TEST_RES_CHECK(1);
}
#else
int test_wolfSSL_dtls_plaintext(void)
{
    return TEST_SKIPPED;
}
#endif

#if defined(HAVE_IO_TESTS_DEPENDENCIES) && !defined(SINGLE_THREADED) && \
    defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12)

static void test_wolfSSL_dtls12_fragments_spammer(WOLFSSL* ssl)
{
    byte b[1100]; /* buffer for the messages to send */
    size_t idx = 0;
    size_t seq_offset = 0;
    size_t msg_offset = 0;
    int i;
    int fd = wolfSSL_get_wfd(ssl);
    int ret = wolfSSL_connect_cert(ssl); /* This gets us past the cookie */
    /* Use the client's own next record numbers and move its counter past them,
     * so the server's replay window does not pass the client's genuine ones. */
    word32 seq_number = ssl->keys.dtls_sequence_number_lo;
    word16 msg_number = 50; /* start high so server has to buffer this */
    AssertIntEQ(ret, 1);
    /* Now let's start spamming the peer with fragments it needs to store */
    XMEMSET(b, -1, sizeof(b));

    /* record layer */
    /* handshake type */
    b[idx++] = 22;
    /* protocol version */
    b[idx++] = 0xfe;
    b[idx++] = 0xfd; /* DTLS 1.2 */
    /* epoch 0 */
    XMEMSET(b + idx, 0, 2);
    idx += 2;
    /* sequence number */
    XMEMSET(b + idx, 0, 6);
    seq_offset = idx + 2; /* increment only the low 32 bits */
    idx += 6;
    /* static length in BE */
    c16toa(DTLS_HANDSHAKE_HEADER_SZ + 1000, b + idx);
    idx += 2;

    /* handshake layer */
    /* cert type */
    b[idx++] = 11;
    /* length */
    c32to24(2000, b + idx);
    idx += 3;
    /* message seq */
    c16toa(0, b + idx);
    msg_offset = idx;
    idx += 2;
    /* frag offset */
    c32to24(500, b + idx);
    idx += 3;
    /* frag length */
    c32to24(1000, b + idx);
    idx += 3;
    (void)idx; /* inhibit clang-analyzer-deadcode.DeadStores */

    /* More than the receive budget holds */
    for (i = 0; i < (int)(WOLFSSL_DTLS_RX_MAX_BYTES / 1000) + 10 && ret > 0;
            seq_number++, msg_number++, i++) {
        struct timespec delay;
        XMEMSET(&delay, 0, sizeof(delay));
        delay.tv_nsec = 10000000; /* wait 0.01 seconds */
        c32toa(seq_number, b + seq_offset);
        c16toa(msg_number, b + msg_offset);
        ret = (int)send(fd, (MESSAGE_TYPE_CAST)b,
            DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + 1000, 0);
        nanosleep(&delay, NULL);
    }
    ssl->keys.dtls_sequence_number_lo = seq_number;
}

#ifdef WOLFSSL_DTLS13
static void test_wolfSSL_dtls13_fragments_spammer(WOLFSSL* ssl)
{
    /* More than the receive budget holds */
    const word16 sendCountMax =
        (word16)(10 + WOLFSSL_DTLS_RX_MAX_BYTES / 1000 + 10);
    byte b[1100]; /* buffer for the messages to send */
    size_t idx = 0;
    size_t msg_offset = 0;
    int fd = wolfSSL_get_wfd(ssl);
    word16 msg_number = 10; /* start high so server has to buffer this */
    int ret = wolfSSL_connect_cert(ssl); /* This gets us past the cookie */
    AssertIntEQ(ret, 1);
    /* Now let's start spamming the peer with fragments it needs to store */
    XMEMSET(b, -1, sizeof(b));

    /* handshake type */
    b[idx++] = 11;
    /* length */
    c32to24(10000, b + idx);
    idx += 3;
    /* message_seq */
    msg_offset = idx;
    idx += 2;
    /* fragment_offset */
    c32to24(5000, b + idx);
    idx += 3;
    /* fragment_length */
    c32to24(1000, b + idx);
    idx += 3;
    /* fragment contents */
    idx += 1000;

    for (; ret > 0 && msg_number < sendCountMax; msg_number++) {
        byte sendBuf[1200];
        int sendSz = sizeof(sendBuf);
        struct timespec delay;
        XMEMSET(&delay, 0, sizeof(delay));
        delay.tv_nsec = 10000000; /* wait 0.01 seconds */
        c16toa(msg_number, b + msg_offset);
        ret = sendSz = BuildTls13Message(ssl, sendBuf, sendSz, b,
            (int)idx, handshake, 0, 0, 0);
        if (sendSz > 0)
            ret = (int)send(fd, (MESSAGE_TYPE_CAST)sendBuf, (size_t)sendSz, 0);
        nanosleep(&delay, NULL);
    }
}
#endif

int test_wolfSSL_dtls_fragments(void)
{
    EXPECT_DECLS;
    callback_functions func_cb_client;
    callback_functions func_cb_server;
    size_t i;
    struct test_params {
        method_provider client_meth;
        method_provider server_meth;
        ssl_callback spammer;
        int authenticated; /* the spam is in an encrypted epoch */
    } params[] = {
#if !defined(WOLFSSL_NO_TLS12)
        {wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
                test_wolfSSL_dtls12_fragments_spammer, 0},
#endif
#ifdef WOLFSSL_DTLS13
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method,
                test_wolfSSL_dtls13_fragments_spammer, 1},
#endif
    };

    for (i = 0; i < sizeof(params)/sizeof(*params); i++) {
        XMEMSET(&func_cb_client, 0, sizeof(callback_functions));
        XMEMSET(&func_cb_server, 0, sizeof(callback_functions));

        func_cb_client.doUdp = func_cb_server.doUdp = 1;
        func_cb_server.method = params[i].server_meth;
        func_cb_client.method = params[i].client_meth;
        func_cb_client.ssl_ready = params[i].spammer;

        test_wolfSSL_client_server_nofail(&func_cb_client, &func_cb_server);

        /* If the client failed, check that the error it encountered was from
         * the server aborting, resulting in a socket error, fatal error or
         * reading a close notify alert.
         *
         * Under slow execution (e.g. valgrind + noasm), the server may
         * still be processing fragments when the client completes its
         * handshake and write, so the client may succeed -- in that
         * case return_code is TEST_SUCCESS and these checks don't apply.
         */
        if (func_cb_client.return_code == TEST_FAIL) {
            if (func_cb_client.last_err != WC_NO_ERR_TRACE(SOCKET_ERROR_E) &&
                    func_cb_client.last_err != WOLFSSL_ERROR_ZERO_RETURN &&
                    func_cb_client.last_err != WC_NO_ERR_TRACE(FATAL_ERROR)) {
                ExpectIntEQ(func_cb_client.last_err, WC_NO_ERR_TRACE(SOCKET_ERROR_E));
            }
        }
        /* The flood exceeds the receive budget. Plaintext DTLS 1.2
         * fragments could come from anyone: the server evicts the least
         * recently used ones for the next and completes. The DTLS 1.3 ones
         * are authenticated, so the server fails with
         * DTLS_TOO_MANY_FRAGMENTS_E.
         *
         * Under slow execution (e.g. valgrind + noasm), the real handshake
         * from wolfSSL_negotiate() may complete before enough spam fragments
         * accumulate to trigger DTLS_TOO_MANY_FRAGMENTS_E. Accept both
         * outcomes there: server hit the budget, or completed normally.
         */
        if (!params[i].authenticated) {
            ExpectIntEQ(func_cb_server.return_code, TEST_SUCCESS);
        }
        else if (func_cb_server.return_code == TEST_FAIL) {
            ExpectIntEQ(func_cb_server.last_err,
                WC_NO_ERR_TRACE(DTLS_TOO_MANY_FRAGMENTS_E));
        }

        if (EXPECT_FAIL())
            break;
    }

    return EXPECT_RESULT();
}

static void test_wolfSSL_dtls_send_alert(WOLFSSL* ssl)
{
    int fd, ret;
    byte alert_msg[] = {
        0x15, /* alert type */
        0xfe, 0xfd, /* version */
        0x00, 0x00, /* epoch */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x01, /* seq number */
        0x00, 0x02, /* length */
        0x02, /* level: fatal */
        0x46 /* protocol version */
    };

    fd = wolfSSL_get_wfd(ssl);
    AssertIntGE(fd, 0);
    ret = (int)send(fd, (MESSAGE_TYPE_CAST)alert_msg, sizeof(alert_msg), 0);
    AssertIntGT(ret, 0);
}

static int _test_wolfSSL_ignore_alert_before_cookie(byte version12)
{
    callback_functions client_cbs, server_cbs;

    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.doUdp = server_cbs.doUdp = 1;
    if (version12) {
#if !defined(WOLFSSL_NO_TLS12)
        client_cbs.method = wolfDTLSv1_2_client_method;
        server_cbs.method = wolfDTLSv1_2_server_method;
#else
        return TEST_SKIPPED;
#endif
    }
    else
    {
#ifdef WOLFSSL_DTLS13
        client_cbs.method = wolfDTLSv1_3_client_method;
        server_cbs.method = wolfDTLSv1_3_server_method;
#else
        return TEST_SKIPPED;
#endif /* WOLFSSL_DTLS13 */
    }

    client_cbs.ssl_ready = test_wolfSSL_dtls_send_alert;
    test_wolfSSL_client_server_nofail(&client_cbs, &server_cbs);

    if (!client_cbs.return_code)
        return TEST_FAIL;
    if (!server_cbs.return_code)
        return TEST_FAIL;

    return TEST_SUCCESS;
}

int test_wolfSSL_ignore_alert_before_cookie(void)
{
    int ret;
    ret =_test_wolfSSL_ignore_alert_before_cookie(0);
    if (ret != 0)
        return ret;
    ret =_test_wolfSSL_ignore_alert_before_cookie(1);
    if (ret != 0)
        return ret;
    return 0;
}

static void test_wolfSSL_send_bad_record(WOLFSSL* ssl)
{
    int ret;
    int fd;

    byte bad_msg[] = {
        0x17, /* app data  */
        0xaa, 0xfd, /* bad version */
        0x00, 0x01, /* epoch 1 */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x55, /* not seen seq number */
        0x00, 0x26, /* length: 38 bytes */
        0xae, 0x30, 0x31, 0xb1, 0xf1, 0xb9, 0x6f, 0xda, 0x17, 0x19, 0xd9, 0x57,
        0xa9, 0x9d, 0x5c, 0x51, 0x9b, 0x53, 0x63, 0xa5, 0x24, 0x70, 0xa1,
        0xae, 0xdf, 0x1c, 0xb9, 0xfc, 0xe3, 0xd7, 0x77, 0x6d, 0xb6, 0x89, 0x0f,
        0x03, 0x18, 0x72
    };

    fd = wolfSSL_get_wfd(ssl);
    AssertIntGE(fd, 0);
    ret = (int)send(fd, (MESSAGE_TYPE_CAST)bad_msg, sizeof(bad_msg), 0);
    AssertIntEQ(ret, sizeof(bad_msg));
    ret = wolfSSL_write(ssl, "badrecordtest", sizeof("badrecordtest"));
    AssertIntEQ(ret, sizeof("badrecordtest"));
}

static void test_wolfSSL_read_string(WOLFSSL* ssl)
{
    byte buf[100];
    int ret;

    ret = wolfSSL_read(ssl, buf, sizeof(buf));
    AssertIntGT(ret, 0);
    AssertIntEQ(strcmp((char*)buf, "badrecordtest"), 0);
}

static int _test_wolfSSL_dtls_bad_record(
    method_provider client_method, method_provider server_method)
{
    callback_functions client_cbs, server_cbs;

    XMEMSET(&client_cbs, 0, sizeof(client_cbs));
    XMEMSET(&server_cbs, 0, sizeof(server_cbs));
    client_cbs.doUdp = server_cbs.doUdp = 1;
    client_cbs.method = client_method;
    server_cbs.method = server_method;

    client_cbs.on_result = test_wolfSSL_send_bad_record;
    server_cbs.on_result = test_wolfSSL_read_string;

    test_wolfSSL_client_server_nofail(&client_cbs, &server_cbs);

    if (!client_cbs.return_code)
        return TEST_FAIL;
    if (!server_cbs.return_code)
        return TEST_FAIL;

    return TEST_SUCCESS;
}

int test_wolfSSL_dtls_bad_record(void)
{
    int ret = TEST_SUCCESS;
#if !defined(WOLFSSL_NO_TLS12)
    ret = _test_wolfSSL_dtls_bad_record(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method);
#endif
#ifdef WOLFSSL_DTLS13
    if (ret == TEST_SUCCESS) {
        ret = _test_wolfSSL_dtls_bad_record(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method);
    }
#endif /* WOLFSSL_DTLS13 */
    return ret;

}

#else
int test_wolfSSL_dtls_fragments(void)
{
    return TEST_SKIPPED;
}
int test_wolfSSL_ignore_alert_before_cookie(void)
{
    return TEST_SKIPPED;
}
int test_wolfSSL_dtls_bad_record(void)
{
    return TEST_SKIPPED;
}
#endif

#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_TLS13_IGNORE_AEAD_LIMITS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(HAVE_IO_TESTS_DEPENDENCIES)
static volatile int test_AEAD_seq_num = 0;
#ifdef WOLFSSL_NO_ATOMICS
static volatile int test_AEAD_done = 0;
#else
wolfSSL_Atomic_Int test_AEAD_done = WOLFSSL_ATOMIC_INITIALIZER(0);
#endif
#ifdef WOLFSSL_MUTEX_INITIALIZER
static wolfSSL_Mutex test_AEAD_mutex = WOLFSSL_MUTEX_INITIALIZER(test_AEAD_mutex);
#endif

static int test_AEAD_fail_decryption = 0;
static int test_AEAD_cbiorecv(WOLFSSL *ssl, char *buf, int sz, void *ctx)
{
    int fd = wolfSSL_get_fd(ssl);
    int ret = -1;
    if (fd >= 0 && (ret = (int)recv(fd, buf, sz, 0)) > 0) {
        if (test_AEAD_fail_decryption) {
            /* Modify the packet to trigger a decryption failure */
            buf[ret/2] ^= 0xFF;
            if (test_AEAD_fail_decryption == 1)
                test_AEAD_fail_decryption = 0;
        }
    }
    (void)ctx;
    return ret;
}

static void test_AEAD_get_limits(WOLFSSL* ssl, w64wrapper* hardLimit,
        w64wrapper* keyUpdateLimit, w64wrapper* sendLimit)
{
    if (sendLimit)
        w64Zero(sendLimit);
    switch (ssl->specs.bulk_cipher_algorithm) {
        case wolfssl_aes_gcm:
            if (sendLimit)
                *sendLimit = AEAD_AES_LIMIT;
            FALL_THROUGH;
        case wolfssl_chacha:
            if (hardLimit)
                *hardLimit = DTLS_AEAD_AES_GCM_CHACHA_FAIL_LIMIT;
            if (keyUpdateLimit)
                *keyUpdateLimit = DTLS_AEAD_AES_GCM_CHACHA_FAIL_KU_LIMIT;
            break;
        case wolfssl_aes_ccm:
            if (sendLimit)
                *sendLimit = DTLS_AEAD_AES_CCM_LIMIT;
            if (ssl->specs.aead_mac_size == AES_CCM_8_AUTH_SZ) {
                if (hardLimit)
                    *hardLimit = DTLS_AEAD_AES_CCM_8_FAIL_LIMIT;
                if (keyUpdateLimit)
                    *keyUpdateLimit = DTLS_AEAD_AES_CCM_8_FAIL_KU_LIMIT;
            }
            else {
                if (hardLimit)
                    *hardLimit = DTLS_AEAD_AES_CCM_FAIL_LIMIT;
                if (keyUpdateLimit)
                    *keyUpdateLimit = DTLS_AEAD_AES_CCM_FAIL_KU_LIMIT;
            }
            break;
        default:
            fprintf(stderr, "Unrecognized bulk cipher");
            AssertFalse(1);
            break;
    }
}

/* A DTLS 1.3 key update is scheduled while reading but is only transmitted
 * from the write path. With WOLFSSL_RW_THREADED the read path does no
 * scheduled work at all, because the reader must not transmit while a writer
 * thread may be doing so, so an application that reads without writing has to
 * pump the deferred work itself. Do what such an application would do. */
static void test_AEAD_drain_scheduled_work(WOLFSSL* ssl)
{
    /* Match where wolfSSL_dtls13_do_scheduled_work() is declared, in
     * wolfssl/ssl.h, or a WOLFSSL_LEANPSK build has no declaration for it. */
#if defined(WOLFSSL_RW_THREADED) && !defined(WOLFSSL_LEANPSK)
    AssertIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl), WOLFSSL_SUCCESS);
#else
    (void)ssl;
#endif
}

static void test_AEAD_limit_client(WOLFSSL* ssl)
{
    int ret;
    int i;
    int didReKey = 0;
    char msgBuf[20];
    w64wrapper hardLimit;
    w64wrapper keyUpdateLimit;
    w64wrapper counter;
    w64wrapper sendLimit;

    test_AEAD_get_limits(ssl, &hardLimit, &keyUpdateLimit, &sendLimit);

    w64Zero(&counter);
    AssertTrue(w64Equal(Dtls13GetEpoch(ssl, ssl->dtls13Epoch)->dropCount, counter));

    wolfSSL_SSLSetIORecv(ssl, test_AEAD_cbiorecv);

    for (i = 0; i < 10; i++) {
        /* Test some failed decryptions */
        test_AEAD_fail_decryption = 1;
        w64Increment(&counter);
        ret = wolfSSL_read(ssl, msgBuf, sizeof(msgBuf));
        /* Should succeed since decryption failures are dropped */
        AssertIntGT(ret, 0);
        AssertTrue(w64Equal(Dtls13GetEpoch(ssl, ssl->dtls13PeerEpoch)->dropCount, counter));
    }

    test_AEAD_fail_decryption = 1;
    Dtls13GetEpoch(ssl, ssl->dtls13PeerEpoch)->dropCount = keyUpdateLimit;
    w64Increment(&Dtls13GetEpoch(ssl, ssl->dtls13PeerEpoch)->dropCount);
    /* 100 read calls should be enough to complete the key update */
    w64Zero(&counter);
    for (i = 0; i < 100; i++) {
        /* Key update should be sent and negotiated */
        ret = wolfSSL_read(ssl, msgBuf, sizeof(msgBuf));
        AssertIntGT(ret, 0);
        test_AEAD_drain_scheduled_work(ssl);
        /* Epoch after one key update is 4 */
        if (w64Equal(ssl->dtls13PeerEpoch, w64From32(0, 4)) &&
                w64Equal(Dtls13GetEpoch(ssl, ssl->dtls13PeerEpoch)->dropCount, counter)) {
            didReKey = 1;
            break;
        }
    }
    AssertTrue(didReKey);

    /* Everything below needs the ACK of that first key update to be
     * processed, which rotates our own sending keys and so creates an epoch.
     * The epoch table has no locking, and with WOLFSSL_RW_THREADED the read
     * thread mutates it too, so that processing deliberately stays off the
     * write path and a second key update cannot complete in such a build.
     * Don't assert behaviour that is knowingly not provided. The hard limit
     * check below is inside this too, and deliberately: without that ACK the
     * decrypting epoch stops matching the one the drop counter is placed on,
     * so the read never reaches the limit and loops until the test times out.
     */
#ifndef WOLFSSL_RW_THREADED
    if (!w64IsZero(sendLimit)) {
        /* Test the sending limit for AEAD ciphers */
#ifdef WOLFSSL_MUTEX_INITIALIZER
        (void)wc_LockMutex(&test_AEAD_mutex);
#endif
        Dtls13GetEpoch(ssl, ssl->dtls13Epoch)->nextSeqNumber = sendLimit;
        test_AEAD_seq_num = 1;
        XMEMSET(msgBuf, 0, sizeof(msgBuf));
        ret = wolfSSL_write(ssl, msgBuf, sizeof(msgBuf));
        AssertIntGT(ret, 0);
        didReKey = 0;
        w64Zero(&counter);
#ifdef WOLFSSL_MUTEX_INITIALIZER
        wc_UnLockMutex(&test_AEAD_mutex);
#endif
        /* 100 read calls should be enough to complete the key update */
        for (i = 0; i < 100; i++) {
            /* Key update should be sent and negotiated */
            ret = wolfSSL_read(ssl, msgBuf, sizeof(msgBuf));
            AssertIntGT(ret, 0);
            /* Epoch after another key update is 5 */
            if (w64Equal(ssl->dtls13Epoch, w64From32(0, 5)) &&
                    w64Equal(Dtls13GetEpoch(ssl, ssl->dtls13Epoch)->dropCount, counter)) {
                didReKey = 1;
                break;
            }
        }
        AssertTrue(didReKey);
    }

    test_AEAD_fail_decryption = 2;
    Dtls13GetEpoch(ssl, ssl->dtls13PeerEpoch)->dropCount = hardLimit;
    w64Decrement(&Dtls13GetEpoch(ssl, ssl->dtls13PeerEpoch)->dropCount);
    /* Connection should fail with a DECRYPT_ERROR */
    ret = wolfSSL_read(ssl, msgBuf, sizeof(msgBuf));
    AssertIntEQ(ret, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    AssertIntEQ(wolfSSL_get_error(ssl, ret), WC_NO_ERR_TRACE(DECRYPT_ERROR));
#else
    (void)sendLimit;
    (void)hardLimit;
#endif

    /* Always signal completion, including on the paths skipped above, so the
     * peer thread does not spin waiting for a flag that never gets set. */
#ifdef WOLFSSL_ATOMIC_INITIALIZER
    WOLFSSL_ATOMIC_STORE(test_AEAD_done, 1);
#else
    test_AEAD_done = 1;
#endif
}

int counter = 0;
static void test_AEAD_limit_server(WOLFSSL* ssl)
{
    char msgBuf[] = "Sending data";
    int ret = WOLFSSL_SUCCESS;
    w64wrapper sendLimit;
    SOCKET_T fd = wolfSSL_get_fd(ssl);
    struct timespec delay;
    XMEMSET(&delay, 0, sizeof(delay));
    delay.tv_nsec = 100000000; /* wait 0.1 seconds */
    tcp_set_nonblocking(&fd); /* So that read doesn't block */
    wolfSSL_dtls_set_using_nonblock(ssl, 1);
    test_AEAD_get_limits(ssl, NULL, NULL, &sendLimit);
    while (!
    #ifdef WOLFSSL_ATOMIC_INITIALIZER
           WOLFSSL_ATOMIC_LOAD(test_AEAD_done)
    #else
           test_AEAD_done
    #endif
           && ret > 0)
    {
        counter++;
#ifdef WOLFSSL_MUTEX_INITIALIZER
        (void)wc_LockMutex(&test_AEAD_mutex);
#endif
        if (test_AEAD_seq_num) {
            /* We need to update the seq number so that we can understand the
             * peer. Otherwise we will incorrectly interpret the seq number. */
            Dtls13Epoch* e = Dtls13GetEpoch(ssl, ssl->dtls13PeerEpoch);
            AssertNotNull(e);
            e->nextPeerSeqNumber = sendLimit;
            test_AEAD_seq_num = 0;
        }
#ifdef WOLFSSL_MUTEX_INITIALIZER
        wc_UnLockMutex(&test_AEAD_mutex);
#endif
        (void)wolfSSL_read(ssl, msgBuf, sizeof(msgBuf));
        ret = wolfSSL_write(ssl, msgBuf, sizeof(msgBuf));
        nanosleep(&delay, NULL);
    }
}

int test_wolfSSL_dtls_AEAD_limit(void)
{
    callback_functions func_cb_client;
    callback_functions func_cb_server;
    XMEMSET(&func_cb_client, 0, sizeof(callback_functions));
    XMEMSET(&func_cb_server, 0, sizeof(callback_functions));

    func_cb_client.doUdp = func_cb_server.doUdp = 1;
    func_cb_server.method = wolfDTLSv1_3_server_method;
    func_cb_client.method = wolfDTLSv1_3_client_method;
    func_cb_server.on_result = test_AEAD_limit_server;
    func_cb_client.on_result = test_AEAD_limit_client;

    test_wolfSSL_client_server_nofail(&func_cb_client, &func_cb_server);

    if (!func_cb_client.return_code)
        return TEST_FAIL;
    if (!func_cb_server.return_code)
        return TEST_FAIL;

    return TEST_SUCCESS;
}
#else
int test_wolfSSL_dtls_AEAD_limit(void)
{
    return TEST_SKIPPED;
}
#endif

#if defined(WOLFSSL_DTLS) && \
    defined(HAVE_IO_TESTS_DEPENDENCIES) && !defined(SINGLE_THREADED) && \
    !defined(DEBUG_VECTOR_REGISTER_ACCESS_FUZZING)
static void test_wolfSSL_dtls_send_ch(WOLFSSL* ssl)
{
    int fd, ret;
    byte ch_msg[] = {
        0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0xfa, 0x01, 0x00, 0x01, 0xee, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0xee, 0xfe, 0xfd, 0xc0, 0xca, 0xb5, 0x6f, 0x3d, 0x23, 0xcc, 0x53, 0x9a,
        0x67, 0x17, 0x70, 0xd3, 0xfb, 0x23, 0x16, 0x9e, 0x4e, 0xd6, 0x7e, 0x29,
        0xab, 0xfa, 0x4c, 0xa5, 0x84, 0x95, 0xc3, 0xdb, 0x21, 0x9a, 0x52, 0x00,
        0x00, 0x00, 0x36, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2c, 0xc0,
        0x2b, 0xc0, 0x30, 0xc0, 0x2f, 0x00, 0x9f, 0x00, 0x9e, 0xcc, 0xa9, 0xcc,
        0xa8, 0xcc, 0xaa, 0xc0, 0x27, 0xc0, 0x23, 0xc0, 0x28, 0xc0, 0x24, 0xc0,
        0x0a, 0xc0, 0x09, 0xc0, 0x14, 0xc0, 0x13, 0x00, 0x6b, 0x00, 0x67, 0x00,
        0x39, 0x00, 0x33, 0xcc, 0x14, 0xcc, 0x13, 0xcc, 0x15, 0x01, 0x00, 0x01,
        0x8e, 0x00, 0x2b, 0x00, 0x03, 0x02, 0xfe, 0xfc, 0x00, 0x0d, 0x00, 0x20,
        0x00, 0x1e, 0x06, 0x03, 0x05, 0x03, 0x04, 0x03, 0x02, 0x03, 0x08, 0x06,
        0x08, 0x0b, 0x08, 0x05, 0x08, 0x0a, 0x08, 0x04, 0x08, 0x09, 0x06, 0x01,
        0x05, 0x01, 0x04, 0x01, 0x03, 0x01, 0x02, 0x01, 0x00, 0x0a, 0x00, 0x0c,
        0x00, 0x0a, 0x00, 0x19, 0x00, 0x18, 0x00, 0x17, 0x00, 0x15, 0x01, 0x00,
        0x00, 0x16, 0x00, 0x00, 0x00, 0x33, 0x01, 0x4b, 0x01, 0x49, 0x00, 0x17,
        0x00, 0x41, 0x04, 0x96, 0xcb, 0x2e, 0x4e, 0xd9, 0x88, 0x71, 0xc7, 0xf3,
        0x1a, 0x16, 0xdd, 0x7a, 0x7c, 0xf7, 0x67, 0x8a, 0x5d, 0x9a, 0x55, 0xa6,
        0x4a, 0x90, 0xd9, 0xfb, 0xc7, 0xfb, 0xbe, 0x09, 0xa9, 0x8a, 0xb5, 0x7a,
        0xd1, 0xde, 0x83, 0x74, 0x27, 0x31, 0x1c, 0xaa, 0xae, 0xef, 0x58, 0x43,
        0x13, 0x7d, 0x15, 0x4d, 0x7f, 0x68, 0xf6, 0x8a, 0x38, 0xef, 0x0e, 0xb3,
        0xcf, 0xb8, 0x4a, 0xa9, 0xb4, 0xd7, 0xcb, 0x01, 0x00, 0x01, 0x00, 0x1d,
        0x0a, 0x22, 0x8a, 0xd1, 0x78, 0x85, 0x1e, 0x5a, 0xe1, 0x1d, 0x1e, 0xb7,
        0x2d, 0xbc, 0x5f, 0x52, 0xbc, 0x97, 0x5d, 0x8b, 0x6a, 0x8b, 0x9d, 0x1e,
        0xb1, 0xfc, 0x8a, 0xb2, 0x56, 0xcd, 0xed, 0x4b, 0xfb, 0x66, 0x3f, 0x59,
        0x3f, 0x15, 0x5d, 0x09, 0x9e, 0x2f, 0x60, 0x5b, 0x31, 0x81, 0x27, 0xf0,
        0x1c, 0xda, 0xcd, 0x48, 0x66, 0xc6, 0xbb, 0x25, 0xf0, 0x5f, 0xda, 0x4c,
        0xcf, 0x1d, 0x88, 0xc8, 0xda, 0x1b, 0x53, 0xea, 0xbd, 0xce, 0x6d, 0xf6,
        0x4a, 0x76, 0xdb, 0x75, 0x99, 0xaf, 0xcf, 0x76, 0x4a, 0xfb, 0xe3, 0xef,
        0xb2, 0xcb, 0xae, 0x4a, 0xc0, 0xe8, 0x63, 0x1f, 0xd6, 0xe8, 0xe6, 0x45,
        0xf9, 0xea, 0x0d, 0x06, 0x19, 0xfc, 0xb1, 0xfd, 0x5d, 0x92, 0x89, 0x7b,
        0xc7, 0x9f, 0x1a, 0xb3, 0x2b, 0xc7, 0xad, 0x0e, 0xfb, 0x13, 0x41, 0x83,
        0x84, 0x58, 0x3a, 0x25, 0xb9, 0x49, 0x35, 0x1c, 0x23, 0xcb, 0xd6, 0xe7,
        0xc2, 0x8c, 0x4b, 0x2a, 0x73, 0xa1, 0xdf, 0x4f, 0x73, 0x9b, 0xb3, 0xd2,
        0xb2, 0x95, 0x00, 0x3c, 0x26, 0x09, 0x89, 0x71, 0x05, 0x39, 0xc8, 0x98,
        0x8f, 0xed, 0x32, 0x15, 0x78, 0xcd, 0xd3, 0x7e, 0xfb, 0x5a, 0x78, 0x2a,
        0xdc, 0xca, 0x20, 0x09, 0xb5, 0x14, 0xf9, 0xd4, 0x58, 0xf6, 0x69, 0xf8,
        0x65, 0x9f, 0xb7, 0xe4, 0x93, 0xf1, 0xa3, 0x84, 0x7e, 0x1b, 0x23, 0x5d,
        0xea, 0x59, 0x3e, 0x4d, 0xca, 0xfd, 0xa5, 0x55, 0xdd, 0x99, 0xb5, 0x02,
        0xf8, 0x0d, 0xe5, 0xf4, 0x06, 0xb0, 0x43, 0x9e, 0x2e, 0xbf, 0x05, 0x33,
        0x65, 0x7b, 0x13, 0x8c, 0xf9, 0x16, 0x4d, 0xc5, 0x15, 0x0b, 0x40, 0x2f,
        0x66, 0x94, 0xf2, 0x43, 0x95, 0xe7, 0xa9, 0xb6, 0x39, 0x99, 0x73, 0xb3,
        0xb0, 0x06, 0xfe, 0x52, 0x9e, 0x57, 0xba, 0x75, 0xfd, 0x76, 0x7b, 0x20,
        0x31, 0x68, 0x4c
    };

    fd = wolfSSL_get_wfd(ssl);
    AssertIntGE(fd, 0);
    ret = (int)send(fd, (MESSAGE_TYPE_CAST)ch_msg, sizeof(ch_msg), 0);
    AssertIntGT(ret, 0);
    /* consume the HRR otherwise handshake will fail */
    ret = (int)recv(fd, (MESSAGE_TYPE_CAST)ch_msg, sizeof(ch_msg), 0);
    AssertIntGT(ret, 0);
}

#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
static void test_wolfSSL_dtls_send_ch_with_invalid_cookie(WOLFSSL* ssl)
{
    int fd, ret;
    byte ch_msh_invalid_cookie[] = {
      0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02,
      0x4e, 0x01, 0x00, 0x02, 0x42, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x02,
      0x42, 0xfe, 0xfd, 0x69, 0xca, 0x77, 0x60, 0x6f, 0xfc, 0xd1, 0x5b, 0x60,
      0x5d, 0xf1, 0xa6, 0x5c, 0x44, 0x71, 0xae, 0xca, 0x62, 0x19, 0x0c, 0xb6,
      0xf7, 0x2c, 0xa6, 0xd5, 0xd2, 0x99, 0x9d, 0x18, 0xae, 0xac, 0x11, 0x00,
      0x00, 0x00, 0x36, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2c, 0xc0,
      0x2b, 0xc0, 0x30, 0xc0, 0x2f, 0x00, 0x9f, 0x00, 0x9e, 0xcc, 0xa9, 0xcc,
      0xa8, 0xcc, 0xaa, 0xc0, 0x27, 0xc0, 0x23, 0xc0, 0x28, 0xc0, 0x24, 0xc0,
      0x0a, 0xc0, 0x09, 0xc0, 0x14, 0xc0, 0x13, 0x00, 0x6b, 0x00, 0x67, 0x00,
      0x39, 0x00, 0x33, 0xcc, 0x14, 0xcc, 0x13, 0xcc, 0x15, 0x01, 0x00, 0x01,
      0xe2, 0x00, 0x2b, 0x00, 0x03, 0x02, 0xfe, 0xfc, 0x00, 0x0d, 0x00, 0x20,
      0x00, 0x1e, 0x06, 0x03, 0x05, 0x03, 0x04, 0x03, 0x02, 0x03, 0x08, 0x06,
      0x08, 0x0b, 0x08, 0x05, 0x08, 0x0a, 0x08, 0x04, 0x08, 0x09, 0x06, 0x01,
      0x05, 0x01, 0x04, 0x01, 0x03, 0x01, 0x02, 0x01, 0x00, 0x2c, 0x00, 0x45,
      0x00, 0x43, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x2d, 0x00,
      0x03, 0x02, 0x00, 0x01, 0x00, 0x0a, 0x00, 0x0c, 0x00, 0x0a, 0x00, 0x19,
      0x00, 0x18, 0x00, 0x17, 0x00, 0x15, 0x01, 0x00, 0x00, 0x16, 0x00, 0x00,
      0x00, 0x33, 0x01, 0x4b, 0x01, 0x49, 0x00, 0x17, 0x00, 0x41, 0x04, 0x7c,
      0x5a, 0xc2, 0x5a, 0xfd, 0xcd, 0x2b, 0x08, 0xb2, 0xeb, 0x8e, 0xc0, 0x02,
      0x03, 0x9d, 0xb1, 0xc1, 0x0d, 0x7b, 0x7f, 0x46, 0x43, 0xdf, 0xf3, 0xee,
      0x2b, 0x78, 0x0e, 0x29, 0x8c, 0x42, 0x11, 0x2c, 0xde, 0xd7, 0x41, 0x0f,
      0x28, 0x94, 0x80, 0x41, 0x70, 0xc4, 0x17, 0xfd, 0x6d, 0xfa, 0xee, 0x9a,
      0xf2, 0xc4, 0x15, 0x4c, 0x5f, 0x54, 0xb6, 0x78, 0x6e, 0xf9, 0x63, 0x27,
      0x33, 0xb8, 0x7b, 0x01, 0x00, 0x01, 0x00, 0xd4, 0x46, 0x62, 0x9c, 0xbf,
      0x8f, 0x1b, 0x65, 0x9b, 0xf0, 0x29, 0x64, 0xd8, 0x50, 0x0e, 0x74, 0xf1,
      0x58, 0x10, 0xc9, 0xd9, 0x82, 0x5b, 0xd9, 0xbe, 0x14, 0xdf, 0xde, 0x86,
      0xb4, 0x2e, 0x15, 0xee, 0x4f, 0xf6, 0x74, 0x9e, 0x59, 0x11, 0x36, 0x2d,
      0xb9, 0x67, 0xaa, 0x5a, 0x09, 0x9b, 0x45, 0xf1, 0x01, 0x4c, 0x4e, 0xf6,
      0xda, 0x6a, 0xae, 0xa7, 0x73, 0x7b, 0x2e, 0xb6, 0x24, 0x89, 0x99, 0xb7,
      0x52, 0x16, 0x62, 0x0a, 0xab, 0x58, 0xf8, 0x3f, 0x10, 0x5b, 0x83, 0xfd,
      0x7b, 0x81, 0x77, 0x81, 0x8d, 0xef, 0x24, 0x56, 0x6d, 0xba, 0x49, 0xd4,
      0x8b, 0xb5, 0xa0, 0xb1, 0xc9, 0x8c, 0x32, 0x95, 0x1c, 0x5e, 0x0a, 0x4b,
      0xf6, 0x00, 0x50, 0x0a, 0x87, 0x99, 0x59, 0xcf, 0x6f, 0x9d, 0x02, 0xd0,
      0x1b, 0xa1, 0x96, 0x45, 0x28, 0x76, 0x40, 0x33, 0x28, 0xc9, 0xa1, 0xfd,
      0x46, 0xab, 0x2c, 0x9e, 0x5e, 0xc6, 0x74, 0x19, 0x9a, 0xf5, 0x9b, 0x51,
      0x11, 0x4f, 0xc8, 0xb9, 0x99, 0x6b, 0x4e, 0x3e, 0x31, 0x64, 0xb4, 0x92,
      0xf4, 0x0d, 0x41, 0x4b, 0x2c, 0x65, 0x23, 0xf7, 0x47, 0xe3, 0xa5, 0x2e,
      0xe4, 0x9c, 0x2b, 0xc9, 0x41, 0x22, 0x83, 0x8a, 0x23, 0xef, 0x29, 0x7e,
      0x4f, 0x3f, 0xa3, 0xbf, 0x73, 0x2b, 0xd7, 0xcc, 0xc8, 0xc6, 0xe9, 0xbc,
      0x01, 0xb7, 0x32, 0x63, 0xd4, 0x7e, 0x7f, 0x9a, 0xaf, 0x5f, 0x05, 0x31,
      0x53, 0xd6, 0x1f, 0xa2, 0xd0, 0xdf, 0x67, 0x56, 0xf1, 0x9c, 0x4a, 0x9d,
      0x83, 0xb4, 0xef, 0xb3, 0xf2, 0xcc, 0xf1, 0x91, 0x6c, 0x47, 0xc3, 0x8b,
      0xd0, 0x92, 0x79, 0x3d, 0xa0, 0xc0, 0x3a, 0x57, 0x26, 0x6d, 0x0a, 0xad,
      0x5f, 0xad, 0xb4, 0x74, 0x48, 0x4a, 0x51, 0xe1, 0xb5, 0x82, 0x0a, 0x4c,
      0x4f, 0x9d, 0xaf, 0xee, 0x5a, 0xa2, 0x4d, 0x4d, 0x5f, 0xe0, 0x17, 0x00,
      0x23, 0x00, 0x00
    };
    byte alert_reply[50];
    byte expected_alert_reply[] = {
        0x15, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x02, 0x02, 0x2f
    };

    fd = wolfSSL_get_wfd(ssl);
    if (fd >= 0) {
        ret = (int)send(fd, (MESSAGE_TYPE_CAST)ch_msh_invalid_cookie,
                sizeof(ch_msh_invalid_cookie), 0);
        AssertIntGT(ret, 0);
        /* should reply with an illegal_parameter reply */
        ret = (int)recv(fd, (MESSAGE_TYPE_CAST)alert_reply, sizeof(alert_reply), 0);
        AssertIntEQ(ret, sizeof(expected_alert_reply));
        AssertIntEQ(XMEMCMP(alert_reply, expected_alert_reply,
                sizeof(expected_alert_reply)), 0);
    }
}
#endif

static word32 test_wolfSSL_dtls_stateless_HashWOLFSSL(const WOLFSSL* ssl)
{
#ifndef NO_MD5
    enum wc_HashType hashType = WC_HASH_TYPE_MD5;
#elif !defined(NO_SHA)
    enum wc_HashType hashType = WC_HASH_TYPE_SHA;
#elif !defined(NO_SHA256)
    enum wc_HashType hashType = WC_HASH_TYPE_SHA256;
#else
    #error "We need a digest to hash the WOLFSSL object"
#endif
    byte hashBuf[WC_MAX_DIGEST_SIZE];
    wc_HashAlg hash;
    const TLSX* exts = ssl->extensions;
    WOLFSSL sslCopy; /* Use a copy to omit certain fields */
#ifndef WOLFSSL_SMALL_STACK_CACHE
    HS_Hashes* hsHashes = ssl->hsHashes; /* Is re-allocated in
                                          * InitHandshakeHashes */
#endif

    XMEMCPY(&sslCopy, ssl, sizeof(*ssl));
    XMEMSET(hashBuf, 0, sizeof(hashBuf));

    /* Following fields are not important to compare */
    XMEMSET(sslCopy.buffers.inputBuffer.staticBuffer, 0, STATIC_BUFFER_LEN);
    sslCopy.buffers.inputBuffer.buffer = NULL;
    sslCopy.buffers.inputBuffer.bufferSize = 0;
    sslCopy.buffers.inputBuffer.dynamicFlag = 0;
    sslCopy.buffers.inputBuffer.offset = 0;
    XMEMSET(sslCopy.buffers.outputBuffer.staticBuffer, 0, STATIC_BUFFER_LEN);
    sslCopy.buffers.outputBuffer.buffer = NULL;
    sslCopy.buffers.outputBuffer.bufferSize = 0;
    sslCopy.buffers.outputBuffer.dynamicFlag = 0;
    sslCopy.buffers.outputBuffer.offset = 0;
    sslCopy.error = 0;
    sslCopy.curSize = 0;
    sslCopy.curStartIdx = 0;
    sslCopy.keys.curSeq_lo = 0;
    XMEMSET(&sslCopy.curRL, 0, sizeof(sslCopy.curRL));
#ifdef WOLFSSL_DTLS13
    XMEMSET(&sslCopy.keys.curSeq, 0, sizeof(sslCopy.keys.curSeq));
    sslCopy.dtls13FastTimeout = 0;
#endif
    sslCopy.keys.dtls_peer_handshake_number = 0;
    XMEMSET(&sslCopy.alert_history, 0, sizeof(sslCopy.alert_history));
    sslCopy.hsHashes = NULL;
#if !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    ((defined(WOLFSSL_SM2) && defined(WOLFSSL_SM3)) || \
     (defined(HAVE_ED25519) && !defined(NO_ED25519_CLIENT_AUTH)) || \
     (defined(HAVE_ED448) && !defined(NO_ED448_CLIENT_AUTH)))
    sslCopy.options.cacheMessages = 0;
#endif
#ifdef WOLFSSL_ASYNC_IO
#ifdef WOLFSSL_ASYNC_CRYPT
    sslCopy.asyncDev = NULL;
#endif
    sslCopy.async = NULL;
#endif

    AssertIntEQ(wc_HashInit(&hash, hashType), 0);
    AssertIntEQ(wc_HashUpdate(&hash, hashType, (byte*)&sslCopy, sizeof(sslCopy)), 0);
    /* hash extension list */
    while (exts != NULL) {
        AssertIntEQ(wc_HashUpdate(&hash, hashType, (byte*)exts, sizeof(*exts)), 0);
        exts = exts->next;
    }
    /* Hash suites */
    if (sslCopy.suites != NULL) {
        AssertIntEQ(wc_HashUpdate(&hash, hashType, (byte*)sslCopy.suites,
                sizeof(struct Suites)), 0);
    }

#ifdef WOLFSSL_SMALL_STACK_CACHE
    /* with WOLFSSL_SMALL_STACK_CACHE, the SHA-2 objects always differ after
     * initialization because of cached W and (for SHA512) X buffers.
     */
#else
    /* Hash hsHashes */
    AssertIntEQ(wc_HashUpdate(&hash, hashType, (byte*)hsHashes,
            sizeof(*hsHashes)), 0);
#endif

    AssertIntEQ(wc_HashFinal(&hash, hashType, hashBuf), 0);
    AssertIntEQ(wc_HashFree(&hash, hashType), 0);

    return MakeWordFromHash(hashBuf);
}

static CallbackIORecv test_wolfSSL_dtls_compare_stateless_cb;
static int test_wolfSSL_dtls_compare_stateless_cb_call_once;
static int test_wolfSSL_dtls_compare_stateless_read_cb_once(WOLFSSL *ssl,
        char *buf, int sz, void *ctx)
{
    if (test_wolfSSL_dtls_compare_stateless_cb_call_once) {
        test_wolfSSL_dtls_compare_stateless_cb_call_once = 0;
        return test_wolfSSL_dtls_compare_stateless_cb(ssl, buf, sz, ctx);
    }
    else {
        return WOLFSSL_CBIO_ERR_WANT_READ;
    }
}

static void test_wolfSSL_dtls_compare_stateless(WOLFSSL* ssl)
{
    /* Compare the ssl object before and after one ClientHello msg */
    SOCKET_T fd = wolfSSL_get_fd(ssl);
    int res;
    int err;
    word32 initHash;

    test_wolfSSL_dtls_compare_stateless_cb = ssl->CBIORecv;
    test_wolfSSL_dtls_compare_stateless_cb_call_once = 1;
    wolfSSL_dtls_set_using_nonblock(ssl, 1);
    ssl->CBIORecv = test_wolfSSL_dtls_compare_stateless_read_cb_once;

    initHash = test_wolfSSL_dtls_stateless_HashWOLFSSL(ssl);
    (void)initHash;

    res = tcp_select(fd, 5);
    /* We are expecting a msg. A timeout indicates failure. */
    AssertIntEQ(res, TEST_RECV_READY);

    res = wolfSSL_accept(ssl);
    err = wolfSSL_get_error(ssl, res);
    AssertIntEQ(res, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    AssertIntEQ(err, WOLFSSL_ERROR_WANT_READ);

    AssertIntEQ(initHash, test_wolfSSL_dtls_stateless_HashWOLFSSL(ssl));

    wolfSSL_dtls_set_using_nonblock(ssl, 0);
    ssl->CBIORecv = test_wolfSSL_dtls_compare_stateless_cb;

}

#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
static void test_wolfSSL_dtls_enable_hrrcookie(WOLFSSL* ssl)
{
    int ret;
    ret = wolfSSL_send_hrr_cookie(ssl, NULL, 0);
    AssertIntEQ(ret, WOLFSSL_SUCCESS);
    test_wolfSSL_dtls_compare_stateless(ssl);
}
#endif

int test_wolfSSL_dtls_stateless(void)
{
    callback_functions client_cbs, server_cbs;
    size_t i;
    struct {
        method_provider client_meth;
        method_provider server_meth;
        ssl_callback client_ssl_ready;
        ssl_callback server_ssl_ready;
    } test_params[] = {
#if !defined(WOLFSSL_NO_TLS12)
        {wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method,
                test_wolfSSL_dtls_send_ch, test_wolfSSL_dtls_compare_stateless},
#endif
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method,
                test_wolfSSL_dtls_send_ch, test_wolfSSL_dtls_enable_hrrcookie},
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method,
                test_wolfSSL_dtls_send_ch_with_invalid_cookie, test_wolfSSL_dtls_enable_hrrcookie},
#endif
    };

    if (0 == sizeof(test_params)){
        return TEST_SKIPPED;
    }

    for (i = 0; i < sizeof(test_params)/sizeof(*test_params); i++) {
        XMEMSET(&client_cbs, 0, sizeof(client_cbs));
        XMEMSET(&server_cbs, 0, sizeof(server_cbs));
        client_cbs.doUdp = server_cbs.doUdp = 1;
        client_cbs.method = test_params[i].client_meth;
        server_cbs.method = test_params[i].server_meth;

        client_cbs.ssl_ready = test_params[i].client_ssl_ready;
        server_cbs.ssl_ready = test_params[i].server_ssl_ready;
        test_wolfSSL_client_server_nofail(&client_cbs, &server_cbs);

        if (!client_cbs.return_code)
            return TEST_FAIL;
        if (!server_cbs.return_code)
            return TEST_FAIL;
    }

    return TEST_SUCCESS;
}

/* DTLS stateless API handling multiple CHs with different HRR groups */
int test_wolfSSL_dtls_stateless_hrr_group(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SEND_HRR_COOKIE)
    size_t i;
    word32 initHash = 0;
    struct {
        method_provider client_meth;
        method_provider server_meth;
    } params[] = {
#if defined(WOLFSSL_TLS13) && defined(WOLFSSL_DTLS13)
        { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method },
#endif
#if !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_DTLS)
        { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method },
#endif
    };
    for (i = 0; i < XELEM_CNT(params) && !EXPECT_FAIL(); i++) {
        WOLFSSL_CTX *ctx_s = NULL, *ctx_c = NULL;
        WOLFSSL *ssl_s = NULL, *ssl_c = NULL, *ssl_c2 = NULL;
        struct test_memio_ctx test_ctx;
        int groups_1[] = {
            WOLFSSL_ECC_SECP256R1,
            WOLFSSL_ECC_SECP384R1,
            WOLFSSL_ECC_SECP521R1
        };
        int groups_2[] = {
            WOLFSSL_ECC_SECP384R1,
            WOLFSSL_ECC_SECP521R1
        };
        char hrrBuf[1000];
        int hrrSz = sizeof(hrrBuf);

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                params[i].client_meth, params[i].server_meth), 0);

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c2, NULL,
                params[i].client_meth, params[i].server_meth), 0);


        wolfSSL_SetLoggingPrefix("server");
        wolfSSL_dtls_set_using_nonblock(ssl_s, 1);

        if (EXPECT_SUCCESS()) {
            initHash = test_wolfSSL_dtls_stateless_HashWOLFSSL(ssl_s);
        }

        /* Set groups and disable key shares. This ensures that only the given
         * groups are in the SupportedGroups extension and that an empty key
         * share extension is sent in the initial ClientHello of each session.
         * This triggers the server to send a HelloRetryRequest with the first
         * group in the SupportedGroups extension selected. */
        wolfSSL_SetLoggingPrefix("client1");
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups_1, 3), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);

        wolfSSL_SetLoggingPrefix("client2");
        ExpectIntEQ(wolfSSL_set_groups(ssl_c2, groups_2, 2), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c2), WOLFSSL_SUCCESS);

        /* Start handshake, send first ClientHello */
        wolfSSL_SetLoggingPrefix("client1");
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

        /* Read first ClientHello, send HRR with WOLFSSL_ECC_SECP256R1 */
        wolfSSL_SetLoggingPrefix("server");
        ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s), 0);
        ExpectIntEQ(test_memio_copy_message(&test_ctx, 1, hrrBuf, &hrrSz, 0), 0);
        ExpectIntGT(hrrSz, 0);
        ExpectIntEQ(initHash, test_wolfSSL_dtls_stateless_HashWOLFSSL(ssl_s));
        test_memio_clear_buffer(&test_ctx, 1);

        /* Send second ClientHello */
        wolfSSL_SetLoggingPrefix("client2");
        ExpectIntEQ(wolfSSL_connect(ssl_c2), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c2, -1), WOLFSSL_ERROR_WANT_READ);

        /* Read second ClientHello, send HRR now with WOLFSSL_ECC_SECP384R1 */
        wolfSSL_SetLoggingPrefix("server");
        ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s), 0);
        ExpectIntEQ(initHash, test_wolfSSL_dtls_stateless_HashWOLFSSL(ssl_s));
        test_memio_clear_buffer(&test_ctx, 1);

        /* Complete first handshake with WOLFSSL_ECC_SECP256R1 */
        wolfSSL_SetLoggingPrefix("client1");
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, hrrBuf, hrrSz), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

        wolfSSL_SetLoggingPrefix("server");
        ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s), WOLFSSL_SUCCESS);

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_c2);
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx_c);
    }
#endif /* WOLFSSL_SEND_HRR_COOKIE */
    return EXPECT_RESULT();
}
#else
int test_wolfSSL_dtls_stateless(void)
{
    return TEST_SKIPPED;
}

int test_wolfSSL_dtls_stateless_hrr_group(void)
{
    return TEST_SKIPPED;
}
#endif /* WOLFSSL_DTLS13 && WOLFSSL_SEND_HRR_COOKIE &&
        * HAVE_IO_TESTS_DEPENDENCIES && !SINGLE_THREADED */

/*----------------------------------------------------------------------------*/
/* DTLS window updates, fragment buckets, stateless resume/downgrade, alerts  */
/*----------------------------------------------------------------------------*/

#ifdef WOLFSSL_DTLS

/* Prints out the current window */
static void DUW_TEST_print_window_binary(word32 h, word32 l, word32* w) {
#ifdef WOLFSSL_DEBUG_DTLS_WINDOW
    int i;
    for (i = WOLFSSL_DTLS_WINDOW_WORDS - 1; i >= 0; i--) {
        word32 b = w[i];
        int j;
        /* Prints out a 32 bit binary number in big endian order */
        for (j = 0; j < 32; j++, b <<= 1) {
            if (b & (((word32)1) << 31))
                fprintf(stderr, "1");
            else
                fprintf(stderr, "0");
        }
        fprintf(stderr, " ");
    }
    fprintf(stderr, "cur_hi %u cur_lo %u\n", h, l);
#else
    (void)h;
    (void)l;
    (void)w;
#endif
}

/* a - cur_hi
 * b - cur_lo
 * c - next_hi
 * d - next_lo
 * e - window
 * f - expected next_hi
 * g - expected next_lo
 * h - expected window[1]
 * i - expected window[0]
 */
#define DUW_TEST(a,b,c,d,e,f,g,h,i) do { \
    ExpectIntEQ(wolfSSL_DtlsUpdateWindow((a), (b), &(c), &(d), (e)), 1); \
    DUW_TEST_print_window_binary((a), (b), (e)); \
    ExpectIntEQ((c), (f)); \
    ExpectIntEQ((d), (g)); \
    ExpectIntEQ((e)[1], (h)); \
    ExpectIntEQ((e)[0], (i)); \
} while (0)

int test_wolfSSL_DtlsUpdateWindow(void)
{
    EXPECT_DECLS;
    word32 window[WOLFSSL_DTLS_WINDOW_WORDS];
    word32 next_lo = 0;
    word16 next_hi = 0;

#ifdef WOLFSSL_DEBUG_DTLS_WINDOW
    fprintf(stderr, "\n");
#endif

    XMEMSET(window, 0, sizeof window);
    DUW_TEST(0, 0, next_hi, next_lo, window, 0, 1, 0, 0x01);
    DUW_TEST(0, 1, next_hi, next_lo, window, 0, 2, 0, 0x03);
    DUW_TEST(0, 5, next_hi, next_lo, window, 0, 6, 0, 0x31);
    DUW_TEST(0, 4, next_hi, next_lo, window, 0, 6, 0, 0x33);
    DUW_TEST(0, 100, next_hi, next_lo, window, 0, 101, 0, 0x01);
    DUW_TEST(0, 101, next_hi, next_lo, window, 0, 102, 0, 0x03);
    DUW_TEST(0, 133, next_hi, next_lo, window, 0, 134, 0x03, 0x01);
    DUW_TEST(0, 200, next_hi, next_lo, window, 0, 201, 0, 0x01);
    DUW_TEST(0, 264, next_hi, next_lo, window, 0, 265, 0, 0x01);
    DUW_TEST(0, 0xFFFFFFFF, next_hi, next_lo, window, 1, 0, 0, 0x01);
    DUW_TEST(0, 0xFFFFFFFD, next_hi, next_lo, window, 1, 0, 0, 0x05);
    DUW_TEST(0, 0xFFFFFFFE, next_hi, next_lo, window, 1, 0, 0, 0x07);
    DUW_TEST(1, 3, next_hi, next_lo, window, 1, 4, 0, 0x71);
    DUW_TEST(1, 0, next_hi, next_lo, window, 1, 4, 0, 0x79);
    DUW_TEST(1, 0xFFFFFFFF, next_hi, next_lo, window, 2, 0, 0, 0x01);
    DUW_TEST(2, 3, next_hi, next_lo, window, 2, 4, 0, 0x11);
    DUW_TEST(2, 0, next_hi, next_lo, window, 2, 4, 0, 0x19);
    DUW_TEST(2, 25, next_hi, next_lo, window, 2, 26, 0, 0x6400001);
    DUW_TEST(2, 27, next_hi, next_lo, window, 2, 28, 0, 0x19000005);
    DUW_TEST(2, 29, next_hi, next_lo, window, 2, 30, 0, 0x64000015);
    DUW_TEST(2, 33, next_hi, next_lo, window, 2, 34, 6, 0x40000151);
    DUW_TEST(2, 60, next_hi, next_lo, window, 2, 61, 0x3200000A, 0x88000001);
    DUW_TEST(1, 0xFFFFFFF0, next_hi, next_lo, window, 2, 61, 0x3200000A, 0x88000001);
    DUW_TEST(2, 0xFFFFFFFD, next_hi, next_lo, window, 2, 0xFFFFFFFE, 0, 0x01);
    DUW_TEST(3, 1, next_hi, next_lo, window, 3, 2, 0, 0x11);
    DUW_TEST(99, 66, next_hi, next_lo, window, 99, 67, 0, 0x01);
    DUW_TEST(50, 66, next_hi, next_lo, window, 99, 67, 0, 0x01);
    DUW_TEST(100, 68, next_hi, next_lo, window, 100, 69, 0, 0x01);
    DUW_TEST(99, 50, next_hi, next_lo, window, 100, 69, 0, 0x01);
    DUW_TEST(99, 0xFFFFFFFF, next_hi, next_lo, window, 100, 69, 0, 0x01);
    DUW_TEST(150, 0xFFFFFFFF, next_hi, next_lo, window, 151, 0, 0, 0x01);
    DUW_TEST(152, 0xFFFFFFFF, next_hi, next_lo, window, 153, 0, 0, 0x01);

    return EXPECT_RESULT();
}
#else
int test_wolfSSL_DtlsUpdateWindow(void)
{
    return TEST_SKIPPED;
}
#endif /* WOLFSSL_DTLS */

/* RX admission counts retained allocations, not messages or fragments. */
int test_wolfSSL_DTLS_rx_bytes(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_DTLS
    WOLFSSL* ssl = NULL;
    byte* data = NULL;
    DtlsMsg* msg = NULL;
    byte* raw = NULL;
    size_t base = TEST_DTLS_MSG_RETAINS(0, 1, 0);
    word32 len = (word32)(WOLFSSL_DTLS_RX_MAX_BYTES - base);
    word32 i;

    ExpectNotNull(ssl = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(data = (byte*)XMALLOC(WOLFSSL_DTLS_RX_MAX_BYTES, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_FAIL()) {
        XFREE(ssl, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return EXPECT_RESULT();
    }
    XMEMSET(ssl, 0, sizeof(*ssl));
    XMEMSET(data, 0x5a, WOLFSSL_DTLS_RX_MAX_BYTES);
    ssl->options.dtlsStateful = 1;
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(NULL), 0);
    /* Separate one-byte buckets cost a header each; bridging releases one. */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4, certificate, 0, 1,
        NULL), 0);
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list),
        base + 1);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4, certificate, 3, 1,
        NULL), 0);
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list),
        TEST_DTLS_MSG_RETAINS(0, 2, 2));
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4, certificate, 1, 2,
        NULL), 0);
    ExpectNotNull(msg = ssl->dtls_rx_msg_list);
    ExpectIntEQ(msg->ready, 1);
    ExpectNull(msg->fragBucketList);
    ExpectNotNull(raw = msg->raw);
    ExpectBufEQ(msg->fullMsg, data, 4);
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(msg), base + 4);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4, certificate, 0, 4,
        NULL), 0);
    ExpectPtrEq(msg->raw, raw);
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(msg), base + 4);
    DtlsMsgListDelete(ssl->dtls_rx_msg_list, NULL);
    ssl->dtls_rx_msg_list = NULL;
    ssl->dtls_rx_msg_list_sz = 0;
    ssl->dtls_rx_msg_list_bytes = 0;
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list),
        0);

    /* Exactly full is admitted. The message the handshake waits for is never
     * evicted, for a new entry or for its own growth. */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, len + 1, certificate,
        0, len, NULL), 0);
    ExpectNotNull(msg = ssl->dtls_rx_msg_list);
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(msg),
        WOLFSSL_DTLS_RX_MAX_BYTES);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, data, 1, certificate, 0, 1, NULL),
        WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, len + 1, certificate,
        len, 1, NULL), WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectPtrEq(ssl->dtls_rx_msg_list, msg);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 1);
    ExpectIntEQ(msg->bytesReceived, len);
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(msg),
        WOLFSSL_DTLS_RX_MAX_BYTES);
    /* A fragment of another message takes the room of the one it replaces */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, len + 2, certificate,
        0, len, NULL), 0);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(msg = ssl->dtls_rx_msg_list);
    ExpectIntEQ(msg->sz, len + 2);
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes, WOLFSSL_DTLS_RX_MAX_BYTES);
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(msg),
        WOLFSSL_DTLS_RX_MAX_BYTES);
    DtlsMsgListDelete(ssl->dtls_rx_msg_list, NULL);
    ssl->dtls_rx_msg_list = NULL;
    ssl->dtls_rx_msg_list_sz = 0;
    ssl->dtls_rx_msg_list_bytes = 0;

    /* Fill with tiny messages: metadata, not an old count cap, is the limit. */
    for (i = 0; i < WOLFSSL_DTLS_RX_MAX_BYTES / (base + 1) &&
            EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(DtlsMsgStore(ssl, 0, i, data, 1, certificate, 0, 1,
            NULL), 0);
        ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(
            ssl->dtls_rx_msg_list), (i + 1) * (base + 1));
    }
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, i);
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes,
        wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list));
    /* One more takes the place of the least recently used one, which is not
     * message 0, the one the handshake waits for */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, i, data, 1, certificate, 0, 1, NULL),
        0);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, i);
    ExpectNotNull(DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 0));
    ExpectNull(DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1));
    ExpectNotNull(DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 2));
    ExpectNotNull(DtlsMsgFind(ssl->dtls_rx_msg_list, 0, i));
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes,
        wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list));
    DtlsMsgListDelete(ssl->dtls_rx_msg_list, NULL);
    ssl->dtls_rx_msg_list = NULL;
    ssl->dtls_rx_msg_list_sz = 0;
    ssl->dtls_rx_msg_list_bytes = 0;
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list),
        0);

    /* A merge that reduces retained bytes must succeed even at capacity. */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4, certificate, 0, 1,
        NULL), 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4, certificate, 3, 1,
        NULL), 0);
    len = (word32)(WOLFSSL_DTLS_RX_MAX_BYTES -
        TEST_DTLS_MSG_RETAINS(0, 2, 2) - base);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, data, len, certificate, 0, len,
        NULL), 0);
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list),
        WOLFSSL_DTLS_RX_MAX_BYTES);
    /* An empty fragment in a gap is not stored: nothing is evicted for it */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4, certificate, 2, 0,
        NULL), 0);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 2);
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes, WOLFSSL_DTLS_RX_MAX_BYTES);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4, certificate, 1, 2,
        NULL), 0);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 2);
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list),
        TEST_DTLS_MSG_RETAINS(0, 1, 4) + base + len);
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes,
        wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list));
    DtlsMsgListDelete(ssl->dtls_rx_msg_list, NULL);
    ssl->dtls_rx_msg_list = NULL;
    ssl->dtls_rx_msg_list_sz = 0;
    ssl->dtls_rx_msg_list_bytes = 0;

    /* At most DTLS_FRAG_POOL_SZ buckets: a fragment opening one more gap is
     * dropped, one touching a bucket is still taken. */
    for (i = 0; i < DTLS_FRAG_POOL_SZ && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4 * DTLS_FRAG_POOL_SZ,
            certificate, 4 * i, 1, NULL), 0);
    }
    ExpectNotNull(msg = ssl->dtls_rx_msg_list);
    ExpectIntEQ(msg->fragBucketListCount, DTLS_FRAG_POOL_SZ);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4 * DTLS_FRAG_POOL_SZ,
        certificate, 2, 1, NULL), WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectIntEQ(msg->fragBucketListCount, DTLS_FRAG_POOL_SZ);
    ExpectIntEQ(msg->bytesReceived, DTLS_FRAG_POOL_SZ);
    /* An empty fragment there opens no gap */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4 * DTLS_FRAG_POOL_SZ,
        certificate, 2, 0, NULL), 0);
    ExpectIntEQ(msg->fragBucketListCount, DTLS_FRAG_POOL_SZ);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4 * DTLS_FRAG_POOL_SZ,
        certificate, 1, 1, NULL), 0);
    ExpectIntEQ(msg->fragBucketListCount, DTLS_FRAG_POOL_SZ);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, 4 * DTLS_FRAG_POOL_SZ,
        certificate, 2, 2, NULL), 0);
    ExpectIntEQ(msg->fragBucketListCount, DTLS_FRAG_POOL_SZ - 1);
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(msg),
        TEST_DTLS_MSG_RETAINS(0, DTLS_FRAG_POOL_SZ - 1, DTLS_FRAG_POOL_SZ + 3));
    DtlsMsgListDelete(ssl->dtls_rx_msg_list, NULL);
    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ssl, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_DTLS
static int DFB_TEST(WOLFSSL* ssl, word32 seq, word32 len, word32 f_offset,
        word32 f_len, word32 f_count, byte ready, word32 bytesReceived)
{
    EXPECT_DECLS;
    DtlsMsg* cur = NULL;
    static byte msg[100];
    static byte msgInit = 0;

    if (!msgInit) {
        int i;
        for (i = 0; i < 100; i++)
            msg[i] = i + 1;
        msgInit = 1;
    }

    /* Sanitize test parameters */
    ExpectIntLE(len, sizeof(msg));
    ExpectIntLE(f_offset + f_len, sizeof(msg));

    if (EXPECT_SUCCESS())
        ExpectIntEQ(DtlsMsgStore(ssl, 0, seq, msg + f_offset, len,
            certificate, f_offset, f_len, NULL), 0);

    ExpectNotNull(ssl->dtls_rx_msg_list);

    ExpectNotNull(cur = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, seq));
    ExpectIntEQ(cur->fragBucketListCount, f_count);
    ExpectIntEQ(cur->ready, ready);
    ExpectIntEQ(cur->bytesReceived, bytesReceived);
    if (ready) {
        ExpectNull(cur->fragBucketList);
        ExpectBufEQ(cur->fullMsg, msg, cur->sz);
    }
    else {
        DtlsFragBucket* fb;
        ExpectNotNull(cur->fragBucketList);
        for (fb = cur != NULL ? cur->fragBucketList : NULL;
                EXPECT_SUCCESS() && fb != NULL; fb = fb->m.m.next)
            ExpectBufEQ(fb->buf, msg + fb->m.m.offset, fb->m.m.sz);
    }
    if (EXPECT_FAIL()) {
        printf("Test parameters: seq %u len %u f_offset %u f_len %u f_count %u ready %u bytesReceived %u\n",
                                 seq, len, f_offset, f_len, f_count, ready, bytesReceived);
    }
    return EXPECT_RESULT();
}

int test_wolfSSL_DTLS_fragment_buckets(void)
{
    EXPECT_DECLS;
    WOLFSSL ssl[1];

    XMEMSET(ssl, 0, sizeof(*ssl));

    EXPECT_TEST(DFB_TEST(ssl, 0, 100, 0, 100, 0, 1, 100)); /*  0-100 */

    EXPECT_TEST(DFB_TEST(ssl, 1, 100,  0, 20, 1, 0,  20)); /*  0-20  */
    EXPECT_TEST(DFB_TEST(ssl, 1, 100, 20, 20, 1, 0,  40)); /* 20-40  */
    EXPECT_TEST(DFB_TEST(ssl, 1, 100, 40, 20, 1, 0,  60)); /* 40-60  */
    EXPECT_TEST(DFB_TEST(ssl, 1, 100, 60, 20, 1, 0,  80)); /* 60-80  */
    EXPECT_TEST(DFB_TEST(ssl, 1, 100, 80, 20, 0, 1, 100)); /* 80-100 */

    /* Test all permutations of 3 regions */
    /* 1 2 3 */
    EXPECT_TEST(DFB_TEST(ssl, 2, 100,  0, 30, 1, 0,  30)); /*  0-30  */
    EXPECT_TEST(DFB_TEST(ssl, 2, 100, 30, 30, 1, 0,  60)); /* 30-60  */
    EXPECT_TEST(DFB_TEST(ssl, 2, 100, 60, 40, 0, 1, 100)); /* 60-100 */
    /* 1 3 2 */
    EXPECT_TEST(DFB_TEST(ssl, 3, 100,  0, 30, 1, 0,  30)); /*  0-30  */
    EXPECT_TEST(DFB_TEST(ssl, 3, 100, 60, 40, 2, 0,  70)); /* 60-100 */
    EXPECT_TEST(DFB_TEST(ssl, 3, 100, 30, 30, 0, 1, 100)); /* 30-60  */
    /* 2 1 3 */
    EXPECT_TEST(DFB_TEST(ssl, 4, 100, 30, 30, 1, 0,  30)); /* 30-60  */
    EXPECT_TEST(DFB_TEST(ssl, 4, 100,  0, 30, 1, 0,  60)); /*  0-30  */
    EXPECT_TEST(DFB_TEST(ssl, 4, 100, 60, 40, 0, 1, 100)); /* 60-100 */
    /* 2 3 1 */
    EXPECT_TEST(DFB_TEST(ssl, 5, 100, 30, 30, 1, 0,  30)); /* 30-60  */
    EXPECT_TEST(DFB_TEST(ssl, 5, 100, 60, 40, 1, 0,  70)); /* 60-100 */
    EXPECT_TEST(DFB_TEST(ssl, 5, 100,  0, 30, 0, 1, 100)); /*  0-30  */
    /* 3 1 2 */
    EXPECT_TEST(DFB_TEST(ssl, 6, 100, 60, 40, 1, 0,  40)); /* 60-100 */
    EXPECT_TEST(DFB_TEST(ssl, 6, 100,  0, 30, 2, 0,  70)); /*  0-30  */
    EXPECT_TEST(DFB_TEST(ssl, 6, 100, 30, 30, 0, 1, 100)); /* 30-60  */
    /* 3 2 1 */
    EXPECT_TEST(DFB_TEST(ssl, 7, 100, 60, 40, 1, 0,  40)); /* 60-100 */
    EXPECT_TEST(DFB_TEST(ssl, 7, 100, 30, 30, 1, 0,  70)); /* 30-60  */
    EXPECT_TEST(DFB_TEST(ssl, 7, 100,  0, 30, 0, 1, 100)); /*  0-30  */

    /* Test overlapping regions */
    EXPECT_TEST(DFB_TEST(ssl, 8, 100,  0, 30, 1, 0,  30)); /*  0-30  */
    EXPECT_TEST(DFB_TEST(ssl, 8, 100, 20, 10, 1, 0,  30)); /* 20-30  */
    EXPECT_TEST(DFB_TEST(ssl, 8, 100, 70, 10, 2, 0,  40)); /* 70-80  */
    EXPECT_TEST(DFB_TEST(ssl, 8, 100, 20, 30, 2, 0,  60)); /* 20-50  */
    EXPECT_TEST(DFB_TEST(ssl, 8, 100, 40, 60, 0, 1, 100)); /* 40-100 */

    /* Test overlapping multiple regions */
    EXPECT_TEST(DFB_TEST(ssl, 9, 100,  0, 20, 1, 0,  20)); /*  0-20  */
    EXPECT_TEST(DFB_TEST(ssl, 9, 100, 30,  5, 2, 0,  25)); /* 30-35  */
    EXPECT_TEST(DFB_TEST(ssl, 9, 100, 40,  5, 3, 0,  30)); /* 40-45  */
    EXPECT_TEST(DFB_TEST(ssl, 9, 100, 50,  5, 4, 0,  35)); /* 50-55  */
    EXPECT_TEST(DFB_TEST(ssl, 9, 100, 60,  5, 5, 0,  40)); /* 60-65  */
    EXPECT_TEST(DFB_TEST(ssl, 9, 100, 70,  5, 6, 0,  45)); /* 70-75  */
    EXPECT_TEST(DFB_TEST(ssl, 9, 100, 30, 25, 4, 0,  55)); /* 30-55  */
    EXPECT_TEST(DFB_TEST(ssl, 9, 100, 55, 15, 2, 0,  65)); /* 55-70  */
    EXPECT_TEST(DFB_TEST(ssl, 9, 100, 75, 25, 2, 0,  90)); /* 75-100 */
    EXPECT_TEST(DFB_TEST(ssl, 9, 100, 10, 25, 0, 1, 100)); /* 10-35 */

    EXPECT_TEST(DFB_TEST(ssl,10, 100,  0, 20, 1, 0,  20)); /*  0-20  */
    EXPECT_TEST(DFB_TEST(ssl,10, 100, 30, 20, 2, 0,  40)); /* 30-50  */
    EXPECT_TEST(DFB_TEST(ssl,10, 100,  0, 40, 1, 0,  50)); /*  0-40  */
    EXPECT_TEST(DFB_TEST(ssl,10, 100, 50, 50, 0, 1, 100)); /* 50-100 */

    /* Test region between other regions */
    EXPECT_TEST(DFB_TEST(ssl,11, 100,  0, 20, 1, 0,  20)); /*  0-20  */
    EXPECT_TEST(DFB_TEST(ssl,11, 100, 80, 20, 2, 0,  40)); /* 80-100 */
    EXPECT_TEST(DFB_TEST(ssl,11, 100, 40, 20, 3, 0,  60)); /* 40-60  */
    EXPECT_TEST(DFB_TEST(ssl,11, 100, 20, 20, 2, 0,  80)); /* 20-40  */
    EXPECT_TEST(DFB_TEST(ssl,11, 100, 60, 20, 0, 1, 100)); /* 60-80  */

    /* Test gap before first bucket (prev==NULL in gap-before branch) */
    EXPECT_TEST(DFB_TEST(ssl,12, 100, 50, 20, 1, 0,  20)); /* 50-70  */
    EXPECT_TEST(DFB_TEST(ssl,12, 100,  0, 20, 2, 0,  40)); /*  0-20  gap before first */
    EXPECT_TEST(DFB_TEST(ssl,12, 100, 20, 30, 1, 0,  70)); /* 20-50  bridges gap */
    EXPECT_TEST(DFB_TEST(ssl,12, 100, 70, 30, 0, 1, 100)); /* 70-100 */

    /* Test fragment after message is already complete (ready early return) */
    EXPECT_TEST(DFB_TEST(ssl,13, 100,  0,100, 0, 1, 100)); /*  0-100 complete */
    EXPECT_TEST(DFB_TEST(ssl,13, 100,  0, 50, 0, 1, 100)); /*  0-50  dup on ready */

    /* Test combine where next bucket is larger than cur (chosenBucket=&next) */
    EXPECT_TEST(DFB_TEST(ssl,14, 100,  0, 10, 1, 0,  10)); /*  0-10  */
    EXPECT_TEST(DFB_TEST(ssl,14, 100, 30, 50, 2, 0,  60)); /* 30-80  */
    EXPECT_TEST(DFB_TEST(ssl,14, 100,  5, 30, 1, 0,  80)); /*  5-35  next>cur */
    EXPECT_TEST(DFB_TEST(ssl,14, 100, 80, 20, 0, 1, 100)); /* 80-100 */

    /* Test super fragment covering all existing buckets */
    EXPECT_TEST(DFB_TEST(ssl,15, 100, 10, 10, 1, 0,  10)); /* 10-20  */
    EXPECT_TEST(DFB_TEST(ssl,15, 100, 30, 10, 2, 0,  20)); /* 30-40  */
    EXPECT_TEST(DFB_TEST(ssl,15, 100, 60, 10, 3, 0,  30)); /* 60-70  */
    EXPECT_TEST(DFB_TEST(ssl,15, 100,  0,100, 0, 1, 100)); /*  0-100 super frag */

    /* Test exact duplicate fragment */
    EXPECT_TEST(DFB_TEST(ssl,16, 100, 20, 40, 1, 0,  40)); /* 20-60  */
    EXPECT_TEST(DFB_TEST(ssl,16, 100, 20, 40, 1, 0,  40)); /* 20-60  exact dup */
    EXPECT_TEST(DFB_TEST(ssl,16, 100,  0, 20, 1, 0,  60)); /*  0-20  */
    EXPECT_TEST(DFB_TEST(ssl,16, 100, 60, 40, 0, 1, 100)); /* 60-100 */

    /* Test combine bridging two buckets (combineNext, cur->data) */
    EXPECT_TEST(DFB_TEST(ssl,17, 100,  0, 30, 1, 0,  30)); /*  0-30  */
    EXPECT_TEST(DFB_TEST(ssl,17, 100, 60, 20, 2, 0,  50)); /* 60-80  */
    EXPECT_TEST(DFB_TEST(ssl,17, 100, 20, 45, 1, 0,  80)); /* 20-65  bridge */
    EXPECT_TEST(DFB_TEST(ssl,17, 100, 80, 20, 0, 1, 100)); /* 80-100 */

    /* Test progressive left-extension with partial overlaps */
    EXPECT_TEST(DFB_TEST(ssl,18, 100, 70, 30, 1, 0,  30)); /* 70-100 */
    EXPECT_TEST(DFB_TEST(ssl,18, 100, 50, 30, 1, 0,  50)); /* 50-80  extend left */
    EXPECT_TEST(DFB_TEST(ssl,18, 100, 30, 30, 1, 0,  70)); /* 30-60  extend left */
    EXPECT_TEST(DFB_TEST(ssl,18, 100,  0, 40, 0, 1, 100)); /*  0-40  complete left */

    DtlsMsgListDelete(ssl->dtls_rx_msg_list, ssl->heap);
    ssl->dtls_rx_msg_list = NULL;
    ssl->dtls_rx_msg_list_sz = 0;
    ssl->dtls_rx_msg_list_bytes = 0;
    return EXPECT_RESULT();
}

#define DFBR_MAX_LEN 300

/* Small LCG so the fragment sequence is reproducible. */
static word32 dfbr_rand_state;
static word32 dfbr_rand(void)
{
    dfbr_rand_state = dfbr_rand_state * 1103515245U + 12345U;
    return (dfbr_rand_state >> 8) & 0xFFFFFFU;
}

#if defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(XMALLOC_USER) && !defined(XMALLOC_OVERRIDE) && \
    !defined(WOLFSSL_LINUXKM)
#define DFBR_ALLOC_FAIL
#include <stdlib.h>
/* Allocator that fails dfbr_fail allocations after letting dfbr_skip pass. */
static int dfbr_skip;
static int dfbr_fail;
static int dfbr_should_fail(void)
{
    if (dfbr_skip > 0) {
        dfbr_skip--;
        return 0;
    }
    if (dfbr_fail > 0) {
        dfbr_fail--;
        return 1;
    }
    return 0;
}
static int dfbr_allocs;
static void* dfbr_malloc(size_t sz)
{
    dfbr_allocs++;
    return dfbr_should_fail() ? NULL : malloc(sz);
}
static void dfbr_free(void* p)
{
    free(p);
}
static void* dfbr_realloc(void* p, size_t sz)
{
    dfbr_allocs++;
    return dfbr_should_fail() ? NULL : realloc(p, sz);
}
#endif

static void dfbr_free_list(WOLFSSL* ssl)
{
    DtlsMsgListDelete(ssl->dtls_rx_msg_list, ssl->heap);
    ssl->dtls_rx_msg_list = NULL;
    ssl->dtls_rx_msg_list_sz = 0;
    ssl->dtls_rx_msg_list_bytes = 0;
}

/* Whether the records of a bare WOLFSSL count as authenticated */
static void dfbr_set_auth(WOLFSSL* ssl, int on)
{
    ssl->keys.encryptionOn = (byte)on;
    ssl->decrypt.setup = (byte)on;
    ssl->keys.decryptedCur = (byte)on;
}

/* Check msg against the coverage bitmap and the source pattern. */
static int dfbr_check(DtlsMsg* msg, const byte* pattern, const byte* covered,
        word32 len, word32 seq)
{
    EXPECT_DECLS;
    word32 i;
    word32 covSum = 0;

    for (i = 0; i < len; i++)
        covSum += covered[i];

    ExpectNotNull(msg);
    if (msg == NULL)
        return EXPECT_RESULT();

    ExpectIntEQ(msg->sz, len);
    ExpectIntEQ(msg->type, certificate);
    ExpectIntEQ(msg->seq, seq);
    ExpectIntEQ(msg->ready, covSum == len);
    if (msg->ready) {
        const byte* hdr;

        ExpectNull(msg->fragBucketList);
        ExpectIntEQ(msg->fragBucketListCount, 0);
        ExpectIntEQ(msg->bytesReceived, len);
        ExpectNotNull(msg->fullMsg);
        ExpectNotNull(msg->raw);
        if (msg->fullMsg != NULL) {
            ExpectBufEQ(msg->fullMsg, pattern, len);
            /* The reconstructed header sits right before the message. */
            hdr = msg->fullMsg - DTLS_HANDSHAKE_HEADER_SZ;
            ExpectIntEQ(hdr[0], certificate);
            ExpectIntEQ(((word32)hdr[1] << 16) | ((word32)hdr[2] << 8) |
                    hdr[3], len);
            ExpectIntEQ(((word32)hdr[4] << 8) | hdr[5], seq & 0xFFFF);
            ExpectIntEQ(((word32)hdr[6] << 16) | ((word32)hdr[7] << 8) |
                    hdr[8], 0);
            ExpectIntEQ(((word32)hdr[9] << 16) | ((word32)hdr[10] << 8) |
                    hdr[11], len);
        }
    }
    else {
        DtlsFragBucket* fb;
        word32 sum = 0;
        word32 count = 0;
        word32 lastEnd = 0;

        ExpectNull(msg->raw);
        for (fb = msg->fragBucketList; EXPECT_SUCCESS() && fb != NULL;
                fb = fb->m.m.next) {
            /* Sorted and separated by at least one byte */
            if (count > 0)
                ExpectIntGT(fb->m.m.offset, lastEnd);
            ExpectIntGT(fb->m.m.sz, 0);
            ExpectIntLE(fb->m.m.offset + fb->m.m.sz, len);
            ExpectBufEQ(fb->buf, pattern + fb->m.m.offset, fb->m.m.sz);
            for (i = fb->m.m.offset; i < fb->m.m.offset + fb->m.m.sz; i++)
                ExpectIntEQ(covered[i], 1);
            lastEnd = fb->m.m.offset + fb->m.m.sz;
            sum += fb->m.m.sz;
            count++;
        }
        ExpectIntEQ(sum, covSum);
        ExpectIntEQ(msg->bytesReceived, sum);
        ExpectIntEQ(msg->fragBucketListCount, count);
        ExpectIntLE(count, DTLS_FRAG_POOL_SZ);
    }
    return EXPECT_RESULT();
}

/* Feed random fragments and compare against the coverage bitmap. */
static int dfbr_random_pass(WOLFSSL* ssl, const byte* pattern, int injectFail)
{
    EXPECT_DECLS;
    byte covered[DFBR_MAX_LEN];
    word32 iter;
    word32 i;
    word32 n = 0;

    for (iter = 0; EXPECT_SUCCESS() && iter < 1500; iter++) {
        word32 len = dfbr_rand() % (DFBR_MAX_LEN + 1);
        DtlsMsg* msg = NULL;

        XMEMSET(covered, 0, sizeof(covered));
        for (n = 0; EXPECT_SUCCESS() && n < 64; n++) {
            word32 off = 0;
            word32 fsz = 0;
            int failed = 0;
            int ret;

            switch (dfbr_rand() % 8) {
                case 0: /* zero-length anywhere, including at the end */
                    off = dfbr_rand() % (len + 1);
                    break;
                case 1: /* whole message */
                    fsz = len;
                    break;
                case 2: /* start right after covered data */
                    for (i = 1; i < len; i++) {
                        if (covered[i - 1] && !covered[i]) {
                            off = i;
                            break;
                        }
                    }
                    if (len > off)
                        fsz = 1 + dfbr_rand() % (len - off);
                    break;
                case 3: /* end right where covered data starts */
                    for (i = 1; i < len; i++) {
                        if (!covered[i - 1] && covered[i]) {
                            fsz = 1 + dfbr_rand() % i;
                            off = i - fsz;
                            break;
                        }
                    }
                    break;
                default:
                    off = dfbr_rand() % (len + 1);
                    fsz = dfbr_rand() % (len - off + 1);
                    break;
            }

#ifdef DFBR_ALLOC_FAIL
            msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1);
            if (injectFail && msg != NULL && dfbr_rand() % 4 == 0) {
                dfbr_skip = 0;
                dfbr_fail = 1;
                failed = 1;
            }
#else
            (void)injectFail;
            (void)failed;
#endif
            ret = DtlsMsgStore(ssl, 0, 1, pattern + off, len, certificate,
                    off, fsz, NULL);
#ifdef DFBR_ALLOC_FAIL
            if (failed) {
                /* Either an allocation failed or none was needed */
                ExpectTrue(ret == 0 || ret == WC_NO_ERR_TRACE(MEMORY_ERROR) ||
                        ret == WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
                ExpectIntEQ(dfbr_fail,
                        ret == WC_NO_ERR_TRACE(MEMORY_ERROR) ? 0 : 1);
                dfbr_fail = 0;
            }
            else
#endif
            {
                ExpectTrue(ret == 0 ||
                        ret == WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
            }
            if (ret == 0) {
                for (i = off; i < off + fsz; i++)
                    covered[i] = 1;
            }
            msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1);
            EXPECT_TEST(dfbr_check(msg, pattern, covered, len, 1));
            if (msg != NULL && msg->ready)
                break;
        }
        if (EXPECT_FAIL()) {
            printf("Failed at iteration %u fragment %u len %u\n", iter, n,
                    len);
        }
        dfbr_free_list(ssl);
    }
    return EXPECT_RESULT();
}

#ifdef DFBR_ALLOC_FAIL
/* A bucket holds only the bytes received: one allocation per message and
 * bucket, one growth per combined fragment. */
static int dfbr_alloc_count_cases(WOLFSSL* ssl, const byte* pattern)
{
    EXPECT_DECLS;
    DtlsMsg* msg = NULL;

    ssl->keys.decryptedCur = 1;
    dfbr_allocs = 0;
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern, 90, certificate, 0, 30,
            NULL), 0);
    /* The message and its bucket */
    ExpectIntEQ(dfbr_allocs, 2);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + 30, 90, certificate, 30, 30,
            NULL), 0);
    ExpectIntEQ(dfbr_allocs, 3);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + 60, 90, certificate, 60, 30,
            NULL), 0);
    ExpectIntEQ(dfbr_allocs, 4);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1));
    ExpectIntEQ(msg->ready, 1);
    ExpectBufEQ(msg->fullMsg, pattern, 90);

    dfbr_free_list(ssl);
    return EXPECT_RESULT();
}

/* Every allocation site fails once and leaves the message consistent. */
static int dfbr_alloc_fail_cases(WOLFSSL* ssl, const byte* pattern)
{
    EXPECT_DECLS;
    DtlsMsg* msg = NULL;

    /* Failed combine leaves both buckets intact */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern, 30, certificate, 0, 10,
            NULL), 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + 20, 30, certificate, 20, 10,
            NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1));
    dfbr_fail = 1;
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + 10, 30, certificate, 10, 10,
            NULL), WC_NO_ERR_TRACE(MEMORY_ERROR));
    ExpectIntEQ(dfbr_fail, 0);
    ExpectIntEQ(msg->fragBucketListCount, 2);
    ExpectIntEQ(msg->bytesReceived, 20);
    ExpectNotNull(msg->fragBucketList);
    ExpectIntEQ(msg->fragBucketList->m.m.offset, 0);
    ExpectNotNull(msg->fragBucketList->m.m.next);
    ExpectIntEQ(msg->fragBucketList->m.m.next->m.m.offset, 20);
    /* Retry succeeds and completes the message */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + 10, 30, certificate, 10, 10,
            NULL), 0);
    ExpectIntEQ(msg->ready, 1);
    ExpectBufEQ(msg->fullMsg, pattern, 30);

    /* Failed insert before the first bucket leaves the list intact */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 2, pattern + 20, 30, certificate, 20, 10,
            NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 2));
    dfbr_fail = 1;
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 2, pattern, 30, certificate, 0, 5, NULL),
            WC_NO_ERR_TRACE(MEMORY_ERROR));
    ExpectIntEQ(dfbr_fail, 0);
    ExpectIntEQ(msg->fragBucketListCount, 1);
    ExpectIntEQ(msg->bytesReceived, 10);
    ExpectNotNull(msg->fragBucketList);
    ExpectIntEQ(msg->fragBucketList->m.m.offset, 20);
    ExpectNull(msg->fragBucketList->m.m.next);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 2, pattern, 30, certificate, 0, 5, NULL),
            0);
    ExpectIntEQ(msg->fragBucketListCount, 2);

    /* Failed append after the last bucket leaves the list intact */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 3, pattern, 30, certificate, 0, 10,
            NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 3));
    dfbr_fail = 1;
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 3, pattern + 20, 30, certificate, 20, 5,
            NULL), WC_NO_ERR_TRACE(MEMORY_ERROR));
    ExpectIntEQ(dfbr_fail, 0);
    ExpectIntEQ(msg->fragBucketListCount, 1);
    ExpectIntEQ(msg->bytesReceived, 10);
    ExpectNotNull(msg->fragBucketList);
    ExpectNull(msg->fragBucketList->m.m.next);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 3, pattern + 20, 30, certificate, 20, 5,
            NULL), 0);
    ExpectIntEQ(msg->fragBucketListCount, 2);

    /* Failed first bucket of a message created by a zero-length fragment */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 4, pattern + 5, 30, certificate, 5, 0,
            NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 4));
    dfbr_fail = 1;
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 4, pattern, 30, certificate, 0, 30,
            NULL), WC_NO_ERR_TRACE(MEMORY_ERROR));
    ExpectIntEQ(dfbr_fail, 0);
    ExpectNull(msg->fragBucketList);
    ExpectIntEQ(msg->fragBucketListCount, 0);
    ExpectIntEQ(msg->bytesReceived, 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 4, pattern, 30, certificate, 0, 30,
            NULL), 0);
    ExpectIntEQ(msg->ready, 1);

    /* Failed DtlsMsg allocation for a new message */
    dfbr_fail = 1;
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 5, pattern, 30, certificate, 0, 30,
            NULL), WC_NO_ERR_TRACE(MEMORY_E));
    ExpectIntEQ(dfbr_fail, 0);
    ExpectNull(DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 5));
    ExpectIntEQ(ssl->error, WC_NO_ERR_TRACE(MEMORY_E));
    ssl->error = 0;
    /* Failed first bucket of a new message drops the message */
    dfbr_skip = 1;
    dfbr_fail = 1;
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 5, pattern, 30, certificate, 0, 30,
            NULL), WC_NO_ERR_TRACE(MEMORY_ERROR));
    ExpectIntEQ(dfbr_fail, 0);
    ExpectNull(DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 5));
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 4);
    dfbr_free_list(ssl);

    /* Failed DtlsMsg allocation with an empty list */
    dfbr_fail = 1;
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern, 30, certificate, 0, 30,
            NULL), WC_NO_ERR_TRACE(MEMORY_E));
    ExpectIntEQ(dfbr_fail, 0);
    ExpectNull(ssl->dtls_rx_msg_list);
    ExpectIntEQ(ssl->error, WC_NO_ERR_TRACE(MEMORY_E));
    ssl->error = 0;
    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_DTLS_fragment_buckets_random(void)
{
    EXPECT_DECLS;
    WOLFSSL ssl[1];
    static byte pattern[DFBR_MAX_LEN];
    DtlsMsg* msg = NULL;
    word32 i;
#ifdef DFBR_ALLOC_FAIL
    wolfSSL_Malloc_cb mf = NULL;
    wolfSSL_Free_cb ff = NULL;
    wolfSSL_Realloc_cb rf = NULL;
    byte* p = NULL;
    int injectOk = 1;
#endif

    XMEMSET(ssl, 0, sizeof(*ssl));
    for (i = 0; i < DFBR_MAX_LEN; i++)
        pattern[i] = (byte)(i * 7 + 3);
    dfbr_rand_state = 0x12345678;

    /* no_shake is the "unpopulated" marker, never a valid wire type */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern, 10, no_shake, 0, 5, NULL),
            WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectNull(ssl->dtls_rx_msg_list);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 0);

    /* Fragments of an authenticated message must agree on the type */
    dfbr_set_auth(ssl, 1);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern, 10, certificate, 0, 5, NULL),
            0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + 5, 10, server_hello_done,
            5, 5, NULL), WC_NO_ERR_TRACE(SEQUENCE_ERROR));
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1));
    ExpectIntEQ(msg->fragBucketListCount, 1);
    ExpectIntEQ(msg->type, certificate);
    /* In the clear the fragment replaces the message held */
    dfbr_set_auth(ssl, 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + 5, 10, server_hello_done,
            5, 5, NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1));
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 1);
    ExpectIntEQ(msg->type, server_hello_done);
    ExpectIntEQ(msg->bytesReceived, 5);
    dfbr_free_list(ssl);

    /* A zero-length fragment is accepted but does not take a bucket */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + 5, 10, certificate, 5, 0,
            NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1));
    ExpectNull(msg->fragBucketList);
    ExpectIntEQ(msg->fragBucketListCount, 0);
    ExpectIntEQ(msg->bytesReceived, 0);
    ExpectIntEQ(msg->type, certificate);
    ExpectIntEQ(msg->ready, 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern, 10, certificate, 0, 10,
            NULL), 0);
    ExpectIntEQ(msg->ready, 1);
    /* An empty message assembles from its single empty fragment */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 2, pattern, 0, server_hello_done, 0, 0,
            NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 2));
    ExpectIntEQ(msg->ready, 1);
    ExpectIntEQ(msg->sz, 0);
    dfbr_free_list(ssl);

    /* Inconsistent bookkeeping at completion drops the buckets and the
     * fragment */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern, 30, certificate, 0, 10,
            NULL), 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + 20, 30, certificate, 20, 10,
            NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1));
    ExpectIntEQ(msg->bytesReceived, 20);
    /* Corrupt the count so the next fragment appears to complete the msg.
     * The list's byte count follows it. */
    if (msg != NULL) {
        msg->bytesReceived = 25;
        ssl->dtls_rx_msg_list_bytes += 5;
    }
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + 10, 30, certificate, 10, 5,
            NULL), WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectNull(msg->fragBucketList);
    ExpectIntEQ(msg->fragBucketListCount, 0);
    ExpectIntEQ(msg->bytesReceived, 0);
    ExpectIntEQ(msg->ready, 0);
    ExpectNull(msg->raw);
    /* A retransmission rebuilds the message */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern, 30, certificate, 0, 30,
            NULL), 0);
    ExpectIntEQ(msg->ready, 1);
    ExpectBufEQ(msg->fullMsg, pattern, 30);
    dfbr_free_list(ssl);

    /* Bucket limit, then a bridging fragment reclaims the slots */
    if (3 * DTLS_FRAG_POOL_SZ + 2 <= DFBR_MAX_LEN) {
        word32 len = 3 * (word32)DTLS_FRAG_POOL_SZ + 2;
        word32 k;

        for (k = 0; EXPECT_SUCCESS() && k < (word32)DTLS_FRAG_POOL_SZ; k++) {
            ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + 3 * k + 2, len,
                    certificate, 3 * k + 2, 1, NULL), 0);
        }
        ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1));
        ExpectIntEQ(msg->fragBucketListCount, DTLS_FRAG_POOL_SZ);
        ExpectIntEQ(msg->bytesReceived, DTLS_FRAG_POOL_SZ);
        /* Disjoint after the last bucket */
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + len - 1, len,
                certificate, len - 1, 1, NULL),
                WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
        /* Disjoint before the first bucket */
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern, len, certificate, 0, 1,
                NULL), WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
        ExpectIntEQ(msg->fragBucketListCount, DTLS_FRAG_POOL_SZ);
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern, len, certificate, 0,
                len - 2, NULL), 0);
        ExpectIntEQ(msg->fragBucketListCount, 1);
        ExpectIntEQ(msg->bytesReceived, len - 2);
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, pattern + len - 2, len,
                certificate, len - 2, 2, NULL), 0);
        ExpectIntEQ(msg->ready, 1);
        ExpectBufEQ(msg->fullMsg, pattern, len);
        dfbr_free_list(ssl);
    }

#if defined(DFBR_ALLOC_FAIL) && defined(USE_WOLFSSL_MEMORY)
    wolfSSL_GetAllocators(&mf, &ff, &rf);
    ExpectIntEQ(wolfSSL_SetAllocators(dfbr_malloc, dfbr_free, dfbr_realloc),
            0);
    /* Some ports route XMALLOC past wolfSSL_Malloc. Check injection works. */
    dfbr_skip = 0;
    dfbr_fail = 1;
    p = (byte*)XMALLOC(1, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (p != NULL) {
        XFREE(p, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        injectOk = 0;
    }
    dfbr_fail = 0;
    if (injectOk) {
        EXPECT_TEST(dfbr_alloc_count_cases(ssl, pattern));
        EXPECT_TEST(dfbr_alloc_fail_cases(ssl, pattern));
        /* Random passes with injected allocation failures */
        EXPECT_TEST(dfbr_random_pass(ssl, pattern, 1));
        dfbr_set_auth(ssl, 1);
        EXPECT_TEST(dfbr_random_pass(ssl, pattern, 1));
        dfbr_set_auth(ssl, 0);
    }

    dfbr_skip = 0;
    dfbr_fail = 0;
    dfbr_free_list(ssl);
    wolfSSL_SetAllocators(mf, ff, rf);
#endif

    /* Random passes without failures, plaintext and authenticated */
    EXPECT_TEST(dfbr_random_pass(ssl, pattern, 0));
    dfbr_set_auth(ssl, 1);
    EXPECT_TEST(dfbr_random_pass(ssl, pattern, 0));
    dfbr_set_auth(ssl, 0);
    dfbr_free_list(ssl);

    return EXPECT_RESULT();
}

#else
int test_wolfSSL_DTLS_fragment_buckets(void)
{
    return TEST_SKIPPED;
}
int test_wolfSSL_DTLS_fragment_buckets_random(void)
{
    return TEST_SKIPPED;
}
#endif

int test_wolfSSL_DTLS_msg_list_purge(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_DTLS
    WOLFSSL ssl[1];
    static byte msg[100];
    DtlsMsg* cur = NULL;

    XMEMSET(ssl, 0, sizeof(*ssl));
    XMEMSET(msg, 7, sizeof(msg));
    /* seq 1 partial, seq 2 complete, seq 3 partial */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, msg, 100, certificate, 0, 50, NULL),
            0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 2, msg, 100, certificate, 0, 100, NULL),
            0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 3, msg, 100, certificate, 0, 50, NULL),
            0);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 3);

    /* Nothing is stale yet */
    ssl->keys.dtls_expected_peer_handshake_number = 1;
    wolfssl_local_DtlsMsgListPurge(ssl);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 3);
    /* seq 1 and 2 were processed outside of the list */
    ssl->keys.dtls_expected_peer_handshake_number = 3;
    wolfssl_local_DtlsMsgListPurge(ssl);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(cur = ssl->dtls_rx_msg_list);
    ExpectIntEQ(cur->seq, 3);
    ExpectNull(cur->next);
    DtlsMsgListDelete(ssl->dtls_rx_msg_list, NULL);
    ssl->dtls_rx_msg_list = NULL;
#endif
    return EXPECT_RESULT();
}


int test_wolfSSL_DTLS_msg_list_order(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_DTLS
    WOLFSSL ssl[1];
    static byte msg[100];
    DtlsMsg* cur = NULL;

    XMEMSET(ssl, 0, sizeof(*ssl));
    XMEMSET(msg, 7, sizeof(msg));

    /* Ordered by sequence number across epochs */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 50, msg, 100, server_hello, 0, 100,
            NULL), 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 2, msg, 100, certificate, 0, 50, NULL),
            0);
    ExpectIntEQ(DtlsMsgStore(ssl, 2, 2, msg, 100, certificate, 0, 100, NULL),
            0);
    ExpectIntEQ(DtlsMsgStore(ssl, 2, 7, msg, 100, certificate, 0, 50, NULL),
            0);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 4);
    ExpectNotNull(cur = ssl->dtls_rx_msg_list);
    ExpectIntEQ(cur->seq, 2);
    ExpectIntEQ(cur->epoch, 0);
    ExpectNotNull(cur = cur->next);
    ExpectIntEQ(cur->seq, 2);
    ExpectIntEQ(cur->epoch, 2);
    ExpectNotNull(cur = cur->next);
    ExpectIntEQ(cur->seq, 7);
    ExpectNotNull(cur = cur->next);
    ExpectIntEQ(cur->seq, 50);
    ExpectNull(cur->next);

    /* The complete expected message is found behind a partial one with the
     * same number from another epoch */
    ssl->keys.dtls_expected_peer_handshake_number = 2;
    ExpectNotNull(cur = wolfssl_local_DtlsMsgListNextReady(ssl));
    ExpectIntEQ(cur->epoch, 2);
    ExpectIntEQ(cur->ready, 1);
    ssl->keys.dtls_expected_peer_handshake_number = 7;
    ExpectNull(wolfssl_local_DtlsMsgListNextReady(ssl));
    ssl->keys.dtls_expected_peer_handshake_number = 50;
    ExpectNotNull(cur = wolfssl_local_DtlsMsgListNextReady(ssl));
    ExpectIntEQ(cur->seq, 50);

    DtlsMsgListDelete(ssl->dtls_rx_msg_list, NULL);
    ssl->dtls_rx_msg_list = NULL;
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_DTLS_MTU)
/* A complete in-order message is processed from the record buffer. A partial
 * copy of it stored earlier must not block the list behind it. */
static int test_dtls_stale_partial_head(method_provider method_c,
        method_provider method_s, word32 shSeq, int highSeq)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static byte junk[200];
    const word16 mtu = 1000; /* below the certificate message size */

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(junk, 0x5a, sizeof(junk));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            method_c, method_s), 0);
    /* Fragment the server's certificate so it has to go through the list */
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_s, mtu), WOLFSSL_SUCCESS);

    /* Unauthenticated partial ServerHello */
    ExpectIntEQ(DtlsMsgStore(ssl_c, 0, shSeq, junk, sizeof(junk),
            server_hello, 0, 50, NULL), 0);
    /* Unauthenticated complete entry far ahead */
    if (highSeq) {
        ExpectIntEQ(DtlsMsgStore(ssl_c, 0, 50, junk, sizeof(junk),
                server_hello, 0, sizeof(junk), NULL), 0);
    }
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 1 + (highSeq ? 1 : 0));

    /* The MTU also caps what the server reads. Make sure the ClientHello
     * fits with room for a cookie. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    ExpectIntLE(test_ctx.s_len + 128, mtu);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* The partial copy is purged, and the plaintext entry far ahead goes once
     * the ServerHello is processed */
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

int test_wolfSSL_DTLS_stale_partial_head(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_DTLS_MTU)
#ifndef WOLFSSL_NO_TLS12
    /* ServerHello is seq 1 after the HelloVerifyRequest */
    EXPECT_TEST(test_dtls_stale_partial_head(wolfDTLSv1_2_client_method,
            wolfDTLSv1_2_server_method, 1, 0));
#endif
#ifdef WOLFSSL_DTLS13
    EXPECT_TEST(test_dtls_stale_partial_head(wolfDTLSv1_3_client_method,
            wolfDTLSv1_3_server_method, 0, 0));
    /* An entry far ahead must not hide the messages behind it */
    EXPECT_TEST(test_dtls_stale_partial_head(wolfDTLSv1_3_client_method,
            wolfDTLSv1_3_server_method, 0, 1));
#endif
#endif
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_DTLS
#define RXN_LEN 40

typedef struct rxn_shape {
    byte held[3][2]; /* offset and size of the buckets held */
    byte heldCnt;
    byte off;        /* the new fragment */
    byte sz;
} rxn_shape;

/* msg holds the covered bytes of message 1, with the model's values */
static int rxn_check(const DtlsMsg* msg, const byte* model,
        const byte* covered)
{
    EXPECT_DECLS;
    const DtlsFragBucket* fb;
    word32 covSum = 0;
    word32 sum = 0;
    word32 i;

    for (i = 0; i < RXN_LEN; i++)
        covSum += covered[i];
    ExpectNotNull(msg);
    if (msg == NULL)
        return EXPECT_RESULT();
    ExpectIntEQ(msg->sz, RXN_LEN);
    ExpectIntEQ(msg->bytesReceived, covSum);
    ExpectIntEQ(msg->ready, covSum == RXN_LEN);
    if (msg->ready) {
        ExpectBufEQ(msg->fullMsg, model, RXN_LEN);
    }
    else {
        for (fb = msg->fragBucketList; EXPECT_SUCCESS() && fb != NULL;
                fb = fb->m.m.next) {
            ExpectIntLE(fb->m.m.offset + fb->m.m.sz, RXN_LEN);
            ExpectBufEQ(fb->buf, model + fb->m.m.offset, fb->m.m.sz);
            for (i = fb->m.m.offset; i < fb->m.m.offset + fb->m.m.sz; i++)
                ExpectIntEQ(covered[i], 1);
            sum += fb->m.m.sz;
        }
        ExpectIntEQ(sum, covSum);
    }
    return EXPECT_RESULT();
}

/* Store [off, off + sz) of src as a fragment of message 1. The model follows
 * a fragment that is held. */
static int rxn_store(WOLFSSL* ssl, const byte* src, word32 off, word32 sz,
        byte* model, byte* covered)
{
    int ret = DtlsMsgStore(ssl, 0, 1, src + off, RXN_LEN, certificate, off,
        sz, NULL);

    if (ret == 0) {
        XMEMCPY(model + off, src + off, sz);
        XMEMSET(covered + off, 1, sz);
    }
    return ret;
}

/* One overlap shape, on a partial message and then on the complete one.
 * mode 0: in the clear, the fragment has other bytes: they are held.
 * mode 1: authenticated, the same bytes: harmless.
 * mode 2: authenticated, other bytes: an error where they overlap. */
static int rxn_shape_case(WOLFSSL* ssl, const rxn_shape* s, int mode)
{
    EXPECT_DECLS;
    byte oldp[RXN_LEN];
    byte newp[RXN_LEN];
    byte model[RXN_LEN];
    byte covered[RXN_LEN];
    DtlsMsg* msg = NULL;
    int overlaps = 0;
    int ret;
    word32 i;
    word32 j;

    for (i = 0; i < RXN_LEN; i++) {
        oldp[i] = (byte)(i + 1);
        newp[i] = (byte)(0x80 + i);
    }
    XMEMSET(model, 0, sizeof(model));
    XMEMSET(covered, 0, sizeof(covered));
    dfbr_set_auth(ssl, mode != 0);

    for (i = 0; i < s->heldCnt; i++) {
        ExpectIntEQ(rxn_store(ssl, oldp, s->held[i][0], s->held[i][1], model,
            covered), 0);
    }
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1));
    if (msg != NULL)
        ExpectIntEQ(msg->fragBucketListCount, s->heldCnt);
    for (i = s->off; i < (word32)s->off + s->sz; i++)
        overlaps |= covered[i];

    ret = rxn_store(ssl, mode == 1 ? oldp : newp, s->off, s->sz, model,
        covered);
    if (mode == 2 && overlaps)
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(SEQUENCE_ERROR));
    else
        ExpectIntEQ(ret, 0);
    ExpectIntEQ(rxn_check(msg, model, covered), TEST_SUCCESS);
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes,
        wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list));

    /* The rest of the message: exactly the gaps */
    for (i = 0; i < RXN_LEN; i = j) {
        for (j = i + 1; j < RXN_LEN && covered[j] == covered[i]; j++)
            ;
        if (!covered[i])
            ExpectIntEQ(rxn_store(ssl, oldp, i, j - i, model, covered), 0);
    }
    ExpectIntEQ(rxn_check(msg, model, covered), TEST_SUCCESS);
    if (msg != NULL)
        ExpectIntEQ(msg->ready, 1);

    /* The complete message is numbered after the one expected */
    for (i = 0; i < RXN_LEN; i++)
        newp[i] = (byte)(0x40 + i);
    ret = rxn_store(ssl, mode == 1 ? oldp : newp, s->off, s->sz, model,
        covered);
    if (mode == 2)
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(SEQUENCE_ERROR));
    else
        ExpectIntEQ(ret, 0);
    ExpectIntEQ(rxn_check(msg, model, covered), TEST_SUCCESS);

    dfbr_set_auth(ssl, 0);
    dfbr_free_list(ssl);
    return EXPECT_RESULT();
}

/* Random fragments with random bytes. In the clear the newest bytes are
 * held. Authenticated, a fragment with other bytes than the ones held is an
 * error and changes nothing. */
static int rxn_random_pass(WOLFSSL* ssl, int auth)
{
    EXPECT_DECLS;
    byte src[RXN_LEN];
    byte model[RXN_LEN];
    byte covered[RXN_LEN];
    word32 iter;
    word32 n;
    word32 i;

    dfbr_set_auth(ssl, auth);
    for (iter = 0; EXPECT_SUCCESS() && iter < 500; iter++) {
        XMEMSET(model, 0, sizeof(model));
        XMEMSET(covered, 0, sizeof(covered));
        for (n = 0; EXPECT_SUCCESS() && n < 48; n++) {
            word32 off = dfbr_rand() % (RXN_LEN + 1);
            word32 sz = dfbr_rand() % (RXN_LEN - off + 1);
            int agree = (int)(dfbr_rand() & 1);
            int conflict = 0;
            int ret;

            for (i = 0; i < RXN_LEN; i++) {
                src[i] = (byte)dfbr_rand();
                if (agree && covered[i])
                    src[i] = model[i];
            }
            for (i = off; i < off + sz; i++)
                conflict |= covered[i] && src[i] != model[i];
            ret = rxn_store(ssl, src, off, sz, model, covered);
            if (auth && conflict)
                ExpectIntEQ(ret, WC_NO_ERR_TRACE(SEQUENCE_ERROR));
            else
                ExpectTrue(ret == 0 ||
                        ret == WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
            ExpectIntEQ(rxn_check(DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 1),
                model, covered), TEST_SUCCESS);
            ExpectIntEQ(ssl->dtls_rx_msg_list_bytes,
                wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list));
        }
        if (EXPECT_FAIL())
            printf("Failed at iteration %u fragment %u\n", iter, n);
        dfbr_free_list(ssl);
    }
    dfbr_set_auth(ssl, 0);
    return EXPECT_RESULT();
}
#endif

/* A fragment's bytes go over the ones held, whatever the shape of the
 * overlap. From an authenticated record they must be the same bytes. */
int test_wolfSSL_DTLS_rx_newest_bytes(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_DTLS
    static const rxn_shape shapes[] = {
        /* One bucket, 10-20. The fragment starts before it. */
        { { {10, 10} }, 1,  5,  3 }, /* ends before it */
        { { {10, 10} }, 1,  5,  5 }, /* ends at its start */
        { { {10, 10} }, 1,  5, 10 }, /* ends inside */
        { { {10, 10} }, 1,  5, 15 }, /* ends at its end */
        { { {10, 10} }, 1,  5, 20 }, /* ends past it */
        /* Starts at its start */
        { { {10, 10} }, 1, 10,  5 },
        { { {10, 10} }, 1, 10, 10 },
        { { {10, 10} }, 1, 10, 15 },
        /* Starts inside */
        { { {10, 10} }, 1, 12,  5 },
        { { {10, 10} }, 1, 12,  8 },
        { { {10, 10} }, 1, 12, 13 },
        /* Starts at its end */
        { { {10, 10} }, 1, 20,  5 },
        /* Two buckets, 10-20 and 25-35 */
        { { {10, 10}, {25, 10} }, 2, 20,  5 }, /* the gap */
        { { {10, 10}, {25, 10} }, 2, 15, 15 }, /* inside both */
        { { {10, 10}, {25, 10} }, 2, 15, 10 }, /* up to the second */
        { { {10, 10}, {25, 10} }, 2,  5, 25 }, /* over the first */
        { { {10, 10}, {25, 10} }, 2, 15, 23 }, /* over the second */
        { { {10, 10}, {25, 10} }, 2,  5, 33 }, /* over both */
        { { {10, 10}, {25, 10} }, 2, 10, 25 }, /* exactly both */
        { { {10, 10}, {25, 10} }, 2, 22,  8 }, /* gap into the second */
        { { {10, 10}, {25, 10} }, 2, 22, 13 }, /* gap over the second */
        /* Three buckets, 5-10, 15-20 and 25-30 */
        { { {5, 5}, {15, 5}, {25, 5} }, 3,  8, 19 }, /* over the middle */
        { { {5, 5}, {15, 5}, {25, 5} }, 3,  5, 25 }, /* exactly all */
        { { {5, 5}, {15, 5}, {25, 5} }, 3, 12, 20 }  /* over the last two */
    };
    WOLFSSL ssl[1];
    word32 i;
    int mode;

    XMEMSET(ssl, 0, sizeof(*ssl));
    for (mode = 0; mode <= 2; mode++) {
        for (i = 0; i < sizeof(shapes) / sizeof(shapes[0]); i++) {
            EXPECT_TEST(rxn_shape_case(ssl, &shapes[i], mode));
            if (EXPECT_FAIL()) {
                printf("Failed at shape %u mode %d\n", i, mode);
                break;
            }
        }
    }

    dfbr_rand_state = 0x2468ace1;
    EXPECT_TEST(rxn_random_pass(ssl, 0));
    EXPECT_TEST(rxn_random_pass(ssl, 1));
    dfbr_free_list(ssl);
#endif
    return EXPECT_RESULT();
}

/* What a fragment that contradicts the message held does: an error from an
 * authenticated record, the newest wins in the clear. */
int test_wolfSSL_DTLS_rx_contradiction(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_DTLS
    WOLFSSL ssl[1];
    byte a[30];
    byte b[30];
    byte t[30];
    DtlsMsg* msg = NULL;
    size_t bytes = 0;
    word32 i;

    XMEMSET(ssl, 0, sizeof(*ssl));
    for (i = 0; i < sizeof(a); i++) {
        a[i] = (byte)(i + 1);
        b[i] = (byte)(0x80 + i);
    }

    /* An authenticated contradiction ends the connection */
    dfbr_set_auth(ssl, 1);
    ExpectIntEQ(DtlsMsgStore(ssl, 1, 1, a, 30, certificate, 0, 10, NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 1, 1));
    /* An exact duplicate and an overlap with the same bytes are harmless */
    ExpectIntEQ(DtlsMsgStore(ssl, 1, 1, a, 30, certificate, 0, 10, NULL), 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 1, 1, a + 5, 30, certificate, 5, 10, NULL),
        0);
    ExpectIntEQ(msg->bytesReceived, 15);
    /* Other bytes where the fragment overlaps what is held */
    XMEMCPY(t, a, sizeof(t));
    t[14] ^= 1;
    ExpectIntEQ(DtlsMsgStore(ssl, 1, 1, t + 10, 30, certificate, 10, 10,
        NULL), WC_NO_ERR_TRACE(SEQUENCE_ERROR));
    ExpectIntEQ(msg->bytesReceived, 15);
    /* Bytes not held yet contradict nothing */
    t[14] ^= 1;
    t[19] ^= 1;
    ExpectIntEQ(DtlsMsgStore(ssl, 1, 1, t + 10, 30, certificate, 10, 10,
        NULL), 0);
    ExpectIntEQ(msg->bytesReceived, 20);
    ExpectIntEQ(DtlsMsgStore(ssl, 1, 1, a + 15, 30, certificate, 15, 10,
        NULL), WC_NO_ERR_TRACE(SEQUENCE_ERROR));
    /* Another length, another type */
    ExpectIntEQ(DtlsMsgStore(ssl, 1, 1, a + 20, 31, certificate, 20, 10,
        NULL), WC_NO_ERR_TRACE(SEQUENCE_ERROR));
    ExpectIntEQ(DtlsMsgStore(ssl, 1, 1, a + 20, 30, finished, 20, 10, NULL),
        WC_NO_ERR_TRACE(SEQUENCE_ERROR));
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 1);
    ExpectIntEQ(msg->sz, 30);
    ExpectIntEQ(msg->type, certificate);
    ExpectIntEQ(msg->bytesReceived, 20);
    ExpectIntEQ(msg->fragBucketListCount, 1);
    if (EXPECT_SUCCESS() && (msg->fragBucketList != NULL))
        ExpectBufEQ(msg->fragBucketList->buf, t, 20);
    dfbr_set_auth(ssl, 0);
    dfbr_free_list(ssl);

    /* In the clear a fragment of another message replaces the one held. The
     * list keeps its order and its counts. */
    for (i = 1; i <= 3; i++) {
        ExpectIntEQ(DtlsMsgStore(ssl, 0, i, a, 30, certificate, 0, 10, NULL),
            0);
    }
    bytes = ssl->dtls_rx_msg_list_bytes;
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 2, b, 20, certificate, 5, 5, NULL), 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 3, b, 30, finished, 0, 10, NULL), 0);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 3);
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes, bytes - 5);
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes,
        wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list));
    ExpectNotNull(msg = ssl->dtls_rx_msg_list);
    ExpectIntEQ(msg->seq, 1);
    ExpectIntEQ(msg->sz, 30);
    ExpectNotNull(msg = msg->next);
    ExpectIntEQ(msg->seq, 2);
    ExpectIntEQ(msg->sz, 20);
    ExpectIntEQ(msg->bytesReceived, 5);
    ExpectIntEQ(msg->fragBucketListCount, 1);
    if (msg != NULL && msg->fragBucketList != NULL) {
        ExpectIntEQ(msg->fragBucketList->m.m.offset, 5);
        ExpectBufEQ(msg->fragBucketList->buf, b, 5);
    }
    ExpectNotNull(msg = msg->next);
    ExpectIntEQ(msg->seq, 3);
    ExpectIntEQ(msg->type, finished);
    ExpectIntEQ(msg->bytesReceived, 10);
    ExpectNull(msg->next);

    /* A complete message numbered after the one expected is replaced too */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 4, a, 30, certificate, 0, 30, NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 4));
    ExpectIntEQ(msg->ready, 1);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 4, b, 20, certificate, 0, 5, NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 4));
    ExpectIntEQ(msg->ready, 0);
    ExpectIntEQ(msg->sz, 20);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 4);

    /* The complete message the handshake is processing stays as it is */
    ssl->keys.dtls_expected_peer_handshake_number = 5;
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 5, a, 30, certificate, 0, 30, NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 5));
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 5, b, 20, certificate, 0, 5, NULL),
        WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 5, a, 30, finished, 0, 5, NULL),
        WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 5, b, 30, certificate, 0, 5, NULL),
        WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 5, a, 30, certificate, 0, 5, NULL), 0);
    ExpectPtrEq(DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 5), msg);
    ExpectIntEQ(msg->ready, 1);
    ExpectIntEQ(msg->sz, 30);
    ExpectIntEQ(msg->type, certificate);
    ExpectBufEQ(msg->fullMsg, a, 30);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 5);
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes,
        wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list));
    dfbr_free_list(ssl);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
/* Take the datagrams queued for the client. They are written back to back to
 * flight, their sizes to sizes[]. Returns how many, or -1. */
int test_dtls_take_flight(struct test_memio_ctx* test_ctx, char* flight,
        int flightSz, int* sizes)
{
    int count = test_ctx->c_msg_count;
    int off = 0;
    int i;

    for (i = 0; i < count; i++) {
        sizes[i] = flightSz - off;
        if (test_memio_copy_message(test_ctx, 1, flight + off, &sizes[i],
                i) != 0)
            return -1;
        off += sizes[i];
    }
    test_memio_clear_buffer(test_ctx, 1);
    return count;
}

/* Write body bytes [fragOff, fragOff + fragLen) of the message in the
 * plaintext record at rec as a record of its own, numbered recSeqAdd later.
 * The record has to hold the whole message. Returns its size, or -1. */
int test_dtls_frag_range(const byte* rec, int recSz, word32 fragOff,
        word32 fragLen, word32 recSeqAdd, byte* out, int outSz)
{
    const int hdrSz = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    word32 msgLen;
    word32 recSeq;
    word16 recLen;

    if (recSz < hdrSz)
        return -1;
    ato16(rec + DTLS_RECORD_HEADER_SZ - 2, &recLen);
    ato24(rec + DTLS_RECORD_HEADER_SZ + 1, &msgLen);
    if ((word32)recLen != DTLS_HANDSHAKE_HEADER_SZ + msgLen ||
            recSz < DTLS_RECORD_HEADER_SZ + (int)recLen ||
            fragOff > msgLen || fragLen > msgLen - fragOff ||
            outSz < hdrSz + (int)fragLen)
        return -1;

    XMEMCPY(out, rec, hdrSz);
    /* low 32 bits of the 48-bit record sequence number */
    ato32(rec + DTLS_RECORD_HEADER_SZ - 6, &recSeq);
    c32toa(recSeq + recSeqAdd, out + DTLS_RECORD_HEADER_SZ - 6);
    c16toa((word16)(DTLS_HANDSHAKE_HEADER_SZ + fragLen),
        out + DTLS_RECORD_HEADER_SZ - 2);
    /* fragment_offset and fragment_length follow type(1) length(3) seq(2) */
    c32to24(fragOff, out + DTLS_RECORD_HEADER_SZ + 6);
    c32to24(fragLen, out + DTLS_RECORD_HEADER_SZ + 9);
    XMEMCPY(out + hdrSz, rec + hdrSz + fragOff, fragLen);
    return hdrSz + (int)fragLen;
}

/* Run both sides until the server has sent its first flight, after a cookie
 * exchange when there is one */
int test_dtls_to_server_flight(struct test_memio_ctx* test_ctx,
        WOLFSSL* ssl_c, WOLFSSL* ssl_s)
{
    EXPECT_DECLS;
    int i;

    for (i = 0; i < 4 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        if (ssl_s->options.dtlsStateful && test_ctx->c_len > 0)
            break;
    }
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
    ExpectIntGT(test_ctx->c_len, 0);
    return EXPECT_RESULT();
}

/* Give the client a plaintext record with body bytes [fragOff, fragOff +
 * fragLen) of a planted ServerHello of msgLen bytes, numbered msgSeq. hdr is
 * a plaintext record of the server: the planted one is numbered recSeqAdd
 * later. */
static int test_dtls_rx_plant(struct test_memio_ctx* test_ctx, WOLFSSL* ssl_c,
        const byte* hdr, word32 msgLen, word16 msgSeq, word32 fragOff,
        word32 fragLen, word32 recSeqAdd)
{
    EXPECT_DECLS;
    static byte rec[TEST_MEMIO_BUF_SZ];
    word32 recSeq = 0;
    int idx = DTLS_RECORD_HEADER_SZ;

    ExpectIntLE(DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + fragLen,
        sizeof(rec));
    if (EXPECT_SUCCESS()) {
        XMEMCPY(rec, hdr, DTLS_RECORD_HEADER_SZ);
        /* low 32 bits of the 48-bit record sequence number */
        ato32(hdr + DTLS_RECORD_HEADER_SZ - 6, &recSeq);
        c32toa(recSeq + recSeqAdd, rec + DTLS_RECORD_HEADER_SZ - 6);
        c16toa((word16)(DTLS_HANDSHAKE_HEADER_SZ + fragLen),
            rec + DTLS_RECORD_HEADER_SZ - 2);
        rec[idx++] = server_hello;
        c32to24(msgLen, rec + idx);
        idx += 3;
        c16toa(msgSeq, rec + idx);
        idx += 2;
        c32to24(fragOff, rec + idx);
        idx += 3;
        c32to24(fragLen, rec + idx);
        idx += 3;
        XMEMSET(rec + idx, 0x5a, fragLen);
        idx += (int)fragLen;
    }
    ExpectIntEQ(test_memio_inject_message(test_ctx, 1, (const char*)rec, idx),
        0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    return EXPECT_RESULT();
}

/* A client holds a planted fragment of a ServerHello of another length. The
 * genuine ServerHello comes in fragments: the first one replaces the planted
 * message and the handshake completes. */
static int test_dtls_rx_sh_replaced(method_provider method_c,
        method_provider method_s)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static char flight[TEST_MEMIO_BUF_SZ];
    static byte frag[TEST_MEMIO_BUF_SZ];
    int sizes[TEST_MEMIO_MAX_MSGS];
    byte data[4];
    byte buf[8];
    word32 shBody = 0;
    word32 first = 0;
    word16 shSeq = 0;
    int whole = 0;
    int shSz = 0;
    int count = 0;
    int off = 0;
    int n = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(sizes, 0, sizeof(sizes));
    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(test_dtls_to_server_flight(&test_ctx, ssl_c, ssl_s),
        TEST_SUCCESS);

    /* The flight. Its first record starts the ServerHello. */
    ExpectIntGT(count = test_dtls_take_flight(&test_ctx, flight,
        (int)sizeof(flight), sizes), 0);
    ExpectIntGT(sizes[0], DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ);
    ExpectIntEQ((byte)flight[0], handshake);
    ExpectIntEQ((byte)flight[DTLS_RECORD_HEADER_SZ], server_hello);
    if (EXPECT_SUCCESS()) {
        ato24((const byte*)flight + DTLS_RECORD_HEADER_SZ + 1, &shBody);
        ato16((const byte*)flight + DTLS_RECORD_HEADER_SZ + 4, &shSeq);
        ato24((const byte*)flight + DTLS_RECORD_HEADER_SZ + 9, &first);
        shSz = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + (int)first;
    }
    ExpectIntGT(shBody, 20);
    /* A ServerHello the server sent whole is cut in two here */
    whole = first == shBody;
    if (whole)
        first = shBody / 2;

    /* Anyone can send the client the start of a longer ServerHello */
    ExpectIntEQ(test_dtls_rx_plant(&test_ctx, ssl_c, (const byte*)flight,
        shBody + 1, shSeq, 0, 10, 1000), TEST_SUCCESS);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(ssl_c->dtls_rx_msg_list);
    if (ssl_c->dtls_rx_msg_list != NULL) {
        ExpectIntEQ(ssl_c->dtls_rx_msg_list->sz, shBody + 1);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list->bytesReceived, 10);
    }

    /* The first fragment of the genuine one replaces it */
    if (EXPECT_SUCCESS() && whole) {
        n = test_dtls_frag_range((const byte*)flight, sizes[0], 0, first, 0,
            frag, (int)sizeof(frag));
    }
    else if (EXPECT_SUCCESS()) {
        /* As the server fragmented it */
        n = shSz;
        XMEMCPY(frag, flight, (size_t)n);
    }
    ExpectIntGT(n, 0);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)frag, n),
        0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(ssl_c->dtls_rx_msg_list);
    if (ssl_c->dtls_rx_msg_list != NULL) {
        ExpectIntEQ(ssl_c->dtls_rx_msg_list->sz, shBody);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list->bytesReceived, first);
    }
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes,
        wolfssl_local_DtlsMsgListRetainedBytes(ssl_c->dtls_rx_msg_list));
    ExpectIntEQ(ssl_c->msgsReceived.got_server_hello, 0);

    /* The rest of the ServerHello and of the flight */
    if (EXPECT_SUCCESS() && whole) {
        ExpectIntGT(n = test_dtls_frag_range((const byte*)flight, sizes[0],
            first, shBody - first, 1, frag, (int)sizeof(frag)), 0);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)frag,
            n), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_c->msgsReceived.got_server_hello, 1);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes, 0);
    }
    if (EXPECT_SUCCESS() && sizes[0] > shSz) {
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight + shSz,
            sizes[0] - shSz), 0);
    }
    off = sizes[0];
    for (i = 1; EXPECT_SUCCESS() && i < count; i++) {
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight + off,
            sizes[i]), 0);
        off += sizes[i];
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->msgsReceived.got_server_hello, 1);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes, 0);
    ExpectIntEQ(wolfSSL_write(ssl_s, data, (int)sizeof(data)),
        (int)sizeof(data));
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
        (int)sizeof(data));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* On a connected object, whose records authenticate, DtlsMsgStore() is called
 * as the handshake code calls it: a fragment that contradicts the message
 * held is an error that ends the connection, one that agrees is harmless. */
static int test_dtls_rx_store_auth(method_provider method_c,
        method_provider method_s)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    DtlsMsg* msg = NULL;
    byte a[32];
    byte t[32];
    word16 epoch = 0;
    int ret = 0;
    word32 i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    for (i = 0; i < sizeof(a); i++)
        a[i] = (byte)(i + 1);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    /* Before the handshake nothing authenticates: the fragment that
     * contradicts replaces the message held */
    ExpectIntEQ(DtlsMsgStore(ssl_s, 0, 20, a, 32, certificate, 0, 16,
        ssl_s->heap), 0);
    ExpectIntEQ(DtlsMsgStore(ssl_s, 0, 20, a, 33, certificate, 0, 16,
        ssl_s->heap), 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 1);
    dfbr_free_list(ssl_s);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (EXPECT_SUCCESS()) {
        epoch = ssl_s->keys.curEpoch;
#ifdef WOLFSSL_DTLS13
        if (ssl_s->options.tls1_3)
            epoch = (word16)w64GetLow32(ssl_s->keys.curEpoch64);
#endif
    }
    /* The last record the server read is protected */
    ExpectIntNE(epoch, 0);

    ExpectIntEQ(DtlsMsgStore(ssl_s, epoch, 20, a, 32, certificate, 0, 16,
        ssl_s->heap), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl_s->dtls_rx_msg_list, epoch, 20));
    /* An exact duplicate, an overlap with the same bytes */
    ExpectIntEQ(DtlsMsgStore(ssl_s, epoch, 20, a, 32, certificate, 0, 16,
        ssl_s->heap), 0);
    ExpectIntEQ(DtlsMsgStore(ssl_s, epoch, 20, a + 8, 32, certificate, 8, 16,
        ssl_s->heap), 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 1);
    /* An overlap with another byte */
    XMEMCPY(t, a, sizeof(t));
    t[23] ^= 1;
    ret = DtlsMsgStore(ssl_s, epoch, 20, t + 16, 32, certificate, 16, 16,
        ssl_s->heap);
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(SEQUENCE_ERROR));
    /* Another length, another type */
    ret = DtlsMsgStore(ssl_s, epoch, 20, a + 24, 33, certificate, 24, 8,
        ssl_s->heap);
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(SEQUENCE_ERROR));
    ret = DtlsMsgStore(ssl_s, epoch, 20, a + 24, 32, certificate_verify, 24,
        8, ssl_s->heap);
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(SEQUENCE_ERROR));
    /* Nothing of the message held changed */
    if (msg != NULL) {
        ExpectIntEQ(msg->sz, 32);
        ExpectIntEQ(msg->type, certificate);
        ExpectIntEQ(msg->bytesReceived, 24);
        ExpectIntEQ(msg->fragBucketListCount, 1);
        if (msg->fragBucketList != NULL)
            ExpectBufEQ(msg->fragBucketList->buf, a, 24);
    }
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_DTLS_MTU) && (defined(WOLFSSL_DTLS13) || \
    (!defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION)))
/* The client holds the first fragment of a protected message of the server's
 * flight, and the server resends the flight: the fragment arrives again.
 * kind 0: nothing else, the duplicate is harmless.
 * kind 1: a byte the client holds differs.
 * kind 2: the message the client holds has another length.
 * kind 3: it has another type.
 * scr: the flight of a DTLS 1.2 renegotiation, which is protected. */
static int test_dtls_rx_auth_resend(method_provider method_c,
        method_provider method_s, int scr, int kind)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static char flight[TEST_MEMIO_BUF_SZ];
    int sizes[TEST_MEMIO_MAX_MSGS];
    const word16 mtu = 1000; /* below the certificate message size */
    DtlsMsg* held = NULL;
    byte junk[8];
    byte data[4];
    byte buf[8];
    int count = 0;
    int off = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(junk, 0x5a, sizeof(junk));
    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    if (scr) {
#ifdef HAVE_SECURE_RENEGOTIATION
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_s, mtu), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntGT(test_ctx.c_len, 0);
#endif
    }
    else {
        /* Fragment the server's certificate. The MTU also caps what the
         * server reads, so the client gets it too: its default MTU is the
         * record size in a WOLFSSL_SCTP build. The ClientHello then fits
         * with room for a cookie. */
        ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c, mtu), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_s, mtu), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntLE(test_ctx.s_len + 128, mtu);
        ExpectIntEQ(test_dtls_to_server_flight(&test_ctx, ssl_c, ssl_s),
            TEST_SUCCESS);
    }

    /* The client reads the flight up to the first protected fragment it has
     * to hold */
    ExpectIntGT(count = test_dtls_take_flight(&test_ctx, flight,
        (int)sizeof(flight), sizes), 1);
    for (i = 0; EXPECT_SUCCESS() && i < count && held == NULL; i++) {
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight + off,
            sizes[i]), 0);
        off += sizes[i];
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        held = ssl_c->dtls_rx_msg_list;
        if (held != NULL && held->epoch == 0)
            held = NULL;
    }
    ExpectNotNull(held);
    if (held != NULL) {
        ExpectIntNE(held->epoch, 0);
        ExpectIntEQ(held->ready, 0);
        ExpectIntGT(held->bytesReceived, 8);
        ExpectNotNull(held->fragBucketList);
        ExpectNull(held->next);
    }

    if (EXPECT_SUCCESS() && kind == 1) {
        held->fragBucketList->buf[0] ^= 1;
    }
    else if (EXPECT_SUCCESS() && kind >= 2) {
        /* Another message in its place, stored as the handshake code does */
        word16 epoch = held->epoch;
        word32 seq = held->seq;
        word32 sz = held->sz;
        byte type = held->type;

        if (kind == 2)
            sz++;
        else
            type = (byte)(type == certificate ? certificate_verify :
                certificate);
        DtlsMsgListDelete(ssl_c->dtls_rx_msg_list, ssl_c->heap);
        ssl_c->dtls_rx_msg_list = NULL;
        ssl_c->dtls_rx_msg_list_sz = 0;
        ssl_c->dtls_rx_msg_list_bytes = 0;
        ExpectIntEQ(DtlsMsgStore(ssl_c, epoch, seq, junk, sz, type, 0,
            (word32)sizeof(junk), ssl_c->heap), 0);
    }

    /* Nothing of the client reaches the server, which resends its flight */
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);
#ifdef WOLFSSL_DTLS13
    if (wolfSSL_dtls13_use_quick_timeout(ssl_s))
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntGT(test_ctx.c_len, 0);

    if (kind == 0) {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes, 0);
        ExpectIntEQ(wolfSSL_write(ssl_s, data, (int)sizeof(data)),
            (int)sizeof(data));
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
            (int)sizeof(data));
    }
    else {
#ifdef WOLFSSL_EXTRA_ALERTS
        WOLFSSL_ALERT_HISTORY h;
#endif

        /* The handshake ends on the fragment that contradicts */
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1),
            WC_NO_ERR_TRACE(SEQUENCE_ERROR));
#ifdef WOLFSSL_EXTRA_ALERTS
        /* As for a peer that exceeds the receive budget */
        XMEMSET(&h, 0, sizeof(h));
        ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
        ExpectIntEQ(h.last_tx.level, alert_fatal);
        ExpectIntEQ(h.last_tx.code, handshake_failure);
#endif
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1),
            WC_NO_ERR_TRACE(SEQUENCE_ERROR));
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* In the clear the newest wins: a planted message of another length does not
 * block the genuine one. */
int test_wolfSSL_DTLS_rx_plaintext_replaced(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
#ifndef WOLFSSL_NO_TLS12
    EXPECT_TEST(test_dtls_rx_sh_replaced(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method));
#endif
#ifdef WOLFSSL_DTLS13
    EXPECT_TEST(test_dtls_rx_sh_replaced(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method));
#endif
#endif
    return EXPECT_RESULT();
}

/* An authenticated peer that contradicts what it sent before is broken: the
 * handshake ends. What it repeats is harmless. */
int test_wolfSSL_DTLS_rx_auth_contradiction(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
#if defined(WOLFSSL_DTLS_MTU)
    int kind;
#endif

#ifndef WOLFSSL_NO_TLS12
    EXPECT_TEST(test_dtls_rx_store_auth(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method));
#endif
#ifdef WOLFSSL_DTLS13
    EXPECT_TEST(test_dtls_rx_store_auth(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method));
#endif
#if defined(WOLFSSL_DTLS_MTU)
    for (kind = 0; kind <= 3; kind++) {
#if !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION)
        EXPECT_TEST(test_dtls_rx_auth_resend(wolfDTLSv1_2_client_method,
            wolfDTLSv1_2_server_method, 1, kind));
#endif
#ifdef WOLFSSL_DTLS13
        EXPECT_TEST(test_dtls_rx_auth_resend(wolfDTLSv1_3_client_method,
            wolfDTLSv1_3_server_method, 0, kind));
#endif
        if (EXPECT_FAIL()) {
            printf("Failed at kind %d\n", kind);
            break;
        }
    }
#endif
#endif
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_DTLS
/* Whether the receive list holds the plaintext message seq */
static int rxe_held(WOLFSSL* ssl, word32 seq)
{
    return DtlsMsgFind(ssl->dtls_rx_msg_list, 0, seq) != NULL;
}

/* Fill the list with the plaintext messages 1 to 4, q bytes each. They gain
 * their last byte in the order 3, 1, 4, 2. */
static int rxe_fill(WOLFSSL* ssl, const byte* data, word32 q)
{
    EXPECT_DECLS;
    static const word32 order[4] = { 3, 1, 4, 2 };
    const size_t base = TEST_DTLS_MSG_RETAINS(0, 1, 0);
    word32 i;

    for (i = 1; i <= 4; i++) {
        ExpectIntEQ(DtlsMsgStore(ssl, 0, i, data, q + 200, certificate, 0,
            q - 1, NULL), 0);
    }
    for (i = 0; i < 4; i++) {
        ExpectIntEQ(DtlsMsgStore(ssl, 0, order[i], data, q + 200, certificate,
            q - 1, 1, NULL), 0);
    }
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 4);
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes, 4 * (base + q));
    return EXPECT_RESULT();
}
#endif

/* A plaintext fragment the list has no room for evicts the plaintext messages
 * that least recently gained bytes: never the one the handshake waits for,
 * its own, or one from an authenticated epoch. */
int test_wolfSSL_DTLS_rx_evict(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_DTLS
    const size_t base = TEST_DTLS_MSG_RETAINS(0, 1, 0);
    /* A quarter of the list, and all of it */
    const word32 q = (word32)(WOLFSSL_DTLS_RX_MAX_BYTES / 4 - base);
    const word32 full = (word32)(WOLFSSL_DTLS_RX_MAX_BYTES - base);
    WOLFSSL ssl[1];
    byte* data = NULL;
    DtlsMsg* msg = NULL;
    word32 i;
    int wrap;

    ExpectNotNull(data = (byte*)XMALLOC(WOLFSSL_DTLS_RX_MAX_BYTES, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (data == NULL)
        return EXPECT_RESULT();
    XMEMSET(data, 0x5a, WOLFSSL_DTLS_RX_MAX_BYTES);
    XMEMSET(ssl, 0, sizeof(*ssl));

    /* The least recently used goes first, also across a wrap of the counter */
    for (wrap = 0; wrap < 2 && EXPECT_SUCCESS(); wrap++) {
        ssl->dtls_rx_msg_list_stamp = wrap ? 0xFFFFFFFAU : 0;
        ExpectIntEQ(rxe_fill(ssl, data, q), TEST_SUCCESS);
        /* A duplicate adds no bytes: 3 stays the least recently used */
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 3, data, q + 200, certificate, 0, q,
            NULL), 0);
        /* A fragment of message 0, which the handshake waits for */
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, q + 200, certificate, 0, q,
            NULL), 0);
        ExpectIntEQ(rxe_held(ssl, 3), 0);
        ExpectIntEQ(rxe_held(ssl, 1) && rxe_held(ssl, 4) && rxe_held(ssl, 2),
            1);
        ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 4);
        /* Three planted messages more: 1, 4 and 2 go, in that order */
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 5, data, q + 200, certificate, 0, q,
            NULL), 0);
        ExpectIntEQ(rxe_held(ssl, 1), 0);
        ExpectIntEQ(rxe_held(ssl, 4) && rxe_held(ssl, 2), 1);
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 6, data, q + 200, certificate, 0, q,
            NULL), 0);
        ExpectIntEQ(rxe_held(ssl, 4), 0);
        ExpectIntEQ(rxe_held(ssl, 2), 1);
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 7, data, q + 200, certificate, 0, q,
            NULL), 0);
        ExpectIntEQ(rxe_held(ssl, 2), 0);
        /* Then the ones that came for them, never the one waited for */
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 8, data, q + 200, certificate, 0, q,
            NULL), 0);
        ExpectIntEQ(rxe_held(ssl, 5), 0);
        ExpectIntEQ(rxe_held(ssl, 0) && rxe_held(ssl, 6) && rxe_held(ssl, 7) &&
            rxe_held(ssl, 8), 1);
        ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 4);
        ExpectIntEQ(ssl->dtls_rx_msg_list_bytes,
            wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list));
        ExpectIntLE(ssl->dtls_rx_msg_list_bytes, WOLFSSL_DTLS_RX_MAX_BYTES);
        dfbr_free_list(ssl);
    }

    /* The message the fragment belongs to is never evicted: 3 grows, the
     * next least recently used goes */
    ExpectIntEQ(rxe_fill(ssl, data, q), TEST_SUCCESS);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 3, data, q + 200, certificate, q, 100,
        NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 3));
    if (msg != NULL)
        ExpectIntEQ(msg->bytesReceived, q + 100);
    ExpectIntEQ(rxe_held(ssl, 1), 0);
    ExpectIntEQ(rxe_held(ssl, 4) && rxe_held(ssl, 2), 1);
    dfbr_free_list(ssl);

    /* A fragment that replaces a message evicts for what it needs more */
    ExpectIntEQ(rxe_fill(ssl, data, q), TEST_SUCCESS);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 2, data, q + 300, certificate, 0, q + 50,
        NULL), 0);
    ExpectNotNull(msg = DtlsMsgFind(ssl->dtls_rx_msg_list, 0, 2));
    if (msg != NULL) {
        ExpectIntEQ(msg->sz, q + 300);
        ExpectIntEQ(msg->bytesReceived, q + 50);
    }
    ExpectIntEQ(rxe_held(ssl, 3), 0);
    ExpectIntEQ(rxe_held(ssl, 1) && rxe_held(ssl, 4), 1);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 3);
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes,
        wolfssl_local_DtlsMsgListRetainedBytes(ssl->dtls_rx_msg_list));
    dfbr_free_list(ssl);

    /* The message the handshake waits for is never evicted, also as the
     * least recently used of all */
    for (i = 0; i < 4; i++) {
        ExpectIntEQ(DtlsMsgStore(ssl, 0, i, data, q + 200, certificate, 0, q,
            NULL), 0);
    }
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 4, data, q + 200, certificate, 0, q,
        NULL), 0);
    ExpectIntEQ(rxe_held(ssl, 1), 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 5, data, q + 200, certificate, 0, q,
        NULL), 0);
    ExpectIntEQ(rxe_held(ssl, 2), 0);
    ExpectIntEQ(rxe_held(ssl, 0) && rxe_held(ssl, 3) && rxe_held(ssl, 4) &&
        rxe_held(ssl, 5), 1);
    dfbr_free_list(ssl);
    /* With nothing else to evict the fragment is dropped, as before */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, full + 1, certificate, 0, full,
        NULL), 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, data, 1, certificate, 0, 1, NULL),
        WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 0, data, full + 1, certificate, full, 1,
        NULL), WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 1);
    ExpectIntEQ(rxe_held(ssl, 0), 1);
    dfbr_free_list(ssl);

    /* A message from an authenticated epoch is never evicted */
    dfbr_set_auth(ssl, 1);
    ExpectIntEQ(DtlsMsgStore(ssl, 2, 1, data, q + 200, certificate, 0, q,
        NULL), 0);
    dfbr_set_auth(ssl, 0);
    for (i = 2; i <= 4; i++) {
        ExpectIntEQ(DtlsMsgStore(ssl, 0, i, data, q + 200, certificate, 0, q,
            NULL), 0);
    }
    for (i = 5; i <= 8; i++) {
        ExpectIntEQ(DtlsMsgStore(ssl, 0, i, data, q + 200, certificate, 0, q,
            NULL), 0);
        /* The plaintext message stored three before it went */
        ExpectIntEQ(rxe_held(ssl, i - 3), 0);
        ExpectIntEQ(rxe_held(ssl, i - 2), 1);
        ExpectNotNull(DtlsMsgFind(ssl->dtls_rx_msg_list, 2, 1));
        ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 4);
    }
    dfbr_free_list(ssl);
    /* With only such a message held the fragment is dropped */
    dfbr_set_auth(ssl, 1);
    ExpectIntEQ(DtlsMsgStore(ssl, 2, 1, data, full + 1, certificate, 0, full,
        NULL), 0);
    dfbr_set_auth(ssl, 0);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 2, data, 1, certificate, 0, 1, NULL),
        WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectNotNull(DtlsMsgFind(ssl->dtls_rx_msg_list, 2, 1));
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 1);
    dfbr_free_list(ssl);

    /* An authenticated fragment evicts nothing: out of room is its error */
    ExpectIntEQ(rxe_fill(ssl, data, q), TEST_SUCCESS);
    dfbr_set_auth(ssl, 1);
    ExpectIntEQ(DtlsMsgStore(ssl, 2, 9, data, q + 200, certificate, 0, q,
        NULL), WC_NO_ERR_TRACE(DTLS_TOO_MANY_FRAGMENTS_E));
    dfbr_set_auth(ssl, 0);
    ExpectIntEQ(ssl->dtls_rx_msg_list_sz, 4);
    ExpectIntEQ(rxe_held(ssl, 1) && rxe_held(ssl, 2) && rxe_held(ssl, 3) &&
        rxe_held(ssl, 4), 1);
    dfbr_free_list(ssl);

    /* A fragment over the bucket cap is dropped before anything is evicted */
    for (i = 0; i < DTLS_FRAG_POOL_SZ; i++) {
        ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, data, 4 * DTLS_FRAG_POOL_SZ,
            certificate, 4 * i, 1, NULL), 0);
    }
    i = (word32)(WOLFSSL_DTLS_RX_MAX_BYTES - ssl->dtls_rx_msg_list_bytes -
        base);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 2, data, i + 1, certificate, 0, i, NULL),
        0);
    ExpectIntEQ(ssl->dtls_rx_msg_list_bytes, WOLFSSL_DTLS_RX_MAX_BYTES);
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, data, 4 * DTLS_FRAG_POOL_SZ,
        certificate, 2, 1, NULL), WC_NO_ERR_TRACE(DTLS_MSG_STORE_DROPPED));
    ExpectIntEQ(rxe_held(ssl, 2), 1);
    /* One that touches a bucket is taken, and evicts for its byte */
    ExpectIntEQ(DtlsMsgStore(ssl, 0, 1, data, 4 * DTLS_FRAG_POOL_SZ,
        certificate, 1, 1, NULL), 0);
    ExpectIntEQ(rxe_held(ssl, 2), 0);
    ExpectIntEQ(rxe_held(ssl, 1), 1);
    dfbr_free_list(ssl);

    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
/* The receive list of a client fills with planted plaintext messages numbered
 * after the ServerHello. They make room for the genuine one, the least
 * recently used first, and the handshake completes.
 * expectedFirst: the first fragment of the ServerHello is held before them.
 * It is the least recently used message of all and stays. */
static int test_dtls_rx_evict_hs(method_provider method_c,
        method_provider method_s, int expectedFirst)
{
    EXPECT_DECLS;
    const size_t base = TEST_DTLS_MSG_RETAINS(0, 1, 0);
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static char flight[TEST_MEMIO_BUF_SZ];
    static byte frag[TEST_MEMIO_BUF_SZ];
    int sizes[TEST_MEMIO_MAX_MSGS];
    const byte* sh = (const byte*)flight;
    const DtlsMsg* msg = NULL;
    byte data[4];
    byte buf[8];
    word32 shBody = 0;
    word32 first = 0;
    word16 shSeq = 0;
    word32 plantSz = 0; /* bytes a planted message holds */
    word32 total = 0;   /* planted messages */
    word32 goneAt = 0;  /* the first one evicted */
    word32 gone = 0;    /* how many are evicted */
    word32 k;
    int whole = 0;
    int shSz = 0;
    int count = 0;
    int off = 0;
    int n = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(sizes, 0, sizeof(sizes));
    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(test_dtls_to_server_flight(&test_ctx, ssl_c, ssl_s),
        TEST_SUCCESS);

    /* The flight. Its first record starts the ServerHello. */
    ExpectIntGT(count = test_dtls_take_flight(&test_ctx, flight,
        (int)sizeof(flight), sizes), 0);
    ExpectIntGT(sizes[0], DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ);
    ExpectIntEQ(sh[0], handshake);
    ExpectIntEQ(sh[DTLS_RECORD_HEADER_SZ], server_hello);
    if (EXPECT_SUCCESS()) {
        ato24(sh + DTLS_RECORD_HEADER_SZ + 1, &shBody);
        ato16(sh + DTLS_RECORD_HEADER_SZ + 4, &shSeq);
        ato24(sh + DTLS_RECORD_HEADER_SZ + 9, &first);
        shSz = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + (int)first;
    }
    ExpectIntGT(shBody, 20);
    /* A ServerHello the server sent whole is cut in two here */
    whole = first == shBody;
    if (whole)
        first = shBody / 2;
    /* Its first fragment */
    if (EXPECT_SUCCESS() && whole) {
        n = test_dtls_frag_range(sh, sizes[0], 0, first, 0, frag,
            (int)sizeof(frag));
    }
    else if (EXPECT_SUCCESS()) {
        n = shSz;
        XMEMCPY(frag, flight, (size_t)n);
    }
    ExpectIntGT(n, 0);

    if (expectedFirst) {
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)frag,
            n), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 1);
        /* Five planted messages more than the list has room for beside it,
         * each as big as that fragment: the five oldest go */
        plantSz = first;
        total = (word32)((WOLFSSL_DTLS_RX_MAX_BYTES - base - first) /
            (base + plantSz)) + 5;
        for (k = 0; k < total && EXPECT_SUCCESS(); k++) {
            ExpectIntEQ(test_dtls_rx_plant(&test_ctx, ssl_c, sh,
                plantSz + 100, (word16)(shSeq + 50 + k), 0, plantSz,
                1000 + k), TEST_SUCCESS);
        }
        gone = 5;
    }
    else {
        /* As many planted messages as the list has room for, each as big as
         * the fragment to come. The two oldest gain a byte after the others
         * and the last one is two bytes short, so the list is full. */
        plantSz = first;
        total = (word32)(WOLFSSL_DTLS_RX_MAX_BYTES / (base + plantSz));
        ExpectIntGT(total, 5);
        ExpectIntGT(plantSz, 2);
        for (k = 0; k + 1 < total && EXPECT_SUCCESS(); k++) {
            ExpectIntEQ(test_dtls_rx_plant(&test_ctx, ssl_c, sh,
                plantSz + 100, (word16)(shSeq + 50 + k), 0, plantSz,
                1000 + k), TEST_SUCCESS);
        }
        ExpectIntEQ(test_dtls_rx_plant(&test_ctx, ssl_c, sh, plantSz + 100,
            (word16)(shSeq + 50), plantSz, 1, 1000 + total), TEST_SUCCESS);
        ExpectIntEQ(test_dtls_rx_plant(&test_ctx, ssl_c, sh, plantSz + 100,
            (word16)(shSeq + 51), plantSz, 1, 1001 + total), TEST_SUCCESS);
        ExpectIntEQ(test_dtls_rx_plant(&test_ctx, ssl_c, sh, plantSz + 100,
            (word16)(shSeq + 50 + total - 1), 0, plantSz - 2, 1002 + total),
            TEST_SUCCESS);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, total);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes, total * (base + plantSz));

        /* The fragment needs the room of one: the third goes, which is the
         * least recently used now */
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)frag,
            n), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        goneAt = 2;
        gone = 1;
    }

    /* The fragment of the ServerHello is held, and every planted message but
     * the least recently used ones */
    ExpectNotNull(msg = DtlsMsgFind(ssl_c->dtls_rx_msg_list, 0, shSeq));
    if (msg != NULL) {
        ExpectIntEQ(msg->sz, shBody);
        ExpectIntEQ(msg->bytesReceived, first);
    }
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, total - gone + 1);
    for (k = 0; k < total && EXPECT_SUCCESS(); k++) {
        ExpectIntEQ(DtlsMsgFind(ssl_c->dtls_rx_msg_list, 0,
            (word32)shSeq + 50 + k) != NULL, k < goneAt || k >= goneAt + gone);
    }
    ExpectIntLE(ssl_c->dtls_rx_msg_list_bytes, WOLFSSL_DTLS_RX_MAX_BYTES);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes,
        wolfssl_local_DtlsMsgListRetainedBytes(ssl_c->dtls_rx_msg_list));
    ExpectIntEQ(ssl_c->msgsReceived.got_server_hello, 0);

    /* The rest of the ServerHello and of the flight */
    if (EXPECT_SUCCESS() && whole) {
        ExpectIntGT(n = test_dtls_frag_range(sh, sizes[0], first,
            shBody - first, 1, frag, (int)sizeof(frag)), 0);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)frag,
            n), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_c->msgsReceived.got_server_hello, 1);
    }
    if (EXPECT_SUCCESS() && sizes[0] > shSz) {
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight + shSz,
            sizes[0] - shSz), 0);
    }
    off = sizes[0];
    for (i = 1; EXPECT_SUCCESS() && i < count; i++) {
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight + off,
            sizes[i]), 0);
        off += sizes[i];
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->msgsReceived.got_server_hello, 1);
    ExpectIntEQ(wolfSSL_write(ssl_s, data, (int)sizeof(data)),
        (int)sizeof(data));
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)),
        (int)sizeof(data));
    /* DTLS 1.2 keeps the planted messages until the handshake resources are
     * freed, on the first application data */
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A client holds as many fragments of a planted plaintext message as a
 * message has buckets. DtlsMsgStore() drops one more: that ends nothing, the
 * fragment is not held or acknowledged, and the handshake completes. */
static int test_dtls_rx_dropped_hs(method_provider method_c,
        method_provider method_s)
{
    EXPECT_DECLS;
    const word32 msgLen = 4 * (word32)DTLS_FRAG_POOL_SZ + 4;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static char flight[TEST_MEMIO_BUF_SZ];
    int sizes[TEST_MEMIO_MAX_MSGS];
    const byte* sh = (const byte*)flight;
    const DtlsMsg* msg = NULL;
    size_t bytes = 0;
    word16 seq = 0;
    word32 k;
    int count = 0;
    int off = 0;
    int i;
#ifdef WOLFSSL_DTLS13
    int acked = 0;
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    ExpectIntEQ(test_dtls_to_server_flight(&test_ctx, ssl_c, ssl_s),
        TEST_SUCCESS);
    ExpectIntGT(count = test_dtls_take_flight(&test_ctx, flight,
        (int)sizeof(flight), sizes), 0);
    ExpectIntGT(sizes[0], DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ);
    if (EXPECT_SUCCESS()) {
        ato16(sh + DTLS_RECORD_HEADER_SZ + 4, &seq);
        seq = (word16)(seq + 50);
    }

    for (k = 0; k < (word32)DTLS_FRAG_POOL_SZ && EXPECT_SUCCESS(); k++) {
        ExpectIntEQ(test_dtls_rx_plant(&test_ctx, ssl_c, sh, msgLen, seq,
            4 * k, 1, 1000 + k), TEST_SUCCESS);
    }
    ExpectNotNull(msg = DtlsMsgFind(ssl_c->dtls_rx_msg_list, 0, seq));
    if (msg != NULL)
        ExpectIntEQ(msg->fragBucketListCount, DTLS_FRAG_POOL_SZ);
    if (EXPECT_SUCCESS()) {
        bytes = ssl_c->dtls_rx_msg_list_bytes;
#ifdef WOLFSSL_DTLS13
        acked = ssl_c->dtls13Rtx.seenRecordsCount;
#endif
    }

    /* One bucket more than a message has */
    ExpectIntEQ(test_dtls_rx_plant(&test_ctx, ssl_c, sh, msgLen, seq,
        4 * (word32)DTLS_FRAG_POOL_SZ + 2, 1, 2000), TEST_SUCCESS);
    ExpectPtrEq(DtlsMsgFind(ssl_c->dtls_rx_msg_list, 0, seq), msg);
    if (msg != NULL)
        ExpectIntEQ(msg->fragBucketListCount, DTLS_FRAG_POOL_SZ);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes, bytes);
    ExpectIntEQ(test_ctx.s_len, 0);
#ifdef WOLFSSL_DTLS13
    if (ssl_c != NULL && ssl_c->version.minor == DTLSv1_3_MINOR) {
        /* Each fragment held is acknowledged, the dropped one is not */
        ExpectIntGE(acked, DTLS_FRAG_POOL_SZ);
        ExpectIntEQ(ssl_c->dtls13Rtx.seenRecordsCount, acked);
    }
#endif

    /* The flight */
    for (i = 0; EXPECT_SUCCESS() && i < count; i++) {
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight + off,
            sizes[i]), 0);
        off += sizes[i];
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#ifndef WOLFSSL_NO_TLS12
/* The records of a DTLS 1.2 flight arrive the last one first. The messages
 * are held within the budget, nothing is evicted, and the handshake completes
 * without the flight being sent again. */
static int test_dtls12_rx_reorder(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static char flight[TEST_MEMIO_BUF_SZ];
    int sizes[TEST_MEMIO_MAX_MSGS];
    int offs[TEST_MEMIO_MAX_MSGS];
    int recSz[TEST_MEMIO_MAX_MSGS];
    word32 held = 0;
    int count = 0;
    int total = 0;
    int recs = 0;
    int off = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(test_dtls_to_server_flight(&test_ctx, ssl_c, ssl_s),
        TEST_SUCCESS);
    ExpectIntGT(count = test_dtls_take_flight(&test_ctx, flight,
        (int)sizeof(flight), sizes), 0);
    for (i = 0; i < count; i++)
        total += sizes[i];
    /* The records of the flight, however the server packed its datagrams */
    while (EXPECT_SUCCESS() && off < total) {
        word16 len = 0;

        ExpectIntLT(recs, TEST_MEMIO_MAX_MSGS);
        ExpectIntLE(off + DTLS_RECORD_HEADER_SZ, total);
        if (EXPECT_SUCCESS()) {
            ato16((const byte*)flight + off + DTLS_RECORD_HEADER_SZ - 2,
                &len);
            offs[recs] = off;
            recSz[recs] = DTLS_RECORD_HEADER_SZ + (int)len;
            off += recSz[recs];
            recs++;
        }
    }
    ExpectIntEQ(off, total);
    ExpectIntGT(recs, 1);

    /* All but the first record, each in its own datagram, the last one
     * first */
    for (i = recs - 1; i >= 1 && EXPECT_SUCCESS(); i--) {
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight + offs[i],
            recSz[i]), 0);
    }
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c->msgsReceived.got_server_hello, 0);
    ExpectIntGT(held = ssl_c->dtls_rx_msg_list_sz, 0);
    ExpectIntLE(ssl_c->dtls_rx_msg_list_bytes, WOLFSSL_DTLS_RX_MAX_BYTES);

    /* The first one: the client has the whole flight */
    test_memio_clear_buffer(&test_ctx, 0);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight, recSz[0]), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c->options.serverState, SERVER_HELLODONE_COMPLETE);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes, 0);
    ExpectIntGT(test_ctx.s_len, 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    (void)held;

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif
#endif

/* A fragment DtlsMsgStore() drops ends no handshake. */
int test_wolfSSL_DTLS_rx_dropped_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
#ifndef WOLFSSL_NO_TLS12
    EXPECT_TEST(test_dtls_rx_dropped_hs(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method));
#endif
#ifdef WOLFSSL_DTLS13
    EXPECT_TEST(test_dtls_rx_dropped_hs(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method));
#endif
#endif
    return EXPECT_RESULT();
}

/* Planted plaintext messages do not keep the genuine ones out of a full
 * receive list. */
int test_wolfSSL_DTLS_rx_evict_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
    int expectedFirst;

    for (expectedFirst = 0; expectedFirst <= 1; expectedFirst++) {
#ifndef WOLFSSL_NO_TLS12
        EXPECT_TEST(test_dtls_rx_evict_hs(wolfDTLSv1_2_client_method,
            wolfDTLSv1_2_server_method, expectedFirst));
#endif
#ifdef WOLFSSL_DTLS13
        EXPECT_TEST(test_dtls_rx_evict_hs(wolfDTLSv1_3_client_method,
            wolfDTLSv1_3_server_method, expectedFirst));
#endif
        if (EXPECT_FAIL()) {
            printf("Failed with expectedFirst %d\n", expectedFirst);
            break;
        }
    }
#ifndef WOLFSSL_NO_TLS12
    EXPECT_TEST(test_dtls12_rx_reorder());
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
/* An unauthenticated record ahead of the server's first flight must not stall
 * the handshake. Mode 1: a copy of the first record with a future message_seq,
 * which is only buffered, far ahead in record sequence; it must not move the
 * replay window. Mode 2: an exact duplicate of the first record, so the
 * original is not taken for a replay. Such records come from a stale peer on
 * the same port, from duplication on the path, or from a blind sender. */
static int test_dtls_plaintext_record(method_provider method_c,
        method_provider method_s, int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static char flight[TEST_MEMIO_BUF_SZ];
    int sizes[TEST_MEMIO_MAX_MSGS];
    int count = 0;
    int off = 0;
    int recLen = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            method_c, method_s), 0);

    /* ClientHello to the server, the server's first flight back */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_ctx.c_msg_count, 0);

    /* Keep the server's datagrams to replay them after the bad record */
    count = test_ctx.c_msg_count;
    for (i = 0; EXPECT_SUCCESS() && i < count; i++) {
        sizes[i] = (int)sizeof(flight) - off;
        ExpectIntEQ(test_memio_copy_message(&test_ctx, 1, flight + off,
                &sizes[i], i), 0);
        off += sizes[i];
    }
    /* The first record is a plaintext handshake message */
    ExpectIntGE(sizes[0], DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ);
    ExpectIntEQ((byte)flight[0], handshake);
    if (EXPECT_SUCCESS()) {
        recLen = (((byte)flight[DTLS_RECORD_HEADER_SZ - 2]) << 8) |
                  (byte)flight[DTLS_RECORD_HEADER_SZ - 1];
    }
    ExpectIntLE(DTLS_RECORD_HEADER_SZ + recLen, sizes[0]);

    test_memio_clear_buffer(&test_ctx, 1);
    /* First the copy of that record, then the flight as it was */
    if (EXPECT_SUCCESS()) {
        byte* recSeq = (byte*)flight + 3;
        byte* msgSeq = (byte*)flight + DTLS_RECORD_HEADER_SZ + 4;
        byte saved[DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ];

        XMEMCPY(saved, flight, sizeof(saved));
        if (mode == 1) {
            /* Record sequence 2^30 ahead, message_seq 100 */
            XMEMSET(recSeq, 0, 8);
            recSeq[4] = 0x40;
            c16toa(100, msgSeq);
        }
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight,
                DTLS_RECORD_HEADER_SZ + recLen), 0);
        XMEMCPY(flight, saved, sizeof(saved));
    }
    off = 0;
    for (i = 0; EXPECT_SUCCESS() && i < count; i++) {
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight + off,
                sizes[i]), 0);
        off += sizes[i];
    }

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Unauthenticated records do not move the replay window, so one record far
 * ahead in sequence cannot shut out the real flight, and a duplicated
 * plaintext datagram is handled by the handshake layer. */
int test_wolfSSL_DTLS_plaintext_record_window(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
    int mode;

    for (mode = 1; mode <= 2; mode++) {
#ifndef WOLFSSL_NO_TLS12
        EXPECT_TEST(test_dtls_plaintext_record(wolfDTLSv1_2_client_method,
                wolfDTLSv1_2_server_method, mode));
#endif
#ifdef WOLFSSL_DTLS13
        EXPECT_TEST(test_dtls_plaintext_record(wolfDTLSv1_3_client_method,
                wolfDTLSv1_3_server_method, mode));
#endif
    }
#endif
    return EXPECT_RESULT();
}


#if !defined(NO_FILESYSTEM) && \
     defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
     defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && !defined(NO_RSA)

int test_wolfSSL_dtls_stateless2(void)
{
    EXPECT_DECLS;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_c2 = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c2, NULL,
        wolfDTLSv1_2_client_method, NULL), 0);
    ExpectFalse(wolfSSL_is_stateful(ssl_s));
    /* send CH */
    ExpectTrue((wolfSSL_connect(ssl_c2) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_c2->error == WC_NO_ERR_TRACE(WANT_READ)));
    ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s), WOLFSSL_FAILURE);
    ExpectFalse(wolfSSL_is_stateful(ssl_s));
    ExpectIntNE(test_ctx.c_len, 0);
    /* consume HRR */
    test_memio_clear_buffer(&test_ctx, 1);
    /* send CH1 */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    /* send HRR */
    ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s), WOLFSSL_FAILURE);
    /* send CH2 */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    /* send HRR */
    ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectTrue(wolfSSL_is_stateful(ssl_s));

    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_stateless_maxfrag(void)
{
    EXPECT_DECLS;
#ifdef HAVE_MAX_FRAGMENT
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_c2 = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    word16 max_fragment = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectNotNull(ssl_s);
    ExpectNotNull(ssl_c2 = wolfSSL_new(ctx_c));
    ExpectIntEQ(wolfSSL_UseMaxFragment(ssl_c2, WOLFSSL_MFL_2_8),
        WOLFSSL_SUCCESS);
    wolfSSL_SetIOWriteCtx(ssl_c2, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c2, &test_ctx);
    if (EXPECT_SUCCESS()) {
        max_fragment = ssl_s->max_fragment;
    }
    /* send CH */
    ExpectTrue((wolfSSL_connect(ssl_c2) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_c2->error == WC_NO_ERR_TRACE(WANT_READ)));
    ExpectTrue((wolfSSL_accept(ssl_s) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_s->error == WC_NO_ERR_TRACE(WANT_READ)));
    /* CH without cookie shouldn't change state */
    ExpectIntEQ(ssl_s->max_fragment, max_fragment);
    ExpectIntNE(test_ctx.c_len, 0);

    /* consume HRR from buffer */
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif /* HAVE_MAX_FRAGMENT */
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_DTLS_NO_HVR_ON_RESUME)
#define ROUNDS_WITH_HVR 4
#define ROUNDS_WITHOUT_HVR 2
#define HANDSHAKE_TYPE_OFFSET DTLS_RECORD_HEADER_SZ
static int buf_is_hvr(const byte *data, int len)
{
    if (len < DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ)
        return 0;
    return data[HANDSHAKE_TYPE_OFFSET] == hello_verify_request;
}

static int _test_wolfSSL_dtls_stateless_resume(byte useticket, byte bad)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    int round_trips;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
        &ssl_s, wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
#ifdef HAVE_SESSION_TICKET
    if (useticket) {
        ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
    }
#endif
    round_trips = ROUNDS_WITH_HVR;
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, round_trips,
        &round_trips), 0);
    ExpectIntEQ(round_trips, ROUNDS_WITH_HVR);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_shutdown(ssl_c);
    wolfSSL_shutdown(ssl_s);
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    test_memio_clear_buffer(&test_ctx, 1);
    test_memio_clear_buffer(&test_ctx, 0);
    /* make resumption invalid */
    if (bad && (sess != NULL)) {
        if (useticket) {
#ifdef HAVE_SESSION_TICKET
            if (sess->ticket != NULL) {
                sess->ticket[0] = !sess->ticket[0];
            }
#endif /* HAVE_SESSION_TICKET */
        }
        else {
            sess->sessionID[0] = !sess->sessionID[0];
        }
    }
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectTrue((wolfSSL_connect(ssl_c) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_c->error == WC_NO_ERR_TRACE(WANT_READ)));
    ExpectTrue((wolfSSL_accept(ssl_s) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_s->error == WC_NO_ERR_TRACE(WANT_READ)));
    ExpectFalse(bad && !buf_is_hvr(test_ctx.c_buff, test_ctx.c_len));
    ExpectFalse(!bad && buf_is_hvr(test_ctx.c_buff, test_ctx.c_len));
    if (!useticket) {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, &round_trips), 0);
        ExpectFalse(bad && round_trips != ROUNDS_WITH_HVR - 1);
        ExpectFalse(!bad && round_trips != ROUNDS_WITHOUT_HVR - 1);
    }
    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_stateless_resume(void)
{
    EXPECT_DECLS;
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(_test_wolfSSL_dtls_stateless_resume(1, 0), TEST_SUCCESS);
    ExpectIntEQ(_test_wolfSSL_dtls_stateless_resume(1, 1), TEST_SUCCESS);
#endif /* HAVE_SESION_TICKET */
    ExpectIntEQ(_test_wolfSSL_dtls_stateless_resume(0, 0), TEST_SUCCESS);
    ExpectIntEQ(_test_wolfSSL_dtls_stateless_resume(0, 1), TEST_SUCCESS);
    return EXPECT_RESULT();
}
#else
int test_wolfSSL_dtls_stateless_resume(void)
{
    return TEST_SKIPPED;
}
#endif /* WOLFSSL_DTLS_NO_HVR_ON_RESUME */

int test_wolfSSL_dtls_stateless_downgrade(void)
{
    EXPECT_DECLS;
#if !defined(NO_OLD_TLS)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_c2 = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_c2 = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_SetMinVersion(ctx_s, WOLFSSL_DTLSV1),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ctx_c2 = wolfSSL_CTX_new(wolfDTLSv1_client_method()));
    wolfSSL_SetIORecv(ctx_c2, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_c2, test_memio_write_cb);
    ExpectNotNull(ssl_c2 = wolfSSL_new(ctx_c2));
    wolfSSL_SetIOWriteCtx(ssl_c2, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c2, &test_ctx);
    /* send CH */
    ExpectTrue((wolfSSL_connect(ssl_c2) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_c2->error == WC_NO_ERR_TRACE(WANT_READ)));
    ExpectTrue((wolfSSL_accept(ssl_s) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_s->error == WC_NO_ERR_TRACE(WANT_READ)));
    ExpectIntNE(test_ctx.c_len, 0);
    /* consume HRR */
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_c2);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#else /* outer wrap: WOLFSSL_DTLS && !WOLFSSL_NO_TLS12 && client/server && !NO_RSA */
int test_wolfSSL_dtls_stateless2(void)
{
    return TEST_SKIPPED;
}
int test_wolfSSL_dtls_stateless_maxfrag(void)
{
    return TEST_SKIPPED;
}
int test_wolfSSL_dtls_stateless_resume(void)
{
    return TEST_SKIPPED;
}
int test_wolfSSL_dtls_stateless_downgrade(void)
{
    return TEST_SKIPPED;
}
#endif /* defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)*/

#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_OLD_TLS) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
int test_WOLFSSL_dtls_version_alert(void)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_ALERT_HISTORY h;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&h, 0, sizeof(h));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_server_method), 0);

    /* client hello */
    ExpectTrue((wolfSSL_connect(ssl_c) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_c->error == WC_NO_ERR_TRACE(WANT_READ)));
    /* hrr */
    ExpectTrue((wolfSSL_accept(ssl_s) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_s->error == WC_NO_ERR_TRACE(WANT_READ)));
    /* client hello 1 */
    ExpectTrue((wolfSSL_connect(ssl_c) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_c->error == WC_NO_ERR_TRACE(WANT_READ)));
    /* server hello */
    ExpectTrue((wolfSSL_accept(ssl_s) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_s->error == WC_NO_ERR_TRACE(WANT_READ)));
    /* should fail */
    ExpectTrue((wolfSSL_connect(ssl_c) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_c->error == WC_NO_ERR_TRACE(VERSION_ERROR)));
    /* Should fail. The client sends a protocol_version alert in a record
     * stamped with its own (DTLS 1.2) version. The server must still process
     * that alert rather than reject the record on its version, so that the
     * peer's alert reason reaches the application. */
    ExpectTrue((wolfSSL_accept(ssl_s) == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) &&
        (ssl_s->error == WC_NO_ERR_TRACE(FATAL_ERROR)));
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_rx.code, wolfssl_alert_protocol_version);
    ExpectIntEQ(h.last_rx.level, alert_fatal);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#else
int test_WOLFSSL_dtls_version_alert(void)
{
    return TEST_SKIPPED;
}
#endif /* defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) &&
        * !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) &&
        * !defined(NO_OLD_TLS) && !defined(NO_RSA)
        */

/*----------------------------------------------------------------------------*/
/* Remaining DTLS tests moved out of api.c (msg, ipv6, downgrade, ccs, etc.)  */
/*----------------------------------------------------------------------------*/

/*-- msg_helpers_and_from_other_peer (api.c lines 30572,30671) ---*/
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) &&          \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) &&   \
    !defined(SINGLE_THREADED) && !defined(NO_RSA)

static int test_dtls_msg_get_connected_port(int fd, word16 *port)
{
    SOCKADDR_S peer;
    XSOCKLENT len;
    int ret;

    XMEMSET((byte*)&peer, 0, sizeof(peer));
    len = sizeof(peer);
    ret = getpeername(fd,  (SOCKADDR*)&peer, &len);
    if (ret != 0 || len > (XSOCKLENT)sizeof(peer))
        return -1;
    switch (peer.ss_family) {
#ifdef WOLFSSL_IPV6
    case WOLFSSL_IP6: {
        *port = ntohs(((SOCKADDR_IN6*)&peer)->sin6_port);
        break;
    }
#endif /* WOLFSSL_IPV6 */
    case WOLFSSL_IP4:
        *port = ntohs(((SOCKADDR_IN*)&peer)->sin_port);
        break;
    default:
        return -1;
    }
    return 0;
}

static int test_dtls_msg_from_other_peer_cb(WOLFSSL_CTX *ctx, WOLFSSL *ssl)
{
    char buf[1] = {'t'};
    SOCKADDR_IN_T addr;
    int sock_fd;
    word16 port;
    int err;

    (void)ssl;
    (void)ctx;

    if (ssl == NULL)
        return -1;

    err = test_dtls_msg_get_connected_port(wolfSSL_get_fd(ssl), &port);
    if (err != 0)
        return -1;

    sock_fd = socket(AF_INET_V, SOCK_DGRAM, 0);
    if (sock_fd == -1)
        return -1;
    build_addr(&addr, wolfSSLIP, port, 1, 0);

    /* send a packet to the server. Being another socket, the kernel will ensure
     * the source port will be different. */
    err = (int)sendto(sock_fd, buf, sizeof(buf), 0, (SOCKADDR*)&addr,
        sizeof(addr));

    close(sock_fd);
    if (err == -1)
        return -1;

    return 0;
}

/* setup a SSL session but just after the handshake send a packet to the server
 * with a source address different than the one of the connected client. The I/O
 * callback EmbedRecvFrom should just ignore the packet. Sending of the packet
 * is done in test_dtls_msg_from_other_peer_cb */
int test_dtls_msg_from_other_peer(void)
{
    EXPECT_DECLS;
    callback_functions client_cbs;
    callback_functions server_cbs;

    XMEMSET((byte*)&client_cbs, 0, sizeof(client_cbs));
    XMEMSET((byte*)&server_cbs, 0, sizeof(server_cbs));

    client_cbs.method = wolfDTLSv1_2_client_method;
    server_cbs.method = wolfDTLSv1_2_server_method;
    client_cbs.doUdp = 1;
    server_cbs.doUdp = 1;

    test_wolfSSL_client_server_nofail_ex(&client_cbs, &server_cbs,
        test_dtls_msg_from_other_peer_cb);

    ExpectIntEQ(client_cbs.return_code, WOLFSSL_SUCCESS);
    ExpectIntEQ(server_cbs.return_code, WOLFSSL_SUCCESS);

    return EXPECT_RESULT();
}
#else
int test_dtls_msg_from_other_peer(void)
{
    return TEST_SKIPPED;
}
#endif /* defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) &&          \
        *  !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) &&  \
        *  !defined(SINGLE_THREADED) && !defined(NO_RSA) */

/*-- ipv6_check (api.c lines 30672,30730) ---*/
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_IPV6) &&               \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) &&   \
    defined(HAVE_IO_TESTS_DEPENDENCIES) && !defined(WOLFSSL_NO_TLS12) \
    && !defined(USE_WINDOWS_API)
int test_dtls_ipv6_check(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    SOCKADDR_IN fake_addr6;
    int sockfd = -1;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl_c  = wolfSSL_new(ctx_c));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfDTLSv1_2_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl_s  = wolfSSL_new(ctx_s));
    XMEMSET((byte*)&fake_addr6, 0, sizeof(fake_addr6));
    /* mimic a sockaddr_in6 struct, this way we can't test without
     *  WOLFSSL_IPV6 */
    fake_addr6.sin_family = WOLFSSL_IP6;
    ExpectIntNE(sockfd = socket(AF_INET, SOCK_DGRAM, 0), -1);
    ExpectIntEQ(wolfSSL_set_fd(ssl_c, sockfd), WOLFSSL_SUCCESS);
    /* can't return error here, as the peer is opaque for wolfssl library at
     * this point */
    ExpectIntEQ(wolfSSL_dtls_set_peer(ssl_c, &fake_addr6, sizeof(fake_addr6)),
        WOLFSSL_SUCCESS);
    ExpectIntNE(fcntl(sockfd, F_SETFL, O_NONBLOCK), -1);
    wolfSSL_dtls_set_using_nonblock(ssl_c, 1);
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl_c->error, WC_NO_ERR_TRACE(SOCKET_ERROR_E));

    ExpectIntEQ(wolfSSL_dtls_set_peer(ssl_s, &fake_addr6, sizeof(fake_addr6)),
        WOLFSSL_SUCCESS);
    /* reuse the socket */
    ExpectIntEQ(wolfSSL_set_fd(ssl_c, sockfd), WOLFSSL_SUCCESS);
    wolfSSL_dtls_set_using_nonblock(ssl_s, 1);
    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(SOCKET_ERROR_E));
    if (sockfd != -1)
        close(sockfd);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#else
int test_dtls_ipv6_check(void)
{
    return TEST_SKIPPED;
}
#endif

/*-- no_extensions (api.c lines 30824,30913) ---*/
int test_dtls_no_extensions(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL *ssl_s = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    struct test_memio_ctx test_ctx;
    const byte chNoExtensions[] = {
        /* Handshake type */
        0x16,
        /* Version */
        0xfe, 0xff,
        /* Epoch */
        0x00, 0x00,
        /* Seq number */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        /* Length */
        0x00, 0x40,
        /* CH type */
        0x01,
        /* Length */
        0x00, 0x00, 0x34,
        /* Msg Seq */
        0x00, 0x00,
        /* Frag offset */
        0x00, 0x00, 0x00,
        /* Frag length */
        0x00, 0x00, 0x34,
        /* Version */
        0xfe, 0xff,
        /* Random */
        0x62, 0xfe, 0xbc, 0xfe, 0x2b, 0xfe, 0x3f, 0xeb, 0x03, 0xc4, 0xea, 0x37,
        0xe7, 0x47, 0x7e, 0x8a, 0xd9, 0xbf, 0x77, 0x0f, 0x6c, 0xb6, 0x77, 0x0b,
        0x03, 0x3f, 0x82, 0x2b, 0x21, 0x64, 0x57, 0x1d,
        /* Session Length */
        0x00,
        /* Cookie Length */
        0x00,
        /* CS Length */
        0x00, 0x0c,
        /* CS */
        0xc0, 0x0a, 0xc0, 0x09, 0xc0, 0x14, 0xc0, 0x13, 0x00, 0x39, 0x00, 0x33,
        /* Comp Meths Length */
        0x01,
        /* Comp Meths */
        0x00
        /* And finally... no extensions */
    };
    int i;
#ifdef OPENSSL_EXTRA
    int repeats = 2;
#else
    int repeats = 1;
#endif

    for (i = 0; i < repeats; i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ssl_s = NULL;
        ctx_s = NULL;

        ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
            NULL, wolfDTLS_server_method), 0);

        test_memio_clear_buffer(&test_ctx, 0);
        ExpectIntEQ(
            test_memio_inject_message(&test_ctx, 1,
                (const char *)chNoExtensions, sizeof(chNoExtensions)), 0);


#ifdef OPENSSL_EXTRA
        if (i > 0) {
            ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_s, DTLS1_2_VERSION),
                        WOLFSSL_SUCCESS);
        }
#endif

        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

        /* Expecting a handshake msg. Either HVR or SH. */
        ExpectIntGT(test_ctx.c_len, 0);
        ExpectIntEQ(test_ctx.c_buff[0], 0x16);

        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/*-- dtls_1_0_hvr_downgrade (api.c lines 31038,31073) ---*/
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_IO_TESTS_DEPENDENCIES)
static void test_dtls_1_0_hvr_downgrade_ctx_ready(WOLFSSL_CTX* ctx)
{
    AssertIntEQ(wolfSSL_CTX_SetMinVersion(ctx, WOLFSSL_DTLSV1_2),
                WOLFSSL_SUCCESS);
}

int test_dtls_1_0_hvr_downgrade(void)
{
    EXPECT_DECLS;
    callback_functions func_cb_client;
    callback_functions func_cb_server;

    XMEMSET(&func_cb_client, 0, sizeof(callback_functions));
    XMEMSET(&func_cb_server, 0, sizeof(callback_functions));

    func_cb_client.doUdp = func_cb_server.doUdp = 1;
    func_cb_client.method = wolfDTLS_client_method;
    func_cb_server.method = wolfDTLSv1_2_server_method;
    func_cb_client.ctx_ready = test_dtls_1_0_hvr_downgrade_ctx_ready;

    test_wolfSSL_client_server_nofail(&func_cb_client, &func_cb_server);

    ExpectIntEQ(func_cb_client.return_code, TEST_SUCCESS);
    ExpectIntEQ(func_cb_server.return_code, TEST_SUCCESS);

    return EXPECT_RESULT();
}
#else
int test_dtls_1_0_hvr_downgrade(void)
{
    EXPECT_DECLS;
    return EXPECT_RESULT();
}
#endif

/* A DTLS 1.2 client refuses a HelloVerifyRequest that follows ServerHello */
int test_dtls12_hello_verify_request_out_of_order(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    const byte flight[] = {
        /* record header, epoch 0, sequence 0 */
        0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x3d,
        /* ServerHello, message_seq 0 */
        0x02, 0x00, 0x00, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x31,
        0xfe, 0xfd, /* version, random */
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x00, /* session ID length */
        0xc0, 0x2f, 0x00, /* ECDHE-RSA-AES128-GCM-SHA256, no compression */
        0x00, 0x09, /* extensions: renegotiation_info, extended master secret */
        0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x17, 0x00, 0x00,
        /* record header, epoch 0, sequence 1 */
        0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x0f,
        /* HelloVerifyRequest, message_seq 1 */
        0x03, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0xfe, 0xfd, 0x00, /* version, cookie length */
    };
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL *ssl_c = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
        wolfDTLSv1_2_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Both records in one datagram */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)flight,
        sizeof(flight)), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WC_NO_ERR_TRACE(OUT_OF_ORDER_E));

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/*-- downgrade_scr_server (api.c lines 31230,31293) ---*/
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_IO_TESTS_DEPENDENCIES) && defined(HAVE_SECURE_RENEGOTIATION)
static void test_dtls_downgrade_scr_server_ctx_ready_server(WOLFSSL_CTX* ctx)
{
    AssertIntEQ(wolfSSL_CTX_SetMinVersion(ctx, WOLFSSL_DTLSV1_2),
                WOLFSSL_SUCCESS);
    AssertIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx), WOLFSSL_SUCCESS);
}

static void test_dtls_downgrade_scr_server_ctx_ready(WOLFSSL_CTX* ctx)
{
    AssertIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx), WOLFSSL_SUCCESS);
}

static void test_dtls_downgrade_scr_server_on_result(WOLFSSL* ssl)
{
    char testMsg[] = "Message after SCR";
    char msgBuf[sizeof(testMsg)];
    if (wolfSSL_is_server(ssl)) {
        AssertIntEQ(wolfSSL_Rehandshake(ssl), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        AssertIntEQ(wolfSSL_get_error(ssl, -1), WC_NO_ERR_TRACE(APP_DATA_READY));
        AssertIntEQ(wolfSSL_read(ssl, msgBuf, sizeof(msgBuf)), sizeof(msgBuf));
        AssertIntEQ(wolfSSL_Rehandshake(ssl), WOLFSSL_SUCCESS);
        AssertIntEQ(wolfSSL_write(ssl, testMsg, sizeof(testMsg)),
                    sizeof(testMsg));
    }
    else {
        AssertIntEQ(wolfSSL_write(ssl, testMsg, sizeof(testMsg)),
                    sizeof(testMsg));
        AssertIntEQ(wolfSSL_read(ssl, msgBuf, sizeof(msgBuf)), sizeof(msgBuf));
    }
}

int test_dtls_downgrade_scr_server(void)
{
    EXPECT_DECLS;
    callback_functions func_cb_client;
    callback_functions func_cb_server;

    XMEMSET(&func_cb_client, 0, sizeof(callback_functions));
    XMEMSET(&func_cb_server, 0, sizeof(callback_functions));

    func_cb_client.doUdp = func_cb_server.doUdp = 1;
    func_cb_client.method = wolfDTLSv1_2_client_method;
    func_cb_server.method = wolfDTLS_server_method;
    func_cb_client.ctx_ready = test_dtls_downgrade_scr_server_ctx_ready;
    func_cb_server.ctx_ready = test_dtls_downgrade_scr_server_ctx_ready_server;
    func_cb_client.on_result = test_dtls_downgrade_scr_server_on_result;
    func_cb_server.on_result = test_dtls_downgrade_scr_server_on_result;

    test_wolfSSL_client_server_nofail(&func_cb_client, &func_cb_server);

    ExpectIntEQ(func_cb_client.return_code, TEST_SUCCESS);
    ExpectIntEQ(func_cb_server.return_code, TEST_SUCCESS);

    return EXPECT_RESULT();
}
#else
int test_dtls_downgrade_scr_server(void)
{
    EXPECT_DECLS;
    return EXPECT_RESULT();
}
#endif

/*-- downgrade_scr (api.c lines 31295,31352) ---*/
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_IO_TESTS_DEPENDENCIES) && defined(HAVE_SECURE_RENEGOTIATION)
static void test_dtls_downgrade_scr_ctx_ready(WOLFSSL_CTX* ctx)
{
    AssertIntEQ(wolfSSL_CTX_SetMinVersion(ctx, WOLFSSL_DTLSV1_2),
                WOLFSSL_SUCCESS);
    AssertIntEQ(wolfSSL_CTX_UseSecureRenegotiation(ctx), WOLFSSL_SUCCESS);
}

static void test_dtls_downgrade_scr_on_result(WOLFSSL* ssl)
{
    char testMsg[] = "Message after SCR";
    char msgBuf[sizeof(testMsg)];
    if (wolfSSL_is_server(ssl)) {
        AssertIntEQ(wolfSSL_Rehandshake(ssl), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        AssertIntEQ(wolfSSL_get_error(ssl, -1), WC_NO_ERR_TRACE(APP_DATA_READY));
        AssertIntEQ(wolfSSL_read(ssl, msgBuf, sizeof(msgBuf)), sizeof(msgBuf));
        AssertIntEQ(wolfSSL_Rehandshake(ssl), WOLFSSL_SUCCESS);
        AssertIntEQ(wolfSSL_write(ssl, testMsg, sizeof(testMsg)),
                    sizeof(testMsg));
    }
    else {
        AssertIntEQ(wolfSSL_write(ssl, testMsg, sizeof(testMsg)),
                    sizeof(testMsg));
        AssertIntEQ(wolfSSL_read(ssl, msgBuf, sizeof(msgBuf)), sizeof(msgBuf));
    }
}

int test_dtls_downgrade_scr(void)
{
    EXPECT_DECLS;
    callback_functions func_cb_client;
    callback_functions func_cb_server;

    XMEMSET(&func_cb_client, 0, sizeof(callback_functions));
    XMEMSET(&func_cb_server, 0, sizeof(callback_functions));

    func_cb_client.doUdp = func_cb_server.doUdp = 1;
    func_cb_client.method = wolfDTLS_client_method;
    func_cb_server.method = wolfDTLSv1_2_server_method;
    func_cb_client.ctx_ready = test_dtls_downgrade_scr_ctx_ready;
    func_cb_client.on_result = test_dtls_downgrade_scr_on_result;
    func_cb_server.on_result = test_dtls_downgrade_scr_on_result;

    test_wolfSSL_client_server_nofail(&func_cb_client, &func_cb_server);

    ExpectIntEQ(func_cb_client.return_code, TEST_SUCCESS);
    ExpectIntEQ(func_cb_server.return_code, TEST_SUCCESS);

    return EXPECT_RESULT();
}
#else
int test_dtls_downgrade_scr(void)
{
    EXPECT_DECLS;
    return EXPECT_RESULT();
}
#endif

/*-- client_hello_timeout_downgrade_with_helper (api.c lines 31354,31490) ---*/
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && !defined(WOLFSSL_NO_TLS12)

static int test_dtls_client_hello_timeout_downgrade_read_cb(WOLFSSL *ssl,
        char *data, int sz, void *ctx)
{
    static int call_counter = 0;
    call_counter++;
    (void)ssl;
    (void)data;
    (void)sz;
    (void)ctx;
    switch (call_counter) {
        case 1:
        case 2:
            return WOLFSSL_CBIO_ERR_TIMEOUT;
        case 3:
            return WOLFSSL_CBIO_ERR_WANT_READ;
        default:
            AssertIntLE(call_counter, 3);
            return -1;
    }
}
#endif

/* Make sure we don't send acks before getting a server hello */
int test_dtls_client_hello_timeout_downgrade(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && !defined(WOLFSSL_NO_TLS12)

    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    DtlsRecordLayerHeader* dtlsRH;
    size_t len;
    byte sequence_number[8];
    int i;

    for (i = 0; i < 2; i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLS_client_method, wolfDTLSv1_2_server_method), 0);

        if (i == 0) {
            /* First time simulate timeout in IO layer */
            /* CH1 */
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            /* HVR */
            ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            /* CH2 */
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            /* SH flight */
            ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            /* Drop the SH */
            if (EXPECT_SUCCESS()) {
                ExpectIntEQ(test_memio_drop_message(&test_ctx, 1, 0), 0);
            }
            /* Read the remainder of the flight */
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            wolfSSL_SSLSetIORecv(ssl_c,
                    test_dtls_client_hello_timeout_downgrade_read_cb);
            /* CH3 */
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            wolfSSL_SSLSetIORecv(ssl_c, test_memio_read_cb);
        }
        else {
            /* Second time call wolfSSL_dtls_got_timeout */
            /* CH1 */
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            /* HVR */
            ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            /* CH2 */
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            /* SH flight */
            ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            /* Drop the SH */
            if (EXPECT_SUCCESS()) {
                ExpectIntEQ(test_memio_drop_message(&test_ctx, 1, 0), 0);
            }
            /* Read the remainder of the flight */
            ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            /* Quick timeout should be set as we received at least one msg */
            ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(ssl_c), 1);
            ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
            /* Quick timeout should be cleared after a quick timeout */
            /* CH3 */
            ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(ssl_c), 0);
            ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
        }

        /* Parse out to make sure we got exactly one ClientHello message */
        XMEMSET(&sequence_number, 0, sizeof(sequence_number));
        /* Second ClientHello after HVR */
        sequence_number[7] = 2;
        dtlsRH = (DtlsRecordLayerHeader*)test_ctx.s_buff;
        ExpectIntEQ(dtlsRH->type, handshake);
        ExpectIntEQ(dtlsRH->pvMajor, DTLS_MAJOR);
        ExpectIntEQ(dtlsRH->pvMinor, DTLSv1_2_MINOR);
        ExpectIntEQ(XMEMCMP(sequence_number, dtlsRH->sequence_number,
                sizeof(sequence_number)), 0);
        len = (size_t)((dtlsRH->length[0] << 8) | dtlsRH->length[1]);
        ExpectIntEQ(sizeof(DtlsRecordLayerHeader) + len, test_ctx.s_len);

        /* Connection should be able to continue */
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
        ssl_c = NULL;
        ssl_s = NULL;
        ctx_c = NULL;
        ctx_s = NULL;
        if (!EXPECT_SUCCESS())
            break;
    }

#endif
    return EXPECT_RESULT();
}

/*-- client_hello_timeout_with_helper (api.c lines 31492,31581) ---*/
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
static int test_dtls_client_hello_timeout_read_cb(WOLFSSL *ssl, char *data,
        int sz, void *ctx)
{
    static int call_counter = 0;
    call_counter++;
    (void)ssl;
    (void)data;
    (void)sz;
    (void)ctx;
    switch (call_counter) {
        case 1:
            return WOLFSSL_CBIO_ERR_TIMEOUT;
        case 2:
            return WOLFSSL_CBIO_ERR_WANT_READ;
        default:
            AssertIntLE(call_counter, 2);
            return -1;
    }
}
#endif

/* Make sure we don't send acks before getting a server hello */
int test_dtls_client_hello_timeout(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    WOLFSSL *ssl_c = NULL;
    WOLFSSL_CTX *ctx_c = NULL;
    struct test_memio_ctx test_ctx;
    DtlsRecordLayerHeader* dtlsRH;
    size_t idx;
    size_t len;
    byte sequence_number[8];
    int i;

    for (i = 0; i < 2; i++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
            wolfDTLSv1_3_client_method, NULL), 0);

        if (i == 0) {
            /* First time simulate timeout in IO layer */
            wolfSSL_SSLSetIORecv(ssl_c, test_dtls_client_hello_timeout_read_cb);
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        }
        else {
            /* Second time call wolfSSL_dtls_got_timeout */
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
        }

        /* Parse out to make sure we got exactly two ClientHello messages */
        idx = 0;
        XMEMSET(&sequence_number, 0, sizeof(sequence_number));
        /* First ClientHello */
        dtlsRH = (DtlsRecordLayerHeader*)(test_ctx.s_buff + idx);
        ExpectIntEQ(dtlsRH->type, handshake);
        ExpectIntEQ(dtlsRH->pvMajor, DTLS_MAJOR);
        ExpectIntEQ(dtlsRH->pvMinor, DTLSv1_2_MINOR);
        ExpectIntEQ(XMEMCMP(sequence_number, dtlsRH->sequence_number,
                sizeof(sequence_number)), 0);
        len = (size_t)((dtlsRH->length[0] << 8) | dtlsRH->length[1]);
        ExpectIntLT(idx + sizeof(DtlsRecordLayerHeader) + len, test_ctx.s_len);
        idx += sizeof(DtlsRecordLayerHeader) + len;
        /* Second ClientHello */
        sequence_number[7] = 1;
        dtlsRH = (DtlsRecordLayerHeader*)(test_ctx.s_buff + idx);
        ExpectIntEQ(dtlsRH->type, handshake);
        ExpectIntEQ(dtlsRH->pvMajor, DTLS_MAJOR);
        ExpectIntEQ(dtlsRH->pvMinor, DTLSv1_2_MINOR);
        ExpectIntEQ(XMEMCMP(sequence_number, dtlsRH->sequence_number,
                sizeof(sequence_number)), 0);
        len = (size_t)((dtlsRH->length[0] << 8) | dtlsRH->length[1]);
        ExpectIntEQ(idx + sizeof(DtlsRecordLayerHeader) + len, test_ctx.s_len);

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        ssl_c = NULL;
        ctx_c = NULL;
        if (!EXPECT_SUCCESS())
            break;
    }

#endif
    return EXPECT_RESULT();
}

/*-- dropped_ccs (api.c lines 31584,31648) ---*/
int test_dtls_dropped_ccs(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) \
    && !defined(WOLFSSL_NO_TLS12)

    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    DtlsRecordLayerHeader* dtlsRH;
    size_t len;
    byte data[1];


    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* HVR */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server first flight */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Client flight */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server ccs + finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), 1);

    /* Drop the ccs */
    dtlsRH = (DtlsRecordLayerHeader*)test_ctx.c_buff;
    len = (size_t)((dtlsRH->length[0] << 8) | dtlsRH->length[1]);
    ExpectIntEQ(len, 1);
    ExpectIntEQ(dtlsRH->type, change_cipher_spec);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(test_memio_drop_message(&test_ctx, 1, 0), 0);
    }

    /* Client rtx flight */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    /* Server ccs + finished rtx */
    ExpectIntEQ(wolfSSL_read(ssl_s, data, sizeof(data)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Client processes finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- seq_num_downgrade_with_helper (api.c lines 31650,31722) ---*/
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) \
    && !defined(WOLFSSL_NO_TLS12)
static int test_dtls_seq_num_downgrade_check_num(byte* ioBuf, int ioBufLen,
        byte seq_num)
{
    EXPECT_DECLS;
    DtlsRecordLayerHeader* dtlsRH;
    byte sequence_number[8];

    XMEMSET(&sequence_number, 0, sizeof(sequence_number));

    ExpectIntGE(ioBufLen, sizeof(*dtlsRH));
    dtlsRH = (DtlsRecordLayerHeader*)ioBuf;
    ExpectIntEQ(dtlsRH->type, handshake);
    ExpectIntEQ(dtlsRH->pvMajor, DTLS_MAJOR);
    ExpectIntEQ(dtlsRH->pvMinor, DTLSv1_2_MINOR);
    sequence_number[7] = seq_num;
    ExpectIntEQ(XMEMCMP(sequence_number, dtlsRH->sequence_number,
            sizeof(sequence_number)), 0);

    return EXPECT_RESULT();
}
#endif

/*
 * Make sure that we send the correct sequence number after a HelloVerifyRequest
 * and after a HelloRetryRequest. This is testing the server side as it is
 * operating statelessly and should copy the sequence number of the ClientHello.
 */
int test_dtls_seq_num_downgrade(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLS_server_method), 0);

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_dtls_seq_num_downgrade_check_num(test_ctx.s_buff,
            test_ctx.s_len, 0), TEST_SUCCESS);
    /* HVR */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_dtls_seq_num_downgrade_check_num(test_ctx.c_buff,
            test_ctx.c_len, 0), TEST_SUCCESS);
    /* CH2 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_dtls_seq_num_downgrade_check_num(test_ctx.s_buff,
            test_ctx.s_len, 1), TEST_SUCCESS);
    /* Server first flight */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_dtls_seq_num_downgrade_check_num(test_ctx.c_buff,
            test_ctx.c_len, 1), TEST_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
static int test_dtls12_hvr_cookie_len_case(byte cookieLen, int reject)
{
    EXPECT_DECLS;
    struct test_memio_ctx io;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    enum {
        hvrBody = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ,
        hvrCookie = hvrBody + OPAQUE16_LEN + OPAQUE8_LEN,
        chSessionIdLen = hvrBody + OPAQUE16_LEN + RAN_LEN
    };
    byte hvr[hvrCookie + 255];
    const word32 bodyLen = OPAQUE16_LEN + OPAQUE8_LEN + (word32)cookieLen;
    int i;
    int ret;

    XMEMSET(&io, 0, sizeof(io));
    ExpectIntEQ(test_memio_setup(&io, &ctx, NULL, &ssl, NULL,
        wolfDTLSv1_2_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_connect(ssl), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(io.s_len, 0);
    test_memio_clear_buffer(&io, 0);

    /* Model a peer with its own cookie format. A wolfSSL server normally
     * issues a fixed-size cookie, so build a complete HVR in memory. */
    XMEMSET(hvr, 0, sizeof(hvr));
    hvr[0] = handshake;
    hvr[1] = DTLS_MAJOR;
    hvr[2] = DTLSv1_2_MINOR;
    c16toa((word16)(DTLS_HANDSHAKE_HEADER_SZ + bodyLen),
        hvr + DTLS_RECORD_HEADER_SZ - OPAQUE16_LEN);
    hvr[DTLS_RECORD_HEADER_SZ] = hello_verify_request;
    c32to24(bodyLen, hvr + DTLS_RECORD_HEADER_SZ + 1);
    c32to24(bodyLen, hvr + DTLS_RECORD_HEADER_SZ + 9);
    hvr[hvrBody] = DTLS_MAJOR;
    hvr[hvrBody + 1] = DTLSv1_2_MINOR;
    hvr[hvrCookie - 1] = cookieLen;
    for (i = 0; i < cookieLen; i++)
        hvr[hvrCookie + i] = (byte)(i + 1);

    ExpectIntEQ(test_memio_inject_message(&io, 1, (const char*)hvr,
        hvrCookie + cookieLen), 0);
    if (EXPECT_SUCCESS()) {
        ret = wolfSSL_connect(ssl);
        ExpectIntEQ(ret, WOLFSSL_FATAL_ERROR);
        if (reject) {
            ExpectIntEQ(wolfSSL_get_error(ssl, ret),
                WC_NO_ERR_TRACE(COOKIE_ERROR));
            /* Allow a fatal alert, but not a second ClientHello. */
            if (io.s_len != 0) {
                ExpectIntEQ(io.s_len, DTLS_RECORD_HEADER_SZ + ALERT_SIZE);
                ExpectIntEQ(io.s_buff[0], alert);
                ExpectIntEQ(io.s_buff[DTLS_RECORD_HEADER_SZ], alert_fatal);
            }
        }
        else {
            ExpectIntEQ(wolfSSL_get_error(ssl, ret), WOLFSSL_ERROR_WANT_READ);
            ExpectIntGT(io.s_len, chSessionIdLen);
            if (EXPECT_SUCCESS()) {
                int cookieOff = chSessionIdLen + 1 + io.s_buff[chSessionIdLen];

                ExpectIntEQ(io.s_buff[0], handshake);
                ExpectIntEQ(io.s_buff[DTLS_RECORD_HEADER_SZ], client_hello);
                ExpectIntGE(io.s_len, cookieOff + 1 + cookieLen);
                if (EXPECT_SUCCESS()) {
                    ExpectIntEQ(io.s_buff[cookieOff], cookieLen);
                    ExpectIntEQ(XMEMCMP(io.s_buff + cookieOff + 1,
                        hvr + hvrCookie, cookieLen), 0);
                }
            }
        }
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return EXPECT_RESULT();
}
#endif

int test_dtls12_hvr_cookie_len(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
    ExpectIntEQ(test_dtls12_hvr_cookie_len_case(MAX_COOKIE_LEN, 0),
        TEST_SUCCESS);
#if WOLFSSL_COOKIE_LEN < 255
    ExpectIntEQ(test_dtls12_hvr_cookie_len_case(MAX_COOKIE_LEN + 1, 1),
        TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/*-- old_seq_number (api.c lines 31953,32005) ---*/
/* A reused record sequence number on an unauthenticated record is not a
 * replay: epoch 0 records are not counted in the replay window, so the flight
 * is processed and the handshake completes without a retransmission. */
int test_dtls_old_seq_number(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* HVR */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server first flight */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Client second flight */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Modify the sequence number */
    {
        DtlsRecordLayerHeader* dtlsRH = (DtlsRecordLayerHeader*)test_ctx.s_buff;
        XMEMSET(dtlsRH->sequence_number, 0, sizeof(dtlsRH->sequence_number));
    }
    /* Server second flight: the client's flight is taken as is */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), 1);
    ExpectIntGT(test_ctx.c_len, 0);
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), 1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A DTLS 1.2 server that has not yet accepted a cookie must not let a record it
 * ignores advance its anti-replay window. A record with a high record sequence
 * number would otherwise leave every later ClientHello, which starts at zero,
 * looking like a replay, and the server would never answer one again. */
int test_dtls12_stateless_window(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    /* Handshake record, epoch 0, record sequence number 1000000, holding a
     * complete server_hello with a 32 byte body. A server drops the message
     * before it has seen a ClientHello, so nothing resets the state. */
    const byte spoof[] = {
        0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x42, 0x40,
        0x00, 0x2c,
        0x02, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);

    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)spoof,
        (int)sizeof(spoof)), 0);
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    if (EXPECT_SUCCESS() && ssl_s != NULL) {
        ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
        ExpectIntEQ((int)ssl_s->keys.peerSeq[0].nextSeq_lo, 0);
        ExpectIntEQ((int)ssl_s->keys.peerSeq[0].nextSeq_hi, 0);
    }

    /* The cookie exchange and the rest of the handshake still run. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A ClientHello the server turns away before the cookie exchange must leave
 * nothing behind, so the honest handshake that follows still completes. */
int test_dtls12_rejected_ch_transcript(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_RSA)
    const int verOff = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char ch[2048];
    int chSz = (int)sizeof(ch);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, ch, &chSz, 0), 0);
    ExpectIntGT(chSz, verOff + 1);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    /* A ClientHello with no valid version, which the server refuses. */
    if (EXPECT_SUCCESS())
        ch[verOff + 1] = (char)0xfe;
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, ch, chSz), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    /* Its alert goes to whoever sent it, not to the honest client. */
    while (EXPECT_SUCCESS() && test_ctx.c_msg_count > 1) {
        ExpectIntEQ(test_memio_drop_message(&test_ctx, 1,
            test_ctx.c_msg_count - 1), 0);
    }

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A DTLS 1.3 server that has not yet accepted a cookie drops a ClientHello
 * fragment that lies outside its message, like any other bad handshake header,
 * instead of reporting an error for it. */
int test_dtls13_stateless_bad_fragment(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    /* Handshake record, epoch 0, holding a client_hello fragment of 32 bytes at
     * offset 32 of a 32 byte message. */
    const byte spoof[] = {
        0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x2c,
        0x01, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x20,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)spoof,
        (int)sizeof(spoof)), 0);
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    if (EXPECT_SUCCESS() && ssl_s != NULL)
        ExpectIntEQ(ssl_s->options.dtlsStateful, 0);

    /* The cookie exchange and the rest of the handshake still run. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Re-frame a protected dtls12_cid record as the given wire type and strip the
 * CID. The MAC doesn't cover the wire type, so the record still authenticates
 * and is dispatched on the forged type. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS_CID) \
    && !defined(WOLFSSL_NO_TLS12)
static int test_dtls12_cid_type_swap_to(byte type)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    const char msg[] = "hello";
    char readBuf[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, client_cid, sizeof(client_cid)), 1);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    test_memio_clear_buffer(&test_ctx, 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(test_ctx.s_buff[0], dtls12_cid);
    ExpectIntGT(test_ctx.s_len, (int)(DTLS12_CID_OFFSET + sizeof(client_cid)));

    /* drop the CID and forge the wire type */
    if (EXPECT_SUCCESS()) {
        int cidSz = (int)sizeof(client_cid);
        test_ctx.s_buff[0] = type;
        XMEMMOVE(test_ctx.s_buff + DTLS12_CID_OFFSET,
                 test_ctx.s_buff + DTLS12_CID_OFFSET + cidSz,
                 (size_t)(test_ctx.s_len - DTLS12_CID_OFFSET - cidSz));
        test_ctx.s_len -= cidSz;
        test_ctx.s_msg_sizes[0] -= cidSz;
    }

    /* the record must be dropped, not delivered or acted on */
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

int test_dtls12_cid_record_type_swap(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS_CID) \
    && !defined(WOLFSSL_NO_TLS12)
    ExpectIntEQ(test_dtls12_cid_type_swap_to(application_data), TEST_SUCCESS);
    ExpectIntEQ(test_dtls12_cid_type_swap_to(alert), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A client that offers a CID the server ignores must keep accepting ordinary
 * protected records. The rx CID stays configured on the DTLS 1.2 client, so the
 * dtls12_cid requirement must key off the negotiated state, not the setting. */
int test_dtls12_cid_not_negotiated(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS_CID) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    const char msg[] = "hello";
    char readBuf[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    /* Only the client asks for a CID. */
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, client_cid, sizeof(client_cid)), 1);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), (int)sizeof(msg));
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)),
            (int)sizeof(msg));
    ExpectStrEQ(readBuf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Renegotiate at the given server epoch and report whether it was allowed. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION) && \
    defined(HAVE_SERVER_RENEGOTIATION_INFO) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_WOLFSSL_CLIENT)
static int test_dtls12_scr_epoch_wrap_at(word16 epoch, int expectAccept)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_ALERT_HISTORY h;
    char readBuf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Only the server's send epoch. Moving the receive epochs would drop the
     * ClientHello, and moving the client's would trip _Rehandshake(). */
    if (EXPECT_SUCCESS() && ssl_s != NULL)
        ssl_s->keys.dtls_epoch = epoch;

    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);

    ExpectIntEQ(wolfSSL_SSL_renegotiate_pending(ssl_s),
            expectAccept ? 1 : 0);
    if (!expectAccept) {
        /* refused with a warning alert, epoch untouched */
        XMEMSET(&h, 0, sizeof(h));
        ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &h), WOLFSSL_SUCCESS);
        ExpectIntEQ(h.last_tx.level, alert_warning);
        ExpectIntEQ(h.last_tx.code, no_renegotiation);
        if (EXPECT_SUCCESS() && ssl_s != NULL)
            ExpectIntEQ((int)ssl_s->keys.dtls_epoch, (int)epoch);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

int test_dtls12_scr_epoch_wrap(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION) && \
    defined(HAVE_SERVER_RENEGOTIATION_INFO) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_WOLFSSL_CLIENT)
    ExpectIntEQ(test_dtls12_scr_epoch_wrap_at(0xFFFF, 0), TEST_SUCCESS);
    /* one below the boundary still renegotiates */
    ExpectIntEQ(test_dtls12_scr_epoch_wrap_at(0xFFFE, 1), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* Ask the client to renegotiate with one of its epoch counters at the wrap
 * boundary. Covers both disjuncts of the _Rehandshake() epoch check. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION) && \
    defined(HAVE_SERVER_RENEGOTIATION_INFO) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_WOLFSSL_CLIENT)
static int test_dtls12_scr_client_epoch_wrap_at(int useRecvEpoch)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        if (useRecvEpoch)
            ssl_c->keys.peerSeq[0].nextEpoch = 0xFFFF;
        else
            ssl_c->keys.dtls_epoch = 0xFFFF;
    }

    /* refused locally: nothing is put on the wire */
    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c),
            WC_NO_ERR_TRACE(SECURE_RENEGOTIATION_E));
    ExpectIntEQ(test_ctx.c_len, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

int test_dtls12_scr_client_epoch_wrap(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_SECURE_RENEGOTIATION) && \
    defined(HAVE_SERVER_RENEGOTIATION_INFO) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_WOLFSSL_CLIENT)
    ExpectIntEQ(test_dtls12_scr_client_epoch_wrap_at(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls12_scr_client_epoch_wrap_at(1), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_dtls12_seq_num_wrap(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char msg[] = "wrap";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* one below the last legal 48 bit sequence number */
    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        ssl_c->keys.dtls_sequence_number_hi = 0xFFFF;
        ssl_c->keys.dtls_sequence_number_lo = 0xFFFFFFFEU;
    }

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        ExpectIntEQ((int)ssl_c->keys.dtls_sequence_number_hi, 0xFFFF);
        ExpectIntEQ(ssl_c->keys.dtls_sequence_number_lo, 0xFFFFFFFFU);
    }

    /* the next record would wrap the counter back to 0 */
    test_memio_clear_buffer(&test_ctx, 0);
    ExpectIntLT(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), 0);
    ExpectIntEQ(test_ctx.s_len, 0);
    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        ExpectIntEQ((int)ssl_c->keys.dtls_sequence_number_hi, 0xFFFF);
        ExpectIntEQ(ssl_c->keys.dtls_sequence_number_lo, 0xFFFFFFFFU);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A record from 2^32 - 4 records back must not pass the replay window once the
 * expected sequence number has crossed into the next high word. */
int test_dtls12_replay_window_hi_wrap(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char old_rec[256];
    int old_rec_len = sizeof(old_rec);
    byte buf[8];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* record 0000:0000000F, delivered and kept for replay */
    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        ssl_c->keys.dtls_sequence_number_hi = 0;
        ssl_c->keys.dtls_sequence_number_lo = 0x0F;
    }
    ExpectIntEQ(wolfSSL_write(ssl_c, "A", 1), 1);
    ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, old_rec, &old_rec_len,
        0), 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), 1);

    /* record 0001:0000000A, server now expects 0001:0000000B */
    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        ssl_c->keys.dtls_sequence_number_hi = 1;
        ssl_c->keys.dtls_sequence_number_lo = 0x0A;
    }
    ExpectIntEQ(wolfSSL_write(ssl_c, "B", 1), 1);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), 1);

    /* replay of 0000:0000000F must be dropped */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, old_rec, old_rec_len),
        0);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- dtls12_missing_finished (api.c lines 32007,32068) ---*/
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
/* Drive a DTLS 1.3 handshake up to the point where the client has sent its
 * second ClientHello (carrying the HRR cookie), with the cookie signed by
 * secret s1.  Leaves ssl_s about to process that ClientHello. */
static int test_dtls13_hrr_cookie_pump_to_ch2(struct test_memio_ctx* test_ctx,
    WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c, WOLFSSL** ssl_s,
    const byte* s1, word32 s1Sz)
{
    EXPECT_DECLS;
    int group = WOLFSSL_ECC_SECP256R1;

    ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* Force a single ECC key share so the ClientHello is not fragmented. */
    ExpectIntEQ(wolfSSL_set_groups(*ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(*ssl_s, &group, 1), WOLFSSL_SUCCESS);

    /* Server signs the HRR cookie with the primary secret s1. */
    ExpectIntEQ(wolfSSL_send_hrr_cookie(*ssl_s, s1, s1Sz), WOLFSSL_SUCCESS);

    /* CH1 */
    ExpectIntEQ(wolfSSL_connect(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* HRR (cookie signed with s1) */
    ExpectIntEQ(wolfSSL_accept(*ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 carrying the s1 cookie */
    ExpectIntEQ(wolfSSL_connect(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    return EXPECT_RESULT();
}
#endif

/* A cookie issued under the previous (now secondary) secret is still accepted
 * after an application-driven secret rotation on a stateless DTLS 1.3 server. */
int test_dtls13_hrr_cookie_secret_secondary(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[32];
    byte s2[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0xA5, sizeof(s2));

    ExpectIntEQ(test_dtls13_hrr_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    /* The secondary-secret API is server side only. */
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_c, s1, sizeof(s1)),
        WC_NO_ERR_TRACE(SIDE_ERROR));

    /* Application rotates the cookie secret before CH2 is processed: s2 becomes
     * the primary, and s1 is installed as the secondary (verify-only) secret. */
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, s2, sizeof(s2)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, s1, sizeof(s1)),
        WOLFSSL_SUCCESS);

    /* The cookie (signed with s1) must verify against the secondary secret and
     * the handshake must complete. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Setting a primary keeps a secondary the application set, even after a
 * NULL primary in between. */
int test_dtls13_hrr_cookie_secret_secondary_null_primary(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[32];
    byte s2[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0xA5, sizeof(s2));

    ExpectIntEQ(test_dtls13_hrr_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, s1, sizeof(s1)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, NULL, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, s2, sizeof(s2)),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ssl_s);
    ExpectNotNull(ssl_s->buffers.tls13CookieSecretSecondary.buffer);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A cookie whose signing secret is neither the primary nor the secondary secret
 * (rotated out entirely) is rejected with HRR_COOKIE_ERROR. */
int test_dtls13_hrr_cookie_secret_secondary_dropped(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[32];
    byte s2[32];
    byte s3[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0x22, sizeof(s2));
    XMEMSET(s3, 0x11, sizeof(s3));

    ExpectIntEQ(test_dtls13_hrr_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    /* Two rotations have happened: s1 is now neither the primary (s3) nor the
     * secondary (s2) secret. */
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, s3, sizeof(s3)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, s2, sizeof(s2)),
        WOLFSSL_SUCCESS);

    /* Server drops the ClientHello carrying the unverifiable cookie and sends
     * an illegal_parameter alert; the handshake cannot complete. */
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    {
        WOLFSSL_ALERT_HISTORY h;
        XMEMSET(&h, 0, sizeof(h));
        ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
        ExpectIntEQ(h.last_rx.code, illegal_parameter);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
/* Assert that the pumped CH2 cookie is rejected: the handshake does not
 * complete and the client receives an illegal_parameter alert. */
static int test_dtls13_hrr_assert_rejected(WOLFSSL* ssl_c, WOLFSSL* ssl_s)
{
    EXPECT_DECLS;
    WOLFSSL_ALERT_HISTORY h;

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    XMEMSET(&h, 0, sizeof(h));
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_rx.code, illegal_parameter);

    return EXPECT_RESULT();
}

/* Set primary=p and secondary=q on a fresh DTLS 1.3 server, then drive the
 * handshake until the client has sent CH2.  The cookie is issued during the
 * HRR step (and per the contract must be signed with the primary p).  Leaves
 * ssl_s about to process CH2. */
static int test_dtls13_hrr_issue_with_secondary(struct test_memio_ctx* test_ctx,
    WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c, WOLFSSL** ssl_s,
    const byte* p, word32 pSz, const byte* q, word32 qSz)
{
    EXPECT_DECLS;
    int group = WOLFSSL_ECC_SECP256R1;

    ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(*ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(*ssl_s, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(*ssl_s, p, pSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(*ssl_s, q, qSz),
        WOLFSSL_SUCCESS);

    /* CH1 */
    ExpectIntEQ(wolfSSL_connect(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* HRR - cookie issued here */
    ExpectIntEQ(wolfSSL_accept(*ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 carrying the issued cookie */
    ExpectIntEQ(wolfSSL_connect(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    return EXPECT_RESULT();
}
#endif

/* Clearing the secondary secret (NULL/0) makes a cookie issued under it stop
 * verifying again. */
int test_dtls13_hrr_cookie_secret_secondary_cleared(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[32];
    byte s2[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0xA5, sizeof(s2));

    ExpectIntEQ(test_dtls13_hrr_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    /* Rotate primary to s2 and install s1 as the secondary - this alone would
     * make the s1 cookie verify. */
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, s2, sizeof(s2)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, s1, sizeof(s1)),
        WOLFSSL_SUCCESS);
    /* But clearing it again must drop it. */
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, NULL, 0),
        WOLFSSL_SUCCESS);

    /* The s1 cookie is no longer accepted (only primary s2 remains). */
    ExpectIntEQ(test_dtls13_hrr_assert_rejected(ssl_c, ssl_s), TEST_SUCCESS);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A cookie that matches the primary secret is accepted on the normal fast path
 * even when a (different) secondary secret is configured. */
int test_dtls13_hrr_cookie_secret_primary_wins(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[32];
    byte s2[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0xA5, sizeof(s2));

    ExpectIntEQ(test_dtls13_hrr_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    /* Primary still s1 (matches the cookie); a different secondary is present
     * but must not be needed. */
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, s2, sizeof(s2)),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Setting the secondary secret equal to the primary is harmless (guards against
 * duplication/double-free regressions). */
int test_dtls13_hrr_cookie_secret_same_as_primary(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));

    ExpectIntEQ(test_dtls13_hrr_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, s1, sizeof(s1)),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Replacing the secondary secret keeps only the most recent value: the old
 * secondary is discarded and the new one is active (single overlap window). */
int test_dtls13_hrr_cookie_secret_secondary_replaced(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte sP[32];
    byte sA[32];
    byte sB[32];

    XMEMSET(sP, 0x11, sizeof(sP));
    XMEMSET(sA, 0x5A, sizeof(sA));
    XMEMSET(sB, 0xA5, sizeof(sB));

    /* Replacing secondary sA with sB discards sA: a cookie signed with sA is
     * then rejected (neither primary sP nor secondary sB). */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_dtls13_hrr_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, sA, sizeof(sA)), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, sP, sizeof(sP)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, sA, sizeof(sA)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, sB, sizeof(sB)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_hrr_assert_rejected(ssl_c, ssl_s), TEST_SUCCESS);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = NULL; ctx_c = NULL; ssl_s = NULL; ctx_s = NULL;

    /* The replacement value sB is active: a cookie signed with sB verifies. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_dtls13_hrr_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, sB, sizeof(sB)), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, sP, sizeof(sP)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, sA, sizeof(sA)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, sB, sizeof(sB)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The secondary secret is verify-only: cookies are always issued with the
 * primary, never the secondary. */
int test_dtls13_hrr_cookie_secret_issue_uses_primary(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte p[32];
    byte q[32];

    XMEMSET(p, 0x5A, sizeof(p));
    XMEMSET(q, 0xA5, sizeof(q));

    /* Control: with primary=p, secondary=q at issue time, dropping the
     * secondary and keeping only the primary p still verifies the cookie -
     * confirming the cookie is valid under p. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_dtls13_hrr_issue_with_secondary(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, p, sizeof(p), q, sizeof(q)), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, NULL, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = NULL; ctx_c = NULL; ssl_s = NULL; ctx_s = NULL;

    /* Test: making the secondary value q the only secret rejects the cookie.
     * If issuance had (incorrectly) used the secondary q, the cookie would now
     * verify - so rejection proves the cookie was signed with the primary p. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_dtls13_hrr_issue_with_secondary(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, p, sizeof(p), q, sizeof(q)), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, q, sizeof(q)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, NULL, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_hrr_assert_rejected(ssl_c, ssl_s), TEST_SUCCESS);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Argument validation for the secondary cookie-secret APIs. */
int test_dtls13_hrr_cookie_secret_secondary_args(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s[16];

    XMEMSET(s, 0x5A, sizeof(s));

    /* NULL ssl is rejected by both APIs. */
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(NULL, s, sizeof(s)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(NULL, s, sizeof(s)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* DTLS 1.3 objects: client side is rejected, server side accepts, and the
     * NULL/0 clear forms both succeed. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_c, s, sizeof(s)),
        WC_NO_ERR_TRACE(SIDE_ERROR));
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, s, sizeof(s)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, NULL, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, s, 0),
        WOLFSSL_SUCCESS);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = NULL; ctx_c = NULL; ssl_s = NULL; ctx_s = NULL;

    /* The DTLS 1.3 secondary API is DTLS only: a (non-DTLS) TLS 1.3 server is
     * rejected. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, s, sizeof(s)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = NULL; ctx_c = NULL; ssl_s = NULL; ctx_s = NULL;

#ifndef WOLFSSL_NO_TLS12
    /* A non-TLS-1.3 object (DTLS 1.2 server) is rejected by the 1.3 API. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, s, sizeof(s)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_disable_hrr_cookie() frees the secondary secret and clears its
 * pointer.  Arming and disabling twice exercises that free/zeroize path more
 * than once, so a free-without-clear is caught under ASAN /
 * WOLFSSL_CHECK_MEM_ZERO instead of going unnoticed. */
int test_dtls13_hrr_cookie_secret_secondary_disabled(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte sP[32];
    byte sS[32];

    XMEMSET(sP, 0x11, sizeof(sP));
    XMEMSET(sS, 0x5A, sizeof(sS));

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* Round 1: arm primary + secondary, then disable frees both. */
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, sP, sizeof(sP)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, sS, sizeof(sS)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);

    /* Round 2: re-arm and disable again.  The first disable must have cleared
     * the secondary pointer, so this neither double-frees nor leaks. */
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, sP, sizeof(sP)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, sS, sizeof(sS)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);

    /* Disabling again with nothing armed is a no-op success. */
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(WOLFSSL_SMALL_STACK) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(WOLFSSL_CHECK_MEM_ZERO)
/* Exact-size, count-down failing allocator for the cookie-verify Hmac
 * allocations. TlsCheckCookieMac() allocates sizeof(Hmac) through
 * WC_ALLOC_VAR_EX(), and failing exactly that size is the only
 * deterministic way to make it return a non-cookie error (MEMORY_E).
 * The count-down selects which verify allocation fails: hit 1 is the
 * primary secret verify (tls13.c:7889), hit 2 the secondary verify-only
 * one (tls13.c:7899). */
static size_t cookie_alloc_fail_sz = 0;
static int    cookie_alloc_fail_on = 0;
static int    cookie_alloc_hits = 0;
static wolfSSL_Malloc_cb  cookie_alloc_prev_malloc = NULL;
static wolfSSL_Free_cb    cookie_alloc_prev_free = NULL;
static wolfSSL_Realloc_cb cookie_alloc_prev_realloc = NULL;

static void* cookie_alloc_fail_malloc(size_t size)
{
    if (cookie_alloc_fail_on != 0 && size == cookie_alloc_fail_sz) {
        cookie_alloc_hits++;
        if (cookie_alloc_hits == cookie_alloc_fail_on) {
            return NULL;
        }
    }
    return (cookie_alloc_prev_malloc != NULL) ?
        cookie_alloc_prev_malloc(size) : malloc(size);
}

static void cookie_alloc_fail_free(void* ptr)
{
    if (cookie_alloc_prev_free != NULL) {
        cookie_alloc_prev_free(ptr);
    }
    else {
        free(ptr);
    }
}

static void* cookie_alloc_fail_realloc(void* ptr, size_t size)
{
    return (cookie_alloc_prev_realloc != NULL) ?
        cookie_alloc_prev_realloc(ptr, size) : realloc(ptr, size);
}

/* One round: pump a cookie signed with s1 to CH2, rotate to s2 primary and
 * s1 secondary (the queued cookie then fails the primary verify with
 * HRR_COOKIE_ERROR), and fail the failOn-th sizeof(Hmac) allocation while
 * CH2 is processed. Captures the server's accept result. */
static int test_dtls13_hrr_cookie_alloc_round(int failOn, int* accRet,
    int* accErr)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[32];
    byte s2[32];
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0xA5, sizeof(s2));

    ExpectIntEQ(test_dtls13_hrr_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    /* Rotate: s2 becomes primary, s1 the verify-only secondary. The queued
     * cookie was signed with s1, so the primary verify mismatches. The HRR
     * itself allocated its cookie Hmac before this point. */
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, s2, sizeof(s2)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, s1,
        sizeof(s1)), WOLFSSL_SUCCESS);

    /* Fail the failOn-th sizeof(Hmac) allocation from here on. */
    ExpectIntEQ(wolfSSL_GetAllocators(&cookie_alloc_prev_malloc,
        &cookie_alloc_prev_free, &cookie_alloc_prev_realloc), 0);
    cookie_alloc_fail_sz = sizeof(Hmac);
    cookie_alloc_fail_on = failOn;
    cookie_alloc_hits = 0;
    ExpectIntEQ(wolfSSL_SetAllocators(cookie_alloc_fail_malloc,
        cookie_alloc_fail_free, cookie_alloc_fail_realloc), 0);

    ret = wolfSSL_accept(ssl_s);

    /* Restore before any assertion can bail out, so a failure here does not
     * leak the failing allocator into the rest of the group. */
    cookie_alloc_fail_on = 0;
    (void)wolfSSL_SetAllocators(cookie_alloc_prev_malloc,
        cookie_alloc_prev_free, cookie_alloc_prev_realloc);

    *accRet = ret;
    *accErr = (ret == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) ?
        wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) : 0;

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif /* alloc-fail fixture */

/* The cookie-verify HMAC allocation fails while CH2 is processed, once at
 * the primary verify and once at the secondary verify. Each round drives
 * the allocation-failure return row to its only true partner:
 * the MAC-mismatch row (T,F) comes from the secret rotation itself and the
 * valid-cookie row (F,*) from test_tls13_hrr_cookie_handshake(), so
 * without these rounds neither operand of tls13.c:7889 nor of :7899 has an
 * independence pair. Only built with WOLFSSL_SMALL_STACK: without it
 * WC_ALLOC_VAR_EX is WC_DO_NOTHING and the Hmac context is a stack array,
 * so TlsCheckCookieMac has no allocation to fail and both rows are dead
 * there. The campaign unions the small_stack variant, which covers them. */
int test_dtls13_hrr_cookie_alloc_fail(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    defined(WOLFSSL_SMALL_STACK) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(WOLFSSL_CHECK_MEM_ZERO)
    int roundRet = 0;
    int roundErr = 0;

    /* Round A: the primary verify allocation (hit 1) fails -> :7889 (T,T). */
    ExpectIntEQ(test_dtls13_hrr_cookie_alloc_round(1, &roundRet, &roundErr),
        TEST_SUCCESS);
    ExpectIntNE(roundRet, WOLFSSL_SUCCESS);
    ExpectIntEQ(roundErr, WC_NO_ERR_TRACE(MEMORY_E));

    /* Round B: the primary verify passes (hit 1) and the secondary verify
     * allocation (hit 2) fails -> :7899 (T,T). */
    ExpectIntEQ(test_dtls13_hrr_cookie_alloc_round(2, &roundRet, &roundErr),
        TEST_SUCCESS);
    ExpectIntNE(roundRet, WOLFSSL_SUCCESS);
    ExpectIntEQ(roundErr, WC_NO_ERR_TRACE(MEMORY_E));
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
/* Drive a DTLS 1.2 handshake up to the point where the client has sent its
 * second ClientHello (carrying the HelloVerifyRequest cookie), with the cookie
 * signed by secret s1.  Leaves ssl_s about to process that ClientHello. */
static int test_dtls12_cookie_pump_to_ch2(struct test_memio_ctx* test_ctx,
    WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c, WOLFSSL** ssl_s,
    const byte* s1, word32 s1Sz)
{
    EXPECT_DECLS;

    ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);

    /* Server signs the HelloVerifyRequest cookie with the primary secret s1. */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(*ssl_s, s1, s1Sz), 0);

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* HVR (cookie signed with s1) */
    ExpectIntEQ(wolfSSL_negotiate(*ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 carrying the s1 cookie */
    ExpectIntEQ(wolfSSL_negotiate(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    return EXPECT_RESULT();
}

/* Set primary=p and secondary=q on a fresh DTLS 1.2 server, then drive the
 * handshake until the client has sent CH2.  The cookie is issued in the
 * HelloVerifyRequest (and per the contract must be signed with the primary p).
 * Leaves ssl_s about to process CH2. */
static int test_dtls12_cookie_issue_with_secondary(
    struct test_memio_ctx* test_ctx, WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s,
    WOLFSSL** ssl_c, WOLFSSL** ssl_s, const byte* p, word32 pSz,
    const byte* q, word32 qSz)
{
    EXPECT_DECLS;

    ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(*ssl_s, p, pSz), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(*ssl_s, q, qSz), 0);

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* HVR - cookie issued here */
    ExpectIntEQ(wolfSSL_negotiate(*ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 carrying the issued cookie */
    ExpectIntEQ(wolfSSL_negotiate(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    return EXPECT_RESULT();
}
#endif

/* A DTLS 1.2 cookie issued under the previous (now secondary) secret is still
 * accepted after an application-driven secret rotation: the server becomes
 * stateful immediately instead of issuing another HelloVerifyRequest. */
int test_dtls12_cookie_secret_secondary(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[16];
    byte s2[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0xA5, sizeof(s2));

    ExpectIntEQ(test_dtls12_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    /* Application rotates the cookie secret before CH2 is processed: s2 becomes
     * the primary, and s1 is installed as the secondary (verify-only) secret. */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s, s2, sizeof(s2)), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, s1, sizeof(s1)), 0);

    /* Server processes CH2: the cookie verifies against the secondary secret,
     * so the server enters stateful processing rather than re-issuing an HVR. */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);

    /* And the handshake completes. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Setting a primary keeps a secondary the application set, even after a
 * NULL primary in between. */
int test_dtls12_cookie_secret_secondary_null_primary(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[16];
    byte s2[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0xA5, sizeof(s2));

    ExpectIntEQ(test_dtls12_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, s1, sizeof(s1)),
        0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s, NULL, 0), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s, s2, sizeof(s2)), 0);
    ExpectNotNull(ssl_s);
    ExpectNotNull(ssl_s->buffers.dtlsCookieSecretSecondary.buffer);

    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* When the signing secret has been rotated out of both the primary and the
 * secondary slot, the DTLS 1.2 cookie no longer verifies, so the server stays
 * stateless and re-issues a HelloVerifyRequest instead of accepting CH2. */
int test_dtls12_cookie_secret_secondary_dropped(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[16];
    byte s2[16];
    byte s3[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0x22, sizeof(s2));
    XMEMSET(s3, 0x11, sizeof(s3));

    ExpectIntEQ(test_dtls12_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    /* Two rotations have happened: s1 is now neither the primary (s3) nor the
     * secondary (s2) secret. */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s, s3, sizeof(s3)), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, s2, sizeof(s2)), 0);

    /* Server processes CH2: the cookie does not verify, so it stays stateless
     * (re-issuing a HelloVerifyRequest) rather than accepting the ClientHello. */
    test_memio_clear_buffer(&test_ctx, 1); /* drop anything queued to client */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    /* And it actually emitted a fresh HelloVerifyRequest to the client. */
    ExpectIntGT(test_ctx.c_len, DTLS_RECORD_HEADER_SZ);
    ExpectIntEQ(test_ctx.c_buff[0], handshake);
    ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ], hello_verify_request);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Clearing the DTLS 1.2 secondary secret (NULL/0) makes a cookie issued under
 * it stop verifying again. */
int test_dtls12_cookie_secret_secondary_cleared(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[16];
    byte s2[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0xA5, sizeof(s2));

    ExpectIntEQ(test_dtls12_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    /* Rotate primary to s2 and install s1 as the secondary - this alone would
     * make the s1 cookie verify - then clear the secondary again. */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s, s2, sizeof(s2)), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, s1, sizeof(s1)), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, s1, 0), 0);

    /* Server processes CH2: the s1 cookie no longer verifies (only primary s2
     * remains), so the server stays stateless. */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A DTLS 1.2 cookie that matches the primary secret is accepted on the normal
 * fast path even when a (different) secondary secret is configured. */
int test_dtls12_cookie_secret_primary_wins(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[16];
    byte s2[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0xA5, sizeof(s2));

    ExpectIntEQ(test_dtls12_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    /* Primary still s1 (matches the cookie); a different secondary is present
     * but must not be needed. */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, s2, sizeof(s2)), 0);

    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Setting the DTLS 1.2 secondary secret equal to the primary is harmless
 * (guards against duplication/double-free regressions). */
int test_dtls12_cookie_secret_same_as_primary(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));

    ExpectIntEQ(test_dtls12_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, s1, sizeof(s1)), 0);

    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Replacing the DTLS 1.2 secondary secret keeps only the most recent value:
 * the old secondary is discarded and the new one is active. */
int test_dtls12_cookie_secret_secondary_replaced(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte sP[16];
    byte sA[16];
    byte sB[16];

    XMEMSET(sP, 0x11, sizeof(sP));
    XMEMSET(sA, 0x5A, sizeof(sA));
    XMEMSET(sB, 0xA5, sizeof(sB));

    /* Replacing secondary sA with sB discards sA: a cookie signed with sA is
     * then not accepted (neither primary sP nor secondary sB). */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_dtls12_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, sA, sizeof(sA)), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s, sP, sizeof(sP)), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, sA, sizeof(sA)), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, sB, sizeof(sB)), 0);
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = NULL; ctx_c = NULL; ssl_s = NULL; ctx_s = NULL;

    /* The replacement value sB is active: a cookie signed with sB verifies. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_dtls12_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, sB, sizeof(sB)), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s, sP, sizeof(sP)), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, sA, sizeof(sA)), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, sB, sizeof(sB)), 0);
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The DTLS 1.2 secondary secret is verify-only: cookies are always issued with
 * the primary, never the secondary. */
int test_dtls12_cookie_secret_issue_uses_primary(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte p[16];
    byte q[16];

    XMEMSET(p, 0x5A, sizeof(p));
    XMEMSET(q, 0xA5, sizeof(q));

    /* Control: with primary=p, secondary=q at issue time, dropping the
     * secondary and keeping only the primary p still verifies the cookie -
     * confirming the cookie is valid under p. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_dtls12_cookie_issue_with_secondary(&test_ctx, &ctx_c,
        &ctx_s, &ssl_c, &ssl_s, p, sizeof(p), q, sizeof(q)), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, NULL, 0), 0);
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = NULL; ctx_c = NULL; ssl_s = NULL; ctx_s = NULL;

    /* Test: making the secondary value q the only secret stops the cookie from
     * verifying.  If issuance had (incorrectly) used the secondary q, the
     * cookie would now verify - so rejection proves it was signed with the
     * primary p. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_dtls12_cookie_issue_with_secondary(&test_ctx, &ctx_c,
        &ctx_s, &ssl_c, &ssl_s, p, sizeof(p), q, sizeof(q)), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s, q, sizeof(q)), 0);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, NULL, 0), 0);
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- cookie age --------------------------------------------------------------*/
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_ASN_TIME) && !defined(NO_ASN)
/* The cookie age tests set the clock with wc_SetTimeCb(): cookies are
 * timed by wc_Time() where the build has it */
#define TEST_COOKIE_AGE
#endif

#ifdef TEST_COOKIE_AGE
static time_t test_cookie_clock_base = 0;
static time_t test_cookie_clock_skew = 0;

static time_t test_cookie_clock_cb(time_t* t)
{
    time_t now = test_cookie_clock_base + test_cookie_clock_skew;
    if (t != NULL)
        *t = now;
    return now;
}

/* Stop the clock before the cookie is issued: a tick between the issue and
 * the check would change the age the bounds are tested at */
static int test_cookie_clock_stop(void)
{
    test_cookie_clock_base = XTIME(NULL);
    test_cookie_clock_skew = 0;
    return wc_SetTimeCb(test_cookie_clock_cb);
}

/* Run the server over the second ClientHello with the clock moved skew
 * seconds, so its cookie is that much older, or issued that far ahead when
 * negative. Restarts the clock. */
static int test_cookie_age_accept(WOLFSSL* ssl_s, time_t skew)
{
    EXPECT_DECLS;
    int ret;

    test_cookie_clock_skew = skew;
    ret = wolfSSL_accept(ssl_s);
    ExpectIntEQ(wc_SetTimeCb(NULL), 0);
    test_cookie_clock_skew = 0;
    ExpectIntEQ(ret, -1);
    return EXPECT_RESULT();
}

/* run(skew, stale) checks that a cookie is rejected, or not, once the clock
 * has moved skew seconds. With the age check disabled every cookie verifies. */
static int test_cookie_age_cases(int (*run)(time_t skew, int stale))
{
    EXPECT_DECLS;
#if WOLFSSL_COOKIE_MAX_AGE > 0
    /* Past the age limit */
    ExpectIntEQ(run((time_t)WOLFSSL_COOKIE_MAX_AGE + 1, 1), TEST_SUCCESS);
    /* Issued ahead of the clock: by all the skew allowed, and a second more.
     * With no skew allowed the first is a cookie of this second. */
    ExpectIntEQ(run(-(time_t)WOLFSSL_COOKIE_MAX_SKEW, 0), TEST_SUCCESS);
    ExpectIntEQ(run(-(time_t)WOLFSSL_COOKIE_MAX_SKEW - 1, 1), TEST_SUCCESS);
#else
    ExpectIntEQ(run(3601, 0), TEST_SUCCESS);
    ExpectIntEQ(run(-3601, 0), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}
#endif

#if defined(TEST_COOKIE_AGE) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE)
static int test_dtls13_hrr_cookie_age_ex(time_t skew, int stale)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte s1[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    ExpectIntEQ(test_cookie_clock_stop(), 0);
    ExpectIntEQ(test_dtls13_hrr_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    ExpectIntEQ(test_cookie_age_accept(ssl_s, skew), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    if (stale) {
        /* A stale cookie is a bad one: a fatal illegal_parameter alert and
         * the server stays stateless, ready for the next ClientHello */
        ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
        ExpectIntGT(test_ctx.c_len, DTLS_RECORD_HEADER_SZ + 1);
        ExpectIntEQ(test_ctx.c_buff[0], alert);
        ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ], alert_fatal);
        ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ + 1],
            illegal_parameter);
        test_memio_clear_buffer(&test_ctx, 1);
        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, NULL,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    }
    else {
        /* The cookie verifies */
        ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
        ExpectIntEQ(test_ctx.c_len > DTLS_RECORD_HEADER_SZ &&
            test_ctx.c_buff[0] == alert, 0);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Restore the clock even when a check failed */
    (void)wc_SetTimeCb(NULL);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A DTLS 1.3 HelloRetryRequest cookie older than WOLFSSL_COOKIE_MAX_AGE, or
 * issued more than WOLFSSL_COOKIE_MAX_SKEW ahead of the clock, is rejected
 * like a forged one. */
int test_dtls13_hrr_cookie_age(void)
{
    EXPECT_DECLS;
#if defined(TEST_COOKIE_AGE) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE)
    ExpectIntEQ(test_cookie_age_cases(test_dtls13_hrr_cookie_age_ex),
        TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_COOKIE_AGE) && !defined(WOLFSSL_NO_TLS12)
static int test_dtls12_cookie_age_ex(time_t skew, int stale)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    ExpectIntEQ(test_cookie_clock_stop(), 0);
    ExpectIntEQ(test_dtls12_cookie_pump_to_ch2(&test_ctx, &ctx_c, &ctx_s,
        &ssl_c, &ssl_s, s1, sizeof(s1)), TEST_SUCCESS);

    ExpectIntEQ(test_cookie_age_accept(ssl_s, skew), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_ctx.c_len, DTLS_RECORD_HEADER_SZ);
    ExpectIntEQ(test_ctx.c_buff[0], handshake);
    if (stale) {
        /* A stale cookie is a bad one: a new HelloVerifyRequest and the
         * server stays stateless. A fresh client gets a fresh cookie. */
        ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
        ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ],
            hello_verify_request);
        test_memio_clear_buffer(&test_ctx, 1);
        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, NULL,
            wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    }
    else {
        /* The cookie verifies */
        ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
        ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ], server_hello);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Restore the clock even when a check failed */
    (void)wc_SetTimeCb(NULL);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* As test_dtls13_hrr_cookie_age() for the DTLS 1.2 HelloVerifyRequest
 * cookie. */
int test_dtls12_cookie_age(void)
{
    EXPECT_DECLS;
#if defined(TEST_COOKIE_AGE) && !defined(WOLFSSL_NO_TLS12)
    ExpectIntEQ(test_cookie_age_cases(test_dtls12_cookie_age_ex),
        TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_COOKIE_AGE) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && defined(HAVE_ECC) && \
    !defined(NO_ECC256)
static int test_tls13_hrr_cookie_age_ex(time_t skew, int stale)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte s1[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    ExpectIntEQ(test_cookie_clock_stop(), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, s1, sizeof(s1)),
        WOLFSSL_SUCCESS);

    /* CH1, HRR with cookie, CH2 */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_memio_msg_is_hello_retry_request(&test_ctx), 1);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    ExpectIntEQ(test_cookie_age_accept(ssl_s, skew), TEST_SUCCESS);
    if (stale) {
        /* A stale cookie is a bad one: a fatal illegal_parameter alert */
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1),
            WC_NO_ERR_TRACE(HRR_COOKIE_ERROR));
        ExpectIntGT(test_ctx.c_len, RECORD_HEADER_SZ + 1);
        ExpectIntEQ(test_ctx.c_buff[0], alert);
        ExpectIntEQ(test_ctx.c_buff[RECORD_HEADER_SZ], alert_fatal);
        ExpectIntEQ(test_ctx.c_buff[RECORD_HEADER_SZ + 1], illegal_parameter);
    }
    else {
        /* The cookie verifies */
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    }

    /* Restore the clock even when a check failed */
    (void)wc_SetTimeCb(NULL);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* As test_dtls13_hrr_cookie_age() for a TLS 1.3 server
 * (wolfSSL_send_hrr_cookie()). */
int test_tls13_hrr_cookie_age(void)
{
    EXPECT_DECLS;
#if defined(TEST_COOKIE_AGE) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE) && defined(HAVE_ECC) && \
    !defined(NO_ECC256)
    ExpectIntEQ(test_cookie_age_cases(test_tls13_hrr_cookie_age_ex),
        TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* Shared with tests/api/test_dtls13.c. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
/* A DTLS 1.3 ClientHello without a cookie, split into four records. */
const unsigned char test_dtls13_four_frag_ch[] = {
    0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xda, 0x01, 0x00, 0x02, 0xdc, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xce, 0xfe, 0xfd, 0xf3, 0x94, 0x01, 0x33, 0x2c, 0xcf, 0x2c, 0x47, 0xb1,
    0xe5, 0xa1, 0x7b, 0x19, 0x3e, 0xac, 0x68, 0xdd, 0xe6, 0x17, 0x6b, 0x85,
    0xad, 0x5f, 0xfc, 0x7f, 0x6e, 0xf0, 0xb9, 0xe0, 0x2e, 0xca, 0x47, 0x00,
    0x00, 0x00, 0x36, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2c, 0xc0,
    0x2b, 0xc0, 0x30, 0xc0, 0x2f, 0x00, 0x9f, 0x00, 0x9e, 0xcc, 0xa9, 0xcc,
    0xa8, 0xcc, 0xaa, 0xc0, 0x27, 0xc0, 0x23, 0xc0, 0x28, 0xc0, 0x24, 0xc0,
    0x0a, 0xc0, 0x09, 0xc0, 0x14, 0xc0, 0x13, 0x00, 0x6b, 0x00, 0x67, 0x00,
    0x39, 0x00, 0x33, 0xcc, 0x14, 0xcc, 0x13, 0xcc, 0x15, 0x01, 0x00, 0x02,
    0x7c, 0x00, 0x2b, 0x00, 0x03, 0x02, 0xfe, 0xfc, 0x00, 0x0d, 0x00, 0x20,
    0x00, 0x1e, 0x06, 0x03, 0x05, 0x03, 0x04, 0x03, 0x02, 0x03, 0x08, 0x06,
    0x08, 0x0b, 0x08, 0x05, 0x08, 0x0a, 0x08, 0x04, 0x08, 0x09, 0x06, 0x01,
    0x05, 0x01, 0x04, 0x01, 0x03, 0x01, 0x02, 0x01, 0x00, 0x0a, 0x00, 0x0c,
    0x00, 0x0a, 0x00, 0x19, 0x00, 0x18, 0x00, 0x17, 0x00, 0x15, 0x01, 0x00,
    0x00, 0x16, 0x00, 0x00, 0x00, 0x33, 0x02, 0x39, 0x02, 0x37, 0x00, 0x17,
    0x00, 0x41, 0x04, 0x94, 0xdf, 0x36, 0xd7, 0xb3, 0x90, 0x6d, 0x01, 0xa1,
    0xe6, 0xed, 0x67, 0xf4, 0xd9, 0x9d, 0x2c, 0xac, 0x57, 0x74, 0xff, 0x19,
    0xbe, 0x5a, 0xc9, 0x30, 0x11, 0xb7, 0x2b, 0x59, 0x47, 0x80, 0x7c, 0xa9,
    0xb7, 0x31, 0x8c, 0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0x00, 0xda, 0x01, 0x00, 0x02, 0xdc, 0x00, 0x00, 0x00, 0x00,
    0xce, 0x00, 0x00, 0xce, 0x9e, 0x13, 0x74, 0x3b, 0x86, 0xba, 0x69, 0x1f,
    0x12, 0xf7, 0xcd, 0x78, 0x53, 0xe8, 0x50, 0x4d, 0x71, 0x3f, 0x4b, 0x4e,
    0xeb, 0x3e, 0xe5, 0x43, 0x54, 0x78, 0x17, 0x6d, 0x00, 0x18, 0x00, 0x61,
    0x04, 0xd1, 0x99, 0x66, 0x4f, 0xda, 0xc7, 0x12, 0x3b, 0xff, 0xb2, 0xd6,
    0x2f, 0x35, 0xb6, 0x17, 0x1f, 0xb3, 0xd0, 0xb6, 0x52, 0xff, 0x97, 0x8b,
    0x01, 0xe8, 0xd9, 0x68, 0x71, 0x40, 0x02, 0xd5, 0x68, 0x3a, 0x58, 0xb2,
    0x5d, 0xee, 0xa4, 0xe9, 0x5f, 0xf4, 0xaf, 0x3e, 0x30, 0x9c, 0x3e, 0x2b,
    0xda, 0x61, 0x43, 0x99, 0x02, 0x35, 0x33, 0x9f, 0xcf, 0xb5, 0xd3, 0x28,
    0x19, 0x9d, 0x1c, 0xbe, 0x69, 0x07, 0x9e, 0xfc, 0xe4, 0x8e, 0xcd, 0x86,
    0x4a, 0x1b, 0xf0, 0xfc, 0x17, 0x94, 0x66, 0x53, 0xda, 0x24, 0x5e, 0xaf,
    0xce, 0xec, 0x62, 0x4c, 0x06, 0xb4, 0x52, 0x94, 0xb1, 0x4a, 0x7a, 0x8c,
    0x4f, 0x00, 0x19, 0x00, 0x85, 0x04, 0x00, 0x27, 0xeb, 0x99, 0x49, 0x7f,
    0xcb, 0x2c, 0x46, 0x54, 0x2d, 0x93, 0x5d, 0x25, 0x92, 0x58, 0x5e, 0x06,
    0xc3, 0x7c, 0xfb, 0x9a, 0xa7, 0xec, 0xcd, 0x9f, 0xe1, 0x6b, 0x2d, 0x78,
    0xf5, 0x16, 0xa9, 0x20, 0x52, 0x48, 0x19, 0x0f, 0x1a, 0xd0, 0xce, 0xd8,
    0x68, 0xb1, 0x4e, 0x7f, 0x33, 0x03, 0x7d, 0x0c, 0x39, 0xdb, 0x9c, 0x4b,
    0xf4, 0xe7, 0xc2, 0xf5, 0xdd, 0x51, 0x9b, 0x03, 0xa8, 0x53, 0x2b, 0xe6,
    0x00, 0x15, 0x4b, 0xff, 0xd2, 0xa0, 0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0xda, 0x01, 0x00, 0x02, 0xdc, 0x00,
    0x00, 0x00, 0x01, 0x9c, 0x00, 0x00, 0xce, 0x58, 0x30, 0x10, 0x3d, 0x46,
    0xcc, 0xca, 0x1a, 0x44, 0xc8, 0x58, 0x9b, 0x27, 0x17, 0x67, 0x31, 0x96,
    0x8a, 0x66, 0x39, 0xf4, 0xcc, 0xc1, 0x9f, 0x12, 0x1f, 0x01, 0x30, 0x50,
    0x16, 0xd6, 0x89, 0x97, 0xa3, 0x66, 0xd7, 0x99, 0x50, 0x09, 0x6e, 0x80,
    0x87, 0xe4, 0xa2, 0x88, 0xae, 0xb4, 0x23, 0x57, 0x2f, 0x12, 0x60, 0xe7,
    0x7d, 0x44, 0x2d, 0xad, 0xbe, 0xe9, 0x0d, 0x01, 0x00, 0x01, 0x00, 0xd5,
    0xdd, 0x62, 0xee, 0xf3, 0x0e, 0xd9, 0x30, 0x0e, 0x38, 0xf3, 0x48, 0xf4,
    0xc9, 0x8f, 0x8c, 0x20, 0xf7, 0xd3, 0xa8, 0xb3, 0x87, 0x3c, 0x98, 0x5d,
    0x70, 0xc5, 0x03, 0x76, 0xb7, 0xd5, 0x0b, 0x7b, 0x23, 0x97, 0x6b, 0xe3,
    0xb5, 0x18, 0xeb, 0x64, 0x55, 0x18, 0xb2, 0x8a, 0x90, 0x1a, 0x8f, 0x0e,
    0x15, 0xda, 0xb1, 0x8e, 0x7f, 0xee, 0x1f, 0xe0, 0x3b, 0xb9, 0xed, 0xfc,
    0x4e, 0x3f, 0x78, 0x16, 0x39, 0x95, 0x5f, 0xb7, 0xcb, 0x65, 0x55, 0x72,
    0x7b, 0x7d, 0x86, 0x2f, 0x8a, 0xe5, 0xee, 0xf7, 0x57, 0x40, 0xf3, 0xc4,
    0x96, 0x4f, 0x11, 0x4d, 0x85, 0xf9, 0x56, 0xfa, 0x3d, 0xf0, 0xc9, 0xa4,
    0xec, 0x1e, 0xaa, 0x47, 0x90, 0x53, 0xdf, 0xe1, 0xb7, 0x78, 0x18, 0xeb,
    0xdd, 0x0d, 0x89, 0xb7, 0xf6, 0x15, 0x0e, 0x55, 0x12, 0xb3, 0x23, 0x17,
    0x0b, 0x59, 0x6f, 0x83, 0x05, 0x6b, 0xa6, 0xf8, 0x6c, 0x3a, 0x9b, 0x1b,
    0x50, 0x93, 0x51, 0xea, 0x95, 0x2d, 0x99, 0x96, 0x38, 0x16, 0xfe, 0xfd,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x7e, 0x01, 0x00,
    0x02, 0xdc, 0x00, 0x00, 0x00, 0x02, 0x6a, 0x00, 0x00, 0x72, 0x2d, 0x66,
    0x3e, 0xf2, 0x36, 0x5a, 0xf2, 0x23, 0x8f, 0x28, 0x09, 0xa9, 0x55, 0x8c,
    0x8f, 0xc0, 0x0d, 0x61, 0x98, 0x33, 0x56, 0x87, 0x7a, 0xfd, 0xa7, 0x50,
    0x71, 0x84, 0x2e, 0x41, 0x58, 0x00, 0x87, 0xd9, 0x27, 0xe5, 0x7b, 0xf4,
    0x6d, 0x84, 0x4e, 0x2e, 0x0c, 0x80, 0x0c, 0xf3, 0x8a, 0x02, 0x4b, 0x99,
    0x3a, 0x1f, 0x9f, 0x18, 0x7d, 0x1c, 0xec, 0xad, 0x60, 0x54, 0xa6, 0xa3,
    0x2c, 0x82, 0x5e, 0xf8, 0x8f, 0xae, 0xe1, 0xc4, 0x82, 0x7e, 0x43, 0x43,
    0xc5, 0x99, 0x49, 0x05, 0xd3, 0xf6, 0xdf, 0xa1, 0xb5, 0x2d, 0x0c, 0x13,
    0x2f, 0x1e, 0xb6, 0x28, 0x7c, 0x5c, 0xa1, 0x02, 0x6b, 0x8d, 0xa3, 0xeb,
    0xd4, 0x58, 0xe6, 0xa0, 0x7e, 0x6b, 0xaa, 0x09, 0x43, 0x67, 0x71, 0x87,
    0xa5, 0xcb, 0x68, 0xf3
};

int test_dtls_no_cookie_ch_good(WOLFSSL* ssl, void* ctx)
{
    int* calls = (int*)ctx;
    (void)ssl;
    (*calls)++;
    return 0;
}

/* Pause on the first notification only: the next accept call must ask
 * again. */
int test_dtls_no_cookie_ch_pause(WOLFSSL* ssl, void* ctx)
{
    int* calls = (int*)ctx;

    (void)test_dtls_no_cookie_ch_good(ssl, ctx);
    return *calls == 1 ? WANT_WRITE : 0;
}
#endif

/* DTLS 1.2 keeps dropping a fragmented first ClientHello with cookies
 * disabled: the server is stateful from the start, but no fragment is stored,
 * no reply is produced and the callback is not invoked. */
int test_dtls12_frag_ch_no_cookie(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) \
    && !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const byte* rec = test_dtls13_four_frag_ch;
    int len = (int)sizeof(test_dtls13_four_frag_ch);
    int calls = 0;
    int records = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
        NULL, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_disable_cookie(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfDTLS_SetChGoodCb(ssl_s, test_dtls_no_cookie_ch_good,
        &calls), WOLFSSL_SUCCESS);

    while (len >= DTLS_RECORD_HEADER_SZ && EXPECT_SUCCESS()) {
        word16 payloadLen;
        int recLen;

        ato16(rec + DTLS_RECORD_HEADER_SZ - OPAQUE16_LEN, &payloadLen);
        recLen = DTLS_RECORD_HEADER_SZ + (int)payloadLen;
        ExpectIntLE(recLen, len);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
            recLen), 0);
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
        ExpectIntEQ(test_ctx.s_len, 0);
        ExpectIntEQ(test_ctx.c_len, 0);
        ExpectIntEQ(calls, 0);
        ExpectNull(ssl_s->dtls_rx_msg_list);
#ifdef WOLFSSL_DTLS_CH_FRAG
        ExpectIntEQ(ctx_s->dtlsChPool.bytes, 0);
#endif
        rec += recLen;
        len -= recLen;
        records++;
    }
    ExpectIntEQ(records, 4);
    ExpectIntEQ(len, 0);

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The cookie policy is independent of the negotiated DTLS version. */
int test_dtls_cookie_policy(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13))
    int version, mode;

    ExpectIntEQ(wolfSSL_disable_cookie(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_enable_cookie(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    for (version = 0; version < 3 && EXPECT_SUCCESS(); version++) {
#ifndef WOLFSSL_DTLS13
        if (version != 0)
            continue;
#endif
#ifdef WOLFSSL_NO_TLS12
        if (version != 1)
            continue;
#endif
        for (mode = 0; mode < 4 && EXPECT_SUCCESS(); mode++) {
            WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
            WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
#ifndef WOLFSSL_NO_TLS12
            method_provider cm = wolfDTLSv1_2_client_method;
            method_provider sm = wolfDTLSv1_2_server_method;
#else
            method_provider cm = wolfDTLSv1_3_client_method;
            method_provider sm = wolfDTLSv1_3_server_method;
#endif
            struct test_memio_ctx io;
            int calls = 0;
            int enabled = mode >= 2;

#ifdef WOLFSSL_DTLS13
            if (version == 1) {
                cm = wolfDTLSv1_3_client_method;
                sm = wolfDTLSv1_3_server_method;
            }
            else if (version == 2)
                sm = wolfDTLS_server_method;
#endif
            XMEMSET(&io, 0, sizeof(io));
            ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                cm, sm), 0);
            ExpectIntEQ(wolfSSL_disable_cookie(ssl_c),
                WC_NO_ERR_TRACE(SIDE_ERROR));
            ExpectIntEQ(wolfSSL_enable_cookie(ssl_c),
                WC_NO_ERR_TRACE(SIDE_ERROR));
            /* A client is the one side rejected outright. A general-purpose
             * object is promoted by the wolfSSL_accept() this delegates to -
             * see test_dtls_cookie_policy_neither_end(). */
            ExpectIntEQ(wolfDTLS_accept_stateless(ssl_c), WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                WC_NO_ERR_TRACE(SIDE_ERROR));
            ExpectIntEQ(ssl_s->options.sendCookie, 1);
            /* Secrets are HMAC keys: FIPS needs HMAC_FIPS_MIN_KEY bytes. */
            ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s,
                (const byte*)"primary-secret-1", 16), 0);
            ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s,
                (const byte*)"secondary-secret", 16), 0);
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
            if (version != 0) {
                ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s,
                    (const byte*)"primary-secret-1", 16), WOLFSSL_SUCCESS);
                ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s,
                    (const byte*)"secondary-secret", 16), WOLFSSL_SUCCESS);
            }
#endif
            ExpectIntEQ(wolfSSL_enable_cookie(ssl_s), WOLFSSL_SUCCESS);
            ExpectBufEQ(ssl_s->buffers.dtlsCookieSecret.buffer,
                "primary-secret-1", 16);
            ExpectBufEQ(ssl_s->buffers.dtlsCookieSecretSecondary.buffer,
                "secondary-secret", 16);
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
            if (version != 0) {
                ExpectBufEQ(ssl_s->buffers.tls13CookieSecret.buffer,
                    "primary-secret-1", 16);
                ExpectBufEQ(ssl_s->buffers.tls13CookieSecretSecondary.buffer,
                    "secondary-secret", 16);
            }
#endif
            ExpectIntEQ(wolfSSL_disable_cookie(ssl_s), WOLFSSL_SUCCESS);
            ExpectNull(ssl_s->buffers.dtlsCookieSecret.buffer);
            ExpectIntEQ(ssl_s->buffers.dtlsCookieSecret.length, 0);
            ExpectNull(ssl_s->buffers.dtlsCookieSecretSecondary.buffer);
            ExpectIntEQ(ssl_s->buffers.dtlsCookieSecretSecondary.length, 0);
#ifdef WOLFSSL_SEND_HRR_COOKIE
            ExpectNull(ssl_s->buffers.tls13CookieSecret.buffer);
            ExpectIntEQ(ssl_s->buffers.tls13CookieSecret.length, 0);
            ExpectNull(ssl_s->buffers.tls13CookieSecretSecondary.buffer);
            ExpectIntEQ(ssl_s->buffers.tls13CookieSecretSecondary.length, 0);
#endif
            ExpectIntEQ(wolfSSL_disable_cookie(ssl_s), WOLFSSL_SUCCESS);
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
            if (version != 0 && mode != 0) {
                ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
                ExpectNull(ssl_s->buffers.tls13CookieSecret.buffer);
                ExpectNull(ssl_s->buffers.tls13CookieSecretSecondary.buffer);
            }
#endif
            if (enabled) {
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
                if (version != 0 && mode == 3) {
                    /* Only the HRR secret is supplied: it is kept and the
                     * missing DTLS 1.2 secret is generated. */
                    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s,
                        (const byte*)"custom13-secret!", 16), WOLFSSL_SUCCESS);
                    ExpectBufEQ(ssl_s->buffers.tls13CookieSecret.buffer,
                        "custom13-secret!", 16);
                }
                else
#endif
                {
                    /* Only the DTLS 1.2 secret is supplied: it is kept and
                     * any missing HRR secret is generated. */
                    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s,
                        (const byte*)"custom12-secret!", 16), 0);
                    ExpectIntEQ(wolfSSL_enable_cookie(ssl_s),
                        WOLFSSL_SUCCESS);
                    ExpectBufEQ(ssl_s->buffers.dtlsCookieSecret.buffer,
                        "custom12-secret!", 16);
                }
            }
            /* Secrets must be ready before accept, not generated by it: the
             * object's own or the context's */
            if (enabled) {
                CookieSecrets cs;

                ExpectIntEQ(wolfssl_local_CookieSecretGet(ssl_s,
                    CTX_COOKIE_DTLS12, &cs), 0);
                ExpectIntGT(cs.priSz, 0);
                wolfssl_local_CookieSecretsClear(&cs);
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
                if (version != 0) {
                    ExpectIntEQ(wolfssl_local_CookieSecretGet(ssl_s,
                        CTX_COOKIE_HRR, &cs), 0);
                    ExpectIntGT(cs.priSz, 0);
                    wolfssl_local_CookieSecretsClear(&cs);
                }
#endif
            }
            else {
                ExpectNull(ssl_s->buffers.dtlsCookieSecret.buffer);
#ifdef WOLFSSL_SEND_HRR_COOKIE
                ExpectNull(ssl_s->buffers.tls13CookieSecret.buffer);
#endif
            }
            ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
            ExpectIntEQ(wolfDTLS_SetChGoodCb(ssl_s,
                enabled ? test_dtls_no_cookie_ch_good :
                    test_dtls_no_cookie_ch_pause, &calls), WOLFSSL_SUCCESS);
            /* Empty nonblocking accept commits even with no CH bytes read. */
#ifdef WOLFSSL_DTLS13
            if (version == 1 && (mode & 1))
                ExpectIntEQ(wolfSSL_accept_TLSv13(ssl_s), WOLFSSL_FATAL_ERROR);
            else
#endif
                ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(ssl_s->options.dtlsStateful, !enabled);
            ExpectIntEQ(calls, 0);
            ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
            if (enabled) {
                /* A real cookie exchange, not just a flag toggle. */
                ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s), WOLFSSL_FAILURE);
                ExpectIntEQ(calls, 0);
                ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
                ExpectIntGT(io.c_len, DTLS_RECORD_HEADER_SZ);
                if (version != 1)
                    ExpectIntEQ((byte)io.c_buff[DTLS_RECORD_HEADER_SZ],
                        hello_verify_request);
                ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
                ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_READ);
                ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s), WOLFSSL_SUCCESS);
                ExpectIntEQ(calls, 1);
            }
            else {
                int queued = io.s_len;
                WOLFSSL* rejected = wolfSSL_new(ctx_s);
                ExpectNotNull(rejected);
                wolfSSL_SetIOReadCtx(rejected, &io);
                ExpectIntEQ(wolfSSL_disable_cookie(rejected), WOLFSSL_SUCCESS);
                ExpectIntEQ(wolfDTLS_SetChGoodCb(rejected,
                    test_dtls_no_cookie_ch_good, &calls), WOLFSSL_SUCCESS);
                ExpectIntEQ(wolfDTLS_accept_stateless(rejected),
                    WOLFSSL_FATAL_ERROR);
                ExpectIntEQ(wolfSSL_get_error(rejected, WOLFSSL_FATAL_ERROR),
                    WC_NO_ERR_TRACE(BAD_STATE_E));
                ExpectIntEQ(io.s_len, queued);
                ExpectIntEQ(io.c_len, 0);
                ExpectIntEQ(calls, 0);
                ExpectTrue(rejected->chGoodCb == test_dtls_no_cookie_ch_good);
                ExpectTrue(rejected->chGoodCtx == &calls);
                ExpectIntEQ(rejected->options.disableRead, 0);
                ExpectIntEQ(rejected->options.returnOnGoodCh, 0);
                wolfSSL_free(rejected);
                ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
                ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_WRITE);
                ExpectIntEQ(calls, 1);
                ExpectIntEQ(io.c_len, 0);
                /* Resume after the pause without supplying new input: the
                 * callback is asked again and accepts this time. */
                ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
                ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_READ);
                ExpectIntEQ(calls, 2);
                if (version != 1) {
                    ExpectIntGT(io.c_len, DTLS_RECORD_HEADER_SZ);
                    ExpectIntEQ((byte)io.c_buff[DTLS_RECORD_HEADER_SZ],
                        server_hello);
                }
            }
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
            /* One notification, plus the pause, for a possible key-share
             * CH2. */
            ExpectIntEQ(calls, enabled ? 1 : 2);
            ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
            /* The policy is fixed once the handshake has committed. */
            ExpectIntEQ(wolfSSL_disable_cookie(ssl_s),
                WC_NO_ERR_TRACE(BAD_STATE_E));
            ExpectIntEQ(wolfSSL_enable_cookie(ssl_s),
                WC_NO_ERR_TRACE(BAD_STATE_E));
            ExpectIntEQ(ssl_s->options.sendCookie, enabled);
            ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
            wolfSSL_free(ssl_c);
            wolfSSL_free(ssl_s);
            wolfSSL_CTX_free(ctx_c);
            wolfSSL_CTX_free(ctx_s);
        }
    }
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13))

#define TEST_DTLS_CH_STALLS   4
#define TEST_DTLS_CH_REJECT_E (-12345)

/* Pause until the callback has been asked TEST_DTLS_CH_STALLS times. */
static int test_dtls_ch_stall_cb(WOLFSSL* ssl, void* ctx)
{
    int* calls = (int*)ctx;

    (void)ssl;
    (*calls)++;
    return *calls < TEST_DTLS_CH_STALLS ? WANT_WRITE : 0;
}

/* Refuse the peer with an application-defined fatal error. */
static int test_dtls_ch_reject_cb(WOLFSSL* ssl, void* ctx)
{
    int* calls = (int*)ctx;

    (void)ssl;
    (*calls)++;
    return TEST_DTLS_CH_REJECT_E;
}

struct test_dtls_ch_flip_ctx {
    int calls;
    int disableRet;
    int enableRet;
};

/* Change the cookie mode from inside the notification. */
static int test_dtls_ch_flip_cb(WOLFSSL* ssl, void* ctx)
{
    struct test_dtls_ch_flip_ctx* flip = (struct test_dtls_ch_flip_ctx*)ctx;

    flip->calls++;
    flip->disableRet = wolfSSL_disable_cookie(ssl);
    flip->enableRet = wolfSSL_enable_cookie(ssl);
    return 0;
}

static int test_dtls_no_cookie_setup(struct test_memio_ctx* io,
    WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c, WOLFSSL** ssl_s)
{
#ifndef WOLFSSL_NO_TLS12
    method_provider cm = wolfDTLSv1_2_client_method;
    method_provider sm = wolfDTLSv1_2_server_method;
#else
    method_provider cm = wolfDTLSv1_3_client_method;
    method_provider sm = wolfDTLSv1_3_server_method;
#endif

    XMEMSET(io, 0, sizeof(*io));
    return test_memio_setup(io, ctx_c, ctx_s, ssl_c, ssl_s, cm, sm);
}
#endif

/* A no-cookie ClientHello good callback may pause more than once: every accept
 * call asks it again and nothing is sent to the peer until it accepts. */
int test_dtls_no_cookie_ch_stall(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx io;
    int calls = 0;
    int i;

    ExpectIntEQ(test_dtls_no_cookie_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        0);
    ExpectIntEQ(wolfSSL_disable_cookie(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfDTLS_SetChGoodCb(ssl_s, test_dtls_ch_stall_cb, &calls),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    for (i = 1; i < TEST_DTLS_CH_STALLS && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_WRITE);
        /* Asked again, and still no reply for the peer. */
        ExpectIntEQ(calls, i);
        ExpectIntEQ(io.c_len, 0);
    }
    /* The last notification accepts and the handshake continues. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(calls, TEST_DTLS_CH_STALLS);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A callback that refuses the peer stops the handshake for as long as it keeps
 * refusing. The accept state machine holds at the ClientHello transition, so
 * every later accept call asks again and no reply is ever produced. */
int test_dtls_no_cookie_ch_reject(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx io;
    int calls = 0;
    int i;

    ExpectIntEQ(test_dtls_no_cookie_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        0);
    ExpectIntEQ(wolfSSL_disable_cookie(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfDTLS_SetChGoodCb(ssl_s, test_dtls_ch_reject_cb, &calls),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);

    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        TEST_DTLS_CH_REJECT_E);
    ExpectIntEQ(calls, 1);
    ExpectIntEQ(io.c_len, 0);

    /* A retry must not walk past the rejection into the ServerHello. */
    for (i = 2; i < 4 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            TEST_DTLS_CH_REJECT_E);
        ExpectIntEQ(calls, i);
        ExpectIntEQ(io.c_len, 0);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The cookie mode is fixed once the handshake commits, so a callback cannot
 * change it under itself and be notified twice for one ClientHello. */
int test_dtls_cookie_flip_in_cb(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx io;
    struct test_dtls_ch_flip_ctx flip;

    XMEMSET(&flip, 0, sizeof(flip));
    ExpectIntEQ(test_dtls_no_cookie_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        0);
    /* Cookies stay enabled: the notification comes from the stateless path. */
    ExpectIntEQ(ssl_s->options.sendCookie, 1);
    ExpectIntEQ(wolfDTLS_SetChGoodCb(ssl_s, test_dtls_ch_flip_cb, &flip),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(flip.calls, 1);
    ExpectIntEQ(flip.disableRet, WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(flip.enableRet, WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(ssl_s->options.sendCookie, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* SRTP profiles do not exempt a DTLS 1.2 server from the cookie exchange: a
 * ClientHello without a cookie gets a HelloVerifyRequest. */
int test_dtls12_srtp_cookie_exchange(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_SRTP) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    static const char profiles[] = "SRTP_AES128_CM_SHA1_80";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_tlsext_use_srtp(ssl_c, profiles), 0);
    ExpectIntEQ(wolfSSL_set_tlsext_use_srtp(ssl_s, profiles), 0);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.c_msg_count, 1);
    ExpectIntGT(test_ctx.c_len, DTLS_RECORD_HEADER_SZ);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ],
            hello_verify_request);
    }

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(wolfSSL_get_selected_srtp_profile(ssl_s));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_set_accept_state() must not undo wolfSSL_disable_cookie(). The
 * cookie policy is armed once, when the object is created, and belongs to the
 * application from then on: InitSSL_Side() fills in the server cookie material
 * but leaves the policy alone. */
int test_dtls_cookie_policy_set_side(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || !defined(NO_RSA)) && \
    (defined(OPENSSL_EXTRA) || defined(WOLFSSL_EXTRA) || \
     defined(WOLFSSL_WPAS_SMALL))
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_server_method()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = ctx == NULL ? NULL : wolfSSL_new(ctx));
    if (ssl != NULL) {
        /* Cookies are on by default for every DTLS object. */
        ExpectIntEQ(ssl->options.sendCookie, 1);
        ExpectIntEQ(wolfSSL_disable_cookie(ssl), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.sendCookie, 0);

        /* The idiomatic ported-OpenSSL ordering: configure the object, then
         * declare the side. This used to switch cookies back on silently. */
        wolfSSL_set_accept_state(ssl);
        ExpectIntEQ(ssl->options.side, WOLFSSL_SERVER_END);
        ExpectIntEQ(ssl->options.sendCookie, 0);

        /* A reused object keeps the policy, as it keeps disableEMS. */
        ExpectIntEQ(wolfSSL_clear(ssl), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.sendCookie, 0);
        wolfSSL_set_accept_state(ssl);
        ExpectIntEQ(ssl->options.sendCookie, 0);

        /* The application can still turn them back on, and that survives the
         * same call. */
        ExpectIntEQ(wolfSSL_enable_cookie(ssl), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.sendCookie, 1);
        wolfSSL_set_accept_state(ssl);
        ExpectIntEQ(ssl->options.sendCookie, 1);
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_set_accept_state() never turns a DTLS client into a server: the
 * object stays a client and cannot accept. */
int test_dtls_set_accept_state_client(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && \
    (defined(OPENSSL_EXTRA) || defined(WOLFSSL_EXTRA) || \
     defined(WOLFSSL_WPAS_SMALL))
    static const method_provider methods[] = {
        wolfDTLS_client_method,
    #ifndef WOLFSSL_NO_TLS12
        wolfDTLSv1_2_client_method,
    #endif
    #ifdef WOLFSSL_DTLS13
        wolfDTLSv1_3_client_method,
    #endif
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(methods) && EXPECT_SUCCESS(); i++) {
        WOLFSSL_CTX* ctx = NULL;
        WOLFSSL* ssl = NULL;

        ExpectNotNull(ctx = wolfSSL_CTX_new(methods[i]()));
        ExpectNotNull(ssl = wolfSSL_new(ctx));
        wolfSSL_set_accept_state(ssl);
        if (ssl != NULL)
            ExpectIntEQ(ssl->options.side, WOLFSSL_CLIENT_END);
        ExpectIntEQ(wolfSSL_accept(ssl), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(SIDE_ERROR));
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
    }
#endif
    return EXPECT_RESULT();
}

/* A general-purpose object has not chosen a side yet. The cookie entry points
 * that predate the policy pair accepted one, and must keep accepting it: the
 * policy it is given survives the promotion to the server side. */
int test_dtls_cookie_policy_neither_end(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(OPENSSL_EXTRA) || defined(WOLFSSL_EITHER_SIDE))
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_method()));
    ExpectNotNull(ssl = ctx == NULL ? NULL : wolfSSL_new(ctx));
    if (ssl != NULL) {
        ExpectIntEQ(ssl->options.side, WOLFSSL_NEITHER_END);
        /* The default is armed for every DTLS object whatever the side, so
         * wolfDTLS_accept_stateless() can report the policy rather than the
         * side. */
        ExpectIntEQ(ssl->options.sendCookie, 1);

        ExpectIntEQ(wolfSSL_disable_cookie(ssl), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.sendCookie, 0);
        /* Not SIDE_ERROR: the object gets past the side check and is turned
         * away for the reason that matters, without being promoted. */
        ExpectIntEQ(wolfDTLS_accept_stateless(ssl), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(BAD_STATE_E));
        ExpectIntEQ(ssl->options.side, WOLFSSL_NEITHER_END);

        ExpectIntEQ(wolfSSL_enable_cookie(ssl), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.sendCookie, 1);
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
        /* The two long-standing HRR entry points reject only a client. */
        ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl, NULL, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.sendCookie, 1);
        ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl), WOLFSSL_SUCCESS);
        ExpectIntEQ(ssl->options.sendCookie, 0);
#endif
#if defined(OPENSSL_EXTRA) || defined(WOLFSSL_EXTRA) || \
    defined(WOLFSSL_WPAS_SMALL)
        /* And the policy is what the promotion finds. */
        ExpectIntEQ(wolfSSL_disable_cookie(ssl), WOLFSSL_SUCCESS);
        wolfSSL_set_accept_state(ssl);
        ExpectIntEQ(ssl->options.side, WOLFSSL_SERVER_END);
        ExpectIntEQ(ssl->options.sendCookie, 0);
#endif
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* The cookie policy is fixed once the handshake has decided how to process
 * the ClientHello. wolfSSL_send_hrr_cookie() reports that, and leaves the
 * installed secret alone, instead of replacing it with one this handshake
 * will never use. */
#if defined(WOLFSSL_DTLS) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_TLS)
static int test_dtls_stateless_read_error(WOLFSSL* ssl, char* buf, int sz,
    void* ctx)
{
    (void)ssl;
    (void)buf;
    (void)sz;
    (void)ctx;
    return WOLFSSL_CBIO_ERR_GENERAL;
}
#endif

int test_dtls_stateless_accept_io(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_TLS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx io;

    /* Polling an idle datagram socket remains retryable. */
    XMEMSET(&io, 0, sizeof(io));
    ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FAILURE)),
        WOLFSSL_ERROR_NONE);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);

    /* Block the server's cookie reply, then resume the same exchange. */
    test_memio_simulate_want_write(&io, 0, 1);
    ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FAILURE)),
        WOLFSSL_ERROR_NONE);
    ExpectIntEQ(io.c_len, 0);
    test_memio_simulate_want_write(&io, 0, 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 12, NULL), 0);

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);

    ctx_c = NULL;
    ctx_s = NULL;
    ssl_c = NULL;
    ssl_s = NULL;
    XMEMSET(&io, 0, sizeof(io));
    ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);

    /* The DTLS cookie requirement does not apply to a stream object. */
    ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s),
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FAILURE)),
        WOLFSSL_ERROR_NONE);
    if (EXPECT_SUCCESS())
        wolfSSL_SSLSetIORecv(ssl_s, test_dtls_stateless_read_error);
    ExpectIntEQ(wolfDTLS_accept_stateless(ssl_s),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(SOCKET_ERROR_E));

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_hrr_cookie_state_guard(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_SEND_HRR_COOKIE) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte s1[32];
    byte s2[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(s1, 0x5A, sizeof(s1));
    XMEMSET(s2, 0xA5, sizeof(s2));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, s1, sizeof(s1)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, s2, sizeof(s2)),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(ssl_s->buffers.tls13CookieSecret.length, sizeof(s1));
    ExpectNotNull(ssl_s->buffers.tls13CookieSecret.buffer);
    if (ssl_s != NULL && ssl_s->buffers.tls13CookieSecret.buffer != NULL) {
        ExpectIntEQ(XMEMCMP(ssl_s->buffers.tls13CookieSecret.buffer, s1,
            sizeof(s1)), 0);
    }
    /* The wrapper reports it too, and the policy is unchanged. */
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(ssl_s->options.sendCookie, 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_dtls12_missing_finished(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char test_str[] = "test string";
    char test_buf[sizeof(test_str)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* HVR */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server first flight */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Client second flight with finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server second flight with finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), 1);
    /* Let's clear the output */
    test_memio_clear_buffer(&test_ctx, 1);
    /* Let's send some app data */
    ExpectIntEQ(wolfSSL_write(ssl_s, test_str, sizeof(test_str)),
                sizeof(test_str));
    /* Client should not error out on a missing finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server rtx second flight with finished */
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), 1);
    /* Client process rest of handshake */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), 1);

    /* Let's send some app data */
    ExpectIntEQ(wolfSSL_write(ssl_s, test_str, sizeof(test_str)),
                sizeof(test_str));
    ExpectIntEQ(wolfSSL_read(ssl_c, test_buf, sizeof(test_buf)),
                sizeof(test_str));
    ExpectBufEQ(test_buf, test_str, sizeof(test_str));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_SESSION_EXPORT) && defined(HAVE_ENCRYPT_THEN_MAC) && \
    !defined(WOLFSSL_AEAD_ONLY) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_RSA) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    !defined(NO_SHA256) && defined(HAVE_ECC)
/* Dummy peer callbacks so the DTLS exporter/importer has peer information to
 * work with (the library requires these unless built with
 * WOLFSSL_SESSION_EXPORT_NOPEER). */
static int test_dtls_export_etm_get_peer(WOLFSSL* ssl, char* ip, int* ipSz,
        unsigned short* port, int* fam)
{
    (void)ssl;
    ip[0] = -1;
    *ipSz = 1;
    *port = 1;
    *fam = 2;
    return 1;
}

static int test_dtls_export_etm_set_peer(WOLFSSL* ssl, char* ip, int ipSz,
        unsigned short port, int fam)
{
    (void)ssl;
    if (ip[0] != (char)-1 || ipSz != 1 || port != 1 || fam != 2)
        return 0;
    return 1;
}
#endif

/* Regression test for DTLS session export/import dropping the Encrypt-Then-MAC
 * options. Historically the ETM option fields were only serialized for TLS, so
 * a re-imported DTLS session lost the negotiated ETM state and broke the record
 * layer. Establish a DTLS 1.2 connection with a CBC cipher suite (where ETM
 * applies), export the session, re-import it into a fresh WOLFSSL, and confirm
 * the ETM option fields survive the round trip. */
int test_dtls12_export_import_etm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_SESSION_EXPORT) && defined(HAVE_ENCRYPT_THEN_MAC) && \
    !defined(WOLFSSL_AEAD_ONLY) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_RSA) && !defined(NO_AES) && defined(HAVE_AES_CBC) && \
    !defined(NO_SHA256) && defined(HAVE_ECC)
    /* TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 - a CBC suite, where ETM applies. */
    const char* cbcSuite = "ECDHE-RSA-AES128-SHA256";
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, cbcSuite), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, cbcSuite), WOLFSSL_SUCCESS);

    /* The exporter/importer needs peer info callbacks. */
    wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_etm_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_etm_set_peer);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Sanity: the handshake itself negotiated ETM on both sides. */
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->options.encThenMac, 1);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->options.encThenMac, 1);

    /* Export the server's DTLS session. */
    ExpectIntGE(wolfSSL_dtls_export(ssl_s, NULL, &sessionSz), 0);
    ExpectIntGT(sessionSz, 0);
    ExpectNotNull(session = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntGE(wolfSSL_dtls_export(ssl_s, session, &sessionSz), 0);

    /* Import into a fresh WOLFSSL and confirm the ETM state survived. */
    ExpectNotNull(ssl_imp = wolfSSL_new(ctx_s));
    ExpectIntGE(wolfSSL_dtls_import(ssl_imp, session, sessionSz), 0);
    if (ssl_imp != NULL) {
        /* Regression check: pre-fix these were all reset to 0 for DTLS. */
        ExpectIntEQ(ssl_imp->options.encThenMac, 1);
        ExpectIntEQ(ssl_imp->options.startedETMRead, 1);
        ExpectIntEQ(ssl_imp->options.startedETMWrite, 1);
        ExpectIntEQ(ssl_imp->options.disallowEncThenMac, 0);
    }

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_SESSION_EXPORT)
#define TEST_DTLS_EXPORT
#endif
#if defined(TEST_DTLS_EXPORT) && defined(WOLFSSL_DTLS13)
#define TEST_DTLS13_EXPORT
#endif

#if defined(TEST_DTLS_EXPORT) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13))
/* the exporter needs peer info callbacks unless the library was built with
 * WOLFSSL_SESSION_EXPORT_NOPEER */
static int test_dtls_export_get_peer(WOLFSSL* ssl, char* ip, int* ipSz,
        unsigned short* port, int* fam)
{
    (void)ssl;
    ip[0] = -1;
    *ipSz = 1;
    *port = 1;
    *fam = 2;
    return 1;
}

static int test_dtls_export_set_peer(WOLFSSL* ssl, char* ip, int ipSz,
        unsigned short port, int fam)
{
    (void)ssl;
    if (ip[0] != (char)-1 || ipSz != 1 || port != 1 || fam != 2)
        return 0;
    return 1;
}

#ifndef WOLFSSL_SESSION_EXPORT_NOPEER
/* the longest peer address an application can hand back, an IPv4 mapped IPv6
 * one, MAX_EXPORT_IP being what ExportPeerInfo() accepts */
#define TEST_DTLS_EXPORT_LONG_IP "0000:0000:0000:0000:0000:ffff:255.255.255.255"

static int test_dtls_export_get_peer_long(WOLFSSL* ssl, char* ip, int* ipSz,
        unsigned short* port, int* fam)
{
    (void)ssl;
    *ipSz = (int)XSTRLEN(TEST_DTLS_EXPORT_LONG_IP);
    XMEMCPY(ip, TEST_DTLS_EXPORT_LONG_IP, (size_t)*ipSz);
    *port = 1;
    *fam = 2;
    return 1;
}

static int test_dtls_export_set_peer_long(WOLFSSL* ssl, char* ip, int ipSz,
        unsigned short port, int fam)
{
    (void)ssl;
    (void)ip;
    (void)ipSz;
    if (port != 1 || fam != 2)
        return 0;
    return 1;
}
#endif /* !WOLFSSL_SESSION_EXPORT_NOPEER */

/* memio DTLS connection with the peer callbacks the exporter needs */
static int test_dtls_export_connect(struct test_memio_ctx* test_ctx,
        WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c,
        WOLFSSL** ssl_s, method_provider method_c, method_provider method_s)
{
    EXPECT_DECLS;

    XMEMSET(test_ctx, 0, sizeof(*test_ctx));
    ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
                    method_c, method_s), 0);
    wolfSSL_CTX_SetIOGetPeer(*ctx_s, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(*ctx_s, test_dtls_export_set_peer);
    ExpectIntEQ(test_memio_do_handshake(*ssl_c, *ssl_s, 10, NULL), 0);

    return EXPECT_RESULT();
}

static int test_dtls_export_alloc(WOLFSSL* ssl, unsigned char** out,
        unsigned int* outSz)
{
    EXPECT_DECLS;

    ExpectIntEQ(wolfSSL_dtls_export(ssl, NULL, outSz), 0);
    ExpectNotNull(*out = (unsigned char*)XMALLOC(*outSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntGT(wolfSSL_dtls_export(ssl, *out, outSz), 0);

    return EXPECT_RESULT();
}

static int test_dtls_export_xfer(WOLFSSL* w, WOLFSSL* r, const void* msg,
        int msgSz)
{
    EXPECT_DECLS;
    unsigned char buf[64];

    ExpectIntEQ(wolfSSL_write(w, msg, msgSz), msgSz);
    ExpectIntEQ(wolfSSL_read(r, buf, (int)sizeof(buf)), msgSz);
    ExpectBufEQ(buf, msg, msgSz);

    return EXPECT_RESULT();
}

/* import 'session' into a fresh WOLFSSL wired to the same memio buffers */
static int test_dtls_export_import(WOLFSSL_CTX* ctx,
        struct test_memio_ctx* test_ctx, WOLFSSL** ssl,
        const unsigned char* session, unsigned int sessionSz)
{
    EXPECT_DECLS;

    ExpectNotNull(*ssl = wolfSSL_new(ctx));
    ExpectIntGT(wolfSSL_dtls_import(*ssl, session, sessionSz), 0);
    if (*ssl != NULL) {
        wolfSSL_SetIOWriteCtx(*ssl, test_ctx);
        wolfSSL_SetIOReadCtx(*ssl, test_ctx);
    }

    return EXPECT_RESULT();
}

static void test_dtls_export_free(WOLFSSL_CTX* ctx_c, WOLFSSL_CTX* ctx_s,
        WOLFSSL* ssl_c, WOLFSSL* ssl_s)
{
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
}
#endif

#ifdef TEST_DTLS13_EXPORT
static int test_dtls13_export_connect(struct test_memio_ctx* test_ctx,
        WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c,
        WOLFSSL** ssl_s)
{
    return test_dtls_export_connect(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method);
}

/* Dtls13GetEpoch() is internal, walk the array the same way it does */
static Dtls13Epoch* test_dtls13_export_epoch(WOLFSSL* ssl, w64wrapper number)
{
    int i;

    for (i = 0; i < DTLS13_EPOCH_SIZE; i++) {
        if (ssl->dtls13Epochs[i].isValid &&
                w64Equal(ssl->dtls13Epochs[i].epochNumber, number))
            return &ssl->dtls13Epochs[i];
    }
    return NULL;
}

/* process buffered post-handshake messages, success being WANT_READ */
static int test_dtls13_export_pump(WOLFSSL* ssl)
{
    unsigned char buf[8];
    int ret;

    ret = wolfSSL_read(ssl, buf, (int)sizeof(buf));
    if (ret > 0)
        return -1;
    if (wolfSSL_get_error(ssl, ret) != WOLFSSL_ERROR_WANT_READ)
        return -1;
    return 0;
}
#endif

/* A version 6 blob has neither of the trailing sections version 7 added and
 * must still import. A single build only ever writes the current version, so
 * the blob is rewritten here to look like it came from a version 6 one. */
int test_dtls12_export_import_v6(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_EXPORT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned char state[MAX_EXPORT_STATE_BUFFER];
    unsigned int sessionSz = 0;
    unsigned int stateSz = (unsigned int)sizeof(state);
    const char msg[] = "hello wolfssl dtls12";
    const char msg2[] = "hello client dtls12";
    word16 cidLen = 1;

    ExpectIntEQ(test_dtls_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s, wolfDTLSv1_2_client_method,
                    wolfDTLSv1_2_server_method), TEST_SUCCESS);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);

    /* move the version nibble back and drop the trailing CID section */
    if (session != NULL && sessionSz > (2 * WOLFSSL_EXPORT_LEN)) {
        word16 totalLen;

        ato16(session + sessionSz - WOLFSSL_EXPORT_LEN, &cidLen);
        ato16(session + WOLFSSL_EXPORT_LEN, &totalLen);
        c16toa((word16)(totalLen - WOLFSSL_EXPORT_LEN),
               session + WOLFSSL_EXPORT_LEN);
        sessionSz -= WOLFSSL_EXPORT_LEN;
        test_export_options_v6(session, &sessionSz);
    }
    /* no CID was negotiated, so only an empty section was cut off */
    ExpectIntEQ(cidLen, 0);

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);

    /* the blob parsed at the right offsets, so data still flows */
    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    /* The state only blob has no trailing section at all, only the version. */
    ExpectIntGT(wolfSSL_dtls_export_state_only(ssl_s, state, &stateSz), 0);
    if (EXPECT_SUCCESS())
        state[1] = (byte)((state[1] & 0xF0) | WOLFSSL_EXPORT_VERSION_6);
    wolfSSL_free(ssl_imp);
    ssl_imp = NULL;
    ExpectNotNull(ssl_imp = wolfSSL_new(ctx_s));
    ExpectIntGT(wolfSSL_dtls_import(ssl_imp, state, stateSz), 0);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* Round trip a DTLS 1.3 session in steady state: data still flows both ways,
 * the epoch/sequence state is kept and a KeyUpdate still completes. */
int test_dtls13_export_import(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    const char msg2[] = "hello client dtls13";
    w64wrapper expEpoch, expPeerEpoch, expNextSeq, epochAfterKu;

    expEpoch = w64From32(0, 0);
    expPeerEpoch = w64From32(0, 0);
    expNextSeq = w64From32(0, 0);
    epochAfterKu = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_set_peer);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* non-trivial sequence numbers and replay window before the export */
    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_s, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_s, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    if (ssl_s != NULL) {
        expEpoch = ssl_s->dtls13Epoch;
        expPeerEpoch = ssl_s->dtls13PeerEpoch;
        ExpectTrue(w64Equal(expEpoch, w64From32(0, DTLS13_EPOCH_TRAFFIC0)));
        ExpectNotNull(ssl_s->dtls13EncryptEpoch);
        if (ssl_s->dtls13EncryptEpoch != NULL)
            expNextSeq = ssl_s->dtls13EncryptEpoch->nextSeqNumber;
    }

    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, NULL, &sessionSz), 0);
    ExpectIntGT(sessionSz, 0);
    ExpectNotNull(session = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntGT(wolfSSL_dtls_export(ssl_s, session, &sessionSz), 0);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);
    if (ssl_imp != NULL) {

        /* same epochs and no reuse of send sequence numbers (AEAD nonces) */
        ExpectTrue(w64Equal(ssl_imp->dtls13Epoch, expEpoch));
        ExpectTrue(w64Equal(ssl_imp->dtls13PeerEpoch, expPeerEpoch));
        ExpectNotNull(ssl_imp->dtls13EncryptEpoch);
        ExpectNotNull(ssl_imp->dtls13DecryptEpoch);
        if (ssl_imp->dtls13EncryptEpoch != NULL)
            ExpectTrue(w64Equal(ssl_imp->dtls13EncryptEpoch->nextSeqNumber,
                        expNextSeq));
    }

    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    /* KeyUpdate from the imported side, which asks the peer to update too, so
     * both directions advance one epoch */
    ExpectIntEQ(wolfSSL_update_keys(ssl_imp), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_imp), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    if (ssl_imp != NULL) {
        ExpectTrue(w64Equal(ssl_imp->dtls13Epoch, epochAfterKu));
        ExpectTrue(w64Equal(ssl_imp->dtls13PeerEpoch, epochAfterKu));
    }

    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    /* Both sides rekeyed, so the epochs are the same again, but the one they
     * left behind is still what the peer falls back to and gets its own entry. */
    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    session = NULL;
    ExpectIntEQ(test_dtls_export_alloc(ssl_imp, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_imp);
    ssl_imp = NULL;

    ExpectNotNull(ssl_imp = wolfSSL_new(ctx_s));
    ExpectIntGT(wolfSSL_dtls_import(ssl_imp, session, sessionSz), 0);
    if (ssl_imp != NULL) {
        Dtls13Epoch* prev = test_dtls13_export_epoch(ssl_imp,
                w64From32(0, DTLS13_EPOCH_TRAFFIC0));

        wolfSSL_SetIOWriteCtx(ssl_imp, &test_ctx);
        wolfSSL_SetIOReadCtx(ssl_imp, &test_ctx);
        ExpectTrue(w64Equal(ssl_imp->dtls13Epoch, epochAfterKu));
        ExpectTrue(w64Equal(ssl_imp->dtls13PeerEpoch, epochAfterKu));

        /* the left behind epoch is a slot of its own, only for decryption */
        ExpectNotNull(prev);
        if (prev != NULL)
            ExpectIntEQ(prev->side, DECRYPT_SIDE_ONLY);
    }

    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* Round trip a session whose send and receive epochs differ, so that the
 * serialized state carries two distinct epochs. */
int test_dtls13_export_unequal_epochs(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    const char msg2[] = "hello client dtls13";
    unsigned char peerKey[MAX_SYM_KEY_SIZE];
    w64wrapper sendEpoch, peerEpoch;
    word16 keySz = 0;

    sendEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 2);
    peerEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    XMEMSET(peerKey, 0, sizeof(peerKey));
    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    /* both directions one epoch further */
    ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);

    /* with update_not_requested the client does not rekey in return, so only
     * the server's send epoch advances */
    if (ssl_s != NULL)
        ssl_s->keys.updateResponseReq = 1;
    ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    if (ssl_s != NULL) {
        ExpectTrue(w64Equal(ssl_s->dtls13Epoch, sendEpoch));
        ExpectTrue(w64Equal(ssl_s->dtls13PeerEpoch, peerEpoch));
    }

    /* the receive epoch key, from the traffic secret generation before the one
     * the send epoch uses */
    if (ssl_s != NULL) {
        keySz = ssl_s->specs.key_size;
        ExpectIntLE(keySz, (word16)sizeof(peerKey));
        ExpectNotNull(ssl_s->dtls13DecryptEpoch);
        if (ssl_s->dtls13DecryptEpoch != NULL &&
                keySz <= (word16)sizeof(peerKey))
            XMEMCPY(peerKey, ssl_s->dtls13DecryptEpoch->client_write_key,
                    keySz);
    }

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);
    if (ssl_imp != NULL) {
        ExpectTrue(w64Equal(ssl_imp->dtls13Epoch, sendEpoch));
        ExpectTrue(w64Equal(ssl_imp->dtls13PeerEpoch, peerEpoch));

        /* each epoch may only hold the key material of the direction it is
         * used in, the two being one traffic secret generation apart */
        ExpectNotNull(ssl_imp->dtls13EncryptEpoch);
        ExpectNotNull(ssl_imp->dtls13DecryptEpoch);
        if (ssl_imp->dtls13EncryptEpoch != NULL &&
                ssl_imp->dtls13DecryptEpoch != NULL) {
            ExpectIntEQ(ssl_imp->dtls13EncryptEpoch->side, ENCRYPT_SIDE_ONLY);
            ExpectIntEQ(ssl_imp->dtls13DecryptEpoch->side, DECRYPT_SIDE_ONLY);
            /* the receive epoch reads with the key it was reading with */
            ExpectBufEQ(ssl_imp->dtls13DecryptEpoch->client_write_key,
                        peerKey, keySz);
            /* and the direction it does not use was left alone */
            ExpectIntNE(XMEMCMP(ssl_imp->dtls13DecryptEpoch->server_write_key,
                                ssl_imp->dtls13EncryptEpoch->server_write_key,
                                ssl_imp->specs.key_size), 0);
        }
    }

    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* exporting is refused while a KeyUpdate is in flight, and the state only
 * export is not supported for DTLS 1.3 at all */
int test_dtls13_export_restrictions(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    unsigned char state[MAX_EXPORT_STATE_BUFFER];
    unsigned int stateSz = (unsigned int)sizeof(state);

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    /* State-only export is not defined for DTLS 1.3. */
    ExpectIntEQ(wolfSSL_dtls_export_state_only(ssl_s, state, &stateSz),
                WC_NO_ERR_TRACE(VERSION_ERROR));

    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, NULL, &sessionSz), 0);
    ExpectNotNull(session = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));

    /* an object still in its handshake is not exportable: the peer's flight is
     * still due, or an epoch below the traffic ones is still in use */
    if (ssl_s != NULL)
        ssl_s->options.handShakeDone = 0;
    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, session, &sessionSz),
                WC_NO_ERR_TRACE(BAD_STATE_E));
    if (ssl_s != NULL)
        ssl_s->options.handShakeDone = 1;

    /* a KeyUpdate the peer asked for that is not on the wire yet is deferred
     * work the blob has nowhere to record */
    if (ssl_s != NULL)
        ssl_s->options.sendKeyUpdate = 1;
    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, session, &sessionSz),
                WC_NO_ERR_TRACE(BAD_STATE_E));
    if (ssl_s != NULL)
        ssl_s->options.sendKeyUpdate = 0;
    ExpectIntGT(wolfSSL_dtls_export(ssl_s, session, &sessionSz), 0);
    /* a successful export leaves behind the size it used, not the size of the
     * buffer: ask for the buffer size again before reusing it */
    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, NULL, &sessionSz), 0);

    /* A KeyUpdate is now in flight (not yet ACKed): export must refuse. */
    ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, session, &sessionSz),
                WC_NO_ERR_TRACE(BAD_STATE_E));

    /* Once the KeyUpdate completes, exporting works again. */
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntGT(wolfSSL_dtls_export(ssl_s, session, &sessionSz), 0);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* A KeyUpdate that asked for a response is settled on the wire once its ACK is
 * in, but the response is still due: the imported connection has to expect it,
 * or it asks for another one on its next KeyUpdate. */
int test_dtls13_export_key_update_response(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    char response[128];
    int responseSz = (int)sizeof(response);
    int required = -1;
    const char msg[] = "hello wolfssl dtls13";
    const char msg2[] = "hello client dtls13";

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);
    /* the ticket of the handshake and its ACK, so the KeyUpdate goes alone */
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);

    ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_key_update_response(ssl_s, &required), 0);
    ExpectIntEQ(required, 1);

    /* the client answers with its own KeyUpdate, then the ACK: hold the
     * KeyUpdate back so that the ACK is all the server sees */
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_ctx.s_msg_count, 2);
    ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, response, &responseSz,
                    0), 0);
    ExpectIntEQ(test_memio_drop_message(&test_ctx, 0, 0), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->dtls13WaitKeyUpdateAck, 0);
    ExpectIntEQ(wolfSSL_key_update_response(ssl_s, &required), 0);
    ExpectIntEQ(required, 1);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);

    /* the response is still due */
    required = -1;
    ExpectIntEQ(wolfSSL_key_update_response(ssl_imp, &required), 0);
    ExpectIntEQ(required, 1);

    /* and once it is in, the connection is squared away */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, response, responseSz),
                0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_imp), 0);
    ExpectIntEQ(wolfSSL_key_update_response(ssl_imp, &required), 0);
    ExpectIntEQ(required, 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* The rest of a half sent fragmented message is held in
 * ssl->dtls13FragmentsBuffer, which the blob has no section for. */
int test_dtls13_export_half_sent_fragment(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_DTLS_MTU) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, NULL, &sessionSz), 0);
    ExpectNotNull(session = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));
    /* Nothing is half sent yet, so this connection is exportable. */
    ExpectIntGT(wolfSSL_dtls_export(ssl_s, session, &sessionSz), 0);
    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, NULL, &sessionSz), 0);

    /* An MTU this small splits a post-handshake NewSessionTicket over several
     * records. Refusing the transport leaves the message half sent. */
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_s, 150), WOLFSSL_SUCCESS);
    test_memio_simulate_want_write(&test_ctx, 0, 1);
    ExpectIntEQ(wolfSSL_send_SessionTicket(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_WRITE);
    test_memio_simulate_want_write(&test_ctx, 0, 0);
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->dtls13SendingFragments, 1);
        ExpectIntGT(ssl_s->dtls13MessageLength, ssl_s->dtls13FragOffset);
    }

    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, session, &sessionSz),
                WC_NO_ERR_TRACE(BAD_STATE_E));

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* Each side of a write dup holds only half of the record layer state: the
 * write side's sequence numbers, epoch and secrets never flow back into the
 * read side, so neither can be exported while the dup exists. */
int test_dtls13_export_write_dup(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && defined(HAVE_WRITE_DUP)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    wolfSSL_CTX_SetIOGetPeer(ctx_c, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_c, test_dtls_export_set_peer);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Drain the post-handshake ticket before splitting the object. */
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);

    ExpectIntEQ(test_dtls_export_alloc(ssl_c, &session, &sessionSz),
                TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_export(ssl_c, NULL, &sessionSz), 0);

    /* ssl_c becomes the read side, ssl_c2 the write side. */
    ExpectNotNull(ssl_c2 = wolfSSL_write_dup(ssl_c));

    /* The peer asks for a KeyUpdate response. The read side can not send it,
     * so it parks the obligation in the shared object, where no export guard
     * field records it. */
    ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    if (ssl_c != NULL) {
        ExpectNotNull(ssl_c->dupWrite);
        if (ssl_c->dupWrite != NULL)
            ExpectIntEQ(ssl_c->dupWrite->keyUpdateRespond, 1);
        /* None of these say anything about the parked work. */
        ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 0);
        ExpectIntEQ(ssl_c->dtls13DoKeyUpdate, 0);
        ExpectIntEQ(ssl_c->options.sendKeyUpdate, 0);
    }

    ExpectIntEQ(wolfSSL_dtls_export(ssl_c, session, &sessionSz),
                WC_NO_ERR_TRACE(BAD_STATE_E));

    /* The write side sends the KeyUpdate and the record, moving its epoch and
     * sequence numbers on while the read side's copies stay frozen at the
     * split. An import would reuse the nonces already spent, so the export
     * stays refused. */
    ExpectIntEQ(wolfSSL_write(ssl_c2, msg, (int)sizeof(msg)),
                (int)sizeof(msg));
    if (ssl_c != NULL && ssl_c->dupWrite != NULL)
        ExpectIntEQ(ssl_c->dupWrite->keyUpdateRespond, 0);
    ExpectIntEQ(wolfSSL_dtls_export(ssl_c, NULL, &sessionSz), 0);
    ExpectIntEQ(wolfSSL_dtls_export(ssl_c, session, &sessionSz),
                WC_NO_ERR_TRACE(BAD_STATE_E));

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}
/* The state only payload has not changed since export version 6 and is stamped
 * with that version rather than the current one. */
int test_dtls12_export_state_version(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_EXPORT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char state[MAX_EXPORT_STATE_BUFFER];
    unsigned int stateSz = (unsigned int)sizeof(state);

    ExpectIntEQ(test_dtls_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s, wolfDTLSv1_2_client_method,
                    wolfDTLSv1_2_server_method), TEST_SUCCESS);

    ExpectIntGT(wolfSSL_dtls_export_state_only(ssl_s, state, &stateSz), 0);
    /* the version a reader that predates the DTLS 1.3 session format accepts */
    ExpectIntEQ(state[1] & 0x0F, WOLFSSL_EXPORT_VERSION_6);

    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* An unACKed NewSessionTicket is dropped rather than refused, the blob having
 * no section for the retransmit queue, so the imported connection has nothing
 * to retransmit it with. */
int test_dtls13_export_pending_ticket_lost(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && defined(HAVE_SESSION_TICKET)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    const char msg2[] = "hello client dtls13";

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    /* the server is holding the ticket for retransmission, unACKed */
    if (ssl_s != NULL) {
        ExpectNotNull(ssl_s->dtls13Rtx.rtxRecords);
        if (ssl_s->dtls13Rtx.rtxRecords != NULL) {
            ExpectIntEQ(ssl_s->dtls13Rtx.rtxRecords->handshakeType,
                        session_ticket);
            ExpectNull(ssl_s->dtls13Rtx.rtxRecords->next);
        }
    }

    /* the datagram carrying it never reaches the client */
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectIntEQ(test_ctx.c_len, 0);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);
    if (ssl_imp != NULL) {

        /* nothing came across to resend it with */
        ExpectNull(ssl_imp->dtls13Rtx.rtxRecords);
    }

    /* the connection itself is unharmed and carries data both ways */
    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    /* but the client is left without a ticket to resume with */
    if (ssl_c != NULL) {
        ExpectNotNull(ssl_c->session);
        if (ssl_c->session != NULL)
            ExpectIntEQ(ssl_c->session->ticketLen, 0);
    }

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_DTLS13_EXPORT) && defined(HAVE_SESSION_TICKET)
/* A ticket issued after the import, from the server or to the client that was
 * exported, has to resume the connection: it is built on the resumption secret
 * of the handshake, and numbered after the ones issued before. */
static int test_dtls13_export_ticket_after_import(int exportClient)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    wolfSSL_CTX_SetIOGetPeer(ctx_c, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_c, test_dtls_export_set_peer);
    wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_set_peer);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* the ticket sent with the server's Finished, the first of the connection,
     * and its ACK */
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->session->ticketNonce.len, DEF_TICKET_NONCE_SZ);
        ExpectIntEQ(ssl_c->session->ticketNonce.data[0], 0);
    }

    if (exportClient) {
        ExpectIntEQ(test_dtls_export_alloc(ssl_c, &session, &sessionSz),
                    TEST_SUCCESS);
        wolfSSL_free(ssl_c);
        ExpectIntEQ(test_dtls_export_import(ctx_c, &test_ctx, &ssl_imp,
                    session, sessionSz), TEST_SUCCESS);
        ssl_c = ssl_imp;
    }
    else {
        ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                    TEST_SUCCESS);
        wolfSSL_free(ssl_s);
        ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                    session, sessionSz), TEST_SUCCESS);
        ssl_s = ssl_imp;
    }

    /* the second ticket of the connection, issued after the import */
    ExpectIntEQ(wolfSSL_send_SessionTicket(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    /* numbered after the first one, not like it (RFC 8446 Section 4.6.1) */
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->session->ticketNonce.len, DEF_TICKET_NONCE_SZ);
        ExpectIntEQ(ssl_c->session->ticketNonce.data[0], 1);
    }
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));

    /* and it resumes */
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    ssl_c = NULL;
    ssl_s = NULL;
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 1);

    wolfSSL_SESSION_free(sess);
    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
    return EXPECT_RESULT();
}
#endif /* TEST_DTLS13_EXPORT && HAVE_SESSION_TICKET */

int test_dtls13_export_server_ticket_after_import(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && defined(HAVE_SESSION_TICKET)
    ExpectIntEQ(test_dtls13_export_ticket_after_import(0), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_export_client_ticket_after_import(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && defined(HAVE_SESSION_TICKET)
    ExpectIntEQ(test_dtls13_export_ticket_after_import(1), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* Importing a state only blob into a DTLS 1.3 object has to be refused the
 * same way exporting is: ImportKeyState() writes the DTLS 1.2 record layer
 * fields and leaves dtls13Epochs untouched. */
int test_dtls13_import_state_restrictions(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL_CTX *ctx_imp = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char state[MAX_EXPORT_STATE_BUFFER];
    unsigned int stateSz = (unsigned int)sizeof(state);

    /* a state only blob can only come from a DTLS 1.2 session */
    ExpectIntEQ(test_dtls_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s, wolfDTLSv1_2_client_method,
                    wolfDTLSv1_2_server_method), TEST_SUCCESS);
    ExpectIntGT(wolfSSL_dtls_export_state_only(ssl_s, state, &stateSz), 0);

    /* the application upgraded to DTLS 1.3: the old blob must be rejected */
    ExpectNotNull(ctx_imp = wolfSSL_CTX_new(wolfDTLSv1_3_server_method()));
    ExpectNotNull(ssl_imp = wolfSSL_new(ctx_imp));
    ExpectIntEQ(wolfSSL_dtls_import(ssl_imp, state, stateSz),
                WC_NO_ERR_TRACE(VERSION_ERROR));

    wolfSSL_free(ssl_imp);
    wolfSSL_CTX_free(ctx_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}
/* the same round trip run from the client, nothing in the format being
 * server specific */
int test_dtls13_export_import_client(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    const char msg2[] = "hello client dtls13";
    w64wrapper expEpoch, expPeerEpoch, expNextSeq, epochAfterKu;

    expEpoch = w64From32(0, 0);
    expPeerEpoch = w64From32(0, 0);
    expNextSeq = w64From32(0, 0);
    epochAfterKu = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    wolfSSL_CTX_SetIOGetPeer(ctx_c, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_c, test_dtls_export_set_peer);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* non-trivial sequence numbers and replay window before the export */
    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_s, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_s, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    if (ssl_c != NULL) {
        expEpoch = ssl_c->dtls13Epoch;
        expPeerEpoch = ssl_c->dtls13PeerEpoch;
        ExpectTrue(w64Equal(expEpoch, w64From32(0, DTLS13_EPOCH_TRAFFIC0)));
        ExpectNotNull(ssl_c->dtls13EncryptEpoch);
        if (ssl_c->dtls13EncryptEpoch != NULL)
            expNextSeq = ssl_c->dtls13EncryptEpoch->nextSeqNumber;
    }

    ExpectIntEQ(wolfSSL_dtls_export(ssl_c, NULL, &sessionSz), 0);
    ExpectIntGT(sessionSz, 0);
    ExpectNotNull(session = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntGT(wolfSSL_dtls_export(ssl_c, session, &sessionSz), 0);
    wolfSSL_free(ssl_c);
    ssl_c = NULL;

    ExpectIntEQ(test_dtls_export_import(ctx_c, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);
    if (ssl_imp != NULL) {

        ExpectIntEQ(wolfSSL_is_server(ssl_imp), 0);

        ExpectTrue(w64Equal(ssl_imp->dtls13Epoch, expEpoch));
        ExpectTrue(w64Equal(ssl_imp->dtls13PeerEpoch, expPeerEpoch));
        ExpectNotNull(ssl_imp->dtls13EncryptEpoch);
        ExpectNotNull(ssl_imp->dtls13DecryptEpoch);
        if (ssl_imp->dtls13EncryptEpoch != NULL)
            ExpectTrue(w64Equal(ssl_imp->dtls13EncryptEpoch->nextSeqNumber,
                        expNextSeq));
    }

    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_s, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_s, ssl_imp, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    /* KeyUpdate initiated by the imported client. */
    ExpectIntEQ(wolfSSL_update_keys(ssl_imp), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_imp), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    if (ssl_imp != NULL) {
        ExpectTrue(w64Equal(ssl_imp->dtls13Epoch, epochAfterKu));
        ExpectTrue(w64Equal(ssl_imp->dtls13PeerEpoch, epochAfterKu));
    }

    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_s, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_s, ssl_imp, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* The replay window and peer sequence number are part of the serialized epoch,
 * so a datagram the exported connection accepted must still be discarded. */
int test_dtls13_export_replay_window(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    unsigned char reply[64];
    unsigned char replay[512];
    int replaySz = 0;
    word32 expWindow[WOLFSSL_DTLS_WINDOW_WORDS];
    w64wrapper expPeerSeq;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(expWindow, 0, sizeof(expWindow));
    expPeerSeq = w64From32(0, 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_set_peer);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Capture the first application record, then let the server consume it. */
    test_memio_clear_buffer(&test_ctx, 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(test_ctx.s_msg_count, 1);
    ExpectIntGT(test_ctx.s_len, 0);
    ExpectIntLE(test_ctx.s_len, (int)sizeof(replay));
    if (test_ctx.s_len > 0 && test_ctx.s_len <= (int)sizeof(replay)) {
        replaySz = test_ctx.s_len;
        XMEMCPY(replay, test_ctx.s_buff, (size_t)replaySz);
    }
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
                (int)sizeof(msg));

    /* Push the window further along so the captured record sits behind the
     * window head and can only be caught by the replay bitmap. */
    for (i = 0; i < 4; i++) {
        ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
                    (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
                    (int)sizeof(msg));
    }

    if (ssl_s != NULL) {
        ExpectNotNull(ssl_s->dtls13DecryptEpoch);
        if (ssl_s->dtls13DecryptEpoch != NULL) {
            expPeerSeq = ssl_s->dtls13DecryptEpoch->nextPeerSeqNumber;
            XMEMCPY(expWindow, ssl_s->dtls13DecryptEpoch->window,
                    sizeof(expWindow));
        }
    }
    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);
    if (ssl_imp != NULL) {

        ExpectNotNull(ssl_imp->dtls13DecryptEpoch);
        if (ssl_imp->dtls13DecryptEpoch != NULL) {
            /* The replay state came across intact. */
            ExpectTrue(w64Equal(ssl_imp->dtls13DecryptEpoch->nextPeerSeqNumber,
                        expPeerSeq));
            for (i = 0; i < WOLFSSL_DTLS_WINDOW_WORDS; i++)
                ExpectIntEQ(ssl_imp->dtls13DecryptEpoch->window[i],
                            expWindow[i]);
        }
    }

    /* Replay the captured datagram at the imported side. */
    test_memio_clear_buffer(&test_ctx, 0);
    if (replaySz > 0) {
        XMEMCPY(test_ctx.s_buff, replay, (size_t)replaySz);
        test_ctx.s_msg_sizes[0] = replaySz;
        test_ctx.s_msg_count = 1;
        test_ctx.s_len = replaySz;
    }
    ExpectIntEQ(test_dtls13_export_pump(ssl_imp), 0);
    ExpectIntEQ(test_ctx.s_len, 0);

    /* a new record is still accepted */
    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


#ifdef TEST_DTLS13_EXPORT
/* Locate the DTLS 1.3 state section, which opens with the three epoch numbers
 * followed by the length of the sending epoch field. Returns the offset of the
 * section payload, whose length prefix sits WOLFSSL_EXPORT_LEN before it, or 0
 * when not found. */
static unsigned int test_dtls13_export_find_state(const unsigned char* session,
        unsigned int sessionSz, word32 epoch)
{
    unsigned char pat[(3 * OPAQUE64_LEN) + WOLFSSL_EXPORT_LEN];
    w64wrapper epochNum;
    unsigned int at;

    epochNum = w64From32(0, epoch);
    c64toa(&epochNum, pat);
    c64toa(&epochNum, pat + OPAQUE64_LEN);
    /* the invalidate before epoch: zero, none of these tests drives the
     * connection into the failed decryption count that sets it */
    XMEMSET(pat + (2 * OPAQUE64_LEN), 0, OPAQUE64_LEN);
    c16toa((word16)DTLS_EXPORT_DTLS13_EPOCH_SZ, pat + (3 * OPAQUE64_LEN));

    for (at = WOLFSSL_EXPORT_LEN; at + (unsigned int)sizeof(pat) <= sessionSz;
            at++) {
        if (XMEMCMP(session + at, pat, sizeof(pat)) == 0)
            return at;
    }
    return 0;
}

/* Locate the replay window word count of the serialized epoch whose next peer
 * sequence number is 'peerSeq', or 0 when not found. */
static unsigned int test_dtls13_export_find_window(const unsigned char* session,
        unsigned int sessionSz, w64wrapper peerSeq)
{
    unsigned char pat[(2 * OPAQUE64_LEN) + OPAQUE16_LEN];
    unsigned int at;

    c64toa(&peerSeq, pat);
    /* the failed decryption count: zero, none of these tests feeds the
     * connection a record it can not decrypt */
    XMEMSET(pat + OPAQUE64_LEN, 0, OPAQUE64_LEN);
    c16toa(WOLFSSL_DTLS_WINDOW_WORDS, pat + (2 * OPAQUE64_LEN));

    for (at = 0; at + (unsigned int)sizeof(pat) <= sessionSz; at++) {
        if (XMEMCMP(session + at, pat, sizeof(pat)) == 0)
            return at + (2 * OPAQUE64_LEN);
    }
    return 0;
}

/* Locate the CipherSpecs section, a fixed size one opening with the four 16 bit
 * sizes of the negotiated suite. Returns the offset of the section payload, or
 * 0 when not found. */
static unsigned int test_dtls13_export_find_specs(const unsigned char* session,
        unsigned int sessionSz, const CipherSpecs* specs)
{
    unsigned char pat[WOLFSSL_EXPORT_LEN + (4 * OPAQUE16_LEN)];
    unsigned int at;

    c16toa((word16)WOLFSSL_EXPORT_SPC_SZ, pat);
    c16toa(specs->key_size, pat + WOLFSSL_EXPORT_LEN);
    c16toa(specs->iv_size, pat + WOLFSSL_EXPORT_LEN + OPAQUE16_LEN);
    c16toa(specs->block_size, pat + WOLFSSL_EXPORT_LEN + (2 * OPAQUE16_LEN));
    c16toa(specs->aead_mac_size,
            pat + WOLFSSL_EXPORT_LEN + (3 * OPAQUE16_LEN));

    for (at = 0; at + (unsigned int)sizeof(pat) <= sessionSz; at++) {
        if (XMEMCMP(session + at, pat, sizeof(pat)) == 0)
            return at + WOLFSSL_EXPORT_LEN;
    }
    return 0;
}

/* Import 'session' into a fresh WOLFSSL and require it to fail with 'expected'.
 * A rejected blob must still leave the object safe to free. */
static int test_dtls13_export_import_fails(WOLFSSL_CTX* ctx,
        const unsigned char* session, unsigned int sessionSz, int expected)
{
    EXPECT_DECLS;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_dtls_import(ssl, session, sessionSz), expected);
    wolfSSL_free(ssl);

    return EXPECT_RESULT();
}

/* Offset of the first epoch field's length prefix in the DTLS 1.3 state section
 * at 'secAt', the fields following the epoch numbers. */
static unsigned int test_dtls13_export_fields_at(unsigned int secAt)
{
    return secAt + (3 * OPAQUE64_LEN);
}

/* Offset of the TLS 1.3 secrets section payload, which sits right ahead of the
 * DTLS 1.3 state section at 'secAt' and opens with the secret length, or 0
 * when the bytes there do not look like it. */
static unsigned int test_dtls13_export_secrets_at(const unsigned char* session,
        unsigned int secAt, byte hashSz)
{
    unsigned int len = OPAQUE8_LEN + (3u * hashSz) + (2 * OPAQUE8_LEN) +
        DEF_TICKET_NONCE_SZ;
    unsigned int at;
    word16 secLen = 0;

    if (secAt < (2 * WOLFSSL_EXPORT_LEN) + len)
        return 0;
    at = secAt - WOLFSSL_EXPORT_LEN - len;
    ato16(session + at - WOLFSSL_EXPORT_LEN, &secLen);
    if (secLen != len || session[at] != hashSz)
        return 0;
    return at;
}

/* Apply 'delta' to the length prefix of the epoch field at 'fieldAt', after
 * that many bytes were added to or removed from the epoch entry it holds. */
static void test_dtls13_export_fix_field(unsigned char* session,
        unsigned int fieldAt, int delta)
{
    word16 len;

    ato16(session + fieldAt, &len);
    c16toa((word16)(len + delta), session + fieldAt);
}

/* Apply 'delta' to the DTLS 1.3 section length prefix in front of 'secAt' and
 * to the total length in the blob header. */
static void test_dtls13_export_fix_lengths(unsigned char* session,
        unsigned int secAt, int delta)
{
    word16 len;

    ato16(session + secAt - WOLFSSL_EXPORT_LEN, &len);
    c16toa((word16)(len + delta), session + secAt - WOLFSSL_EXPORT_LEN);
    ato16(session + WOLFSSL_EXPORT_LEN, &len);
    c16toa((word16)(len + delta), session + WOLFSSL_EXPORT_LEN);
}
#endif

/* A peer with a smaller WOLFSSL_DTLS_WINDOW_WORDS exports fewer replay window
 * words than we track, and the ones it never tracked count as already received.
 * A single build only makes one window size, so the epoch is rewritten here to
 * look like it came from such a peer. */
int test_dtls13_export_smaller_window(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && WOLFSSL_DTLS_WINDOW_WORDS >= 2
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    unsigned char reply[64];
    unsigned char replay[512];
    int replaySz = 0;
    w64wrapper expPeerSeq;
    word32 expWindow0 = 0;
    int n, i;

    /* enough records that the captured one lands in the last window word */
    n = ((WOLFSSL_DTLS_WINDOW_WORDS - 1) * DTLS_WORD_BITS) + 8;
    expPeerSeq = w64From32(0, 0);
    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    /* Capture the first record, then push the head far enough past it. */
    test_memio_clear_buffer(&test_ctx, 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntGT(test_ctx.s_len, 0);
    ExpectIntLE(test_ctx.s_len, (int)sizeof(replay));
    if (test_ctx.s_len > 0 && test_ctx.s_len <= (int)sizeof(replay)) {
        replaySz = test_ctx.s_len;
        XMEMCPY(replay, test_ctx.s_buff, (size_t)replaySz);
    }
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
                (int)sizeof(msg));
    for (i = 1; i < n; i++) {
        ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
                    (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
                    (int)sizeof(msg));
    }
    if (ssl_s != NULL) {
        ExpectNotNull(ssl_s->dtls13DecryptEpoch);
        if (ssl_s->dtls13DecryptEpoch != NULL) {
            expPeerSeq = ssl_s->dtls13DecryptEpoch->nextPeerSeqNumber;
            expWindow0 = ssl_s->dtls13DecryptEpoch->window[0];
        }
    }

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    /* drop the last window word and shrink the word count, the section length
     * and the total length along with it */
    if (session != NULL) {
        unsigned int secAt = test_dtls13_export_find_state(session, sessionSz,
                DTLS13_EPOCH_TRAFFIC0);
        unsigned int cnt = test_dtls13_export_find_window(session, sessionSz,
                expPeerSeq);

        ExpectIntGT(secAt, 0);
        ExpectIntGT(cnt, 0);
        if (secAt > 0 && cnt > 0) {
            unsigned int last = cnt + OPAQUE16_LEN +
                ((WOLFSSL_DTLS_WINDOW_WORDS - 1) * OPAQUE32_LEN);

            c16toa(WOLFSSL_DTLS_WINDOW_WORDS - 1, session + cnt);
            XMEMMOVE(session + last, session + last + OPAQUE32_LEN,
                     sessionSz - last - OPAQUE32_LEN);
            test_dtls13_export_fix_field(session,
                    test_dtls13_export_fields_at(secAt),
                    -OPAQUE32_LEN);
            test_dtls13_export_fix_lengths(session, secAt, -OPAQUE32_LEN);
            sessionSz -= OPAQUE32_LEN;
        }
    }

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);
    if (ssl_imp != NULL) {

        ExpectNotNull(ssl_imp->dtls13DecryptEpoch);
        if (ssl_imp->dtls13DecryptEpoch != NULL) {
            /* the rewrite landed on the window and the rest still parsed */
            ExpectTrue(w64Equal(ssl_imp->dtls13DecryptEpoch->nextPeerSeqNumber,
                        expPeerSeq));
            ExpectIntEQ(ssl_imp->dtls13DecryptEpoch->window[0], expWindow0);
            /* the word the peer never tracked must be closed, not open */
            ExpectIntEQ(
                ssl_imp->dtls13DecryptEpoch->window[
                    WOLFSSL_DTLS_WINDOW_WORDS - 1],
                (word32)0xFFFFFFFF);
        }
    }

    /* The record the exporter had already accepted must not be replayable. */
    test_memio_clear_buffer(&test_ctx, 0);
    if (replaySz > 0) {
        XMEMCPY(test_ctx.s_buff, replay, (size_t)replaySz);
        test_ctx.s_msg_sizes[0] = replaySz;
        test_ctx.s_msg_count = 1;
        test_ctx.s_len = replaySz;
    }
    ExpectIntEQ(test_dtls13_export_pump(ssl_imp), 0);
    ExpectIntEQ(test_ctx.s_len, 0);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* Mirror of test_dtls13_export_smaller_window: a peer with a larger
 * WOLFSSL_DTLS_WINDOW_WORDS exports more words than we track and the extra ones
 * have to be skipped, not parsed as the fields that follow them. */
int test_dtls13_export_larger_window(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    const char msg2[] = "hello client dtls13";
    unsigned char reply[64];
    w64wrapper expPeerSeq;
    word32 expWindow0 = 0;

    expPeerSeq = w64From32(0, 0);
    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    /* one record so the replay window has a bit set to compare against */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
                (int)sizeof(msg));
    if (ssl_s != NULL) {
        ExpectNotNull(ssl_s->dtls13DecryptEpoch);
        if (ssl_s->dtls13DecryptEpoch != NULL) {
            expPeerSeq = ssl_s->dtls13DecryptEpoch->nextPeerSeqNumber;
            expWindow0 = ssl_s->dtls13DecryptEpoch->window[0];
        }
    }

    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, NULL, &sessionSz), 0);
    ExpectNotNull(session = (unsigned char*)XMALLOC(sessionSz + OPAQUE32_LEN,
                    NULL, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntGT(wolfSSL_dtls_export(ssl_s, session, &sessionSz), 0);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    /* Insert one window word the importer must drop, and grow the word count,
     * the DTLS 1.3 section length and the total length along with it. */
    if (session != NULL) {
        unsigned int secAt = test_dtls13_export_find_state(session, sessionSz,
                DTLS13_EPOCH_TRAFFIC0);
        unsigned int cnt = test_dtls13_export_find_window(session, sessionSz,
                expPeerSeq);

        ExpectIntGT(secAt, 0);
        ExpectIntGT(cnt, 0);
        if (secAt > 0 && cnt > 0) {
            unsigned int end = cnt + OPAQUE16_LEN +
                (WOLFSSL_DTLS_WINDOW_WORDS * OPAQUE32_LEN);

            c16toa(WOLFSSL_DTLS_WINDOW_WORDS + 1, session + cnt);
            XMEMMOVE(session + end + OPAQUE32_LEN, session + end,
                     sessionSz - end);
            c32toa(0xDEADBEEF, session + end);
            test_dtls13_export_fix_field(session,
                    test_dtls13_export_fields_at(secAt), OPAQUE32_LEN);
            test_dtls13_export_fix_lengths(session, secAt, OPAQUE32_LEN);
            sessionSz += OPAQUE32_LEN;
        }
    }

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);
    if (ssl_imp != NULL) {

        ExpectNotNull(ssl_imp->dtls13DecryptEpoch);
        if (ssl_imp->dtls13DecryptEpoch != NULL) {
            /* the words we do track came through, the extra one was dropped */
            ExpectTrue(w64Equal(ssl_imp->dtls13DecryptEpoch->nextPeerSeqNumber,
                        expPeerSeq));
            ExpectIntEQ(ssl_imp->dtls13DecryptEpoch->window[0], expWindow0);
        }
    }

    /* everything after the window parsed too, so the connection still works */
    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* Each case takes a valid export, applies one mutation to a length in the new
 * sections and requires a refusal. */
int test_dtls13_export_malformed(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned char* mutated = NULL;
    unsigned int sessionSz = 0;
    unsigned int mutatedSz = 0;
    unsigned int secAt = 0, fieldsAt = 0, secretsAt = 0;
    const char msg[] = "hello wolfssl dtls13";
    unsigned char reply[64];
    byte hashSz = 0;

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
                (int)sizeof(msg));
    if (ssl_s != NULL)
        hashSz = (byte)ssl_s->specs.hash_size;

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    ExpectNotNull(mutated = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));

    if (session != NULL) {
        secAt = test_dtls13_export_find_state(session, sessionSz,
                DTLS13_EPOCH_TRAFFIC0);
        ExpectIntGT(secAt, 0);
        fieldsAt = test_dtls13_export_fields_at(secAt);
        ExpectIntLT(fieldsAt, sessionSz);
        secretsAt = test_dtls13_export_secrets_at(session, secAt, hashSz);
        ExpectIntGT(secretsAt, 0);
    }

    if (session != NULL && mutated != NULL && secAt > 0 && secretsAt > 0) {
        /* a session serialized before version 7 has neither the secrets nor
         * the state section */
        XMEMCPY(mutated, session, sessionSz);
        mutatedSz = sessionSz;
        test_export_options_v6(mutated, &mutatedSz);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, mutatedSz,
                    WC_NO_ERR_TRACE(VERSION_ERROR)), TEST_SUCCESS);

        /* the sending epoch field, the one field every blob has to carry */
        XMEMCPY(mutated, session, sessionSz);
        c16toa(0, mutated + fieldsAt);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);

        /* a field that reaches past the section holding it */
        XMEMCPY(mutated, session, sessionSz);
        c16toa((word16)(DTLS_EXPORT_DTLS13_EPOCH_SZ +
                    (2 * WOLFSSL_EXPORT_LEN) + 1), mutated + fieldsAt);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);

        /* The peer epoch field has to be empty when the header names one epoch
         * for both directions: the field before it is already that epoch. */
        XMEMCPY(mutated, session, sessionSz);
        c16toa(1, mutated + fieldsAt + WOLFSSL_EXPORT_LEN +
                DTLS_EXPORT_DTLS13_EPOCH_SZ);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);

        /* a secret longer than the buffer that holds it */
        XMEMCPY(mutated, session, sessionSz);
        mutated[secretsAt] = SECRET_LEN + 1;
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);

        /* an empty DTLS 1.3 state section */
        XMEMCPY(mutated, session, sessionSz);
        c16toa(0, mutated + secAt - WOLFSSL_EXPORT_LEN);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);

        /* an empty TLS 1.3 secrets section */
        XMEMCPY(mutated, session, sessionSz);
        c16toa(0, mutated + secretsAt - WOLFSSL_EXPORT_LEN);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);

        /* a section that stops in the middle of the replay window */
        XMEMCPY(mutated, session, sessionSz);
        test_dtls13_export_fix_lengths(mutated, secAt, -OPAQUE32_LEN);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);

        /* a blob cut short of the length its own header announces */
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, session,
                    sessionSz - 1, WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);

        {
            /* the trailing CID section is written whether or not CID is
             * compiled in, here with a zero length */
            word16 cidLen = 0;

            ato16(session + sessionSz - WOLFSSL_EXPORT_LEN, &cidLen);
            ExpectIntEQ(cidLen, 0);
            XMEMCPY(mutated, session, sessionSz);
            c16toa(1, mutated + sessionSz - WOLFSSL_EXPORT_LEN);
            ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated,
                        sessionSz, WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);
        }
    }

    XFREE(mutated, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* Every epoch number a blob carries has to name an epoch the imported
 * connection can use: not epoch 0, the unprotected one Dtls13SetEpochKeys()
 * installs no key for, and not an epoch the header does not name. */
int test_dtls13_export_epoch_numbers(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned char* mutated = NULL;
    unsigned int sessionSz = 0;
    unsigned int secAt = 0, fieldsAt = 0;
    w64wrapper zero, stray, traffic0, hsEpoch;

    zero = w64From32(0, 0);
    stray = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 8);
    traffic0 = w64From32(0, DTLS13_EPOCH_TRAFFIC0);
    hsEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0 - 1);
    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    ExpectNotNull(mutated = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));

    if (session != NULL) {
        secAt = test_dtls13_export_find_state(session, sessionSz,
                DTLS13_EPOCH_TRAFFIC0);
        ExpectIntGT(secAt, 0);
        fieldsAt = test_dtls13_export_fields_at(secAt);
        ExpectIntLT(fieldsAt, sessionSz);
    }

    if (session != NULL && mutated != NULL && secAt > 0 && EXPECT_SUCCESS()) {
        /* the send epoch, the receive epoch and the single entry all moved
         * down onto the unprotected epoch */
        XMEMCPY(mutated, session, sessionSz);
        c64toa(&zero, mutated + secAt);
        c64toa(&zero, mutated + secAt + OPAQUE64_LEN);
        c64toa(&zero, mutated + fieldsAt + WOLFSSL_EXPORT_LEN);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BAD_STATE_E)), TEST_SUCCESS);
    }

    /* past a KeyUpdate the blob carries a second entry, the epoch the peer may
     * still be sending in, whose number the header does not repeat */
    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    session = NULL;
    XFREE(mutated, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    mutated = NULL;
    ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);

    sessionSz = 0;
    secAt = 0;
    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    ExpectNotNull(mutated = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));

    if (session != NULL) {
        word16 fieldSz = 0;

        secAt = test_dtls13_export_find_state(session, sessionSz,
                DTLS13_EPOCH_TRAFFIC0 + 1);
        ExpectIntGT(secAt, 0);

        fieldsAt = test_dtls13_export_fields_at(secAt);
        ExpectIntLT(fieldsAt, sessionSz);
        /* the sending epoch, then an empty peer epoch field because the two
         * are the same epoch here, then the previous peer epoch */
        ato16(session + fieldsAt, &fieldSz);
        ExpectIntEQ(fieldSz, DTLS_EXPORT_DTLS13_EPOCH_SZ);
        ato16(session + fieldsAt + WOLFSSL_EXPORT_LEN +
                DTLS_EXPORT_DTLS13_EPOCH_SZ, &fieldSz);
        ExpectIntEQ(fieldSz, 0);
    }

    if (session != NULL && mutated != NULL && secAt > 0 && EXPECT_SUCCESS()) {
        unsigned int prevAt = fieldsAt + (3 * WOLFSSL_EXPORT_LEN) +
                DTLS_EXPORT_DTLS13_EPOCH_SZ;

        /* an epoch the connection never had, brought in with the key material
         * of the entry that is allowed to carry it */
        XMEMCPY(mutated, session, sessionSz);
        c64toa(&stray, mutated + prevAt);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BAD_STATE_E)), TEST_SUCCESS);

        /* the same entry aimed at the unprotected epoch, whose slot a fresh
         * object already holds */
        XMEMCPY(mutated, session, sessionSz);
        c64toa(&zero, mutated + prevAt);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BAD_STATE_E)), TEST_SUCCESS);

        /* A previous peer epoch field where the peer epoch is the first
         * traffic one, so the field is for the handshake epoch. Every other
         * number moves down with the header, leaving only the field. */
        XMEMCPY(mutated, session, sessionSz);
        c64toa(&traffic0, mutated + secAt);
        c64toa(&traffic0, mutated + secAt + OPAQUE64_LEN);
        c64toa(&traffic0, mutated + fieldsAt + WOLFSSL_EXPORT_LEN);
        c64toa(&hsEpoch, mutated + prevAt);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BAD_STATE_E)), TEST_SUCCESS);
    }

    XFREE(mutated, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* The previous peer epoch is the one entry that carries key material, and with
 * it two more lengths. */
int test_dtls13_export_malformed_epoch_keys(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned char* mutated = NULL;
    unsigned int sessionSz = 0;
    unsigned int keyAt = 0, ivAt = 0;
    byte keySz = 0, ivSz = 0;

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    /* A KeyUpdate from the client puts a previous peer epoch in the state. */
    if (ssl_c != NULL)
        ssl_c->keys.updateResponseReq = 1;
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    if (ssl_s != NULL) {
        keySz = (byte)ssl_s->specs.key_size;
        ivSz  = (byte)ssl_s->specs.iv_size;
    }

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    ExpectNotNull(mutated = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));

    /* The key material closes the DTLS 1.3 state section, which is followed
     * only by the (here empty) Connection ID section. */
    if (session != NULL && keySz > 0) {
        keyAt = sessionSz - WOLFSSL_EXPORT_LEN -
                ((2 * OPAQUE8_LEN) + (2 * (unsigned int)keySz) + ivSz);
        ivAt  = keyAt + OPAQUE8_LEN + (2 * (unsigned int)keySz);
        ExpectIntEQ(session[keyAt], keySz);
        ExpectIntEQ(session[ivAt], ivSz);
    }

    if (session != NULL && mutated != NULL && keyAt > 0 && EXPECT_SUCCESS()) {
        /* a key longer than the buffer that holds it */
        XMEMCPY(mutated, session, sessionSz);
        mutated[keyAt] = MAX_SYM_KEY_SIZE + 1;
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);

        /* an IV longer than the buffer that holds it */
        XMEMCPY(mutated, session, sessionSz);
        mutated[ivAt] = MAX_WRITE_IV_SZ + 1;
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);

        /* an IV that fits its buffer but runs past the end of the section; a
         * key that long reaches the buffer bound first */
        XMEMCPY(mutated, session, sessionSz);
        mutated[ivAt] = MAX_WRITE_IV_SZ;
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);
    }

    XFREE(mutated, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


#ifdef TEST_DTLS13_EXPORT
/* Rewrite the epoch key material at 'keyAt' with shorter lengths, leaving what
 * that frees as padding at the end of the section so the lengths stay put. */
static void test_dtls13_export_shorten_keys(unsigned char* mutated,
        const unsigned char* session, unsigned int sessionSz,
        unsigned int keyAt, byte keySz, byte newKeySz, byte newIvSz)
{
    unsigned int ivAt = keyAt + OPAQUE8_LEN + (2u * keySz);
    unsigned int at = keyAt;

    XMEMCPY(mutated, session, sessionSz);
    mutated[at++] = newKeySz;
    XMEMCPY(mutated + at, session + keyAt + OPAQUE8_LEN, newKeySz);
    at += newKeySz;
    XMEMCPY(mutated + at, session + keyAt + OPAQUE8_LEN + keySz, newKeySz);
    at += newKeySz;
    mutated[at++] = newIvSz;
    XMEMCPY(mutated + at, session + ivAt + OPAQUE8_LEN, newIvSz);
    at += newIvSz;
    XMEMSET(mutated + at, 0, sessionSz - WOLFSSL_EXPORT_LEN - at);
}
#endif

/* The key material of the previous peer epoch carries its own lengths, but
 * SetKeysSide() keys the ciphers with specs.key_size and specs.iv_size whatever
 * the blob says, so a length short of those has to be refused. */
int test_dtls13_export_short_epoch_keys(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned char* mutated = NULL;
    unsigned int sessionSz = 0;
    unsigned int keyAt = 0, ivAt = 0;
    byte keySz = 0, ivSz = 0;

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    /* A KeyUpdate from the client puts a previous peer epoch in the state. */
    if (ssl_c != NULL)
        ssl_c->keys.updateResponseReq = 1;
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    if (ssl_s != NULL) {
        keySz = (byte)ssl_s->specs.key_size;
        ivSz  = (byte)ssl_s->specs.iv_size;
    }
    /* one byte less has to still be a length the parse can carry out */
    ExpectIntGT(keySz, 1);
    ExpectIntGT(ivSz, 1);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    ExpectNotNull(mutated = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));

    /* The key material closes the DTLS 1.3 state section, which is followed
     * only by the (here empty) Connection ID section. */
    if (session != NULL && keySz > 0) {
        keyAt = sessionSz - WOLFSSL_EXPORT_LEN -
                ((2 * OPAQUE8_LEN) + (2 * (unsigned int)keySz) + ivSz);
        ivAt  = keyAt + OPAQUE8_LEN + (2 * (unsigned int)keySz);
        ExpectIntEQ(session[keyAt], keySz);
        ExpectIntEQ(session[ivAt], ivSz);
    }

    if (session != NULL && mutated != NULL && keyAt > 0 && EXPECT_SUCCESS()) {
        /* a key shorter than the one the suite is keyed with */
        test_dtls13_export_shorten_keys(mutated, session, sessionSz, keyAt,
                keySz, (byte)(keySz - 1), ivSz);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);

        /* an IV shorter than the one the suite is keyed with */
        test_dtls13_export_shorten_keys(mutated, session, sessionSz, keyAt,
                keySz, keySz, (byte)(ivSz - 1));
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);
    }

    XFREE(mutated, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* Every epoch key is derived over specs.hash_size bytes of the traffic secrets,
 * so a blob announcing fewer has to be refused even though it fits in
 * ssl->clientSecret and ssl->serverSecret. */
int test_dtls13_export_short_secret(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned char* mutated = NULL;
    unsigned int sessionSz = 0;
    unsigned int secAt = 0, szAt = 0;
    byte hashSz = 0;

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);
    if (ssl_s != NULL)
        hashSz = (byte)ssl_s->specs.hash_size;
    ExpectIntGT(hashSz, 1);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    ExpectNotNull(mutated = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));

    if (session != NULL) {
        secAt = test_dtls13_export_find_state(session, sessionSz,
                DTLS13_EPOCH_TRAFFIC0);
        ExpectIntGT(secAt, 0);
        szAt = test_dtls13_export_secrets_at(session, secAt, hashSz);
        ExpectIntGT(szAt, 0);
    }

    if (session != NULL && mutated != NULL && secAt > 0 && EXPECT_SUCCESS()) {
        /* the three secrets one byte shorter than the hash, what that frees
         * left as padding so the section lengths stay put */
        unsigned int from = szAt + OPAQUE8_LEN + (3u * hashSz);
        unsigned int at = szAt;
        unsigned int i;

        XMEMCPY(mutated, session, sessionSz);
        mutated[at++] = (byte)(hashSz - 1);
        for (i = 0; i < 3; i++) {
            XMEMCPY(mutated + at, session + szAt + OPAQUE8_LEN + (i * hashSz),
                    hashSz - 1);
            at += hashSz - 1;
        }
        XMEMCPY(mutated + at, session + from,
                sessionSz - WOLFSSL_EXPORT_LEN - from);
        at += sessionSz - WOLFSSL_EXPORT_LEN - from;
        XMEMSET(mutated + at, 0, sessionSz - WOLFSSL_EXPORT_LEN - at);

        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BUFFER_E)), TEST_SUCCESS);
    }

    XFREE(mutated, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* A CID section holding more than this build reads has to be reported as read
 * in full. */
int test_dtls13_export_padded_cid_section(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && defined(WOLFSSL_DTLS_CID)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned char* padded = NULL;
    unsigned int sessionSz = 0;
    unsigned int paddedSz = 0;
    unsigned int secAt = 0;
    unsigned char server_cid[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2 };
    const char msg[] = "hello wolfssl dtls13";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_set_peer);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, server_cid, sizeof(server_cid)),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, client_cid, sizeof(client_cid)),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    ExpectNotNull(padded = (unsigned char*)XMALLOC(sessionSz + OPAQUE32_LEN,
                    NULL, DYNAMIC_TYPE_TMP_BUFFER));

    if (session != NULL) {
        /* the CID section is the last one in the blob */
        unsigned int cidSectionSz = OPAQUE8_LEN +
            (2 * (OPAQUE8_LEN + (unsigned int)sizeof(client_cid)));
        word16 secLen = 0;

        ExpectIntGT(sessionSz, cidSectionSz + WOLFSSL_EXPORT_LEN);
        secAt = sessionSz - cidSectionSz;
        ato16(session + secAt - WOLFSSL_EXPORT_LEN, &secLen);
        ExpectIntEQ(secLen, cidSectionSz);
    }

    if (session != NULL && padded != NULL && secAt > 0) {
        /* four bytes of filler the parser has no field for */
        XMEMCPY(padded, session, sessionSz);
        XMEMSET(padded + sessionSz, 0xAA, OPAQUE32_LEN);
        test_dtls13_export_fix_lengths(padded, secAt, OPAQUE32_LEN);
        paddedSz = sessionSz + OPAQUE32_LEN;
    }

    /* the whole blob was read, filler included */
    ExpectNotNull(ssl_imp = wolfSSL_new(ctx_s));
    ExpectIntEQ(wolfSSL_dtls_import(ssl_imp, padded, paddedSz), (int)paddedSz);
    if (ssl_imp != NULL) {
        wolfSSL_SetIOWriteCtx(ssl_imp, &test_ctx);
        wolfSSL_SetIOReadCtx(ssl_imp, &test_ctx);
    }

    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);

    XFREE(padded, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* A second import has to replace the record layer wholesale: no epoch of the
 * first one may be left in the table. */
int test_dtls13_export_reimport(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* first = NULL;
    unsigned char* second = NULL;
    unsigned int firstSz = 0, secondSz = 0;
    w64wrapper epochAfterKu;

    epochAfterKu = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    /* a KeyUpdate first, so the blob names an epoch the second session never
     * reaches */
    ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &first, &firstSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    /* a second, unrelated connection, still on its first traffic epoch */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &second, &secondSz),
                TEST_SUCCESS);

    ExpectNotNull(ssl_imp = wolfSSL_new(ctx_s));
    ExpectIntGT(wolfSSL_dtls_import(ssl_imp, first, firstSz), 0);
    ExpectIntGT(wolfSSL_dtls_import(ssl_imp, second, secondSz), 0);
    if (ssl_imp != NULL) {
        /* the first session's epoch may not be left in the table */
        ExpectTrue(w64Equal(ssl_imp->dtls13Epoch,
                    w64From32(0, DTLS13_EPOCH_TRAFFIC0)));
        ExpectNull(test_dtls13_export_epoch(ssl_imp, epochAfterKu));
    }

    XFREE(second, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(first, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* Dtls13ImportEpoch() marks the slot valid as soon as it has read the epoch
 * number, while the bounds check, key import and key derivation below it can
 * still fail. A refused blob must not leave a valid looking epoch behind. */
int test_dtls13_export_failed_epoch_commit(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    unsigned int secAt = 0;

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);

    if (session != NULL) {
        secAt = test_dtls13_export_find_state(session, sessionSz,
                DTLS13_EPOCH_TRAFFIC0);
        ExpectIntGT(secAt, 0);
    }

    if (session != NULL && secAt > 0 && EXPECT_SUCCESS()) {
        /* an epoch field that stops in the middle of the replay window, which
         * is rejected after the epoch number has been read */
        test_dtls13_export_fix_field(session,
                test_dtls13_export_fields_at(secAt), -OPAQUE32_LEN);
        test_dtls13_export_fix_lengths(session, secAt, -OPAQUE32_LEN);
        ExpectNotNull(ssl_imp = wolfSSL_new(ctx_s));
        ExpectIntEQ(wolfSSL_dtls_import(ssl_imp, session, sessionSz),
                WC_NO_ERR_TRACE(BUFFER_E));
        if (ssl_imp != NULL)
            ExpectNull(test_dtls13_export_epoch(ssl_imp,
                        w64From32(0, DTLS13_EPOCH_TRAFFIC0)));
    }

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* iv_size is the output length the epoch write IV is derived with and nothing
 * between the CipherSpecs section it comes from and the derivation bounds it,
 * SetKeys() setting up the cipher from key_size alone, so a blob that inflates
 * it has to be refused. */
int test_dtls13_export_malformed_specs(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned char* mutated = NULL;
    unsigned int sessionSz = 0;
    unsigned int specAt = 0;

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    ExpectNotNull(mutated = (unsigned char*)XMALLOC(sessionSz, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER));

    if (session != NULL && ssl_s != NULL) {
        specAt = test_dtls13_export_find_specs(session, sessionSz,
                &ssl_s->specs);
        ExpectIntGT(specAt, 0);
    }

    if (session != NULL && mutated != NULL && specAt > 0 && EXPECT_SUCCESS()) {
        /* an IV one byte longer than the buffer it is derived into */
        XMEMCPY(mutated, session, sessionSz);
        c16toa(MAX_WRITE_IV_SZ + 1, mutated + specAt + OPAQUE16_LEN);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BAD_STATE_E)), TEST_SUCCESS);

        /* the same, reaching well past ssl->keys but still under the 255 hash
         * output cap of HKDF */
        XMEMCPY(mutated, session, sessionSz);
        c16toa(MAX_WRITE_IV_SZ * 64, mutated + specAt + OPAQUE16_LEN);
        ExpectIntEQ(test_dtls13_export_import_fails(ctx_s, mutated, sessionSz,
                    WC_NO_ERR_TRACE(BAD_STATE_E)), TEST_SUCCESS);
    }

    XFREE(mutated, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* A section holding more than this build knows how to read must not move the
 * sections behind it: the importer has to step over it by the length the
 * section carries, not by how far it got. */
int test_dtls13_export_padded_state_section(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned char* padded = NULL;
    unsigned int sessionSz = 0;
    unsigned int paddedSz = 0;
    unsigned int secAt = 0;
    const char msg[] = "hello wolfssl dtls13";
    const char msg2[] = "hello client dtls13";

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    ExpectNotNull(padded = (unsigned char*)XMALLOC(sessionSz + OPAQUE32_LEN,
                    NULL, DYNAMIC_TYPE_TMP_BUFFER));

    if (session != NULL) {
        secAt = test_dtls13_export_find_state(session, sessionSz,
                DTLS13_EPOCH_TRAFFIC0);
        ExpectIntGT(secAt, 0);
    }

    if (session != NULL && padded != NULL && secAt > 0) {
        unsigned int secEnd;
        word16 secLen = 0;

        ato16(session + secAt - WOLFSSL_EXPORT_LEN, &secLen);
        secEnd = secAt + secLen;
        ExpectIntLE(secEnd, sessionSz);

        /* four bytes of non zero filler the parser has no field for */
        XMEMCPY(padded, session, secEnd);
        XMEMSET(padded + secEnd, 0xAA, OPAQUE32_LEN);
        XMEMCPY(padded + secEnd + OPAQUE32_LEN, session + secEnd,
                sessionSz - secEnd);
        test_dtls13_export_fix_lengths(padded, secAt, OPAQUE32_LEN);
        paddedSz = sessionSz + OPAQUE32_LEN;
    }

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                padded, paddedSz), TEST_SUCCESS);

    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    XFREE(padded, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* Every section has to be located by the lengths the blob carries, not by what
 * is left in the caller's buffer, which is sized for the worst case. */
int test_dtls_export_import_oversized_buffer(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_EXPORT) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13))
    struct test_params {
        method_provider client_meth;
        method_provider server_meth;
        const char* dtls_version;
    } params[] = {
#ifndef WOLFSSL_NO_TLS12
        {wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method, "1.2"},
#endif
#ifdef WOLFSSL_DTLS13
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, "1.3"},
#endif
    };
    size_t i;

    for (i = 0; i < sizeof(params) / sizeof(*params); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        WOLFSSL *ssl_imp = NULL;
        struct test_memio_ctx test_ctx;
        unsigned char* session = NULL;
        unsigned int sessionSz = 0;
        unsigned int bufSz = 0;
        const char msg[] = "hello wolfssl dtls";

        printf("\n\tTesting DTLS %s connection\n", params[i].dtls_version);

        ExpectIntEQ(test_dtls_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                        &ssl_s, params[i].client_meth,
                        params[i].server_meth), TEST_SUCCESS);

        /* the worst case size the library reports, kept as the buffer size */
        ExpectIntEQ(wolfSSL_dtls_export(ssl_s, NULL, &sessionSz), 0);
        bufSz = sessionSz;
        ExpectIntGT(bufSz, 0);
        ExpectNotNull(session = (unsigned char*)XMALLOC(bufSz, NULL,
                        DYNAMIC_TYPE_TMP_BUFFER));
        if (session != NULL)
            XMEMSET(session, 0, bufSz);
        ExpectIntGT(wolfSSL_dtls_export(ssl_s, session, &sessionSz), 0);
        ExpectIntLT(sessionSz, bufSz);
        wolfSSL_free(ssl_s);
        ssl_s = NULL;

        /* import with the buffer size, not the serialized size */
        ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                    session, bufSz), TEST_SUCCESS);
        ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg,
                    (int)sizeof(msg)), TEST_SUCCESS);

        XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        wolfSSL_free(ssl_imp);
        test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);

        if (!EXPECT_SUCCESS())
            break;
    }
#endif
    return EXPECT_RESULT();
}


/* The integrity only suites of RFC 9150 have no AEAD key but the largest hash,
 * so they drive the serialized key state to the maximum
 * DTLS_EXPORT_KEY_SZ has to cover. */
int test_dtls13_export_integrity_only_suite(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && defined(HAVE_NULL_CIPHER) && \
    defined(WOLFSSL_SHA384)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    const char msg2[] = "hello client dtls13";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "TLS13-SHA384-SHA384";
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_set_peer);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* the suite really is the integrity only one */
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->specs.hash_size, WC_SHA384_DIGEST_SIZE);
        ExpectIntEQ(ssl_s->specs.key_size, WC_SHA384_DIGEST_SIZE);
        ExpectIntEQ(ssl_s->specs.iv_size, WC_SHA384_DIGEST_SIZE);
    }

    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_s, msg, (int)sizeof(msg)),
                TEST_SUCCESS);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);

    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* The epoch key material is derived on import, so the result depends on the
 * negotiated suite. The other export tests run on the default
 * TLS_AES_256_GCM_SHA384; this one pins the shorter SHA256 / AES-128 suite. */
int test_dtls13_export_sha256_suite(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && !defined(NO_SHA256) && !defined(NO_AES) && \
    defined(HAVE_AESGCM)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    const char msg2[] = "hello client dtls13";
    byte expKey[MAX_SYM_KEY_SIZE];
    byte expIV[MAX_WRITE_IV_SZ];
    byte expSn[MAX_SYM_KEY_SIZE];
    int keySz = 0, ivSz = 0;
    w64wrapper epochAfterKu;

    epochAfterKu = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    XMEMSET(expKey, 0, sizeof(expKey));
    XMEMSET(expIV, 0, sizeof(expIV));
    XMEMSET(expSn, 0, sizeof(expSn));
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "TLS13-AES128-GCM-SHA256";
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_set_peer);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* the negotiated suite really is the short one */
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->specs.hash_size, WC_SHA256_DIGEST_SIZE);
        keySz = ssl_s->specs.key_size;
        ivSz = ssl_s->specs.iv_size;
        ExpectIntEQ(keySz, AES_128_KEY_SIZE);
    }

    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_s, msg, (int)sizeof(msg)),
                TEST_SUCCESS);

    if (ssl_s != NULL) {
        ExpectNotNull(ssl_s->dtls13EncryptEpoch);
        if (ssl_s->dtls13EncryptEpoch != NULL && keySz > 0) {
            XMEMCPY(expKey, ssl_s->dtls13EncryptEpoch->server_write_key,
                    (size_t)keySz);
            XMEMCPY(expIV, ssl_s->dtls13EncryptEpoch->server_write_IV,
                    (size_t)ivSz);
            XMEMCPY(expSn, ssl_s->dtls13EncryptEpoch->server_sn_key,
                    (size_t)keySz);
        }
    }

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);
    if (ssl_imp != NULL) {

        /* derived, not copied: it still has to match the original exactly */
        ExpectIntEQ(ssl_imp->specs.hash_size, WC_SHA256_DIGEST_SIZE);
        ExpectNotNull(ssl_imp->dtls13EncryptEpoch);
        if (ssl_imp->dtls13EncryptEpoch != NULL && keySz > 0) {
            ExpectBufEQ(ssl_imp->dtls13EncryptEpoch->server_write_key,
                        expKey, (size_t)keySz);
            ExpectBufEQ(ssl_imp->dtls13EncryptEpoch->server_write_IV,
                        expIV, (size_t)ivSz);
            ExpectBufEQ(ssl_imp->dtls13EncryptEpoch->server_sn_key,
                        expSn, (size_t)keySz);
        }
    }

    /* and it actually works on the wire */
    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    /* KeyUpdate derives the next secret with the same hash */
    ExpectIntEQ(wolfSSL_update_keys(ssl_imp), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_imp), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    if (ssl_imp != NULL) {
        ExpectTrue(w64Equal(ssl_imp->dtls13Epoch, epochAfterKu));
        ExpectTrue(w64Equal(ssl_imp->dtls13PeerEpoch, epochAfterKu));
    }
    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* Client counterpart of test_dtls13_export_unequal_epochs: which direction a
 * one-sided epoch maps to depends on the side the export was taken from. */
int test_dtls13_export_unequal_epochs_client(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    const char msg2[] = "hello client dtls13";
    unsigned char peerKey[MAX_SYM_KEY_SIZE];
    w64wrapper sendEpoch, peerEpoch;
    word16 keySz = 0;

    sendEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 2);
    peerEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    XMEMSET(peerKey, 0, sizeof(peerKey));
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    /* the client is the side being exported */
    wolfSSL_CTX_SetIOGetPeer(ctx_c, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_c, test_dtls_export_set_peer);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* both directions one epoch further */
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);

    /* with update_not_requested the server does not rekey in return, so only
     * the client's send epoch advances */
    if (ssl_c != NULL)
        ssl_c->keys.updateResponseReq = 1;
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    if (ssl_c != NULL) {
        ExpectTrue(w64Equal(ssl_c->dtls13Epoch, sendEpoch));
        ExpectTrue(w64Equal(ssl_c->dtls13PeerEpoch, peerEpoch));
    }

    /* the receive epoch key, from the traffic secret generation before the one
     * the send epoch uses */
    if (ssl_c != NULL) {
        keySz = ssl_c->specs.key_size;
        ExpectIntLE(keySz, (word16)sizeof(peerKey));
        ExpectNotNull(ssl_c->dtls13DecryptEpoch);
        if (ssl_c->dtls13DecryptEpoch != NULL &&
                keySz <= (word16)sizeof(peerKey))
            XMEMCPY(peerKey, ssl_c->dtls13DecryptEpoch->server_write_key,
                    keySz);
    }

    ExpectIntEQ(test_dtls_export_alloc(ssl_c, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_c);
    ssl_c = NULL;

    ExpectIntEQ(test_dtls_export_import(ctx_c, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);
    if (ssl_imp != NULL) {
        ExpectIntEQ(wolfSSL_is_server(ssl_imp), 0);
        ExpectTrue(w64Equal(ssl_imp->dtls13Epoch, sendEpoch));
        ExpectTrue(w64Equal(ssl_imp->dtls13PeerEpoch, peerEpoch));

        /* each epoch may only hold the key material of the direction it is
         * used in, the two being one traffic secret generation apart */
        ExpectNotNull(ssl_imp->dtls13EncryptEpoch);
        ExpectNotNull(ssl_imp->dtls13DecryptEpoch);
        if (ssl_imp->dtls13EncryptEpoch != NULL &&
                ssl_imp->dtls13DecryptEpoch != NULL) {
            ExpectIntEQ(ssl_imp->dtls13EncryptEpoch->side, ENCRYPT_SIDE_ONLY);
            ExpectIntEQ(ssl_imp->dtls13DecryptEpoch->side, DECRYPT_SIDE_ONLY);
            /* the receive epoch reads with the key it was reading with */
            ExpectBufEQ(ssl_imp->dtls13DecryptEpoch->server_write_key,
                        peerKey, keySz);
            /* and the direction it does not use was left alone */
            ExpectIntNE(XMEMCMP(ssl_imp->dtls13DecryptEpoch->client_write_key,
                                ssl_imp->dtls13EncryptEpoch->client_write_key,
                                ssl_imp->specs.key_size), 0);
        }
    }

    /* both directions work, so each epoch derived from the right secret */
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_s, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_s, ssl_imp, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* Until the peer sees our ACK of its KeyUpdate it keeps retransmitting in the
 * previous epoch, which the export has to carry: its key material can not be
 * derived again, the traffic secret it came from having been advanced in place.
 * Here the ACK is dropped and the client retransmits after the round trip. */
int test_dtls13_export_prev_peer_epoch(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    const char msg2[] = "hello client dtls13";
    unsigned char prevKey[MAX_SYM_KEY_SIZE];
    w64wrapper sendEpoch, peerEpoch;
    word16 keySz = 0;
    byte ivSz = 0;

    sendEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0);
    peerEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    XMEMSET(prevKey, 0, sizeof(prevKey));
    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    /* update_not_requested, so only the client's sending epoch is involved */
    if (ssl_c != NULL)
        ssl_c->keys.updateResponseReq = 1;
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);

    /* the ACK is lost, so the client is still sending in
     * DTLS13_EPOCH_TRAFFIC0 */
    ExpectIntEQ(test_dtls13_export_pump(ssl_s), 0);
    test_memio_clear_buffer(&test_ctx, 1);
    if (ssl_s != NULL) {
        ExpectTrue(w64Equal(ssl_s->dtls13Epoch, sendEpoch));
        ExpectTrue(w64Equal(ssl_s->dtls13PeerEpoch, peerEpoch));
    }
    if (ssl_c != NULL)
        ExpectTrue(w64Equal(ssl_c->dtls13Epoch, sendEpoch));

    /* the key the peer is still sending with, from the traffic secret
     * generation the KeyUpdate replaced */
    if (ssl_s != NULL) {
        Dtls13Epoch* prev = test_dtls13_export_epoch(ssl_s, sendEpoch);

        keySz = ssl_s->specs.key_size;
        ivSz = (byte)ssl_s->specs.iv_size;
        ExpectIntLE(keySz, (word16)sizeof(prevKey));
        ExpectNotNull(prev);
        if (prev != NULL && keySz <= (word16)sizeof(prevKey))
            XMEMCPY(prevKey, prev->client_write_key, keySz);
    }

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    /* the previous peer epoch is the sending epoch, whose state the first field
     * already holds, so the last field carries key material alone */
    if (session != NULL && keySz > 0 && EXPECT_SUCCESS()) {
        unsigned int keysSz = (2 * OPAQUE8_LEN) + (2u * keySz) + ivSz;
        unsigned int stateSz = (3 * OPAQUE64_LEN) + (3 * WOLFSSL_EXPORT_LEN) +
                (2u * DTLS_EXPORT_DTLS13_EPOCH_SZ) + keysSz;
        unsigned int secAt = sessionSz - WOLFSSL_EXPORT_LEN - stateSz;
        word16 len = 0;

        ExpectIntGT(secAt, WOLFSSL_EXPORT_LEN);
        if (EXPECT_SUCCESS()) {
            unsigned int fieldsAt = test_dtls13_export_fields_at(secAt);

            ato16(session + secAt - WOLFSSL_EXPORT_LEN, &len);
            ExpectIntEQ(len, stateSz);
            /* the sending epoch and the peer epoch, then keys with no state */
            ato16(session + fieldsAt, &len);
            ExpectIntEQ(len, DTLS_EXPORT_DTLS13_EPOCH_SZ);
            ato16(session + fieldsAt + WOLFSSL_EXPORT_LEN +
                    DTLS_EXPORT_DTLS13_EPOCH_SZ, &len);
            ExpectIntEQ(len, DTLS_EXPORT_DTLS13_EPOCH_SZ);
            ato16(session + fieldsAt + (2 * (WOLFSSL_EXPORT_LEN +
                        DTLS_EXPORT_DTLS13_EPOCH_SZ)), &len);
            ExpectIntEQ(len, keysSz);
        }
    }

    ExpectNotNull(ssl_imp = wolfSSL_new(ctx_s));
    ExpectIntGT(wolfSSL_dtls_import(ssl_imp, session, sessionSz), 0);
    if (ssl_imp != NULL) {
        Dtls13Epoch* prev = test_dtls13_export_epoch(ssl_imp, sendEpoch);

        wolfSSL_SetIOWriteCtx(ssl_imp, &test_ctx);
        wolfSSL_SetIOReadCtx(ssl_imp, &test_ctx);
        ExpectTrue(w64Equal(ssl_imp->dtls13Epoch, sendEpoch));
        ExpectTrue(w64Equal(ssl_imp->dtls13PeerEpoch, peerEpoch));

        /* the one slot has to come back usable in both directions */
        ExpectNotNull(prev);
        if (prev != NULL) {
            ExpectIntEQ(prev->side, ENCRYPT_AND_DECRYPT_SIDE);
            ExpectBufEQ(prev->client_write_key, prevKey, keySz);
        }
    }

    /* the client retransmits the KeyUpdate in the old epoch, which the imported
     * side must still read and ACK */
    if (wolfSSL_dtls13_use_quick_timeout(ssl_c))
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntGT(test_ctx.s_len, 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_imp), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    if (ssl_c != NULL)
        ExpectTrue(w64Equal(ssl_c->dtls13Epoch, peerEpoch));

    /* With the client finally moved on, both directions work again. */
    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);
    ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2, (int)sizeof(msg2)),
                TEST_SUCCESS);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* dtls13InvalidateBefore holds the peer epoch whose first record must retire
 * every epoch below it for decryption (RFC 9147 Section 4.5.3). Nothing re-arms
 * it, so an export taken while it is pending has to carry it. */
int test_dtls13_export_invalidate_before(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && !defined(WOLFSSL_TLS13_IGNORE_AEAD_LIMITS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    const char msg[] = "hello wolfssl dtls13";
    w64wrapper firstEpoch, nextEpoch;

    firstEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0);
    nextEpoch  = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    /* stand in for the failed decryption count reaching its soft limit */
    if (ssl_s != NULL)
        ssl_s->dtls13InvalidateBefore = nextEpoch;

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);
    if (ssl_imp != NULL) {
        ExpectTrue(w64Equal(ssl_imp->dtls13InvalidateBefore, nextEpoch));
    }

    /* The peer rekeys and, once our ACK reaches it, sends in the new epoch. */
    if (ssl_c != NULL)
        ssl_c->keys.updateResponseReq = 1;
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_export_pump(ssl_imp), 0);
    ExpectIntEQ(test_dtls13_export_pump(ssl_c), 0);
    ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg, (int)sizeof(msg)),
                TEST_SUCCESS);

    /* the peer moved on, so the epoch below may no longer decrypt; it stays
     * usable for sending, our own sending epoch never advanced */
    if (ssl_imp != NULL) {
        Dtls13Epoch* old = test_dtls13_export_epoch(ssl_imp, firstEpoch);

        ExpectTrue(w64IsZero(ssl_imp->dtls13InvalidateBefore));
        ExpectNotNull(old);
        if (old != NULL)
            ExpectIntEQ(old->side, ENCRYPT_SIDE_ONLY);
    }

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


#if defined(TEST_DTLS13_EXPORT) && !defined(WOLFSSL_TLS13_IGNORE_AEAD_LIMITS)
/* Send one record from 'ssl_c' corrupted so that 'ssl_s' can not decrypt it,
 * spending the failed decryption budget of the epoch. The last byte is the one
 * to flip, the bytes right after the header encrypting the record number.
 * Returns 0 when the record was dropped and the connection carried on. */
static int test_dtls13_export_fail_decrypt(struct test_memio_ctx* test_ctx,
        WOLFSSL* ssl_c, WOLFSSL* ssl_s)
{
    const char msg[] = "hello wolfssl dtls13";
    unsigned char reply[64];
    int ret;

    if (ssl_c == NULL || ssl_s == NULL)
        return -1;
    if (wolfSSL_write(ssl_c, msg, (int)sizeof(msg)) != (int)sizeof(msg))
        return -1;
    if (test_ctx->s_len <= 0)
        return -1;
    test_ctx->s_buff[test_ctx->s_len - 1] ^= 0xFF;

    ret = wolfSSL_read(ssl_s, reply, (int)sizeof(reply));
    if (ret > 0)
        return -1;
    if (wolfSSL_get_error(ssl_s, ret) != WOLFSSL_ERROR_WANT_READ)
        return -1;
    return 0;
}

/* Require the epoch 'ssl' decrypts in to have counted 'expected' failures. */
static int test_dtls13_export_check_drops(WOLFSSL* ssl, w64wrapper expected)
{
    Dtls13Epoch* e;

    if (ssl == NULL)
        return -1;
    e = test_dtls13_export_epoch(ssl, ssl->dtls13PeerEpoch);
    if (e == NULL)
        return -1;
    if (!w64Equal(e->dropCount, expected))
        return -1;
    return 0;
}
#endif

/* The count of records that failed to decrypt bounds how much longer the epoch
 * may be used (RFC 9147 Section 4.5.3) and nothing re-derives it, so the export
 * has to carry it. */
int test_dtls13_export_drop_count(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && !defined(WOLFSSL_TLS13_IGNORE_AEAD_LIMITS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_imp = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char* session = NULL;
    unsigned int sessionSz = 0;
    int i;
    /* how much of the budget to spend before the export */
    int drops = 3;
    w64wrapper expDrops;

    ExpectIntEQ(test_dtls13_export_connect(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
                    &ssl_s), TEST_SUCCESS);

    /* Spend part of the epoch budget the way a real connection does. */
    for (i = 0; i < drops; i++)
        ExpectIntEQ(test_dtls13_export_fail_decrypt(&test_ctx, ssl_c, ssl_s),
                    0);
    expDrops = w64From32(0, (word32)drops);
    ExpectIntEQ(test_dtls13_export_check_drops(ssl_s, expDrops), 0);

    ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                TEST_SUCCESS);
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                session, sessionSz), TEST_SUCCESS);

    /* the next failure counts on top rather than starting the budget over */
    ExpectIntEQ(test_dtls13_export_check_drops(ssl_imp, expDrops), 0);
    ExpectIntEQ(test_dtls13_export_fail_decrypt(&test_ctx, ssl_c, ssl_imp), 0);
    w64Increment(&expDrops);
    ExpectIntEQ(test_dtls13_export_check_drops(ssl_imp, expDrops), 0);

    XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_imp);
    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}


/* A session exported without a CID has to import as one without, whatever the
 * object it is imported into was carrying. */
int test_dtls_export_no_cid_clears_target(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_EXPORT) && defined(WOLFSSL_DTLS_CID) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13))
    struct test_params {
        method_provider client_meth;
        method_provider server_meth;
        const char* dtls_version;
    } params[] = {
#ifndef WOLFSSL_NO_TLS12
        {wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method, "1.2"},
#endif
#ifdef WOLFSSL_DTLS13
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, "1.3"},
#endif
    };
    size_t i;

    for (i = 0; i < sizeof(params) / sizeof(*params); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        WOLFSSL *ssl_imp = NULL;
        struct test_memio_ctx test_ctx;
        unsigned char* session = NULL;
        unsigned int sessionSz = 0;
        unsigned char stale_cid[] = { 0xC1, 0xC2, 0xC3, 0xC4 };
        const char msg[] = "hello wolfssl dtls";

        printf("\n\tTesting DTLS %s connection\n", params[i].dtls_version);

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        params[i].client_meth, params[i].server_meth), 0);
        wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_get_peer);
        wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_set_peer);

        /* no CID is negotiated on this connection */
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl_s), 0);

        ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                    TEST_SUCCESS);
        wolfSSL_free(ssl_s);
        ssl_s = NULL;

        /* the object the blob lands in already has one armed */
        ExpectNotNull(ssl_imp = wolfSSL_new(ctx_s));
        ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_imp), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_imp, stale_cid,
                        sizeof(stale_cid)), WOLFSSL_SUCCESS);
        ExpectIntGT(wolfSSL_dtls_import(ssl_imp, session, sessionSz), 0);
        if (ssl_imp != NULL) {
            wolfSSL_SetIOWriteCtx(ssl_imp, &test_ctx);
            wolfSSL_SetIOReadCtx(ssl_imp, &test_ctx);

            /* the blob said there is no CID, so the object must not keep one */
            ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl_imp), 0);

            ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg,
                        (int)sizeof(msg)), TEST_SUCCESS);
        }

        XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        wolfSSL_free(ssl_imp);
        test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);

        if (!EXPECT_SUCCESS())
            break;
    }
#endif
    return EXPECT_RESULT();
}

/* A handshake flight waiting for the peer's ACK is not in the blob, neither
 * are the keys of the epoch it was sent in. A NewSessionTicket waiting for its
 * ACK is the one message that may be left behind. */
int test_dtls13_export_unacked_flight(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_EXPORT
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char session[MAX_EXPORT_BUFFER];
    unsigned int sessionSz;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    wolfSSL_CTX_SetIOGetPeer(ctx_c, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_c, test_dtls_export_set_peer);
    wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_set_peer);

    /* step the handshake until the client has sent its Finished and waits for
     * the ACK; the server has not seen the Finished yet */
    for (i = 0; i < 10 && ssl_c != NULL &&
            ssl_c->options.connectState != WAIT_FINISHED_ACK; i++) {
        if (wolfSSL_connect(ssl_c) != WOLFSSL_SUCCESS)
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        if (ssl_c->options.connectState == WAIT_FINISHED_ACK)
            break;
        if (wolfSSL_accept(ssl_s) != WOLFSSL_SUCCESS)
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    }
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->options.connectState, WAIT_FINISHED_ACK);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->options.handShakeDone, 0);

    /* the client's Finished and the server's flight are both unacknowledged */
    sessionSz = (unsigned int)sizeof(session);
    ExpectIntEQ(wolfSSL_dtls_export(ssl_c, session, &sessionSz),
                WC_NO_ERR_TRACE(BAD_STATE_E));
    sessionSz = (unsigned int)sizeof(session);
    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, session, &sessionSz),
                WC_NO_ERR_TRACE(BAD_STATE_E));

    /* the server takes the Finished, ACKs it and sends its ticket */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
#ifdef HAVE_SESSION_TICKET
    if (ssl_s != NULL) {
        ExpectNotNull(ssl_s->dtls13Rtx.rtxRecords);
        if (ssl_s->dtls13Rtx.rtxRecords != NULL)
            ExpectIntEQ(ssl_s->dtls13Rtx.rtxRecords->handshakeType,
                        session_ticket);
    }
#endif
    /* an unacknowledged ticket does not hold the export back */
    sessionSz = (unsigned int)sizeof(session);
    ExpectIntGT(wolfSSL_dtls_export(ssl_s, session, &sessionSz), 0);
    /* the client has not taken the ACK yet */
    sessionSz = (unsigned int)sizeof(session);
    ExpectIntEQ(wolfSSL_dtls_export(ssl_c, session, &sessionSz),
                WC_NO_ERR_TRACE(BAD_STATE_E));

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    if (ssl_c != NULL)
        ExpectNull(ssl_c->dtls13Rtx.rtxRecords);
    sessionSz = (unsigned int)sizeof(session);
    ExpectIntGT(wolfSSL_dtls_export(ssl_c, session, &sessionSz), 0);

    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* A post-handshake CertificateRequest is answered against the transcript the
 * server keeps for it, which is not in the blob: no export until the answer
 * is in, whether the request itself is still unacknowledged or not. */
int test_dtls13_export_post_handshake_auth(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_EXPORT) && defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char session[MAX_EXPORT_BUFFER];
    unsigned char buf[16];
    unsigned int sessionSz;
    int heldBack = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_get_peer);
    wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_set_peer);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
                    WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_allow_post_handshake_auth(ssl_c), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    sessionSz = (unsigned int)sizeof(session);
    ExpectIntGT(wolfSSL_dtls_export(ssl_s, session, &sessionSz), 0);

    /* the request is out and unacknowledged */
    ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
    sessionSz = (unsigned int)sizeof(session);
    ExpectIntEQ(wolfSSL_dtls_export(ssl_s, session, &sessionSz),
                WC_NO_ERR_TRACE(BAD_STATE_E));

    /* the client answers with its Certificate flight */
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_ctx.s_msg_count, 1);

    /* deliver the client's datagrams one at a time: once the request is
     * acknowledged but the answer is still on its way nothing is
     * unacknowledged, yet the export must still wait */
    for (i = test_ctx.s_msg_pos; i < test_ctx.s_msg_count && ssl_s != NULL &&
            !heldBack; i++) {
        int msgCount = test_ctx.s_msg_count;

        test_ctx.s_msg_count = i + 1;
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        test_ctx.s_msg_count = msgCount;

        if (ssl_s->dtls13Rtx.rtxRecords == NULL &&
                !ssl_s->msgsReceived.got_finished) {
            heldBack = 1;
            sessionSz = (unsigned int)sizeof(session);
            ExpectIntEQ(wolfSSL_dtls_export(ssl_s, session, &sessionSz),
                        WC_NO_ERR_TRACE(BAD_STATE_E));
        }
    }
    ExpectIntEQ(heldBack, 1);

    /* the rest of the answer */
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    if (ssl_s != NULL)
        ExpectIntEQ(ssl_s->msgsReceived.got_finished, 1);
    sessionSz = (unsigned int)sizeof(session);
    ExpectIntGT(wolfSSL_dtls_export(ssl_s, session, &sessionSz), 0);

    test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_dtls_export() reports the buffer it needs through LENGTH_ONLY_E, so
 * every section it writes has to stay inside it, whatever the peer address and
 * Connection ID lengths are. */
int test_dtls_export_tight_buffer(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_EXPORT) && !defined(WOLFSSL_SESSION_EXPORT_NOPEER) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13))
    struct test_params {
        method_provider client_meth;
        method_provider server_meth;
        const char* dtls_version;
    } params[] = {
#ifndef WOLFSSL_NO_TLS12
        {wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method, "1.2"},
#endif
#ifdef WOLFSSL_DTLS13
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, "1.3"},
#endif
    };
    size_t i;

    for (i = 0; i < sizeof(params) / sizeof(*params); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        unsigned char* session = NULL;
        unsigned char probe[1];
        unsigned int sessionSz = 0;
        unsigned int allocSz = 0;
        unsigned int j;
        /* written past the size the library asked for, so it must stay set */
        const unsigned int guardSz = 64;
#ifdef WOLFSSL_DTLS_CID
        unsigned char server_cid[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2 };
#endif

        printf("\n\tTesting DTLS %s connection\n", params[i].dtls_version);

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        params[i].client_meth, params[i].server_meth), 0);
        wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_get_peer_long);
        wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_set_peer_long);
#ifdef WOLFSSL_DTLS_CID
        ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, server_cid, sizeof(server_cid)),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, client_cid, sizeof(client_cid)),
                    WOLFSSL_SUCCESS);
#endif
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        /* too small a buffer: the library answers with the size it wants */
        sessionSz = (unsigned int)sizeof(probe);
        ExpectIntEQ(wolfSSL_dtls_export(ssl_s, probe, &sessionSz),
                    WC_NO_ERR_TRACE(LENGTH_ONLY_E));
        ExpectIntGT(sessionSz, sizeof(probe));

        allocSz = sessionSz;
        ExpectNotNull(session = (unsigned char*)XMALLOC(allocSz + guardSz, NULL,
                        DYNAMIC_TYPE_TMP_BUFFER));
        if (session != NULL) {
            XMEMSET(session + allocSz, 0xA5, guardSz);
            ExpectIntGT(wolfSSL_dtls_export(ssl_s, session, &sessionSz), 0);
            ExpectIntLE(sessionSz, allocSz);
            for (j = 0; j < guardSz; j++)
                ExpectIntEQ(session[allocSz + j], 0xA5);
        }

        XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);

        if (!EXPECT_SUCCESS())
            break;
    }
#endif
    return EXPECT_RESULT();
}

/* A peer that negotiated a CID keeps tagging its records with it, so the
 * imported connection has to know the CID it receives (rx) and the one it sends
 * (tx), and still be flagged as using CID. DTLS 1.2 and 1.3 both covered. */
int test_dtls_export_cid_restored(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_EXPORT) && defined(WOLFSSL_DTLS_CID) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13))
    struct test_params {
        method_provider client_meth;
        method_provider server_meth;
        const char* dtls_version;
    } params[] = {
#ifndef WOLFSSL_NO_TLS12
        {wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method, "1.2"},
#endif
#ifdef WOLFSSL_DTLS13
        {wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, "1.3"},
#endif
    };
    size_t i;

    for (i = 0; i < sizeof(params) / sizeof(*params); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        WOLFSSL *ssl_imp = NULL;
        struct test_memio_ctx test_ctx;
        unsigned char* session = NULL;
        unsigned int sessionSz = 0;
        unsigned char server_cid[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2 };
        const char msg[] = "hello wolfssl dtls";
        const char msg2[] = "hello client dtls";
        unsigned char cidBuf[DTLS_CID_MAX_SIZE];
        unsigned int cidSz = 0;

        printf("\n\tTesting DTLS %s connection\n", params[i].dtls_version);

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                        params[i].client_meth, params[i].server_meth), 0);
        wolfSSL_CTX_SetIOGetPeer(ctx_s, test_dtls_export_get_peer);
        wolfSSL_CTX_SetIOSetPeer(ctx_s, test_dtls_export_set_peer);

        ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, server_cid, sizeof(server_cid)),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, client_cid, sizeof(client_cid)),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        /* server receives on client_cid and sends on server_cid */
        ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl_s), 1);
        ExpectIntEQ(wolfSSL_dtls_cid_get_rx_size(ssl_s, &cidSz),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(cidSz, (unsigned int)sizeof(client_cid));
        ExpectIntEQ(wolfSSL_dtls_cid_get_tx_size(ssl_s, &cidSz),
                    WOLFSSL_SUCCESS);
        ExpectIntEQ(cidSz, (unsigned int)sizeof(server_cid));

        ExpectIntEQ(test_dtls_export_alloc(ssl_s, &session, &sessionSz),
                    TEST_SUCCESS);
        wolfSSL_free(ssl_s);
        ssl_s = NULL;

        ExpectIntEQ(test_dtls_export_import(ctx_s, &test_ctx, &ssl_imp,
                    session, sessionSz), TEST_SUCCESS);
        if (ssl_imp != NULL) {

            /* the CID state came back intact */
            ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl_imp), 1);
            XMEMSET(cidBuf, 0, sizeof(cidBuf));
            ExpectIntEQ(wolfSSL_dtls_cid_get_rx_size(ssl_imp, &cidSz),
                        WOLFSSL_SUCCESS);
            ExpectIntEQ(cidSz, (unsigned int)sizeof(client_cid));
            ExpectIntEQ(wolfSSL_dtls_cid_get_rx(ssl_imp, cidBuf, cidSz),
                        WOLFSSL_SUCCESS);
            ExpectBufEQ(cidBuf, client_cid, sizeof(client_cid));

            XMEMSET(cidBuf, 0, sizeof(cidBuf));
            ExpectIntEQ(wolfSSL_dtls_cid_get_tx_size(ssl_imp, &cidSz),
                        WOLFSSL_SUCCESS);
            ExpectIntEQ(cidSz, (unsigned int)sizeof(server_cid));
            ExpectIntEQ(wolfSSL_dtls_cid_get_tx(ssl_imp, cidBuf, cidSz),
                        WOLFSSL_SUCCESS);
            ExpectBufEQ(cidBuf, server_cid, sizeof(server_cid));
        }

        /* and the connection keeps working with CID-tagged records both ways */
        ExpectIntEQ(test_dtls_export_xfer(ssl_c, ssl_imp, msg,
                    (int)sizeof(msg)), TEST_SUCCESS);
        ExpectIntEQ(test_dtls_export_xfer(ssl_imp, ssl_c, msg2,
                    (int)sizeof(msg2)), TEST_SUCCESS);

#if DTLS_CID_MAX_SIZE < 255
        /* The tx id is the peer's choice and DTLS_CID_MAX_SIZE does not bound
         * it, so rebuild the section with a tx id larger than
         * wolfSSL_dtls_cid_set() accepts. */
        if (session != NULL) {
            unsigned int cidSectionSz = OPAQUE8_LEN +
                (2 * (OPAQUE8_LEN + (unsigned int)sizeof(client_cid)));
            unsigned int headSz = sessionSz - cidSectionSz - WOLFSSL_EXPORT_LEN;
            unsigned char longCid[DTLS_CID_MAX_SIZE + 1];
            unsigned int newSectionSz = OPAQUE8_LEN +
                (OPAQUE8_LEN + (unsigned int)sizeof(client_cid)) +
                (OPAQUE8_LEN + (unsigned int)sizeof(longCid));
            unsigned int longSz = headSz + WOLFSSL_EXPORT_LEN + newSectionSz;
            unsigned char* longBlob = NULL;
            unsigned char* reexp = NULL;
            unsigned int reexpSz = 0;
            WOLFSSL* ssl_long = NULL;
            WOLFSSL* ssl_long2 = NULL;
            unsigned int j;

            for (j = 0; j < (unsigned int)sizeof(longCid); j++)
                longCid[j] = (unsigned char)(0xA0 + j);

            ExpectNotNull(longBlob = (unsigned char*)XMALLOC(longSz, NULL,
                            DYNAMIC_TYPE_TMP_BUFFER));
            if (longBlob != NULL) {
                unsigned int idx = headSz;

                XMEMCPY(longBlob, session, headSz);
                c16toa((word16)newSectionSz, longBlob + idx);
                idx += WOLFSSL_EXPORT_LEN;
                longBlob[idx++] = 1; /* negotiated */
                longBlob[idx++] = (unsigned char)sizeof(client_cid);
                XMEMCPY(longBlob + idx, client_cid, sizeof(client_cid));
                idx += (unsigned int)sizeof(client_cid);
                longBlob[idx++] = (unsigned char)sizeof(longCid);
                XMEMCPY(longBlob + idx, longCid, sizeof(longCid));
                c16toa((word16)(longSz - WOLFSSL_EXPORT_LEN),
                       longBlob + WOLFSSL_EXPORT_LEN);

                ExpectNotNull(ssl_long = wolfSSL_new(ctx_s));
                ExpectIntGT(wolfSSL_dtls_import(ssl_long, longBlob, longSz), 0);
                ExpectIntEQ(wolfSSL_dtls_cid_get_tx_size(ssl_long, &cidSz),
                            WOLFSSL_SUCCESS);
                ExpectIntEQ(cidSz, (unsigned int)sizeof(longCid));

                /* the worst case buffer has to hold it */
                ExpectIntEQ(test_dtls_export_alloc(ssl_long, &reexp, &reexpSz),
                            TEST_SUCCESS);
                ExpectNotNull(ssl_long2 = wolfSSL_new(ctx_s));
                ExpectIntGT(wolfSSL_dtls_import(ssl_long2, reexp, reexpSz), 0);
                ExpectIntEQ(wolfSSL_dtls_cid_get_tx_size(ssl_long2, &cidSz),
                            WOLFSSL_SUCCESS);
                ExpectIntEQ(cidSz, (unsigned int)sizeof(longCid));

                wolfSSL_free(ssl_long);
                wolfSSL_free(ssl_long2);
                XFREE(reexp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            }
            XFREE(longBlob, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
#endif /* DTLS_CID_MAX_SIZE < 255 */

        /* the rx id is the one we hand the peer and has to fit our buffers */
        if (session != NULL) {
            unsigned int cidSectionSz = OPAQUE8_LEN +
                (2 * (OPAQUE8_LEN + (unsigned int)sizeof(client_cid)));
            WOLFSSL* ssl_bad = NULL;
            word16 cidLen = 0;

            ExpectIntGT(sessionSz, cidSectionSz + WOLFSSL_EXPORT_LEN);
            ato16(session + sessionSz - cidSectionSz - WOLFSSL_EXPORT_LEN,
                  &cidLen);
            ExpectIntEQ(cidLen, cidSectionSz);
            session[sessionSz - cidSectionSz + OPAQUE8_LEN] =
                DTLS_CID_MAX_SIZE + 1;
            ExpectNotNull(ssl_bad = wolfSSL_new(ctx_s));
            ExpectIntEQ(wolfSSL_dtls_import(ssl_bad, session, sessionSz),
                        WC_NO_ERR_TRACE(BUFFER_E));
            wolfSSL_free(ssl_bad);
        }

        XFREE(session, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        wolfSSL_free(ssl_imp);
        test_dtls_export_free(ctx_c, ctx_s, ssl_c, ssl_s);

        if (!EXPECT_SUCCESS())
            break;
    }
#endif
    return EXPECT_RESULT();
}


/* ----------------------------------------------------------------------------
 * Coverage tests for DTLS APIs in src/ssl_api_dtls.c
 * ------------------------------------------------------------------------- */

int test_wolfSSL_dtls_create_free_peer(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(XINET_PTON) && \
    !defined(WOLFSSL_NO_SOCK) && defined(HAVE_SOCKADDR)
    void* peer = NULL;

    /* Valid IPv4 address and port. */
    ExpectNotNull(peer = wolfSSL_dtls_create_peer(11111, (char*)"127.0.0.1"));
    ExpectIntEQ(wolfSSL_dtls_free_peer(peer), WOLFSSL_SUCCESS);

    /* Invalid address string returns NULL. */
    ExpectNull(peer = wolfSSL_dtls_create_peer(11111,
                                               (char*)"not-an-ip-address"));
    wolfSSL_dtls_free_peer(peer);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_dtls13_do_scheduled_work() and wolfSSL_dtls13_pending_work() exist
 * so an application whose read thread cannot transmit can send it itself.
 * Cover the contract in every build, not just the threaded one: the pump is
 * always safe to call, and the predicate must not claim work it cannot do. */
int test_wolfSSL_dtls_scheduled_work(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_LEANPSK) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    int prevLen = 0;

    /* Bad arguments. */
    ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(NULL), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_dtls13_pending_work(NULL), 0);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Idle connection: nothing to do, and pumping is still a success. */
    ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 0);

    /* ACK work and retransmission can each be scheduled on their own. */
    if (EXPECT_SUCCESS()) {
        ssl_s->dtls13Rtx.sendAcks = 1;
        ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 1);
        ssl_s->dtls13Rtx.sendAcks = 0;
        ssl_s->dtls13Rtx.retransmit = 1;
        ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 1);
        ssl_s->dtls13Rtx.retransmit = 0;
        ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 0);
    }

    /* Pumping must be idempotent, and must not invent traffic when there is
     * nothing scheduled. Compare against what is already queued rather than
     * clearing it, which would drop records the peer still needs. */
    prevLen = test_ctx.c_len;
    ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, prevLen);

    /* The connection still works in both directions after being pumped. */
    ExpectIntEQ(test_dtls_communication(ssl_s, ssl_c), TEST_SUCCESS);

    /* A blocked application write belongs to its caller. The scheduled
     * work pump must leave it queued for the retry of wolfSSL_write(). */
    {
        static const byte data[] = {0x12, 0x34};
        byte received[sizeof(data)];

        prevLen = test_ctx.c_len;
        test_memio_simulate_want_write(&test_ctx, 0, 1);
        ExpectIntEQ(wolfSSL_write(ssl_s, data, sizeof(data)),
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
        ExpectIntEQ(wolfSSL_get_error(ssl_s,
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
            WOLFSSL_ERROR_WANT_WRITE);
        if (EXPECT_SUCCESS())
            ExpectIntGT(ssl_s->buffers.outputBuffer.length, 0);

        test_memio_simulate_want_write(&test_ctx, 0, 0);
        ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 0);
        ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_ctx.c_len, prevLen);
        ExpectIntEQ(wolfSSL_write(ssl_s, data, sizeof(data)), sizeof(data));
        ExpectIntEQ(wolfSSL_read(ssl_c, received, sizeof(received)),
            sizeof(received));
        ExpectBufEQ(received, data, sizeof(data));
    }

    /* Positive path. Schedule a key update the way Dtls13CheckAEADFailLimit()
     * does when the AEAD failure limit is reached, then require the predicate
     * to report it, the pump to perform it, and both to settle afterwards. */
    if (ssl_s != NULL) {
        ssl_s->dtls13DoKeyUpdate = 1;
    }
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 1);
    prevLen = test_ctx.c_len;
    ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl_s), WOLFSSL_SUCCESS);
    /* The update was performed, and it put a record on the wire. */
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->dtls13DoKeyUpdate, 0);
    }
    ExpectIntGT(test_ctx.c_len, prevLen);
    /* Waiting for the peer's ACK is not work we can do, so the predicate must
     * report nothing rather than making a drain loop spin. */
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->dtls13WaitKeyUpdateAck, 1);
    }
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 0);

    /* The peer asking for a KeyUpdate while one of ours is unacknowledged is
     * the state that wedges a drain loop: DTLS must not put two in flight, so
     * the pump declines, and the predicate must decline to report it too.
     * Pump and predicate have to agree, or the documented loop never ends. */
    if (ssl_s != NULL) {
        ssl_s->options.sendKeyUpdate = 1;
    }
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 0);
    prevLen = test_ctx.c_len;
    ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, prevLen);
    /* The request is kept, not silently dropped, for when it can be sent. */
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->options.sendKeyUpdate, 1);
        /* Once nothing is outstanding the pair agrees it is sendable. */
        ssl_s->dtls13WaitKeyUpdateAck = 0;
    }
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 1);
    ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl_s), WOLFSSL_SUCCESS);
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->options.sendKeyUpdate, 0);
    }
    ExpectIntGT(test_ctx.c_len, prevLen);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = NULL;
    ssl_s = NULL;
    ctx_c = NULL;
    ctx_s = NULL;

    /* A DTLS 1.2 object is out of scope: the pump must say so rather than
     * quietly succeed, and the predicate must not claim work. */
#ifndef WOLFSSL_NO_TLS12
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 0);
    /* Refusing the object must not record an error against the connection.
     * ssl->error is sticky, and wolfSSL_write() skips its write-dup drain
     * while it is set, so a rejected call has to leave it alone. */
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->error, 0);
    }
    /* And the connection must still be usable afterwards. */
    ExpectIntEQ(test_dtls_communication(ssl_s, ssl_c), TEST_SUCCESS);
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_no_key_update_after_close_notify(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_RW_THREADED) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char readBuf[32];
    char msg[] = "after close";
    int s_len_before;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, (int)sizeof(readBuf)),
        (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, (int)sizeof(readBuf)),
        (int)sizeof(msg));

    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), (int)sizeof(msg));
    if (ssl_c != NULL)
        ssl_c->dtls13DoKeyUpdate = 1;
    s_len_before = test_ctx.s_len;
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, (int)sizeof(readBuf)),
        (int)sizeof(msg));
    ExpectIntEQ(test_ctx.s_len, s_len_before);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_scheduled_work_after_shutdown(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_LEANPSK) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int c_len_before;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SHUTDOWN_NOT_DONE);
    if (ssl_s != NULL) {
        ssl_s->options.sendKeyUpdate = 1;
        ssl_s->dtls13DoKeyUpdate = 1;
    }
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 0);
    c_len_before = test_ctx.c_len;
    ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, c_len_before);
    if (ssl_s != NULL) {
        ExpectIntEQ(ssl_s->options.sendKeyUpdate, 0);
        ExpectIntEQ(ssl_s->dtls13DoKeyUpdate, 0);
        ExpectIntEQ(ssl_s->dtls13WaitKeyUpdateAck, 0);
    }
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_s), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_DTLS13) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
/* Set the client's sequence number and align the server's peer count. */
static void test_dtls13_seq_wrap_stage(WOLFSSL* ssl_c, WOLFSSL* ssl_s,
    w64wrapper seq)
{
    Dtls13Epoch* e;

    if (ssl_c == NULL || ssl_s == NULL)
        return;

    e = Dtls13GetEpoch(ssl_c, ssl_c->dtls13Epoch);
    if (e != NULL)
        e->nextSeqNumber = seq;
    e = Dtls13GetEpoch(ssl_s, ssl_s->dtls13PeerEpoch);
    if (e != NULL)
        e->nextPeerSeqNumber = seq;
}
#endif

#if defined(WOLFSSL_DTLS13) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_RW_THREADED) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    ((!defined(WOLFSSL_TLS13_IGNORE_AEAD_LIMITS) && \
      (defined(BUILD_TLS_AES_128_GCM_SHA256) || \
       defined(BUILD_TLS_AES_256_GCM_SHA384) || \
       defined(BUILD_TLS_AES_128_CCM_SHA256) || \
       defined(BUILD_TLS_AES_128_CCM_8_SHA256))) || \
     defined(BUILD_TLS_CHACHA20_POLY1305_SHA256) || \
     defined(BUILD_TLS_SHA256_SHA256) || \
     (defined(WOLFSSL_TLS13_IGNORE_AEAD_LIMITS) && \
      defined(BUILD_TLS_AES_128_GCM_SHA256)))
/* Drive the client's encrypt sequence number towards the limit for `suite` and
 * verify SendData's KeyUpdate trigger fires at exactly the right boundary.
 *
 * Three writes are exercised:
 *   1. Counter set to limit - 2. After the write the counter must read
 *      limit - 1 and no KeyUpdate must have been emitted.
 *   2. A second write follows with the counter at limit - 1. The user record
 *      bumps the counter to limit and the trailing check in SendData's loop
 *      sends the KeyUpdate at seq = limit.
 *   3. A third write before the KeyUpdate is ACKed. It must not send a second
 *      KeyUpdate and its record stays in the old epoch.
 *
 * Unlike TLS, the sending keys only rotate once the KeyUpdate is ACKed, so the
 * ACK is processed afterwards and the new epoch is checked with a round trip
 * in each direction. */
static int test_dtls13_AEAD_limit_triggers_KeyUpdate_cs(const char* suite,
        word32 limit_hi, word32 limit_lo, int expected_bulk_cipher)
{
    EXPECT_DECLS;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    const char msg[] = "post-limit-record";
    char buf[sizeof(msg)];
    int written;
    int i;
    Dtls13Epoch* e = NULL;
    w64wrapper epoch = w64From32(0, 0);
    w64wrapper peerEpoch = w64From32(0, 0);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = suite;
    test_ctx.s_ciphers = suite;

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Process what is left of the handshake in both directions. */
    for (i = 0; i < 4; i++) {
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), -1);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), -1);
    }
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_ctx.s_len, 0);
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_c), 0);

    if (EXPECT_SUCCESS() && ssl_c != NULL && ssl_s != NULL) {
        /* Sanity check: the negotiated bulk cipher matches what the caller
         * intends to exercise. If a build flag combination falls through to
         * a different suite, the limit constant would be wrong. */
        ExpectIntEQ(ssl_c->specs.bulk_cipher_algorithm, expected_bulk_cipher);

        epoch = ssl_c->dtls13Epoch;
        peerEpoch = ssl_s->dtls13PeerEpoch;

        /* Stage the counters two below the limit so the first write stays
         * comfortably below the trigger threshold. */
        test_dtls13_seq_wrap_stage(ssl_c, ssl_s,
            w64From32(limit_hi, limit_lo - 2));
    }

    /* First write: below the limit, no KeyUpdate expected. */
    written = wolfSSL_write(ssl_c, msg, (int)sizeof(msg));
    ExpectIntEQ(written, (int)sizeof(msg));

    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        ExpectTrue(w64Equal(ssl_c->dtls13EncryptEpoch->nextSeqNumber,
            w64From32(limit_hi, limit_lo - 1)));
        ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 0);
    }

    /* Server consumes the below-limit record with its existing keys. */
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectIntEQ(XMEMCMP(buf, msg, sizeof(msg)), 0);

    /* Second write: the client's counter is now at limit-1. Sending this
     * record will push it to limit, at which point the trailing check
     * inside SendData's loop fires the KeyUpdate. */
    written = wolfSSL_write(ssl_c, msg, (int)sizeof(msg));
    ExpectIntEQ(written, (int)sizeof(msg));

    /* The KeyUpdate took seq = limit, in the old epoch. */
    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        ExpectTrue(w64Equal(ssl_c->dtls13EncryptEpoch->nextSeqNumber,
            w64From32(limit_hi, limit_lo + 1)));
        ExpectTrue(w64Equal(ssl_c->dtls13Epoch, epoch));
        ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 1);
    }

    /* Third write: nothing is ACKed yet, so there is no second KeyUpdate and
     * the record still uses the old epoch. */
    written = wolfSSL_write(ssl_c, msg, (int)sizeof(msg));
    ExpectIntEQ(written, (int)sizeof(msg));

    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        ExpectTrue(w64Equal(ssl_c->dtls13EncryptEpoch->nextSeqNumber,
            w64From32(limit_hi, limit_lo + 2)));
        ExpectTrue(w64Equal(ssl_c->dtls13Epoch, epoch));
        ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 1);
    }

    /* The server reads the user record (seq = limit - 1) before it sees the
     * KeyUpdate record. */
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectIntEQ(XMEMCMP(buf, msg, sizeof(msg)), 0);
    if (EXPECT_SUCCESS() && ssl_s != NULL) {
        ExpectNotNull(e = Dtls13GetEpoch(ssl_s, ssl_s->dtls13PeerEpoch));
        ExpectTrue(w64Equal(e->nextPeerSeqNumber,
            w64From32(limit_hi, limit_lo)));
    }

    /* The KeyUpdate is next on the wire, at seq = limit, followed by the third
     * record under the old epoch. */
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectIntEQ(XMEMCMP(buf, msg, sizeof(msg)), 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    if (EXPECT_SUCCESS() && ssl_s != NULL) {
        w64Increment(&peerEpoch);
        ExpectTrue(w64Equal(ssl_s->dtls13PeerEpoch, peerEpoch));
        ExpectNotNull(e = Dtls13GetEpoch(ssl_s, ssl_s->dtls13PeerEpoch));
        ExpectTrue(w64IsZero(e->nextPeerSeqNumber));
    }

    /* The ACK moves the client to a new epoch with a new sequence space. */
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        w64Increment(&epoch);
        ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 0);
        ExpectTrue(w64Equal(ssl_c->dtls13Epoch, epoch));
        ExpectTrue(w64LT(ssl_c->dtls13EncryptEpoch->nextSeqNumber,
            w64From32(limit_hi, limit_lo)));
    }

    /* The new keys work in both directions. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectIntEQ(XMEMCMP(buf, msg, sizeof(msg)), 0);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), (int)sizeof(msg));
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), (int)sizeof(msg));
    ExpectIntEQ(XMEMCMP(buf, msg, sizeof(msg)), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif

int test_dtls13_AEAD_limit_KU_aes128_gcm_sha256(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_TLS13_IGNORE_AEAD_LIMITS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_RW_THREADED) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
    ExpectIntEQ(test_dtls13_AEAD_limit_triggers_KeyUpdate_cs(
            "TLS13-AES128-GCM-SHA256", w64GetHigh32(AEAD_AES_LIMIT),
            w64GetLow32(AEAD_AES_LIMIT), wolfssl_aes_gcm),
            TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_AEAD_limit_KU_aes256_gcm_sha384(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_TLS13_IGNORE_AEAD_LIMITS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_RW_THREADED) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(BUILD_TLS_AES_256_GCM_SHA384)
    ExpectIntEQ(test_dtls13_AEAD_limit_triggers_KeyUpdate_cs(
            "TLS13-AES256-GCM-SHA384", w64GetHigh32(AEAD_AES_LIMIT),
            w64GetLow32(AEAD_AES_LIMIT), wolfssl_aes_gcm),
            TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_AEAD_limit_KU_aes128_ccm_sha256(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_TLS13_IGNORE_AEAD_LIMITS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_RW_THREADED) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(BUILD_TLS_AES_128_CCM_SHA256)
    ExpectIntEQ(test_dtls13_AEAD_limit_triggers_KeyUpdate_cs(
            "TLS13-AES128-CCM-SHA256", w64GetHigh32(DTLS_AEAD_AES_CCM_LIMIT),
            w64GetLow32(DTLS_AEAD_AES_CCM_LIMIT), wolfssl_aes_ccm),
            TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_AEAD_limit_KU_aes128_ccm_8_sha256(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_TLS13_IGNORE_AEAD_LIMITS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_RW_THREADED) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(BUILD_TLS_AES_128_CCM_8_SHA256)
    ExpectIntEQ(test_dtls13_AEAD_limit_triggers_KeyUpdate_cs(
            "TLS13-AES128-CCM-8-SHA256", w64GetHigh32(DTLS_AEAD_AES_CCM_LIMIT),
            w64GetLow32(DTLS_AEAD_AES_CCM_LIMIT), wolfssl_aes_ccm),
            TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* When the AEAD limit exceeds 2^64 - 1 or is unbounded it would wrap first, so
 * check that rekey happens before then */
int test_dtls13_seq_wrap_KU_chacha20_poly1305_sha256(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_RW_THREADED) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(BUILD_TLS_CHACHA20_POLY1305_SHA256)
    ExpectIntEQ(test_dtls13_AEAD_limit_triggers_KeyUpdate_cs(
            "TLS13-CHACHA20-POLY1305-SHA256",
            w64GetHigh32(TLS13_SEQ_REKEY_LIMIT),
            w64GetLow32(TLS13_SEQ_REKEY_LIMIT), wolfssl_chacha),
            TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_seq_wrap_KU_aes128_gcm_sha256(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_TLS13_IGNORE_AEAD_LIMITS) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_RW_THREADED) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
    ExpectIntEQ(test_dtls13_AEAD_limit_triggers_KeyUpdate_cs(
            "TLS13-AES128-GCM-SHA256", w64GetHigh32(TLS13_SEQ_REKEY_LIMIT),
            w64GetLow32(TLS13_SEQ_REKEY_LIMIT), wolfssl_aes_gcm),
            TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_seq_wrap_KU_sha256_sha256(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_RW_THREADED) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(BUILD_TLS_SHA256_SHA256)
    ExpectIntEQ(test_dtls13_AEAD_limit_triggers_KeyUpdate_cs(
            "TLS13-SHA256-SHA256", w64GetHigh32(TLS13_SEQ_REKEY_LIMIT),
            w64GetLow32(TLS13_SEQ_REKEY_LIMIT), wolfssl_cipher_null),
            TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* The last sequence number is never used. */
int test_dtls13_seq_wrap_hard_stop(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    const char msg[] = "wrap-record";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    test_dtls13_seq_wrap_stage(ssl_c, ssl_s, TLS13_SEQ_REKEY_LIMIT);
    test_memio_clear_buffer(&test_ctx, 0);

    /* The write sends the KeyUpdate and then its record. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(test_ctx.s_msg_count, 2);
    if (EXPECT_SUCCESS() && ssl_c != NULL)
        ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 1);

    test_dtls13_seq_wrap_stage(ssl_c, ssl_s, TLS13_SEQ_MAX);
    test_memio_clear_buffer(&test_ctx, 0);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(SEQUENCE_NUMBER_E));
    ExpectIntEQ(test_ctx.s_len, 0);
    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        ExpectTrue(w64Equal(ssl_c->dtls13EncryptEpoch->nextSeqNumber,
            TLS13_SEQ_MAX));
    }

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The handshake's message_seq counter must not wrap. */
int test_dtls13_message_seq_hard_stop(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    const char msg[] = "message-seq-record";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 1, NULL), -1);

    if (EXPECT_SUCCESS() && ssl_c != NULL)
        ssl_c->keys.dtls_handshake_number = WOLFSSL_MAX_16BIT;
    test_memio_clear_buffer(&test_ctx, 0);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 9, NULL), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1),
        WC_NO_ERR_TRACE(DTLS_MSG_SEQUENCE_E));
    ExpectIntEQ(test_ctx.s_len, 0);
    if (EXPECT_SUCCESS() && ssl_c != NULL)
        ExpectIntEQ(ssl_c->keys.dtls_handshake_number, WOLFSSL_MAX_16BIT);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;

    /* After the handshake, the KeyUpdate a write owes at the sequence limit
     * can't be sent either. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    if (EXPECT_SUCCESS() && ssl_c != NULL)
        ssl_c->keys.dtls_handshake_number = WOLFSSL_MAX_16BIT;
    test_dtls13_seq_wrap_stage(ssl_c, ssl_s, TLS13_SEQ_REKEY_LIMIT);
    test_memio_clear_buffer(&test_ctx, 0);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(DTLS_MSG_SEQUENCE_E));
    ExpectIntEQ(test_ctx.s_len, 0);
    if (EXPECT_SUCCESS() && ssl_c != NULL) {
        ExpectIntEQ(ssl_c->keys.dtls_handshake_number, WOLFSSL_MAX_16BIT);
        ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 0);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_get0_peer(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    const void* peer = NULL;
    unsigned int peerSz = 0;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfSSL_dtls_set_peer(ssl, (void*)"1234", 5), WOLFSSL_SUCCESS);
#ifndef WOLFSSL_RW_THREADED
    /* NULL arguments fail. */
    ExpectIntEQ(wolfSSL_dtls_get0_peer(NULL, &peer, &peerSz), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_dtls_get0_peer(ssl, NULL, &peerSz), WOLFSSL_FAILURE);
    /* Returns a pointer to the stored peer address and its size. */
    ExpectIntEQ(wolfSSL_dtls_get0_peer(ssl, &peer, &peerSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(peerSz, 5);
    ExpectNotNull(peer);
#else
    ExpectIntEQ(wolfSSL_dtls_get0_peer(ssl, &peer, &peerSz),
        WOLFSSL_NOT_IMPLEMENTED);
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_set_timeout_init(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_LEANPSK) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(ssl, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls_set_timeout_max(ssl, 5), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(ssl, 3), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_get_current_timeout(ssl), 3);
    /* Initial timeout greater than maximum fails. */
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(ssl, 10),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_retransmit(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);

    /* NULL fails. */
    ExpectIntEQ(wolfSSL_dtls_retransmit(NULL), WOLFSSL_FATAL_ERROR);
    /* Send the ClientHello flight, then retransmit it (DTLS 1.2 path). */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_dtls_retransmit(ssl_c), WOLFSSL_SUCCESS);

    /* Resending fails when the transport reports want-write, exercising the
     * error path (sets ssl->error and returns WOLFSSL_FATAL_ERROR). */
    test_memio_simulate_want_write(&test_ctx, 1, 1);
    ExpectIntEQ(wolfSSL_dtls_retransmit(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);
    test_memio_simulate_want_write(&test_ctx, 1, 0);

    /* After the handshake completes, retransmit is a no-op success. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_dtls_retransmit(ssl_c), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_TLS13)
    {
        /* DTLS 1.3 exercises the wolfssl_local_Dtls13DoScheduledWork() branch. */
        WOLFSSL_CTX *ctx_c13 = NULL, *ctx_s13 = NULL;
        WOLFSSL *ssl_c13 = NULL, *ssl_s13 = NULL;
        struct test_memio_ctx test_ctx13;

        XMEMSET(&test_ctx13, 0, sizeof(test_ctx13));
        ExpectIntEQ(test_memio_setup(&test_ctx13, &ctx_c13, &ctx_s13, &ssl_c13,
            &ssl_s13, wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
            0);
        ExpectIntEQ(wolfSSL_negotiate(ssl_c13), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c13, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_dtls_retransmit(ssl_c13), WOLFSSL_SUCCESS);

        wolfSSL_free(ssl_s13);
        wolfSSL_free(ssl_c13);
        wolfSSL_CTX_free(ctx_s13);
        wolfSSL_CTX_free(ctx_c13);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_DTLSv1_compat_timeouts(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_TIMEVAL tv;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    XMEMSET(&tv, 0, sizeof(tv));
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(ssl, &tv), 0);
    /* NULL arguments are tolerated. */
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(NULL, NULL), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(ssl, NULL), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(ssl), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(NULL), WOLFSSL_FATAL_ERROR);
#ifndef NO_WOLFSSL_STUB
    wolfSSL_DTLSv1_set_initial_timeout_duration(ssl, 1000);
#endif

    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    /* A TLS object has no DTLS timer. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(ssl, &tv), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(ssl), 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS) && !defined(NO_ASN_TIME)
struct test_DTLSv1_timer_pair {
    struct test_memio_ctx io;
    WOLFSSL_CTX* ctx_c;
    WOLFSSL_CTX* ctx_s;
    WOLFSSL* ssl_c;
    WOLFSSL* ssl_s;
};

static int test_DTLSv1_timer_setup(struct test_DTLSv1_timer_pair* p,
    method_provider method_c, method_provider method_s)
{
    XMEMSET(p, 0, sizeof(*p));
    return test_memio_setup(&p->io, &p->ctx_c, &p->ctx_s, &p->ssl_c,
        &p->ssl_s, method_c, method_s);
}

static void test_DTLSv1_timer_free(struct test_DTLSv1_timer_pair* p)
{
    wolfSSL_free(p->ssl_c);
    wolfSSL_free(p->ssl_s);
    wolfSSL_CTX_free(p->ctx_c);
    wolfSSL_CTX_free(p->ctx_s);
}

/* Let both sides consume any post-handshake messages and acks. */
static int test_DTLSv1_timer_drain(struct test_DTLSv1_timer_pair* p)
{
    EXPECT_DECLS;
    char buf[16];

    ExpectIntEQ(wolfSSL_read(p->ssl_c, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(p->ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    if (wolfSSL_version(p->ssl_c) == DTLS1_3_VERSION)
        TEST_DTLS13_PUMP(p->ssl_c);
    ExpectIntEQ(wolfSSL_read(p->ssl_s, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(p->ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    if (wolfSSL_version(p->ssl_s) == DTLS1_3_VERSION)
        TEST_DTLS13_PUMP(p->ssl_s);
    return EXPECT_RESULT();
}

/* Start the timer if a flight waits and move its expiry into the past. */
static void test_DTLSv1_timer_expire(WOLFSSL* ssl)
{
    WOLFSSL_TIMEVAL left;

    if (ssl != NULL && wolfSSL_DTLSv1_get_timeout(ssl, &left) == 1)
        ssl->dtls_timer_start -= ssl->dtls_timer_len;
}

static int test_DTLSv1_timer_left(WOLFSSL* ssl)
{
    WOLFSSL_TIMEVAL left;

    XMEMSET(&left, 0, sizeof(left));
    if (wolfSSL_DTLSv1_get_timeout(ssl, &left) != 1 || left.tv_usec != 0)
        return -1;
    return (int)left.tv_sec;
}

static int test_DTLSv1_timer(method_provider method_c,
    method_provider method_s)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;
    WOLFSSL_TIMEVAL left;

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(p.ssl_c, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(p.ssl_s, 1), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_c, &left), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 0);

    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(p.io.s_msg_count, 1);
    ExpectIntGE(test_DTLSv1_timer_left(p.ssl_c), 1);
    ExpectIntLE(test_DTLSv1_timer_left(p.ssl_c), 2);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 0);
    ExpectIntEQ(p.io.s_msg_count, 1);

    /* Stepping the clock back expires the timer. */
    if (p.ssl_c != NULL)
        p.ssl_c->dtls_timer_start += 3600;
    ExpectIntEQ(test_DTLSv1_timer_left(p.ssl_c), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 1);
    ExpectIntEQ(p.io.s_msg_count, 2);
    if (p.ssl_c != NULL)
        ExpectIntEQ(p.ssl_c->dtls_timeout, 2);
    ExpectIntGE(test_DTLSv1_timer_left(p.ssl_c), 2);
    ExpectIntLE(test_DTLSv1_timer_left(p.ssl_c), 3);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 0);
    ExpectIntEQ(p.io.s_msg_count, 2);
    ExpectIntEQ(test_memio_drop_message(&p.io, 0, 1), 0);

    /* HelloVerifyRequest and HelloRetryRequest are not retransmitted. */
    ExpectIntEQ(wolfSSL_accept(p.ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_s, &left), 0);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(p.ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_DTLSv1_timer_left(p.ssl_s), 0);

    ExpectIntEQ(test_memio_do_handshake(p.ssl_c, p.ssl_s, 10, NULL), 0);
    ExpectIntEQ(test_DTLSv1_timer_drain(&p), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_c, &left), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_s, &left), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_s), 0);

    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}

/* No timer runs with a zero timeout, which means no timeout, or once the
 * transport reported a reset. */
static int test_DTLSv1_timer_stopped(method_provider method_c,
    method_provider method_s)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;
    WOLFSSL_TIMEVAL left;

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(p.ssl_c, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_c, &left), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 0);

    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(p.ssl_c, 1), WOLFSSL_SUCCESS);
    ExpectIntGT(test_DTLSv1_timer_left(p.ssl_c), 0);
    if (p.ssl_c != NULL)
        p.ssl_c->options.connReset = 1;
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_c, &left), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 0);
    ExpectIntEQ(p.io.s_msg_count, 1);

    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}

/* At the maximum timeout the retransmission fails. */
static int test_DTLSv1_timer_max(method_provider method_c,
    method_provider method_s)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(p.ssl_c, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_set_timeout_max(p.ssl_c, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    test_DTLSv1_timer_expire(p.ssl_c);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(p.io.s_msg_count, 1);

    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}

#ifndef WOLFSSL_NO_TLS12
/* Part of the peer's flight resets the timeout but keeps the deadline. */
static int test_DTLSv1_timer_reset(int backoff)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;
    word32 start = 0;

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(p.ssl_c, 2), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_accept(p.ssl_s), -1);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    test_DTLSv1_timer_expire(p.ssl_c);
    if (backoff) {
        ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 1);
        ExpectIntEQ(p.io.s_msg_count, 2);
        ExpectIntEQ(test_memio_drop_message(&p.io, 0, 1), 0);
        ExpectIntGT(test_DTLSv1_timer_left(p.ssl_c), 0);
        if (p.ssl_c != NULL) {
            ExpectIntEQ(p.ssl_c->dtls_timeout, 4);
            ExpectIntEQ(p.ssl_c->dtls_timer_len, 5);
            start = p.ssl_c->dtls_timer_start;
        }
    }
    else {
        ExpectIntEQ(test_DTLSv1_timer_left(p.ssl_c), 0);
    }

    /* Deliver only the ServerHello of the server's flight. */
    ExpectIntEQ(wolfSSL_accept(p.ssl_s), -1);
    ExpectIntGT(p.io.c_msg_count, 1);
    while (EXPECT_SUCCESS() && p.io.c_msg_count > 1)
        ExpectIntEQ(test_memio_drop_message(&p.io, 1, 1), 0);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    if (p.ssl_c != NULL)
        ExpectIntEQ(p.ssl_c->dtls_timeout, 2);
    if (backoff) {
        ExpectIntGE(test_DTLSv1_timer_left(p.ssl_c), 0);
        if (p.ssl_c != NULL) {
            ExpectIntEQ(p.ssl_c->dtls_timer_start, start);
            ExpectIntEQ(p.ssl_c->dtls_timer_len, 5);
        }
    }
    else {
        ExpectIntEQ(test_DTLSv1_timer_left(p.ssl_c), 0);
        ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 1);
        ExpectIntGT(p.io.s_msg_count, 0);
    }

    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}
#endif /* !WOLFSSL_NO_TLS12 */

/* No timer runs while our own write is blocked, and a fresh one starts once
 * the flight is out. */
static int test_DTLSv1_timer_write_blocked(method_provider method_c,
    method_provider method_s)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;
    WOLFSSL_TIMEVAL left;

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(p.ssl_c, 1), WOLFSSL_SUCCESS);

    test_memio_simulate_want_write(&p.io, 1, 1);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_c, &left), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 0);
    test_memio_simulate_want_write(&p.io, 1, 0);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(p.io.s_msg_count, 1);
    ExpectIntGE(test_DTLSv1_timer_left(p.ssl_c), 1);

    /* The same holds for a blocked retransmission. */
    test_DTLSv1_timer_expire(p.ssl_c);
    test_memio_simulate_want_write(&p.io, 1, 1);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);
    test_memio_simulate_want_write(&p.io, 1, 0);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 0);
    ExpectIntEQ(wolfSSL_dtls_get_current_timeout(p.ssl_c), 2);
    ExpectIntGE(test_DTLSv1_timer_left(p.ssl_c), 2);
    ExpectIntEQ(test_memio_do_handshake(p.ssl_c, p.ssl_s, 10, NULL), 0);

    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}

#ifndef WOLFSSL_NO_TLS12
/* No timer runs once a fatal alert closed the connection. */
static int test_DTLSv1_timer_closed(void)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;
    WOLFSSL_TIMEVAL left;
    int err = WOLFSSL_ERROR_WANT_READ;
    int i;

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method), 0);
    /* The client can't verify the server and sends a fatal alert. */
    ExpectIntEQ(wolfSSL_CTX_UnloadCAs(p.ctx_c), WOLFSSL_SUCCESS);
    wolfSSL_set_verify(p.ssl_c, WOLFSSL_VERIFY_PEER, NULL);

    for (i = 0; i < 10 && EXPECT_SUCCESS() &&
            err == WOLFSSL_ERROR_WANT_READ; i++) {
        ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
        err = wolfSSL_get_error(p.ssl_c, -1);
        if (err == WOLFSSL_ERROR_WANT_READ)
            ExpectIntEQ(wolfSSL_accept(p.ssl_s), -1);
    }
    ExpectIntNE(err, WOLFSSL_ERROR_WANT_READ);
    test_memio_clear_buffer(&p.io, 0);

    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_c, &left), 0);
    test_DTLSv1_timer_expire(p.ssl_c);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 0);
    ExpectIntEQ(p.io.s_msg_count, 0);

    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}
#endif /* !WOLFSSL_NO_TLS12 */

/* The second ClientHello of the cookie exchange gets a fresh timer. */
static int test_DTLSv1_timer_new_flight(method_provider method_c,
    method_provider method_s)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    test_DTLSv1_timer_expire(p.ssl_c);
    ExpectIntEQ(test_DTLSv1_timer_left(p.ssl_c), 0);

    ExpectIntEQ(wolfSSL_accept(p.ssl_s), -1);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_DTLSv1_timer_left(p.ssl_c), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 0);
    ExpectIntEQ(test_memio_do_handshake(p.ssl_c, p.ssl_s, 10, NULL), 0);

    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}

#ifdef OPENSSL_EXTRA
/* A cleared object doesn't keep the old connection's timer. */
static int test_DTLSv1_timer_clear(method_provider method_c,
    method_provider method_s)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, method_c, method_s), 0);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    test_DTLSv1_timer_expire(p.ssl_c);
    ExpectIntEQ(test_DTLSv1_timer_left(p.ssl_c), 0);

    ExpectIntEQ(wolfSSL_clear(p.ssl_c), WOLFSSL_SUCCESS);
    test_memio_clear_buffer(&p.io, 0);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_DTLSv1_timer_left(p.ssl_c), 0);

    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}
#endif

#ifdef WOLFSSL_DTLS13
#ifdef HAVE_WRITE_DUP
/* Neither object of a write duplicate pair runs a timer. */
static int test_DTLSv1_timer_write_dup(void)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;
    WOLFSSL* ssl_c2 = NULL;
    WOLFSSL_TIMEVAL left;

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(p.ssl_c, p.ssl_s, 10, NULL), 0);
    ExpectIntEQ(test_DTLSv1_timer_drain(&p), TEST_SUCCESS);
    ExpectNotNull(ssl_c2 = wolfSSL_write_dup(p.ssl_c));

    /* The write side's KeyUpdate is lost. */
    ExpectIntEQ(wolfSSL_update_keys(ssl_c2), WOLFSSL_SUCCESS);
    test_memio_clear_buffer(&p.io, 0);
    if (ssl_c2 != NULL)
        ExpectNotNull(ssl_c2->dtls13Rtx.rtxRecords);
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(ssl_c2, &left), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_c, &left), 0);

    wolfSSL_free(ssl_c2);
    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}
#endif

/* No timer runs once a close_notify was sent or received. */
static int test_DTLSv1_timer_close_notify(int sent)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;
    WOLFSSL_TIMEVAL left;
    char buf[16];

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(p.ssl_c, p.ssl_s, 10, NULL), 0);
    ExpectIntEQ(test_DTLSv1_timer_drain(&p), TEST_SUCCESS);

    /* The client's KeyUpdate is lost. */
    ExpectIntEQ(wolfSSL_update_keys(p.ssl_c), WOLFSSL_SUCCESS);
    test_memio_clear_buffer(&p.io, 0);
    ExpectIntGT(test_DTLSv1_timer_left(p.ssl_c), 0);

    if (sent) {
        ExpectIntEQ(wolfSSL_shutdown(p.ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
        test_memio_clear_buffer(&p.io, 0);
    }
    else {
        ExpectIntEQ(wolfSSL_shutdown(p.ssl_s), WOLFSSL_SHUTDOWN_NOT_DONE);
        ExpectIntEQ(wolfSSL_read(p.ssl_c, buf, sizeof(buf)), 0);
        ExpectIntEQ(wolfSSL_get_error(p.ssl_c, 0), WOLFSSL_ERROR_ZERO_RETURN);
    }
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_c, &left), 0);
    test_DTLSv1_timer_expire(p.ssl_c);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 0);

    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}

/* An expired timer retransmits even with the quick timeout flag set. */
static int test_DTLSv1_timer_quick_flag(void)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(p.ssl_c, 1), WOLFSSL_SUCCESS);
    wolfSSL_dtls13_set_send_more_acks(p.ssl_c, 0);

    /* ClientHello, HelloRetryRequest, ClientHello, server flight */
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_accept(p.ssl_s), -1);
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_accept(p.ssl_s), -1);
    /* The client's Finished flight is lost. */
    ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    test_memio_clear_buffer(&p.io, 0);
    ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(p.ssl_c), 1);

    test_DTLSv1_timer_expire(p.ssl_c);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 1);
    ExpectIntGT(p.io.s_msg_count, 0);
    ExpectIntEQ(wolfSSL_dtls_get_current_timeout(p.ssl_c), 2);
    ExpectIntGT(test_DTLSv1_timer_left(p.ssl_c), 0);
    ExpectIntEQ(test_memio_do_handshake(p.ssl_c, p.ssl_s, 10, NULL), 0);

    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}

#ifdef HAVE_SESSION_TICKET
/* A DTLS 1.3 handshake message from the peer resets a backed off timeout
 * but keeps the deadline. */
static int test_DTLSv1_timer_reset13(void)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;
    WOLFSSL_TIMEVAL left;
    char buf[16];
    word32 start = 0;

    ExpectIntEQ(test_DTLSv1_timer_setup(&p, wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(p.ssl_c, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(p.ssl_c, p.ssl_s, 10, NULL), 0);
    ExpectIntEQ(test_DTLSv1_timer_drain(&p), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_c, &left), 0);

    /* The client's KeyUpdate is lost and its timeout backs off. */
    ExpectIntEQ(wolfSSL_update_keys(p.ssl_c), WOLFSSL_SUCCESS);
    test_memio_clear_buffer(&p.io, 0);
    test_DTLSv1_timer_expire(p.ssl_c);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_c), 1);
    test_memio_clear_buffer(&p.io, 0);
    ExpectIntEQ(wolfSSL_dtls_get_current_timeout(p.ssl_c), 4);
    ExpectIntGT(test_DTLSv1_timer_left(p.ssl_c), 0);
    if (p.ssl_c != NULL) {
        ExpectIntEQ(p.ssl_c->dtls_timer_len, 5);
        start = p.ssl_c->dtls_timer_start;
    }

    ExpectIntEQ(wolfSSL_send_SessionTicket(p.ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_read(p.ssl_c, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(p.ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_dtls_get_current_timeout(p.ssl_c), 2);
    ExpectIntGE(test_DTLSv1_timer_left(p.ssl_c), 0);
    if (p.ssl_c != NULL) {
        ExpectIntEQ(p.ssl_c->dtls_timer_start, start);
        ExpectIntEQ(p.ssl_c->dtls_timer_len, 5);
    }

    test_DTLSv1_timer_free(&p);
    return EXPECT_RESULT();
}
#endif

#ifdef WOLFSSL_ASYNC_CRYPT_SW
/* No timer runs while crypto suspends the server part way through a flight. */
static int test_DTLSv1_timer_suspended(void)
{
    EXPECT_DECLS;
    struct test_DTLSv1_timer_pair p;
    WOLFSSL_TIMEVAL left;
    int devId = INVALID_DEVID;
    int suspended = 0;
    int i;

    ExpectIntEQ(wolfAsync_DevOpen(&devId), 0);
    ExpectIntEQ(test_DTLSv1_timer_setup(&p, wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_SetDevId(p.ssl_s, devId), WOLFSSL_SUCCESS);

    for (i = 0; i < 50 && EXPECT_SUCCESS() && !suspended; i++) {
        ExpectIntEQ(wolfSSL_connect(p.ssl_c), -1);
        ExpectIntEQ(wolfSSL_accept(p.ssl_s), -1);
        if (wolfSSL_get_error(p.ssl_s, -1) == WC_NO_ERR_TRACE(WC_PENDING_E)) {
            suspended = p.ssl_s->dtls13Rtx.rtxRecords != NULL;
            if (!suspended) {
                ExpectIntGE(wolfSSL_AsyncPoll(p.ssl_s,
                    WOLF_POLL_FLAG_CHECK_HW), 0);
            }
        }
    }
    ExpectIntEQ(suspended, 1);
    test_DTLSv1_timer_expire(p.ssl_s);
    ExpectIntEQ(wolfSSL_DTLSv1_get_timeout(p.ssl_s, &left), 0);
    ExpectIntEQ(wolfSSL_DTLSv1_handle_timeout(p.ssl_s), 0);
    ExpectIntEQ(test_memio_do_handshake(p.ssl_c, p.ssl_s, 50, NULL), 0);

    test_DTLSv1_timer_free(&p);
    wolfAsync_DevClose(&devId);
    return EXPECT_RESULT();
}
#endif
#endif /* WOLFSSL_DTLS13 */
#endif

int test_wolfSSL_DTLSv1_timer(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS) && !defined(NO_ASN_TIME)
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_DTLSv1_timer(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_stopped(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_max(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_reset(0), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_reset(1), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_closed(), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_write_blocked(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_new_flight(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method), TEST_SUCCESS);
#ifdef OPENSSL_EXTRA
    ExpectIntEQ(test_DTLSv1_timer_clear(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method), TEST_SUCCESS);
#endif
#endif
#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(test_DTLSv1_timer(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_stopped(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_max(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_write_blocked(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_new_flight(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), TEST_SUCCESS);
#ifdef OPENSSL_EXTRA
    ExpectIntEQ(test_DTLSv1_timer_clear(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_DTLSv1_timer_quick_flag(), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_close_notify(1), TEST_SUCCESS);
    ExpectIntEQ(test_DTLSv1_timer_close_notify(0), TEST_SUCCESS);
#ifdef HAVE_WRITE_DUP
    ExpectIntEQ(test_DTLSv1_timer_write_dup(), TEST_SUCCESS);
#endif
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(test_DTLSv1_timer_reset13(), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_ASYNC_CRYPT_SW
    ExpectIntEQ(test_DTLSv1_timer_suspended(), TEST_SUCCESS);
#endif
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls13_set_send_more_acks(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Toggle the send-more-acks option (void return). */
    wolfSSL_dtls13_set_send_more_acks(ssl, 1);
    wolfSSL_dtls13_set_send_more_acks(ssl, 0);
    /* NULL is tolerated. */
    wolfSSL_dtls13_set_send_more_acks(NULL, 1);
    /* Quick-timeout flag defaults to off. */
    ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(ssl), 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_srtp_keying_material(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_SRTP) && defined(HAVE_KEYING_MATERIAL) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const WOLFSSL_SRTP_PROTECTION_PROFILE* profile = NULL;
    unsigned char keyMaterial[64];
    size_t olen = 0;
    const char* profileStr = "SRTP_AES128_CM_SHA1_80";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);

    /* No profile selected before the handshake. */
    ExpectNull(wolfSSL_get_selected_srtp_profile(NULL));

    /* NULL arguments fail. */
    olen = sizeof(keyMaterial);
    ExpectIntEQ(wolfSSL_export_dtls_srtp_keying_material(NULL, keyMaterial,
        &olen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Exporting before SRTP is negotiated reports a missing extension. */
    ExpectIntEQ(wolfSSL_export_dtls_srtp_keying_material(ssl_c, keyMaterial,
        &olen), WC_NO_ERR_TRACE(EXT_MISSING));

    /* Request SRTP on both ends (0 == success, OpenSSL convention). */
    ExpectIntEQ(wolfSSL_set_tlsext_use_srtp(ssl_c, profileStr), 0);
    ExpectIntEQ(wolfSSL_set_tlsext_use_srtp(ssl_s, profileStr), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* A profile is now selected. */
    ExpectNotNull(profile = wolfSSL_get_selected_srtp_profile(ssl_c));

    /* Length-only query (out == NULL). */
    olen = 0;
    ExpectIntEQ(wolfSSL_export_dtls_srtp_keying_material(ssl_c, NULL, &olen),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntGT((int)olen, 0);
    ExpectIntLE((int)olen, (int)sizeof(keyMaterial));
    /* A buffer smaller than the keying material reports BUFFER_E. */
    olen = 1;
    ExpectIntEQ(wolfSSL_export_dtls_srtp_keying_material(ssl_c, keyMaterial,
        &olen), WC_NO_ERR_TRACE(BUFFER_E));
    /* Export the keying material into a large enough buffer. */
    olen = sizeof(keyMaterial);
#ifdef WOLFSSL_OPENVPN
    ExpectIntEQ(wolfSSL_export_dtls_srtp_keying_material(ssl_c, keyMaterial,
        &olen), WOLFSSL_SUCCESS);
#else
    /* Arrays aren't saved without WOLFSSL_OPENVPN. */
    ExpectIntEQ(wolfSSL_export_dtls_srtp_keying_material(ssl_c, keyMaterial,
        &olen), WOLFSSL_FAILURE);
#endif

#ifndef NO_WOLFSSL_STUB
    /* Stub returns NULL. */
    ExpectNull(wolfSSL_get_srtp_profiles(ssl_c));
#endif

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_MULTICAST) && \
    (defined(WOLFSSL_TLS13) || defined(WOLFSSL_SNIFFER)) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
static int test_dtls_mcast_highwater_cb(unsigned short peerId,
    unsigned int maxSeq, unsigned int curSeq, void* ctx)
{
    (void)peerId;
    (void)maxSeq;
    (void)curSeq;
    (void)ctx;
    return 0;
}
#endif

int test_wolfSSL_mcast_peers(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_MULTICAST) && \
    (defined(WOLFSSL_TLS13) || defined(WOLFSSL_SNIFFER)) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int hwCtx = 0;

    ExpectIntGT(wolfSSL_mcast_get_max_peers(), 0);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_mcast_set_member_id(ctx, 0), WOLFSSL_SUCCESS);

    /* Highwater callback argument validation. */
    ExpectIntEQ(wolfSSL_CTX_mcast_set_highwater_cb(NULL, 320, 100, 200,
        test_dtls_mcast_highwater_cb), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_mcast_set_highwater_cb(ctx, 320, 100, 200, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_mcast_set_highwater_cb(ctx, 320, 100, 200,
        test_dtls_mcast_highwater_cb), WOLFSSL_SUCCESS);

    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectIntEQ(wolfSSL_mcast_set_highwater_ctx(NULL, &hwCtx),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_mcast_set_highwater_ctx(ssl, &hwCtx), WOLFSSL_SUCCESS);

    /* Add, query and remove a multicast peer. */
    ExpectIntEQ(wolfSSL_mcast_peer_add(NULL, 1, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_mcast_peer_add(ssl, 1, 0), WOLFSSL_SUCCESS);
    /* Known peer that has not sent data yet -> 0. */
    ExpectIntEQ(wolfSSL_mcast_peer_known(ssl, 1), 0);
    /* Unknown peer -> 0. */
    ExpectIntEQ(wolfSSL_mcast_peer_known(ssl, 2), 0);
    ExpectIntEQ(wolfSSL_mcast_peer_known(NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Once the peer has received data (non-zero sequence number) it is
     * reported as known. */
    if (ssl != NULL) {
        int j;
        for (j = 0; j < WOLFSSL_DTLS_PEERSEQ_SZ; j++) {
            if (ssl->keys.peerSeq[j].peerId == 1) {
                ssl->keys.peerSeq[j].nextSeq_lo = 1;
                break;
            }
        }
    }
    ExpectIntEQ(wolfSSL_mcast_peer_known(ssl, 1), 1);
    /* Remove the peer (sub = 1). */
    ExpectIntEQ(wolfSSL_mcast_peer_add(ssl, 1, 1), WOLFSSL_SUCCESS);

    /* Re-adding a peer that is already present reports an error. */
    ExpectIntEQ(wolfSSL_mcast_peer_add(ssl, 5, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_mcast_peer_add(ssl, 5, 0), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_mcast_peer_add(ssl, 5, 1), WOLFSSL_SUCCESS);

    /* Filling every peer slot then adding another peer overflows the list. */
#if WOLFSSL_DTLS_PEERSEQ_SZ <= 255
    {
        int idx;
        for (idx = 0; idx < WOLFSSL_DTLS_PEERSEQ_SZ && !EXPECT_FAIL(); idx++) {
            ExpectIntEQ(wolfSSL_mcast_peer_add(ssl, (word16)idx, 0),
                WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_mcast_peer_add(ssl,
            (word16)WOLFSSL_DTLS_PEERSEQ_SZ, 0), WOLFSSL_FATAL_ERROR);
    }
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_set_dtls_fd_connected(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectIntEQ(wolfSSL_set_dtls_fd_connected(NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_dtls_fd_connected(ssl, 1), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_get_peer(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    unsigned char peer[16];
    unsigned int peerSz = (unsigned int)sizeof(peer);

    ExpectIntEQ(wolfSSL_dtls_get_peer(NULL, peer, &peerSz), WOLFSSL_FAILURE);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* No peer set yet. */
    peerSz = (unsigned int)sizeof(peer);
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl, peer, &peerSz), WOLFSSL_FAILURE);

    /* Set then retrieve the peer. */
    ExpectIntEQ(wolfSSL_dtls_set_peer(ssl, (void*)"1234", 5), WOLFSSL_SUCCESS);
    peerSz = (unsigned int)sizeof(peer);
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl, peer, &peerSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(peerSz, 5);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_set_peer(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    unsigned char peer[16];
    unsigned int peerSz = (unsigned int)sizeof(peer);

    ExpectIntEQ(wolfSSL_dtls_set_peer(NULL, (void*)"1234", 5), WOLFSSL_FAILURE);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Set a peer then read it back. */
    ExpectIntEQ(wolfSSL_dtls_set_peer(ssl, (void*)"1234", 5), WOLFSSL_SUCCESS);
    peerSz = (unsigned int)sizeof(peer);
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl, peer, &peerSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(peerSz, 5);

    /* A larger peer grows the buffer, freeing the previous one. */
    ExpectIntEQ(wolfSSL_dtls_set_peer(ssl, (void*)"123456789012", 12),
        WOLFSSL_SUCCESS);
    peerSz = (unsigned int)sizeof(peer);
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl, peer, &peerSz), WOLFSSL_SUCCESS);
    ExpectIntEQ(peerSz, 12);

    /* Clearing the peer with NULL/0 frees the stored address. */
    ExpectIntEQ(wolfSSL_dtls_set_peer(ssl, NULL, 0), WOLFSSL_SUCCESS);
    peerSz = (unsigned int)sizeof(peer);
    ExpectIntEQ(wolfSSL_dtls_get_peer(ssl, peer, &peerSz), WOLFSSL_FAILURE);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_GetDtlsMacSecret(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_AEAD_ONLY)
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_TLS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx testCtx;
#endif

    /* NULL ssl returns NULL. */
    ExpectNull(wolfSSL_GetDtlsMacSecret(NULL, 0, CUR_ORDER));

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_TLS)
    XMEMSET(&testCtx, 0, sizeof(testCtx));
    ExpectIntEQ(test_memio_setup(&testCtx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    if (EXPECT_SUCCESS()) {
        ExpectTrue(wolfSSL_GetDtlsMacSecret(ssl_c, 0, CUR_ORDER) ==
            ssl_c->keys.client_write_MAC_secret);
        ExpectTrue(wolfSSL_GetDtlsMacSecret(ssl_c, 1, CUR_ORDER) ==
            ssl_c->keys.server_write_MAC_secret);
        ExpectTrue(wolfSSL_GetDtlsMacSecret(ssl_s, 0, CUR_ORDER) ==
            ssl_s->keys.server_write_MAC_secret);
        ExpectTrue(wolfSSL_GetDtlsMacSecret(ssl_s, 1, CUR_ORDER) ==
            ssl_s->keys.client_write_MAC_secret);
        /* The either-side constructor is optional. Model its pre-handshake
         * role here while retaining the ordinary client setup and cleanup. */
        ssl_c->options.side = WOLFSSL_NEITHER_END;
        ExpectTrue(wolfSSL_GetDtlsMacSecret(ssl_c, 1, CUR_ORDER) ==
            ssl_c->keys.server_write_MAC_secret);
        ssl_c->options.side = WOLFSSL_CLIENT_END;
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_get_using_nonblock(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectIntEQ(wolfSSL_dtls_get_using_nonblock(NULL), WOLFSSL_FAILURE);

    /* DTLS object: default is off. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_dtls_get_using_nonblock(ssl), 0);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    ssl = NULL;
    ctx = NULL;

#ifndef WOLFSSL_NO_TLS12
    /* Non-DTLS object takes the deprecated-use branch and returns 0. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_dtls_get_using_nonblock(ssl), 0);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_set_using_nonblock(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_LEANPSK) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    /* NULL is a no-op (must not crash). */
    wolfSSL_dtls_set_using_nonblock(NULL, 1);

    /* DTLS object: value is stored and read back. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    wolfSSL_dtls_set_using_nonblock(ssl, 1);
    ExpectIntEQ(wolfSSL_dtls_get_using_nonblock(ssl), 1);
    wolfSSL_dtls_set_using_nonblock(ssl, 0);
    ExpectIntEQ(wolfSSL_dtls_get_using_nonblock(ssl), 0);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    ssl = NULL;
    ctx = NULL;

#ifndef WOLFSSL_NO_TLS12
    /* Non-DTLS object takes the deprecated-use branch. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    wolfSSL_dtls_set_using_nonblock(ssl, 1);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_set_mtu_compat(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(OPENSSL_EXTRA) && \
    (defined(WOLFSSL_SCTP) || defined(WOLFSSL_DTLS_MTU)) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* A reasonable MTU succeeds. */
    ExpectIntEQ(wolfSSL_set_mtu_compat(ssl, 1500), WOLFSSL_SUCCESS);
    /* An MTU larger than a record fails. */
    ExpectIntEQ(wolfSSL_set_mtu_compat(ssl, 0xFFFF), WOLFSSL_FAILURE);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_set_timeout_max(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_LEANPSK) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectIntEQ(wolfSSL_dtls_set_timeout_max(NULL, 5),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Negative timeout fails. */
    ExpectIntEQ(wolfSSL_dtls_set_timeout_max(ssl, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Valid maximum succeeds. */
    ExpectIntEQ(wolfSSL_dtls_set_timeout_max(ssl, 5), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_set_timeout_init(ssl, 3), WOLFSSL_SUCCESS);
    /* Maximum less than the initial timeout fails. */
    ExpectIntEQ(wolfSSL_dtls_set_timeout_max(ssl, 2),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CTX_mcast_set_member_id(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_MULTICAST) && \
    (defined(WOLFSSL_TLS13) || defined(WOLFSSL_SNIFFER)) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;

    ExpectIntEQ(wolfSSL_CTX_mcast_set_member_id(NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    /* Member id out of range (> 8-bit) fails. */
    ExpectIntEQ(wolfSSL_CTX_mcast_set_member_id(ctx, 256),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Valid member id succeeds. */
    ExpectIntEQ(wolfSSL_CTX_mcast_set_member_id(ctx, 0), WOLFSSL_SUCCESS);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_mcast_read(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_MULTICAST) && \
    (defined(WOLFSSL_TLS13) || defined(WOLFSSL_SNIFFER)) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    word16 id = 0;
    byte buf[16];

    ExpectIntEQ(wolfSSL_mcast_read(NULL, &id, buf, (int)sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_mcast_set_member_id(ctx, 0), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Negative size fails. */
    ExpectIntEQ(wolfSSL_mcast_read(ssl, &id, buf, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_dtls_got_timeout(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_LEANPSK) && \
    !defined(NO_WOLFSSL_CLIENT)
    /* NULL object fails. */
    ExpectIntEQ(wolfSSL_dtls_got_timeout(NULL), WOLFSSL_FATAL_ERROR);
#ifndef WOLFSSL_NO_TLS12
    {
        /* A non-DTLS object also fails. */
        WOLFSSL_CTX* ctx = NULL;
        WOLFSSL* ssl = NULL;

        ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
        ExpectNotNull(ssl = wolfSSL_new(ctx));
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl), WOLFSSL_FATAL_ERROR);
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
    }
#endif
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_LEANPSK) && !defined(WOLFSSL_NO_TLS12)
    {
        /* With a DTLS 1.2 flight buffered, a transport that reports want-write
         * makes the timeout handler take the pool-send error path. */
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);

        /* Buffer the ClientHello flight. */
        ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

        /* Resending the flight fails -> error path, returns FATAL_ERROR. */
        test_memio_simulate_want_write(&test_ctx, 1, 1);
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);

        /* With the transport unblocked the resend succeeds. */
        test_memio_simulate_want_write(&test_ctx, 1, 0);
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);

        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx_c);
    }
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_TLS13)
    {
        /* DTLS 1.3: a want-write while retransmitting takes the
         * Dtls13RtxTimeout() error branch. */
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

        /* Buffer the ClientHello flight. */
        ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

        /* Retransmit under want-write fails. */
        test_memio_simulate_want_write(&test_ctx, 1, 1);
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);
        test_memio_simulate_want_write(&test_ctx, 1, 0);

        wolfSSL_free(ssl_s);
        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_s);
        wolfSSL_CTX_free(ctx_c);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_DTLS_SetCookieSecret(void)
{
    EXPECT_DECLS;
/* Only the argument handling is under test, which is the same in either DTLS
 * version, so run whichever one the build has. */
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_SERVER) && \
    (!defined(WOLFSSL_NO_TLS12) || defined(WOLFSSL_DTLS13)) && \
    (defined(NO_CERTS) || !defined(NO_RSA))
#ifdef WOLFSSL_NO_TLS12
    #define TEST_DTLS_COOKIE_METHOD wolfDTLSv1_3_server_method
#else
    #define TEST_DTLS_COOKIE_METHOD wolfDTLSv1_2_server_method
#endif
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte secret1[32];
    byte secret2[16];

    XMEMSET(secret1, 0xA5, sizeof(secret1));
    XMEMSET(secret2, 0x5A, sizeof(secret2));

    /* NULL object fails. */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(NULL, secret1, sizeof(secret1)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectNotNull(ctx = wolfSSL_CTX_new(TEST_DTLS_COOKIE_METHOD()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* A non-NULL secret with zero size fails. */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl, secret1, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Set an explicit secret (copy path). */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl, secret1, sizeof(secret1)), 0);
    /* A different size frees the old buffer and reallocates. */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl, secret2, sizeof(secret2)), 0);
    /* The same size keeps the existing buffer (no reallocation). */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl, secret2, sizeof(secret2)), 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#undef TEST_DTLS_COOKIE_METHOD
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_set_secret(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_MULTICAST) && \
    (defined(WOLFSSL_TLS13) || defined(WOLFSSL_SNIFFER)) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte preMasterSecret[16];
    byte clientRandom[32];
    byte serverRandom[32];
    byte suite[2] = { 0, 0xfe };  /* WDM_WITH_NULL_SHA256 */

    XMEMSET(preMasterSecret, 0x23, sizeof(preMasterSecret));
    XMEMSET(clientRandom, 0xA5, sizeof(clientRandom));
    XMEMSET(serverRandom, 0x5A, sizeof(serverRandom));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_mcast_set_member_id(ctx, 0), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* Invalid arguments return WOLFSSL_FATAL_ERROR, a NULL object included:
     * the cleanup must not assume the argument check passed. */
    ExpectIntEQ(wolfSSL_set_secret(NULL, 23, preMasterSecret,
        sizeof(preMasterSecret), clientRandom, serverRandom, suite),
        WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_set_secret(ssl, 23, NULL, sizeof(preMasterSecret),
        clientRandom, serverRandom, suite), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_set_secret(ssl, 23, preMasterSecret, 0,
        clientRandom, serverRandom, suite), WOLFSSL_FATAL_ERROR);

    /* A secret larger than the buffer is refused rather than copied in: the
     * check between an untrusted size and an overflow. */
    ExpectIntEQ(wolfSSL_set_secret(ssl, 23, preMasterSecret,
        MAX_PREMASTER_SZ + 1, clientRandom, serverRandom, suite),
        WOLFSSL_FATAL_ERROR);

    /* The secret is not left in the object. wolfSSL_set_secret() ends in
     * FreeHandshakeResources(), which releases the arrays unless saveArrays
     * is set, so keeping them is what makes the wipe observable. */
    wolfSSL_KeepArrays(ssl);
    ExpectIntEQ(wolfSSL_set_secret(ssl, 23, preMasterSecret,
        sizeof(preMasterSecret), clientRandom, serverRandom, suite),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ssl == NULL ? NULL : ssl->arrays);
    if ((ssl != NULL) && (ssl->arrays != NULL)) {
        word32 i;
        int nonZero = 0;

        for (i = 0; i < MAX_PREMASTER_SZ; i++) {
            if (ssl->arrays->preMasterSecret[i] != 0)
                nonZero = 1;
        }
        ExpectIntEQ(nonZero, 0);
        ExpectIntEQ(ssl->arrays->preMasterSz, 0);
    }

    /* Once the handshake arrays are gone the call reports a bad argument
     * instead of dereferencing NULL. */
    if (ssl != NULL) {
        Arrays* saved = ssl->arrays;

        ssl->arrays = NULL;
        ExpectIntEQ(wolfSSL_set_secret(ssl, 23, preMasterSecret,
            sizeof(preMasterSecret), clientRandom, serverRandom, suite),
            WOLFSSL_FATAL_ERROR);
        ssl->arrays = saved;
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* A multicast ChangeCipherSpec updates the sending peer's entry. */
int test_wolfSSL_mcast_ccs_peer_entry(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES_BUILD) && \
    defined(WOLFSSL_DTLS) && defined(WOLFSSL_MULTICAST) && \
    (defined(WOLFSSL_TLS13) || defined(WOLFSSL_SNIFFER)) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12) && \
    WOLFSSL_DTLS_PEERSEQ_SZ > 1
    /* Plaintext ChangeCipherSpec, epoch 0, from multicast peer 0. */
    const byte ccs[] = {
        change_cipher_spec, DTLS_MAJOR, DTLSv1_2_MINOR,
        0x00, 0x00,                         /* epoch */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* peer id, sequence number */
        0x00, 0x01,                         /* length */
        0x01
    };
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_DTLS_PEERSEQ* peer = NULL;
    int i;
    byte buf[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_mcast_set_member_id(ctx, 1), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_mcast_peer_add(ssl, 0, 0), WOLFSSL_SUCCESS);
    for (i = 0; ssl != NULL && i < WOLFSSL_DTLS_PEERSEQ_SZ; i++) {
        if (ssl->keys.peerSeq[i].peerId == 0)
            peer = &ssl->keys.peerSeq[i];
    }
    ExpectNotNull(peer);
    /* The last free entry handed out is not entry 0. */
    ExpectPtrNE(peer, &ssl->keys.peerSeq[0]);

    if (EXPECT_SUCCESS()) {
        ssl->msgsReceived.got_server_hello = 1;
        ssl->msgsReceived.got_server_hello_done = 1;
        ssl->options.dtlsHsRetain = 1;
        wolfSSL_SSLSetIORecv(ssl, test_memio_read_cb);
        wolfSSL_SetIOReadCtx(ssl, &test_ctx);
    }
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)ccs,
        (int)sizeof(ccs)), 0);
    (void)wolfSSL_read(ssl, buf, (int)sizeof(buf));

    if (peer != NULL)
        ExpectIntEQ(peer->nextEpoch, 1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}


/* ---------------------------------------------------------------------------
 * DTLS handshakes corrupted, replayed, dropped and reordered in flight.
 *
 * The TLS version of this (test_tls_wire_mangle in test_ssl_hs.c) flips a bit
 * at a fixed offset. Pointed at DTLS it measured nothing, for two reasons
 * worth recording because both are DTLS-specific:
 *
 *   1. The offsets were wrong. A DTLS record header is thirteen bytes, not
 *      five -- type, version, epoch, a six-byte sequence number, length -- and
 *      the handshake header carries a further message sequence, fragment
 *      offset and fragment length. Offsets picked for TLS framing land in the
 *      middle of the sequence number and hit nothing interesting.
 *
 *   2. DTLS is *designed* to tolerate a corrupted record: it drops it and
 *      waits for the retransmission. Corrupting bytes at random therefore
 *      exercises the discard path and stops. What reaches the interesting code
 *      -- the replay window, the retransmit pool, the fragment reassembler --
 *      is a record that is well-formed but arrives twice, out of order, or
 *      claiming an epoch or sequence number it should not.
 *
 * So this sweep targets the DTLS header fields by name, and leans on replay
 * and reordering rather than corruption. Same fixture as the TLS version:
 * test_memio, credentials from certs/, no socket and no second process.
 * ------------------------------------------------------------------------- */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES_BUILD) && \
    defined(WOLFSSL_DTLS) &&                               \
    !defined(NO_WOLFSSL_WIRE_MANGLE_TESTS)

/* Offsets into a DTLS record, by field rather than by guess. */
#define DW_TYPE        0
#define DW_VERSION     1
#define DW_EPOCH       3
#define DW_SEQ_HI      5
#define DW_SEQ_LO     10
#define DW_RECLEN     11
#define DW_HS_TYPE    13
#define DW_HS_LEN     14
#define DW_MSG_SEQ    17
#define DW_FRAG_OFF   19
#define DW_FRAG_LEN   22
#define DW_BODY       26
/* The extension block of a DTLS 1.3 ClientHello starts well past the fixed
 * header: two version bytes, a 32-byte random, a session id, a cookie, the
 * cipher suite list and the compression list come first. Flips inside the
 * first sixty bytes never reach it, which is why the first version of this
 * sweep left SendStatelessReplyDtls13 -- where every remaining condition in
 * dtls.c lives -- completely untouched. */
#define DW_EXTS      110

enum dtls_wire_op {
    DW_FLIP,        /* corrupt one named header field                     */
    DW_REPLAY,      /* deliver the same record a second time              */
    DW_DROP,        /* lose a record, so the peer must retransmit         */
    DW_REORDER,     /* deliver records out of order                       */
    DW_TRUNC,       /* claim a longer fragment than is carried            */
    DW_OP_COUNT
};

static int test_dtls_wire_one(method_provider mc, method_provider ms,
                              int round, int op, int off, byte mask)
{
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    if (test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s, mc, ms)
            != 0) {
        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
        return 0;
    }

    /* Step the two endpoints by hand rather than through
     * test_memio_do_handshake. That helper runs the client AND the server in
     * one round, so by the time it returns the buffer has already been
     * drained and there is nothing left in flight to corrupt -- which is why
     * the first version of this test ran for two seconds, passed, and
     * measured nothing. Here each half-round leaves exactly one peer's flight
     * sitting in the buffer, and the mangle is applied to that flight before
     * the other side is allowed to read it. */
    for (i = 0; i < 16; i++) {
        int isClientTurn = ((i % 2) == 0);
        byte* buf;
        int*  len;

        if (isClientTurn)
            (void)wolfSSL_connect(ssl_c);   /* client writes into s_buff */
        else
            (void)wolfSSL_accept(ssl_s);    /* server writes into c_buff */

        /* the flight that was just produced, still unread by its peer */
        buf = isClientTurn ? test_ctx.s_buff : test_ctx.c_buff;
        len = isClientTurn ? &test_ctx.s_len : &test_ctx.c_len;

        if (i != round || *len <= 0)
            continue;

        switch (op) {
            case DW_FLIP:
                if (*len > off)
                    buf[off] ^= mask;
                break;
            case DW_REPLAY: {
                /* The same record delivered twice is what the replay window
                 * exists to refuse, and a conforming peer never sends it. */
                char copy[2048];
                int  copySz = (int)sizeof(copy);

                if (test_memio_copy_message(&test_ctx, isClientTurn, copy,
                                            &copySz, 0) == 0) {
                    (void)test_memio_inject_message(&test_ctx, isClientTurn,
                                                    copy, copySz);
                }
                break;
            }
            case DW_DROP:
                /* A lost flight: the peer's retransmit timer and pool are the
                 * code this reaches, and nothing else does. */
                (void)test_memio_drop_message(&test_ctx, isClientTurn, 0);
                break;
            case DW_REORDER:
                (void)test_memio_move_message(&test_ctx, isClientTurn, 0, 1);
                break;
            case DW_TRUNC:
                /* A fragment that claims more than it carries drives the
                 * reassembler's bounds checks. */
                (void)test_memio_modify_message_len(&test_ctx, isClientTurn,
                                                    0, 4096);
                break;
            default:
                break;
        }
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return 0;
}

static int test_dtls_wire_sweep(method_provider mc, method_provider ms)
{
    /* Named header fields, plus two body offsets. */
    static const int offsets[] = {
        DW_TYPE, DW_VERSION, DW_EPOCH, DW_EPOCH + 1, DW_SEQ_HI, DW_SEQ_HI + 2,
        DW_SEQ_LO, DW_RECLEN, DW_RECLEN + 1, DW_HS_TYPE, DW_HS_LEN,
        DW_HS_LEN + 2, DW_MSG_SEQ, DW_MSG_SEQ + 1, DW_FRAG_OFF,
        DW_FRAG_OFF + 2, DW_FRAG_LEN, DW_FRAG_LEN + 2, DW_BODY, DW_BODY + 40,
        DW_EXTS, DW_EXTS + 32, DW_EXTS + 90
    };
    static const byte masks[] = { 0x01, 0xff };
    int round, o, m, op;

    /* Deliberately narrow. This sweep is a robustness guard, not a coverage
     * win: measured against the campaign it adds ZERO MC/DC on dtls.c and
     * dtls13.c, three separate attempts, the union landing on exactly 16/56
     * and 70/132 each time. An identical number is the signature of code that
     * is never entered, not of vectors that are too weak, and the reason is
     * that dtls.c's entire residue lives in SendStatelessReplyDtls13's
     * extension parsing -- a corrupted DTLS record is discarded by the record
     * layer before that parser ever sees it, which is exactly the tolerance
     * DTLS is designed for. Reaching it needs a well-formed record carrying a
     * deliberately malformed extension block, which means building the
     * ClientHello rather than corrupting one. Kept at this size so it costs
     * seconds rather than minutes until that fixture exists. */
    for (round = 0; round < 3; round++) {
        /* the sequence-level operations, which do not need an offset */
        for (op = DW_REPLAY; op < (int)DW_OP_COUNT; op++)
            (void)test_dtls_wire_one(mc, ms, round, op, 0, 0);

        /* and the field-level corruption */
        for (o = 0; o < (int)(sizeof(offsets) / sizeof(offsets[0])); o++)
            for (m = 0; m < (int)(sizeof(masks) / sizeof(masks[0])); m++)
                (void)test_dtls_wire_one(mc, ms, round, DW_FLIP, offsets[o],
                                         masks[m]);
    }

    /* the clean handshake, so every decision above has its partner here */
    return test_dtls_wire_one(mc, ms, 99, DW_FLIP, 0, 0x00);
}

#endif

int test_dtls12_wire_mangle(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES_BUILD) && \
    defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) && \
    !defined(NO_WOLFSSL_WIRE_MANGLE_TESTS)
    ExpectIntEQ(test_dtls_wire_sweep(wolfDTLSv1_2_client_method,
                                     wolfDTLSv1_2_server_method), 0);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_wire_mangle(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES_BUILD) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_TLS13) && !defined(NO_RSA) && \
    !defined(NO_WOLFSSL_WIRE_MANGLE_TESTS)
    ExpectIntEQ(test_dtls_wire_sweep(wolfDTLSv1_3_client_method,
                                     wolfDTLSv1_3_server_method), 0);
#endif
    return EXPECT_RESULT();
}

/* ===========================================================================
 * A datagram FIFO transport for DTLS, with per-packet scheduling.
 *
 * WHY THIS AND NOT THE BYTE-BUFFER MANGLER.
 *
 * test_memio is a byte stream. DTLS is not: it is datagrams, and every
 * guardrail in the protocol is about which datagram arrives, in what order,
 * how many times, and carrying which epoch and sequence number. Editing a
 * byte in a shared buffer cannot express "deliver this one twice", "hold that
 * one until after the next", "drop this flight and see if it is retransmitted"
 * -- and a byte flipped at random is simply discarded by the record layer,
 * which is the tolerance DTLS is built to provide. Three separate sweeps of
 * that kind measured exactly zero on dtls.c.
 *
 * So this replaces the transport instead. Every datagram the stack sends is
 * captured as a discrete packet, its record header is parsed, and a policy is
 * consulted BEFORE it is queued: deliver it, drop it, hold it for n rounds,
 * duplicate it, rewrite a header field, coalesce it with its neighbour. The
 * receiving side then reads whole datagrams out of the queue, exactly as a
 * UDP socket would deliver them.
 *
 * That is enough to sit in the middle of the flow and see each packet before
 * deciding its fate, with no socket, no second process and no scheduler races.
 *
 * ON ENCRYPTION. The record header -- content type, version, epoch, sequence
 * number and length -- is NOT encrypted in DTLS 1.2, and in DTLS 1.3 the
 * initial flight is plaintext. Every guardrail targeted below (replay window,
 * epoch handling, fragment reassembly, cookie exchange, records-per-datagram)
 * keys off those fields, so the forgeries need no key material at all. The
 * secret callback is wired anyway, behind HAVE_SECRET_CALLBACK, for the cases
 * that later need to read a protected body; it is not enabled in the campaign
 * option list, so it compiles out there.
 * ========================================================================= */
/* The whole forgery harness drives a real client against a real server in one
 * process, so it needs both endpoints compiled in -- NO_WOLFSSL_CLIENT and
 * NO_WOLFSSL_SERVER each remove one of the wolfDTLSv1_*_{client,server}_method
 * pairs the sweeps below are called with. The two test entry points carry the
 * same condition; keep them in step.
 *
 * WOLFSSL_ASYNC_CRYPT is excluded because the harness drives wolfSSL_accept and
 * wolfSSL_connect directly and never runs an async event loop, so it cannot
 * service a WC_PENDING_E. Measured under --enable-asynccrypt --enable-all
 * --enable-dtls13: the DTLS 1.3 sweep takes SIGSEGV inside wolfAsync_EventInit,
 * reached from BuildTls13Message via Dtls13SendFragment during
 * SendTls13Certificate. Whether a plain accept on a real socket ought to
 * survive that configuration is a library question and is reported separately;
 * the harness has no business asserting it either way. */
#if defined(WOLFSSL_DTLS) && !defined(NO_RSA) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(NO_WOLFSSL_WIRE_MANGLE_TESTS)

#define DF_MAX_PKT 384
#define DF_MAX_SZ  1600

/* DTLS record header, by field. */
#define DFH_TYPE     0
#define DFH_VER      1
#define DFH_EPOCH    3
#define DFH_SEQ      5      /* 6 bytes, big endian */
#define DFH_LEN      11     /* 2 bytes */
#define DFH_HDR_SZ   13
/* DTLS handshake header, inside the record */
#define DFHS_TYPE    0
#define DFHS_LEN     1      /* 3 bytes */
#define DFHS_MSGSEQ  4      /* 2 bytes */
#define DFHS_FRAGOFF 6      /* 3 bytes */
#define DFHS_FRAGLEN 9      /* 3 bytes */
#define DFHS_HDR_SZ  12

/* Packets a policy actually altered since the last reset. Single-threaded,
 * like the rest of this harness. */
static int df_mutations;

typedef struct DfPkt {
    byte data[DF_MAX_SZ];
    int  len;
    int  toServer;      /* 1: client -> server, 0: server -> client */
    int  idx;           /* production order, per direction */
    int  hold;          /* rounds still to withhold */
    int  taken;         /* already handed to the receiver */
    /* parsed, for policies that want to target a specific record */
    byte   type;
    word16 epoch;
    byte   hsType;
    word16 msgSeq;
} DfPkt;

struct DfCtx;
typedef void (*DfPolicy)(struct DfCtx* c, DfPkt* p);

typedef struct DfCtx {
    DfPkt    q[DF_MAX_PKT];
    int      n;
    int      seqTo[2];      /* per-direction production counter */
    DfPolicy policy;
    int      target;        /* which packet of that direction to act on */
    int      nDrop, nDup, nMod, nHold, nCoalesce;
#ifdef HAVE_SECRET_CALLBACK
    int      nSecrets;
#endif
} DfCtx;

static void df_parse(DfPkt* p)
{
    p->type = 0; p->epoch = 0; p->hsType = 0xFF; p->msgSeq = 0;
    if (p->len < DFH_HDR_SZ)
        return;
    p->type  = p->data[DFH_TYPE];
    p->epoch = (word16)((p->data[DFH_EPOCH] << 8) | p->data[DFH_EPOCH + 1]);
    if (p->type == handshake && p->len >= DFH_HDR_SZ + DFHS_HDR_SZ) {
        const byte* hs = p->data + DFH_HDR_SZ;
        p->hsType = hs[DFHS_TYPE];
        p->msgSeq = (word16)((hs[DFHS_MSGSEQ] << 8) | hs[DFHS_MSGSEQ + 1]);
    }
}

/* ------------------------------------------------------------ IO callbacks */

/* Field by field, not one XMEMCMP over the whole DfPkt: the struct mixes byte
 * and word16 members after a run of ints, so it carries padding and has no
 * unique object representation. Comparing it as raw memory reads those padding
 * bytes -- which is what bugprone-suspicious-memory-comparison rejects, and
 * they carry no meaning anyway. Only data[] up to the declared length matters.
 */
static int df_pkt_differs(const DfPkt* a, const DfPkt* b)
{
    int n;

    if (a->len != b->len || a->toServer != b->toServer || a->idx != b->idx ||
            a->hold != b->hold || a->taken != b->taken ||
            a->type != b->type || a->epoch != b->epoch ||
            a->hsType != b->hsType || a->msgSeq != b->msgSeq) {
        return 1;
    }

    n = a->len;
    if (n < 0) {
        n = 0;
    }
    if (n > DF_MAX_SZ) {
        n = DF_MAX_SZ;
    }
    return XMEMCMP(a->data, b->data, (size_t)n) != 0;
}

static int df_send(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    DfCtx* c = (DfCtx*)ctx;
    DfPkt* p;
    int toServer = (wolfSSL_GetSide(ssl) != WOLFSSL_SERVER_END);

    if (c->n >= DF_MAX_PKT || sz <= 0 || sz > DF_MAX_SZ)
        return sz;          /* silently absorb: a full queue is not a failure */

    p = &c->q[c->n];
    XMEMSET(p, 0, sizeof(*p));
    XMEMCPY(p->data, buf, (size_t)sz);
    p->len = sz;
    p->toServer = toServer;
    p->idx = c->seqTo[toServer]++;
    df_parse(p);
    c->n++;

    /* The policy sees the packet in flight, with its header parsed, and may
     * edit it, drop it, delay it or clone it before anyone receives it.
     *
     * Counted, because a policy that matches no packet in a given run is
     * indistinguishable from one that ran clean traffic: the sweep would pass
     * having forged nothing. Comparing the whole DfPkt across the call catches
     * an edit, a drop, a hold and a clone alike, without every policy having
     * to report for itself. */
    if (c->policy != NULL) {
        DfPkt before;
        int   acted = c->nDrop + c->nDup + c->nMod + c->nHold + c->nCoalesce;

        XMEMCPY(&before, p, sizeof(before));
        c->policy(c, p);
        /* Both halves are needed: a policy that edits bytes changes the packet
         * and touches no counter, while one that replays or drops leaves the
         * packet alone and moves a counter. */
        if (df_pkt_differs(&before, p) ||
                c->nDrop + c->nDup + c->nMod + c->nHold + c->nCoalesce != acted)
            df_mutations++;
    }

    return sz;
}

static int df_recv(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    DfCtx* c = (DfCtx*)ctx;
    int wantServer = (wolfSSL_GetSide(ssl) == WOLFSSL_SERVER_END);
    int i;

    for (i = 0; i < c->n; i++) {
        DfPkt* p = &c->q[i];

        if (p->taken || p->len <= 0 || p->toServer != wantServer)
            continue;
        if (p->hold > 0) {
            /* held back: a later packet may overtake it, which is the point */
            p->hold--;
            continue;
        }
        if (p->len > sz)
            return WOLFSSL_CBIO_ERR_GENERAL;
        XMEMCPY(buf, p->data, (size_t)p->len);
        p->taken = 1;
        return p->len;
    }
    return WOLFSSL_CBIO_ERR_WANT_READ;
}

/* ------------------------------------------------------- packet operations */

static DfPkt* df_clone(DfCtx* c, const DfPkt* src)
{
    DfPkt* p;

    if (c->n >= DF_MAX_PKT)
        return NULL;
    p = &c->q[c->n++];
    XMEMCPY(p, src, sizeof(*p));
    p->taken = 0;
    p->hold = 0;
    return p;
}

static void df_set_seq(DfPkt* p, word32 hi, word32 lo)
{
    if (p->len < DFH_HDR_SZ)
        return;
    p->data[DFH_SEQ + 0] = (byte)((hi >> 8) & 0xff);
    p->data[DFH_SEQ + 1] = (byte)(hi & 0xff);
    p->data[DFH_SEQ + 2] = (byte)((lo >> 24) & 0xff);
    p->data[DFH_SEQ + 3] = (byte)((lo >> 16) & 0xff);
    p->data[DFH_SEQ + 4] = (byte)((lo >> 8) & 0xff);
    p->data[DFH_SEQ + 5] = (byte)(lo & 0xff);
}

static void df_set_epoch(DfPkt* p, word16 e)
{
    if (p->len < DFH_HDR_SZ)
        return;
    p->data[DFH_EPOCH]     = (byte)(e >> 8);
    p->data[DFH_EPOCH + 1] = (byte)(e & 0xff);
}

static void df_set_u24(byte* at, word32 v)
{
    at[0] = (byte)((v >> 16) & 0xff);
    at[1] = (byte)((v >> 8) & 0xff);
    at[2] = (byte)(v & 0xff);
}

/* ============================ the forgeries ==============================
 *
 * Each one names the protocol guardrail it exists to provoke. All of them
 * are things a conforming peer never does and a network or an attacker
 * routinely does, which is exactly the set the handshake tests cannot reach.
 */

/* Replay window: the same datagram delivered twice. RFC 6347 4.1.2.6. */
static void df_pol_replay(DfCtx* c, DfPkt* p)
{
    if (p->idx == c->target && df_clone(c, p) != NULL)
        c->nDup++;
}

/* Replay window, far future: a sequence number beyond the window's right
 * edge, which must slide the window rather than be accepted blindly. */
static void df_pol_seq_future(DfCtx* c, DfPkt* p)
{
    if (p->idx != c->target) return;
    df_set_seq(p, 0, 0x000FFFFFU);
    c->nMod++;
}

/* Replay window, far past: a sequence number below the window's left edge,
 * which must be discarded. */
static void df_pol_seq_past(DfCtx* c, DfPkt* p)
{
    if (p->idx != c->target) return;
    df_set_seq(p, 0, 0);
    c->nMod++;
}

/* Epoch handling: a record claiming an epoch whose keys do not exist. */
static void df_pol_epoch_future(DfCtx* c, DfPkt* p)
{
    if (p->idx != c->target) return;
    df_set_epoch(p, (word16)(p->epoch + 3));
    c->nMod++;
}

/* Epoch handling: a record claiming epoch 0 -- i.e. unprotected -- after the
 * epoch has advanced. This is the plaintext-injection case. */
static void df_pol_epoch_zero(DfCtx* c, DfPkt* p)
{
    if (p->idx != c->target) return;
    df_set_epoch(p, 0);
    c->nMod++;
}

/* Loss: the flight never arrives, so the peer must retransmit it. */
static void df_pol_drop(DfCtx* c, DfPkt* p)
{
    if (p->idx != c->target) return;
    p->len = 0;
    c->nDrop++;
}

/* Reordering: hold this datagram so the next one overtakes it. */
static void df_pol_reorder(DfCtx* c, DfPkt* p)
{
    if (p->idx != c->target) return;
    p->hold = 2;
    c->nHold++;
}

/* Fragment reassembly: a fragment offset past the end of the message. */
static void df_pol_frag_beyond(DfCtx* c, DfPkt* p)
{
    byte* hs;

    if (p->idx != c->target || p->type != handshake) return;
    if (p->len < DFH_HDR_SZ + DFHS_HDR_SZ) return;
    hs = p->data + DFH_HDR_SZ;
    df_set_u24(hs + DFHS_FRAGOFF, 0x00FFFFU);
    c->nMod++;
}

/* Fragment reassembly: a fragment longer than the message it belongs to. */
static void df_pol_frag_over(DfCtx* c, DfPkt* p)
{
    byte* hs;

    if (p->idx != c->target || p->type != handshake) return;
    if (p->len < DFH_HDR_SZ + DFHS_HDR_SZ) return;
    hs = p->data + DFH_HDR_SZ;
    df_set_u24(hs + DFHS_FRAGLEN, 0x00FFFFU);
    c->nMod++;
}

/* Fragment reassembly: two fragments that overlap, claiming the same bytes
 * of the message with different content. */
static void df_pol_frag_overlap(DfCtx* c, DfPkt* p)
{
    DfPkt* dup;
    byte* hs;

    if (p->idx != c->target || p->type != handshake) return;
    if (p->len < DFH_HDR_SZ + DFHS_HDR_SZ + 8) return;

    dup = df_clone(c, p);
    if (dup == NULL) return;
    hs = dup->data + DFH_HDR_SZ;
    /* same offset, shorter length, different body */
    df_set_u24(hs + DFHS_FRAGLEN, 4);
    dup->data[DFH_HDR_SZ + DFHS_HDR_SZ] ^= 0xff;
    c->nDup++;
}

/* Handshake ordering: a message sequence number from the future, which the
 * receiver must buffer rather than process. */
static void df_pol_msgseq_jump(DfCtx* c, DfPkt* p)
{
    byte* hs;

    if (p->idx != c->target || p->type != handshake) return;
    if (p->len < DFH_HDR_SZ + DFHS_HDR_SZ) return;
    hs = p->data + DFH_HDR_SZ;
    hs[DFHS_MSGSEQ]     = (byte)((p->msgSeq + 7) >> 8);
    hs[DFHS_MSGSEQ + 1] = (byte)((p->msgSeq + 7) & 0xff);
    c->nMod++;
}

/* Handshake ordering: a message sequence already processed. */
static void df_pol_msgseq_back(DfCtx* c, DfPkt* p)
{
    byte* hs;

    if (p->idx != c->target || p->type != handshake) return;
    if (p->len < DFH_HDR_SZ + DFHS_HDR_SZ) return;
    hs = p->data + DFH_HDR_SZ;
    hs[DFHS_MSGSEQ] = 0;
    hs[DFHS_MSGSEQ + 1] = 0;
    c->nMod++;
}

/* Record framing: a length field longer than the datagram carries. */
static void df_pol_reclen_long(DfCtx* c, DfPkt* p)
{
    if (p->idx != c->target || p->len < DFH_HDR_SZ) return;
    p->data[DFH_LEN]     = 0x0f;
    p->data[DFH_LEN + 1] = 0xff;
    c->nMod++;
}

/* Record framing: a length field shorter than the datagram carries, leaving
 * a trailing stub the receiver must treat as a second record. */
static void df_pol_reclen_short(DfCtx* c, DfPkt* p)
{
    if (p->idx != c->target || p->len < DFH_HDR_SZ + 4) return;
    p->data[DFH_LEN]     = 0;
    p->data[DFH_LEN + 1] = 2;
    c->nMod++;
}

/* Content type confusion: handshake bytes announced as application data,
 * alert or ack. */
static void df_pol_type_swap(DfCtx* c, DfPkt* p)
{
    static const byte types[3] = { application_data, alert, change_cipher_spec };

    if (p->idx != c->target || p->len < DFH_HDR_SZ) return;
    p->data[DFH_TYPE] = types[p->idx % 3];
    c->nMod++;
}

/* Datagram packing: two records in one datagram, which DTLS permits and the
 * single-record path must therefore handle. */
static void df_pol_coalesce(DfCtx* c, DfPkt* p)
{
    DfPkt* prev;
    int i;

    if (p->idx != c->target || c->n < 2) return;
    for (i = c->n - 2; i >= 0; i--) {
        prev = &c->q[i];
        if (prev->toServer != p->toServer || prev->len <= 0 || prev->taken)
            continue;
        if (prev->len + p->len > DF_MAX_SZ)
            return;
        XMEMCPY(prev->data + prev->len, p->data, (size_t)p->len);
        prev->len += p->len;
        p->len = 0;             /* it now travels inside its predecessor */
        c->nCoalesce++;
        return;
    }
}

/* Truncation: the datagram is cut in half in flight. */
static void df_pol_truncate(DfCtx* c, DfPkt* p)
{
    if (p->idx != c->target || p->len < 8) return;
    p->len /= 2;
    c->nMod++;
}

#ifdef HAVE_SECRET_CALLBACK
/* Wired so a later forgery can read a protected record. Every forgery above
 * works on the plaintext record header and needs none of this. */
/* Must match TlsSecretCb exactly:
 *     int (*)(WOLFSSL* ssl, void* secret, int secretSz, void* ctx)
 * an earlier version added an `id` parameter and a const qualifier that the
 * typedef does not have, which -Werror=incompatible-pointer-types rejects. */
static int df_secret_cb(WOLFSSL* ssl, void* secret, int secretSz, void* ctx)
{
    DfCtx* c = (DfCtx*)ctx;

    (void)ssl; (void)secret; (void)secretSz;
    if (c != NULL)
        c->nSecrets++;
    return 0;
}
#endif


/* Body corruption with the framing left intact.
 *
 * The header forgeries above cannot reach SendStatelessReplyDtls13, where
 * every remaining condition in dtls.c lives: that code parses the
 * ClientHello's EXTENSIONS, and a record whose header has been tampered with
 * is discarded by the record layer long before the extension parser runs.
 *
 * These policies therefore leave type, epoch, sequence and length untouched
 * and corrupt only the message body, at depths that land in the extension
 * block -- past the two version bytes, the 32-byte random, the session id,
 * the cookie, the cipher suite list and the compression list. The datagram
 * stays well-formed, so it is accepted, parsed, and rejected on its contents
 * rather than its framing. That is the difference between exercising the
 * discard path and exercising the guardrail.
 */
static void df_pol_body_at(DfCtx* c, DfPkt* p, int depth)
{
    int at = DFH_HDR_SZ + DFHS_HDR_SZ + depth;

    if (p->idx != c->target || p->type != handshake) return;
    if (p->hsType != client_hello) return;
    if (p->len <= at) return;
    p->data[at] ^= 0xff;
    c->nMod++;
}

static void df_pol_body_exts(DfCtx* c, DfPkt* p)   { df_pol_body_at(c, p, 80); }
static void df_pol_body_exts2(DfCtx* c, DfPkt* p)  { df_pol_body_at(c, p, 96); }
static void df_pol_body_exts3(DfCtx* c, DfPkt* p)  { df_pol_body_at(c, p, 120); }
static void df_pol_body_exts4(DfCtx* c, DfPkt* p)  { df_pol_body_at(c, p, 150); }
static void df_pol_body_exts5(DfCtx* c, DfPkt* p)  { df_pol_body_at(c, p, 190); }
static void df_pol_body_exts6(DfCtx* c, DfPkt* p)  { df_pol_body_at(c, p, 240); }

/* The cookie a DTLS 1.3 server issued in its HelloRetryRequest, corrupted in
 * the ClientHello that echoes it back. This is the `!cookieGood` operand, and
 * it is the whole reason the stateless path has a rejection branch: a client
 * that echoes the cookie correctly never takes it. The cookie sits early in
 * the extension block of the second ClientHello, so a sweep of the first
 * hundred body bytes of CH2 covers it without having to locate it exactly. */
static void df_pol_cookie(DfCtx* c, DfPkt* p)
{
    int i;
    int base = DFH_HDR_SZ + DFHS_HDR_SZ + 40;

    if (p->type != handshake || p->hsType != client_hello) return;
    if (p->msgSeq == 0) return;         /* only the second ClientHello */
    for (i = 0; i < 24 && p->len > base + i; i++)
        p->data[base + i] ^= 0x5a;
    c->nMod++;
}


/* ======================= ClientHello surgery ==============================
 *
 * The forgeries above corrupt bytes. That reaches the parsers' reject paths
 * and stops, because a corrupted extension block fails to parse and the
 * function returns before the decisions that matter are evaluated. The
 * coverage export is unambiguous about it: dtls.c is 85% line covered and 20%
 * MC/DC covered, and SendStatelessReplyDtls13 is entered on every run. Reach
 * was never the problem. Independence pairs are.
 *
 * The operands that remain need a ClientHello that is WELL-FORMED but says
 * something specific: one with no supported_versions extension at all, one
 * whose key share names a group the server does not have, one offering only
 * PSK_KE or only PSK_DHE_KE, one echoing a cookie that does not verify. None
 * of those is a corrupted hello -- each is a valid hello a hostile or merely
 * different client could legitimately send, and no conforming test peer ever
 * does.
 *
 * So rather than build a hello from nothing, this takes the real one in
 * flight and performs surgery on its extension block, fixing up every length
 * above it -- extensions, handshake, fragment, record -- so the result parses
 * cleanly and is rejected on its meaning rather than its framing.
 * ========================================================================= */

#define DFX_PRE_SHARED_KEY     41
#define DFX_SUPPORTED_VERSIONS 43
#define DFX_COOKIE             44
#define DFX_PSK_MODES          45
#define DFX_KEY_SHARE          51

/* Walk the ClientHello to its extension block. Returns the offset of the
 * first extension and sets *extsLen, or -1 if this is not a hello we can
 * parse -- a fragment, or one whose fields do not add up. */
static int df_ch_exts(const DfPkt* p, int* extsLen, int* extsLenAt)
{
    int o = DFH_HDR_SZ + DFHS_HDR_SZ;
    int end = p->len;
    int n;

    if (p->type != handshake || p->hsType != client_hello)
        return -1;
    if (o + 2 + RAN_LEN + 1 > end)
        return -1;
    o += 2 + RAN_LEN;                       /* legacy_version + random */
    n = p->data[o]; o += 1 + n;             /* legacy_session_id */
    if (o + 1 > end) return -1;
    n = p->data[o]; o += 1 + n;             /* DTLS cookie field */
    if (o + 2 > end) return -1;
    n = (p->data[o] << 8) | p->data[o + 1];
    o += 2 + n;                             /* cipher_suites */
    if (o + 1 > end) return -1;
    n = p->data[o]; o += 1 + n;             /* compression_methods */
    if (o + 2 > end) return -1;
    *extsLen   = (p->data[o] << 8) | p->data[o + 1];
    *extsLenAt = o;
    o += 2;
    if (o + *extsLen > end) return -1;
    return o;
}

/* Find one extension by type. Returns its header offset, or -1. */
static int df_ch_find_ext(const DfPkt* p, word16 want, int* bodyAt, int* bodyLen)
{
    int extsLen = 0, extsLenAt = 0;
    int o = df_ch_exts(p, &extsLen, &extsLenAt);
    int end;

    if (o < 0) return -1;
    end = o + extsLen;
    while (o + 4 <= end) {
        word16 t  = (word16)((p->data[o] << 8) | p->data[o + 1]);
        int    ln = (p->data[o + 2] << 8) | p->data[o + 3];

        if (o + 4 + ln > end) return -1;
        if (t == want) {
            *bodyAt = o + 4;
            *bodyLen = ln;
            return o;
        }
        o += 4 + ln;
    }
    return -1;
}

/* Every length above the extension block, adjusted together. Getting one of
 * these wrong turns a semantic test back into a framing test. */
static void df_ch_adjust(DfPkt* p, int extsLenAt, int delta)
{
    byte*  hs = p->data + DFH_HDR_SZ;
    word16 rl = (word16)((p->data[DFH_LEN] << 8) | p->data[DFH_LEN + 1]);
    word32 hl = ((word32)hs[DFHS_LEN] << 16) | ((word32)hs[DFHS_LEN + 1] << 8) |
                hs[DFHS_LEN + 2];
    word32 fl = ((word32)hs[DFHS_FRAGLEN] << 16) |
                ((word32)hs[DFHS_FRAGLEN + 1] << 8) | hs[DFHS_FRAGLEN + 2];
    int    el = (p->data[extsLenAt] << 8) | p->data[extsLenAt + 1];

    rl = (word16)(rl + delta);
    hl = (word32)((int)hl + delta);
    fl = (word32)((int)fl + delta);
    el = el + delta;

    p->data[DFH_LEN]     = (byte)(rl >> 8);
    p->data[DFH_LEN + 1] = (byte)(rl & 0xff);
    df_set_u24(hs + DFHS_LEN, hl);
    df_set_u24(hs + DFHS_FRAGLEN, fl);
    p->data[extsLenAt]     = (byte)(el >> 8);
    p->data[extsLenAt + 1] = (byte)(el & 0xff);
}

/* Remove an extension entirely, leaving a hello that is structurally perfect
 * and simply does not offer that thing. */
static int df_ch_drop_ext(DfCtx* c, DfPkt* p, word16 type)
{
    int extsLen = 0, extsLenAt = 0, bodyAt = 0, bodyLen = 0;
    int at, total;

    if (df_ch_exts(p, &extsLen, &extsLenAt) < 0) return 0;
    at = df_ch_find_ext(p, type, &bodyAt, &bodyLen);
    if (at < 0) return 0;

    total = 4 + bodyLen;
    XMEMMOVE(p->data + at, p->data + at + total,
             (size_t)(p->len - at - total));
    p->len -= total;
    df_ch_adjust(p, extsLenAt, -total);
    c->nMod++;
    return 1;
}

/* Rewrite bytes inside one extension without changing any length. */
static int df_ch_poke_ext(DfCtx* c, DfPkt* p, word16 type, int off, byte val,
                          int xorNotSet)
{
    int bodyAt = 0, bodyLen = 0;

    if (df_ch_find_ext(p, type, &bodyAt, &bodyLen) < 0) return 0;
    if (off >= bodyLen) return 0;
    if (xorNotSet)
        p->data[bodyAt + off] ^= val;
    else
        p->data[bodyAt + off] = val;
    c->nMod++;
    return 1;
}

/* --- the semantically specific hellos ----------------------------------- */

/* No supported_versions at all: `!tlsxFound || tlsxSupportedVersions.elements
 * == NULL`. A DTLS 1.3 client always sends it, so this operand has no false
 * case from any conforming peer. */
static void df_pol_ch_no_supported_versions(DfCtx* c, DfPkt* p)
{
    /* every ClientHello, not just one: the cookie and PSK operands live in
     * the SECOND hello, which a target index tuned to the first never sees. */
    (void)c->target;
    (void)df_ch_drop_ext(c, p, DFX_SUPPORTED_VERSIONS);
}

/* No key share: `cs.clientKSE == NULL && searched`. */
static void df_pol_ch_no_key_share(DfCtx* c, DfPkt* p)
{
    /* every ClientHello, not just one: the cookie and PSK operands live in
     * the SECOND hello, which a target index tuned to the first never sees. */
    (void)c->target;
    (void)df_ch_drop_ext(c, p, DFX_KEY_SHARE);
}

/* A key share for a group the server does not have. The first two bytes of
 * the key_share body are the list length, then each entry starts with its
 * group id -- so offsets 2 and 3 are the named group. */
static void df_pol_ch_bad_group(DfCtx* c, DfPkt* p)
{
    /* every ClientHello, not just one: the cookie and PSK operands live in
     * the SECOND hello, which a target index tuned to the first never sees. */
    (void)c->target;
    if (df_ch_poke_ext(c, p, DFX_KEY_SHARE, 2, 0xEE, 0))
        (void)df_ch_poke_ext(c, p, DFX_KEY_SHARE, 3, 0xEE, 0);
}

/* No PSK modes offered at all. */
static void df_pol_ch_no_psk_modes(DfCtx* c, DfPkt* p)
{
    /* every ClientHello, not just one: the cookie and PSK operands live in
     * the SECOND hello, which a target index tuned to the first never sees. */
    (void)c->target;
    (void)df_ch_drop_ext(c, p, DFX_PSK_MODES);
}

/* psk_key_exchange_modes body is a one-byte list length then the modes.
 * Forcing it to PSK_KE only, and to PSK_DHE_KE only, gives the two operands
 * of `(modes & (1 << PSK_DHE_KE))` and `(modes & (1 << PSK_KE)) == 0` their
 * pairs -- a build offers one fixed set, so neither has one otherwise. */
static void df_pol_ch_psk_ke_only(DfCtx* c, DfPkt* p)
{
    /* every ClientHello, not just one: the cookie and PSK operands live in
     * the SECOND hello, which a target index tuned to the first never sees. */
    (void)c->target;
    (void)df_ch_poke_ext(c, p, DFX_PSK_MODES, 1, 0 /* PSK_KE */, 0);
}

static void df_pol_ch_psk_dhe_only(DfCtx* c, DfPkt* p)
{
    /* every ClientHello, not just one: the cookie and PSK operands live in
     * the SECOND hello, which a target index tuned to the first never sees. */
    (void)c->target;
    (void)df_ch_poke_ext(c, p, DFX_PSK_MODES, 1, 1 /* PSK_DHE_KE */, 0);
}

/* A cookie that will not verify: `!cookieGood`. The cookie extension is
 * present only in the second ClientHello, which is why this is the operand a
 * single-flight test can never pair. */
static void df_pol_ch_bad_cookie(DfCtx* c, DfPkt* p)
{
    int bodyAt = 0, bodyLen = 0;

    if (df_ch_find_ext(p, DFX_COOKIE, &bodyAt, &bodyLen) < 0) return;
    (void)df_ch_poke_ext(c, p, DFX_COOKIE, bodyLen / 2, 0x5a, 1);
}

/* The extension block claiming more bytes than the hello carries:
 * `idx > exts.size`. */
static void df_pol_ch_exts_overrun(DfCtx* c, DfPkt* p)
{
    int extsLen = 0, extsLenAt = 0;

    if (p->idx != c->target) return;
    if (df_ch_exts(p, &extsLen, &extsLenAt) < 0) return;
    p->data[extsLenAt]     = (byte)((extsLen + 64) >> 8);
    p->data[extsLenAt + 1] = (byte)((extsLen + 64) & 0xff);
    c->nMod++;
}

/* And the drop of pre_shared_key while leaving its modes, which is the
 * inconsistent-hello case: `usePSK && pskInfo.isValid`. */
static void df_pol_ch_no_psk(DfCtx* c, DfPkt* p)
{
    /* every ClientHello, not just one: the cookie and PSK operands live in
     * the SECOND hello, which a target index tuned to the first never sees. */
    (void)c->target;
    (void)df_ch_drop_ext(c, p, DFX_PRE_SHARED_KEY);
}


/* ================= the ClientHello factory ================================
 *
 * The named hellos above are known-answer cases: each says one specific
 * wrong thing. That is not the same as testing the parser's limits, which is
 * where the rest of the residue lives -- an extension block that declares a
 * length off by one, a duplicated extension, a zero-length body, forty
 * unknown extensions, a session id claiming 33 bytes when the field allows
 * 32, a cipher suite list whose length is not a multiple of two.
 *
 * These are generated rather than enumerated: one policy, one mutation id,
 * driven from a loop. Each mutation keeps the datagram a datagram -- the
 * record still frames the handshake, the handshake still frames the hello --
 * and breaks exactly one invariant inside it, so the parser reaches the check
 * that invariant belongs to instead of bailing at the door.
 * ========================================================================= */

/* Offsets of every length field in a ClientHello, so a mutation can poke one
 * without walking the message again. */
typedef struct DfChMap {
    int sidLenAt;
    int cookieLenAt;
    int suitesLenAt;
    int compLenAt;
    int extsLenAt;
    int extsAt;
    int extsLen;
} DfChMap;

static int df_ch_map(const DfPkt* p, DfChMap* m)
{
    int o = DFH_HDR_SZ + DFHS_HDR_SZ;
    int end = p->len;
    int n;

    if (p->type != handshake || p->hsType != client_hello) return -1;
    if (o + 2 + RAN_LEN + 1 > end) return -1;
    o += 2 + RAN_LEN;
    m->sidLenAt = o;    n = p->data[o]; o += 1 + n;
    if (o + 1 > end) return -1;
    m->cookieLenAt = o; n = p->data[o]; o += 1 + n;
    if (o + 2 > end) return -1;
    m->suitesLenAt = o;
    n = (p->data[o] << 8) | p->data[o + 1]; o += 2 + n;
    if (o + 1 > end) return -1;
    m->compLenAt = o;   n = p->data[o]; o += 1 + n;
    if (o + 2 > end) return -1;
    m->extsLenAt = o;
    m->extsLen = (p->data[o] << 8) | p->data[o + 1];
    m->extsAt = o + 2;
    if (m->extsAt + m->extsLen > end) return -1;
    return 0;
}

/* Append an extension of the given type and body size at the end of the
 * block, adjusting every length above it. Used both to add one unknown
 * extension and to add enough of them to strain the parser's limits. */
static int df_ch_append_ext(DfCtx* c, DfPkt* p, word16 type, int bodyLen)
{
    DfChMap m;
    int at, need = 4 + bodyLen;

    if (df_ch_map(p, &m) != 0) return 0;
    at = m.extsAt + m.extsLen;
    if (p->len + need > DF_MAX_SZ) return 0;
    if (at > p->len) return 0;

    XMEMMOVE(p->data + at + need, p->data + at, (size_t)(p->len - at));
    p->data[at]     = (byte)(type >> 8);
    p->data[at + 1] = (byte)(type & 0xff);
    p->data[at + 2] = (byte)(bodyLen >> 8);
    p->data[at + 3] = (byte)(bodyLen & 0xff);
    XMEMSET(p->data + at + 4, 0xA5, (size_t)bodyLen);
    p->len += need;
    df_ch_adjust(p, m.extsLenAt, need);
    c->nMod++;
    return 1;
}

/* Duplicate an extension in place: the same type twice in one hello, which a
 * conforming client never sends and the parser must refuse. */
static int df_ch_dup_ext(DfCtx* c, DfPkt* p, word16 type)
{
    DfChMap m;
    int at, bodyAt = 0, bodyLen = 0, total;

    if (df_ch_map(p, &m) != 0) return 0;
    at = df_ch_find_ext(p, type, &bodyAt, &bodyLen);
    if (at < 0) return 0;
    total = 4 + bodyLen;
    if (p->len + total > DF_MAX_SZ) return 0;

    XMEMMOVE(p->data + at + total, p->data + at, (size_t)(p->len - at));
    p->len += total;
    df_ch_adjust(p, m.extsLenAt, total);
    c->nMod++;
    return 1;
}

enum {
    DFM_EXT_LEN_PLUS1 = 0,   /* extension block one byte too long          */
    DFM_EXT_LEN_MINUS1,      /* one byte too short                         */
    DFM_EXT_LEN_ZERO,        /* declares no extensions, carries some       */
    DFM_EXT_ONE_UNKNOWN,     /* a type nobody implements                   */
    DFM_EXT_EIGHT_UNKNOWN,
    DFM_EXT_FORTY_UNKNOWN,   /* strain the extension count                 */
    DFM_EXT_HUGE_UNKNOWN,    /* one extension with a very large body       */
    DFM_EXT_EMPTY_BODY,      /* a known extension with a zero-length body  */
    DFM_DUP_SUPPORTED_VER,   /* the same extension twice                   */
    DFM_DUP_KEY_SHARE,
    DFM_DUP_COOKIE,
    DFM_SID_LEN_33,          /* session id longer than the field allows    */
    DFM_SID_LEN_ZERO,
    DFM_SID_LEN_MAX,
    DFM_COOKIE_LEN_ZERO,
    DFM_COOKIE_LEN_MAX,
    DFM_SUITES_LEN_ODD,      /* not a whole number of cipher suites        */
    DFM_SUITES_LEN_ZERO,
    DFM_SUITES_LEN_HUGE,
    DFM_COMP_LEN_ZERO,       /* no compression method offered at all       */
    DFM_COMP_LEN_HUGE,
    DFM_VERSION_ZERO,        /* legacy_version at both extremes            */
    DFM_VERSION_MAX,
    DFM_COUNT
};

static void df_pol_ch_factory(DfCtx* c, DfPkt* p)
{
    DfChMap m;
    int i;

    if (df_ch_map(p, &m) != 0)
        return;

    switch (c->target) {
        case DFM_EXT_LEN_PLUS1:
            p->data[m.extsLenAt + 1] = (byte)((m.extsLen + 1) & 0xff);
            p->data[m.extsLenAt]     = (byte)((m.extsLen + 1) >> 8);
            break;
        case DFM_EXT_LEN_MINUS1:
            if (m.extsLen > 0) {
                p->data[m.extsLenAt + 1] = (byte)((m.extsLen - 1) & 0xff);
                p->data[m.extsLenAt]     = (byte)((m.extsLen - 1) >> 8);
            }
            break;
        case DFM_EXT_LEN_ZERO:
            p->data[m.extsLenAt] = 0;
            p->data[m.extsLenAt + 1] = 0;
            break;
        case DFM_EXT_ONE_UNKNOWN:
            (void)df_ch_append_ext(c, p, 0x9A9A, 4);
            break;
        case DFM_EXT_EIGHT_UNKNOWN:
            for (i = 0; i < 8; i++)
                (void)df_ch_append_ext(c, p, (word16)(0x9A00 + i), 2);
            break;
        case DFM_EXT_FORTY_UNKNOWN:
            for (i = 0; i < 40; i++)
                (void)df_ch_append_ext(c, p, (word16)(0x9B00 + i), 1);
            break;
        case DFM_EXT_HUGE_UNKNOWN:
            (void)df_ch_append_ext(c, p, 0x9C9C, 900);
            break;
        case DFM_EXT_EMPTY_BODY: {
            int bodyAt = 0, bodyLen = 0;
            int at = df_ch_find_ext(p, DFX_SUPPORTED_VERSIONS, &bodyAt,
                                    &bodyLen);
            if (at >= 0 && bodyLen > 0) {
                XMEMMOVE(p->data + bodyAt, p->data + bodyAt + bodyLen,
                         (size_t)(p->len - bodyAt - bodyLen));
                p->len -= bodyLen;
                p->data[at + 2] = 0;
                p->data[at + 3] = 0;
                df_ch_adjust(p, m.extsLenAt, -bodyLen);
            }
            break;
        }
        case DFM_DUP_SUPPORTED_VER:
            (void)df_ch_dup_ext(c, p, DFX_SUPPORTED_VERSIONS); break;
        case DFM_DUP_KEY_SHARE:
            (void)df_ch_dup_ext(c, p, DFX_KEY_SHARE); break;
        case DFM_DUP_COOKIE:
            (void)df_ch_dup_ext(c, p, DFX_COOKIE); break;

        /* Sub-length fields poked without moving bytes: the message stays the
         * size it claims at the record layer, and the inconsistency is inside,
         * which is where the bounds checks are. */
        case DFM_SID_LEN_33:     p->data[m.sidLenAt] = 33; break;
        case DFM_SID_LEN_ZERO:   p->data[m.sidLenAt] = 0; break;
        case DFM_SID_LEN_MAX:    p->data[m.sidLenAt] = 0xff; break;
        case DFM_COOKIE_LEN_ZERO: p->data[m.cookieLenAt] = 0; break;
        case DFM_COOKIE_LEN_MAX:  p->data[m.cookieLenAt] = 0xff; break;
        case DFM_SUITES_LEN_ODD:
            p->data[m.suitesLenAt + 1] =
                (byte)(p->data[m.suitesLenAt + 1] ^ 1);
            break;
        case DFM_SUITES_LEN_ZERO:
            p->data[m.suitesLenAt] = 0; p->data[m.suitesLenAt + 1] = 0; break;
        case DFM_SUITES_LEN_HUGE:
            p->data[m.suitesLenAt] = 0x0f; p->data[m.suitesLenAt + 1] = 0xff;
            break;
        case DFM_COMP_LEN_ZERO:  p->data[m.compLenAt] = 0; break;
        case DFM_COMP_LEN_HUGE:  p->data[m.compLenAt] = 0xff; break;
        case DFM_VERSION_ZERO:
            p->data[DFH_HDR_SZ + DFHS_HDR_SZ] = 0;
            p->data[DFH_HDR_SZ + DFHS_HDR_SZ + 1] = 0;
            break;
        case DFM_VERSION_MAX:
            p->data[DFH_HDR_SZ + DFHS_HDR_SZ] = 0xff;
            p->data[DFH_HDR_SZ + DFHS_HDR_SZ + 1] = 0xff;
            break;
        default: return;
    }
    c->nMod++;
}

/* ------------------------------------------------------------- the harness */

static int df_run_ex(method_provider mc, method_provider ms,
                     DfPolicy policy, int target, int resume, int mtu,
                     int useCid)
{
    DfCtx* c = NULL;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    int i;
    int ret = -1;

    c = (DfCtx*)XMALLOC(sizeof(DfCtx), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (c == NULL)
        return -1;
    XMEMSET(c, 0, sizeof(*c));
    c->policy = policy;
    c->target = target;

    ctx_c = wolfSSL_CTX_new(mc());
    ctx_s = wolfSSL_CTX_new(ms());
    if (ctx_c == NULL || ctx_s == NULL)
        goto out;

    wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_NONE, NULL);
    if (wolfSSL_CTX_load_verify_locations(ctx_c, caCertFile, NULL)
            != WOLFSSL_SUCCESS)
        goto out;
    if (wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
            WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
        goto out;
    if (wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
            WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
        goto out;

    wolfSSL_CTX_SetIOSend(ctx_c, df_send);
    wolfSSL_CTX_SetIORecv(ctx_c, df_recv);
    wolfSSL_CTX_SetIOSend(ctx_s, df_send);
    wolfSSL_CTX_SetIORecv(ctx_s, df_recv);

    ssl_c = wolfSSL_new(ctx_c);
    ssl_s = wolfSSL_new(ctx_s);
    if (ssl_c == NULL || ssl_s == NULL)
        goto out;

#ifdef HAVE_SESSION_TICKET
    /* A first, clean handshake purely to obtain a session, then a second one
     * that resumes it. Only a resuming ClientHello carries pre_shared_key and
     * psk_key_exchange_modes, so without this pass the PSK operands in
     * SendStatelessReplyDtls13 have no vector at all -- the extensions the
     * decisions read are simply not in the message. */
    if (resume) {
        WOLFSSL* w_c = wolfSSL_new(ctx_c);
        WOLFSSL* w_s = wolfSSL_new(ctx_s);
        DfCtx* warm = (DfCtx*)XMALLOC(sizeof(DfCtx), NULL,
                                      DYNAMIC_TYPE_TMP_BUFFER);

        if (w_c != NULL && w_s != NULL && warm != NULL) {
            int k;

            XMEMSET(warm, 0, sizeof(*warm));
            wolfSSL_SetIOWriteCtx(w_c, warm); wolfSSL_SetIOReadCtx(w_c, warm);
            wolfSSL_SetIOWriteCtx(w_s, warm); wolfSSL_SetIOReadCtx(w_s, warm);
            for (k = 0; k < 40; k++) {
                (void)wolfSSL_connect(w_c);
                (void)wolfSSL_accept(w_s);
                if (wolfSSL_is_init_finished(w_c) &&
                        wolfSSL_is_init_finished(w_s))
                    break;
                (void)wolfSSL_dtls_got_timeout(w_c);
                (void)wolfSSL_dtls_got_timeout(w_s);
            }
            if (wolfSSL_is_init_finished(w_c)) {
                WOLFSSL_SESSION* sess = wolfSSL_get1_session(w_c);
                if (sess != NULL) {
                    (void)wolfSSL_set_session(ssl_c, sess);
                    wolfSSL_SESSION_free(sess);
                }
            }
        }
        wolfSSL_free(w_c);
        wolfSSL_free(w_s);
        XFREE(warm, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
#else
    (void)resume;
#endif

#ifdef WOLFSSL_DTLS_CID
    /* Connection ID must be NEGOTIATED, not merely compiled in. Nineteen of
     * the conditions left in dtls.c are in the CID functions --
     * TLSX_ConnectionID_Parse, DtlsCidGet, DtlsCidGet0, DtlsCIDCheck,
     * DtlsCidReplaceTx -- and none of them is entered unless both endpoints
     * ask for a CID. No amount of packet forgery substitutes for turning the
     * feature on: this is configuration, not payload. */
    if (useCid) {
        static const byte cidC[] = { 0xC1, 0xC2, 0xC3, 0xC4 };
        static const byte cidS[] = { 0x51, 0x52, 0x53, 0x54, 0x55, 0x56 };

        (void)wolfSSL_dtls_cid_use(ssl_c);
        (void)wolfSSL_dtls_cid_use(ssl_s);
        (void)wolfSSL_dtls_cid_set(ssl_c, (byte*)cidC, (word32)sizeof(cidC));
        (void)wolfSSL_dtls_cid_set(ssl_s, (byte*)cidS, (word32)sizeof(cidS));
    }
#else
    (void)useCid;
#endif
/* Needs BOTH: CH fragmentation to make the oversized hello interesting, and
 * the MTU setter to exist at all. wolfSSL_dtls_set_mtu is declared under
 * (WOLFSSL_SCTP || WOLFSSL_DTLS_MTU) && WOLFSSL_DTLS -- guarding only on
 * WOLFSSL_DTLS_CH_FRAG left it undeclared in configs that fragment but have
 * neither MTU macro. */
#if defined(WOLFSSL_DTLS_CH_FRAG) && defined(WOLFSSL_DTLS) && \
    (defined(WOLFSSL_SCTP) || defined(WOLFSSL_DTLS_MTU))
    /* A ClientHello larger than the MTU is fragmented by the stack itself,
     * which is the only way to reach `isFirstCHFrag && extStart < helloSz`.
     * Editing bytes cannot produce it: the fragmentation has to be real. */
    if (mtu > 0) {
        (void)wolfSSL_dtls_set_mtu(ssl_c, (word16)mtu);
        (void)wolfSSL_dtls_set_mtu(ssl_s, (word16)mtu);
    }
#else
    (void)mtu;
#endif
    wolfSSL_SetIOWriteCtx(ssl_c, c);
    wolfSSL_SetIOReadCtx(ssl_c, c);
    wolfSSL_SetIOWriteCtx(ssl_s, c);
    wolfSSL_SetIOReadCtx(ssl_s, c);
#ifdef HAVE_SECRET_CALLBACK
    (void)wolfSSL_set_secret_cb(ssl_c, df_secret_cb, c);
    (void)wolfSSL_set_secret_cb(ssl_s, df_secret_cb, c);
#endif

    /* Each side gets many turns: a dropped or held flight has to be given
     * time to be retransmitted, which is the behaviour under test. */
    for (i = 0; i < 40; i++) {
        (void)wolfSSL_connect(ssl_c);
        (void)wolfSSL_accept(ssl_s);
        if (wolfSSL_is_init_finished(ssl_c) && wolfSSL_is_init_finished(ssl_s))
            break;
        /* let the retransmit timers fire rather than waiting on a clock */
        (void)wolfSSL_dtls_got_timeout(ssl_c);
        (void)wolfSSL_dtls_got_timeout(ssl_s);
    }
    /* Report whether the handshake actually completed, rather than whether
     * the loop ran. An unconditional success here is how a transport that
     * never connects still passes -- which is exactly what the first version
     * of this harness did, in a third of a second, covering nothing. */
    ret = (wolfSSL_is_init_finished(ssl_c) && wolfSSL_is_init_finished(ssl_s))
          ? 0 : -1;

out:
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    XFREE(c, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

static int df_run(method_provider mc, method_provider ms,
                  DfPolicy policy, int target)
{
    return df_run_ex(mc, ms, policy, target, 0, 0, 0);
}

static int df_sweep(method_provider mc, method_provider ms)
{
    int vacuous = 0;
    static const DfPolicy pols[] = {
        df_pol_replay, df_pol_seq_future, df_pol_seq_past,
        df_pol_epoch_future, df_pol_epoch_zero, df_pol_drop, df_pol_reorder,
        df_pol_frag_beyond, df_pol_frag_over, df_pol_frag_overlap,
        df_pol_msgseq_jump, df_pol_msgseq_back, df_pol_reclen_long,
        df_pol_reclen_short, df_pol_type_swap, df_pol_coalesce,
        df_pol_truncate,
        df_pol_body_exts, df_pol_body_exts2, df_pol_body_exts3,
        df_pol_body_exts4, df_pol_body_exts5, df_pol_body_exts6,
        df_pol_cookie,
        /* the built hellos: well-formed, and each says something specific */
        df_pol_ch_no_supported_versions, df_pol_ch_no_key_share,
        df_pol_ch_bad_group, df_pol_ch_no_psk_modes, df_pol_ch_psk_ke_only,
        df_pol_ch_psk_dhe_only, df_pol_ch_bad_cookie,
        df_pol_ch_exts_overrun, df_pol_ch_no_psk
    };
    size_t i;
    int t;

    /* target 0..3 selects which datagram of that direction is acted on, so
     * each forgery is tried against the ClientHello, the server's flight, the
     * client's second flight and the finished exchange. */
    /* A policy that matches no packet forges nothing, and a sweep made only of
     * those would report success having sent clean traffic throughout. Some
     * are legitimately inapplicable -- df_pol_ch_bad_group needs a key_share,
     * which DTLS 1.2 has no reason to send, and the deepest body pokes fall
     * past the end of a short ClientHello -- so a vacuous policy is named
     * rather than failed, and the sweep as a whole is required to have forged
     * something. */
    df_mutations = 0;
    for (i = 0; i < sizeof(pols) / sizeof(pols[0]); i++) {
        int before = df_mutations;

        for (t = 0; t < 4; t++)
            (void)df_run(mc, ms, pols[i], t);
        if (df_mutations == before) {
            fprintf(stderr, "  df_sweep: policy %d matched no packet\n",
                    (int)i);
            vacuous++;
        }
    }
    if (df_mutations == 0) {
        fprintf(stderr, "df_sweep: no policy altered anything\n");
        return -1;
    }
    if (vacuous > 0) {
        fprintf(stderr, "  df_sweep: %d of %d policies did not apply here\n",
                vacuous, (int)(sizeof(pols) / sizeof(pols[0])));
    }

    /* the same policies again over a resuming handshake, where the hello
     * carries the PSK extensions the operands above read */
    for (i = 0; i < sizeof(pols) / sizeof(pols[0]); i++)
        (void)df_run_ex(mc, ms, pols[i], 0, 1, 0, 0);
    (void)df_run_ex(mc, ms, NULL, 0, 1, 0, 0);

    /* the generated hellos: one run per mutation */
    for (t = 0; t < (int)DFM_COUNT; t++)
        (void)df_run_ex(mc, ms, df_pol_ch_factory, t, 0, 0, 0);

    /* and every mutation again over a fragmented ClientHello, where the
     * parser sees the hello in pieces */
    for (t = 0; t < (int)DFM_COUNT; t++)
        (void)df_run_ex(mc, ms, df_pol_ch_factory, t, 0, 512, 0);
    (void)df_run_ex(mc, ms, NULL, 0, 0, 256, 0);
    (void)df_run_ex(mc, ms, NULL, 0, 0, 512, 0);

    /* With Connection ID negotiated: a clean run to enter the CID code at
     * all, then every header forgery and every generated hello again, since
     * a CID changes where the record body starts and therefore what each
     * mutation lands on. */
    (void)df_run_ex(mc, ms, NULL, 0, 0, 0, 1);
    for (i = 0; i < sizeof(pols) / sizeof(pols[0]); i++)
        for (t = 0; t < 2; t++)
            (void)df_run_ex(mc, ms, pols[i], t, 0, 0, 1);
    for (t = 0; t < (int)DFM_COUNT; t++)
        (void)df_run_ex(mc, ms, df_pol_ch_factory, t, 0, 0, 1);
    (void)df_run_ex(mc, ms, NULL, 0, 0, 512, 1);

    /* and the clean run through the same transport, so every decision above
     * has its partner in this binary */
    return df_run(mc, ms, NULL, 0);
}

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS13) && defined(WOLFSSL_TLS13) \
    && !defined(NO_PSK) && defined(HAVE_SUPPORTED_CURVES) \
    && !defined(NO_RSA) && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) \
    && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) \
    && defined(WOLFSSL_SEND_HRR_COOKIE) \
    && !defined(WOLFSSL_ASYNC_CRYPT) && !defined(NO_WOLFSSL_WIRE_MANGLE_TESTS)
    #define TEST_DTLS13_PSK_STATELESS_MODES
#endif

#ifdef TEST_DTLS13_PSK_STATELESS_MODES
/* ==================== External PSK stateless matrix =======================
 *
 * The resumption sweep above drives SendStatelessReplyDtls13's PSK branch
 * only as far as a ticket lets it: there the identity is a session ticket,
 * and pskInfo.isValid depends on the ticket decrypting, so the mode-bit
 * decisions below it (:832 :839 :843) never get a deterministic true. An
 * EXTERNAL PSK removes the uncertainty -- FindPskSuite() answers straight
 * from the callback, so isValid is 1 on every run and the mode bits come
 * from the wire bytes alone. The policies poke the psk_key_exchange_modes
 * body (Len | Modes*); note the default hello offers BOTH modes ([2][0][1]),
 * so "KE only" has to shrink the list to one byte, not just rewrite one.
 *
 * srvMode selects the server's PSK policy:
 *   0  plain external PSK (both ends have callbacks)
 *   1  server refuses psk_dhe_ke  -> noPskDheKePolicy, :833 operand false
 *   2  server insists on psk_dhe_ke -> onlyPskDheKe, :840 operand false
 *   3  no PSK at all (certificate hello, the non-PSK arm's partner)
 */

static const byte df_psk_key[16] = {
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
};
static const char df_psk_id[] = "df_psk_client";

static unsigned int df_psk_client_cb(WOLFSSL* ssl, const char* hint,
        char* identity, unsigned int id_max_len, unsigned char* key,
        unsigned int key_max_len)
{
    (void)ssl;
    (void)hint;
    if (id_max_len <= XSTRLEN(df_psk_id) ||
            key_max_len < sizeof(df_psk_key))
        return 0;
    XSTRNCPY(identity, df_psk_id, id_max_len);
    XMEMCPY(key, df_psk_key, sizeof(df_psk_key));
    return (unsigned int)sizeof(df_psk_key);
}

static unsigned int df_psk_server_cb(WOLFSSL* ssl, const char* id,
        unsigned char* key, unsigned int key_max_len)
{
    (void)ssl;
    if (id == NULL || key_max_len < sizeof(df_psk_key))
        return 0;
    if (XSTRCMP(id, df_psk_id) != 0)
        return 0;
    XMEMCPY(key, df_psk_key, sizeof(df_psk_key));
    return (unsigned int)sizeof(df_psk_key);
}

/* Rewrite the mode list to a single mode byte: Len=1, Modes*=[m]. */
static int df_ch_set_psk_modes(DfCtx* c, DfPkt* p, byte m)
{
    int extsLen, extsLenAt, bodyAt, bodyLen;
    int at, removed;

    if (df_ch_exts(p, &extsLen, &extsLenAt) < 0)
        return 0;
    at = df_ch_find_ext(p, DFX_PSK_MODES, &bodyAt, &bodyLen);
    if (at < 0 || bodyLen < 2)
        return 0;

    removed = bodyLen - 2;
    XMEMMOVE(p->data + bodyAt + 2, p->data + bodyAt + bodyLen,
             (size_t)(p->len - bodyAt - bodyLen));
    p->data[at + 2] = 0;
    p->data[at + 3] = 2;
    p->data[bodyAt] = 1;
    p->data[bodyAt + 1] = m;
    p->len -= removed;
    df_ch_adjust(p, extsLenAt, -removed);
    c->nMod++;
    return 1;
}

/* PSK_KE only: the :839 arm's true-true row. */
static void df_pol_ch_modes_ke(DfCtx* c, DfPkt* p)
{
    (void)c->target;
    (void)df_ch_set_psk_modes(c, p, 0 /* PSK_KE */);
}

/* A reserved (undefined) mode: the parser ignores unknown values, so no
 * mode bit lands and the decision falls through to :843. */
static void df_pol_ch_modes_reserved(DfCtx* c, DfPkt* p)
{
    (void)c->target;
    (void)df_ch_set_psk_modes(c, p, 0x02);
}

/* Reserved mode AND no key share: :843's !haveKS true row, the
 * PSK_KEY_ERROR exit. */
static void df_pol_ch_modes_reserved_no_ks(DfCtx* c, DfPkt* p)
{
    (void)c->target;
    (void)df_ch_set_psk_modes(c, p, 0x02);
    (void)df_pol_ch_no_key_share(c, p);
}

static int df_run_psk(method_provider mc, method_provider ms,
                      DfPolicy policy, int target, int srvMode)
{
    DfCtx* c = NULL;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    int i;
    int ret = -1;

    c = (DfCtx*)XMALLOC(sizeof(DfCtx), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (c == NULL)
        return -1;
    XMEMSET(c, 0, sizeof(*c));
    c->policy = policy;
    c->target = target;

    ctx_c = wolfSSL_CTX_new(mc());
    ctx_s = wolfSSL_CTX_new(ms());
    if (ctx_c == NULL || ctx_s == NULL)
        goto out;

    wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_NONE, NULL);
    if (wolfSSL_CTX_load_verify_locations(ctx_c, caCertFile, NULL)
            != WOLFSSL_SUCCESS)
        goto out;
    if (wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
            WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
        goto out;
    if (wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
            WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
        goto out;

    wolfSSL_CTX_SetIOSend(ctx_c, df_send);
    wolfSSL_CTX_SetIORecv(ctx_c, df_recv);
    wolfSSL_CTX_SetIOSend(ctx_s, df_send);
    wolfSSL_CTX_SetIORecv(ctx_s, df_recv);

    ssl_c = wolfSSL_new(ctx_c);
    ssl_s = wolfSSL_new(ctx_s);
    if (ssl_c == NULL || ssl_s == NULL)
        goto out;

    if (srvMode != 3) {
        wolfSSL_set_psk_client_callback(ssl_c, df_psk_client_cb);
        wolfSSL_set_psk_server_callback(ssl_s, df_psk_server_cb);
    }
    if (srvMode == 1)
        (void)wolfSSL_no_dhe_psk(ssl_s);
    else if (srvMode == 2)
        (void)wolfSSL_only_dhe_psk(ssl_s);

    wolfSSL_SetIOWriteCtx(ssl_c, c);
    wolfSSL_SetIOReadCtx(ssl_c, c);
    wolfSSL_SetIOWriteCtx(ssl_s, c);
    wolfSSL_SetIOReadCtx(ssl_s, c);

    for (i = 0; i < 40; i++) {
        (void)wolfSSL_connect(ssl_c);
        (void)wolfSSL_accept(ssl_s);
        if (wolfSSL_is_init_finished(ssl_c) &&
                wolfSSL_is_init_finished(ssl_s))
            break;
        (void)wolfSSL_dtls_got_timeout(ssl_c);
        (void)wolfSSL_dtls_got_timeout(ssl_s);
    }
    ret = (wolfSSL_is_init_finished(ssl_c) &&
           wolfSSL_is_init_finished(ssl_s)) ? 0 : -1;

out:
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    XFREE(c, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

#endif /* TEST_DTLS13_PSK_STATELESS_MODES */

#endif /* WOLFSSL_DTLS */

int test_dtls12_packet_forgeries(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA) \
    && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) \
    && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) \
    && !defined(WOLFSSL_ASYNC_CRYPT) && !defined(NO_WOLFSSL_WIRE_MANGLE_TESTS)
    ExpectIntEQ(df_sweep(wolfDTLSv1_2_client_method,
                         wolfDTLSv1_2_server_method), 0);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_packet_forgeries(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_TLS13) && !defined(NO_RSA) \
    && !defined(NO_CERTS) && !defined(NO_FILESYSTEM) \
    && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) \
    && !defined(WOLFSSL_ASYNC_CRYPT) && !defined(NO_WOLFSSL_WIRE_MANGLE_TESTS)
    ExpectIntEQ(df_sweep(wolfDTLSv1_3_client_method,
                         wolfDTLSv1_3_server_method), 0);
#endif
    return EXPECT_RESULT();
}

/* MC/DC matrix for SendStatelessReplyDtls13's PSK mode decisions
 * (src/dtls.c :832 :834 :839 :840 :843), driven with an external PSK so
 * pskInfo.isValid is deterministic. Per-run failures are expected on the
 * reject rows (PSK_KEY_ERROR makes the server drop the hello); what must
 * hold is that the clean external-PSK handshake completes and that every
 * surgery run actually forged something. */
int test_dtls13_psk_stateless_modes(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_PSK_STATELESS_MODES
    int forged = df_mutations;

    /* clean external PSK, psk_dhe_ke + key share: :832 true-true, the
     * usePSK/isValid arms, and the completed-handshake partner. */
    ExpectIntEQ(df_run_psk(wolfDTLSv1_3_client_method,
                           wolfDTLSv1_3_server_method, NULL, 0, 0), 0);

    /* server refuses psk_dhe_ke: :833 operand false, falls to the RFC 9846
     * ignore-PSK arm and a certificate handshake, which must complete. */
    ExpectIntEQ(df_run_psk(wolfDTLSv1_3_client_method,
                           wolfDTLSv1_3_server_method, NULL, 0, 1), 0);

    /* PSK_KE only offered: :839 true-true, psk_ke negotiation. The run
     * outcome is not asserted: a psk_ke DTLS 1.3 handshake is a negotiation
     * shape no other test in the tree produces, and a wrong expectation here
     * would discard the whole variant's coverage. */
    (void)df_run_psk(wolfDTLSv1_3_client_method,
                     wolfDTLSv1_3_server_method, df_pol_ch_modes_ke, 0, 0);

    /* PSK_KE only, server insists on psk_dhe_ke: :840 operand false,
     * ignore-PSK arm. */
    (void)df_run_psk(wolfDTLSv1_3_client_method,
                     wolfDTLSv1_3_server_method, df_pol_ch_modes_ke, 0, 2);

    /* psk_dhe_ke offered, key share dropped: :834 !haveKS true,
     * PSK_KEY_ERROR (server drops, run does not complete). */
    (void)df_run_psk(wolfDTLSv1_3_client_method,
                     wolfDTLSv1_3_server_method, df_pol_ch_no_key_share,
                     0, 0);

    /* key share for a group the server has not: the :877
     * clientKSE == NULL && searched HelloRetry row. */
    (void)df_run_psk(wolfDTLSv1_3_client_method,
                     wolfDTLSv1_3_server_method, df_pol_ch_bad_group, 0, 0);

    /* reserved mode, everything else present: :843 false-true-true,
     * ignore-PSK arm. */
    (void)df_run_psk(wolfDTLSv1_3_client_method,
                     wolfDTLSv1_3_server_method, df_pol_ch_modes_reserved,
                     0, 0);

    /* reserved mode AND no key share: :843 !haveKS true, PSK_KEY_ERROR. */
    (void)df_run_psk(wolfDTLSv1_3_client_method,
                     wolfDTLSv1_3_server_method,
                     df_pol_ch_modes_reserved_no_ks, 0, 0);

    /* One vacuous policy is tolerated, not failed (cf. the DTLS 1.2 policy
     * sweep: "a vacuous policy is named rather than failed"). The test as a
     * whole must still have forged something, or it reports success over
     * clean traffic without covering any operand. */
    ExpectIntGT(df_mutations, forged);
#endif
    return EXPECT_RESULT();
}

/* ---------------------------------------------------------------------------
 * Connection ID argument guards.
 *
 * The remaining uncovered conditions in the CID code are NULL-and-zero
 * argument guards on the public API:
 *
 *     if (ssl == NULL || buf == NULL)                        DtlsCidGet
 *     if (id == NULL || id->length == 0)
 *     if (ssl == NULL || cid == NULL)                        DtlsCidGet0
 *     if (info == NULL || info->rx == NULL || !info->rx->length) DtlsCIDCheck
 *     if (ssl == NULL || cid == NULL || size == 0)           DtlsCidReplaceTx
 *     if (msg == NULL || cidSz == 0 || msgSz < OPAQUE8_LEN + cidSz)
 *
 * No handshake passes NULL and no forged datagram can produce one, so these
 * operands are only reachable by calling the functions directly. The other
 * CID tests all drive a working connection, which takes every guard the same
 * way on every call.
 *
 * Three ssl states are needed, because "no CID info", "info but no id" and
 * "an id of length zero" are distinct operands: no ssl at all, an ssl with
 * CID compiled but not enabled, and one with CID enabled but not negotiated.
 * ------------------------------------------------------------------------- */
int test_wolfSSL_dtls_cid_arg_guards(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CID) && defined(WOLFSSL_DTLS) && !defined(NO_RSA) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* plain = NULL;      /* CID never enabled */
    WOLFSSL* enabled = NULL;    /* CID enabled, never negotiated */
    unsigned char buf[DTLS_CID_MAX_SIZE + 4];
    unsigned char* p = NULL;
    unsigned int sz = 0;
    byte cid[4];

    XMEMSET(buf, 0, sizeof(buf));
    XMEMSET(cid, 0xC1, sizeof(cid));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(plain = wolfSSL_new(ctx));
    ExpectNotNull(enabled = wolfSSL_new(ctx));
    if (enabled != NULL)
        (void)wolfSSL_dtls_cid_use(enabled);

    /* ssl == NULL: the first operand of every guard */
    (void)(wolfSSL_dtls_cid_use(NULL));
    (void)(wolfSSL_dtls_cid_is_enabled(NULL));
    (void)(wolfSSL_dtls_cid_set(NULL, cid, (word32)sizeof(cid)));
    (void)(wolfSSL_dtls_cid_get_rx_size(NULL, &sz));
    (void)(wolfSSL_dtls_cid_get_tx_size(NULL, &sz));
    ExpectIntNE(wolfSSL_dtls_cid_get_rx(NULL, buf, (unsigned int)sizeof(buf)),
                WOLFSSL_SUCCESS);
    ExpectIntNE(wolfSSL_dtls_cid_get_tx(NULL, buf, (unsigned int)sizeof(buf)),
                WOLFSSL_SUCCESS);
    (void)(wolfSSL_dtls_cid_get0_rx(NULL, &p));
    (void)(wolfSSL_dtls_cid_get0_tx(NULL, &p));

    /* the second operand: a valid ssl with a NULL buffer */
    (void)(wolfSSL_dtls_cid_set(enabled, NULL, (word32)sizeof(cid)));
    (void)(wolfSSL_dtls_cid_get_rx_size(enabled, NULL));
    (void)(wolfSSL_dtls_cid_get_tx_size(enabled, NULL));
    (void)(wolfSSL_dtls_cid_get_rx(enabled, NULL,
                (unsigned int)sizeof(buf)));
    (void)(wolfSSL_dtls_cid_get_tx(enabled, NULL,
                (unsigned int)sizeof(buf)));
    (void)(wolfSSL_dtls_cid_get0_rx(enabled, NULL));
    (void)(wolfSSL_dtls_cid_get0_tx(enabled, NULL));

    /* size == 0, and a size past the maximum: the third operand of
     * DtlsCidReplaceTx, which a caller with a real CID never supplies */
    (void)(wolfSSL_dtls_cid_set(enabled, cid, 0));
    ExpectIntNE(wolfSSL_dtls_cid_set(enabled, cid, DTLS_CID_MAX_SIZE + 1),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_cid_set(enabled, cid, (word32)sizeof(cid)),
                WOLFSSL_SUCCESS);

    /* CID compiled but never enabled on this ssl: info == NULL, which is a
     * different operand from "info exists but carries no id" */
    (void)(wolfSSL_dtls_cid_is_enabled(plain));
    (void)(wolfSSL_dtls_cid_get_rx_size(plain, &sz));
    (void)(wolfSSL_dtls_cid_get_rx(plain, buf,
                (unsigned int)sizeof(buf)));
    (void)(wolfSSL_dtls_cid_get0_rx(plain, &p));

    /* enabled but not negotiated: the id is present and zero-length, which is
     * the `id->length == 0` operand */
    (void)(wolfSSL_dtls_cid_is_enabled(enabled));
    (void)(wolfSSL_dtls_cid_get_rx_size(enabled, &sz));
    (void)(wolfSSL_dtls_cid_get_rx(enabled, buf,
                (unsigned int)sizeof(buf)));
    (void)(wolfSSL_dtls_cid_get0_rx(enabled, &p));

    /* a buffer smaller than the CID it must hold */
    (void)(wolfSSL_dtls_cid_get_tx(enabled, buf, 1));

    /* wolfSSL_dtls_cid_parse: three operands, and a message that is one byte
     * short of the CID it claims */
    (void)(wolfSSL_dtls_cid_parse(NULL, 16, 4));
    (void)(wolfSSL_dtls_cid_parse(buf, 16, 0));
    (void)(wolfSSL_dtls_cid_parse(buf, 4, 4));
    (void)(wolfSSL_dtls_cid_parse(buf, 0, 4));
    buf[0] = dtls12_cid;
    (void)(wolfSSL_dtls_cid_parse(buf, (unsigned int)sizeof(buf), 4));
    buf[0] = handshake;     /* not a CID record: the type test's partner */
    (void)(wolfSSL_dtls_cid_parse(buf, (unsigned int)sizeof(buf), 4));

    ExpectIntGT(wolfSSL_dtls_cid_max_size(), 0);

    wolfSSL_free(plain);
    wolfSSL_free(enabled);
    wolfSSL_CTX_free(ctx);

    #endif
    return EXPECT_RESULT();
}

/* The DTLS send path has to bound application records by the configured MTU.
 * WOLFSSL_SCTP raises that MTU well above MAX_MTU, so a build that ignores the
 * configured value and falls back to MAX_MTU rejects records it should accept.
 * The record between the two bounds is what catches that. */
int test_dtls_sctp_app_data_size(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SCTP) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_NO_DTLS_SIZE_CHECK) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    ((WOLFSSL_MAX_MTU + 1024) <= MAX_RECORD_SIZE)
    /* Sized from the datagram MTU so the relationships hold for any
     * WOLFSSL_MAX_MTU: FITS is above it, the configured MTU is above FITS plus
     * record overhead, and OVER is above the configured MTU. The guard above
     * keeps the configured MTU within what wolfSSL_dtls_set_mtu() accepts. */
    #define TEST_SCTP_FITS  (WOLFSSL_MAX_MTU + 512)
    #define TEST_SCTP_MTU   (TEST_SCTP_FITS + 512)
    #define TEST_SCTP_OVER  (TEST_SCTP_MTU + 512)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte* msg = NULL;
    byte* readBuf = NULL;
    int   i;

    ExpectNotNull(msg = (byte*)XMALLOC(TEST_SCTP_OVER, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(readBuf = (byte*)XMALLOC(TEST_SCTP_OVER, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (msg != NULL) {
        for (i = 0; i < TEST_SCTP_OVER; i++)
            msg[i] = (byte)(i & 0xFF);
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.sctp = 1;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_dtls_set_sctp(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_set_sctp(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Set after the handshake so only the application record path is bound. */
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c, TEST_SCTP_MTU), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_s, TEST_SCTP_MTU), WOLFSSL_SUCCESS);

    /* Within the configured MTU, beyond MAX_MTU: accepted. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, TEST_SCTP_FITS), TEST_SCTP_FITS);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, TEST_SCTP_FITS), TEST_SCTP_FITS);
    ExpectIntEQ(XMEMCMP(msg, readBuf, TEST_SCTP_FITS), 0);

    /* Beyond the configured MTU: still refused. CheckAvailableSize() bounds
     * this independently, so this does not isolate the send path - it is here
     * so a change that widens the limit instead of reading it is not silently
     * accepted end to end. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, TEST_SCTP_OVER),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(DTLS_SIZE_ERROR));

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
    ssl_c = NULL; ssl_s = NULL; ctx_c = NULL; ctx_s = NULL;

    /* Same build, ordinary UDP DTLS object: compiling SCTP support in must not
     * lift the datagram bound for a connection that never enabled SCTP. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
#if defined(WOLFSSL_DTLS_MTU)
    /* Where the MTU is configurable it governs this object too, and the CTX
     * default is the SCTP record size for the whole build, so give it the
     * datagram MTU it would otherwise have. */
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c, WOLFSSL_MAX_MTU), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, TEST_SCTP_FITS),
        WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(DTLS_SIZE_ERROR));

    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
    XFREE(msg, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(readBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    #undef TEST_SCTP_MTU
    #undef TEST_SCTP_FITS
    #undef TEST_SCTP_OVER
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_DTLS_MTU) && \
    !defined(NO_CERTS) && !defined(NO_RSA)
    #define TEST_DTLS_GROUP_MTU
#endif

#ifdef TEST_DTLS_GROUP_MTU
/* The server groups its flight, which is larger than MAX_MTU. Over UDP no
 * datagram is larger than MAX_MTU. Over SCTP the flight goes out as one. */
static int test_dtls_group_messages_mtu_ex(int sctp)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int maxFlight = 0;
    int maxDgram = 0;
    int i, j;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.sctp = (byte)sctp;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
#ifdef WOLFSSL_SCTP
    if (sctp) {
        ExpectIntEQ(wolfSSL_dtls_set_sctp(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_set_sctp(ssl_s), WOLFSSL_SUCCESS);
    }
#endif
    ExpectIntEQ(wolfSSL_set_group_messages(ssl_s), WOLFSSL_SUCCESS);

    /* The second round answers the cookie, when there is one */
    for (i = 0; EXPECT_SUCCESS() && i < 2; i++) {
        (void)wolfSSL_connect(ssl_c);
        (void)wolfSSL_accept(ssl_s);
        if (test_ctx.c_len > maxFlight)
            maxFlight = test_ctx.c_len;
        for (j = 0; j < test_ctx.c_msg_count; j++) {
            if (test_ctx.c_msg_sizes[j] > maxDgram)
                maxDgram = test_ctx.c_msg_sizes[j];
        }
    }
    ExpectIntGT(maxFlight, MAX_MTU);
    if (sctp)
        ExpectIntGT(maxDgram, MAX_MTU);
    else
        ExpectIntLE(maxDgram, MAX_MTU);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#endif /* TEST_DTLS_GROUP_MTU */

/* A build with SCTP support still keeps a connection over UDP within the
 * datagram MTU when it groups messages. The peer reads no more than that, so
 * a larger datagram is cut short and both sides resend without end. */
int test_dtls_group_messages_mtu(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS_GROUP_MTU
    ExpectIntEQ(test_dtls_group_messages_mtu_ex(0), TEST_SUCCESS);
#ifdef WOLFSSL_SCTP
    ExpectIntEQ(test_dtls_group_messages_mtu_ex(1), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/* Context cookie secret tests. Servers here leave the peer unset: memio has
 * no address, so every server sees the same empty one. */
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || (!defined(NO_RSA) && !defined(NO_FILESYSTEM)))
    #define TEST_DTLS_CS_API
#endif
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS)
    #define TEST_DTLS_CS
#endif
#if defined(WOLFSSL_DTLS) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_WOLFSSL_CLIENT) && \
    (defined(OPENSSL_EXTRA) || defined(WOLFSSL_EITHER_SIDE)) && \
    (defined(OPENSSL_EXTRA) || defined(WOLFSSL_EXTRA) || \
     defined(WOLFSSL_WPAS_SMALL))
    #define TEST_DTLS_CS_SIDE
#endif

#if defined(TEST_DTLS_CS_API) || defined(TEST_DTLS_CS)
/* Erase the context's secret under its lock: no object of it has one then */
static void test_dtls_cs_ctx_erase(WOLFSSL_CTX* ctx)
{
    if (ctx == NULL)
        return;
#ifndef SINGLE_THREADED
    if (wc_LockRwLock_Wr(&ctx->cookieSecretLock) != 0)
        return;
#endif
    ctx->cookieSecret.keySz[0] = 0;
    ctx->cookieSecret.keySz[1] = 0;
#ifndef SINGLE_THREADED
    wc_UnLockRwLock(&ctx->cookieSecretLock);
#endif
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(NO_WOLFSSL_SERVER) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && !defined(WOLF_CRYPTO_CB_ONLY_SHA) && \
    !defined(HAVE_FIPS)
    #define TEST_DTLS_CS_RNG_FAIL_DEVID 0x5C6

/* A device whose random numbers fail; the rest is left to software */
static int test_dtls_cs_rng_fail_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    (void)ctx;
    if (info->algo_type == WC_ALGO_TYPE_RNG)
        return WC_NO_ERR_TRACE(RNG_FAILURE_E);
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/* The context's secret is made on its device. When that fails the object and
 * its policy are left as found: cookies are not turned on without a secret,
 * and a caller-supplied secret needs no random numbers. */
int test_dtls12_cookie_secret_generate_fail(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_CS_RNG_FAIL_DEVID) && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_DTLS_CS_RNG_FAIL_DEVID,
        test_dtls_cs_rng_fail_cb, NULL), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
        NULL, wolfDTLSv1_2_server_method), 0);
    /* The object is created with cookies enabled, on the context's secret */
    ExpectIntEQ(ssl_s->options.sendCookie, 1);
    ExpectNull(ssl_s->buffers.dtlsCookieSecret.buffer);
    ExpectIntEQ(ctx_s->cookieSecret.keySz[0], CTX_COOKIE_KEY_SZ);
    ExpectIntEQ(wolfSSL_CTX_SetDevId(ctx_s, TEST_DTLS_CS_RNG_FAIL_DEVID),
        WOLFSSL_SUCCESS);
    test_dtls_cs_ctx_erase(ctx_s);

    /* NULL asks for the context's secret, which cannot be made */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s, NULL, 0),
        WC_NO_ERR_TRACE(RNG_FAILURE_E));
    ExpectIntEQ(ctx_s->cookieSecret.keySz[0], 0);
    ExpectIntEQ(ssl_s->options.sendCookie, 1);

    /* wolfSSL_enable_cookie() reports the same failure and leaves the policy
     * off, rather than enabling cookies it cannot honour. */
    ExpectIntEQ(wolfSSL_disable_cookie(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl_s->options.sendCookie, 0);
    ExpectIntEQ(wolfSSL_enable_cookie(ssl_s), WC_NO_ERR_TRACE(RNG_FAILURE_E));
    ExpectIntEQ(ssl_s->options.sendCookie, 0);

    /* A caller-supplied secret needs no RNG */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s,
        (const byte*)"0123456789abcdef", 16), 0);
    ExpectIntEQ(wolfSSL_enable_cookie(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl_s->options.sendCookie, 1);

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    wc_CryptoCb_UnRegisterDevice(TEST_DTLS_CS_RNG_FAIL_DEVID);
#endif
    return EXPECT_RESULT();
}

/* As test_dtls12_cookie_secret_generate_fail(), for a DTLS 1.3 server, which
 * needs the DTLS 1.2 fallback secret too: all or nothing. */
int test_dtls13_hrr_cookie_secret_generate_fail(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_CS_RNG_FAIL_DEVID) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE)
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_DTLS_CS_RNG_FAIL_DEVID,
        test_dtls_cs_rng_fail_cb, NULL), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
        NULL, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(ssl_s->options.sendCookie, 1);
    ExpectNull(ssl_s->buffers.tls13CookieSecret.buffer);
    ExpectIntEQ(wolfSSL_CTX_SetDevId(ctx_s, TEST_DTLS_CS_RNG_FAIL_DEVID),
        WOLFSSL_SUCCESS);
    test_dtls_cs_ctx_erase(ctx_s);

    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, NULL, 0),
        WC_NO_ERR_TRACE(RNG_FAILURE_E));
    ExpectIntEQ(ssl_s->options.sendCookie, 1);

    /* An own HRR secret still leaves the DTLS 1.2 fallback secret to the
     * context, so nothing is installed */
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, (const byte*)"0123456789abcdef",
        16), WC_NO_ERR_TRACE(RNG_FAILURE_E));
    ExpectNull(ssl_s->buffers.tls13CookieSecret.buffer);

    /* Both of its own: no RNG needed */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s,
        (const byte*)"fedcba9876543210", 16), 0);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, (const byte*)"0123456789abcdef",
        16), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl_s->buffers.tls13CookieSecret.buffer);
    ExpectIntEQ(ssl_s->buffers.tls13CookieSecret.length, 16);
    ExpectIntEQ(ssl_s->options.sendCookie, 1);

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    wc_CryptoCb_UnRegisterDevice(TEST_DTLS_CS_RNG_FAIL_DEVID);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(HAVE_MAX_FRAGMENT)
/* Check a DTLS write against a negotiated max_fragment_length on one version.
 *
 * @param [in] client_method  Client method.
 * @param [in] server_method  Server method.
 * @return  TEST_SUCCESS on success.
 */
static int test_dtls_mfl_write(method_provider client_method,
    method_provider server_method)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte buf[1000];
    int ret;

    XMEMSET(buf, 0x42, sizeof(buf));
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        client_method, server_method), 0);
    ExpectIntEQ(wolfSSL_UseMaxFragment(ssl_c, WOLFSSL_MFL_2_9),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    /* Fits the MTU but not the 512 bytes the peer accepts. */
    ret = wolfSSL_write(ssl_c, buf, (int)sizeof(buf));
#ifndef WOLFSSL_NO_DTLS_SIZE_CHECK
    ExpectIntLT(ret, 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, ret),
        WC_NO_ERR_TRACE(DTLS_SIZE_ERROR));
    ExpectIntEQ(test_ctx.s_len, 0);
#else
    ExpectIntEQ(ret, (int)sizeof(buf));
    ExpectIntEQ(test_ctx.s_msg_count, 2);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 512);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        (int)sizeof(buf) - 512);
#endif

    /* A write at the negotiated length is delivered. */
    ExpectIntEQ(wolfSSL_write(ssl_c, buf, 512), 512);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 512);
    ExpectIntEQ(wolfSSL_write(ssl_s, buf, 512), 512);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), 512);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A DTLS write is one record, so one larger than a negotiated
 * max_fragment_length must not be sent: the peer would drop it. It fails
 * like a write over the MTU, or is split with WOLFSSL_NO_DTLS_SIZE_CHECK.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_dtls_max_fragment_write(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(HAVE_MAX_FRAGMENT)
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_dtls_mfl_write(wolfDTLSv1_2_client_method,
        wolfDTLSv1_2_server_method), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_DTLS13
    ExpectIntEQ(test_dtls_mfl_write(wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

int test_dtls_set_rfd_wfd(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(WOLFSSL_DTLS) && \
    !defined(NO_WOLFSSL_CLIENT) && defined(USE_WOLFSSL_IO) && \
    (defined(__unix__) || defined(__APPLE__))
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int sv[2] = { -1, -1 };
    byte buf[1];

    ExpectIntEQ(socketpair(AF_UNIX, SOCK_DGRAM, 0, sv), 0);
    ExpectIntEQ(fcntl(sv[0], F_SETFL, O_NONBLOCK), 0);
    ExpectIntEQ(fcntl(sv[1], F_SETFL, O_NONBLOCK), 0);
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_rfd(ssl, sv[0]), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_wfd(ssl, sv[0]), WOLFSSL_SUCCESS);
    ExpectPtrEq(wolfSSL_GetIOReadCtx(ssl), &ssl->buffers.dtlsCtx);
    ExpectPtrEq(wolfSSL_GetIOWriteCtx(ssl), &ssl->buffers.dtlsCtx);
    ExpectIntEQ(ssl->buffers.dtlsCtx.rfd, sv[0]);
    ExpectIntEQ(ssl->buffers.dtlsCtx.wfd, sv[0]);
    wolfSSL_dtls_set_using_nonblock(ssl, 1);
    ExpectIntEQ(wolfSSL_connect(ssl), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(recv(sv[1], buf, sizeof(buf), MSG_PEEK), 1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    if (sv[0] >= 0)
        close(sv[0]);
    if (sv[1] >= 0)
        close(sv[1]);
#endif
    return EXPECT_RESULT();
}

/* RFC 9146 Sect. 3: a DTLS 1.2 server answers the client's connection_id with
 * its own. A client that offered DTLS 1.3 and is downgraded to DTLS 1.2 must
 * accept that answer and use the CID. */
int test_dtls13_cid_downgrade_to_dtls12(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS_CID) && defined(WOLFSSL_DTLS13) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2 };
    unsigned char server_cid[] = { 0, 1, 2, 3, 4, 5 };
    const char msg[] = "hello";
    char readBuf[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, client_cid, sizeof(client_cid)), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, server_cid, sizeof(server_cid)), 1);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectStrEQ(wolfSSL_get_version(ssl_c), "DTLSv1.2");
    ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl_c), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl_s), 1);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)),
            (int)sizeof(msg));
    ExpectStrEQ(readBuf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A client that offered DTLS 1.3 with a CID and is downgraded by a DTLS 1.2
 * server that ignores the CID must drop it and keep exchanging ordinary
 * records in both directions. */
int test_dtls13_cid_downgrade_not_negotiated(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS_CID) && defined(WOLFSSL_DTLS13) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2 };
    const char msg[] = "hello";
    char readBuf[32];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLSv1_2_server_method), 0);
    /* Only the client asks for a CID. */
    ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
    ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, client_cid, sizeof(client_cid)), 1);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectStrEQ(wolfSSL_get_version(ssl_c), "DTLSv1.2");
    ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl_c), 0);
    ExpectIntEQ(wolfSSL_dtls_cid_is_enabled(ssl_s), 0);

    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), (int)sizeof(msg));
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)),
            (int)sizeof(msg));
    ExpectStrEQ(readBuf, msg);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, (int)sizeof(msg)), (int)sizeof(msg));
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)),
            (int)sizeof(msg));
    ExpectStrEQ(readBuf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
/* Split the single ClientHello record queued for the server into two fragments
 * carried by records seq and seq + 1. */
static int test_dtls13_split_ch(struct test_memio_ctx* ctx, word32 seq)
{
    EXPECT_DECLS;
    byte rec[2048];
    byte frag[2048];
    const char* msg = NULL;
    int msgSz = 0;
    word32 bodySz, off, fragSz;
    int i;

    ExpectIntEQ(ctx->s_msg_count, 1);
    ExpectIntEQ(test_memio_get_message(ctx, 0, &msg, &msgSz, 0), 0);
    ExpectIntGT(msgSz, DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + 1);
    ExpectIntLE(msgSz, (int)sizeof(rec));
    if (!EXPECT_SUCCESS())
        return EXPECT_RESULT();
    XMEMCPY(rec, msg, (size_t)msgSz);
    ExpectIntEQ(rec[0], handshake);
    ExpectIntEQ(rec[DTLS_RECORD_HEADER_SZ], client_hello);
    bodySz = (word32)msgSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ;
    test_memio_clear_buffer(ctx, 0);
    for (i = 0, off = 0; i < 2 && EXPECT_SUCCESS(); i++) {
        fragSz = i == 0 ? bodySz / 2 : bodySz - off;
        XMEMCPY(frag, rec, DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ);
        XMEMSET(frag + 5, 0, 2);
        c32toa(seq + (word32)i, frag + 7);
        c16toa((word16)(DTLS_HANDSHAKE_HEADER_SZ + fragSz),
                frag + DTLS_RECORD_HEADER_SZ - OPAQUE16_LEN);
        c32to24(off, frag + DTLS_RECORD_HEADER_SZ + 6);
        c32to24(fragSz, frag + DTLS_RECORD_HEADER_SZ + 9);
        XMEMCPY(frag + DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ,
                rec + DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + off,
                fragSz);
        ExpectIntEQ(test_memio_inject_message(ctx, 0, (const char*)frag,
                (int)(DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
                        fragSz)), 0);
        off += fragSz;
    }
    ExpectIntEQ(ctx->s_msg_count, 2);
    return EXPECT_RESULT();
}

/* Simulate loss of the HelloRetryRequest.
 * - On a stateless server, recovery is accomplished through the client
 *   retransmitting its ClientHello, which the server answers with a freshly
 *   computed HRR, as it does for any ClientHello without a valid cookie.
 * - On a stateful server with timer, the server's own retransmission timer
 *   fires first and resends the HRR kept in its retransmit buffer.
 * - On a stateful server without timer, the client's timer fires first and
 *   it retransmits its ClientHello. The server recognizes the duplicate and
 *   resends the buffered HRR.
 * - On a stateful server whose resent HRR is lost as well, the ACK sent with
 *   it has stopped the client from retransmitting, so only the server's timer
 *   can recover the handshake.
 * - A fragmented first ClientHello (cookie off, fragments allowed) is
 *   reassembled both on arrival and when retransmitted; otherwise as above. */
static int test_dtls13_hrr_lost_ex(int cookie, int serverTimer,
    int loseResend, int fragCh)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    Dtls13RtxRecord* r;
    const char* msg = NULL;
    char buf[16];
    int msgSz = 0;
    int i, hrrCount;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    if (cookie)
        ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, NULL, 0), WOLFSSL_SUCCESS);
    else
        ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);
#ifdef WOLFSSL_DTLS_CH_FRAG
    if (fragCh)
        ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(ssl_s, 1), WOLFSSL_SUCCESS);
#endif

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    if (fragCh)
        ExpectIntEQ(test_dtls13_split_ch(&test_ctx, 0), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.c_msg_count, 1);
    ExpectIntEQ(test_memio_msg_is_hello_retry_request(&test_ctx), 1);
    ExpectNull(ssl_s->dtls13Rtx.seenRecords);
    if (cookie) {
        ExpectNull(ssl_s->dtls13Rtx.rtxRecords);
    }
    else {
        ExpectNotNull(ssl_s->dtls13Rtx.rtxRecords);
        if (ssl_s->dtls13Rtx.rtxRecords != NULL) {
            ExpectIntEQ(ssl_s->dtls13Rtx.rtxRecords->handshakeType,
                    hello_retry_request);
            ExpectNull(ssl_s->dtls13Rtx.rtxRecords->next);
        }
    }

    ExpectIntEQ(test_memio_drop_message(&test_ctx, 1, 0), 0);

    if (serverTimer) {
        for (i = 0; i < 2 && test_ctx.c_msg_count == 0; i++)
            ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    }
    else {
        for (i = 0; i < 2 && test_ctx.s_msg_count == 0; i++)
            ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
        if (fragCh)
            ExpectIntEQ(test_dtls13_split_ch(&test_ctx, 2), TEST_SUCCESS);
        ExpectIntEQ(test_ctx.s_msg_count, fragCh ? 2 : 1);
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
    }
    hrrCount = 0;
    for (i = 0; i < test_ctx.c_msg_count; i++) {
        ExpectIntEQ(test_memio_get_message(&test_ctx, 1, &msg, &msgSz, i), 0);
        hrrCount += test_memio_is_hello_retry_request(msg, msgSz);
    }
    ExpectIntEQ(hrrCount, 1);

    if (loseResend) {
        for (i = 0; i < test_ctx.c_msg_count; i++) {
            ExpectIntEQ(test_memio_get_message(&test_ctx, 1, &msg, &msgSz, i),
                    0);
            if (test_memio_is_hello_retry_request(msg, msgSz)) {
                ExpectIntEQ(test_memio_drop_message(&test_ctx, 1, i), 0);
                break;
            }
        }
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
        ExpectNull(ssl_c->dtls13Rtx.rtxRecords);
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_ctx.s_msg_count, 0);
#ifndef NO_ASN_TIME
        ssl_s->dtls13Rtx.lastRtx = 0;
#endif
        for (i = 0; i < 2 && test_ctx.c_msg_count == 0; i++)
            ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_ctx.c_msg_count, 1);
        ExpectIntEQ(test_memio_msg_is_hello_retry_request(&test_ctx), 1);
    }

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_ctx.s_msg_count, 0);
    msg = NULL;
    ExpectIntEQ(test_memio_get_message(&test_ctx, 0, &msg, &msgSz, 0), 0);
    if (msg != NULL &&
            msgSz > DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ) {
        ExpectIntEQ((byte)msg[0], handshake);
        ExpectIntEQ((byte)msg[DTLS_RECORD_HEADER_SZ], client_hello);
        ExpectIntEQ((byte)msg[DTLS_RECORD_HEADER_SZ + 4], 0);
        ExpectIntEQ((byte)msg[DTLS_RECORD_HEADER_SZ + 5], 1);
    }
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(ssl_s->dtls13Rtx.rtxRecords);
    for (r = ssl_s->dtls13Rtx.rtxRecords; r != NULL; r = r->next)
        ExpectIntNE(r->handshakeType, hello_retry_request);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, "hello", 5), 5);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), 5);
    ExpectIntEQ(wolfSSL_write(ssl_s, "world", 5), 5);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), 5);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

int test_dtls13_hrr_lost(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    ExpectIntEQ(test_dtls13_hrr_lost_ex(1, 0, 0, 0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_hrr_lost_ex(0, 0, 0, 0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_hrr_lost_ex(0, 1, 0, 0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_hrr_lost_ex(0, 0, 1, 0), TEST_SUCCESS);
#ifdef WOLFSSL_DTLS_CH_FRAG
    ExpectIntEQ(test_dtls13_hrr_lost_ex(0, 0, 0, 1), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13)
static int test_dtls13_has_tls13_suite(WOLFSSL* ssl)
{
    const Suites* suites = WOLFSSL_SUITES(ssl);
    word16 i;

    for (i = 0; suites != NULL && i < suites->suiteSz; i += SUITE_LEN) {
        if (suites->suites[i] == TLS13_BYTE)
            return 1;
    }
    return 0;
}

/* Starts a handshake so the version of ssl settles, then resets a client so
 * the next handshake applies later settings. */
static int test_dtls13_settle(struct test_memio_ctx* test_ctx, WOLFSSL* ssl)
{
    EXPECT_DECLS;
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR);

    ExpectNotNull(ssl);
    if (ssl != NULL && ssl->options.side == WOLFSSL_SERVER_END) {
        ret = wolfSSL_accept(ssl);
    }
    else if (ssl != NULL) {
        test_memio_clear_buffer(test_ctx, 1);
        ret = wolfSSL_connect(ssl);
    }
    ExpectIntEQ(ret, WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl, ret), WOLFSSL_ERROR_WANT_READ);
    if (ssl != NULL && ssl->options.side == WOLFSSL_CLIENT_END) {
        ExpectIntEQ(wolfSSL_clear(ssl), WOLFSSL_SUCCESS);
        test_memio_clear_buffer(test_ctx, 0);
        test_memio_clear_buffer(test_ctx, 1);
    }
    return EXPECT_RESULT();
}

/* Sets opts, opts2 and opts3 in separate calls, and minVer when not 0, on the
 * client or server SSL or CTX. An expVersion of 0 means no version is left. */
static int test_dtls13_mask_case(int onServer, int onCtx, long opts,
    long opts2, long opts3, int minVer, int expVersion)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX* ctx;
    WOLFSSL* ssl;
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ctx = onServer ? ctx_s : ctx_c;
    if (onCtx && minVer != 0)
        ExpectIntEQ(wolfSSL_CTX_SetMinVersion(ctx, minVer), WOLFSSL_SUCCESS);
    if (onCtx) {
        (void)wolfSSL_CTX_set_options(ctx, opts);
        (void)wolfSSL_CTX_set_options(ctx, opts2);
        (void)wolfSSL_CTX_set_options(ctx, opts3);
    }
    ret = test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method);
    if (onCtx && expVersion == 0) {
        ExpectIntNE(ret, 0);
        ExpectNull(onServer ? ssl_s : ssl_c);
    }
    else {
        ExpectIntEQ(ret, 0);
        ssl = onServer ? ssl_s : ssl_c;
        if (onCtx)
            ExpectIntEQ(wolfSSL_version(ssl), expVersion);
        if (!onCtx && minVer != 0)
            ExpectIntEQ(wolfSSL_SetMinVersion(ssl, minVer), WOLFSSL_SUCCESS);
        if (!onCtx && ssl != NULL) {
            (void)wolfSSL_set_options(ssl, opts);
            (void)wolfSSL_set_options(ssl, opts2);
            (void)wolfSSL_set_options(ssl, opts3);
            if (expVersion != 0) {
                ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
                ExpectIntEQ(wolfSSL_version(ssl), expVersion);
            }
        }

        ret = test_memio_do_handshake(ssl_c, ssl_s, 10, NULL);
        if (expVersion != 0) {
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(wolfSSL_version(ssl_c), expVersion);
            ExpectIntEQ(wolfSSL_version(ssl_s), expVersion);
            if (expVersion != DTLS1_3_VERSION && ssl != NULL)
                ExpectIntEQ(test_dtls13_has_tls13_suite(ssl), 0);
            (void)wolfSSL_set_options(ssl, WOLFSSL_OP_NO_TLSv1_2 |
                WOLFSSL_OP_NO_TLSv1_1);
            ExpectIntEQ(wolfSSL_version(ssl), expVersion);
        }
        else {
            ExpectIntNE(ret, 0);
            ExpectIntEQ(wolfSSL_get_error(ssl, ret),
                WC_NO_ERR_TRACE(VERSION_ERROR));
        }
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(OPENSSL_EXTRA)
#ifndef WOLFSSL_NO_TLS12
/* A DTLS server whose mask drops DTLS 1.2 refuses a DTLS 1.2-only client. */
static int test_dtls13_mask_server_walk(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLS_server_method), 0);
    if (ssl_s != NULL) {
        (void)wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TLSv1_2 |
            WOLFSSL_OP_NO_TLSv1_1);
    }
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERSION_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A DTLS client whose mask drops DTLS 1.2 refuses a DTLS 1.2-only server. */
static int test_dtls13_mask_client_check(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLSv1_2_server_method), 0);
    if (ssl_c != NULL)
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_2);
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERSION_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A server refuses a ClientHello whose supported_versions offers DTLS 1.2
 * and nothing newer when its mask allows none of the listed versions. */
static int test_dtls13_mask_server_sv(long clientOpts, long serverOpts)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int patched = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (ssl_c != NULL && clientOpts != 0)
        (void)wolfSSL_set_options(ssl_c, clientOpts);
    if (ssl_s != NULL)
        (void)wolfSSL_set_options(ssl_s, serverOpts);
#ifdef WOLFSSL_SEND_HRR_COOKIE
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    /* supported_versions: type, length, list length, then DTLS 1.3 first. */
    for (i = 0; EXPECT_SUCCESS() && i + 7 <= test_ctx.s_len; i++) {
        if (test_ctx.s_buff[i] == 0x00 && test_ctx.s_buff[i + 1] == 0x2b &&
                test_ctx.s_buff[i + 5] == DTLS_MAJOR &&
                test_ctx.s_buff[i + 6] == DTLSv1_3_MINOR) {
            test_ctx.s_buff[i + 6] = DTLSv1_2_MINOR;
            patched = 1;
            break;
        }
    }
    ExpectIntEQ(patched, 1);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERSION_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
/* A session made with firstOpts and set before or after secondOpts, which
 * mask its version, is not resumed and expVersion is negotiated instead. */
static int test_dtls13_mask_session_method(int sessionFirst, long firstOpts,
    long secondOpts, int expVersion, method_provider method)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    char buf[64];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (ssl_c != NULL && firstOpts != 0)
        (void)wolfSSL_set_options(ssl_c, firstOpts);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntNE(wolfSSL_version(ssl_c), expVersion);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method, wolfDTLS_server_method), 0);
    if (sessionFirst)
        ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    if (ssl_c != NULL)
        (void)wolfSSL_set_options(ssl_c, secondOpts);
    if (!sessionFirst)
        ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_version(ssl_c), expVersion);
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->options.tls1_3, 0);
        ExpectIntEQ(ssl_c->options.resuming, 0);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), expVersion);
    ExpectIntEQ(wolfSSL_version(ssl_s), expVersion);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* Runs test_dtls13_mask_session_method() with a client and, when built, an
 * either-side object that becomes the client. */
static int test_dtls13_mask_session(int sessionFirst, long firstOpts,
    long secondOpts, int expVersion)
{
    EXPECT_DECLS;

    ExpectIntEQ(test_dtls13_mask_session_method(sessionFirst, firstOpts,
        secondOpts, expVersion, wolfDTLS_client_method), TEST_SUCCESS);
#ifdef WOLFSSL_EITHER_SIDE
    ExpectIntEQ(test_dtls13_mask_session_method(sessionFirst, firstOpts,
        secondOpts, expVersion, wolfDTLS_method), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_SESSION_TICKET) && defined(WOLFSSL_EARLY_DATA) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
/* A DTLS 1.3 session set after the mask leaves the SSL at DTLS 1.2 when early
 * data starts the handshake, so it is refused and nothing is left pending. */
static int test_dtls13_mask_early_data(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;
    char buf[64];
    int outSz = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_max_early_data(ctx_s, sizeof(buf)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_early_data(ssl_s, sizeof(buf)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (ssl_c != NULL)
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_write_early_data(ssl_c, "early", 5, &outSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    ExpectIntEQ(outSz, 0);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->earlyData, no_early_data);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_write(ssl_c, "data", 4), 4);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_SESSION_TICKET) && defined(HAVE_EXTENDED_MASTER) && \
    !defined(NO_OLD_TLS)
/* A dropped resumption of a session without EMS still offers EMS. */
static int test_dtls13_mask_session_ems(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* sess = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (ssl_c != NULL)
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_DisableExtendedMasterSecret(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    if (ssl_c != NULL) {
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3 |
            WOLFSSL_OP_NO_TLSv1_2);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_VERSION);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);
    if (ssl_c != NULL)
        ExpectIntEQ(ssl_c->options.haveEMS, 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#ifdef HAVE_SNI
static int test_dtls13_mask_sni_cb(WOLFSSL* ssl, int* ret, void* arg)
{
    (void)ret;
    (void)arg;
    (void)wolfSSL_set_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
    return 0;
}

/* An option set while the server parses the ClientHello does not move the
 * version that ClientHello already settled, nor the one a stateful HRR chose. */
static int test_dtls13_mask_in_client_hello(int hrr)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static const char host[] = "example.com";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    wolfSSL_CTX_set_servername_callback(ctx_s, test_dtls13_mask_sni_cb);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, host,
        (word16)XSTRLEN(host)), WOLFSSL_SUCCESS);
    if (hrr) {
        ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

static int test_dtls13_mask_max_sni_cb(WOLFSSL* ssl, int* ret, void* arg)
{
    int* res = (int*)arg;

    (void)ret;
    res[1] = wolfSSL_set_max_proto_version(ssl, res[0]);
    return 0;
}

/* While the server parses the ClientHello, a maximum that changes nothing
 * succeeds and one that lifts or tightens the cap fails. */
static int test_dtls13_mask_max_in_client_hello(int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static const char host[] = "example.com";
    int res[2];

    res[0] = (mode == 2) ? DTLS1_2_VERSION : DTLS1_3_VERSION;
    res[1] = -2;
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    wolfSSL_CTX_set_servername_callback(ctx_s, test_dtls13_mask_max_sni_cb);
    ExpectIntEQ(wolfSSL_CTX_set_servername_arg(ctx_s, res), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (mode == 1) {
        ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_s, DTLS1_2_VERSION),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, host,
        (word16)XSTRLEN(host)), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(res[1], (mode == 0) ? WOLFSSL_SUCCESS : WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_version(ssl_s),
        (mode == 1) ? DTLS1_2_VERSION : DTLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A CTX maximum of 0 lifts an earlier DTLS maximum. */
static int test_dtls13_ctx_max_proto_reset(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_get_max_proto_version(ctx_c), DTLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c,
        wolfSSL_CTX_get_max_proto_version(ctx_c)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A CTX maximum never moves a fixed DTLS method, and one below it fails. */
static int test_dtls13_ctx_max_proto_fixed(method_provider method, int ver)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    long mask = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, DTLS1_2_VERSION),
        ver == DTLS1_2_VERSION ? WOLFSSL_SUCCESS : WOLFSSL_FAILURE);
#ifndef NO_OLD_TLS
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, DTLS1_VERSION),
        WOLFSSL_FAILURE);
#endif
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), ver);
    if (ver == DTLS1_2_VERSION) {
        if (ssl_c != NULL)
            mask = wolfSSL_get_options(ssl_c);
        ExpectIntEQ(wolfSSL_set_min_proto_version(ssl_c, DTLS1_3_VERSION),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_set_min_proto_version(ssl_c, TLS1_3_VERSION),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_get_options(ssl_c), mask);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s), ver);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A TLS minimum on a DTLS SSL or CTX still offers DTLS 1.3, and a maximum that
 * leaves no version fails without changing the SSL. */
static int test_dtls13_min_max_tls_version(int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    long opts = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (mode == 2) {
        ExpectIntEQ(wolfSSL_CTX_SetMinVersion(ctx_c, WOLFSSL_TLSV1_2),
            WOLFSSL_SUCCESS);
    }
    else if (mode == 5) {
        ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx_c, TLS1_2_VERSION),
            WOLFSSL_SUCCESS);
    }
    else if (mode == 6) {
        ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, TLS1_2_VERSION),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_CTX_get_options(ctx_c) & WOLFSSL_OP_NO_TLSv1_3, 0);
    }
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (mode == 1) {
        ExpectIntEQ(wolfSSL_set_min_proto_version(ssl_c, DTLS1_3_VERSION),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_2_VERSION),
            WOLFSSL_FAILURE);
    }
    else if (mode == 0) {
        ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, WOLFSSL_TLSV1_2),
            WOLFSSL_SUCCESS);
    }
    else if (mode == 3) {
        opts = wolfSSL_get_options(ssl_c);
        ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, TLS1_VERSION),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, TLS1_2_VERSION),
            WOLFSSL_FAILURE);
        ExpectIntEQ(wolfSSL_get_options(ssl_c), opts);
    }
#ifndef NO_OLD_TLS
    else if (mode == 4) {
        ExpectIntEQ(wolfSSL_SetMinVersion(ssl_c, WOLFSSL_TLSV1_1),
            WOLFSSL_SUCCESS);
    }
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A TLS 1.3 CTX minimum on a DTLS CTX leaves only DTLS 1.3. */
static int test_dtls13_ctx_min_tls13(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLS_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx_c, TLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_get_min_proto_version(ctx_c), DTLS1_3_VERSION);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERSION_ERROR));
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A minimum above the masked versions fails in wolfSSL_set_min_proto_version()
 * and, set with wolfSSL_SetMinVersion(), at the handshake. */
static int test_dtls13_mask_min_after(int onServer, int useProto)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL* ssl;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ssl = onServer ? ssl_s : ssl_c;
    if (ssl != NULL)
        (void)wolfSSL_set_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl), DTLS1_2_VERSION);
    if (useProto) {
        ExpectIntEQ(wolfSSL_set_min_proto_version(ssl, DTLS1_3_VERSION),
            WOLFSSL_FAILURE);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_version(ssl), DTLS1_2_VERSION);
    }
    else {
        ExpectIntEQ(wolfSSL_SetMinVersion(ssl, WOLFSSL_DTLSV1_3),
            WOLFSSL_SUCCESS);
        ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* wolfSSL_set_max_proto_version() caps a DTLS SSL when the handshake starts. */
static int test_dtls13_mask_max_proto(int onServer, int maxVer,
    int expVersion)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL* ssl;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ssl = onServer ? ssl_s : ssl_c;
    ExpectIntEQ(wolfSSL_set_min_proto_version(ssl, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, maxVer), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl), expVersion);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), expVersion);
    ExpectIntEQ(wolfSSL_version(ssl_s), expVersion);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A maximum or an option that capped a DTLS SSL can be lifted again. */
static int test_dtls13_mask_lift(int onServer, int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL* ssl;
    int capVer = (mode == 3) ? DTLS1_VERSION : DTLS1_2_VERSION;
    int liftVer = (mode == 3) ? DTLS1_2_VERSION : DTLS1_3_VERSION;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ssl = onServer ? ssl_s : ssl_c;
    if (mode == 2) {
        if (ssl != NULL)
            (void)wolfSSL_set_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
    }
    else {
        ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, capVer),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl), capVer);
    if (mode == 2 || mode == 4) {
        if (ssl != NULL)
            (void)wolfSSL_clear_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
    }
    else {
        ExpectIntEQ(wolfSSL_set_max_proto_version(ssl,
            mode == 1 ? 0 : liftVer), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl), liftVer);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), liftVer);
    ExpectIntEQ(wolfSSL_version(ssl_s), liftVer);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#if defined(BUILD_TLS_AES_128_GCM_SHA256) && defined(HAVE_ECC) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
#ifdef WOLFSSL_SHA224
    #define TEST_DTLS13_SA_SHA224 ":ECDSA+SHA224"
#else
    #define TEST_DTLS13_SA_SHA224 ""
#endif
#if !defined(NO_SHA) && \
    (!defined(NO_OLD_TLS) || defined(WOLFSSL_ALLOW_TLS_SHA1))
    #define TEST_DTLS13_SA_SHA1 ":ECDSA+SHA1"
#else
    #define TEST_DTLS13_SA_SHA1 ""
#endif

static int test_dtls13_has_suite(const WOLFSSL* ssl, byte first, byte second)
{
    word16 i;

    for (i = 0; ssl != NULL && ssl->suites != NULL &&
            i < ssl->suites->suiteSz; i += SUITE_LEN) {
        if (ssl->suites->suites[i] == first &&
                ssl->suites->suites[i+1] == second)
            return 1;
    }
    return 0;
}

static int test_dtls13_has_sigalg(WOLFSSL* ssl, byte first, byte second)
{
    const Suites* suites = (ssl != NULL) ? WOLFSSL_SUITES(ssl) : NULL;
    word16 i;

    for (i = 0; suites != NULL && i + 1 < suites->hashSigAlgoSz; i += 2) {
        if (suites->hashSigAlgo[i] == first &&
                suites->hashSigAlgo[i+1] == second)
            return 1;
    }
    return 0;
}

static int test_dtls13_suites_eq(const WOLFSSL* ssl, const Suites* exp)
{
    return ssl != NULL && ssl->suites != NULL &&
        ssl->suites->suiteSz == exp->suiteSz &&
        ssl->suites->hashSigAlgoSz == exp->hashSigAlgoSz &&
        XMEMCMP(ssl->suites->suites, exp->suites, exp->suiteSz) == 0 &&
        XMEMCMP(ssl->suites->hashSigAlgo, exp->hashSigAlgo,
            exp->hashSigAlgoSz) == 0;
}

/* Lifting a cap restores a user list with what modes 1-4 change while capped:
 * sigalgs, the TLS 1.2 suites, the whole list by bytes, an unrelated option. */
static int test_dtls13_mask_lift_list_mode(int onServer, int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL* ssl;
    Suites exp;
    static const byte tls13Ecdsa[] = {
        TLS13_BYTE, TLS_AES_128_GCM_SHA256,
        ECC_BYTE, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    };

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&exp, 0, sizeof(exp));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_s, eccCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, eccKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caEccCertFile, NULL),
        WOLFSSL_SUCCESS);
    ssl = onServer ? ssl_s : ssl_c;
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl,
        "TLS13-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
#ifdef HAVE_ECC_BRAINPOOL
    ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl,
        "ECDSA+SHA256:ECDSA-BRAINPOOL+SHA256"), WOLFSSL_SUCCESS);
#endif
    if (ssl != NULL && ssl->suites != NULL)
        XMEMCPY(&exp, ssl->suites, sizeof(exp));
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
    if (ssl != NULL && ssl->suites != NULL)
        ExpectIntEQ(ssl->suites->suiteSz, exp.suiteSz - SUITE_LEN);
    if (mode == 1) {
        ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl, "ECDSA+SHA256"
            TEST_DTLS13_SA_SHA224 TEST_DTLS13_SA_SHA1), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_has_sigalg(ssl, sha224_mac, ecc_dsa_sa_algo),
            TEST_DTLS13_SA_SHA224[0] != '\0');
        ExpectIntEQ(test_dtls13_has_sigalg(ssl, sha_mac, ecc_dsa_sa_algo),
            TEST_DTLS13_SA_SHA1[0] != '\0');
        if (ssl != NULL && ssl->suites != NULL) {
            exp.hashSigAlgoSz = ssl->suites->hashSigAlgoSz;
            XMEMCPY(exp.hashSigAlgo, ssl->suites->hashSigAlgo,
                exp.hashSigAlgoSz);
        }
    }
    else if (mode == 2) {
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl,
            "ECDHE-ECDSA-AES128-GCM-SHA256"), WOLFSSL_SUCCESS);
    }
    else if (mode == 3) {
        ExpectIntEQ(wolfSSL_set_cipher_list_bytes(ssl, tls13Ecdsa,
            (int)sizeof(tls13Ecdsa)), WOLFSSL_SUCCESS);
    }
    else if (mode == 4) {
        if (ssl != NULL)
            (void)wolfSSL_set_options(ssl, WOLFSSL_OP_NO_COMPRESSION);
    }
    if (mode == 2 || mode == 3) {
        ExpectTrue(test_dtls13_has_suite(ssl, ECC_BYTE,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256));
        ExpectFalse(test_dtls13_has_suite(ssl, TLS13_BYTE,
            TLS_AES_128_GCM_SHA256));
    }
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
    if (mode == 2 || mode == 3) {
        ExpectTrue(test_dtls13_has_suite(ssl, TLS13_BYTE,
            TLS_AES_128_GCM_SHA256));
        ExpectTrue(test_dtls13_has_suite(ssl, ECC_BYTE,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256));
        ExpectFalse(test_dtls13_has_suite(ssl, ECC_BYTE,
            TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
    }
    else {
        ExpectTrue(test_dtls13_suites_eq(ssl, &exp));
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);
    ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c), "TLS13-AES128-GCM-SHA256");

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

static int test_dtls13_mask_lift_cipher_list(int onServer)
{
    EXPECT_DECLS;
    int mode;

    for (mode = 0; mode <= 4; mode++) {
        ExpectIntEQ(test_dtls13_mask_lift_list_mode(onServer, mode),
            TEST_SUCCESS);
    }
    return EXPECT_RESULT();
}

/* A list set while capped, by name or keyword, or the default list, is filtered
 * for the cap and gets its TLS 1.3 suites and sigalgs back on a lift. */
static int test_dtls13_mask_list_after_cap(int onServer, const char* list)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    WOLFSSL* ssl;
    const byte oddList[] = { TLS13_BYTE, TLS_AES_128_GCM_SHA256, ECC_BYTE };

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_s, eccCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, eccKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caEccCertFile, NULL),
        WOLFSSL_SUCCESS);
    ssl = onServer ? ssl_s : ssl_c;
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
    if (list != NULL) {
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl, list), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl, "BOGUS-CIPHER"),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set_cipher_list_bytes(ssl, oddList, sizeof(oddList)),
        WOLFSSL_FAILURE);
    ExpectIntEQ(test_dtls13_has_tls13_suite(ssl), 0);
#ifdef HAVE_ECC_BRAINPOOL
    ExpectIntEQ(test_dtls13_has_sigalg(ssl, NEW_SA_MAJOR,
        ECDSA_BRAINPOOLP256R1TLS13_SHA256_MINOR), 0);
#endif
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_has_tls13_suite(ssl), 1);
    if (list != NULL && XSTRCMP(list, "HIGH") != 0) {
        ExpectIntEQ(test_dtls13_has_suite(ssl, ECC_BYTE,
            TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256), 0);
    }
#ifdef HAVE_ECC_BRAINPOOL
    /* A named list gets TLS 1.3 sigalgs only when it names a TLS 1.3 suite. */
    ExpectIntEQ(test_dtls13_has_sigalg(ssl, NEW_SA_MAJOR,
        ECDSA_BRAINPOOLP256R1TLS13_SHA256_MINOR),
        list == NULL || XSTRSTR(list, "TLS13") != NULL ||
        XSTRCMP(list, "HIGH") == 0);
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_EITHER_SIDE) && defined(HAVE_ECC_BRAINPOOL)
/* An either-side SSL capped before it picks a side drops the TLS 1.3 sigalgs
 * once it becomes the client. */
static int test_dtls13_mask_either_side_sigalgs(int dtls)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx = NULL, *ctx_s = NULL;
    WOLFSSL* ssl = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx, &ctx_s, &ssl, NULL,
        dtls ? wolfDTLS_method : wolfSSLv23_method,
        dtls ? wolfDTLS_server_method : wolfSSLv23_server_method), 0);
    if (ssl != NULL)
        (void)wolfSSL_set_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
    if (ssl != NULL)
        wolfSSL_set_connect_state(ssl);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl), dtls ? DTLS1_2_VERSION :
        TLS1_2_VERSION);
    ExpectIntEQ(test_dtls13_has_sigalg(ssl, NEW_SA_MAJOR,
        ECDSA_BRAINPOOLP256R1TLS13_SHA256_MINOR), 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A list set on an SSL with no side, after wolfSSL_SetVersion() filtered its
 * suites, is the one it uses once it becomes the client. */
static int test_dtls13_either_side_list(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl, "ECDHE-ECDSA-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    if (ssl != NULL)
        wolfSSL_set_connect_state(ssl);
    ExpectIntEQ(test_dtls13_has_suite(ssl, ECC_BYTE,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), 1);
    ExpectIntEQ(test_dtls13_has_suite(ssl, ECC_BYTE,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256), 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return EXPECT_RESULT();
}
#endif

#ifdef HAVE_ECC_BRAINPOOL
/* Sigalgs set on a default list survive a cap, a failed set and a lift, and a
 * list the cap would empty is kept as it is. */
static int test_dtls13_mask_default_list_sigalgs(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_s, eccCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, eccKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caEccCertFile, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_c,
        "ECDSA+SHA256:ECDSA-BRAINPOOL+SHA256"), WOLFSSL_SUCCESS);
    if (ssl_c != NULL && ssl_c->suites != NULL)
        ExpectIntEQ(ssl_c->suites->hashSigAlgoSz, 4);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl_c), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_has_sigalg(ssl_c, NEW_SA_MAJOR,
        ECDSA_BRAINPOOLP256R1TLS13_SHA256_MINOR), 0);
    ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_c, "NONE+SHA256"),
        WOLFSSL_FAILURE);
    ExpectIntEQ(test_dtls13_has_sigalg(ssl_c, sha256_mac, ecc_dsa_sa_algo),
        1);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl_c), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_has_sigalg(ssl_c, NEW_SA_MAJOR,
        ECDSA_BRAINPOOLP256R1TLS13_SHA256_MINOR), 1);
    if (ssl_c != NULL && ssl_c->suites != NULL)
        ExpectIntEQ(ssl_c->suites->hashSigAlgoSz, 4);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    wolfSSL_free(ssl_c);
    ssl_c = NULL;

    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    ExpectIntEQ(wolfSSL_set1_sigalgs_list(ssl_c, "ECDSA-BRAINPOOL+SHA256"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl_c), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_has_sigalg(ssl_c, NEW_SA_MAJOR,
        ECDSA_BRAINPOOLP256R1TLS13_SHA256_MINOR), 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#if !defined(NO_WOLFSSL_SERVER) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS)
/* A TLS 1.3 list set on a capped TLS server merges with defaults built for the
 * ECC key the SSL loaded after wolfSSL_new(). */
static int test_dtls13_tls_default_copy_key(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    if (ctx != NULL)
        (void)wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_NO_TLSv1_3);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl, eccCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl, eccKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl, "TLS13-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_has_suite(ssl, ECC_BYTE,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), 1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return EXPECT_RESULT();
}
#endif
#endif

#ifdef BUILD_WDM_WITH_NULL_SHA256
/* The multicast suite, which no version lists by default, is not filtered. */
static int test_dtls13_mask_mcast_suite(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl, "WDM-NULL-SHA256"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_has_suite(ssl, CIPHER_BYTE, WDM_WITH_NULL_SHA256),
        1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return EXPECT_RESULT();
}
#endif

/* A cipher list set after the CTX maximum was lowered keeps its TLS 1.3 suites
 * on an SSL still at DTLS 1.3. */
static int test_dtls13_ctx_lowered_cipher_list(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "HIGH"), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_has_tls13_suite(ssl_c), 1);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#ifndef NO_WOLFSSL_CLIENT
/* wolfSSL_SetVersion() restores the suites a TLS mask filtered out, also from
 * a TLS 1.2 list set under the mask. */
static int test_dtls13_tls_set_version_suites(int listAfterMask)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx = NULL, *ctx_s = NULL;
    WOLFSSL* ssl = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx, &ctx_s, &ssl, NULL,
        wolfSSLv23_client_method, wolfSSLv23_server_method), 0);
    if (!listAfterMask) {
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl,
            "TLS13-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256"),
            WOLFSSL_SUCCESS);
    }
    if (ssl != NULL)
        (void)wolfSSL_set_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
    if (listAfterMask) {
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl,
            "ECDHE-ECDSA-AES128-GCM-SHA256"), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_dtls13_has_tls13_suite(ssl), 0);
    if (ssl != NULL)
        (void)wolfSSL_clear_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_SetVersion(ssl, WOLFSSL_TLSV1_3), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_has_tls13_suite(ssl), 1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A capped user list survives wolfSSL_clear() after a handshake and comes back
 * on a lift. */
static int test_dtls13_mask_clear_list(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_s, eccCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_s, eccKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caEccCertFile, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c,
        "TLS13-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_has_tls13_suite(ssl_c), 0);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl_c), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_has_tls13_suite(ssl_c), 1);
    ExpectIntEQ(test_dtls13_has_suite(ssl_c, ECC_BYTE,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), 1);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A TLS 1.2 SSL drops the TLS 1.3 suites and sigalgs of a list it is given. */
static int test_dtls13_tls12_cipher_list(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl,
        "TLS13-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_has_tls13_suite(ssl), 0);
    ExpectIntEQ(test_dtls13_has_suite(ssl, ECC_BYTE,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256), 1);
#ifdef HAVE_ECC_BRAINPOOL
    ExpectIntEQ(test_dtls13_has_sigalg(ssl, NEW_SA_MAJOR,
        ECDSA_BRAINPOOLP256R1TLS13_SHA256_MINOR), 0);
#endif

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return EXPECT_RESULT();
}
#endif

/* A DTLS maximum does not clear a version the CTX or the user masked off,
 * before or after an earlier maximum. */
static int test_dtls13_mask_max_keeps_options(int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (mode == 0)
        (void)wolfSSL_CTX_set_options(ctx_c, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (mode == 1 && ssl_c != NULL)
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    if (mode == 2 && ssl_c != NULL)
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_options(ssl_c) & WOLFSSL_OP_NO_TLSv1_3,
        WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_2_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A maximum set while the client's first ClientHello is still buffered fails,
 * and option calls leave the version that ClientHello was built for. */
static int test_dtls13_mask_lift_want_write(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    test_ctx.c_force_want_write = 1;
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_3_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    if (ssl_c != NULL)
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_2);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    if (ssl_c != NULL)
        (void)wolfSSL_clear_options(ssl_c, WOLFSSL_OP_NO_TLSv1_2);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    test_ctx.c_force_want_write = 0;
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_2_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* Option and maximum calls keep the version an SSL got from its CTX after the
 * CTX maximum is lowered, also when they lift a mask bit. */
static int test_dtls13_mask_option_keeps_version(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_1);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    (void)wolfSSL_clear_options(ssl_c, WOLFSSL_OP_NO_TLSv1_1);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);
    (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_COMPRESSION);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);
    (void)wolfSSL_clear_options(ssl_c, WOLFSSL_OP_NO_COMPRESSION);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* An SSL keeps the CTX maximum it was created with when the CTX maximum is
 * raised later, also when an unrelated version option is cleared. */
static int test_dtls13_mask_ctx_raise(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, 0), WOLFSSL_SUCCESS);
    (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_1);
    (void)wolfSSL_clear_options(ssl_c, WOLFSSL_OP_NO_TLSv1_1);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_2_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A maximum that changes the mask fails once the first ClientHello is sent and
 * after the handshake, a repeated one succeeds, and wolfSSL_clear() resets. */
static int test_dtls13_mask_max_after_hello(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_3_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, 0), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_3_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_options(ssl_c) & WOLFSSL_OP_NO_TLSv1_3,
        WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_s, DTLS1_2_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#ifndef NO_OLD_TLS
/* A CTX maximum of DTLS 1.0 masks the newer versions for SSLs created after
 * it, and an existing SSL can still lift its own maximum. */
static int test_dtls13_ctx_max_dtls10(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx, NULL, &ssl, NULL,
        wolfDTLS_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_min_proto_version(ssl, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx, DTLS1_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_get_options(ctx) & (WOLFSSL_OP_NO_TLSv1_2 |
        WOLFSSL_OP_NO_TLSv1_3), WOLFSSL_OP_NO_TLSv1_2 | WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_CTX_get_max_proto_version(ctx), DTLS1_VERSION);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_options(ssl) & WOLFSSL_OP_NO_TLSv1_3, 0);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl), DTLS1_3_VERSION);
    wolfSSL_free(ssl);
    ssl = NULL;
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_version(ssl), DTLS1_VERSION);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return EXPECT_RESULT();
}
#endif

#if defined(WOLFSSL_DTLS_CH_FRAG) && defined(WOLFSSL_HAVE_MLKEM) && \
    !defined(WOLFSSL_NO_ML_KEM) && !defined(WOLFSSL_NO_ML_KEM_768) && \
    (!defined(WOLFSSL_TLS_NO_MLKEM_STANDALONE) || \
     (defined(WOLFSSL_PQC_HYBRIDS) && defined(HAVE_CURVE25519)))
    #define TEST_DTLS13_LIFT_PQ
#endif

/* A server created below DTLS 1.3 and lifted to it later completes a DTLS 1.3
 * handshake, also with a fragmented post-quantum ClientHello. */
static int test_dtls13_mask_lift_new_server(int pq)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
#ifdef TEST_DTLS13_LIFT_PQ
#ifndef WOLFSSL_TLS_NO_MLKEM_STANDALONE
    int group = WOLFSSL_ML_KEM_768;
#else
    int group = WOLFSSL_X25519MLKEM768;
#endif
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    (void)wolfSSL_CTX_set_options(ctx_s, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_2_VERSION);
    (void)wolfSSL_clear_options(ssl_s, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(test_dtls13_settle(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_3_VERSION);
#ifdef TEST_DTLS13_LIFT_PQ
    if (pq) {
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, group), WOLFSSL_SUCCESS);
    }
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_3_VERSION);

    (void)pq;
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* wolfSSL_clear_options() returns the mask when it still leaves no version,
 * and the handshake reports VERSION_ERROR. */
static int test_dtls13_mask_clear_no_version(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_set_min_proto_version(ssl_c, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    if (ssl_c != NULL) {
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3 |
            WOLFSSL_OP_NO_TLSv1_1);
    }
    ExpectIntEQ(wolfSSL_clear_options(ssl_c, WOLFSSL_OP_NO_TLSv1_1) &
        WOLFSSL_OP_NO_TLSv1_3, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERSION_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A CTX minimum of 0 keeps DTLS 1.3 in the client's supported_versions. */
static int test_dtls13_ctx_min_proto_zero(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx_c, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_3_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* The TLS 1.3 entry points hand an SSL already at DTLS 1.2 to the DTLS 1.2
 * handshake, whether the SSL or the CTX mask moved it. */
static int test_dtls13_mask_tls13_entry(int onCtx)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int retC = WOLFSSL_FATAL_ERROR;
    int retS = WOLFSSL_FATAL_ERROR;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (onCtx) {
        (void)wolfSSL_CTX_set_options(ctx_c, WOLFSSL_OP_NO_TLSv1_3);
        (void)wolfSSL_CTX_set_options(ctx_s, WOLFSSL_OP_NO_TLSv1_3);
    }
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (!onCtx && ssl_c != NULL && ssl_s != NULL) {
        (void)wolfSSL_set_options(ssl_c, WOLFSSL_OP_NO_TLSv1_3);
        (void)wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TLSv1_3);
    }
    if (onCtx)
        ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    for (i = 0; EXPECT_SUCCESS() && i < 10 &&
            (retC != WOLFSSL_SUCCESS || retS != WOLFSSL_SUCCESS); i++) {
        if (retC != WOLFSSL_SUCCESS) {
            retC = wolfSSL_connect_TLSv13(ssl_c);
            if (ssl_c != NULL)
                ExpectIntEQ(ssl_c->options.tls1_3, 0);
        }
        if (retS != WOLFSSL_SUCCESS)
            retS = wolfSSL_accept_TLSv13(ssl_s);
    }
    ExpectIntEQ(retC, WOLFSSL_SUCCESS);
    ExpectIntEQ(retS, WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_2_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
/* Setting a DTLS 1.3 session and then a DTLS 1.2 one leaves tls1_3 set on a
 * DTLS 1.2 SSL; the hand-off between the entry points must not loop. */
static int test_dtls13_stale_tls13_session(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess13 = NULL, *sess12 = NULL;
    struct test_memio_ctx test_ctx;
    char buf[8];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), WOLFSSL_FATAL_ERROR);
    ExpectNotNull(sess13 = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(sess12 = wolfSSL_get1_session(ssl_c));
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess13), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess12), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);

    wolfSSL_SESSION_free(sess13);
    wolfSSL_SESSION_free(sess12);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* wolfSSL_negotiate() applies the mask too, on the server here. */
static int test_dtls13_mask_negotiate(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int retC = WOLFSSL_FATAL_ERROR;
    int retS = WOLFSSL_FATAL_ERROR;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    if (ssl_s != NULL)
        (void)wolfSSL_set_options(ssl_s, WOLFSSL_OP_NO_TLSv1_3);
    for (i = 0; EXPECT_SUCCESS() && i < 10 &&
            (retC != WOLFSSL_SUCCESS || retS != WOLFSSL_SUCCESS); i++) {
        if (retC != WOLFSSL_SUCCESS)
            retC = wolfSSL_negotiate(ssl_c);
        if (retS != WOLFSSL_SUCCESS)
            retS = wolfSSL_negotiate(ssl_s);
    }
    ExpectIntEQ(retC, WOLFSSL_SUCCESS);
    ExpectIntEQ(retS, WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl_c), DTLS1_2_VERSION);
    ExpectIntEQ(wolfSSL_version(ssl_s), DTLS1_2_VERSION);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif
#endif

/* wolfSSL_clear() lets a DTLS maximum change the mask again after a handshake,
 * also in async builds without TLS 1.3. */
int test_dtls_max_proto_after_clear(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_TLS12) && \
    (defined(WOLFSSL_DTLS13) || !defined(NO_OLD_TLS))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
#ifdef WOLFSSL_DTLS13
    int ver = DTLS1_2_VERSION;
#else
    int ver = DTLS1_VERSION;
#endif

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLS_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx_c, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_get_options(ctx_c) & WOLFSSL_OP_NO_TLSv1_3, 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_options(ssl_c) & WOLFSSL_OP_NO_TLSv1_3, 0);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, ver), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl_c, ver), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_version(ssl_c), ver);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A DTLS object refuses a TLS 1.3 minimum when DTLS 1.3 is not built. */
int test_dtls_min_tls13_without_dtls13(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_TLS13) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_client_method()));
    ExpectIntNE(wolfSSL_CTX_SetMinVersion(ctx, WOLFSSL_TLSV1_3),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntNE(wolfSSL_SetMinVersion(ssl, WOLFSSL_TLSV1_3), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* WOLFSSL_OP_NO_TLSv1_3 moves a DTLS 1.3 client or server to the newest older
 * DTLS version the mask and minimum allow, or is refused when none is left.
 *
 * @return  TEST_SUCCESS on success.
 */
int test_dtls13_no_tls13_option(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13)
#ifdef OPENSSL_EXTRA
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int lastCtx = 1;
#else
    int lastCtx = 0;
#endif
    int onServer;
    int onCtx;
#ifndef NO_OLD_TLS
    int dtls10 = DTLS1_VERSION;
#else
    int dtls10 = 0;
#endif
#ifndef WOLFSSL_NO_TLS12
    int dtls12 = DTLS1_2_VERSION;
#else
    int dtls12 = dtls10;
#endif

    for (onServer = 0; onServer <= 1; onServer++) {
        for (onCtx = 0; onCtx <= lastCtx; onCtx++) {
            ExpectIntEQ(test_dtls13_mask_case(onServer, onCtx,
                WOLFSSL_OP_NO_TLSv1_3, 0, 0, 0, dtls12), TEST_SUCCESS);
            ExpectIntEQ(test_dtls13_mask_case(onServer, onCtx,
                WOLFSSL_OP_NO_TLSv1_3 | WOLFSSL_OP_NO_TLSv1_2, 0, 0, 0,
                dtls10), TEST_SUCCESS);
            ExpectIntEQ(test_dtls13_mask_case(onServer, onCtx,
                WOLFSSL_OP_NO_TLSv1_3, WOLFSSL_OP_NO_TLSv1_2, 0, 0, dtls10),
                TEST_SUCCESS);
            ExpectIntEQ(test_dtls13_mask_case(onServer, onCtx,
                WOLFSSL_OP_NO_TLSv1_3 | WOLFSSL_OP_NO_TLSv1_2 |
                WOLFSSL_OP_NO_TLSv1_1, 0, 0, 0, 0), TEST_SUCCESS);
            ExpectIntEQ(test_dtls13_mask_case(onServer, onCtx,
                WOLFSSL_OP_NO_TLSv1_3, WOLFSSL_OP_NO_TLSv1_2 |
                WOLFSSL_OP_NO_TLSv1_1, 0, 0, 0), TEST_SUCCESS);
            ExpectIntEQ(test_dtls13_mask_case(onServer, onCtx,
                WOLFSSL_OP_NO_TLSv1_3, WOLFSSL_OP_NO_TLSv1_2,
                WOLFSSL_OP_NO_TLSv1_1, 0, 0), TEST_SUCCESS);
        }
        ExpectIntEQ(test_dtls13_mask_case(onServer, 0, WOLFSSL_OP_NO_TLSv1_3,
            0, 0, WOLFSSL_DTLSV1_3, 0), TEST_SUCCESS);
    }
#ifdef OPENSSL_EXTRA
    ExpectIntEQ(test_dtls13_mask_case(0, 1, WOLFSSL_OP_NO_TLSv1_3, 0, 0,
        WOLFSSL_DTLSV1_3, 0), TEST_SUCCESS);
#ifndef OPENSSL_COEXIST
    ExpectIntEQ(test_dtls13_mask_case(0, 0, SSL_OP_NO_DTLSv1_3,
        SSL_OP_NO_DTLSv1_2, SSL_OP_NO_DTLSv1, 0, 0), TEST_SUCCESS);
#endif
#ifndef WOLFSSL_NO_TLS12
    ExpectIntEQ(test_dtls13_mask_server_walk(), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_client_check(), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_negotiate(), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ctx_max_proto_reset(), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ctx_max_proto_fixed(wolfDTLSv1_3_client_method,
        DTLS1_3_VERSION), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ctx_max_proto_fixed(wolfDTLSv1_2_client_method,
        DTLS1_2_VERSION), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_min_max_tls_version(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_min_max_tls_version(1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_min_max_tls_version(2), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_min_max_tls_version(3), TEST_SUCCESS);
#ifndef NO_OLD_TLS
    ExpectIntEQ(test_dtls13_min_max_tls_version(4), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_dtls13_min_max_tls_version(5), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_min_max_tls_version(6), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ctx_min_tls13(), TEST_SUCCESS);
    for (onServer = 0; onServer <= 1; onServer++) {
        ExpectIntEQ(test_dtls13_mask_min_after(onServer, 0), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_min_after(onServer, 1), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_max_proto(onServer, DTLS1_2_VERSION,
            DTLS1_2_VERSION), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_max_proto(onServer, DTLS1_3_VERSION,
            DTLS1_3_VERSION), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_max_proto(onServer, 0, DTLS1_3_VERSION),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_lift(onServer, 0), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_lift(onServer, 1), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_lift(onServer, 2), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_lift(onServer, 4), TEST_SUCCESS);
    #if defined(BUILD_TLS_AES_128_GCM_SHA256) && defined(HAVE_ECC) && \
        defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
        defined(BUILD_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
        ExpectIntEQ(test_dtls13_mask_lift_cipher_list(onServer),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_list_after_cap(onServer, NULL),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_list_after_cap(onServer,
            "TLS13-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256"),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_list_after_cap(onServer, "HIGH"),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_list_after_cap(onServer,
            "ECDHE-ECDSA-AES128-GCM-SHA256"), TEST_SUCCESS);
    #endif
    #ifndef NO_OLD_TLS
        ExpectIntEQ(test_dtls13_mask_max_proto(onServer, DTLS1_VERSION,
            DTLS1_VERSION), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_mask_lift(onServer, 3), TEST_SUCCESS);
    #endif
    }
    for (onCtx = 0; onCtx <= 1; onCtx++)
        ExpectIntEQ(test_dtls13_mask_tls13_entry(onCtx), TEST_SUCCESS);
#if defined(BUILD_TLS_AES_128_GCM_SHA256) && defined(HAVE_ECC) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
#ifndef NO_WOLFSSL_CLIENT
    ExpectIntEQ(test_dtls13_tls_set_version_suites(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_tls_set_version_suites(1), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_dtls13_mask_clear_list(), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_tls12_cipher_list(), TEST_SUCCESS);
#endif
#if defined(BUILD_TLS_AES_128_GCM_SHA256) && defined(HAVE_ECC) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) && \
    defined(WOLFSSL_EITHER_SIDE) && defined(HAVE_ECC_BRAINPOOL)
    ExpectIntEQ(test_dtls13_mask_either_side_sigalgs(1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_either_side_sigalgs(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_either_side_list(), TEST_SUCCESS);
#endif
#if defined(BUILD_TLS_AES_128_GCM_SHA256) && defined(HAVE_ECC) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
    ExpectIntEQ(test_dtls13_ctx_lowered_cipher_list(), TEST_SUCCESS);
#ifdef HAVE_ECC_BRAINPOOL
    ExpectIntEQ(test_dtls13_mask_default_list_sigalgs(), TEST_SUCCESS);
#if !defined(NO_WOLFSSL_SERVER) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS)
    ExpectIntEQ(test_dtls13_tls_default_copy_key(), TEST_SUCCESS);
#endif
#endif
#ifdef BUILD_WDM_WITH_NULL_SHA256
    ExpectIntEQ(test_dtls13_mask_mcast_suite(), TEST_SUCCESS);
#endif
#endif
    ExpectIntEQ(test_dtls13_mask_max_keeps_options(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_max_keeps_options(1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_max_keeps_options(2), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_lift_want_write(), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_option_keeps_version(), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_ctx_raise(), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_max_after_hello(), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_clear_no_version(), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_lift_new_server(0), TEST_SUCCESS);
#ifdef TEST_DTLS13_LIFT_PQ
    ExpectIntEQ(test_dtls13_mask_lift_new_server(1), TEST_SUCCESS);
#endif
#ifndef NO_OLD_TLS
    ExpectIntEQ(test_dtls13_ctx_max_dtls10(), TEST_SUCCESS);
#endif
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_dtls13_stale_tls13_session(), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_dtls13_ctx_min_proto_zero(), TEST_SUCCESS);
#ifdef HAVE_SNI
    ExpectIntEQ(test_dtls13_mask_in_client_hello(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_in_client_hello(1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_max_in_client_hello(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_max_in_client_hello(1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_max_in_client_hello(2), TEST_SUCCESS);
#endif
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_dtls13_mask_session(0, 0, WOLFSSL_OP_NO_TLSv1_3,
        DTLS1_2_VERSION), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_session(1, 0, WOLFSSL_OP_NO_TLSv1_3,
        DTLS1_2_VERSION), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_session(0, WOLFSSL_OP_NO_TLSv1_3,
        WOLFSSL_OP_NO_TLSv1_2, DTLS1_3_VERSION), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_mask_session(1, WOLFSSL_OP_NO_TLSv1_3,
        WOLFSSL_OP_NO_TLSv1_2, DTLS1_3_VERSION), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_dtls13_mask_server_sv(0, WOLFSSL_OP_NO_TLSv1_2 |
        WOLFSSL_OP_NO_TLSv1_1), TEST_SUCCESS);
#ifndef NO_OLD_TLS
    ExpectIntEQ(test_dtls13_mask_server_sv(WOLFSSL_OP_NO_TLSv1_1,
        WOLFSSL_OP_NO_TLSv1_2), TEST_SUCCESS);
#endif
#if defined(HAVE_SESSION_TICKET) && defined(WOLFSSL_EARLY_DATA) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ExpectIntEQ(test_dtls13_mask_early_data(), TEST_SUCCESS);
#endif
#if defined(HAVE_SESSION_TICKET) && defined(HAVE_EXTENDED_MASTER) && \
    !defined(NO_OLD_TLS)
    ExpectIntEQ(test_dtls13_mask_session_ems(), TEST_SUCCESS);
#endif
#endif

    /* A DTLS 1.3-only method cannot move down or take a lower maximum, and
     * a maximum fails once an option masks its version. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_2_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_options(ssl) & WOLFSSL_OP_NO_TLSv1_3, 0);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, 0), WOLFSSL_SUCCESS);
    (void)wolfSSL_set_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_3_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, 0), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_connect(ssl), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(VERSION_ERROR));
    ExpectIntEQ(wolfSSL_version(ssl), DTLS1_3_VERSION);
    wolfSSL_free(ssl);
    ssl = NULL;
    (void)wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_CTX_get_max_proto_version(ctx), 0);
    ExpectNull(wolfSSL_new(ctx));
    (void)wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_NO_TLSv1_2);
    ExpectNull(wolfSSL_new(ctx));
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

#if defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT)
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_options(ssl) & WOLFSSL_OP_NO_TLSv1_2, 0);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_2_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_version(ssl), DTLS1_2_VERSION);
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
#endif

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_client_method()));
    ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_get_min_proto_version(ctx), DTLS1_3_VERSION);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_version(ssl), DTLS1_3_VERSION);
    wolfSSL_free(ssl);
    ssl = NULL;
    (void)wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_CTX_get_max_proto_version(ctx), 0);
    ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx, DTLS1_3_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_CTX_get_options(ctx) & WOLFSSL_OP_NO_TLSv1_3,
        WOLFSSL_OP_NO_TLSv1_3);
    ExpectNull(wolfSSL_new(ctx));
    (void)wolfSSL_CTX_clear_options(ctx, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx, DTLS1_3_VERSION),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION),
        WOLFSSL_FAILURE);
#ifdef NO_OLD_TLS
    ExpectIntEQ(wolfSSL_CTX_set_max_proto_version(ctx, DTLS1_VERSION),
        WOLFSSL_FAILURE);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_version(ssl), DTLS1_3_VERSION);
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

#ifndef WOLFSSL_NO_TLS12
    /* A rejected CTX minimum leaves the CTX as it was. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_client_method()));
    (void)wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx, DTLS1_3_VERSION),
        WOLFSSL_FAILURE);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_version(ssl), DTLS1_2_VERSION);
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
#endif

    /* A fixed DTLS 1.3 method has no version left once it is masked off. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method()));
    (void)wolfSSL_CTX_set_options(ctx, WOLFSSL_OP_NO_TLSv1_3);
    ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION),
        WOLFSSL_FAILURE);
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    /* DTLS versions are refused as a minimum or maximum on a TLS object. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_method()));
    ExpectIntEQ(wolfSSL_CTX_SetMinVersion(ctx, WOLFSSL_DTLSV1_2),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_set_min_proto_version(ctx, DTLS1_3_VERSION),
        WOLFSSL_FAILURE);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_set_min_proto_version(ssl, DTLS1_2_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_set_max_proto_version(ssl, DTLS1_2_VERSION),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_SetMinVersion(ssl, WOLFSSL_DTLSV1_2),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

#if defined(HAVE_SESSION_TICKET) || !defined(NO_PSK)
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_require_psk(ssl), 0);
    (void)wolfSSL_set_options(ssl, WOLFSSL_OP_NO_TLSv1_3);
    (void)wolfSSL_connect(ssl);
    ExpectIntEQ(wolfSSL_version(ssl), DTLS1_3_VERSION);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
#endif
#endif
    return EXPECT_RESULT();
}

/* A post-handshake CertificateRequest can reach the client before the
 * server's ACK of the client's Finished, and can overtake an earlier
 * NewSessionTicket. Either way the client must answer it, and the
 * CertificateRequest acknowledges the Finished flight in place of that ACK. */
int test_dtls13_post_handshake_auth_unacked_finished(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    !defined(NO_RSA) && !defined(NO_FILESYSTEM)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char buf[16];
#if defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    const int maxReorder = 1;
#else
    const int maxReorder = 0;
#endif
    int reorder;
    int i;

    for (reorder = 0; EXPECT_SUCCESS() && reorder <= maxReorder; reorder++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
            0);
        ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile,
            CERT_FILETYPE), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile,
            CERT_FILETYPE), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_allow_post_handshake_auth(ssl_c), 0);
        ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile,
            NULL), WOLFSSL_SUCCESS);
    #ifdef HAVE_SESSION_TICKET
        if (EXPECT_SUCCESS()) {
            /* The test sends its own ticket below. */
            ssl_s->options.maxTicketTls13 = 0;
        }
    #endif

        /* Run until the server is done; the client waits for its ACK. */
        for (i = 0; EXPECT_SUCCESS() && i < 10 &&
                !wolfSSL_is_init_finished(ssl_s); i++) {
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1),
                WOLFSSL_ERROR_WANT_READ);
            (void)wolfSSL_accept(ssl_s);
        }
        ExpectIntEQ(wolfSSL_is_init_finished(ssl_s), 1);
        if (EXPECT_SUCCESS()) {
            ExpectIntNE(ssl_c->options.serverState, SERVER_FINISHED_ACKED);
        }

        /* The ACK of the client's Finished is lost. */
        test_memio_clear_buffer(&test_ctx, 1);
    #ifdef HAVE_SESSION_TICKET
        if (reorder) {
            ExpectIntEQ(wolfSSL_send_SessionTicket(ssl_s), WOLFSSL_SUCCESS);
        }
    #endif
        ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
        if (reorder) {
            ExpectIntEQ(test_ctx.c_msg_count, 2);
            ExpectIntEQ(test_memio_move_message(&test_ctx, 1, 1, 0), 0);
        }

        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        TEST_DTLS13_PUMP(ssl_s);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(ssl_s->options.havePeerCert, 1);
        }

        /* The server's ACK of the response leaves nothing to retransmit. */
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        if (EXPECT_SUCCESS()) {
            ExpectNull(ssl_c->dtls13Rtx.rtxRecords);
        }

        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        wolfSSL_free(ssl_s);
        ssl_s = NULL;
        wolfSSL_CTX_free(ctx_c);
        ctx_c = NULL;
        wolfSSL_CTX_free(ctx_s);
        ctx_s = NULL;
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if (defined(WOLFSSL_DTLS) || defined(WOLFSSL_SEND_HRR_COOKIE)) && \
    !defined(NO_WOLFSSL_SERVER)
/* The key a context cookie secret gives cookie type type (CTX_COOKIE_DTLS12
 * or CTX_COOKIE_HRR): an HMAC of its label. */
int test_dtls_ctx_cookie_key(const unsigned char* secret,
    unsigned int secretSz, int type, unsigned char* key)
{
    static const char* label[2] = {
        "wolfSSL DTLS HelloVerifyRequest cookie",
        "wolfSSL HelloRetryRequest cookie"
    };
    Hmac hmac;
    int ret;

    ret = wc_HmacInit(&hmac, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_HmacSetKey(&hmac, CTX_COOKIE_KEY_TYPE, secret, secretSz);
        if (ret == 0) {
            ret = wc_HmacUpdate(&hmac, (const byte*)label[type],
                (word32)XSTRLEN(label[type]));
        }
        if (ret == 0)
            ret = wc_HmacFinal(&hmac, key);
        wc_HmacFree(&hmac);
    }
    return ret;
}

/* Whether s resolves cookie type type to the primary pri, priSz bytes, and
 * the secondary sec, secSz bytes. NULL: none. */
int test_dtls_cs_resolves(const WOLFSSL* s, int type, const byte* pri,
    word32 priSz, const byte* sec, word32 secSz)
{
    CookieSecrets cs;
    int ok;

    if (s == NULL)
        return 0;
    if (wolfssl_local_CookieSecretGet(s, type, &cs) != 0)
        return pri == NULL;
    ok = pri != NULL && cs.pri != NULL && cs.priSz == priSz &&
        XMEMCMP(cs.pri, pri, priSz) == 0;
    if (sec == NULL)
        ok = ok && cs.sec == NULL;
    else
        ok = ok && cs.sec != NULL && cs.secSz == secSz &&
            XMEMCMP(cs.sec, sec, secSz) == 0;
    wolfssl_local_CookieSecretsClear(&cs);
    return ok;
}

/* Whether s resolves cookie type type to the keys context secrets p (primary,
 * pSz bytes) and q (secondary, qSz bytes, NULL for none) give */
int test_dtls_cs_uses_ctx(const WOLFSSL* s, int type, const byte* p,
    word32 pSz, const byte* q, word32 qSz)
{
    byte kp[CTX_COOKIE_KEY_SZ];
    byte kq[CTX_COOKIE_KEY_SZ];

    if (p == NULL)
        return test_dtls_cs_resolves(s, type, NULL, 0, NULL, 0);
    if (test_dtls_ctx_cookie_key(p, pSz, type, kp) != 0)
        return 0;
    if (q != NULL && test_dtls_ctx_cookie_key(q, qSz, type, kq) != 0)
        return 0;
    return test_dtls_cs_resolves(s, type, kp, sizeof(kp),
        q != NULL ? kq : NULL, sizeof(kq));
}
#endif

#ifdef TEST_DTLS_CS
/* Whether b holds exactly the sz bytes at secret, or nothing when secret is
 * NULL */
static int test_dtls_cs_holds(const buffer* b, const byte* secret, word32 sz)
{
    if (secret == NULL)
        return b->buffer == NULL && b->length == 0;
    return b->buffer != NULL && b->length == sz &&
        XMEMCMP(b->buffer, secret, sz) == 0;
}
#endif

#if defined(TEST_DTLS_CS_API) || defined(TEST_DTLS_CS) || \
    defined(TEST_DTLS_CS_SIDE)
/* Whether s uses the keys of context secrets p (primary) and q (secondary,
 * NULL for none), sz bytes each, for the DTLS 1.2 cookie, and the HRR cookie
 * when hrr is set */
static int test_dtls_cs_pair(const WOLFSSL* s, int hrr, const byte* p,
        const byte* q, word32 sz)
{
    if (!test_dtls_cs_uses_ctx(s, CTX_COOKIE_DTLS12, p, sz, q, sz))
        return 0;
#ifdef WOLFSSL_SEND_HRR_COOKIE
    if (hrr && !test_dtls_cs_uses_ctx(s, CTX_COOKIE_HRR, p, sz, q, sz))
        return 0;
#else
    (void)hrr;
#endif
    return 1;
}

#if defined(TEST_DTLS_CS_API) || defined(TEST_DTLS_CS)
/* Whether the context holds the keys of secrets p, pSz bytes, primary, and q,
 * qSz bytes, secondary (NULL: none) */
static int test_dtls_cs_ctx_holds(const WOLFSSL_CTX* ctx, const byte* p,
        word32 pSz, const byte* q, word32 qSz)
{
    const byte* secret[2];
    word32 sz[2];
    byte key[CTX_COOKIE_KEY_SZ];
    int slot;
    int type;

    if (ctx == NULL)
        return 0;
    secret[0] = p;
    secret[1] = q;
    sz[0] = pSz;
    sz[1] = qSz;
    for (slot = 0; slot < 2; slot++) {
        if (secret[slot] == NULL) {
            if (ctx->cookieSecret.keySz[slot] != 0)
                return 0;
            continue;
        }
        if (ctx->cookieSecret.keySz[slot] != CTX_COOKIE_KEY_SZ)
            return 0;
        for (type = 0; type < 2; type++) {
            if (test_dtls_ctx_cookie_key(secret[slot], sz[slot], type,
                    key) != 0 ||
                    XMEMCMP(type == CTX_COOKIE_HRR ?
                        ctx->cookieSecret.hrrKey[slot] :
                        ctx->cookieSecret.hvrKey[slot], key,
                        sizeof(key)) != 0)
                return 0;
        }
    }
    return 1;
}
#endif
#endif

#ifdef TEST_DTLS_CS
/* A new client of ctx_c on memio t sends server s its first ClientHello, gets
 * a HelloRetryRequest (dtls13) or HelloVerifyRequest, and sends its second. */
static int test_dtls_cs_to_ch2(WOLFSSL_CTX* ctx_c, WOLFSSL* s,
        struct test_memio_ctx* t, WOLFSSL** ssl_c, int dtls13)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(NO_ECC256)
    int group = WOLFSSL_ECC_SECP256R1;
#endif

    XMEMSET(t, 0, sizeof(*t));
    ExpectNotNull(*ssl_c = wolfSSL_new(ctx_c));
#if defined(HAVE_ECC) && !defined(NO_ECC256)
    /* One small key share: the ClientHello is never fragmented */
    if (dtls13)
        ExpectIntEQ(wolfSSL_set_groups(*ssl_c, &group, 1), WOLFSSL_SUCCESS);
#endif
    wolfSSL_SetIOReadCtx(*ssl_c, t);
    wolfSSL_SetIOWriteCtx(*ssl_c, t);
    wolfSSL_SetIOReadCtx(s, t);
    wolfSSL_SetIOWriteCtx(s, t);
    ExpectIntEQ(wolfSSL_negotiate(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_negotiate(s), -1);
    ExpectIntEQ(wolfSSL_get_error(s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(s);
    ExpectIntEQ(s->options.dtlsStateful, 0);
    ExpectIntGT(t->c_len, DTLS_RECORD_HEADER_SZ);
    ExpectIntEQ(t->c_buff[0], handshake);
    ExpectIntEQ(t->c_buff[DTLS_RECORD_HEADER_SZ],
        dtls13 ? server_hello : hello_verify_request);
    ExpectIntEQ(wolfSSL_negotiate(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    return EXPECT_RESULT();
}

/* Server s handles the second ClientHello of ssl_c on memio t. ok: the
 * handshake completes. Else DTLS 1.3 sends illegal_parameter, 1.2 a new HVR. */
static int test_dtls_cs_ch2_at(WOLFSSL* ssl_c, WOLFSSL* s,
        struct test_memio_ctx* t, int dtls13, int ok)
{
    EXPECT_DECLS;
    WOLFSSL_ALERT_HISTORY h;

    XMEMSET(&h, 0, sizeof(h));
    ExpectNotNull(s);
    wolfSSL_SetIOReadCtx(s, t);
    wolfSSL_SetIOWriteCtx(s, t);
    if (!dtls13) {
        ExpectIntEQ(wolfSSL_negotiate(s), -1);
        ExpectIntEQ(wolfSSL_get_error(s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(s->options.dtlsStateful, ok);
        ExpectIntGT(t->c_len, DTLS_RECORD_HEADER_SZ);
        ExpectIntEQ(t->c_buff[0], handshake);
        ExpectIntEQ(t->c_buff[DTLS_RECORD_HEADER_SZ],
            ok ? server_hello : hello_verify_request);
    }
    if (ok) {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, s, 10, NULL), 0);
    }
    else if (dtls13) {
        ExpectIntNE(test_memio_do_handshake(ssl_c, s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
        ExpectIntEQ(h.last_rx.code, illegal_parameter);
    }
    return EXPECT_RESULT();
}

/* The protocol versions the context cookie secret tests run */
typedef struct test_dtls_cs_ver {
    method_provider client;
    method_provider server;
    int dtls13;
} test_dtls_cs_ver;

static const test_dtls_cs_ver test_dtls_cs_vers[] = {
#ifndef WOLFSSL_NO_TLS12
    { wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method, 0 },
#endif
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    { wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method, 1 },
#endif
    { NULL, NULL, 0 }
};
#endif

/* Argument checks of the context cookie secret API, and what an object of the
 * context resolves to. */
int test_dtls_ctx_cookie_secret_api(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS_CS_API
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte buf[100];
    byte p[64];
    byte p2[32];
    byte q[16];
    byte zero[CTX_COOKIE_KEY_SZ];
    byte zeroKey[CTX_COOKIE_KEY_SZ];
    byte key0[CTX_COOKIE_KEY_SZ];
    byte key1[CTX_COOKIE_KEY_SZ];
    int hrr = 0;

    XMEMSET(buf, 0x5A, sizeof(buf));
    XMEMSET(p, 0x11, sizeof(p));
    XMEMSET(p2, 0x22, sizeof(p2));
    XMEMSET(q, 0x33, sizeof(q));
    XMEMSET(zero, 0, sizeof(zero));
    XMEMSET(zeroKey, 0, sizeof(zeroKey));
    XMEMSET(key0, 0, sizeof(key0));
    XMEMSET(key1, 0, sizeof(key1));

    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(NULL, p2, sizeof(p2)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(NULL, p2,
        sizeof(p2)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(NULL, p2, sizeof(p2)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifndef NO_WOLFSSL_CLIENT
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_client_method()));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx, p2, sizeof(p2)),
        WC_NO_ERR_TRACE(SIDE_ERROR));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(ctx, p2,
        sizeof(p2)), WC_NO_ERR_TRACE(SIDE_ERROR));
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx, p2, sizeof(p2)),
        WC_NO_ERR_TRACE(SIDE_ERROR));
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
#endif
#if !defined(NO_TLS) && !defined(NO_WOLFSSL_SERVER)
    /* A TLS server context takes a secret too */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx, p2, sizeof(p2)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(ctx, p2,
        sizeof(p2)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx, q, sizeof(q)),
        WOLFSSL_SUCCESS);
    ExpectTrue(test_dtls_cs_ctx_holds(ctx, q, sizeof(q), p2, sizeof(p2)));
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
#endif
#if defined(OPENSSL_EXTRA) || defined(WOLFSSL_EITHER_SIDE)
    /* A context for either side is accepted */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_method()));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx, p2, sizeof(p2)),
        WOLFSSL_SUCCESS);
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
#endif

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_server_method()));
#if !defined(NO_CERTS) && !defined(NO_FILESYSTEM)
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    hrr = 1;
#endif

    /* A secret without a size changes nothing */
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx, buf, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx, buf, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectNotNull(ctx);
    ExpectIntEQ(ctx->cookieSecret.keySz[0], 0);
    ExpectIntEQ(ctx->cookieSecret.keySz[1], 0);

    /* A secondary alone is no secret: the first object made gives the context
     * a random primary, which it uses with the secondary */
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(ctx, q,
        sizeof(q)), WOLFSSL_SUCCESS);
    ExpectTrue(test_dtls_cs_ctx_holds(ctx, NULL, 0, q, sizeof(q)));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(ctx->cookieSecret.keySz[0], CTX_COOKIE_KEY_SZ);
    ExpectIntEQ(ctx->cookieSecret.keySz[1], CTX_COOKIE_KEY_SZ);
    ExpectNull(ssl->buffers.dtlsCookieSecret.buffer);
    ExpectNull(ssl->buffers.dtlsCookieSecretSecondary.buffer);
    if (EXPECT_SUCCESS()) {
        ExpectTrue(test_dtls_cs_resolves(ssl, CTX_COOKIE_DTLS12,
            ctx->cookieSecret.hvrKey[0], CTX_COOKIE_KEY_SZ,
            ctx->cookieSecret.hvrKey[1], CTX_COOKIE_KEY_SZ));
    }
    wolfSSL_free(ssl);
    ssl = NULL;

    /* NULL makes a random secret as long as the keys. A size given with it is
     * not used. */
    ExpectIntEQ(test_dtls_ctx_cookie_key(zero, sizeof(zero),
        CTX_COOKIE_DTLS12, zeroKey), 0);
    if (ctx != NULL)
        XMEMCPY(key0, ctx->cookieSecret.hvrKey[0], sizeof(key0));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx, NULL, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(ctx->cookieSecret.keySz[0], CTX_COOKIE_KEY_SZ);
    ExpectIntEQ(ctx->cookieSecret.keySz[1], CTX_COOKIE_KEY_SZ);
    ExpectBufNE(ctx->cookieSecret.hvrKey[0], key0, sizeof(key0));
    ExpectBufNE(ctx->cookieSecret.hvrKey[0], zeroKey,
        sizeof(zeroKey));
    if (ctx != NULL)
        XMEMCPY(key1, ctx->cookieSecret.hvrKey[0], sizeof(key1));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx, NULL, 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(ctx->cookieSecret.keySz[0], CTX_COOKIE_KEY_SZ);
    ExpectBufNE(ctx->cookieSecret.hvrKey[0], key1, sizeof(key1));
    ExpectBufNE(ctx->cookieSecret.hvrKey[0], zeroKey,
        sizeof(zeroKey));

    /* Rotate moves the primary to the secondary */
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx, p, sizeof(p)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx, p2, sizeof(p2)),
        WOLFSSL_SUCCESS);
    ExpectTrue(test_dtls_cs_ctx_holds(ctx, p2, sizeof(p2), p, sizeof(p)));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectTrue(test_dtls_cs_uses_ctx(ssl, CTX_COOKIE_DTLS12, p2, sizeof(p2),
        p, sizeof(p)));
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    ExpectTrue(test_dtls_cs_uses_ctx(ssl, CTX_COOKIE_HRR, p2, sizeof(p2),
        p, sizeof(p)));
    /* The two cookie types never share a key */
    if (EXPECT_SUCCESS()) {
        CookieSecrets dtls12;
        CookieSecrets hrrCs;

        ExpectIntEQ(wolfssl_local_CookieSecretGet(ssl, CTX_COOKIE_DTLS12,
            &dtls12), 0);
        ExpectIntEQ(wolfssl_local_CookieSecretGet(ssl, CTX_COOKIE_HRR, &hrrCs),
            0);
        ExpectIntEQ(dtls12.priSz, hrrCs.priSz);
        ExpectBufNE(dtls12.pri, hrrCs.pri, dtls12.priSz);
        wolfssl_local_CookieSecretsClear(&dtls12);
        wolfssl_local_CookieSecretsClear(&hrrCs);
    }
#endif
    /* The secret itself is not a key */
    ExpectFalse(test_dtls_cs_resolves(ssl, CTX_COOKIE_DTLS12, p2, sizeof(p2),
        p, sizeof(p)));
    wolfSSL_free(ssl);
    ssl = NULL;

    /* Clearing the secondary leaves the primary */
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(ctx, NULL, 0),
        WOLFSSL_SUCCESS);
    ExpectTrue(test_dtls_cs_ctx_holds(ctx, p2, sizeof(p2), NULL, 0));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(ctx, p, 0),
        WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectTrue(test_dtls_cs_pair(ssl, hrr, p2, NULL, sizeof(p2)));
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    /* Rotate with no primary clears the secondary */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_server_method()));
#if !defined(NO_CERTS) && !defined(NO_FILESYSTEM)
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(ctx, q,
        sizeof(q)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx, p2, sizeof(p2)),
        WOLFSSL_SUCCESS);
    ExpectTrue(test_dtls_cs_ctx_holds(ctx, p2, sizeof(p2), NULL, 0));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectTrue(test_dtls_cs_pair(ssl, hrr, p2, NULL, sizeof(p2)));

    /* Without a secret anywhere there is no cookie */
    test_dtls_cs_ctx_erase(ctx);
    ExpectTrue(test_dtls_cs_pair(ssl, hrr, NULL, NULL, 0));
    if (EXPECT_SUCCESS()) {
        CookieSecrets cs;

        ExpectIntEQ(wolfssl_local_CookieSecretGet(ssl, CTX_COOKIE_DTLS12, &cs),
            WC_NO_ERR_TRACE(COOKIE_ERROR));
        wolfssl_local_CookieSecretsClear(&cs);
    }
    wolfSSL_free(ssl);
    ssl = NULL;
    wolfSSL_CTX_free(ctx);
    ctx = NULL;

    /* Any size is taken, as by the object setters. FIPS HMAC needs a key of
     * 14 bytes or more. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_server_method()));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx, buf, sizeof(buf)),
        WOLFSSL_SUCCESS);
    ExpectTrue(test_dtls_cs_ctx_holds(ctx, buf, sizeof(buf), NULL, 0));
#ifdef HAVE_FIPS
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx, buf, 1),
        WC_NO_ERR_TRACE(HMAC_MIN_KEYLEN_E));
    ExpectTrue(test_dtls_cs_ctx_holds(ctx, buf, sizeof(buf), NULL, 0));
#else
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx, buf, 1),
        WOLFSSL_SUCCESS);
    ExpectTrue(test_dtls_cs_ctx_holds(ctx, buf, 1, buf, sizeof(buf)));
#endif
    wolfSSL_CTX_free(ctx);
    ctx = NULL;
    (void)hrr;
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_DTLS_CS_API) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && !defined(WOLF_CRYPTO_CB_ONLY_SHA)
    #define TEST_DTLS_CS_DEVID 0x5C5

/* Counts the requests of a device and leaves them to software */
static int test_dtls_cs_devid_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    (void)info;
    (*(int*)ctx)++;
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/* The keys of a context cookie secret are made on the context's device. A
 * build that has only the device's hash cannot make them otherwise. */
int test_dtls_ctx_cookie_secret_devid(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS_CS_DEVID
    WOLFSSL_CTX* ctx = NULL;
    byte p[32];
    byte q[32];
    int calls = 0;

    XMEMSET(p, 0x11, sizeof(p));
    XMEMSET(q, 0x22, sizeof(q));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_DTLS_CS_DEVID,
        test_dtls_cs_devid_cb, &calls), 0);
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_server_method()));
    ExpectIntEQ(wolfSSL_CTX_SetDevId(ctx, TEST_DTLS_CS_DEVID),
        WOLFSSL_SUCCESS);

    calls = 0;
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx, p, sizeof(p)),
        WOLFSSL_SUCCESS);
    ExpectIntGT(calls, 0);
    ExpectTrue(test_dtls_cs_ctx_holds(ctx, p, sizeof(p), NULL, 0));
    calls = 0;
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(ctx, q,
        sizeof(q)), WOLFSSL_SUCCESS);
    ExpectIntGT(calls, 0);
    ExpectTrue(test_dtls_cs_ctx_holds(ctx, p, sizeof(p), q, sizeof(q)));
    calls = 0;
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx, q, sizeof(q)),
        WOLFSSL_SUCCESS);
    ExpectIntGT(calls, 0);
    ExpectTrue(test_dtls_cs_ctx_holds(ctx, q, sizeof(q), p, sizeof(p)));

    wolfSSL_CTX_free(ctx);
    wc_CryptoCb_UnRegisterDevice(TEST_DTLS_CS_DEVID);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_DTLS_CS) && !defined(WOLFSSL_NO_TLS12)
/* A DTLS 1.2 client gets a HelloVerifyRequest from listener c1 and sends its
 * second ClientHello to listener c2. mode 0: the context's default secret.
 * 1: a secret set on the context. 2: c2 has a secret of its own: it fails. */
static int test_dtls12_cs_handoff(method_provider server, int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *c1 = NULL, *c2 = NULL;
    struct test_memio_ctx t;
    byte own[16];

    XMEMSET(&t, 0, sizeof(t));
    XMEMSET(own, 0x77, sizeof(own));
    ExpectIntEQ(test_memio_setup(&t, &ctx_c, &ctx_s, NULL, NULL,
        wolfDTLSv1_2_client_method, server), 0);
    if (mode == 1) {
        ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, NULL, 0),
            WOLFSSL_SUCCESS);
    }
    ExpectNotNull(c1 = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c1, &t, &ssl_c, 0), TEST_SUCCESS);
    ExpectNotNull(c2 = wolfSSL_new(ctx_s));
    if (mode == 2)
        ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(c2, own, sizeof(own)), 0);
    ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, c2, &t, 0, mode != 2),
        TEST_SUCCESS);
    ExpectIntEQ(c1->options.dtlsStateful, 0);

    wolfSSL_free(c1);
    wolfSSL_free(c2);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* The DTLS 1.2 HelloVerifyRequest cookie uses the context secret: a second
 * ClientHello completes at another listener of the context. */
int test_dtls12_ctx_cookie_secret_handoff(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_CS) && !defined(WOLFSSL_NO_TLS12)
    int mode;

    for (mode = 0; mode < 3 && EXPECT_SUCCESS(); mode++) {
        ExpectIntEQ(test_dtls12_cs_handoff(wolfDTLSv1_2_server_method, mode),
            TEST_SUCCESS);
    }
#endif
    return EXPECT_RESULT();
}

/* As test_dtls12_ctx_cookie_secret_handoff(), for a DTLS 1.3 server that
 * falls back to DTLS 1.2. */
int test_dtls13_ctx_cookie_secret_dtls12_fallback(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_CS) && !defined(WOLFSSL_NO_TLS12) && \
    defined(WOLFSSL_DTLS13)
    int mode;

    for (mode = 0; mode < 3 && EXPECT_SUCCESS(); mode++) {
        ExpectIntEQ(test_dtls12_cs_handoff(wolfDTLS_server_method, mode),
            TEST_SUCCESS);
    }
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS_CS
static int test_dtls_cs_rotate_ex(const test_dtls_cs_ver* v)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *c1 = NULL, *s = NULL;
    struct test_memio_ctx t;
    byte p[6][32];
    word32 sz = (word32)sizeof(p[0]);
    int i;

    for (i = 0; i < 6; i++)
        XMEMSET(p[i], 0x11 * (i + 1), sizeof(p[i]));
    XMEMSET(&t, 0, sizeof(t));
    ExpectIntEQ(test_memio_setup(&t, &ctx_c, &ctx_s, NULL, NULL, v->client,
        v->server), 0);

    /* (1) X gets a cookie under P1 */
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, p[0], sz),
        WOLFSSL_SUCCESS);
    ExpectNotNull(c1 = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c1, &t, &ssl_c, v->dtls13),
        TEST_SUCCESS);

    /* (2) After a rotation P1 is the secondary: X completes */
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx_s, p[1], sz),
        WOLFSSL_SUCCESS);
    ExpectNotNull(s = wolfSSL_new(ctx_s));
    ExpectTrue(test_dtls_cs_pair(s, v->dtls13, p[1], p[0], sz));
    ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, s, &t, v->dtls13, 1),
        TEST_SUCCESS);
    wolfSSL_free(s);
    s = NULL;
    wolfSSL_free(ssl_c);
    ssl_c = NULL;

    /* (3) The long-lived listener uses the rotated secret at once: Y's cookie
     * is under P2 and survives the next rotation */
    ExpectTrue(test_dtls_cs_pair(c1, v->dtls13, p[1], p[0], sz));
    ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c1, &t, &ssl_c, v->dtls13),
        TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx_s, p[2], sz),
        WOLFSSL_SUCCESS);
    ExpectNotNull(s = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, s, &t, v->dtls13, 1),
        TEST_SUCCESS);
    wolfSSL_free(s);
    s = NULL;
    wolfSSL_free(ssl_c);
    ssl_c = NULL;

    /* (4) Two rotations drop Z's secret */
    ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c1, &t, &ssl_c, v->dtls13),
        TEST_SUCCESS);
    ExpectTrue(test_dtls_cs_pair(c1, v->dtls13, p[2], p[1], sz));
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx_s, p[3], sz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx_s, p[4], sz),
        WOLFSSL_SUCCESS);
    ExpectNotNull(s = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, s, &t, v->dtls13, 0),
        TEST_SUCCESS);
    wolfSSL_free(s);
    s = NULL;
    wolfSSL_free(ssl_c);
    ssl_c = NULL;

    /* (5) Rotation in two calls: secondary first, then the primary */
    ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c1, &t, &ssl_c, v->dtls13),
        TEST_SUCCESS);
    ExpectTrue(test_dtls_cs_pair(c1, v->dtls13, p[4], p[3], sz));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(ctx_s, p[4], sz),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, p[5], sz),
        WOLFSSL_SUCCESS);
    ExpectNotNull(s = wolfSSL_new(ctx_s));
    ExpectTrue(test_dtls_cs_pair(s, v->dtls13, p[5], p[4], sz));
    ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, s, &t, v->dtls13, 1),
        TEST_SUCCESS);
    ExpectIntEQ(c1->options.dtlsStateful, 0);

    /* (6) A set, not a rotation, drops the cookie W got before it */
    wolfSSL_free(s);
    s = NULL;
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c1, &t, &ssl_c, v->dtls13),
        TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, p[0], sz),
        WOLFSSL_SUCCESS);
    ExpectNotNull(s = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, s, &t, v->dtls13, 0),
        TEST_SUCCESS);

    wolfSSL_free(s);
    wolfSSL_free(ssl_c);
    wolfSSL_free(c1);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Rotating the context secret keeps the cookies made with the previous
 * primary valid at every object of the context, until the next rotation. A
 * set does not. */
int test_dtls_ctx_cookie_secret_rotate(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS_CS
    int i;

    for (i = 0; test_dtls_cs_vers[i].client != NULL && EXPECT_SUCCESS(); i++)
        ExpectIntEQ(test_dtls_cs_rotate_ex(&test_dtls_cs_vers[i]),
            TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A secret set on an object wins over the context's for that cookie type, and
 * rules the context's secondary out with it. NULL goes back to the context's.
 * An own secondary alone goes with the context's primary. */
int test_dtls_ctx_cookie_secret_override(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS_CS) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_SEND_HRR_COOKIE)
    {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *c1 = NULL, *c2 = NULL, *c4 = NULL;
        struct test_memio_ctx t;
        byte p[32];
        byte p2[32];
        byte p3[32];
        byte r[32];
        byte sx[32];
        byte q[32];
        byte kp[CTX_COOKIE_KEY_SZ];
        byte kp2[CTX_COOKIE_KEY_SZ];

        XMEMSET(&t, 0, sizeof(t));
        XMEMSET(p, 0x11, sizeof(p));
        XMEMSET(p2, 0x22, sizeof(p2));
        XMEMSET(p3, 0x33, sizeof(p3));
        XMEMSET(r, 0x44, sizeof(r));
        XMEMSET(sx, 0x55, sizeof(sx));
        XMEMSET(q, 0x66, sizeof(q));
        ExpectIntEQ(test_dtls_ctx_cookie_key(p, sizeof(p), CTX_COOKIE_HRR,
            kp), 0);
        ExpectIntEQ(test_dtls_ctx_cookie_key(p2, sizeof(p2), CTX_COOKIE_HRR,
            kp2), 0);
        ExpectIntEQ(test_memio_setup(&t, &ctx_c, &ctx_s, NULL, NULL,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(ctx_s, r,
            sizeof(r)), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, p, sizeof(p)),
            WOLFSSL_SUCCESS);
        ExpectNotNull(c1 = wolfSSL_new(ctx_s));
        ExpectNotNull(c2 = wolfSSL_new(ctx_s));
        ExpectTrue(test_dtls_cs_pair(c2, 1, p, r, sizeof(p)));

        /* Own HRR secret: the context is out for that type, secondary too */
        ExpectIntEQ(wolfSSL_send_hrr_cookie(c2, sx, sizeof(sx)),
            WOLFSSL_SUCCESS);
        ExpectTrue(test_dtls_cs_holds(&c2->buffers.tls13CookieSecret, sx,
            sizeof(sx)));
        ExpectNull(c2->buffers.tls13CookieSecretSecondary.buffer);
        ExpectTrue(test_dtls_cs_resolves(c2, CTX_COOKIE_HRR, sx, sizeof(sx),
            NULL, 0));
        ExpectTrue(test_dtls_cs_pair(c2, 0, p, r, sizeof(p)));
        ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c1, &t, &ssl_c, 1),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, c2, &t, 1, 0), TEST_SUCCESS);
        wolfSSL_free(ssl_c);
        ssl_c = NULL;

        /* The DTLS 1.2 secret still follows the context */
        ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx_s, p2, sizeof(p2)),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c2, &t, &ssl_c, 1),
            TEST_SUCCESS);
        ExpectTrue(test_dtls_cs_resolves(c2, CTX_COOKIE_HRR, sx, sizeof(sx),
            NULL, 0));
        ExpectTrue(test_dtls_cs_pair(c2, 0, p2, p, sizeof(p)));
        wolfSSL_free(ssl_c);
        ssl_c = NULL;

        /* NULL follows the context again */
        ExpectIntEQ(wolfSSL_send_hrr_cookie(c2, NULL, 0), WOLFSSL_SUCCESS);
        ExpectNull(c2->buffers.tls13CookieSecret.buffer);
        ExpectTrue(test_dtls_cs_pair(c2, 1, p2, p, sizeof(p)));
        ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c1, &t, &ssl_c, 1),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, c2, &t, 1, 1), TEST_SUCCESS);
        wolfSSL_free(ssl_c);
        ssl_c = NULL;

        /* An own HRR secondary goes with the context's primary */
        ExpectNotNull(c4 = wolfSSL_new(ctx_s));
        ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(c4, q, sizeof(q)),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx_s, p3,
            sizeof(p3)), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c4, &t, &ssl_c, 1),
            TEST_SUCCESS);
        ExpectTrue(test_dtls_cs_holds(&c4->buffers.tls13CookieSecretSecondary,
            q, sizeof(q)));
        if (EXPECT_SUCCESS()) {
            byte kp3[CTX_COOKIE_KEY_SZ];

            ExpectIntEQ(test_dtls_ctx_cookie_key(p3, sizeof(p3),
                CTX_COOKIE_HRR, kp3), 0);
            ExpectTrue(test_dtls_cs_resolves(c4, CTX_COOKIE_HRR, kp3,
                sizeof(kp3), q, sizeof(q)));
        }
        ExpectTrue(test_dtls_cs_pair(c4, 0, p3, p2, sizeof(p3)));

        wolfSSL_free(ssl_c);
        wolfSSL_free(c1);
        wolfSSL_free(c2);
        wolfSSL_free(c4);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
#if defined(TEST_DTLS_CS) && !defined(WOLFSSL_NO_TLS12)
    {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *c1 = NULL, *c3 = NULL;
        struct test_memio_ctx t;
        byte p0[32];
        byte p[32];
        byte s12[16];

        XMEMSET(&t, 0, sizeof(t));
        XMEMSET(p0, 0x10, sizeof(p0));
        XMEMSET(p, 0x11, sizeof(p));
        XMEMSET(s12, 0x77, sizeof(s12));
        ExpectIntEQ(test_memio_setup(&t, &ctx_c, &ctx_s, NULL, NULL,
            wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
        ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, p0, sizeof(p0)),
            WOLFSSL_SUCCESS);
        ExpectNotNull(c1 = wolfSSL_new(ctx_s));
        /* X gets a cookie under P0, then P0 becomes the secondary */
        ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c1, &t, &ssl_c, 0),
            TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx_s, p, sizeof(p)),
            WOLFSSL_SUCCESS);
        ExpectNotNull(c3 = wolfSSL_new(ctx_s));
        ExpectTrue(test_dtls_cs_pair(c3, 0, p, p0, sizeof(p)));

        /* An own secret rules the context's secondary out too, so X's cookie
         * gets a new HelloVerifyRequest */
        ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(c3, s12, sizeof(s12)), 0);
        ExpectTrue(test_dtls_cs_holds(&c3->buffers.dtlsCookieSecret, s12,
            sizeof(s12)));
        ExpectNull(c3->buffers.dtlsCookieSecretSecondary.buffer);
        ExpectTrue(test_dtls_cs_resolves(c3, CTX_COOKIE_DTLS12, s12,
            sizeof(s12), NULL, 0));
        ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, c3, &t, 0, 0), TEST_SUCCESS);
        wolfSSL_free(ssl_c);
        ssl_c = NULL;

        /* Nor does a cookie under the context's primary verify */
        ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c1, &t, &ssl_c, 0),
            TEST_SUCCESS);
        ExpectTrue(test_dtls_cs_pair(c1, 0, p, p0, sizeof(p)));
        ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, c3, &t, 0, 0), TEST_SUCCESS);
        wolfSSL_free(ssl_c);
        ssl_c = NULL;

        /* NULL follows the context again, whatever the size */
        ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(c3, NULL, 7), 0);
        ExpectNull(c3->buffers.dtlsCookieSecret.buffer);
        ExpectTrue(test_dtls_cs_pair(c3, 0, p, p0, sizeof(p)));
        ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, c1, &t, &ssl_c, 0),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, c3, &t, 0, 1), TEST_SUCCESS);

        wolfSSL_free(ssl_c);
        wolfSSL_free(c1);
        wolfSSL_free(c3);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS_CS
static int test_dtls_cs_disable_enable_ex(const test_dtls_cs_ver* v,
        int useHrrApi)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *c1 = NULL, *c2 = NULL;
    struct test_memio_ctx t;
    byte p[32];
    byte q[32];
    byte kp[CTX_COOKIE_KEY_SZ];
#if defined(HAVE_ECC) && !defined(NO_ECC256)
    int group = WOLFSSL_ECC_SECP256R1;
#endif

    XMEMSET(&t, 0, sizeof(t));
    XMEMSET(p, 0x11, sizeof(p));
    XMEMSET(q, 0x22, sizeof(q));
    ExpectIntEQ(test_memio_setup(&t, &ctx_c, &ctx_s, NULL, NULL, v->client,
        v->server), 0);
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, p, sizeof(p)),
        WOLFSSL_SUCCESS);
    ExpectNotNull(c1 = wolfSSL_new(ctx_s));
    ExpectNotNull(c2 = wolfSSL_new(ctx_s));

    /* Give c2 secondaries of its own */
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(c2, q, sizeof(q)), 0);
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    if (v->dtls13) {
        ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(c2, q, sizeof(q)),
            WOLFSSL_SUCCESS);
    }
#endif

#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    if (useHrrApi)
        ExpectIntEQ(wolfSSL_disable_hrr_cookie(c2), WOLFSSL_SUCCESS);
    else
#endif
        ExpectIntEQ(wolfSSL_disable_cookie(c2), WOLFSSL_SUCCESS);
    (void)useHrrApi;
    /* Only the object's own secrets go; the context keeps its secret */
    ExpectNull(c2->buffers.dtlsCookieSecret.buffer);
    ExpectNull(c2->buffers.dtlsCookieSecretSecondary.buffer);
    ExpectIntEQ(c2->options.sendCookie, 0);
    ExpectTrue(test_dtls_cs_ctx_holds(ctx_s, p, sizeof(p), NULL, 0));
    ExpectTrue(test_dtls_cs_pair(c2, v->dtls13, p, NULL, sizeof(p)));

    /* c1 still verifies cookies with it */
    XMEMSET(&t, 0, sizeof(t));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
#if defined(HAVE_ECC) && !defined(NO_ECC256)
    if (v->dtls13)
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
#endif
    wolfSSL_SetIOReadCtx(ssl_c, &t);
    wolfSSL_SetIOWriteCtx(ssl_c, &t);
    wolfSSL_SetIOReadCtx(c1, &t);
    wolfSSL_SetIOWriteCtx(c1, &t);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, c1, 10, NULL), 0);

    /* Enabling again uses the context's secret, with no RNG of the object's */
    ExpectIntEQ(wolfSSL_enable_cookie(c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(c2->options.sendCookie, 1);
    ExpectNull(c2->buffers.dtlsCookieSecret.buffer);
    ExpectTrue(test_dtls_cs_pair(c2, v->dtls13, p, NULL, sizeof(p)));

    /* Secondaries of its own set while cookies are off go with the context's
     * primary once they are on */
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    if (useHrrApi)
        ExpectIntEQ(wolfSSL_disable_hrr_cookie(c2), WOLFSSL_SUCCESS);
    else
#endif
        ExpectIntEQ(wolfSSL_disable_cookie(c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(c2, q, sizeof(q)), 0);
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    if (v->dtls13) {
        ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(c2, q, sizeof(q)),
            WOLFSSL_SUCCESS);
    }
#endif
    ExpectIntEQ(wolfSSL_enable_cookie(c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls_ctx_cookie_key(p, sizeof(p), CTX_COOKIE_DTLS12, kp),
        0);
    ExpectTrue(test_dtls_cs_resolves(c2, CTX_COOKIE_DTLS12, kp, sizeof(kp),
        q, sizeof(q)));
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    if (v->dtls13) {
        ExpectIntEQ(test_dtls_ctx_cookie_key(p, sizeof(p), CTX_COOKIE_HRR,
            kp), 0);
        ExpectTrue(test_dtls_cs_resolves(c2, CTX_COOKIE_HRR, kp, sizeof(kp),
            q, sizeof(q)));
    }
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(c1);
    wolfSSL_free(c2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Turning an object's cookies off erases only its own secrets. The context
 * keeps its secret and turning cookies on again uses it. */
int test_dtls_ctx_cookie_secret_disable_enable(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS_CS
    int i;

    for (i = 0; test_dtls_cs_vers[i].client != NULL && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_dtls_cs_disable_enable_ex(&test_dtls_cs_vers[i], 0),
            TEST_SUCCESS);
        if (test_dtls_cs_vers[i].dtls13) {
            ExpectIntEQ(test_dtls_cs_disable_enable_ex(&test_dtls_cs_vers[i],
                1), TEST_SUCCESS);
        }
    }
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS_CS
/* An object created before the application sets the context secret issued
 * cookies under the context's generated default. rotate: it is the secondary
 * and they verify. set: it is gone and they do not. */
static int test_dtls_cs_created_before_ex(const test_dtls_cs_ver* v, int rotate)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *cOld = NULL, *cNew = NULL;
    struct test_memio_ctx t;
    byte p[32];

    XMEMSET(&t, 0, sizeof(t));
    XMEMSET(p, 0x11, sizeof(p));
    ExpectIntEQ(test_memio_setup(&t, &ctx_c, &ctx_s, NULL, NULL, v->client,
        v->server), 0);
    ExpectNotNull(cOld = wolfSSL_new(ctx_s));
    ExpectIntEQ(ctx_s->cookieSecret.keySz[0], CTX_COOKIE_KEY_SZ);
    ExpectIntEQ(ctx_s->cookieSecret.keySz[1], 0);
    ExpectIntEQ(test_dtls_cs_to_ch2(ctx_c, cOld, &t, &ssl_c, v->dtls13),
        TEST_SUCCESS);

    if (rotate) {
        ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx_s, p, sizeof(p)),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(ctx_s->cookieSecret.keySz[1], CTX_COOKIE_KEY_SZ);
    }
    else {
        ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, p, sizeof(p)),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(ctx_s->cookieSecret.keySz[1], 0);
    }
    ExpectNotNull(cNew = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls_cs_ch2_at(ssl_c, cNew, &t, v->dtls13, rotate),
        TEST_SUCCESS);

    wolfSSL_free(ssl_c);
    wolfSSL_free(cOld);
    wolfSSL_free(cNew);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

int test_dtls_ctx_cookie_secret_created_before(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS_CS
    int i;

    for (i = 0; test_dtls_cs_vers[i].client != NULL && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_dtls_cs_created_before_ex(&test_dtls_cs_vers[i], 1),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls_cs_created_before_ex(&test_dtls_cs_vers[i], 0),
            TEST_SUCCESS);
    }
#endif
    return EXPECT_RESULT();
}

/* An object that has not chosen a side holds no cookie secret. As a server it
 * uses the context's; a client gets none of its own. */
int test_dtls_ctx_cookie_secret_neither_end(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS_CS_SIDE
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL* ssl2 = NULL;
    WOLFSSL* ssl3 = NULL;
    byte p[32];
    byte q[32];
    byte kp[CTX_COOKIE_KEY_SZ];
    int hrr = 0;

#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    hrr = 1;
#endif
    XMEMSET(p, 0x11, sizeof(p));
    XMEMSET(q, 0x22, sizeof(q));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLS_method()));
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx, p, sizeof(p)),
        WOLFSSL_SUCCESS);

    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(ssl->options.side, WOLFSSL_NEITHER_END);
    ExpectNull(ssl->buffers.dtlsCookieSecret.buffer);
    wolfSSL_set_accept_state(ssl);
    ExpectIntEQ(ssl->options.side, WOLFSSL_SERVER_END);
    ExpectNull(ssl->buffers.dtlsCookieSecret.buffer);
    ExpectTrue(test_dtls_cs_pair(ssl, hrr, p, NULL, sizeof(p)));

#if defined(OPENSSL_EXTRA) || defined(WOLFSSL_WPAS_SMALL)
    ExpectNotNull(ssl2 = wolfSSL_new(ctx));
    wolfSSL_set_connect_state(ssl2);
    ExpectIntEQ(ssl2->options.side, WOLFSSL_CLIENT_END);
    ExpectNull(ssl2->buffers.dtlsCookieSecret.buffer);
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    ExpectNull(ssl2->buffers.tls13CookieSecret.buffer);
#endif
#endif

    /* Only a secondary of its own before it becomes a server: the primary is
     * the context's */
    ExpectNotNull(ssl3 = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl3, q, sizeof(q)), 0);
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl3, q, sizeof(q)),
        WOLFSSL_SUCCESS);
#endif
    wolfSSL_set_accept_state(ssl3);
    ExpectIntEQ(ssl3->options.side, WOLFSSL_SERVER_END);
    ExpectIntEQ(test_dtls_ctx_cookie_key(p, sizeof(p), CTX_COOKIE_DTLS12, kp),
        0);
    ExpectTrue(test_dtls_cs_resolves(ssl3, CTX_COOKIE_DTLS12, kp, sizeof(kp),
        q, sizeof(q)));
#if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
    ExpectIntEQ(test_dtls_ctx_cookie_key(p, sizeof(p), CTX_COOKIE_HRR, kp),
        0);
    ExpectTrue(test_dtls_cs_resolves(ssl3, CTX_COOKIE_HRR, kp, sizeof(kp),
        q, sizeof(q)));
#endif

    wolfSSL_free(ssl);
    wolfSSL_free(ssl2);
    wolfSSL_free(ssl3);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* Using the context's secret needs no RNG of the object's */
int test_dtls_ctx_cookie_secret_no_rng(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS_CS
    int i;

    for (i = 0; test_dtls_cs_vers[i].client != NULL && EXPECT_SUCCESS(); i++) {
        WOLFSSL_CTX *ctx_s = NULL;
        WOLFSSL *ssl_s = NULL;
        struct test_memio_ctx t;
        WC_RNG* savedRng = NULL;
        byte p[32];
        byte q[32];
        byte kp[CTX_COOKIE_KEY_SZ];

        XMEMSET(&t, 0, sizeof(t));
        XMEMSET(p, 0x11, sizeof(p));
        XMEMSET(q, 0x22, sizeof(q));
        ExpectIntEQ(test_memio_setup(&t, NULL, &ctx_s, NULL, &ssl_s, NULL,
            test_dtls_cs_vers[i].server), 0);
        ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, p, sizeof(p)),
            WOLFSSL_SUCCESS);
        if (EXPECT_SUCCESS()) {
            savedRng = ssl_s->rng;
            ssl_s->rng = NULL;
        }
        ExpectIntEQ(wolfSSL_disable_cookie(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_enable_cookie(ssl_s), WOLFSSL_SUCCESS);
        ExpectTrue(test_dtls_cs_pair(ssl_s, test_dtls_cs_vers[i].dtls13, p,
            NULL, sizeof(p)));
        ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(ssl_s, NULL, 0), 0);
        ExpectTrue(test_dtls_cs_pair(ssl_s, test_dtls_cs_vers[i].dtls13, p,
            NULL, sizeof(p)));
        /* Nor when the object has only secondaries of its own */
        ExpectIntEQ(wolfSSL_disable_cookie(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_DTLS_SetCookieSecretSecondary(ssl_s, q,
            sizeof(q)), 0);
    #if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
        if (test_dtls_cs_vers[i].dtls13) {
            ExpectIntEQ(wolfSSL_set_hrr_cookie_secret_secondary(ssl_s, q,
                sizeof(q)), WOLFSSL_SUCCESS);
        }
    #endif
        ExpectIntEQ(wolfSSL_enable_cookie(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls_ctx_cookie_key(p, sizeof(p), CTX_COOKIE_DTLS12,
            kp), 0);
        ExpectTrue(test_dtls_cs_resolves(ssl_s, CTX_COOKIE_DTLS12, kp,
            sizeof(kp), q, sizeof(q)));
    #if defined(WOLFSSL_DTLS13) && defined(WOLFSSL_SEND_HRR_COOKIE)
        if (test_dtls_cs_vers[i].dtls13) {
            ExpectIntEQ(test_dtls_ctx_cookie_key(p, sizeof(p), CTX_COOKIE_HRR,
                kp), 0);
            ExpectTrue(test_dtls_cs_resolves(ssl_s, CTX_COOKIE_HRR, kp,
                sizeof(kp), q, sizeof(q)));
        }
    #endif
        if (ssl_s != NULL && savedRng != NULL)
            ssl_s->rng = savedRng;
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* A server whose context lost its secret has no cookie: the ClientHello that
 * needs one fails with COOKIE_ERROR, in DTLS 1.2 and 1.3 */
int test_dtls_ctx_cookie_secret_none(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS_CS
    int i;

    for (i = 0; test_dtls_cs_vers[i].client != NULL && EXPECT_SUCCESS(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx t;
#if defined(HAVE_ECC) && !defined(NO_ECC256)
        int group = WOLFSSL_ECC_SECP256R1;
#endif

        XMEMSET(&t, 0, sizeof(t));
        ExpectIntEQ(test_memio_setup(&t, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            test_dtls_cs_vers[i].client, test_dtls_cs_vers[i].server), 0);
#if defined(HAVE_ECC) && !defined(NO_ECC256)
        if (test_dtls_cs_vers[i].dtls13)
            ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
#endif
        ExpectIntEQ(ssl_s->options.sendCookie, 1);
        ExpectIntEQ(ctx_s->cookieSecret.keySz[0], CTX_COOKIE_KEY_SZ);
        test_dtls_cs_ctx_erase(ctx_s);
        ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1),
            WC_NO_ERR_TRACE(COOKIE_ERROR));
        ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
        /* No HelloVerifyRequest or HelloRetryRequest, at most an alert */
        ExpectTrue(t.c_len == 0 || t.c_buff[0] == alert);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* A DTLS 1.2 server reused with wolfSSL_clear() must not retransmit the
 * previous connection's last flight while it waits for the next client. */
int test_dtls12_reuse_after_clear(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && \
    (defined(OPENSSL_EXTRA) || defined(WOLFSSL_WPAS_SMALL))
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* The server keeps its last flight for retransmission. */
    ExpectNotNull(ssl_s->dtls_tx_msg_list);

    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);
    /* No client arrives before the retransmit timer fires. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}
