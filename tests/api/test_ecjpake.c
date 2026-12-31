/* test_ecjpake.c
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

#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
#include <wolfssl/wolfcrypt/ecjpake.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/types.h>
#include <tests/utils.h>
#include <tests/api/api.h>
#include <tests/api/test_ecjpake.h>

#ifdef WOLFCRYPT_HAVE_ECJPAKE
static const byte ecjpakePw[] = { 'p', 'a', 's', 's' };
#endif

int test_wc_EcJpake_LongSecret(void)
{
    EXPECT_DECLS;
#ifdef WOLFCRYPT_HAVE_ECJPAKE
    static const word32 sizes[] = { 33, 62, 63, 1100 };
    /* First sizes[i] octets of secret modulo the order of P-256. */
    static const byte reduced[][WC_ECJPAKE_FIELD_SZ] = {
        {
            0x08, 0x0f, 0x16, 0x1e, 0x24, 0x2b, 0x32, 0x38,
            0x40, 0x47, 0x4e, 0x55, 0x5c, 0x63, 0x6a, 0x71,
            0xbb, 0x98, 0x8b, 0xdf, 0xed, 0x84, 0x04, 0x24,
            0xbc, 0xfd, 0xf4, 0x02, 0xd0, 0x70, 0xb5, 0x90
        },
        {
            0xaf, 0x7f, 0xf6, 0xca, 0x39, 0xfc, 0xbf, 0x00,
            0x80, 0x90, 0x6b, 0x23, 0x12, 0x56, 0x00, 0x2c,
            0x9b, 0xdb, 0x2a, 0x81, 0x5c, 0xf8, 0x7b, 0xf2,
            0x28, 0xba, 0x0a, 0x57, 0x93, 0x68, 0x79, 0x74
        },
        {
            0x7f, 0xf6, 0xca, 0xe8, 0xfc, 0xbe, 0xff, 0xd1,
            0x90, 0x6b, 0x23, 0x12, 0x56, 0x00, 0x2c, 0xc9,
            0xb9, 0x45, 0x24, 0xa7, 0xbf, 0x56, 0x95, 0x46,
            0x1e, 0x08, 0xbc, 0x48, 0xe0, 0xb2, 0xf2, 0x54
        },
        {
            0x9a, 0x9d, 0x92, 0xfc, 0xdd, 0x9d, 0x50, 0x7e,
            0xb0, 0x9a, 0xa4, 0xec, 0x61, 0xb3, 0xff, 0x62,
            0xd7, 0x03, 0xab, 0x09, 0x33, 0xcd, 0x6a, 0x9e,
            0x5f, 0xa3, 0xe3, 0xef, 0xda, 0x56, 0x56, 0xc1
        }
    };
    EcJpake cli;
    EcJpake srv;
    WC_RNG rng;
    byte secret[1100];
    byte msg[WC_ECJPAKE_ROUND1_SZ];
    byte cliSecret[WC_ECJPAKE_SECRET_SZ];
    byte srvSecret[WC_ECJPAKE_SECRET_SZ];
    word32 sz;
    word32 i;

    for (i = 0; i < (word32)sizeof(secret); i++) {
        secret[i] = (byte)(i * 7 + 1);
    }
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i < (word32)XELEM_CNT(sizes); i++) {
        XMEMSET(&cli, 0, sizeof(cli));
        XMEMSET(&srv, 0, sizeof(srv));
        XMEMSET(cliSecret, 0, sizeof(cliSecret));
        XMEMSET(srvSecret, 1, sizeof(srvSecret));

        ExpectIntEQ(wc_EcJpakeInit(&cli, WC_ECJPAKE_CLIENT, ECC_SECP256R1,
            secret, sizes[i], HEAP_HINT, INVALID_DEVID), 0);
        ExpectIntEQ(wc_EcJpakeInit(&srv, WC_ECJPAKE_SERVER, ECC_SECP256R1,
            reduced[i], sizeof(reduced[i]), HEAP_HINT, INVALID_DEVID), 0);

        sz = sizeof(msg);
        ExpectIntEQ(wc_EcJpakeWriteRound1(&cli, &rng, msg, &sz), 0);
        ExpectIntEQ(wc_EcJpakeReadRound1(&srv, msg, sz), 0);
        sz = sizeof(msg);
        ExpectIntEQ(wc_EcJpakeWriteRound1(&srv, &rng, msg, &sz), 0);
        ExpectIntEQ(wc_EcJpakeReadRound1(&cli, msg, sz), 0);
        sz = sizeof(msg);
        ExpectIntEQ(wc_EcJpakeWriteRound2(&srv, &rng, msg, &sz), 0);
        ExpectIntEQ(wc_EcJpakeReadRound2(&cli, msg, sz), 0);
        sz = sizeof(msg);
        ExpectIntEQ(wc_EcJpakeWriteRound2(&cli, &rng, msg, &sz), 0);
        ExpectIntEQ(wc_EcJpakeReadRound2(&srv, msg, sz), 0);

        sz = sizeof(cliSecret);
        ExpectIntEQ(wc_EcJpakeDeriveSecret(&cli, &rng, cliSecret, &sz), 0);
        sz = sizeof(srvSecret);
        ExpectIntEQ(wc_EcJpakeDeriveSecret(&srv, &rng, srvSecret, &sz), 0);
        ExpectBufEQ(cliSecret, srvSecret, WC_ECJPAKE_SECRET_SZ);

        wc_EcJpakeFree(&cli);
        wc_EcJpakeFree(&srv);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_EcJpake_SetRound1Keys(void)
{
    EXPECT_DECLS;
#ifdef WOLFCRYPT_HAVE_ECJPAKE
    EcJpake jp;
    WC_RNG rng;
    static const byte x1[] = { 0x05 };
    static const byte x2[] = { 0x07 };
    static const byte zero[] = { 0x00 };
    /* Order of the P-256 base point. */
    static const byte order[WC_ECJPAKE_FIELD_SZ] = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
        0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
    };

    XMEMSET(&jp, 0, sizeof(jp));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_EcJpakeInit(&jp, WC_ECJPAKE_CLIENT, ECC_SECP256R1,
        ecjpakePw, sizeof(ecjpakePw), HEAP_HINT, INVALID_DEVID), 0);

    ExpectIntEQ(wc_EcJpakeSetRound1Keys(NULL, &rng, x1, sizeof(x1), x2,
        sizeof(x2)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, x1, sizeof(x1), NULL,
        sizeof(x2)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, x1, 0, x2, sizeof(x2)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, x1, sizeof(x1), x2, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, x1, sizeof(x1), zero,
        sizeof(zero)), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, order, sizeof(order), x2,
        sizeof(x2)), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));

    ExpectIntEQ(wc_EcJpakeSetRound1Keys(&jp, &rng, x1, sizeof(x1), x2,
        sizeof(x2)), 0);

    wc_EcJpakeFree(&jp);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_EcJpake_BadArgs(void)
{
    EXPECT_DECLS;
#ifdef WOLFCRYPT_HAVE_ECJPAKE
    EcJpake cli;
    EcJpake srv;
    WC_RNG rng;
    byte msg[WC_ECJPAKE_ROUND1_SZ];
    byte cliSecret[WC_ECJPAKE_SECRET_SZ];
    byte srvSecret[WC_ECJPAKE_SECRET_SZ];
    word32 sz = sizeof(msg);

    XMEMSET(&cli, 0, sizeof(cli));
    XMEMSET(&srv, 0, sizeof(srv));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(msg, 0, sizeof(msg));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_EcJpakeInit(&cli, WC_ECJPAKE_CLIENT, ECC_SECP256R1,
        ecjpakePw, sizeof(ecjpakePw), HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_EcJpakeInit(&srv, WC_ECJPAKE_SERVER, ECC_SECP256R1,
        ecjpakePw, sizeof(ecjpakePw), HEAP_HINT, INVALID_DEVID), 0);

    ExpectIntEQ(wc_EcJpakeWriteRound1(NULL, &rng, msg, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeWriteRound1(&cli, &rng, msg, &sz), 0);
    ExpectIntEQ(wc_EcJpakeReadRound1(NULL, msg, sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeReadRound1(&srv, msg, sz), 0);
    sz = sizeof(msg);
    ExpectIntEQ(wc_EcJpakeWriteRound1(&srv, &rng, msg, &sz), 0);
    ExpectIntEQ(wc_EcJpakeReadRound1(&cli, msg, sz), 0);

    sz = sizeof(msg);
    ExpectIntEQ(wc_EcJpakeWriteRound2(NULL, &rng, msg, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeWriteRound2(&srv, &rng, NULL, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeWriteRound2(&srv, &rng, msg, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeWriteRound2(&srv, &rng, msg, &sz), 0);
    ExpectIntEQ(wc_EcJpakeReadRound2(NULL, msg, sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeReadRound2(&cli, msg, sz), 0);
    sz = sizeof(msg);
    ExpectIntEQ(wc_EcJpakeWriteRound2(&cli, &rng, msg, &sz), 0);
    ExpectIntEQ(wc_EcJpakeReadRound2(&srv, msg, sz), 0);

    sz = sizeof(cliSecret);
    ExpectIntEQ(wc_EcJpakeDeriveSecret(NULL, &rng, cliSecret, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeDeriveSecret(&cli, &rng, NULL, &sz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeDeriveSecret(&cli, &rng, cliSecret, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EcJpakeDeriveSecret(&cli, &rng, cliSecret, &sz), 0);
    sz = sizeof(srvSecret);
    ExpectIntEQ(wc_EcJpakeDeriveSecret(&srv, &rng, srvSecret, &sz), 0);
    ExpectBufEQ(cliSecret, srvSecret, WC_ECJPAKE_SECRET_SZ);

    wc_EcJpakeFree(&cli);
    wc_EcJpakeFree(&srv);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS_ECJPAKE) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_SERVER)
#define TEST_ECJPAKE_DTLS

/* ecjpake_key_kp_pair extension header: type 0x0100, length 330 */
static const byte ecjpakeExtHdr[] = { 0x01, 0x00, 0x01, 0x4a };
#define ECJPAKE_EXT_SZ ((int)sizeof(ecjpakeExtHdr) + WC_ECJPAKE_ROUND1_SZ)

static int ecjpake_find(const byte* buf, int len, const byte* pat, int patSz)
{
    int i;

    for (i = 0; i + patSz <= len; i++) {
        if (XMEMCMP(buf + i, pat, (size_t)patSz) == 0)
            return i;
    }
    return -1;
}

/* Copies the extension out of the ClientHello waiting for the server. */
static int ecjpake_get_ext(const struct test_memio_ctx* test_ctx, byte* ext)
{
    EXPECT_DECLS;
    int off = -1;

    ExpectIntGE(off = ecjpake_find(test_ctx->s_buff, test_ctx->s_len,
        ecjpakeExtHdr, (int)sizeof(ecjpakeExtHdr)), 0);
    ExpectIntLE(off + ECJPAKE_EXT_SZ, test_ctx->s_len);
    if (EXPECT_SUCCESS()) {
        XMEMCPY(ext, test_ctx->s_buff + off, (size_t)ECJPAKE_EXT_SZ);
    }
    return EXPECT_RESULT();
}

/* Checks that the waiting ClientHello offers secp256r1 as its only group. */
static int ecjpake_only_p256(const struct test_memio_ctx* test_ctx)
{
    EXPECT_DECLS;
#ifdef HAVE_SUPPORTED_CURVES
    static const byte groups[] = {
        0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x17
    };
    static const byte formats[] = { 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00 };

    ExpectIntGE(ecjpake_find(test_ctx->s_buff, test_ctx->s_len, groups,
        (int)sizeof(groups)), 0);
    ExpectIntGE(ecjpake_find(test_ctx->s_buff, test_ctx->s_len, formats,
        (int)sizeof(formats)), 0);
#else
    (void)test_ctx;
#endif
    return EXPECT_RESULT();
}

static int ecjpake_setup(struct test_memio_ctx* test_ctx, WOLFSSL_CTX** ctx_c,
                         WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c, WOLFSSL** ssl_s)
{
    EXPECT_DECLS;

    XMEMSET(test_ctx, 0, sizeof(*test_ctx));
    ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_ecjpake_password(*ssl_c, ecjpakePw,
        sizeof(ecjpakePw)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_ecjpake_password(*ssl_s, ecjpakePw,
        sizeof(ecjpakePw)), WOLFSSL_SUCCESS);
    return EXPECT_RESULT();
}

/* Sets up a server that has a password and no certificate. */
static int ecjpake_setup_no_cert(struct test_memio_ctx* test_ctx,
                                 WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s,
                                 WOLFSSL** ssl_c, WOLFSSL** ssl_s)
{
    EXPECT_DECLS;

    XMEMSET(test_ctx, 0, sizeof(*test_ctx));
    ExpectNotNull(*ctx_s = wolfSSL_CTX_new(wolfDTLSv1_2_server_method()));
    if (*ctx_s != NULL) {
        wolfSSL_SetIORecv(*ctx_s, test_memio_read_cb);
        wolfSSL_SetIOSend(*ctx_s, test_memio_write_cb);
    #ifdef HAVE_ANON
        (*ctx_s)->useAnon = 0;
    #endif
    }
    ExpectIntEQ(wolfSSL_CTX_set_ecjpake_password(*ctx_s, ecjpakePw,
        sizeof(ecjpakePw)), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
            wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    }
    ExpectIntEQ(wolfSSL_set_ecjpake_password(*ssl_c, ecjpakePw,
        sizeof(ecjpakePw)), WOLFSSL_SUCCESS);
    /* Send each message on its own. */
    ExpectIntEQ(wolfSSL_clear_group_messages(*ssl_s), WOLFSSL_SUCCESS);
    return EXPECT_RESULT();
}

/* Runs the cookie exchange, leaving the second ClientHello for the server. */
static int ecjpake_to_second_hello(WOLFSSL* ssl_c, WOLFSSL* ssl_s)
{
    EXPECT_DECLS;

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    return EXPECT_RESULT();
}

/* Returns the round one extension data the object holds, or NULL. */
static const void* ecjpake_own_ext(const WOLFSSL* ssl)
{
    const TLSX* ext = (ssl == NULL) ? NULL : ssl->extensions;

    while (ext != NULL && ext->type != TLSX_ECJPAKE_KKPP) {
        ext = ext->next;
    }
    return (ext == NULL) ? NULL : ext->data;
}

static void ecjpake_cleanup(WOLFSSL_CTX* ctx_c, WOLFSSL_CTX* ctx_s,
                            WOLFSSL* ssl_c, WOLFSSL* ssl_s)
{
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
}
#endif

int test_wolfSSL_ecjpake_client_hello(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    static const byte suite[] = { ECC_BYTE, TLS_ECJPAKE_WITH_AES_128_CCM_8 };
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    byte ext1[ECJPAKE_EXT_SZ];
    byte ext2[ECJPAKE_EXT_SZ];
    EcJpake srv;

    XMEMSET(ext1, 0, sizeof(ext1));
    XMEMSET(ext2, 0, sizeof(ext2));
    XMEMSET(&srv, 0, sizeof(srv));

    ExpectIntEQ(ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        TEST_SUCCESS);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntGE(ecjpake_find(test_ctx.s_buff, test_ctx.s_len, suite,
        (int)sizeof(suite)), 0);
    ExpectIntEQ(ecjpake_get_ext(&test_ctx, ext1), TEST_SUCCESS);
    ExpectIntEQ(ecjpake_only_p256(&test_ctx), TEST_SUCCESS);

    /* The proofs verify outside of TLS. */
    ExpectIntEQ(wc_EcJpakeInit(&srv, WC_ECJPAKE_SERVER, ECC_SECP256R1,
        ecjpakePw, sizeof(ecjpakePw), HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_EcJpakeReadRound1(&srv, ext1 + sizeof(ecjpakeExtHdr),
        WC_ECJPAKE_ROUND1_SZ), 0);
    wc_EcJpakeFree(&srv);

    /* Nothing is verified before the cookie comes back. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ], hello_verify_request);
    ExpectNull(ssl_s == NULL ? NULL : ssl_s->ecJpake);

    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ecjpake_get_ext(&test_ctx, ext2), TEST_SUCCESS);
    ExpectIntEQ(ecjpake_only_p256(&test_ctx), TEST_SUCCESS);
    ExpectBufEQ(ext1, ext2, sizeof(ext1));

    /* Round one is accepted. */
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s == NULL ? 0 : ssl_s->ecJpakePeerRound1, 1);

    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_bad_round1(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    /* Last octet of r in the proof for X1, then for X2. */
    static const int flip[] = {
        WC_ECJPAKE_KKP_SZ - 1, WC_ECJPAKE_ROUND1_SZ - 1
    };
    int i;

    for (i = 0; i < (int)XELEM_CNT(flip); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        WOLFSSL_ALERT_HISTORY h;
        int off = -1;

        XMEMSET(&h, 0, sizeof(h));
        ExpectIntEQ(ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(ecjpake_to_second_hello(ssl_c, ssl_s), TEST_SUCCESS);
        ExpectIntGE(off = ecjpake_find(test_ctx.s_buff, test_ctx.s_len,
            ecjpakeExtHdr, (int)sizeof(ecjpakeExtHdr)), 0);
        if (EXPECT_SUCCESS()) {
            test_ctx.s_buff[off + (int)sizeof(ecjpakeExtHdr) + flip[i]] ^= 1;
        }

        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WC_NO_ERR_TRACE(SIG_VERIFY_E));
        ExpectNull(ssl_s == NULL ? NULL : ssl_s->ecJpake);

        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
        ExpectIntEQ(h.last_rx.level, alert_fatal);
        ExpectIntEQ(h.last_rx.code, handshake_failure);

        ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_server_hello(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    static const byte suite[] = { ECC_BYTE, TLS_ECJPAKE_WITH_AES_128_CCM_8 };
#ifdef HAVE_SUPPORTED_CURVES
    static const byte formats[] = { 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00 };
#endif
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    byte extC[ECJPAKE_EXT_SZ];
    byte extS[ECJPAKE_EXT_SZ];
    EcJpake cli;
    int off = -1;

    XMEMSET(extC, 0, sizeof(extC));
    XMEMSET(extS, 0, sizeof(extS));
    XMEMSET(&cli, 0, sizeof(cli));

    ExpectIntEQ(ecjpake_setup_no_cert(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
        &ssl_s), TEST_SUCCESS);
    ExpectIntEQ(ecjpake_to_second_hello(ssl_c, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(ecjpake_get_ext(&test_ctx, extC), TEST_SUCCESS);

    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    while (EXPECT_SUCCESS() && test_ctx.c_msg_count > 1) {
        ExpectIntEQ(test_memio_drop_message(&test_ctx, 1, 1), 0);
    }
    ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ], server_hello);
    ExpectIntGE(ecjpake_find(test_ctx.c_buff, test_ctx.c_len, suite,
        (int)sizeof(suite)), 0);
#ifdef HAVE_SUPPORTED_CURVES
    ExpectIntGE(ecjpake_find(test_ctx.c_buff, test_ctx.c_len, formats,
        (int)sizeof(formats)), 0);
#endif
    ExpectIntGE(off = ecjpake_find(test_ctx.c_buff, test_ctx.c_len,
        ecjpakeExtHdr, (int)sizeof(ecjpakeExtHdr)), 0);
    ExpectIntLE(off + ECJPAKE_EXT_SZ, test_ctx.c_len);
    if (EXPECT_SUCCESS()) {
        XMEMCPY(extS, test_ctx.c_buff + off, sizeof(extS));
    }
    ExpectBufNE(extC, extS, sizeof(extC));

    /* The proofs verify outside of TLS. */
    ExpectIntEQ(wc_EcJpakeInit(&cli, WC_ECJPAKE_CLIENT, ECC_SECP256R1,
        ecjpakePw, sizeof(ecjpakePw), HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_EcJpakeReadRound1(&cli, extS + sizeof(ecjpakeExtHdr),
        WC_ECJPAKE_ROUND1_SZ), 0);
    wc_EcJpakeFree(&cli);

    /* The client accepts them and waits for ServerKeyExchange. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c == NULL ? 0 : ssl_c->ecJpakePeerRound1, 1);
    ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c), "ECJPAKE-AES128-CCM-8");

    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_server_hello_bad(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    static const struct {
        int off;            /* octet to change, from the extension's start */
        int err;
    } bad[] = {
        /* Last octet of r in the proof for X3, then for X4. */
        { (int)sizeof(ecjpakeExtHdr) + WC_ECJPAKE_KKP_SZ - 1,
          WC_NO_ERR_TRACE(SIG_VERIFY_E) },
        { ECJPAKE_EXT_SZ - 1, WC_NO_ERR_TRACE(SIG_VERIFY_E) },
        /* Extension type, leaving no EC-JPAKE extension. */
        { 1, WC_NO_ERR_TRACE(MISSING_HANDSHAKE_DATA) }
    };
    int i;

    for (i = 0; i < (int)XELEM_CNT(bad); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        WOLFSSL_ALERT_HISTORY h;
        int off = -1;

        XMEMSET(&h, 0, sizeof(h));
        ExpectIntEQ(ecjpake_setup_no_cert(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s), TEST_SUCCESS);
        ExpectIntEQ(ecjpake_to_second_hello(ssl_c, ssl_s), TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntGE(off = ecjpake_find(test_ctx.c_buff, test_ctx.c_len,
            ecjpakeExtHdr, (int)sizeof(ecjpakeExtHdr)), 0);
        if (EXPECT_SUCCESS()) {
            test_ctx.c_buff[off + bad[i].off] ^= 1;
        }

        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(ssl_c == NULL ? 0 : ssl_c->error, bad[i].err);
        ExpectIntEQ(ssl_c == NULL ? 1 : ssl_c->ecJpakePeerRound1, 0);
        ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
        ExpectIntEQ(h.last_tx.level, alert_fatal);
        ExpectIntEQ(h.last_tx.code, handshake_failure);

        ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_handshake(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    int grouped;

    for (grouped = 0; grouped <= 1; grouped++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        char buf[8];

        ExpectIntEQ(ecjpake_setup_no_cert(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s), TEST_SUCCESS);
        if (grouped) {
            ExpectIntEQ(wolfSSL_set_group_messages(ssl_c), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_set_group_messages(ssl_s), WOLFSSL_SUCCESS);
        }
        else {
            ExpectIntEQ(wolfSSL_clear_group_messages(ssl_c), WOLFSSL_SUCCESS);
        }

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c), "ECJPAKE-AES128-CCM-8");
        ExpectStrEQ(wolfSSL_get_cipher_name(ssl_s), "ECJPAKE-AES128-CCM-8");
        ExpectNull(ssl_c == NULL ? NULL : ssl_c->ecJpake);
        ExpectNull(ssl_s == NULL ? NULL : ssl_s->ecJpake);

        ExpectIntEQ(wolfSSL_write(ssl_c, "ping", 4), 4);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), 4);
        ExpectBufEQ(buf, "ping", 4);
        ExpectIntEQ(wolfSSL_write(ssl_s, "pong", 4), 4);
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), 4);
        ExpectBufEQ(buf, "pong", 4);

        ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_wrong_password(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;

    ExpectIntEQ(ecjpake_setup_no_cert(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
        &ssl_s), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_set_ecjpake_password(ssl_c, ecjpakePw,
        sizeof(ecjpakePw) - 1), WOLFSSL_SUCCESS);

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The proofs pass, the client's Finished is dropped. */
    ExpectIntEQ(ssl_s == NULL ? 0 : ssl_s->options.clientState,
        CLIENT_KEYEXCHANGE_COMPLETE);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_c), 0);
    ExpectIntEQ(wolfSSL_is_init_finished(ssl_s), 0);

    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_bad_round2(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    /* Message type and length. */
    static const byte ske[] = { server_key_exchange, 0, 0,
                                WC_ECJPAKE_ROUND2_SZ };
    static const byte cke[] = { client_key_exchange, 0, 0, WC_ECJPAKE_KKP_SZ };
    static const struct {
        int toClient;
        int off;            /* octet to change, from the message body's start */
        int err;
    } bad[] = {
        /* NamedCurve, then the last octet of r in the proof for Xs. */
        { 1, WC_ECJPAKE_ECPARAMS_SZ - 1, WC_NO_ERR_TRACE(ECC_CURVE_OID_E) },
        { 1, WC_ECJPAKE_ROUND2_SZ - 1, WC_NO_ERR_TRACE(SIG_VERIFY_E) },
        /* Last octet of r in the proof for Xc. */
        { 0, WC_ECJPAKE_KKP_SZ - 1, WC_NO_ERR_TRACE(SIG_VERIFY_E) }
    };
    int i;

    for (i = 0; i < (int)XELEM_CNT(bad); i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        WOLFSSL *ssl = NULL;
        WOLFSSL_ALERT_HISTORY h;
        byte* buff = bad[i].toClient ? test_ctx.c_buff : test_ctx.s_buff;
        int off = -1;

        XMEMSET(&h, 0, sizeof(h));
        ExpectIntEQ(ecjpake_setup_no_cert(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s), TEST_SUCCESS);
        ExpectIntEQ(ecjpake_to_second_hello(ssl_c, ssl_s), TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        if (!bad[i].toClient) {
            ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        }
        ExpectIntGE(off = ecjpake_find(buff,
            bad[i].toClient ? test_ctx.c_len : test_ctx.s_len,
            bad[i].toClient ? ske : cke, (int)sizeof(ske)), 0);
        if (EXPECT_SUCCESS()) {
            buff[off + DTLS_HANDSHAKE_HEADER_SZ + bad[i].off] ^= 1;
        }

        ssl = bad[i].toClient ? ssl_c : ssl_s;
        ExpectIntEQ(bad[i].toClient ? wolfSSL_connect(ssl_c) :
            wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(ssl == NULL ? 0 : ssl->error, bad[i].err);
        ExpectNull(ssl == NULL ? NULL : ssl->ecJpake);
        ExpectIntEQ(wolfSSL_get_alert_history(ssl, &h), WOLFSSL_SUCCESS);
        ExpectIntEQ(h.last_tx.level, alert_fatal);
        ExpectIntEQ(h.last_tx.code, handshake_failure);

        ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_lost_message(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    int toClient;

    for (toClient = 0; toClient <= 1; toClient++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        const char* msg = NULL;
        int msgSz = 0;

        ExpectIntEQ(ecjpake_setup_no_cert(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s), TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_clear_group_messages(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(ecjpake_to_second_hello(ssl_c, ssl_s), TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        if (!toClient) {
            ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        }

        /* ServerKeyExchange follows ServerHello, ClientKeyExchange is first. */
        ExpectIntEQ(test_memio_get_message(&test_ctx, toClient, &msg, &msgSz,
            toClient), 0);
        ExpectIntEQ(msg == NULL ? 0 : msg[DTLS_RECORD_HEADER_SZ],
            toClient ? server_key_exchange : client_key_exchange);
        ExpectIntEQ(test_memio_drop_message(&test_ctx, toClient, toClient), 0);

        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);

        ExpectIntEQ(wolfSSL_dtls_got_timeout(toClient ? ssl_s : ssl_c),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_verify_peer(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;

    /* No certificate is asked for. */
    ExpectIntEQ(ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        TEST_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c == NULL ? 1 : ssl_c->msgsReceived.got_certificate, 0);
    ExpectIntEQ(ssl_c == NULL ? 1 :
        ssl_c->msgsReceived.got_certificate_request, 0);
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    ctx_c = NULL; ctx_s = NULL; ssl_c = NULL; ssl_s = NULL;

    /* Required except with a pre-shared secret. */
    ExpectIntEQ(ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        TEST_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_EXCEPT_PSK, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    ctx_c = NULL; ctx_s = NULL; ssl_c = NULL; ssl_s = NULL;

#ifndef WOLFSSL_NO_CLIENT_AUTH
    /* Always required. */
    ExpectIntEQ(ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        TEST_SUCCESS);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_s == NULL ? 0 : ssl_s->error,
        WC_NO_ERR_TRACE(NO_PEER_CERT));
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_no_resumption(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* session = NULL;

    ExpectIntEQ(ecjpake_setup_no_cert(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
        &ssl_s), TEST_SUCCESS);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(wolfSSL_UseSessionTicket(ssl_c), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectIntEQ(session == NULL ? 1 : session->sessionIDSz, 0);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(session == NULL ? 1 : session->ticketLen, 0);
#endif
    if (session != NULL) {
        /* Offer it even though the server left the ID empty. */
        XMEMSET(session->sessionID, 0xa5, ID_LEN);
        session->sessionIDSz = ID_LEN;
    }
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_ecjpake_password(ssl_c, ecjpakePw,
        sizeof(ecjpakePw)), WOLFSSL_SUCCESS);
    (void)wolfSSL_set_session(ssl_c, session);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ssl_c == NULL ? 1 : ssl_c->options.resuming, 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s), 0);

    wolfSSL_SESSION_free(session);
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_negotiation(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_ALERT_HISTORY h;
#ifdef HAVE_SUPPORTED_CURVES
    static const byte formats[] = { 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00 };
    int off = -1;
#endif

    XMEMSET(&h, 0, sizeof(h));

    /* The suite is offered without round one. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "ECJPAKE-AES128-CCM-8"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_ecjpake_password(ssl_s, ecjpakePw,
        sizeof(ecjpakePw)), WOLFSSL_SUCCESS);
    ExpectIntEQ(ecjpake_to_second_hello(ssl_c, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ssl_s == NULL ? 0 : ssl_s->error,
        WC_NO_ERR_TRACE(MATCH_SUITE_ERROR));
    ExpectIntEQ(wolfSSL_get_alert_history(ssl_s, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_tx.level, alert_fatal);
    ExpectIntEQ(h.last_tx.code, handshake_failure);
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    ctx_c = NULL; ctx_s = NULL; ssl_c = NULL; ssl_s = NULL;

#ifdef HAVE_SUPPORTED_CURVES
#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 384
    /* The client's groups leave out secp256r1. */
    ExpectIntEQ(ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSupportedCurve(ssl_c, WOLFSSL_ECC_SECP384R1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(ecjpake_to_second_hello(ssl_c, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ssl_s == NULL ? 0 : ssl_s->error,
        WC_NO_ERR_TRACE(MATCH_SUITE_ERROR));
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    ctx_c = NULL; ctx_s = NULL; ssl_c = NULL; ssl_s = NULL;
#endif

    /* The client's point formats leave out uncompressed. */
    ExpectIntEQ(ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        TEST_SUCCESS);
    ExpectIntEQ(ecjpake_to_second_hello(ssl_c, ssl_s), TEST_SUCCESS);
    ExpectIntGE(off = ecjpake_find(test_ctx.s_buff, test_ctx.s_len, formats,
        (int)sizeof(formats)), 0);
    if (EXPECT_SUCCESS()) {
        test_ctx.s_buff[off + (int)sizeof(formats) - 1] = 1;
    }
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ssl_s == NULL ? 0 : ssl_s->error,
        WC_NO_ERR_TRACE(INVALID_PARAMETER));
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_parse(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_nopw = NULL;
    WOLFSSL *ssl_c_nopw = NULL;
    Suites suites;
    byte ext[2 * ECJPAKE_EXT_SZ];

    XMEMSET(&suites, 0, sizeof(suites));
    XMEMSET(ext, 0, sizeof(ext));

    ExpectIntEQ(ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        TEST_SUCCESS);
    ExpectNotNull(ssl_nopw = wolfSSL_new(ctx_s));
    ExpectNotNull(ssl_c_nopw = wolfSSL_new(ctx_c));
    if (ssl_c_nopw != NULL) {
        wolfSSL_SetIOWriteCtx(ssl_c_nopw, &test_ctx);
        wolfSSL_SetIOReadCtx(ssl_c_nopw, &test_ctx);
    }
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ecjpake_get_ext(&test_ctx, ext), TEST_SUCCESS);
    XMEMCPY(ext + ECJPAKE_EXT_SZ, ext, ECJPAKE_EXT_SZ);

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_s, ext, ECJPAKE_EXT_SZ,
        client_hello, &suites), 0);
    ExpectNotNull(ssl_s == NULL ? NULL : ssl_s->ecJpake);

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_s, ext, 2 * ECJPAKE_EXT_SZ,
        client_hello, &suites), WC_NO_ERR_TRACE(DUPLICATE_TLS_EXT_E));

    /* Only the hello messages carry the extension. */
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_c, ext, ECJPAKE_EXT_SZ,
        encrypted_extensions, NULL), WC_NO_ERR_TRACE(EXT_NOT_ALLOWED));

    /* A ServerHello that selected another cipher suite. */
    if (EXPECT_SUCCESS()) {
        ssl_c->options.cipherSuite0 = ECC_BYTE;
        ssl_c->options.cipherSuite = TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    }
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_c, ext, ECJPAKE_EXT_SZ,
        server_hello, NULL), WC_NO_ERR_TRACE(INVALID_PARAMETER));
    if (EXPECT_SUCCESS()) {
        ssl_c->options.cipherSuite0 = CIPHER_BYTE;
        ssl_c->options.cipherSuite = TLS_ECJPAKE_WITH_AES_128_CCM_8;
    }
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_c, ext, ECJPAKE_EXT_SZ,
        server_hello, NULL), WC_NO_ERR_TRACE(INVALID_PARAMETER));

    /* A client that did not send the extension. */
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_c_nopw, ext, ECJPAKE_EXT_SZ,
        server_hello, NULL), WC_NO_ERR_TRACE(UNSUPPORTED_EXTENSION));

    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_nopw, ext, ECJPAKE_EXT_SZ,
        client_hello, &suites), 0);
    ExpectNull(ssl_nopw == NULL ? NULL : ssl_nopw->ecJpake);

    /* One octet short. */
    ext[3]--;
    ExpectIntEQ(wolfssl_local_TLSX_Parse(ssl_s, ext, ECJPAKE_EXT_SZ - 1,
        client_hello, &suites), WC_NO_ERR_TRACE(BUFFER_E));
    ExpectNull(ssl_s == NULL ? NULL : ssl_s->ecJpake);

    wolfSSL_free(ssl_nopw);
    wolfSSL_free(ssl_c_nopw);
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_reuse(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    byte ext1[ECJPAKE_EXT_SZ];
    byte ext2[ECJPAKE_EXT_SZ];
    char buf[8];
    int i;

    XMEMSET(ext1, 0, sizeof(ext1));
    XMEMSET(ext2, 0, sizeof(ext2));

    /* A new connection has new keys and the same offer. */
    ExpectIntEQ(ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ecjpake_get_ext(&test_ctx, ext1), TEST_SUCCESS);
    ExpectNotNull(ssl_c == NULL ? NULL : ssl_c->ecJpake);
    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    ExpectNull(ssl_c == NULL ? NULL : ssl_c->ecJpake);
    test_memio_clear_buffer(&test_ctx, 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ecjpake_get_ext(&test_ctx, ext2), TEST_SUCCESS);
    ExpectIntEQ(ecjpake_only_p256(&test_ctx), TEST_SUCCESS);
    ExpectBufNE(ext1, ext2, sizeof(ext1));
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    ctx_c = NULL; ctx_s = NULL; ssl_c = NULL; ssl_s = NULL;

    /* Each connection of the same objects proves the password. */
    ExpectIntEQ(ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        TEST_SUCCESS);
    for (i = 0; i < 2; i++) {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c), "ECJPAKE-AES128-CCM-8");
        ExpectStrEQ(wolfSSL_get_cipher_name(ssl_s), "ECJPAKE-AES128-CCM-8");
        ExpectIntEQ(wolfSSL_write(ssl_c, "ping", 4), 4);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), 4);
        ExpectIntEQ(wolfSSL_write(ssl_s, "pong", 4), 4);
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), 4);
    #ifndef HAVE_SECURE_RENEGOTIATION
        ExpectNull(ecjpake_own_ext(ssl_c));
        ExpectNull(ecjpake_own_ext(ssl_s));
    #endif
        ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
        test_memio_clear_buffer(&test_ctx, 0);
        test_memio_clear_buffer(&test_ctx, 1);
    }
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);

#if defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(HAVE_SUPPORTED_CURVES)
    ctx_c = NULL; ctx_s = NULL; ssl_c = NULL; ssl_s = NULL;

    /* The keys are freed with the handshake of another cipher suite. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_set_ecjpake_password(ssl_c, ecjpakePw,
        sizeof(ecjpakePw)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, "ECDHE-RSA-AES128-GCM-SHA256"),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectNotNull(ssl_c == NULL ? NULL : ssl_c->ecJpake);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_write(ssl_s, "ping", 4), 4);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), 4);
    ExpectNull(ssl_c == NULL ? NULL : ssl_c->ecJpake);
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_password(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    static const byte otherPw[] = { 'o', 't', 'h', 'e', 'r' };
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl = NULL;

    ExpectIntEQ(wolfSSL_CTX_set_ecjpake_password(NULL, ecjpakePw,
        sizeof(ecjpakePw)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_set_ecjpake_password(NULL, ecjpakePw,
        sizeof(ecjpakePw)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_ecjpake_password(ctx_c, NULL,
        sizeof(ecjpakePw)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_set_ecjpake_password(ctx_c, ecjpakePw, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_set_ecjpake_password(ssl_c, NULL, sizeof(ecjpakePw)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_set_ecjpake_password(ssl_c, ecjpakePw, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* An object gets a copy of the password set on its context. */
    ExpectIntEQ(wolfSSL_CTX_set_ecjpake_password(ctx_c, ecjpakePw,
        sizeof(ecjpakePw)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_ecjpake_password(ctx_c, otherPw,
        sizeof(otherPw)), WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx_c));
    if (EXPECT_SUCCESS()) {
        ExpectPtrNE(ssl->ecJpakePw, ctx_c->ecJpakePw);
        ExpectIntEQ(ssl->ecJpakePwSz, sizeof(otherPw));
        ExpectBufEQ(ssl->ecJpakePw, otherPw, sizeof(otherPw));
    }

    /* The password is fixed once round one is sent. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_set_ecjpake_password(ssl_c, otherPw, sizeof(otherPw)),
        WC_NO_ERR_TRACE(BAD_STATE_E));

    wolfSSL_free(ssl);
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* Handshake header's offset of message_seq. */
#define ECJPAKE_MSG_SEQ_OFF 4

/* Certificate messages follow the key exchange that was negotiated. */
int test_wolfSSL_ecjpake_msg_order(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    static const byte ske[] = { server_key_exchange, 0, 0,
                                WC_ECJPAKE_ROUND2_SZ };
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    int off = -1;

    /* Certificate with EC-JPAKE. */
    ExpectIntEQ(ecjpake_setup_no_cert(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
        &ssl_s), TEST_SUCCESS);
    ExpectIntEQ(ecjpake_to_second_hello(ssl_c, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntGE(off = ecjpake_find(test_ctx.c_buff, test_ctx.c_len, ske,
        (int)sizeof(ske)), 0);
    if (EXPECT_SUCCESS()) {
        test_ctx.c_buff[off] = certificate;
    }
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ssl_c == NULL ? 0 : ssl_c->error,
        WC_NO_ERR_TRACE(OUT_OF_ORDER_E));
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    ctx_c = NULL; ctx_s = NULL; ssl_c = NULL; ssl_s = NULL;

    /* ServerHelloDone straight after ServerHello with a certificate suite. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(ecjpake_to_second_hello(ssl_c, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntGT(test_ctx.c_msg_count, 2);
    while (EXPECT_SUCCESS() && test_ctx.c_msg_count > 2) {
        ExpectIntEQ(test_memio_drop_message(&test_ctx, 1, 1), 0);
    }
    if (EXPECT_SUCCESS()) {
        byte* sh = test_ctx.c_buff + DTLS_RECORD_HEADER_SZ;
        byte* shd = sh + test_ctx.c_msg_sizes[0];

        ExpectIntEQ(shd[0], server_hello_done);
        shd[ECJPAKE_MSG_SEQ_OFF + 1] =
            (byte)(sh[ECJPAKE_MSG_SEQ_OFF + 1] + 1);
    }
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ssl_c == NULL ? 0 : ssl_c->error,
        WC_NO_ERR_TRACE(OUT_OF_ORDER_E));
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    ctx_c = NULL; ctx_s = NULL; ssl_c = NULL; ssl_s = NULL;

#ifndef WOLFSSL_NO_CLIENT_AUTH
    /* ClientKeyExchange without the Certificate the server asked for. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER, NULL);
    ExpectIntEQ(wolfSSL_clear_group_messages(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(ecjpake_to_second_hello(ssl_c, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntGT(test_ctx.s_msg_count, 1);
    if (EXPECT_SUCCESS()) {
        byte* msg = test_ctx.s_buff + DTLS_RECORD_HEADER_SZ;
        byte seq = msg[ECJPAKE_MSG_SEQ_OFF + 1];

        ExpectIntEQ(msg[0], certificate);
        ExpectIntEQ(test_memio_drop_message(&test_ctx, 0, 0), 0);
        ExpectIntEQ(msg[0], client_key_exchange);
        msg[ECJPAKE_MSG_SEQ_OFF + 1] = seq;
    }
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(ssl_s == NULL ? 0 : ssl_s->error,
        WC_NO_ERR_TRACE(OUT_OF_ORDER_E));
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
#endif
    return EXPECT_RESULT();
}

/* A server needs a certificate or a password. */
int test_wolfSSL_ecjpake_no_creds(void)
{
    EXPECT_DECLS;
#if defined(TEST_ECJPAKE_DTLS) && !defined(WOLFSSL_SESSION_EXPORT) && \
    defined(WOLFSSL_DTLS) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_SERVER)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;

    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfDTLSv1_2_server_method()));
#ifdef HAVE_ANON
    if (ctx_s != NULL) {
        ctx_s->useAnon = 0;
    }
#endif
#ifndef NO_PSK
    if (ctx_s != NULL) {
        ctx_s->havePSK = 0;
    }
#endif
    /* Some builds fail in wolfSSL_accept() and not in wolfSSL_new(). */
    ssl_s = wolfSSL_new(ctx_s);
    if (ssl_s != NULL) {
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(NO_PRIVATE_KEY));
    }
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    ctx_c = NULL; ctx_s = NULL; ssl_c = NULL; ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
#ifdef HAVE_ANON
    if (ssl_s != NULL) {
        ssl_s->options.useAnon = 0;
    }
#endif
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* TLS skips the suite. */
int test_wolfSSL_ecjpake_tls(void)
{
    EXPECT_DECLS;
#if defined(TEST_ECJPAKE_DTLS) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    static const char list[] =
        "ECJPAKE-AES128-CCM-8:ECDHE-RSA-AES128-GCM-SHA256";
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = list;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c), "ECDHE-RSA-AES128-GCM-SHA256");
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_ECJPAKE_DTLS) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_DEBUG_MEMORY) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(XMALLOC_USER) && \
    !defined(XMALLOC_OVERRIDE) && !defined(WOLFSSL_CHECK_MEM_ZERO) && \
    !defined(FREERTOS) && !defined(FREERTOS_TCP) && !defined(HAVE_IO_POOL) && \
    !defined(WOLFSSL_TELIT_M2MB)
#define TEST_ECJPAKE_OOM

/* Password length that no other allocation uses. */
#define ECJPAKE_OOM_SZ 251

static size_t ecjpake_oom_sz;
static int ecjpake_oom_count;
static wolfSSL_Malloc_cb ecjpake_orig_malloc;
static wolfSSL_Free_cb ecjpake_orig_free;
static wolfSSL_Realloc_cb ecjpake_orig_realloc;

static void* ecjpake_oom_malloc(size_t sz)
{
    if (sz == ecjpake_oom_sz) {
        ecjpake_oom_count++;
        return NULL;
    }
    if (ecjpake_orig_malloc != NULL)
        return ecjpake_orig_malloc(sz);
    return malloc(sz);
}

/* Fails allocations of sz bytes until ecjpake_oom_stop(). */
static int ecjpake_oom_start(size_t sz)
{
    int ret;

    ecjpake_oom_sz = sz;
    ecjpake_oom_count = 0;
    ret = wolfSSL_GetAllocators(&ecjpake_orig_malloc, &ecjpake_orig_free,
        &ecjpake_orig_realloc);
    if (ret == 0) {
        ret = wolfSSL_SetAllocators(ecjpake_oom_malloc, ecjpake_orig_free,
            ecjpake_orig_realloc);
    }
    return ret;
}

static void ecjpake_oom_stop(void)
{
    (void)wolfSSL_SetAllocators(ecjpake_orig_malloc, ecjpake_orig_free,
        ecjpake_orig_realloc);
}
#endif

int test_wolfSSL_ecjpake_password_oom(void)
{
    EXPECT_DECLS;
#if defined(TEST_ECJPAKE_OOM) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte pw[ECJPAKE_OOM_SZ];

    XMEMSET(pw, 'p', sizeof(pw));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_set_ecjpake_password(ctx, pw, sizeof(pw)),
        WOLFSSL_SUCCESS);

    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(ecjpake_oom_start(sizeof(pw)), 0);
        ExpectNull(ssl = wolfSSL_new(ctx));
        ecjpake_oom_stop();
    }
    ExpectIntEQ(ecjpake_oom_count, 1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* A setter that fails leaves the cipher suites usable. */
int test_wolfSSL_ecjpake_set_password_oom(void)
{
    EXPECT_DECLS;
#if defined(TEST_ECJPAKE_OOM) && defined(WOLFSSL_DTLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_CLIENT)
    byte pw[ECJPAKE_OOM_SZ];
    int i;

    XMEMSET(pw, 'p', sizeof(pw));
    for (i = 0; i < 2; i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        size_t failSz = (i == 0) ? sizeof(pw) : sizeof(Suites);
        int err = (i == 0) ? (int)WC_NO_ERR_TRACE(MEMORY_E) :
            (int)WOLFSSL_FAILURE;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfDTLSv1_2_client_method()));
        if (ctx_c != NULL) {
            wolfSSL_SetIORecv(ctx_c, test_memio_read_cb);
            wolfSSL_SetIOSend(ctx_c, test_memio_write_cb);
            wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_NONE, NULL);

            ExpectIntEQ(ecjpake_oom_start(failSz), 0);
            ExpectIntEQ(wolfSSL_CTX_set_ecjpake_password(ctx_c, pw,
                sizeof(pw)), err);
            ecjpake_oom_stop();
            ExpectIntEQ(ecjpake_oom_count, 1);
            ExpectNull(ctx_c->ecJpakePw);
        }

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);
        if (ssl_c != NULL) {
            ExpectIntEQ(ecjpake_oom_start(failSz), 0);
            ExpectIntEQ(wolfSSL_set_ecjpake_password(ssl_c, pw, sizeof(pw)),
                err);
            ecjpake_oom_stop();
            ExpectIntEQ(ecjpake_oom_count, 1);
            ExpectNull(ssl_c->ecJpakePw);
        }
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectStrNE(wolfSSL_get_cipher_name(ssl_c), "ECJPAKE-AES128-CCM-8");
        ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    }
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_ECJPAKE_DTLS
static int ecjpake_write_calls;

/* Blocks every other write. */
static int ecjpake_blocking_write_cb(WOLFSSL* ssl, char* data, int sz,
                                     void* ctx)
{
    if ((ecjpake_write_calls++ & 1) == 0) {
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    }
    return test_memio_write_cb(ssl, data, sz, ctx);
}
#endif

int test_wolfSSL_ecjpake_want_write(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    int client;

    for (client = 0; client <= 1; client++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;

        ExpectIntEQ(ecjpake_setup_no_cert(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s), TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_clear_group_messages(ssl_c), WOLFSSL_SUCCESS);
        ecjpake_write_calls = 0;
        if (EXPECT_SUCCESS()) {
            wolfSSL_SSLSetIOSend(client ? ssl_c : ssl_s,
                ecjpake_blocking_write_cb);
        }
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 30, NULL), 0);
        ExpectIntGT(ecjpake_write_calls, 6);
        ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c), "ECJPAKE-AES128-CCM-8");
        ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    }
#endif
    return EXPECT_RESULT();
}

/* A renegotiation has new keys. */
int test_wolfSSL_ecjpake_renegotiate(void)
{
    EXPECT_DECLS;
#if defined(TEST_ECJPAKE_DTLS) && defined(HAVE_SECURE_RENEGOTIATION)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    byte round1[2][WC_ECJPAKE_ROUND1_SZ];
    const void* ext = NULL;
    char buf[8];

    XMEMSET(round1, 0, sizeof(round1));
    ExpectIntEQ(ecjpake_setup_no_cert(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
        &ssl_s), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseSecureRenegotiation(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectNotNull(ext = ecjpake_own_ext(ssl_c));
    if (ext != NULL) {
        XMEMCPY(round1[0], ext, sizeof(round1[0]));
    }
    ExpectNotNull(ext = ecjpake_own_ext(ssl_s));
    if (ext != NULL) {
        XMEMCPY(round1[1], ext, sizeof(round1[1]));
    }

    ExpectIntEQ(wolfSSL_Rehandshake(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c), "ECJPAKE-AES128-CCM-8");
    ExpectNotNull(ext = ecjpake_own_ext(ssl_c));
    if (ext != NULL) {
        ExpectBufNE(ext, round1[0], sizeof(round1[0]));
    }
    ExpectNotNull(ext = ecjpake_own_ext(ssl_s));
    if (ext != NULL) {
        ExpectBufNE(ext, round1[1], sizeof(round1[1]));
    }

    ExpectIntEQ(wolfSSL_write(ssl_c, "ping", 4), 4);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), 4);
    ExpectBufEQ(buf, "ping", 4);
    ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
#endif
    return EXPECT_RESULT();
}

/* Nothing is stapled, as no certificate is sent. */
int test_wolfSSL_ecjpake_ocsp_stapling(void)
{
    EXPECT_DECLS;
#if defined(TEST_ECJPAKE_DTLS) && defined(HAVE_OCSP) && \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST)
    int i;

    for (i = 0; i < 8; i++) {
        struct test_memio_ctx test_ctx;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        int serverCert = i & 1;
        int mustStaple = i & 2;
        int v2 = i & 4;

    #ifndef HAVE_CERTIFICATE_STATUS_REQUEST_V2
        if (v2) {
            break;
        }
    #endif
        ExpectIntEQ(serverCert ?
            ecjpake_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s) :
            ecjpake_setup_no_cert(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_EnableOCSPStapling(ctx_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CTX_EnableOCSPStapling(ctx_c), WOLFSSL_SUCCESS);
        if (mustStaple) {
            ExpectIntEQ(wolfSSL_CTX_EnableOCSPMustStaple(ctx_c),
                WOLFSSL_SUCCESS);
        }
        if (!v2) {
            ExpectIntEQ(wolfSSL_UseOCSPStapling(ssl_c, WOLFSSL_CSR_OCSP, 0),
                WOLFSSL_SUCCESS);
        }
    #ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
        else {
            ExpectIntEQ(wolfSSL_UseOCSPStaplingV2(ssl_c,
                WOLFSSL_CSR2_OCSP_MULTI, 0), WOLFSSL_SUCCESS);
        }
    #endif

        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectStrEQ(wolfSSL_get_cipher_name(ssl_c), "ECJPAKE-AES128-CCM-8");
        ExpectIntEQ(ssl_c == NULL ? 1 :
            ssl_c->msgsReceived.got_certificate_status, 0);
        ecjpake_cleanup(ctx_c, ctx_s, ssl_c, ssl_s);
    }
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_ecjpake_version(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECJPAKE_DTLS
    method_provider methods[] = {
        wolfTLSv1_2_client_method,
    #if !defined(NO_OLD_TLS)
        wolfDTLSv1_client_method,
    #endif
    #ifdef WOLFSSL_DTLS13
        wolfDTLSv1_3_client_method,
    #endif
        wolfDTLS_client_method
    };
    int i;

    for (i = 0; i < (int)XELEM_CNT(methods); i++) {
        WOLFSSL_CTX* ctx = NULL;
        WOLFSSL* ssl = NULL;

        ExpectNotNull(ctx = wolfSSL_CTX_new(methods[i]()));
        ExpectNotNull(ssl = wolfSSL_new(ctx));
        ExpectIntEQ(wolfSSL_CTX_set_ecjpake_password(ctx, ecjpakePw,
            sizeof(ecjpakePw)), WC_NO_ERR_TRACE(VERSION_ERROR));
        ExpectIntEQ(wolfSSL_set_ecjpake_password(ssl, ecjpakePw,
            sizeof(ecjpakePw)), WC_NO_ERR_TRACE(VERSION_ERROR));
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
    }
#endif
    return EXPECT_RESULT();
}
