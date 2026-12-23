/* quic.c QUIC unit tests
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
#include <tests/api/test_tls13.h>

#ifdef WOLFSSL_QUIC

#include <wolfssl/ssl.h>
#include <wolfssl/quic.h>
#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif
#include <wolfssl/error-ssl.h>
#include <wolfssl/internal.h>

#if defined(WOLFSSL_SHA384) && defined(WOLFSSL_AES_256)
    #define DEFAULT_TLS_DIGEST_SZ WC_SHA384_DIGEST_SIZE
#else
    #define DEFAULT_TLS_DIGEST_SZ WC_SHA256_DIGEST_SIZE
#endif

#define testingFmt "   %s:"
#define resultFmt  " %s\n"
static const char* pass = "pass";
static const char* fail = "fail";

typedef struct {
    const char *name;
    WOLFSSL_METHOD * (*method)(void);
    int is_server;
} ctx_setups;

static int dummy_set_encryption_secrets(WOLFSSL *ssl,
                                        WOLFSSL_ENCRYPTION_LEVEL level,
                                        const uint8_t *read_secret,
                                        const uint8_t *write_secret,
                                        size_t secret_len)
{
    (void)ssl;
    printf("QUIC_set_encryption_secrets(level=%d, length=%d, rx=%s, tx=%s)\n",
           level, (int)secret_len, read_secret? "yes" : "no",
           write_secret? "yes" : "no");
    return 1;
}

#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
static int dummy_set_encryption_secrets_fail(WOLFSSL *ssl,
                                             WOLFSSL_ENCRYPTION_LEVEL level,
                                             const uint8_t *read_secret,
                                             const uint8_t *write_secret,
                                             size_t secret_len)
{
    (void)ssl;
    printf("QUIC_set_encryption_secrets(level=%d, length=%d, rx=%s, tx=%s)\n",
           level, (int)secret_len, read_secret? "yes" : "no",
           write_secret? "yes" : "no");
    return 0;
}
#endif

static int dummy_add_handshake_data(WOLFSSL *ssl,
                                    WOLFSSL_ENCRYPTION_LEVEL level,
                                    const uint8_t *data, size_t len)
{
    (void)ssl;
    (void)data;
    printf("QUIC_add_handshake_data(level=%d, length=%d)\n", level, (int)len);
    return 1;
}

static int dummy_flush_flight(WOLFSSL *ssl)
{
    (void)ssl;
    printf("QUIC_flush_flight()\n");
    return 1;
}

static int dummy_send_alert(WOLFSSL *ssl, WOLFSSL_ENCRYPTION_LEVEL level,
                            uint8_t err)
{
    (void)ssl;
    printf("QUIC_send_alert(level=%d, err=%d)\n", level, err);
    return 1;
}

static WOLFSSL_QUIC_METHOD dummy_method = {
    dummy_set_encryption_secrets,
    dummy_add_handshake_data,
    dummy_flush_flight,
    dummy_send_alert,
};

static WOLFSSL_QUIC_METHOD null_method = {
    NULL, NULL, NULL, NULL
};

static ctx_setups valids[] = {
#ifdef WOLFSSL_TLS13
#ifndef NO_WOLFSSL_SERVER
    { "TLSv1.3 server", wolfTLSv1_3_server_method, 1},
#endif
#ifndef NO_WOLFSSL_CLIENT
    { "TLSv1.3 client", wolfTLSv1_3_client_method, 0},
#endif
#endif
    { NULL, NULL, 0}
};

static ctx_setups invalids[] = {
#ifndef WOLFSSL_NO_TLS12
#ifndef NO_WOLFSSL_SERVER
    { "TLSv1.2 server", wolfTLSv1_2_server_method, 1},
#endif
#ifndef NO_WOLFSSL_CLIENT
    { "TLSv1.2 client", wolfTLSv1_2_client_method, 0},
#endif
#endif
#ifndef NO_OLD_TLS
#ifndef NO_WOLFSSL_SERVER
    { "TLSv1.1 server", wolfTLSv1_1_server_method, 1},
#endif
#ifndef NO_WOLFSSL_CLIENT
    { "TLSv1.1 client", wolfTLSv1_1_client_method, 0},
#endif
#endif
    { NULL, NULL, 0}
};


static int test_set_quic_method(void) {
    EXPECT_DECLS;
    WOLFSSL_CTX *   ctx = NULL;
    WOLFSSL *       ssl = NULL;
    int             i = 0;
    const uint8_t * data = NULL;
    size_t          data_len = 0;;

    for (i = 0; valids[i].name != NULL; ++i) {
        ExpectNotNull(ctx = wolfSSL_CTX_new(valids[i].method()));
        if (ctx == NULL) {
            break;
        }
        if (valids[i].is_server) {
            ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
                                                        WOLFSSL_FILETYPE_PEM));
            ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
                                                       WOLFSSL_FILETYPE_PEM));
        }
        /* ctx does not have quic enabled, so will SSL* derived from it */
        ExpectNotNull(ssl = wolfSSL_new(ctx));
        if (ssl == NULL) {
            break;
        }
        ExpectFalse(wolfSSL_is_quic(ssl));
        /* Enable quic on the SSL* */
        ExpectFalse(wolfSSL_set_quic_method(ssl, &null_method) == WOLFSSL_SUCCESS);
        ExpectTrue(wolfSSL_set_quic_method(ssl, &dummy_method) == WOLFSSL_SUCCESS);
        ExpectTrue(wolfSSL_is_quic(ssl));
        /* Check some default, initial behaviour */
#ifdef WOLFSSL_POST_HANDSHAKE_AUTH
        /* RFC 9001 Section 4.4: no post-handshake authentication over QUIC */
        if (valids[i].is_server) {
            ExpectIntEQ(wolfSSL_request_certificate(ssl), BAD_FUNC_ARG);
        }
        else {
            ExpectIntEQ(wolfSSL_allow_post_handshake_auth(ssl), BAD_FUNC_ARG);
        }
#endif
        ExpectTrue(wolfSSL_set_quic_transport_params(ssl, NULL, 0) == WOLFSSL_SUCCESS);
        wolfSSL_get_peer_quic_transport_params(ssl, &data, &data_len);
        ExpectNull(data);
        ExpectTrue(data_len == 0);
        ExpectTrue(wolfSSL_quic_read_level(ssl) == wolfssl_encryption_initial);
        ExpectTrue(wolfSSL_quic_write_level(ssl) == wolfssl_encryption_initial);
        ExpectTrue(wolfSSL_get_quic_transport_version(ssl) == 0);
        wolfSSL_set_quic_transport_version(ssl, TLSX_KEY_QUIC_TP_PARAMS);
        ExpectTrue(wolfSSL_get_quic_transport_version(ssl) == TLSX_KEY_QUIC_TP_PARAMS);
        wolfSSL_set_quic_use_legacy_codepoint(ssl, 1);
        ExpectTrue(wolfSSL_get_quic_transport_version(ssl) == TLSX_KEY_QUIC_TP_PARAMS_DRAFT);
        wolfSSL_set_quic_use_legacy_codepoint(ssl, 0);
        ExpectTrue(wolfSSL_get_quic_transport_version(ssl) == TLSX_KEY_QUIC_TP_PARAMS);
        /* max flight len during stages of handhshake, we us 16k initial and on
         * app data, and during handshake allow larger for cert exchange. This is
         * more advisory for the network code. ngtcp2 has its own ideas, for example.
         */
        data_len = wolfSSL_quic_max_handshake_flight_len(ssl, wolfssl_encryption_initial);
        ExpectTrue(data_len == 16*1024);
        data_len = wolfSSL_quic_max_handshake_flight_len(ssl, wolfssl_encryption_early_data);
        ExpectTrue(data_len == 0);
        data_len = wolfSSL_quic_max_handshake_flight_len(ssl, wolfssl_encryption_handshake);
        ExpectTrue(data_len >= 16*1024);
        data_len = wolfSSL_quic_max_handshake_flight_len(ssl, wolfssl_encryption_application);
        ExpectTrue(data_len == 16*1024);
        wolfSSL_free(ssl);
        ssl = NULL;
        /* Enabled quic on the ctx */
        ExpectTrue(wolfSSL_CTX_set_quic_method(ctx, &dummy_method) == WOLFSSL_SUCCESS);
        /* It will be enabled on the SSL* */
        ExpectNotNull(ssl = wolfSSL_new(ctx));
        if (ssl == NULL) {
            break;
        }
        ExpectTrue(wolfSSL_is_quic(ssl));
        wolfSSL_free(ssl);
        ssl = NULL;
        wolfSSL_CTX_free(ctx);
        ctx = NULL;
    }

    for (i = 0; invalids[i].name != NULL; ++i) {
        ExpectNotNull(ctx = wolfSSL_CTX_new(invalids[i].method()));
        if (ctx == NULL) {
            break;
        }
        ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
                                                    WOLFSSL_FILETYPE_PEM));
        ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile,
                                                   WOLFSSL_FILETYPE_PEM));
        ExpectFalse(wolfSSL_CTX_set_quic_method(ctx, &dummy_method) == WOLFSSL_SUCCESS);
        ExpectNotNull(ssl = wolfSSL_new(ctx));
        if (ssl == NULL) {
            break;
        }
        ExpectFalse(wolfSSL_set_quic_method(ssl, &dummy_method) == WOLFSSL_SUCCESS);
        ExpectFalse(wolfSSL_is_quic(ssl));
        /* even though not quic, this is the only level we can return */
        ExpectTrue(wolfSSL_quic_read_level(ssl) == wolfssl_encryption_initial);
        ExpectTrue(wolfSSL_quic_write_level(ssl) == wolfssl_encryption_initial);
        wolfSSL_free(ssl);
        ssl = NULL;
        wolfSSL_CTX_free(ctx);
        ctx = NULL;
    }

    /* cleanup */
    if (ssl != NULL) {
        wolfSSL_free(ssl);
        ssl = NULL;
    }
    if (ctx != NULL) {
        wolfSSL_CTX_free(ctx);
        ctx = NULL;
    }

    printf("    test_set_quic_method: %s\n", (EXPECT_SUCCESS()) ? pass : fail);
    return EXPECT_RESULT();
}

#if !defined(NO_WOLFSSL_CLIENT)
static void dump_buffer(const char *name, const byte *p, size_t len, int indent)
{
    size_t i = 0;

    printf("%s[%d] = {", name, (int)len);
    while((p != NULL) && (i < len)) {
        if((i % 0x10) == 0) {
            printf("\n");
            printf("%*s  %04X - ", indent, " ", (int)i);
        }
        else if((i % 0x08) == 0) {
            printf("  ");
        }
        printf("%02X ", p[i]);
        i++;
    }
    printf("\n%*s};\n", indent, " ");
}
#endif

#ifndef NO_WOLFSSL_CLIENT
static size_t fake_record(byte rtype, word32 rlen, uint8_t *rec)
{
    rec[0] = (uint8_t)rtype;
    c32to24(rlen, rec+1);
    return rlen + 4;
}

static size_t shift_record(uint8_t *rec, size_t len, size_t written)
{
    len -= written;
    XMEMMOVE(rec, rec+written, len);
    return len;
}

static void dump_ssl_buffers(WOLFSSL *ssl, FILE *fp)
{
    QuicRecord *qr = ssl->quic.input_head;

    fprintf(fp, "SSL quic data buffered: \n");
    while (qr) {
        fprintf(fp, "  - %d-%d/%d (cap %d, level=%d)\n",
                qr->start, qr->end, qr->len, qr->capacity, qr->level);
        qr = qr->next;
    }
    if ((qr = ssl->quic.scratch)) {
        fprintf(fp, "  scratch: %d-%d/%d (cap %d, level=%d)\n",
                qr->start, qr->end, qr->len, qr->capacity, qr->level);
    }
    else {
        fprintf(fp, "  scratch: -\n");
    }
}

/* SSL_provide_quic_data() and SSL_process_quic_post_handshake() return 1 or
 * 0, so anything else reads as success to a boolean caller. Assert the exact
 * value; "not WOLFSSL_SUCCESS" is what let BUFFER_E go unnoticed.
 * wolfSSL_quic_do_handshake() and wolfSSL_quic_read_write() are exempt. */
static int quic_ret_conforms(const char *fname, int ret)
{
    if (ret != WOLFSSL_SUCCESS && ret != WC_NO_ERR_TRACE(WOLFSSL_FAILURE)) {
        fprintf(stderr, "%s: non-conforming return %d, expected "
                "WOLFSSL_SUCCESS (1) or WOLFSSL_FAILURE (0)\n", fname, ret);
        return 0;
    }
    return 1;
}

/* quic_record_append() derives the room left from qr->len, so a scratch
 * record claiming more than its buffer holds makes the next append copy past
 * the allocation. */
static int quic_scratch_consistent(WOLFSSL *ssl)
{
    QuicRecord *qr = (ssl != NULL) ? ssl->quic.scratch : NULL;

    if (qr != NULL && qr->len > qr->capacity) {
        fprintf(stderr, "scratch record inconsistent: len=%u capacity=%u - "
                "a later append would copy past the allocation\n",
                (unsigned)qr->len, (unsigned)qr->capacity);
        return 0;
    }
    return 1;
}

static int provide_data(WOLFSSL *ssl, WOLFSSL_ENCRYPTION_LEVEL level,
                        const uint8_t *data, size_t len, int excpect_fail)
{
    int ret = wolfSSL_provide_quic_data(ssl, level, data, len);

    if (!quic_ret_conforms("wolfSSL_provide_quic_data", ret)) {
        dump_ssl_buffers(ssl, stdout);
        return 0;
    }
    if ((ret == WOLFSSL_SUCCESS) != !excpect_fail) {
        dump_ssl_buffers(ssl, stdout);
        return 0;
    }
    return 1;
}

static int test_provide_quic_data(void) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx = NULL;
    WOLFSSL *     ssl = NULL;
    uint8_t       lbuffer[16*1024];
    size_t        len = 0;

    XMEMSET(lbuffer, 0, sizeof(lbuffer));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectTrue(wolfSSL_CTX_set_quic_method(ctx, &dummy_method) == WOLFSSL_SUCCESS);
    /* provide_quic_data() feeds CRYPTO packets inside a QUIC Frame into
    * the TLSv1.3 state machine.
     * The data fed is not the QUIC frame, but the TLS record inside it.
     * This may be called several times before SSL_do_handshake() is invoked
     * to process them.
     * During buffering this data, the code checks that:
     * - encryption level only ever increases for subsequent TLS records
     * - a TLS record is received complete before the encryption level increases
     */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    len = fake_record(1, 100, lbuffer);
    ExpectTrue(provide_data(ssl, wolfssl_encryption_initial, lbuffer, 1, 0));
    ExpectTrue(provide_data(ssl, wolfssl_encryption_initial, lbuffer+1, 3, 0));
    ExpectTrue(provide_data(ssl, wolfssl_encryption_initial, lbuffer+4, len, 0)
            );
    len = fake_record(2, 1523, lbuffer);
    ExpectTrue(provide_data(ssl, wolfssl_encryption_handshake, lbuffer, len, 0));
    len = fake_record(2, 1, lbuffer);
    len += fake_record(3, 190, lbuffer+len);
    ExpectTrue(provide_data(ssl, wolfssl_encryption_handshake, lbuffer, len, 0));
    len = fake_record(5, 2049, lbuffer);
    ExpectTrue(provide_data(ssl, wolfssl_encryption_application, lbuffer, len, 0));
    /* adding another record with decreased level must fail */
    len = fake_record(1, 100, lbuffer);
    ExpectTrue(provide_data(ssl, wolfssl_encryption_initial, lbuffer, len, 1));
    wolfSSL_free(ssl);
    ssl = NULL;

    ExpectNotNull(ssl = wolfSSL_new(ctx));
    len = fake_record(1, 100, lbuffer);
    ExpectTrue(provide_data(ssl, wolfssl_encryption_initial, lbuffer, 24, 0));
    len = shift_record(lbuffer, len, 24);
    len += fake_record(2, 4000, lbuffer+len);
    ExpectTrue(provide_data(ssl, wolfssl_encryption_initial, lbuffer, len - 99, 0));
    len = shift_record(lbuffer, len, len - 99);
    len += fake_record(5, 2049, lbuffer+len);
    ExpectTrue(provide_data(ssl, wolfssl_encryption_initial, lbuffer, len, 0));
    /* should be recognized as complete and level increase needs to be accepted */
    len = fake_record(2, 1, lbuffer);
    len += fake_record(3, 190, lbuffer+len);
    ExpectTrue(provide_data(ssl, wolfssl_encryption_handshake, lbuffer, len - 10, 0));
    len = shift_record(lbuffer, len, len - 10);
    /* Change level with incomplete record in lbuffer, needs to fail */
    len += fake_record(5, 8102, lbuffer+len);
    ExpectTrue(provide_data(ssl, wolfssl_encryption_application, lbuffer, len - 10, 1));
    wolfSSL_free(ssl);

    wolfSSL_CTX_free(ctx);

    printf("    test_provide_quic_data: %s\n", (EXPECT_SUCCESS()) ? pass : fail);
    return EXPECT_RESULT();
}

static int test_quic_record_cap(void) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx = NULL;
    WOLFSSL *     ssl = NULL;
    size_t        over = (size_t)WOLFSSL_QUIC_MAX_RECORD_CAPACITY + 512U * 1024U;
    uint8_t *     buf = NULL;
    uint8_t       hdr[4];
    word32        rlen;

    ExpectNotNull(buf = (uint8_t*)XMALLOC(over, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (buf != NULL)
        XMEMSET(buf, 0, over);

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectTrue(wolfSSL_CTX_set_quic_method(ctx, &dummy_method) == WOLFSSL_SUCCESS);

    /* early_data with over-cap length must be rejected */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectTrue(provide_data(ssl, wolfssl_encryption_early_data, buf, over, 1));
    wolfSSL_free(ssl);
    ssl = NULL;

    /* early_data at exactly cap must succeed */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectTrue(provide_data(ssl, wolfssl_encryption_early_data, buf,
                            WOLFSSL_QUIC_MAX_RECORD_CAPACITY, 0));
    wolfSSL_free(ssl);
    ssl = NULL;

    /* early_data at cap+1 must be rejected */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectTrue(provide_data(ssl, wolfssl_encryption_early_data, buf,
                            (size_t)WOLFSSL_QUIC_MAX_RECORD_CAPACITY + 1U, 1));
    wolfSSL_free(ssl);
    ssl = NULL;

    /* early_data well within cap must succeed */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectTrue(provide_data(ssl, wolfssl_encryption_early_data, buf, 1024, 0));
    wolfSSL_free(ssl);
    ssl = NULL;

    /* handshake with over-cap record header must also be rejected */
    rlen = (word32)WOLFSSL_QUIC_MAX_RECORD_CAPACITY + 16U - 4U;
    hdr[0] = 0x16;
    hdr[1] = (byte)(rlen >> 16);
    hdr[2] = (byte)(rlen >> 8);
    hdr[3] = (byte)rlen;
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectTrue(provide_data(ssl, wolfssl_encryption_handshake, hdr, 4, 1));
    wolfSSL_free(ssl);

    wolfSSL_CTX_free(ctx);
    if (buf != NULL)
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    printf("    test_quic_record_cap: %s\n", (EXPECT_SUCCESS()) ? pass : fail);
    return EXPECT_RESULT();
}

/* Every failure path of wolfSSL_provide_quic_data() has to answer with
 * exactly WOLFSSL_FAILURE, see quic_ret_conforms(), and leave the reason
 * where wolfSSL_get_error() finds it, as the documentation promises. */
static int test_quic_provide_data_return(void) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx = NULL;
    WOLFSSL_CTX * plain_ctx = NULL;
    WOLFSSL *     ssl = NULL;
    WOLFSSL *     plain_ssl = NULL;
    uint8_t       lbuffer[1024];
    uint8_t       hdr[4];
    word32        rlen;
    size_t        len;

    XMEMSET(lbuffer, 0, sizeof(lbuffer));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectTrue(wolfSSL_CTX_set_quic_method(ctx, &dummy_method)
               == WOLFSSL_SUCCESS);

    /* not a QUIC WOLFSSL at all */
    ExpectNotNull(plain_ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(plain_ssl = wolfSSL_new(plain_ctx));
    len = fake_record(1, 100, lbuffer);
    ExpectIntEQ(wolfSSL_provide_quic_data(plain_ssl,
                wolfssl_encryption_initial, lbuffer, len), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_error(plain_ssl, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wolfSSL_free(plain_ssl);
    wolfSSL_CTX_free(plain_ctx);

    /* a NULL WOLFSSL has nowhere to keep a reason, but must still not crash
     * and must still answer WOLFSSL_FAILURE */
    len = fake_record(1, 100, lbuffer);
    ExpectIntEQ(wolfSSL_provide_quic_data(NULL, wolfssl_encryption_initial,
                lbuffer, len), WOLFSSL_FAILURE);

    /* encryption level going backwards */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    len = fake_record(1, 100, lbuffer);
    ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_handshake,
                lbuffer, len), WOLFSSL_SUCCESS);
    len = fake_record(1, 100, lbuffer);
    ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_initial,
                lbuffer, len), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_error(ssl, 0),
                WC_NO_ERR_TRACE(QUIC_WRONG_ENC_LEVEL));
    wolfSSL_free(ssl);
    ssl = NULL;

    /* level raised while the record in the scratch is still incomplete */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    len = fake_record(1, 100, lbuffer);
    ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_initial,
                lbuffer, len - 10), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_handshake,
                lbuffer, 4), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_error(ssl, 0),
                WC_NO_ERR_TRACE(QUIC_WRONG_ENC_LEVEL));
    wolfSSL_free(ssl);
    ssl = NULL;

    rlen = (word32)WOLFSSL_QUIC_MAX_RECORD_CAPACITY + 16U - 4U;
    hdr[0] = 0x16;
    hdr[1] = (byte)(rlen >> 16);
    hdr[2] = (byte)(rlen >> 8);
    hdr[3] = (byte)rlen;

    /* over-cap length, whole header in one call, rejected by
     * quic_record_make() */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_initial,
                hdr, 4), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_error(ssl, 0), WC_NO_ERR_TRACE(BUFFER_E));
    wolfSSL_free(ssl);
    ssl = NULL;

    /* the same length with the header split, rejected by
     * quic_record_append() */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_initial,
                hdr, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_initial,
                hdr + 2, 2), WOLFSSL_FAILURE);
    /* the reason has to stay retrievable */
    ExpectIntEQ(wolfSSL_get_error(ssl, 0), WC_NO_ERR_TRACE(BUFFER_E));
    wolfSSL_free(ssl);
    ssl = NULL;

    /* over-cap early data, rejected by quic_record_make() */
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_early_data,
                lbuffer, (size_t)WOLFSSL_QUIC_MAX_RECORD_CAPACITY + 1U),
                WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_error(ssl, 0), WC_NO_ERR_TRACE(BUFFER_E));
    wolfSSL_free(ssl);

    wolfSSL_CTX_free(ctx);

    printf("    test_quic_provide_data_return: %s\n",
           (EXPECT_SUCCESS()) ? pass : fail);
    return EXPECT_RESULT();
}

/* The same for wolfSSL_process_quic_post_handshake(). Its ProcessReply() and
 * SendBuffered() paths are covered by test_quic_key_update_rejected() and
 * test_quic_cert_req_rejected(). */
static int test_quic_post_handshake_return(void) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx = NULL;
    WOLFSSL_CTX * plain_ctx = NULL;
    WOLFSSL *     ssl = NULL;
    WOLFSSL *     plain_ssl = NULL;

    /* not a QUIC WOLFSSL at all */
    ExpectNotNull(plain_ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(plain_ssl = wolfSSL_new(plain_ctx));
    ExpectIntEQ(wolfSSL_process_quic_post_handshake(plain_ssl),
                WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_error(plain_ssl, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wolfSSL_free(plain_ssl);
    wolfSSL_CTX_free(plain_ctx);

    /* a NULL WOLFSSL has nowhere to keep a reason, but must still not crash
     * and must still answer WOLFSSL_FAILURE */
    ExpectIntEQ(wolfSSL_process_quic_post_handshake(NULL), WOLFSSL_FAILURE);

    /* a QUIC WOLFSSL whose handshake has not finished */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectTrue(wolfSSL_CTX_set_quic_method(ctx, &dummy_method)
               == WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_process_quic_post_handshake(ssl), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_error(ssl, 0), WC_NO_ERR_TRACE(NOT_READY_ERROR));
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);

    printf("    test_quic_post_handshake_return: %s\n",
           (EXPECT_SUCCESS()) ? pass : fail);
    return EXPECT_RESULT();
}

/* An over-cap length in a header split across two calls is rejected by
 * quic_record_append(), which keeps the record. The rejected length must not
 * be left on it, or the next call copies past the 2k default buffer. */
static int test_quic_record_cap_split(void) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx = NULL;
    WOLFSSL *     ssl = NULL;
    uint8_t       hdr[4];
    uint8_t       body[512];
    word32        rlen;
    size_t        split;

    XMEMSET(body, 0x41, sizeof(body));

    /* the +4 for the header itself puts this over the cap */
    rlen = (word32)WOLFSSL_QUIC_MAX_RECORD_CAPACITY + 16U - 4U;
    hdr[0] = 0x16;
    hdr[1] = (byte)(rlen >> 16);
    hdr[2] = (byte)(rlen >> 8);
    hdr[3] = (byte)rlen;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectTrue(wolfSSL_CTX_set_quic_method(ctx, &dummy_method)
               == WOLFSSL_SUCCESS);

    /* every way a peer can split the header across two calls */
    for (split = 1; split <= 3; split++) {
        ssl = NULL;
        ExpectNotNull(ssl = wolfSSL_new(ctx));

        /* too few bytes to read the length yet */
        ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_initial,
                    hdr, split), WOLFSSL_SUCCESS);
        ExpectTrue(quic_scratch_consistent(ssl));

        /* completes the header, over the cap, rejected */
        ExpectIntNE(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_initial,
                    hdr + split, 4 - split), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_get_error(ssl, 0), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectTrue(quic_scratch_consistent(ssl));

        /* only safe once the record is known to be consistent: against a
         * library that kept the length, this is the call that overflows */
        if (ssl != NULL && quic_scratch_consistent(ssl)) {
            ExpectIntNE(wolfSSL_provide_quic_data(ssl,
                        wolfssl_encryption_initial, body, sizeof(body)),
                        WOLFSSL_SUCCESS);
            ExpectTrue(quic_scratch_consistent(ssl));
        }

        wolfSSL_free(ssl);
        ssl = NULL;
    }

    /* a legal length split the same way still works, buffer grow included */
    rlen = 4000;
    hdr[1] = (byte)(rlen >> 16);
    hdr[2] = (byte)(rlen >> 8);
    hdr[3] = (byte)rlen;
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_initial,
                hdr, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_initial,
                hdr + 2, 2), WOLFSSL_SUCCESS);
    ExpectTrue(quic_scratch_consistent(ssl));
    ExpectIntEQ(wolfSSL_provide_quic_data(ssl, wolfssl_encryption_initial,
                body, sizeof(body)), WOLFSSL_SUCCESS);
    ExpectTrue(quic_scratch_consistent(ssl));
    wolfSSL_free(ssl);

    wolfSSL_CTX_free(ctx);

    printf("    test_quic_record_cap_split: %s\n",
           (EXPECT_SUCCESS()) ? pass : fail);
    return EXPECT_RESULT();
}

/* size of a handshake message that does not fit into a single TLS record,
 * yet stays below what the record layer accepts for one message */
#define QUIC_SPLIT_MSG_SZ  ((word32)MAX_RECORD_SIZE + 1024)

static int test_quic_record_split(void) {
    EXPECT_DECLS;
    static const byte tp_params[] = {0, 1, 2, 3, 4, 5, 6, 7};
    /* message sizes around the point where a second TLS record is needed,
     * the +1..+4 tails are shorter than a record header */
    static const word32 msg_sizes[] = {
        (word32)MAX_RECORD_SIZE - HANDSHAKE_HEADER_SZ,     /* one record */
        (word32)MAX_RECORD_SIZE - HANDSHAKE_HEADER_SZ + 1,
        (word32)MAX_RECORD_SIZE - HANDSHAKE_HEADER_SZ + 2,
        (word32)MAX_RECORD_SIZE - HANDSHAKE_HEADER_SZ + 3,
        (word32)MAX_RECORD_SIZE - HANDSHAKE_HEADER_SZ + 4,
        QUIC_SPLIT_MSG_SZ
    };
    WOLFSSL_CTX * ctx = NULL;
    WOLFSSL *     ssl = NULL;
    uint8_t *     msg = NULL;
    size_t        len = 0;
    size_t        i;

    ExpectNotNull(msg = (uint8_t*)XMALLOC(
        QUIC_SPLIT_MSG_SZ + HANDSHAKE_HEADER_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectTrue(wolfSSL_CTX_set_quic_method(ctx, &dummy_method)
               == WOLFSSL_SUCCESS);

    for (i = 0; i < XELEM_CNT(msg_sizes); i++) {
        if (msg != NULL) {
            XMEMSET(msg, 0, msg_sizes[i] + HANDSHAKE_HEADER_SZ);
            len = fake_record(server_hello, msg_sizes[i], msg);
        }
        ExpectNotNull(ssl = wolfSSL_new(ctx));
        ExpectTrue(wolfSSL_set_quic_transport_params(ssl, tp_params,
                                                     sizeof(tp_params))
                   == WOLFSSL_SUCCESS);

        /* send the ClientHello, then wait for the server flight */
        ExpectIntNE(wolfSSL_connect(ssl), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_get_error(ssl, 0),
                    WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ));

        ExpectTrue(provide_data(ssl, wolfssl_encryption_initial, msg, len, 0));

        /* every record handed to the record layer must be complete, so the
         * zeroed ServerHello is parsed and rejected on its version */
        ExpectIntNE(wolfSSL_connect(ssl), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_get_error(ssl, 0),
                    WC_NO_ERR_TRACE(VERSION_ERROR));

        wolfSSL_free(ssl);
        ssl = NULL;
    }

    wolfSSL_CTX_free(ctx);
    XFREE(msg, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    printf("    test_quic_record_split: %s\n",
           (EXPECT_SUCCESS()) ? pass : fail);
    return EXPECT_RESULT();
}

static int test_quic_crypt(void) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx = NULL;
    WOLFSSL *     ssl = NULL;
    const WOLFSSL_EVP_CIPHER * aead_cipher = NULL;
    /* check that our enc-/decrypt support in quic rount-trips */
    static const uint8_t key[16] =
    {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
     0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    static const uint8_t aad[] =
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19};
    static const uint8_t iv[] =
    {20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};
    static const uint8_t plaintext[] =
    "hello world\nhello world\nhello world\nhello world\nhello world\n"
    "hello world\nhello world\n";
    static const uint8_t expected[] =
    {0xd3, 0xa8, 0x1d, 0x96, 0x4c, 0x9b, 0x02, 0xd7,
     0x9a, 0xb0, 0x41, 0x07, 0x4c, 0x8c, 0xe2, 0xe0,
     0x2e, 0x83, 0x54, 0x52, 0x45, 0xcb, 0xd4, 0x68,
     0xc8, 0x43, 0x45, 0xca, 0x91, 0xfb, 0xa3, 0x7a,
     0x67, 0xed, 0xe8, 0xd7, 0x5e, 0xe2, 0x33, 0xd1,
     0x3e, 0xbf, 0x50, 0xc2, 0x4b, 0x86, 0x83, 0x55,
     0x11, 0xbb, 0x17, 0x4f, 0xf5, 0x78, 0xb8, 0x65,
     0xeb, 0x9a, 0x2b, 0x8f, 0x77, 0x08, 0xa9, 0x60,
     0x17, 0x73, 0xc5, 0x07, 0xf3, 0x04, 0xc9, 0x3f,
     0x67, 0x4d, 0x12, 0xa1, 0x02, 0x93, 0xc2, 0x3c,
     0xd3, 0xf8, 0x59, 0x33, 0xd5, 0x01, 0xc3, 0xbb,
     0xaa, 0xe6, 0x3f, 0xbb, 0x23, 0x66, 0x94, 0x26,
     0x28, 0x43, 0xa5, 0xfd, 0x2f};
    WOLFSSL_EVP_CIPHER_CTX * enc_ctx = NULL;
    WOLFSSL_EVP_CIPHER_CTX * dec_ctx = NULL;
    uint8_t * encrypted = NULL;
    uint8_t * decrypted = NULL;
    size_t tag_len = 0;
    size_t enc_len = 0;
    size_t dec_len = 0;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectTrue(wolfSSL_CTX_set_quic_method(ctx, &dummy_method) == WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* don't have an AEAD cipher selected before start */
    ExpectTrue(wolfSSL_CIPHER_get_id(wolfSSL_get_current_cipher(ssl)) == 0);
    ExpectNotNull(aead_cipher = wolfSSL_EVP_aes_128_gcm());
    ExpectTrue(wolfSSL_quic_aead_is_gcm(aead_cipher) != 0);
    ExpectTrue(wolfSSL_quic_aead_is_ccm(aead_cipher) == 0);
    ExpectTrue(wolfSSL_quic_aead_is_chacha20(aead_cipher) == 0);

    tag_len = wolfSSL_quic_get_aead_tag_len(aead_cipher);
    ExpectTrue(tag_len == 16);
    dec_len = sizeof(plaintext);
    enc_len = dec_len + tag_len;
    encrypted = (uint8_t*)XMALLOC(enc_len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(encrypted);
    decrypted = (uint8_t*)XMALLOC(dec_len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(decrypted);

    ExpectNotNull(enc_ctx = wolfSSL_quic_crypt_new(aead_cipher, key, iv, 1));
    ExpectTrue(wolfSSL_quic_aead_encrypt(encrypted, enc_ctx,
                                         plaintext, sizeof(plaintext),
                                         NULL, aad, sizeof(aad)) == WOLFSSL_SUCCESS);
    ExpectTrue(memcmp(expected, encrypted, dec_len) == 0);
    ExpectTrue(memcmp(expected+dec_len, encrypted+dec_len, tag_len) == 0);

    ExpectNotNull(dec_ctx = wolfSSL_quic_crypt_new(aead_cipher, key, iv, 0));
    ExpectTrue(wolfSSL_quic_aead_decrypt(decrypted, dec_ctx,
                                         encrypted, enc_len,
                                         NULL, aad, sizeof(aad)) == WOLFSSL_SUCCESS);
    ExpectTrue(memcmp(plaintext, decrypted, dec_len) == 0);

    XFREE(encrypted, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(decrypted, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_EVP_CIPHER_CTX_free(enc_ctx);
    wolfSSL_EVP_CIPHER_CTX_free(dec_ctx);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    printf("    test_quic_crypt: %s\n", (EXPECT_SUCCESS()) ? pass : fail);
    return EXPECT_RESULT();
}

#if !defined(NO_AES) && defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128)
/* QUIC over TLS_AES_128_CCM_SHA256: a round trip through the aead helpers
 * with QUIC's 12 byte nonce and 16 byte tag (RFC 9001 5.3), and a tampered
 * message must fail. CCM is processed at EVP_CipherFinal(). */
static int test_quic_crypt_ccm(void) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx = NULL;
    WOLFSSL *     ssl = NULL;
    const WOLFSSL_EVP_CIPHER * aead_cipher = NULL;
    static const uint8_t key[16] =
    {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
     0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    static const uint8_t aad[] =
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19};
    /* Twelve bytes, as QUIC builds. */
    static const uint8_t iv[12] =
    {20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};
    static const uint8_t plaintext[] =
    "hello world\nhello world\nhello world\n";
    WOLFSSL_EVP_CIPHER_CTX * enc_ctx = NULL;
    WOLFSSL_EVP_CIPHER_CTX * dec_ctx = NULL;
    uint8_t * encrypted = NULL;
    uint8_t * decrypted = NULL;
    size_t tag_len = 0;
    size_t enc_len = 0;
    size_t dec_len = 0;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectTrue(wolfSSL_CTX_set_quic_method(ctx, &dummy_method)
               == WOLFSSL_SUCCESS);
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    ExpectNotNull(aead_cipher = wolfSSL_EVP_aes_128_ccm());
    ExpectTrue(wolfSSL_quic_aead_is_ccm(aead_cipher) != 0);
    ExpectTrue(wolfSSL_quic_aead_is_gcm(aead_cipher) == 0);
    ExpectTrue(wolfSSL_quic_aead_is_chacha20(aead_cipher) == 0);

    /* QUIC's tag length. */
    tag_len = wolfSSL_quic_get_aead_tag_len(aead_cipher);
    ExpectTrue(tag_len == 16);

    dec_len = sizeof(plaintext);
    enc_len = dec_len + tag_len;
    encrypted = (uint8_t*)XMALLOC(enc_len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(encrypted);
    decrypted = (uint8_t*)XMALLOC(dec_len, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(decrypted);

    ExpectNotNull(enc_ctx = wolfSSL_quic_crypt_new(aead_cipher, key, iv, 1));
    /* QUIC's nonce length. */
    if (enc_ctx != NULL) {
        ExpectIntEQ(enc_ctx->ivSz, 12);
        ExpectIntEQ(enc_ctx->authTagSz, 16);
    }

    ExpectTrue(wolfSSL_quic_aead_encrypt(encrypted, enc_ctx,
                                         plaintext, sizeof(plaintext),
                                         NULL, aad, sizeof(aad))
               == WOLFSSL_SUCCESS);

    ExpectNotNull(dec_ctx = wolfSSL_quic_crypt_new(aead_cipher, key, iv, 0));
    ExpectTrue(wolfSSL_quic_aead_decrypt(decrypted, dec_ctx,
                                         encrypted, enc_len,
                                         NULL, aad, sizeof(aad))
               == WOLFSSL_SUCCESS);
    ExpectTrue(XMEMCMP(plaintext, decrypted, dec_len) == 0);

    /* One flipped ciphertext bit must be caught. */
    if ((encrypted != NULL) && (dec_ctx != NULL)) {
        WOLFSSL_EVP_CIPHER_CTX * bad_ctx = NULL;

        encrypted[0] ^= 0x01;
        ExpectNotNull(bad_ctx = wolfSSL_quic_crypt_new(aead_cipher, key, iv,
                                                       0));
        ExpectTrue(wolfSSL_quic_aead_decrypt(decrypted, bad_ctx,
                                             encrypted, enc_len,
                                             NULL, aad, sizeof(aad))
                   != WOLFSSL_SUCCESS);
        wolfSSL_EVP_CIPHER_CTX_free(bad_ctx);
        encrypted[0] ^= 0x01;
    }

    XFREE(encrypted, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(decrypted, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_EVP_CIPHER_CTX_free(enc_ctx);
    wolfSSL_EVP_CIPHER_CTX_free(dec_ctx);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    printf("    test_quic_crypt_ccm: %s\n", (EXPECT_SUCCESS()) ? pass : fail);
    return EXPECT_RESULT();
}
#endif /* !NO_AES && HAVE_AESCCM && WOLFSSL_AES_128 */


typedef struct OutputBuffer {
    byte data[64*1024];
    size_t len;
    WOLFSSL_ENCRYPTION_LEVEL level;
    struct OutputBuffer *next;
} OutputBuffer;

typedef struct {
    const char *name;
    WOLFSSL *ssl;
    OutputBuffer output;
    byte rx_secret[4][1024];
    size_t rx_secret_len[4];
    int early_rx_count;
    byte tx_secret[4][1024];
    size_t tx_secret_len[4];
    int handshake_done;
    int alert_level;
    int alert;
    int alert_count;
    int flushed;
    int verbose;
    byte ticket[16*1024];
    word32 ticket_len;
    byte session[16*1024];
    word32 session_len;
} QuicTestContext;

static int ctx_set_encryption_secrets(WOLFSSL *ssl,
                                      WOLFSSL_ENCRYPTION_LEVEL level,
                                      const uint8_t *read_secret,
                                      const uint8_t *write_secret,
                                      size_t secret_len);
static int ctx_add_handshake_data(WOLFSSL *ssl, WOLFSSL_ENCRYPTION_LEVEL level,
                                  const uint8_t *data, size_t len);
static int ctx_flush_flight(WOLFSSL *ssl);
static int ctx_send_alert(WOLFSSL *ssl, WOLFSSL_ENCRYPTION_LEVEL level,
                          uint8_t err);
#ifdef HAVE_SESSION_TICKET
static int ctx_session_ticket_cb(WOLFSSL* ssl,
                                 const unsigned char* ticket, int ticketSz,
                                 void* cb_ctx);
#endif

static WOLFSSL_QUIC_METHOD ctx_method = {
    ctx_set_encryption_secrets,
    ctx_add_handshake_data,
    ctx_flush_flight,
    ctx_send_alert,
};

#if !defined(NO_WOLFSSL_SERVER)
static WOLFSSL_QUIC_METHOD ctx_method_fail = {
    dummy_set_encryption_secrets_fail,
    ctx_add_handshake_data,
    ctx_flush_flight,
    ctx_send_alert,
};
#endif

static void QuicTestContext_init(QuicTestContext *tctx, WOLFSSL_CTX *ctx,
                                 const char *name, int verbose)
{
    static const byte tp_params_c[] = {0, 1, 2, 3, 4, 5, 6, 7};
    static const byte tp_params_s[] = {7, 6, 5, 4, 3, 2, 1, 0, 1};

    AssertNotNull(tctx);
    memset(tctx, 0, sizeof(*tctx));
    tctx->name = name;
    tctx->ssl = wolfSSL_new(ctx);
    AssertNotNull(tctx->ssl);
    tctx->verbose = verbose;
    wolfSSL_set_app_data(tctx->ssl, tctx);
    AssertTrue(wolfSSL_set_quic_method(tctx->ssl, &ctx_method) == WOLFSSL_SUCCESS);
    wolfSSL_set_verify(tctx->ssl, SSL_VERIFY_NONE, 0);
#ifdef HAVE_SESSION_TICKET
    wolfSSL_UseSessionTicket(tctx->ssl);
    wolfSSL_set_SessionTicket_cb(tctx->ssl, ctx_session_ticket_cb, NULL);
#endif
    if (wolfSSL_is_server(tctx->ssl)) {
        wolfSSL_set_quic_transport_version(tctx->ssl, 0);
        wolfSSL_set_quic_transport_params(tctx->ssl, tp_params_s, sizeof(tp_params_s));
    }
    else {
        wolfSSL_set_quic_transport_version(tctx->ssl, 0);
        wolfSSL_set_quic_transport_params(tctx->ssl, tp_params_c, sizeof(tp_params_c));
    }
    (void)ctx_method;
}

#if !defined(NO_WOLFSSL_SERVER)
static void QuicTestContext_init_fail_cb(QuicTestContext *tctx, WOLFSSL_CTX *ctx,
                                 const char *name, int verbose)
{
    static const byte tp_params_c[] = {0, 1, 2, 3, 4, 5, 6, 7};
    static const byte tp_params_s[] = {7, 6, 5, 4, 3, 2, 1, 0, 1};

    AssertNotNull(tctx);
    memset(tctx, 0, sizeof(*tctx));
    tctx->name = name;
    tctx->ssl = wolfSSL_new(ctx);
    AssertNotNull(tctx->ssl);
    tctx->verbose = verbose;
    wolfSSL_set_app_data(tctx->ssl, tctx);
    AssertTrue(wolfSSL_set_quic_method(tctx->ssl, &ctx_method_fail) == WOLFSSL_SUCCESS);
    wolfSSL_set_verify(tctx->ssl, SSL_VERIFY_NONE, 0);
#ifdef HAVE_SESSION_TICKET
    wolfSSL_UseSessionTicket(tctx->ssl);
    wolfSSL_set_SessionTicket_cb(tctx->ssl, ctx_session_ticket_cb, NULL);
#endif
    if (wolfSSL_is_server(tctx->ssl)) {
        wolfSSL_set_quic_transport_version(tctx->ssl, 0);
        wolfSSL_set_quic_transport_params(tctx->ssl, tp_params_s, sizeof(tp_params_s));
    }
    else {
        wolfSSL_set_quic_transport_version(tctx->ssl, 0);
        wolfSSL_set_quic_transport_params(tctx->ssl, tp_params_c, sizeof(tp_params_c));
    }
    (void)ctx_method;
}
#endif

static void QuicTestContext_free(QuicTestContext *tctx)
{
    OutputBuffer *out, *n;

    if (tctx->ssl) {
        wolfSSL_free(tctx->ssl);
        tctx->ssl = NULL;
    }
    out = tctx->output.next;
    while (out) {
        n = out->next;
        free(out);
        out = n;
    }
}

static int ctx_set_encryption_secrets(WOLFSSL *ssl, WOLFSSL_ENCRYPTION_LEVEL level,
                                      const uint8_t *read_secret,
                                      const uint8_t *write_secret, size_t secret_len)
{
    QuicTestContext *ctx = (QuicTestContext*)wolfSSL_get_app_data(ssl);

    AssertNotNull(ctx);
    AssertTrue(secret_len <= sizeof(ctx->rx_secret[0]));
    if (read_secret) {
        if (level == wolfssl_encryption_early_data)
            ctx->early_rx_count++;
        memcpy(ctx->rx_secret[level], read_secret, secret_len);
        ctx->rx_secret_len[level] = secret_len;
    }
    if (write_secret) {
        memcpy(ctx->tx_secret[level], write_secret, secret_len);
        ctx->tx_secret_len[level] = secret_len;
    }
    AssertNotNull(ctx);
    return 1;
}

static int ctx_add_handshake_data(WOLFSSL *ssl, WOLFSSL_ENCRYPTION_LEVEL level,
                                  const uint8_t *data, size_t len)
{
    QuicTestContext *ctx = (QuicTestContext*)wolfSSL_get_app_data(ssl);
    OutputBuffer *out;

    AssertNotNull(ctx);
    out = &ctx->output;
    while (out->next) {
        out = out->next;
    }
    if (out->level != level) {
        if (out->len > 0) {
            out->next = (OutputBuffer*)calloc(1, sizeof(OutputBuffer));
            out = out->next;
            AssertNotNull(out);
        }
        out->level = level;
    }
    if (ctx->verbose) {
        printf("[%s] add_handshake[enc_level=%d]: %d bytes\n", ctx->name, level, (int)len);
        /* dump_buffer("add", data, len, 0); */
    }
    if (len > 0) {
        AssertTrue(out->len + len < sizeof(out->data));
        memcpy(out->data + out->len, data, len);
        out->len += len;
    }
    return 1;
}

static int ctx_flush_flight(WOLFSSL *ssl)
{
    QuicTestContext *ctx = (QuicTestContext*)wolfSSL_get_app_data(ssl);

    AssertNotNull(ctx);
    ctx->flushed = 1;
    return 1;
}

static int ctx_send_alert(WOLFSSL *ssl, WOLFSSL_ENCRYPTION_LEVEL level, uint8_t err)
{
    QuicTestContext *ctx = (QuicTestContext*)wolfSSL_get_app_data(ssl);

    AssertNotNull(ctx);

    if (ctx->verbose) {
        printf("[%s] send_alert: level=%d, err=%d\n", ctx->name, level, err);
    }
    ctx->alert_level = (int)level;
    ctx->alert = (int)err;
    ctx->alert_count++;
    return 1;
}

#ifdef HAVE_SESSION_TICKET
static int ctx_session_ticket_cb(WOLFSSL* ssl,
                                 const unsigned char* ticket, int ticketSz,
                                 void* cb_ctx)
{
    QuicTestContext *ctx = (QuicTestContext*)wolfSSL_get_app_data(ssl);

    AssertNotNull(ctx);

    (void)cb_ctx;
    if (ticketSz < 0 || (size_t)ticketSz > sizeof(ctx->ticket)) {
        printf("SESSION TICKET callback: ticket given is too large: %d bytes\n",
               ticketSz);
        return 1;
    }
    memset(ctx->ticket, 0, sizeof(ctx->ticket));
    ctx->ticket_len = (word32)ticketSz;
    memcpy(ctx->ticket, ticket, (size_t)ticketSz);
    if (ctx->verbose) {
        printf("Session Ticket[%s]: ", ctx->name);
        dump_buffer("", ticket, (size_t)ticketSz, 4);
    }
    return 0;
}
#endif

static void ctx_dump_output(QuicTestContext *ctx)
{
    dump_buffer("Output", ctx->output.data, ctx->output.len, 0);
}

static void check_handshake_record(const byte *data, size_t data_len,
                                   int *ptype, size_t *prlen)
{
    word32 rlen;
    AssertTrue(data_len >= HANDSHAKE_HEADER_SZ);
    *ptype = data[0];
    c24to32(&data[1], &rlen);
    *prlen = rlen + HANDSHAKE_HEADER_SZ;
}

#if !defined(NO_WOLFSSL_SERVER)
static void ext_dump(const byte *data, size_t data_len, int indent)
{
    size_t idx = 0;
    word16 len16, etype, i;

    printf("%*sextensions:\n", indent, " ");
    while (idx + 4 <= data_len) {
        ato16(&data[idx], &etype); /* extension type */
        ato16(&data[idx+2], &len16); /* extension length */
        if (idx + 4 + len16 > data_len) {
            printf("  unexpected extension length\n");
            break;
        }
        printf("  extension: %04x [", etype);
        for (i = 0; i < len16; ++i) {
            printf("%s0x%02x", (i? ", ": ""), data[idx+4+i]);
        }
        printf("]\n");
        idx += 2 + 2 + len16;
    }
}
#endif

static const byte *ext_find(const byte *data, size_t data_len, int ext_type)
{
    size_t idx = 0;
    word16 len16, etype;

    while (idx < data_len) {
        ato16(&data[idx], &etype); /* extension type */
        if (etype == ext_type) {
            return data + idx;
        }
        ato16(&data[idx+2], &len16); /* extension length */
        idx += 2 + 2 + len16;
    }
    return NULL;
}

static int ext_has(const byte *data, size_t data_len, int ext_type)
{
    return ext_find(data, data_len,ext_type) != NULL;
}

#if !defined(NO_WOLFSSL_SERVER)
static void ext_equals(const byte *data, size_t data_len, int ext_type,
                       const byte *exp_data, size_t exp_len)
{
    const byte *ext;
    word16 len16;

    ext = ext_find(data, data_len, ext_type);
    AssertNotNull(ext);
    ato16(&ext[2], &len16);
    AssertTrue(len16 == exp_len);
    AssertTrue(memcmp(ext + 4, exp_data, exp_len) == 0);
}

static void check_quic_client_hello(const byte *data, size_t data_len,
                                    int verbose, int indent)
{
    size_t idx;
    word16 len16;
    const byte *exts;
    size_t exts_len, rec_len;
    int rec_type;
    static byte ext_sup_version[3] = {0x02, 0x03, 0x04};

    check_handshake_record(data, data_len, &rec_type, &rec_len);
    AssertIntEQ(rec_type, client_hello);
    idx = HANDSHAKE_HEADER_SZ;
    /* the client hello arrives alone */
    AssertIntEQ(rec_len, data_len);
    AssertTrue(data[idx] == SSLv3_MAJOR);
    idx++;
    AssertTrue(data[idx] == TLSv1_2_MINOR);
    idx++;
    idx += 32; /* 32 bytes RANDOM */
    AssertIntEQ(data[idx], 0);  /* session id length MUST be 0, RFC9001 ch. 8.4 */
    idx += 1 + data[idx];
    ato16(&data[idx], &len16); /* ciphers length */
    AssertTrue(len16 > 0);
    idx += 2 + len16;
    AssertTrue(data[idx] == 1);   /* compressions */
    AssertTrue(data[idx+1] == 0);   /* no compression */
    idx += 2;
    ato16(&data[idx], &len16); /* extensions length */
    AssertTrue(len16 > 0);
    exts_len = len16;
    idx += 2;
    exts = &data[idx];
    idx += exts_len;
    AssertTrue(idx <= rec_len); /* should fit */
    for (; idx < rec_len; ++idx) {
        AssertTrue(data[idx] == 0); /* padding */
    }
    ext_equals(exts, exts_len, TLSX_SUPPORTED_VERSIONS,
               ext_sup_version, sizeof(ext_sup_version));
    if (verbose) {
        ext_dump(exts, exts_len, indent);
        dump_buffer("", data, data_len, indent);
    }
}
#endif

static void check_quic_client_hello_tp(OutputBuffer *out, int tp_v1,
                                       int tp_draft)
{
    size_t idx;
    word16 len16;
    const byte *exts;
    size_t exts_len, rec_len;
    int rec_type;

    check_handshake_record(out->data, out->len, &rec_type, &rec_len);
    AssertIntEQ(rec_type, client_hello);
    idx = HANDSHAKE_HEADER_SZ;
    idx += 2; /* old version */
    idx += 32; /* 32 bytes RANDOM */
    idx += 1 + out->data[idx]; /* session id */
    ato16(&out->data[idx], &len16); /* ciphers length */
    idx += 2 + len16;
    idx += 2; /* compression */
    ato16(&out->data[idx], &len16); /* extensions length */
    AssertTrue(len16 > 0);
    exts_len = len16;
    idx += 2;
    exts = &out->data[idx];

    AssertTrue(!ext_has(exts, exts_len, TLSX_KEY_QUIC_TP_PARAMS) == !tp_v1);
    AssertTrue(!ext_has(exts, exts_len, TLSX_KEY_QUIC_TP_PARAMS_DRAFT) == !tp_draft);
}

#if !defined(NO_WOLFSSL_SERVER)
static void check_secrets(QuicTestContext *ctx, WOLFSSL_ENCRYPTION_LEVEL level,
                          size_t rx_len, size_t tx_len)
{
    int idx = (int)level;
    AssertTrue(idx < 4);
    AssertIntEQ(ctx->rx_secret_len[idx], rx_len);
    AssertIntEQ(ctx->tx_secret_len[idx], tx_len);
}

static void assert_secrets_EQ(QuicTestContext *ctx1, QuicTestContext *ctx2,
                              WOLFSSL_ENCRYPTION_LEVEL level)
{
    int idx = (int)level;
    /* rx secrets are the other ones tx secrets */
    AssertIntEQ(ctx1->rx_secret_len[idx], ctx2->tx_secret_len[idx]);
    AssertIntEQ(ctx1->tx_secret_len[idx], ctx2->rx_secret_len[idx]);
    AssertIntEQ(memcmp(ctx1->rx_secret[idx], ctx2->tx_secret[idx],
                ctx1->rx_secret_len[idx]), 0);
    AssertIntEQ(memcmp(ctx1->tx_secret[idx], ctx2->rx_secret[idx],
                ctx1->tx_secret_len[idx]), 0);
}

static void check_ee(const byte *data, size_t data_len, int verbose,
                     int indent)
{
    size_t rec_len, exts_len, idx;
    word16 len16;
    const byte *exts;
    int rec_type;

    check_handshake_record(data, data_len, &rec_type, &rec_len);
    AssertIntEQ(rec_type, encrypted_extensions);
    idx = HANDSHAKE_HEADER_SZ;
    ato16(&data[idx], &len16); /* extensions length */
    AssertTrue(len16 > 0);
    exts_len = len16;
    idx += 2;
    exts = &data[idx];
    if (verbose) {
        ext_dump(exts, exts_len, indent);
        dump_buffer("", data, data_len, indent);
    }
}

static void check_quic_server_hello(const byte *data, size_t data_len,
                                    int verbose, int indent)
{
    size_t idx;
    word16 len16, cipher;
    const byte *exts;
    size_t exts_len, rec_len;
    static byte ext_sup_version[2] = {0x03, 0x04};
    int rec_type;

    check_handshake_record(data, data_len, &rec_type, &rec_len);
    AssertIntEQ(rec_type, server_hello);
    idx = HANDSHAKE_HEADER_SZ;
    AssertTrue(data[idx] == SSLv3_MAJOR);
    idx++;
    AssertTrue(data[idx] == TLSv1_2_MINOR);
    idx++;
    idx += 32; /* 32 bytes RANDOM */
    /* AssertIntEQ(data[idx], 0);  session id of len 0 */
    idx += 1 + data[idx];
    ato16(&data[idx], &cipher); /* cipher selected */
    AssertTrue(cipher != 0);
    idx += 2;
    AssertTrue(data[idx] == 0);   /* null compression */
    idx += 1;
    ato16(&data[idx], &len16); /* extensions length */
    AssertTrue(len16 > 0);
    exts_len = len16;
    idx += 2;
    exts = &data[idx];
    idx += exts_len;
    AssertTrue(idx <= rec_len); /* should fit */
    for (; idx < rec_len; ++idx) {
        AssertTrue(data[idx] == 0); /* padding */
    }
    if (verbose) {
        ext_dump(exts, exts_len, indent);
        dump_buffer("", data, rec_len, indent);
    }
    ext_equals(exts, exts_len, TLSX_SUPPORTED_VERSIONS,
               ext_sup_version, sizeof(ext_sup_version));
}

static void check_crypto_rec(const byte *data, size_t data_len, int verbose,
                             int indent)
{
    size_t rec_len;
    int rec_type;

    check_handshake_record(data, data_len, &rec_type, &rec_len);
    if (verbose) {
        dump_buffer("", data, rec_len, indent);
    }
}

static void check_crypto_records(QuicTestContext *from, OutputBuffer *out,
                                 int indent, char *rec_log,
                                 size_t rec_log_size)
{
    const byte *data = out->data;
    size_t data_len = out->len;
    size_t rec_len;
    int rec_type;
    const char *rec_name;
    char lbuffer[128];
    void (*check_rec) (const byte *d, size_t l, int v, int indent);

    while (data_len > 0) {
        check_handshake_record(data, data_len, &rec_type, &rec_len);
        if (rec_len > data_len) {
            printf("%*sINCOMPLETE CRYPTO?: ", indent, " ");
            dump_buffer("", data, data_len, indent);
        }
        AssertTrue(rec_len <= data_len);
        check_rec = check_crypto_rec;
        switch (rec_type) {
            case client_hello:
                rec_name = "ClientHello";
                check_rec = check_quic_client_hello;
                break;
            case server_hello:
                rec_name = "ServerHello";
                check_rec = check_quic_server_hello;
                break;
            case session_ticket:
                rec_name = "SessionTicket";
                break;
            case encrypted_extensions:
                rec_name = "EncryptedExtension";
                check_rec = check_ee;
#ifdef WOLFSSL_EARLY_DATA
                /* Advertise acceptance only if QUIC received the read key. */
                AssertTrue(rec_len >= HANDSHAKE_HEADER_SZ + OPAQUE16_LEN);
                AssertIntEQ(ext_has(data + HANDSHAKE_HEADER_SZ + OPAQUE16_LEN,
                    rec_len - HANDSHAKE_HEADER_SZ - OPAQUE16_LEN,
                    TLSX_EARLY_DATA), from->early_rx_count);
#endif
                break;
            case certificate:
                rec_name = "Certificate";
                break;
            case certificate_verify:
                rec_name = "CertificateVerify";
                break;
            case finished:
                rec_name = "Finished";
                break;
            default:
                (void)XSNPRINTF(lbuffer, sizeof(lbuffer), "%d", rec_type);
                rec_name = lbuffer;
                break;
        }

        if (rec_log) {
            if (*rec_log) XSTRLCAT(rec_log, ":", rec_log_size);
            XSTRLCAT(rec_log, rec_name, rec_log_size);
        }
        if (from->verbose) printf("%*sCRYPTO[%s]: ", indent, " ", rec_name);
        check_rec(data, rec_len, from->verbose, indent);
        if (from->verbose) printf("\n");
        data += rec_len;
        data_len -= rec_len;
    }
}

static void QuicTestContext_forward(QuicTestContext *from, QuicTestContext *to,
                                    char *rec_log, size_t rec_log_size)
{
    int ret;
    OutputBuffer *out, *old;

    out = &from->output;
    while (out->len > 0) {
        if (from->verbose) {
            printf("[%s -> %s] forward %d bytes at level %d\n",
                   from->name, to->name, (int)out->len, out->level);
        }
        if (out->level == wolfssl_encryption_early_data) {
            if (from->verbose) {
                dump_buffer("EarlyData", out->data, out->len, 4);
            }
        }
        else {
            check_crypto_records(from, out, 4, rec_log, rec_log_size);
        }
        ret = wolfSSL_provide_quic_data(to->ssl, out->level, out->data,
                                        out->len);
        out->len = 0;
        AssertIntEQ(ret, WOLFSSL_SUCCESS);
        if (out->next) {
            old = out->next;
            memcpy(out, out->next, sizeof(*out));
            free(old);
        }
    }
}

typedef struct {
    QuicTestContext *client;
    QuicTestContext *server;
    int started;
    int verbose;
    char rec_log[16*1024];
    int sent_early_data;
    int accept_early_data;
    /* holds more than one TLS record worth of early data */
    char early_data[32*1024];
    size_t early_data_len;
} QuicConversation;

static void QuicConversation_init(QuicConversation *conv,
                                  QuicTestContext *tclient,
                                  QuicTestContext *tserver)
{
    memset(conv, 0, sizeof(*conv));
    conv->client = tclient;
    conv->server = tserver;
    conv->verbose = tclient->verbose && tserver->verbose;
}

static int QuicConversation_start(QuicConversation *conv, const byte *data,
                                  size_t data_len, size_t *pwritten)
{
    int ret;

    AssertFalse(conv->started);

    if (conv->verbose) {
        printf("[%s <-> %s] starting\n", conv->client->name,
               conv->server->name);
    }
    if (data && data_len > 0) {
#ifdef WOLFSSL_EARLY_DATA
        int written;
        ret = wolfSSL_write_early_data(conv->client->ssl, data, (int)data_len,
                                       &written);
        if (ret < 0) {
            int err = wolfSSL_get_error(conv->client->ssl, ret);
            char lbuffer[1024];
            printf("EARLY DATA ret = %d, error = %d, %s\n", ret, err,
                   wolfSSL_ERR_error_string((unsigned long)err, lbuffer));
            AssertTrue(0);
        }
        *pwritten = (size_t)written;
        conv->sent_early_data = 1;
#else
        fprintf(stderr, "Cannot send EARLY DATA without feature enabled!\n");
        AssertTrue(0);
#endif
    }
    else {
        ret = wolfSSL_connect(conv->client->ssl);
        if (ret != WOLFSSL_SUCCESS) {
            AssertIntEQ(wolfSSL_get_error(conv->client->ssl, 0),
                        WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ));
        }
        if (pwritten) *pwritten = 0;
    }
    conv->started = 1;
    return ret;
}

static int QuicConversation_step(QuicConversation *conv, int may_fail)
{
    int n;

    if (!conv->started) {
        n = wolfSSL_connect(conv->client->ssl);
        if ((n != WOLFSSL_SUCCESS) &&
            (wolfSSL_get_error(conv->client->ssl, 0) !=
            WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ))) {
            if (may_fail) return 0;
            AssertIntEQ(WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ),
                        wolfSSL_get_error(conv->client->ssl, 0));
        }
        conv->started = 1;
    }
    if (conv->server->output.len > 0) {
        QuicTestContext_forward(conv->server, conv->client, conv->rec_log,
                                sizeof(conv->rec_log));
        n = wolfSSL_quic_read_write(conv->client->ssl);
        if ((n != WOLFSSL_SUCCESS) &&
            (wolfSSL_get_error(conv->client->ssl, 0) !=
             WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ))) {
            if (may_fail) return 0;
            AssertIntEQ(WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ),
                        wolfSSL_get_error(conv->client->ssl, 0));
        }
        return 1;
    }
    else if (conv->client->output.len > 0) {
        QuicTestContext_forward(conv->client, conv->server, conv->rec_log,
                                sizeof(conv->rec_log));
#ifdef WOLFSSL_EARLY_DATA
        if (conv->accept_early_data) {
            int written;
            n = wolfSSL_read_early_data(conv->server->ssl,
                                        conv->early_data + conv->early_data_len,
                                        (int)(sizeof(conv->early_data) - conv->early_data_len),
                                        &written);
            if (n < 0) {
                if (wolfSSL_get_error(conv->server->ssl, 0) != WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ)) {
                    if (may_fail) return 0;
                    AssertIntEQ(wolfSSL_get_error(conv->server->ssl, 0),
                                WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ));
                }
            }
            else if (n > 0) {
                conv->early_data_len += (size_t)n;
                if (conv->verbose)
                    printf("RECVed early data, len now=%d\n",
                           (int)conv->early_data_len);
            }
        }
        else
 #endif /* WOLFSSL_EARLY_DATA */
        {
            n = wolfSSL_quic_read_write(conv->server->ssl);
            if (n != WOLFSSL_SUCCESS
                && wolfSSL_get_error(conv->server->ssl, 0) != WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ)) {
                if (may_fail) return 0;
                AssertIntEQ(wolfSSL_get_error(conv->server->ssl, 0),
                            WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ));
            }
        }
        return 1;
    }
    return 0;
}

static void QuicConversation_do(QuicConversation *conv)
{
    if (!conv->started) {
        QuicConversation_start(conv, NULL, 0, NULL);
    }

    while (1) {
        if (!QuicConversation_step(conv, 0)) {
            int c_err = wolfSSL_get_error(conv->client->ssl, 0);
            int s_err = wolfSSL_get_error(conv->server->ssl, 0);
            if (c_err == 0 && s_err == 0) {
                break;  /* handshake done */
            }
            printf("Neither tclient nor server have anything to send, "
                   "but client_error=%d, server_error=%d\n",
                   c_err, s_err);
            AssertFalse(1);
        }
    }
}

#ifdef HAVE_SESSION_TICKET

static void QuicConversation_fail(QuicConversation *conv)
{
    if (!conv->started) {
        QuicConversation_start(conv, NULL, 0, NULL);
    }

    while (1) {
        if (!QuicConversation_step(conv, 1)) {
            int c_err = wolfSSL_get_error(conv->client->ssl, 0);
            int s_err = wolfSSL_get_error(conv->server->ssl, 0);
            AssertTrue(c_err != 0 || s_err != 0);
            break;
        }
    }
}

#endif /* HAVE_SESSION_TICKET */
#endif

static int test_quic_client_hello(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx = NULL;
    QuicTestContext tctx;

    (void)ctx_dump_output;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));

    QuicTestContext_init(&tctx, ctx, "client", verbose);
    /* Without any QUIC transport params, this needs to fail */
    ExpectTrue(wolfSSL_set_quic_transport_params(tctx.ssl, NULL, 0) == WOLFSSL_SUCCESS);
    ExpectTrue(wolfSSL_quic_read_write(tctx.ssl) != 0);
    ExpectIntEQ(wolfSSL_get_error(tctx.ssl, 0),
                WC_NO_ERR_TRACE(QUIC_TP_MISSING_E));
    QuicTestContext_free(&tctx);

    /* Set transport params, expect both extensions */
    QuicTestContext_init(&tctx, ctx, "client", verbose);
#ifdef HAVE_SNI
    wolfSSL_UseSNI(tctx.ssl, WOLFSSL_SNI_HOST_NAME,
                   "wolfssl.com", sizeof("wolfssl.com")-1);
#endif
    ExpectTrue(wolfSSL_connect(tctx.ssl) != 0);
    ExpectIntEQ(wolfSSL_get_error(tctx.ssl, 0),
                WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ));
    check_quic_client_hello_tp(&tctx.output, 1, 1);
    QuicTestContext_free(&tctx);

    /* Set transport params v1, expect v1 extension */
    QuicTestContext_init(&tctx, ctx, "client", verbose);
    wolfSSL_set_quic_transport_version(tctx.ssl, TLSX_KEY_QUIC_TP_PARAMS);
    ExpectTrue(wolfSSL_connect(tctx.ssl) != 0);
    check_quic_client_hello_tp(&tctx.output, 1, 0);
    QuicTestContext_free(&tctx);

    /* Set transport params draft, expect draft extension */
    QuicTestContext_init(&tctx, ctx, "client", verbose);
    wolfSSL_set_quic_transport_version(tctx.ssl,
                                       TLSX_KEY_QUIC_TP_PARAMS_DRAFT);
    ExpectTrue(wolfSSL_connect(tctx.ssl) != 0);
    check_quic_client_hello_tp(&tctx.output, 0, 1);
    QuicTestContext_free(&tctx);

    /* Set transport params 0, expect both extension */
    QuicTestContext_init(&tctx, ctx, "client", verbose);
    wolfSSL_set_quic_transport_version(tctx.ssl, 0);
    ExpectTrue(wolfSSL_connect(tctx.ssl) != 0);
    check_quic_client_hello_tp(&tctx.output, 1, 1);
    QuicTestContext_free(&tctx);

    wolfSSL_CTX_free(ctx);
    printf("    test_quic_client_hello: %s\n", EXPECT_SUCCESS() ? pass : fail);

    return EXPECT_RESULT();
}
#endif /* !NO_WOLFSSL_CLIENT */

#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
static int test_quic_server_hello(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx_c = NULL;
    WOLFSSL_CTX * ctx_s = NULL;
    QuicTestContext tclient, tserver;
    QuicConversation conv;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
                                                WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
                                               WOLFSSL_FILETYPE_PEM));

    /* setup ssls */
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);

    /* connect */
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_step(&conv, 0);
    /* check established/missing secrets */
    check_secrets(&tserver, wolfssl_encryption_initial, 0, 0);
    check_secrets(&tserver, wolfssl_encryption_handshake,
        DEFAULT_TLS_DIGEST_SZ, DEFAULT_TLS_DIGEST_SZ);
    check_secrets(&tserver, wolfssl_encryption_application,
        DEFAULT_TLS_DIGEST_SZ, DEFAULT_TLS_DIGEST_SZ);
    check_secrets(&tclient, wolfssl_encryption_handshake, 0, 0);
    /* feed the server data to the client */
    QuicConversation_step(&conv, 0);
    /* client has generated handshake secret */
    check_secrets(&tclient, wolfssl_encryption_handshake,
        DEFAULT_TLS_DIGEST_SZ, DEFAULT_TLS_DIGEST_SZ);
    /* continue the handshake till done */
    conv.started = 1;
    /* run till end */
    QuicConversation_do(&conv);
    ExpectIntEQ(tclient.output.len, 0);
    ExpectIntEQ(tserver.output.len, 0);
    /* what have we seen? */
#ifdef HAVE_SESSION_TICKET
    ExpectStrEQ(conv.rec_log, "ClientHello:ServerHello:EncryptedExtension:"
        "Certificate:CertificateVerify:Finished:Finished:SessionTicket");
#else
    ExpectStrEQ(conv.rec_log, "ClientHello:ServerHello:EncryptedExtension:"
        "Certificate:CertificateVerify:Finished:Finished");
#endif
    /* we are at application encryption level */
    ExpectTrue(wolfSSL_quic_read_level(tclient.ssl) == wolfssl_encryption_application);
    ExpectTrue(wolfSSL_quic_write_level(tclient.ssl) == wolfssl_encryption_application);
    ExpectTrue(wolfSSL_quic_read_level(tserver.ssl) == wolfssl_encryption_application);
    ExpectTrue(wolfSSL_quic_write_level(tserver.ssl) == wolfssl_encryption_application);
    /* the last client write (FINISHED) was at handshake level */
    ExpectTrue(tclient.output.level == wolfssl_encryption_handshake);
    /* we have the app secrets */
    check_secrets(&tclient, wolfssl_encryption_application,
        DEFAULT_TLS_DIGEST_SZ, DEFAULT_TLS_DIGEST_SZ);
    check_secrets(&tserver, wolfssl_encryption_application,
        DEFAULT_TLS_DIGEST_SZ, DEFAULT_TLS_DIGEST_SZ);
    /* verify client and server have the same secrets established */
    assert_secrets_EQ(&tclient, &tserver, wolfssl_encryption_handshake);
    assert_secrets_EQ(&tclient, &tserver, wolfssl_encryption_application);
    /* AEAD cipher should be known */
    ExpectNotNull(wolfSSL_quic_get_aead(tclient.ssl));
    ExpectNotNull(wolfSSL_quic_get_aead(tserver.ssl));
    /* What was negiotiated and is it the same? */
    ExpectIntEQ(wolfSSL_get_peer_quic_transport_version(tclient.ssl),
                wolfSSL_get_peer_quic_transport_version(tserver.ssl));

    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    printf("    test_quic_server_hello: %s\n", EXPECT_RESULT() ? pass : fail);
    return EXPECT_RESULT();
}

#if defined(HAVE_SESSION_TICKET) && defined(WOLFSSL_EARLY_DATA)
#define QUIC_CLEAR_REUSE_0RTT
#endif

/* wolfSSL_clear() resets a WOLFSSL for the next connection, the second
 * handshake uses 0-RTT because the early data key is the only one reaching
 * wolfSSL_quic_keys_active() without enc_level_*_next being staged first. */
static int test_quic_clear_reuse(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx_c = NULL;
    WOLFSSL_CTX * ctx_s = NULL;
    QuicTestContext tclient, tserver;
    QuicConversation conv;
#ifdef QUIC_CLEAR_REUSE_0RTT
    WOLFSSL_SESSION * session = NULL;
    const byte        early_data[] = "Nulla dies sine linea!";
    size_t            ed_written = 0;
#endif

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
                                                WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
                                               WOLFSSL_FILETYPE_PEM));

    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
#ifdef QUIC_CLEAR_REUSE_0RTT
    /* so the ticket this hands out lets the second handshake use 0-RTT */
    wolfSSL_set_quic_early_data_enabled(tserver.ssl, 1);
#endif

    /* run a complete handshake, it leaves both ends at application level */
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_do(&conv);
    ExpectIntEQ(tclient.output.len, 0);
    ExpectIntEQ(tserver.output.len, 0);
    ExpectTrue(wolfSSL_quic_read_level(tclient.ssl)
               == wolfssl_encryption_application);
    ExpectTrue(wolfSSL_quic_write_level(tclient.ssl)
               == wolfssl_encryption_application);
#ifdef QUIC_CLEAR_REUSE_0RTT
    ExpectTrue(tclient.ticket_len > 0);
    ExpectNotNull(session = wolfSSL_get1_session(tclient.ssl));
#endif

    /* hand both objects back for the next connection */
    ExpectIntEQ(wolfSSL_clear(tclient.ssl), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_clear(tserver.ssl), WOLFSSL_SUCCESS);

    /* both levels are where a fresh object starts */
    ExpectTrue(wolfSSL_quic_read_level(tclient.ssl)
               == wolfssl_encryption_initial);
    ExpectTrue(wolfSSL_quic_write_level(tclient.ssl)
               == wolfssl_encryption_initial);
    ExpectTrue(wolfSSL_quic_read_level(tserver.ssl)
               == wolfssl_encryption_initial);
    ExpectTrue(wolfSSL_quic_write_level(tserver.ssl)
               == wolfssl_encryption_initial);

    /* the enc_level_*_next fields have no getter, so run a second, complete
     * handshake and let it copy them into the levels that do */
    QuicConversation_init(&conv, &tclient, &tserver);
#ifdef QUIC_CLEAR_REUSE_0RTT
    ExpectIntEQ(wolfSSL_set_session(tclient.ssl, session), WOLFSSL_SUCCESS);
    wolfSSL_set_quic_early_data_enabled(tserver.ssl, 1);
    conv.accept_early_data = 1;

    /* client writes the ClientHello and the early data after it */
    QuicConversation_start(&conv, early_data, sizeof(early_data), &ed_written);
    ExpectIntEQ(ed_written, sizeof(early_data));
    /* installing the early data write key must not move the write level */
    ExpectTrue(wolfSSL_quic_write_level(tclient.ssl)
               == wolfssl_encryption_initial);

    /* server is still reading with the early data key here, so installing
     * it must not have moved the read level either */
    ExpectIntEQ(QuicConversation_step(&conv, 0), 1);
    ExpectTrue(wolfSSL_quic_read_level(tserver.ssl)
               == wolfssl_encryption_initial);
#endif
    QuicConversation_do(&conv);
    ExpectIntEQ(tclient.output.len, 0);
    ExpectIntEQ(tserver.output.len, 0);
#ifdef QUIC_CLEAR_REUSE_0RTT
    ExpectIntEQ(wolfSSL_get_early_data_status(tclient.ssl),
                WOLFSSL_EARLY_DATA_ACCEPTED);
    ExpectIntEQ(conv.early_data_len, sizeof(early_data));
    ExpectStrEQ(conv.early_data, (const char*)early_data);
    wolfSSL_SESSION_free(session);
#endif

    /* and the reused objects end up where the fresh ones did */
    ExpectTrue(wolfSSL_quic_read_level(tclient.ssl)
               == wolfssl_encryption_application);
    ExpectTrue(wolfSSL_quic_write_level(tclient.ssl)
               == wolfssl_encryption_application);
    ExpectTrue(wolfSSL_quic_read_level(tserver.ssl)
               == wolfssl_encryption_application);
    ExpectTrue(wolfSSL_quic_write_level(tserver.ssl)
               == wolfssl_encryption_application);

    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    printf("    test_quic_clear_reuse: %s\n", EXPECT_RESULT() ? pass : fail);
    return EXPECT_RESULT();
}
#undef QUIC_CLEAR_REUSE_0RTT

/* how far the ClientHello is driven past MAX_RECORD_SIZE, and the payload
 * the probe run uses to measure everything else in it */
#define QUIC_BIG_TP_MARGIN  1024
#define QUIC_TP_PROBE_SZ    16
/* wolfSSL rejects a transport parameter payload above this */
#define QUIC_TP_MAX_SZ      65535

/* length of the ClientHello this client sends with a payload of tp_sz
 * transport parameter bytes in it */
static size_t quic_client_hello_len(WOLFSSL_CTX *ctx, const byte *tp,
                                    size_t tp_sz, int verbose)
{
    QuicTestContext tctx;
    size_t          len;

    QuicTestContext_init(&tctx, ctx, "probe", verbose);
    wolfSSL_set_quic_transport_version(tctx.ssl, TLSX_KEY_QUIC_TP_PARAMS);
    AssertIntEQ(wolfSSL_set_quic_transport_params(tctx.ssl, tp, tp_sz),
                WOLFSSL_SUCCESS);
    AssertIntNE(wolfSSL_connect(tctx.ssl), WOLFSSL_SUCCESS);
    AssertIntEQ(wolfSSL_get_error(tctx.ssl, 0),
                WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ));
    len = tctx.output.len;
    QuicTestContext_free(&tctx);
    return len;
}

static int test_quic_big_client_hello(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx_c = NULL;
    WOLFSSL_CTX * ctx_s = NULL;
    QuicTestContext tclient, tserver;
    QuicConversation conv;
    byte            probe[QUIC_TP_PROBE_SZ];
    byte *          tp_params = NULL;
    const uint8_t * peer_params = NULL;
    size_t          peer_len = 0;
    size_t          base_len = 0;
    size_t          tp_sz = 0;
    size_t          i;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
                                                WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
                                               WOLFSSL_FILETYPE_PEM));

    /* the size of a ClientHello varies a lot with the enabled key shares,
     * so measure one and size the transport parameters from that */
    XMEMSET(probe, 0x42, sizeof(probe));
    if (ctx_c != NULL) {
        base_len = quic_client_hello_len(ctx_c, probe, sizeof(probe), verbose);
    }
    ExpectTrue(base_len > (size_t)QUIC_TP_PROBE_SZ);
    ExpectTrue(base_len < (size_t)MAX_RECORD_SIZE);
    if (base_len > (size_t)QUIC_TP_PROBE_SZ &&
        base_len < (size_t)MAX_RECORD_SIZE) {
        tp_sz = (size_t)MAX_RECORD_SIZE + QUIC_BIG_TP_MARGIN
                - (base_len - (size_t)QUIC_TP_PROBE_SZ);
    }
    ExpectTrue(tp_sz > 0);
    ExpectTrue(tp_sz <= (size_t)QUIC_TP_MAX_SZ);
    /* the ClientHello still has to fit into a single handshake message */
    ExpectTrue((size_t)MAX_RECORD_SIZE + QUIC_BIG_TP_MARGIN
               < (size_t)MAX_HANDSHAKE_SZ);

    if (tp_sz > 0) {
        ExpectNotNull(tp_params = (byte*)XMALLOC(tp_sz, NULL,
                                                 DYNAMIC_TYPE_TMP_BUFFER));
    }
    if (tp_params != NULL) {
        /* a pattern, so a mis-ordered reassembly is detected as well */
        for (i = 0; i < tp_sz; i++) {
            tp_params[i] = (byte)(i & 0xff);
        }
    }

    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    /* a single transport parameter extension, the default sends both the
     * v1 and the draft one */
    wolfSSL_set_quic_transport_version(tclient.ssl, TLSX_KEY_QUIC_TP_PARAMS);
    ExpectTrue(wolfSSL_set_quic_transport_params(tclient.ssl, tp_params,
                                                 tp_sz)
               == WOLFSSL_SUCCESS);

    /* the ClientHello has to span more than one TLS record, or this test
     * checks nothing */
    ExpectIntNE(wolfSSL_connect(tclient.ssl), WOLFSSL_SUCCESS);
    ExpectTrue(tclient.output.len > (size_t)MAX_RECORD_SIZE);

    /* the server reassembles the ClientHello from several TLS records */
    QuicConversation_init(&conv, &tclient, &tserver);
    conv.started = 1;
    QuicConversation_do(&conv);
    ExpectIntEQ(tclient.output.len, 0);
    ExpectIntEQ(tserver.output.len, 0);
    ExpectTrue(wolfSSL_quic_read_level(tclient.ssl)
               == wolfssl_encryption_application);
    ExpectTrue(wolfSSL_quic_read_level(tserver.ssl)
               == wolfssl_encryption_application);

    /* and got the parameters out of it unchanged */
    wolfSSL_get_peer_quic_transport_params(tserver.ssl, &peer_params,
                                           &peer_len);
    ExpectIntEQ(peer_len, tp_sz);
    ExpectNotNull(peer_params);
    ExpectIntEQ(XMEMCMP(peer_params, tp_params, tp_sz), 0);

    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    XFREE(tp_params, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    printf("    test_quic_big_client_hello: %s\n",
           EXPECT_SUCCESS() ? pass : fail);
    return EXPECT_RESULT();
}

static int test_quic_server_hello_fail(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx_c = NULL;
    WOLFSSL_CTX * ctx_s = NULL;
    QuicTestContext tclient, tserver;
    QuicConversation conv;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
                                                WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
                                               WOLFSSL_FILETYPE_PEM));

    /* setup ssls */
    QuicTestContext_init_fail_cb(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);

    /* connect */
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_step(&conv, 0);
    /* check established/missing secrets */
    check_secrets(&tserver, wolfssl_encryption_initial, 0, 0);
    check_secrets(&tserver, wolfssl_encryption_handshake,
        DEFAULT_TLS_DIGEST_SZ, DEFAULT_TLS_DIGEST_SZ);
    check_secrets(&tserver, wolfssl_encryption_application,
        DEFAULT_TLS_DIGEST_SZ, DEFAULT_TLS_DIGEST_SZ);
    check_secrets(&tclient, wolfssl_encryption_handshake, 0, 0);
    /* feed the server data to the client. This is when the cb will fail */
    QuicConversation_step(&conv, 1);
    /* confirm failure to generate secrets */
    {
        int idx = (int)wolfssl_encryption_handshake;
        ExpectTrue(idx < 4);
        ExpectIntEQ(tclient.rx_secret_len[idx], 0);
        ExpectIntEQ(tclient.tx_secret_len[idx], 0);
    }
    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    printf("    test_quic_server_hello_fail: %s\n",
           EXPECT_RESULT() ? pass : fail);
    return EXPECT_RESULT();
}

static int test_quic_key_update_rejected(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx_c = NULL;
    WOLFSSL_CTX * ctx_s = NULL;
    QuicTestContext tclient, tserver;
    QuicConversation conv;
    WOLFSSL_ALERT_HISTORY h;
    uint8_t lbuffer[16];
    size_t len;
    int ret;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
                                                WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
                                               WOLFSSL_FILETYPE_PEM));

    /* complete a normal QUIC handshake */
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_do(&conv);

    /* RFC 9001 section 6: a QUIC connection must not send a TLS KeyUpdate;
     * key updates are handled at the QUIC packet-protection layer. The
     * public wolfSSL_update_keys() must refuse on a QUIC connection. */
    ExpectIntEQ(wolfSSL_update_keys(tserver.ssl),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* RFC 9001 section 6: a TLS KeyUpdate handshake message must be rejected
     * as a fatal unexpected_message connection error when running over QUIC.
     * Feed a key_update (update_not_requested) as post-handshake CRYPTO data
     * and confirm the server refuses to process it. */
    len = fake_record(key_update, OPAQUE8_LEN, lbuffer);
    lbuffer[HANDSHAKE_HEADER_SZ] = update_not_requested;
    ExpectIntEQ(wolfSSL_provide_quic_data(tserver.ssl,
                wolfssl_encryption_application, lbuffer, len), WOLFSSL_SUCCESS);
    ret = wolfSSL_process_quic_post_handshake(tserver.ssl);
    ExpectIntEQ(ret, WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_error(tserver.ssl, 0),
                WC_NO_ERR_TRACE(SANITY_MSG_E));
    /* 0x0100 | unexpected_message = 0x010a, the code RFC 9001 Section 6
     * requires - and exactly one alert for one message. */
    ExpectIntEQ(tserver.alert, unexpected_message);
    ExpectIntEQ(tserver.alert_count, 1);
    /* Recorded as the plain TLS alert, as on TLS connections; a transport
     * code would be offset by 0x0100 (see test_quic_ticket_max_early_data). */
    ExpectIntEQ(wolfSSL_get_alert_history(tserver.ssl, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_tx.code, unexpected_message);
    ExpectIntEQ(h.last_tx.level, alert_fatal);

    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    printf("    test_quic_key_update_rejected: %s\n",
           EXPECT_RESULT() ? pass : fail);
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_POST_HANDSHAKE_AUTH
static int test_quic_cert_req_rejected(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX * ctx_c = NULL;
    WOLFSSL_CTX * ctx_s = NULL;
    QuicTestContext tclient, tserver;
    QuicConversation conv;
    uint8_t lbuffer[16];
    size_t len;
    int ret;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
                                                WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
                                               WOLFSSL_FILETYPE_PEM));
    ExpectIntEQ(wolfSSL_CTX_allow_post_handshake_auth(ctx_c), 0);

    /* complete a normal QUIC handshake */
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_do(&conv);

    /* RFC 9001 section 4.4: servers must not send post-handshake
     * CertificateRequest messages and clients must treat their receipt as a
     * connection error. */
    len = fake_record(certificate_request, OPAQUE8_LEN, lbuffer);
    lbuffer[HANDSHAKE_HEADER_SZ] = 0;
    ExpectIntEQ(wolfSSL_provide_quic_data(tclient.ssl,
                wolfssl_encryption_application, lbuffer, len), WOLFSSL_SUCCESS);
    ret = wolfSSL_process_quic_post_handshake(tclient.ssl);
    ExpectIntEQ(ret, WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_error(tclient.ssl, 0),
                WC_NO_ERR_TRACE(OUT_OF_ORDER_E));

    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    printf("    test_quic_cert_req_rejected: %s\n",
           EXPECT_RESULT() ? pass : fail);
    return EXPECT_RESULT();
}
#endif /* WOLFSSL_POST_HANDSHAKE_AUTH */

/* This has gotten a bit out of hand. */
#if (defined(OPENSSL_ALL) || (defined(OPENSSL_EXTRA) && \
    (defined(HAVE_STUNNEL) || defined(WOLFSSL_NGINX) || \
    defined(HAVE_LIGHTY) || defined(WOLFSSL_HAPROXY) || \
    defined(WOLFSSL_OPENSSH) || defined(HAVE_SBLIM_SFCB)))) \
    && defined(HAVE_ALPN) && defined(HAVE_SNI)
#define REALLY_HAVE_ALPN_AND_SNI
#else
#undef REALLY_HAVE_ALPN_AND_SNI
#endif

#ifdef REALLY_HAVE_ALPN_AND_SNI
struct stripe_buffer {
    char stripe[256];
};

static int inspect_SNI(WOLFSSL *ssl, int *ad, void *baton)
{
    struct stripe_buffer *stripe = (struct stripe_buffer *)baton;

    (void)ssl;
    *ad = 0;
    XSTRLCAT(stripe->stripe, "S", sizeof(stripe->stripe));
    return 0;
}

static int select_ALPN(WOLFSSL *ssl,
            const unsigned char **out,
            unsigned char *outlen,
            const unsigned char *in,
            unsigned int inlen,
            void *baton)
{
    struct stripe_buffer *stripe = (struct stripe_buffer *)baton;

    (void)ssl;
    (void)inlen;
    /* just select the first */
    *out = in + 1;
    *outlen = in[0];
    XSTRLCAT(stripe->stripe, "A", sizeof(stripe->stripe));
    return 0;
}

static int test_quic_alpn(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX *        ctx_c = NULL;
    WOLFSSL_CTX *        ctx_s = NULL;
    QuicTestContext      tclient, tserver;
    QuicConversation     conv;
    struct stripe_buffer stripe;
    unsigned char        alpn_protos[256];

    XMEMSET(&stripe, 0, sizeof(stripe));
    XMEMSET(alpn_protos, 0, sizeof(alpn_protos));

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
               WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
               WOLFSSL_FILETYPE_PEM));

    stripe.stripe[0] = '\0';
    wolfSSL_CTX_set_servername_callback(ctx_s, inspect_SNI);
    wolfSSL_CTX_set_servername_arg(ctx_s, &stripe);
    wolfSSL_CTX_set_alpn_select_cb(ctx_s, select_ALPN, &stripe);

    /* setup ssls */
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);

    /* set SNI and ALPN callbacks on server side,
     * provide values on client side */
    wolfSSL_UseSNI(tclient.ssl, WOLFSSL_SNI_HOST_NAME,
                   "wolfssl.com", sizeof("wolfssl.com")-1);
    /* connect */
    QuicConversation_init(&conv, &tclient, &tserver);

    XSTRLCPY((char*)(alpn_protos + 1), "test", sizeof(alpn_protos));
    alpn_protos[0] = strlen("test");
    wolfSSL_set_alpn_protos(tclient.ssl, alpn_protos, 1 + strlen("test"));

    QuicConversation_do(&conv);
    ExpectIntEQ(tclient.output.len, 0);
    ExpectIntEQ(tserver.output.len, 0);

    /* SNI callback needs to be called before ALPN callback */
    ExpectStrEQ(stripe.stripe, "SA");

    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    printf("    test_quic_alpn: %s\n", (EXPECT_SUCCESS())? pass : fail);
    return EXPECT_RESULT();
}
#endif /* REALLY_HAVE_ALPN_AND_SNI */


#ifdef HAVE_SESSION_TICKET

static int test_quic_key_share(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX *    ctx_c = NULL;
    WOLFSSL_CTX *    ctx_s = NULL;
    QuicTestContext  tclient, tserver;
    QuicConversation conv;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
               WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
               WOLFSSL_FILETYPE_PEM));

    /* setup & handshake defaults */
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_do(&conv);
    ExpectStrEQ(conv.rec_log, "ClientHello:ServerHello:EncryptedExtension:"
        "Certificate:CertificateVerify:Finished:Finished:SessionTicket");
    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    /* setup & handshake, restricted groups. KEY_SHARE should use
     * the first configured group. */
    /*If that is supported by the server, expect a smooth handshake.*/
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);

/* FIPS TLS offers X25519 only inside a hybrid group. */
#if defined(HAVE_CURVE25519) && !defined(HAVE_FIPS)
    ExpectTrue(wolfSSL_set1_curves_list(tclient.ssl, "X25519:P-256")
               == WOLFSSL_SUCCESS);
    ExpectTrue(wolfSSL_set1_curves_list(tserver.ssl, "X25519")
               == WOLFSSL_SUCCESS);
#else
    ExpectTrue(wolfSSL_set1_curves_list(tclient.ssl, "P-256:P-384")
               == WOLFSSL_SUCCESS);
    ExpectTrue(wolfSSL_set1_curves_list(tserver.ssl, "P-256")
               == WOLFSSL_SUCCESS);
#endif

    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_do(&conv);
    ExpectStrEQ(conv.rec_log,
        "ClientHello:ServerHello:EncryptedExtension:"
            "Certificate:CertificateVerify:Finished:Finished:SessionTicket");
    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);
    printf("    test_quic_key_share: priority ok\n");

    /* If group is not supported by server, expect HelloRetry */
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);

#if defined(HAVE_CURVE25519) && !defined(HAVE_FIPS)
    ExpectTrue(wolfSSL_set1_curves_list(tclient.ssl, "X25519:P-256")
               == WOLFSSL_SUCCESS);
    ExpectTrue(wolfSSL_set1_curves_list(tserver.ssl, "P-256")
               == WOLFSSL_SUCCESS);
#else
    ExpectTrue(wolfSSL_set1_curves_list(tclient.ssl, "P-384:P-256")
               == WOLFSSL_SUCCESS);
    ExpectTrue(wolfSSL_set1_curves_list(tserver.ssl, "P-256")
               == WOLFSSL_SUCCESS);
#endif

    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_do(&conv);
    ExpectStrEQ(conv.rec_log,
        "ClientHello:ServerHello:ClientHello:ServerHello:EncryptedExtension:"
            "Certificate:CertificateVerify:Finished:Finished:SessionTicket");
    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);
    printf("    test_quic_key_share: retry ok\n");

    /* If no group overlap, expect failure */
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);

#if defined(HAVE_CURVE25519) && !defined(HAVE_FIPS)
    ExpectTrue(wolfSSL_set1_curves_list(tclient.ssl, "P-256")
               == WOLFSSL_SUCCESS);
    ExpectTrue(wolfSSL_set1_curves_list(tserver.ssl, "X25519")
               == WOLFSSL_SUCCESS);
#else
    ExpectTrue(wolfSSL_set1_curves_list(tclient.ssl, "P-256")
               == WOLFSSL_SUCCESS);
    ExpectTrue(wolfSSL_set1_curves_list(tserver.ssl, "P-384")
               == WOLFSSL_SUCCESS);
#endif

    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_fail(&conv);
    /* No shared group: the server rejects the ClientHello with a fatal
     * handshake_failure alert instead of a HelloRetryRequest (RFC 8446
     * 4.2.1). The alert is only recorded by the QUIC transport here, so
     * the client is still waiting. */
    ExpectIntEQ(wolfSSL_get_error(tserver.ssl, 0),
                WC_NO_ERR_TRACE(KEY_SHARE_ERROR));
    ExpectIntEQ(wolfSSL_get_error(tclient.ssl, 0),
                WC_NO_ERR_TRACE(SSL_ERROR_WANT_READ));
    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);
    printf("    test_quic_key_share: no match ok\n");

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    printf("    test_quic_key_share: %s\n", EXPECT_SUCCESS() ? pass : fail);
    return EXPECT_RESULT();
}

static int test_quic_resumption(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX *         ctx_c = NULL;
    WOLFSSL_CTX *         ctx_s = NULL;
    WOLFSSL_SESSION *     session = NULL;
    WOLFSSL_SESSION *     session_restored = NULL;
    QuicTestContext       tclient, tserver;
    QuicConversation      conv;
    unsigned char         session_buffer[16 * 1024];
    unsigned char *       session_data = NULL;
    const unsigned char * session_data2 = NULL;
    unsigned int          session_size = 0;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
               WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
               WOLFSSL_FILETYPE_PEM));

    /* setup ssls */
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);

    QuicConversation_init(&conv, &tclient, &tserver);
    /* run till end */
    QuicConversation_do(&conv);
    /* what have we seen? */
    ExpectStrEQ(conv.rec_log, "ClientHello:ServerHello:EncryptedExtension:"
        "Certificate:CertificateVerify:Finished:Finished:SessionTicket");

    /* Should have received a session ticket, save the session
     * and also make a serialized/deserialized copy to check that persisting
     * a session works. */
    ExpectTrue(tclient.ticket_len > 0);
    ExpectNotNull(session = wolfSSL_get1_session(tclient.ssl));
    session_size = (unsigned int)wolfSSL_i2d_SSL_SESSION(session, NULL);
    ExpectTrue(session_size > 0);
    ExpectTrue((size_t)session_size < sizeof(session_buffer));
    session_data2 = session_data = session_buffer;
    session_size = (unsigned int)wolfSSL_i2d_SSL_SESSION(session,
                                                         &session_data);
    session_restored = wolfSSL_d2i_SSL_SESSION(NULL, &session_data2,
                                               session_size);
    ExpectNotNull(session_restored);

    QuicTestContext_free(&tserver);
    QuicTestContext_free(&tclient);

    /* Do a Session resumption with the session object */
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    QuicTestContext_init(&tclient, ctx_c, "client_resume", verbose);
    ExpectIntEQ(wolfSSL_set_session(tclient.ssl, session), WOLFSSL_SUCCESS);
    /* let them talk */
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_do(&conv);
    /* this is what should happen. Look Ma, no certificate! */
    ExpectStrEQ(conv.rec_log, "ClientHello:ServerHello:EncryptedExtension:"
        "Finished:Finished:SessionTicket");
    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    /* Do a Session resumption with the restored session object */
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    QuicTestContext_init(&tclient, ctx_c, "client_resume_restored", verbose);
    ExpectIntEQ(wolfSSL_set_session(tclient.ssl, session_restored),
                WOLFSSL_SUCCESS);
    /* let them talk */
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_do(&conv);
    /* this is what should happen. Look Ma, no certificate! */
    ExpectStrEQ(conv.rec_log, "ClientHello:ServerHello:EncryptedExtension:"
        "Finished:Finished:SessionTicket");
    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    {
        /* Do a Session resumption with a new server ctx */
        WOLFSSL_CTX * ctx_s2 = NULL;
        ExpectNotNull(ctx_s2 = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
        ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s2, eccCertFile,
                                                    WOLFSSL_FILETYPE_PEM));
        ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s2, eccKeyFile,
                                                   WOLFSSL_FILETYPE_PEM));

        QuicTestContext_init(&tserver, ctx_s2, "server2", verbose);
        QuicTestContext_init(&tclient, ctx_c, "client_resume2", verbose);
        ExpectIntEQ(wolfSSL_set_session(tclient.ssl, session_restored),
                                        WOLFSSL_SUCCESS);
        /* let them talk */
        QuicConversation_init(&conv, &tclient, &tserver);
        QuicConversation_do(&conv);
        ExpectStrEQ(conv.rec_log, "ClientHello:ServerHello:EncryptedExtension:"
            "Certificate:CertificateVerify:Finished:Finished:SessionTicket");
        QuicTestContext_free(&tclient);
        QuicTestContext_free(&tserver);
        wolfSSL_CTX_free(ctx_s2);
    }

    wolfSSL_SESSION_free(session);
    wolfSSL_SESSION_free(session_restored);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    printf("    test_quic_resumption: %s\n", EXPECT_SUCCESS() ? pass : fail);
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_EARLY_DATA
/* RFC 9001 Section 4.6.1: "Servers MUST NOT send the early_data extension with
 * a max_early_data_size field set to any value other than 0xffffffff. A client
 * MUST treat receipt of a NewSessionTicket that contains an early_data
 * extension with any other value as a connection error of type
 * PROTOCOL_VIOLATION." */
static int test_quic_ticket_max_early_data(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX *    ctx_c = NULL;
    WOLFSSL_CTX *    ctx_s = NULL;
    QuicTestContext  tclient, tserver;
    QuicConversation conv;
    WOLFSSL_ALERT_HISTORY h;
    /* A NewSessionTicket carrying only an early_data extension. */
    byte             ticket[] = {
        0x04,                        /* NewSessionTicket */
        0x00, 0x00, 0x1d,            /* body length */
        0x00, 0x00, 0x0e, 0x10,      /* ticket_lifetime */
        0x00, 0x00, 0x00, 0x00,      /* ticket_age_add */
        0x00,                        /* ticket_nonce<0..255> */
        0x00, 0x08,                  /* ticket<1..2^16-1> */
        't', 'e', 's', 't', 'i', 'c', 'k', 't',
        0x00, 0x08,                  /* extensions<0..2^16-2> */
        0x00, 0x2a, 0x00, 0x04,      /* early_data */
        0xff, 0xff, 0xff, 0xff       /* max_early_data_size */
    };
    /* Offset of max_early_data_size within the message. */
    const size_t     edOff = sizeof(ticket) - OPAQUE32_LEN;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
               WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
               WOLFSSL_FILETYPE_PEM));

    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_do(&conv);
    ExpectIntEQ(wolfSSL_get_error(tclient.ssl, 0), 0);

    /* The sentinel is the only value a QUIC server may send. */
    ExpectIntEQ(wolfSSL_provide_quic_data(tclient.ssl,
        wolfssl_encryption_application, ticket, sizeof(ticket)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_process_quic_post_handshake(tclient.ssl),
        WOLFSSL_SUCCESS);
    ExpectNotNull(tclient.ssl);
    ExpectTrue(tclient.ssl->session->maxEarlyDataSz == WOLFSSL_MAX_32BIT);

    /* Any other size is a connection error of type PROTOCOL_VIOLATION, handed
     * to the QUIC stack through send_alert. */
    ticket[edOff + 0] = 0x00;
    ticket[edOff + 1] = 0x00;
    ticket[edOff + 2] = 0x40;
    ticket[edOff + 3] = 0x00;
    ExpectIntEQ(wolfSSL_provide_quic_data(tclient.ssl,
        wolfssl_encryption_application, ticket, sizeof(ticket)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_process_quic_post_handshake(tclient.ssl),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_error(tclient.ssl, 0),
        WC_NO_ERR_TRACE(INVALID_PARAMETER));
    ExpectIntEQ(tclient.alert, WOLFSSL_QUIC_ERR_PROTOCOL_VIOLATION);
    ExpectIntEQ(tclient.alert_count, 1);
    ExpectIntEQ(wolfSSL_get_alert_history(tclient.ssl, &h), WOLFSSL_SUCCESS);
    /* The history keeps transport codes offset out of the TLS alert range:
     * 0x010a here, plain 0x0a for the alert in test_quic_key_update_rejected.
     */
    ExpectIntEQ(h.last_tx.code,
        WOLFSSL_QUIC_ERR_CRYPTO_ERROR | WOLFSSL_QUIC_ERR_PROTOCOL_VIOLATION);
    ExpectIntEQ(h.last_tx.level, alert_fatal);

    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    printf("    test_quic_ticket_max_early_data: %s\n",
           EXPECT_SUCCESS() ? pass : fail);
    return EXPECT_RESULT();
}

static int test_quic_early_data(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX *     ctx_c = NULL;
    WOLFSSL_CTX *     ctx_s = NULL;
    QuicTestContext   tclient, tserver;
    QuicConversation  conv;
    const byte        early_data[] = "Nulla dies sine linea!";
    size_t            ed_written = 0;
    WOLFSSL_SESSION * session = NULL;
    unsigned int      max_early_sz = 0;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    wolfSSL_CTX_UseSessionTicket(ctx_c);

    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
               WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
               WOLFSSL_FILETYPE_PEM));

    /* setup ssls */
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    wolfSSL_set_quic_early_data_enabled(tserver.ssl, 1);
    /* QUIC only allows 0xffffffff or 0x0 as values */
    ExpectIntEQ(wolfSSL_get_max_early_data(tserver.ssl), UINT32_MAX);

    QuicConversation_init(&conv, &tclient, &tserver);
    /* run till end */
    QuicConversation_do(&conv);
    /* what have we seen? */
    ExpectStrEQ(conv.rec_log, "ClientHello:ServerHello:EncryptedExtension:"
        "Certificate:CertificateVerify:Finished:Finished:SessionTicket");

    /* Should have received a session ticket, save the session */
    ExpectTrue(tclient.ticket_len > 0);
    ExpectNotNull(session = wolfSSL_get1_session(tclient.ssl));
    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    /* a session that cannot be read permits no early data */
    ExpectIntEQ(wolfSSL_SESSION_get_max_early_data(NULL), 0);

    /* QUIC requires 0 or 0xffffffff as only allowed values.
     * Since we enabled early data in the server that created the session,
     * we need to see it here. */
    max_early_sz = wolfSSL_SESSION_get_max_early_data(session);
    ExpectIntEQ(max_early_sz, UINT32_MAX);

    /* Do a Session resumption with the ticket */
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    ExpectIntEQ(wolfSSL_set_session(tclient.ssl, session), WOLFSSL_SUCCESS);
    /* enable early data -*/
    wolfSSL_set_quic_early_data_enabled(tserver.ssl, 1);
    /* client will send, and server will receive implicitly */
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_start(&conv, early_data, sizeof(early_data), &ed_written);
    QuicConversation_do(&conv);
    ExpectIntEQ(wolfSSL_get_early_data_status(tclient.ssl),
                WOLFSSL_EARLY_DATA_ACCEPTED);

    /* RFC 8446 Sect. 8: 0-RTT is single use, so the next connection resumes
     * with the ticket this one issued, not the one it just spent. */
    wolfSSL_SESSION_free(session);
    session = NULL;
    ExpectNotNull(session = wolfSSL_get1_session(tclient.ssl));

    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    ExpectIntEQ(wolfSSL_set_session(tclient.ssl, session), WOLFSSL_SUCCESS);
    wolfSSL_set_quic_early_data_enabled(tserver.ssl, 1);
    /* client will send, and server will receive */
    QuicConversation_init(&conv, &tclient, &tserver);
    /* make QuicConversation_do() use wolfSSL_read_early_data() */
    conv.accept_early_data = 1;
    QuicConversation_start(&conv, early_data, sizeof(early_data), &ed_written);
    QuicConversation_do(&conv);
    ExpectIntEQ(wolfSSL_get_early_data_status(tclient.ssl),
                WOLFSSL_EARLY_DATA_ACCEPTED);
    ExpectIntEQ(conv.early_data_len, sizeof(early_data));
    ExpectStrEQ(conv.early_data, (const char*)early_data);

    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    wolfSSL_SESSION_free(session);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    printf("    test_quic_early_data: %s\n", EXPECT_SUCCESS() ? pass : fail);
    return EXPECT_RESULT();
}

/* early data that does not fit into a single TLS record */
#define QUIC_BIG_ED_SZ  ((size_t)MAX_RECORD_SIZE + 1024)

static size_t output_level_len(const QuicTestContext *ctx,
                               WOLFSSL_ENCRYPTION_LEVEL level)
{
    const OutputBuffer * out = &ctx->output;
    size_t               len = 0;

    while (out != NULL) {
        if (out->level == level) {
            len += out->len;
        }
        out = out->next;
    }
    return len;
}

static int test_quic_big_early_data(int verbose) {
    EXPECT_DECLS;
    WOLFSSL_CTX *     ctx_c = NULL;
    WOLFSSL_CTX *     ctx_s = NULL;
    QuicTestContext   tclient, tserver;
    QuicConversation  conv;
    byte *            early_data = NULL;
    size_t            ed_written = 0;
    WOLFSSL_SESSION * session = NULL;
    size_t            i;

    ExpectNotNull(early_data = (byte*)XMALLOC(QUIC_BIG_ED_SZ, NULL,
                                              DYNAMIC_TYPE_TMP_BUFFER));
    if (early_data != NULL) {
        /* a pattern, so a mis-ordered reassembly is detected as well */
        for (i = 0; i < QUIC_BIG_ED_SZ; i++) {
            early_data[i] = (byte)(i & 0xff);
        }
    }

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    wolfSSL_CTX_UseSessionTicket(ctx_c);
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
               WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
               WOLFSSL_FILETYPE_PEM));

    /* a first handshake, only to obtain a session ticket */
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    wolfSSL_set_quic_early_data_enabled(tserver.ssl, 1);
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_do(&conv);
    ExpectTrue(tclient.ticket_len > 0);
    ExpectNotNull(session = wolfSSL_get1_session(tclient.ssl));
    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    /* resume, sending early data over more than one TLS record */
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    ExpectIntEQ(wolfSSL_set_session(tclient.ssl, session), WOLFSSL_SUCCESS);
    wolfSSL_set_quic_early_data_enabled(tserver.ssl, 1);
    QuicConversation_init(&conv, &tclient, &tserver);
    /* make QuicConversation_do() use wolfSSL_read_early_data() */
    conv.accept_early_data = 1;
    QuicConversation_start(&conv, early_data, QUIC_BIG_ED_SZ, &ed_written);
    ExpectIntEQ(ed_written, QUIC_BIG_ED_SZ);
    /* the early data has to span more than one record, or the split path
     * this exercises is never reached */
    ExpectTrue(output_level_len(&tclient, wolfssl_encryption_early_data)
               > (size_t)MAX_RECORD_SIZE);

    QuicConversation_do(&conv);
    ExpectIntEQ(wolfSSL_get_early_data_status(tclient.ssl),
                WOLFSSL_EARLY_DATA_ACCEPTED);
    /* the server reassembled it byte-identically */
    ExpectIntEQ(conv.early_data_len, QUIC_BIG_ED_SZ);
    ExpectIntEQ(XMEMCMP(conv.early_data, early_data, QUIC_BIG_ED_SZ), 0);

    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    wolfSSL_SESSION_free(session);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    XFREE(early_data, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    printf("    test_quic_big_early_data: %s\n",
           EXPECT_SUCCESS() ? pass : fail);
    return EXPECT_RESULT();
}
#endif /* WOLFSSL_EARLY_DATA */

static int new_session_cb(WOLFSSL *ssl, WOLFSSL_SESSION *session)
{
    QuicTestContext * ctx = (QuicTestContext*)wolfSSL_get_app_data(ssl);
    byte * data = NULL;
    int    ret = 0;
    int    sz = 0;

    AssertNotNull(ctx);

    sz = wolfSSL_i2d_SSL_SESSION(session, NULL);
    if (sz <= 0) {
        printf("[%s] session serialization error: %d <- ", ctx->name, sz);
        return sz;
    }
    if ((size_t)sz > sizeof(ctx->session)) {
        printf("[%s] session serialization too large: %d <- ", ctx->name, sz);
        return -1;
    }
    data = ctx->session;
    ctx->session_len = (word32)wolfSSL_i2d_SSL_SESSION(session, &data);
    if (ctx->verbose) {
        printf("[%s]", ctx->name);
        dump_buffer(" new SESSION", ctx->session, ctx->session_len, 4);
    }
    return ret;
}

static int test_quic_session_export(int verbose)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *     ctx_c = NULL;
    WOLFSSL_CTX *     ctx_s = NULL;
    WOLFSSL_SESSION * session = NULL;
    QuicTestContext   tclient, tserver;
    QuicConversation  conv;
    byte              session_data[16*1024];
    const byte *      bp = NULL;
    word32            session_len = 0;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectTrue(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
               WOLFSSL_FILETYPE_PEM));
    ExpectTrue(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
               WOLFSSL_FILETYPE_PEM));

    /* Uses CTX session callback for new sessions */
    wolfSSL_CTX_sess_set_new_cb(ctx_c, new_session_cb);

    /* setup ssls */
    QuicTestContext_init(&tclient, ctx_c, "client", verbose);
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);

    QuicConversation_init(&conv, &tclient, &tserver);
    /* run till end */
    QuicConversation_do(&conv);
    /* what have we seen? */
    ExpectStrEQ(conv.rec_log, "ClientHello:ServerHello:EncryptedExtension:"
                "Certificate:CertificateVerify:Finished:Finished:"
                "SessionTicket");

    /* Should have received a session, save it */
    ExpectTrue(tclient.session_len > 0);
    memcpy(session_data, tclient.session, tclient.session_len);
    session_len = tclient.session_len;
    if (verbose)
        dump_buffer("copied SESSION", session_data, session_len, 0);

    QuicTestContext_free(&tserver);
    QuicTestContext_free(&tclient);

    /* Do a Session resumption with the ticket */
    QuicTestContext_init(&tserver, ctx_s, "server", verbose);
    QuicTestContext_init(&tclient, ctx_c, "client_resume", verbose);
    bp = session_data;
    ExpectNotNull(session = wolfSSL_d2i_SSL_SESSION(NULL, &bp, session_len));
    ExpectIntEQ(wolfSSL_set_session(tclient.ssl, session), WOLFSSL_SUCCESS);
    wolfSSL_SESSION_free(session);

    /* let them talk */
    QuicConversation_init(&conv, &tclient, &tserver);
    QuicConversation_do(&conv);
    /* this is what should happen. Look Ma, no certificate! */
    ExpectStrEQ(conv.rec_log, "ClientHello:ServerHello:EncryptedExtension:"
                "Finished:Finished:SessionTicket");

    QuicTestContext_free(&tclient);
    QuicTestContext_free(&tserver);

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    printf("    test_quic_session_export: %s\n", EXPECT_RESULT() ? pass : fail);
    return EXPECT_RESULT();
}
#endif /* WOLFSSL_SESSION_EXPORT */
#endif /* !NO_WOLFSSL_CLIENT && !NO_WOLFSSL_SERVER */

#endif /* WOLFSSL_QUIC */

#if defined(WOLFSSL_QUIC) && defined(WOLFSSL_EARLY_DATA) && \
    defined(HAVE_SESSION_TICKET) && defined(HAVE_SUPPORTED_CURVES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA) && \
    !defined(NO_SESSION_CACHE)
static int check_quic_early_data_offer(QuicTestContext* client,
    QuicTestContext* server, int hrr, int accept)
{
    EXPECT_DECLS;
    QuicConversation conv;
    int written = 0;
    int status = accept ? WOLFSSL_EARLY_DATA_ACCEPTED :
                          WOLFSSL_EARLY_DATA_REJECTED;

    QuicConversation_init(&conv, client, server);
    /* QUIC carries the payload outside TLS. */
    ExpectIntGE(wolfSSL_write_early_data(client->ssl, "", 0, &written), 0);
    conv.started = 1;
    ExpectIntGT(client->tx_secret_len[wolfssl_encryption_early_data], 0);
    if (hrr) {
        /* Check the server before it processes the second ClientHello. */
        ExpectIntEQ(QuicConversation_step(&conv, 0), 1);
        ExpectIntEQ(server->ssl->options.serverState,
            SERVER_HELLO_RETRY_REQUEST_COMPLETE);
        ExpectIntEQ(server->early_rx_count, 0);
        ExpectNull(TLSX_Find(server->ssl->extensions, TLSX_EARLY_DATA));
    }
    if (EXPECT_SUCCESS())
        QuicConversation_do(&conv);
    ExpectIntEQ(client->ssl->msgsReceived.got_hello_retry_request, hrr);
    ExpectIntEQ(server->early_rx_count, accept);
    ExpectIntEQ(wolfSSL_get_early_data_status(server->ssl), status);
    ExpectIntEQ(wolfSSL_get_early_data_status(client->ssl), status);
    if (accept && EXPECT_SUCCESS())
        assert_secrets_EQ(client, server, wolfssl_encryption_early_data);
    return EXPECT_RESULT();
}

static int test_quic_early_data_secrets(int noKeyShares, int cookie)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL_SESSION* session = NULL;
    QuicTestContext client, server;
    QuicConversation conv;
    int hrr = noKeyShares || cookie;
    int round;
    /* Reusing an accepted ticket must reject 0-RTT without HRR. */
    int rounds = hrr ? 1 : 2;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
#ifdef HAVE_TEST_SESSION_TICKET
    ExpectIntEQ(TicketInit(), 0);
    ExpectIntEQ(wolfSSL_CTX_set_TicketEncCb(ctx_s, myTicketEncCb),
        WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);

    /* Each HRR case needs a fresh ticket eligible for 0-RTT. */
    QuicTestContext_init(&client, ctx_c, "client", 0);
    QuicTestContext_init(&server, ctx_s, "server", 0);
    wolfSSL_set_quic_early_data_enabled(server.ssl, 1);
    QuicConversation_init(&conv, &client, &server);
    QuicConversation_do(&conv);
    ExpectNotNull(session = wolfSSL_get1_session(client.ssl));
    QuicTestContext_free(&client);
    QuicTestContext_free(&server);

    for (round = 0; round < rounds && EXPECT_SUCCESS(); round++) {
        int accept = !hrr && round == 0;

        QuicTestContext_init(&client, ctx_c, "client", 0);
        QuicTestContext_init(&server, ctx_s, "server", 0);
        wolfSSL_set_quic_early_data_enabled(server.ssl, 1);
        ExpectIntEQ(wolfSSL_set_session(client.ssl, session), WOLFSSL_SUCCESS);
        if (noKeyShares)
            ExpectIntEQ(wolfSSL_NoKeyShares(client.ssl), WOLFSSL_SUCCESS);
#ifdef WOLFSSL_SEND_HRR_COOKIE
        if (cookie) {
            ExpectIntEQ(wolfSSL_send_hrr_cookie(server.ssl, NULL, 0),
                WOLFSSL_SUCCESS);
        }
#endif
        ExpectIntEQ(check_quic_early_data_offer(&client, &server, hrr, accept),
            TEST_SUCCESS);
        if (accept && EXPECT_SUCCESS()) {
            WOLFSSL_SESSION* next = NULL;

            ExpectNotNull(next = wolfSSL_get1_session(client.ssl));

            /* Reuse the accepting server with 0-RTT disabled. */
            ExpectIntEQ(wolfSSL_clear(server.ssl), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_get_early_data_status(server.ssl),
                WOLFSSL_EARLY_DATA_NOT_SENT);
            wolfSSL_set_quic_early_data_enabled(server.ssl, 0);
            server.early_rx_count = 0;
            QuicTestContext_free(&client);
            QuicTestContext_init(&client, ctx_c, "client", 0);
            ExpectIntEQ(wolfSSL_set_session(client.ssl, next), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_NoKeyShares(client.ssl), WOLFSSL_SUCCESS);
            ExpectIntEQ(check_quic_early_data_offer(&client, &server, 1, 0),
                TEST_SUCCESS);
            wolfSSL_SESSION_free(next);
        }
        QuicTestContext_free(&client);
        QuicTestContext_free(&server);
    }
    wolfSSL_SESSION_free(session);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#ifdef HAVE_TEST_SESSION_TICKET
    TicketCleanup();
#endif
    return EXPECT_RESULT();
}

int test_tls13_quic_early_data_secrets(void)
{
    EXPECT_DECLS;
    ExpectIntEQ(test_quic_early_data_secrets(1, 0), TEST_SUCCESS);
#ifdef WOLFSSL_SEND_HRR_COOKIE
    ExpectIntEQ(test_quic_early_data_secrets(0, 1), TEST_SUCCESS);
#endif
    ExpectIntEQ(test_quic_early_data_secrets(0, 0), TEST_SUCCESS);
    return EXPECT_RESULT();
}
#else
int test_tls13_quic_early_data_secrets(void)
{
    return TEST_SKIPPED;
}
#endif

/* The transport parameters in CH2 and EncryptedExtensions must still agree
 * on a codepoint after a key_share retry. */
int test_tls13_quic_hrr_transport_params(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_QUIC) && defined(HAVE_SUPPORTED_CURVES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM) && !defined(NO_RSA)
    static const int version[] = {
        TLSX_KEY_QUIC_TP_PARAMS, TLSX_KEY_QUIC_TP_PARAMS_DRAFT
    };
    /* max_idle_timeout, encoded as a one-byte QUIC variable-length integer. */
    static const byte clientParams[] = { 1, 1, 15 };
    static const byte serverParams[] = { 1, 1, 30 };
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    size_t i;

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    for (i = 0; i < XELEM_CNT(version) && EXPECT_SUCCESS(); i++) {
        QuicTestContext client, server;
        QuicConversation conv;
        const uint8_t* params = NULL;
        size_t len = 0;

        QuicTestContext_init(&client, ctx_c, "client", 0);
        QuicTestContext_init(&server, ctx_s, "server", 0);
        wolfSSL_set_quic_transport_version(server.ssl, version[i]);
        ExpectIntEQ(wolfSSL_set_quic_transport_params(client.ssl,
            clientParams, sizeof(clientParams)), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_quic_transport_params(server.ssl,
            serverParams, sizeof(serverParams)), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_NoKeyShares(client.ssl), WOLFSSL_SUCCESS);
        if (EXPECT_SUCCESS()) {
            QuicConversation_init(&conv, &client, &server);
            QuicConversation_do(&conv);
        }
        ExpectIntEQ(client.ssl->msgsReceived.got_hello_retry_request, 1);
        ExpectIntEQ(server.ssl->msgsReceived.got_client_hello, 2);
        ExpectIntEQ(wolfSSL_get_peer_quic_transport_version(client.ssl),
            version[i]);
        ExpectIntEQ(wolfSSL_get_peer_quic_transport_version(server.ssl),
            version[i]);
        wolfSSL_get_peer_quic_transport_params(client.ssl, &params, &len);
        ExpectIntEQ(len, sizeof(serverParams));
        ExpectBufEQ(params, serverParams, len);
        wolfSSL_get_peer_quic_transport_params(server.ssl, &params, &len);
        ExpectIntEQ(len, sizeof(clientParams));
        ExpectBufEQ(params, clientParams, len);
        QuicTestContext_free(&client);
        QuicTestContext_free(&server);
    }
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int QuicTest(void)
{
    int ret = 0;
#ifdef WOLFSSL_QUIC
#ifndef NO_WOLFSSL_CLIENT
    int verbose = 0;
#endif

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("wolfSSL_Init() failed in QuicTest().");
        return -1;
    }

    printf(" Begin QUIC Tests\n");

    if ((ret = test_set_quic_method()) != TEST_SUCCESS) goto leave;
#ifndef NO_WOLFSSL_CLIENT
    if ((ret = test_provide_quic_data()) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_record_cap()) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_record_cap_split()) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_provide_data_return()) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_post_handshake_return()) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_record_split()) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_crypt()) != TEST_SUCCESS) goto leave;
#if !defined(NO_AES) && defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128)
    if ((ret = test_quic_crypt_ccm()) != TEST_SUCCESS) goto leave;
#endif
    if ((ret = test_quic_client_hello(verbose)) != TEST_SUCCESS) goto leave;
#endif
#if !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    if ((ret = test_quic_server_hello(verbose)) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_clear_reuse(verbose)) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_big_client_hello(verbose)) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_server_hello_fail(verbose)) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_key_update_rejected(verbose)) != TEST_SUCCESS) goto leave;
#ifdef WOLFSSL_POST_HANDSHAKE_AUTH
    if ((ret = test_quic_cert_req_rejected(verbose)) != TEST_SUCCESS) goto leave;
#endif
#ifdef REALLY_HAVE_ALPN_AND_SNI
    if ((ret = test_quic_alpn(verbose)) != TEST_SUCCESS) goto leave;
#endif /* REALLY_HAVE_ALPN_AND_SNI */
#ifdef HAVE_SESSION_TICKET
    if ((ret = test_quic_key_share(verbose)) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_resumption(verbose)) != TEST_SUCCESS) goto leave;
#ifdef WOLFSSL_EARLY_DATA
    if ((ret = test_quic_ticket_max_early_data(verbose)) != TEST_SUCCESS)
        goto leave;
    if ((ret = test_quic_early_data(verbose)) != TEST_SUCCESS) goto leave;
    if ((ret = test_quic_big_early_data(verbose)) != TEST_SUCCESS) goto leave;
#endif /* WOLFSSL_EARLY_DATA */
    if ((ret = test_quic_session_export(verbose)) != TEST_SUCCESS) goto leave;
#endif /* HAVE_SESSION_TICKET */
#endif

leave:
    if (ret != TEST_SUCCESS) {
        printf("  FAILED: some tests did not pass.\n");
    }
    printf(" End QUIC Tests\n");

    (void)wolfSSL_Cleanup();
#endif
    return ret == TEST_SUCCESS ? 0 : -1;
}
