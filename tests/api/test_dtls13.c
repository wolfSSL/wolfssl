/* test_dtls13.c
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
#include <tests/api/api.h>
#include <tests/utils.h>
#include <tests/api/test_dtls.h>
#include <tests/api/test_dtls13.h>

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)


int test_dtls13_bad_epoch_ch(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const int EPOCH_OFF = 3;
    int groups[] = {
        WOLFSSL_ECC_SECP256R1,
        WOLFSSL_ECC_SECP384R1,
    };

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* disable hrr cookie so we can later check msgsReceived.got_client_hello
     *  with just one message */
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);

    /* Set client groups to traditional only to avoid CH fragmentation */
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 2), WOLFSSL_SUCCESS);

    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);

    ExpectIntGE(test_ctx.s_len, EPOCH_OFF + 2);

    /* first CH should use epoch 0x0 */
    ExpectTrue((test_ctx.s_buff[EPOCH_OFF] == 0x0) &&
        (test_ctx.s_buff[EPOCH_OFF + 1] == 0x0));

    /* change epoch to 2 */
    test_ctx.s_buff[EPOCH_OFF + 1] = 0x2;

    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);

    ExpectIntNE(ssl_s->msgsReceived.got_client_hello, 1);

    /* resend the CH */
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#else
int test_dtls13_bad_epoch_ch(void)
{
    return TEST_SKIPPED;
}
#endif

#if defined(HAVE_NULL_CIPHER) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) \
    && defined(WOLFSSL_DTLS13)
static byte* test_find_string(const char *string,
    byte *buf, int buf_size)
{
    int string_size, i;

    string_size = (int)XSTRLEN(string);
    for (i = 0; i < buf_size - string_size - 1; i++) {
        if (XSTRCMP((char*)&buf[i], string) == 0)
            return &buf[i];
    }
    return NULL;
}

int test_wolfSSL_dtls13_null_cipher(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char *test_str = "test";
    int test_str_size;
    byte buf[255], *ptr = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.c_ciphers = test_ctx.s_ciphers = "TLS13-SHA256-SHA256";
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    test_str_size = XSTRLEN("test") + 1;
    ExpectIntEQ(wolfSSL_write(ssl_c, test_str, test_str_size), test_str_size);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), test_str_size);
    ExpectIntEQ(XSTRCMP((char*)buf, test_str), 0);

    ExpectIntEQ(wolfSSL_write(ssl_c, test_str, test_str_size), test_str_size);

    /* check that the packet was sent cleartext */
    ExpectNotNull(ptr = test_find_string(test_str, test_ctx.s_buff,
        test_ctx.s_len));
    if (ptr != NULL) {
        /* modify the message */
        *ptr = 'H';
        /* bad messages should be ignored in DTLS */
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), -1);
        ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(WANT_READ));
    }

    /* Drain the post-handshake records on each side */
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(wolfSSL_shutdown(ssl_c), 1);
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), 1);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#else
int test_wolfSSL_dtls13_null_cipher(void)
{
    return TEST_SKIPPED;
}
#endif

#ifdef WOLFSSL_HAVE_MLKEM
#if defined(WOLFSSL_MLKEM_KYBER)
    #if !defined(WOLFSSL_NO_KYBER1024)
        #define TEST_DTLS13_PQ_GROUP      WOLFSSL_KYBER_LEVEL5
        #define TEST_DTLS13_PQ_GROUP_NAME "KYBER_LEVEL5"
    #elif !defined(WOLFSSL_NO_KYBER768)
        #define TEST_DTLS13_PQ_GROUP      WOLFSSL_KYBER_LEVEL3
        #define TEST_DTLS13_PQ_GROUP_NAME "KYBER_LEVEL3"
    #else
        #define TEST_DTLS13_PQ_GROUP      WOLFSSL_KYBER_LEVEL1
        #define TEST_DTLS13_PQ_GROUP_NAME "KYBER_LEVEL1"
    #endif
#elif !defined(WOLFSSL_NO_ML_KEM) && !defined(WOLFSSL_TLS_NO_MLKEM_STANDALONE)
    #if !defined(WOLFSSL_NO_ML_KEM_1024)
        #define TEST_DTLS13_PQ_GROUP      WOLFSSL_ML_KEM_1024
        #define TEST_DTLS13_PQ_GROUP_NAME "ML_KEM_1024"
    #elif !defined(WOLFSSL_NO_ML_KEM_768)
        #define TEST_DTLS13_PQ_GROUP      WOLFSSL_ML_KEM_768
        #define TEST_DTLS13_PQ_GROUP_NAME "ML_KEM_768"
    #else
        #define TEST_DTLS13_PQ_GROUP      WOLFSSL_ML_KEM_512
        #define TEST_DTLS13_PQ_GROUP_NAME "ML_KEM_512"
    #endif
#elif !defined(WOLFSSL_NO_ML_KEM) && defined(WOLFSSL_PQC_HYBRIDS)
    #if defined(HAVE_CURVE25519) && !defined(WOLFSSL_NO_ML_KEM_768) && \
        ECC_MIN_KEY_SZ <= 256
        #define TEST_DTLS13_PQ_GROUP      WOLFSSL_X25519MLKEM768
        #define TEST_DTLS13_PQ_GROUP_NAME "X25519MLKEM768"
    #elif defined(HAVE_ECC) && !defined(NO_ECC_SECP) && \
        !defined(WOLFSSL_NO_ML_KEM_768) && \
        (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 256
        #define TEST_DTLS13_PQ_GROUP      WOLFSSL_SECP256R1MLKEM768
        #define TEST_DTLS13_PQ_GROUP_NAME "SecP256r1MLKEM768"
    #elif defined(HAVE_ECC) && !defined(NO_ECC_SECP) && \
        !defined(WOLFSSL_NO_ML_KEM_1024) && \
        (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 384
        #define TEST_DTLS13_PQ_GROUP      WOLFSSL_SECP384R1MLKEM1024
        #define TEST_DTLS13_PQ_GROUP_NAME "SecP384r1MLKEM1024"
    #elif defined(HAVE_CURVE448) && !defined(WOLFSSL_NO_ML_KEM_1024) && \
        !defined(HAVE_FIPS) && ECC_MIN_KEY_SZ <= 448
        #define TEST_DTLS13_PQ_GROUP      WOLFSSL_MLKEM1024X448
        #define TEST_DTLS13_PQ_GROUP_NAME "MLKEM1024X448"
    #endif
#endif
#endif /* WOLFSSL_HAVE_MLKEM */

int test_dtls13_frag_ch_pq(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_DTLS_CH_FRAG) && defined(TEST_DTLS13_PQ_GROUP)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char *test_str = "test";
    int test_str_size;
    byte buf[255];
    int group = TEST_DTLS13_PQ_GROUP;
    const char *group_name = TEST_DTLS13_PQ_GROUP_NAME;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    /* Add in a large post-quantum key share to make the CH long. */
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, group), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(ssl_s, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectStrEQ(wolfSSL_get_curve_name(ssl_c), group_name);
    ExpectStrEQ(wolfSSL_get_curve_name(ssl_s), group_name);
    test_str_size = XSTRLEN("test") + 1;
    ExpectIntEQ(wolfSSL_write(ssl_c, test_str, test_str_size), test_str_size);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), test_str_size);
    ExpectIntEQ(XSTRCMP((char*)buf, test_str), 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, test_str, test_str_size), test_str_size);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Same as test_dtls13_frag_ch_pq but with the HRR cookie disabled on the
 * server, so the HelloRetryRequest carries no cookie extension (as a peer that
 * omits the optional DTLS 1.3 cookie would). The client must still send the
 * real (large) key share in the second ClientHello and let it fragment. */
int test_dtls13_frag_ch_pq_no_cookie(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_DTLS_CH_FRAG) && defined(TEST_DTLS13_PQ_GROUP) \
    && defined(WOLFSSL_SEND_HRR_COOKIE)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char *test_str = "test";
    int test_str_size;
    byte buf[255];
    int group = TEST_DTLS13_PQ_GROUP;
    const char *group_name = TEST_DTLS13_PQ_GROUP_NAME;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    /* Add in a large post-quantum key share to make the CH long. */
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, group), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(ssl_s, 1), WOLFSSL_SUCCESS);
    /* No cookie in the HRR: the server processes the first CH statelessly
     * disabled (dtlsStateful immediately) and reassembles the fragmented CH2. */
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectStrEQ(wolfSSL_get_curve_name(ssl_c), group_name);
    ExpectStrEQ(wolfSSL_get_curve_name(ssl_s), group_name);
    test_str_size = XSTRLEN("test") + 1;
    ExpectIntEQ(wolfSSL_write(ssl_c, test_str, test_str_size), test_str_size);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), test_str_size);
    ExpectIntEQ(XSTRCMP((char*)buf, test_str), 0);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* DTLS 1.3 over memio with a cookie exchange and P-256 */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_SEND_HRR_COOKIE) && defined(HAVE_ECC) && \
    !defined(NO_ECC256)
#define TEST_DTLS13_COOKIE
#endif
/* and a server that takes a ClientHello in fragments */
#if defined(TEST_DTLS13_COOKIE) && defined(WOLFSSL_DTLS_CH_FRAG)
#define TEST_DTLS13_CH_FRAG
#endif

#if (defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && ((defined(WOLFSSL_DTLS_CH_FRAG) && defined(WOLFSSL_SEND_HRR_COOKIE)) \
    || (defined(HAVE_SESSION_TICKET) && \
        defined(WOLFSSL_DTLS13_ECHO_LEGACY_SESSION_ID) && defined(HAVE_ECC)))) \
    || defined(TEST_DTLS13_COOKIE)
/* RFC 8446 Section 4.1.3: an HRR is a ServerHello carrying this magic random.
 * Used to assert a real ServerHello was captured, not an HRR. */
static const byte hrrRandom[RAN_LEN] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
};
#endif

#if (defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_DTLS_CH_FRAG) && defined(WOLFSSL_SEND_HRR_COOKIE)) || \
    defined(TEST_DTLS13_COOKIE)
/* Whether the first record the server has queued for the client is a plaintext
 * handshake record holding a ServerHello. When it is, *isHrr reports whether
 * its random is the HelloRetryRequest value. */
static int test_dtls13_reply_is_server_hello(
        const struct test_memio_ctx* test_ctx, int* isHrr)
{
    const int randomOff = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE16_LEN;
    const char* msg = NULL;
    int msgSz = 0;

    *isHrr = 0;
    if (test_memio_get_message(test_ctx, 1, &msg, &msgSz, 0) != 0)
        return 0;
    if (msgSz < randomOff + RAN_LEN)
        return 0;
    if ((byte)msg[0] != handshake ||
            (byte)msg[DTLS_RECORD_HEADER_SZ] != server_hello)
        return 0;
    *isHrr = XMEMCMP(msg + randomOff, hrrRandom, RAN_LEN) == 0;
    return 1;
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_DTLS_CH_FRAG) && defined(WOLFSSL_SEND_HRR_COOKIE) \
    && ((defined(WOLFSSL_DTLS_MTU) && defined(WOLFSSL_AES_256)) || \
        (defined(HAVE_ECC) && !defined(NO_ECC256)))
/* Run the server until it has consumed every datagram queued for it. Whether
 * a reply was produced is for the caller to check in test_ctx->c_len.
 * negotiate: read with wolfSSL_negotiate(). Unlike wolfSSL_accept() it does
 * the scheduled work, ACKs included, before the ClientHello is done. It skips
 * the generic accept path, which decides whether the server starts out
 * stateful. */
static int test_dtls13_server_read(struct test_memio_ctx* test_ctx,
        WOLFSSL* ssl_s, int negotiate)
{
    EXPECT_DECLS;

    while (test_ctx->s_len > 0 && EXPECT_SUCCESS()) {
        int s_len = test_ctx->s_len;

        ExpectIntEQ(negotiate ? wolfSSL_negotiate(ssl_s) :
            wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
        /* Fail if we didn't advance the buffer to avoid infinite loops */
        ExpectIntLT(test_ctx->s_len, s_len);
    }
    /* Expect all fragments read */
    ExpectIntEQ(test_ctx->s_len, 0);
    return EXPECT_RESULT();
}

static int test_dtls13_server_read_all(struct test_memio_ctx* test_ctx,
        WOLFSSL* ssl_s)
{
    return test_dtls13_server_read(test_ctx, ssl_s, 0);
}

#ifdef WOLFSSL_SEND_HRR_COOKIE
/* Deliver test_dtls13_four_frag_ch to the server one record per datagram and
 * run the server until it has consumed every datagram. */
static int test_dtls13_inject_four_frag_ch(struct test_memio_ctx* test_ctx,
        WOLFSSL* ssl_s)
{
    EXPECT_DECLS;
    const unsigned char* rec = test_dtls13_four_frag_ch;
    int len = (int)sizeof(test_dtls13_four_frag_ch);
    int records = 0;

    test_memio_clear_buffer(test_ctx, 0);
    while (len >= DTLS_RECORD_HEADER_SZ && EXPECT_SUCCESS()) {
        word16 payloadLen;
        int recLen;

        ato16(rec + DTLS_RECORD_HEADER_SZ - OPAQUE16_LEN, &payloadLen);
        recLen = DTLS_RECORD_HEADER_SZ + (int)payloadLen;
        ExpectIntLE(recLen, len);
        ExpectIntEQ(test_memio_inject_message(test_ctx, 0, (const char*)rec,
            recLen), 0);
        rec += recLen;
        len -= recLen;
        records++;
    }
    ExpectIntEQ(records, 4);
    ExpectIntEQ(test_ctx->s_len, sizeof(test_dtls13_four_frag_ch));
    ExpectIntEQ(test_dtls13_server_read_all(test_ctx, ssl_s), TEST_SUCCESS);
    return EXPECT_RESULT();
}
#endif
#endif

/* The retained bytes a pool holds for unverified ClientHellos */
#define TEST_DTLS_RX_UNVERIFIED_LIMIT WOLFSSL_DTLS_RX_UNVERIFIED_MAX_BYTES

#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
/* The most a pooled entry keyed on keySz bytes retains beside its message:
 * every bucket allowed. A budget takes a ClientHello it has room for with
 * that. */
#define TEST_DTLS_CH_POOL_FIXED(keySz) \
    TEST_DTLS_MSG_RETAINS(keySz, DTLS_FRAG_POOL_SZ, 0)
/* Bytes an entry holds, more than its buckets may take, so that a budget of
 * two such entries admits a message 24 bytes longer */
#define TEST_DTLS_CH_POOL_HELD \
    ((word32)(DTLS_FRAG_POOL_SZ * sizeof(DtlsFragBucket)) + 24)

/* Entries in the pool */
static int test_dtls13_pool_count(const DtlsChPool* p)
{
    const DtlsMsg* m;
    int n = 0;

    if (p == NULL)
        return -1;
    for (m = p->head; m != NULL; m = m->next)
        n++;
    return n;
}

/* Bytes the pool counts as retained */
static size_t test_dtls13_pool_bytes(const DtlsChPool* p)
{
    return p != NULL ? p->bytes : 0;
}

/* The entry that progressed next after m, or the least recently progressed
 * one of the pool when m is NULL */
static DtlsMsg* test_dtls13_pool_next(const DtlsChPool* p, const DtlsMsg* m)
{
    if (p == NULL)
        return NULL;
    return m == NULL ? p->head : m->next;
}

/* The least recently progressed entry of the pool */
static DtlsMsg* test_dtls13_pool_head(const DtlsChPool* p)
{
    return test_dtls13_pool_next(p, NULL);
}

/* The entry held for the peer test_dtls13_server_peer() set as id */
static DtlsMsg* test_dtls13_held_for(const DtlsChPool* p, int id)
{
    DtlsMsg* m;

    for (m = test_dtls13_pool_head(p); m != NULL;
            m = test_dtls13_pool_next(p, m)) {
        if (m->peer.sz == sizeof(int) &&
                XMEMCMP(m->peer.sa, &id, sizeof(int)) == 0)
            return m;
    }
    return NULL;
}

/* With no call in progress: the list is linked both ways from head to tail,
 * the counter is what its entries retain, the budget holds, and no entry is
 * complete. */
static int test_dtls13_pool_ok(const DtlsChPool* p)
{
    const DtlsMsg* m;
    const DtlsMsg* prev = NULL;

    if (p == NULL)
        return 0;
    for (m = p->head; m != NULL; prev = m, m = m->next) {
        if (m->ready || m->prev != prev)
            return 0;
    }
    return p->tail == prev &&
        p->bytes == wolfssl_local_DtlsMsgListRetainedBytes(p->head) &&
        p->bytes <= p->maxBytes;
}

/* Store bytes [off, off + len) of an sz byte ClientHello from peer id */
static int test_dtls13_pool_put(DtlsChPool* pool, int id, const byte* data,
        word32 sz, word32 off, word32 len)
{
    WOLFSSL_SOCKADDR peer;
    DtlsMsg* done = NULL;
    int ret;

    peer.sz = sizeof(id);
    peer.bufSz = sizeof(id);
    peer.sa = &id;
    ret = wolfssl_local_DtlsChPoolStore(pool, NULL, &peer, 1, data, sz, off,
        len, NULL, &done, NULL, NULL);
    DtlsMsgListDelete(done, NULL);
    return ret;
}

/* Unlink peer's entry from the pool and its counter. Returns it, still keyed
 * on the peer, or NULL. */
static DtlsMsg* test_dtls13_pool_unlink(DtlsChPool* pool,
        const WOLFSSL_SOCKADDR* peer)
{
    DtlsMsg* m;

#ifndef SINGLE_THREADED
    if (wc_LockMutex(&pool->lock) != 0)
        return NULL;
#endif
    for (m = pool->head; m != NULL; m = m->next) {
        if (m->peer.sz == peer->sz &&
                XMEMCMP(m->peer.sa, peer->sa, peer->sz) == 0)
            break;
    }
    if (m != NULL) {
        if (m->prev != NULL)
            m->prev->next = m->next;
        else
            pool->head = m->next;
        if (m->next != NULL)
            m->next->prev = m->prev;
        else
            pool->tail = m->prev;
        m->next = NULL;
        m->prev = NULL;
        pool->bytes -= wolfssl_local_DtlsMsgListRetainedBytes(m);
    }
#ifndef SINGLE_THREADED
    wc_UnLockMutex(&pool->lock);
#endif
    return m;
}

/* Drop every entry of the pool */
static void test_dtls13_pool_clear(DtlsChPool* pool, void* heap)
{
    DtlsMsg* head;

#ifndef SINGLE_THREADED
    if (wc_LockMutex(&pool->lock) != 0)
        return;
#endif
    head = pool->head;
    pool->head = NULL;
    pool->tail = NULL;
    pool->bytes = 0;
#ifndef SINGLE_THREADED
    wc_UnLockMutex(&pool->lock);
#endif
    DtlsMsgListDelete(head, heap);
}
#endif

#ifdef TEST_DTLS13_CH_FRAG
/* The context's pool */
static DtlsChPool* test_dtls13_ch_pool(WOLFSSL* s)
{
    if (s == NULL || s->ctx == NULL)
        return NULL;
    return &s->ctx->dtlsChPool;
}

/* Nothing of an unverified ClientHello is held: not in the context's pool
 * and not in the object's receive list */
static int test_dtls13_nothing_held(WOLFSSL* s)
{
    const DtlsChPool* p = test_dtls13_ch_pool(s);

    return p != NULL && test_dtls13_pool_count(p) == 0 &&
        test_dtls13_pool_bytes(p) == 0 && p->tail == NULL &&
        s->dtls_rx_msg_list == NULL;
}

/* A server of ctx_s that pools nothing */
static WOLFSSL* test_dtls13_server_no_pool(WOLFSSL_CTX* ctx_s)
{
    WOLFSSL* s = wolfSSL_new(ctx_s);

    if (s != NULL && wolfSSL_dtls13_allow_ch_frag(s, 0) != WOLFSSL_SUCCESS) {
        wolfSSL_free(s);
        s = NULL;
    }
    return s;
}

#endif

#ifdef TEST_DTLS13_COOKIE
/* Point the server at the buffers and the peer identity of the next datagrams.
 * Memio has no address, so wolfSSL_dtls_set_peer() supplies one. */
static int test_dtls13_server_peer(WOLFSSL* ssl_s,
        struct test_memio_ctx* test_ctx, int peerId)
{
    wolfSSL_SetIOReadCtx(ssl_s, test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, test_ctx);
    return wolfSSL_dtls_set_peer(ssl_s, &peerId, sizeof(peerId));
}
#endif

#ifdef TEST_DTLS13_CH_FRAG
/* Write fragment fragIdx of the message in rec, fragSz body bytes at most, as
 * test_dtls_frag_range(). Returns the size, 0 past the end, or -1. */
static int test_dtls13_frag_record(const byte* rec, int recSz, int fragSz,
        int fragIdx, byte* out, int outSz)
{
    const int hdrSz = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    word32 msgLen, fragOff, fragLen;

    if (recSz < hdrSz)
        return -1;
    ato24(rec + DTLS_RECORD_HEADER_SZ + 1, &msgLen);
    if ((word32)recSz != (word32)hdrSz + msgLen)
        return -1;
    fragOff = (word32)fragIdx * (word32)fragSz;
    if (fragOff >= msgLen)
        return 0;
    fragLen = msgLen - fragOff;
    if (fragLen > (word32)fragSz)
        fragLen = (word32)fragSz;
    return test_dtls_frag_range(rec, recSz, fragOff, fragLen,
        (word32)fragIdx, out, outSz);
}

/* Queue fragment fragIdx of the message in rec for the server. Returns 1 when
 * queued, 0 when there is no such fragment, -1 on error. */
static int test_dtls13_inject_frag(struct test_memio_ctx* test_ctx,
        const byte* rec, int recSz, int fragSz, int fragIdx)
{
    byte frag[TEST_MEMIO_BUF_SZ];
    int n = test_dtls13_frag_record(rec, recSz, fragSz, fragIdx, frag,
        (int)sizeof(frag));
    if (n <= 0)
        return n;
    if (test_memio_inject_message(test_ctx, 0, (const char*)frag, n) != 0)
        return -1;
    return 1;
}

/* Queue body bytes [off, off + len) of the message in rec for the server as
 * a record of its own, numbered recSeqAdd later */
static int test_dtls13_inject_range(struct test_memio_ctx* test_ctx,
        const byte* rec, int recSz, word32 off, word32 len, word32 recSeqAdd)
{
    EXPECT_DECLS;
    byte frag[TEST_MEMIO_BUF_SZ];
    int fragSz = 0;

    ExpectIntGT(fragSz = test_dtls_frag_range(rec, recSz, off, len, recSeqAdd,
        frag, (int)sizeof(frag)), 0);
    ExpectIntEQ(test_memio_inject_message(test_ctx, 0, (const char*)frag,
        fragSz), 0);
    return EXPECT_RESULT();
}

/* The same, and run server s until it has read it */
static int test_dtls13_deliver_range(struct test_memio_ctx* test_ctx,
        WOLFSSL* s, const byte* rec, int recSz, word32 off, word32 len,
        word32 recSeqAdd)
{
    EXPECT_DECLS;

    ExpectIntEQ(test_dtls13_inject_range(test_ctx, rec, recSz, off, len,
        recSeqAdd), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_server_read_all(test_ctx, s), TEST_SUCCESS);
    return EXPECT_RESULT();
}

/* Server s gets the first fragSz body bytes of the ClientHello in rec from
 * peer first, then first + 1 and so on until its context's pool is full and
 * evicts for one of them. Returns that peer, or -1. */
static int test_dtls13_fill_pool(struct test_memio_ctx* test_ctx, WOLFSSL* s,
        const byte* rec, int recSz, int fragSz, int first)
{
    const DtlsChPool* pool = test_dtls13_ch_pool(s);
    /* An entry holds its fragSz bytes at least: this many do not all fit */
    int last = first + (int)(TEST_DTLS_RX_UNVERIFIED_LIMIT / (size_t)fragSz);
    int peer;

    for (peer = first; peer <= last; peer++) {
        int count = test_dtls13_pool_count(pool);

        if (test_dtls13_server_peer(s, test_ctx, peer) != WOLFSSL_SUCCESS ||
                test_dtls13_inject_frag(test_ctx, rec, recSz, fragSz, 0) != 1 ||
                test_dtls13_server_read_all(test_ctx, s) != TEST_SUCCESS ||
                test_ctx->c_len != 0)
            return -1;
        if (test_dtls13_pool_count(pool) <= count)
            return peer;
    }
    return -1;
}

/* Queue every fragment of the message in rec for the server, one datagram
 * each. Returns the number of fragments, or -1 on error. */
static int test_dtls13_inject_fragmented(struct test_memio_ctx* test_ctx,
        const byte* rec, int recSz, int fragSz)
{
    int i;
    for (i = 0; ; i++) {
        int ret = test_dtls13_inject_frag(test_ctx, rec, recSz, fragSz, i);
        if (ret < 0)
            return -1;
        if (ret == 0)
            return i;
    }
}
#endif

#ifdef TEST_DTLS13_COOKIE
/* Client sends its first ClientHello; the record is copied to ch and removed
 * from the server's queue so the test can deliver it in pieces. */
static int test_dtls13_take_ch(struct test_memio_ctx* test_ctx,
        WOLFSSL* ssl_c, byte* ch, int* chSz)
{
    EXPECT_DECLS;
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* one record, whole ClientHello */
    ExpectIntEQ(test_ctx->s_msg_count, 1);
    ExpectIntEQ(test_memio_copy_message(test_ctx, 0, (char*)ch, chSz, 0), 0);
    test_memio_clear_buffer(test_ctx, 0);
    return EXPECT_RESULT();
}
#endif

#ifdef TEST_DTLS13_CH_FRAG
/* The low 32 bits of the number of the plaintext record rec */
static word32 test_dtls13_record_seq(const byte* rec)
{
    word32 seq;

    ato32(rec + DTLS_RECORD_HEADER_SZ - 6, &seq);
    return seq;
}

/* The offset in the body of the ClientHello in the plaintext DTLS record ch
 * just past its cookie extension, or 0 when it has none. */
static int test_dtls13_ch_cookie_end(const byte* ch, int chSz)
{
    const byte* body = ch + DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    int sz = chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ;
    /* past legacy_version and random */
    int idx = OPAQUE16_LEN + RAN_LEN;
    int end;
    word16 len;

    /* legacy_session_id and the DTLS cookie field */
    if (idx >= sz)
        return 0;
    idx += 1 + body[idx];
    if (idx >= sz)
        return 0;
    idx += 1 + body[idx];
    /* cipher_suites */
    if (idx + OPAQUE16_LEN > sz)
        return 0;
    ato16(body + idx, &len);
    idx += OPAQUE16_LEN + len;
    /* legacy_compression_methods */
    if (idx >= sz)
        return 0;
    idx += 1 + body[idx];
    /* extensions */
    if (idx + OPAQUE16_LEN > sz)
        return 0;
    ato16(body + idx, &len);
    idx += OPAQUE16_LEN;
    end = idx + len;
    if (end > sz)
        return 0;
    while (idx + 2 * OPAQUE16_LEN <= end) {
        word16 type;

        ato16(body + idx, &type);
        ato16(body + idx + OPAQUE16_LEN, &len);
        idx += 2 * OPAQUE16_LEN + len;
        if (idx > end)
            return 0;
        if (type == TLSX_COOKIE)
            return idx;
    }
    return 0;
}

#ifndef WOLFSSL_NO_TLS12
/* Offset of the extensions in the body of a DTLS 1.2 ClientHello, or 0 when
 * the body ends before them */
static word32 test_dtls12_ch_ext_offset(const byte* body, word32 bodySz)
{
    word32 off = OPAQUE16_LEN + RAN_LEN;
    word16 suitesSz;

    if (off >= bodySz)
        return 0;
    off += 1 + body[off];
    if (off >= bodySz)
        return 0;
    off += 1 + body[off];
    if (off + OPAQUE16_LEN > bodySz)
        return 0;
    ato16(body + off, &suitesSz);
    off += OPAQUE16_LEN + suitesSz;
    if (off >= bodySz)
        return 0;
    off += 1 + body[off];
    return off < bodySz ? off : 0;
}
#endif

/* A DTLS 1.2 client and a server that can downgrade */
#define TEST_CH2_DTLS12    0x1
/* The server sends more ACKs and reads with wolfSSL_negotiate() */
#define TEST_CH2_MORE_ACKS 0x2

/* A client and a server past its stateless reply to the first ClientHello,
 * ch1. The second ClientHello, ch, is not delivered: one record numbered seq
 * with a body of bodySz bytes. The cookie check needs the first cut of them. */
typedef struct test_dtls13_ch2 {
    WOLFSSL_CTX* ctx_c;
    WOLFSSL_CTX* ctx_s;
    WOLFSSL* ssl_c;
    WOLFSSL* ssl_s;
    struct test_memio_ctx test_ctx;
    byte ch1[TEST_MEMIO_BUF_SZ];
    byte ch[TEST_MEMIO_BUF_SZ];
    int ch1Sz;
    int chSz;
    int bodySz;
    int cut;
    word32 seq;
    /* Record number of the server's stateless reply */
    word32 replySeq;
    int flags;
} test_dtls13_ch2;

/* Run the server until it has read every datagram queued for it */
static int test_dtls13_ch2_read(test_dtls13_ch2* t)
{
    return test_dtls13_server_read(&t->test_ctx, t->ssl_s,
        t->flags & TEST_CH2_MORE_ACKS);
}

/* The client and the server, before the first ClientHello. peerId is the
 * server's peer address, 0 for none. flags are TEST_CH2_*. */
static int test_dtls13_ch2_new(test_dtls13_ch2* t, int peerId, int flags)
{
    EXPECT_DECLS;
    int group = WOLFSSL_ECC_SECP256R1;

    XMEMSET(t, 0, sizeof(*t));
    t->flags = flags;
    if (flags & TEST_CH2_DTLS12) {
#ifndef WOLFSSL_NO_TLS12
        ExpectIntEQ(test_memio_setup(&t->test_ctx, &t->ctx_c, &t->ctx_s,
            &t->ssl_c, &t->ssl_s, wolfDTLSv1_2_client_method,
            wolfDTLS_server_method), 0);
#else
        return TEST_FAIL;
#endif
    }
    else {
        ExpectIntEQ(test_memio_setup(&t->test_ctx, &t->ctx_c, &t->ctx_s,
            &t->ssl_c, &t->ssl_s, wolfDTLSv1_3_client_method,
            wolfDTLSv1_3_server_method), 0);
        /* One classical group keeps a ClientHello small, in one record */
        ExpectIntEQ(wolfSSL_set_groups(t->ssl_c, &group, 1), WOLFSSL_SUCCESS);
    }
    if (peerId != 0) {
        ExpectIntEQ(test_dtls13_server_peer(t->ssl_s, &t->test_ctx, peerId),
            WOLFSSL_SUCCESS);
    }
    if (flags & TEST_CH2_MORE_ACKS)
        wolfSSL_dtls13_set_send_more_acks(t->ssl_s, 1);
    return EXPECT_RESULT();
}

/* The first ClientHello, the server's stateless reply to it and the second
 * ClientHello */
static int test_dtls13_ch2_take(test_dtls13_ch2* t)
{
    EXPECT_DECLS;
    int isHrr = 0;

    t->ch1Sz = (int)sizeof(t->ch1);
    t->chSz = (int)sizeof(t->ch);
    ExpectIntEQ(wolfSSL_connect(t->ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(t->ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_memio_copy_message(&t->test_ctx, 0, (char*)t->ch1,
        &t->ch1Sz, 0), 0);
    ExpectIntEQ(test_dtls13_ch2_read(t), TEST_SUCCESS);
    ExpectIntGT(t->test_ctx.c_len, DTLS_RECORD_HEADER_SZ);
    ExpectIntEQ(t->ssl_s->options.dtlsStateful, 0);
    if (!(t->flags & TEST_CH2_DTLS12)) {
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&t->test_ctx, &isHrr),
            1);
        ExpectIntEQ(isHrr, 1);
    }
    if (EXPECT_SUCCESS())
        t->replySeq = test_dtls13_record_seq(t->test_ctx.c_buff);

    ExpectIntEQ(test_dtls13_take_ch(&t->test_ctx, t->ssl_c, t->ch, &t->chSz),
        TEST_SUCCESS);
    if (EXPECT_SUCCESS()) {
        t->bodySz = t->chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ;
        t->seq = test_dtls13_record_seq(t->ch);
        if (!(t->flags & TEST_CH2_DTLS12))
            t->cut = test_dtls13_ch_cookie_end(t->ch, t->chSz);
#ifndef WOLFSSL_NO_TLS12
        else {
            t->cut = (int)test_dtls12_ch_ext_offset(t->ch +
                DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ,
                (word32)t->bodySz);
        }
#endif
    }
    ExpectIntGT(t->cut, 0);
    /* Room for two fragments past the head */
    ExpectIntGE(t->bodySz - t->cut, 2);
    return EXPECT_RESULT();
}

static int test_dtls13_ch2_setup(test_dtls13_ch2* t, int peerId, int flags)
{
    EXPECT_DECLS;

    ExpectIntEQ(test_dtls13_ch2_new(t, peerId, flags), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ch2_take(t), TEST_SUCCESS);
    return EXPECT_RESULT();
}

static void test_dtls13_ch2_free(test_dtls13_ch2* t)
{
    wolfSSL_free(t->ssl_c);
    wolfSSL_free(t->ssl_s);
    wolfSSL_CTX_free(t->ctx_c);
    wolfSSL_CTX_free(t->ctx_s);
}

/* Deliver body bytes [off, off + len) of the second ClientHello to the
 * server as a record of its own, numbered seq + add */
static int test_dtls13_ch2_deliver(test_dtls13_ch2* t, int off, int len,
        word32 add)
{
    EXPECT_DECLS;

    ExpectIntEQ(test_dtls13_inject_range(&t->test_ctx, t->ch, t->chSz,
        (word32)off, (word32)len, add), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ch2_read(t), TEST_SUCCESS);
    return EXPECT_RESULT();
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS) \
    && defined(WOLFSSL_DTLS_MTU) && defined(WOLFSSL_DTLS_CH_FRAG) && \
    defined(WOLFSSL_AES_256)
static int test_dtls_frag_ch_count_records(byte* b, int len)
{
    DtlsRecordLayerHeader* dtlsRH;
    int records = 0;
    size_t recordLen;
    while (len > 0) {
        records++;
        dtlsRH = (DtlsRecordLayerHeader*)b;
        recordLen = (dtlsRH->length[0] << 8) | dtlsRH->length[1];
        if (recordLen > (size_t)len)
            break;
        b += sizeof(DtlsRecordLayerHeader) + recordLen;
        len -= sizeof(DtlsRecordLayerHeader) + recordLen;
    }
    return records;
}
#endif

int test_dtls_frag_ch(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_DTLS_MTU) && defined(WOLFSSL_DTLS_CH_FRAG) && \
    defined(WOLFSSL_AES_256)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static unsigned int DUMMY_MTU = 256;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* Fragment msgs */
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c, DUMMY_MTU), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_s, DUMMY_MTU), WOLFSSL_SUCCESS);

    /* Add in some key shares to make the CH long */
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, WOLFSSL_ECC_SECP256R1),
            WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, WOLFSSL_ECC_SECP384R1),
            WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, WOLFSSL_ECC_SECP521R1),
            WOLFSSL_SUCCESS);
#ifdef HAVE_FFDHE_2048
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, WOLFSSL_FFDHE_2048),
            WOLFSSL_SUCCESS);
#endif
#ifdef HAVE_FFDHE_3072
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, WOLFSSL_FFDHE_3072),
            WOLFSSL_SUCCESS);
#endif
#ifdef HAVE_FFDHE_4096
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, WOLFSSL_FFDHE_4096),
            WOLFSSL_SUCCESS);
#endif

    /* Hold nothing before the cookie verifies: a fragmented first ClientHello
     * is dropped, a second one accepted from the fragment with the cookie. */
    ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(ssl_s, 0), WOLFSSL_SUCCESS);

    /* Reject fragmented first CH */
    ExpectIntEQ(test_dtls13_inject_four_frag_ch(&test_ctx, ssl_s),
        TEST_SUCCESS);
    /* Expect quietly dropping fragmented first CH */
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectNull(ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);

#if defined(WOLFSSL_TLS13) && defined(HAVE_ECH)
    /* Disable ECH as it pushes it over our MTU */
    wolfSSL_SetEchEnable(ssl_c, 0);
#endif

    /* Limit options to make the CH a fixed length */
    /* See wolfSSL_parse_cipher_list for reason why we provide 1.3 AND 1.2
     * ciphersuite. This is only necessary when building with OPENSSL_EXTRA. */
#ifdef OPENSSL_EXTRA
    ExpectTrue(wolfSSL_set_cipher_list(ssl_c, "TLS13-AES256-GCM-SHA384"
                                       ":DHE-RSA-AES256-GCM-SHA384"));
#else
    ExpectTrue(wolfSSL_set_cipher_list(ssl_c, "TLS13-AES256-GCM-SHA384"));
#endif

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Count records. Expect 1 unfragmented CH */
    ExpectIntEQ(test_dtls_frag_ch_count_records(test_ctx.s_buff,
            test_ctx.s_len), 1);
    /* HRR */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Count records. Expect fragmented CH */
    ExpectIntGT(test_dtls_frag_ch_count_records(test_ctx.s_buff,
            test_ctx.s_len), 1);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = ssl_s = NULL;
    ctx_c = ctx_s = NULL;
#endif
    return EXPECT_RESULT();
}

/* No-cookie accept is stateful before input, but notifies only on a complete
 * valid ClientHello. Retries and retransmitted fragments do not notify
 * again. */
int test_dtls13_frag_ch1_no_cookie(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_DTLS_CH_FRAG) && defined(WOLFSSL_SEND_HRR_COOKIE)
    int mode;
    int modes = 16;

#if defined(WOLFSSL_HAVE_MLKEM) && defined(OPENSSL_EXTRA)
    modes = 32;
#endif
    for (mode = 0; mode < modes && EXPECT_SUCCESS(); mode++) {
        WOLFSSL_CTX *ctx_s = NULL;
        WOLFSSL *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int calls = 0;
        int records;
        int isHrr = 1;
        int offsets[5] = {0};
        int i;
        method_provider method_s = wolfDTLSv1_3_server_method;

#if defined(WOLFSSL_HAVE_MLKEM) && defined(OPENSSL_EXTRA)
        if (mode & 16)
            method_s = wolfDTLS_method;
#endif

        for (i = 0; i < 4; i++) {
            word16 payloadLen;
            ato16(test_dtls13_four_frag_ch + offsets[i] +
                DTLS_RECORD_HEADER_SZ - OPAQUE16_LEN, &payloadLen);
            offsets[i + 1] = offsets[i] + DTLS_RECORD_HEADER_SZ + payloadLen;
        }
        ExpectIntEQ(offsets[4], (int)sizeof(test_dtls13_four_frag_ch));

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
            NULL, method_s), 0);
        if (!(mode & 16)) {
            ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(ssl_s, 1),
                WOLFSSL_SUCCESS);
        }
        ExpectIntEQ((mode & 1) ? wolfSSL_disable_hrr_cookie(ssl_s) :
            wolfSSL_disable_cookie(ssl_s), WOLFSSL_SUCCESS);
#if defined(WOLFSSL_HAVE_MLKEM) && defined(OPENSSL_EXTRA)
        if (mode & 16) {
            /* Promotion must enable the ML-KEM fragmentation default even
             * when cookies were disabled before the side was chosen. */
            ExpectIntEQ(ssl_s->options.side, WOLFSSL_NEITHER_END);
            wolfSSL_set_accept_state(ssl_s);
            ExpectIntEQ(ssl_s->options.sendCookie, 0);
        }
#endif
        ExpectIntEQ(wolfDTLS_SetChGoodCb(ssl_s, (mode & 8) ?
            test_dtls_no_cookie_ch_pause : test_dtls_no_cookie_ch_good,
            &calls), WOLFSSL_SUCCESS);
        /* Exercise both the generic and direct TLS 1.3 accept dispatch. */
        if (EXPECT_SUCCESS() && (mode & 2))
            ssl_s->options.tls1_3 = 1;

        ExpectIntEQ((mode & 2) ? wolfSSL_accept_TLSv13(ssl_s) :
            wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(calls, 0);
        ExpectIntEQ(ssl_s->options.dtlsStateful, 1);

        for (records = 0; records < 4 && EXPECT_SUCCESS(); records++) {
            const byte* rec;
            int recLen;

            /* Also accept a nonzero-offset fragment first. */
            i = records ^ ((mode & 4) ? 1 : 0);
            rec = test_dtls13_four_frag_ch + offsets[i];
            recLen = offsets[i + 1] - offsets[i];
            ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                (const char*)rec, recLen), 0);
            if ((mode & 8) && records == 3) {
                ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
                ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_WRITE);
                ExpectIntEQ(calls, 1);
                /* A pause produces no reply for the peer. */
                ExpectIntEQ(test_ctx.c_len, 0);
            }
            ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                WOLFSSL_ERROR_WANT_READ);
            /* Retry without new input: a pause is asked again, an accepted
             * ClientHello is not. */
            ExpectIntEQ(calls, records == 3 ? ((mode & 8) ? 2 : 1) : 0);
            ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
            ExpectIntEQ(test_ctx.s_len, 0);
            if (records == 0) {
                ExpectNotNull(ssl_s->dtls_rx_msg_list);
                ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);
                ExpectIntEQ(test_ctx.c_len, 0);
                ExpectIntEQ(ssl_s->keys.dtls_expected_peer_handshake_number, 0);
                /* A retransmitted first fragment must not notify. */
                ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                    (const char*)rec, recLen), 0);
                ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
                ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
                    WOLFSSL_ERROR_WANT_READ);
                ExpectIntEQ(calls, 0);
            }
        }
        ExpectIntGT(test_ctx.c_len, 0);
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
        ExpectIntEQ(isHrr, 0);
        ExpectIntEQ(ssl_s->keys.dtls_expected_peer_handshake_number, 1);
        ExpectIntEQ(ssl_s->keys.dtls_peer_handshake_number, 0);

        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* Stateless accept rejects no-cookie mode without consuming input or changing
 * callbacks. Ordinary accept processes the complete CH and finishes
 * normally. */
int test_dtls13_no_cookie_handoff(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(HAVE_ECC) && defined(HAVE_SUPPORTED_CURVES) \
    && defined(WOLFSSL_SEND_HRR_COOKIE)
    int mode;

    for (mode = 0; mode < 8 && EXPECT_SUCCESS(); mode++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int calls = 0;
        int group = WOLFSSL_ECC_SECP256R1;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        /* Exercise both a direct handshake and a key-share-only HRR/CH2. */
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_groups(ssl_s, &group, 1), WOLFSSL_SUCCESS);
        if (mode & 4)
            ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);
        else
            ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, group), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfDTLS_SetChGoodCb(ssl_s, test_dtls_no_cookie_ch_good,
            &calls), WOLFSSL_SUCCESS);
        if (EXPECT_SUCCESS() && (mode & 2))
            ssl_s->options.tls1_3 = 1;
        ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
        if (mode & 1) {
            int queued = test_ctx.s_len;
            /* A fatal stateless rejection requires a separate SSL object. */
            WOLFSSL* rejected = wolfSSL_new(ctx_s);
            ExpectNotNull(rejected);
            wolfSSL_SetIOReadCtx(rejected, &test_ctx);
            ExpectIntEQ(wolfSSL_disable_hrr_cookie(rejected), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfDTLS_SetChGoodCb(rejected,
                test_dtls_no_cookie_ch_good, &calls), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfDTLS_accept_stateless(rejected),
                WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(rejected, WOLFSSL_FATAL_ERROR),
                WC_NO_ERR_TRACE(BAD_STATE_E));
            ExpectIntEQ(test_ctx.s_len, queued);
            ExpectIntEQ(test_ctx.c_len, 0);
            ExpectIntEQ(calls, 0);
            ExpectIntEQ(rejected->options.dtlsStateful, 0);
            ExpectTrue(rejected->chGoodCb == test_dtls_no_cookie_ch_good);
            ExpectTrue(rejected->chGoodCtx == &calls);
            ExpectIntEQ(rejected->options.disableRead, 0);
            ExpectIntEQ(rejected->options.returnOnGoodCh, 0);
            wolfSSL_free(rejected);
        }
        ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(calls, 1);
        ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
        ExpectIntEQ(calls, 1);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* SCTP starts statefully even when the server has enabled HRR cookies. */
int test_dtls13_sctp_cookie_policy(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_SCTP) && defined(WOLFSSL_SEND_HRR_COOKIE)
    static const struct {
        byte sctp;
        byte cookie;
    } cases[] = { { 0, 1 }, { 1, 1 }, { 0, 0 }, { 1, 0 } };
    size_t i;

    for (i = 0; i < XELEM_CNT(cases) && EXPECT_SUCCESS(); i++) {
        struct test_memio_ctx io;
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        char data = 0;

        XMEMSET(&io, 0, sizeof(io));
        io.sctp = cases[i].sctp;
        ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        if (cases[i].sctp) {
            ExpectIntEQ(wolfSSL_dtls_set_sctp(ssl_c), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_dtls_set_sctp(ssl_s), WOLFSSL_SUCCESS);
        }
        if (cases[i].cookie)
            ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, NULL, 0),
                WOLFSSL_SUCCESS);
        else
            ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
        /* Check the transport mode before the first ClientHello arrives. */
        ExpectIntEQ(wolfSSL_accept_TLSv13(ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_s->options.dtlsStateful, cases[i].sctp ||
            !cases[i].cookie);
        if (cases[i].sctp && cases[i].cookie) {
            /* The stateful path enforces the required cookie on the first
             * ClientHello. It has not sent a stateless challenge on SCTP. */
            ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(wolfSSL_accept_TLSv13(ssl_s), WOLFSSL_FATAL_ERROR);
#ifdef WOLFSSL_DTLS13_NO_HRR_ON_RESUME
            ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(BAD_HELLO));
#else
            ExpectIntEQ(ssl_s->error, WC_NO_ERR_TRACE(HRR_COOKIE_ERROR));
#endif
            ExpectIntEQ(ssl_s->options.cookieGood, 0);
        }
        else {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
            ExpectIntEQ(wolfSSL_write(ssl_c, "x", 1), 1);
            ExpectIntEQ(wolfSSL_read(ssl_s, &data, 1), 1);
            ExpectIntEQ(data, 'x');
        }
        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* The setting, its argument checks and its default. Turning an object off
 * leaves the pool of its context alone. */
int test_dtls13_allow_ch_frag_api(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_DTLS_CH_FRAG) && defined(WOLFSSL_SEND_HRR_COOKIE)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    WOLFSSL *off = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(ssl_c, 1), WOLFSSL_FAILURE);

    /* On by default */
    ExpectIntEQ(ssl_s->options.dtls13ChFrag, 1);
    ExpectNotNull(off = wolfSSL_new(ctx_s));
    ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(off, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(off != NULL ? off->options.dtls13ChFrag : -1, 0);
    ExpectIntEQ(ssl_s->options.dtls13ChFrag, 1);

#if defined(HAVE_ECC) && !defined(NO_ECC256)
    {
        int group = WOLFSSL_ECC_SECP256R1;
        byte ch[TEST_MEMIO_BUF_SZ];
        int chSz = (int)sizeof(ch);
        int piece;

        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
            TEST_SUCCESS);
        piece = (chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 1) /
            2;

        ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, 2),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, piece, 0), 1);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);

        /* A server with the setting off adds nothing */
        ExpectIntEQ(test_dtls13_server_peer(off, &test_ctx, 3),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, piece, 0), 1);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, off),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
        ExpectNull(test_dtls13_held_for(&ctx_s->dtlsChPool, 3));
        ExpectNull(off != NULL ? off->dtls_rx_msg_list : NULL);

        /* Without a peer address nothing is held */
        ExpectIntEQ(wolfSSL_dtls_set_peer(ssl_s, NULL, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, piece, 0), 1);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
        ExpectNull(ssl_s->dtls_rx_msg_list);

        /* Turning the object off keeps what the context holds */
        ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(ssl_s, 0), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
        ExpectNotNull(test_dtls13_held_for(&ctx_s->dtlsChPool, 2));
        ExpectIntEQ(test_ctx.c_len, 0);
    }
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_free(off);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A fragmented first ClientHello is reassembled and answered with a HRR, the
 * server still stateless after. Without a peer address it is dropped. */
#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_ch1_reassemble_ex(int peerId)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch[TEST_MEMIO_BUF_SZ];
    int chSz = (int)sizeof(ch);
    int isHrr = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    if (peerId != 0) {
        ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, peerId),
            WOLFSSL_SUCCESS);
    }

    /* Canned four-fragment first ClientHello */
    ExpectIntEQ(test_dtls13_inject_four_frag_ch(&test_ctx, ssl_s),
        TEST_SUCCESS);
    if (peerId != 0) {
        ExpectIntGT(test_ctx.c_len, 0);
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
        ExpectIntEQ(isHrr, 1);
    }
    else {
        ExpectIntEQ(test_ctx.c_len, 0);
    }
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectTrue(test_dtls13_nothing_held(ssl_s));
    ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(ssl_s)));
    test_memio_clear_buffer(&test_ctx, 1);

    /* Real client. One classical group keeps its first ClientHello small and
     * in one record, which the test then splits into three datagrams. */
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_fragmented(&test_ctx, ch, chSz,
        (chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 2) / 3), 3);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    if (peerId == 0) {
        /* No address: dropped. The whole ClientHello is answered. */
        ExpectIntEQ(test_ctx.c_len, 0);
        ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
        ExpectTrue(test_dtls13_nothing_held(ssl_s));
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)ch,
            chSz), 0);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
            TEST_SUCCESS);
    }
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectTrue(test_dtls13_nothing_held(ssl_s));
    ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(ssl_s)));

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A client's first ClientHello that does not fit one datagram. By default it
 * goes out with an empty key share. With
 * wolfSSL_dtls13_allow_send_ch1_fragmented() it keeps the key share and is
 * fragmented.
 * mode 0: off, no cookie exchange. mode 1: on, no cookie exchange.
 * mode 2: on, cookies, the server knows the peer's address.
 * mode 3: on, cookies, no peer address: the server holds nothing. */
int test_dtls13_send_ch1_fragmented(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_CH_FRAG) && defined(TEST_DTLS13_PQ_GROUP)
    int group = TEST_DTLS13_PQ_GROUP;
    /* Whether a ClientHello with this key share is too big */
    int tooBig = 0;
    int mode;

    for (mode = 0; mode < 4 && EXPECT_SUCCESS(); mode++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int isHrr = 0;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, (word16)group),
            WOLFSSL_SUCCESS);
        if (mode == 0) {
            ExpectIntEQ(wolfSSL_dtls13_allow_send_ch1_fragmented(NULL, 1),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wolfSSL_dtls13_allow_send_ch1_fragmented(ssl_s, 1),
                WOLFSSL_FAILURE);
            /* Off by default */
            ExpectIntEQ(ssl_c->options.dtls13SendCh1Frag, 0);
        }
        else {
            ExpectIntEQ(wolfSSL_dtls13_allow_send_ch1_fragmented(ssl_c, 1),
                WOLFSSL_SUCCESS);
        }
        if (mode < 2)
            ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
        if (mode == 2) {
            ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, 7),
                WOLFSSL_SUCCESS);
        }

        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        if (mode == 0)
            ExpectIntEQ(test_ctx.s_msg_count, 1);
        else
            ExpectIntEQ(test_ctx.s_msg_count > 1, tooBig);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

        if (mode == 3 && tooBig) {
            /* No answer */
            ExpectIntEQ(test_ctx.c_len, 0);
            ExpectNull(ssl_s->dtls_rx_msg_list);
            ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);
        }
        else {
            ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr),
                1);
            if (mode == 0)
                /* The HelloRetryRequest asks for the key share */
                tooBig = isHrr;
            else
                /* One round trip without the cookie exchange */
                ExpectIntEQ(isHrr, mode != 1);
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* A first ClientHello that exactly fills the client's MTU keeps its key share.
 * With the MTU one byte smaller it goes out with an empty key share. */
int test_dtls13_send_ch1_mtu_boundary(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_CH_FRAG) && defined(WOLFSSL_DTLS_MTU)
    int group = WOLFSSL_ECC_SECP256R1;
    int chSz = 0;
    int i;

    /* Run 0 measures the ClientHello datagram */
    for (i = 0; i < 3 && EXPECT_SUCCESS(); i++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int isHrr = 0;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
#ifdef HAVE_ECH
        /* A GREASE ECH extension has a random size */
        wolfSSL_SetEchEnable(ssl_c, 0);
#endif
        if (i > 0) {
            ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c,
                (unsigned short)(chSz - (i - 1))), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_s,
                (unsigned short)(chSz - (i - 1))), WOLFSSL_SUCCESS);
        }

        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_ctx.s_msg_count, 1);
        if (i == 0)
            chSz = test_ctx.s_len;
        else if (i == 1)
            ExpectIntEQ(test_ctx.s_len, chSz);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
        ExpectIntEQ(isHrr, i == 2);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

int test_dtls13_frag_ch1_reassemble(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_ch1_reassemble_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch1_reassemble_ex(7), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* The second ClientHello fragmented with the cookie past the first fragment,
 * as every peer sends it. Completed before the cookie check, or dropped. */
#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_ch2_cookie_not_first_ex(int peerId)
{
    EXPECT_DECLS;
    test_dtls13_ch2 t;
    WOLFSSL *off = NULL;
    /* Shorter than legacy_version, random and the length bytes before the
     * extensions, so the first fragment holds no extension at all. */
    const int fragSz = 40;
    int isHrr = 0;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, peerId, 0), TEST_SUCCESS);
    ExpectNotNull(off = test_dtls13_server_no_pool(t.ctx_s));
    wolfSSL_SetIOReadCtx(off, &t.test_ctx);
    wolfSSL_SetIOWriteCtx(off, &t.test_ctx);
    if (peerId != 0) {
        ExpectIntEQ(test_dtls13_server_peer(off, &t.test_ctx, peerId),
            WOLFSSL_SUCCESS);
    }

    /* A server that holds nothing before the cookie verifies drops every
     * fragment */
    ExpectIntGE(test_dtls13_inject_fragmented(&t.test_ctx, t.ch, t.chSz,
        fragSz), 3);
    ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, off), TEST_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(off != NULL ? off->options.dtlsStateful : -1, 0);
    ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(t.ssl_s)), 0);
    ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(t.ssl_s)));
    ExpectNull(off != NULL ? off->dtls_rx_msg_list : NULL);

    /* Reassembled, cookie verified on the complete message, server flight */
    ExpectIntGE(test_dtls13_inject_fragmented(&t.test_ctx, t.ch, t.chSz,
        fragSz), 3);
    ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, t.ssl_s),
        TEST_SUCCESS);
    if (peerId == 0) {
        /* No address: dropped. The whole ClientHello is answered. */
        ExpectIntEQ(t.test_ctx.c_len, 0);
        ExpectIntEQ(t.ssl_s->options.dtlsStateful, 0);
        ExpectTrue(test_dtls13_nothing_held(t.ssl_s));
        ExpectIntEQ(test_memio_inject_message(&t.test_ctx, 0, (const char*)t.ch,
            t.chSz), 0);
        ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, t.ssl_s),
            TEST_SUCCESS);
    }
    ExpectIntGT(t.test_ctx.c_len, 0);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectTrue(test_dtls13_nothing_held(t.ssl_s));
    ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(t.ssl_s)));

    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);

    wolfSSL_free(off);
    test_dtls13_ch2_free(&t);
    return EXPECT_RESULT();
}
#endif

int test_dtls13_frag_ch2_cookie_not_first(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_ch2_cookie_not_first_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_cookie_not_first_ex(7), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* The second ClientHello fragmented with the cookie in the first fragment,
 * which arrives last: the held rest completes it at once. Without a peer
 * address the rest is not held and the client must resend it. */
#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_ch2_cookie_frag_last_ex(int peerId)
{
    EXPECT_DECLS;
    test_dtls13_ch2 t;
    byte frag[TEST_MEMIO_BUF_SZ];
    int fragSz = 0;
    /* Three fragments: the first ends just past the cookie extension and the
     * rest of the body is split in two. */
    int off[3] = { 0, 0, 0 };
    int len[3] = { 0, 0, 0 };
    int i;
    int isHrr = 1;
    /* The later fragments are not there when the first verifies */
    int late = peerId == 0;
    DtlsChPool* pool = NULL;
    DtlsMsg* held = NULL;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, peerId, 0), TEST_SUCCESS);
    len[0] = t.cut;
    off[1] = len[0];
    len[1] = (t.bodySz - len[0]) / 2;
    off[2] = off[1] + len[1];
    len[2] = t.bodySz - off[2];

    /* The later fragments are held: no reply, still stateless. Without an
     * address they are dropped. */
    for (i = 1; i < 3 && EXPECT_SUCCESS(); i++) {
        ExpectIntGT(fragSz = test_dtls_frag_range(t.ch, t.chSz,
            (word32)off[i], (word32)len[i], (word32)i, frag, (int)sizeof(frag)),
            0);
        ExpectIntEQ(test_memio_inject_message(&t.test_ctx, 0,
            (const char*)frag, fragSz), 0);
    }
    ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, t.ssl_s),
        TEST_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 0);
    ExpectNotNull(pool = test_dtls13_ch_pool(t.ssl_s));
    if (peerId != 0) {
        ExpectIntEQ(test_dtls13_pool_count(pool), 1);
        ExpectTrue(test_dtls13_pool_ok(pool));
        ExpectNotNull(held = test_dtls13_pool_head(pool));
        ExpectIntEQ(held != NULL ? (int)held->bytesReceived : -1,
            len[1] + len[2]);
        ExpectNull(t.ssl_s->dtls_rx_msg_list);
    }
    else {
        ExpectTrue(test_dtls13_nothing_held(t.ssl_s));
    }

    /* The first fragment verifies the cookie and, with the rest held, completes
     * the message at once. Otherwise the server waits for a resend. */
    ExpectIntEQ(test_dtls13_inject_range(&t.test_ctx, t.ch, t.chSz,
        (word32)off[0], (word32)len[0], 0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, t.ssl_s),
        TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    if (late) {
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 0);
        ExpectIntEQ(test_dtls13_pool_count(pool), 0);
        ExpectTrue(test_dtls13_pool_ok(pool));
        ExpectNotNull(t.ssl_s->dtls_rx_msg_list);
        test_memio_clear_buffer(&t.test_ctx, 1);
        for (i = 1; i < 3 && EXPECT_SUCCESS(); i++) {
            ExpectIntEQ(test_dtls13_inject_range(&t.test_ctx, t.ch, t.chSz,
                (word32)off[i], (word32)len[i], (word32)(i + 2)), TEST_SUCCESS);
        }
        ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, t.ssl_s),
            TEST_SUCCESS);
    }
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntEQ(test_dtls13_pool_count(pool), 0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectNull(t.ssl_s->dtls_rx_msg_list);

    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);

    test_dtls13_ch2_free(&t);
    return EXPECT_RESULT();
}
#endif

int test_dtls13_frag_ch2_cookie_frag_last(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_ch2_cookie_frag_last_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_cookie_frag_last_ex(7), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A forged first fragment, right length but no cookie, is held and its head
 * fails the check. The genuine one contradicts it, replaces it and verifies
 * from the pool: nothing of the forged bytes reaches the connection. */
#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_ch2_forged_first_frag_ex(int peerId)
{
    EXPECT_DECLS;
    test_dtls13_ch2 t;
    byte bad[TEST_MEMIO_BUF_SZ];
    int piece = 0;
    int isHrr = 1;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, peerId, 0), TEST_SUCCESS);
    /* The cookie fits the first fragment: the last byte goes on its own. */
    piece = t.bodySz - 1;

    /* Same framing, body past the version and random replaced */
    XMEMCPY(bad, t.ch, (size_t)t.chSz);
    XMEMSET(bad + DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE16_LEN + RAN_LEN, 0xff, (size_t)(t.chSz - DTLS_RECORD_HEADER_SZ -
        DTLS_HANDSHAKE_HEADER_SZ - OPAQUE16_LEN - RAN_LEN));
    ExpectIntEQ(test_dtls13_inject_frag(&t.test_ctx, bad, t.chSz, piece, 0), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, t.ssl_s),
        TEST_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 0);
    /* Without an address it is dropped */
    ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(t.ssl_s)),
        peerId != 0 ? 1 : 0);
    ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(t.ssl_s)));
    ExpectNull(t.ssl_s->dtls_rx_msg_list);

    ExpectIntEQ(test_dtls13_inject_fragmented(&t.test_ctx, t.ch, t.chSz, piece),
        2);
    ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, t.ssl_s),
        TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    /* The genuine entry moved to the connection, the forged one is gone */
    ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(t.ssl_s)), 0);
    ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(t.ssl_s)));
    ExpectNull(t.ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);

    test_dtls13_ch2_free(&t);
    return EXPECT_RESULT();
}
#endif

int test_dtls13_frag_ch2_forged_first_frag(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_ch2_forged_first_frag_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_forged_first_frag_ex(7), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A pooled fragment reaching into the first fragment, which then arrives:
 * the two complete the ClientHello in the pool and it is checked whole. */
int test_dtls13_frag_ch2_overlap_handoff(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    test_dtls13_ch2 t;
    int isHrr = 0;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, 2, 0), TEST_SUCCESS);
    ExpectIntGT(t.cut, 8);

    /* The tail first, starting 8 bytes before the cookie ends: pooled */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut - 8, t.bodySz - (t.cut - 8),
        1), TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 0);
    ExpectIntEQ(test_dtls13_pool_count(&t.ctx_s->dtlsChPool), 1);
    ExpectIntEQ(t.test_ctx.c_len, 0);

    /* The first fragment, through the cookie, completes it */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, t.cut, 0), TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(test_dtls13_pool_count(&t.ctx_s->dtlsChPool), 0);
    ExpectNull(t.ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);

    test_dtls13_ch2_free(&t);
#endif
    return EXPECT_RESULT();
}

/* Two peers fragment their first ClientHello at once on one server. Each is
 * reassembled and answered on its own, leaving the other's fragments. */
int test_dtls13_frag_ch1_interleaved_peers(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_c1 = NULL, *ctx_c2 = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c1 = NULL, *ssl_c2 = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx1, test_ctx2;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch1[TEST_MEMIO_BUF_SZ], ch2[TEST_MEMIO_BUF_SZ];
    int ch1Sz = (int)sizeof(ch1), ch2Sz = (int)sizeof(ch2);
    const int hdrSz = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    int fragSz1 = 0, fragSz2 = 0;
    int i;
    int isHrr = 0;

    XMEMSET(&test_ctx1, 0, sizeof(test_ctx1));
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx1, &ctx_c1, &ctx_s, &ssl_c1, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c2, NULL, &ssl_c2, NULL,
        wolfDTLSv1_3_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c1, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c2, &group, 1), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_dtls13_take_ch(&test_ctx1, ssl_c1, ch1, &ch1Sz),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx2, ssl_c2, ch2, &ch2Sz),
        TEST_SUCCESS);
    /* three fragments each */
    fragSz1 = (ch1Sz - hdrSz + 2) / 3;
    fragSz2 = (ch2Sz - hdrSz + 2) / 3;

    /* Deliver the fragments turn by turn. Neither ClientHello is complete
     * before its last fragment, so no reply until then. */
    for (i = 0; i < 2 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx1, 1),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_inject_frag(&test_ctx1, ch1, ch1Sz, fragSz1, i),
            1);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx1, ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(test_ctx1.c_len, 0);
        ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx2, 2),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_inject_frag(&test_ctx2, ch2, ch2Sz, fragSz2, i),
            1);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx2, ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(test_ctx2.c_len, 0);
    }
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 2);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectNull(ssl_s->dtls_rx_msg_list);

    /* Peer 1 completes: its HelloRetryRequest goes to peer 1 and peer 2's
     * partial ClientHello stays. */
    ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx1, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx1, ch1, ch1Sz, fragSz1, 2), 1);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx1, ch1, ch1Sz, fragSz1, 3), 0);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx1, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx1, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(test_ctx2.c_len, 0);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
    ExpectNotNull(test_dtls13_held_for(&ctx_s->dtlsChPool, 2));
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectNull(ssl_s->dtls_rx_msg_list);

    /* Peer 2 completes */
    ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx2, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx2, ch2, ch2Sz, fragSz2, 2), 1);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx2, ch2, ch2Sz, fragSz2, 3), 0);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx2, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx2, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectNull(ssl_s->dtls_rx_msg_list);

    /* One object serves one handshake: peer 1 goes on to complete it */
    ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx1, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c1, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c1);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c1);
    wolfSSL_CTX_free(ctx_c2);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_fail_send_cb(WOLFSSL* ssl, char* data, int sz,
        void* ctx)
{
    (void)ssl;
    (void)data;
    (void)sz;
    (void)ctx;
    return WOLFSSL_CBIO_ERR_GENERAL;
}
#endif

/* The reply to a reassembled first ClientHello fails to send. The server is
 * still stateless and keeps nothing of that ClientHello: the next peer's is
 * answered once. */
int test_dtls13_frag_ch1_reply_send_fails(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_c1 = NULL, *ctx_c2 = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c1 = NULL, *ssl_c2 = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx1, test_ctx2;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch1[TEST_MEMIO_BUF_SZ], ch2[TEST_MEMIO_BUF_SZ];
    byte last[TEST_MEMIO_BUF_SZ];
    int ch1Sz = (int)sizeof(ch1), ch2Sz = (int)sizeof(ch2);
    const int hdrSz = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    int fragSz = 0;
    int lastSz = 0;
    int isHrr = 0;

    XMEMSET(&test_ctx1, 0, sizeof(test_ctx1));
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx1, &ctx_c1, &ctx_s, &ssl_c1, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c2, NULL, &ssl_c2, NULL,
        wolfDTLSv1_3_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c1, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c2, &group, 1), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_dtls13_take_ch(&test_ctx1, ssl_c1, ch1, &ch1Sz),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx2, ssl_c2, ch2, &ch2Sz),
        TEST_SUCCESS);
    /* three fragments */
    fragSz = (ch1Sz - hdrSz + 2) / 3;

    ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx1, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx1, ch1, ch1Sz, fragSz, 0), 1);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx1, ch1, ch1Sz, fragSz, 1), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx1, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);

    /* Peer 1's ClientHello completes, the HelloRetryRequest cannot be sent.
     * A byte after the last fragment's record: the record layer can go on
     * past the failed message. */
    ExpectIntGT(lastSz = test_dtls13_frag_record(ch1, ch1Sz, fragSz, 2, last,
        (int)sizeof(last) - 1), 0);
    if (lastSz > 0)
        last[lastSz++] = 0;
    ExpectIntEQ(test_memio_inject_message(&test_ctx1, 0, (const char*)last,
        lastSz), 0);
    wolfSSL_SSLSetIOSend(ssl_s, test_dtls13_fail_send_cb);
    ExpectIntEQ(wolfSSL_accept(ssl_s), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(SOCKET_ERROR_E));
    wolfSSL_SSLSetIOSend(ssl_s, test_memio_write_cb);
    ExpectIntEQ(test_ctx1.c_len, 0);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectTrue(test_dtls13_nothing_held(ssl_s));
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));

    /* The failed handshake is shut down. Waiting for the close_notify reads
     * peer 2's whole ClientHello. */
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx2, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_inject_message(&test_ctx2, 0, (const char*)ch2,
        ch2Sz), 0);
    ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SHUTDOWN_NOT_DONE);
    ExpectIntEQ(test_ctx2.s_len, 0);
    ExpectIntEQ(test_ctx2.c_msg_count, 1);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx2, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectTrue(test_dtls13_nothing_held(ssl_s));

    wolfSSL_free(ssl_c1);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c1);
    wolfSSL_CTX_free(ctx_c2);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Exhaust the unverified byte budget with equal-sized partial ClientHellos. A
 * further peer evicts the oldest, while the newest peer is still served. */
int test_dtls13_frag_ch1_evict_oldest(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch[TEST_MEMIO_BUF_SZ];
    int chSz = (int)sizeof(ch);
    int fragSz;
    int newest = 0;
    int capacity = 0;
    int isHrr = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
        TEST_SUCCESS);
    /* two fragments */
    fragSz = (chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 1) / 2;

    /* The same ClientHello from one peer more than the byte budget holds */
    ExpectIntGT(newest = test_dtls13_fill_pool(&test_ctx, ssl_s, ch, chSz,
        fragSz, 1), 2);
    capacity = newest - 1;
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), capacity);
    ExpectNull(test_dtls13_held_for(&ctx_s->dtlsChPool, 1));
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectNull(ssl_s->dtls_rx_msg_list);

    /* Peer 1 was evicted: its second fragment starts a new entry that does not
     * complete, so no reply */
    ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, fragSz, 1), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), capacity);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));

    /* The newest peer is still held and completes */
    ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, newest),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, fragSz, 1), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    /* Completion can require another eviction before the HRR frees it. */
    ExpectIntLE(test_dtls13_pool_count(&ctx_s->dtlsChPool), capacity - 1);
    ExpectNull(test_dtls13_held_for(&ctx_s->dtlsChPool, newest));
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectNull(ssl_s->dtls_rx_msg_list);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The announced completed allocation includes message and bucket metadata. */
#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_ch1_over_bound_ex(int peerId)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch[TEST_MEMIO_BUF_SZ];
    int chSz = (int)sizeof(ch);
    byte frag[TEST_MEMIO_BUF_SZ];
    int fragSz = 0;
    word32 maxPayload;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    if (peerId != 0) {
        ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, peerId),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
        TEST_SUCCESS);

    /* First fragment of a message claiming one byte over the bound */
    ExpectIntGT(fragSz = test_dtls13_frag_record(ch, chSz, 100, 0, frag,
        (int)sizeof(frag)), 0);
    /* The pool takes a message its budget has room for with every bucket */
    maxPayload = (word32)(TEST_DTLS_RX_UNVERIFIED_LIMIT -
        TEST_DTLS_CH_POOL_FIXED(ssl_s->buffers.dtlsCtx.peer.sz));
    /* A build whose protocol message limit is below the unverified budget
     * rejects at that limit instead */
    maxPayload = min(maxPayload, MAX_HANDSHAKE_SZ);
    c32to24(maxPayload + 1,
        frag + DTLS_RECORD_HEADER_SZ + 1);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)frag,
        fragSz), 0);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(ssl_s)), 0);
    ExpectNull(ssl_s->dtls_rx_msg_list);

    /* At the bound it is held. No address: nothing held even within the
     * budget. */
    c32to24(maxPayload,
        frag + DTLS_RECORD_HEADER_SZ + 1);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)frag,
        fragSz), 0);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);
    /* Freed with the context */
    ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(ssl_s)),
        peerId != 0 ? 1 : 0);
    ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(ssl_s)));
    ExpectNull(ssl_s->dtls_rx_msg_list);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

int test_dtls13_frag_ch1_over_bound(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_ch1_over_bound_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch1_over_bound_ex(7), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A plaintext fragment reaching past its message is dropped, cookie exchange
 * on or off, and the genuine ClientHello is then answered. */
#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_past_end_ex(int peerId)
{
    EXPECT_DECLS;
    int cookie;

    for (cookie = 0; cookie < 2 && EXPECT_SUCCESS(); cookie++) {
        WOLFSSL_CTX *ctx_c = NULL;
        WOLFSSL_CTX *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL;
        WOLFSSL *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int group = WOLFSSL_ECC_SECP256R1;
        byte ch[TEST_MEMIO_BUF_SZ];
        int chSz = (int)sizeof(ch);
        byte frag[TEST_MEMIO_BUF_SZ];
        int fragSz = 0;
        int piece = 0;
        int isHrr = 0;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        if (peerId != 0) {
            ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, peerId),
                WOLFSSL_SUCCESS);
        }
        if (!cookie) {
            ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
            TEST_SUCCESS);
        piece = (chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 2) /
            3;

        /* Last fragment, announcing a message that ends before it */
        ExpectIntGT(fragSz = test_dtls13_frag_record(ch, chSz, piece, 2, frag,
            (int)sizeof(frag)), 0);
        c32to24(10, frag + DTLS_RECORD_HEADER_SZ + 1);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)frag,
            fragSz), 0);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(test_ctx.c_len, 0);
        ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(ssl_s)), 0);
        ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(ssl_s)));
        ExpectNull(ssl_s->dtls_rx_msg_list);

        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)ch,
            chSz), 0);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
        ExpectIntEQ(isHrr, cookie);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
    return EXPECT_RESULT();
}
#endif

int test_dtls13_frag_past_end(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_past_end_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_past_end_ex(7), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A fragment planted before the cookie verifies, announcing another length,
 * is dropped when the cookie verifies: the stateful server must not fail. */
#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_ch2_planted_fragment_ex(int peerId)
{
    EXPECT_DECLS;
    test_dtls13_ch2 t;
    byte frag[TEST_MEMIO_BUF_SZ];
    int fragSz = 0;
    int piece = 0;
    word32 msgLen = 0;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, peerId, 0), TEST_SUCCESS);
    /* The cookie fits the first fragment: the last byte goes on its own. */
    piece = t.bodySz - 1;

    ExpectIntGT(fragSz = test_dtls13_frag_record(t.ch, t.chSz, piece, 1, frag,
        (int)sizeof(frag)), 0);
    if (EXPECT_SUCCESS()) {
        ato24(frag + DTLS_RECORD_HEADER_SZ + 1, &msgLen);
        c32to24(msgLen + 1, frag + DTLS_RECORD_HEADER_SZ + 1);
    }
    ExpectIntEQ(test_memio_inject_message(&t.test_ctx, 0, (const char*)frag,
        fragSz), 0);
    ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, t.ssl_s),
        TEST_SUCCESS);
    /* Without an address it is dropped */
    ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(t.ssl_s)),
        peerId != 0 ? 1 : 0);
    ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(t.ssl_s)));
    ExpectNull(t.ssl_s->dtls_rx_msg_list);

    ExpectIntEQ(test_dtls13_inject_fragmented(&t.test_ctx, t.ch, t.chSz, piece),
        2);
    ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, t.ssl_s),
        TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(t.ssl_s)), 0);
    ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(t.ssl_s)));
    ExpectIntGT(t.test_ctx.c_len, 0);
    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);
    ExpectNull(t.ssl_s->dtls_rx_msg_list);

    test_dtls13_ch2_free(&t);
    return EXPECT_RESULT();
}
#endif

int test_dtls13_frag_ch2_planted_fragment(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_ch2_planted_fragment_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_planted_fragment_ex(7), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A stale fragment of the second ClientHello, then the whole message: the
 * entry stays in the pool, out of the way of the server that verified. */
#if defined(TEST_DTLS13_CH_FRAG) && defined(WOLFSSL_DTLS_MTU) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM)
static int test_dtls13_frag_ch2_stale_fragment_ex(int peerId)
{
    EXPECT_DECLS;
    int mode;

    for (mode = 0; mode < 4 && EXPECT_SUCCESS(); mode++) {
        test_dtls13_ch2 t;
        int piece = 0;

        ExpectIntEQ(test_dtls13_ch2_new(&t, peerId, 0), TEST_SUCCESS);
        if (mode & 1) {
            ExpectIntEQ(wolfSSL_use_certificate_file(t.ssl_c, cliCertFile,
                WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_use_PrivateKey_file(t.ssl_c, cliKeyFile,
                WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_CTX_load_verify_locations(t.ctx_s, cliCertFile,
                NULL), WOLFSSL_SUCCESS);
            wolfSSL_set_verify(t.ssl_s, WOLFSSL_VERIFY_PEER |
                WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        }
        ExpectIntEQ(test_dtls13_ch2_take(&t), TEST_SUCCESS);
        if (mode & 2) {
            ExpectIntEQ(wolfSSL_dtls_set_mtu(t.ssl_c, 400), WOLFSSL_SUCCESS);
            ExpectIntEQ(wolfSSL_dtls_set_mtu(t.ssl_s, 400), WOLFSSL_SUCCESS);
        }
        piece = (t.bodySz + 2) / 3;

        ExpectIntEQ(test_dtls13_inject_frag(&t.test_ctx, t.ch, t.chSz, piece,
            2), 1);
        ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, t.ssl_s),
            TEST_SUCCESS);
        /* Without an address it is dropped */
        ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(t.ssl_s)),
            peerId != 0 ? 1 : 0);
        ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(t.ssl_s)));
        ExpectNull(t.ssl_s->dtls_rx_msg_list);

        ExpectIntEQ(test_memio_inject_message(&t.test_ctx, 0, (const char*)t.ch,
            t.chSz), 0);
        ExpectIntEQ(test_dtls13_server_read_all(&t.test_ctx, t.ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
        ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(t.ssl_s)),
            peerId != 0 ? 1 : 0);
        ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(t.ssl_s)));
        ExpectNull(t.ssl_s->dtls_rx_msg_list);
        ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 20, NULL), 0);
        ExpectNull(t.ssl_s->dtls_rx_msg_list);
        ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(t.ssl_s)),
            peerId != 0 ? 1 : 0);

        test_dtls13_ch2_free(&t);
    }
    return EXPECT_RESULT();
}
#endif

int test_dtls13_frag_ch2_stale_fragment(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_CH_FRAG) && defined(WOLFSSL_DTLS_MTU) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM)
    ExpectIntEQ(test_dtls13_frag_ch2_stale_fragment_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_stale_fragment_ex(7), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A fragment whose length contradicts the held part of an unverified
 * ClientHello replaces it: a forger cannot pin the entry or fail the server. */
#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_ch1_length_mismatch_ex(int peerId)
{
    EXPECT_DECLS;
    int forgedFirst;

    for (forgedFirst = 0; forgedFirst < 2 && EXPECT_SUCCESS(); forgedFirst++) {
        WOLFSSL_CTX *ctx_c = NULL;
        WOLFSSL_CTX *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL;
        WOLFSSL *ssl_s = NULL;
        struct test_memio_ctx test_ctx;
        int group = WOLFSSL_ECC_SECP256R1;
        byte ch[TEST_MEMIO_BUF_SZ];
        int chSz = (int)sizeof(ch);
        byte frag[TEST_MEMIO_BUF_SZ];
        int fragSz = 0;
        int piece = 0;
        int isHrr = 0;
        word32 msgLen = 0;
        DtlsChPool* pool = NULL;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        if (peerId != 0) {
            ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, peerId),
                WOLFSSL_SUCCESS);
        }
        ExpectNotNull(pool = test_dtls13_ch_pool(ssl_s));
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
            TEST_SUCCESS);
        piece = (chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 2) /
            3;

        if (!forgedFirst) {
            ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, piece, 0),
                1);
            ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
                TEST_SUCCESS);
            ExpectIntEQ(test_dtls13_pool_count(pool), peerId != 0 ? 1 : 0);
            ExpectTrue(test_dtls13_pool_ok(pool));
        }

        /* Second fragment announcing a longer message */
        ExpectIntGT(fragSz = test_dtls13_frag_record(ch, chSz, piece, 1, frag,
            (int)sizeof(frag)), 0);
        if (EXPECT_SUCCESS()) {
            ato24(frag + DTLS_RECORD_HEADER_SZ + 1, &msgLen);
            c32to24(msgLen + 1, frag + DTLS_RECORD_HEADER_SZ + 1);
        }
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)frag,
            fragSz), 0);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(test_ctx.c_len, 0);
        ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
        if (peerId != 0) {
            /* Only the forged message is held */
            ExpectIntEQ(test_dtls13_pool_count(pool), 1);
            ExpectTrue(test_dtls13_pool_ok(pool));
            ExpectIntEQ(test_dtls13_pool_head(pool) != NULL ?
                test_dtls13_pool_head(pool)->sz : 0, msgLen + 1);
            ExpectNull(ssl_s->dtls_rx_msg_list);
        }
        else {
            ExpectTrue(test_dtls13_nothing_held(ssl_s));
        }

        /* The retransmitted ClientHello replaces it and completes */
        ExpectIntEQ(test_dtls13_inject_fragmented(&test_ctx, ch, chSz, piece),
            3);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
            TEST_SUCCESS);
        if (peerId == 0) {
            /* No address: dropped. The whole ClientHello is answered. */
            ExpectIntEQ(test_ctx.c_len, 0);
            ExpectTrue(test_dtls13_nothing_held(ssl_s));
            ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
                (const char*)ch, chSz), 0);
            ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
                TEST_SUCCESS);
        }
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
        ExpectIntEQ(isHrr, 1);
        ExpectIntEQ(test_dtls13_pool_count(pool), 0);
        ExpectTrue(test_dtls13_pool_ok(pool));
        ExpectNull(ssl_s->dtls_rx_msg_list);

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
    return EXPECT_RESULT();
}
#endif

int test_dtls13_frag_ch1_length_mismatch(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_ch1_length_mismatch_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch1_length_mismatch_ex(7), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A reassembled first ClientHello that fails to parse is released and the
 * stateless server goes on: the genuine ClientHello gets its HRR. */
#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_ch1_bad_reassembled_ex(int peerId)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch[TEST_MEMIO_BUF_SZ];
    byte bad[TEST_MEMIO_BUF_SZ];
    int chSz = (int)sizeof(ch);
    int piece = 0;
    int isHrr = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    if (peerId != 0) {
        ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, peerId),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
        TEST_SUCCESS);
    piece = (chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 2) / 3;

    /* Same framing, body past the version and random replaced */
    XMEMCPY(bad, ch, (size_t)chSz);
    XMEMSET(bad + DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE16_LEN + RAN_LEN, 0xff, (size_t)(chSz - DTLS_RECORD_HEADER_SZ -
        DTLS_HANDSHAKE_HEADER_SZ - OPAQUE16_LEN - RAN_LEN));
    ExpectIntEQ(test_dtls13_inject_fragmented(&test_ctx, bad, chSz, piece), 3);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    /* At most a stateless alert goes back. Without an address nothing is
     * reassembled, so nothing goes back. */
    if (peerId == 0) {
        ExpectIntEQ(test_ctx.c_len, 0);
    }
    else {
        ExpectTrue(test_ctx.c_len == 0 || test_ctx.c_buff[0] == alert);
    }
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(ssl_s)), 0);
    ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(ssl_s)));
    ExpectNull(ssl_s->dtls_rx_msg_list);

    /* Fresh record numbers for the genuine message */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)ch,
        chSz), 0);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

int test_dtls13_frag_ch1_bad_reassembled(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_ch1_bad_reassembled_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch1_bad_reassembled_ex(7), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* Peer 2's partial first ClientHello stays in the pool when peer 1's cookie
 * verifies and the server turns stateful; another server completes it. */
int test_dtls13_frag_ch2_verify_keeps_other_peers(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_c1 = NULL, *ctx_c2 = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c1 = NULL, *ssl_c2 = NULL, *ssl_s = NULL, *c2 = NULL;
    struct test_memio_ctx test_ctx1, test_ctx2;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch1[TEST_MEMIO_BUF_SZ], ch2[TEST_MEMIO_BUF_SZ];
    int ch1Sz = (int)sizeof(ch1), ch2Sz = (int)sizeof(ch2);
    int piece1 = 0, piece2 = 0;
    int isHrr = 0;

    XMEMSET(&test_ctx1, 0, sizeof(test_ctx1));
    XMEMSET(&test_ctx2, 0, sizeof(test_ctx2));
    ExpectIntEQ(test_memio_setup(&test_ctx1, &ctx_c1, &ctx_s, &ssl_c1, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_setup(&test_ctx2, &ctx_c2, NULL, &ssl_c2, NULL,
        wolfDTLSv1_3_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c1, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c2, &group, 1), WOLFSSL_SUCCESS);

    /* Peer 1: CH1 and HRR */
    ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx1, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c1), -1);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx1, ssl_c1, ch1, &ch1Sz),
        TEST_SUCCESS);
    /* The cookie fits the first fragment */
    piece1 = ch1Sz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ - 1;

    /* Peer 2: part of its first ClientHello */
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx2, ssl_c2, ch2, &ch2Sz),
        TEST_SUCCESS);
    piece2 = (ch2Sz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 2) /
        3;
    ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx2, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx2, ch2, ch2Sz, piece2, 0), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx2, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
    ExpectNull(ssl_s->dtls_rx_msg_list);

    /* Peer 1's second ClientHello verifies from its first fragment */
    ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx1, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx1, ch1, ch1Sz, piece1, 0), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx1, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 1);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
    ExpectNotNull(test_dtls13_held_for(&ctx_s->dtlsChPool, 2));
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx1, ch1, ch1Sz, piece1, 1), 1);
    ExpectIntEQ(test_memio_do_handshake(ssl_c1, ssl_s, 10, NULL), 0);
    ExpectNull(ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
    ExpectIntEQ(test_ctx2.c_len, 0);

    /* Another server of the context completes peer 2's ClientHello */
    ExpectNotNull(c2 = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls13_server_peer(c2, &test_ctx2, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx2, ch2, ch2Sz, piece2, 1), 1);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx2, ch2, ch2Sz, piece2, 2), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx2, c2), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx2, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectIntEQ(test_memio_do_handshake(ssl_c2, c2, 10, NULL), 0);

    wolfSSL_free(ssl_c1);
    wolfSSL_free(ssl_c2);
    wolfSSL_free(c2);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c1);
    wolfSSL_CTX_free(ctx_c2);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Listener c1 holds partial ClientHellos from A and B and turns stateful with
 * A. B's stays with the context, and a second listener completes it. */
int test_dtls13_frag_ch_ctx_two_listeners(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_cA = NULL, *ctx_cB = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_cA = NULL, *ssl_cB = NULL, *c1 = NULL, *c2 = NULL;
    struct test_memio_ctx tA, tB;
    int group = WOLFSSL_ECC_SECP256R1;
    byte chA[TEST_MEMIO_BUF_SZ], chB[TEST_MEMIO_BUF_SZ];
    int chASz = (int)sizeof(chA), chBSz = (int)sizeof(chB);
    const int hdrSz = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    int pieceA = 0, pieceB = 0;
    int isHrr = 0;
    DtlsMsg* held = NULL;

    XMEMSET(&tA, 0, sizeof(tA));
    XMEMSET(&tB, 0, sizeof(tB));
    ExpectIntEQ(test_memio_setup(&tA, &ctx_cA, &ctx_s, &ssl_cA, &c1,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_setup(&tB, &ctx_cB, NULL, &ssl_cB, NULL,
        wolfDTLSv1_3_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_cA, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_cB, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&tA, ssl_cA, chA, &chASz), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&tB, ssl_cB, chB, &chBSz), TEST_SUCCESS);
    pieceA = (chASz - hdrSz + 2) / 3;
    pieceB = (chBSz - hdrSz + 2) / 3;
    /* The pool allocates as the context's objects do, so a completed
     * ClientHello is handed over without a copy */
    ExpectNotNull(ctx_s);
    ExpectNotNull(c1);
    if (EXPECT_SUCCESS())
        ExpectPtrEq(ctx_s->heap, c1->heap);

    /* A's first fragment and two of B's at c1 */
    ExpectIntEQ(test_dtls13_server_peer(c1, &tA, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&tA, chA, chASz, pieceA, 0), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tA, c1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_server_peer(c1, &tB, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, pieceB, 0), 1);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, pieceB, 1), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c1), TEST_SUCCESS);
    ExpectIntEQ(tA.c_len, 0);
    ExpectIntEQ(tB.c_len, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 2);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectNull(c1->dtls_rx_msg_list);

    /* A completes and gets its HelloRetryRequest */
    ExpectIntEQ(test_dtls13_server_peer(c1, &tA, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&tA, chA, chASz, pieceA, 1), 1);
    ExpectIntEQ(test_dtls13_inject_frag(&tA, chA, chASz, pieceA, 2), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tA, c1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&tA, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);

    /* c1 serves A. B's partial stays with the context. */
    ExpectIntEQ(test_memio_do_handshake(ssl_cA, c1, 10, NULL), 0);
    ExpectIntEQ(c1->options.dtlsStateful, 1);
    ExpectIntEQ(tB.c_len, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
    ExpectNotNull(held = test_dtls13_held_for(&ctx_s->dtlsChPool, 2));
    ExpectIntEQ(held != NULL ? (int)held->bytesReceived : -1, 2 * pieceB);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));

    /* A second listener completes B's ClientHello */
    ExpectNotNull(c2 = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls13_server_peer(c2, &tB, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, pieceB, 2), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c2), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&tB, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(c2->options.dtlsStateful, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectIntEQ(test_memio_do_handshake(ssl_cB, c2, 10, NULL), 0);

    wolfSSL_free(c2);
    wolfSSL_free(c1);
    wolfSSL_free(ssl_cA);
    wolfSSL_free(ssl_cB);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_cA);
    wolfSSL_CTX_free(ctx_cB);
#endif
    return EXPECT_RESULT();
}

/* A partial ClientHello held by the context outlives the server that stored
 * it, and a later server of the context completes it. */
int test_dtls13_frag_ch_ctx_survives_listener_free(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_cB = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_cB = NULL, *c1 = NULL, *c2 = NULL;
    struct test_memio_ctx tB;
    int group = WOLFSSL_ECC_SECP256R1;
    byte chB[TEST_MEMIO_BUF_SZ];
    int chBSz = (int)sizeof(chB);
    int pieceB = 0;
    int isHrr = 0;

    XMEMSET(&tB, 0, sizeof(tB));
    ExpectIntEQ(test_memio_setup(&tB, &ctx_cB, &ctx_s, &ssl_cB, &c1,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_cB, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&tB, ssl_cB, chB, &chBSz), TEST_SUCCESS);
    pieceB = (chBSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 2) /
        3;

    ExpectIntEQ(test_dtls13_server_peer(c1, &tB, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, pieceB, 0), 1);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, pieceB, 1), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c1), TEST_SUCCESS);
    ExpectIntEQ(tB.c_len, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);

    wolfSSL_free(c1);
    c1 = NULL;
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
    ExpectNotNull(test_dtls13_held_for(&ctx_s->dtlsChPool, 2));
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));

    ExpectNotNull(c2 = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls13_server_peer(c2, &tB, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, pieceB, 2), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c2), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&tB, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(c2->options.dtlsStateful, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectIntEQ(test_memio_do_handshake(ssl_cB, c2, 10, NULL), 0);

    wolfSSL_free(c2);
    wolfSSL_free(ssl_cB);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_cB);
#endif
    return EXPECT_RESULT();
}

/* The application drops its context reference while a server holds it: the
 * server still stores in the pool, freed with the context when it goes. */
int test_dtls13_frag_ch_ctx_free_pending(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch[TEST_MEMIO_BUF_SZ];
    int chSz = (int)sizeof(ch);
    int piece = 0;
    int peer;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
        TEST_SUCCESS);
    piece = (chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 1) / 2;

    for (peer = 1; peer <= 3 && EXPECT_SUCCESS(); peer++) {
        if (peer == 3) {
            /* Only the server's reference is left */
            wolfSSL_CTX_free(ctx_s);
            ctx_s = NULL;
        }
        ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, peer),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, piece, 0), 1);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(test_ctx.c_len, 0);
        ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(ssl_s)), peer);
        ExpectTrue(test_dtls13_pool_ok(test_dtls13_ch_pool(ssl_s)));
    }

    /* The last reference: the context and its entries go */
    wolfSSL_free(ssl_s);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* The budget is shared by every server of the context: a store through one
 * evicts an entry another stored, and either completes any entry. */
int test_dtls13_frag_ch1_ctx_shared_budget(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *c1 = NULL, *c2 = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch[TEST_MEMIO_BUF_SZ];
    int chSz = (int)sizeof(ch);
    int fragSz;
    int newest = 0;
    int isHrr = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &c1,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectNotNull(c2 = wolfSSL_new(ctx_s));
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
        TEST_SUCCESS);
    /* two fragments */
    fragSz = (chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 1) / 2;

    /* Peer 1 through c1, the others through c2 until the budget is full */
    ExpectIntEQ(test_dtls13_server_peer(c1, &test_ctx, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, fragSz, 0), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, c1), TEST_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntGT(newest = test_dtls13_fill_pool(&test_ctx, c2, ch, chSz, fragSz,
        2), 2);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), newest - 1);
    /* Stored through c1, evicted by c2's store */
    ExpectNull(test_dtls13_held_for(&ctx_s->dtlsChPool, 1));
    ExpectNotNull(test_dtls13_held_for(&ctx_s->dtlsChPool, newest));
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectNull(c1->dtls_rx_msg_list);
    ExpectNull(c2->dtls_rx_msg_list);

    /* c1 completes what c2 started */
    ExpectIntEQ(test_dtls13_server_peer(c1, &test_ctx, newest),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, fragSz, 1), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, c1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectNull(test_dtls13_held_for(&ctx_s->dtlsChPool, newest));
    ExpectIntLE(test_dtls13_pool_count(&ctx_s->dtlsChPool), newest - 2);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));

    wolfSSL_free(c1);
    wolfSSL_free(c2);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* A server without the peer's address holds nothing before the cookie
 * verifies: it drops fragments silently and answers whole ClientHellos. */
int test_dtls13_frag_ch_no_addr_dropped(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *c2 = NULL, *c3 = NULL;
    struct test_memio_ctx test_ctx, t2;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch1[TEST_MEMIO_BUF_SZ], ch2[TEST_MEMIO_BUF_SZ];
    int ch1Sz = (int)sizeof(ch1), ch2Sz = (int)sizeof(ch2);
    int bodySz = 0;
    int cookieEnd = 0;
    int piece = 0;
    int i;
    int isHrr = 0;
    DtlsChPool* pool = NULL;
    DtlsMsg* head = NULL;
    size_t bytes = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&t2, 0, sizeof(t2));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectNotNull(pool = test_dtls13_ch_pool(ssl_s));
    /* Memio reports no address */
    ExpectIntEQ(ssl_s->buffers.dtlsCtx.peer.sz, 0);

    /* The first ClientHello in three pieces, then the canned one in four:
     * every fragment is dropped */
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch1, &ch1Sz),
        TEST_SUCCESS);
    piece = (ch1Sz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 2) / 3;
    ExpectIntEQ(test_dtls13_inject_fragmented(&test_ctx, ch1, ch1Sz, piece),
        3);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_ctx.s_len, 0);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectTrue(test_dtls13_nothing_held(ssl_s));
    ExpectIntEQ(test_dtls13_inject_four_frag_ch(&test_ctx, ssl_s),
        TEST_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_ctx.s_len, 0);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectTrue(test_dtls13_nothing_held(ssl_s));

    /* The whole first ClientHello gets a HelloRetryRequest */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)ch1,
        ch1Sz), 0);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectTrue(test_dtls13_nothing_held(ssl_s));

    /* The second ClientHello split just past its cookie */
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch2, &ch2Sz),
        TEST_SUCCESS);
    bodySz = ch2Sz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ;
    ExpectIntGT(cookieEnd = test_dtls13_ch_cookie_end(ch2, ch2Sz), 0);
    ExpectIntGT(bodySz - cookieEnd, 0);

    /* The tail first: dropped */
    ExpectIntEQ(test_dtls13_deliver_range(&test_ctx, ssl_s, ch2, ch2Sz,
        (word32)cookieEnd, (word32)(bodySz - cookieEnd), 1), TEST_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectTrue(test_dtls13_nothing_held(ssl_s));

    /* The first fragment verifies at once. The server holds it as a message
     * of the connection, not in the pool. */
    ExpectIntEQ(test_dtls13_deliver_range(&test_ctx, ssl_s, ch2, ch2Sz, 0,
        (word32)cookieEnd, 0), TEST_SUCCESS);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
    ExpectNotNull(ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(test_dtls13_pool_count(pool), 0);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 0);
    test_memio_clear_buffer(&test_ctx, 1);

    /* The tail again, in a new record, completes it */
    ExpectIntEQ(test_dtls13_deliver_range(&test_ctx, ssl_s, ch2, ch2Sz,
        (word32)cookieEnd, (word32)(bodySz - cookieEnd), 2), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectTrue(test_dtls13_nothing_held(ssl_s));
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Another server of the context holds a fragment for peer 7. One without
     * an address adds nothing next to it. */
    ExpectNotNull(c2 = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls13_server_peer(c2, &t2, 7), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&t2, ch1, ch1Sz, piece, 0), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&t2, c2), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_count(pool), 1);
    ExpectNotNull(head = test_dtls13_pool_head(pool));
    bytes = test_dtls13_pool_bytes(pool);

    ExpectNotNull(c3 = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(c3, &t2);
    wolfSSL_SetIOWriteCtx(c3, &t2);
    for (i = 0; i < 3 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_dtls13_inject_frag(&t2, ch1, ch1Sz, piece, i), 1);
        ExpectIntEQ(test_dtls13_server_read_all(&t2, c3), TEST_SUCCESS);
        ExpectIntEQ(t2.c_len, 0);
        ExpectIntEQ(c3->options.dtlsStateful, 0);
        ExpectNull(c3->dtls_rx_msg_list);
        ExpectIntEQ(test_dtls13_pool_count(pool), 1);
        ExpectPtrEq(test_dtls13_pool_head(pool), head);
        ExpectIntEQ(test_dtls13_pool_bytes(pool), bytes);
        ExpectTrue(test_dtls13_pool_ok(pool));
    }

    wolfSSL_free(c3);
    wolfSSL_free(c2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* The budget bounds all that a context's servers hold. c1 stores odd peers,
 * c2 even, c3 has no address: eviction crosses servers, never the growing
 * entry, a replaced entry counts once, and c3 adds nothing. */
int test_dtls13_frag_ch1_ctx_budget_two_objects(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *c1 = NULL, *c2 = NULL, *c3 = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch[TEST_MEMIO_BUF_SZ];
    byte frag[TEST_MEMIO_BUF_SZ];
    int chSz = (int)sizeof(ch);
    int fragSz = 0;
    int bodySz = 0;
    /* Small first fragments: many entries, each smaller than the growth */
    const int first = 16;
    int grow = 0;
    size_t entry = TEST_DTLS_MSG_RETAINS(sizeof(int), 1, (size_t)first);
    size_t bytes = 0;
    int capacity = 0;
    int evicted = 0;
    int count = 0;
    int peer;
    word32 msgLen = 0;
    DtlsChPool* pool = NULL;
    DtlsMsg* head = NULL;
    DtlsMsg* m = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &c1,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectNotNull(c2 = wolfSSL_new(ctx_s));
    ExpectNotNull(c3 = wolfSSL_new(ctx_s));
    wolfSSL_SetIOReadCtx(c3, &test_ctx);
    wolfSSL_SetIOWriteCtx(c3, &test_ctx);
    ExpectNotNull(pool = test_dtls13_ch_pool(c1));
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
        TEST_SUCCESS);
    bodySz = chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ;
    /* All but the last byte: the entry grows but does not complete */
    grow = bodySz - first - 1;
    capacity = (int)(TEST_DTLS_RX_UNVERIFIED_LIMIT / entry);
    ExpectIntGT(capacity, 4);
    /* What is left of the budget once full is less than one entry, so the
     * growth must evict */
    ExpectIntGT(grow, (int)entry);

    /* Fill the budget: odd peers through c1, even ones through c2 */
    for (peer = 1; peer <= capacity && EXPECT_SUCCESS(); peer++) {
        WOLFSSL* s = (peer % 2 == 1) ? c1 : c2;

        ExpectIntEQ(test_dtls13_server_peer(s, &test_ctx, peer),
            WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_deliver_range(&test_ctx, s, ch, chSz, 0,
            (word32)first, 0), TEST_SUCCESS);
        ExpectIntEQ(test_ctx.c_len, 0);
        ExpectIntEQ(test_dtls13_pool_count(pool), peer);
        ExpectTrue(test_dtls13_pool_bytes(pool) == (size_t)peer * entry);
        ExpectTrue(test_dtls13_pool_ok(pool));
    }

    /* c2's store evicts the oldest entry, which c1 stored */
    ExpectIntEQ(test_dtls13_server_peer(c2, &test_ctx, capacity + 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_deliver_range(&test_ctx, c2, ch, chSz, 0,
        (word32)first, 0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_count(pool), capacity);
    ExpectTrue(test_dtls13_pool_bytes(pool) == (size_t)capacity * entry);
    ExpectNull(test_dtls13_held_for(pool, 1));
    ExpectNotNull(test_dtls13_held_for(pool, capacity + 1));
    ExpectTrue(test_dtls13_pool_ok(pool));

    /* c1 grows the oldest entry, peer 2's from c2, without completing it. It
     * evicts the oldest other entries, never itself, and goes to the tail.
     * It evicts for the bytes its fragment adds and no more. */
    evicted = (int)(((size_t)capacity * entry + (size_t)grow -
        TEST_DTLS_RX_UNVERIFIED_LIMIT + entry - 1) / entry);
    ExpectIntGE(evicted, 1);
    ExpectIntLE(evicted, capacity - 2);
    ExpectPtrEq(test_dtls13_pool_head(pool),
        test_dtls13_held_for(pool, 2));
    ExpectIntEQ(test_dtls13_server_peer(c1, &test_ctx, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_deliver_range(&test_ctx, c1, ch, chSz,
        (word32)first, (word32)grow, 0), TEST_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);
    count = capacity - evicted;
    ExpectIntEQ(test_dtls13_pool_count(pool), count);
    ExpectNotNull(m = test_dtls13_held_for(pool, 2));
    ExpectIntEQ(m != NULL ? (int)m->bytesReceived : -1, first + grow);
    ExpectIntEQ(m != NULL ? (int)m->fragBucketListCount : -1, 1);
    ExpectNull(test_dtls13_pool_next(pool, m));
    /* The oldest entries behind peer 2's own went, in order */
    for (peer = 3, head = NULL; peer <= capacity + 1 && EXPECT_SUCCESS();
            peer++) {
        if (evicted > 0) {
            ExpectNull(test_dtls13_held_for(pool, peer));
            evicted--;
        }
        else {
            ExpectNotNull(test_dtls13_held_for(pool, peer));
            if (head == NULL)
                head = test_dtls13_held_for(pool, peer);
        }
    }
    ExpectPtrEq(test_dtls13_pool_head(pool), head);
    ExpectTrue(pool != NULL &&
        test_dtls13_pool_bytes(pool) == (size_t)count * entry +
        (size_t)grow);
    ExpectTrue(test_dtls13_pool_ok(pool));

    /* A fragment contradicting peer capacity + 1's entry, through c1,
     * replaces it. The old entry goes first, so the new one, no larger,
     * evicts nothing. */
    bytes = test_dtls13_pool_bytes(pool);
    ExpectIntGT(fragSz = test_dtls_frag_range(ch, chSz, 0, (word32)first, 0,
        frag, (int)sizeof(frag)), 0);
    if (EXPECT_SUCCESS()) {
        ato24(frag + DTLS_RECORD_HEADER_SZ + 1, &msgLen);
        c32to24(msgLen + 1, frag + DTLS_RECORD_HEADER_SZ + 1);
    }
    ExpectIntEQ(test_dtls13_server_peer(c1, &test_ctx, capacity + 1),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)frag,
        fragSz), 0);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, c1), TEST_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_dtls13_pool_count(pool), count);
    ExpectTrue(test_dtls13_pool_bytes(pool) == bytes);
    ExpectNotNull(m = test_dtls13_held_for(pool, capacity + 1));
    ExpectIntEQ(m != NULL ? (int)m->sz : -1, (int)msgLen + 1);
    ExpectNull(test_dtls13_pool_next(pool, m));
    ExpectTrue(test_dtls13_pool_ok(pool));

    /* c3 has no address: even all of a ClientHello adds nothing */
    head = test_dtls13_pool_head(pool);
    ExpectIntEQ(test_dtls13_deliver_range(&test_ctx, c3, ch, chSz, 0,
        (word32)first, 0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_deliver_range(&test_ctx, c3, ch, chSz,
        (word32)first, (word32)(bodySz - first), 1), TEST_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(c3->options.dtlsStateful, 0);
    ExpectIntEQ(test_dtls13_pool_count(pool), count);
    ExpectPtrEq(test_dtls13_pool_head(pool), head);
    ExpectTrue(test_dtls13_pool_bytes(pool) == bytes);
    ExpectTrue(test_dtls13_pool_ok(pool));

    /* Nothing unverified is held anywhere else */
    ExpectNull(c1->dtls_rx_msg_list);
    ExpectNull(c2->dtls_rx_msg_list);
    ExpectNull(c3->dtls_rx_msg_list);

    wolfSSL_free(c1);
    wolfSSL_free(c2);
    wolfSSL_free(c3);
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_DTLS13_CH_FRAG) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_RSA) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA512) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ED25519) && \
    !defined(WOLF_CRYPTO_CB_ONLY_CURVE25519) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLKEM)
#define TEST_DTLS13_CH_CB_DEVID 0x4443
/* A device that does nothing: wolfCrypt falls back to software */
static int test_dtls13_ch_unavailable_cb(int devId, wc_CryptoInfo* info,
        void* ctx)
{
    (void)devId;
    (void)info;
    (void)ctx;
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/* With a crypto device a whole ClientHello is stored before processing, but
 * never through the pool: a full pool neither drops it nor loses an entry. */
int test_dtls13_ch_whole_async_not_pooled(void)
{
    EXPECT_DECLS;
/* The callback leaves every operation to software, which a callback-only
 * build does not have. */
#if defined(TEST_DTLS13_CH_FRAG) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_RSA) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA512) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ED25519) && \
    !defined(WOLF_CRYPTO_CB_ONLY_CURVE25519) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLKEM)
    int addr;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_DTLS13_CH_CB_DEVID,
        test_dtls13_ch_unavailable_cb, NULL), 0);
    for (addr = 0; addr < 2 && EXPECT_SUCCESS(); addr++) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL, *filler = NULL;
        struct test_memio_ctx test_ctx, tf;
        int group = WOLFSSL_ECC_SECP256R1;
        byte ch[TEST_MEMIO_BUF_SZ];
        int chSz = (int)sizeof(ch);
        int fragSz = 0;
        int capacity = 0;
        int isHrr = 0;
        DtlsChPool* pool = NULL;
        DtlsMsg* head = NULL;
        size_t bytes = 0;

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        XMEMSET(&tf, 0, sizeof(tf));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
            0);
        ExpectIntEQ(wolfSSL_SetDevId(ssl_s, TEST_DTLS13_CH_CB_DEVID),
            WOLFSSL_SUCCESS);
        if (addr) {
            ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, 1000),
                WOLFSSL_SUCCESS);
        }
        ExpectNotNull(pool = test_dtls13_ch_pool(ssl_s));
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
            TEST_SUCCESS);

        /* Another server fills the pool */
        ExpectNotNull(filler = wolfSSL_new(ctx_s));
        fragSz = (chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ +
            1) / 2;
        ExpectIntGT(test_dtls13_fill_pool(&tf, filler, ch, chSz, fragSz, 1),
            2);
        ExpectIntGT(capacity = test_dtls13_pool_count(pool), 1);
        head = test_dtls13_pool_head(pool);
        bytes = test_dtls13_pool_bytes(pool);

        /* The whole first ClientHello is answered */
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)ch,
            chSz), 0);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
        ExpectIntEQ(isHrr, 1);
        ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
        ExpectNull(ssl_s->dtls_rx_msg_list);
        ExpectIntEQ(test_dtls13_pool_count(pool), capacity);
        ExpectPtrEq(test_dtls13_pool_head(pool), head);
        ExpectTrue(test_dtls13_pool_bytes(pool) == bytes);

        /* and so is the second */
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(test_dtls13_pool_count(pool), capacity);
        ExpectPtrEq(test_dtls13_pool_head(pool), head);
        ExpectTrue(test_dtls13_pool_bytes(pool) == bytes);
        ExpectTrue(test_dtls13_pool_ok(pool));

        wolfSSL_free(filler);
        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
    wc_CryptoCb_UnRegisterDevice(TEST_DTLS13_CH_CB_DEVID);
#endif
    return EXPECT_RESULT();
}

/* No peer address, asynchronous device: a whole ClientHello left pending
 * after its cookie verifies resumes as a message of the connection. */
int test_dtls13_ch_async_no_addr(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_CH_FRAG) && defined(WOLFSSL_ASYNC_CRYPT) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && !defined(WC_ECC_NONBLOCK) && \
    !defined(WOLFSSL_SP_NONBLOCK)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    int devId = INVALID_DEVID;

    ExpectIntGE(wolfAsync_DevOpen(&devId), 0);
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_s, devId), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl_s->buffers.dtlsCtx.peer.sz, 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(ssl_s)), 0);
    ExpectNull(ssl_s->dtls_rx_msg_list);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    wolfAsync_DevClose(&devId);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_COOKIE
/* Whether a and b make the HelloRetryRequest cookie with the same secret */
static int test_dtls13_cs_same(const WOLFSSL* a, const WOLFSSL* b)
{
    CookieSecrets ca;
    CookieSecrets cb;
    int same = 0;

    if (a == NULL || b == NULL)
        return 0;
    if (wolfssl_local_CookieSecretGet(a, CTX_COOKIE_HRR, &ca) != 0)
        return 0;
    if (wolfssl_local_CookieSecretGet(b, CTX_COOKIE_HRR, &cb) == 0) {
        same = ca.priSz == cb.priSz && XMEMCMP(ca.pri, cb.pri, ca.priSz) == 0;
        wolfssl_local_CookieSecretsClear(&cb);
    }
    wolfssl_local_CookieSecretsClear(&ca);
    return same;
}

/* A client gets a HRR from listener c1 of ctx_s and sends its second
 * ClientHello to new listener c2. mode 0: the context's generated secret. 1: a
 * secret set on it once c1 exists. 2: c2 has a secret of its own and sends
 * illegal_parameter. */
static int test_dtls13_cs_handoff(WOLFSSL_CTX* ctx_c, WOLFSSL_CTX* ctx_s,
        int mode)
{
    EXPECT_DECLS;
    WOLFSSL *ssl_c = NULL, *c1 = NULL, *c2 = NULL;
    struct test_memio_ctx t;
    WOLFSSL_ALERT_HISTORY h;
    int group = WOLFSSL_ECC_SECP256R1;
    int isHrr = 0;
    int ok = mode != 2;
    byte own[32];

    XMEMSET(&t, 0, sizeof(t));
    XMEMSET(&h, 0, sizeof(h));
    XMEMSET(own, 0x77, sizeof(own));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    wolfSSL_SetIOReadCtx(ssl_c, &t);
    wolfSSL_SetIOWriteCtx(ssl_c, &t);
    ExpectNotNull(c1 = wolfSSL_new(ctx_s));
    if (mode == 1) {
        ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, NULL, 0),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_dtls13_server_peer(c1, &t, 2), WOLFSSL_SUCCESS);

    /* The first ClientHello gets a HelloRetryRequest from c1 */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(c1), -1);
    ExpectIntEQ(wolfSSL_get_error(c1, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);

    /* The second goes to a new listener */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(c2 = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls13_server_peer(c2, &t, 2), WOLFSSL_SUCCESS);
    if (mode == 2) {
        ExpectIntEQ(wolfSSL_send_hrr_cookie(c2, own, sizeof(own)),
            WOLFSSL_SUCCESS);
    }
    if (ok) {
        ExpectTrue(test_dtls13_cs_same(c1, c2));
        ExpectIntEQ(test_memio_do_handshake(ssl_c, c2, 10, NULL), 0);
        ExpectIntEQ(c1->options.dtlsStateful, 0);
    }
    else {
        ExpectFalse(test_dtls13_cs_same(c1, c2));
        ExpectIntNE(test_memio_do_handshake(ssl_c, c2, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
        ExpectIntEQ(h.last_rx.code, illegal_parameter);
        ExpectIntEQ(h.last_rx.level, alert_fatal);
    }

    wolfSSL_free(c1);
    wolfSSL_free(c2);
    wolfSSL_free(ssl_c);
    return EXPECT_RESULT();
}
#endif

#ifdef TEST_DTLS13_CH_FRAG
#define TEST_CS_DEFAULT      0 /* the secret the context generates */
#define TEST_CS_OBJ          1 /* the same secret set on each listener */
#define TEST_CS_CTX          2 /* a secret set on the context */
#define TEST_CS_CTX_RANDOM   3 /* a random secret made by the context */
#define TEST_CS_CTX_OVERRIDE 4 /* as CTX, but c2 has a secret of its own */
#define TEST_CS_OBJ_ONE      5 /* only c1 has a secret of its own */

/* B's second ClientHello split after its cookie: the later fragments reach
 * c1 while it serves A, the first fragment a new listener c2. secretMode says
 * how they get their secret; in mode 1 c2 is created with holding before the
 * cookie off. */
static int test_dtls13_frag_ch2_ctx_second(int secretMode, int mode)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_cA = NULL, *ctx_cB = NULL, *ctx_cD = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_cA = NULL, *ssl_cB = NULL, *ssl_cD = NULL;
    WOLFSSL *c1 = NULL, *c2 = NULL;
    struct test_memio_ctx tA, tB, tD;
    int group = WOLFSSL_ECC_SECP256R1;
    byte secret[32];
    byte other[32];
    byte hrrKey[CTX_COOKIE_KEY_SZ];
    byte dtlsKey[CTX_COOKIE_KEY_SZ];
    int ctxSecret = secretMode == TEST_CS_CTX ||
        secretMode == TEST_CS_CTX_OVERRIDE;
    int sharedSecret = secretMode == TEST_CS_DEFAULT ||
        secretMode == TEST_CS_OBJ || secretMode == TEST_CS_CTX ||
        secretMode == TEST_CS_CTX_RANDOM;
    byte chB[TEST_MEMIO_BUF_SZ], chD[TEST_MEMIO_BUF_SZ];
    int chBSz = (int)sizeof(chB), chDSz = (int)sizeof(chD);
    byte frag[TEST_MEMIO_BUF_SZ];
    int fragSz = 0;
    int off[3] = { 0, 0, 0 };
    int len[3] = { 0, 0, 0 };
    int bodySz = 0;
    int pieceD = 0;
    int i;
    int isHrr = 1;

    XMEMSET(&tA, 0, sizeof(tA));
    XMEMSET(&tB, 0, sizeof(tB));
    XMEMSET(&tD, 0, sizeof(tD));
    for (i = 0; i < (int)sizeof(secret); i++)
        secret[i] = (byte)(i + 1);
    XMEMSET(other, 0x77, sizeof(other));
    ExpectIntEQ(test_dtls_ctx_cookie_key(secret, sizeof(secret),
        CTX_COOKIE_HRR, hrrKey), 0);
    ExpectIntEQ(test_dtls_ctx_cookie_key(secret, sizeof(secret),
        CTX_COOKIE_DTLS12, dtlsKey), 0);
    ExpectIntEQ(test_memio_setup(&tA, &ctx_cA, &ctx_s, &ssl_cA, &c1,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_setup(&tB, &ctx_cB, NULL, &ssl_cB, NULL,
        wolfDTLSv1_3_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_cA, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_cB, &group, 1), WOLFSSL_SUCCESS);
    if (secretMode == TEST_CS_OBJ) {
        ExpectIntEQ(wolfSSL_send_hrr_cookie(c1, secret, sizeof(secret)),
            WOLFSSL_SUCCESS);
    }
    else if (secretMode == TEST_CS_OBJ_ONE) {
        ExpectIntEQ(wolfSSL_send_hrr_cookie(c1, other, sizeof(other)),
            WOLFSSL_SUCCESS);
    }
    else if (ctxSecret) {
        /* c1 already exists: it uses the secret from now on */
        ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, secret,
            sizeof(secret)), WOLFSSL_SUCCESS);
        ExpectTrue(test_dtls_cs_resolves(c1, CTX_COOKIE_HRR, hrrKey,
            sizeof(hrrKey), NULL, 0));
    }
    else if (secretMode == TEST_CS_CTX_RANDOM) {
        ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, NULL, 0),
            WOLFSSL_SUCCESS);
    }

    /* B's first ClientHello at c1 gets a HelloRetryRequest */
    ExpectIntEQ(test_dtls13_server_peer(c1, &tB, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_cB), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_cB, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(c1), -1);
    ExpectIntEQ(wolfSSL_get_error(c1, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&tB, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    if (ctxSecret) {
        ExpectTrue(test_dtls_cs_resolves(c1, CTX_COOKIE_HRR, hrrKey,
            sizeof(hrrKey), NULL, 0));
    }
    ExpectIntEQ(test_dtls13_take_ch(&tB, ssl_cB, chB, &chBSz), TEST_SUCCESS);

    /* Three fragments: the first ends just past the cookie extension */
    bodySz = chBSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ;
    ExpectIntGT(len[0] = test_dtls13_ch_cookie_end(chB, chBSz), 0);
    ExpectIntGE(bodySz - len[0], 2);
    off[1] = len[0];
    len[1] = (bodySz - len[0]) / 2;
    off[2] = off[1] + len[1];
    len[2] = bodySz - off[2];

    if (mode == 1)
        ExpectNotNull(c2 = test_dtls13_server_no_pool(ctx_s));

    /* The later fragments are held by the context */
    for (i = 1; i < 3 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_dtls13_inject_range(&tB, chB, chBSz, (word32)off[i],
            (word32)len[i], (word32)i), TEST_SUCCESS);
    }
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c1), TEST_SUCCESS);
    ExpectIntEQ(tB.c_len, 0);
    ExpectIntEQ(c1->options.dtlsStateful, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));

    /* c1 serves A */
    ExpectIntEQ(test_dtls13_server_peer(c1, &tA, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_cA, c1, 10, NULL), 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);

    if (mode != 1)
        ExpectNotNull(c2 = wolfSSL_new(ctx_s));
    if (secretMode == TEST_CS_OBJ) {
        ExpectIntEQ(wolfSSL_send_hrr_cookie(c2, secret, sizeof(secret)),
            WOLFSSL_SUCCESS);
    }
    else if (ctxSecret) {
        /* A new listener uses the context's secret at once */
        ExpectTrue(test_dtls_cs_resolves(c2, CTX_COOKIE_HRR, hrrKey,
            sizeof(hrrKey), NULL, 0));
        ExpectTrue(test_dtls_cs_resolves(c2, CTX_COOKIE_DTLS12, dtlsKey,
            sizeof(dtlsKey), NULL, 0));
    }
    else if (secretMode == TEST_CS_CTX_RANDOM ||
            secretMode == TEST_CS_DEFAULT) {
        ExpectTrue(test_dtls13_cs_same(c1, c2));
    }
    if (secretMode == TEST_CS_CTX_OVERRIDE) {
        ExpectIntEQ(wolfSSL_send_hrr_cookie(c2, other, sizeof(other)),
            WOLFSSL_SUCCESS);
    }
    if (mode == 1) {
        /* An object with reassembly off adds nothing to the pool */
        ExpectIntEQ(test_dtls13_server_peer(c2, &tB, 9), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_inject_range(&tB, chB, chBSz, (word32)off[1],
            (word32)len[1], 1), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_server_read_all(&tB, c2), TEST_SUCCESS);
        ExpectIntEQ(tB.c_len, 0);
        ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
        ExpectNull(test_dtls13_held_for(&ctx_s->dtlsChPool, 9));
    }

    /* B's first fragment reaches c2 */
    ExpectIntEQ(test_dtls13_server_peer(c2, &tB, 2), WOLFSSL_SUCCESS);
    ExpectIntGT(fragSz = test_dtls_frag_range(chB, chBSz, (word32)off[0],
        (word32)len[0], 0, frag, (int)sizeof(frag)), 0);
    ExpectIntEQ(test_memio_inject_message(&tB, 0, (const char*)frag, fragSz),
        0);
    if (sharedSecret) {
        /* The cookie verifies. Pooled, the fragment completes the held rest
         * at once. */
        ExpectIntEQ(test_dtls13_server_read_all(&tB, c2), TEST_SUCCESS);
        ExpectIntEQ(c2->options.dtlsStateful, 1);
        if (mode == 1) {
            /* With reassembly off c2 checked the datagram and keeps only
             * that fragment: the held rest stays in the pool, not read, and
             * the client resends it */
            ExpectIntEQ(test_dtls13_reply_is_server_hello(&tB, &isHrr), 0);
            ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
            ExpectNotNull(c2->dtls_rx_msg_list);
            for (i = 1; i < 3 && EXPECT_SUCCESS(); i++) {
                ExpectIntEQ(test_dtls13_inject_range(&tB, chB, chBSz,
                    (word32)off[i], (word32)len[i], (word32)(i + 2)),
                    TEST_SUCCESS);
            }
            ExpectIntEQ(test_dtls13_server_read_all(&tB, c2), TEST_SUCCESS);
        }
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&tB, &isHrr), 1);
        ExpectIntEQ(isHrr, 0);
        ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool),
            mode == 1 ? 1 : 0);
        ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
        ExpectNull(c2->dtls_rx_msg_list);
        ExpectIntEQ(test_memio_do_handshake(ssl_cB, c2, 10, NULL), 0);
    }
    else {
        /* c2 cannot verify c1's cookie: a fatal alert, and c2 stays a
         * stateless server */
        ExpectIntEQ(test_dtls13_server_read_all(&tB, c2), TEST_SUCCESS);
        ExpectIntGT(tB.c_len, DTLS_RECORD_HEADER_SZ + 1);
        ExpectIntEQ(tB.c_buff[0], alert);
        ExpectIntEQ(tB.c_buff[DTLS_RECORD_HEADER_SZ], alert_fatal);
        ExpectIntEQ(tB.c_buff[DTLS_RECORD_HEADER_SZ + 1], illegal_parameter);
        ExpectIntEQ(c2->options.dtlsStateful, 0);
        ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);
        ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
        ExpectNull(c2->dtls_rx_msg_list);
        test_memio_clear_buffer(&tB, 1);

        /* It still serves: client D's fragmented first ClientHello */
        ExpectIntEQ(test_memio_setup(&tD, &ctx_cD, NULL, &ssl_cD, NULL,
            wolfDTLSv1_3_client_method, NULL), 0);
        ExpectIntEQ(wolfSSL_set_groups(ssl_cD, &group, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_take_ch(&tD, ssl_cD, chD, &chDSz),
            TEST_SUCCESS);
        pieceD = (chDSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ +
            2) / 3;
        ExpectIntEQ(test_dtls13_server_peer(c2, &tD, 4), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_dtls13_inject_fragmented(&tD, chD, chDSz, pieceD),
            3);
        ExpectIntEQ(test_dtls13_server_read_all(&tD, c2), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&tD, &isHrr), 1);
        ExpectIntEQ(isHrr, 1);
        ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_cD, c2, 10, NULL), 0);
    }

    wolfSSL_free(c1);
    wolfSSL_free(c2);
    wolfSSL_free(ssl_cA);
    wolfSSL_free(ssl_cB);
    wolfSSL_free(ssl_cD);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_cA);
    wolfSSL_CTX_free(ctx_cB);
    wolfSSL_CTX_free(ctx_cD);
    return EXPECT_RESULT();
}
#endif

/* The rest of a second ClientHello held by the context completes it at the
 * server its first fragment reaches: the servers share the context's secret
 * unless given their own. One with reassembly off reads nothing held. */
int test_dtls13_frag_ch2_ctx_handoff(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_ch2_ctx_second(TEST_CS_DEFAULT, 0),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_ctx_second(TEST_CS_OBJ, 0),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_ctx_second(TEST_CS_OBJ, 1),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_ctx_second(TEST_CS_CTX, 0),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_ctx_second(TEST_CS_CTX, 1),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_ctx_second(TEST_CS_CTX_RANDOM, 0),
        TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A second ClientHello completed by a server with a different cookie secret
 * gets an illegal_parameter alert; the pool stays clean, the server goes on. */
int test_dtls13_frag_ch2_ctx_cookie_mismatch(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_ch2_ctx_second(TEST_CS_OBJ_ONE, 0),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_ctx_second(TEST_CS_CTX_OVERRIDE, 0),
        TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* A server moved to another context stores in the new context's pool. The
 * old context's entries stay with it and go when it is freed. */
int test_dtls13_frag_ch_ctx_set_ssl_ctx(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_CH_FRAG) && (defined(OPENSSL_ALL) || \
    defined(OPENSSL_EXTRA))
    WOLFSSL_CTX *ctx_cB = NULL, *ctx_s = NULL, *ctx_s2 = NULL;
    WOLFSSL *ssl_cB = NULL, *c1 = NULL;
    struct test_memio_ctx tB;
    int group = WOLFSSL_ECC_SECP256R1;
    byte chB[TEST_MEMIO_BUF_SZ];
    int chBSz = (int)sizeof(chB);
    int pieceB = 0;
    byte key[CTX_COOKIE_KEY_SZ];

    XMEMSET(&tB, 0, sizeof(tB));
    XMEMSET(key, 0, sizeof(key));
    ExpectIntEQ(test_memio_setup(&tB, &ctx_cB, &ctx_s, &ssl_cB, &c1,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_setup(&tB, NULL, &ctx_s2, NULL, NULL,
        NULL, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_cB, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&tB, ssl_cB, chB, &chBSz), TEST_SUCCESS);
    pieceB = (chBSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 2) /
        3;

    ExpectIntEQ(test_dtls13_server_peer(c1, &tB, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, pieceB, 0), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);

    /* The object uses its context's secret: the new context's, generated by
     * the move, after it */
    ExpectNotNull(c1);
    ExpectNull(c1->buffers.tls13CookieSecret.buffer);
    ExpectIntEQ(ctx_s->cookieSecret.keySz[0], CTX_COOKIE_KEY_SZ);
    ExpectIntEQ(ctx_s2->cookieSecret.keySz[0], 0);
    if (EXPECT_SUCCESS())
        XMEMCPY(key, ctx_s->cookieSecret.hrrKey[0], sizeof(key));
    ExpectTrue(test_dtls_cs_resolves(c1, CTX_COOKIE_HRR, key, sizeof(key),
        NULL, 0));
    ExpectPtrEq(wolfSSL_set_SSL_CTX(c1, ctx_s2), ctx_s2);
    ExpectIntEQ(ctx_s2->cookieSecret.keySz[0], CTX_COOKIE_KEY_SZ);
    ExpectFalse(test_dtls_cs_resolves(c1, CTX_COOKIE_HRR, key, sizeof(key),
        NULL, 0));
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, pieceB, 1), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c1), TEST_SUCCESS);
    ExpectIntEQ(tB.c_len, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s2->dtlsChPool), 1);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectTrue(test_dtls13_pool_ok(&ctx_s2->dtlsChPool));

    /* The old context has no other user: its pool goes with it */
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;
    ExpectIntEQ(test_dtls13_server_peer(c1, &tB, 3), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, pieceB, 0), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c1), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s2->dtlsChPool), 2);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s2->dtlsChPool));

    wolfSSL_free(c1);
    wolfSSL_free(ssl_cB);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_s2);
    wolfSSL_CTX_free(ctx_cB);
#endif
    return EXPECT_RESULT();
}

/* An abandoned partial ClientHello outlives its server. B starts over from the
 * same address with one of the same size: the new first fragment replaces
 * the old one. */
int test_dtls13_frag_ch1_ctx_stale_partial(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_cA = NULL, *ctx_cB = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_cA = NULL, *ssl_cB = NULL, *c1 = NULL, *c2 = NULL;
    struct test_memio_ctx tA, tB;
    int group = WOLFSSL_ECC_SECP256R1;
    byte chOld[TEST_MEMIO_BUF_SZ], chNew[TEST_MEMIO_BUF_SZ];
    int chOldSz = (int)sizeof(chOld), chNewSz = (int)sizeof(chNew);
    int piece = 0;
    int isHrr = 0;
    int i;

    XMEMSET(&tA, 0, sizeof(tA));
    XMEMSET(&tB, 0, sizeof(tB));
    ExpectIntEQ(test_memio_setup(&tA, &ctx_cA, &ctx_s, &ssl_cA, &c1,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_setup(&tB, &ctx_cB, NULL, &ssl_cB, NULL,
        wolfDTLSv1_3_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_cB, &group, 1), WOLFSSL_SUCCESS);
#ifdef HAVE_ECH
    /* GREASE ECH has a random length */
    wolfSSL_SetEchEnable(ssl_cB, 0);
#endif
    ExpectIntEQ(test_dtls13_take_ch(&tB, ssl_cB, chOld, &chOldSz),
        TEST_SUCCESS);
    piece = (chOldSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 2) /
        3;

    /* B's first fragment arrives, then B gives up */
    ExpectIntEQ(test_dtls13_server_peer(c1, &tB, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chOld, chOldSz, piece, 0), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c1), TEST_SUCCESS);
    ExpectIntEQ(tB.c_len, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
    wolfSSL_free(ssl_cB);
    ssl_cB = NULL;

    /* A's cookie verifies at c1, which then goes */
    ExpectIntEQ(test_dtls13_server_peer(c1, &tA, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_cA, c1, 10, NULL), 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
    wolfSSL_free(c1);
    c1 = NULL;

    /* B starts over from the same address */
    test_memio_clear_buffer(&tB, 0);
    test_memio_clear_buffer(&tB, 1);
    ExpectIntEQ(test_memio_setup(&tB, &ctx_cB, NULL, &ssl_cB, NULL,
        wolfDTLSv1_3_client_method, NULL), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_cB, &group, 1), WOLFSSL_SUCCESS);
#ifdef HAVE_ECH
    wolfSSL_SetEchEnable(ssl_cB, 0);
#endif
    ExpectIntEQ(test_dtls13_take_ch(&tB, ssl_cB, chNew, &chNewSz),
        TEST_SUCCESS);
    ExpectIntEQ(chNewSz, chOldSz);
    ExpectBufNE(chNew, chOld, chOldSz);

    ExpectNotNull(c2 = wolfSSL_new(ctx_s));
    ExpectIntEQ(test_dtls13_server_peer(c2, &tB, 2), WOLFSSL_SUCCESS);
    /* Nothing is answered before the last fragment */
    for (i = 0; i < 2; i++) {
        ExpectIntEQ(test_dtls13_inject_frag(&tB, chNew, chNewSz, piece, i),
            1);
        ExpectIntEQ(test_dtls13_server_read_all(&tB, c2), TEST_SUCCESS);
        ExpectIntEQ(tB.c_len, 0);
        ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
        ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    }
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chNew, chNewSz, piece, 2), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c2), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&tB, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectIntEQ(test_memio_do_handshake(ssl_cB, c2, 10, NULL), 0);

    wolfSSL_free(c2);
    wolfSSL_free(ssl_cA);
    wolfSSL_free(ssl_cB);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_cA);
    wolfSSL_CTX_free(ctx_cB);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_DTLS13_CH_FRAG) && defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY_LEAN) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
#define TEST_DTLS13_STATIC_MEMSZ 400000

/* Hold B's partial ClientHello through one server of a static memory context
 * and complete it through another. lateLoad: memory given after creation. */
static int test_dtls13_frag_ch_ctx_static_memory_ex(int lateLoad, byte* mem,
        word32 memSz)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_cB = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_cB = NULL, *c1 = NULL, *c2 = NULL;
    struct test_memio_ctx tB;
    WOLFSSL_MEM_STATS base, now;
    int group = WOLFSSL_ECC_SECP256R1;
    byte chB[TEST_MEMIO_BUF_SZ];
    int chBSz = (int)sizeof(chB);
    int piece = 0;
    int isHrr = 0;

    XMEMSET(&tB, 0, sizeof(tB));
    XMEMSET(&base, 0, sizeof(base));
    XMEMSET(&now, 0, sizeof(now));
    if (lateLoad) {
        ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfDTLSv1_3_server_method()));
        ExpectIntEQ(wolfSSL_CTX_load_static_memory(&ctx_s, NULL, mem, memSz,
            0, 0), WOLFSSL_SUCCESS);
    }
    else {
        ExpectIntEQ(wolfSSL_CTX_load_static_memory(&ctx_s,
            wolfDTLSv1_3_server_method_ex, mem, memSz, 0, 0),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKeyFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx_s, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
    if (ctx_s != NULL) {
        wolfSSL_SetIORecv(ctx_s, test_memio_read_cb);
        wolfSSL_SetIOSend(ctx_s, test_memio_write_cb);
    }
    /* What the context allocates on first use stays out of the count */
    ExpectNotNull(c1 = wolfSSL_new(ctx_s));
    wolfSSL_free(c1);
    c1 = NULL;
    ExpectIntEQ(wolfSSL_CTX_is_static_memory(ctx_s, &base), 1);
    /* The context secret is stored inline: setting it allocates nothing
     * that outlives the call */
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, NULL, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx_s, NULL, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret_secondary(ctx_s, NULL, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_is_static_memory(ctx_s, &now), 1);
    ExpectIntEQ(now.curAlloc, base.curAlloc);

    ExpectIntEQ(test_memio_setup(&tB, &ctx_cB, &ctx_s, &ssl_cB, &c1,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_cB, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&tB, ssl_cB, chB, &chBSz), TEST_SUCCESS);
    piece = (chBSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 2) /
        3;

    /* Each object allocates with a hint of its own */
    ExpectNotNull(c1);
    if (EXPECT_SUCCESS())
        ExpectPtrNE(ctx_s->heap, c1->heap);
    ExpectIntEQ(test_dtls13_server_peer(c1, &tB, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, piece, 0), 1);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, piece, 1), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c1), TEST_SUCCESS);
    ExpectIntEQ(tB.c_len, 0);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 1);
    wolfSSL_free(c1);
    c1 = NULL;
    ExpectIntEQ(wolfSSL_CTX_is_static_memory(ctx_s, &now), 1);
    ExpectIntGT(now.curAlloc, base.curAlloc);

    /* Another server completes it, on its own hint */
    ExpectNotNull(c2 = wolfSSL_new(ctx_s));
    if (EXPECT_SUCCESS())
        ExpectPtrNE(ctx_s->heap, c2->heap);
    ExpectIntEQ(test_dtls13_server_peer(c2, &tB, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_inject_frag(&tB, chB, chBSz, piece, 2), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&tB, c2), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&tB, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);
    ExpectTrue(test_dtls13_pool_ok(&ctx_s->dtlsChPool));
    ExpectIntEQ(test_memio_do_handshake(ssl_cB, c2, 10, NULL), 0);

    /* Every allocation went back where it came from */
    wolfSSL_free(c2);
    c2 = NULL;
    ExpectIntEQ(wolfSSL_CTX_is_static_memory(ctx_s, &now), 1);
    ExpectIntEQ(now.curAlloc, base.curAlloc);

    /* Objects that copy the context secret free their copies */
    ExpectIntEQ(test_dtls13_cs_handoff(ctx_cB, ctx_s, 0), TEST_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_is_static_memory(ctx_s, &now), 1);
    ExpectIntEQ(now.curAlloc, base.curAlloc);

    wolfSSL_free(ssl_cB);
    wolfSSL_CTX_free(ctx_s);
    wolfSSL_CTX_free(ctx_cB);
    return EXPECT_RESULT();
}
#endif

/* The pool allocates with the heap of the context and rebuilds a ClientHello
 * on the heap of the object that completes it. */
int test_dtls13_frag_ch_ctx_static_memory(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_CH_FRAG) && defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY_LEAN) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
    static byte mem[TEST_DTLS13_STATIC_MEMSZ];
    int lateLoad;

    for (lateLoad = 0; lateLoad < 2 && EXPECT_SUCCESS(); lateLoad++) {
        ExpectIntEQ(test_dtls13_frag_ch_ctx_static_memory_ex(lateLoad, mem,
            (word32)sizeof(mem)), TEST_SUCCESS);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && ((defined(HAVE_ECC) && !defined(NO_ECC256)) || \
        !defined(WOLFSSL_NO_TLS12))
/* Size of the plaintext record at rec, or -1 when sz bytes do not hold it */
static int test_dtls13_plain_record_sz(const char* rec, int sz)
{
    word16 len;

    if (sz < DTLS_RECORD_HEADER_SZ)
        return -1;
    ato16((const byte*)rec + DTLS_RECORD_HEADER_SZ - 2, &len);
    if (DTLS_RECORD_HEADER_SZ + (int)len > sz)
        return -1;
    return DTLS_RECORD_HEADER_SZ + (int)len;
}
#endif

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(HAVE_ECC) && !defined(NO_ECC256)
/* How a forged handshake message is laid out in its record */
enum {
    TEST_DTLS13_FORGE_WHOLE = 0,    /* the whole message */
    TEST_DTLS13_FORGE_FRAGMENT,     /* a fragment that is not the first */
    TEST_DTLS13_FORGE_EMPTY,        /* nothing */
    TEST_DTLS13_FORGE_SHORT,        /* too short for a handshake header */
    TEST_DTLS13_FORGE_OVERRUN,      /* fragment length past the record */
    TEST_DTLS13_FORGE_TRAILING      /* bytes after the message */
};
#define TEST_DTLS13_FORGE_BODY 32
/* The largest of them */
#define TEST_DTLS13_FORGE_MSG_SZ \
    (DTLS_HANDSHAKE_HEADER_SZ + TEST_DTLS13_FORGE_BODY + 4)
#define TEST_DTLS13_FORGE_REC_SZ \
    (DTLS_RECORD_HEADER_SZ + TEST_DTLS13_FORGE_MSG_SZ)

/* Write a handshake message of type numbered msgSeq, its bodySz body bytes
 * zero, laid out as kind says. Returns the bytes to put in a record. */
static int test_dtls13_forge_msg(int kind, byte type, word16 msgSeq,
        word32 bodySz, byte* out)
{
    word32 msgLen = bodySz;
    word32 fragOff = 0;
    word32 fragLen = bodySz;
    int sz = DTLS_HANDSHAKE_HEADER_SZ + (int)bodySz;

    if (kind == TEST_DTLS13_FORGE_FRAGMENT) {
        msgLen = 4 * bodySz;
        fragOff = bodySz;
    }
    else if (kind == TEST_DTLS13_FORGE_OVERRUN) {
        msgLen = fragLen = 2 * bodySz;
    }
    else if (kind == TEST_DTLS13_FORGE_TRAILING) {
        sz += 4;
    }

    XMEMSET(out, 0, (size_t)sz);
    out[0] = type;
    c32to24(msgLen, out + 1);
    c16toa(msgSeq, out + 4);
    c32to24(fragOff, out + 6);
    c32to24(fragLen, out + 9);
    if (kind == TEST_DTLS13_FORGE_SHORT)
        sz = DTLS_HANDSHAKE_HEADER_SZ / 2;
    else if (kind == TEST_DTLS13_FORGE_EMPTY)
        sz = 0;
    return sz;
}

/* Write a plaintext handshake record that holds msg, far ahead in record
 * sequence. Anyone who can send the peer a datagram can send this. Returns
 * its size. */
static int test_dtls13_plain_record(const byte* msg, int msgSz, byte* out)
{
    int idx = 0;

    out[idx++] = handshake;
    out[idx++] = DTLS_MAJOR;
    out[idx++] = DTLSv1_2_MINOR;
    /* epoch 0, record sequence 2^30 */
    XMEMSET(out + idx, 0, 8);
    out[idx + 4] = 0x40;
    idx += 8;
    c16toa((word16)msgSz, out + idx);
    idx += 2;
    XMEMCPY(out + idx, msg, (size_t)msgSz);
    return idx + msgSz;
}

/* Write a plaintext record that holds a whole EncryptedExtensions with no
 * extensions, numbered msgSeq. Returns its size. */
static int test_dtls13_plain_ee_record(word16 msgSeq, byte* out)
{
    byte msg[TEST_DTLS13_FORGE_MSG_SZ];
    int n = test_dtls13_forge_msg(TEST_DTLS13_FORGE_WHOLE,
        encrypted_extensions, msgSeq, OPAQUE16_LEN, msg);

    return test_dtls13_plain_record(msg, n, out);
}

/* hrr: a HelloRetryRequest comes first, 1 for a cookie, 2 for a key share.
 * fragSh: the ServerHello comes in two fragments, the second one first, so it
 * is processed from the receive list.
 * tail: a plaintext message numbered ahead follows the ServerHello in its
 * record. */
static int test_dtls13_sh_drops_plaintext_ex(int hrr, int fragSh, int tail)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static char flight[TEST_MEMIO_BUF_SZ];
    static byte frag[TEST_MEMIO_BUF_SZ];
    int sizes[TEST_MEMIO_MAX_MSGS];
    byte planted[DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE16_LEN];
    byte msg[TEST_DTLS13_FORGE_MSG_SZ];
    word16 recLen = 0;
    byte data[4];
    byte buf[8];
    int group = WOLFSSL_ECC_SECP256R1;
    /* A HelloRetryRequest takes message_seq 0 */
    word16 shSeq = (word16)(hrr ? 1 : 0);
    word32 shBody = 0;
    int count = 0;
    int shSz = 0;
    int off = 0;
    int n = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(sizes, 0, sizeof(sizes));
    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s, &group, 1), WOLFSSL_SUCCESS);
    if (hrr == 2)
        ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);
    else
        ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, (word16)group), WOLFSSL_SUCCESS);
#ifdef WOLFSSL_SEND_HRR_COOKIE
    if (hrr != 1)
        ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
#endif

    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* Before the ServerHello the client can not tell that the message after
     * it has to be protected: it holds the planted one */
    n = test_dtls13_plain_ee_record((word16)(shSeq + 1), planted);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)planted,
        n), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(ssl_c->dtls_rx_msg_list);
    if (ssl_c->dtls_rx_msg_list != NULL) {
        ExpectIntEQ(ssl_c->dtls_rx_msg_list->epoch, 0);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list->seq, shSeq + 1);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list->type, encrypted_extensions);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list->ready, 1);
    }
    if (hrr) {
        /* One numbered as the ServerHello itself is held too */
        n = test_dtls13_plain_ee_record(shSeq, planted);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
            (const char*)planted, n), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 2);
    }

    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    if (hrr) {
        /* The server sends nothing between the HelloRetryRequest and the
         * next ClientHello: both planted messages are gone, unprocessed */
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_c->options.serverState,
            SERVER_HELLO_RETRY_REQUEST_COMPLETE);
        ExpectIntEQ(ssl_c->msgsReceived.got_encrypted_extensions, 0);
        ExpectNull(ssl_c->dtls_rx_msg_list);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes, 0);
        /* Planted again, ahead of the ServerHello */
        n = test_dtls13_plain_ee_record((word16)(shSeq + 1), planted);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
            (const char*)planted, n), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 1);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    }
    ExpectIntEQ(ssl_c->msgsReceived.got_hello_retry_request, hrr != 0);

    /* The server's flight. Its first record is the ServerHello. */
    ExpectIntGT(count = test_dtls_take_flight(&test_ctx, flight,
        (int)sizeof(flight), sizes), 0);
    ExpectIntGT(shSz = test_dtls13_plain_record_sz(flight, sizes[0]),
        DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ);
    ExpectIntEQ((byte)flight[0], handshake);
    ExpectIntEQ((byte)flight[DTLS_RECORD_HEADER_SZ], server_hello);
    if (EXPECT_SUCCESS()) {
        shBody = (word32)(shSz - DTLS_RECORD_HEADER_SZ -
            DTLS_HANDSHAKE_HEADER_SZ);
    }

    /* Only the ServerHello for now */
    if (fragSh) {
        ExpectIntGT(n = test_dtls_frag_range((const byte*)flight, shSz,
            shBody / 2, shBody - shBody / 2, 1, frag, (int)sizeof(frag)), 0);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)frag,
            n), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        /* The planted message and half a ServerHello */
        ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 2);
        ExpectIntEQ(ssl_c->msgsReceived.got_server_hello, 0);
        ExpectIntGT(n = test_dtls_frag_range((const byte*)flight, shSz, 0,
            shBody / 2, 0, frag, (int)sizeof(frag)), 0);
    }
    else {
        n = shSz;
        if (EXPECT_SUCCESS())
            XMEMCPY(frag, flight, (size_t)shSz);
    }
    if (tail && EXPECT_SUCCESS()) {
        /* The record that completes the ServerHello also holds a
         * ServerHello numbered ahead */
        i = test_dtls13_forge_msg(TEST_DTLS13_FORGE_WHOLE, server_hello,
            (word16)(shSeq + 2), TEST_DTLS13_FORGE_BODY, msg);
        XMEMCPY(frag + n, msg, (size_t)i);
        ato16(frag + DTLS_RECORD_HEADER_SZ - 2, &recLen);
        c16toa((word16)(recLen + i), frag + DTLS_RECORD_HEADER_SZ - 2);
        n += i;
    }
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)frag, n),
        0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* The ServerHello is done: the planted message is gone, unprocessed */
    ExpectIntEQ(ssl_c->options.serverState, SERVER_HELLO_COMPLETE);
    ExpectIntEQ(ssl_c->msgsReceived.got_encrypted_extensions, 0);
    ExpectNull(ssl_c->dtls_rx_msg_list);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes, 0);

    /* The rest of the flight */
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
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);

    ExpectIntEQ(wolfSSL_write(ssl_c, data, (int)sizeof(data)),
        (int)sizeof(data));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        (int)sizeof(data));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* After a DTLS 1.3 ServerHello the server sends nothing more in the clear. A
 * plaintext message a client still holds then, numbered as the one after the
 * ServerHello, is dropped and not processed. So is what it holds once a
 * HelloRetryRequest is processed. One that follows the ServerHello in its
 * record is not taken. */
int test_dtls13_sh_drops_plaintext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(HAVE_ECC) && !defined(NO_ECC256)
    int fragSh;

    for (fragSh = 0; fragSh <= 1; fragSh++) {
        EXPECT_TEST(test_dtls13_sh_drops_plaintext_ex(0, fragSh, 0));
#ifdef WOLFSSL_SEND_HRR_COOKIE
        EXPECT_TEST(test_dtls13_sh_drops_plaintext_ex(1, fragSh, 0));
#endif
        EXPECT_TEST(test_dtls13_sh_drops_plaintext_ex(2, fragSh, 0));
        EXPECT_TEST(test_dtls13_sh_drops_plaintext_ex(0, fragSh, 1));
    }
#endif
    return EXPECT_RESULT();
}

/* A ServerHello that takes a DTLS 1.3 capable client down to DTLS 1.2 drops
 * nothing: the DTLS 1.2 flight goes on in the clear. Here the messages after
 * the ServerHello arrive before it. */
int test_dtls13_downgrade_keeps_plaintext(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static char flight[TEST_MEMIO_BUF_SZ];
    int sizes[TEST_MEMIO_MAX_MSGS];
    int count = 0;
    int total = 0;
    int shSz = 0;
    int held = 0;
    int off;
    int n = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLS_client_method, wolfDTLSv1_2_server_method), 0);

    /* Up to the server's flight, past a HelloVerifyRequest */
    for (i = 0; i < 2 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntGT(test_ctx.c_len, DTLS_RECORD_HEADER_SZ);
        if (test_ctx.c_buff[DTLS_RECORD_HEADER_SZ] == server_hello)
            break;
    }
    ExpectIntGT(count = test_dtls_take_flight(&test_ctx, flight,
        (int)sizeof(flight), sizes), 0);
    for (i = 0; i < count; i++)
        total += sizes[i];
    ExpectIntGT(shSz = test_dtls13_plain_record_sz(flight, total), 0);
    ExpectIntEQ((byte)flight[0], handshake);
    ExpectIntEQ((byte)flight[DTLS_RECORD_HEADER_SZ], server_hello);

    /* What follows the ServerHello first, a record per datagram */
    for (off = shSz; EXPECT_SUCCESS() && off < total; off += n) {
        ExpectIntGT(n = test_dtls13_plain_record_sz(flight + off,
            total - off), 0);
        ExpectIntEQ((byte)flight[off], handshake);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight + off, n),
            0);
        held++;
    }
    ExpectIntGT(held, 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, held);

    /* The ServerHello: the messages held are processed after it */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight, shSz), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c->version.minor, DTLSv1_2_MINOR);
    ExpectIntEQ(ssl_c->options.serverState, SERVER_HELLODONE_COMPLETE);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_COOKIE
/* Write a copy of the ClientHello record rec numbered seqAdd message_seq
 * later. Anyone who can send the server a datagram from the client's address
 * can send this. Returns its size, or -1. */
static int test_dtls13_plain_ch_record(const byte* rec, int recSz,
        word16 seqAdd, byte* out, int outSz)
{
    word32 msgLen = 0;
    word16 msgSeq = 0;
    int n;

    if (recSz < DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ)
        return -1;
    ato24(rec + DTLS_RECORD_HEADER_SZ + 1, &msgLen);
    n = test_dtls_frag_range(rec, recSz, 0, msgLen, 1000, out, outSz);
    if (n > 0) {
        ato16(out + DTLS_RECORD_HEADER_SZ + 4, &msgSeq);
        c16toa((word16)(msgSeq + seqAdd), out + DTLS_RECORD_HEADER_SZ + 4);
    }
    return n;
}

/* Give the server one datagram: the ClientHello record ch whole (part 0), all
 * but its last body byte (1) or that byte (2). The server reads it. */
static int test_dtls13_ch_part(struct test_memio_ctx* test_ctx,
        WOLFSSL* ssl_s, const byte* ch, int chSz, int part)
{
    EXPECT_DECLS;
    static byte frag[TEST_MEMIO_BUF_SZ];
    word32 body = (word32)(chSz - DTLS_RECORD_HEADER_SZ -
        DTLS_HANDSHAKE_HEADER_SZ);
    int n = 0;

    ExpectIntGT(chSz, DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + 1);
    if (EXPECT_SUCCESS()) {
        if (part == 0)
            n = test_dtls_frag_range(ch, chSz, 0, body, 0, frag,
                (int)sizeof(frag));
        else if (part == 1)
            n = test_dtls_frag_range(ch, chSz, 0, body - 1, 0, frag,
                (int)sizeof(frag));
        else
            n = test_dtls_frag_range(ch, chSz, body - 1, 1, 1, frag,
                (int)sizeof(frag));
    }
    ExpectIntGT(n, 0);
    ExpectIntEQ(test_memio_inject_message(test_ctx, 0, (const char*)frag, n),
        0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx->s_len, 0);
    return EXPECT_RESULT();
}

/* kind 0: a cookie exchange. The planted ClientHello arrives once the first
 * fragment of the second ClientHello has verified the cookie.
 * kind 1: no cookie exchange. The planted ClientHello arrives first.
 * kind 2: as 1, and a HelloRetryRequest for a key share comes first. The
 * planted ClientHello is numbered after the second one.
 * kind 3: as 2, the planted ClientHello numbered as the second one.
 * kind 4: as 1, with a DTLS 1.2 client: the version is not known yet.
 * kind 5: as 1, over SCTP.
 * kind 6: as 1, the planted ClientHello follows the genuine one in its
 * datagram.
 * order: the last ClientHello arrives whole (0), or in two fragments, in
 * order (1) or the last one first (2). */
static int test_dtls13_ch_drops_plaintext_ex(int kind, int order, int peerId)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    method_provider method_c = wolfDTLSv1_3_client_method;
    method_provider method_s = wolfDTLSv1_3_server_method;
    static byte ch[TEST_MEMIO_BUF_SZ];
    static byte planted[TEST_MEMIO_BUF_SZ];
    int chSz = (int)sizeof(ch);
    byte data[4];
    byte buf[8];
    int group = WOLFSSL_ECC_SECP256R1;
    int hrr = (kind == 2 || kind == 3);
    /* The last ClientHello is the second one after a HelloRetryRequest */
    word16 chSeq = (word16)((kind == 0 || hrr) ? 1 : 0);
    word16 plantedSeq = (word16)((kind == 0 || kind == 2) ? 2 : 1);
    int isHrr = 0;
    int held = 0;
    int n = 0;

#ifndef WOLFSSL_NO_TLS12
    if (kind == 4) {
        method_c = wolfDTLSv1_2_client_method;
        method_s = wolfDTLS_server_method;
    }
#endif
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(data, 0x5a, sizeof(data));
#ifdef WOLFSSL_SCTP
    if (kind == 5)
        test_ctx.sctp = 1;
#endif
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
#ifdef WOLFSSL_SCTP
    if (kind == 5) {
        ExpectIntEQ(wolfSSL_dtls_set_sctp(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_set_sctp(ssl_s), WOLFSSL_SUCCESS);
    }
#endif
    if (peerId != 0) {
        ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, peerId),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s, &group, 1), WOLFSSL_SUCCESS);
    if (hrr)
        ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);
    if (kind != 0)
        ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);

    if (kind == 0) {
        /* The first ClientHello and the HelloRetryRequest with the cookie */
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    }
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
        TEST_SUCCESS);

    if (kind == 0) {
        /* The cookie verifies: the server holds the ClientHello less a byte */
        ExpectIntEQ(test_dtls13_ch_part(&test_ctx, ssl_s, ch, chSz, 1),
            TEST_SUCCESS);
        ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
        ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 1);
        ExpectIntEQ(test_ctx.c_len, 0);
        held = 1;
    }

    ExpectIntGT(n = test_dtls13_plain_ch_record(ch, chSz,
        (word16)(kind == 2 || kind == 6 ? 2 : 1), planted,
        (int)sizeof(planted)), 0);
    if (kind != 6) {
        /* A stateful server holds a ClientHello numbered after the one it
         * waits for. It does not process or answer it. */
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)planted, n), 0);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
        ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, held + 1);
        ExpectNotNull(DtlsMsgFind(ssl_s->dtls_rx_msg_list, 0, plantedSeq));
        ExpectIntEQ(ssl_s->keys.dtls_expected_peer_handshake_number,
            kind == 0 ? 1 : 0);
        ExpectIntEQ(ssl_s->msgsReceived.got_client_hello, 0);
        ExpectIntEQ(test_ctx.s_len, 0);
        ExpectIntEQ(test_ctx.c_len, 0);
    }

    if (hrr) {
        /* The second ClientHello is sent after the HelloRetryRequest */
        ExpectIntEQ(test_dtls13_ch_part(&test_ctx, ssl_s, ch, chSz, 0),
            TEST_SUCCESS);
        ExpectIntEQ(ssl_s->options.serverState,
            SERVER_HELLO_RETRY_REQUEST_COMPLETE);
        ExpectIntEQ(ssl_s->msgsReceived.got_client_hello, 1);
        ExpectNull(ssl_s->dtls_rx_msg_list);
        ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 0);
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
        ExpectIntEQ(isHrr, 1);
        chSz = (int)sizeof(ch);
        ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
            TEST_SUCCESS);
    }

    /* The last ClientHello. Once it is processed the planted one is gone,
     * before it could be taken as the next message. */
    if (kind == 0) {
        ExpectIntEQ(test_dtls13_ch_part(&test_ctx, ssl_s, ch, chSz, 2),
            TEST_SUCCESS);
    }
    else if (kind == 6) {
        /* It settles DTLS 1.3: the server takes nothing more in the clear,
         * not from the same datagram either */
        ExpectIntLE(chSz + n, (int)sizeof(ch));
        if (EXPECT_SUCCESS()) {
            XMEMCPY(ch + chSz, planted, (size_t)n);
            chSz += n;
        }
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)ch,
            chSz), 0);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    }
    else if (order == 0) {
        ExpectIntEQ(test_dtls13_ch_part(&test_ctx, ssl_s, ch, chSz, 0),
            TEST_SUCCESS);
    }
    else {
        ExpectIntEQ(test_dtls13_ch_part(&test_ctx, ssl_s, ch, chSz, order),
            TEST_SUCCESS);
        ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, hrr ? 1 : 2);
        ExpectIntEQ(test_ctx.c_len, 0);
        ExpectIntEQ(test_dtls13_ch_part(&test_ctx, ssl_s, ch, chSz,
            3 - order), TEST_SUCCESS);
    }
    ExpectIntGT(test_ctx.c_len, 0);
    ExpectIntEQ(ssl_s->keys.dtls_expected_peer_handshake_number, chSeq + 1);
    if (kind == 4) {
        ExpectIntEQ(ssl_s->version.minor, DTLSv1_2_MINOR);
    }
    else {
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
        ExpectIntEQ(isHrr, 0);
    }
    /* The ClientHello is done, and no other was processed */
    ExpectIntEQ(ssl_s->msgsReceived.got_client_hello, hrr ? 2 : 1);
    ExpectNull(ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_bytes, 0);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, data, (int)sizeof(data)),
        (int)sizeof(data));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        (int)sizeof(data));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A client waits for the answer to its ClientHello before it goes on. What a
 * stateful server holds in the clear when it has processed one is dropped,
 * not processed, also when a HelloRetryRequest follows and before it knows
 * the client speaks DTLS 1.2. After the ClientHello that settles DTLS 1.3 it
 * takes nothing more in the clear. */
int test_dtls13_ch_drops_plaintext(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_COOKIE
    int order = 0;

#ifdef WOLFSSL_DTLS_CH_FRAG
    /* With and without the pool */
    EXPECT_TEST(test_dtls13_ch_drops_plaintext_ex(0, 1, 0));
    EXPECT_TEST(test_dtls13_ch_drops_plaintext_ex(0, 1, 7));
    for (order = 0; order <= 2; order++)
#endif
    {
        EXPECT_TEST(test_dtls13_ch_drops_plaintext_ex(1, order, 0));
        EXPECT_TEST(test_dtls13_ch_drops_plaintext_ex(2, order, 0));
        EXPECT_TEST(test_dtls13_ch_drops_plaintext_ex(3, order, 0));
    }
    EXPECT_TEST(test_dtls13_ch_drops_plaintext_ex(6, 0, 0));
#ifndef WOLFSSL_NO_TLS12
    EXPECT_TEST(test_dtls13_ch_drops_plaintext_ex(4, 0, 0));
#endif
#ifdef WOLFSSL_SCTP
    EXPECT_TEST(test_dtls13_ch_drops_plaintext_ex(5, 0, 0));
#endif
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_ch2_good_cb_ex(int peerId)
{
    EXPECT_DECLS;
    test_dtls13_ch2 t;
    int calls = 0;

    ExpectIntEQ(test_dtls13_ch2_new(&t, peerId, 0), TEST_SUCCESS);
    ExpectIntEQ(wolfDTLS_SetChGoodCb(t.ssl_s, test_dtls_no_cookie_ch_good,
        &calls), WOLFSSL_SUCCESS);
    /* Not for the first ClientHello, which gets a HelloRetryRequest */
    ExpectIntEQ(test_dtls13_ch2_take(&t), TEST_SUCCESS);
    ExpectIntEQ(calls, 0);

    /* All but the last byte of the second one: the cookie verifies */
    ExpectIntEQ(test_dtls13_ch_part(&t.test_ctx, t.ssl_s, t.ch, t.chSz, 1),
        TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(calls, 1);
    /* The rest */
    ExpectIntEQ(test_dtls13_ch_part(&t.test_ctx, t.ssl_s, t.ch, t.chSz, 2),
        TEST_SUCCESS);
    ExpectIntEQ(calls, 1);
    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);
    ExpectIntEQ(calls, 1);

    test_dtls13_ch2_free(&t);
    return EXPECT_RESULT();
}
#endif

/* The ClientHello good callback runs once, when the first fragment of the
 * second ClientHello verifies the cookie: from the pool and without it. */
int test_dtls13_frag_ch2_good_cb(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    EXPECT_TEST(test_dtls13_frag_ch2_good_cb_ex(0));
    EXPECT_TEST(test_dtls13_frag_ch2_good_cb_ex(7));
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_CH_FRAG
/* The server holds all but the last byte of the second ClientHello, its
 * cookie verified. Then the ClientHello arrives whole. */
static int test_dtls13_whole_ch_over_verified_frag_ex(int peerId)
{
    EXPECT_DECLS;
    test_dtls13_ch2 t;
    static byte frag[TEST_MEMIO_BUF_SZ];
    byte data[4];
    byte buf[8];
    int isHrr = 1;
    int n = 0;

    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(test_dtls13_ch2_setup(&t, peerId, 0), TEST_SUCCESS);

    /* The cookie verifies: the server holds the head */
    ExpectIntEQ(test_dtls13_ch_part(&t.test_ctx, t.ssl_s, t.ch, t.chSz, 1),
        TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(t.ssl_s->msgsReceived.got_client_hello, 0);
    ExpectIntEQ(t.ssl_s->dtls_rx_msg_list_sz, 1);
    ExpectIntEQ(t.test_ctx.c_len, 0);

    /* The ClientHello, whole, in a record of its own: processed, the
     * fragment gone */
    ExpectIntGT(n = test_dtls_frag_range(t.ch, t.chSz, 0, (word32)t.bodySz, 5,
        frag, (int)sizeof(frag)), 0);
    ExpectIntEQ(test_memio_inject_message(&t.test_ctx, 0, (const char*)frag, n),
        0);
    ExpectIntEQ(wolfSSL_accept(t.ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(t.ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(t.test_ctx.s_len, 0);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntEQ(t.ssl_s->msgsReceived.got_client_hello, 1);
    ExpectNull(t.ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(t.ssl_s->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(t.ssl_s->dtls_rx_msg_list_bytes, 0);

    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_write(t.ssl_c, data, (int)sizeof(data)),
        (int)sizeof(data));
    ExpectIntEQ(wolfSSL_read(t.ssl_s, buf, (int)sizeof(buf)),
        (int)sizeof(data));

    test_dtls13_ch2_free(&t);
    return EXPECT_RESULT();
}
#endif

/* A server that turned stateful on the cookie in the first fragment of the
 * second ClientHello holds that fragment. The ClientHello, whole, is processed
 * from its record and the handshake completes. With and without the pool. */
int test_dtls13_whole_ch_over_verified_frag(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    EXPECT_TEST(test_dtls13_whole_ch_over_verified_frag_ex(0));
    EXPECT_TEST(test_dtls13_whole_ch_over_verified_frag_ex(7));
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_CH_FRAG
/* The server holds the head of the second ClientHello, up to the end of the
 * cookie extension, its cookie verified. A planted fragment of four bogus
 * bytes starts where the head ends and is stored next to it. Then the real
 * ClientHello arrives: whole, or its rest, which starts in the bucket that
 * holds the planted bytes. */
static int test_dtls13_ch_planted_after_verified_ex(int peerId, int whole)
{
    EXPECT_DECLS;
    const int hdrSz = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    test_dtls13_ch2 t;
    static byte frag[TEST_MEMIO_BUF_SZ];
    const DtlsMsg* held = NULL;
    byte data[4];
    byte buf[8];
    int isHrr = 1;
    int n = 0;
    int i;

    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(test_dtls13_ch2_setup(&t, peerId, 0), TEST_SUCCESS);
    ExpectIntGT(t.bodySz - t.cut, 4);

    /* The cookie verifies: the server holds the head */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, t.cut, 0), TEST_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(t.ssl_s->dtls_rx_msg_list_sz, 1);

    /* The planted bytes join the head */
    ExpectIntGT(n = test_dtls_frag_range(t.ch, t.chSz, (word32)t.cut, 4, 1000,
        frag, (int)sizeof(frag)), 0);
    for (i = 0; EXPECT_SUCCESS() && i < 4; i++)
        frag[hdrSz + i] ^= 0xff;
    ExpectIntEQ(test_memio_inject_message(&t.test_ctx, 0, (const char*)frag,
        n), 0);
    ExpectIntEQ(test_dtls13_ch2_read(&t), TEST_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(t.ssl_s->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(held = t.ssl_s->dtls_rx_msg_list);
    if (held != NULL) {
        ExpectIntEQ(held->ready, 0);
        ExpectIntEQ(held->bytesReceived, t.cut + 4);
        ExpectIntEQ(held->fragBucketListCount, 1);
    }

    /* The real ClientHello, in records of their own: processed */
    if (whole) {
        ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, t.bodySz, 6),
            TEST_SUCCESS);
    }
    else {
        ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut, t.bodySz - t.cut, 1),
            TEST_SUCCESS);
    }
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntEQ(t.ssl_s->msgsReceived.got_client_hello, 1);
    ExpectNull(t.ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(t.ssl_s->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(t.ssl_s->dtls_rx_msg_list_bytes, 0);

    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);
    ExpectTrue(test_dtls13_nothing_held(t.ssl_s));
    ExpectIntEQ(wolfSSL_write(t.ssl_c, data, (int)sizeof(data)),
        (int)sizeof(data));
    ExpectIntEQ(wolfSSL_read(t.ssl_s, buf, (int)sizeof(buf)),
        (int)sizeof(data));

    test_dtls13_ch2_free(&t);
    return EXPECT_RESULT();
}
#endif

/* Bytes planted right after the verified head of the second ClientHello join
 * it, but the newest plaintext bytes win in an overlap, whatever its shape:
 * they do not survive the real ClientHello, whole or the fragment that covers
 * them. With and without the pool. */
int test_dtls13_ch_planted_after_verified(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    int whole;

    for (whole = 0; whole <= 1; whole++) {
        EXPECT_TEST(test_dtls13_ch_planted_after_verified_ex(0, whole));
        EXPECT_TEST(test_dtls13_ch_planted_after_verified_ex(7, whole));
    }
#endif
    return EXPECT_RESULT();
}

/* A planted first fragment numbered as the ServerHello, of its length, does
 * not keep the real ServerHello, whole, from being processed. */
int test_dtls13_whole_sh_over_planted_frag(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(HAVE_ECC) && !defined(NO_ECC256)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const int hdrSz = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    static char flight[TEST_MEMIO_BUF_SZ];
    static byte frag[TEST_MEMIO_BUF_SZ];
    int sizes[TEST_MEMIO_MAX_MSGS];
    byte data[4];
    byte buf[8];
    int group = WOLFSSL_ECC_SECP256R1;
    int count = 0;
    int shSz = 0;
    int off = 0;
    int n = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(data, 0x5a, sizeof(data));
    XMEMSET(sizes, 0, sizeof(sizes));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_UseKeyShare(ssl_c, (word16)group), WOLFSSL_SUCCESS);
#ifdef WOLFSSL_SEND_HRR_COOKIE
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
#endif

    /* The server's flight. Its first record is the ServerHello. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(count = test_dtls_take_flight(&test_ctx, flight,
        (int)sizeof(flight), sizes), 0);
    ExpectIntGT(shSz = test_dtls13_plain_record_sz(flight, sizes[0]),
        hdrSz + 8);
    ExpectIntEQ((byte)flight[0], handshake);
    ExpectIntEQ((byte)flight[DTLS_RECORD_HEADER_SZ], server_hello);

    /* The planted fragment is held */
    ExpectIntGT(n = test_dtls_frag_range((const byte*)flight, shSz, 0, 8,
        5, frag, (int)sizeof(frag)), 0);
    if (EXPECT_SUCCESS())
        XMEMSET(frag + hdrSz, 0xa5, 8);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)frag, n),
        0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c->msgsReceived.got_server_hello, 0);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(ssl_c->dtls_rx_msg_list);
    if (ssl_c->dtls_rx_msg_list != NULL) {
        ExpectIntEQ(ssl_c->dtls_rx_msg_list->type, server_hello);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list->seq, 0);
        ExpectIntEQ(ssl_c->dtls_rx_msg_list->ready, 0);
    }

    /* The real ServerHello, whole: processed, the fragment gone */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight, shSz), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_c->options.serverState, SERVER_HELLO_COMPLETE);
    ExpectNull(ssl_c->dtls_rx_msg_list);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(ssl_c->dtls_rx_msg_list_bytes, 0);

    /* The rest of the flight */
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
    ExpectIntEQ(wolfSSL_write(ssl_c, data, (int)sizeof(data)),
        (int)sizeof(data));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        (int)sizeof(data));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* Cookie exchange off: the server is stateful from the start. A planted first
 * fragment numbered as the ClientHello, of its length, does not keep the real
 * ClientHello, whole, from being processed. */
int test_dtls13_whole_ch_over_planted_frag(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const int hdrSz = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    static byte ch[TEST_MEMIO_BUF_SZ];
    static byte frag[TEST_MEMIO_BUF_SZ];
    int chSz = (int)sizeof(ch);
    byte data[4];
    byte buf[8];
    int group = WOLFSSL_ECC_SECP256R1;
    int isHrr = 1;
    int n = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
        TEST_SUCCESS);
    ExpectIntGT(chSz, hdrSz + 8);

    /* The planted fragment is held */
    ExpectIntGT(n = test_dtls_frag_range(ch, chSz, 0, 8, 5, frag,
        (int)sizeof(frag)), 0);
    if (EXPECT_SUCCESS())
        XMEMSET(frag + hdrSz, 0xa5, 8);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)frag, n),
        0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(ssl_s->msgsReceived.got_client_hello, 0);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(ssl_s->dtls_rx_msg_list);
    if (ssl_s->dtls_rx_msg_list != NULL) {
        ExpectIntEQ(ssl_s->dtls_rx_msg_list->type, client_hello);
        ExpectIntEQ(ssl_s->dtls_rx_msg_list->seq, 0);
        ExpectIntEQ(ssl_s->dtls_rx_msg_list->ready, 0);
    }

    /* The real ClientHello, whole: processed, the fragment gone */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)ch,
        chSz), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntEQ(ssl_s->msgsReceived.got_client_hello, 1);
    ExpectNull(ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_bytes, 0);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, data, (int)sizeof(data)),
        (int)sizeof(data));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        (int)sizeof(data));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_COOKIE
/* What a discarded record leaves as it was */
typedef struct test_dtls13_hs_state {
    int serverState;
    int clientState;
    int acceptState;
    int connectState;
    int handShakeState;
    byte msgsReceived[sizeof(MsgsReceived)];
    int expected;
    int rxSz;
    size_t rxBytes;
    const DtlsMsg* rxList;
    int seenRecords;
    int sendAcks;
    int retransmit;
    int fastTimeout;
    const Dtls13RtxRecord* rtx;
    int timeout;
    int alert;
    int sent;
    byte hashes[sizeof(HS_Hashes)];
} test_dtls13_hs_state;

static void test_dtls13_hs_state_get(const WOLFSSL* ssl,
        const struct test_memio_ctx* test_ctx, test_dtls13_hs_state* st)
{
    XMEMSET(st, 0, sizeof(*st));
    st->serverState = ssl->options.serverState;
    st->clientState = ssl->options.clientState;
    st->acceptState = ssl->options.acceptState;
    st->connectState = ssl->options.connectState;
    st->handShakeState = ssl->options.handShakeState;
    XMEMCPY(st->msgsReceived, &ssl->msgsReceived, sizeof(st->msgsReceived));
    st->expected = ssl->keys.dtls_expected_peer_handshake_number;
    st->rxSz = (int)ssl->dtls_rx_msg_list_sz;
    st->rxBytes = ssl->dtls_rx_msg_list_bytes;
    st->rxList = ssl->dtls_rx_msg_list;
    st->seenRecords = ssl->dtls13Rtx.seenRecordsCount;
    st->sendAcks = ssl->dtls13Rtx.sendAcks;
    st->retransmit = ssl->dtls13Rtx.retransmit;
    st->fastTimeout = ssl->dtls13FastTimeout;
    st->rtx = ssl->dtls13Rtx.rtxRecords;
    st->timeout = ssl->dtls_timeout;
    st->alert = ssl->alert_history.last_tx.code;
    /* What is queued for the peer */
    st->sent = ssl->options.side == WOLFSSL_CLIENT_END ? test_ctx->s_len :
        test_ctx->c_len;
    /* The transcript */
    if (ssl->hsHashes != NULL)
        XMEMCPY(st->hashes, ssl->hsHashes, sizeof(st->hashes));
}

/* Give ssl one forged record and let it read. The record is consumed, no
 * alert or anything else is sent, and the handshake is where it was. */
static int test_dtls13_discarded(WOLFSSL* ssl, struct test_memio_ctx* test_ctx,
        const byte* rec, int recSz)
{
    EXPECT_DECLS;
    int isClient = ssl->options.side == WOLFSSL_CLIENT_END;
    test_dtls13_hs_state was;
    test_dtls13_hs_state is;

    test_dtls13_hs_state_get(ssl, test_ctx, &was);
    ExpectIntEQ(test_memio_inject_message(test_ctx, isClient, (const char*)rec,
        recSz), 0);
    ExpectIntEQ(isClient ? wolfSSL_connect(ssl) : wolfSSL_accept(ssl), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(isClient ? test_ctx->c_len : test_ctx->s_len, 0);
    test_dtls13_hs_state_get(ssl, test_ctx, &is);
    ExpectIntEQ(is.sent, was.sent);
    ExpectIntEQ(is.alert, was.alert);
    ExpectIntEQ(is.serverState, was.serverState);
    ExpectIntEQ(is.clientState, was.clientState);
    ExpectIntEQ(is.acceptState, was.acceptState);
    ExpectIntEQ(is.connectState, was.connectState);
    ExpectIntEQ(is.handShakeState, was.handShakeState);
    ExpectIntEQ(XMEMCMP(is.msgsReceived, was.msgsReceived,
        sizeof(is.msgsReceived)), 0);
    ExpectIntEQ(is.expected, was.expected);
    ExpectIntEQ(is.rxSz, was.rxSz);
    ExpectIntEQ(is.rxBytes, was.rxBytes);
    ExpectPtrEq(is.rxList, was.rxList);
    /* Not acknowledged, not a disruption, no retransmission */
    ExpectIntEQ(is.seenRecords, was.seenRecords);
    ExpectIntEQ(is.sendAcks, was.sendAcks);
    ExpectIntEQ(is.retransmit, was.retransmit);
    ExpectIntEQ(is.fastTimeout, was.fastTimeout);
    ExpectPtrEq(is.rtx, was.rtx);
    ExpectIntEQ(is.timeout, was.timeout);
    ExpectIntEQ(XMEMCMP(is.hashes, was.hashes, sizeof(is.hashes)), 0);
    return EXPECT_RESULT();
}

/* Where the forged records arrive */
enum {
    /* A client: before any server message, after a HelloRetryRequest with a
     * cookie, after one for a key share, after a DTLS 1.2 HelloVerifyRequest,
     * and with a ServerHello done while still in epoch 0 */
    TEST_DTLS13_AT_C_FIRST = 0,
    TEST_DTLS13_AT_C_COOKIE,
    TEST_DTLS13_AT_C_KEY_SHARE,
    TEST_DTLS13_AT_C_HVR,
    TEST_DTLS13_AT_C_NEGOTIATED,
    /* A server without the cookie exchange: before its ClientHello, the same
     * with a DTLS 1.2 client, and after its HelloRetryRequest for a key
     * share */
    TEST_DTLS13_AT_S_FIRST,
    TEST_DTLS13_AT_S_DTLS12,
    TEST_DTLS13_AT_S_KEY_SHARE,
    /* A server that holds the verified first fragment of the second
     * ClientHello, without and with a peer address */
    TEST_DTLS13_AT_S_HELD,
    TEST_DTLS13_AT_S_HELD_PEER
};

typedef struct test_dtls13_forgery {
    byte kind;
    byte type;
    /* Past the message number the endpoint waits for */
    byte seqAdd;
} test_dtls13_forgery;

/* Each forged plaintext record is discarded. The genuine messages that follow
 * complete the handshake. */
static int test_dtls13_forgeries_dropped(int at, const test_dtls13_forgery* f,
        int count)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *target = NULL;
    struct test_memio_ctx test_ctx;
    method_provider method_c = wolfDTLSv1_3_client_method;
    method_provider method_s = wolfDTLSv1_3_server_method;
    static byte ch[TEST_MEMIO_BUF_SZ];
    byte msg[TEST_DTLS13_FORGE_MSG_SZ];
    byte rec[TEST_DTLS13_FORGE_REC_SZ];
    byte data[4];
    byte buf[8];
    int chSz = (int)sizeof(ch);
    int group = WOLFSSL_ECC_SECP256R1;
    int isServer = at >= TEST_DTLS13_AT_S_FIRST;
    int held = (at == TEST_DTLS13_AT_S_HELD ||
        at == TEST_DTLS13_AT_S_HELD_PEER);
    int dtls12 = (at == TEST_DTLS13_AT_C_HVR ||
        at == TEST_DTLS13_AT_S_DTLS12);
    int serverState = NULL_STATE;
    int connectState = 0;
    word16 seq = 0;
    int n = 0;
    int i;

#ifndef WOLFSSL_NO_TLS12
    if (at == TEST_DTLS13_AT_C_HVR) {
        method_c = wolfDTLS_client_method;
        method_s = wolfDTLSv1_2_server_method;
    }
    else if (at == TEST_DTLS13_AT_S_DTLS12) {
        method_c = wolfDTLSv1_2_client_method;
        method_s = wolfDTLS_server_method;
    }
#endif
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        method_c, method_s), 0);
    if (at == TEST_DTLS13_AT_S_HELD_PEER) {
        ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, 7),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s, &group, 1), WOLFSSL_SUCCESS);
    if (at == TEST_DTLS13_AT_C_KEY_SHARE || at == TEST_DTLS13_AT_S_KEY_SHARE)
        ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);
    if (at != TEST_DTLS13_AT_C_COOKIE && at != TEST_DTLS13_AT_C_HVR && !held)
        ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);

    if (!isServer) {
        target = ssl_c;
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        if (at == TEST_DTLS13_AT_C_COOKIE || at == TEST_DTLS13_AT_C_KEY_SHARE ||
                at == TEST_DTLS13_AT_C_HVR) {
            /* The server's first answer and the second ClientHello */
            ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
            serverState = at == TEST_DTLS13_AT_C_HVR ?
                SERVER_HELLOVERIFYREQUEST_COMPLETE :
                SERVER_HELLO_RETRY_REQUEST_COMPLETE;
            seq = 1;
        }
        ExpectIntEQ(ssl_c->options.serverState, serverState);
        ExpectIntEQ(ssl_c->keys.dtls_expected_peer_handshake_number, seq);
        if (at == TEST_DTLS13_AT_C_NEGOTIATED && ssl_c != NULL) {
            /* Let the client settle in that state */
            connectState = ssl_c->options.connectState;
            ssl_c->options.serverState = SERVER_HELLO_COMPLETE;
            ssl_c->options.tls1_3 = 1;
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        }
    }
    else {
        target = ssl_s;
        if (held) {
            /* The first ClientHello and the HelloRetryRequest */
            ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
            ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        }
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_s->options.dtlsStateful, !held);
        ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
            TEST_SUCCESS);
        if (at == TEST_DTLS13_AT_S_KEY_SHARE) {
            ExpectIntEQ(test_dtls13_ch_part(&test_ctx, ssl_s, ch, chSz, 0),
                TEST_SUCCESS);
            ExpectIntEQ(ssl_s->options.serverState,
                SERVER_HELLO_RETRY_REQUEST_COMPLETE);
            chSz = (int)sizeof(ch);
            ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
                TEST_SUCCESS);
            seq = 1;
        }
        if (held) {
            /* The cookie verifies: all but the last byte is held */
            ExpectIntEQ(test_dtls13_ch_part(&test_ctx, ssl_s, ch, chSz, 1),
                TEST_SUCCESS);
            ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 1);
            seq = 1;
        }
        ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
        ExpectIntEQ(ssl_s->keys.dtls_expected_peer_handshake_number, seq);
        ExpectIntEQ(test_ctx.c_len, 0);
    }
    /* A disruption would show */
    wolfSSL_dtls13_set_send_more_acks(target, 1);

    for (i = 0; i < count && EXPECT_SUCCESS(); i++) {
        n = test_dtls13_forge_msg(f[i].kind, f[i].type,
            (word16)(seq + f[i].seqAdd), TEST_DTLS13_FORGE_BODY, msg);
        n = test_dtls13_plain_record(msg, n, rec);
        ExpectIntEQ(test_dtls13_discarded(target, &test_ctx, rec, n),
            TEST_SUCCESS);
    }

    /* The genuine messages */
    if (at == TEST_DTLS13_AT_C_NEGOTIATED && ssl_c != NULL) {
        ssl_c->options.serverState = NULL_STATE;
        ssl_c->options.tls1_3 = 0;
        ssl_c->options.connectState = (byte)connectState;
    }
    if (isServer) {
        ExpectIntEQ(test_dtls13_ch_part(&test_ctx, ssl_s, ch, chSz,
            held ? 2 : 0), TEST_SUCCESS);
        ExpectIntGT(test_ctx.c_len, 0);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_c->version.minor, dtls12 ? DTLSv1_2_MINOR :
        DTLSv1_3_MINOR);
    ExpectIntEQ(wolfSSL_write(ssl_c, data, (int)sizeof(data)),
        (int)sizeof(data));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        (int)sizeof(data));
    ExpectIntEQ(XMEMCMP(buf, data, sizeof(data)), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

/* A handshake type no peer is assigned */
#define TEST_DTLS13_NO_TYPE 99
#endif

/* RFC 9147 4.5.2: a client that waits for the ServerHello discards a plaintext
 * message that takes its number and is not one a server opens with. */
int test_dtls13_drop_not_server_hello(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_COOKIE
    static const test_dtls13_forgery f[] = {
        { TEST_DTLS13_FORGE_WHOLE, encrypted_extensions, 0 },
        { TEST_DTLS13_FORGE_WHOLE, certificate, 0 },
        { TEST_DTLS13_FORGE_WHOLE, finished, 0 },
        { TEST_DTLS13_FORGE_WHOLE, client_hello, 0 },
        { TEST_DTLS13_FORGE_WHOLE, certificate_request, 0 },
        { TEST_DTLS13_FORGE_WHOLE, certificate_verify, 0 },
        { TEST_DTLS13_FORGE_WHOLE, server_key_exchange, 0 },
        { TEST_DTLS13_FORGE_WHOLE, hello_request, 0 },
        { TEST_DTLS13_FORGE_WHOLE, hello_retry_request, 0 },
        /* Not a disruption either */
        { TEST_DTLS13_FORGE_FRAGMENT, encrypted_extensions, 0 },
        { TEST_DTLS13_FORGE_FRAGMENT, client_hello, 0 }
    };
    const int count = (int)(sizeof(f) / sizeof(f[0]));

    EXPECT_TEST(test_dtls13_forgeries_dropped(TEST_DTLS13_AT_C_FIRST, f,
        count));
    EXPECT_TEST(test_dtls13_forgeries_dropped(TEST_DTLS13_AT_C_COOKIE, f,
        count));
    EXPECT_TEST(test_dtls13_forgeries_dropped(TEST_DTLS13_AT_C_KEY_SHARE, f,
        count));
#ifndef WOLFSSL_NO_TLS12
    EXPECT_TEST(test_dtls13_forgeries_dropped(TEST_DTLS13_AT_C_HVR, f, count));
#endif
#endif
    return EXPECT_RESULT();
}

/* RFC 9147 4.5.2: a plaintext record that holds a handshake type never sent in
 * the clear is discarded, whatever its number. */
int test_dtls13_drop_never_plaintext(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_COOKIE
    static const test_dtls13_forgery f[] = {
        { TEST_DTLS13_FORGE_WHOLE, key_update, 0 },
        { TEST_DTLS13_FORGE_WHOLE, key_update, 3 },
        { TEST_DTLS13_FORGE_WHOLE, session_ticket, 0 },
        { TEST_DTLS13_FORGE_WHOLE, session_ticket, 3 },
        { TEST_DTLS13_FORGE_WHOLE, end_of_early_data, 0 },
        { TEST_DTLS13_FORGE_WHOLE, end_of_early_data, 3 },
        { TEST_DTLS13_FORGE_WHOLE, TEST_DTLS13_NO_TYPE, 0 },
        { TEST_DTLS13_FORGE_WHOLE, TEST_DTLS13_NO_TYPE, 3 },
        { TEST_DTLS13_FORGE_WHOLE, certificate_status, 3 },
        { TEST_DTLS13_FORGE_FRAGMENT, key_update, 0 }
    };
    /* What a client could not rule out before the ServerHello */
    static const test_dtls13_forgery fs[] = {
        { TEST_DTLS13_FORGE_WHOLE, encrypted_extensions, 0 },
        { TEST_DTLS13_FORGE_WHOLE, certificate, 3 },
        { TEST_DTLS13_FORGE_WHOLE, finished, 0 },
        { TEST_DTLS13_FORGE_WHOLE, finished, 3 }
    };
    const int count = (int)(sizeof(f) / sizeof(f[0]));
    const int countS = (int)(sizeof(fs) / sizeof(fs[0]));
    int at;

    for (at = TEST_DTLS13_AT_C_FIRST; at <= TEST_DTLS13_AT_S_HELD_PEER; at++) {
        if (at == TEST_DTLS13_AT_C_NEGOTIATED)
            continue;
#ifdef WOLFSSL_NO_TLS12
        if (at == TEST_DTLS13_AT_C_HVR || at == TEST_DTLS13_AT_S_DTLS12)
            continue;
#endif
#ifndef WOLFSSL_DTLS_CH_FRAG
        if (at >= TEST_DTLS13_AT_S_HELD)
            continue;
#endif
        EXPECT_TEST(test_dtls13_forgeries_dropped(at, f, count));
        if (at >= TEST_DTLS13_AT_S_FIRST)
            EXPECT_TEST(test_dtls13_forgeries_dropped(at, fs, countS));
    }
#endif
    return EXPECT_RESULT();
}

/* RFC 9147 4.5.2: a plaintext handshake record with a bad header is
 * discarded. */
int test_dtls13_drop_bad_header(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_COOKIE
    static const test_dtls13_forgery f[] = {
        { TEST_DTLS13_FORGE_EMPTY, server_hello, 0 },
        { TEST_DTLS13_FORGE_SHORT, server_hello, 0 },
        { TEST_DTLS13_FORGE_SHORT, client_hello, 0 },
        { TEST_DTLS13_FORGE_OVERRUN, server_hello, 0 },
        { TEST_DTLS13_FORGE_OVERRUN, server_hello, 3 },
        { TEST_DTLS13_FORGE_OVERRUN, client_hello, 0 },
#ifndef WOLFSSL_DISABLE_EARLY_SANITY_CHECKS
        /* Not the last message of the record */
        { TEST_DTLS13_FORGE_TRAILING, client_hello, 0 },
        { TEST_DTLS13_FORGE_TRAILING, client_hello, 3 },
        { TEST_DTLS13_FORGE_TRAILING, hello_verify_request, 0 },
        { TEST_DTLS13_FORGE_TRAILING, hello_request, 0 },
#endif
        /* Never a message */
        { TEST_DTLS13_FORGE_WHOLE, message_hash, 0 },
        { TEST_DTLS13_FORGE_WHOLE, no_shake, 3 },
        { TEST_DTLS13_FORGE_WHOLE, new_connection_id, 0 },
        { TEST_DTLS13_FORGE_WHOLE, request_connection_id, 3 }
    };
#ifndef WOLFSSL_DISABLE_EARLY_SANITY_CHECKS
    /* Once a ServerHello is done */
    static const test_dtls13_forgery fn[] = {
        { TEST_DTLS13_FORGE_WHOLE, finished, 0 },
        { TEST_DTLS13_FORGE_WHOLE, encrypted_extensions, 0 },
        { TEST_DTLS13_FORGE_WHOLE, server_hello_done, 0 },
        { TEST_DTLS13_FORGE_WHOLE, TEST_DTLS13_NO_TYPE, 0 },
        { TEST_DTLS13_FORGE_TRAILING, server_hello, 0 }
    };
#endif
    const int count = (int)(sizeof(f) / sizeof(f[0]));
    int at;

    for (at = TEST_DTLS13_AT_C_FIRST; at <= TEST_DTLS13_AT_S_HELD_PEER; at++) {
        if (at == TEST_DTLS13_AT_C_NEGOTIATED)
            continue;
#ifdef WOLFSSL_NO_TLS12
        if (at == TEST_DTLS13_AT_C_HVR || at == TEST_DTLS13_AT_S_DTLS12)
            continue;
#endif
#ifndef WOLFSSL_DTLS_CH_FRAG
        if (at >= TEST_DTLS13_AT_S_HELD)
            continue;
#endif
        EXPECT_TEST(test_dtls13_forgeries_dropped(at, f, count));
    }
#ifndef WOLFSSL_DISABLE_EARLY_SANITY_CHECKS
    EXPECT_TEST(test_dtls13_forgeries_dropped(TEST_DTLS13_AT_C_NEGOTIATED, fn,
        (int)(sizeof(fn) / sizeof(fn[0]))));
#endif
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_COOKIE
/* The fault that is discarded in a plaintext record ends the connection in a
 * record that authenticates. The server gets it from the client: after the
 * handshake, or with inHs in the handshake epoch, in place of the client's
 * Finished. */
static int test_dtls13_auth_forgery_fatal(int inHs, int kind, byte type,
        int expErr)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    static char flight[TEST_MEMIO_BUF_SZ];
    int sizes[TEST_MEMIO_MAX_MSGS];
    byte msg[TEST_DTLS13_FORGE_MSG_SZ];
    byte rec[TEST_DTLS13_FORGE_MSG_SZ + 64];
    byte buf[8];
    int group = WOLFSSL_ECC_SECP256R1;
    int recSz = 0;
    int shSz = 0;
    int n = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);

    if (inHs) {
        /* The client reads only the ServerHello of the server's flight: it
         * has the handshake keys and has sent nothing with them */
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntGT(test_dtls_take_flight(&test_ctx, flight,
            (int)sizeof(flight), sizes), 0);
        ExpectIntGT(shSz = test_dtls13_plain_record_sz(flight, sizes[0]), 0);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight, shSz), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(ssl_c->options.serverState, SERVER_HELLO_COMPLETE);
    }
    else {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        /* Tickets and acks */
        for (i = 0; i < 5 && EXPECT_SUCCESS() &&
                (test_ctx.c_len > 0 || test_ctx.s_len > 0); i++) {
            if (test_ctx.c_len > 0)
                ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), -1);
            if (test_ctx.s_len > 0)
                ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), -1);
        }
    }
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_ctx.s_len, 0);

    if (EXPECT_SUCCESS()) {
        n = test_dtls13_forge_msg(kind, type,
            ssl_s->keys.dtls_expected_peer_handshake_number,
            TEST_DTLS13_FORGE_BODY, msg);
    }
    ExpectIntGT(recSz = BuildTls13Message(ssl_c, rec, (int)sizeof(rec), msg, n,
        handshake, 0, 0, 0), 0);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)rec,
        recSz), 0);
    if (inHs)
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    else
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), expErr);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}

#if defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_AES_256_GCM_SHA384)
/* A whole plaintext hello that fails in its handler ends the handshake with
 * an alert: a peer's negotiation failure can not be told from a forgery.
 * server 0: the client gets a ServerHello with a cipher suite it did not
 * offer. 1: the server gets a ClientHello with no cipher suite it has. */
static int test_dtls13_hello_failure_fatal(int server)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *to = NULL;
    struct test_memio_ctx test_ctx;
    static char flight[TEST_MEMIO_BUF_SZ];
    int sizes[TEST_MEMIO_MAX_MSGS];
    WOLFSSL_ALERT_HISTORY h;
    int group = WOLFSSL_ECC_SECP256R1;
    int shSz = 0;
    int off = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&h, 0, sizeof(h));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_s, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
    ExpectTrue(wolfSSL_set_cipher_list(ssl_c, "TLS13-AES128-GCM-SHA256"));
    ExpectTrue(wolfSSL_set_cipher_list(ssl_s, server ?
        "TLS13-AES256-GCM-SHA384" : "TLS13-AES128-GCM-SHA256"));
    to = server ? ssl_s : ssl_c;

    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    if (!server) {
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntGT(test_dtls_take_flight(&test_ctx, flight,
            (int)sizeof(flight), sizes), 0);
        ExpectIntGT(shSz = test_dtls13_plain_record_sz(flight, sizes[0]), 0);
        ExpectIntEQ((byte)flight[DTLS_RECORD_HEADER_SZ], server_hello);
        /* The cipher suite follows the version, the random and the session
         * id */
        off = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + OPAQUE16_LEN +
            RAN_LEN;
        ExpectIntGT(shSz, off);
        if (EXPECT_SUCCESS())
            off += 1 + (byte)flight[off];
        ExpectIntGT(shSz, off + 1);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ((byte)flight[off], TLS13_BYTE);
            ExpectIntEQ((byte)flight[off + 1], TLS_AES_128_GCM_SHA256);
            flight[off + 1] = TLS_AES_256_GCM_SHA384;
        }
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, flight, shSz), 0);
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    }
    ExpectIntEQ(to->error, server ? WC_NO_ERR_TRACE(MATCH_SUITE_ERROR) :
        WC_NO_ERR_TRACE(INVALID_PARAMETER));
    ExpectIntEQ(wolfSSL_get_alert_history(to, &h), WOLFSSL_SUCCESS);
    ExpectIntEQ(h.last_tx.level, alert_fatal);
    ExpectIntEQ(h.last_tx.code, server ? handshake_failure :
        illegal_parameter);
    ExpectIntGT(server ? test_ctx.c_len : test_ctx.s_len, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

#ifdef WOLFSSL_SCTP
/* Over SCTP a record is hard to forge and nothing is discarded: the fault in
 * a plaintext record ends the client's handshake. */
static int test_dtls13_sctp_forgery_fatal(int kind, byte type, int expErr)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte msg[TEST_DTLS13_FORGE_MSG_SZ];
    byte rec[TEST_DTLS13_FORGE_REC_SZ];
    int n;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    test_ctx.sctp = 1;
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_dtls_set_sctp(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    n = test_dtls13_forge_msg(kind, type, 0, TEST_DTLS13_FORGE_BODY, msg);
    n = test_dtls13_plain_record(msg, n, rec);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)rec, n),
        0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), expErr);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif
#endif

/* What RFC 9147 4.5.2 does not cover stays fatal: the same faults in a record
 * that authenticates, a whole plaintext hello its handler rejects, and
 * anything over SCTP. */
int test_dtls13_drop_stays_fatal(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_COOKIE
    int inHs;

    for (inHs = 0; inHs <= 1; inHs++) {
        /* A type that does not belong to the epoch */
        EXPECT_TEST(test_dtls13_auth_forgery_fatal(inHs,
            TEST_DTLS13_FORGE_WHOLE, end_of_early_data,
            WC_NO_ERR_TRACE(SANITY_MSG_E)));
        EXPECT_TEST(test_dtls13_auth_forgery_fatal(inHs,
            TEST_DTLS13_FORGE_WHOLE, inHs ? key_update : encrypted_extensions,
            WC_NO_ERR_TRACE(SANITY_MSG_E)));
        /* A bad header */
        EXPECT_TEST(test_dtls13_auth_forgery_fatal(inHs,
            TEST_DTLS13_FORGE_SHORT, finished, WC_NO_ERR_TRACE(PARSE_ERROR)));
        EXPECT_TEST(test_dtls13_auth_forgery_fatal(inHs,
            TEST_DTLS13_FORGE_OVERRUN, inHs ? certificate : key_update,
            WC_NO_ERR_TRACE(INCOMPLETE_DATA)));
#ifndef WOLFSSL_DISABLE_EARLY_SANITY_CHECKS
        EXPECT_TEST(test_dtls13_auth_forgery_fatal(inHs,
            TEST_DTLS13_FORGE_WHOLE, TEST_DTLS13_NO_TYPE,
            WC_NO_ERR_TRACE(SANITY_MSG_E)));
        EXPECT_TEST(test_dtls13_auth_forgery_fatal(inHs,
            TEST_DTLS13_FORGE_WHOLE, client_hello,
            WC_NO_ERR_TRACE(OUT_OF_ORDER_E)));
        EXPECT_TEST(test_dtls13_auth_forgery_fatal(inHs,
            TEST_DTLS13_FORGE_TRAILING, finished,
            WC_NO_ERR_TRACE(OUT_OF_ORDER_E)));
#endif
    }
    /* Not the message the server waits for */
    EXPECT_TEST(test_dtls13_auth_forgery_fatal(1, TEST_DTLS13_FORGE_WHOLE,
        certificate_verify, WC_NO_ERR_TRACE(OUT_OF_ORDER_E)));
    EXPECT_TEST(test_dtls13_auth_forgery_fatal(1, TEST_DTLS13_FORGE_WHOLE,
        encrypted_extensions, WC_NO_ERR_TRACE(SIDE_ERROR)));

#if defined(BUILD_TLS_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_AES_256_GCM_SHA384)
    EXPECT_TEST(test_dtls13_hello_failure_fatal(0));
    EXPECT_TEST(test_dtls13_hello_failure_fatal(1));
#endif

#ifdef WOLFSSL_SCTP
    EXPECT_TEST(test_dtls13_sctp_forgery_fatal(TEST_DTLS13_FORGE_WHOLE,
        encrypted_extensions, WC_NO_ERR_TRACE(OUT_OF_ORDER_E)));
    EXPECT_TEST(test_dtls13_sctp_forgery_fatal(TEST_DTLS13_FORGE_WHOLE,
        key_update, WC_NO_ERR_TRACE(SANITY_MSG_E)));
    EXPECT_TEST(test_dtls13_sctp_forgery_fatal(TEST_DTLS13_FORGE_SHORT,
        server_hello, WC_NO_ERR_TRACE(PARSE_ERROR)));
    EXPECT_TEST(test_dtls13_sctp_forgery_fatal(TEST_DTLS13_FORGE_OVERRUN,
        server_hello, WC_NO_ERR_TRACE(INCOMPLETE_DATA)));
#ifndef WOLFSSL_DISABLE_EARLY_SANITY_CHECKS
    EXPECT_TEST(test_dtls13_sctp_forgery_fatal(TEST_DTLS13_FORGE_TRAILING,
        hello_verify_request, WC_NO_ERR_TRACE(OUT_OF_ORDER_E)));
#endif
#endif
#endif
    return EXPECT_RESULT();
}

/* Which results of DtlsMsgStore() end the connection: a peer whose records
 * authenticate exceeding the receive budget or contradicting what is held.
 * In the clear the same fragments are dropped or replace what is held. */
int test_dtls13_frag_store_fatal(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_DTLS_CH_FRAG)
    /* More than the receive list takes */
    const word32 bigSz = (word32)WOLFSSL_DTLS_RX_MAX_BYTES;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte data[32];
    byte* big = NULL;
    word16 epoch = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(data, 0xAB, sizeof(data));
    ExpectNotNull(big = (byte*)XMALLOC(bigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (big != NULL)
        XMEMSET(big, 0xCD, bigSz);
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* Plaintext could come from anyone: nothing ends the connection. A bad
     * fragment and one with no room are dropped. */
    ExpectIntEQ(DtlsMsgStore(ssl_s, 0, 20, data, 32, no_shake, 0, 16,
        ssl_s->heap), DTLS_MSG_STORE_DROPPED);
    ExpectIntEQ(DtlsMsgStore(ssl_s, 0, 20, big, bigSz, certificate, 0, bigSz,
        ssl_s->heap), DTLS_MSG_STORE_DROPPED);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 0);
    /* One that gives the message held another size replaces it */
    ExpectIntEQ(DtlsMsgStore(ssl_s, 0, 20, data, 32, certificate, 0, 16,
        ssl_s->heap), 0);
    ExpectIntEQ(DtlsMsgStore(ssl_s, 0, 20, data, 24, certificate, 16, 8,
        ssl_s->heap), 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 1);

    /* The records of a peer that finished the handshake authenticate */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    if (EXPECT_SUCCESS()) {
        ExpectIntNE(ssl_s->keys.encryptionOn, 0);
        ExpectIntEQ(w64IsZero(ssl_s->keys.curEpoch64), 0);
        epoch = (word16)w64GetLow32(ssl_s->keys.curEpoch64);
    }
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 0);
    /* A bad fragment is still dropped */
    ExpectIntEQ(DtlsMsgStore(ssl_s, epoch, 20, data, 32, no_shake, 0, 16,
        ssl_s->heap), DTLS_MSG_STORE_DROPPED);
    /* No room: the peer exceeds the budget */
    ExpectIntEQ(DtlsMsgStore(ssl_s, epoch, 20, big, bigSz, certificate, 0,
        bigSz, ssl_s->heap), WC_NO_ERR_TRACE(DTLS_TOO_MANY_FRAGMENTS_E));
    /* A fragment that gives the message held another size: the peer
     * contradicts itself */
    ExpectIntEQ(DtlsMsgStore(ssl_s, epoch, 20, data, 32, certificate, 0, 16,
        ssl_s->heap), 0);
    ExpectIntEQ(DtlsMsgStore(ssl_s, epoch, 20, data, 24, certificate, 16, 8,
        ssl_s->heap), WC_NO_ERR_TRACE(SEQUENCE_ERROR));

    XFREE(big, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_clear() frees the receive list: a reused object starts with no
 * message of the last connection. */
int test_dtls13_clear_frees_rx_list(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && (defined(OPENSSL_EXTRA) || defined(DEBUG_WOLFSSL_VERBOSE) || \
        defined(HAVE_CURL))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte data[16];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(DtlsMsgStore(ssl_s, 0, 3, data, (word32)sizeof(data),
        certificate, 0, 8, ssl_s->heap), 0);
    ExpectNotNull(ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 1);
    ExpectIntGT(ssl_s->dtls_rx_msg_list_bytes, 0);
    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);
    ExpectNull(ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_bytes, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A first fragment with a bad cookie, pooled and checked from its head: an
 * illegal_parameter alert, its entry dropped since holding it would cost
 * other peers' entries, the server still stateless. The genuine fragment
 * then verifies from the pool and the rest completes it. */
int test_dtls13_frag_ch2_bad_cookie_dropped(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    test_dtls13_ch2 t;
    byte bad[TEST_MEMIO_BUF_SZ];
    int isHrr = 0;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, 2, 0), TEST_SUCCESS);

    /* The first fragment with the last byte of the cookie changed */
    XMEMCPY(bad, t.ch, (size_t)t.chSz);
    bad[DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + t.cut - 1] ^= 0x01;
    ExpectIntEQ(test_dtls13_inject_range(&t.test_ctx, bad, t.chSz, 0,
        (word32)t.cut, 0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ch2_read(&t), TEST_SUCCESS);
    ExpectIntGT(t.test_ctx.c_len, DTLS_RECORD_HEADER_SZ + 1);
    ExpectIntEQ(t.test_ctx.c_buff[0], alert);
    ExpectIntEQ(t.test_ctx.c_buff[DTLS_RECORD_HEADER_SZ], alert_fatal);
    ExpectIntEQ(t.test_ctx.c_buff[DTLS_RECORD_HEADER_SZ + 1],
        illegal_parameter);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 0);
    ExpectTrue(test_dtls13_nothing_held(t.ssl_s));
    test_memio_clear_buffer(&t.test_ctx, 1);

    /* The genuine first fragment verifies and the rest completes it */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, t.cut, 1), TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut, t.bodySz - t.cut, 2),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);

    test_dtls13_ch2_free(&t);
#endif
    return EXPECT_RESULT();
}

/* A DTLS 1.2 second ClientHello in two fragments at a DTLS 1.3 server: the
 * first carries the cookie and verifies from the pool, the second completes
 * it in the connection. */
int test_dtls13_frag_ch2_dtls12_cookie(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_CH_FRAG) && !defined(WOLFSSL_NO_TLS12)
    test_dtls13_ch2 t;
    int isHrr = 0;

    /* The first ClientHello gets a HelloVerifyRequest. The second carries the
     * cookie: cut after the compression methods, its first fragment holds
     * everything the cookie check parses. */
    ExpectIntEQ(test_dtls13_ch2_setup(&t, 2, TEST_CH2_DTLS12), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, t.cut, 0), TEST_SUCCESS);
    /* Verified: the server is stateful and holds the fragment */
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectNotNull(t.ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(t.ssl_s)), 0);
    ExpectIntEQ(t.test_ctx.c_len, 0);

    ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut, t.bodySz - t.cut, 1),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);
    ExpectIntEQ(t.ssl_s->version.minor, DTLSv1_2_MINOR);

    test_dtls13_ch2_free(&t);
#endif
    return EXPECT_RESULT();
}

/* The cookie ends in the second of three fragments, delivered in order. The
 * head is checked when the first arrives, a byte short, and again when the
 * second brings that byte: the server turns stateful and the entry moves to
 * its receive list. The third completes the message there. */
int test_dtls13_frag_ch2_cookie_in_second(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    test_dtls13_ch2 t;
    int first = 0;
    int isHrr = 0;
    DtlsChPool* pool = NULL;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, 3, 0), TEST_SUCCESS);
    ExpectNotNull(pool = test_dtls13_ch_pool(t.ssl_s));
    ExpectIntGT(t.cut, 1);
    /* The second fragment is the last byte of the cookie */
    first = t.cut - 1;

    /* The first: held, its head checked and found short */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, first, 0), TEST_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 0);
    ExpectIntEQ(test_dtls13_pool_count(pool), 1);
    ExpectNotNull(test_dtls13_held_for(pool, 3));
    ExpectNull(t.ssl_s->dtls_rx_msg_list);

    /* The second: the head reaches the cookie and verifies. The entry is the
     * connection's now, nothing is answered before the message completes. */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, first, t.cut - first, 1),
        TEST_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(test_dtls13_pool_count(pool), 0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectIntEQ(t.ssl_s->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(t.ssl_s->dtls_rx_msg_list);
    if (t.ssl_s->dtls_rx_msg_list != NULL) {
        ExpectIntEQ(t.ssl_s->dtls_rx_msg_list->bytesReceived, t.cut);
        ExpectIntEQ(t.ssl_s->dtls_rx_msg_list->peer.sz, 0);
    }

    /* The third completes it in the receive list */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut, t.bodySz - t.cut, 2),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectTrue(test_dtls13_nothing_held(t.ssl_s));
    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);

    test_dtls13_ch2_free(&t);
#endif
    return EXPECT_RESULT();
}

/* Four fragments, the cookie in the first: the second and third arrive
 * first and are held without a head, then the first. One head check covers
 * all three, the cookie verifies and the whole entry moves to the
 * connection. The fourth completes it there. */
int test_dtls13_frag_ch2_cookie_frag_out_of_order(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    test_dtls13_ch2 t;
    int third = 0;
    int isHrr = 0;
    DtlsChPool* pool = NULL;
    DtlsMsg* held = NULL;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, 4, 0), TEST_SUCCESS);
    ExpectNotNull(pool = test_dtls13_ch_pool(t.ssl_s));
    /* The bytes past the cookie in three: two go before the first fragment,
     * the last after it */
    ExpectIntGE(t.bodySz - t.cut, 3);
    third = (t.bodySz - t.cut) / 3;

    /* The second and third fragments: held, no head to check */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut + third, third, 2),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut, third, 1), TEST_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 0);
    ExpectIntEQ(test_dtls13_pool_count(pool), 1);
    ExpectNotNull(held = test_dtls13_held_for(pool, 4));
    ExpectIntEQ(held != NULL ? (int)held->bytesReceived : -1, 2 * third);
    ExpectNull(t.ssl_s->dtls_rx_msg_list);

    /* The first: the head spans all three and verifies */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, t.cut, 0), TEST_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(test_dtls13_pool_count(pool), 0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectIntEQ(t.ssl_s->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(t.ssl_s->dtls_rx_msg_list);
    if (t.ssl_s->dtls_rx_msg_list != NULL) {
        ExpectIntEQ(t.ssl_s->dtls_rx_msg_list->bytesReceived,
            t.cut + 2 * third);
        ExpectIntEQ(t.ssl_s->dtls_rx_msg_list->fragBucketListCount, 1);
    }

    /* The fourth completes it in the receive list */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut + 2 * third,
        t.bodySz - t.cut - 2 * third, 3), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectTrue(test_dtls13_nothing_held(t.ssl_s));
    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);

    test_dtls13_ch2_free(&t);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_CH_FRAG
/* Whether the datagram rec is one plaintext ACK record (RFC 9147 Section 7)
 * that lists exactly the n epoch 0 records seqs, in order. *ackSeq is the
 * number of the ACK record itself. */
static int test_dtls13_plain_ack_rec(const byte* rec, int recSz,
        const word32* seqs, int n, word32* ackSeq)
{
    const int listOff = DTLS_RECORD_HEADER_SZ + OPAQUE16_LEN;
    word16 len = 0;
    word32 hi = 0;
    word32 lo = 0;
    int i;

    if (recSz != listOff + n * DTLS13_RN_SIZE)
        return 0;
    /* type, legacy version, epoch 0 and the high bits of the number */
    if (rec[0] != ack || rec[1] != DTLS_MAJOR || rec[2] != DTLSv1_2_MINOR ||
            rec[3] != 0 || rec[4] != 0 || rec[5] != 0 || rec[6] != 0) {
        return 0;
    }
    *ackSeq = test_dtls13_record_seq(rec);
    ato16(rec + DTLS_RECORD_HEADER_SZ - OPAQUE16_LEN, &len);
    if (len != OPAQUE16_LEN + n * DTLS13_RN_SIZE)
        return 0;
    ato16(rec + DTLS_RECORD_HEADER_SZ, &len);
    if (len != n * DTLS13_RN_SIZE)
        return 0;
    for (i = 0; i < n; i++) {
        const byte* rn = rec + listOff + i * DTLS13_RN_SIZE;

        /* epoch */
        ato32(rn, &hi);
        ato32(rn + OPAQUE32_LEN, &lo);
        if (hi != 0 || lo != 0)
            return 0;
        /* sequence number */
        ato32(rn + OPAQUE64_LEN, &hi);
        ato32(rn + OPAQUE64_LEN + OPAQUE32_LEN, &lo);
        if (hi != 0 || lo != seqs[i])
            return 0;
    }
    return 1;
}

/* Whether such an ACK is the only datagram queued for the client */
static int test_dtls13_is_plain_ack(const struct test_memio_ctx* test_ctx,
        const word32* seqs, int n, word32* ackSeq)
{
    const char* msg = NULL;
    int msgSz = 0;

    return test_ctx->c_msg_count == 1 &&
        test_memio_get_message(test_ctx, 1, &msg, &msgSz, 0) == 0 &&
        test_dtls13_plain_ack_rec((const byte*)msg, msgSz, seqs, n, ackSeq);
}

/* A datagram that starts like a DTLS 1.3 unified header, as anyone can send:
 * the server notes it has seen one */
static int test_dtls13_ch2_unified_hdr(test_dtls13_ch2* t)
{
    EXPECT_DECLS;
    byte rec[32];

    XMEMSET(rec, 0x5a, sizeof(rec));
    rec[0] = 0x2f;
    ExpectIntEQ(test_memio_inject_message(&t->test_ctx, 0, (const char*)rec,
        (int)sizeof(rec)), 0);
    ExpectIntEQ(test_dtls13_ch2_read(t), TEST_SUCCESS);
    ExpectIntEQ(t->ssl_s->options.seenUnifiedHdr, 1);
    ExpectIntEQ(t->test_ctx.c_len, 0);
    return EXPECT_RESULT();
}

/* order 0: CH2 in two fragments, the second withheld.
 * order 1: in three, the middle one lost.
 * order 2: in three, the last arrives before the first and the middle one is
 * lost. No record number is kept before the cookie verifies, so the last is
 * not acknowledged. */
static int test_dtls13_frag_ch2_ack_ex(int peerId, int order)
{
    EXPECT_DECLS;
    test_dtls13_ch2 t;
    word32 seqs[2];
    word32 ackSeq = 0;
    int n = 0;
    int mid = 0;
    int held = 0;
    int acceptState = 0;
    int isHrr = 0;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, peerId, 0), TEST_SUCCESS);
    mid = t.cut + (t.bodySz - t.cut) / 2;
    seqs[n++] = t.seq;
    held = t.cut;

    if (order == 2) {
        /* Before the cookie: pooled with a peer address, dropped without.
         * Nothing is noted to acknowledge and no timeout is asked for. */
        ExpectIntEQ(test_dtls13_ch2_deliver(&t, mid, t.bodySz - mid, 2),
            TEST_SUCCESS);
        ExpectIntEQ(t.ssl_s->options.dtlsStateful, 0);
        ExpectNull(t.ssl_s->dtls13Rtx.seenRecords);
        ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(t.ssl_s), 0);
        if (peerId != 0)
            held += t.bodySz - mid;
    }
    /* The first fragment verifies the cookie: stateful, nothing sent yet */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, t.cut, 0), TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(t.ssl_s->options.dtls13ChVerified, 1);
    if (order == 1) {
        ExpectIntEQ(test_dtls13_ch2_deliver(&t, mid, t.bodySz - mid, 2),
            TEST_SUCCESS);
        seqs[n++] = t.seq + 2;
        held += t.bodySz - mid;
    }
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(t.ssl_s->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(t.ssl_s->dtls_rx_msg_list);
    if (t.ssl_s->dtls_rx_msg_list != NULL)
        ExpectIntEQ(t.ssl_s->dtls_rx_msg_list->bytesReceived, held);
    acceptState = t.ssl_s->options.acceptState;

    /* The quick timeout: one ACK for the records of the fragments held */
    ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(t.ssl_s), 1);
    if (order == 0) {
        /* A write that blocks keeps the ACK for the next call */
        test_memio_simulate_want_write(&t.test_ctx, 0, 1);
        ExpectIntEQ(wolfSSL_dtls_got_timeout(t.ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(t.ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_WRITE);
        ExpectIntEQ(t.test_ctx.c_len, 0);
        test_memio_simulate_want_write(&t.test_ctx, 0, 0);
        ExpectIntEQ(wolfSSL_accept(t.ssl_s), WOLFSSL_FATAL_ERROR);
        ExpectIntEQ(wolfSSL_get_error(t.ssl_s, WOLFSSL_FATAL_ERROR),
            WOLFSSL_ERROR_WANT_READ);
    }
    else {
        ExpectIntEQ(wolfSSL_dtls_got_timeout(t.ssl_s), WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(test_dtls13_is_plain_ack(&t.test_ctx, seqs, n, &ackSeq), 1);
    /* Its own record number is past the one of the HRR */
    ExpectIntGT(ackSeq, t.replySeq);
    test_memio_clear_buffer(&t.test_ctx, 1);

    /* The server waits on as it was */
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(t.ssl_s->options.acceptState, acceptState);
    ExpectIntLT(t.ssl_s->options.serverState, SERVER_HELLO_COMPLETE);
    ExpectIntEQ(t.ssl_s->dtls_rx_msg_list_sz, 1);
    if (t.ssl_s->dtls_rx_msg_list != NULL)
        ExpectIntEQ(t.ssl_s->dtls_rx_msg_list->bytesReceived, held);
    /* Acknowledged once: the next timeout sends nothing. A timeout that
     * blocked is still the quick one. */
    ExpectNull(t.ssl_s->dtls13Rtx.seenRecords);
    ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(t.ssl_s), order == 0);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(t.ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);

    /* The rest completes CH2. The ServerHello has a record number past the
     * one of the ACK and the client takes it. */
    if (order == 0) {
        ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut, t.bodySz - t.cut, 1),
            TEST_SUCCESS);
    }
    else {
        ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut, mid - t.cut, 1),
            TEST_SUCCESS);
        /* The last again where it was dropped */
        if (order == 2 && peerId == 0) {
            ExpectIntEQ(test_dtls13_ch2_deliver(&t, mid, t.bodySz - mid, 3),
                TEST_SUCCESS);
        }
    }
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntGT(test_dtls13_record_seq(t.test_ctx.c_buff), ackSeq);
    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);

    test_dtls13_ch2_free(&t);
    return EXPECT_RESULT();
}
#endif

/* A server that holds part of a second ClientHello whose cookie verified
 * acknowledges the records of the fragments it holds on the quick timeout
 * (RFC 9147 Section 7). Without a peer address the first fragment is judged
 * as it arrives; with one it verifies from the pool. */
int test_dtls13_frag_ch2_ack(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    int order;

    for (order = 0; order < 3; order++) {
        ExpectIntEQ(test_dtls13_frag_ch2_ack_ex(0, order), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_frag_ch2_ack_ex(7, order), TEST_SUCCESS);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_DTLS13_CH_FRAG) && defined(WOLFSSL_DTLS_MTU)
static int test_dtls13_frag_ch2_ack_client_ex(int peerId)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte lost[TEST_MEMIO_BUF_SZ];
    int lostSz = (int)sizeof(lost);
    word32 seqs[TEST_MEMIO_MAX_MSGS];
    word32 ackSeq = 0;
    const char* msg = NULL;
    int msgSz = 0;
    int frags = 0;
    int n = 0;
    int isHrr = 0;
    int i;
    char buf[8];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    if (peerId != 0) {
        ExpectIntEQ(test_dtls13_server_peer(ssl_s, &test_ctx, peerId),
            WOLFSSL_SUCCESS);
    }
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);

    /* CH1 and the HRR. The client then fragments CH2 itself: the cookie
     * fits the first fragment. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c, 300), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntGE(frags = test_ctx.s_msg_count, 2);
    ExpectIntLE(frags, TEST_MEMIO_MAX_MSGS);

    /* The second fragment is lost on the way */
    for (i = 0; i < frags && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_memio_get_message(&test_ctx, 0, &msg, &msgSz, i), 0);
        ExpectIntGT(msgSz, DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ);
        if (i != 1 && EXPECT_SUCCESS())
            seqs[n++] = test_dtls13_record_seq((const byte*)msg);
    }
    ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, (char*)lost, &lostSz, 1),
        0);
    ExpectIntEQ(test_memio_drop_message(&test_ctx, 0, 1), 0);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(test_ctx.c_len, 0);

    /* The server's quick timeout acknowledges the others */
    ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(ssl_s), 1);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_is_plain_ack(&test_ctx, seqs, n, &ackSeq), 1);

    /* The client takes the plaintext ACK and resends the lost fragment at
     * once, and only that one, under a new record number */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_ctx.s_msg_count, 1);
    ExpectIntEQ(test_memio_get_message(&test_ctx, 0, &msg, &msgSz, 0), 0);
    ExpectIntEQ(msgSz, lostSz);
    if (EXPECT_SUCCESS()) {
        ExpectBufEQ(msg + DTLS_RECORD_HEADER_SZ, lost + DTLS_RECORD_HEADER_SZ,
            lostSz - DTLS_RECORD_HEADER_SZ);
        ExpectIntGT(test_dtls13_record_seq((const byte*)msg),
            test_dtls13_record_seq(lost));
    }

    /* It completes CH2: ServerHello, handshake, application data */
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntGT(test_dtls13_record_seq(test_ctx.c_buff), ackSeq);
    /* The client's read buffer follows its MTU: room for the server's
     * flight */
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c, 1500), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, "ping", 4), 4);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)), 4);
    ExpectBufEQ(buf, "ping", 4);
    ExpectIntEQ(wolfSSL_write(ssl_s, "pong", 4), 4);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, (int)sizeof(buf)), 4);
    ExpectBufEQ(buf, "pong", 4);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* A client that fragments its second ClientHello and loses one fragment: on
 * the server's ACK it resends that fragment alone, without waiting for its
 * retransmission timer, and the handshake completes. */
int test_dtls13_frag_ch2_ack_client(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_CH_FRAG) && defined(WOLFSSL_DTLS_MTU)
    ExpectIntEQ(test_dtls13_frag_ch2_ack_client_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_ack_client_ex(8), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_ch2_no_ack_stateless_ex(int peerId, int moreAcks)
{
    EXPECT_DECLS;
    test_dtls13_ch2 t;
    int half = 0;
    int mid = 0;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, peerId,
        moreAcks ? TEST_CH2_MORE_ACKS : 0), TEST_SUCCESS);
    half = t.cut / 2;
    mid = t.cut + (t.bodySz - t.cut) / 2;

    /* The last bytes, then a head that ends before the cookie: pooled with
     * a peer address, dropped without, the cookie not verified */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, mid, t.bodySz - mid, 1),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, half, 0), TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 0);
    ExpectIntEQ(t.ssl_s->options.dtls13ChVerified, 0);
    ExpectIntEQ(test_dtls13_pool_count(test_dtls13_ch_pool(t.ssl_s)),
        peerId != 0 ? 1 : 0);
    ExpectNull(t.ssl_s->dtls_rx_msg_list);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    /* Nor does a unified header make the sender a DTLS 1.3 peer */
    ExpectIntEQ(test_dtls13_ch2_unified_hdr(&t), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, mid, t.bodySz - mid, 3),
        TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 0);
    /* Nothing to acknowledge, at once or on a timeout */
    ExpectNull(t.ssl_s->dtls13Rtx.seenRecords);
    ExpectIntEQ(t.ssl_s->dtls13Rtx.sendAcks, 0);
    ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(t.ssl_s), 0);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(t.ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);

    /* A server that verified a cookie and is cleared starts over */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, t.cut, 2), TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(t.ssl_s->options.dtls13ChVerified, 1);
    ExpectIntEQ(wolfSSL_clear(t.ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 0);
    ExpectIntEQ(t.ssl_s->options.dtls13ChVerified, 0);

    test_dtls13_ch2_free(&t);
    return EXPECT_RESULT();
}
#endif

/* A server whose cookie check has not passed acknowledges nothing: not the
 * fragments it pools, not at once with more ACKs on, not on a timeout. */
int test_dtls13_frag_ch2_no_ack_stateless(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    int moreAcks;

    for (moreAcks = 0; moreAcks < 2; moreAcks++) {
        ExpectIntEQ(test_dtls13_frag_ch2_no_ack_stateless_ex(0, moreAcks),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_frag_ch2_no_ack_stateless_ex(9, moreAcks),
            TEST_SUCCESS);
    }
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_DTLS13_CH_FRAG) && !defined(WOLFSSL_NO_TLS12)
/* Whether no record queued for the client is an ACK. For records with the
 * DTLS 1.2 header only. */
static int test_dtls13_no_ack_queued(const struct test_memio_ctx* test_ctx)
{
    int i;

    for (i = 0; i < test_ctx->c_msg_count; i++) {
        const char* msg = NULL;
        int msgSz = 0;
        int off = 0;

        if (test_memio_get_message(test_ctx, 1, &msg, &msgSz, i) != 0)
            return 0;
        while (off + DTLS_RECORD_HEADER_SZ <= msgSz) {
            word16 len;

            if ((byte)msg[off] == ack)
                return 0;
            ato16((const byte*)msg + off + DTLS_RECORD_HEADER_SZ -
                OPAQUE16_LEN, &len);
            off += DTLS_RECORD_HEADER_SZ + len;
        }
        if (off != msgSz)
            return 0;
    }
    return 1;
}

static int test_dtls13_frag_ch2_no_ack_dtls12_ex(int peerId, int moreAcks)
{
    EXPECT_DECLS;
    test_dtls13_ch2 t;
    int mid = 0;
    int rounds = 0;
    int done_c = 0;
    int done_s = 0;
    char buf[8];

    ExpectIntEQ(test_dtls13_ch2_setup(&t, peerId, TEST_CH2_DTLS12 |
        (moreAcks ? TEST_CH2_MORE_ACKS : 0)), TEST_SUCCESS);
    mid = t.cut + (t.bodySz - t.cut) / 2;

    /* The first fragment has the DTLS 1.2 cookie: the server is stateful and
     * has not downgraded yet */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, t.cut, 0), TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(t.ssl_s->options.dtls13ChVerified, 0);
    ExpectIntEQ(t.ssl_s->version.minor, DTLSv1_3_MINOR);
    /* A unified header anyone can send, the last fragment out of order, a
     * timeout, CH1 again under a later record number: no ACK for a peer that
     * does not know them */
    ExpectIntEQ(test_dtls13_ch2_unified_hdr(&t), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, mid, t.bodySz - mid, 2),
        TEST_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(t.ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    if (EXPECT_SUCCESS())
        c32toa(t.seq + 3, t.ch1 + DTLS_RECORD_HEADER_SZ - 6);
    ExpectIntEQ(test_memio_inject_message(&t.test_ctx, 0, (const char*)t.ch1,
        t.ch1Sz), 0);
    ExpectIntEQ(test_dtls13_ch2_read(&t), TEST_SUCCESS);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    ExpectIntEQ(t.ssl_s->dtls13Rtx.sendAcks, 0);

    /* The rest completes CH2. A DTLS 1.2 handshake, application data. */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut, mid - t.cut, 1),
        TEST_SUCCESS);
    ExpectIntGT(t.test_ctx.c_len, 0);
    ExpectIntEQ(test_dtls13_no_ack_queued(&t.test_ctx), 1);
    while ((!done_c || !done_s) && rounds++ < 10 && EXPECT_SUCCESS()) {
        if (!done_c)
            done_c = wolfSSL_connect(t.ssl_c) == WOLFSSL_SUCCESS;
        if (!done_s)
            done_s = wolfSSL_accept(t.ssl_s) == WOLFSSL_SUCCESS;
        ExpectIntEQ(test_dtls13_no_ack_queued(&t.test_ctx), 1);
    }
    ExpectIntEQ(done_c, 1);
    ExpectIntEQ(done_s, 1);
    ExpectIntEQ(t.ssl_s->version.minor, DTLSv1_2_MINOR);
    ExpectIntEQ(wolfSSL_write(t.ssl_c, "ping", 4), 4);
    ExpectIntEQ(wolfSSL_read(t.ssl_s, buf, (int)sizeof(buf)), 4);
    ExpectIntEQ(test_dtls13_no_ack_queued(&t.test_ctx), 1);
    ExpectIntEQ(wolfSSL_write(t.ssl_s, "pong", 4), 4);
    ExpectIntEQ(test_dtls13_no_ack_queued(&t.test_ctx), 1);
    ExpectIntEQ(wolfSSL_read(t.ssl_c, buf, (int)sizeof(buf)), 4);

    test_dtls13_ch2_free(&t);
    return EXPECT_RESULT();
}
#endif

/* A DTLS 1.2 client whose fragmented second ClientHello a downgrading server
 * holds, stateful, is never sent an ACK: not on a timeout, not with more ACKs
 * on, not later in the DTLS 1.2 connection. */
int test_dtls13_frag_ch2_no_ack_dtls12(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_CH_FRAG) && !defined(WOLFSSL_NO_TLS12)
    int moreAcks;

    for (moreAcks = 0; moreAcks < 2; moreAcks++) {
        ExpectIntEQ(test_dtls13_frag_ch2_no_ack_dtls12_ex(0, moreAcks),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_frag_ch2_no_ack_dtls12_ex(10, moreAcks),
            TEST_SUCCESS);
    }
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_CH_FRAG
static int test_dtls13_frag_ch2_ack_more_acks_ex(int peerId)
{
    EXPECT_DECLS;
    test_dtls13_ch2 t;
    word32 seqs[3];
    word32 ackSeq = 0;
    int mid = 0;
    int isHrr = 0;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, peerId, TEST_CH2_MORE_ACKS),
        TEST_SUCCESS);
    mid = t.cut + (t.bodySz - t.cut) / 2;

    /* In order: nothing to say */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, 0, t.cut, 0), TEST_SUCCESS);
    ExpectIntEQ(t.ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(wolfSSL_dtls13_use_quick_timeout(t.ssl_s), 0);
    ExpectIntEQ(t.test_ctx.c_len, 0);
    /* The last fragment before the middle one: acknowledged at once, with
     * the first */
    ExpectIntEQ(test_dtls13_ch2_deliver(&t, mid, t.bodySz - mid, 2),
        TEST_SUCCESS);
    seqs[0] = t.seq;
    seqs[1] = t.seq + 2;
    ExpectIntEQ(test_dtls13_is_plain_ack(&t.test_ctx, seqs, 2, &ackSeq), 1);
    test_memio_clear_buffer(&t.test_ctx, 1);
    /* CH1 again, under a later record number: a retransmission, also
     * acknowledged at once */
    if (EXPECT_SUCCESS())
        c32toa(t.seq + 3, t.ch1 + DTLS_RECORD_HEADER_SZ - 6);
    ExpectIntEQ(test_memio_inject_message(&t.test_ctx, 0, (const char*)t.ch1,
        t.ch1Sz), 0);
    ExpectIntEQ(test_dtls13_ch2_read(&t), TEST_SUCCESS);
    seqs[0] = t.seq + 3;
    ExpectIntEQ(test_dtls13_is_plain_ack(&t.test_ctx, seqs, 1, &ackSeq), 1);
    test_memio_clear_buffer(&t.test_ctx, 1);

    ExpectIntEQ(test_dtls13_ch2_deliver(&t, t.cut, mid - t.cut, 1),
        TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&t.test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntGT(test_dtls13_record_seq(t.test_ctx.c_buff), ackSeq);
    ExpectIntEQ(test_memio_do_handshake(t.ssl_c, t.ssl_s, 10, NULL), 0);

    test_dtls13_ch2_free(&t);
    return EXPECT_RESULT();
}
#endif

/* With more ACKs on, a server that holds part of a verified second
 * ClientHello acknowledges a fragment that arrives out of order at once. */
int test_dtls13_frag_ch2_ack_more_acks(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    ExpectIntEQ(test_dtls13_frag_ch2_ack_more_acks_ex(0), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_frag_ch2_ack_more_acks_ex(11), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* What a client acknowledges before the ServerHello is left as it was: a
 * HelloRetryRequest that arrives again is acknowledged at once and the second
 * ClientHello is resent. */
int test_dtls13_hrr_again_client_ack(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte hrr[TEST_MEMIO_BUF_SZ];
    int hrrSz = (int)sizeof(hrr);
    const char* msg = NULL;
    int msgSz = 0;
    word32 hrrSeq = 0;
    word32 ackSeq = 0;
    int isHrr = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);

    /* CH1, the HRR, CH2, which is lost */
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(test_memio_copy_message(&test_ctx, 1, (char*)hrr, &hrrSz, 0),
        0);
    if (EXPECT_SUCCESS())
        hrrSeq = test_dtls13_record_seq(hrr);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.s_msg_count, 1);
    test_memio_clear_buffer(&test_ctx, 0);

    /* The HRR again: an ACK for its record, then CH2 */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, (const char*)hrr,
        hrrSz), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.s_msg_count, 2);
    ExpectIntEQ(test_memio_get_message(&test_ctx, 0, &msg, &msgSz, 0), 0);
    ExpectIntEQ(test_dtls13_plain_ack_rec((const byte*)msg, msgSz, &hrrSeq, 1,
        &ackSeq), 1);
    ExpectIntEQ(test_memio_get_message(&test_ctx, 0, &msg, &msgSz, 1), 0);
    ExpectIntGT(msgSz, DTLS_RECORD_HEADER_SZ);
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ((byte)msg[0], handshake);
        ExpectIntEQ((byte)msg[DTLS_RECORD_HEADER_SZ], client_hello);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(SINGLE_THREADED)
#define TEST_CH_POOL_THREADS 2
#define TEST_CH_POOL_OPS     5000
/* A quarter held for every peer exceeds the budget, so stores evict */
#define TEST_CH_POOL_PEERS   64
#define TEST_CH_POOL_MSG_SZ  ((TEST_DTLS_RX_UNVERIFIED_LIMIT / 16) & ~3)

static DtlsChPool test_ch_pool_shared;
static int test_ch_pool_bad[TEST_CH_POOL_THREADS];
static int test_ch_pool_out[TEST_CH_POOL_THREADS];
static byte test_ch_pool_data[TEST_CH_POOL_THREADS][TEST_CH_POOL_MSG_SZ];

/* Whether every byte msg holds is peer's: a message never mixes peers */
static int test_ch_pool_msg_ok(const DtlsMsg* msg, byte peer, word32 sz)
{
    const DtlsFragBucket* b;
    word32 i;

    if (msg->sz != sz)
        return 0;
    if (msg->ready) {
        for (i = 0; i < msg->sz; i++) {
            if (msg->fullMsg[i] != (byte)(peer + 1))
                return 0;
        }
        return 1;
    }
    for (b = msg->fragBucketList; b != NULL; b = b->m.m.next) {
        for (i = 0; i < b->m.m.sz; i++) {
            if (b->buf[i] != (byte)(peer + 1))
                return 0;
        }
    }
    return 1;
}

static THREAD_RETURN WOLFSSL_THREAD test_dtls13_ch_pool_worker(void* args)
{
    int tno = ((func_args*)args)->argc;
    word32 rnd = 0x9e3779b9U * (word32)(tno + 1);
    byte peerId = 0;
    byte* data = test_ch_pool_data[tno];
    WOLFSSL_SOCKADDR peer;
    int i;

    peer.sz = 1;
    peer.bufSz = 1;
    peer.sa = &peerId;
    for (i = 0; i < TEST_CH_POOL_OPS; i++) {
        DtlsMsg* msg = NULL;
        word32 op;
        word32 quarter;

        rnd = rnd * 1103515245U + 12345U;
        peerId = (byte)((rnd >> 16) % TEST_CH_POOL_PEERS);
        op = (rnd >> 8) % 256;
        quarter = (rnd >> 24) % 4;
        XMEMSET(data, peerId + 1, TEST_CH_POOL_MSG_SZ);
        if (op == 0) {
            test_dtls13_pool_clear(&test_ch_pool_shared, NULL);
        }
        else if (op < 16) {
            /* Still keyed on its peer */
            msg = test_dtls13_pool_unlink(&test_ch_pool_shared, &peer);
            if (msg != NULL && msg->peer.sz != peer.sz)
                test_ch_pool_bad[tno]++;
        }
        else {
            /* No check: the bytes are no ClientHello */
            (void)wolfssl_local_DtlsChPoolStore(&test_ch_pool_shared, NULL,
                &peer, 1, data, TEST_CH_POOL_MSG_SZ,
                quarter * (TEST_CH_POOL_MSG_SZ / 4), TEST_CH_POOL_MSG_SZ / 4,
                NULL, &msg, NULL, NULL);
            /* Handed over complete and without its key */
            if (msg != NULL && (!msg->ready || msg->peer.sz != 0))
                test_ch_pool_bad[tno]++;
        }
        if (msg != NULL) {
            if (!test_ch_pool_msg_ok(msg, peerId, TEST_CH_POOL_MSG_SZ))
                test_ch_pool_bad[tno]++;
            test_ch_pool_out[tno]++;
            DtlsMsgListDelete(msg, NULL);
        }
    }
    WOLFSSL_RETURN_FROM_THREAD(0);
}
#endif

/* Two threads store into, release from and clear one pool past its budget.
 * Each message that leaves holds one peer's bytes, and the counters agree. */
int test_dtls13_ch_pool_threads(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(SINGLE_THREADED)
    THREAD_TYPE threads[TEST_CH_POOL_THREADS];
    func_args args[TEST_CH_POOL_THREADS];
    int i;

    XMEMSET(args, 0, sizeof(args));
    XMEMSET(test_ch_pool_bad, 0, sizeof(test_ch_pool_bad));
    XMEMSET(test_ch_pool_out, 0, sizeof(test_ch_pool_out));
    ExpectTrue(TEST_CH_POOL_PEERS * TEST_DTLS_MSG_RETAINS(1, 1,
        TEST_CH_POOL_MSG_SZ / 4) > TEST_DTLS_RX_UNVERIFIED_LIMIT);
    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&test_ch_pool_shared), 0);
    if (EXPECT_FAIL())
        return EXPECT_RESULT();
    for (i = 0; i < TEST_CH_POOL_THREADS; i++) {
        args[i].argc = i;
        start_thread(test_dtls13_ch_pool_worker, &args[i], &threads[i]);
    }
    for (i = 0; i < TEST_CH_POOL_THREADS; i++)
        join_thread(threads[i]);
    for (i = 0; i < TEST_CH_POOL_THREADS; i++) {
        ExpectIntEQ(test_ch_pool_bad[i], 0);
        ExpectIntGT(test_ch_pool_out[i], 0);
    }
    ExpectTrue(test_dtls13_pool_ok(&test_ch_pool_shared));
    ExpectIntLE(test_dtls13_pool_count(&test_ch_pool_shared),
        TEST_CH_POOL_PEERS);
    wolfssl_local_DtlsChPoolFree(&test_ch_pool_shared, NULL);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_DTLS13_CH_FRAG) && !defined(SINGLE_THREADED)
#define TEST_CH_HS_THREADS 2
#define TEST_CH_HS_ROUNDS  12

/* The buffers of one handshake, too big for a thread's stack */
typedef struct test_dtls13_ch_hs_bufs {
    struct test_memio_ctx t;
    byte ch[TEST_MEMIO_BUF_SZ];
    byte frag[TEST_MEMIO_BUF_SZ];
} test_dtls13_ch_hs_bufs;

static WOLFSSL_CTX* test_ch_hs_ctx_s;
static WOLFSSL_CTX* test_ch_hs_ctx_c[TEST_CH_HS_THREADS];
static int test_ch_hs_fail[TEST_CH_HS_THREADS];

/* One handshake whose ClientHello the pool holds. mode 0: the first one in
 * three pieces. 1: the second, cookie past the first. 2: the second, first
 * piece last. */
static int test_dtls13_ch_hs_one(WOLFSSL_CTX* ctx_c, WOLFSSL_CTX* ctx_s,
        test_dtls13_ch_hs_bufs* b, int peerId, int mode)
{
    EXPECT_DECLS;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    const int hdrSz = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    const char hello[] = "hello pool";
    char reply[sizeof(hello)];
    int group = WOLFSSL_ECC_SECP256R1;
    int chSz = (int)sizeof(b->ch);
    int cookieEnd = 0;
    int fragSz = 0;
    int isHrr = 0;

    XMEMSET(&b->t, 0, sizeof(b->t));
    /* The contexts are shared: only objects are made and freed here */
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    if (EXPECT_SUCCESS()) {
        wolfSSL_SetIOReadCtx(ssl_c, &b->t);
        wolfSSL_SetIOWriteCtx(ssl_c, &b->t);
    }
    ExpectIntEQ(test_dtls13_server_peer(ssl_s, &b->t, peerId),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);

    if (mode == 0) {
        ExpectIntEQ(test_dtls13_take_ch(&b->t, ssl_c, b->ch, &chSz),
            TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_inject_fragmented(&b->t, b->ch, chSz,
            (chSz - hdrSz + 2) / 3), 3);
        ExpectIntEQ(test_dtls13_server_read_all(&b->t, ssl_s), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&b->t, &isHrr), 1);
        ExpectIntEQ(isHrr, 1);
    }
    else {
        /* CH1, HRR with cookie, CH2 */
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&b->t, &isHrr), 1);
        ExpectIntEQ(isHrr, 1);
        ExpectIntEQ(test_dtls13_take_ch(&b->t, ssl_c, b->ch, &chSz),
            TEST_SUCCESS);
        if (mode == 1) {
            /* Pieces shorter than what precedes the extensions */
            ExpectIntGE(test_dtls13_inject_fragmented(&b->t, b->ch, chSz, 40),
                3);
        }
        else {
            ExpectIntGT(cookieEnd = test_dtls13_ch_cookie_end(b->ch, chSz),
                0);
            ExpectIntLT(cookieEnd, chSz - hdrSz);
            ExpectIntGT(fragSz = test_dtls_frag_range(b->ch, chSz,
                (word32)cookieEnd, (word32)(chSz - hdrSz - cookieEnd), 1,
                b->frag, (int)sizeof(b->frag)), 0);
            ExpectIntEQ(test_memio_inject_message(&b->t, 0,
                (const char*)b->frag, fragSz), 0);
            ExpectIntGT(fragSz = test_dtls_frag_range(b->ch, chSz, 0,
                (word32)cookieEnd, 0, b->frag, (int)sizeof(b->frag)), 0);
            ExpectIntEQ(test_memio_inject_message(&b->t, 0,
                (const char*)b->frag, fragSz), 0);
        }
        ExpectIntEQ(test_dtls13_server_read_all(&b->t, ssl_s), TEST_SUCCESS);
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&b->t, &isHrr), 1);
        ExpectIntEQ(isHrr, 0);
    }
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, hello, (int)sizeof(hello)),
        (int)sizeof(hello));
    ExpectIntEQ(wolfSSL_read(ssl_s, reply, (int)sizeof(reply)),
        (int)sizeof(hello));
    ExpectIntEQ(wolfSSL_write(ssl_s, reply, (int)sizeof(reply)),
        (int)sizeof(reply));
    ExpectIntEQ(wolfSSL_read(ssl_c, reply, (int)sizeof(reply)),
        (int)sizeof(hello));
    ExpectBufEQ(reply, hello, sizeof(hello));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    return EXPECT_RESULT();
}

static THREAD_RETURN WOLFSSL_THREAD test_dtls13_ch_hs_worker(void* args)
{
    int tno = ((func_args*)args)->argc;
    test_dtls13_ch_hs_bufs* b;
    int r;

    b = (test_dtls13_ch_hs_bufs*)XMALLOC(sizeof(*b), NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (b == NULL)
        test_ch_hs_fail[tno]++;
    for (r = 0; b != NULL && r < TEST_CH_HS_ROUNDS; r++) {
        /* A new peer each round, so no round meets another's entry */
        if (test_dtls13_ch_hs_one(test_ch_hs_ctx_c[tno], test_ch_hs_ctx_s, b,
                (tno + 1) * 1000 + r, r % 3) != TEST_SUCCESS)
            test_ch_hs_fail[tno]++;
    }
    XFREE(b, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#if defined(HAVE_ECC) && defined(FP_ECC) && defined(HAVE_THREAD_LS)
    wc_ecc_fp_free();  /* free per thread cache */
#endif
    WOLFSSL_RETURN_FROM_THREAD(0);
}
#endif

/* Two threads run full handshakes through servers of one context, whose pool
 * holds every ClientHello on the way, in each way it can */
int test_dtls13_ch_pool_handshake_threads(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_CH_FRAG) && !defined(SINGLE_THREADED)
    THREAD_TYPE threads[TEST_CH_HS_THREADS];
    func_args args[TEST_CH_HS_THREADS];
    struct test_memio_ctx t;
    test_dtls13_ch_hs_bufs* b = NULL;
    int i;

    XMEMSET(&t, 0, sizeof(t));
    XMEMSET(args, 0, sizeof(args));
    XMEMSET(test_ch_hs_fail, 0, sizeof(test_ch_hs_fail));
    test_ch_hs_ctx_s = NULL;
    for (i = 0; i < TEST_CH_HS_THREADS; i++) {
        test_ch_hs_ctx_c[i] = NULL;
        ExpectIntEQ(test_memio_setup(&t, &test_ch_hs_ctx_c[i],
            &test_ch_hs_ctx_s, NULL, NULL, wolfDTLSv1_3_client_method,
            wolfDTLSv1_3_server_method), 0);
    }
    /* One handshake first: wolfCrypt sets its CPU feature flags on first use
     * without a lock */
    ExpectNotNull(b = (test_dtls13_ch_hs_bufs*)XMALLOC(sizeof(*b), NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(test_dtls13_ch_hs_one(test_ch_hs_ctx_c[0],
            test_ch_hs_ctx_s, b, 1, 0), TEST_SUCCESS);
    }
    XFREE(b, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (EXPECT_SUCCESS()) {
        for (i = 0; i < TEST_CH_HS_THREADS; i++) {
            args[i].argc = i;
            start_thread(test_dtls13_ch_hs_worker, &args[i], &threads[i]);
        }
        for (i = 0; i < TEST_CH_HS_THREADS; i++)
            join_thread(threads[i]);
    }
    for (i = 0; i < TEST_CH_HS_THREADS; i++)
        ExpectIntEQ(test_ch_hs_fail[i], 0);
    ExpectNotNull(test_ch_hs_ctx_s);
    if (test_ch_hs_ctx_s != NULL) {
        ExpectIntEQ(test_dtls13_pool_count(&test_ch_hs_ctx_s->dtlsChPool), 0);
        ExpectTrue(test_dtls13_pool_ok(&test_ch_hs_ctx_s->dtlsChPool));
    }

    for (i = 0; i < TEST_CH_HS_THREADS; i++) {
        wolfSSL_CTX_free(test_ch_hs_ctx_c[i]);
        test_ch_hs_ctx_c[i] = NULL;
    }
    wolfSSL_CTX_free(test_ch_hs_ctx_s);
    test_ch_hs_ctx_s = NULL;
#endif
    return EXPECT_RESULT();
}

/* Listener c1 sends a HelloRetryRequest and the whole second ClientHello
 * reaches a later listener c2, which completes it with the context's secret,
 * generated or set, and not with one of its own. */
int test_dtls13_ctx_cookie_secret_handoff(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_COOKIE
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    struct test_memio_ctx t;
    int mode;

    for (mode = 0; mode < 3 && EXPECT_SUCCESS(); mode++) {
        XMEMSET(&t, 0, sizeof(t));
        ExpectIntEQ(test_memio_setup(&t, &ctx_c, &ctx_s, NULL, NULL,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        ExpectIntEQ(test_dtls13_cs_handoff(ctx_c, ctx_s, mode), TEST_SUCCESS);
        wolfSSL_CTX_free(ctx_c);
        ctx_c = NULL;
        wolfSSL_CTX_free(ctx_s);
        ctx_s = NULL;
    }
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_DTLS13_COOKIE) && \
    (defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA))
/* Whether s makes cookies of type type with the key context secret secret,
 * sz bytes, gives */
static int test_dtls13_cs_pri_is(const WOLFSSL* s, int type,
        const byte* secret, word32 sz)
{
    byte key[CTX_COOKIE_KEY_SZ];
    CookieSecrets cs;
    int ok;

    if (s == NULL || test_dtls_ctx_cookie_key(secret, sz, type, key) != 0)
        return 0;
    if (wolfssl_local_CookieSecretGet(s, type, &cs) != 0)
        return 0;
    ok = cs.priSz == sizeof(key) && XMEMCMP(cs.pri, key, sizeof(key)) == 0;
    wolfssl_local_CookieSecretsClear(&cs);
    return ok;
}

/* A new client of ctx_c on memio t sends its first ClientHello to server s,
 * which answers with a HelloRetryRequest, and then its second ClientHello. */
static int test_dtls13_cs_to_ch2(WOLFSSL_CTX* ctx_c, WOLFSSL* s,
        struct test_memio_ctx* t, WOLFSSL** ssl_c)
{
    EXPECT_DECLS;
    int group = WOLFSSL_ECC_SECP256R1;
    int isHrr = 0;

    XMEMSET(t, 0, sizeof(*t));
    ExpectNotNull(*ssl_c = wolfSSL_new(ctx_c));
    ExpectIntEQ(wolfSSL_set_groups(*ssl_c, &group, 1), WOLFSSL_SUCCESS);
    wolfSSL_SetIOReadCtx(*ssl_c, t);
    wolfSSL_SetIOWriteCtx(*ssl_c, t);
    ExpectIntEQ(test_dtls13_server_peer(s, t, 2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_connect(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(s), -1);
    ExpectIntEQ(wolfSSL_get_error(s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_dtls13_reply_is_server_hello(t, &isHrr), 1);
    ExpectIntEQ(isHrr, 1);
    ExpectIntEQ(wolfSSL_connect(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    return EXPECT_RESULT();
}

/* Server s handles the second ClientHello of ssl_c on memio t. ok: the
 * handshake completes, else a fatal illegal_parameter alert */
static int test_dtls13_cs_ch2_at(WOLFSSL* ssl_c, WOLFSSL* s,
        struct test_memio_ctx* t, int ok)
{
    EXPECT_DECLS;
    WOLFSSL_ALERT_HISTORY h;

    XMEMSET(&h, 0, sizeof(h));
    ExpectIntEQ(test_dtls13_server_peer(s, t, 2), WOLFSSL_SUCCESS);
    if (ok) {
        ExpectIntEQ(test_memio_do_handshake(ssl_c, s, 10, NULL), 0);
    }
    else {
        ExpectIntNE(test_memio_do_handshake(ssl_c, s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h), WOLFSSL_SUCCESS);
        ExpectIntEQ(h.last_rx.code, illegal_parameter);
    }
    return EXPECT_RESULT();
}
#endif

#if defined(TEST_DTLS13_COOKIE) && \
    (defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA)) && defined(HAVE_SNI)
typedef struct test_dtls13_cs_sni_arg {
    WOLFSSL_CTX* next;   /* the context the object moves to */
    WOLFSSL_CTX* rotate; /* the context whose secret is changed */
    const byte* secret;  /* mode 2: the new secret of rotate */
    word32 secretSz;
    int mode;
    int calls;
    int bad;
} test_dtls13_cs_sni_arg;

/* Runs after the cookie verified. mode 0: move to another context and rotate
 * the old one's secret twice. 1: move and ask for the context's DTLS 1.2
 * secret. 2: set a new secret on the context and ask for its 1.2 secret. */
static int test_dtls13_cs_sni_cb(WOLFSSL* ssl, int* ad, void* arg)
{
    test_dtls13_cs_sni_arg* a = (test_dtls13_cs_sni_arg*)arg;

    (void)ad;
    if (a->calls++ != 0)
        return 0;
    if (a->mode != 2 && wolfSSL_set_SSL_CTX(ssl, a->next) != a->next)
        a->bad++;
    if (a->mode == 0) {
        if (wolfSSL_CTX_rotate_cookie_secret(a->rotate, NULL, 0) !=
                WOLFSSL_SUCCESS)
            a->bad++;
        if (wolfSSL_CTX_rotate_cookie_secret(a->rotate, NULL, 0) !=
                WOLFSSL_SUCCESS)
            a->bad++;
    }
    if (a->mode == 2 && wolfSSL_CTX_set_cookie_secret(a->rotate,
            a->secret, a->secretSz) != WOLFSSL_SUCCESS)
        a->bad++;
    if (a->mode != 0 && wolfSSL_DTLS_SetCookieSecret(ssl, NULL, 0) != 0)
        a->bad++;
    return 0;
}
#endif

/* wolfSSL_set_SSL_CTX(): an object uses the new context's secret from then
 * on, and the move gives the context one when it has none. A move that cannot
 * give it one fails and changes nothing. The SNI callback runs after the
 * cookie check, so it may move the object and change secrets freely. */
int test_dtls13_ctx_cookie_secret_set_ssl_ctx(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_COOKIE) && \
    (defined(OPENSSL_ALL) || defined(OPENSSL_EXTRA))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s1 = NULL, *ctx_s2 = NULL, *ctx_s3 = NULL;
    WOLFSSL_CTX *ctx_s4 = NULL;
    WOLFSSL *ssl_c = NULL, *c1 = NULL, *x = NULL;
    struct test_memio_ctx t;
    byte p1[32];
    byte p2[32];
    int refOld = 0;
    int refNew = 0;
#ifdef HAVE_SNI
    test_dtls13_cs_sni_arg arg;
    int group = WOLFSSL_ECC_SECP256R1;
    int mode;
    const char* name = "www.wolfssl.com";
    byte p3[32];
#endif

    XMEMSET(&t, 0, sizeof(t));
    XMEMSET(p1, 0x11, sizeof(p1));
    XMEMSET(p2, 0x22, sizeof(p2));
#ifdef HAVE_SNI
    XMEMSET(p3, 0x33, sizeof(p3));
#endif
    ExpectIntEQ(test_memio_setup(&t, &ctx_c, &ctx_s1, NULL, NULL,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_setup(&t, NULL, &ctx_s2, NULL, NULL, NULL,
        wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_setup(&t, NULL, &ctx_s3, NULL, NULL, NULL,
        wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s1, p1, sizeof(p1)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s2, p2, sizeof(p2)),
        WOLFSSL_SUCCESS);

    /* (a) The move changes the secret the object uses at once */
    ExpectNotNull(c1 = wolfSSL_new(ctx_s1));
    ExpectTrue(test_dtls13_cs_pri_is(c1, CTX_COOKIE_HRR, p1, sizeof(p1)));
    ExpectPtrEq(wolfSSL_set_SSL_CTX(c1, ctx_s2), ctx_s2);
    ExpectTrue(test_dtls13_cs_pri_is(c1, CTX_COOKIE_HRR, p2, sizeof(p2)));
    ExpectIntEQ(test_dtls13_cs_to_ch2(ctx_c, c1, &t, &ssl_c), TEST_SUCCESS);
    ExpectNotNull(x = wolfSSL_new(ctx_s2));
    ExpectIntEQ(test_dtls13_cs_ch2_at(ssl_c, x, &t, 1), TEST_SUCCESS);
    wolfSSL_free(x);
    x = NULL;
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    /* A server of the old context rejects its cookies */
    ExpectIntEQ(test_dtls13_cs_to_ch2(ctx_c, c1, &t, &ssl_c), TEST_SUCCESS);
    ExpectNotNull(x = wolfSSL_new(ctx_s1));
    ExpectIntEQ(test_dtls13_cs_ch2_at(ssl_c, x, &t, 0), TEST_SUCCESS);
    wolfSSL_free(x);
    x = NULL;
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(c1);
    c1 = NULL;

    /* (b) A context without a secret gets one when a server moves to it */
    ExpectIntEQ(ctx_s3->cookieSecret.keySz[0], 0);
    ExpectNotNull(c1 = wolfSSL_new(ctx_s1));
    ExpectPtrEq(wolfSSL_set_SSL_CTX(c1, ctx_s3), ctx_s3);
    ExpectIntEQ(ctx_s3->cookieSecret.keySz[0], CTX_COOKIE_KEY_SZ);
    ExpectFalse(test_dtls13_cs_pri_is(c1, CTX_COOKIE_HRR, p1, sizeof(p1)));
    ExpectIntEQ(test_dtls13_cs_to_ch2(ctx_c, c1, &t, &ssl_c), TEST_SUCCESS);
    ExpectNotNull(x = wolfSSL_new(ctx_s3));
    ExpectIntEQ(test_dtls13_cs_ch2_at(ssl_c, x, &t, 1), TEST_SUCCESS);
    wolfSSL_free(x);
    x = NULL;
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    ExpectIntEQ(test_dtls13_cs_to_ch2(ctx_c, c1, &t, &ssl_c), TEST_SUCCESS);
    ExpectNotNull(x = wolfSSL_new(ctx_s1));
    ExpectIntEQ(test_dtls13_cs_ch2_at(ssl_c, x, &t, 0), TEST_SUCCESS);
    wolfSSL_free(x);
    x = NULL;
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(c1);
    c1 = NULL;

#ifdef HAVE_SNI
    /* (c) */
    wolfSSL_CTX_set_servername_callback(ctx_s1, test_dtls13_cs_sni_cb);
    ExpectIntEQ(wolfSSL_CTX_set_servername_arg(ctx_s1, &arg),
        WOLFSSL_SUCCESS);
    for (mode = 0; mode < 3 && EXPECT_SUCCESS(); mode++) {
        XMEMSET(&arg, 0, sizeof(arg));
        arg.next = ctx_s2;
        arg.rotate = ctx_s1;
        arg.secret = p3;
        arg.secretSz = sizeof(p3);
        arg.mode = mode;
        ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s1, p1, sizeof(p1)),
            WOLFSSL_SUCCESS);
        XMEMSET(&t, 0, sizeof(t));
        ExpectNotNull(c1 = wolfSSL_new(ctx_s1));
        ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_UseSNI(ssl_c, WOLFSSL_SNI_HOST_NAME, name,
            (word16)XSTRLEN(name)), WOLFSSL_SUCCESS);
        wolfSSL_SetIOReadCtx(ssl_c, &t);
        wolfSSL_SetIOWriteCtx(ssl_c, &t);
        ExpectIntEQ(test_dtls13_server_peer(c1, &t, 2), WOLFSSL_SUCCESS);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, c1, 10, NULL), 0);
        ExpectIntGE(arg.calls, 1);
        ExpectIntEQ(arg.bad, 0);
        ExpectPtrEq(c1->ctx, (mode == 2) ? ctx_s1 : ctx_s2);
        /* The secrets are the current context's */
        ExpectTrue(test_dtls13_cs_pri_is(c1, CTX_COOKIE_HRR,
            (mode == 2) ? p3 : p2, sizeof(p2)));
        ExpectTrue(test_dtls13_cs_pri_is(c1, CTX_COOKIE_DTLS12,
            (mode == 2) ? p3 : p2, sizeof(p2)));
        ExpectNull(c1->buffers.dtlsCookieSecret.buffer);
        wolfSSL_free(ssl_c);
        ssl_c = NULL;
        wolfSSL_free(c1);
        c1 = NULL;
    }
#endif

    /* (d) A client context cannot hold a secret: a server that needs one is
     * not moved, and stays as it was */
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s1, p1, sizeof(p1)),
        WOLFSSL_SUCCESS);
    ExpectNotNull(c1 = wolfSSL_new(ctx_s1));
    if (EXPECT_SUCCESS()) {
        refOld = wolfSSL_RefWithMutexCur(ctx_s1->ref);
        refNew = wolfSSL_RefWithMutexCur(ctx_c->ref);
    }
    ExpectNull(wolfSSL_set_SSL_CTX(c1, ctx_c));
    ExpectNotNull(c1);
    ExpectPtrEq(c1->ctx, ctx_s1);
    ExpectIntEQ(wolfSSL_RefWithMutexCur(ctx_s1->ref), refOld);
    ExpectIntEQ(wolfSSL_RefWithMutexCur(ctx_c->ref), refNew);
    ExpectTrue(test_dtls13_cs_pri_is(c1, CTX_COOKIE_HRR, p1, sizeof(p1)));
    ExpectIntEQ(test_dtls13_cs_to_ch2(ctx_c, c1, &t, &ssl_c), TEST_SUCCESS);
    ExpectNotNull(x = wolfSSL_new(ctx_s1));
    ExpectIntEQ(test_dtls13_cs_ch2_at(ssl_c, x, &t, 1), TEST_SUCCESS);
    wolfSSL_free(x);
    x = NULL;
    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(c1);
    c1 = NULL;

    /* (e) A server with its own secrets does not need the context's: the
     * move leaves a context without a secret without one */
    ExpectIntEQ(test_memio_setup(&t, NULL, &ctx_s4, NULL, NULL, NULL,
        wolfDTLSv1_3_server_method), 0);
    ExpectNotNull(c1 = wolfSSL_new(ctx_s1));
    ExpectIntEQ(wolfSSL_DTLS_SetCookieSecret(c1, p1, sizeof(p1)), 0);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(c1, p2, sizeof(p2)), WOLFSSL_SUCCESS);
    ExpectPtrEq(wolfSSL_set_SSL_CTX(c1, ctx_s4), ctx_s4);
    ExpectNotNull(ctx_s4);
    ExpectIntEQ(ctx_s4->cookieSecret.keySz[0], 0);
    ExpectTrue(test_dtls_cs_resolves(c1, CTX_COOKIE_DTLS12, p1, sizeof(p1),
        NULL, 0));
    ExpectTrue(test_dtls_cs_resolves(c1, CTX_COOKIE_HRR, p2, sizeof(p2),
        NULL, 0));
    wolfSSL_free(c1);
    c1 = NULL;

    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s1);
    wolfSSL_CTX_free(ctx_s2);
    wolfSSL_CTX_free(ctx_s3);
    wolfSSL_CTX_free(ctx_s4);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_DTLS13_COOKIE) && !defined(SINGLE_THREADED)
#define TEST_CS_THREADS 2
#define TEST_CS_ROUNDS  20

static WOLFSSL_CTX* test_cs_ctx_c;
static WOLFSSL_CTX* test_cs_ctx_s;
static struct test_memio_ctx test_cs_memio[TEST_CS_THREADS];
static int test_cs_ok[TEST_CS_THREADS];
static int test_cs_bad[TEST_CS_THREADS];
static int test_cs_rot_bad;
static int test_cs_rotations;
static wolfSSL_Mutex test_cs_mutex;
static int test_cs_started;
static int test_cs_done;
static byte test_cs_a[32];
static byte test_cs_b[32];
/* The keys A and B give: [A, B][cookie type] */
static byte test_cs_key[2][2][CTX_COOKIE_KEY_SZ];

static int test_cs_get(const int* flag)
{
    int v = 0;

    if (wc_LockMutex(&test_cs_mutex) == 0) {
        v = *flag;
        wc_UnLockMutex(&test_cs_mutex);
    }
    return v;
}

static void test_cs_set(int* flag)
{
    if (wc_LockMutex(&test_cs_mutex) == 0) {
        *flag = 1;
        wc_UnLockMutex(&test_cs_mutex);
    }
}

static THREAD_RETURN WOLFSSL_THREAD test_dtls13_cs_rotator(void* args)
{
    (void)args;
    test_cs_set(&test_cs_started);
    do {
        if (wolfSSL_CTX_rotate_cookie_secret(test_cs_ctx_s, test_cs_a,
                sizeof(test_cs_a)) != WOLFSSL_SUCCESS)
            test_cs_rot_bad++;
        if (wolfSSL_CTX_rotate_cookie_secret(test_cs_ctx_s, test_cs_b,
                sizeof(test_cs_b)) != WOLFSSL_SUCCESS)
            test_cs_rot_bad++;
        test_cs_rotations += 2;
        /* Yield between rounds: a rotator that never blocks starves the
         * workers wherever threads are scheduled one at a time, as under
         * valgrind. */
        XSLEEP_MS(1);
    } while (!test_cs_get(&test_cs_done));
    WOLFSSL_RETURN_FROM_THREAD(0);
}

/* A long-lived listener c1 sends each client a HelloRetryRequest. The second
 * ClientHello goes to a new listener c2. */
static THREAD_RETURN WOLFSSL_THREAD test_dtls13_cs_worker(void* args)
{
    int tno = ((func_args*)args)->argc;
    struct test_memio_ctx* t = &test_cs_memio[tno];
    int group = WOLFSSL_ECC_SECP256R1;
    WOLFSSL* c1 = wolfSSL_new(test_cs_ctx_s);
    int round;

    for (round = 0; round < TEST_CS_ROUNDS; round++) {
        WOLFSSL* ssl_c = NULL;
        WOLFSSL* c2 = NULL;
        int peer = tno * 100 + round;
        int ok = 0;

        XMEMSET(t, 0, sizeof(*t));
        ssl_c = wolfSSL_new(test_cs_ctx_c);
        if (c1 != NULL && ssl_c != NULL &&
                wolfSSL_set_groups(ssl_c, &group, 1) == WOLFSSL_SUCCESS) {
            wolfSSL_SetIOReadCtx(ssl_c, t);
            wolfSSL_SetIOWriteCtx(ssl_c, t);
            if (test_dtls13_server_peer(c1, t, peer) == WOLFSSL_SUCCESS &&
                    wolfSSL_connect(ssl_c) == -1 &&
                    wolfSSL_get_error(ssl_c, -1) == WOLFSSL_ERROR_WANT_READ &&
                    wolfSSL_accept(c1) == -1 &&
                    wolfSSL_get_error(c1, -1) == WOLFSSL_ERROR_WANT_READ &&
                    !c1->options.dtlsStateful &&
                    wolfSSL_connect(ssl_c) == -1 &&
                    wolfSSL_get_error(ssl_c, -1) == WOLFSSL_ERROR_WANT_READ) {
                c2 = wolfSSL_new(test_cs_ctx_s);
            }
        }
        if (c2 != NULL &&
                test_dtls13_server_peer(c2, t, peer) == WOLFSSL_SUCCESS) {
            ok = test_memio_do_handshake(ssl_c, c2, 10, NULL) == 0;
        }
        if (ok)
            test_cs_ok[tno]++;
        else
            test_cs_bad[tno]++;
        wolfSSL_free(c2);
        wolfSSL_free(ssl_c);
    }
    wolfSSL_free(c1);
#if defined(HAVE_ECC) && defined(FP_ECC) && defined(HAVE_THREAD_LS)
    wc_ecc_fp_free();  /* free per thread cache */
#endif
    WOLFSSL_RETURN_FROM_THREAD(0);
}
#endif

/* One thread rotates the secret between A and B while two hand clients from
 * long-lived listeners to new ones. Every check sees A and B: all complete. */
int test_dtls13_ctx_cookie_secret_threads(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_COOKIE) && !defined(SINGLE_THREADED)
    THREAD_TYPE rotator;
    THREAD_TYPE workers[TEST_CS_THREADS];
    func_args rotArgs;
    func_args args[TEST_CS_THREADS];
    int i;

    XMEMSET(&rotArgs, 0, sizeof(rotArgs));
    XMEMSET(args, 0, sizeof(args));
    XMEMSET(test_cs_ok, 0, sizeof(test_cs_ok));
    XMEMSET(test_cs_bad, 0, sizeof(test_cs_bad));
    XMEMSET(test_cs_a, 0xA1, sizeof(test_cs_a));
    XMEMSET(test_cs_b, 0xB2, sizeof(test_cs_b));
    for (i = 0; i < 2; i++) {
        ExpectIntEQ(test_dtls_ctx_cookie_key(test_cs_a, sizeof(test_cs_a), i,
            test_cs_key[0][i]), 0);
        ExpectIntEQ(test_dtls_ctx_cookie_key(test_cs_b, sizeof(test_cs_b), i,
            test_cs_key[1][i]), 0);
    }
    test_cs_rot_bad = 0;
    test_cs_rotations = 0;
    test_cs_started = 0;
    test_cs_done = 0;
    test_cs_ctx_c = NULL;
    test_cs_ctx_s = NULL;
    ExpectIntEQ(test_memio_setup(&test_cs_memio[0], &test_cs_ctx_c,
        &test_cs_ctx_s, NULL, NULL, wolfDTLSv1_3_client_method,
        wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(test_cs_ctx_s,
        test_cs_a, sizeof(test_cs_a)), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(test_cs_ctx_s,
        test_cs_b, sizeof(test_cs_b)), WOLFSSL_SUCCESS);
    /* One hand-off on this thread first: it sets up what the library makes
     * lazily on first use, such as the default session ticket key */
    ExpectIntEQ(test_dtls13_cs_handoff(test_cs_ctx_c, test_cs_ctx_s, 0),
        TEST_SUCCESS);
    ExpectIntEQ(wc_InitMutex(&test_cs_mutex), 0);
    if (EXPECT_SUCCESS()) {
        start_thread(test_dtls13_cs_rotator, &rotArgs, &rotator);
        while (!test_cs_get(&test_cs_started))
            XSLEEP_MS(1);
        for (i = 0; i < TEST_CS_THREADS; i++) {
            args[i].argc = i;
            start_thread(test_dtls13_cs_worker, &args[i], &workers[i]);
        }
        for (i = 0; i < TEST_CS_THREADS; i++)
            join_thread(workers[i]);
        test_cs_set(&test_cs_done);
        join_thread(rotator);
        ExpectIntEQ(wc_FreeMutex(&test_cs_mutex), 0);

        for (i = 0; i < TEST_CS_THREADS; i++) {
            ExpectIntEQ(test_cs_bad[i], 0);
            ExpectIntEQ(test_cs_ok[i], TEST_CS_ROUNDS);
        }
        ExpectIntEQ(test_cs_rot_bad, 0);
        ExpectIntGE(test_cs_rotations, 2);
        /* Each loop of the rotator ends with B as the primary */
        ExpectIntEQ(test_cs_ctx_s->cookieSecret.keySz[0], CTX_COOKIE_KEY_SZ);
        ExpectIntEQ(test_cs_ctx_s->cookieSecret.keySz[1], CTX_COOKIE_KEY_SZ);
        ExpectBufEQ(test_cs_ctx_s->cookieSecret.hvrKey[0],
            test_cs_key[1][CTX_COOKIE_DTLS12], CTX_COOKIE_KEY_SZ);
        ExpectBufEQ(test_cs_ctx_s->cookieSecret.hrrKey[0],
            test_cs_key[1][CTX_COOKIE_HRR], CTX_COOKIE_KEY_SZ);
        ExpectBufEQ(test_cs_ctx_s->cookieSecret.hvrKey[1],
            test_cs_key[0][CTX_COOKIE_DTLS12], CTX_COOKIE_KEY_SZ);
        ExpectBufEQ(test_cs_ctx_s->cookieSecret.hrrKey[1],
            test_cs_key[0][CTX_COOKIE_HRR], CTX_COOKIE_KEY_SZ);
    }
    wolfSSL_CTX_free(test_cs_ctx_c);
    wolfSSL_CTX_free(test_cs_ctx_s);
    test_cs_ctx_c = NULL;
    test_cs_ctx_s = NULL;
#endif
    return EXPECT_RESULT();
}

/* A server given no secret issued its HelloRetryRequest under the one the
 * context generated. An application secret set by rotation keeps that cookie
 * valid; one set outright does not. */
int test_dtls13_ctx_cookie_secret_after_random(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_COOKIE
    int rotate;

    for (rotate = 1; rotate >= 0 && EXPECT_SUCCESS(); rotate--) {
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx t;
        WOLFSSL_ALERT_HISTORY h;
        int group = WOLFSSL_ECC_SECP256R1;
        int isHrr = 0;
        byte p[32];

        XMEMSET(&t, 0, sizeof(t));
        XMEMSET(&h, 0, sizeof(h));
        XMEMSET(p, 0x11, sizeof(p));
        ExpectIntEQ(test_memio_setup(&t, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
        ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, NULL, 0), WOLFSSL_SUCCESS);
        ExpectNull(ssl_s->buffers.tls13CookieSecret.buffer);
        ExpectIntEQ(ctx_s->cookieSecret.keySz[0], CTX_COOKIE_KEY_SZ);
        ExpectIntEQ(test_dtls13_server_peer(ssl_s, &t, 2), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);

        /* The HelloRetryRequest cookie is made under the generated secret */
        ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(test_dtls13_reply_is_server_hello(&t, &isHrr), 1);
        ExpectIntEQ(isHrr, 1);

        if (rotate) {
            ExpectIntEQ(wolfSSL_CTX_rotate_cookie_secret(ctx_s, p, sizeof(p)),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }
        else {
            ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, p, sizeof(p)),
                WOLFSSL_SUCCESS);
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            ExpectIntEQ(wolfSSL_get_alert_history(ssl_c, &h),
                WOLFSSL_SUCCESS);
            ExpectIntEQ(h.last_rx.code, illegal_parameter);
        }

        wolfSSL_free(ssl_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_CTX_free(ctx_s);
    }
#endif
    return EXPECT_RESULT();
}

/* A HelloVerifyRequest cookie must not pass as a HelloRetryRequest cookie.
 * Their MAC inputs can be lined up: an attacker's HVR cookie for a ClientHello
 * ending in the victim's address replays as the victim's HRR cookie. */
int test_dtls13_ctx_cookie_secret_no_splice(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_COOKIE) && !defined(NO_SHA256) && \
    !defined(WOLFSSL_NO_TLS12)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx t;
    int group = WOLFSSL_ECC_SECP256R1;
    /* As cookie data: hash length 2, hash, TLS_AES_128_GCM_SHA256,
     * secp256r1 */
    byte a[28] = { 2, 0x5a, 0x5a, 0x13, 0x01, 0x00, 0x17 };
    byte v[28];
    byte rnd[RAN_LEN];
    byte hvrCh[DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE16_LEN + RAN_LEN + 1 + 1 + OPAQUE16_LEN + 1 + sizeof(v)];
    /* The issue time leads the HelloVerifyRequest cookie, and the MAC is cut
     * to make room for it: the rest is left zero here */
    byte ts[OPAQUE32_LEN];
    byte mac[WC_SHA256_DIGEST_SIZE];
    word32 macSz = sizeof(mac) - sizeof(ts);
    byte ch[TEST_MEMIO_BUF_SZ];
    byte* p;
    word32 chSz = 0;
    word32 idx = 0;
    word32 len = 0;
    word32 extSz;
    word32 cookieSz;
    word16 len16 = 0;

    XMEMSET(&t, 0, sizeof(t));
    XMEMSET(v, 0x56, sizeof(v));
    XMEMSET(rnd, 0x52, sizeof(rnd));
    XMEMSET(ts, 0, sizeof(ts));
    XMEMSET(mac, 0, sizeof(mac));
    ExpectIntEQ(test_memio_setup(&t, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_cookie_secret(ctx_s, NULL, 0),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_send_hrr_cookie(ssl_s, NULL, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);

    /* A ClientHello without supported_versions from a: empty session id and
     * cipher suites, v as the compression list */
    p = hvrCh;
    *p++ = handshake;
    *p++ = DTLS_MAJOR;
    *p++ = DTLSv1_2_MINOR;
    XMEMSET(p, 0, 8);
    p += 8;
    c16toa((word16)(sizeof(hvrCh) - DTLS_RECORD_HEADER_SZ), p);
    p += OPAQUE16_LEN;
    *p++ = client_hello;
    c32to24((word32)(sizeof(hvrCh) - DTLS_RECORD_HEADER_SZ -
        DTLS_HANDSHAKE_HEADER_SZ), p);
    p += OPAQUE24_LEN;
    XMEMSET(p, 0, OPAQUE16_LEN + OPAQUE24_LEN);
    p += OPAQUE16_LEN + OPAQUE24_LEN;
    c32to24((word32)(sizeof(hvrCh) - DTLS_RECORD_HEADER_SZ -
        DTLS_HANDSHAKE_HEADER_SZ), p);
    p += OPAQUE24_LEN;
    *p++ = DTLS_MAJOR;
    *p++ = DTLSv1_2_MINOR;
    XMEMCPY(p, rnd, RAN_LEN);
    p += RAN_LEN;
    *p++ = 0;
    *p++ = 0;
    c16toa(0, p);
    p += OPAQUE16_LEN;
    *p++ = (byte)sizeof(v);
    XMEMCPY(p, v, sizeof(v));

    wolfSSL_SetIOReadCtx(ssl_s, &t);
    wolfSSL_SetIOWriteCtx(ssl_s, &t);
    ExpectIntEQ(wolfSSL_dtls_set_peer(ssl_s, a, sizeof(a)), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_inject_message(&t, 0, (const char*)hvrCh,
        sizeof(hvrCh)), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    idx = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ + OPAQUE16_LEN;
    ExpectIntGE(t.c_len, idx + 1 + sizeof(ts) + macSz);
    ExpectIntEQ(t.c_buff[0], handshake);
    ExpectIntEQ(t.c_buff[DTLS_RECORD_HEADER_SZ], hello_verify_request);
    ExpectIntEQ(t.c_buff[idx], sizeof(ts) + macSz);
    if (EXPECT_SUCCESS()) {
        XMEMCPY(ts, t.c_buff + idx + 1, sizeof(ts));
        XMEMCPY(mac, t.c_buff + idx + 1 + sizeof(ts), macSz);
    }
    test_memio_clear_buffer(&t, 1);

    /* A real first ClientHello, given the spliced cookie: the time first,
     * as the HelloVerifyRequest MAC took it */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    cookieSz = sizeof(ts) + sizeof(a) + OPAQUE16_LEN + RAN_LEN + sizeof(mac);
    extSz = HELLO_EXT_TYPE_SZ + OPAQUE16_LEN + OPAQUE16_LEN + cookieSz;
    ExpectIntLE(t.s_len + extSz, sizeof(ch));
    if (EXPECT_SUCCESS()) {
        chSz = (word32)t.s_len;
        XMEMCPY(ch, t.s_buff, chSz);
        ato16(ch + DTLS_RECORD_HEADER_SZ - OPAQUE16_LEN, &len16);
        ato24(ch + DTLS_RECORD_HEADER_SZ + 1, &len);
    }
    test_memio_clear_buffer(&t, 0);
    /* One unfragmented message in one record */
    ExpectIntEQ(len16, chSz - DTLS_RECORD_HEADER_SZ);
    ExpectIntEQ(len, chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ);
    if (EXPECT_SUCCESS()) {
        idx = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
            OPAQUE16_LEN + RAN_LEN;
        idx += 1 + ch[idx];                              /* session id */
        idx += 1 + ch[idx];                              /* cookie */
        idx += OPAQUE16_LEN + ((word32)ch[idx] << 8 | ch[idx + 1]); /* suites */
        idx += 1 + ch[idx];                              /* compression */
    }
    ExpectIntLE(idx + OPAQUE16_LEN, chSz);
    if (EXPECT_SUCCESS()) {
        /* Insert the cookie extension first */
        ato16(ch + idx, &len16);
        c16toa((word16)(len16 + extSz), ch + idx);
        idx += OPAQUE16_LEN;
        XMEMMOVE(ch + idx + extSz, ch + idx, chSz - idx);
        p = ch + idx;
        c16toa(TLSX_COOKIE, p);
        p += HELLO_EXT_TYPE_SZ;
        c16toa((word16)(OPAQUE16_LEN + cookieSz), p);
        p += OPAQUE16_LEN;
        c16toa((word16)cookieSz, p);
        p += OPAQUE16_LEN;
        XMEMCPY(p, ts, sizeof(ts));
        p += sizeof(ts);
        XMEMCPY(p, a, sizeof(a));
        p += sizeof(a);
        *p++ = DTLS_MAJOR;
        *p++ = DTLSv1_2_MINOR;
        XMEMCPY(p, rnd, RAN_LEN);
        p += RAN_LEN;
        XMEMCPY(p, mac, sizeof(mac));
        chSz += extSz;
        c16toa((word16)(chSz - DTLS_RECORD_HEADER_SZ),
            ch + DTLS_RECORD_HEADER_SZ - OPAQUE16_LEN);
        c32to24(chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ,
            ch + DTLS_RECORD_HEADER_SZ + 1);
        c32to24(chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ,
            ch + DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ -
            OPAQUE24_LEN);
    }

    /* Sent as v: the server must not take it */
    ExpectIntEQ(wolfSSL_dtls_set_peer(ssl_s, v, sizeof(v)), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_inject_message(&t, 0, (const char*)ch, (int)chSz),
        0);
    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl_s->options.dtlsStateful, 0);
    ExpectFalse(t.c_len > DTLS_RECORD_HEADER_SZ && t.c_buff[0] == handshake &&
        t.c_buff[DTLS_RECORD_HEADER_SZ] == server_hello);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_CH_FRAG
/* plantedFirst: the planted fragment is held when the genuine ClientHello
 * arrives. Otherwise it arrives after the first genuine fragment, which goes
 * with the message it replaces and is sent again. */
static int test_dtls13_frag_ch1_no_cookie_conflict_ex(int plantedFirst)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int group = WOLFSSL_ECC_SECP256R1;
    byte ch[TEST_MEMIO_BUF_SZ];
    int chSz = (int)sizeof(ch);
    byte frag[TEST_MEMIO_BUF_SZ];
    byte data[4];
    byte buf[8];
    int fragSz = 0;
    int piece = 0;
    int isHrr = 1;
    word32 msgLen = 0;
    word32 recSeq = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, &group, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_take_ch(&test_ctx, ssl_c, ch, &chSz),
        TEST_SUCCESS);
    piece = (chSz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ + 2) / 3;

    if (!plantedFirst) {
        ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, piece, 0), 1);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
            TEST_SUCCESS);
        ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
        ExpectNotNull(ssl_s->dtls_rx_msg_list);
        ExpectIntEQ(test_dtls13_pool_count(&ctx_s->dtlsChPool), 0);
    }

    /* A fragment of a ClientHello one byte longer */
    ExpectIntGT(fragSz = test_dtls13_frag_record(ch, chSz, piece, 1, frag,
        (int)sizeof(frag)), 0);
    if (EXPECT_SUCCESS()) {
        ato24(frag + DTLS_RECORD_HEADER_SZ + 1, &msgLen);
        c32to24(msgLen + 1, frag + DTLS_RECORD_HEADER_SZ + 1);
        /* A record number of its own */
        ato32(frag + DTLS_RECORD_HEADER_SZ - 6, &recSeq);
        c32toa(recSeq + 10, frag + DTLS_RECORD_HEADER_SZ - 6);
    }
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)frag,
        fragSz), 0);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    ExpectIntEQ(test_ctx.c_len, 0);
    /* It is the message held now */
    ExpectIntEQ(ssl_s->options.dtlsStateful, 1);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 1);
    ExpectNotNull(ssl_s->dtls_rx_msg_list);
    if (ssl_s->dtls_rx_msg_list != NULL)
        ExpectIntEQ(ssl_s->dtls_rx_msg_list->sz, msgLen + 1);

    /* The genuine fragments replace it */
    if (plantedFirst)
        ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, piece, 0), 1);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, piece, 1), 1);
    ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, piece, 2), 1);
    ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s), TEST_SUCCESS);
    if (!plantedFirst) {
        /* The first fragment went with the message replaced: again */
        ExpectIntEQ(test_ctx.c_len, 0);
        ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 1);
        ExpectNotNull(ssl_s->dtls_rx_msg_list);
        if (ssl_s->dtls_rx_msg_list != NULL)
            ExpectIntEQ(ssl_s->dtls_rx_msg_list->sz, msgLen);
        ExpectIntEQ(ssl_s->dtls_rx_msg_list_bytes,
            wolfssl_local_DtlsMsgListRetainedBytes(ssl_s->dtls_rx_msg_list));
        ExpectIntEQ(test_dtls13_inject_frag(&test_ctx, ch, chSz, piece, 0), 1);
        ExpectIntEQ(test_dtls13_server_read_all(&test_ctx, ssl_s),
            TEST_SUCCESS);
    }
    ExpectIntEQ(test_dtls13_reply_is_server_hello(&test_ctx, &isHrr), 1);
    ExpectIntEQ(isHrr, 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_bytes, 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_sz, 0);
    ExpectIntEQ(ssl_s->dtls_rx_msg_list_bytes, 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, data, (int)sizeof(data)),
        (int)sizeof(data));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, (int)sizeof(buf)),
        (int)sizeof(data));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

/* Cookie exchange off: the server is stateful from the start and holds
 * plaintext ClientHello fragments. A planted fragment of a ClientHello of
 * another length does not block the genuine one: the newest wins. */
int test_dtls13_frag_ch1_no_cookie_conflict(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    EXPECT_TEST(test_dtls13_frag_ch1_no_cookie_conflict_ex(1));
    EXPECT_TEST(test_dtls13_frag_ch1_no_cookie_conflict_ex(0));
#endif
    return EXPECT_RESULT();
}

/* Direct pool coverage avoids record parsing and cookie generation masking
 * admission, LRU, completion and ownership regressions. */
int test_dtls13_ch_pool_unit(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    DtlsChPool pool;
    byte* data = NULL;
    byte peerBuf[16];
    byte alt[8];
    WOLFSSL_SOCKADDR peer;
    WOLFSSL_SOCKADDR none;
    DtlsMsg* current = NULL;
    DtlsMsg* other = NULL;
    DtlsMsg* done = NULL;
    DtlsMsg* h = NULL;
    size_t base = TEST_DTLS_MSG_RETAINS(sizeof(peerBuf), 1, 0);
    /* The largest ClientHello the pool takes */
    word32 len = (word32)(TEST_DTLS_RX_UNVERIFIED_LIMIT -
        TEST_DTLS_CH_POOL_FIXED(sizeof(peerBuf)));
    size_t bytes;
    int i;

    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&pool), 0);
    ExpectNotNull(data = (byte*)XMALLOC(TEST_DTLS_RX_UNVERIFIED_LIMIT, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_FAIL()) {
        wolfssl_local_DtlsChPoolFree(&pool, NULL);
        return EXPECT_RESULT();
    }
    XMEMSET(data, 0x5a, TEST_DTLS_RX_UNVERIFIED_LIMIT);
    XMEMSET(peerBuf, 0x01, sizeof(peerBuf));
    peer.sz = sizeof(peerBuf);
    peer.bufSz = sizeof(peerBuf);
    peer.sa = peerBuf;
    XMEMSET(&none, 0, sizeof(none));

    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(NULL, NULL, &peer, 0, data, len,
        0, 1, NULL, &done, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, NULL, 0, data, len,
        0, 1, NULL, &done, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 0, data,
        4, 3, 2, NULL, &done, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectNull(done);

    /* The peer copy is counted */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 0, data, len,
        0, 1, NULL, &done, NULL, NULL), 0);
    ExpectNull(done);
    ExpectNotNull(current = test_dtls13_pool_head(&pool));
    ExpectIntEQ(current != NULL ? (int)current->peer.bufSz : 0,
        sizeof(peerBuf));
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), base + 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    /* Capacity remains allocated even if the logical address gets shorter */
    if (EXPECT_SUCCESS())
        current->peer.sz = 1;
    ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(current), base + 1);
    if (EXPECT_SUCCESS())
        current->peer.sz = sizeof(peerBuf);
    /* A second peer goes after the first */
    peerBuf[0] = 2;
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 0, data, len,
        0, 1, NULL, &done, NULL, NULL), 0);
    ExpectNotNull(other = test_dtls13_pool_next(&pool, current));
    bytes = 2 * (base + 1);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), bytes);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* An empty peer is no key, and a whole message is never held */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &none, 0, data, len,
        0, 1, NULL, &done, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 0, data,
        4, 0, 4, NULL, &done, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectNull(done);
    ExpectPtrEq(test_dtls13_pool_head(&pool), current);
    ExpectPtrEq(test_dtls13_pool_next(&pool, current), other);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), bytes);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* An impossible completed CH must not evict the current entry or another
     * one. */
    peerBuf[0] = 3;
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 0, data,
        len + 1, 0, 1, NULL, &done, NULL, NULL),
        DTLS_MSG_STORE_DROPPED);
    peerBuf[0] = 1;
    ExpectNull(done);
    ExpectPtrEq(test_dtls13_pool_head(&pool), current);
    ExpectPtrEq(test_dtls13_pool_next(&pool, current), other);
    ExpectIntEQ(current != NULL ? (int)current->bytesReceived : 0, 1);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), bytes);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* A duplicate does not refresh; new bytes do, partial overlaps too */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 0, data, len,
        0, 1, NULL, &done, NULL, NULL), 0);
    ExpectPtrEq(test_dtls13_pool_head(&pool), current);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 0, data, len,
        0, 2, NULL, &done, NULL, NULL), 0);
    ExpectPtrEq(test_dtls13_pool_head(&pool), other);
    ExpectPtrEq(test_dtls13_pool_next(&pool, other), current);
    ExpectNull(test_dtls13_pool_next(&pool, current));
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), bytes + 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    /* Refresh other, making current the oldest again */
    peerBuf[0] = 2;
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 0, data, len,
        1, 1, NULL, &done, NULL, NULL), 0);
    ExpectPtrEq(test_dtls13_pool_head(&pool), current);
    /* A third peer holds half of the largest */
    peerBuf[0] = 3;
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 0, data, len,
        0, len / 2, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 3);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* Completing the oldest, to the largest the pool holds, evicts both other
     * entries, never the one extended. The completed message leaves without
     * its peer. */
    peerBuf[0] = 1;
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 0, data, len,
        2, len - 2, NULL, &done, NULL, NULL), 0);
    ExpectPtrEq(done, current);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 0);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), 0);
    ExpectNull(test_dtls13_pool_head(&pool));
    ExpectNotNull(done);
    if (done != NULL) {
        ExpectIntEQ(done->ready, 1);
        ExpectIntEQ(done->peer.sz, 0);
        ExpectNull(done->peer.sa);
        ExpectNull(done->next);
        ExpectNull(done->prev);
        ExpectBufEQ(done->fullMsg, data, len);
        ExpectIntEQ(wolfssl_local_DtlsMsgListRetainedBytes(done),
            base - sizeof(peerBuf) + len);
    }
    DtlsMsgListDelete(done, NULL);
    done = NULL;

    /* One entry per peer, the newest: another message, or a fragment
     * contradicting the one held, replaces it */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 0, data,
        4, 0, 1, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        4, 0, 1, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    h = test_dtls13_pool_head(&pool);
    ExpectIntEQ(h != NULL ? (int)h->seq : -1, 1);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        5, 1, 1, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    h = test_dtls13_pool_head(&pool);
    ExpectIntEQ(h != NULL ? (int)h->sz : -1, 5);
    h = test_dtls13_pool_head(&pool);
    ExpectIntEQ(h != NULL ? (int)h->bytesReceived : -1, 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    ExpectNull(done);

    /* A fragment whose bytes differ from those it overlaps replaces the
     * entry too. Agreeing and disjoint fragments merge. */
    XMEMSET(alt, 0xa5, sizeof(alt));
    peerBuf[0] = 2;
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        8, 0, 1, NULL, &done, NULL, NULL), 0);
    peerBuf[0] = 1;
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        8, 0, 2, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        8, 1, 1, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, alt,
        8, 2, 2, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectNotNull(current = test_dtls13_pool_next(&pool,
        test_dtls13_pool_head(&pool)));
    ExpectIntEQ(current != NULL ? (int)current->bytesReceived : -1, 4);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        8, 3, 2, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectNotNull(current = test_dtls13_pool_next(&pool,
        test_dtls13_pool_head(&pool)));
    ExpectIntEQ(current != NULL ? (int)current->bytesReceived : -1, 2);
    ExpectIntEQ(current != NULL && current->fragBucketList != NULL ?
        (int)current->fragBucketList->m.m.offset : -1, 3);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    /* Every bucket the fragment spans is compared: [4,7) agrees with [3,5)
     * but not with [6,7), so it replaces the entry */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        8, 6, 1, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(current != NULL ? (int)current->fragBucketListCount : -1, 2);
    XMEMSET(alt, 0x5a, 6);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1,
        alt + 4, 8, 4, 3, NULL, &done, NULL, NULL), 0);
    ExpectNull(done);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectNotNull(current = test_dtls13_pool_next(&pool,
        test_dtls13_pool_head(&pool)));
    ExpectIntEQ(current != NULL ? (int)current->bytesReceived : -1, 3);
    ExpectIntEQ(current != NULL && current->fragBucketList != NULL ?
        (int)current->fragBucketList->m.m.offset : -1, 4);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    /* The message it completes is all its own */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, alt,
        8, 0, 4, NULL, &done, NULL, NULL), 0);
    ExpectNull(done);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1,
        alt + 7, 8, 7, 1, NULL, &done, NULL, NULL), 0);
    ExpectNotNull(done);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    if (done != NULL) {
        ExpectIntEQ(done->ready, 1);
        ExpectBufEQ(done->fullMsg, alt, 8);
    }
    DtlsMsgListDelete(done, NULL);
    done = NULL;
    peerBuf[0] = 2;
    ExpectNotNull(test_dtls13_pool_head(&pool));
    h = test_dtls13_pool_head(&pool);
    ExpectIntEQ(h != NULL ? (int)h->bytesReceived : -1, 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* A fragment opening one more gap than DTLS_FRAG_POOL_SZ is dropped, as
     * in the receive list; one touching what is held is taken */
    test_dtls13_pool_clear(&pool, NULL);
    peerBuf[0] = 1;
    for (i = 0; i < DTLS_FRAG_POOL_SZ && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
            2 * DTLS_FRAG_POOL_SZ + 2, 2 * i, 1, NULL, &done, NULL, NULL),
            0);
    }
    ExpectNotNull(current = test_dtls13_pool_head(&pool));
    ExpectIntEQ(current != NULL ? (int)current->fragBucketListCount : -1,
        DTLS_FRAG_POOL_SZ);
    bytes = test_dtls13_pool_bytes(&pool);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        2 * DTLS_FRAG_POOL_SZ + 2, 2 * DTLS_FRAG_POOL_SZ, 1, NULL, &done, NULL,
        NULL),
        DTLS_MSG_STORE_DROPPED);
    ExpectPtrEq(test_dtls13_pool_head(&pool), current);
    ExpectIntEQ(current != NULL ? (int)current->fragBucketListCount : -1,
        DTLS_FRAG_POOL_SZ);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), bytes);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        2 * DTLS_FRAG_POOL_SZ + 2, 2 * DTLS_FRAG_POOL_SZ - 1, 1, NULL, &done,
        NULL, NULL), 0);
    ExpectIntEQ(current != NULL ? (int)current->fragBucketListCount : -1,
        DTLS_FRAG_POOL_SZ);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        2 * DTLS_FRAG_POOL_SZ + 2, 1, 1, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(current != NULL ? (int)current->fragBucketListCount : -1,
        DTLS_FRAG_POOL_SZ - 1);
    ExpectNull(done);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* Clear */
    test_dtls13_pool_clear(&pool, NULL);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 0);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), 0);
    ExpectNull(test_dtls13_pool_head(&pool));

#if !defined(WOLFSSL_STATIC_MEMORY) && !defined(XMALLOC_USER) && \
    !defined(WOLFSSL_HEAP_TEST)
    /* For a caller with another heap the completed message is rebuilt */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        4, 0, 2, (void*)&pool, &done, NULL, NULL), 0);
    ExpectNull(done);
    ExpectNotNull(current = test_dtls13_pool_head(&pool));
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        4, 2, 2, (void*)&pool, &done, NULL, NULL), 0);
    ExpectNotNull(done);
    ExpectPtrNE(done, current);
    if (done != NULL) {
        ExpectIntEQ(done->ready, 1);
        ExpectIntEQ(done->type, client_hello);
        ExpectIntEQ(done->seq, 1);
        ExpectIntEQ(done->bytesReceived, 4);
        ExpectIntEQ(done->peer.sz, 0);
        ExpectBufEQ(done->fullMsg, data, 4);
    }
    DtlsMsgListDelete(done, (void*)&pool);
    done = NULL;
#endif
    ExpectIntEQ(test_dtls13_pool_count(&pool), 0);

    /* Free leaves nothing, and the pool can be set up again */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        4, 0, 1, NULL, &done, NULL, NULL), 0);
    wolfssl_local_DtlsChPoolFree(&pool, NULL);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 0);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&pool), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
        4, 0, 1, NULL, &done, NULL, NULL), 0);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    wolfssl_local_DtlsChPoolFree(&pool, NULL);
    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* The head check: the contiguous bytes from offset 0, checked in place
 * whenever they grow. Bytes that are no ClientHello keep the entry, whatever
 * the fragments. A completed message leaves ready. */
int test_dtls13_ch_pool_head_check(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl = NULL;
    struct test_memio_ctx test_ctx;
    DtlsChPool pool;
    byte peerBuf[4];
    WOLFSSL_SOCKADDR peer;
    byte data[256];
    DtlsMsg* out = NULL;
    DtlsMsg* cur = NULL;
    byte isTls13 = 0;
    word32 sz = (word32)sizeof(data);
    word32 i;

    for (i = 0; i < sz; i++)
        data[i] = (byte)i;
    XMEMSET(peerBuf, 0x09, sizeof(peerBuf));
    peer.sa = peerBuf;
    peer.sz = peer.bufSz = (unsigned int)sizeof(peerBuf);
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx, &ssl_c, &ssl,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&pool), 0);

    /* A check needs somewhere to hand an entry and its version */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data, sz,
        0, 1, NULL, NULL, ssl, &isTls13), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data, sz,
        0, 1, NULL, &out, ssl, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(test_dtls13_pool_count(&pool), 0);

    /* A fragment past the start leaves no head */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data + 8,
        sz, 8, 4, NULL, &out, ssl, &isTls13), 0);
    ExpectNull(out);
    ExpectNotNull(cur = test_dtls13_pool_head(&pool));

    /* The head from its first byte, a duplicate, and the fragment that
     * closes the gap so the head takes in the bytes held past it */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data, sz,
        0, 1, NULL, &out, ssl, &isTls13), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data + 1,
        sz, 1, 3, NULL, &out, ssl, &isTls13), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data, sz,
        0, 3, NULL, &out, ssl, &isTls13), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data + 4,
        sz, 4, 4, NULL, &out, ssl, &isTls13), 0);
    ExpectNull(out);
    ExpectPtrEq(test_dtls13_pool_head(&pool), cur);
    ExpectIntEQ(cur != NULL ? (int)cur->bytesReceived : -1, 12);
    ExpectIntEQ(cur != NULL ? (int)cur->fragBucketListCount : -1, 1);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* The rest byte by byte: the entry stays, then the whole message leaves,
     * ready and unchecked */
    for (i = 12; i < sz && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1,
            data + i, sz, i, 1, NULL, &out, ssl, &isTls13), 0);
        ExpectIntEQ(test_dtls13_pool_count(&pool), i + 1 < sz ? 1 : 0);
        ExpectIntEQ(out != NULL, i + 1 == sz);
    }
    ExpectNotNull(out);
    ExpectIntEQ(out != NULL ? out->ready : 0, 1);
    DtlsMsgListDelete(out, NULL);
    out = NULL;

    wolfssl_local_DtlsChPoolFree(&pool, NULL);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_DTLS13_CH_FRAG
/* A pool with another peer's entry, whose head check will not run */
static int test_dtls13_head_pool_setup(DtlsChPool* pool, const byte* data,
        word32 sz)
{
    EXPECT_DECLS;

    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(pool), 0);
    ExpectIntEQ(test_dtls13_pool_put(pool, 0x77, data, sz, 0, 8), 0);
    ExpectIntEQ(test_dtls13_pool_count(pool), 1);
    return EXPECT_RESULT();
}
#endif

/* A head the server's check verifies: the entry leaves the pool in that same
 * store, not ready, unlinked and no longer counted, without its peer key and
 * holding every fragment, the ones past the head included. On another heap
 * it is rebuilt bucket by bucket. */
int test_dtls13_ch_pool_head_verified(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    test_dtls13_ch2 t;
    /* The body of the second ClientHello */
    byte* ch2 = t.ch + DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    DtlsChPool pool;
    byte peerBuf[4];
    WOLFSSL_SOCKADDR peer;
    DtlsMsg* out = NULL;
    DtlsMsg* cur = NULL;
    void* outHeap = NULL;
    byte isTls13 = 0;
    word32 sz = 0;
    word32 cut = 0;

#if !defined(WOLFSSL_STATIC_MEMORY) && !defined(XMALLOC_USER) && \
    !defined(WOLFSSL_HEAP_TEST)
    /* Any other hint makes the store rebuild what it hands over */
    outHeap = (void*)&pool;
#endif

    ExpectIntEQ(test_dtls13_ch2_setup(&t, 2, 0), TEST_SUCCESS);
    sz = (word32)t.bodySz;
    cut = (word32)t.cut;
    XMEMSET(peerBuf, 0x0a, sizeof(peerBuf));
    peer.sa = peerBuf;
    peer.sz = peer.bufSz = (unsigned int)sizeof(peerBuf);
    ExpectIntEQ(test_dtls13_head_pool_setup(&pool, ch2, sz), TEST_SUCCESS);

    /* The bytes past the cookie, short of it by one: held, no head */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1,
        ch2 + cut + 1, sz, cut + 1, sz - cut - 1, outHeap, &out, t.ssl_s,
        &isTls13), 0);
    ExpectNull(out);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectNotNull(cur = test_dtls13_pool_next(&pool,
        test_dtls13_pool_head(&pool)));

    /* The head up to the cookie verifies, the gap after it still open */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, ch2, sz, 0,
        cut, outHeap, &out, t.ssl_s, &isTls13), 0);
    ExpectNotNull(out);
    ExpectIntEQ(isTls13, 1);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    ExpectIntEQ(test_dtls13_pool_bytes(&pool),
        wolfssl_local_DtlsMsgListRetainedBytes(test_dtls13_pool_head(&pool)));
    if (out != NULL) {
        /* The entry itself on the pool's heap, a copy on another */
        ExpectIntEQ(out == cur, outHeap == NULL);
        ExpectIntEQ(out->ready, 0);
        ExpectIntEQ(out->sz, sz);
        ExpectIntEQ(out->type, client_hello);
        ExpectIntEQ(out->seq, 1);
        ExpectIntEQ(out->bytesReceived, sz - 1);
        ExpectIntEQ(out->fragBucketListCount, 2);
        ExpectNull(out->next);
        ExpectNull(out->prev);
        ExpectIntEQ(out->peer.sz, 0);
        ExpectNull(out->peer.sa);
        ExpectNotNull(out->fragBucketList);
        if (out->fragBucketList != NULL) {
            ExpectIntEQ(out->fragBucketList->m.m.sz, cut);
            ExpectBufEQ(out->fragBucketList->buf, ch2, cut);
            ExpectNotNull(out->fragBucketList->m.m.next);
        }
        if (out->fragBucketList != NULL &&
                out->fragBucketList->m.m.next != NULL) {
            ExpectIntEQ(out->fragBucketList->m.m.next->m.m.offset, cut + 1);
            ExpectBufEQ(out->fragBucketList->m.m.next->buf, ch2 + cut + 1,
                sz - cut - 1);
        }
    }
    DtlsMsgListDelete(out, outHeap);
    out = NULL;

    /* The peer starts over in the pool and the same head verifies again */
    isTls13 = 0;
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, ch2, sz, 0,
        cut, NULL, &out, t.ssl_s, &isTls13), 0);
    ExpectNotNull(out);
    ExpectIntEQ(isTls13, 1);
    ExpectIntEQ(out != NULL ? out->ready : -1, 0);
    ExpectIntEQ(out != NULL ? (int)out->bytesReceived : -1, (int)cut);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    DtlsMsgListDelete(out, NULL);
    out = NULL;

    wolfssl_local_DtlsChPoolFree(&pool, NULL);
    test_dtls13_ch2_free(&t);
#endif
    return EXPECT_RESULT();
}

/* A head whose cookie fails the server's check: the entry is freed in that
 * same store, which returns INVALID_PARAMETER, and the peer may start over */
int test_dtls13_ch_pool_head_bad_cookie(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    test_dtls13_ch2 t;
    /* The body of the second ClientHello */
    byte* ch2 = t.ch + DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    DtlsChPool pool;
    byte peerBuf[4];
    WOLFSSL_SOCKADDR peer;
    DtlsMsg* out = NULL;
    byte isTls13 = 0;
    word32 sz = 0;
    word32 cut = 0;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, 2, 0), TEST_SUCCESS);
    sz = (word32)t.bodySz;
    cut = (word32)t.cut;
    /* The last byte of the cookie changed */
    if (cut > 0)
        ch2[cut - 1] ^= 0x01;
    XMEMSET(peerBuf, 0x0b, sizeof(peerBuf));
    peer.sa = peerBuf;
    peer.sz = peer.bufSz = (unsigned int)sizeof(peerBuf);
    ExpectIntEQ(test_dtls13_head_pool_setup(&pool, ch2, sz), TEST_SUCCESS);

    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1,
        ch2 + cut + 1, sz, cut + 1, sz - cut - 1, NULL, &out, t.ssl_s,
        &isTls13), 0);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, ch2, sz, 0,
        cut, NULL, &out, t.ssl_s, &isTls13),
        WC_NO_ERR_TRACE(INVALID_PARAMETER));
    ExpectNull(out);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectNotNull(test_dtls13_held_for(&pool, 0x77));
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* The peer starts over */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, ch2, sz, 0,
        cut, NULL, &out, t.ssl_s, &isTls13),
        WC_NO_ERR_TRACE(INVALID_PARAMETER));
    ExpectNull(out);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    wolfssl_local_DtlsChPoolFree(&pool, NULL);
    test_dtls13_ch2_free(&t);
#endif
    return EXPECT_RESULT();
}

/* A head the server's check cannot judge, short of the cookie or with none:
 * the entry stays. The fragment that completes the cookie verifies it. The
 * completed message leaves ready, unchecked. */
int test_dtls13_ch_pool_head_kept(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_CH_FRAG
    test_dtls13_ch2 t;
    /* The body of the second ClientHello */
    byte* ch2 = t.ch + DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    /* and of the first */
    byte* ch1 = t.ch1 + DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    DtlsChPool pool;
    byte peerBuf[4];
    WOLFSSL_SOCKADDR peer;
    DtlsMsg* out = NULL;
    DtlsMsg* cur = NULL;
    byte isTls13 = 0;
    word32 sz = 0;
    word32 cut = 0;
    word32 ch1Sz = 0;

    ExpectIntEQ(test_dtls13_ch2_setup(&t, 2, 0), TEST_SUCCESS);
    sz = (word32)t.bodySz;
    cut = (word32)t.cut;
    ch1Sz = (word32)t.ch1Sz - DTLS_RECORD_HEADER_SZ - DTLS_HANDSHAKE_HEADER_SZ;
    XMEMSET(peerBuf, 0x0c, sizeof(peerBuf));
    peer.sa = peerBuf;
    peer.sz = peer.bufSz = (unsigned int)sizeof(peerBuf);
    ExpectIntEQ(test_dtls13_head_pool_setup(&pool, ch2, sz), TEST_SUCCESS);

    /* One byte short of the cookie: checked and kept */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, ch2, sz, 0,
        cut - 1, NULL, &out, t.ssl_s, &isTls13), 0);
    ExpectNull(out);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectNotNull(cur = test_dtls13_held_for(&pool, 0x77));
    ExpectNotNull(cur = test_dtls13_pool_next(&pool, cur));
    ExpectIntEQ(cur != NULL ? (int)cur->bytesReceived : -1, (int)cut - 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* The last byte of the cookie: the entry verifies on that fragment */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1,
        ch2 + cut - 1, sz, cut - 1, 1, NULL, &out, t.ssl_s, &isTls13), 0);
    ExpectNotNull(out);
    ExpectIntEQ(isTls13, 1);
    ExpectIntEQ(out != NULL ? out->ready : -1, 0);
    ExpectIntEQ(out != NULL ? (int)out->bytesReceived : -1, (int)cut);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    DtlsMsgListDelete(out, NULL);
    out = NULL;

    /* The fragment that completes a message: it leaves ready, with no
     * check */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, ch2 + cut,
        sz, cut, sz - cut, NULL, &out, t.ssl_s, &isTls13), 0);
    ExpectNull(out);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, ch2, sz, 0,
        cut, NULL, &out, t.ssl_s, &isTls13), 0);
    ExpectNotNull(out);
    ExpectIntEQ(out != NULL ? out->ready : 0, 1);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    DtlsMsgListDelete(out, NULL);
    out = NULL;

    /* The first ClientHello, with no cookie: all but its last byte is
     * checked and kept */
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, ch1, ch1Sz,
        0, ch1Sz - 1, NULL, &out, t.ssl_s, &isTls13), 0);
    ExpectNull(out);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectNotNull(cur = test_dtls13_held_for(&pool, 0x77));
    ExpectNotNull(cur = test_dtls13_pool_next(&pool, cur));
    ExpectIntEQ(cur != NULL ? (int)cur->bytesReceived : -1,
        (int)ch1Sz - 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    wolfssl_local_DtlsChPoolFree(&pool, NULL);
    test_dtls13_ch2_free(&t);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(XMALLOC_USER) && !defined(XMALLOC_OVERRIDE) && \
    !defined(WOLFSSL_HEAP_TEST)
#define TEST_DTLS13_ALLOC_FAIL

/* Allocator that counts and fails allocation test_dtls13_alloc_fail_at,
 * counted from 1. 0 fails none. */
static int test_dtls13_allocs;
static int test_dtls13_alloc_fail_at;

static void* test_dtls13_malloc(size_t sz)
{
    if (++test_dtls13_allocs == test_dtls13_alloc_fail_at)
        return NULL;
    return malloc(sz);
}

static void test_dtls13_free(void* p)
{
    free(p);
}

static void* test_dtls13_realloc(void* p, size_t sz)
{
    if (++test_dtls13_allocs == test_dtls13_alloc_fail_at)
        return NULL;
    return realloc(p, sz);
}

/* Store the half at off of an 8 byte ClientHello for a caller whose heap is
 * outHeap, failing allocation failAt of the store */
static int test_dtls13_adopt_put(DtlsChPool* pool, const byte* data,
        word32 off, void* outHeap, int failAt, DtlsMsg** out)
{
    WOLFSSL_SOCKADDR peer;
    int id = 1;
    int ret;

    peer.sz = sizeof(id);
    peer.bufSz = sizeof(id);
    peer.sa = &id;
    test_dtls13_allocs = 0;
    test_dtls13_alloc_fail_at = failAt;
    ret = wolfssl_local_DtlsChPoolStore(pool, NULL, &peer, 1, data + off, 8,
        off, 4, outHeap, out, NULL, NULL);
    test_dtls13_alloc_fail_at = 0;
    return ret;
}
#endif

/* An entry the store cannot rebuild for the caller's heap is freed and its
 * fragment reported as not held. Nothing of it stays in the pool, and the
 * resend is pooled again. */
int test_dtls13_ch_pool_adopt_fails(void)
{
    EXPECT_DECLS;
#if defined(TEST_DTLS13_ALLOC_FAIL) && defined(USE_WOLFSSL_MEMORY)
    DtlsChPool pool;
    wolfSSL_Malloc_cb mf = NULL;
    wolfSSL_Free_cb ff = NULL;
    wolfSSL_Realloc_cb rf = NULL;
    /* Any hint but the pool's makes the store rebuild what it hands over */
    void* outHeap = (void*)&pool;
    byte data[8];
    DtlsMsg* out = NULL;
    void* p = NULL;
    int own = 0;
    int rebuild = 0;
    int i;

    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&pool), 0);
    ExpectIntEQ(wolfSSL_GetAllocators(&mf, &ff, &rf), 0);
    ExpectIntEQ(wolfSSL_SetAllocators(test_dtls13_malloc, test_dtls13_free,
        test_dtls13_realloc), 0);
    /* Some ports route XMALLOC past wolfSSL_Malloc */
    test_dtls13_allocs = 0;
    test_dtls13_alloc_fail_at = 1;
    p = XMALLOC(1, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    test_dtls13_alloc_fail_at = 0;
    if (p != NULL) {
        XFREE(p, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    else {
        /* What the completing store allocates, without and with a rebuild */
        ExpectIntEQ(test_dtls13_adopt_put(&pool, data, 0, NULL, 0, &out),
            0);
        ExpectIntEQ(test_dtls13_adopt_put(&pool, data, 4, NULL, 0, &out),
            0);
        own = test_dtls13_allocs;
        ExpectNotNull(out);
        DtlsMsgListDelete(out, NULL);
        ExpectIntEQ(test_dtls13_adopt_put(&pool, data, 0, outHeap, 0,
            &out), 0);
        ExpectIntEQ(test_dtls13_adopt_put(&pool, data, 4, outHeap, 0,
            &out), 0);
        rebuild = test_dtls13_allocs;
        ExpectNotNull(out);
        DtlsMsgListDelete(out, outHeap);
        ExpectIntGT(rebuild, own);

        /* Each allocation of the rebuild fails in turn */
        for (i = own + 1; i <= rebuild && EXPECT_SUCCESS(); i++) {
            ExpectIntEQ(test_dtls13_adopt_put(&pool, data, 0, outHeap, 0,
                &out), 0);
            ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
            ExpectIntEQ(test_dtls13_adopt_put(&pool, data, 4, outHeap, i,
                &out), DTLS_MSG_STORE_DROPPED);
            ExpectNull(out);
            ExpectIntEQ(test_dtls13_pool_count(&pool), 0);
            ExpectIntEQ(test_dtls13_pool_bytes(&pool), 0);
            ExpectTrue(test_dtls13_pool_ok(&pool));

            /* The same fragments again complete the message */
            ExpectIntEQ(test_dtls13_adopt_put(&pool, data, 0, outHeap, 0,
                &out), 0);
            ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
            ExpectIntEQ(test_dtls13_adopt_put(&pool, data, 4, outHeap, 0,
                &out), 0);
            ExpectNotNull(out);
            ExpectIntEQ(out != NULL ? out->ready : -1, 1);
            DtlsMsgListDelete(out, outHeap);
            out = NULL;
        }
    }
    wolfSSL_SetAllocators(mf, ff, rf);
    wolfssl_local_DtlsChPoolFree(&pool, NULL);
#endif
    return EXPECT_RESULT();
}

/* A peer is its address bytes, whatever they look like: the same bytes are
 * one peer, any differing byte is another, padding of a sockaddr included */
int test_dtls13_ch_pool_peer_key(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    DtlsChPool pool;
    byte o1[16];
    byte o2[16];
    WOLFSSL_SOCKADDR pa;
    WOLFSSL_SOCKADDR pb;
    byte data[8];
    DtlsMsg* done = NULL;

    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&pool), 0);

    /* The same bytes from another buffer complete the ClientHello */
    XMEMSET(o1, 0x01, sizeof(o1));
    XMEMCPY(o2, o1, sizeof(o2));
    pa.sa = o1;
    pa.sz = pa.bufSz = (unsigned int)sizeof(o1);
    pb.sa = o2;
    pb.sz = pb.bufSz = (unsigned int)sizeof(o2);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &pa, 0, data,
        8, 0, 4, NULL, &done, NULL, NULL), 0);
    ExpectNull(done);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &pb, 0, data,
        8, 4, 4, NULL, &done, NULL, NULL), 0);
    ExpectNotNull(done);
    DtlsMsgListDelete(done, NULL);
    done = NULL;
    ExpectIntEQ(test_dtls13_pool_count(&pool), 0);

    /* One byte off is another peer */
    o2[sizeof(o2) - 1] = 0x02;
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &pa, 0, data,
        8, 0, 4, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &pb, 0, data,
        8, 4, 4, NULL, &done, NULL, NULL), 0);
    ExpectNull(done);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    test_dtls13_pool_clear(&pool, NULL);

    /* A shorter address is another peer, even as a prefix */
    pb.sa = o1;
    pb.sz = pb.bufSz = (unsigned int)sizeof(o1) - 1;
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &pa, 0, data,
        8, 0, 4, NULL, &done, NULL, NULL), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &pb, 0, data,
        8, 4, 4, NULL, &done, NULL, NULL), 0);
    ExpectNull(done);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectTrue(test_dtls13_pool_ok(&pool));

#ifdef HAVE_SOCKADDR
    /* A sockaddr_in differing only in sin_zero is another peer: the bytes
     * are not interpreted, so a custom transport's 16-byte id that happens
     * to read as AF_INET is keyed whole too */
    {
        SOCKADDR_IN a4;
        SOCKADDR_IN b4;

        test_dtls13_pool_clear(&pool, NULL);
        XMEMSET(&a4, 0, sizeof(a4));
        a4.sin_family = WOLFSSL_IP4;
        a4.sin_port = 4433;
        a4.sin_addr.s_addr = 0x0100007fU;
        b4 = a4;
        XMEMSET(b4.sin_zero, 0xee, sizeof(b4.sin_zero));
        pa.sa = &a4;
        pa.sz = pa.bufSz = (unsigned int)sizeof(a4);
        pb.sa = &b4;
        pb.sz = pb.bufSz = (unsigned int)sizeof(b4);
        ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &pa, 0, data,
            8, 0, 4, NULL, &done, NULL, NULL), 0);
        ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&pool, NULL, &pb, 0, data,
            8, 4, 4, NULL, &done, NULL, NULL), 0);
        ExpectNull(done);
        ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
        ExpectTrue(test_dtls13_pool_ok(&pool));
    }
#endif

    wolfssl_local_DtlsChPoolFree(&pool, NULL);
#endif
    return EXPECT_RESULT();
}

/* Every server context initializes the ClientHello pool and has a cookie
 * secret lock. A client context's pool takes nothing. */
int test_dtls13_ch_pool_ctx_init(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX* tls = NULL;
    WOLFSSL_CTX* dtls = NULL;
#ifndef NO_WOLFSSL_CLIENT
    WOLFSSL_CTX* client = NULL;
#endif
    byte peerBuf[4];
    WOLFSSL_SOCKADDR peer;
    byte data[8];
    DtlsMsg* done = NULL;

    XMEMSET(data, 0x5a, sizeof(data));
    XMEMSET(peerBuf, 0x07, sizeof(peerBuf));
    peer.sa = peerBuf;
    peer.sz = peer.bufSz = (unsigned int)sizeof(peerBuf);

    ExpectNotNull(tls = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectNotNull(dtls = wolfSSL_CTX_new(wolfDTLSv1_3_server_method()));
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(tls->dtlsChPool.ready, 1);
        ExpectIntEQ(dtls->dtlsChPool.ready, 1);
#ifndef SINGLE_THREADED
        ExpectNotNull(tls->cookieSecret.lock);
        ExpectNotNull(dtls->cookieSecret.lock);
#endif
        ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&dtls->dtlsChPool, dtls->heap,
            &peer, 0, data, 8, 0, 4, NULL, &done, NULL, NULL), 0);
        ExpectIntEQ(test_dtls13_pool_count(&dtls->dtlsChPool), 1);
    }
#ifndef NO_WOLFSSL_CLIENT
    ExpectNotNull(client = wolfSSL_CTX_new(wolfDTLSv1_3_client_method()));
    if (client != NULL) {
        ExpectIntEQ(client->dtlsChPool.ready, 0);
        ExpectIntEQ(wolfssl_local_DtlsChPoolStore(&client->dtlsChPool,
            client->heap, &peer, 0, data, 8, 0, 4, NULL, &done, NULL,
            NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectNull(done);
        test_dtls13_pool_clear(&client->dtlsChPool, client->heap);
    }
    wolfSSL_CTX_free(client);
#endif
    wolfSSL_CTX_free(tls);
    wolfSSL_CTX_free(dtls);
#endif
    return EXPECT_RESULT();
}

/* The budget setter checks its arguments and takes only a server context,
 * whose pool starts at the default. Any budget but 0 is taken, and the pool
 * stores under the largest. */
int test_dtls13_ch_pool_max_bytes_api(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX* dtls = NULL;
#ifndef NO_WOLFSSL_CLIENT
    WOLFSSL_CTX* client = NULL;
#endif
    size_t most = ~(size_t)0;
    byte data[8];
    int i;

    XMEMSET(data, 0x5a, sizeof(data));
    ExpectNotNull(dtls = wolfSSL_CTX_new(wolfDTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(NULL, 1024),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(dtls, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef NO_WOLFSSL_CLIENT
    ExpectNotNull(client = wolfSSL_CTX_new(wolfDTLSv1_3_client_method()));
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(client, 1024),
        WOLFSSL_FAILURE);
    wolfSSL_CTX_free(client);
#endif
    if (EXPECT_SUCCESS()) {
        ExpectTrue(dtls->dtlsChPool.maxBytes ==
            TEST_DTLS_RX_UNVERIFIED_LIMIT);
        ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(dtls, 1024),
            WOLFSSL_SUCCESS);
        ExpectTrue(dtls->dtlsChPool.maxBytes == 1024);
        ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(dtls, most),
            WOLFSSL_SUCCESS);
        ExpectTrue(dtls->dtlsChPool.maxBytes == most);
        for (i = 1; i <= 3; i++) {
            ExpectIntEQ(test_dtls13_pool_put(&dtls->dtlsChPool, i, data, 8, 0,
                4), 0);
        }
        ExpectIntEQ(test_dtls13_pool_put(&dtls->dtlsChPool, 1, data, 8, 6, 1),
            0);
        ExpectIntEQ(test_dtls13_pool_count(&dtls->dtlsChPool), 3);
        ExpectTrue(test_dtls13_pool_ok(&dtls->dtlsChPool));
    }
    wolfSSL_CTX_free(dtls);
#elif defined(WOLFSSL_DTLS_CH_FRAG) && defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_WOLFSSL_CLIENT)
    /* Without a server there is no pool to size */
    WOLFSSL_CTX* client = NULL;

    ExpectNotNull(client = wolfSSL_CTX_new(wolfDTLSv1_3_client_method()));
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(NULL, 1024),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(client, 1024),
        WOLFSSL_FAILURE);
    wolfSSL_CTX_free(client);
#endif
    return EXPECT_RESULT();
}

/* The budget set at runtime: with room for two entries a third store evicts
 * the oldest; raised, more get in; lowered below what is held, the oldest go
 * at once, down to it, and the next store evicts for its own again */
int test_dtls13_ch_pool_max_bytes(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX* ctx = NULL;
    DtlsChPool* pool = NULL;
    byte data[TEST_DTLS_CH_POOL_HELD + 24];
    const word32 msgSz = (word32)sizeof(data);
    const word32 first = TEST_DTLS_CH_POOL_HELD;
    size_t entry = TEST_DTLS_MSG_RETAINS(sizeof(int), 1, first);
    int i;

    XMEMSET(data, 0x5a, sizeof(data));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_3_server_method()));
    if (EXPECT_FAIL())
        return EXPECT_RESULT();
    pool = &ctx->dtlsChPool;

    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx, 2 * entry),
        WOLFSSL_SUCCESS);
    for (i = 1; i <= 3; i++)
        ExpectIntEQ(test_dtls13_pool_put(pool, i, data, msgSz, 0, first), 0);
    ExpectIntEQ(test_dtls13_pool_count(pool), 2);
    ExpectNull(test_dtls13_held_for(pool, 1));
    ExpectNotNull(test_dtls13_held_for(pool, 2));
    ExpectNotNull(test_dtls13_held_for(pool, 3));
    ExpectTrue(test_dtls13_pool_bytes(pool) == 2 * entry);
    ExpectTrue(test_dtls13_pool_ok(pool));

    /* Raised: two more fit, then the oldest goes again */
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx, 4 * entry),
        WOLFSSL_SUCCESS);
    for (i = 4; i <= 5; i++)
        ExpectIntEQ(test_dtls13_pool_put(pool, i, data, msgSz, 0, first), 0);
    ExpectIntEQ(test_dtls13_pool_count(pool), 4);
    ExpectNotNull(test_dtls13_held_for(pool, 2));
    ExpectIntEQ(test_dtls13_pool_put(pool, 6, data, msgSz, 0, first), 0);
    ExpectIntEQ(test_dtls13_pool_count(pool), 4);
    ExpectNull(test_dtls13_held_for(pool, 2));
    ExpectNotNull(test_dtls13_held_for(pool, 6));
    ExpectTrue(test_dtls13_pool_bytes(pool) == 4 * entry);
    ExpectTrue(test_dtls13_pool_ok(pool));

    /* Lowered: the oldest go at once, as many as the budget asks */
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx, 3 * entry),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_count(pool), 3);
    ExpectNull(test_dtls13_held_for(pool, 3));
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx, 2 * entry),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_count(pool), 2);
    ExpectNull(test_dtls13_held_for(pool, 4));
    ExpectNotNull(test_dtls13_held_for(pool, 5));
    ExpectNotNull(test_dtls13_held_for(pool, 6));
    ExpectTrue(test_dtls13_pool_bytes(pool) == 2 * entry);
    ExpectTrue(test_dtls13_pool_ok(pool));
    /* The same budget again evicts nothing */
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx, 2 * entry),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_count(pool), 2);
    /* The next store evicts the oldest for its own */
    ExpectIntEQ(test_dtls13_pool_put(pool, 7, data, msgSz, 0, first), 0);
    ExpectIntEQ(test_dtls13_pool_count(pool), 2);
    ExpectNull(test_dtls13_held_for(pool, 5));
    ExpectNotNull(test_dtls13_held_for(pool, 7));
    ExpectTrue(test_dtls13_pool_ok(pool));

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* One budget for all peers. Eviction takes the least recently progressed
 * entry of the pool. A store makes room for what its fragment adds. */
int test_dtls13_ch_pool_budget(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    DtlsChPool pool;
    byte* data = NULL;
    /* An entry is more than the largest ClientHello leaves of the budget */
    const word32 first = TEST_DTLS_CH_POOL_HELD;
    const word32 msgSz = 8 * first;
    size_t entry = TEST_DTLS_MSG_RETAINS(sizeof(int), 1, first);
    size_t left;
    size_t bytes = 0;
    /* The largest ClientHello the pool takes */
    word32 bigSz = (word32)(TEST_DTLS_RX_UNVERIFIED_LIMIT -
        TEST_DTLS_CH_POOL_FIXED(sizeof(int)));
    int capacity = (int)(TEST_DTLS_RX_UNVERIFIED_LIMIT / entry);
    /* The four oldest peers, in order, and the newest */
    const int a = 1, e = 2, b = 3, c = 4;
    int d, w, x, y, z;
    int i;
    DtlsMsg* m = NULL;

    left = TEST_DTLS_RX_UNVERIFIED_LIMIT - (size_t)capacity * entry;
    ExpectIntGT(capacity, 4);
    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&pool), 0);
    ExpectNotNull(data = (byte*)XMALLOC(TEST_DTLS_RX_UNVERIFIED_LIMIT, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_FAIL()) {
        wolfssl_local_DtlsChPoolFree(&pool, NULL);
        return EXPECT_RESULT();
    }
    XMEMSET(data, 0x5a, TEST_DTLS_RX_UNVERIFIED_LIMIT);

    for (i = 1; i <= capacity && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_dtls13_pool_put(&pool, i, data, msgSz, 0, first), 0);
        ExpectIntEQ(test_dtls13_pool_count(&pool), i);
        ExpectTrue(test_dtls13_pool_bytes(&pool) == (size_t)i * entry);
        ExpectTrue(test_dtls13_pool_ok(&pool));
    }
    d = capacity;

    /* A duplicate of a at capacity adds nothing and evicts nothing. a stays
     * the oldest. */
    ExpectIntEQ(test_dtls13_pool_put(&pool, a, data, msgSz, 0, first), 0);
    ExpectPtrEq(test_dtls13_pool_head(&pool), test_dtls13_held_for(&pool, a));
    ExpectNotNull(test_dtls13_held_for(&pool, e));
    ExpectIntEQ(test_dtls13_pool_count(&pool), capacity);
    ExpectTrue(test_dtls13_pool_bytes(&pool) == (size_t)capacity * entry);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    /* A new peer evicts a and nothing else. The next one evicts e. */
    w = capacity + 1;
    ExpectIntEQ(test_dtls13_pool_put(&pool, w, data, msgSz, 0, first), 0);
    ExpectNull(test_dtls13_held_for(&pool, a));
    ExpectPtrEq(test_dtls13_pool_head(&pool), test_dtls13_held_for(&pool, e));
    ExpectIntEQ(test_dtls13_pool_count(&pool), capacity);
    x = w + 1;
    ExpectIntEQ(test_dtls13_pool_put(&pool, x, data, msgSz, 0, first), 0);
    ExpectNull(test_dtls13_held_for(&pool, e));
    ExpectNotNull(test_dtls13_held_for(&pool, w));
    ExpectNotNull(test_dtls13_held_for(&pool, x));
    ExpectIntEQ(test_dtls13_pool_count(&pool), capacity);
    ExpectTrue(test_dtls13_pool_bytes(&pool) == (size_t)capacity * entry);
    ExpectPtrEq(test_dtls13_pool_head(&pool), test_dtls13_held_for(&pool, b));
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* With d gone its bytes are free. New bytes make b the newest. */
    if (EXPECT_SUCCESS()) {
        WOLFSSL_SOCKADDR peer;

        peer.sz = sizeof(d);
        peer.bufSz = sizeof(d);
        peer.sa = &d;
        DtlsMsgListDelete(test_dtls13_pool_unlink(&pool, &peer), NULL);
    }
    ExpectIntEQ(test_dtls13_pool_count(&pool), capacity - 1);
    ExpectIntEQ(test_dtls13_pool_put(&pool, b, data, msgSz, first, 1), 0);
    ExpectNotNull(m = test_dtls13_held_for(&pool, b));
    ExpectPtrEq(pool.tail, m);
    ExpectPtrEq(test_dtls13_pool_head(&pool), test_dtls13_held_for(&pool, c));
    ExpectTrue(test_dtls13_pool_bytes(&pool) ==
        (size_t)(capacity - 1) * entry + 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* y needs just more than is left: it evicts c, the oldest, and not b */
    y = x + 1;
    ExpectIntEQ(test_dtls13_pool_put(&pool, y, data, msgSz, 0,
        first + (word32)left), 0);
    ExpectNull(test_dtls13_held_for(&pool, c));
    ExpectNotNull(test_dtls13_held_for(&pool, b));
    ExpectNotNull(test_dtls13_held_for(&pool, y));
    ExpectIntEQ(test_dtls13_pool_count(&pool), capacity - 1);
    ExpectTrue(test_dtls13_pool_bytes(&pool) ==
        (size_t)(capacity - 1) * entry + 1 + left);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* One more byte than the largest ClientHello the pool takes is dropped
     * before anything is evicted */
    z = y + 1;
    bytes = test_dtls13_pool_bytes(&pool);
    i = test_dtls13_pool_count(&pool);
    ExpectIntEQ(test_dtls13_pool_put(&pool, z, data, bigSz + 1, 0, 1),
        DTLS_MSG_STORE_DROPPED);
    ExpectTrue(test_dtls13_pool_bytes(&pool) == bytes);
    ExpectIntEQ(test_dtls13_pool_count(&pool), i);
    /* z holds one byte of the largest. The rest but its last byte evicts
     * every other entry, and the last byte completes it. */
    ExpectIntEQ(test_dtls13_pool_put(&pool, z, data, bigSz, 0, 1), 0);
    ExpectNotNull(test_dtls13_held_for(&pool, z));
    ExpectIntEQ(test_dtls13_pool_count(&pool), i + 1);
    ExpectIntEQ(test_dtls13_pool_put(&pool, z, data, bigSz, 1, bigSz - 2),
        0);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectTrue(test_dtls13_pool_bytes(&pool) ==
        TEST_DTLS_MSG_RETAINS(sizeof(int), 1, bigSz - 1));
    ExpectTrue(test_dtls13_pool_ok(&pool));
    ExpectIntEQ(test_dtls13_pool_put(&pool, z, data, bigSz, bigSz - 1, 1),
        0);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 0);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), 0);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    wolfssl_local_DtlsChPoolFree(&pool, NULL);
    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* The storing peer's own entry is never evicted: when it is the oldest of
 * the pool, the entry behind it goes. The list follows the head as it
 * leaves. */
int test_dtls13_ch_pool_evict_behind_own(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    DtlsChPool pool;
    byte* data = NULL;
    const word32 msgSz = 1024;
    const word32 first = 16;
    size_t entry = TEST_DTLS_MSG_RETAINS(sizeof(int), 1, first);
    int capacity = (int)(TEST_DTLS_RX_UNVERIFIED_LIMIT / entry);
    word32 left = (word32)(TEST_DTLS_RX_UNVERIFIED_LIMIT -
        (size_t)capacity * entry);
    DtlsMsg* m = NULL;
    DtlsMsg* n = NULL;
    /* In the order they are stored */
    int p = 1, r = 2, q = 3;
    int i;

    ExpectIntGT(capacity, 3);
    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&pool), 0);
    ExpectNotNull(data = (byte*)XMALLOC(TEST_DTLS_RX_UNVERIFIED_LIMIT, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_FAIL()) {
        wolfssl_local_DtlsChPoolFree(&pool, NULL);
        return EXPECT_RESULT();
    }
    XMEMSET(data, 0x5a, TEST_DTLS_RX_UNVERIFIED_LIMIT);

    /* p is the oldest with r behind it, q and the rest younger, until full */
    for (i = 1; i <= capacity && EXPECT_SUCCESS(); i++)
        ExpectIntEQ(test_dtls13_pool_put(&pool, i, data, msgSz, 0, first), 0);
    ExpectIntEQ(test_dtls13_pool_count(&pool), capacity);
    ExpectPtrEq(test_dtls13_pool_head(&pool), test_dtls13_held_for(&pool, p));
    ExpectPtrEq(test_dtls13_pool_next(&pool, test_dtls13_held_for(&pool, p)),
        test_dtls13_held_for(&pool, r));
    ExpectTrue(test_dtls13_pool_ok(&pool));
    /* p grows past what is left: r goes, the oldest but p, not q */
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, msgSz, first, left + 1),
        0);
    ExpectNull(test_dtls13_held_for(&pool, r));
    ExpectNotNull(test_dtls13_held_for(&pool, q));
    ExpectNotNull(m = test_dtls13_held_for(&pool, p));
    ExpectIntEQ(m != NULL ? (int)m->bytesReceived : -1,
        (int)(first + left + 1));
    ExpectIntEQ(test_dtls13_pool_count(&pool), capacity - 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    test_dtls13_pool_clear(&pool, NULL);

    /* The head leaves, to the tail on new bytes, and is the only entry once
     * the other completes */
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, msgSz, 0, first), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, r, data, msgSz, 0, first), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, msgSz, first, 1), 0);
    ExpectNotNull(m = test_dtls13_held_for(&pool, p));
    ExpectNotNull(n = test_dtls13_held_for(&pool, r));
    ExpectPtrEq(pool.head, n);
    ExpectPtrEq(pool.tail, m);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    ExpectIntEQ(test_dtls13_pool_put(&pool, r, data, msgSz, first,
        msgSz - first), 0);
    ExpectPtrEq(pool.head, m);
    ExpectPtrEq(pool.tail, m);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    wolfssl_local_DtlsChPoolFree(&pool, NULL);
    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* The pool counts what an entry really retains after each store: nothing
 * more for a duplicate, its new bytes for a merge, a bucket more for a gap. */
int test_dtls13_ch_pool_accounting(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    DtlsChPool pool;
    byte data[64];
    size_t overhead = TEST_DTLS_MSG_RETAINS(sizeof(int), 1, 0);
    int p = 1;

    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&pool), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, 64, 0, 8), 0);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), overhead + 8);
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, 64, 0, 8), 0);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), overhead + 8);
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, 64, 4, 8), 0);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), overhead + 12);
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, 64, 20, 4), 0);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool),
        TEST_DTLS_MSG_RETAINS(sizeof(int), 2, 16));
    /* Closing the gap gives the bucket back */
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, 64, 12, 8), 0);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), overhead + 24);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    wolfssl_local_DtlsChPoolFree(&pool, NULL);
#endif
    return EXPECT_RESULT();
}

/* When the storing peer's own entry is the oldest of the pool, the oldest of
 * the others goes for it. With nothing but the peer's entry the largest
 * ClientHello fits whatever the order of its fragments, and completes. */
int test_dtls13_ch_pool_evict_own_oldest(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    DtlsChPool pool;
    byte* data = NULL;
    size_t overhead = TEST_DTLS_MSG_RETAINS(sizeof(int), 1, 0);
    word32 third = (word32)(TEST_DTLS_RX_UNVERIFIED_LIMIT / 3 - overhead);
    word32 half = (word32)(TEST_DTLS_RX_UNVERIFIED_LIMIT / 2 - overhead);
    word32 bigSz = (word32)(TEST_DTLS_RX_UNVERIFIED_LIMIT -
        TEST_DTLS_CH_POOL_FIXED(sizeof(int)));
    /* What three thirds leave of the budget */
    word32 left = (word32)(TEST_DTLS_RX_UNVERIFIED_LIMIT -
        3 * (TEST_DTLS_RX_UNVERIFIED_LIMIT / 3));
    /* What the largest ClientHello retains with every bucket allowed and one
     * byte missing in each gap: the most of any entry */
    size_t most = TEST_DTLS_CH_POOL_FIXED(sizeof(int)) + bigSz -
        (DTLS_FRAG_POOL_SZ - 1);
    word32 off = 2 * DTLS_FRAG_POOL_SZ - 1;
    DtlsMsg* m = NULL;
    /* In the order they are stored */
    int p = 1, q = 2, r = 3;
    int i;

    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&pool), 0);
    ExpectNotNull(data = (byte*)XMALLOC(TEST_DTLS_RX_UNVERIFIED_LIMIT, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_FAIL()) {
        wolfssl_local_DtlsChPoolFree(&pool, NULL);
        return EXPECT_RESULT();
    }
    XMEMSET(data, 0x5a, TEST_DTLS_RX_UNVERIFIED_LIMIT);

    /* p, q, r, a third of the budget each: one byte more for p than is left
     * evicts q, the oldest but p, and not r */
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, third + 4, 0, third), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, q, data, third + 4, 0, third), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, r, data, third + 4, 0, third), 0);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 3);
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, third + 4, third,
        left + 1), 0);
    ExpectNull(test_dtls13_held_for(&pool, q));
    ExpectNotNull(test_dtls13_held_for(&pool, r));
    ExpectNotNull(m = test_dtls13_held_for(&pool, p));
    ExpectIntEQ(m != NULL ? (int)m->bytesReceived : -1,
        (int)(third + left + 1));
    ExpectIntEQ(test_dtls13_pool_count(&pool), 2);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    test_dtls13_pool_clear(&pool, NULL);

    /* p and q, half each: p's growth evicts q, the only other entry */
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, half + 2, 0, half), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, q, data, half + 2, 0, half), 0);
    ExpectTrue(test_dtls13_pool_bytes(&pool) == TEST_DTLS_RX_UNVERIFIED_LIMIT);
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, half + 2, half, 1), 0);
    ExpectNull(test_dtls13_held_for(&pool, q));
    ExpectNotNull(m = test_dtls13_held_for(&pool, p));
    ExpectIntEQ(m != NULL ? (int)m->bytesReceived : -1, (int)half + 1);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    test_dtls13_pool_clear(&pool, NULL);

    /* Nothing but p, holding two buckets of the largest ClientHello: the
     * rest merges into the second and fits */
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, bigSz, 0, 1), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, bigSz, 2, 1), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, bigSz, 3, bigSz - 3), 0);
    ExpectNotNull(m = test_dtls13_held_for(&pool, p));
    ExpectIntEQ(m != NULL ? (int)m->bytesReceived : -1, (int)bigSz - 1);
    ExpectIntEQ(m != NULL ? (int)m->fragBucketListCount : -1, 2);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    test_dtls13_pool_clear(&pool, NULL);

    /* Nothing but p, holding every bucket allowed, a byte each. The rest but
     * a byte in each gap is held: no entry retains more. The bytes in the
     * gaps complete the message. */
    for (i = 0; i < DTLS_FRAG_POOL_SZ && EXPECT_SUCCESS(); i++)
        ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, bigSz, 2 * i, 1), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, bigSz, off, bigSz - off),
        0);
    ExpectNotNull(m = test_dtls13_held_for(&pool, p));
    ExpectIntEQ(m != NULL ? (int)m->bytesReceived : -1,
        (int)bigSz - (DTLS_FRAG_POOL_SZ - 1));
    ExpectIntEQ(m != NULL ? (int)m->fragBucketListCount : -1,
        DTLS_FRAG_POOL_SZ);
    ExpectTrue(test_dtls13_pool_bytes(&pool) == most);
    ExpectTrue(most <= TEST_DTLS_RX_UNVERIFIED_LIMIT);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    for (i = 0; i < DTLS_FRAG_POOL_SZ - 1 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
        ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, bigSz, 2 * i + 1, 1),
            0);
    }
    ExpectIntEQ(test_dtls13_pool_count(&pool), 0);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), 0);

    wolfssl_local_DtlsChPoolFree(&pool, NULL);
    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* A fragment opening one gap too many is refused before room is made for it:
 * at capacity no entry goes, and the counter is what the entries retain. */
int test_dtls13_ch_pool_bucket_cap(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    DtlsChPool pool;
    byte* data = NULL;
    const word32 msgSz = 512;
    const word32 first = 16;
    const word32 gapSz = 2 * DTLS_FRAG_POOL_SZ + first;
    size_t entry = TEST_DTLS_MSG_RETAINS(sizeof(int), 1, first);
    size_t held = 0;
    int capacity = 0;
    DtlsMsg* m = NULL;
    int p = 1;
    int r = 2;
    int id;
    int i;

    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&pool), 0);
    ExpectNotNull(data = (byte*)XMALLOC(msgSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (EXPECT_FAIL()) {
        wolfssl_local_DtlsChPoolFree(&pool, NULL);
        return EXPECT_RESULT();
    }
    XMEMSET(data, 0x5a, msgSz);
    for (i = 0; i < DTLS_FRAG_POOL_SZ && EXPECT_SUCCESS(); i++)
        ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, gapSz, 2 * i, 1), 0);
    ExpectNotNull(m = test_dtls13_held_for(&pool, p));
    ExpectIntEQ(m != NULL ? (int)m->fragBucketListCount : -1,
        DTLS_FRAG_POOL_SZ);
    held = test_dtls13_pool_bytes(&pool);

    /* With room: refused, nothing changes */
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, gapSz,
        2 * DTLS_FRAG_POOL_SZ, first), DTLS_MSG_STORE_DROPPED);
    ExpectIntEQ(test_dtls13_pool_count(&pool), 1);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), held);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    /* An empty fragment there opens no gap: taken, nothing changes */
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, gapSz,
        2 * DTLS_FRAG_POOL_SZ, 0), 0);
    ExpectIntEQ(m != NULL ? (int)m->fragBucketListCount : -1,
        DTLS_FRAG_POOL_SZ);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool), held);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* At capacity, r behind p and the rest younger: the fragment is refused
     * and r stays */
    capacity = (int)((TEST_DTLS_RX_UNVERIFIED_LIMIT - held) / entry);
    ExpectIntGT(capacity, 1);
    for (i = 0, id = r; i < capacity && EXPECT_SUCCESS(); i++, id++)
        ExpectIntEQ(test_dtls13_pool_put(&pool, id, data, msgSz, 0, first), 0);
    ExpectIntEQ(test_dtls13_pool_count(&pool), capacity + 1);
    ExpectIntEQ(test_dtls13_pool_put(&pool, p, data, gapSz,
        2 * DTLS_FRAG_POOL_SZ, first), DTLS_MSG_STORE_DROPPED);
    ExpectNotNull(test_dtls13_held_for(&pool, r));
    ExpectIntEQ(test_dtls13_pool_count(&pool), capacity + 1);
    ExpectIntEQ(m != NULL ? (int)m->fragBucketListCount : -1,
        DTLS_FRAG_POOL_SZ);
    ExpectIntEQ(test_dtls13_pool_bytes(&pool),
        held + (size_t)capacity * entry);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    wolfssl_local_DtlsChPoolFree(&pool, NULL);
    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
/* Whether the pool holds exactly the peers ids names, one digit each, in that
 * order, read from the head forwards and from the tail backwards */
static int test_dtls13_pool_order(const DtlsChPool* p, const char* ids)
{
    const DtlsMsg* m;
    int n = (int)XSTRLEN(ids);
    int id;
    int i;

    for (i = 0, m = p->head; m != NULL; i++, m = m->next) {
        id = i < n ? ids[i] - '0' : 0;
        if (m->peer.sz != sizeof(int) ||
                XMEMCMP(m->peer.sa, &id, sizeof(int)) != 0)
            return 0;
    }
    if (i != n)
        return 0;
    for (i = n - 1, m = p->tail; m != NULL; i--, m = m->prev) {
        id = i >= 0 ? ids[i] - '0' : 0;
        if (XMEMCMP(m->peer.sa, &id, sizeof(int)) != 0)
            return 0;
    }
    return i == -1;
}
#endif

/* The pool's list stays linked both ways, in the order the entries last
 * gained bytes, whichever entry leaves and however: the only one, the head,
 * one in the middle, the tail. An entry is found wherever it is. The counter
 * follows the entries and is 0 when the pool empties. */
int test_dtls13_ch_pool_list(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    DtlsChPool pool;
    byte data[32];
    const word32 msgSz = (word32)sizeof(data);
    const word32 piece = 4;
    size_t entry = TEST_DTLS_MSG_RETAINS(sizeof(int), 1, piece);
    static const char* const five[] = { "1", "12", "123", "1234", "12345" };
    int i;

    XMEMSET(data, 0x5a, sizeof(data));
    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&pool), 0);
    ExpectNull(pool.head);
    ExpectNull(pool.tail);
    ExpectIntEQ(pool.bytes, 0);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* The only entry is head and tail. Completed, the pool is empty. */
    ExpectIntEQ(test_dtls13_pool_put(&pool, 1, data, msgSz, 0, piece), 0);
    ExpectNotNull(pool.head);
    ExpectPtrEq(pool.head, pool.tail);
    ExpectTrue(pool.bytes == entry);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    ExpectIntEQ(test_dtls13_pool_put(&pool, 1, data, msgSz, piece,
        msgSz - piece), 0);
    ExpectNull(pool.head);
    ExpectNull(pool.tail);
    ExpectIntEQ(pool.bytes, 0);

    /* Five peers, in the order they stored */
    for (i = 0; i < 5; i++) {
        ExpectIntEQ(test_dtls13_pool_put(&pool, i + 1, data, msgSz, 0, piece),
            0);
        ExpectTrue(test_dtls13_pool_order(&pool, five[i]));
        ExpectTrue(test_dtls13_pool_ok(&pool));
    }
    ExpectTrue(pool.bytes == 5 * entry);
    /* An entry is found at the head, in the middle and at the tail: a
     * duplicate adds no entry and moves none */
    ExpectIntEQ(test_dtls13_pool_put(&pool, 1, data, msgSz, 0, piece), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, 3, data, msgSz, 0, piece), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, 5, data, msgSz, 0, piece), 0);
    ExpectTrue(test_dtls13_pool_order(&pool, "12345"));
    ExpectTrue(pool.bytes == 5 * entry);

    /* One completes in the middle, then the head, then the tail */
    ExpectIntEQ(test_dtls13_pool_put(&pool, 3, data, msgSz, piece,
        msgSz - piece), 0);
    ExpectTrue(test_dtls13_pool_order(&pool, "1245"));
    ExpectTrue(test_dtls13_pool_ok(&pool));
    ExpectIntEQ(test_dtls13_pool_put(&pool, 1, data, msgSz, piece,
        msgSz - piece), 0);
    ExpectTrue(test_dtls13_pool_order(&pool, "245"));
    ExpectTrue(test_dtls13_pool_ok(&pool));
    ExpectIntEQ(test_dtls13_pool_put(&pool, 5, data, msgSz, piece,
        msgSz - piece), 0);
    ExpectTrue(test_dtls13_pool_order(&pool, "24"));
    ExpectTrue(pool.bytes == 2 * entry);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* New bytes move an entry to the tail: from the head, from the tail,
     * where it stays, and from the middle */
    ExpectIntEQ(test_dtls13_pool_put(&pool, 2, data, msgSz, piece, piece), 0);
    ExpectTrue(test_dtls13_pool_order(&pool, "42"));
    ExpectIntEQ(test_dtls13_pool_put(&pool, 2, data, msgSz, 2 * piece, piece),
        0);
    ExpectTrue(test_dtls13_pool_order(&pool, "42"));
    ExpectIntEQ(test_dtls13_pool_put(&pool, 6, data, msgSz, 0, piece), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, 7, data, msgSz, 0, piece), 0);
    ExpectIntEQ(test_dtls13_pool_put(&pool, 2, data, msgSz, 3 * piece, piece),
        0);
    ExpectTrue(test_dtls13_pool_order(&pool, "4672"));
    ExpectTrue(pool.bytes == 4 * entry + 3 * piece);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* An entry between two that moved completes */
    ExpectIntEQ(test_dtls13_pool_put(&pool, 6, data, msgSz, piece,
        msgSz - piece), 0);
    ExpectTrue(test_dtls13_pool_order(&pool, "472"));
    ExpectTrue(pool.bytes == 3 * entry + 3 * piece);
    ExpectTrue(test_dtls13_pool_ok(&pool));
    /* A contradicted entry leaves from the head: its successor is the tail */
    ExpectIntEQ(test_dtls13_pool_put(&pool, 4, data, msgSz + 1, 0, piece), 0);
    ExpectTrue(test_dtls13_pool_order(&pool, "724"));
    ExpectTrue(pool.bytes == 3 * entry + 3 * piece);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    /* A clear takes all */
    test_dtls13_pool_clear(&pool, NULL);
    ExpectNull(pool.head);
    ExpectNull(pool.tail);
    ExpectIntEQ(pool.bytes, 0);
    ExpectTrue(test_dtls13_pool_ok(&pool));

    wolfssl_local_DtlsChPoolFree(&pool, NULL);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
/* What an entry keyed on an int retains holding the bytes that the low 8
 * bits of set name: a bucket for each run of them, *runs in all */
static size_t test_dtls13_set_retains(word32 set, int* runs)
{
    size_t held = 0;
    int i;

    *runs = 0;
    for (i = 0; i < 8; i++) {
        if (((set >> i) & 1) != 0) {
            held++;
            if (i == 0 || ((set >> (i - 1)) & 1) == 0)
                (*runs)++;
        }
    }
    return TEST_DTLS_MSG_RETAINS(sizeof(int), (size_t)*runs, held);
}

/* Store the bytes set names of an 8 byte ClientHello from peer id, a
 * fragment for each run */
static int test_dtls13_pool_put_set(DtlsChPool* pool, int id, const byte* data,
        word32 set)
{
    word32 off;
    word32 len;
    int ret = 0;

    for (off = 0; off < 8 && ret == 0; off += len + 1) {
        len = 0;
        while (off + len < 8 && ((set >> (off + len)) & 1) != 0)
            len++;
        if (len > 0)
            ret = test_dtls13_pool_put(pool, id, data, 8, off, len);
    }
    return ret;
}

/* Peer 1 holds the bytes set names of an 8 byte ClientHello, behind peer 2's
 * entry, the oldest, and stores bytes [off, off + len) of it. The budget is
 * the most the pool retains with both entries, less shortBy. Returns whether
 * peer 2's entry stayed if and only if shortBy is 0, the budget held and the
 * pool counts what peer 1's entry is known to retain. */
static int test_dtls13_exact_store(WOLFSSL_CTX* ctx, const byte* data,
        word32 set, word32 off, word32 len, size_t shortBy)
{
    DtlsChPool* pool = &ctx->dtlsChPool;
    word32 after = set | (((1U << len) - 1U) << off);
    size_t other = TEST_DTLS_MSG_RETAINS(sizeof(int), 1,
        TEST_DTLS_CH_POOL_HELD);
    size_t before;
    size_t grown;
    int runs;
    int kept;

    before = test_dtls13_set_retains(set, &runs);
    grown = test_dtls13_set_retains(after, &runs);
    /* Not a case: the bucket cap refuses the fragment, or the budget would
     * be below what is held */
    if (runs > DTLS_FRAG_POOL_SZ || (shortBy > 0 && grown <= before))
        return 1;

    test_dtls13_pool_clear(pool, NULL);
    if (wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx,
            TEST_DTLS_RX_UNVERIFIED_LIMIT) != WOLFSSL_SUCCESS ||
            test_dtls13_pool_put(pool, 2, data, TEST_DTLS_CH_POOL_HELD + 24, 0,
                TEST_DTLS_CH_POOL_HELD) != 0 ||
            test_dtls13_pool_put_set(pool, 1, data, set) != 0 ||
            pool->bytes != other + before)
        return 0;
    if (wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx,
            other + (grown > before ? grown : before) - shortBy) !=
            WOLFSSL_SUCCESS ||
            test_dtls13_pool_put(pool, 1, data, 8, off, len) != 0 ||
            !test_dtls13_pool_ok(pool))
        return 0;
    kept = test_dtls13_held_for(pool, 2) != NULL;
    /* A completed ClientHello left the pool */
    if (after == 0xff)
        grown = 0;
    return kept == (shortBy == 0) && pool->bytes == (kept ? other : 0) + grown;
}
#endif

/* A store makes room for what it adds to the pool, no more and no less:
 * nothing for a duplicate or for a fragment that closes a gap, the new bytes
 * for one that extends an entry, and a replaced entry goes before room is
 * made for its successor. The budget can be met to the byte and is never
 * passed. */
int test_dtls13_ch_pool_exact_room(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX* ctx = NULL;
    DtlsChPool* pool = NULL;
    byte data[TEST_DTLS_CH_POOL_HELD + 24];
    byte alt[TEST_DTLS_CH_POOL_HELD + 24];
    const word32 msgSz = (word32)sizeof(data);
    const word32 first = TEST_DTLS_CH_POOL_HELD;
    size_t entry = TEST_DTLS_MSG_RETAINS(sizeof(int), 1, first);
    size_t bytes = 0;
    DtlsMsg* m = NULL;
    word32 set;
    word32 off;
    word32 len;
    int i;

    XMEMSET(data, 0x5a, sizeof(data));
    XMEMSET(alt, 0xa5, sizeof(alt));
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_3_server_method()));
    if (EXPECT_FAIL())
        return EXPECT_RESULT();
    pool = &ctx->dtlsChPool;

    /* Four entries fill the budget to the byte */
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx, 4 * entry),
        WOLFSSL_SUCCESS);
    for (i = 1; i <= 4; i++) {
        ExpectIntEQ(test_dtls13_pool_put(pool, i, data, msgSz, 0, first), 0);
        ExpectTrue(test_dtls13_pool_ok(pool));
    }
    ExpectTrue(pool->bytes == pool->maxBytes);
    ExpectTrue(test_dtls13_pool_order(pool, "1234"));

    /* A fragment again, whole or in part, and an empty one in a gap: nothing
     * is evicted, counted or moved */
    ExpectIntEQ(test_dtls13_pool_put(pool, 1, data, msgSz, 0, first), 0);
    ExpectIntEQ(test_dtls13_pool_put(pool, 3, data, msgSz, 2, 4), 0);
    ExpectIntEQ(test_dtls13_pool_put(pool, 4, data, msgSz, 0, first), 0);
    ExpectIntEQ(test_dtls13_pool_put(pool, 2, data, msgSz, first + 12, 0),
        0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectTrue(pool->bytes == pool->maxBytes);
    ExpectTrue(test_dtls13_pool_order(pool, "1234"));

    /* 16 bytes more for the newest: the oldest entry is more than that, so
     * it goes alone */
    ExpectIntEQ(test_dtls13_pool_put(pool, 4, data, msgSz, first, 16), 0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectTrue(test_dtls13_pool_order(pool, "234"));
    ExpectTrue(pool->bytes == 3 * entry + 16);
    /* With 4 bytes left, 4 bytes more evict nothing and fill the budget */
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx,
        3 * entry + 20), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_put(pool, 3, data, msgSz, first, 4), 0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectTrue(test_dtls13_pool_order(pool, "243"));
    ExpectTrue(pool->bytes == pool->maxBytes);
    /* With 3 bytes left, 4 bytes more for the oldest evict the next oldest */
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx,
        3 * entry + 23), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_put(pool, 2, data, msgSz, first, 4), 0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectTrue(test_dtls13_pool_order(pool, "32"));
    ExpectTrue(pool->bytes == 2 * entry + 8);
    test_dtls13_pool_clear(pool, NULL);

    /* Two buckets 4 bytes apart and another peer's entry fill the budget.
     * The fragment that closes the gap frees a bucket: nothing is evicted. */
    ExpectIntEQ(test_dtls13_pool_put(pool, 1, data, msgSz, 0, first), 0);
    ExpectIntEQ(test_dtls13_pool_put(pool, 1, data, msgSz, first + 4, 8), 0);
    ExpectIntEQ(test_dtls13_pool_put(pool, 2, data, msgSz, 0, first), 0);
    bytes = test_dtls13_pool_bytes(pool);
    ExpectTrue(bytes == entry +
        TEST_DTLS_MSG_RETAINS(sizeof(int), 2, first + 8));
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx, bytes),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_put(pool, 1, data, msgSz, first, 4), 0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectTrue(test_dtls13_pool_order(pool, "21"));
    ExpectNotNull(m = test_dtls13_held_for(pool, 1));
    ExpectIntEQ(m != NULL ? (int)m->fragBucketListCount : -1, 1);
    ExpectIntEQ(m != NULL ? (int)m->bytesReceived : -1, (int)first + 12);
    ExpectTrue(pool->bytes == entry +
        TEST_DTLS_MSG_RETAINS(sizeof(int), 1, first + 12));
    test_dtls13_pool_clear(pool, NULL);

    /* Three entries fill the budget. Another message from peer 2, its
     * fragment no larger: peer 2's entry goes and no other. */
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx, 3 * entry),
        WOLFSSL_SUCCESS);
    for (i = 1; i <= 3; i++)
        ExpectIntEQ(test_dtls13_pool_put(pool, i, data, msgSz, 0, first), 0);
    ExpectTrue(pool->bytes == pool->maxBytes);
    ExpectIntEQ(test_dtls13_pool_put(pool, 2, data, msgSz + 1, 0, first), 0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectTrue(test_dtls13_pool_order(pool, "132"));
    ExpectNotNull(m = test_dtls13_held_for(pool, 2));
    ExpectIntEQ(m != NULL ? (int)m->sz : -1, (int)msgSz + 1);
    ExpectTrue(pool->bytes == pool->maxBytes);
    /* Bytes that contradict peer 3's entry: the same */
    ExpectIntEQ(test_dtls13_pool_put(pool, 3, alt, msgSz, 0, first - 4), 0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectTrue(test_dtls13_pool_order(pool, "123"));
    ExpectNotNull(m = test_dtls13_held_for(pool, 3));
    ExpectIntEQ(m != NULL ? (int)m->bytesReceived : -1, (int)first - 4);
    ExpectIntEQ(m != NULL && m->fragBucketList != NULL ?
        m->fragBucketList->buf[0] : 0, 0xa5);
    ExpectTrue(pool->bytes == 3 * entry - 4);
    /* A successor 8 bytes larger, with 4 left, evicts the oldest for the
     * rest */
    ExpectIntEQ(test_dtls13_pool_put(pool, 2, data, msgSz, 0, first + 8), 0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectTrue(test_dtls13_pool_order(pool, "32"));
    ExpectTrue(pool->bytes == 2 * entry + 4);
    /* An empty first fragment starts an entry without a bucket: with room
     * for just that, nothing is evicted */
    bytes = test_dtls13_pool_bytes(pool);
    ExpectIntEQ(wolfSSL_CTX_dtls13_set_ch_pool_max_bytes(ctx,
        bytes + TEST_DTLS_MSG_RETAINS(sizeof(int), 0, 0)), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_dtls13_pool_put(pool, 4, data, msgSz, 0, 0), 0);
    ExpectTrue(test_dtls13_pool_ok(pool));
    ExpectTrue(test_dtls13_pool_order(pool, "324"));
    ExpectTrue(pool->bytes == pool->maxBytes);

    /* Every fragment of an 8 byte ClientHello onto every set of its bytes
     * held. With the budget at what the pool then retains, the other entry
     * stays: room is made for no more. With it a byte short, the other
     * entry goes and the budget holds: for no less. */
    for (set = 1; set < 0xff && EXPECT_SUCCESS(); set++) {
        for (off = 0; off < 8 && EXPECT_SUCCESS(); off++) {
            for (len = 0; off + len <= 8 && EXPECT_SUCCESS(); len++) {
                if (len == 8)
                    continue;
                ExpectTrue(test_dtls13_exact_store(ctx, data, set, off, len,
                    0));
                ExpectTrue(test_dtls13_exact_store(ctx, data, set, off, len,
                    1));
            }
        }
    }

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(SINGLE_THREADED)
#define TEST_CH_STRESS_THREADS 4
#define TEST_CH_STRESS_OPS     4000
/* Ids a thread stores for. The first TEST_CH_STRESS_OWN name peers of that
 * thread alone, the rest peers all threads share. */
#define TEST_CH_STRESS_PEERS   64
#define TEST_CH_STRESS_OWN     16
#define TEST_CH_STRESS_MSG_SZ  ((TEST_DTLS_RX_UNVERIFIED_LIMIT / 8) & ~3)

static DtlsChPool test_ch_stress_pool;
static int test_ch_stress_bad[TEST_CH_STRESS_THREADS + 1];
static int test_ch_stress_out[TEST_CH_STRESS_THREADS];
static int test_ch_stress_snaps;
static int test_ch_stress_running;
static wolfSSL_Mutex test_ch_stress_mutex;
static byte test_ch_stress_data[TEST_CH_STRESS_THREADS][TEST_CH_STRESS_MSG_SZ];

/* With the pool locked: the list is linked both ways, the counter is what
 * its entries retain, and that is within the budget. */
static int test_ch_stress_snapshot(DtlsChPool* p)
{
    int ok;

    if (wc_LockMutex(&p->lock) != 0)
        return 0;
    ok = test_dtls13_pool_ok(p) &&
        p->bytes <= TEST_DTLS_RX_UNVERIFIED_LIMIT;
    wc_UnLockMutex(&p->lock);
    return ok;
}

static THREAD_RETURN WOLFSSL_THREAD test_dtls13_ch_stress_worker(void* args)
{
    int tno = ((func_args*)args)->argc;
    word32 rnd = 0x85ebca6bU * (word32)(tno + 1);
    byte addr[2];
    byte* data = test_ch_stress_data[tno];
    WOLFSSL_SOCKADDR peer;
    int i;

    peer.sz = sizeof(addr);
    peer.bufSz = sizeof(addr);
    peer.sa = addr;
    for (i = 0; i < TEST_CH_STRESS_OPS; i++) {
        DtlsMsg* msg = NULL;
        word32 op;
        word32 quarter;

        rnd = rnd * 1103515245U + 12345U;
        addr[0] = (byte)((rnd >> 16) % TEST_CH_STRESS_PEERS);
        addr[1] = addr[0] < TEST_CH_STRESS_OWN ? (byte)tno : 0x42;
        op = (rnd >> 8) % 256;
        quarter = (rnd >> 24) % 4;
        XMEMSET(data, addr[0] + 1, TEST_CH_STRESS_MSG_SZ);
        if (op < 24) {
            /* Still keyed on its peer */
            msg = test_dtls13_pool_unlink(&test_ch_stress_pool, &peer);
            if (msg != NULL && msg->peer.sz != peer.sz)
                test_ch_stress_bad[tno]++;
        }
        else {
            /* No check: the bytes are no ClientHello */
            (void)wolfssl_local_DtlsChPoolStore(&test_ch_stress_pool, NULL,
                &peer, 1, data, TEST_CH_STRESS_MSG_SZ,
                quarter * (TEST_CH_STRESS_MSG_SZ / 4),
                TEST_CH_STRESS_MSG_SZ / 4, NULL, &msg, NULL, NULL);
            /* Handed over complete and without its key */
            if (msg != NULL && (!msg->ready || msg->peer.sz != 0))
                test_ch_stress_bad[tno]++;
        }
        if (msg != NULL) {
            if (!test_ch_pool_msg_ok(msg, addr[0], TEST_CH_STRESS_MSG_SZ))
                test_ch_stress_bad[tno]++;
            test_ch_stress_out[tno]++;
            DtlsMsgListDelete(msg, NULL);
        }
    }
    if (wc_LockMutex(&test_ch_stress_mutex) == 0) {
        test_ch_stress_running--;
        wc_UnLockMutex(&test_ch_stress_mutex);
    }
    WOLFSSL_RETURN_FROM_THREAD(0);
}

/* Checks the pool while the workers run, until they are done. It sleeps
 * between snapshots: a snapshot holds the pool lock, and mutexes are not
 * fair, so without the sleep the workers starve on some schedulers. */
static THREAD_RETURN WOLFSSL_THREAD test_dtls13_ch_stress_monitor(void* args)
{
    int running = 1;

    (void)args;
    while (running > 0) {
        if (!test_ch_stress_snapshot(&test_ch_stress_pool))
            test_ch_stress_bad[TEST_CH_STRESS_THREADS]++;
        test_ch_stress_snaps++;
        XSLEEP_MS(1);
        if (wc_LockMutex(&test_ch_stress_mutex) != 0)
            break;
        running = test_ch_stress_running;
        wc_UnLockMutex(&test_ch_stress_mutex);
    }
    WOLFSSL_RETURN_FROM_THREAD(0);
}
#endif

/* Threads store, complete and release ClientHellos of many peers, shared and
 * their own, in one pool, past its budget, while one checks the list and that
 * the budget holds. */
int test_dtls13_ch_pool_stress_threads(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(SINGLE_THREADED)
    THREAD_TYPE threads[TEST_CH_STRESS_THREADS + 1];
    func_args args[TEST_CH_STRESS_THREADS + 1];
    int out = 0;
    int i;

    XMEMSET(args, 0, sizeof(args));
    XMEMSET(test_ch_stress_bad, 0, sizeof(test_ch_stress_bad));
    XMEMSET(test_ch_stress_out, 0, sizeof(test_ch_stress_out));
    test_ch_stress_snaps = 0;
    test_ch_stress_running = TEST_CH_STRESS_THREADS;
    ExpectTrue(TEST_CH_STRESS_PEERS * TEST_DTLS_MSG_RETAINS(2, 1,
        TEST_CH_STRESS_MSG_SZ / 4) > TEST_DTLS_RX_UNVERIFIED_LIMIT);
    ExpectIntEQ(wc_InitMutex(&test_ch_stress_mutex), 0);
    ExpectIntEQ(wolfssl_local_DtlsChPoolInit(&test_ch_stress_pool), 0);
    if (EXPECT_FAIL())
        return EXPECT_RESULT();
    for (i = 0; i <= TEST_CH_STRESS_THREADS; i++) {
        args[i].argc = i;
        start_thread(i < TEST_CH_STRESS_THREADS ?
            test_dtls13_ch_stress_worker : test_dtls13_ch_stress_monitor,
            &args[i], &threads[i]);
    }
    for (i = 0; i <= TEST_CH_STRESS_THREADS; i++)
        join_thread(threads[i]);
    for (i = 0; i < TEST_CH_STRESS_THREADS; i++) {
        ExpectIntEQ(test_ch_stress_bad[i], 0);
        out += test_ch_stress_out[i];
    }
    ExpectIntEQ(test_ch_stress_bad[TEST_CH_STRESS_THREADS], 0);
    ExpectIntGT(test_ch_stress_snaps, 0);
    ExpectIntGT(out, 0);
    ExpectTrue(test_dtls13_pool_ok(&test_ch_stress_pool));
    ExpectIntLE(test_dtls13_pool_count(&test_ch_stress_pool),
        TEST_CH_STRESS_PEERS +
        (TEST_CH_STRESS_THREADS - 1) * TEST_CH_STRESS_OWN);
    wolfssl_local_DtlsChPoolFree(&test_ch_stress_pool, NULL);
    ExpectIntEQ(test_dtls13_pool_bytes(&test_ch_stress_pool), 0);
    ExpectIntEQ(wc_FreeMutex(&test_ch_stress_mutex), 0);
#endif
    return EXPECT_RESULT();
}

int test_dtls_empty_keyshare_with_cookie(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char ch_empty_keyshare_with_cookie[] = {
        0x16, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01,
        0x12, 0x01, 0x00, 0x01, 0x06, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x06, 0xfe, 0xfd, 0xfb, 0x8c, 0x9b, 0x28, 0xae, 0x50, 0x1c, 0x4d, 0xf3,
        0xb8, 0xcf, 0x4d, 0xd8, 0x7e, 0x93, 0x13, 0x7b, 0x9e, 0xd9, 0xeb, 0xe9,
        0x13, 0x4b, 0x0d, 0x7f, 0x2e, 0x43, 0x62, 0x8c, 0xe4, 0x57, 0x79, 0x00,
        0x00, 0x00, 0x36, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2c, 0xc0,
        0x2b, 0xc0, 0x30, 0xc0, 0x2f, 0x00, 0x9f, 0x00, 0x9e, 0xcc, 0xa9, 0xcc,
        0xa8, 0xcc, 0xaa, 0xc0, 0x27, 0xc0, 0x23, 0xc0, 0x28, 0xc0, 0x24, 0xc0,
        0x0a, 0xc0, 0x09, 0xc0, 0x14, 0xc0, 0x13, 0x00, 0x6b, 0x00, 0x67, 0x00,
        0x39, 0x00, 0x33, 0xcc, 0x14, 0xcc, 0x13, 0xcc, 0x15, 0x01, 0x00, 0x00,
        0xa6, 0x00, 0x2b, 0x00, 0x03, 0x02, 0xfe, 0xfc, 0x00, 0x2c, 0x00, 0x47,
        0x00, 0x45, 0x20, 0xee, 0x4b, 0x17, 0x70, 0x63, 0xa0, 0x4c, 0x82, 0xbf,
        0x43, 0x01, 0x7d, 0x8d, 0xc1, 0x1b, 0x4e, 0x9b, 0xa0, 0x3c, 0x53, 0x1f,
        0xb7, 0xd1, 0x10, 0x81, 0xa8, 0xdf, 0xdf, 0x8c, 0x7f, 0xf3, 0x11, 0x13,
        0x01, 0x02, 0x3d, 0x3b, 0x7d, 0x14, 0x2c, 0x31, 0xb3, 0x60, 0x72, 0x4d,
        0xe5, 0x1a, 0xb2, 0xa3, 0x61, 0x77, 0x73, 0x03, 0x40, 0x0e, 0x5f, 0xc5,
        0x61, 0x38, 0x43, 0x56, 0x21, 0x4a, 0x95, 0xd5, 0x35, 0xa8, 0x0d, 0x00,
        0x0d, 0x00, 0x2a, 0x00, 0x28, 0x06, 0x03, 0x05, 0x03, 0x04, 0x03, 0x02,
        0x03, 0xfe, 0x0b, 0xfe, 0x0e, 0xfe, 0xa0, 0xfe, 0xa3, 0xfe, 0xa5, 0x08,
        0x06, 0x08, 0x0b, 0x08, 0x05, 0x08, 0x0a, 0x08, 0x04, 0x08, 0x09, 0x06,
        0x01, 0x05, 0x01, 0x04, 0x01, 0x03, 0x01, 0x02, 0x01, 0x00, 0x0a, 0x00,
        0x18, 0x00, 0x16, 0x00, 0x19, 0x00, 0x18, 0x00, 0x17, 0x00, 0x15, 0x01,
        0x00, 0x02, 0x3a, 0x02, 0x3c, 0x02, 0x3d, 0x2f, 0x3a, 0x2f, 0x3c, 0x2f,
        0x3d, 0x00, 0x16, 0x00, 0x00, 0x00, 0x33, 0x00, 0x02, 0x00, 0x00
    };
    DtlsRecordLayerHeader* dtlsRH;
    byte sequence_number[8];

    XMEMSET(&sequence_number, 0, sizeof(sequence_number));
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, NULL, &ctx_s, NULL, &ssl_s,
        NULL, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char *)ch_empty_keyshare_with_cookie,
            sizeof(ch_empty_keyshare_with_cookie)), 0);

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Expect an alert. A plaintext alert should be exactly 15 bytes. */
    ExpectIntEQ(test_ctx.c_len, 15);
    dtlsRH = (DtlsRecordLayerHeader*)test_ctx.c_buff;
    ExpectIntEQ(dtlsRH->type, alert);
    ExpectIntEQ(dtlsRH->pvMajor, DTLS_MAJOR);
    ExpectIntEQ(dtlsRH->pvMinor, DTLSv1_2_MINOR);
    sequence_number[7] = 1;
    ExpectIntEQ(XMEMCMP(sequence_number, dtlsRH->sequence_number,
            sizeof(sequence_number)), 0);
    ExpectIntEQ(dtlsRH->length[0], 0);
    ExpectIntEQ(dtlsRH->length[1], 2);
    ExpectIntEQ(test_ctx.c_buff[13], alert_fatal);
    ExpectIntEQ(test_ctx.c_buff[14], illegal_parameter);

    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_missing_finished_client(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char test_str[] = "test string";
    char test_buf[sizeof(test_str)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* HRR */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server first flight with finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Let's clear the output */
    test_memio_clear_buffer(&test_ctx, 1);
    /* Let's send some app data */
    ExpectIntEQ(wolfSSL_write(ssl_s, test_str, sizeof(test_str)),
                sizeof(test_str));
    /* Client second flight with finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server should not error out on a missing finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Client rtx second flight with finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), 1);
    /* Client */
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

int test_dtls13_missing_finished_server(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char test_str[] = "test string";
    char test_buf[sizeof(test_str)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* HRR */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server first flight with finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Client second flight with finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Let's clear the output */
    test_memio_clear_buffer(&test_ctx, 0);
    ExpectFalse(wolfSSL_is_init_finished(ssl_c));
    /* Let's send some app data */
    ExpectIntEQ(wolfSSL_write(ssl_c, test_str, sizeof(test_str)),
                sizeof(test_str));
    /* Server should not error out on a missing finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Client rtx second flight with finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server first flight with finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), 1);
    /* Let's send some app data */
    ExpectIntEQ(wolfSSL_write(ssl_c, test_str, sizeof(test_str)),
                sizeof(test_str));
    ExpectIntEQ(wolfSSL_read(ssl_s, test_buf, sizeof(test_buf)),
                sizeof(test_str));
    ExpectBufEQ(test_buf, test_str, sizeof(test_str));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
struct DtlsFinishedWriter {
    struct test_memio_ctx* io;
    int error;
};

static int dtls13_block_finished(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    struct DtlsFinishedWriter* writer = (struct DtlsFinishedWriter*)ctx;

    if (writer->error != 0 && ssl->options.connectState == FIRST_REPLY_FOURTH &&
            !ssl->dtls13SendingAckOrRtx) {
        int error = writer->error;
        writer->error = 0;
        return error;
    }
    return test_memio_write_cb(ssl, buf, sz, writer->io);
}

static int dtls13_finished_send_error(int sendError)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    struct DtlsFinishedWriter writer;
    word16 seq = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* HRR */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* Server first flight with finished */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Deliver preceding ACKs and intercept only the client's Finished. */
    writer.io = &test_ctx;
    writer.error = sendError;
    if (EXPECT_SUCCESS()) {
        seq = ssl_c->keys.dtls_handshake_number;
        wolfSSL_SSLSetIOSend(ssl_c, dtls13_block_finished);
        wolfSSL_SetIOWriteCtx(ssl_c, &writer);
    }
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(writer.error, 0);
    if (sendError == WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_WANT_WRITE)) {
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);
        ExpectIntEQ(ssl_c->keys.dtls_handshake_number, seq + 1);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(ssl_c->keys.dtls_handshake_number, seq + 1);
        ExpectIntEQ(ssl_s->msgsReceived.got_finished, 1);
    }
    else {
        ExpectIntEQ(ssl_c->error, WC_NO_ERR_TRACE(SOCKET_ERROR_E));
        ExpectIntEQ(ssl_c->keys.dtls_handshake_number, seq);
        ExpectIntEQ(ssl_s->msgsReceived.got_finished, 0);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

int test_dtls13_finished_send_error_propagation(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    ExpectIntEQ(dtls13_finished_send_error(WOLFSSL_CBIO_ERR_WANT_WRITE),
        TEST_SUCCESS);
    ExpectIntEQ(dtls13_finished_send_error(WOLFSSL_CBIO_ERR_CONN_CLOSE),
        TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}


/*----------------------------------------------------------------------------*/
/* DTLSv1.3-only tests moved from test_dtls.c (isolated from DTLS<=1.2 code)  */
/*----------------------------------------------------------------------------*/

/*-- basic_connection_id (test_dtls.c lines 422,580) ---*/
int test_dtls13_basic_connection_id(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_DTLS_CID)
    unsigned char client_cid[] = { 9, 8, 7, 6, 5, 4, 3, 2, 1, 0 };
    unsigned char server_cid[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    unsigned char readBuf[50];
    void *        cid = NULL;
    const char* params[] = {
#ifndef NO_SHA256
#ifdef WOLFSSL_AES_128
#ifdef HAVE_AESGCM
        "TLS13-AES128-GCM-SHA256",
#endif
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        "TLS13-CHACHA20-POLY1305-SHA256",
#endif
#ifdef HAVE_AESCCM
        "TLS13-AES128-CCM-8-SHA256",
        "TLS13-AES128-CCM-SHA256",
#endif
#endif
#ifdef HAVE_NULL_CIPHER
        "TLS13-SHA256-SHA256",
#endif
#endif
    };
    size_t i;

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
        WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
        WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
        struct test_memio_ctx test_ctx;

        printf("Testing %s ... ", params[i]);

        XMEMSET(&test_ctx, 0, sizeof(test_ctx));

        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
            wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c, params[i]), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s, params[i]), WOLFSSL_SUCCESS);

        ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_c), 1);
        ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_c, server_cid, sizeof(server_cid)),
                1);
        ExpectIntEQ(wolfSSL_dtls_cid_use(ssl_s), 1);
        ExpectIntEQ(wolfSSL_dtls_cid_set(ssl_s, client_cid, sizeof(client_cid)),
                1);

        /* CH1 */
        ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectNull(CLIENT_CID());
        /* HRR */
        ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectNull(SERVER_CID());
        /* CH2 */
        ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectNull(CLIENT_CID());
        /* Server first flight */
        ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectNotNull(SERVER_CID());
        /* Client second flight */
        ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectNotNull(CLIENT_CID());
        /* Server process flight */
        ExpectIntEQ(wolfSSL_negotiate(ssl_s), 1);
        /* Client process flight */
        ExpectIntEQ(wolfSSL_negotiate(ssl_c), 1);

        /* Write some data */
        ExpectIntEQ(wolfSSL_write(ssl_c, params[i], (int)XSTRLEN(params[i])),
                XSTRLEN(params[i]));
        ExpectNotNull(CLIENT_CID());
        ExpectIntEQ(wolfSSL_write(ssl_s, params[i], (int)XSTRLEN(params[i])),
                XSTRLEN(params[i]));
        ExpectNotNull(SERVER_CID());
        /* Read the data */
        XMEMSET(readBuf, 0, sizeof(readBuf));
        ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)),
                XSTRLEN(params[i]));
        ExpectStrEQ(readBuf, params[i]);
        XMEMSET(readBuf, 0, sizeof(readBuf));
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)),
                XSTRLEN(params[i]));
        ExpectStrEQ(readBuf, params[i]);
        /* Write short data */
        ExpectIntEQ(wolfSSL_write(ssl_c, params[i], 1), 1);
        ExpectNotNull(CLIENT_CID());
        ExpectIntEQ(wolfSSL_write(ssl_s, params[i], 1), 1);
        ExpectNotNull(SERVER_CID());
        /* Read the short data */
        XMEMSET(readBuf, 0, sizeof(readBuf));
        ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), 1);
        ExpectIntEQ(readBuf[0], params[i][0]);
        XMEMSET(readBuf, 0, sizeof(readBuf));
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 1);
        ExpectIntEQ(readBuf[0], params[i][0]);
        /* Write some data but with wrong CID */
        ExpectIntEQ(wolfSSL_write(ssl_c, params[i], (int)XSTRLEN(params[i])),
                XSTRLEN(params[i]));
        /* Reset client cid. */
        ExpectNotNull(cid = CLIENT_CID());
        RESET_CID(cid);
        ExpectIntEQ(wolfSSL_write(ssl_s, params[i], (int)XSTRLEN(params[i])),
                XSTRLEN(params[i]));
        /* Reset server cid. */
        ExpectNotNull(cid = SERVER_CID());
        RESET_CID(cid);
        /* Try to read the data but it shouldn't be there */
        ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

        /* Close connection */
        ExpectIntEQ(wolfSSL_shutdown(ssl_c), WOLFSSL_SHUTDOWN_NOT_DONE);
        ExpectNotNull(CLIENT_CID());
        ExpectIntEQ(wolfSSL_shutdown(ssl_s), WOLFSSL_SHUTDOWN_NOT_DONE);
        ExpectNotNull(SERVER_CID());
        ExpectIntEQ(wolfSSL_shutdown(ssl_c), 1);
        ExpectIntEQ(wolfSSL_shutdown(ssl_s), 1);

        if (EXPECT_SUCCESS())
            printf("ok\n");
        else
            printf("failed\n");

        wolfSSL_free(ssl_c);
        wolfSSL_CTX_free(ctx_c);
        wolfSSL_free(ssl_s);
        wolfSSL_CTX_free(ctx_s);
    }

#undef CLIENT_CID
#undef SERVER_CID
#undef RESET_CID

#endif
    return EXPECT_RESULT();
}

/*-- hrr_want_write (test_dtls.c lines 588,639) ---*/
int test_dtls13_hrr_want_write(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    const char msg[] = "hello";
    const int msgLen = sizeof(msg);
    struct test_memio_ctx test_ctx;
    char readBuf[sizeof(msg)];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
        0);

    /* Client sends first ClientHello */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* Force server to hit WANT_WRITE when producing the HRR */
    test_memio_simulate_want_write(&test_ctx, 0, 1);
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_WRITE);

    /* Allow the server to flush the HRR and proceed */
    test_memio_simulate_want_write(&test_ctx, 0, 0);
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* Resume the DTLS 1.3 handshake */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Verify post-handshake application data in both directions */
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);

    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, msgLen), msgLen);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- want_write_send_cb_helper (test_dtls.c lines 641,655) ---*/
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
struct test_dtls13_wwrite_ctx {
    int want_write;
    struct test_memio_ctx *text_ctx;
};
static int test_dtls13_want_write_send_cb(WOLFSSL *ssl, char *data, int sz, void *ctx)
{
    struct test_dtls13_wwrite_ctx *wwctx = (struct test_dtls13_wwrite_ctx *)ctx;
    wwctx->want_write = !wwctx->want_write;
    if (wwctx->want_write) {
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    }
    return test_memio_write_cb(ssl, data, sz, wwctx->text_ctx);
}
#endif

/*-- every_write_want_write (test_dtls.c lines 665,740) ---*/
int test_dtls13_every_write_want_write(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char msg[] = "want-write";
    const int msgLen = sizeof(msg);
    char readBuf[sizeof(msg)];
    struct test_dtls13_wwrite_ctx wwctx_c;
    struct test_dtls13_wwrite_ctx wwctx_s;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
        0);

    wwctx_c.want_write = 0;
    wwctx_c.text_ctx = &test_ctx;
    wolfSSL_SetIOWriteCtx(ssl_c, &wwctx_c);
    wolfSSL_SSLSetIOSend(ssl_c, test_dtls13_want_write_send_cb);
    wwctx_s.want_write = 0;
    wwctx_s.text_ctx = &test_ctx;
    wolfSSL_SetIOWriteCtx(ssl_s, &wwctx_s);
    wolfSSL_SSLSetIOSend(ssl_s, test_dtls13_want_write_send_cb);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);

    ExpectTrue(wolfSSL_is_init_finished(ssl_c));
    ExpectTrue(wolfSSL_is_init_finished(ssl_s));

    test_memio_simulate_want_write(&test_ctx, 0, 0);
    test_memio_simulate_want_write(&test_ctx, 1, 0);

    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);
    wolfSSL_SSLSetIOSend(ssl_c, test_memio_write_cb);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    wolfSSL_SSLSetIOSend(ssl_s, test_memio_write_cb);

    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);

    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, msgLen), msgLen);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);

    test_memio_simulate_want_write(&test_ctx, 0, 1);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, msgLen), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_WRITE);
    test_memio_simulate_want_write(&test_ctx, 0, 0);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, msgLen), msgLen);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);

    XMEMSET(readBuf, 0, sizeof(readBuf));
    test_memio_simulate_want_write(&test_ctx, 1, 1);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);
    test_memio_simulate_want_write(&test_ctx, 1, 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_key_update_want_write(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_RW_THREADED)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char msg[] = "key-update";
    const int msgLen = sizeof(msg);
    const w64wrapper newEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    char readBuf[sizeof(msg)];
    int sMsgCount = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    for (i = 0; i < 4; i++) {
        ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    }
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_c), 0);
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_s), 0);

    /* Server processes the KeyUpdate but its response is blocked */
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
    test_memio_simulate_want_write(&test_ctx, 0, 1);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_WRITE);
    ExpectTrue(w64Equal(ssl_s->dtls13PeerEpoch, newEpoch));

    /* Client retransmits the KeyUpdate before any ACK can reach it */
    sMsgCount = test_ctx.s_msg_count;
    if (wolfSSL_dtls13_use_quick_timeout(ssl_c))
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntGT(test_ctx.s_msg_count, sMsgCount);

    test_memio_simulate_want_write(&test_ctx, 0, 0);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, msgLen), msgLen);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);
    for (i = 0; i < 4; i++) {
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    }

    /* The retransmission must not advance the epoch a second time */
    ExpectTrue(w64Equal(ssl_s->dtls13PeerEpoch, newEpoch));
    ExpectTrue(w64Equal(ssl_c->dtls13Epoch, newEpoch));
    ExpectTrue(w64Equal(ssl_c->dtls13PeerEpoch, newEpoch));
    ExpectTrue(w64Equal(ssl_s->dtls13Epoch, newEpoch));
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_c), 0);
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_s), 0);

    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
static int simultaneous_key_updates(int delayAck)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx io;
    const w64wrapper next = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    word16 clientSeq = 0, serverSeq = 0;
    char buf[1];
    int i;

    XMEMSET(&io, 0, sizeof(io));
    ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    for (i = 0; i < 4 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
        TEST_DTLS13_PUMP(ssl_c);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), -1);
        TEST_DTLS13_PUMP(ssl_s);
    }

    /* Each peer requests an update before reading the other's request. */
    if (EXPECT_SUCCESS()) {
        clientSeq = ssl_c->keys.dtls_handshake_number;
        serverSeq = ssl_s->keys.dtls_handshake_number;
    }
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 1);
    ExpectIntEQ(ssl_s->dtls13WaitKeyUpdateAck, 1);
    if (delayAck && EXPECT_SUCCESS()) {
        int queued;

        ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
        TEST_DTLS13_PUMP(ssl_c);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), -1);
        TEST_DTLS13_PUMP(ssl_s);
        ExpectTrue(w64Equal(ssl_s->dtls13PeerEpoch, next));
        ExpectIntGT(io.c_msg_count, 0);
        ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 1);

        /* Leave the server's ACK queued until the client retransmits. */
        queued = io.s_msg_count;
        if (wolfSSL_dtls13_use_quick_timeout(ssl_c))
            ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntGT(io.s_msg_count, queued);
    }
    for (i = 0; i < 4 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
        TEST_DTLS13_PUMP(ssl_c);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), -1);
        TEST_DTLS13_PUMP(ssl_s);
    }
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_c), 0);
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_s), 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, "c", 1), 1);
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), 1);
    ExpectIntEQ(buf[0], 'c');
    ExpectIntEQ(wolfSSL_write(ssl_s, "s", 1), 1);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), 1);
    ExpectIntEQ(buf[0], 's');
    /* Each peer received the other's update and sent exactly one of its own. */
    ExpectIntEQ(ssl_c->keys.dtls_handshake_number, clientSeq + 1);
    ExpectIntEQ(ssl_s->keys.dtls_handshake_number, serverSeq + 1);
    ExpectTrue(w64Equal(ssl_c->dtls13PeerEpoch, next));
    ExpectTrue(w64Equal(ssl_s->dtls13PeerEpoch, next));
#if !defined(WOLFSSL_RW_THREADED) || defined(WOLFSSL_THREADED_CRYPT)
    /* These paths also install the acknowledged sending keys. */
    ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 0);
    ExpectIntEQ(ssl_s->dtls13WaitKeyUpdateAck, 0);
    ExpectTrue(w64Equal(ssl_c->dtls13Epoch, next));
    ExpectTrue(w64Equal(ssl_s->dtls13Epoch, next));
#endif

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif

int test_dtls13_simultaneous_key_updates(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    ExpectIntEQ(simultaneous_key_updates(0), TEST_SUCCESS);
    ExpectIntEQ(simultaneous_key_updates(1), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* Each post-handshake request needs a fresh proof of the client's identity. */
int test_dtls13_repeated_client_auth(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_POST_HANDSHAKE_AUTH) \
    && !defined(WOLFSSL_NO_CLIENT_AUTH) && !defined(NO_RSA)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx io;
    struct DtlsFinishedWriter writer;
    char buf;
    int round;

    XMEMSET(&io, 0, sizeof(io));
    ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_s, cliCertFile, NULL),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_certificate_file(ssl_c, cliCertFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl_c, cliKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_allow_post_handshake_auth(ssl_c), 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_POST_HANDSHAKE, NULL);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(ssl_s->options.havePeerCert, 0);
    wolfSSL_set_verify(ssl_s, WOLFSSL_VERIFY_PEER |
        WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    ExpectIntEQ(wolfSSL_set_group_messages(ssl_s), WOLFSSL_SUCCESS);
    for (round = 0; round < 2 && EXPECT_SUCCESS(); round++) {
        /* Flush the second request on the next write after backpressure. */
        test_memio_simulate_want_write(&io, 0, round);
        ExpectIntEQ(wolfSSL_request_certificate(ssl_s), round ?
            WOLFSSL_ERROR_WANT_WRITE : WOLFSSL_SUCCESS);
        test_memio_simulate_want_write(&io, 0, 0);
        ExpectIntEQ(ssl_s->options.havePeerCert, 0);
        ExpectIntEQ(ssl_s->options.havePeerVerify, 0);
        ExpectIntEQ(wolfSSL_write(ssl_s, "s", 1), 1);
        ExpectIntEQ(wolfSSL_read(ssl_c, &buf, 1), 1);
        ExpectIntEQ(buf, 's');
        TEST_DTLS13_PUMP(ssl_c);
        ExpectIntEQ(wolfSSL_write(ssl_c, "c", 1), 1);
        ExpectIntEQ(wolfSSL_read(ssl_s, &buf, 1), 1);
        ExpectIntEQ(buf, 'c');
        TEST_DTLS13_PUMP(ssl_s);
        ExpectIntEQ(ssl_s->options.havePeerCert, 1);
        ExpectIntEQ(ssl_s->options.havePeerVerify, 1);
        ExpectIntEQ(ssl_s->msgsReceived.got_finished, 1);
    }

    /* A transport close during the next proof's Finished aborts that round. */
    ExpectIntEQ(wolfSSL_request_certificate(ssl_s), WOLFSSL_SUCCESS);
    writer.io = &io;
    writer.error = WOLFSSL_CBIO_ERR_CONN_CLOSE;
    if (EXPECT_SUCCESS()) {
        wolfSSL_SSLSetIOSend(ssl_c, dtls13_block_finished);
        wolfSSL_SetIOWriteCtx(ssl_c, &writer);
    }
    ExpectIntEQ(wolfSSL_read(ssl_c, &buf, 1), WOLFSSL_FATAL_ERROR);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WOLFSSL_FATAL_ERROR),
        WC_NO_ERR_TRACE(POST_HAND_AUTH_ERROR));
    ExpectIntEQ(writer.error, 0);
    ExpectIntEQ(ssl_s->msgsReceived.got_finished, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- epochs (test_dtls.c lines 823,871) ---*/
int test_dtls13_epochs(void) {
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte input[20];
    word32 inOutIdx = 0;
    WOLFSSL_ALERT_HISTORY alertHistory;

    XMEMSET(input, 0, sizeof(input));

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    /* Some manual setup to enter the epoch check */
    if (ssl != NULL) ssl->options.tls1_3 = 1;

    inOutIdx = 0;
    if (ssl != NULL) ssl->keys.curEpoch64 = w64From32(0x0, 0x0);
    ExpectIntEQ(DoApplicationData(ssl, input, &inOutIdx, 0), SANITY_MSG_E);
    inOutIdx = 0;
    if (ssl != NULL) ssl->keys.curEpoch64 = w64From32(0x0, 0x2);
    ExpectIntEQ(DoApplicationData(ssl, input, &inOutIdx, 0), SANITY_MSG_E);

    if (ssl != NULL) ssl->keys.curEpoch64 = w64From32(0x0, 0x1);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, client_hello), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, server_hello), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, hello_verify_request), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, hello_retry_request), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, hello_request), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, encrypted_extensions), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, server_key_exchange), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, server_hello_done), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, client_key_exchange), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, certificate_request), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, certificate), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, certificate_verify), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, finished), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, certificate_status), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, change_cipher_hs), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, key_update), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, session_ticket), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, end_of_early_data), SANITY_MSG_E);
    /* RFC 9147 5.6.1: EndOfEarlyData is not used in DTLS 1.3 and its receipt
     * must terminate the connection with an unexpected_message alert. */
    ExpectIntEQ(wolfSSL_get_alert_history(ssl, &alertHistory), WOLFSSL_SUCCESS);
    ExpectIntEQ(alertHistory.last_tx.level, alert_fatal);
    ExpectIntEQ(alertHistory.last_tx.code, unexpected_message);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, message_hash), SANITY_MSG_E);
    ExpectIntEQ(Dtls13CheckEpoch(ssl, no_shake), SANITY_MSG_E);

    wolfSSL_CTX_free(ctx);
    wolfSSL_free(ssl);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_alert_with_pending_output(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char msg[1300];

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(msg, 'A', sizeof(msg));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Stall the transport, then queue a record big enough that adding the
     * alert would exceed the MTU. */
    test_ctx.s_force_want_write = 1;
    ExpectIntLT(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), 0);
    ExpectIntGT((int)ssl_s->buffers.outputBuffer.length, 1288);

    /* EndOfEarlyData is not valid in DTLS 1.3 and raises a fatal alert. */
    ExpectIntEQ(Dtls13CheckEpoch(ssl_s, end_of_early_data), SANITY_MSG_E);

    ExpectIntLE((int)(ssl_s->buffers.outputBuffer.idx +
                      ssl_s->buffers.outputBuffer.length),
                (int)ssl_s->buffers.outputBuffer.bufferSize);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- ack_order (test_dtls.c lines 873,951) ---*/
int test_dtls13_ack_order(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char readBuf[50];
    word32 length = 0;
    /* struct {
     *     uint64 epoch;
     *     uint64 sequence_number;
     * } RecordNumber;
     * Big endian */
    static const unsigned char expected_output[] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06,
    };

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Get a populated DTLS object */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    /* Clear the buffer of any extra messages */
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_ctx.s_len, 0);

    /* Add seen records */
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 3), w64From32(0, 2)), 0);
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 3), w64From32(0, 0)), 0);
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 3), w64From32(0, 1)), 0);
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 3), w64From32(0, 4)), 0);
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 2), w64From32(0, 0)), 0);
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 3), w64From32(0, 6)), 0);
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 3), w64From32(0, 6)), 0);
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 2), w64From32(0, 1)), 0);
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 2), w64From32(0, 2)), 0);
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 2), w64From32(0, 2)), 0);
    ExpectIntEQ(Dtls13WriteAckMessage(ssl_c, ssl_c->dtls13Rtx.seenRecords,
            ssl_c->dtls13Rtx.seenRecordsCount, &length), 0);

    if (EXPECT_SUCCESS()) {
        /* must zero the span reserved for the header to avoid read of uninited
         * data.
         */
        XMEMSET(ssl_c->buffers.outputBuffer.buffer, 0,
                5 /* DTLS13_UNIFIED_HEADER_SIZE */);
    }
    /* N * RecordNumber + 2 extra bytes for length */
    ExpectIntEQ(length, sizeof(expected_output) + 2);
    ExpectNotNull(mymemmem(ssl_c->buffers.outputBuffer.buffer,
            ssl_c->buffers.outputBuffer.bufferSize, expected_output,
            sizeof(expected_output)));

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- ack_overflow (test_dtls.c lines 953,1010) ---*/
int test_dtls13_ack_overflow(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char readBuf[50];
    word32 length = 0;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* Flush the ACK those reads scheduled, so the seen-record list starts
     * empty and the counts below are exact. */
    TEST_DTLS13_PUMP(ssl_c);
    TEST_DTLS13_PUMP(ssl_s);

    /* Edge case 1: one below limit - all inserts must succeed */
    for (i = 0; i < DTLS13_ACK_MAX_RECORDS - 1; i++) {
        ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 0),
                                    w64From32(0, (word32)i)), 0);
    }
    ExpectIntEQ(ssl_c->dtls13Rtx.seenRecordsCount, DTLS13_ACK_MAX_RECORDS - 1);

    /* Edge case 2: insert the last allowed record - must succeed */
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 0),
                    w64From32(0, (word32)(DTLS13_ACK_MAX_RECORDS - 1))), 0);
    ExpectIntEQ(ssl_c->dtls13Rtx.seenRecordsCount, DTLS13_ACK_MAX_RECORDS);

    /* Writing a full-but-valid list must succeed */
    ExpectIntEQ(Dtls13WriteAckMessage(ssl_c, ssl_c->dtls13Rtx.seenRecords,
                    ssl_c->dtls13Rtx.seenRecordsCount, &length), 0);

    /* Edge case 3: one over limit - must be silently dropped */
    ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 0),
                    w64From32(0, (word32)DTLS13_ACK_MAX_RECORDS)), 0);
    ExpectIntEQ(ssl_c->dtls13Rtx.seenRecordsCount, DTLS13_ACK_MAX_RECORDS);

    if (EXPECT_SUCCESS()) {
        /* Bypass the insert guard to force the list one element over the limit,
         * then verify Dtls13WriteAckMessage errors out instead of
         * overflowing. */
        ssl_c->dtls13Rtx.seenRecordsCount = 0;
        ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 1),
                        w64From32(0, (word32)DTLS13_ACK_MAX_RECORDS)), 0);
        ssl_c->dtls13Rtx.seenRecordsCount =
                                           (word16)(DTLS13_ACK_MAX_RECORDS + 1);
        ExpectIntEQ(Dtls13WriteAckMessage(ssl_c, ssl_c->dtls13Rtx.seenRecords,
                        ssl_c->dtls13Rtx.seenRecordsCount, &length), BUFFER_E);
    }

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- ack_dup_write_counter (test_dtls.c lines 1012,1069) ---*/
int test_dtls13_ack_dup_write_counter(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(HAVE_WRITE_DUP)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL *ssl_c2 = NULL;
    struct test_memio_ctx test_ctx;
    unsigned char readBuf[50];
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Drain any post-handshake messages */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* Split ssl_c: ssl_c becomes READ_DUP_SIDE, ssl_c2 becomes WRITE_DUP_SIDE */
    ExpectNotNull(ssl_c2 = wolfSSL_write_dup(ssl_c));

    /* Cycle 1: add records, trigger handoff, verify counter is reset to 0 */
    for (i = 0; i < 5; i++)
        ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 3),
                                    w64From32(0, (word32)i)), 0);
    ExpectIntEQ(ssl_c->dtls13Rtx.seenRecordsCount, 5);
    ssl_c->dtls13Rtx.sendAcks = 1;
    ExpectIntEQ(wolfssl_local_Dtls13DoScheduledWork(ssl_c), 0);
    /* seenRecords ownership was transferred to dupWrite->sendAckList;
     * seenRecordsCount must be reset to 0,  not left at 5. */
    ExpectNull(ssl_c->dtls13Rtx.seenRecords);
    ExpectIntEQ(ssl_c->dtls13Rtx.seenRecordsCount, 0);

    /* Cycle 2 (different epoch to avoid the dup-filter): verify the counter
     * did not accumulate across the previous transfer.  Without the fix,
     * seenRecordsCount would now be 10 after this second batch. */
    for (i = 0; i < 5; i++)
        ExpectIntEQ(Dtls13RtxAddAck(ssl_c, w64From32(0, 4),
                                    w64From32(0, (word32)i)), 0);
    ExpectIntEQ(ssl_c->dtls13Rtx.seenRecordsCount, 5);
    ssl_c->dtls13Rtx.sendAcks = 1;
    ExpectIntEQ(wolfssl_local_Dtls13DoScheduledWork(ssl_c), 0);
    ExpectNull(ssl_c->dtls13Rtx.seenRecords);
    ExpectIntEQ(ssl_c->dtls13Rtx.seenRecordsCount, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_c2);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- get_message_seq_helper (test_dtls.c lines 1850,1867) ---*/
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) &&                           \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS)
static int test_dtls13_get_message_seq(const char* msg, int msgSz,
    word16* msgSeq)
{
    int hsOff = DTLS_RECORD_HEADER_SZ;

    if (msg == NULL || msgSeq == NULL ||
            msgSz < DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ) {
        return BAD_FUNC_ARG;
    }

    *msgSeq = ((word16)(byte)msg[hsOff + 4] << 8) |
              (word16)(byte)msg[hsOff + 5];

    return WOLFSSL_SUCCESS;
}
#endif

/*-- ch2_rtx_no_ch1 (test_dtls.c lines 1869,1940) ---*/
int test_dtls13_ch2_rtx_no_ch1(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) &&                           \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* msg = NULL;
    int msgSz = 0;
    word16 ch1Seq = 0;
    int i;
    int foundCh1Seq = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
        0);

    /* To force HRR */
    ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);

    /* CH1 */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_memio_get_message(&test_ctx, 0, &msg, &msgSz, 0), 0);
    ExpectIntGE(msgSz, DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ);
    ExpectIntEQ(test_dtls13_get_message_seq(msg, msgSz, &ch1Seq),
        WOLFSSL_SUCCESS);

    /* HRR */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_ctx.c_msg_count, 0);

    /* CH2 */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_ctx.s_msg_count, 0);

    /* Drop CH2 and trigger the client retransmission timeout. */
    test_memio_clear_buffer(&test_ctx, 0);
    if (wolfSSL_dtls13_use_quick_timeout(ssl_c))
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntGT(test_ctx.s_msg_count, 0);

    for (i = 0; i < test_ctx.s_msg_count && EXPECT_SUCCESS(); i++) {
        int hsOff = DTLS_RECORD_HEADER_SZ;
        word16 msgSeq = 0;

        ExpectIntEQ(test_memio_get_message(&test_ctx, 0, &msg, &msgSz, i), 0);
        /* memio stores one DTLS record per message in this handshake path. */
        if (msgSz >= DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ &&
                (byte)msg[0] == handshake && msg[hsOff] == client_hello) {
            ExpectIntEQ(test_dtls13_get_message_seq(msg, msgSz, &msgSeq),
                WOLFSSL_SUCCESS);
            if (msgSeq == ch1Seq)
                foundCh1Seq = 1;
        }
    }

    ExpectIntEQ(foundCh1Seq, 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- frag_ch2_with_ch1_rtx (test_dtls.c lines 1942,2068) ---*/
int test_dtls13_frag_ch2_with_ch1_rtx(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) &&                           \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS) &&                        \
    defined(WOLFSSL_DTLS_MTU) && defined(WOLFSSL_DTLS_CH_FRAG) &&              \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    char hrr[TEST_MEMIO_BUF_SZ];
    int hrrSz = (int)sizeof(hrr);
    char ch1Rtx[TEST_MEMIO_BUF_SZ];
    int ch1RtxSz = (int)sizeof(ch1Rtx);
    char ch2[TEST_MEMIO_BUF_SZ];
    int ch2Sz = 0;
    int ch2MsgCount = 0;
    int ch2MsgSizes[TEST_MEMIO_MAX_MSGS] = {0};
    /* The DTLS record sequence number occupies the last 8 bytes of the
     * record header. */
    int recordSeqOff = DTLS_RECORD_HEADER_SZ - 8;
    int ch2Seq = 0;
    int ch1RtxSeq = 0;
    int off;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
        0);

    /* To force HRR */
    ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(ssl_s, 1), WOLFSSL_SUCCESS);

    /* CH1 */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* HRR */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(test_memio_copy_message(&test_ctx, 1, hrr, &hrrSz, 0), 0);

    /* Drop HRR, trigger CH1 retransmission, copy and drop it */
    test_memio_clear_buffer(&test_ctx, 1);
    if (wolfSSL_dtls13_use_quick_timeout(ssl_c))
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, ch1Rtx, &ch1RtxSz, 0), 0);
    test_memio_clear_buffer(&test_ctx, 0);

    /* Force CH2 fragmentation. MTU must be small enough to fragment but large
     * enough that the cookie extension lands in the first fragment, otherwise
     * the server can't validate it statelessly and the test scenario (server
     * stateful after frag 1) does not hold. With --enable-all (PQ groups in
     * supported_groups), the cookie extension can sit ~400 bytes into CH2; 600
     * gives margin while still producing multiple fragments (CH2 is ~2KB). */
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c, 600), WOLFSSL_SUCCESS);

    /* Forward HRR and let the client create fragmented CH2 */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1, hrr, hrrSz), 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    ExpectIntGT(test_ctx.s_msg_count, 1);
    ExpectIntLE(test_ctx.s_msg_count, TEST_MEMIO_MAX_MSGS);
    ExpectIntLE(test_ctx.s_len, (int)sizeof(ch2));
    if (EXPECT_SUCCESS()) {
        ch2Sz = test_ctx.s_len;
        ch2MsgCount = test_ctx.s_msg_count;
        XMEMCPY(ch2, test_ctx.s_buff, ch2Sz);
        XMEMCPY(ch2MsgSizes, test_ctx.s_msg_sizes,
            sizeof(ch2MsgSizes[0]) * (size_t)ch2MsgCount);

        ch2Seq = ((byte)ch2[recordSeqOff + 4] << 8) |
                 (byte)ch2[recordSeqOff + 5];
        ch1RtxSeq = ch2Seq + ch2MsgCount;

        /* Synthesize a CH1 retransmission that can pass the replay window after
         * the first CH2 fragment makes the server stateful. The handshake
         * message_seq remains the original CH1 value; only the DTLS record
         * sequence is moved past the fragmented CH2 flight */
        ch1Rtx[recordSeqOff + 0] = 0;
        ch1Rtx[recordSeqOff + 1] = 0;
        ch1Rtx[recordSeqOff + 2] = 0;
        ch1Rtx[recordSeqOff + 3] = 0;
        ch1Rtx[recordSeqOff + 4] = (byte)(ch1RtxSeq >> 8);
        ch1Rtx[recordSeqOff + 5] = (byte)ch1RtxSeq;
    }

    test_memio_clear_buffer(&test_ctx, 0);

    /* Deliver CH2 first fragment only. Now server is stateful */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, ch2, ch2MsgSizes[0]), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* Deliver the retransmitted CH1 between CH2 fragments, it should be
     * discarded as rtx */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, ch1Rtx, ch1RtxSz), 0);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    test_memio_clear_buffer(&test_ctx, 1);

    /* Deliver the rest of CH2 */
    off = ch2MsgSizes[0];
    for (i = 1; i < ch2MsgCount && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, ch2 + off,
            ch2MsgSizes[i]), 0);
        off += ch2MsgSizes[i];
    }

    /* Restore MTU so the client's input buffer can hold the full server
     * flight (e.g. an SH carrying a hybrid PQC key share). */
    ExpectIntEQ(wolfSSL_dtls_set_mtu(ssl_c, 1500), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- srtp_with_helper_and_stub (test_dtls.c lines 2276,2312) ---*/
#if defined(WOLFSSL_DTLS13) && defined(HAVE_SSL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_SRTP)
static int test_dtls_srtp_ctx_ready(WOLFSSL_CTX* ctx)
{
    EXPECT_DECLS;
    ExpectIntEQ(wolfSSL_CTX_set_tlsext_use_srtp(ctx, "SRTP_AEAD_AES_256_GCM:"
         "SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80:SRTP_AES128_CM_SHA1_32"),
          0);
    return EXPECT_RESULT();
}

int test_dtls_srtp(void)
{
    EXPECT_DECLS;
    test_ssl_cbf client_cbf;
    test_ssl_cbf server_cbf;

    XMEMSET(&client_cbf, 0, sizeof(client_cbf));
    XMEMSET(&server_cbf, 0, sizeof(server_cbf));

    client_cbf.method = wolfDTLSv1_3_client_method;
    client_cbf.ctx_ready = test_dtls_srtp_ctx_ready;
    server_cbf.method = wolfDTLSv1_3_server_method;
    server_cbf.ctx_ready = test_dtls_srtp_ctx_ready;

    ExpectIntEQ(test_wolfSSL_client_server_nofail_memio(&client_cbf,
        &server_cbf, NULL), TEST_SUCCESS);

    return EXPECT_RESULT();
}
#else
int test_dtls_srtp(void)
{
    EXPECT_DECLS;
    return EXPECT_RESULT();
}
#endif

/*-- min_rtx_interval (test_dtls.c lines 2890,2960) ---*/
int test_dtls13_min_rtx_interval(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && !defined(DTLS13_MIN_RTX_INTERVAL) && \
    defined(WOLFSSL_HAVE_MILLI_TIME)
    /* We don't want to test when DTLS13_MIN_RTX_INTERVAL is defined because
     * it may be too low to trigger reliably in a test. The default value is
     * 1 second which is sufficient for testing here. */
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int c_msg_count = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Setup DTLS 1.3 contexts */
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                    wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* CH0 */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* HRR */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* CH1 */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* SH ... FINISHED */
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* We should have SH ... FINISHED messages in the buffer */
    ExpectIntGE(test_ctx.c_msg_count, 2);

    /* Drop everything */
    test_memio_clear_buffer(&test_ctx, 1);

    /* First timeout. This one should trigger a retransmission */
    if (wolfSSL_dtls13_use_quick_timeout(ssl_s))
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    /* Save the message count to make sure no new messages are sent */
    ExpectIntGE(test_ctx.c_msg_count, 2);
    c_msg_count = test_ctx.c_msg_count;

    /* Second timeout. This one should not trigger a retransmission */
    if (wolfSSL_dtls13_use_quick_timeout(ssl_s))
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    /* This is the critical check. The message count should not increase
     * after the second timeout. DTLS13_MIN_RTX_INTERVAL should have blocked
     * retransmission here. */
    ExpectIntEQ(c_msg_count, test_ctx.c_msg_count);

    /* Now complete the handshake. We didn't clear the first retransmission
     * so the handshake should proceed without issues. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Cleanup */
    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(HAVE_ECC)
/* Give a fresh client a non-empty legacy_session_id. RFC 9147 Section 5.3
 * lets a client send the ID of a session a pre-DTLS 1.3 server set, and a
 * wolfSSL client resuming a DTLS 1.3 ticket sent the ticket-derived one before
 * it learned not to. GetTls13SessionId() sends it only when resuming. With no
 * ticket to offer, the handshake is still full. */
static void test_dtls13_force_session_id(WOLFSSL* ssl)
{
    if (ssl == NULL)
        return;
    XMEMSET(ssl->session->sessionID, 0x42, ID_LEN);
    ssl->session->sessionIDSz = ID_LEN;
    ssl->options.resuming = 1;
}
#endif

/*-- no_session_id_echo (test_dtls.c lines 2965,3044) ---*/
int test_dtls13_no_session_id_echo(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(HAVE_ECC) && !defined(WOLFSSL_DTLS13_ECHO_LEGACY_SESSION_ID)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    /* Pin to SECP256R1 to avoid a PQ-induced key-share HRR */
    int groups[] = { WOLFSSL_ECC_SECP256R1 };
    /* DTLS Record Header (13) + DTLS Handshake Header (12) +
     * ProtocolVersion (2) + Random (32): the legacy_session_id length byte
     * of a ClientHello, and of a ServerHello its echo. */
    int idIdx = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE16_LEN + RAN_LEN;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    /* Disable HRR cookie so the server directly sends a ServerHello */
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
    test_dtls13_force_session_id(ssl_c);

    /* Client sends a ClientHello with a non-empty legacy_session_id */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGE(test_ctx.s_len, idIdx + 1 + ID_LEN);
    ExpectIntEQ(test_ctx.s_buff[DTLS_RECORD_HEADER_SZ], client_hello);
    ExpectIntEQ(test_ctx.s_buff[idIdx], ID_LEN);

    /* Server processes ClientHello and sends ServerHello + flight */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* The ServerHello on the wire does not echo it */
    ExpectIntGE(test_ctx.c_len, idIdx + 1);
    ExpectIntEQ(test_ctx.c_buff[0], handshake);
    ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ], server_hello);
    ExpectIntEQ(test_ctx.c_buff[idIdx], 0);

    /* Complete the handshake */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A DTLS 1.3 client resuming a DTLS 1.3 session sends an empty
 * legacy_session_id (RFC 9147 Section 5.3). The session's ID is the client's
 * own, taken from its ticket, and no pre-DTLS 1.3 server set it. A server that
 * rebuilds its transcript from the cookie and puts the client's ID in the
 * HelloRetryRequest it hashes, although the one it sent echoed none, as
 * OpenSSL 4.1 does, derives other handshake keys and the resumption fails. */
int test_dtls13_resume_empty_session_id(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(HAVE_SESSION_TICKET) && !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB) && \
    defined(HAVE_ECC)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION *sess = NULL;
    char readBuf[1];
    /* Pin to SECP256R1 to avoid a PQ-induced key-share HRR */
    int groups[] = { WOLFSSL_ECC_SECP256R1 };
    int idIdx = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE16_LEN + RAN_LEN;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    /* Read to process the NewSessionTicket */
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(sess = wolfSSL_get1_session(ssl_c));
    /* The session holds the ticket-derived ID (SetTicket()) */
    ExpectIntEQ(sess->sessionIDSz, ID_LEN);

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;

    /* Resume with the cookie exchange on, as against OpenSSL's s_server. The
     * contexts are kept: the server's holds the ticket key. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, sess), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);

    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGE(test_ctx.s_len, idIdx + 1);
    ExpectIntEQ(test_ctx.s_buff[DTLS_RECORD_HEADER_SZ], client_hello);
    ExpectIntEQ(test_ctx.s_buff[idIdx], 0);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);

    wolfSSL_SESSION_free(sess);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/*-- 5_9_0_compat (test_dtls.c lines 3049,3170) ---*/
int test_dtls13_5_9_0_compat(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_DTLS13_ECHO_LEGACY_SESSION_ID) && defined(HAVE_ECC)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    /* Pin to SECP256R1 to avoid a PQ-induced key-share HRR */
    int groups[] = { WOLFSSL_ECC_SECP256R1 };

    /* --- sub-test 1: direct ServerHello (HRR cookie disabled) ---
     * Exercises DoTls13ClientHello (change 1) and
     * SendTls13ServerHello (change 2). */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);
    test_dtls13_force_session_id(ssl_c);

    /* Client sends CH1 with non-empty legacy_session_id */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* Server processes CH1 and sends ServerHello */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* Verify that the ServerHello on the wire echoes the session ID.
     * Layout: DTLS Record Header (13) + DTLS Handshake Header (12) +
     *         ProtocolVersion (2) + Random (32) = byte 59 for
     *         legacy_session_id_echo length. */
    ExpectIntGE(test_ctx.c_len, 60);
    ExpectIntEQ(test_ctx.c_buff[0], handshake);
    ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ], server_hello);
    /* Confirm it is a real ServerHello, not an HRR (also encoded as a
     * ServerHello but bearing the HelloRetryRequest magic random). */
    ExpectIntNE(XMEMCMP(&test_ctx.c_buff[DTLS_RECORD_HEADER_SZ +
        DTLS_HANDSHAKE_HEADER_SZ + OPAQUE16_LEN], hrrRandom, RAN_LEN), 0);
    ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ +
        DTLS_HANDSHAKE_HEADER_SZ + OPAQUE16_LEN + RAN_LEN], ID_LEN);

    /* Complete the handshake - Finished MAC validates the transcript */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c); ssl_c = NULL;
    wolfSSL_free(ssl_s); ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c); ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s); ctx_s = NULL;

    /* --- sub-test 2: stateless HRR (HRR cookie enabled by default) ---
     * Exercises SendStatelessReplyDtls13 (change 4) and
     * RestartHandshakeHashWithCookie (change 3). */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(ssl_c, groups, 1), WOLFSSL_SUCCESS);
    test_dtls13_force_session_id(ssl_c);

    /* Client sends CH1 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    /* Server sends stateless HRR (SendStatelessReplyDtls13) */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* Verify the HRR echoes the session ID at the same wire offset */
    ExpectIntGE(test_ctx.c_len, 60);
    ExpectIntEQ(test_ctx.c_buff[0], handshake);
    ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ], server_hello);
    ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ +
        DTLS_HANDSHAKE_HEADER_SZ + OPAQUE16_LEN + RAN_LEN], ID_LEN);

    /* Complete the handshake - Finished MAC validates RestartHandshakeHashWithCookie */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_DTLS13_ECHO_LEGACY_SESSION_ID) && defined(HAVE_ECC)
/* Drive a compat-build handshake up to the point where the server's
 * ServerHello is sitting in the client's inbound buffer, echoing the session
 * ID the client sent. Returns 0 on success. */
static int compat_echo_setup(struct test_memio_ctx* test_ctx,
    WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c, WOLFSSL** ssl_s)
{
    EXPECT_DECLS;
    int groups[] = { WOLFSSL_ECC_SECP256R1 };
    int echoIdx = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE16_LEN + RAN_LEN;

    XMEMSET(test_ctx, 0, sizeof(*test_ctx));
    ExpectIntEQ(test_memio_setup(test_ctx, ctx_c, ctx_s, ssl_c, ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_groups(*ssl_c, groups, 1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(*ssl_s), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS())
        test_dtls13_force_session_id(*ssl_c);

    ExpectIntEQ(wolfSSL_negotiate(*ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_negotiate(*ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(*ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* A real ServerHello (not an HRR) echoing the client's session ID. */
    ExpectIntGE(test_ctx->c_len, echoIdx + 1 + ID_LEN);
    ExpectIntEQ(test_ctx->c_buff[DTLS_RECORD_HEADER_SZ], server_hello);
    ExpectIntNE(XMEMCMP(&test_ctx->c_buff[DTLS_RECORD_HEADER_SZ +
        DTLS_HANDSHAKE_HEADER_SZ + OPAQUE16_LEN], hrrRandom, RAN_LEN), 0);
    ExpectIntEQ(test_ctx->c_buff[echoIdx], ID_LEN);

    return EXPECT_RESULT() == TEST_SUCCESS ? 0 : -1;
}
#endif

/* The 5.9.0 compat path accepts an echoed legacy_session_id, but RFC 8446
 * Section 4.1.3 still requires the echo to be the value the client sent, so a
 * server echoing something else must be rejected. */
int test_dtls13_5_9_0_compat_bad_echo(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_DTLS13_ECHO_LEGACY_SESSION_ID) && defined(HAVE_ECC)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    int echoIdx = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE16_LEN + RAN_LEN;

    ExpectIntEQ(compat_echo_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        0);

    /* Corrupt the echo so it no longer matches what the client sent. */
    if (EXPECT_SUCCESS())
        test_ctx.c_buff[echoIdx + 1] ^= 0xFF;

    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1),
        WC_NO_ERR_TRACE(INVALID_PARAMETER));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A compat-enabled client must still interoperate with an RFC 9147 compliant
 * server, which omits the echo entirely. Rewrite the ServerHello to carry an
 * empty legacy_session_id_echo and confirm the client does not reject it. */
int test_dtls13_5_9_0_compat_empty_echo(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_DTLS13_ECHO_LEGACY_SESSION_ID) && defined(HAVE_ECC)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    int echoIdx = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE16_LEN + RAN_LEN;
    /* DTLS record header: ... | length(2) at the end. */
    int recLenIdx = DTLS_RECORD_HEADER_SZ - OPAQUE16_LEN;
    /* DtlsHandShakeHeader: type(1) | length(3) | seq(2) | fragOff(3) |
     * fragLen(3). */
    int hsLenIdx = DTLS_RECORD_HEADER_SZ + OPAQUE8_LEN;
    int fragLenIdx = hsLenIdx + OPAQUE24_LEN + OPAQUE16_LEN + OPAQUE24_LEN;
    word32 hsLen, fragLen;
    word16 recLen;

    ExpectIntEQ(compat_echo_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s),
        0);

    if (EXPECT_SUCCESS()) {
        byte* b = test_ctx.c_buff;

        /* Drop the ID_LEN echo bytes and shrink the three enclosing lengths:
         * DTLS record length, handshake length, fragment length. */
        XMEMMOVE(&b[echoIdx + 1], &b[echoIdx + 1 + ID_LEN],
            (size_t)test_ctx.c_len - (size_t)(echoIdx + 1 + ID_LEN));
        b[echoIdx] = 0;
        /* c_msg_sizes tracks datagram boundaries separately, and read_cb hands
         * out exactly msg_sizes[pos] bytes - keep it in sync with c_len. */
        test_ctx.c_len -= ID_LEN;
        test_ctx.c_msg_sizes[0] -= ID_LEN;

        ato16(&b[recLenIdx], &recLen);
        c16toa((word16)(recLen - ID_LEN), &b[recLenIdx]);

        ato24(&b[hsLenIdx], &hsLen);
        c32to24(hsLen - ID_LEN, &b[hsLenIdx]);

        ato24(&b[fragLenIdx], &fragLen);
        c32to24(fragLen - ID_LEN, &b[fragLenIdx]);
    }

    /* The client must accept the empty echo and carry on. The rewrite breaks
     * the transcript, so it then waits for a flight that never validates
     * rather than rejecting the echo with INVALID_PARAMETER. */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* wolfSSL_clear() wipes the DTLS 1.3 epoch table so a reused object does not
 * carry the previous connection's traffic keys. Everything that says which
 * epoch to use lives outside that table and only ever moves up, so it has to
 * be brought back with it. Run a second handshake over the same objects to
 * prove they really are reusable: with the table wiped and the numbers left
 * behind, Dtls13SetEpochKeys() fails the ClientHello with BAD_STATE_E. */
int test_dtls13_reuse_after_clear(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && (defined(OPENSSL_EXTRA) || defined(WOLFSSL_WPAS_SMALL))
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    char readBuf[16];
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* The handshake has to have moved off epoch 0, or the reset under test
     * has nothing to undo. */
    ExpectIntEQ(w64IsZero(ssl_c->dtls13Epoch), 0);
    ExpectIntEQ(w64IsZero(ssl_s->dtls13Epoch), 0);

    ExpectIntEQ(wolfSSL_write(ssl_c, "first", 5), 5);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 5);
    ExpectStrEQ(readBuf, "first");

    ExpectIntEQ(wolfSSL_clear(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_clear(ssl_s), WOLFSSL_SUCCESS);

    /* Only the unprotected epoch 0 survives, and the numbers agree with it. */
    for (i = 1; i < DTLS13_EPOCH_SIZE; i++) {
        ExpectIntEQ(ssl_c->dtls13Epochs[i].isValid, 0);
        ExpectIntEQ(ssl_s->dtls13Epochs[i].isValid, 0);
    }
    ExpectIntEQ(ssl_c->dtls13Epochs[0].isValid, 1);
    ExpectIntEQ(ssl_s->dtls13Epochs[0].isValid, 1);
    ExpectPtrEq(ssl_c->dtls13EncryptEpoch, &ssl_c->dtls13Epochs[0]);
    ExpectPtrEq(ssl_c->dtls13DecryptEpoch, &ssl_c->dtls13Epochs[0]);
    ExpectPtrEq(ssl_s->dtls13EncryptEpoch, &ssl_s->dtls13Epochs[0]);
    ExpectPtrEq(ssl_s->dtls13DecryptEpoch, &ssl_s->dtls13Epochs[0]);
    ExpectIntEQ(w64IsZero(ssl_c->dtls13Epoch), 1);
    ExpectIntEQ(w64IsZero(ssl_c->dtls13PeerEpoch), 1);
    ExpectIntEQ(w64IsZero(ssl_c->dtls13InvalidateBefore), 1);
    ExpectIntEQ(w64IsZero(ssl_s->dtls13Epoch), 1);
    ExpectIntEQ(w64IsZero(ssl_s->dtls13PeerEpoch), 1);
    ExpectIntEQ(w64IsZero(ssl_s->dtls13InvalidateBefore), 1);

    /* Whatever the first connection left in flight belongs to epochs that no
     * longer exist, so start the transport over as a new association would. */
    test_memio_clear_buffer(&test_ctx, 0);
    test_memio_clear_buffer(&test_ctx, 1);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    ExpectIntEQ(wolfSSL_write(ssl_c, "second", 6), 6);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), 6);
    ExpectStrEQ(readBuf, "second");

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#define TEST_DTLS13_KEY_UPDATE_ROUNDS DTLS13_EPOCH_SIZE

int test_dtls13_epoch_slot_reuse_replay(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    const char msg[] = "APP-DATA-REPLAY-CANARY";
    const int msgLen = (int)sizeof(msg) - 1;
    const w64wrapper retiredEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0);
    const w64wrapper peerEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    char replay[512];
    int replayLen = (int)sizeof(replay);
    char readBuf[64];
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    for (i = 0; i < 4; i++) {
        ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    }
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_ctx.s_len, 0);

    /* Capture an application-data record sent in the peer's current epoch. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    ExpectIntEQ(test_memio_copy_message(&test_ctx, 0, replay, &replayLen, 0), 0);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);

    /* Control: while that epoch is still live, the replay window rejects it. */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, replay, replayLen), 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* this avoid the client to request the server to send a keyUpdate back */
    if (ssl_c != NULL)
        ssl_c->keys.updateResponseReq = 1;
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    /* drop the ACK */
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectTrue(w64Equal(ssl_s->dtls13PeerEpoch, peerEpoch));
    ExpectTrue(w64Equal(ssl_c->dtls13Epoch, retiredEpoch));
    ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 1);

    /* That still-in-flight epoch is what parks ssl->dtls13DecryptEpoch on the
     * slot Dtls13NewEpochSlot() is about to consider for eviction. */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);
    ExpectNotNull(ssl_s->dtls13DecryptEpoch);
    ExpectTrue(w64Equal(ssl_s->dtls13DecryptEpoch->epochNumber, retiredEpoch));

    /* Server key updates. PeerEpoch, PeerEpoch - 1 and Epoch must be preserved */
    for (i = 0; i < TEST_DTLS13_KEY_UPDATE_ROUNDS; i++) {
        if (ssl_s != NULL)
            ssl_s->keys.updateResponseReq = 1;
        ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
        /* wolfSSL_update_keys() reports success without sending while an
         * earlier KeyUpdate is unacked, so check the round actually closed. */
        ExpectIntEQ(ssl_s->dtls13WaitKeyUpdateAck, 0);
        ExpectTrue(w64Equal(ssl_s->dtls13Epoch,
            w64From32(0, DTLS13_EPOCH_TRAFFIC0 + (word32)i + 1)));
    }

    ExpectNull(Dtls13GetEpoch(ssl_s, w64From32(0, 0)));
    ExpectTrue(w64Equal(ssl_s->dtls13PeerEpoch, peerEpoch));
    ExpectTrue(w64Equal(ssl_c->dtls13Epoch, retiredEpoch));

    /* The retired epoch's record must not be delivered a second time. */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, replay, replayLen), 0);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    /* The peer is still transmitting in that epoch, so it must keep working.
     * Dropping its traffic instead of the replay is not a fix. */
    test_memio_clear_buffer(&test_ctx, 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_epoch_slot_reuse_decrypt_epoch(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    const char msg[] = "APP-DATA-AFTER-SLOT-REUSE";
    const int msgLen = (int)sizeof(msg) - 1;
    const w64wrapper plaintextEpoch = w64From32(0, 0);
    const w64wrapper trafficEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0);
    const w64wrapper ownEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 1);
    const w64wrapper peerEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 2);
    byte plaintextRec[DTLS_RECORD_HEADER_SZ];
    char readBuf[64];
    int i;

    XMEMSET(plaintextRec, 0, sizeof(plaintextRec));
    plaintextRec[0] = handshake;
    plaintextRec[1] = DTLS_MAJOR;
    plaintextRec[2] = DTLSv1_2_MINOR;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    for (i = 0; i < 4; i++) {
        ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    }
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_ctx.s_len, 0);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);
    ExpectNotNull(ssl_s->dtls13DecryptEpoch);
    ExpectTrue(w64Equal(ssl_s->dtls13DecryptEpoch->epochNumber, trafficEpoch));

    if (ssl_s != NULL)
        ssl_s->keys.updateResponseReq = 1;
    ExpectIntEQ(wolfSSL_update_keys(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(ssl_s->dtls13WaitKeyUpdateAck, 0);
    ExpectTrue(w64Equal(ssl_s->dtls13Epoch, ownEpoch));

    for (i = 0; i < 2; i++) {
        if (ssl_c != NULL)
            ssl_c->keys.updateResponseReq = 1;
        ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 0);
    }
    ExpectTrue(w64Equal(ssl_s->dtls13Epoch, ownEpoch));
    ExpectTrue(w64Equal(ssl_s->dtls13PeerEpoch, peerEpoch));
    ExpectTrue(w64Equal(ssl_c->dtls13Epoch, peerEpoch));
    ExpectNotNull(Dtls13GetEpoch(ssl_s, trafficEpoch));

    if (ssl_s != NULL)
        ssl_s->dtls13DecryptEpoch = Dtls13GetEpoch(ssl_s, trafficEpoch);
    ExpectNotNull(ssl_s->dtls13DecryptEpoch);

    for (i = 0; ssl_s != NULL && i < 2 * DTLS13_EPOCH_SIZE &&
            Dtls13GetEpoch(ssl_s, trafficEpoch) != NULL; i++) {
        ExpectIntEQ(wolfssl_local_Dtls13NewEpoch(ssl_s,
            w64From32(0, DTLS13_EPOCH_TRAFFIC0 + 4 + (word32)i),
            ENCRYPT_SIDE_ONLY), 0);
    }
    ExpectNull(Dtls13GetEpoch(ssl_s, trafficEpoch));
    ExpectNull(Dtls13GetEpoch(ssl_s, plaintextEpoch));
    ExpectNull(ssl_s->dtls13DecryptEpoch);

    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
        (const char*)plaintextRec, (int)sizeof(plaintextRec)), 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNull(ssl_s->dtls13DecryptEpoch);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);
    ExpectNotNull(ssl_s->dtls13DecryptEpoch);
    ExpectTrue(w64Equal(ssl_s->dtls13DecryptEpoch->epochNumber, peerEpoch));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

int test_dtls13_plaintext_ack_after_handshake(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    const char msg[] = "APP-DATA-AFTER-PLAINTEXT-ACK";
    const int msgLen = (int)sizeof(msg) - 1;
    const w64wrapper plaintextEpoch = w64From32(0, 0);
    const w64wrapper trafficEpoch = w64From32(0, DTLS13_EPOCH_TRAFFIC0);
    /* ahead of the receiving window of every epoch of this connection */
    const word32 ackSeq = 1000;
    /* DTLSPlaintext record holding an ACK with an empty record_numbers list */
    byte plaintextAck[DTLS_RECORD_HEADER_SZ + OPAQUE16_LEN];
    char readBuf[64];
    int i;

    XMEMSET(plaintextAck, 0, sizeof(plaintextAck));
    plaintextAck[0] = ack;
    plaintextAck[1] = DTLS_MAJOR;
    plaintextAck[2] = DTLSv1_2_MINOR;
    /* epoch (2 bytes) is 0, sequence number is the low 32 bits of the 48 bit
     * field that follows it */
    c32toa(ackSeq, plaintextAck + ENUM_LEN + VERSION_SZ + OPAQUE16_LEN +
        OPAQUE16_LEN);
    c16toa(OPAQUE16_LEN, plaintextAck + DTLS_RECORD_HEADER_SZ - LENGTH_SZ);

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    for (i = 0; i < 4; i++) {
        ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
        ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    }
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_ctx.s_len, 0);

    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);
    ExpectNotNull(ssl_s->dtls13DecryptEpoch);
    ExpectTrue(w64Equal(ssl_s->dtls13DecryptEpoch->epochNumber, trafficEpoch));

    /* The epoch 0 slot is still around at this point, so setting it as the
     * decrypting epoch would succeed. An unprotected record received after the
     * handshake must be dropped before that: no record of epoch 0 can be
     * accepted anymore, and epoch 0 may well have been recycled already. */
    ExpectNotNull(Dtls13GetEpoch(ssl_s, plaintextEpoch));
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
        (const char*)plaintextAck, (int)sizeof(plaintextAck)), 0);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(ssl_s->dtls13DecryptEpoch);
    ExpectTrue(w64Equal(ssl_s->dtls13DecryptEpoch->epochNumber, trafficEpoch));

    /* the connection must keep working */
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A plaintext ACK during the encrypted handshake must not release the server
 * flight, nor be fatal if malformed. */
int test_dtls13_plaintext_ack_during_handshake(void)
{
    EXPECT_DECLS;
/* Without a clock retransmissions are not rate limited, so the
 * server flight is resent at points this sequence does not expect. */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_HAVE_MILLI_TIME)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    /* ACK, epoch 0, seq 1001, record_numbers length past the end */
    static const byte badAckRec[] = {
        0x1a, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe9,
        0x00, 0x02,
        0x00, 0x10
    };
    /* ACK, epoch 0, seq 1000, with 12 record numbers filled in below */
    byte ackRec[DTLS_RECORD_HEADER_SZ + OPAQUE16_LEN + 12 * DTLS13_RN_SIZE] = {
        0x1a, 0xfe, 0xfd, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xe8,
        0x00, 0xc2,
        0x00, 0xc0
    };
    byte* rn = ackRec + DTLS_RECORD_HEADER_SZ + OPAQUE16_LEN;
    w64wrapper epoch, seq;
    int i;

    /* epoch 0 seq 0..3, then epoch 2 seq 0..7 */
    for (i = 0; i < 12; i++, rn += DTLS13_RN_SIZE) {
        epoch = w64From32(0, i < 4 ? 0 : DTLS13_EPOCH_HANDSHAKE);
        seq = w64From32(0, (word32)(i < 4 ? i : i - 4));
        c64toa(&epoch, rn);
        c64toa(&seq, rn + OPAQUE64_LEN);
    }

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* CH1 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* HRR */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    /* CH2 */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    /* SH ... FINISHED, lost */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_s), 1);

    /* the server flight must stay in the retransmission buffer */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)ackRec,
        (int)sizeof(ackRec)), 0);
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_s), 1);

    /* a malformed ACK must be dropped */
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 0, (const char*)badAckRec,
        (int)sizeof(badAckRec)), 0);
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_s), 1);

    /* the server retransmits its flight and the handshake completes */
    if (wolfSSL_dtls13_use_quick_timeout(ssl_s))
        ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_dtls_got_timeout(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntGT(test_ctx.c_msg_count, 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* DtlsResetState() runs whenever a DTLS server abandons a ClientHello on the
 * stateless path - which includes the ordinary cookie exchange, since the
 * object goes back to awaiting the verified ClientHello after sending the
 * HelloRetryRequest.
 *
 * It must not leave an alert behind in the history. DoClientHello() can send a
 * fatal alert there and then swallow the error (DtlsIgnoreError) so the
 * listener stays up; a stale alert_fatal makes the "already sent a more
 * specific fatal alert" guards suppress every later alert from that object, so
 * one bad ClientHello would mute alerts for every peer that follows. The reset
 * value has to be the -1 "no alert" sentinel InitSSL() uses, not zero, which
 * would read back as a close_notify that was never sent.
 *
 * The alert is planted directly rather than provoked: the error paths that
 * reach it need a malformed ClientHello that survives record and extension
 * parsing far enough to fail in the cookie check, and what this guards is the
 * reset itself. */
int test_dtls13_reset_clears_alert_history(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* Client sends ClientHello 1. */
    ExpectIntEQ(wolfSSL_negotiate(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);

    if (EXPECT_SUCCESS() && ssl_s != NULL) {
        /* Stand in for an alert sent while rejecting an earlier ClientHello. */
        ssl_s->alert_history.last_tx.code  = decode_error;
        ssl_s->alert_history.last_tx.level = alert_fatal;
    }

    /* Server answers statelessly and resets to await the verified
     * ClientHello, taking DtlsResetState() with it. */
    ExpectIntEQ(wolfSSL_negotiate(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    if (EXPECT_SUCCESS() && ssl_s != NULL) {
        /* Back to "nothing sent", so the guards do not mute the next alert,
         * and wolfSSL_get_alert_history() does not report a phantom
         * close_notify (code 0) or alert_none (level 0). */
        ExpectIntEQ(ssl_s->alert_history.last_tx.level, -1);
        ExpectIntEQ(ssl_s->alert_history.last_tx.code, -1);
    }

    /* The exchange still completes normally afterwards. */
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
/* Reports a receive timeout for the first *ctx calls, then no data. A
 * scheduled ACK takes one timeout of its own before the retransmit runs. */
static int test_dtls13_rtx_timeout_read_cb(WOLFSSL *ssl, char *data, int sz,
        void *ctx)
{
    int* timeouts = (int*)ctx;
    (void)ssl;
    (void)data;
    (void)sz;
    if (*timeouts > 0) {
        (*timeouts)--;
        return WOLFSSL_CBIO_ERR_TIMEOUT;
    }
    return WOLFSSL_CBIO_ERR_WANT_READ;
}
#endif

/* A receive timeout makes DTLS 1.3 send an ACK or retransmit. When the
 * transport cannot take it, the handshake reports want-write and the retry
 * completes the send. */
int test_dtls13_rtx_timeout_want_write(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL *ssl_c = NULL;
    struct test_memio_ctx test_ctx;
    int timeouts = 1;
    int sentBefore;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, NULL, &ssl_c, NULL,
        wolfDTLSv1_3_client_method, NULL), 0);

    /* Send the ClientHello flight and wait on the server. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    sentBefore = test_ctx.s_len;

    /* The next receive reports a timeout while the transport refuses
     * writes. */
    wolfSSL_SetIOReadCtx(ssl_c, &timeouts);
    wolfSSL_SSLSetIORecv(ssl_c, test_dtls13_rtx_timeout_read_cb);
    test_memio_simulate_want_write(&test_ctx, 1, 1);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(test_ctx.s_len, sentBefore);

    /* With writes allowed again the retransmission reaches the peer. */
    test_memio_simulate_want_write(&test_ctx, 1, 0);
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntGT(test_ctx.s_len, sentBefore);

    wolfSSL_free(ssl_c);
    wolfSSL_CTX_free(ctx_c);
#endif
    return EXPECT_RESULT();
}

/* The same timeout on the read path. wolfSSL_read() reports want-write and
 * marks the record it held, which wolfSSL_dtls13_do_scheduled_work() sends. */
int test_dtls13_rtx_timeout_want_write_read(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char msg[] = "read-path";
    const int msgLen = sizeof(msg);
    char readBuf[sizeof(msg)];
    int timeouts = 2;
    int sentBefore;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* Leave a KeyUpdate buffered so a timeout has something to retransmit. */
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
    sentBefore = test_ctx.s_len;

    /* The next receive reports a timeout while the transport refuses
     * writes. */
    wolfSSL_SetIOReadCtx(ssl_c, &timeouts);
    wolfSSL_SSLSetIORecv(ssl_c, test_dtls13_rtx_timeout_read_cb);
    test_memio_simulate_want_write(&test_ctx, 1, 1);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(test_ctx.s_len, sentBefore);

    /* Reading again reports no data rather than an error, and the record the
     * timeout could not write is still owed. */
    test_memio_simulate_want_write(&test_ctx, 1, 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_c), 1);

    /* The pump sends it. */
    ExpectIntEQ(wolfSSL_dtls13_do_scheduled_work(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntGT(test_ctx.s_len, sentBefore);
    ExpectIntEQ(wolfSSL_dtls13_pending_work(ssl_c), 0);

    /* The connection still carries application data. */
    wolfSSL_SSLSetIORecv(ssl_c, test_memio_read_cb);
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    ExpectIntEQ(wolfSSL_read(ssl_s, readBuf, sizeof(readBuf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, msgLen), msgLen);
    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, sizeof(readBuf)), msgLen);
    ExpectStrEQ(readBuf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* RFC 9147 Section 4: a DTLS 1.3 receiver MUST ignore legacy_record_version
 * "for all purposes".  Garble those two bytes in the first unencrypted record
 * of the server's first flight (the HelloRetryRequest produced by the DTLS 1.3
 * stateless cookie exchange; the record header is not covered by the transcript
 * hash) and the handshake must still complete.  For DTLS 1.2 the record layer
 * version is still meaningful, so the same tampering must be rejected. */
int test_dtls13_ignore_legacy_record_version(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_DTLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* Run the ClientHello, then the server's first flight. */
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);

    /* Bytes 1 and 2 of the record header are legacy_record_version. */
    ExpectIntGT(test_ctx.c_len, DTLS_RECORD_HEADER_SZ);
    if (EXPECT_SUCCESS()) {
        test_ctx.c_buff[1] = 0xEE;
        test_ctx.c_buff[2] = 0xEE;
    }

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    wolfSSL_free(ssl_c);
    ssl_c = NULL;
    wolfSSL_free(ssl_s);
    ssl_s = NULL;
    wolfSSL_CTX_free(ctx_c);
    ctx_c = NULL;
    wolfSSL_CTX_free(ctx_s);
    ctx_s = NULL;

#ifndef WOLFSSL_NO_TLS12
    /* Same tampering under TLS 1.2 must still be caught. */
    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_2_client_method, wolfDTLSv1_2_server_method), 0);

    /* The record layer version of ClientHello, HelloVerifyRequest and
     * ServerHello is deliberately not checked: the version is not negotiated
     * yet when they are exchanged. Run the cookie exchange first, then tamper
     * with the record that follows the ServerHello. */
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS); /* ClientHello */
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS); /* HelloVerifyRequest */
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS); /* ClientHello+cookie */
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);
    ExpectIntNE(wolfSSL_accept(ssl_s), WOLFSSL_SUCCESS); /* server flight */
    ExpectIntEQ(wolfSSL_get_error(ssl_s, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);

    /* Skip over the ServerHello record and garble the next record's version. */
    ExpectIntGT(test_ctx.c_len, DTLS_RECORD_HEADER_SZ);
    ExpectIntEQ(test_ctx.c_buff[0], handshake);
    ExpectIntEQ(test_ctx.c_buff[DTLS_RECORD_HEADER_SZ], server_hello);
    if (EXPECT_SUCCESS()) {
        int idx = DTLS_RECORD_HEADER_SZ +
            ((int)test_ctx.c_buff[DTLS_RECORD_HEADER_SZ - 2] << 8) +
            (int)test_ctx.c_buff[DTLS_RECORD_HEADER_SZ - 1];

        ExpectIntGT(test_ctx.c_len, idx + DTLS_RECORD_HEADER_SZ);
        ExpectIntEQ(test_ctx.c_buff[idx], handshake);
        if (EXPECT_SUCCESS()) {
            test_ctx.c_buff[idx + 1] = 0xEE;
            test_ctx.c_buff[idx + 2] = 0xEE;
        }
    }

    /* GetDtlsHandShakeHeader() detects the version mismatch (VERSION_ERROR),
     * but DoDtlsHandShakeMsg() reports any header parsing failure to the
     * caller as PARSE_ERROR. */
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WC_NO_ERR_TRACE(PARSE_ERROR));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
#endif
    return EXPECT_RESULT();
}

/* A NewSessionTicket ignored after ECH was not accepted consumes only the
 * message, not the record padding. */
int test_dtls13_ech_rejected_ticket_consumed(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(HAVE_ECH) && defined(HAVE_SESSION_TICKET)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    byte configs[512];
    word32 configsLen = (word32)sizeof(configs);
    /* DTLS handshake header followed by an (ignored) ticket body */
    byte msg[DTLS_HANDSHAKE_HEADER_SZ + 16];
    const word32 bodySz = (word32)sizeof(msg) - DTLS_HANDSHAKE_HEADER_SZ;
    word32 idx = 0;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    /* ECH configured on the client but not accepted by the server */
    ExpectIntEQ(wolfSSL_CTX_GenerateEchConfig(ctx_s, "ech-public-name.com",
        0, 0, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_GetEchConfigs(ctx_s, configs, &configsLen),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEchConfigs(ssl_c, configs, configsLen),
        WOLFSSL_SUCCESS);

    XMEMSET(msg, 0, sizeof(msg));
    msg[0] = session_ticket;
    if (ssl_c != NULL) {
        ExpectIntEQ(ssl_c->options.disableECH, 0);
        ExpectIntEQ(ssl_c->options.echAccepted, 0);

        c32to24(bodySz, msg + OPAQUE8_LEN);
        c16toa(ssl_c->keys.dtls_expected_peer_handshake_number,
            msg + OPAQUE8_LEN + OPAQUE24_LEN);
        c32to24(bodySz, msg + DTLS_HANDSHAKE_HEADER_SZ - OPAQUE24_LEN);

        /* as if received in an application traffic record carrying the
         * content type byte and a 16 byte tag */
        ssl_c->curRL.pvMajor = ssl_c->version.major;
        ssl_c->curRL.pvMinor = DTLSv1_2_MINOR;
        ssl_c->keys.curEpoch64 = w64From32(0, DTLS13_EPOCH_TRAFFIC0);
        ssl_c->keys.padSz = 1 + 16;
    }

    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(wolfssl_local_Dtls13HandshakeRecv(ssl_c, msg, &idx,
            (word32)sizeof(msg)), 0);
        /* only the message is consumed, not the record padding */
        ExpectIntEQ(idx, (word32)sizeof(msg));
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* A KeyUpdate the transport refused is still in flight. */
int test_dtls13_update_keys_want_write(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13)
    struct test_memio_ctx test_ctx;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    const char msg[] = "after the KeyUpdate";
    const int msgLen = (int)sizeof(msg) - 1;
    char buf[32];
    int required = -1;
    int msgCount;
    int i;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    for (i = 0; i < 4; i++) {
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
        TEST_DTLS13_PUMP(ssl_c);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), -1);
        TEST_DTLS13_PUMP(ssl_s);
    }
    ExpectIntEQ(test_ctx.c_len, 0);
    ExpectIntEQ(test_ctx.s_len, 0);
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_c), 0);
    msgCount = test_ctx.s_msg_count;

    test_memio_simulate_want_write(&test_ctx, 1, 1);
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_ERROR_WANT_WRITE);
    ExpectIntEQ(test_ctx.s_msg_count, msgCount);
    ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 1);
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_c), 1);
    ExpectIntEQ(wolfSSL_key_update_response(ssl_c, &required), 0);
    ExpectIntEQ(required, 1);
    ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(test_ctx.s_msg_count, msgCount);

    test_memio_simulate_want_write(&test_ctx, 1, 0);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    ExpectIntEQ(test_ctx.s_msg_count, msgCount + 2);
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), msgLen);
    ExpectStrEQ(buf, msg);
    TEST_DTLS13_PUMP(ssl_s);

    for (i = 0; i < 2; i++) {
        ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
        TEST_DTLS13_PUMP(ssl_c);
        ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), -1);
        TEST_DTLS13_PUMP(ssl_s);
    }
    ExpectIntEQ(ssl_c->dtls13WaitKeyUpdateAck, 0);
    ExpectIntEQ(wolfSSL_dtls13_has_pending_msg(ssl_c), 0);
    ExpectIntEQ(wolfSSL_key_update_response(ssl_c, &required), 0);
    ExpectIntEQ(required, 0);

    ExpectIntEQ(wolfSSL_write(ssl_s, msg, msgLen), msgLen);
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), msgLen);
    ExpectStrEQ(buf, msg);
    ExpectIntEQ(wolfSSL_write(ssl_c, msg, msgLen), msgLen);
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wolfSSL_read(ssl_s, buf, sizeof(buf)), msgLen);
    ExpectStrEQ(buf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}

/* -------------------------------------------------------------------------
 * MC/DC vectors for DoTls13ServerHello()'s DTLS version gate and the DTLS 1.3
 * downgrade probe (src/tls13.c :5930 and :5944):
 *
 *   if (ssl->options.dtls &&
 *       (args->pv.major != DTLS_MAJOR || args->pv.minor == DTLS_BOGUS_MINOR))
 *       return VERSION_ERROR;
 *
 *   wantDowngrade = args->pv.major == ssl->version.major &&
 *       (DTLS13: args->pv.minor > DTLSv1_2_MINOR);
 *
 * In DTLS 1.3 the server's first flight -- the HelloRetryRequest -- is a
 * plaintext record (the client has no read keys installed yet), so a
 * wire-level poke at the hello's version field lands squarely in this
 * parser. Every DTLS 1.3 handshake in the group delivers a well-formed HRR
 * (major DTLS_MAJOR, minor DTLSv1_2_MINOR), which is the only row the
 * decision ever saw.
 *
 * variant:
 *   0  major := 0x03       a TLS major in a DTLS reply: :5931 op1 true
 *   1  minor := 0xfe       DTLS_BOGUS_MINOR (RFC 6347 4.2.1): op2 true
 *   2  minor := 0xff       past every known minor: passes :5930 and flips
 *                          the :5944 DTLS downgrade probe (> v1.2)
 * ---------------------------------------------------------------------- */
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) \
    && defined(WOLFSSL_DTLS) && defined(WOLFSSL_SEND_HRR_COOKIE)
/* RFC 8446 4.1.3 magic random, local copy: the file-scope hrrRandom above
 * sits under a different guard combination and may not be visible here. */
static const byte test_dtls13_hrr_random[RAN_LEN] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
};

static int test_dtls13_hrr_version_round(int variant)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte hrr[512];
    const char* msg = NULL;
    int msgSz = 0;
    int verOff;
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* Force the HelloRetryRequest: a ClientHello with no key share. */
    ExpectIntEQ(wolfSSL_NoKeyShares(ssl_c), WOLFSSL_SUCCESS);

    /* CH1 out, the server's plaintext HRR queued for the client. */
    ExpectIntEQ(wolfSSL_connect(ssl_c), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectIntEQ(wolfSSL_accept(ssl_s), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_s, -1), WOLFSSL_ERROR_WANT_READ);

    ExpectIntEQ(test_memio_get_message(&test_ctx, 1, &msg, &msgSz, 0), 0);
    if (msg == NULL) {
        goto cleanup;
    }
    ExpectIntGE(msgSz, DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ +
        OPAQUE16_LEN + RAN_LEN);
    ExpectIntEQ((byte)msg[0], handshake);
    ExpectIntEQ((byte)msg[DTLS_RECORD_HEADER_SZ], server_hello);
    /* The magic random says this is an HRR, not a plain ServerHello. */
    ExpectIntEQ(XMEMCMP(msg + DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ
        + OPAQUE16_LEN, test_dtls13_hrr_random, RAN_LEN), 0);

    ExpectIntLE(msgSz, (int)sizeof(hrr));
    XMEMCPY(hrr, msg, (size_t)msgSz);
    verOff = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    switch (variant) {
        case 0:
            hrr[verOff] = SSLv3_MAJOR;
            break;
        case 1:
            hrr[verOff + 1] = DTLS_BOGUS_MINOR;
            break;
        default:
            hrr[verOff + 1] = (byte)(DTLSv1_2_MINOR + 2);
            break;
    }
    test_memio_clear_buffer(&test_ctx, 1);
    ExpectIntEQ(test_memio_inject_message(&test_ctx, 1,
        (const char*)hrr, msgSz), 0);

    /* The client must refuse the mismatched version instead of parsing on.
     * variant 2 takes the downgrade probe instead of the :5930 gate, and
     * where a downgrade is allowed it lands the client in a DTLS 1.2
     * exchange the server never answers -- still a failed connect, just not
     * a VERSION_ERROR one, so only the -1 is asserted there. */
    ret = wolfSSL_connect(ssl_c);
    ExpectIntEQ(ret, -1);
    if (variant != 2) {
        ExpectIntEQ(wolfSSL_get_error(ssl_c, ret),
            WC_NO_ERR_TRACE(VERSION_ERROR));
    }

cleanup:
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#else
static int test_dtls13_hrr_version_round(int variant)
{
    (void)variant;
    return TEST_SKIPPED;
}
#endif

int test_dtls13_hrr_bad_major(void)
{
    return test_dtls13_hrr_version_round(0);
}

int test_dtls13_hrr_bogus_minor(void)
{
    return test_dtls13_hrr_version_round(1);
}

int test_dtls13_hrr_future_minor(void)
{
    return test_dtls13_hrr_version_round(2);
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_SEND_HRR_COOKIE)
/* Drive a DTLS 1.3 client far enough to emit its ClientHello, rewrite the
 * ClientHello's legacy_version to major.minor, replay it to a DTLS 1.3
 * server and report the server's reaction from wolfSSL_accept().
 *
 * The vectors below target DoTls13ClientHello()'s DTLS legacy-version gate
 * (tls13.c:8369), the server-side partner of the HRR vectors above (those
 * patch the HRR the client receives; these patch the CH the server reads). */
static int test_dtls13_ch_legacy_round(byte major, byte minor,
    int* accRet, int* accErr)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* msg = NULL;
    byte ch[4096];
    int msgSz = 0;
    int chSz = 0;
    int verOff;
    int ret;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* Process the first ClientHello statefully so it reaches
     * DoTls13ClientHello() instead of the stateless cookie check. */
    ExpectIntEQ(wolfSSL_disable_hrr_cookie(ssl_s), WOLFSSL_SUCCESS);

    /* Client emits the ClientHello and then blocks on the reply. */
    ExpectIntNE(wolfSSL_connect(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)),
        WOLFSSL_ERROR_WANT_READ);

    /* The ClientHello record is queued for the server; patch its
     * legacy_version and hand the record back. */
    ExpectIntEQ(test_memio_get_message(&test_ctx, 0, &msg, &msgSz, 0), 0);
    if (msg == NULL) {
        goto cleanup;
    }
    verOff = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    ExpectIntGE(msgSz, verOff + 2);
    ExpectIntEQ((byte)msg[0], handshake);
    ExpectIntEQ((byte)msg[DTLS_RECORD_HEADER_SZ], client_hello);
    ExpectIntLE(msgSz, (int)sizeof(ch));
    /* ExpectIntLE only records the failure, it does not stop execution, so
     * gate the copy on it: a msgSz above sizeof(ch) would otherwise run the
     * XMEMCPY past the end of ch. */
    if (EXPECT_SUCCESS()) {
        XMEMCPY(ch, msg, (size_t)msgSz);
        chSz = msgSz;
        ch[verOff] = major;
        ch[verOff + 1] = minor;

        test_memio_clear_buffer(&test_ctx, 0);
        ExpectIntEQ(test_memio_inject_message(&test_ctx, 0,
            (const char*)ch, chSz), 0);

        ret = wolfSSL_accept(ssl_s);
        *accRet = ret;
        *accErr = (ret == WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR)) ?
            wolfSSL_get_error(ssl_s, ret) : 0;
    }

cleanup:
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return EXPECT_RESULT();
}
#endif /* CH legacy-version round fixture */

/* tls13.c:8372 - the DTLS 1.3 legacy-version gate in
 * DoTls13ClientHello(): "ssl->options.dtls && args->pv.major == DTLS_MAJOR
 * && args->pv.minor > DTLSv1_2_MINOR". A DTLS ClientHello with legacy
 * version 0xfefe makes all three operands true (the decision-true row): the
 * server flags a forced downgrade, which the DTLS 1.3 server method never
 * allows (method->downgrade is 0), so the downgrade-allowed check at
 * :8433 refuses the hello with VERSION_ERROR before the minDowngrade gate
 * at :8440 is ever evaluated. An ordinary DTLS ClientHello (0xfefd) is the
 * cond 2 false row every DTLS 1.3 handshake supplies. */
int test_dtls13_ch_legacy_dtls_above_12(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_SEND_HRR_COOKIE)
    int accRet = 0;
    int accErr = 0;

    ExpectIntEQ(test_dtls13_ch_legacy_round(DTLS_MAJOR,
        DTLSv1_2_MINOR + 1, &accRet, &accErr), TEST_SUCCESS);
    ExpectIntEQ(accRet, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(accErr, WC_NO_ERR_TRACE(VERSION_ERROR));
#endif
    return EXPECT_RESULT();
}

/* tls13.c:8365 cond 0 true row - "args->pv.major < SSLv3_MAJOR". A legacy
 * major below 3 is rejected before any protocol-specific handling; the
 * comment at the check notes that DTLS majors pass it. */
int test_dtls13_ch_legacy_below_ssl3(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_SEND_HRR_COOKIE)
    int accRet = 0;
    int accErr = 0;

    ExpectIntEQ(test_dtls13_ch_legacy_round(SSLv3_MAJOR - 1,
        TLSv1_2_MINOR, &accRet, &accErr), TEST_SUCCESS);
    ExpectIntEQ(accRet, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(accErr, WC_NO_ERR_TRACE(VERSION_ERROR));
#endif
    return EXPECT_RESULT();
}

/* RFC 9147 Section 5.3 fixes the DTLS 1.3 legacy_version at DTLS 1.2, so a
 * DTLS server refuses a ClientHello whose legacy_version major is not
 * DTLS_MAJOR at the version gate (major != DTLS_MAJOR || minor < DTLSv1_2)
 * with VERSION_ERROR instead of treating it as an ordinary TLS 1.3 hello. */
int test_dtls13_ch_legacy_non_dtls_major(void)
{
    EXPECT_DECLS;
#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(WOLFSSL_DTLS13) && defined(WOLFSSL_DTLS) && \
    defined(WOLFSSL_SEND_HRR_COOKIE)
    int accRet = 0;
    int accErr = 0;

    ExpectIntEQ(test_dtls13_ch_legacy_round(SSLv3_MAJOR + 1,
        TLSv1_2_MINOR, &accRet, &accErr), TEST_SUCCESS);
    ExpectIntEQ(accRet, WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR));
    ExpectIntEQ(accErr, WC_NO_ERR_TRACE(VERSION_ERROR));
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && defined(WOLFSSL_DTLS13) && \
    defined(WOLFSSL_DTLS_CH_FRAG)
/* wolfSSL_dtls13_allow_ch_frag() refuses a NULL ssl and a client-side ssl
 * before it enables server-side CH fragmentation. The CH-frag handshakes
 * only ever enable it on the server, so those two rejection paths were
 * never exercised. Drive all three guard outcomes directly. A DTLS 1.3
 * server needs full context setup (cookie secrets) before wolfSSL_new, so
 * build the pair with the shared memio helper and skip the handshake. */
int test_dtls13_allow_ch_frag_arg_checks(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL;
    WOLFSSL_CTX *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL;
    WOLFSSL *ssl_s = NULL;
    struct test_memio_ctx test_ctx;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method), 0);

    /* The ssl == NULL guard returns BAD_FUNC_ARG before the side check. */
    ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* The client-side guard refuses to enable server-side CH frag. */
    ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(ssl_c, 1), WOLFSSL_FAILURE);
    /* Both guards false: the server-side ssl enables it. */
    ExpectIntEQ(wolfSSL_dtls13_allow_ch_frag(ssl_s, 1), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);

    return EXPECT_RESULT();
}
#else
int test_dtls13_allow_ch_frag_arg_checks(void)
{
    return TEST_SKIPPED;
}
#endif

#if defined(WOLFSSL_DTLS13) && !defined(NO_PSK) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_ECC) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER) && \
    (!defined(WOLFSSL_SP_MATH) || (defined(WOLFSSL_SP_521) && \
     !defined(WOLFSSL_SP_NO_256) && defined(WOLFSSL_SP_384)))
#define TEST_DTLS13_PSK_KE_FALLBACK

static const unsigned char test_dtls13_psk_ke_key[] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
};

static unsigned int test_dtls13_psk_ke_client_cb(WOLFSSL* ssl,
    const char* hint, char* identity, unsigned int id_max_len,
    unsigned char* key, unsigned int key_max_len)
{
    (void)ssl;
    (void)hint;
    if (id_max_len == 0 || key_max_len < sizeof(test_dtls13_psk_ke_key))
        return 0;
    XSTRNCPY(identity, "dtls13_psk_ke", id_max_len);
    XMEMCPY(key, test_dtls13_psk_ke_key, sizeof(test_dtls13_psk_ke_key));
    return (unsigned int)sizeof(test_dtls13_psk_ke_key);
}

static unsigned int test_dtls13_psk_ke_server_cb(WOLFSSL* ssl, const char* id,
    unsigned char* key, unsigned int key_max_len)
{
    (void)ssl;
    if (id == NULL || key_max_len < sizeof(test_dtls13_psk_ke_key))
        return 0;
    if (XSTRCMP(id, "dtls13_psk_ke") != 0)
        return 0;
    XMEMCPY(key, test_dtls13_psk_ke_key, sizeof(test_dtls13_psk_ke_key));
    return (unsigned int)sizeof(test_dtls13_psk_ke_key);
}
#endif

/* RFC 8446 4.1.1 (RFC 9147): with no mutual group, a server falls back to
 * psk_ke when the client offered it. The stateless cookie reply must make the
 * same choice as the stateful pass. */
int test_dtls13_psk_ke_no_mutual_group(void)
{
    EXPECT_DECLS;
#ifdef TEST_DTLS13_PSK_KE_FALLBACK
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    int client_group[] = {WOLFSSL_ECC_SECP521R1};
    int server_group[] = {WOLFSSL_ECC_SECP384R1, WOLFSSL_ECC_SECP256R1};
    int mode;

    /* mode 0: no mutual group, the server falls back to psk_ke.
     * mode 1: no mutual group, the server requires psk_dhe_ke and fails.
     * mode 2: a mutual group, the server keeps psk_dhe_ke. */
    for (mode = 0; mode < 3 && EXPECT_SUCCESS(); mode++) {
        XMEMSET(&test_ctx, 0, sizeof(test_ctx));
        ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c,
            &ssl_s, wolfDTLSv1_3_client_method, wolfDTLSv1_3_server_method),
            0);
        wolfSSL_set_psk_client_callback(ssl_c, test_dtls13_psk_ke_client_cb);
        wolfSSL_set_psk_server_callback(ssl_s, test_dtls13_psk_ke_server_cb);
        if (mode < 2) {
            ExpectIntEQ(wolfSSL_set_groups(ssl_c, client_group,
                XELEM_CNT(client_group)), WOLFSSL_SUCCESS);
        }
        else {
            ExpectIntEQ(wolfSSL_set_groups(ssl_c, server_group,
                XELEM_CNT(server_group)), WOLFSSL_SUCCESS);
        }
        ExpectIntEQ(wolfSSL_set_groups(ssl_s, server_group,
            XELEM_CNT(server_group)), WOLFSSL_SUCCESS);
        if (mode == 1)
            ExpectIntEQ(wolfSSL_only_dhe_psk(ssl_s), 0);

        if (mode == 1) {
            ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        }
        else {
            ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
            if (ssl_s != NULL) {
                ExpectIntEQ(ssl_s->options.pskNegotiated, 1);
                ExpectIntEQ(ssl_s->options.noPskDheKe, mode == 0);
            }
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
#endif
    return EXPECT_RESULT();
}
