/* test_sniffer.c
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

/* The passive sniffer fed with TCP segments built here: hand written hellos,
 * and the flights of a client and a server that handshake over memory. */

#include <tests/unit.h>

#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
#ifdef WOLFSSL_SNIFFER
    #include <wolfssl/sniffer.h>
    #include <wolfssl/sniffer_error.h>
#endif
#include <tests/api/api.h>
#include <tests/api/test_sniffer.h>
#include <tests/utils.h>

#if defined(WOLFSSL_SNIFFER) && !defined(WOLFSSL_SNIFFER_WATCH) && \
    defined(WOLFSSL_PEM_TO_DER) && !defined(NO_RSA) && \
    !defined(NO_FILESYSTEM) && !defined(WOLFSSL_NO_TLS12)
    #define SNIFF_TEST_DEPS
#endif

/* A TLS 1.2 handshake the sniffer can follow with the server's RSA key. */
#if defined(SNIFF_TEST_DEPS) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) \
    && defined(BUILD_TLS_RSA_WITH_AES_128_CBC_SHA256)
    #define SNIFF_TEST_STATIC_RSA
#endif

/* A resumed session whose handshake arrays the sniffer frees. An OpenVPN
 * build keeps the arrays of every object. */
#if defined(SNIFF_TEST_STATIC_RSA) && !defined(NO_SESSION_CACHE) && \
    !(defined(WOLFSSL_OPENVPN) && defined(HAVE_KEYING_MATERIAL))
    #define SNIFF_TEST_RESUME
#endif

#ifdef SNIFF_TEST_DEPS

#define SNIFF_TEST_IP_SZ   20
#define SNIFF_TEST_TCP_SZ  20
#define SNIFF_TEST_HDR_SZ  (SNIFF_TEST_IP_SZ + SNIFF_TEST_TCP_SZ)
#define SNIFF_TEST_SYN     0x02
#define SNIFF_TEST_ACK     0x10
#define SNIFF_TEST_SRV     "127.0.0.1"
#define SNIFF_TEST_PORT    11111

/* One TCP connection to the watched server. */
typedef struct SniffTestConn {
    word16 cliPort;
    word32 cliSeq;      /* next sequence number client to server */
    word32 srvSeq;      /* next sequence number server to client */
} SniffTestConn;

/* Hand one TCP segment to the sniffer. The IPv4 packet is allocated at its
 * exact size, so a read past its end is outside the allocation. Checksums
 * stay zero: the sniffer does not verify them. Returns what
 * ssl_DecodePacket() returns. */
static int SniffTestSegment(SniffTestConn* conn, int toServer, byte flags,
                            const byte* payload, int payloadSz, char* err)
{
    static const byte srvIp[4] = { 127, 0, 0, 1 };
    static const byte cliIp[4] = { 127, 0, 0, 2 };
    int     total = SNIFF_TEST_HDR_SZ + payloadSz;
    word16  srcPort = toServer ? conn->cliPort : SNIFF_TEST_PORT;
    word16  dstPort = toServer ? SNIFF_TEST_PORT : conn->cliPort;
    word32* seq = toServer ? &conn->cliSeq : &conn->srvSeq;
    byte*   data = NULL;
    byte*   pkt;
    byte*   tcp;
    int     ret;

    pkt = (byte*)XMALLOC((size_t)total, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (pkt == NULL)
        return MEMORY_E;
    XMEMSET(pkt, 0, (size_t)total);

    pkt[0] = 0x45;                        /* IPv4, 5 word header */
    pkt[2] = (byte)(total >> 8);
    pkt[3] = (byte)total;
    pkt[8] = 64;                          /* TTL */
    pkt[9] = 6;                           /* TCP */
    XMEMCPY(pkt + 12, toServer ? cliIp : srvIp, sizeof(srvIp));
    XMEMCPY(pkt + 16, toServer ? srvIp : cliIp, sizeof(srvIp));

    tcp = pkt + SNIFF_TEST_IP_SZ;
    tcp[0] = (byte)(srcPort >> 8);
    tcp[1] = (byte)srcPort;
    tcp[2] = (byte)(dstPort >> 8);
    tcp[3] = (byte)dstPort;
    tcp[4] = (byte)(*seq >> 24);
    tcp[5] = (byte)(*seq >> 16);
    tcp[6] = (byte)(*seq >> 8);
    tcp[7] = (byte)*seq;
    tcp[12] = 0x50;                       /* 5 word TCP header */
    tcp[13] = flags;
    if (payloadSz > 0)
        XMEMCPY(pkt + SNIFF_TEST_HDR_SZ, payload, (size_t)payloadSz);

    *seq += (word32)payloadSz;
    if (flags & SNIFF_TEST_SYN)
        *seq += 1;

    ret = ssl_DecodePacket(pkt, total, &data, err);
    if (data != NULL)
        ssl_FreeDecodeBuffer(&data, err);
    XFREE(pkt, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

/* Open a connection: SYN and SYN-ACK. Returns 0 on success. */
static int SniffTestOpen(SniffTestConn* conn, word16 cliPort, char* err)
{
    int ret;

    conn->cliPort = cliPort;
    conn->cliSeq = 1000U * cliPort;
    conn->srvSeq = 7000U * cliPort;

    ret = SniffTestSegment(conn, 1, SNIFF_TEST_SYN, NULL, 0, err);
    if (ret == 0)
        ret = SniffTestSegment(conn, 0, SNIFF_TEST_SYN | SNIFF_TEST_ACK, NULL,
                               0, err);
    return ret;
}

#define SNIFF_TEST_CLIENT_HELLO 1
#define SNIFF_TEST_SERVER_HELLO 0

/* Write a plaintext hello record with an empty session id, the given cipher
 * suite and, when extSz is not 0, the given extensions block. rec holds at
 * least 128 bytes. Returns the record size. */
static int SniffTestHelloRecord(byte* rec, int clientHello, byte suite0,
                                byte suite1, const byte* ext, int extSz)
{
    int  idx = RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ;
    int  bodySz;

    if (extSz > 32)
        return BAD_FUNC_ARG;

    rec[idx++] = SSLv3_MAJOR;
    rec[idx++] = TLSv1_2_MINOR;
    XMEMSET(rec + idx, 0x5a, RAN_LEN);
    idx += RAN_LEN;
    rec[idx++] = 0;                       /* session id length */
    if (clientHello) {
        rec[idx++] = 0;                   /* cipher suites length */
        rec[idx++] = SUITE_LEN;
    }
    rec[idx++] = suite0;
    rec[idx++] = suite1;
    if (clientHello)
        rec[idx++] = 1;                   /* compression methods length */
    rec[idx++] = 0;                       /* no compression */
    if (extSz > 0) {
        rec[idx++] = (byte)(extSz >> 8);
        rec[idx++] = (byte)extSz;
        XMEMCPY(rec + idx, ext, (size_t)extSz);
        idx += extSz;
    }
    bodySz = idx - RECORD_HEADER_SZ - HANDSHAKE_HEADER_SZ;

    rec[0] = handshake;
    rec[1] = SSLv3_MAJOR;
    rec[2] = TLSv1_2_MINOR;
    rec[3] = (byte)((HANDSHAKE_HEADER_SZ + bodySz) >> 8);
    rec[4] = (byte)(HANDSHAKE_HEADER_SZ + bodySz);
    rec[5] = clientHello ? client_hello : server_hello;
    rec[6] = 0;
    rec[7] = (byte)(bodySz >> 8);
    rec[8] = (byte)bodySz;

    return idx;
}

/* Feed a hello record built by SniffTestHelloRecord(). */
static int SniffTestHello(SniffTestConn* conn, int toServer, int clientHello,
                          byte suite0, byte suite1, const byte* ext, int extSz,
                          char* err)
{
    byte rec[128];
    int  recSz = SniffTestHelloRecord(rec, clientHello, suite0, suite1, ext,
                                      extSz);

    if (recSz < 0)
        return recSz;
    return SniffTestSegment(conn, toServer, 0, rec, recSz, err);
}

#ifdef HAVE_MAX_FRAGMENT
/* Feed a ServerHello split over two records. The first record carries the
 * handshake header and part of the body, the second the rest. */
static int SniffTestSplitServerHello(SniffTestConn* conn, int firstToServer,
                                     int secondToServer, char* err)
{
    byte rec[128];
    byte frag[128];
    int  recSz = SniffTestHelloRecord(rec, SNIFF_TEST_SERVER_HELLO, 0x00, 0x2f,
                                      NULL, 0);
    int  firstSz = HANDSHAKE_HEADER_SZ + 10;
    int  restSz = recSz - RECORD_HEADER_SZ - firstSz;
    int  ret;

    XMEMCPY(frag, rec, RECORD_HEADER_SZ + (size_t)firstSz);
    frag[3] = (byte)(firstSz >> 8);
    frag[4] = (byte)firstSz;
    ret = SniffTestSegment(conn, firstToServer, 0, frag,
                           RECORD_HEADER_SZ + firstSz, err);
    if (ret != 0)
        return ret;

    XMEMCPY(frag, rec, RECORD_HEADER_SZ);
    frag[3] = (byte)(restSz >> 8);
    frag[4] = (byte)restSz;
    XMEMCPY(frag + RECORD_HEADER_SZ, rec + RECORD_HEADER_SZ + firstSz,
            (size_t)restSz);
    return SniffTestSegment(conn, secondToServer, 0, frag,
                            RECORD_HEADER_SZ + restSz, err);
}
#endif

#if defined(WOLFSSL_TLS13) && defined(BUILD_TLS_AES_128_GCM_SHA256)
/* supported_versions selecting TLS 1.3. A ServerHello that carries it and no
 * key_share is what the sniffer takes for a HelloRetryRequest. */
static const byte sniffTestTls13Ext[] = {
    0x00, 0x2b, 0x00, 0x02, SSLv3_MAJOR, TLSv1_3_MINOR
};
#endif

#endif /* SNIFF_TEST_DEPS */

#ifdef SNIFF_TEST_STATIC_RSA

/* Feed up to maxRecords of the TLS records in buf, each in a TCP segment of
 * its own, and store the number of bytes fed in used when it is not NULL.
 * Returns the first negative result, or the number of bytes the sniffer
 * decoded. */
static int SniffTestRecords(SniffTestConn* conn, int toServer, const byte* buf,
                            int len, int maxRecords, int* used, char* err)
{
    int idx = 0;
    int decoded = 0;
    int ret = 0;

    while (ret >= 0 && maxRecords-- > 0 && len - idx >= RECORD_HEADER_SZ) {
        int recSz = RECORD_HEADER_SZ + ((buf[idx + 3] << 8) | buf[idx + 4]);

        if (recSz > len - idx)
            break;
        ret = SniffTestSegment(conn, toServer, 0, buf + idx, recSz, err);
        if (ret > 0)
            decoded += ret;
        idx += recSz;
    }
    if (used != NULL)
        *used = idx;

    return (ret < 0) ? ret : decoded;
}

/* Feed up to maxRecords of the records one endpoint has written and the other
 * has not read yet. */
static int SniffTestFlight(SniffTestConn* conn, int toServer,
                           struct test_memio_ctx* memio, int maxRecords,
                           char* err)
{
    if (toServer)
        return SniffTestRecords(conn, 1, memio->s_buff, memio->s_len,
                                maxRecords, NULL, err);
    return SniffTestRecords(conn, 0, memio->c_buff, memio->c_len, maxRecords,
                            NULL, err);
}

/* Let one endpoint handshake until it needs the other. Returns 1 when its
 * handshake is done, 0 when it waits for input, a negative value on error. */
static int SniffTestStep(WOLFSSL* ssl, int client)
{
    int ret = client ? wolfSSL_connect(ssl) : wolfSSL_accept(ssl);

    if (ret == WOLFSSL_SUCCESS)
        return 1;
    if (wolfSSL_get_error(ssl, ret) == WOLFSSL_ERROR_WANT_READ)
        return 0;
    return WOLFSSL_FATAL_ERROR;
}

#ifdef SNIFF_TEST_RESUME
/* Give a renegotiation_info extension in the ServerHello record a type the
 * sniffer does not know. Once the sniffer has seen that extension it keeps
 * the handshake arrays of both sides for a renegotiation. Only the copy shown
 * to the sniffer is changed. */
static void SniffTestHideRenegInfo(byte* rec, int recSz)
{
    int idx = RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ + VERSION_SZ + RAN_LEN;
    int end;

    if (idx + ENUM_LEN > recSz)
        return;
    idx += ENUM_LEN + rec[idx];           /* session id */
    idx += SUITE_LEN + ENUM_LEN;          /* cipher suite, compression */
    if (idx + OPAQUE16_LEN > recSz)
        return;
    end = idx + OPAQUE16_LEN + ((rec[idx] << 8) | rec[idx + 1]);
    if (end > recSz)
        return;
    idx += OPAQUE16_LEN;
    while (idx + 2 * OPAQUE16_LEN <= end) {
        if (rec[idx] == 0xff && rec[idx + 1] == 0x01)
            rec[idx + 1] = 0x02;
        idx += 2 * OPAQUE16_LEN + ((rec[idx + 2] << 8) | rec[idx + 3]);
    }
}
#endif /* SNIFF_TEST_RESUME */

/* A TLS 1.2 client and server with static RSA key exchange and a block
 * cipher suite, without Encrypt-then-MAC. */
static int SniffTestStaticRsaSetup(struct test_memio_ctx* memio,
        WOLFSSL_CTX** ctx_c, WOLFSSL_CTX** ctx_s, WOLFSSL** ssl_c,
        WOLFSSL** ssl_s)
{
    EXPECT_DECLS;

    XMEMSET(memio, 0, sizeof(*memio));
    memio->c_ciphers = "AES128-SHA256";
    memio->s_ciphers = "AES128-SHA256";
    ExpectIntEQ(test_memio_setup(memio, ctx_c, ctx_s, ssl_c, ssl_s,
        wolfTLSv1_2_client_method, wolfTLSv1_2_server_method), 0);
#ifdef HAVE_ENCRYPT_THEN_MAC
    ExpectIntEQ(wolfSSL_AllowEncryptThenMac(*ssl_c, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_AllowEncryptThenMac(*ssl_s, 0), WOLFSSL_SUCCESS);
#endif

    return EXPECT_RESULT();
}

/* Run the handshake up to the client's second flight and show the sniffer
 * the ClientHello and the server's answer. The client's ClientKeyExchange,
 * ChangeCipherSpec and Finished are left for the caller. */
static int SniffTestStaticRsaHellos(SniffTestConn* conn,
        struct test_memio_ctx* memio, WOLFSSL* ssl_c, WOLFSSL* ssl_s,
        word16 cliPort, char* err)
{
    EXPECT_DECLS;

    ExpectIntEQ(SniffTestOpen(conn, cliPort, err), 0);
    ExpectIntEQ(SniffTestStep(ssl_c, 1), 0);
    ExpectIntEQ(SniffTestFlight(conn, 1, memio, 1, err), 0);
    ExpectIntEQ(SniffTestStep(ssl_s, 0), 0);
    ExpectIntEQ(SniffTestFlight(conn, 0, memio, 16, err), 0);
    ExpectIntEQ(SniffTestStep(ssl_c, 1), 0);

    return EXPECT_RESULT();
}

#endif /* SNIFF_TEST_STATIC_RSA */

/* A ServerHello is taken from the server only. One sent by the client is
 * refused, since it would otherwise reset the state the sniffer keeps for the
 * client's own records. */
int test_sniffer_server_hello_direction(void)
{
    EXPECT_DECLS;
#ifdef SNIFF_TEST_DEPS
    SniffTestConn conn;
    char err[WOLFSSL_MAX_ERROR_SZ];

    XMEMSET(err, 0, sizeof(err));
    ssl_InitSniffer();
    ExpectIntEQ(ssl_SetPrivateKey(SNIFF_TEST_SRV, SNIFF_TEST_PORT,
        svrKeyFile, FILETYPE_PEM, NULL, err), 0);

    /* From the server, after the ClientHello: accepted. */
    ExpectIntEQ(SniffTestOpen(&conn, 40101, err), 0);
    ExpectIntEQ(SniffTestHello(&conn, 1, SNIFF_TEST_CLIENT_HELLO, 0x00, 0x2f,
        NULL, 0, err), 0);
    ExpectIntEQ(SniffTestHello(&conn, 0, SNIFF_TEST_SERVER_HELLO, 0x00, 0x2f,
        NULL, 0, err), 0);

    /* From the client, after the ClientHello: the session ends. */
    ExpectIntEQ(SniffTestOpen(&conn, 40102, err), 0);
    ExpectIntEQ(SniffTestHello(&conn, 1, SNIFF_TEST_CLIENT_HELLO, 0x00, 0x2f,
        NULL, 0, err), 0);
    ExpectIntEQ(SniffTestHello(&conn, 1, SNIFF_TEST_SERVER_HELLO, 0x00, 0x2f,
        NULL, 0, err), WOLFSSL_SNIFFER_FATAL_ERROR);

    /* From the server, with no ClientHello before it: ignored. */
    ExpectIntEQ(SniffTestOpen(&conn, 40103, err), 0);
    ExpectIntEQ(SniffTestHello(&conn, 0, SNIFF_TEST_SERVER_HELLO, 0x00, 0x2f,
        NULL, 0, err), 0);

    ssl_FreeSniffer();
#endif
    return EXPECT_RESULT();
}

/* A fragmented handshake message is completed only by records from the side
 * that started it. */
int test_sniffer_fragment_direction(void)
{
    EXPECT_DECLS;
#if defined(SNIFF_TEST_DEPS) && defined(HAVE_MAX_FRAGMENT)
    SniffTestConn conn;
    char err[WOLFSSL_MAX_ERROR_SZ];

    XMEMSET(err, 0, sizeof(err));
    ssl_InitSniffer();
    ExpectIntEQ(ssl_SetPrivateKey(SNIFF_TEST_SRV, SNIFF_TEST_PORT,
        svrKeyFile, FILETYPE_PEM, NULL, err), 0);

    /* Both parts from the server: accepted. */
    ExpectIntEQ(SniffTestOpen(&conn, 40111, err), 0);
    ExpectIntEQ(SniffTestHello(&conn, 1, SNIFF_TEST_CLIENT_HELLO, 0x00, 0x2f,
        NULL, 0, err), 0);
    ExpectIntEQ(SniffTestSplitServerHello(&conn, 0, 0, err), 0);

    /* Started by the client, completed by the server: the session ends. */
    ExpectIntEQ(SniffTestOpen(&conn, 40112, err), 0);
    ExpectIntEQ(SniffTestHello(&conn, 1, SNIFF_TEST_CLIENT_HELLO, 0x00, 0x2f,
        NULL, 0, err), 0);
    ExpectIntEQ(SniffTestSplitServerHello(&conn, 1, 0, err),
        WOLFSSL_SNIFFER_FATAL_ERROR);

    ssl_FreeSniffer();
#endif
    return EXPECT_RESULT();
}

/* Application data is never sent in the clear. A record that reaches the
 * sniffer while the cipher of its direction is off is refused instead of
 * being handed on as decoded data. */
int test_sniffer_app_data_not_decrypted(void)
{
    EXPECT_DECLS;
#if defined(SNIFF_TEST_DEPS) && defined(WOLFSSL_TLS13) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
    static const byte ccs[] = {
        change_cipher_spec, SSLv3_MAJOR, TLSv1_2_MINOR, 0x00, 0x01, 0x01
    };
    static const byte appData[] = {
        application_data, SSLv3_MAJOR, TLSv1_2_MINOR, 0x00, 0x01, 0x41
    };
    SniffTestConn conn;
    char err[WOLFSSL_MAX_ERROR_SZ];

    XMEMSET(err, 0, sizeof(err));
    ssl_InitSniffer();
    ExpectIntEQ(ssl_SetPrivateKey(SNIFF_TEST_SRV, SNIFF_TEST_PORT,
        svrKeyFile, FILETYPE_PEM, NULL, err), 0);

    /* After a HelloRetryRequest the client's ChangeCipherSpec completes the
     * client side of the tracker and leaves its cipher off. */
    ExpectIntEQ(SniffTestOpen(&conn, 40201, err), 0);
    ExpectIntEQ(SniffTestHello(&conn, 1, SNIFF_TEST_CLIENT_HELLO,
        TLS13_BYTE, TLS_AES_128_GCM_SHA256, NULL, 0, err), 0);
    ExpectIntEQ(SniffTestHello(&conn, 0, SNIFF_TEST_SERVER_HELLO,
        TLS13_BYTE, TLS_AES_128_GCM_SHA256, sniffTestTls13Ext,
        (int)sizeof(sniffTestTls13Ext), err), 0);
    ExpectIntEQ(SniffTestSegment(&conn, 1, 0, ccs, (int)sizeof(ccs), err), 0);
    ExpectIntEQ(SniffTestSegment(&conn, 1, 0, appData, (int)sizeof(appData),
        err), WOLFSSL_SNIFFER_FATAL_ERROR);

    ssl_FreeSniffer();
#endif
    return EXPECT_RESULT();
}

/* A HelloRetryRequest comes before any record keys exist. One that arrives
 * once the keys are set up would switch decryption off for records that are
 * still encrypted, so the session ends. */
int test_sniffer_hello_retry_after_keys(void)
{
    EXPECT_DECLS;
#if defined(SNIFF_TEST_STATIC_RSA) && defined(WOLFSSL_TLS13) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx memio;
    SniffTestConn conn;
    char err[WOLFSSL_MAX_ERROR_SZ];

    XMEMSET(err, 0, sizeof(err));
    ssl_InitSniffer();
    ExpectIntEQ(ssl_SetPrivateKey(SNIFF_TEST_SRV, SNIFF_TEST_PORT,
        svrKeyFile, FILETYPE_PEM, NULL, err), 0);

    ExpectIntEQ(SniffTestStaticRsaSetup(&memio, &ctx_c, &ctx_s, &ssl_c,
        &ssl_s), TEST_SUCCESS);
    ExpectIntEQ(SniffTestStaticRsaHellos(&conn, &memio, ssl_c, ssl_s, 40301,
        err), TEST_SUCCESS);
    /* The ClientKeyExchange gives the sniffer the record keys. */
    ExpectIntEQ(SniffTestFlight(&conn, 1, &memio, 1, err), 0);
    ExpectIntEQ(SniffTestHello(&conn, 0, SNIFF_TEST_SERVER_HELLO,
        TLS13_BYTE, TLS_AES_128_GCM_SHA256, sniffTestTls13Ext,
        (int)sizeof(sniffTestTls13Ext), err), WOLFSSL_SNIFFER_FATAL_ERROR);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    ssl_FreeSniffer();
#endif
    return EXPECT_RESULT();
}

/* Each Finished frees the handshake arrays of one side of the tracker. A
 * ServerHello that follows one of them has nowhere to store its random and
 * is ignored, whichever side's arrays are gone. In a resumed session the
 * server's Finished comes first. */
int test_sniffer_server_hello_after_finished(void)
{
    EXPECT_DECLS;
#ifdef SNIFF_TEST_RESUME
    /* ServerHello: version, random, empty session id,
     * TLS_RSA_WITH_AES_128_CBC_SHA256, no compression. */
    byte hello[HANDSHAKE_HEADER_SZ + VERSION_SZ + RAN_LEN + ENUM_LEN +
               SUITE_LEN + ENUM_LEN];
    byte rec[256];
    byte flight[1024];
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    WOLFSSL* ssl_c2 = NULL;
    WOLFSSL* ssl_s2 = NULL;
    struct test_memio_ctx memio;
    SniffTestConn conn;
    char err[WOLFSSL_MAX_ERROR_SZ];
    int flightSz = 0;
    int recSz = 0;
    int idx = 0;

    XMEMSET(err, 0, sizeof(err));
    XMEMSET(hello, 0, sizeof(hello));
    hello[idx++] = server_hello;
    idx += 2;
    hello[idx++] = (byte)(sizeof(hello) - HANDSHAKE_HEADER_SZ);
    hello[idx++] = SSLv3_MAJOR;
    hello[idx++] = TLSv1_2_MINOR;
    XMEMSET(hello + idx, 0x5a, RAN_LEN);
    idx += RAN_LEN;
    idx++;                                /* session id length */
    idx++;                                /* cipher suite, first byte */
    hello[idx++] = TLS_RSA_WITH_AES_128_CBC_SHA256;

    ssl_InitSniffer();
    ExpectIntEQ(ssl_SetPrivateKey(SNIFF_TEST_SRV, SNIFF_TEST_PORT,
        svrKeyFile, FILETYPE_PEM, NULL, err), 0);

    /* A full handshake for the session to resume. */
    ExpectIntEQ(SniffTestStaticRsaSetup(&memio, &ctx_c, &ctx_s, &ssl_c,
        &ssl_s), TEST_SUCCESS);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_c), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(SniffTestStaticRsaHellos(&conn, &memio, ssl_c, ssl_s, 40401,
        err), TEST_SUCCESS);
    ExpectIntEQ(SniffTestFlight(&conn, 1, &memio, 16, err), 0);
    ExpectIntEQ(SniffTestStep(ssl_s, 0), 1);
    ExpectIntEQ(SniffTestFlight(&conn, 0, &memio, 16, err), 0);
    ExpectIntEQ(SniffTestStep(ssl_c, 1), 1);

    /* The resumed session, on a connection of its own. */
    ExpectIntEQ(SniffTestStaticRsaSetup(&memio, &ctx_c, &ctx_s, &ssl_c2,
        &ssl_s2), TEST_SUCCESS);
#ifdef HAVE_SESSION_TICKET
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_c2), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_NoTicketTLSv12(ssl_s2), WOLFSSL_SUCCESS);
#endif
    ExpectIntEQ(wolfSSL_set_session(ssl_c2, wolfSSL_get_session(ssl_c)),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(SniffTestOpen(&conn, 40402, err), 0);
    ExpectIntEQ(SniffTestStep(ssl_c2, 1), 0);
    ExpectIntEQ(SniffTestFlight(&conn, 1, &memio, 1, err), 0);
    ExpectIntEQ(SniffTestStep(ssl_s2, 0), 0);
    ExpectIntEQ(wolfSSL_session_reused(ssl_s2), 1);

    /* ServerHello, ChangeCipherSpec, Finished. The server's Finished frees
     * the arrays of the tracker for the client's records. */
    ExpectIntLE(memio.c_len, (int)sizeof(flight));
    if (EXPECT_SUCCESS()) {
        flightSz = memio.c_len;
        XMEMCPY(flight, memio.c_buff, (size_t)flightSz);
        SniffTestHideRenegInfo(flight, flightSz);
    }
    ExpectIntEQ(SniffTestRecords(&conn, 0, flight, flightSz, 16, NULL, err),
        0);

    /* A second ServerHello from the server, under its record keys. */
    ExpectIntGT(recSz = wolfssl_local_BuildMessage(ssl_s2, rec,
        (int)sizeof(rec), hello, (int)sizeof(hello), handshake, 0, 0, 0,
        CUR_ORDER), 0);
    ExpectIntEQ(SniffTestSegment(&conn, 0, 0, rec, recSz, err), 0);

    /* The client's Finished frees the other side's arrays as well. */
    ExpectIntEQ(SniffTestStep(ssl_c2, 1), 1);
    ExpectIntEQ(SniffTestFlight(&conn, 1, &memio, 16, err), 0);
    ExpectIntGT(recSz = wolfssl_local_BuildMessage(ssl_s2, rec,
        (int)sizeof(rec), hello, (int)sizeof(hello), handshake, 0, 0, 0,
        CUR_ORDER), 0);
    ExpectIntEQ(SniffTestSegment(&conn, 0, 0, rec, recSz, err), 0);

    wolfSSL_free(ssl_c2);
    wolfSSL_free(ssl_s2);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    ssl_FreeSniffer();
#endif
    return EXPECT_RESULT();
}

/* A block cipher record has to be a whole number of blocks and longer than
 * its explicit IV. An empty one that passes leaves nothing behind for a
 * record of no length at all to be read from. */
int test_sniffer_cbc_record_length(void)
{
    EXPECT_DECLS;
#ifdef SNIFF_TEST_STATIC_RSA
    /* Not a whole number of blocks. A handshake record that cannot be
     * decrypted is dropped and the session goes on. */
    static const byte oddRecord[] = {
        handshake, SSLv3_MAJOR, TLSv1_2_MINOR, 0x00, 0x14,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
        0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13
    };
    /* No bytes at all. */
    static const byte noRecord[] = {
        application_data, SSLv3_MAJOR, TLSv1_2_MINOR, 0x00, 0x00
    };
    static const char msg[] = "sniffer test";
    byte rec[256];
    byte empty = 0;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx memio;
    SniffTestConn conn;
    char err[WOLFSSL_MAX_ERROR_SZ];
    int recSz = 0;

    XMEMSET(err, 0, sizeof(err));
    ssl_InitSniffer();
    ExpectIntEQ(ssl_SetPrivateKey(SNIFF_TEST_SRV, SNIFF_TEST_PORT,
        svrKeyFile, FILETYPE_PEM, NULL, err), 0);

    ExpectIntEQ(SniffTestStaticRsaSetup(&memio, &ctx_c, &ctx_s, &ssl_c,
        &ssl_s), TEST_SUCCESS);
    ExpectIntEQ(SniffTestStaticRsaHellos(&conn, &memio, ssl_c, ssl_s, 40501,
        err), TEST_SUCCESS);
    /* ClientKeyExchange, ChangeCipherSpec, Finished */
    ExpectIntEQ(SniffTestFlight(&conn, 1, &memio, 16, err), 0);
    ExpectIntEQ(SniffTestStep(ssl_s, 0), 1);
    ExpectIntEQ(SniffTestFlight(&conn, 0, &memio, 16, err), 0);
    ExpectIntEQ(SniffTestStep(ssl_c, 1), 1);

    /* A record with data is decoded. */
    ExpectIntGT(recSz = wolfssl_local_BuildMessage(ssl_c, rec,
        (int)sizeof(rec), (const byte*)msg, (int)sizeof(msg),
        application_data, 0, 0, 0, CUR_ORDER), 0);
    ExpectIntEQ(SniffTestSegment(&conn, 1, 0, rec, recSz, err),
        (int)sizeof(msg));

    /* An empty record, IV, MAC and padding only, decodes to nothing. */
    ExpectIntGT(recSz = wolfssl_local_BuildMessage(ssl_c, rec,
        (int)sizeof(rec), &empty, 0, application_data, 0, 0, 0, CUR_ORDER),
        0);
    ExpectIntEQ(SniffTestSegment(&conn, 1, 0, rec, recSz, err), 0);

    ExpectIntEQ(SniffTestSegment(&conn, 1, 0, oddRecord,
        (int)sizeof(oddRecord), err), 0);
    ExpectIntEQ(SniffTestSegment(&conn, 1, 0, noRecord,
        (int)sizeof(noRecord), err), WOLFSSL_SNIFFER_FATAL_ERROR);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    ssl_FreeSniffer();
#endif
    return EXPECT_RESULT();
}
