/* test_internal_clienthello_whitebox.c -- MC/DC white-box driver for
 * DoClientHello in src/internal.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA
 */

/* FORGED FRAMES INSTEAD OF A HANDSHAKE.
 *
 * The leaf-function white-boxes in this directory have run out of leaves. What
 * is left in internal.c is message handling, and the obvious way to reach it
 * -- stand up two endpoints and run handshakes -- is both expensive and, for
 * MC/DC, mostly useless: two conforming endpoints produce one ClientHello
 * shape, so every operand that distinguishes a hostile hello from a friendly
 * one is evaluated the same way every time.
 *
 * The cheaper move is to forge the frame. DoClientHello takes a byte buffer
 * and a length; it does not take a socket, a peer, or a handshake. So the
 * fixture is a REAL server WOLFSSL -- from a CTX with a certificate loaded, so
 * suites, hashes and buffers are all properly constructed -- fed a
 * hand-assembled ClientHello body. Real endpoint, forged input. Nothing on the
 * wire, nothing to synchronise, and each vector differs from its partner in
 * exactly the byte or flag under test.
 *
 * That is what reaches the decisions the handshake tests cannot: a version
 * below the configured minimum, a compression list with no null method, a
 * session id where a cookie is expected, a renegotiation info extension on a
 * connection that never renegotiated, an extension set that contradicts the
 * options the server was configured with.
 *
 * A send callback is installed because several of these paths answer with a
 * fatal alert; without one the alert path dereferences a NULL CBIOSend.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 *   - main() ALWAYS returns 0; a non-zero exit discards the whole variant.
 *   - Bail paths print, so "covered nothing" differs from "nothing to say".
 */

#include <wolfssl/options.h>

#include <src/internal.c>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_CERTS) && !defined(NO_FILESYSTEM)

static int g_calls;

static int wb_send_sink(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    (void)ssl; (void)buf; (void)ctx;
    return sz;              /* swallow alerts, report them fully written */
}

static int wb_recv_none(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    (void)ssl; (void)buf; (void)sz; (void)ctx;
    return WOLFSSL_CBIO_ERR_WANT_READ;
}

/* ------------------------------------------------------------- the forger */

typedef struct {
    byte  buf[768];
    word32 len;
} Frame;

static void fr_reset(Frame* f)   { XMEMSET(f, 0, sizeof(*f)); }
static void fr_u8(Frame* f, byte v)
{
    if (f->len < sizeof(f->buf)) f->buf[f->len++] = v;
}
static void fr_u16(Frame* f, word16 v) { fr_u8(f, (byte)(v >> 8));
                                         fr_u8(f, (byte)(v & 0xff)); }
static void fr_fill(Frame* f, byte v, int n)
{
    int i; for (i = 0; i < n; i++) fr_u8(f, v);
}

/* What a forged ClientHello may differ in. Each field exists because some
 * decision in DoClientHello reads it. */
typedef struct {
    byte  major, minor;      /* the offered version                      */
    int   sessionIdLen;      /* 0, 32, or an illegal length              */
    int   cookieLen;         /* DTLS only                                */
    int   nSuites;           /* cipher suite count (in suites, not bytes)*/
    int   suiteBogus;        /* offer suites the server cannot match     */
    int   compNo;            /* offer the null compression method        */
    int   compZlib;          /* offer zlib                               */
    int   extReneg;          /* renegotiation_info                       */
    int   extTicket;         /* session_ticket                           */
    int   extEtm;            /* encrypt_then_mac                         */
    int   extEms;            /* extended_master_secret                   */
    int   extTruncate;       /* declare more extension bytes than follow */
    const char* what;
} Hello;

/* The suites the SERVER was configured with, echoed back. A forged hello with
 * invented suite bytes fails MatchSuite and returns before the compression,
 * extension and downgrade logic is ever reached -- which is what the first
 * version of this driver did, and why it measured almost nothing. Reading
 * ssl->suites is the difference between a frame that is refused at the door
 * and one that gets deep enough for its one forged field to matter. */
static void wb_build_format(Frame* f, const Hello* h, int dtls,
    const WOLFSSL* ssl, int scsv, word16 suiteId, int pointFormat)
{
    fr_reset(f);
    fr_u8(f, h->major);
    fr_u8(f, h->minor);
    fr_fill(f, 0xAB, RAN_LEN);                 /* client random */

    fr_u8(f, (byte)h->sessionIdLen);
    fr_fill(f, 0xCD, h->sessionIdLen);

    if (dtls) {
        fr_u8(f, (byte)h->cookieLen);
        fr_fill(f, 0xEF, h->cookieLen);
    }

    {
        const Suites* suites = WOLFSSL_SUITES(ssl);
        int have = suites != NULL ? suites->suiteSz / 2 : 0;
        int n = h->nSuites;
        int i;

        if (suiteId != 0)
            n = 1;
        else if (!h->suiteBogus && n > have)
            n = have;
        fr_u16(f, (word16)(n * 2 + (scsv != 0 ? 2 : 0)));
        for (i = 0; i < n; i++) {
            if (suiteId != 0)
                fr_u16(f, suiteId);
            else if (h->suiteBogus) {
                fr_u8(f, 0x00); fr_u8(f, (byte)(0xF0 + i));
            }
            else {
                fr_u8(f, suites->suites[i * 2]);
                fr_u8(f, suites->suites[i * 2 + 1]);
            }
        }
        if (scsv != 0)
            fr_u16(f, (word16)scsv);
    }

    {
        int n = (h->compNo ? 1 : 0) + (h->compZlib ? 1 : 0);
        fr_u8(f, (byte)n);
        if (h->compZlib) fr_u8(f, ZLIB_COMPRESSION);
        if (h->compNo)   fr_u8(f, NO_COMPRESSION);
    }

    /* extensions, assembled into a scratch frame first so the length is
     * known before it is written */
    {
        Frame ext;
        fr_reset(&ext);
        if (suiteId != 0) {
            fr_u16(&ext, TLSX_SIGNATURE_ALGORITHMS);
            fr_u16(&ext, pointFormat < 0 ? 4 : 6);
            fr_u16(&ext, pointFormat < 0 ? 2 : 4);
            fr_u8(&ext, sha256_mac);
            fr_u8(&ext, rsa_sa_algo);
            if (pointFormat >= 0) {
                fr_u8(&ext, sha256_mac);
                fr_u8(&ext, ecc_dsa_sa_algo);
                fr_u16(&ext, TLSX_EC_POINT_FORMATS);
                fr_u16(&ext, 2);
                fr_u8(&ext, 1);
                fr_u8(&ext, (byte)pointFormat);
            }
        }
        if (h->extReneg) {
            int len = h->extReneg == 2 ? TLS_FINISHED_SZ : 0;
            fr_u16(&ext, TLSX_RENEGOTIATION_INFO);
            fr_u16(&ext, (word16)(1 + len));
            fr_u8(&ext, (byte)len);
            fr_fill(&ext, 0x37, len);
        }
        if (h->extTicket) {
            fr_u16(&ext, TLSX_SESSION_TICKET);
            fr_u16(&ext, 0);
        }
        if (h->extEtm) {
            fr_u16(&ext, TLSX_ENCRYPT_THEN_MAC);
            fr_u16(&ext, 0);
        }
        if (h->extEms) {
            fr_u16(&ext, HELLO_EXT_EXTMS);
            fr_u16(&ext, 0);
        }
        if (ext.len > 0 || h->extTruncate) {
            word32 i;
            fr_u16(f, (word16)(h->extTruncate ? ext.len + 16 : ext.len));
            for (i = 0; i < ext.len; i++)
                fr_u8(f, ext.buf[i]);
        }
    }
}

/* -------------------------------------------------------------- one vector */

static void wb_build(Frame* f, const Hello* h, int dtls, const WOLFSSL* ssl,
                     int scsv, word16 suiteId)
{
    wb_build_format(f, h, dtls, ssl, scsv, suiteId, -1);
}

#if defined(HAVE_SUPPORTED_CURVES) && defined(HAVE_FFDHE) && \
    defined(BUILD_TLS_DHE_RSA_WITH_AES_128_GCM_SHA256) && \
    defined(BUILD_TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256)
#define WB_HELLO_FORMATS
/* RFC 8422 applies the point-format requirement to the selected exchange.
 * The same compressed-only offer remains valid for finite-field DH. */
static int wb_point_formats(WOLFSSL_CTX* ctx)
{
    static const struct {
        const char* name;
        byte first, second;
        byte kea;
    } suites[] = {
        { "DHE-RSA-AES128-GCM-SHA256", CIPHER_BYTE,
          TLS_DHE_RSA_WITH_AES_128_GCM_SHA256, diffie_hellman_kea },
        { "ECDHE-PSK-AES128-CBC-SHA256", ECC_BYTE,
          TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256, ecdhe_psk_kea },
    #ifdef BUILD_TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256
        /* The static suite also installs ecc_diffie_hellman_kea. */
        { "ECDH-ECDSA-AES128-GCM-SHA256", ECC_BYTE,
          TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256, ecc_diffie_hellman_kea },
    #endif
    };
    Hello hello;
    unsigned s;
    int compressed;
    int failed = 0;

    XMEMSET(&hello, 0, sizeof(hello));
    hello.major = SSLv3_MAJOR;
    hello.minor = TLSv1_2_MINOR;
    hello.compNo = 1;
    for (s = 0; s < XELEM_CNT(suites) && !failed; s++) {
        for (compressed = 0; compressed <= 1 && !failed; compressed++) {
            WOLFSSL* ssl = wolfSSL_new(ctx);
            Frame frame;
            word32 idx = 0;
            int ret;
            int expected = suites[s].kea != diffie_hellman_kea &&
                compressed ? INVALID_PARAMETER : 0;

            if (ssl == NULL)
                return 1;
            wolfSSL_SSLSetIOSend(ssl, wb_send_sink);
            ssl->version = MakeTLSv1_2();
            ssl->options.tls1_3 = 0;
            ssl->options.havePSK = 1;
            if (suites[s].kea == diffie_hellman_kea &&
                    wolfSSL_SetTmpDH_file(ssl, "certs/dh2048.pem",
                    WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)
                failed = 1;
        #ifdef BUILD_TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256
            if (suites[s].kea == ecc_diffie_hellman_kea &&
                    (wolfSSL_use_certificate_file(ssl, "certs/server-ecc.pem",
                        WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS ||
                    wolfSSL_use_PrivateKey_file(ssl, "certs/ecc-key.pem",
                        WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS))
                failed = 1;
        #endif
            if (wolfSSL_set_cipher_list(ssl, suites[s].name) != WOLFSSL_SUCCESS)
                failed = 1;
            wb_build_format(&frame, &hello, 0, ssl, 0,
                (word16)((suites[s].first << 8) | suites[s].second), compressed);
            ret = DoClientHello(ssl, frame.buf, &idx, frame.len);
            g_calls++;
            if (ret != WC_NO_ERR_TRACE(expected) ||
                    ssl->options.peerNoUncompPF != compressed ||
                    ssl->specs.kea != suites[s].kea || failed) {
                printf("point format %d with %s returned %d, kea %d, flag %d\n",
                    compressed, suites[s].name, ret, ssl->specs.kea,
                    ssl->options.peerNoUncompPF);
                failed = 1;
            }
            wolfSSL_free(ssl);
        }
    }
    return failed;
}
#endif

/* The ssl is rebuilt per vector: DoClientHello writes session state, suites
 * and extension lists into it, and a second hello on the same object would be
 * a renegotiation rather than the case under test. */
static void wb_hello(WOLFSSL_CTX* ctx, const Hello* h, int dtls,
                     int usingCompression, int useTicket, int encThenMac,
                     int downgrade, byte minDowngrade)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    Frame f;
    word32 idx = 0;

    if (ssl == NULL)
        return;

    wolfSSL_SSLSetIORecv(ssl, wb_recv_none);
    wolfSSL_SSLSetIOSend(ssl, wb_send_sink);

    ssl->options.side = WOLFSSL_SERVER_END;
    ssl->options.usingCompression = (byte)usingCompression;
    ssl->options.useTicket = (byte)useTicket;
    ssl->options.encThenMac = (byte)encThenMac;
    ssl->options.downgrade = (byte)downgrade;
    ssl->options.minDowngrade = minDowngrade;
#ifdef WOLFSSL_DTLS
    ssl->options.dtls = (byte)dtls;
    if (dtls) {
        ssl->version.major = DTLS_MAJOR;
        ssl->version.minor = DTLSv1_2_MINOR;
        ssl->options.dtlsStateful = 1;
    }
#endif

    wb_build(&f, h, dtls, ssl, 0, 0);
    {
        int r = DoClientHello(ssl, f.buf, &idx, f.len);
        if (getenv("WB_TRACE"))
            printf("  %-52s -> %d (idx %u of %u)\n", h->what, r,
                   (unsigned)idx, (unsigned)f.len);
    }
    g_calls++;

    wolfSSL_free(ssl);
}

#if defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) || \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256)
/* Offer one configured TLS 1.2 suite and assert the resulting server state. */
static int wb_negotiated_options(WOLFSSL_CTX* ctx, int dtls)
{
    static const struct {
        const char* name;
        byte suite;
        int blockCipher;
    } suites[] = {
#ifdef BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        { "ECDHE-RSA-AES128-GCM-SHA256", TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
          0 },
#endif
#ifdef BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
        { "ECDHE-RSA-AES128-SHA256", TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256, 1 },
#endif
    };
    Hello hello;
    Frame frame;
    unsigned int s, mask;
    int failed = 0;

    XMEMSET(&hello, 0, sizeof(hello));
    hello.major = dtls ? DTLS_MAJOR : SSLv3_MAJOR;
    hello.minor = dtls ? DTLSv1_2_MINOR : TLSv1_2_MINOR;
    hello.compNo = 1;
    hello.nSuites = 1;
    for (s = 0; s < XELEM_CNT(suites); s++) {
        for (mask = 0; mask < 64; mask++) {
            word32 idx = 0;
            WOLFSSL* ssl = wolfSSL_new(ctx);
            int ret;
            int usingCompression = (mask & 1) != 0;
            int disableEtm = (mask & 8) != 0;
            int disableEms = (mask & 32) != 0;

            if (ssl == NULL)
                return 1;
            wolfSSL_SSLSetIOSend(ssl, wb_send_sink);
            ssl->version.major = hello.major;
            ssl->version.minor = hello.minor;
            ssl->options.tls1_3 = 0;
#ifdef WOLFSSL_DTLS
            ssl->options.dtlsStateful = dtls != 0;
#endif
            ssl->options.usingCompression = (byte)usingCompression;
            hello.compZlib = (mask & 2) != 0;
            hello.extEtm = (mask & 4) != 0;
            hello.extEms = (mask & 16) != 0;
#ifdef HAVE_ENCRYPT_THEN_MAC
            ssl->options.disallowEncThenMac = (byte)disableEtm;
#endif
#ifdef HAVE_EXTENDED_MASTER
            ssl->options.disableEMS = (byte)disableEms;
#endif
            (void)disableEtm;
            (void)disableEms;
            if (wolfSSL_set_cipher_list(ssl, suites[s].name) != WOLFSSL_SUCCESS)
                failed = 1;
            wb_build(&frame, &hello, dtls, ssl, 0,
                    (word16)((ECC_BYTE << 8) | suites[s].suite));
            ret = DoClientHello(ssl, frame.buf, &idx, frame.len);
            g_calls++;
            if (ret != 0 || idx != frame.len ||
                    ssl->options.clientState != CLIENT_HELLO_COMPLETE ||
                    ssl->options.cipherSuite0 != ECC_BYTE ||
                    ssl->options.cipherSuite != suites[s].suite ||
                    ssl->options.usingCompression !=
                            (usingCompression && hello.compZlib))
                failed = 1;
#if defined(HAVE_ENCRYPT_THEN_MAC) && !defined(WOLFSSL_AEAD_ONLY)
            if (ssl->options.encThenMac !=
                    (hello.extEtm && !disableEtm && suites[s].blockCipher))
                failed = 1;
#endif
#ifdef HAVE_EXTENDED_MASTER
            if (ssl->options.haveEMS != (hello.extEms && !disableEms))
                failed = 1;
#endif
            wolfSSL_free(ssl);
            if (failed) {
                printf("TLS 1.2 suite %s DTLS %d options %u ret %d\n",
                       suites[s].name, dtls, mask, ret);
                return 1;
            }
        }
    }
    return 0;
}
#endif

#if defined(WOLFSSL_TLS13) && defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
/* The fallback signal compares the offer with the effective server maximum
 * before negotiation lowers it. DTLS orders minor versions in reverse. */
static int wb_fallback_policy(WOLFSSL_CTX* ctx, int dtls)
{
    Hello hello;
    Frame frame;
    int higher, floor, scsv;

    XMEMSET(&hello, 0, sizeof(hello));
    hello.major = dtls ? DTLS_MAJOR : SSLv3_MAJOR;
    hello.minor = dtls ? DTLSv1_2_MINOR : TLSv1_2_MINOR;
    hello.compNo = 1;
    hello.nSuites = 1;
    for (higher = 0; higher <= 1; higher++) {
        for (floor = 0; floor <= higher; floor++) {
            for (scsv = 0; scsv <= 1; scsv++) {
                WOLFSSL* ssl = wolfSSL_new(ctx);
                word32 idx = 0;
                byte high = dtls ? DTLSv1_3_MINOR : TLSv1_3_MINOR;
                int expected, ret;

                if (ssl == NULL)
                    return 1;
                wolfSSL_SSLSetIOSend(ssl, wb_send_sink);
                ssl->version.major = hello.major;
                ssl->version.minor = higher ? high : hello.minor;
                ssl->options.downgrade = 1;
                ssl->options.minDowngrade = floor ? high : hello.minor;
#ifdef WOLFSSL_DTLS
                ssl->options.dtlsStateful = dtls != 0;
#endif
                if (wolfSSL_set_cipher_list(ssl, "ECDHE-RSA-AES128-GCM-SHA256")
                        != WOLFSSL_SUCCESS) {
                    wolfSSL_free(ssl);
                    return 1;
                }
                wb_build(&frame, &hello, dtls, ssl,
                        scsv ? TLS_FALLBACK_SCSV << 8 : 0,
                        (ECC_BYTE << 8) | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
                ret = DoClientHello(ssl, frame.buf, &idx, frame.len);
                g_calls++;
                expected = higher && (floor || scsv) ?
                        WC_NO_ERR_TRACE(VERSION_ERROR) : 0;
                if (ret != expected || (ret == 0 &&
                        (ssl->version.minor != hello.minor || idx != frame.len))
                        || (ret != 0 && ssl->alert_history.last_tx.code !=
                        (floor ? wolfssl_alert_protocol_version :
                                 inappropriate_fallback))) {
                    printf("fallback DTLS %d higher %d floor %d SCSV %d "
                           "returned %d alert %d\n", dtls, higher, floor, scsv,
                           ret, ssl->alert_history.last_tx.code);
                    wolfSSL_free(ssl);
                    return 1;
                }
                wolfSSL_free(ssl);
            }
        }
    }
    return 0;
}
#endif

#if defined(HAVE_SECURE_RENEGOTIATION) && \
    defined(HAVE_SERVER_RENEGOTIATION_INFO) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
static int wb_renegotiation_options(WOLFSSL_CTX* ctx)
{
    static const struct {
        byte configured, enabled, verifySet, scsv, info;
        int expected;
    } rows[] = {
        { 0, 0, 0, 0, 0, 0 }, { 0, 0, 0, 1, 0, 0 },
        { 1, 0, 0, 0, 0, 0 }, { 1, 0, 0, 1, 0, 0 },
        { 1, 1, 0, 0, 0, 0 }, { 1, 1, 0, 1, 0, 0 },
        { 1, 1, 1, 1, 0, SECURE_RENEGOTIATION_E },
        { 1, 1, 1, 0, 0, SECURE_RENEGOTIATION_E },
        { 1, 1, 1, 0, 2, 0 }
    };
    Hello hello;
    Frame frame;
    unsigned int i;

    XMEMSET(&hello, 0, sizeof(hello));
    hello.major = SSLv3_MAJOR;
    hello.minor = TLSv1_2_MINOR;
    hello.sessionIdLen = 8;
    hello.compNo = 1;
    hello.nSuites = 1;
    for (i = 0; i < XELEM_CNT(rows); i++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        word32 idx = 0;
        int ret, bad;

        if (ssl == NULL)
            return 1;
        ssl->version.major = hello.major;
        ssl->version.minor = hello.minor;
        ssl->options.tls1_3 = 0;
        wolfSSL_SSLSetIOSend(ssl, wb_send_sink);
        if (wolfSSL_set_cipher_list(ssl, "ECDHE-RSA-AES128-GCM-SHA256") !=
                WOLFSSL_SUCCESS || (rows[i].configured &&
                wolfSSL_UseSecureRenegotiation(ssl) != WOLFSSL_SUCCESS)) {
            wolfSSL_free(ssl);
            return 1;
        }
        if (rows[i].configured) {
            ssl->secure_renegotiation->enabled = rows[i].enabled;
            ssl->secure_renegotiation->verifySet = rows[i].verifySet;
            ssl->options.handShakeDone = rows[i].verifySet;
            XMEMSET(ssl->secure_renegotiation->client_verify_data, 0x37,
                    TLS_FINISHED_SZ);
        }
        hello.extReneg = rows[i].info;
        wb_build(&frame, &hello, 0, ssl,
                rows[i].scsv ? TLS_EMPTY_RENEGOTIATION_INFO_SCSV : 0,
                (ECC_BYTE << 8) | TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
        ret = DoClientHello(ssl, frame.buf, &idx, frame.len);
        g_calls++;
        bad = ret != rows[i].expected || ssl->arrays->sessionIDSz !=
                (rows[i].verifySet ? 0 : hello.sessionIdLen);
        if (ret == 0 && rows[i].info)
            bad |= !ssl->secure_renegotiation->renegInfoSeen;
        wolfSSL_free(ssl);
        if (bad) {
            printf("TLS 1.2 renegotiation case %u returned %d (expected %d)\n",
                   i, ret, rows[i].expected);
            return 1;
        }
    }
    return 0;
}
#endif

/* Keep the floor at the current version. A disabled version must stop with
 * protocol_version before suite matching. A GREASE-only offer lets us observe
 * successful version selection without requiring obsolete ciphers. */
static int wb_masked_versions(WOLFSSL_CTX* ctx)
{
    static const struct {
        byte minor;
        unsigned long option;
    } versions[] = {
        { SSLv3_MINOR, WOLFSSL_OP_NO_SSLv3 },
        { TLSv1_MINOR, WOLFSSL_OP_NO_TLSv1 },
        { TLSv1_1_MINOR, WOLFSSL_OP_NO_TLSv1_1 },
        { TLSv1_2_MINOR, WOLFSSL_OP_NO_TLSv1_2 }
    };
    Hello hello;
    Frame frame;
    unsigned int mask, v, bit;

    XMEMSET(&hello, 0, sizeof(hello));
    hello.major = SSLv3_MAJOR;
    hello.compNo = 1;
    for (v = 0; v < XELEM_CNT(versions); v++) {
        hello.minor = versions[v].minor;
        for (mask = 0; mask < (1U << XELEM_CNT(versions)); mask++) {
            word32 idx = 0;
            WOLFSSL* ssl = wolfSSL_new(ctx);
            int ret, expected;

            if (ssl == NULL)
                return 1;
            wolfSSL_SSLSetIOSend(ssl, wb_send_sink);
            ssl->version.major = hello.major;
            ssl->version.minor = hello.minor;
            ssl->options.tls1_3 = 0;
            ssl->options.downgrade = 1;
            ssl->options.minDowngrade = hello.minor;
            ssl->options.mask = 0;
            for (bit = 0; bit < XELEM_CNT(versions); bit++) {
                if (mask & (1U << bit))
                    ssl->options.mask |= versions[bit].option;
            }
            wb_build(&frame, &hello, 0, ssl, 0, 0xaaaa);
            ret = DoClientHello(ssl, frame.buf, &idx, frame.len);
            g_calls++;
            expected = (mask & (1U << v)) ? WC_NO_ERR_TRACE(VERSION_ERROR) :
                                            WC_NO_ERR_TRACE(MATCH_SUITE_ERROR);
            if (ret != expected || ssl->version.minor != hello.minor ||
                    (ret == WC_NO_ERR_TRACE(VERSION_ERROR) &&
                     ssl->alert_history.last_tx.code !=
                        wolfssl_alert_protocol_version)) {
                printf("TLS version %u mask %u got %d expected %d\n",
                       (unsigned int)hello.minor, mask, ret, expected);
                wolfSSL_free(ssl);
                return 1;
            }
            wolfSSL_free(ssl);
        }
    }
    return 0;
}

static WOLFSSL_CTX* wb_server_ctx(WOLFSSL_METHOD* method)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(method);
    if (ctx != NULL && (wolfSSL_CTX_use_certificate_file(ctx,
            "certs/server-cert.pem", WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS ||
            wolfSSL_CTX_use_PrivateKey_file(ctx, "certs/server-key.pem",
                    WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS)) {
        wolfSSL_CTX_free(ctx);
        ctx = NULL;
    }
    return ctx;
}

/* ---------------------------------------------------------------- main */

#ifdef WOLFSSL_DTLS
typedef struct WbCookie {
    const byte* data;
    byte size;
    int sent;
} WbCookie;

static int wb_cookie_send(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    WbCookie* cookie = (WbCookie*)ctx;
    const byte* rec = (const byte*)buf;
    int hdr = DTLS_RECORD_HEADER_SZ + DTLS_HANDSHAKE_HEADER_SZ;
    (void)ssl;
    if (cookie == NULL || sz != hdr + 3 + cookie->size ||
            rec[0] != handshake || rec[DTLS_RECORD_HEADER_SZ] !=
                hello_verify_request || rec[hdr] != DTLS_MAJOR ||
            rec[hdr + 1] != DTLS_MINOR || rec[hdr + 2] != cookie->size ||
            XMEMCMP(rec + hdr + 3, cookie->data, cookie->size) != 0)
        return WC_NO_ERR_TRACE(WOLFSSL_CBIO_ERR_GENERAL);
    cookie->sent++;
    return sz;
}

static int wb_hello_verify_cookies(void)
{
    static const byte sizes[] = {0, 1, 16, 32, 255};
    byte bytes[255];
    WOLFSSL_CTX* ctx = wb_server_ctx(wolfDTLSv1_2_server_method());
    size_t i;
    int hasCookie;
    int failed = ctx == NULL;
    for (i = 0; i < sizeof(bytes); i++)
        bytes[i] = (byte)i;
    for (hasCookie = 0; hasCookie < 2 && !failed; hasCookie++) {
        for (i = 0; i < XELEM_CNT(sizes); i++) {
            WbCookie cookie;
            WOLFSSL* ssl = wolfSSL_new(ctx);
            int ret;
            if (ssl == NULL) {
                failed = 1;
                break;
            }
            cookie.data = hasCookie ? bytes : NULL;
            cookie.size = sizes[i];
            cookie.sent = 0;
            wolfSSL_SSLSetIOSend(ssl, wb_cookie_send);
            wolfSSL_SetIOWriteCtx(ssl, &cookie);
            ret = SendHelloVerifyRequest(ssl, cookie.data, cookie.size);
            if (hasCookie && cookie.size)
                failed = ret != 0 || cookie.sent != 1;
            else
                failed = ret != WC_NO_ERR_TRACE(COOKIE_ERROR) || cookie.sent;
            wolfSSL_free(ssl);
            if (failed)
                break;
        }
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

int main(void)
{
    WOLFSSL_CTX* ctx = NULL;
    size_t i;
    int dtls;

    /* The accepting baseline, then one field changed per row. A conforming
     * client sends the first row and nothing else; every other row is a hello
     * a server must survive but no test peer produces. */
    static const Hello rows[] = {
     /* maj          min             sid ck ns bog no zl rg tk em ems tr what */
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        "baseline TLS 1.2" },
      { SSLv3_MAJOR, TLSv1_3_MINOR,   0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        "offers 1.3 in the legacy field" },
      { SSLv3_MAJOR, TLSv1_1_MINOR,   0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        "offers 1.1" },
      { SSLv3_MAJOR, TLSv1_MINOR,     0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        "offers 1.0" },
      { SSLv3_MAJOR, SSLv3_MINOR,     0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        "offers SSLv3" },
      { 0x02,        0x00,            0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        "a major version from no protocol" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,  32, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        "carries a session id" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,  64, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        "session id longer than the field allows" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0,
        "offers only suites the server has not got" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        "offers no cipher suites at all" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0,64, 0, 1, 0, 0, 0, 0, 0, 0,
        "offers sixty-four suites" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0,
        "zlib only: no null compression method" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 1, 0, 1, 1, 0, 0, 0, 0, 0,
        "both compression methods" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
        "an empty compression list" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0,
        "renegotiation_info on a fresh connection" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 1, 0, 1, 0, 0, 1, 0, 0, 0,
        "asks for a session ticket" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0,
        "asks for encrypt-then-mac" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0,
        "asks for extended master secret" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 1, 0, 1, 0, 1, 1, 1, 1, 0,
        "asks for everything at once" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,   0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1,
        "extension length longer than the extensions" },
      { SSLv3_MAJOR, TLSv1_2_MINOR,  32, 8, 1, 0, 1, 0, 0, 0, 0, 0, 0,
        "session id and a cookie" },
    };

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal clienthello white-box: wolfSSL_Init failed\n");
        goto done;
    }

    /* A server CTX with a real certificate: wolfSSL_new returns NULL for a
     * server with no certificate loaded, and a NULL ssl is how an earlier
     * white-box in this campaign silently covered nothing while exiting 0. */
    ctx = wb_server_ctx(wolfSSLv23_server_method());
    if (ctx == NULL) {
        printf("internal clienthello white-box: server credentials unavailable, "
               "nothing driven\n");
        goto done;
    }

    /* Every hello against both compression settings and both downgrade
     * policies, so the server-side operands of each decision get their pair
     * as well as the client-side bytes. */
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        /* downgrade on for the bulk of the sweep: with it off, any hello
         * whose version differs from the server's is refused at the version
         * check and the rest of the function is never entered. Both settings
         * still appear, so that operand keeps its pair. */
        wb_hello(ctx, &rows[i], 0, 0, 0, 0, 1, SSLv3_MINOR);
        wb_hello(ctx, &rows[i], 0, 1, 0, 0, 1, SSLv3_MINOR);
        wb_hello(ctx, &rows[i], 0, 0, 1, 1, 1, SSLv3_MINOR);
        wb_hello(ctx, &rows[i], 0, 1, 1, 1, 1, SSLv3_MINOR);
        wb_hello(ctx, &rows[i], 0, 0, 0, 0, 0, TLSv1_MINOR);
        /* downgrade allowed, with a floor above what the row offers, which
         * is what belowMinDowngrade exists to detect */
        wb_hello(ctx, &rows[i], 0, 0, 0, 0, 1, TLSv1_2_MINOR);
        wb_hello(ctx, &rows[i], 0, 0, 0, 0, 1, SSLv3_MINOR);
    }

#ifdef WOLFSSL_DTLS
    if (wb_hello_verify_cookies())
        puts("DTLS HelloVerifyRequest cookie cases completed with failures");
    for (dtls = 1; dtls < 2; dtls++)
        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
            wb_hello(ctx, &rows[i], dtls, 0, 0, 0, 1, SSLv3_MINOR);
#else
    (void)dtls;
#endif

#if defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) || \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256)
    if (wb_negotiated_options(ctx, 0))
        printf("negotiated TLS 1.2 options completed with failures\n");
#ifdef WOLFSSL_DTLS
    {
        WOLFSSL_CTX* dctx = wb_server_ctx(wolfDTLSv1_2_server_method());
        if (dctx == NULL ||
#if defined(WOLFSSL_DTLS13) && defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
                wb_fallback_policy(dctx, 1) ||
#endif
                wb_negotiated_options(dctx, 1))
            printf("negotiated DTLS 1.2 options completed with failures\n");
        wolfSSL_CTX_free(dctx);
    }
#endif
#endif

#if defined(HAVE_SECURE_RENEGOTIATION) && \
    defined(HAVE_SERVER_RENEGOTIATION_INFO) && \
    defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    if (wb_renegotiation_options(ctx))
        printf("renegotiation option cases completed with failures\n");
#endif
#if defined(WOLFSSL_TLS13) && defined(BUILD_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
    if (wb_fallback_policy(ctx, 0))
        printf("fallback policy cases completed with failures\n");
#endif
#ifdef WB_HELLO_FORMATS
    if (wb_point_formats(ctx))
        printf("point format cases completed with failures\n");
#endif
    if (wb_masked_versions(ctx))
        printf("version mask cases completed with failures\n");
    printf("internal clienthello white-box: %d forged hellos\n", g_calls);

done:
    if (ctx != NULL)
        wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    return 0;   /* always 0: a non-zero exit discards the variant */
}

#else

int main(void)
{
    printf("internal clienthello white-box: skipped (server TLS 1.2 or "
           "certs not built)\n");
    return 0;
}

#endif
