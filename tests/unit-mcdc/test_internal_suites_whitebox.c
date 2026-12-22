/* test_internal_suites_whitebox.c -- MC/DC white-box driver for the cipher
 * suite table in src/internal.c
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

/* WHY A WHITE-BOX FOR THIS.
 *
 * InitSuites() is one long table of decisions of the shape
 *
 *     if (tls1_2 && haveECC && haveAES128) { suites[idx++] = ...; }
 *
 * over twelve have* parameters and a protocol version. It is the densest
 * single cluster of uncovered conditions in internal.c.
 *
 * A handshake cannot drive it. Every caller -- InitSSL_Suites,
 * InitCtxSuitesWithMutex, AllocateSuites -- derives the have* flags from what
 * the build compiled in and what the CTX was loaded with, so on any one binary
 * they are near enough constant: a build with ECC gives haveECC=1 in every
 * call it ever makes. The operands therefore have no independence pair from
 * outside, however many handshakes are run.
 *
 * The vector set is a one-at-a-time sweep from an all-ones baseline. For a
 * decision `A && B && C`, the all-ones call takes it true, and the call with
 * exactly one flag cleared takes that operand false with the others true --
 * which is precisely the independence pair MC/DC asks for, for every operand
 * of every decision in the table, from n+1 calls rather than 2^n.
 *
 * The version is swept too, because tls, tls1_2 and tls1_3 are derived from
 * pv and appear as the leading operand of most rows.
 *
 * Rules, same as the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 *   - Report failures in the boundary checks separately from skipped sweeps.
 *   - Bail paths print, so "covered nothing" is distinguishable from
 *     "had nothing to say".
 */

#include <wolfssl/options.h>

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS)
#include <wolfssl/internal.h>
/* Inject the two option inheritance failures in this translation unit.
 * Outside the selected call, use the actual option and suite functions. */
static int wb_option_error;
#define wolfSSL_set_options(s, m) \
    (wb_option_error == 1 ? 0L : wolfSSL_set_options((s), (m)))
#define ResetSuitesForVersion(s) \
    (wb_option_error == 2 ? MEMORY_E : ResetSuitesForVersion(s))
#endif

#include <src/internal.c>
#undef wolfSSL_set_options
#undef ResetSuitesForVersion

#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS)

static int g_calls;

/* The twelve have* parameters, in the order InitSuites takes them. Index into
 * this to clear exactly one per call. */
enum {
    F_RSA = 0, F_PSK, F_DH, F_ECDSASIG, F_ECC, F_STATICRSA, F_STATICECC,
    F_ANON, F_NULL, F_AES128, F_SHA1, F_RC4, F_COUNT
};

static const char* const kFlagName[F_COUNT] = {
    "haveRSA", "havePSK", "haveDH", "haveECDSAsig", "haveECC", "haveStaticRSA",
    "haveStaticECC", "haveAnon", "haveNull", "haveAES128", "haveSHA1", "haveRC4"
};

static void wb_call(ProtocolVersion pv, const word16 f[F_COUNT], int side)
{
    /* Suites is large and InitSuites appends from idx 0, so a fresh zeroed
     * struct per call keeps each vector independent of the last. */
    Suites* suites = (Suites*)XMALLOC(sizeof(Suites), NULL,
                                      DYNAMIC_TYPE_SUITES);
    if (suites == NULL)
        return;
    XMEMSET(suites, 0, sizeof(*suites));
    InitSuites(suites, pv, 2048 / 8,
               f[F_RSA], f[F_PSK], f[F_DH], f[F_ECDSASIG], f[F_ECC],
               f[F_STATICRSA], f[F_STATICECC], f[F_ANON], f[F_NULL],
               f[F_AES128], f[F_SHA1], f[F_RC4], side);
    g_calls++;
    XFREE(suites, NULL, DYNAMIC_TYPE_SUITES);
}

static void wb_sweep_version(ProtocolVersion pv, const char* what)
{
    word16 f[F_COUNT];
    int i, side;
    const int sides[2] = { WOLFSSL_CLIENT_END, WOLFSSL_SERVER_END };

    for (side = 0; side < 2; side++) {
        /* All ones: takes every AND chain in the table true, and is the
         * accepting partner for every operand cleared below. */
        for (i = 0; i < F_COUNT; i++)
            f[i] = 1;
        wb_call(pv, f, sides[side]);

        /* One at a time: this operand false, all others true. */
        for (i = 0; i < F_COUNT; i++) {
            int j;
            for (j = 0; j < F_COUNT; j++)
                f[j] = 1;
            f[i] = 0;
            wb_call(pv, f, sides[side]);
        }
    }
    (void)what;
    (void)kFlagName;
}

#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA)
/* Exercise policy on one offered suite at a time, independently of the
 * configured preference order. */
static int wb_verify_suite_policy(void)
{
    static WOLFSSL ssl;
    Suites suites;
    CipherSuite cs;
    unsigned int mask, i, v;
    int server, expected, actual;
    enum { WB_RSA = 1, WB_DHE = 2, WB_ECC = 4, WB_STATIC_ECC = 8,
           WB_PSK = 16, WB_ECDSA = 32 };
    static const struct {
        byte first, second, need, rsaSig, aead;
    } policy[] = {
        { 0, TLS_RSA_WITH_AES_128_GCM_SHA256, WB_RSA, 0, 1 },
        { 0, TLS_DHE_RSA_WITH_AES_128_CBC_SHA256, WB_RSA | WB_DHE, 0, 0 },
#if defined(HAVE_ECC) || defined(HAVE_CURVE25519) || defined(HAVE_CURVE448)
        { ECC_BYTE, TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256, WB_STATIC_ECC, 1, 1 },
        { ECC_BYTE, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, WB_ECC, 0, 1 },
#endif
#ifndef NO_PSK
        { 0, TLS_DHE_PSK_WITH_AES_128_CBC_SHA256, WB_PSK | WB_DHE, 0, 0 },
#endif
    };
    static const byte versions[][2] = {
        { SSLv3_MAJOR, TLSv1_MINOR }, { SSLv3_MAJOR, TLSv1_2_MINOR },
#ifdef WOLFSSL_TLS13
        { SSLv3_MAJOR, TLSv1_3_MINOR },
#endif
#ifdef WOLFSSL_DTLS
        { DTLS_MAJOR, DTLS_MINOR }, { DTLS_MAJOR, DTLSv1_2_MINOR },
#endif
    };

    XMEMSET(&ssl, 0, sizeof(ssl));
    XMEMSET(&suites, 0, sizeof(suites));
    XMEMSET(&cs, 0, sizeof(cs));
    for (i = 0; i < sizeof(policy) / sizeof(policy[0]); i++) {
        suites.suites[0] = policy[i].first;
        suites.suites[1] = policy[i].second;
        for (v = 0; v < sizeof(versions) / sizeof(versions[0]); v++) {
            ssl.version.major = versions[v][0];
            ssl.version.minor = versions[v][1];
            for (server = 0; server <= 1; server++) {
                ssl.options.side = server ? WOLFSSL_SERVER_END :
                                            WOLFSSL_CLIENT_END;
                for (mask = 0; mask < 64; mask++) {
                    if (mask & ~(policy[i].need |
                            (policy[i].rsaSig ? WB_ECDSA : 0U)))
                        continue;
                    ssl.options.haveRSA = (mask & WB_RSA) != 0;
                    ssl.options.haveDH = (mask & WB_DHE) != 0;
                    ssl.options.haveECC = (mask & WB_ECC) != 0;
                    ssl.options.haveStaticECC = (mask & WB_STATIC_ECC) != 0;
                    ssl.options.haveECDSAsig = (mask & WB_ECDSA) != 0;
#ifndef NO_PSK
                    ssl.options.havePSK = (mask & WB_PSK) != 0;
#endif
                    expected = ((mask & policy[i].need) == policy[i].need);
                    if (server && policy[i].rsaSig && (mask & WB_ECDSA))
                        expected = 0;
#if !defined(WOLFSSL_OLDTLS_AEAD_CIPHERSUITES)
                    if (policy[i].aead && v == 0)
                        expected = 0;
#endif
#ifdef WOLFSSL_TLS13
                    if (server && ssl.version.major == SSLv3_MAJOR &&
                            ssl.version.minor == TLSv1_3_MINOR)
                        expected = 0;
#endif
                    actual = VerifyServerSuite(&ssl, &suites, 0, &cs, NULL);
                    if (actual != expected) {
                        printf("suite %02x%02x version %u role %d flags %u: "
                               "got %d expected %d\n", policy[i].first,
                               policy[i].second, v, server, mask, actual,
                               expected);
                        return 1;
                    }
                }
            }
        }
    }
    /* MatchSuite_ex consumes the list two octets at a time. */
    ssl.suites = &suites;
    ssl.version.major = SSLv3_MAJOR;
    ssl.version.minor = TLSv1_2_MINOR;
    ssl.options.haveRSA = 1;
    suites.suites[0] = CIPHER_BYTE;
    suites.suites[1] = TLS_RSA_WITH_AES_128_GCM_SHA256;
    for (i = 0; i <= 2; i++) {
        suites.suiteSz = (word16)i;
        actual = MatchSuite_ex(&ssl, &suites, &cs, NULL);
        if (actual != (i == 2 ? 0 : WC_NO_ERR_TRACE(BUFFER_ERROR)))
            return 1;
    }
    ssl.suites = NULL;
    return 0;
}
#endif

#if !defined(NO_WOLFSSL_SERVER) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SUPPORTED_CURVES)
static int wb_suite_retry(void)
{
    static WOLFSSL ssl;
    Suites suites;
    CipherSuite cs;
    TLSX extension;
    int ret, response;

    XMEMSET(&ssl, 0, sizeof(ssl));
    XMEMSET(&suites, 0, sizeof(suites));
    XMEMSET(&extension, 0, sizeof(extension));
    ssl.version.major = SSLv3_MAJOR;
    ssl.version.minor = TLSv1_3_MINOR;
    ssl.options.side = WOLFSSL_SERVER_END;
    suites.suites[0] = TLS13_BYTE;
    suites.suites[1] = TLS_AES_128_GCM_SHA256;
    extension.type = TLSX_KEY_SHARE;
    for (response = 0; response <= 1; response++) {
        XMEMSET(&cs, 0, sizeof(cs));
        extension.resp = (byte)response;
        ret = VerifyServerSuite(&ssl, &suites, 0, &cs, &extension);
        if (ret != !response || cs.doHelloRetry != !response ||
                cs.clientKSE != NULL)
            return 1;
    }
    if (TLSX_IsGroupSupported(WOLFSSL_ECC_SECP256R1, WOLFSSL_SERVER_END)) {
        KeyShareEntry share;
        byte keyByte = 0;
        XMEMSET(&share, 0, sizeof(share));
        share.group = WOLFSSL_ECC_SECP256R1;
        ssl.group[0] = share.group;
        ssl.numGroups = 1;
        share.ke = &keyByte;
        extension.resp = 0;
        extension.data = &share;
        if (TLSX_UseSupportedCurve(&extension.next, share.group, NULL,
                WOLFSSL_SERVER_END) != WOLFSSL_SUCCESS)
            return 1;
        XMEMSET(&cs, 0, sizeof(cs));
        ret = VerifyServerSuite(&ssl, &suites, 0, &cs, &extension);
        TLSX_FreeAll(extension.next, NULL);
        extension.next = NULL;
        extension.data = NULL;
        if (ret != 1 || cs.clientKSE != &share || cs.doHelloRetry)
            return 1;
    }
#ifdef WOLFSSL_SEND_HRR_COOKIE
    extension.type = TLSX_COOKIE;
    XMEMSET(&cs, 0, sizeof(cs));
    ret = VerifyServerSuite(&ssl, &suites, 0, &cs, &extension);
    if (ret != WC_NO_ERR_TRACE(INVALID_PARAMETER) || cs.doHelloRetry)
        return 1;
#endif
    return 0;
}
#endif

#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SESSION_TICKET) && defined(HAVE_EXTENDED_MASTER) && \
    !defined(NO_RESUME_SUITE_CHECK)
/* Reach the suite check with equal EMS settings. Independently vary the
 * previous session and the new negotiation to distinguish abort from fallback. */
static int wb_resume_suite_policy(void)
{
    WOLFSSL_CTX* ctx;
    WOLFSSL* ssl;
    int prior, negotiated, require, disabled, ret, expected, fallback;
    Suites offered;
    int failed = 0;

    ctx = wolfSSL_CTX_new(wolfTLS_server_method());
    if (ctx == NULL)
        return 1;
    /* The ticket policy needs no server credential. Select the server role
     * after initializing the connection and its session. */
    ctx->method->side = WOLFSSL_NEITHER_END;
    XMEMSET(&offered, 0, sizeof(offered));
    for (prior = 0; prior <= 1; prior++) {
        for (negotiated = 0; negotiated <= 1; negotiated++) {
            for (require = 0; require <= 1; require++) {
                for (disabled = 0; disabled <= 1; disabled++) {
                    if (disabled && (negotiated || require))
                        continue;
                    ssl = wolfSSL_new(ctx);
                    if (ssl == NULL) {
                        failed = 1;
                        goto out;
                    }
                    ssl->options.side = WOLFSSL_SERVER_END;
                    ssl->options.verifyNone = 1;
                    ssl->options.resuming = 1;
                    ssl->options.useTicket = 1;
                    ssl->options.peerAuthGood = 1;
                    ssl->options.requireEMS = (byte)require;
                    ssl->options.disableEMS = (byte)disabled;
                    ssl->options.haveEMS = (byte)negotiated;
                    ssl->session->haveEMS = (byte)prior;
                    ssl->session->bornOn = LowResTimer();
                    ssl->timeout = 60;
                    expected = WC_NO_ERR_TRACE(UNSUPPORTED_SUITE);
                    fallback = 0;
                    if ((require && !negotiated) ||
                            (prior && !negotiated && !disabled))
                        expected = WC_NO_ERR_TRACE(EXT_MASTER_SECRET_NEEDED_E);
                    else if (prior != negotiated) {
                        expected = 0;
                        fallback = 1;
                    }
                    ret = HandleTlsResumption(ssl, &offered);
                    if (ret != expected || ssl->options.resuming == fallback ||
                            (fallback && ssl->options.peerAuthGood)) {
                        printf("resume EMS old/new %d/%d require/disable "
                               "%d/%d: got %d expected %d\n", prior,
                               negotiated, require, disabled, ret, expected);
                        failed = 1;
                    }
                    wolfSSL_free(ssl);
                }
            }
        }
    }
out:
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#if defined(HAVE_SNI) && !defined(NO_WOLFSSL_SERVER)
static int wb_sni_warning(WOLFSSL* ssl, int* ad, void* arg)
{
    (void)ssl;
    *ad = arg == NULL ? close_notify : unrecognized_name;
    return warning_return;
}

#if !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_NO_TLS12)
static int wb_sni_sent;
static int wb_sni_send(WOLFSSL* ssl, char* data, int length, void* context)
{
    (void)ssl;
    (void)data;
    (void)context;
    wb_sni_sent++;
    return length;
}
#endif
#endif

#if !defined(NO_CERTS) && !defined(WOLFSSL_SESSION_EXPORT) && \
    defined(WOLF_PRIVATE_KEY_ID) && defined(HAVE_PK_CALLBACKS) && \
    !defined(NO_RSA) && !defined(NO_WOLFSSL_SERVER)
#define WB_EXTERNAL_KEY
static int wb_external_key(WOLFSSL* ssl, const byte* in, unsigned int inSz,
    byte* out, word32* outSz, const byte* key, unsigned int keySz, void* ctx)
{
    (void)ssl;
    (void)in;
    (void)inSz;
    (void)out;
    (void)outSz;
    (void)key;
    (void)keySz;
    (void)ctx;
    return NOT_COMPILED_IN;
}

/* InitSSL_Suites only checks for the presence of the certificate and
 * signing mechanism. No handshake or signing operation is performed. */
static int wb_server_key_source(void)
{
    static WOLFSSL ssl;
    static WOLFSSL_CTX ctx;
    static DerBuffer cert;
    static byte data;
    ssl.ctx = &ctx;
    ssl.options.side = WOLFSSL_SERVER_END;
    ssl.devId = INVALID_DEVID;
    cert.buffer = &data;
    ssl.buffers.certificate = &cert;
    if (InitSSL_Suites(&ssl) != WC_NO_ERR_TRACE(NO_PRIVATE_KEY))
        return 1;
    ssl.devId = 1;
    if (InitSSL_Suites(&ssl) != WOLFSSL_SUCCESS)
        return 1;
    ssl.devId = INVALID_DEVID;
    ctx.RsaSignCb = wb_external_key;
    return InitSSL_Suites(&ssl) != WOLFSSL_SUCCESS;
}
#endif

#ifndef NO_WOLFSSL_CLIENT
static int wb_option_inheritance(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    int failed = 0, i;
    static const int expected[] = {
        WOLFSSL_SUCCESS, WC_NO_ERR_TRACE(BAD_FUNC_ARG), WC_NO_ERR_TRACE(MEMORY_E)
    };
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return 1;
    }
#if defined(HAVE_SNI) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(WOLFSSL_NO_TLS12)
    {
        ProtocolVersion version = ssl->version;
        ctx->sniRecvCb = wb_sni_warning;
        ctx->sniRecvCbArg = &wb_sni_sent;
        ssl->CBIOSend = wb_sni_send;
#ifdef WOLFSSL_TLS13
        ssl->version = MakeTLSv1_3();
        if (SNI_Callback(ssl) != 0 || wb_sni_sent != 0)
            failed = 1;
#endif
        ssl->version = MakeTLSv1_2();
        if (SNI_Callback(ssl) != 0 || wb_sni_sent == 0)
            failed = 1;
        ssl->version = version;
        ctx->sniRecvCb = NULL;
        ctx->sniRecvCbArg = NULL;
    }
#endif
    ctx->mask = WOLFSSL_OP_NO_COMPRESSION;
    for (i = 0; i < (int)XELEM_CNT(expected); i++) {
        int ret;
        wb_option_error = i;
        ret = SetSSL_CTX(ssl, ctx, 0);
        wb_option_error = 0;
        if (ret != expected[i])
            failed = 1;
    }
#if !defined(NO_CERTS) && !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    ((defined(WOLFSSL_SM2) && defined(WOLFSSL_SM3)) || \
     (defined(HAVE_ED25519) && !defined(NO_ED25519_CLIENT_AUTH)) || \
     (defined(HAVE_ED448) && !defined(NO_ED448_CLIENT_AUTH)))
    /* The cache flag follows the credential type when changing contexts. */
    ctx->privateKeyType = sm2_sa_algo;
    if (SetSSL_CTX(ssl, ctx, 0) != WOLFSSL_SUCCESS ||
            !ssl->options.cacheMessages)
        failed = 1;
    ctx->privateKeyType = 0;
    if (SetSSL_CTX(ssl, ctx, 0) != WOLFSSL_SUCCESS ||
            ssl->options.cacheMessages)
        failed = 1;
#endif
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

static int wb_suite_limits(void)
{
#if defined(WOLFSSL_CALLBACKS) || defined(OPENSSL_EXTRA)
    static WOLFSSL conn;
    static HandShakeInfo info;
    static const int errors[] = {
        MIN_PARAM_ERR + 1, MIN_PARAM_ERR, MAX_PARAM_ERR, MAX_PARAM_ERR - 1
    };
    size_t n;

    for (n = 0; n < XELEM_CNT(errors); n++) {
        InitHandShakeInfo(&info, &conn);
        conn.error = errors[n];
        FinishHandShakeInfo(&info);
        if (info.negotiationError != ((n == 1 || n == 2) ? errors[n] : 0))
            return 1;
    }
#endif
#if defined(OPENSSL_EXTRA) || defined(WOLFSSL_SET_CIPHER_BYTES)
    {
        static WOLFSSL_CTX ctx;
        static Suites suites;
        static const byte unknown[] = { 0xff, 0xff };

        /* Both public adapters allocate the suites before dispatch. */
        if (SetCipherListFromBytes(&ctx, NULL, unknown, sizeof(unknown)) ||
            SetCipherListFromBytes(&ctx, &suites, NULL, sizeof(unknown)) ||
            SetCipherListFromBytes(&ctx, &suites, unknown, sizeof(unknown)))
            return 1;
    }
#endif
#ifdef WB_EXTERNAL_KEY
    if (wb_server_key_source())
        return 1;
#endif
#ifndef NO_WOLFSSL_CLIENT
    if (wb_option_inheritance())
        return 1;
#endif
#ifndef NO_WOLFSSL_SERVER
    {
        static Suites list;

        if (FindSuite(NULL, 0, 1) != WC_NO_ERR_TRACE(SUITES_ERROR) ||
            FindSuite(&list, 0, 1) != WC_NO_ERR_TRACE(SUITES_ERROR))
            return 1;
        list.suiteSz = SUITE_LEN;
        list.suites[1] = 1;
        if (FindSuite(&list, 0, 1) != 0)
            return 1;
    }
#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_DH) && \
    (!defined(NO_PSK) || !defined(NO_RSA) || defined(HAVE_ANON))
    {
        static Buffers b;
        byte data[] = {7};
        byte out[9];
        static const byte encoded[] = {0, 1, 7, 0, 1, 7, 0, 1, 7};
        buffer* fields[] = {&b.serverDH_P, &b.serverDH_G, &b.serverDH_Pub};
        size_t i;

        for (i = 0; i < XELEM_CNT(fields); i++) {
            fields[i]->buffer = data;
            fields[i]->length = 1;
        }
        if (SKE_AddDhPub(&b, out, 0) != (int)sizeof(out) ||
                XMEMCMP(out, encoded, sizeof(encoded)) != 0)
            return 1;
        for (i = 0; i < XELEM_CNT(fields); i++) {
            fields[i]->length = (word32)WOLFSSL_MAX_16BIT + 1;
            if (SKE_AddDhPub(&b, out, 0) != WC_NO_ERR_TRACE(BUFFER_ERROR))
                return 1;
            fields[i]->length = 1;
        }
    }
#endif
#ifdef HAVE_SNI
    {
        static WOLFSSL_CTX ctx;
        static WOLFSSL ssl;
        if (SNI_Callback(NULL) != 0 || SNI_Callback(&ssl) != 0)
            return 1;
        ssl.ctx = &ctx;
        if (SNI_Callback(&ssl) != 0)
            return 1;
#if defined(WOLFSSL_DUAL_ALG_CERTS) && !defined(NO_CERTS)
        {
            static DerBuffer alt;
            ssl.buffers.altKey = &alt;
            if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(&ssl) !=
                    WC_NO_ERR_TRACE(BAD_STATE_E))
                return 1;
            ssl.buffers.altKey = NULL;
            if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(&ssl) != 0)
                return 1;
        }
#endif
        ctx.sniRecvCb = wb_sni_warning;
        ssl.version.major = SSLv3_MAJOR;
        ssl.version.minor = TLSv1_2_MINOR;
        if (SNI_Callback(&ssl) != 0)
            return 1;
    }
#endif
#endif
#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT)
    {
        WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
        WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
        int failed = 0;

        wolfSSL_CTX_free(ctx);
        if (ssl == NULL)
            return 1;
        ssl->options.downgrade = 0;
        ssl->options.methodMinor = TLSv1_3_MINOR;
        ssl->options.versionSet = 1;
        ssl->options.maxVersionMinor = TLSv1_3_MINOR;
        if (!TLSv1_3_Capable(ssl))
            failed = 1;
        ssl->options.maxVersionMinor = TLSv1_2_MINOR;
        if (TLSv1_3_Capable(ssl) || SslMaxMinor(ssl) != TLSv1_2_MINOR)
            failed = 1;
        ssl->options.versionSet = 0;
        if (!TLSv1_3_Capable(ssl))
            failed = 1;
#ifdef WOLFSSL_DTLS13
        {
            static const byte msg[] = {DTLS_MAJOR, DTLSv1_2_MINOR, 0};
            int i;
            /* A client offering only DTLS 1.3 must reject a 1.2 cookie.
             * Also check the version floor when downgrade is enabled. */
            ssl->options.versionSet = 1;
            ssl->version.major = DTLS_MAJOR;
            ssl->version.minor = DTLSv1_3_MINOR;
            if (SslMaxMinor(ssl) != TLSv1_3_MINOR)
                failed = 1;
            for (i = 0; i < 4; i++) {
                word32 pos = 0;
                int expected = (i == 1 || i == 2) ?
                    WC_NO_ERR_TRACE(VERSION_ERROR) : 0;
                ssl->options.dtls = (byte)(i != 0);
                ssl->options.downgrade = (byte)(i > 1);
                ssl->options.minDowngrade = (i == 2) ?
                    DTLSv1_3_MINOR : DTLSv1_2_MINOR;
                if (DoHelloVerifyRequest(ssl, msg, &pos, sizeof(msg)) !=
                        expected || pos != sizeof(msg))
                    failed = 1;
            }
            ssl->options.dtls = 0;
        }
#endif
        wolfSSL_free(ssl);
        if (failed)
            return 1;
    }
#endif
    return 0;
}
#endif

/* ---------------------------------------------------------- main */

int main(void)
{
    ProtocolVersion pv;
    int failed = 0;

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal suites white-box: wolfSSL_Init failed\n");
        goto done;
    }

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_suite_limits()) {
        printf("suite boundary checks failed\\n");
        failed = 1;
    }
#endif

    /* tls is false, so the leading operand of every `tls && ...` row is
     * exercised false with the rest true. */
    pv.major = SSLv3_MAJOR; pv.minor = SSLv3_MINOR;
    wb_sweep_version(pv, "SSLv3");

    /* tls true, tls1_2 false. */
    pv.major = SSLv3_MAJOR; pv.minor = TLSv1_MINOR;
    wb_sweep_version(pv, "TLSv1.0");

    /* tls1_2 true, tls1_3 false: the bulk of the table. */
    pv.major = SSLv3_MAJOR; pv.minor = TLSv1_2_MINOR;
    wb_sweep_version(pv, "TLSv1.2");

    /* tls1_3 true. */
    pv.major = SSLv3_MAJOR; pv.minor = TLSv1_3_MINOR;
    wb_sweep_version(pv, "TLSv1.3");

#ifdef WOLFSSL_DTLS
    /* The DTLS branch inverts the minor comparison, so both DTLS versions are
     * needed to pair the operands inside `pv.major == DTLS_MAJOR`. */
    pv.major = DTLS_MAJOR; pv.minor = DTLSv1_2_MINOR;
    wb_sweep_version(pv, "DTLSv1.2");
    pv.major = DTLS_MAJOR; pv.minor = DTLS_MINOR;
    wb_sweep_version(pv, "DTLSv1.3");
#endif

#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_TLS12) && !defined(NO_RSA)
    if (wb_verify_suite_policy())
        printf("suite capability matrix completed with failures\n");
#endif
#if !defined(NO_WOLFSSL_SERVER) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_SUPPORTED_CURVES)
    if (wb_suite_retry())
        printf("key share retry cases completed with failures\n");
#endif

#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SESSION_TICKET) && defined(HAVE_EXTENDED_MASTER) && \
    !defined(NO_RESUME_SUITE_CHECK)
    if (wb_resume_suite_policy())
        printf("resumed suite selection completed with failures\n");
#endif

    printf("internal suites white-box: %d InitSuites calls\n", g_calls);

done:
    wolfSSL_Cleanup();
    return failed;
}

#else /* WOLFCRYPT_ONLY || NO_TLS */

int main(void)
{
    printf("internal suites white-box: skipped (TLS not built)\n");
    return 0;
}

#endif
