/* test_internal_nullguard_whitebox.c -- MC/DC white-box driver for the
 * file-static NULL guards in src/internal.c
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

/* WHY A WHITE-BOX, AND WHY THESE FUNCTIONS.
 *
 * Every decision closed here is a defensive NULL/emptiness guard at the head
 * of a FILE-STATIC function. Two facts make them unreachable from tests/api:
 *
 *   1. The function has internal linkage, so no test can call it with a
 *      crafted argument; the only entry is through its one caller.
 *   2. That caller never passes NULL. The guard exists for a future caller,
 *      for a partially-constructed WOLFSSL, or for an out-of-memory path -- so
 *      on every call the API can produce, the decision is taken false and the
 *      operand never changes value. MC/DC needs the operand to flip AND the
 *      outcome to follow; reaching the line is not the same as pairing it, and
 *      running more handshakes only produces more of the same vector.
 *
 * SHORT-CIRCUIT IS THE WHOLE GAME. For `if (a == NULL || b == NULL)` a NULL in
 * slot a pairs ONLY operand a -- b is never evaluated. So each uncovered
 * operand gets its OWN call, with every other argument valid, and one
 * all-valid call serves as the shared false partner for all of them.
 *
 * THE FIXTURE. A zeroed WOLFSSL from XMALLOC, plus a zeroed WOLFSSL_CTX and a
 * zeroed WOLFSSL_CERT_MANAGER that the driver owns outright. The fake CTX is
 * the point: several of these guards test ssl->ctx->cm and ssl->ctx->cm->
 * ocsp_stapling, which on a real CTX are non-NULL and cannot be made NULL
 * without corrupting a live object. Owning the CTX means the guard's operands
 * are ordinary driver variables. Nothing here is constructed with wolfSSL_new
 * -- it returns NULL for a server CTX with no certificate, which is what
 * silently turned an earlier white-box in this campaign into a no-op that
 * still exited 0.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 *   - Each target is wrapped in the SAME preprocessor guard that encloses it
 *     in internal.c, so this TU tracks the file across configurations instead
 *     of failing to link under a narrower one.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_port.h>

#if defined(WOLFSSL_DTLS_CH_FRAG) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(SINGLE_THREADED) && !defined(wc_InitMutex) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && !defined(NO_TLS)
static int wb_fail_pool_mutex;
#define WB_POOL_MUTEX
#define wc_InitMutex(m) (wb_fail_pool_mutex && \
    XSTRCMP(__func__, "wolfssl_local_DtlsChPoolInit") == 0 ? \
    BAD_MUTEX_E : wc_InitMutex(m))
#endif
#include <src/internal.c>
#ifdef WB_POOL_MUTEX
    #undef wc_InitMutex
#endif
#include "mcdc_fault_alloc.h"

#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(WOLFSSL_NO_TLS12)

static int g_calls;

/* The driver-owned object graph. Everything is zeroed and none of it is
 * constructed, so any field a guard reads is a plain driver variable. */
typedef struct WbFix {
    WOLFSSL*              ssl;
    WOLFSSL_CTX*          ctx;
    WOLFSSL_CERT_MANAGER* cm;
    WOLFSSL_SESSION*      session;
    Arrays*               arrays;
    Suites*               suites;
} WbFix;

/* Put the WOLFSSL back to "zeroed, attached to the fake CTX". Called before
 * every target so one target's leftovers cannot mask another's operand. */
static void wb_reset(WbFix* f)
{
    XMEMSET(f->ssl, 0, sizeof(*f->ssl));
    XMEMSET(f->ctx, 0, sizeof(*f->ctx));
    XMEMSET(f->cm, 0, sizeof(*f->cm));
    f->ssl->ctx = f->ctx;
    f->ssl->ctx->cm = f->cm;
    f->ssl->heap = NULL;
    f->ssl->devId = INVALID_DEVID;
    f->ssl->version.major = SSLv3_MAJOR;
    f->ssl->version.minor = TLSv1_2_MINOR;
}

#ifndef NO_WOLFSSL_CLIENT
/* Check negotiated version and downgrade floor separately from the mask
 * that disables individual stream versions. A hole in the mask is a valid
 * stopping point even when older versions are disabled too. */
static int wb_client_versions(WbFix* f)
{
    static const byte versions[] = { SSLv3_MINOR, TLSv1_MINOR, TLSv1_1_MINOR,
                                     TLSv1_2_MINOR };
    static const unsigned long disabled[] = { WOLFSSL_OP_NO_SSLv3,
        WOLFSSL_OP_NO_TLSv1, WOLFSSL_OP_NO_TLSv1_1, WOLFSSL_OP_NO_TLSv1_2 };
    int start, mask, floor, i, selected, ret;
    ProtocolVersion peer;
    wb_reset(f);
    peer.major = SSLv3_MAJOR;
    for (start = 0; start < 4; start++) {
        for (mask = 0; mask < 16; mask++) {
            for (floor = 0; floor <= start; floor++) {
                f->ssl->options.mask = 0;
                for (i = 0; i < 4; i++) {
                    if (mask & (1 << i))
                        f->ssl->options.mask |= disabled[i];
                }
                f->ssl->options.downgrade = 1;
                f->ssl->options.minDowngrade = versions[floor];
                f->ssl->version.minor = versions[start];
                peer.minor = versions[start];
                selected = start;
                while (selected >= floor && (mask & (1 << selected)))
                    selected--;
                ret = CheckVersion(f->ssl, peer);
                if (selected < floor ? ret != WC_NO_ERR_TRACE(VERSION_ERROR) :
                        ret != 0 || f->ssl->version.minor != versions[selected]) {
                    printf("version check failed: start %d, mask %d, floor %d\n",
                           start, mask, floor);
                    return 1;
                }
            }
        }
    }
    /* A downgrade has opposite version ordering in DTLS. */
    wb_reset(f);
    f->ssl->options.downgrade = 1;
    f->ssl->options.minDowngrade = TLSv1_MINOR;
    peer.minor = TLSv1_1_MINOR;
    if (CheckVersion(f->ssl, peer) != 0)
        return 1;
#ifdef WOLFSSL_DTLS
    f->ssl->options.dtls = 1;
    f->ssl->version.major = peer.major = DTLS_MAJOR;
    f->ssl->version.minor = DTLSv1_2_MINOR;
    f->ssl->options.minDowngrade = DTLSv1_2_MINOR;
    peer.minor = DTLS_MINOR;
    if (CheckVersion(f->ssl, peer) != WC_NO_ERR_TRACE(VERSION_ERROR))
        return 1;
#endif
    return 0;
}

static int wb_session_id_match(WbFix* f)
{
    unsigned int mask;
    wb_reset(f);
    f->ssl->session = f->session;
    f->ssl->arrays = f->arrays;
    XMEMSET(f->arrays, 0, sizeof(*f->arrays));
    XMEMSET(f->session, 0, sizeof(*f->session));
    for (mask = 0; mask < 16; mask++) {
        f->ssl->options.haveSessionId = (mask & 1) != 0;
        f->arrays->sessionIDSz = (mask & 2) ? ID_LEN : ID_LEN - 1;
        f->session->sessionIDSz = (mask & 4) ? ID_LEN : ID_LEN - 1;
        f->session->sessionID[ID_LEN - 1] = (byte)((mask & 8) == 0);
        if (DSH_CheckSessionId(f->ssl) != (mask == 15))
            return 1;
    }
    return 0;
}
#endif

#if defined(WOLFSSL_CHAIN_VERIFY_CB) && defined(HAVE_CERTIFICATE_STATUS_REQUEST)
static int wb_chain_stapling_policy(WbFix* f)
{
    WOLFSSL_METHOD method;
    TLSX extension;
    unsigned int mask;
    wb_reset(f);
    XMEMSET(&method, 0, sizeof(method));
    XMEMSET(&extension, 0, sizeof(extension));
    method.version = f->ssl->version;
    f->ctx->method = &method;
    extension.type = TLSX_STATUS_REQUEST;

    for (mask = 0; mask < 32; mask++) {
        int client = (mask & 1) != 0;
        int manager = (mask & 2) != 0;
        int mustStaple = (mask & 4) != 0;
        int onContext = (mask & 8) != 0;
        int onConnection = (mask & 16) != 0;
        int contextReject = client && ((manager && mustStaple) || onContext);
        int connectionReject = contextReject || (client && onConnection);
        method.side = client ? WOLFSSL_CLIENT_END : WOLFSSL_SERVER_END;
        f->ssl->options.side = method.side;
        f->ctx->cm = manager ? f->cm : NULL;
        f->cm->ocspMustStaple = mustStaple;
        f->ctx->extensions = onContext ? &extension : NULL;
        f->ssl->extensions = onConnection ? &extension : NULL;
        if (ChainVerifyCbCheckCtx(f->ctx) != (contextReject ?
                    WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E) : 0) ||
            ChainVerifyCbCheckSsl(f->ssl) != (connectionReject ?
                    WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E) : 0)) {
            wb_reset(f);
            return 1;
        }
    }
    wb_reset(f);
    return 0;
}
#endif

#if defined(WOLFSSL_CHAIN_VERIFY_CB) && defined(HAVE_RPK)
static int wb_chain_cert_types(WbFix* f)
{
    static const byte sides[] = {
        WOLFSSL_CLIENT_END, WOLFSSL_SERVER_END, WOLFSSL_NEITHER_END
    };
    unsigned int side, types, counts;
    wb_reset(f);
    for (side = 0; side < XELEM_CNT(sides); side++) {
        f->ssl->options.side = sides[side];
        for (types = 0; types < 4; types++) {
            f->ssl->options.rpkState.received_ServerCertTypes[0] = (types & 1) ?
                    WOLFSSL_CERT_TYPE_RPK : WOLFSSL_CERT_TYPE_X509;
            f->ssl->options.rpkState.sending_ClientCertTypes[0] = (types & 2) ?
                    WOLFSSL_CERT_TYPE_RPK : WOLFSSL_CERT_TYPE_X509;
            for (counts = 0; counts < 4; counts++) {
                int negotiated = ((types & counts) & (1U << side)) != 0;
                f->ssl->options.rpkState.received_ServerCertTypeCnt =
                        (counts & 1) != 0;
                f->ssl->options.rpkState.sending_ClientCertTypeCnt =
                        (counts & 2) != 0;
                if (ChainVerifyCbCheckSsl(f->ssl) != (negotiated ?
                          WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E) : 0))
                    return 1;
            }
        }
    }
    return 0;
}
#endif

#if defined(HAVE_ECC) && defined(WOLFSSL_TLS13) && !defined(NO_CERTS)
static int wb_cert_signature_schemes(WbFix* f)
{
    static const struct {
        word32 oid;
        byte signature;
        byte tls12, tls13;
    } curves[] = {
        { ECC_SECP256R1_OID, ecc_dsa_sa_algo, 1, 1 },
        { ECC_SECP384R1_OID, ecc_dsa_sa_algo, 1, 1 },
        { ECC_SECP521R1_OID, ecc_dsa_sa_algo, 1, 1 },
        { ECC_SECP224R1_OID, ecc_dsa_sa_algo, 1, 0 },
#ifdef HAVE_ED25519
        { ECC_ED25519_OID, ed25519_sa_algo, 1, 1 },
#endif
#ifdef HAVE_ED448
        { ECC_ED448_OID, ed448_sa_algo, 1, 1 },
#endif
#ifdef WOLFSSL_HAVE_MLDSA
        { CTC_ML_DSA_44, mldsa_44_sa_algo, 0, 1 },
        { CTC_ML_DSA_65, mldsa_65_sa_algo, 0, 1 },
        { CTC_ML_DSA_87, mldsa_87_sa_algo, 0, 1 },
#endif
#ifdef HAVE_FALCON
        { CTC_FALCON_LEVEL1, falcon_level1_sa_algo, 0, 1 },
        { CTC_FALCON_LEVEL5, falcon_level5_sa_algo, 0, 1 },
#endif
    };
    size_t i;
    int tls13;
    wb_reset(f);
    for (i = 0; i < XELEM_CNT(curves); i++) {
        f->ssl->pkCurveOID = curves[i].oid;
        f->ssl->options.sigAlgo = curves[i].signature;
        for (tls13 = 0; tls13 <= 1; tls13++) {
            f->ssl->version.minor = tls13 ? TLSv1_3_MINOR : TLSv1_2_MINOR;
            if (MatchSigAlgo(f->ssl, sha256_mac, curves[i].signature) !=
                        (tls13 ? curves[i].tls13 : curves[i].tls12) ||
                    MatchSigAlgo(f->ssl, sha256_mac, anonymous_sa_algo))
                return 1;
        }
    }
    return 0;
}
#endif

#if !defined(NO_PSK) && !defined(NO_WOLFSSL_SERVER)
static unsigned int wb_psk_length;

static unsigned int wb_server_psk(WOLFSSL* ssl, const char* identity,
                                  unsigned char* key, unsigned int capacity)
{
    (void)ssl;
    (void)identity;
    if (wb_psk_length <= capacity)
        XMEMSET(key, 0x5a, wb_psk_length);
    return wb_psk_length;
}

static int wb_alert_write(WOLFSSL* ssl, char* buf, int len, void* ctx)
{
    (void)ssl;
    (void)buf;
    (void)ctx;
    return len;
}

static int wb_psk_key_lengths(void)
{
    static const struct {
        unsigned int length;
        int valid;
    } rows[] = {
        { 0, 0 }, { 1, 1 }, { MAX_PSK_KEY_LEN, 1 },
        { MAX_PSK_KEY_LEN + 1, 0 }, { (unsigned)WC_NO_ERR_TRACE(USE_HW_PSK), 1 }
    };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_server_method());
    size_t i;
    int failed = 0;

    if (ctx == NULL)
        return 1;
    wolfSSL_CTX_set_psk_server_callback(ctx, wb_server_psk);
    wolfSSL_CTX_SetIOSend(ctx, wb_alert_write);
    for (i = 0; i < XELEM_CNT(rows); i++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        if (ssl == NULL) {
            failed = 1;
            break;
        }
        wb_psk_length = rows[i].length;
        if (AddPSKtoPreMasterSecret(ssl) != !rows[i].valid ||
                ssl->arrays->psk_keySz != rows[i].length ||
                ssl->options.peerAuthGood != rows[i].valid)
            failed = 1;
        wolfSSL_free(ssl);
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#ifndef NO_WOLFSSL_SERVER
/* Choose two suite IDs sharing the first byte and two sharing the second.
 * Their intersection must preserve the order of the preferred endpoint. */
static int wb_suite_intersection(WbFix* f)
{
    static const byte ids[][2] = {
        { 0x13, 1 }, { 0x13, 2 }, { 0xc0, 1 }, { 0xc0, 2 }
    };
    Suites* peer = (Suites*)XMALLOC(sizeof(Suites), NULL, DYNAMIC_TYPE_SUITES);
    unsigned int localMask, peerMask, i, j;
    int order, ret = 0;
    byte expected[sizeof(ids)];
    if (peer == NULL)
        return 1;
    XMEMSET(peer, 0, sizeof(*peer));
    for (localMask = 0; localMask < 16; localMask++) {
        for (peerMask = 0; peerMask < 16; peerMask++) {
            peer->suiteSz = 0;
            for (i = 4; i > 0; i--) {
                if (peerMask & (1U << (i - 1))) {
                    XMEMCPY(peer->suites + peer->suiteSz, ids[i - 1], 2);
                    peer->suiteSz += 2;
                }
            }
            for (order = 0; order <= 1; order++) {
                word16 size = 0;
                f->suites->suiteSz = 0;
                for (i = 0; i < 4; i++) {
                    if (localMask & (1U << i)) {
                        XMEMCPY(f->suites->suites + f->suites->suiteSz, ids[i], 2);
                        f->suites->suiteSz += 2;
                    }
                    j = order ? 3 - i : i;
                    if ((localMask & peerMask) & (1U << j)) {
                        XMEMCPY(expected + size, ids[j], 2);
                        size += 2;
                    }
                }
                refineSuites(f->suites, peer, f->suites, (byte)order);
                if (f->suites->suiteSz != size ||
                        XMEMCMP(expected, f->suites->suites, size) != 0) {
                    ret = 1;
                    goto done;
                }
            }
        }
    }
    refineSuites(f->suites, NULL, f->suites, 0);
    if (f->suites->suiteSz != 0)
        ret = 1;
    f->suites->suiteSz = 2;
    refineSuites(NULL, peer, f->suites, 0);
    if (f->suites->suiteSz != 0)
        ret = 1;
done:
    XFREE(peer, NULL, DYNAMIC_TYPE_SUITES);
    return ret;
}
#endif

/* Protocol classifiers also see legacy version numbers supplied by callers. */
static int wb_protocol_classifiers(WbFix* f)
{
    int failed = 0;

    wb_reset(f);
    if (!IsTLS(f->ssl) || !IsTLS_ex(f->ssl->version) ||
            !IsAtLeastTLSv1_2(f->ssl))
        failed = 1;
    f->ssl->version.minor = SSLv3_MINOR;
    if (IsTLS(f->ssl) || IsTLS_ex(f->ssl->version) ||
            IsAtLeastTLSv1_2(f->ssl))
        failed = 1;
#ifdef WOLFSSL_DTLS
    f->ssl->version.major = DTLS_MAJOR;
    f->ssl->version.minor = DTLS_MINOR;
    if (!IsTLS(f->ssl) || !IsTLS_ex(f->ssl->version) ||
            IsAtLeastTLSv1_2(f->ssl))
        failed = 1;
    f->ssl->version.minor = DTLSv1_2_MINOR;
    if (!IsAtLeastTLSv1_2(f->ssl))
        failed = 1;
#endif
    wb_reset(f);
    return failed;
}

/* A finished fatal-alert path must never report a retriable error. */
static int wb_fatal_alert_errors(WbFix* f)
{
    static const int retryErrors[] = {
        0, WC_NO_ERR_TRACE(WANT_READ), WC_NO_ERR_TRACE(WANT_WRITE),
            WOLFSSL_ERROR_WANT_READ,
        WOLFSSL_ERROR_WANT_WRITE, WC_NO_ERR_TRACE(ZERO_RETURN)
    };
    size_t i;
    int failed = 0;

    wb_reset(f);
    f->ssl->error = WC_NO_ERR_TRACE(WANT_READ);
    if (HandshakeEndedByFatalAlert(f->ssl) != 0 ||
        f->ssl->error != WC_NO_ERR_TRACE(WANT_READ))
        failed = 1;

    f->ssl->options.fatalAlert = 1;
    for (i = 0; i < XELEM_CNT(retryErrors); i++) {
        f->ssl->error = retryErrors[i];
        if (HandshakeEndedByFatalAlert(f->ssl) != 1 ||
                f->ssl->error != WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E))
            failed = 1;
    }
    f->ssl->error = WC_NO_ERR_TRACE(SOCKET_ERROR_E);
    if (HandshakeEndedByFatalAlert(f->ssl) != 1 ||
            f->ssl->error != WC_NO_ERR_TRACE(SOCKET_ERROR_E))
        failed = 1;
    wb_reset(f);
    return failed;
}

#if !defined(NO_RSA) && defined(WC_RSA_PSS) && !defined(NO_SHA256) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_rsa_pss_scheme_encoding(void)
{
    byte encoded[4] = {0};
    byte hash = 0;
    byte sig = 0;
    word16 len = 0;

    AddSuiteHashSigAlgo(encoded, sha_mac, rsa_pss_pss_algo, 0, &len);
    AddSuiteHashSigAlgo(encoded, sha512_mac + 1, rsa_pss_pss_algo, 0, &len);
    if (len != 0)
        return 1;
    AddSuiteHashSigAlgo(encoded, sha256_mac, rsa_pss_pss_algo, 0, &len);
    if (len != 2 || encoded[0] != rsa_pss_sa_algo ||
            encoded[1] != pss_sha256)
        return 1;
    DecodeSigAlg(encoded, &hash, &sig);
    if (hash != sha256_mac || sig != rsa_pss_pss_algo)
        return 1;

    /* Decode an assigned later scheme when its optional support is absent. */
#ifndef HAVE_ECC_BRAINPOOL
    encoded[1] = ECDSA_BRAINPOOLP256R1TLS13_SHA256_MINOR;
    DecodeSigAlg(encoded, &hash, &sig);
    if (sig == rsa_pss_pss_algo)
        return 1;
#endif
    return 0;
}

#if !defined(NO_CERTS)
static int wb_rsa_pss_selection(WbFix* f)
{
    static const struct {
        byte hash;
        word16 minimum;
    } hashes[] = {
        {sha256_mac, 66},
#ifdef WOLFSSL_SHA384
        {sha384_mac, 98},
#endif
#ifdef WOLFSSL_SHA512
        {sha512_mac, 130},
#endif
    };
    static const byte schemes[] = {
        rsa_sa_algo, rsa_pss_sa_algo, rsa_pss_pss_algo
    };
    static const byte peer[] = {rsa_pss_sa_algo, pss_sha256};
    size_t i, j;
    int restricted, side, tls13, list, expected;

    wb_reset(f);
    /* A hash without a PSS minimum does not impose a key size here. */
    f->ssl->options.sigAlgo = rsa_sa_algo;
    f->ssl->buffers.keySz = 1;
    if (!MatchSigAlgo(f->ssl, no_mac, rsa_pss_sa_algo))
        return 1;
    for (i = 0; i < XELEM_CNT(hashes); i++) {
        for (j = 0; j < XELEM_CNT(schemes); j++) {
            f->ssl->options.sigAlgo = schemes[j];
            for (restricted = 0; restricted <= 1; restricted++) {
                byte sig = restricted ? rsa_pss_pss_algo : rsa_pss_sa_algo;
                f->ssl->useRsaPss = (byte)restricted;
                f->ssl->buffers.keySz = hashes[i].minimum - 1;
                if (MatchSigAlgo(f->ssl, hashes[i].hash, sig))
                    return 1;
                f->ssl->buffers.keySz++;
                if (!MatchSigAlgo(f->ssl, hashes[i].hash, sig))
                    return 1;
                f->ssl->buffers.keySz = 0;
                if (!MatchSigAlgo(f->ssl, hashes[i].hash, sig))
                    return 1;
            }
        }
    }

    /* A TLS 1.2 server without a peer list defaults to PKCS#1 v1.5,
     * which a restricted key cannot sign. */
    f->ssl->specs.sig_algo = rsa_sa_algo;
    f->ssl->buffers.keyType = rsa_sa_algo;
    for (tls13 = 0; tls13 <= 1; tls13++) {
#ifndef WOLFSSL_TLS13
        if (tls13)
            break;
#endif
        f->ssl->version.minor = tls13 ? TLSv1_3_MINOR : TLSv1_2_MINOR;
        for (side = 0; side <= 1; side++) {
            f->ssl->options.side = side ? WOLFSSL_SERVER_END :
                                          WOLFSSL_CLIENT_END;
            for (restricted = 0; restricted <= 1; restricted++) {
                f->ssl->useRsaPss = (byte)restricted;
                for (list = 0; list <= 1; list++) {
                    if (list)
                        expected = restricted ? 0 :
                            WC_NO_ERR_TRACE(MATCH_SUITE_ERROR);
                    else
                        expected = restricted && side && !tls13 ?
                            WC_NO_ERR_TRACE(MATCH_SUITE_ERROR) : 0;
                    if (PickHashSigAlgo(f->ssl, peer, list ? sizeof(peer) : 0,
                            0) != expected)
                        return 1;
                }
            }
        }
    }
    return 0;
}

static int wb_client_hash_selection(WbFix* f)
{
    static const byte hashes[] = {
#ifndef NO_SHA
        sha_mac,
#endif
#ifdef WOLFSSL_SHA224
        sha224_mac,
#endif
        sha256_mac,
#ifdef WOLFSSL_SHA384
        sha384_mac,
#endif
#ifdef WOLFSSL_SHA512
        sha512_mac,
#endif
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(hashes); i++) {
        byte peer[2];
        int expected = 0;

        wb_reset(f);
        f->ssl->options.side = WOLFSSL_CLIENT_END;
        f->ssl->specs.sig_algo = rsa_sa_algo;
        peer[0] = hashes[i];
        peer[1] = rsa_sa_algo;
        /* TLS 1.2 has no client transcript for SHA-224. */
        if (hashes[i] == sha224_mac)
            expected = WC_NO_ERR_TRACE(MATCH_SUITE_ERROR);
#ifndef WOLFSSL_ALLOW_TLS_SHA1
        if (hashes[i] == sha_mac)
            expected = WC_NO_ERR_TRACE(MATCH_SUITE_ERROR);
#endif
        if (PickHashSigAlgo(f->ssl, peer, sizeof(peer), 0) != expected ||
                (expected == 0 && f->ssl->options.hashAlgo != hashes[i]))
            return 1;
#ifndef NO_OLD_TLS
        f->ssl->version.minor = TLSv1_1_MINOR;
        if (PickHashSigAlgo(f->ssl, peer, sizeof(peer), 0) != 0)
            return 1;
#endif
    }
    return 0;
}
#endif

static int wb_rsa_pss_constraints(WbFix* f)
{
    static const struct {
        byte hash;
        byte mgf;
        word16 saltLen;
        int result;
    } cases[] = {
        {0, 0, 0, 0},
        {WC_HASH_TYPE_SHA256, WC_MGF1SHA256, WC_SHA256_DIGEST_SIZE, 0},
        {WC_HASH_TYPE_SHA384, WC_MGF1SHA256, 0,
            WC_NO_ERR_TRACE(INVALID_PARAMETER)},
        {WC_HASH_TYPE_SHA256, WC_MGF1SHA384, 0,
            WC_NO_ERR_TRACE(INVALID_PARAMETER)},
        {WC_HASH_TYPE_SHA256, WC_MGF1SHA256, WC_SHA256_DIGEST_SIZE + 1,
            WC_NO_ERR_TRACE(INVALID_PARAMETER)},
    };
    size_t i;
    int failed = 0;

    wb_reset(f);
    f->ssl->peerRsaPss = 1;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        f->ssl->peerRsaPssHash = cases[i].hash;
        f->ssl->peerRsaPssMgf = cases[i].mgf;
        f->ssl->peerRsaPssSaltLen = cases[i].saltLen;
        if (CheckPeerRsaSigAlgo(f->ssl, rsa_pss_pss_algo, sha256_mac) !=
                cases[i].result)
            failed = 1;
    }
    wb_reset(f);
    return failed;
}
#endif

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_handshake_hash_copy(WbFix* f)
{
    static const byte record[RECORD_HEADER_SZ + 1] = {0};
    HS_Hashes* copy = NULL;
    int failed = 0;

    wb_reset(f);
    if (HashOutput(f->ssl, record, sizeof(record), 0) !=
        WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (InitHandshakeHashes(f->ssl) != 0)
        return 1;
    if (HashOutput(f->ssl, NULL, sizeof(record), 0) !=
        WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (HashOutput(f->ssl, record, sizeof(record), 0) != 0)
        failed = 1;

    if (InitHandshakeHashesAndCopy(NULL, f->ssl->hsHashes, &copy) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (InitHandshakeHashesAndCopy(f->ssl, NULL, &copy) !=
        WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (InitHandshakeHashesAndCopy(f->ssl, f->ssl->hsHashes, NULL) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (InitHandshakeHashesAndCopy(f->ssl, f->ssl->hsHashes, &copy) != 0 ||
            copy == NULL || copy == f->ssl->hsHashes)
        failed = 1;
#if !defined(WOLFSSL_NO_CLIENT_AUTH) && \
    ((defined(WOLFSSL_SM2) && defined(WOLFSSL_SM3)) || \
     (defined(HAVE_ED25519) && !defined(NO_ED25519_CLIENT_AUTH)) || \
     (defined(HAVE_ED448) && !defined(NO_ED448_CLIENT_AUTH)))
    f->ssl->options.cacheMessages = 1;
    if (HashOutput(f->ssl, record, sizeof(record), 0) != 0 ||
            InitHandshakeHashesAndCopy(f->ssl, f->ssl->hsHashes, &copy) != 0 ||
            copy == NULL || copy->messages == NULL ||
            copy->messages == f->ssl->hsHashes->messages ||
            copy->length != 1 || copy->messages[0] != record[RECORD_HEADER_SZ])
        failed = 1;
#endif
    if (copy != f->ssl->hsHashes)
        Free_HS_Hashes(copy, f->ssl->heap);
    Free_HS_Hashes(f->ssl->hsHashes, f->ssl->heap);
    wb_reset(f);
    return failed;
}
#endif

#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CH_FRAG) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(WOLFSSL_STATIC_MEMORY)
#define WB_DTLS_POOL_FAULTS
/* The public pool size limit always reserves enough space for one
 * admissible message. Exercise eviction with no eligible victim directly. */
static int wb_pool_capacity(void)
{
    DtlsChPool pool;
    DtlsMsg* gone = NULL;
    DtlsMsg* keep;
    word32 buckets = 0;
    int failed = 0;
    XMEMSET(&pool, 0, sizeof(pool));
    pool.maxBytes = sizeof(DtlsMsg);
    if (DtlsChPoolMakeRoom(&pool, NULL, pool.maxBytes + 1, &gone) !=
            DTLS_MSG_STORE_DROPPED || gone != NULL)
        return 1;
    keep = DtlsMsgNew(0, 0, NULL);
    if (keep == NULL)
        return 1;
    if (DtlsMsgProjectedBytes(keep, 0, 0, &buckets) !=
            sizeof(DtlsMsg) + sizeof(DtlsFragBucket) || buckets != 1)
        failed = 1;
    keep->sz = 1;
    buckets = 0;
    if (DtlsMsgProjectedBytes(keep, 0, 0, &buckets) != sizeof(DtlsMsg) ||
        buckets != 0 || DtlsMsgProjectedBytes(keep, 0, 1, &buckets) !=
            sizeof(DtlsMsg) + sizeof(DtlsFragBucket) + 1 || buckets != 1)
        failed = 1;
    DtlsChPoolAppend(&pool, keep);
    if (DtlsChPoolMakeRoom(&pool, keep, 1, &gone) != DTLS_MSG_STORE_DROPPED ||
        pool.head != keep || gone != NULL)
        failed = 1;
    if (DtlsChPoolMakeRoom(&pool, NULL, 1, &gone) != 0 ||
        pool.head != NULL || gone != keep || pool.bytes != 0)
        failed = 1;
    DtlsMsgListDelete(gone, NULL);
    DtlsMsgListDelete(pool.head, NULL);
    return failed;
}

/* Shortening a peer address leaves its original allocation in the pool.
 * Set the limit to that retained size. Replaying a byte costs nothing.
 * Extending the same bucket requires one extra byte and cannot evict itself. */
static int wb_pool_growth(void)
{
    DtlsChPool pool;
    DtlsMsg* out = NULL;
    WOLFSSL_SOCKADDR peer;
    byte buf[(DTLS_FRAG_POOL_SZ - 1) * sizeof(DtlsFragBucket) + 4 + 8 - 1];
    size_t limit = sizeof(DtlsMsg) +
        DTLS_FRAG_POOL_SZ * sizeof(DtlsFragBucket) + 4 + 8;
    int failed = 0;

    XMEMSET(buf, 1, sizeof(buf));
    peer.sa = buf;
    peer.sz = peer.bufSz = sizeof(buf);
    if (wolfssl_local_DtlsChPoolInit(&pool) != 0)
        return 1;
    if (wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, buf, 8, 0, 1,
            NULL, &out, NULL, NULL) != 0 || out != NULL ||
        pool.head == NULL || pool.bytes != limit ||
        wolfssl_local_SockAddrSet(&pool.head->peer, buf, 4, NULL) !=
            WOLFSSL_SUCCESS)
        failed = 1;
    peer.sz = 4;
    if (!failed && (DtlsChPoolSetMaxBytes(&pool, NULL, limit) != 0 ||
        wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, buf, 8, 0, 1,
            NULL, &out, NULL, NULL) != 0 ||
        wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, buf, 8, 1, 1,
            NULL, &out, NULL, NULL) != DTLS_MSG_STORE_DROPPED ||
        pool.bytes != limit || out != NULL ||
        DtlsChPoolSetMaxBytes(&pool, NULL, limit + 1) != 0 ||
        wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, buf, 8, 1, 1,
            NULL, &out, NULL, NULL) != 0 ||
        pool.bytes != limit + 1 || out != NULL))
        failed = 1;
    wolfssl_local_DtlsChPoolFree(&pool, NULL);
    return failed;
}

static int wb_pool_storage(void)
{
    DtlsChPool pool;
    DtlsMsg* out = NULL;
    WOLFSSL_SOCKADDR peer;
    byte data[8] = {0};
    int id = 1;
    int nth, ret, failed = 0;

    XMEMSET(&peer, 0, sizeof(peer));
    peer.sa = &id;
    peer.sz = peer.bufSz = sizeof(id);
    if (wolfssl_local_DtlsChPoolInit(&pool) != 0)
        return 1;
    mcdc_fa_install();
    /* The message, peer copy and first fragment each allocate once.
     * Each failure must leave the pool and its accounting unchanged. */
    for (nth = 1; nth <= 4; nth++) {
        mcdc_fa_arm_only(nth);
        ret = wolfssl_local_DtlsChPoolStore(&pool, NULL, &peer, 1, data,
                sizeof(data), 0, 1, NULL, &out, NULL, NULL);
        mcdc_fa_disarm();
        if (ret != (nth < 4 ? DTLS_MSG_STORE_DROPPED : 0) || out != NULL ||
            (pool.head == NULL) != (nth < 4) ||
            (pool.bytes == 0) != (nth < 4)) {
            printf("pool allocation %d returned %d\n", nth, ret);
            failed = 1;
            break;
        }
    }
    wolfssl_local_DtlsChPoolFree(&pool, NULL);

    /* Adopting a partial message copies its buckets between heaps. A
     * failure on the first bucket must stop the copy before the second. */
    for (nth = 2; nth <= 4 && !failed; nth += 2) {
        DtlsMsg* msg = DtlsMsgNew(sizeof(data), 0, NULL);
        if (msg == NULL || DtlsChPoolMsgSet(msg, 1, data, sizeof(data),
                    0, 1, NULL) != 0 ||
            DtlsChPoolMsgSet(msg, 1, data, sizeof(data), 4, 1, NULL) != 0) {
            DtlsMsgDelete(msg, NULL);
            failed = 1;
            break;
        }
        mcdc_fa_arm_only(nth);
        ret = DtlsMsgAdopt(&msg, NULL, &id);
        mcdc_fa_disarm();
        if (nth == 2) {
            if (ret != WC_NO_ERR_TRACE(MEMORY_E) || msg != NULL)
                failed = 1;
        }
        else if (ret != 0 || msg == NULL || msg->bytesReceived != 2)
            failed = 1;
        DtlsMsgDelete(msg, &id);
    }
    mcdc_fa_restore();
    return failed;
}
#endif

#ifdef WOLFSSL_DTLS
/* A handshake message fits in any three contiguous fragments. Every
 * partition and arrival order must reconstruct the same authenticated body. */
static int wb_fragment_orders(void)
{
    static const byte body[] = { 2, 4, 6, 8, 10, 12, 14, 16 };
    static const byte order[][3] = {
        {0, 1, 2}, {0, 2, 1}, {1, 0, 2},
        {1, 2, 0}, {2, 0, 1}, {2, 1, 0}
    };
    unsigned int a, b, row, i, offsets[4];
    int ret;
    DtlsMsg* msg;

    offsets[0] = 0;
    offsets[3] = sizeof(body);
    for (a = 1; a < sizeof(body) - 1; a++) {
        offsets[1] = a;
        for (b = a + 1; b < sizeof(body); b++) {
            offsets[2] = b;
            for (row = 0; row < sizeof(order) / sizeof(order[0]); row++) {
                msg = DtlsMsgNew(sizeof(body), 0, NULL);
                if (msg == NULL)
                    return 1;
                ret = 0;
                for (i = 0; i < 3 && ret == 0; i++) {
                    unsigned int j = order[row][i];
                    ret = DtlsMsgSet(msg, 3, 1, body + offsets[j], finished,
                            offsets[j], offsets[j + 1] - offsets[j], NULL,
                            sizeof(body), 1);
                }
                if (ret != 0 || !msg->ready || !msg->encrypted ||
                        msg->bytesReceived != sizeof(body) ||
                        XMEMCMP(msg->fullMsg, body, sizeof(body)) != 0) {
                    printf("fragment assembly failed at %u,%u order %u\n",
                           a, b, row);
                    DtlsMsgDelete(msg, NULL);
                    return 1;
                }
                DtlsMsgDelete(msg, NULL);
            }
        }
    }
    return 0;
}

/* An incomplete bucket list must be discarded atomically. A retransmission
 * then rebuilds the same message, including the DTLS handshake header. */
static int wb_fragment_recovery(void)
{
    static const byte body[] = {11, 22, 33, 44};
    static const byte header[] = {
        finished, 0, 0, 4, 0x12, 0x34, 0, 0, 0, 0, 0, 4
    };
    static const struct { byte offset, size, split; } partial[] = {
        {0, 1, 0}, {1, 3, 0}, {0, 1, 1}
    };
    DtlsMsg* msg;
    size_t i;
    for (i = 0; i < XELEM_CNT(partial); i++) {
        int failed = 0;
        msg = DtlsMsgNew(sizeof(body), 0, NULL);
        if (msg == NULL)
            return 1;
        if (DtlsMsgSet(msg, 0x1234, 1, body + partial[i].offset, finished,
                partial[i].offset, partial[i].size, NULL, sizeof(body), 1) ||
            (partial[i].split && DtlsMsgSet(msg, 0x1234, 1, body + 3,
                finished, 3, 1, NULL, sizeof(body), 1)) ||
            DtlsMsgAssembleCompleteMessage(msg, NULL) !=
                WC_NO_ERR_TRACE(BAD_STATE_E) || msg->ready ||
            msg->bytesReceived != 0 || msg->fragBucketList != NULL ||
            msg->fragBucketListCount != 0)
            failed = 1;
        if (!failed && (DtlsMsgSet(msg, 0x1234, 1, body, finished, 0,
                sizeof(body), NULL, sizeof(body), 1) || !msg->ready ||
            XMEMCMP(msg->fullMsg, body, sizeof(body)) != 0 ||
            XMEMCMP(msg->raw + WC_OFFSETOF(DtlsFragBucket, buf) -
                DTLS_HANDSHAKE_HEADER_SZ, header, sizeof(header)) != 0))
            failed = 1;
        DtlsMsgDelete(msg, NULL);
        if (failed)
            return 1;
    }
    return 0;
}

#if defined(WOLFSSL_DTLS_MTU) && defined(HAVE_MAX_FRAGMENT)
static int wb_plaintext_limits(WbFix* f)
{
    static const word16 fragments[] = {
        0, 512, 1024, 2048, 4096, MAX_RECORD_SIZE, MAX_RECORD_SIZE + 1
    };
    static const word16 mtu[] = {
        DTLS_RECORD_HEADER_SZ, DTLS_RECORD_HEADER_SZ + 1,
        DTLS_RECORD_HEADER_SZ + 511, DTLS_RECORD_HEADER_SZ + 512,
        DTLS_RECORD_HEADER_SZ + 513, 1500, MAX_RECORD_SIZE + DTLS_RECORD_HEADER_SZ
    };
    size_t i, j;
    int dtls;
    wb_reset(f);
    for (i = 0; i < XELEM_CNT(fragments); i++) {
        int limit = fragments[i] == 0 || fragments[i] > MAX_RECORD_SIZE ?
            MAX_RECORD_SIZE : fragments[i];
        f->ssl->max_fragment = fragments[i];
        if (wolfSSL_GetMaxFragSize(f->ssl) != limit)
            return 1;
        for (dtls = 0; dtls < 2; dtls++) {
            f->ssl->options.dtls = (byte)dtls;
            for (j = 0; j < XELEM_CNT(mtu); j++) {
                int expected = limit;
                int available = (int)mtu[j] - DTLS_RECORD_HEADER_SZ;
                f->ssl->dtlsMtuSz = mtu[j];
                if (dtls && available < expected)
                    expected = available > 0 ? available :
                        WC_NO_ERR_TRACE(DTLS_SIZE_ERROR);
                if (wolfssl_local_GetMaxPlaintextSize(f->ssl) != expected)
                    return 1;
            }
        }
    }
    return 0;
}
#endif

static int wb_fragment_metadata(void)
{
    static const byte body[2] = { 1, 2 };
    DtlsMsg* msg = DtlsMsgNew(sizeof(body), 0, NULL);
    int ret = 1;

    if (msg == NULL)
        return 1;
    if (DtlsMsgSet(NULL, 2, 1, body, finished, 0, 1, NULL, 2, 1) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        DtlsMsgSet(msg, 2, 1, NULL, finished, 0, 1, NULL, 2, 1) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        DtlsMsgSet(msg, 2, 1, body, no_shake, 0, 1, NULL, 2, 1) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        DtlsMsgSet(msg, 2, 1, body, finished, 0, 1, NULL, 1, 1) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        DtlsMsgSet(msg, 2, 1, body, finished, 0, 3, NULL, 2, 1) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        DtlsMsgSet(msg, 2, 1, body, finished, 2, 1, NULL, 2, 1) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        goto done;
    if (DtlsMsgSet(msg, 2, 1, body, finished, 0, 0, NULL, 2, 1) != 0 ||
            msg->bytesReceived != 0 || msg->fragBucketList != NULL)
        goto done;
    if (DtlsMsgSet(msg, 2, 1, body, finished, 0, 1, NULL, 2, 1) != 0)
        goto done;
    if (DtlsMsgSet(msg, 2, 1, body, certificate, 0, 1, NULL, 2, 1) !=
            WC_NO_ERR_TRACE(SEQUENCE_ERROR) ||
        DtlsMsgSet(msg, 2, 0, body, finished, 0, 1, NULL, 2, 1) !=
            WC_NO_ERR_TRACE(SEQUENCE_ERROR) ||
        DtlsMsgSet(msg, 1, 1, body, finished, 0, 1, NULL, 2, 1) !=
            WC_NO_ERR_TRACE(SEQUENCE_ERROR))
        goto done;
    /* A duplicate contributes no bytes. The plaintext final fragment makes
     * the reassembled message ineligible to be treated as encrypted. */
    if (DtlsMsgSet(msg, 2, 1, body, finished, 0, 1, NULL, 2, 1) != 0 ||
            msg->bytesReceived != 1 ||
        DtlsMsgSet(msg, 2, 1, body + 1, finished, 1, 1, NULL, 2, 0) != 0 ||
            !msg->ready || msg->encrypted)
        goto done;
    ret = 0;
done:
    DtlsMsgDelete(msg, NULL);
    return ret;
}

static int wb_retransmit_triggers(WbFix* f)
{
    /* Bit 0 selects a client receiver, bits 1 and 2 a server without and
     * with client authentication respectively. Only the first fragment can
     * trigger a retransmission of the previous flight. */
    static const struct { byte type, receivers; } rows[] = {
        { hello_request, 1 }, { server_hello, 1 }, { client_hello, 6 },
        { certificate, 4 }, { client_key_exchange, 2 }, { finished, 0 }
    };
    size_t i;
    int receiver, fragment;
    wb_reset(f);
    for (receiver = 0; receiver < 3; receiver++) {
        f->ssl->options.side = receiver ? WOLFSSL_SERVER_END : WOLFSSL_CLIENT_END;
        f->ssl->options.verifyPeer = receiver == 2;
        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            for (fragment = 0; fragment < 2; fragment++) {
                int expected = !fragment && (rows[i].receivers & (1 << receiver));
                if (VerifyForDtlsMsgPoolSend(f->ssl, rows[i].type,
                                             (word32)fragment) != expected)
                    return 1;
            }
        }
    }
    return 0;
}

static int wb_dtls_drop_policy(WbFix* f)
{
    static const struct { int error, drop; } rows[] = {
        { 0, 0 }, { WC_NO_ERR_TRACE(MEMORY_E), 0 },
          { WC_NO_ERR_TRACE(SEQUENCE_ERROR), 1 },
        { WC_NO_ERR_TRACE(DTLS_CID_ERROR), 1 },
          { WC_NO_ERR_TRACE(DTLS_PARTIAL_RECORD_READ), 1 },
        { WC_NO_ERR_TRACE(UNKNOWN_RECORD_TYPE), 1 },
          { WC_NO_ERR_TRACE(LENGTH_ERROR), 1 }
    };
    unsigned int bits;
    size_t i;
    wb_reset(f);
    f->ssl->options.dtls = 1;
    f->ssl->version.major = DTLS_MAJOR;
    f->ssl->version.minor = DTLSv1_2_MINOR;
    f->ssl->keys.curEpoch = 1;
    f->ssl->options.side = WOLFSSL_CLIENT_END;
    f->ssl->curRL.type = handshake;
    for (bits = 0; bits < 8; bits++) {
        int established = (bits & 1) != 0;
        int encrypted = (bits & 2) != 0;
        int retained = (bits & 4) != 0;
        f->ssl->options.handShakeDone = established;
        f->ssl->options.dtlsHsRetain = retained;
        f->ssl->keys.encryptionOn = encrypted;
        f->ssl->decrypt.setup = encrypted;
        for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            int expected = rows[i].drop ||
                    (established && (rows[i].error != 0 ||
                                     (!encrypted && !retained)));
            if (DtlsShouldDrop(f->ssl, rows[i].error) != expected)
                return 1;
        }
    }
    return 0;
}

/* Track one received record at each distance from the next expected record.
 * The reference window is indexed by distance, independent of word packing. */
static int wb_replay_rollover(void)
{
    enum { width = DTLS_SEQ_BITS, wordBits = DTLS_WORD_BITS };
    static const word32 nextLow[] = {
        0, 1, width, 0xffffffffU - width,
        0xfffffffeU, 0xffffffffU
    };
    static const int offsets[] = {
        -width - 2, -width - 1, -width,
        -wordBits, -2, -1, 0, 1, wordBits - 1,
        wordBits, width - 1, width, width + 1
    };
    word32 window[WOLFSSL_DTLS_WINDOW_WORDS];
    size_t i, j;
    int bit;

    for (i = 0; i < XELEM_CNT(nextLow); i++) {
        for (j = 0; j < XELEM_CNT(offsets); j++) {
            int delta = offsets[j];
            int shift = delta < 0 ? 0 : delta + 1;
            word32 lo = nextLow[i];
            word16 hi = 7, curHi = hi;
            word32 curLo = lo + (word32)delta;
            if (delta < 0 && curLo > lo)
                curHi--;
            if (delta > 0 && curLo < lo)
                curHi++;
            XMEMSET(window, 0, sizeof(window));
            for (bit = 0; bit < (int)DTLS_SEQ_BITS; bit += 3)
                window[bit / DTLS_WORD_BITS] |= 1U << (bit % DTLS_WORD_BITS);
            if (wolfSSL_DtlsUpdateWindow(curHi, curLo, &hi, &lo, window) != 1)
                return 1;
            if (lo != (delta < 0 ? nextLow[i] : curLo + 1) ||
                    hi != (delta < 0 ? 7 : curHi + (curLo == 0xffffffffU)))
                return 1;
            for (bit = 0; bit < (int)DTLS_SEQ_BITS; bit++) {
                int expected = (bit >= shift && (bit - shift) % 3 == 0) ||
                               bit == shift - delta - 1;
                word32 mask = 1U << (bit % DTLS_WORD_BITS);
                if (!!(window[bit / DTLS_WORD_BITS] & mask) != expected)
                    return 1;
            }
        }
    }
    return 0;
}

static int wb_replay_windows(WbFix* f)
{
    WOLFSSL_DTLS_PEERSEQ* peer;
    unsigned int epoch, age;
    word32* window;
    wb_reset(f);
    peer = &f->ssl->keys.peerSeq[0];
    peer->nextEpoch = 2;
    peer->nextSeq_lo = 2 * DTLS_SEQ_BITS;
    peer->prevSeq_lo = 3 * DTLS_SEQ_BITS;
    for (epoch = 1; epoch <= 2; epoch++) {
        word32 next = epoch == 2 ? peer->nextSeq_lo : peer->prevSeq_lo;
        window = epoch == 2 ? peer->window : peer->prevWindow;
        f->ssl->keys.curEpoch = (word16)epoch;
        for (age = 1; age <= DTLS_SEQ_BITS; age++) {
            word32 index = (age - 1) / DTLS_WORD_BITS;
            word32 bit = (word32)1 << ((age - 1) % DTLS_WORD_BITS);
            f->ssl->keys.curSeq_lo = next - age;
            if (!_DtlsCheckWindow(f->ssl))
                return 1;
            window[index] = bit;
            if (_DtlsCheckWindow(f->ssl))
                return 1;
            window[index] = 0;
        }
        f->ssl->keys.curSeq_lo = next - DTLS_SEQ_BITS - 1;
        if (_DtlsCheckWindow(f->ssl))
            return 1;
        f->ssl->keys.curSeq_lo = next;
        if (!_DtlsCheckWindow(f->ssl))
            return 1;
    }
    f->ssl->keys.curSeq_hi = 3;
    if (_DtlsCheckWindow(f->ssl))
        return 1;
    f->ssl->keys.curSeq_hi = 0;
    peer->nextSeq_hi = 3;
    return _DtlsCheckWindow(f->ssl) != 0;
}

static int wb_dtls_retire_flight(WbFix* f)
{
    /* Earliest peer handshake milestone at which this flight can be retired. */
    static const struct { int side, type, milestone; } rows[] = {
        { WOLFSSL_CLIENT_END, client_hello, SERVER_HELLODONE_COMPLETE },
        { WOLFSSL_SERVER_END, hello_request, CLIENT_HELLO_COMPLETE },
        { WOLFSSL_SERVER_END, server_hello, CLIENT_FINISHED_COMPLETE },
        { WOLFSSL_SERVER_END, server_hello_done, CLIENT_FINISHED_COMPLETE }
    };
    DtlsMsg msg;
    size_t i;
    int delta;
    wb_reset(f);
    XMEMSET(&msg, 0, sizeof(msg));
    f->ssl->keys.dtls_epoch = 2;
    msg.epoch = 1;
    for (i = 0; i < XELEM_CNT(rows); i++) {
        f->ssl->options.side = rows[i].side;
        msg.type = (byte)rows[i].type;
        for (delta = -1; delta <= 0; delta++) {
            if (rows[i].side == WOLFSSL_CLIENT_END)
                f->ssl->options.serverState = rows[i].milestone + delta;
            else
                f->ssl->options.clientState = rows[i].milestone + delta;
            if (VerifyForTxDtlsMsgDelete(f->ssl, &msg) != (delta == 0))
                return 1;
        }
        msg.type = finished;
        if (VerifyForTxDtlsMsgDelete(f->ssl, &msg))
            return 1;
    }
    msg.epoch = 0;
    return VerifyForTxDtlsMsgDelete(f->ssl, &msg) != 1;
}

#ifdef HAVE_SECURE_RENEGOTIATION
static int wb_renegotiation_epochs(WbFix* f)
{
    SecureRenegotiation scr;
    unsigned int present, pending, send, recv;
    wb_reset(f);
    XMEMSET(&scr, 0, sizeof(scr));
    for (present = 0; present < 2; present++) {
        f->ssl->secure_renegotiation = present ? &scr : NULL;
        for (pending = 0; pending < 3; pending++) {
            scr.tmp_keys.dtls_epoch = (word16)pending;
            for (send = 0; send < 3; send++) {
                f->ssl->keys.dtls_epoch = (word16)send;
                for (recv = 0; recv < 3; recv++) {
                    int active = present && pending != 0;
                    f->ssl->keys.curEpoch = (word16)recv;
                    if (IsDtlsMsgSCRKeys(f->ssl) != (active && recv == pending) ||
                        DtlsUseSCRKeys(f->ssl) != (active && send == pending) ||
                        DtlsCheckOrder(f->ssl, CUR_ORDER) != CUR_ORDER ||
                        DtlsCheckOrder(f->ssl, PREV_ORDER) !=
                            (present && pending > send ? CUR_ORDER : PREV_ORDER)) {
                        f->ssl->secure_renegotiation = NULL;
                        return 1;
                    }
                }
            }
        }
    }
    f->ssl->secure_renegotiation = NULL;
    return 0;
}
#endif

static int wb_dtls_message_list(void)
{
    DtlsMsg first, middle, last, absent;
    DtlsMsg* head;
    int failed = 0;

    XMEMSET(&first, 0, sizeof(first));
    XMEMSET(&middle, 0, sizeof(middle));
    XMEMSET(&last, 0, sizeof(last));
    XMEMSET(&absent, 0, sizeof(absent));
    first.seq = 2;
    middle.seq = 4;
    last.seq = 6;
    absent.seq = 8;

    head = DtlsMsgInsert(NULL, &last);
    head = DtlsMsgInsert(head, &first);
    head = DtlsMsgInsert(head, &middle);
    if (head != &first || first.next != &middle || middle.next != &last)
        failed = 1;

    head = DtlsMsgListUnlink(head, &absent);
    if (head != &first || first.next != &middle || middle.next != &last)
        failed = 1;
    head = DtlsMsgListUnlink(head, &middle);
    if (head != &first || first.next != &last || middle.next != NULL)
        failed = 1;
    head = DtlsMsgListUnlink(head, &first);
    if (head != &last || first.next != NULL)
        failed = 1;
    if (DtlsMsgListUnlink(head, &last) != NULL)
        failed = 1;
    return failed;
}

static int wb_dtls_prev_sequence_limit(WbFix* f)
{
    int failed = 0;

    wb_reset(f);
    f->ssl->keys.dtls_prev_sequence_number_hi = 0xfffe;
    f->ssl->keys.dtls_prev_sequence_number_lo = 0xffffffffU;
    if (DtlsSEQAtMax(f->ssl, PREV_ORDER))
        failed = 1;
    f->ssl->keys.dtls_prev_sequence_number_hi = 0xffff;
    if (!DtlsSEQAtMax(f->ssl, PREV_ORDER))
        failed = 1;
    f->ssl->keys.dtls_prev_sequence_number_lo = 0xfffffffeU;
    if (DtlsSEQAtMax(f->ssl, PREV_ORDER))
        failed = 1;
    wb_reset(f);
    return failed;
}
#endif

#if !defined(NO_DH) && defined(HAVE_FFDHE_2048) && \
    (!defined(NO_CERTS) || !defined(NO_PSK)) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#ifdef HAVE_PK_CALLBACKS
static int wb_dh_device_error(DhKey* key, WC_RNG* rng, byte* priv,
    word32* privSz, byte* pub, word32* pubSz)
{
    if (key == NULL || rng == NULL || priv == NULL || privSz == NULL ||
            pub == NULL || pubSz == NULL)
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    return WC_NO_ERR_TRACE(WC_HW_E);
}
#endif

static int wb_dh_key_exchange(WbFix* f)
{
    DhKey key;
    WC_RNG rng;
    byte prime[256], priv[256], pub[256], secret[256];
    word32 privSz = sizeof(priv), pubSz = sizeof(pub);
    word32 secretSz = sizeof(secret);
    int failed = 0;

    wb_reset(f);
    if (wc_InitDhKey(&key) != 0)
        return 1;
    if (wc_InitRng(&rng) != 0) {
        wc_FreeDhKey(&key);
        return 1;
    }
    f->ssl->rng = &rng;
    if (wc_DhSetNamedKey(&key, WC_FFDHE_2048) != 0 ||
            mp_unsigned_bin_size(&key.p) != sizeof(prime) ||
            mp_to_unsigned_bin(&key.p, prime) != MP_OKAY) {
        failed = 1;
        goto done;
    }

    if (DhGenKeyPair(NULL, &key, priv, &privSz, pub, &pubSz) !=
        WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (DhGenKeyPair(f->ssl, NULL, priv, &privSz, pub,
        &pubSz) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
#ifdef HAVE_PK_CALLBACKS
    /* A missing context falls through to the software argument checks.
     * An explicit device failure must propagate without a retry. */
    f->ssl->ctx = NULL;
    if (DhGenKeyPair(f->ssl, &key, NULL, &privSz, pub, &pubSz) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    f->ssl->ctx = f->ctx;
    wolfSSL_CTX_SetDhGenerateKeyPair(f->ctx, wb_dh_device_error);
    if (DhGenKeyPair(f->ssl, &key, priv, &privSz, pub, &pubSz) !=
            WC_NO_ERR_TRACE(WC_HW_E))
        failed = 1;
    wolfSSL_CTX_SetDhGenerateKeyPair(f->ctx, NULL);
#endif
    if (DhGenKeyPair(f->ssl, &key, priv, &privSz, pub, &pubSz) != 0) {
        failed = 1;
        goto done;
    }

    if (DhAgree(f->ssl, &key, priv, privSz, pub, pubSz, secret, &secretSz,
            prime, sizeof(prime)) != 0 || secretSz == 0)
        failed = 1;
    secretSz = sizeof(secret);
    if (DhAgree(f->ssl, &key, priv, privSz, pub, pubSz, secret, &secretSz,
            prime, 0) != 0 || secretSz == 0)
        failed = 1;
    if (DhAgree(f->ssl, NULL, priv, privSz, pub, pubSz, secret, &secretSz,
            prime, sizeof(prime)) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (DhAgree(f->ssl, &key, priv, privSz, pub, pubSz, secret, NULL,
            prime, sizeof(prime)) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    secretSz = 1;
    if (DhAgree(f->ssl, &key, priv, privSz, pub, pubSz, secret, &secretSz,
            prime, sizeof(prime)) != WC_NO_ERR_TRACE(BUFFER_E))
        failed = 1;

done:
    ForceZero(priv, sizeof(priv));
    ForceZero(secret, sizeof(secret));
    wc_FreeRng(&rng);
    wc_FreeDhKey(&key);
    wb_reset(f);
    return failed;
}
#endif

#if defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_ecc_verify_digest_limits(WbFix* f)
{
    ecc_key key;
    WC_RNG rng;
    byte digest[WC_MAX_DIGEST_SIZE + 1];
    byte sig[ECC_MAX_SIG_SIZE];
    word32 sigSz = sizeof(sig);
    int curveId = ECC_SECP256R1;
    int keySz;
    int failed = 0;

    if (wc_ecc_get_curve_idx(curveId) == ECC_CURVE_INVALID)
        curveId = wc_ecc_get_curve_id(0);
    keySz = wc_ecc_get_curve_size_from_id(curveId);
    if (keySz <= 0) {
        puts("internal null-guard white-box: no built-in ECC curve; "
             "digest limit check skipped");
        return 0;
    }
    wb_reset(f);
    if (wc_ecc_init(&key) != 0)
        return 1;
    if (wc_InitRng(&rng) != 0) {
        wc_ecc_free(&key);
        return 1;
    }
    XMEMSET(digest, 0x24, sizeof(digest));
    if (wc_ecc_make_key_ex(&rng, keySz, &key, curveId) != 0 ||
            wc_ecc_sign_hash(digest, WC_MAX_DIGEST_SIZE, sig, &sigSz, &rng,
                &key) != 0) {
        failed = 1;
        goto done;
    }
    if (EccVerify(f->ssl, sig, sigSz, digest, sizeof(digest), &key, NULL) !=
            WC_NO_ERR_TRACE(BAD_LENGTH_E))
        failed = 1;
    if (EccVerify(f->ssl, sig, sigSz, digest, 0, &key, NULL) !=
        WC_NO_ERR_TRACE(BAD_LENGTH_E))
        failed = 1;
    if (EccVerify(f->ssl, sig, sigSz, digest, WC_MAX_DIGEST_SIZE, &key,
            NULL) != 0)
        failed = 1;

done:
    wc_FreeRng(&rng);
    wc_ecc_free(&key);
    wb_reset(f);
    return failed;
}
#endif

#if defined(HAVE_ECC) && \
    (defined(HAVE_CURVE25519) || defined(HAVE_CURVE448)) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
static int wb_curve_key_cleanup(void)
{
    static const int keyTypes[] = {
        DYNAMIC_TYPE_ECC,
#ifdef HAVE_CURVE25519
        DYNAMIC_TYPE_CURVE25519,
#endif
#ifdef HAVE_CURVE448
        DYNAMIC_TYPE_CURVE448,
#endif
    };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    size_t i;
    int pass, withPeer;
    int failed = 0;

    if (ctx == NULL)
        return 1;
    for (pass = 0; pass < 2; pass++) {
        for (i = 0; i < XELEM_CNT(keyTypes); i++) {
            for (withPeer = 0; withPeer <= (i != 0); withPeer++) {
                int type = keyTypes[i];
                WOLFSSL* ssl = wolfSSL_new(ctx);
                int ret;

                if (ssl == NULL) {
                    failed = 1;
                    continue;
                }
                ret = AllocKey(ssl, type, (void**)&ssl->eccTempKey);
                if (ret == 0)
                    ssl->eccTempKeyPresent = (byte)type;
#ifdef HAVE_CURVE25519
                if (ret == 0 && withPeer && type == DYNAMIC_TYPE_CURVE25519) {
                    ret = AllocKey(ssl, type, (void**)&ssl->peerX25519Key);
                    ssl->peerX25519KeyPresent = (ret == 0);
                }
#endif
#ifdef HAVE_CURVE448
                if (ret == 0 && withPeer && type == DYNAMIC_TYPE_CURVE448) {
                    ret = AllocKey(ssl, type, (void**)&ssl->peerX448Key);
                    ssl->peerX448KeyPresent = (ret == 0);
                }
#endif
                if (ret == 0 && withPeer && pass == 0) {
                    /* Only FreeSSL_EccPeerKeys infers the temporary key type
                     * from the peer. FreeHandshakeResources uses its tag. */
                    ssl->eccTempKeyPresent = 0;
                }
                if (pass == 0)
                    FreeSSL_EccPeerKeys(ssl);
                else
                    FreeHandshakeResources(ssl);
                if (ret != 0 || ssl->eccTempKey != NULL ||
                        ssl->eccTempKeyPresent)
                    failed = 1;
#ifdef HAVE_CURVE25519
                if (ssl->peerX25519Key != NULL || ssl->peerX25519KeyPresent)
                    failed = 1;
#endif
#ifdef HAVE_CURVE448
                if (ssl->peerX448Key != NULL || ssl->peerX448KeyPresent)
                    failed = 1;
#endif
                wolfSSL_free(ssl);
            }
        }
    }
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#if !defined(NO_CERTS) && !defined(WOLFSSL_SESSION_EXPORT)
static int wb_suite_credentials(WbFix* f)
{
    DerBuffer cert, key;
    byte fixture = 0;
    int failed = 0;

    wb_reset(f);
    XMEMSET(&cert, 0, sizeof(cert));
    XMEMSET(&key, 0, sizeof(key));
    f->ssl->options.side = WOLFSSL_SERVER_END;

    if (InitSSL_Suites(f->ssl) != WC_NO_ERR_TRACE(NO_PRIVATE_KEY))
        failed = 1;
    f->ssl->buffers.certificate = &cert;
    if (InitSSL_Suites(f->ssl) != WC_NO_ERR_TRACE(NO_PRIVATE_KEY))
        failed = 1;

    cert.buffer = &fixture;
    if (InitSSL_Suites(f->ssl) != WC_NO_ERR_TRACE(NO_PRIVATE_KEY))
        failed = 1;
    f->ssl->buffers.key = &key;
    if (InitSSL_Suites(f->ssl) != WC_NO_ERR_TRACE(NO_PRIVATE_KEY))
        failed = 1;

    key.buffer = &fixture;
    if (InitSSL_Suites(f->ssl) != WOLFSSL_SUCCESS)
        failed = 1;

    f->ssl->buffers.certificate = NULL;
    f->ssl->buffers.key = NULL;
#ifdef HAVE_ANON
    f->ssl->options.useAnon = 1;
    if (InitSSL_Suites(f->ssl) != WOLFSSL_SUCCESS)
        failed = 1;
    f->ssl->options.useAnon = 0;
#endif
#ifndef NO_PSK
    f->ssl->options.havePSK = 1;
    if (InitSSL_Suites(f->ssl) != WOLFSSL_SUCCESS)
        failed = 1;
#endif
    wb_reset(f);
    return failed;
}
#endif

#if !defined(NO_CERTS) && (defined(HAVE_SNI) || defined(WOLFSSL_CERT_SETUP_CB))
static int wb_context_credential_ownership(WbFix* f)
{
    DerBuffer cert, chain, key;
    int failed = 0;

    XMEMSET(&cert, 0, sizeof(cert));
    XMEMSET(&chain, 0, sizeof(chain));
    XMEMSET(&key, 0, sizeof(key));
    wb_reset(f);
    f->ssl->buffers.certificate = f->ctx->certificate = &cert;
    f->ssl->buffers.certChain = f->ctx->certChain = &chain;
    f->ssl->buffers.key = f->ctx->privateKey = &key;
    f->ssl->buffers.certChainCnt = f->ctx->certChainCnt = 1;
    if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(f->ssl) != 0)
        failed = 1;

#ifdef WOLFSSL_DUAL_ALG_CERTS
    /* A change to the alternate key alone invalidates a borrowed key. */
    f->ssl->buffers.altKey = f->ctx->altPrivateKey = &key;
    if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(f->ssl) != 0)
        failed = 1;
    f->ctx->altPrivateKey = NULL;
    if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(f->ssl) !=
            WC_NO_ERR_TRACE(BAD_STATE_E))
        failed = 1;
    f->ssl->buffers.altKey = NULL;
#endif

    f->ctx->certificate = NULL;
    if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(f->ssl) !=
            WC_NO_ERR_TRACE(BAD_STATE_E))
        failed = 1;
    f->ssl->buffers.weOwnCert = 1;
    if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(f->ssl) != 0)
        failed = 1;

    f->ctx->certChain = NULL;
    if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(f->ssl) !=
            WC_NO_ERR_TRACE(BAD_STATE_E))
        failed = 1;
    f->ctx->certChain = &chain;
    f->ctx->certChainCnt = 2;
    if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(f->ssl) !=
            WC_NO_ERR_TRACE(BAD_STATE_E))
        failed = 1;
    f->ssl->buffers.weOwnCertChain = 1;
    if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(f->ssl) != 0)
        failed = 1;

    f->ctx->privateKey = NULL;
    if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(f->ssl) !=
            WC_NO_ERR_TRACE(BAD_STATE_E))
        failed = 1;
    f->ssl->buffers.weOwnKey = 1;
    if (wolfssl_local_CheckSSL_CTX_CertsAndKeys(f->ssl) != 0)
        failed = 1;

    wb_reset(f);
    return failed;
}
#endif

/* AllocateSuites can copy the CTX list or start with an empty local list. */
static int wb_allocate_suites(WbFix* f)
{
    int failed = 0;
    int fixture;

    for (fixture = 0; fixture < 3; fixture++) {
        int ret;

        wb_reset(f);
        XMEMSET(f->suites, 0, sizeof(*f->suites));
        f->suites->suites[0] = ECC_BYTE;
        f->suites->suiteSz = 2;
        if (fixture == 0)
            f->ssl->ctx = NULL;
        if (fixture == 2)
            f->ctx->suites = f->suites;

        ret = AllocateSuites(f->ssl);
        if (ret != 0 || f->ssl->suites == NULL ||
                f->ssl->suites->suiteSz != (fixture == 2 ? 2 : 0) ||
                f->ssl->suites->suites[0] != (fixture == 2 ? ECC_BYTE : 0))
            failed = 1;
        XFREE(f->ssl->suites, NULL, DYNAMIC_TYPE_SUITES);
    }
    wb_reset(f);
    return failed;
}

#if !defined(NO_RSA) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_key_lifecycle(WbFix* f)
{
    void* key = NULL;
    void* original;
    int failed = 0;

    wb_reset(f);
    if (AllocKey(NULL, DYNAMIC_TYPE_RSA, &key) !=
        WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
            AllocKey(f->ssl, DYNAMIC_TYPE_RSA, NULL) !=
                WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;

    if (AllocKey(f->ssl, DYNAMIC_TYPE_RSA, &key) != 0 || key == NULL)
        return 1;
    original = key;
    if (AllocKey(f->ssl, DYNAMIC_TYPE_RSA, &key) !=
        WC_NO_ERR_TRACE(BAD_STATE_E) ||
            key != original)
        failed = 1;

    FreeKey(NULL, DYNAMIC_TYPE_RSA, &key);
    FreeKey(f->ssl, DYNAMIC_TYPE_RSA, NULL);
    if (key != original)
        failed = 1;
    FreeKey(f->ssl, DYNAMIC_TYPE_RSA, &key);
    if (key != NULL)
        failed = 1;
    FreeKey(f->ssl, DYNAMIC_TYPE_RSA, &key);
    return failed;
}
#endif

#if !defined(NO_DH) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_copy_dh_params(WbFix* f)
{
    byte prime = 23;
    byte generator = 2;
    byte* oldPrime;
    byte* oldGenerator;
    int ret, failed = 0;
    int nth;

    wb_reset(f);
    f->ctx->serverDH_P.buffer = &prime;
    f->ctx->serverDH_P.length = 1;
    f->ctx->serverDH_G.buffer = &generator;
    f->ctx->serverDH_G.length = 1;

    ret = CopySSL_CTX_DhParams(f->ssl, f->ctx);
    oldPrime = f->ssl->buffers.serverDH_P.buffer;
    oldGenerator = f->ssl->buffers.serverDH_G.buffer;
    if (ret != 0 || !f->ssl->buffers.weOwnDH || oldPrime == NULL ||
            oldGenerator == NULL || oldPrime == &prime ||
            oldGenerator == &generator || *oldPrime != prime ||
            *oldGenerator != generator) {
        failed = 1;
        goto cleanup;
    }

    prime = 47;
    generator = 5;
    for (nth = 1; nth <= 2; nth++) {
        mcdc_fa_install();
        mcdc_fa_arm_only(nth);
        ret = CopySSL_CTX_DhParams(f->ssl, f->ctx);
        mcdc_fa_restore();
        if (ret != WC_NO_ERR_TRACE(MEMORY_E) || !f->ssl->buffers.weOwnDH ||
                f->ssl->buffers.serverDH_P.buffer != oldPrime ||
                f->ssl->buffers.serverDH_G.buffer != oldGenerator ||
                *oldPrime != 23 || *oldGenerator != 2) {
            failed = 1;
            goto cleanup;
        }
    }

    /* A context with only one parameter must leave the owned copy intact. */
    f->ctx->serverDH_P.buffer = NULL;
    ret = CopySSL_CTX_DhParams(f->ssl, f->ctx);
    if (ret != 0 || f->ssl->buffers.serverDH_P.buffer != oldPrime ||
            f->ssl->buffers.serverDH_G.buffer != oldGenerator)
        failed = 1;

    f->ctx->serverDH_P.buffer = &prime;
    f->ctx->serverDH_G.buffer = NULL;
    ret = CopySSL_CTX_DhParams(f->ssl, f->ctx);
    if (ret != 0 || f->ssl->buffers.serverDH_P.buffer != oldPrime ||
            f->ssl->buffers.serverDH_G.buffer != oldGenerator)
        failed = 1;

    f->ctx->serverDH_G.buffer = &generator;
    ret = CopySSL_CTX_DhParams(f->ssl, f->ctx);
    if (ret != 0 || !f->ssl->buffers.weOwnDH ||
            f->ssl->buffers.serverDH_P.length != 1 ||
            f->ssl->buffers.serverDH_G.length != 1 ||
            f->ssl->buffers.serverDH_P.buffer == NULL ||
            f->ssl->buffers.serverDH_G.buffer == NULL ||
            *f->ssl->buffers.serverDH_P.buffer != prime ||
            *f->ssl->buffers.serverDH_G.buffer != generator)
        failed = 1;

cleanup:
    if (f->ssl->buffers.weOwnDH) {
        XFREE(f->ssl->buffers.serverDH_P.buffer, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
        XFREE(f->ssl->buffers.serverDH_G.buffer, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
    }
    wb_reset(f);
    return !failed;
}
#endif

/* ------------------------------------------------- SupportedHashSigAlgo
 *
 * `if (ssl == NULL || hashSigAlgo == NULL)` and, after WOLFSSL_SUITES(ssl),
 * `if (suites == NULL || suites->hashSigAlgoSz == 0)`. Four operands, four
 * one-at-a-time vectors plus the all-valid partner that walks the table.
 * WOLFSSL_SUITES() falls back to ssl->ctx->suites, which is why the fake CTX
 * matters: only an owned CTX can present a NULL suites pointer. */
#if !defined(NO_TLS) && (!defined(NO_WOLFSSL_SERVER) || !defined(NO_CERTS))
static void wb_supported_hash_sig_algo(WbFix* f)
{
    static const byte kAlgo[HELLO_EXT_SIGALGO_SZ] = { sha256_mac, rsa_sa_algo };

    wb_reset(f);

    /* operand 0 of the argument guard: ssl NULL, second argument valid */
    (void)SupportedHashSigAlgo(NULL, kAlgo);
    g_calls++;

    /* operand 1: ssl valid, hashSigAlgo NULL */
    (void)SupportedHashSigAlgo(f->ssl, NULL);
    g_calls++;

    /* operand 0 of the suites guard: both arguments valid, no suites object
     * anywhere -- ssl->suites NULL and the owned ctx->suites NULL too. */
    f->ssl->suites = NULL;
    f->ctx->suites = NULL;
    (void)SupportedHashSigAlgo(f->ssl, kAlgo);
    g_calls++;

    /* operand 1 of the suites guard: a suites object that is present but
     * carries no sig algos. */
    XMEMSET(f->suites, 0, sizeof(*f->suites));
    f->ssl->suites = f->suites;
    f->suites->hashSigAlgoSz = 0;
    (void)SupportedHashSigAlgo(f->ssl, kAlgo);
    g_calls++;

    /* the shared false partner: a populated table that matches on the first
     * entry, so both guards are false and the function returns 1. */
    f->suites->hashSigAlgoSz = HELLO_EXT_SIGALGO_SZ;
    XMEMCPY(f->suites->hashSigAlgo, kAlgo, HELLO_EXT_SIGALGO_SZ);
    (void)SupportedHashSigAlgo(f->ssl, kAlgo);
    g_calls++;

    f->ssl->suites = NULL;
}
#endif /* !NO_TLS && (!NO_WOLFSSL_SERVER || !NO_CERTS) */

/* ---------------------------------------------------------- GetCtxOcspLock
 *
 * `if (ctx->cm == NULL || ctx->cm->ocsp_stapling == NULL)`, for the SSL's
 * CTX. On a real CTX both are non-NULL for the whole life of the object, so
 * neither operand can flip from the API. Both are fields of driver-owned
 * structs here. */
#if (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
     defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)) && !defined(WOLFSSL_NO_TLS12)
#ifndef NO_WOLFSSL_SERVER
static void wb_get_ctx_ocsp_lock(WbFix* f)
{
    WOLFSSL_OCSP* ocsp;

    ocsp = (WOLFSSL_OCSP*)XMALLOC(sizeof(*ocsp), NULL, DYNAMIC_TYPE_OCSP);
    if (ocsp == NULL)
        return;
    XMEMSET(ocsp, 0, sizeof(*ocsp));

    /* operand 0: no cert manager on the CTX at all */
    wb_reset(f);
    f->ctx->cm = NULL;
    (void)GetCtxOcspLock(f->ssl->ctx);
    g_calls++;

    /* operand 1: a cert manager, but no stapling responder on it */
    wb_reset(f);
    f->cm->ocsp_stapling = NULL;
    (void)GetCtxOcspLock(f->ssl->ctx);
    g_calls++;

    /* false partner: both present, the lock address is returned */
    f->cm->ocsp_stapling = ocsp;
    (void)GetCtxOcspLock(f->ssl->ctx);
    g_calls++;

    f->cm->ocsp_stapling = NULL;
    XFREE(ocsp, NULL, DYNAMIC_TYPE_OCSP);
}

/* --------------------------------- BuildCertificateStatusWithStatusCB
 *
 * `if (ocsp == NULL || ocsp->statusCb == NULL)` where ocsp is
 * SSL_CM(ssl)->ocsp_stapling. The false partner is safe to run because the
 * callback is ours: returning NOACK makes the function return 0 without
 * building a record. */
static int wb_status_cb(WOLFSSL* ssl, void* arg)
{
    (void)ssl;
    (void)arg;
    return WOLFSSL_OCSP_STATUS_CB_NOACK;
}

static void wb_build_cert_status_cb(WbFix* f)
{
    WOLFSSL_OCSP* ocsp;

    ocsp = (WOLFSSL_OCSP*)XMALLOC(sizeof(*ocsp), NULL, DYNAMIC_TYPE_OCSP);
    if (ocsp == NULL)
        return;
    XMEMSET(ocsp, 0, sizeof(*ocsp));

    /* operand 0: the CM has no stapling responder */
    wb_reset(f);
    f->cm->ocsp_stapling = NULL;
    (void)BuildCertificateStatusWithStatusCB(f->ssl, WOLFSSL_CSR2_OCSP);
    g_calls++;

    /* operand 1: a responder with no status callback registered */
    ocsp->statusCb = NULL;
    f->cm->ocsp_stapling = ocsp;
    (void)BuildCertificateStatusWithStatusCB(f->ssl, WOLFSSL_CSR2_OCSP);
    g_calls++;

    /* false partner: a callback that declines, so nothing is built */
    ocsp->statusCb = wb_status_cb;
    (void)BuildCertificateStatusWithStatusCB(f->ssl, WOLFSSL_CSR2_OCSP);
    g_calls++;

    f->cm->ocsp_stapling = NULL;
    XFREE(ocsp, NULL, DYNAMIC_TYPE_OCSP);
}
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_send_certificate_status(WbFix* f)
{
    int failed = 0;

    if (SendCertificateStatus(NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;

    wb_reset(f);
    f->ctx->cm = NULL;
    if (SendCertificateStatus(f->ssl) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;

    f->ctx->cm = f->cm;
    /* Without a negotiated status type no response is queued. */
    if (SendCertificateStatus(f->ssl) != 0)
        failed = 1;

    return failed;
}
#endif

#endif /* !NO_WOLFSSL_SERVER */
#endif /* (HAVE_CERTIFICATE_STATUS_REQUEST || ..._V2) && !WOLFSSL_NO_TLS12 */

/* ------------------------------------------ InvalidateSessionOnFatalAlert
 *
 * `if (ssl == NULL || ssl->ctx == NULL || ssl->session == NULL)`. The caller
 * in DoAlert always has all three, so operands 0 and 2 never flip. The false
 * partner stops at the next guard (handshake not done, not resuming), so no
 * session is actually evicted and the fake CTX is never handed to the cache. */
#ifndef NO_SESSION_CACHE
static void wb_invalidate_session(WbFix* f)
{
    /* operand 0 */
    InvalidateSessionOnFatalAlert(NULL);
    g_calls++;

    /* operand 2: ssl and ctx present, no session attached */
    wb_reset(f);
    f->ssl->session = NULL;
    InvalidateSessionOnFatalAlert(f->ssl);
    g_calls++;

    /* false partner: all three present. handShakeDone and resuming are both
     * clear, so the function returns at the very next guard and the session
     * object is only ever compared against NULL. */
    XMEMSET(f->session, 0, sizeof(*f->session));
    f->ssl->session = f->session;
    InvalidateSessionOnFatalAlert(f->ssl);
    g_calls++;

    f->ssl->session = NULL;
}
#endif /* !NO_SESSION_CACHE */

/* ------------------------------------------------------- dtlsRecordIsNewest
 *
 * `if (e == NULL || !w64Equal(ssl->keys.curEpoch64, e->epochNumber))` on the
 * DTLS 1.3 path. A live connection always has a decrypt epoch installed whose
 * number matches the current one, so both operands sit at false. All three
 * vectors below stop inside the function: with a zeroed epoch table
 * Dtls13GetEpoch() finds nothing and the function returns 0. */
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID) && \
    defined(WOLFSSL_DTLS13)
static void wb_dtls_record_is_newest(WbFix* f)
{
    Dtls13Epoch epoch;

    /* DTLS 1.3, and curEpoch64 == dtls13PeerEpoch (both zero) so the first
     * guard falls through to the one under test. */
    wb_reset(f);
    f->ssl->options.dtls = 1;
    f->ssl->version.major = DTLS_MAJOR;
    f->ssl->version.minor = DTLSv1_3_MINOR;
    w64Zero(&f->ssl->keys.curEpoch64);
    w64Zero(&f->ssl->dtls13PeerEpoch);

    /* operand 0: no decrypt epoch installed */
    f->ssl->dtls13DecryptEpoch = NULL;
    (void)dtlsRecordIsNewest(f->ssl);
    g_calls++;

    /* operand 1: an epoch is installed but it is not the current one */
    XMEMSET(&epoch, 0, sizeof(epoch));
    epoch.epochNumber = w64From32(0, 1);
    f->ssl->dtls13DecryptEpoch = &epoch;
    (void)dtlsRecordIsNewest(f->ssl);
    g_calls++;

    /* false partner: the installed epoch IS the current one */
    epoch.epochNumber = w64From32(0, 0);
    epoch.nextPeerSeqNumber = w64From32(0, 0);
    (void)dtlsRecordIsNewest(f->ssl);
    g_calls++;

    f->ssl->dtls13DecryptEpoch = NULL;
}
#endif /* WOLFSSL_DTLS && WOLFSSL_DTLS_CID && WOLFSSL_DTLS13 */

/* ---------------------------------------------- FreeCachedHandshakeMessages
 *
 * `if ((ssl->hsHashes != NULL) && (ssl->hsHashes->messages != NULL))`. The
 * caller only reaches this after a handshake hash object exists, so operand 0
 * is pinned true. The vector with no hashes at all supplies its pair. */
#if !defined(WOLFSSL_NO_CLIENT_AUTH) && \
           ((defined(WOLFSSL_SM2) && defined(WOLFSSL_SM3)) || \
            (defined(HAVE_ED25519) && !defined(NO_ED25519_CLIENT_AUTH)) || \
            (defined(HAVE_ED448) && !defined(NO_ED448_CLIENT_AUTH)))
static void wb_free_cached_handshake_messages(WbFix* f)
{
    HS_Hashes hashes;
    byte*     msgs;

    /* operand 0 false: no handshake hash object */
    wb_reset(f);
    f->ssl->hsHashes = NULL;
    FreeCachedHandshakeMessages(f->ssl, 0);
    g_calls++;

    /* operand 0 true, decision true: a hash object holding a cached message
     * buffer, which the function zeroes and frees. */
    msgs = (byte*)XMALLOC(32, NULL, DYNAMIC_TYPE_HASHES);
    if (msgs == NULL)
        return;
    XMEMSET(msgs, 0xA5, 32);
    XMEMSET(&hashes, 0, sizeof(hashes));
    hashes.messages = msgs;
    hashes.length = 32;
    f->ssl->hsHashes = &hashes;
    FreeCachedHandshakeMessages(f->ssl, 0);
    g_calls++;

    /* the function nulls hashes.messages after freeing it; nothing to clean */
    f->ssl->hsHashes = NULL;
}
#endif

/* ----------------------------------------------------------- ParseCipherList
 *
 * `if (suites == NULL || list == NULL)`. Both callers (SetCipherList_ex and
 * friends) validate before calling, so neither operand flips. */
static void wb_parse_cipher_list(WbFix* f)
{
    ProtocolVersion pv;

    pv.major = SSLv3_MAJOR;
    pv.minor = TLSv1_2_MINOR;

    /* operand 0 */
    (void)ParseCipherList(NULL, "DEFAULT", pv, 0, WOLFSSL_CLIENT_END);
    g_calls++;

    /* operand 1 */
    XMEMSET(f->suites, 0, sizeof(*f->suites));
    (void)ParseCipherList(f->suites, NULL, pv, 0, WOLFSSL_CLIENT_END);
    g_calls++;

    /* false partner: "DEFAULT" takes the wolfSSL-default early return, which
     * fills the caller-owned Suites and returns 1 without parsing a list. */
    (void)ParseCipherList(f->suites, "DEFAULT", pv, 0, WOLFSSL_CLIENT_END);
    g_calls++;
}

/* ---------------------------------------------------------- SendHandshakeMsg
 *
 * `if (ssl == NULL || input == NULL)`. Both operands are pinned false by every
 * caller. The false partner has to be produced HERE, in this same binary: the
 * MC/DC union is taken per condition across variants, not per vector, so a
 * rejecting call in this driver and an accepting call in unit.test never form
 * a pair. It is produced without transmitting anything -- buildingMsg is set
 * so the pre-loop hash is skipped, and fragOffset is already at the end of the
 * input so the fragment loop body never runs. The function falls straight
 * through to its epilogue and returns 0. */
static void wb_send_handshake_msg(WbFix* f)
{
    byte input[RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ + 64];
    const word32 payloadSz = (word32)sizeof(input) - RECORD_HEADER_SZ -
        HANDSHAKE_HEADER_SZ;

    XMEMSET(input, 0, sizeof(input));

    /* operand 0 */
    (void)SendHandshakeMsg(NULL, input, payloadSz, client_hello,
                           "white-box");
    g_calls++;

    /* operand 1 */
    wb_reset(f);
    (void)SendHandshakeMsg(f->ssl, NULL, 0, client_hello, "white-box");
    g_calls++;

    /* the false partner: valid ssl, valid input, nothing left to fragment */
    wb_reset(f);
    f->ssl->options.buildingMsg = 1;
    f->ssl->fragOffset = payloadSz + HANDSHAKE_HEADER_SZ;
    (void)SendHandshakeMsg(f->ssl, input, payloadSz, client_hello,
                           "white-box");
    g_calls++;
}

/* -------------------------------------------------------- DecodePrivateKey_ex
 *
 * `if (key == NULL || key->buffer == NULL)`. The caller passes ssl->buffers.key
 * which is validated long before, so the guard only fires for a connection
 * with no private key -- a state the API refuses to build. Both rejecting
 * vectors take the "private key missing" exit.
 *
 * The false partner has to be produced by THIS binary: llvm-cov computes the
 * covered bit per condition from one profile, and the campaign's union is a
 * logical OR of those bits across binaries, not a merge of raw traces, so an
 * accepting call recorded by the real handshake corpus can never pair with a
 * rejecting call recorded here. It is supplied by a DerBuffer that is present
 * but holds unparsable bytes and a keyType restricted to RSA, so
 * DecodePrivateKey_ex takes exactly one decode attempt (wc_RsaPrivateKeyDecode
 * on garbage, which fails cleanly) and returns without allocating anything
 * that survives -- every algorithm block after the RSA one unconditionally
 * frees whatever AllocKey produced before checking whether keyType selects it,
 * so hsKey is back to freed/NULL by the time the function returns. */
#if !defined(NO_CERTS)
static void wb_decode_private_key(WbFix* f)
{
    DerBuffer der;
    byte      junk[4];
    word32    hsType = 0;
    void*     hsKey = NULL;
    word32    sigLen = 0;

    /* operand 0: no DerBuffer at all */
    wb_reset(f);
    (void)DecodePrivateKey_ex(f->ssl, rsa_sa_algo, NULL, &hsType, &hsKey,
                              INVALID_DEVID, 0, 0, 0, &sigLen);
    g_calls++;

    /* operand 1: a DerBuffer that carries no bytes */
    XMEMSET(&der, 0, sizeof(der));
    der.buffer = NULL;
    der.length = 0;
    (void)DecodePrivateKey_ex(f->ssl, rsa_sa_algo, &der, &hsType, &hsKey,
                              INVALID_DEVID, 0, 0, 0, &sigLen);
    g_calls++;

#ifndef NO_RSA
    /* the shared false partner: a DerBuffer that is present and non-empty,
     * so both operands are false and the function proceeds to decode. */
    XMEMSET(junk, 0, sizeof(junk));
    der.buffer = junk;
    der.length = (word32)sizeof(junk);
    hsType = 0;
    hsKey = NULL;
    sigLen = 0;
    (void)DecodePrivateKey_ex(f->ssl, rsa_sa_algo, &der, &hsType, &hsKey,
                              INVALID_DEVID, 0, 0, 0, &sigLen);
    g_calls++;
    if (hsKey != NULL)
        FreeKey(f->ssl, (int)hsType, &hsKey);
#endif
}
#endif /* !NO_CERTS */

/* ------------------------------------------------------------ GetRealSessionID
 *
 * `else if (!IsAtLeastTLSv1_3(ssl->version) && ssl->arrays != NULL)`. A
 * TLS 1.2 server holding a ticket always has ssl->arrays, so operand 1 never
 * flips; the vector without arrays falls through to the session's own ID. */
#if !defined(NO_WOLFSSL_SERVER) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_TICKET_HAVE_ID)
static void wb_get_real_session_id(WbFix* f)
{
    const byte* id = NULL;
    byte        idSz = 0;

    /* TLS 1.2 and no alternate session ID, so the else-if is the decision
     * actually evaluated. */
    wb_reset(f);
    XMEMSET(f->session, 0, sizeof(*f->session));
    f->ssl->session = f->session;
    f->session->haveAltSessionID = 0;

    /* operand 1 false: no arrays, the session's own ID is used */
    f->ssl->arrays = NULL;
    GetRealSessionID(f->ssl, &id, &idSz);
    g_calls++;

    /* operand 1 true: arrays present, its session ID is used */
    XMEMSET(f->arrays, 0, sizeof(*f->arrays));
    f->arrays->sessionIDSz = ID_LEN;
    f->ssl->arrays = f->arrays;
    GetRealSessionID(f->ssl, &id, &idSz);
    g_calls++;

    f->ssl->arrays = NULL;
    f->ssl->session = NULL;
    (void)id;
    (void)idSz;
}
#endif /* !NO_WOLFSSL_SERVER && HAVE_SESSION_TICKET && WOLFSSL_TICKET_HAVE_ID */

#if !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    defined(BUILD_TLS_PSK_WITH_CHACHA20_POLY1305_SHA256) && \
    defined(WOLFSSL_DTLS)
#define WB_CLIENT_PSK_FLIGHT

static unsigned int wb_flight_key(WOLFSSL* ssl, const char* hint,
    char* identity, unsigned int idSz, unsigned char* key, unsigned int keySz)
{
    (void)ssl;
    (void)hint;
    if (idSz < 2 || keySz < 16)
        return 0;
    XMEMCPY(identity, "p", 2);
    XMEMSET(key, 0x5a, 16);
    return 16;
}

static unsigned int wb_long_id_key(WOLFSSL* ssl, const char* hint,
    char* identity, unsigned int idSz, unsigned char* key, unsigned int keySz)
{
    unsigned int len = wb_flight_key(ssl, hint, identity, idSz, key, keySz);
    if (len != 0 && idSz >= MAX_ENCRYPT_SZ + 2U) {
        XMEMSET(identity, 'i', MAX_ENCRYPT_SZ + 1U);
        identity[MAX_ENCRYPT_SZ + 1U] = '\0';
    }
    return len;
}

static int wb_flight_send(WOLFSSL* ssl, char* data, int sz, void* ctx)
{
    int result = *(int*)ctx;
    (void)ssl;
    (void)data;
    return result == 0 ? sz : result;
}

/* A queued write advances the key exchange like a successful send. A
 * transport error does not. During renegotiation DTLS also needs space
 * in the retransmission pool before the encrypted flight can be sent. */
static int wb_client_psk_flight(void)
{
    static const struct {
        int dtls;
        int encrypted;
        int full;
        int send;
        int expected;
    } cases[] = {
        { 0, 0, 0, 0, 0 },
        { 0, 0, 0, WOLFSSL_CBIO_ERR_WANT_WRITE, WANT_WRITE },
        { 0, 0, 0, WOLFSSL_CBIO_ERR_GENERAL, SOCKET_ERROR_E },
        { 0, 1, 0, 0, 0 },
        { 1, 1, 0, 0, 0 },
        { 1, 1, 1, 0, DTLS_POOL_SZ_E },
        /* The identity fits the callback buffer but not the TLS 1.2
         * key exchange buffer in builds with larger PSK identities. */
        { 0, 0, 0, 0, CLIENT_ID_ERROR }
    };
    unsigned int i;
    int failed = 0;
    for (i = 0; i < XELEM_CNT(cases); ++i) {
        WOLFSSL_CTX* ctx = wolfSSL_CTX_new(cases[i].dtls ?
            wolfDTLSv1_2_client_method() : wolfTLSv1_2_client_method());
        WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
        int sendResult = cases[i].send;
        int ret;
        wolfSSL_CTX_free(ctx);
        if (ssl == NULL) {
            printf("PSK flight row %u allocation failed\n", i);
            return 1;
        }
        /* Grouped handshakes would defer the write past this call. */
        ssl->options.groupMessages = 0;
        ssl->options.havePSK = 1;
        ssl->options.cipherSuite0 = CHACHA_BYTE;
        ssl->options.cipherSuite = TLS_PSK_WITH_CHACHA20_POLY1305_SHA256;
        if (cases[i].expected == CLIENT_ID_ERROR) {
            if (MAX_PSK_ID_LEN < MAX_ENCRYPT_SZ + 2U) {
                wolfSSL_free(ssl);
                continue;
            }
            ssl->options.client_psk_cb = wb_long_id_key;
        }
        else
            ssl->options.client_psk_cb = wb_flight_key;
        wolfSSL_SSLSetIOSend(ssl, wb_flight_send);
        wolfSSL_SetIOWriteCtx(ssl, &sendResult);
        ret = SetCipherSpecs(ssl);
        if (ret == 0 && cases[i].encrypted)
            ret = SetKeysSide(ssl, ENCRYPT_SIDE_ONLY);
        if (ret != 0) {
            printf("PSK flight row %u setup returned %d\n", i, ret);
            wolfSSL_free(ssl);
            return 1;
        }
        ssl->keys.encryptionOn = (byte)cases[i].encrypted;
        if (cases[i].full)
            ssl->dtls_tx_msg_list_sz = DTLS_POOL_SZ + 1;
        ret = SendClientKeyExchange(ssl);
        if (ret != cases[i].expected ||
                ((ret == 0 || ret == WC_NO_ERR_TRACE(WANT_WRITE)) &&
                    ssl->options.clientState != CLIENT_KEYEXCHANGE_COMPLETE) ||
                (cases[i].dtls && !cases[i].full &&
                 ssl->dtls_tx_msg_list == NULL)) {
            printf("PSK flight row %u returned %d expected %d\n",
                i, ret, cases[i].expected);
            failed = 1;
        }
        if (cases[i].full)
            ssl->dtls_tx_msg_list_sz = 0;
        wolfSSL_free(ssl);
    }
    return failed;
}
#endif

#if defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#define WB_TICKET_SIZE
/* Record the allocation request and stop before encryption. */
static size_t wb_ticket_bytes;
static void* wb_ticket_alloc(size_t size)
{
    if (wb_ticket_bytes == 0)
        wb_ticket_bytes = size;
    return NULL;
}

static int wb_ticket_size(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    int failed = 0;
    int row;
    wolfSSL_CTX_free(ctx);
    if (ssl == NULL)
        return 1;
#ifdef WOLFSSL_TLS13
    /* An ID-sized identity may name a session only on TLS 1.3. Disable
     * the cache so that a lookup misses and no ticket is consumed. */
    for (row = 0; row <= 1; row++) {
        byte id[ID_LEN] = { 0 };
        PreSharedKey psk;
        XMEMSET(&psk, 0, sizeof(psk));
        ssl->options.sessionCacheOff = 1;
        ssl->version.minor = row ? TLSv1_3_MINOR : TLSv1_2_MINOR;
        psk.identity = id;
        psk.identityLen = sizeof(id);
        if (DoClientTicket_ex(ssl, &psk, 0) != WOLFSSL_TICKET_RET_REJECT ||
                psk.decryptRet != PSK_DECRYPT_FAIL || psk.it != NULL)
            failed = 1;
    }
    ssl->version.minor = TLSv1_2_MINOR;
#endif
    ssl->options.createTicket = 0;
    ssl->keys.encryptionOn = 1;
    ssl->encrypt.setup = 1;
    for (row = 0; row <= 1; row++) {
        int ret;
        size_t expected = SESSION_HINT_SZ + LENGTH_SZ + HANDSHAKE_HEADER_SZ +
            RECORD_HEADER_SZ + (row ? MAX_MSG_EXTRA : 0);
        ssl->options.handShakeDone = (byte)row;
        wb_ticket_bytes = 0;
        mcdc_fa_install();
        (void)wolfSSL_SetAllocators(wb_ticket_alloc, mcdc_fa_free,
            mcdc_fa_realloc);
        ret = SendTicket(ssl);
        mcdc_fa_restore();
        if (ret != WC_NO_ERR_TRACE(MEMORY_E) || wb_ticket_bytes != expected)
            failed = 1;
    }
#ifndef WOLFSSL_NO_DEF_TICKET_ENC_CB
    /* With an excessive lifetime hint a fresh ticket is suppressed. A
     * retry retains the already prepared ticket, even with that hint. */
    ssl->ctx->ticketEncCb = DefTicketEncCb;
    ssl->ctx->ticketHint = WOLFSSL_TICKET_KEY_LIFETIME;
    for (row = 0; row < 3; row++) {
        int ret;
        ssl->options.createTicket = row != 0;
        ssl->options.buildingMsg = row == 2;
        ssl->session->ticketLen = 1;
        mcdc_fa_install();
        (void)wolfSSL_SetAllocators(wb_ticket_alloc, mcdc_fa_free,
            mcdc_fa_realloc);
        ret = SendTicket(ssl);
        mcdc_fa_restore();
        if (ret != WC_NO_ERR_TRACE(MEMORY_E) ||
                ssl->session->ticketLen != (row != 1))
            failed = 1;
    }
    ssl->session->ticketLen = 0;
#endif
    ssl->encrypt.setup = 0;
    ssl->keys.encryptionOn = 0;
    wolfSSL_free(ssl);
    return failed;
}
#endif

#if !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    (!defined(NO_DH) || !defined(NO_RSA)) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#if !defined(NO_DH) && !defined(NO_PSK)
static unsigned int wb_psk_not_called(WOLFSSL* ssl, const char* hint,
    char* identity, unsigned int identityCapacity, unsigned char* key,
    unsigned int keyCapacity)
{
    (void)ssl;
    (void)hint;
    (void)identity;
    (void)identityCapacity;
    (void)key;
    (void)keyCapacity;
    return 0;
}
#endif

#if defined(WOLFSSL_ASYNC_IO) && !defined(NO_PSK)
static unsigned int wb_client_key_length;
static unsigned int wb_identity_length;
static int wb_client_key_calls;
static unsigned int wb_client_key(WOLFSSL* ssl, const char* hint,
    char* identity, unsigned int idSz, unsigned char* key, unsigned int keySz)
{
    (void)ssl;
    (void)hint;
    if (wb_identity_length > idSz)
        return 0;
    wb_client_key_calls++;
    XMEMSET(identity, 'a', wb_identity_length);
    if (wb_identity_length < idSz)
        identity[wb_identity_length] = '\0';
    if (wb_client_key_length <= keySz)
        XMEMSET(key, 0x5a, wb_client_key_length);
    return wb_client_key_length;
}

#if defined(HAVE_ECC) && defined(HAVE_PK_CALLBACKS) && \
    defined(HAVE_ECC_KEY_EXPORT)
#define WB_PSK_ECDHE
static int wb_stop_agreement(WOLFSSL* ssl, ecc_key* peer, byte* pub,
    word32* pubSz, byte* out, word32* outSz, int side, void* ctx)
{
    (void)ssl;
    (void)peer;
    (void)pub;
    (void)pubSz;
    (void)out;
    (void)outSz;
    (void)side;
    (void)ctx;
    return WC_NO_ERR_TRACE(NOT_COMPILED_IN);
}
#endif

/* Resume at the callback, after peer key setup. Stop accepted lengths at
 * the following allocation or shared-secret operation. */
static int wb_psk_exchange(WOLFSSL* ssl)
{
    static const byte exchanges[] = {
        psk_kea,
#ifndef NO_DH
        dhe_psk_kea,
#endif
#ifdef WB_PSK_ECDHE
        ecdhe_psk_kea,
#endif
    };
    static const struct {
        unsigned int length;
        int valid;
    } rows[] = {
        { 0, 0 }, { MAX_PSK_KEY_LEN + 1, 0 }, { MAX_PSK_KEY_LEN, 1 },
        { (unsigned int)WC_NO_ERR_TRACE(USE_HW_PSK), 1 }
    };
    size_t i, j;
    int failed = 0;

    ssl->options.client_psk_cb = wb_client_key;
#ifdef WB_PSK_ECDHE
    ssl->ctx->EccSharedSecretCb = wb_stop_agreement;
#endif
    for (i = 0; i < XELEM_CNT(exchanges); i++) {
        ssl->specs.kea = exchanges[i];
        for (j = 0; j < XELEM_CNT(rows); j++) {
            int expected = WC_NO_ERR_TRACE(PSK_KEY_ERROR);
            int ret;

            wb_client_key_calls = 0;
            wb_client_key_length = rows[j].length;
            wb_identity_length = 1;
            if (exchanges[i] == psk_kea && j == 2)
                wb_identity_length = MAX_PSK_ID_LEN;
            if (rows[j].valid) {
                expected = wb_identity_length > MAX_ENCRYPT_SZ ?
                    WC_NO_ERR_TRACE(CLIENT_ID_ERROR) : WC_NO_ERR_TRACE(MEMORY_E);
#ifdef WB_PSK_ECDHE
                if (exchanges[i] == ecdhe_psk_kea)
                    expected = WC_NO_ERR_TRACE(NOT_COMPILED_IN);
#endif
            }
            ssl->options.asyncState = TLS_ASYNC_BUILD;
            ssl->options.buildingMsg = 1;
            XMEMSET(ssl->async->args, 0, sizeof(SckeArgs));
            ssl->async->freeArgs = FreeSckeArgs;
            mcdc_fa_install();
            mcdc_fa_arm_only(2);
            ret = SendClientKeyExchange(ssl);
            mcdc_fa_restore();
            if (ret != expected || wb_client_key_calls != 1) {
                printf("client PSK exchange %u row %u returned %d\n",
                    (unsigned)i, (unsigned)j, ret);
                failed = 1;
            }
        }
    }
#ifdef WB_PSK_ECDHE
    ssl->ctx->EccSharedSecretCb = NULL;
#endif
    return failed;
}

#if !defined(NO_DH) || defined(HAVE_ECC)
/* Validate the saved peer output on resumption. A complete row advances to
 * the output allocation, which the fixture deliberately fails. */
static int wb_exchange_output(WOLFSSL* ssl)
{
    static const struct {
        byte kea;
        int present;
        word32 length;
        int result;
    } rows[] = {
#ifndef NO_DH
        { dhe_psk_kea, 0, 1, WC_NO_ERR_TRACE(BAD_FUNC_ARG) },
        { dhe_psk_kea, 1, 0, WC_NO_ERR_TRACE(BAD_FUNC_ARG) },
        { dhe_psk_kea, 1, 1, WC_NO_ERR_TRACE(MEMORY_E) },
        { diffie_hellman_kea, 1, 1, WC_NO_ERR_TRACE(MEMORY_E) },
#endif
#ifdef HAVE_ECC
        { ecdhe_psk_kea, 0, 1, WC_NO_ERR_TRACE(BAD_FUNC_ARG) },
        { ecdhe_psk_kea, 1, ENCRYPT_LEN + 1, WC_NO_ERR_TRACE(BAD_FUNC_ARG) },
        { ecdhe_psk_kea, 1, 1, WC_NO_ERR_TRACE(MEMORY_E) },
#endif
        { psk_kea, 1, 1, WC_NO_ERR_TRACE(MEMORY_E) }
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(rows); i++) {
        SckeArgs* args = (SckeArgs*)ssl->async->args;
        byte output[OPAQUE16_LEN + 1] = {0};
        int ret;

        XMEMSET(args, 0, sizeof(*args));
        args->output = rows[i].present ? output : NULL;
        args->length = rows[i].length;
        ssl->arrays->psk_keySz = 0;
        ssl->arrays->preMasterSz = 0;
        ssl->options.buildingMsg = 1;
        ssl->options.asyncState = TLS_ASYNC_VERIFY;
        ssl->options.tls = (byte)(rows[i].kea == psk_kea);
        ssl->specs.kea = rows[i].kea;
        ssl->async->freeArgs = FreeSckeArgs;
        mcdc_fa_install();
        mcdc_fa_arm_only(1);
        ret = SendClientKeyExchange(ssl);
        mcdc_fa_restore();
        if (ret != rows[i].result)
            return 1;
    }
    return 0;
}
#endif
#endif

static int wb_send_key_exchange(WOLFSSL* ssl)
{
    ssl->options.buildingMsg = 0;
    return SendClientKeyExchange(ssl);
}

#if defined(HAVE_PK_CALLBACKS) && !defined(NO_RSA) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(WC_NO_RNG)
static int wb_pms_reply;
static int wb_pms_calls;
static int wb_encrypt_calls;

static int wb_generate_pms(WOLFSSL* ssl, byte* secret, word32 sz, void* ctx)
{
    (void)ctx;
    wb_pms_calls++;
    if (wb_pms_reply == 0) {
        if (sz < SECRET_LEN)
            return WC_NO_ERR_TRACE(BUFFER_E);
        XMEMSET(secret, 0x5a, SECRET_LEN);
        ssl->arrays->preMasterSz = SECRET_LEN;
    }
    return wb_pms_reply;
}

static int wb_stop_encryption(WOLFSSL* ssl, const byte* in, unsigned int inSz,
    byte* out, word32* outSz, const byte* key, unsigned int keySz, void* ctx)
{
    (void)out;
    (void)outSz;
    (void)key;
    (void)keySz;
    (void)ctx;
    wb_encrypt_calls++;
    if (inSz != SECRET_LEN || ssl->arrays->preMasterSz != SECRET_LEN)
        return WC_NO_ERR_TRACE(BUFFER_E);
    if (wb_pms_calls && wb_pms_reply == 0) {
        if (in[0] != 0x5a || in[1] != 0x5a)
            return WC_NO_ERR_TRACE(BAD_STATE_E);
    }
    else if (in[0] != ssl->chVersion.major || in[1] != ssl->chVersion.minor)
        return WC_NO_ERR_TRACE(BAD_STATE_E);
    return WC_NO_ERR_TRACE(NOT_COMPILED_IN);
}

static int wb_premaster_callbacks(WOLFSSL* ssl)
{
    static const struct {
        int useCallback;
        int reply;
        int encrypt;
    } rows[] = {
        { 0, 0, 1 },
        { 1, 0, 1 },
        { 1, WC_NO_ERR_TRACE(PROTOCOLCB_UNAVAILABLE), 1 },
        { 1, WC_NO_ERR_TRACE(BAD_FUNC_ARG), 0 },
#ifdef WOLFSSL_ASYNC_IO
        { 1, WC_NO_ERR_TRACE(WC_PENDING_E), 0 },
#endif
    };
    WC_RNG rng;
    int failed = 0;
    size_t i;

    if (wc_InitRng(&rng) != 0)
        return 1;
    ssl->rng = &rng;
    ssl->chVersion = ssl->version;
    ssl->ctx->RsaEncCb = wb_stop_encryption;
    for (i = 0; i < XELEM_CNT(rows); i++) {
        int ret;

        wb_pms_calls = wb_encrypt_calls = 0;
        wb_pms_reply = rows[i].reply;
        ssl->ctx->GenPreMasterCb = rows[i].useCallback ? wb_generate_pms : NULL;
        ret = wb_send_key_exchange(ssl);
        if (ret != (rows[i].encrypt ? WC_NO_ERR_TRACE(NOT_COMPILED_IN) :
                rows[i].reply) || wb_pms_calls != rows[i].useCallback ||
                wb_encrypt_calls != rows[i].encrypt)
            failed = 1;
#ifdef WOLFSSL_ASYNC_IO
        /* Cancel the deferred request before reusing the fixture. */
        FreeAsyncCtx(ssl, 0);
#endif
    }
    ssl->ctx->GenPreMasterCb = NULL;
    ssl->ctx->RsaEncCb = NULL;
    ssl->rng = NULL;
    wc_FreeRng(&rng);
    return failed;
}
#endif

static int wb_missing_exchange_keys(WbFix* f)
{
    int failed = 0;
    int ret;

    wb_reset(f);
    f->ssl->arrays = f->arrays;
#ifdef WOLFSSL_ASYNC_IO
    f->ssl->async = (struct WOLFSSL_ASYNC*)XMALLOC(sizeof(*f->ssl->async),
        NULL, DYNAMIC_TYPE_ASYNC);
    if (f->ssl->async == NULL)
        return 1;
    XMEMSET(f->ssl->async, 0, sizeof(*f->ssl->async));
#endif

#ifndef NO_RSA
    {
        RsaKey* rsa = NULL;

        f->ssl->specs.kea = rsa_kea;
        if (wb_send_key_exchange(f->ssl) != WC_NO_ERR_TRACE(NO_PEER_KEY))
            failed = 1;

        if (AllocKey(f->ssl, DYNAMIC_TYPE_RSA, (void**)&rsa) != 0) {
        #ifdef WOLFSSL_ASYNC_IO
            FreeAsyncCtx(f->ssl, 1);
        #endif
            return 1;
        }
        f->ssl->peerRsaKey = rsa;
        if (wb_send_key_exchange(f->ssl) != WC_NO_ERR_TRACE(NO_PEER_KEY))
            failed = 1;

        /* An allocation error after the guard is the positive partner. The
         * RSA key object never reaches an encryption operation. */
        f->ssl->peerRsaKeyPresent = 1;
        mcdc_fa_install();
        mcdc_fa_arm_only(1);
        ret = wb_send_key_exchange(f->ssl);
        mcdc_fa_restore();
        if (ret != WC_NO_ERR_TRACE(MEMORY_E))
            failed = 1;
#if defined(HAVE_PK_CALLBACKS) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    !defined(WC_NO_RNG)
        failed |= wb_premaster_callbacks(f->ssl);
#endif
        FreePeerCertKeys(f->ssl);
    }
#endif
#ifndef NO_DH
    {
        static const byte exchanges[] = {
            diffie_hellman_kea,
        #ifndef NO_PSK
            dhe_psk_kea,
        #endif
        };
        byte unread = 0;
        size_t i;
        int omitted;

        /* These buffers are borrowed by the fixture. Allocation stops the
         * accepting case before their data would be read. */
        for (i = 0; i < sizeof(exchanges) / sizeof(exchanges[0]); i++) {
            for (omitted = 0; omitted <= 3; omitted++) {
                f->ssl->specs.kea = exchanges[i];
                f->ssl->buffers.serverDH_P.buffer =
                    omitted == 0 ? NULL : &unread;
                f->ssl->buffers.serverDH_G.buffer =
                    omitted == 1 ? NULL : &unread;
                f->ssl->buffers.serverDH_Pub.buffer =
                    omitted == 2 ? NULL : &unread;
            #ifndef NO_PSK
                f->ssl->options.client_psk_cb = wb_psk_not_called;
            #endif
                mcdc_fa_install();
                mcdc_fa_arm_only(1);
                ret = wb_send_key_exchange(f->ssl);
                mcdc_fa_restore();
                if (ret != (omitted == 3 ?
                    WC_NO_ERR_TRACE(MEMORY_E) : WC_NO_ERR_TRACE(NO_PEER_KEY)))
                    failed = 1;
            }
        }
        f->ssl->buffers.serverDH_P.buffer = NULL;
        f->ssl->buffers.serverDH_G.buffer = NULL;
        f->ssl->buffers.serverDH_Pub.buffer = NULL;
    }
#endif
#if defined(WOLFSSL_ASYNC_IO) && !defined(NO_PSK)
    failed |= wb_psk_exchange(f->ssl);
#if !defined(NO_DH) || defined(HAVE_ECC)
    failed |= wb_exchange_output(f->ssl);
#endif
#endif
#ifdef WOLFSSL_ASYNC_IO
    FreeAsyncCtx(f->ssl, 1);
#endif
    return failed;
}
#endif

/* ---------------------------------------------------------------------- main */

int main(void)
{
    WbFix f;
    int failed = 0;

    XMEMSET(&f, 0, sizeof(f));

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal null-guard white-box: wolfSSL_Init failed\n");
        return 0;
    }

    f.ssl     = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL, DYNAMIC_TYPE_SSL);
    f.ctx     = (WOLFSSL_CTX*)XMALLOC(sizeof(WOLFSSL_CTX), NULL,
                                      DYNAMIC_TYPE_CTX);
    f.cm      = (WOLFSSL_CERT_MANAGER*)XMALLOC(sizeof(WOLFSSL_CERT_MANAGER),
                                      NULL, DYNAMIC_TYPE_CERT_MANAGER);
    f.session = (WOLFSSL_SESSION*)XMALLOC(sizeof(WOLFSSL_SESSION), NULL,
                                      DYNAMIC_TYPE_SESSION);
    f.arrays  = (Arrays*)XMALLOC(sizeof(Arrays), NULL, DYNAMIC_TYPE_ARRAYS);
    f.suites  = (Suites*)XMALLOC(sizeof(Suites), NULL, DYNAMIC_TYPE_SUITES);

    if (f.ssl == NULL || f.ctx == NULL || f.cm == NULL || f.session == NULL ||
            f.arrays == NULL || f.suites == NULL) {
        printf("internal null-guard white-box: out of memory\n");
        goto done;
    }

#if !defined(NO_TLS) && (!defined(NO_WOLFSSL_SERVER) || !defined(NO_CERTS))
    wb_supported_hash_sig_algo(&f);
#endif
#if (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
     defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)) && !defined(WOLFSSL_NO_TLS12)
#ifndef NO_WOLFSSL_SERVER
    wb_get_ctx_ocsp_lock(&f);
    wb_build_cert_status_cb(&f);
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_send_certificate_status(&f)) {
        puts("internal null-guard white-box: certificate status arguments failed");
        failed = 1;
    }
#endif
#endif
#endif
#ifndef NO_SESSION_CACHE
    wb_invalidate_session(&f);
#endif
#if defined(WOLFSSL_DTLS) && defined(WOLFSSL_DTLS_CID) && \
    defined(WOLFSSL_DTLS13)
    wb_dtls_record_is_newest(&f);
#endif
#if !defined(WOLFSSL_NO_CLIENT_AUTH) && \
           ((defined(WOLFSSL_SM2) && defined(WOLFSSL_SM3)) || \
            (defined(HAVE_ED25519) && !defined(NO_ED25519_CLIENT_AUTH)) || \
            (defined(HAVE_ED448) && !defined(NO_ED448_CLIENT_AUTH)))
    wb_free_cached_handshake_messages(&f);
#endif
    wb_parse_cipher_list(&f);
    wb_send_handshake_msg(&f);
#if !defined(NO_CERTS)
    wb_decode_private_key(&f);
#endif
#if !defined(NO_WOLFSSL_SERVER) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_TICKET_HAVE_ID)
    wb_get_real_session_id(&f);
#endif

#if !defined(NO_DH) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (!wb_copy_dh_params(&f)) {
        puts("internal null-guard white-box: DH parameter copy failed");
        failed = 1;
    }
#endif

#ifndef NO_WOLFSSL_CLIENT
    if (wb_client_versions(&f) || wb_session_id_match(&f)) {
        puts("client version or session ID check failed");
        failed = 1;
    }
#endif
#if defined(WOLFSSL_CHAIN_VERIFY_CB) && defined(HAVE_CERTIFICATE_STATUS_REQUEST)
    if (wb_chain_stapling_policy(&f)) {
        puts("chain verification stapling policy check failed");
        failed = 1;
    }
#endif
#if defined(WOLFSSL_CHAIN_VERIFY_CB) && defined(HAVE_RPK)
    if (wb_chain_cert_types(&f)) {
        puts("chain verification certificate type check failed");
        failed = 1;
    }
#endif
#if defined(HAVE_ECC) && defined(WOLFSSL_TLS13) && !defined(NO_CERTS)
    if (wb_cert_signature_schemes(&f)) {
        puts("certificate signature scheme check failed");
        failed = 1;
    }
#endif
#if !defined(NO_PSK) && !defined(NO_WOLFSSL_SERVER)
    if (wb_psk_key_lengths()) {
        puts("server PSK key length check failed");
        failed = 1;
    }
#endif
#ifndef NO_WOLFSSL_SERVER
    if (wb_suite_intersection(&f)) {
        puts("cipher suite intersection failed");
        failed = 1;
    }
#endif
    if (wb_protocol_classifiers(&f)) {
        puts("internal null-guard white-box: protocol classification failed");
        failed = 1;
    }
    if (wb_fatal_alert_errors(&f)) {
        puts("internal null-guard white-box: fatal alert error check failed");
        failed = 1;
    }
#if !defined(NO_RSA) && defined(WC_RSA_PSS) && !defined(NO_SHA256) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#ifndef NO_CERTS
    if (wb_rsa_pss_selection(&f)) {
        puts("RSA-PSS signing key selection failed");
        failed = 1;
    }
    if (wb_client_hash_selection(&f)) {
        puts("TLS client signature hash selection failed");
        failed = 1;
    }
#endif
    if (wb_rsa_pss_scheme_encoding() || wb_rsa_pss_constraints(&f)) {
        puts("internal null-guard white-box: RSA-PSS constraint check failed");
        failed = 1;
    }
#endif
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_handshake_hash_copy(&f)) {
        puts("internal null-guard white-box: handshake hash copy failed");
        failed = 1;
    }
#endif
#ifdef WOLFSSL_DTLS
    if (wb_replay_rollover() || wb_replay_windows(&f) ||
            wb_dtls_retire_flight(&f)) {
        puts("DTLS replay window or flight retention failed");
        failed = 1;
    }
#ifdef HAVE_SECURE_RENEGOTIATION
    if (wb_renegotiation_epochs(&f)) {
        puts("DTLS renegotiation epoch check failed");
        failed = 1;
    }
#endif
#if defined(WOLFSSL_DTLS_MTU) && defined(HAVE_MAX_FRAGMENT)
    if (wb_plaintext_limits(&f)) {
        puts("unexpected DTLS plaintext limit");
        failed = 1;
    }
#endif
#ifdef WB_DTLS_POOL_FAULTS
#ifdef WB_POOL_MUTEX
    {
        WOLFSSL_CTX* ctx;
        wb_fail_pool_mutex = 1;
        ctx = wolfSSL_CTX_new(wolfSSLv23_server_method());
        wb_fail_pool_mutex = 0;
        if (ctx != NULL)
            failed = 1;
        wolfSSL_CTX_free(ctx);
        ctx = wolfSSL_CTX_new(wolfSSLv23_server_method());
        if (ctx == NULL)
            failed = 1;
        wolfSSL_CTX_free(ctx);
    }
#endif
    if (wb_pool_capacity() || wb_pool_growth() || wb_pool_storage()) {
        puts("DTLS fragment pool checks failed");
        failed = 1;
    }
#endif
    if (wb_fragment_orders() || wb_fragment_recovery() ||
        wb_fragment_metadata() || wb_retransmit_triggers(&f) ||
        wb_dtls_drop_policy(&f)) {
        puts("DTLS fragment or retransmission policy check failed");
        failed = 1;
    }
    if (wb_dtls_message_list() || wb_dtls_prev_sequence_limit(&f)) {
        puts("internal null-guard white-box: DTLS message bookkeeping failed");
        failed = 1;
    }
#endif
#if !defined(NO_DH) && defined(HAVE_FFDHE_2048) && \
    (!defined(NO_CERTS) || !defined(NO_PSK)) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_dh_key_exchange(&f)) {
        puts("internal null-guard white-box: DH key exchange check failed");
        failed = 1;
    }
#endif
#if defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_ecc_verify_digest_limits(&f)) {
        puts("internal null-guard white-box: ECC digest limit check failed");
        failed = 1;
    }
#endif
#if defined(HAVE_ECC) && \
    (defined(HAVE_CURVE25519) || defined(HAVE_CURVE448)) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    if (wb_curve_key_cleanup()) {
        puts("internal null-guard white-box: curve key cleanup failed");
        failed = 1;
    }
#endif
#if !defined(NO_CERTS) && !defined(WOLFSSL_SESSION_EXPORT)
    if (wb_suite_credentials(&f)) {
        puts("internal null-guard white-box: suite credential check failed");
        failed = 1;
    }
#endif
#if !defined(NO_CERTS) && (defined(HAVE_SNI) || defined(WOLFSSL_CERT_SETUP_CB))
    if (wb_context_credential_ownership(&f)) {
        puts("internal null-guard white-box: context ownership check failed");
        failed = 1;
    }
#endif
    if (wb_allocate_suites(&f)) {
        puts("internal null-guard white-box: suite allocation failed");
        failed = 1;
    }
#if !defined(NO_RSA) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_key_lifecycle(&f)) {
        puts("internal null-guard white-box: key lifecycle check failed");
        failed = 1;
    }
#endif

#if !defined(NO_WOLFSSL_CLIENT) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    (!defined(NO_DH) || !defined(NO_RSA)) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_missing_exchange_keys(&f)) {
        puts("internal null-guard white-box: unexpected exchange key result");
        failed = 1;
    }
#endif

#ifdef WB_CLIENT_PSK_FLIGHT
    if (wb_client_psk_flight()) {
        puts("internal null-guard white-box: unexpected PSK flight result");
        failed = 1;
    }
#endif
#ifdef WB_TICKET_SIZE
    if (wb_ticket_size()) {
        puts("internal null-guard white-box: unexpected ticket allocation");
        failed = 1;
    }
#endif
    printf("internal null-guard white-box: %d static-guard calls\n", g_calls);

done:
    /* XFREE, not the wolfSSL_*_free family: nothing here was constructed. */
    XFREE(f.suites, NULL, DYNAMIC_TYPE_SUITES);
    XFREE(f.arrays, NULL, DYNAMIC_TYPE_ARRAYS);
    XFREE(f.session, NULL, DYNAMIC_TYPE_SESSION);
    XFREE(f.cm, NULL, DYNAMIC_TYPE_CERT_MANAGER);
    XFREE(f.ctx, NULL, DYNAMIC_TYPE_CTX);
    XFREE(f.ssl, NULL, DYNAMIC_TYPE_SSL);
    wolfSSL_Cleanup();
    return failed;
}

#else

int main(void)
{
    printf("internal null-guard white-box: skipped (TLS 1.2 not built)\n");
    return 0;
}

#endif
