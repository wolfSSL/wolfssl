/* test_internal_certerror_whitebox.c -- MC/DC white-box driver for the
 * certificate error-classification decisions in src/internal.c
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

/* Error propagation is the largest uncovered category in internal.c, and most
 * of it needs the failing value to be produced by something upstream. These
 * two functions are the exception: they CLASSIFY an error that is handed to
 * them, so the failing value is an argument, and every arm is reachable by
 * calling them with the code that arm names.
 *
 * DoCertFatalAlert maps a verification failure onto the alert a peer is sent.
 * A handshake produces one failure at a time and most of them not at all --
 * a test would need an expired certificate, then a path-length-invalid one,
 * then a revoked one, each with its own chain -- so the arms are mutually
 * exclusive per run and never pair. Passing the codes directly covers the
 * whole map, and the mapping is security-relevant: it decides what a peer
 * learns about why it was rejected.
 *
 * ProcessPeerCertCheckKey enforces the minimum key size per algorithm. The
 * minimums are configuration fixed for the life of a connection and the
 * negative sentinel is never set by a working configuration, so both operands
 * of each guard are constant in any real run.
 *
 * Neither needs fault injection, a certificate chain, or a peer -- only a
 * zeroed WOLFSSL and, for the key check, a DecodedCert filled in by hand.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 */

#include <wolfssl/options.h>

#include <wolfssl/internal.h>
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_CERTS) && \
    !defined(NO_ASN) && !defined(NO_RSA) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(ALLOW_INVALID_CERTSIGN) && !defined(AllocDer)
#define WB_CHAIN_USAGE
static int wb_usage_row;
enum { WB_DER_NORMAL, WB_DER_FAILED, WB_DER_EMPTY };
static int wb_der_error;

/* Preserve the parsed CA and its public key. Vary only the decoded
 * metadata consulted before promoting the CA to a chain signer. */
static int wb_parse_ca(DecodedCert* cert, int type, int verify,
    WOLFSSL_CERT_MANAGER* cm, Signer* extra)
{
    int ret = ParseCertEx(cert, type, verify, cm, extra);
    if (ret == 0 && wb_usage_row != 0) {
        cert->selfSigned = wb_usage_row == 2;
        cert->extKeyUsageSet = wb_usage_row != 3;
        cert->extKeyUsage = wb_usage_row == 4 ? KEYUSE_KEY_CERT_SIGN : 0;
    }
    return ret;
}
#define ParseCertEx wb_parse_ca
#define AllocDer(out, len, type, heap) \
    (wb_der_error == WB_DER_FAILED ? MEMORY_E : \
     wb_der_error == WB_DER_EMPTY ? (*(out) = NULL, 0) : \
     AllocDer(out, len, type, heap))
#endif
#include <src/internal.c>
#ifdef WB_CHAIN_USAGE
#undef ParseCertEx
#undef AllocDer
#endif

#include "mcdc_fault_alloc.h"
#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_CERTS)

#ifndef USE_CERT_BUFFERS_2048
    #define USE_CERT_BUFFERS_2048
#endif
#include <wolfssl/certs_test.h>

#if defined(WB_CHAIN_USAGE) && defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_SMALL_CERT_VERIFY) && \
    !defined(NO_SHA256) && !defined(WOLFSSL_ASYNC_CERT_YIELD)
#define WB_PENDING_ISSUERS
/* The multi-staple path holds intermediates until their status is known.
 * Check admission, key-usage rejection and allocation failure with the
 * same chain, then repeat with peer verification disabled. */
static int wb_pending_issuers(void)
{
    static const char* const files[] = {
        "certs/intermediate/server-int-cert.der",
        "certs/intermediate/ca-int2-cert.der",
        "certs/intermediate/ca-int-cert.der"
    };
    static const int expected[] = {
        0, WC_NO_ERR_TRACE(NOT_CA_ERROR), WC_NO_ERR_TRACE(MEMORY_E), 0
    };
    byte msg[8192];
    word32 used = OPAQUE24_LEN;
    size_t i;
    int failed = 0;
    for (i = 0; i < XELEM_CNT(files); ++i) {
        byte* der = NULL;
        size_t sz = 0;
        if (wc_FileLoad(files[i], &der, &sz, NULL) != 0)
            return 1;
        if (sz + OPAQUE24_LEN > sizeof(msg) - used) {
            XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            return 1;
        }
        c32to24((word32)sz, msg + used);
        used += OPAQUE24_LEN;
        XMEMCPY(msg + used, der, sz);
        used += (word32)sz;
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
    c32to24(used - OPAQUE24_LEN, msg);
    for (i = 0; i < XELEM_CNT(expected); ++i) {
        WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
        WOLFSSL* ssl = NULL;
        word32 idx = 0;
        int ret;
        if (ctx == NULL || wolfSSL_CTX_load_verify_buffer(ctx,
                ca_cert_der_2048, sizeof_ca_cert_der_2048,
                WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
                (ssl = wolfSSL_new(ctx)) == NULL ||
                wolfSSL_UseOCSPStaplingV2(ssl, WOLFSSL_CSR2_OCSP_MULTI, 0)
                    != WOLFSSL_SUCCESS) {
            wolfSSL_free(ssl);
            wolfSSL_CTX_free(ctx);
            return 1;
        }
        ssl->status_request_v2 = WOLFSSL_CSR2_OCSP_MULTI;
        wolfSSL_set_verify(ssl, i == 3 ? WOLFSSL_VERIFY_NONE :
                                         WOLFSSL_VERIFY_PEER, NULL);
        wb_usage_row = i == 1;
        wb_der_error = i == 2;
        ret = ProcessPeerCerts(ssl, msg, &idx, used);
        wb_usage_row = wb_der_error = 0;
        if (ret != expected[i] || (ret == 0 && idx != used)) {
            printf("pending issuer row %u returned %d\n", (unsigned)i, ret);
            failed = 1;
        }
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
    }
    return failed;
}
#endif

static int g_checks;

/* ------------------------------------------------------ DoCertFatalAlert */

static void wb_cert_fatal_alert(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
{
    /* Every code the function discriminates on, plus two it does not, so the
     * default arm has its own vector. */
    static const int kCodes[] = {
        0,
        ASN_AFTER_DATE_E, ASN_BEFORE_DATE_E,
        ASN_NO_SIGNER_E, ASN_PATHLEN_INV_E, ASN_PATHLEN_SIZE_E,
#ifdef HAVE_RPK
        RPK_UNTRUSTED_E, UNSUPPORTED_CERTIFICATE,
#endif
#ifdef OPENSSL_EXTRA
        CRL_CERT_REVOKED,
#endif
        NO_PEER_CERT,
        ASN_SIG_CONFIRM_E, BUFFER_E, MEMORY_E
    };
    size_t i;
    int tls13;

    /* ssl == NULL is the first operand; ret == 0 the second. */
    DoCertFatalAlert(NULL, ASN_NO_SIGNER_E);
    g_checks++;

    /* NO_PEER_CERT branches again on tls1_3, so both settings are swept. */
    for (tls13 = 0; tls13 < 2; tls13++) {
        for (i = 0; i < sizeof(kCodes) / sizeof(kCodes[0]); i++) {
            XMEMSET(ssl, 0, sizeof(*ssl));
            ssl->ctx = ctx;
            ssl->version.major = SSLv3_MAJOR;
            ssl->version.minor = tls13 ? TLSv1_3_MINOR : TLSv1_2_MINOR;
            ssl->options.side = WOLFSSL_CLIENT_END;
            ssl->options.tls1_3 = (byte)tls13;
            /* no CBIOSend: DoCertFatalAlert records the alert reason on the
             * ssl rather than writing it, so nothing is transmitted here */
            DoCertFatalAlert(ssl, kCodes[i]);
            g_checks++;
        }
    }
}

/* ----------------------------------------------- ProcessPeerCertCheckKey */

static void wb_check_key_size(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
{
    /* One entry per key algorithm the switch names, so each arm is entered. */
    static const int kOids[] = {
#ifndef NO_RSA
        RSAk,
    #ifdef WC_RSA_PSS
        RSAPSSk,
    #endif
#endif
#ifdef HAVE_ECC
        ECDSAk,
#endif
#ifdef HAVE_ED25519
        ED25519k,
#endif
#ifdef HAVE_ED448
        ED448k,
#endif
        0   /* an OID the switch does not name: the default arm */
    };
    /* The size relative to the configured minimum, and the negative sentinel
     * that a working configuration never sets. */
    static const int kMins[] = { -1, 0, 1024, 4096 };
    ProcPeerCertArgs args;
    DecodedCert dCert;
    size_t o, m;
    int verifyNone;

    for (verifyNone = 0; verifyNone < 2; verifyNone++) {
        for (o = 0; o < sizeof(kOids) / sizeof(kOids[0]); o++) {
            for (m = 0; m < sizeof(kMins) / sizeof(kMins[0]); m++) {
                XMEMSET(ssl, 0, sizeof(*ssl));
                XMEMSET(&args, 0, sizeof(args));
                XMEMSET(&dCert, 0, sizeof(dCert));
                ssl->ctx = ctx;
                ssl->options.verifyNone = (byte)verifyNone;
                /* every minimum set together: the switch picks one arm, and
                 * the arm it picks reads its own field */
                ssl->options.minRsaKeySz = kMins[m];
                ssl->options.minEccKeySz = kMins[m];
                dCert.keyOID = kOids[o];
                dCert.pubKeySize = 2048;
                args.dCert = &dCert;
                (void)ProcessPeerCertCheckKey(ssl, &args);
                g_checks++;
            }
        }
    }
}

#if !defined(NO_ASN) && !defined(NO_RSA) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
static int wb_chain_signers(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    buffer ca, leaf, noncert;
    size_t leafSz = 0;
    Signer* retained;
    Signer candidate;
    byte differentKey[2] = { 1, 2 };
    int failed = 1;

    if (ssl == NULL)
        return 1;
    leaf.buffer = NULL;
    if (wc_FileLoad("certs/intermediate/server-int-cert.der", &leaf.buffer,
            &leafSz, ssl->heap) != 0)
        goto done;
    leaf.length = (word32)leafSz;
    ca.buffer = (byte*)ca_cert_der_2048;
    ca.length = sizeof_ca_cert_der_2048;
#ifdef WB_CHAIN_USAGE
    {
        int row;
        for (row = 1; row <= 6; ++row) {
            Signer* signer = NULL;
            int created;
            int ret;

            /* The last two rows distinguish an allocator error from a
             * successful return with no buffer. Neither installs a signer. */
            wb_usage_row = row > 4 ? 4 : row;
            wb_der_error = row == 6 ? WB_DER_EMPTY :
                          (row == 5 ? WB_DER_FAILED : WB_DER_NORMAL);
            ret = ProcessPeerCertMakeChainSigner(ssl, &ca, WOLFSSL_TEMP_CA,
                                                  &signer);
            wb_usage_row = wb_der_error = 0;
            created = signer != NULL;
            if (created)
                wc_local_FreeSigner(signer, SSL_CM(ssl)->heap);
            if (ret != (row == 1 ? WC_NO_ERR_TRACE(NOT_CA_ERROR) :
                       (row == 5 ? WC_NO_ERR_TRACE(MEMORY_E) : 0)) ||
                created != (row > 1 && row <= 4))
                goto done;
        }
    }
#endif
    noncert.buffer = (byte*)client_key_der_2048;
    noncert.length = sizeof_client_key_der_2048;

    if (ProcessPeerCertAddWaivedCA(ssl, &noncert) >= 0 ||
        ProcessPeerCertAddWaivedCA(ssl, &leaf) != 0 || ssl->waivedCAs != NULL ||
        ProcessPeerCertAddWaivedCA(ssl, &ca) != 0)
        goto done;
    retained = ssl->waivedCAs;
    if (retained == NULL || retained->publicKey == NULL ||
        retained->pubKeySize < 2 || retained->next != NULL ||
        ProcessPeerCertAddWaivedCA(ssl, &ca) != 0 ||
        ssl->waivedCAs != retained || retained->next != NULL)
        goto done;

    /* Reuse the parsed signer as the reference for each comparison. */
    candidate = *retained;
    if (!ProcessPeerCertIsDupWaivedCA(ssl, &candidate))
        goto done;
    candidate.subjectNameHash[0] ^= 1;
    if (ProcessPeerCertIsDupWaivedCA(ssl, &candidate))
        goto done;
    candidate = *retained;
    candidate.pubKeySize--;
    if (ProcessPeerCertIsDupWaivedCA(ssl, &candidate))
        goto done;
    {
        Signer entry = *retained;
        entry.pubKeySize = candidate.pubKeySize = sizeof(differentKey);
        differentKey[0] = (byte)(entry.publicKey[0] ^ 1);
        candidate.publicKey = differentKey;
        ssl->waivedCAs = &entry;
        failed = ProcessPeerCertIsDupWaivedCA(ssl, &candidate);
        entry.publicKey = NULL;
        failed |= ProcessPeerCertIsDupWaivedCA(ssl, &candidate);
        ssl->waivedCAs = retained;
        if (failed)
            goto done;
    }

#ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
    failed = 1;
    if (ProcessPeerCertAddPendingCA(ssl, &noncert) >= 0 ||
        ProcessPeerCertAddPendingCA(ssl, &leaf) != 0 ||
        ProcessPeerCertAddPendingCA(ssl, &ca) !=
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
        TLSX_UseCertificateStatusRequestV2(&ssl->extensions,
            WOLFSSL_CSR2_OCSP_MULTI, 0, ssl->heap, ssl->devId) !=
            WOLFSSL_SUCCESS ||
        ProcessPeerCertAddPendingCA(ssl, &ca) != 0 ||
        TLSX_CSR2_GetPendingSigners(ssl->extensions) == NULL ||
        TLSX_CSR2_ClearPendingCA(ssl) != 0 ||
        TLSX_CSR2_GetPendingSigners(ssl->extensions) != NULL ||
        ssl->waivedCAs != retained)
        goto done;
#endif
    failed = 0;
done:
    XFREE(leaf.buffer, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl);
    return failed;
}
#endif

#ifndef NO_WOLFSSL_CLIENT
#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_SERVER)
static int wb_cert_want_write(WOLFSSL* ssl, char* buf, int size, void* ctx)
{
    (void)ssl;
    (void)buf;
    (void)size;
    (void)ctx;
    return WOLFSSL_CBIO_ERR_WANT_WRITE;
}

/* A chain alone must not be copied when an application supplies an empty
 * leaf buffer. Stop at the first write and check the queued bytes. */
static int wb_empty_leaf(WOLFSSL_CTX* ctx)
{
    byte data[] = { 0x30, 0x00 };
    byte issuer[] = { 0, 0, 2, 0x30, 0x00 };
    DerBuffer leaf, chain;
    int row;

    XMEMSET(&leaf, 0, sizeof(leaf));
    XMEMSET(&chain, 0, sizeof(chain));
    leaf.buffer = data;
    chain.buffer = issuer;
    chain.length = sizeof(issuer);
    for (row = 0; row < 2; ++row) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int failed;
        word32 hdr = RECORD_HEADER_SZ + HANDSHAKE_HEADER_SZ;
        word32 expected = hdr + CERT_HEADER_SZ;
        if (row)
            expected += CERT_HEADER_SZ + sizeof(data) + sizeof(issuer);

        if (ssl == NULL)
            return 1;
        ssl->version = MakeTLSv1_2();
        ssl->options.tls1_3 = 0;
        ssl->options.groupMessages = 0;
        ssl->CBIOSend = wb_cert_want_write;
        ssl->options.sendVerify = SEND_CERT;
        leaf.length = row ? sizeof(data) : 0;
        ssl->buffers.certificate = &leaf;
        ssl->buffers.certChain = &chain;
        failed = SendCertificate(ssl) != WC_NO_ERR_TRACE(WANT_WRITE) ||
            ssl->buffers.outputBuffer.length != expected ||
            (row && XMEMCMP(ssl->buffers.outputBuffer.buffer +
                expected - sizeof(issuer), issuer, sizeof(issuer)) != 0);
        ssl->buffers.certificate = NULL;
        ssl->buffers.certChain = NULL;
        wolfSSL_free(ssl);
        if (failed)
            return 1;
    }
    return 0;
}

/* No certificate was installed. Both certificate formats must report the
 * missing buffer, and anonymous handshakes must omit CertificateRequest. */
static int wb_cert_selection(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    int failed = 0;
    if (ssl == NULL)
        return 1;
    ssl->version = MakeTLSv1_2();
    ssl->options.tls1_3 = 0;
    ssl->options.groupMessages = 1;
    ssl->options.side = WOLFSSL_SERVER_END;
#ifdef HAVE_RPK
    {
        int i;
        for (i = 0; i < 4; i++) {
            byte type = (i & 1) ? WOLFSSL_CERT_TYPE_RPK :
                                  WOLFSSL_CERT_TYPE_X509;
            ssl->options.side = i < 2 ? WOLFSSL_CLIENT_END : WOLFSSL_SERVER_END;
            ssl->options.rpkState.sending_ServerCertTypeCnt = 1;
            ssl->options.rpkState.sending_ClientCertTypeCnt = 1;
            ssl->options.rpkState.sending_ServerCertTypes[0] = type;
            ssl->options.rpkState.sending_ClientCertTypes[0] = type;
            if (SendCertificate(ssl) != WC_NO_ERR_TRACE(BUFFER_ERROR))
                failed = 1;
        }
    }
#endif
    ssl->options.usingAnon_cipher = 1;
    if (SendCertificateRequest(ssl) != 0 || ssl->buffers.outputBuffer.length)
        failed = 1;
    ssl->options.usingAnon_cipher = 0;
    if (SendCertificateRequest(ssl) != 0 || !ssl->buffers.outputBuffer.length)
        failed = 1;
    ssl->options.side = WOLFSSL_CLIENT_END;
    wolfSSL_free(ssl);
    return failed;
}
#endif

#if defined(HAVE_CRL) && (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2))
static int wb_accept_crl;
static int wb_verify_calls;
static int wb_crl_cb(int ok, WOLFSSL_X509_STORE_CTX* store)
{
    (void)store;
    wb_verify_calls++;
    return ok || wb_accept_crl;
}

/* Preserve the held CRL verdict on rejection. A store allocation failure
 * while reporting it is a separate error that must be propagated. */
static int wb_held_crl(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    ProcPeerCertArgs args;
    int held = WC_NO_ERR_TRACE(CRL_MISSING);
    int failed = 0;
    int ret;
    if (ssl == NULL)
        return 1;
    wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, wb_crl_cb);
    /* The connection callback only receives a successful leaf when
     * requested by policy. A manager-only call has no connection callback. */
    wb_verify_calls = 0;
    XMEMSET(&args, 0, sizeof(args));
    if (DoVerifyCallback(ctx->cm, NULL, 0, &args) != 0 || wb_verify_calls)
        failed = 1;
    if (DoVerifyCallback(ctx->cm, ssl, 0, &args) != 0)
        failed = 1;
#ifdef WOLFSSL_ALWAYS_VERIFY_CB
    if (wb_verify_calls != 1)
        failed = 1;
#else
    if (wb_verify_calls != 0)
        failed = 1;
#endif
    XMEMSET(&args, 0, sizeof(args));
    wb_accept_crl = 0;
    ret = DoVerifyCallbackHeldCrl(ssl, &args, 0, &held);
    if (ret != 0 || args.verifyErr || held != WC_NO_ERR_TRACE(CRL_MISSING))
        failed = 1;
    XMEMSET(&args, 0, sizeof(args));
    wb_accept_crl = 1;
    ret = DoVerifyCallbackHeldCrl(ssl, &args, 0, &held);
    if (ret != 0 || args.verifyErr || held != 0)
        failed = 1;
#ifndef MCDC_FA_UNAVAILABLE
    held = WC_NO_ERR_TRACE(CRL_MISSING);
    mcdc_fa_install();
    mcdc_fa_arm_only(1);
    ret = DoVerifyCallbackHeldCrl(ssl, &args, 0, &held);
    mcdc_fa_disarm();
    mcdc_fa_restore();
    if (ret != WC_NO_ERR_TRACE(MEMORY_E))
        failed = 1;
#endif
    wolfSSL_free(ssl);
    return failed;
}
#endif

#if defined(HAVE_RPK) && !defined(NO_RSA) && !defined(NO_ASN) && \
    !defined(WOLFSSL_SMALL_CERT_VERIFY)
/* Compare the negotiated certificate type to the parsed object. A chain
 * callback accepts a certificate but cannot consume a raw public key. */
static int wb_peer_format(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    ProcPeerCertArgs args;
    DecodedCert cert;
    buffer inputs[2];
    int row, ret;
    int failed = 0;
    if (ssl == NULL)
        return 1;
    for (row = 0; row < 6; row++) {
        int rpk = row & 1;
        int raw = row == 2 || row == 3;
        int bad = row >= 4;

        XMEMSET(&args, 0, sizeof(args));
        inputs[0].buffer = raw ? (byte*)client_keypub_der_2048 :
                                 (byte*)client_cert_der_2048;
        inputs[0].length = bad ? 1 : (raw ? sizeof_client_keypub_der_2048 :
                                            sizeof_client_cert_der_2048);
        inputs[1] = inputs[0];
        args.certs = inputs;
        args.dCert = &cert;
        args.totalCerts = args.count = 1;
        ssl->options.rpkState.received_ServerCertTypeCnt = 1;
        ssl->options.rpkState.received_ServerCertTypes[0] = rpk ?
                WOLFSSL_CERT_TYPE_RPK : WOLFSSL_CERT_TYPE_X509;
#ifdef WOLFSSL_CHAIN_VERIFY_CB
        ret = CheckPeerCertsDecode(ssl, &args);
        if (bad ? ret >= 0 : ret != (raw ?
                WC_NO_ERR_TRACE(CHAIN_VERIFY_UNSUPPORTED_E) : 0))
            failed = 1;
#endif
        args.certIdx = row == 4;
        ret = ProcessPeerCertParse(ssl, &args, CERT_TYPE, NO_VERIFY, NULL,
                                   NULL);
        if (bad ? ret >= 0 : ret != (rpk != raw ?
                WC_NO_ERR_TRACE(UNSUPPORTED_CERTIFICATE) : 0))
            failed = 1;
#ifdef KEEP_PEER_CERT
        if (args.leafDecodeErr != (bad && args.certIdx == 0))
            failed = 1;
#endif
        if (args.dCertInit)
            FreeDecodedCert(&cert);
        if (failed) {
            printf("peer format row %d returned %d\n", row, ret);
            break;
        }
    }
    wolfSSL_free(ssl);
    return failed;
}
#endif

static int wb_verify_context(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    ProcPeerCertArgs args;
    DecodedCert cert;
    char cn[ASN_NAME_MAX + 1];
    size_t i;
    int failed = 0;
    static const struct {
        byte initialized, decoded, named;
        int nameLen;
        byte useSession, discard;
    } cases[] = {
        { 1, 1, 1, 1, 0, 1 }, { 0, 1, 1, 1, 0, 1 },
        { 1, 0, 1, 1, 0, 1 }, { 1, 1, 0, 1, 0, 1 },
        { 1, 1, 1, ASN_NAME_MAX, 0, 1 },
        { 1, 1, 1, 0, 1, 1 }, { 1, 1, 1, 0, 1, 0 }
    };
    static const int errors[] = {
        WC_NO_ERR_TRACE(CRL_MISSING), WC_NO_ERR_TRACE(CRL_CERT_REVOKED),
        WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR), WC_NO_ERR_TRACE(ASN_NO_SIGNER_E)
    };

    if (ssl == NULL)
        return 1;
    XMEMSET(&cert, 0, sizeof(cert));
    XMEMSET(cn, 'a', sizeof(cn));
    for (i = 0; i < XELEM_CNT(cases); i++) {
        WOLFSSL_X509_STORE_CTX* store = NULL;
        WOLFSSL_X509* owned = NULL;
        WOLFSSL* connection = cases[i].useSession ? ssl : NULL;
        int expected = cases[i].initialized && cases[i].decoded &&
            cases[i].named ? cases[i].nameLen : 0;
        if (expected >= ASN_NAME_MAX)
            expected = ASN_NAME_MAX - 1;
        XMEMSET(&args, 0, sizeof(args));
        args.certIdx = 1;
        args.dCertInit = cases[i].initialized;
        args.dCert = cases[i].decoded ? &cert : NULL;
        cert.subjectCN = cases[i].named ? cn : NULL;
        cert.subjectCNLen = cases[i].nameLen;
        if (SetupStoreCtxCallback(&store, connection, ctx->cm, &args, 0,
                ssl->heap, &owned) != 0) {
            failed = 1;
            break;
        }
        if (store->error_depth != 1 || store->domain == NULL ||
            (int)XSTRLEN(store->domain) != expected ||
            XMEMCMP(store->domain, cn, (size_t)expected) != 0)
            failed = 1;
        store->discardSessionCerts = cases[i].discard;
#ifdef SESSION_CERTS
        if (connection != NULL)
            ssl->session->chain.count = 1;
#endif
        CleanupStoreCtxCallback(store, connection, ssl->heap, owned);
#ifdef SESSION_CERTS
        if (connection != NULL) {
            if (ssl->session->chain.count != (cases[i].discard ? 0 : 1))
                failed = 1;
            ssl->session->chain.count = 0;
        }
#endif
    }
    for (i = 0; i < XELEM_CNT(errors); i++) {
        ssl->options.verifyNone = 0;
        if (CrlErrWaived(ssl, errors[i]) != 0)
            failed = 1;
        ssl->options.verifyNone = 1;
        if (CrlErrWaived(ssl, errors[i]) != (i < 3))
            failed = 1;
    }
#ifdef HAVE_PK_CALLBACKS
    {
        SignatureCtx sig;
        XMEMSET(&sig, 0, sizeof(sig));
        if (InitSigPkCb(NULL, &sig) != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
            InitSigPkCb(ssl, NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
            InitSigPkCb(ssl, &sig) != 0)
            failed = 1;
    }
#endif
    wolfSSL_free(ssl);
    return failed;
}
#endif

#if defined(KEEP_PEER_CERT) || defined(SESSION_CERTS)
static int wb_retained_certificate(void)
{
    WOLFSSL_X509 x509;
    DecodedCert cert;
    static const byte encoded[] = { ASN_SEQUENCE | ASN_CONSTRUCTED, 0 };
    char cn[ASN_NAME_MAX];
    size_t i;
    char* saved;
    int failed = 1;
    static const struct {
        int cnSize, useName, useSource, sourceSize;
    } cases[] = {
        { 1, 1, 1, sizeof(encoded) }, { 1, 0, 1, sizeof(encoded) },
        { ASN_NAME_MAX - 1, 1, 0, sizeof(encoded) },
        { ASN_NAME_MAX, 1, 1, 0 }
    };

    XMEMSET(cn, 'a', sizeof(cn));
    XMEMSET(&cert, 0, sizeof(cert));
    InitX509(&x509, 0, NULL);
    if (CopyDecodedToX509(NULL, &cert) != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        CopyDecodedToX509(&x509, NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        goto done;
    cert.subjectCNLen = -1;
    if (CopyDecodedToX509(&x509, &cert) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        goto done;
    cert.subjectCNLen = 0;
    saved = x509.issuer.name;
    x509.issuer.name = NULL;
    failed = CopyDecodedToX509(&x509, &cert) != WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    x509.issuer.name = saved;
    saved = x509.subject.name;
    x509.subject.name = NULL;
    failed |= CopyDecodedToX509(&x509, &cert) != WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    x509.subject.name = saved;
    if (failed)
        goto done;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        int expectedCN = cases[i].useName && cases[i].cnSize < ASN_NAME_MAX ?
            cases[i].cnSize : 0;
        int expectedDer = cases[i].useSource && cases[i].sourceSize != 0;

        cert.subjectCN = cases[i].useName ? cn : NULL;
        cert.subjectCNLen = cases[i].cnSize;
        cert.source = cases[i].useSource ? encoded : NULL;
        cert.maxIdx = (word32)cases[i].sourceSize;
        cert.srcIdx = sizeof(encoded);
        if (CopyDecodedToX509(&x509, &cert) != 0 ||
            x509.version != cert.version + 1 ||
            XMEMCMP(x509.subjectCN, cn, (size_t)expectedCN) != 0 ||
            x509.subjectCN[expectedCN] != '\0' ||
            (x509.derCert != NULL) != expectedDer ||
            (expectedDer && (x509.derCert->length != sizeof(encoded) ||
                XMEMCMP(x509.derCert->buffer, encoded, sizeof(encoded)) != 0))) {
            failed = 1;
            goto done;
        }
        FreeX509(&x509);
        InitX509(&x509, 0, NULL);
    }
#ifndef NO_RSA
    {
        /* Retain only the first certificate from a concatenated DER input. */
        byte chain[sizeof(ca_cert_der_2048) + sizeof(client_cert_der_2048)];
        XMEMCPY(chain, ca_cert_der_2048, sizeof(ca_cert_der_2048));
        XMEMCPY(chain + sizeof(ca_cert_der_2048), client_cert_der_2048,
            sizeof(client_cert_der_2048));
        InitDecodedCert(&cert, chain, sizeof(ca_cert_der_2048), NULL);
        if (ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL) != 0) {
            failed = 1;
            FreeDecodedCert(&cert);
            goto done;
        }
#ifdef WOLFSSL_ASN_TEMPLATE
        /* The template parser records the object's end independently. */
        cert.maxIdx = sizeof(chain);
#endif
        if (CopyDecodedToX509(&x509, &cert) != 0 || !x509.isCa ||
            x509.derCert == NULL ||
            x509.derCert->length != sizeof(ca_cert_der_2048) ||
            XMEMCMP(x509.derCert->buffer, ca_cert_der_2048,
                sizeof(ca_cert_der_2048)) != 0)
            failed = 1;
        FreeDecodedCert(&cert);
    }
#endif
done:
    FreeX509(&x509);
    return failed;
}
#endif

/* ---------------------------------------------------------------- main */

int main(void)
{
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int failed = 1;

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal certerror white-box: wolfSSL_Init failed\n");
        goto done;
    }
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL) {
        printf("internal certerror white-box: CTX_new failed\n");
        goto done;
    }
    ssl = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL, DYNAMIC_TYPE_SSL);
    if (ssl == NULL) {
        printf("internal certerror white-box: out of memory\n");
        goto done;
    }

    wb_cert_fatal_alert(ssl, ctx);
    wb_check_key_size(ssl, ctx);
    failed = 0;
#ifndef NO_WOLFSSL_CLIENT
#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_WOLFSSL_SERVER)
    if (wb_empty_leaf(ctx) || wb_cert_selection(ctx)) {
        puts("unexpected certificate selection");
        failed = 1;
    }
#endif
#if defined(HAVE_CRL) && (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2))
    if (wb_held_crl(ctx)) {
        puts("unexpected held CRL result");
        failed = 1;
    }
#endif
#if defined(HAVE_RPK) && !defined(NO_RSA) && !defined(NO_ASN) && \
    !defined(WOLFSSL_SMALL_CERT_VERIFY)
    if (wb_peer_format(ctx))
        failed = 1;
#endif
    if (wb_verify_context(ctx)) {
        puts("internal certerror white-box: unexpected verify context");
        failed = 1;
    }
#endif
#if !defined(NO_ASN) && !defined(NO_RSA) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
#ifdef WB_PENDING_ISSUERS
    failed |= wb_pending_issuers();
#endif
    if (wb_chain_signers(ctx)) {
        puts("internal certerror white-box: unexpected retained chain signer");
        failed = 1;
    }
#endif
#if defined(KEEP_PEER_CERT) || defined(SESSION_CERTS)
    if (wb_retained_certificate()) {
        puts("internal certerror white-box: unexpected retained X509");
        failed = 1;
    }
#endif

    printf("internal certerror white-box: %d vectors driven\n", g_checks);

done:
    XFREE(ssl, NULL, DYNAMIC_TYPE_SSL);
    if (ctx != NULL)
        wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    return failed;
}

#else

int main(void)
{
    printf("internal certerror white-box: skipped (TLS/certs not built)\n");
    return 0;
}

#endif
