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

#include <src/internal.c>

#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_CERTS)

#ifndef USE_CERT_BUFFERS_2048
    #define USE_CERT_BUFFERS_2048
#endif
#include <wolfssl/certs_test.h>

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

static int wb_check_key_size(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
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
    /* RSAPublicKey with a one-byte modulus, so the RSA arm reads a size. */
    static const byte kRsaPub[] = {
        0x30, 0x06, 0x02, 0x01, 0x7f, 0x02, 0x01, 0x03
    };
    ProcPeerCertArgs args;
    DecodedCert dCert;
    size_t o, m;
    int verifyNone;
#if !defined(NO_RSA) || defined(HAVE_ECC)
    int ret;
#endif
    int failed = 0;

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
                dCert.publicKey = kRsaPub;
                dCert.pubKeySize = (word32)sizeof(kRsaPub);
            #ifdef HAVE_ECC
                dCert.pkCurveOID = ECC_SECP256R1_OID;
            #endif
                args.dCert = &dCert;
                (void)ProcessPeerCertCheckKey(ssl, &args);
                g_checks++;
            #ifndef NO_RSA
                /* A key the RSA decoder rejects reports the decode error. */
                dCert.pubKeySize = 1;
                ret = ProcessPeerCertCheckKey(ssl, &args);
                if (kOids[o] == RSAk && !verifyNone && (ret == 0 ||
                        ret == WC_NO_ERR_TRACE(RSA_KEY_SIZE_E))) {
                    failed = 1;
                }
                dCert.pubKeySize = (word32)sizeof(kRsaPub);
                g_checks++;
            #endif
            #ifdef HAVE_ECC
                /* A curve OID sum the build lacks skips the check. */
                dCert.pkCurveOID = 1;
                ret = ProcessPeerCertCheckKey(ssl, &args);
                if (kOids[o] == ECDSAk && ret != 0) {
                    failed = 1;
                }
                g_checks++;
            #endif
            #if defined(HAVE_ECC) && defined(WOLFSSL_CUSTOM_CURVES)
                /* An explicit curve, sized and then unsized, which skips. */
                dCert.pkCurveOID = 0;
                dCert.pkCurveSize = 32;
                (void)ProcessPeerCertCheckKey(ssl, &args);
                g_checks++;
                dCert.pkCurveSize = 0;
                ret = ProcessPeerCertCheckKey(ssl, &args);
                if (kOids[o] == ECDSAk && ret != 0) {
                    failed = 1;
                }
                g_checks++;
            #endif
            }
        }
    }
    return failed;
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
    noncert.buffer = (byte*)client_key_der_2048;
    noncert.length = sizeof_client_key_der_2048;

    if (ProcessPeerCertAddWaivedCA(ssl, &noncert, 0) >= 0 ||
        ProcessPeerCertAddWaivedCA(ssl, &leaf, 0) != 0 ||
        ssl->waivedCAs != NULL ||
        ProcessPeerCertAddWaivedCA(ssl, &ca, 0) != 0)
        goto done;
    retained = ssl->waivedCAs;
    if (retained == NULL || retained->publicKey == NULL ||
        retained->pubKeySize < 2 || retained->next != NULL ||
        ProcessPeerCertAddWaivedCA(ssl, &ca, 0) != 0 ||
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
    if (ProcessPeerCertAddPendingCA(ssl, &noncert, 0) >= 0 ||
        ProcessPeerCertAddPendingCA(ssl, &leaf, 0) != 0 ||
        ProcessPeerCertAddPendingCA(ssl, &ca, 0) !=
            WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
        TLSX_UseCertificateStatusRequestV2(&ssl->extensions,
            WOLFSSL_CSR2_OCSP_MULTI, 0, ssl->heap, ssl->devId) !=
            WOLFSSL_SUCCESS ||
        ProcessPeerCertAddPendingCA(ssl, &ca, 0) != 0 ||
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

#ifdef WOLFSSL_SYS_CA_CERTS
/* A chain signer takes its path length from the issuer its side may use: here
 * the waived copy of the root, not the manager's copy barred for clients. */
static int wb_chain_signer_side(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    WOLFSSL* ssl = NULL;
    Signer* root = NULL;
    Signer* s = NULL;
    buffer ca, inter;
    size_t interSz = 0;
    word32 row;
    int failed = 1;

    inter.buffer = NULL;
    if (ctx == NULL || wolfSSL_CTX_load_verify_buffer(ctx, ca_cert_der_2048,
            sizeof_ca_cert_der_2048, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS)
        goto done;
    for (row = 0; (root == NULL) && (row < CA_TABLE_SIZE); row++)
        root = ctx->cm->caTable[row];
    ssl = wolfSSL_new(ctx);
    if (root == NULL || ssl == NULL ||
        wc_FileLoad("certs/intermediate/ca-int-cert.der", &inter.buffer,
            &interSz, ssl->heap) != 0)
        goto done;
    inter.length = (word32)interSz;
    ca.buffer = (byte*)ca_cert_der_2048;
    ca.length = sizeof_ca_cert_der_2048;
    if (ProcessPeerCertAddWaivedCA(ssl, &ca, 0) != 0 || ssl->waivedCAs == NULL)
        goto done;
    ssl->waivedCAs->maxPathLen = 1;
    root->maxPathLen = 9;
    WOLFSSL_ATOMIC_STORE(root->sysCaNoSides,
        WOLFSSL_CA_CLIENT_SIDE | WOLFSSL_CA_NO_SIDE);
    if (ProcessPeerCertMakeChainSigner(ssl, &inter, WOLFSSL_TEMP_CA, 0,
            &s) != 0 || s == NULL || s->maxPathLen != 0)
        goto done;
    wc_local_FreeSigner(s, ctx->cm->heap);
    s = NULL;
    /* Once the manager's copy is usable, it is the one found. */
    WOLFSSL_ATOMIC_STORE(root->sysCaNoSides, 0);
    if (ProcessPeerCertMakeChainSigner(ssl, &inter, WOLFSSL_TEMP_CA, 0,
            &s) != 0 || s == NULL || s->maxPathLen == 0)
        goto done;
    failed = 0;
done:
    if (s != NULL)
        wc_local_FreeSigner(s, ctx->cm->heap);
    if (ssl != NULL)
        XFREE(inter.buffer, ssl->heap, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif
#endif

#ifndef NO_WOLFSSL_CLIENT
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
    failed = 0;
    if (wb_check_key_size(ssl, ctx)) {
        puts("internal certerror white-box: unexpected key size result");
        failed = 1;
    }
#ifndef NO_WOLFSSL_CLIENT
    if (wb_verify_context(ctx)) {
        puts("internal certerror white-box: unexpected verify context");
        failed = 1;
    }
#endif
#if !defined(NO_ASN) && !defined(NO_RSA) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
    if (wb_chain_signers(ctx)) {
        puts("internal certerror white-box: unexpected retained chain signer");
        failed = 1;
    }
#ifdef WOLFSSL_SYS_CA_CERTS
    if (wb_chain_signer_side()) {
        puts("internal certerror white-box: chain signer used a barred CA");
        failed = 1;
    }
#endif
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
