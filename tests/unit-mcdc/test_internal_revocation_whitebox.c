/* test_internal_revocation_whitebox.c -- MC/DC white-box driver for the leaf
 * revocation-check decisions in src/internal.c, using faked revocation
 * back ends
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

/* FAKING THE REVOCATION BACK ENDS.
 *
 * ProcessPeerCertLeafRevocation decides what a revocation answer MEANS. Its
 * guards discriminate between specific codes -- an explicit assertion that the
 * certificate is revoked, a responder that does not know it, a responder that
 * could not be reached, a certificate naming no responder, a lookup still in
 * flight, and the CRL equivalents. The difference between them is the
 * difference between failing a handshake and continuing it, which makes these
 * among the most security-relevant decisions in the file.
 *
 * They are unreachable from any test that owns only certificates: producing
 * the codes for real needs a responder that answers "unknown", then one that
 * times out, then one taken offline, then a certificate with no AIA extension
 * -- four separate deployments, one per vector.
 *
 * Since this translation unit #includes internal.c, the revocation entry
 * points it CALLS but does not DEFINE can be redirected to fakes with a
 * #define ahead of the include -- the idiom mcdc_fault_hash.h already uses for
 * wolfcrypt primitives. CheckCertOCSP_ex, CheckCertCRL and OcspNoUrlPolicy
 * live in ocsp.c and crl.c, so redirecting them rewrites only this driver's
 * copy of internal.c and leaves the library untouched.
 *
 * The answers are only half the input: the guards below them also read
 * ocspEnabled, crlEnabled, crlCheckAll, tls1_3, totalCerts and whether the
 * decoded certificate has a CA. Those are swept one at a time from both
 * saturated ends, crossed with the codes -- an earlier version of this driver
 * pinned them and left every guard that reads them constant.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 *   - Propagate fixture and assertion failures to the campaign runner.
 */

#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
#include <wolfssl/ocsp.h>
#include <wolfssl/crl.h>

#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_CERTS) && \
    (defined(HAVE_OCSP) || defined(HAVE_CRL))

/* ---- the fakes, and the code each is told to return ---------------------- */

static int g_ocspRet;       /* what the OCSP back end answers */
static int g_crlRet;        /* what the CRL back end answers  */
static int g_noUrlRet;      /* what the no-URL policy answers */
static int g_ocspCalls;
static int g_crlCalls;

#ifdef HAVE_OCSP
static int mcdc_CheckCertOCSP_ex(WOLFSSL_OCSP* ocsp, DecodedCert* cert,
                                 WOLFSSL* ssl)
{
    (void)ocsp; (void)cert; (void)ssl;
    g_ocspCalls++;
    return g_ocspRet;
}
static int mcdc_OcspNoUrlPolicy(WOLFSSL_CERT_MANAGER* cm)
{
    (void)cm;
    return g_noUrlRet;
}
#endif

#ifdef HAVE_CRL
static int mcdc_CheckCertCRL(WOLFSSL_CERT_MANAGER* cm, DecodedCert* cert,
        Signer* extraCa)
{
    (void)cm; (void)cert; (void)extraCa;
    g_crlCalls++;
    return g_crlRet;
}
/* The chain walk uses a different entry point, and it dereferences the Signer
 * chain it is handed. Faking it as well keeps the chain vectors from walking
 * a hand-built Signer, and makes the chain answer selectable like the leaf
 * answer. */
static int mcdc_CheckCertCRL_ex(WOLFSSL_CERT_MANAGER* cm, byte* issuerHash,
        byte* serial, int serialSz, byte* serialHash, const byte* extCrlInfo,
        int extCrlInfoSz, void* issuerName, Signer* extraCa)
{
    (void)cm; (void)issuerHash; (void)serial; (void)serialSz;
    (void)serialHash; (void)extCrlInfo; (void)extCrlInfoSz; (void)issuerName;
    (void)extraCa;
    g_crlCalls++;
    return g_crlRet;
}
#endif

#if !defined(NO_WOLFSSL_SERVER) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_OCSP) && defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)
#define WB_STATUS_MULTI
static int wb_status_calls;
static int wb_leaf_status;
static int wb_chain_status;

/* A responder with independent verdicts for the leaf and its issuer. */
static int wb_check_request(WOLFSSL_OCSP* ocsp, OcspRequest* req,
                            WOLFSSL_BUFFER_INFO* response, WOLFSSL* ssl)
{
    (void)ocsp;
    (void)ssl;
    if (req == NULL || response == NULL)
        return BAD_FUNC_ARG;
    return wb_status_calls++ == 0 ? wb_leaf_status : wb_chain_status;
}
#define CheckOcspRequest wb_check_request
#endif

/* Redirect internal.c's calls to the fakes. These are defined in ocsp.c and
 * crl.c, not here, so nothing is redefined -- only this driver's view of what
 * internal.c calls. */
#ifdef HAVE_OCSP
    #define CheckCertOCSP_ex(a, b, c)  mcdc_CheckCertOCSP_ex((a), (b), (c))
    #define OcspNoUrlPolicy(a)         mcdc_OcspNoUrlPolicy((a))
#endif
#ifdef HAVE_CRL
    #define CheckCertCRL(a, b, c)      mcdc_CheckCertCRL((a), (b), (c))
    #define CheckCertCRL_ex(a, b, c, d, e, f, g, h, i) \
        mcdc_CheckCertCRL_ex((a), (b), (c), (d), (e), (f), (g), (h), (i))
#endif

#include <src/internal.c>

static int g_checks;

#ifdef WB_STATUS_MULTI
static int wb_response_inputs(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
{
    WOLFSSL_CERT_MANAGER* cm = ctx->cm;
    WOLFSSL_OCSP* stapling = cm->ocsp_stapling;
    OcspRequest cached;
    OcspRequest* request;
    DerBuffer der;
    buffer response;
    byte data = 0;
    int mode, cachedRequest, own, failed = 0;

    XMEMSET(&cached, 0, sizeof(cached));
    XMEMSET(&der, 0, sizeof(der));
    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
    ssl->buffers.certificate = &der;
    request = &cached;
    for (mode = 0; mode < 3; mode++) {
        response.buffer = &data;
        response.length = 1;
        if (CreateOcspResponse(mode == 0 ? NULL : ssl,
                mode == 1 ? NULL : &request, mode == 2 ? NULL : &response) !=
                WC_NO_ERR_TRACE(BAD_FUNC_ARG) || request != &cached ||
                (mode != 2 && (response.buffer != NULL ||
                               response.length != 0)))
            failed = 1;
    }
    for (mode = 0; mode < 5; mode++) {
        /* Missing manager, disabled stapling, absent responder, and the two
         * representations of an empty certificate. */
        ctx->cm = mode == 0 ? NULL : cm;
        cm->ocspStaplingEnabled = mode != 1;
        cm->ocsp_stapling = mode == 2 ? NULL : stapling;
        der.buffer = mode == 3 ? NULL : &data;
        der.length = mode == 3 ? 1 : 0;
        for (cachedRequest = 0; cachedRequest <= 1; cachedRequest++) {
            for (own = 0; own <= 1; own++) {
                int calls = mode >= 3 && cachedRequest && !own;
                request = cachedRequest ? &cached : NULL;
                ssl->buffers.weOwnCert = (byte)own;
                wb_status_calls = wb_leaf_status = 0;
                response.buffer = &data;
                response.length = 1;
                if (CreateOcspResponse(ssl, &request, &response) != 0 ||
                        request != (cachedRequest ? &cached : NULL) ||
                        response.buffer != NULL || response.length != 0 ||
                        wb_status_calls != calls)
                    failed = 1;
            }
        }
    }
    ctx->cm = cm;
    cm->ocspStaplingEnabled = 1;
    cm->ocsp_stapling = stapling;
    return failed;
}

static int wb_stapling_verdicts(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
{
    static const struct {
        int answer, leaf, issuer, continueAfterLeaf;
    } rows[] = {
        { 0, 0, 0, 1 },
        { WC_NO_ERR_TRACE(OCSP_CERT_UNKNOWN), 0, 0, 1 },
        { WC_NO_ERR_TRACE(OCSP_LOOKUP_FAIL), 0, 0, 1 },
        { WC_NO_ERR_TRACE(OCSP_NO_URL), 0, 0, 1 },
        { WC_NO_ERR_TRACE(HTTP_TIMEOUT), WC_NO_ERR_TRACE(HTTP_TIMEOUT), 0, 0 },
        { WC_NO_ERR_TRACE(OCSP_INVALID_STATUS),
          WC_NO_ERR_TRACE(OCSP_INVALID_STATUS), 0, 0 },
        { WC_NO_ERR_TRACE(OCSP_CERT_REVOKED),
          WC_NO_ERR_TRACE(OCSP_CERT_REVOKED),
          WC_NO_ERR_TRACE(OCSP_CERT_REVOKED), 0 },
        { WC_NO_ERR_TRACE(MEMORY_E), WC_NO_ERR_TRACE(MEMORY_E),
          WC_NO_ERR_TRACE(MEMORY_E), 0 },
        { WC_NO_ERR_TRACE(ASN_SELF_SIGNED_E), 0, 0, 0 },
        { WC_NO_ERR_TRACE(ASN_NO_SIGNER_E), 0, 0, 0 }
    };
    OcspRequest leaf, issuer;
    size_t i;
    int which, ret, expected, failed = 0;

    if (wolfSSL_CTX_EnableOCSPStapling(ctx) != WOLFSSL_SUCCESS)
        return 1;
    if (wb_response_inputs(ssl, ctx))
        return 1;
    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
    ssl->status_request_v2 = WOLFSSL_CSR2_OCSP_MULTI;
    XMEMSET(&leaf, 0, sizeof(leaf));
    XMEMSET(&issuer, 0, sizeof(issuer));
    ctx->certOcspRequest = &leaf;
    ctx->chainOcspRequest[0] = &issuer;

    for (which = 0; which < 2; which++) {
        for (i = 0; i < XELEM_CNT(rows); i++) {
            wb_leaf_status = which == 0 ? rows[i].answer : 0;
            wb_chain_status = which == 1 ? rows[i].answer : 0;
            wb_status_calls = 0;
            ret = SendCertificateStatus(ssl);
            expected = which == 0 ? rows[i].leaf : rows[i].issuer;
            if (ret != expected ||
                wb_status_calls != (which || rows[i].continueAfterLeaf ? 2 : 1)) {
                printf("stapling verdict %d at depth %d returned %d (%d calls)\n",
                       rows[i].answer, which, ret, wb_status_calls);
                failed = 1;
            }
        }
    }
    ctx->certOcspRequest = NULL;
    ctx->chainOcspRequest[0] = NULL;
    return failed;
}
#endif

#if defined(WB_STATUS_MULTI) && defined(HAVE_CRL) && !defined(NO_RSA) && \
    !defined(NO_SHA256) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_SMALL_CERT_VERIFY) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
#define WB_ISSUER_REVOCATION
#ifndef USE_CERT_BUFFERS_2048
    #define USE_CERT_BUFFERS_2048
#endif
#include <wolfssl/certs_test.h>

/* Use a real issuer and leaf. Only the revocation providers are replaced.
 * An OCSP answer of good suppresses CRL lookup. An unknown answer, absent
 * URL or pending multi-staple requires the fallback. */
static int wb_issuer_revocation(void)
{
    static const struct {
        int ocsp, staple, enabled;
    } cases[] = {
        { 0, 0, 1 },
        { WC_NO_ERR_TRACE(OCSP_CERT_UNKNOWN), 0, 1 },
        { WC_NO_ERR_TRACE(OCSP_NO_URL), 0, 1 },
        { 0, 1, 1 },
        { 0, 1, 0 }
    };
    byte msg[3 * OPAQUE24_LEN + sizeof_server_cert_der_2048 +
             sizeof_ca_cert_der_2048];
    word32 used = OPAQUE24_LEN;
    size_t i;
    int failed = 0;

    c32to24(sizeof_server_cert_der_2048, msg + used);
    used += OPAQUE24_LEN;
    XMEMCPY(msg + used, server_cert_der_2048, sizeof_server_cert_der_2048);
    used += sizeof_server_cert_der_2048;
    c32to24(sizeof_ca_cert_der_2048, msg + used);
    used += OPAQUE24_LEN;
    XMEMCPY(msg + used, ca_cert_der_2048, sizeof_ca_cert_der_2048);
    used += sizeof_ca_cert_der_2048;
    c32to24(used - OPAQUE24_LEN, msg);
    for (i = 0; i < XELEM_CNT(cases); ++i) {
        WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
        WOLFSSL* ssl = NULL;
        word32 idx = 0;
        int ret;
        if (ctx == NULL || wolfSSL_CTX_load_verify_buffer(ctx,
                ca_cert_der_2048, sizeof_ca_cert_der_2048,
                WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
                (ssl = wolfSSL_new(ctx)) == NULL) {
            wolfSSL_CTX_free(ctx);
            return 1;
        }
        wolfSSL_set_verify(ssl, WOLFSSL_VERIFY_PEER, NULL);
        ssl->specs.kea = rsa_kea;
        ssl->specs.sig_algo = rsa_sa_algo;
        if (cases[i].staple) {
            if (wolfSSL_UseOCSPStaplingV2(ssl, WOLFSSL_CSR2_OCSP_MULTI,
                    0) != WOLFSSL_SUCCESS)
                failed = 1;
            ssl->status_request_v2 = WOLFSSL_CSR2_OCSP_MULTI;
        }
        ctx->cm->crlEnabled = ctx->cm->crlCheckAll = 1;
        ctx->cm->ocspEnabled = (byte)cases[i].enabled;
        ctx->cm->ocspCheckAll = 1;
        g_crlRet = g_noUrlRet = 0;
        g_ocspRet = cases[i].ocsp;
        g_ocspCalls = g_crlCalls = 0;
        ret = ProcessPeerCerts(ssl, msg, &idx, used);
        if (ret != 0 || idx != used || !ssl->options.havePeerCert ||
                (g_crlCalls > 0) != (i != 0) ||
                (g_ocspCalls > 0) != !cases[i].staple) {
            printf("issuer row %u returned %d, OCSP %d, CRL %d\n",
                   (unsigned)i, ret, g_ocspCalls, g_crlCalls);
            failed = 1;
        }
        wolfSSL_free(ssl);
        wolfSSL_CTX_free(ctx);
    }
    return failed;
}
#endif

int main(void)
{
    /* Every code the decisions discriminate on, plus success and one they do
     * not name, so the default arm has a vector too. */
    static const int kCodes[] = {
        0,
#ifdef HAVE_OCSP
        OCSP_CERT_REVOKED, OCSP_CERT_UNKNOWN, OCSP_LOOKUP_FAIL, OCSP_NO_URL,
    #ifdef WOLFSSL_NONBLOCK_OCSP
        OCSP_WANT_READ,
    #endif
#endif
#ifdef HAVE_CRL
        CRL_MISSING, CRL_CERT_REVOKED,
#endif
        ASN_NO_SIGNER_E
    };
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    ProcPeerCertArgs args;
    DecodedCert dCert;
    Signer caSigner;
    size_t a, b;
    int side, statusReq, mustStaple, flagBase, which, k;
    int failed = 1;

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal revocation white-box: wolfSSL_Init failed\n");
        goto done;
    }
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL) {
        printf("internal revocation white-box: CTX_new failed\n");
        goto done;
    }
    ssl = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL, DYNAMIC_TYPE_SSL);
    if (ssl == NULL) {
        printf("internal revocation white-box: out of memory\n");
        goto done;
    }
    cm = ctx->cm;
    if (cm == NULL) {
        printf("internal revocation white-box: no cert manager\n");
        goto done;
    }

    failed = 0;
#ifdef WB_ISSUER_REVOCATION
    failed |= wb_issuer_revocation();
#endif
#ifdef WB_STATUS_MULTI
    if (wb_stapling_verdicts(ssl, ctx)) {
        puts("stapling verdicts: done (with failures)");
        failed = 1;
    }
#endif
#if defined(HAVE_OCSP) && defined(HAVE_CRL) && \
    (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
     defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2))
    /* Only issuer slots carry a deferred chain CRL result. The leaf and
     * the first position beyond the chain have no fallback verdict. */
    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
    cm->ocspEnabled = 0;
    cm->crlEnabled = cm->crlCheckAll = 1;
    ssl->deferredChainCrlRet[1] = WC_NO_ERR_TRACE(CRL_CERT_REVOKED);
    if (CsrDoChainFallbackLookup(ssl, NULL, 0) != 0 ||
        CsrDoChainFallbackLookup(ssl, NULL, 1 + MAX_CHAIN_DEPTH) != 0 ||
        CsrDoChainFallbackLookup(ssl, NULL, 1) !=
            WC_NO_ERR_TRACE(CRL_CERT_REVOKED)) {
        puts("chain CRL fallback: done (with failures)");
        failed = 1;
    }
#endif
    /* A server can be in the initial handshake or asking for a
     * post-handshake certificate. The request extension may already
     * have been acknowledged when processing resumes. */
    for (side = 0; side < 4; side++) {
    for (statusReq = 0; statusReq < 4; statusReq++) {
    for (mustStaple = 0; mustStaple < 2; mustStaple++) {
    for (flagBase = 0; flagBase < 2; flagBase++) {
        /* which == -1 is the saturated baseline; 0..5 flip exactly one flag,
         * which is the independence pair for the operand that reads it. */
        for (which = -1; which < 6; which++) {
            for (a = 0; a < sizeof(kCodes) / sizeof(kCodes[0]); a++) {
                for (b = 0; b < sizeof(kCodes) / sizeof(kCodes[0]); b++) {
                    int pRet = 0;
                    int f[6];

                    for (k = 0; k < 6; k++)
                        f[k] = flagBase;
                    if (which >= 0)
                        f[which] = !flagBase;

                    XMEMSET(ssl, 0, sizeof(*ssl));
                    XMEMSET(&args, 0, sizeof(args));
                    XMEMSET(&dCert, 0, sizeof(dCert));
                    XMEMSET(&caSigner, 0, sizeof(caSigner));
                    ssl->ctx = ctx;
                    ssl->version.major = SSLv3_MAJOR;
                    ssl->version.minor = f[3] ? TLSv1_3_MINOR : TLSv1_2_MINOR;
                    ssl->options.side = side == 0 ? WOLFSSL_CLIENT_END :
                        (side == 3 ? WOLFSSL_NEITHER_END : WOLFSSL_SERVER_END);
                    ssl->options.handShakeDone = side == 1 || side == 3;
                    ssl->options.tls1_3 = (byte)f[3];
                    ssl->status_request = statusReq == 1;
#ifdef HAVE_CERTIFICATE_STATUS_REQUEST
                    args.csrAcked = statusReq == 2;
#endif
#ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
                    /* Resume after the request was initialized for this leaf. */
                    ssl->status_request_v2 = statusReq == 3;
                    args.csr2ReqIdx = 1;
#endif
                    args.dCert = &dCert;
                    /* totalCerts == 1 is one operand of the chain check */
                    args.totalCerts = f[4] ? 1 : 2;
                    /* a decoded cert with and without a CA of its own */
                    /* a real zeroed Signer, not a cast of some other
                     * struct: the callee walks Signer fields. */
                    dCert.ca = f[5] ? &caSigner : NULL;
#ifdef HAVE_CRL
                    /* A non-self-issued CA has another issuer to check. */
                    caSigner.issuerNameHash[0] = (byte)(a & 1);
#endif

#ifdef HAVE_OCSP
                    cm->ocspEnabled = (byte)f[0];
                    cm->ocspMustStaple = (byte)mustStaple;
#endif
#ifdef HAVE_CRL
                    cm->crlEnabled = (byte)f[1];
                    cm->crlCheckAll = (byte)f[2];
#endif
                    g_ocspRet = kCodes[a];
                    g_crlRet = kCodes[b];
                    g_noUrlRet = kCodes[b];

                    (void)ProcessPeerCertLeafRevocation(ssl, &args, &pRet);
                    g_checks++;
                }
            }
        }
    }
    }
    }
    }

    printf("internal revocation white-box: %d vectors driven "
           "(%d ocsp, %d crl back-end calls)\n",
           g_checks, g_ocspCalls, g_crlCalls);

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
    printf("internal revocation white-box: skipped (needs OCSP or CRL)\n");
    return 0;
}

#endif
