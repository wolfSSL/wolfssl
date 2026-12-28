/* test_internal_status_whitebox.c -- MC/DC white-box driver for the
 * certificate-status and send-path error decisions in src/internal.c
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

/* Three more error-classification clusters, none of which needs a peer.
 *
 * CsrDoStatusVerifyCb lets an application override the library's OCSP verdict.
 * Its decisions compare the library's result against the callback's, and the
 * interesting combinations are precisely the disagreements: the callback
 * forcing an error on a good status, and the callback clearing an error on a
 * bad one. No in-tree test installs a callback that disagrees, so those arms
 * have never been taken. A mock callback returning a chosen value against a
 * chosen incoming result sweeps the whole matrix.
 *
 * DoCertificateStatus parses a CertificateStatus message off the wire. Its
 * length guards compare the declared status length against the record size,
 * and a conforming peer always makes them agree -- so the mismatch arms need
 * bytes a real peer never sends. Crafted input, no fixture.
 *
 * SendData's opening guards ask whether the connection is resuming from a
 * blocked write. A test that writes successfully never sets ssl->error to
 * WANT_WRITE first, so that operand is constant; setting it directly pairs it.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 */

#include <wolfssl/options.h>
/* Campaign builds provide the feature selection through user_settings.h. */
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_CERTS) && \
    !defined(NO_WOLFSSL_SERVER) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WOLFSSL_NO_TLS12) && defined(HAVE_OCSP) && \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2) && !defined(NO_RSA) && \
    !defined(NO_SHA256)
    #define WB_OCSP_REQUEST
    #define CheckOcspRequest wb_check_request
    #define OcspResponseDecode wb_decode_status
#endif
#include <src/internal.c>
#ifdef WB_OCSP_REQUEST
    #undef CheckOcspRequest
    #undef OcspResponseDecode
    WOLFSSL_LOCAL int OcspResponseDecode(OcspResponse*, WOLFSSL_CERT_MANAGER*,
        void*, int, int);
#endif

#include "mcdc_fault_alloc.h"
#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_CERTS)

static int g_checks;

static int wb_send_sink(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    (void)ssl; (void)buf; (void)ctx;
    return sz;              /* swallow output, report it fully written */
}

/* ------------------------------------------------- CsrDoStatusVerifyCb */

#if (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
     defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)) && \
    (!defined(WOLFSSL_NO_TLS12) || \
     (defined(HAVE_OCSP) && defined(WOLFSSL_TLS13) && \
      defined(HAVE_CERTIFICATE_STATUS_REQUEST))) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    #define WB_HAVE_CSR_VERIFY_CB
#endif

#ifdef WB_HAVE_CSR_VERIFY_CB

static int g_verRet;    /* what the mock callback returns */

static int wb_status_verify_cb(WOLFSSL* ssl, int err, byte* resp,
                               word32 respSz, word32 idx, void* arg)
{
    (void)ssl; (void)err; (void)resp; (void)respSz; (void)idx; (void)arg;
    return g_verRet;
}

static void wb_csr_status_verify(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
{
    /* The library's verdict, and the callback's, swept against each other.
     * (0, <0) is "callback forces an error"; (<0, 0) is "callback overrides
     * the error"; >0 is the invalid-return arm. */
    static const int kLibRet[] = { 0, -1, WC_NO_ERR_TRACE(ASN_NO_SIGNER_E) };
    static const int kCbRet[]  = { 0, -1, 1, 42 };
    byte input[32];
    size_t a, b;
    int installed;

    XMEMSET(input, 0, sizeof(input));

    for (installed = 0; installed < 2; installed++) {
        for (a = 0; a < sizeof(kLibRet) / sizeof(kLibRet[0]); a++) {
            for (b = 0; b < sizeof(kCbRet) / sizeof(kCbRet[0]); b++) {
                XMEMSET(ssl, 0, sizeof(*ssl));
                ssl->ctx = ctx;
                /* the `callback != NULL` operand: a build that never
                 * installs one keeps it false forever */
                ctx->ocspStatusVerifyCb = installed ? wb_status_verify_cb
                                                    : NULL;
                ctx->ocspStatusVerifyCbArg = NULL;
                g_verRet = kCbRet[b];
                (void)CsrDoStatusVerifyCb(ssl, input, (word32)sizeof(input),
                                          0, kLibRet[a]);
                g_checks++;
            }
        }
    }
    ctx->ocspStatusVerifyCb = NULL;
}
#endif

/* ------------------------------------------------- DoCertificateStatus */

#if defined(WB_HAVE_CSR_VERIFY_CB) && defined(WOLFSSL_SMALL_STACK) && \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(MCDC_FA_UNAVAILABLE) && !defined(NO_WOLFSSL_CLIENT)
#define WB_STATUS_STORAGE
/* Both response formats allocate a status, an entry and a response.
 * A short body lets us distinguish allocation failure from parser failure. */
static int wb_status_storage(WOLFSSL_CTX* ctx)
{
    byte input[] = {WOLFSSL_CSR2_OCSP_MULTI, 0, 0, 1, 0};
    int multi, nth, failed = 0;

    mcdc_fa_install();
    for (multi = 0; multi <= 1 && !failed; multi++) {
        for (nth = 0; nth <= 3; nth++) {
            word32 idx = 0;
            int ret;
            WOLFSSL* ssl = wolfSSL_new(ctx);
            if (ssl == NULL) {
                failed = 1;
                break;
            }
            ssl->CBIOSend = wb_send_sink;
            ssl->version = MakeTLSv1_2();
            ssl->options.tls1_3 = 0;
            ssl->status_request_v2 = multi ?
                WOLFSSL_CSR2_OCSP_MULTI : WOLFSSL_CSR2_OCSP;
            if (nth != 0)
                mcdc_fa_arm_only(nth);
            ret = multi ? DoCertificateStatus(ssl, input, &idx, sizeof(input)) :
                ProcessCSR_ex(ssl, input + 4, &idx, 1, 0);
            mcdc_fa_disarm();
            if (ret != (nth ? WC_NO_ERR_TRACE(MEMORY_ERROR) :
                    WC_NO_ERR_TRACE(BAD_CERTIFICATE_STATUS_ERROR))) {
                printf("response storage %d allocation %d returned %d\n",
                    multi, nth, ret);
                failed = 1;
            }
            wolfSSL_free(ssl);
        }
    }
    mcdc_fa_restore();
    return failed;
}
#endif

static void wb_do_certificate_status(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
{
    /* A CertificateStatus body is: status_type(1) status_length(3) data.
     * The guards compare `size` against those fields, so the vectors are
     * (declared length, actual size) pairs that agree and disagree. */
    static const struct { byte type; word32 declared; word32 size;
                          const char* what; } rows[] = {
        { 1, 4,  4 + 1 + 3, "consistent, type ocsp" },
        { 2, 4,  4 + 1 + 3, "consistent, type ocsp_multi" },
        { 0, 4,  4 + 1 + 3, "consistent, type none" },
        { 9, 4,  4 + 1 + 3, "consistent, unknown type" },
        { 1, 4,  3,         "size below the fixed header" },
        { 1, 0,  1 + 3,     "zero-length status" },
        { 1, 64, 1 + 3 + 4, "declared longer than the record" },
        { 1, 1,  1 + 3 + 4, "declared shorter than the record" },
    };
    byte input[128];
    size_t i;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        word32 idx = 0;

        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->ctx = ctx;
        ssl->version.major = SSLv3_MAJOR;
        ssl->version.minor = TLSv1_2_MINOR;
        ssl->options.side = WOLFSSL_CLIENT_END;
        ssl->CBIOSend = wb_send_sink;

        XMEMSET(input, 0, sizeof(input));
        input[0] = rows[i].type;
        c32to24(rows[i].declared, input + 1);

        (void)DoCertificateStatus(ssl, input, &idx, rows[i].size);
        g_checks++;
    }
}

#ifdef WB_OCSP_REQUEST
#ifndef USE_CERT_BUFFERS_2048
    #define USE_CERT_BUFFERS_2048
#endif
#include <wolfssl/certs_test.h>

/* The leaf lookup precedes the chain. Model the responder locally. */
/* Control the decoder output for a multi-response list. All other
 * decoder calls go through to the library. */
static int wb_decode_row;
static int wb_decodes;

int wb_decode_status(OcspResponse* resp, WOLFSSL_CERT_MANAGER* cm,
    void* heap, int noVerifyCert, int noVerifySignature)
{
    static OcspEntry extra;

    if (!wb_decode_row)
        return OcspResponseDecode(resp, cm, heap, noVerifyCert,
            noVerifySignature);
    wb_decodes++;
    resp->responseStatus = wb_decode_row == 1 ? OCSP_TRY_LATER :
        OCSP_SUCCESSFUL;
    resp->single->status->status = wb_decode_row == 2 ? CERT_REVOKED :
        CERT_GOOD;
    if (wb_decode_row == 3)
        resp->single->next = &extra;
    return 0;
}

static int wb_multi_response(WOLFSSL_CTX* ctx)
{
    int failed = 0;
    int i;

    /* No corresponding request in this session. Even a single good
     * response must fail unless the verifier overrides that error. */
    for (i = 1; i <= 8; i++) {
        byte list[] = { WOLFSSL_CSR2_OCSP_MULTI, 0, 0, 7,
            0, 0, 1, 0x30, 0, 0, 0 };
        int expected = WC_NO_ERR_TRACE(BAD_CERTIFICATE_STATUS_ERROR);
        word32 idx = 0;
        WOLFSSL* ssl = wolfSSL_new(ctx);
        int ret;

        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_sink;
        ssl->status_request_v2 = WOLFSSL_CSR2_OCSP_MULTI;
        wb_decode_row = i;
        wb_decodes = 0;
        if (i == 5 || i == 6) {
            ctx->ocspStatusVerifyCb = wb_status_verify_cb;
            g_verRet = 0;
            if (i == 5)
                expected = 0;
        }
        /* Empty leaf, empty intermediate, or both. */
        if (i == 6 || i == 7) {
            list[6] = 0;
            list[7] = 0;
            list[9] = i == 6;
            if (i == 7)
                list[3]--;
        }
        if (i == 8)
            list[3] = 0;
        ret = DoCertificateStatus(ssl, list, &idx, 4 + list[3]);
        wb_decode_row = 0;
        ctx->ocspStatusVerifyCb = NULL;
        if (ret != expected || wb_decodes != (i < 7)) {
            printf("multi-status row %d returned %d (want %d), decodes %d\n",
                i, ret, expected, wb_decodes);
            failed = 1;
        }
        wolfSSL_free(ssl);
    }
    return failed;
}

static int wb_lookups;
static int wb_leaf_status;
static int wb_chain_status;
static int wb_leaf_buffer;
static int wb_fail_chain;

int wb_check_request(WOLFSSL_OCSP* ocsp, OcspRequest* req,
    WOLFSSL_BUFFER_INFO* response, WOLFSSL* ssl)
{
    (void)ocsp;
    (void)ssl;
    if (req == NULL || response == NULL)
        return BAD_FUNC_ARG;
    if (wb_lookups++ != 0)
        return wb_chain_status;
    if (wb_leaf_buffer) {
        response->buffer = (byte*)XMALLOC(1, ssl->heap,
            DYNAMIC_TYPE_OCSP_REQUEST);
        if (response->buffer == NULL)
            return MEMORY_E;
        response->buffer[0] = 1;
        response->length = 1;
    }
    if (wb_fail_chain)
        mcdc_fa_arm_only(1);
    return wb_leaf_status;
}

static int wb_staple(WOLFSSL* ssl, int leaf, int chain, int expected, int count)
{
    int ret;

    wb_leaf_status = leaf;
    wb_chain_status = chain;
    wb_lookups = 0;
    ret = SendCertificateStatus(ssl);
    if (wb_fail_chain)
        mcdc_fa_disarm();
    g_checks++;
    if (ret != expected || wb_lookups != count) {
        printf("stapling returned %d after %d lookups, expected %d after %d\n",
            ret, wb_lookups, expected, count);
        return 1;
    }
    return 0;
}

static int wb_status_ok(WOLFSSL* ssl, void* arg)
{
    (void)ssl;
    (void)arg;
    return WOLFSSL_OCSP_STATUS_CB_OK;
}

/* Invoke the response builder without a cached request. The public
 * certificate setter rejects absent and empty DER before storing it. */
static int wb_response_source(WOLFSSL* ssl)
{
    DerBuffer* saved = ssl->buffers.certificate;
    DerBuffer empty;
    buffer response;
    int i, failed = 0;
    int owned = ssl->buffers.weOwnCert;
    byte invalid = 0;
    XMEMSET(&empty, 0, sizeof(empty));
    for (i = 0; i < 5; i++) {
        OcspRequest* request = NULL;
        int ret;
        wb_lookups = 0;
        wb_leaf_status = WC_NO_ERR_TRACE(OCSP_CERT_REVOKED);
        ssl->buffers.weOwnCert = i == 4;
        empty.buffer = i == 0 ? NULL : &invalid;
        empty.length = i == 1 ? 0 : 1;
        ssl->buffers.certificate = i < 3 ? &empty : saved;
        ret = CreateOcspResponse(ssl, &request, &response);
        if (request != NULL || response.buffer != NULL ||
            wb_lookups != (i >= 3) || (i < 2 && ret != 0) ||
            (i == 2 && ret >= 0) ||
            (i >= 3 && ret != WC_NO_ERR_TRACE(OCSP_CERT_REVOKED))) {
            printf("OCSP response row %d returned %d\n", i, ret);
            failed = 1;
        }
        if (request != NULL) {
            FreeOcspRequest(request);
            XFREE(request, ssl->heap, DYNAMIC_TYPE_OCSP_REQUEST);
        }
        XFREE(response.buffer, ssl->heap, DYNAMIC_TYPE_OCSP_REQUEST);
    }
    ssl->buffers.weOwnCert = owned;
    ssl->buffers.certificate = saved;
    return failed;
}

/* A responder error must leave a caller-owned request usable. Repeat the
 * lookup with the same request after the responder recovers. */
static int wb_reuse_request(WOLFSSL* ssl)
{
    OcspRequest* request = NULL;
    OcspRequest* saved;
    buffer response;
    int failed = 0;
    int i;

    wb_lookups = 0;
    wb_leaf_status = 0;
    if (CreateOcspResponse(ssl, &request, &response) != 0 || request == NULL)
        return 1;
    saved = request;
    for (i = 0; i < 2; i++) {
        wb_lookups = 0;
        wb_leaf_status = i ? 0 : WC_NO_ERR_TRACE(OCSP_CERT_REVOKED);
        if (CreateOcspResponse(ssl, &request, &response) != wb_leaf_status ||
                request != saved || wb_lookups != 1 || response.buffer != NULL) {
            printf("OCSP request reuse failed at lookup %d\n", i);
            failed = 1;
            break;
        }
    }
    FreeOcspRequest(request);
    XFREE(request, ssl->heap, DYNAMIC_TYPE_OCSP_REQUEST);
    return failed;
}

static int wb_send_status(void)
{
    static const int soft[] = {
        WC_NO_ERR_TRACE(OCSP_CERT_UNKNOWN), WC_NO_ERR_TRACE(OCSP_LOOKUP_FAIL),
        WC_NO_ERR_TRACE(OCSP_NO_URL), WC_NO_ERR_TRACE(OCSP_INVALID_STATUS),
        WC_NO_ERR_TRACE(HTTP_TIMEOUT)
    };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_2_client_method());
    WOLFSSL* ssl = NULL;
    DerBuffer chain;
    OcspRequest req;
    byte der[OPAQUE24_LEN + sizeof(server_cert_der_2048)];
    const int revoked = WC_NO_ERR_TRACE(OCSP_CERT_REVOKED);
    int failed = 0;
    int i;

    if (ctx == NULL || wolfSSL_CTX_EnableOCSPStapling(ctx) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_use_certificate_buffer(ctx, server_cert_der_2048,
            sizeof(server_cert_der_2048), WOLFSSL_FILETYPE_ASN1) !=
            WOLFSSL_SUCCESS || (ssl = wolfSSL_new(ctx)) == NULL) {
        wolfSSL_CTX_free(ctx);
        return 1;
    }
    ssl->CBIOSend = wb_send_sink;
    failed |= wb_response_source(ssl);
    {
        /* Reuse is specific to the context certificate. */
        byte saved = ssl->buffers.weOwnCert;
        ssl->buffers.weOwnCert = 0;
        failed |= wb_reuse_request(ssl);
        ssl->buffers.weOwnCert = saved;
    }
    ssl->status_request_v2 = WOLFSSL_CSR2_OCSP;
    failed |= wb_staple(ssl, WC_NO_ERR_TRACE(ASN_SELF_SIGNED_E), 0, 0, 1);
    failed |= wb_staple(ssl, WC_NO_ERR_TRACE(ASN_NO_SIGNER_E), 0, 0, 1);
    failed |= wb_staple(ssl, revoked, 0, revoked, 1);
    for (i = 0; i < 3; i++)
        failed |= wb_staple(ssl, soft[i], 0, 0, 1);

    ssl->status_request_v2 = WOLFSSL_CSR2_OCSP_MULTI;
    failed |= wb_staple(ssl, revoked, 0, revoked, 1);
    XMEMSET(&chain, 0, sizeof(chain));
    ssl->buffers.certChain = &chain;
    failed |= wb_staple(ssl, 0, 0, 0, 1);
    chain.buffer = der;
    chain.length = sizeof(der);
    c32to24(sizeof(server_cert_der_2048), der);
    XMEMCPY(der + OPAQUE24_LEN, server_cert_der_2048,
        sizeof(server_cert_der_2048));
    for (i = 0; i < (int)(sizeof(soft) / sizeof(soft[0])); i++)
        failed |= wb_staple(ssl, 0, soft[i], 0, 2);
    failed |= wb_staple(ssl, 0, revoked, revoked, 2);

    /* The leaf response belongs to SendCertificateStatus even when a
     * later lookup fails. Check both the write and the cleanup path. */
    wb_leaf_buffer = 1;
    failed |= wb_staple(ssl, 0, 0, 0, 2);
    failed |= wb_staple(ssl, 0, revoked, revoked, 2);
    wb_leaf_buffer = 0;
#ifndef MCDC_FA_UNAVAILABLE
    mcdc_fa_install();
    wb_fail_chain = 1;
    failed |= wb_staple(ssl, 0, 0, WC_NO_ERR_TRACE(MEMORY_E), 1);
    wb_fail_chain = 0;
    mcdc_fa_restore();
#endif
    /* When the leaf lookup is disabled it requires no certificate and
     * there can be no fallback chain. */
    {
        DerBuffer* saved = ssl->buffers.certificate;
        SSL_CM(ssl)->ocspStaplingEnabled = 0;
        ssl->buffers.certChain = NULL;
        ssl->buffers.certificate = NULL;
        failed |= wb_staple(ssl, 0, 0, 0, 0);
        ssl->buffers.certificate = saved;
        ssl->buffers.certChain = &chain;
        SSL_CM(ssl)->ocspStaplingEnabled = 1;
    }

    /* A connection-owned chain takes precedence over the context cache.
     * With only a context chain the loop must stop at MAX_CHAIN_DEPTH. */
    XMEMSET(&req, 0, sizeof(req));
    for (i = 0; i < MAX_CHAIN_DEPTH; i++)
        ctx->chainOcspRequest[i] = &req;
    ssl->buffers.weOwnCertChain = 1;
    failed |= wb_staple(ssl, 0, 0, 0, 2);
    ssl->buffers.weOwnCertChain = 0;
    failed |= wb_staple(ssl, 0, 0, 0, 1 + MAX_CHAIN_DEPTH);
    failed |= wb_staple(ssl, 0, revoked, revoked, 2);
    for (i = 0; i < MAX_CHAIN_DEPTH; i++)
        ctx->chainOcspRequest[i] = NULL;
    ssl->buffers.certChain = NULL;
    /* A successful callback may leave every response slot empty. */
    SSL_CM(ssl)->ocsp_stapling->statusCb = wb_status_ok;
    failed |= wb_staple(ssl, 0, 0, 0, 0);
    ssl->ocspCsrResp[0].buffer = der;
    ssl->ocspCsrResp[0].length = 1;
    failed |= wb_staple(ssl, 0, 0, 0, 0);
    ssl->ocspCsrResp[0].buffer = NULL;
    ssl->ocspCsrResp[0].length = 0;
    SSL_CM(ssl)->ocsp_stapling->statusCb = NULL;
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return failed;
}

static int wb_request_copy(void)
{
    OcspRequest src;
    OcspRequest* dst;
    byte serial = 1;
    byte url[] = "http://example.test/";
    int failed = 0;
    int i;

    XMEMSET(&src, 0, sizeof(src));
    for (i = 0; i < 3; i++) {
        src.serial = i ? &serial : NULL;
        src.url = i ? url : NULL;
        src.serialSz = i == 2 ? 1 : 0;
        src.urlSz = i == 2 ? (int)sizeof(url) - 1 : 0;
        dst = CopyCtxOcspRequest(&src, NULL);
        if (dst == NULL)
            return 1;
        if (i == 2) {
            if (dst->serial == NULL || dst->serial == src.serial ||
                *dst->serial != serial || dst->url == NULL ||
                dst->url == url || XMEMCMP(dst->url, url, sizeof(url)) != 0)
                failed = 1;
        }
        else if (dst->serial != NULL || dst->url != NULL)
            failed = 1;
        FreeOcspRequest(dst);
        XFREE(dst, NULL, DYNAMIC_TYPE_OCSP_REQUEST);
    }
    return failed;
}
#endif

/* ------------------------------------------------------------- SendData */

static void wb_send_data(WOLFSSL* ssl, WOLFSSL_CTX* ctx)
{
    /* The opening guard asks whether ssl->error holds a blocked-write code
     * (or, under async, a pending-crypto one), i.e. whether this call resumes
     * a write that could not complete. A test that writes successfully never
     * leaves that state behind, so the operand is constant. The
     * oversized-length guard above it returns before any IO happens at all. */
    static const int kErrors[] = { 0, WC_NO_ERR_TRACE(WANT_WRITE),
        WC_NO_ERR_TRACE(WC_PENDING_E), WC_NO_ERR_TRACE(SOCKET_ERROR_E) };
    static const char payload[] = "hello";
    size_t i;

    for (i = 0; i < sizeof(kErrors) / sizeof(kErrors[0]); i++) {
        XMEMSET(ssl, 0, sizeof(*ssl));
        ssl->ctx = ctx;
        ssl->version.major = SSLv3_MAJOR;
        ssl->version.minor = TLSv1_2_MINOR;
        ssl->options.side = WOLFSSL_CLIENT_END;
        ssl->CBIOSend = wb_send_sink;
        ssl->error = kErrors[i];
        (void)SendData(ssl, payload, sizeof(payload) - 1);
        g_checks++;
    }

    /* `sz > INT_MAX`: a length no caller passes, and the only guard that
     * returns before the connection state is even consulted. */
    XMEMSET(ssl, 0, sizeof(*ssl));
    ssl->ctx = ctx;
    ssl->CBIOSend = wb_send_sink;
    (void)SendData(ssl, payload, (size_t)INT_MAX + 1);
    g_checks++;
}

/* ---------------------------------------------------------------- main */

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_send_error(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    int test = *(int*)ctx;
    (void)buf;
    (void)sz;
    if (test == 0)
        return WOLFSSL_CBIO_ERR_WANT_WRITE;
    if (test == 1)
        return WOLFSSL_CBIO_ERR_CONN_RST;
    if (test == 2)
        ssl->options.isClosed = 1;
    return WOLFSSL_CBIO_ERR_GENERAL;
}

#ifdef WOLFSSL_EARLY_DATA
static int wb_read_early(WOLFSSL_CTX* ctx)
{
    WOLFSSL* ssl = wolfSSL_new(ctx);
    byte msg = 0;
    int failed = 0;
    int i;

    if (ssl == NULL)
        return 1;
    ssl->version = MakeTLSv1_3();
    ssl->options.side = WOLFSSL_SERVER_END;
    ssl->options.handShakeState = HANDSHAKE_DONE;
    ssl->options.acceptState = TLS13_TICKET_SENT;
    for (i = 0; i < 2; i++) {
        ssl->earlyData = i ? done_early_data : process_early_data;
        ssl->buffers.clearOutputBuffer.buffer = ssl->buffers.inputBuffer.buffer;
        ssl->buffers.clearOutputBuffer.buffer[0] = (byte)(9 + i);
        ssl->buffers.clearOutputBuffer.length = 1;
        if (ReceiveData(ssl, &msg, 1, 0) != 1 || msg != 9 + i)
            failed = 1;
    }
    ssl->options.side = WOLFSSL_CLIENT_END;
    wolfSSL_free(ssl);
    return failed;
}
#endif

static int wb_flush_errors(WOLFSSL_CTX* ctx)
{
    int i;
    int failed = 0;
    for (i = 0; i < 4; i++) {
        WOLFSSL* ssl = wolfSSL_new(ctx);
        byte msg = 1;
        int expected = i == 0 ? WC_NO_ERR_TRACE(WANT_WRITE) :
            (i == 3 ? WC_NO_ERR_TRACE(SOCKET_ERROR_E) :
                WC_NO_ERR_TRACE(SOCKET_PEER_CLOSED_E));
        if (ssl == NULL)
            return 1;
        ssl->CBIOSend = wb_send_error;
        ssl->IOCB_WriteCtx = &i;
        ssl->options.handShakeState = HANDSHAKE_DONE;
        ssl->options.handShakeDone = 1;
        ssl->options.connectState = SECOND_REPLY_DONE;
#ifdef WOLFSSL_TLS13
        ssl->options.side = WOLFSSL_SERVER_END;
        ssl->version = MakeTLSv1_3();
        /* A queued close alert can be retried before Finished. */
        ssl->options.sentNotify = i == 0;
        ssl->options.acceptState = i == 0 ? TLS13_ACCEPT_FINISHED_SENT - 1 :
            (i == 1 ? TLS13_ACCEPT_FINISHED_SENT : TLS13_TICKET_SENT);
#endif
        ssl->buffers.outputBuffer.buffer[0] = 0;
        ssl->buffers.outputBuffer.length = 1;
        {
            int ret = SendData(ssl, &msg, 1);
            int want = (i == 1 || i == 2) ? 0 : expected;
            if (ret != want || ssl->error != expected) {
                printf("flush row %d returned %d error %d want %d %d\n",
                    i, ret, ssl->error, want, expected);
                failed = 1;
            }
        }
        ssl->options.side = WOLFSSL_CLIENT_END;
        wolfSSL_free(ssl);
    }
    return failed;
}
#endif

int main(void)
{
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int failed = 1;

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal status white-box: wolfSSL_Init failed\n");
        goto done;
    }
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL) {
        printf("internal status white-box: CTX_new failed\n");
        goto done;
    }
    ssl = (WOLFSSL*)XMALLOC(sizeof(WOLFSSL), NULL, DYNAMIC_TYPE_SSL);
    if (ssl == NULL) {
        printf("internal status white-box: out of memory\n");
        goto done;
    }

#ifdef WB_HAVE_CSR_VERIFY_CB
    wb_csr_status_verify(ssl, ctx);
#endif
    wb_do_certificate_status(ssl, ctx);
    wb_send_data(ssl, ctx);
    failed = 0;
#ifdef WB_STATUS_STORAGE
    failed |= wb_status_storage(ctx);
#endif
#ifdef WB_OCSP_REQUEST
    failed |= wb_multi_response(ctx);
    failed |= wb_send_status();
    failed |= wb_request_copy();
#endif
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#ifdef WOLFSSL_EARLY_DATA
    failed |= wb_read_early(ctx);
#endif
    if (wb_flush_errors(ctx)) {
        puts("Unexpected send failure handling");
        failed = 1;
    }
#endif

    printf("internal status white-box: %d vectors driven\n", g_checks);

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
    printf("internal status white-box: skipped (TLS/certs not built)\n");
    return 0;
}

#endif
