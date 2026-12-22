/*
 * tls.c white-box supplement: MC/DC rows for the file-static helpers the
 * public API cannot reach with the operand sides the campaign union never
 * showed (master drift, 2026-10-06): the Hmac size guards, the ALPN
 * constructor/find/set NULL rows, and the SNI parse length/cacheOnly/
 * find-miss rows.
 *
 * This white-box #includes src/tls.c directly to reach these file-static
 * helpers and drives both sides of each leaf in the same binary (a single
 * clang MC/DC bitmap does not merge independence pairs across separately
 * compiled binaries, so each row below is paired with a same-binary
 * baseline call).
 *
 * Crash-safety: Hmac_OuterHash() only touches the hash object after the
 * size guard passes; Hmac_UpdateFinal_CT()'s oversized-macLen row returns
 * at its first statement before any buffer use; the ALPN NULL rows return
 * before any allocation; the SNI rows feed well-formed buffers to a real
 * object.
 */

#include <src/tls.c>

#include <stdio.h>

static int wb_fail = 0;
#define WB_NOTE(msg) do {printf("  [wb] %s\n", (msg));} while (0)

/* Hmac_OuterHash: (digestSz >= 0) && (blockSz >= 0). A macType with no
 * hash-table entry makes both sizes negative: the false sides; the
 * SHA-256 row is the same-binary true baseline. */
#if !defined(WOLFSSL_AEAD_ONLY) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_NO_HASH_RAW) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(NO_SHA256)
static void wb_hmac_outer_hash(void)
{
    Hmac hmac;
    unsigned char mac[64];

    XMEMSET(&hmac, 0, sizeof(hmac));
    XMEMSET(mac, 0, sizeof(mac));
    hmac.macType = WC_SHA256;
    (void)Hmac_OuterHash(&hmac, mac);
    hmac.macType = (enum wc_HashType)100;
    (void)Hmac_OuterHash(&hmac, mac);
}

/* Hmac_UpdateFinal_CT: the macLen > sizeof(innerHash) clause. The
 * oversized row returns at the guard before any buffer use. */
static void wb_hmac_updatefinal_ct(void)
{
    Hmac hmac;
    byte in[WC_SHA256_DIGEST_SIZE + 16];
    byte digest[WC_MAX_DIGEST_SIZE];
    byte header[WOLFSSL_TLS_HMAC_INNER_SZ];
    byte key[WC_SHA256_DIGEST_SIZE];

    XMEMSET(&hmac, 0, sizeof(hmac));
    XMEMSET(in, 0, sizeof(in));
    XMEMSET(header, 0, sizeof(header));
    XMEMSET(key, 0x5a, sizeof(key));
    if (wc_HmacInit(&hmac, NULL, INVALID_DEVID) != 0) {
        wb_fail++;
        return;
    }
    if (wc_HmacSetKey(&hmac, WC_SHA256, key, sizeof(key)) != 0) {
        wb_fail++;
        wc_HmacFree(&hmac);
        return;
    }
    if (Hmac_UpdateFinal_CT(&hmac, digest, in, sizeof(in), 32,
                            header, sizeof(header)) != 0)
        wb_fail++;
    (void)Hmac_UpdateFinal_CT(&hmac, digest, in, sizeof(in),
                              (int)sizeof(hmac.innerHash) + 1,
                              header, sizeof(header));
    wc_HmacFree(&hmac);
}
#else
static void wb_hmac_outer_hash(void) { WB_NOTE("HMAC rows skipped"); }
static void wb_hmac_updatefinal_ct(void) { }
#endif

#if defined(HAVE_ALPN)

/* TLSX_ALPN_New: the protocol_name == NULL clause's true side. */
static void wb_alpn_new_null(void)
{
    if (TLSX_ALPN_New(NULL, 0, NULL) != NULL)
        wb_fail++;
}

/* TLSX_ALPN_Find: (list == NULL) || (protocol_name == NULL) -- the NULL
* list row, the NULL name row on a live node, and the valid baseline. */
static void wb_alpn_find_nulls(void)
{
    ALPN* alpn;
    char name[] = "http/1.1";

    alpn = TLSX_ALPN_New(name, (word16)sizeof(name) - 1, NULL);
    if (alpn == NULL) {
        wb_fail++;
        return;
    }
    (void)TLSX_ALPN_Find(NULL, name, alpn->protocol_nameSz);
    (void)TLSX_ALPN_Find(alpn, NULL, 0);
    (void)TLSX_ALPN_Find(alpn, name, alpn->protocol_nameSz);
    TLSX_ALPN_Free(alpn, NULL);
}

/* TLSX_SetALPN: (extensions == NULL) || (data == NULL) -- both NULL rows
 * and the valid baseline (pushed onto a local list, freed below). */
static void wb_set_alpn_nulls(void)
{
    TLSX* extensions = NULL;
    const byte data[] = "http/1.1";

    (void)TLSX_SetALPN(NULL, data, (word16)sizeof(data) - 1, NULL);
    (void)TLSX_SetALPN(&extensions, NULL, 0, NULL);
    (void)TLSX_SetALPN(&extensions, data, (word16)sizeof(data) - 1, NULL);
    TLSX_FreeAll(extensions, NULL);
}

/* TLSX_UseALPN: the extensions == NULL clause's true side. */
static void wb_use_alpn_null(void)
{
    const byte data[] = "http/1.1";
    /* options is unused: the extensions-NULL guard fires first. */
    (void)TLSX_UseALPN(NULL, data, (word16)sizeof(data) - 1, 0, NULL);
}

/* ALPN_find_match: the extension->data == NULL clause's true side -- an
 * ALPN extension with a NULL payload on a real object. */
static void wb_alpn_find_match_null_data(void)
{
    WOLFSSL_CTX *ctx = NULL;
    WOLFSSL *ssl = NULL;
    TLSX *pext = NULL;
    const byte *sel = NULL;
    byte selLen = 0;
    const byte alpnVal[] = {5, 'h', 't', 't', 'p'};

    ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (ctx == NULL)
        return;
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return;
    }
    (void)TLSX_Push(&ssl->extensions, TLSX_APPLICATION_LAYER_PROTOCOL,
                    NULL, ssl->heap);
    (void)ALPN_find_match(ssl, &pext, &sel, &selLen, alpnVal,
                          (word16)sizeof(alpnVal));
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
}

#else

static void wb_alpn_new_null(void)
{
    WB_NOTE("HAVE_ALPN off; ALPN_New rows skipped");
}
static void wb_alpn_find_nulls(void)
{
    WB_NOTE("HAVE_ALPN off; ALPN_Find rows skipped");
}
static void wb_set_alpn_nulls(void)
{
    WB_NOTE("HAVE_ALPN off; SetALPN rows skipped");
}
static void wb_use_alpn_null(void)
{
    WB_NOTE("HAVE_ALPN off; UseALPN rows skipped");
}
static void wb_alpn_find_match_null_data(void)
{
    WB_NOTE("HAVE_ALPN off; ALPN_find_match rows skipped");
}

#endif /* HAVE_ALPN */

#if defined(HAVE_SNI) && !defined(NO_WOLFSSL_SERVER)

/* TLSX_SNI_Parse: the size == 0 row (length matches OPAQUE16_LEN + size,
 * the second clause fires), the SNI_Find miss/hit rows, and the cacheOnly
 * row (a configured sniRecvCb forces it; the callback itself is invoked
 * by the caller of Parse, not inside it, so a sentinel pointer is safe). */
static void wb_sni_parse_rows(void)
{
    WOLFSSL_CTX *ctx = NULL;
    WOLFSSL *ssl = NULL;
    byte in[8];

    ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (ctx == NULL)
        return;
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return;
    }

    c16toa(0, in);
    (void)TLSX_SNI_Parse(ssl, in, OPAQUE16_LEN, 1);

    /* Well-formed host-name SNI, nothing configured: the find-miss row. */
    in[0] = 0; in[1] = 4;
    in[2] = WOLFSSL_SNI_HOST_NAME;
    in[3] = 0; in[4] = 1;
    in[5] = 'a';
    (void)TLSX_SNI_Parse(ssl, in, 6, 1);

    /* Configured: the find-hit row. */
    (void)TLSX_UseSNI(&ssl->extensions, WOLFSSL_SNI_HOST_NAME, "a", 1,
                      ssl->heap);
    (void)TLSX_SNI_Parse(ssl, in, 6, 1);

    /* cacheOnly row. */
    ctx->sniRecvCb = (CallbackSniRecv)1;
    (void)TLSX_SNI_Parse(ssl, in, 6, 1);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
}

#else

static void wb_sni_parse_rows(void)
{
    WB_NOTE("HAVE_SNI/NO_WOLFSSL_SERVER off; SNI parse rows skipped");
}

#endif /* HAVE_SNI && !NO_WOLFSSL_SERVER */

#if defined(HAVE_ECH) && defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    !defined(NO_WOLFSSL_CLIENT)
static void wb_ech_outer_extensions(void)
{
    static const struct {
        byte connection, context, inner;
    } cases[] = {
        { 0, 0, 0 }, { 1, 0, 0 }, { 0, 1, 0 }, { 1, 1, 0 }, { 1, 1, 1 }
    };
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    WOLFSSL* ssl = ctx == NULL ? NULL : wolfSSL_new(ctx);
    TLSX connectionExt, ctxExt, innerExt, echExt;
    TLSX *savedCtx, *savedSsl;
    WOLFSSL_ECH ech;
    size_t i;
    int encoded;

    if (ssl == NULL) {
        wb_fail = 1;
        wolfSSL_CTX_free(ctx);
        return;
    }
    savedSsl = ssl->extensions;
    savedCtx = ctx->extensions;
    XMEMSET(&ech, 0, sizeof(ech));
    XMEMSET(&echExt, 0, sizeof(echExt));
    XMEMSET(&connectionExt, 0, sizeof(connectionExt));
    ech.type = ECH_TYPE_INNER;
    ech.state = ECH_WRITE_REAL;
    echExt.type = TLSX_ECH;
    echExt.data = &ech;
    connectionExt.type = TLSX_POST_HANDSHAKE_AUTH;
    ctxExt = innerExt = connectionExt;
    ssl->extensions = &echExt;
    ssl->options.disableECH = 0;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        echExt.next = cases[i].connection ? &connectionExt : NULL;
        ctx->extensions = cases[i].context ? &ctxExt : NULL;
        ech.extensions = cases[i].inner ? &innerExt : NULL;
        for (encoded = 0; encoded <= 1; encoded++) {
            byte out[64] = {0}, expected[16] = {0};
            word32 size = 0, end = 0;
            word16 pos = OPAQUE16_LEN;

            ech.writeEncoded = (byte)encoded;
            if (cases[i].connection || cases[i].context) {
                /* A private override must appear literally in the inner. */
                if (encoded && !cases[i].inner) {
                    c16toa(TLSXT_ECH_OUTER_EXTENSIONS, expected + pos);
                    c16toa(3, expected + pos + 2);
                    expected[pos + 4] = 2;
                    c16toa(TLSX_POST_HANDSHAKE_AUTH, expected + pos + 5);
                    pos += 7;
                }
                else {
                    c16toa(TLSX_POST_HANDSHAKE_AUTH, expected + pos);
                    pos += 4;
                }
            }
            c16toa(TLSX_ECH, expected + pos);
            c16toa(1, expected + pos + 2);
            expected[pos + 4] = ECH_TYPE_INNER;
            pos += 5;
            c16toa((word16)(pos - OPAQUE16_LEN), expected);
            if (wolfssl_local_TLSX_GetRequestSize(ssl, client_hello,
                &size) != 0 || size != pos ||
                wolfssl_local_TLSX_WriteRequest(ssl, out, client_hello,
                &end) != 0 || end != size || XMEMCMP(out, expected, pos) != 0) {
                printf("  [wb] ECH extension row %u, encoded %d failed\n",
                    (unsigned)i, encoded);
                wb_fail = 1;
            }
        }
    }
    ctx->extensions = savedCtx;
    ssl->extensions = savedSsl;
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
}
#endif

#ifdef HAVE_SUPPORTED_CURVES
static void wb_group_and_format_lists(void)
{
    SupportedCurves* groups = NULL;
    PointFormats* formats = NULL;
    static const byte expected[] = {5, 0, 1, 2, 3, 4};
    byte wire[sizeof(expected) + 1];
    byte i;

    if (TLSX_SupportedCurve_New(NULL, WOLFSSL_ECC_SECP256R1, NULL) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        TLSX_SupportedCurve_Append(NULL, WOLFSSL_ECC_SECP384R1, NULL) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        TLSX_SupportedCurve_Append(&groups, WOLFSSL_ECC_SECP384R1, NULL) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        TLSX_SupportedCurve_New(&groups, WOLFSSL_ECC_SECP256R1, NULL) != 0 ||
        TLSX_SupportedCurve_New(&groups, WOLFSSL_ECC_SECP384R1, NULL) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        TLSX_SupportedCurve_Append(&groups, WOLFSSL_ECC_SECP384R1, NULL) != 0 ||
        TLSX_SupportedCurve_Append(&groups, WOLFSSL_ECC_SECP256R1, NULL) != 0 ||
        groups->count != 2 || groups->name[0] != WOLFSSL_ECC_SECP256R1 ||
        groups->name[1] != WOLFSSL_ECC_SECP384R1) {
        WB_NOTE("supported group list failed");
        wb_fail = 1;
    }
    TLSX_SupportedCurve_FreeAll(groups, NULL);

    if (TLSX_PointFormat_Append(NULL, 0, NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG)
        || TLSX_PointFormat_Append(&formats, 0, NULL) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG)
        || TLSX_PointFormat_New(&formats, 0, NULL) != 0) {
        WB_NOTE("point format list initialization failed");
        wb_fail = 1;
    }
    else {
        for (i = 1; i < sizeof(expected) - 1; i++) {
            if (TLSX_PointFormat_Append(&formats, i, NULL) != 0) {
                wb_fail = 1;
                break;
            }
        }
        if (TLSX_PointFormat_Append(&formats, 1, NULL) != 0 ||
            TLSX_PointFormat_Write(formats, wire) != sizeof(expected) ||
            XMEMCMP(wire, expected, sizeof(expected)) != 0) {
            WB_NOTE("point format order after list growth failed");
            wb_fail = 1;
        }
    }
    TLSX_PointFormat_FreeAll(formats, NULL);
}
#endif

#if defined(WOLFSSL_TLS13) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CA_NAMES)
static void wb_ca_list_append(void)
{
    /* RDN with a single commonName, encoded without the outer SEQUENCE. */
    static const byte dn[] = {
        0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, 'A'
    };
    CertificateAuthority* head = NULL;
    CertificateAuthority* tail = NULL;
    byte copy[sizeof(dn)];

    XMEMCPY(copy, dn, sizeof(copy));
    if (TLSX_CertificateAuthorities_Add_ex(NULL, &tail, dn, sizeof(dn),
            NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        TLSX_CertificateAuthorities_Add_ex(&head, &tail, NULL, sizeof(dn),
            NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        TLSX_CertificateAuthorities_Add_ex(&head, &tail, dn, 0, NULL) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        TLSX_CertificateAuthorities_Add(&head, copy, sizeof(copy), NULL) != 0 ||
        head == NULL ||
        TLSX_CertificateAuthorities_Add_ex(&head, &tail, dn, sizeof(dn),
            NULL) != 0 || tail == NULL || tail != head->next ||
        TLSX_CertificateAuthorities_Add_ex(&head, &tail, dn, sizeof(dn),
            NULL) != 0 || tail == NULL || tail != head->next->next ||
        tail->next != NULL) {
        WB_NOTE("certificate authority append failed");
        wb_fail = 1;
    }
    if (head != NULL) {
        copy[0] = 0;
        if (head->dnSz != sizeof(dn) || XMEMCMP(head->dn, dn, sizeof(dn)) != 0)
            wb_fail = 1;
    }
    TLSX_CertificateAuthorities_FreeAll(head, NULL);
}
#endif

#ifdef HAVE_RPK
static void wb_cert_type_preference(void)
{
    const byte cert[] = {WOLFSSL_CERT_TYPE_X509, WOLFSSL_CERT_TYPE_RPK};
    const byte reversed[] = {WOLFSSL_CERT_TYPE_RPK, WOLFSSL_CERT_TYPE_X509};
    byte type = 0xff;

    if (IsCertTypeListed(cert[1], 0, cert) ||
        IsCertTypeListed(cert[1], 2, NULL) ||
        IsCertTypeListed(cert[1], 1, cert) ||
        !IsCertTypeListed(cert[1], 2, cert) ||
        IsCertTypeListed(cert[1], MAX_CLIENT_CERT_TYPE_CNT + 1, cert) ||
        GetCommonItem(NULL, 2, reversed, 2, &type) ||
        GetCommonItem(cert, 2, NULL, 2, &type) ||
        GetCommonItem(cert, 1, reversed, 1, &type) || type != 0xff ||
        !GetCommonItem(cert, 2, reversed, 2, &type) || type != cert[0] ||
        !GetCommonItem(reversed, 2, cert, 2, &type) || type != reversed[0]) {
        WB_NOTE("certificate type preference failed");
        wb_fail = 1;
    }
}
#endif

#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT)
static void wb_supported_versions(int dtls)
{
    static const struct {
        unsigned long mask;
        byte retry;
        byte downgrade;
        byte tls13;
    } cases[] = {
        {0, 0, 1, 1},
        {0, 0, 0, 1},
        {WOLFSSL_OP_NO_TLSv1_2, 0, 1, 1},
        {WOLFSSL_OP_NO_TLSv1_3, 0, 1, 0},
        {WOLFSSL_OP_NO_TLSv1_3, 1, 1, 1}
    };
    WOLFSSL_CTX* ctx;
    WOLFSSL* ssl;
    byte offer[5];
    byte older = TLSv1_2_MINOR;
    byte newer = TLSv1_3_MINOR;
    size_t i;
    int order;

#ifdef WOLFSSL_DTLS13
    if (dtls) {
        ctx = wolfSSL_CTX_new(wolfDTLSv1_3_client_method());
        older = DTLSv1_2_MINOR;
        newer = DTLSv1_3_MINOR;
    }
    else
#endif
        ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    if (ssl == NULL) {
        wb_fail = 1;
        wolfSSL_CTX_free(ctx);
        return;
    }
    offer[0] = 4;
    offer[1] = offer[3] = ssl->version.major;
    ssl->options.minDowngrade = older;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        ssl->options.mask = cases[i].mask;
        ssl->options.downgrade = cases[i].downgrade;
        ssl->options.serverState = cases[i].retry ?
            SERVER_HELLO_RETRY_REQUEST_COMPLETE : NULL_STATE;
        for (order = 0; order < 2; order++) {
            TLSX* ext = NULL;
            ProtocolVersion version = ssl->version;
            Options opts;
            int ret;

            XMEMSET(&opts, 0, sizeof(opts));
            offer[2] = order ? older : newer;
            offer[4] = order ? newer : older;
            ret = TLSX_SupportedVersions_Parse(ssl, offer, sizeof(offer),
                client_hello, &version, &opts, &ext);
            if (ret != 0 || version.minor != (cases[i].tls13 ? newer : older)
                || opts.tls1_3 != cases[i].tls13 ||
                (cases[i].tls13 && (ext == NULL || !ext->resp ||
                    ext->type != TLSX_SUPPORTED_VERSIONS)) ||
                (!cases[i].tls13 && ext != NULL)) {
                printf("  [wb] supported versions row %u DTLS %d order %d"
                       " failed\n", (unsigned)i, dtls, order);
                wb_fail = 1;
            }
            TLSX_FreeAll(ext, ssl->heap);
        }
    }
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
}
#endif

#if defined(WOLFSSL_TLS13_COOKIE) && defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT)
static void wb_cookie_echo(void)
{
    static const byte cookie[] = {0, 3, 0xa2, 0x11, 0x7d};
    static const byte messages[] = {client_hello, hello_retry_request,
                                    server_hello};
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    TLSX* ext;
    size_t i;

    if (ssl == NULL || TLSX_Cookie_Parse(ssl, cookie, sizeof(cookie),
            client_hello) != WC_NO_ERR_TRACE(HRR_COOKIE_ERROR) ||
        TLSX_Cookie_Parse(ssl, cookie, sizeof(cookie), server_hello) !=
            WC_NO_ERR_TRACE(SANITY_MSG_E) ||
        TLSX_Cookie_Parse(ssl, cookie, sizeof(cookie), hello_retry_request) !=
            0 || !ssl->options.hrrSentCookie) {
        WB_NOTE("retry cookie initialization failed");
        wb_fail = 1;
        goto out;
    }
    ext = TLSX_Find(ssl->extensions, TLSX_COOKIE);
    if (ext == NULL || ext->data == NULL || ext->resp != 1) {
        wb_fail = 1;
        goto out;
    }
    for (i = 0; i < XELEM_CNT(messages); i++) {
        byte wire[sizeof(cookie)] = {0};
        word16 size = 0, end = 0;
        int valid = messages[i] != server_hello;
        int want = valid ? 0 : WC_NO_ERR_TRACE(SANITY_MSG_E);
        if (TLSX_Cookie_GetSize((Cookie*)ext->data, messages[i], &size) !=
                want ||
            TLSX_Cookie_Write((Cookie*)ext->data, wire, messages[i], &end) !=
                want || size != end || size != (valid ? sizeof(cookie) : 0) ||
            (valid && XMEMCMP(wire, cookie, sizeof(cookie)) != 0)) {
            WB_NOTE("retry cookie serialization failed");
            wb_fail = 1;
        }
    }
    if (TLSX_Cookie_Parse(ssl, cookie, sizeof(cookie), client_hello) != 0 ||
            ext->resp != 0) {
        WB_NOTE("retry cookie echo failed");
        wb_fail = 1;
    }
out:
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
}
#endif

#if defined(HAVE_CRL) && (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2))
static void wb_leaf_crl_verdict(void)
{
    static const struct {
        byte enabled, checked, answered;
        int ocsp, crl, expected;
    } cases[] = {
        {0, 1, 0, 0, WC_NO_ERR_TRACE(CRL_CERT_REVOKED), 0},
        {1, 0, 0, 0, WC_NO_ERR_TRACE(CRL_CERT_REVOKED), 0},
        {1, 1, 0, 0, WC_NO_ERR_TRACE(CRL_CERT_REVOKED),
            WC_NO_ERR_TRACE(CRL_CERT_REVOKED)},
        {1, 1, 1, 0, WC_NO_ERR_TRACE(CRL_CERT_REVOKED), 0},
        {1, 1, 0, WC_NO_ERR_TRACE(OCSP_CERT_UNKNOWN), 0, 0},
        {1, 1, 0, WC_NO_ERR_TRACE(OCSP_LOOKUP_FAIL), 0,
            WC_NO_ERR_TRACE(OCSP_LOOKUP_FAIL)},
        {1, 1, 0, WC_NO_ERR_TRACE(OCSP_LOOKUP_FAIL),
            WC_NO_ERR_TRACE(CRL_MISSING), WC_NO_ERR_TRACE(CRL_MISSING)},
        {1, 1, 0, WC_NO_ERR_TRACE(OCSP_CERT_REVOKED),
            WC_NO_ERR_TRACE(CRL_MISSING), WC_NO_ERR_TRACE(OCSP_CERT_REVOKED)}
    };
    static WOLFSSL ssl;
    static WOLFSSL_CTX ctx;
    static WOLFSSL_CERT_MANAGER cm;
    size_t i;

    ssl.ctx = &ctx;
    ctx.cm = &cm;
    for (i = 0; i < XELEM_CNT(cases); i++) {
        cm.crlEnabled = cases[i].enabled;
        ssl.deferredCrlDone = cases[i].checked;
        ssl.deferredCrlRet = cases[i].crl;
        if (TLSX_CSR_LeafCrlCheck(&ssl, cases[i].ocsp, cases[i].answered)
                != cases[i].expected) {
            printf("  [wb] OCSP/CRL verdict row %u failed\n", (unsigned)i);
            wb_fail = 1;
        }
    }
}
#endif

#if defined(HAVE_CERTIFICATE_STATUS_REQUEST) && defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_SERVER)
static int wb_status_cb(WOLFSSL* ssl, void* arg)
{
    (void)ssl;
    (void)arg;
    return WOLFSSL_OCSP_STATUS_CB_OK;
}

static void wb_status_response(void)
{
    static WOLFSSL ssl;
    static WOLFSSL_CTX ctx;
    static WOLFSSL_CERT_MANAGER cm;
    static WOLFSSL_OCSP stapling;
    static CertificateStatusRequest csr;
    static byte response[] = {7, 8};
    static const byte expected[] = {WOLFSSL_CSR_OCSP, 0, 0, 2, 7, 8};
    byte wire[sizeof(expected)] = {0};

    ssl.ctx = &ctx;
    csr.status_type = WOLFSSL_CSR_OCSP;
    if (TLSX_CSR_GetSize_ex(&csr, 0, 0) != 0 ||
        TLSX_CSR_Write_ex(&csr, wire, 0, 0) != 0 ||
        TLSX_CSR_WriteWithStatusCB(&csr, wire, 0) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        goto fail;
    csr.ssl = &ssl;
    if (TLSX_CSR_WriteWithStatusCB(&csr, wire, 0) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        goto fail;
    ctx.cm = &cm;
    if (TLSX_CSR_WriteWithStatusCB(&csr, wire, 0) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        goto fail;
    cm.ocsp_stapling = &stapling;
    if (TLSX_CSR_WriteWithStatusCB(&csr, wire, 0) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        goto fail;
    stapling.statusCb = wb_status_cb;
    ssl.version.major = SSLv3_MAJOR;
    ssl.version.minor = TLSv1_3_MINOR;
    ssl.ocspCsrResp[0].length = sizeof(response);
    if (TLSX_CSR_WriteWithStatusCB(&csr, wire, 0) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        goto fail;
    ssl.ocspCsrResp[0].buffer = response;
    ssl.ocspCsrResp[0].length = 0;
    if (TLSX_CSR_WriteWithStatusCB(&csr, wire, 0) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        goto fail;
    ssl.ocspCsrResp[0].length = sizeof(response);
    if (TLSX_CSR_GetSize_ex(&csr, 0, 0) != sizeof(expected) ||
        TLSX_CSR_Write_ex(&csr, wire, 0, 0) != sizeof(expected) ||
        XMEMCMP(wire, expected, sizeof(expected)) != 0)
        goto fail;
    return;
fail:
    WB_NOTE("certificate status response serialization failed");
    wb_fail = 1;
}
#endif

#ifdef HAVE_SIGNED_CERT_TIMESTAMP
/* TLSX_SCTS_CheckList: (list == NULL) || (length < OPAQUE16_LEN). Every
 * caller passes a buffer, so the NULL row is driven here.
 * TLSX_SCTS_GetList: (ssl->ctx != NULL) && (ssl->ctx->sctListSz != 0). An
 * object always has a context, so the NULL row uses a zeroed object. */
static WOLFSSL     wb_sct_ssl;
static WOLFSSL_CTX wb_sct_ctx;

static void wb_sct_rows(void)
{
    static const byte ok[] = { 0x00, 0x04, 0x00, 0x02, 0x01, 0x02 };
    word16 sz = 1;

    if (TLSX_SCTS_CheckList(NULL, (word16)sizeof(ok)) !=
            WC_NO_ERR_TRACE(BUFFER_ERROR))
        wb_fail = 1;
    if (TLSX_SCTS_CheckList(ok, 1) != WC_NO_ERR_TRACE(BUFFER_ERROR))
        wb_fail = 1;
    if (TLSX_SCTS_CheckList(ok, (word16)sizeof(ok)) != 0)
        wb_fail = 1;

    XMEMSET(&wb_sct_ssl, 0, sizeof(wb_sct_ssl));
    XMEMSET(&wb_sct_ctx, 0, sizeof(wb_sct_ctx));
    if ((TLSX_SCTS_GetList(&wb_sct_ssl, &sz) != NULL) || (sz != 0))
        wb_fail = 1;
    wb_sct_ssl.ctx = &wb_sct_ctx;
    if ((TLSX_SCTS_GetList(&wb_sct_ssl, &sz) != NULL) || (sz != 0))
        wb_fail = 1;
    wb_sct_ctx.sctList = (byte*)ok;
    wb_sct_ctx.sctListSz = (word16)sizeof(ok);
    if ((TLSX_SCTS_GetList(&wb_sct_ssl, &sz) != ok) || (sz != sizeof(ok)))
        wb_fail = 1;
    wb_sct_ctx.sctList = NULL;
    wb_sct_ssl.ctx = NULL;
}
#else
static void wb_sct_rows(void)
{
    WB_NOTE("HAVE_SIGNED_CERT_TIMESTAMP off; SCT rows skipped");
}
#endif /* HAVE_SIGNED_CERT_TIMESTAMP */

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("tls.c white-box supplement\n");
    wb_hmac_outer_hash();
    wb_hmac_updatefinal_ct();
    wb_alpn_new_null();
    wb_alpn_find_nulls();
    wb_set_alpn_nulls();
    wb_use_alpn_null();
    wb_alpn_find_match_null_data();
    wb_sni_parse_rows();
#if defined(HAVE_CRL) && (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2))
    wb_leaf_crl_verdict();
#endif
#if defined(HAVE_CERTIFICATE_STATUS_REQUEST) && defined(WOLFSSL_TLS13) && \
    !defined(NO_WOLFSSL_SERVER)
    wb_status_response();
#endif
#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_WOLFSSL_CLIENT)
    wb_supported_versions(0);
#ifdef WOLFSSL_DTLS13
    wb_supported_versions(1);
#endif
#endif
#if defined(WOLFSSL_TLS13_COOKIE) && defined(WOLFSSL_SEND_HRR_COOKIE) && \
    !defined(NO_WOLFSSL_CLIENT)
    wb_cookie_echo();
#endif
#ifdef HAVE_SUPPORTED_CURVES
    wb_group_and_format_lists();
#endif
#if defined(WOLFSSL_TLS13) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CA_NAMES)
    wb_ca_list_append();
#endif
#ifdef HAVE_RPK
    wb_cert_type_preference();
#endif
#if defined(HAVE_ECH) && defined(WOLFSSL_POST_HANDSHAKE_AUTH) && \
    !defined(NO_WOLFSSL_CLIENT)
    wb_ech_outer_extensions();
#endif
    wb_sct_rows();
    printf("done (%s)\n", wb_fail ? "with failures" : "ok");
    return wb_fail != 0;
}
