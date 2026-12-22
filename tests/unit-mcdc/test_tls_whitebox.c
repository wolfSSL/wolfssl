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

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>
#include <wolfssl/wolfcrypt/hash.h>

#if !defined(WOLFSSL_AEAD_ONLY) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(WOLFSSL_NO_HASH_RAW) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(NO_SHA256)
/* The built-in hash table supplies both sizes together. Simulate a backend
 * that recognizes the digest but cannot supply its block size. */
static int wb_block_error;
static int wb_hash_block_size(enum wc_HashType type)
{
    if (wb_block_error)
        return BAD_FUNC_ARG;
    return wc_HashGetBlockSize(type);
}
#define wc_HashGetBlockSize wb_hash_block_size
#endif

#if defined(WOLFSSL_TLS13) && defined(HAVE_TLS_EXTENSIONS) && \
    (defined(HAVE_ECH) || defined(WOLFSSL_HAVE_MLKEM)) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
/* Only fail allocations in this translation unit. Leave the allocator used
 * by RNG and HPKE operations alone. */
static int wb_alloc_type;
static int wb_alloc_count;
static void* wb_tls_malloc(size_t size, void* heap, int type)
{
    (void)heap;
    if (wb_alloc_count > 0 && type == wb_alloc_type && --wb_alloc_count == 0)
        return NULL;
    return XMALLOC(size, heap, type);
}
#undef XMALLOC
#define XMALLOC(s, h, t) wb_tls_malloc((s), (h), (t))
#endif

#include <src/tls.c>
#undef wc_HashGetBlockSize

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
    if (Hmac_OuterHash(&hmac, mac) != 0)
        wb_fail++;
    wb_block_error = 1;
    if (Hmac_OuterHash(&hmac, mac) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        wb_fail++;
    wb_block_error = 0;
    hmac.macType = (enum wc_HashType)100;
    if (Hmac_OuterHash(&hmac, mac) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        wb_fail++;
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

#if defined(HAVE_TLS_EXTENSIONS) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
/* A disabled ALPN size helper returns zero even for an empty extension.
 * With ALPN enabled a nonempty, oversized list also returns zero. */
static void wb_list_sizes(void)
{
    TLSX ext;
    byte semaphore[9] = {0}; /* TLSX semaphore holds 72 flags. */
    word16 len = 0;
#ifdef HAVE_ALPN
    ALPN item;
    XMEMSET(&item, 0, sizeof(item));
    item.protocol_nameSz = WOLFSSL_MAX_16BIT;
#else
    byte item = 0;
#endif

    XMEMSET(&ext, 0, sizeof(ext));
    ext.type = TLSX_APPLICATION_LAYER_PROTOCOL;
    if (TLSX_GetSize(&ext, semaphore, client_hello, &len) != 0)
        wb_fail++;
    XMEMSET(semaphore, 0, sizeof(semaphore));
    ext.data = &item;
    if (TLSX_GetSize(&ext, semaphore, client_hello, &len) !=
            WC_NO_ERR_TRACE(LENGTH_ERROR))
        wb_fail++;

    /* A null trusted CA list is empty. A list too large for the length
     * prefix is an error. The size calculation never reads the ID bytes. */
    {
#ifdef HAVE_TRUSTED_CA
        TCA ca;
        XMEMSET(&ca, 0, sizeof(ca));
        ca.type = WOLFSSL_TRUSTED_CA_X509_NAME;
        ca.idSz = WOLFSSL_MAX_16BIT;
#else
        byte ca = 0;
#endif
        len = 0;
        ext.type = TLSX_TRUSTED_CA_KEYS;
        ext.data = NULL;
        XMEMSET(semaphore, 0, sizeof(semaphore));
        if (TLSX_GetSize(&ext, semaphore, client_hello, &len) != 0)
            wb_fail++;
        ext.data = &ca;
        XMEMSET(semaphore, 0, sizeof(semaphore));
        if (TLSX_GetSize(&ext, semaphore, client_hello, &len) !=
                WC_NO_ERR_TRACE(LENGTH_ERROR))
            wb_fail++;
    }
}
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
    const byte alpnVal[] = {4, 'h', 't', 't', 'p'};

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
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    if (pext != NULL || sel != NULL || selLen != 0 ||
        TLSX_UseALPN(&ssl->extensions, alpnVal + 1, alpnVal[0], 0,
            ssl->heap) != WOLFSSL_SUCCESS ||
        ALPN_find_match(ssl, &pext, &sel, &selLen, alpnVal,
            sizeof(alpnVal)) != 0 || pext == NULL || sel != alpnVal + 1 ||
        selLen != alpnVal[0])
        wb_fail = 1;
#endif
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

#ifndef NO_WOLFSSL_CLIENT
    /* A server method can require credentials before wolfSSL_new succeeds.
     * This parser uses the request flag for direction. */
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
#else
    ctx = wolfSSL_CTX_new(wolfSSLv23_server_method());
#endif
    if (ctx == NULL)
        return;
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        wolfSSL_CTX_free(ctx);
        return;
    }

    /* Well-formed host-name SNI, nothing configured: the find-miss row. */
    in[0] = 0; in[1] = 4;
    in[2] = WOLFSSL_SNI_HOST_NAME;
    in[3] = 0; in[4] = 1;
    in[5] = 'a';
    (void)TLSX_SNI_Parse(ssl, in, 6, 1);

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(NO_WOLFSSL_SERVER)
    {
        TLSX* saved = ssl->extensions;
        SNI* alternate = NULL;
        TLSX* ext;

        /* Exercise lookup with a list that lacks a host-name entry, then
         * check insertion and replacement without losing the other type. */
        ssl->extensions = NULL;
        if (TLSX_UseSNI(&ssl->extensions, WOLFSSL_SNI_HOST_NAME, "b", 1,
                ssl->heap) != WOLFSSL_SUCCESS)
            wb_fail = 1;
        ext = TLSX_Find(ssl->extensions, TLSX_SERVER_NAME);
        if (ext != NULL && ext->data != NULL) {
            alternate = (SNI*)ext->data;
            alternate->type = 1;
            if (TLSX_SNI_Parse(ssl, in, 6, 1) != 0 ||
                    ext->data != alternate ||
                    TLSX_UseSNI(&ssl->extensions, WOLFSSL_SNI_HOST_NAME,
                        "a", 1, ssl->heap) != WOLFSSL_SUCCESS ||
                    ((SNI*)ext->data)->next != alternate ||
                    TLSX_SNI_Parse(ssl, in, 6, 1) != 0 ||
                    ((SNI*)ext->data)->next != alternate)
                wb_fail = 1;
        }
        else
            wb_fail = 1;
        TLSX_FreeAll(ssl->extensions, ssl->heap);
        ssl->extensions = NULL;
    #if defined(WOLFSSL_TLS13) && defined(HAVE_ECH) && \
        !defined(WOLFSSL_ALWAYS_KEEP_SNI)
        /* Inspect the public name of an outer ClientHello without an
         * application SNI list. An empty ECH config cannot match it. */
        {
            WOLFSSL_ECH ech;
            TLSX outer;
            byte disabled = ssl->options.disableECH;
            XMEMSET(&ech, 0, sizeof(ech));
            XMEMSET(&outer, 0, sizeof(outer));
            outer.type = TLSX_ECH;
            outer.data = &ech;
            ssl->options.disableECH = 0;
            ssl->extensions = &outer;
            if (TLSX_SNI_Parse(ssl, in, 6, 1) != 0 ||
                    ssl->extensions != &outer)
                wb_fail = 1;
            ssl->options.disableECH = disabled;
            ssl->extensions = NULL;
        }
    #endif
        ssl->extensions = saved;
    }
#endif

    /* Configured: the find-hit row. */
    (void)TLSX_UseSNI(&ssl->extensions, WOLFSSL_SNI_HOST_NAME, "a", 1,
                      ssl->heap);
    (void)TLSX_SNI_Parse(ssl, in, 6, 1);

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    /* Without a configured name, a server can skip parsing the list. */
    c16toa(0, in);
    if (TLSX_SNI_Parse(ssl, in, OPAQUE16_LEN, 1) !=
            WC_NO_ERR_TRACE(BUFFER_ERROR))
        wb_fail++;
    c16toa(4, in);
#endif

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
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && defined(OPENSSL_EXTRA)
    /* Only offer TLS 1.3. Test the version floor separately from the
     * per-version disable mask and compare the size and wire encoders. */
    for (i = 0; i < 3; i++) {
        byte wire[16] = {0};
        word16 size = 0, written = 0;
        ssl->options.minDowngrade = (byte)(newer + (i == 1 ?
                (dtls ? -1 : 1) : 0));
        ssl->options.downgrade = 0;
        ssl->options.mask = i == 2 ? WOLFSSL_OP_NO_TLSv1_3 : 0;
        if (TLSX_SupportedVersions_GetSize(ssl, client_hello, &size) != 0 ||
            TLSX_SupportedVersions_Write(ssl, wire, client_hello, &written)
                != 0 || size != written || size != (i == 0 ? 3 : 1) ||
            wire[0] != size - 1)
            wb_fail = 1;
    }
#endif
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

#if defined(HAVE_TLS_EXTENSIONS) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
/* Public setters pass the address of an extension list, even when empty. */
static void wb_extension_arguments(void)
{
    static WOLFSSL ssl;
    TLSX** list = &ssl.extensions;
    int bad = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    (void)bad;
#ifdef HAVE_SNI
    if (TLSX_UseSNI(NULL, WOLFSSL_SNI_HOST_NAME, "a", 1, NULL) != bad ||
        TLSX_UseSNI(list, WOLFSSL_SNI_HOST_NAME, NULL, 1, NULL) != bad ||
        TLSX_UseSNI(list, WOLFSSL_SNI_HOST_NAME, "a", 1, NULL) !=
            WOLFSSL_SUCCESS)
        wb_fail = 1;
#endif
#ifdef HAVE_MAX_FRAGMENT
    if (TLSX_UseMaxFragment(NULL, WOLFSSL_MFL_2_10, NULL) != bad ||
        TLSX_UseMaxFragment(list, WOLFSSL_MFL_2_10, NULL) != WOLFSSL_SUCCESS)
        wb_fail = 1;
#endif
#ifdef HAVE_CERTIFICATE_STATUS_REQUEST
    if (TLSX_UseCertificateStatusRequest(NULL, WOLFSSL_CSR_OCSP, 0, &ssl,
            NULL, INVALID_DEVID) != bad ||
        TLSX_UseCertificateStatusRequest(list, WOLFSSL_CSR_OCSP, 0, &ssl,
            NULL, INVALID_DEVID) != WOLFSSL_SUCCESS)
        wb_fail = 1;
#endif
#ifdef WOLFSSL_TLS13
    if (TLSX_SetSupportedVersions(NULL, &ssl, NULL) != bad ||
        TLSX_SetSupportedVersions(list, NULL, NULL) != bad ||
        TLSX_SetSupportedVersions(list, &ssl, NULL) != 0)
        wb_fail = 1;
#endif
#ifdef HAVE_TRUNCATED_HMAC
    if (TLSX_THM_Parse(&ssl, NULL, 0, 1) != WC_NO_ERR_TRACE(BUFFER_ERROR) ||
        TLSX_THM_Parse(&ssl, (const byte*)"", 0, 1) != 0)
        wb_fail = 1;
#endif
#if defined(HAVE_ENCRYPT_THEN_MAC) && !defined(WOLFSSL_AEAD_ONLY)
    /* A nonempty body fails after the message type check in either hello. */
    if (TLSX_EncryptThenMac_Parse(&ssl, NULL, 1, client_hello) !=
            WC_NO_ERR_TRACE(BUFFER_ERROR) ||
        TLSX_EncryptThenMac_Parse(&ssl, NULL, 1, server_hello) !=
            WC_NO_ERR_TRACE(BUFFER_ERROR) ||
        TLSX_EncryptThenMac_Parse(&ssl, NULL, 1, certificate) !=
            WC_NO_ERR_TRACE(SANITY_MSG_E))
        wb_fail = 1;
#endif
    TLSX_FreeAll(*list, NULL);
    *list = NULL;
}

#if defined(WOLFSSL_TLS13) && !defined(NO_SHA256) && \
    (defined(HAVE_SESSION_TICKET) || !defined(NO_PSK))
/* Reusing an identity updates the existing offer. Length and contents
 * independently distinguish a new identity, including embedded zeros. */
static void wb_psk_identity(void)
{
    TLSX* list = NULL;
    const byte ids[][2] = {{1, 0}, {1, 0}, {1, 2}, {1, 0}};
    const word16 lengths[] = {2, 1, 2, 2};
    PreSharedKey* keys[4] = {NULL, NULL, NULL, NULL};
    word32 i;

    for (i = 0; i < XELEM_CNT(ids); i++) {
        if (TLSX_PreSharedKey_Use(&list, ids[i], lengths[i], i, sha256_mac,
                TLS13_BYTE, TLS_AES_128_GCM_SHA256, 0, &keys[i], NULL) != 0 ||
            keys[i] == NULL)
            break;
    }
    if (i != XELEM_CNT(ids) || keys[0] != keys[3] ||
        keys[0]->ticketAge != 3 || keys[0]->next != keys[1] ||
        keys[1]->next != keys[2] || keys[2]->next != NULL) {
        WB_NOTE("PSK identity lookup failed");
        wb_fail = 1;
    }
    TLSX_FreeAll(list, NULL);
}
#endif

#if defined(WOLFSSL_QUIC) && defined(WOLFSSL_EARLY_DATA)
static void wb_quic_early_data(void)
{
    static WOLFSSL ssl;
    static const WOLFSSL_QUIC_METHOD method = {0};
    static const struct {
        byte quic, response;
        word32 size, expected;
    } cases[] = {
        {0, 1, 7, 7}, {1, 0, 7, 7}, {1, 1, 0, 0},
        {1, 1, 7, WOLFSSL_MAX_32BIT}
    };
    size_t i;

    for (i = 0; i < XELEM_CNT(cases); i++) {
        ssl.quic.method = cases[i].quic ? &method : NULL;
        if (TLSX_EarlyData_Use(&ssl, cases[i].size, cases[i].response) != 0 ||
            ssl.extensions == NULL ||
            ssl.extensions->val != cases[i].expected) {
            WB_NOTE("QUIC early data size failed");
            wb_fail = 1;
        }
    }
    TLSX_FreeAll(ssl.extensions, NULL);
    ssl.extensions = NULL;
}
#endif

#if defined(HAVE_RPK)
static void wb_cert_type_messages(void)
{
    static WOLFSSL ssl;
    static const byte messages[] = {server_hello, encrypted_extensions,
                                    certificate};
    const byte type = WOLFSSL_CERT_TYPE_X509;
    size_t i;

    ssl.options.rpkState.sending_ClientCertTypeCnt = 1;
    ssl.options.rpkState.sending_ClientCertTypes[0] = type;
    ssl.options.rpkState.sending_ServerCertTypeCnt = 1;
    ssl.options.rpkState.sending_ServerCertTypes[0] = type;
    for (i = 0; i < XELEM_CNT(messages); i++) {
        byte expected = messages[i] != certificate;
        ssl.options.rpkState.received_ClientCertTypeCnt = 0;
        ssl.options.rpkState.received_ServerCertTypeCnt = 0;
        if (TLSX_ClientCertificateType_Parse(&ssl, &type, 1, messages[i]) ||
            TLSX_ServerCertificateType_Parse(&ssl, &type, 1, messages[i]) ||
            ssl.options.rpkState.received_ClientCertTypeCnt != expected ||
            ssl.options.rpkState.received_ServerCertTypeCnt != expected) {
            WB_NOTE("certificate type message selection failed");
            wb_fail = 1;
        }
    }
}
#endif

#if defined(WOLFSSL_TLS13) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CA_NAMES)
/* Size-only mode never dereferences the DN. Include the DER SEQUENCE header
 * and both vector lengths when checking the two 16-bit boundaries. */
static void wb_ca_name_sizes(void)
{
    static WOLFSSL ssl;
    static WOLFSSL_CTX ctx;
    CertificateAuthority ca;
    word16 size = 0;
    int err = WC_NO_ERR_TRACE(BUFFER_ERROR);
#ifdef OPENSSL_EXTRA
    WOLFSSL_STACK node;
    WOLFSSL_X509_NAME name;

    XMEMSET(&node, 0, sizeof(node));
    XMEMSET(&name, 0, sizeof(name));
    ssl.ctx = &ctx;
    ssl.options.side = WOLFSSL_CLIENT_END;
    ssl.ca_names = &node;
    if (TLSX_CA_Names_Write(&ssl, NULL, &size) != 0 || size != 2)
        wb_fail = 1;
    node.data.name = &name;
    size = 0;
    if (TLSX_CA_Names_Write(&ssl, NULL, &size) != 0 || size != 2)
        wb_fail = 1;
    size = 0;
    name.rawLen = WOLFSSL_MAX_16BIT;
    if (TLSX_CA_Names_Write(&ssl, NULL, &size) != err)
        wb_fail = 1;
    name.rawLen -= 4;
    if (TLSX_CA_Names_Write(&ssl, NULL, &size) != err)
        wb_fail = 1;
    name.rawLen -= 4;
    if (TLSX_CA_Names_Write(&ssl, NULL, &size) != 0 ||
        size != WOLFSSL_MAX_16BIT)
        wb_fail = 1;
    ssl.ca_names = NULL;
#else
    ssl.ctx = &ctx;
#endif
    size = 0;
    ca.next = NULL;
    ca.dnSz = WOLFSSL_MAX_16BIT;
    ssl.ws_ca_names = &ca;
    if (TLSX_CA_Names_Write(&ssl, NULL, &size) != err)
        wb_fail = 1;
    ca.dnSz -= 4;
    if (TLSX_CA_Names_Write(&ssl, NULL, &size) != err)
        wb_fail = 1;
    ca.dnSz -= 4;
    if (TLSX_CA_Names_Write(&ssl, NULL, &size) != 0 ||
        size != WOLFSSL_MAX_16BIT)
        wb_fail = 1;
    ssl.ws_ca_names = NULL;
}
#endif

#if defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_TLS12)
/* Public parsing always has a context. Check the helper's state handling
 * without changing pointers owned by a live connection. */
static int wb_custom_ext_state(void)
{
    static WOLFSSL ssl;
    static WOLFSSL_CTX ctx;
    static WOLFSSL_CustomExt method;
    static Arrays arrays;
    static WOLFSSL_SESSION session;
    word16 size = 0;
    int found;
    int i;

    method.ext_type = 0x4242;
    ssl.version.major = SSLv3_MAJOR;
    ssl.version.minor = TLSv1_2_MINOR;
    for (i = 0; i < 2; i++) {
        if (wolfssl_local_TLSX_CustomExt_BuildRequest(&ssl, &size) ||
            size != 0 || TLSX_CustomExt_Parse(&ssl, server_hello,
                method.ext_type, NULL, 0, &found) || found)
            return 1;
        ssl.ctx = &ctx;
    }
    ctx.customExt = &method;
    if (wolfssl_local_TLSX_CustomExt_BuildRequest(&ssl, &size) || size != 4)
        goto fail;
    if (TLSX_CustomExt_Parse(&ssl, certificate, method.ext_type, NULL, 0,
            &found) || found)
        goto fail;
#ifdef WOLFSSL_TLS13
    ssl.version.minor = TLSv1_3_MINOR;
    if (TLSX_CustomExt_Parse(&ssl, server_hello, method.ext_type, NULL, 0,
            &found) || found)
        goto fail;
    ssl.version.minor = TLSv1_2_MINOR;
#endif
    /* Only the last row has a confirmed, nonempty session ID echo. */
    ssl.options.resuming = 1;
    ssl.options.haveSessionId = 1;
    for (i = 0; i < 6; i++) {
        ssl.arrays = i == 0 ? NULL : &arrays;
        ssl.session = i == 1 ? NULL : &session;
        arrays.sessionIDSz = i == 2 ? 0 : 1;
        session.sessionIDSz = i == 3 ? 2 : 1;
        session.sessionID[0] = (byte)(i == 4);
        if (TLSX_CustomExt_Parse(&ssl, server_hello, method.ext_type, NULL, 0,
                &found) || found != (i != 5))
            goto fail;
    }
    ssl.ctx = NULL;
    return wolfssl_local_TLSX_CustomExt_BuildRequest(&ssl, &size);
fail:
    ssl.ctx = NULL;
    (void)wolfssl_local_TLSX_CustomExt_BuildRequest(&ssl, &size);
    return 1;
}
#endif

#if defined(WOLFSSL_TLS13) && defined(HAVE_ECH)
/* The inner parser receives an already decoded ClientHello. Use the same
 * framing for each case and vary the outer extension reference vector. */
static int wb_ech_outer_refs(void)
{
    static WOLFSSL ssl;
    static WOLFSSL_SESSION session;
    static const byte hello[] = {
        3, 3, /* legacy_version and random */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 2, 0x13, 1, 1, 0, /* session ID, suites, compression */
        0, 4, 0, 23, 0, 0       /* empty extended_master_secret */
    };
    /* Encoded byte count and actual byte count of the reference list. */
    static const word16 lengths[][2] = {{2, 1}, {0, 0}, {255, 255}, {2, 2}};
    const word32 base = sizeof(hello) - 4;
    WOLFSSL_ECH ech;
    byte* body;
    size_t i;
    int ret;
    int bad = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    int failed = 1;

    ssl.session = &session;
    XMEMSET(&ech, 0, sizeof(ech));
    if (TLSX_ECH_ExpandOuterExtensions(&ssl, NULL, NULL) != bad ||
        TLSX_ECH_ExpandOuterExtensions(&ssl, &ech, NULL) != bad)
        return 1;
    ech.innerClientHello = (byte*)XMALLOC(HANDSHAKE_HEADER_SZ + base + 260,
        NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (ech.innerClientHello == NULL)
        return 1;
    if (TLSX_ECH_ExpandOuterExtensions(&ssl, &ech, NULL) != bad)
        goto out;
    ech.aad = hello;
    ech.aadLen = sizeof(hello);
    body = ech.innerClientHello + HANDSHAKE_HEADER_SZ;
    XMEMCPY(body, hello, base);
    c16toa(0, body + base - 2);
    ech.innerClientHelloLen = base;
    if (TLSX_ECH_ExpandOuterExtensions(&ssl, &ech, NULL) != 0 ||
        ech.innerClientHelloLen != base)
        goto out;
    for (i = 0; i < XELEM_CNT(lengths); i++) {
        word16 len = lengths[i][1] + 1;
        body = ech.innerClientHello + HANDSHAKE_HEADER_SZ;
        c16toa(len + 4, body + base - 2);
        c16toa(TLSXT_ECH_OUTER_EXTENSIONS, body + base);
        c16toa(len, body + base + 2);
        body[base + 4] = (byte)lengths[i][0];
        XMEMSET(body + base + 5, 0, 255);
        c16toa(23, body + base + 5);
        ech.innerClientHelloLen = base + 4 + len;
        ret = TLSX_ECH_ExpandOuterExtensions(&ssl, &ech, NULL);
        if (ret != (i == 3 ? 0 : WC_NO_ERR_TRACE(BUFFER_ERROR)))
            goto out;
    }
    if (ech.innerClientHelloLen != sizeof(hello) ||
        XMEMCMP(ech.innerClientHello + HANDSHAKE_HEADER_SZ, hello,
            sizeof(hello)) != 0)
        goto out;
    /* With no references left, only a session ID change requires a copy. */
    session.sessionIDSz = 1;
    session.sessionID[0] = 7;
    if (TLSX_ECH_ExpandOuterExtensions(&ssl, &ech, NULL) == 0 &&
        ech.innerClientHelloLen == sizeof(hello) + 1 &&
        ech.innerClientHello[HANDSHAKE_HEADER_SZ + OPAQUE16_LEN + RAN_LEN] == 1)
        failed = 0;
out:
    XFREE(ech.innerClientHello, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return failed;
}

#ifdef HAVE_TRUNCATED_HMAC
/* Exercise the two passes independently. The backing buffer has room for a
 * complete extension even where its offset cannot fit in a wire word16. */
static int wb_ech_lengths(void)
{
    static WOLFSSL ssl;
    static WOLFSSL_CTX ctx;
    static WOLFSSL_ECH ech;
    static TLSX ext, other;
    static byte out[WOLFSSL_MAX_16BIT + 32];
    byte seen[9]; /* TLSX semaphore holds 72 flags. */
    byte mask[sizeof(seen)];
    static const byte messages[] = { client_hello, certificate_request,
                                      server_hello };
    int bad = WC_NO_ERR_TRACE(BUFFER_E);
    word16 pos, count;
    size_t i;
    int encoded, attached;

    ext.type = TLSX_ECH;
    ext.data = &ech;
    other.type = TLSX_TRUNCATED_HMAC;
    ext.next = &other;
    ssl.extensions = &ext;
    ech.type = ECH_TYPE_INNER;
    ech.state = ECH_WRITE_REAL;
    for (i = 0; i < XELEM_CNT(messages); i++) {
        int resp;
        for (resp = 0; resp <= 1; resp++) {
            int expected = messages[i] != server_hello || resp;
            other.resp = (byte)resp;
            XMEMSET(seen, 0, sizeof(seen));
            XMEMSET(mask, 0, sizeof(mask));
            if (TLSX_ECH_BuildOuterExtensions(&ssl, &ech, seen, messages[i],
                    out, NULL, &count, mask) != 0 ||
                    count != expected)
                return 1;
        }
    }

    /* Both an empty extension list and a context-less list are legal
     * inputs to the internal size and write helpers. */
    ssl.extensions = NULL;
    pos = 0;
    if (TLSX_GetSizeWithEch(&ssl, seen, client_hello, &pos) != 0 ||
        TLSX_WriteWithEch(&ssl, out, seen, client_hello, &pos) != 0 || pos != 0)
        return 1;
    ssl.extensions = &ext;
    for (attached = 0; attached <= 1; attached++) {
        ssl.ctx = attached ? &ctx : NULL;
        for (encoded = 0; encoded <= 1; encoded++) {
            word16 sz = 0;
            ech.writeEncoded = (byte)encoded;
            XMEMSET(seen, 0, sizeof(seen));
            if (TLSX_GetSizeWithEch(&ssl, seen, client_hello, &sz) != 0 ||
                sz != (encoded ? 12 : 9))
                return 1;
            XMEMSET(seen, 0, sizeof(seen));
            pos = 0;
            if (TLSX_WriteWithEch(&ssl, out, seen, client_hello, &pos) != 0 ||
                pos != sz)
                return 1;
        }
    }

    /* Overflow in the reference list, an ordinary extension, or the final
     * ECH entry must propagate to the caller. */
    for (i = 0; i < 3; i++) {
        word16 start = (word16)(WOLFSSL_MAX_16BIT - (i == 2 ? 4 : 0));
        ech.writeEncoded = (byte)(i == 0);
        pos = start;
        XMEMSET(seen, 0, sizeof(seen));
        if (TLSX_GetSizeWithEch(&ssl, seen, client_hello, &pos) != bad)
            return 1;
        pos = start;
        XMEMSET(seen, 0, sizeof(seen));
        if (TLSX_WriteWithEch(&ssl, out, seen, client_hello, &pos) != bad ||
                pos != (i == 2 ? WOLFSSL_MAX_16BIT : start))
            return 1;
    }
    return 0;
}

#endif /* HAVE_TRUNCATED_HMAC */

static int wb_ech_setup(void)
{
    WOLFSSL_EchConfig config;
    EchCipherSuite suite;
    WC_RNG rng;
    TLSX* list = NULL;
    char name[] = "example.com";
    int i, ret, failed = 0;

    XMEMSET(&config, 0, sizeof(config));
    config.kemId = DHKEM_X25519_HKDF_SHA256;
    config.publicName = name;
    suite.kdfId = HKDF_SHA256;
    suite.aeadId = HPKE_AES_128_GCM;
    config.cipherSuites = &suite;
    config.numCipherSuites = 1;
    if (EchConfigGetSupportedCipherSuite(&config) < 0)
        return 0;
    if (wc_InitRng(&rng) != 0)
        return 1;

    /* SNI data, SNI list node, ECH list node. No partial list should
     * escape on failure. The last call builds the complete list. */
    wb_alloc_type = DYNAMIC_TYPE_TLSX;
    for (i = 3; i >= 0; i--) {
        wb_alloc_count = i;
        ret = TLSX_ECH_Use(&config, &list, NULL, &rng);
        wb_alloc_count = 0;
        if (i > 0 ? (ret != WC_NO_ERR_TRACE(MEMORY_E) || list != NULL) :
                (ret != 0 || list == NULL))
            failed = 1;
        TLSX_FreeAll(list, NULL);
        list = NULL;
    }
    wc_FreeRng(&rng);
    return failed;
}

static int wb_ech_states(void)
{
    static WOLFSSL ssl;
    static WOLFSSL_EchConfig config;
    static TLSX ext;
    static WOLFSSL_ECH ech;
    static const EchState states[] = {ECH_WRITE_NONE, ECH_PARSED_INTERNAL,
                                      ECH_WRITE_REAL};
    byte buf[ECH_ACCEPT_CONFIRMATION_SZ] = {0};
    word16 offset;
    size_t i;
    int bad = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    static Hpke hpke;
    static HpkeBaseContext hpkeCtx;
    static TLSX extra;
    static EchCipherSuite suites[2];
    int ret;

    if (TLSX_FinalizeEch(NULL, &ech, buf, sizeof(buf)) != bad ||
        TLSX_FinalizeEch(&ssl, NULL, buf, sizeof(buf)) != bad ||
        TLSX_FinalizeEch(&ssl, &ech, NULL, sizeof(buf)) != bad)
        return 1;
    /* A pre-existing context skips setup. Fail the AAD copy before seal. */
    ech.hpke = &hpke;
    ech.hpkeContext = &hpkeCtx;
    wb_alloc_type = DYNAMIC_TYPE_TMP_BUFFER;
    wb_alloc_count = 1;
    ret = TLSX_FinalizeEch(&ssl, &ech, buf, sizeof(buf));
    wb_alloc_count = 0;
    ech.hpke = NULL;
    ech.hpkeContext = NULL;
    if (ret != WC_NO_ERR_TRACE(MEMORY_E))
        return 1;

    ech.type = ECH_TYPE_INNER;
    for (i = 0; i < XELEM_CNT(states); i++) {
        int expected = states[i] == ECH_WRITE_REAL;
        ech.state = states[i];
        offset = 0;
        if (TLSX_ECH_GetSize(&ech, client_hello) != expected ||
            TLSX_ECH_Write(&ech, client_hello, buf, &offset) != 0 ||
            offset != expected)
            return 1;
    }

    /* No HPKE operation is needed to check the arguments and enc length. */
    ech.encLen = 1;
    if (TLSX_ExtractEch(NULL, &ech, &config, buf, sizeof(buf)) != bad ||
        TLSX_ExtractEch(&ssl, NULL, &config, buf, sizeof(buf)) != bad ||
        TLSX_ExtractEch(&ssl, &ech, NULL, buf, sizeof(buf)) != bad ||
        TLSX_ExtractEch(&ssl, &ech, &config, NULL, sizeof(buf)) != bad ||
        TLSX_ExtractEch(&ssl, &ech, &config, buf, sizeof(buf)) != bad)
        return 1;

    /* One suite differs in the KDF only, the other in the AEAD only. */
    config.kemId = DHKEM_X25519_HKDF_SHA256;
    ech.encLen = wc_HpkeKemGetEncLen(config.kemId);
    ech.cipherSuite.kdfId = HKDF_SHA256;
    ech.cipherSuite.aeadId = HPKE_AES_128_GCM;
    suites[0].aeadId = ech.cipherSuite.aeadId;
    suites[1].kdfId = ech.cipherSuite.kdfId;
    config.cipherSuites = suites;
    config.numCipherSuites = 2;
    if (TLSX_ExtractEch(&ssl, &ech, &config, buf, sizeof(buf)) != bad)
        return 1;
    suites[1].aeadId = ech.cipherSuite.aeadId;
    wb_alloc_type = DYNAMIC_TYPE_TMP_BUFFER;
    wb_alloc_count = 1;
    ret = TLSX_ExtractEch(&ssl, &ech, &config, buf, sizeof(buf));
    wb_alloc_count = 0;
    if (ret != WC_NO_ERR_TRACE(MEMORY_E))
        return 1;

    if (TLSX_EchReplaceExtensions(&ssl, 1) != 0)
        return 1;
    /* HRR confirmation needs both the extension and its ECH state. */
    if (TLSX_ECH_Parse(&ssl, buf, sizeof(buf), hello_retry_request) != 0)
        return 1;
    ssl.echConfigs = &config;
    if (TLSX_ECH_Parse(&ssl, buf, sizeof(buf), hello_retry_request) != bad)
        return 1;
    ext.type = TLSX_ECH;
    ssl.extensions = &ext;
    if (TLSX_EchReplaceExtensions(&ssl, 1) != 0)
        return 1;
    if (TLSX_ECH_Parse(&ssl, buf, sizeof(buf), hello_retry_request) != bad ||
        TLSX_ECH_Parse(&ssl, buf, sizeof(buf), client_hello) != 0)
        return 1;
    ext.data = &ech;
    if (TLSX_EchReplaceExtensions(&ssl, 1) != 0 ||
        TLSX_EchExposeExtensions(&ssl, &ech, 1, 1) != bad ||
        TLSX_EchExposeExtensions(&ssl, &ech, 0, 1) != 0)
        return 1;
    extra.type = TLSX_SERVER_NAME;
    ech.extensions = &extra;
    if (TLSX_EchExposeExtensions(&ssl, &ech, 0, 1) !=
            WC_NO_ERR_TRACE(BAD_STATE_E) || ext.next != &extra ||
            ech.extensions != NULL)
        return 1;
    ext.next = NULL;
    if (TLSX_ECH_Parse(&ssl, buf, sizeof(buf), hello_retry_request) != 0 ||
        ech.confBuf != buf ||
        TLSX_ECH_Parse(&ssl, buf, sizeof(buf), client_hello) != 0)
        return 1;

    ech.echConfig = &config;
    buf[0] = ECH_TYPE_INNER;
    if (TLSX_ECH_Parse(&ssl, buf, 1, client_hello) !=
            WC_NO_ERR_TRACE(INVALID_PARAMETER))
        return 1;
    ssl.options.echProcessingInner = 1;
    if (TLSX_ECH_Parse(&ssl, buf, 1, client_hello) ||
        ech.state != ECH_PARSED_INTERNAL)
        return 1;
    buf[0] = ECH_TYPE_OUTER;
    if (TLSX_ECH_Parse(&ssl, buf, 1, client_hello) !=
            WC_NO_ERR_TRACE(INVALID_PARAMETER))
        return 1;
    ssl.options.echProcessingInner = 0;
    return TLSX_ECH_Parse(&ssl, buf, 1, client_hello) !=
        WC_NO_ERR_TRACE(BUFFER_ERROR);
}
#endif
#endif

#if defined(HAVE_TLS_EXTENSIONS) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(NO_WOLFSSL_CLIENT)
#ifdef HAVE_SUPPORTED_CURVES
/* Distinguish an absent list, an allocated but empty list, and a
 * single-element list. Keep the fixture separate from the SSL's extensions. */
static int wb_group_lookup(WOLFSSL* ssl)
{
    TLSX ext;
    TLSX* copy = NULL;
    TLSX* saved = ssl->extensions;
    SupportedCurves* group = NULL;
    int count, failed = 0;
    word16 name = WOLFSSL_ECC_SECP256R1;

    if (TLSX_SupportedCurve_New(&group, name, ssl->heap) != 0)
        return 1;
    XMEMSET(&ext, 0, sizeof(ext));
    ext.type = TLSX_SUPPORTED_GROUPS;
    ssl->extensions = &ext;
    for (count = -1; count <= 1; count++) {
        ext.data = count < 0 ? NULL : group;
        group->count = count > 0 ? 1 : 0;
        if (TLSX_SupportedCurve_IsSupported(ssl, name) != (count > 0) ||
            TLSX_SupportedCurve_IsSupported(ssl, WOLFSSL_ECC_SECP384R1) ||
            TLSX_SupportedCurve_Copy(&ext, &copy, ssl->heap) != 0 ||
            (copy != NULL) != (count > 0))
            failed = 1;
        TLSX_FreeAll(copy, ssl->heap);
        copy = NULL;
    #if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_SERVER_GROUPS_EXT)
        if (TLSX_SupportedCurve_Preferred(ssl, 0) !=
                (count > 0 ? (int)name : WC_NO_ERR_TRACE(BAD_FUNC_ARG)))
            failed = 1;
    #endif
    #ifndef NO_WOLFSSL_SERVER
        #if !defined(NO_DH) && !defined(WOLFSSL_NO_TLS12)
        if (wolfssl_local_TLSX_SupportedFFDHE_Set(ssl) != 0)
            failed = 1;
        #endif
        #if defined(HAVE_ECC) && !defined(NO_ECC256)
        {
            word32 oid = 0;
            int ret = TLSX_ValidateSupportedCurves(ssl, ECC_BYTE, 0, &oid);
            if (count < 1 && ret != 0)
                failed = 1;
        }
        #endif
    #endif
    }
#ifndef NO_WOLFSSL_SERVER
    {
        static const byte formats[] = {1, WOLFSSL_EC_PF_UNCOMPRESSED};
        if (TLSX_PointFormat_Parse(ssl, formats, 0, 0) !=
                WC_NO_ERR_TRACE(BUFFER_ERROR) ||
            TLSX_PointFormat_Parse(ssl, formats, 1, 0) !=
                WC_NO_ERR_TRACE(BUFFER_ERROR) ||
            TLSX_PointFormat_Parse(ssl, formats, sizeof(formats), 0) != 0)
            failed = 1;
    }
    #if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_SERVER_GROUPS_EXT) && \
        defined(HAVE_ECC) && !defined(NO_ECC256)
    /* With no peer list, priority checking returns our own list. */
    ssl->numGroups = 1;
    ssl->group[0] = name;
    if (wolfssl_local_TLSX_SupportedCurve_CheckPriority(ssl) != 0 || ext.resp)
        failed = 1;
    ext.data = NULL;
    if (wolfssl_local_TLSX_SupportedCurve_CheckPriority(ssl) != 0 ||
            !ext.resp || !TLSX_SupportedCurve_IsSupported(ssl, name))
        failed = 1;
    TLSX_SupportedCurve_FreeAll((SupportedCurves*)ext.data, ssl->heap);
    #endif
#endif
    ssl->extensions = saved;
    TLSX_SupportedCurve_FreeAll(group, ssl->heap);
    return failed;
}
#endif

#if defined(HAVE_SUPPORTED_CURVES) && !defined(NO_WOLFSSL_SERVER) && \
    !defined(NO_DH) && !defined(WOLFSSL_NO_TLS12) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_FFDHE) && defined(HAVE_PUBLIC_FFDHE) && \
    defined(HAVE_FFDHE_2048)
#define WB_GROUP_BOUNDS
static int wb_group_bounds(WOLFSSL* ssl)
{
    SupportedCurves* offered = NULL;
    int failed = 0, i;
    if (TLSX_SupportedCurve_New(&offered, WOLFSSL_FFDHE_2048, ssl->heap) != 0)
        return 1;
    ssl->numGroups = 1;
    ssl->group[0] = WOLFSSL_FFDHE_2048;
    for (i = -1; i <= 1; i++) {
        ssl->options.minDhKeySz = (word16)(256 + (i > 0));
        ssl->options.maxDhKeySz = (word16)(256 - (i < 0));
        ssl->options.haveDH = 0;
        if (tlsx_ffdhe_find_group(ssl, offered) != 0 ||
            ssl->options.haveDH != (i == 0))
            failed = 1;
    }
    /* A group without a parameter table must report an error. */
    ssl->group[0] = offered->name[0] = WOLFSSL_FFDHE_2048 + 5;
    if (tlsx_ffdhe_find_group(ssl, offered) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    TLSX_SupportedCurve_FreeAll(offered, ssl->heap);
    return failed;
}
#endif

#if defined(WOLFSSL_TLS13) && defined(HAVE_SUPPORTED_CURVES) && \
    defined(WOLFSSL_HAVE_MLKEM) && !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE) && \
    !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE)
#define WB_HYBRID_GROUPS
/* Compare an unknown group with the first enabled mapping. Stop at the
 * first list allocation on a valid mapping, before processing key data. */
static int wb_hybrid_groups(WOLFSSL* ssl)
{
    KeyShareEntry entry;
    byte data = 0;
    int i, expected, ret;
    if (pqc_hybrid_mapping[0].hybrid == 0)
        return 0;
    wb_alloc_type = DYNAMIC_TYPE_TLSX;
    for (i = 0; i < 2; i++) {
        XMEMSET(&entry, 0, sizeof(entry));
        entry.group = i ? (word16)pqc_hybrid_mapping[0].hybrid : 0;
        expected = i ? WC_NO_ERR_TRACE(MEMORY_ERROR) :
            WC_NO_ERR_TRACE(BAD_FUNC_ARG);
        wb_alloc_count = i;
        ret = TLSX_KeyShare_GenPqcHybridKeyClient(ssl, &entry);
        wb_alloc_count = 0;
        if (ret != expected || entry.pubKey != NULL)
            return 1;
        entry.ke = &data;
        wb_alloc_count = i;
        ret = TLSX_KeyShare_ProcessPqcHybridClient(ssl, &entry);
        wb_alloc_count = 0;
        if (ret != expected)
            return 1;
        entry.ke = NULL;
        wb_alloc_count = i;
        ret = TLSX_KeyShare_HandlePqcHybridKeyServer(ssl, &entry, &data, 1);
        wb_alloc_count = 0;
        if (ret != expected || entry.pubKey != NULL)
            return 1;
    }
    return 0;
}
#endif

static int wb_extension_limits(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    WOLFSSL* ssl;
    int failed = 0;
    if (ctx == NULL)
        return 1;
    ssl = wolfSSL_new(ctx);
    wolfSSL_CTX_free(ctx);
    if (ssl == NULL)
        return 1;
#ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
    {
        static CertificateStatusRequestItemV2 csr;
        TLSX ext;

        XMEMSET(&ext, 0, sizeof(ext));
        ext.next = ssl->extensions;
        ext.type = TLSX_STATUS_REQUEST_V2;
        ext.data = &csr;
        csr.status_type = WOLFSSL_CSR2_OCSP_MULTI;
        csr.requests = 1;
        ssl->extensions = &ext;
        if (TLSX_CSR2_ChainFallback(ssl, 0) != 0 ||
            TLSX_CSR2_ChainFallback(ssl, MAX_CHAIN_DEPTH + 1) != 0)
            failed = 1;
        ssl->extensions = ext.next;
    }
#endif
#ifdef HAVE_SUPPORTED_CURVES
    if (wb_group_lookup(ssl)) {
        WB_NOTE("supported group lookup failed");
        failed = 1;
    }
#endif
#ifdef WB_GROUP_BOUNDS
    if (wb_group_bounds(ssl)) {
        WB_NOTE("FFDHE group size failed");
        failed = 1;
    }
#endif
#ifdef WOLFSSL_HAVE_OUR_CERT_SIGALGO
    {
        word16 len = 0;
        WOLFSSL_CTX* saved = ssl->ctx;
        ssl->options.ownCertSigAlgo = 0;
        if (GetOurCertSigAlgo(ssl, &len) != saved->ourCertSigAlgo ||
                len != saved->ourCertSigAlgoSz)
            failed = 1;
        ssl->ctx = NULL;
        if (GetOurCertSigAlgo(ssl, &len) != ssl->ourCertSigAlgo ||
                len != ssl->ourCertSigAlgoSz)
            failed = 1;
        ssl->ctx = saved;
    }
#endif
#if defined(WOLFSSL_TLS13) && !defined(WOLFSSL_NO_TLS12) && \
    defined(HAVE_SESSION_TICKET) && !defined(NO_WOLFSSL_SERVER)
    {
        byte data[] = {1};
        SessionTicketEncCb saved = ssl->ctx->ticketEncCb;
        ssl->ctx->ticketEncCb = NULL;
        ssl->options.resuming = 1;
        ssl->version = MakeTLSv1_3();
        if (TLSX_SessionTicket_Parse(ssl, data, 1, 1) != 0 ||
                !ssl->options.resuming)
            failed = 1;
        ssl->version = MakeTLSv1_2();
        if (TLSX_SessionTicket_Parse(ssl, data, 0, 1) != 0 ||
                !ssl->options.resuming ||
                TLSX_SessionTicket_Parse(ssl, data, 1, 1) != 0 ||
                ssl->options.resuming)
            failed = 1;
        ssl->ctx->ticketEncCb = saved;
    }
#endif
#if defined(WOLFSSL_TLS13_COOKIE) && defined(WOLFSSL_SEND_HRR_COOKIE) && \
    defined(WOLFSSL_DTLS13) && !defined(WOLFSSL_NO_TLS12)
    {
        static const byte cookie[] = {0, 1, 0x21};
        ProtocolVersion version = ssl->version;
        ssl->options.dtls = 1;
        ssl->version.major = DTLS_MAJOR;
        ssl->version.minor = DTLSv1_2_MINOR;
        if (TLSX_Cookie_Parse(ssl, cookie, sizeof(cookie), client_hello) !=
                WC_NO_ERR_TRACE(HRR_COOKIE_ERROR))
            failed = 1;
        ssl->version.minor = DTLSv1_3_MINOR;
        if (TLSX_Cookie_Parse(ssl, cookie, sizeof(cookie), client_hello) != 0 ||
                TLSX_Find(ssl->extensions, TLSX_COOKIE) == NULL)
            failed = 1;
        ssl->options.dtls = 0;
        ssl->version = version;
    }
#endif
#if !defined(WOLFSSL_NO_TLS12) && !defined(NO_SHA256)
    ssl->version = MakeTLSv1_2();
    ssl->specs.key_size = ssl->specs.hash_size = ssl->specs.iv_size = 0;
    if (DeriveTlsKeys(ssl) != WC_NO_ERR_TRACE(BUFFER_E))
        failed = 1;
    ssl->specs.key_size = MAX_PRF_DIG;
    if (DeriveTlsKeys(ssl) != WC_NO_ERR_TRACE(BUFFER_E))
        failed = 1;
    ssl->specs.key_size = 16;
    ssl->specs.mac_algorithm = sha256_mac;
    if (DeriveTlsKeys(ssl) != 0)
        failed = 1;
#endif
#ifdef WB_HYBRID_GROUPS
    if (wb_hybrid_groups(ssl)) {
        WB_NOTE("hybrid group lookup failed");
        failed = 1;
    }
#endif
    wolfSSL_free(ssl);
    return failed;
}
#endif

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("tls.c white-box supplement\n");
#if defined(HAVE_TLS_EXTENSIONS) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
#ifndef NO_WOLFSSL_CLIENT
    if (wb_extension_limits()) {
        WB_NOTE("extension limits failed");
        wb_fail = 1;
    }
#endif
    wb_extension_arguments();
    wb_list_sizes();
#ifdef HAVE_RPK
    wb_cert_type_messages();
#endif
#if defined(WOLFSSL_TLS13) && !defined(NO_CERTS) && \
    !defined(WOLFSSL_NO_CA_NAMES)
    wb_ca_name_sizes();
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFSSL_NO_TLS12)
    if (wb_custom_ext_state()) {
        WB_NOTE("custom extension state failed");
        wb_fail = 1;
    }
#endif
#if defined(WOLFSSL_TLS13) && defined(HAVE_ECH)
    if (wb_ech_states() || wb_ech_outer_refs() || wb_ech_setup()) {
        WB_NOTE("ECH state failed");
        wb_fail = 1;
    }
#ifdef HAVE_TRUNCATED_HMAC
    if (wb_ech_lengths()) {
        WB_NOTE("ECH extension length failed");
        wb_fail = 1;
    }
#endif
#endif
#if defined(WOLFSSL_TLS13) && !defined(NO_SHA256) && \
    (defined(HAVE_SESSION_TICKET) || !defined(NO_PSK))
    wb_psk_identity();
#endif
#if defined(WOLFSSL_QUIC) && defined(WOLFSSL_EARLY_DATA)
    wb_quic_early_data();
#endif
#endif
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
    printf("done (%s)\n", wb_fail ? "with failures" : "ok");
    return wb_fail != 0;
}
