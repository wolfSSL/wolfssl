/* mtc_client.c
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

/* Merkle Tree Certificates example: a TLS client that authenticates a server
 * with a Merkle Tree certificate (draft-ietf-plants-merkle-tree-certs-08).
 *
 * The Merkle Tree CA is trusted by loading its CA certificate (Section 5.5)
 * like any other trust anchor. That trusts the CA's own cosigner. The rest of
 * the relying party's configuration is applied to the loaded CA, by CA ID,
 * through the wolfSSL_CertManagerMtc*() APIs:
 *
 *   - other cosigners and how many of them a standalone certificate needs
 *     (Section 7.3),
 *   - trusted subtrees, which authenticate landmark-relative certificates
 *     (Section 7.4),
 *   - revoked serial number ranges (Section 7.5).
 *
 * Run mtc_client -? for the options. See examples/mtc/README.md.
 */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif

#ifndef WOLFSSL_USER_SETTINGS
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <stdio.h>
#include <string.h>

#if defined(WOLFSSL_MTC) && defined(WOLFSSL_ASN_TEMPLATE) && \
    !defined(NO_ASN) && !defined(NO_CERTS) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_FILESYSTEM) && defined(WOLFSSL_PEM_TO_DER) && \
    !defined(USE_WINDOWS_API)

#include <wolfssl/wolfcrypt/mtc.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <unistd.h>

#define DEFAULT_HOST        "localhost"
#define DEFAULT_PORT        "11111"
#define DEFAULT_CA          "certs/mtc/ca-cert.pem"
#define DEFAULT_MSG         "hello wolfssl!"

/* Largest certificate or public key file read. */
#define MAX_FILE_SZ         (64 * 1024)
/* Limits on the options that can be repeated. */
#define MAX_COSIGNERS       8
#define MAX_SUBTREES        WOLFSSL_MTC_MAX_TRUSTED_SUBTREES
#define MAX_REVOKED         16
#define MAX_TRUST_ANCHORS   8

/* A trusted subtree as loaded from the -L file. */
typedef struct Subtree {
    word32 logNumber;
    word64 start;
    word64 end;
} Subtree;

typedef struct Config {
    const char* host;
    const char* port;
    const char* name;
    const char* caFile;
    const char* subtreesFile;
    const char* msg;
    const char* cosigners[MAX_COSIGNERS];
    int         cosignersCnt;
    const char* revoked[MAX_REVOKED];
    int         revokedCnt;
    const char* trustAnchors[MAX_TRUST_ANCHORS];
    int         trustAnchorsCnt;
    int         quorum;          /* -1 when not set */
    int         noCaCosigner;

    /* Filled in while configuring, used to describe the server's
     * certificate. */
    byte        caId[WC_MTC_MAX_TAI_SZ];
    word32      caIdSz;
    byte        cosignerIds[MAX_COSIGNERS][WC_MTC_MAX_TAI_SZ];
    word32      cosignerIdSzs[MAX_COSIGNERS];
    Subtree     subtrees[MAX_SUBTREES];
    int         subtreesCnt;
} Config;

static void usage(void)
{
    static const char* const lines[] = {
        "mtc_client: TLS client that verifies a Merkle Tree certificate",
        "",
        "  -h <host>     Server host (default " DEFAULT_HOST ")",
        "  -p <port>     Server port (default " DEFAULT_PORT ")",
        "  -n <name>     Name the certificate must match (default: the host)",
        "  -A <file>     Merkle Tree CA certificate, PEM or DER",
        "                (default " DEFAULT_CA ")",
        "  -W <id>,<alg>,<file>",
        "                Trust cosigner <id> (e.g. 32473.2) whose public",
        "                key, PEM or DER, is in <file>. <alg> is one of",
        "                ecdsa-sha256, ecdsa-sha384, ecdsa-sha512, ed25519,",
        "                ed448, mldsa44, mldsa65 or mldsa87. May be repeated.",
        "  -q <n>        Cosignatures needed from cosigners other than the CA",
        "                (default 0)",
        "  -N            Do not require the CA's own cosignature (use with -q)",
        "  -L <file>     Trusted subtrees, one per line:",
        "                <log number> <start> <end> <subtree hash in hex>",
        "  -R <first>[-<last>]",
        "                Treat serial numbers as revoked (decimal or 0x hex).",
        "                May be repeated.",
        "  -T <id>       Also request trust anchor <id> (e.g. a landmark",
        "                group such as 32473.1.2.1.10) in the TLS",
        "                trust_anchors extension. The CA ID is always",
        "                requested. May be repeated.",
        "  -m <msg>      Message to send (default \"" DEFAULT_MSG "\")",
        "  -?            Show this help",
    };
    size_t i;

    for (i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
        printf("%s\n", lines[i]);
    }
}

/******************************************************************************
 * Helpers
 ******************************************************************************/

static const char* err_str(int err)
{
    static char buf[WOLFSSL_MAX_ERROR_SZ];

    return wolfSSL_ERR_error_string((unsigned long)err, buf);
}

/* Format a 64-bit unsigned value in decimal. */
static const char* u64_str(word64 v, char* buf, size_t bufSz)
{
    char tmp[21];
    size_t i = 0;
    size_t j = 0;

    do {
        tmp[i++] = (char)('0' + (int)(v % 10));
        v /= 10;
    } while ((v != 0) && (i < sizeof(tmp)));
    while ((i > 0) && (j + 1 < bufSz)) {
        buf[j++] = tmp[--i];
    }
    buf[j] = '\0';
    return buf;
}

/* Parse a 64-bit unsigned value: decimal, or hex with a 0x prefix. On
 * success, *end is after the number. */
static int parse_u64(const char* s, const char** end, word64* out)
{
    word64 v = 0;
    word64 base = 10;
    int digits = 0;

    if ((s[0] == '0') && ((s[1] == 'x') || (s[1] == 'X'))) {
        base = 16;
        s += 2;
    }
    for (;; s++) {
        word64 d;

        if ((*s >= '0') && (*s <= '9')) {
            d = (word64)(*s - '0');
        }
        else if ((base == 16) && (*s >= 'a') && (*s <= 'f')) {
            d = (word64)(*s - 'a' + 10);
        }
        else if ((base == 16) && (*s >= 'A') && (*s <= 'F')) {
            d = (word64)(*s - 'A' + 10);
        }
        else {
            break;
        }
        if (v > (((word64)0 - 1) - d) / base) {
            return -1;      /* Overflow. */
        }
        v = v * base + d;
        digits++;
    }
    if (digits == 0) {
        return -1;
    }
    *end = s;
    *out = v;
    return 0;
}

static int hex_decode(const char* s, size_t sLen, byte* out, word32 outSz)
{
    size_t i;

    if (sLen != 2 * (size_t)outSz) {
        return -1;
    }
    for (i = 0; i < sLen; i++) {
        char c = s[i];
        int d;

        if ((c >= '0') && (c <= '9')) {
            d = c - '0';
        }
        else if ((c >= 'a') && (c <= 'f')) {
            d = c - 'a' + 10;
        }
        else if ((c >= 'A') && (c <= 'F')) {
            d = c - 'A' + 10;
        }
        else {
            return -1;
        }
        if ((i & 1) == 0) {
            out[i / 2] = (byte)(d << 4);
        }
        else {
            out[i / 2] |= (byte)d;
        }
    }
    return 0;
}

/* Read a file. The caller frees *data. */
static int read_file(const char* path, byte** data, word32* dataSz)
{
    FILE* f;
    byte* buf;
    size_t n;

    f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "Cannot open %s\n", path);
        return -1;
    }
    buf = (byte*)XMALLOC(MAX_FILE_SZ, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (buf == NULL) {
        fclose(f);
        return -1;
    }
    n = fread(buf, 1, MAX_FILE_SZ, f);
    if ((n == 0) || (n == MAX_FILE_SZ) || ferror(f)) {
        fprintf(stderr, "Cannot read %s\n", path);
        XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        fclose(f);
        return -1;
    }
    fclose(f);
    *data = buf;
    *dataSz = (word32)n;
    return 0;
}

/* Read a PEM or DER file as DER. type is CERT_TYPE or PUBLICKEY_TYPE. The
 * caller frees *der. */
static int read_der(const char* path, int type, byte** der, word32* derSz)
{
    DerBuffer* pemDer = NULL;
    byte* data = NULL;
    word32 dataSz = 0;
    int ret;

    if (read_file(path, &data, &dataSz) != 0) {
        return -1;
    }
    if ((dataSz < 11) || (memcmp(data, "-----BEGIN ", 11) != 0)) {
        /* Already DER. */
        *der = data;
        *derSz = dataSz;
        return 0;
    }

    ret = wc_PemToDer(data, (long)dataSz, type, &pemDer, NULL, NULL, NULL);
    if (ret == 0) {
        memcpy(data, pemDer->buffer, pemDer->length);
        *der = data;
        *derSz = pemDer->length;
    }
    else {
        fprintf(stderr, "Cannot decode PEM in %s: %s\n", path, err_str(ret));
        XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        ret = -1;
    }
    wc_FreeDer(&pemDer);
    return ret;
}

/* The cosigner signature algorithms that can be named with -W. */
static int sig_alg(const char* name, size_t nameLen)
{
    static const struct {
        const char* name;
        int         oid;
    } algs[] = {
        { "ecdsa-sha256", CTC_SHA256wECDSA },
        { "ecdsa-sha384", CTC_SHA384wECDSA },
        { "ecdsa-sha512", CTC_SHA512wECDSA },
        { "ed25519",      CTC_ED25519 },
        { "ed448",        CTC_ED448 },
        { "mldsa44",      CTC_ML_DSA_44 },
        { "mldsa65",      CTC_ML_DSA_65 },
        { "mldsa87",      CTC_ML_DSA_87 },
    };
    size_t i;

    for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        if ((strlen(algs[i].name) == nameLen) &&
                (memcmp(algs[i].name, name, nameLen) == 0)) {
            return algs[i].oid;
        }
    }
    return 0;
}

static const char* tai_str(const byte* id, word32 idSz, char* buf,
    word32 bufSz)
{
    word32 sz = bufSz - 1;

    if (wc_MtcTaiToString(id, idSz, buf, &sz) != 0) {
        return "(invalid)";
    }
    buf[sz] = '\0';
    return buf;
}

/******************************************************************************
 * Relying party configuration
 ******************************************************************************/

/* Load the Merkle Tree CA certificate as a trust anchor and get its CA ID. */
static int load_ca(WOLFSSL_CTX* ctx, Config* cfg)
{
    byte* der = NULL;
    word32 derSz = 0;
    char idStr[128];
    int ret;

    if (read_der(cfg->caFile, CERT_TYPE, &der, &derSz) != 0) {
        return -1;
    }

    cfg->caIdSz = sizeof(cfg->caId);
    ret = wc_MtcCaIdFromCert(der, derSz, cfg->caId, &cfg->caIdSz);
    if (ret != 0) {
        fprintf(stderr, "%s: subject is not a CA ID, not a Merkle Tree CA "
            "certificate\n", cfg->caFile);
        XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return -1;
    }

    ret = wolfSSL_CTX_load_verify_buffer(ctx, der, (long)derSz,
        WOLFSSL_FILETYPE_ASN1);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (ret == WOLFSSL_SUCCESS) {
        /* Without the Merkle Tree CA extension the certificate loads as an
         * ordinary CA, and setting the default policy (the CA's cosignature
         * required, quorum 0) fails with ASN_NO_SIGNER_E. configure_mtc sets
         * the policy from -q and -N. */
        ret = wolfSSL_CertManagerMtcSetPolicy(wolfSSL_CTX_GetCertManager(ctx),
            cfg->caId, cfg->caIdSz, 1, 0);
        if (ret == WC_NO_ERR_TRACE(ASN_NO_SIGNER_E)) {
            fprintf(stderr, "%s: not a Merkle Tree CA (no "
                "id-pe-mtcCertificationAuthority extension)\n", cfg->caFile);
            return -1;
        }
    }
    if (ret != WOLFSSL_SUCCESS) {
        fprintf(stderr, "%s: cannot load Merkle Tree CA: %s\n", cfg->caFile,
            err_str(ret));
        return -1;
    }

    printf("Trusting Merkle Tree CA %s\n",
        tai_str(cfg->caId, cfg->caIdSz, idStr, sizeof(idStr)));
    return 0;
}

/* -W <id>,<alg>,<file> */
static int add_cosigner(WOLFSSL_CERT_MANAGER* cm, Config* cfg, int i)
{
    const char* arg = cfg->cosigners[i];
    const char* c1 = strchr(arg, ',');
    const char* c2 = (c1 != NULL) ? strchr(c1 + 1, ',') : NULL;
    char idStr[128];
    byte* spki = NULL;
    word32 spkiSz = 0;
    int oid;
    int ret;

    if ((c2 == NULL) || ((size_t)(c1 - arg) >= sizeof(idStr))) {
        fprintf(stderr, "-W %s: expected <id>,<alg>,<file>\n", arg);
        return -1;
    }
    memcpy(idStr, arg, (size_t)(c1 - arg));
    idStr[c1 - arg] = '\0';
    cfg->cosignerIdSzs[i] = WC_MTC_MAX_TAI_SZ;
    if (wc_MtcTaiFromString(idStr, cfg->cosignerIds[i],
            &cfg->cosignerIdSzs[i]) != 0) {
        fprintf(stderr, "-W %s: invalid cosigner ID\n", arg);
        return -1;
    }
    oid = sig_alg(c1 + 1, (size_t)(c2 - c1 - 1));
    if (oid == 0) {
        fprintf(stderr, "-W %s: unknown signature algorithm\n", arg);
        return -1;
    }
    if (read_der(c2 + 1, PUBLICKEY_TYPE, &spki, &spkiSz) != 0) {
        return -1;
    }

    ret = wolfSSL_CertManagerMtcAddCosigner(cm, cfg->caId, cfg->caIdSz,
        cfg->cosignerIds[i], cfg->cosignerIdSzs[i], spki, spkiSz, oid);
    XFREE(spki, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (ret != WOLFSSL_SUCCESS) {
        fprintf(stderr, "-W %s: cannot add cosigner, check the key is for "
            "the algorithm: %s\n", arg, err_str(ret));
        return -1;
    }
    printf("Trusting cosigner %s\n", idStr);
    return 0;
}

/* -L <file>: "<log number> <start> <end> <hash>" per line. */
static int add_trusted_subtrees(WOLFSSL_CERT_MANAGER* cm, Config* cfg)
{
    byte* data = NULL;
    word32 dataSz = 0;
    char* line;
    char* next;
    int lineNo = 0;
    int ret = 0;

    if (read_file(cfg->subtreesFile, &data, &dataSz) != 0) {
        return -1;
    }
    /* read_file() leaves room for a terminator. */
    data[dataSz] = '\0';

    for (line = (char*)data; (ret == 0) && (line != NULL); line = next) {
        const char* p = line;
        const char* hex;
        byte hash[WC_SHA256_DIGEST_SIZE];
        word64 logNumber = 0;
        Subtree* s;
        size_t hexLen;

        lineNo++;
        next = strchr(line, '\n');
        if (next != NULL) {
            *next++ = '\0';
        }
        if ((*p == '\0') || (*p == '#')) {
            continue;
        }
        if (cfg->subtreesCnt == MAX_SUBTREES) {
            fprintf(stderr, "%s: too many subtrees\n", cfg->subtreesFile);
            ret = -1;
            break;
        }
        s = &cfg->subtrees[cfg->subtreesCnt];

        if ((parse_u64(p, &p, &logNumber) != 0) || (*p++ != ' ') ||
                (logNumber > WC_MTC_MAX_LOG_NUMBER) ||
                (parse_u64(p, &p, &s->start) != 0) || (*p++ != ' ') ||
                (parse_u64(p, &p, &s->end) != 0) || (*p++ != ' ')) {
            ret = -1;
        }
        else {
            hex = p;
            hexLen = strlen(hex);
            if ((hexLen > 0) && (hex[hexLen - 1] == '\r')) {
                hexLen--;
            }
            ret = hex_decode(hex, hexLen, hash, sizeof(hash));
        }
        if (ret != 0) {
            fprintf(stderr, "%s:%d: expected <log number> <start> <end> "
                "<hash>\n", cfg->subtreesFile, lineNo);
            break;
        }
        s->logNumber = (word32)logNumber;

        ret = wolfSSL_CertManagerMtcAddTrustedSubtree(cm, cfg->caId,
            cfg->caIdSz, s->logNumber, s->start, s->end, hash, sizeof(hash));
        if (ret != WOLFSSL_SUCCESS) {
            fprintf(stderr, "%s:%d: cannot add trusted subtree: %s\n",
                cfg->subtreesFile, lineNo, err_str(ret));
            ret = -1;
            break;
        }
        ret = 0;
        cfg->subtreesCnt++;
    }
    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    if (ret == 0) {
        printf("Loaded %d trusted subtree(s) from %s\n", cfg->subtreesCnt,
            cfg->subtreesFile);
    }
    return ret;
}

/* -R <first>[-<last>] */
static int add_revoked(WOLFSSL_CERT_MANAGER* cm, Config* cfg, int i)
{
    const char* arg = cfg->revoked[i];
    const char* p = arg;
    word64 first = 0;
    word64 last = 0;
    char a[24];
    char b[24];
    int ret;

    ret = parse_u64(p, &p, &first);
    last = first;
    if ((ret == 0) && (*p == '-')) {
        ret = parse_u64(p + 1, &p, &last);
    }
    if ((ret != 0) || (*p != '\0')) {
        fprintf(stderr, "-R %s: expected <first>[-<last>]\n", arg);
        return -1;
    }
    ret = wolfSSL_CertManagerMtcAddRevokedRange(cm, cfg->caId, cfg->caIdSz,
        first, last);
    if (ret != WOLFSSL_SUCCESS) {
        fprintf(stderr, "-R %s: cannot add revoked range: %s\n", arg,
            err_str(ret));
        return -1;
    }
    printf("Revoked serial numbers %s to %s\n", u64_str(first, a, sizeof(a)),
        u64_str(last, b, sizeof(b)));
    return 0;
}

/* Ask the server for a Merkle Tree certificate: a server picks one when the
 * ClientHello's trust_anchors extension has an ID of its certification path
 * (Section 8 of the draft). The CA ID selects standalone certificates; a
 * landmark ID or landmark group selects landmark-relative ones. */
static int request_trust_anchors(WOLFSSL_CTX* ctx, Config* cfg)
{
#ifdef WOLFSSL_TRUST_ANCHOR_IDS
    char idStr[128];
    int ret;
    int i;

    ret = wolfSSL_CTX_UseTrustAnchorId(ctx, cfg->caId, cfg->caIdSz);
    for (i = 0; (ret == WOLFSSL_SUCCESS) && (i < cfg->trustAnchorsCnt); i++) {
        byte id[WOLFSSL_TRUST_ANCHOR_ID_MAX_SZ];
        word32 idSz = sizeof(id);

        if (wc_MtcTaiFromString(cfg->trustAnchors[i], id, &idSz) != 0) {
            fprintf(stderr, "-T %s: invalid trust anchor ID\n",
                cfg->trustAnchors[i]);
            return -1;
        }
        ret = wolfSSL_CTX_UseTrustAnchorId(ctx, id, idSz);
    }
    if (ret != WOLFSSL_SUCCESS) {
        fprintf(stderr, "Cannot request trust anchors: %s\n", err_str(ret));
        return -1;
    }
    printf("Requesting trust anchors: %s",
        tai_str(cfg->caId, cfg->caIdSz, idStr, sizeof(idStr)));
    for (i = 0; i < cfg->trustAnchorsCnt; i++) {
        printf(", %s", cfg->trustAnchors[i]);
    }
    printf("\n");
#else
    (void)ctx;
    if (cfg->trustAnchorsCnt > 0) {
        fprintf(stderr, "-T needs wolfSSL built with --enable-trust-anchor-ids"
            "\n");
        return -1;
    }
    printf("Not requesting trust anchors: wolfSSL was built without "
        "--enable-trust-anchor-ids\n");
#endif
    return 0;
}

static int configure_mtc(WOLFSSL_CTX* ctx, Config* cfg)
{
    WOLFSSL_CERT_MANAGER* cm = wolfSSL_CTX_GetCertManager(ctx);
    int i;

    if (cm == NULL) {
        return -1;
    }
    for (i = 0; i < cfg->cosignersCnt; i++) {
        if (add_cosigner(cm, cfg, i) != 0) {
            return -1;
        }
    }
    if ((cfg->quorum >= 0) || cfg->noCaCosigner) {
        unsigned int quorum = (cfg->quorum > 0) ? (unsigned int)cfg->quorum :
            0;
        int ret;

        ret = wolfSSL_CertManagerMtcSetPolicy(cm, cfg->caId, cfg->caIdSz,
            !cfg->noCaCosigner, quorum);
        if (ret != WOLFSSL_SUCCESS) {
            fprintf(stderr, "Cannot set cosigner policy: %s\n", err_str(ret));
            return -1;
        }
    }
    if (cfg->noCaCosigner) {
        printf("Standalone certificates need %d trusted cosignature(s), "
            "not counting the CA's\n", cfg->quorum);
    }
    else if (cfg->quorum > 0) {
        printf("Standalone certificates need the CA's cosignature and %d "
            "more\n", cfg->quorum);
    }
    else {
        printf("Standalone certificates need the CA's cosignature\n");
    }
    if ((cfg->subtreesFile != NULL) && (add_trusted_subtrees(cm, cfg) != 0)) {
        return -1;
    }
    for (i = 0; i < cfg->revokedCnt; i++) {
        if (add_revoked(cm, cfg, i) != 0) {
            return -1;
        }
    }
    return request_trust_anchors(ctx, cfg);
}

/******************************************************************************
 * Reporting
 ******************************************************************************/

#ifdef WOLFSSL_TRUST_ANCHOR_IDS
/* Show what the server said in its trust_anchors extensions. After a failed
 * handshake its list says which trust anchor IDs would work, for a retry. */
static void print_trust_anchors(WOLFSSL* ssl)
{
    const unsigned char* id;
    unsigned int idSz;
    unsigned int i;
    char idStr[128];

    if (wolfSSL_TrustAnchorIdMatched(ssl)) {
        printf("Server: its certificate matched a requested trust anchor\n");
    }
    for (i = 0; wolfSSL_GetAvailableTrustAnchorId(ssl, i, &id, &idSz) ==
            WOLFSSL_SUCCESS; i++) {
        printf("%s%s", (i == 0) ? "Server offers trust anchors: " : ", ",
            tai_str(id, idSz, idStr, sizeof(idStr)));
    }
    if (i > 0) {
        printf("\n");
    }
}
#endif

/* Called when the server's certificate fails verification. */
static int verify_cb(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    if (!preverify) {
        fprintf(stderr, "Certificate %d failed verification: %s\n",
            store->error_depth, err_str(store->error));
    }
    return preverify;
}

#ifdef SESSION_CERTS
/* Describe how the server's Merkle Tree certificate was authenticated. */
static void print_mtc_cert(WOLFSSL* ssl, const Config* cfg)
{
    WOLFSSL_X509_CHAIN* chain = wolfSSL_get_peer_chain(ssl);
    DecodedCert* dc = NULL;
    wc_MtcProof proof;
    wc_MtcCosignature sig;
    byte serialBuf[EXTERNAL_SERIAL_SIZE];
    word32 serialSz = (word32)sizeof(serialBuf);
    word64 serial = 0;
    word32 idx = 0;
    char a[24];
    char b[24];
    char idStr[128];
    int trusted = 0;
    int i;

    if ((chain == NULL) || (wolfSSL_get_chain_count(chain) < 1)) {
        return;
    }
    dc = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL,
        DYNAMIC_TYPE_DCERT);
    if (dc == NULL) {
        return;
    }
    wc_InitDecodedCert(dc, wolfSSL_get_chain_cert(chain, 0),
        (word32)wolfSSL_get_chain_length(chain, 0), NULL);
    if ((wc_ParseCert(dc, CERT_TYPE, NO_VERIFY, NULL) != 0) ||
            (dc->signatureOID != CTC_MTC_PROOF) ||
            (wc_GetDecodedCertSerial(dc, serialBuf, &serialSz) != 0) ||
            (wc_MtcDecodeProof(dc->signature, dc->sigLength,
                WC_SHA256_DIGEST_SIZE, &proof) != 0)) {
        printf("Server certificate is not a Merkle Tree certificate\n");
        wc_FreeDecodedCert(dc);
        XFREE(dc, NULL, DYNAMIC_TYPE_DCERT);
        return;
    }
    for (i = 0; i < (int)serialSz; i++) {
        serial = (serial << 8) | serialBuf[i];
    }

    printf("Merkle Tree certificate:\n");
    printf("  log %u, entry %s\n", (unsigned int)(serial >> WC_MTC_INDEX_BITS),
        u64_str(serial & WC_MTC_INDEX_MASK, a, sizeof(a)));
    printf("  subtree [%s, %s), %u inclusion proof hash(es)\n",
        u64_str(proof.start, a, sizeof(a)), u64_str(proof.end, b, sizeof(b)),
        (unsigned int)(proof.inclusionProofSz / WC_SHA256_DIGEST_SIZE));

    for (i = 0; i < cfg->subtreesCnt; i++) {
        if ((cfg->subtrees[i].logNumber ==
                    (word32)(serial >> WC_MTC_INDEX_BITS)) &&
                (cfg->subtrees[i].start == proof.start) &&
                (cfg->subtrees[i].end == proof.end)) {
            trusted = 1;
        }
    }
    if (trusted) {
        printf("  authenticated by a trusted subtree "
            "(landmark-relative certificate)\n");
    }
    else {
        printf("  authenticated by cosignatures (standalone certificate)\n");
    }

    printf("  %u cosignature(s)%s\n", (unsigned int)proof.numSignatures,
        (proof.numSignatures > 0) ? ":" : "");
    while (wc_MtcProofNextCosignature(&proof, &idx, &sig) == 0) {
        const char* role = "not trusted, ignored";
        int j;

        if ((sig.cosignerIdSz == cfg->caIdSz) &&
                (memcmp(sig.cosignerId, cfg->caId, cfg->caIdSz) == 0)) {
            role = "the CA";
        }
        for (j = 0; j < cfg->cosignersCnt; j++) {
            if ((sig.cosignerIdSz == cfg->cosignerIdSzs[j]) &&
                    (memcmp(sig.cosignerId, cfg->cosignerIds[j],
                        sig.cosignerIdSz) == 0)) {
                role = "trusted cosigner";
            }
        }
        printf("    %s (%s)\n",
            tai_str(sig.cosignerId, sig.cosignerIdSz, idStr, sizeof(idStr)),
            role);
    }

    wc_FreeDecodedCert(dc);
    XFREE(dc, NULL, DYNAMIC_TYPE_DCERT);
}
#endif /* SESSION_CERTS */

/******************************************************************************
 * Connection
 ******************************************************************************/

static int tcp_connect(const char* host, const char* port)
{
    struct addrinfo hints;
    struct addrinfo* res = NULL;
    struct addrinfo* ai;
    int fd = -1;
    int ret;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    ret = getaddrinfo(host, port, &hints, &res);
    if (ret != 0) {
        fprintf(stderr, "Cannot resolve %s: %s\n", host, gai_strerror(ret));
        return -1;
    }
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            break;
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        fprintf(stderr, "Cannot connect to %s port %s\n", host, port);
    }
    return fd;
}

static int run(Config* cfg)
{
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    char reply[256];
    int fd = -1;
    int ret = -1;
    int n;

    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    if (ctx == NULL) {
        fprintf(stderr, "wolfSSL_CTX_new failed\n");
        goto done;
    }
    if ((load_ca(ctx, cfg) != 0) || (configure_mtc(ctx, cfg) != 0)) {
        goto done;
    }
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, verify_cb);

    fd = tcp_connect(cfg->host, cfg->port);
    if (fd < 0) {
        goto done;
    }
    ssl = wolfSSL_new(ctx);
    if (ssl == NULL) {
        fprintf(stderr, "wolfSSL_new failed\n");
        goto done;
    }
    if ((wolfSSL_set_fd(ssl, fd) != WOLFSSL_SUCCESS) ||
            (wolfSSL_check_domain_name(ssl, cfg->name) != WOLFSSL_SUCCESS)) {
        fprintf(stderr, "Cannot set up the connection\n");
        goto done;
    }
#ifdef HAVE_SNI
    if (wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, cfg->name,
            (word16)strlen(cfg->name)) != WOLFSSL_SUCCESS) {
        fprintf(stderr, "Cannot set SNI\n");
        goto done;
    }
#endif

    printf("Connecting to %s port %s\n", cfg->host, cfg->port);
    n = wolfSSL_connect(ssl);
    if (n != WOLFSSL_SUCCESS) {
        fprintf(stderr, "TLS handshake failed: %s\n",
            err_str(wolfSSL_get_error(ssl, n)));
    #ifdef WOLFSSL_TRUST_ANCHOR_IDS
        print_trust_anchors(ssl);
    #endif
        goto done;
    }
    printf("Connected with %s, %s\n", wolfSSL_get_version(ssl),
        wolfSSL_get_cipher_name(ssl));
#ifdef WOLFSSL_TRUST_ANCHOR_IDS
    print_trust_anchors(ssl);
#endif
    printf("Server certificate verified for %s\n", cfg->name);
#ifdef SESSION_CERTS
    print_mtc_cert(ssl, cfg);
#endif

    n = (int)strlen(cfg->msg);
    ret = wolfSSL_write(ssl, cfg->msg, n);
    if (ret != n) {
        fprintf(stderr, "Write failed: %s\n",
            err_str(wolfSSL_get_error(ssl, ret)));
        ret = -1;
        goto done;
    }
    n = wolfSSL_read(ssl, reply, (int)sizeof(reply) - 1);
    if (n > 0) {
        reply[n] = '\0';
        printf("Server replied: %s\n", reply);
    }
    (void)wolfSSL_shutdown(ssl);
    ret = 0;

done:
    wolfSSL_free(ssl);
    if (fd >= 0) {
        close(fd);
    }
    wolfSSL_CTX_free(ctx);
    return ret;
}

/* -q <n>: the whole value must be a number the cosigner policy accepts. */
static int parse_quorum(const char* val, int* quorum)
{
    const char* end = NULL;
    word64 n = 0;

    if ((parse_u64(val, &end, &n) != 0) || (*end != '\0') ||
            (n > WOLFSSL_MTC_MAX_COSIGNERS)) {
        fprintf(stderr, "-q %s: expected a number from 0 to %d\n", val,
            (int)WOLFSSL_MTC_MAX_COSIGNERS);
        return -1;
    }
    *quorum = (int)n;
    return 0;
}

int main(int argc, char* argv[])
{
    /* Static: with room for many trusted subtrees it is large. */
    static Config cfg;
    int i;
    int ret;

    /* Keep progress and error messages in order when output is piped. */
    (void)setvbuf(stdout, NULL, _IOLBF, 0);

    memset(&cfg, 0, sizeof(cfg));
    cfg.host = DEFAULT_HOST;
    cfg.port = DEFAULT_PORT;
    cfg.caFile = DEFAULT_CA;
    cfg.msg = DEFAULT_MSG;
    cfg.quorum = -1;

    for (i = 1; i < argc; i++) {
        const char* opt = argv[i];
        const char* val = (i + 1 < argc) ? argv[i + 1] : NULL;

        if ((strcmp(opt, "-?") == 0) || (strcmp(opt, "--help") == 0)) {
            usage();
            return 0;
        }
        if (strcmp(opt, "-N") == 0) {
            cfg.noCaCosigner = 1;
            continue;
        }
        if ((strlen(opt) != 2) || (opt[0] != '-') ||
                (strchr("hpnAWqLRTm", opt[1]) == NULL)) {
            fprintf(stderr, "Unknown option %s\n", opt);
            usage();
            return 1;
        }
        if (val == NULL) {
            fprintf(stderr, "Option %s needs a value\n", opt);
            return 1;
        }
        i++;
        switch (opt[1]) {
            case 'h': cfg.host = val; break;
            case 'p': cfg.port = val; break;
            case 'n': cfg.name = val; break;
            case 'A': cfg.caFile = val; break;
            case 'L': cfg.subtreesFile = val; break;
            case 'm': cfg.msg = val; break;
            case 'q':
                if (parse_quorum(val, &cfg.quorum) != 0) {
                    return 1;
                }
                break;
            case 'W':
                if (cfg.cosignersCnt == MAX_COSIGNERS) {
                    fprintf(stderr, "Too many -W options\n");
                    return 1;
                }
                cfg.cosigners[cfg.cosignersCnt++] = val;
                break;
            case 'R':
                if (cfg.revokedCnt == MAX_REVOKED) {
                    fprintf(stderr, "Too many -R options\n");
                    return 1;
                }
                cfg.revoked[cfg.revokedCnt++] = val;
                break;
            case 'T':
                if (cfg.trustAnchorsCnt == MAX_TRUST_ANCHORS) {
                    fprintf(stderr, "Too many -T options\n");
                    return 1;
                }
                cfg.trustAnchors[cfg.trustAnchorsCnt++] = val;
                break;
            default:
                break;
        }
    }
    if (cfg.name == NULL) {
        cfg.name = cfg.host;
    }
    if (cfg.noCaCosigner && (cfg.quorum < 1)) {
        fprintf(stderr, "-N needs -q 1 or more\n");
        return 1;
    }

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        fprintf(stderr, "wolfSSL_Init failed\n");
        return 1;
    }
    ret = run(&cfg);
    wolfSSL_Cleanup();
    return (ret == 0) ? 0 : 1;
}

#else

int main(void)
{
    printf("mtc_client requires wolfSSL built with --enable-mtc, a TLS "
        "client, file system and PEM support, and POSIX sockets.\n");
    return 0;
}

#endif
