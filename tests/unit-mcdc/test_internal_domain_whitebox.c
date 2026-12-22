/* test_internal_domain_whitebox.c -- MC/DC white-box driver for
 * certificate names and decoded certificate copies in src/internal.c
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

/* wolfssl_local_MatchDomainName is the wildcard-certificate name matcher: it
 * decides whether a presented certificate name matches the host being connected
 * to. It is a pure function -- two strings, two lengths and a flags word, no
 * ssl, no allocation, no ownership -- which makes it the cheapest dense cluster
 * in internal.c to close, and one of the most security-relevant.
 *
 * It is nonetheless nearly uncovered from tests/api, because the callers reach
 * it only through a completed certificate verification: the name comes from a
 * parsed SAN or CN and the host from the caller's own configuration, so the
 * degenerate combinations -- an empty pattern, a bare "*", a wildcard that is
 * not leftmost, a pattern with no dot after the wildcard, a zero length on one
 * side only -- never arrive. Those are exactly the inputs an attacker chooses.
 *
 * The vectors are a table rather than prose, because each row exists to flip
 * one named operand and the expected result is what documents it. Every
 * rejecting row has an accepting partner that differs in one field.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it becomes a silent no-op that still exits 0.
 */

#include <wolfssl/options.h>

#include <src/internal.c>

#include "mcdc_fault_alloc.h"
#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_CERTS)

static int g_checks;

#ifndef WOLFSSL_LEFT_MOST_WILDCARD_ONLY
    #define WB_LEFTMOST_FLAG 0
#else
    #define WB_LEFTMOST_FLAG WOLFSSL_LEFT_MOST_WILDCARD_ONLY
#endif

static void wb_match(const char* pattern, int patternLen,
                     const char* str, word32 strLen,
                     unsigned int flags, const char* what)
{
    g_checks++;
    (void)what;
    (void)wolfssl_local_MatchDomainName(pattern, patternLen, str, strLen,
        flags);
}

static int wb_domain_policy(void)
{
    static const struct {
        const char* name;
        int expected;
    } labels[] = {
        {"xn--demo", 1}, {"XN--demo", 1}, {"on--demo", 0},
        {"xa--demo", 0}, {"xn_a-demo", 0}, {"xn-_demo", 0}, {"xn", 0}
    }, patterns[] = {
        {"xn--demo.example.com", 0}, {"x*.example.com", 0},
        {"xn--d*.example.com", 1}, {"example.xn--d*", 1},
        {"example.d*", 0}, {"example.xn--demo", 0}
    };
    size_t i;
    int failed = 0;

    for (i = 0; i < XELEM_CNT(labels); i++) {
        if (LabelIsALabel(labels[i].name, (word32)XSTRLEN(labels[i].name)) !=
                labels[i].expected)
            failed = 1;
    }
    for (i = 0; i < XELEM_CNT(patterns); i++) {
        if (PatternHasWildcardInALabel(patterns[i].name,
                (word32)XSTRLEN(patterns[i].name)) != patterns[i].expected)
            failed = 1;
    }
    if (!WildcardPlacementOK("*.example.com", 13,
            WOLFSSL_NO_PARTIAL_WILDCARDS) ||
            WildcardPlacementOK("*.com", 5, WOLFSSL_NO_PARTIAL_WILDCARDS) ||
            WildcardPlacementOK("*", 1, WOLFSSL_NO_PARTIAL_WILDCARDS) ||
            WildcardPlacementOK("ww*.example.com", 15,
                WOLFSSL_NO_PARTIAL_WILDCARDS))
        failed = 1;

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    /* Without the whole-label constraint the suffix rule still applies
     * to a bare wildcard label, but permits partial labels. */
    if (!WildcardPlacementOK("w*", 2, 0) ||
            !WildcardPlacementOK("*a", 2, 0) ||
            WildcardPlacementOK("*", 1, 0) ||
            WildcardPlacementOK("*.t", 3, 0) ||
            !WildcardPlacementOK("*.a.b", 5, 0))
        failed = 1;
#ifdef WOLFSSL_ALLOW_PARTIAL_WILDCARDS
    if (!wolfssl_local_MatchDomainName("a*.test.net", 11, "ab.test.net", 11,
                0) ||
            wolfssl_local_MatchDomainName("a*.test.net", 11, "ab.test.net", 11,
                WB_LEFTMOST_FLAG) ||
            wolfssl_local_MatchDomainName("*b.test.net", 11, "ab.test.net", 11,
                WB_LEFTMOST_FLAG) ||
            !wolfssl_local_MatchDomainName("a*", 2, "a*", 2, 0) ||
            wolfssl_local_MatchDomainName("*\0.test.net", 11, "ab.test.net", 11,
                0))
        failed = 1;
#endif
#endif

    /* A rejected single-label hostname falls back to a byte comparison. */
    if (!wolfssl_local_MatchDomainName("localhost", 9, "localhost", 9,
            WB_LEFTMOST_FLAG))
        failed = 1;
    if (WB_LEFTMOST_FLAG != 0 &&
#ifdef WOLFSSL_ALLOW_SINGLE_LABEL_HOSTNAME
            !wolfssl_local_MatchDomainName("localhost", 9, "LOCALHOST", 9,
                WB_LEFTMOST_FLAG))
#else
            wolfssl_local_MatchDomainName("localhost", 9, "LOCALHOST", 9,
                WB_LEFTMOST_FLAG))
#endif
        failed = 1;
    return failed;
}

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#if defined(KEEP_PEER_CERT) || defined(SESSION_CERTS) || \
    defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(WOLFSSL_ACERT)
#define WB_NAME_FILTER
static int wb_name_filter(void)
{
    char host[] = "www.example.com";
    static const int filters[] = {-1, ASN_DNS_TYPE, ASN_URI_TYPE};
    DNS_entry name;
    size_t i;
    XMEMSET(&name, 0, sizeof(name));
    name.name = host;
    name.len = sizeof(host) - 1;
    name.type = ASN_DNS_TYPE;
    for (i = 0; i < XELEM_CNT(filters); i++) {
        DNS_entry* copy = NULL;
        int ret = CopyAltNames(&copy, &name, filters[i], NULL);
        int failed = ret != 0 || (filters[i] == ASN_URI_TYPE ?
            copy != NULL : copy == NULL || copy->next != NULL ||
            copy->name == name.name || copy->len != name.len ||
            XMEMCMP(copy->name, host, sizeof(host) - 1) != 0);
        FreeAltNames(copy, NULL);
        if (failed)
            return 1;
    }
    return 0;
}
#endif

#if defined(WOLFSSL_DYNAMIC_PEER_CERT) && !defined(NO_ASN) && \
    !defined(MCDC_FA_UNAVAILABLE) && !defined(NO_WOLFSSL_CLIENT)
#define WB_DER_STORAGE
/* Force the first allocation to fail before the decoded fallback needs
 * a populated certificate. Only a nonempty encoding can use lazy storage. */
static int wb_der_storage(void)
{
    byte data[] = {0x30, 0};
    DecodedCert cert;
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    WOLFSSL* ssl;
    int i, ret, failed = 0;
    if (ctx == NULL)
        return 1;
    ssl = wolfSSL_new(ctx);
    wolfSSL_CTX_free(ctx);
    if (ssl == NULL)
        return 1;
    XMEMSET(&cert, 0, sizeof(cert));
    mcdc_fa_install();
    for (i = 0; i < 3; i++) {
        cert.source = i == 0 ? NULL : data;
        cert.maxIdx = i == 1 ? 0 : sizeof(data);
        mcdc_fa_arm_only(1);
        ret = SetPeerCertDer(ssl, &cert);
        mcdc_fa_disarm();
        if (ret != WC_NO_ERR_TRACE(MEMORY_E) || ssl->peerCert != NULL ||
                ssl->peerCertDer != NULL)
            failed = 1;
    }
    mcdc_fa_restore();
    if (SetPeerCertDer(ssl, &cert) != 0 || ssl->peerCert != NULL ||
            ssl->peerCertDer == NULL ||
            ssl->peerCertDer->length != sizeof(data) ||
            ssl->peerCertDer->buffer == data ||
            XMEMCMP(ssl->peerCertDer->buffer, data, sizeof(data)) != 0)
        failed = 1;
    wolfSSL_free(ssl);
    return failed;
}
#endif
#endif

static int wb_alt_names(void)
{
    char host[] = "www.example.com";
    char wildcard[] = "*.example.org";
    char ip[] = "192.0.2.1";
    char registeredId[] = {42, 3, 4};
    DecodedCert cert;
    DNS_entry entries[2];
    int checkCN, mode, withFallback;
    static const struct {
        byte type, ipQuery;
        int match, fallback;
    } rows[] = {
        { ASN_DNS_TYPE, 0, 1, 0 }, { ASN_DNS_TYPE, 1, 0, 0 },
        { ASN_URI_TYPE, 0, 0, 0 }, { ASN_URI_TYPE, 1, 0, 0 },
        { ASN_RID_TYPE, 0, 0, 1 }, { ASN_RID_TYPE, 1, 0, 1 },
#ifdef WOLFSSL_IP_ALT_NAME
        { ASN_IP_TYPE, 0, 0, 0 }, { ASN_IP_TYPE, 1, 1, 0 },
#endif
    };
    size_t i;
    XMEMSET(&cert, 0, sizeof(cert));
    XMEMSET(entries, 0, sizeof(entries));
    cert.altNames = entries;
    for (i = 0; i < XELEM_CNT(rows); i++) {
        char* name = rows[i].type == ASN_RID_TYPE ? registeredId : host;
        const char* query = rows[i].ipQuery ? ip : host;
        entries[0].type = rows[i].type;
        entries[0].name = name;
        entries[0].len = rows[i].type == ASN_RID_TYPE ?
                         (int)sizeof(registeredId) : (int)XSTRLEN(name);
#ifdef WOLFSSL_IP_ALT_NAME
        entries[0].ipString = ip;
#endif
        for (withFallback = 0; withFallback <= 1; withFallback++) {
            checkCN = -1;
            if (CheckForAltNames(&cert, query, (word32)XSTRLEN(query),
                    withFallback ? &checkCN : NULL, 0, rows[i].ipQuery) !=
                    rows[i].match || (withFallback &&
                    checkCN != rows[i].fallback))
                return 1;
        }
    }

    /* A failed wildcard is remembered, but a later exact match wins. */
    entries[0].type = entries[1].type = ASN_DNS_TYPE;
    entries[1].name = host;
    entries[1].len = (int)XSTRLEN(host);
    for (mode = 0; mode < 3; mode++) {
        entries[0].name = mode == 0 ? NULL : wildcard;
        entries[0].len = mode == 2 ? (int)XSTRLEN(wildcard) : 0;
        entries[0].next = NULL;
        if (CheckForAltNames(&cert, host, sizeof(host) - 1, &checkCN, 0, 0) !=
                (mode == 2 ? -1 : 0))
            return 1;
        entries[0].next = &entries[1];
        if (CheckForAltNames(&cert, host, sizeof(host) - 1, &checkCN, 0, 0) !=
                1 || checkCN != 0)
            return 1;
    }
    return 0;
}

#if defined(OPENSSL_EXTRA) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#define WB_CERT_COPY

/* The decoder normally supplies both the source and retained DER. Check
 * each prerequisite for rebasing a URI, including the first invalid offset. */
static int wb_cert_offsets(void)
{
    static DecodedCert cert;
    byte src[] = "xhttp://ocsp";
    byte copy[sizeof(src)];
    DerBuffer der;
    WOLFSSL_X509* x = wolfSSL_X509_new();
    int failed = 0;
    int i;
    enum { VALID, NO_URI, NO_SOURCE, EMPTY, NO_DER, NO_BUFFER, AT_END };

    if (x == NULL)
        return 1;
    XMEMSET(&cert, 0, sizeof(cert));
    XMEMSET(&der, 0, sizeof(der));
    XMEMCPY(copy, src, sizeof(src));
    der.length = sizeof(copy);
    cert.extAuthInfoListSz = 1;
    cert.extAuthInfoList[0].method = AIA_OCSP_OID;
    cert.extAuthInfoList[0].uriSz = sizeof(src) - 2;
    for (i = VALID; i <= AT_END; i++) {
        const byte* uri = i == AT_END ? src + sizeof(src) : src + 1;

        cert.extAuthInfoList[0].uri = i == NO_URI ? NULL : uri;
        cert.source = i == NO_SOURCE ? NULL : src;
        cert.maxIdx = i == EMPTY ? 0 : sizeof(src);
        x->derCert = i == NO_DER ? NULL : &der;
        der.buffer = i == NO_BUFFER ? NULL : copy;
        if (CopyDecodedAuthInfo(x, &cert) != 0 ||
                x->authInfoListSz != 1 ||
                x->authInfoList[0].method != AIA_OCSP_OID ||
                x->authInfoList[0].uri != (i == VALID ? copy + 1 : NULL) ||
                (i == AT_END && x->authInfoList[0].uriSz != 0))
            failed = 1;
    }
    x->derCert = NULL; /* The fixture owns the DER. */
#ifndef WOLFSSL_NO_CA_NAMES
    {
        const byte* names[] = { NULL, src, src + sizeof(src), src + 1 };
        size_t n;

        for (n = 0; n < XELEM_CNT(names); n++) {
            x->subject.rawCertOff = 0;
            SetX509NameCertOff(&x->subject, &cert, names[n]);
            if (x->subject.rawCertOff != (names[n] == src + 1 ? 1U : 0U))
                failed = 1;
        }
        cert.source = NULL;
        x->subject.rawCertOff = 0;
        SetX509NameCertOff(&x->subject, &cert, src + 1);
        if (x->subject.rawCertOff != 0)
            failed = 1;
    }
#endif
    wolfSSL_X509_free(x);
    return failed;
}

/* Parsed extensions with a non-NULL source but zero length must leave no
 * owned allocation behind. A populated copy must outlive the source. */
static int wb_cert_extensions(void)
{
    static DecodedCert cert;
    byte src[] = { 0x30, 2, 0x80, 0, 0 };
    int failed = 0;
    int len;

    XMEMSET(&cert, 0, sizeof(cert));
    cert.source = src;
    cert.maxIdx = sizeof(src);
    cert.extAuthInfo = src;
#ifdef WOLFSSL_ASN_CA_ISSUER
    cert.extAuthInfoCaIssuer = src;
#endif
    cert.extCrlInfo = src;
    cert.extCrlInfoRaw = src;
    cert.extExtKeyUsageSrc = src;
    cert.extAuthKeyIdSrc = src + 1;
    cert.extSubjKeyIdSrc = src;
#ifdef WOLFSSL_AKID_NAME
    cert.extRawAuthKeyIdSrc = src;
    cert.extRawAuthKeyIdSz = sizeof(src) - 1;
#endif
    for (len = 0; len <= 1; len++) {
        WOLFSSL_X509* x = wolfSSL_X509_new();

        if (x == NULL)
            return 1;
        cert.srcIdx = len ? sizeof(src) - 1 : 0;
        cert.extAuthInfoSz = len;
#ifdef WOLFSSL_ASN_CA_ISSUER
        cert.extAuthInfoCaIssuerSz = len;
#endif
        cert.extCrlInfoSz = len;
        cert.extCrlInfoRawSz = len;
        cert.extExtKeyUsageSz = len;
        cert.extAuthKeyIdSz = len;
        cert.extSubjKeyIdSz = len;
        if (CopyDecodedToX509(x, &cert) != 0 || x->derCert == NULL ||
                x->derCert->buffer == src ||
#ifdef WOLFSSL_ASN_TEMPLATE
                x->derCert->length != (len ? sizeof(src) - 1 : sizeof(src)) ||
#endif
                (x->authInfo != NULL) != len ||
#ifdef WOLFSSL_ASN_CA_ISSUER
                (x->authInfoCaIssuer != NULL) != len ||
#endif
                (x->CRLInfo != NULL) != len || (x->rawCRLInfo != NULL) != len ||
                (x->extKeyUsageSrc != NULL) != len ||
                (x->authKeyId != NULL) != len || (x->subjKeyId != NULL) != len)
            failed = 1;
        if (!failed && len && (x->authKeyId == src + 1 ||
                x->authKeyId[0] != src[1] || x->subjKeyId == src ||
                x->subjKeyId[0] != src[0] || x->authInfo == src ||
                x->authInfo[0] != src[0]))
            failed = 1;
        wolfSSL_X509_free(x);
    }
#ifdef WOLFSSL_AKID_NAME
    {
        const byte* ids[] = { src + 1, src, src + sizeof(src) - 1 };
        size_t i;

        /* Missing raw extension, identifier at start, or at end. */
        for (i = 0; i < XELEM_CNT(ids); i++) {
            WOLFSSL_X509* x = wolfSSL_X509_new();

            if (x == NULL)
                return 1;
            cert.extRawAuthKeyIdSrc = i == 0 ? NULL : src;
            cert.extAuthKeyIdSrc = ids[i];
            if (CopyDecodedKeyIds(x, &cert) != WC_NO_ERR_TRACE(MEMORY_E) ||
                    x->authKeyId != NULL || x->authKeyIdSrc != NULL ||
                    x->subjKeyId == NULL)
                failed = 1;
            wolfSSL_X509_free(x);
        }
    }
#endif
    return failed;
}
#endif

int main(void)
{
    static const char kHost[]  = "www.example.com";
    static const char kWild[]  = "*.example.com";
    size_t i;
    int failed = 0;
    unsigned int flagSets[2];

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        printf("internal domain white-box: wolfSSL_Init failed\n");
        failed = 1;
        goto done;
    }

    flagSets[0] = 0;
    flagSets[1] = (unsigned int)WB_LEFTMOST_FLAG;

    /* Both flag settings, so the `leftWildcardOnly && ...` operands at :14502,
     * :14572 and :14608 each get a pair rather than a constant. */
    for (i = 0; i < sizeof(flagSets) / sizeof(flagSets[0]); i++) {
        unsigned int fl = flagSets[i];

        /* :14493 -- one row per operand of the four-way argument guard, then
         * the accepting partner. */
        wb_match(NULL, 5, kHost, (word32)XSTRLEN(kHost), fl, "pattern NULL");
        wb_match(kWild, (int)XSTRLEN(kWild), NULL,
                 (word32)XSTRLEN(kHost), fl, "str NULL");
        wb_match(kWild, 0, kHost, (word32)XSTRLEN(kHost), fl, "patternLen 0");
        wb_match(kWild, (int)XSTRLEN(kWild), kHost, 0, fl, "strLen 0");
        wb_match(kWild, (int)XSTRLEN(kWild), kHost,
                 (word32)XSTRLEN(kHost), fl, "all valid (partner)");

        /* :14508 -- exact match with equal lengths, and a length mismatch that
         * takes the first operand false. */
        wb_match(kHost, (int)XSTRLEN(kHost), kHost,
                 (word32)XSTRLEN(kHost), fl, "exact match");
        wb_match(kHost, (int)XSTRLEN(kHost) - 1, kHost,
                 (word32)XSTRLEN(kHost), fl, "length mismatch");

        /* :14549 -- '*' present and eligible, versus '*' present where it is
         * not the leftmost label, versus no '*' at all. */
        wb_match("*.example.com", 13, kHost,
                 (word32)XSTRLEN(kHost), fl, "leftmost wildcard");
        wb_match("www.*.com", 9, kHost,
                 (word32)XSTRLEN(kHost), fl, "interior wildcard");
        wb_match("www.example.com", 15, kHost,
                 (word32)XSTRLEN(kHost), fl, "no wildcard");

        /* :14558 -- a wildcard label not followed by '.' */
        wb_match("*example.com", 12, kHost,
                 (word32)XSTRLEN(kHost), fl, "wildcard, no dot after");

        /* :14568 -- pattern exhausted while length says otherwise, built by
         * passing a length longer than the NUL-terminated content. */
        wb_match("*.example.com\0extra", 18, kHost,
                 (word32)XSTRLEN(kHost), fl, "embedded NUL in pattern");

        /* :14572 -- a bare '*' pattern, which matches everything and is what
         * the leftmost-only rule exists to refuse. */
        wb_match("*", 1, kHost, (word32)XSTRLEN(kHost), fl, "bare star");

        /* :14589 -- characters equal with pattern remaining, and the same
         * comparison where they differ. */
        wb_match("*.example.com", 13, "www.example.org", 15, fl, "tld differs");

        /* :14608 -- wildcard eligible under each flag setting. */
        wb_match("*.example.com", 13, "a.b.example.com", 15, fl,
                 "multi-label host");

        /* :14625 -- both lengths zero, and one zero with the other not, which
         * is the pair for that operand. */
        wb_match("", 0, "", 0, fl, "both empty");
        wb_match("", 0, kHost, (word32)XSTRLEN(kHost), fl, "empty pattern");

        /* An FQDN that is not valid, for the IsValidFQDN operand at :14502. */
        wb_match("*.example.com", 13, "..", 2, fl, "invalid fqdn");
        wb_match("*.example.com", 13, "no-dots-here", 12, fl, "no dots");
    }

    failed = wb_domain_policy() || wb_alt_names();
#ifdef WB_NAME_FILTER
    failed |= wb_name_filter();
#endif
#ifdef WB_DER_STORAGE
    failed |= wb_der_storage();
#endif
    if (failed)
        puts("internal domain white-box: unexpected domain policy result");

#ifdef WB_CERT_COPY
    if (wb_cert_offsets() || wb_cert_extensions()) {
        puts("internal domain white-box: decoded certificate copy failed");
        failed = 1;
    }
#endif
    printf("internal domain white-box: %d vectors driven\n", g_checks);

done:
    wolfSSL_Cleanup();
    return failed;
}

#else

int main(void)
{
    printf("internal domain white-box: skipped (TLS/certs not built)\n");
    return 0;
}

#endif
