/* api.h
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

#ifndef WOLFCRYPT_TEST_API_H
#define WOLFCRYPT_TEST_API_H


/* force enable test buffers */
#ifndef USE_CERT_BUFFERS_2048
    #define USE_CERT_BUFFERS_2048
#endif
#ifndef USE_CERT_BUFFERS_256
    #define USE_CERT_BUFFERS_256
#endif
#include <wolfssl/certs_test.h>


#ifndef HEAP_HINT
    #define HEAP_HINT NULL
#endif

#include <wolfssl/wolfcrypt/hash.h>

/* A successful PQ seed-input call returns WC_FIPS_NOT_APPROVED from v7 module
 * wrappers whose fips.h defines WC_HAVE_FIPS_INDICATOR, and 0 otherwise. */
#if defined(HAVE_FIPS) && defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING)
    /* the in-tree establishing services themselves return the indication */
    #define WC_FIPS_SEED_TAINTED_BUT_OK  WC_FIPS_TAINTED_BUT_OK
#elif defined(HAVE_FIPS) && defined(WC_HAVE_FIPS_INDICATOR) && \
    FIPS_VERSION3_GE(7,0,0) && !defined(FIPS_NO_WRAPPERS)
    #define WC_FIPS_SEED_TAINTED_BUT_OK  WC_FIPS_NOT_APPROVED
#else
    #define WC_FIPS_SEED_TAINTED_BUT_OK  0
#endif

/* Success on a key whose SSP carries the mark (fipsNotApproved;
 * provenance/exposure cause bits under taint tracking,
 * wolfssl/wolfcrypt/types.h): consulting services -- verification and
 * public-side exports included, per the fips-459fb79a010 census -- succeed
 * with the indication, and DER/private exports are refused.  The treatments
 * live in wolfCrypt proper (fips_test.h, WC_FIPS_KEY_TAINT_*): through the
 * fips.c service layer the indication is WC_FIPS_NOT_APPROVED, and without
 * one (fips=dev-no-post) it is FIPS_UNAPPROVED_E. */
#if defined(HAVE_FIPS) && defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING)
    #ifdef WOLFSSL_FIPS_DEV_NO_POST
        #define WC_FIPS_TAINTED_BUT_OK  WC_NO_ERR_TRACE(FIPS_UNAPPROVED_E)
    #else
        #define WC_FIPS_TAINTED_BUT_OK  WC_FIPS_NOT_APPROVED
    #endif
#else
    #define WC_FIPS_TAINTED_BUT_OK  0
#endif

/* Success on a key-object service, symmetric included, that consults the
 * key's taint mark: the in-tree taint-tracking layer attests itself
 * (WC_FIPS_HAVE_NATIVE_TAINT_TRACKING), and the v7.0-lineage service layer
 * delivers the same indicator by its own accounting (fips.c
 * UsedKeyResult()). */
#if defined(HAVE_FIPS) && defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING)
    #define WC_FIPS_KEY_TAINTED_BUT_OK  WC_FIPS_TAINTED_BUT_OK
#elif defined(HAVE_FIPS) && !defined(FIPS_NO_WRAPPERS) && \
    defined(WC_HAVE_FIPS_INDICATOR) && FIPS_VERSION3_GE(7,0,0)
    #define WC_FIPS_KEY_TAINTED_BUT_OK  WC_FIPS_NOT_APPROVED
#else
    #define WC_FIPS_KEY_TAINTED_BUT_OK  0
#endif

/* The v7.0-lineage pairing (v7.1.0 included): the indicator service layer
 * without the in-tree taint-tracking layer. */
#if defined(HAVE_FIPS) && defined(WC_HAVE_FIPS_INDICATOR) && \
    FIPS_VERSION3_GE(7,0,0) && !defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING) && \
    !defined(FIPS_NO_WRAPPERS)
    #define WC_FIPS_V7_PAIRING
#endif

/* Success from a stateless non-approved (or non-approved-as-called)
 * service: both regimes compute and deliver the indication -- the v7.x
 * service layer by wrapper point checks (fips.c NotApprovedResult()), the
 * native layer in-tree (fips_test.h WC_FIPS_SERVICE_RESULT()). */
#if defined(WC_FIPS_V7_PAIRING)
    #define WC_FIPS_SVC_INDICATED_BUT_OK  WC_FIPS_NOT_APPROVED
#elif defined(HAVE_FIPS) && defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING)
    #define WC_FIPS_SVC_INDICATED_BUT_OK  WC_FIPS_TAINTED_BUT_OK
#else
    #define WC_FIPS_SVC_INDICATED_BUT_OK  0
#endif

/* Public-side services (public-key export/import, verify) on a marked
 * key deliver the indication in both regimes: the v7.0-lineage
 * per-wrapper accounting and the in-tree consults adopted from it.
 * Fold it: these
 * sites assert functional results. */
#if defined(WC_FIPS_V7_PAIRING) || defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING)
    #define WC_FIPS_V7_PUB_FOLD(x) \
        do { if ((x) == WC_FIPS_KEY_TAINTED_BUT_OK) (x) = 0; } while (0)
#else
    #define WC_FIPS_V7_PUB_FOLD(x) WC_DO_NOTHING
#endif

/* Expected result of a public-side service (verify, public-key export)
 * on a marked key: the v7.0-lineage per-wrapper accounting delivers the
 * indicator, and the in-tree layer consults the same way (adopted
 * census). */
#if defined(WC_FIPS_V7_PAIRING) || defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING)
    #define WC_FIPS_V7_PUB_INDICATED  WC_FIPS_KEY_TAINTED_BUT_OK
#else
    #define WC_FIPS_V7_PUB_INDICATED  0
#endif

/* Success on a service that marks the key it used: any indicated
 * service marks (fips.c UsedKeyResult()), a caller-randomness signature
 * included; the in-tree layer adopted the same marking, recording the
 * cause. */
#if defined(WC_FIPS_V7_PAIRING) || defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING)
    #define WC_FIPS_V7_MARKED_BUT_OK  WC_FIPS_KEY_TAINTED_BUT_OK
#else
    #define WC_FIPS_V7_MARKED_BUT_OK  0
#endif

/* Raw private-key export of a marked key: the frozen v7.0.0 module
 * refuses it (fips-459fb79a010 KeyExportRefused()); v7.1.0+ and the
 * in-tree layer compute and deliver it with the indication (MarkedResult()
 * / the WC_FIPS_KEY_TAINT_RESULT() tails).  All regimes refuse the
 * certifiable DER forms (FIPS_BAD_VALUE_E). */
#if defined(WC_FIPS_V7_PAIRING) && FIPS_VERSION3_LT(7,1,0)
    #define WC_FIPS_TAINTED_PRIV_EXPORT_REFUSED
    #define WC_FIPS_TAINTED_PRIV_EXPORT  WC_NO_ERR_TRACE(FIPS_BAD_VALUE_E)
#else
    #define WC_FIPS_TAINTED_PRIV_EXPORT  WC_FIPS_KEY_TAINTED_BUT_OK
#endif

/* The v7.x modules refuse FIPS 186-5 verification with RSA keys under
 * 2048 bits (IG C.F).  SP 800-131Ar2 sec 3 lists shorter-key
 * verification as legacy-use, so the master line admits it; the module
 * difference is pinned here, not advertised by fips.h. */
#ifdef WC_FIPS_V7_PAIRING
    #define WC_FIPS_RSA_VERIFY_MIN_2048
#endif

/* Old FIPS headers don't allow comparisons with WC_MIN_DIGEST_SIZE_FOR_SIGN by
 * the preprocessor, so we catch those builds with one of the first two
 * clauses.
 */
#if defined(WC_FIPS_186_5_PLUS) && \
    defined(HAVE_FIPS) && FIPS_VERSION3_LT(7, 0, 0)
    #define TEST_STRING "WC_FIPS_186_5_PLUS test test"
    #define TEST_STRING_SZ 28
#elif defined(HAVE_SELFTEST) || (defined(WC_FIPS_186_4_PLUS) && \
    defined(HAVE_FIPS) && FIPS_VERSION3_LT(7, 0, 0))
    #define TEST_STRING "WC_FIPS_186_4_PLUS test.."
    #define TEST_STRING_SZ 25
#elif WC_MIN_DIGEST_SIZE_FOR_SIGN <= 25
    #define TEST_STRING "Everyone gets Friday off."
    #define TEST_STRING_SZ 25
#elif WC_MIN_DIGEST_SIZE_FOR_SIGN <= 28
    #define TEST_STRING "Everyone works the weekends."
    #define TEST_STRING_SZ 28
#elif WC_MIN_DIGEST_SIZE_FOR_SIGN <= 32
    #define TEST_STRING "Everyone works through the night"
    #define TEST_STRING_SZ 32
#elif WC_MIN_DIGEST_SIZE_FOR_SIGN <= 48
    #define TEST_STRING "Everyone gets to summer in Tuscany with Chianti."
    #define TEST_STRING_SZ 48
#elif WC_MIN_DIGEST_SIZE_FOR_SIGN <= 64
    #define TEST_STRING "Everyone works from Christmas Eve, clear through New Year's Day."
    #define TEST_STRING_SZ 64
#else
    #error WC_MIN_DIGEST_SIZE_FOR_SIGN value not supported by unit test.
#endif

#ifndef ONEK_BUF
    #define ONEK_BUF 1024
#endif
#ifndef TWOK_BUF
    #define TWOK_BUF 2048
#endif
#ifndef FOURK_BUF
    #define FOURK_BUF 4096
#endif

#if !defined(NO_RSA) && !defined(NO_SHA) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    #define HAVE_CERT_CHAIN_VALIDATION
#endif

#ifndef NO_RSA
#define GEN_BUF  294

#if (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) && \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION < 4)) && \
    (defined(RSA_MIN_SIZE) && (RSA_MIN_SIZE <= 1024))
#define TEST_RSA_BITS 1024
#else
#define TEST_RSA_BITS 2048
#endif
#define TEST_RSA_BYTES (TEST_RSA_BITS/8)
#endif /* !NO_RSA */

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    /* In FIPS builds, wc_MakeRsaKey() will return an error if it cannot find
     * a probable prime in 5*(modLen/2) attempts. In non-FIPS builds, it keeps
     * trying until it gets a probable prime. */
    #ifdef HAVE_FIPS
        extern int MakeRsaKeyRetry(RsaKey* key, int size, long e, WC_RNG* rng);
        #define MAKE_RSA_KEY(a, b, c, d) MakeRsaKeyRetry(a, b, c, d)
    #else
        #define MAKE_RSA_KEY(a, b, c, d) wc_MakeRsaKey(a, b, c, d)
    #endif
#endif

#ifndef NO_DSA
    #ifndef DSA_SIG_SIZE
        #define DSA_SIG_SIZE 40
    #endif
    #ifndef MAX_DSA_PARAM_SIZE
        #define MAX_DSA_PARAM_SIZE 256
    #endif
#endif

#ifdef HAVE_ECC
    #ifndef ECC_ASN963_MAX_BUF_SZ
        #define ECC_ASN963_MAX_BUF_SZ 133
    #endif
    #ifndef ECC_PRIV_KEY_BUF
        #define ECC_PRIV_KEY_BUF 66  /* For non user defined curves. */
    #endif
    /* ecc key sizes: 14, 16, 20, 24, 28, 30, 32, 40, 48, 64 */
    /* logic to choose right key ECC size */
    #if (defined(HAVE_ECC112) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 112
        #define KEY14 14
    #else
        #define KEY14 32
    #endif
    #if (defined(HAVE_ECC128) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 128
        #define KEY16 16
    #else
        #define KEY16 32
    #endif
    #if (defined(HAVE_ECC160) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 160
        #define KEY20 20
    #else
        #define KEY20 32
    #endif
    #if (defined(HAVE_ECC192) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 192
        #define KEY24 24
    #else
        #define KEY24 32
    #endif
    #if defined(HAVE_ECC224) || defined(HAVE_ALL_CURVES)
        #define KEY28 28
    #else
        #define KEY28 32
    #endif
    #if defined(HAVE_ECC239) || defined(HAVE_ALL_CURVES)
        #define KEY30 30
    #else
        #define KEY30 32
    #endif
    #define KEY32 32
    #if defined(HAVE_ECC320) || defined(HAVE_ALL_CURVES)
        #define KEY40 40
    #else
        #define KEY40 32
    #endif
    #if defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)
        #define KEY48 48
    #else
        #define KEY48 32
    #endif
    #if defined(HAVE_ECC512) || defined(HAVE_ALL_CURVES)
        #define KEY64 64
    #else
        #define KEY64 32
    #endif

    #if !defined(HAVE_COMP_KEY)
        #if !defined(NOCOMP)
            #define NOCOMP 0
        #endif
    #else
        #if !defined(COMP)
            #define COMP 1
        #endif
    #endif
    #if !defined(DER_SZ)
        #define DER_SZ(ks) ((ks) * 2 + 1)
    #endif
#endif /* HAVE_ECC */
#ifndef WOLFSSL_HAVE_ECC_KEY_GET_PRIV
    /* FIPS build has replaced ecc.h. */
    #define wc_ecc_key_get_priv(key) (&((key)->k))
    #define WOLFSSL_HAVE_ECC_KEY_GET_PRIV
#endif

/* Returns the result based on whether check is true.
 *
 * @param [in] check  Condition for success.
 * @return  When condition is true: TEST_SUCCESS.
 * @return  When condition is false: TEST_FAIL.
 */
#ifdef DEBUG_WOLFSSL_VERBOSE
#define XSTRINGIFY(s) STRINGIFY(s)
#define STRINGIFY(s)  #s
#define TEST_RES_CHECK(check) ({ \
    int _ret = (check) ? TEST_SUCCESS : TEST_FAIL; \
    if (_ret == TEST_FAIL) { \
        fprintf(stderr, " check \"%s\" at %d ", \
            XSTRINGIFY(check), __LINE__); \
    } \
    _ret; })
#else
#define TEST_RES_CHECK(check) \
    ((check) ? TEST_SUCCESS : TEST_FAIL)
#endif /* DEBUG_WOLFSSL_VERBOSE */

#define PRINT_DATA(name, data, len)             \
do {                                            \
    int ii;                                     \
    fprintf(stderr, "%s\n", name);              \
    for (ii = 0; ii < (int)(len); ii++) {       \
        if ((ii % 8) == 0)                      \
            fprintf(stderr, "        ");        \
        fprintf(stderr, "0x%02x,", (data)[ii]); \
        if ((ii % 8) == 7)                      \
            fprintf(stderr, "\n");              \
        else                                    \
            fprintf(stderr, " ");               \
    }                                           \
    fprintf(stderr, "\n");                      \
} while (0)

#define PRINT_DATA_STR(name, data, len)         \
do {                                            \
    int ii;                                     \
    fprintf(stderr, "%s\n", name);              \
    for (ii = 0; ii < (int)(len); ii++) {       \
        if ((ii % 8) == 0)                      \
            fprintf(stderr, "        \"");      \
        fprintf(stderr, "\\x%02x", (data)[ii]); \
        if ((ii % 8) == 7)                      \
            fprintf(stderr, "\"\n");            \
    }                                           \
    if ((ii % 8) != 0)                          \
        fprintf(stderr, "\"");                  \
    fprintf(stderr, "\n");                      \
} while (0)

typedef struct testVector {
    const char* input;
    const char* output;
    size_t inLen;
    size_t outLen;
} testVector;


extern int testDevId;

/* Skip past outer SEQ header of a PKCS#8 / RFC 5958 OneAsymmetricKey DER blob,
 * return version byte (0=v1, 1=v2) or -1 on malformed input. */
#ifdef WC_ENABLE_ASYM_KEY_EXPORT
static WC_INLINE int test_pkcs8_get_version_byte(const byte* der, word32 derSz)
{
    word32 idx = 0;
    word32 nBytes = 0;

    /* SEQ tag + short len + INT tag + INT len + version = 5 */
    if (der == NULL || derSz < 5) {
        return -1;
    }
    /* SEQUENCE */
    if (der[idx++] != 0x30) {
        return -1;
    }
    if ((der[idx] & 0x80) == 0) {
        /* short-form length */
        idx += 1;
    }
    else {
        /* long-form length */
        nBytes = (word32)(der[idx] & 0x7F);
        if (nBytes == 0 || nBytes > 4) {
            return -1;
        }
        idx += (1 + nBytes);
    }
    if (idx + 3 > derSz) {
        return -1;
    }
    /* INTEGER, len 1 */
    if (der[idx] != 0x02 || der[idx + 1] != 0x01) {
        return -1;
    }

    return (int)der[idx + 2];
}

/* Overwrite OneAsymmetricKey version byte. Return the patched offset or
 * -1 on malformed input. */
static WC_INLINE int test_pkcs8_patch_version_byte(byte* der, word32 derSz,
    byte newVer)
{
    word32 idx = 0;
    word32 nBytes = 0;

    if (der == NULL || derSz < 5 || der[idx++] != 0x30) {
        return -1;
    }
    if ((der[idx] & 0x80) == 0) {
        idx += 1;
    }
    else {
        nBytes = (word32)(der[idx] & 0x7F);
        if (nBytes == 0 || nBytes > 4) {
            return -1;
        }
        idx += (1 + nBytes);
    }
    if (idx + 3 > derSz || der[idx] != 0x02 || der[idx + 1] != 0x01) {
        return -1;
    }
    der[idx + 2] = newVer;

    return (int)(idx + 2);
}
#endif /* WC_ENABLE_ASYM_KEY_EXPORT */

#endif /* WOLFCRYPT_TEST_API_H */

