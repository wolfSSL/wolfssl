/* build_check.h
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

/*!
    \file wolfssl/wolfcrypt/build_check.h

    Run-time check that an application was compiled with the same wolfCrypt
    build configuration as the wolfSSL library it is linked/loaded with.

    The application and the library must be built with the same feature
    defines: they change public struct layouts and which APIs exist, and a
    mismatch compiles cleanly but corrupts memory at run time.  This header
    computes a fingerprint of the wolfCrypt configuration seen by whichever
    translation unit includes it:

     - feature words: one bit per macro that changes a wolfCrypt struct
       layout or API (listed, with the rules for adding one, in
       build_check_list.h),
     - the sizes of the public wolfCrypt structures applications allocate
       or read fields of: keys and contexts (Aes, RsaKey, ecc_key, WC_RNG,
       mp_int, ...), certificates (Cert, DecodedCert), wc_PKCS7,
       wc_CryptoInfo, the non-blocking contexts, ...,
     - the library version, and
     - in a wolfCrypt-only build (WOLFCRYPT_ONLY), WOLFSSL_OPTIONS_HASH, a
       hash of the generated wolfssl/options.h, when the build system
       provides one (autotools and CMake; not user_settings.h builds).  With
       the TLS layer, options.h also holds TLS options, so the hash is
       compared by the TLS layer check instead.

    It needs only wolfCrypt headers and does not depend on the TLS layer's
    configuration.  The TLS layer and the OpenSSL compatibility layer have
    their own check, in wolfssl/build_check.h (wolfSSL_CheckBuildConfig()).

    The library exports its own copy of the fingerprint (computed when the
    library was compiled) through wc_GetBuildConfig(), and compares a
    caller's fingerprint with wc_CompareBuildConfig().  wc_CheckBuildConfig()
    is a header-inline wrapper that fingerprints the caller's compilation and
    compares it in one call:

    \code
    #include <wolfssl/options.h>
    #include <wolfssl/wolfcrypt/build_check.h>

    char why[2048];
    if (wc_CheckBuildConfigEx(NULL, why, sizeof(why)) != 0) {
        fprintf(stderr, "wolfSSL build mismatch: %s\n", why);
        exit(1);
    }
    \endcode

    The description names what differs, for example:
    "OPENSSL_EXTRA: app=on lib=off; sizeof(Aes): app=880 lib=848".

    Including this header also makes wolfCrypt_Init(), from that point on in
    the including file, run the check first: it returns
    BUILD_CONFIG_MISMATCH_E, without initializing, on a mismatch (see
    wolfCrypt_Init_BuildCheck()). Define WC_BUILD_CONFIG_NO_INIT_CHECK to
    keep the plain wolfCrypt_Init(). The library itself (BUILDING_WOLFSSL) is
    never affected.

    Two tiers, so that the check itself costs little:

     - WC_BUILD_CONFIG_CHECK: the fingerprint, wc_GetBuildConfig(),
       wc_CompareBuildConfig() and wc_CheckBuildConfig().  Off by default;
       on with --enable-wc-build-config-check (implied by
       --enable-all-crypto), with CMake -DWOLFSSL_WC_BUILD_CONFIG_CHECK=yes
       (implied by WOLFSSL_ALL_CRYPTO), or by defining it in
       user_settings.h.  The comparison is a loop over the fingerprint; it
       links in no names or strings.
     - WC_BUILD_CONFIG_DESCRIBE, defined here when WC_BUILD_CONFIG_CHECK,
       HAVE_WC_INTROSPECTION and not NO_ERROR_STRINGS: adds the names of the
       macros and types, wc_BuildConfigFeatureName(),
       wc_BuildConfigSizeName(), wc_BuildConfigMismatchString() and
       wc_CheckBuildConfigEx().  Test for WC_BUILD_CONFIG_DESCRIBE before
       calling those.
*/

#ifndef WOLF_CRYPT_BUILD_CHECK_H
#define WOLF_CRYPT_BUILD_CHECK_H

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/build_check_common.h>

#ifdef WC_BUILD_CONFIG_CHECK

/* The describe tier: names and readable descriptions of differences. */
#undef WC_BUILD_CONFIG_DESCRIBE
#ifdef WC_BUILD_CONFIG_NAMES
    #define WC_BUILD_CONFIG_DESCRIBE
#endif

/* Headers for the types whose sizes are recorded (see build_check_list.h). */
#ifndef WC_NO_RNG
    #include <wolfssl/wolfcrypt/random.h>
#endif
#ifdef HAVE_WOLF_EVENT
    #include <wolfssl/wolfcrypt/wolfevent.h>
#endif
#ifndef NO_BIG_INT
    #include <wolfssl/wolfcrypt/wolfmath.h>
#endif
#ifndef NO_AES
    #include <wolfssl/wolfcrypt/aes.h>
#endif
#ifndef NO_RSA
    #include <wolfssl/wolfcrypt/rsa.h>
#endif
#ifdef HAVE_ECC
    #include <wolfssl/wolfcrypt/ecc.h>
#endif
#ifndef NO_DH
    #include <wolfssl/wolfcrypt/dh.h>
#endif
#ifndef NO_DSA
    #include <wolfssl/wolfcrypt/dsa.h>
#endif
#include <wolfssl/wolfcrypt/hash.h>
#ifndef NO_SHA
    #include <wolfssl/wolfcrypt/sha.h>
#endif
#ifndef NO_MD5
    #include <wolfssl/wolfcrypt/md5.h>
#endif
#ifndef NO_SHA256
    #include <wolfssl/wolfcrypt/sha256.h>
#endif
#if defined(WOLFSSL_SHA512) || defined(WOLFSSL_SHA384)
    #include <wolfssl/wolfcrypt/sha512.h>
#endif
#ifdef WOLFSSL_SHA3
    #include <wolfssl/wolfcrypt/sha3.h>
#endif
#ifndef NO_HMAC
    #include <wolfssl/wolfcrypt/hmac.h>
#endif
#ifndef NO_DES3
    #include <wolfssl/wolfcrypt/des3.h>
#endif
#ifdef WOLFSSL_CMAC
    #include <wolfssl/wolfcrypt/cmac.h>
#endif
#ifdef HAVE_CHACHA
    #include <wolfssl/wolfcrypt/chacha.h>
#endif
#ifdef HAVE_POLY1305
    #include <wolfssl/wolfcrypt/poly1305.h>
#endif
#ifdef HAVE_CAMELLIA
    #include <wolfssl/wolfcrypt/camellia.h>
#endif
#ifdef HAVE_CURVE25519
    #include <wolfssl/wolfcrypt/curve25519.h>
#endif
#ifdef HAVE_ED25519
    #include <wolfssl/wolfcrypt/ed25519.h>
#endif
#ifdef HAVE_CURVE448
    #include <wolfssl/wolfcrypt/curve448.h>
#endif
#ifdef HAVE_ED448
    #include <wolfssl/wolfcrypt/ed448.h>
#endif
#ifdef WOLFSSL_HAVE_MLKEM
    #include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif
#ifdef WOLFSSL_HAVE_MLDSA
    #include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif
#ifdef WOLFSSL_HAVE_HQC
    #include <wolfssl/wolfcrypt/wc_hqc.h>
#endif
#ifdef WOLFSSL_HAVE_SLHDSA
    #include <wolfssl/wolfcrypt/wc_slhdsa.h>
#endif
#ifdef WOLFSSL_HAVE_LMS
    #include <wolfssl/wolfcrypt/wc_lms.h>
#endif
#ifdef WOLFSSL_HAVE_XMSS
    #include <wolfssl/wolfcrypt/wc_xmss.h>
#endif
#include <wolfssl/wolfcrypt/asn_public.h>
#ifndef NO_ASN
    #include <wolfssl/wolfcrypt/asn.h>
#endif
#ifdef HAVE_PKCS7
    #include <wolfssl/wolfcrypt/pkcs7.h>
#endif
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#ifdef HAVE_FALCON
    #include <wolfssl/wolfcrypt/falcon.h>
#endif
#ifdef WOLFSSL_HAVE_FRODOKEM
    #include <wolfssl/wolfcrypt/wc_frodokem.h>
#endif
#ifdef WOLFCRYPT_HAVE_ECCSI
    #include <wolfssl/wolfcrypt/eccsi.h>
#endif
#ifdef WOLFCRYPT_HAVE_SAKKE
    #include <wolfssl/wolfcrypt/sakke.h>
#endif
#ifdef HAVE_ARGON2
    #include <wolfssl/wolfcrypt/argon2.h>
#endif
#ifdef HAVE_ASCON
    #include <wolfssl/wolfcrypt/ascon.h>
#endif
#ifdef HAVE_PKCS11
    #include <wolfssl/wolfcrypt/wc_pkcs11.h>
#endif
#ifdef WOLFSSL_PUF
    #include <wolfssl/wolfcrypt/puf.h>
#endif
#ifdef WOLFSSL_SHE
    #include <wolfssl/wolfcrypt/wc_she.h>
#endif
#ifdef HAVE_WC_RNG_BANK
    #include <wolfssl/wolfcrypt/rng_bank.h>
#endif
/* Only for the array lengths recorded in value slots. */
#ifdef WOLFSSL_TSP
    #include <wolfssl/wolfcrypt/tsp.h>
#endif
#ifdef WOLFSSL_NOISE_SRC
    #include <wolfssl/wolfcrypt/rng_noisesrc.h>
#endif

#ifdef __cplusplus
    extern "C" {
#endif

/* Layout version of wc_BuildConfig.  The struct is append-only: new fields
 * go at the end and bump this value; existing fields never move. */
#define WC_BUILD_CONFIG_VERSION 1

/* Number of 32-bit feature words and of struct-size slots in version 1.
 * What each bit and slot means is in build_check_list.h.  Both are fixed for
 * version 1: a later version adds fields after sizes[] instead. */
#define WC_BUILD_FEATURE_WORDS  8
#define WC_BUILD_SIZE_COUNT     128

/* Size of the version 1 layout: the smallest wc_BuildConfig that any
 * library accepts or fills.  A later, larger layout keeps this prefix. */
#define WC_BUILD_CONFIG_V1_SZ \
    ((word32)((WC_BUILD_CONFIG_HEADER_WORDS + WC_BUILD_FEATURE_WORDS + \
               WC_BUILD_SIZE_COUNT) * sizeof(word32)))

/* The options.h hash, compared by the wolfCrypt check only when there is
 * no TLS layer (see above). */
#ifdef WOLFCRYPT_ONLY
    #define WC_BUILD_WC_OPTIONS_HASH WC_BUILD_OPTIONS_HASH
#else
    #define WC_BUILD_WC_OPTIONS_HASH ((word32)0)
#endif

typedef struct wc_BuildConfig {
    word32 structSz;      /* bytes of this struct that are filled in: the
                           * filler's sizeof(wc_BuildConfig), or less from
                           * wc_GetBuildConfig() when the caller's is smaller.
                           * Readers use only the fields it covers. */
    word32 cfgVersion;    /* WC_BUILD_CONFIG_VERSION */
    word32 libVersionHex; /* LIBWOLFSSL_VERSION_HEX */
    word32 optionsHash;   /* WC_BUILD_WC_OPTIONS_HASH, 0 = unavailable */
    word32 features[WC_BUILD_FEATURE_WORDS];
    word32 sizes[WC_BUILD_SIZE_COUNT];
} wc_BuildConfig;

/* Fill cfg with the build configuration visible to the translation unit
 * that compiles this function.  Included in applications, it describes the
 * application's view; inside the library (wc_GetBuildConfig()) it describes
 * the library's view. */
static WC_INLINE WC_MAYBE_UNUSED void wc_BuildConfig_Local(
    wc_BuildConfig* cfg)
{
    XMEMSET(cfg, 0, sizeof(*cfg));
    cfg->structSz      = (word32)sizeof(*cfg);
    cfg->cfgVersion    = WC_BUILD_CONFIG_VERSION;
    cfg->libVersionHex = (word32)LIBWOLFSSL_VERSION_HEX;
    cfg->optionsHash   = WC_BUILD_WC_OPTIONS_HASH;

#define WC_BCF(w, b, n)     cfg->features[w] |= WC_BUILD_BIT(b);
#define WC_BCF_NO(w, b, n)  (void)0;
#define WC_BCS(s, t)        cfg->sizes[s] = (word32)sizeof(t);
#define WC_BCS_NO(s, t)     (void)0;
#define WC_BCS_UNKNOWN(s, t) cfg->sizes[s] = WC_BUILD_SIZE_UNKNOWN;
#define WC_BCV(s, m)        cfg->sizes[s] = (word32)(m);
#define WC_BCV_UNKNOWN(s, m) cfg->sizes[s] = WC_BUILD_SIZE_UNKNOWN;
#include <wolfssl/wolfcrypt/build_check_list.h>
#undef WC_BCF
#undef WC_BCF_NO
#undef WC_BCS
#undef WC_BCS_NO
#undef WC_BCS_UNKNOWN
#undef WC_BCV
#undef WC_BCV_UNKNOWN
}

/* Library's own build configuration, as compiled into the library.  Writes
 * at most cfgSz bytes, normally sizeof(*cfg): a newer library fills only the
 * fields an older caller's struct has, and sets structSz to what it wrote.
 * Returns 0, or BAD_FUNC_ARG when cfg is NULL or cfgSz is less than
 * WC_BUILD_CONFIG_V1_SZ. */
WOLFSSL_API int wc_GetBuildConfig(wc_BuildConfig* cfg, word32 cfgSz);

/* Compare cfg (normally the application's view, from wc_BuildConfig_Local())
 * with the library's configuration.  Returns 0 on match,
 * BUILD_CONFIG_MISMATCH_E on mismatch and BAD_FUNC_ARG on bad input.  When
 * mismatch is not NULL it receives a WC_BUILD_MISMATCH_* bitmask. */
WOLFSSL_API int wc_CompareBuildConfig(const wc_BuildConfig* cfg,
    word32* mismatch);

/* Fingerprint the calling translation unit and compare it with the loaded
 * library.  Same return values as wc_CompareBuildConfig(). */
static WC_INLINE WC_MAYBE_UNUSED int wc_CheckBuildConfig(word32* mismatch)
{
    wc_BuildConfig cfg;
    wc_BuildConfig_Local(&cfg);
    return wc_CompareBuildConfig(&cfg, mismatch);
}

/* The init-time check without initializing: 0 when the calling translation
 * unit matches the library, ignoring a different library release alone (see
 * wc_BuildConfigInitResult()), else what wc_CheckBuildConfig() returns. */
static WC_INLINE WC_MAYBE_UNUSED int wc_BuildConfig_InitCheck(void)
{
    word32 mismatch = 0;
    int ret = wc_CheckBuildConfig(&mismatch);

    return wc_BuildConfigInitResult(ret, mismatch);
}

/* wolfCrypt_Init() that first compares cfg with the library's
 * configuration: returns BUILD_CONFIG_MISMATCH_E, without initializing,
 * when they differ other than in the library release, and BAD_FUNC_ARG on
 * NULL cfg or an unrecognized layout. Otherwise returns what
 * wolfCrypt_Init() returns. */
WOLFSSL_API int wolfCrypt_Init_BuildCheck(const wc_BuildConfig* cfg);

#if !defined(BUILDING_WOLFSSL) && !defined(WC_BUILD_CONFIG_NO_INIT_CHECK)
/* wolfCrypt_Init() with the calling translation unit's configuration. */
static WC_INLINE WC_MAYBE_UNUSED int wc_BuildConfig_wolfCrypt_Init(void)
{
    wc_BuildConfig cfg;
    wc_BuildConfig_Local(&cfg);
    return wolfCrypt_Init_BuildCheck(&cfg);
}
/* From here on in the application, wolfCrypt_Init() refuses a library
 * built with a different wolfCrypt configuration. Define
 * WC_BUILD_CONFIG_NO_INIT_CHECK to keep the plain wolfCrypt_Init(). */
#define wolfCrypt_Init() wc_BuildConfig_wolfCrypt_Init()
#endif

#ifdef WC_BUILD_CONFIG_DESCRIBE

/* Describe how cfg differs from the library's configuration as a
 * NUL-terminated, "; "-separated list in buf, e.g.
 * "OPENSSL_EXTRA: app=on lib=off; sizeof(Aes): app=880 lib=848".  Returns
 * the string length (0 and "" when they match), BUFFER_E when buf was too
 * small (buf then holds the items that fit, ending in "..." if bufSz is at
 * least 4), or BAD_FUNC_ARG.  A mismatch between two quite different builds
 * runs to about 1.5 KB; 2048 bytes is a comfortable size. */
WOLFSSL_API int wc_BuildConfigMismatchString(const wc_BuildConfig* cfg,
    char* buf, word32 bufSz);

/* Name of the macro behind a feature bit, e.g. "WOLFSSL_SHA3", or NULL for an
 * unused or out of range bit. */
WOLFSSL_API const char* wc_BuildConfigFeatureName(word32 word, word32 bit);

/* Type recorded in a size slot, e.g. "Aes", or NULL for an unused or out of
 * range slot. */
WOLFSSL_API const char* wc_BuildConfigSizeName(word32 slot);

/* As wc_CheckBuildConfig(), and on a mismatch also describe it in buf (see
 * wc_BuildConfigMismatchString()).  buf may be NULL; on a match it is set to
 * "".  Returns the wc_CompareBuildConfig() result. */
static WC_INLINE WC_MAYBE_UNUSED int wc_CheckBuildConfigEx(word32* mismatch,
    char* buf, word32 bufSz)
{
    wc_BuildConfig cfg;
    int ret;

    wc_BuildConfig_Local(&cfg);
    ret = wc_CompareBuildConfig(&cfg, mismatch);
    if ((buf != NULL) && (bufSz > 0)) {
        buf[0] = '\0';
        if (ret == WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E)) {
            (void)wc_BuildConfigMismatchString(&cfg, buf, bufSz);
        }
    }
    return ret;
}
#endif /* WC_BUILD_CONFIG_DESCRIBE */

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WC_BUILD_CONFIG_CHECK */

#endif /* WOLF_CRYPT_BUILD_CHECK_H */
