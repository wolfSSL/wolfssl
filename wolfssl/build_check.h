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
    \file wolfssl/build_check.h

    Run-time check that an application was compiled with the same TLS layer
    build configuration as the wolfSSL library it is linked/loaded with.

    The counterpart of wolfssl/wolfcrypt/build_check.h for the TLS layer and
    the OpenSSL compatibility layer.  Its fingerprint holds:

     - feature words: one bit per macro that changes a TLS or compatibility
       layer struct layout or API, wolfCrypt macros included (listed, with
       the rules for adding one, in wolfssl/build_check_list.h),
     - the sizes of the public structures applications allocate or read
       fields of: WOLFSSL_X509_STORE_CTX and, with OPENSSL_EXTRA, the OpenSSL
       compatibility structures (EVP_MD_CTX, HMAC_CTX, SHA*_CTX, EVP_PKEY,
       ...); WOLFSSL and WOLFSSL_CTX are opaque to applications and not
       measured,
     - the library version, and
     - WOLFSSL_OPTIONS_HASH, a hash of the generated wolfssl/options.h, when
       the build system provides one (autotools and CMake; not
       user_settings.h builds).

    It may depend on the wolfCrypt configuration, but complements rather
    than replaces the wolfCrypt check: call both.

    Including this header also makes wolfSSL_Init(), from that point on in
    the including file, run both checks first: it returns
    BUILD_CONFIG_MISMATCH_E, without initializing, on a mismatch (see
    wolfSSL_Init_BuildCheck()). With only WC_BUILD_CONFIG_CHECK compiled in,
    it runs the wolfCrypt check. wolfssl/wolfcrypt/build_check.h does the
    same for wolfCrypt_Init(). Define WC_BUILD_CONFIG_NO_INIT_CHECK to keep
    the plain functions. The library itself (BUILDING_WOLFSSL) is never
    affected.

    \code
    #include <wolfssl/options.h>
    #include <wolfssl/wolfcrypt/build_check.h>
    #include <wolfssl/build_check.h>

    char why[2048];
    if (wc_CheckBuildConfigEx(NULL, why, sizeof(why)) != 0 ||
            wolfSSL_CheckBuildConfigEx(NULL, why, sizeof(why)) != 0) {
        fprintf(stderr, "wolfSSL build mismatch: %s\n", why);
        exit(1);
    }
    \endcode

    Two tiers, as for wolfCrypt:

     - WOLFSSL_BUILD_CONFIG_CHECK (and not WOLFCRYPT_ONLY): the fingerprint,
       wolfSSL_GetBuildConfig(), wolfSSL_CompareBuildConfig() and
       wolfSSL_CheckBuildConfig().  Off by default; on with
       --enable-tls-build-config-check (implied by --enable-all), with CMake
       -DWOLFSSL_TLS_BUILD_CONFIG_CHECK=yes (implied by WOLFSSL_ALL), or by
       defining it in user_settings.h.  Independent of WC_BUILD_CONFIG_CHECK.
     - WOLFSSL_BUILD_CONFIG_DESCRIBE, defined here when the check is and
       HAVE_WC_INTROSPECTION is defined and NO_ERROR_STRINGS is not: adds
       wolfSSL_BuildConfigFeatureName(), wolfSSL_BuildConfigSizeName(),
       wolfSSL_BuildConfigMismatchString() and wolfSSL_CheckBuildConfigEx().
*/

#ifndef WOLFSSL_BUILD_CHECK_H
#define WOLFSSL_BUILD_CHECK_H

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/version.h>
#include <wolfssl/wolfcrypt/build_check_common.h>
/* The wolfCrypt check, for wolfSSL_Init() below; empty unless
 * WC_BUILD_CONFIG_CHECK. */
#include <wolfssl/wolfcrypt/build_check.h>

#if defined(WOLFSSL_BUILD_CONFIG_CHECK) && !defined(WOLFCRYPT_ONLY)

/* The describe tier: names and readable descriptions of differences. */
#undef WOLFSSL_BUILD_CONFIG_DESCRIBE
#ifdef WC_BUILD_CONFIG_NAMES
    #define WOLFSSL_BUILD_CONFIG_DESCRIBE
#endif

/* Defines WOLFSSL_NO_SOCK and WOLFSSL_USER_IO on some platforms; include it
 * so that an application that includes ssl.h sees the same values as the
 * library. */
#include <wolfssl/wolfio.h>
/* types.h gives WC_MAX_BLOCK_SIZE a fallback that hash.h replaces; include
 * hash.h so that both sides record its final value (TLS value slot 22)
 * whatever the application included first. */
#include <wolfssl/wolfcrypt/hash.h>
/* WOLFSSL_X509_STORE_CTX, read by verify callbacks in every TLS build, and
 * with OPENSSL_EXTRA the compatibility layer structs applications allocate
 * or access directly (ssl.h then pulls in the evp, sha, hmac, md5, bn, rsa
 * and ec compat headers). */
#include <wolfssl/ssl.h>

#ifdef __cplusplus
    extern "C" {
#endif

/* Layout version of wolfSSL_BuildConfig.  The struct is append-only: new
 * fields go at the end and bump this value; existing fields never move. */
#define WOLFSSL_BUILD_CONFIG_VERSION 1

/* Number of 32-bit feature words and of struct-size slots in version 1.
 * What each bit and slot means is in wolfssl/build_check_list.h. */
#define WOLFSSL_BUILD_FEATURE_WORDS  8
#define WOLFSSL_BUILD_SIZE_COUNT     64

/* Size of the version 1 layout: the smallest wolfSSL_BuildConfig that any
 * library accepts or fills.  A later, larger layout keeps this prefix. */
#define WOLFSSL_BUILD_CONFIG_V1_SZ \
    ((word32)((WC_BUILD_CONFIG_HEADER_WORDS + WOLFSSL_BUILD_FEATURE_WORDS + \
               WOLFSSL_BUILD_SIZE_COUNT) * sizeof(word32)))

typedef struct wolfSSL_BuildConfig {
    word32 structSz;      /* bytes of this struct that are filled in: the
                           * filler's sizeof(wolfSSL_BuildConfig), or less
                           * from wolfSSL_GetBuildConfig() when the caller's
                           * is smaller.  Readers use only the fields it
                           * covers. */
    word32 cfgVersion;    /* WOLFSSL_BUILD_CONFIG_VERSION */
    word32 libVersionHex; /* LIBWOLFSSL_VERSION_HEX */
    word32 optionsHash;   /* WC_BUILD_OPTIONS_HASH, 0 = unavailable */
    word32 features[WOLFSSL_BUILD_FEATURE_WORDS];
    word32 sizes[WOLFSSL_BUILD_SIZE_COUNT];
} wolfSSL_BuildConfig;

/* Fill cfg with the TLS layer build configuration visible to the
 * translation unit that compiles this function: the application's view
 * when included there, the library's inside wolfSSL_GetBuildConfig(). */
static WC_INLINE WC_MAYBE_UNUSED void wolfSSL_BuildConfig_Local(
    wolfSSL_BuildConfig* cfg)
{
    XMEMSET(cfg, 0, sizeof(*cfg));
    cfg->structSz      = (word32)sizeof(*cfg);
    cfg->cfgVersion    = WOLFSSL_BUILD_CONFIG_VERSION;
    cfg->libVersionHex = (word32)LIBWOLFSSL_VERSION_HEX;
    cfg->optionsHash   = WC_BUILD_OPTIONS_HASH;

#define WC_BCF(w, b, n)     cfg->features[w] |= WC_BUILD_BIT(b);
#define WC_BCF_NO(w, b, n)  (void)0;
#define WC_BCS(s, t)        cfg->sizes[s] = (word32)sizeof(t);
#define WC_BCS_NO(s, t)     (void)0;
#define WC_BCS_UNKNOWN(s, t) cfg->sizes[s] = WC_BUILD_SIZE_UNKNOWN;
#define WC_BCV(s, m)        cfg->sizes[s] = (word32)(m);
#define WC_BCV_UNKNOWN(s, m) cfg->sizes[s] = WC_BUILD_SIZE_UNKNOWN;
#include <wolfssl/build_check_list.h>
#undef WC_BCF
#undef WC_BCF_NO
#undef WC_BCS
#undef WC_BCS_NO
#undef WC_BCS_UNKNOWN
#undef WC_BCV
#undef WC_BCV_UNKNOWN
}

/* Library's own TLS layer build configuration, as compiled into the
 * library.  Writes at most cfgSz bytes, normally sizeof(*cfg), and sets
 * structSz to what it wrote.  Returns 0, or BAD_FUNC_ARG when cfg is NULL or
 * cfgSz is less than WOLFSSL_BUILD_CONFIG_V1_SZ. */
WOLFSSL_API int wolfSSL_GetBuildConfig(wolfSSL_BuildConfig* cfg,
    word32 cfgSz);

/* Compare cfg (normally the application's view, from
 * wolfSSL_BuildConfig_Local()) with the library's TLS layer configuration.
 * Returns 0 on match, BUILD_CONFIG_MISMATCH_E on mismatch and BAD_FUNC_ARG
 * on bad input.  When mismatch is not NULL it receives a WC_BUILD_MISMATCH_*
 * bitmask. */
WOLFSSL_API int wolfSSL_CompareBuildConfig(const wolfSSL_BuildConfig* cfg,
    word32* mismatch);

/* Fingerprint the calling translation unit's TLS layer configuration and
 * compare it with the loaded library.  Same return values as
 * wolfSSL_CompareBuildConfig(). */
static WC_INLINE WC_MAYBE_UNUSED int wolfSSL_CheckBuildConfig(
    word32* mismatch)
{
    wolfSSL_BuildConfig cfg;
    wolfSSL_BuildConfig_Local(&cfg);
    return wolfSSL_CompareBuildConfig(&cfg, mismatch);
}

/* wolfSSL_Init() that first compares cfg with the library's TLS layer
 * configuration: returns BUILD_CONFIG_MISMATCH_E, without initializing,
 * when they differ other than in the library release, and BAD_FUNC_ARG on
 * NULL cfg or an unrecognized layout. Otherwise returns what wolfSSL_Init()
 * returns. */
WOLFSSL_API int wolfSSL_Init_BuildCheck(const wolfSSL_BuildConfig* cfg);

#if !defined(BUILDING_WOLFSSL) && !defined(WC_BUILD_CONFIG_NO_INIT_CHECK)
/* The init-time checks without initializing: wolfCrypt (when that check is
 * compiled in, as wolfSSL_Init() initializes wolfCrypt) and then the TLS
 * layer. 0 on a match, ignoring a different library release alone. */
static WC_INLINE WC_MAYBE_UNUSED int wolfSSL_BuildConfig_InitCheck(void)
{
    word32 mismatch = 0;
    int ret;

#ifdef WC_BUILD_CONFIG_CHECK
    ret = wc_BuildConfig_InitCheck();
    if (ret != 0) {
        return ret;
    }
#endif
    ret = wolfSSL_CheckBuildConfig(&mismatch);
    return wc_BuildConfigInitResult(ret, mismatch);
}

/* wolfSSL_Init() with the calling translation unit's configuration. Checks
 * the wolfCrypt configuration too, when that check is compiled in, since
 * wolfSSL_Init() initializes wolfCrypt. */
static WC_INLINE WC_MAYBE_UNUSED int wolfSSL_BuildConfig_wolfSSL_Init(void)
{
    wolfSSL_BuildConfig cfg;
#ifdef WC_BUILD_CONFIG_CHECK
    int ret = wc_BuildConfig_InitCheck();

    if (ret != 0) {
        return ret;
    }
#endif
    wolfSSL_BuildConfig_Local(&cfg);
    return wolfSSL_Init_BuildCheck(&cfg);
}
/* From here on in the application, wolfSSL_Init() refuses a library built
 * with a different configuration. Define WC_BUILD_CONFIG_NO_INIT_CHECK to
 * keep the plain wolfSSL_Init(). */
#define wolfSSL_Init() wolfSSL_BuildConfig_wolfSSL_Init()
#endif

#ifdef WOLFSSL_BUILD_CONFIG_DESCRIBE

/* Describe how cfg differs from the library's TLS layer configuration, as
 * wc_BuildConfigMismatchString() does for wolfCrypt.  Same return values. */
WOLFSSL_API int wolfSSL_BuildConfigMismatchString(
    const wolfSSL_BuildConfig* cfg, char* buf, word32 bufSz);

/* Name of the macro behind a TLS layer feature bit, or NULL for an unused
 * or out of range bit. */
WOLFSSL_API const char* wolfSSL_BuildConfigFeatureName(word32 word,
    word32 bit);

/* Type recorded in a TLS layer size slot, or NULL for an unused or out of
 * range slot. */
WOLFSSL_API const char* wolfSSL_BuildConfigSizeName(word32 slot);

/* As wolfSSL_CheckBuildConfig(), and on a mismatch also describe it in buf
 * (see wolfSSL_BuildConfigMismatchString()).  buf may be NULL; on a match it
 * is set to "".  Returns the wolfSSL_CompareBuildConfig() result. */
static WC_INLINE WC_MAYBE_UNUSED int wolfSSL_CheckBuildConfigEx(
    word32* mismatch, char* buf, word32 bufSz)
{
    wolfSSL_BuildConfig cfg;
    int ret;

    wolfSSL_BuildConfig_Local(&cfg);
    ret = wolfSSL_CompareBuildConfig(&cfg, mismatch);
    if ((buf != NULL) && (bufSz > 0)) {
        buf[0] = '\0';
        if (ret == WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E)) {
            (void)wolfSSL_BuildConfigMismatchString(&cfg, buf, bufSz);
        }
    }
    return ret;
}
#endif /* WOLFSSL_BUILD_CONFIG_DESCRIBE */

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_BUILD_CONFIG_CHECK && !WOLFCRYPT_ONLY */

#if defined(WC_BUILD_CONFIG_CHECK) && !defined(WOLFSSL_BUILD_CONFIG_CHECK) && \
    !defined(WOLFCRYPT_ONLY) && !defined(BUILDING_WOLFSSL) && \
    !defined(WC_BUILD_CONFIG_NO_INIT_CHECK)
/* Only the wolfCrypt check is compiled in (--enable-all-crypto, say): a TLS
 * application calls wolfSSL_Init(), not wolfCrypt_Init(), so check wolfCrypt
 * there. ssl.h first, so that its declaration of wolfSSL_Init() is not
 * expanded by the macro below. */
#include <wolfssl/ssl.h>

#ifdef __cplusplus
    extern "C" {
#endif

/* wolfSSL_Init() that first compares the calling translation unit's
 * wolfCrypt configuration with the library's. */
static WC_INLINE WC_MAYBE_UNUSED int wolfSSL_BuildConfig_wolfSSL_Init(void)
{
    int ret = wc_BuildConfig_InitCheck();

    if (ret != 0) {
        return ret;
    }
    return wolfSSL_Init();
}
/* From here on in the application, wolfSSL_Init() refuses a library built
 * with a different wolfCrypt configuration. Define
 * WC_BUILD_CONFIG_NO_INIT_CHECK to keep the plain wolfSSL_Init(). */
#define wolfSSL_Init() wolfSSL_BuildConfig_wolfSSL_Init()

#ifdef __cplusplus
    } /* extern "C" */
#endif
#endif

#if (defined(WOLFSSL_BUILD_CONFIG_CHECK) || defined(WC_BUILD_CONFIG_CHECK)) && \
    !defined(WOLFCRYPT_ONLY) && !defined(BUILDING_WOLFSSL) && \
    !defined(WC_BUILD_CONFIG_NO_INIT_CHECK)
/* The OpenSSL compatibility init functions (SSL_library_init(),
 * OpenSSL_add_ssl_algorithms(), OPENSSL_init_ssl(), OPENSSL_init_crypto())
 * reach the library's own, unchecked wolfSSL_Init(): check first in them
 * too. Their declarations come first (ssl.h above, and openssl/crypto.h),
 * so that the macros below do not expand them. */
#ifdef OPENSSL_EXTRA
    #include <wolfssl/openssl/crypto.h>
#endif

#ifdef __cplusplus
    extern "C" {
#endif

#ifdef WOLFSSL_BUILD_CONFIG_CHECK
    #define WOLFSSL_BUILD_CONFIG_INIT_CHECK() wolfSSL_BuildConfig_InitCheck()
#else
    #define WOLFSSL_BUILD_CONFIG_INIT_CHECK() wc_BuildConfig_InitCheck()
#endif

/* wolfSSL_library_init(): WOLFSSL_FATAL_ERROR, as on an init failure, when
 * the library's configuration differs. */
static WC_INLINE WC_MAYBE_UNUSED int wolfSSL_BuildConfig_library_init(void)
{
    if (WOLFSSL_BUILD_CONFIG_INIT_CHECK() != 0) {
        return WOLFSSL_FATAL_ERROR;
    }
    return wolfSSL_library_init();
}
#define wolfSSL_library_init() wolfSSL_BuildConfig_library_init()

#ifdef OPENSSL_EXTRA
/* OPENSSL_init_ssl() and OPENSSL_init_crypto(): 0, OpenSSL's failure
 * value, when the library's configuration differs. */
static WC_INLINE WC_MAYBE_UNUSED int wolfSSL_BuildConfig_OPENSSL_init_ssl(
    word64 opts, const WOLFSSL_INIT_SETTINGS* settings)
{
    if (WOLFSSL_BUILD_CONFIG_INIT_CHECK() != 0) {
        return WOLFSSL_FAILURE;
    }
    return wolfSSL_OPENSSL_init_ssl(opts, settings);
}
static WC_INLINE WC_MAYBE_UNUSED int wolfSSL_BuildConfig_OPENSSL_init_crypto(
    word64 opts, const WOLFSSL_INIT_SETTINGS* settings)
{
    if (WOLFSSL_BUILD_CONFIG_INIT_CHECK() != 0) {
        return WOLFSSL_FAILURE;
    }
    return wolfSSL_OPENSSL_init_crypto(opts, settings);
}
#define wolfSSL_OPENSSL_init_ssl(opts, settings) \
    wolfSSL_BuildConfig_OPENSSL_init_ssl((opts), (settings))
#define wolfSSL_OPENSSL_init_crypto(opts, settings) \
    wolfSSL_BuildConfig_OPENSSL_init_crypto((opts), (settings))
#endif /* OPENSSL_EXTRA */

#ifdef __cplusplus
    } /* extern "C" */
#endif
#endif

#endif /* WOLFSSL_BUILD_CHECK_H */
