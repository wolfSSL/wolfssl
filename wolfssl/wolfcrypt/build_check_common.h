/* build_check_common.h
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
    \file wolfssl/wolfcrypt/build_check_common.h

    Definitions shared by the two build configuration checks: the wolfCrypt
    check (wolfssl/wolfcrypt/build_check.h) and the TLS layer check
    (wolfssl/build_check.h).  Include one of those rather than this.
*/

#ifndef WOLF_CRYPT_BUILD_CHECK_COMMON_H
#define WOLF_CRYPT_BUILD_CHECK_COMMON_H

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/version.h>

/* Either check is compiled in: the wolfCrypt one (WC_BUILD_CONFIG_CHECK) or
 * the TLS layer one (WOLFSSL_BUILD_CONFIG_CHECK, which needs the TLS
 * layer). */
#undef WC_BUILD_CONFIG_ANY
#if defined(WC_BUILD_CONFIG_CHECK) || \
    (defined(WOLFSSL_BUILD_CONFIG_CHECK) && !defined(WOLFCRYPT_ONLY))
    #define WC_BUILD_CONFIG_ANY
#endif

/* The names of macros and types, for describing a mismatch, are compiled in
 * with build introspection and error strings. */
#undef WC_BUILD_CONFIG_NAMES
#if defined(WC_BUILD_CONFIG_ANY) && defined(HAVE_WC_INTROSPECTION) && \
    !defined(NO_ERROR_STRINGS)
    #define WC_BUILD_CONFIG_NAMES
#endif

#ifdef WC_BUILD_CONFIG_ANY

#include <wolfssl/wolfcrypt/error-crypt.h>

#ifdef __cplusplus
    extern "C" {
#endif

/* Bits returned through the mismatch argument of the compare and check
 * functions of both layers. */
#define WC_BUILD_MISMATCH_VERSION       0x00000001U /* LIBWOLFSSL_VERSION_HEX */
#define WC_BUILD_MISMATCH_FEATURES      0x00000002U /* feature words */
#define WC_BUILD_MISMATCH_SIZES         0x00000004U /* sizes, values */
#define WC_BUILD_MISMATCH_OPTIONS_HASH  0x00000008U /* WOLFSSL_OPTIONS_HASH */

/* What an init-time check (wolfCrypt_Init_BuildCheck(),
 * wolfSSL_Init_BuildCheck() and the mapped init functions) acts on, given a
 * Compare or Check result and its mismatch mask: a library of another release
 * whose features, sizes and options.h hash all match is accepted, so a
 * patch-level update of a shared library does not stop applications from
 * starting. The Compare and Check functions still report
 * WC_BUILD_MISMATCH_VERSION. */
static WC_INLINE WC_MAYBE_UNUSED int wc_BuildConfigInitResult(int ret,
    word32 mismatch)
{
    if ((ret == WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E)) &&
            (mismatch == WC_BUILD_MISMATCH_VERSION)) {
        ret = 0;
    }
    return ret;
}

#define WC_BUILD_BIT(n) ((word32)1 << (n))

/* Slot value for a type or macro that the filling translation unit could
 * not see (see WC_BCS_UNKNOWN and WC_BCV_UNKNOWN in the lists). Comparisons
 * skip such slots. */
#define WC_BUILD_SIZE_UNKNOWN 0xFFFFFFFFU

/* Hash of the generated wolfssl/options.h, 0 when unavailable. */
#ifdef WOLFSSL_OPTIONS_HASH
    #define WC_BUILD_OPTIONS_HASH ((word32)(WOLFSSL_OPTIONS_HASH))
#else
    #define WC_BUILD_OPTIONS_HASH ((word32)0)
#endif

/* Number of word32 fields both layers' structs start with: structSz,
 * cfgVersion, libVersionHex and optionsHash. */
#define WC_BUILD_CONFIG_HEADER_WORDS 4

/* A feature bit or slot and the macro or type behind it. Each layer has a
 * table of these, built from its list and ended by a NULL name. A slot holds
 * either the size of a type (WC_BCS) or the value of a macro that sets the
 * length of an array in a public struct (WC_BCV): a longer array can fit
 * into padding and move later members without changing the struct's size.
 */
#define WC_BUILD_NAME_FEATURE 0
#define WC_BUILD_NAME_SIZE    1
#define WC_BUILD_NAME_VALUE   2

typedef struct wc_BuildName {
    byte kind;  /* WC_BUILD_NAME_FEATURE, _SIZE or _VALUE */
    byte a;     /* feature word, or size slot */
    byte b;     /* feature bit; 0 for a size slot */
    const char* name;
} wc_BuildName;

#ifdef BUILDING_WOLFSSL
/* The fields of one layer's fingerprint that a comparison reads, so that
 * the comparison and the description serve both layers. */
typedef struct wc_BuildConfigView {
    word32 libVersionHex;
    word32 optionsHash;
    const word32* features;
    const word32* sizes;
    word32 featureWords;
    word32 sizeCount;
} wc_BuildConfigView;

/* Library internal (wolfcrypt/src/logging.c). Compare two views with the
 * same shape and return a WC_BUILD_MISMATCH_* bitmask. With DEBUG_WOLFSSL
 * each difference is logged, by name when names is not NULL. */
WOLFSSL_LOCAL word32 wc_BuildConfigCompareViews(const wc_BuildConfigView* app,
    const wc_BuildConfigView* lib, const wc_BuildName* names);

#ifdef WC_BUILD_CONFIG_NAMES
/* Name of a feature bit or size slot in names, or NULL. */
WOLFSSL_LOCAL const char* wc_BuildConfigNameOf(const wc_BuildName* names,
    byte kind, word32 a, word32 b);

/* Describe the differences between two views in buf, as
 * wc_BuildConfigMismatchString() does. */
WOLFSSL_LOCAL int wc_BuildConfigDescribeViews(const wc_BuildConfigView* app,
    const wc_BuildConfigView* lib, const wc_BuildName* names, char* buf,
    word32 bufSz);
#endif /* WC_BUILD_CONFIG_NAMES */
#endif /* BUILDING_WOLFSSL */

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WC_BUILD_CONFIG_ANY */

#endif /* WOLF_CRYPT_BUILD_CHECK_COMMON_H */
