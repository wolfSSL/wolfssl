/* test_build_check.c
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

#include <tests/unit.h>
#include <wolfssl/wolfcrypt/build_check.h>
#include <wolfssl/build_check.h>
#include <tests/api/api.h>
#include <tests/api/test_build_check.h>

int test_wc_BuildConfig(void)
{
    EXPECT_DECLS;
#ifdef WC_BUILD_CONFIG_CHECK
    wc_BuildConfig local;
    wc_BuildConfig lib;
    wc_BuildConfig tmp;
    word32 mismatch = 0xffffffffU;
    int i;

    /* This test is compiled with the library's flags, so it must match.
     * (tests/unit.h undefines OPENSSL_COEXIST, but naming-only macros like
     * that are deliberately not fingerprinted.) */
#ifdef WC_BUILD_CONFIG_DESCRIBE
    if (wc_CheckBuildConfig(&mismatch) != 0) {
        char desc[1024];

        /* Name the differences in the log; a bare error code says only
         * that something differs. */
        (void)wc_CheckBuildConfigEx(NULL, desc, (word32)sizeof(desc));
        fprintf(stderr, "build config mismatch: %s\n", desc);
    }
#endif
    ExpectIntEQ(wc_CheckBuildConfig(&mismatch), 0);
    ExpectIntEQ(mismatch, 0);
    ExpectIntEQ(wc_CheckBuildConfig(NULL), 0);

    wc_BuildConfig_Local(&local);
    XMEMSET(&lib, 0xa5, sizeof(lib));
    ExpectIntEQ(wc_GetBuildConfig(&lib, (word32)sizeof(lib)), 0);
    ExpectIntEQ(lib.structSz, (word32)sizeof(wc_BuildConfig));
    ExpectIntEQ(lib.structSz, WC_BUILD_CONFIG_V1_SZ);
    ExpectIntEQ(lib.cfgVersion, WC_BUILD_CONFIG_VERSION);
    ExpectIntEQ(lib.libVersionHex, (word32)LIBWOLFSSL_VERSION_HEX);
    ExpectIntEQ(lib.optionsHash, local.optionsHash);
    for (i = 0; i < WC_BUILD_FEATURE_WORDS; i++) {
        ExpectIntEQ(lib.features[i], local.features[i]);
    }
    for (i = 0; i < WC_BUILD_SIZE_COUNT; i++) {
        ExpectIntEQ(lib.sizes[i], local.sizes[i]);
    }
    ExpectIntEQ(lib.sizes[0], (word32)sizeof(void*));
#ifndef NO_AES
    ExpectIntEQ(lib.sizes[5], (word32)sizeof(Aes));
#endif
#ifndef NO_ASN
    ExpectIntEQ(lib.sizes[52], (word32)sizeof(DNS_entry));
#endif
#ifndef NO_BIG_INT
    ExpectIntEQ(lib.sizes[53], (word32)sizeof(mp_digit));
    ExpectIntEQ(lib.sizes[54], (word32)DIGIT_BIT);
#endif
    /* Value slots record the macro's value. */
#ifdef WC_MAX_BLOCK_SIZE
    ExpectIntEQ(lib.sizes[57], (word32)WC_MAX_BLOCK_SIZE);
#endif
#if !defined(NO_ASN) && defined(WC_ASN_NAME_MAX)
    ExpectIntEQ(lib.sizes[79], (word32)WC_ASN_NAME_MAX);
#endif
#ifdef WOLFCRYPT_ONLY
    /* Without a TLS layer, the wolfCrypt check compares options.h. */
    ExpectIntEQ(lib.optionsHash, WC_BUILD_OPTIONS_HASH);
#else
    /* With one, the TLS layer check does, so that this check does not
     * depend on TLS options. */
    ExpectIntEQ(lib.optionsHash, 0);
#endif
    ExpectIntEQ(wc_CompareBuildConfig(&lib, NULL), 0);

    /* A caller with a larger struct (a newer header) gets only what this
     * library fills: nothing past its own struct is written. */
    {
        byte big[sizeof(wc_BuildConfig) + 16];
        wc_BuildConfig* bigCfg = (wc_BuildConfig*)(void*)big;

        XMEMSET(big, 0xa5, sizeof(big));
        ExpectIntEQ(wc_GetBuildConfig(bigCfg, (word32)sizeof(big)), 0);
        ExpectIntEQ(bigCfg->structSz, (word32)sizeof(wc_BuildConfig));
        for (i = (int)sizeof(wc_BuildConfig); i < (int)sizeof(big); i++) {
            ExpectIntEQ(big[i], 0xa5);
        }
    }

    /* Bad arguments. */
    ExpectIntEQ(wc_GetBuildConfig(NULL, (word32)sizeof(lib)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    XMEMSET(&tmp, 0xa5, sizeof(tmp));
    ExpectIntEQ(wc_GetBuildConfig(&tmp, WC_BUILD_CONFIG_V1_SZ - 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(tmp.structSz, 0xa5a5a5a5U);
    ExpectIntEQ(wc_CompareBuildConfig(NULL, &mismatch),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    tmp = local;
    tmp.structSz = WC_BUILD_CONFIG_V1_SZ - 1;
    ExpectIntEQ(wc_CompareBuildConfig(&tmp, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    tmp = local;
    tmp.cfgVersion = 0;
    ExpectIntEQ(wc_CompareBuildConfig(&tmp, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* A newer caller layout (bigger struct, higher version) is accepted. */
    tmp = local;
    tmp.structSz += 16;
    tmp.cfgVersion = WC_BUILD_CONFIG_VERSION + 1;
    ExpectIntEQ(wc_CompareBuildConfig(&tmp, NULL), 0);

    /* Each kind of difference is detected and reported. */
    tmp = local;
    tmp.libVersionHex ^= 1;
    ExpectIntEQ(wc_CompareBuildConfig(&tmp, &mismatch),
        WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
    ExpectIntEQ(mismatch, WC_BUILD_MISMATCH_VERSION);

    for (i = 0; i < WC_BUILD_FEATURE_WORDS; i++) {
        tmp = local;
        tmp.features[i] ^= WC_BUILD_BIT((i * 7) % 32);
        ExpectIntEQ(wc_CompareBuildConfig(&tmp, &mismatch),
            WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
        ExpectIntEQ(mismatch, WC_BUILD_MISMATCH_FEATURES);
    }

    tmp = local;
    tmp.sizes[WC_BUILD_SIZE_COUNT - 1] += 8;
    ExpectIntEQ(wc_CompareBuildConfig(&tmp, &mismatch),
        WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
    ExpectIntEQ(mismatch, WC_BUILD_MISMATCH_SIZES);

    /* A size one side could not measure is skipped, not a mismatch. */
    tmp = local;
    tmp.sizes[33] = WC_BUILD_SIZE_UNKNOWN;
    ExpectIntEQ(wc_CompareBuildConfig(&tmp, &mismatch), 0);
    ExpectIntEQ(mismatch, 0);

    /* Options hash: compared only when both sides have one. */
    tmp = local;
    tmp.optionsHash = 0;
    ExpectIntEQ(wc_CompareBuildConfig(&tmp, &mismatch), 0);
    ExpectIntEQ(mismatch, 0);
    tmp = local;
    tmp.optionsHash = local.optionsHash ^ 0x5a5a5a5aU;
    if (lib.optionsHash != 0) {
        ExpectIntEQ(wc_CompareBuildConfig(&tmp, &mismatch),
            WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
        ExpectIntEQ(mismatch, WC_BUILD_MISMATCH_OPTIONS_HASH);
    }
    else {
        ExpectIntEQ(wc_CompareBuildConfig(&tmp, &mismatch), 0);
    }

    /* Multiple differences accumulate. */
    tmp = local;
    tmp.libVersionHex ^= 1;
    tmp.features[0] ^= 1;
    tmp.sizes[0] += 1;
    ExpectIntEQ(wc_CompareBuildConfig(&tmp, &mismatch),
        WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
    ExpectIntEQ(mismatch, WC_BUILD_MISMATCH_VERSION |
        WC_BUILD_MISMATCH_FEATURES | WC_BUILD_MISMATCH_SIZES);

    /* Including build_check.h maps wolfCrypt_Init() to the checked
     * variant (this file is not BUILDING_WOLFSSL). */
#if !defined(WC_BUILD_CONFIG_NO_INIT_CHECK) && !defined(wolfCrypt_Init)
    ExpectTrue(0);
#endif
    ExpectIntEQ(wolfCrypt_Init(), 0);
    ExpectIntEQ(wolfCrypt_Cleanup(), 0);
    ExpectIntEQ(wolfCrypt_Init_BuildCheck(&local), 0);
    ExpectIntEQ(wolfCrypt_Cleanup(), 0);
    /* A differing configuration is refused before initializing. */
    tmp = local;
    tmp.features[1] ^= WC_BUILD_BIT(3);
    ExpectIntEQ(wolfCrypt_Init_BuildCheck(&tmp),
        WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
    ExpectIntEQ(wolfCrypt_Init_BuildCheck(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Another library release alone is reported but does not stop init. */
    tmp = local;
    tmp.libVersionHex ^= 1;
    mismatch = 0;
    ExpectIntEQ(wc_CompareBuildConfig(&tmp, &mismatch),
        WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
    ExpectIntEQ(mismatch, WC_BUILD_MISMATCH_VERSION);
    ExpectIntEQ(wolfCrypt_Init_BuildCheck(&tmp), 0);
    ExpectIntEQ(wolfCrypt_Cleanup(), 0);
    /* With anything else differing too, it does. */
    tmp.features[1] ^= WC_BUILD_BIT(3);
    ExpectIntEQ(wolfCrypt_Init_BuildCheck(&tmp),
        WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
    ExpectIntEQ(wc_BuildConfigInitResult(0, WC_BUILD_MISMATCH_VERSION), 0);
    ExpectIntEQ(wc_BuildConfig_InitCheck(), 0);
#endif
    return EXPECT_RESULT();
}

int test_wc_BuildConfigNames(void)
{
    EXPECT_DECLS;
#ifdef WC_BUILD_CONFIG_CHECK
    /* Expand the fingerprint list with counting macros: every bit and size
     * slot used at most once and in range. */
    static byte featCount[WC_BUILD_FEATURE_WORDS][32];
    static byte sizeCount[WC_BUILD_SIZE_COUNT];
    int badEntry = 0;
    wc_BuildConfig local;
    word32 w;
    word32 b;
    int i;
#ifdef WC_BUILD_CONFIG_DESCRIBE
    wc_BuildConfig tmp;
    char buf[512];
    char small[16];
    char unusedBit[32];
    word32 freeWord = WC_BUILD_FEATURE_WORDS;
    word32 freeBit = 0;
    int ret;
#endif

    XMEMSET(featCount, 0, sizeof(featCount));
    XMEMSET(sizeCount, 0, sizeof(sizeCount));
#define WC_BCF(fw, fb, n) \
    if (((fw) < WC_BUILD_FEATURE_WORDS) && ((fb) < 32)) \
        featCount[fw][fb]++; \
    else \
        badEntry++;
#define WC_BCF_NO(fw, fb, n) WC_BCF(fw, fb, n)
#define WC_BCS(s, t) \
    if ((s) < WC_BUILD_SIZE_COUNT) \
        sizeCount[s]++; \
    else \
        badEntry++;
#define WC_BCS_NO(s, t) WC_BCS(s, t)
#define WC_BCS_UNKNOWN(s, t) WC_BCS(s, t)
#define WC_BCV(s, m) WC_BCS(s, m)
#define WC_BCV_UNKNOWN(s, m) WC_BCS(s, m)
#include <wolfssl/wolfcrypt/build_check_list.h>
#undef WC_BCF
#undef WC_BCF_NO
#undef WC_BCS
#undef WC_BCS_NO
#undef WC_BCS_UNKNOWN
#undef WC_BCV
#undef WC_BCV_UNKNOWN
    ExpectIntEQ(badEntry, 0);

    wc_BuildConfig_Local(&local);
    for (w = 0; w < WC_BUILD_FEATURE_WORDS; w++) {
        for (b = 0; b < 32; b++) {
            ExpectIntLE(featCount[w][b], 1);
            /* A bit that is set is always defined by the list. */
            if ((local.features[w] & WC_BUILD_BIT(b)) != 0) {
                ExpectIntEQ(featCount[w][b], 1);
            }
#ifdef WC_BUILD_CONFIG_DESCRIBE
            /* A bit has a name exactly when the list defines it. */
            ExpectIntEQ(wc_BuildConfigFeatureName(w, b) != NULL,
                featCount[w][b] == 1);
            /* Remember a free bit for the unnamed-bit case below. */
            if ((featCount[w][b] == 0) &&
                    (freeWord == WC_BUILD_FEATURE_WORDS)) {
                freeWord = w;
                freeBit = b;
            }
#endif
        }
    }
    for (i = 0; i < WC_BUILD_SIZE_COUNT; i++) {
        ExpectIntLE(sizeCount[i], 1);
#ifdef WC_BUILD_CONFIG_DESCRIBE
        /* A slot has a name exactly when the list defines it. */
        ExpectIntEQ(wc_BuildConfigSizeName((word32)i) != NULL,
            sizeCount[i] == 1);
#endif
        /* An unused slot is always 0. */
        if (sizeCount[i] == 0) {
            ExpectIntEQ(local.sizes[i], 0);
        }
    }
    /* The version 1 slots in use are contiguous from 0. */
    for (i = 0; i < 97; i++) {
        ExpectIntEQ(sizeCount[i], 1);
    }

#ifdef WC_BUILD_CONFIG_DESCRIBE
    /* Lookups. */
    ExpectStrEQ(wc_BuildConfigFeatureName(0, 0), "WOLFSSL_SP_MATH");
    ExpectStrEQ(wc_BuildConfigFeatureName(1, 4), "HAVE_ECC");
    if (freeWord < WC_BUILD_FEATURE_WORDS) {
        ExpectNull(wc_BuildConfigFeatureName(freeWord, freeBit));
    }
    ExpectNull(wc_BuildConfigFeatureName(WC_BUILD_FEATURE_WORDS, 0));
    ExpectNull(wc_BuildConfigFeatureName(0, 32));
    ExpectStrEQ(wc_BuildConfigSizeName(0), "void*");
    ExpectStrEQ(wc_BuildConfigSizeName(5), "Aes");
    ExpectStrEQ(wc_BuildConfigSizeName(31), "struct wc_Camellia");
    ExpectStrEQ(wc_BuildConfigSizeName(51), "struct wc_rng_bank");
    /* Value slots are named after their macro. */
    ExpectStrEQ(wc_BuildConfigSizeName(54), "DIGIT_BIT");
    ExpectStrEQ(wc_BuildConfigSizeName(79), "WC_ASN_NAME_MAX");
    ExpectStrEQ(wc_BuildConfigFeatureName(4, 29), "ALT_ECC_SIZE");
    ExpectStrEQ(wc_BuildConfigFeatureName(4, 28), "WOLFSSL_WOLFSSH");
    /* The wolfCrypt fingerprint has no TLS-only macro, so that it does not
     * depend on the TLS configuration. */
    for (w = 0; w < WC_BUILD_FEATURE_WORDS; w++) {
        for (b = 0; b < 32; b++) {
            const char* n = wc_BuildConfigFeatureName(w, b);
            if (n != NULL) {
                ExpectIntNE(XSTRCMP(n, "HAVE_SNI"), 0);
                ExpectIntNE(XSTRCMP(n, "WOLFSSL_DTLS"), 0);
                ExpectIntNE(XSTRCMP(n, "WOLFSSL_TLS13"), 0);
            }
        }
    }
    ExpectNull(wc_BuildConfigSizeName(WC_BUILD_SIZE_COUNT));

    /* Matching configurations describe as "". */
    XMEMSET(buf, 'x', sizeof(buf));
    ExpectIntEQ(wc_BuildConfigMismatchString(&local, buf, sizeof(buf)), 0);
    ExpectStrEQ(buf, "");
    XMEMSET(buf, 'x', sizeof(buf));
    ExpectIntEQ(wc_CheckBuildConfigEx(NULL, buf, sizeof(buf)), 0);
    ExpectStrEQ(buf, "");

    /* Differences are named. */
    tmp = local;
    tmp.features[1] ^= WC_BUILD_BIT(4);
    tmp.sizes[5] += 16;
    tmp.libVersionHex ^= 1;
    ret = wc_BuildConfigMismatchString(&tmp, buf, sizeof(buf));
    ExpectIntGT(ret, 0);
    ExpectIntEQ(ret, (int)XSTRLEN(buf));
    ExpectNotNull(XSTRSTR(buf, "version: app=0x"));
#ifdef HAVE_ECC
    ExpectNotNull(XSTRSTR(buf, "HAVE_ECC: app=off lib=on"));
#else
    ExpectNotNull(XSTRSTR(buf, "HAVE_ECC: app=on lib=off"));
#endif
    ExpectNotNull(XSTRSTR(buf, "sizeof(Aes): app="));
    ExpectNotNull(XSTRSTR(buf, "; "));

    /* A value slot is described by its macro. */
    tmp = local;
    tmp.sizes[57] += 1;
    if (local.sizes[57] != WC_BUILD_SIZE_UNKNOWN) {
        ExpectIntGT(wc_BuildConfigMismatchString(&tmp, buf, sizeof(buf)), 0);
        ExpectNotNull(XSTRSTR(buf, "WC_MAX_BLOCK_SIZE: app="));
    }

    /* An unused bit is reported by position. */
    if (freeWord < WC_BUILD_FEATURE_WORDS) {
        tmp = local;
        tmp.features[freeWord] ^= WC_BUILD_BIT(freeBit);
        ExpectIntGT(wc_BuildConfigMismatchString(&tmp, buf, sizeof(buf)), 0);
        XMEMSET(unusedBit, 0, sizeof(unusedBit));
        XMEMCPY(unusedBit, "feature word ", 13);
        unusedBit[13] = (char)('0' + freeWord);
        XMEMCPY(&unusedBit[14], " bit ", 5);
        if (freeBit >= 10) {
            unusedBit[19] = (char)('0' + (freeBit / 10));
            unusedBit[20] = (char)('0' + (freeBit % 10));
        }
        else {
            unusedBit[19] = (char)('0' + freeBit);
        }
        ExpectNotNull(XSTRSTR(buf, unusedBit));
    }

    /* So is an unused size slot. */
    tmp = local;
    tmp.sizes[WC_BUILD_SIZE_COUNT - 1] = 8;
    ExpectIntGT(wc_BuildConfigMismatchString(&tmp, buf, sizeof(buf)), 0);
    ExpectNotNull(XSTRSTR(buf, "size slot 127: app=8 lib=0"));

    /* Too small a buffer: truncated and terminated, and marked with "..."
     * when there is room for it. */
    tmp = local;
    tmp.features[1] ^= WC_BUILD_BIT(4);
    tmp.sizes[5] += 16;
    ExpectIntEQ(wc_BuildConfigMismatchString(&tmp, small, sizeof(small)),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntLT((int)XSTRLEN(small), (int)sizeof(small));
    ExpectNotNull(XSTRSTR(small, "..."));
    ExpectIntEQ(wc_BuildConfigMismatchString(&tmp, small, 3),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntLT((int)XSTRLEN(small), 3);

    /* Through the one-call wrapper: a real match, so no text. */
    ExpectIntEQ(wc_CheckBuildConfigEx(NULL, NULL, 0), 0);

    /* Bad arguments. */
    ExpectIntEQ(wc_BuildConfigMismatchString(NULL, buf, sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_BuildConfigMismatchString(&local, NULL, sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_BuildConfigMismatchString(&local, buf, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    tmp = local;
    tmp.structSz = 4;
    ExpectIntEQ(wc_BuildConfigMismatchString(&tmp, buf, sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif /* WC_BUILD_CONFIG_DESCRIBE */
#endif /* WC_BUILD_CONFIG_CHECK */
    return EXPECT_RESULT();
}

int test_wolfSSL_BuildConfig(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_BUILD_CONFIG_CHECK) && !defined(WOLFCRYPT_ONLY)
    wolfSSL_BuildConfig local;
    wolfSSL_BuildConfig lib;
    wolfSSL_BuildConfig tmp;
    word32 mismatch = 0xffffffffU;
    int i;

    /* This test is compiled with the library's flags, so it must match. */
#ifdef WOLFSSL_BUILD_CONFIG_DESCRIBE
    if (wolfSSL_CheckBuildConfig(&mismatch) != 0) {
        char desc[1024];

        (void)wolfSSL_CheckBuildConfigEx(NULL, desc, (word32)sizeof(desc));
        fprintf(stderr, "TLS build config mismatch: %s\n", desc);
    }
#endif
    ExpectIntEQ(wolfSSL_CheckBuildConfig(&mismatch), 0);
    ExpectIntEQ(mismatch, 0);
    ExpectIntEQ(wolfSSL_CheckBuildConfig(NULL), 0);

    wolfSSL_BuildConfig_Local(&local);
    XMEMSET(&lib, 0xa5, sizeof(lib));
    ExpectIntEQ(wolfSSL_GetBuildConfig(&lib, (word32)sizeof(lib)), 0);
    ExpectIntEQ(lib.structSz, (word32)sizeof(wolfSSL_BuildConfig));
    ExpectIntEQ(lib.structSz, WOLFSSL_BUILD_CONFIG_V1_SZ);
    ExpectIntEQ(lib.cfgVersion, WOLFSSL_BUILD_CONFIG_VERSION);
    ExpectIntEQ(lib.libVersionHex, (word32)LIBWOLFSSL_VERSION_HEX);
    /* The TLS layer check compares options.h. */
    ExpectIntEQ(lib.optionsHash, WC_BUILD_OPTIONS_HASH);
    for (i = 0; i < WOLFSSL_BUILD_FEATURE_WORDS; i++) {
        ExpectIntEQ(lib.features[i], local.features[i]);
    }
    for (i = 0; i < WOLFSSL_BUILD_SIZE_COUNT; i++) {
        ExpectIntEQ(lib.sizes[i], local.sizes[i]);
    }
    ExpectIntEQ(lib.sizes[0], (word32)sizeof(void*));
    /* WOLFSSL_X509_STORE_CTX is recorded in every TLS build. */
    ExpectIntEQ(lib.sizes[12], (word32)sizeof(WOLFSSL_X509_STORE_CTX));
#ifdef OPENSSL_EXTRA
    /* OpenSSL compatibility struct sizes are recorded. */
    ExpectIntEQ(lib.sizes[3], (word32)sizeof(WOLFSSL_EVP_MD_CTX));
    ExpectIntEQ(lib.sizes[4], (word32)sizeof(WOLFSSL_EVP_CIPHER_CTX));
    ExpectIntEQ(lib.sizes[13], (word32)sizeof(WOLFSSL_EVP_PKEY));
#else
    for (i = 3; i < 19; i++) {
        if (i != 12) {
            ExpectIntEQ(lib.sizes[i], 0);
        }
    }
#endif
    ExpectIntEQ(wolfSSL_CompareBuildConfig(&lib, NULL), 0);

    /* A caller with a larger struct gets only what this library fills. */
    {
        byte big[sizeof(wolfSSL_BuildConfig) + 16];
        wolfSSL_BuildConfig* bigCfg = (wolfSSL_BuildConfig*)(void*)big;

        XMEMSET(big, 0xa5, sizeof(big));
        ExpectIntEQ(wolfSSL_GetBuildConfig(bigCfg, (word32)sizeof(big)), 0);
        ExpectIntEQ(bigCfg->structSz, (word32)sizeof(wolfSSL_BuildConfig));
        for (i = (int)sizeof(wolfSSL_BuildConfig); i < (int)sizeof(big);
                i++) {
            ExpectIntEQ(big[i], 0xa5);
        }
    }

    /* Bad arguments. */
    ExpectIntEQ(wolfSSL_GetBuildConfig(NULL, (word32)sizeof(lib)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_GetBuildConfig(&tmp, WOLFSSL_BUILD_CONFIG_V1_SZ - 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CompareBuildConfig(NULL, &mismatch),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    tmp = local;
    tmp.structSz = WOLFSSL_BUILD_CONFIG_V1_SZ - 1;
    ExpectIntEQ(wolfSSL_CompareBuildConfig(&tmp, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    tmp = local;
    tmp.cfgVersion = 0;
    ExpectIntEQ(wolfSSL_CompareBuildConfig(&tmp, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Each kind of difference is detected and reported. */
    tmp = local;
    tmp.libVersionHex ^= 1;
    ExpectIntEQ(wolfSSL_CompareBuildConfig(&tmp, &mismatch),
        WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
    ExpectIntEQ(mismatch, WC_BUILD_MISMATCH_VERSION);
    for (i = 0; i < WOLFSSL_BUILD_FEATURE_WORDS; i++) {
        tmp = local;
        tmp.features[i] ^= WC_BUILD_BIT((i * 5) % 32);
        ExpectIntEQ(wolfSSL_CompareBuildConfig(&tmp, &mismatch),
            WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
        ExpectIntEQ(mismatch, WC_BUILD_MISMATCH_FEATURES);
    }
    tmp = local;
    tmp.sizes[WOLFSSL_BUILD_SIZE_COUNT - 1] += 8;
    ExpectIntEQ(wolfSSL_CompareBuildConfig(&tmp, &mismatch),
        WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
    ExpectIntEQ(mismatch, WC_BUILD_MISMATCH_SIZES);
    tmp = local;
    tmp.optionsHash = local.optionsHash ^ 0x5a5a5a5aU;
    if (lib.optionsHash != 0) {
        ExpectIntEQ(wolfSSL_CompareBuildConfig(&tmp, &mismatch),
            WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
        ExpectIntEQ(mismatch, WC_BUILD_MISMATCH_OPTIONS_HASH);
    }

    /* Including wolfssl/build_check.h maps wolfSSL_Init() to the checked
     * variant (this file is not BUILDING_WOLFSSL). */
#if !defined(WC_BUILD_CONFIG_NO_INIT_CHECK) && !defined(wolfSSL_Init)
    ExpectTrue(0);
#endif
    ExpectIntEQ(wolfSSL_Init(), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_Cleanup(), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_Init_BuildCheck(&local), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_Cleanup(), WOLFSSL_SUCCESS);
    /* A differing configuration is refused before initializing. */
    tmp = local;
    tmp.sizes[12] += 8;
    ExpectIntEQ(wolfSSL_Init_BuildCheck(&tmp),
        WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
    tmp = local;
    tmp.cfgVersion = 0;
    ExpectIntEQ(wolfSSL_Init_BuildCheck(&tmp),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Another library release alone is reported but does not stop init. */
    tmp = local;
    tmp.libVersionHex ^= 1;
    mismatch = 0;
    ExpectIntEQ(wolfSSL_CompareBuildConfig(&tmp, &mismatch),
        WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
    ExpectIntEQ(mismatch, WC_BUILD_MISMATCH_VERSION);
    ExpectIntEQ(wolfSSL_Init_BuildCheck(&tmp), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_Cleanup(), WOLFSSL_SUCCESS);
    /* With anything else differing too, it does. */
    tmp.sizes[12] += 8;
    ExpectIntEQ(wolfSSL_Init_BuildCheck(&tmp),
        WC_NO_ERR_TRACE(BUILD_CONFIG_MISMATCH_E));
    /* The compatibility init functions are mapped to checked variants. */
#ifndef WC_BUILD_CONFIG_NO_INIT_CHECK
    ExpectIntEQ(wolfSSL_BuildConfig_InitCheck(), 0);
    ExpectIntEQ(wolfSSL_library_init(), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_Cleanup(), WOLFSSL_SUCCESS);
#ifdef OPENSSL_EXTRA
    ExpectIntEQ(wolfSSL_OPENSSL_init_ssl(0, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_Cleanup(), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_OPENSSL_init_crypto(0, NULL), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_Cleanup(), WOLFSSL_SUCCESS);
#endif
#endif
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_BuildConfigNames(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_BUILD_CONFIG_CHECK) && !defined(WOLFCRYPT_ONLY)
    static byte featCount[WOLFSSL_BUILD_FEATURE_WORDS][32];
    static byte sizeCount[WOLFSSL_BUILD_SIZE_COUNT];
    int badEntry = 0;
    wolfSSL_BuildConfig local;
    word32 w;
    word32 b;
    int i;
#ifdef WOLFSSL_BUILD_CONFIG_DESCRIBE
    wolfSSL_BuildConfig tmp;
    char buf[512];
#endif

    /* Every bit and size slot of the TLS list used at most once and in
     * range. */
    XMEMSET(featCount, 0, sizeof(featCount));
    XMEMSET(sizeCount, 0, sizeof(sizeCount));
#define WC_BCF(fw, fb, n) \
    if (((fw) < WOLFSSL_BUILD_FEATURE_WORDS) && ((fb) < 32)) \
        featCount[fw][fb]++; \
    else \
        badEntry++;
#define WC_BCF_NO(fw, fb, n) WC_BCF(fw, fb, n)
#define WC_BCS(s, t) \
    if ((s) < WOLFSSL_BUILD_SIZE_COUNT) \
        sizeCount[s]++; \
    else \
        badEntry++;
#define WC_BCS_NO(s, t) WC_BCS(s, t)
#define WC_BCS_UNKNOWN(s, t) WC_BCS(s, t)
#define WC_BCV(s, m) WC_BCS(s, m)
#define WC_BCV_UNKNOWN(s, m) WC_BCS(s, m)
#include <wolfssl/build_check_list.h>
#undef WC_BCF
#undef WC_BCF_NO
#undef WC_BCS
#undef WC_BCS_NO
#undef WC_BCS_UNKNOWN
#undef WC_BCV
#undef WC_BCV_UNKNOWN
    ExpectIntEQ(badEntry, 0);

    wolfSSL_BuildConfig_Local(&local);
    for (w = 0; w < WOLFSSL_BUILD_FEATURE_WORDS; w++) {
        for (b = 0; b < 32; b++) {
            ExpectIntLE(featCount[w][b], 1);
            if ((local.features[w] & WC_BUILD_BIT(b)) != 0) {
                ExpectIntEQ(featCount[w][b], 1);
            }
#ifdef WOLFSSL_BUILD_CONFIG_DESCRIBE
            ExpectIntEQ(wolfSSL_BuildConfigFeatureName(w, b) != NULL,
                featCount[w][b] == 1);
#endif
        }
    }
    for (i = 0; i < WOLFSSL_BUILD_SIZE_COUNT; i++) {
        ExpectIntLE(sizeCount[i], 1);
#ifdef WOLFSSL_BUILD_CONFIG_DESCRIBE
        ExpectIntEQ(wolfSSL_BuildConfigSizeName((word32)i) != NULL,
            sizeCount[i] == 1);
#endif
        if (sizeCount[i] == 0) {
            ExpectIntEQ(local.sizes[i], 0);
        }
    }
    for (i = 0; i < 25; i++) {
        ExpectIntEQ(sizeCount[i], 1);
    }

#ifdef WOLFSSL_BUILD_CONFIG_DESCRIBE
    ExpectStrEQ(wolfSSL_BuildConfigFeatureName(0, 0), "WOLFSSL_SP_MATH");
    ExpectStrEQ(wolfSSL_BuildConfigFeatureName(1, 18), "WOLFSSL_DTLS");
    ExpectStrEQ(wolfSSL_BuildConfigFeatureName(2, 10), "HAVE_SNI");
    ExpectNull(wolfSSL_BuildConfigFeatureName(WOLFSSL_BUILD_FEATURE_WORDS,
        0));
    ExpectNull(wolfSSL_BuildConfigFeatureName(0, 32));
    ExpectNull(wolfSSL_BuildConfigFeatureName(7, 31));
    ExpectStrEQ(wolfSSL_BuildConfigSizeName(3), "struct WOLFSSL_EVP_MD_CTX");
    ExpectStrEQ(wolfSSL_BuildConfigSizeName(12),
        "struct WOLFSSL_X509_STORE_CTX");
    ExpectStrEQ(wolfSSL_BuildConfigSizeName(23), "WOLFSSL_MAX_IPSTR");
    ExpectNull(wolfSSL_BuildConfigSizeName(WOLFSSL_BUILD_SIZE_COUNT));

    XMEMSET(buf, 'x', sizeof(buf));
    ExpectIntEQ(wolfSSL_BuildConfigMismatchString(&local, buf,
        sizeof(buf)), 0);
    ExpectStrEQ(buf, "");
    XMEMSET(buf, 'x', sizeof(buf));
    ExpectIntEQ(wolfSSL_CheckBuildConfigEx(NULL, buf, sizeof(buf)), 0);
    ExpectStrEQ(buf, "");

    /* Differences are named from the TLS list. */
    tmp = local;
    tmp.features[2] ^= WC_BUILD_BIT(10);
    tmp.sizes[12] += 8;
    ExpectIntGT(wolfSSL_BuildConfigMismatchString(&tmp, buf, sizeof(buf)),
        0);
#ifdef HAVE_SNI
    ExpectNotNull(XSTRSTR(buf, "HAVE_SNI: app=off lib=on"));
#else
    ExpectNotNull(XSTRSTR(buf, "HAVE_SNI: app=on lib=off"));
#endif
    ExpectNotNull(XSTRSTR(buf, "sizeof(struct WOLFSSL_X509_STORE_CTX): app="));

    /* Bad arguments. */
    ExpectIntEQ(wolfSSL_BuildConfigMismatchString(NULL, buf, sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_BuildConfigMismatchString(&local, NULL, sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_BuildConfigMismatchString(&local, buf, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    tmp = local;
    tmp.cfgVersion = 0;
    ExpectIntEQ(wolfSSL_BuildConfigMismatchString(&tmp, buf, sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif /* WOLFSSL_BUILD_CONFIG_DESCRIBE */
#endif
    return EXPECT_RESULT();
}
