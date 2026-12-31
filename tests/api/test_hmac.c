/* test_cmac.c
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

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/kdf.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/internal.h>
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#include <tests/api/api.h>
#include <tests/api/test_hmac.h>

/*
 * Test function for wc_HmacSetKey
 */
int test_wc_Md5HmacSetKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_MD5)
    Hmac hmac;
    int ret, times, itr;

    const char* keys[]=
    {
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b",
#ifndef HAVE_FIPS
        "Jefe", /* smaller than minimum FIPS key size */
#endif
        "\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA"
    };
    times = sizeof(keys) / sizeof(char*);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);

    for (itr = 0; itr < times; itr++) {
        ret = wc_HmacSetKey(&hmac, WC_MD5, (byte*)keys[itr],
            (word32)XSTRLEN(keys[itr]));
#if defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 5)
        wc_HmacFree(&hmac);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#else
        ExpectIntEQ(ret, 0);
#endif
    }

    /* Bad args. */
    ExpectIntEQ(wc_HmacSetKey(NULL, WC_MD5, (byte*)keys[0],
        (word32)XSTRLEN(keys[0])), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_MD5, NULL, (word32)XSTRLEN(keys[0])),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacSetKey(&hmac, 21, (byte*)keys[0],
        (word32)XSTRLEN(keys[0])), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ret = wc_HmacSetKey(&hmac, WC_MD5, (byte*)keys[0], 0);
#if defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 5)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#elif defined(HAVE_FIPS)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(HMAC_MIN_KEYLEN_E));
#else
    ExpectIntEQ(ret, 0);
#endif

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Md5HmacSetKey */

/*
 * testing wc_HmacSetKey() on wc_Sha hash.
 */
int test_wc_ShaHmacSetKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA)
    Hmac hmac;
    int ret, times, itr;

    const char* keys[]=
    {
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b"
                                                                "\x0b\x0b\x0b",
#ifndef HAVE_FIPS
        "Jefe", /* smaller than minimum FIPS key size */
#endif
        "\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA"
                                                                "\xAA\xAA\xAA"
    };

    times = sizeof(keys) / sizeof(char*);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);

    for (itr = 0; itr < times; itr++) {
        ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA, (byte*)keys[itr],
            (word32)XSTRLEN(keys[itr])), 0);
    }

    /* Bad args. */
    ExpectIntEQ(wc_HmacSetKey(NULL, WC_SHA, (byte*)keys[0],
        (word32)XSTRLEN(keys[0])), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA, NULL, (word32)XSTRLEN(keys[0])),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacSetKey(&hmac, 21, (byte*)keys[0],
        (word32)XSTRLEN(keys[0])), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ret = wc_HmacSetKey(&hmac, WC_SHA, (byte*)keys[0], 0);
#ifdef HAVE_FIPS
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(HMAC_MIN_KEYLEN_E));
#else
    ExpectIntEQ(ret, 0);
#endif

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ShaHmacSetKey() */

/*
 * testing wc_HmacSetKey() on Sha224 hash.
 */
int test_wc_Sha224HmacSetKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && defined(WOLFSSL_SHA224)
    Hmac hmac;
    int ret, times, itr;

    const char* keys[]=
    {
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b"
                                                                "\x0b\x0b\x0b",
#ifndef HAVE_FIPS
        "Jefe", /* smaller than minimum FIPS key size */
#endif
        "\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA"
                                                                "\xAA\xAA\xAA"
    };
    times = sizeof(keys) / sizeof(char*);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);

    for (itr = 0; itr < times; itr++) {
        ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA224, (byte*)keys[itr],
            (word32)XSTRLEN(keys[itr])), 0);
    }

    /* Bad args. */
    ExpectIntEQ(wc_HmacSetKey(NULL, WC_SHA224, (byte*)keys[0],
        (word32)XSTRLEN(keys[0])), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA224, NULL, (word32)XSTRLEN(keys[0])),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacSetKey(&hmac, 21, (byte*)keys[0],
        (word32)XSTRLEN(keys[0])), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ret = wc_HmacSetKey(&hmac, WC_SHA224, (byte*)keys[0], 0);
#ifdef HAVE_FIPS
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(HMAC_MIN_KEYLEN_E));
#else
    ExpectIntEQ(ret, 0);
#endif

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha224HmacSetKey() */

 /*
  * testing wc_HmacSetKey() on Sha256 hash
  */
int test_wc_Sha256HmacSetKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA256)
    Hmac hmac;
    int ret, times, itr;

    const char* keys[]=
    {
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b"
                                                                "\x0b\x0b\x0b",
#ifndef HAVE_FIPS
        "Jefe", /* smaller than minimum FIPS key size */
#endif
        "\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA"
                                                                "\xAA\xAA\xAA"
    };
    times = sizeof(keys) / sizeof(char*);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);

    for (itr = 0; itr < times; itr++) {
        ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, (byte*)keys[itr],
            (word32)XSTRLEN(keys[itr])), 0);
    }

    /* Bad args. */
    ExpectIntEQ(wc_HmacSetKey(NULL, WC_SHA256, (byte*)keys[0],
        (word32)XSTRLEN(keys[0])), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, NULL, (word32)XSTRLEN(keys[0])),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacSetKey(&hmac, 21, (byte*)keys[0],
        (word32)XSTRLEN(keys[0])), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ret = wc_HmacSetKey(&hmac, WC_SHA256, (byte*)keys[0], 0);
#ifdef HAVE_FIPS
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(HMAC_MIN_KEYLEN_E));
#else
    ExpectIntEQ(ret, 0);
#endif

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha256HmacSetKey() */

/*
 * testing wc_HmacSetKey on Sha384 hash.
 */
int test_wc_Sha384HmacSetKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && defined(WOLFSSL_SHA384)
    Hmac hmac;
    int ret, times, itr;

    const char* keys[]=
    {
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b"
                                                                "\x0b\x0b\x0b",
#ifndef HAVE_FIPS
        "Jefe", /* smaller than minimum FIPS key size */
#endif
        "\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA\xAA"
                                                                "\xAA\xAA\xAA"
    };
    times = sizeof(keys) / sizeof(char*);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);

    for (itr = 0; itr < times; itr++) {
        ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA384, (byte*)keys[itr],
            (word32)XSTRLEN(keys[itr])), 0);
    }

    /* Bad args. */
    ExpectIntEQ(wc_HmacSetKey(NULL, WC_SHA384, (byte*)keys[0],
        (word32)XSTRLEN(keys[0])), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA384, NULL, (word32)XSTRLEN(keys[0])),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacSetKey(&hmac, 21, (byte*)keys[0],
        (word32)XSTRLEN(keys[0])), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ret = wc_HmacSetKey(&hmac, WC_SHA384, (byte*)keys[0], 0);
#ifdef HAVE_FIPS
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(HMAC_MIN_KEYLEN_E));
#else
    ExpectIntEQ(ret, 0);
#endif

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha384HmacSetKey() */

/*
 * testing wc_HmacUpdate on wc_Md5 hash.
 */
int test_wc_Md5HmacUpdate(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_MD5) && !(defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION >= 5))
    Hmac hmac;
    testVector a, b;
#ifdef HAVE_FIPS
    const char* keys =
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b";
#else
    const char* keys = "Jefe";
#endif

    a.input = "what do ya want for nothing?";
    a.inLen  = XSTRLEN(a.input);
    b.input = "Hi There";
    b.inLen = XSTRLEN(b.input);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    #if !defined(WOLFSSL_KCAPI_HMAC) && !defined(HAVE_SELFTEST) && \
       (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    /* update before setkey results in err. */
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)b.input, (word32)b.inLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #endif /* !WOLFSSL_KCAPI_HMAC && !HAVE_SELFTEST && \
              (!HAVE_FIPS || FIPS_VERSION3_GE(7,0,0)) */
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_MD5, (byte*)keys,
        (word32)XSTRLEN(keys)), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)b.input, (word32)b.inLen), 0);
    /* Update Hmac. */
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, (word32)a.inLen), 0);

    /* Test bad args. */
    ExpectIntEQ(wc_HmacUpdate(NULL, (byte*)a.input, (word32)a.inLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacUpdate(&hmac, NULL, (word32)a.inLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(WOLFSSL_KCAPI_HMAC) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && (WC_MAX_INPUT_SZ < WOLFSSL_MAX_32BIT)
    /* Over the per-call maximum; MD5 itself has no cap. */
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, WC_MAX_INPUT_SZ + 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, 0), 0);

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Md5HmacUpdate */

/*
 * testing wc_HmacUpdate on SHA hash.
 */
int test_wc_ShaHmacUpdate(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA)
    Hmac hmac;
    testVector a, b;
#ifdef HAVE_FIPS
    const char* keys =
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b";
#else
    const char* keys = "Jefe";
#endif

    a.input = "what do ya want for nothing?";
    a.inLen  = XSTRLEN(a.input);
    b.input = "Hi There";
    b.inLen = XSTRLEN(b.input);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    #if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    /* update before setkey results in err. */
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)b.input, (word32)b.inLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #endif /* !HAVE_SELFTEST && (!HAVE_FIPS || FIPS_VERSION3_GE(7,0,0)) */
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA, (byte*)keys,
        (word32)XSTRLEN(keys)), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)b.input, (word32)b.inLen), 0);
    /* Update Hmac. */
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, (word32)a.inLen), 0);

    /* Test bad args. */
    ExpectIntEQ(wc_HmacUpdate(NULL, (byte*)a.input, (word32)a.inLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacUpdate(&hmac, NULL, (word32)a.inLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, 0), 0);

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ShaHmacUpdate */

/*
 * testing wc_HmacUpdate on SHA224 hash.
 */
int test_wc_Sha224HmacUpdate(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && defined(WOLFSSL_SHA224)
    Hmac hmac;
    testVector a, b;
#ifdef HAVE_FIPS
    const char* keys =
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b";
#else
    const char* keys = "Jefe";
#endif

    a.input = "what do ya want for nothing?";
    a.inLen  = XSTRLEN(a.input);
    b.input = "Hi There";
    b.inLen = XSTRLEN(b.input);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    #if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    /* update before setkey results in err. */
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)b.input, (word32)b.inLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #endif /* !HAVE_SELFTEST && (!HAVE_FIPS || FIPS_VERSION3_GE(7,0,0)) */
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA224, (byte*)keys,
        (word32)XSTRLEN(keys)), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)b.input, (word32)b.inLen), 0);
    /* Update Hmac. */
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, (word32)a.inLen), 0);

    /* Test bad args. */
    ExpectIntEQ(wc_HmacUpdate(NULL, (byte*)a.input, (word32)a.inLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacUpdate(&hmac, NULL, (word32)a.inLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, 0), 0);

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha224HmacUpdate */

/*
 * testing wc_HmacUpdate on SHA256 hash.
 */
int test_wc_Sha256HmacUpdate(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA256)
    Hmac hmac;
    testVector a, b;
#ifdef HAVE_FIPS
    const char* keys =
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b";
#else
    const char* keys = "Jefe";
#endif

    a.input = "what do ya want for nothing?";
    a.inLen  = XSTRLEN(a.input);
    b.input = "Hi There";
    b.inLen = XSTRLEN(b.input);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    #if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    /* update before setkey results in err. */
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)b.input, (word32)b.inLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #endif /* !HAVE_SELFTEST && (!HAVE_FIPS || FIPS_VERSION3_GE(7,0,0)) */
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, (byte*)keys,
        (word32)XSTRLEN(keys)), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)b.input, (word32)b.inLen), 0);
    /* Update Hmac. */
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, (word32)a.inLen), 0);

    /* Test bad args. */
    ExpectIntEQ(wc_HmacUpdate(NULL, (byte*)a.input, (word32)a.inLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacUpdate(&hmac, NULL, (word32)a.inLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, 0), 0);

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha256HmacUpdate */

/*
 * testing wc_HmacUpdate on SHA384  hash.
 */
int test_wc_Sha384HmacUpdate(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && defined(WOLFSSL_SHA384)
    Hmac hmac;
    testVector a, b;
#ifdef HAVE_FIPS
    const char* keys =
        "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b";
#else
    const char* keys = "Jefe";
#endif

    a.input = "what do ya want for nothing?";
    a.inLen  = XSTRLEN(a.input);
    b.input = "Hi There";
    b.inLen = XSTRLEN(b.input);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    #if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    /* update before setkey results in err. */
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)b.input, (word32)b.inLen),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #endif /* !HAVE_SELFTEST && (!HAVE_FIPS || FIPS_VERSION3_GE(7,0,0)) */
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA384, (byte*)keys,
        (word32)XSTRLEN(keys)), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)b.input, (word32)b.inLen), 0);
    /* Update Hmac. */
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, (word32)a.inLen), 0);

    /* Test bad args. */
    ExpectIntEQ(wc_HmacUpdate(NULL, (byte*)a.input, (word32)a.inLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacUpdate(&hmac, NULL, (word32)a.inLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, 0), 0);

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha384HmacUpdate */

/*
 * Testing wc_HmacFinal() with MD5
 */

int test_wc_Md5HmacFinal(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_MD5) && !(defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION >= 5))
    Hmac hmac;
    byte hash[WC_MD5_DIGEST_SIZE];
    testVector a;
    const char* key;

    key = "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b";
    a.input = "Hi There";
    a.output = "\x92\x94\x72\x7a\x36\x38\xbb\x1c\x13\xf4\x8e\xf8\x15\x8b\xfc"
               "\x9d";
    a.inLen  = XSTRLEN(a.input);
    a.outLen = XSTRLEN(a.output);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_MD5, (byte*)key, (word32)XSTRLEN(key)),
        0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, (word32)a.inLen), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, hash), 0);
    ExpectIntEQ(XMEMCMP(hash, a.output, WC_MD5_DIGEST_SIZE), 0);

    /* Try bad parameters. */
    ExpectIntEQ(wc_HmacFinal(NULL, hash), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef HAVE_FIPS
    ExpectIntEQ(wc_HmacFinal(&hmac, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Md5HmacFinal */

/*
 * Testing wc_HmacFinal() with SHA
 */
int test_wc_ShaHmacFinal(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA)
    Hmac hmac;
    byte hash[WC_SHA_DIGEST_SIZE];
    testVector a;
    const char* key;

    key = "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b"
                                                                "\x0b\x0b\x0b";
    a.input = "Hi There";
    a.output = "\xb6\x17\x31\x86\x55\x05\x72\x64\xe2\x8b\xc0\xb6\xfb\x37\x8c"
               "\x8e\xf1\x46\xbe\x00";
    a.inLen  = XSTRLEN(a.input);
    a.outLen = XSTRLEN(a.output);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA, (byte*)key, (word32)XSTRLEN(key)),
        0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, (word32)a.inLen), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, hash), 0);
    ExpectIntEQ(XMEMCMP(hash, a.output, WC_SHA_DIGEST_SIZE), 0);

    /* Try bad parameters. */
    ExpectIntEQ(wc_HmacFinal(NULL, hash), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef HAVE_FIPS
    ExpectIntEQ(wc_HmacFinal(&hmac, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ShaHmacFinal */

/*
 * Testing wc_HmacFinal() with SHA224
 */
int test_wc_Sha224HmacFinal(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && defined(WOLFSSL_SHA224)
    Hmac hmac;
    byte hash[WC_SHA224_DIGEST_SIZE];
    testVector a;
    const char* key;

    key = "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b"
                                                                "\x0b\x0b\x0b";
    a.input = "Hi There";
    a.output = "\x89\x6f\xb1\x12\x8a\xbb\xdf\x19\x68\x32\x10\x7c\xd4\x9d\xf3"
               "\x3f\x47\xb4\xb1\x16\x99\x12\xba\x4f\x53\x68\x4b\x22";
    a.inLen  = XSTRLEN(a.input);
    a.outLen = XSTRLEN(a.output);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA224, (byte*)key,
        (word32)XSTRLEN(key)), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, (word32)a.inLen), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, hash), 0);
    ExpectIntEQ(XMEMCMP(hash, a.output, WC_SHA224_DIGEST_SIZE), 0);

    /* Try bad parameters. */
    ExpectIntEQ(wc_HmacFinal(NULL, hash), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef HAVE_FIPS
    ExpectIntEQ(wc_HmacFinal(&hmac, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha224HmacFinal */

/*
 * Testing wc_HmacFinal() with SHA256
 */
int test_wc_Sha256HmacFinal(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA256)
    Hmac hmac;
    byte hash[WC_SHA256_DIGEST_SIZE];
    testVector a;
    const char* key;

    key = "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b"
                                                                "\x0b\x0b\x0b";
    a.input = "Hi There";
    a.output = "\xb0\x34\x4c\x61\xd8\xdb\x38\x53\x5c\xa8\xaf\xce\xaf\x0b\xf1"
               "\x2b\x88\x1d\xc2\x00\xc9\x83\x3d\xa7\x26\xe9\x37\x6c\x2e\x32"
               "\xcf\xf7";
    a.inLen  = XSTRLEN(a.input);
    a.outLen = XSTRLEN(a.output);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, (byte*)key,
        (word32)XSTRLEN(key)), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, (word32)a.inLen), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, hash), 0);
    ExpectIntEQ(XMEMCMP(hash, a.output, WC_SHA256_DIGEST_SIZE), 0);

    /* Try bad parameters. */
    ExpectIntEQ(wc_HmacFinal(NULL, hash), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef HAVE_FIPS
    ExpectIntEQ(wc_HmacFinal(&hmac, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha256HmacFinal */

/*
 * Testing wc_HmacFinal() with SHA384
 */
int test_wc_Sha384HmacFinal(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && defined(WOLFSSL_SHA384)
    Hmac hmac;
    byte hash[WC_SHA384_DIGEST_SIZE];
    testVector a;
    const char* key;

    key = "\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b"
                                                                "\x0b\x0b\x0b";
    a.input = "Hi There";
    a.output = "\xaf\xd0\x39\x44\xd8\x48\x95\x62\x6b\x08\x25\xf4\xab\x46\x90"
               "\x7f\x15\xf9\xda\xdb\xe4\x10\x1e\xc6\x82\xaa\x03\x4c\x7c\xeb"
               "\xc5\x9c\xfa\xea\x9e\xa9\x07\x6e\xde\x7f\x4a\xf1\x52\xe8\xb2"
               "\xfa\x9c\xb6";
    a.inLen  = XSTRLEN(a.input);
    a.outLen = XSTRLEN(a.output);

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA384, (byte*)key,
        (word32)XSTRLEN(key)), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, (byte*)a.input, (word32)a.inLen), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, hash), 0);
    ExpectIntEQ(XMEMCMP(hash, a.output, WC_SHA384_DIGEST_SIZE), 0);

    /* Try bad parameters. */
    ExpectIntEQ(wc_HmacFinal(NULL, hash), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef HAVE_FIPS
    ExpectIntEQ(wc_HmacFinal(&hmac, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha384HmacFinal */

/* Test for integer overflow in TLS_hmac size calculation (ZD #21240).
 *
 * TLS_hmac() computes sz + hashSz + padSz + 1 and passes the result to
 * Hmac_UpdateFinal / Hmac_UpdateFinal_CT. When sz (word32) is near
 * UINT32_MAX, the addition overflows and wraps to a small value, causing
 * the HMAC routines to operate on an undersized length. The fix adds
 * WC_SAFE_SUM_WORD32 overflow checks and returns BUFFER_E on overflow.
 *
 * This test calls through ssl->hmac (which points to TLS_hmac) with
 * values that trigger the overflow condition and verifies the function
 * correctly rejects them.
 */
int test_tls_hmac_size_overflow(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(WOLFSSL_AEAD_ONLY) && !defined(NO_TLS) && \
    defined(NO_OLD_TLS) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL*     ssl = NULL;
    byte         digest[WC_MAX_DIGEST_SIZE];
    byte         dummy_in[64];

    XMEMSET(dummy_in, 0xAA, sizeof(dummy_in));
    XMEMSET(digest, 0, sizeof(digest));

    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    ExpectNotNull(ctx);
    ssl = wolfSSL_new(ctx);
    ExpectNotNull(ssl);

    if (EXPECT_SUCCESS()) {
        ExpectNotNull(ssl->hmac);

        /* Set a hash size so the verify path in TLS_hmac is exercised. */
        ssl->specs.hash_size = WC_SHA256_DIGEST_SIZE;

        /* Overflow case 1: sz near UINT32_MAX, padSz pushes sum past limit.
         *   (UINT32_MAX - 300) + 32 + 500 + 1 = UINT32_MAX + 233 -> wraps to 232
         */
        ExpectIntEQ(ssl->hmac(ssl, digest, dummy_in,
                              (word32)(WOLFSSL_MAX_32BIT - 300),
                              500,   /* padSz */
                              application_data, 1, PEER_ORDER),
                    WC_NO_ERR_TRACE(BUFFER_E));

        /* Overflow case 2: padSz = 0, hashSz alone causes overflow.
         *   (UINT32_MAX - 10) + 32 + 0 + 1 = UINT32_MAX + 23 -> wraps to 22
         */
        ExpectIntEQ(ssl->hmac(ssl, digest, dummy_in,
                              (word32)(WOLFSSL_MAX_32BIT - 10),
                              0,     /* padSz */
                              application_data, 1, PEER_ORDER),
                    WC_NO_ERR_TRACE(BUFFER_E));

        /* Normal case: should NOT return BUFFER_E.
         * May fail for other reasons (no keys configured) but the overflow
         * check must not fire for small legitimate values.
         */
        ExpectIntNE(ssl->hmac(ssl, digest, dummy_in,
                              100,
                              10,    /* padSz */
                              application_data, 1, PEER_ORDER),
                    WC_NO_ERR_TRACE(BUFFER_E));
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif /* !NO_HMAC && !WOLFSSL_AEAD_ONLY && !NO_TLS && NO_OLD_TLS &&
        * !NO_WOLFSSL_CLIENT */
    return EXPECT_RESULT();
} /* END test_tls_hmac_size_overflow */

/* TimingPadVerify is internal to the library, so this only links in a static
 * build. */
#if defined(WOLFSSL_TEST_STATIC_BUILD) && !defined(NO_HMAC) && \
    !defined(WOLFSSL_AEAD_ONLY) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_OLD_TIMINGPADVERIFY) && \
    !defined(NO_SHA256) && !defined(NO_WOLFSSL_CLIENT)

static int    tpvHmacCalls;
static word32 tpvHmacSz;
static int    tpvHmacPadSz;

/* Record the length arguments TimingPadVerify hands to the MAC callback. */
static int TpvRecordHmac(WOLFSSL* ssl, byte* digest, const byte* in, word32 sz,
                         int padSz, int content, int verify, int epochOrder)
{
    (void)ssl;
    (void)digest;
    (void)in;
    (void)content;
    (void)verify;
    (void)epochOrder;

    tpvHmacCalls++;
    tpvHmacSz = sz;
    tpvHmacPadSz = padSz;

    return 0;
}
#endif

/* The constant time CBC verify path must do the same amount of MAC work for
 * every value of the attacker controlled padding length byte. TimingPadVerify
 * passes (pLen - macSz - padLen - 1) to the MAC callback, so the padding length
 * has to be clamped before that subtraction wraps around. A wrapped length
 * makes TLS_hmac reject the record before hashing anything, which is a Lucky13
 * style oracle. */
int test_tls_timing_pad_verify_hmac_len(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_TEST_STATIC_BUILD) && !defined(NO_HMAC) && \
    !defined(WOLFSSL_AEAD_ONLY) && !defined(NO_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_OLD_TIMINGPADVERIFY) && \
    !defined(NO_SHA256) && !defined(NO_WOLFSSL_CLIENT)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL*     ssl = NULL;
    byte         record[48];
    int          macSz = WC_SHA256_DIGEST_SIZE;
    int          pLen = (int)sizeof(record);
    int          pad;

    XMEMSET(record, 0, sizeof(record));

    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    ExpectNotNull(ctx);
    ssl = wolfSSL_new(ctx);
    ExpectNotNull(ssl);

    if (EXPECT_SUCCESS()) {
        ssl->specs.hash_size = WC_SHA256_DIGEST_SIZE;
        ssl->hmac = TpvRecordHmac;

        for (pad = 0; (pad < 256) && EXPECT_SUCCESS(); pad++) {
            record[pLen - 1] = (byte)pad;
            tpvHmacCalls = 0;
            tpvHmacSz = 0;
            tpvHmacPadSz = 0;

            (void)TimingPadVerify(ssl, record, pad, macSz, pLen,
                                  application_data);

            /* The MAC is always computed, over the whole record. */
            ExpectIntEQ(tpvHmacCalls, 1);
            ExpectTrue(tpvHmacSz <= (word32)pLen);
            ExpectIntEQ((int)tpvHmacSz + macSz + tpvHmacPadSz + 1, pLen);
        }
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif /* WOLFSSL_TEST_STATIC_BUILD && !NO_HMAC && !WOLFSSL_AEAD_ONLY &&
        * !NO_TLS && !WOLFSSL_NO_TLS12 && !WOLFSSL_OLD_TIMINGPADVERIFY &&
        * !NO_SHA256 && !NO_WOLFSSL_CLIENT */
    return EXPECT_RESULT();
} /* END test_tls_timing_pad_verify_hmac_len */

#if defined(WOLF_CRYPTO_CB) && defined(WOLFSSL_NO_HASH_RAW) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && !defined(WOLFSSL_KCAPI_HMAC) && \
    !defined(WOLFSSL_ASYNC_CRYPT) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(NO_HMAC) && \
    !defined(WOLFSSL_AEAD_ONLY) && !defined(NO_TLS) && defined(NO_OLD_TLS) && \
    !defined(WOLFSSL_NO_TLS12) && !defined(NO_SHA256) && \
    !defined(NO_WOLFSSL_CLIENT)
#define TEST_TLS_HMAC_VERIFY_BLOCKS
#define TEST_TLS_HMAC_VERIFY_BLOCKS_DEVID 0x484d4143

typedef struct TlsHmacVerifyBlocks {
    word32 msgSz;
    word32 extraSz;
    int    finals;
} TlsHmacVerifyBlocks;

/* Tally the bytes hashed before and after the MAC is produced and leave the
 * work to the software HMAC. */
static int TlsHmacVerifyBlocksCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    TlsHmacVerifyBlocks* cnt = (TlsHmacVerifyBlocks*)ctx;

    (void)devId;

    if (info->algo_type == WC_ALGO_TYPE_HMAC) {
        if (info->hmac.digest != NULL) {
            cnt->finals++;
        }
        else if (cnt->finals == 0) {
            cnt->msgSz += info->hmac.inSz;
        }
        else {
            cnt->extraSz += info->hmac.inSz;
        }
    }

    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/* The update/final constant time CBC verify hashes the same number of blocks
 * for every padding length of a record of a given size. */
int test_tls_hmac_verify_block_count(void)
{
    EXPECT_DECLS;
#if defined(TEST_TLS_HMAC_VERIFY_BLOCKS) && !defined(NO_TLS) && \
    !defined(NO_WOLFSSL_CLIENT)
    /* The second length puts the longest message one byte short of filling
     * its last block with the minimum padding. */
    static const int    recLens[] = { 320, 331 };
    WOLFSSL_CTX*        ctx = NULL;
    WOLFSSL*            ssl = NULL;
    TlsHmacVerifyBlocks cnt;
    byte                digest[WC_MAX_DIGEST_SIZE];
    byte                record[331];
    int                 macSz = WC_SHA256_DIGEST_SIZE;
    int                 pLen;
    int                 pad;
    int                 i;
    word32              maxSz;
    word32              blocks;

    XMEMSET(record, 0, sizeof(record));
    XMEMSET(digest, 0, sizeof(digest));
    XMEMSET(&cnt, 0, sizeof(cnt));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_TLS_HMAC_VERIFY_BLOCKS_DEVID,
        TlsHmacVerifyBlocksCb, &cnt), 0);
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    ExpectIntEQ(wolfSSL_SetDevId(ssl, TEST_TLS_HMAC_VERIFY_BLOCKS_DEVID),
        WOLFSSL_SUCCESS);

    if (EXPECT_SUCCESS()) {
        ssl->specs.hash_size = WC_SHA256_DIGEST_SIZE;
        ssl->specs.mac_algorithm = sha256_mac;
    }

    for (i = 0; (i < (int)(sizeof(recLens) / sizeof(recLens[0]))) &&
                EXPECT_SUCCESS(); i++) {
        pLen = recLens[i];
        /* Bytes hashed when the record holds no padding. */
        maxSz = (word32)(WOLFSSL_TLS_HMAC_INNER_SZ + pLen - 1 - macSz);

        for (pad = 0; (pad < 256) && EXPECT_SUCCESS(); pad++) {
            record[pLen - 1] = (byte)pad;
            XMEMSET(&cnt, 0, sizeof(cnt));

            ExpectIntEQ(ssl->hmac(ssl, digest, record,
                (word32)(pLen - macSz - pad - 1), pad, application_data, 1,
                PEER_ORDER), 0);
            ExpectIntEQ(cnt.finals, 1);

            /* A SHA-256 message takes a block more when the 9 bytes of
             * minimum padding do not fit in its last block. */
            blocks = (cnt.msgSz + 8) / WC_SHA256_BLOCK_SIZE + 1 +
                     cnt.extraSz / WC_SHA256_BLOCK_SIZE;
            /* As many as the longest message takes, and one more. */
            ExpectIntEQ(blocks, (maxSz + 8) / WC_SHA256_BLOCK_SIZE + 2);
        }
        record[pLen - 1] = 0;
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    wc_CryptoCb_UnRegisterDevice(TEST_TLS_HMAC_VERIFY_BLOCKS_DEVID);
#endif /* TEST_TLS_HMAC_VERIFY_BLOCKS */
    return EXPECT_RESULT();
} /* END test_tls_hmac_verify_block_count */

/*
 * MC/DC: wc_HmacSizeByType() has its own physical copy of the "which hash
 * type" compound guard (a second, separately-tracked copy of the same-
 * looking condition in wc_HmacSetKey_ex, at a different source location).
 * Exercise every hash type this build enables directly, plus one invalid
 * type for the all-operands-false side.
 */
int test_wc_HmacSizeByType(void)
{
    EXPECT_DECLS;
/* The FIPS/self-test hmac's wc_HmacSizeByType returns HMAC_KAT_FIPS_E for any
 * type it doesn't accept (e.g. MD5 is not a FIPS HMAC type), and BAD_FUNC_ARG
 * differs too, so the size/invalid-type assertions here only hold on the open
 * builds the harness actually measures. Exclude the frozen modules whole. */
#if !defined(NO_HMAC) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#ifndef NO_MD5
    ExpectIntEQ(wc_HmacSizeByType(WC_MD5), WC_MD5_DIGEST_SIZE);
#endif
#ifndef NO_SHA
    ExpectIntEQ(wc_HmacSizeByType(WC_SHA), WC_SHA_DIGEST_SIZE);
#endif
#ifdef WOLFSSL_SHA224
    ExpectIntEQ(wc_HmacSizeByType(WC_SHA224), WC_SHA224_DIGEST_SIZE);
#endif
#ifndef NO_SHA256
    ExpectIntEQ(wc_HmacSizeByType(WC_SHA256), WC_SHA256_DIGEST_SIZE);
#endif
#ifdef WOLFSSL_SHA384
    ExpectIntEQ(wc_HmacSizeByType(WC_SHA384), WC_SHA384_DIGEST_SIZE);
#endif
#ifdef WOLFSSL_SHA512
    ExpectIntEQ(wc_HmacSizeByType(WC_SHA512), WC_SHA512_DIGEST_SIZE);
#ifndef WOLFSSL_NOSHA512_224
    ExpectIntEQ(wc_HmacSizeByType(WC_SHA512_224), WC_SHA512_224_DIGEST_SIZE);
#endif
#ifndef WOLFSSL_NOSHA512_256
    ExpectIntEQ(wc_HmacSizeByType(WC_SHA512_256), WC_SHA512_256_DIGEST_SIZE);
#endif
#endif /* WOLFSSL_SHA512 */
#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_224
    ExpectIntEQ(wc_HmacSizeByType(WC_SHA3_224), WC_SHA3_224_DIGEST_SIZE);
#endif
#ifndef WOLFSSL_NOSHA3_256
    ExpectIntEQ(wc_HmacSizeByType(WC_SHA3_256), WC_SHA3_256_DIGEST_SIZE);
#endif
#ifndef WOLFSSL_NOSHA3_384
    ExpectIntEQ(wc_HmacSizeByType(WC_SHA3_384), WC_SHA3_384_DIGEST_SIZE);
#endif
#ifndef WOLFSSL_NOSHA3_512
    ExpectIntEQ(wc_HmacSizeByType(WC_SHA3_512), WC_SHA3_512_DIGEST_SIZE);
#endif
#endif /* WOLFSSL_SHA3 */
#ifdef WOLFSSL_SM3
    ExpectIntEQ(wc_HmacSizeByType(WC_SM3), WC_SM3_DIGEST_SIZE);
#endif
    /* Invalid type: every operand false. */
    ExpectIntEQ(wc_HmacSizeByType(9999), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif /* !NO_HMAC && !HAVE_SELFTEST && !HAVE_FIPS */
    return EXPECT_RESULT();
} /* END test_wc_HmacSizeByType */

/*
 * MC/DC: wc_HmacCopy()'s (src == NULL) || (dst == NULL) || (src == dst) guard.
 */
int test_wc_HmacCopy(void)
{
    EXPECT_DECLS;
/* wc_HmacCopy() is newer than the frozen FIPS/selftest wolfcrypt modules
 * (absent from the v4.1.0-stable hmac.h that cavp-selftest-v2 pins, and from
 * every frozen FIPS bundle), so skip it there to keep those builds warning-
 * clean; the harness measures MC/DC on non-FIPS variants regardless. */
#if !defined(NO_HMAC) && !defined(NO_SHA256) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    Hmac src;
    Hmac dst;
    const byte key[] = "0123456789abcdef";
    const byte data[] = "wolfSSL wc_HmacCopy test";
    const byte expected[WC_SHA256_DIGEST_SIZE] = {
        0xc5, 0xda, 0x5b, 0x69, 0x52, 0x0b, 0xad, 0xdc,
        0x40, 0x08, 0x64, 0xf5, 0x6f, 0x50, 0x39, 0x38,
        0xe0, 0xe9, 0xd4, 0x9b, 0xc3, 0x07, 0x9f, 0x84,
        0x83, 0x61, 0x8e, 0xb7, 0x54, 0x91, 0xca, 0x0d
    };

    ExpectIntEQ(wc_HmacInit(&src, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&src, WC_SHA256, key,
        (word32)XSTRLEN((const char*)key)), 0);
    ExpectIntEQ(wc_HmacUpdate(&src, data, (word32)XSTRLEN((const char*)data)),
        0);

    /* Independence pairs for (src == NULL) || (dst == NULL) ||
     * (src == dst). A rejected self-copy must leave src intact. */
    ExpectIntEQ(wc_HmacCopy(NULL, &dst), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacCopy(&src, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacCopy(&src, &src), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* All conditions false: a real deep copy. */
    ExpectIntEQ(wc_HmacCopy(&src, &dst), 0);
    if (EXPECT_SUCCESS()) {
        byte hSrc[WC_SHA256_DIGEST_SIZE];
        byte hDst[WC_SHA256_DIGEST_SIZE];
        ExpectIntEQ(wc_HmacFinal(&src, hSrc), 0);
        ExpectIntEQ(wc_HmacFinal(&dst, hDst), 0);
        ExpectBufEQ(hSrc, expected, WC_SHA256_DIGEST_SIZE);
        ExpectIntEQ(XMEMCMP(hSrc, hDst, WC_SHA256_DIGEST_SIZE), 0);
    }
    wc_HmacFree(&src);
    wc_HmacFree(&dst);
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacCopy */

/*
 * MC/DC: wc_HmacInit_Id()'s three guards -- (hmac == NULL || (id == NULL &&
 * len != 0)), (ret == 0 && (len < 0 || len > HMAC_MAX_ID_LEN)) and
 * (ret == 0 && id != NULL && len != 0).
 * Compiled out entirely unless WOLF_PRIVATE_KEY_ID is defined.
 */
int test_wc_HmacInit_Id(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && defined(WOLF_PRIVATE_KEY_ID) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_KCAPI)
    Hmac hmac;
    byte id[HMAC_MAX_ID_LEN];
    int i;

    for (i = 0; i < (int)sizeof(id); i++) {
        id[i] = (byte)i;
    }

    /* hmac == NULL forces ret != 0 before the len guard, masking it. */
    ExpectIntEQ(wc_HmacInit_Id(NULL, id, 16, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* len < 0. */
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, -1, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BUFFER_E));

    /* len > HMAC_MAX_ID_LEN. */
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, HMAC_MAX_ID_LEN + 1, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));

    /* id == NULL with a positive length: no identifier can be recorded. */
    ExpectIntEQ(wc_HmacInit_Id(&hmac, NULL, 16, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* a negative len is a length error whether or not id is NULL */
    ExpectIntEQ(wc_HmacInit_Id(&hmac, NULL, -1, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BUFFER_E));

    /* id == NULL, len == 0: no identifier requested, succeeds. */
    ExpectIntEQ(wc_HmacInit_Id(&hmac, NULL, 0, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(hmac.idLen, 0);
    wc_HmacFree(&hmac);

    /* len == 0, id != NULL: skips the copy (len != 0 false), succeeds. */
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, 0, NULL, INVALID_DEVID), 0);
    wc_HmacFree(&hmac);

    /* Baseline: valid id and len, every guard false, copy performed. */
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, 16, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(hmac.idLen, 16);
    ExpectIntEQ(XMEMCMP(hmac.id, id, 16), 0);
    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacInit_Id */

/*
 * MC/DC: wc_HmacInit_Label()'s two guards -- (hmac == NULL || label ==
 * NULL) and (labelLen == 0 || labelLen > HMAC_MAX_LABEL_LEN). Compiled out
 * entirely unless WOLF_PRIVATE_KEY_ID is defined.
 */
int test_wc_HmacInit_Label(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && defined(WOLF_PRIVATE_KEY_ID) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_KCAPI)
    Hmac hmac;
    char longLabel[HMAC_MAX_LABEL_LEN + 2];
    int i;

    for (i = 0; i < (int)sizeof(longLabel) - 1; i++) {
        longLabel[i] = 'a';
    }
    longLabel[sizeof(longLabel) - 1] = '\0';

    /* hmac == NULL. */
    ExpectIntEQ(wc_HmacInit_Label(NULL, "label", NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* label == NULL. */
    ExpectIntEQ(wc_HmacInit_Label(&hmac, NULL, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* labelLen == 0 (empty string). */
    ExpectIntEQ(wc_HmacInit_Label(&hmac, "", NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BUFFER_E));
    /* labelLen > HMAC_MAX_LABEL_LEN. */
    ExpectIntEQ(wc_HmacInit_Label(&hmac, longLabel, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BUFFER_E));
    /* Baseline: valid label, every guard false. */
    ExpectIntEQ(wc_HmacInit_Label(&hmac, "test-label", NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(hmac.labelLen, (int)XSTRLEN("test-label"));
    wc_HmacFree(&hmac);
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacInit_Label */

#ifdef WOLF_CRYPTO_CB
#define TEST_HMAC_CRYPTOCB_DEVID 0x484d4143 /* "HMAC" */

static int test_hmac_cryptocb_fallback_cb(int cbDevId, wc_CryptoInfo* info,
    void* ctx)
{
    (void)cbDevId;
    (void)info;
    (void)ctx;
    /* Always decline: exercises the CRYPTOCB_UNAVAILABLE software
     * fall-through without needing real hardware. */
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif /* WOLF_CRYPTO_CB */

/*
 * MC/DC: wc_HmacFree()'s (hmac->devId != INVALID_DEVID && hmac->devCtx !=
 * NULL) cleanup guard. devCtx is a public struct field that no software
 * path ever sets non-NULL on its own, so the true side is simulated the
 * way a device driver would set it (stashing a handle there).
 */
int test_wc_HmacFree_CryptoCb(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA256) && defined(WOLF_CRYPTO_CB)
    Hmac hmac;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_HMAC_CRYPTOCB_DEVID,
        test_hmac_cryptocb_fallback_cb, NULL), 0);

    /* True side: devId != INVALID_DEVID && devCtx != NULL. */
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, TEST_HMAC_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256,
        (const byte*)"0123456789abcdef", 16), 0);
    hmac.devCtx = (void*)&hmac; /* placeholder non-NULL value */
    wc_HmacFree(&hmac);

    /* False side: default INVALID_DEVID / NULL devCtx. */
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256,
        (const byte*)"0123456789abcdef", 16), 0);
    wc_HmacFree(&hmac);

    wc_CryptoCb_UnRegisterDevice(TEST_HMAC_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacFree_CryptoCb */

#if !defined(NO_HMAC) && !defined(NO_SHA256) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_PRIVATE_KEY_ID) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(WOLFSSL_KCAPI)
typedef struct {
    int calls;   /* HMAC callbacks seen */
    int idLen;   /* idLen of the Hmac in the last callback */
    int ret;     /* what the callback returns */
} HmacIdCbCtx;

static int test_hmac_id_cb(int cbDevId, wc_CryptoInfo* info, void* ctx)
{
    HmacIdCbCtx* seen = (HmacIdCbCtx*)ctx;

    (void)cbDevId;

    if ((info != NULL) && (info->algo_type == WC_ALGO_TYPE_HMAC)) {
        seen->calls++;
        seen->idLen = info->hmac.hmac->idLen;
        if ((seen->ret == 0) && (info->hmac.digest != NULL)) {
            XMEMSET(info->hmac.digest, 0x5A, WC_SHA256_DIGEST_SIZE);
        }
        return seen->ret;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/* An Hmac named by id keeps its id when keyed again, and is not computed in
 * software with an empty key when the device declines. */
int test_wc_HmacId_CryptoCb(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA256) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_PRIVATE_KEY_ID) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(WOLFSSL_KCAPI)
    Hmac hmac;
    HmacIdCbCtx seen;
    byte id[] = { 0x01, 0x02, 0x03, 0x04 };
    byte msg[] = "hmac message";
    byte mac[WC_SHA256_DIGEST_SIZE];

    XMEMSET(&seen, 0, sizeof(seen));
    XMEMSET(&hmac, 0, sizeof(hmac));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_HMAC_CRYPTOCB_DEVID,
        test_hmac_id_cb, &seen), 0);

    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, (int)sizeof(id), NULL,
        TEST_HMAC_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, NULL, 0), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, mac), 0);
    ExpectIntEQ(seen.calls, 2);
    ExpectIntEQ(seen.idLen, (int)sizeof(id));

    seen.idLen = 0;
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, NULL, 0), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)), 0);
    ExpectIntEQ(seen.calls, 3);
    ExpectIntEQ(seen.idLen, (int)sizeof(id));

    seen.ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_HmacFinal(&hmac, mac), WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(seen.calls, 5);
    wc_HmacFree(&hmac);

    ExpectIntEQ(wc_HmacInit_Label(&hmac, "hmac-key", NULL,
        TEST_HMAC_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, NULL, 0), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, NULL, 0), 0);
    ExpectIntEQ(hmac.labelLen, (int)XSTRLEN("hmac-key"));
    ExpectIntEQ(XMEMCMP(hmac.label, "hmac-key", XSTRLEN("hmac-key")), 0);
    wc_HmacFree(&hmac);

    wc_CryptoCb_UnRegisterDevice(TEST_HMAC_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacId_CryptoCb */

/* An Hmac named by id uses key bytes set in software, and fails without them
 * when no device takes it. */
int test_wc_HmacId_NoDevice(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA256) && \
    defined(WOLF_PRIVATE_KEY_ID) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(WOLFSSL_KCAPI)
    Hmac hmac;
    byte id[] = { 0x01, 0x02, 0x03, 0x04 };
    byte key[] = "hmac key";
    byte msg[] = "hmac message";
    byte mac[WC_SHA256_DIGEST_SIZE];
    byte expMac[WC_SHA256_DIGEST_SIZE];
#ifndef WOLF_CRYPTO_CB
    byte* bigKey = NULL;
    word32 bigKeySz = 0x10000;
#endif

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, key, sizeof(key)), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, expMac), 0);
    wc_HmacFree(&hmac);

    /* Key bytes given in software are used even when the key has an id. */
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, key, sizeof(key)), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, mac), 0);
    ExpectBufEQ(mac, expMac, sizeof(mac));
    wc_HmacFree(&hmac);

#ifndef WOLF_CRYPTO_CB
    ExpectNotNull(bigKey = (byte*)XMALLOC(bigKeySz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (bigKey != NULL) {
        XMEMSET(bigKey, 0x5a, bigKeySz);
    }
    /* Without crypto callbacks a 64 KiB key is accepted. With them it is
     * rejected: see test_wc_HmacSetKey_KeyLenLimit. */
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, bigKey, bigKeySz), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, expMac), 0);
    wc_HmacFree(&hmac);
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, bigKey, bigKeySz), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, mac), 0);
    ExpectBufEQ(mac, expMac, sizeof(mac));
    wc_HmacFree(&hmac);
    XFREE(bigKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

#ifdef WOLF_CRYPTO_CB
    {
        word32 macSz = sizeof(mac);

        ExpectIntEQ(wc_HmacInit_Label(&hmac, "hmac-key", NULL,
            INVALID_DEVID), 0);
        ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, NULL, 0), 0);
        ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(MISSING_KEY));
        ExpectIntEQ(wc_HmacFinal(&hmac, mac), WC_NO_ERR_TRACE(MISSING_KEY));
        ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, mac, &macSz, msg,
            sizeof(msg), NULL, 0, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(MISSING_KEY));
        ExpectIntEQ(hmac.idLen, 0);
        ExpectIntGT(hmac.labelLen, 0);
        wc_HmacFree(&hmac);
    }
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, NULL, 0), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_HmacFinal(&hmac, mac), WC_NO_ERR_TRACE(MISSING_KEY));
    wc_HmacFree(&hmac);
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacId_NoDevice */

/* In a crypto callback build a device reads the stored key length, which is a
 * word16. wc_HmacSetKey rejects a key that is too long for it, for every
 * Hmac. */
int test_wc_HmacSetKey_KeyLenLimit(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA256) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && !defined(WOLFSSL_KCAPI_HMAC) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    Hmac hmac;
    byte key[] = "hmac key";
    byte msg[] = "hmac message";
    byte keyHash[WC_SHA256_DIGEST_SIZE];
    byte mac[WC_SHA256_DIGEST_SIZE];
    byte expMac[WC_SHA256_DIGEST_SIZE];
    byte* bigKey = NULL;
    word32 bigKeySz = (word32)WOLFSSL_MAX_16BIT + 1;
    word32 macSz;

    XMEMSET(&hmac, 0, sizeof(hmac));

    ExpectNotNull(bigKey = (byte*)XMALLOC(bigKeySz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (bigKey != NULL) {
        XMEMSET(bigKey, 0x5a, bigKeySz);
    }

    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, bigKey, bigKeySz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacSetKey_ex(&hmac, WC_SHA256, bigKey, bigKeySz, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* The longest key that fits is accepted. A key longer than the hash block
     * is used as its hash, so expMac is the tag of the hash of the key. */
    ExpectIntEQ(wc_Sha256Hash(bigKey, bigKeySz - 1, keyHash), 0);
    macSz = sizeof(expMac);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, expMac, &macSz, msg, sizeof(msg),
        keyHash, sizeof(keyHash)), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, bigKey, bigKeySz - 1), 0);
    ExpectIntEQ(hmac.keyLen, bigKeySz - 1);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, mac), 0);
    ExpectBufEQ(mac, expMac, sizeof(mac));
    wc_HmacFree(&hmac);

    /* A key that is too long does not replace a key that is already set. */
    macSz = sizeof(expMac);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, expMac, &macSz, msg, sizeof(msg),
        key, sizeof(key)), 0);
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, key, sizeof(key)), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, bigKey, bigKeySz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, mac), 0);
    ExpectBufEQ(mac, expMac, sizeof(mac));
    wc_HmacFree(&hmac);

    /* The one-shot calls set the key, so they have the same limit. */
    macSz = sizeof(mac);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, mac, &macSz, msg, sizeof(msg),
        bigKey, bigKeySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, expMac, sizeof(expMac), msg,
        sizeof(msg), bigKey, bigKeySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    XFREE(bigKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacSetKey_KeyLenLimit */

#if !defined(NO_HMAC) && !defined(NO_SHA256) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_SETKEY) && \
    !defined(WOLFSSL_NO_HMAC_KEY_LOCATION) && !defined(WOLFSSL_KCAPI_HMAC)
#define TEST_HMAC_NOSW_DEVID 0x484d4b48 /* "HMKH" */

/* Set to make the mock decline SetKey, so software keeps the key. */
static int test_hmac_nosw_decline = 0;

/* Mock device that keeps the key in hardware: SetKey succeeds and marks the
 * key HW stored. Every HMAC request is declined. */
static int test_hmac_nosw_cb(int cbDevId, wc_CryptoInfo* info, void* ctx)
{
    (void)ctx;
    if (cbDevId != TEST_HMAC_NOSW_DEVID || info == NULL)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (info->algo_type == WC_ALGO_TYPE_SETKEY &&
            info->setkey.type == WC_SETKEY_HMAC && !test_hmac_nosw_decline) {
        return wc_CryptoCb_SetKeyLocation(info, WC_KEY_HW_STORED);
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/* A SetKey callback that keeps the key in hardware leaves software with no
 * ipad/opad, so a declined update/final must fail rather than MAC with an
 * empty key. */
int test_wc_HmacNoSwKey_CryptoCb(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA256) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_SETKEY) && \
    !defined(WOLFSSL_NO_HMAC_KEY_LOCATION) && !defined(WOLFSSL_KCAPI_HMAC)
    Hmac hmac;
    byte msg[16];
    byte out[WC_SHA256_DIGEST_SIZE];

    XMEMSET(msg, 0, sizeof(msg));
    XMEMSET(&hmac, 0, sizeof(hmac));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_HMAC_NOSW_DEVID,
        test_hmac_nosw_cb, NULL), 0);
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, TEST_HMAC_NOSW_DEVID), 0);

    /* The device took the key; software has none to fall back on */
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256,
        (const byte*)"0123456789abcdef", 16), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_HmacFinal(&hmac, out), WC_NO_ERR_TRACE(MISSING_KEY));

    /* A new key the device declines is kept in software and must work */
    test_hmac_nosw_decline = 1;
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256,
        (const byte*)"0123456789abcdef", 16), 0);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, out), 0);
    test_hmac_nosw_decline = 0;

    wc_HmacFree(&hmac);
    wc_CryptoCb_UnRegisterDevice(TEST_HMAC_NOSW_DEVID);
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacNoSwKey_CryptoCb */

/*
 * MC/DC: wc_HKDF_Extract_ex()/wc_HKDF_Expand_ex() share the guard shape
 * (out == NULL || (inKey == NULL && inKeySz > 0)) at two physical
 * locations; existing HKDF coverage (wolfcrypt/test/test.c hkdf_test)
 * never passes a NULL inKey, so the inKeySz > 0 operand's independence was
 * never shown at either location.
 */
int test_wc_HKDF_NullKeyEdgeCases(void)
{
    EXPECT_DECLS;
/* The wc_HKDF_*_ex() heap/devId variants are newer than the frozen FIPS/
 * selftest wolfcrypt modules (absent from the v4.1.0-stable hmac.h that
 * cavp-selftest-v2 pins, and from every frozen FIPS bundle), so skip there. */
#if defined(HAVE_HKDF) && !defined(NO_HMAC) && !defined(NO_SHA) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    byte prk[WC_SHA_DIGEST_SIZE];
    byte okm[WC_SHA_DIGEST_SIZE];

    /* wc_HKDF_Extract_ex: inKey == NULL && inKeySz > 0 -> BAD_FUNC_ARG. */
    ExpectIntEQ(wc_HKDF_Extract_ex(WC_SHA, NULL, 0, NULL, 5, prk, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* inKey == NULL && inKeySz == 0 -> valid zero-length IKM. */
    ExpectIntEQ(wc_HKDF_Extract_ex(WC_SHA, NULL, 0, NULL, 0, prk, NULL,
        INVALID_DEVID), 0);

    /* wc_HKDF_Expand_ex: same operand shape, different physical decision.
     */
    ExpectIntEQ(wc_HKDF_Expand_ex(WC_SHA, NULL, 5, NULL, 0, okm,
        WC_SHA_DIGEST_SIZE, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HKDF_Expand_ex(WC_SHA, NULL, 0, NULL, 0, okm,
        WC_SHA_DIGEST_SIZE, NULL, INVALID_DEVID), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_HKDF_NullKeyEdgeCases */

/* The callback below declines so the software path still derives the PRK, which
 * WOLF_CRYPTO_CB_ONLY_SHA256 builds have no fallback for. */
#if defined(HAVE_HKDF) && !defined(NO_HMAC) && !defined(NO_KDF) && \
    !defined(NO_SHA256) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    defined(WOLF_CRYPTO_CB) && !defined(WOLF_CRYPTO_CB_ONLY_SHA256)
#define TEST_KDF_EXTRACT_CRYPTOCB
#define TEST_KDF_CRYPTOCB_DEVID 0x4b444658 /* "KDFX" */

typedef struct {
    int    called;
    int    inKeyNull;
    int    inKeyZeroed;
    word32 inKeySz;
} TestKdfExtractCbCtx;

/* Records the IKM handed to a callback, then declines. */
static int test_kdf_cryptocb_extract_cb(int cbDevId, wc_CryptoInfo* info,
    void* ctx)
{
    TestKdfExtractCbCtx* cbCtx = (TestKdfExtractCbCtx*)ctx;
    word32 j;

    (void)cbDevId;
    if (info->algo_type == WC_ALGO_TYPE_KDF &&
            info->kdf.type == WC_KDF_TYPE_HKDF_EXTRACT) {
        cbCtx->called++;
        cbCtx->inKeySz = info->kdf.hkdf_extract.inKeySz;
        cbCtx->inKeyNull = (info->kdf.hkdf_extract.inKey == NULL);
        cbCtx->inKeyZeroed = 1;
        for (j = 0; !cbCtx->inKeyNull && j < info->kdf.hkdf_extract.inKeySz;
                j++) {
            if (info->kdf.hkdf_extract.inKey[j] != 0) {
                cbCtx->inKeyZeroed = 0;
            }
        }
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/* A zero length IKM must not write into the caller's ikm buffer, whose
 * required size is not implied by the length the caller passes in. */
int test_wc_Tls13_HKDF_Extract_ZeroLenIkm(void)
{
    EXPECT_DECLS;
/* kdf.c sits inside the FIPS module boundary, so selftest and older FIPS builds
 * use a frozen copy that still writes into the caller's ikm buffer; skip there.
 * FIPS v7 would carry this fix, so it runs. */
#if defined(HAVE_HKDF) && !defined(NO_HMAC) && !defined(NO_KDF) && \
    !defined(NO_SHA256) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    static const int digests[] = {
        WC_SHA256,
    #ifdef WOLFSSL_SHA384
        WC_SHA384,
    #endif
    #ifdef WOLFSSL_TLS13_SHA512
        WC_SHA512,
    #endif
    /* FIPS builds refuse HMAC-SM3; that is checked after the loop. */
    #if defined(WOLFSSL_SM3) && !defined(HAVE_FIPS)
        WC_SM3,
    #endif
    };
    byte prkNull[WC_MAX_DIGEST_SIZE];
    byte prkOther[WC_MAX_DIGEST_SIZE];
    byte zeros[WC_MAX_DIGEST_SIZE];
    byte sentinel[WC_MAX_DIGEST_SIZE];
    byte filled[WC_MAX_DIGEST_SIZE];
    byte small[4];
    word32 i;
    int len = 0;
#ifdef TEST_KDF_EXTRACT_CRYPTOCB
    TestKdfExtractCbCtx cbCtx;
#endif

    XMEMSET(zeros, 0, sizeof(zeros));
    XMEMSET(filled, 0xA5, sizeof(filled));

    /* Every digest the switch accepts, up to the WC_MAX_DIGEST_SIZE the scratch
     * buffer is sized against. */
    for (i = 0; i < sizeof(digests) / sizeof(digests[0]); i++) {
        ExpectIntGT(len = wc_HmacSizeByType(digests[i]), 0);

        /* ikmLen 0 feeds a digest length zeroed IKM rather than an empty one,
         * so a NULL ikm must derive the same PRK as passing those zeros. */
        ExpectIntEQ(wc_Tls13_HKDF_Extract(prkNull, NULL, 0, NULL, 0,
            digests[i]), 0);
        ExpectIntEQ(wc_Tls13_HKDF_Extract(prkOther, NULL, 0, zeros,
            (word32)len, digests[i]), 0);
        ExpectBufEQ(prkNull, prkOther, (word32)len);

        /* The caller's buffer must come back untouched, through the _ex entry
         * point that TLS 1.3 itself calls. */
        XMEMSET(sentinel, 0xA5, sizeof(sentinel));
        ExpectIntEQ(wc_Tls13_HKDF_Extract_ex(prkOther, NULL, 0, sentinel, 0,
            digests[i], NULL, INVALID_DEVID), 0);
        ExpectBufEQ(sentinel, filled, (word32)len);
        ExpectBufEQ(prkNull, prkOther, (word32)len);

        XMEMSET(sentinel, 0xA5, sizeof(sentinel));
        ExpectIntEQ(wc_Tls13_HKDF_Extract(prkOther, NULL, 0, sentinel, 0,
            digests[i]), 0);
        ExpectBufEQ(sentinel, filled, (word32)len);
        ExpectBufEQ(prkNull, prkOther, (word32)len);

        /* A NULL salt with a length is rejected. */
        ExpectIntEQ(wc_Tls13_HKDF_Extract(prkOther, NULL, 5, NULL, 0,
            digests[i]), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

#if defined(WOLFSSL_SM3) && defined(HAVE_FIPS)
    /* SM3 is not an approved hash, so HMAC-SM3 is refused under FIPS. */
    ExpectIntEQ(wc_Tls13_HKDF_Extract(prkNull, NULL, 0, zeros,
        WC_SM3_DIGEST_SIZE, WC_SM3), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    /* ASan tripwire: a revert overruns this and may abort the binary under a
     * stack protector. The sentinel above is what fails cleanly. */
    XMEMSET(small, 0xA5, sizeof(small));
    ExpectIntEQ(wc_Tls13_HKDF_Extract(prkNull, NULL, 0, small, 0, WC_SHA256), 0);
    ExpectIntEQ(small[0], 0xA5);
    ExpectIntEQ(small[3], 0xA5);

    ExpectIntEQ(wc_Tls13_HKDF_Extract(NULL, NULL, 0, zeros,
        WC_SHA256_DIGEST_SIZE, WC_SHA256), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Tls13_HKDF_Extract(prkNull, NULL, 0, NULL, 5, WC_SHA256),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Tls13_HKDF_Extract_ex(NULL, NULL, 0, zeros,
        WC_SHA256_DIGEST_SIZE, WC_SHA256, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Tls13_HKDF_Extract_ex(prkNull, NULL, 0, NULL, 5, WC_SHA256,
        NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifdef TEST_KDF_EXTRACT_CRYPTOCB
    /* A callback dispatches before the software path, so it must receive the
     * substituted zeroed IKM rather than the caller's untouched buffer. */
    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    XMEMSET(sentinel, 0xA5, sizeof(sentinel));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_KDF_CRYPTOCB_DEVID,
        test_kdf_cryptocb_extract_cb, &cbCtx), 0);
    ExpectIntEQ(wc_Tls13_HKDF_Extract_ex(prkOther, NULL, 0, sentinel, 0,
        WC_SHA256, NULL, TEST_KDF_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(cbCtx.called, 1);
    ExpectIntEQ(cbCtx.inKeyNull, 0);
    ExpectIntEQ(cbCtx.inKeyZeroed, 1);
    ExpectIntEQ(cbCtx.inKeySz, WC_SHA256_DIGEST_SIZE);
    ExpectBufEQ(sentinel, filled, WC_SHA256_DIGEST_SIZE);
    wc_CryptoCb_UnRegisterDevice(TEST_KDF_CRYPTOCB_DEVID);
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_Tls13_HKDF_Extract_ZeroLenIkm */

#if defined(WOLFSSL_DEBUG_TLS) && defined(DEBUG_WOLFSSL) && \
    !defined(WOLFSSL_DEBUG_ERRORS_ONLY) && !defined(SHOW_SECRETS) && \
    defined(XVSNPRINTF) && !defined(NO_WOLFSSL_MSG_EX) && \
    !defined(HAVE_VALGRIND) && defined(WOLFSSL_HAVE_PRF) && \
    defined(HAVE_HKDF) && !defined(NO_HMAC) && !defined(NO_SHA256) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#define TEST_KDF_DEBUG_NO_SECRETS
static char kdfDebugLog[8192];
static word32 kdfDebugLogSz;

static void test_kdf_debug_log_cb(const int logLevel,
    const char* const logMessage)
{
    word32 len = (word32)XSTRLEN(logMessage);

    (void)logLevel;
    if (kdfDebugLogSz + len + 2 <= (word32)sizeof(kdfDebugLog)) {
        XMEMCPY(kdfDebugLog + kdfDebugLogSz, logMessage, len);
        kdfDebugLogSz += len;
        kdfDebugLog[kdfDebugLogSz++] = '\n';
        kdfDebugLog[kdfDebugLogSz] = '\0';
    }
}

/* Returns 1 when the first 8 bytes of buf appear as WOLFSSL_BUFFER hex. */
static int test_kdf_debug_logged(const byte* buf)
{
    char hex[3 * 8 + 1];
    int i;

    for (i = 0; i < 8; i++) {
        (void)XSNPRINTF(hex + (3 * i), sizeof(hex) - (size_t)(3 * i),
            "%02x ", buf[i]);
    }
    hex[(3 * 8) - 1] = '\0';
    return XSTRSTR(kdfDebugLog, hex) != NULL;
}
#endif

/*
 * With WOLFSSL_DEBUG_TLS the TLS PRF and TLS 1.3 HKDF only log the length of
 * secret inputs and outputs unless SHOW_SECRETS is defined.
 */
int test_wc_KdfDebugNoSecrets(void)
{
    EXPECT_DECLS;
#ifdef TEST_KDF_DEBUG_NO_SECRETS
    static const byte label[] = "master secret";
    static const byte protocol[] = "tls13 ";
    static const byte keyLabel[] = "key";
    byte secret[48];
    byte seed[64];
    byte salt[WC_SHA256_DIGEST_SIZE];
    byte ikm[WC_SHA256_DIGEST_SIZE];
    byte prk[WC_SHA256_DIGEST_SIZE];
    byte okm[WC_SHA256_DIGEST_SIZE];
    byte digest[48];
    wolfSSL_Logging_cb prevCb = wolfSSL_GetLoggingCb();
    int i;

    for (i = 0; i < (int)sizeof(secret); i++)
        secret[i] = (byte)(0x80 + i);
    for (i = 0; i < (int)sizeof(seed); i++)
        seed[i] = (byte)(0x10 + i);
    for (i = 0; i < (int)sizeof(salt); i++) {
        salt[i] = (byte)(0xc0 + i);
        ikm[i] = (byte)(0xe0 + i);
    }

    kdfDebugLogSz = 0;
    kdfDebugLog[0] = '\0';
    ExpectIntEQ(wolfSSL_SetLoggingCb(test_kdf_debug_log_cb), 0);

    ExpectIntEQ(wc_PRF_TLS(digest, (word32)sizeof(digest), secret,
        (word32)sizeof(secret), label, (word32)XSTRLEN((const char*)label),
        seed, (word32)sizeof(seed), 1, sha256_mac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_Tls13_HKDF_Extract(prk, salt, (word32)sizeof(salt), ikm,
        (word32)sizeof(ikm), WC_SHA256), 0);
    ExpectIntEQ(wc_Tls13_HKDF_Expand_Label(okm, (word32)sizeof(okm), prk,
        (word32)sizeof(prk), protocol, (word32)XSTRLEN((const char*)protocol),
        keyLabel, (word32)XSTRLEN((const char*)keyLabel), NULL, 0,
        WC_SHA256), 0);

    (void)wolfSSL_SetLoggingCb(prevCb);

    ExpectIntEQ(test_kdf_debug_logged(secret), 0);
    ExpectIntEQ(test_kdf_debug_logged(digest), 0);
    ExpectIntEQ(test_kdf_debug_logged(salt), 0);
    ExpectIntEQ(test_kdf_debug_logged(ikm), 0);
    ExpectIntEQ(test_kdf_debug_logged(prk), 0);
    ExpectIntEQ(test_kdf_debug_logged(okm), 0);
    /* The debug output is there: non-secret PRF input and secret lengths. */
    ExpectIntEQ(test_kdf_debug_logged(seed), 1);
    ExpectNotNull(XSTRSTR(kdfDebugLog, "secret (48 bytes)"));
    ExpectNotNull(XSTRSTR(kdfDebugLog, "IKM (32 bytes)"));
    ExpectNotNull(XSTRSTR(kdfDebugLog, "OKM (32 bytes)"));
#endif
    return EXPECT_RESULT();
} /* END test_wc_KdfDebugNoSecrets */

/*
 * Testing wc_HmacGenerate(), wc_HmacVerify() and their _ex variants.
 */
int test_wc_HmacGenerate(void)
{
    EXPECT_DECLS;
/* The one-shot HMAC API is newer than the frozen FIPS and selftest modules. */
#if !defined(NO_HMAC) && !defined(NO_SHA256) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
    /* RFC 4231 test case 2 */
    static const byte key[] = "Jefe";
    static const byte msg[] = "what do ya want for nothing?";
    static const byte expected[WC_SHA256_DIGEST_SIZE] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
    };
    const word32 keySz = (word32)XSTRLEN((const char*)key);
    const word32 msgSz = (word32)XSTRLEN((const char*)msg);
    Hmac   hmac;
    byte   tag[WC_SHA256_DIGEST_SIZE];
    byte   ref[WC_SHA256_DIGEST_SIZE];
    byte   big[WC_MAX_DIGEST_SIZE];
    word32 tagSz;

    /* Known answer, full length. */
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, tag, &tagSz, msg, msgSz, key,
        keySz), 0);
    ExpectIntEQ(tagSz, WC_SHA256_DIGEST_SIZE);
    ExpectBufEQ(tag, expected, WC_SHA256_DIGEST_SIZE);
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, expected, sizeof(expected), msg,
        msgSz, key, keySz), 0);

    /* A larger buffer is accepted and outSz reports the digest size. */
    tagSz = sizeof(big);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, big, &tagSz, msg, msgSz, key,
        keySz), 0);
    ExpectIntEQ(tagSz, WC_SHA256_DIGEST_SIZE);
    ExpectBufEQ(big, expected, WC_SHA256_DIGEST_SIZE);

    /* Any flipped bit is rejected. */
    XMEMCPY(tag, expected, sizeof(expected));
    tag[sizeof(tag) - 1] ^= 0x01;
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, tag, sizeof(tag), msg, msgSz, key,
        keySz), WC_NO_ERR_TRACE(MAC_CMP_FAILED_E));
    XMEMCPY(tag, expected, sizeof(expected));
    tag[0] ^= 0x80;
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, tag, sizeof(tag), msg, msgSz, key,
        keySz), WC_NO_ERR_TRACE(MAC_CMP_FAILED_E));

    /* A valid tag is rejected under a different key or message. */
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, expected, sizeof(expected), msg,
        msgSz, (const byte*)"Jefx", keySz),
        WC_NO_ERR_TRACE(MAC_CMP_FAILED_E));
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, expected, sizeof(expected), msg,
        msgSz - 1, key, keySz), WC_NO_ERR_TRACE(MAC_CMP_FAILED_E));

    /* Empty key and empty message match the streaming API. */
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, NULL, 0), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, ref), 0);
    wc_HmacFree(&hmac);
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, tag, &tagSz, NULL, 0, NULL, 0), 0);
    ExpectBufEQ(tag, ref, sizeof(ref));
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, ref, sizeof(ref), NULL, 0, NULL, 0),
        0);

    /* _ex variants with caller provided context storage. */
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        key, keySz, NULL, INVALID_DEVID), 0);
    ExpectBufEQ(tag, expected, sizeof(expected));
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, expected, sizeof(expected),
        msg, msgSz, key, keySz, NULL, INVALID_DEVID), 0);

    /* The _ex variants take an empty key as a key pointer with a size of 0.
     * The context does not need to be initialized. */
    XMEMSET(&hmac, 0xA5, sizeof(hmac));
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, NULL, 0,
        key, 0, NULL, INVALID_DEVID), 0);
    ExpectBufEQ(tag, ref, sizeof(ref));
    XMEMSET(&hmac, 0xA5, sizeof(hmac));
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, ref, sizeof(ref), NULL, 0,
        key, 0, NULL, INVALID_DEVID), 0);

    /* A NULL key is not an empty key for the _ex variants. With no device
     * to compute the tag, they fail. */
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, NULL, 0,
        NULL, 0, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, ref, sizeof(ref), NULL, 0,
        NULL, 0, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(MISSING_KEY));
    wc_HmacFree(&hmac);

    /* Bad arguments. */
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, NULL, &tagSz, msg, msgSz, key,
        keySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, tag, NULL, msg, msgSz, key,
        keySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, tag, &tagSz, NULL, msgSz, key,
        keySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, tag, &tagSz, msg, msgSz, NULL,
        keySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacGenerate(WC_HASH_TYPE_NONE, tag, &tagSz, msg, msgSz,
        key, keySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    tagSz = 0;
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, tag, &tagSz, msg, msgSz, key,
        keySz), WC_NO_ERR_TRACE(BUFFER_E));
    tagSz = WC_SHA256_DIGEST_SIZE - 1;
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, tag, &tagSz, msg, msgSz, key,
        keySz), WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(tagSz, WC_SHA256_DIGEST_SIZE - 1);
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(NULL, WC_SHA256, tag, &tagSz, msg, msgSz,
        key, keySz, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        NULL, keySz, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_HmacVerify(WC_SHA256, NULL, sizeof(expected), msg, msgSz,
        key, keySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, expected, 0, msg, msgSz, key, keySz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, expected, WC_SHA256_DIGEST_SIZE - 1,
        msg, msgSz, key, keySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacVerify(WC_HASH_TYPE_NONE, expected, sizeof(expected),
        msg, msgSz, key, keySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, expected, WC_SHA256_DIGEST_SIZE + 1,
        msg, msgSz, key, keySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, expected, sizeof(expected), NULL,
        msgSz, key, keySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacVerify(WC_SHA256, expected, sizeof(expected), msg,
        msgSz, NULL, keySz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacVerify_ex(NULL, WC_SHA256, expected, sizeof(expected),
        msg, msgSz, key, keySz, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacGenerate */

/*
 * Testing wc_HmacGenerate() and wc_HmacVerify() digest sizes beyond SHA-256.
 */
int test_wc_HmacGenerate_HashTypes(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    (defined(WOLFSSL_SHA384) || defined(WOLFSSL_SHA512))
    /* RFC 4231 test case 2 */
    static const byte key[] = "Jefe";
    static const byte msg[] = "what do ya want for nothing?";
    const word32 keySz = (word32)XSTRLEN((const char*)key);
    const word32 msgSz = (word32)XSTRLEN((const char*)msg);
    byte   tag[WC_MAX_DIGEST_SIZE];
    word32 tagSz;
#ifdef WOLFSSL_SHA384
    static const byte expected384[WC_SHA384_DIGEST_SIZE] = {
        0xaf, 0x45, 0xd2, 0xe3, 0x76, 0x48, 0x40, 0x31,
        0x61, 0x7f, 0x78, 0xd2, 0xb5, 0x8a, 0x6b, 0x1b,
        0x9c, 0x7e, 0xf4, 0x64, 0xf5, 0xa0, 0x1b, 0x47,
        0xe4, 0x2e, 0xc3, 0x73, 0x63, 0x22, 0x44, 0x5e,
        0x8e, 0x22, 0x40, 0xca, 0x5e, 0x69, 0xe2, 0xc7,
        0x8b, 0x32, 0x39, 0xec, 0xfa, 0xb2, 0x16, 0x49
    };
#endif
#ifdef WOLFSSL_SHA512
    static const byte expected512[WC_SHA512_DIGEST_SIZE] = {
        0x16, 0x4b, 0x7a, 0x7b, 0xfc, 0xf8, 0x19, 0xe2,
        0xe3, 0x95, 0xfb, 0xe7, 0x3b, 0x56, 0xe0, 0xa3,
        0x87, 0xbd, 0x64, 0x22, 0x2e, 0x83, 0x1f, 0xd6,
        0x10, 0x27, 0x0c, 0xd7, 0xea, 0x25, 0x05, 0x54,
        0x97, 0x58, 0xbf, 0x75, 0xc0, 0x5a, 0x99, 0x4a,
        0x6d, 0x03, 0x4f, 0x65, 0xf8, 0xf0, 0xe6, 0xfd,
        0xca, 0xea, 0xb1, 0xa3, 0x4d, 0x4a, 0x6b, 0x4b,
        0x63, 0x6e, 0x07, 0x0a, 0x38, 0xbc, 0xe7, 0x37
    };
#endif

#ifdef WOLFSSL_SHA384
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA384, tag, &tagSz, msg, msgSz, key,
        keySz), 0);
    ExpectIntEQ(tagSz, WC_SHA384_DIGEST_SIZE);
    ExpectBufEQ(tag, expected384, WC_SHA384_DIGEST_SIZE);
    ExpectIntEQ(wc_HmacVerify(WC_SHA384, expected384, sizeof(expected384),
        msg, msgSz, key, keySz), 0);
    ExpectIntEQ(wc_HmacVerify(WC_SHA384, expected384,
        WC_SHA384_DIGEST_SIZE - 1, msg, msgSz, key, keySz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    tagSz = WC_SHA384_DIGEST_SIZE - 1;
    ExpectIntEQ(wc_HmacGenerate(WC_SHA384, tag, &tagSz, msg, msgSz, key,
        keySz), WC_NO_ERR_TRACE(BUFFER_E));
#endif
#ifdef WOLFSSL_SHA512
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA512, tag, &tagSz, msg, msgSz, key,
        keySz), 0);
    ExpectIntEQ(tagSz, WC_SHA512_DIGEST_SIZE);
    ExpectBufEQ(tag, expected512, WC_SHA512_DIGEST_SIZE);
    ExpectIntEQ(wc_HmacVerify(WC_SHA512, expected512, sizeof(expected512),
        msg, msgSz, key, keySz), 0);
    ExpectIntEQ(wc_HmacVerify(WC_SHA512, expected512,
        WC_SHA512_DIGEST_SIZE - 1, msg, msgSz, key, keySz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacGenerate_HashTypes */

#if !defined(NO_HMAC) && !defined(NO_SHA256) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && !defined(WOLFSSL_KCAPI_HMAC) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#define TEST_HMAC_ONESHOT_DEVID 0x484d4f53 /* "HMOS" */

/* Counts HMAC callbacks, then declines so software computes the tag. */
static int test_hmac_oneshot_cb(int cbDevId, wc_CryptoInfo* info, void* ctx)
{
    (void)cbDevId;

    if ((info != NULL) && (info->algo_type == WC_ALGO_TYPE_HMAC)) {
        (*(int*)ctx)++;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/*
 * Testing that wc_HmacGenerate_ex() and wc_HmacVerify_ex() pass devId to a
 * crypto callback and fall back to software when it declines.
 */
int test_wc_HmacGenerate_CryptoCb(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA256) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && !defined(WOLFSSL_KCAPI_HMAC) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    static const byte key[] = "Jefe";
    static const byte msg[] = "what do ya want for nothing?";
    const word32 keySz = (word32)XSTRLEN((const char*)key);
    const word32 msgSz = (word32)XSTRLEN((const char*)msg);
    Hmac   hmac;
    byte   sw[WC_SHA256_DIGEST_SIZE];
    byte   tag[WC_SHA256_DIGEST_SIZE];
    word32 tagSz;
    int    calls = 0;

    tagSz = sizeof(sw);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, sw, &tagSz, msg, msgSz, key,
        keySz), 0);

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_HMAC_ONESHOT_DEVID,
        test_hmac_oneshot_cb, &calls), 0);

    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        key, keySz, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectIntGT(calls, 0);
    ExpectBufEQ(tag, sw, sizeof(sw));

    calls = 0;
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, sw, sizeof(sw), msg, msgSz,
        key, keySz, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectIntGT(calls, 0);

    wc_CryptoCb_UnRegisterDevice(TEST_HMAC_ONESHOT_DEVID);
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacGenerate_CryptoCb */

#if !defined(NO_HMAC) && !defined(NO_SHA256) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && !defined(WOLFSSL_KCAPI_HMAC) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
/* What the one-shot test device is told to do and what it saw. */
typedef struct {
    int         handle;   /* compute the one-shot call, else decline it */
    int         takeKey;  /* keep the key of a SetKey call on the device */
    int         oneShots; /* one-shot calls */
    int         updates;  /* update calls */
    int         finals;   /* final calls */
    int         setKeys;  /* SetKey calls */
    const byte* key;      /* arguments of the last one-shot call */
    word32      keySz;
    const byte* in;
    word32      inSz;
    int         idLen;    /* idLen of the context when no key was given */
} HmacOneShotDev;

/* The key the test device uses for a context that gives no key. */
static const byte test_hmac_oneshot_dev_key[] = "key held by the device";

/* Takes or declines the one-shot call. Always declines update and final.
 * Counts the SetKey calls and keeps the key on the device when told to. */
static int test_hmac_oneshot_dev_cb(int cbDevId, wc_CryptoInfo* info,
    void* ctx)
{
    HmacOneShotDev* dev = (HmacOneShotDev*)ctx;
    const byte*     key;
    word32          keySz;
    word32          tagSz = WC_SHA256_DIGEST_SIZE;
    byte            keyHash[WC_SHA256_DIGEST_SIZE];
    int             ret;

    (void)cbDevId;

#ifdef WOLF_CRYPTO_CB_SETKEY
    if ((info != NULL) && (info->algo_type == WC_ALGO_TYPE_SETKEY) &&
            (info->setkey.type == WC_SETKEY_HMAC)) {
        dev->setKeys++;
        if (dev->takeKey) {
            return wc_CryptoCb_SetKeyLocation(info, WC_KEY_HW_STORED);
        }
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
#endif
    if ((info == NULL) || (info->algo_type != WC_ALGO_TYPE_HMAC)) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (!WC_CRYPTOCB_HMAC_IS_ONESHOT(info)) {
        if (info->hmac.in != NULL) {
            dev->updates++;
        }
        else {
            dev->finals++;
        }
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    dev->oneShots++;
    dev->key   = info->hmac.key;
    dev->keySz = info->hmac.keySz;
    dev->in    = info->hmac.in;
    dev->inSz  = info->hmac.inSz;
    dev->idLen = 0;
#ifdef WOLF_PRIVATE_KEY_ID
    /* The context is initialized only when no key is given. */
    if (info->hmac.key == NULL) {
        dev->idLen = info->hmac.hmac->idLen;
    }
#endif
    if (!dev->handle) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    key   = info->hmac.key;
    keySz = info->hmac.keySz;
    if (key == NULL) {
        key   = test_hmac_oneshot_dev_key;
        keySz = (word32)sizeof(test_hmac_oneshot_dev_key);
    }
    /* The device has no limit on the key length. A key longer than
     * wc_HmacSetKey accepts is used as its SHA-256 hash, which is the same
     * key to HMAC-SHA256. */
    if (keySz > WOLFSSL_MAX_16BIT) {
        ret = wc_Sha256Hash(key, keySz, keyHash);
        if (ret != 0) {
            return ret;
        }
        key   = keyHash;
        keySz = (word32)sizeof(keyHash);
    }
    return wc_HmacGenerate(info->hmac.macType, info->hmac.digest, &tagSz,
        info->hmac.in, info->hmac.inSz, key, keySz);
}

#if defined(WOLF_CRYPTO_CB_FIND) && defined(WOLF_PRIVATE_KEY_ID)
#ifdef WOLFSSL_SWDEV
    #include <tests/swdev/swdev_loader.h>
#endif
/* Set to send the next HMAC call that has no device ID to the test device.
 * It is used once, so that the calls the device makes stay in software. */
static int test_hmac_oneshot_find_next = 0;

static int test_hmac_oneshot_find_cb(int currentId, int algoType)
{
    if ((currentId == INVALID_DEVID) && (algoType == WC_ALGO_TYPE_HMAC) &&
            test_hmac_oneshot_find_next) {
        test_hmac_oneshot_find_next = 0;
        return TEST_HMAC_ONESHOT_DEVID;
    }
    return currentId;
}
#endif

/* Returns 1 when every byte of the context is val. */
static int test_hmac_ctx_is_filled(const Hmac* hmac, byte val)
{
    const byte* p = (const byte*)hmac;
    word32      i;

    for (i = 0; i < (word32)sizeof(*hmac); i++) {
        if (p[i] != val) {
            return 0;
        }
    }
    return 1;
}
#endif

/*
 * Testing the one-shot crypto callback of wc_HmacGenerate_ex() and
 * wc_HmacVerify_ex(). The device gets the key, the message and the output in
 * one call, before the context is set up.
 */
int test_wc_HmacGenerate_CryptoCb_OneShot(void)
{
    EXPECT_DECLS;
#if !defined(NO_HMAC) && !defined(NO_SHA256) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SHA256) && !defined(WOLFSSL_KCAPI_HMAC) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    static const byte key[] = "Jefe";
    static const byte msg[] = "what do ya want for nothing?";
    const word32 keySz = (word32)XSTRLEN((const char*)key);
    const word32 msgSz = (word32)XSTRLEN((const char*)msg);
    Hmac           hmac;
    HmacOneShotDev dev;
    byte           sw[WC_SHA256_DIGEST_SIZE];
    byte           ref[WC_SHA256_DIGEST_SIZE];
    byte           tag[WC_SHA256_DIGEST_SIZE + 8];
    word32         tagSz;
    byte           keyHash[WC_SHA256_DIGEST_SIZE];
    byte*          bigKey = NULL;
    const word32   bigKeySz = (word32)WOLFSSL_MAX_16BIT + 1;
#ifdef WOLF_PRIVATE_KEY_ID
    byte           id[] = { 0x01, 0x02, 0x03, 0x04 };
#endif

    tagSz = sizeof(sw);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, sw, &tagSz, msg, msgSz, key,
        keySz), 0);

    XMEMSET(&dev, 0, sizeof(dev));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_HMAC_ONESHOT_DEVID,
        test_hmac_oneshot_dev_cb, &dev), 0);

    /* The device gets the whole operation in one call. The context is not
     * initialized: only its device ID is set. */
    dev.handle = 1;
    XMEMSET(&hmac, 0xA5, sizeof(hmac));
    XMEMSET(tag, 0, sizeof(tag));
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        key, keySz, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectIntEQ(tagSz, WC_SHA256_DIGEST_SIZE);
    ExpectBufEQ(tag, sw, sizeof(sw));
    ExpectIntEQ(dev.oneShots, 1);
    ExpectIntEQ(dev.updates, 0);
    ExpectIntEQ(dev.finals, 0);
    ExpectTrue(dev.key == key);
    ExpectIntEQ(dev.keySz, keySz);
    ExpectTrue(dev.in == msg);
    ExpectIntEQ(dev.inSz, msgSz);
    ExpectIntEQ(hmac.devId, TEST_HMAC_ONESHOT_DEVID);
    XMEMSET(&hmac.devId, 0xA5, sizeof(hmac.devId));
    ExpectIntEQ(test_hmac_ctx_is_filled(&hmac, 0xA5), 1);

    /* Verify uses the same call. */
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, sw, sizeof(sw), msg, msgSz,
        key, keySz, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectIntEQ(dev.oneShots, 2);
    XMEMCPY(tag, sw, sizeof(sw));
    tag[0] ^= 0x01;
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, tag, sizeof(sw), msg,
        msgSz, key, keySz, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(MAC_CMP_FAILED_E));
    ExpectIntEQ(dev.oneShots, 3);
    ExpectIntEQ(dev.updates, 0);
    ExpectIntEQ(dev.finals, 0);

    /* An empty message is still one call. The call has an input pointer, so
     * that it differs from a final. */
    tagSz = sizeof(ref);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, ref, &tagSz, NULL, 0, key, keySz),
        0);
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, NULL, 0,
        key, keySz, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectBufEQ(tag, ref, sizeof(ref));
    ExpectIntEQ(dev.oneShots, 4);
    ExpectTrue(dev.in != NULL);
    ExpectIntEQ(dev.inSz, 0);
    ExpectIntEQ(dev.finals, 0);

    /* The arguments are checked before the device is called. */
    XMEMSET(&dev, 0, sizeof(dev));
    dev.handle = 1;
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, NULL, &tagSz, msg, msgSz,
        key, keySz, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_HASH_TYPE_NONE, tag, &tagSz, msg,
        msgSz, key, keySz, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    tagSz = WC_SHA256_DIGEST_SIZE - 1;
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        key, keySz, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(dev.oneShots, 0);

    /* Without a device ID the device is not called. */
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        key, keySz, NULL, INVALID_DEVID), 0);
    ExpectBufEQ(tag, sw, sizeof(sw));
    ExpectIntEQ(dev.oneShots + dev.updates + dev.finals, 0);

    /* When the device declines, it gets the update and final calls and
     * software computes the tag. */
    dev.handle = 0;
    XMEMSET(&hmac, 0xA5, sizeof(hmac));
    XMEMSET(tag, 0, sizeof(tag));
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        key, keySz, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectIntEQ(tagSz, WC_SHA256_DIGEST_SIZE);
    ExpectBufEQ(tag, sw, sizeof(sw));
    ExpectIntEQ(dev.oneShots, 1);
    ExpectIntEQ(dev.updates, 1);
    ExpectIntEQ(dev.finals, 1);

    /* A key longer than wc_HmacSetKey accepts. A device that takes the
     * one-shot call gets the whole key. ref is the tag of the hash of the
     * key, which is the same HMAC key. */
    ExpectNotNull(bigKey = (byte*)XMALLOC(bigKeySz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (bigKey != NULL) {
        XMEMSET(bigKey, 0x5a, bigKeySz);
    }
    ExpectIntEQ(wc_Sha256Hash(bigKey, bigKeySz, keyHash), 0);
    tagSz = sizeof(ref);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, ref, &tagSz, msg, msgSz, keyHash,
        sizeof(keyHash)), 0);
    XMEMSET(&dev, 0, sizeof(dev));
    dev.handle = 1;
    XMEMSET(tag, 0, sizeof(tag));
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        bigKey, bigKeySz, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectBufEQ(tag, ref, sizeof(ref));
    ExpectTrue(dev.key == bigKey);
    ExpectIntEQ(dev.keySz, bigKeySz);
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, ref, sizeof(ref), msg,
        msgSz, bigKey, bigKeySz, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectIntEQ(dev.oneShots, 2);

    /* When the device declines, the key is set in the context and is
     * rejected. The device is not offered it again. */
    dev.handle = 0;
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        bigKey, bigKeySz, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, ref, sizeof(ref), msg,
        msgSz, bigKey, bigKeySz, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(dev.oneShots, 4);
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, bigKey, bigKeySz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_HmacFree(&hmac);
    ExpectIntEQ(dev.setKeys + dev.updates + dev.finals, 0);
    XFREE(bigKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);

#ifdef WOLF_PRIVATE_KEY_ID
    /* A key on the device: the context from the caller names it and no key
     * is given. The call does not initialize or free the context. */
    tagSz = sizeof(ref);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, ref, &tagSz, msg, msgSz,
        test_hmac_oneshot_dev_key, (word32)sizeof(test_hmac_oneshot_dev_key)),
        0);
    XMEMSET(&dev, 0, sizeof(dev));
    dev.handle = 1;
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, (int)sizeof(id), NULL,
        TEST_HMAC_ONESHOT_DEVID), 0);
    XMEMSET(tag, 0, sizeof(tag));
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        NULL, 0, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectIntEQ(tagSz, WC_SHA256_DIGEST_SIZE);
    ExpectBufEQ(tag, ref, sizeof(ref));
    ExpectIntEQ(dev.oneShots, 1);
    ExpectIntEQ(dev.updates, 0);
    ExpectIntEQ(dev.finals, 0);
    ExpectTrue(dev.key == NULL);
    ExpectIntEQ(dev.idLen, (int)sizeof(id));
    ExpectIntEQ(hmac.idLen, (int)sizeof(id));
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, ref, sizeof(ref), msg,
        msgSz, NULL, 0, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectIntEQ(dev.oneShots, 2);
    ExpectIntEQ(hmac.idLen, (int)sizeof(id));

    /* If no device computes the tag, the call fails. Software does not use
     * an empty key in place of the key on the device. */
    dev.handle = 0;
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        NULL, 0, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(dev.oneShots, 3);
    ExpectIntEQ(dev.updates, 1);
    ExpectIntEQ(dev.finals, 0);
    ExpectIntEQ(hmac.idLen, (int)sizeof(id));

    /* An empty message with the key on the device is one call too. */
    tagSz = sizeof(ref);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, ref, &tagSz, NULL, 0,
        test_hmac_oneshot_dev_key, (word32)sizeof(test_hmac_oneshot_dev_key)),
        0);
    XMEMSET(&dev, 0, sizeof(dev));
    dev.handle = 1;
    XMEMSET(tag, 0, sizeof(tag));
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, NULL, 0,
        NULL, 0, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectBufEQ(tag, ref, sizeof(ref));
    ExpectIntEQ(dev.oneShots, 1);
    ExpectIntEQ(dev.updates, 0);
    ExpectIntEQ(dev.finals, 0);
    ExpectTrue(dev.key == NULL);
    ExpectTrue(dev.in != NULL);
    ExpectIntEQ(dev.inSz, 0);
    ExpectIntEQ(dev.idLen, (int)sizeof(id));
    wc_HmacFree(&hmac);

    /* The device ID of the call is used, not the one of the context. */
    XMEMSET(&dev, 0, sizeof(dev));
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        NULL, 0, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(dev.oneShots, 1);
    ExpectIntEQ(dev.updates, 1);
    wc_HmacFree(&hmac);

    /* Without a device ID the key on the device is not replaced by an empty
     * key. The call fails and the context still names the key. */
    tagSz = sizeof(ref);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, ref, &tagSz, msg, msgSz, NULL, 0),
        0);
    XMEMSET(&dev, 0, sizeof(dev));
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        NULL, 0, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(hmac.idLen, (int)sizeof(id));
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, ref, sizeof(ref), msg,
        msgSz, NULL, 0, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(hmac.idLen, (int)sizeof(id));
    ExpectIntEQ(dev.oneShots + dev.updates + dev.finals, 0);
    wc_HmacFree(&hmac);

#ifdef WOLF_CRYPTO_CB_FIND
    /* A finder can give a call that has no device ID to the device. The
     * device then gets the one-shot call and the context that names the
     * key. */
    tagSz = sizeof(ref);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, ref, &tagSz, msg, msgSz,
        test_hmac_oneshot_dev_key, (word32)sizeof(test_hmac_oneshot_dev_key)),
        0);
    wc_CryptoCb_SetDeviceFindCb(test_hmac_oneshot_find_cb);
    XMEMSET(&dev, 0, sizeof(dev));
    dev.handle = 1;
    ExpectIntEQ(wc_HmacInit_Id(&hmac, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    XMEMSET(tag, 0, sizeof(tag));
    tagSz = sizeof(tag);
    test_hmac_oneshot_find_next = 1;
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        NULL, 0, NULL, INVALID_DEVID), 0);
    ExpectBufEQ(tag, ref, sizeof(ref));
    ExpectIntEQ(dev.oneShots, 1);
    ExpectTrue(dev.key == NULL);
    ExpectIntEQ(dev.idLen, (int)sizeof(id));
    test_hmac_oneshot_find_next = 1;
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, ref, sizeof(ref), msg,
        msgSz, NULL, 0, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(dev.oneShots, 2);
    ExpectIntEQ(hmac.idLen, (int)sizeof(id));
    wc_HmacFree(&hmac);
    test_hmac_oneshot_find_next = 0;
    /* Put back the finder the test harness uses. */
#ifdef WOLFSSL_SWDEV
    wc_CryptoCb_SetDeviceFindCb(wc_SwDev_FindCb);
#else
    wc_CryptoCb_SetDeviceFindCb(NULL);
#endif
#endif /* WOLF_CRYPTO_CB_FIND */
#endif /* WOLF_PRIVATE_KEY_ID */

    /* A context from the caller that names no key leaves software with no key
     * to use. The call fails and does not use an empty key. ref is the tag
     * of an empty key. */
    tagSz = sizeof(ref);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, ref, &tagSz, msg, msgSz, NULL, 0),
        0);
    XMEMSET(&dev, 0, sizeof(dev));
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        NULL, 0, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(tagSz, (word32)sizeof(tag));
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, ref, sizeof(ref), msg,
        msgSz, NULL, 0, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(MISSING_KEY));
    /* The device is offered both calls and gets nothing else. */
    ExpectIntEQ(dev.oneShots, 2);
    ExpectIntEQ(dev.setKeys + dev.updates + dev.finals, 0);
    wc_HmacFree(&hmac);

    /* A key that is already set in the context is kept. */
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, key, keySz), 0);
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        NULL, 0, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, ref, sizeof(ref), msg,
        msgSz, NULL, 0, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, msgSz), 0);
    ExpectIntEQ(wc_HmacFinal(&hmac, tag), 0);
    ExpectBufEQ(tag, sw, sizeof(sw));
    wc_HmacFree(&hmac);

#if defined(WOLF_CRYPTO_CB_SETKEY) && !defined(WOLFSSL_NO_HMAC_KEY_LOCATION)
    /* So is a key that the device took in SetKey. The device does not get a
     * second SetKey with an empty key, and software still has no key. */
    XMEMSET(&dev, 0, sizeof(dev));
    dev.takeKey = 1;
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectIntEQ(wc_HmacSetKey(&hmac, WC_SHA256, key, keySz), 0);
    ExpectIntEQ(dev.setKeys, 1);
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        NULL, 0, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_HmacVerify_ex(&hmac, WC_SHA256, ref, sizeof(ref), msg,
        msgSz, NULL, 0, NULL, TEST_HMAC_ONESHOT_DEVID),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(dev.oneShots, 2);
    ExpectIntEQ(dev.setKeys, 1);
    ExpectIntEQ(hmac.keyLocation, WC_KEY_HW_STORED);
    ExpectIntEQ(wc_HmacUpdate(&hmac, msg, msgSz),
        WC_NO_ERR_TRACE(MISSING_KEY));
    wc_HmacFree(&hmac);
#endif

    /* The device can still take the call, with a key that it has. */
    tagSz = sizeof(ref);
    ExpectIntEQ(wc_HmacGenerate(WC_SHA256, ref, &tagSz, msg, msgSz,
        test_hmac_oneshot_dev_key, (word32)sizeof(test_hmac_oneshot_dev_key)),
        0);
    XMEMSET(&dev, 0, sizeof(dev));
    dev.handle = 1;
    ExpectIntEQ(wc_HmacInit(&hmac, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    XMEMSET(tag, 0, sizeof(tag));
    tagSz = sizeof(tag);
    ExpectIntEQ(wc_HmacGenerate_ex(&hmac, WC_SHA256, tag, &tagSz, msg, msgSz,
        NULL, 0, NULL, TEST_HMAC_ONESHOT_DEVID), 0);
    ExpectBufEQ(tag, ref, sizeof(ref));
    ExpectIntEQ(dev.oneShots, 1);
    wc_HmacFree(&hmac);

    wc_CryptoCb_UnRegisterDevice(TEST_HMAC_ONESHOT_DEVID);
#endif
    return EXPECT_RESULT();
} /* END test_wc_HmacGenerate_CryptoCb_OneShot */
