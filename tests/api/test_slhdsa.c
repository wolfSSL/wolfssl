/* test_slhdsa.c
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

#ifdef WOLFSSL_HAVE_SLHDSA
    #include <wolfssl/wolfcrypt/wc_slhdsa.h>
#endif
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
#include <tests/api/api.h>
#include <tests/api/test_slhdsa.h>
#include <tests/utils.h>
#include <wolfssl/wolfcrypt/cryptocb.h>


#ifdef WOLFSSL_HAVE_SLHDSA
/* Pick the first available parameter set so tests that just need any one valid
 * SLH-DSA configuration compile and run in SHAKE-only, SHA-2-only, or mixed
 * builds. Preference order: SHAKE 128s/f, 192s/f, 256s/f, then the SHA-2
 * variants in the same order. */
#if defined(WOLFSSL_SLHDSA_PARAM_128S)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHAKE128S
    #define TEST_SLHDSA_DEFAULT_CAT1
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHAKE128S_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHAKE128S_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHAKE128S_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHAKE128S_SEED_LEN
#elif defined(WOLFSSL_SLHDSA_PARAM_128F)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHAKE128F
    #define TEST_SLHDSA_DEFAULT_CAT1
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHAKE128F_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHAKE128F_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHAKE128F_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHAKE128F_SEED_LEN
#elif defined(WOLFSSL_SLHDSA_PARAM_192S)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHAKE192S
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHAKE192S_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHAKE192S_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHAKE192S_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHAKE192S_SEED_LEN
#elif defined(WOLFSSL_SLHDSA_PARAM_192F)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHAKE192F
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHAKE192F_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHAKE192F_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHAKE192F_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHAKE192F_SEED_LEN
#elif defined(WOLFSSL_SLHDSA_PARAM_256S)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHAKE256S
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHAKE256S_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHAKE256S_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHAKE256S_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHAKE256S_SEED_LEN
#elif defined(WOLFSSL_SLHDSA_PARAM_256F)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHAKE256F
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHAKE256F_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHAKE256F_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHAKE256F_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHAKE256F_SEED_LEN
#elif defined(WOLFSSL_SLHDSA_PARAM_SHA2_128S)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHA2_128S
    #define TEST_SLHDSA_DEFAULT_CAT1
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHA2_128S_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHA2_128S_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHA2_128S_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHA2_128S_SEED_LEN
#elif defined(WOLFSSL_SLHDSA_PARAM_SHA2_128F)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHA2_128F
    #define TEST_SLHDSA_DEFAULT_CAT1
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHA2_128F_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHA2_128F_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHA2_128F_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHA2_128F_SEED_LEN
#elif defined(WOLFSSL_SLHDSA_PARAM_SHA2_192S)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHA2_192S
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHA2_192S_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHA2_192S_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHA2_192S_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHA2_192S_SEED_LEN
#elif defined(WOLFSSL_SLHDSA_PARAM_SHA2_192F)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHA2_192F
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHA2_192F_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHA2_192F_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHA2_192F_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHA2_192F_SEED_LEN
#elif defined(WOLFSSL_SLHDSA_PARAM_SHA2_256S)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHA2_256S
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHA2_256S_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHA2_256S_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHA2_256S_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHA2_256S_SEED_LEN
#elif defined(WOLFSSL_SLHDSA_PARAM_SHA2_256F)
    #define TEST_SLHDSA_DEFAULT_PARAM     SLHDSA_SHA2_256F
    #define TEST_SLHDSA_DEFAULT_SIG_LEN   WC_SLHDSA_SHA2_256F_SIG_LEN
    #define TEST_SLHDSA_DEFAULT_PRIV_LEN  WC_SLHDSA_SHA2_256F_PRIV_LEN
    #define TEST_SLHDSA_DEFAULT_PUB_LEN   WC_SLHDSA_SHA2_256F_PUB_LEN
    #define TEST_SLHDSA_DEFAULT_SEED_LEN  WC_SLHDSA_SHA2_256F_SEED_LEN
#endif

/* FIPS 205 sec. 10.2.2 allows SHA-256 and SHAKE128 only at category 1, so a
 * build whose default parameter set is larger needs a stronger pre-hash. */
/* The hash, its digest size, the last byte of its FIPS 205 Algorithm 23 OID
 * and the call that produces the digest are chosen together here, so they
 * cannot disagree. */
#ifdef TEST_SLHDSA_DEFAULT_CAT1
    #define TEST_SLHDSA_PH      WC_HASH_TYPE_SHA256
    #define TEST_SLHDSA_PH_SZ   32
    #define TEST_SLHDSA_PH_OID  0x01
    #define TEST_SLHDSA_PH_HASH(in, inSz, out) \
        wc_Sha256Hash((in), (inSz), (out))
#elif defined(WOLFSSL_SHA512)
    #define TEST_SLHDSA_PH      WC_HASH_TYPE_SHA512
    #define TEST_SLHDSA_PH_SZ   64
    #define TEST_SLHDSA_PH_OID  0x03
    #define TEST_SLHDSA_PH_HASH(in, inSz, out) \
        wc_Sha512Hash((in), (inSz), (out))
#else
    #define TEST_SLHDSA_PH      WC_HASH_TYPE_SHAKE256
    #define TEST_SLHDSA_PH_SZ   64
    #define TEST_SLHDSA_PH_OID  0x0C
    #define TEST_SLHDSA_PH_HASH(in, inSz, out) \
        wc_Shake256Hash((in), (inSz), (out), TEST_SLHDSA_PH_SZ)
#endif
#endif /* WOLFSSL_HAVE_SLHDSA */


/*
 * Test basic init/free and NULL parameter handling for SLH-DSA key operations.
 */
int test_wc_slhdsa(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_SLHDSA
    /* `key` is only used by the per-variant Init/Free blocks below, so
     * gate its declaration on the same precondition (at least one
     * parameter set compiled in) to avoid -Wunused-variable when SLH-DSA
     * is enabled but no params are. */
#ifdef TEST_SLHDSA_DEFAULT_PARAM
    SlhDsaKey key;

    /* Test NULL parameter handling for init. Use whichever variant the
     * build actually has so a SHA-2-only build doesn't pass a SHAKE param
     * id and conflate BAD_FUNC_ARG (NULL key) with NOT_COMPILED_IN
     * (variant disabled). */
    ExpectIntEQ(wc_SlhDsaKey_Init(NULL, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    /* Test wc_SlhDsaKey_Free with NULL - should not crash. */
    wc_SlhDsaKey_Free(NULL);

    /* Test valid init for each supported parameter set. Each block zeros
     * `key` first so a future regression where wc_SlhDsaKey_Free leaves
     * a residual field set cannot be papered over by the next Init's
     * partial reinitialisation. */
#ifdef WOLFSSL_SLHDSA_PARAM_128S
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE128S, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_128F
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE128F, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192S
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE192S, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192F
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE192F, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256S
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE256S, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256F
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE256F, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_SHA2
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128S
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_128S, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128F
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_128F, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192S
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_192S, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192F
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_192F, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256S
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_256S, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256F
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_256F, NULL, INVALID_DEVID),
        0);
    wc_SlhDsaKey_Free(&key);
#endif
#endif /* WOLFSSL_SLHDSA_SHA2 */

#endif /* WOLFSSL_HAVE_SLHDSA */
    return EXPECT_RESULT();
}

/*
 * Test size functions for SLH-DSA.
 */
int test_wc_slhdsa_sizes(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_SLHDSA
    /* See test_wc_slhdsa() for the rationale on this guard. */
#ifdef TEST_SLHDSA_DEFAULT_PARAM
    SlhDsaKey key;
#endif

    /* Test NULL parameter handling for size functions. */
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SigSize(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Test sizes for each parameter set. */
#ifdef WOLFSSL_SLHDSA_PARAM_128S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE128S, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHAKE128S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHAKE128S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHAKE128S_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHAKE128S),
        WC_SLHDSA_SHAKE128S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE128S),
        WC_SLHDSA_SHAKE128S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE128S),
        WC_SLHDSA_SHAKE128S_SIG_LEN);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_128F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE128F, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHAKE128F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHAKE128F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHAKE128F_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHAKE128F),
        WC_SLHDSA_SHAKE128F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE128F),
        WC_SLHDSA_SHAKE128F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE128F),
        WC_SLHDSA_SHAKE128F_SIG_LEN);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_192S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE192S, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHAKE192S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHAKE192S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHAKE192S_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHAKE192S),
        WC_SLHDSA_SHAKE192S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE192S),
        WC_SLHDSA_SHAKE192S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE192S),
        WC_SLHDSA_SHAKE192S_SIG_LEN);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_192F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE192F, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHAKE192F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHAKE192F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHAKE192F_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHAKE192F),
        WC_SLHDSA_SHAKE192F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE192F),
        WC_SLHDSA_SHAKE192F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE192F),
        WC_SLHDSA_SHAKE192F_SIG_LEN);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_256S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE256S, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHAKE256S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHAKE256S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHAKE256S_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHAKE256S),
        WC_SLHDSA_SHAKE256S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE256S),
        WC_SLHDSA_SHAKE256S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE256S),
        WC_SLHDSA_SHAKE256S_SIG_LEN);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_256F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE256F, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHAKE256F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHAKE256F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHAKE256F_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHAKE256F),
        WC_SLHDSA_SHAKE256F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE256F),
        WC_SLHDSA_SHAKE256F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE256F),
        WC_SLHDSA_SHAKE256F_SIG_LEN);
#endif

#ifdef WOLFSSL_SLHDSA_SHA2
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_128S, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHA2_128S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHA2_128S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHA2_128S_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHA2_128S),
        WC_SLHDSA_SHA2_128S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_128S),
        WC_SLHDSA_SHA2_128S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_128S),
        WC_SLHDSA_SHA2_128S_SIG_LEN);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_128F, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHA2_128F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHA2_128F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHA2_128F_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHA2_128F),
        WC_SLHDSA_SHA2_128F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_128F),
        WC_SLHDSA_SHA2_128F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_128F),
        WC_SLHDSA_SHA2_128F_SIG_LEN);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_192S, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHA2_192S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHA2_192S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHA2_192S_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHA2_192S),
        WC_SLHDSA_SHA2_192S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_192S),
        WC_SLHDSA_SHA2_192S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_192S),
        WC_SLHDSA_SHA2_192S_SIG_LEN);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_192F, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHA2_192F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHA2_192F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHA2_192F_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHA2_192F),
        WC_SLHDSA_SHA2_192F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_192F),
        WC_SLHDSA_SHA2_192F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_192F),
        WC_SLHDSA_SHA2_192F_SIG_LEN);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_256S, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHA2_256S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHA2_256S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHA2_256S_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHA2_256S),
        WC_SLHDSA_SHA2_256S_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_256S),
        WC_SLHDSA_SHA2_256S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_256S),
        WC_SLHDSA_SHA2_256S_SIG_LEN);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_256F, NULL, INVALID_DEVID),
        0);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&key), WC_SLHDSA_SHA2_256F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&key), WC_SLHDSA_SHA2_256F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&key), WC_SLHDSA_SHA2_256F_SIG_LEN);
    wc_SlhDsaKey_Free(&key);

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHA2_256F),
        WC_SLHDSA_SHA2_256F_PRIV_LEN);
#endif
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_256F),
        WC_SLHDSA_SHA2_256F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_256F),
        WC_SLHDSA_SHA2_256F_SIG_LEN);
#endif
#endif /* WOLFSSL_SLHDSA_SHA2 */

#endif /* WOLFSSL_HAVE_SLHDSA */
    return EXPECT_RESULT();
}

/*
 * Test key generation for SLH-DSA.
 */
int test_wc_slhdsa_make_key(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    SlhDsaKey key;
    WC_RNG rng;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Test NULL parameter handling. */
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(NULL, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifdef WOLFSSL_SLHDSA_PARAM_128S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE128S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_128F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE128F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_192S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE192S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_192F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE192F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_256S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE256S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_256F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE256F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_SHA2
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_128S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_128F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_192S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_192F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_256S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_256F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif
#endif /* WOLFSSL_SLHDSA_SHA2 */

    /* Test MakeKeyWithRandom. */
#ifdef TEST_SLHDSA_DEFAULT_PARAM
    {
        byte sk_seed[TEST_SLHDSA_DEFAULT_SEED_LEN];
        byte sk_prf[TEST_SLHDSA_DEFAULT_SEED_LEN];
        byte pk_seed[TEST_SLHDSA_DEFAULT_SEED_LEN];
        byte expected[TEST_SLHDSA_DEFAULT_PRIV_LEN];
        word32 n = TEST_SLHDSA_DEFAULT_SEED_LEN;

        XMEMSET(sk_seed, 0x01, sizeof(sk_seed));
        XMEMSET(sk_prf, 0x02, sizeof(sk_prf));
        XMEMSET(pk_seed, 0x03, sizeof(pk_seed));

        /* Test NULL parameter handling. */
        ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(NULL, sk_seed,
            sizeof(sk_seed), sk_prf, sizeof(sk_prf), pk_seed, sizeof(pk_seed)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
            INVALID_DEVID), 0);
        ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, NULL, sizeof(sk_seed),
            sk_prf, sizeof(sk_prf), pk_seed, sizeof(pk_seed)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, sk_seed,
            sizeof(sk_seed), NULL, sizeof(sk_prf), pk_seed, sizeof(pk_seed)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, sk_seed,
            sizeof(sk_seed), sk_prf, sizeof(sk_prf), NULL, sizeof(pk_seed)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* Test wrong size. */
        ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, sk_seed, 8,
            sk_prf, sizeof(sk_prf), pk_seed, sizeof(pk_seed)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, sk_seed,
            sizeof(sk_seed), sk_prf, sizeof(sk_prf), pk_seed, sizeof(pk_seed)),
            SEED_OK);

        /* Replacement must stage aliased seeds before erasing the old key. */
        XMEMCPY(expected, key.sk, sizeof(expected));
        ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, key.sk, n,
            key.sk + n, n, key.sk + 2 * n, n), SEED_OK);
        ExpectBufEQ(key.sk, expected, sizeof(expected));

        /* The first seed may alias even when the other two are new. */
        XMEMSET(sk_prf, 0x04, sizeof(sk_prf));
        XMEMSET(pk_seed, 0x05, sizeof(pk_seed));
        ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, key.sk, n,
            sk_prf, n, pk_seed, n), SEED_OK);
        ExpectBufEQ(key.sk, sk_seed, n);
        ExpectBufEQ(key.sk + n, sk_prf, n);
        ExpectBufEQ(key.sk + 2 * n, pk_seed, n);
        ExpectIntEQ(wc_SlhDsaKey_CheckKey(&key), 0);

        /* Reordered in-key aliases must all be read before any write. */
        ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, key.sk + n, n,
            key.sk + 2 * n, n, key.sk, n), SEED_OK);
        ExpectBufEQ(key.sk, sk_prf, n);
        ExpectBufEQ(key.sk + n, pk_seed, n);
        ExpectBufEQ(key.sk + 2 * n, sk_seed, n);
        ExpectIntEQ(wc_SlhDsaKey_CheckKey(&key), 0);
        wc_SlhDsaKey_Free(&key);
    }
#endif

    wc_FreeRng(&rng);
#endif /* WOLFSSL_HAVE_SLHDSA && !WOLFSSL_SLHDSA_VERIFY_ONLY */
    return EXPECT_RESULT();
}

/*
 * Test signing for SLH-DSA.
 */
int test_wc_slhdsa_sign(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    SlhDsaKey key;
    WC_RNG rng;
    byte msg[64];
    byte* sig = NULL;
    word32 sigLen;
    word32 expSigLen;
    byte ctx[10];

    sig = (byte*)XMALLOC(WC_SLHDSA_MAX_SIG_LEN, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(sig);

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(msg, 0xAA, sizeof(msg));
    XMEMSET(ctx, 0x01, sizeof(ctx));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Test NULL parameter handling. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(NULL, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    expSigLen = TEST_SLHDSA_DEFAULT_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), NULL, sizeof(msg),
        sig, &sigLen, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        NULL, &sigLen, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, NULL, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Test buffer too small. */
    sigLen = 10;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), WC_NO_ERR_TRACE(BAD_LENGTH_E));

    /* Test successful signing. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, expSigLen);

    /* Test signing with NULL context (allowed). */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, NULL, 0, msg, sizeof(msg),
        sig, &sigLen, &rng), 0);

    wc_SlhDsaKey_Free(&key);

    /* Test SignDeterministic. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignDeterministic(NULL, ctx, sizeof(ctx),
        msg, sizeof(msg), sig, &sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SignDeterministic(&key, ctx, sizeof(ctx),
        msg, sizeof(msg), sig, &sigLen), 0);
    ExpectIntEQ(sigLen, expSigLen);

    wc_SlhDsaKey_Free(&key);

    /* Test SignWithRandom. */
    {
        byte addRnd[WC_SLHDSA_MAX_SEED];
        XMEMSET(addRnd, 0x55, sizeof(addRnd));

        ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
            INVALID_DEVID), 0);
        ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

        sigLen = WC_SLHDSA_MAX_SIG_LEN;
        ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(NULL, ctx, sizeof(ctx),
            msg, sizeof(msg), sig, &sigLen, addRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(&key, ctx, sizeof(ctx),
            msg, sizeof(msg), sig, &sigLen, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(&key, ctx, sizeof(ctx),
            msg, sizeof(msg), sig, &sigLen, addRnd), SEED_OK);
        ExpectIntEQ(sigLen, expSigLen);

        wc_SlhDsaKey_Free(&key);
    }

    wc_FreeRng(&rng);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* WOLFSSL_HAVE_SLHDSA && !WOLFSSL_SLHDSA_VERIFY_ONLY */
    return EXPECT_RESULT();
}

/* A sign that fails on a refused vector-register save leaves the whole
 * signature buffer zeroed, through each signing entry point. */
int test_wc_slhdsa_sign_refused_save_clears_sig(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(DEBUG_VECTOR_REGISTER_ACCESS) && defined(TEST_SLHDSA_DEFAULT_PARAM)
    SlhDsaKey key;
    WC_RNG rng;
    byte msg[32];
    byte* sig = NULL;
    word32 sigLen;
    word32 i;
    int which;
    int ret;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(msg, 0x5a, sizeof(msg));
    ExpectNotNull(sig = (byte*)XMALLOC(TEST_SLHDSA_DEFAULT_SIG_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    for (which = 0; (which < 3) && EXPECT_SUCCESS(); which++) {
        XMEMSET(sig, 0xa5, TEST_SLHDSA_DEFAULT_SIG_LEN);
        sigLen = TEST_SLHDSA_DEFAULT_SIG_LEN;
        WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(
            WC_NO_ERR_TRACE(WC_ACCEL_INHIBIT_E));
        if (which == 0) {
            ret = wc_SlhDsaKey_Sign(&key, NULL, 0, msg, sizeof(msg), sig,
                &sigLen, &rng);
        }
#ifndef NO_SHA256
        else if (which == 1) {
            ret = wc_SlhDsaKey_SignHash(&key, NULL, 0, msg, sizeof(msg),
                WC_HASH_TYPE_SHA256, sig, &sigLen, &rng);
        }
#endif
        else {
            ret = wc_SlhDsaKey_SignMsgDeterministic(&key, msg, sizeof(msg),
                sig, &sigLen);
        }
        WC_DEBUG_SET_VECTOR_REGISTERS_RETVAL(0);
        /* Only a build whose sign takes a save is refused here. */
        if (ret != 0) {
            for (i = 0; i < TEST_SLHDSA_DEFAULT_SIG_LEN; i++) {
                if (sig[i] != 0) {
                    break;
                }
            }
            ExpectIntEQ(i, TEST_SLHDSA_DEFAULT_SIG_LEN);
        }
    }

    wc_SlhDsaKey_Free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* With WOLFSSL_CHECK_SIG_FAULTS, a signature made with a corrupted SK.seed
 * does not verify and is cleared, through each signing entry point. */
int test_wc_slhdsa_sign_fault_check(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(WOLFSSL_CHECK_SIG_FAULTS) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SLHDSA) && defined(TEST_SLHDSA_DEFAULT_PARAM)
    static const enum SlhDsaParam params[] = {
        TEST_SLHDSA_DEFAULT_PARAM,
    #if defined(WOLFSSL_SLHDSA_SHA2) && defined(WOLFSSL_SLHDSA_PARAM_SHA2_128F)
        SLHDSA_SHA2_128F,
    #endif
    };
    SlhDsaKey key;
    WC_RNG rng;
    byte msg[32];
    byte* sig = NULL;
    word32 sigLen;
    word32 i;
    int p;
    int which;
    int ret;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(msg, 0x5a, sizeof(msg));
    ExpectNotNull(sig = (byte*)XMALLOC(WC_SLHDSA_MAX_SIG_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (p = 0; (p < (int)(sizeof(params) / sizeof(params[0]))) &&
            EXPECT_SUCCESS(); p++) {
        ExpectIntEQ(wc_SlhDsaKey_Init(&key, params[p], NULL, INVALID_DEVID),
            0);
        ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
        sigLen = WC_SLHDSA_MAX_SIG_LEN;
        ExpectIntEQ(wc_SlhDsaKey_Sign(&key, NULL, 0, msg, sizeof(msg), sig,
            &sigLen, &rng), 0);
        if (EXPECT_SUCCESS()) {
            key.sk[0] ^= 0x01;
        }

        for (which = 0; (which < 3) && EXPECT_SUCCESS(); which++) {
            XMEMSET(sig, 0xa5, WC_SLHDSA_MAX_SIG_LEN);
            sigLen = WC_SLHDSA_MAX_SIG_LEN;
            if (which == 0) {
                ret = wc_SlhDsaKey_Sign(&key, NULL, 0, msg, sizeof(msg), sig,
                    &sigLen, &rng);
            }
#ifndef NO_SHA256
            else if (which == 1) {
                ret = wc_SlhDsaKey_SignHash(&key, NULL, 0, msg, sizeof(msg),
                    WC_HASH_TYPE_SHA256, sig, &sigLen, &rng);
            }
#endif
            else {
                ret = wc_SlhDsaKey_SignMsgDeterministic(&key, msg,
                    sizeof(msg), sig, &sigLen);
            }
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(SIG_VERIFY_E));
            for (i = 0; i < (word32)wc_SlhDsaKey_SigSize(&key); i++) {
                if (sig[i] != 0) {
                    break;
                }
            }
            ExpectIntEQ(i, wc_SlhDsaKey_SigSize(&key));
        }
        wc_SlhDsaKey_Free(&key);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/*
 * Test verification for SLH-DSA.
 */
int test_wc_slhdsa_verify(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    SlhDsaKey key;
    WC_RNG rng;
    byte msg[64];
    byte* sig = NULL;
    word32 sigLen;
    byte ctx[10];

    sig = (byte*)XMALLOC(WC_SLHDSA_MAX_SIG_LEN, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(sig);

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(msg, 0xAA, sizeof(msg));
    XMEMSET(ctx, 0x01, sizeof(ctx));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), WC_NO_ERR_TRACE(MISSING_KEY));
#endif
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    /* Generate a signature. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);

    /* Test NULL parameter handling. */
    ExpectIntEQ(wc_SlhDsaKey_Verify(NULL, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), NULL, sizeof(msg),
        sig, sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        NULL, sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Test successful verification. */
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);

    /* Test verification with wrong message. */
    msg[0] ^= 0xFF;
    ExpectIntNE(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    msg[0] ^= 0xFF;

    /* Test verification with wrong context. */
    ctx[0] ^= 0xFF;
    ExpectIntNE(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ctx[0] ^= 0xFF;

    /* Test verification with corrupted signature. */
    sig[0] ^= 0xFF;
    ExpectIntNE(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    sig[0] ^= 0xFF;

    /* Test verification with NULL context (allowed, but must match signing). */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, NULL, 0, msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, NULL, 0, msg, sizeof(msg),
        sig, sigLen), 0);

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    /* A NULL message represents an empty message only when its size is 0. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), NULL, 1, sig,
        &sigLen, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), NULL, 0, sig,
        &sigLen, &rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), NULL, 0, sig,
        sigLen), 0);
#endif

    wc_SlhDsaKey_Free(&key);

    wc_FreeRng(&rng);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* WOLFSSL_HAVE_SLHDSA */
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
/* Number of single bit flips applied across one signature. */
#define TEST_SLHDSA_NEG_FLIPS   9

/* Verify has to reject a flipped signature bit, a changed message or context,
 * and an absent context. The inputs are restored before returning. */
static int slhdsa_verify_reject(SlhDsaKey* key, byte* ctx, byte ctxSz,
    byte* msg, word32 msgSz, byte* sig, word32 sigLen)
{
    EXPECT_DECLS;
    word32 off;
    int i;

    for (i = 0; (i < TEST_SLHDSA_NEG_FLIPS) && EXPECT_SUCCESS(); i++) {
        /* Evenly spaced, first and last byte included. */
        off = (word32)i * (sigLen - 1) / (TEST_SLHDSA_NEG_FLIPS - 1);
        sig[off] ^= 0x01;
        ExpectIntEQ(wc_SlhDsaKey_Verify(key, ctx, ctxSz, msg, msgSz, sig,
            sigLen), WC_NO_ERR_TRACE(SIG_VERIFY_E));
        sig[off] ^= 0x01;
    }

    msg[0] ^= 0x01;
    ExpectIntEQ(wc_SlhDsaKey_Verify(key, ctx, ctxSz, msg, msgSz, sig, sigLen),
        WC_NO_ERR_TRACE(SIG_VERIFY_E));
    msg[0] ^= 0x01;

    ctx[0] ^= 0x01;
    ExpectIntEQ(wc_SlhDsaKey_Verify(key, ctx, ctxSz, msg, msgSz, sig, sigLen),
        WC_NO_ERR_TRACE(SIG_VERIFY_E));
    ctx[0] ^= 0x01;

    ExpectIntEQ(wc_SlhDsaKey_Verify(key, NULL, 0, msg, msgSz, sig, sigLen),
        WC_NO_ERR_TRACE(SIG_VERIFY_E));
    ExpectIntEQ(wc_SlhDsaKey_Verify(key, ctx, ctxSz, msg, msgSz, sig, sigLen),
        0);

    return EXPECT_RESULT();
}
#endif /* WOLFSSL_HAVE_SLHDSA && !WOLFSSL_SLHDSA_VERIFY_ONLY */

/*
 * Test combined sign and verify for all parameter sets.
 */
int test_wc_slhdsa_sign_vfy(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    SlhDsaKey key;
    WC_RNG rng;
    byte msg[64];
    byte* sig = NULL;
    word32 sigLen;
    byte ctx[10];
#if defined(WOLFSSL_SLHDSA_SHA2) && defined(WOLFSSL_SLHDSA_PARAM_SHA2_128F)
    const byte zeroDigest[WC_SHA256_DIGEST_SIZE] = {0};
#endif

    sig = (byte*)XMALLOC(WC_SLHDSA_MAX_SIG_LEN, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(sig);

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(msg, 0xAA, sizeof(msg));
    XMEMSET(ctx, 0x01, sizeof(ctx));

    ExpectIntEQ(wc_InitRng(&rng), 0);

#ifdef WOLFSSL_SLHDSA_PARAM_128S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE128S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, WC_SLHDSA_SHAKE128S_SIG_LEN);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);

    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_128F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE128F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, WC_SLHDSA_SHAKE128F_SIG_LEN);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);

    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_192S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE192S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, (word32)wc_SlhDsaKey_SigSize(&key));
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);

    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_192F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE192F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, WC_SLHDSA_SHAKE192F_SIG_LEN);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);

    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_256S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE256S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, WC_SLHDSA_SHAKE256S_SIG_LEN);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);

    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_PARAM_256F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE256F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, WC_SLHDSA_SHAKE256F_SIG_LEN);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);

    wc_SlhDsaKey_Free(&key);
#endif

#ifdef WOLFSSL_SLHDSA_SHA2
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_128S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, WC_SLHDSA_SHA2_128S_SIG_LEN);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_128F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    ExpectBufEQ(key.sha2Digest, zeroDigest, sizeof(zeroDigest));
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectBufEQ(key.sha2Digest, zeroDigest, sizeof(zeroDigest));
    ExpectIntEQ(sigLen, WC_SLHDSA_SHA2_128F_SIG_LEN);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);
    wc_SlhDsaKey_Free(&key);
    ExpectBufEQ(key.sha2Digest, zeroDigest, sizeof(zeroDigest));
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_192S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, WC_SLHDSA_SHA2_192S_SIG_LEN);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_192F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, WC_SLHDSA_SHA2_192F_SIG_LEN);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_256S, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, WC_SLHDSA_SHA2_256S_SIG_LEN);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);
    wc_SlhDsaKey_Free(&key);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_256F, NULL, INVALID_DEVID),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, WC_SLHDSA_SHA2_256F_SIG_LEN);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    ExpectIntEQ(slhdsa_verify_reject(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg), sig, sigLen), TEST_SUCCESS);
    wc_SlhDsaKey_Free(&key);
#endif
#endif /* WOLFSSL_SLHDSA_SHA2 */

    wc_FreeRng(&rng);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* WOLFSSL_HAVE_SLHDSA */
    return EXPECT_RESULT();
}

/*
 * Test hash signing and verification for SLH-DSA.
 */
int test_wc_slhdsa_sign_hash(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    SlhDsaKey key;
    WC_RNG rng;
    /* 64 for the SHA-512 and SHAKE256 cases, plus one for the deliberate
     * too-long case. */
    byte hash[65];
    byte* sig = NULL;
    word32 sigLen;
    word32 expSigLen;
    byte ctx[10];

    sig = (byte*)XMALLOC(WC_SLHDSA_MAX_SIG_LEN, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(sig);

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(hash, 0xBB, sizeof(hash));
    XMEMSET(ctx, 0x01, sizeof(ctx));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    expSigLen = TEST_SLHDSA_DEFAULT_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    /* Test SignHash NULL parameter handling. Use the right digest length so
     * the NULL check trips before the length check. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignHash(NULL, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, &sigLen, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), NULL,
        TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, &sigLen, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, NULL, &sigLen, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, NULL, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, &sigLen, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* HashSLH-DSA must reject digest lengths that don't match hashType. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ - 1, TEST_SLHDSA_PH, sig, &sigLen, &rng),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ + 1, TEST_SLHDSA_PH, sig, &sigLen, &rng),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
    /* Generate a real signature first so VerifyHash gets to its length check
     * rather than failing on signature size. */
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, &sigLen, &rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ - 1, TEST_SLHDSA_PH, sig, sigLen),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ + 1, TEST_SLHDSA_PH, sig, sigLen),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
    /* Verify rejects the no-pre-hash sentinel too. Done while sigLen is
     * still a real length, or the length check fires first and hides it. */
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ, WC_HASH_TYPE_NONE, sig, sigLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* WC_HASH_TYPE_NONE means "no pre-hash", so it is never valid here. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ, WC_HASH_TYPE_NONE, sig, &sigLen, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Round trip with the parameter set's own pre-hash. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, &sigLen, &rng), 0);
    ExpectIntEQ(sigLen, expSigLen);
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, sigLen), 0);

    /* Test VerifyHash NULL parameter handling. */
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(NULL, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ,
        TEST_SLHDSA_PH, sig, sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), NULL,
        TEST_SLHDSA_PH_SZ,
        TEST_SLHDSA_PH, sig, sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ,
        TEST_SLHDSA_PH, NULL, sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Test VerifyHash with wrong hash. */
    hash[0] ^= 0xFF;
    ExpectIntNE(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, sigLen), 0);
    hash[0] ^= 0xFF;

    /* Test SignHashDeterministic. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignHashDeterministic(NULL, ctx, sizeof(ctx),
        hash, TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, &sigLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Same error as SignHash and VerifyHash for the no-pre-hash sentinel. */
    ExpectIntEQ(wc_SlhDsaKey_SignHashDeterministic(&key, ctx, sizeof(ctx),
        hash, TEST_SLHDSA_PH_SZ, WC_HASH_TYPE_NONE, sig, &sigLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SignHashDeterministic(&key, ctx, sizeof(ctx),
        hash, TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, &sigLen), 0);
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash,
        TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, sigLen), 0);

    /* Test SignHashWithRandom. */
    {
        byte addRnd[WC_SLHDSA_MAX_SEED];
        XMEMSET(addRnd, 0x55, sizeof(addRnd));

        sigLen = WC_SLHDSA_MAX_SIG_LEN;
        ExpectIntEQ(wc_SlhDsaKey_SignHashWithRandom(NULL, ctx, sizeof(ctx),
            hash, TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, &sigLen, addRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SlhDsaKey_SignHashWithRandom(&key, ctx, sizeof(ctx),
            hash, TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, &sigLen, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SlhDsaKey_SignHashWithRandom(&key, ctx, sizeof(ctx),
            hash, TEST_SLHDSA_PH_SZ, WC_HASH_TYPE_NONE, sig, &sigLen, addRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SlhDsaKey_SignHashWithRandom(&key, ctx, sizeof(ctx),
            hash, TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, &sigLen, addRnd),
            SEED_OK);
        ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash,
            TEST_SLHDSA_PH_SZ, TEST_SLHDSA_PH, sig, sigLen), 0);
    }

#ifdef WOLFSSL_SHA512
    /* SHA-512 round-trip exercises a 64-byte digest path. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash, 64,
        WC_HASH_TYPE_SHA512, sig, &sigLen, &rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash, 64,
        WC_HASH_TYPE_SHA512, sig, sigLen), 0);
    /* SHA-512 must also reject the wrong digest length. */
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash, 32,
        WC_HASH_TYPE_SHA512, sig, &sigLen, &rng),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
#endif

#if defined(WOLFSSL_SHAKE128) && defined(TEST_SLHDSA_DEFAULT_CAT1)
    /* SHAKE128 digest is fixed at 256 bits, and is category 1 only. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash, 32,
        WC_HASH_TYPE_SHAKE128, sig, &sigLen, &rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash, 32,
        WC_HASH_TYPE_SHAKE128, sig, sigLen), 0);
    /* SignHash and VerifyHash both reject mismatched digest length. */
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash, 64,
        WC_HASH_TYPE_SHAKE128, sig, &sigLen, &rng),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash, 64,
        WC_HASH_TYPE_SHAKE128, sig, sigLen),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
#endif

#ifdef WOLFSSL_SHAKE256
    /* SHAKE256 PHM is fixed at 512 bits per FIPS 205 Section 10.2.2. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash, 64,
        WC_HASH_TYPE_SHAKE256, sig, &sigLen, &rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash, 64,
        WC_HASH_TYPE_SHAKE256, sig, sigLen), 0);
    /* SignHash and VerifyHash both reject mismatched digest length. */
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, sizeof(ctx), hash, 32,
        WC_HASH_TYPE_SHAKE256, sig, &sigLen, &rng),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, sizeof(ctx), hash, 32,
        WC_HASH_TYPE_SHAKE256, sig, sigLen),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
#endif

    wc_SlhDsaKey_Free(&key);

    wc_FreeRng(&rng);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* WOLFSSL_HAVE_SLHDSA */
    return EXPECT_RESULT();
}

/*
 * Test the FIPS 205 internal interface (M' supplied directly) for SLH-DSA.
 * Covers wc_SlhDsaKey_SignMsgDeterministic, wc_SlhDsaKey_SignMsgWithRandom,
 * and wc_SlhDsaKey_VerifyMsg, plus a HashSLH-DSA equivalence cross-check
 * that proves an externally-built M' matches the SignHash/VerifyHash path.
 */
int test_wc_slhdsa_sign_msg(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    !defined(NO_SHA256)
    SlhDsaKey key;
    WC_RNG rng;
    byte mprime[64];
    byte* sig = NULL;
    word32 sigLen;
    byte addRnd[WC_SLHDSA_MAX_SEED];

    sig = (byte*)XMALLOC(WC_SLHDSA_MAX_SIG_LEN, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(sig);

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(mprime, 0xAA, sizeof(mprime));
    XMEMSET(addRnd, 0x55, sizeof(addRnd));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    /* SignMsgDeterministic NULL-arg checks. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignMsgDeterministic(NULL, mprime, sizeof(mprime),
        sig, &sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SignMsgDeterministic(&key, NULL, sizeof(mprime),
        sig, &sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SignMsgDeterministic(&key, mprime, sizeof(mprime),
        NULL, &sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SignMsgDeterministic(&key, mprime, sizeof(mprime),
        sig, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* SignMsgDeterministic must reject sigSz smaller than params->sigLen. */
    sigLen = 1;
    ExpectIntEQ(wc_SlhDsaKey_SignMsgDeterministic(&key, mprime,
        sizeof(mprime), sig, &sigLen), WC_NO_ERR_TRACE(BAD_LENGTH_E));

    /* Round-trip: Deterministic. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignMsgDeterministic(&key, mprime,
        sizeof(mprime), sig, &sigLen), 0);
    ExpectIntEQ(wc_SlhDsaKey_VerifyMsg(&key, mprime, sizeof(mprime), sig,
        sigLen), 0);

    /* SignMsgWithRandom NULL-arg checks. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignMsgWithRandom(NULL, mprime, sizeof(mprime),
        sig, &sigLen, addRnd), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SignMsgWithRandom(&key, mprime, sizeof(mprime),
        sig, &sigLen, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* SignMsgWithRandom must reject sigSz smaller than params->sigLen. */
    sigLen = 1;
    ExpectIntEQ(wc_SlhDsaKey_SignMsgWithRandom(&key, mprime, sizeof(mprime),
        sig, &sigLen, addRnd), WC_NO_ERR_TRACE(BAD_LENGTH_E));

    /* Round-trip: WithRandom. Reset sigLen explicitly so the test doesn't
     * silently rely on the previous call having set it to params->sigLen. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignMsgWithRandom(&key, mprime, sizeof(mprime),
        sig, &sigLen, addRnd), SEED_OK);
    ExpectIntEQ(wc_SlhDsaKey_VerifyMsg(&key, mprime, sizeof(mprime), sig,
        sigLen), 0);

    /* VerifyMsg NULL-arg checks. */
    ExpectIntEQ(wc_SlhDsaKey_VerifyMsg(NULL, mprime, sizeof(mprime), sig,
        sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_VerifyMsg(&key, NULL, sizeof(mprime), sig,
        sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_VerifyMsg(&key, mprime, sizeof(mprime), NULL,
        sigLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Equivalence cross-check: build M' = 0x01 || ctxSz || OID || digest
     * externally, sign it via SignMsgDeterministic, and verify via VerifyHash
     * with the same digest. Both paths must agree. The OID must match the
     * pre-hash the parameter set allows. */
    {
        /* FIPS 205 Algorithm 23 OID for TEST_SLHDSA_PH. */
        static const byte ph_oid[] = {
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x02, TEST_SLHDSA_PH_OID
        };
        static const byte orig[] = "Hello World!";
        byte digest[TEST_SLHDSA_PH_SZ];
        byte built_mprime[2 + sizeof(ph_oid) + TEST_SLHDSA_PH_SZ];
        word32 idx = 0;
        word32 sigLen2;

        ExpectIntEQ(TEST_SLHDSA_PH_HASH(orig, (word32)sizeof(orig) - 1,
            digest), 0);

        built_mprime[idx++] = 0x01;        /* HashSLH-DSA domain separator */
        built_mprime[idx++] = 0;           /* ctxSz = 0 */
        XMEMCPY(built_mprime + idx, ph_oid, sizeof(ph_oid));
        idx += (word32)sizeof(ph_oid);
        XMEMCPY(built_mprime + idx, digest, sizeof(digest));
        idx += (word32)sizeof(digest);

        sigLen = WC_SLHDSA_MAX_SIG_LEN;
        ExpectIntEQ(wc_SlhDsaKey_SignMsgDeterministic(&key, built_mprime,
            idx, sig, &sigLen), 0);

        /* The same signature must verify via the HashSLH-DSA external API. */
        ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, NULL, 0, digest,
            sizeof(digest), TEST_SLHDSA_PH, sig, sigLen), 0);

        /* And the deterministic HashSLH-DSA path must produce the SAME
         * signature bytes (this is the strongest interop check). */
        sigLen2 = WC_SLHDSA_MAX_SIG_LEN;
        {
            byte* sig2 = (byte*)XMALLOC(WC_SLHDSA_MAX_SIG_LEN, NULL,
                DYNAMIC_TYPE_TMP_BUFFER);
            ExpectNotNull(sig2);
            ExpectIntEQ(wc_SlhDsaKey_SignHashDeterministic(&key, NULL, 0,
                digest, sizeof(digest), TEST_SLHDSA_PH, sig2,
                &sigLen2), 0);
            ExpectIntEQ(sigLen2, sigLen);
            ExpectIntEQ(XMEMCMP(sig2, sig, sigLen), 0);
            XFREE(sig2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }

    wc_SlhDsaKey_Free(&key);
    wc_FreeRng(&rng);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/*
 * Cross-check that the signing randomness and the externally built M' reach
 * the signer unchanged. Under WOLF_CRYPTO_CB_ONLY_SLHDSA every call below
 * runs on the registered device, so this is what catches a callback that
 * drops addRnd or mishandles the internal interface: a device that quietly
 * substituted its own randomness would still produce a signature that
 * verifies, and every round-trip test would still pass.
 *
 * M' for a pure signature is toByte(0,1) || toByte(|ctx|,1) || ctx || M
 * (FIPS 205 Algorithm 22 Step 8), so signing that M' through the internal
 * interface must reproduce the external signature byte for byte.
 */
int test_wc_slhdsa_sign_addrnd(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    SlhDsaKey key;
    byte  seed[3 * WC_SLHDSA_MAX_SEED];
    byte  addRnd[WC_SLHDSA_MAX_SEED];
    byte  mprime[2 + 4 + 12];
    const byte ctx[4] = { 'c', 't', 'x', '!' };
    const byte msg[] = "hello slhdsa";
    byte* sigExt = NULL;
    byte* sigInt = NULL;
    word32 sigExtLen;
    word32 sigIntLen;
    word32 n = (word32)TEST_SLHDSA_DEFAULT_SEED_LEN;
    word32 idx = 0;

    sigExt = (byte*)XMALLOC(WC_SLHDSA_MAX_SIG_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    sigInt = (byte*)XMALLOC(WC_SLHDSA_MAX_SIG_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(sigExt);
    ExpectNotNull(sigInt);

    XMEMSET(seed, 0x2B, sizeof(seed));
    XMEMSET(addRnd, 0x55, sizeof(addRnd));

    /* M' = 0x00 || ctxSz || ctx || msg */
    mprime[idx++] = 0x00;
    mprime[idx++] = (byte)sizeof(ctx);
    XMEMCPY(mprime + idx, ctx, sizeof(ctx));
    idx += (word32)sizeof(ctx);
    XMEMCPY(mprime + idx, msg, sizeof(msg) - 1);
    idx += (word32)sizeof(msg) - 1;

    /* A seeded key so the whole test is reproducible. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, seed, n, seed + n, n,
        seed + 2 * n, n), SEED_OK);

    /* Deterministic: addRnd is PK.seed on both paths, so the two signatures
     * must be identical. */
    sigExtLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignDeterministic(&key, ctx, (byte)sizeof(ctx),
        msg, (word32)sizeof(msg) - 1, sigExt, &sigExtLen), 0);
    sigIntLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignMsgDeterministic(&key, mprime, idx, sigInt,
        &sigIntLen), 0);
    ExpectIntEQ(sigIntLen, sigExtLen);
    ExpectBufEQ(sigInt, sigExt, sigExtLen);

    /* Both must verify through their own interface. */
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg) - 1, sigExt, sigExtLen), 0);
    ExpectIntEQ(wc_SlhDsaKey_VerifyMsg(&key, mprime, idx, sigInt, sigIntLen),
        0);

    /* A different addRnd must change the signature. This is what proves the
     * value is honoured rather than replaced with fresh randomness. */
    sigIntLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg) - 1, sigInt, &sigIntLen, addRnd), SEED_OK);
    ExpectIntEQ(sigIntLen, sigExtLen);
    ExpectIntNE(XMEMCMP(sigInt, sigExt, sigExtLen), 0);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg) - 1, sigInt, sigIntLen), 0);

    /* The same explicit addRnd on the internal interface reproduces it. */
    sigExtLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignMsgWithRandom(&key, mprime, idx, sigExt,
        &sigExtLen, addRnd), SEED_OK);
    ExpectIntEQ(sigExtLen, sigIntLen);
    ExpectBufEQ(sigExt, sigInt, sigIntLen);

    wc_SlhDsaKey_Free(&key);
    XFREE(sigExt, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(sigInt, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* A key that lives on a device carries only a device id: no key material is
 * imported and none of its flags are set. Every operation has to reach the
 * callback rather than stop at the host side "do we hold a key" check.
 *
 * The pre-hash calls use a digest algorithm the host never approves, which
 * likewise must not keep the device from a pre-hash it does support. */
#if defined(WOLFSSL_HAVE_SLHDSA) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    #define TEST_SLHDSA_DEV_ONLY
    #define TEST_SLHDSA_DEV_ONLY_DEVID 0x51484431
#endif

#ifdef TEST_SLHDSA_DEV_ONLY
/* Stands in for a device holding the whole key. Counts what it was asked to
 * do so the test can tell a dispatched operation from a skipped one. */
static int slhdsa_dev_only_cb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    int* calls = (int*)ctx;

    (void)devIdArg;

    if ((info == NULL) || (info->algo_type != WC_ALGO_TYPE_PK)) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    switch (info->pk.type) {
    case WC_PK_TYPE_PQC_SIG_SIGN:
    case WC_PK_TYPE_PQC_SIG_SIGN_MSG:
        if (info->pk.pqc_sign.type != WC_PQC_SIG_TYPE_SLHDSA) {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
        break;
    case WC_PK_TYPE_PQC_SIG_VERIFY:
    case WC_PK_TYPE_PQC_SIG_VERIFY_MSG:
        if (info->pk.pqc_verify.type != WC_PQC_SIG_TYPE_SLHDSA) {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
        *info->pk.pqc_verify.res = 1;
        break;
    case WC_PK_TYPE_PQC_SIG_CHECK_PRIV_KEY:
        if (info->pk.pqc_sig_check.type != WC_PQC_SIG_TYPE_SLHDSA) {
            return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
        }
        break;
    default:
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    if (calls != NULL) {
        (*calls)++;
    }
    return 0;
}
#endif /* TEST_SLHDSA_DEV_ONLY */

int test_wc_slhdsa_dev_only_key(void)
{
    EXPECT_DECLS;
#ifdef TEST_SLHDSA_DEV_ONLY
    SlhDsaKey key;
    WC_RNG rng;
    byte  addRnd[WC_SLHDSA_MAX_SEED];
    byte  hash[32];
    const byte ctx[3] = { 'd', 'e', 'v' };
    const byte msg[] = "device held key";
    byte* sig = NULL;
    word32 sigLen;
    int calls = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(addRnd, 0x7C, sizeof(addRnd));
    XMEMSET(hash, 0x3D, sizeof(hash));

    sig = (byte*)XMALLOC(TEST_SLHDSA_DEFAULT_SIG_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(sig);

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_SLHDSA_DEV_ONLY_DEVID,
        slhdsa_dev_only_cb, &calls), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* No import and no key generation: the key holds a device id and nothing
     * else. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        TEST_SLHDSA_DEV_ONLY_DEVID), 0);

    sigLen = TEST_SLHDSA_DEFAULT_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg) - 1, sig, &sigLen, &rng), 0);
    ExpectIntEQ(calls, 1);

    sigLen = TEST_SLHDSA_DEFAULT_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg) - 1, sig, &sigLen, addRnd), SEED_OK);
    ExpectIntEQ(calls, 2);

    sigLen = TEST_SLHDSA_DEFAULT_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignMsgWithRandom(&key, msg,
        (word32)sizeof(msg) - 1, sig, &sigLen, addRnd), SEED_OK);
    ExpectIntEQ(calls, 3);

    /* MD5 is not an approved SLH-DSA pre-hash, so the host would reject it.
     * The device decides instead. */
    sigLen = TEST_SLHDSA_DEFAULT_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, ctx, (byte)sizeof(ctx), hash,
        (word32)sizeof(hash), WC_HASH_TYPE_MD5, sig, &sigLen, &rng), 0);
    ExpectIntEQ(calls, 4);

    sigLen = TEST_SLHDSA_DEFAULT_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_SignHashWithRandom(&key, ctx, (byte)sizeof(ctx),
        hash, (word32)sizeof(hash), WC_HASH_TYPE_MD5, sig, &sigLen, addRnd),
        SEED_OK);
    ExpectIntEQ(calls, 5);

    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, (byte)sizeof(ctx), msg,
        (word32)sizeof(msg) - 1, sig, TEST_SLHDSA_DEFAULT_SIG_LEN), 0);
    ExpectIntEQ(calls, 6);

    ExpectIntEQ(wc_SlhDsaKey_VerifyMsg(&key, msg, (word32)sizeof(msg) - 1, sig,
        TEST_SLHDSA_DEFAULT_SIG_LEN), 0);
    ExpectIntEQ(calls, 7);

    ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, ctx, (byte)sizeof(ctx), hash,
        (word32)sizeof(hash), WC_HASH_TYPE_MD5, sig,
        TEST_SLHDSA_DEFAULT_SIG_LEN), 0);
    ExpectIntEQ(calls, 8);

    ExpectIntEQ(wc_SlhDsaKey_CheckKey(&key), 0);
    ExpectIntEQ(calls, 9);

    wc_SlhDsaKey_Free(&key);
    wc_FreeRng(&rng);
    wc_CryptoCb_UnRegisterDevice(TEST_SLHDSA_DEV_ONLY_DEVID);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* TEST_SLHDSA_DEV_ONLY */
    return EXPECT_RESULT();
}

#ifdef TEST_SLHDSA_DEV_ONLY
    #undef TEST_SLHDSA_DEV_ONLY
    #undef TEST_SLHDSA_DEV_ONLY_DEVID
#endif

/*
 * Test export and import for SLH-DSA keys.
 */
int test_wc_slhdsa_export_import(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    SlhDsaKey key;
    SlhDsaKey key2;
    WC_RNG rng;
    byte* privKey = NULL;
    byte* pubKey = NULL;
    word32 privKeyLen;
    word32 expPrivKeyLen;
    word32 pubKeyLen;
    word32 expPubKeyLen;
    byte msg[64];
    byte* sig = NULL;
    word32 sigLen;
    byte ctx[10];

    privKey = (byte*)XMALLOC(WC_SLHDSA_MAX_PRIV_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(privKey);
    pubKey = (byte*)XMALLOC(WC_SLHDSA_MAX_PUB_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(pubKey);
    sig = (byte*)XMALLOC(WC_SLHDSA_MAX_SIG_LEN, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(sig);

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(msg, 0xAA, sizeof(msg));
    XMEMSET(ctx, 0x01, sizeof(ctx));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Test NULL parameter handling for export functions. */
    privKeyLen = WC_SLHDSA_MAX_PRIV_LEN;
    pubKeyLen = WC_SLHDSA_MAX_PUB_LEN;
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(NULL, privKey, &privKeyLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(NULL, pubKey, &pubKeyLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Test NULL parameter handling for import functions. */
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(NULL, privKey, privKeyLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(NULL, pubKey, pubKeyLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    expPrivKeyLen = TEST_SLHDSA_DEFAULT_PRIV_LEN;
    expPubKeyLen = TEST_SLHDSA_DEFAULT_PUB_LEN;
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    /* Test export with NULL buffer. */
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(&key, NULL, &privKeyLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(&key, privKey, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&key, NULL, &pubKeyLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&key, pubKey, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Test export with buffer too small. */
    privKeyLen = 10;
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(&key, privKey, &privKeyLen),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
    pubKeyLen = 10;
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&key, pubKey, &pubKeyLen),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));

    /* Test successful export. */
    privKeyLen = WC_SLHDSA_MAX_PRIV_LEN;
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(&key, privKey, &privKeyLen), 0);
    ExpectIntEQ(privKeyLen, expPrivKeyLen);

    pubKeyLen = WC_SLHDSA_MAX_PUB_LEN;
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&key, pubKey, &pubKeyLen), 0);
    ExpectIntEQ(pubKeyLen, expPubKeyLen);

    /* Sign with original key. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);

    /* Test import into new key and verify. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&key2, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);

    /* Test import with NULL data. */
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key2, NULL, privKeyLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(&key2, NULL, pubKeyLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Test import with wrong size. */
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key2, privKey, 10),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(&key2, pubKey, 10),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));

    /* Test successful import of public key only. */
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(&key2, pubKey, pubKeyLen), 0);
    /* Verify with imported public key. */
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key2, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);
    wc_SlhDsaKey_Free(&key2);

    /* Test import of private key. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&key2, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key2, privKey, privKeyLen), 0);
    /* Exact and partial aliasing of a replacement encoding must survive the
     * old-key wipe. The fixed key storage has room for the shifted input. */
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key2, key2.sk, privKeyLen), 0);
    ExpectBufEQ(key2.sk, privKey, privKeyLen);
    if (privKeyLen < sizeof(key2.sk)) {
        XMEMMOVE(key2.sk + 1, key2.sk, privKeyLen);
        ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key2, key2.sk + 1, privKeyLen),
            0);
        ExpectBufEQ(key2.sk, privKey, privKeyLen);
    }
    /* Validation errors leave the existing key usable. */
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key2, privKey, privKeyLen - 1),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
    ExpectBufEQ(key2.sk, privKey, privKeyLen);
    /* Sign with imported key. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&key2, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, &sigLen, &rng), 0);
    /* Verify with original key. */
    ExpectIntEQ(wc_SlhDsaKey_Verify(&key, ctx, sizeof(ctx), msg, sizeof(msg),
        sig, sigLen), 0);

    wc_SlhDsaKey_Free(&key2);
    wc_SlhDsaKey_Free(&key);

    wc_FreeRng(&rng);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(pubKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(privKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* WOLFSSL_HAVE_SLHDSA */
    return EXPECT_RESULT();
}

/*
 * Test key check for SLH-DSA.
 */
int test_wc_slhdsa_check_key(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    SlhDsaKey key;
    WC_RNG rng;
    byte* privKey = NULL;
    byte* pubKey = NULL;
    word32 privKeyLen;
    word32 pubKeyLen;

    privKey = (byte*)XMALLOC(WC_SLHDSA_MAX_PRIV_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(privKey);
    pubKey = (byte*)XMALLOC(WC_SLHDSA_MAX_PUB_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(pubKey);

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Test NULL parameter handling. */
    ExpectIntEQ(wc_SlhDsaKey_CheckKey(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);

    /* Test check of valid key. */
    ExpectIntEQ(wc_SlhDsaKey_CheckKey(&key), 0);

    /* Export keys. */
    privKeyLen = WC_SLHDSA_MAX_PRIV_LEN;
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(&key, privKey, &privKeyLen), 0);
    pubKeyLen = WC_SLHDSA_MAX_PUB_LEN;
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&key, pubKey, &pubKeyLen), 0);

    wc_SlhDsaKey_Free(&key);

    /* Test check with only public key imported - requires private key. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(&key, pubKey, pubKeyLen), 0);
    /* CheckKey requires a private key to validate. */
    ExpectIntEQ(wc_SlhDsaKey_CheckKey(&key), WC_NO_ERR_TRACE(MISSING_KEY));
    wc_SlhDsaKey_Free(&key);

    /* Test check with only private key imported. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key, privKey, privKeyLen), 0);
    ExpectIntEQ(wc_SlhDsaKey_CheckKey(&key), 0);
    wc_SlhDsaKey_Free(&key);

    /* Test check with both keys imported. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(&key, pubKey, pubKeyLen), 0);
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key, privKey, privKeyLen), 0);
    ExpectIntEQ(wc_SlhDsaKey_CheckKey(&key), 0);

    key.sk[0] ^= 0x01;
    ExpectIntEQ(wc_SlhDsaKey_CheckKey(&key),
        WC_NO_ERR_TRACE(WC_KEY_MISMATCH_E));
    wc_SlhDsaKey_Free(&key);

    /* Regression: Private-then-Public order. ImportPrivate sets
     * flags = WC_SLHDSA_FLAG_BOTH_KEYS; if ImportPublic clobbered flags
     * with `=` instead of `|=`, the FLAG_PRIVATE bit would be dropped and
     * CheckKey would return MISSING_KEY. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key, privKey, privKeyLen), 0);
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(&key, pubKey, pubKeyLen), 0);
    ExpectIntEQ(wc_SlhDsaKey_CheckKey(&key), 0);
    wc_SlhDsaKey_Free(&key);

    wc_FreeRng(&rng);
    XFREE(pubKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(privKey, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif /* WOLFSSL_HAVE_SLHDSA */
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(WC_ENABLE_ASYM_KEY_EXPORT)
/* Round-trip a single SLH-DSA parameter set through the DER codec:
 * generate -> KeyToDer -> PrivateKeyDecode -> sign/verify round-trip.
 * Also tests PublicKeyToDer -> PublicKeyDecode, and that the decode
 * correctly auto-detects the parameter set from the OID. */
static int slhdsa_der_roundtrip_one(enum SlhDsaParam param)
{
    EXPECT_DECLS;
    SlhDsaKey keyGen;
    SlhDsaKey keyPriv;
    SlhDsaKey keyPub;
    WC_RNG rng;
    byte* derBuf = NULL;
    byte* sig = NULL;
    const word32 derBufSz = 16 * 1024;
    word32 derLen = 0; /* initialize to suppress false -Wmaybe-uninitialized */
    word32 idx;
    word32 sigLen;
    enum SlhDsaParam placeholder = param;
    static const byte msg[] = "SLH-DSA DER round-trip";
    static const enum SlhDsaParam candidates[] = {
        SLHDSA_SHAKE256S, SLHDSA_SHAKE128F, SLHDSA_SHAKE192S,
        SLHDSA_SHAKE192F, SLHDSA_SHAKE256F, SLHDSA_SHAKE128S,
    #ifdef WOLFSSL_SLHDSA_SHA2
        SLHDSA_SHA2_128S, SLHDSA_SHA2_128F, SLHDSA_SHA2_192S,
        SLHDSA_SHA2_192F, SLHDSA_SHA2_256S, SLHDSA_SHA2_256F,
    #endif
    };
    size_t cIdx;

    /* Pick a placeholder different from the encoded param so a regression
     * that disables OID auto-detection would fail the post-decode equality
     * check. Walk the candidate list and probe each via wc_SlhDsaKey_Init;
     * the first one that initialises successfully (i.e. is compiled in) is
     * used. Falls back to the encoded param if no other variant is
     * available, in which case the test reduces to a smoke check. */
    for (cIdx = 0; cIdx < sizeof(candidates)/sizeof(candidates[0]); cIdx++) {
        SlhDsaKey probe;
        if (candidates[cIdx] == param) {
            continue;
        }
        XMEMSET(&probe, 0, sizeof(probe));
        if (wc_SlhDsaKey_Init(&probe, candidates[cIdx], NULL,
                              INVALID_DEVID) == 0) {
            placeholder = candidates[cIdx];
            wc_SlhDsaKey_Free(&probe);
            break;
        }
    }

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&keyGen, 0, sizeof(keyGen));
    XMEMSET(&keyPriv, 0, sizeof(keyPriv));
    XMEMSET(&keyPub, 0, sizeof(keyPub));

    derBuf = (byte*)XMALLOC(derBufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(derBuf);
    sig = (byte*)XMALLOC(WC_SLHDSA_MAX_SIG_LEN, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(sig);

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_Init(&keyGen, param, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&keyGen, &rng), 0);

    /* Size-query contract: passing output=NULL returns the encoded size
     * without touching the buffer. The real encode below must produce
     * exactly this many bytes -- a size-query regression (e.g. forgetting
     * to add verSz) would surface here as a mismatch. */
    {
        int querySize;
        ExpectIntGT(querySize = wc_SlhDsaKey_KeyToDer(&keyGen, NULL, 0), 0);
        ExpectIntGT(derLen = (word32)wc_SlhDsaKey_KeyToDer(&keyGen, derBuf,
            derBufSz), 0);
        ExpectIntEQ((int)derLen, querySize);

        /* BUFFER_E contract: too-small buffer is rejected without writing
         * anything past the limit. Pass inLen = querySize - 1 so the
         * length check fails for any encoding. */
        ExpectIntEQ(wc_SlhDsaKey_KeyToDer(&keyGen, derBuf,
            (word32)(querySize - 1)), WC_NO_ERR_TRACE(BUFFER_E));

        /* PrivateKeyToDer is an RFC 9909 alias of KeyToDer; sizes must
         * match and BUFFER_E must propagate. */
        ExpectIntEQ(wc_SlhDsaKey_PrivateKeyToDer(&keyGen, NULL, 0), querySize);
        ExpectIntEQ(wc_SlhDsaKey_PrivateKeyToDer(&keyGen, derBuf,
            (word32)(querySize - 1)), WC_NO_ERR_TRACE(BUFFER_E));
    }

    /* Decode into a fresh key.  The decode must auto-detect the real
     * parameter set from the OID embedded in the DER encoding. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&keyPriv, placeholder, NULL, INVALID_DEVID),
        0);
    idx = 0;
    ExpectIntEQ(wc_SlhDsaKey_PrivateKeyDecode(derBuf, &idx, &keyPriv, derLen),
        0);
    /* Verify the decoded key reports the ORIGINAL parameter set. */
    if (keyPriv.params != NULL) {
        ExpectIntEQ((int)keyPriv.params->param, (int)param);
    }
    /* Byte-level equivalence check: re-encode the decoded private key
     * and compare against the original DER. This catches a regression
     * even in single-variant builds where placeholder == param made the
     * params equality test above tautological -- if the decoder ignored
     * the OID and kept stale state, the bytes won't match. */
    {
        byte* roundBuf = (byte*)XMALLOC(derBufSz, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
        word32 roundLen;
        ExpectNotNull(roundBuf);
        ExpectIntGT(roundLen = (word32)wc_SlhDsaKey_KeyToDer(&keyPriv,
            roundBuf, derBufSz), 0);
        ExpectIntEQ((int)roundLen, (int)derLen);
        if (roundBuf != NULL) {
            ExpectIntEQ(XMEMCMP(roundBuf, derBuf, roundLen), 0);
        }
        XFREE(roundBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

    /* Sign with the decoded private key and verify with the originally
     * generated key. This proves the decoded key material is correct. */
    sigLen = WC_SLHDSA_MAX_SIG_LEN;
    ExpectIntEQ(wc_SlhDsaKey_Sign(&keyPriv, NULL, 0, msg, (word32)sizeof(msg),
        sig, &sigLen, &rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_Verify(&keyGen, NULL, 0, msg, (word32)sizeof(msg),
        sig, sigLen), 0);

    /* Also test PrivateKeyToDer -> PrivateKeyDecode round-trip. */
    {
        SlhDsaKey keyPriv2;
        word32 derLen2;
        word32 idx2 = 0;
        XMEMSET(&keyPriv2, 0, sizeof(keyPriv2));
        ExpectIntGT(derLen2 = (word32)wc_SlhDsaKey_PrivateKeyToDer(&keyGen,
            derBuf, derBufSz), 0);
        ExpectIntEQ(wc_SlhDsaKey_Init(&keyPriv2, placeholder, NULL,
            INVALID_DEVID), 0);
        ExpectIntEQ(wc_SlhDsaKey_PrivateKeyDecode(derBuf, &idx2, &keyPriv2,
            derLen2), 0);
        /* Verify the PrivateKeyToDer output matches KeyToDer. */
        sigLen = WC_SLHDSA_MAX_SIG_LEN;
        ExpectIntEQ(wc_SlhDsaKey_Sign(&keyPriv2, NULL, 0, msg,
            (word32)sizeof(msg), sig, &sigLen, &rng), 0);
        ExpectIntEQ(wc_SlhDsaKey_Verify(&keyGen, NULL, 0, msg,
            (word32)sizeof(msg), sig, sigLen), 0);
        wc_SlhDsaKey_Free(&keyPriv2);
    }

    /* PKCS#8 v2 (RFC 5958) acceptance: the decoder explicitly allows
     * version=0 or version=1. The encoder only ever writes version=0,
     * so without a targeted check the v=1 branch would never fire and a
     * regression that rejected v2 wrappers (legal RFC 5958 OneAsymmetricKey
     * input from external tools) would slip through. Walk past the outer
     * SEQUENCE header (which uses short or long-form length depending on
     * the parameter set's encoded size) to land on the INTEGER version
     * field, then flip its value from 0 to 1. */
    {
        SlhDsaKey keyPrivV2;
        word32 idxV2 = 0;
        word32 verPos;
        byte saved;

        XMEMSET(&keyPrivV2, 0, sizeof(keyPrivV2));
        ExpectIntGT((int)derLen, 5);
        ExpectIntEQ((int)derBuf[0], 0x30); /* outer SEQUENCE tag */
        if ((derBuf[1] & 0x80) == 0) {
            verPos = 2;                       /* short-form length */
        }
        else {
            verPos = 2 + (derBuf[1] & 0x7F);  /* long-form length */
        }
        ExpectIntLT((int)verPos + 3, (int)derLen);
        ExpectIntEQ((int)derBuf[verPos], 0x02);     /* INTEGER tag */
        ExpectIntEQ((int)derBuf[verPos + 1], 0x01); /* INTEGER length */
        ExpectIntEQ((int)derBuf[verPos + 2], 0x00); /* v0 baseline */
        saved = derBuf[verPos + 2];
        derBuf[verPos + 2] = 0x01;

        ExpectIntEQ(wc_SlhDsaKey_Init(&keyPrivV2, placeholder, NULL,
            INVALID_DEVID), 0);
        ExpectIntEQ(wc_SlhDsaKey_PrivateKeyDecode(derBuf, &idxV2, &keyPrivV2,
            derLen), 0);
        if (keyPrivV2.params != NULL) {
            ExpectIntEQ((int)keyPrivV2.params->param, (int)param);
        }
        /* Confirm the v2-decoded private material is functionally
         * identical: a signature it produces verifies under keyGen. */
        sigLen = WC_SLHDSA_MAX_SIG_LEN;
        ExpectIntEQ(wc_SlhDsaKey_Sign(&keyPrivV2, NULL, 0, msg,
            (word32)sizeof(msg), sig, &sigLen, &rng), 0);
        ExpectIntEQ(wc_SlhDsaKey_Verify(&keyGen, NULL, 0, msg,
            (word32)sizeof(msg), sig, sigLen), 0);
        derBuf[verPos + 2] = saved;
        wc_SlhDsaKey_Free(&keyPrivV2);
    }

    /* Now round-trip the public key alone, with size-query and BUFFER_E
     * contract checks for both withAlg modes. */
    {
        int querySpki, queryRaw;
        byte rawPub[WC_SLHDSA_MAX_PUB_LEN];
        word32 rawPubLen = (word32)sizeof(rawPub);

        /* withAlg=1: full SubjectPublicKeyInfo (used by certificate code). */
        ExpectIntGT(querySpki = wc_SlhDsaKey_PublicKeyToDer(&keyGen, NULL, 0,
            1), 0);
        ExpectIntGT(derLen = (word32)wc_SlhDsaKey_PublicKeyToDer(&keyGen,
            derBuf, derBufSz, 1), 0);
        ExpectIntEQ((int)derLen, querySpki);
        ExpectIntEQ(wc_SlhDsaKey_PublicKeyToDer(&keyGen, derBuf,
            (word32)(querySpki - 1), 1), WC_NO_ERR_TRACE(BUFFER_E));

        /* withAlg=0: raw 2*n public-key bytes only -- this is the path
         * SetKeyIdFromPublicKey in asn.c walks when computing SKID/AKID
         * for SLH-DSA certificates. Verify the bytes match what
         * ExportPublic produces so a regression in this branch (e.g.
         * accidentally emitting the SPKI envelope, or returning the
         * wrong length) breaks the test rather than silently corrupting
         * key identifiers in issued certs. */
        ExpectIntGT(queryRaw = wc_SlhDsaKey_PublicKeyToDer(&keyGen, NULL, 0,
            0), 0);
        ExpectIntEQ(queryRaw, (int)(2 * keyGen.params->n));
        ExpectIntGT(wc_SlhDsaKey_PublicKeyToDer(&keyGen, derBuf, derBufSz, 0),
            0);
        ExpectIntEQ(wc_SlhDsaKey_PublicKeyToDer(&keyGen, derBuf,
            (word32)(queryRaw - 1), 0), WC_NO_ERR_TRACE(BUFFER_E));

        ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&keyGen, rawPub, &rawPubLen), 0);
        ExpectIntEQ((int)rawPubLen, queryRaw);
        ExpectIntEQ(XMEMCMP(derBuf, rawPub, rawPubLen), 0);

        /* Re-encode the SPKI so the decode test below sees the
         * withAlg=1 buffer (raw output above is not decodable as SPKI). */
        ExpectIntGT(derLen = (word32)wc_SlhDsaKey_PublicKeyToDer(&keyGen,
            derBuf, derBufSz, 1), 0);
    }

    ExpectIntEQ(wc_SlhDsaKey_Init(&keyPub, placeholder, NULL, INVALID_DEVID),
        0);
    idx = 0;
    ExpectIntEQ(wc_SlhDsaKey_PublicKeyDecode(derBuf, &idx, &keyPub, derLen), 0);
    if (keyPub.params != NULL) {
        ExpectIntEQ((int)keyPub.params->param, (int)param);
    }
    /* The decoded public key should verify the signature we just produced. */
    ExpectIntEQ(wc_SlhDsaKey_Verify(&keyPub, NULL, 0, msg, (word32)sizeof(msg),
        sig, sigLen), 0);

    wc_SlhDsaKey_Free(&keyPub);
    wc_SlhDsaKey_Free(&keyPriv);
    wc_SlhDsaKey_Free(&keyGen);
    wc_FreeRng(&rng);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return EXPECT_RESULT();
}
#endif

/*
 * DER codec round-trip test: encode each compiled-in SLH-DSA parameter set
 * to DER, decode it (without telling the decoder which parameter set it is),
 * confirm auto-detect produces the right parameter, and verify a signature
 * produced with the decoded key. This test would fail if PrivateKeyDecode
 * / PublicKeyDecode did not auto-detect the parameter set from the OID.
 */
int test_wc_slhdsa_der_roundtrip(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(WC_ENABLE_ASYM_KEY_EXPORT)
#ifdef WOLFSSL_SLHDSA_PARAM_128S
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHAKE128S), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_128F
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHAKE128F), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192S
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHAKE192S), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192F
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHAKE192F), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256S
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHAKE256S), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256F
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHAKE256F), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_SHA2
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128S
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHA2_128S), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128F
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHA2_128F), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192S
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHA2_192S), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192F
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHA2_192F), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256S
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHA2_256S), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256F
    ExpectIntEQ(slhdsa_der_roundtrip_one(SLHDSA_SHA2_256F), TEST_SUCCESS);
#endif
#endif /* WOLFSSL_SLHDSA_SHA2 */
#endif /* WOLFSSL_HAVE_SLHDSA && !VERIFY_ONLY && WC_ENABLE_ASYM_KEY_EXPORT */
    return EXPECT_RESULT();
}

/*
 * Negative / error-path tests for the DER encode/decode functions.
 */
int test_wc_slhdsa_der_negative(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_SLHDSA
    SlhDsaKey key;
    word32 idx;
    byte buf[16];

    XMEMSET(&key, 0, sizeof(key));

    /* PrivateKeyDecode: NULL parameters */
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    idx = 0;
    ExpectIntEQ(wc_SlhDsaKey_PrivateKeyDecode(NULL, &idx, &key, 10),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_PrivateKeyDecode(buf, NULL, &key, 10),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_PrivateKeyDecode(buf, &idx, NULL, 10),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_PrivateKeyDecode(buf, &idx, &key, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* PrivateKeyDecode: truncated data */
    idx = 0;
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntNE(wc_SlhDsaKey_PrivateKeyDecode(buf, &idx, &key, sizeof(buf)), 0);
#endif

    /* PublicKeyDecode: NULL parameters */
    idx = 0;
    ExpectIntEQ(wc_SlhDsaKey_PublicKeyDecode(NULL, &idx, &key, 10),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_PublicKeyDecode(buf, NULL, &key, 10),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_PublicKeyDecode(buf, &idx, NULL, 10),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_PublicKeyDecode(buf, &idx, &key, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#if defined(WC_ENABLE_ASYM_KEY_EXPORT) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    /* KeyToDer / PrivateKeyToDer: NULL key */
    ExpectIntEQ(wc_SlhDsaKey_KeyToDer(NULL, buf, sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_PrivateKeyToDer(NULL, buf, sizeof(buf)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* KeyToDer: public-only key should return MISSING_KEY. Build the
     * public-only state through the public API (generate a key, export
     * the public part, import it into a fresh key) rather than poking
     * key->flags directly. */
#ifdef WOLFSSL_SLHDSA_PARAM_128S
    {
        SlhDsaKey srcKey;
        SlhDsaKey pubOnly;
        WC_RNG rng;
        byte pub[WC_SLHDSA_MAX_PUB_LEN];
        word32 pubLen = (word32)sizeof(pub);

        XMEMSET(&srcKey, 0, sizeof(srcKey));
        XMEMSET(&pubOnly, 0, sizeof(pubOnly));
        XMEMSET(&rng, 0, sizeof(rng));

        ExpectIntEQ(wc_InitRng(&rng), 0);
        ExpectIntEQ(wc_SlhDsaKey_Init(&srcKey, SLHDSA_SHAKE128S, NULL,
            INVALID_DEVID), 0);
        ExpectIntEQ(wc_SlhDsaKey_MakeKey(&srcKey, &rng), 0);
        ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&srcKey, pub, &pubLen), 0);

        ExpectIntEQ(wc_SlhDsaKey_Init(&pubOnly, SLHDSA_SHAKE128S, NULL,
            INVALID_DEVID), 0);
        ExpectIntEQ(wc_SlhDsaKey_ImportPublic(&pubOnly, pub, pubLen), 0);
        ExpectIntEQ(wc_SlhDsaKey_KeyToDer(&pubOnly, NULL, 0),
            WC_NO_ERR_TRACE(MISSING_KEY));
        ExpectIntEQ(wc_SlhDsaKey_PrivateKeyToDer(&pubOnly, NULL, 0),
            WC_NO_ERR_TRACE(MISSING_KEY));
        wc_SlhDsaKey_Free(&pubOnly);
        wc_SlhDsaKey_Free(&srcKey);
        wc_FreeRng(&rng);
    }
#endif
#endif /* WC_ENABLE_ASYM_KEY_EXPORT && !VERIFY_ONLY */

    /* PublicKeyToDer: NULL key */
#ifdef WC_ENABLE_ASYM_KEY_EXPORT
    ExpectIntEQ(wc_SlhDsaKey_PublicKeyToDer(NULL, buf, sizeof(buf), 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    /* Append RFC 5958 trailing fields to a valid SHAKE128S DER. */
#if defined(WC_ENABLE_ASYM_KEY_EXPORT) && \
    !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(WOLFSSL_SLHDSA_PARAM_128S)
    {
        SlhDsaKey srcKey;
        WC_RNG rng;
        byte goodDer[256];
        int goodLen = 0;
        size_t i;
        byte pk[WC_SLHDSA_MAX_PUB_LEN];
        word32 pkLen = (word32)sizeof(pk);
        struct {
            const byte* trailing;
            word32      trailingLen;
            byte        version;
            int         expRet;
            const char* desc;
        } cases[12];
        const byte tDupAttr[]   = { 0xA0, 0x00, 0xA0, 0x00 };
        const byte tUnknown[]   = { 0xA2, 0x00 };
        const byte tValidAttr[] = { 0xA0, 0x00 };
        byte tPub[3 + 32];
        byte tDupPub[2 * sizeof(tPub)];
        byte tOutOfOrder[sizeof(tPub) + 2];
        byte tAttrPub[2 + sizeof(tPub)];
        byte tPubA1[sizeof(tPub)];
        byte tPubBits[sizeof(tPub)];
        byte tPubShort[sizeof(tPub) - 1];
        byte tPubBad[sizeof(tPub)];

        XMEMSET(&srcKey, 0, sizeof(srcKey));
        XMEMSET(&rng, 0, sizeof(rng));
        XMEMSET(pk, 0, sizeof(pk));
        ExpectIntEQ(wc_InitRng(&rng), 0);
        ExpectIntEQ(wc_SlhDsaKey_Init(&srcKey, SLHDSA_SHAKE128S, NULL,
            INVALID_DEVID), 0);
        ExpectIntEQ(wc_SlhDsaKey_MakeKey(&srcKey, &rng), 0);
        ExpectIntGT(goodLen = wc_SlhDsaKey_KeyToDer(&srcKey, goodDer,
            sizeof(goodDer)), 0);
        ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&srcKey, pk, &pkLen), 0);
        ExpectIntEQ(pkLen, 32);

        tPub[0] = 0x81;
        tPub[1] = 0x21;
        tPub[2] = 0x00;
        XMEMCPY(tPub + 3, pk, 32);
        XMEMCPY(tDupPub, tPub, sizeof(tPub));
        XMEMCPY(tDupPub + sizeof(tPub), tPub, sizeof(tPub));
        XMEMCPY(tOutOfOrder, tPub, sizeof(tPub));
        XMEMCPY(tOutOfOrder + sizeof(tPub), tValidAttr, 2);
        XMEMCPY(tAttrPub, tValidAttr, 2);
        XMEMCPY(tAttrPub + 2, tPub, sizeof(tPub));
        XMEMCPY(tPubA1, tPub, sizeof(tPub));
        tPubA1[0] = 0xA1;
        XMEMCPY(tPubBits, tPub, sizeof(tPub));
        tPubBits[2] = 0x01;
        XMEMCPY(tPubShort, tPub, sizeof(tPubShort));
        tPubShort[1] = 0x20;
        XMEMCPY(tPubBad, tPub, sizeof(tPub));
        tPubBad[sizeof(tPub) - 1] ^= 0x01;

        cases[0].trailing = tDupAttr;
        cases[0].trailingLen = (word32)sizeof(tDupAttr);
        cases[0].version = 0;
        cases[0].expRet = WC_NO_ERR_TRACE(ASN_PARSE_E);
        cases[0].desc = "duplicate [0] attributes";
        cases[1].trailing = tDupPub;
        cases[1].trailingLen = (word32)sizeof(tDupPub);
        cases[1].version = 1;
        cases[1].expRet = WC_NO_ERR_TRACE(ASN_PARSE_E);
        cases[1].desc = "duplicate [1] publicKey";
        cases[2].trailing = tOutOfOrder;
        cases[2].trailingLen = (word32)sizeof(tOutOfOrder);
        cases[2].version = 1;
        cases[2].expRet = WC_NO_ERR_TRACE(ASN_PARSE_E);
        cases[2].desc = "[1] before [0]";
        cases[3].trailing = tUnknown;
        cases[3].trailingLen = (word32)sizeof(tUnknown);
        cases[3].version = 0;
        cases[3].expRet = WC_NO_ERR_TRACE(ASN_PARSE_E);
        cases[3].desc = "unknown context tag [2]";
        cases[4].trailing = tValidAttr;
        cases[4].trailingLen = (word32)sizeof(tValidAttr);
        cases[4].version = 0;
        cases[4].expRet = 0;
        cases[4].desc = "single [0] attributes (accepted)";
        cases[5].trailing = tPub;
        cases[5].trailingLen = (word32)sizeof(tPub);
        cases[5].version = 1;
        cases[5].expRet = 0;
        cases[5].desc = "single [1] in v2 (accepted)";
        cases[6].trailing = tPub;
        cases[6].trailingLen = (word32)sizeof(tPub);
        cases[6].version = 0;
        cases[6].expRet = WC_NO_ERR_TRACE(ASN_PARSE_E);
        cases[6].desc = "[1] in v1";
        cases[7].trailing = tPubA1;
        cases[7].trailingLen = (word32)sizeof(tPubA1);
        cases[7].version = 1;
        cases[7].expRet = WC_NO_ERR_TRACE(ASN_PARSE_E);
        cases[7].desc = "[1] with constructed tag 0xA1";
        cases[8].trailing = tPubBits;
        cases[8].trailingLen = (word32)sizeof(tPubBits);
        cases[8].version = 1;
        cases[8].expRet = WC_NO_ERR_TRACE(ASN_PARSE_E);
        cases[8].desc = "[1] with non-zero unused bits";
        cases[9].trailing = tPubShort;
        cases[9].trailingLen = (word32)sizeof(tPubShort);
        cases[9].version = 1;
        cases[9].expRet = WC_NO_ERR_TRACE(ASN_PARSE_E);
        cases[9].desc = "[1] one byte short";
        cases[10].trailing = tPubBad;
        cases[10].trailingLen = (word32)sizeof(tPubBad);
        cases[10].version = 1;
        cases[10].expRet = WC_NO_ERR_TRACE(PUBLIC_KEY_E);
        cases[10].desc = "[1] not matching the private key";
        cases[11].trailing = tAttrPub;
        cases[11].trailingLen = (word32)sizeof(tAttrPub);
        cases[11].version = 1;
        cases[11].expRet = 0;
        cases[11].desc = "[0] then [1] in v2 (accepted)";

        /* The loop rewrites the outer header, so it must be short form. */
        ExpectIntEQ((int)goodDer[0], 0x30);
        ExpectIntLT((int)goodDer[1], 0x80);
        ExpectIntLT((int)goodDer[1] + (int)sizeof(tDupPub), 0x100);

        for (i = 0; (i < sizeof(cases)/sizeof(cases[0])) && EXPECT_SUCCESS();
                i++) {
            byte mut[260];
            word32 mutLen;
            word32 bodyLen;
            word32 hdrLen;
            word32 idx2 = 0;
            SlhDsaKey k;
            int decRet;
            XMEMSET(&k, 0, sizeof(k));
            bodyLen = (word32)goodDer[1] + cases[i].trailingLen;
            mut[0] = 0x30;
            if (bodyLen < 0x80) {
                hdrLen = 2;
                mut[1] = (byte)bodyLen;
            }
            else {
                hdrLen = 3;
                mut[1] = 0x81;
                mut[2] = (byte)bodyLen;
            }
            XMEMCPY(mut + hdrLen, goodDer + 2, (size_t)goodLen - 2);
            mut[hdrLen + 2] = cases[i].version;
            mutLen = hdrLen + (word32)goodLen - 2;
            XMEMCPY(mut + mutLen, cases[i].trailing, cases[i].trailingLen);
            mutLen += cases[i].trailingLen;
            ExpectIntEQ(wc_SlhDsaKey_Init(&k, SLHDSA_SHAKE128S, NULL,
                INVALID_DEVID), 0);
            decRet = wc_SlhDsaKey_PrivateKeyDecode(mut, &idx2, &k, mutLen);
            ExpectIntEQ(decRet, cases[i].expRet);
            if (decRet != 0) {
                ExpectIntEQ(idx2, 0);
            }
            (void)cases[i].desc;
            wc_SlhDsaKey_Free(&k);
        }

        /* Version field independence: mutate the single-byte INTEGER at
         * goodDer[4] (encoded by SetMyVersion(0, ...) as 02 01 <version>,
         * right after the 2-byte outer SEQUENCE header) without touching
         * any length byte. version==1 is accepted (RFC 5958 allows 0 or 1);
         * version==2 is rejected -- independence pairs for both operands of
         * "version != 0 && version != 1". */
        {
            byte mut[260];
            word32 idx2 = 0;
            SlhDsaKey k;
            int decRet;

            ExpectIntEQ((int)goodDer[2], 0x02);   /* INTEGER tag  */
            ExpectIntEQ((int)goodDer[3], 0x01);   /* length == 1  */
            ExpectIntEQ((int)goodDer[4], 0x00);   /* version == 0 */

            XMEMSET(&k, 0, sizeof(k));
            XMEMCPY(mut, goodDer, (size_t)goodLen);
            mut[4] = 1; /* version == 1: accepted */
            ExpectIntEQ(wc_SlhDsaKey_Init(&k, SLHDSA_SHAKE128S, NULL,
                INVALID_DEVID), 0);
            decRet = wc_SlhDsaKey_PrivateKeyDecode(mut, &idx2, &k,
                (word32)goodLen);
            ExpectIntEQ(decRet, 0);
            wc_SlhDsaKey_Free(&k);

            XMEMSET(&k, 0, sizeof(k));
            idx2 = 0;
            mut[4] = 2; /* version == 2: rejected */
            ExpectIntEQ(wc_SlhDsaKey_Init(&k, SLHDSA_SHAKE128S, NULL,
                INVALID_DEVID), 0);
            decRet = wc_SlhDsaKey_PrivateKeyDecode(mut, &idx2, &k,
                (word32)goodLen);
            ExpectIntEQ(decRet, WC_NO_ERR_TRACE(ASN_PARSE_E));
            wc_SlhDsaKey_Free(&k);
        }

        /* Trailing-length independence: shrink the outer SEQUENCE's
         * declared length by 1 (no trailing bytes appended) so that after
         * consuming the mandatory version/AlgorithmIdentifier/privateKey
         * fields, *inOutIdx lands 1 byte PAST the (now too-small) declared
         * end -- independence pair for "*inOutIdx != seqEnd" alongside
         * cases[4] above (which lands exactly ON seqEnd, ret==0). */
        {
            byte mut[260];
            word32 idx2 = 0;
            SlhDsaKey k;
            int decRet;

            XMEMSET(&k, 0, sizeof(k));
            XMEMCPY(mut, goodDer, (size_t)goodLen);
            mut[1] = (byte)(goodDer[1] - 1);
            ExpectIntEQ(wc_SlhDsaKey_Init(&k, SLHDSA_SHAKE128S, NULL,
                INVALID_DEVID), 0);
            decRet = wc_SlhDsaKey_PrivateKeyDecode(mut, &idx2, &k,
                (word32)goodLen);
            ExpectIntEQ(decRet, WC_NO_ERR_TRACE(ASN_PARSE_E));
            wc_SlhDsaKey_Free(&k);
        }

        /* wc_SlhDsaKey_PublicKeyDecode: "key->params != NULL && savedIdx <
         * inSz" -- the raw-import fast path's second operand. Every
         * successful decode elsewhere in this file already runs with
         * savedIdx < inSz on a params-initialised key; pairing that with an
         * empty window (*inOutIdx == inSz on entry) shows the operand's
         * independence: the fast path is skipped and parsing falls through
         * to (and fails) SPKI parsing on zero remaining bytes. */
        {
            byte pub[WC_SLHDSA_MAX_PUB_LEN];
            word32 pubLen = (word32)sizeof(pub);
            SlhDsaKey pubKey;
            word32 idx2;
            int decRet;

            ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&srcKey, pub, &pubLen), 0);

            XMEMSET(&pubKey, 0, sizeof(pubKey));
            ExpectIntEQ(wc_SlhDsaKey_Init(&pubKey, SLHDSA_SHAKE128S, NULL,
                INVALID_DEVID), 0);
            idx2 = pubLen; /* savedIdx == inSz: window is empty */
            decRet = wc_SlhDsaKey_PublicKeyDecode(pub, &idx2, &pubKey,
                pubLen);
            ExpectIntNE(decRet, 0);
            wc_SlhDsaKey_Free(&pubKey);
        }

        wc_SlhDsaKey_Free(&srcKey);
        wc_FreeRng(&rng);
    }
#endif /* WC_ENABLE_ASYM_KEY_EXPORT && !VERIFY_ONLY && PARAM_128S */

#endif /* WOLFSSL_HAVE_SLHDSA */
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    !defined(NO_FILESYSTEM)
/* Load an RFC 9909 compliant DER file from disk and confirm that
 * wc_SlhDsaKey_PrivateKeyDecode accepts it, auto-detects the parameter
 * set from the OID, and produces a usable signing key. This test
 * exercises the on-disk certs/slhdsa/ fixtures - any future file-format
 * drift (nested wrapper, seed-only, wrong length) will be caught here. */
/* doSign=0 skips the sign/verify smoke check; the 192s and 256s parameter
 * sets are slow enough (multi-second per Sign) that running them on every
 * make-check would balloon test time. The decoder is still exercised. */
static int slhdsa_decode_file_one(const char *path, enum SlhDsaParam expected,
    int doSign)
{
    EXPECT_DECLS;
    XFILE f = XBADFILE;
    byte der[256];
    int derSz = 0;
    SlhDsaKey key;
    WC_RNG rng;
    word32 idx = 0;
    byte sig[WC_SLHDSA_MAX_SIG_LEN];
    word32 sigLen = (word32)sizeof(sig);
    static const byte msg[] = "slhdsa decode-file test";

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectTrue((f = XFOPEN(path, "rb")) != XBADFILE);
    if (f != XBADFILE) {
        ExpectIntGT(derSz = (int)XFREAD(der, 1, sizeof(der), f), 0);
        XFCLOSE(f);
    }

    /* Pick a seed param different from `expected` when more than one
     * variant is built. The decoder always overwrites this from the OID
     * in the DER, so a different placeholder actually tests the auto-
     * detect contract on disk-loaded fixtures (mirroring the helper
     * logic in slhdsa_der_roundtrip_one). Falls back to `expected` when
     * no alternative variant is available. */
    {
        static const enum SlhDsaParam candidates[] = {
            SLHDSA_SHAKE128S, SLHDSA_SHAKE128F, SLHDSA_SHAKE192S,
            SLHDSA_SHAKE192F, SLHDSA_SHAKE256S, SLHDSA_SHAKE256F,
        #ifdef WOLFSSL_SLHDSA_SHA2
            SLHDSA_SHA2_128S, SLHDSA_SHA2_128F, SLHDSA_SHA2_192S,
            SLHDSA_SHA2_192F, SLHDSA_SHA2_256S, SLHDSA_SHA2_256F,
        #endif
        };
        enum SlhDsaParam placeholder = expected;
        size_t cIdx;
        for (cIdx = 0; cIdx < sizeof(candidates)/sizeof(candidates[0]);
             cIdx++) {
            SlhDsaKey probe;
            if (candidates[cIdx] == expected) continue;
            XMEMSET(&probe, 0, sizeof(probe));
            if (wc_SlhDsaKey_Init(&probe, candidates[cIdx], NULL,
                                  INVALID_DEVID) == 0) {
                placeholder = candidates[cIdx];
                wc_SlhDsaKey_Free(&probe);
                break;
            }
        }
        ExpectIntEQ(wc_SlhDsaKey_Init(&key, placeholder, NULL, INVALID_DEVID),
            0);
    }

    ExpectIntEQ(wc_SlhDsaKey_PrivateKeyDecode(der, &idx, &key, (word32)derSz),
        0);
    ExpectNotNull(key.params);
    if (key.params != NULL) {
        ExpectIntEQ((int)key.params->param, (int)expected);
    }

    if (doSign) {
        /* Sanity: signing works with the decoded key. */
        ExpectIntEQ(wc_InitRng(&rng), 0);
        ExpectIntEQ(wc_SlhDsaKey_Sign(&key, NULL, 0, msg, (word32)sizeof(msg),
            sig, &sigLen, &rng), 0);
        ExpectIntEQ(wc_SlhDsaKey_Verify(&key, NULL, 0, msg,
            (word32)sizeof(msg), sig, sigLen), 0);
        wc_FreeRng(&rng);
    }
    else {
        /* Cheap structural validation when the full sign/verify is
         * skipped (slow 192s/256s variants): catches an uninitialised SK
         * half or a botched SHA-2 precompute without paying the
         * multi-second cost of an actual Sign. */
        ExpectIntEQ(wc_SlhDsaKey_CheckKey(&key), 0);
    }

    wc_SlhDsaKey_Free(&key);
    return EXPECT_RESULT();
}
#endif

/* Load each checked-in bench_slhdsa_shake*_key.der fixture and confirm it
 * decodes via wc_SlhDsaKey_PrivateKeyDecode with correct auto-detection.
 * These fixtures are RFC 9909 compliant (bare OCTET STRING, 4*n bytes) -
 * this test would fail if the files drift to a non-compliant encoding
 * (e.g. nested OCTET STRING, seed-only). */
int test_wc_slhdsa_der_decode_files(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    !defined(NO_FILESYSTEM)
#ifdef WOLFSSL_SLHDSA_PARAM_128S
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_shake128s_key.der", SLHDSA_SHAKE128S, 1),
        TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_128F
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_shake128f_key.der", SLHDSA_SHAKE128F, 1),
        TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192S
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_shake192s_key.der", SLHDSA_SHAKE192S, 0),
        TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192F
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_shake192f_key.der", SLHDSA_SHAKE192F, 1),
        TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256S
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_shake256s_key.der", SLHDSA_SHAKE256S, 0),
        TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256F
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_shake256f_key.der", SLHDSA_SHAKE256F, 1),
        TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_SHA2
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128S
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_sha2_128s_key.der", SLHDSA_SHA2_128S, 1),
        TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128F
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_sha2_128f_key.der", SLHDSA_SHA2_128F, 1),
        TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192S
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_sha2_192s_key.der", SLHDSA_SHA2_192S, 0),
        TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192F
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_sha2_192f_key.der", SLHDSA_SHA2_192F, 1),
        TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256S
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_sha2_256s_key.der", SLHDSA_SHA2_256S, 0),
        TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256F
    ExpectIntEQ(slhdsa_decode_file_one(
        "./certs/slhdsa/bench_slhdsa_sha2_256f_key.der", SLHDSA_SHA2_256F, 1),
        TEST_SUCCESS);
#endif
#endif /* WOLFSSL_SLHDSA_SHA2 */
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
/* Regression: wolfssl_x509_make_der and ConfirmSignature both pass the
 * raw 2*n public-key bytes (the BIT STRING contents stashed by StoreKey
 * into cert->publicKey) to wc_SlhDsaKey_PublicKeyDecode. Before the
 * raw-first fast path landed, that call returned ASN_PARSE_E because
 * DecodeAsymKeyPublic_Assign requires an SPKI SEQUENCE. This test pins
 * the new contract: when key->params is already set, raw bytes decode
 * directly, mirroring wc_Falcon_PublicKeyDecode and
 * wc_Dilithium_PublicKeyDecode. */
static int slhdsa_raw_public_decode_one(enum SlhDsaParam param)
{
    EXPECT_DECLS;
    SlhDsaKey src;
    SlhDsaKey dst;
    byte pub[WC_SLHDSA_MAX_PUB_LEN];
    word32 pubLen = (word32)sizeof(pub);
    word32 idx = 0;
    WC_RNG rng;

    XMEMSET(&src, 0, sizeof(src));
    XMEMSET(&dst, 0, sizeof(dst));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_Init(&src, param, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&src, &rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&src, pub, &pubLen), 0);

    /* Decode the raw public-key bytes via PublicKeyDecode. The fast
     * path triggers because key->params is set by Init. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&dst, param, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_PublicKeyDecode(pub, &idx, &dst, pubLen), 0);
    ExpectIntEQ((int)idx, (int)pubLen);
    ExpectNotNull(dst.params);
    if (dst.params != NULL) {
        ExpectIntEQ((int)dst.params->param, (int)param);
    }

    wc_SlhDsaKey_Free(&dst);
    wc_SlhDsaKey_Free(&src);
    wc_FreeRng(&rng);
    return EXPECT_RESULT();
}
#endif /* WOLFSSL_HAVE_SLHDSA && !WOLFSSL_SLHDSA_VERIFY_ONLY */

int test_wc_slhdsa_x509_i2d_roundtrip(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    /* Exercise the raw public-key fast path for every compiled-in variant
     * so a regression in n-dependent buffer math (32/48/64-byte keys)
     * fails the test even in restricted builds where SHAKE128S /
     * SHA2_128S happen to be excluded. */
#ifdef WOLFSSL_SLHDSA_PARAM_128S
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHAKE128S), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_128F
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHAKE128F), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192S
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHAKE192S), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192F
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHAKE192F), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256S
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHAKE256S), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256F
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHAKE256F), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SLHDSA_SHA2
    #ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128S
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHA2_128S), TEST_SUCCESS);
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128F
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHA2_128F), TEST_SUCCESS);
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192S
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHA2_192S), TEST_SUCCESS);
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192F
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHA2_192F), TEST_SUCCESS);
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256S
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHA2_256S), TEST_SUCCESS);
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256F
    ExpectIntEQ(slhdsa_raw_public_decode_one(SLHDSA_SHA2_256F), TEST_SUCCESS);
    #endif
#endif /* WOLFSSL_SLHDSA_SHA2 */
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(WC_ENABLE_ASYM_KEY_EXPORT)
/* Build a DER blob using an enabled SLH-DSA variant and patch the
 * AlgorithmIdentifier OID's trailing byte to point at a *disabled*
 * variant, then push it through the decoders. The contract being
 * pinned is that wc_SlhDsaKey_PrivateKeyDecode / PublicKeyDecode pass
 * the wc_SlhDsaOidToParam NOT_COMPILED_IN result through verbatim
 * rather than collapsing it to ASN_PARSE_E -- if that breaks, x509 /
 * TLS lose the precise "variant unavailable" diagnostic and silently
 * report malformed-DER instead.
 *
 * All SLH-DSA OIDs share the prefix 2.16.840.1.101.3.4.3.X with X<128,
 * so DER encoding lengths match exactly and the trailing byte is the
 * sole discriminator -- patching it in place produces a structurally
 * valid SPKI/PKCS#8 buffer that only fails at the OID-lookup step.
 *
 * @param src             Enabled parameter set used to generate real DER.
 * @param targetOidByte   Trailing OID byte of the disabled variant.
 */
/* Marked WC_MAYBE_UNUSED because every call site below is gated on a
 * per-variant disable macro -- builds that leave every variant enabled
 * (e.g. --enable-fips=ready) preprocess all callers away. */
static WC_MAYBE_UNUSED int slhdsa_decode_disabled_oid_one(enum SlhDsaParam src,
    byte targetOidByte)
{
    EXPECT_DECLS;
    /* OID prefix common to every SLH-DSA variant. */
    static const byte oidPrefix[] = {
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03
    };
    SlhDsaKey srcKey;
    SlhDsaKey dstKey;
    WC_RNG rng;
    byte* derBuf = NULL;
    const word32 derBufSz = 16 * 1024;
    int derLen = 0;
    word32 idx;
    word32 j;
    int patched;

    XMEMSET(&srcKey, 0, sizeof(srcKey));
    XMEMSET(&dstKey, 0, sizeof(dstKey));
    XMEMSET(&rng, 0, sizeof(rng));

    derBuf = (byte*)XMALLOC(derBufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(derBuf);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_Init(&srcKey, src, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&srcKey, &rng), 0);

    /* Public-key path: build SPKI, patch the variant byte, decode. */
    ExpectIntGT(derLen = wc_SlhDsaKey_PublicKeyToDer(&srcKey, derBuf, derBufSz,
        1), 0);
    patched = 0;
    for (j = 0; derLen > (int)sizeof(oidPrefix) &&
            j + sizeof(oidPrefix) < (word32)derLen; j++) {
        if (XMEMCMP(derBuf + j, oidPrefix, sizeof(oidPrefix)) == 0) {
            derBuf[j + sizeof(oidPrefix)] = targetOidByte;
            patched = 1;
            break;
        }
    }
    ExpectIntEQ(patched, 1);
    /* dstKey is zeroed (no params) so the raw fast path is skipped and
     * SPKI parsing surfaces the OID-lookup result. */
    idx = 0;
    ExpectIntEQ(wc_SlhDsaKey_PublicKeyDecode(derBuf, &idx, &dstKey,
        (word32)derLen), WC_NO_ERR_TRACE(NOT_COMPILED_IN));

    /* Private-key path: same scheme using the PKCS#8 wrapper. */
    ExpectIntGT(derLen = wc_SlhDsaKey_KeyToDer(&srcKey, derBuf, derBufSz), 0);
    patched = 0;
    for (j = 0; derLen > (int)sizeof(oidPrefix) &&
            j + sizeof(oidPrefix) < (word32)derLen; j++) {
        if (XMEMCMP(derBuf + j, oidPrefix, sizeof(oidPrefix)) == 0) {
            derBuf[j + sizeof(oidPrefix)] = targetOidByte;
            patched = 1;
            break;
        }
    }
    ExpectIntEQ(patched, 1);
    /* Free any state PublicKeyDecode may have established before the
     * second decode call reuses the key slot. */
    wc_SlhDsaKey_Free(&dstKey);
    XMEMSET(&dstKey, 0, sizeof(dstKey));
    idx = 0;
    ExpectIntEQ(wc_SlhDsaKey_PrivateKeyDecode(derBuf, &idx, &dstKey,
        (word32)derLen), WC_NO_ERR_TRACE(NOT_COMPILED_IN));

    wc_SlhDsaKey_Free(&dstKey);
    wc_SlhDsaKey_Free(&srcKey);
    wc_FreeRng(&rng);
    XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}

/* Round-trip variant: same patcher path but the targetOidByte must equal
 * the source's own OID byte, so the decode is expected to succeed. Used
 * as an unconditional smoke check so test_wc_slhdsa_decoder_disabled_oid
 * exercises the patcher infrastructure even on builds with no per-variant
 * disable, where every disabled-branch in the caller is #if'd out. */
static int slhdsa_decode_disabled_oid_one_roundtrip(enum SlhDsaParam src,
    byte targetOidByte)
{
    EXPECT_DECLS;
    static const byte oidPrefix[] = {
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03
    };
    SlhDsaKey srcKey;
    SlhDsaKey dstKey;
    WC_RNG rng;
    byte* derBuf = NULL;
    const word32 derBufSz = 16 * 1024;
    int derLen = 0;
    word32 idx;
    word32 j;
    int patched;

    XMEMSET(&srcKey, 0, sizeof(srcKey));
    XMEMSET(&dstKey, 0, sizeof(dstKey));
    XMEMSET(&rng, 0, sizeof(rng));

    derBuf = (byte*)XMALLOC(derBufSz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(derBuf);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_SlhDsaKey_Init(&srcKey, src, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&srcKey, &rng), 0);

    ExpectIntGT(derLen = wc_SlhDsaKey_PublicKeyToDer(&srcKey, derBuf, derBufSz,
        1), 0);
    patched = 0;
    for (j = 0; derLen > (int)sizeof(oidPrefix) &&
            j + sizeof(oidPrefix) < (word32)derLen; j++) {
        if (XMEMCMP(derBuf + j, oidPrefix, sizeof(oidPrefix)) == 0) {
            derBuf[j + sizeof(oidPrefix)] = targetOidByte;
            patched = 1;
            break;
        }
    }
    ExpectIntEQ(patched, 1);
    idx = 0;
    ExpectIntEQ(wc_SlhDsaKey_PublicKeyDecode(derBuf, &idx, &dstKey,
        (word32)derLen), 0);

    wc_SlhDsaKey_Free(&dstKey);
    wc_SlhDsaKey_Free(&srcKey);
    wc_FreeRng(&rng);
    XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}

/* Probe candidate parameter sets in priority order and return the first
 * one whose backend is built in. Used to source a real DER buffer for
 * slhdsa_decode_disabled_oid_one regardless of which variants the
 * current build excluded. Returns 1 on success, 0 if no variant is
 * available (which the build's #error guard makes impossible in
 * practice but the test handles defensively). */
static int slhdsa_pick_enabled_param(enum SlhDsaParam* out)
{
    static const enum SlhDsaParam candidates[] = {
        SLHDSA_SHAKE128S, SLHDSA_SHAKE128F, SLHDSA_SHAKE192S,
        SLHDSA_SHAKE192F, SLHDSA_SHAKE256S, SLHDSA_SHAKE256F,
    #ifdef WOLFSSL_SLHDSA_SHA2
        SLHDSA_SHA2_128S, SLHDSA_SHA2_128F, SLHDSA_SHA2_192S,
        SLHDSA_SHA2_192F, SLHDSA_SHA2_256S, SLHDSA_SHA2_256F,
    #endif
    };
    size_t i;

    for (i = 0; i < sizeof(candidates)/sizeof(candidates[0]); i++) {
        SlhDsaKey probe;
        XMEMSET(&probe, 0, sizeof(probe));
        if (wc_SlhDsaKey_Init(&probe, candidates[i], NULL,
                              INVALID_DEVID) == 0) {
            wc_SlhDsaKey_Free(&probe);
            *out = candidates[i];
            return 1;
        }
    }
    return 0;
}
#endif /* WOLFSSL_HAVE_SLHDSA && !VERIFY_ONLY && WC_ENABLE_ASYM_KEY_EXPORT */

/* Pin the per-variant disable contract: every parameter set whose enum
 * value is visible (so the test compiles) but whose backend is excluded
 * by a WOLFSSL_SLHDSA_PARAM_NO_* / WOLFSSL_SLHDSA_NO_* macro must surface
 * NOT_COMPILED_IN from wc_SlhDsaKey_Init instead of silently succeeding
 * or returning a generic error.
 *
 * This is the only API-level test for the granular disable surface and
 * also locks in the contract that wc_SlhDsaOidToParam/CertType in asn.c
 * piggyback on -- if Init drifts away from NOT_COMPILED_IN here, the
 * mapping helpers will likewise diverge and certificate handling will
 * lose its "variant unavailable" diagnostic. */
int test_wc_slhdsa_param_disabled(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_SLHDSA
    SlhDsaKey key;
    enum SlhDsaParam enabledProbe = SLHDSA_SHAKE128S;
    int haveEnabled;

    XMEMSET(&key, 0, sizeof(key));

    /* Positive smoke check: at least one variant must initialise. Without
     * this the disabled-variant branches below can all be #if'd out and
     * the test would silently pass on default builds, defeating its
     * documented purpose. The probe also validates the contract from the
     * other side -- Init must succeed for an enabled param. */
    haveEnabled = 0;
#if defined(WOLFSSL_SLHDSA_PARAM_128S)
    enabledProbe = SLHDSA_SHAKE128S; haveEnabled = 1;
#elif defined(WOLFSSL_SLHDSA_PARAM_128F)
    enabledProbe = SLHDSA_SHAKE128F; haveEnabled = 1;
#elif defined(WOLFSSL_SLHDSA_PARAM_192S)
    enabledProbe = SLHDSA_SHAKE192S; haveEnabled = 1;
#elif defined(WOLFSSL_SLHDSA_PARAM_192F)
    enabledProbe = SLHDSA_SHAKE192F; haveEnabled = 1;
#elif defined(WOLFSSL_SLHDSA_PARAM_256S)
    enabledProbe = SLHDSA_SHAKE256S; haveEnabled = 1;
#elif defined(WOLFSSL_SLHDSA_PARAM_256F)
    enabledProbe = SLHDSA_SHAKE256F; haveEnabled = 1;
#elif defined(WOLFSSL_SLHDSA_SHA2) && defined(WOLFSSL_SLHDSA_PARAM_SHA2_128S)
    enabledProbe = SLHDSA_SHA2_128S; haveEnabled = 1;
#endif
    ExpectIntEQ(haveEnabled, 1);
    if (haveEnabled) {
        ExpectIntEQ(wc_SlhDsaKey_Init(&key, enabledProbe, NULL,
            INVALID_DEVID), 0);
        wc_SlhDsaKey_Free(&key);
        XMEMSET(&key, 0, sizeof(key));
    }

#if defined(WOLFSSL_SLHDSA_PARAM_NO_128S) || \
    defined(WOLFSSL_SLHDSA_NO_128) || \
    defined(WOLFSSL_SLHDSA_PARAM_NO_SMALL)
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE128S, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_NO_128F) || \
    defined(WOLFSSL_SLHDSA_NO_128) || \
    defined(WOLFSSL_SLHDSA_PARAM_NO_FAST)
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE128F, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_NO_192S) || \
    defined(WOLFSSL_SLHDSA_NO_192) || \
    defined(WOLFSSL_SLHDSA_PARAM_NO_SMALL)
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE192S, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_NO_192F) || \
    defined(WOLFSSL_SLHDSA_NO_192) || \
    defined(WOLFSSL_SLHDSA_PARAM_NO_FAST)
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE192F, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_NO_256S) || \
    defined(WOLFSSL_SLHDSA_NO_256) || \
    defined(WOLFSSL_SLHDSA_PARAM_NO_SMALL)
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE256S, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif
#if defined(WOLFSSL_SLHDSA_PARAM_NO_256F) || \
    defined(WOLFSSL_SLHDSA_NO_256) || \
    defined(WOLFSSL_SLHDSA_PARAM_NO_FAST)
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHAKE256F, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif

#ifdef WOLFSSL_SLHDSA_SHA2
    /* SHA-2 enum values are only declared when WOLFSSL_SLHDSA_SHA2 is set;
     * each per-variant disable below is checked under that gate. */
    #ifdef WOLFSSL_SLHDSA_PARAM_NO_SHA2_128S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_128S, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_NO_SHA2_128F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_128F, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_NO_SHA2_192S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_192S, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_NO_SHA2_192F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_192F, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_NO_SHA2_256S
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_256S, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_NO_SHA2_256F
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, SLHDSA_SHA2_256F, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    #endif
#endif /* WOLFSSL_SLHDSA_SHA2 */

    (void)key;
#endif /* WOLFSSL_HAVE_SLHDSA */
    return EXPECT_RESULT();
}

/* Decoder-level companion to test_wc_slhdsa_param_disabled: feed DER for
 * each disabled SLH-DSA OID into PrivateKeyDecode/PublicKeyDecode and
 * confirm they pass NOT_COMPILED_IN through verbatim. The Init-level
 * test above proves the mapping helper is correct; this one proves the
 * decoders honour it instead of collapsing the result to ASN_PARSE_E. */
int test_wc_slhdsa_decoder_disabled_oid(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(WC_ENABLE_ASYM_KEY_EXPORT)
    enum SlhDsaParam src = SLHDSA_SHAKE128S;
    int haveSrc = slhdsa_pick_enabled_param(&src);
    ExpectIntEQ(haveSrc, 1);

    if (haveSrc) {
        /* Positive smoke check: feed src's own OID through the patcher
         * (round-trip) and expect a clean decode, so the decoder path
         * actually exercises here even when no per-variant disable is
         * active. The trailing OID byte for SHAKE128S is 0x1A; we look
         * up the byte for `src` from a small table because src may not
         * be SHAKE128S in restricted builds. */
        {
            byte srcOidByte = 0;
            switch (src) {
                case SLHDSA_SHAKE128S: srcOidByte = 0x1A; break;
                case SLHDSA_SHAKE128F: srcOidByte = 0x1B; break;
                case SLHDSA_SHAKE192S: srcOidByte = 0x1C; break;
                case SLHDSA_SHAKE192F: srcOidByte = 0x1D; break;
                case SLHDSA_SHAKE256S: srcOidByte = 0x1E; break;
                case SLHDSA_SHAKE256F: srcOidByte = 0x1F; break;
            #ifdef WOLFSSL_SLHDSA_SHA2
                case SLHDSA_SHA2_128S: srcOidByte = 0x14; break;
                case SLHDSA_SHA2_128F: srcOidByte = 0x15; break;
                case SLHDSA_SHA2_192S: srcOidByte = 0x16; break;
                case SLHDSA_SHA2_192F: srcOidByte = 0x17; break;
                case SLHDSA_SHA2_256S: srcOidByte = 0x18; break;
                case SLHDSA_SHA2_256F: srcOidByte = 0x19; break;
            #endif
                default: break;
            }
            ExpectIntGT((int)srcOidByte, 0);
            /* Round-trip: patching src's OID to itself must still decode
             * successfully -- this fires unconditionally and validates
             * the patcher infrastructure even when no disable branch
             * below applies. */
            ExpectIntEQ(slhdsa_decode_disabled_oid_one_roundtrip(src,
                srcOidByte), TEST_SUCCESS);
        }

        /* SHAKE family: trailing OID byte = 0x1A..0x1F. */
        #if defined(WOLFSSL_SLHDSA_PARAM_NO_128S) || \
            defined(WOLFSSL_SLHDSA_NO_128) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_SMALL)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x1A), TEST_SUCCESS);
        #endif
        #if defined(WOLFSSL_SLHDSA_PARAM_NO_128F) || \
            defined(WOLFSSL_SLHDSA_NO_128) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_FAST)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x1B), TEST_SUCCESS);
        #endif
        #if defined(WOLFSSL_SLHDSA_PARAM_NO_192S) || \
            defined(WOLFSSL_SLHDSA_NO_192) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_SMALL)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x1C), TEST_SUCCESS);
        #endif
        #if defined(WOLFSSL_SLHDSA_PARAM_NO_192F) || \
            defined(WOLFSSL_SLHDSA_NO_192) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_FAST)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x1D), TEST_SUCCESS);
        #endif
        #if defined(WOLFSSL_SLHDSA_PARAM_NO_256S) || \
            defined(WOLFSSL_SLHDSA_NO_256) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_SMALL)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x1E), TEST_SUCCESS);
        #endif
        #if defined(WOLFSSL_SLHDSA_PARAM_NO_256F) || \
            defined(WOLFSSL_SLHDSA_NO_256) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_FAST)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x1F), TEST_SUCCESS);
        #endif

        /* SHA-2 family: trailing OID byte = 0x14..0x19. The whole
         * family is also disabled when WOLFSSL_SLHDSA_SHA2 is unset. */
        #if !defined(WOLFSSL_SLHDSA_SHA2) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_128S)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x14), TEST_SUCCESS);
        #endif
        #if !defined(WOLFSSL_SLHDSA_SHA2) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_128F)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x15), TEST_SUCCESS);
        #endif
        #if !defined(WOLFSSL_SLHDSA_SHA2) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_192S)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x16), TEST_SUCCESS);
        #endif
        #if !defined(WOLFSSL_SLHDSA_SHA2) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_192F)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x17), TEST_SUCCESS);
        #endif
        #if !defined(WOLFSSL_SLHDSA_SHA2) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_256S)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x18), TEST_SUCCESS);
        #endif
        #if !defined(WOLFSSL_SLHDSA_SHA2) || \
            defined(WOLFSSL_SLHDSA_PARAM_NO_SHA2_256F)
        ExpectIntEQ(slhdsa_decode_disabled_oid_one(src, 0x19), TEST_SUCCESS);
        #endif
    }
#endif
    return EXPECT_RESULT();
}

/*
 * MC/DC DecisionCoverage: exercise the argument-check / short-buffer /
 * compound-guard independence pairs of the SLH-DSA public API without any
 * (slow) key generation or signing. Each negative call isolates ONE operand
 * of a compound decision so unique-cause MC/DC can be shown:
 *   - wc_SlhDsaKey_Init: key==NULL vs an unknown param (loop falls through,
 *     idx==-1 -> NOT_COMPILED_IN).
 *   - wc_SlhDsaKey_ImportPublic / _ExportPublic (and the private variants):
 *     each operand of the "(key==NULL)||(key->params==NULL)||(ptr==NULL)[||
 *     (lenPtr==NULL)]" OR is driven true alone (a zeroed key gives
 *     key!=NULL with key->params==NULL), plus the no-key MISSING_KEY arm
 *     and the length else-if arm.
 *   - size getters: key==NULL vs params==NULL independence.
 *   - wc_SlhDsaKey_CheckKey: NULL / params==NULL / MISSING_KEY (no private).
 *   - wc_SlhDsaKey_Init_id / _Init_label compound guards (WOLF_PRIVATE_KEY_ID).
 */
int test_wc_SlhdsaDecisionCoverage(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && defined(TEST_SLHDSA_DEFAULT_PARAM)
    SlhDsaKey key;
    SlhDsaKey zkey;   /* zeroed: key != NULL but key->params == NULL */
    byte  pub[TEST_SLHDSA_DEFAULT_PUB_LEN] = {0};
    word32 pubLen;
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    byte  priv[TEST_SLHDSA_DEFAULT_PRIV_LEN] = {0};
    word32 privLen;
#endif

    XMEMSET(&zkey, 0, sizeof(zkey));

    /* wc_SlhDsaKey_Init: NULL key vs unknown-parameter fall-through. */
    ExpectIntEQ(wc_SlhDsaKey_Init(NULL, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* key != NULL but param absent from table: for-loop never matches so
     * idx stays -1 -> NOT_COMPILED_IN (the loop's compare-false path and the
     * idx==-1 true path). */
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, (enum SlhDsaParam)0x7fff, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(NOT_COMPILED_IN));

    /* One good key for the pointer-operand pairs below. */
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);

    /* wc_SlhDsaKey_ImportPublic: 3-operand OR + length else-if. */
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(NULL, pub, (word32)sizeof(pub)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));                    /* key==NULL   */
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(&zkey, pub, (word32)sizeof(pub)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));                    /* params==NULL */
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(&key, NULL, (word32)sizeof(pub)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));                    /* pub==NULL   */
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(&key, pub, (word32)sizeof(pub) + 1),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));                    /* wrong len   */

    /* wc_SlhDsaKey_ExportPublic: 4-operand OR + no-key + length else-if. */
    pubLen = (word32)sizeof(pub);
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(NULL, pub, &pubLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));                    /* key==NULL     */
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&zkey, pub, &pubLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));                    /* params==NULL  */
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&key, NULL, &pubLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));                    /* pub==NULL     */
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&key, pub, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));                    /* pubLen==NULL  */
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&key, pub, &pubLen),
        WC_NO_ERR_TRACE(MISSING_KEY));                     /* no public key */
    /* Import (cheap - no key generation) so the length arm is reachable. */
    ExpectIntEQ(wc_SlhDsaKey_ImportPublic(&key, pub, (word32)sizeof(pub)), 0);
    pubLen = 1;                                            /* too small     */
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&key, pub, &pubLen),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));

    /* Size getters: key==NULL vs params==NULL independence. */
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_PublicSize(&zkey), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SigSize(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_SigSize(&zkey), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_PrivateSize(&zkey), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wc_SlhDsaKey_ImportPrivate: 3-operand OR + length else-if. */
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(NULL, priv, (word32)sizeof(priv)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&zkey, priv, (word32)sizeof(priv)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key, NULL, (word32)sizeof(priv)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key, priv, (word32)sizeof(priv) + 1),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));

    /* wc_SlhDsaKey_CheckKey: NULL / params==NULL / no-private MISSING_KEY.
     * Done before importing a private key below. */
    ExpectIntEQ(wc_SlhDsaKey_CheckKey(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_CheckKey(&zkey), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_CheckKey(&key), WC_NO_ERR_TRACE(MISSING_KEY));

    /* wc_SlhDsaKey_ExportPrivate: 4-operand OR + no-key + length else-if. */
    privLen = (word32)sizeof(priv);
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(NULL, priv, &privLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(&zkey, priv, &privLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(&key, NULL, &privLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(&key, priv, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(&key, priv, &privLen),
        WC_NO_ERR_TRACE(MISSING_KEY));                     /* no private key */
    /* Import (cheap - no key generation) so the length arm is reachable. */
    ExpectIntEQ(wc_SlhDsaKey_ImportPrivate(&key, priv, (word32)sizeof(priv)),
        0);
    privLen = 1;
    ExpectIntEQ(wc_SlhDsaKey_ExportPrivate(&key, priv, &privLen),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));

    /* MakeKey / MakeKeyWithRandom / Sign-family: key->params==NULL
     * independence (key==NULL and the other pointer/length operands are
     * already covered in test_wc_slhdsa_make_key / _sign / _sign_hash /
     * _sign_msg), plus the ctx==NULL&&ctxSz>0 compound-guard pairs. Every
     * call here is arg-check-only: a too-small sigSz (or, for MakeKeyWith
     * Random, a too-short seed) forces the NEXT quick error (BAD_LENGTH_E)
     * once the OR itself is false, so none of this reaches the (very slow)
     * WOTS+/FORS/hypertree signing -- no keygen/sign roundtrip needed. */
    {
        WC_RNG dummyRng; /* never inited/dereferenced: only checked != NULL
                           * before every earlier arg-check that matters
                           * here short-circuits first. */
        byte dummyMsg[8] = {0};
        byte dummySig[8] = {0};
        byte dummyAddRnd[32] = {0};
        word32 tinySigSz;

        ExpectIntEQ(wc_SlhDsaKey_MakeKey(&zkey, &dummyRng),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&zkey, dummyMsg,
            sizeof(dummyMsg), dummyMsg, sizeof(dummyMsg), dummyMsg,
            sizeof(dummyMsg)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        {
            byte sk_seed[TEST_SLHDSA_DEFAULT_SEED_LEN] = {0};
            byte sk_prf[TEST_SLHDSA_DEFAULT_SEED_LEN] = {0};
            byte pk_seed[TEST_SLHDSA_DEFAULT_SEED_LEN] = {0};

            /* sk_prf wrong length (sk_seed already right-length). */
            ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, sk_seed,
                sizeof(sk_seed), sk_prf, sizeof(sk_prf) - 1, pk_seed,
                sizeof(pk_seed)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            /* pk_seed wrong length (sk_seed, sk_prf already right-length). */
            ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, sk_seed,
                sizeof(sk_seed), sk_prf, sizeof(sk_prf), pk_seed,
                sizeof(pk_seed) - 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        }

        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignDeterministic(&zkey, NULL, 0, dummyMsg,
            sizeof(dummyMsg), dummySig, &tinySigSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_Sign(&zkey, NULL, 0, dummyMsg,
            sizeof(dummyMsg), dummySig, &tinySigSz, &dummyRng),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_Sign(&key, NULL, 5, dummyMsg,
            sizeof(dummyMsg), dummySig, &tinySigSz, &dummyRng),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));    /* ctx==NULL && ctxSz>0 */
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_Sign(&key, NULL, 0, dummyMsg,
            sizeof(dummyMsg), dummySig, &tinySigSz, &dummyRng),
            WC_NO_ERR_TRACE(BAD_LENGTH_E));     /* ctx==NULL, ctxSz==0 */

        ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(&zkey, NULL, 0, dummyMsg,
            sizeof(dummyMsg), dummySig, &tinySigSz, dummyAddRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(&key, dummyMsg, 0, NULL,
            sizeof(dummyMsg), dummySig, &tinySigSz, dummyAddRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));    /* msg==NULL */
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(&key, dummyMsg, 0, NULL,
            0, dummySig, &tinySigSz, dummyAddRnd),
            WC_NO_ERR_TRACE(BAD_LENGTH_E));    /* msg==NULL, msgSz==0 */
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(&key, NULL, 0, dummyMsg,
            sizeof(dummyMsg), NULL, &tinySigSz, dummyAddRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));    /* sig==NULL */
        ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(&key, NULL, 0, dummyMsg,
            sizeof(dummyMsg), dummySig, NULL, dummyAddRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));    /* sigSz==NULL */
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(&key, NULL, 5, dummyMsg,
            sizeof(dummyMsg), dummySig, &tinySigSz, dummyAddRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));    /* ctx==NULL && ctxSz>0 */
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignWithRandom(&key, NULL, 0, dummyMsg,
            sizeof(dummyMsg), dummySig, &tinySigSz, dummyAddRnd),
            WC_NO_ERR_TRACE(BAD_LENGTH_E));     /* ctx==NULL, ctxSz==0 */

        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignMsgDeterministic(&zkey, dummyMsg,
            sizeof(dummyMsg), dummySig, &tinySigSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignMsgWithRandom(&zkey, dummyMsg,
            sizeof(dummyMsg), dummySig, &tinySigSz, dummyAddRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignMsgWithRandom(&key, NULL,
            sizeof(dummyMsg), dummySig, &tinySigSz, dummyAddRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));    /* mprime==NULL */
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignMsgWithRandom(&key, dummyMsg,
            sizeof(dummyMsg), NULL, &tinySigSz, dummyAddRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));    /* sig==NULL */
        ExpectIntEQ(wc_SlhDsaKey_SignMsgWithRandom(&key, dummyMsg,
            sizeof(dummyMsg), dummySig, NULL, dummyAddRnd),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));    /* sigSz==NULL */

        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignHashDeterministic(&zkey, NULL, 0,
            dummyMsg, sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig,
            &tinySigSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        ExpectIntEQ(wc_SlhDsaKey_SignHashWithRandom(&zkey, NULL, 0, dummyMsg,
            sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig, &tinySigSz,
            dummyAddRnd), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignHashWithRandom(&key, NULL, 5, dummyMsg,
            sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig, &tinySigSz,
            dummyAddRnd), WC_NO_ERR_TRACE(BAD_FUNC_ARG));  /* ctx&&ctxSz>0 */
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignHashWithRandom(&key, NULL, 0, dummyMsg,
            sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig, &tinySigSz,
            dummyAddRnd), WC_NO_ERR_TRACE(BAD_LENGTH_E)); /* ctxSz==0 */
        /* hash/sig/sigSz==NULL: wc_SlhDsaKey_SignHashWithRandom bypasses the
         * wrapper checks wc_SlhDsaKey_SignHash performs for these same
         * operands (already covered in test_wc_slhdsa_sign_hash), so
         * slhdsakey_signhash_external's own copies are otherwise dead. */
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignHashWithRandom(&key, dummyMsg, 0, NULL,
            sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig, &tinySigSz,
            dummyAddRnd), WC_NO_ERR_TRACE(BAD_FUNC_ARG));  /* hash==NULL */
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignHashWithRandom(&key, dummyMsg, 0,
            dummyMsg, sizeof(dummyMsg), WC_HASH_TYPE_SHA256, NULL,
            &tinySigSz, dummyAddRnd), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
                                                            /* sig==NULL */
        ExpectIntEQ(wc_SlhDsaKey_SignHashWithRandom(&key, dummyMsg, 0,
            dummyMsg, sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig, NULL,
            dummyAddRnd), WC_NO_ERR_TRACE(BAD_FUNC_ARG));  /* sigSz==NULL */

        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignHash(&zkey, NULL, 0, dummyMsg,
            sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig, &tinySigSz,
            &dummyRng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, NULL, 5, dummyMsg,
            sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig, &tinySigSz,
            &dummyRng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));    /* ctx&&ctxSz>0 */
        tinySigSz = 1;
        ExpectIntEQ(wc_SlhDsaKey_SignHash(&key, NULL, 0, dummyMsg,
            sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig, &tinySigSz,
            &dummyRng), WC_NO_ERR_TRACE(BAD_LENGTH_E));    /* ctxSz==0 */
    }
#endif /* !WOLFSSL_SLHDSA_VERIFY_ONLY */

    /* Verify-family + DER-export: key->params==NULL independence (these
     * public functions are NOT stripped by WOLFSSL_SLHDSA_VERIFY_ONLY), plus
     * the same cheap ctx==NULL&&ctxSz>0 pairs via a signature-length
     * mismatch (BAD_LENGTH_E) instead of a real verify. */
    {
        byte dummyMsg[8] = {0};
        byte dummySig[8] = {0};
        word32 wrongSigSz = 1;

        ExpectIntEQ(wc_SlhDsaKey_Verify(&zkey, NULL, 0, dummyMsg,
            sizeof(dummyMsg), dummySig, wrongSigSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SlhDsaKey_Verify(&key, NULL, 5, dummyMsg,
            sizeof(dummyMsg), dummySig, wrongSigSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));    /* ctx==NULL && ctxSz>0 */
        ExpectIntEQ(wc_SlhDsaKey_Verify(&key, NULL, 0, dummyMsg,
            sizeof(dummyMsg), dummySig, wrongSigSz),
            WC_NO_ERR_TRACE(BAD_LENGTH_E));     /* ctx==NULL, ctxSz==0 */

        ExpectIntEQ(wc_SlhDsaKey_VerifyMsg(&zkey, dummyMsg, sizeof(dummyMsg),
            dummySig, wrongSigSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
        ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&zkey, NULL, 0, dummyMsg,
            sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig, wrongSigSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, NULL, 5, dummyMsg,
            sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig, wrongSigSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));    /* ctx==NULL && ctxSz>0 */
        ExpectIntEQ(wc_SlhDsaKey_VerifyHash(&key, NULL, 0, dummyMsg,
            sizeof(dummyMsg), WC_HASH_TYPE_SHA256, dummySig, wrongSigSz),
            WC_NO_ERR_TRACE(BAD_LENGTH_E));     /* ctx==NULL, ctxSz==0 */
#endif

#ifdef WC_ENABLE_ASYM_KEY_EXPORT
        {
            byte derBuf[16];
            ExpectIntEQ(wc_SlhDsaKey_PublicKeyToDer(&zkey, derBuf,
                sizeof(derBuf), 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        }
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
        {
            byte derBuf[16];
            ExpectIntEQ(wc_SlhDsaKey_KeyToDer(&zkey, derBuf, sizeof(derBuf)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        }
#endif
#endif /* WC_ENABLE_ASYM_KEY_EXPORT */
    }

    wc_SlhDsaKey_Free(&key);

#ifdef WOLF_PRIVATE_KEY_ID
    {
        byte idbuf[4];
        XMEMSET(idbuf, 0xAB, sizeof(idbuf));

        /* wc_SlhDsaKey_Init_id compound guards. */
        /* key==NULL (first operand true). */
        ExpectIntEQ(wc_SlhDsaKey_Init_id(NULL, TEST_SLHDSA_DEFAULT_PARAM,
            idbuf, (int)sizeof(idbuf), NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* id==NULL && len>0 : id operand independence (key!=NULL). */
        ExpectIntEQ(wc_SlhDsaKey_Init_id(&key, TEST_SLHDSA_DEFAULT_PARAM,
            NULL, 4, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* len<0 : (len<0) true, (len>MAX) false. */
        ExpectIntEQ(wc_SlhDsaKey_Init_id(&key, TEST_SLHDSA_DEFAULT_PARAM,
            idbuf, -1, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        /* len>MAX : (len<0) false, (len>MAX) true. */
        ExpectIntEQ(wc_SlhDsaKey_Init_id(&key, TEST_SLHDSA_DEFAULT_PARAM,
            idbuf, SLHDSA_MAX_ID_LEN + 1, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BUFFER_E));
        /* id==NULL && len==0 : (len>0) false -> falls through to Init OK. */
        ExpectIntEQ(wc_SlhDsaKey_Init_id(&key, TEST_SLHDSA_DEFAULT_PARAM,
            NULL, 0, NULL, INVALID_DEVID), 0);
        wc_SlhDsaKey_Free(&key);
        /* Valid id -> success (id!=NULL && len>0 copy path). */
        ExpectIntEQ(wc_SlhDsaKey_Init_id(&key, TEST_SLHDSA_DEFAULT_PARAM,
            idbuf, (int)sizeof(idbuf), NULL, INVALID_DEVID), 0);
        wc_SlhDsaKey_Free(&key);

        /* wc_SlhDsaKey_Init_label: (key==NULL)||(label==NULL) independence,
         * empty-label BUFFER_E, then success. */
        ExpectIntEQ(wc_SlhDsaKey_Init_label(NULL, TEST_SLHDSA_DEFAULT_PARAM,
            "lbl", NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SlhDsaKey_Init_label(&key, TEST_SLHDSA_DEFAULT_PARAM,
            NULL, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SlhDsaKey_Init_label(&key, TEST_SLHDSA_DEFAULT_PARAM,
            "", NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        /* labelLen > SLHDSA_MAX_LABEL_LEN (32): (labelLen==0) false,
         * (labelLen>MAX) true -- independence pair for the second operand. */
        ExpectIntEQ(wc_SlhDsaKey_Init_label(&key, TEST_SLHDSA_DEFAULT_PARAM,
            "0123456789012345678901234567890123456789", NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(wc_SlhDsaKey_Init_label(&key, TEST_SLHDSA_DEFAULT_PARAM,
            "lbl", NULL, INVALID_DEVID), 0);
        wc_SlhDsaKey_Free(&key);
    }
#endif /* WOLF_PRIVATE_KEY_ID */

#endif /* WOLFSSL_HAVE_SLHDSA && TEST_SLHDSA_DEFAULT_PARAM */
    return EXPECT_RESULT();
}

/* Positive size-from-param switch-arm coverage. Each compiled-in parameter
 * set hits its own case label in wc_SlhDsaKey_{Public,Sig,Private}SizeFromParam;
 * an unknown param hits the default (NOT_COMPILED_IN) arm. No keygen/sign. */
int test_wc_SlhdsaFeatureCoverage(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_SLHDSA
    /* SHAKE family switch arms. */
#ifdef WOLFSSL_SLHDSA_PARAM_128S
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE128S),
        WC_SLHDSA_SHAKE128S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE128S),
        WC_SLHDSA_SHAKE128S_SIG_LEN);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHAKE128S),
        WC_SLHDSA_SHAKE128S_PRIV_LEN);
#endif
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_128F
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE128F),
        WC_SLHDSA_SHAKE128F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE128F),
        WC_SLHDSA_SHAKE128F_SIG_LEN);
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam(SLHDSA_SHAKE128F),
        WC_SLHDSA_SHAKE128F_PRIV_LEN);
#endif
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192S
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE192S),
        WC_SLHDSA_SHAKE192S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE192S),
        WC_SLHDSA_SHAKE192S_SIG_LEN);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_192F
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE192F),
        WC_SLHDSA_SHAKE192F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE192F),
        WC_SLHDSA_SHAKE192F_SIG_LEN);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256S
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE256S),
        WC_SLHDSA_SHAKE256S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE256S),
        WC_SLHDSA_SHAKE256S_SIG_LEN);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_256F
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHAKE256F),
        WC_SLHDSA_SHAKE256F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHAKE256F),
        WC_SLHDSA_SHAKE256F_SIG_LEN);
#endif
#ifdef WOLFSSL_SLHDSA_SHA2
    /* SHA-2 family switch arms. */
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128S
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_128S),
        WC_SLHDSA_SHA2_128S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_128S),
        WC_SLHDSA_SHA2_128S_SIG_LEN);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_128F
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_128F),
        WC_SLHDSA_SHA2_128F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_128F),
        WC_SLHDSA_SHA2_128F_SIG_LEN);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192S
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_192S),
        WC_SLHDSA_SHA2_192S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_192S),
        WC_SLHDSA_SHA2_192S_SIG_LEN);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_192F
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_192F),
        WC_SLHDSA_SHA2_192F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_192F),
        WC_SLHDSA_SHA2_192F_SIG_LEN);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256S
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_256S),
        WC_SLHDSA_SHA2_256S_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_256S),
        WC_SLHDSA_SHA2_256S_SIG_LEN);
#endif
#ifdef WOLFSSL_SLHDSA_PARAM_SHA2_256F
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam(SLHDSA_SHA2_256F),
        WC_SLHDSA_SHA2_256F_PUB_LEN);
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam(SLHDSA_SHA2_256F),
        WC_SLHDSA_SHA2_256F_SIG_LEN);
#endif
#endif /* WOLFSSL_SLHDSA_SHA2 */

    /* default (unknown param) switch arm -> NOT_COMPILED_IN. */
    ExpectIntEQ(wc_SlhDsaKey_PublicSizeFromParam((enum SlhDsaParam)0x7fff),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    ExpectIntEQ(wc_SlhDsaKey_SigSizeFromParam((enum SlhDsaParam)0x7fff),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#ifndef WOLFSSL_SLHDSA_VERIFY_ONLY
    ExpectIntEQ(wc_SlhDsaKey_PrivateSizeFromParam((enum SlhDsaParam)0x7fff),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif
#endif /* WOLFSSL_HAVE_SLHDSA */
    return EXPECT_RESULT();
}

#if defined(TEST_SLHDSA_DEFAULT_PARAM) && \
    !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(WC_CRYPTOCB_KEYGEN_ID_CHECK) && \
    !defined(WC_NO_RNG) && !defined(HAVE_FIPS)
static int slhdsa_keygen_decline_cb(int devIdArg, wc_CryptoInfo* info,
    void* ctx)
{
    (void)devIdArg;
    (void)info;
    (void)ctx;
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/*
 * Testing wc_SlhDsaKey_MakeKey() on an id or label key whose device declines
 * keygen.
 */
int test_wc_slhdsa_make_key_id_dev(void)
{
    EXPECT_DECLS;
#if defined(TEST_SLHDSA_DEFAULT_PARAM) && \
    !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(WC_CRYPTOCB_KEYGEN_ID_CHECK) && \
    !defined(WC_NO_RNG) && !defined(HAVE_FIPS)
    int devId = 2410;
    SlhDsaKey key;
    WC_RNG rng;
    static const byte id[] = { 0x01, 0x02, 0x03, 0x04 };
    enum SlhDsaParam param = TEST_SLHDSA_DEFAULT_PARAM;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId, slhdsa_keygen_decline_cb,
        NULL), 0);

    ExpectIntEQ(wc_SlhDsaKey_Init_id(&key, param, id, (int)sizeof(id), NULL,
        devId), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_SlhDsaKey_Free(&key);

    ExpectIntEQ(wc_SlhDsaKey_Init_label(&key, param, "dev-key", NULL, devId),
        0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_SlhDsaKey_Free(&key);

#ifndef WOLF_CRYPTO_CB_ONLY_SLHDSA
    /* Without a registered device the key stays in software. */
    ExpectIntEQ(wc_SlhDsaKey_Init_id(&key, param, id, (int)sizeof(id), NULL,
        devId + 100), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);

    ExpectIntEQ(wc_SlhDsaKey_Init(&key, param, NULL, devId), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKey(&key, &rng), 0);
    wc_SlhDsaKey_Free(&key);
#endif

    wc_CryptoCb_UnRegisterDevice(devId);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_SLHDSA) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_FIND) && defined(TEST_SLHDSA_DEFAULT_PARAM) && \
    !defined(WOLFSSL_SLHDSA_NO_SHAKE) && defined(WOLFSSL_SHAKE256) && \
    !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    !defined(WOLF_CRYPTO_CB_ONLY_SLHDSA)
    #define TEST_SLHDSA_FIND_CB_HASH
    #define TEST_SLHDSA_FIND_CB_HASH_DEVID  0x534C4846
    #define TEST_SLHDSA_FIND_CB_HASH_SLOTS  4
    #define TEST_SLHDSA_FIND_CB_HASH_MAX    4096
#endif

#ifdef TEST_SLHDSA_FIND_CB_HASH
#ifdef WOLFSSL_SWDEV
    #include <tests/swdev/swdev_loader.h>
#endif

/* A message held by the device for one SHAKE-256 object. */
typedef struct {
    const void* obj;
    word32 len;
    byte msg[TEST_SLHDSA_FIND_CB_HASH_MAX];
} SlhDsaFindCbHashMsg;

static SlhDsaFindCbHashMsg
    test_slhdsa_find_cb_hash_msgs[TEST_SLHDSA_FIND_CB_HASH_SLOTS];
/* Set while the device hashes, so its own hashing stays in software. */
static int test_slhdsa_find_cb_hash_busy = 0;

static int test_slhdsa_find_cb_hash_find(int currentId, int algoType)
{
    if ((currentId == INVALID_DEVID) && (algoType == WC_ALGO_TYPE_HASH) &&
            !test_slhdsa_find_cb_hash_busy) {
        return TEST_SLHDSA_FIND_CB_HASH_DEVID;
    }
    return currentId;
}

/* Stands in for a device that keeps the message itself: it is given data only
 * by update calls and hashes what it holds on the final call. */
static int test_slhdsa_find_cb_hash_cb(int devIdArg, wc_CryptoInfo* info,
    void* ctx)
{
    int ret = 0;
    int i;
    SlhDsaFindCbHashMsg* m = NULL;
    wc_Shake shake;

    (void)devIdArg;
    (void)ctx;

    if ((info == NULL) || (info->algo_type != WC_ALGO_TYPE_HASH) ||
            (info->hash.type != WC_HASH_TYPE_SHAKE256)) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    for (i = 0; i < TEST_SLHDSA_FIND_CB_HASH_SLOTS; i++) {
        if (test_slhdsa_find_cb_hash_msgs[i].obj == info->hash.sha3) {
            m = &test_slhdsa_find_cb_hash_msgs[i];
        }
    }
    for (i = 0; (m == NULL) && (i < TEST_SLHDSA_FIND_CB_HASH_SLOTS); i++) {
        if (test_slhdsa_find_cb_hash_msgs[i].obj == NULL) {
            m = &test_slhdsa_find_cb_hash_msgs[i];
            m->obj = info->hash.sha3;
            m->len = 0;
        }
    }
    if (m == NULL) {
        return WC_NO_ERR_TRACE(WC_HW_E);
    }

    if (info->hash.in != NULL) {
        if (info->hash.inSz > (word32)sizeof(m->msg) - m->len) {
            ret = WC_NO_ERR_TRACE(BUFFER_E);
        }
        else {
            XMEMCPY(m->msg + m->len, info->hash.in, info->hash.inSz);
            m->len += info->hash.inSz;
        }
    }
    if ((ret == 0) && (info->hash.digest != NULL)) {
        test_slhdsa_find_cb_hash_busy = 1;
        ret = wc_InitShake256(&shake, NULL, INVALID_DEVID);
        if (ret == 0) {
            ret = wc_Shake256_Update(&shake, m->msg, m->len);
            if (ret == 0) {
                ret = wc_Shake256_Final(&shake, info->hash.digest,
                    info->hash.outSz);
            }
            wc_Shake256_Free(&shake);
        }
        test_slhdsa_find_cb_hash_busy = 0;
        m->obj = NULL;
    }

    return ret;
}
#endif /* TEST_SLHDSA_FIND_CB_HASH */

/* A device that a finder gives the key's hashing to must see every byte of
 * each message. The key it makes is then the key software makes, and it
 * accepts only a real signature. */
int test_wc_slhdsa_find_cb_hash(void)
{
    EXPECT_DECLS;
#ifdef TEST_SLHDSA_FIND_CB_HASH
    SlhDsaKey key;
    byte seeds[3][TEST_SLHDSA_DEFAULT_SEED_LEN];
    byte pubSw[TEST_SLHDSA_DEFAULT_PUB_LEN];
    byte pubDev[TEST_SLHDSA_DEFAULT_PUB_LEN];
    byte msg[] = "SLH-DSA find callback hashing";
    byte* sig = NULL;
    word32 pubSwLen = (word32)sizeof(pubSw);
    word32 pubDevLen = (word32)sizeof(pubDev);
    word32 n = TEST_SLHDSA_DEFAULT_SEED_LEN;
    word32 sigLen = TEST_SLHDSA_DEFAULT_SIG_LEN;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(seeds[0], 0x01, n);
    XMEMSET(seeds[1], 0x02, n);
    XMEMSET(seeds[2], 0x03, n);
    XMEMSET(test_slhdsa_find_cb_hash_msgs, 0,
        sizeof(test_slhdsa_find_cb_hash_msgs));

    ExpectNotNull(sig = (byte*)XMALLOC(TEST_SLHDSA_DEFAULT_SIG_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    wc_CryptoCb_SetDeviceFindCb(NULL);
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, seeds[0], n, seeds[1], n,
        seeds[2], n), SEED_OK);
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&key, pubSw, &pubSwLen), 0);
    wc_SlhDsaKey_Free(&key);

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_SLHDSA_FIND_CB_HASH_DEVID,
        test_slhdsa_find_cb_hash_cb, NULL), 0);
    wc_CryptoCb_SetDeviceFindCb(test_slhdsa_find_cb_hash_find);

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, TEST_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, seeds[0], n, seeds[1], n,
        seeds[2], n), SEED_OK);
    ExpectIntEQ(wc_SlhDsaKey_ExportPublic(&key, pubDev, &pubDevLen), 0);
    ExpectIntEQ(pubDevLen, pubSwLen);
    ExpectBufEQ(pubDev, pubSw, pubSwLen);

    if (sig != NULL) {
        ExpectIntEQ(wc_SlhDsaKey_SignDeterministic(&key, NULL, 0, msg,
            (word32)sizeof(msg), sig, &sigLen), 0);
        ExpectIntEQ(wc_SlhDsaKey_Verify(&key, NULL, 0, msg,
            (word32)sizeof(msg), sig, sigLen), 0);
        XMEMSET(sig, 0, TEST_SLHDSA_DEFAULT_SIG_LEN);
        ExpectIntEQ(wc_SlhDsaKey_Verify(&key, NULL, 0, msg,
            (word32)sizeof(msg), sig, sigLen),
            WC_NO_ERR_TRACE(SIG_VERIFY_E));
    }
    wc_SlhDsaKey_Free(&key);

    /* Put back the finder the test harness uses. */
#ifdef WOLFSSL_SWDEV
    wc_CryptoCb_SetDeviceFindCb(wc_SwDev_FindCb);
#else
    wc_CryptoCb_SetDeviceFindCb(NULL);
#endif
    wc_CryptoCb_UnRegisterDevice(TEST_SLHDSA_FIND_CB_HASH_DEVID);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#ifdef TEST_SLHDSA_DEFAULT_PARAM
    #undef TEST_SLHDSA_DEFAULT_PARAM
    #undef TEST_SLHDSA_DEFAULT_SIG_LEN
    #undef TEST_SLHDSA_DEFAULT_PRIV_LEN
    #undef TEST_SLHDSA_DEFAULT_PUB_LEN
    #undef TEST_SLHDSA_DEFAULT_SEED_LEN
#endif

/* Gate the streamed-CertificateVerify WANT_WRITE resume test: needs an SLH-DSA
 * 128f leaf (the ~17KB signature spans multiple records, taking the streaming
 * send path) chained to the shared 128s root, TLS 1.3 with the streaming path
 * compiled in, a signing (not verify-only) build, and the memio test harness.
 * Works with whichever 128f/128s hash family is compiled in (SHAKE preferred,
 * else SHA2) so a SHAKE-disabled (--enable-slhdsa=sha2) build still runs it. */
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(WOLFSSL_TLS13) && defined(WOLFSSL_TLS13_STREAM_CERT_VERIFY) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    ((defined(WOLFSSL_SLHDSA_PARAM_128F) &&                                    \
      defined(WOLFSSL_SLHDSA_PARAM_128S)) ||                                   \
     (defined(WOLFSSL_SLHDSA_PARAM_SHA2_128F) &&                              \
      defined(WOLFSSL_SLHDSA_PARAM_SHA2_128S)))
    #define TEST_SLHDSA_STREAM_CV_WANT_WRITE
    #if defined(WOLFSSL_SLHDSA_PARAM_128F) && defined(WOLFSSL_SLHDSA_PARAM_128S)
        #define SLHDSA_CV_FAM "shake"
    #else
        #define SLHDSA_CV_FAM "sha2"
    #endif
#endif

#ifdef TEST_SLHDSA_STREAM_CV_WANT_WRITE
/* The server's SLH-DSA-128f flight puts two oversized handshake messages on the
 * wire, the certificate and the CertificateVerify. The callback counts
 * oversized records and returns WANT_WRITE on a chosen one, interrupting a
 * streamed CertificateVerify mid-flight, which the blocking .conf handshakes
 * never do. Note the scope: where the flight is flushed as a single write the
 * retry happens below SendTls13CertificateVerify, so this does not by itself
 * reach the fragOffset != 0 resume branch. */
struct slhdsa_wwrite_ctx {
    int bigWritesUntilWantWrite;  /* 1-based index of the record to interrupt */
    int repeatStalls;    /* WANT_WRITEs to fire on that record before it goes */
    int bigSeen;         /* oversized records written so far */
    struct test_memio_ctx* memio;
};

static int slhdsa_want_write_send_cb(WOLFSSL* ssl, char* data, int sz,
    void* ctx)
{
    struct slhdsa_wwrite_ctx* ww = (struct slhdsa_wwrite_ctx*)ctx;

    if (sz > 8000) {
        ww->bigSeen++;
        /* Only the record named by bigWritesUntilWantWrite is interrupted, and
         * it is stalled repeatStalls times so the same record has to be
         * re-sent more than once. */
        if (ww->bigWritesUntilWantWrite == ww->bigSeen &&
                ww->repeatStalls > 0) {
            ww->repeatStalls--;
            ww->bigSeen--;   /* the record has not been written yet */
            return WOLFSSL_CBIO_ERR_WANT_WRITE;
        }
    }
    return test_memio_write_cb(ssl, data, sz, ww->memio);
}

/* Run one SLH-DSA-128f TLS 1.3 handshake over memio. targetBig names the
 * oversized record to interrupt (1-based, 0 to interrupt none) and stalls is
 * how many WANT_WRITEs to fire on it. Returns 0 when the handshake completed.
 * *bigSeen receives the number of oversized records the server wrote and
 * *stallsLeft the stalls that were never consumed.
 *
 * Two passes are needed because the server's record batching is build
 * dependent: some configurations flush the whole flight as one oversized
 * write, others emit the Certificate and the CertificateVerify separately. The
 * CertificateVerify is always the LAST oversized record, so callers count them
 * with targetBig 0 first and then interrupt that index. Interrupting the
 * Certificate instead trips a known memio harness limitation. */
static int slhdsa_cv_stall_handshake(int targetBig, int stalls, int* bigSeen,
    int* stallsLeft)
{
    int ret = -1;
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    struct slhdsa_wwrite_ctx ww_s;
    const char* svrCert =
        "./certs/slhdsa/server-slhdsa-" SLHDSA_CV_FAM "-128f.pem";
    const char* svrKey  =
        "./certs/slhdsa/server-slhdsa-" SLHDSA_CV_FAM "-128f-priv.pem";
    const char* caCert  =
        "./certs/slhdsa/root-slhdsa-" SLHDSA_CV_FAM "-128s.pem";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(&ww_s, 0, sizeof(ww_s));

    ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (ctx_s == NULL || ctx_c == NULL) {
        goto cleanup;
    }
    if (wolfSSL_CTX_use_certificate_chain_file(ctx_s, svrCert)
            != WOLFSSL_SUCCESS) {
        goto cleanup;
    }
    if (wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKey, WOLFSSL_FILETYPE_PEM)
            != WOLFSSL_SUCCESS) {
        goto cleanup;
    }
    if (wolfSSL_CTX_load_verify_locations(ctx_c, caCert, NULL)
            != WOLFSSL_SUCCESS) {
        goto cleanup;
    }
    wolfSSL_SetIORecv(ctx_s, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_s, test_memio_write_cb);
    wolfSSL_SetIORecv(ctx_c, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_c, test_memio_write_cb);

    ssl_s = wolfSSL_new(ctx_s);
    ssl_c = wolfSSL_new(ctx_c);
    if (ssl_s == NULL || ssl_c == NULL) {
        goto cleanup;
    }
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);

    ww_s.bigWritesUntilWantWrite = targetBig;
    ww_s.repeatStalls = stalls;
    ww_s.memio = &test_ctx;
    wolfSSL_SetIOWriteCtx(ssl_s, &ww_s);
    wolfSSL_SSLSetIOSend(ssl_s, slhdsa_want_write_send_cb);

    ret = test_memio_do_handshake(ssl_c, ssl_s, 100, NULL);
    if (ret == 0 && (!wolfSSL_is_init_finished(ssl_c) ||
                     !wolfSSL_is_init_finished(ssl_s))) {
        ret = -1;
    }

cleanup:
    if (bigSeen != NULL)
        *bigSeen = ww_s.bigSeen;
    if (stallsLeft != NULL)
        *stallsLeft = ww_s.repeatStalls;
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    return ret;
}
#endif /* TEST_SLHDSA_STREAM_CV_WANT_WRITE */

int test_slhdsa_tls13_certverify_want_write(void)
{
    EXPECT_DECLS;
#ifdef TEST_SLHDSA_STREAM_CV_WANT_WRITE
    int bigSeen = 0;
    int stallsLeft = 0;

    /* Count the server's oversized records without interrupting anything. */
    ExpectIntEQ(slhdsa_cv_stall_handshake(0, 0, &bigSeen, NULL), 0);
    ExpectIntGT(bigSeen, 0);

    /* Interrupt the CertificateVerify, which is the last oversized record,
     * once. Completing anyway means the retried send re-emitted identical
     * bytes and the transcript stayed consistent. */
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(slhdsa_cv_stall_handshake(bigSeen, 1, NULL, &stallsLeft),
            0);
        /* The stall has to have been consumed, otherwise the callback never
         * interrupted anything and the test proved nothing. */
        ExpectIntEQ(stallsLeft, 0);
    }
#endif /* TEST_SLHDSA_STREAM_CV_WANT_WRITE */
    return EXPECT_RESULT();
}

/* The single-stall test above leaves the repeated case open: a non-blocking
 * peer can return WANT_WRITE many times for the same record. Stall one
 * CertificateVerify record several times, which must keep emitting identical
 * bytes. */
int test_slhdsa_tls13_certverify_multi_stall(void)
{
    EXPECT_DECLS;
#ifdef TEST_SLHDSA_STREAM_CV_WANT_WRITE
    int bigSeen = 0;
    int stallsLeft = 0;

    ExpectIntEQ(slhdsa_cv_stall_handshake(0, 0, &bigSeen, NULL), 0);
    ExpectIntGT(bigSeen, 0);

    /* Fire five WANT_WRITEs on the same CertificateVerify fragment. */
    if (EXPECT_SUCCESS()) {
        ExpectIntEQ(slhdsa_cv_stall_handshake(bigSeen, 5, NULL, &stallsLeft),
            0);
        ExpectIntEQ(stallsLeft, 0);
    }
#endif /* TEST_SLHDSA_STREAM_CV_WANT_WRITE */
    return EXPECT_RESULT();
}

#ifdef TEST_SLHDSA_STREAM_CV_WANT_WRITE
    #undef TEST_SLHDSA_STREAM_CV_WANT_WRITE
    #undef SLHDSA_CV_FAM
#endif

/* The streamed CertificateVerify path is enabled for ML-DSA and Falcon too,
 * not just SLH-DSA: it triggers whenever the body exceeds one record, which a
 * negotiated max_fragment_length makes reachable with a much smaller
 * signature. Drive it with an ML-DSA leaf under a 512 byte fragment limit so
 * the streaming send is covered for a non-SLH-DSA algorithm. */
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFSSL_MLDSA_NO_SIGN) && \
    !defined(WOLFSSL_MLDSA_NO_VERIFY) && defined(WOLFSSL_TLS13) && \
    defined(WOLFSSL_TLS13_STREAM_CERT_VERIFY) && \
    defined(HAVE_MAX_FRAGMENT) && !defined(WOLFSSL_NO_ML_DSA_65) && \
    !defined(WOLFSSL_NO_ML_DSA_87) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    #define TEST_MLDSA_STREAM_CV_MAXFRAG
#endif

int test_mldsa_tls13_certverify_maxfrag_stream(void)
{
    EXPECT_DECLS;
#ifdef TEST_MLDSA_STREAM_CV_MAXFRAG
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char msg[] = "maxfrag mldsa stream";
    char readBuf[sizeof(msg)];
    const char* svrCert = "./certs/mldsa/mldsa65-leaf87ca-cert.pem";
    const char* svrKey  = "./certs/mldsa/mldsa65-leaf87ca-key.pem";
    const char* caCert  = "./certs/mldsa/mldsa87-ca-cert.pem";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_file(ctx_s, svrCert),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, svrKey,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    wolfSSL_SetIORecv(ctx_s, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_s, test_memio_write_cb);

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caCert, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_SetIORecv(ctx_c, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_c, test_memio_write_cb);

    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);

    /* 512 byte plaintext limit, well under the ML-DSA-65 signature, so the
     * server's CertificateVerify must be streamed across records. */
    ExpectIntEQ(wolfSSL_UseMaxFragment(ssl_c, WOLFSSL_MFL_2_9),
        WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 100, NULL), 0);
    ExpectTrue(wolfSSL_is_init_finished(ssl_c));
    ExpectTrue(wolfSSL_is_init_finished(ssl_s));

    XMEMSET(readBuf, 0, sizeof(readBuf));
    ExpectIntEQ(wolfSSL_write(ssl_s, msg, (int)sizeof(msg)), (int)sizeof(msg));
    ExpectIntEQ(wolfSSL_read(ssl_c, readBuf, (int)sizeof(readBuf)),
        (int)sizeof(msg));
    ExpectStrEQ(readBuf, msg);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif /* TEST_MLDSA_STREAM_CV_MAXFRAG */
    return EXPECT_RESULT();
}

#ifdef TEST_MLDSA_STREAM_CV_MAXFRAG
    #undef TEST_MLDSA_STREAM_CV_MAXFRAG
#endif

/* Not built with WOLFSSL_BLIND_PRIVATE_KEY: wolfSSL_CTX_check_private_key
 * unblinds ctx->privateKey with ctx->privateKeyMask, and a key referenced by
 * id or label never gets a mask because blinding only happens when real key
 * material is loaded. The unblind then returns NULL and the check fails before
 * check_cert_key runs. That is independent of the key algorithm, an RSA device
 * key behaves the same way, so it is not something to work around here. */
#if defined(WOLFSSL_HAVE_SLHDSA) && defined(WOLF_PRIVATE_KEY_ID) && \
    !defined(NO_CHECK_PRIVATE_KEY) && defined(WOLF_CRYPTO_CB) && \
    !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    !defined(WOLFSSL_BLIND_PRIVATE_KEY) && \
    defined(WOLFSSL_SLHDSA_PARAM_128S) && !defined(NO_TLS)
    #define TEST_SLHDSA_DEV_KEY
    #define TEST_SLHDSA_DEV_DEVID 0x51484453
#endif

#ifdef TEST_SLHDSA_DEV_KEY
/* Stands in for a device holding the SLH-DSA private key. Only the
 * private-against-public check is served; counting it proves the SLH-DSA arm
 * of that check was taken rather than silently skipped. */
static int slhdsa_dev_key_cb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    int* checks = (int*)ctx;

    (void)devIdArg;

    if ((info != NULL) && (info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_PQC_SIG_CHECK_PRIV_KEY) &&
            (info->pk.pqc_sig_check.type == WC_PQC_SIG_TYPE_SLHDSA)) {
        if (checks != NULL) {
            (*checks)++;
        }
        return 0;
    }

    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif /* TEST_SLHDSA_DEV_KEY */

/* An SLH-DSA private key held in a device and referenced by id or label must
 * be accepted against an SLH-DSA certificate. The parameter set cannot be
 * recovered from an identifier, so it is carried from the certificate's key
 * OID down to wc_SlhDsaKey_Init_id / wc_SlhDsaKey_Init_label. */
int test_slhdsa_dev_private_key(void)
{
    EXPECT_DECLS;
#ifdef TEST_SLHDSA_DEV_KEY
    static const unsigned char keyId[] = { 0x01, 0x02, 0x03, 0x04 };
    static const char keyLabel[] = "slhdsa-device-key";
    WOLFSSL_CTX* ctx = NULL;
    const char* svrCert = "./certs/slhdsa/server-slhdsa-shake-128s.pem";
    int checks = 0;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_SLHDSA_DEV_DEVID,
        slhdsa_dev_key_cb, &checks), 0);

    /* The certificate supplies the SLH-DSA key OID the device key is matched
     * against, so it has to be loaded first. */
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_file(ctx, svrCert),
        WOLFSSL_SUCCESS);

    /* Checking the pair is what builds the device key for the certificate's
     * algorithm. Before the device-key path knew about SLH-DSA no key could be
     * constructed and the check failed. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Id(ctx, keyId, (long)sizeof(keyId),
        TEST_SLHDSA_DEV_DEVID), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_check_private_key(ctx), WOLFSSL_SUCCESS);
    ExpectIntEQ(checks, 1);

    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_Label(ctx, keyLabel,
        TEST_SLHDSA_DEV_DEVID), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_check_private_key(ctx), WOLFSSL_SUCCESS);
    /* One private-against-public check per call, each dispatched as SLH-DSA. */
    ExpectIntEQ(checks, 2);

    wolfSSL_CTX_free(ctx);
    wc_CryptoCb_UnRegisterDevice(TEST_SLHDSA_DEV_DEVID);
#endif /* TEST_SLHDSA_DEV_KEY */
    return EXPECT_RESULT();
}

#ifdef TEST_SLHDSA_DEV_KEY
    #undef TEST_SLHDSA_DEV_KEY
    #undef TEST_SLHDSA_DEV_DEVID
#endif

/* A post-quantum client certificate must not be usable for TLS 1.2 client
 * authentication. No signature scheme below TLS 1.3 covers a PQC key, and the
 * TLS 1.2 CertificateVerify record is sized for a classic signature, so the
 * handshake has to fail rather than emit a message sized from the PQC
 * signature length. */
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(WOLFSSL_SLHDSA_PARAM_128S) && !defined(WOLFSSL_NO_TLS12) && \
    !defined(NO_RSA) && !defined(NO_CERTS) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    #define TEST_SLHDSA_TLS12_CLIENT_AUTH
#endif

int test_slhdsa_tls12_client_cert_rejected(void)
{
    EXPECT_DECLS;
#ifdef TEST_SLHDSA_TLS12_CLIENT_AUTH
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* cliCert = "./certs/slhdsa/client-slhdsa-shake-128s.pem";
    const char* cliKey  = "./certs/slhdsa/client-slhdsa-shake-128s-priv.pem";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    /* Server keeps a classic certificate and asks for client authentication. */
    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_2_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_file(ctx_s,
        "./certs/server-cert.pem"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, "./certs/server-key.pem",
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_verify(ctx_s, WOLFSSL_VERIFY_PEER, NULL);
    wolfSSL_SetIORecv(ctx_s, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_s, test_memio_write_cb);

    /* Client holds an SLH-DSA certificate and key, which it cannot sign a
     * TLS 1.2 CertificateVerify with. */
    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_2_client_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_file(ctx_c, cliCert),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_c, cliKey,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    wolfSSL_CTX_set_verify(ctx_c, WOLFSSL_VERIFY_NONE, NULL);
    wolfSSL_SetIORecv(ctx_c, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_c, test_memio_write_cb);

    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);

    /* Must fail, and must fail while choosing a signature scheme rather than
     * by building a CertificateVerify from an SLH-DSA key. PickHashSigAlgo
     * finds no scheme the certificate can use below TLS 1.3, so
     * DoCertificateRequest returns INVALID_PARAMETER. Pinning the code keeps
     * the test honest: without the version gate the client would instead reach
     * SendCertificateVerify and over-read its record buffer. */
    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), INVALID_PARAMETER);
    ExpectFalse(wolfSSL_is_init_finished(ssl_c));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif /* TEST_SLHDSA_TLS12_CLIENT_AUTH */
    return EXPECT_RESULT();
}

#ifdef TEST_SLHDSA_TLS12_CLIENT_AUTH
    #undef TEST_SLHDSA_TLS12_CLIENT_AUTH
#endif

/* A CertificateVerify that does not verify against the peer certificate's key
 * must abort the handshake. The server presents its own certificate but signs
 * with the client key: same parameter set, different key, so the signature is
 * well formed and the failure is decided by wc_SlhDsaKey_Verify rather than by
 * chain building or scheme matching. */
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY) && \
    defined(WOLFSSL_SLHDSA_PARAM_128S) && defined(WOLFSSL_TLS13) && \
    defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES)
    #define TEST_SLHDSA_BAD_CV
#endif

int test_slhdsa_tls13_certverify_bad_signature(void)
{
    EXPECT_DECLS;
#ifdef TEST_SLHDSA_BAD_CV
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    const char* svrCert = "./certs/slhdsa/server-slhdsa-shake-128s.pem";
    const char* wrongKey =
        "./certs/slhdsa/client-slhdsa-shake-128s-priv.pem";
    const char* caCert = "./certs/slhdsa/root-slhdsa-shake-128s.pem";

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectNotNull(ctx_s = wolfSSL_CTX_new(wolfTLSv1_3_server_method()));
    ExpectIntEQ(wolfSSL_CTX_use_certificate_chain_file(ctx_s, svrCert),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx_s, wrongKey,
        WOLFSSL_FILETYPE_PEM), WOLFSSL_SUCCESS);
    wolfSSL_SetIORecv(ctx_s, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_s, test_memio_write_cb);

    ExpectNotNull(ctx_c = wolfSSL_CTX_new(wolfTLSv1_3_client_method()));
    ExpectIntEQ(wolfSSL_CTX_load_verify_locations(ctx_c, caCert, NULL),
        WOLFSSL_SUCCESS);
    wolfSSL_SetIORecv(ctx_c, test_memio_read_cb);
    wolfSSL_SetIOSend(ctx_c, test_memio_write_cb);

    ExpectNotNull(ssl_s = wolfSSL_new(ctx_s));
    ExpectNotNull(ssl_c = wolfSSL_new(ctx_c));
    wolfSSL_SetIOReadCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_s, &test_ctx);
    wolfSSL_SetIOReadCtx(ssl_c, &test_ctx);
    wolfSSL_SetIOWriteCtx(ssl_c, &test_ctx);

    ExpectIntNE(test_memio_do_handshake(ssl_c, ssl_s, 20, NULL), 0);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), SIG_VERIFY_E);
    ExpectFalse(wolfSSL_is_init_finished(ssl_c));

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif /* TEST_SLHDSA_BAD_CV */
    return EXPECT_RESULT();
}

#ifdef TEST_SLHDSA_BAD_CV
    #undef TEST_SLHDSA_BAD_CV
#endif

/* Map every compiled-in SLH-DSA signature scheme from its wire code point to
 * the public key OID sum, covering both DecodeSigAlg's SLH-DSA arm and the
 * wolfSSL_get_sigalg_info cases. */
int test_slhdsa_get_sigalg_info(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SLHDSA) && defined(OPENSSL_EXTRA)
    static const struct {
        byte minor;
        int  keyOidSum;
    } schemes[] = {
    #if defined(WOLFSSL_SLHDSA_SHA2) && defined(WOLFSSL_SLHDSA_PARAM_SHA2_128S)
        { SLHDSA_SHA2_128S_SA_MINOR,  SLH_DSA_SHA2_128Sk  },
    #endif
    #if defined(WOLFSSL_SLHDSA_SHA2) && defined(WOLFSSL_SLHDSA_PARAM_SHA2_128F)
        { SLHDSA_SHA2_128F_SA_MINOR,  SLH_DSA_SHA2_128Fk  },
    #endif
    #if defined(WOLFSSL_SLHDSA_SHA2) && defined(WOLFSSL_SLHDSA_PARAM_SHA2_192S)
        { SLHDSA_SHA2_192S_SA_MINOR,  SLH_DSA_SHA2_192Sk  },
    #endif
    #if defined(WOLFSSL_SLHDSA_SHA2) && defined(WOLFSSL_SLHDSA_PARAM_SHA2_192F)
        { SLHDSA_SHA2_192F_SA_MINOR,  SLH_DSA_SHA2_192Fk  },
    #endif
    #if defined(WOLFSSL_SLHDSA_SHA2) && defined(WOLFSSL_SLHDSA_PARAM_SHA2_256S)
        { SLHDSA_SHA2_256S_SA_MINOR,  SLH_DSA_SHA2_256Sk  },
    #endif
    #if defined(WOLFSSL_SLHDSA_SHA2) && defined(WOLFSSL_SLHDSA_PARAM_SHA2_256F)
        { SLHDSA_SHA2_256F_SA_MINOR,  SLH_DSA_SHA2_256Fk  },
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_128S
        { SLHDSA_SHAKE_128S_SA_MINOR, SLH_DSA_SHAKE_128Sk },
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_128F
        { SLHDSA_SHAKE_128F_SA_MINOR, SLH_DSA_SHAKE_128Fk },
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_192S
        { SLHDSA_SHAKE_192S_SA_MINOR, SLH_DSA_SHAKE_192Sk },
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_192F
        { SLHDSA_SHAKE_192F_SA_MINOR, SLH_DSA_SHAKE_192Fk },
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_256S
        { SLHDSA_SHAKE_256S_SA_MINOR, SLH_DSA_SHAKE_256Sk },
    #endif
    #ifdef WOLFSSL_SLHDSA_PARAM_256F
        { SLHDSA_SHAKE_256F_SA_MINOR, SLH_DSA_SHAKE_256Fk },
    #endif
        { 0, 0 } /* terminator, keeps the array non-empty */
    };
    size_t i;
    int hashOid = 0;
    int keyOid = 0;

    for (i = 0; i < (sizeof(schemes) / sizeof(schemes[0])) - 1; i++) {
        hashOid = 0;
        keyOid = 0;
        ExpectIntEQ(wolfSSL_get_sigalg_info(SLHDSA_SA_MAJOR,
            schemes[i].minor, &hashOid, &keyOid), 0);
        ExpectIntEQ(keyOid, schemes[i].keyOidSum);
    }

    /* An SLH-DSA major with a minor that is not a scheme stays unmapped. */
    ExpectIntEQ(wolfSSL_get_sigalg_info(SLHDSA_SA_MAJOR, 0x7F, &hashOid,
        &keyOid), BAD_FUNC_ARG);

    /* NULL outputs are rejected. */
    ExpectIntEQ(wolfSSL_get_sigalg_info(SLHDSA_SA_MAJOR,
        SLHDSA_SHAKE_128S_SA_MINOR, NULL, &keyOid), BAD_FUNC_ARG);
    ExpectIntEQ(wolfSSL_get_sigalg_info(SLHDSA_SA_MAJOR,
        SLHDSA_SHAKE_128S_SA_MINOR, &hashOid, NULL), BAD_FUNC_ARG);
#endif /* WOLFSSL_HAVE_SLHDSA && OPENSSL_EXTRA */
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_SLHDSA) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_FREE)
    #define TEST_SLHDSA_CB_FREE
    #define TEST_SLHDSA_CB_FREE_DEVID 0x534C4844
#endif

#ifdef TEST_SLHDSA_CB_FREE
/* What the free callback saw, so the test can check the contract rather than
 * just that something fired. */
typedef struct {
    int frees;        /* matching free callbacks seen */
    int badObj;       /* callback was handed the wrong object */
    int wiped;        /* callback saw a key already cleaned up */
    int ret;          /* what the callback returns */
    const void* obj;  /* object the free is expected to name */
} SlhDsaCbFreeCtx;

/* Stands in for a device holding state for the key. Counting the call proves
 * wc_SlhDsaKey_Free told the device rather than only cleaning up in software,
 * which would leave the device side of the key behind. */
static int slhdsa_cb_free_cb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    SlhDsaCbFreeCtx* seen = (SlhDsaCbFreeCtx*)ctx;

    (void)devIdArg;

    if ((seen != NULL) && (info != NULL) &&
            (info->algo_type == WC_ALGO_TYPE_FREE) &&
            (info->free.algo == WC_ALGO_TYPE_PK) &&
            (info->free.type == WC_PK_TYPE_PQC_SIG_KEYGEN) &&
            (info->free.subType == WC_PQC_SIG_TYPE_SLHDSA)) {
        const SlhDsaKey* slh = (const SlhDsaKey*)info->free.obj;

        seen->frees++;
        if ((slh == NULL) || ((const void*)slh != seen->obj)) {
            seen->badObj++;
        }
        /* The device gets the key while it is still whole: it may need to
         * read it to release the right resource, so the software wipe has
         * to come after this call, not before. */
        else if ((slh->devId != TEST_SLHDSA_CB_FREE_DEVID) ||
                 (slh->params == NULL)) {
            seen->wiped++;
        }
        return seen->ret;
    }

    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif /* TEST_SLHDSA_CB_FREE */

/* Freeing a key that names a device has to tell that device, so it can
 * release what it holds. A key with no device must not, and neither must a
 * second free of a key already freed: a freed key names no device. A device
 * that reports an error does not stop the software cleanup. */
int test_slhdsa_cb_free(void)
{
    EXPECT_DECLS;
#ifdef TEST_SLHDSA_CB_FREE
    SlhDsaKey key;
    SlhDsaCbFreeCtx seen;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&seen, 0, sizeof(seen));
    seen.obj = &key;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_SLHDSA_CB_FREE_DEVID,
        slhdsa_cb_free_cb, &seen), 0);

    ExpectIntEQ(wc_SlhDsaKey_Init(&key, WC_SLHDSA_DEFAULT_PARAM, NULL,
        TEST_SLHDSA_CB_FREE_DEVID), 0);
    wc_SlhDsaKey_Free(&key);
    ExpectIntEQ(seen.frees, 1);
    ExpectIntEQ(seen.badObj, 0);
    ExpectIntEQ(seen.wiped, 0);
    ExpectIntEQ(key.devId, INVALID_DEVID);
    ExpectNull(key.params);

    wc_SlhDsaKey_Free(&key);
    ExpectIntEQ(seen.frees, 1);

    /* A device that fails still leaves the key cleaned up locally. */
    seen.ret = WC_NO_ERR_TRACE(WC_HW_E);
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, WC_SLHDSA_DEFAULT_PARAM, NULL,
        TEST_SLHDSA_CB_FREE_DEVID), 0);
    wc_SlhDsaKey_Free(&key);
    ExpectIntEQ(seen.frees, 2);
    ExpectIntEQ(key.devId, INVALID_DEVID);
    ExpectNull(key.params);
    seen.ret = 0;

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_SlhDsaKey_Init(&key, WC_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    wc_SlhDsaKey_Free(&key);
    ExpectIntEQ(seen.frees, 2);

    wc_CryptoCb_UnRegisterDevice(TEST_SLHDSA_CB_FREE_DEVID);
#endif
    return EXPECT_RESULT();
}

/* SLH-DSA keygen from caller seeds succeeds and returns SEED_OK, the service
 * indicator for a seed-input call (api.h). */
int test_wc_SlhDsaKey_seed_service_indicator(void)
{
    EXPECT_DECLS;
/* wc_slhdsa.h declares wc_SlhDsaKey_MakeKeyWithRandom() only under
 * #ifndef WOLFSSL_SLHDSA_VERIFY_ONLY. */
#if defined(WOLFSSL_HAVE_SLHDSA) && !defined(WOLFSSL_SLHDSA_VERIFY_ONLY)
    SlhDsaKey key;
    /* PK is PK.seed || PK.root, n bytes each (FIPS 205 sec 9.1), so n is half
     * of PublicSize. */
    byte seeds[3][WC_SLHDSA_N_256];  /* n is at most 32 */
    int n = 0;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(seeds, 0x5a, sizeof(seeds));

    ExpectIntEQ(wc_SlhDsaKey_Init(&key, WC_SLHDSA_DEFAULT_PARAM, NULL,
        INVALID_DEVID), 0);
    ExpectIntGT(n = wc_SlhDsaKey_PublicSize(&key), 0);
    n /= 2;
    /* Valid key, valid randomness: performed, and reported non-approved. */
    ExpectIntEQ(wc_SlhDsaKey_MakeKeyWithRandom(&key, seeds[0], (word32)n,
        seeds[1], (word32)n, seeds[2], (word32)n), SEED_OK);

    wc_SlhDsaKey_Free(&key);
#endif
    return EXPECT_RESULT();
}
