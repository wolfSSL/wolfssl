/* test_sha256.c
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

#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/types.h>
#include <tests/api/api.h>
#include <tests/api/test_sha256.h>
#include <tests/api/test_digest.h>

/*******************************************************************************
 * SHA-256
 ******************************************************************************/

/*
 * Unit test for the wc_InitSha256()
 */
int test_wc_InitSha256(void)
{
    EXPECT_DECLS;
#ifndef NO_SHA256
    DIGEST_INIT_AND_INIT_EX_TEST(wc_Sha256, Sha256);
#endif
    return EXPECT_RESULT();
} /* END test_wc_InitSha256 */

/*
 *  Tesing wc_Sha256Update()
 */
int test_wc_Sha256Update(void)
{
    EXPECT_DECLS;
#ifndef NO_SHA256
    DIGEST_UPDATE_TEST(wc_Sha256, Sha256);
#if !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    {
        wc_Sha256 sha256;
        byte      data[1] = { 0 };

        /* Over the per-call maximum, then past 2^61 - 1 message bytes. */
        ExpectIntEQ(wc_InitSha256(&sha256), 0);
        ExpectIntEQ(wc_Sha256Update(&sha256, data, WC_MAX_INPUT_SZ + 1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        sha256.hiLen = WOLFSSL_MAX_32BIT >> 3;
        sha256.loLen = WOLFSSL_MAX_32BIT;
        ExpectIntEQ(wc_Sha256Update(&sha256, data, 1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        wc_Sha256Free(&sha256);
    }
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha256Update() */

/*
 * Unit test on wc_Sha256Final
 */
int test_wc_Sha256Final(void)
{
    EXPECT_DECLS;
#ifndef NO_SHA256
    DIGEST_FINAL_TEST(wc_Sha256, Sha256, SHA256);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha256Final */

/*
 * Unit test on wc_Sha256FinalRaw
 */
int test_wc_Sha256FinalRaw(void)
{
    EXPECT_DECLS;
#if !defined(NO_SHA256) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_DEVCRYPTO) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 3))) && \
    !defined(WOLFSSL_NO_HASH_RAW)
    DIGEST_FINAL_RAW_TEST(wc_Sha256, Sha256, SHA256,
        "\x6a\x09\xe6\x67\xbb\x67\xae\x85"
        "\x3c\x6e\xf3\x72\xa5\x4f\xf5\x3a"
        "\x51\x0e\x52\x7f\x9b\x05\x68\x8c"
        "\x1f\x83\xd9\xab\x5b\xe0\xcd\x19");
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha256Final */

#define SHA256_KAT_CNT     7
int test_wc_Sha256_KATs(void)
{
    EXPECT_DECLS;
#ifndef NO_SHA256
    DIGEST_KATS_TEST_VARS(wc_Sha256, SHA256);

    DIGEST_KATS_ADD("", 0,
        "\xe3\xb0\xc4\x42\x98\xfc\x1c\x14"
        "\x9a\xfb\xf4\xc8\x99\x6f\xb9\x24"
        "\x27\xae\x41\xe4\x64\x9b\x93\x4c"
        "\xa4\x95\x99\x1b\x78\x52\xb8\x55");
    DIGEST_KATS_ADD("a", 1,
        "\xca\x97\x81\x12\xca\x1b\xbd\xca"
        "\xfa\xc2\x31\xb3\x9a\x23\xdc\x4d"
        "\xa7\x86\xef\xf8\x14\x7c\x4e\x72"
        "\xb9\x80\x77\x85\xaf\xee\x48\xbb");
    DIGEST_KATS_ADD("abc", 3,
        "\xba\x78\x16\xbf\x8f\x01\xcf\xea"
        "\x41\x41\x40\xde\x5d\xae\x22\x23"
        "\xb0\x03\x61\xa3\x96\x17\x7a\x9c"
        "\xb4\x10\xff\x61\xf2\x00\x15\xad");
    DIGEST_KATS_ADD("message digest", 14,
        "\xf7\x84\x6f\x55\xcf\x23\xe1\x4e"
        "\xeb\xea\xb5\xb4\xe1\x55\x0c\xad"
        "\x5b\x50\x9e\x33\x48\xfb\xc4\xef"
        "\xa3\xa1\x41\x3d\x39\x3c\xb6\x50");
    DIGEST_KATS_ADD("abcdefghijklmnopqrstuvwxyz", 26,
        "\x71\xc4\x80\xdf\x93\xd6\xae\x2f"
        "\x1e\xfa\xd1\x44\x7c\x66\xc9\x52"
        "\x5e\x31\x62\x18\xcf\x51\xfc\x8d"
        "\x9e\xd8\x32\xf2\xda\xf1\x8b\x73");
    DIGEST_KATS_ADD("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                    "0123456789", 62,
        "\xdb\x4b\xfc\xbd\x4d\xa0\xcd\x85"
        "\xa6\x0c\x3c\x37\xd3\xfb\xd8\x80"
        "\x5c\x77\xf1\x5f\xc6\xb1\xfd\xfe"
        "\x61\x4e\xe0\xa7\xc8\xfd\xb4\xc0");
    DIGEST_KATS_ADD("1234567890123456789012345678901234567890"
                    "1234567890123456789012345678901234567890", 80,
        "\xf3\x71\xbc\x4a\x31\x1f\x2b\x00"
        "\x9e\xef\x95\x2d\xd8\x3c\xa8\x0e"
        "\x2b\x60\x02\x6c\x8e\x93\x55\x92"
        "\xd0\xf9\xc3\x08\x45\x3c\x81\x3e");

    DIGEST_KATS_TEST(Sha256, SHA256);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha256Final */

int test_wc_Sha256_other(void)
{
    EXPECT_DECLS;
#ifndef NO_SHA256
    DIGEST_OTHER_TEST(wc_Sha256, Sha256, SHA256,
        "\x2c\x41\xa1\xdd\x58\x4e\x37\x73"
        "\xb9\x56\x74\x84\x1b\x68\x5f\x36"
        "\xc7\x6b\x48\xec\x4d\xb7\x58\x63"
        "\x37\x2c\x2f\xd6\xe1\x9a\x61\xce");
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha256Final */

int test_wc_Sha256Copy(void)
{
    EXPECT_DECLS;
#ifndef NO_SHA256
    DIGEST_COPY_TEST(wc_Sha256, Sha256, SHA256,
        "\xe3\xb0\xc4\x42\x98\xfc\x1c\x14"
        "\x9a\xfb\xf4\xc8\x99\x6f\xb9\x24"
        "\x27\xae\x41\xe4\x64\x9b\x93\x4c"
        "\xa4\x95\x99\x1b\x78\x52\xb8\x55",
        "\xba\x78\x16\xbf\x8f\x01\xcf\xea"
        "\x41\x41\x40\xde\x5d\xae\x22\x23"
        "\xb0\x03\x61\xa3\x96\x17\x7a\x9c"
        "\xb4\x10\xff\x61\xf2\x00\x15\xad");
#endif
    return EXPECT_RESULT();
}

int test_wc_Sha256GetHash(void)
{
    EXPECT_DECLS;
#ifndef NO_SHA256
    DIGEST_GET_HASH_TEST(wc_Sha256, Sha256, SHA256,
        "\xe3\xb0\xc4\x42\x98\xfc\x1c\x14"
        "\x9a\xfb\xf4\xc8\x99\x6f\xb9\x24"
        "\x27\xae\x41\xe4\x64\x9b\x93\x4c"
        "\xa4\x95\x99\x1b\x78\x52\xb8\x55",
        "\xba\x78\x16\xbf\x8f\x01\xcf\xea"
        "\x41\x41\x40\xde\x5d\xae\x22\x23"
        "\xb0\x03\x61\xa3\x96\x17\x7a\x9c"
        "\xb4\x10\xff\x61\xf2\x00\x15\xad");
#endif
    return EXPECT_RESULT();
}

int test_wc_Sha256Transform(void)
{
    EXPECT_DECLS;
#if !defined(NO_SHA256) && (defined(OPENSSL_EXTRA) || defined(HAVE_CURL)) && \
    !defined(WOLFSSL_KCAPI_HASH) && !defined(WOLFSSL_AFALG_HASH) && \
    !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 3)))
    DIGEST_TRANSFORM_FINAL_RAW_TEST(wc_Sha256, Sha256, SHA256,
        "\x80\x63\x62\x61\x00\x00\x00\x00"
        "\x00\x00\x00\x00\x00\x00\x00\x00"
        "\x00\x00\x00\x00\x00\x00\x00\x00"
        "\x00\x00\x00\x00\x00\x00\x00\x00"
        "\x00\x00\x00\x00\x00\x00\x00\x00"
        "\x00\x00\x00\x00\x00\x00\x00\x00"
        "\x00\x00\x00\x00\x00\x00\x00\x00"
        "\x00\x00\x00\x00\x18\x00\x00\x00",
        "\xba\x78\x16\xbf\x8f\x01\xcf\xea"
        "\x41\x41\x40\xde\x5d\xae\x22\x23"
        "\xb0\x03\x61\xa3\x96\x17\x7a\x9c"
        "\xb4\x10\xff\x61\xf2\x00\x15\xad");
#endif
    return EXPECT_RESULT();
}

/* Same bytes at an aligned and an unaligned offset must hash the same. The
 * offset comparison alone cannot fail where unaligned word loads are
 * tolerated, so the block is also pinned to a known answer. */
int test_wc_Sha256HashBlock_unaligned(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_SHA256_HASH_BLOCK) && !defined(WC_FIPS_V7_HIDDEN_APIS)
    wc_Sha256 sha256;
    byte      buf[WC_SHA256_BLOCK_SIZE * 2];
    byte      aligned[WC_SHA256_DIGEST_SIZE];
    byte      unaligned[WC_SHA256_DIGEST_SIZE];
    int       initDone = 0;
    int       initRet;
    int       off;
    word32    i;

    for (i = 0; i < (word32)sizeof(buf); i++) {
        buf[i] = (byte)(i * 7 + 1);
    }

    XMEMSET(&sha256, 0, sizeof(sha256));
    initRet = wc_InitSha256_ex(&sha256, HEAP_HINT, testDevId);
    ExpectIntEQ(initRet, 0);
    if (initRet == 0) initDone = 1;

    /* Bad arguments - neither touches the hash state. */
    ExpectIntEQ(wc_Sha256HashBlock(NULL, buf, aligned),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Sha256HashBlock(&sha256, NULL, aligned),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Reference digest at offset 0. This is the FIPS 180-4 compression of
     * the block from the standard initial state, not a padded SHA-256 of
     * it, so it is reproducible from the spec alone. */
    ExpectIntEQ(wc_Sha256HashBlock(&sha256, buf, aligned), 0);
    ExpectBufEQ(aligned,
        "\x17\x6c\x96\x15\x3a\x1e\x47\xe6"
        "\x54\x65\x59\x49\xa2\xa3\x4f\xa0"
        "\x0a\x62\xd2\x43\x51\x46\xce\x18"
        "\x3c\x51\xd9\xd2\x85\x0e\x1a\x5f",
        WC_SHA256_DIGEST_SIZE);

    /* Same bytes at every non-zero offset within a word. */
    for (off = 1; off < 4; off++) {
        if (!EXPECT_SUCCESS()) break;

        for (i = 0; i < (word32)WC_SHA256_BLOCK_SIZE; i++) {
            buf[(word32)off + i] = (byte)(i * 7 + 1);
        }
        if (initDone) {
            wc_Sha256Free(&sha256);
            initDone = 0;
        }
        initRet = wc_InitSha256_ex(&sha256, HEAP_HINT, testDevId);
        ExpectIntEQ(initRet, 0);
        if (initRet == 0) initDone = 1;
        ExpectIntEQ(wc_Sha256HashBlock(&sha256, buf + off, unaligned), 0);
        ExpectBufEQ(unaligned, aligned, WC_SHA256_DIGEST_SIZE);
    }

    /* hash is optional - block absorbed, no digest written out. */
    if (initDone) {
        wc_Sha256Free(&sha256);
        initDone = 0;
    }
    initRet = wc_InitSha256_ex(&sha256, HEAP_HINT, testDevId);
    ExpectIntEQ(initRet, 0);
    if (initRet == 0) initDone = 1;
    ExpectIntEQ(wc_Sha256HashBlock(&sha256, buf, NULL), 0);

    if (initDone) {
        wc_Sha256Free(&sha256);
    }
#endif
    return EXPECT_RESULT();
}

int test_wc_Sha256_Flags(void)
{
    EXPECT_DECLS;
#if !defined(NO_SHA256) && defined(WOLFSSL_HASH_FLAGS) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    DIGEST_FLAGS_TEST(wc_Sha256, Sha256);
#endif
    return EXPECT_RESULT();
}

/*******************************************************************************
 * SHA-224
 ******************************************************************************/

/*
 * Unit test for the wc_InitSha224()
 */
int test_wc_InitSha224(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_SHA224
    DIGEST_INIT_AND_INIT_EX_TEST(wc_Sha224, Sha224);
#endif
    return EXPECT_RESULT();
} /* END test_wc_InitSha224 */

/*
 *  Tesing wc_Sha224Update()
 */
int test_wc_Sha224Update(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_SHA224
    DIGEST_UPDATE_TEST(wc_Sha224, Sha224);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha224Update() */

/*
 * Unit test on wc_Sha224Final
 */
int test_wc_Sha224Final(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_SHA224
    DIGEST_FINAL_TEST(wc_Sha224, Sha224, SHA224);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha224Final */

#define SHA224_KAT_CNT     7
int test_wc_Sha224_KATs(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_SHA224
    DIGEST_KATS_TEST_VARS(wc_Sha224, SHA224);

    DIGEST_KATS_ADD("", 0,
        "\xd1\x4a\x02\x8c\x2a\x3a\x2b\xc9"
        "\x47\x61\x02\xbb\x28\x82\x34\xc4"
        "\x15\xa2\xb0\x1f\x82\x8e\xa6\x2a"
        "\xc5\xb3\xe4\x2f");
    DIGEST_KATS_ADD("a", 1,
        "\xab\xd3\x75\x34\xc7\xd9\xa2\xef"
        "\xb9\x46\x5d\xe9\x31\xcd\x70\x55"
        "\xff\xdb\x88\x79\x56\x3a\xe9\x80"
        "\x78\xd6\xd6\xd5");
    DIGEST_KATS_ADD("abc", 3,
        "\x23\x09\x7d\x22\x34\x05\xd8\x22"
        "\x86\x42\xa4\x77\xbd\xa2\x55\xb3"
        "\x2a\xad\xbc\xe4\xbd\xa0\xb3\xf7"
        "\xe3\x6c\x9d\xa7");
    DIGEST_KATS_ADD("message digest", 14,
        "\x2c\xb2\x1c\x83\xae\x2f\x00\x4d"
        "\xe7\xe8\x1c\x3c\x70\x19\xcb\xcb"
        "\x65\xb7\x1a\xb6\x56\xb2\x2d\x6d"
        "\x0c\x39\xb8\xeb");
    DIGEST_KATS_ADD("abcdefghijklmnopqrstuvwxyz", 26,
        "\x45\xa5\xf7\x2c\x39\xc5\xcf\xf2"
        "\x52\x2e\xb3\x42\x97\x99\xe4\x9e"
        "\x5f\x44\xb3\x56\xef\x92\x6b\xcf"
        "\x39\x0d\xcc\xc2");
    DIGEST_KATS_ADD("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                    "0123456789", 62,
        "\xbf\xf7\x2b\x4f\xcb\x7d\x75\xe5"
        "\x63\x29\x00\xac\x5f\x90\xd2\x19"
        "\xe0\x5e\x97\xa7\xbd\xe7\x2e\x74"
        "\x0d\xb3\x93\xd9");
    DIGEST_KATS_ADD("1234567890123456789012345678901234567890"
                    "1234567890123456789012345678901234567890", 80,
        "\xb5\x0a\xec\xbe\x4e\x9b\xb0\xb5"
        "\x7b\xc5\xf3\xae\x76\x0a\x8e\x01"
        "\xdb\x24\xf2\x03\xfb\x3c\xdc\xd1"
        "\x31\x48\x04\x6e");

    DIGEST_KATS_TEST(Sha224, SHA224);
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha224Final */

int test_wc_Sha224_other(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_SHA224
    DIGEST_OTHER_TEST(wc_Sha224, Sha224, SHA224,
        "\x60\x81\xdf\x2f\xae\xe2\x25\xe9"
        "\x87\x61\x2a\x8e\x25\x19\x16\x39"
        "\x80\xfb\x77\xfa\x28\x74\x17\x4d"
        "\xf3\x15\x52\x2b");
#endif
    return EXPECT_RESULT();
} /* END test_wc_Sha224Final */

int test_wc_Sha224Copy(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_SHA224
    DIGEST_COPY_TEST(wc_Sha224, Sha224, SHA224,
        "\xd1\x4a\x02\x8c\x2a\x3a\x2b\xc9"
        "\x47\x61\x02\xbb\x28\x82\x34\xc4"
        "\x15\xa2\xb0\x1f\x82\x8e\xa6\x2a"
        "\xc5\xb3\xe4\x2f",
        "\x23\x09\x7d\x22\x34\x05\xd8\x22"
        "\x86\x42\xa4\x77\xbd\xa2\x55\xb3"
        "\x2a\xad\xbc\xe4\xbd\xa0\xb3\xf7"
        "\xe3\x6c\x9d\xa7");
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_SHA256) && defined(WOLFSSL_SMALL_STACK_CACHE) && \
    defined(WOLFSSL_HASH_KEEP) && defined(USE_WOLFSSL_MEMORY) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(XMALLOC_USER) && \
    !defined(XMALLOC_OVERRIDE) && !defined(HAVE_IO_POOL) && \
    !defined(WOLFSSL_TELIT_M2MB) && defined(DIGEST_GENERIC_COPY) && \
    !defined(WC_SHA2_NO_SMALL_STACK)
#define TEST_SHA256_COPY_ALLOC_FAIL

static wolfSSL_Malloc_cb sha256_copy_prev_malloc = NULL;
static wolfSSL_Free_cb sha256_copy_prev_free = NULL;
static int sha256_copy_mallocs = 0;
static int sha256_copy_frees = 0;
static int sha256_copy_fail_at = 0;

static void* sha256_copy_malloc(size_t size)
{
    if (++sha256_copy_mallocs == sha256_copy_fail_at)
        return NULL;
    if (sha256_copy_prev_malloc != NULL)
        return sha256_copy_prev_malloc(size);
    return malloc(size);
}

static void sha256_copy_free(void* ptr)
{
    if (ptr != NULL)
        sha256_copy_frees++;
    if (sha256_copy_prev_free != NULL)
        sha256_copy_prev_free(ptr);
    else
        free(ptr);
}

/* Copy allocates dst->W and then dst->msg. When the second allocation fails
 * the first must be released, not leaked. */
static int test_sha256_copy_alloc_fail(int (*initFn)(wc_Sha256*),
    int (*growFn)(wc_Sha256*, const byte*, int),
    int (*copyFn)(wc_Sha256*, wc_Sha256*), void (*freeFn)(wc_Sha256*))
{
    EXPECT_DECLS;
    wc_Sha256 src;
    wc_Sha256 dst;
    wolfSSL_Realloc_cb prevR = NULL;
    int swapped = 0;

    XMEMSET(&src, 0, sizeof(src));
    XMEMSET(&dst, 0, sizeof(dst));
    ExpectIntEQ(initFn(&src), 0);
    ExpectIntEQ(growFn(&src, (const byte*)"abc", 3), 0);

    ExpectIntEQ(wolfSSL_GetAllocators(&sha256_copy_prev_malloc,
        &sha256_copy_prev_free, &prevR), 0);
    if (EXPECT_SUCCESS()) {
        sha256_copy_mallocs = 0;
        sha256_copy_frees = 0;
        sha256_copy_fail_at = 2;
        ExpectIntEQ(wolfSSL_SetAllocators(sha256_copy_malloc,
            sha256_copy_free, prevR), 0);
        swapped = EXPECT_SUCCESS();
    }
    ExpectIntEQ(copyFn(&src, &dst), WC_NO_ERR_TRACE(MEMORY_E));
    if (swapped) {
        (void)wolfSSL_SetAllocators(sha256_copy_prev_malloc,
            sha256_copy_prev_free, prevR);
    }
    ExpectIntEQ(sha256_copy_mallocs, 2);
    ExpectIntEQ(sha256_copy_frees, 1);

    freeFn(&dst);
    freeFn(&src);
    return EXPECT_RESULT();
}
#endif

int test_wc_Sha256Copy_AllocFail(void)
{
    EXPECT_DECLS;
#ifdef TEST_SHA256_COPY_ALLOC_FAIL
    ExpectIntEQ(test_sha256_copy_alloc_fail(wc_InitSha256, wc_Sha256_Grow,
        wc_Sha256Copy, wc_Sha256Free), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_wc_Sha224GetHash(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_SHA224
    DIGEST_GET_HASH_TEST(wc_Sha224, Sha224, SHA224,
        "\xd1\x4a\x02\x8c\x2a\x3a\x2b\xc9"
        "\x47\x61\x02\xbb\x28\x82\x34\xc4"
        "\x15\xa2\xb0\x1f\x82\x8e\xa6\x2a"
        "\xc5\xb3\xe4\x2f",
        "\x23\x09\x7d\x22\x34\x05\xd8\x22"
        "\x86\x42\xa4\x77\xbd\xa2\x55\xb3"
        "\x2a\xad\xbc\xe4\xbd\xa0\xb3\xf7"
        "\xe3\x6c\x9d\xa7");
#endif
    return EXPECT_RESULT();
}

int test_wc_Sha224_Flags(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SHA224) && defined(WOLFSSL_HASH_FLAGS) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    DIGEST_FLAGS_TEST(wc_Sha224, Sha224);
#endif
    return EXPECT_RESULT();
}

/* Test that wc_Sha224Free() releases the message buffer kept by
 * wc_Sha224_Grow() when WOLFSSL_HASH_KEEP is defined. */
int test_wc_Sha224Free_HashKeep(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SHA224) && defined(WOLFSSL_HASH_KEEP) && \
    defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY_LEAN)
    WOLFSSL_HEAP_HINT* heap = NULL;
    byte mem[4096];
    WOLFSSL_MEM_STATS before;
    WOLFSSL_MEM_STATS after;
    wc_Sha224 sha224;
    byte in[WC_SHA224_BLOCK_SIZE];

    XMEMSET(&sha224, 0, sizeof(sha224));
    XMEMSET(in, 0xAA, sizeof(in));

    ExpectIntEQ(wc_LoadStaticMemory(&heap, mem, sizeof(mem),
        WOLFMEM_GENERAL | WOLFMEM_TRACK_STATS, 1), 0);
    ExpectIntEQ(wolfSSL_GetMemStats(heap->memory, &before), 1);

    ExpectIntEQ(wc_InitSha224_ex(&sha224, heap, INVALID_DEVID), 0);
    ExpectIntEQ(wc_Sha224_Grow(&sha224, in, (int)sizeof(in)), 0);
    wc_Sha224Free(&sha224);

    /* Free must release the buffer that Grow allocated from the pool. */
    ExpectIntEQ(wolfSSL_GetMemStats(heap->memory, &after), 1);
    ExpectIntEQ(after.curAlloc, before.curAlloc);

    wc_UnloadStaticMemory(heap);
#endif
    return EXPECT_RESULT();
}

/* Final of a different variant than Init is refused. */
int test_wc_Sha224_Sha256_MixedFinal(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_SHA224) && !defined(NO_SHA256) && \
    defined(WC_HASH_CHECK_VARIANT)
    wc_Sha256 sha;
    byte hash[WC_SHA256_DIGEST_SIZE];

    ExpectIntEQ(wc_InitSha224(&sha), 0);
    ExpectIntEQ(wc_Sha224Update(&sha, (const byte*)"abc", 3), 0);
    ExpectIntEQ(wc_Sha256Final(&sha, hash), WC_NO_ERR_TRACE(BAD_STATE_E));
#ifndef WOLFSSL_NO_HASH_RAW
    ExpectIntEQ(wc_Sha256FinalRaw(&sha, hash), WC_NO_ERR_TRACE(BAD_STATE_E));
#endif
    ExpectIntEQ(wc_Sha224Final(&sha, hash), 0);
    wc_Sha224Free(&sha);

    ExpectIntEQ(wc_InitSha256(&sha), 0);
    ExpectIntEQ(wc_Sha224Final(&sha, hash), WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_Sha256Final(&sha, hash), 0);
    wc_Sha256Free(&sha);
#endif
    return EXPECT_RESULT();
}
