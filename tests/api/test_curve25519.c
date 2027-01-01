/* test_curve25519.c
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

#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/kdf.h>
#include <wolfssl/wolfcrypt/types.h>
#include <tests/api/api.h>
#include <tests/api/test_curve25519.h>


/*
 * Testing wc_curve25519_init and wc_curve25519_free.
 */
int test_wc_curve25519_init(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519)
    curve25519_key key;

    ExpectIntEQ(wc_curve25519_init(&key), 0);
    /* Test bad args for wc_curve25519_init */
    ExpectIntEQ(wc_curve25519_init(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Test good args for wc_curve_25519_free */
    wc_curve25519_free(&key);
    /* Test bad args for wc_curve25519 free. */
    wc_curve25519_free(NULL);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_init and wc_curve_25519_free */

/*
 * wc_curve25519_new() allocates the key from the heap hint it is given, and
 * wc_curve25519_delete() returns it to the same heap. Checked with a static
 * memory pool, where freeing with a different heap does not return the block.
 */
int test_wc_curve25519_new_static_heap(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519) && defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_STATIC_MEMORY_LEAN) && !defined(WC_NO_CONSTRUCTORS)
    byte               mem[16384];
    WOLFSSL_HEAP_HINT* heap = NULL;
    curve25519_key*    key = NULL;
    WOLFSSL_MEM_STATS  before;
    WOLFSSL_MEM_STATS  during;
    WOLFSSL_MEM_STATS  after;
    int                ret = 0;

    XMEMSET(&before, 0, sizeof(before));
    XMEMSET(&during, 0, sizeof(during));
    XMEMSET(&after, 0, sizeof(after));

    ExpectIntEQ(wc_LoadStaticMemory(&heap, mem, sizeof(mem),
        WOLFMEM_GENERAL | WOLFMEM_TRACK_STATS, 1), 0);
    if (heap != NULL) {
        ExpectIntEQ(wolfSSL_GetMemStats(heap->memory, &before), 1);
    }

    ExpectNotNull(key = wc_curve25519_new(heap, INVALID_DEVID, &ret));
    ExpectIntEQ(ret, 0);
    if (heap != NULL) {
        ExpectIntEQ(wolfSSL_GetMemStats(heap->memory, &during), 1);
    }
    /* The key came from the pool. */
    ExpectIntEQ(during.curAlloc, before.curAlloc + 1);
    /* The key remembers the heap it came from. */
    ExpectPtrEq(key->heap, heap);
    if (key != NULL) {
        /* Even when the check above fails, free with the pool's heap so the
         * test never hands a pool block to the system free(). */
        key->heap = heap;
    }

    if (key != NULL)
        DoExpectIntEQ(wc_curve25519_delete(key, &key), 0);

    ExpectNull(key);
    if (heap != NULL) {
        ExpectIntEQ(wolfSSL_GetMemStats(heap->memory, &after), 1);
    }
    /* The block went back to the pool. */
    ExpectIntEQ(after.curAlloc, before.curAlloc);

    wc_UnloadStaticMemory(heap);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing test_wc_curve25519_size.
 */
int test_wc_curve25519_size(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519)
    curve25519_key key;

    ExpectIntEQ(wc_curve25519_init(&key), 0);

    /* Test good args for wc_curve25519_size */
    ExpectIntEQ(wc_curve25519_size(&key), CURVE25519_KEYSIZE);
    /* Test bad args for wc_curve25519_size */
    ExpectIntEQ(wc_curve25519_size(NULL), 0);

    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_size */

/*
 * Testing test_wc_curve25519_export_key_raw().
 */
int test_wc_curve25519_export_key_raw(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_EXPORT)
    curve25519_key key;
    WC_RNG         rng;
    byte           privateKey[CURVE25519_KEYSIZE];
    byte           publicKey[CURVE25519_KEYSIZE];
    word32         prvkSz;
    word32         pubkSz;
    byte           prik[CURVE25519_KEYSIZE];
    byte           pubk[CURVE25519_KEYSIZE];
    word32         prksz;
    word32         pbksz;

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_curve25519_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &key), 0);

    /* bad-argument-test cases - target function should return BAD_FUNC_ARG */
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw(NULL, privateKey, &prvkSz,
        publicKey, &pubkSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw(&key, NULL, &prvkSz, publicKey,
        &pubkSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw(&key, privateKey, NULL,
        publicKey, &pubkSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* prvkSz = CURVE25519_KEYSIZE; */
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw(&key, privateKey, &prvkSz,
        NULL, &pubkSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw(&key, privateKey, &prvkSz,
        publicKey, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* cross-testing */
    prksz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_private_raw(&key, prik, &prksz), 0);
    pbksz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_public(&key, pubk, &pbksz), 0);
    prvkSz = CURVE25519_KEYSIZE;
    /* pubkSz = CURVE25519_KEYSIZE; */
    ExpectIntEQ(wc_curve25519_export_key_raw(&key, privateKey, &prvkSz,
        publicKey,  &pubkSz), 0);
    ExpectIntEQ(prksz, CURVE25519_KEYSIZE);
    ExpectIntEQ(pbksz, CURVE25519_KEYSIZE);
    ExpectIntEQ(prvkSz, CURVE25519_KEYSIZE);
    ExpectIntEQ(pubkSz, CURVE25519_KEYSIZE);
    ExpectIntEQ(XMEMCMP(privateKey, prik, CURVE25519_KEYSIZE), 0);
    ExpectIntEQ(XMEMCMP(publicKey,  pubk, CURVE25519_KEYSIZE), 0);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* end of test_wc_curve25519_export_key_raw */

/*
 * Testing test_wc_curve25519_export_key_raw_ex().
 */
int test_wc_curve25519_export_key_raw_ex(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_EXPORT)
    curve25519_key key;
    WC_RNG         rng;
    byte           privateKey[CURVE25519_KEYSIZE];
    byte           publicKey[CURVE25519_KEYSIZE];
    word32         prvkSz;
    word32         pubkSz;
    byte           prik[CURVE25519_KEYSIZE];
    byte           pubk[CURVE25519_KEYSIZE];
    word32         prksz;
    word32         pbksz;

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_curve25519_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &key), 0);

    /* bad-argument-test cases - target function should return BAD_FUNC_ARG */
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(NULL, privateKey,
        &prvkSz, publicKey, &pubkSz, EC25519_LITTLE_ENDIAN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(&key, NULL,
        &prvkSz, publicKey, &pubkSz, EC25519_LITTLE_ENDIAN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(&key, privateKey,
        NULL, publicKey, &pubkSz, EC25519_LITTLE_ENDIAN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* prvkSz = CURVE25519_KEYSIZE; */
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(&key, privateKey,
        &prvkSz, NULL, &pubkSz, EC25519_LITTLE_ENDIAN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(&key, privateKey,
        &prvkSz, publicKey, NULL, EC25519_LITTLE_ENDIAN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    prvkSz = CURVE25519_KEYSIZE;
    /* pubkSz = CURVE25519_KEYSIZE; */
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(NULL, privateKey,
        &prvkSz, publicKey, &pubkSz, EC25519_BIG_ENDIAN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(&key, NULL,
        &prvkSz, publicKey, &pubkSz, EC25519_BIG_ENDIAN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(&key, privateKey,
        NULL, publicKey, &pubkSz, EC25519_BIG_ENDIAN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* prvkSz = CURVE25519_KEYSIZE; */
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(&key, privateKey,
        &prvkSz, NULL, &pubkSz, EC25519_BIG_ENDIAN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(&key, privateKey,
        &prvkSz, publicKey, NULL, EC25519_BIG_ENDIAN),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* illegal value for endian */
    prvkSz = CURVE25519_KEYSIZE;
    /* pubkSz = CURVE25519_KEYSIZE; */
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(&key, privateKey, &prvkSz,
        publicKey, NULL, EC25519_BIG_ENDIAN + 10),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* cross-testing */
    prksz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_private_raw( &key, prik, &prksz), 0);
    pbksz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_public( &key, pubk, &pbksz), 0);
    prvkSz = CURVE25519_KEYSIZE;
    /* pubkSz = CURVE25519_KEYSIZE; */
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(&key, privateKey, &prvkSz,
        publicKey, &pubkSz, EC25519_BIG_ENDIAN), 0);
    ExpectIntEQ(prksz, CURVE25519_KEYSIZE);
    ExpectIntEQ(pbksz, CURVE25519_KEYSIZE);
    ExpectIntEQ(prvkSz, CURVE25519_KEYSIZE);
    ExpectIntEQ(pubkSz, CURVE25519_KEYSIZE);
    ExpectIntEQ(XMEMCMP(privateKey, prik, CURVE25519_KEYSIZE), 0);
    ExpectIntEQ(XMEMCMP(publicKey,  pubk, CURVE25519_KEYSIZE), 0);
    ExpectIntEQ(wc_curve25519_export_key_raw_ex(&key, privateKey, &prvkSz,
        publicKey, &pubkSz, EC25519_LITTLE_ENDIAN), 0);
    ExpectIntEQ(prvkSz, CURVE25519_KEYSIZE);
    ExpectIntEQ(pubkSz, CURVE25519_KEYSIZE);

    /* try once with another endian */
    prvkSz = CURVE25519_KEYSIZE;
    pubkSz = CURVE25519_KEYSIZE;
    ExpectIntEQ(wc_curve25519_export_key_raw_ex( &key, privateKey, &prvkSz,
        publicKey, &pubkSz, EC25519_BIG_ENDIAN), 0);
    ExpectIntEQ(prvkSz, CURVE25519_KEYSIZE);
    ExpectIntEQ(pubkSz, CURVE25519_KEYSIZE);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* end of test_wc_curve25519_export_key_raw_ex */

/*
 * Testing wc_curve25519_make_key
 */
int test_wc_curve25519_make_key(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519)
    curve25519_key key;
    WC_RNG         rng;
    int            keysize = 0;

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_curve25519_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &key), 0);
    ExpectIntEQ(keysize = wc_curve25519_size(&key), CURVE25519_KEYSIZE);
    ExpectIntEQ(wc_curve25519_make_key(&rng, keysize, &key), 0);
    /* test bad cases */
    ExpectIntEQ(wc_curve25519_make_key(NULL, 0, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_make_key(&rng, keysize, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_make_key(NULL, keysize, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_make_key(&rng, 0, &key),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_make_key */

/*
 * Testing wc_curve25519_shared_secret_ex
 */
int test_wc_curve25519_shared_secret_ex(void)
{
    EXPECT_DECLS;
#if !defined(WC_X25519_HYBRID_ONLY) && \
    defined(HAVE_CURVE25519)
    curve25519_key private_key;
    curve25519_key public_key;
    WC_RNG         rng;
    byte           out[CURVE25519_KEYSIZE];
    word32         outLen = sizeof(out);
#ifndef WOLFSSL_X25519_NO_MASK_PEER
    byte           outHiBit[CURVE25519_KEYSIZE];
    word32         outHiBitLen = sizeof(out);
    byte           pubHiBit[CURVE25519_KEYSIZE];
#endif
    int            endian = EC25519_BIG_ENDIAN;

    ExpectIntEQ(wc_curve25519_init(&private_key), 0);
#ifdef WOLFSSL_CURVE25519_BLINDING
    ExpectIntEQ(wc_curve25519_set_rng(&private_key, &rng), 0);
#endif
    ExpectIntEQ(wc_curve25519_init(&public_key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &private_key),
        0);
    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &public_key),
        0);

    ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key, out,
        &outLen, endian), 0);

    /* test bad cases */
    ExpectIntEQ(wc_curve25519_shared_secret_ex(NULL, NULL, NULL, 0, endian),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_shared_secret_ex(NULL, &public_key, out, &outLen,
        endian), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, NULL, out, &outLen,
        endian), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key, NULL,
        &outLen, endian), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key, out,
        NULL, endian), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifdef WOLFSSL_X25519_NO_MASK_PEER
    /* curve25519.c is checking for public_key size less than or equal to 0x7f,
     * increasing to 0x8f checks for error being returned */
    if (EXPECT_SUCCESS()) {
        public_key.p.point[CURVE25519_KEYSIZE-1] = 0x8F;
    }
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key, out,
        &outLen, endian), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
#else
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key, out,
        &outLen, endian), 0);
    if (EXPECT_SUCCESS()) {
        public_key.p.point[CURVE25519_KEYSIZE-1] |= 0x80;
    }
    XMEMCPY(pubHiBit, public_key.p.point, CURVE25519_KEYSIZE);
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key,
        outHiBit, &outHiBitLen, endian), 0);
    ExpectIntEQ(outLen, outHiBitLen);
    ExpectBufEQ(out, outHiBit, outLen);
    /* the bit is cleared in a copy; the peer key is left as imported */
    ExpectBufEQ(public_key.p.point, pubHiBit, CURVE25519_KEYSIZE);
#endif

    outLen = outLen - 2;
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key, out,
        &outLen, endian), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* GAPS: "!public_key->pubSet || !private_key->privSet" compound, each
     * operand's TRUE side individually against otherwise-valid, non-NULL
     * key structs (freshly init'd: pubSet/privSet both start 0). */
    {
        curve25519_key unset_pub;
        curve25519_key unset_priv;

        ExpectIntEQ(wc_curve25519_init(&unset_pub), 0);
        ExpectIntEQ(wc_curve25519_init(&unset_priv), 0);
        outLen = sizeof(out);
        ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &unset_pub,
            out, &outLen, endian), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        outLen = sizeof(out);
        ExpectIntEQ(wc_curve25519_shared_secret_ex(&unset_priv, &public_key,
            out, &outLen, endian), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        wc_curve25519_free(&unset_pub);
        wc_curve25519_free(&unset_priv);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&private_key);
    wc_curve25519_free(&public_key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_shared_secret_ex */

/*
 * Testing that wc_curve25519_shared_secret_ex rejects an all-zero shared
 * secret (RFC 7748 section 6.1). This is the default behavior; users that
 * need the legacy behavior can opt out with WOLFSSL_NO_ECDHX_SHARED_ZERO_CHECK.
 */
int test_wc_curve25519_shared_secret_zero_check(void)
{
    EXPECT_DECLS;
#if !defined(WC_X25519_HYBRID_ONLY) && \
    defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT) && \
    !defined(WOLFSSL_NO_ECDHX_SHARED_ZERO_CHECK)
    curve25519_key private_key;
    curve25519_key public_key;
    WC_RNG         rng;
    byte           out[CURVE25519_KEYSIZE];
    word32         outLen = sizeof(out);
    /* All-zero public key is a low-order point that yields an all-zero
     * shared secret for any private key. */
    byte           zero_pub[CURVE25519_KEYSIZE];

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(zero_pub, 0, sizeof(zero_pub));

    ExpectIntEQ(wc_curve25519_init(&private_key), 0);
    ExpectIntEQ(wc_curve25519_init(&public_key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
#ifdef WOLFSSL_CURVE25519_BLINDING
    ExpectIntEQ(wc_curve25519_set_rng(&private_key, &rng), 0);
#endif

    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &private_key),
        0);
    ExpectIntEQ(wc_curve25519_import_public_ex(zero_pub, sizeof(zero_pub),
        &public_key, EC25519_LITTLE_ENDIAN), 0);

    ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key, out,
        &outLen, EC25519_BIG_ENDIAN),
        WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));

    /* Other cheaply encoded low-order points, canonical and non-canonical:
     * 1, p-1 (u = -1), p (== 0) and p+1 (== 1), p = 2^255-19. None may
     * yield a shared secret, independent of wc_curve25519_check_public. */
    {
        static const byte kLowByte[4] = { 0x01, 0xec, 0xed, 0xee };
        byte low_pub[CURVE25519_KEYSIZE];
        int i;

        for (i = 0; i < 4; i++) {
            if (i == 0) {
                XMEMSET(low_pub, 0, sizeof(low_pub));
            }
            else {
                XMEMSET(low_pub, 0xff, sizeof(low_pub));
                low_pub[CURVE25519_KEYSIZE - 1] = 0x7f;
            }
            low_pub[0] = kLowByte[i];
            ExpectIntEQ(wc_curve25519_import_public_ex(low_pub,
                sizeof(low_pub), &public_key, EC25519_LITTLE_ENDIAN), 0);
            outLen = sizeof(out);
            ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key,
                &public_key, out, &outLen, EC25519_LITTLE_ENDIAN),
                WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
        }
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&private_key);
    wc_curve25519_free(&public_key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_shared_secret_zero_check */

/*
 * Known-answer tests for wc_curve25519_shared_secret_ex.
 *
 * Both vectors share one private scalar and produce a shared secret that is a
 * small canonical value (9 and 16, little-endian). Because the result is close
 * to a multiple of the field prime, these exercise the final modular reduction
 * of the X25519 computation: a result that was only reduced mod 2^256 (or left
 * in [p, 2^255)) instead of fully reduced mod 2^255-19 would not match.
 * All values are 32-byte little-endian encodings per RFC 7748.
 */
int test_wc_curve25519_shared_secret_ex_kat(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT)
    /* Private scalar shared by both vectors. */
    static const byte kPriv[CURVE25519_KEYSIZE] = {
        0x60, 0xa3, 0xa4, 0xf1, 0x30, 0xb9, 0x8a, 0x5b,
        0xe4, 0xb1, 0xce, 0xdb, 0x7c, 0xb8, 0x55, 0x84,
        0xa3, 0x52, 0x0e, 0x14, 0x2d, 0x47, 0x4d, 0xc9,
        0xcc, 0xb9, 0x09, 0xa0, 0x73, 0xa9, 0x76, 0x7f
    };
    /* Vector 1 public value, expected shared secret == 9. */
    static const byte kPub1[CURVE25519_KEYSIZE] = {
        0x3b, 0x18, 0xdf, 0x1e, 0x50, 0xb8, 0x99, 0xeb,
        0xd5, 0x88, 0xc3, 0x16, 0x1c, 0xbd, 0x3b, 0xf9,
        0x8e, 0xbc, 0xc2, 0xc1, 0xf7, 0xdf, 0x53, 0xb8,
        0x11, 0xbd, 0x0e, 0x91, 0xb4, 0xd5, 0x15, 0x3d
    };
    static const byte kExpected1[CURVE25519_KEYSIZE] = {
        0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    /* Vector 2 public value, expected shared secret == 16. */
    static const byte kPub2[CURVE25519_KEYSIZE] = {
        0xca, 0xb6, 0xf9, 0xe7, 0xd8, 0xce, 0x00, 0xdf,
        0xce, 0xa9, 0xbb, 0xd8, 0xf0, 0x69, 0xef, 0x7f,
        0xb2, 0xac, 0x50, 0x4a, 0xbf, 0x83, 0xb8, 0x7d,
        0xb6, 0x01, 0xb5, 0xae, 0x0a, 0x7f, 0x76, 0x15
    };
    static const byte kExpected2[CURVE25519_KEYSIZE] = {
        0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    /* Table-driven so both vectors run through the identical code path. */
    struct {
        const byte* pub;
        const byte* expected;
    } vec[2];
    curve25519_key private_key;
    curve25519_key public_key;
    WC_RNG         rng;
    byte           out[CURVE25519_KEYSIZE];
    word32         outLen;
    int i;
#if defined(WC_X25519_HYBRID_ONLY) && defined(WOLFSSL_HAVE_TLS13_HYBRID_X25519)
    byte           kemSs[32];
    byte           hybrid[sizeof(kemSs) + CURVE25519_KEYSIZE];
    word32         hybridSz;

    XMEMSET(kemSs, 0xa5, sizeof(kemSs));
#endif

    vec[0].pub = kPub1; vec[0].expected = kExpected1;
    vec[1].pub = kPub2; vec[1].expected = kExpected2;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i < 2; i++) {
        XMEMSET(&private_key, 0, sizeof(private_key));
        XMEMSET(&public_key, 0, sizeof(public_key));
        ExpectIntEQ(wc_curve25519_init(&private_key), 0);
        ExpectIntEQ(wc_curve25519_init(&public_key), 0);
    #ifdef WOLFSSL_CURVE25519_BLINDING
        ExpectIntEQ(wc_curve25519_set_rng(&private_key, &rng), 0);
    #endif
        ExpectIntEQ(wc_curve25519_import_private_ex(kPriv, sizeof(kPriv),
            &private_key, EC25519_LITTLE_ENDIAN), 0);
        ExpectIntEQ(wc_curve25519_import_public_ex(vec[i].pub,
            CURVE25519_KEYSIZE, &public_key, EC25519_LITTLE_ENDIAN), 0);

        outLen = sizeof(out);
    #ifdef WC_X25519_HYBRID_ONLY
        /* Only the module's ML-KEM hybrid join computes X25519. */
        ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key,
            out, &outLen, EC25519_LITTLE_ENDIAN),
            WC_NO_ERR_TRACE(FIPS_WRONG_API_E));
        ExpectIntEQ(wc_curve25519_generic(CURVE25519_KEYSIZE, out,
            CURVE25519_KEYSIZE, kPriv, CURVE25519_KEYSIZE, vec[i].pub),
            WC_NO_ERR_TRACE(FIPS_WRONG_API_E));
    #ifdef WOLFSSL_HAVE_TLS13_HYBRID_X25519
        hybridSz = sizeof(hybrid);
        ExpectIntEQ(wc_Tls13_HybridSharedSecretX25519(4587, 0, &private_key,
            &public_key, hybrid, sizeof(hybrid), &hybridSz, kemSs,
            sizeof(kemSs)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        hybridSz = sizeof(hybrid);
        ExpectIntEQ(wc_Tls13_HybridSharedSecretX25519(4588, 1, &private_key,
            &public_key, hybrid, sizeof(hybrid), &hybridSz, kemSs,
            sizeof(kemSs)), 0);
        ExpectIntEQ(hybridSz, sizeof(hybrid));
        ExpectIntEQ(XMEMCMP(hybrid, kemSs, sizeof(kemSs)), 0);
        ExpectIntEQ(XMEMCMP(hybrid + sizeof(kemSs), vec[i].expected,
            CURVE25519_KEYSIZE), 0);
    #endif
    #else
        ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key,
            out, &outLen, EC25519_LITTLE_ENDIAN), 0);
        ExpectIntEQ(outLen, CURVE25519_KEYSIZE);
        ExpectIntEQ(XMEMCMP(out, vec[i].expected, CURVE25519_KEYSIZE), 0);
    #endif

        wc_curve25519_free(&private_key);
        wc_curve25519_free(&public_key);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_shared_secret_ex_kat */

/*
 * Testing wc_curve25519_make_pub
 */
int test_wc_curve25519_make_pub(void)
{
    EXPECT_DECLS;
#ifdef HAVE_CURVE25519
    curve25519_key key;
    WC_RNG         rng;
    byte           out[CURVE25519_KEYSIZE];

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_curve25519_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &key), 0);

    ExpectIntEQ(wc_curve25519_make_pub((int)sizeof(out), out,
        (int)sizeof(key.k), key.k), 0);
    /* test bad cases */
    ExpectIntEQ(wc_curve25519_make_pub((int)sizeof(key.k) - 1, key.k,
        (int)sizeof out, out), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* GAPS: public_size compound's second operand (private_size wrong)
     * independently, with public_size correct so the first operand does
     * not already short-circuit the OR to true. */
    ExpectIntEQ(wc_curve25519_make_pub((int)sizeof(out), out,
        (int)sizeof(key.k) - 1, key.k), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_make_pub((int)sizeof out, out, (int)sizeof(key.k),
        NULL), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_make_pub((int)sizeof out - 1, out,
        (int)sizeof(key.k), key.k), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_make_pub((int)sizeof out, NULL,
        (int)sizeof(key.k), key.k), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* verify clamping test */
    key.k[0] |= ~248;
    ExpectIntEQ(wc_curve25519_make_pub((int)sizeof out, out, (int)sizeof(key.k),
        key.k), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    key.k[0] &= 248;
    /* repeat the expected-to-succeed test. */
    ExpectIntEQ(wc_curve25519_make_pub((int)sizeof out, out, (int)sizeof(key.k),
        key.k), 0);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_make_pub */

#if !defined(WC_X25519_HYBRID_ONLY) && \
    defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_SHARED_SECRET)
/* RFC 7748 sec 5.2 vector 2, scalar clamped as in sec 5 (little endian). */
/* not yet used */
#if 0
static const byte x25519_k2[CURVE25519_KEYSIZE] = {
    0x48, 0x66, 0xe9, 0xd4, 0xd1, 0xb4, 0x67, 0x3c,
    0x5a, 0xd2, 0x26, 0x91, 0x95, 0x7d, 0x6a, 0xf5,
    0xc1, 0x1b, 0x64, 0x21, 0xe0, 0xea, 0x01, 0xd4,
    0x2c, 0xa4, 0x16, 0x9e, 0x79, 0x18, 0xba, 0x4d
};
static const byte x25519_u2[CURVE25519_KEYSIZE] = {
    0xe5, 0x21, 0x0f, 0x12, 0x78, 0x68, 0x11, 0xd3,
    0xf4, 0xb7, 0x95, 0x9d, 0x05, 0x38, 0xae, 0x2c,
    0x31, 0xdb, 0xe7, 0x10, 0x6f, 0xc0, 0x3c, 0x3e,
    0xfc, 0x4c, 0xd5, 0x49, 0xc7, 0x15, 0xa4, 0x93
};
static const byte x25519_r2[CURVE25519_KEYSIZE] = {
    0x95, 0xcb, 0xde, 0x94, 0x76, 0xe8, 0x90, 0x7d,
    0x7a, 0xad, 0xe4, 0x5c, 0xb4, 0xb8, 0x73, 0xf8,
    0x8b, 0x59, 0x5a, 0x68, 0x79, 0x9f, 0xa1, 0x52,
    0xe6, 0xf8, 0xf7, 0x64, 0x7a, 0xac, 0x79, 0x57
};
#endif /* 0 */
#endif

/*
 * Positive cross-check of the make_pub, generic and keygen paths (and the
 * crypto-callback dispatch for each under WOLF_CRYPTO_CB_ONLY_CURVE25519):
 * a public key from make_pub or from generic against base point 9 must match
 * the make_key public point, and a shared secret must round trip.
 */
int test_wc_curve25519_make_pub_generic(void)
{
    EXPECT_DECLS;
#if !defined(WC_X25519_HYBRID_ONLY) && \
    defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_SHARED_SECRET)
    curve25519_key keyA;
    curve25519_key keyB;
    WC_RNG         rng;
    byte           pubM[CURVE25519_KEYSIZE];
    byte           pubG[CURVE25519_KEYSIZE];
    const byte     base9[CURVE25519_KEYSIZE] = { 9 };
    byte           genAB[CURVE25519_KEYSIZE];
    byte           pubBHiBit[CURVE25519_KEYSIZE];
    byte           genABHiBit[CURVE25519_KEYSIZE];
    byte           ssAB[CURVE25519_KEYSIZE];
    byte           ssBA[CURVE25519_KEYSIZE];
    word32         ssABLen  = (word32)sizeof(ssAB);
    word32         ssBALen  = (word32)sizeof(ssBA);

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_curve25519_init(&keyA), 0);
    ExpectIntEQ(wc_curve25519_init(&keyB), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &keyA), 0);
    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &keyB), 0);

    /* make_pub from the private scalar must match the keygen public point */
    ExpectIntEQ(wc_curve25519_make_pub((int)sizeof(pubM), pubM,
        (int)sizeof(keyA.k), keyA.k), 0);
    ExpectBufEQ(pubM, keyA.p.point, CURVE25519_KEYSIZE);

    /* generic against base point 9 is the same operation as make_pub */
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(pubG), pubG,
        (int)sizeof(keyA.k), keyA.k, (int)sizeof(base9), base9), 0);
    ExpectBufEQ(pubG, pubM, CURVE25519_KEYSIZE);

    /* generic against B's public point must equal the A-B shared secret,
     * proving generic actually uses the supplied base point */
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(genAB), genAB,
        (int)sizeof(keyA.k), keyA.k,
        (int)sizeof(keyB.p.point), keyB.p.point), 0);
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&keyA, &keyB, ssAB, &ssABLen,
        EC25519_LITTLE_ENDIAN), 0);
    ExpectBufEQ(genAB, ssAB, CURVE25519_KEYSIZE);

    /* RFC 7748 section 5: the top bit of the supplied u-coordinate is masked
     * (or rejected with WOLFSSL_X25519_NO_MASK_PEER), as in shared_secret */
    XMEMCPY(pubBHiBit, keyB.p.point, CURVE25519_KEYSIZE);
    pubBHiBit[CURVE25519_KEYSIZE-1] |= 0x80;
#ifdef WOLFSSL_X25519_NO_MASK_PEER
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(genABHiBit), genABHiBit,
        (int)sizeof(keyA.k), keyA.k, (int)sizeof(pubBHiBit), pubBHiBit),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
#else
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(genABHiBit), genABHiBit,
        (int)sizeof(keyA.k), keyA.k, (int)sizeof(pubBHiBit), pubBHiBit), 0);
    ExpectBufEQ(genABHiBit, genAB, CURVE25519_KEYSIZE);
#endif

    /* shared secret must agree both ways, proving the generated keys are
     * mutually consistent (a degenerate result is rejected by shared_secret) */
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&keyB, &keyA, ssBA, &ssBALen,
        EC25519_LITTLE_ENDIAN), 0);
    ExpectBufEQ(ssBA, ssAB, CURVE25519_KEYSIZE);

    /* RFC 7748 sec 5.2 vector 2, scalar clamped as in sec 5: bit 255 of u
     * is set and sec 5 says it MUST be masked. */
    {
        static const byte k2[CURVE25519_KEYSIZE] = {
            0x48, 0x66, 0xe9, 0xd4, 0xd1, 0xb4, 0x67, 0x3c,
            0x5a, 0xd2, 0x26, 0x91, 0x95, 0x7d, 0x6a, 0xf5,
            0xc1, 0x1b, 0x64, 0x21, 0xe0, 0xea, 0x01, 0xd4,
            0x2c, 0xa4, 0x16, 0x9e, 0x79, 0x18, 0xba, 0x4d
        };
        static const byte u2[CURVE25519_KEYSIZE] = {
            0xe5, 0x21, 0x0f, 0x12, 0x78, 0x68, 0x11, 0xd3,
            0xf4, 0xb7, 0x95, 0x9d, 0x05, 0x38, 0xae, 0x2c,
            0x31, 0xdb, 0xe7, 0x10, 0x6f, 0xc0, 0x3c, 0x3e,
            0xfc, 0x4c, 0xd5, 0x49, 0xc7, 0x15, 0xa4, 0x93
        };
        static const byte r2[CURVE25519_KEYSIZE] = {
            0x95, 0xcb, 0xde, 0x94, 0x76, 0xe8, 0x90, 0x7d,
            0x7a, 0xad, 0xe4, 0x5c, 0xb4, 0xb8, 0x73, 0xf8,
            0x8b, 0x59, 0x5a, 0x68, 0x79, 0x9f, 0xa1, 0x52,
            0xe6, 0xf8, 0xf7, 0x64, 0x7a, 0xac, 0x79, 0x57
        };
        byte out2[CURVE25519_KEYSIZE];

        ExpectIntEQ(wc_curve25519_generic((int)sizeof(out2), out2,
            (int)sizeof(k2), k2, (int)sizeof(u2), u2), 0);
        ExpectBufEQ(out2, r2, sizeof(r2));
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&keyA);
    wc_curve25519_free(&keyB);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_make_pub_generic */

/*
 * Testing test_wc_curve25519_export_public_ex
 */
int test_wc_curve25519_export_public_ex(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519)
    curve25519_key key;
    WC_RNG         rng;
    byte           out[CURVE25519_KEYSIZE];
    word32         outLen = sizeof(out);
    int            endian = EC25519_BIG_ENDIAN;

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_curve25519_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &key), 0);

    ExpectIntEQ(wc_curve25519_export_public(&key, out, &outLen), 0);
    ExpectIntEQ(wc_curve25519_export_public_ex(&key, out, &outLen, endian), 0);
    /* test bad cases */
    ExpectIntEQ(wc_curve25519_export_public_ex(NULL, NULL, NULL, endian),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_export_public_ex(NULL, out, &outLen, endian),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_export_public_ex(&key, NULL, &outLen, endian),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_export_public_ex(&key, out, NULL, endian),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    outLen = outLen - 2;
    ExpectIntEQ(wc_curve25519_export_public_ex(&key, out, &outLen, endian),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_export_public_ex */

/*
 * Testing test_wc_curve25519_export_private_raw_ex
 */
int test_wc_curve25519_export_private_raw_ex(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519)
    curve25519_key key;
    WC_RNG         rng;
    byte           out[CURVE25519_KEYSIZE];
    word32         outLen = sizeof(out);
    int            endian = EC25519_BIG_ENDIAN;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_curve25519_init(&key), 0);

    /* Reject export when private key not set (privSet == 0). */
    ExpectIntEQ(wc_curve25519_export_private_raw_ex(&key, out, &outLen, endian),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* test bad cases */
    ExpectIntEQ(wc_curve25519_export_private_raw_ex(NULL, NULL, NULL, endian),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_export_private_raw_ex(NULL, out, &outLen, endian),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_export_private_raw_ex(&key, NULL, &outLen,
        endian), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_export_private_raw_ex(&key, out, NULL, endian),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Populate the key, then exercise the buffer-too-small path. */
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &key), 0);
    outLen = CURVE25519_KEYSIZE - 1;
    ExpectIntEQ(wc_curve25519_export_private_raw_ex(&key, out, &outLen, endian),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_export_private_raw_ex */

/*
 * Testing test_wc_curve25519_import_private_raw_ex
 */
int test_wc_curve25519_import_private_raw_ex(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519)
    curve25519_key key;
    WC_RNG         rng;
    byte           priv[CURVE25519_KEYSIZE];
    byte           pub[CURVE25519_KEYSIZE];
    word32         privSz = sizeof(priv);
    word32         pubSz = sizeof(pub);
    int            endian = EC25519_BIG_ENDIAN;

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_curve25519_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &key), 0);

    ExpectIntEQ(wc_curve25519_export_private_raw_ex(&key, priv, &privSz,
        endian), 0);
    ExpectIntEQ(wc_curve25519_export_public(&key, pub, &pubSz), 0);
    ExpectIntEQ(wc_curve25519_import_private_raw_ex(priv, privSz, pub, pubSz,
        &key, endian), 0);
    /* test bad cases */
    ExpectIntEQ(wc_curve25519_import_private_raw_ex(NULL, 0, NULL, 0, NULL,
        endian), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_import_private_raw_ex(NULL, privSz, pub, pubSz,
        &key, endian), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_import_private_raw_ex(priv, privSz, NULL, pubSz,
        &key, endian), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_import_private_raw_ex(priv, privSz, pub, pubSz,
        NULL, endian), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_import_private_raw_ex(priv, 0, pub, pubSz,
        &key, endian), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_import_private_raw_ex(priv, privSz, pub, 0,
        &key, endian), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_import_private_raw_ex(priv, privSz, pub, pubSz,
        &key, EC25519_LITTLE_ENDIAN), 0);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_import_private_raw_ex */

/*
 * Testing test_wc_curve25519_import_private
 */
int test_wc_curve25519_import_private(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519)
    curve25519_key key;
    WC_RNG         rng;
    byte           priv[CURVE25519_KEYSIZE];
    word32         privSz = sizeof(priv);

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_curve25519_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &key), 0);

    ExpectIntEQ(wc_curve25519_export_private_raw(&key, priv, &privSz), 0);
    ExpectIntEQ(wc_curve25519_import_private(priv, privSz, &key), 0);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_import */

/*
 * Test curve25519_priv_clamp_check via wc_curve25519_make_pub.
 *
 * RFC 7748 section 5 requires three clamping invariants on a Curve25519
 * private scalar before use:
 *   Rule 1: bits 0-2 of byte  0 must be clear  (scalar &= 0xF8)
 *   Rule 2: bit  7 of byte 31 must be clear     (scalar &= 0x7F)
 *   Rule 3: bit  6 of byte 31 must be SET       (scalar |= 0x40)
 *
 * Test vectors are derived from RFC 7748 s5; they are the independent oracle.
 * Before the fix, rule 3 was not checked, so a scalar with byte[31]==0x00
 * (bit 6 clear) was silently accepted -- regression covered below.
 */
int test_wc_curve25519_priv_clamp_check(void)
{
    EXPECT_DECLS;
#ifdef HAVE_CURVE25519
    /* Valid clamped scalar: all bytes 0x00 except byte[31] = 0x40
     * (bit 7 clear, bit 6 set, byte[0] bits 0-2 clear). */
    static const byte kValidPriv[CURVE25519_KEYSIZE] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40
    };
    byte pub[CURVE25519_KEYSIZE];
    byte priv[CURVE25519_KEYSIZE];

    /* Valid key succeeds. */
    ExpectIntEQ(wc_curve25519_make_pub(CURVE25519_KEYSIZE, pub,
        CURVE25519_KEYSIZE, kValidPriv), 0);

    /* Rule 1 violation: bit 0 of byte[0] set (byte[0] = 0x01). */
    XMEMCPY(priv, kValidPriv, sizeof(priv));
    priv[0] |= 0x01;
    ExpectIntEQ(wc_curve25519_make_pub(CURVE25519_KEYSIZE, pub,
        CURVE25519_KEYSIZE, priv), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    /* Rule 2 violation: bit 7 of byte[31] set (byte[31] = 0xC0, keeping
     * bit 6 set so only rule 2 is violated). */
    XMEMCPY(priv, kValidPriv, sizeof(priv));
    priv[CURVE25519_KEYSIZE - 1] = 0xC0;
    ExpectIntEQ(wc_curve25519_make_pub(CURVE25519_KEYSIZE, pub,
        CURVE25519_KEYSIZE, priv), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    /* Rule 3 violation: bit 6 of byte[31] clear (byte[31] = 0x00).
     * Regression: this was silently accepted before the fix. */
    XMEMCPY(priv, kValidPriv, sizeof(priv));
    priv[CURVE25519_KEYSIZE - 1] = 0x00;
    ExpectIntEQ(wc_curve25519_make_pub(CURVE25519_KEYSIZE, pub,
        CURVE25519_KEYSIZE, priv), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_priv_clamp_check */

/*
 * RFC 5958 OneAsymmetricKey: version=v2 (1) when publicKey is bundled,
 * version=v1 (0) for private only.
 */
int test_wc_Curve25519KeyToDer_oneasymkey_version(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_EXPORT) && \
    defined(HAVE_CURVE25519_KEY_IMPORT) && !defined(NO_ASN)
    curve25519_key key;
    curve25519_key key2;
    WC_RNG rng;
    byte ref[256];   /* reference DER (bundled, then private only) */
    byte rt[256];    /* re-export target for memcmp */
    int  refSz = 0;
    int  rtSz = 0;
    word32 idx;

    XMEMSET(&key,  0, sizeof(key));
    XMEMSET(&key2, 0, sizeof(key2));
    XMEMSET(&rng,  0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_curve25519_init(&key), 0);
    ExpectIntEQ(wc_curve25519_init(&key2), 0);
    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &key), 0);

    /* make_key sets both priv and pub: KeyToDer bundles both (v=1).
     * Use wc_Curve25519KeyDecode so the publicKey field is preserved in key2 */
    ExpectIntGT(refSz = wc_Curve25519KeyToDer(&key, ref,
        (word32)sizeof(ref), 1), 0);
    ExpectIntEQ(test_pkcs8_get_version_byte(ref, (word32)refSz), 1);
    idx = 0;
    ExpectIntEQ(wc_Curve25519KeyDecode(ref, &idx, &key2, (word32)refSz), 0);
    ExpectIntEQ(rtSz = wc_Curve25519KeyToDer(&key2, rt, (word32)sizeof(rt), 1),
        refSz);
    ExpectIntEQ(XMEMCMP(ref, rt, (size_t)refSz), 0);

    /* Private only creates v=0. Reuse ref/rt. */
    XMEMSET(&key2, 0, sizeof(key2));
    ExpectIntEQ(wc_curve25519_init(&key2), 0);
    ExpectIntGT(refSz = wc_Curve25519PrivateKeyToDer(&key, ref,
        (word32)sizeof(ref)), 0);
    ExpectIntEQ(test_pkcs8_get_version_byte(ref, (word32)refSz), 0);
    idx = 0;
    ExpectIntEQ(wc_Curve25519PrivateKeyDecode(ref, &idx, &key2,
        (word32)refSz), 0);
    ExpectIntEQ(rtSz = wc_Curve25519PrivateKeyToDer(&key2, rt,
        (word32)sizeof(rt)), refSz);
    ExpectIntEQ(XMEMCMP(ref, rt, (size_t)refSz), 0);

    wc_curve25519_free(&key);
    wc_curve25519_free(&key2);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT) && \
    defined(HAVE_CURVE25519_KEY_EXPORT) && !defined(NO_ASN) && \
    !defined(WC_X25519_HYBRID_ONLY)
/* Copy DER, putting its trailing key value in the byte order this build uses
 * for DER: as is (RFC 8410), or reversed with WOLFSSL_X25519_X448_LEGACY_DER
 * as stored by releases before 7.0.0. */
static void test_curve25519_der_order(byte* out, const byte* der, word32 derSz)
{
    XMEMCPY(out, der, derSz);
#ifdef WOLFSSL_X25519_X448_LEGACY_DER
    {
        byte* key = out + derSz - CURVE25519_KEYSIZE;
        word32 i;

        for (i = 0; i < CURVE25519_KEYSIZE / 2; i++) {
            byte t = key[i];
            key[i] = key[CURVE25519_KEYSIZE - 1 - i];
            key[CURVE25519_KEYSIZE - 1 - i] = t;
        }
    }
#endif
}
#endif

/*
 * RFC 8410 carries the RFC 7748 (little-endian) encoding of the key values.
 * Known answers from RFC 7748 section 6.1, encoded as RFC 8410 DER and
 * checked against OpenSSL. Round-tripping DER through wolfSSL alone cannot
 * catch a byte-order error, so compare against independent values.
 *
 * With WOLFSSL_X25519_X448_LEGACY_DER the DER holds the key values byte
 * reversed, as releases before 7.0.0 stored them, and must give the same keys.
 */
int test_wc_Curve25519KeyDecode_rfc8410(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT) && \
    defined(HAVE_CURVE25519_KEY_EXPORT) && !defined(NO_ASN) && \
    !defined(WC_X25519_HYBRID_ONLY)
    /* Alice: PKCS#8 private key. */
    static const byte kAlicePrivDer[] = {
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
    };
    /* Alice: SubjectPublicKeyInfo. */
    static const byte kAlicePubDer[] = {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
        0x6e, 0x03, 0x21, 0x00, 0x85, 0x20, 0xf0, 0x09,
        0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc,
        0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d,
        0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
        0xaa, 0x9b, 0x4e, 0x6a
    };
    /* Bob: SubjectPublicKeyInfo. */
    static const byte kBobPubDer[] = {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
        0x6e, 0x03, 0x21, 0x00, 0xde, 0x9e, 0xdb, 0x7d,
        0x7b, 0x7d, 0xc1, 0xb4, 0xd3, 0x5b, 0x61, 0xc2,
        0xec, 0xe4, 0x35, 0x37, 0x3f, 0x83, 0x43, 0xc8,
        0x5b, 0x78, 0x67, 0x4d, 0xad, 0xfc, 0x7e, 0x14,
        0x6f, 0x88, 0x2b, 0x4f
    };
#ifdef HAVE_CURVE25519_SHARED_SECRET
    /* Alice and Bob's shared secret. */
    static const byte kShared[CURVE25519_KEYSIZE] = {
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1,
        0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f, 0x25,
        0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33,
        0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16, 0x17, 0x42
    };
#endif
    const word32 privOff = (word32)sizeof(kAlicePrivDer) - CURVE25519_KEYSIZE;
    const word32 pubOff = (word32)sizeof(kAlicePubDer) - CURVE25519_KEYSIZE;
    /* The DER as this build reads and writes it. */
    byte alicePrivDer[sizeof(kAlicePrivDer)];
    byte alicePubDer[sizeof(kAlicePubDer)];
    byte bobPubDer[sizeof(kBobPubDer)];
    /* Import clamps the private scalar, so export gives it clamped. */
    byte alicePrivClamped[CURVE25519_KEYSIZE];
    byte alicePrivClampedDer[sizeof(kAlicePrivDer)];
    byte der[sizeof(kAlicePrivDer)];
    byte out[CURVE25519_KEYSIZE];
    curve25519_key alice;
    curve25519_key bob;
    word32 outSz;
    word32 idx;
#ifdef WOLFSSL_CURVE25519_BLINDING
    WC_RNG rng;
#endif

    test_curve25519_der_order(alicePrivDer, kAlicePrivDer,
        (word32)sizeof(kAlicePrivDer));
    test_curve25519_der_order(alicePubDer, kAlicePubDer,
        (word32)sizeof(kAlicePubDer));
    test_curve25519_der_order(bobPubDer, kBobPubDer,
        (word32)sizeof(kBobPubDer));
    XMEMCPY(alicePrivClamped, kAlicePrivDer + privOff, CURVE25519_KEYSIZE);
    alicePrivClamped[0] &= 0xf8;
    alicePrivClamped[CURVE25519_KEYSIZE - 1] &= 0x7f;
    alicePrivClamped[CURVE25519_KEYSIZE - 1] |= 0x40;
    XMEMCPY(der, kAlicePrivDer, privOff);
    XMEMCPY(der + privOff, alicePrivClamped, CURVE25519_KEYSIZE);
    test_curve25519_der_order(alicePrivClampedDer, der,
        (word32)sizeof(kAlicePrivDer));

    XMEMSET(&alice, 0, sizeof(alice));
    XMEMSET(&bob, 0, sizeof(bob));
#ifdef WOLFSSL_CURVE25519_BLINDING
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
#endif
    ExpectIntEQ(wc_curve25519_init(&alice), 0);
    ExpectIntEQ(wc_curve25519_init(&bob), 0);

    /* Public key: SubjectPublicKeyInfo -> key value. */
    idx = 0;
    ExpectIntEQ(wc_Curve25519PublicKeyDecode(alicePubDer, &idx, &alice,
        (word32)sizeof(alicePubDer)), 0);
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_curve25519_export_public_ex(&alice, out, &outSz,
        EC25519_LITTLE_ENDIAN), 0);
    ExpectIntEQ(outSz, CURVE25519_KEYSIZE);
    ExpectBufEQ(out, kAlicePubDer + pubOff, CURVE25519_KEYSIZE);

    /* Public key: key value -> SubjectPublicKeyInfo. */
    wc_curve25519_free(&alice);
    ExpectIntEQ(wc_curve25519_init(&alice), 0);
    ExpectIntEQ(wc_curve25519_import_public_ex(kAlicePubDer + pubOff,
        CURVE25519_KEYSIZE, &alice, EC25519_LITTLE_ENDIAN), 0);
    ExpectIntEQ(wc_Curve25519PublicKeyToDer(&alice, der, (word32)sizeof(der),
        1), (int)sizeof(alicePubDer));
    ExpectBufEQ(der, alicePubDer, sizeof(alicePubDer));

    /* Private key: PKCS#8 -> key value. */
    wc_curve25519_free(&alice);
    ExpectIntEQ(wc_curve25519_init(&alice), 0);
#ifdef WOLFSSL_CURVE25519_BLINDING
    ExpectIntEQ(wc_curve25519_set_rng(&alice, &rng), 0);
#endif
    idx = 0;
    ExpectIntEQ(wc_Curve25519PrivateKeyDecode(alicePrivDer, &idx, &alice,
        (word32)sizeof(alicePrivDer)), 0);
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_curve25519_export_private_raw_ex(&alice, out, &outSz,
        EC25519_LITTLE_ENDIAN), 0);
    ExpectIntEQ(outSz, CURVE25519_KEYSIZE);
    ExpectBufEQ(out, alicePrivClamped, CURVE25519_KEYSIZE);

    /* Private key: key value -> PKCS#8. */
    ExpectIntEQ(wc_Curve25519PrivateKeyToDer(&alice, der, (word32)sizeof(der)),
        (int)sizeof(alicePrivClampedDer));
    ExpectBufEQ(der, alicePrivClampedDer, sizeof(alicePrivClampedDer));

#ifdef HAVE_CURVE25519_SHARED_SECRET
    /* Shared secret from Alice's PKCS#8 and Bob's SubjectPublicKeyInfo. */
    idx = 0;
    ExpectIntEQ(wc_Curve25519PublicKeyDecode(bobPubDer, &idx, &bob,
        (word32)sizeof(bobPubDer)), 0);
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&alice, &bob, out, &outSz,
        EC25519_LITTLE_ENDIAN), 0);
    ExpectIntEQ(outSz, CURVE25519_KEYSIZE);
    ExpectBufEQ(out, kShared, CURVE25519_KEYSIZE);
#endif

    /* Private key through the generic decoder. */
    wc_curve25519_free(&alice);
    ExpectIntEQ(wc_curve25519_init(&alice), 0);
#ifdef WOLFSSL_CURVE25519_BLINDING
    ExpectIntEQ(wc_curve25519_set_rng(&alice, &rng), 0);
#endif
    idx = 0;
    ExpectIntEQ(wc_Curve25519KeyDecode(alicePrivDer, &idx, &alice,
        (word32)sizeof(alicePrivDer)), 0);
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_curve25519_export_private_raw_ex(&alice, out, &outSz,
        EC25519_LITTLE_ENDIAN), 0);
    ExpectBufEQ(out, alicePrivClamped, CURVE25519_KEYSIZE);
#ifdef HAVE_CURVE25519_SHARED_SECRET
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&alice, &bob, out, &outSz,
        EC25519_LITTLE_ENDIAN), 0);
    ExpectBufEQ(out, kShared, CURVE25519_KEYSIZE);
#endif

    wc_curve25519_free(&alice);
    wc_curve25519_free(&bob);
#ifdef WOLFSSL_CURVE25519_BLINDING
    wc_FreeRng(&rng);
#endif
#endif
    return EXPECT_RESULT();
}

/*
 * MC/DC wave 1 - decision-targeted negative/edge paths for wolfcrypt/src/
 * curve25519.c that the existing API tests above do not drive. Split into
 * several smaller functions (rather than one large one) to keep each
 * function's own locals small, matching the lesson learned on the ecc.c
 * MC/DC wave (a single large function tripped a stack-corrupting crash
 * under -fcoverage-mcdc + -O0).
 */

/*
 * Testing wc_curve25519_make_priv argument checks.
 */
int test_wc_curve25519_make_priv_argchecks(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519)
    WC_RNG rng;
    byte   key[CURVE25519_KEYSIZE];

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* key == NULL || rng == NULL: both operands' TRUE side. */
    ExpectIntEQ(wc_curve25519_make_priv(NULL, CURVE25519_KEYSIZE, key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_make_priv(&rng, CURVE25519_KEYSIZE, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* keysize != CURVE25519_KEYSIZE. */
    ExpectIntEQ(wc_curve25519_make_priv(&rng, CURVE25519_KEYSIZE - 1, key),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* all-false: valid call. */
    ExpectIntEQ(wc_curve25519_make_priv(&rng, CURVE25519_KEYSIZE, key), 0);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_make_priv_argchecks */

/*
 * Testing wc_curve25519_import_public_ex argument checks (GAPS: the
 * key==NULL/in==NULL compound and the inLen size check), both endians.
 */
int test_wc_curve25519_import_public_ex_argchecks(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT)
    curve25519_key key;
    byte           in[CURVE25519_KEYSIZE];

    XMEMSET(in, 9, sizeof(in));
    ExpectIntEQ(wc_curve25519_init(&key), 0);

    /* key == NULL || in == NULL: each operand's TRUE side individually. */
    ExpectIntEQ(wc_curve25519_import_public_ex(in, sizeof(in), NULL,
        EC25519_LITTLE_ENDIAN), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_import_public_ex(NULL, sizeof(in), &key,
        EC25519_LITTLE_ENDIAN), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* inLen != CURVE25519_KEYSIZE. */
    ExpectIntEQ(wc_curve25519_import_public_ex(in, sizeof(in) - 1, &key,
        EC25519_LITTLE_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* all-false, both endians. */
    ExpectIntEQ(wc_curve25519_import_public_ex(in, sizeof(in), &key,
        EC25519_LITTLE_ENDIAN), 0);
    ExpectIntEQ(wc_curve25519_import_public_ex(in, sizeof(in), &key,
        EC25519_BIG_ENDIAN), 0);
    ExpectIntEQ(wc_curve25519_import_public(in, sizeof(in), &key), 0);

    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_import_public_ex_argchecks */

/*
 * Testing wc_curve25519_check_public: the endian==EC25519_LITTLE_ENDIAN
 * side (default). GAPS: NULL/size checks, the (i==0 && (pub[0]==0 ||
 * pub[0]==1)) compound low-value rejection, the high-bit check, and the
 * (i==0 && pub[0]>=0xec) compound "order or higher" rejection.
 */
int test_wc_curve25519_check_public_le(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT)
    byte buf[CURVE25519_KEYSIZE];

    /* pub == NULL. */
    ExpectIntEQ(wc_curve25519_check_public(NULL, CURVE25519_KEYSIZE,
        EC25519_LITTLE_ENDIAN), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* pubSz == 0. */
    ExpectIntEQ(wc_curve25519_check_public(buf, 0, EC25519_LITTLE_ENDIAN),
        WC_NO_ERR_TRACE(BUFFER_E));
    /* pubSz != CURVE25519_KEYSIZE. */
    ExpectIntEQ(wc_curve25519_check_public(buf, CURVE25519_KEYSIZE - 1,
        EC25519_LITTLE_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    /* value == 0: i reaches 0 (all of pub[1..31] zero), pub[0] == 0. */
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* value == 1: i reaches 0, pub[0] == 1. */
    XMEMSET(buf, 0, sizeof(buf));
    buf[0] = 1;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* i reaches 0 but pub[0] is neither 0 nor 1: compound false side. */
    XMEMSET(buf, 0, sizeof(buf));
    buf[0] = 2;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), 0);
    /* loop breaks before i reaches 0 (some middle byte nonzero): first
     * operand false side, second operand never evaluated. */
    XMEMSET(buf, 0, sizeof(buf));
    buf[5] = 0x11;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), 0);

    /* high bit set (order/2 or above): distinct from the value==0/1 and
     * order checks below. */
    XMEMSET(buf, 0, sizeof(buf));
    buf[10] = 0x22;
    buf[CURVE25519_KEYSIZE - 1] = 0x80;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));

    /* pub[31] == 0x7f, all of pub[1..30] == 0xff, pub[0] == 0xec: p-1, the
     * low-order point u = -1; i reaches 0 in the inner loop too. */
    XMEMSET(buf, 0xff, sizeof(buf));
    buf[CURVE25519_KEYSIZE - 1] = 0x7f;
    buf[0] = 0xec;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* same shape, but pub[0] < 0xec: largest valid value, compound false
     * side of the inner (i==0 && pub[0]>=0xec) check. */
    XMEMSET(buf, 0xff, sizeof(buf));
    buf[CURVE25519_KEYSIZE - 1] = 0x7f;
    buf[0] = 0xeb;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), 0);
    /* p = 2^255-19 (0x7fff..ffed) and p+1 (0x7fff..ffee) are the
     * non-canonical encodings of the low-order values 0 and 1: rejected
     * just like 0 and 1. */
    XMEMSET(buf, 0xff, sizeof(buf));
    buf[CURVE25519_KEYSIZE - 1] = 0x7f;
    buf[0] = 0xed;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    buf[0] = 0xee;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* p+2 (0x7fff..ffef) .. p+18 (0x7fff..ffff) are the non-canonical
     * encodings of 2 .. 18: RFC 7748 Section 5 requires them to be accepted
     * and processed as if reduced modulo p. */
    buf[0] = 0xef;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), 0);
    buf[0] = 0xff;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), 0);
    /* "As if reduced modulo p": p+k must get the same verdict as k for every
     * non-canonical value, k = 0 .. 18. */
    {
        byte canon[CURVE25519_KEYSIZE];
        int k;

        for (k = 0; k <= 18; k++) {
            XMEMSET(buf, 0xff, sizeof(buf));
            buf[CURVE25519_KEYSIZE - 1] = 0x7f;
            buf[0] = (byte)(0xed + k);
            XMEMSET(canon, 0, sizeof(canon));
            canon[0] = (byte)k;
            ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
                EC25519_LITTLE_ENDIAN),
                wc_curve25519_check_public(canon, sizeof(canon),
                EC25519_LITTLE_ENDIAN));
        }
    }
    /* pub[31] == 0x7f but the inner loop breaks early (a middle byte is
     * not 0xff): inner first operand false side, second never evaluated. */
    XMEMSET(buf, 0xff, sizeof(buf));
    buf[CURVE25519_KEYSIZE - 1] = 0x7f;
    buf[15] = 0x01;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_LITTLE_ENDIAN), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_check_public_le */

/*
 * Testing wc_curve25519_check_public: the endian==EC25519_BIG_ENDIAN side.
 *
 * The "order-1 or higher" inner loop mirrors the LITTLE_ENDIAN branch: it
 * scans for a byte that is NOT 0xff (matching a value close to the field
 * prime p = 2^255-19), and only fires its rejection when pub[0]==0x7f, the
 * middle bytes pub[1..30] are all 0xff, and pub[31] >= 0xec -- the actual
 * big-endian encoding of a near-order value. (An earlier revision compared
 * `pub[i] != 0` here, an asymmetry vs the little-endian branch that was
 * fixed in commit 600880a0a "curve25519: fix big-endian public-key order
 * check operand"; the cases below target the corrected decision shape.)
 */
int test_wc_curve25519_check_public_be(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT)
    byte buf[CURVE25519_KEYSIZE];

    /* value == 0: loop i from 0 up to KEYSIZE-2 all zero, i reaches
     * KEYSIZE-1, pub[i] == 0. */
    XMEMSET(buf, 0, sizeof(buf));
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* value == 1: pub[KEYSIZE-1] == 1. */
    XMEMSET(buf, 0, sizeof(buf));
    buf[CURVE25519_KEYSIZE - 1] = 1;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* i reaches KEYSIZE-1 but pub[i] is neither 0 nor 1: compound false. */
    XMEMSET(buf, 0, sizeof(buf));
    buf[CURVE25519_KEYSIZE - 1] = 2;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), 0);
    /* loop breaks early: some middle byte nonzero. */
    XMEMSET(buf, 0, sizeof(buf));
    buf[5] = 0x11;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), 0);

    /* high bit of pub[0] set. */
    XMEMSET(buf, 0, sizeof(buf));
    buf[10] = 0x22;
    buf[0] = 0x80;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));

    /* pub[0] == 0x7f, pub[1..30] == 0xff (inner loop runs to i==KEYSIZE-1),
     * pub[31] == 0xec: p-1, the low-order point u = -1 -> rejection. */
    XMEMSET(buf, 0xff, sizeof(buf));
    buf[0] = 0x7f;
    buf[CURVE25519_KEYSIZE - 1] = 0xec;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* same shape, pub[31] < 0xec: i==KEYSIZE-1 true but pub[i]>=0xec false
     * (compound false side, accepted). */
    XMEMSET(buf, 0xff, sizeof(buf));
    buf[0] = 0x7f;
    buf[CURVE25519_KEYSIZE - 1] = 0xeb;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), 0);
    /* p (0x7fff..ffed) and p+1 (0x7fff..ffee): non-canonical 0 and 1,
     * rejected. */
    XMEMSET(buf, 0xff, sizeof(buf));
    buf[0] = 0x7f;
    buf[CURVE25519_KEYSIZE - 1] = 0xed;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    buf[CURVE25519_KEYSIZE - 1] = 0xee;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* p+2 .. p+18: non-canonical 2 .. 18, accepted (RFC 7748 Section 5). */
    buf[CURVE25519_KEYSIZE - 1] = 0xef;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), 0);
    buf[CURVE25519_KEYSIZE - 1] = 0xff;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), 0);
    /* p+k must get the same verdict as k, k = 0 .. 18. */
    {
        byte canon[CURVE25519_KEYSIZE];
        int k;

        for (k = 0; k <= 18; k++) {
            XMEMSET(buf, 0xff, sizeof(buf));
            buf[0] = 0x7f;
            buf[CURVE25519_KEYSIZE - 1] = (byte)(0xed + k);
            XMEMSET(canon, 0, sizeof(canon));
            canon[CURVE25519_KEYSIZE - 1] = (byte)k;
            ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
                EC25519_BIG_ENDIAN),
                wc_curve25519_check_public(canon, sizeof(canon),
                EC25519_BIG_ENDIAN));
        }
    }
    /* pub[0] == 0x7f but inner loop breaks early (a middle byte != 0xff):
     * i != KEYSIZE-1, compound false on the first operand (accepted). */
    XMEMSET(buf, 0xff, sizeof(buf));
    buf[0] = 0x7f;
    buf[15] = 0x01;
    ExpectIntEQ(wc_curve25519_check_public(buf, sizeof(buf),
        EC25519_BIG_ENDIAN), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_check_public_be */

/*
 * Testing wc_curve25519_generic / wc_curve25519_generic_blind argument
 * checks (GAPS: the 3-operand size compound and the 3-operand NULL
 * compound, each operand individually).
 */
int test_wc_curve25519_generic_argchecks(void)
{
    EXPECT_DECLS;
#if !defined(WC_X25519_HYBRID_ONLY) && \
    defined(HAVE_CURVE25519)
    curve25519_key key;
    WC_RNG         rng;
    byte           basepoint[CURVE25519_KEYSIZE];
    byte           out[CURVE25519_KEYSIZE];

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(basepoint, 0, sizeof(basepoint));
    basepoint[0] = 9;

    ExpectIntEQ(wc_curve25519_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
#ifdef WOLFSSL_CURVE25519_BLINDING
    ExpectIntEQ(wc_curve25519_set_rng(&key, &rng), 0);
#endif
    ExpectIntEQ(wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &key), 0);

    /* size compound: each operand's TRUE side individually. */
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(out) - 1, out,
        (int)sizeof(key.k), key.k, (int)sizeof(basepoint), basepoint),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(out), out,
        (int)sizeof(key.k) - 1, key.k, (int)sizeof(basepoint), basepoint),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(out), out,
        (int)sizeof(key.k), key.k, (int)sizeof(basepoint) - 1, basepoint),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* NULL compound: each operand's TRUE side individually (sizes valid). */
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(out), NULL,
        (int)sizeof(key.k), key.k, (int)sizeof(basepoint), basepoint),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(out), out,
        (int)sizeof(key.k), NULL, (int)sizeof(basepoint), basepoint),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(out), out,
        (int)sizeof(key.k), key.k, (int)sizeof(basepoint), NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* all-false: valid call. */
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(out), out,
        (int)sizeof(key.k), key.k, (int)sizeof(basepoint), basepoint), 0);

#ifdef WOLFSSL_CURVE25519_BLINDING
    /* wc_curve25519_generic_blind adds an rng == NULL check. */
    ExpectIntEQ(wc_curve25519_generic_blind((int)sizeof(out), out,
        (int)sizeof(key.k), key.k, (int)sizeof(basepoint), basepoint, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_generic_blind((int)sizeof(out), out,
        (int)sizeof(key.k), key.k, (int)sizeof(basepoint), basepoint, &rng),
        0);

    /* wc_curve25519_make_pub_blind: same size/NULL compound shape as
     * wc_curve25519_make_pub, on its own physical decision instances. */
    ExpectIntEQ(wc_curve25519_make_pub_blind((int)sizeof(out) - 1, out,
        (int)sizeof(key.k), key.k, &rng), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_make_pub_blind((int)sizeof(out), out,
        (int)sizeof(key.k) - 1, key.k, &rng), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_make_pub_blind((int)sizeof(out), NULL,
        (int)sizeof(key.k), key.k, &rng), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_make_pub_blind((int)sizeof(out), out,
        (int)sizeof(key.k), NULL, &rng), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_make_pub_blind((int)sizeof(out), out,
        (int)sizeof(key.k), key.k, NULL), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_curve25519_make_pub_blind((int)sizeof(out), out,
        (int)sizeof(key.k), key.k, &rng), 0);
#endif

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_generic_argchecks */

/*
 * Testing wc_curve25519_set_rng argument check. Function is always
 * defined (registered in every variant); the body is a no-op unless
 * WOLFSSL_CURVE25519_BLINDING is compiled in.
 */
int test_wc_curve25519_set_rng_argcheck(void)
{
    EXPECT_DECLS;
#if defined(HAVE_CURVE25519) && defined(WOLFSSL_CURVE25519_BLINDING)
    curve25519_key key;
    WC_RNG         rng;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_curve25519_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(wc_curve25519_set_rng(NULL, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_curve25519_set_rng(&key, &rng), 0);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_set_rng_argcheck */

/*
 * Testing the WC_X25519_NONBLOCK incremental state machine: wc_curve25519_
 * set_nonblock's ctx-replacement compound, and driving wc_curve25519_
 * make_key / wc_curve25519_shared_secret_ex to completion through
 * FP_WOULDBLOCK, including the nb shared-secret all-zero rejection.
 */
int test_wc_curve25519_nonblock(void)
{
    EXPECT_DECLS;
#if !defined(WC_X25519_HYBRID_ONLY) && \
    defined(HAVE_CURVE25519) && defined(CURVE25519_SMALL) && \
    defined(WC_X25519_NONBLOCK)
    curve25519_key priv_key;
    curve25519_key pub_key;
    WC_RNG         rng;
    x25519_nb_ctx_t ctx1;
    x25519_nb_ctx_t ctx2;
    byte           out[CURVE25519_KEYSIZE];
#ifndef WOLFSSL_X25519_NO_MASK_PEER
    byte           outHiBit[CURVE25519_KEYSIZE];
    byte           pubHiBit[CURVE25519_KEYSIZE];
#endif
    word32         outLen;
    int            ret;
    int            iters;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_curve25519_init(&priv_key), 0);
    ExpectIntEQ(wc_curve25519_init(&pub_key), 0);

    /* key == NULL. */
    ExpectIntEQ(wc_curve25519_set_nonblock(NULL, &ctx1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* key->nb_ctx == NULL initially: "!= NULL && != ctx" first operand
     * false side, whole compound false, ctx not zeroed via that branch. */
    ExpectIntEQ(wc_curve25519_set_nonblock(&priv_key, &ctx1), 0);
    /* key->nb_ctx == ctx (same pointer): first operand true, second
     * operand false -> compound false. */
    ExpectIntEQ(wc_curve25519_set_nonblock(&priv_key, &ctx1), 0);
    /* key->nb_ctx != NULL and != ctx2: compound all-true. */
    ExpectIntEQ(wc_curve25519_set_nonblock(&priv_key, &ctx2), 0);
    /* ctx == NULL: disables non-blocking mode again. */
    ExpectIntEQ(wc_curve25519_set_nonblock(&priv_key, NULL), 0);

    /* Drive a full non-blocking make_key to completion. */
    ExpectIntEQ(wc_curve25519_set_nonblock(&priv_key, &ctx1), 0);
    iters = 0;
    do {
        ret = wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &priv_key);
        iters++;
    } while ((ret == FP_WOULDBLOCK) && (iters < 100000));
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_curve25519_set_nonblock(&pub_key, &ctx2), 0);
    iters = 0;
    do {
        ret = wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, &pub_key);
        iters++;
    } while ((ret == FP_WOULDBLOCK) && (iters < 100000));
    ExpectIntEQ(ret, 0);

    /* Drive a full non-blocking shared secret to completion. */
    outLen = sizeof(out);
    iters = 0;
    do {
        ret = wc_curve25519_shared_secret_ex(&priv_key, &pub_key, out,
            &outLen, EC25519_BIG_ENDIAN);
        iters++;
    } while ((ret == FP_WOULDBLOCK) && (iters < 100000));
    ExpectIntEQ(ret, 0);
    ExpectIntEQ(outLen, CURVE25519_KEYSIZE);

    /* RFC 7748 section 5: the top bit of the u-coordinate is masked (or
     * rejected with WOLFSSL_X25519_NO_MASK_PEER) on this path too. */
    if (EXPECT_SUCCESS()) {
        pub_key.p.point[CURVE25519_KEYSIZE-1] |= 0x80;
    }
#ifdef WOLFSSL_X25519_NO_MASK_PEER
    outLen = sizeof(out);
    ExpectIntEQ(wc_curve25519_shared_secret_ex(&priv_key, &pub_key, out,
        &outLen, EC25519_BIG_ENDIAN), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
#else
    XMEMCPY(pubHiBit, pub_key.p.point, CURVE25519_KEYSIZE);
    outLen = sizeof(outHiBit);
    iters = 0;
    do {
        ret = wc_curve25519_shared_secret_ex(&priv_key, &pub_key, outHiBit,
            &outLen, EC25519_BIG_ENDIAN);
        iters++;
    } while ((ret == FP_WOULDBLOCK) && (iters < 100000));
    ExpectIntEQ(ret, 0);
    ExpectIntEQ(outLen, CURVE25519_KEYSIZE);
    ExpectBufEQ(outHiBit, out, CURVE25519_KEYSIZE);
    /* the bit is cleared in a copy; the peer key is left as imported */
    ExpectBufEQ(pub_key.p.point, pubHiBit, CURVE25519_KEYSIZE);
#endif

#if !defined(WOLFSSL_NO_ECDHX_SHARED_ZERO_CHECK) && \
    defined(HAVE_CURVE25519_KEY_IMPORT)
    /* All-zero public key: nb shared secret's ssState==2 zero-check. */
    {
        curve25519_key zero_key;
        byte           zero_pub[CURVE25519_KEYSIZE];

        XMEMSET(zero_pub, 0, sizeof(zero_pub));
        ExpectIntEQ(wc_curve25519_init(&zero_key), 0);
        ExpectIntEQ(wc_curve25519_import_public_ex(zero_pub,
            sizeof(zero_pub), &zero_key, EC25519_LITTLE_ENDIAN), 0);

        outLen = sizeof(out);
        iters = 0;
        do {
            ret = wc_curve25519_shared_secret_ex(&priv_key, &zero_key, out,
                &outLen, EC25519_BIG_ENDIAN);
            iters++;
        } while ((ret == FP_WOULDBLOCK) && (iters < 100000));
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));

        wc_curve25519_free(&zero_key);
    }
#endif

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&priv_key);
    wc_curve25519_free(&pub_key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_nonblock */


/* Test X25519 public key derivation routed through a crypto callback
 * (CryptoCb) device. */
/* WOLF_CRYPTO_CB_FIND is excluded because the find callback rewrites even an
 * explicit devId, so it, not the key, owns the routing; CB-only is excluded
 * because it has no software path for an unbound key to fall back to. */
#if !defined(WC_X25519_HYBRID_ONLY) && \
    defined(WOLF_CRYPTO_CB) && defined(HAVE_CURVE25519) && \
    !defined(WC_NO_RNG) && !defined(WOLF_CRYPTO_CB_FIND) && \
    !defined(WOLF_CRYPTO_CB_ONLY_CURVE25519)
typedef struct curve25519SpyCtx {
    int kgSeen;
    int mpSeen;
    int genSeen;
} curve25519SpyCtx;

/* Spy device: counts the X25519 operations it is offered and declines them
 * all, so the software path still produces every result. Two of these are
 * registered, each with its own counter block, so the test can tell which
 * device a scalar was offered to. */
static int curve25519_test_crypto_cb(int devIdArg, wc_CryptoInfo* info,
    void* ctx)
{
    curve25519SpyCtx* spy = (curve25519SpyCtx*)ctx;
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    (void)devIdArg;

    if (info == NULL || spy == NULL) {
        return BAD_FUNC_ARG;
    }

    if (info->algo_type == WC_ALGO_TYPE_PK) {
        if (info->pk.type == WC_PK_TYPE_CURVE25519_KEYGEN) {
            spy->kgSeen++;
        }
        if (info->pk.type == WC_PK_TYPE_CURVE25519_MAKE_PUB) {
            spy->mpSeen++;
        }
        if (info->pk.type == WC_PK_TYPE_CURVE25519_GENERIC) {
            spy->genSeen++;
        }
    }

    return ret;
}

/* Generate a key and settle any pending asynchronous operation, so callers
 * see a plain result. The software async simulator makes wc_curve25519_make_key
 * return WC_PENDING_E once the crypto callback has declined the keygen. */
static int curve25519_make_key_sync(WC_RNG* rng, curve25519_key* key)
{
    int ret = wc_curve25519_make_key(rng, CURVE25519_KEYSIZE, key);

#ifdef WOLFSSL_ASYNC_CRYPT
    if (ret == WC_NO_ERR_TRACE(WC_PENDING_E)) {
        ret = wc_AsyncWait(ret, &key->asyncDev, WC_ASYNC_FLAG_NONE);
    }
#endif

    return ret;
}
#endif

/*
 * Testing that an X25519 private scalar is only offered to the device its
 * key selected.
 */
int test_wc_curve25519_cryptocb(void)
{
    EXPECT_DECLS;
#if !defined(WC_X25519_HYBRID_ONLY) && \
    defined(WOLF_CRYPTO_CB) && defined(HAVE_CURVE25519) && \
    !defined(WC_NO_RNG) && !defined(WOLF_CRYPTO_CB_FIND) && \
    !defined(WOLF_CRYPTO_CB_ONLY_CURVE25519)
    curve25519SpyCtx spyA;
    curve25519SpyCtx spyB;
    curve25519_key   bound;
    WC_RNG           rng;
    const int        devIdA = 1337;
    const int        devIdB = 1338;
    const int        devIdGone = 1339;
    curve25519_key   unbound;
    byte             pubTmp[CURVE25519_KEYSIZE];
    byte             pubRef[CURVE25519_KEYSIZE];
    byte             base9[CURVE25519_KEYSIZE];
    int              mpBefore;
#ifdef HAVE_CURVE25519_KEY_EXPORT
    word32           pubTmpLen;
#endif

    XMEMSET(&spyA, 0, sizeof(spyA));
    XMEMSET(&spyB, 0, sizeof(spyB));
    XMEMSET(&bound, 0, sizeof(bound));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(pubRef, 0, sizeof(pubRef));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    /* register the decoy first so it takes the lower slot in the device
     * table: it is the device a devId-less lookup falls back to, and so the
     * one a key bound elsewhere must never reach */
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devIdB, curve25519_test_crypto_cb,
        &spyB), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devIdA, curve25519_test_crypto_cb,
        &spyA), 0);

    /* a key bound to device A offers it both the keygen and the public point
     * derivation the declined keygen falls back to, and device B is offered
     * neither */
    ExpectIntEQ(wc_curve25519_init_ex(&bound, HEAP_HINT, devIdA), 0);
    ExpectIntEQ(curve25519_make_key_sync(&rng, &bound), 0);
    ExpectIntGT(spyA.kgSeen, 0);
    ExpectIntGT(spyA.mpSeen, 0);
    ExpectIntEQ(spyB.kgSeen, 0);
    ExpectIntEQ(spyB.mpSeen, 0);
    wc_curve25519_free(&bound);

    /* a key naming a device that is not registered falls back to software
     * rather than to whichever device happens to be registered */
    mpBefore = spyA.mpSeen;
    XMEMSET(&bound, 0, sizeof(bound));
    ExpectIntEQ(wc_curve25519_init_ex(&bound, HEAP_HINT, devIdGone), 0);
    ExpectIntEQ(curve25519_make_key_sync(&rng, &bound), 0);
    ExpectIntEQ(spyA.mpSeen, mpBefore);
    ExpectIntEQ(spyB.mpSeen, 0);
    wc_curve25519_free(&bound);

    /* a key bound to no device must not have its private scalar handed to
     * whichever device happens to be registered: keygen derives the public
     * point in software without dispatching make_pub */
    XMEMSET(&unbound, 0, sizeof(unbound));
    ExpectIntEQ(wc_curve25519_init(&unbound), 0);
    ExpectIntEQ(curve25519_make_key_sync(&rng, &unbound), 0);
    ExpectIntEQ(spyA.mpSeen, mpBefore);
    ExpectIntEQ(spyB.mpSeen, 0);
    /* every derivation below works from the same scalar, so it must
     * reproduce the point keygen just derived */
    XMEMCPY(pubRef, unbound.p.point, CURVE25519_KEYSIZE);

#ifdef HAVE_CURVE25519_KEY_EXPORT
    /* the export path derives a missing public point the same way */
    unbound.pubSet = 0;
    pubTmpLen = (word32)sizeof(pubTmp);
    ExpectIntEQ(wc_curve25519_export_public_ex(&unbound, pubTmp, &pubTmpLen,
        EC25519_LITTLE_ENDIAN), 0);
    ExpectIntEQ(spyA.mpSeen, mpBefore);
    ExpectIntEQ(spyB.mpSeen, 0);
    ExpectBufEQ(pubTmp, pubRef, CURVE25519_KEYSIZE);
#endif

    /* the keyless public API has no devId to respect, so it still reaches a
     * registered device. Which device that is depends on which spy landed in
     * the first occupied table slot, so count both rather than rely on the
     * registration order. The count is pinned rather than just checked for
     * growth: under WOLFSSL_CURVE25519_BLINDING this call falls through to the
     * blinded variant after the device declines, and that must not offer the
     * same scalar a second time. */
    XMEMSET(pubTmp, 0, sizeof(pubTmp));
    ExpectIntEQ(wc_curve25519_make_pub((int)sizeof(pubTmp), pubTmp,
        (int)sizeof(unbound.k), unbound.k), 0);
    ExpectIntEQ(spyA.mpSeen + spyB.mpSeen, mpBefore + 1);
    ExpectBufEQ(pubTmp, pubRef, CURVE25519_KEYSIZE);

    /* wc_curve25519_generic has no devId to respect either, and its blinded
     * fall-through must not re-offer the scalar either */
    XMEMSET(base9, 0, sizeof(base9));
    base9[0] = 9;
    XMEMSET(pubTmp, 0, sizeof(pubTmp));
    ExpectIntEQ(wc_curve25519_generic((int)sizeof(pubTmp), pubTmp,
        (int)sizeof(unbound.k), unbound.k, (int)sizeof(base9), base9), 0);
    ExpectIntEQ(spyA.genSeen + spyB.genSeen, 1);
    ExpectBufEQ(pubTmp, pubRef, CURVE25519_KEYSIZE);

    wc_curve25519_free(&unbound);

    wc_CryptoCb_UnRegisterDevice(devIdA);
    wc_CryptoCb_UnRegisterDevice(devIdB);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_cryptocb */

/*
 * Known-answer tests for non-canonical X25519 public values.
 *
 * RFC 7748 Section 5: u in [p, 2^255-1], p = 2^255-19, MUST be accepted and
 * processed as if reduced modulo p. Private key: RFC 7748 Section 6.1 Alice.
 * Peer u = p+2, p+9 and p+18, the non-canonical encodings of 2, 9 and 18.
 * Expected shared secrets computed with OpenSSL 3.6.3 (pkeyutl -derive); the
 * results must also equal those for the canonical encodings 2, 9 and 18.
 */
int test_wc_curve25519_shared_secret_noncanonical_kat(void)
{
    EXPECT_DECLS;
#if !defined(WC_X25519_HYBRID_ONLY) && \
    defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_KEY_IMPORT) && \
    defined(HAVE_CURVE25519_SHARED_SECRET) && \
    !defined(FREESCALE_LTC_ECC) && !defined(WOLFSSL_SE050)
    static const byte kPriv[CURVE25519_KEYSIZE] = {
        0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,
        0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
        0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,
        0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
    };
    /* Reduced values; the non-canonical encoding of v is 0x7fff..ff(0xed+v). */
    static const byte kVal[3] = { 2, 9, 18 };
    static const byte kExpected[3][CURVE25519_KEYSIZE] = {
        {
            0xe8,0x0c,0x0b,0xe9,0xd3,0xa1,0xc5,0xd7,
            0x1e,0xdd,0x63,0x16,0xe8,0xc9,0x11,0x5c,
            0xa3,0x53,0x97,0xcd,0x47,0x10,0x9b,0xd3,
            0x8e,0x32,0x86,0x4f,0x1a,0xde,0xcf,0x4d
        },
        {
            0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,
            0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a,
            0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,
            0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a
        },
        {
            0x35,0x96,0x68,0xd7,0x9a,0x67,0x26,0x7a,
            0x57,0xff,0xef,0x8f,0x0f,0x4a,0x98,0x82,
            0xa7,0xc0,0xe3,0x12,0x2c,0xb1,0x99,0x9c,
            0x56,0x26,0x34,0x63,0x83,0xf9,0xf8,0x11
        }
    };
    curve25519_key private_key;
    curve25519_key public_key;
    WC_RNG         rng;
    byte           u[CURVE25519_KEYSIZE];
    byte           out[CURVE25519_KEYSIZE];
    byte           outCanon[CURVE25519_KEYSIZE];
    word32         outLen;
    int            i;

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_curve25519_init(&private_key), 0);
    ExpectIntEQ(wc_curve25519_init(&public_key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
#ifdef WOLFSSL_CURVE25519_BLINDING
    ExpectIntEQ(wc_curve25519_set_rng(&private_key, &rng), 0);
#endif
    ExpectIntEQ(wc_curve25519_import_private_ex(kPriv, sizeof(kPriv),
        &private_key, EC25519_LITTLE_ENDIAN), 0);

    for (i = 0; i < 3; i++) {
        /* Non-canonical encoding p + kVal[i]. */
        XMEMSET(u, 0xff, sizeof(u));
        u[CURVE25519_KEYSIZE - 1] = 0x7f;
        u[0] = (byte)(0xed + kVal[i]);
        ExpectIntEQ(wc_curve25519_check_public(u, sizeof(u),
            EC25519_LITTLE_ENDIAN), 0);
        ExpectIntEQ(wc_curve25519_import_public_ex(u, sizeof(u), &public_key,
            EC25519_LITTLE_ENDIAN), 0);
        outLen = sizeof(out);
        XMEMSET(out, 0, sizeof(out));
        ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key,
            out, &outLen, EC25519_LITTLE_ENDIAN), 0);
        ExpectIntEQ(outLen, CURVE25519_KEYSIZE);
        ExpectBufEQ(out, kExpected[i], CURVE25519_KEYSIZE);

        /* Canonical encoding kVal[i] gives the same shared secret. */
        XMEMSET(u, 0, sizeof(u));
        u[0] = kVal[i];
        ExpectIntEQ(wc_curve25519_import_public_ex(u, sizeof(u), &public_key,
            EC25519_LITTLE_ENDIAN), 0);
        outLen = sizeof(outCanon);
        XMEMSET(outCanon, 0, sizeof(outCanon));
        ExpectIntEQ(wc_curve25519_shared_secret_ex(&private_key, &public_key,
            outCanon, &outLen, EC25519_LITTLE_ENDIAN), 0);
        ExpectBufEQ(outCanon, out, CURVE25519_KEYSIZE);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_curve25519_free(&private_key);
    wc_curve25519_free(&public_key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_curve25519_shared_secret_noncanonical_kat */
