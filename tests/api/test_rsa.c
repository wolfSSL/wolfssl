/* test_rsa.c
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

#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/types.h>
#ifndef NO_SHA256
#include <wolfssl/wolfcrypt/sha256.h>
#endif
#ifdef WOLFSSL_SHA384
#include <wolfssl/wolfcrypt/sha512.h>
#endif
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#include <tests/api/api.h>
#include <tests/api/test_rsa.h>

/*
 * Testing wc_Init RsaKey()
 */
int test_wc_InitRsaKey(void)
{
    EXPECT_DECLS;
#ifndef NO_RSA
    RsaKey key;

    XMEMSET(&key, 0, sizeof(RsaKey));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);

    /* Test bad args. */
    ExpectIntEQ(wc_InitRsaKey(NULL, HEAP_HINT), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_FreeRsaKey(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_InitRsaKey */


/*
 * Testing wc_RsaPrivateKeyDecode()
 */
int test_wc_RsaPrivateKeyDecode(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && (defined(USE_CERT_BUFFERS_1024) || \
        defined(USE_CERT_BUFFERS_2048)) && !defined(HAVE_FIPS)
    RsaKey key;
    byte*  tmp = NULL;
    word32 idx = 0;
    int    bytes = 0;

    XMEMSET(&key, 0, sizeof(RsaKey));

    ExpectNotNull(tmp = (byte*)XMALLOC(FOURK_BUF, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    if (tmp != NULL) {
    #ifdef USE_CERT_BUFFERS_1024
        XMEMCPY(tmp, client_key_der_1024, sizeof_client_key_der_1024);
        bytes = sizeof_client_key_der_1024;
    #else
        XMEMCPY(tmp, client_key_der_2048, sizeof_client_key_der_2048);
        bytes = sizeof_client_key_der_2048;
    #endif /* Use cert buffers. */
    }

    ExpectIntEQ(wc_RsaPrivateKeyDecode(tmp, &idx, &key, (word32)bytes), 0);
    /* Decode again into the same key; the first values must be released,
     * not orphaned. */
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(tmp, &idx, &key, (word32)bytes), 0);

    /* Test bad args. */
    ExpectIntEQ(wc_RsaPrivateKeyDecode(NULL, &idx, &key, (word32)bytes),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecode(tmp, NULL, &key, (word32)bytes),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecode(tmp, &idx, NULL, (word32)bytes),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
#endif
    return EXPECT_RESULT();

} /* END test_wc_RsaPrivateKeyDecode */

/* A version 1 (multi-prime) RSAPrivateKey with no otherPrimeInfos must be rejected. */
int test_wc_RsaPrivateKeyDecode_V1NoOtherPrimes(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && (defined(USE_CERT_BUFFERS_1024) || \
        defined(USE_CERT_BUFFERS_2048)) && !defined(HAVE_FIPS)
    RsaKey key;
    byte   der[FOURK_BUF];
    word32 idx = 0;
    word32 derSz;

    XMEMSET(&key, 0, sizeof(RsaKey));
#ifdef USE_CERT_BUFFERS_1024
    derSz = (word32)sizeof_client_key_der_1024;
    XMEMCPY(der, client_key_der_1024, derSz);
#else
    derSz = (word32)sizeof_client_key_der_2048;
    XMEMCPY(der, client_key_der_2048, derSz);
#endif
    /* SEQUENCE (30 82 LL LL) then version INTEGER (02 01 00). */
    ExpectIntEQ(der[4], 0x02);
    ExpectIntEQ(der[5], 1);
    ExpectIntEQ(der[6], 0);
    der[6] = 1;

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_RsaPrivateKeyDecode(der, &idx, &key, derSz),
        WC_NO_ERR_TRACE(ASN_PARSE_E));
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaPrivateKeyDecode_V1NoOtherPrimes */

/*
 * Testing wc_RsaPublicKeyDecode()
 */
int test_wc_RsaPublicKeyDecode(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && !defined(NO_SHA256) && \
        (defined(USE_CERT_BUFFERS_1024) || defined(USE_CERT_BUFFERS_2048)) && \
        !defined(HAVE_FIPS)
    RsaKey keyPub;
    byte*  tmp = NULL;
    word32 idx = 0;
    int    bytes = 0;
    word32 keySz = 0;
    word32 tstKeySz = 0;
#if defined(WC_RSA_PSS) && !defined(NO_FILESYSTEM)
    XFILE f = XBADFILE;
    const char* rsaPssPubKey = "./certs/rsapss/ca-rsapss-key.der";
    const char* rsaPssPubKeyNoParams = "./certs/rsapss/ca-3072-rsapss-key.der";
    byte buf[4096];
#endif

    XMEMSET(&keyPub, 0, sizeof(RsaKey));

    ExpectNotNull(tmp = (byte*)XMALLOC(GEN_BUF, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_InitRsaKey(&keyPub, HEAP_HINT), 0);
    if (tmp != NULL) {
    #ifdef USE_CERT_BUFFERS_1024
        XMEMCPY(tmp, client_keypub_der_1024, sizeof_client_keypub_der_1024);
        bytes = sizeof_client_keypub_der_1024;
        keySz = 1024;
    #else
        XMEMCPY(tmp, client_keypub_der_2048, sizeof_client_keypub_der_2048);
        bytes = sizeof_client_keypub_der_2048;
        keySz = 2048;
    #endif
    }

    ExpectIntEQ(wc_RsaPublicKeyDecode(tmp, &idx, &keyPub, (word32)bytes), 0);
    /* Decode again into the same key; the first values must be released,
     * not orphaned. */
    idx = 0;
    ExpectIntEQ(wc_RsaPublicKeyDecode(tmp, &idx, &keyPub, (word32)bytes), 0);

    /* Pass in bad args. */
    ExpectIntEQ(wc_RsaPublicKeyDecode(NULL, &idx, &keyPub, (word32)bytes),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPublicKeyDecode(tmp, NULL, &keyPub, (word32)bytes),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPublicKeyDecode(tmp, &idx, NULL, (word32)bytes),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    DoExpectIntEQ(wc_FreeRsaKey(&keyPub), 0);

    /* Test for getting modulus key size */
    idx = 0;
    ExpectIntEQ(wc_RsaPublicKeyDecode_ex(tmp, &idx, (word32)bytes, NULL,
        &tstKeySz, NULL, NULL), 0);
    ExpectIntEQ(tstKeySz, keySz/8);

#if defined(WC_RSA_PSS) && !defined(NO_FILESYSTEM)
    ExpectTrue((f = XFOPEN(rsaPssPubKey, "rb")) != XBADFILE);
    ExpectIntGT(bytes = (int)XFREAD(buf, 1, sizeof(buf), f), 0);
    if (f != XBADFILE) {
        XFCLOSE(f);
        f = XBADFILE;
    }
    idx = 0;
    ExpectIntEQ(wc_RsaPublicKeyDecode_ex(buf, &idx, (word32)bytes, NULL, NULL,
        NULL, NULL), 0);
    ExpectTrue((f = XFOPEN(rsaPssPubKeyNoParams, "rb")) != XBADFILE);
    ExpectIntGT(bytes = (int)XFREAD(buf, 1, sizeof(buf), f), 0);
    if (f != XBADFILE)
        XFCLOSE(f);
    idx = 0;
    ExpectIntEQ(wc_RsaPublicKeyDecode_ex(buf, &idx, (word32)bytes, NULL, NULL,
        NULL, NULL), 0);
#endif

    XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}  /* END test_wc_RsaPublicKeyDecode */

/*
 * Testing wc_RsaPublicKeyDecodeRaw()
 */
int test_wc_RsaPublicKeyDecodeRaw(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA)
    RsaKey     key;
    const byte n = 0x23;
    const byte e = 0x03;
    word32     nSz = sizeof(n);
    word32     eSz = sizeof(e);

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_RsaPublicKeyDecodeRaw(&n, nSz, &e, eSz, &key), 0);

    /* Pass in bad args. */
    ExpectIntEQ(wc_RsaPublicKeyDecodeRaw(NULL, nSz, &e, eSz, &key),
       WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPublicKeyDecodeRaw(&n, nSz, NULL, eSz, &key),
       WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPublicKeyDecodeRaw(&n, nSz, &e, eSz, NULL),
       WC_NO_ERR_TRACE(BAD_FUNC_ARG));


    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
#endif
    return EXPECT_RESULT();

} /* END test_wc_RsaPublicKeyDecodeRaw */

/*
 * Testing wc_RsaPrivateKeyDecodeRaw()
 */
int test_wc_RsaPrivateKeyDecodeRaw(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    RsaKey key;
    const byte n = 33;
    const byte e = 3;
    const byte d = 7;
    const byte u = 2;
    const byte p = 3;
    const byte q = 11;
    const byte dp = 1;
    const byte dq = 7;

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), &u, sizeof(u),
                &p, sizeof(p), &q, sizeof(q), NULL, 0,
                NULL, 0, &key), 0);
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), &u, sizeof(u),
                &p, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                NULL, 0, &key), 0);
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), &u, sizeof(u),
                &p, sizeof(p), &q, sizeof(q), NULL, 0,
                &dq, sizeof(dq), &key), 0);
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), &u, sizeof(u),
                &p, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), 0);

    /* Pass in bad args. */
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(NULL, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), &u, sizeof(u),
                &p, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, 0,
                &e, sizeof(e), &d, sizeof(d), &u, sizeof(u),
                &p, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                NULL, sizeof(e), &d, sizeof(d), &u, sizeof(u),
                &p, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, 0, &d, sizeof(d), &u, sizeof(u),
                &p, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), NULL, sizeof(d), &u, sizeof(u),
                &p, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, 0, &u, sizeof(u),
                &p, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), &u, sizeof(u),
                NULL, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), &u, sizeof(u),
                &p, 0, &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), &u, sizeof(u),
                &p, sizeof(p), NULL, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), &u, sizeof(u),
                &p, sizeof(p), &q, 0, &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || !defined(RSA_LOW_MEM)
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), &u, 0,
                &p, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), NULL, sizeof(u),
                &p, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateKeyDecodeRaw(&n, sizeof(n),
                &e, sizeof(e), &d, sizeof(d), &u, 0,
                &p, sizeof(p), &q, sizeof(q), &dp, sizeof(dp),
                &dq, sizeof(dq), &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
#endif
    return EXPECT_RESULT();
} /* END  test_wc_RsaPrivateKeyDecodeRaw */

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    /* In FIPS builds, wc_MakeRsaKey() will return an error if it cannot find
     * a probable prime in 5*(modLen/2) attempts. In non-FIPS builds, it keeps
     * trying until it gets a probable prime. */
    #ifdef HAVE_FIPS
        int MakeRsaKeyRetry(RsaKey* key, int size, long e, WC_RNG* rng)
        {
            int ret;

            for (;;) {
                ret = wc_MakeRsaKey(key, size, e, rng);
                if (ret != WC_NO_ERR_TRACE(PRIME_GEN_E)) break;
                fprintf(stderr, "MakeRsaKey couldn't find prime; "
                                "trying again.\n");
            }

            return ret;
        }
    #endif
#endif

/*
 * Testing wc_MakeRsaKey()
 */
int test_wc_MakeRsaKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)

    RsaKey genKey;
    WC_RNG rng;
#if (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) && \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION < 4)) && \
    (defined(RSA_MIN_SIZE) && (RSA_MIN_SIZE <= 1024))
    int bits = 1024;
#else
    int bits = 2048;
#endif

    XMEMSET(&genKey, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRsaKey(&genKey, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(MAKE_RSA_KEY(&genKey, bits, WC_RSA_EXPONENT, &rng), 0);
    /* Generate again into the same key; the first key must be wiped and
     * released, not orphaned. */
    ExpectIntEQ(MAKE_RSA_KEY(&genKey, bits, WC_RSA_EXPONENT, &rng), 0);
    DoExpectIntEQ(wc_FreeRsaKey(&genKey), 0);

    /* Test bad args. */
    ExpectIntEQ(MAKE_RSA_KEY(NULL, bits, WC_RSA_EXPONENT, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(MAKE_RSA_KEY(&genKey, bits, WC_RSA_EXPONENT, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* e < 3 */
    ExpectIntEQ(MAKE_RSA_KEY(&genKey, bits, 2, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* e & 1 == 0 */
    ExpectIntEQ(MAKE_RSA_KEY(&genKey, bits, 6, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(HAVE_SELFTEST) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    (!defined(WOLFSSL_SE050) || defined(WOLFSSL_SE050_NO_RSA) || \
     defined(WOLFSSL_SE050_ONLY_KEY_ID))
    /* Sizes that are not a multiple of 16 used to be rounded down silently
     * to a smaller modulus; they must be rejected. */
    ExpectIntEQ(MAKE_RSA_KEY(&genKey, bits + 1, WC_RSA_EXPONENT, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(MAKE_RSA_KEY(&genKey, bits + 8, WC_RSA_EXPONENT, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(MAKE_RSA_KEY(&genKey, bits + 15, WC_RSA_EXPONENT, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_MakeRsaKey */

/*
 * wc_MakeRsaKey() must produce d = e^-1 mod lcm(p-1, q-1), as FIPS 186-5
 * A.1.1 and SP 800-56B Rev. 2 sec 6.4.1 require, so d < lcm(p-1, q-1).
 * Inverting modulo (p-1)(q-1) instead gives a d that is too large for about
 * half of keys, so several keys are checked.
 *
 * The bound is checked as d * g < (p-1)(q-1) with g = gcd(p-1, q-1).  g is
 * found here with a plain Euclid loop on mp_mod(), not with mp_gcd(), which
 * key generation uses, and is checked to divide both p-1 and q-1.
 */
int test_wc_MakeRsaKey_DLessThanLcm(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    defined(WOLFSSL_PUBLIC_MP) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_NO_RSA_SW) && \
    !defined(WOLF_CRYPTO_CB_ONLY_RSA) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    (!defined(WOLFSSL_SE050) || defined(WOLFSSL_SE050_NO_RSA) || \
     defined(WOLFSSL_SE050_ONLY_KEY_ID))
    RsaKey key;
    WC_RNG rng;
    mp_int pm1, qm1, g, t, b;
    int i;
#if !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY)
    const byte msg[] = "d mod lcm round trip";
    byte enc[512];
    byte dec[512];
    int encSz = 0;
#endif
#if (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) && \
    (defined(RSA_MIN_SIZE) && (RSA_MIN_SIZE <= 1024))
    int bits = 1024;
#else
    int bits = 2048;
#endif

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(mp_init_multi(&pm1, &qm1, &g, &t, &b, NULL), MP_OKAY);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* With d taken modulo (p-1)(q-1), each key has d >= lcm with
     * probability at least 1/2, so 6 keys miss a regression less than 2% of
     * the time. */
    for (i = 0; i < 6 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
        ExpectIntEQ(wc_MakeRsaKey(&key, bits, WC_RSA_EXPONENT, &rng), 0);
        ExpectIntEQ(mp_count_bits(&key.n), bits);

        ExpectIntEQ(mp_sub_d(&key.p, 1, &pm1), MP_OKAY);
        ExpectIntEQ(mp_sub_d(&key.q, 1, &qm1), MP_OKAY);

        /* e * d == 1 mod (p-1) and mod (q-1), so e * d == 1 mod lcm. */
        ExpectIntEQ(mp_mulmod(&key.e, &key.d, &pm1, &t), MP_OKAY);
        ExpectIntEQ(mp_cmp_d(&t, 1), MP_EQ);
        ExpectIntEQ(mp_mulmod(&key.e, &key.d, &qm1, &t), MP_OKAY);
        ExpectIntEQ(mp_cmp_d(&t, 1), MP_EQ);

        /* g = gcd(p-1, q-1) by Euclid: while b != 0: (g, b) = (b, g mod b) */
        ExpectIntEQ(mp_copy(&pm1, &g), MP_OKAY);
        ExpectIntEQ(mp_copy(&qm1, &b), MP_OKAY);
        while (EXPECT_SUCCESS() && !mp_iszero(&b)) {
            ExpectIntEQ(mp_mod(&g, &b, &t), MP_OKAY);
            ExpectIntEQ(mp_copy(&b, &g), MP_OKAY);
            ExpectIntEQ(mp_copy(&t, &b), MP_OKAY);
        }
        /* p and q are odd primes, so g is even and divides both. */
        ExpectIntGE(mp_count_bits(&g), 2);
        ExpectIntEQ(mp_mod(&pm1, &g, &t), MP_OKAY);
        ExpectTrue(mp_iszero(&t));
        ExpectIntEQ(mp_mod(&qm1, &g, &t), MP_OKAY);
        ExpectTrue(mp_iszero(&t));

        /* d * g < (p-1)(q-1)  <=>  d < lcm(p-1, q-1) */
        ExpectIntEQ(mp_mul(&key.d, &g, &g), MP_OKAY);
        ExpectIntEQ(mp_mul(&pm1, &qm1, &t), MP_OKAY);
        ExpectIntEQ(mp_cmp(&g, &t), MP_LT);

        /* FIPS 186-5 A.1.1 step 3: d > 2^(nlen/2). */
        ExpectIntGT(mp_count_bits(&key.d), bits / 2);

    #if !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
        !defined(WOLFSSL_RSA_VERIFY_ONLY)
        /* The key must work for decryption, including the optional
         * WOLFSSL_RSA_CHECK_D_ON_DECRYPT check of d. */
        ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
        if (EXPECT_SUCCESS()) {
            encSz = wc_RsaPublicEncrypt(msg, (word32)sizeof(msg), enc,
                (word32)sizeof(enc), &key, &rng);
        }
        ExpectIntGT(encSz, 0);
        ExpectIntEQ(wc_RsaPrivateDecrypt(enc, (word32)encSz, dec,
            (word32)sizeof(dec), &key), (int)sizeof(msg));
        ExpectBufEQ(dec, msg, sizeof(msg));
    #endif

        DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    }

    mp_forcezero(&pm1);
    mp_forcezero(&qm1);
    mp_forcezero(&g);
    mp_forcezero(&t);
    mp_forcezero(&b);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_MakeRsaKey_DLessThanLcm */

/*
 * Testing wc_CheckProbablePrime()
 */
int test_wc_CheckProbablePrime(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && !defined(HAVE_SELFTEST) && \
 !defined(HAVE_FIPS) && defined(WC_RSA_BLINDING) && !defined(WOLFSSL_NO_RSA_SW)
#define CHECK_PROBABLE_PRIME_KEY_BITS 2048
    RsaKey key;
    WC_RNG rng;
    byte   e[3];
    word32 eSz = (word32)sizeof(e);
    byte   n[CHECK_PROBABLE_PRIME_KEY_BITS / 8];
    word32 nSz = (word32)sizeof(n);
    byte   d[CHECK_PROBABLE_PRIME_KEY_BITS / 8];
    word32 dSz = (word32)sizeof(d);
    byte   p[CHECK_PROBABLE_PRIME_KEY_BITS / 8 / 2];
    word32 pSz = (word32)sizeof(p);
    byte   q[CHECK_PROBABLE_PRIME_KEY_BITS / 8 / 2];
    word32 qSz = (word32)sizeof(q);
    int    nlen = CHECK_PROBABLE_PRIME_KEY_BITS;
    int*   isPrime;
    int    test[5];
    isPrime = test;

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, CHECK_PROBABLE_PRIME_KEY_BITS,
        WC_RSA_EXPONENT, &rng), 0);
    PRIVATE_KEY_UNLOCK();
    ExpectIntEQ(wc_RsaExportKey(&key, e, &eSz, n, &nSz, d, &dSz, p, &pSz, q,
        &qSz), 0);
    PRIVATE_KEY_LOCK();

    /* Bad cases */
    ExpectIntEQ(wc_CheckProbablePrime(NULL, pSz, q, qSz, e, eSz, nlen, isPrime),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CheckProbablePrime(p, 0, q, qSz, e, eSz, nlen, isPrime),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CheckProbablePrime(p, pSz, NULL, qSz, e, eSz, nlen, isPrime),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CheckProbablePrime(p, pSz, q, 0, e, eSz, nlen, isPrime),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CheckProbablePrime(p, pSz, q, qSz, NULL, eSz, nlen, isPrime),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CheckProbablePrime(p, pSz, q, qSz, e, 0, nlen, isPrime),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CheckProbablePrime(NULL, 0, NULL, 0, NULL, 0, nlen, isPrime),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* nlen not a multiple of 16: the prime bounds are byte granular.  The
     * size check fails inside, which this API reports as PRIME_GEN_E. */
    ExpectIntEQ(wc_CheckProbablePrime(p, pSz, q, qSz, e, eSz, nlen + 8,
        isPrime), WC_NO_ERR_TRACE(PRIME_GEN_E));
    /* nlen a multiple of 16 but below the smallest key size allowed */
    ExpectIntEQ(wc_CheckProbablePrime(p, pSz, q, qSz, e, eSz, 16, isPrime),
        WC_NO_ERR_TRACE(PRIME_GEN_E));

    /* Good case */
    ExpectIntEQ(wc_CheckProbablePrime(p, pSz, q, qSz, e, eSz, nlen, isPrime),
        0);

#if RSA_MAX_SIZE >= 8192
    {
        /* floor(sqrt(2) * 2^2047) */
        static const byte bound4096[] = {
            0xB5, 0x04, 0xF3, 0x33, 0xF9, 0xDE, 0x64, 0x84,
            0x59, 0x7D, 0x89, 0xB3, 0x75, 0x4A, 0xBE, 0x9F,
            0x1D, 0x6F, 0x60, 0xBA, 0x89, 0x3B, 0xA8, 0x4C,
            0xED, 0x17, 0xAC, 0x85, 0x83, 0x33, 0x99, 0x15,
            0x4A, 0xFC, 0x83, 0x04, 0x3A, 0xB8, 0xA2, 0xC3,
            0xA8, 0xB1, 0xFE, 0x6F, 0xDC, 0x83, 0xDB, 0x39,
            0x0F, 0x74, 0xA8, 0x5E, 0x43, 0x9C, 0x7B, 0x4A,
            0x78, 0x04, 0x87, 0x36, 0x3D, 0xFA, 0x27, 0x68,
            0xD2, 0x20, 0x2E, 0x87, 0x42, 0xAF, 0x1F, 0x4E,
            0x53, 0x05, 0x9C, 0x60, 0x11, 0xBC, 0x33, 0x7B,
            0xCA, 0xB1, 0xBC, 0x91, 0x16, 0x88, 0x45, 0x8A,
            0x46, 0x0A, 0xBC, 0x72, 0x2F, 0x7C, 0x4E, 0x33,
            0xC6, 0xD5, 0xA8, 0xA3, 0x8B, 0xB7, 0xE9, 0xDC,
            0xCB, 0x2A, 0x63, 0x43, 0x31, 0xF3, 0xC8, 0x4D,
            0xF5, 0x2F, 0x12, 0x0F, 0x83, 0x6E, 0x58, 0x2E,
            0xEA, 0xA4, 0xA0, 0x89, 0x90, 0x40, 0xCA, 0x4A,
            0x81, 0x39, 0x4A, 0xB6, 0xD8, 0xFD, 0x0E, 0xFD,
            0xF4, 0xD3, 0xA0, 0x2C, 0xEB, 0xC9, 0x3E, 0x0C,
            0x42, 0x64, 0xDA, 0xBC, 0xD5, 0x28, 0xB6, 0x51,
            0xB8, 0xCF, 0x34, 0x1B, 0x6F, 0x82, 0x36, 0xC7,
            0x01, 0x04, 0xDC, 0x01, 0xFE, 0x32, 0x35, 0x2F,
            0x33, 0x2A, 0x5E, 0x9F, 0x7B, 0xDA, 0x1E, 0xBF,
            0xF6, 0xA1, 0xBE, 0x3F, 0xCA, 0x22, 0x13, 0x07,
            0xDE, 0xA0, 0x62, 0x41, 0xF7, 0xAA, 0x81, 0xC2,
            0xC1, 0xFC, 0xBD, 0xDE, 0xA2, 0xF7, 0xDC, 0x33,
            0x18, 0x83, 0x8A, 0x2E, 0xAF, 0xF5, 0xF3, 0xB2,
            0xD2, 0x4F, 0x4A, 0x76, 0x3F, 0xAC, 0xB8, 0x82,
            0xFD, 0xFE, 0x17, 0x0F, 0xD3, 0xB1, 0xF7, 0x80,
            0xF9, 0xAC, 0xCE, 0x41, 0x79, 0x7F, 0x28, 0x05,
            0xC2, 0x46, 0x78, 0x5E, 0x92, 0x95, 0x70, 0x23,
            0x5F, 0xCF, 0x8F, 0x7B, 0xCA, 0x3E, 0xA3, 0x3B,
            0x4D, 0x7C, 0x60, 0xA5, 0xE6, 0x33, 0xE3, 0xE1
        };
        byte bigP[8192 / 16];
        int bigPrime = -1;

        /* bound4096 * 2^2048 + 3835 is prime but just below the 8192-bit
         * lower bound. */
        XMEMSET(bigP, 0, sizeof(bigP));
        XMEMCPY(bigP, bound4096, sizeof(bound4096));
        bigP[sizeof(bigP) - 2] = 0x0E;
        bigP[sizeof(bigP) - 1] = 0xFB;
        ExpectIntEQ(wc_CheckProbablePrime(bigP, (word32)sizeof(bigP), NULL, 0,
            e, eSz, 8192, &bigPrime), 0);
        ExpectIntEQ(bigPrime, 0);

    #if !defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL) || \
        defined(WOLFSSL_SP_4096)
        /* 2^4096 - 2549 is prime and above the bound. */
        bigPrime = -1;
        XMEMSET(bigP, 0xFF, sizeof(bigP));
        bigP[sizeof(bigP) - 2] = 0xF6;
        bigP[sizeof(bigP) - 1] = 0x0B;
        ExpectIntEQ(wc_CheckProbablePrime(bigP, (word32)sizeof(bigP), NULL, 0,
            e, eSz, 8192, &bigPrime), 0);
        ExpectIntEQ(bigPrime, 1);
    #endif
    }
#endif

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    wc_FreeRng(&rng);
#undef CHECK_PROBABLE_PRIME_KEY_BITS
#endif
    return EXPECT_RESULT();
} /* END  test_wc_CheckProbablePrime */

/*
 * Testing wc_RsaPSS_Verify()
 */
int test_wc_RsaPSS_Verify(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && !defined(HAVE_SELFTEST) && \
 !defined(HAVE_FIPS) && defined(WC_RSA_BLINDING) && defined(WC_RSA_PSS)
    RsaKey        key;
    WC_RNG        rng;
    int           sz = 256;
    const char*   szMessage = "This is the string to be signed";
    unsigned char pSignature[2048/8]; /* 2048 is RSA_KEY_SIZE */
    unsigned char pDecrypted[2048/8];
    byte*         pt = pDecrypted;
    word32        outLen = sizeof(pDecrypted);

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, 2048, WC_RSA_EXPONENT, &rng), 0);

    ExpectIntGT(sz = wc_RsaPSS_Sign((byte*)szMessage,
        (word32)XSTRLEN(szMessage)+1, pSignature, sizeof(pSignature),
        WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key, &rng), 0);

    /* Bad cases */
    ExpectIntEQ(wc_RsaPSS_Verify(NULL, (word32)sz, pt, outLen,
        WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPSS_Verify(pSignature, 0, pt, outLen,
        WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPSS_Verify(pSignature, (word32)sz, NULL, outLen,
        WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPSS_Verify(NULL, 0, NULL, outLen,
        WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Good case */
    ExpectIntGT(wc_RsaPSS_Verify(pSignature, (word32)sz, pt, outLen,
        WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key), 0);

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
} /* END  test_wc_RsaPSS_Verify */

int test_wc_RsaPSS_BadTerminator(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && defined(WC_RSA_BLINDING) && defined(WC_RSA_PSS) && \
    (defined(WC_RSA_DIRECT) || defined(WC_RSA_NO_PADDING) || \
     defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL))
    RsaKey        key;
    WC_RNG        rng;
    const char*   msg = "This is the string to be signed";
    unsigned char sig[2048/8];
    unsigned char em[2048/8];
    unsigned char badSig[2048/8];
    unsigned char verifyOut[2048/8];
    int           sigLen = 0;
    word32        emSz = sizeof(em);
    word32        badSigSz = sizeof(badSig);

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(em, 0, sizeof(em));
    XMEMSET(sig, 0, sizeof(sig));
    XMEMSET(badSig, 0, sizeof(badSig));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, 2048, WC_RSA_EXPONENT, &rng), 0);

    ExpectIntGT(sigLen = wc_RsaPSS_Sign((const byte*)msg,
        (word32)XSTRLEN(msg) + 1, sig, sizeof(sig),
        WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key, &rng), 0);

    ExpectIntGT(wc_RsaDirect(sig, (word32)sigLen, em, &emSz, &key,
        RSA_PUBLIC_DECRYPT, NULL), 0);

    ExpectTrue(emSz > 0);
    if (emSz > 0) {
        ExpectIntEQ((int)em[emSz - 1], 0xbc);
    }

    if (emSz > 0 && em[emSz - 1] == 0xbc) {
        em[emSz - 1] = 0xbd;

        ExpectIntGT(wc_RsaDirect(em, emSz, badSig, &badSigSz, &key,
            RSA_PRIVATE_ENCRYPT, &rng), 0);

        ExpectIntEQ(wc_RsaPSS_Verify(badSig, badSigSz, verifyOut,
            sizeof(verifyOut),
            WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
            WC_NO_ERR_TRACE(BAD_PADDING_E));
    }

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaPSS_BadTerminator */

/*
 * Testing wc_RsaPSS_VerifyCheck()
 */
int test_wc_RsaPSS_VerifyCheck(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && !defined(HAVE_SELFTEST) && \
 !defined(HAVE_FIPS) && defined(WC_RSA_BLINDING) && defined(WC_RSA_PSS)
    RsaKey        key;
    WC_RNG        rng;
    int           sz = 256; /* 2048/8 */
    byte          digest[32];
    word32        digestSz = sizeof(digest);
    unsigned char pSignature[2048/8]; /* 2048 is RSA_KEY_SIZE */
    word32        pSignatureSz = sizeof(pSignature);
    unsigned char pDecrypted[2048/8];
    byte*         pt = pDecrypted;
    word32        outLen = sizeof(pDecrypted);

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    XMEMSET(digest, 0, sizeof(digest));
    XMEMSET(pSignature, 0, sizeof(pSignature));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, 2048, WC_RSA_EXPONENT, &rng), 0);
    ExpectTrue((digestSz = (word32)wc_HashGetDigestSize(WC_HASH_TYPE_SHA256)) >
        0);
    ExpectIntEQ(wc_Hash(WC_HASH_TYPE_SHA256, pSignature, (word32)sz, digest,
        digestSz), 0);

    ExpectIntGT(sz = wc_RsaPSS_Sign(digest, digestSz, pSignature, pSignatureSz,
        WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key, &rng), 0);

    /* Bad cases */
    ExpectIntEQ(wc_RsaPSS_VerifyCheck(NULL, (word32)sz, pt, outLen, digest,
        digestSz, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPSS_VerifyCheck(pSignature, 0, pt, outLen, digest,
        digestSz, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPSS_VerifyCheck(pSignature, (word32)sz, NULL, outLen,
        digest, digestSz, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPSS_VerifyCheck(NULL, 0, NULL, outLen, digest,
        digestSz, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Good case */
    ExpectIntGT(wc_RsaPSS_VerifyCheck(pSignature, (word32)sz, pt, outLen,
        digest, digestSz, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key), 0);

    ExpectIntEQ(wc_FreeRsaKey(&key), 0);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
} /* END  test_wc_RsaPSS_VerifyCheck */

#if defined(WC_RSA_PSS) && defined(WOLFSSL_SHA512) && \
    (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) && \
    (defined(USE_CERT_BUFFERS_1024) || !defined(NO_FILESYSTEM))
    #define TEST_RSA_ID_PSS
#endif

#if !defined(NO_RSA) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_PRIVATE_KEY_ID) && defined(USE_CERT_BUFFERS_2048) && \
    (defined(WC_RSA_NO_PADDING) || defined(TEST_RSA_ID_PSS)) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    (!defined(WOLF_CRYPTO_CB_ONLY_RSA) || defined(WOLFSSL_SWDEV)) && \
    !defined(WOLFSSL_NO_RSA_SW)
#define TEST_RSA_ID_CB
#define TEST_RSA_ID_DEVID 0x52534149 /* "RSAI" */

typedef struct {
    RsaKey* key;   /* the key the device holds */
    int     calls; /* RSA operations done by the device */
} RsaIdCbCtx;

/* A device holding one RSA key: it does the raw operation and reports the
 * key size, and declines the rest. */
static int test_rsa_id_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    RsaIdCbCtx* dev = (RsaIdCbCtx*)ctx;

    (void)devId;

    if ((info == NULL) || (info->algo_type != WC_ALGO_TYPE_PK)) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (info->pk.type == WC_PK_TYPE_RSA) {
        dev->calls++;
        return wc_RsaFunction(info->pk.rsa.in, info->pk.rsa.inLen,
            info->pk.rsa.out, info->pk.rsa.outLen, info->pk.rsa.type,
            dev->key, info->pk.rsa.rng);
    }
    if (info->pk.type == WC_PK_TYPE_RSA_GET_SIZE) {
        *info->pk.rsa_get_size.keySize = wc_RsaEncryptSize(dev->key);
        return 0;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

#endif

/* Padding with a key named by id takes the modulus size from the device. */
int test_wc_RsaId_CryptoCb(void)
{
    EXPECT_DECLS;
#ifdef TEST_RSA_ID_CB
    RsaKey     devKey;
    RsaKey     key;
    WC_RNG     rng;
    RsaIdCbCtx dev;
    const byte id[] = { 0x01, 0x02, 0x03, 0x04 };
#ifdef WC_RSA_NO_PADDING
    byte       in[256];
#endif
    byte       out[256];
    byte       dec[256];
    word32     idx = 0;
#ifdef TEST_RSA_ID_PSS
    byte       hash[WC_SHA512_DIGEST_SIZE];
    int        sigSz = 0;
#ifdef USE_CERT_BUFFERS_1024
    const byte* keyDer = client_key_der_1024;
    word32     keyDerSz = (word32)sizeof_client_key_der_1024;
#else
    byte       keyDer[ONEK_BUF];
    word32     keyDerSz = 0;
    XFILE      fp = XBADFILE;
#endif
#endif

    XMEMSET(&devKey, 0, sizeof(devKey));
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&dev, 0, sizeof(dev));
#ifdef WC_RSA_NO_PADDING
    XMEMSET(in, 0x11, sizeof(in));
    in[0] = 0x00; /* keep the value below the modulus */
#endif
    dev.key = &devKey;

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_InitRsaKey(&devKey, HEAP_HINT), 0);
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &devKey,
        sizeof_client_key_der_2048), 0);
    ExpectIntEQ(wc_RsaSetRNG(&devKey, &rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_RSA_ID_DEVID, test_rsa_id_cb,
        &dev), 0);
    ExpectIntEQ(wc_InitRsaKey_Id(&key, (byte*)id, (int)sizeof(id), HEAP_HINT,
        TEST_RSA_ID_DEVID), 0);
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);

#ifdef WC_RSA_NO_PADDING
    ExpectIntEQ(wc_RsaPublicEncrypt_ex(in, sizeof(in), out, sizeof(out), &key,
        &rng, WC_RSA_NO_PAD, WC_HASH_TYPE_NONE, WC_MGF1NONE, NULL, 0),
        (int)sizeof(in));
    ExpectIntEQ(wc_RsaPrivateDecrypt_ex(out, sizeof(out), dec, sizeof(dec),
        &key, WC_RSA_NO_PAD, WC_HASH_TYPE_NONE, WC_MGF1NONE, NULL, 0),
        (int)sizeof(in));
    ExpectBufEQ(dec, in, sizeof(in));
    ExpectIntEQ(wc_RsaSSL_Verify_ex(out, sizeof(out), dec, sizeof(dec), &key,
        WC_RSA_NO_PAD), (int)sizeof(in));
    ExpectIntEQ(dev.calls, 3);
#endif

#ifdef TEST_RSA_ID_PSS
    /* A 1024-bit key with SHA-512 has its own default salt length. */
#ifndef USE_CERT_BUFFERS_1024
    ExpectTrue((fp = XFOPEN("./certs/1024/client-key.der", "rb")) !=
        XBADFILE);
    ExpectIntGT(keyDerSz = (word32)XFREAD(keyDer, 1, sizeof(keyDer), fp), 0);
    if (fp != XBADFILE)
        XFCLOSE(fp);
#endif
    wc_FreeRsaKey(&devKey);
    ExpectIntEQ(wc_InitRsaKey(&devKey, HEAP_HINT), 0);
    idx = 0;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(keyDer, &idx, &devKey, keyDerSz), 0);
    ExpectIntEQ(wc_RsaSetRNG(&devKey, &rng), 0);
    XMEMSET(hash, 0x5A, sizeof(hash));
    ExpectIntGT(sigSz = wc_RsaPSS_Sign(hash, sizeof(hash), out, sizeof(out),
        WC_HASH_TYPE_SHA512, WC_MGF1SHA512, &key, &rng), 0);
    ExpectIntGT(wc_RsaPSS_VerifyCheck(out, (word32)sigSz, dec, sizeof(dec),
        hash, sizeof(hash), WC_HASH_TYPE_SHA512, WC_MGF1SHA512, &devKey), 0);
    ExpectIntGT(wc_RsaPSS_VerifyCheck(out, (word32)sigSz, dec, sizeof(dec),
        hash, sizeof(hash), WC_HASH_TYPE_SHA512, WC_MGF1SHA512, &key), 0);
#endif

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRsaKey(&devKey), 0);
    wc_CryptoCb_UnRegisterDevice(TEST_RSA_ID_DEVID);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaId_CryptoCb */

/*
 * Testing wc_RsaPSS_VerifyCheckInline()
 */
int test_wc_RsaPSS_VerifyCheckInline(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && !defined(HAVE_SELFTEST) && \
 !defined(HAVE_FIPS) && defined(WC_RSA_BLINDING) && defined(WC_RSA_PSS)
    RsaKey        key;
    WC_RNG        rng;
    int           sz = 256;
    byte          digest[32];
    word32        digestSz = sizeof(digest);
    unsigned char pSignature[2048/8]; /* 2048 is RSA_KEY_SIZE */
    unsigned char pDecrypted[2048/8];
    byte*         pt = pDecrypted;

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    XMEMSET(digest, 0, sizeof(digest));
    XMEMSET(pSignature, 0, sizeof(pSignature));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, 2048, WC_RSA_EXPONENT, &rng), 0);
    ExpectTrue((digestSz = (word32)wc_HashGetDigestSize(WC_HASH_TYPE_SHA256)) >
        0);
    ExpectIntEQ(wc_Hash(WC_HASH_TYPE_SHA256, pSignature, (word32)sz, digest,
        digestSz), 0);

    ExpectIntGT(sz = wc_RsaPSS_Sign(digest, digestSz, pSignature,
        sizeof(pSignature), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key, &rng), 0);

    /* Bad Cases */
    ExpectIntEQ(wc_RsaPSS_VerifyCheckInline(NULL, (word32)sz, &pt, digest,
        digestSz, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPSS_VerifyCheckInline(pSignature, 0, NULL, digest,
        digestSz, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPSS_VerifyCheckInline(NULL, 0, &pt, digest,
        digestSz, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPSS_VerifyCheckInline(pSignature, (word32)sz, &pt, digest,
        digestSz, WC_HASH_TYPE_SHA, WC_MGF1SHA256, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Good case */
    ExpectIntGT(wc_RsaPSS_VerifyCheckInline(pSignature, (word32)sz, &pt, digest,
        digestSz, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key), 0);

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
} /* END  test_wc_RsaPSS_VerifyCheckInline */

/*
 * Testing wc_RsaKeyToDer()
 */
int test_wc_RsaKeyToDer(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && \
    (defined(WOLFSSL_KEY_GEN) || defined(WOLFSSL_KEY_TO_DER))
    RsaKey key;
    byte*  der = NULL;
    word32 derSz = 0;
#if defined(WOLFSSL_KEY_GEN)
    WC_RNG rng;
#if (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) && \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION < 4)) && \
    (defined(RSA_MIN_SIZE) && (RSA_MIN_SIZE <= 1024))
    int    bits = 1024;
#else
    int    bits = 2048;
#endif
#else
    word32 idx = 0;
    byte* key_der = NULL;
#if !defined(NO_FILESYSTEM)
    const char* key_fname = "./certs/client-key.der";
    XFILE file = XBADFILE;
#endif
#endif /* WOLFSSL_KEY_GEN */

#if defined(WOLFSSL_KEY_GEN)
    XMEMSET(&rng, 0, sizeof(rng));
#endif
    XMEMSET(&key, 0, sizeof(key));

    /* Init RSA structure */
    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);

#if defined(WOLFSSL_KEY_GEN)
    /* Init RMG */
    ExpectIntEQ(wc_InitRng(&rng), 0);
    /* Make key */
    ExpectIntEQ(MAKE_RSA_KEY(&key, bits, WC_RSA_EXPONENT, &rng), 0);
#else
    /* Import a key */
#if !defined(NO_FILESYSTEM)
    ExpectTrue((file = XFOPEN(key_fname, "rb")) != XBADFILE);
    ExpectIntEQ(XFSEEK(file, 0, XSEEK_END), 0);
    ExpectIntGT(derSz = (word32)XFTELL(file), 0);
    ExpectIntEQ(XFSEEK(file, 0, XSEEK_SET), 0);
    ExpectNotNull(key_der = (byte*)XMALLOC(derSz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ((int)XFREAD(key_der, 1, derSz, file), derSz);
    XFCLOSE(file);
#elif defined(USE_CERT_BUFFERS_1024) && \
    (defined(RSA_MIN_SIZE) && (RSA_MIN_SIZE <= 1024))
    key_der = (byte*)client_key_der_1024;
    derSz = (word32)sizeof_client_key_der_1024;
#elif defined(USE_CERT_BUFFERS_2048)
    key_der = (byte*)client_key_der_2048;
    derSz = (word32)sizeof_client_key_der_2048;
#elif defined(USE_CERT_BUFFERS_3072)
    key_der = (byte*)client_key_der_3072;
    derSz = (word32)sizeof_client_key_der_3072;
#elif defined(USE_CERT_BUFFERS_4096)
    key_der = (byte*)client_key_der_4096;
    derSz = (word32)sizeof_client_key_der_4096;
#endif

    /* Import private key */
    ExpectIntEQ(wc_RsaPrivateKeyDecode(key_der, &idx, &key, derSz), 0);

#if !defined(NO_FILESYSTEM)
    XFREE(key_der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
#endif /* WOLFSSL_KEY_GEN */

    /* Get output length */
    ExpectIntGT((derSz = wc_RsaKeyToDer(&key, NULL, 0)), 0);
    ExpectNotNull(der = (byte*)XMALLOC(derSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));

    /* Test exporting private key to DER */
    ExpectIntGT(wc_RsaKeyToDer(&key, der, derSz), 0);

    /* Pass good/bad args. */
    ExpectIntEQ(wc_RsaKeyToDer(NULL, der, derSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Try Public Key. */
    key.type = 0;
    ExpectIntEQ(wc_RsaKeyToDer(&key, der, derSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        /* Put back to Private Key */
        key.type = 1;
    #endif

    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    #if defined(WOLFSSL_KEY_GEN)
        DoExpectIntEQ(wc_FreeRng(&rng), 0);
    #endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaKeyToDer */

/*
 *  Testing wc_RsaKeyToPublicDer()
 */
int test_wc_RsaKeyToPublicDer(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    RsaKey key;
    WC_RNG rng;
    byte*  der = NULL;
#if (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) && \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION < 4)) && \
    (defined(RSA_MIN_SIZE) && (RSA_MIN_SIZE <= 1024))
    int    bits = 1024;
    word32 derLen = 162;
#else
    int    bits = 2048;
    word32 derLen = 294;
#endif
    int    ret = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&key, 0, sizeof(key));

    ExpectNotNull(der = (byte*)XMALLOC(derLen, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(MAKE_RSA_KEY(&key, bits, WC_RSA_EXPONENT, &rng), 0);

    /* test getting size only */
    ExpectIntGT(wc_RsaKeyToPublicDer(&key, NULL, derLen), 0);
    ExpectIntGT(wc_RsaKeyToPublicDer(&key, der, derLen), 0);

    /* test getting size only */
    ExpectIntGT(wc_RsaKeyToPublicDer_ex(&key, NULL, derLen, 0), 0);
    ExpectIntGT(wc_RsaKeyToPublicDer_ex(&key, der, derLen, 0), 0);

    /* Pass in bad args. */
    ExpectIntEQ(wc_RsaKeyToPublicDer(NULL, der, derLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntLT(ret = wc_RsaKeyToPublicDer(&key, der, -1), 0);
    ExpectTrue((ret == WC_NO_ERR_TRACE(BUFFER_E)) ||
               (ret == WC_NO_ERR_TRACE(BAD_FUNC_ARG)));

    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaKeyToPublicDer */

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
/* Encrypt a block that is invalid for both PKCS#1 v1.5 and OAEP. */
static int test_rsa_bad_pad_cipher(RsaKey* key, WC_RNG* rng, byte* cipher,
    word32* cipherLen)
{
    int ret;
    WC_DECLARE_VAR(block, byte, TEST_RSA_BYTES, NULL);

    WC_ALLOC_VAR_EX(block, byte, TEST_RSA_BYTES, NULL, DYNAMIC_TYPE_WOLF_BIGINT,
        return MEMORY_E);
    XMEMSET(block, 0x5a, TEST_RSA_BYTES);
    /* Leading zero keeps block below modulus; zero at 5 is a short PS. */
    block[0] = 0x00;
    block[1] = 0x02;
    block[5] = 0x00;
    ret = wc_RsaFunction(block, TEST_RSA_BYTES, cipher, cipherLen,
        RSA_PUBLIC_ENCRYPT, key, rng);
    WC_FREE_VAR(block, NULL);
    return ret;
}

/* Distinct byte values catch copies of one byte over another. */
static void test_rsa_fill_pattern(byte* buf, word32 len)
{
    word32 i;

    for (i = 0; i < len; i++) {
        buf[i] = (byte)(0xa5 + i);
    }
}

static int test_rsa_check_pattern(const byte* buf, word32 len)
{
    word32 i;

    for (i = 0; i < len; i++) {
        if (buf[i] != (byte)(0xa5 + i)) {
            return 0;
        }
    }
    return 1;
}
#endif

/*
 *  Testing wc_RsaPublicEncrypt() and wc_RsaPrivateDecrypt()
 */
int test_wc_RsaPublicEncryptDecrypt(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY)
    RsaKey key;
    WC_RNG rng;
    const char inStr[] = TEST_STRING;
    const word32 plainLen = (word32)TEST_STRING_SZ;
    const word32 inLen = (word32)TEST_STRING_SZ;
    int          bits = TEST_RSA_BITS;
    const word32 cipherLen = TEST_RSA_BYTES;
    word32 cipherLenResult = cipherLen;
    /* Offsets 11 + n into the block, with n covering each bit of a shift. */
    static const word32 msgStarts[] = { 11, 12, 13, 15, 19, 27, 43, 75,
                                        138, 139, 255 };
    word32 msgSz;
    word32 outSz;
    word32 i;
    word32 j;
    word32 k;
    WC_DECLARE_VAR(in, byte, TEST_STRING_SZ, NULL);
    WC_DECLARE_VAR(plain, byte, TEST_RSA_BYTES, NULL);
    WC_DECLARE_VAR(cipher, byte, TEST_RSA_BYTES, NULL);
    WC_DECLARE_VAR(msg, byte, TEST_RSA_BYTES, NULL);
    WC_DECLARE_VAR(out, byte, TEST_RSA_BYTES, NULL);

    WC_ALLOC_VAR(in, byte, TEST_STRING_SZ, NULL);
    WC_ALLOC_VAR(plain, byte, TEST_RSA_BYTES, NULL);
    WC_ALLOC_VAR(cipher, byte, TEST_RSA_BYTES, NULL);
    WC_ALLOC_VAR(msg, byte, TEST_RSA_BYTES, NULL);
    WC_ALLOC_VAR(out, byte, TEST_RSA_BYTES, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(in);
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
    ExpectNotNull(msg);
    ExpectNotNull(out);
#endif
    ExpectNotNull(XMEMCPY(in, inStr, inLen));

    /* Initialize stack structures. */
    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(MAKE_RSA_KEY(&key, bits, WC_RSA_EXPONENT, &rng), 0);

    /* Encrypt. */
    ExpectIntGT(cipherLenResult = (word32)wc_RsaPublicEncrypt(in, inLen, cipher,
        cipherLen, &key, &rng), 0);
    /* Pass bad args - tested in another testing function.*/

    /* Decrypt */
#if defined(WC_RSA_BLINDING) && !defined(HAVE_FIPS)
    /* Bind rng */
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
#endif
    ExpectIntGE(wc_RsaPrivateDecrypt(cipher, cipherLenResult, plain,
        TEST_RSA_BYTES, &key), 0);
    ExpectIntEQ(XMEMCMP(plain, inStr, plainLen), 0);
    /* Pass bad args - tested in another testing function.*/

#if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    {
        WC_DECLARE_VAR(shortPlain, byte, TEST_STRING_SZ - 4, NULL);
        WC_ALLOC_VAR(shortPlain, byte, TEST_STRING_SZ - 4, NULL);
    #ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
        ExpectNotNull(shortPlain);
    #endif
        /* Test for when plain length is less than required. */
    #if !defined(HAVE_FIPS) && !defined(WOLFSSL_NO_MALLOC) && \
        !defined(WOLFSSL_RSA_VERIFY_INLINE)
        if (EXPECT_SUCCESS())
            test_rsa_fill_pattern(shortPlain, TEST_STRING_SZ - 4);
    #endif
        ExpectIntEQ(wc_RsaPrivateDecrypt(cipher, cipherLenResult, shortPlain,
                                         TEST_STRING_SZ - 4, &key), RSA_BUFFER_E);
    #if !defined(HAVE_FIPS) && !defined(WOLFSSL_NO_MALLOC) && \
        !defined(WOLFSSL_RSA_VERIFY_INLINE)
        /* None of the message is left in the too-small buffer. */
        ExpectIntEQ(test_rsa_check_pattern(shortPlain, TEST_STRING_SZ - 4), 1);
    #endif
        WC_FREE_VAR(shortPlain, NULL);

        /* Zero output capacity must not write to the output buffer. */
        XMEMSET(plain, 0xa5, plainLen);
        ExpectIntEQ(wc_RsaPrivateDecrypt(cipher, cipherLenResult, plain, 0,
            &key), WC_NO_ERR_TRACE(RSA_BUFFER_E));
        ExpectIntEQ(plain[0], 0xa5);

    #ifndef HAVE_FIPS
        /* Bad padding must not modify the output buffer. */
        ExpectIntEQ(test_rsa_bad_pad_cipher(&key, &rng, cipher,
            &cipherLenResult), 0);
        test_rsa_fill_pattern(plain, plainLen);
        ExpectIntLE(wc_RsaPrivateDecrypt(cipher, cipherLenResult, plain,
            plainLen, &key), 0);
        ExpectIntEQ(test_rsa_check_pattern(plain, plainLen), 1);
    #endif
    }
#endif /* !HAVE_SELFTEST && (!HAVE_FIPS || FIPS_VERSION3_GE(7,0,0)) */

    /* Each length puts the message at the front of out. */
    for (i = 0; i < (word32)(sizeof(msgStarts) / sizeof(msgStarts[0])); i++) {
        if (EXPECT_FAIL() || msgStarts[i] >= cipherLen)
            break;
        msgSz = cipherLen - msgStarts[i];
        for (j = 0; j < msgSz; j++) {
            msg[j] = (byte)(0x3c + 7 * j);
        }
        ExpectIntEQ(wc_RsaPublicEncrypt(msg, msgSz, cipher, cipherLen, &key,
            &rng), (int)cipherLen);
        /* Into the whole block, then into i bytes more than the message. */
        for (k = 0; k < 2; k++) {
        #ifdef WOLFSSL_NO_MALLOC
            /* No scratch buffer: the whole block is decrypted into out. */
            if (k == 1)
                break;
        #endif
            outSz = (k == 0) ? cipherLen : msgSz + i;
            for (j = 0; j < cipherLen; j++) {
                out[j] = (byte)(0xa5 + j);
            }
            ExpectIntEQ(wc_RsaPrivateDecrypt(cipher, cipherLen, out, outSz,
                &key), (int)msgSz);
            ExpectBufEQ(out, msg, msgSz);
        #if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
            !defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_RSA_VERIFY_INLINE)
            j = msgSz;
            while (j < cipherLen && out[j] == (byte)(0xa5 + j))
                j++;
            ExpectIntEQ(j, cipherLen);
        #endif
        }
    }
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_RSA_VERIFY_INLINE) && \
    !defined(WOLFSSL_SE050) && !defined(WOLFSSL_MICROCHIP_TA100)
    /* An outLen above INT_MAX still returns the longest message. */
    msgSz = cipherLen - msgStarts[0];
    if (EXPECT_SUCCESS()) {
        for (j = 0; j < msgSz; j++) {
            msg[j] = (byte)(0x3c + 7 * j);
        }
        test_rsa_fill_pattern(out, cipherLen);
    }
    ExpectIntEQ(wc_RsaPublicEncrypt(msg, msgSz, cipher, cipherLen, &key,
        &rng), (int)cipherLen);
    ExpectIntEQ(wc_RsaPrivateDecrypt(cipher, cipherLen, out, 0xFFFFFFFFU,
        &key), (int)msgSz);
    ExpectBufEQ(out, msg, msgSz);
    /* Same for verifying a signature over that message. */
    if (EXPECT_SUCCESS())
        test_rsa_fill_pattern(out, cipherLen);
    ExpectIntEQ(wc_RsaSSL_Sign(msg, msgSz, cipher, cipherLen, &key, &rng),
        (int)cipherLen);
    ExpectIntEQ(wc_RsaSSL_Verify(cipher, cipherLen, out, 0xFFFFFFFFU, &key),
        (int)msgSz);
    ExpectBufEQ(out, msg, msgSz);
#endif

    WC_FREE_VAR(in, NULL);
    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
    WC_FREE_VAR(msg, NULL);
    WC_FREE_VAR(out, NULL);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();

} /* END test_wc_RsaPublicEncryptDecrypt */

/*
 * Testing wc_RsaPrivateDecrypt_ex() and wc_RsaPrivateDecryptInline_ex()
 */
int test_wc_RsaPublicEncryptDecrypt_ex(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && !defined(HAVE_FIPS) && \
        !defined(WC_NO_RSA_OAEP) && !defined(NO_SHA256)
    RsaKey  key;
    WC_RNG  rng;
    const char inStr[] = TEST_STRING;
    const word32 inLen = (word32)TEST_STRING_SZ;
    int     idx = 0;
    int          bits = TEST_RSA_BITS;
    const word32 cipherSz = TEST_RSA_BYTES;
#ifndef WOLFSSL_RSA_PUBLIC_ONLY
    const word32 plainSz = (word32)TEST_STRING_SZ;
#ifndef HAVE_SELFTEST
    word32  cipherLen;
#endif
    byte*   res = NULL;

    WC_DECLARE_VAR(plain, byte, TEST_RSA_BYTES, NULL);
#endif
    WC_DECLARE_VAR(in, byte, TEST_STRING_SZ, NULL);
    WC_DECLARE_VAR(cipher, byte, TEST_RSA_BYTES, NULL);

    WC_ALLOC_VAR(in, byte, TEST_STRING_SZ, NULL);
    WC_ALLOC_VAR(plain, byte, TEST_RSA_BYTES, NULL);
    WC_ALLOC_VAR(cipher, byte, TEST_RSA_BYTES, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(in);
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#endif
    ExpectNotNull(XMEMCPY(in, inStr, inLen));

    /* Initialize stack structures. */
    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRsaKey_ex(&key, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(MAKE_RSA_KEY(&key, bits, WC_RSA_EXPONENT, &rng), 0);

    /* Encrypt */
    ExpectIntGE(idx = wc_RsaPublicEncrypt_ex(in, inLen, cipher, cipherSz, &key,
        &rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0), 0);
    /* Pass bad args - tested in another testing function.*/

#ifndef WOLFSSL_RSA_PUBLIC_ONLY
    /* Decrypt */
    #if defined(WC_RSA_BLINDING) && !defined(HAVE_FIPS)
        ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
    #endif
    ExpectIntGE(wc_RsaPrivateDecrypt_ex(cipher, (word32)idx, plain,
        TEST_RSA_BYTES, &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
        WC_MGF1SHA256, NULL, 0), 0);
    ExpectIntEQ(XMEMCMP(plain, inStr, plainSz), 0);
    /* Pass bad args - tested in another testing function.*/

#ifndef HAVE_SELFTEST
    /* Zero output capacity must not write to the output buffer. */
    XMEMSET(plain, 0xa5, plainSz);
    ExpectIntEQ(wc_RsaPrivateDecrypt_ex(cipher, (word32)idx, plain, 0,
        &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0),
        WC_NO_ERR_TRACE(RSA_BUFFER_E));
    ExpectIntEQ(plain[0], 0xa5);
#endif

    ExpectIntGE(wc_RsaPrivateDecryptInline_ex(cipher, (word32)idx, &res, &key,
        WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0), 0);
    ExpectIntEQ(XMEMCMP(inStr, res, plainSz), 0);

#ifndef HAVE_SELFTEST
    /* Bad padding must not modify the output buffer. */
    cipherLen = cipherSz;
    ExpectIntEQ(test_rsa_bad_pad_cipher(&key, &rng, cipher, &cipherLen), 0);
    test_rsa_fill_pattern(plain, plainSz);
    ExpectIntLE(wc_RsaPrivateDecrypt_ex(cipher, cipherLen, plain, plainSz,
        &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0),
        0);
    ExpectIntEQ(test_rsa_check_pattern(plain, plainSz), 1);
#endif
#endif

    WC_FREE_VAR(in, NULL);
    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaPublicEncryptDecrypt_ex */

/*
 * Tesing wc_RsaSSL_Sign() and wc_RsaSSL_Verify()
 */
int test_wc_RsaSSL_SignVerify(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    RsaKey key;
    WC_RNG rng;
    const char inStr[] = TEST_STRING;
    const word32 plainSz = (word32)TEST_STRING_SZ;
    const word32 inLen = (word32)TEST_STRING_SZ;
    word32 idx = 0;
    int    bits = TEST_RSA_BITS;
    const word32 outSz = TEST_RSA_BYTES;

    WC_DECLARE_VAR(in, byte, TEST_STRING_SZ, NULL);
    WC_DECLARE_VAR(out, byte, TEST_RSA_BYTES, NULL);
    WC_DECLARE_VAR(plain, byte, TEST_RSA_BYTES, NULL);

    WC_ALLOC_VAR(in, byte, TEST_STRING_SZ, NULL);
    WC_ALLOC_VAR(out, byte, TEST_RSA_BYTES, NULL);
    WC_ALLOC_VAR(plain, byte, TEST_RSA_BYTES, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(in);
    ExpectNotNull(out);
    ExpectNotNull(plain);
#endif
    ExpectNotNull(XMEMCPY(in, inStr, inLen));

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(MAKE_RSA_KEY(&key, bits, WC_RSA_EXPONENT, &rng), 0);

    /* Sign. */
    ExpectIntEQ(wc_RsaSSL_Sign(in, inLen, out, outSz, &key, &rng), (int)outSz);
    idx = (int)outSz;

    /* Test bad args. */
    ExpectIntEQ(wc_RsaSSL_Sign(NULL, inLen, out, outSz, &key, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaSSL_Sign(in, 0, out, outSz, &key, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaSSL_Sign(in, inLen, NULL, outSz, &key, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaSSL_Sign(in, inLen, out, outSz, NULL, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Verify. */
    ExpectIntEQ(wc_RsaSSL_Verify(out, idx, plain, TEST_RSA_BYTES, &key),
        (int)inLen);

    /* Pass bad args. */
    ExpectIntEQ(wc_RsaSSL_Verify(NULL, idx, plain, plainSz, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaSSL_Verify(out, 0, plain, plainSz, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaSSL_Verify(out, idx, NULL, plainSz, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaSSL_Verify(out, idx, plain, plainSz, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    WC_FREE_VAR(in, NULL);
    WC_FREE_VAR(out, NULL);
    WC_FREE_VAR(plain, NULL);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaSSL_SignVerify */

/*
 * Testing wc_RsaEncryptSize()
 */
int test_wc_RsaEncryptSize(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    RsaKey key;
    WC_RNG rng;

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

#if defined(WOLF_CRYPTO_CB) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* An empty software key has no modulus size to report. */
    ExpectIntEQ(wc_RsaEncryptSize(&key), 0);
#endif

#if (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) && \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION < 4)) && \
    (defined(RSA_MIN_SIZE) && (RSA_MIN_SIZE <= 1024))
    ExpectIntEQ(MAKE_RSA_KEY(&key, 1024, WC_RSA_EXPONENT, &rng), 0);

    ExpectIntEQ(wc_RsaEncryptSize(&key), 128);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
#endif

    ExpectIntEQ(MAKE_RSA_KEY(&key, 2048, WC_RSA_EXPONENT, &rng), 0);
    ExpectIntEQ(wc_RsaEncryptSize(&key), 256);

    /* Pass in bad arg. */
    ExpectIntEQ(wc_RsaEncryptSize(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();

} /* END test_wc_RsaEncryptSize*/

/*
 * Testing wc_RsaFlattenPublicKey()
 */
int test_wc_RsaFlattenPublicKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
    RsaKey key;
    WC_RNG rng;
    byte   e[256];
    byte   n[256];
    word32 eSz = sizeof(e);
    word32 nSz = sizeof(n);
    #if (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) && \
        (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION < 4)) && \
        (defined(RSA_MIN_SIZE) && (RSA_MIN_SIZE <= 1024))
    int    bits = 1024;
    #else
    int    bits = 2048;
    #endif

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(MAKE_RSA_KEY(&key, bits, WC_RSA_EXPONENT, &rng), 0);

    ExpectIntEQ(wc_RsaFlattenPublicKey(&key, e, &eSz, n, &nSz), 0);

    /* Pass bad args. */
    ExpectIntEQ(wc_RsaFlattenPublicKey(NULL, e, &eSz, n, &nSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaFlattenPublicKey(&key, NULL, &eSz, n, &nSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaFlattenPublicKey(&key, e, NULL, n, &nSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaFlattenPublicKey(&key, e, &eSz, NULL, &nSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaFlattenPublicKey(&key, e, &eSz, n, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();

} /* END test_wc_RsaFlattenPublicKey */

/*
 * Test the bounds checking on the cipher text versus the key modulus.
 * 1. Make a new RSA key.
 * 2. Set c to 1.
 * 3. Decrypt c into k. (error)
 * 4. Copy the key modulus to c and sub 1 from the copy.
 * 5. Decrypt c into k. (error)
 * 6. Encrypt (public and private) n and 2^k-1. (error)
 * 7. Encrypt (public and private) n-1 and 1. (error in a FIPS build only)
 * 8. Encrypt (public and private) n-2 and 2. (success)
 * Valid bounds test cases are covered by all the other RSA tests.
 */
int test_wc_RsaDecrypt_BoundsCheck(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WC_RSA_NO_PADDING) && \
    (defined(USE_CERT_BUFFERS_1024) || defined(USE_CERT_BUFFERS_2048)) && \
    defined(WOLFSSL_PUBLIC_MP) && !defined(NO_RSA_BOUNDS_CHECK)
    WC_RNG rng;
    RsaKey key;
    byte flatC[256];
    word32 flatCSz = 0;
    byte out[256];
    word32 outSz = sizeof(out);

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    if (EXPECT_SUCCESS()) {
        const byte* derKey;
        word32 derKeySz;
        word32 idx = 0;

        #ifdef USE_CERT_BUFFERS_1024
            derKey = server_key_der_1024;
            derKeySz = (word32)sizeof_server_key_der_1024;
            flatCSz = 128;
        #else
            derKey = server_key_der_2048;
            derKeySz = (word32)sizeof_server_key_der_2048;
            flatCSz = 256;
        #endif

        ExpectIntEQ(wc_RsaPrivateKeyDecode(derKey, &idx, &key, derKeySz), 0);
    }

    if (EXPECT_SUCCESS()) {
        XMEMSET(flatC, 0, flatCSz);
        flatC[flatCSz-1] = 1;

        ExpectIntEQ(wc_RsaDirect(flatC, flatCSz, out, &outSz, &key,
            RSA_PRIVATE_DECRYPT, &rng), WC_NO_ERR_TRACE(RSA_OUT_OF_RANGE_E));
        if (EXPECT_SUCCESS()) {
            mp_int c;
        #ifndef WOLFSSL_SP_MATH
            ExpectIntEQ(mp_init_copy(&c, &key.n), 0);
        #else
            ExpectIntEQ(mp_init(&c), 0);
            ExpectIntEQ(mp_copy(&key.n, &c), 0);
        #endif
            ExpectIntEQ(mp_sub_d(&c, 1, &c), 0);
            ExpectIntEQ(mp_to_unsigned_bin(&c, flatC), 0);
            ExpectIntEQ(wc_RsaDirect(flatC, flatCSz, out, &outSz, &key,
                RSA_PRIVATE_DECRYPT, NULL),
                WC_NO_ERR_TRACE(RSA_OUT_OF_RANGE_E));
            mp_clear(&c);
        }
    }

#if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    /* The encrypt directions check the message too: m < n (RFC 8017 sec
     * 5.1.1 RSAEP and 5.2.1 RSASP1), and in a FIPS build 1 < m < n-1
     * (SP 800-56B Rev2 sec 7.1.1). */
    if (EXPECT_SUCCESS()) {
        static const int encTypes[] = { RSA_PUBLIC_ENCRYPT,
                                        RSA_PRIVATE_ENCRYPT };
    #if FIPS_VERSION3_GE(7,0,0)
        int edgeRet = WC_NO_ERR_TRACE(RSA_OUT_OF_RANGE_E);
    #else
        int edgeRet = (int)flatCSz;
    #endif
        byte nBuf[256];
        word32 nSz = sizeof(nBuf);
        byte eBuf[8];
        word32 eSz = sizeof(eBuf);
        size_t i;
    #ifndef HAVE_FIPS
        RsaKey emptyKey;
        byte longIn[sizeof(flatC) + 1];
    #endif

        ExpectIntEQ(wc_RsaFlattenPublicKey(&key, eBuf, &eSz, nBuf, &nSz), 0);
        ExpectIntEQ(nSz, flatCSz);

        for (i = 0; i < XELEM_CNT(encTypes) && EXPECT_SUCCESS(); i++) {
            /* m = n (the modulus is odd, so its last byte is not 0) */
            XMEMCPY(flatC, nBuf, flatCSz);
            outSz = sizeof(out);
            ExpectIntEQ(wc_RsaDirect(flatC, flatCSz, out, &outSz, &key,
                encTypes[i], &rng), WC_NO_ERR_TRACE(RSA_OUT_OF_RANGE_E));
            outSz = sizeof(out);
            ExpectIntEQ(wc_RsaFunction(flatC, flatCSz, out, &outSz,
                encTypes[i], &key, &rng),
                WC_NO_ERR_TRACE(RSA_OUT_OF_RANGE_E));
            /* m = 2^(8 * flatCSz) - 1 > n */
            XMEMSET(flatC, 0xff, flatCSz);
            outSz = sizeof(out);
            ExpectIntEQ(wc_RsaDirect(flatC, flatCSz, out, &outSz, &key,
                encTypes[i], &rng), WC_NO_ERR_TRACE(RSA_OUT_OF_RANGE_E));
            /* m = n - 1: valid for RFC 8017, out of range for SP 800-56B */
            XMEMCPY(flatC, nBuf, flatCSz);
            flatC[flatCSz-1] -= 1;
            outSz = sizeof(out);
            ExpectIntEQ(wc_RsaDirect(flatC, flatCSz, out, &outSz, &key,
                encTypes[i], &rng), edgeRet);
            /* m = 1: the same */
            XMEMSET(flatC, 0, flatCSz);
            flatC[flatCSz-1] = 1;
            outSz = sizeof(out);
            ExpectIntEQ(wc_RsaDirect(flatC, flatCSz, out, &outSz, &key,
                encTypes[i], &rng), edgeRet);
            /* m = n - 2 and m = 2 are in range for both */
            XMEMCPY(flatC, nBuf, flatCSz);
            flatC[flatCSz-1] -= 2;
            outSz = sizeof(out);
            ExpectIntEQ(wc_RsaDirect(flatC, flatCSz, out, &outSz, &key,
                encTypes[i], &rng), (int)flatCSz);
            XMEMSET(flatC, 0, flatCSz);
            flatC[flatCSz-1] = 2;
            outSz = sizeof(out);
            ExpectIntEQ(wc_RsaDirect(flatC, flatCSz, out, &outSz, &key,
                encTypes[i], &rng), (int)flatCSz);
        #ifndef HAVE_FIPS
            /* An input longer than the modulus is an argument error, not a
             * range error, whatever its value. */
            XMEMSET(longIn, 0, sizeof(longIn));
            longIn[sizeof(longIn)-1] = 2;
            outSz = sizeof(out);
            ExpectIntEQ(wc_RsaFunction(longIn, flatCSz + 1, out, &outSz,
                encTypes[i], &key, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            /* As is a key with no modulus. */
            XMEMSET(&emptyKey, 0, sizeof(RsaKey));
            ExpectIntEQ(wc_InitRsaKey(&emptyKey, HEAP_HINT), 0);
            outSz = sizeof(out);
            ExpectIntEQ(wc_RsaFunction(flatC, flatCSz, out, &outSz,
                encTypes[i], &emptyKey, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            DoExpectIntEQ(wc_FreeRsaKey(&emptyKey), 0);
        #endif
        }
    }
#endif /* !HAVE_SELFTEST && (!HAVE_FIPS || FIPS_VERSION3_GE(7,0,0)) */

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaDecryptBoundsCheck */

/*
 * Oversized RSA modulus (mp_bitsused(n) > RSA_MAX_SIZE) must not overflow the
 * static stack buffer used by RsaFunctionCheckIn (DECL_MP_INT_SIZE_DYN).
 *
 * The buffer is sized for RSA_MAX_SIZE digits, and NEW_MP_INT_SIZE would zero
 * mp_bitsused(&key->n) digits of it -- so an oversized modulus must be
 * caught by MP_BITS_OVER_MAX *before* NEW_MP_INT_SIZE is reached.  We feed
 * wc_RsaDirect() an input/output buffer matching the oversized modulus byte
 * size so we get past wc_RsaDirect()'s inLen sanity check and reach the
 * RsaFunctionCheckIn() guard inside wc_RsaFunction_ex().
 */
int test_wc_RsaFunctionCheckIn_OversizedModulus(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WC_RSA_NO_PADDING) && defined(WC_RSA_DIRECT) && \
    defined(WOLFSSL_PUBLIC_MP) && !defined(NO_RSA_BOUNDS_CHECK) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(TEST_UNPAD_CONSTANT_TIME) && \
    (defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)) && \
    !defined(WOLFSSL_SMALL_STACK) && \
    (defined(USE_CERT_BUFFERS_1024) || defined(USE_CERT_BUFFERS_2048))
    /* Setting bit RSA_MAX_SIZE makes the modulus RSA_MAX_SIZE+1 bits, i.e.
     * (RSA_MAX_SIZE/8 + 1) bytes -- size buffers accordingly with slack. */
    #define WC_RSA_OVERSIZED_BUF_LEN ((RSA_MAX_SIZE / 8) + 8)
    WC_RNG rng;
    RsaKey key;
    const byte* derKey;
    word32 derKeySz;
    word32 idx = 0;
    byte flatC[WC_RSA_OVERSIZED_BUF_LEN];
    word32 flatCSz;
    byte out[WC_RSA_OVERSIZED_BUF_LEN];
    word32 outSz = sizeof(out);
    int    encSz;

    #ifdef USE_CERT_BUFFERS_1024
        derKey = server_key_der_1024;
        derKeySz = (word32)sizeof_server_key_der_1024;
    #else
        derKey = server_key_der_2048;
        derKeySz = (word32)sizeof_server_key_der_2048;
    #endif

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_RsaPrivateKeyDecode(derKey, &idx, &key, derKeySz), 0);
    /* Force modulus bit count above RSA_MAX_SIZE. */
    ExpectIntEQ(mp_set_bit(&key.n, RSA_MAX_SIZE), 0);

    /* Match wc_RsaDirect()'s inLen check so we actually reach
     * RsaFunctionCheckIn() (where the MP_BITS_OVER_MAX guard lives). */
    encSz = wc_RsaEncryptSize(&key);
    ExpectIntGT(encSz, 0);
    ExpectIntLE(encSz, (int)sizeof(flatC));
    if (encSz > 0 && (size_t)encSz <= sizeof(flatC)) {
        flatCSz = (word32)encSz;
        XMEMSET(flatC, 0, flatCSz);
        ExpectIntEQ(wc_RsaDirect(flatC, flatCSz, out, &outSz, &key,
            RSA_PRIVATE_DECRYPT, &rng),
    #if !defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)
                WC_NO_ERR_TRACE(WC_KEY_SIZE_E));
    #else
                WC_NO_ERR_TRACE(RSA_OUT_OF_RANGE_E));
    #endif
    }

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    #undef WC_RSA_OVERSIZED_BUF_LEN
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaFunctionCheckIn_OversizedModulus */

/*
 * Test wc_RsaKeyToDer with an mp_int large enough to wrap size calculations.
 */
int test_wc_RsaKeyToDer_SizeOverflow(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(USE_INTEGER_HEAP_MATH) && \
    !defined(USE_FAST_MATH) && \
    defined(WOLFSSL_ASN_TEMPLATE) && defined(WOLFSSL_PUBLIC_MP) && \
    (defined(WOLFSSL_KEY_GEN) || defined(WOLFSSL_KEY_TO_DER))
    RsaKey    key;
    int       i;
    int       derRet;
    int       crafted_used;
    int       top_bits;
    mp_digit  top_digit;
    mp_digit  storage   = 0;  /* the only digit mp_count_bits ever reads */
    mp_digit* fake_dp   = NULL;

    int       orig_used  = 0;
    int       orig_alloc = 0;
    int       orig_sign  = 0;
    mp_digit* orig_dp    = NULL;

    mp_int* fields[8];

    XMEMSET(&key, 0, sizeof(key));

    /* Skip on 32-bit: biasing dp by ~half the address space is unsafe. */
    if (sizeof(void*) < 8) {
        return TEST_SKIPPED;
    }

    /* Find 'used' count that makes (used-1)*DIGIT_BIT + top_bits = -48
     * as signed int, causing mp_unsigned_bin_size to return -6. */
    {
        unsigned int target = 0xFFFFFFD0u;  /* -48 as unsigned 32-bit */
        int found = 0;

        crafted_used = 0;
        top_bits = 0;
        top_digit = 0;

        for (top_bits = 1; top_bits < DIGIT_BIT; top_bits++) {
            unsigned int base = target - (unsigned int)top_bits;
            if (base % (unsigned int)DIGIT_BIT == 0) {
                crafted_used = (int)(base / (unsigned int)DIGIT_BIT) + 1;
                top_digit = (mp_digit)1 << (top_bits - 1);
                found = 1;
                break;
            }
        }
        if (!found) {
            return TEST_SKIPPED;
        }
    }

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);

    /* Set up dummy RSA private key fields. */
    key.type = RSA_PRIVATE;
    fields[0] = &key.n;
    fields[1] = &key.e;
    fields[2] = &key.d;
    fields[3] = &key.p;
    fields[4] = &key.q;
    fields[5] = &key.dP;
    fields[6] = &key.dQ;
    fields[7] = &key.u;

    for (i = 0; i < 8; i++) {
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(mp_init(fields[i]), 0);
            mp_set(fields[i], 0x42);
        }
    }

    if (EXPECT_SUCCESS()) {
        orig_used  = key.p.used;
        orig_alloc = key.p.alloc;
        orig_sign  = key.p.sign;
        orig_dp    = key.p.dp;
    }

    /* The vulnerable path (mp_unsigned_bin_size -> mp_count_bits, and
     * mp_leading_bit) only reads dp[used-1].  Bias dp so that index
     * (used-1) lands on our single real digit -- no giant allocation
     * (and no mmap/VirtualAlloc) needed. */
    if (EXPECT_SUCCESS()) {
        storage = top_digit;
        fake_dp = (mp_digit*)((wc_ptr_t)&storage
                  - (wc_ptr_t)(crafted_used - 1) * sizeof(mp_digit));

        key.p.dp    = fake_dp;
        key.p.used  = crafted_used;
        key.p.alloc = crafted_used;
        key.p.sign  = 0;  /* MP_ZPOS */
    }

    /* Should return an error, not a bogus small size. */
    derRet = wc_RsaKeyToDer(&key, NULL, 0);
    ExpectIntLT(derRet, 0);

    /* Restore key.p before cleanup. */
    key.p.dp    = orig_dp;
    key.p.used  = orig_used;
    key.p.alloc = orig_alloc;
    key.p.sign  = orig_sign;

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaKeyToDer_SizeOverflow */

/*
 * MC/DC wave 2 - decision-targeted negative paths for the high-level RSA
 * encrypt/decrypt/sign surfaces. The existing tests above deliberately leave
 * bad-arg coverage "tested in another testing function" for
 * wc_RsaPublicEncrypt{,_ex}, wc_RsaPrivateDecrypt{,Inline}{,_ex}, and
 * wc_RsaSetRNG. This function closes that gap by hitting the argument-check,
 * short-buffer, and invalid-mode branches in wolfcrypt/src/rsa.c without
 * changing any library source.
 */
int test_wc_RsaDecisionCoverage(void)
{
    EXPECT_DECLS;
/* This function asserts wolfcrypt/src/rsa.c *internal* decision outcomes
 * (short-buffer RSA_BUFFER_E, invalid pad-type, OAEP-vs-PKCSv15 padding
 * mismatch) whose whole value is MC/DC of the open wolfCrypt rsa.c. Under the
 * frozen self-test module that rsa.c is not the code being exercised, so these
 * error-code decisions are not part of its contract and can legitimately
 * differ. The sibling key-gen/decision tests in this file (e.g.
 * test_wc_CheckProbablePrime, the RsaKeyGeneration group) exclude HAVE_SELFTEST
 * for the same reason; do so here too. HAVE_FIPS is intentionally left running:
 * that (newer) module honours these decisions and the harness gains coverage
 * from it. */
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_NO_RSA_SW)
    RsaKey key;
    WC_RNG rng;
    const char inStr[] = TEST_STRING;
    const word32 inLen = (word32)TEST_STRING_SZ;
    int bits = TEST_RSA_BITS;
    const word32 cipherLen = TEST_RSA_BYTES;
    int cipherOutLen = 0;
    WC_DECLARE_VAR(in, byte, TEST_STRING_SZ, NULL);
    WC_DECLARE_VAR(cipher, byte, TEST_RSA_BYTES, NULL);
    WC_DECLARE_VAR(plain, byte, TEST_RSA_BYTES, NULL);

    WC_ALLOC_VAR(in, byte, TEST_STRING_SZ, NULL);
    WC_ALLOC_VAR(cipher, byte, TEST_RSA_BYTES, NULL);
    WC_ALLOC_VAR(plain, byte, TEST_RSA_BYTES, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(in);
    ExpectNotNull(cipher);
    ExpectNotNull(plain);
#endif
    ExpectNotNull(XMEMCPY(in, inStr, inLen));

    XMEMSET(&key, 0, sizeof(RsaKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(MAKE_RSA_KEY(&key, bits, WC_RSA_EXPONENT, &rng), 0);

    /* ---- wc_RsaPublicEncrypt: argument-check decision branches ---- */
    ExpectIntEQ(wc_RsaPublicEncrypt(NULL, inLen, cipher, cipherLen, &key, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPublicEncrypt(in, inLen, NULL, cipherLen, &key, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPublicEncrypt(in, inLen, cipher, cipherLen, NULL, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Short output buffer: cipher buffer smaller than modulus byte length
     * must return RSA_BUFFER_E (short-buffer decision branch). */
    ExpectIntEQ(wc_RsaPublicEncrypt(in, inLen, cipher, cipherLen - 1, &key,
        &rng), WC_NO_ERR_TRACE(RSA_BUFFER_E));

    /* One real encrypt so the decrypt-side negative cases have a valid
     * cipher text to work with. */
    ExpectIntGT(cipherOutLen = wc_RsaPublicEncrypt(in, inLen, cipher, cipherLen,
        &key, &rng), 0);

    /* ---- wc_RsaPrivateDecrypt: argument-check + short-buffer branches ---- */
#if defined(WC_RSA_BLINDING) && !defined(HAVE_FIPS)
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
    /* wc_RsaSetRNG NULL arg decision branches. */
    ExpectIntEQ(wc_RsaSetRNG(NULL, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaSetRNG(&key, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    ExpectIntEQ(wc_RsaPrivateDecrypt(NULL, (word32)cipherOutLen, plain,
        cipherLen, &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateDecrypt(cipher, (word32)cipherOutLen, NULL,
        cipherLen, &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateDecrypt(cipher, (word32)cipherOutLen, plain,
        cipherLen, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* ---- wc_RsaPrivateDecryptInline: argument-check decision branches ---- */
    {
        byte* outPtr = NULL;
        ExpectIntEQ(wc_RsaPrivateDecryptInline(NULL, (word32)cipherOutLen,
            &outPtr, &key), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        {
            int ret = wc_RsaPrivateDecryptInline(cipher, (word32)cipherOutLen,
                NULL, &key);
            ExpectTrue(ret == WC_NO_ERR_TRACE(BAD_FUNC_ARG) || ret > 0);
        }
        ExpectIntEQ(wc_RsaPrivateDecryptInline(cipher, (word32)cipherOutLen,
            &outPtr, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

#if !defined(HAVE_FIPS) && !defined(WC_NO_RSA_OAEP) && !defined(NO_SHA256)
    /* ---- wc_RsaPublicEncrypt_ex: argument-check + invalid-mode branches --- */
    ExpectIntEQ(wc_RsaPublicEncrypt_ex(NULL, inLen, cipher, cipherLen, &key,
        &rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPublicEncrypt_ex(in, inLen, NULL, cipherLen, &key, &rng,
        WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPublicEncrypt_ex(in, inLen, cipher, cipherLen, NULL, &rng,
        WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Invalid padding type selector: should not dispatch to any valid path. */
    ExpectIntLT(wc_RsaPublicEncrypt_ex(in, inLen, cipher, cipherLen, &key,
        &rng, /* bogus pad type */ 99, WC_HASH_TYPE_SHA256, WC_MGF1SHA256,
        NULL, 0), 0);

    /* Produce a valid OAEP-SHA256 cipher text for the decrypt negative path. */
    cipherOutLen = wc_RsaPublicEncrypt_ex(in, inLen, cipher, cipherLen, &key,
        &rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0);
    ExpectIntGT(cipherOutLen, 0);

    /* ---- wc_RsaPrivateDecrypt_ex: argument-check + padding-mismatch ---- */
    ExpectIntEQ(wc_RsaPrivateDecrypt_ex(NULL, (word32)cipherOutLen, plain,
        cipherLen, &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256,
        NULL, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateDecrypt_ex(cipher, (word32)cipherOutLen, NULL,
        cipherLen, &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256,
        NULL, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_RsaPrivateDecrypt_ex(cipher, (word32)cipherOutLen, plain,
        cipherLen, NULL, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256,
        NULL, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Cipher text is OAEP-SHA256 with no label. Decrypting it as OAEP with a
     * non-empty label makes the recovered lHash mismatch, so OAEP's integrity
     * check fails *deterministically* and exercises the padding-mismatch
     * decision branch in rsa.c. (Decoding it as PKCS#1 v1.5 was flaky: v1.5
     * unpadding of the random OAEP plaintext spuriously "succeeds" a few
     * percent of the time when byte[1] lands on 0x02 with a valid separator.) */
    {
        byte wrongLabel[5] = { 'w', 'r', 'o', 'n', 'g' };
        ExpectIntLT(wc_RsaPrivateDecrypt_ex(cipher, (word32)cipherOutLen, plain,
            cipherLen, &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
            WC_MGF1SHA256, wrongLabel, sizeof(wrongLabel)), 0);
    }

    /* ---- wc_RsaPrivateDecryptInline_ex argument-check branches ---- */
    {
        byte* outPtr = NULL;
        ExpectIntEQ(wc_RsaPrivateDecryptInline_ex(NULL, (word32)cipherOutLen,
            &outPtr, &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256,
            NULL, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        {
            int ret = wc_RsaPrivateDecryptInline_ex(cipher,
                (word32)cipherOutLen, NULL, &key, WC_RSA_OAEP_PAD,
                WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0);
            ExpectTrue(ret == WC_NO_ERR_TRACE(BAD_FUNC_ARG) || ret > 0);
        }
        ExpectIntEQ(wc_RsaPrivateDecryptInline_ex(cipher, (word32)cipherOutLen,
            &outPtr, NULL, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256,
            NULL, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #ifdef WC_RSA_PSS
        /* PSS decrypts in place with outPtr and is rejected without it. */
        XMEMSET(plain, 0x5a, WC_SHA256_DIGEST_SIZE);
        ExpectIntEQ(wc_RsaPublicEncrypt_ex(plain, WC_SHA256_DIGEST_SIZE,
            cipher, cipherLen, &key, &rng, WC_RSA_PSS_PAD, WC_HASH_TYPE_SHA256,
            WC_MGF1SHA256, NULL, 0), (int)cipherLen);
        ExpectIntEQ(wc_RsaPrivateDecryptInline_ex(cipher, cipherLen, NULL,
            &key, WC_RSA_PSS_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_RsaPrivateDecryptInline_ex(cipher, cipherLen, &outPtr,
            &key, WC_RSA_PSS_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0),
            WC_SHA256_DIGEST_SIZE);
    #endif
    }
#endif /* !HAVE_FIPS && !WC_NO_RSA_OAEP && !NO_SHA256 */

    /* ---- wc_RsaFunction: 7-condition argument-check (rsa.c line ~3542) ----
     * key, in, inLen, out, outLen, outLen pointer, and type each
     * independently reject. The
     * all-false side is produced by every real encrypt/decrypt; these supply
     * the single-true half of each condition's MC/DC pair.
     * wc_RsaFunction is not exported by the FIPS module (undefined reference
     * at link time on the FIPS legs), so exclude it under HAVE_FIPS. */
#if !defined(HAVE_FIPS)
    {
        word32 rawOutLen = cipherLen;
        word32 rawZeroLen = 0;
        ExpectIntEQ(wc_RsaFunction(NULL, cipherLen, plain, &rawOutLen,
            RSA_PUBLIC_DECRYPT, &key, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        rawOutLen = cipherLen;
        ExpectIntEQ(wc_RsaFunction(cipher, 0, plain, &rawOutLen,
            RSA_PUBLIC_DECRYPT, &key, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        rawOutLen = cipherLen;
        ExpectIntEQ(wc_RsaFunction(cipher, cipherLen, NULL, &rawOutLen,
            RSA_PUBLIC_DECRYPT, &key, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_RsaFunction(cipher, cipherLen, plain, NULL,
            RSA_PUBLIC_DECRYPT, &key, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_RsaFunction(cipher, cipherLen, plain, &rawZeroLen,
            RSA_PUBLIC_DECRYPT, &key, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        rawOutLen = cipherLen;
        ExpectIntEQ(wc_RsaFunction(cipher, cipherLen, plain, &rawOutLen,
            RSA_TYPE_UNKNOWN, &key, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        rawOutLen = cipherLen;
        ExpectIntEQ(wc_RsaFunction(cipher, cipherLen, plain, &rawOutLen,
            RSA_PUBLIC_DECRYPT, NULL, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }
#endif /* !HAVE_FIPS - wc_RsaFunction not exported by the FIPS module */

    /* ---- wc_RsaDirect: in/outSz/key argument-check (rsa.c line ~3304) ----
     * Compiled because the base enables WC_RSA_NO_PADDING. */
#if defined(WC_RSA_DIRECT) || defined(WC_RSA_NO_PADDING)
    {
        word32 directSz = cipherLen;
        ExpectIntEQ(wc_RsaDirect(NULL, cipherLen, cipher, &directSz, &key,
            RSA_PUBLIC_ENCRYPT, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_RsaDirect(cipher, cipherLen, cipher, NULL, &key,
            RSA_PUBLIC_ENCRYPT, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_RsaDirect(cipher, cipherLen, cipher, &directSz, NULL,
            RSA_PUBLIC_ENCRYPT, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }
#endif

    /* ---- wc_MakeRsaKey size check: RsaSizeCheck (rsa.c line ~5153) ----
     * size < RSA_MIN_SIZE and size > RSA_MAX_SIZE both reject; the valid-size
     * (all-false) side came from the MAKE_RSA_KEY above. */
    ExpectIntEQ(wc_MakeRsaKey(&key, RSA_MIN_SIZE - 1, WC_RSA_EXPONENT, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_MakeRsaKey(&key, RSA_MAX_SIZE + 1, WC_RSA_EXPONENT, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* ---- wc_CheckProbablePrime_ex argument checks (rsa.c ~5286/~5293) ---- */
    {
        byte cpp_p[2] = { 0x03, 0x03 };
        byte cpp_e[3] = { 0x01, 0x00, 0x01 };
        int  cpp_isPrime = 0;
        /* line ~5286 cond isPrime==NULL. */
        ExpectIntEQ(wc_CheckProbablePrime(cpp_p, sizeof(cpp_p), NULL, 0,
            cpp_e, sizeof(cpp_e), 1024, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* line ~5293: qRaw!=NULL with qRawSz==0, and qRaw==NULL with
         * qRawSz!=0 (both invalid p/q pairings). */
        ExpectIntEQ(wc_CheckProbablePrime(cpp_p, sizeof(cpp_p), cpp_p, 0,
            cpp_e, sizeof(cpp_e), 1024, &cpp_isPrime),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_CheckProbablePrime(cpp_p, sizeof(cpp_p), NULL, 2,
            cpp_e, sizeof(cpp_e), 1024, &cpp_isPrime),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    /* ---- wc_RsaPSS_CheckPadding argument checks (rsa.c line ~4515) ---- */
#if defined(WC_RSA_PSS) && !defined(NO_SHA256)
    {
        byte pssHash[WC_SHA256_DIGEST_SIZE];
        byte pssSig[WC_SHA256_DIGEST_SIZE * 2];
        XMEMSET(pssHash, 0, sizeof(pssHash));
        XMEMSET(pssSig, 0, sizeof(pssSig));
        ExpectIntEQ(wc_RsaPSS_CheckPadding(NULL, sizeof(pssHash), pssSig,
            sizeof(pssSig), WC_HASH_TYPE_SHA256), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_RsaPSS_CheckPadding(pssHash, sizeof(pssHash), NULL,
            sizeof(pssSig), WC_HASH_TYPE_SHA256), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* digSz < 0 via an unsupported hash type. */
        ExpectIntEQ(wc_RsaPSS_CheckPadding(pssHash, sizeof(pssHash), pssSig,
            sizeof(pssSig), WC_HASH_TYPE_NONE), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* inSz != digSz. */
        ExpectIntEQ(wc_RsaPSS_CheckPadding(pssHash, 1, pssSig,
            sizeof(pssSig), WC_HASH_TYPE_SHA256), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }
#endif /* WC_RSA_PSS && !NO_SHA256 */

    /* ---- wc_InitRsaKey_Id / wc_InitRsaKey_Label argument checks
     * (rsa.c ~396/~400/~420/~424) ---- */
#ifdef WOLF_PRIVATE_KEY_ID
    {
        RsaKey idKey;
        static const byte idBuf[4] = { 0x01, 0x02, 0x03, 0x04 };

        /* line ~396: len < 0 and len > RSA_MAX_ID_LEN both return BUFFER_E
         * before init (no free required). */
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_InitRsaKey_Id(&idKey, (byte*)idBuf, -1, HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_InitRsaKey_Id(&idKey, (byte*)idBuf, RSA_MAX_ID_LEN + 1,
            HEAP_HINT, INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        /* key == NULL rejects (line ~394). */
        ExpectIntEQ(wc_InitRsaKey_Id(NULL, (byte*)idBuf, 4, HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)
        /* id==NULL with a positive len is rejected before init, so there is
         * no key to free. */
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_InitRsaKey_Id(&idKey, NULL, 4, HEAP_HINT, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
        /* id==NULL with len==0 still succeeds (key initialized, no id copied)
         * - must free the initialized key. */
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_InitRsaKey_Id(&idKey, NULL, 0, HEAP_HINT, INVALID_DEVID),
            0);
        DoExpectIntEQ(wc_FreeRsaKey(&idKey), 0);
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_InitRsaKey_Id(&idKey, (byte*)idBuf, 0, HEAP_HINT,
            INVALID_DEVID), 0);
        DoExpectIntEQ(wc_FreeRsaKey(&idKey), 0);

        /* line ~420: key==NULL / label==NULL. */
        ExpectIntEQ(wc_InitRsaKey_Label(NULL, "lbl", HEAP_HINT, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_InitRsaKey_Label(&idKey, NULL, HEAP_HINT, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* line ~424: empty label (labelLen==0) and over-long label both
         * return BUFFER_E before init. */
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_InitRsaKey_Label(&idKey, "", HEAP_HINT, INVALID_DEVID),
            WC_NO_ERR_TRACE(BUFFER_E));
        {
            char longLabel[RSA_MAX_LABEL_LEN + 2];
            XMEMSET(longLabel, 'a', sizeof(longLabel));
            longLabel[sizeof(longLabel) - 1] = '\0';
            XMEMSET(&idKey, 0, sizeof(idKey));
            ExpectIntEQ(wc_InitRsaKey_Label(&idKey, longLabel, HEAP_HINT,
                INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        }
    }
#endif /* WOLF_PRIVATE_KEY_ID */

    /* ---- OAEP RsaPad label mismatch: optLabel==NULL with labelLen>0
     * (rsa.c line ~1322 encrypt, ~1791 decrypt) rejects with BUFFER_E. ---- */
#if !defined(HAVE_FIPS) && !defined(WC_NO_RSA_OAEP) && !defined(NO_SHA256)
    ExpectIntLT(wc_RsaPublicEncrypt_ex(in, inLen, cipher, cipherLen, &key,
        &rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 5), 0);
    /* Decrypt-side RsaUnPad_OAEP optLabel==NULL/labelLen>0 (line ~1791): make a
     * valid OAEP-SHA256 cipher, then decrypt requesting a NULL label with a
     * non-zero label length. */
    {
        byte* outPtr = NULL;
        int oaepLen = wc_RsaPublicEncrypt_ex(in, inLen, cipher, cipherLen, &key,
            &rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0);
        ExpectIntGT(oaepLen, 0);
        if (oaepLen > 0) {
            if (EXPECT_SUCCESS())
                test_rsa_fill_pattern(plain, cipherLen);
            ExpectIntEQ(wc_RsaPrivateDecrypt_ex(cipher, (word32)oaepLen, plain,
                cipherLen, &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
                WC_MGF1SHA256, NULL, 5), WC_NO_ERR_TRACE(BUFFER_E));
        #if !defined(WOLFSSL_NO_MALLOC) && !defined(WOLFSSL_RSA_VERIFY_INLINE)
            ExpectIntEQ(test_rsa_check_pattern(plain, cipherLen), 1);
        #endif
            /* Same unpad error through the inline API. */
            ExpectIntEQ(wc_RsaPrivateDecryptInline_ex(cipher, (word32)oaepLen,
                &outPtr, &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
                WC_MGF1SHA256, NULL, 5), WC_NO_ERR_TRACE(BUFFER_E));
            ExpectNull(outPtr);
        }
    }
#endif

    /* ---- PSS with SHA-512 on a 1024-bit key: exercises the FIPS 186-4
     * 5.5(e) salt-length reduction branch (bits==1024 && hLen==SHA512) in
     * RsaPad_PSS / RsaUnPad_PSS / wc_RsaPSS_CheckPadding (rsa.c ~1530/~1939/
     * ~4524/~4655/~4715). Only reached when TEST_RSA_BITS==1024; harmless
     * (still valid PSS) at 2048. ---- */
#if defined(WC_RSA_PSS) && defined(WOLFSSL_SHA512) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    if (TEST_RSA_BITS == 1024) {
        static const struct {
            enum wc_HashType hash;
            int mgf;
            word32 hashSz;
        } cases[] = {
            { WC_HASH_TYPE_SHA512, WC_MGF1SHA512, WC_SHA512_DIGEST_SIZE },
#ifndef NO_SHA256
            { WC_HASH_TYPE_SHA256, WC_MGF1SHA256, WC_SHA256_DIGEST_SIZE },
#endif
        };
        byte pssHash[WC_SHA512_DIGEST_SIZE];
        byte pssSig[TEST_RSA_BYTES];
        byte pssOut[TEST_RSA_BYTES];
        word32 i;

        XMEMSET(pssHash, 0x2b, sizeof(pssHash));
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            byte* recovered = NULL;
            int sigLen = wc_RsaPSS_Sign(pssHash, cases[i].hashSz, pssSig,
                sizeof(pssSig), cases[i].hash, cases[i].mgf, &key, &rng);

            ExpectIntGT(sigLen, 0);
            if (sigLen > 0) {
                ExpectIntGT(wc_RsaPSS_Verify(pssSig, (word32)sigLen,
                    pssOut, sizeof(pssOut), cases[i].hash, cases[i].mgf,
                    &key), 0);
                ExpectIntGT(wc_RsaPSS_VerifyCheck(pssSig, (word32)sigLen,
                    pssOut, sizeof(pssOut), pssHash, cases[i].hashSz,
                    cases[i].hash, cases[i].mgf, &key), 0);
                ExpectIntGT(wc_RsaPSS_VerifyCheckInline(pssSig, (word32)sigLen,
                    &recovered, pssHash, cases[i].hashSz, cases[i].hash,
                    cases[i].mgf, &key), 0);
                ExpectNotNull(recovered);
            }
        }
    }
#endif /* WC_RSA_PSS && WOLFSSL_SHA512 && !HAVE_FIPS */

    WC_FREE_VAR(in, NULL);
    WC_FREE_VAR(cipher, NULL);
    WC_FREE_VAR(plain, NULL);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaDecisionCoverage */

/*
 * MC/DC wave 2 - feature-oriented positive paths to lift rsa.c MC/DC by
 * exercising OAEP, PSS, and PKCS#1 v1.5 sign/verify across multiple hash
 * algorithms and label/salt configurations using the static client key DER
 * (no runtime key generation).
 */
#if defined(WOLF_CRYPTO_CB) && !defined(WOLF_CRYPTO_CB_FIND) && \
    !defined(WOLF_CRYPTO_CB_ONLY_RSA) && !defined(WOLFSSL_NO_RSA_SW) && \
    !defined(NO_RSA) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(WOLFSSL_NO_RSA_SW_PAD) && \
    !defined(WC_NO_RNG) && !defined(WC_NO_RSA_OAEP) && !defined(NO_SHA256) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    (!defined(WOLFSSL_ASYNC_CRYPT) || !(defined(WOLFSSL_ASYNC_CRYPT_SW) || \
     defined(HAVE_INTEL_QA) || defined(HAVE_CAVIUM)))
#define TEST_RSA_PENDING_CB

typedef struct RsaPendingCbCtx {
    int error; /* returned instead of running the operation when non-zero */
    int depth; /* WC_PENDING_E results before each operation runs */
    int pends; /* WC_PENDING_E results given for the current operation */
} RsaPendingCbCtx;

static int rsa_pending_test_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    RsaPendingCbCtx* dev = (RsaPendingCbCtx*)ctx;
    RsaKey* key;
    int ret;

    if (info->algo_type != WC_ALGO_TYPE_PK || info->pk.type != WC_PK_TYPE_RSA) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
#ifdef WOLF_CRYPTO_CB_RSA_PAD
    if (info->pk.rsa.padding != NULL &&
            info->pk.rsa.padding->pad_type != WC_RSA_NO_PAD) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
#endif
    if (dev->error != 0) {
        return dev->error;
    }
    /* Queue the job, and run it only when called again for it. */
    if (dev->pends < dev->depth) {
        dev->pends++;
        return WC_NO_ERR_TRACE(WC_PENDING_E);
    }
    dev->pends = 0;

    key = info->pk.rsa.key;
    key->devId = INVALID_DEVID;
    ret = wc_RsaFunction(info->pk.rsa.in, info->pk.rsa.inLen,
        info->pk.rsa.out, info->pk.rsa.outLen, info->pk.rsa.type,
        key, info->pk.rsa.rng);
    key->devId = devId;
    return ret;
}
#endif

int test_wc_RsaFeatureCoverage(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    defined(USE_CERT_BUFFERS_2048) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    RsaKey key;
    WC_RNG rng;
    word32 idx = 0;
    byte cipher[256];
    byte plain[256];
    byte sig[256];
    int  cipherLen;
    int  sigLen;
    int  initKey = 0;
    int  initRng = 0;
    static const byte msg[16] = {
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f
    };
    static const byte label[4] = { 0xde, 0xad, 0xbe, 0xef };

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    if (EXPECT_SUCCESS()) initKey = 1;
    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) initRng = 1;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &key,
        sizeof_client_key_der_2048), 0);
#ifdef WC_RSA_BLINDING
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
#endif

#if !defined(WC_NO_RSA_OAEP) && !defined(NO_SHA256)
    /* ---- OAEP-SHA256 round trip with empty label ---- */
    cipherLen = wc_RsaPublicEncrypt_ex(msg, sizeof(msg), cipher,
        sizeof(cipher), &key, &rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
        WC_MGF1SHA256, NULL, 0);
    ExpectIntGT(cipherLen, 0);
    if (cipherLen > 0) {
        int n;
        XMEMSET(plain, 0, sizeof(msg));
        n = wc_RsaPrivateDecrypt_ex(cipher, (word32)cipherLen, plain,
            sizeof(plain), &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
            WC_MGF1SHA256, NULL, 0);
        ExpectIntEQ(n, (int)sizeof(msg));
        if (n == (int)sizeof(msg))
            ExpectBufEQ(plain, msg, sizeof(msg));
    }

    /* ---- OAEP-SHA256 round trip with non-empty label ---- */
    cipherLen = wc_RsaPublicEncrypt_ex(msg, sizeof(msg), cipher,
        sizeof(cipher), &key, &rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
        WC_MGF1SHA256, (byte*)label, sizeof(label));
    ExpectIntGT(cipherLen, 0);
    if (cipherLen > 0) {
        int n = wc_RsaPrivateDecrypt_ex(cipher, (word32)cipherLen, plain,
            sizeof(plain), &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
            WC_MGF1SHA256, (byte*)label, sizeof(label));
        ExpectIntEQ(n, (int)sizeof(msg));
        /* Wrong label must reject. */
        n = wc_RsaPrivateDecrypt_ex(cipher, (word32)cipherLen, plain,
            sizeof(plain), &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
            WC_MGF1SHA256, NULL, 0);
        ExpectIntLT(n, 0);
    }
#endif /* !WC_NO_RSA_OAEP && !NO_SHA256 */

#if !defined(WC_NO_RSA_OAEP) && defined(WOLFSSL_SHA384)
    /* ---- OAEP-SHA384 round trip ---- */
    cipherLen = wc_RsaPublicEncrypt_ex(msg, sizeof(msg), cipher,
        sizeof(cipher), &key, &rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA384,
        WC_MGF1SHA384, NULL, 0);
    ExpectIntGT(cipherLen, 0);
    if (cipherLen > 0) {
        int n = wc_RsaPrivateDecrypt_ex(cipher, (word32)cipherLen, plain,
            sizeof(plain), &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA384,
            WC_MGF1SHA384, NULL, 0);
        ExpectIntEQ(n, (int)sizeof(msg));
    }
#endif /* !WC_NO_RSA_OAEP && WOLFSSL_SHA384 */

    /* ---- PKCS#1 v1.5 raw encrypt/decrypt round trip ---- */
    cipherLen = wc_RsaPublicEncrypt(msg, sizeof(msg), cipher, sizeof(cipher),
        &key, &rng);
    ExpectIntGT(cipherLen, 0);
    if (cipherLen > 0) {
        int n = wc_RsaPrivateDecrypt(cipher, (word32)cipherLen, plain,
            sizeof(plain), &key);
        ExpectIntEQ(n, (int)sizeof(msg));
        if (n == (int)sizeof(msg))
            ExpectBufEQ(plain, msg, sizeof(msg));
    }

    /* ---- PKCS#1 v1.5 sign / verify ---- */
    sigLen = wc_RsaSSL_Sign(msg, sizeof(msg), sig, sizeof(sig), &key, &rng);
    ExpectIntGT(sigLen, 0);
    if (sigLen > 0) {
        int n = wc_RsaSSL_Verify(sig, (word32)sigLen, plain, sizeof(plain),
            &key);
        ExpectIntEQ(n, (int)sizeof(msg));
        if (n == (int)sizeof(msg))
            ExpectBufEQ(plain, msg, sizeof(msg));
    }
    /* Tampered signature must be rejected. */
    if (sigLen > 0) {
        sig[0] ^= 0x01;
        ExpectIntLT(wc_RsaSSL_Verify(sig, (word32)sigLen, plain, sizeof(plain),
            &key), 0);
        sig[0] ^= 0x01;
    }

#if defined(WC_RSA_PSS) && !defined(NO_SHA256)
    /* ---- PSS-SHA256 sign / verify with default salt length ----
     * PSS expects a hash-sized input, not arbitrary plaintext. */
    {
        byte hash256[WC_SHA256_DIGEST_SIZE];
        ExpectIntEQ(wc_Sha256Hash(msg, sizeof(msg), hash256), 0);

        sigLen = wc_RsaPSS_Sign(hash256, sizeof(hash256), sig, sizeof(sig),
            WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key, &rng);
        ExpectIntGT(sigLen, 0);
        if (sigLen > 0) {
            ExpectIntGT(wc_RsaPSS_Verify(sig, (word32)sigLen, plain,
                sizeof(plain), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key), 0);
        }

        /* ---- PSS-SHA256 sign / verify with explicit salt length ---- */
        sigLen = wc_RsaPSS_Sign_ex(hash256, sizeof(hash256), sig, sizeof(sig),
            WC_HASH_TYPE_SHA256, WC_MGF1SHA256, /* saltLen */ 16, &key, &rng);
        ExpectIntGT(sigLen, 0);
        if (sigLen > 0) {
            ExpectIntGT(wc_RsaPSS_Verify_ex(sig, (word32)sigLen, plain,
                sizeof(plain), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, 16, &key),
                0);
        }
    }
#endif /* WC_RSA_PSS && !NO_SHA256 */

#if defined(WC_RSA_PSS) && defined(WOLFSSL_SHA384)
    /* ---- PSS-SHA384 sign / verify ---- */
    {
        byte hash384[WC_SHA384_DIGEST_SIZE];
        ExpectIntEQ(wc_Sha384Hash(msg, sizeof(msg), hash384), 0);

        sigLen = wc_RsaPSS_Sign(hash384, sizeof(hash384), sig, sizeof(sig),
            WC_HASH_TYPE_SHA384, WC_MGF1SHA384, &key, &rng);
        ExpectIntGT(sigLen, 0);
        if (sigLen > 0) {
            ExpectIntGT(wc_RsaPSS_Verify(sig, (word32)sigLen, plain,
                sizeof(plain), WC_HASH_TYPE_SHA384, WC_MGF1SHA384, &key), 0);
        }
    }
#endif /* WC_RSA_PSS && WOLFSSL_SHA384 */

    /* ---- wc_CheckRsaKey: exercise consistency checks on a good key ---- */
    #ifdef WOLFSSL_RSA_KEY_CHECK
    ExpectIntEQ(wc_CheckRsaKey(&key), 0);
    #endif

    /* ---- wc_InitRsaKey_Id / wc_InitRsaKey_Label: positive path ---- */
    #ifdef WOLF_PRIVATE_KEY_ID
    {
        RsaKey tmpKey;
        static const byte idBuf[4] = { 0x01, 0x02, 0x03, 0x04 };
        XMEMSET(&tmpKey, 0, sizeof(tmpKey));
        ExpectIntEQ(wc_InitRsaKey_Id(&tmpKey, (byte*)idBuf, sizeof(idBuf),
            HEAP_HINT, INVALID_DEVID), 0);
        DoExpectIntEQ(wc_FreeRsaKey(&tmpKey), 0);
    }
    {
        RsaKey tmpKey;
        XMEMSET(&tmpKey, 0, sizeof(tmpKey));
        ExpectIntEQ(wc_InitRsaKey_Label(&tmpKey, "test-label", HEAP_HINT,
            INVALID_DEVID), 0);
        DoExpectIntEQ(wc_FreeRsaKey(&tmpKey), 0);
    }
    #endif /* WOLF_PRIVATE_KEY_ID */

    /* ---- wc_RsaKeyToPublicDer_ex: with and without algorithm header ---- */
    #ifdef WOLFSSL_KEY_GEN
    {
        byte pubDer[512];
        ExpectIntGT(wc_RsaKeyToPublicDer_ex(&key, pubDer, sizeof(pubDer), 1),
            0);
        ExpectIntGT(wc_RsaKeyToPublicDer_ex(&key, pubDer, sizeof(pubDer), 0),
            0);
    }
    #endif

    /* ---- wc_RsaEncryptSize / wc_RsaFlattenPublicKey positive path ---- */
    ExpectIntGT(wc_RsaEncryptSize(&key), 0);
    {
        byte n[256];
        byte e[8];
        word32 nSz = sizeof(n);
        word32 eSz = sizeof(e);
        ExpectIntEQ(wc_RsaFlattenPublicKey(&key, e, &eSz, n, &nSz), 0);
        ExpectIntGT(nSz, 0);
        ExpectIntGT(eSz, 0);
    }

    /* ---- WC_RSA_NO_PADDING raw round trip: drives the no-padding pad/unpad
     * branches (RsaPad/RsaUnPad WC_RSA_NO_PAD, rsa.c ~1731/~2150) via the
     * wc_RsaDirect API. Input is exactly the modulus byte length with a zero
     * leading byte so the integer stays below the modulus. ---- */
#ifdef WC_RSA_NO_PADDING
    {
        byte rawIn[256];
        byte rawEnc[256];
        byte rawDec[256];
        word32 rawEncSz;
        word32 rawDecSz;
        int keySz = wc_RsaEncryptSize(&key);
        if (keySz > 0 && keySz <= (int)sizeof(rawIn)) {
            XMEMSET(rawIn, 0, sizeof(rawIn));
            XMEMSET(rawIn + 1, 0x42, (size_t)keySz - 1);
            rawEncSz = (word32)keySz;
            ExpectIntGT(wc_RsaDirect(rawIn, (word32)keySz, rawEnc, &rawEncSz,
                &key, RSA_PUBLIC_ENCRYPT, &rng), 0);
            rawDecSz = (word32)keySz;
            ExpectIntGT(wc_RsaDirect(rawEnc, rawEncSz, rawDec, &rawDecSz, &key,
                RSA_PRIVATE_DECRYPT, &rng), 0);
            ExpectBufEQ(rawDec, rawIn, (word32)keySz);
        }
    }
#endif /* WC_RSA_NO_PADDING */

#ifdef TEST_RSA_PENDING_CB
    if (EXPECT_SUCCESS()) {
        int savedDevId = key.devId;
        RsaPendingCbCtx dev;
        const int pendingDevId = 0x52534150;
        static const byte zeros[sizeof(cipher)] = {0};

        XMEMSET(&dev, 0, sizeof(dev));
        dev.error = WC_NO_ERR_TRACE(WC_HW_E);
        ExpectIntEQ(wc_CryptoCb_RegisterDevice(pendingDevId,
            rsa_pending_test_cb, &dev), 0);
        if (EXPECT_SUCCESS()) {
            key.devId = pendingDevId;
            ExpectIntEQ(wc_RsaPublicEncrypt_ex(msg, sizeof(msg), cipher,
                sizeof(cipher), &key, &rng, WC_RSA_OAEP_PAD,
                WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0), dev.error);
            ExpectBufEQ(cipher, zeros, sizeof(cipher));
            ExpectIntEQ(wc_RsaPublicEncrypt(msg, sizeof(msg), cipher,
                sizeof(cipher), &key, &rng), dev.error);

#ifdef WC_RSA_NONBLOCK
            /* A would-block callback must preserve the padded input for retry. */
            dev.error = FP_WOULDBLOCK;
            ExpectIntEQ(wc_RsaPublicEncrypt_ex(msg, sizeof(msg), cipher,
                sizeof(cipher), &key, &rng, WC_RSA_OAEP_PAD,
                WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0), FP_WOULDBLOCK);
            ExpectIntNE(XMEMCMP(cipher, zeros, sizeof(cipher)), 0);
#endif
            dev.error = 0;
            dev.depth = 1;
            ExpectIntEQ(wc_RsaPublicEncrypt_ex(msg, sizeof(msg), cipher,
                sizeof(cipher), &key, &rng, WC_RSA_OAEP_PAD,
                WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0),
                WC_NO_ERR_TRACE(WC_PENDING_E));
            ExpectIntEQ(wc_RsaPublicEncrypt_ex(msg, sizeof(msg), cipher,
                sizeof(cipher), &key, &rng, WC_RSA_OAEP_PAD,
                WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0), sizeof(cipher));
            ExpectIntEQ(wc_RsaPrivateDecrypt_ex(cipher, sizeof(cipher), plain,
                sizeof(plain), &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
                WC_MGF1SHA256, NULL, 0), WC_NO_ERR_TRACE(WC_PENDING_E));
            ExpectIntEQ(wc_RsaPrivateDecrypt_ex(cipher, sizeof(cipher), plain,
                sizeof(plain), &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
                WC_MGF1SHA256, NULL, 0), sizeof(msg));
            ExpectBufEQ(plain, msg, sizeof(msg));
#if defined(WC_RSA_NO_PADDING)
            {
                word32 outSz = sizeof(cipher);
                XMEMSET(sig, 0, sizeof(sig));
                sig[sizeof(sig) - 1] = 2;
                ExpectIntEQ(wc_RsaDirect(sig, sizeof(sig), cipher, &outSz,
                    &key, RSA_PUBLIC_ENCRYPT, &rng),
                    WC_NO_ERR_TRACE(WC_PENDING_E));
                ExpectIntEQ(wc_RsaDirect(sig, sizeof(sig), cipher, &outSz,
                    &key, RSA_PUBLIC_ENCRYPT, &rng), sizeof(cipher));
            }
#endif
            key.devId = savedDevId;
            wc_CryptoCb_UnRegisterDevice(pendingDevId);
        }
    }
#endif

#if defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_ASYNC_ENABLE_RSA) && \
    !defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    !defined(WOLFSSL_NO_RSA_SW) && !defined(WC_NO_RNG)
    if (EXPECT_SUCCESS()) {
        word32 syncLen = sizeof(sig);
        word32 asyncLen = sizeof(cipher);
        int ret;

        ExpectIntEQ(wc_RsaFunction(msg, sizeof(msg), sig, &syncLen,
            RSA_PUBLIC_ENCRYPT, &key, &rng), 0);

        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(wc_FreeRsaKey(&key), 0);
            initKey = 0;
        }
        ExpectIntEQ(wc_InitRsaKey_ex(&key, HEAP_HINT, 0), 0);
        if (EXPECT_SUCCESS()) initKey = 1;

        /* An async key without a modulus must fail before queuing work. */
        ExpectIntEQ(wc_RsaFunction(msg, sizeof(msg), cipher, &asyncLen,
            RSA_PUBLIC_ENCRYPT, &key, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        asyncLen = sizeof(cipher);
        idx = 0;
        ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &key,
            sizeof_client_key_der_2048), 0);

        if (EXPECT_SUCCESS()) {
            ret = wc_RsaFunction(msg, sizeof(msg), cipher, &asyncLen,
                RSA_PUBLIC_ENCRYPT, &key, &rng);
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_PENDING_E));
            ExpectIntEQ(wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE), 0);
            ExpectIntEQ(asyncLen, syncLen);
            ExpectBufEQ(cipher, sig, sizeof(sig));
        }
    }
#endif

    if (initKey) DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    if (initRng) DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_RsaFeatureCoverage */

#define TEST_RSA_PENDING_MAX_CALLS 8

#ifdef TEST_RSA_PENDING_CB
static int test_rsa_pending_verify(const byte* in, word32 inLen, byte* out,
    word32 outLen, RsaKey* key)
{
    int ret;
    int calls = 0;

    do {
        ret = wc_RsaSSL_Verify(in, inLen, out, outLen, key);
    } while (ret == WC_NO_ERR_TRACE(WC_PENDING_E) &&
             ++calls < TEST_RSA_PENDING_MAX_CALLS);

    return ret;
}

static int test_rsa_pending_encrypt(const byte* in, word32 inLen, byte* out,
    word32 outLen, RsaKey* key, WC_RNG* rng)
{
    int ret;
    int calls = 0;

    do {
        ret = wc_RsaPublicEncrypt(in, inLen, out, outLen, key, rng);
    } while (ret == WC_NO_ERR_TRACE(WC_PENDING_E) &&
             ++calls < TEST_RSA_PENDING_MAX_CALLS);

    return ret;
}
#endif

/* An RSA operation that a crypto callback pends must reach the callback again
 * and return its result. */
int test_wc_RsaPending_CryptoCbReinvoke(void)
{
    EXPECT_DECLS;
#ifdef TEST_RSA_PENDING_CB
    RsaKey key;
    WC_RNG rng;
    RsaPendingCbCtx dev;
    word32 idx = 0;
    byte block[256];
    byte sig[256];
    byte cipher[256];
    byte out[256];
    int depth;
    int initKey = 0;
    int initRng = 0;
    int registered = 0;
    const int devId = 0x52535052;
    static const byte digest[32] = {
        0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37,
        0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,
        0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,
        0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f
    };

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&dev, 0, sizeof(dev));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) initRng = 1;
    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    if (EXPECT_SUCCESS()) initKey = 1;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &key,
        sizeof_client_key_der_2048), 0);
#ifdef WC_RSA_BLINDING
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
#endif

    ExpectIntEQ(wc_RsaSSL_Sign(digest, sizeof(digest), sig, sizeof(sig), &key,
        &rng), sizeof(sig));
    ExpectIntEQ(wc_RsaPad_ex(digest, sizeof(digest), block, sizeof(block),
        RSA_BLOCK_TYPE_1, &rng, WC_RSA_PKCSV15_PAD, WC_HASH_TYPE_NONE,
        WC_MGF1NONE, NULL, 0, 0, 2048, HEAP_HINT), 0);

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId, rsa_pending_test_cb, &dev),
        0);
    if (EXPECT_SUCCESS()) registered = 1;

    for (depth = 1; depth <= 2 && EXPECT_SUCCESS(); depth++) {
        dev.depth = depth;
        key.devId = devId;

        ExpectIntLT(test_rsa_pending_verify(block, sizeof(block), out,
            sizeof(out), &key), 0);

        XMEMSET(out, 0, sizeof(out));
        ExpectIntEQ(test_rsa_pending_verify(sig, sizeof(sig), out,
            sizeof(out), &key), sizeof(digest));
        ExpectBufEQ(out, digest, sizeof(digest));

        ExpectIntEQ(test_rsa_pending_encrypt(digest, sizeof(digest), cipher,
            sizeof(cipher), &key, &rng), sizeof(cipher));
        /* Decrypt in software to check the ciphertext is real. */
        key.devId = INVALID_DEVID;
        XMEMSET(out, 0, sizeof(out));
        ExpectIntEQ(wc_RsaPrivateDecrypt(cipher, sizeof(cipher), out,
            sizeof(out), &key), sizeof(digest));
        ExpectBufEQ(out, digest, sizeof(digest));
    }

    if (registered)
        wc_CryptoCb_UnRegisterDevice(devId);
    if (initKey) DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    if (initRng) DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/* Test that wc_RsaPSS_VerifyCheck() routes RSA-PSS verification through a
 * registered crypto callback (CryptoCb) device. */
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_RSA_PAD) && \
    defined(WC_RSA_PSS) && !defined(NO_RSA) && !defined(WC_NO_RNG) && \
    defined(WOLFSSL_KEY_GEN) && !defined(NO_SHA256)
/* Spy device: on RSA-PSS verify counts the request, verifies in software and
 * reports via res; declines other pk types so sign / keygen run in software. */
static int rsa_pss_test_crypto_cb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    int* pssVerifySeen = (int*)ctx;

    (void)devIdArg;

    if (info == NULL) {
        return BAD_FUNC_ARG;
    }

    if (info->algo_type == WC_ALGO_TYPE_PK &&
            info->pk.type == WC_PK_TYPE_RSA_PSS_VERIFY) {
        RsaKey* key = info->pk.rsa_pss_verify.key;
        int save;
        int v;
        byte* outbuf;
        word32 outbufSz = 512;

        outbuf = (byte*)XMALLOC(outbufSz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        if (outbuf == NULL) {
            return MEMORY_E;
        }

        if (pssVerifySeen != NULL) {
            (*pssVerifySeen)++;
        }

        save = key->devId;
        key->devId = INVALID_DEVID;
        v = wc_RsaPSS_VerifyCheck(
                info->pk.rsa_pss_verify.sig, info->pk.rsa_pss_verify.sigSz,
                outbuf, outbufSz,
                info->pk.rsa_pss_verify.digest, info->pk.rsa_pss_verify.digestSz,
                info->pk.rsa_pss_verify.hash, info->pk.rsa_pss_verify.mgf,
                key);
        key->devId = save;

        XFREE(outbuf, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);

        /* Only a pass or fail sets res. A real error such as MEMORY_E is
         * returned as-is, so it is not mistaken for a bad signature. */
        if (v > 0) {
            if (info->pk.rsa_pss_verify.res != NULL)
                *info->pk.rsa_pss_verify.res = 1;
            return 0;
        }
        if (v == WC_NO_ERR_TRACE(BAD_PADDING_E) ||
                v == WC_NO_ERR_TRACE(SIG_VERIFY_E)) {
            if (info->pk.rsa_pss_verify.res != NULL)
                *info->pk.rsa_pss_verify.res = 0;
            return 0;
        }
        return v;
    }

    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

int test_wc_CryptoCb_RsaPssVerify(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_RSA_PAD) && \
    defined(WC_RSA_PSS) && !defined(NO_RSA) && !defined(WC_NO_RNG) && \
    defined(WOLFSSL_KEY_GEN) && !defined(NO_SHA256)
    int    devId = 4470;
    int    pssVerifySeen = 0;
    WC_RNG rng;
    byte   digest[WC_SHA256_DIGEST_SIZE];
    word32 sigLen = 0;
    int    sigSz = 0;
    int    r;
    WC_DECLARE_VAR(key, RsaKey, 1, HEAP_HINT);
    WC_DECLARE_VAR(sig, byte, 512, HEAP_HINT);
    WC_DECLARE_VAR(rec, byte, 512, HEAP_HINT);

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(digest, 0x2b, sizeof(digest));

    WC_ALLOC_VAR(key, RsaKey, 1, HEAP_HINT);
    WC_ALLOC_VAR(sig, byte, 512, HEAP_HINT);
    WC_ALLOC_VAR(rec, byte, 512, HEAP_HINT);
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(key);
    ExpectNotNull(sig);
    ExpectNotNull(rec);
#endif
    if (WC_VAR_OK(sig)) {
        XMEMSET(sig, 0, 512);
    }
    if (WC_VAR_OK(rec)) {
        XMEMSET(rec, 0, 512);
    }

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId, rsa_pss_test_crypto_cb,
                                           &pssVerifySeen), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_InitRsaKey_ex(key, HEAP_HINT, devId), 0);
    ExpectIntEQ(wc_MakeRsaKey(key, 2048, WC_RSA_EXPONENT, &rng), 0);
    ExpectIntEQ(wc_RsaSetRNG(key, &rng), 0);

    /* PSS sign runs in software (device declines). */
    ExpectIntGT(sigSz = wc_RsaPSS_Sign(digest,
        (word32)sizeof(digest), sig, 512, WC_HASH_TYPE_SHA256, WC_MGF1SHA256,
        key, &rng), 0);
    if (sigSz > 0) {
        sigLen = (word32)sigSz;
    }

    /* Positive: verify routes through the device and succeeds. */
    pssVerifySeen = 0;
    ExpectIntGT(r = wc_RsaPSS_VerifyCheck(sig, sigLen, rec, 512, digest,
        (word32)sizeof(digest), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, key), 0);
    ExpectIntGE(pssVerifySeen, 1);

    /* Positive: the inline variant also routes through the device; *out is NULL
     * on that path.  Use a copy of the sig since inline 'in' is reused as out. */
    if (EXPECT_SUCCESS() && WC_VAR_OK(sig) && WC_VAR_OK(rec)) {
        byte* inlineOut = rec; /* non-NULL sentinel, must be cleared to NULL */
        XMEMCPY(rec, sig, sigLen);
        pssVerifySeen = 0;
        ExpectIntGT(wc_RsaPSS_VerifyCheckInline(rec, sigLen, &inlineOut, digest,
            (word32)sizeof(digest), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, key), 0);
        ExpectIntGE(pssVerifySeen, 1);
        ExpectNull(inlineOut);
    }

    /* Negative: corrupt the signature; the device sets res=0 so VerifyCheck
     * returns SIG_VERIFY_E (<= 0). */
    if (WC_VAR_OK(sig)) {
        sig[0] ^= 0xFF;
    }
    pssVerifySeen = 0;
    ExpectIntLE(wc_RsaPSS_VerifyCheck(sig, sigLen, rec, 512, digest,
        (word32)sizeof(digest), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, key), 0);
    ExpectIntGE(pssVerifySeen, 1);

    DoExpectIntEQ(wc_FreeRsaKey(key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_CryptoCb_UnRegisterDevice(devId);

    WC_FREE_VAR(rec, HEAP_HINT);
    WC_FREE_VAR(sig, HEAP_HINT);
    WC_FREE_VAR(key, HEAP_HINT);
#endif
    return EXPECT_RESULT();
} /* END test_wc_CryptoCb_RsaPssVerify */

/* Test that a crypto callback device which returns recovered PSS data is
 * reported to the caller, and that an over-claimed length is ignored. */
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_RSA_PAD) && \
    defined(WC_RSA_PSS) && !defined(NO_RSA) && !defined(WC_NO_RNG) && \
    defined(WOLFSSL_KEY_GEN) && !defined(NO_SHA256)

#define PSS_CB_RECOVER   0
#define PSS_CB_OVERCLAIM 1
#define PSS_CB_VERDICT   2

typedef struct {
    int seen;
    int mode;
} rsaPssRecoverCtx;

/* Spy device that verifies in software and can return recovered data,
 * over-claim its length, or return just a verdict. */
static int rsa_pss_recover_crypto_cb(int devIdArg, wc_CryptoInfo* info,
    void* ctx)
{
    rsaPssRecoverCtx* c = (rsaPssRecoverCtx*)ctx;

    (void)devIdArg;

    if (info == NULL || c == NULL) {
        return BAD_FUNC_ARG;
    }

    if (info->algo_type == WC_ALGO_TYPE_PK &&
            info->pk.type == WC_PK_TYPE_RSA_PSS_VERIFY) {
        RsaKey* key = info->pk.rsa_pss_verify.key;
        int     save;
        int     v;
        byte*   outbuf;
        word32  outbufSz = 512;

        outbuf = (byte*)XMALLOC(outbufSz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        if (outbuf == NULL) {
            return MEMORY_E;
        }

        c->seen++;

        save = key->devId;
        key->devId = INVALID_DEVID;
        v = wc_RsaPSS_VerifyCheck(
                info->pk.rsa_pss_verify.sig, info->pk.rsa_pss_verify.sigSz,
                outbuf, outbufSz,
                info->pk.rsa_pss_verify.digest,
                info->pk.rsa_pss_verify.digestSz,
                info->pk.rsa_pss_verify.hash, info->pk.rsa_pss_verify.mgf,
                key);
        key->devId = save;

        if (v > 0) {
            if (info->pk.rsa_pss_verify.res != NULL) {
                *info->pk.rsa_pss_verify.res = 1;
            }
            if (c->mode == PSS_CB_RECOVER) {
                if ((info->pk.rsa_pss_verify.out != NULL) &&
                        ((word32)v <= info->pk.rsa_pss_verify.outSz)) {
                    XMEMCPY(info->pk.rsa_pss_verify.out, outbuf, (word32)v);
                    if (info->pk.rsa_pss_verify.outLen != NULL) {
                        *info->pk.rsa_pss_verify.outLen = (word32)v;
                    }
                }
            }
            else if (c->mode == PSS_CB_OVERCLAIM) {
                /* Claim more than the buffer holds; must be ignored. */
                if (info->pk.rsa_pss_verify.outLen != NULL) {
                    *info->pk.rsa_pss_verify.outLen =
                        info->pk.rsa_pss_verify.outSz + 1;
                }
            }
            XFREE(outbuf, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
            return 0;
        }

        XFREE(outbuf, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        if (v == WC_NO_ERR_TRACE(BAD_PADDING_E) ||
                v == WC_NO_ERR_TRACE(SIG_VERIFY_E)) {
            if (info->pk.rsa_pss_verify.res != NULL) {
                *info->pk.rsa_pss_verify.res = 0;
            }
            return 0;
        }
        return v;
    }

    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

int test_wc_CryptoCb_RsaPssVerifyRecover(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_RSA_PAD) && \
    defined(WC_RSA_PSS) && !defined(NO_RSA) && !defined(WC_NO_RNG) && \
    defined(WOLFSSL_KEY_GEN) && !defined(NO_SHA256)
    int    devId = 4471;
    rsaPssRecoverCtx cbCtx;
    WC_RNG rng;
    byte   digest[WC_SHA256_DIGEST_SIZE];
    word32 sigLen = 0;
    int    sigSz = 0;
    int    swRet = 0;
    int    i;
    int    allZero;
    WC_DECLARE_VAR(key, RsaKey, 1, HEAP_HINT);
    WC_DECLARE_VAR(sig, byte, 512, HEAP_HINT);
    WC_DECLARE_VAR(rec, byte, 512, HEAP_HINT);
    WC_DECLARE_VAR(swRec, byte, 512, HEAP_HINT);

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&cbCtx, 0, sizeof(cbCtx));
    XMEMSET(digest, 0x3c, sizeof(digest));

    WC_ALLOC_VAR(key, RsaKey, 1, HEAP_HINT);
    WC_ALLOC_VAR(sig, byte, 512, HEAP_HINT);
    WC_ALLOC_VAR(rec, byte, 512, HEAP_HINT);
    WC_ALLOC_VAR(swRec, byte, 512, HEAP_HINT);
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(key);
    ExpectNotNull(sig);
    ExpectNotNull(rec);
    ExpectNotNull(swRec);
#endif
    if (WC_VAR_OK(sig)) {
        XMEMSET(sig, 0, 512);
    }
    if (WC_VAR_OK(rec)) {
        XMEMSET(rec, 0, 512);
    }
    if (WC_VAR_OK(swRec)) {
        XMEMSET(swRec, 0, 512);
    }

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_InitRsaKey_ex(key, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_MakeRsaKey(key, 2048, WC_RSA_EXPONENT, &rng), 0);
    ExpectIntEQ(wc_RsaSetRNG(key, &rng), 0);

    ExpectIntGT(sigSz = wc_RsaPSS_Sign(digest, (word32)sizeof(digest), sig,
        512, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, key, &rng), 0);
    if (sigSz > 0) {
        sigLen = (word32)sigSz;
    }

    /* Software baseline: no device registered on the key yet. */
    ExpectIntGT(swRet = wc_RsaPSS_VerifyCheck(sig, sigLen, swRec, 512, digest,
        (word32)sizeof(digest), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, key), 0);

    /* Device that recovers: same return as software, same bytes in out. */
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId, rsa_pss_recover_crypto_cb,
        &cbCtx), 0);
    if (EXPECT_SUCCESS()) {
        key->devId = devId;
        cbCtx.mode = PSS_CB_RECOVER;
        cbCtx.seen = 0;
        XMEMSET(rec, 0, 512);
        ExpectIntEQ(wc_RsaPSS_VerifyCheck(sig, sigLen, rec, 512, digest,
            (word32)sizeof(digest), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, key),
            swRet);
        ExpectIntGE(cbCtx.seen, 1);
        ExpectIntEQ(XMEMCMP(rec, swRec, (word32)swRet), 0);
    }

    /* Device that over-claims the length: treated as verdict only, so out is
     * zeroed and the return is still the software length. */
    if (EXPECT_SUCCESS()) {
        cbCtx.mode = PSS_CB_OVERCLAIM;
        cbCtx.seen = 0;
        XMEMSET(rec, 0xA5, 512);
        ExpectIntEQ(wc_RsaPSS_VerifyCheck(sig, sigLen, rec, 512, digest,
            (word32)sizeof(digest), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, key),
            swRet);
        ExpectIntGE(cbCtx.seen, 1);
        allZero = 1;
        if (WC_VAR_OK(rec)) {
            for (i = 0; i < swRet; i++) {
                if (rec[i] != 0) {
                    allZero = 0;
                    break;
                }
            }
        }
        ExpectIntEQ(allZero, 1);
    }

    /* Inline variant with a recovering device: *out points into in. */
    if (EXPECT_SUCCESS() && WC_VAR_OK(sig) && WC_VAR_OK(rec)) {
        byte* inlineOut = NULL;

        cbCtx.mode = PSS_CB_RECOVER;
        cbCtx.seen = 0;
        XMEMCPY(rec, sig, sigLen);
        ExpectIntEQ(wc_RsaPSS_VerifyCheckInline(rec, sigLen, &inlineOut, digest,
            (word32)sizeof(digest), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, key),
            swRet);
        ExpectIntGE(cbCtx.seen, 1);
        ExpectPtrEq(inlineOut, rec);
        ExpectIntEQ(XMEMCMP(rec, swRec, (word32)swRet), 0);
    }

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (EXPECT_SUCCESS()) {
        byte* inlineOut = rec;

        /* A caller can ask only for the verification result. */
        cbCtx.mode = PSS_CB_VERDICT;
        XMEMCPY(rec, sig, sigLen);
        ExpectIntEQ(wc_RsaPSS_VerifyCheckInline(rec, sigLen, NULL, digest,
            sizeof(digest), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, key), swRet);
        ExpectIntEQ(wc_RsaPSS_VerifyCheck(sig, sigLen, NULL, 512, digest,
            sizeof(digest), WC_HASH_TYPE_SHA256, WC_MGF1SHA256, key), swRet);

        /* A verification failure leaves the caller's output pointer alone. */
        XMEMCPY(rec, sig, sigLen);
        rec[0] ^= 0xff;
        ExpectIntLT(wc_RsaPSS_VerifyCheckInline(rec, sigLen, &inlineOut,
            digest, sizeof(digest), WC_HASH_TYPE_SHA256, WC_MGF1SHA256,
            key), 0);
        ExpectPtrEq(inlineOut, rec);
    }
#endif

    if (WC_VAR_OK(key)) {
        key->devId = INVALID_DEVID;
    }
    DoExpectIntEQ(wc_FreeRsaKey(key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_CryptoCb_UnRegisterDevice(devId);

    WC_FREE_VAR(swRec, HEAP_HINT);
    WC_FREE_VAR(rec, HEAP_HINT);
    WC_FREE_VAR(sig, HEAP_HINT);
    WC_FREE_VAR(key, HEAP_HINT);
#endif
    return EXPECT_RESULT();
} /* END test_wc_CryptoCb_RsaPssVerifyRecover */

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    defined(WC_CRYPTOCB_KEYGEN_ID_CHECK) && !defined(WC_NO_RNG) && \
    !defined(WOLF_CRYPTO_CB_ONLY_RSA) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    (!defined(WOLFSSL_SE050) || defined(WOLFSSL_SE050_NO_RSA) || \
     defined(WOLFSSL_SE050_ONLY_KEY_ID)) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int rsa_keygen_decline_cb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    (void)devIdArg;
    (void)info;
    (void)ctx;
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/*
 * Testing wc_MakeRsaKey() on an id or label key whose device declines keygen.
 */
int test_wc_MakeRsaKey_id_dev(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && \
    defined(WC_CRYPTOCB_KEYGEN_ID_CHECK) && !defined(WC_NO_RNG) && \
    !defined(WOLF_CRYPTO_CB_ONLY_RSA) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    (!defined(WOLFSSL_SE050) || defined(WOLFSSL_SE050_NO_RSA) || \
     defined(WOLFSSL_SE050_ONLY_KEY_ID)) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    int devId = 2402;
    int ret;
    RsaKey key;
    WC_RNG rng;
    byte id[] = { 0x01, 0x02, 0x03, 0x04 };

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId, rsa_keygen_decline_cb, NULL),
        0);

    ExpectIntEQ(wc_InitRsaKey_Id(&key, id, (int)sizeof(id), NULL, devId), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, TEST_RSA_BITS, WC_RSA_EXPONENT, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);

    ExpectIntEQ(wc_InitRsaKey_Label(&key, "dev-key", NULL, devId), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, TEST_RSA_BITS, WC_RSA_EXPONENT, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);

    /* Without a registered device the key stays in software. */
    ExpectIntEQ(wc_InitRsaKey_Id(&key, id, (int)sizeof(id), NULL, devId + 100),
        0);
    ret = wc_MakeRsaKey(&key, TEST_RSA_BITS, WC_RSA_EXPONENT, &rng);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);

    ExpectIntEQ(wc_InitRsaKey_ex(&key, NULL, devId), 0);
    ret = wc_MakeRsaKey(&key, TEST_RSA_BITS, WC_RSA_EXPONENT, &rng);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);

    wc_CryptoCb_UnRegisterDevice(devId);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && defined(WOLF_CRYPTO_CB) && \
    !defined(WC_NO_RNG) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    (!defined(WOLFSSL_SE050) || defined(WOLFSSL_SE050_NO_RSA) || \
     defined(WOLFSSL_SE050_ONLY_KEY_ID)) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    (RSA_MIN_SIZE <= 2056) && (RSA_MAX_SIZE >= 2056)
/* Record the size of an RSA key generation request and claim it is done. */
static int rsa_keygen_size_cb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    (void)devIdArg;
    if (info->algo_type == WC_ALGO_TYPE_PK &&
            info->pk.type == WC_PK_TYPE_RSA_KEYGEN) {
        *(int*)ctx = info->pk.rsakg.size;
        return 0;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/*
 * The multiple-of-16 size rule is a limit of software key generation only:
 * a crypto callback must still be offered other sizes.
 */
int test_wc_MakeRsaKey_dev_size(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && defined(WOLF_CRYPTO_CB) && \
    !defined(WC_NO_RNG) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    (!defined(WOLFSSL_SE050) || defined(WOLFSSL_SE050_NO_RSA) || \
     defined(WOLFSSL_SE050_ONLY_KEY_ID)) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    (RSA_MIN_SIZE <= 2056) && (RSA_MAX_SIZE >= 2056)
    int devId = 2403;
    int seenSize = 0;
    RsaKey key;
    WC_RNG rng;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId, rsa_keygen_size_cb,
        &seenSize), 0);

    ExpectIntEQ(wc_InitRsaKey_ex(&key, NULL, devId), 0);
    ExpectIntEQ(wc_MakeRsaKey(&key, 2056, WC_RSA_EXPONENT, &rng), 0);
    ExpectIntEQ(seenSize, 2056);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);

    wc_CryptoCb_UnRegisterDevice(devId);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}


#if defined(WOLF_CRYPTO_CB) && !defined(NO_RSA) && \
    !defined(WC_NO_RSA_OAEP) && !defined(WOLFSSL_NO_RSA_SW_PAD) && \
    defined(WOLFSSL_KEY_GEN) && !defined(WC_NO_RNG) && !defined(NO_SHA256) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    !defined(HAVE_FIPS)
/* Fail RSAEP only after software OAEP has placed EM in the output buffer. */
static int rsa_oaep_fail_cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;
    if (info->algo_type == WC_ALGO_TYPE_PK &&
            info->pk.type == WC_PK_TYPE_RSA &&
            info->pk.rsa.type == RSA_PUBLIC_ENCRYPT) {
        (*(int*)ctx)++;
        return WC_HW_E;
    }
    return CRYPTOCB_UNAVAILABLE;
}
#endif

int test_wc_RsaOaep_EncryptFailureWipe(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN) && !defined(WC_NO_RNG) && \
    !defined(WC_NO_RSA_OAEP) && !defined(WOLFSSL_NO_RSA_SW_PAD) && \
    !defined(NO_SHA256) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    RsaKey key;
    WC_RNG rng;
    byte out[TEST_RSA_BYTES + 8];
    const byte msg[16] = {1};
    int i;
#ifdef WOLF_CRYPTO_CB
    int calls = 0;
    int registered = 0;
    const int devId = 23;
#endif

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(MAKE_RSA_KEY(&key, TEST_RSA_BITS, WC_RSA_EXPONENT, &rng), 0);
    XMEMSET(out, 0xa5, sizeof(out));
    /* Invalid MGF fails after the message has been copied into DB. */
    ExpectIntLT(wc_RsaPublicEncrypt_ex(msg, sizeof(msg), out, sizeof(out),
        &key, &rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, -1, NULL, 0), 0);
    for (i = 0; i < TEST_RSA_BYTES; i++)
        ExpectIntEQ(out[i], 0);
    for (; i < (int)sizeof(out); i++)
        ExpectIntEQ(out[i], 0xa5);

#ifdef WOLF_CRYPTO_CB
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId, rsa_oaep_fail_cb, &calls), 0);
    if (EXPECT_SUCCESS()) {
        registered = 1;
        key.devId = devId;
        XMEMSET(out, 0xa5, sizeof(out));
        ExpectIntEQ(wc_RsaPublicEncrypt_ex(msg, sizeof(msg), out, sizeof(out),
            &key, &rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256,
            NULL, 0), WC_NO_ERR_TRACE(WC_HW_E));
        ExpectIntEQ(calls, 1);
        for (i = 0; i < TEST_RSA_BYTES; i++)
            ExpectIntEQ(out[i], 0);
        for (; i < (int)sizeof(out); i++)
            ExpectIntEQ(out[i], 0xa5);
        key.devId = INVALID_DEVID;
    }
    if (registered)
        wc_CryptoCb_UnRegisterDevice(devId);
#endif
    /* Cleanup must also reset the operation state so the key remains usable. */
    ExpectIntEQ(wc_RsaPublicEncrypt_ex(msg, sizeof(msg), out, sizeof(out),
        &key, &rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0),
        TEST_RSA_BYTES);
    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#else
    return TEST_SKIPPED;
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_RSA) && defined(WOLFSSL_ASYNC_CRYPT_SW) && \
    defined(WC_ASYNC_ENABLE_RSA) && !defined(NO_RSA_BOUNDS_CHECK) && \
    !defined(WC_NO_RSA_OAEP) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    !defined(WOLFSSL_RSA_VERIFY_ONLY) && !defined(NO_SHA256) && \
    !defined(WC_NO_RNG) && defined(WC_RSA_BLINDING) && \
    defined(USE_CERT_BUFFERS_2048) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
#define TEST_RSA_OAEP_ASYNC_RESET

/* One OAEP-SHA256 operation, waiting out the async software device. */
static int test_rsa_oaep_async(int decrypt, const byte* in, word32 inLen,
    byte* out, word32 outLen, RsaKey* key, WC_RNG* rng)
{
    int ret = 0;
    int calls = 0;

    do {
        ret = wc_AsyncWait(ret, &key->asyncDev, WC_ASYNC_FLAG_CALL_AGAIN);
        if (ret >= 0) {
            if (decrypt) {
                ret = wc_RsaPrivateDecrypt_ex(in, inLen, out, outLen, key,
                    WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256,
                    NULL, 0);
            }
            else {
                ret = wc_RsaPublicEncrypt_ex(in, inLen, out, outLen, key,
                    rng, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256,
                    NULL, 0);
            }
        }
    } while (ret == WC_NO_ERR_TRACE(WC_PENDING_E) &&
             ++calls < TEST_RSA_PENDING_MAX_CALLS);

    return ret;
}
#endif

/* An OAEP ciphertext of 1 refused while the async device runs it must leave
 * the key usable for the next decryption. */
int test_wc_RsaOaep_AsyncRangeFailReset(void)
{
    EXPECT_DECLS;
#ifdef TEST_RSA_OAEP_ASYNC_RESET
    RsaKey key;
    WC_RNG rng;
    word32 idx = 0;
    byte cipher[256];
    byte one[256];
    byte plain[256];
    int cipherLen = 0;
    int initKey = 0;
    int initRng = 0;
    static const byte msg[16] = {
        0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
        0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f
    };

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(one, 0, sizeof(one));
    one[sizeof(one) - 1] = 1;

    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) initRng = 1;
    /* devId 0 selects the async software device. */
    ExpectIntEQ(wc_InitRsaKey_ex(&key, HEAP_HINT, 0), 0);
    if (EXPECT_SUCCESS()) initKey = 1;
    ExpectIntEQ(wc_RsaPrivateKeyDecode(client_key_der_2048, &idx, &key,
        sizeof_client_key_der_2048), 0);
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);

    if (EXPECT_SUCCESS()) {
        cipherLen = test_rsa_oaep_async(0, msg, sizeof(msg), cipher,
            sizeof(cipher), &key, &rng);
    }
    ExpectIntEQ(cipherLen, sizeof(cipher));

    ExpectIntLT(test_rsa_oaep_async(1, one, sizeof(one), plain, sizeof(plain),
        &key, &rng), 0);

    XMEMSET(plain, 0, sizeof(plain));
    ExpectIntEQ(test_rsa_oaep_async(1, cipher, sizeof(cipher), plain,
        sizeof(plain), &key, &rng), sizeof(msg));
    ExpectBufEQ(plain, msg, sizeof(msg));

    if (initKey) DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    if (initRng) DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

#if !defined(NO_RSA) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_CRYPTO_CB_FREE) && !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    (defined(USE_CERT_BUFFERS_1024) || defined(USE_CERT_BUFFERS_2048)) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#define TEST_RSA_CB_FREE
#define TEST_RSA_CB_FREE_DEVID 0x52534146 /* "RSAF" */

typedef struct {
    int frees; /* RSA free callbacks seen */
    int ret;   /* what the callback returns */
} RsaCbFreeCtx;

/* Device that never wipes the software key fields on free. */
static int rsa_cb_free_cb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    RsaCbFreeCtx* seen = (RsaCbFreeCtx*)ctx;

    (void)devIdArg;

    if ((seen != NULL) && (info != NULL) &&
            (info->algo_type == WC_ALGO_TYPE_FREE) &&
            (info->free.algo == WC_ALGO_TYPE_PK) &&
            (info->free.type == WC_PK_TYPE_RSA)) {
        seen->frees++;
        return seen->ret;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/*
 * Testing wc_FreeRsaKey() wipes the key whatever the free callback returns.
 */
int test_wc_FreeRsaKey_CryptoCb(void)
{
    EXPECT_DECLS;
#ifdef TEST_RSA_CB_FREE
    RsaKey key;
    RsaCbFreeCtx seen;
    const byte* der;
    word32 derSz;
    word32 idx;
    int cbRet[4];
    int wantRet[4];
    int devId;
    int freeRet;
    int i;

#ifdef USE_CERT_BUFFERS_1024
    der = client_key_der_1024;
    derSz = (word32)sizeof_client_key_der_1024;
#else
    der = client_key_der_2048;
    derSz = (word32)sizeof_client_key_der_2048;
#endif

    /* device handles it, device fails, device declines, no device */
    cbRet[0] = 0;
    wantRet[0] = 0;
    cbRet[1] = WC_NO_ERR_TRACE(WC_HW_E);
    wantRet[1] = WC_NO_ERR_TRACE(WC_HW_E);
    cbRet[2] = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    wantRet[2] = 0;
    cbRet[3] = 0;
    wantRet[3] = 0;

    XMEMSET(&seen, 0, sizeof(seen));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_RSA_CB_FREE_DEVID,
        rsa_cb_free_cb, &seen), 0);

    for (i = 0; i < 4; i++) {
        devId = (i < 3) ? TEST_RSA_CB_FREE_DEVID : INVALID_DEVID;
        seen.frees = 0;
        seen.ret = cbRet[i];
        idx = 0;
        XMEMSET(&key, 0, sizeof(key));

        ExpectIntEQ(wc_InitRsaKey_ex(&key, HEAP_HINT, devId), 0);
        ExpectIntEQ(wc_RsaPrivateKeyDecode(der, &idx, &key, derSz), 0);
        ExpectFalse(mp_iszero(&key.d));

        freeRet = wc_FreeRsaKey(&key);
        ExpectIntEQ(freeRet, wantRet[i]);
    #ifndef WOLF_CRYPTO_CB_FIND
        ExpectIntEQ(seen.frees, (devId == INVALID_DEVID) ? 0 : 1);
    #endif
        ExpectTrue(mp_iszero(&key.d));
        ExpectTrue(mp_iszero(&key.p));
        ExpectTrue(mp_iszero(&key.q));
    #if defined(WOLFSSL_KEY_GEN) || defined(OPENSSL_EXTRA) || \
        !defined(RSA_LOW_MEM)
        ExpectTrue(mp_iszero(&key.dP));
        ExpectTrue(mp_iszero(&key.dQ));
        ExpectTrue(mp_iszero(&key.u));
    #endif
        ExpectTrue(mp_iszero(&key.n));
        ExpectTrue(mp_iszero(&key.e));
    }

#ifndef WC_NO_CONSTRUCTORS
    {
        /* wc_DeleteRsaKey reports the device's free failure too. */
        RsaKey* newKey = NULL;
        int newRet = -1;

        seen.ret = WC_NO_ERR_TRACE(WC_HW_E);
        ExpectNotNull(newKey = wc_NewRsaKey(HEAP_HINT, TEST_RSA_CB_FREE_DEVID,
            &newRet));
        ExpectIntEQ(newRet, 0);
        ExpectIntEQ(wc_DeleteRsaKey(newKey, &newKey),
            WC_NO_ERR_TRACE(WC_HW_E));
        ExpectNull(newKey);
    }
#endif

    wc_CryptoCb_UnRegisterDevice(TEST_RSA_CB_FREE_DEVID);
#endif
    return EXPECT_RESULT();
}

/* WOLFSSL_NO_RSA_SW_PAD is derived inside rsa.c, so check WOLFSSL_NO_RSA_SW:
 * these tests need the software OAEP and raw RSA paths. */
#if !defined(NO_RSA) && !defined(WC_NO_RSA_OAEP) && \
    !defined(WOLFSSL_NO_RSA_SW) && !defined(NO_HASH_WRAPPER) && \
    !defined(NO_SHA256) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#define TEST_RSA_OAEP_CRAFT
#define TEST_RSA_OAEP_HLEN WC_SHA256_DIGEST_SIZE

/* The vectors are 2048-bit blocks. Unpadding works in a scratch buffer sized
 * for RSA_MAX_SIZE, so skip when the build can't hold a 2048-bit block. */
#if RSA_MAX_SIZE >= 2048
#define TEST_RSA_OAEP_SEPARATOR
#endif
/* Key generation and the raw RSA operation need software RSA, or with
 * callback-only RSA, the wc_swdev device to do them. */
#if defined(WOLFSSL_KEY_GEN) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_RSA_PUBLIC_ONLY) && \
    (!defined(WOLF_CRYPTO_CB_ONLY_RSA) || defined(WOLFSSL_SWDEV))
#define TEST_RSA_OAEP_ZEROLEN
#endif
#endif /* TEST_RSA_OAEP_CRAFT conditions */

/* Only compile the helpers when a test uses them. */
#if defined(TEST_RSA_OAEP_SEPARATOR) || defined(TEST_RSA_OAEP_ZEROLEN)

/* MGF1 with SHA-256 (RFC 8017, B.2.1), written independently of the library
 * so that hand-built encoded messages don't depend on the code under test. */
static int rsa_oaep_test_mgf1(const byte* seed, word32 seedLen, byte* out,
    word32 outLen)
{
    byte buf[512 + 4];
    byte h[TEST_RSA_OAEP_HLEN];
    word32 cnt;
    word32 o = 0;
    word32 n;
    int ret = 0;

    if (seedLen > 512)
        return BAD_FUNC_ARG;
    XMEMCPY(buf, seed, seedLen);
    for (cnt = 0; (ret == 0) && (o < outLen); cnt++) {
        buf[seedLen + 0] = (byte)(cnt >> 24);
        buf[seedLen + 1] = (byte)(cnt >> 16);
        buf[seedLen + 2] = (byte)(cnt >> 8);
        buf[seedLen + 3] = (byte)cnt;
        ret = wc_Sha256Hash(buf, seedLen + 4, h);
        n = outLen - o;
        if (n > TEST_RSA_OAEP_HLEN)
            n = TEST_RSA_OAEP_HLEN;
        if (ret == 0)
            XMEMCPY(out + o, h, n);
        o += n;
    }
    return ret;
}

/* Build an OAEP-SHA256 encoded message Y | maskedSeed | maskedDB from a
 * caller-chosen DB, so that malformed DBs can be produced.
 * db is blockLen - hLen - 1 bytes. */
static int rsa_oaep_test_encode(const byte* db, byte* block, word32 blockLen,
    byte y)
{
    byte seed[TEST_RSA_OAEP_HLEN];
    byte mask[512];
    word32 dbLen = blockLen - TEST_RSA_OAEP_HLEN - 1;
    word32 i;
    int ret;

    if (blockLen > sizeof(mask))
        return BAD_FUNC_ARG;
    XMEMSET(seed, 0x3c, sizeof(seed));
    block[0] = y;
    ret = rsa_oaep_test_mgf1(seed, TEST_RSA_OAEP_HLEN, mask, dbLen);
    for (i = 0; (ret == 0) && (i < dbLen); i++)
        block[1 + TEST_RSA_OAEP_HLEN + i] = db[i] ^ mask[i];
    if (ret == 0) {
        ret = rsa_oaep_test_mgf1(block + 1 + TEST_RSA_OAEP_HLEN, dbLen, mask,
            TEST_RSA_OAEP_HLEN);
    }
    for (i = 0; (ret == 0) && (i < TEST_RSA_OAEP_HLEN); i++)
        block[1 + i] = seed[i] ^ mask[i];
    return ret;
}

/* Fill DB as lHash | zeros, then place the separator byte at offset sepOff
 * of DB (sepOff == 0 means no byte is placed) and the message after it. */
static void rsa_oaep_test_db(byte* db, word32 dbLen, const byte* lHash,
    word32 sepOff, byte sepByte, const byte* msg)
{
    XMEMSET(db, 0, dbLen);
    XMEMCPY(db, lHash, TEST_RSA_OAEP_HLEN);
    if (sepOff != 0) {
        db[sepOff] = sepByte;
        XMEMCPY(db + sepOff + 1, msg, dbLen - sepOff - 1);
    }
}
#endif /* TEST_RSA_OAEP_SEPARATOR || TEST_RSA_OAEP_ZEROLEN */

/*
 * Testing that OAEP unpadding finds the separator at every position and
 * rejects malformed padding with a zero length and an end-of-block pointer.
 */
int test_wc_RsaUnPad_OaepSeparator(void)
{
    EXPECT_DECLS;
#ifdef TEST_RSA_OAEP_SEPARATOR
    /* 2048-bit block. DB is lHash (32) | PS | 0x01 | M, from offset 33. */
    enum {
        BLK = 256,
        HL = TEST_RSA_OAEP_HLEN,
        DBLEN = BLK - HL - 1,
        DBOFF = HL + 1
    };
    byte label[] = { 'l', 'a', 'b', 'e', 'l' };
    byte badLabel[] = { 'l', 'a', 'b', 'e', 'L' };
    byte lHash[HL];
    byte lHashLabel[HL];
    byte msg[DBLEN];
    byte db[DBLEN];
    byte block[BLK];
    byte* out;
    word32 sepOff;
    word32 i;
    int ret;

    ExpectIntEQ(wc_Sha256Hash(NULL, 0, lHash), 0);
    ExpectIntEQ(wc_Sha256Hash(label, sizeof(label), lHashLabel), 0);

    /* Message with zero bytes and extra 0x01 bytes, including at its start, so
     * only the first non-zero byte after lHash may be taken as separator. */
    for (i = 0; i < DBLEN; i++)
        msg[i] = (byte)(((i % 3) == 0) ? 0x00 : (((i % 3) == 1) ? 0x01 : i));

    /* Separator at every position, from right after lHash (PS empty, longest
     * message) to the last byte of the block (empty message). */
    for (sepOff = HL; EXPECT_SUCCESS() && (sepOff < DBLEN); sepOff++) {
        word32 mLen = DBLEN - sepOff - 1;

        rsa_oaep_test_db(db, DBLEN, lHash, sepOff, 0x01, msg);
        ExpectIntEQ(rsa_oaep_test_encode(db, block, BLK, 0x00), 0);
        out = NULL;
        ret = wc_RsaUnPad_ex(block, BLK, &out, RSA_BLOCK_TYPE_2,
            WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0, 0,
            BLK * 8, HEAP_HINT);
        ExpectIntEQ(ret, (int)mLen);
        ExpectPtrEq(out, block + BLK - mLen);
        if (mLen > 0) {
            ExpectBufEQ(out, msg, mLen);
        }
    }

    /* Same encoding with a matching non-empty label. */
    rsa_oaep_test_db(db, DBLEN, lHashLabel, 100, 0x01, msg);
    ExpectIntEQ(rsa_oaep_test_encode(db, block, BLK, 0x00), 0);
    out = NULL;
    ExpectIntEQ(wc_RsaUnPad_ex(block, BLK, &out, RSA_BLOCK_TYPE_2,
        WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, label,
        sizeof(label), 0, BLK * 8, HEAP_HINT), DBLEN - 101);
    ExpectPtrEq(out, block + DBOFF + 101);
    ExpectBufEQ(out, msg, DBLEN - 101);

    /* Each malformed block must give length 0 and a pointer to the end of the
     * block, the same as each other, so the failures look alike. Unpadding
     * demasks the block in place, so each case encodes it again. */
#define TEST_OAEP_BAD(lbl, lblLen) do {                                      \
        out = NULL;                                                          \
        ExpectIntEQ(wc_RsaUnPad_ex(block, BLK, &out, RSA_BLOCK_TYPE_2,       \
            WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, (lbl),      \
            (lblLen), 0, BLK * 8, HEAP_HINT), 0);                           \
        ExpectPtrEq(out, block + BLK);                                       \
    } while (0)

    /* No separator: only zeros after lHash. */
    rsa_oaep_test_db(db, DBLEN, lHash, 0, 0, NULL);
    ExpectIntEQ(rsa_oaep_test_encode(db, block, BLK, 0x00), 0);
    TEST_OAEP_BAD(NULL, 0);

    /* First non-zero byte is not 0x01, with a 0x01 right after it and at the
     * last byte - neither may be taken as the separator. */
    for (i = 0; i < 3; i++) {
        static const byte badSep[3] = { 0x02, 0x80, 0xff };

        rsa_oaep_test_db(db, DBLEN, lHash, 100, badSep[i], msg);
        db[101] = 0x01;
        db[DBLEN - 1] = 0x01;
        ExpectIntEQ(rsa_oaep_test_encode(db, block, BLK, 0x00), 0);
        TEST_OAEP_BAD(NULL, 0);
    }

    /* Invalid first byte of the last position: 0x02 instead of 0x01. */
    rsa_oaep_test_db(db, DBLEN, lHash, DBLEN - 1, 0x02, msg);
    ExpectIntEQ(rsa_oaep_test_encode(db, block, BLK, 0x00), 0);
    TEST_OAEP_BAD(NULL, 0);

    /* Valid separator at the first and last positions, but Y is not zero. */
    rsa_oaep_test_db(db, DBLEN, lHash, HL, 0x01, msg);
    ExpectIntEQ(rsa_oaep_test_encode(db, block, BLK, 0x01), 0);
    TEST_OAEP_BAD(NULL, 0);
    rsa_oaep_test_db(db, DBLEN, lHash, DBLEN - 1, 0x01, msg);
    ExpectIntEQ(rsa_oaep_test_encode(db, block, BLK, 0x80), 0);
    TEST_OAEP_BAD(NULL, 0);

    /* Valid separator but lHash does not match: one bit flipped, and a block
     * encoded for a label but decoded with none or with another label. */
    rsa_oaep_test_db(db, DBLEN, lHash, 100, 0x01, msg);
    db[HL - 1] ^= 0x01;
    ExpectIntEQ(rsa_oaep_test_encode(db, block, BLK, 0x00), 0);
    TEST_OAEP_BAD(NULL, 0);
    rsa_oaep_test_db(db, DBLEN, lHashLabel, 100, 0x01, msg);
    ExpectIntEQ(rsa_oaep_test_encode(db, block, BLK, 0x00), 0);
    TEST_OAEP_BAD(NULL, 0);
    /* Unpadding demasks in place, so encode again before each attempt. */
    ExpectIntEQ(rsa_oaep_test_encode(db, block, BLK, 0x00), 0);
    TEST_OAEP_BAD(badLabel, sizeof(badLabel));
#undef TEST_OAEP_BAD
#else
    return TEST_SKIPPED;
#endif /* TEST_RSA_OAEP_SEPARATOR */
    return EXPECT_RESULT();
}

/*
 * Testing the length RSA-OAEP private decrypt returns for an empty message
 * and for invalid padding: 0 with WOLFSSL_RSA_DECRYPT_TO_0_LEN, otherwise
 * RSA_BUFFER_E. In both builds the two cases must give the same result.
 */
int test_wc_RsaPrivateDecrypt_OaepZeroLen(void)
{
    EXPECT_DECLS;
#ifdef TEST_RSA_OAEP_ZEROLEN
    enum {
        BLK = TEST_RSA_BYTES,
        HL = TEST_RSA_OAEP_HLEN,
        DBLEN = BLK - HL - 1
    };
    RsaKey key;
    WC_RNG rng;
    byte lHash[HL];
    byte msg[DBLEN];
    byte db[DBLEN];
    byte block[BLK];
    byte cipher[BLK];
    byte plain[BLK];
    byte* outPtr;
    word32 cipherLen;
    int i;
#ifdef WOLFSSL_RSA_DECRYPT_TO_0_LEN
    const int zeroRet = 0;
#else
    const int zeroRet = WC_NO_ERR_TRACE(RSA_BUFFER_E);
#endif

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(msg, 0x5a, sizeof(msg));
    ExpectIntEQ(wc_InitRsaKey(&key, HEAP_HINT), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(MAKE_RSA_KEY(&key, TEST_RSA_BITS, WC_RSA_EXPONENT, &rng), 0);
#ifdef WC_RSA_BLINDING
    ExpectIntEQ(wc_RsaSetRNG(&key, &rng), 0);
#endif
    ExpectIntEQ(wc_Sha256Hash(NULL, 0, lHash), 0);

    /* 0: empty message (separator in the last byte), 1: no separator,
     * 2: invalid separator byte, 3: non-empty message as a control. */
    for (i = 0; i < 4; i++) {
        if (i == 0)
            rsa_oaep_test_db(db, DBLEN, lHash, DBLEN - 1, 0x01, msg);
        else if (i == 1)
            rsa_oaep_test_db(db, DBLEN, lHash, 0, 0, NULL);
        else if (i == 2)
            rsa_oaep_test_db(db, DBLEN, lHash, DBLEN - 9, 0x02, msg);
        else
            rsa_oaep_test_db(db, DBLEN, lHash, DBLEN - 9, 0x01, msg);
        ExpectIntEQ(rsa_oaep_test_encode(db, block, BLK, 0x00), 0);
        /* Raw RSA public operation: the public encrypt API rejects an empty
         * message and only produces valid padding. */
        cipherLen = sizeof(cipher);
        ExpectIntEQ(wc_RsaFunction(block, BLK, cipher, &cipherLen,
            RSA_PUBLIC_ENCRYPT, &key, &rng), 0);
        ExpectIntEQ(cipherLen, BLK);

        XMEMSET(plain, 0xa5, sizeof(plain));
        ExpectIntEQ(wc_RsaPrivateDecrypt_ex(cipher, cipherLen, plain,
            sizeof(plain), &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256,
            WC_MGF1SHA256, NULL, 0), (i == 3) ? 8 : zeroRet);
        if (i == 3) {
            ExpectBufEQ(plain, msg, 8);
        }

        outPtr = NULL;
        ExpectIntEQ(wc_RsaPrivateDecryptInline_ex(cipher, cipherLen, &outPtr,
            &key, WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL,
            0), (i == 3) ? 8 : zeroRet);
        if (i == 3) {
            ExpectPtrEq(outPtr, cipher + BLK - 8);
            ExpectBufEQ(outPtr, msg, 8);
        }
    }

    DoExpectIntEQ(wc_FreeRsaKey(&key), 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#else
    return TEST_SKIPPED;
#endif
    return EXPECT_RESULT();
}

/*
 * Testing that OAEP unpadding accepts a block of RSA_MAX_SIZE bits, and that a
 * longer block is rejected when the scratch buffer is on stack instead of
 * overrunning it, and is handled when the scratch buffer is allocated.
 */
int test_wc_RsaUnPad_OaepBlockLen(void)
{
    EXPECT_DECLS;
#ifdef TEST_RSA_OAEP_CRAFT
    const word32 maxLen = RSA_MAX_SIZE / 8;
    byte* block = NULL;
    byte* out;

    ExpectNotNull(block = (byte*)XMALLOC(maxLen + 1, HEAP_HINT,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (block != NULL) {
        /* Largest block: processed, and all zeros is invalid padding. */
        XMEMSET(block, 0, maxLen + 1);
        out = NULL;
        ExpectIntEQ(wc_RsaUnPad_ex(block, maxLen, &out, RSA_BLOCK_TYPE_2,
            WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0, 0,
            (int)maxLen * 8, HEAP_HINT), 0);
        ExpectPtrEq(out, block + maxLen);

        XMEMSET(block, 0, maxLen + 1);
        out = NULL;
    #if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_NO_MALLOC)
        /* Scratch buffer is allocated per block, so any length is handled. */
        ExpectIntEQ(wc_RsaUnPad_ex(block, maxLen + 1, &out, RSA_BLOCK_TYPE_2,
            WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0, 0,
            (int)(maxLen + 1) * 8, HEAP_HINT), 0);
        ExpectPtrEq(out, block + maxLen + 1);
    #else
        /* Scratch buffer is on stack: one byte more is rejected before the
         * block is touched. */
        ExpectIntEQ(wc_RsaUnPad_ex(block, maxLen + 1, &out, RSA_BLOCK_TYPE_2,
            WC_RSA_OAEP_PAD, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, NULL, 0, 0,
            (int)(maxLen + 1) * 8, HEAP_HINT), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectNull(out);
    #endif
    }
    XFREE(block, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
#else
    return TEST_SKIPPED;
#endif
    return EXPECT_RESULT();
}

/* Testing that PKCS#1 v1.5 padding rejects a block shorter than RSA_MIN_PAD_SZ
 * or an input too long for its block, and fills the smallest valid block. */
int test_wc_RsaPad_PkcsV15BlockLen(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
    (!defined(WOLFSSL_NO_RSA_SW) || defined(WC_RSA_PSS)) && \
    !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    byte in[2] = { 0x5A, 0x5A };
    byte block[RSA_MIN_PAD_SZ + 1];
    word32 i;

    XMEMSET(block, 0, sizeof(block));
    ExpectIntEQ(wc_RsaPad_ex(in, 1, block, RSA_MIN_PAD_SZ - 1,
        RSA_BLOCK_TYPE_1, NULL, WC_RSA_PKCSV15_PAD, WC_HASH_TYPE_NONE,
        WC_MGF1NONE, NULL, 0, 0, 0, HEAP_HINT), WC_NO_ERR_TRACE(RSA_PAD_E));
    ExpectIntEQ(wc_RsaPad_ex(in, sizeof(in), block, sizeof(block),
        RSA_BLOCK_TYPE_1, NULL, WC_RSA_PKCSV15_PAD, WC_HASH_TYPE_NONE,
        WC_MGF1NONE, NULL, 0, 0, 0, HEAP_HINT), WC_NO_ERR_TRACE(RSA_PAD_E));

    /* 00 01, eight 0xFF bytes, 00, then the one input byte. */
    ExpectIntEQ(wc_RsaPad_ex(in, 1, block, sizeof(block), RSA_BLOCK_TYPE_1,
        NULL, WC_RSA_PKCSV15_PAD, WC_HASH_TYPE_NONE, WC_MGF1NONE, NULL, 0, 0,
        0, HEAP_HINT), 0);
    ExpectIntEQ(block[0], 0x00);
    ExpectIntEQ(block[1], RSA_BLOCK_TYPE_1);
    for (i = 2; i < RSA_MIN_PAD_SZ - 1; i++) {
        ExpectIntEQ(block[i], 0xFF);
    }
    ExpectIntEQ(block[RSA_MIN_PAD_SZ - 1], 0x00);
    ExpectIntEQ(block[RSA_MIN_PAD_SZ], in[0]);
#else
    return TEST_SKIPPED;
#endif
    return EXPECT_RESULT();
}
