/* test_dh.c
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

#include <wolfssl/wolfcrypt/dh.h>
#include <wolfssl/wolfcrypt/types.h>
#include <tests/api/api.h>
#include <tests/api/test_dh.h>

/* A sane, fixed private/public/agree buffer size for the tests below,
 * comfortably covering the largest enabled FFDHE named group (FFDHE-4096,
 * 512-byte p). NOT the library's own DH_MAX_SIZE: under WOLFSSL_SP_MATH_ALL,
 * DH_MAX_SIZE expands to WC_BITS_FULL_BYTES(SP_INT_BITS), and
 * WC_BITS_FULL_BYTES(x) is defined as (WC_BITS_TO_BYTES(x) << 3) - i.e. it
 * returns SP_INT_BITS itself (rounded up to a byte multiple), NOT
 * SP_INT_BITS/8 as its name suggests. With this suite's SP_INT_BITS 4096,
 * DH_MAX_SIZE is therefore 4096 (bytes!), not the 512 a caller would
 * reasonably expect. Passing that value as *privSz (a requested private-key
 * size, not just a buffer capacity) to wc_DhGenerateKeyPair overflows the
 * fixed-capacity internal mp_int in GeneratePrivateDh186 (MP_VAL). The
 * canonical wolfcrypt/test/test.c dh_test() uses a plain byte[256] for the
 * same reason. Reported as a library macro-naming/semantics finding; not
 * fixed here (out of scope for this test-only change). */
#define TEST_DH_BUF_SIZE 512

/*
 * Testing wc_DhPublicKeyDecode
 */
int test_wc_DhPublicKeyDecode(void)
{
    EXPECT_DECLS;
#ifndef NO_DH
#if defined(WOLFSSL_DH_EXTRA) && defined(USE_CERT_BUFFERS_2048)
    DhKey  key;
    word32 inOutIdx;

    XMEMSET(&key, 0, sizeof(DhKey));

    ExpectIntEQ(wc_InitDhKey(&key), 0);

    ExpectIntEQ(wc_DhPublicKeyDecode(NULL,NULL,NULL,0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhPublicKeyDecode(dh_pub_key_der_2048,NULL,NULL,0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhPublicKeyDecode(dh_pub_key_der_2048,NULL,NULL,0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    inOutIdx = 0;
    ExpectIntEQ(wc_DhPublicKeyDecode(dh_pub_key_der_2048,&inOutIdx,NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    inOutIdx = 0;
    ExpectIntEQ(wc_DhPublicKeyDecode(dh_pub_key_der_2048,&inOutIdx,&key, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    inOutIdx = 0;
    ExpectIntEQ(wc_DhPublicKeyDecode(dh_pub_key_der_2048,&inOutIdx,&key,
        sizeof_dh_pub_key_der_2048), 0);
    /* Decode again into the same key; the first values must be released,
     * not orphaned. */
    inOutIdx = 0;
    ExpectIntEQ(wc_DhPublicKeyDecode(dh_pub_key_der_2048,&inOutIdx,&key,
        sizeof_dh_pub_key_der_2048), 0);
    ExpectIntNE(key.p.used, 0);
    ExpectIntNE(key.g.used, 0);
    ExpectIntEQ(key.q.used, 0);
    ExpectIntNE(key.pub.used, 0);
    ExpectIntEQ(key.priv.used, 0);

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* Decoding over a trusted group with a q drops its trust and its q. */
    ExpectIntEQ(wc_DhSetCheckKey(&key, dh_pub_key_der_2048, 32,
        dh_pub_key_der_2048, 2, dh_pub_key_der_2048, 28, 1, NULL), 0);
    ExpectIntNE(key.trustedGroup, 0);
    ExpectIntNE(key.q.used, 0);
    inOutIdx = 0;
    ExpectIntEQ(wc_DhPublicKeyDecode(dh_pub_key_der_2048,&inOutIdx,&key,
        sizeof_dh_pub_key_der_2048), 0);
    ExpectIntEQ(key.trustedGroup, 0);
    ExpectIntEQ(key.q.used, 0);
#endif

    DoExpectIntEQ(wc_FreeDhKey(&key), 0);
#endif
#endif /* !NO_DH */
    return EXPECT_RESULT();
}

/*
 * wc_DhKeyDecode keeps the X9.42 subgroup order q (so wc_DhAgree runs the
 * subgroup check) but drops a PKCS #3 privateValueLength in the same position.
 */
int test_wc_DhKeyDecode_x942_q(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && !defined(NO_ASN)
    DhKey  key;
    word32 idx;
    /* X9.42 DomainParameters: SEQUENCE { p, g, q }, q smaller than p. */
    static const byte x942Params[] = {
        0x30, 0x1F,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x02, 0x01, 0x02,
        0x02, 0x08, 0x4F, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    /* X9.42 DomainParameters with q equal to p, so no subgroup order. */
    static const byte x942ParamsQisP[] = {
        0x30, 0x27,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x02, 0x01, 0x02,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };
    /* PKCS #3 DHParameter: SEQUENCE { p, g, privateValueLength }. */
    static const byte pkcs3Params[] = {
        0x30, 0x19,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x02, 0x01, 0x02,
        0x02, 0x02, 0x01, 0x00
    };
    /* privateValueLength 160 without its leading zero. */
    static const byte pkcs3BadLen[] = {
        0x30, 0x18,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x02, 0x01, 0x02,
        0x02, 0x01, 0xA0
    };
    /* The largest 32-bit privateValueLength. */
    static const byte pkcs3MaxLen[] = {
        0x30, 0x1C,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x02, 0x01, 0x02,
        0x02, 0x05, 0x00, 0xFF, 0xFF, 0xFF, 0xFF
    };
#ifdef WOLFSSL_ASN_TEMPLATE
    /* X9.42 DomainParameters with the optional j, not supported. */
    static const byte x942ParamsJ[] = {
        0x30, 0x22,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x02, 0x01, 0x02,
        0x02, 0x08, 0x4F, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x02, 0x01, 0x02
    };
#endif
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    word32 pSz = 0;
    word32 qSz = 0;
    word32 gSz = 0;
    static const byte trustedQ[12] = {
        0x4F, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B
    };
    /* PKCS #3 DHParameter: SEQUENCE { p, g }. */
    static const byte pgParams[] = {
        0x30, 0x15,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x02, 0x01, 0x02
    };
#endif
#if defined(WOLFSSL_DH_EXTRA) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    /* SubjectPublicKeyInfo, dhKeyAgreement { p, g, privateValueLength 225 }. */
    static const byte spkiPrivLen[] = {
        0x30, 0x2E,
        0x30, 0x26,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x03, 0x01,
        0x30, 0x19,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x02, 0x01, 0x02,
        0x02, 0x02, 0x00, 0xE1,
        0x03, 0x04, 0x00, 0x02, 0x01, 0x05
    };
    /* SubjectPublicKeyInfo, dhKeyAgreement { p, g, q }. */
    static const byte spkiQ[] = {
        0x30, 0x34,
        0x30, 0x2C,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x03, 0x01,
        0x30, 0x1F,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x02, 0x01, 0x02,
        0x02, 0x08, 0x4F, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x03, 0x04, 0x00, 0x02, 0x01, 0x05
    };
    /* SubjectPublicKeyInfo, dhKeyAgreement { p, g, q }, q equal to p. */
    static const byte spkiQisP[] = {
        0x30, 0x3C,
        0x30, 0x34,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x03, 0x01,
        0x30, 0x27,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x02, 0x01, 0x02,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x03, 0x04, 0x00, 0x02, 0x01, 0x05
    };
#ifndef WOLFSSL_ASN_INT_LEAD_0_ANY
    /* SubjectPublicKeyInfo, dhKeyAgreement { p, g, q }, q badly encoded. */
    static const byte spkiBadQ[] = {
        0x30, 0x34,
        0x30, 0x2C,
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x03, 0x01,
        0x30, 0x1F,
        0x02, 0x10, 0x5B, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x02, 0x01, 0x02,
        0x02, 0x08, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x03, 0x04, 0x00, 0x02, 0x01, 0x05
    };
#endif
#endif

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    idx = 0;
    ExpectIntEQ(wc_DhKeyDecode(x942Params, &idx, &key, sizeof(x942Params)), 0);
    ExpectIntNE(key.p.used, 0);
    ExpectIntNE(key.g.used, 0);
#if !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    ExpectIntNE(key.q.used, 0);
#else
    ExpectIntEQ(key.q.used, 0);
#endif
    wc_FreeDhKey(&key);

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    idx = 0;
    ExpectIntEQ(wc_DhKeyDecode(x942ParamsQisP, &idx, &key,
        sizeof(x942ParamsQisP)), 0);
    ExpectIntNE(key.p.used, 0);
    ExpectIntEQ(key.q.used, 0);
    wc_FreeDhKey(&key);

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    idx = 0;
    ExpectIntEQ(wc_DhKeyDecode(pkcs3Params, &idx, &key, sizeof(pkcs3Params)),
        0);
    ExpectIntNE(key.p.used, 0);
    ExpectIntNE(key.g.used, 0);
    ExpectIntEQ(key.q.used, 0);
    wc_FreeDhKey(&key);

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    idx = 0;
    ExpectIntEQ(wc_DhKeyDecode(pkcs3BadLen, &idx, &key, sizeof(pkcs3BadLen)),
        0);
    ExpectIntNE(key.p.used, 0);
    ExpectIntEQ(key.q.used, 0);
    idx = 0;
    ExpectIntEQ(wc_DhKeyDecode(pkcs3MaxLen, &idx, &key, sizeof(pkcs3MaxLen)),
        0);
    ExpectIntNE(key.p.used, 0);
    ExpectIntEQ(key.q.used, 0);
#ifdef WOLFSSL_ASN_TEMPLATE
    /* A failed decode leaves no q behind. */
    idx = 0;
    ExpectIntLT(wc_DhKeyDecode(x942ParamsJ, &idx, &key, sizeof(x942ParamsJ)),
        0);
    ExpectIntEQ(key.q.used, 0);
#endif
    wc_FreeDhKey(&key);

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* Decoding over a trusted group drops its trust and its q. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetCheckKey(&key, x942Params + 4, 16, x942Params + 22, 1,
        trustedQ, sizeof(trustedQ), 1, NULL), 0);
    ExpectIntNE(key.trustedGroup, 0);
    idx = 0;
    ExpectIntEQ(wc_DhKeyDecode(x942Params, &idx, &key, sizeof(x942Params)), 0);
    ExpectIntEQ(key.trustedGroup, 0);
    ExpectIntEQ(wc_DhExportParamsRaw(&key, NULL, &pSz, NULL, &qSz, NULL,
        &gSz), WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(qSz, 8);
    wc_FreeDhKey(&key);

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetCheckKey(&key, x942Params + 4, 16, x942Params + 22, 1,
        trustedQ, sizeof(trustedQ), 1, NULL), 0);
    idx = 0;
    ExpectIntEQ(wc_DhKeyDecode(pgParams, &idx, &key, sizeof(pgParams)), 0);
    ExpectIntEQ(key.trustedGroup, 0);
    ExpectIntEQ(key.q.used, 0);
    wc_FreeDhKey(&key);
#endif

#if defined(WOLFSSL_DH_EXTRA) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    idx = 0;
    ExpectIntEQ(wc_DhKeyDecode(spkiPrivLen, &idx, &key, sizeof(spkiPrivLen)),
        0);
    ExpectIntNE(key.pub.used, 0);
    ExpectIntEQ(key.q.used, 0);
    wc_FreeDhKey(&key);

#ifndef WOLFSSL_ASN_INT_LEAD_0_ANY
    /* A key with a bad q is not left loaded without it. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    idx = 0;
    ExpectIntLT(wc_DhKeyDecode(spkiBadQ, &idx, &key, sizeof(spkiBadQ)), 0);
    ExpectIntEQ(key.p.used, 0);
    ExpectIntEQ(key.g.used, 0);
    ExpectIntEQ(key.q.used, 0);
    wc_FreeDhKey(&key);
#endif

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    idx = 0;
    ExpectIntEQ(wc_DhKeyDecode(spkiQ, &idx, &key, sizeof(spkiQ)), 0);
    ExpectIntNE(key.pub.used, 0);
    ExpectIntNE(key.q.used, 0);
    wc_FreeDhKey(&key);

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    idx = 0;
    ExpectIntEQ(wc_DhKeyDecode(spkiQisP, &idx, &key, sizeof(spkiQisP)), 0);
    ExpectIntNE(key.pub.used, 0);
    ExpectIntEQ(key.q.used, 0);
    wc_FreeDhKey(&key);
#endif
#endif
    return EXPECT_RESULT();
}

int test_wc_DhKeyDecode_x942_safe_prime_keygen(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && !defined(NO_ASN) && !defined(WC_NO_RNG) && \
    defined(HAVE_PUBLIC_FFDHE) && defined(HAVE_FFDHE_2048) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_KCAPI_DH)
    DhKey  key;
    WC_RNG rng;
    const DhParams* params = NULL;
    word32 idx;
    word32 i;
    word32 privSz;
    word32 pubSz;
    byte   der[528];
    byte   priv[256];
    byte   pub[256];

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(der, 0, sizeof(der));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(params = wc_Dh_ffdhe2048_Get());
    if ((params != NULL) && (params->p_len == 256) && (params->g_len == 1)) {
        /* X9.42 SEQUENCE { p, g, q } with q = (p - 1) / 2. */
        XMEMCPY(der, "\x30\x82\x02\x0C\x02\x82\x01\x01\x00", 9);
        XMEMCPY(der + 9, params->p, 256);
        der[265] = 0x02;
        der[266] = 0x01;
        der[267] = params->g[0];
        XMEMCPY(der + 268, "\x02\x82\x01\x00", 4);
        for (i = 0; i < 256; i++) {
            der[272 + i] = (byte)(params->p[i] >> 1);
            if (i > 0)
                der[272 + i] |= (byte)(params->p[i - 1] << 7);
        }
    }

    ExpectIntEQ(wc_InitDhKey(&key), 0);
    idx = 0;
    ExpectIntEQ(wc_DhKeyDecode(der, &idx, &key, sizeof(der)), 0);
    ExpectIntNE(key.q.used, 0);
    privSz = sizeof(priv);
    pubSz = sizeof(pub);
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, pub, &pubSz),
        0);
    wc_FreeDhKey(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/* Decoded X9.42 parameters give keys below q that agree. */
int test_wc_DhKeyDecode_x942_agree(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && !defined(NO_ASN) && !defined(NO_FILESYSTEM) && \
    !defined(WC_NO_RNG) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_KCAPI_DH)
    DhKey  key;
    WC_RNG rng;
    XFILE  fp = XBADFILE;
    int    derSz = 0;
    word32 idx = 0;
    byte   der[600];
    byte   priv[2][256];
    byte   pub[2][256];
    byte   secret[2][256];
    byte   bigPriv[1024];
    word32 privSz[2];
    word32 pubSz[2];
    word32 secretSz[2];
    int    i;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectTrue((fp = XFOPEN("./certs/x942dh2048.der", "rb")) != XBADFILE);
    ExpectIntGT(derSz = (int)XFREAD(der, 1, sizeof(der), fp), 0);
    if (fp != XBADFILE)
        XFCLOSE(fp);
    ExpectIntEQ(wc_DhKeyDecode(der, &idx, &key, (word32)derSz), 0);
    ExpectIntNE(key.q.used, 0);

    for (i = 0; i < 2; i++) {
        privSz[i] = sizeof(priv[i]);
        pubSz[i] = sizeof(pub[i]);
        ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv[i], &privSz[i],
            pub[i], &pubSz[i]), 0);
        ExpectIntEQ(wc_DhCheckPrivKey(&key, priv[i], privSz[i]), 0);
    }
    secretSz[0] = sizeof(secret[0]);
    ExpectIntEQ(wc_DhAgree(&key, secret[0], &secretSz[0], priv[0], privSz[0],
        pub[1], pubSz[1]), 0);
    secretSz[1] = sizeof(secret[1]);
    ExpectIntEQ(wc_DhAgree_ct(&key, secret[1], &secretSz[1], priv[1],
        privSz[1], pub[0], pubSz[0]), 0);
    /* Only wc_DhAgree() drops leading zeros. */
    ExpectIntEQ(secretSz[1], sizeof(secret[1]));
    ExpectIntLE(secretSz[0], secretSz[1]);
    if (EXPECT_SUCCESS()) {
        ExpectBufEQ(secret[0], secret[1] + secretSz[1] - secretSz[0],
            secretSz[0]);
    }

#ifndef WOLFSSL_VALIDATE_FFC_IMPORT
    /* A private key made without q may be longer than q. */
    XMEMSET(priv[0], 0x5A, 40);
    secretSz[0] = sizeof(secret[0]);
    ExpectIntEQ(wc_DhAgree(&key, secret[0], &secretSz[0], priv[0], 40, pub[1],
        pubSz[1]), 0);
    secretSz[1] = sizeof(secret[1]);
    ExpectIntEQ(wc_DhAgree_ct(&key, secret[1], &secretSz[1], priv[0], 40,
        pub[1], pubSz[1]), 0);
    if (EXPECT_SUCCESS()) {
        ExpectBufEQ(secret[0], secret[1] + secretSz[1] - secretSz[0],
            secretSz[0]);
    }
#endif

    /* A buffer much larger than q is fine, one smaller than q is not. */
    privSz[0] = sizeof(bigPriv);
    pubSz[0] = sizeof(pub[0]);
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, bigPriv, &privSz[0], pub[0],
        &pubSz[0]), 0);
    ExpectIntLE(privSz[0], 28);
    privSz[0] = 8;
    pubSz[0] = sizeof(pub[0]);
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv[0], &privSz[0], pub[0],
        &pubSz[0]), WC_NO_ERR_TRACE(WC_KEY_SIZE_E));

    /* Setting p and g alone drops the q of the old group. */
    ExpectIntEQ(wc_DhSetKey(&key, der + 8, 257, der + 269, 257), 0);
    ExpectIntEQ(key.q.used, 0);

    wc_FreeDhKey(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/* wc_DhAgree() leaves no copies of secret bytes past the length it returns
 * when it drops the leading zeros of the secret. */
int test_wc_DhAgree_wipes_tail(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(HAVE_FFDHE_2048) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(WOLFSSL_KCAPI_DH)
    /* The last bytes of the private keys. With the public values 2 and 4 the
     * secrets start with one zero byte. */
    static const byte privEnd[2][2] = { { 0x01, 0x2A }, { 0x00, 0xD2 } };
    /* The public values. 2 uses the FFDHE specific exponentiation. */
    static const byte pubVal[2] = { 2, 4 };
    /* The last bytes of the secrets. */
    static const byte agreeEnd[2][4] = {
        { 0x61, 0x8D, 0x15, 0x1D }, { 0x51, 0x2F, 0x51, 0x8E }
    };
    DhKey  key;
#ifdef WC_DH_NONBLOCK
    DhNb   nb;
    int    rounds;
#endif
    byte   priv[32];
    byte   pub[1];
    byte   agree[256];
    word32 agreeSz = 0;
    word32 i;
    int    j;
    int    k;
    int    modes = 1;
    int    ret;

#ifdef WC_DH_NONBLOCK
    /* Also agree with the non-blocking implementation. */
    modes = 2;
#endif
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&key, WC_FFDHE_2048), 0);
    XMEMSET(priv, 0x5A, sizeof(priv));
    for (k = 0; k < modes; k++) {
    #ifdef WC_DH_NONBLOCK
        XMEMSET(&nb, 0, sizeof(nb));
        ExpectIntEQ(wc_DhSetNonBlock(&key, (k == 1) ? &nb : NULL), 0);
    #endif
        for (j = 0; j < 2; j++) {
            priv[30] = privEnd[j][0];
            priv[31] = privEnd[j][1];
            pub[0] = pubVal[j];
            XMEMSET(agree, 0, sizeof(agree));
            agreeSz = sizeof(agree);
            ret = wc_DhAgree(&key, agree, &agreeSz, priv, sizeof(priv), pub,
                sizeof(pub));
        #ifdef WC_DH_NONBLOCK
            for (rounds = 0; (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK)) &&
                    (rounds < 200000); rounds++) {
                agreeSz = sizeof(agree);
                ret = wc_DhAgree(&key, agree, &agreeSz, priv, sizeof(priv),
                    pub, sizeof(pub));
            }
        #endif
            ExpectIntEQ(ret, 0);
            ExpectIntEQ(agreeSz, sizeof(agree) - 1);
            if (EXPECT_SUCCESS()) {
                ExpectBufEQ(agree + agreeSz - 4, agreeEnd[j], 4);
                for (i = agreeSz; i < sizeof(agree); i++) {
                    ExpectIntEQ(agree[i], 0);
                }
            }
        }
    }
#ifdef WC_DH_NONBLOCK
    ExpectIntEQ(wc_DhSetNonBlock(&key, NULL), 0);
#endif
    wc_FreeDhKey(&key);
#endif
    return EXPECT_RESULT();
}

/*
 * Tests that wc_DhAgree rejects peer public keys that are not in the expected
 * subgroup when the group order q is known (SP 800-56Ar3 section 5.6.2.3.1).
 * This test not compatible with WOLFSSL_SP_MATH, because p vector is not 2048,
 * 3072, or 4096 bits.
 */
int test_wc_DhAgree_subgroup_check(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && !defined(WOLFSSL_SP_MATH) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GT(7,0,0)) && DH_MIN_SIZE <= 512
    DhKey key;
    WC_RNG rng;
    byte agree[64];

    /* DSA-style 512-bit group where p - 1 == k * q, where q is
     * a 161-bit prime, and g generates the order-q subgroup.
     *
     * y_bad has order 3 mod p (y^3 mod p == 1). It passes the bounds check
     * (2 <= y <= p-2), but is not in the order-q subgroup (y^q mod p != 1).
     * */
    const byte dsa_dh_p[] = {
        0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xab, 0x80, 0x00, 0x00, 0x47
    };
    const byte dsa_dh_q[] = {
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x07
    };
    const byte dsa_dh_g[] = {
        0x63, 0x23, 0x85, 0x16, 0x66, 0xc1, 0xf1, 0xf0,
        0xc3, 0xa0, 0x95, 0xd0, 0x4b, 0x68, 0x92, 0xf3,
        0x64, 0x09, 0xbd, 0x89, 0x57, 0x85, 0xfa, 0x44,
        0x86, 0xc1, 0x64, 0x86, 0x1e, 0xa1, 0x91, 0x33,
        0xd8, 0xaf, 0xb5, 0xa6, 0x28, 0xed, 0xc2, 0x7c,
        0x37, 0xa1, 0x5b, 0x0b, 0xf7, 0x6a, 0xa4, 0x61,
        0x75, 0x08, 0x16, 0x12, 0xe5, 0x62, 0xc4, 0x89,
        0x5a, 0x9c, 0x1b, 0x76, 0xe1, 0x5f, 0x63, 0x21
    };
    /* Order-3 element: y^3 = 1 mod p, y^q mod p != 1 */
    const byte dsa_dh_y_bad[] = {
        0x41, 0x61, 0x8f, 0xcd, 0xb7, 0x76, 0xb7, 0xd2,
        0x38, 0x46, 0x98, 0x16, 0xa3, 0xfd, 0xd2, 0xa2,
        0x71, 0x6a, 0x0b, 0x66, 0x87, 0x3f, 0x6c, 0x15,
        0x28, 0x46, 0x79, 0xfb, 0x64, 0x4c, 0x2a, 0x28,
        0xe6, 0x65, 0x44, 0x8e, 0xf8, 0x30, 0x4e, 0x73,
        0xec, 0x8b, 0x4b, 0xd2, 0x82, 0xd1, 0x87, 0x20,
        0x35, 0x47, 0x42, 0xe6, 0x94, 0x49, 0x7c, 0x73,
        0xbc, 0x47, 0xcd, 0xcb, 0x88, 0xb8, 0xed, 0x62
    };
    /* A {priv, pub} keypair generated from these parameters.
     * This pair would pass a partial subgroup test. The pub key
     * is not actually needed for this test. */
    const byte priv[] = {
        0xc7, 0x82, 0xd1, 0xc4, 0x13, 0xa8, 0x3f, 0xe0,
        0xef, 0xdc, 0xf4, 0x10, 0xf9, 0xf4, 0xc7, 0x0e,
        0x30, 0xbc, 0x65, 0x14
    };
    /*
    byte pub[] = {
        0x28, 0x2e, 0x2b, 0xf4, 0x4d, 0x83, 0xf5, 0xd8,
        0x77, 0x5a, 0xea, 0x7c, 0x4d, 0x89, 0x98, 0x1b,
        0xe9, 0x61, 0x69, 0x35, 0x39, 0xdd, 0x1b, 0x2d,
        0x5f, 0x35, 0x29, 0x25, 0xd9, 0xec, 0xcc, 0x46,
        0x39, 0xfe, 0x3e, 0xe4, 0x67, 0xc9, 0x47, 0xe1,
        0xc4, 0x5b, 0x02, 0x95, 0x61, 0x4a, 0x23, 0xdc,
        0x3a, 0xf6, 0xce, 0x18, 0x99, 0x1e, 0xe0, 0x72,
        0xeb, 0x53, 0x1f, 0xf0, 0xc9, 0x50, 0x9a, 0xc7
    };
    */
    word32 privSz = sizeof(priv);
    word32 agreeSz;

    #if defined(WOLFSSL_PUBLIC_MP) && !defined(WOLFSSL_SMALL_STACK)
    /* optional sanity checks for the mp used in this dh test. */
    const byte expt[1] = {0x03};
    mp_int     p[1], e[1], q[1];
    mp_int     g[1], y[1], r[1];
    int        isPrime = 0;
    /* init mp */
    ExpectIntEQ(mp_init_multi(p, q, g, y, r, e), MP_OKAY);
    /* load mp values */
    ExpectIntEQ(mp_read_unsigned_bin(p, dsa_dh_p, sizeof(dsa_dh_p)),  MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(e, expt, sizeof(expt)),  MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(q, dsa_dh_q, sizeof(dsa_dh_q)),  MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(g, dsa_dh_g, sizeof(dsa_dh_g)),  MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(y, dsa_dh_y_bad, sizeof(dsa_dh_y_bad)),
                MP_OKAY);
    /* p, q are prime */
    ExpectIntEQ(mp_prime_is_prime(p, 8, &isPrime), MP_OKAY);
    ExpectIntEQ(isPrime, 1);
    ExpectIntEQ(mp_prime_is_prime(q, 8, &isPrime), MP_OKAY);
    ExpectIntEQ(isPrime, 1);
    /* (y ^ 3) mod p == 1*/
    ExpectIntEQ(mp_exptmod(y, e, p, r),  MP_OKAY);
    ExpectIntEQ(mp_cmp_d(r, 1),  MP_EQ);
    /* (g ^ q) mod p == 1*/
    ExpectIntEQ(mp_exptmod(g, q, p, r),  MP_OKAY);
    ExpectIntEQ(mp_cmp_d(r, 1),  MP_EQ);
    /* (y ^ q) mod p != 1*/
    ExpectIntEQ(mp_exptmod(y, q, p, r),  MP_OKAY);
    ExpectIntNE(mp_cmp_d(r, 1),  MP_EQ);
    /* clear them */
    mp_clear(p); mp_clear(e); mp_clear(q);
    mp_clear(g); mp_clear(y); mp_clear(r);
    #endif /* WOLFSSL_PUBLIC_MP && !WOLFSSL_SMALL_STACK */

    XMEMSET(&key, 0, sizeof(DhKey));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_InitDhKey(&key), 0);

    /* Set DH parameters. */
    ExpectIntEQ(wc_DhSetCheckKey(&key, dsa_dh_p, sizeof(dsa_dh_p),
                dsa_dh_g, sizeof(dsa_dh_g), dsa_dh_q, sizeof(dsa_dh_q),
                0, &rng), 0);

    /* sanity: agree with g (valid subgroup element). This should succeed */
    agreeSz = sizeof(agree);
    ExpectIntEQ(wc_DhAgree(&key, agree, &agreeSz, priv, privSz,
                            dsa_dh_g, sizeof(dsa_dh_g)), 0);

    /* y_bad is not in the order-q subgroup. This should be rejected with
     * error DH_CHECK_PUB_E.*/
    agreeSz = sizeof(agree);
    ExpectIntEQ(wc_DhAgree(&key, agree, &agreeSz, priv, privSz,
                            dsa_dh_y_bad, sizeof(dsa_dh_y_bad)),
                            DH_CHECK_PUB_E);

    wc_FreeDhKey(&key);
    wc_FreeRng(&rng);
#endif /* !NO_DH && !defined(WOLFSSL_SP_MATH) && !HAVE_SELFTEST && etc... */
    return EXPECT_RESULT();
}

/*
 * Testing wc_DhSetKey() / wc_DhSetKey_ex() / wc_DhSetCheckKey() bad args and
 * the untrusted-prime-check path: a known FFDHE prime short-circuits the
 * primality test (XMEMCMP fast-path in _DhSetKey), a trusted key skips the
 * primality test entirely, and an untrusted, non-table prime goes through
 * the generic mp_prime_is_prime(_ex) check and is rejected.
 */
int test_wc_DhSetKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(HAVE_PUBLIC_FFDHE) && defined(HAVE_FFDHE_2048) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    DhKey key;
    WC_RNG rng;
    const DhParams* params = NULL;
    byte g[] = { 0x02 };
    byte notPrime[] = { 0x04 }; /* even -> not prime, tiny -> fast reject */

    XMEMSET(&key, 0, sizeof(DhKey));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(params = wc_Dh_ffdhe2048_Get());

    /* bad args: wc_DhSetKey */
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    if (params != NULL) {
        ExpectIntEQ(wc_DhSetKey(NULL, params->p, params->p_len, params->g,
            params->g_len), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhSetKey(&key, NULL, params->p_len, params->g,
            params->g_len), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhSetKey(&key, params->p, 0, params->g,
            params->g_len), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, NULL,
            params->g_len), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, params->g,
            0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }
    wc_FreeDhKey(&key);

    if (params != NULL) {
        /* valid: known FFDHE prime, short-circuits the primality test */
        ExpectIntEQ(wc_InitDhKey(&key), 0);
        ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, params->g,
            params->g_len), 0);
        /* Set again on the same key; the first values must be released,
         * not orphaned. */
        ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, params->g,
            params->g_len), 0);
        wc_FreeDhKey(&key);

        /* valid: wc_DhSetKey_ex with an explicit q (untrusted path; still
         * matches the known FFDHE prime, so the fast-path memcmp - not an
         * actual primality search - sets isPrime). */
        ExpectIntEQ(wc_InitDhKey(&key), 0);
    #ifdef HAVE_FFDHE_Q
        ExpectIntEQ(wc_DhSetKey_ex(&key, params->p, params->p_len,
            params->g, params->g_len, params->q, params->q_len), 0);
    #else
        ExpectIntEQ(wc_DhSetKey_ex(&key, params->p, params->p_len,
            params->g, params->g_len, NULL, 0), 0);
    #endif
        wc_FreeDhKey(&key);
    }

    /* wc_DhSetCheckKey: trusted=1 skips the primality test entirely, so a
     * non-prime p is accepted. */
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetCheckKey(&key, notPrime, sizeof(notPrime), g,
        sizeof(g), NULL, 0, 1, NULL), 0);
    wc_FreeDhKey(&key);

    /* wc_DhSetCheckKey: untrusted, non-FFDHE-table p forces the generic
     * mp_prime_is_prime_ex(rng) / mp_prime_is_prime(NULL) path; the value
     * is even (not prime) so both are rejected without a costly search. */
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetCheckKey(&key, notPrime, sizeof(notPrime), g,
        sizeof(g), NULL, 0, 0, &rng), WC_NO_ERR_TRACE(DH_CHECK_PUB_E));
    wc_FreeDhKey(&key);
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetCheckKey(&key, notPrime, sizeof(notPrime), g,
        sizeof(g), NULL, 0, 0, NULL), WC_NO_ERR_TRACE(DH_CHECK_PUB_E));
    wc_FreeDhKey(&key);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/*
 * _DhSetKey must not strip p or g to nothing and must reject a generator
 * outside [2, p-1], on both the trusted and the untrusted path.
 */
int test_wc_DhSetKey_g_range(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(HAVE_PUBLIC_FFDHE) && \
    defined(HAVE_FFDHE_2048) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    DhKey key;
    const DhParams* params = NULL;
    byte zero[] = { 0x00 };
    byte one[] = { 0x01 };
    byte two[] = { 0x02 };
    byte zeroTwo[] = { 0x00, 0x02 };
    byte gBuf[256];

    XMEMSET(&key, 0, sizeof(DhKey));
    ExpectNotNull(params = wc_Dh_ffdhe2048_Get());
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    if (params != NULL) {
        /* g = { 0x00 } is empty once the leading zero is stripped */
        ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, zero,
            sizeof(zero)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhSetKey_ex(&key, params->p, params->p_len, zero,
            sizeof(zero), NULL, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, one,
            sizeof(one)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhSetKey_ex(&key, params->p, params->p_len, one,
            sizeof(one), NULL, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* g = p */
        ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, params->p,
            params->p_len), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* g = p - 1 has order 2; g = p - 2 is the largest valid */
        if (params->p_len <= sizeof(gBuf)) {
            XMEMCPY(gBuf, params->p, params->p_len);
            gBuf[params->p_len - 1] -= 1;
            ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, gBuf,
                params->p_len), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_DhSetKey_ex(&key, params->p, params->p_len, gBuf,
                params->p_len, NULL, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            gBuf[params->p_len - 1] -= 1;
            ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, gBuf,
                params->p_len), 0);
        }
        /* a leading zero on a valid g is still accepted */
        ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, zeroTwo,
            sizeof(zeroTwo)), 0);
    }
    /* p = { 0x00 } is empty once the leading zero is stripped */
    ExpectIntEQ(wc_DhSetKey(&key, zero, sizeof(zero), two, sizeof(two)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_FreeDhKey(&key);
#endif
    return EXPECT_RESULT();
}

/*
 * wc_DhSetKey_ex validates untrusted parameters, so it must reject a composite
 * modulus even when that composite is a strong pseudoprime to the fixed
 * small-prime Miller-Rabin bases. n = 341550071728321 = 10670053 * 32010157 is
 * a strong pseudoprime to bases 2, 3, 5, 7, 11, 13, 17 and 19, which the
 * deterministic fixed-base test wrongly accepts as prime. Random-witness
 * testing rejects it. As with the library's own primality check, rejection is
 * probabilistic: eight random Miller-Rabin rounds leave a negligible
 * (well under 1e-4) chance of accepting the composite, so a one-off failure
 * here is statistical, not a regression.
 */
int test_wc_DhSetKey_ex_pseudoprime(void)
{
    EXPECT_DECLS;
    /* wc_DhSetKey_ex takes no RNG, so it has to create one to get random
     * witnesses. Builds that cannot allocate it fall back to the fixed-base
     * test by design, and that test accepts this composite. */
#if !defined(NO_DH) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WC_NO_RNG) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(WOLFSSL_STATIC_MEMORY)
    DhKey key;
    /* n = 341550071728321, big-endian. */
    byte p[] = { 0x01, 0x36, 0xA3, 0x52, 0xB2, 0xC8, 0xC1 };
    byte g[] = { 0x02 };

    XMEMSET(&key, 0, sizeof(key));

    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetKey_ex(&key, p, sizeof(p), g, sizeof(g), NULL, 0),
        WC_NO_ERR_TRACE(DH_CHECK_PUB_E));
    wc_FreeDhKey(&key);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_DhSetNamedKey(), wc_DhGetNamedKeyParamSize(),
 * wc_DhCopyNamedKey() and wc_DhCmpNamedKey().
 */
int test_wc_DhSetNamedKey_and_helpers(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(HAVE_PUBLIC_FFDHE) && defined(HAVE_FFDHE_2048) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    DhKey key;
    const DhParams* p2048 = NULL;
    word32 pSz = 0, gSz = 0, qSz = 0;
    byte pOut[TEST_DH_BUF_SIZE];
    byte gOut[TEST_DH_BUF_SIZE];
    byte qOut[TEST_DH_BUF_SIZE];

    ExpectNotNull(p2048 = wc_Dh_ffdhe2048_Get());

    /* wc_DhSetNamedKey: unknown name -> default case leaves p/g NULL,
     * _DhSetKey then rejects with BAD_FUNC_ARG (p==NULL). */
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&key, 9999), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_FreeDhKey(&key);

    /* valid named groups: exercise each HAVE_FFDHE_* case arm. */
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&key, WC_FFDHE_2048), 0);
    wc_FreeDhKey(&key);
#ifdef HAVE_FFDHE_3072
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&key, WC_FFDHE_3072), 0);
    wc_FreeDhKey(&key);
#endif
#ifdef HAVE_FFDHE_4096
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&key, WC_FFDHE_4096), 0);
    wc_FreeDhKey(&key);
#endif

    /* wc_DhGetNamedKeyParamSize: NULL out pointers (each skipped
     * independently), unknown name (all sizes stay 0), valid name. */
    ExpectIntEQ(wc_DhGetNamedKeyParamSize(WC_FFDHE_2048, &pSz, &gSz, &qSz),
        0);
    ExpectIntEQ(pSz, p2048 != NULL ? p2048->p_len : 0);
    ExpectIntEQ(wc_DhGetNamedKeyParamSize(WC_FFDHE_2048, NULL, &gSz, &qSz),
        0);
    ExpectIntEQ(wc_DhGetNamedKeyParamSize(WC_FFDHE_2048, &pSz, NULL, &qSz),
        0);
    ExpectIntEQ(wc_DhGetNamedKeyParamSize(WC_FFDHE_2048, &pSz, &gSz, NULL),
        0);
    pSz = 1234; gSz = 1234; qSz = 1234;
    ExpectIntEQ(wc_DhGetNamedKeyParamSize(9999, &pSz, &gSz, &qSz), 0);
    ExpectIntEQ(pSz, 0);
    ExpectIntEQ(gSz, 0);
    ExpectIntEQ(qSz, 0);

    /* wc_DhCopyNamedKey: NULL output buffers (each skipped independently
     * both for the copy and the size-out); unknown name (pC/gC/qC stay
     * NULL, only the *Sz outs are touched, left at 0). */
    if (p2048 != NULL) {
        XMEMSET(pOut, 0, sizeof(pOut));
        XMEMSET(gOut, 0, sizeof(gOut));
        XMEMSET(qOut, 0, sizeof(qOut));
        pSz = sizeof(pOut); gSz = sizeof(gOut); qSz = sizeof(qOut);
        ExpectIntEQ(wc_DhCopyNamedKey(WC_FFDHE_2048, pOut, &pSz, gOut, &gSz,
            qOut, &qSz), 0);
        ExpectIntEQ(pSz, p2048->p_len);
        ExpectIntEQ(XMEMCMP(pOut, p2048->p, pSz), 0);
        ExpectIntEQ(XMEMCMP(gOut, p2048->g, gSz), 0);
    }
    ExpectIntEQ(wc_DhCopyNamedKey(WC_FFDHE_2048, NULL, NULL, NULL, NULL,
        NULL, NULL), 0);
    pSz = 999; gSz = 999; qSz = 999;
    ExpectIntEQ(wc_DhCopyNamedKey(9999, pOut, &pSz, gOut, &gSz, qOut, &qSz),
        0);
    ExpectIntEQ(pSz, 0);
    ExpectIntEQ(gSz, 0);
    ExpectIntEQ(qSz, 0);

    /* wc_DhCmpNamedKey: goodName false (unknown name -> cmp stays 0);
     * goodName true with a full p/g/q match (cmp=1); mismatched p, g and q
     * in turn (cmp=0 each time); matching p/g with noQ=1 and a corrupted q
     * (q ignored -> cmp=1). DhParams has no q/q_len member at all unless
     * HAVE_FFDHE_Q, so every p2048->q/q_len use below is guarded; without
     * HAVE_FFDHE_Q, noQ=1 with a NULL/0 q exercises the same p/g compare
     * logic (the q-compare operand of the cmp expression is skipped either
     * way when noQ is true). */
    if (p2048 != NULL) {
#ifdef HAVE_FFDHE_Q
        ExpectIntEQ(wc_DhCmpNamedKey(9999, 0, p2048->p, p2048->p_len,
            p2048->g, p2048->g_len, p2048->q, p2048->q_len), 0);
        ExpectIntEQ(wc_DhCmpNamedKey(WC_FFDHE_2048, 0, p2048->p,
            p2048->p_len, p2048->g, p2048->g_len, p2048->q, p2048->q_len),
            1);

        XMEMCPY(pOut, p2048->p, p2048->p_len);
        pOut[0] ^= 0x01;
        ExpectIntEQ(wc_DhCmpNamedKey(WC_FFDHE_2048, 0, pOut, p2048->p_len,
            p2048->g, p2048->g_len, p2048->q, p2048->q_len), 0);

        XMEMCPY(gOut, p2048->g, p2048->g_len);
        gOut[0] ^= 0x01;
        ExpectIntEQ(wc_DhCmpNamedKey(WC_FFDHE_2048, 0, p2048->p,
            p2048->p_len, gOut, p2048->g_len, p2048->q, p2048->q_len), 0);

        XMEMCPY(qOut, p2048->q, p2048->q_len);
        qOut[0] ^= 0x01;
        ExpectIntEQ(wc_DhCmpNamedKey(WC_FFDHE_2048, 0, p2048->p,
            p2048->p_len, p2048->g, p2048->g_len, qOut, p2048->q_len), 0);
        ExpectIntEQ(wc_DhCmpNamedKey(WC_FFDHE_2048, 1, p2048->p,
            p2048->p_len, p2048->g, p2048->g_len, qOut, p2048->q_len), 1);
        /* q of the wrong length, with p and g matching and q not skipped. */
        ExpectIntEQ(wc_DhCmpNamedKey(WC_FFDHE_2048, 0, p2048->p,
            p2048->p_len, p2048->g, p2048->g_len, p2048->q,
            p2048->q_len - 1), 0);
#else
        ExpectIntEQ(wc_DhCmpNamedKey(9999, 1, p2048->p, p2048->p_len,
            p2048->g, p2048->g_len, NULL, 0), 0);
        ExpectIntEQ(wc_DhCmpNamedKey(WC_FFDHE_2048, 1, p2048->p,
            p2048->p_len, p2048->g, p2048->g_len, NULL, 0), 1);

        XMEMCPY(pOut, p2048->p, p2048->p_len);
        pOut[0] ^= 0x01;
        ExpectIntEQ(wc_DhCmpNamedKey(WC_FFDHE_2048, 1, pOut, p2048->p_len,
            p2048->g, p2048->g_len, NULL, 0), 0);

        XMEMCPY(gOut, p2048->g, p2048->g_len);
        gOut[0] ^= 0x01;
        ExpectIntEQ(wc_DhCmpNamedKey(WC_FFDHE_2048, 1, p2048->p,
            p2048->p_len, gOut, p2048->g_len, NULL, 0), 0);
#endif
    }
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_DhGenerateKeyPair() / wc_DhGeneratePublic() bad args.
 */
int test_wc_DhGenerateKeyPair_bad_args(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(HAVE_FFDHE_2048) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    DhKey key;
    WC_RNG rng;
    byte priv[TEST_DH_BUF_SIZE];
    byte pub[TEST_DH_BUF_SIZE];
    word32 privSz = sizeof(priv), pubSz = sizeof(pub);

    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&key, WC_FFDHE_2048), 0);

    ExpectIntEQ(wc_DhGenerateKeyPair(NULL, &rng, priv, &privSz, pub, &pubSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, NULL, priv, &privSz, pub, &pubSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, NULL, &privSz, pub, &pubSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, NULL, pub, &pubSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, NULL,
        &pubSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, pub, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_DhGeneratePublic(NULL, priv, 1, pub, &pubSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhGeneratePublic(&key, NULL, 1, pub, &pubSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhGeneratePublic(&key, priv, 0, pub, &pubSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhGeneratePublic(&key, priv, 1, NULL, &pubSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhGeneratePublic(&key, priv, 1, pub, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_FreeDhKey(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/*
 * Full key-generation + agreement round trip across every enabled FFDHE
 * named group. Exercises GeneratePrivateDh186 (q known from the named
 * group), GeneratePublicDh's SP-accelerated dispatch (2048/3072/4096, when
 * WOLFSSL_HAVE_SP_DH is compiled in) and its generic mp_exptmod fallback,
 * and the wc_DhAgree_Sync body (peer-key validation, SP dispatch, generic
 * fallback, and the constant-time fold-back via wc_DhAgree_ct).
 */
int test_wc_DhGenerateKeyPair_and_Agree(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_KCAPI_DH)
    DhKey aliceKey, bobKey;
    WC_RNG rng;
    byte alicePriv[TEST_DH_BUF_SIZE], alicePub[TEST_DH_BUF_SIZE];
    byte bobPriv[TEST_DH_BUF_SIZE], bobPub[TEST_DH_BUF_SIZE];
    byte aliceAgree[TEST_DH_BUF_SIZE], bobAgree[TEST_DH_BUF_SIZE];
    word32 alicePrivSz, alicePubSz, bobPrivSz, bobPubSz;
    word32 aliceAgreeSz, bobAgreeSz;
    static const int groups[] = {
    #ifdef HAVE_FFDHE_2048
        WC_FFDHE_2048,
    #endif
    #ifdef HAVE_FFDHE_3072
        WC_FFDHE_3072,
    #endif
    #ifdef HAVE_FFDHE_4096
        WC_FFDHE_4096,
    #endif
        0 /* keep the array non-empty when no HAVE_FFDHE_* is enabled */
    };
    size_t i;

    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i + 1 < sizeof(groups) / sizeof(groups[0]); i++) {
        XMEMSET(&aliceKey, 0, sizeof(aliceKey));
        XMEMSET(&bobKey, 0, sizeof(bobKey));
        ExpectIntEQ(wc_InitDhKey(&aliceKey), 0);
        ExpectIntEQ(wc_InitDhKey(&bobKey), 0);
        ExpectIntEQ(wc_DhSetNamedKey(&aliceKey, groups[i]), 0);
        ExpectIntEQ(wc_DhSetNamedKey(&bobKey, groups[i]), 0);

        alicePrivSz = sizeof(alicePriv);
        alicePubSz = sizeof(alicePub);
        ExpectIntEQ(wc_DhGenerateKeyPair(&aliceKey, &rng, alicePriv,
            &alicePrivSz, alicePub, &alicePubSz), 0);

        bobPrivSz = sizeof(bobPriv);
        bobPubSz = sizeof(bobPub);
        ExpectIntEQ(wc_DhGenerateKeyPair(&bobKey, &rng, bobPriv, &bobPrivSz,
            bobPub, &bobPubSz), 0);

        aliceAgreeSz = sizeof(aliceAgree);
        ExpectIntEQ(wc_DhAgree(&aliceKey, aliceAgree, &aliceAgreeSz,
            alicePriv, alicePrivSz, bobPub, bobPubSz), 0);
        bobAgreeSz = sizeof(bobAgree);
        ExpectIntEQ(wc_DhAgree(&bobKey, bobAgree, &bobAgreeSz, bobPriv,
            bobPrivSz, alicePub, alicePubSz), 0);
        ExpectIntEQ(aliceAgreeSz, bobAgreeSz);
        ExpectIntEQ(XMEMCMP(aliceAgree, bobAgree, aliceAgreeSz), 0);

        /* wc_DhAgree bad args (all-valid baseline is the call above) */
        ExpectIntEQ(wc_DhAgree(NULL, aliceAgree, &aliceAgreeSz, alicePriv,
            alicePrivSz, bobPub, bobPubSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhAgree(&aliceKey, NULL, &aliceAgreeSz, alicePriv,
            alicePrivSz, bobPub, bobPubSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhAgree(&aliceKey, aliceAgree, NULL, alicePriv,
            alicePrivSz, bobPub, bobPubSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhAgree(&aliceKey, aliceAgree, &aliceAgreeSz, NULL,
            alicePrivSz, bobPub, bobPubSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhAgree(&aliceKey, aliceAgree, &aliceAgreeSz,
            alicePriv, alicePrivSz, NULL, bobPubSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* constant-time variant of the same exchange, plus its own bad
         * args and the too-small-buffer BUFFER_E path. */
        aliceAgreeSz = sizeof(aliceAgree);
        ExpectIntEQ(wc_DhAgree_ct(&aliceKey, aliceAgree, &aliceAgreeSz,
            alicePriv, alicePrivSz, bobPub, bobPubSz), 0);
        ExpectIntEQ(wc_DhAgree_ct(NULL, aliceAgree, &aliceAgreeSz,
            alicePriv, alicePrivSz, bobPub, bobPubSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhAgree_ct(&aliceKey, NULL, &aliceAgreeSz, alicePriv,
            alicePrivSz, bobPub, bobPubSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhAgree_ct(&aliceKey, aliceAgree, NULL, alicePriv,
            alicePrivSz, bobPub, bobPubSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhAgree_ct(&aliceKey, aliceAgree, &aliceAgreeSz, NULL,
            alicePrivSz, bobPub, bobPubSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_DhAgree_ct(&aliceKey, aliceAgree, &aliceAgreeSz,
            alicePriv, alicePrivSz, NULL, bobPubSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        aliceAgreeSz = 1;
        ExpectIntEQ(wc_DhAgree_ct(&aliceKey, aliceAgree, &aliceAgreeSz,
            alicePriv, alicePrivSz, bobPub, bobPubSz),
            WC_NO_ERR_TRACE(BUFFER_E));

        wc_FreeDhKey(&aliceKey);
        wc_FreeDhKey(&bobKey);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/* KCAPI DH has no constant-time agreement or public-key-only generation. */
int test_wc_DhKcapi_not_compiled_in(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(WOLFSSL_KCAPI_DH) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    DhKey key;
    byte priv[TEST_DH_BUF_SIZE];
    byte pub[TEST_DH_BUF_SIZE];
    byte agree[TEST_DH_BUF_SIZE];
    word32 pubSz = (word32)sizeof(pub);
    word32 agreeSz = (word32)sizeof(agree);

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(priv, 0x01, sizeof(priv));
    XMEMSET(pub, 0x02, sizeof(pub));
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhGeneratePublic(&key, priv, (word32)sizeof(priv), pub,
        &pubSz), WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    ExpectIntEQ(wc_DhAgree_ct(&key, agree, &agreeSz, priv,
        (word32)sizeof(priv), pub, (word32)sizeof(pub)),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    wc_FreeDhKey(&key);
#endif
    return EXPECT_RESULT();
}

/*
 * WC_DH_NONBLOCK: drives the incremental sp_DhExp_*_nb state machine in
 * wc_DhAgree_Sync (both the cached-pubkey-validation branch and the nb
 * dispatch itself), pairing with the default (key->nb == NULL) path
 * exercised by every other test in this file.
 */
int test_wc_DhAgree_nonblock(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(WC_DH_NONBLOCK) && defined(HAVE_FFDHE_2048) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    DhKey aliceKey, bobKey;
    WC_RNG rng;
    DhNb nb;
    byte alicePriv[TEST_DH_BUF_SIZE], alicePub[TEST_DH_BUF_SIZE];
    byte bobPriv[TEST_DH_BUF_SIZE], bobPub[TEST_DH_BUF_SIZE];
    byte agree[TEST_DH_BUF_SIZE];
    word32 alicePrivSz = sizeof(alicePriv), alicePubSz = sizeof(alicePub);
    word32 bobPrivSz = sizeof(bobPriv), bobPubSz = sizeof(bobPub);
    word32 agreeSz;
    int ret;
    int rounds;

    XMEMSET(&aliceKey, 0, sizeof(aliceKey));
    XMEMSET(&bobKey, 0, sizeof(bobKey));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_InitDhKey(&aliceKey), 0);
    ExpectIntEQ(wc_InitDhKey(&bobKey), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&aliceKey, WC_FFDHE_2048), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&bobKey, WC_FFDHE_2048), 0);

    ExpectIntEQ(wc_DhGenerateKeyPair(&aliceKey, &rng, alicePriv,
        &alicePrivSz, alicePub, &alicePubSz), 0);
    ExpectIntEQ(wc_DhGenerateKeyPair(&bobKey, &rng, bobPriv, &bobPrivSz,
        bobPub, &bobPubSz), 0);

    XMEMSET(&nb, 0, sizeof(nb));
    ExpectIntEQ(wc_DhSetNonBlock(&aliceKey, &nb), 0);
    ExpectIntEQ(wc_DhSetNonBlock(NULL, &nb), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* first op: key->nb->pubKeyValidated starts unset, so the peer-key
     * validation runs and caches its result. */
    ret = WC_NO_ERR_TRACE(MP_WOULDBLOCK);
    for (rounds = 0; ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK) && rounds < 200000;
            rounds++) {
        agreeSz = sizeof(agree);
        ret = wc_DhAgree(&aliceKey, agree, &agreeSz, alicePriv, alicePrivSz,
            bobPub, bobPubSz);
    }
    ExpectIntEQ(ret, 0);

    /* second op on the same nb-attached key: pubKeyValidated was cleared
     * after the first op completed, so this re-enters the same validation
     * + dispatch path a second time. */
    ret = WC_NO_ERR_TRACE(MP_WOULDBLOCK);
    for (rounds = 0; ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK) && rounds < 200000;
            rounds++) {
        agreeSz = sizeof(agree);
        ret = wc_DhAgree(&aliceKey, agree, &agreeSz, alicePriv, alicePrivSz,
            bobPub, bobPubSz);
    }
    ExpectIntEQ(ret, 0);

    /* disable non-blocking mode (nb == NULL) */
    ExpectIntEQ(wc_DhSetNonBlock(&aliceKey, NULL), 0);
    agreeSz = sizeof(agree);
    ExpectIntEQ(wc_DhAgree(&aliceKey, agree, &agreeSz, alicePriv,
        alicePrivSz, bobPub, bobPubSz), 0);

    wc_FreeDhKey(&aliceKey);
    wc_FreeDhKey(&bobKey);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_DhImportKeyPair() / wc_DhExportKeyPair() (WOLFSSL_DH_EXTRA).
 */
int test_wc_DhImportExportKeyPair(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(WOLFSSL_DH_EXTRA) && defined(HAVE_FFDHE_2048) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    DhKey key;
    WC_RNG rng;
    byte priv[TEST_DH_BUF_SIZE], pub[TEST_DH_BUF_SIZE];
    word32 privSz = sizeof(priv), pubSz = sizeof(pub);
    byte privOut[TEST_DH_BUF_SIZE], pubOut[TEST_DH_BUF_SIZE];
    word32 privOutSz, pubOutSz;

    XMEMSET(&key, 0, sizeof(key));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&key, WC_FFDHE_2048), 0);
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, pub, &pubSz),
        0);
    wc_FreeDhKey(&key);

    /* bad args */
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhImportKeyPair(NULL, priv, privSz, pub, pubSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* neither priv nor pub supplied -> BAD_FUNC_ARG */
    ExpectIntEQ(wc_DhImportKeyPair(&key, NULL, 0, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* priv only */
    ExpectIntEQ(wc_DhImportKeyPair(&key, priv, privSz, NULL, 0), 0);
    wc_FreeDhKey(&key);

    /* pub only */
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhImportKeyPair(&key, NULL, 0, pub, pubSz), 0);
    wc_FreeDhKey(&key);

    /* both */
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhImportKeyPair(&key, priv, privSz, pub, pubSz), 0);
    /* Import again into the same key; the first values must be released,
     * not orphaned. */
    ExpectIntEQ(wc_DhImportKeyPair(&key, priv, privSz, pub, pubSz), 0);

    /* export bad args */
    privOutSz = sizeof(privOut);
    pubOutSz = sizeof(pubOut);
    ExpectIntEQ(wc_DhExportKeyPair(NULL, privOut, &privOutSz, pubOut,
        &pubOutSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhExportKeyPair(&key, privOut, NULL, pubOut, &pubOutSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhExportKeyPair(&key, privOut, &privOutSz, pubOut, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* valid: neither priv nor pub requested (guard is all-false) */
    ExpectIntEQ(wc_DhExportKeyPair(&key, NULL, NULL, NULL, NULL), 0);

    /* valid: full export */
    privOutSz = sizeof(privOut);
    pubOutSz = sizeof(pubOut);
    ExpectIntEQ(wc_DhExportKeyPair(&key, privOut, &privOutSz, pubOut,
        &pubOutSz), 0);
    ExpectIntEQ(XMEMCMP(privOut, priv, privOutSz), 0);
    ExpectIntEQ(XMEMCMP(pubOut, pub, pubOutSz), 0);

    /* buffer too small, priv then pub */
    privOutSz = 1;
    ExpectIntEQ(wc_DhExportKeyPair(&key, privOut, &privOutSz, NULL, NULL),
        WC_NO_ERR_TRACE(BUFFER_E));
    pubOutSz = 1;
    ExpectIntEQ(wc_DhExportKeyPair(&key, NULL, NULL, pubOut, &pubOutSz),
        WC_NO_ERR_TRACE(BUFFER_E));

    wc_FreeDhKey(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_DhCheckPubKey() / wc_DhCheckPubKey_ex() (the file-static
 * _ffc_validate_public_key, reached only through these two thin wrappers).
 */
int test_wc_DhCheckPubKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(HAVE_PUBLIC_FFDHE) && defined(HAVE_FFDHE_2048) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    DhKey key;
    WC_RNG rng;
    const DhParams* params = NULL;
    byte priv[TEST_DH_BUF_SIZE], pub[TEST_DH_BUF_SIZE];
    word32 privSz = sizeof(priv), pubSz = sizeof(pub);
    byte tiny[1] = { 0x01 };

    XMEMSET(&key, 0, sizeof(key));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(params = wc_Dh_ffdhe2048_Get());

    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&key, WC_FFDHE_2048), 0);
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, pub, &pubSz),
        0);

    /* bad args */
    ExpectIntEQ(wc_DhCheckPubKey(NULL, pub, pubSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhCheckPubKey(&key, NULL, pubSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhCheckPubKey_ex(NULL, pub, pubSz, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhCheckPubKey_ex(&key, NULL, pubSz, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* valid: uses key->q (named group, q known) */
    ExpectIntEQ(wc_DhCheckPubKey(&key, pub, pubSz), 0);
    if (params != NULL) {
        /* valid: explicit prime (q) override */
    #ifdef HAVE_FFDHE_Q
        ExpectIntEQ(wc_DhCheckPubKey_ex(&key, pub, pubSz, params->q,
            params->q_len), 0);
    #endif

        /* invalid: pub >= p - 1 (use p itself, definitely out of range) */
        ExpectIntEQ(wc_DhCheckPubKey(&key, params->p, params->p_len),
            WC_NO_ERR_TRACE(MP_CMP_E));
    }

    /* invalid: pub < 2 */
    ExpectIntEQ(wc_DhCheckPubKey(&key, tiny, sizeof(tiny)),
        WC_NO_ERR_TRACE(MP_CMP_E));

    wc_FreeDhKey(&key);

    if (params != NULL) {
        /* key with no q known: the order-q subgroup check is skipped
         * entirely (prime==NULL && mp_iszero(&key->q)==MP_NO is false). */
        ExpectIntEQ(wc_InitDhKey(&key), 0);
        ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, params->g,
            params->g_len), 0);
        ExpectIntEQ(wc_DhCheckPubKey(&key, pub, pubSz), 0);
        wc_FreeDhKey(&key);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_DhCheckPrivKey() / wc_DhCheckPrivKey_ex().
 */
int test_wc_DhCheckPrivKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(HAVE_PUBLIC_FFDHE) && defined(HAVE_FFDHE_2048) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    DhKey key;
    WC_RNG rng;
    const DhParams* params = NULL;
    byte priv[TEST_DH_BUF_SIZE], pub[TEST_DH_BUF_SIZE];
    word32 privSz = sizeof(priv), pubSz = sizeof(pub);
    byte zero[1] = { 0x00 };

    XMEMSET(&key, 0, sizeof(key));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(params = wc_Dh_ffdhe2048_Get());
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&key, WC_FFDHE_2048), 0);
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, pub, &pubSz),
        0);

    /* bad args */
    ExpectIntEQ(wc_DhCheckPrivKey(NULL, priv, privSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhCheckPrivKey(&key, NULL, privSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhCheckPrivKey_ex(NULL, priv, privSz, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhCheckPrivKey_ex(&key, NULL, privSz, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* valid: key->q known */
    ExpectIntEQ(wc_DhCheckPrivKey(&key, priv, privSz), 0);
    /* invalid: priv == 0 */
    ExpectIntEQ(wc_DhCheckPrivKey(&key, zero, sizeof(zero)),
        WC_NO_ERR_TRACE(MP_CMP_E));

    if (params != NULL) {
    #ifdef HAVE_FFDHE_Q
        byte big[TEST_DH_BUF_SIZE];

        /* valid: explicit prime (q) override */
        ExpectIntEQ(wc_DhCheckPrivKey_ex(&key, priv, privSz, params->q,
            params->q_len), 0);

        /* invalid: priv > q - 1 (use q itself as priv, too big by 1) */
        XMEMSET(big, 0, sizeof(big));
        XMEMCPY(big, params->q, params->q_len);
        ExpectIntEQ(wc_DhCheckPrivKey(&key, big, params->q_len),
            WC_NO_ERR_TRACE(DH_CHECK_PRIV_E));
    #endif
    }

    wc_FreeDhKey(&key);

    if (params != NULL) {
        /* key with no q known: only the priv==0 sanity check applies. */
        ExpectIntEQ(wc_InitDhKey(&key), 0);
        ExpectIntEQ(wc_DhSetKey(&key, params->p, params->p_len, params->g,
            params->g_len), 0);
        ExpectIntEQ(wc_DhCheckPrivKey(&key, priv, privSz), 0);
        wc_FreeDhKey(&key);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_DhCheckKeyPair() (the file-static _ffc_pairwise_consistency_
 * test) and the WOLFSSL_VALIDATE_DH_KEYGEN generate-time equivalent.
 */
int test_wc_DhCheckKeyPair(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && defined(HAVE_FFDHE_2048) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    DhKey key;
    WC_RNG rng;
    /* zero-initialized: wc_DhGenerateKeyPair fills pub at runtime, but the
     * later read-modify-write (pub[pubSz-1] ^= 0x01) reads as uninitialized
     * to clang-tidy without this. */
    byte priv[TEST_DH_BUF_SIZE] = {0}, pub[TEST_DH_BUF_SIZE] = {0};
    word32 privSz = sizeof(priv), pubSz = sizeof(pub);

    XMEMSET(&key, 0, sizeof(key));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&key, WC_FFDHE_2048), 0);
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, pub, &pubSz),
        0);

    /* bad args */
    ExpectIntEQ(wc_DhCheckKeyPair(NULL, pub, pubSz, priv, privSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhCheckKeyPair(&key, NULL, pubSz, priv, privSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhCheckKeyPair(&key, pub, pubSz, NULL, privSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* valid pair */
    ExpectIntEQ(wc_DhCheckKeyPair(&key, pub, pubSz, priv, privSz), 0);

    /* mismatched pair: corrupt the public key */
    pub[pubSz - 1] ^= 0x01;
    ExpectIntEQ(wc_DhCheckKeyPair(&key, pub, pubSz, priv, privSz),
        WC_NO_ERR_TRACE(MP_CMP_E));

    /* private key value much shorter than its buffer */
    XMEMSET(priv, 0, sizeof(priv));
    priv[255] = 0x05;
    pubSz = sizeof(pub);
    ExpectIntEQ(wc_DhGeneratePublic(&key, priv, 256, pub, &pubSz), 0);
    ExpectIntEQ(wc_DhCheckKeyPair(&key, pub, pubSz, priv, 256), 0);
    ExpectIntEQ(wc_DhCheckKeyPair(&key, pub, pubSz, priv + 255, 1), 0);
    priv[255] = 0x04;
    ExpectIntEQ(wc_DhCheckKeyPair(&key, pub, pubSz, priv, 256),
        WC_NO_ERR_TRACE(MP_CMP_E));

    /* zero padded to longer than p, then a value longer than p */
    priv[255] = 0x00;
    priv[256] = 0x05;
    ExpectIntEQ(wc_DhCheckKeyPair(&key, pub, pubSz, priv, 257), 0);
    priv[0] = 0x01;
    ExpectIntNE(wc_DhCheckKeyPair(&key, pub, pubSz, priv, 257), 0);

#if defined(WOLFSSL_HAVE_SP_DH) && !defined(WOLFSSL_SP_NO_2048)
    /* zero private key with a public key of 1 */
    XMEMSET(priv, 0, sizeof(priv));
    pub[0] = 0x01;
    ExpectIntEQ(wc_DhCheckKeyPair(&key, pub, 1, priv, 256),
        WC_NO_ERR_TRACE(MP_EXPTMOD_E));
#endif

    wc_FreeDhKey(&key);

    /* wc_DhGenerateKeyPair / wc_DhGeneratePublic with
     * WOLFSSL_VALIDATE_DH_KEYGEN on: exercises _ffc_validate_public_key +
     * _ffc_pairwise_consistency_test from the generate path itself. */
    ExpectIntEQ(wc_InitDhKey(&key), 0);
    ExpectIntEQ(wc_DhSetNamedKey(&key, WC_FFDHE_2048), 0);
    privSz = sizeof(priv); pubSz = sizeof(pub);
    ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, pub,
        &pubSz), 0);
    wc_FreeDhKey(&key);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_DhGenerateParams() and wc_DhExportParamsRaw() (WOLFSSL_KEY_GEN).
 */
int test_wc_DhGenerateParams_and_ExportRaw(void)
{
    EXPECT_DECLS;
/* Excludes bare WOLFSSL_SP_MATH: its reduced backend cannot generate DH
 * domain parameters (wc_DhGenerateParams returns PRIME_GEN_E), so the
 * generate-and-export flow below is only valid with the full SP math
 * (WOLFSSL_SP_MATH_ALL), fastmath or heapmath backends. */
#if !defined(NO_DH) && defined(WOLFSSL_KEY_GEN) && !defined(WOLFSSL_SP_MATH) && \
    !defined(WOLFSSL_NO_DH_GEN_PARAMS) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    DhKey dh;
    WC_RNG rng;
    /* g is found by an unbounded incrementing search (wc_DhGenerateParams),
     * so size its buffer the same as p/q rather than assuming it stays
     * small. */
    byte pOut[TEST_DH_BUF_SIZE], qOut[TEST_DH_BUF_SIZE];
    byte gOut[TEST_DH_BUF_SIZE];
    word32 pSz, qSz, gSz;
    int i;

    XMEMSET(&dh, 0, sizeof(dh));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_InitDhKey(&dh), 0);

    /* bad args */
    ExpectIntEQ(wc_DhGenerateParams(NULL, 1024, &dh),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhGenerateParams(&rng, 1024, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Generate twice into the same key: g must have order q each time, and
     * the first values must be released, not orphaned. */
    for (i = 0; i < 2; i++) {
        ExpectIntEQ(wc_DhGenerateParams(&rng, 1024, &dh), 0);
        pSz = sizeof(pOut); qSz = sizeof(qOut); gSz = sizeof(gOut);
        ExpectIntEQ(wc_DhExportParamsRaw(&dh, pOut, &pSz, qOut, &qSz, gOut,
            &gSz), 0);
        ExpectIntEQ(wc_DhCheckPubKey_ex(&dh, gOut, gSz, qOut, qSz), 0);
    }

    /* bad args */
    pSz = sizeof(pOut); qSz = sizeof(qOut); gSz = sizeof(gOut);
    ExpectIntEQ(wc_DhExportParamsRaw(NULL, pOut, &pSz, qOut, &qSz, gOut,
        &gSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhExportParamsRaw(&dh, pOut, NULL, qOut, &qSz, gOut,
        &gSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhExportParamsRaw(&dh, pOut, &pSz, qOut, NULL, gOut,
        &gSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_DhExportParamsRaw(&dh, pOut, &pSz, qOut, &qSz, gOut,
        NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* length-only query (all three buffer pointers NULL) */
    ExpectIntEQ(wc_DhExportParamsRaw(&dh, NULL, &pSz, NULL, &qSz, NULL,
        &gSz), WC_NO_ERR_TRACE(LENGTH_ONLY_E));

    /* mixed NULL (some but not all buffers NULL) -> BAD_FUNC_ARG */
    ExpectIntEQ(wc_DhExportParamsRaw(&dh, pOut, &pSz, NULL, &qSz, gOut,
        &gSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* buffer too small for each of p/q/g in turn. 0 (rather than a small
     * fixed literal) guarantees BUFFER_E regardless of the actual byte
     * length wc_DhGenerateParams happened to produce for p/q/g (g in
     * particular is found by an unbounded incrementing search, so its
     * length is not fixed). */
    pSz = 0; qSz = sizeof(qOut); gSz = sizeof(gOut);
    ExpectIntEQ(wc_DhExportParamsRaw(&dh, pOut, &pSz, qOut, &qSz, gOut,
        &gSz), WC_NO_ERR_TRACE(BUFFER_E));
    pSz = sizeof(pOut); qSz = 0; gSz = sizeof(gOut);
    ExpectIntEQ(wc_DhExportParamsRaw(&dh, pOut, &pSz, qOut, &qSz, gOut,
        &gSz), WC_NO_ERR_TRACE(BUFFER_E));
    pSz = sizeof(pOut); qSz = sizeof(qOut); gSz = 0;
    ExpectIntEQ(wc_DhExportParamsRaw(&dh, pOut, &pSz, qOut, &qSz, gOut,
        &gSz), WC_NO_ERR_TRACE(BUFFER_E));

    /* full valid export */
    pSz = sizeof(pOut); qSz = sizeof(qOut); gSz = sizeof(gOut);
    ExpectIntEQ(wc_DhExportParamsRaw(&dh, pOut, &pSz, qOut, &qSz, gOut,
        &gSz), 0);

    wc_FreeDhKey(&dh);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/*
 * WOLFSSL_NO_DH186 axis coverage for CheckDhLN: a real FFDHE prime (so the
 * untrusted primality check fast-paths via the table memcmp, no expensive
 * search) paired with synthetic q sizes drives CheckDhLN's
 * "divLen==224 || divLen==256" MC/DC pair, plus a q in neither, which must
 * still give a private key below q. Also runs under WOLFSSL_NO_DH186, where
 * CheckDhLN does not exist.
 */
int test_wc_DhGenerateKeyPair_CheckDhLN(void)
{
    EXPECT_DECLS;
/* WOLFSSL_VALIDATE_DH_KEYGEN is excluded: the synthetic q values below are
 * chosen only to hit CheckDhLN's bit-length arithmetic, not to be the real
 * subgroup order of the FFDHE-2048 (p, g) pair, so the pairwise-consistency
 * / public-key subgroup check that WOLFSSL_VALIDATE_DH_KEYGEN adds to
 * wc_DhGeneratePublic would (correctly) reject the generated key. */
#if !defined(NO_DH) && !defined(WOLFSSL_VALIDATE_DH_KEYGEN) && \
    defined(HAVE_PUBLIC_FFDHE) && defined(HAVE_FFDHE_2048) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_KCAPI_DH)
    DhKey key;
    WC_RNG rng;
    const DhParams* params = NULL;
    byte priv[TEST_DH_BUF_SIZE], pub[TEST_DH_BUF_SIZE];
    word32 privSz, pubSz;
    byte q[32];
    word32 i;
    /* q sizes: an (L,N) pair, then one in neither but not above the short
     * exponent of 29 bytes. */
    static const word32 qSz[] = { 28, 29 };

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(params = wc_Dh_ffdhe2048_Get());
    XMEMSET(q, 0x01, sizeof(q));

    for (i = 0; (params != NULL) && (i < XELEM_CNT(qSz)); i++) {
        ExpectIntEQ(wc_InitDhKey(&key), 0);
        ExpectIntEQ(wc_DhSetCheckKey(&key, params->p, params->p_len,
            params->g, params->g_len, q, qSz[i], 0, &rng), 0);
        privSz = sizeof(priv); pubSz = sizeof(pub);
        ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, pub,
            &pubSz), 0);
        ExpectIntLE(privSz, qSz[i]);
        ExpectIntEQ(wc_DhCheckPrivKey(&key, priv, privSz), 0);

        /* A buffer shorter than q does not give a shorter key. */
        privSz = qSz[i] - 1; pubSz = sizeof(pub);
        ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, pub,
            &pubSz), WC_NO_ERR_TRACE(WC_KEY_SIZE_E));
        wc_FreeDhKey(&key);
    }

    if (params != NULL) {
        /* An untrusted q too small for p gives no private key. */
        ExpectIntEQ(wc_InitDhKey(&key), 0);
        ExpectIntEQ(wc_DhSetCheckKey(&key, params->p, params->p_len,
            params->g, params->g_len, q, 25, 0, &rng), 0);
        privSz = sizeof(priv); pubSz = sizeof(pub);
        ExpectIntEQ(wc_DhGenerateKeyPair(&key, &rng, priv, &privSz, pub,
            &pubSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        wc_FreeDhKey(&key);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/* Decision-coverage drivers for the ssl_load.c DH argument guards left
 * unpaired by the functional tests. Each block names the
 * source line:condition it closes. */
int test_dh_decision_coverage(void)
{
    EXPECT_DECLS;
#if !defined(WOLFCRYPT_ONLY) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(NO_DH) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    byte p[512];
    byte g[8];
    byte bigP[4096];

    XMEMSET(p, 0, sizeof(p));
    XMEMSET(g, 0, sizeof(g));
    XMEMSET(bigP, 0, sizeof(bigP));
    p[0] = 0x01;
    g[0] = 0x02;
    bigP[0] = 0x01;
    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* --- 6024/6311:0/1 wolfSSL_CTX_SetTmpDH: ctx/p/g NULL guards ---------- */
    (void)wolfSSL_CTX_SetTmpDH(NULL, p, (int)sizeof(p), g, (int)sizeof(g));
    (void)wolfSSL_CTX_SetTmpDH(ctx, NULL, 0, g, (int)sizeof(g));
    (void)wolfSSL_CTX_SetTmpDH(ctx, p, (int)sizeof(p), NULL, 0);

    /* --- 5848:0/1 wolfSSL_SetTmpDH: pSz < minDhKeySz || > maxDhKeySz ----- */
    (void)wolfSSL_SetTmpDH(ssl, p, 1, g, (int)sizeof(g));
    (void)wolfSSL_SetTmpDH(ssl, bigP, (int)sizeof(bigP), g, (int)sizeof(g));

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}
