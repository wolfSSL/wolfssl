/* test_hqc.c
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

#ifdef WOLFSSL_HAVE_HQC
    #include <wolfssl/wolfcrypt/wc_hqc.h>
#endif
#include <wolfssl/wolfcrypt/types.h>
#include <tests/api/api.h>
#include <tests/api/test_hqc.h>

#ifdef WOLFSSL_HAVE_HQC
/* The set of compiled-in key types, used to drive the functional tests. */
static const int hqc_types[] = {
#ifdef WOLFSSL_WC_HQC_1
    WC_HQC_1,
#endif
#ifdef WOLFSSL_WC_HQC_3
    WC_HQC_3,
#endif
#ifdef WOLFSSL_WC_HQC_5
    WC_HQC_5,
#endif
};
/* Number of compiled-in key types. */
#define HQC_TYPES_CNT ((int)(sizeof(hqc_types) / sizeof(hqc_types[0])))

/* Initialize a key and record that it was initialized.
 *
 * Called inside an expectation: once an expectation has failed the call is
 * skipped and the key stays marked as not initialized. wc_HqcKey_Init() checks
 * its arguments before it touches the key, so a key that failed to initialize
 * is also left marked as not initialized.
 *
 * @param [in]  key     HQC key object.
 * @param [in]  type    Parameter set.
 * @param [out] inited  Set to 1 when the key was initialized.
 *
 * @return  0 on success.
 * @return  Other value from wc_HqcKey_Init() on failure.
 */
static int hqc_key_init(HqcKey* key, int type, int* inited)
{
    int ret = wc_HqcKey_Init(key, type, NULL, INVALID_DEVID);

    if (ret == 0) {
        *inited = 1;
    }
    return ret;
}

/* Free a key only when it was initialized.
 *
 * Called whatever the state of the expectations, so that an initialized key is
 * always freed.
 *
 * @param [in]      key     HQC key object.
 * @param [in, out] inited  1 when the key was initialized. Set to 0.
 *
 * @return  0 when the key was not initialized or was freed.
 * @return  Other value from wc_HqcKey_Free() on failure.
 */
static int hqc_key_free(HqcKey* key, int* inited)
{
    int ret = 0;

    if (*inited) {
        ret = wc_HqcKey_Free(key);
        *inited = 0;
    }
    return ret;
}
#endif

/* Check the sizes reported for each parameter set.
 *
 * @return  TEST_SUCCESS on success.
 * @return  TEST_FAIL otherwise.
 */
int test_wc_hqc_sizes(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_HQC
    static const struct {
        int type;
        word32 pk;
        word32 ct;
    } sizes[] = {
#ifdef WOLFSSL_WC_HQC_1
        { WC_HQC_1, 2241, 4433 },
#endif
#ifdef WOLFSSL_WC_HQC_3
        { WC_HQC_3, 4514, 8978 },
#endif
#ifdef WOLFSSL_WC_HQC_5
        { WC_HQC_5, 7237, 14421 },
#endif
    };
    HqcKey* key = NULL;
    word32 len = 0;
    int keyInit = 0;
    int freeRet;
    int i;

    key = (HqcKey*)XMALLOC(sizeof(*key), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(key);

    for (i = 0; (i < (int)(sizeof(sizes) / sizeof(sizes[0]))) &&
        EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(hqc_key_init(key, sizes[i].type, &keyInit), 0);
        ExpectIntEQ(wc_HqcKey_PublicKeySize(key, &len), 0);
        ExpectIntEQ(len, sizes[i].pk);
        ExpectIntEQ(wc_HqcKey_CipherTextSize(key, &len), 0);
        ExpectIntEQ(len, sizes[i].ct);
        ExpectIntEQ(wc_HqcKey_PrivateKeySize(key, &len), 0);
        ExpectIntEQ(len, WC_HQC_SEED_SZ);
        ExpectIntEQ(wc_HqcKey_SharedSecretSize(key, &len), 0);
        ExpectIntEQ(len, WC_HQC_SS_SZ);
        freeRet = hqc_key_free(key, &keyInit);
        ExpectIntEQ(freeRet, 0);
    }

    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* Check argument validation of all API functions.
 *
 * @return  TEST_SUCCESS on success.
 * @return  TEST_FAIL otherwise.
 */
int test_wc_hqc_bad_args(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_HQC
    HqcKey* key = NULL;
    word32 len = 0;
    word32 pkLen = 0;
    word32 ctLen = 0;
    byte small[WC_HQC_MAX_ENC_RAND_SZ + 1];
    byte* buf = NULL;
    int type = hqc_types[0];
    int keyInit = 0;
    int freeRet;
#ifndef WC_NO_RNG
    WC_RNG rng;

    /* Only used as a non-NULL WC_RNG*; paths using it fail before it is
     * dereferenced. */
    XMEMSET(&rng, 0, sizeof(rng));
#endif

    XMEMSET(small, 0, sizeof(small));
    key = (HqcKey*)XMALLOC(sizeof(*key), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(key);
    buf = (byte*)XMALLOC(WC_HQC_MAX_CIPHER_TEXT_SIZE, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(buf);

#ifndef WC_NO_CONSTRUCTORS
    ExpectIntEQ(wc_HqcKey_Delete(NULL, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectNull(wc_HqcKey_New(-1, NULL, INVALID_DEVID));
#endif
    ExpectIntEQ(wc_HqcKey_Free(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Init: NULL key and invalid types. */
    ExpectIntEQ(wc_HqcKey_Init(NULL, type, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_Init(key, -1, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_Init(key, WC_HQC_5 + 1, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef WOLFSSL_WC_HQC_1
    ExpectIntEQ(wc_HqcKey_Init(key, WC_HQC_1, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif
#ifndef WOLFSSL_WC_HQC_3
    ExpectIntEQ(wc_HqcKey_Init(key, WC_HQC_3, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif
#ifndef WOLFSSL_WC_HQC_5
    ExpectIntEQ(wc_HqcKey_Init(key, WC_HQC_5, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
#endif
    ExpectIntEQ(hqc_key_init(key, type, &keyInit), 0);

    /* Size queries. */
    ExpectIntEQ(wc_HqcKey_PublicKeySize(NULL, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_PublicKeySize(key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_PrivateKeySize(NULL, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_PrivateKeySize(key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_CipherTextSize(NULL, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_CipherTextSize(key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_SharedSecretSize(NULL, &len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_SharedSecretSize(key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_PublicKeySize(key, &pkLen), 0);
    ExpectIntEQ(wc_HqcKey_CipherTextSize(key, &ctLen), 0);

#ifndef WOLFSSL_HQC_NO_MAKE_KEY
    ExpectIntEQ(wc_HqcKey_MakeKeyWithRandom(NULL, small, WC_HQC_SEED_SZ),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_MakeKeyWithRandom(key, NULL, WC_HQC_SEED_SZ),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_MakeKeyWithRandom(key, small, WC_HQC_SEED_SZ - 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_HqcKey_MakeKeyWithRandom(key, small, WC_HQC_SEED_SZ + 1),
        WC_NO_ERR_TRACE(BUFFER_E));
#ifndef WC_NO_RNG
    ExpectIntEQ(wc_HqcKey_MakeKey(NULL, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_MakeKey(key, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
#endif

#ifndef WOLFSSL_HQC_NO_ENCAPSULATE
    /* No public key set yet. */
    ExpectIntEQ(wc_HqcKey_EncapsulateWithRandom(key, buf, small, small,
        WC_HQC_MAX_ENC_RAND_SZ), WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_HqcKey_EncapsulateWithRandom(NULL, buf, small, small,
        WC_HQC_MAX_ENC_RAND_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_EncapsulateWithRandom(key, NULL, small, small,
        WC_HQC_MAX_ENC_RAND_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_EncapsulateWithRandom(key, buf, NULL, small,
        WC_HQC_MAX_ENC_RAND_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_EncapsulateWithRandom(key, buf, small, NULL,
        WC_HQC_MAX_ENC_RAND_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef WC_NO_RNG
    ExpectIntEQ(wc_HqcKey_Encapsulate(NULL, buf, small, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_Encapsulate(key, NULL, small, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_Encapsulate(key, buf, NULL, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_Encapsulate(key, buf, small, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* No public key set yet: checked before the (unusable) RNG is used. */
    ExpectIntEQ(wc_HqcKey_Encapsulate(key, buf, small, &rng),
        WC_NO_ERR_TRACE(BAD_STATE_E));
#endif
#endif

#ifndef WOLFSSL_HQC_NO_DECAPSULATE
    /* No private key set yet. */
    ExpectIntEQ(wc_HqcKey_Decapsulate(key, small, buf, ctLen),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_HqcKey_Decapsulate(NULL, small, buf, ctLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_Decapsulate(key, NULL, buf, ctLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_Decapsulate(key, small, NULL, ctLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    /* Decode/encode. */
    ExpectIntEQ(wc_HqcKey_DecodePrivateKey(NULL, small, WC_HQC_SEED_SZ),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_DecodePrivateKey(key, NULL, WC_HQC_SEED_SZ),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_DecodePrivateKey(key, small, WC_HQC_SEED_SZ - 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_HqcKey_DecodePublicKey(NULL, buf, pkLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_DecodePublicKey(key, NULL, pkLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_DecodePublicKey(key, buf, pkLen - 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_HqcKey_EncodePrivateKey(NULL, small, WC_HQC_SEED_SZ),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_EncodePrivateKey(key, NULL, WC_HQC_SEED_SZ),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_EncodePrivateKey(key, small, WC_HQC_SEED_SZ),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_HqcKey_EncodePublicKey(NULL, buf, pkLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_EncodePublicKey(key, NULL, pkLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_HqcKey_EncodePublicKey(key, buf, pkLen),
        WC_NO_ERR_TRACE(BAD_STATE_E));

    /* Length checks once keys are set. */
    if (buf != NULL) {
        XMEMSET(buf, 0, pkLen);
    }
    ExpectIntEQ(wc_HqcKey_DecodePublicKey(key, buf, pkLen), 0);
    ExpectIntEQ(wc_HqcKey_EncodePublicKey(key, buf, pkLen - 1),
        WC_NO_ERR_TRACE(BUFFER_E));
#ifndef WOLFSSL_HQC_NO_ENCAPSULATE
    ExpectIntEQ(wc_HqcKey_EncapsulateWithRandom(key, buf, small, small,
        WC_HQC_MAX_ENC_RAND_SZ + 1), WC_NO_ERR_TRACE(BUFFER_E));
#endif
    ExpectIntEQ(wc_HqcKey_DecodePrivateKey(key, small, WC_HQC_SEED_SZ), 0);
    ExpectIntEQ(wc_HqcKey_EncodePrivateKey(key, small, WC_HQC_SEED_SZ + 1),
        WC_NO_ERR_TRACE(BUFFER_E));
#ifndef WOLFSSL_HQC_NO_DECAPSULATE
    ExpectIntEQ(wc_HqcKey_Decapsulate(key, small, buf, ctLen - 1),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_HqcKey_Decapsulate(key, small, buf, ctLen + 1),
        WC_NO_ERR_TRACE(BUFFER_E));
#endif

    freeRet = hqc_key_free(key, &keyInit);
    ExpectIntEQ(freeRet, 0);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_HQC) && !defined(WC_NO_RNG)
/* Make a random key pair: key generation, or decoding a random seed when key
 * generation is not built.
 *
 * @param [in, out] key  HQC key object.
 * @param [in]      rng  Random number generator.
 *
 * @return  0 on success.
 * @return  Negative value on failure.
 */
static int hqc_make_key(HqcKey* key, WC_RNG* rng)
{
#ifndef WOLFSSL_HQC_NO_MAKE_KEY
    return wc_HqcKey_MakeKey(key, rng);
#else
    int ret;
    byte seed[WC_HQC_SEED_SZ];

    ret = wc_RNG_GenerateBlock(rng, seed, sizeof(seed));
    if (ret == 0) {
        ret = wc_HqcKey_DecodePrivateKey(key, seed, sizeof(seed));
    }
    return ret;
#endif
}
#endif

/* Key generation, encapsulation and decapsulation round trip for each
 * parameter set.
 *
 * @return  TEST_SUCCESS on success.
 * @return  TEST_FAIL otherwise.
 */
int test_wc_hqc_roundtrip(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_HQC) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_HQC_NO_ENCAPSULATE) && \
    !defined(WOLFSSL_HQC_NO_DECAPSULATE)
    HqcKey* key = NULL;
    byte* ct = NULL;
    byte ss[WC_HQC_SS_SZ];
    byte ss2[WC_HQC_SS_SZ];
    word32 ctLen = 0;
    WC_RNG rng;
    int keyInit = 0;
    int freeRet;
    int i;
    int j;

    XMEMSET(&rng, 0, sizeof(rng));
    key = (HqcKey*)XMALLOC(sizeof(*key), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(key);
    ct = (byte*)XMALLOC(WC_HQC_MAX_CIPHER_TEXT_SIZE, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(ct);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; (i < HQC_TYPES_CNT) && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(hqc_key_init(key, hqc_types[i], &keyInit), 0);
        ExpectIntEQ(wc_HqcKey_CipherTextSize(key, &ctLen), 0);
        for (j = 0; (j < 4) && EXPECT_SUCCESS(); j++) {
            ExpectIntEQ(hqc_make_key(key, &rng), 0);
            ExpectIntEQ(wc_HqcKey_Encapsulate(key, ct, ss, &rng), 0);
            ExpectIntEQ(wc_HqcKey_Decapsulate(key, ss2, ct, ctLen), 0);
            ExpectBufEQ(ss, ss2, WC_HQC_SS_SZ);
        }
        freeRet = hqc_key_free(key, &keyInit);
        ExpectIntEQ(freeRet, 0);
    }

    wc_FreeRng(&rng);
    XFREE(ct, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* Check key encodings round trip and the key state checks, and, when built,
 * encapsulate to a decoded public key and decapsulate with a decoded private
 * key.
 *
 * @return  TEST_SUCCESS on success.
 * @return  TEST_FAIL otherwise.
 */
int test_wc_hqc_encode_decode(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_HQC) && !defined(WC_NO_RNG)
    HqcKey* key = NULL;
    HqcKey* pub = NULL;
    HqcKey* prv = NULL;
    byte* ct = NULL;
    byte* pk = NULL;
    byte* pk2 = NULL;
    byte sk[WC_HQC_SEED_SZ];
    byte sk2[WC_HQC_SEED_SZ];
#ifndef WOLFSSL_HQC_NO_ENCAPSULATE
    byte ss[WC_HQC_SS_SZ];
#endif
#ifndef WOLFSSL_HQC_NO_DECAPSULATE
    byte ss2[WC_HQC_SS_SZ];
#endif
    word32 ctLen = 0;
    word32 pkLen = 0;
    WC_RNG rng;
    int keyInit = 0;
    int pubInit = 0;
    int prvInit = 0;
    int freeRet;
    int i;

    XMEMSET(&rng, 0, sizeof(rng));
    key = (HqcKey*)XMALLOC(sizeof(*key), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    pub = (HqcKey*)XMALLOC(sizeof(*pub), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    prv = (HqcKey*)XMALLOC(sizeof(*prv), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ct = (byte*)XMALLOC(WC_HQC_MAX_CIPHER_TEXT_SIZE, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    pk = (byte*)XMALLOC(WC_HQC_MAX_PUBLIC_KEY_SIZE, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    pk2 = (byte*)XMALLOC(WC_HQC_MAX_PUBLIC_KEY_SIZE, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(key);
    ExpectNotNull(pub);
    ExpectNotNull(prv);
    ExpectNotNull(ct);
    ExpectNotNull(pk);
    ExpectNotNull(pk2);
    if (ct != NULL) {
        /* Decapsulation state checks without encapsulation. */
        XMEMSET(ct, 0, WC_HQC_MAX_CIPHER_TEXT_SIZE);
    }
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; (i < HQC_TYPES_CNT) && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(hqc_key_init(key, hqc_types[i], &keyInit), 0);
        ExpectIntEQ(hqc_key_init(pub, hqc_types[i], &pubInit), 0);
        ExpectIntEQ(hqc_key_init(prv, hqc_types[i], &prvInit), 0);
        ExpectIntEQ(wc_HqcKey_PublicKeySize(key, &pkLen), 0);
        ExpectIntEQ(wc_HqcKey_CipherTextSize(key, &ctLen), 0);

        ExpectIntEQ(hqc_make_key(key, &rng), 0);
        ExpectIntEQ(wc_HqcKey_EncodePublicKey(key, pk, pkLen), 0);
        ExpectIntEQ(wc_HqcKey_EncodePrivateKey(key, sk, sizeof(sk)), 0);

        /* Public-only key: encapsulates, cannot decapsulate or export sk. */
        ExpectIntEQ(wc_HqcKey_DecodePublicKey(pub, pk, pkLen), 0);
        ExpectIntEQ(wc_HqcKey_EncodePublicKey(pub, pk2, pkLen), 0);
        ExpectBufEQ(pk, pk2, pkLen);
        ExpectIntEQ(wc_HqcKey_EncodePrivateKey(pub, sk2, sizeof(sk2)),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    #ifndef WOLFSSL_HQC_NO_ENCAPSULATE
        ExpectIntEQ(wc_HqcKey_Encapsulate(pub, ct, ss, &rng), 0);
    #endif
    #ifndef WOLFSSL_HQC_NO_DECAPSULATE
        ExpectIntEQ(wc_HqcKey_Decapsulate(pub, ss2, ct, ctLen),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    #endif

        /* Private key decoded from the seed regenerates the public key. */
        ExpectIntEQ(wc_HqcKey_DecodePrivateKey(prv, sk, sizeof(sk)), 0);
        ExpectIntEQ(wc_HqcKey_EncodePublicKey(prv, pk2, pkLen), 0);
        ExpectBufEQ(pk, pk2, pkLen);
        ExpectIntEQ(wc_HqcKey_EncodePrivateKey(prv, sk2, sizeof(sk2)), 0);
        ExpectBufEQ(sk, sk2, sizeof(sk));
    #if !defined(WOLFSSL_HQC_NO_ENCAPSULATE) && \
        !defined(WOLFSSL_HQC_NO_DECAPSULATE)
        ExpectIntEQ(wc_HqcKey_Decapsulate(prv, ss2, ct, ctLen), 0);
        ExpectBufEQ(ss, ss2, WC_HQC_SS_SZ);
    #endif

        /* Decoding a public key removes the private key. */
        ExpectIntEQ(wc_HqcKey_DecodePublicKey(prv, pk, pkLen), 0);
        ExpectIntEQ(wc_HqcKey_EncodePrivateKey(prv, sk2, sizeof(sk2)),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    #ifndef WOLFSSL_HQC_NO_DECAPSULATE
        ExpectIntEQ(wc_HqcKey_Decapsulate(prv, ss2, ct, ctLen),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    #endif

        freeRet = hqc_key_free(key, &keyInit);
        ExpectIntEQ(freeRet, 0);
        freeRet = hqc_key_free(pub, &pubInit);
        ExpectIntEQ(freeRet, 0);
        freeRet = hqc_key_free(prv, &prvInit);
        ExpectIntEQ(freeRet, 0);
    }

    wc_FreeRng(&rng);
    XFREE(pk2, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(pk, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ct, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(prv, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(pub, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* Modified ciphertexts give a deterministic shared secret different from the
 * encapsulated one (implicit rejection).
 *
 * @return  TEST_SUCCESS on success.
 * @return  TEST_FAIL otherwise.
 */
int test_wc_hqc_decap_implicit_reject(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_HQC) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_HQC_NO_ENCAPSULATE) && \
    !defined(WOLFSSL_HQC_NO_DECAPSULATE)
    HqcKey* key = NULL;
    byte* ct = NULL;
    byte ss[WC_HQC_SS_SZ];
    byte ss2[WC_HQC_SS_SZ];
    byte ss3[WC_HQC_SS_SZ];
    word32 ctLen = 0;
    word32 pkLen = 0;
    word32 pos[3];
    WC_RNG rng;
    int keyInit = 0;
    int freeRet;
    int i;
    int j;

    XMEMSET(&rng, 0, sizeof(rng));
    key = (HqcKey*)XMALLOC(sizeof(*key), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(key);
    ct = (byte*)XMALLOC(WC_HQC_MAX_CIPHER_TEXT_SIZE, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(ct);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; (i < HQC_TYPES_CNT) && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(hqc_key_init(key, hqc_types[i], &keyInit), 0);
        ExpectIntEQ(wc_HqcKey_CipherTextSize(key, &ctLen), 0);
        ExpectIntEQ(wc_HqcKey_PublicKeySize(key, &pkLen), 0);
        ExpectIntEQ(hqc_make_key(key, &rng), 0);
        ExpectIntEQ(wc_HqcKey_Encapsulate(key, ct, ss, &rng), 0);

        /* First byte of u, first byte of v and last salt byte. u is the same
         * length as s in the public key: the public key size less seed_ek. */
        pos[0] = 0;
        pos[1] = pkLen - WC_HQC_SEED_SZ;
        pos[2] = ctLen - 1;
        for (j = 0; (j < 3) && EXPECT_SUCCESS(); j++) {
            ct[pos[j]] ^= 0x01;
            ExpectIntEQ(wc_HqcKey_Decapsulate(key, ss2, ct, ctLen), 0);
            ExpectIntEQ(wc_HqcKey_Decapsulate(key, ss3, ct, ctLen), 0);
            ExpectBufNE(ss, ss2, WC_HQC_SS_SZ);
            ExpectBufEQ(ss2, ss3, WC_HQC_SS_SZ);
            ct[pos[j]] ^= 0x01;
        }
        /* Restored ciphertext decapsulates correctly again. */
        ExpectIntEQ(wc_HqcKey_Decapsulate(key, ss2, ct, ctLen), 0);
        ExpectBufEQ(ss, ss2, WC_HQC_SS_SZ);

        freeRet = hqc_key_free(key, &keyInit);
        ExpectIntEQ(freeRet, 0);
    }

    wc_FreeRng(&rng);
    XFREE(ct, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* A public key with bits of s set at or beyond n is rejected.
 *
 * @return  TEST_SUCCESS on success.
 * @return  TEST_FAIL otherwise.
 */
int test_wc_hqc_bad_public_key(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_HQC
    HqcKey* key = NULL;
    byte* pk = NULL;
    word32 pkLen = 0;
    int keyInit = 0;
    int freeRet;
    int i;

    key = (HqcKey*)XMALLOC(sizeof(*key), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(key);
    pk = (byte*)XMALLOC(WC_HQC_MAX_PUBLIC_KEY_SIZE, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(pk);

    for (i = 0; (i < HQC_TYPES_CNT) && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(hqc_key_init(key, hqc_types[i], &keyInit), 0);
        ExpectIntEQ(wc_HqcKey_PublicKeySize(key, &pkLen), 0);
        /* pkLen is only set when the expectations so far have passed. */
        if ((pk != NULL) && EXPECT_SUCCESS()) {
            XMEMSET(pk, 0xa5, pkLen);
            /* Low 3 bits of the last byte set: below n for all parameter sets
             * (n mod 8 is 5, 3 and 5), so accepted. */
            pk[pkLen - 1] = 0x07;
        }
        ExpectIntEQ(wc_HqcKey_DecodePublicKey(key, pk, pkLen), 0);
        if ((pk != NULL) && EXPECT_SUCCESS()) {
            /* Top bit is beyond n for all parameter sets. */
            pk[pkLen - 1] = 0x80;
        }
        ExpectIntEQ(wc_HqcKey_DecodePublicKey(key, pk, pkLen),
            WC_NO_ERR_TRACE(PUBLIC_KEY_E));
        freeRet = hqc_key_free(key, &keyInit);
        ExpectIntEQ(freeRet, 0);
    }

    XFREE(pk, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

/* Allocate and delete key objects.
 *
 * @return  TEST_SUCCESS on success.
 * @return  TEST_FAIL otherwise.
 */
int test_wc_hqc_new_delete(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_HQC) && !defined(WC_NO_CONSTRUCTORS)
    HqcKey* key = NULL;
    int i;

    for (i = 0; (i < HQC_TYPES_CNT) && EXPECT_SUCCESS(); i++) {
        key = wc_HqcKey_New(hqc_types[i], NULL, INVALID_DEVID);
        ExpectNotNull(key);
        ExpectIntEQ(wc_HqcKey_Delete(key, &key), 0);
        ExpectNull(key);
    }
#endif
    return EXPECT_RESULT();
}

/* Test the HQC API with a key object that was zeroed but not initialized.
 *
 * Without a parameter set every operation reports NOT_COMPILED_IN, as for a
 * parameter set that is not compiled in, and touches nothing.
 *
 * @return  TEST_SUCCESS on success.
 * @return  TEST_FAIL otherwise.
 */
int test_wc_hqc_not_initialized(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_HQC
    HqcKey* key = NULL;
    byte* buf = NULL;
    word32 len = 0;
#if (!defined(WOLFSSL_HQC_NO_MAKE_KEY) || \
     !defined(WOLFSSL_HQC_NO_ENCAPSULATE)) && !defined(WC_NO_RNG)
    WC_RNG rng;

    /* Only used as a non-NULL WC_RNG*: the key is checked first. */
    XMEMSET(&rng, 0, sizeof(rng));
#endif

    key = (HqcKey*)XMALLOC(sizeof(*key), NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(key);
    buf = (byte*)XMALLOC(WC_HQC_MAX_CIPHER_TEXT_SIZE, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    ExpectNotNull(buf);
    if (key != NULL) {
        XMEMSET(key, 0, sizeof(*key));
    }
    if (buf != NULL) {
        XMEMSET(buf, 0, WC_HQC_MAX_CIPHER_TEXT_SIZE);
    }

    if (EXPECT_SUCCESS()) {
        /* Sizes. */
        ExpectIntEQ(wc_HqcKey_CipherTextSize(key, &len),
            WC_NO_ERR_TRACE(NOT_COMPILED_IN));
        ExpectIntEQ(wc_HqcKey_SharedSecretSize(key, &len),
            WC_NO_ERR_TRACE(NOT_COMPILED_IN));
        ExpectIntEQ(wc_HqcKey_PrivateKeySize(key, &len),
            WC_NO_ERR_TRACE(NOT_COMPILED_IN));
        ExpectIntEQ(wc_HqcKey_PublicKeySize(key, &len),
            WC_NO_ERR_TRACE(NOT_COMPILED_IN));

        /* Key generation and decoding. */
    #ifndef WOLFSSL_HQC_NO_MAKE_KEY
        ExpectIntEQ(wc_HqcKey_MakeKeyWithRandom(key, buf,
            WC_HQC_MAKEKEY_RAND_SZ), WC_NO_ERR_TRACE(NOT_COMPILED_IN));
        #ifndef WC_NO_RNG
        ExpectIntEQ(wc_HqcKey_MakeKey(key, &rng),
            WC_NO_ERR_TRACE(NOT_COMPILED_IN));
        #endif
    #endif
        ExpectIntEQ(wc_HqcKey_DecodePrivateKey(key, buf, WC_HQC_SEED_SZ),
            WC_NO_ERR_TRACE(NOT_COMPILED_IN));
        ExpectIntEQ(wc_HqcKey_DecodePublicKey(key, buf,
            WC_HQC_MAX_PUBLIC_KEY_SIZE), WC_NO_ERR_TRACE(NOT_COMPILED_IN));

        /* Encoding. */
        ExpectIntEQ(wc_HqcKey_EncodePrivateKey(key, buf, WC_HQC_SEED_SZ),
            WC_NO_ERR_TRACE(NOT_COMPILED_IN));
        ExpectIntEQ(wc_HqcKey_EncodePublicKey(key, buf,
            WC_HQC_MAX_PUBLIC_KEY_SIZE), WC_NO_ERR_TRACE(NOT_COMPILED_IN));

        /* Encapsulation and decapsulation. */
    #ifndef WOLFSSL_HQC_NO_ENCAPSULATE
        ExpectIntEQ(wc_HqcKey_EncapsulateWithRandom(key, buf, buf, buf,
            WC_HQC_MAX_ENC_RAND_SZ), WC_NO_ERR_TRACE(NOT_COMPILED_IN));
        #ifndef WC_NO_RNG
        ExpectIntEQ(wc_HqcKey_Encapsulate(key, buf, buf, &rng),
            WC_NO_ERR_TRACE(NOT_COMPILED_IN));
        #endif
    #endif
    #ifndef WOLFSSL_HQC_NO_DECAPSULATE
        ExpectIntEQ(wc_HqcKey_Decapsulate(key, buf, buf,
            WC_HQC_MAX_CIPHER_TEXT_SIZE), WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    #endif

        /* Nothing was set in the key. */
        ExpectIntEQ(key->flags, 0);
    }

    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}
