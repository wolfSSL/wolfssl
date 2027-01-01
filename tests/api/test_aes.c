/* test_aes.c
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

#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/wc_encrypt.h>
#include <wolfssl/wolfcrypt/types.h>
#ifdef WOLFSSL_CMAC
    /* Explicit include (rather than relying on aes.h's conditional
     * transitive include via WOLFSSL_AES_EAX) so struct Cmac / wc_InitCmac()
     * etc. are visible regardless of whether AES-EAX is also enabled. */
    #include <wolfssl/wolfcrypt/cmac.h>
#endif
/* <wolfssl/internal.h> is required because the CryptoCB TLS 1.3 key-zeroing
 * tests below inspect session state (ssl->keys.*_write_key,
 * ssl->encrypt.aes->devCtx) to verify that the TLS-layer staging buffers are
 * zeroed after a CryptoCB-driven AES-GCM key offload.  The tests live here
 * rather than in test_tls13.c because they exercise a CryptoCB-AES
 * interaction and share the existing AES test harness. */
#include <wolfssl/internal.h>
#include <tests/api/api.h>
#include <tests/api/test_aes.h>
#include <tests/utils.h>

/* Several tests corrupt aes.rounds (or cmac.aes.rounds) to force KEYUSAGE_E from
 * the AES rounds-validity check. That check lives only in the pure-C block
 * encrypt (AesEncryptBlocks_C), so the corruption is only observable when that
 * path runs. It is NOT observable when:
 *  - the op is offloaded to a crypto callback: WOLF_CRYPTO_CB_FIND routes even
 *    INVALID_DEVID to the callback, and WOLF_CRYPTO_CB_ONLY_AES strips the
 *    software AES entirely; or
 *  - an asm/HW backend provides its own wc_AesEncrypt that skips the check
 *    (e.g. WOLFSSL_ARMASM on ARMv8 with crypto extensions).
 * In all these cases the corrupted struct is ignored and the op returns 0. */
#if defined(WOLF_CRYPTO_CB_FIND) || defined(WOLF_CRYPTO_CB_ONLY_AES) || \
    defined(WOLFSSL_ARMASM) || defined(WOLFSSL_PPC64_ASM) || \
    defined(WOLFSSL_PPC32_ASM) || defined(WOLFSSL_RISCV_ASM) || \
    defined(HAVE_FIPS) || defined(HAVE_SELFTEST) || \
    defined(WOLFSSL_AFALG)
    /* The aes->rounds=0 corruption trick relies on the pure-C AesEncryptBlocks_C
     * guard (if r==0 return KEYUSAGE_E). When AES is offloaded (crypto-cb / asm)
     * or provided by the FIPS/self-test module, that guard is absent: rounds=0
     * runs AES with a zero-round key schedule and segfaults instead of erroring.
     * Treat those builds as offloaded so the corruption blocks are skipped. */
    #define WC_TEST_AES_ROUNDS_OFFLOADED
#endif

/* These hardware ports do their own GCM or CCM, so the tag length check in
 * aes.c does not apply there and the tag tests are skipped. */
#if defined(WOLFSSL_AFALG) || defined(WOLFSSL_KCAPI_AES) || \
    defined(WOLFSSL_DEVCRYPTO_AES) || defined(WOLFSSL_XILINX_CRYPT) || \
    defined(WOLFSSL_AFALG_XILINX_AES) || defined(WOLFSSL_TI_CRYPT) || \
    defined(WOLFSSL_SILABS_SE_ACCEL) || \
    (defined(WOLFSSL_IMX6_CAAM) && !defined(NO_IMX6_CAAM_AES) && \
     !defined(WOLFSSL_QNX_CAAM))
    #define WC_TEST_AES_TAG_OFFLOADED
#endif

#if defined(HAVE_SELFTEST) || (defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION <= 2))
    #define GCM_NONCE_MAX_SZ    16
    #define CCM_NONCE_MAX_SZ    13
#endif

/*******************************************************************************
 * AES
 ******************************************************************************/

#ifndef NO_AES
static int test_wc_AesSetKey_BadArgs(Aes* aes, byte* key, word32 keyLen,
    byte* iv)
{
    EXPECT_DECLS;

    ExpectIntEQ(wc_AesSetKey(NULL, NULL, keyLen, iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesSetKey(NULL, key , keyLen, iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesSetKey(aes , key , 48    , iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesSetKey(aes , NULL , 48    , iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_NRF51_AES)
    /* NULL key with a valid length. */
    ExpectIntEQ(wc_AesSetKey(aes , NULL , keyLen, iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    return EXPECT_RESULT();
}

static int test_wc_AesSetKey_WithKey(Aes* aes, byte* key, word32 keyLen,
    byte* iv, int ret)
{
    EXPECT_DECLS;

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), ret);
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_DECRYPTION), ret);

    return EXPECT_RESULT();
}
#endif

/*
 * Testing function for wc_AesSetKey().
 */
int test_wc_AesSetKey(void)
{
    EXPECT_DECLS;
#ifndef NO_AES
    Aes  aes;
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37
    };
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte badKey16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65
    };
    byte iv[] = "1234567890abcdef";
    byte* key;
    word32 keyLen;

#if defined(WOLFSSL_AES_128)
    key = key16;
    keyLen = (word32)sizeof(key16) / sizeof(byte);
#elif defined(WOLFSSL_AES_192)
    key = key24;
    keyLen = (word32)sizeof(key24) / sizeof(byte);
#else
    key = key32;
    keyLen = (word32)sizeof(key32) / sizeof(byte);
#endif

    XMEMSET(&aes, 0, sizeof(Aes));

    ExpectIntEQ(wc_AesInit(NULL, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    EXPECT_TEST(test_wc_AesSetKey_BadArgs(&aes, key, keyLen, iv));

#ifdef WOLFSSL_AES_128
    EXPECT_TEST(test_wc_AesSetKey_WithKey(&aes, key16,
        (word32)sizeof(key16) / sizeof(byte), iv, 0));
#else
    EXPECT_TEST(test_wc_AesSetKey_WithKey(&aes, key16,
        (word32)sizeof(key16) / sizeof(byte), iv, BAD_FUNC_ARG));
#endif
#ifdef WOLFSSL_AES_192
    EXPECT_TEST(test_wc_AesSetKey_WithKey(&aes, key24,
        (word32)sizeof(key24) / sizeof(byte), iv, 0));
#else
    EXPECT_TEST(test_wc_AesSetKey_WithKey(&aes, key24,
        (word32)sizeof(key24) / sizeof(byte), iv, BAD_FUNC_ARG));
#endif
#ifdef WOLFSSL_AES_256
    EXPECT_TEST(test_wc_AesSetKey_WithKey(&aes, key32,
        (word32)sizeof(key32) / sizeof(byte), iv, 0));
#else
    EXPECT_TEST(test_wc_AesSetKey_WithKey(&aes, key32,
        (word32)sizeof(key32) / sizeof(byte), iv, BAD_FUNC_ARG));
#endif

    ExpectIntEQ(wc_AesSetKey(&aes, badKey16,
        (word32)sizeof(badKey16) / sizeof(byte), iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_NRF51_AES)
    /* NULL key after a good key is set. */
    ExpectIntEQ(wc_AesSetKey(&aes, key, keyLen, iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, NULL, keyLen, iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER)
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, NULL, keyLen, iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
#endif

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesSetKey */

/*
 * Testing function for wc_AesSetIV
 */
int test_wc_AesSetIV(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES)
    Aes     aes;
#if defined(WOLFSSL_AES_128)
    byte    key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
#endif
    byte    iv1[]    = "1234567890abcdef";
    byte    iv2[]    = "0987654321fedcba";

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

#if defined(WOLFSSL_AES_128)
    ExpectIntEQ(wc_AesSetKey(&aes, key16, (word32) sizeof(key16) / sizeof(byte),
        iv1, AES_ENCRYPTION), 0);
#endif
    ExpectIntEQ(wc_AesSetIV(&aes, iv2), 0);

    ExpectIntEQ(wc_AesSetIV(NULL, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesSetIV(NULL, iv1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesSetIV(&aes, NULL), 0);

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* test_wc_AesSetIV */

/*
 * wc_AesSetIV() must restart the cipher stream, not just record a new IV:
 * encrypting the same data twice from the same IV has to yield the same
 * ciphertext both times.
 */
int test_wc_AesSetIV_RestartsStream(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    (defined(HAVE_AES_CBC) || (defined(WOLFSSL_AES_COUNTER) && \
     (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)))) && \
     !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
     !defined(WOLFSSL_KCAPI)
    Aes  aes;
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte iv[]    = "1234567890abcdef";
    byte plain[2 * WC_AES_BLOCK_SIZE];
    byte first[sizeof(plain)];
    byte second[sizeof(plain)];

    XMEMSET(plain, 0x5a, sizeof(plain));

#ifdef HAVE_AES_CBC
    XMEMSET(first, 0, sizeof(first));
    XMEMSET(second, 0, sizeof(second));

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, key16, (word32)sizeof(key16), iv,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&aes, first, plain, sizeof(plain)), 0);
    /* Rewind to the original IV - the second run must be independent of the
     * first one, not chained onto it. */
    ExpectIntEQ(wc_AesSetIV(&aes, iv), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&aes, second, plain, sizeof(plain)), 0);
    ExpectBufEQ(second, first, sizeof(first));
    wc_AesFree(&aes);
#endif

#if defined(WOLFSSL_AES_COUNTER) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    XMEMSET(first, 0, sizeof(first));
    XMEMSET(second, 0, sizeof(second));

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, key16, (word32)sizeof(key16), iv,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, first, plain, sizeof(plain)), 0);
    /* Rewind the counter block. */
    ExpectIntEQ(wc_AesSetIV(&aes, iv), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, second, plain, sizeof(plain)), 0);
    ExpectBufEQ(second, first, sizeof(first));
    wc_AesFree(&aes);
#endif
#endif
    return EXPECT_RESULT();
} /* test_wc_AesSetIV_RestartsStream */


/*******************************************************************************
 * AES Direct
 ******************************************************************************/

#if !defined(NO_AES) && defined(WOLFSSL_AES_DIRECT) && \
    (!defined(HAVE_FIPS) || !defined(HAVE_FIPS_VERSION) || \
        (HAVE_FIPS_VERSION > 6)) && !defined(HAVE_SELFTEST)
static int test_wc_AesEncryptDecryptDirect_WithKey(Aes* aes, byte* key,
    word32 keyLen, byte* expected)
{
    EXPECT_DECLS;
    byte plain[WC_AES_BLOCK_SIZE];
    byte cipher[WC_AES_BLOCK_SIZE];
#ifdef HAVE_AES_DECRYPT
    byte decrypted[WC_AES_BLOCK_SIZE];
#endif

    XMEMSET(plain, 0, WC_AES_BLOCK_SIZE);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);

    ExpectIntEQ(wc_AesEncryptDirect(NULL, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_AesEncryptDirect(aes, cipher, plain), 0);
    ExpectBufEQ(cipher, expected, WC_AES_BLOCK_SIZE);

#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesDecryptDirect(NULL, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesDecryptDirect(aes, decrypted, cipher), 0);
    ExpectBufEQ(decrypted, plain, WC_AES_BLOCK_SIZE);
#endif

    return EXPECT_RESULT();
}
#endif

int test_wc_AesEncryptDecryptDirect(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_DIRECT) && \
    (!defined(HAVE_FIPS) || !defined(HAVE_FIPS_VERSION) || \
        (HAVE_FIPS_VERSION > 6)) && !defined(HAVE_SELFTEST)
    Aes aes;
#if defined(WOLFSSL_AES_128)
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected16[WC_AES_BLOCK_SIZE] = {
        0x0b, 0x9b, 0x15, 0xda, 0x4b, 0x44, 0xa0, 0xf5,
        0x15, 0x1d, 0xcf, 0xc4, 0xc0, 0x1f, 0x35, 0xd5,
    };
#endif
#if defined(WOLFSSL_AES_192)
    byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected24[WC_AES_BLOCK_SIZE] = {
        0xbe, 0x55, 0x02, 0x05, 0xfc, 0x91, 0xe8, 0x9c,
        0x9b, 0x9c, 0xc4, 0x70, 0x93, 0xb9, 0x0a, 0x08,
    };
#endif
#if defined(WOLFSSL_AES_256)
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected32[WC_AES_BLOCK_SIZE] = {
        0x7d, 0xbd, 0x88, 0x27, 0x2f, 0xb2, 0x59, 0x37,
        0x69, 0x2a, 0x3b, 0x81, 0x00, 0x47, 0x41, 0x75,
    };
#endif

    XMEMSET(&aes, 0, sizeof(Aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

#ifdef WOLFSSL_AES_128
    EXPECT_TEST(test_wc_AesEncryptDecryptDirect_WithKey(&aes, key16,
        (word32)sizeof(key16) / sizeof(byte), expected16));
#endif
#ifdef WOLFSSL_AES_192
    EXPECT_TEST(test_wc_AesEncryptDecryptDirect_WithKey(&aes, key24,
        (word32)sizeof(key24) / sizeof(byte), expected24));
#endif
#ifdef WOLFSSL_AES_256
    EXPECT_TEST(test_wc_AesEncryptDecryptDirect_WithKey(&aes, key32,
        (word32)sizeof(key32) / sizeof(byte), expected32));
#endif

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
}

/*******************************************************************************
 * AES-ECB
 ******************************************************************************/

#if !defined(NO_AES) && defined(HAVE_AES_ECB)
/* Assembly code doing 8 iterations at a time. */
#define ECB_LEN     (15 * WC_AES_BLOCK_SIZE)

static int test_wc_AesEcbEncryptDecrypt_BadArgs(Aes* aes, byte* key,
    word32 keyLen)
{
    EXPECT_DECLS;
    byte plain[WC_AES_BLOCK_SIZE];
    byte cipher[WC_AES_BLOCK_SIZE];
    byte decrypted[WC_AES_BLOCK_SIZE];

    XMEMSET(plain, 0, WC_AES_BLOCK_SIZE);
    XMEMSET(cipher, 0, WC_AES_BLOCK_SIZE);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesEcbEncrypt(NULL, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbEncrypt(aes, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbEncrypt(NULL, cipher, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbEncrypt(NULL, NULL, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbEncrypt(aes, cipher, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbEncrypt(aes, NULL, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbEncrypt(NULL, cipher, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesEcbDecrypt(NULL, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbDecrypt(aes, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbDecrypt(NULL, decrypted, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbDecrypt(NULL, NULL, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbDecrypt(aes, decrypted, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbDecrypt(aes, NULL, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEcbDecrypt(NULL, decrypted, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    return EXPECT_RESULT();
}

static int test_wc_AesEcbEncryptDecrypt_WithKey(Aes* aes, byte* key,
    word32 keyLen, byte* expected)
{
    EXPECT_DECLS;
    WC_DECLARE_VAR(plain, byte, ECB_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, ECB_LEN, NULL);
    WC_DECLARE_VAR(decrypted, byte, ECB_LEN, NULL);

    WC_ALLOC_VAR(plain, byte, ECB_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, ECB_LEN, NULL);
    WC_ALLOC_VAR(decrypted, byte, ECB_LEN, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
    ExpectNotNull(decrypted);
#endif

    XMEMSET(plain, 0, ECB_LEN);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesEcbEncrypt(aes, cipher, plain, WC_AES_BLOCK_SIZE), 0);
    ExpectBufEQ(cipher, expected, WC_AES_BLOCK_SIZE);

#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesEcbDecrypt(aes, decrypted, cipher, WC_AES_BLOCK_SIZE),
        0);
    ExpectBufEQ(decrypted, plain, WC_AES_BLOCK_SIZE);
#endif

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesEcbEncrypt(aes, cipher, plain, 32), 0);
    ExpectBufEQ(cipher + WC_AES_BLOCK_SIZE, cipher, WC_AES_BLOCK_SIZE);
    ExpectBufEQ(cipher, expected, WC_AES_BLOCK_SIZE);
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesEcbDecrypt(aes, decrypted, cipher, 32), 0);
    ExpectBufEQ(decrypted, plain, 32);
#endif

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
    WC_FREE_VAR(decrypted, NULL);
    return EXPECT_RESULT();
}

static int test_wc_AesEcbEncryptDecrypt_MultiBlocks(Aes* aes, byte* key,
    word32 keyLen, byte* expected)
{
    EXPECT_DECLS;
    int sz;
    int cnt;
    WC_DECLARE_VAR(plain, byte, ECB_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, ECB_LEN, NULL);
    WC_DECLARE_VAR(decrypted, byte, ECB_LEN, NULL);

    WC_ALLOC_VAR(plain, byte, ECB_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, ECB_LEN, NULL);
    WC_ALLOC_VAR(decrypted, byte, ECB_LEN, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
    ExpectNotNull(decrypted);
#endif

    XMEMSET(plain, 0, ECB_LEN);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);
    /* Test multiple blocks. */
    for (sz = WC_AES_BLOCK_SIZE; sz <= ECB_LEN; sz += WC_AES_BLOCK_SIZE) {
        XMEMSET(cipher, 0x00, ECB_LEN);
        for (cnt = 0; cnt + sz <= ECB_LEN; cnt += sz) {
            ExpectIntEQ(wc_AesEcbEncrypt(aes, cipher + cnt, plain + cnt, sz),
                0);
        }
        if (cnt < ECB_LEN) {
            ExpectIntEQ(wc_AesEcbEncrypt(aes, cipher + cnt, plain + cnt,
                ECB_LEN - cnt), 0);
        }
        for (cnt = 0; cnt < ECB_LEN; cnt += WC_AES_BLOCK_SIZE) {
            ExpectBufEQ(cipher + cnt, expected, WC_AES_BLOCK_SIZE);
        }
    }
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_DECRYPTION), 0);
    for (sz = WC_AES_BLOCK_SIZE; sz <= ECB_LEN; sz += WC_AES_BLOCK_SIZE) {
        XMEMSET(decrypted, 0xff, ECB_LEN);
        for (cnt = 0; cnt + sz <= ECB_LEN; cnt += sz) {
            ExpectIntEQ(wc_AesEcbDecrypt(aes, decrypted + cnt, cipher + cnt,
                sz), 0);
        }
        if (cnt < ECB_LEN) {
            ExpectIntEQ(wc_AesEcbDecrypt(aes, decrypted + cnt, cipher + cnt,
                ECB_LEN - cnt), 0);
        }
        for (cnt = 0; cnt < ECB_LEN; cnt += WC_AES_BLOCK_SIZE) {
            ExpectBufEQ(decrypted + cnt, plain, WC_AES_BLOCK_SIZE);
        }
    }
#endif

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
    WC_FREE_VAR(decrypted, NULL);
    return EXPECT_RESULT();
}

static int test_wc_AesEcbEncryptDecrypt_SameBuffer(Aes* aes, byte* key,
    word32 keyLen, byte* expected)
{
    EXPECT_DECLS;
    int cnt;
    WC_DECLARE_VAR(plain, byte, ECB_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, ECB_LEN, NULL);

    WC_ALLOC_VAR(plain, byte, ECB_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, ECB_LEN, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#endif

    XMEMSET(plain, 0, ECB_LEN);

    /* Testing using same buffer for input and output. */
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);
    XMEMCPY(cipher, plain, ECB_LEN);
    ExpectIntEQ(wc_AesEcbEncrypt(aes, cipher, cipher, ECB_LEN), 0);
    for (cnt = 0; cnt < ECB_LEN; cnt += WC_AES_BLOCK_SIZE) {
        ExpectBufEQ(cipher + cnt, expected, WC_AES_BLOCK_SIZE);
    }
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen,
        NULL, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesEcbDecrypt(aes, cipher, cipher, ECB_LEN), 0);
    for (cnt = 0; cnt < ECB_LEN; cnt += WC_AES_BLOCK_SIZE) {
        ExpectBufEQ(cipher + cnt, plain, WC_AES_BLOCK_SIZE);
    }
#endif

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
    return EXPECT_RESULT();
}
#endif

int test_wc_AesEcbEncryptDecrypt(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AES_ECB)
    Aes aes;
#if defined(WOLFSSL_AES_128)
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected16[WC_AES_BLOCK_SIZE] = {
        0x0b, 0x9b, 0x15, 0xda, 0x4b, 0x44, 0xa0, 0xf5,
        0x15, 0x1d, 0xcf, 0xc4, 0xc0, 0x1f, 0x35, 0xd5,
    };
#endif
#if defined(WOLFSSL_AES_192)
    byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected24[WC_AES_BLOCK_SIZE] = {
        0xbe, 0x55, 0x02, 0x05, 0xfc, 0x91, 0xe8, 0x9c,
        0x9b, 0x9c, 0xc4, 0x70, 0x93, 0xb9, 0x0a, 0x08,
    };
#endif
#if defined(WOLFSSL_AES_256)
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected32[WC_AES_BLOCK_SIZE] = {
        0x7d, 0xbd, 0x88, 0x27, 0x2f, 0xb2, 0x59, 0x37,
        0x69, 0x2a, 0x3b, 0x81, 0x00, 0x47, 0x41, 0x75,
    };
#endif
    byte* key;
    word32 keyLen;
    byte* expected;

#if defined(WOLFSSL_AES_128)
    key = key16;
    keyLen = (word32)sizeof(key16) / sizeof(byte);
    expected = expected16;
#elif defined(WOLFSSL_AES_192)
    key = key24;
    keyLen = (word32)sizeof(key24) / sizeof(byte);
    expected = expected24;
#else
    key = key32;
    keyLen = (word32)sizeof(key32) / sizeof(byte);
    expected = expected32;
#endif

    XMEMSET(&aes, 0, sizeof(Aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    EXPECT_TEST(test_wc_AesEcbEncryptDecrypt_BadArgs(&aes, key, keyLen));

#if defined(WOLFSSL_AES_128)
    EXPECT_TEST(test_wc_AesEcbEncryptDecrypt_WithKey(&aes, key16,
        (word32)sizeof(key16) / sizeof(byte), expected16));
#endif
#if defined(WOLFSSL_AES_192)
    EXPECT_TEST(test_wc_AesEcbEncryptDecrypt_WithKey(&aes, key24,
        (word32)sizeof(key24) / sizeof(byte), expected24));
#endif
#if defined(WOLFSSL_AES_256)
    EXPECT_TEST(test_wc_AesEcbEncryptDecrypt_WithKey(&aes, key32,
        (word32)sizeof(key32) / sizeof(byte), expected32));
#endif

    EXPECT_TEST(test_wc_AesEcbEncryptDecrypt_MultiBlocks(&aes, key, keyLen,
        expected));
    EXPECT_TEST(test_wc_AesEcbEncryptDecrypt_SameBuffer(&aes, key, keyLen,
        expected));

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
}

/*******************************************************************************
 * AES-CBC
 ******************************************************************************/

#if !defined(NO_AES) && defined(HAVE_AES_CBC)
/* Assembly code doing 8 iterations at a time. */
#define CBC_LEN     (9 * WC_AES_BLOCK_SIZE)

static int test_wc_AesCbcEncryptDecrypt_BadArgs(Aes* aes, byte* key,
    word32 keyLen, byte* iv)
{
    EXPECT_DECLS;
    byte    plain[WC_AES_BLOCK_SIZE];
    byte    cipher[WC_AES_BLOCK_SIZE];
    byte    decrypted[WC_AES_BLOCK_SIZE];

    XMEMSET(plain, 0, WC_AES_BLOCK_SIZE);
    XMEMSET(cipher, 0, WC_AES_BLOCK_SIZE);
    XMEMSET(decrypted, 0, WC_AES_BLOCK_SIZE);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(NULL, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcEncrypt(aes, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcEncrypt(NULL, cipher, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcEncrypt(NULL, NULL, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcEncrypt(aes, cipher, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcEncrypt(aes, NULL, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcEncrypt(NULL, cipher, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, iv, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesCbcDecrypt(NULL, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecrypt(aes, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecrypt(NULL, decrypted, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecrypt(NULL, NULL, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecrypt(aes, decrypted, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecrypt(aes, NULL, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecrypt(NULL, decrypted, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_AesCbcDecryptWithKey(NULL, NULL, 0, NULL, keyLen, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecryptWithKey(decrypted, NULL, 0, NULL, keyLen, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecryptWithKey(NULL, cipher, 0, NULL, keyLen, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecryptWithKey(NULL, NULL, 0, key, keyLen, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecryptWithKey(NULL, NULL, 0, NULL, keyLen, iv),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecryptWithKey(decrypted, cipher,
        WC_AES_BLOCK_SIZE * 2, key, keyLen, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecryptWithKey(decrypted, cipher,
        WC_AES_BLOCK_SIZE * 2, NULL, keyLen, iv),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecryptWithKey(decrypted, NULL,
        WC_AES_BLOCK_SIZE * 2, key, keyLen, iv),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCbcDecryptWithKey(NULL, cipher,
        WC_AES_BLOCK_SIZE * 2, key, keyLen, iv),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    return EXPECT_RESULT();
}

static int test_wc_AesCbcEncryptDecrypt_WithKey(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* vector, byte* vector_enc, word32 vector_len)
{
    EXPECT_DECLS;
    byte    plain[WC_AES_BLOCK_SIZE * 2];
    byte    cipher[WC_AES_BLOCK_SIZE * 2];
    byte    decrypted[WC_AES_BLOCK_SIZE * 2];

    XMEMSET(plain, 0, WC_AES_BLOCK_SIZE * 2);
    XMEMSET(cipher, 0, WC_AES_BLOCK_SIZE * 2);
    XMEMSET(decrypted, 0, WC_AES_BLOCK_SIZE * 2);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), 0);
#if defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION == 2) && defined(WOLFSSL_AESNI)
    fprintf(stderr, "Zero length inputs not supported with AESNI in FIPS "
                    "mode (v2), skip test");
#else
    /* Test passing in size of 0  */
    XMEMSET(cipher, 0x00, WC_AES_BLOCK_SIZE * 2);
    ExpectIntEQ(wc_AesCbcEncrypt(aes, cipher, vector, 0), 0);
    /* Check enc was not modified */
    {
        int i;
        for (i = 0; i < (int)WC_AES_BLOCK_SIZE * 2; i++)
            ExpectIntEQ(cipher[i], 0x00);
    }
#endif
#if !defined(WOLFSSL_AES_CBC_LENGTH_CHECKS) && \
    (defined(WOLFSSL_AESNI) || defined(FREESCALE_LTC)) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* Without length checks only whole blocks are encrypted; the partial
     * trailing block must not be rounded up and written. */
    XMEMSET(cipher, 0x00, WC_AES_BLOCK_SIZE * 2);
    ExpectIntEQ(wc_AesCbcEncrypt(aes, cipher, vector, vector_len - 1), 0);
    ExpectBufEQ(cipher, vector_enc, vector_len - WC_AES_BLOCK_SIZE);
    {
        int i;
        for (i = (int)(vector_len - WC_AES_BLOCK_SIZE); i < (int)vector_len;
                i++)
            ExpectIntEQ(cipher[i], 0x00);
    }
    /* Less than a block changes neither the output nor the IV, and the IV
     * chains from the last whole block. */
    ExpectIntEQ(wc_AesCbcEncrypt(aes, cipher + vector_len - WC_AES_BLOCK_SIZE,
        vector, WC_AES_BLOCK_SIZE - 1), 0);
    ExpectIntEQ(cipher[vector_len - WC_AES_BLOCK_SIZE], 0x00);
    ExpectIntEQ(wc_AesCbcEncrypt(aes, cipher + vector_len - WC_AES_BLOCK_SIZE,
        vector + vector_len - WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE), 0);
    ExpectBufEQ(cipher, vector_enc, vector_len);
    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
#endif
    ExpectIntEQ(wc_AesCbcEncrypt(aes, cipher, vector, vector_len),
        0);
    ExpectBufEQ(cipher, vector_enc, vector_len);
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
    ExpectIntEQ(wc_AesCbcEncrypt(aes, cipher, vector, vector_len - 1),
        WC_NO_ERR_TRACE(BAD_LENGTH_E));
#endif

#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, iv, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesCbcDecrypt(aes, decrypted, cipher,
        WC_AES_BLOCK_SIZE * 2), 0);
    ExpectBufEQ(decrypted, vector, vector_len);
#ifdef WOLFSSL_AES_CBC_LENGTH_CHECKS
    ExpectIntEQ(wc_AesCbcDecrypt(aes, decrypted, cipher,
        WC_AES_BLOCK_SIZE * 2 - 1), WC_NO_ERR_TRACE(BAD_LENGTH_E));
#else
    ExpectIntEQ(wc_AesCbcDecrypt(aes, decrypted, cipher,
        WC_AES_BLOCK_SIZE * 2 - 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    ExpectIntEQ(wc_AesCbcDecryptWithKey(decrypted, cipher,
        WC_AES_BLOCK_SIZE * 2, key, keyLen, iv), 0);
    ExpectBufEQ(decrypted, vector, vector_len);

    /* Test passing in size of 0  */
    XMEMSET(decrypted, 0, WC_AES_BLOCK_SIZE * 2);
    ExpectIntEQ(wc_AesCbcDecrypt(aes, decrypted, cipher, 0), 0);
    /* Check dec was not modified */
    {
        int i;
        for (i = 0; i < (int)WC_AES_BLOCK_SIZE * 2; i++)
            ExpectIntEQ(decrypted[i], 0);
    }
#endif

    return EXPECT_RESULT();
}

static int test_wc_AesCbcEncryptDecrypt_MultiBlocks(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* expected)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_KCAPI
    (void)aes;
    (void)key;
    (void)keyLen;
    (void)iv;
    (void)expected;
#else /* !WOLFSSL_KCAPI */
    int sz;
    int cnt;
    WC_DECLARE_VAR(plain, byte, CBC_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, CBC_LEN, NULL);
    WC_DECLARE_VAR(decrypted, byte, CBC_LEN, NULL);

    WC_ALLOC_VAR(plain, byte, CBC_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, CBC_LEN, NULL);
    WC_ALLOC_VAR(decrypted, byte, CBC_LEN, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
    ExpectNotNull(decrypted);
#endif


    XMEMSET(plain, 0, CBC_LEN);
    XMEMSET(cipher, 0, CBC_LEN);
    XMEMSET(decrypted, 0, CBC_LEN);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);
    /* Test multiple blocks. */
    for (sz = WC_AES_BLOCK_SIZE; sz <= CBC_LEN; sz += WC_AES_BLOCK_SIZE) {
        XMEMSET(cipher, 0x00, CBC_LEN);
        ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
        for (cnt = 0; cnt + sz <= CBC_LEN; cnt += sz) {
            ExpectIntEQ(wc_AesCbcEncrypt(aes, cipher + cnt, plain + cnt, sz),
                0);
        }
        if (cnt < CBC_LEN) {
            ExpectIntEQ(wc_AesCbcEncrypt(aes, cipher + cnt, plain + cnt,
                CBC_LEN - cnt), 0);
        }
        ExpectBufEQ(cipher, expected, CBC_LEN);
    }
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_DECRYPTION), 0);
    for (sz = WC_AES_BLOCK_SIZE; sz <= CBC_LEN; sz += WC_AES_BLOCK_SIZE) {
        XMEMSET(decrypted, 0xff, CBC_LEN);
        ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
        for (cnt = 0; cnt + sz <= CBC_LEN; cnt += sz) {
            ExpectIntEQ(wc_AesCbcDecrypt(aes, decrypted + cnt, cipher + cnt,
                sz), 0);
        }
        if (cnt < CBC_LEN) {
            ExpectIntEQ(wc_AesCbcDecrypt(aes, decrypted + cnt, cipher + cnt,
                CBC_LEN - cnt), 0);
        }
        ExpectBufEQ(decrypted, plain, CBC_LEN);
    }
#endif

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
    WC_FREE_VAR(decrypted, NULL);
#endif /* !WOLFSSL_KCAPI */
    return EXPECT_RESULT();
}

static int test_wc_AesCbcEncryptDecrypt_SameBuffer(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* expected)
{
    EXPECT_DECLS;
    WC_DECLARE_VAR(plain, byte, CBC_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, CBC_LEN, NULL);

    WC_ALLOC_VAR(plain, byte, CBC_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, CBC_LEN, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#endif

    XMEMSET(plain, 0, CBC_LEN);

    /* Testing using same buffer for input and output. */
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), 0);
    XMEMCPY(cipher, plain, CBC_LEN);
    ExpectIntEQ(wc_AesCbcEncrypt(aes, cipher, cipher, CBC_LEN), 0);
    ExpectBufEQ(cipher, expected, CBC_LEN);
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, iv, AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesCbcDecrypt(aes, cipher, cipher, CBC_LEN), 0);
    ExpectBufEQ(cipher, plain, CBC_LEN);
#endif

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
    return EXPECT_RESULT();
}
#endif

/*
 * test function for wc_AesCbcEncrypt(), wc_AesCbcDecrypt(),
 * and wc_AesCbcDecryptWithKey()
 */
int test_wc_AesCbcEncryptDecrypt(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AES_CBC)
    Aes  aes;
    byte vector[] = { /* Now is the time for all good men w/o trailing 0 */
        0x4e, 0x6f, 0x77, 0x20, 0x69, 0x73, 0x20, 0x74,
        0x68, 0x65, 0x20, 0x74, 0x69, 0x6d, 0x65, 0x20,
        0x66, 0x6f, 0x72, 0x20, 0x61, 0x6c, 0x6c, 0x20,
        0x67, 0x6f, 0x6f, 0x64, 0x20, 0x6d, 0x65, 0x6e
    };
#if defined(WOLFSSL_AES_128)
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte vector_enc16[] = {
        0x26, 0x5b, 0x55, 0xf1, 0xcc, 0x77, 0xc0, 0x9a,
        0x60, 0x77, 0x99, 0x1d, 0x52, 0xf1, 0xc0, 0x3a,
        0x0f, 0x16, 0xae, 0x62, 0xf1, 0x71, 0xf5, 0x95,
        0xb6, 0x74, 0x98, 0x2a, 0x6b, 0x7c, 0x7c, 0x39
    };
#endif
#if defined(WOLFSSL_AES_192)
    byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte vector_enc24[] = {
        0xdb, 0x96, 0xfa, 0x55, 0x90, 0x1e, 0x0c, 0x4f,
        0xe4, 0x0f, 0xde, 0x16, 0x33, 0x44, 0xca, 0xa5,
        0xe6, 0xa8, 0xbd, 0xd4, 0x88, 0xe5, 0x2f, 0x88,
        0xfd, 0x61, 0x0f, 0x88, 0x6d, 0xf1, 0xf6, 0xa5
    };
#endif
#if defined(WOLFSSL_AES_256)
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte vector_enc32[] = {
        0xd7, 0xd6, 0x04, 0x5b, 0x4d, 0xc4, 0x90, 0xdf,
        0x4a, 0x82, 0xed, 0x61, 0x26, 0x4e, 0x23, 0xb3,
        0xe4, 0xb5, 0x85, 0x30, 0x29, 0x4c, 0x9d, 0xcf,
        0x73, 0xc9, 0x46, 0xd1, 0xaa, 0xc8, 0xcb, 0x62,
    };
#endif
#ifdef WOLFSSL_AES_128
    byte expected16[CBC_LEN] = {
        0x46, 0x1a, 0x5f, 0xfd, 0x9d, 0xf7, 0x91, 0x71,
        0x35, 0x8e, 0x9e, 0x01, 0x77, 0xd8, 0x4e, 0xaa,
        0x34, 0x28, 0xba, 0x95, 0x76, 0xa5, 0x60, 0xeb,
        0xbf, 0x6e, 0x89, 0xf5, 0x9a, 0x03, 0x7a, 0x7e,
        0x07, 0xc5, 0xec, 0x60, 0xe1, 0x9b, 0x7a, 0x35,
        0x9c, 0x29, 0x74, 0x6c, 0x2b, 0x1c, 0xff, 0x1b,
        0xa0, 0xd5, 0xf3, 0x5b, 0x23, 0x86, 0x31, 0xbe,
        0x1a, 0x20, 0x2c, 0x57, 0xf4, 0x9e, 0x81, 0x67,
        0xb8, 0xf2, 0x60, 0x28, 0x36, 0x50, 0x6c, 0x06,
        0x69, 0xa8, 0xec, 0x36, 0x46, 0x2a, 0xc9, 0x12,
        0x54, 0xc8, 0xeb, 0x73, 0x8d, 0xe8, 0x0f, 0x0c,
        0xd6, 0x53, 0x8b, 0xd2, 0x24, 0xdb, 0x08, 0xf7,
        0x1e, 0x2e, 0x34, 0x8d, 0x27, 0x6d, 0x77, 0x8f,
        0x00, 0xa5, 0x8e, 0xc3, 0x0d, 0x07, 0x61, 0xd4,
        0xe0, 0x54, 0x9b, 0xfe, 0x71, 0x4f, 0x25, 0x75,
        0x9f, 0x7a, 0x2c, 0xa4, 0x0e, 0x47, 0x1f, 0xef,
        0x85, 0x19, 0x36, 0x65, 0x3b, 0x28, 0x20, 0x3a,
        0xf9, 0x7f, 0x13, 0xe8, 0x24, 0xd7, 0x64, 0x27,
    };
#elif defined(WOLFSSL_AES_192)
    byte expected24[CBC_LEN] = {
        0x7b, 0xde, 0x53, 0xac, 0x88, 0x24, 0xe6, 0xde,
        0x68, 0xd4, 0x64, 0x18, 0x20, 0x96, 0x62, 0x68,
        0xd0, 0x04, 0x81, 0x50, 0x73, 0xe7, 0x6d, 0x8e,
        0x14, 0x44, 0x87, 0xad, 0x6d, 0x44, 0xf9, 0xc3,
        0xe9, 0x82, 0x2e, 0x2d, 0x17, 0x16, 0x43, 0xa6,
        0x29, 0xe3, 0x9d, 0x7f, 0x84, 0x2e, 0x9a, 0x14,
        0x69, 0xe9, 0x7b, 0x38, 0xfd, 0xec, 0x71, 0x4a,
        0xf7, 0x0f, 0xbf, 0x6e, 0x4d, 0x46, 0x7e, 0xad,
        0x83, 0xcb, 0xfa, 0x20, 0x25, 0xf8, 0x13, 0xc6,
        0x75, 0xdd, 0x12, 0x1f, 0xed, 0xfa, 0x3a, 0x1c,
        0x01, 0x68, 0x02, 0x12, 0x69, 0x4c, 0xe7, 0x00,
        0xf1, 0x9c, 0x40, 0xed, 0x7d, 0x64, 0x16, 0x1c,
        0x63, 0x07, 0x87, 0x37, 0xb3, 0x5b, 0x59, 0x97,
        0xc9, 0xe4, 0x86, 0xfd, 0xd2, 0xae, 0x5b, 0x59,
        0x5a, 0xe9, 0xf5, 0x0b, 0xa0, 0x87, 0xf4, 0xb5,
        0x65, 0x9c, 0x98, 0x0f, 0xbf, 0x11, 0xa4, 0x7d,
        0x06, 0x80, 0xb5, 0x27, 0x9c, 0xd5, 0x09, 0x7a,
        0xa1, 0x42, 0xbd, 0x87, 0x6b, 0x85, 0x2f, 0x6e,
    };
#else
    byte expected32[CBC_LEN] = {
        0x18, 0x5a, 0x48, 0xfd, 0xb7, 0xd5, 0x35, 0xf3,
        0x3f, 0xb9, 0x14, 0x16, 0xf3, 0x05, 0xf3, 0x71,
        0xea, 0x4e, 0x22, 0xcd, 0x15, 0x3a, 0xcc, 0xba,
        0x3f, 0x5b, 0x85, 0x15, 0xdf, 0x07, 0xf6, 0xa4,
        0xf4, 0x41, 0xe7, 0x08, 0x30, 0x9b, 0x09, 0x2d,
        0xd4, 0x3e, 0x68, 0xea, 0x45, 0x3d, 0x3a, 0xe3,
        0x7c, 0x68, 0x00, 0xda, 0xeb, 0x87, 0xd7, 0x11,
        0x2a, 0x0b, 0x7c, 0x48, 0xe5, 0xef, 0xae, 0x6d,
        0x61, 0x04, 0xa4, 0x16, 0xc7, 0xb6, 0x0f, 0xab,
        0x24, 0x0c, 0x74, 0x0b, 0x4f, 0xfe, 0xfd, 0xd1,
        0x38, 0xae, 0x92, 0x18, 0x57, 0xdd, 0x20, 0x90,
        0x74, 0x0a, 0xdf, 0x7b, 0x06, 0x2d, 0x8a, 0xe8,
        0x43, 0x77, 0x0d, 0x18, 0x25, 0x8b, 0x04, 0x98,
        0xf4, 0x4c, 0x43, 0x19, 0x99, 0x16, 0x5a, 0xac,
        0x7f, 0x52, 0x0f, 0x79, 0xd2, 0x10, 0xa5, 0xf3,
        0x88, 0xf3, 0x79, 0x0a, 0x05, 0x22, 0xb8, 0xb2,
        0xb7, 0xd4, 0x8e, 0x17, 0x80, 0x1b, 0x4d, 0xcb,
        0x99, 0xa7, 0x30, 0x1b, 0xe0, 0xee, 0xd5, 0xd3,
    };
#endif
    byte    iv[]   = "1234567890abcdef";
    byte* key;
    word32 keyLen;
    byte* expected;

#if defined(WOLFSSL_AES_128)
    key = key16;
    keyLen = (word32)sizeof(key16) / sizeof(byte);
    expected = expected16;
#elif defined(WOLFSSL_AES_192)
    key = key24;
    keyLen = (word32)sizeof(key24) / sizeof(byte);
    expected = expected24;
#else
    key = key32;
    keyLen = (word32)sizeof(key32) / sizeof(byte);
    expected = expected32;
#endif

    /* Init stack variables. */
    XMEMSET(&aes, 0, sizeof(Aes));

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    EXPECT_TEST(test_wc_AesCbcEncryptDecrypt_BadArgs(&aes, key, keyLen, iv));

#ifdef WOLFSSL_AES_128
    EXPECT_TEST(test_wc_AesCbcEncryptDecrypt_WithKey(&aes, key16,
        (word32)sizeof(key16) / sizeof(byte), iv, vector, vector_enc16,
        (word32)sizeof(vector) / sizeof(byte)));
#endif
#ifdef WOLFSSL_AES_192
    EXPECT_TEST(test_wc_AesCbcEncryptDecrypt_WithKey(&aes, key24,
        (word32)sizeof(key24) / sizeof(byte), iv, vector, vector_enc24,
        (word32)sizeof(vector) / sizeof(byte)));
#endif
#ifdef WOLFSSL_AES_256
    EXPECT_TEST(test_wc_AesCbcEncryptDecrypt_WithKey(&aes, key32,
        (word32)sizeof(key32) / sizeof(byte), iv, vector, vector_enc32,
        (word32)sizeof(vector) / sizeof(byte)));
#endif

    EXPECT_TEST(test_wc_AesCbcEncryptDecrypt_MultiBlocks(&aes, key, keyLen, iv,
        expected));
    EXPECT_TEST(test_wc_AesCbcEncryptDecrypt_SameBuffer(&aes, key, keyLen, iv,
        expected));

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCbcEncryptDecrypt */

/*******************************************************************************
 * AES-CBC unaligned buffers
 ******************************************************************************/

/*
 * Verify that wc_AesCbcEncrypt / wc_AesCbcDecrypt produce correct results
 * when the input and output buffers are byte-offset (unaligned).  Tests
 * offsets 1, 2, and 3 to cover all misalignment residues mod 4.
 */
int test_wc_AesCbcEncryptDecrypt_UnalignedBuffers(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_128)
    Aes aes;
    /* NIST SP 800-38A F.2.1 key and IV (AES-128 CBC) */
    static const byte key[AES_128_KEY_SIZE] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    static const byte iv[AES_IV_SIZE] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    /* Two AES blocks of plaintext */
    static const byte plain[32] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
        0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51
    };
    byte ref_ct[sizeof(plain)];
    byte in_buf[sizeof(plain) + 3];
    byte out_buf[sizeof(plain) + 3];
    int off;

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    /* Reference ciphertext with naturally-aligned buffers */
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&aes, ref_ct, plain, sizeof(plain)), 0);

    /* Encrypt with byte offsets 1, 2, 3 on both in and out */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMCPY(in_buf + off, plain, sizeof(plain));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), iv, AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesCbcEncrypt(&aes, out_buf + off, in_buf + off,
            sizeof(plain)), 0);
        ExpectBufEQ(out_buf + off, ref_ct, sizeof(plain));
    }

#ifdef HAVE_AES_DECRYPT
    /* Decrypt with byte offsets 1, 2, 3 on both in and out */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMCPY(in_buf + off, ref_ct, sizeof(plain));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), iv, AES_DECRYPTION), 0);
        ExpectIntEQ(wc_AesCbcDecrypt(&aes, out_buf + off, in_buf + off,
            sizeof(plain)), 0);
        ExpectBufEQ(out_buf + off, plain, sizeof(plain));
    }
#endif

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCbcEncryptDecrypt_UnalignedBuffers */

/*
 * Cross-cipher test: CBC mode is equivalent to block-by-block ECB encryption
 * with XOR chaining.  C[i] = ECB_Encrypt(K, P[i] XOR C[i-1]),  C[-1] = IV.
 *
 * This test verifies that relationship directly: encrypt with CBC, then
 * independently compute the same ciphertext using ECB + XOR, and compare.
 */
int test_wc_AesCbc_CrossCipher(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(HAVE_AES_ECB) && \
    defined(WOLFSSL_AES_128)
    Aes aes;
    /* NIST SP 800-38A F.2.1 (first two plaintext blocks) */
    static const byte key[AES_128_KEY_SIZE] = {
        0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c
    };
    static const byte iv[WC_AES_BLOCK_SIZE] = {
        0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f
    };
    static const byte plain[2 * WC_AES_BLOCK_SIZE] = {
        0x6b,0xc1,0xbe,0xe2, 0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11, 0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57, 0x1e,0x03,0xac,0x9c,
        0x9e,0xb7,0x6f,0xac, 0x45,0xaf,0x8e,0x51
    };
    byte cbc_ct[sizeof(plain)];
    byte ecb_ct[sizeof(plain)];
    byte xored[WC_AES_BLOCK_SIZE];
    int  i;

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    /* CBC ciphertext via the API */
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&aes, cbc_ct, plain, sizeof(plain)), 0);

    /* Manually compute CBC via ECB + XOR chaining */
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION), 0);

    /* Block 0: xor plaintext with IV, then ECB-encrypt */
    for (i = 0; i < WC_AES_BLOCK_SIZE; i++)
        xored[i] = plain[i] ^ iv[i];
    ExpectIntEQ(wc_AesEcbEncrypt(&aes, ecb_ct, xored, WC_AES_BLOCK_SIZE), 0);

    /* Block 1: xor plaintext with C[0], then ECB-encrypt */
    for (i = 0; i < WC_AES_BLOCK_SIZE; i++)
        xored[i] = plain[WC_AES_BLOCK_SIZE + i] ^ ecb_ct[i];
    ExpectIntEQ(wc_AesEcbEncrypt(&aes, ecb_ct + WC_AES_BLOCK_SIZE, xored,
        WC_AES_BLOCK_SIZE), 0);

    /* CBC ciphertext must equal the manually-chained ECB ciphertext */
    ExpectBufEQ(cbc_ct, ecb_ct, sizeof(plain));

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCbc_CrossCipher */

/*******************************************************************************
 * AES-CFB
 ******************************************************************************/

#if !defined(NO_AES) && defined(WOLFSSL_AES_CFB)
#define CFB_LEN     (5 * WC_AES_BLOCK_SIZE)

static int test_wc_AesCfbEncryptDecrypt_BadArgs(Aes* aes, byte* key,
    word32 keyLen, byte* iv)
{
    EXPECT_DECLS;
    byte plain[WC_AES_BLOCK_SIZE];
    byte cipher[WC_AES_BLOCK_SIZE];
#ifdef HAVE_AES_DECRYPT
    byte decrypted[WC_AES_BLOCK_SIZE];
#endif

    XMEMSET(plain, 0x00, WC_AES_BLOCK_SIZE);
    XMEMSET(cipher, 0x00, WC_AES_BLOCK_SIZE);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);

    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesCfbEncrypt(NULL, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbEncrypt(aes, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbEncrypt(NULL, cipher, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbEncrypt(NULL, NULL, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbEncrypt(aes, cipher, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbEncrypt(aes, NULL, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbEncrypt(NULL, cipher, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesCfbDecrypt(NULL, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbDecrypt(aes, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbDecrypt(NULL, decrypted, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbDecrypt(NULL, NULL, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbDecrypt(aes, decrypted, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbDecrypt(aes, NULL, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCfbDecrypt(NULL, decrypted, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    return EXPECT_RESULT();
}

static int test_wc_AesCfbEncryptDecrypt_WithKey(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* expected)
{
    EXPECT_DECLS;
    WC_DECLARE_VAR(plain, byte, CFB_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, CFB_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_DECLARE_VAR(decrypted, byte, CFB_LEN, NULL);
#endif

    WC_ALLOC_VAR(plain, byte, CFB_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, CFB_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_ALLOC_VAR(decrypted, byte, CFB_LEN, NULL);
#endif

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#ifdef HAVE_AES_DECRYPT
    ExpectNotNull(decrypted);
#endif
#endif

    XMEMSET(plain, 0xa5, CFB_LEN);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);

    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesCfbEncrypt(aes, cipher, plain, WC_AES_BLOCK_SIZE), 0);
    ExpectBufEQ(cipher, expected, WC_AES_BLOCK_SIZE);

#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesCfbDecrypt(aes, decrypted, cipher, WC_AES_BLOCK_SIZE),
        0);
    ExpectBufEQ(decrypted, plain, WC_AES_BLOCK_SIZE);
#endif

    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesCfbEncrypt(aes, cipher, plain, CFB_LEN), 0);
    ExpectBufEQ(cipher, expected, CFB_LEN);
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesCfbDecrypt(aes, decrypted, cipher, CFB_LEN), 0);
    ExpectBufEQ(decrypted, plain, CFB_LEN);
#endif

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_FREE_VAR(decrypted, NULL);
#endif
    return EXPECT_RESULT();
}

static int test_wc_AesCfbEncryptDecrypt_Chunking(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* expected)
{
    EXPECT_DECLS;
    int sz;
    int cnt;
    WC_DECLARE_VAR(plain, byte, CFB_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, CFB_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_DECLARE_VAR(decrypted, byte, CFB_LEN, NULL);
#endif

    WC_ALLOC_VAR(plain, byte, CFB_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, CFB_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_ALLOC_VAR(decrypted, byte, CFB_LEN, NULL);
#endif

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#ifdef HAVE_AES_DECRYPT
    ExpectNotNull(decrypted);
#endif
#endif

    XMEMSET(plain, 0xa5, CFB_LEN);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);

    for (sz = 1; sz < CFB_LEN; sz++) {
        ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
        XMEMSET(cipher, 0, CFB_LEN);
        for (cnt = 0; cnt + sz <= CFB_LEN; cnt += sz) {
            ExpectIntEQ(wc_AesCfbEncrypt(aes, cipher + cnt, plain + cnt, sz),
                0);
        }
        if (cnt < CFB_LEN) {
            ExpectIntEQ(wc_AesCfbEncrypt(aes, cipher + cnt, plain + cnt,
                CFB_LEN - cnt), 0);
        }
        ExpectBufEQ(cipher, expected, CFB_LEN);
    }
#ifdef HAVE_AES_DECRYPT
    for (sz = 1; sz < CFB_LEN; sz++) {
        ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
        XMEMSET(decrypted, 0xff, CFB_LEN);
        for (cnt = 0; cnt + sz <= CFB_LEN; cnt += sz) {
            ExpectIntEQ(wc_AesCfbDecrypt(aes, decrypted + cnt, cipher + cnt,
                sz), 0);
        }
        if (cnt < CFB_LEN) {
            ExpectIntEQ(wc_AesCfbDecrypt(aes, decrypted + cnt, cipher + cnt,
                CFB_LEN - cnt), 0);
        }
        ExpectBufEQ(decrypted, plain, CFB_LEN);
    }
#endif

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_FREE_VAR(decrypted, NULL);
#endif
    return EXPECT_RESULT();
}

#if (!defined(HAVE_FIPS) || !defined(HAVE_FIPS_VERSION) || \
        (HAVE_FIPS_VERSION > 6)) && !defined(HAVE_SELFTEST)
static int test_wc_AesCfbEncryptDecrypt_SameBuffer(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* expected)
{
    EXPECT_DECLS;
    WC_DECLARE_VAR(plain, byte, CFB_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, CFB_LEN, NULL);

    WC_ALLOC_VAR(plain, byte, CBC_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, CBC_LEN, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#endif

    XMEMSET(plain, 0xa5, CFB_LEN);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);

    /* Testing using same buffer for input and output. */
    XMEMCPY(cipher, plain, CFB_LEN);
    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesCfbEncrypt(aes, cipher, cipher, CFB_LEN), 0);
    ExpectBufEQ(cipher, expected, CFB_LEN);
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesCfbDecrypt(aes, cipher, cipher, CFB_LEN), 0);
    ExpectBufEQ(cipher, plain, CFB_LEN);
#endif

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
    return EXPECT_RESULT();
}
#endif
#endif

int test_wc_AesCfbEncryptDecrypt(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_CFB)
    Aes aes;
#if defined(WOLFSSL_AES_128)
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected16[CFB_LEN] = {
        0xe3, 0xbf, 0xfa, 0x58, 0x38, 0x52, 0x34, 0xd4,
        0x90, 0x2b, 0x3b, 0xa4, 0xd2, 0x7d, 0xeb, 0x0f,
        0x01, 0x1f, 0xb4, 0x51, 0xa3, 0x6b, 0x21, 0x0c,
        0x17, 0xb0, 0xb2, 0xbf, 0x33, 0x3d, 0xe4, 0x3f,
        0xf9, 0x50, 0xcc, 0x2b, 0xab, 0xb7, 0x30, 0xaa,
        0xaf, 0x56, 0xad, 0xdb, 0xca, 0x73, 0x4b, 0x13,
        0x3b, 0xe2, 0xef, 0x8a, 0xb9, 0x1c, 0xfe, 0xfa,
        0x79, 0xcd, 0x92, 0x34, 0x27, 0xae, 0x6c, 0xe9,
        0x18, 0x60, 0x05, 0x44, 0xdd, 0x87, 0xe5, 0xfa,
        0x87, 0x64, 0xd0, 0x4c, 0x21, 0x00, 0xe9, 0x8d,
    };
#endif
#if defined(WOLFSSL_AES_192)
    byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected24[CFB_LEN] = {
        0xde, 0x7b, 0xf6, 0x09, 0x2d, 0x81, 0x43, 0x7b,
        0xcd, 0x71, 0xc1, 0xbd, 0x85, 0x33, 0xc7, 0xcd,
        0x23, 0xb2, 0x9f, 0xf8, 0x69, 0xe5, 0x77, 0xbf,
        0x5a, 0x7f, 0xad, 0x5d, 0x98, 0x8f, 0x17, 0x70,
        0x65, 0xf6, 0x18, 0x90, 0x95, 0x5f, 0x85, 0xfd,
        0xfb, 0xc4, 0xed, 0xf2, 0x85, 0x6a, 0x3f, 0x62,
        0x8c, 0x33, 0x08, 0x42, 0x5d, 0x29, 0x51, 0xec,
        0xaa, 0x37, 0x7c, 0x57, 0x51, 0xa0, 0xde, 0xf8,
        0x68, 0x12, 0xf7, 0x73, 0x1c, 0x0c, 0xc7, 0xa6,
        0xb1, 0x82, 0x0e, 0xc8, 0xbd, 0xe3, 0x48, 0x3c,
    };
#endif
#if defined(WOLFSSL_AES_256)
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected32[CFB_LEN] = {
        0xbd, 0xff, 0xed, 0x58, 0x12, 0x70, 0x90, 0x56,
        0x9a, 0x1c, 0xb1, 0xb3, 0x56, 0xa0, 0x56, 0xd4,
        0x97, 0xb3, 0x9c, 0xf9, 0xeb, 0x2a, 0xb6, 0x23,
        0x11, 0x0c, 0x8d, 0x15, 0x2d, 0x03, 0x66, 0x76,
        0x4a, 0x7f, 0xb4, 0xf4, 0xe6, 0x7c, 0xec, 0x8b,
        0xe9, 0xa9, 0x40, 0x2b, 0x97, 0xec, 0x0e, 0x24,
        0xfe, 0x4b, 0xa1, 0xd6, 0xfc, 0x8f, 0x9c, 0x79,
        0x0c, 0x84, 0x18, 0x67, 0x14, 0x7d, 0x8c, 0x5a,
        0x78, 0x4f, 0x18, 0xb1, 0x04, 0xd9, 0x41, 0x79,
        0x72, 0x92, 0x5e, 0x91, 0xe8, 0xa9, 0xe7, 0xe9,
    };
#endif
    byte iv[]   = "1234567890abcdef";
    byte* key;
    word32 keyLen;
    byte* expected;

#if defined(WOLFSSL_AES_128)
    key = key16;
    keyLen = (word32)sizeof(key16) / sizeof(byte);
    expected = expected16;
#elif defined(WOLFSSL_AES_192)
    key = key24;
    keyLen = (word32)sizeof(key24) / sizeof(byte);
    expected = expected24;
#else
    key = key32;
    keyLen = (word32)sizeof(key32) / sizeof(byte);
    expected = expected32;
#endif

    XMEMSET(&aes, 0, sizeof(Aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    EXPECT_TEST(test_wc_AesCfbEncryptDecrypt_BadArgs(&aes, key, keyLen, iv));

#if defined(WOLFSSL_AES_128)
    EXPECT_TEST(test_wc_AesCfbEncryptDecrypt_WithKey(&aes, key16,
        (word32)sizeof(key16) / sizeof(byte), iv, expected16));
#endif
#if defined(WOLFSSL_AES_192)
    EXPECT_TEST(test_wc_AesCfbEncryptDecrypt_WithKey(&aes, key24,
        (word32)sizeof(key24) / sizeof(byte), iv, expected24));
#endif
#if defined(WOLFSSL_AES_256)
    EXPECT_TEST(test_wc_AesCfbEncryptDecrypt_WithKey(&aes, key32,
        (word32)sizeof(key32) / sizeof(byte), iv, expected32));
#endif

    EXPECT_TEST(test_wc_AesCfbEncryptDecrypt_Chunking(&aes, key, keyLen, iv,
        expected));
#if (!defined(HAVE_FIPS) || !defined(HAVE_FIPS_VERSION) || \
        (HAVE_FIPS_VERSION > 6)) && !defined(HAVE_SELFTEST)
    EXPECT_TEST(test_wc_AesCfbEncryptDecrypt_SameBuffer(&aes, key, keyLen, iv,
        expected));
#endif

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCfbEncryptDecrypt */

/*
 * Cross-cipher test: CFB128 encrypts by first running ECB on the previous
 * ciphertext block (or IV for the first block), then XOR-ing the result with
 * the plaintext.
 * C[i] = ECB_Encrypt(K, C[i-1]) XOR P[i],  C[-1] = IV.
 *
 * This test verifies that relationship: encrypt with CFB, then independently
 * compute the same ciphertext using ECB + feedback, and compare.
 */
int test_wc_AesCfb_CrossCipher(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_CFB) && defined(HAVE_AES_ECB) && \
    defined(WOLFSSL_AES_128)
    Aes aes;
    /* NIST SP 800-38A F.3.13 (first two plaintext blocks, CFB128) */
    static const byte key[AES_128_KEY_SIZE] = {
        0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c
    };
    static const byte iv[WC_AES_BLOCK_SIZE] = {
        0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f
    };
    static const byte plain[2 * WC_AES_BLOCK_SIZE] = {
        0x6b,0xc1,0xbe,0xe2, 0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11, 0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57, 0x1e,0x03,0xac,0x9c,
        0x9e,0xb7,0x6f,0xac, 0x45,0xaf,0x8e,0x51
    };
    byte cfb_ct[sizeof(plain)];
    byte ecb_ct[sizeof(plain)];
    byte ks[WC_AES_BLOCK_SIZE];
    int  i;

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    /* CFB ciphertext via the API */
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesSetIV(&aes, iv), 0);
    ExpectIntEQ(wc_AesCfbEncrypt(&aes, cfb_ct, plain, sizeof(plain)), 0);

    /* Manually compute CFB via ECB + ciphertext feedback */
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION), 0);

    /* Block 0: encrypt IV to get keystream, then XOR with plaintext */
    ExpectIntEQ(wc_AesEcbEncrypt(&aes, ks, iv, WC_AES_BLOCK_SIZE), 0);
    if (EXPECT_SUCCESS()) {
        for (i = 0; i < WC_AES_BLOCK_SIZE; i++)
            ecb_ct[i] = plain[i] ^ ks[i];
    }

    /* Block 1: encrypt C[0] to get keystream, then XOR with plaintext */
    ExpectIntEQ(wc_AesEcbEncrypt(&aes, ks, ecb_ct, WC_AES_BLOCK_SIZE), 0);
    if (EXPECT_SUCCESS()) {
        for (i = 0; i < WC_AES_BLOCK_SIZE; i++)
            ecb_ct[WC_AES_BLOCK_SIZE + i] = plain[WC_AES_BLOCK_SIZE + i] ^
                                            ks[i];
    }

    /* CFB ciphertext must equal the manually computed ECB+feedback ciphertext */
    ExpectBufEQ(cfb_ct, ecb_ct, sizeof(plain));

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCfb_CrossCipher */

/*******************************************************************************
 * AES-OFB
 ******************************************************************************/

#if !defined(NO_AES) && defined(WOLFSSL_AES_OFB)
#define OFB_LEN     (5 * WC_AES_BLOCK_SIZE)

static int test_wc_AesOfbEncryptDecrypt_BadArgs(Aes* aes, byte* key,
    word32 keyLen, byte* iv)
{
    EXPECT_DECLS;
    byte plain[WC_AES_BLOCK_SIZE];
    byte cipher[WC_AES_BLOCK_SIZE];
#ifdef HAVE_AES_DECRYPT
    byte decrypted[WC_AES_BLOCK_SIZE];
#endif

    XMEMSET(plain, 0x00, WC_AES_BLOCK_SIZE);
    XMEMSET(cipher, 0x00, WC_AES_BLOCK_SIZE);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);

    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesOfbEncrypt(NULL, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbEncrypt(aes, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbEncrypt(NULL, cipher, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbEncrypt(NULL, NULL, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbEncrypt(aes, cipher, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbEncrypt(aes, NULL, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbEncrypt(NULL, cipher, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesOfbDecrypt(NULL, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbDecrypt(aes, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbDecrypt(NULL, decrypted, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbDecrypt(NULL, NULL, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbDecrypt(aes, decrypted, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbDecrypt(aes, NULL, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesOfbDecrypt(NULL, decrypted, cipher, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    return EXPECT_RESULT();
}

static int test_wc_AesOfbEncryptDecrypt_WithKey(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* expected)
{
    EXPECT_DECLS;
    WC_DECLARE_VAR(plain, byte, OFB_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, OFB_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_DECLARE_VAR(decrypted, byte, OFB_LEN, NULL);
#endif

    WC_ALLOC_VAR(plain, byte, OFB_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, OFB_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_ALLOC_VAR(decrypted, byte, OFB_LEN, NULL);
#endif

    XMEMSET(plain, 0xa5, OFB_LEN);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);

    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesOfbEncrypt(aes, cipher, plain, WC_AES_BLOCK_SIZE), 0);
    ExpectBufEQ(cipher, expected, WC_AES_BLOCK_SIZE);

#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesOfbDecrypt(aes, decrypted, cipher, WC_AES_BLOCK_SIZE),
        0);
    ExpectBufEQ(decrypted, plain, WC_AES_BLOCK_SIZE);
#endif

    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesOfbEncrypt(aes, cipher, plain, OFB_LEN), 0);
    ExpectBufEQ(cipher, expected, OFB_LEN);
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesOfbDecrypt(aes, decrypted, cipher, OFB_LEN), 0);
    ExpectBufEQ(decrypted, plain, OFB_LEN);
#endif

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_FREE_VAR(decrypted, NULL);
#endif
    return EXPECT_RESULT();
}

static int test_wc_AesOfbEncryptDecrypt_Chunking(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* expected)
{
    EXPECT_DECLS;
    int sz;
    int cnt;
    WC_DECLARE_VAR(plain, byte, OFB_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, OFB_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_DECLARE_VAR(decrypted, byte, OFB_LEN, NULL);
#endif

    WC_ALLOC_VAR(plain, byte, OFB_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, OFB_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_ALLOC_VAR(decrypted, byte, OFB_LEN, NULL);
#endif

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#ifdef HAVE_AES_DECRYPT
    ExpectNotNull(decrypted);
#endif
#endif

    XMEMSET(plain, 0xa5, OFB_LEN);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);

    for (sz = 1; sz < OFB_LEN; sz++) {
        ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
        XMEMSET(cipher, 0, OFB_LEN);
        for (cnt = 0; cnt + sz <= OFB_LEN; cnt += sz) {
            ExpectIntEQ(wc_AesOfbEncrypt(aes, cipher + cnt, plain + cnt, sz),
                0);
        }
        if (cnt < OFB_LEN) {
            ExpectIntEQ(wc_AesOfbEncrypt(aes, cipher + cnt, plain + cnt,
                OFB_LEN - cnt), 0);
        }
        ExpectBufEQ(cipher, expected, OFB_LEN);
    }
#ifdef HAVE_AES_DECRYPT
    for (sz = 1; sz < OFB_LEN; sz++) {
        ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
        XMEMSET(decrypted, 0xff, OFB_LEN);
        for (cnt = 0; cnt + sz <= OFB_LEN; cnt += sz) {
            ExpectIntEQ(wc_AesOfbDecrypt(aes, decrypted + cnt, cipher + cnt,
                sz), 0);
        }
        if (cnt < OFB_LEN) {
            ExpectIntEQ(wc_AesOfbDecrypt(aes, decrypted + cnt, cipher + cnt,
                OFB_LEN - cnt), 0);
        }
        ExpectBufEQ(decrypted, plain, OFB_LEN);
    }
#endif

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_FREE_VAR(decrypted, NULL);
#endif
    return EXPECT_RESULT();
}

static int test_wc_AesOfbEncryptDecrypt_SameBuffer(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* expected)
{
    EXPECT_DECLS;
    WC_DECLARE_VAR(plain, byte, OFB_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, OFB_LEN, NULL);

    WC_ALLOC_VAR(plain, byte, OFB_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, OFB_LEN, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#endif
    XMEMSET(plain, 0xa5, OFB_LEN);

    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);

    /* Testing using same buffer for input and output. */
    XMEMCPY(cipher, plain, OFB_LEN);
    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesOfbEncrypt(aes, cipher, cipher, OFB_LEN), 0);
    ExpectBufEQ(cipher, expected, OFB_LEN);
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
    ExpectIntEQ(wc_AesOfbDecrypt(aes, cipher, cipher, OFB_LEN), 0);
    ExpectBufEQ(cipher, plain, OFB_LEN);
#endif

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
    return EXPECT_RESULT();
}
#endif

int test_wc_AesOfbEncryptDecrypt(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_OFB)
    Aes aes;
#if defined(WOLFSSL_AES_128)
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected16[OFB_LEN] = {
        0xe3, 0xbf, 0xfa, 0x58, 0x38, 0x52, 0x34, 0xd4,
        0x90, 0x2b, 0x3b, 0xa4, 0xd2, 0x7d, 0xeb, 0x0f,
        0x91, 0x8d, 0x1f, 0x30, 0xd3, 0x00, 0xc5, 0x4e,
        0x1a, 0xcb, 0x2c, 0x50, 0x3f, 0xa6, 0xdf, 0xdb,
        0xa2, 0x60, 0x49, 0xc5, 0x44, 0x3e, 0xdf, 0x90,
        0x39, 0x8c, 0xd1, 0xc9, 0x8e, 0xb9, 0x5a, 0xbe,
        0x05, 0x70, 0x56, 0xfe, 0x86, 0x23, 0x94, 0x1b,
        0xbf, 0x85, 0x89, 0xf2, 0x51, 0x3b, 0x24, 0xc2,
        0x1d, 0x57, 0xc5, 0x8d, 0x93, 0xf5, 0xc9, 0xa3,
        0xcc, 0x0d, 0x49, 0x93, 0xe3, 0x8f, 0x6c, 0xb7,
    };
#endif
#if defined(WOLFSSL_AES_192)
    byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected24[OFB_LEN] = {
        0xde, 0x7b, 0xf6, 0x09, 0x2d, 0x81, 0x43, 0x7b,
        0xcd, 0x71, 0xc1, 0xbd, 0x85, 0x33, 0xc7, 0xcd,
        0x75, 0xa1, 0x24, 0xf5, 0xd6, 0x42, 0xc8, 0x2b,
        0xb1, 0xe1, 0x22, 0x08, 0xc8, 0xe1, 0x5c, 0x66,
        0x4c, 0x27, 0x8b, 0x88, 0xb2, 0xb3, 0xe6, 0x03,
        0x8c, 0x46, 0x38, 0xda, 0x21, 0x8b, 0x3f, 0xb1,
        0xcc, 0x4c, 0xde, 0x9d, 0x58, 0x49, 0xd4, 0xef,
        0x52, 0xaa, 0x1a, 0xcb, 0xe8, 0xe3, 0xdb, 0x08,
        0x26, 0x6e, 0x5f, 0x85, 0x80, 0x5d, 0xb6, 0x63,
        0xd0, 0x78, 0xb7, 0xba, 0x48, 0x5f, 0x9f, 0xb9,
    };
#endif
#if defined(WOLFSSL_AES_256)
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte expected32[OFB_LEN] = {
        0xbd, 0xff, 0xed, 0x58, 0x12, 0x70, 0x90, 0x56,
        0x9a, 0x1c, 0xb1, 0xb3, 0x56, 0xa0, 0x56, 0xd4,
        0x4f, 0xeb, 0x87, 0x68, 0xb0, 0x9f, 0x69, 0x1f,
        0x9a, 0xfe, 0x20, 0xb0, 0x7a, 0xa2, 0x53, 0x01,
        0x51, 0xe4, 0x42, 0xad, 0x95, 0x3e, 0xac, 0x88,
        0x71, 0x9b, 0xcd, 0x4f, 0xe0, 0x98, 0x9f, 0x46,
        0xd9, 0xcd, 0xa5, 0x7f, 0x4e, 0x22, 0x72, 0xb4,
        0x8f, 0xae, 0xd9, 0xed, 0x40, 0x4a, 0x0b, 0xc8,
        0xc4, 0xa1, 0x01, 0xb3, 0x62, 0x13, 0xaa, 0x0e,
        0x81, 0xa9, 0xd1, 0xae, 0xea, 0x5b, 0x58, 0x74,
    };
#endif
    byte iv[]   = "1234567890abcdef";
    byte* key;
    word32 keyLen;
    byte* expected;

#if defined(WOLFSSL_AES_128)
    key = key16;
    keyLen = (word32)sizeof(key16) / sizeof(byte);
    expected = expected16;
#elif defined(WOLFSSL_AES_192)
    key = key24;
    keyLen = (word32)sizeof(key24) / sizeof(byte);
    expected = expected24;
#else
    key = key32;
    keyLen = (word32)sizeof(key32) / sizeof(byte);
    expected = expected32;
#endif

    XMEMSET(&aes, 0, sizeof(Aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    EXPECT_TEST(test_wc_AesOfbEncryptDecrypt_BadArgs(&aes, key, keyLen, iv));

#if defined(WOLFSSL_AES_128)
    EXPECT_TEST(test_wc_AesOfbEncryptDecrypt_WithKey(&aes, key16,
        (word32)sizeof(key16) / sizeof(byte), iv, expected16));
#endif
#if defined(WOLFSSL_AES_192)
    EXPECT_TEST(test_wc_AesOfbEncryptDecrypt_WithKey(&aes, key24,
        (word32)sizeof(key24) / sizeof(byte), iv, expected24));
#endif
#if defined(WOLFSSL_AES_256)
    EXPECT_TEST(test_wc_AesOfbEncryptDecrypt_WithKey(&aes, key32,
        (word32)sizeof(key32) / sizeof(byte), iv, expected32));
#endif

    EXPECT_TEST(test_wc_AesOfbEncryptDecrypt_Chunking(&aes, key, keyLen, iv,
        expected));
    EXPECT_TEST(test_wc_AesOfbEncryptDecrypt_SameBuffer(&aes, key, keyLen, iv,
        expected));

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesOfbEncryptDecrypt */

/*
 * Cross-cipher test: OFB mode generates a keystream by repeatedly ECB-
 * encrypting the previous output block, starting from the IV.
 * O[0] = ECB_Encrypt(K, IV);   C[0] = P[0] XOR O[0]
 * O[1] = ECB_Encrypt(K, O[0]); C[1] = P[1] XOR O[1]
 *
 * Unlike CFB, the feedback is taken from the keystream output, not the
 * ciphertext, making OFB a synchronous stream cipher.
 */
int test_wc_AesOfb_CrossCipher(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_OFB) && defined(HAVE_AES_ECB) && \
    defined(WOLFSSL_AES_128)
    Aes aes;
    /* NIST SP 800-38A F.4.1 (first two plaintext blocks, OFB) */
    static const byte key[AES_128_KEY_SIZE] = {
        0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c
    };
    static const byte iv[WC_AES_BLOCK_SIZE] = {
        0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f
    };
    static const byte plain[2 * WC_AES_BLOCK_SIZE] = {
        0x6b,0xc1,0xbe,0xe2, 0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11, 0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57, 0x1e,0x03,0xac,0x9c,
        0x9e,0xb7,0x6f,0xac, 0x45,0xaf,0x8e,0x51
    };
    byte ofb_ct[sizeof(plain)];
    byte ecb_ct[sizeof(plain)];
    byte o0[WC_AES_BLOCK_SIZE]; /* output-feedback block 0 */
    byte o1[WC_AES_BLOCK_SIZE]; /* output-feedback block 1 */
    int  i;

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    /* OFB ciphertext via the API */
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesSetIV(&aes, iv), 0);
    ExpectIntEQ(wc_AesOfbEncrypt(&aes, ofb_ct, plain, sizeof(plain)), 0);

    /* Manually compute OFB via ECB + output feedback */
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION), 0);

    /* O[0] = ECB_E(K, IV);  C[0] = P[0] XOR O[0] */
    ExpectIntEQ(wc_AesEcbEncrypt(&aes, o0, iv, WC_AES_BLOCK_SIZE), 0);
    if (EXPECT_SUCCESS()) {
        for (i = 0; i < WC_AES_BLOCK_SIZE; i++)
            ecb_ct[i] = plain[i] ^ o0[i];
    }

    /* O[1] = ECB_E(K, O[0]);  C[1] = P[1] XOR O[1] */
    ExpectIntEQ(wc_AesEcbEncrypt(&aes, o1, o0, WC_AES_BLOCK_SIZE), 0);
    if (EXPECT_SUCCESS()) {
        for (i = 0; i < WC_AES_BLOCK_SIZE; i++)
            ecb_ct[WC_AES_BLOCK_SIZE + i] = plain[WC_AES_BLOCK_SIZE + i] ^
                                            o1[i];
    }

    /* OFB ciphertext must equal the manually computed ECB+output-feedback */
    ExpectBufEQ(ofb_ct, ecb_ct, sizeof(plain));

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesOfb_CrossCipher */

/*******************************************************************************
 * AES-CTS
 ******************************************************************************/

int test_wc_AesCtsEncryptDecrypt(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_CTS) && \
    defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_AES_128)
    /* Test vectors taken form RFC3962 Appendix B */
    const struct {
        const char* input;
        const char* output;
        size_t inLen;
        size_t outLen;
    } vects[] = {
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20",
            "\xc6\x35\x35\x68\xf2\xbf\x8c\xb4\xd8\xa5\x80\x36\x2d\xa7\xff\x7f"
            "\x97",
            17, 17
        },
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20\x47\x65\x6e\x65\x72\x61\x6c\x20\x47\x61\x75\x27\x73\x20",
            "\xfc\x00\x78\x3e\x0e\xfd\xb2\xc1\xd4\x45\xd4\xc8\xef\xf7\xed\x22"
            "\x97\x68\x72\x68\xd6\xec\xcc\xc0\xc0\x7b\x25\xe2\x5e\xcf\xe5",
            31, 31
        },
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20\x47\x65\x6e\x65\x72\x61\x6c\x20\x47\x61\x75\x27\x73\x20\x43",
            "\x39\x31\x25\x23\xa7\x86\x62\xd5\xbe\x7f\xcb\xcc\x98\xeb\xf5\xa8"
            "\x97\x68\x72\x68\xd6\xec\xcc\xc0\xc0\x7b\x25\xe2\x5e\xcf\xe5\x84",
            32, 32
        },
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20\x47\x65\x6e\x65\x72\x61\x6c\x20\x47\x61\x75\x27\x73\x20\x43"
            "\x68\x69\x63\x6b\x65\x6e\x2c\x20\x70\x6c\x65\x61\x73\x65\x2c",
            "\x97\x68\x72\x68\xd6\xec\xcc\xc0\xc0\x7b\x25\xe2\x5e\xcf\xe5\x84"
            "\xb3\xff\xfd\x94\x0c\x16\xa1\x8c\x1b\x55\x49\xd2\xf8\x38\x02\x9e"
            "\x39\x31\x25\x23\xa7\x86\x62\xd5\xbe\x7f\xcb\xcc\x98\xeb\xf5",
            47, 47
        },
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20\x47\x65\x6e\x65\x72\x61\x6c\x20\x47\x61\x75\x27\x73\x20\x43"
            "\x68\x69\x63\x6b\x65\x6e\x2c\x20\x70\x6c\x65\x61\x73\x65\x2c\x20",
            "\x97\x68\x72\x68\xd6\xec\xcc\xc0\xc0\x7b\x25\xe2\x5e\xcf\xe5\x84"
            "\x9d\xad\x8b\xbb\x96\xc4\xcd\xc0\x3b\xc1\x03\xe1\xa1\x94\xbb\xd8"
            "\x39\x31\x25\x23\xa7\x86\x62\xd5\xbe\x7f\xcb\xcc\x98\xeb\xf5\xa8",
            48, 48
        },
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65"
            "\x20\x47\x65\x6e\x65\x72\x61\x6c\x20\x47\x61\x75\x27\x73\x20\x43"
            "\x68\x69\x63\x6b\x65\x6e\x2c\x20\x70\x6c\x65\x61\x73\x65\x2c\x20"
            "\x61\x6e\x64\x20\x77\x6f\x6e\x74\x6f\x6e\x20\x73\x6f\x75\x70\x2e",
            "\x97\x68\x72\x68\xd6\xec\xcc\xc0\xc0\x7b\x25\xe2\x5e\xcf\xe5\x84"
            "\x39\x31\x25\x23\xa7\x86\x62\xd5\xbe\x7f\xcb\xcc\x98\xeb\xf5\xa8"
            "\x48\x07\xef\xe8\x36\xee\x89\xa5\x26\x73\x0d\xbc\x2f\x7b\xc8\x40"
            "\x9d\xad\x8b\xbb\x96\xc4\xcd\xc0\x3b\xc1\x03\xe1\xa1\x94\xbb\xd8",
            64, 64
        },
        {
            "\x49\x20\x77\x6f\x75\x6c\x64\x20\x6c\x69\x6b\x65\x20\x74\x68\x65",
            "\x97\x68\x72\x68\xd6\xec\xcc\xc0\xc0\x7b\x25\xe2\x5e\xcf\xe5\x84",
            16, 16
        }
    };
    const byte keyBytes[AES_128_KEY_SIZE] = {
        0x63, 0x68, 0x69, 0x63, 0x6b, 0x65, 0x6e, 0x20,
        0x74, 0x65, 0x72, 0x69, 0x79, 0x61, 0x6b, 0x69
    };
    byte tmp[64]; /* Largest vector size */
    size_t i;
    byte iv[AES_IV_SIZE]; /* All-zero IV for all cases */

    XMEMSET(iv, 0, sizeof(iv));
    for (i = 0; i < XELEM_CNT(vects) && EXPECT_SUCCESS(); i++) {
        /* One-shot encrypt */
        XMEMSET(tmp, 0, sizeof(tmp));
        ExpectIntEQ(wc_AesCtsEncrypt(keyBytes, sizeof(keyBytes), tmp,
                 (const byte*)vects[i].input, (word32)vects[i].inLen, iv), 0);
        ExpectBufEQ(tmp, vects[i].output, vects[i].outLen);
        XMEMSET(tmp, 0, sizeof(tmp));
        ExpectIntEQ(wc_AesCtsDecrypt(keyBytes, sizeof(keyBytes), tmp,
                 (const byte*)vects[i].output, (word32)vects[i].outLen, iv), 0);
        ExpectBufEQ(tmp, vects[i].input, vects[i].inLen);
    }
    /* Execute all branches */
    {
        Aes* aes = NULL;
        int result_code = 0;
        const byte* in = (const byte*)vects[5].input;
        byte* out = tmp;
        word32 outSz = (word32)vects[5].outLen;
        word32 remSz = (word32)vects[5].outLen;

        XMEMSET(tmp, 0, sizeof(tmp));
        ExpectNotNull(aes = wc_AesNew(NULL, INVALID_DEVID, &result_code));
        ExpectIntEQ(wc_AesSetKey(aes, keyBytes, sizeof(keyBytes), iv,
                                 AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesCtsEncryptUpdate(aes, out, &outSz, in, 1), 0);
        in += 1; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsEncryptUpdate(aes, out, &outSz, in, 31), 0);
        in += 31; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsEncryptUpdate(aes, out, &outSz, in, 32), 0);
        in += 32; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsEncryptFinal(aes, out, &outSz), 0);
        remSz -= outSz;
        ExpectIntEQ(remSz, 0);
        ExpectBufEQ(tmp, vects[5].output, vects[5].outLen);
        ExpectIntEQ(wc_AesDelete(aes, &aes), 0);
    }
    {
        /* One block fed as 1 byte then 15 bytes, encrypt then decrypt. */
        Aes* aes = NULL;
        int result_code = 0;
        word32 outSz;
        word32 totalSz;

        XMEMSET(tmp, 0, sizeof(tmp));
        ExpectNotNull(aes = wc_AesNew(NULL, INVALID_DEVID, &result_code));
        ExpectIntEQ(wc_AesSetKey(aes, keyBytes, sizeof(keyBytes), iv,
                    AES_ENCRYPTION), 0);
        outSz = sizeof(tmp);
        ExpectIntEQ(wc_AesCtsEncryptUpdate(aes, tmp, &outSz,
                    (const byte*)vects[6].input, 1), 0);
        ExpectIntEQ(outSz, 0);
        outSz = sizeof(tmp);
        ExpectIntEQ(wc_AesCtsEncryptUpdate(aes, tmp, &outSz,
                    (const byte*)vects[6].input + 1, 15), 0);
        ExpectIntEQ(outSz, 0);
        outSz = sizeof(tmp);
        ExpectIntEQ(wc_AesCtsEncryptFinal(aes, tmp, &outSz), 0);
        ExpectIntEQ(outSz, 16);
        ExpectBufEQ(tmp, vects[6].output, 16);
        ExpectIntEQ(wc_AesDelete(aes, &aes), 0);

        XMEMSET(tmp, 0, sizeof(tmp));
        ExpectNotNull(aes = wc_AesNew(NULL, INVALID_DEVID, &result_code));
        ExpectIntEQ(wc_AesSetKey(aes, keyBytes, sizeof(keyBytes), iv,
                    AES_DECRYPTION), 0);
        totalSz = 0;
        outSz = sizeof(tmp);
        ExpectIntEQ(wc_AesCtsDecryptUpdate(aes, tmp, &outSz,
                    (const byte*)vects[6].output, 16), 0);
        totalSz += outSz;
        outSz = sizeof(tmp) - totalSz;
        ExpectIntEQ(wc_AesCtsDecryptFinal(aes, tmp + totalSz, &outSz), 0);
        totalSz += outSz;
        ExpectIntEQ(totalSz, 16);
        ExpectBufEQ(tmp, vects[6].input, 16);
        ExpectIntEQ(wc_AesDelete(aes, &aes), 0);
    }
    /* Less than one block is still refused, in both directions. */
    ExpectIntEQ(wc_AesCtsEncrypt(keyBytes, sizeof(keyBytes), tmp,
             (const byte*)vects[6].input, 15, iv),
             WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCtsDecrypt(keyBytes, sizeof(keyBytes), tmp,
             (const byte*)vects[6].output, 15, iv),
             WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    {
        Aes* aes = NULL;
        int result_code = 0;
        const byte* in = (const byte*)vects[5].input;
        byte* out = tmp;
        word32 outSz = (word32)vects[5].outLen;
        word32 remSz = (word32)vects[5].outLen;

        ExpectNotNull(aes = wc_AesNew(NULL, INVALID_DEVID, &result_code));
        ExpectIntEQ(wc_AesSetKey(aes, keyBytes, sizeof(keyBytes), iv,
                                 AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesCtsEncryptUpdate(aes, out, &outSz, in, 1), 0);
        in += 1; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsEncryptUpdate(aes, out, &outSz, in, 63), 0);
        in += 63; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsEncryptFinal(aes, out, &outSz), 0);
        remSz -= outSz;
        ExpectIntEQ(remSz, 0);
        ExpectBufEQ(tmp, vects[5].output, vects[5].outLen);
        ExpectIntEQ(wc_AesDelete(aes, &aes), 0);
    }
    {
        Aes* aes = NULL;
        int result_code = 0;
        const byte* in = (const byte*)vects[2].input;
        byte* out = tmp;
        word32 outSz = (word32)vects[2].outLen;
        word32 remSz = (word32)vects[2].outLen;

        ExpectNotNull(aes = wc_AesNew(NULL, INVALID_DEVID, &result_code));
        ExpectIntEQ(wc_AesSetKey(aes, keyBytes, sizeof(keyBytes), iv,
                                 AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesCtsEncryptUpdate(aes, out, &outSz, in, 16), 0);
        in += 16; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsEncryptUpdate(aes, out, &outSz, in, 16), 0);
        in += 16; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsEncryptFinal(aes, out, &outSz), 0);
        remSz -= outSz;
        ExpectIntEQ(remSz, 0);
        ExpectBufEQ(tmp, vects[2].output, vects[2].outLen);
        ExpectIntEQ(wc_AesDelete(aes, &aes), 0);
    }
    {
        Aes* aes = NULL;
        int result_code = 0;
        const byte* in = (const byte*)vects[5].output;
        byte* out = tmp;
        word32 outSz = (word32)vects[5].inLen;
        word32 remSz = (word32)vects[5].inLen;

        XMEMSET(tmp, 0, sizeof(tmp));
        ExpectNotNull(aes = wc_AesNew(NULL, INVALID_DEVID, &result_code));
        ExpectIntEQ(wc_AesSetKey(aes, keyBytes, sizeof(keyBytes), iv,
                                 AES_DECRYPTION), 0);
        ExpectIntEQ(wc_AesCtsDecryptUpdate(aes, out, &outSz, in, 1), 0);
        in += 1; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsDecryptUpdate(aes, out, &outSz, in, 31), 0);
        in += 31; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsDecryptUpdate(aes, out, &outSz, in, 32), 0);
        in += 32; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsDecryptFinal(aes, out, &outSz), 0);
        remSz -= outSz;
        ExpectIntEQ(remSz, 0);
        ExpectBufEQ(tmp, vects[5].input, vects[5].inLen);
        ExpectIntEQ(wc_AesDelete(aes, &aes), 0);
    }
    {
        Aes* aes = NULL;
        int result_code = 0;
        const byte* in = (const byte*)vects[5].output;
        byte* out = tmp;
        word32 outSz = (word32)vects[5].inLen;
        word32 remSz = (word32)vects[5].inLen;

        ExpectNotNull(aes = wc_AesNew(NULL, INVALID_DEVID, &result_code));
        ExpectIntEQ(wc_AesSetKey(aes, keyBytes, sizeof(keyBytes), iv,
                                 AES_DECRYPTION), 0);
        ExpectIntEQ(wc_AesCtsDecryptUpdate(aes, out, &outSz, in, 1), 0);
        in += 1; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsDecryptUpdate(aes, out, &outSz, in, 63), 0);
        in += 63; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsDecryptFinal(aes, out, &outSz), 0);
        remSz -= outSz;
        ExpectIntEQ(remSz, 0);
        ExpectBufEQ(tmp, vects[5].input, vects[5].inLen);
        ExpectIntEQ(wc_AesDelete(aes, &aes), 0);
    }
    {
        Aes* aes = NULL;
        int result_code = 0;
        const byte* in = (const byte*)vects[2].output;
        byte* out = tmp;
        word32 outSz = (word32)vects[2].inLen;
        word32 remSz = (word32)vects[2].inLen;

        ExpectNotNull(aes = wc_AesNew(NULL, INVALID_DEVID, &result_code));
        ExpectIntEQ(wc_AesSetKey(aes, keyBytes, sizeof(keyBytes), iv,
                                 AES_DECRYPTION), 0);
        ExpectIntEQ(wc_AesCtsDecryptUpdate(aes, out, &outSz, in, 16), 0);
        in += 16; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsDecryptUpdate(aes, out, &outSz, in, 16), 0);
        in += 16; out += outSz; remSz -= outSz; outSz = remSz;
        ExpectIntEQ(wc_AesCtsDecryptFinal(aes, out, &outSz), 0);
        remSz -= outSz;
        ExpectIntEQ(remSz, 0);
        ExpectBufEQ(tmp, vects[2].input, vects[2].inLen);
        ExpectIntEQ(wc_AesDelete(aes, &aes), 0);
    }
#endif
    return EXPECT_RESULT();
}

/*******************************************************************************
 * AES-CTS overlapping (in-place) buffers
 ******************************************************************************/

/*
 * Verify that wc_AesCtsEncrypt / wc_AesCtsDecrypt correctly handle an
 * in-place call (out == in).  RFC 3962 Appendix B test vector 5 (48 bytes,
 * three full AES blocks) is used because the CTS one-shot API buffers input
 * internally before writing output, so it is safe for in-place use.
 */
int test_wc_AesCtsEncryptDecrypt_InPlace(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_CTS) && \
    defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_AES_128)
    static const byte key[AES_128_KEY_SIZE] = {
        0x63, 0x68, 0x69, 0x63, 0x6b, 0x65, 0x6e, 0x20,
        0x74, 0x65, 0x72, 0x69, 0x79, 0x61, 0x6b, 0x69
    };
    /* RFC 3962 plaintext vector 5 (48 bytes):
     * "I would like the General Gau's Chicken, please, " */
    static const byte plain[48] = {
        0x49, 0x20, 0x77, 0x6f, 0x75, 0x6c, 0x64, 0x20,
        0x6c, 0x69, 0x6b, 0x65, 0x20, 0x74, 0x68, 0x65,
        0x20, 0x47, 0x65, 0x6e, 0x65, 0x72, 0x61, 0x6c,
        0x20, 0x47, 0x61, 0x75, 0x27, 0x73, 0x20, 0x43,
        0x68, 0x69, 0x63, 0x6b, 0x65, 0x6e, 0x2c, 0x20,
        0x70, 0x6c, 0x65, 0x61, 0x73, 0x65, 0x2c, 0x20
    };
    byte iv[AES_IV_SIZE];
    byte ref_ct[sizeof(plain)];
    byte buf[sizeof(plain)];

    /* Reference ciphertext with separate in/out buffers */
    XMEMSET(iv, 0, sizeof(iv));
    ExpectIntEQ(wc_AesCtsEncrypt(key, sizeof(key), ref_ct, plain,
        sizeof(plain), iv), 0);

    /* Encrypt in-place (out == in) - must produce the same ciphertext */
    XMEMSET(iv, 0, sizeof(iv));
    XMEMCPY(buf, plain, sizeof(buf));
    ExpectIntEQ(wc_AesCtsEncrypt(key, sizeof(key), buf, buf,
        sizeof(buf), iv), 0);
    ExpectBufEQ(buf, ref_ct, sizeof(buf));

    /* Decrypt in-place - must recover original plaintext */
    XMEMSET(iv, 0, sizeof(iv));
    ExpectIntEQ(wc_AesCtsDecrypt(key, sizeof(key), buf, buf,
        sizeof(buf), iv), 0);
    ExpectBufEQ(buf, plain, sizeof(buf));
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCtsEncryptDecrypt_InPlace */

/*******************************************************************************
 * AES-CTS unaligned buffers
 ******************************************************************************/

/*
 * Verify that wc_AesCtsEncrypt / wc_AesCtsDecrypt produce correct results
 * when the input and output buffers are byte-offset (unaligned).  Tests
 * offsets 1, 2, and 3 to cover all misalignment residues mod 4.
 */
int test_wc_AesCtsEncryptDecrypt_UnalignedBuffers(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_CTS) && \
    defined(HAVE_AES_DECRYPT) && defined(WOLFSSL_AES_128)
    /* RFC 3962 Appendix B test vector 5 - same as InPlace test */
    static const byte key[AES_128_KEY_SIZE] = {
        0x63, 0x68, 0x69, 0x63, 0x6b, 0x65, 0x6e, 0x20,
        0x74, 0x65, 0x72, 0x69, 0x79, 0x61, 0x6b, 0x69
    };
    static const byte plain[48] = {
        0x49, 0x20, 0x77, 0x6f, 0x75, 0x6c, 0x64, 0x20,
        0x6c, 0x69, 0x6b, 0x65, 0x20, 0x74, 0x68, 0x65,
        0x20, 0x47, 0x65, 0x6e, 0x65, 0x72, 0x61, 0x6c,
        0x20, 0x47, 0x61, 0x75, 0x27, 0x73, 0x20, 0x43,
        0x68, 0x69, 0x63, 0x6b, 0x65, 0x6e, 0x2c, 0x20,
        0x70, 0x6c, 0x65, 0x61, 0x73, 0x65, 0x2c, 0x20
    };
    byte iv[AES_IV_SIZE];
    byte ref_ct[sizeof(plain)];
    byte in_buf[sizeof(plain) + 3];
    byte out_buf[sizeof(plain) + 3];
    int off;

    /* Reference ciphertext with naturally-aligned buffers */
    XMEMSET(iv, 0, sizeof(iv));
    ExpectIntEQ(wc_AesCtsEncrypt(key, sizeof(key), ref_ct, plain,
        sizeof(plain), iv), 0);

    /* Encrypt with byte offsets 1, 2, 3 on both in and out */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMSET(iv, 0, sizeof(iv));
        XMEMCPY(in_buf + off, plain, sizeof(plain));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        ExpectIntEQ(wc_AesCtsEncrypt(key, sizeof(key), out_buf + off,
            in_buf + off, sizeof(plain), iv), 0);
        ExpectBufEQ(out_buf + off, ref_ct, sizeof(plain));
    }

    /* Decrypt with byte offsets 1, 2, 3 on both in and out */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMSET(iv, 0, sizeof(iv));
        XMEMCPY(in_buf + off, ref_ct, sizeof(plain));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        ExpectIntEQ(wc_AesCtsDecrypt(key, sizeof(key), out_buf + off,
            in_buf + off, sizeof(plain), iv), 0);
        ExpectBufEQ(out_buf + off, plain, sizeof(plain));
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCtsEncryptDecrypt_UnalignedBuffers */

/*******************************************************************************
 * AES-CTR
 ******************************************************************************/

#if !defined(NO_AES) && defined(WOLFSSL_AES_COUNTER) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
static int test_wc_AesCtrSetKey_BadArgs(Aes* aes, byte* key, word32 keyLen,
    byte* iv)
{
    EXPECT_DECLS;

    ExpectIntEQ(wc_AesCtrSetKey(NULL, NULL, keyLen, iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCtrSetKey(NULL, key , keyLen, iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCtrSetKey(aes , key , 48    , iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_NRF51_AES)
    /* NULL key with a valid length. */
    ExpectIntEQ(wc_AesCtrSetKey(aes , NULL , keyLen, iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    return EXPECT_RESULT();
}

static int test_wc_AesCtrSetKey_WithKey(Aes* aes, byte* key, word32 keyLen,
    byte* iv, int ret)
{
    EXPECT_DECLS;

    ExpectIntEQ(wc_AesCtrSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), ret);
    ExpectIntEQ(wc_AesCtrSetKey(aes, key, keyLen, NULL, AES_DECRYPTION), ret);

    return EXPECT_RESULT();
}
#endif /* !NO_AES && WOLFSSL_AES_COUNTER &&       */
       /* (!HAVE_FIPS || FIPS_VERSION_GE(7,0)) && */
       /* !HAVE_SELFTEST && !WOLFSSL_AFALG &&     */
       /* !WOLFSSL_KCAPI */

/*
 * Testing function for wc_AesCtrSetKey().
 */
int test_wc_AesCtrSetKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_COUNTER) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    Aes  aes;
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37
    };
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte badKey16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65
    };
    byte iv[] = "1234567890abcdef";
    byte* key;
    word32 keyLen;

#if defined(WOLFSSL_AES_128)
    key = key16;
    keyLen = (word32)sizeof(key16) / sizeof(byte);
#elif defined(WOLFSSL_AES_192)
    key = key24;
    keyLen = (word32)sizeof(key24) / sizeof(byte);
#else
    key = key32;
    keyLen = (word32)sizeof(key32) / sizeof(byte);
#endif

    XMEMSET(&aes, 0, sizeof(Aes));

    ExpectIntEQ(wc_AesInit(NULL, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    EXPECT_TEST(test_wc_AesCtrSetKey_BadArgs(&aes, key, keyLen, iv));

#ifdef WOLFSSL_AES_128
    EXPECT_TEST(test_wc_AesCtrSetKey_WithKey(&aes, key16,
        (word32)sizeof(key16) / sizeof(byte), iv, 0));
#else
    EXPECT_TEST(test_wc_AesCtrSetKey_WithKey(&aes, key16,
        (word32)sizeof(key16) / sizeof(byte), iv, BAD_FUNC_ARG));
#endif
#ifdef WOLFSSL_AES_192
    EXPECT_TEST(test_wc_AesCtrSetKey_WithKey(&aes, key24,
        (word32)sizeof(key24) / sizeof(byte), iv, 0));
#else
    EXPECT_TEST(test_wc_AesCtrSetKey_WithKey(&aes, key24,
        (word32)sizeof(key24) / sizeof(byte), iv, BAD_FUNC_ARG));
#endif
#ifdef WOLFSSL_AES_256
    EXPECT_TEST(test_wc_AesCtrSetKey_WithKey(&aes, key32,
        (word32)sizeof(key32) / sizeof(byte), iv, 0));
#else
    EXPECT_TEST(test_wc_AesCtrSetKey_WithKey(&aes, key32,
        (word32)sizeof(key32) / sizeof(byte), iv, BAD_FUNC_ARG));
#endif

    ExpectIntEQ(wc_AesCtrSetKey(&aes, badKey16,
        (word32)sizeof(badKey16) / sizeof(byte), iv, AES_ENCRYPTION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_AesFree(&aes);
#endif /* !NO_AES && WOLFSSL_AES_COUNTER &&       */
       /* (!HAVE_FIPS || FIPS_VERSION_GE(7,0)) && */
       /* !HAVE_SELFTEST && !WOLFSSL_AFALG &&     */
       /* !WOLFSSL_KCAPI */

    return EXPECT_RESULT();
} /* END test_wc_AesCtrSetKey */

#if !defined(NO_AES) && defined(WOLFSSL_AES_COUNTER)
/* Assembly code doing 8 iterations at a time. */
#define CTR_LEN     (15 * WC_AES_BLOCK_SIZE)

static int test_wc_AesCtrEncrypt_BadArgs(Aes* aes, byte* key,
    word32 keyLen, byte* iv)
{
    EXPECT_DECLS;
    byte    plain[WC_AES_BLOCK_SIZE];
    byte    cipher[WC_AES_BLOCK_SIZE];
    byte    decrypted[WC_AES_BLOCK_SIZE];

    XMEMSET(plain, 0, WC_AES_BLOCK_SIZE);
    XMEMSET(cipher, 0, WC_AES_BLOCK_SIZE);
    XMEMSET(decrypted, 0, WC_AES_BLOCK_SIZE);

#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    ExpectIntEQ(wc_AesCtrSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), 0);
#else
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), 0);
#endif
    ExpectIntEQ(wc_AesCtrEncrypt(NULL, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCtrEncrypt(aes, NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCtrEncrypt(NULL, cipher, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCtrEncrypt(NULL, NULL, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCtrEncrypt(aes, cipher, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCtrEncrypt(aes, NULL, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCtrEncrypt(NULL, cipher, plain, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    return EXPECT_RESULT();
}

static int test_wc_AesCtrEncrypt_WithKey(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* vector, byte* vector_enc, word32 vector_len)
{
    EXPECT_DECLS;
    byte    plain[WC_AES_BLOCK_SIZE * 2];
    byte    cipher[WC_AES_BLOCK_SIZE * 2];
    byte    decrypted[WC_AES_BLOCK_SIZE * 2];

    XMEMSET(plain, 0, WC_AES_BLOCK_SIZE * 2);
    XMEMSET(cipher, 0, WC_AES_BLOCK_SIZE * 2);
    XMEMSET(decrypted, 0, WC_AES_BLOCK_SIZE * 2);

#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    ExpectIntEQ(wc_AesCtrSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), 0);
#else
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), 0);
#endif
    ExpectIntEQ(wc_AesCtrEncrypt(aes, cipher, vector, vector_len), 0);
    ExpectBufEQ(cipher, vector_enc, vector_len);
    /* Decrypt with wc_AesCtrEncrypt() */
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    ExpectIntEQ(wc_AesCtrSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), 0);
#else
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), 0);
#endif
    ExpectIntEQ(wc_AesCtrEncrypt(aes, decrypted, cipher, vector_len), 0);
    ExpectBufEQ(decrypted, vector, vector_len);

    return EXPECT_RESULT();
}

static int test_wc_AesCtrEncrypt_Chunking(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* expected)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_AFALG) || defined(WOLFSSL_KCAPI)
    (void)aes;
    (void)key;
    (void)keyLen;
    (void)iv;
    (void)expected;
#else
    int sz;
    int cnt;
    WC_DECLARE_VAR(plain, byte, CTR_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, CTR_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_DECLARE_VAR(decrypted, byte, CTR_LEN, NULL);
#endif

    WC_ALLOC_VAR(plain, byte, CTR_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, CTR_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_ALLOC_VAR(decrypted, byte, CTR_LEN, NULL);
#endif

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#ifdef HAVE_AES_DECRYPT
    ExpectNotNull(decrypted);
#endif
#endif

    XMEMSET(plain, 0, CTR_LEN);
    XMEMSET(cipher, 0, CTR_LEN);
    XMEMSET(decrypted, 0, CTR_LEN);

#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_AesCtrSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);
#else
    ExpectIntEQ(wc_AesSetKey(aes, key, keyLen, NULL, AES_ENCRYPTION), 0);
#endif
    /* Test multiple blocks. */
    for (sz = 1; sz <= CTR_LEN; sz++) {
        XMEMSET(cipher, 0x00, CTR_LEN);
        ExpectIntEQ(wc_AesSetIV(aes, iv), 0);
        for (cnt = 0; cnt + sz <= CTR_LEN; cnt += sz) {
            ExpectIntEQ(wc_AesCtrEncrypt(aes, cipher + cnt, plain + cnt, sz),
                0);
        }
        if (cnt < CTR_LEN) {
            ExpectIntEQ(wc_AesCtrEncrypt(aes, cipher + cnt, plain + cnt,
                CTR_LEN - cnt), 0);
        }
        ExpectBufEQ(cipher, expected, CTR_LEN);
    }

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_FREE_VAR(decrypted, NULL);
#endif
#endif /* !WOLFSSL_AFALG && !WOLFSSL_KCAPI */
    return EXPECT_RESULT();
}

#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
static int test_wc_AesCtrEncrypt_SameBuffer(Aes* aes, byte* key,
    word32 keyLen, byte* iv, byte* expected)
{
    EXPECT_DECLS;
    WC_DECLARE_VAR(plain, byte, CTR_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, CTR_LEN, NULL);

    WC_ALLOC_VAR(plain, byte, CTR_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, CTR_LEN, NULL);

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#endif

    XMEMSET(plain, 0, CTR_LEN);

    /* Testing using same buffer for input and output. */
    ExpectIntEQ(wc_AesCtrSetKey(aes, key, keyLen, iv, AES_ENCRYPTION), 0);
    XMEMCPY(cipher, plain, CTR_LEN);
    ExpectIntEQ(wc_AesCtrEncrypt(aes, cipher, cipher, CTR_LEN), 0);
    ExpectBufEQ(cipher, expected, CTR_LEN);

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
    return EXPECT_RESULT();
}
#endif
#endif

/*******************************************************************************
 * AES-CTR counter overflow
 ******************************************************************************/

/*
 * Verify that AES-CTR counter carry-propagation works across byte boundaries
 * when the counter wraps around.  We encrypt three blocks starting from a
 * near-overflow IV (last four bytes = 0xFF,0xFF,0xFF,0xFE) in a single call,
 * then re-encrypt each block individually with the expected IV value for that
 * block position, and confirm the outputs match.
 *
 *  block 0 IV: ...0xFF,0xFF,0xFF,0xFE
 *  block 1 IV: ...0xFF,0xFF,0xFF,0xFF
 *  block 2 IV: ...0x01,0x00,0x00,0x00,0x00  (carry propagated through four FFs)
 */
int test_wc_AesCtrCounterOverflow(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_COUNTER) && \
    defined(WOLFSSL_AES_128) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    Aes enc;
    /* IV with last four bytes = 0xFF,0xFF,0xFF,0xFE  (one before two-step
     * overflow: 0xFE->0xFF is a normal increment; 0xFF->0x00 carries through
     * all four bytes into byte[11]). */
    static const byte iv_start[WC_AES_BLOCK_SIZE] = {
        0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00, 0xFF,0xFF,0xFF,0xFE
    };
    /* Expected IV for block 1: last byte incremented 0xFE->0xFF */
    static const byte iv_b1[WC_AES_BLOCK_SIZE] = {
        0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00, 0xFF,0xFF,0xFF,0xFF
    };
    /* Expected IV for block 2: carry propagates all four 0xFF bytes ->
     * byte[11] increments 0x00->0x01, bytes[12..15] all become 0x00. */
    static const byte iv_b2[WC_AES_BLOCK_SIZE] = {
        0x00,0x00,0x00,0x00, 0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x01, 0x00,0x00,0x00,0x00
    };
    static const byte key[16] = {
        0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c
    };
    /* Three blocks of all-zero plaintext - simplifies comparison. */
    static const byte plain[3 * WC_AES_BLOCK_SIZE] = { 0 };

    byte cipher_combined[3 * WC_AES_BLOCK_SIZE];
    byte cipher_b0[WC_AES_BLOCK_SIZE];
    byte cipher_b1[WC_AES_BLOCK_SIZE];
    byte cipher_b2[WC_AES_BLOCK_SIZE];
    byte decrypted[3 * WC_AES_BLOCK_SIZE];

    XMEMSET(&enc, 0, sizeof(enc));
    ExpectIntEQ(wc_AesInit(&enc, NULL, INVALID_DEVID), 0);

    /* Encrypt three blocks in one call, spanning the carry-propagation
     * boundary. */
    ExpectIntEQ(wc_AesCtrSetKey(&enc, key, sizeof(key), iv_start,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&enc, cipher_combined, plain,
        sizeof(plain)), 0);

    /* Block 0: starts at iv_start. */
    ExpectIntEQ(wc_AesCtrSetKey(&enc, key, sizeof(key), iv_start,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&enc, cipher_b0, plain,
        WC_AES_BLOCK_SIZE), 0);

    /* Block 1: counter incremented once (0xFFFFFFFE -> 0xFFFFFFFF). */
    ExpectIntEQ(wc_AesCtrSetKey(&enc, key, sizeof(key), iv_b1,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&enc, cipher_b1, plain + WC_AES_BLOCK_SIZE,
        WC_AES_BLOCK_SIZE), 0);

    /* Block 2: counter wrapped (0xFFFFFFFF -> 0x00000000 with carry into
     * the next byte group). */
    ExpectIntEQ(wc_AesCtrSetKey(&enc, key, sizeof(key), iv_b2,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&enc, cipher_b2,
        plain + 2 * WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE), 0);

    /* Combined output must match per-block results. */
    ExpectBufEQ(cipher_combined, cipher_b0, WC_AES_BLOCK_SIZE);
    ExpectBufEQ(cipher_combined + WC_AES_BLOCK_SIZE, cipher_b1,
        WC_AES_BLOCK_SIZE);
    ExpectBufEQ(cipher_combined + 2 * WC_AES_BLOCK_SIZE, cipher_b2,
        WC_AES_BLOCK_SIZE);

    /* Blocks 1 and 2 must differ - different counter values produce different
     * key-stream blocks. */
    ExpectIntNE(XMEMCMP(cipher_b1, cipher_b2, WC_AES_BLOCK_SIZE), 0);

    /* Decrypt round-trip. */
    ExpectIntEQ(wc_AesCtrSetKey(&enc, key, sizeof(key), iv_start,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&enc, decrypted, cipher_combined,
        sizeof(cipher_combined)), 0);
    ExpectBufEQ(decrypted, plain, sizeof(plain));

    wc_AesFree(&enc);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_AesCtrEncrypt
 * Decrypt is an encrypt.
 */
int test_wc_AesCtrEncryptDecrypt(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_COUNTER)
    Aes aes;
    byte vector[] = { /* Now is the time for all w/o trailing 0 */
        0x4e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20,0x61,0x6c,0x6c,0x20
    };
#if defined(WOLFSSL_AES_128)
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte vector_enc16[] = {
        0x08, 0x75, 0x28, 0xdd, 0xf4, 0x84, 0xb1, 0x05,
        0x5d, 0xeb, 0xbe, 0x75, 0x1e, 0xb5, 0x2b, 0x8a,
        0x39, 0x70, 0x64, 0x06, 0x98, 0xa1, 0x82, 0x35,
    };
#endif
#if defined(WOLFSSL_AES_192)
    byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte vector_enc24[] = {
        0x35, 0xb1, 0x24, 0x8c, 0xe1, 0x57, 0xc6, 0xaa,
        0x00, 0xb1, 0x44, 0x6c, 0x49, 0xfb, 0x07, 0x48,
        0xd2, 0xa7, 0x1e, 0x81, 0xcf, 0xa0, 0x72, 0x54,
    };
#endif
#if defined(WOLFSSL_AES_256)
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte vector_enc32[] = {
        0x56, 0x35, 0x3f, 0xdd, 0xde, 0xa6, 0x15, 0x87,
        0x57, 0xdc, 0x34, 0x62, 0x9a, 0x68, 0x96, 0x51,
        0x14, 0xeb, 0xfa, 0xba, 0x30, 0x8e, 0xfb, 0x8a,
    };
#endif
#if defined(WOLFSSL_AES_128)
    byte expected16[CTR_LEN] = {
        0x46, 0x1a, 0x5f, 0xfd, 0x9d, 0xf7, 0x91, 0x71,
        0x35, 0x8e, 0x9e, 0x01, 0x77, 0xd8, 0x4e, 0xaa,
        0x5f, 0x1f, 0x16, 0x26, 0xf9, 0xcd, 0xee, 0x15,
        0xce, 0x4d, 0x4d, 0x3d, 0x17, 0x56, 0xa1, 0x48,
        0x36, 0x0b, 0x0e, 0x8b, 0x3d, 0x3b, 0x70, 0x02,
        0x2e, 0xd1, 0x0b, 0x61, 0x51, 0x05, 0xd6, 0x2b,
        0x4b, 0xb9, 0xaf, 0x26, 0x27, 0xed, 0x41, 0x50,
        0x08, 0xaf, 0xdd, 0xbf, 0x5b, 0x12, 0x4b, 0xb2,
        0x80, 0xd5, 0xba, 0x31, 0x31, 0x70, 0xfa, 0xfd,
        0x15, 0x19, 0x1e, 0x35, 0xc9, 0x10, 0x96, 0x6c,
        0xe4, 0x38, 0x61, 0xd8, 0x95, 0x30, 0x4d, 0xca,
        0xd8, 0x68, 0xc9, 0xdc, 0x6f, 0x8b, 0x86, 0x26,
        0x11, 0xee, 0x2d, 0x01, 0xd3, 0x0e, 0x35, 0xa2,
        0x4b, 0x26, 0x22, 0x8c, 0xd0, 0x4e, 0xda, 0x5d,
        0x49, 0x1e, 0x6d, 0xfa, 0x33, 0xcb, 0xa0, 0x0f,
        0x86, 0x8f, 0x83, 0xff, 0x3d, 0xbe, 0x6e, 0xfa,
        0xd2, 0x2b, 0x3e, 0x70, 0x21, 0x1c, 0xe8, 0x7b,
        0xe4, 0x01, 0x2c, 0xd0, 0x82, 0xe2, 0x7a, 0x4a,
        0xcf, 0x67, 0x82, 0x1c, 0x80, 0x79, 0x85, 0x5e,
        0xe5, 0xf9, 0x3a, 0x0d, 0x1a, 0xa7, 0x89, 0x29,
        0xee, 0xe7, 0x2b, 0xd6, 0x29, 0xac, 0xfa, 0xca,
        0xc8, 0xcb, 0x4e, 0x6c, 0x1f, 0x30, 0x5e, 0x95,
        0xa5, 0xa2, 0x17, 0xe2, 0x93, 0xd3, 0xe6, 0xbe,
        0x91, 0x37, 0x84, 0x01, 0xdb, 0x44, 0x4c, 0x60,
        0x1c, 0x2c, 0x64, 0x7d, 0xb7, 0x73, 0x12, 0x11,
        0xc2, 0x6a, 0xfd, 0xac, 0x6d, 0x85, 0xd8, 0xeb,
        0x0e, 0x70, 0xd3, 0x82, 0x93, 0x65, 0xff, 0x18,
        0x4e, 0x22, 0x07, 0x8a, 0xf6, 0xfd, 0x36, 0x9d,
        0x5c, 0x15, 0x1c, 0x84, 0x69, 0x13, 0x68, 0x78,
        0xf1, 0x04, 0x02, 0x66, 0xec, 0x37, 0xcc, 0x0d,
    };
#elif defined(WOLFSSL_AES_192)
    byte expected24[CTR_LEN] = {
        0x7b, 0xde, 0x53, 0xac, 0x88, 0x24, 0xe6, 0xde,
        0x68, 0xd4, 0x64, 0x18, 0x20, 0x96, 0x62, 0x68,
        0xb4, 0xc8, 0x6c, 0xa1, 0xae, 0xcc, 0x1e, 0x74,
        0x2a, 0xd6, 0x69, 0x5c, 0x71, 0x76, 0x92, 0x5b,
        0xd8, 0x61, 0xfa, 0x70, 0x8c, 0x80, 0x3e, 0xfc,
        0xdc, 0xd8, 0xbb, 0x31, 0x22, 0x47, 0x78, 0x02,
        0x5b, 0xa2, 0xb5, 0xb1, 0x41, 0x88, 0xc4, 0x84,
        0x82, 0xd7, 0x20, 0x11, 0xdc, 0x58, 0xea, 0xf9,
        0x2c, 0x43, 0x50, 0xc2, 0x33, 0x15, 0x58, 0x14,
        0xd0, 0xf3, 0xe5, 0xe1, 0x17, 0x86, 0x4b, 0xfb,
        0xdd, 0x83, 0xa3, 0xdd, 0x3a, 0xcc, 0x82, 0x05,
        0xb9, 0xf2, 0xfd, 0x8d, 0x3c, 0x08, 0x5f, 0xd9,
        0x79, 0x2d, 0xa3, 0xa0, 0xeb, 0xa3, 0xa2, 0xfe,
        0x7b, 0x2b, 0xf9, 0x5d, 0x32, 0x52, 0xeb, 0xee,
        0xe1, 0x68, 0xff, 0xe7, 0xb3, 0x0c, 0x08, 0x74,
        0x8d, 0x3b, 0xa9, 0x17, 0x4c, 0x2a, 0xc7, 0x97,
        0x99, 0xb7, 0xaf, 0x86, 0x17, 0xf9, 0xe4, 0x2c,
        0x5a, 0x4d, 0x6d, 0x7f, 0xfe, 0xb8, 0xaa, 0x9b,
        0xf8, 0xb6, 0xcb, 0x6f, 0x2f, 0xa4, 0x57, 0x61,
        0x88, 0x6c, 0x94, 0xaa, 0xf7, 0x97, 0xcf, 0xcd,
        0x19, 0x29, 0x9e, 0xf3, 0x30, 0xb8, 0xaa, 0x56,
        0x49, 0xcb, 0xf0, 0x56, 0xdd, 0xac, 0x4b, 0x41,
        0x00, 0xb3, 0x19, 0xdd, 0xef, 0x69, 0xd0, 0x9c,
        0xd1, 0x67, 0x48, 0x62, 0x9f, 0x56, 0x21, 0x2d,
        0x05, 0xb3, 0x4d, 0x0b, 0xac, 0xb6, 0x63, 0xf4,
        0x44, 0xfc, 0x43, 0xc0, 0xa9, 0x8c, 0x37, 0xd6,
        0xc3, 0x8c, 0xa4, 0x42, 0x68, 0x08, 0x2c, 0x1e,
        0xe7, 0xcc, 0xe4, 0x1f, 0x82, 0x9a, 0xe0, 0xfb,
        0x18, 0x84, 0x55, 0xaf, 0x02, 0xcc, 0x55, 0x13,
        0x7e, 0xc7, 0x05, 0xb8, 0xb9, 0x5e, 0x90, 0xc3,
    };
#else
    byte expected32[CTR_LEN] = {
        0x18, 0x5a, 0x48, 0xfd, 0xb7, 0xd5, 0x35, 0xf3,
        0x3f, 0xb9, 0x14, 0x16, 0xf3, 0x05, 0xf3, 0x71,
        0x72, 0x84, 0x88, 0x9a, 0x51, 0xe2, 0x97, 0xaa,
        0x65, 0xc1, 0x3c, 0x0b, 0x1e, 0x9f, 0x29, 0xb8,
        0xf4, 0xc8, 0x16, 0x9c, 0x47, 0x42, 0x0a, 0x9e,
        0xae, 0xf0, 0x75, 0x9b, 0x54, 0xdd, 0x8a, 0xa4,
        0x28, 0x97, 0xc1, 0x5a, 0xbb, 0x08, 0x52, 0x73,
        0xf7, 0x67, 0xa4, 0xb8, 0xc9, 0x37, 0x8d, 0x9e,
        0x23, 0x27, 0x68, 0xca, 0x2b, 0xb5, 0xd0, 0x1c,
        0x11, 0xe2, 0x2e, 0x7e, 0x17, 0x6b, 0x38, 0x99,
        0x82, 0x0c, 0x65, 0xed, 0x33, 0xd8, 0xa4, 0x47,
        0x43, 0x9c, 0x16, 0xa6, 0xab, 0x5d, 0x39, 0xad,
        0x88, 0x6a, 0x50, 0x86, 0xd4, 0x95, 0x1b, 0x91,
        0xb3, 0x91, 0x7d, 0x06, 0xe0, 0xfc, 0x5e, 0xd1,
        0xaf, 0x4c, 0xb3, 0xdb, 0x01, 0x01, 0xc9, 0x09,
        0xf1, 0x7b, 0x2b, 0x87, 0xe4, 0xcd, 0x93, 0x22,
        0x07, 0xdc, 0x35, 0x46, 0x8a, 0x1d, 0xf5, 0xe4,
        0x23, 0x01, 0x67, 0x00, 0x66, 0x7b, 0xd6, 0x56,
        0x0d, 0x57, 0x4f, 0x6f, 0x45, 0x82, 0x91, 0x58,
        0x81, 0x37, 0xcc, 0xb4, 0xa4, 0xa3, 0x3c, 0x57,
        0x42, 0x05, 0x95, 0xa3, 0x04, 0x1f, 0xfd, 0x32,
        0xb7, 0xc8, 0xbb, 0x14, 0xe7, 0xf1, 0xc1, 0x1f,
        0xe9, 0x33, 0x6a, 0xb0, 0x10, 0x0d, 0xfb, 0x91,
        0x88, 0xca, 0x20, 0x29, 0xeb, 0xcd, 0x9c, 0x71,
        0x07, 0xfd, 0x3f, 0x6b, 0x1f, 0xb3, 0x76, 0xb7,
        0x6b, 0xa1, 0xad, 0xbe, 0xd3, 0x45, 0xb5, 0xe9,
        0x04, 0x9a, 0xfd, 0x6a, 0x85, 0xa2, 0xbc, 0x4e,
        0xca, 0xdb, 0x84, 0xbc, 0x0e, 0x0c, 0x96, 0x65,
        0xc9, 0x95, 0x2b, 0xcb, 0x98, 0x8c, 0xd2, 0x78,
        0x85, 0x7e, 0x1a, 0xa2, 0x6a, 0x73, 0x90, 0x80,
    };
#endif
    byte    iv[]   = "1234567890abcdef";
    byte* key;
    word32 keyLen;
    byte* expected;

#if defined(WOLFSSL_AES_128)
    key = key16;
    keyLen = (word32)sizeof(key16) / sizeof(byte);
    expected = expected16;
#elif defined(WOLFSSL_AES_192)
    key = key24;
    keyLen = (word32)sizeof(key24) / sizeof(byte);
    expected = expected24;
#else
    key = key32;
    keyLen = (word32)sizeof(key32) / sizeof(byte);
    expected = expected32;
#endif

    /* Init stack variables. */
    XMEMSET(&aes, 0, sizeof(Aes));

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    EXPECT_TEST(test_wc_AesCtrEncrypt_BadArgs(&aes, key, keyLen, iv));

#ifdef WOLFSSL_AES_128
    EXPECT_TEST(test_wc_AesCtrEncrypt_WithKey(&aes, key16,
        (word32)sizeof(key16) / sizeof(byte), iv, vector, vector_enc16,
        (word32)sizeof(vector) / sizeof(byte)));
#endif
#ifdef WOLFSSL_AES_192
    EXPECT_TEST(test_wc_AesCtrEncrypt_WithKey(&aes, key24,
        (word32)sizeof(key24) / sizeof(byte), iv, vector, vector_enc24,
        (word32)sizeof(vector) / sizeof(byte)));
#endif
#ifdef WOLFSSL_AES_256
    EXPECT_TEST(test_wc_AesCtrEncrypt_WithKey(&aes, key32,
        (word32)sizeof(key32) / sizeof(byte), iv, vector, vector_enc32,
        (word32)sizeof(vector) / sizeof(byte)));
#endif

    EXPECT_TEST(test_wc_AesCtrEncrypt_Chunking(&aes, key, keyLen, iv,
        expected));
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    EXPECT_TEST(test_wc_AesCtrEncrypt_SameBuffer(&aes, key, keyLen, iv,
        expected));
#endif

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCtrEncryptDecrypt */

/*******************************************************************************
 * AES-CTR unaligned buffers
 ******************************************************************************/

/*
 * Verify that wc_AesCtrEncrypt produces correct results when the input and
 * output buffers are byte-offset (unaligned).  Tests offsets 1, 2, and 3.
 * A 35-byte plaintext is used to exercise both the full-block path and the
 * partial-block leftover (35 = 2*16 + 3).
 */
int test_wc_AesCtrEncryptDecrypt_UnalignedBuffers(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_COUNTER) && \
    defined(WOLFSSL_AES_128) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    Aes aes;
    static const byte key[AES_128_KEY_SIZE] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    static const byte iv[AES_IV_SIZE] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
    };
    /* 35 bytes: two full blocks + 3-byte tail */
    static const byte plain[35] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
        0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
        0x30, 0xc8, 0x1c
    };
    byte ref_ct[sizeof(plain)];
    byte in_buf[sizeof(plain) + 3];
    byte out_buf[sizeof(plain) + 3];
    int off;

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    /* Reference ciphertext with naturally-aligned buffers */
    ExpectIntEQ(wc_AesCtrSetKey(&aes, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, ref_ct, plain, sizeof(plain)), 0);

    /* Encrypt with byte offsets 1, 2, 3 on both in and out */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMCPY(in_buf + off, plain, sizeof(plain));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        ExpectIntEQ(wc_AesCtrSetKey(&aes, key, sizeof(key), iv,
            AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesCtrEncrypt(&aes, out_buf + off, in_buf + off,
            sizeof(plain)), 0);
        ExpectBufEQ(out_buf + off, ref_ct, sizeof(plain));
    }

    /* Decrypt (CTR is symmetric: encrypt again to recover plaintext) */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMCPY(in_buf + off, ref_ct, sizeof(plain));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        ExpectIntEQ(wc_AesCtrSetKey(&aes, key, sizeof(key), iv,
            AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesCtrEncrypt(&aes, out_buf + off, in_buf + off,
            sizeof(plain)), 0);
        ExpectBufEQ(out_buf + off, plain, sizeof(plain));
    }

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCtrEncryptDecrypt_UnalignedBuffers */

/*
 * Cross-cipher test: CTR mode generates a keystream by ECB-encrypting the
 * counter block.  The counter starts at the IV value and increments as a
 * 128-bit big-endian integer after each block.
 * KS[i] = ECB_Encrypt(K, counter[i]);  C[i] = P[i] XOR KS[i]
 *
 * This test verifies that relationship: encrypt with CTR, then independently
 * compute the same ciphertext using ECB + counter increment, and compare.
 */
int test_wc_AesCtr_CrossCipher(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_COUNTER) && defined(HAVE_AES_ECB) && \
    defined(WOLFSSL_AES_128) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    Aes aes;
    /* NIST SP 800-38A F.5.1 (first two plaintext blocks, CTR) */
    static const byte key[AES_128_KEY_SIZE] = {
        0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c
    };
    static const byte iv[WC_AES_BLOCK_SIZE] = {
        0xf0,0xf1,0xf2,0xf3, 0xf4,0xf5,0xf6,0xf7,
        0xf8,0xf9,0xfa,0xfb, 0xfc,0xfd,0xfe,0xff
    };
    static const byte plain[2 * WC_AES_BLOCK_SIZE] = {
        0x6b,0xc1,0xbe,0xe2, 0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11, 0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57, 0x1e,0x03,0xac,0x9c,
        0x9e,0xb7,0x6f,0xac, 0x45,0xaf,0x8e,0x51
    };
    byte ctr_ct[sizeof(plain)];
    byte ecb_ct[sizeof(plain)];
    byte counter[WC_AES_BLOCK_SIZE];
    byte ks[WC_AES_BLOCK_SIZE];
    int  i, j;

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    /* CTR ciphertext via the API */
    ExpectIntEQ(wc_AesCtrSetKey(&aes, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, ctr_ct, plain, sizeof(plain)), 0);

    /* Manually compute CTR via ECB + big-endian counter increment */
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION), 0);
    XMEMCPY(counter, iv, WC_AES_BLOCK_SIZE);

    for (i = 0; i < 2; i++) {
        /* KS[i] = ECB_E(K, counter[i]) */
        ExpectIntEQ(wc_AesEcbEncrypt(&aes, ks, counter, WC_AES_BLOCK_SIZE), 0);
        if (EXPECT_SUCCESS()) {
            /* C[i] = P[i] XOR KS[i] */
            for (j = 0; j < WC_AES_BLOCK_SIZE; j++)
                ecb_ct[i * WC_AES_BLOCK_SIZE + j] =
                    plain[i * WC_AES_BLOCK_SIZE + j] ^ ks[j];
            /* Increment 128-bit counter big-endian (carry from last byte
             * upward) */
            for (j = WC_AES_BLOCK_SIZE - 1; j >= 0 && (++counter[j]) == 0; j--)
                ;
        }
    }

    /* CTR ciphertext must equal the manually computed ECB+counter ciphertext */
    ExpectBufEQ(ctr_ct, ecb_ct, sizeof(plain));

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCtr_CrossCipher */

/*******************************************************************************
 * AES-GCM
 ******************************************************************************/

/*
 * test function for wc_AesGcmSetKey()
 */
int test_wc_AesGcmSetKey(void)
{
    EXPECT_DECLS;
#if  !defined(NO_AES) && defined(HAVE_AESGCM)
    Aes aes;
#ifdef WOLFSSL_AES_128
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
#endif
#ifdef WOLFSSL_AES_192
    byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37
    };
#endif
#ifdef WOLFSSL_AES_256
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
#endif
    byte badKey16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65
    };
    byte badKey24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36
    };
    byte badKey32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x37, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65
    };
    byte* key;
    word32 keyLen;

#ifdef WOLFSSL_AES_128
    key = key16;
    keyLen = sizeof(key16)/sizeof(byte);
#elif defined(WOLFSSL_AES_192)
    key = key24;
    keyLen = sizeof(key24)/sizeof(byte);
#else
    key = key32;
    keyLen = sizeof(key32)/sizeof(byte);
#endif

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

#ifdef WOLFSSL_AES_128
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key16, sizeof(key16)/sizeof(byte)), 0);
#endif
#ifdef WOLFSSL_AES_192
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key24, sizeof(key24)/sizeof(byte)), 0);
#endif
#ifdef WOLFSSL_AES_256
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key32, sizeof(key32)/sizeof(byte)), 0);
#endif

    /* Pass in bad args. */
    ExpectIntEQ(wc_AesGcmSetKey(NULL, NULL, keyLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSetKey(NULL, key, keyLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if (!defined(HAVE_FIPS) || !defined(HAVE_FIPS_VERSION) || \
        (HAVE_FIPS_VERSION > 6)) && !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_AesGcmSetKey(&aes, NULL, keyLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    ExpectIntEQ(wc_AesGcmSetKey(&aes, badKey16, sizeof(badKey16)/sizeof(byte)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSetKey(&aes, badKey24, sizeof(badKey24)/sizeof(byte)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSetKey(&aes, badKey32, sizeof(badKey32)/sizeof(byte)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesGcmSetKey */

int test_wc_AesGcmEncryptDecrypt_Sizes(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_256) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_KCAPI)
    #define GCM_LEN     (WC_AES_BLOCK_SIZE * 16)
    byte expTagShort[WC_AES_BLOCK_SIZE][WC_AES_BLOCK_SIZE] = {
        {
            0x41, 0x5d, 0x72, 0x1e, 0xe0, 0x17, 0x7c, 0xe2,
            0x33, 0xfb, 0x0e, 0xab, 0x5a, 0x08, 0x4c, 0xb0,
        },
        {
            0x26, 0xe8, 0xc0, 0x9f, 0xbc, 0x70, 0x1d, 0x7e,
            0x22, 0x43, 0x26, 0x1b, 0x21, 0x9d, 0x2c, 0x5b,
        },
        {
            0x94, 0x8f, 0x24, 0xeb, 0xd1, 0x5b, 0x3d, 0x2a,
            0x31, 0xf2, 0xe4, 0xf9, 0x07, 0xc8, 0xe7, 0x63,
        },
        {
            0x62, 0xa9, 0x79, 0x97, 0x6c, 0x93, 0x77, 0x52,
            0x2f, 0xbf, 0x51, 0xb2, 0xc2, 0xf7, 0xe5, 0xf4,
        },
        {
            0xa5, 0x44, 0xfd, 0x3c, 0x16, 0x2a, 0x05, 0x7a,
            0x52, 0xe1, 0xed, 0x13, 0x49, 0x81, 0x93, 0x7a,
        },
        {
            0xe5, 0x3b, 0xd4, 0xc9, 0x9f, 0x9e, 0xf0, 0x55,
            0xcd, 0x80, 0xb7, 0x42, 0xa4, 0xaf, 0x33, 0x88,
        },
        {
            0x65, 0xa8, 0xc9, 0xa7, 0x8b, 0xdb, 0x80, 0xfe,
            0x40, 0xfe, 0xb6, 0xe4, 0x00, 0xf9, 0x23, 0x72,
        },
        {
            0xe0, 0x1e, 0xec, 0x38, 0x45, 0xf0, 0x9c, 0x82,
            0x72, 0xac, 0x2f, 0xec, 0x3b, 0x2b, 0xfe, 0x75,
        },
        {
            0xea, 0xb4, 0x5b, 0x4d, 0x76, 0x98, 0xc8, 0x34,
            0x07, 0x1d, 0x7b, 0xaf, 0x36, 0xfa, 0x72, 0x9b,
        },
        {
            0xcf, 0x2b, 0x12, 0x7a, 0x5a, 0x5a, 0x73, 0x73,
            0xb5, 0xb6, 0xb6, 0xb0, 0x42, 0xa5, 0xc0, 0x23,
        },
        {
            0xc1, 0x14, 0x52, 0xd0, 0xd0, 0x1d, 0xca, 0xce,
            0x2e, 0x4c, 0xd8, 0x94, 0x62, 0x92, 0xf6, 0x9c,
        },
        {
            0x5b, 0xd9, 0xa6, 0x8c, 0x34, 0x0e, 0x81, 0xaf,
            0x09, 0xc3, 0x44, 0x74, 0x35, 0xce, 0x89, 0x92,
        },
        {
            0xdc, 0x9f, 0xd0, 0xd5, 0xaa, 0x38, 0xe2, 0xce,
            0x75, 0x88, 0x64, 0xee, 0x7a, 0x5d, 0x44, 0xa4,
        },
        {
            0xc3, 0x35, 0xfe, 0xa9, 0x9d, 0x3d, 0x75, 0xb7,
            0xba, 0xdd, 0x9e, 0xa5, 0x5d, 0xd3, 0x65, 0x80,
        },
        {
            0x1d, 0x1a, 0x04, 0x99, 0xb5, 0x8b, 0xe8, 0xec,
            0x81, 0xd1, 0xde, 0xd3, 0x3a, 0x09, 0xb4, 0x9f,
        },
        {
            0xb8, 0x14, 0x0a, 0xc3, 0x8b, 0x88, 0x87, 0xa1,
            0xdf, 0xfa, 0x6d, 0x15, 0x70, 0xde, 0xff, 0x3b,
        },
    };
    byte expected[GCM_LEN] = {
        0x9a, 0x10, 0xb2, 0x60, 0x38, 0x65, 0x46, 0x81,
        0xc0, 0xa7, 0x0d, 0x3f, 0x5b, 0x4f, 0x27,
    };
    byte expTagLong[][WC_AES_BLOCK_SIZE] = {
        {
            0xdd, 0x1c, 0x3d, 0x12, 0xa4, 0x16, 0xa5, 0xf7,
            0x67, 0xc5, 0x58, 0xb8, 0xda, 0x22, 0x6c, 0x22,
        },
        {
            0xbe, 0x5e, 0x04, 0x61, 0xae, 0x36, 0x61, 0xfb,
            0x86, 0x66, 0xda, 0x62, 0xaa, 0x36, 0x7e, 0x22,
        },
        {
            0x18, 0xc3, 0xf5, 0xcf, 0x76, 0x24, 0xd4, 0x5c,
            0xbb, 0xeb, 0xb3, 0x0a, 0x7a, 0x53, 0x64, 0x9b,
        },
        {
            0xe0, 0xaa, 0xe9, 0x10, 0x41, 0x16, 0x72, 0x1b,
            0x16, 0xd6, 0xd9, 0xcd, 0x2f, 0xe4, 0xd2, 0xe8,
        },
        {
            0xfa, 0xdc, 0x28, 0x4a, 0x65, 0x96, 0xe0, 0x73,
            0xfb, 0xcd, 0x2b, 0x35, 0xa0, 0x68, 0xde, 0x60,
        },
    };
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    Aes aes;
    byte tag[WC_AES_BLOCK_SIZE];
    byte iv[] = "1234567890a";
    word32 ivLen = (word32)sizeof(iv)/sizeof(byte);
    int sz;
    int i;
    WC_DECLARE_VAR(plain, byte, GCM_LEN, NULL);
    /* enlarged size is to accommodate devcrypto build which assumes
     * space in buffer to append auth tag */
    WC_DECLARE_VAR(cipher, byte, GCM_LEN+WC_AES_BLOCK_SIZE, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_DECLARE_VAR(decrypted, byte, GCM_LEN, NULL);
#endif

    WC_ALLOC_VAR(plain, byte, GCM_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, GCM_LEN+WC_AES_BLOCK_SIZE, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_ALLOC_VAR(decrypted, byte, GCM_LEN, NULL);
#endif

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#ifdef HAVE_AES_DECRYPT
    ExpectNotNull(decrypted);
#endif
#endif

    XMEMSET(&aes, 0, sizeof(Aes));
    XMEMSET(plain, 0xa5, GCM_LEN);

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    ExpectIntEQ(wc_AesGcmSetKey(&aes, key32, sizeof(key32)/sizeof(byte)), 0);
    for (sz = 0; sz < WC_AES_BLOCK_SIZE; sz++) {
        XMEMSET(cipher, 0, GCM_LEN + WC_AES_BLOCK_SIZE);
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, cipher, plain, sz, iv, ivLen, tag,
            sizeof(tag), NULL, 0), 0);
        ExpectBufEQ(cipher, expected, sz);
        ExpectBufEQ(tag, expTagShort[sz], WC_AES_BLOCK_SIZE);

#ifdef HAVE_AES_DECRYPT
        XMEMSET(decrypted, 0xff, GCM_LEN);
        ExpectIntEQ(wc_AesGcmDecrypt(&aes, decrypted, cipher, sz, iv, ivLen,
            tag, sizeof(tag), NULL, 0), 0);
        ExpectBufEQ(decrypted, plain, sz);
#endif
    }

    i = 0;
    for (sz = WC_AES_BLOCK_SIZE; sz <= GCM_LEN; sz *= 2) {
        XMEMSET(cipher, 0, GCM_LEN + WC_AES_BLOCK_SIZE);
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, cipher, plain, sz, iv, ivLen, tag,
            sizeof(tag), NULL, 0), 0);
        ExpectBufEQ(tag, expTagLong[i], WC_AES_BLOCK_SIZE);
        i++;

#ifdef HAVE_AES_DECRYPT
        XMEMSET(decrypted, 0xff, GCM_LEN);
        ExpectIntEQ(wc_AesGcmDecrypt(&aes, decrypted, cipher, sz, iv, ivLen,
            tag, sizeof(tag), NULL, 0), 0);
        ExpectBufEQ(decrypted, plain, sz);
#endif
    }

    wc_AesFree(&aes);
    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_FREE_VAR(decrypted, NULL);
#endif
#endif
    return EXPECT_RESULT();
}

/*
 * test function for wc_AesGcmEncrypt and wc_AesGcmDecrypt
 */
int test_wc_AesGcmEncryptDecrypt(void)
{
    EXPECT_DECLS;
    /* WOLFSSL_AFALG requires 12 byte IV */
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_256) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_DEVCRYPTO_AES)
    Aes  aes;
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte vector[] = { /* Now is the time for all w/o trailing 0 */
        0x4e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20,0x61,0x6c,0x6c,0x20
    };
    const byte a[] = {
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xab, 0xad, 0xda, 0xd2
    };
    byte iv[] = "1234567890a";
    byte longIV[] = "1234567890abcdefghij";
    byte enc[sizeof(vector)];
    byte resultT[WC_AES_BLOCK_SIZE];
    byte dec[sizeof(vector)];

    /* Init stack variables. */
    XMEMSET(&aes, 0, sizeof(Aes));
    XMEMSET(enc, 0, sizeof(vector));
    XMEMSET(dec, 0, sizeof(vector));
    XMEMSET(resultT, 0, WC_AES_BLOCK_SIZE);

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    ExpectIntEQ(wc_AesGcmSetKey(&aes, key32, sizeof(key32)/sizeof(byte)), 0);
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, enc, vector, sizeof(vector), iv,
        sizeof(iv)/sizeof(byte), resultT, sizeof(resultT), a, sizeof(a)), 0);
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, dec, enc, sizeof(vector), iv,
        sizeof(iv)/sizeof(byte), resultT, sizeof(resultT), a, sizeof(a)), 0);
    ExpectIntEQ(XMEMCMP(vector, dec, sizeof(vector)), 0);

    /* Test bad args for wc_AesGcmEncrypt and wc_AesGcmDecrypt */
    ExpectIntEQ(wc_AesGcmEncrypt(NULL, enc, vector, sizeof(vector), iv,
        sizeof(iv)/sizeof(byte), resultT, sizeof(resultT), a, sizeof(a)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, enc, vector, sizeof(vector), iv,
        sizeof(iv)/sizeof(byte), resultT, sizeof(resultT) + 1, a, sizeof(a)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0) || FIPS_VERSION3_EQ(5,2,4)
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, enc, vector, sizeof(vector), iv,
        sizeof(iv)/sizeof(byte), resultT, WOLFSSL_MIN_AUTH_TAG_SZ - 1, a,
        sizeof(a)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

#if (defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION) && \
        (HAVE_FIPS_VERSION == 2)) || defined(HAVE_SELFTEST) || \
        defined(WOLFSSL_AES_GCM_FIXED_IV_AAD)
        /* FIPS does not check the lower bound of ivSz */
#else
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, enc, vector, sizeof(vector), iv, 0,
            resultT, sizeof(resultT), a, sizeof(a)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    /* This case is now considered good. Long IVs are now allowed.
     * Except for the original FIPS release, it still has an upper
     * bound on the IV length. */
#if (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2))) && \
    !defined(WOLFSSL_AES_GCM_FIXED_IV_AAD) && \
    !defined(WC_TEST_AES_GCM_ENCRYPT_NO_NONSTD_IV)
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, enc, vector, sizeof(vector), longIV,
        sizeof(longIV)/sizeof(byte), resultT, sizeof(resultT), a, sizeof(a)),
        0);
#else
    (void)longIV;
#endif /* Old FIPS */
    /* END wc_AesGcmEncrypt */

#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesGcmDecrypt(NULL, dec, enc, sizeof(enc)/sizeof(byte), iv,
        sizeof(iv)/sizeof(byte), resultT, sizeof(resultT), a, sizeof(a)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, NULL, enc, sizeof(enc)/sizeof(byte), iv,
        sizeof(iv)/sizeof(byte), resultT, sizeof(resultT), a, sizeof(a)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, dec, NULL, sizeof(enc)/sizeof(byte), iv,
        sizeof(iv)/sizeof(byte), resultT, sizeof(resultT), a, sizeof(a)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, dec, enc, sizeof(enc)/sizeof(byte), NULL,
        sizeof(iv)/sizeof(byte), resultT, sizeof(resultT), a, sizeof(a)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, dec, enc, sizeof(enc)/sizeof(byte), iv,
        sizeof(iv)/sizeof(byte), NULL, sizeof(resultT), a, sizeof(a)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #if (defined(HAVE_FIPS) && FIPS_VERSION_LE(2,0) && defined(WOLFSSL_ARMASM))
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, dec, enc, sizeof(enc)/sizeof(byte), iv,
        sizeof(iv)/sizeof(byte), resultT, sizeof(resultT) + 1, a, sizeof(a)),
        WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    #else
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, dec, enc, sizeof(enc)/sizeof(byte), iv,
        sizeof(iv)/sizeof(byte), resultT, sizeof(resultT) + 1, a, sizeof(a)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #endif
    #if ((defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION) && \
            (HAVE_FIPS_VERSION == 2)) || defined(HAVE_SELFTEST)) && \
            !defined(WOLFSSL_AES_GCM_FIXED_IV_AAD)
            /* FIPS does not check the lower bound of ivSz */
    #else
        ExpectIntEQ(wc_AesGcmDecrypt(&aes, dec, enc, sizeof(enc)/sizeof(byte),
            iv, 0, resultT, sizeof(resultT), a, sizeof(a)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #endif
#endif /* HAVE_AES_DECRYPT */

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();

} /* END test_wc_AesGcmEncryptDecrypt */


/* must match the call sites in test_wc_AesSetTagLen(), a build that compiles
 * these helpers without calling them fails -Wunused-function */
#if ((defined(HAVE_AESGCM) && WOLFSSL_MIN_AUTH_TAG_SZ <= 12) || \
     defined(HAVE_AESCCM)) && !defined(NO_AES) && \
    defined(WOLFSSL_AES_128) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_NO_AES_TAG_ASSOCIATION) && \
    !defined(WC_TEST_AES_TAG_OFFLOADED) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))

#define TEST_AES_TAG_GCM 1
#define TEST_AES_TAG_CCM 2

/* The three calls below are the only difference between the two modes.
 */
static int test_aes_tag_setkey(int type, Aes* aes, const byte* key, word32 len)
{
#ifdef HAVE_AESGCM
    if (type == TEST_AES_TAG_GCM)
        return wc_AesGcmSetKey(aes, key, len);
#endif
#ifdef HAVE_AESCCM
    if (type == TEST_AES_TAG_CCM)
        return wc_AesCcmSetKey(aes, key, len);
#endif
    return NOT_COMPILED_IN;
}

static int test_aes_tag_enc(int type, Aes* aes, byte* out, const byte* in,
    word32 sz, const byte* iv, word32 ivSz, byte* tag, word32 tagSz)
{
#ifdef HAVE_AESGCM
    if (type == TEST_AES_TAG_GCM)
        return wc_AesGcmEncrypt(aes, out, in, sz, iv, ivSz, tag, tagSz,
            NULL, 0);
#endif
#ifdef HAVE_AESCCM
    if (type == TEST_AES_TAG_CCM)
        return wc_AesCcmEncrypt(aes, out, in, sz, iv, ivSz, tag, tagSz,
            NULL, 0);
#endif
    return NOT_COMPILED_IN;
}

/* aes.c only defines these decrypt entry points when the build keeps them
 */
#ifdef HAVE_AES_DECRYPT
static int test_aes_tag_dec(int type, Aes* aes, byte* out, const byte* in,
    word32 sz, const byte* iv, word32 ivSz, const byte* tag, word32 tagSz)
{
#ifdef HAVE_AESGCM
    if (type == TEST_AES_TAG_GCM)
        return wc_AesGcmDecrypt(aes, out, in, sz, iv, ivSz, tag, tagSz,
            NULL, 0);
#endif
#ifdef HAVE_AESCCM
    if (type == TEST_AES_TAG_CCM)
        return wc_AesCcmDecrypt(aes, out, in, sz, iv, ivSz, tag, tagSz,
            NULL, 0);
#endif
    return NOT_COMPILED_IN;
}
#endif

/* Runs the same checks for either mode, otherSz being a size it allows
 */
static int test_aes_tag_bind(int type, word32 otherSz, word32 ivSz)
{
    EXPECT_DECLS;
    Aes  aes;
    byte key[16];
    byte iv[GCM_NONCE_MID_SZ];
    byte plain[16];
    byte cipher[16];
    byte tag[16];
    int  aesInit = 0;

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(iv, 0, sizeof(iv));
    XMEMSET(plain, 0, sizeof(plain));

    ExpectIntEQ(wc_AesInit(&aes, HEAP_HINT, testDevId), 0);
    if (EXPECT_SUCCESS())
        aesInit = 1;
    ExpectIntEQ(test_aes_tag_setkey(type, &aes, key, sizeof(key)), 0);
    /* zero is not a length, so it is refused and fixes nothing */
    ExpectIntEQ(wc_AesSetTagLen(&aes, WC_NO_TAG_ASSOCIATION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* nothing associated yet, so this first use fixes the length */
    ExpectIntEQ(test_aes_tag_enc(type, &aes, cipher, plain, sizeof(plain), iv,
        ivSz, tag, otherSz), 0);
    ExpectIntEQ(test_aes_tag_enc(type, &aes, cipher, plain, sizeof(plain), iv,
        ivSz, tag, sizeof(tag)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_AesSetTagLen(NULL, sizeof(tag)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesSetTagLen(&aes, WC_AES_BLOCK_SIZE + 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* an associated length can be repeated, never changed or cleared */
    ExpectIntEQ(wc_AesSetTagLen(&aes, otherSz), 0);
    ExpectIntEQ(wc_AesSetTagLen(&aes, sizeof(tag)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesSetTagLen(&aes, WC_NO_TAG_ASSOCIATION),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* a new key starts over, and the full length set before first use means
     * otherSz must fail both ways */
    ExpectIntEQ(test_aes_tag_setkey(type, &aes, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesSetTagLen(&aes, sizeof(tag)), 0);
    ExpectIntEQ(test_aes_tag_enc(type, &aes, cipher, plain, sizeof(plain), iv,
        ivSz, tag, sizeof(tag)), 0);
    ExpectIntEQ(test_aes_tag_enc(type, &aes, cipher, plain, sizeof(plain), iv,
        ivSz, tag, otherSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(test_aes_tag_dec(type, &aes, plain, cipher, sizeof(cipher), iv,
        ivSz, tag, otherSz), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    /* a new key drops the association again */
    ExpectIntEQ(test_aes_tag_setkey(type, &aes, key, sizeof(key)), 0);
    ExpectIntEQ(test_aes_tag_enc(type, &aes, cipher, plain, sizeof(plain), iv,
        ivSz, tag, otherSz), 0);

    if (aesInit)
        wc_AesFree(&aes);

    return EXPECT_RESULT();
}
#endif

/* A tag length associated with the key must be the only one it accepts.
 */
int test_wc_AesSetTagLen(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_NO_AES_TAG_ASSOCIATION) && \
    !defined(WC_TEST_AES_TAG_OFFLOADED) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
#if defined(HAVE_AESGCM) && WOLFSSL_MIN_AUTH_TAG_SZ <= 12
    ExpectIntEQ(test_aes_tag_bind(TEST_AES_TAG_GCM, 12, GCM_NONCE_MID_SZ),
        TEST_SUCCESS);
#endif
#ifdef HAVE_AESCCM
    ExpectIntEQ(test_aes_tag_bind(TEST_AES_TAG_CCM, 8, 12), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesSetTagLen */


/* Streaming final must honour the length and still reject a NULL aes
 */
int test_wc_AesGcmStreamTagLen(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESGCM) && defined(WOLFSSL_AESGCM_STREAM) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    !defined(HAVE_SELFTEST) && WOLFSSL_MIN_AUTH_TAG_SZ <= 12 && \
    !defined(WOLFSSL_NO_AES_TAG_ASSOCIATION) && \
    !defined(WC_TEST_AES_TAG_OFFLOADED) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    Aes  aes;
    byte key[16];
    byte iv[GCM_NONCE_MID_SZ];
    byte plain[16];
    byte cipher[16];
    byte tag[16];
    word32 shortTagSz = 12;
    int  aesInit = 0;

    XMEMSET(key, 0, sizeof(key));
    XMEMSET(iv, 0, sizeof(iv));
    XMEMSET(plain, 0, sizeof(plain));

    ExpectIntEQ(wc_AesInit(&aes, HEAP_HINT, testDevId), 0);
    if (EXPECT_SUCCESS())
        aesInit = 1;
    ExpectIntEQ(wc_AesGcmInit(&aes, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesSetTagLen(&aes, sizeof(tag)), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, cipher, plain, sizeof(plain),
        NULL, 0), 0);
    /* RFC 5084 section 3.2 allows this length, but the full one is already
     * associated with this key */
    ExpectIntEQ(wc_AesGcmEncryptFinal(&aes, tag, shortTagSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmEncryptFinal(&aes, tag, sizeof(tag)), 0);

    /* the decrypt side of the stream is held to it too */
    ExpectIntEQ(wc_AesGcmInit(&aes, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesSetTagLen(&aes, sizeof(tag)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, plain, cipher, sizeof(cipher),
        NULL, 0), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(&aes, tag, shortTagSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* a NULL aes is an argument error, never a read through the pointer */
    ExpectIntEQ(wc_AesGcmEncryptFinal(NULL, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptFinal(NULL, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    if (aesInit)
        wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesGcmStreamTagLen */

/*******************************************************************************
 * AES-GCM overlapping (in-place) buffers
 ******************************************************************************/

/*
 * Verify that wc_AesGcmEncrypt / wc_AesGcmDecrypt work correctly when the
 * plaintext/ciphertext pointer is the same buffer (in == out).  AES-GCM uses
 * CTR mode for encryption (XOR keystream), so in-place operation is safe.
 * The auth tag is always a separate buffer, so it is not affected.
 *
 * McGrew & Viega Test Case 4 (AES-128) is used for the key and IV; a 24-byte
 * slice of the test-case plaintext provides a non-block-aligned length.
 */
int test_wc_AesGcmEncryptDecrypt_InPlace(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_DEVCRYPTO_AES)
    Aes aes;
    static const byte key[AES_128_KEY_SIZE] = {
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
        0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08
    };
    static const byte iv[GCM_NONCE_MID_SZ] = {
        0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad,
        0xde, 0xca, 0xf8, 0x88
    };
    static const byte aad[20] = {
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xab, 0xad, 0xda, 0xd2
    };
    static const byte plain[24] = {
        0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5,
        0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
        0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda
    };
    byte ref_ct[sizeof(plain)], ref_tag[WC_AES_BLOCK_SIZE];
    byte buf[sizeof(plain)],    tag[WC_AES_BLOCK_SIZE];

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);

    /* Reference ciphertext with separate in/out buffers */
    XMEMSET(ref_ct,  0, sizeof(ref_ct));
    XMEMSET(ref_tag, 0, sizeof(ref_tag));
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, ref_ct, plain, sizeof(plain),
        iv, sizeof(iv), ref_tag, sizeof(ref_tag), aad, sizeof(aad)), 0);

    /* Encrypt in-place (out == in) - must produce the same ciphertext/tag */
    XMEMSET(tag, 0, sizeof(tag));
    XMEMCPY(buf, plain, sizeof(buf));
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, buf, buf, sizeof(buf),
        iv, sizeof(iv), tag, sizeof(tag), aad, sizeof(aad)), 0);
    ExpectBufEQ(buf, ref_ct,  sizeof(buf));
    ExpectBufEQ(tag, ref_tag, sizeof(tag));

#ifdef HAVE_AES_DECRYPT
    /* Decrypt in-place - must recover original plaintext */
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, buf, buf, sizeof(buf),
        iv, sizeof(iv), tag, sizeof(tag), aad, sizeof(aad)), 0);
    ExpectBufEQ(buf, plain, sizeof(buf));
#endif

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesGcmEncryptDecrypt_InPlace */

/*******************************************************************************
 * AES-GCM unaligned buffers
 ******************************************************************************/

/*
 * Verify that wc_AesGcmEncrypt / wc_AesGcmDecrypt produce correct results
 * when plaintext, ciphertext, and AAD buffers are byte-offset (unaligned).
 * Tests offsets 1, 2, and 3.  Exercises the GHASH path as well as the CTR
 * encryption, both of which may use SIMD intrinsics sensitive to alignment.
 */
int test_wc_AesGcmEncryptDecrypt_UnalignedBuffers(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_DEVCRYPTO_AES)
    Aes aes;
    /* Same key / IV / AAD as InPlace test (McGrew TC4, AES-128) */
    static const byte key[AES_128_KEY_SIZE] = {
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
        0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08
    };
    static const byte iv[GCM_NONCE_MID_SZ] = {
        0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad,
        0xde, 0xca, 0xf8, 0x88
    };
    static const byte aad[20] = {
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xab, 0xad, 0xda, 0xd2
    };
    static const byte plain[24] = {
        0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5,
        0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
        0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda
    };
    byte ref_ct[sizeof(plain)], ref_tag[WC_AES_BLOCK_SIZE];
    byte in_buf[sizeof(plain) + 3], out_buf[sizeof(plain) + 3];
    byte aad_buf[sizeof(aad) + 3];
    byte tag[WC_AES_BLOCK_SIZE];
    int off;

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);

    /* Reference ciphertext/tag with naturally-aligned buffers */
    XMEMSET(ref_ct,  0, sizeof(ref_ct));
    XMEMSET(ref_tag, 0, sizeof(ref_tag));
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, ref_ct, plain, sizeof(plain),
        iv, sizeof(iv), ref_tag, sizeof(ref_tag), aad, sizeof(aad)), 0);

    /* Encrypt with byte offsets 1, 2, 3 on plaintext, ciphertext, and AAD */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMCPY(in_buf  + off, plain, sizeof(plain));
        XMEMCPY(aad_buf + off, aad,   sizeof(aad));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        XMEMSET(tag,     0, sizeof(tag));
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, out_buf + off, in_buf + off,
            sizeof(plain), iv, sizeof(iv), tag, sizeof(tag),
            aad_buf + off, sizeof(aad)), 0);
        ExpectBufEQ(out_buf + off, ref_ct,  sizeof(plain));
        ExpectBufEQ(tag,           ref_tag, sizeof(tag));
    }

#ifdef HAVE_AES_DECRYPT
    /* Decrypt with byte offsets 1, 2, 3 */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMCPY(in_buf  + off, ref_ct, sizeof(plain));
        XMEMCPY(aad_buf + off, aad,    sizeof(aad));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        ExpectIntEQ(wc_AesGcmDecrypt(&aes, out_buf + off, in_buf + off,
            sizeof(plain), iv, sizeof(iv), ref_tag, sizeof(ref_tag),
            aad_buf + off, sizeof(aad)), 0);
        ExpectBufEQ(out_buf + off, plain, sizeof(plain));
    }
#endif

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesGcmEncryptDecrypt_UnalignedBuffers */

/*
 * Cross-cipher test: AES-GCM encrypts plaintext using AES-CTR starting at the
 * counter block J0+1.  For a 12-byte nonce, J0 = nonce || 0x00000001, so the
 * first counter block used for data is nonce || 0x00000002.
 *
 * This test verifies that the ciphertext portion of a GCM encrypt equals the
 * output of AES-CTR with the initial counter set to nonce || 0x00000002.
 */
int test_wc_AesGcm_CrossCipher(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_COUNTER) && \
    defined(WOLFSSL_AES_128) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_DEVCRYPTO_AES) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_KCAPI)
    Aes aes;
    /* McGrew/Viega GCM test case 4 (128-bit key, 12-byte nonce) */
    static const byte key[AES_128_KEY_SIZE] = {
        0xfe,0xff,0xe9,0x92, 0x86,0x65,0x73,0x1c,
        0x6d,0x6a,0x8f,0x94, 0x67,0x30,0x83,0x08
    };
    static const byte nonce[GCM_NONCE_MID_SZ] = {
        0xca,0xfe,0xba,0xbe, 0xfa,0xce,0xdb,0xad,
        0xde,0xca,0xf8,0x88
    };
    static const byte aad[20] = {
        0xfe,0xed,0xfa,0xce, 0xde,0xad,0xbe,0xef,
        0xfe,0xed,0xfa,0xce, 0xde,0xad,0xbe,0xef,
        0xab,0xad,0xda,0xd2
    };
    static const byte plain[24] = {
        0xd9,0x31,0x32,0x25, 0xf8,0x84,0x06,0xe5,
        0xa5,0x59,0x09,0xc5, 0xaf,0xf5,0x26,0x9a,
        0x86,0xa7,0xa9,0x53, 0x15,0x34,0xf7,0xda
    };
    /* CTR initial counter = nonce || 0x00000002  (GCM's J0+1) */
    byte ctr_iv[WC_AES_BLOCK_SIZE];
    byte gcm_ct[sizeof(plain)], gcm_tag[WC_AES_BLOCK_SIZE];
    byte ctr_ct[sizeof(plain)];

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

    /* GCM ciphertext */
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, gcm_ct, plain, sizeof(plain),
        nonce, sizeof(nonce), gcm_tag, sizeof(gcm_tag), aad, sizeof(aad)), 0);

    /* CTR ciphertext starting at J0+1: nonce || 0x00000002 */
    XMEMCPY(ctr_iv, nonce, sizeof(nonce));
    ctr_iv[12] = 0x00; ctr_iv[13] = 0x00; ctr_iv[14] = 0x00; ctr_iv[15] = 0x02;
    ExpectIntEQ(wc_AesCtrSetKey(&aes, key, sizeof(key), ctr_iv,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, ctr_ct, plain, sizeof(plain)), 0);

    /* GCM ciphertext portion must equal the CTR ciphertext */
    ExpectBufEQ(gcm_ct, ctr_ct, sizeof(plain));

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesGcm_CrossCipher */

/*
 * test function for mixed (one-shot encryption + stream decryption) AES GCM
 * using a long IV (older FIPS does NOT support long IVs).  Relates to zd15423
 */
int test_wc_AesGcmMixedEncDecLongIV(void)
{
    EXPECT_DECLS;
#if  (!defined(HAVE_FIPS) || \
      (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2))) && \
     !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_256) && \
     defined(WOLFSSL_AESGCM_STREAM)
    const byte key[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    const byte in[] = {
        0x4e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20,0x61,0x6c,0x6c,0x20
    };
    const byte aad[] = {
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xab, 0xad, 0xda, 0xd2
    };
    Aes aesEnc;
    Aes aesDec;
    byte iv[] = "1234567890abcdefghij";
    byte out[sizeof(in)];
    byte plain[sizeof(in)];
    byte tag[WC_AES_BLOCK_SIZE];

    XMEMSET(&aesEnc, 0, sizeof(Aes));
    XMEMSET(&aesDec, 0, sizeof(Aes));
    XMEMSET(out, 0, sizeof(out));
    XMEMSET(plain, 0, sizeof(plain));
    XMEMSET(tag, 0, sizeof(tag));

    /* Perform one-shot encryption using long IV */
    ExpectIntEQ(wc_AesInit(&aesEnc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&aesEnc, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesGcmEncrypt(&aesEnc, out, in, sizeof(in), iv, sizeof(iv),
        tag, sizeof(tag), aad, sizeof(aad)), 0);

    /* Perform streaming decryption using long IV */
    ExpectIntEQ(wc_AesInit(&aesDec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(&aesDec, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(&aesDec, plain, out, sizeof(out), aad,
        sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(&aesDec, tag, sizeof(tag)), 0);
    ExpectIntEQ(XMEMCMP(plain, in, sizeof(in)), 0);

    /* Free resources */
    wc_AesFree(&aesEnc);
    wc_AesFree(&aesDec);
#endif
    return EXPECT_RESULT();

} /* END wc_AesGcmMixedEncDecLongIV */

/* Hardware accelerators and FIPS mode only support the 12-byte IV, and the
 * test needs GCM decrypt. */
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && !defined(NO_AES) && \
    defined(HAVE_AESGCM) && (defined(WOLFSSL_AES_128) || \
    defined(WOLFSSL_AES_192) || defined(WOLFSSL_AES_256)) && \
    (defined(HAVE_AES_DECRYPT) || defined(HAVE_AESGCM_DECRYPT)) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_KCAPI) && \
    !defined(WOLFSSL_DEVCRYPTO_AES)
#define TEST_AES_GCM_ANY_IV
#endif

#if defined(TEST_AES_GCM_ANY_IV) && \
    defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
    !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && \
    !defined(WOLFSSL_ARMASM_THUMB2) && defined(__GNUC__)
#define TEST_AES_GCM_DIRTY_NEON
/* Fill every NEON register with 0xff. Must run in the same function that
 * makes the GCM call, so the junk is still there when it starts. */
#define TEST_AES_GCM_FILL_NEON()                                    \
    __asm__ __volatile__ (                                          \
        "vmov.i8 q0, #0xff\n\t"  "vmov.i8 q1, #0xff\n\t"            \
        "vmov.i8 q2, #0xff\n\t"  "vmov.i8 q3, #0xff\n\t"            \
        "vmov.i8 q4, #0xff\n\t"  "vmov.i8 q5, #0xff\n\t"            \
        "vmov.i8 q6, #0xff\n\t"  "vmov.i8 q7, #0xff\n\t"            \
        "vmov.i8 q8, #0xff\n\t"  "vmov.i8 q9, #0xff\n\t"            \
        "vmov.i8 q10, #0xff\n\t" "vmov.i8 q11, #0xff\n\t"           \
        "vmov.i8 q12, #0xff\n\t" "vmov.i8 q13, #0xff\n\t"           \
        "vmov.i8 q14, #0xff\n\t" "vmov.i8 q15, #0xff\n\t"           \
        :                                                           \
        :                                                           \
        : "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7",           \
          "d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15",     \
          "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23",   \
          "d24", "d25", "d26", "d27", "d28", "d29", "d30", "d31")

/* Encrypt with junk in the NEON registers. */
static WC_NO_INLINE int test_AesGcmEncrypt_DirtyNeon(Aes* aes, byte* out,
    const byte* in, word32 sz, const byte* iv, word32 ivSz, byte* tag,
    word32 tagSz, const byte* aad, word32 aadSz)
{
    int ret;

    TEST_AES_GCM_FILL_NEON();
    ret = wc_AesGcmEncrypt(aes, out, in, sz, iv, ivSz, tag, tagSz, aad, aadSz);
    /* Keep this from becoming a tail call, which would restore q6 first. */
    __asm__ __volatile__ ("" ::: "memory");
    return ret;
}

/* Decrypt with junk in the NEON registers. */
static WC_NO_INLINE int test_AesGcmDecrypt_DirtyNeon(Aes* aes, byte* out,
    const byte* in, word32 sz, const byte* iv, word32 ivSz, const byte* tag,
    word32 tagSz, const byte* aad, word32 aadSz)
{
    int ret;

    TEST_AES_GCM_FILL_NEON();
    ret = wc_AesGcmDecrypt(aes, out, in, sz, iv, ivSz, tag, tagSz, aad, aadSz);
    /* Keep this from becoming a tail call, which would restore q6 first. */
    __asm__ __volatile__ ("" ::: "memory");
    return ret;
}
#endif

/*
 * test function for AES-GCM encrypt and decrypt with IVs that are not 12
 * bytes, run with junk left in the NEON registers on 32-bit Arm.
 * A 12-byte IV is run too, so the common path gets the same check.
 */
int test_wc_AesGcmEncryptDecrypt_NonStdIv(void)
{
    EXPECT_DECLS;
#ifdef TEST_AES_GCM_ANY_IV
    const byte key[AES_256_KEY_SIZE] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    const byte aad[] = {
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
        0xab, 0xad, 0xda, 0xd2
    };
    /* Each key size has its own loop in the 32-bit Arm assembly. */
    static const word32 keySzs[] = {
    #ifdef WOLFSSL_AES_128
        AES_128_KEY_SIZE,
    #endif
    #ifdef WOLFSSL_AES_192
        AES_192_KEY_SIZE,
    #endif
    #ifdef WOLFSSL_AES_256
        AES_256_KEY_SIZE,
    #endif
    };
    static const word32 ivSzs[] = { 1, 8, 12, 13, 16, 20 };
    Aes aes;
    byte iv[20];
    byte in[60];
    byte out[sizeof(in)];
    byte plain[sizeof(in)];
    byte tag[WC_AES_BLOCK_SIZE];
#ifdef TEST_AES_GCM_DIRTY_NEON
    byte dirtyOut[sizeof(in)];
    byte dirtyTag[WC_AES_BLOCK_SIZE];
#endif
    word32 k;
    word32 i;
    int ret;

    XMEMSET(&aes, 0, sizeof(Aes));
    XMEMSET(iv, 0x5a, sizeof(iv));
    for (i = 0; i < (word32)sizeof(in); i++)
        in[i] = (byte)i;

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    for (k = 0; k < (word32)(sizeof(keySzs) / sizeof(keySzs[0])); k++) {
        ExpectIntEQ(wc_AesGcmSetKey(&aes, key, keySzs[k]), 0);
        for (i = 0; i < (word32)(sizeof(ivSzs) / sizeof(ivSzs[0])); i++) {
            XMEMSET(plain, 0, sizeof(plain));
            ExpectIntEQ(wc_AesGcmEncrypt(&aes, out, in, sizeof(in), iv,
                ivSzs[i], tag, sizeof(tag), aad, sizeof(aad)), 0);
        #ifdef TEST_AES_GCM_DIRTY_NEON
            /* Encrypt with junk must match the normal encrypt. */
            ExpectIntEQ(test_AesGcmEncrypt_DirtyNeon(&aes, dirtyOut, in,
                sizeof(in), iv, ivSzs[i], dirtyTag, sizeof(dirtyTag), aad,
                sizeof(aad)), 0);
            ExpectBufEQ(dirtyOut, out, sizeof(out));
            ExpectBufEQ(dirtyTag, tag, sizeof(tag));
            ret = test_AesGcmDecrypt_DirtyNeon(&aes, plain, out, sizeof(out),
                iv, ivSzs[i], tag, sizeof(tag), aad, sizeof(aad));
        #else
            ret = wc_AesGcmDecrypt(&aes, plain, out, sizeof(out), iv,
                ivSzs[i], tag, sizeof(tag), aad, sizeof(aad));
        #endif
            ExpectIntEQ(ret, 0);
            ExpectBufEQ(plain, in, sizeof(in));
        }
    }

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesGcmEncryptDecrypt_NonStdIv */

/* AF_ALG gcm(aes) only takes a 12-byte IV. Other sizes must be rejected. */
int test_wc_AesGcmEncryptDecrypt_AfalgIvSz(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    defined(WOLFSSL_AFALG) && !defined(WOLFSSL_AFALG_XILINX_AES)
    static const word32 badIvSzs[] = { 8, 13, 16 };
    Aes aes;
    byte key[AES_128_KEY_SIZE];
    byte iv[16];
    byte in[16];
    byte out[sizeof(in)];
    byte tag[WC_AES_BLOCK_SIZE];
    word32 i;

    XMEMSET(key, 0x11, sizeof(key));
    XMEMSET(iv, 0x22, sizeof(iv));
    XMEMSET(in, 0x33, sizeof(in));
    XMEMSET(tag, 0, sizeof(tag));

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);
    for (i = 0; i < XELEM_CNT(badIvSzs); i++) {
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, out, in, sizeof(in), iv,
            badIvSzs[i], tag, sizeof(tag), NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #if defined(HAVE_AES_DECRYPT) || defined(HAVE_AESGCM_DECRYPT)
        ExpectIntEQ(wc_AesGcmDecrypt(&aes, out, in, sizeof(in), iv,
            badIvSzs[i], tag, sizeof(tag), NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #endif
    }
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, out, in, sizeof(in), iv,
        GCM_NONCE_MID_SZ, tag, sizeof(tag), NULL, 0), 0);
    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesGcmEncryptDecrypt_AfalgIvSz */

/*******************************************************************************
 * AES-GCM non-standard nonce lengths
 ******************************************************************************/

#if defined(WOLFSSL_AESGCM_SIV) && !defined(NO_AES) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_AES_128)
/* Decode a hex string into 'out' (spaces ignored, NULL -> length 0).
 * Returns the byte length, or -1 on a malformed string / overflow. */
static int gcmsiv_hex(const char* hex, byte* out, word32 max)
{
    word32 n = 0;
    int hi, lo;

    if (hex == NULL)
        return 0;
    while (*hex != '\0') {
        if (*hex == ' ') { hex++; continue; }
        if (hex[1] == '\0') return -1;
        hi = (*hex >= '0' && *hex <= '9') ? *hex - '0' :
             (*hex >= 'a' && *hex <= 'f') ? *hex - 'a' + 10 :
             (*hex >= 'A' && *hex <= 'F') ? *hex - 'A' + 10 : -1;
        hex++;
        lo = (*hex >= '0' && *hex <= '9') ? *hex - '0' :
             (*hex >= 'a' && *hex <= 'f') ? *hex - 'a' + 10 :
             (*hex >= 'A' && *hex <= 'F') ? *hex - 'A' + 10 : -1;
        hex++;
        if (hi < 0 || lo < 0 || n >= max) return -1;
        out[n++] = (byte)((hi << 4) | lo);
    }
    return (int)n;
}

/* Run one RFC 8452 known-answer vector (expH = ciphertext || 16-byte tag):
 * encrypt and check ciphertext+tag, then decrypt and check the recovered
 * plaintext and that authentication succeeds. Returns 0 on a full match,
 * or a negative step code on the first failure. */
static int gcmsiv_kat(const char* keyH, const char* nonceH, const char* aadH,
    const char* ptH, const char* expH)
{
    byte key[32], nonce[12], aad[64], pt[64], exp[96], ct[80], tag[16], dec[64];
    int keySz, nonceSz, aadSz, ptSz, expSz;

    keySz   = gcmsiv_hex(keyH,   key,   (word32)sizeof(key));
    nonceSz = gcmsiv_hex(nonceH, nonce, (word32)sizeof(nonce));
    aadSz   = gcmsiv_hex(aadH,   aad,   (word32)sizeof(aad));
    ptSz    = gcmsiv_hex(ptH,    pt,    (word32)sizeof(pt));
    expSz   = gcmsiv_hex(expH,   exp,   (word32)sizeof(exp));
    if (keySz < 0 || nonceSz < 0 || aadSz < 0 || ptSz < 0 || expSz < 0)
        return -1;
    if (expSz != ptSz + 16)
        return -2;

    if (wc_AesGcmSivEncrypt(key, (word32)keySz, nonce, (word32)nonceSz,
            aad, (word32)aadSz, pt, (word32)ptSz, ct, tag, 16) != 0)
        return -3;
    if (ptSz > 0 && XMEMCMP(ct, exp, (size_t)ptSz) != 0)
        return -4;
    if (XMEMCMP(tag, exp + ptSz, 16) != 0)
        return -5;

    if (wc_AesGcmSivDecrypt(key, (word32)keySz, nonce, (word32)nonceSz,
            aad, (word32)aadSz, ct, (word32)ptSz, dec, tag, 16) != 0)
        return -6;
    if (ptSz > 0 && XMEMCMP(dec, pt, (size_t)ptSz) != 0)
        return -7;

    return 0;
}
#endif /* WOLFSSL_AESGCM_SIV ... */

/*
 * AES-GCM-SIV (RFC 8452): RFC 8452 Appendix C known-answer vectors (encrypt and
 * decrypt), a full encrypt/decrypt round trip, authentication-failure handling
 * (corrupted tag / AAD / ciphertext), edge cases (empty plaintext, empty AAD,
 * AES-128 and AES-256), and an exhaustive invalid-parameter matrix.
 */
int test_wc_AesGcmSivEncryptDecrypt(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_AESGCM_SIV) && !defined(NO_AES) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_AES_128)
    byte    key[32];
    byte    nonce[12];
    byte    aad[20];
    byte    pt[32];
    byte    ct[32];
    byte    tag[16];
    byte    dec[32];
    word32  i;

    /* --- RFC 8452 Appendix C.1 known-answer vectors (AES-128) --- */
    ExpectIntEQ(gcmsiv_kat("01000000000000000000000000000000",
        "030000000000000000000000", NULL, NULL,
        "dc20e2d83f25705bb49e439eca56de25"), 0);
    ExpectIntEQ(gcmsiv_kat("01000000000000000000000000000000",
        "030000000000000000000000", NULL, "0100000000000000",
        "b5d839330ac7b786578782fff6013b815b287c22493a364c"), 0);
    ExpectIntEQ(gcmsiv_kat("01000000000000000000000000000000",
        "030000000000000000000000", NULL, "010000000000000000000000",
        "7323ea61d05932260047d942a4978db357391a0bc4fdec8b0d106639"), 0);
    ExpectIntEQ(gcmsiv_kat("01000000000000000000000000000000",
        "030000000000000000000000", "01", "0200000000000000",
        "1e6daba35669f4273b0a1a2560969cdf790d99759abd1508"), 0);
    ExpectIntEQ(gcmsiv_kat("01000000000000000000000000000000",
        "030000000000000000000000", "01",
        "02000000000000000000000000000000",
        "e2b0c5da79a901c1745f700525cb335b8f8936ec039e4e4bb97ebd8c4457441f"), 0);
    /* Non-block-aligned AAD (18 B) and plaintext (20 B). */
    ExpectIntEQ(gcmsiv_kat("01000000000000000000000000000000",
        "030000000000000000000000",
        "010000000000000000000000000000000200",
        "030000000000000000000000000000000400 0000",
        "6bb0fecf5ded9b77f902c7d5da236a4391dd029724afc9805e976f451e6d87f6"
        "fe106514"), 0);
    /* Non-block-aligned AAD (20 B) and plaintext (18 B). */
    ExpectIntEQ(gcmsiv_kat("01000000000000000000000000000000",
        "030000000000000000000000",
        "0100000000000000000000000000000002000000",
        "030000000000000000000000000000000400",
        "44d0aaf6fb2f1f34add5e8064e83e12a2adabff9b2ef00fb47920cc72a0c0f13"
        "b9fd"), 0);

#ifdef WOLFSSL_AES_256
    /* --- RFC 8452 Appendix C.2 known-answer vectors (AES-256) --- */
    ExpectIntEQ(gcmsiv_kat(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "030000000000000000000000", NULL, NULL,
        "07f5f4169bbf55a8400cd47ea6fd400f"), 0);
    ExpectIntEQ(gcmsiv_kat(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "030000000000000000000000", NULL, "0100000000000000",
        "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28"), 0);
    ExpectIntEQ(gcmsiv_kat(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "030000000000000000000000", NULL, "010000000000000000000000",
        "9aab2aeb3faa0a34aea8e2b18ca50da9ae6559e48fd10f6e5c9ca17e"), 0);
#endif /* WOLFSSL_AES_256 */

    /* --- Round trip + authentication-failure handling (AES-128) --- */
    for (i = 0; i < (word32)sizeof(key);   i++) key[i]   = (byte)i;
    for (i = 0; i < (word32)sizeof(nonce); i++) nonce[i] = (byte)(i + 1);
    for (i = 0; i < (word32)sizeof(aad);   i++) aad[i]   = (byte)(i + 2);
    for (i = 0; i < (word32)sizeof(pt);    i++) pt[i]    = (byte)(i + 3);

    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, nonce, 12, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), 0);
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, nonce, 12, aad, sizeof(aad),
        ct, sizeof(pt), dec, tag, 16), 0);
    ExpectIntEQ(XMEMCMP(pt, dec, sizeof(pt)), 0);

    /* Corrupted tag -> authentication failure. */
    tag[0] ^= 0xff;
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, nonce, 12, aad, sizeof(aad),
        ct, sizeof(pt), dec, tag, 16), WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    tag[0] ^= 0xff;
    /* Corrupted AAD -> authentication failure. */
    aad[0] ^= 0xff;
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, nonce, 12, aad, sizeof(aad),
        ct, sizeof(pt), dec, tag, 16), WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    aad[0] ^= 0xff;
    /* Corrupted ciphertext -> authentication failure. */
    ct[0] ^= 0xff;
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, nonce, 12, aad, sizeof(aad),
        ct, sizeof(pt), dec, tag, 16), WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    ct[0] ^= 0xff;

    /* Edge cases: empty plaintext (tag only) and empty AAD. */
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, nonce, 12, NULL, 0, NULL, 0,
        NULL, tag, 16), 0);
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, nonce, 12, NULL, 0, NULL, 0,
        NULL, tag, 16), 0);

#ifdef WOLFSSL_AES_256
    /* AES-256 round trip. */
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 32, nonce, 12, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), 0);
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 32, nonce, 12, aad, sizeof(aad),
        ct, sizeof(pt), dec, tag, 16), 0);
    ExpectIntEQ(XMEMCMP(pt, dec, sizeof(pt)), 0);
#endif

    /* --- Invalid parameters: encrypt --- */
    ExpectIntEQ(wc_AesGcmSivEncrypt(NULL, 16, nonce, 12, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, NULL, 12, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, nonce, 12, aad, sizeof(aad),
        pt, sizeof(pt), ct, NULL, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* in/out NULL while inSz != 0 */
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, nonce, 12, aad, sizeof(aad),
        NULL, sizeof(pt), ct, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, nonce, 12, aad, sizeof(aad),
        pt, sizeof(pt), NULL, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* aad NULL while aadSz != 0 */
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, nonce, 12, NULL, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* invalid key sizes (only 16 and 32 allowed; 24/AES-192 is rejected) */
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 0, nonce, 12, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 15, nonce, 12, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 24, nonce, 12, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 33, nonce, 12, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* invalid nonce sizes (must be exactly 12) */
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, nonce, 0, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, nonce, 11, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, nonce, 13, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* invalid tag sizes (must be exactly 16) */
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, nonce, 12, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 15), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivEncrypt(key, 16, nonce, 12, aad, sizeof(aad),
        pt, sizeof(pt), ct, tag, 17), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* --- Invalid parameters: decrypt --- */
    ExpectIntEQ(wc_AesGcmSivDecrypt(NULL, 16, nonce, 12, aad, sizeof(aad),
        ct, sizeof(pt), dec, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, NULL, 12, aad, sizeof(aad),
        ct, sizeof(pt), dec, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, nonce, 12, aad, sizeof(aad),
        ct, sizeof(pt), dec, NULL, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, nonce, 12, aad, sizeof(aad),
        NULL, sizeof(pt), dec, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, nonce, 12, aad, sizeof(aad),
        ct, sizeof(pt), NULL, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, NULL, 12, NULL, sizeof(aad),
        ct, sizeof(pt), dec, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 24, nonce, 12, aad, sizeof(aad),
        ct, sizeof(pt), dec, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, nonce, 13, aad, sizeof(aad),
        ct, sizeof(pt), dec, tag, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSivDecrypt(key, 16, nonce, 12, aad, sizeof(aad),
        ct, sizeof(pt), dec, tag, 17), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif /* WOLFSSL_AESGCM_SIV && !NO_AES && HAVE_AESGCM && WOLFSSL_AES_128 */
    return EXPECT_RESULT();
}

/* The self-test module does not build wc_AesGcmSetExtIV(), wc_AesCcmSetNonce()
 * or the _ex() encrypts these tests drive, and GCM_NONCE_MID_SZ /
 * CCM_NONCE_MIN_SZ are undeclared in the older FIPS module (aes.h gates them
 * on HAVE_FIPS_VERSION >= 2). */
#if !defined(NO_AES) && defined(WOLFSSL_AES_128) && !defined(WC_NO_RNG) && \
    !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || \
     (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2))) && \
    (defined(HAVE_AESGCM) || defined(HAVE_AESCCM))

/* Number of records encrypted while checking nonce uniqueness. */
#define TEST_AES_NONCE_RECS 4
/* Payload size - above WC_ASYNC_THRESH_AES_GCM for every async backend so the
 * asynchronous submission path is taken when one is built in. */
#define TEST_AES_NONCE_SZ   256

/* Big-endian increment of a nonce, mirroring IncCtr() in aes.c. */
static void test_aes_nonce_inc(byte* nonce, int nonceSz)
{
    int i;

    for (i = nonceSz - 1; i >= 0; i--) {
        if (++nonce[i] != 0)
            break;
    }
}

#endif /* !NO_AES && WOLFSSL_AES_128 && !WC_NO_RNG && !HAVE_SELFTEST &&
        * modern FIPS && (HAVE_AESGCM || HAVE_AESCCM) */

/*
 * wc_AesGcmEncrypt_ex() owns the record nonce counter for TLS 1.2 and
 * DTLS 1.2 AES-GCM suites: it reports the nonce it consumed through ivOut and
 * must advance aes->reg so that no two records are ever encrypted under the
 * same key/nonce pair (NIST SP 800-38D section 8.3, RFC 5288 section 3).
 * Reusing a nonce leaks the GHASH subkey H and allows arbitrary record
 * forgery.
 *
 * The counter used to advance only when wc_AesGcmEncrypt() returned a literal
 * 0. An asynchronous backend reports a *successful submission* with
 * WC_PENDING_E, so the counter was never advanced and every record encrypted
 * through the async path reused one nonce. The TLS state machine compounds
 * this by advancing to CIPHER_STATE_END before returning the pending status,
 * so wc_AesGcmEncrypt_ex() is not re-entered on completion.
 *
 * Checks, for both the synchronous and the asynchronous path:
 *  1. Every reported nonce is distinct from all earlier ones.
 *  2. Each nonce is the previous one incremented by one.
 *  3. The reported nonce is the nonce actually used, proven by decrypting
 *     with it on a separate Aes.
 *  4. The counter carries correctly across an all-0xFF low-order boundary.
 */
int test_wc_AesGcmEncrypt_ex_NonceUnique(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    !defined(WC_NO_RNG) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || \
     (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)))
    WC_RNG rng;
    byte   key[AES_128_KEY_SIZE];
    byte   tag[WC_AES_BLOCK_SIZE];
    byte   ivOut[TEST_AES_NONCE_RECS][GCM_NONCE_MID_SZ];
    byte   carryIv[2][GCM_NONCE_MID_SZ];
    byte   expected[GCM_NONCE_MID_SZ];
    byte   extIv[GCM_NONCE_MID_SZ];
    int    devId = INVALID_DEVID;
    int    ret;
    int    i;
    int    j;
    WC_DECLARE_VAR(aes, Aes, 1, NULL);
    WC_DECLARE_VAR(plain, byte, TEST_AES_NONCE_SZ, NULL);
    WC_DECLARE_VAR(cipher, byte, TEST_AES_NONCE_SZ, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_DECLARE_VAR(dec, Aes, 1, NULL);
    WC_DECLARE_VAR(plainOut, byte, TEST_AES_NONCE_SZ, NULL);
#endif

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    aes = WC_ALLOC_AES(NULL);
#endif
    WC_ALLOC_VAR(plain, byte, TEST_AES_NONCE_SZ, NULL);
    WC_ALLOC_VAR(cipher, byte, TEST_AES_NONCE_SZ, NULL);
#ifdef HAVE_AES_DECRYPT
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    dec = WC_ALLOC_AES(NULL);
#endif
    WC_ALLOC_VAR(plainOut, byte, TEST_AES_NONCE_SZ, NULL);
#endif

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(aes);
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#ifdef HAVE_AES_DECRYPT
    ExpectNotNull(dec);
    ExpectNotNull(plainOut);
#endif
    if (!EXPECT_SUCCESS())
        goto out;
#endif

    XMEMSET(aes, 0, sizeof(Aes));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(ivOut, 0, sizeof(ivOut));
    XMEMSET(key, 0x2b, sizeof(key));
    XMEMSET(plain, 0x41, TEST_AES_NONCE_SZ);
#ifdef HAVE_AES_DECRYPT
    XMEMSET(dec, 0, sizeof(Aes));
#endif

#ifdef WOLFSSL_ASYNC_CRYPT
    /* Take the asynchronous submission path, which reports success with
     * WC_PENDING_E rather than 0. A hardware device returns its devId here,
     * so any non-negative value is a successful open. */
    ExpectIntGE(wolfAsync_DevOpen(&devId), 0);
#endif

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_AesInit(aes, NULL, devId), 0);
    ExpectIntEQ(wc_AesGcmSetKey(aes, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesGcmSetIV(aes, GCM_NONCE_MID_SZ, NULL, 0, &rng), 0);

#ifdef HAVE_AES_DECRYPT
    /* Decrypt on its own Aes - some backends use aes->reg as scratch space,
     * so sharing one Aes would perturb the counter under test. */
    ExpectIntEQ(wc_AesInit(dec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(dec, key, sizeof(key)), 0);
#endif

    for (i = 0; i < TEST_AES_NONCE_RECS; i++) {
        ret = wc_AesGcmEncrypt_ex(aes, cipher, plain, TEST_AES_NONCE_SZ,
            ivOut[i], GCM_NONCE_MID_SZ, tag, sizeof(tag), NULL, 0);
    #ifdef WOLFSSL_ASYNC_CRYPT
        ret = wc_AsyncWait(ret, &aes->asyncDev, WC_ASYNC_FLAG_NONE);
    #endif
        ExpectIntEQ(ret, 0);

        /* The reported nonce must differ from every earlier one. */
        for (j = 0; j < i; j++) {
            ExpectIntNE(XMEMCMP(ivOut[i], ivOut[j], GCM_NONCE_MID_SZ), 0);
        }

        /* ...and must be exactly one past the previous nonce. */
        if (i > 0) {
            XMEMCPY(expected, ivOut[i - 1], GCM_NONCE_MID_SZ);
            test_aes_nonce_inc(expected, GCM_NONCE_MID_SZ);
            ExpectIntEQ(XMEMCMP(ivOut[i], expected, GCM_NONCE_MID_SZ), 0);
        }

    #ifdef HAVE_AES_DECRYPT
        /* The reported nonce is the one the ciphertext was produced with. */
        XMEMSET(plainOut, 0, TEST_AES_NONCE_SZ);
        ExpectIntEQ(wc_AesGcmDecrypt(dec, plainOut, cipher,
            TEST_AES_NONCE_SZ, ivOut[i], GCM_NONCE_MID_SZ, tag,
            sizeof(tag), NULL, 0), 0);
        ExpectIntEQ(XMEMCMP(plainOut, plain, TEST_AES_NONCE_SZ), 0);
    #endif
    }

    /* Carry across the low-order boundary: 0x...FFFF must roll into the next
     * higher byte rather than wrapping back onto a used nonce. */
    XMEMSET(extIv, 0x00, sizeof(extIv));
    extIv[GCM_NONCE_MID_SZ - 2] = 0xFF;
    extIv[GCM_NONCE_MID_SZ - 1] = 0xFF;
    ExpectIntEQ(wc_AesGcmSetExtIV(aes, extIv, sizeof(extIv)), 0);

    ret = wc_AesGcmEncrypt_ex(aes, cipher, plain, TEST_AES_NONCE_SZ,
        carryIv[0], GCM_NONCE_MID_SZ, tag, sizeof(tag), NULL, 0);
#ifdef WOLFSSL_ASYNC_CRYPT
    ret = wc_AsyncWait(ret, &aes->asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
    ExpectIntEQ(XMEMCMP(carryIv[0], extIv, GCM_NONCE_MID_SZ), 0);

    ret = wc_AesGcmEncrypt_ex(aes, cipher, plain, TEST_AES_NONCE_SZ,
        carryIv[1], GCM_NONCE_MID_SZ, tag, sizeof(tag), NULL, 0);
#ifdef WOLFSSL_ASYNC_CRYPT
    ret = wc_AsyncWait(ret, &aes->asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
    XMEMCPY(expected, extIv, GCM_NONCE_MID_SZ);
    test_aes_nonce_inc(expected, GCM_NONCE_MID_SZ);
    ExpectIntEQ(XMEMCMP(carryIv[1], expected, GCM_NONCE_MID_SZ), 0);
    ExpectIntNE(XMEMCMP(carryIv[1], carryIv[0], GCM_NONCE_MID_SZ), 0);

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* A nonce cached before the key must survive the set-key. */
    ExpectIntEQ(wc_AesGcmSetExtIV(aes, extIv, sizeof(extIv)), 0);
    ExpectIntEQ(wc_AesGcmSetKey(aes, key, sizeof(key)), 0);
    ret = wc_AesGcmEncrypt_ex(aes, cipher, plain, TEST_AES_NONCE_SZ,
        carryIv[0], GCM_NONCE_MID_SZ, tag, sizeof(tag), NULL, 0);
#ifdef WOLFSSL_ASYNC_CRYPT
    ret = wc_AsyncWait(ret, &aes->asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
    ExpectIntEQ(XMEMCMP(carryIv[0], extIv, GCM_NONCE_MID_SZ), 0);
#endif

#ifdef HAVE_AES_DECRYPT
    wc_AesFree(dec);
#endif
    wc_AesFree(aes);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#ifdef WOLFSSL_ASYNC_CRYPT
    wolfAsync_DevClose(&devId);
#endif

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
out:
#endif
    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    WC_FREE_AES(aes, NULL);
#endif
#ifdef HAVE_AES_DECRYPT
    WC_FREE_VAR(plainOut, NULL);
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    WC_FREE_AES(dec, NULL);
#endif
#endif
#endif /* !NO_AES && HAVE_AESGCM && WOLFSSL_AES_128 && !WC_NO_RNG */
    return EXPECT_RESULT();
}

/*
 * Non-standard (non-96-bit) nonce tests for AES-GCM.
 *
 * NIST SP 800-38D requires a different counter-derivation path when
 * len(IV) != 96 bits (12 bytes): J0 = GHASH_H(IV || pad || len64(IV)).
 * Most hardware accelerators only support the 12-byte fast path, so these
 * tests are skipped on FIPS builds and hardware-only backends.
 *
 * Three sections:
 *  1. 1-byte IV  - FIPS CAVS example vector (AES-128).
 *  2. 60-byte IV - McGrew & Viega Test Case 12 (AES-192).
 *  3. Variable IV length loop (1..GCM_NONCE_MAX_SZ, AES-128): roundtrip and
 *     uniqueness - each distinct IV length must produce distinct ciphertext.
 *  4. Zero-length IV must be rejected with an error.
 */
int test_wc_AesGcmNonStdNonce(void)
{
    EXPECT_DECLS;
/* Hardware accelerators and FIPS mode only support the 12-byte IV fast path
 * and cannot exercise the GHASH-based counter derivation. */
#if !defined(NO_AES) && defined(HAVE_AESGCM) && \
    !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_KCAPI) && \
    !defined(WOLFSSL_DEVCRYPTO_AES)
    /* DEVCRYPTO does not support Non std Nonce */

    /* ------------------------------------------------------------------
     * Section 1: 1-byte IV, AES-128
     * Key, IV, plaintext, AAD, ciphertext, and tag are taken directly from
     * the FIPS CAVS non-96-bit-IV example vectors, also present in
     * wolfcrypt/test/test.c (variable k3/iv3/p3/a3/c3/t3).
     * ------------------------------------------------------------------ */
#ifdef WOLFSSL_AES_128
    {
        static const byte key_1b[AES_128_KEY_SIZE] = {
            0xbb,0x01,0xd7,0x03, 0x81,0x1c,0x10,0x1a,
            0x35,0xe0,0xff,0xd2, 0x91,0xba,0xf2,0x4b
        };
        static const byte iv_1b[1] = { 0xca };
        static const byte pt_1b[AES_128_KEY_SIZE] = {
            0x57,0xce,0x45,0x1f, 0xa5,0xe2,0x35,0xa5,
            0x8e,0x1a,0xa2,0x3b, 0x77,0xcb,0xaf,0xe2
        };
        static const byte aad_1b[AES_128_KEY_SIZE] = {
            0x40,0xfc,0xdc,0xd7, 0x4a,0xd7,0x8b,0xf1,
            0x3e,0x7c,0x60,0x55, 0x50,0x51,0xdd,0x54
        };
        static const byte expCt_1b[AES_128_KEY_SIZE] = {
            0x6b,0x5f,0xb3,0x9d, 0xc1,0xc5,0x7a,0x4f,
            0xf3,0x51,0x4d,0xc2, 0xd5,0xf0,0xd0,0x07
        };
        static const byte expTag_1b[WC_AES_BLOCK_SIZE] = {
            0x06,0x90,0xed,0x01, 0x34,0xdd,0xc6,0x95,
            0x31,0x2e,0x2a,0xf9, 0x57,0x7a,0x1e,0xa6
        };
        Aes enc;
#ifdef HAVE_AES_DECRYPT
        Aes dec;
#endif
        byte ct[AES_128_KEY_SIZE];
        byte tag[WC_AES_BLOCK_SIZE];
#ifdef HAVE_AES_DECRYPT
        byte pt[AES_128_KEY_SIZE];
#endif

        XMEMSET(&enc, 0, sizeof(enc));
        ExpectIntEQ(wc_AesInit(&enc, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&enc, key_1b, sizeof(key_1b)), 0);
        ExpectIntEQ(wc_AesGcmEncrypt(&enc, ct, pt_1b, sizeof(pt_1b),
            iv_1b, sizeof(iv_1b), tag, sizeof(tag),
            aad_1b, sizeof(aad_1b)), 0);
        ExpectBufEQ(ct,  expCt_1b,  sizeof(expCt_1b));
        ExpectBufEQ(tag, expTag_1b, sizeof(expTag_1b));

#ifdef HAVE_AES_DECRYPT
        XMEMSET(&dec, 0, sizeof(dec));
        ExpectIntEQ(wc_AesInit(&dec, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&dec, key_1b, sizeof(key_1b)), 0);
        ExpectIntEQ(wc_AesGcmDecrypt(&dec, pt, ct, sizeof(ct),
            iv_1b, sizeof(iv_1b), tag, sizeof(tag),
            aad_1b, sizeof(aad_1b)), 0);
        ExpectBufEQ(pt, pt_1b, sizeof(pt_1b));
        wc_AesFree(&dec);
#endif
        wc_AesFree(&enc);
    }
#endif /* WOLFSSL_AES_128 */

    /* ------------------------------------------------------------------
     * Section 2: 60-byte IV, AES-192
     * McGrew & Viega Test Case 12 - uses the shared 60-byte plaintext and
     * 20-byte AAD from Test Case 16, but with a 60-byte (non-96-bit) IV.
     * Reference: wolfcrypt/test/test.c vectors k2/iv2/p/a/c2/t2.
     * ------------------------------------------------------------------ */
#ifdef WOLFSSL_AES_192
    {
        static const byte key_60b[AES_192_KEY_SIZE] = {
            0xfe,0xff,0xe9,0x92, 0x86,0x65,0x73,0x1c,
            0x6d,0x6a,0x8f,0x94, 0x67,0x30,0x83,0x08,
            0xfe,0xff,0xe9,0x92, 0x86,0x65,0x73,0x1c
        };
        static const byte iv_60b[60] = {
            0x93,0x13,0x22,0x5d, 0xf8,0x84,0x06,0xe5,
            0x55,0x90,0x9c,0x5a, 0xff,0x52,0x69,0xaa,
            0x6a,0x7a,0x95,0x38, 0x53,0x4f,0x7d,0xa1,
            0xe4,0xc3,0x03,0xd2, 0xa3,0x18,0xa7,0x28,
            0xc3,0xc0,0xc9,0x51, 0x56,0x80,0x95,0x39,
            0xfc,0xf0,0xe2,0x42, 0x9a,0x6b,0x52,0x54,
            0x16,0xae,0xdb,0xf5, 0xa0,0xde,0x6a,0x57,
            0xa6,0x37,0xb3,0x9b
        };
        static const byte pt_60b[60] = {
            0xd9,0x31,0x32,0x25, 0xf8,0x84,0x06,0xe5,
            0xa5,0x59,0x09,0xc5, 0xaf,0xf5,0x26,0x9a,
            0x86,0xa7,0xa9,0x53, 0x15,0x34,0xf7,0xda,
            0x2e,0x4c,0x30,0x3d, 0x8a,0x31,0x8a,0x72,
            0x1c,0x3c,0x0c,0x95, 0x95,0x68,0x09,0x53,
            0x2f,0xcf,0x0e,0x24, 0x49,0xa6,0xb5,0x25,
            0xb1,0x6a,0xed,0xf5, 0xaa,0x0d,0xe6,0x57,
            0xba,0x63,0x7b,0x39
        };
        static const byte aad_60b[20] = {
            0xfe,0xed,0xfa,0xce, 0xde,0xad,0xbe,0xef,
            0xfe,0xed,0xfa,0xce, 0xde,0xad,0xbe,0xef,
            0xab,0xad,0xda,0xd2
        };
        static const byte expCt_60b[60] = {
            0xd2,0x7e,0x88,0x68, 0x1c,0xe3,0x24,0x3c,
            0x48,0x30,0x16,0x5a, 0x8f,0xdc,0xf9,0xff,
            0x1d,0xe9,0xa1,0xd8, 0xe6,0xb4,0x47,0xef,
            0x6e,0xf7,0xb7,0x98, 0x28,0x66,0x6e,0x45,
            0x81,0xe7,0x90,0x12, 0xaf,0x34,0xdd,0xd9,
            0xe2,0xf0,0x37,0x58, 0x9b,0x29,0x2d,0xb3,
            0xe6,0x7c,0x03,0x67, 0x45,0xfa,0x22,0xe7,
            0xe9,0xb7,0x37,0x3b
        };
        static const byte expTag_60b[WC_AES_BLOCK_SIZE] = {
            0xdc,0xf5,0x66,0xff, 0x29,0x1c,0x25,0xbb,
            0xb8,0x56,0x8f,0xc3, 0xd3,0x76,0xa6,0xd9
        };
        Aes enc;
#ifdef HAVE_AES_DECRYPT
        Aes dec;
#endif
        byte ct[60];
        byte tag[WC_AES_BLOCK_SIZE];
#ifdef HAVE_AES_DECRYPT
        byte pt[60];
#endif

        XMEMSET(&enc, 0, sizeof(enc));
        ExpectIntEQ(wc_AesInit(&enc, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&enc, key_60b, sizeof(key_60b)), 0);
        ExpectIntEQ(wc_AesGcmEncrypt(&enc, ct, pt_60b, sizeof(pt_60b),
            iv_60b, sizeof(iv_60b), tag, sizeof(tag),
            aad_60b, sizeof(aad_60b)), 0);
        ExpectBufEQ(ct,  expCt_60b,  sizeof(expCt_60b));
        ExpectBufEQ(tag, expTag_60b, sizeof(expTag_60b));

#ifdef HAVE_AES_DECRYPT
        XMEMSET(&dec, 0, sizeof(dec));
        ExpectIntEQ(wc_AesInit(&dec, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&dec, key_60b, sizeof(key_60b)), 0);
        ExpectIntEQ(wc_AesGcmDecrypt(&dec, pt, ct, sizeof(ct),
            iv_60b, sizeof(iv_60b), tag, sizeof(tag),
            aad_60b, sizeof(aad_60b)), 0);
        ExpectBufEQ(pt, pt_60b, sizeof(pt_60b));
        wc_AesFree(&dec);
#endif
        wc_AesFree(&enc);
    }
#endif /* WOLFSSL_AES_192 */

    /* ------------------------------------------------------------------
     * Section 3: Variable IV length loop, AES-128
     * Iterates IV lengths 1..GCM_NONCE_MAX_SZ.  For each length:
     *  - Encrypt succeeds and produces a full-length ciphertext.
     *  - Decrypt recovers the original plaintext (auth-tag verification).
     *  - Adjacent IV lengths produce different ciphertext (uniqueness).
     * ------------------------------------------------------------------ */
#ifdef WOLFSSL_AES_128
    {
        static const byte key_var[AES_128_KEY_SIZE] = {
            0xfe,0xff,0xe9,0x92, 0x86,0x65,0x73,0x1c,
            0x6d,0x6a,0x8f,0x94, 0x67,0x30,0x83,0x08
        };
        /* IV material: reuse the key bytes, take the first ivLen bytes. */
        static const byte ivMat[GCM_NONCE_MAX_SZ] = {
            0xfe,0xff,0xe9,0x92, 0x86,0x65,0x73,0x1c,
            0x6d,0x6a,0x8f,0x94, 0x67,0x30,0x83,0x08
        };
        static const byte plain_var[AES_128_KEY_SIZE] = {
            0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
            0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f
        };
        Aes enc;
        byte ct[AES_128_KEY_SIZE];
        byte ctPrev[AES_128_KEY_SIZE]; /* ciphertext from previous ivLen */
        byte tag[WC_AES_BLOCK_SIZE];
#ifdef HAVE_AES_DECRYPT
        byte ptOut[AES_128_KEY_SIZE];
#endif
        word32 ivLen;
        int hasPrev = 0;

        XMEMSET(&enc, 0, sizeof(enc));
        ExpectIntEQ(wc_AesInit(&enc, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&enc, key_var, sizeof(key_var)), 0);

        for (ivLen = 1;
             ivLen <= GCM_NONCE_MAX_SZ && EXPECT_SUCCESS();
             ivLen++) {
            XMEMSET(ct,  0, sizeof(ct));
            XMEMSET(tag, 0, sizeof(tag));

            ExpectIntEQ(wc_AesGcmEncrypt(&enc, ct, plain_var,
                sizeof(plain_var), ivMat, ivLen, tag, sizeof(tag),
                NULL, 0), 0);

            /* Adjacent IV lengths must produce distinct ciphertext. */
            if (hasPrev) {
                ExpectIntNE(XMEMCMP(ct, ctPrev, sizeof(ct)), 0);
            }
            XMEMCPY(ctPrev, ct, sizeof(ct));
            hasPrev = 1;

#ifdef HAVE_AES_DECRYPT
            XMEMSET(ptOut, 0, sizeof(ptOut));
            ExpectIntEQ(wc_AesGcmDecrypt(&enc, ptOut, ct, sizeof(ct),
                ivMat, ivLen, tag, sizeof(tag), NULL, 0), 0);
            ExpectBufEQ(ptOut, plain_var, sizeof(plain_var));
#endif
        }
        wc_AesFree(&enc);
    }
#endif /* WOLFSSL_AES_128 */

    /* ------------------------------------------------------------------
     * Section 4: Zero-length IV must be rejected.
     * ------------------------------------------------------------------ */
#ifdef WOLFSSL_AES_128
    {
        static const byte key_z[AES_128_KEY_SIZE] = { 0 };
        static const byte pt_z[1] = { 0 };
        Aes enc;
        byte ct[1];
        byte tag[WC_AES_BLOCK_SIZE];

        XMEMSET(&enc, 0, sizeof(enc));
        ExpectIntEQ(wc_AesInit(&enc, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&enc, key_z, sizeof(key_z)), 0);
#ifdef HAVE_SELFTEST
        ExpectIntEQ(wc_AesGcmEncrypt(&enc, ct, pt_z, sizeof(pt_z),
            NULL, 0, tag, sizeof(tag), NULL, 0), 0);
#else
        ExpectIntNE(wc_AesGcmEncrypt(&enc, ct, pt_z, sizeof(pt_z),
            NULL, 0, tag, sizeof(tag), NULL, 0), 0);
#endif
        wc_AesFree(&enc);
    }
#endif

#endif /* !NO_AES && HAVE_AESGCM && !HAVE_FIPS && !HW */
    return EXPECT_RESULT();
} /* END test_wc_AesGcmNonStdNonce */

/*
 * Testing streaming AES-GCM API.
 */
int test_wc_AesGcmStream(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_128) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_AESGCM_STREAM)
    int i;
    WC_RNG rng[1];
    Aes aesEnc[1];
    Aes aesDec[1];
    byte tag[WC_AES_BLOCK_SIZE];
    byte in[WC_AES_BLOCK_SIZE * 3 + 2] = { 0, };
    byte out[WC_AES_BLOCK_SIZE * 3 + 2];
    byte plain[WC_AES_BLOCK_SIZE * 3 + 2];
    byte aad[WC_AES_BLOCK_SIZE * 3 + 2] = { 0, };
    byte key[AES_128_KEY_SIZE] = { 0, };
    byte iv[AES_IV_SIZE] = { 1, };
    byte ivOut[AES_IV_SIZE];
    static const byte expTagAAD1[WC_AES_BLOCK_SIZE] = {
        0x6c, 0x35, 0xe6, 0x7f, 0x59, 0x9e, 0xa9, 0x2f,
        0x27, 0x2d, 0x5f, 0x8e, 0x7e, 0x42, 0xd3, 0x05
    };
    static const byte expTagPlain1[WC_AES_BLOCK_SIZE] = {
        0x24, 0xba, 0x57, 0x95, 0xd0, 0x27, 0x9e, 0x78,
        0x3a, 0x88, 0x4c, 0x0a, 0x5d, 0x50, 0x23, 0xd1
    };
    static const byte expTag[WC_AES_BLOCK_SIZE] = {
        0x22, 0x91, 0x70, 0xad, 0x42, 0xc3, 0xad, 0x96,
        0xe0, 0x31, 0x57, 0x60, 0xb7, 0x92, 0xa3, 0x6d
    };

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(&aesEnc, 0, sizeof(Aes));
    XMEMSET(&aesDec, 0, sizeof(Aes));

    /* Create a random for generating IV/nonce. */
    ExpectIntEQ(wc_InitRng(rng), 0);

    /* Initialize data structures. */
    ExpectIntEQ(wc_AesInit(aesEnc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesInit(aesDec, NULL, INVALID_DEVID), 0);

    /* BadParameters to streaming init. */
    ExpectIntEQ(wc_AesGcmEncryptInit(NULL, NULL, 0, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptInit(NULL, NULL, 0, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptInit(aesEnc, NULL, AES_128_KEY_SIZE, NULL,
        0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptInit(aesEnc, NULL, 0, NULL, GCM_NONCE_MID_SZ),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Bad parameters to encrypt update. */
    ExpectIntEQ(wc_AesGcmEncryptUpdate(NULL, NULL, NULL, 0, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, NULL, NULL, 1, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, NULL, in, 1, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, out, NULL, 1, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, NULL, NULL, 0, NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Bad parameters to decrypt update. */
    ExpectIntEQ(wc_AesGcmDecryptUpdate(NULL, NULL, NULL, 0, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, NULL, NULL, 1, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, NULL, in, 1, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, out, NULL, 1, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, NULL, NULL, 0, NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Bad parameters to encrypt final. */
    ExpectIntEQ(wc_AesGcmEncryptFinal(NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmEncryptFinal(NULL, tag, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmEncryptFinal(NULL, NULL, WC_AES_BLOCK_SIZE),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesEnc, tag, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesEnc, NULL, WC_AES_BLOCK_SIZE),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesEnc, tag, WC_AES_BLOCK_SIZE + 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Bad parameters to decrypt final. */
    ExpectIntEQ(wc_AesGcmDecryptFinal(NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptFinal(NULL, tag, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptFinal(NULL, NULL, WC_AES_BLOCK_SIZE),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptFinal(aesDec, tag, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptFinal(aesDec, NULL, WC_AES_BLOCK_SIZE),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmDecryptFinal(aesDec, tag, WC_AES_BLOCK_SIZE + 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Check calling final before setting key fails. */
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesEnc, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesDec, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(MISSING_KEY));
    /* Check calling update before setting key else fails. */
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, NULL, NULL, 0, aad, 1),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, NULL, NULL, 0, aad, 1),
        WC_NO_ERR_TRACE(MISSING_KEY));

    /* Set key but not IV. */
    ExpectIntEQ(wc_AesGcmInit(aesEnc, key, sizeof(key), NULL, 0), 0);
    ExpectIntEQ(wc_AesGcmInit(aesDec, key, sizeof(key), NULL, 0), 0);
    /* Check calling final before setting IV fails. */
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesEnc, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(MISSING_IV));
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesDec, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(MISSING_IV));
    /* Check calling update before setting IV else fails. */
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, NULL, NULL, 0, aad, 1),
        WC_NO_ERR_TRACE(MISSING_IV));
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, NULL, NULL, 0, aad, 1),
        WC_NO_ERR_TRACE(MISSING_IV));

    /* Set IV using fixed part IV and external IV APIs. */
    ExpectIntEQ(wc_AesGcmSetIV(aesEnc, GCM_NONCE_MID_SZ, iv, AES_IV_FIXED_SZ,
        rng), 0);
    ExpectIntEQ(wc_AesGcmEncryptInit_ex(aesEnc, NULL, 0, ivOut,
        GCM_NONCE_MID_SZ), 0);
    ExpectIntEQ(wc_AesGcmSetExtIV(aesDec, ivOut, GCM_NONCE_MID_SZ), 0);
    ExpectIntEQ(wc_AesGcmInit(aesDec, NULL, 0, NULL, 0), 0);
    /* Encrypt and decrypt data. */
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, out, in, 1, aad, 1), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, plain, out, 1, aad, 1), 0);
    ExpectIntEQ(XMEMCMP(plain, in, 1), 0);
    /* Finalize and check tag matches. */
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesEnc, tag, WC_AES_BLOCK_SIZE), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aesDec, tag, WC_AES_BLOCK_SIZE), 0);

    /* Set key and IV through streaming init API. */
    wc_AesFree(aesEnc);
    wc_AesFree(aesDec);
    ExpectIntEQ(wc_AesInit(aesEnc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesInit(aesDec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(aesEnc, key, sizeof(key), iv, AES_IV_SIZE), 0);
    ExpectIntEQ(wc_AesGcmInit(aesDec, key, sizeof(key), iv, AES_IV_SIZE), 0);
    /* Encrypt/decrypt one block and AAD of one block. */
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, out, in, WC_AES_BLOCK_SIZE, aad,
        WC_AES_BLOCK_SIZE), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, plain, out, WC_AES_BLOCK_SIZE,
        aad, WC_AES_BLOCK_SIZE), 0);
    ExpectIntEQ(XMEMCMP(plain, in, WC_AES_BLOCK_SIZE), 0);
    /* Finalize and check tag matches. */
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesEnc, tag, WC_AES_BLOCK_SIZE), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aesDec, tag, WC_AES_BLOCK_SIZE), 0);

    /* Set key and IV through streaming init API. */
    wc_AesFree(aesEnc);
    wc_AesFree(aesDec);
    ExpectIntEQ(wc_AesInit(aesEnc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesInit(aesDec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(aesEnc, key, sizeof(key), iv, AES_IV_SIZE), 0);
    ExpectIntEQ(wc_AesGcmInit(aesDec, key, sizeof(key), iv, AES_IV_SIZE), 0);
    /* No data to encrypt/decrypt one byte of AAD. */
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, NULL, NULL, 0, aad, 1), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, NULL, NULL, 0, aad, 1), 0);
    /* Finalize and check tag matches. */
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesEnc, tag, WC_AES_BLOCK_SIZE), 0);
    ExpectIntEQ(XMEMCMP(tag, expTagAAD1, WC_AES_BLOCK_SIZE), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aesDec, tag, WC_AES_BLOCK_SIZE), 0);

    /* Set key and IV through streaming init API. */
    wc_AesFree(aesEnc);
    wc_AesFree(aesDec);
    ExpectIntEQ(wc_AesInit(aesEnc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesInit(aesDec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(aesEnc, key, sizeof(key), iv, AES_IV_SIZE), 0);
    ExpectIntEQ(wc_AesGcmInit(aesDec, key, sizeof(key), iv, AES_IV_SIZE), 0);
    /* Encrypt/decrypt one byte and no AAD. */
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, out, in, 1, NULL, 0), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, plain, out, 1, NULL, 0), 0);
    ExpectIntEQ(XMEMCMP(plain, in, 1), 0);
    /* Finalize and check tag matches. */
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesEnc, tag, WC_AES_BLOCK_SIZE), 0);
    ExpectIntEQ(XMEMCMP(tag, expTagPlain1, WC_AES_BLOCK_SIZE), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aesDec, tag, WC_AES_BLOCK_SIZE), 0);

    /* Set key and IV through streaming init API. */
    wc_AesFree(aesEnc);
    wc_AesFree(aesDec);
    ExpectIntEQ(wc_AesInit(aesEnc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesInit(aesDec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(aesEnc, key, sizeof(key), iv, AES_IV_SIZE), 0);
    ExpectIntEQ(wc_AesGcmInit(aesDec, key, sizeof(key), iv, AES_IV_SIZE), 0);
    /* Encryption AES is one byte at a time */
    for (i = 0; i < (int)sizeof(aad); i++) {
        ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, NULL, NULL, 0, aad + i, 1),
            0);
    }
    for (i = 0; i < (int)sizeof(in); i++) {
        ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, out + i, in + i, 1, NULL, 0),
            0);
    }
    /* Decryption AES is two bytes at a time */
    for (i = 0; i < (int)sizeof(aad); i += 2) {
        ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, NULL, NULL, 0, aad + i, 2),
            0);
    }
    for (i = 0; i < (int)sizeof(aad); i += 2) {
        ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, plain + i, out + i, 2, NULL,
            0), 0);
    }
    ExpectIntEQ(XMEMCMP(plain, in, sizeof(in)), 0);
    /* Finalize and check tag matches. */
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesEnc, tag, WC_AES_BLOCK_SIZE), 0);
    ExpectIntEQ(XMEMCMP(tag, expTag, WC_AES_BLOCK_SIZE), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aesDec, tag, WC_AES_BLOCK_SIZE), 0);

    /* Check streaming encryption can be decrypted with one shot. */
    wc_AesFree(aesDec);
    ExpectIntEQ(wc_AesInit(aesDec, NULL, INVALID_DEVID), 0);
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* An IV set before the key is kept for it; a long one cannot be. */
    ExpectIntEQ(wc_AesGcmInit(aesDec, NULL, 0, iv, AES_IV_SIZE), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, plain, out, sizeof(in), aad,
        sizeof(aad)), WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_AesGcmInit(aesDec, NULL, 0, aad, sizeof(aad)),
        WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_AesGcmInit(aesDec, key, sizeof(key), NULL, 0), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, plain, out, sizeof(in), aad,
        sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aesDec, tag, WC_AES_BLOCK_SIZE), 0);
    ExpectBufEQ(plain, in, sizeof(in));

    /* With wc_AesGcmSetKey() the IV waits for the next init. */
    wc_AesFree(aesDec);
    ExpectIntEQ(wc_AesInit(aesDec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(aesDec, NULL, 0, iv, AES_IV_SIZE), 0);
    ExpectIntEQ(wc_AesGcmSetKey(aesDec, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, plain, out, sizeof(in), aad,
        sizeof(aad)), WC_NO_ERR_TRACE(MISSING_IV));
    ExpectIntEQ(wc_AesGcmInit(aesDec, NULL, 0, NULL, 0), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, plain, out, sizeof(in), aad,
        sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aesDec, tag, WC_AES_BLOCK_SIZE), 0);
    ExpectBufEQ(plain, in, sizeof(in));

    /* A new key drops the counter state set up under the old one. */
    ExpectIntEQ(wc_AesGcmInit(aesDec, key, sizeof(key), iv, AES_IV_SIZE), 0);
    ExpectIntEQ(wc_AesGcmSetKey(aesDec, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aesDec, plain, out, sizeof(in), aad,
        sizeof(aad)), WC_NO_ERR_TRACE(MISSING_IV));
#endif
    ExpectIntEQ(wc_AesGcmInit(aesDec, key, sizeof(key), iv, AES_IV_SIZE), 0);
    ExpectIntEQ(wc_AesGcmSetKey(aesDec, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesGcmDecrypt(aesDec, plain, out, sizeof(in), iv,
        AES_IV_SIZE, tag, WC_AES_BLOCK_SIZE, aad, sizeof(aad)), 0);
    ExpectIntEQ(XMEMCMP(plain, in, sizeof(in)), 0);

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* The nonce from wc_AesGcmSetIV() survives the key given to _ex. */
    wc_AesFree(aesEnc);
    ExpectIntEQ(wc_AesInit(aesEnc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetIV(aesEnc, GCM_NONCE_MID_SZ, iv, AES_IV_FIXED_SZ,
        rng), 0);
    ExpectIntEQ(wc_AesGcmEncryptInit_ex(aesEnc, key, sizeof(key), ivOut,
        GCM_NONCE_MID_SZ), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aesEnc, out, in, sizeof(in), aad,
        sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aesEnc, tag, WC_AES_BLOCK_SIZE), 0);
    ExpectIntEQ(wc_AesGcmDecrypt(aesDec, plain, out, sizeof(in), ivOut,
        GCM_NONCE_MID_SZ, tag, WC_AES_BLOCK_SIZE, aad, sizeof(aad)), 0);
    ExpectBufEQ(plain, in, sizeof(in));
#endif

    wc_AesFree(aesEnc);
    wc_AesFree(aesDec);
    wc_FreeRng(rng);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesGcmStream */

/*******************************************************************************
 * AES-GCM streaming mid-stream state corruption
 ******************************************************************************/

/*
 * Verify that the AES-GCM streaming API enforces its state flags even when
 * they are cleared after a streaming session has already been started.
 *
 * The state is represented by three bitfields in struct Aes:
 *   gcmKeySet  - set by wc_AesGcmInit/SetKey
 *   nonceSet   - set by wc_AesGcmInit (when an IV is provided)
 *   ctrSet     - set once the keystream counter has been initialised
 *
 * Clearing these fields mid-stream simulates either a software bug or a
 * deliberate tampering attempt, and the API must detect and reject it.
 */
int test_wc_AesGcmStream_MidStreamState(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    defined(WOLFSSL_AESGCM_STREAM)
    static const byte key[AES_128_KEY_SIZE] = { 0 };
    static const byte iv[GCM_NONCE_MID_SZ]  = { 1 };
    static const byte aad[4] = { 0xfe, 0xed, 0xfa, 0xce };
    static const byte in[4]  = { 0x00, 0x01, 0x02, 0x03 };
    Aes aes[1];
    byte out[4];
    byte tag[WC_AES_BLOCK_SIZE];

    XMEMSET(aes, 0, sizeof(Aes));
    ExpectIntEQ(wc_AesInit(aes, NULL, INVALID_DEVID), 0);

    /* ------------------------------------------------------------------
     * Test 1: clear gcmKeySet after streaming has started -> MISSING_KEY
     * ------------------------------------------------------------------ */
    ExpectIntEQ(wc_AesGcmInit(aes, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes, out, in, sizeof(in),
        aad, sizeof(aad)), 0);
    /* Corrupt the key-set flag mid-stream. */
    aes->gcmKeySet = 0;
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(MISSING_KEY));

    /* ------------------------------------------------------------------
     * Test 2: clear nonceSet after streaming has started -> MISSING_IV
     * ------------------------------------------------------------------ */
    ExpectIntEQ(wc_AesGcmInit(aes, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes, out, in, sizeof(in),
        aad, sizeof(aad)), 0);
    /* Corrupt the nonce-set flag mid-stream. */
    aes->nonceSet = 0;
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(MISSING_IV));

#ifdef HAVE_AES_DECRYPT
    /* ------------------------------------------------------------------
     * Test 3: clear gcmKeySet during a decrypt session -> MISSING_KEY
     * ------------------------------------------------------------------ */
    ExpectIntEQ(wc_AesGcmDecryptInit(aes, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aes, out, in, sizeof(in),
        aad, sizeof(aad)), 0);
    aes->gcmKeySet = 0;
    ExpectIntEQ(wc_AesGcmDecryptFinal(aes, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(MISSING_KEY));
#endif

    wc_AesFree(aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesGcmStream_MidStreamState */

/*******************************************************************************
 * AES-GCM streaming re-initialization after Final
 ******************************************************************************/

/*
 * Verify that an AES-GCM streaming context can be re-initialized and reused
 * after wc_AesGcmEncryptFinal / wc_AesGcmDecryptFinal.
 *
 * wc_AesGcmInit resets the GHASH accumulator and running-length counters
 * (aSz, cSz, over) and re-initialises the keystream counter, so calling it
 * again after Final must produce a clean new session.
 *
 *  1. Re-init with the same key and IV produces identical ciphertext and tag.
 *  2. Re-init with a different IV produces different ciphertext and tag.
 *  3. Re-init after an abandoned session (Init but no Final) also works.
 *  4. Decrypt re-init: re-initialise the decrypt context and recover plaintext.
 */
int test_wc_AesGcmStream_ReinitAfterFinal(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    defined(WOLFSSL_AESGCM_STREAM)
    static const byte key[AES_128_KEY_SIZE] = {
        0xfe,0xff,0xe9,0x92, 0x86,0x65,0x73,0x1c,
        0x6d,0x6a,0x8f,0x94, 0x67,0x30,0x83,0x08
    };
    static const byte iv1[GCM_NONCE_MID_SZ] = {
        0xca,0xfe,0xba,0xbe, 0xfa,0xce,0xdb,0xad,
        0xde,0xca,0xf8,0x88
    };
    /* Different IV - last byte changed. */
    static const byte iv2[GCM_NONCE_MID_SZ] = {
        0xca,0xfe,0xba,0xbe, 0xfa,0xce,0xdb,0xad,
        0xde,0xca,0xf8,0x89
    };
    static const byte aad[20] = {
        0xfe,0xed,0xfa,0xce, 0xde,0xad,0xbe,0xef,
        0xfe,0xed,0xfa,0xce, 0xde,0xad,0xbe,0xef,
        0xab,0xad,0xda,0xd2
    };
    static const byte plain[16] = {
        0xd9,0x31,0x32,0x25, 0xf8,0x84,0x06,0xe5,
        0xa5,0x59,0x09,0xc5, 0xaf,0xf5,0x26,0x9a
    };
    Aes enc[1];
#ifdef HAVE_AES_DECRYPT
    Aes dec[1];
#endif
    byte ct1[sizeof(plain)], ct2[sizeof(plain)], ct3[sizeof(plain)];
    byte tag1[WC_AES_BLOCK_SIZE], tag2[WC_AES_BLOCK_SIZE],
         tag3[WC_AES_BLOCK_SIZE];
#ifdef HAVE_AES_DECRYPT
    byte pt[sizeof(plain)];
#endif

    XMEMSET(enc, 0, sizeof(Aes));
    ExpectIntEQ(wc_AesInit(enc, NULL, INVALID_DEVID), 0);

    /* ---- Session 1: baseline ---- */
    ExpectIntEQ(wc_AesGcmInit(enc, key, sizeof(key), iv1, sizeof(iv1)), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(enc, ct1, plain, sizeof(plain),
        aad, sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(enc, tag1, sizeof(tag1)), 0);

    /* ---- Session 2: re-init with same key and IV -> must match ---- */
    ExpectIntEQ(wc_AesGcmInit(enc, key, sizeof(key), iv1, sizeof(iv1)), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(enc, ct2, plain, sizeof(plain),
        aad, sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(enc, tag2, sizeof(tag2)), 0);
    ExpectBufEQ(ct2,  ct1,  sizeof(ct1));
    ExpectBufEQ(tag2, tag1, sizeof(tag1));

    /* ---- Session 3: re-init with different IV -> must differ ---- */
    ExpectIntEQ(wc_AesGcmInit(enc, key, sizeof(key), iv2, sizeof(iv2)), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(enc, ct3, plain, sizeof(plain),
        aad, sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(enc, tag3, sizeof(tag3)), 0);
    ExpectIntNE(XMEMCMP(ct3,  ct1,  sizeof(ct1)),  0);
    ExpectIntNE(XMEMCMP(tag3, tag1, sizeof(tag1)), 0);

    /* ---- Session 4: re-init after abandoned session ----
     * Start a session (Init + Update) but never call Final, then re-init. */
    ExpectIntEQ(wc_AesGcmInit(enc, key, sizeof(key), iv2, sizeof(iv2)), 0);
    /* partial update - abandon without Final */
    ExpectIntEQ(wc_AesGcmEncryptUpdate(enc, ct3, plain, sizeof(plain),
        aad, sizeof(aad)), 0);
    /* Re-init with iv1 - must produce session-1 output. */
    ExpectIntEQ(wc_AesGcmInit(enc, key, sizeof(key), iv1, sizeof(iv1)), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(enc, ct2, plain, sizeof(plain),
        aad, sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(enc, tag2, sizeof(tag2)), 0);
    ExpectBufEQ(ct2,  ct1,  sizeof(ct1));
    ExpectBufEQ(tag2, tag1, sizeof(tag1));

    wc_AesFree(enc);

#ifdef HAVE_AES_DECRYPT
    /* ---- Decrypt: re-init recovers plaintext on each session ---- */
    XMEMSET(dec, 0, sizeof(Aes));
    ExpectIntEQ(wc_AesInit(dec, NULL, INVALID_DEVID), 0);

    /* Session A: decrypt ct1 with iv1 -> plaintext. */
    ExpectIntEQ(wc_AesGcmDecryptInit(dec, key, sizeof(key), iv1, sizeof(iv1)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(dec, pt, ct1, sizeof(ct1),
        aad, sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(dec, tag1, sizeof(tag1)), 0);
    ExpectBufEQ(pt, plain, sizeof(plain));

    /* Session B: re-init and decrypt again -> same plaintext. */
    ExpectIntEQ(wc_AesGcmDecryptInit(dec, key, sizeof(key), iv1, sizeof(iv1)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(dec, pt, ct1, sizeof(ct1),
        aad, sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(dec, tag1, sizeof(tag1)), 0);
    ExpectBufEQ(pt, plain, sizeof(plain));

    wc_AesFree(dec);
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesGcmStream_ReinitAfterFinal */

/*
 * MC/DC for the stream wc_AesGcmEncryptFinal() invocation-count guard
 * (aes.c, stream builds):
 *
 *   if ((ret == 0) && aes->ctrSet && (aes->aSz == 0) && (aes->cSz == 0))
 *       ret = GcmCountInvocation(aes);
 *
 * State model (verified against the source):
 *   - wc_AesGcmInit() with an IV sets gcmKeySet and nonceSet only.
 *   - wc_AesGcmSetIV() sets ctrSet and nonceSz only, not nonceSet.
 *   - clang-21's MC/DC pair analysis only pairs a vector with another one
 *     when every operand not varied is evaluated in at least one of the two
 *     vectors, so each operand below is paired against a row where the rest
 *     of the chain is fully evaluated.
 *
 * Vectors:
 *   A (T,T,T,T): IV at init + SetIV, no AAD, no data -> guard counts.
 *   B (T,T,F,T): same, AAD only.
 *   C (T,T,T,F): same, data only.
 *   D (F,-,-,-): same, bad tag size -> BAD_FUNC_ARG before the guard body.
 *   E (F,-,-,-): key only + SetIV (no nonceSet) -> MISSING_IV.
 *   F (T,F,-,-): IV at init, no SetIV -> ctrSet still 0, guard skipped.
 *
 * FIPS builds before v7 and the --enable-selftest build compile the
 * boundary aes.c, whose stream wc_AesGcmEncryptFinal() path never calls
 * the invocation-count guard, so the counter vectors do not hold there.
 */
int test_wc_AesGcmStreamMcdc(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_128) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_AESGCM_STREAM) && !defined(WC_NO_RNG) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST)
    WC_RNG rng[1];
    Aes aes[1];
    byte key[AES_128_KEY_SIZE] = { 0 };
    byte iv[AES_IV_SIZE] = { 1 };
    byte in[WC_AES_BLOCK_SIZE] = { 0 };
    byte out[WC_AES_BLOCK_SIZE];
    byte aad[8] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11 };
    byte tag[WC_AES_BLOCK_SIZE];

    XMEMSET(rng, 0, sizeof(WC_RNG));
    XMEMSET(aes, 0, sizeof(Aes));
    ExpectIntEQ(wc_InitRng(rng), 0);

    /* A (T,T,T,T): IV at init, SetIV for ctrSet, no AAD, no data -> the
     * guard counts the invocation. */
    ExpectIntEQ(wc_AesInit(aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(aes, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmSetIV(aes, GCM_NONCE_MID_SZ, NULL, 0, rng), 0);
    ExpectIntEQ(aes->invokeCtr[0], 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, tag, sizeof(tag)), 0);
    ExpectIntEQ(aes->invokeCtr[0], 1);
    wc_AesFree(aes);

    /* B (T,T,F,T): AAD only, no data. */
    ExpectIntEQ(wc_AesInit(aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(aes, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmSetIV(aes, GCM_NONCE_MID_SZ, NULL, 0, rng), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes, NULL, NULL, 0, aad,
        sizeof(aad)), 0);
    ExpectIntEQ(aes->invokeCtr[0], 1);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, tag, sizeof(tag)), 0);
    ExpectIntEQ(aes->invokeCtr[0], 1);
    wc_AesFree(aes);

    /* C (T,T,T,F): data only, no AAD. */
    ExpectIntEQ(wc_AesInit(aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(aes, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmSetIV(aes, GCM_NONCE_MID_SZ, NULL, 0, rng), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes, out, in, sizeof(in), NULL, 0),
        0);
    ExpectIntEQ(aes->invokeCtr[0], 1);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, tag, sizeof(tag)), 0);
    ExpectIntEQ(aes->invokeCtr[0], 1);
    wc_AesFree(aes);

    /* D (F,-,-,-): an invalid tag size fails before the guard body. */
    ExpectIntEQ(wc_AesInit(aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(aes, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmSetIV(aes, GCM_NONCE_MID_SZ, NULL, 0, rng), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, tag, WC_AES_BLOCK_SIZE + 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesFree(aes);

    /* E (F,-,-,-): no IV at init, SetIV does not set nonceSet -> MISSING_IV. */
    ExpectIntEQ(wc_AesInit(aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(aes, key, sizeof(key), NULL, 0), 0);
    ExpectIntEQ(wc_AesGcmSetIV(aes, GCM_NONCE_MID_SZ, NULL, 0, rng), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(MISSING_IV));
    wc_AesFree(aes);

    /* F (T,F,-,-): IV at init but no SetIV: ret is 0, ctrSet is still 0,
     * the guard is skipped and the tag is produced. */
    ExpectIntEQ(wc_AesInit(aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(aes, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, tag, sizeof(tag)), 0);
    ExpectIntEQ(aes->invokeCtr[0], 0);
    wc_AesFree(aes);

    wc_FreeRng(rng);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesGcmStreamMcdc */

int test_wc_AesGcmStream_BadAuthTag(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(HAVE_AES_DECRYPT) && \
    defined(WOLFSSL_AES_128) && defined(WOLFSSL_AESGCM_STREAM)
    static const byte key[AES_128_KEY_SIZE] = {
        0xfe,0xff,0xe9,0x92, 0x86,0x65,0x73,0x1c,
        0x6d,0x6a,0x8f,0x94, 0x67,0x30,0x83,0x08
    };
    static const byte iv[GCM_NONCE_MID_SZ] = {
        0xca,0xfe,0xba,0xbe, 0xfa,0xce,0xdb,0xad,
        0xde,0xca,0xf8,0x88
    };
    static const byte aad[20] = {
        0xfe,0xed,0xfa,0xce, 0xde,0xad,0xbe,0xef,
        0xfe,0xed,0xfa,0xce, 0xde,0xad,0xbe,0xef,
        0xab,0xad,0xda,0xd2
    };
    static const byte plain[16] = {
        0xd9,0x31,0x32,0x25, 0xf8,0x84,0x06,0xe5,
        0xa5,0x59,0x09,0xc5, 0xaf,0xf5,0x26,0x9a
    };
    Aes enc[1];
    Aes dec[1];
    byte ct[sizeof(plain)];
    byte pt[sizeof(plain)];
    byte tag[WC_AES_BLOCK_SIZE];
    byte bad_aad[sizeof(aad)];

    XMEMSET(enc, 0, sizeof(Aes));
    XMEMSET(dec, 0, sizeof(Aes));
    XMEMSET(tag, 0, sizeof(tag));

    ExpectIntEQ(wc_AesInit(enc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(enc, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(enc, ct, plain, sizeof(plain),
        aad, sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(enc, tag, sizeof(tag)), 0);
    wc_AesFree(enc);

    tag[0] ^= 0x01;

    ExpectIntEQ(wc_AesInit(dec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmDecryptInit(dec, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(dec, pt, ct, sizeof(ct),
        aad, sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(dec, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    wc_AesFree(dec);

    tag[0] ^= 0x01;
    XMEMCPY(bad_aad, aad, sizeof(aad));
    bad_aad[0] ^= 0x01;
    ExpectIntEQ(wc_AesInit(dec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmDecryptInit(dec, key, sizeof(key), iv, sizeof(iv)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(dec, pt, ct, sizeof(ct),
        bad_aad, sizeof(bad_aad)), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(dec, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    wc_AesFree(dec);
#endif
    return EXPECT_RESULT();
}

/*
 * Verify that streaming decryption does not replace the IV managed by
 * wc_AesGcmSetExtIV() / wc_AesGcmSetIV() on the same Aes object.
 *
 *  1. A message received with the peer's IV, even one rejected for a bad tag,
 *     does not make the next outgoing message reuse that IV.
 *  2. A message received with the peer's IV is decrypted with that IV, for an
 *     IV of GCM_NONCE_MID_SZ and for one longer than a block, and the next
 *     outgoing message still uses the next managed IV.
 *  3. With a managed IV and no key, an IV passed in is rejected with
 *     MISSING_KEY instead of being dropped or replacing the managed IV.
 */
int test_wc_AesGcmStream_DecryptKeepsManagedIv(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    defined(WOLFSSL_AESGCM_STREAM) && defined(HAVE_AES_DECRYPT) && \
    !defined(HAVE_SELFTEST) && !defined(WC_NO_RNG) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0))
    Aes  aes[1];
    Aes  aes2[1];
    Aes  peer[1];
    int  ret;
    static const byte key[AES_128_KEY_SIZE] = {
        0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,
        0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f
    };
    static const byte startIv[GCM_NONCE_MID_SZ] = {
        0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01
    };
    static const byte peerIv[GCM_NONCE_MID_SZ] = {
        0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa
    };
    static const byte longPeerIv[WC_AES_BLOCK_SIZE + 4] = { 0xbb };
    static const byte msg[] = "AES-GCM managed IV";
    byte expIv[GCM_NONCE_MID_SZ];
    byte ivOut[GCM_NONCE_MID_SZ];
    byte out[sizeof(msg)];
    byte tag[WC_AES_BLOCK_SIZE];
    byte peerCt[sizeof(msg)];
    byte peerTag[WC_AES_BLOCK_SIZE];
    byte longCt[sizeof(msg)];
    byte longTag[WC_AES_BLOCK_SIZE];

    XMEMSET(aes, 0, sizeof(aes));
    XMEMSET(aes2, 0, sizeof(aes2));
    XMEMSET(peer, 0, sizeof(peer));
    XMEMSET(tag, 0, sizeof(tag));

    /* Initialize every Aes object, even when an earlier check fails, so that
     * each one can be freed. */
    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    ExpectIntEQ(ret, 0);
    ret = wc_AesInit(aes2, NULL, INVALID_DEVID);
    ExpectIntEQ(ret, 0);
    ret = wc_AesInit(peer, NULL, INVALID_DEVID);
    ExpectIntEQ(ret, 0);

    /* The peer encrypts one message with peerIv and one with longPeerIv. */
    ExpectIntEQ(wc_AesGcmInit(peer, key, sizeof(key), peerIv, sizeof(peerIv)),
        0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(peer, peerCt, msg, sizeof(msg), NULL,
        0), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(peer, peerTag, sizeof(peerTag)), 0);
    ExpectIntEQ(wc_AesGcmInit(peer, NULL, 0, longPeerIv, sizeof(longPeerIv)),
        0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(peer, longCt, msg, sizeof(msg), NULL,
        0), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(peer, longTag, sizeof(longTag)), 0);

    ExpectIntEQ(wc_AesGcmSetKey(aes, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesGcmSetExtIV(aes, startIv, sizeof(startIv)), 0);

    /* The first message uses startIv. */
    ExpectIntEQ(wc_AesGcmEncryptInit_ex(aes, NULL, 0, ivOut, sizeof(ivOut)),
        0);
    ExpectBufEQ(ivOut, startIv, sizeof(startIv));
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes, out, msg, sizeof(msg), NULL, 0),
        0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, tag, sizeof(tag)), 0);

    /* Receive a forged message with the peer's IV. */
    XMEMSET(tag, 0, sizeof(tag));
    ExpectIntEQ(wc_AesGcmDecryptInit(aes, NULL, 0, peerIv, sizeof(peerIv)),
        0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aes, out, msg, sizeof(msg), NULL, 0),
        0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aes, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(AES_GCM_AUTH_E));

    /* Receive the peer's message, decrypted with the peer's IV. */
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesGcmDecryptInit(aes, NULL, 0, peerIv, sizeof(peerIv)),
        0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aes, out, peerCt, sizeof(peerCt), NULL,
        0), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aes, peerTag, sizeof(peerTag)), 0);
    ExpectBufEQ(out, msg, sizeof(msg));

    /* The next message uses startIv + 1, not the peer's IV. */
    XMEMCPY(expIv, startIv, sizeof(startIv));
    expIv[GCM_NONCE_MID_SZ - 1]++;
    ExpectIntEQ(wc_AesGcmEncryptInit_ex(aes, NULL, 0, ivOut, sizeof(ivOut)),
        0);
    ExpectBufEQ(ivOut, expIv, sizeof(expIv));
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes, out, msg, sizeof(msg), NULL, 0),
        0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, tag, sizeof(tag)), 0);

    /* Receive the peer's message with an IV longer than a block. */
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesGcmDecryptInit(aes, NULL, 0, longPeerIv,
        sizeof(longPeerIv)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aes, out, longCt, sizeof(longCt), NULL,
        0), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aes, longTag, sizeof(longTag)), 0);
    ExpectBufEQ(out, msg, sizeof(msg));

    /* The next message uses startIv + 2. */
    expIv[GCM_NONCE_MID_SZ - 1]++;
    ExpectIntEQ(wc_AesGcmEncryptInit_ex(aes, NULL, 0, ivOut, sizeof(ivOut)),
        0);
    ExpectBufEQ(ivOut, expIv, sizeof(expIv));

    /* With a managed IV and no key, an IV passed in cannot be kept. */
    ExpectIntEQ(wc_AesGcmSetExtIV(aes2, startIv, sizeof(startIv)), 0);
    ExpectIntEQ(wc_AesGcmDecryptInit(aes2, NULL, 0, peerIv, sizeof(peerIv)),
        WC_NO_ERR_TRACE(MISSING_KEY));

    wc_AesFree(peer);
    wc_AesFree(aes2);
    wc_AesFree(aes);
#endif
    return EXPECT_RESULT();
}

/*
 * With HAVE_FIPS and WC_FIPS_AESGCM_NO_SHORT_NONCES, verify that the
 * short-nonce check follows the IV of the current stream, not the length of
 * the IV managed by wc_AesGcmSetExtIV().
 *
 *  1. Encryption with a short IV is rejected on an object with a managed IV.
 *  2. Decryption with a short IV is not rejected by the short-nonce check.
 *  3. Encryption with the managed IV still works afterwards.
 *  4. Encryption with a short IV is rejected on an object without a managed
 *     IV, as before.
 */
int test_wc_AesGcmStream_ManagedIvShortNonce(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    defined(WOLFSSL_AESGCM_STREAM) && defined(HAVE_AES_DECRYPT) && \
    !defined(HAVE_SELFTEST) && !defined(WC_NO_RNG) && \
    defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0) && \
    defined(WC_FIPS_AESGCM_NO_SHORT_NONCES)
    Aes  aes[1];
    Aes  aes2[1];
    int  ret;
    static const byte key[AES_128_KEY_SIZE] = {
        0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,
        0x68,0x69,0x6a,0x6b,0x6c,0x6d,0x6e,0x6f
    };
    static const byte startIv[GCM_NONCE_MID_SZ] = {
        0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01
    };
    static const byte shortIv[8] = {
        0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc
    };
    static const byte msg[] = "AES-GCM short nonce";
    byte ivOut[GCM_NONCE_MID_SZ];
    byte out[sizeof(msg)];
    byte tag[WC_AES_BLOCK_SIZE];

    XMEMSET(aes, 0, sizeof(aes));
    XMEMSET(aes2, 0, sizeof(aes2));
    XMEMSET(tag, 0, sizeof(tag));

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    ExpectIntEQ(ret, 0);
    ret = wc_AesInit(aes2, NULL, INVALID_DEVID);
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_AesGcmSetKey(aes, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesGcmSetExtIV(aes, startIv, sizeof(startIv)), 0);

    /* 1. Encryption with a short IV is rejected. */
    ExpectIntEQ(wc_AesGcmInit(aes, NULL, 0, shortIv, sizeof(shortIv)), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes, out, msg, sizeof(msg), NULL, 0),
        WC_NO_ERR_TRACE(FIPS_BAD_VALUE_E));

    /* 2. Decryption with a short IV reaches the tag check. */
    ExpectIntEQ(wc_AesGcmDecryptInit(aes, NULL, 0, shortIv, sizeof(shortIv)),
        0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aes, out, msg, sizeof(msg), NULL, 0),
        0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aes, tag, sizeof(tag)),
        WC_NO_ERR_TRACE(AES_GCM_AUTH_E));

    /* 3. Encryption with the managed IV still works. */
    ExpectIntEQ(wc_AesGcmEncryptInit_ex(aes, NULL, 0, ivOut, sizeof(ivOut)),
        0);
    ExpectBufEQ(ivOut, startIv, sizeof(startIv));
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes, out, msg, sizeof(msg), NULL, 0),
        0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, tag, sizeof(tag)), 0);

    /* 4. Without a managed IV, encryption with a short IV is rejected. */
    ExpectIntEQ(wc_AesGcmInit(aes2, key, sizeof(key), shortIv,
        sizeof(shortIv)), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes2, out, msg, sizeof(msg), NULL, 0),
        WC_NO_ERR_TRACE(FIPS_BAD_VALUE_E));

    wc_AesFree(aes2);
    wc_AesFree(aes);
#endif
    return EXPECT_RESULT();
}

/* One Aes object: an earlier AAD-only call, or a stream that was finished,
 * started twice or left open, must not change the tag of a later call. */
int test_wc_AesGcm_NoStateCarryOver(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(HAVE_AES_DECRYPT) && \
    defined(WOLFSSL_AES_256) && !defined(HAVE_SELFTEST)
    static const byte key[] = {
        0x60,0x61,0x62,0x63,0x64,0x65,0x66,0x67,0x68,0x69,0x6a,0x6b,
        0x6c,0x6d,0x6e,0x6f,0x70,0x71,0x72,0x73,0x74,0x75,0x76,0x77,
        0x78,0x79,0x7a,0x7b,0x7c,0x7d,0x7e,0x7f
    };
    static const byte aad[] = {
        0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,0xa8,0xa9,0xaa,0xab,
        0xac,0xad,0xae,0xaf
    };
    static const byte pt[] = {
        0x01,0x06,0x0b,0x10,0x15,0x1a,0x1f,0x24,0x29,0x2e,0x33,0x38,
        0x3d,0x42,0x47,0x4c,0x51,0x56,0x5b,0x60,0x65,0x6a,0x6f,0x74,
        0x79,0x7e,0x83,0x88,0x8d,0x92,0x97,0x9c
    };
    static const byte iv1[] = {
        0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01
    };
    static const byte ct1[] = {
        0x38,0xd4,0xe4,0xaf,0x4c,0x0f,0xf5,0x4c,0x07,0xc4,0x25,0x10,
        0xfe,0xb9,0x81,0x20,0xe2,0xf2,0xc6,0x02,0x62,0xaa,0x83,0x42,
        0x5a,0xc2,0xb1,0xde,0x44,0xf2,0xde,0x21
    };
    static const byte tag1[] = {
        0x70,0x75,0xe6,0x6b,0xab,0x25,0x12,0xbf,0x5e,0xcf,0xa0,0x50,
        0x74,0x40,0x37,0x23
    };
    static const byte iv2[] = {
        0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02,0x02
    };
    static const byte ct2[] = {
        0xd4,0xbd,0xa8,0x82,0x4c,0xf0,0xd8,0xce,0x2a,0x0f,0x37,0x62,
        0xdf,0xb6,0x22,0x24,0x4a,0xbb,0x92,0xad,0x60,0xf1,0x2e,0x97,
        0xee,0x0c,0x31,0x81,0x42,0xbe,0xeb,0x56
    };
    static const byte tag2[] = {
        0x36,0x46,0x33,0x68,0x3c,0x05,0x35,0x15,0xcf,0x17,0x3d,0x2e,
        0x42,0xe6,0xaa,0x3d
    };
    static const byte iv3[] = {
        0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03
    };
    static const byte tag3[] = {
        0xbd,0x82,0xf8,0x73,0x8c,0x9c,0x76,0xe3,0x1e,0xaa,0xe6,0xbb,
        0x94,0xe5,0x6f,0x93
    };
    Aes aes[1];
    byte out[sizeof(pt)];
#ifndef HAVE_FIPS
    byte tag[WC_AES_BLOCK_SIZE];
#endif

    XMEMSET(aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(aes, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesGcmDecrypt(aes, out, ct2, sizeof(ct2), iv2, sizeof(iv2),
        tag2, sizeof(tag2), aad, 8), 0);
    ExpectBufEQ(out, pt, sizeof(pt));
    /* 16 bytes of AAD and no data, then the 8-byte AAD frame again */
    ExpectIntEQ(wc_AesGcmDecrypt(aes, NULL, NULL, 0, iv3, sizeof(iv3), tag3,
        sizeof(tag3), aad, sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmDecrypt(aes, out, ct2, sizeof(ct2), iv2, sizeof(iv2),
        tag2, sizeof(tag2), aad, 8), 0);
    ExpectBufEQ(out, pt, sizeof(pt));
#ifndef HAVE_FIPS
    /* the same two steps encrypting, as wc_GmacUpdate() then a message; not
     * in FIPS builds, where v7 refuses a one-shot encrypt on a caller's IV */
    ExpectIntEQ(wc_AesGcmEncrypt(aes, NULL, NULL, 0, iv3, sizeof(iv3), tag,
        sizeof(tag), aad, sizeof(aad)), 0);
    ExpectBufEQ(tag, tag3, sizeof(tag3));
    ExpectIntEQ(wc_AesGcmEncrypt(aes, out, pt, sizeof(pt), iv2, sizeof(iv2),
        tag, sizeof(tag), aad, 8), 0);
    ExpectBufEQ(out, ct2, sizeof(ct2));
    ExpectBufEQ(tag, tag2, sizeof(tag2));
#endif
#ifdef WOLFSSL_AESGCM_STREAM
    /* a stream with 16 bytes of AAD, then the 8-byte AAD frame again */
    ExpectIntEQ(wc_AesGcmDecryptInit(aes, NULL, 0, iv1, sizeof(iv1)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aes, out, ct1, sizeof(ct1), aad,
        sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aes, tag1, sizeof(tag1)), 0);
    ExpectBufEQ(out, pt, sizeof(pt));
    ExpectIntEQ(wc_AesGcmDecrypt(aes, out, ct2, sizeof(ct2), iv2, sizeof(iv2),
        tag2, sizeof(tag2), aad, 8), 0);
    ExpectBufEQ(out, pt, sizeof(pt));
    /* a stream started twice before its data */
    ExpectIntEQ(wc_AesGcmDecryptInit(aes, NULL, 0, iv1, sizeof(iv1)), 0);
    ExpectIntEQ(wc_AesGcmDecryptInit(aes, NULL, 0, iv1, sizeof(iv1)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aes, out, ct1, sizeof(ct1), aad,
        sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aes, tag1, sizeof(tag1)), 0);
    ExpectBufEQ(out, pt, sizeof(pt));
    /* a stream whose Final is refused for its tag length */
    ExpectIntEQ(wc_AesGcmDecryptInit(aes, NULL, 0, iv1, sizeof(iv1)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aes, out, ct1, sizeof(ct1), aad,
        sizeof(aad)), 0);
    ExpectIntNE(wc_AesGcmDecryptFinal(aes, tag1, WC_AES_BLOCK_SIZE + 1), 0);
    ExpectIntEQ(wc_AesGcmDecrypt(aes, out, ct2, sizeof(ct2), iv2, sizeof(iv2),
        tag2, sizeof(tag2), aad, 8), 0);
    ExpectBufEQ(out, pt, sizeof(pt));
    /* a stream left open, then the 8-byte AAD frame and a new stream */
    ExpectIntEQ(wc_AesGcmDecryptInit(aes, NULL, 0, iv1, sizeof(iv1)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aes, out, ct1, sizeof(ct1), aad,
        sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmDecrypt(aes, out, ct2, sizeof(ct2), iv2, sizeof(iv2),
        tag2, sizeof(tag2), aad, 8), 0);
    ExpectBufEQ(out, pt, sizeof(pt));
    ExpectIntEQ(wc_AesGcmDecryptInit(aes, NULL, 0, iv1, sizeof(iv1)), 0);
    ExpectIntEQ(wc_AesGcmDecryptUpdate(aes, out, ct1, sizeof(ct1), aad,
        sizeof(aad)), 0);
    ExpectIntEQ(wc_AesGcmDecryptFinal(aes, tag1, sizeof(tag1)), 0);
    ExpectBufEQ(out, pt, sizeof(pt));
#else
    (void)iv1;
    (void)ct1;
    (void)tag1;
#endif
    wc_AesFree(aes);
#endif
    return EXPECT_RESULT();
}

/*******************************************************************************
 * GMAC
 ******************************************************************************/

/*
 * unit test for wc_GmacSetKey()
 */
int test_wc_GmacSetKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM)
    Gmac gmac;
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
#ifdef WOLFSSL_AES_192
    byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37
    };
#endif
#ifdef WOLFSSL_AES_256
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
#endif
    byte badKey16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x66
    };
    byte badKey24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37
    };
    byte badKey32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };

    XMEMSET(&gmac, 0, sizeof(Gmac));

    ExpectIntEQ(wc_AesInit(&gmac.aes, NULL, INVALID_DEVID), 0);

#ifdef WOLFSSL_AES_128
    ExpectIntEQ(wc_GmacSetKey(&gmac, key16, sizeof(key16)/sizeof(byte)), 0);
#endif
#ifdef WOLFSSL_AES_192
    ExpectIntEQ(wc_GmacSetKey(&gmac, key24, sizeof(key24)/sizeof(byte)), 0);
#endif
#ifdef WOLFSSL_AES_256
    ExpectIntEQ(wc_GmacSetKey(&gmac, key32, sizeof(key32)/sizeof(byte)), 0);
#endif

    /* Pass in bad args. */
    ExpectIntEQ(wc_GmacSetKey(NULL, key16, sizeof(key16)/sizeof(byte)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_GmacSetKey(&gmac, NULL, sizeof(key16)/sizeof(byte)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_GmacSetKey(&gmac, badKey16, sizeof(badKey16)/sizeof(byte)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_GmacSetKey(&gmac, badKey24, sizeof(badKey24)/sizeof(byte)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_GmacSetKey(&gmac, badKey32, sizeof(badKey32)/sizeof(byte)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_AesFree(&gmac.aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_GmacSetKey */

/*
 * unit test for wc_GmacUpdate
 */
int test_wc_GmacUpdate(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM)
    Gmac gmac;
#ifdef WOLFSSL_AES_128
    const byte key16[] = {
        0x89, 0xc9, 0x49, 0xe9, 0xc8, 0x04, 0xaf, 0x01,
        0x4d, 0x56, 0x04, 0xb3, 0x94, 0x59, 0xf2, 0xc8
    };
#endif
#ifdef WOLFSSL_AES_192
    byte key24[] = {
        0x41, 0xc5, 0xda, 0x86, 0x67, 0xef, 0x72, 0x52,
        0x20, 0xff, 0xe3, 0x9a, 0xe0, 0xac, 0x59, 0x0a,
        0xc9, 0xfc, 0xa7, 0x29, 0xab, 0x60, 0xad, 0xa0
    };
#endif
#ifdef WOLFSSL_AES_256
   byte key32[] = {
        0x78, 0xdc, 0x4e, 0x0a, 0xaf, 0x52, 0xd9, 0x35,
        0xc3, 0xc0, 0x1e, 0xea, 0x57, 0x42, 0x8f, 0x00,
        0xca, 0x1f, 0xd4, 0x75, 0xf5, 0xda, 0x86, 0xa4,
        0x9c, 0x8d, 0xd7, 0x3d, 0x68, 0xc8, 0xe2, 0x23
    };
#endif
#ifdef WOLFSSL_AES_128
    const byte authIn[] = {
        0x82, 0xad, 0xcd, 0x63, 0x8d, 0x3f, 0xa9, 0xd9,
        0xf3, 0xe8, 0x41, 0x00, 0xd6, 0x1e, 0x07, 0x77
    };
#endif
#ifdef WOLFSSL_AES_192
    const byte authIn2[] = {
       0x8b, 0x5c, 0x12, 0x4b, 0xef, 0x6e, 0x2f, 0x0f,
       0xe4, 0xd8, 0xc9, 0x5c, 0xd5, 0xfa, 0x4c, 0xf1
    };
#endif
    const byte authIn3[] = {
        0xb9, 0x6b, 0xaa, 0x8c, 0x1c, 0x75, 0xa6, 0x71,
        0xbf, 0xb2, 0xd0, 0x8d, 0x06, 0xbe, 0x5f, 0x36
    };
#ifdef WOLFSSL_AES_128
    const byte tag1[] = { /* Known. */
        0x88, 0xdb, 0x9d, 0x62, 0x17, 0x2e, 0xd0, 0x43,
        0xaa, 0x10, 0xf1, 0x6d, 0x22, 0x7d, 0xc4, 0x1b
    };
#endif
#ifdef WOLFSSL_AES_192
    const byte tag2[] = { /* Known */
        0x20, 0x4b, 0xdb, 0x1b, 0xd6, 0x21, 0x54, 0xbf,
        0x08, 0x92, 0x2a, 0xaa, 0x54, 0xee, 0xd7, 0x05
    };
#endif
    const byte tag3[] = { /* Known */
        0x3e, 0x5d, 0x48, 0x6a, 0xa2, 0xe3, 0x0b, 0x22,
        0xe0, 0x40, 0xb8, 0x57, 0x23, 0xa0, 0x6e, 0x76
    };
#ifdef WOLFSSL_AES_128
    const byte iv[] = {
        0xd1, 0xb1, 0x04, 0xc8, 0x15, 0xbf, 0x1e, 0x94,
        0xe2, 0x8c, 0x8f, 0x16
    };
#endif
#ifdef WOLFSSL_AES_192
    const byte iv2[] = {
        0x05, 0xad, 0x13, 0xa5, 0xe2, 0xc2, 0xab, 0x66,
        0x7e, 0x1a, 0x6f, 0xbc
    };
#endif
    const byte iv3[] = {
        0xd7, 0x9c, 0xf2, 0x2d, 0x50, 0x4c, 0xc7, 0x93,
        0xc3, 0xfb, 0x6c, 0x8a
    };
    byte tagOut[16];
    byte tagOut2[24];
    byte tagOut3[32];

    /* Init stack variables. */
    XMEMSET(&gmac, 0, sizeof(Gmac));
    XMEMSET(tagOut, 0, sizeof(tagOut));
    XMEMSET(tagOut2, 0, sizeof(tagOut2));
    XMEMSET(tagOut3, 0, sizeof(tagOut3));

#ifdef WOLFSSL_AES_128
    ExpectIntEQ(wc_AesInit(&gmac.aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_GmacSetKey(&gmac, key16, sizeof(key16)), 0);
    ExpectIntEQ(wc_GmacUpdate(&gmac, iv, sizeof(iv), authIn, sizeof(authIn),
        tagOut, sizeof(tag1)), 0);
    ExpectIntEQ(XMEMCMP(tag1, tagOut, sizeof(tag1)), 0);
#if !defined(HAVE_SELFTEST) && WOLFSSL_MIN_AUTH_TAG_SZ <= 12 && \
    !defined(WOLFSSL_NO_AES_TAG_ASSOCIATION) && \
    !defined(WC_TEST_AES_TAG_OFFLOADED) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    /* a gmac holds an aes, so a tag length associates the same way */
    ExpectIntEQ(wc_AesSetTagLen(&gmac.aes, sizeof(tag1)), 0);
    ExpectIntEQ(wc_GmacUpdate(&gmac, iv, sizeof(iv), authIn, sizeof(authIn),
        tagOut, sizeof(tag1)), 0);
    ExpectIntEQ(wc_GmacUpdate(&gmac, iv, sizeof(iv), authIn, sizeof(authIn),
        tagOut, sizeof(tag1) - 4), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* a new key resets the association */
    ExpectIntEQ(wc_GmacSetKey(&gmac, key16, sizeof(key16)), 0);
    ExpectIntEQ(wc_GmacUpdate(&gmac, iv, sizeof(iv), authIn, sizeof(authIn),
        tagOut, sizeof(tag1) - 4), 0);
#endif
    wc_AesFree(&gmac.aes);
#endif

#ifdef WOLFSSL_AES_192
    ExpectNotNull(XMEMSET(&gmac, 0, sizeof(Gmac)));
    ExpectIntEQ(wc_AesInit(&gmac.aes, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_GmacSetKey(&gmac, key24, sizeof(key24)/sizeof(byte)), 0);
    ExpectIntEQ(wc_GmacUpdate(&gmac, iv2, sizeof(iv2), authIn2, sizeof(authIn2),
        tagOut2, sizeof(tag2)), 0);
    ExpectIntEQ(XMEMCMP(tagOut2, tag2, sizeof(tag2)), 0);
    wc_AesFree(&gmac.aes);
#endif

#ifdef WOLFSSL_AES_256
    ExpectNotNull(XMEMSET(&gmac, 0, sizeof(Gmac)));
    ExpectIntEQ(wc_AesInit(&gmac.aes, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_GmacSetKey(&gmac, key32, sizeof(key32)/sizeof(byte)), 0);
    ExpectIntEQ(wc_GmacUpdate(&gmac, iv3, sizeof(iv3), authIn3, sizeof(authIn3),
        tagOut3, sizeof(tag3)), 0);
    ExpectIntEQ(XMEMCMP(tag3, tagOut3, sizeof(tag3)), 0);
    wc_AesFree(&gmac.aes);
#endif

    /* Pass bad args. */
    ExpectIntEQ(wc_AesInit(&gmac.aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_GmacUpdate(NULL, iv3, sizeof(iv3), authIn3, sizeof(authIn3),
        tagOut3, sizeof(tag3)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_GmacUpdate(&gmac, iv3, sizeof(iv3), authIn3, sizeof(authIn3),
        tagOut3, WOLFSSL_MIN_AUTH_TAG_SZ - 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_GmacUpdate(&gmac, iv3, sizeof(iv3), authIn3, sizeof(authIn3),
        tagOut3, sizeof(tag3) + 1),  WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesFree(&gmac.aes);

#endif
    return EXPECT_RESULT();
} /* END test_wc_GmacUpdate */

/* A failed AES-GCM decrypt must not hand back the plaintext it computed. */
int test_wc_AesGcmDecrypt_WipeOnAuthFail(void)
{
    EXPECT_DECLS;
/* Only the software, AES-NI, Arm and STM32 (CubeMX / StdPeriph) lanes wipe;
 * the other offload back ends and the ACVP harness build return the computed
 * plaintext.  A FIPS build before v7, and a --enable-selftest build, compile
 * an older boundary aes.c that has no wipe. */
#if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && defined(HAVE_AES_DECRYPT) && \
    defined(WOLFSSL_AES_256) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI) && !defined(WOLFSSL_DEVCRYPTO_AES) && \
    !defined(WOLFSSL_ASYNC_CRYPT) && !defined(WOLFSSL_SILABS_SE_ACCEL) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_STM32_BARE) && \
    !defined(WOLFSSL_RISCV_ASM) && \
    !defined(WOLFSSL_RISCV_VECTOR_CRYPTO_ASM) && \
    !defined(FREESCALE_LTC_AES_GCM) && !defined(ACVP_VECTOR_TESTING) && \
    !defined(WOLFSSL_XILINX_CRYPT) && !defined(WOLFSSL_AFALG_XILINX_AES) && \
    !defined(WOLFSSL_TI_CRYPT)
    static const byte key[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    static const byte iv[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62
    };
    Aes aes;
    byte pt[WC_AES_BLOCK_SIZE * 5];
    byte ct[sizeof(pt)];
    byte dec[sizeof(pt)];
    byte zeros[sizeof(pt)];
    byte tag[WC_AES_BLOCK_SIZE];
    word32 i;

    /* Zeroed first: the tag is only filled by a call inside ExpectIntEQ, which
     * does not run once an earlier expectation has failed. */
    XMEMSET(tag, 0, sizeof(tag));
    for (i = 0; i < (word32)sizeof(pt); i++) {
        pt[i] = (byte)(0x40 + i);
    }
    XMEMSET(zeros, 0, sizeof(zeros));
    XMEMSET(&aes, 0, sizeof(aes));

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, ct, pt, sizeof(pt), iv, sizeof(iv),
        tag, sizeof(tag), NULL, 0), 0);

    /* Corrupt the tag: the decrypt must fail and dec must be all zero. */
    tag[0] ^= 0x01;
    XMEMSET(dec, 0xff, sizeof(dec));
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, dec, ct, sizeof(ct), iv, sizeof(iv),
        tag, sizeof(tag), NULL, 0), WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    ExpectBufEQ(dec, zeros, sizeof(dec));

    /* Control: the good tag recovers the plaintext, so the zeros were a wipe. */
    tag[0] ^= 0x01;
    XMEMSET(dec, 0, sizeof(dec));
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, dec, ct, sizeof(ct), iv, sizeof(iv),
        tag, sizeof(tag), NULL, 0), 0);
    ExpectBufEQ(dec, pt, sizeof(pt));

    /* GMAC (sz == 0) with a bad tag: the wipe guard's "sz > 0" operand
     * takes its false half (in/out are don't-cares for a zero-size decrypt,
     * so the argument check accepts them). */
    tag[0] ^= 0x01;
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, NULL, NULL, 0, iv, sizeof(iv),
        tag, sizeof(tag), NULL, 0), WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    tag[0] ^= 0x01;

    /* Partial last block decrypted in place: the payload is zeroed and the
     * bytes after it are left alone. */
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, ct, pt, WC_AES_BLOCK_SIZE + 5, iv,
        sizeof(iv), tag, sizeof(tag), NULL, 0), 0);
    tag[0] ^= 0x01;
    XMEMCPY(dec, ct, sizeof(dec));
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, dec, dec, WC_AES_BLOCK_SIZE + 5, iv,
        sizeof(iv), tag, sizeof(tag), NULL, 0),
        WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    ExpectBufEQ(dec, zeros, WC_AES_BLOCK_SIZE + 5);
    ExpectBufEQ(dec + WC_AES_BLOCK_SIZE + 5, ct + WC_AES_BLOCK_SIZE + 5,
        sizeof(dec) - (WC_AES_BLOCK_SIZE + 5));
    tag[0] ^= 0x01;
    XMEMCPY(dec, ct, sizeof(dec));
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, dec, dec, WC_AES_BLOCK_SIZE + 5, iv,
        sizeof(iv), tag, sizeof(tag), NULL, 0), 0);
    ExpectBufEQ(dec, pt, WC_AES_BLOCK_SIZE + 5);
    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
}

/* An empty message with no AAD still has its tag checked, also on back ends
 * that hand the check to the kernel (AF_ALG). */
int test_wc_AesGcmDecrypt_EmptyTag(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(HAVE_AES_DECRYPT) && \
    defined(WOLFSSL_AES_256) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    Aes  aes;
    byte key[32];
    byte iv[GCM_NONCE_MID_SZ];
    byte aad[5];
    byte tag[WC_AES_BLOCK_SIZE];
    int  a;

    XMEMSET(key, 0x11, sizeof(key));
    XMEMSET(iv, 0x22, sizeof(iv));
    XMEMSET(aad, 0x33, sizeof(aad));
    XMEMSET(tag, 0, sizeof(tag));
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);
    /* a == 0: no AAD, a == 1: AAD only */
    for (a = 0; a < 2; a++) {
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, NULL, NULL, 0, iv, sizeof(iv), tag,
            sizeof(tag), a ? aad : NULL, a ? (word32)sizeof(aad) : 0), 0);
        tag[0] ^= 0x01;
        ExpectIntEQ(wc_AesGcmDecrypt(&aes, NULL, NULL, 0, iv, sizeof(iv), tag,
            sizeof(tag), a ? aad : NULL, a ? (word32)sizeof(aad) : 0),
            WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
        tag[0] ^= 0x01;
        ExpectIntEQ(wc_AesGcmDecrypt(&aes, NULL, NULL, 0, iv, sizeof(iv), tag,
            sizeof(tag), a ? aad : NULL, a ? (word32)sizeof(aad) : 0), 0);
    }
    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
}

/*******************************************************************************
 * AES-CCM
 ******************************************************************************/

/*
 * unit test for wc_AesCcmSetKey
 */
int test_wc_AesCcmSetKey(void)
{
    EXPECT_DECLS;
#ifdef HAVE_AESCCM
    Aes aes;
    const byte key16[] = {
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf
    };
    const byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37
    };
    const byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };

    XMEMSET(&aes, 0, sizeof(Aes));

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

#ifdef WOLFSSL_AES_128
    ExpectIntEQ(wc_AesCcmSetKey(&aes, key16, sizeof(key16)), 0);
#endif
#ifdef WOLFSSL_AES_192
    ExpectIntEQ(wc_AesCcmSetKey(&aes, key24, sizeof(key24)), 0);
#endif
#ifdef WOLFSSL_AES_256
    ExpectIntEQ(wc_AesCcmSetKey(&aes, key32, sizeof(key32)), 0);
#endif

    /* Test bad args. */
   ExpectIntEQ(wc_AesCcmSetKey(&aes, key16, sizeof(key16) - 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
   ExpectIntEQ(wc_AesCcmSetKey(&aes, key24, sizeof(key24) - 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
   ExpectIntEQ(wc_AesCcmSetKey(&aes, key32, sizeof(key32) - 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if defined(WOLFSSL_AES_128) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_NRF51_AES)
    /* NULL key with a valid length. */
    ExpectIntEQ(wc_AesCcmSetKey(&aes, NULL, sizeof(key16)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();

} /* END test_wc_AesCcmSetKey */

/*
 * Unit test function for wc_AesCcmEncrypt and wc_AesCcmDecrypt
 */
int test_wc_AesCcmEncryptDecrypt(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128)
    Aes aes;
    const byte key16[] = {
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf
    };
    /* plaintext */
    const byte plainT[] = {
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e
    };
    /* nonce */
    const byte iv[] = {
        0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xa0,
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5
    };
    const byte c[] = { /* cipher text. */
        0x58, 0x8c, 0x97, 0x9a, 0x61, 0xc6, 0x63, 0xd2,
        0xf0, 0x66, 0xd0, 0xc2, 0xc0, 0xf9, 0x89, 0x80,
        0x6d, 0x5f, 0x6b, 0x61, 0xda, 0xc3, 0x84
    };
    const byte t[] = { /* Auth tag */
        0x17, 0xe8, 0xd1, 0x2c, 0xfd, 0xf9, 0x26, 0xe0
    };
    const byte authIn[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    byte cipherOut[sizeof(plainT)];
    byte authTag[sizeof(t)];
#ifdef HAVE_AES_DECRYPT
    byte plainOut[sizeof(cipherOut)];
#endif

    XMEMSET(&aes, 0, sizeof(Aes));

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesCcmSetKey(&aes, key16, sizeof(key16)), 0);

    ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipherOut, plainT, sizeof(cipherOut),
        iv, sizeof(iv), authTag, sizeof(authTag), authIn , sizeof(authIn)), 0);
    ExpectIntEQ(XMEMCMP(cipherOut, c, sizeof(c)), 0);
    ExpectIntEQ(XMEMCMP(t, authTag, sizeof(t)), 0);
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, plainOut, cipherOut, sizeof(plainOut),
        iv, sizeof(iv), authTag, sizeof(authTag), authIn, sizeof(authIn)), 0);
    ExpectIntEQ(XMEMCMP(plainOut, plainT, sizeof(plainT)), 0);
#endif

    /* Pass in bad args. Encrypt*/
    ExpectIntEQ(wc_AesCcmEncrypt(NULL, cipherOut, plainT, sizeof(cipherOut),
        iv, sizeof(iv), authTag, sizeof(authTag), authIn , sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, NULL, plainT, sizeof(cipherOut),
        iv, sizeof(iv), authTag, sizeof(authTag), authIn , sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipherOut, NULL, sizeof(cipherOut),
        iv, sizeof(iv), authTag, sizeof(authTag), authIn , sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipherOut, plainT, sizeof(cipherOut),
        NULL, sizeof(iv), authTag, sizeof(authTag), authIn , sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipherOut, plainT, sizeof(cipherOut),
        iv, sizeof(iv), NULL, sizeof(authTag), authIn , sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipherOut, plainT, sizeof(cipherOut),
        iv, sizeof(iv) + 1, authTag, sizeof(authTag), authIn , sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipherOut, plainT, sizeof(cipherOut),
        iv, sizeof(iv) - 7, authTag, sizeof(authTag), authIn , sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifdef HAVE_AES_DECRYPT
    /* Pass in bad args. Decrypt*/
    ExpectIntEQ(wc_AesCcmDecrypt(NULL, plainOut, cipherOut, sizeof(plainOut),
        iv, sizeof(iv), authTag, sizeof(authTag), authIn, sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, NULL, cipherOut, sizeof(plainOut),
        iv, sizeof(iv), authTag, sizeof(authTag), authIn, sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, plainOut, NULL, sizeof(plainOut),
        iv, sizeof(iv), authTag, sizeof(authTag), authIn, sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, plainOut, cipherOut, sizeof(plainOut),
        NULL, sizeof(iv), authTag, sizeof(authTag), authIn, sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, plainOut, cipherOut, sizeof(plainOut),
        iv, sizeof(iv), NULL, sizeof(authTag), authIn, sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, plainOut, cipherOut, sizeof(plainOut),
        iv, sizeof(iv) + 1, authTag, sizeof(authTag), authIn, sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, plainOut, cipherOut, sizeof(plainOut),
        iv, sizeof(iv) - 7, authTag, sizeof(authTag), authIn, sizeof(authIn)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    #endif

    wc_AesFree(&aes);
#endif  /* HAVE_AESCCM */
    return EXPECT_RESULT();
} /* END test_wc_AesCcmEncryptDecrypt */

/*******************************************************************************
 * AES-CCM overlapping (in-place) buffers
 ******************************************************************************/

/*
 * Verify that wc_AesCcmEncrypt / wc_AesCcmDecrypt work correctly when the
 * plaintext/ciphertext pointer is the same buffer (in == out).  AES-CCM uses
 * CTR mode for encryption (XOR keystream), so in-place operation is safe.
 *
 * Vectors are the IEEE 802.15.4 / RFC 3610 test case used in
 * test_wc_AesCcmEncryptDecrypt.
 */
int test_wc_AesCcmEncryptDecrypt_InPlace(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128) && defined(HAVE_AES_DECRYPT)
    Aes aes;
    static const byte key[AES_128_KEY_SIZE] = {
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf
    };
    static const byte nonce[13] = {
        0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xa0,
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5
    };
    static const byte aad[8] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    static const byte plain[23] = {
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e
    };
    byte ref_ct[sizeof(plain)], ref_tag[8];
    byte buf[sizeof(plain)],    tag[8];

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesCcmSetKey(&aes, key, sizeof(key)), 0);

    /* Reference ciphertext with separate in/out buffers */
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, ref_ct, plain, sizeof(plain),
        nonce, sizeof(nonce), ref_tag, sizeof(ref_tag),
        aad, sizeof(aad)), 0);

    /* Encrypt in-place (out == in) - must produce the same ciphertext/tag */
    XMEMCPY(buf, plain, sizeof(buf));
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, buf, buf, sizeof(buf),
        nonce, sizeof(nonce), tag, sizeof(tag),
        aad, sizeof(aad)), 0);
    ExpectBufEQ(buf, ref_ct,  sizeof(buf));
    ExpectBufEQ(tag, ref_tag, sizeof(tag));

    /* Decrypt in-place - must recover original plaintext */
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, buf, buf, sizeof(buf),
        nonce, sizeof(nonce), tag, sizeof(tag),
        aad, sizeof(aad)), 0);
    ExpectBufEQ(buf, plain, sizeof(buf));

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCcmEncryptDecrypt_InPlace */

/*******************************************************************************
 * AES-CCM unaligned buffers
 ******************************************************************************/

/*
 * Verify that wc_AesCcmEncrypt / wc_AesCcmDecrypt produce correct results
 * when plaintext, ciphertext, and AAD buffers are byte-offset (unaligned).
 * Tests offsets 1, 2, and 3.  Same vectors as the InPlace test.
 */
int test_wc_AesCcmEncryptDecrypt_UnalignedBuffers(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128) && defined(HAVE_AES_DECRYPT)
    Aes aes;
    static const byte key[AES_128_KEY_SIZE] = {
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf
    };
    static const byte nonce[13] = {
        0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xa0,
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5
    };
    static const byte aad[8] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    static const byte plain[23] = {
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e
    };
    byte ref_ct[sizeof(plain)], ref_tag[8];
    byte in_buf[sizeof(plain) + 3], out_buf[sizeof(plain) + 3];
    byte aad_buf[sizeof(aad) + 3];
    byte tag[8];
    int off;

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesCcmSetKey(&aes, key, sizeof(key)), 0);

    /* Reference ciphertext/tag with naturally-aligned buffers */
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, ref_ct, plain, sizeof(plain),
        nonce, sizeof(nonce), ref_tag, sizeof(ref_tag),
        aad, sizeof(aad)), 0);

    /* Encrypt with byte offsets 1, 2, 3 on plaintext, ciphertext, and AAD */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMCPY(in_buf  + off, plain, sizeof(plain));
        XMEMCPY(aad_buf + off, aad,   sizeof(aad));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, out_buf + off, in_buf + off,
            sizeof(plain), nonce, sizeof(nonce), tag, sizeof(tag),
            aad_buf + off, sizeof(aad)), 0);
        ExpectBufEQ(out_buf + off, ref_ct,  sizeof(plain));
        ExpectBufEQ(tag,           ref_tag, sizeof(tag));
    }

    /* Decrypt with byte offsets 1, 2, 3 */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMCPY(in_buf  + off, ref_ct, sizeof(plain));
        XMEMCPY(aad_buf + off, aad,    sizeof(aad));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        ExpectIntEQ(wc_AesCcmDecrypt(&aes, out_buf + off, in_buf + off,
            sizeof(plain), nonce, sizeof(nonce), ref_tag, sizeof(ref_tag),
            aad_buf + off, sizeof(aad)), 0);
        ExpectBufEQ(out_buf + off, plain, sizeof(plain));
    }

    wc_AesFree(&aes);
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesCcmEncryptDecrypt_UnalignedBuffers */

/*
 * AES-CCM AEAD edge cases:
 *   - invalid auth tag rejection
 *   - empty AAD (NULL / 0-length)
 *   - empty plaintext with non-empty AAD
 */
int test_wc_AesCcmAeadEdgeCases(void)
{
    EXPECT_DECLS;
#if defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128)
    static const byte key[] = {
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf
    };
    static const byte nonce[] = {
        0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xa0,
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5
    };
    static const byte plainT[] = {
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e
    };
    static const byte authIn[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07
    };
    Aes  aes;
    byte cipherOut[sizeof(plainT)];
    byte authTag[8];
#ifdef HAVE_AES_DECRYPT
    byte plainOut[sizeof(plainT)];
#endif

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesCcmSetKey(&aes, key, sizeof(key)), 0);

    /* --- Empty AAD (NULL/0): encrypt with no additional data --- */
    XMEMSET(cipherOut, 0, sizeof(cipherOut));
    XMEMSET(authTag,   0, sizeof(authTag));
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipherOut, plainT, sizeof(plainT),
        nonce, sizeof(nonce), authTag, sizeof(authTag), NULL, 0), 0);
#ifdef HAVE_AES_DECRYPT
    XMEMSET(plainOut, 0, sizeof(plainOut));
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, plainOut, cipherOut, sizeof(cipherOut),
        nonce, sizeof(nonce), authTag, sizeof(authTag), NULL, 0), 0);
    ExpectBufEQ(plainOut, plainT, sizeof(plainT));
#endif /* HAVE_AES_DECRYPT */

    /* --- Empty plaintext with non-empty AAD --- */
    XMEMSET(authTag, 0, sizeof(authTag));
#if defined(HAVE_SELFTEST) || (defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION <= 2))
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, NULL, NULL, 0,
        nonce, sizeof(nonce), authTag, sizeof(authTag),
        authIn, sizeof(authIn)), BAD_FUNC_ARG);
#else
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, NULL, NULL, 0,
        nonce, sizeof(nonce), authTag, sizeof(authTag),
        authIn, sizeof(authIn)), 0);
#ifdef HAVE_AES_DECRYPT
    /* Correct tag must pass */
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, NULL, NULL, 0,
        nonce, sizeof(nonce), authTag, sizeof(authTag),
        authIn, sizeof(authIn)), 0);
    /* Tampered tag must fail */
    authTag[0] ^= 0xff;
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, NULL, NULL, 0,
        nonce, sizeof(nonce), authTag, sizeof(authTag),
        authIn, sizeof(authIn)),
        WC_NO_ERR_TRACE(AES_CCM_AUTH_E));
#endif /* HAVE_AES_DECRYPT */
#endif

    /* --- Invalid tag rejection: encrypt then tamper auth tag --- */
    XMEMSET(cipherOut, 0, sizeof(cipherOut));
    XMEMSET(authTag,   0, sizeof(authTag));
    ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipherOut, plainT, sizeof(plainT),
        nonce, sizeof(nonce), authTag, sizeof(authTag),
        authIn, sizeof(authIn)), 0);
#ifdef HAVE_AES_DECRYPT
    authTag[0] ^= 0xff;
    ExpectIntEQ(wc_AesCcmDecrypt(&aes, plainOut, cipherOut, sizeof(cipherOut),
        nonce, sizeof(nonce), authTag, sizeof(authTag),
        authIn, sizeof(authIn)),
        WC_NO_ERR_TRACE(AES_CCM_AUTH_E));
#endif /* HAVE_AES_DECRYPT */

    wc_AesFree(&aes);
#endif /* HAVE_AESCCM && WOLFSSL_AES_128 */
    return EXPECT_RESULT();
} /* END test_wc_AesCcmAeadEdgeCases */

/*
 * wc_AesCcmEncrypt_ex() carries the same nonce-counter contract as
 * wc_AesGcmEncrypt_ex(): the nonce reported through ivOut must be the one the
 * ciphertext was produced with, and the counter must advance so no two records
 * share a nonce. No CCM backend defers work today, but the counter is advanced
 * on a deferred submission as well so that adding one cannot silently
 * reintroduce nonce reuse.
 */
int test_wc_AesCcmEncrypt_ex_NonceUnique(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128) && \
    !defined(WC_NO_RNG) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || \
     (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)))
    Aes    aes;
    byte   key[AES_128_KEY_SIZE];
    byte   nonce[CCM_NONCE_MIN_SZ];
    byte   plain[32];
    byte   cipher[32];
    byte   tag[WC_AES_BLOCK_SIZE];
    byte   ivOut[TEST_AES_NONCE_RECS][CCM_NONCE_MIN_SZ];
    byte   expected[CCM_NONCE_MIN_SZ];
    int    i;
    int    j;
#ifdef HAVE_AES_DECRYPT
    Aes    dec;
    byte   plainOut[32];

    XMEMSET(&dec, 0, sizeof(dec));
#endif

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(ivOut, 0, sizeof(ivOut));
    XMEMSET(key, 0x2b, sizeof(key));
    XMEMSET(plain, 0x41, sizeof(plain));
    /* Start two below a low-order boundary so the loop crosses a carry. */
    XMEMSET(nonce, 0x00, sizeof(nonce));
    nonce[sizeof(nonce) - 2] = 0xFF;
    nonce[sizeof(nonce) - 1] = 0xFE;

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesCcmSetKey(&aes, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesCcmSetNonce(&aes, nonce, sizeof(nonce)), 0);

#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesInit(&dec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesCcmSetKey(&dec, key, sizeof(key)), 0);
#endif

    for (i = 0; i < TEST_AES_NONCE_RECS; i++) {
        ExpectIntEQ(wc_AesCcmEncrypt_ex(&aes, cipher, plain,
            (word32)sizeof(plain), ivOut[i], sizeof(nonce), tag, sizeof(tag),
            NULL, 0), 0);

        for (j = 0; j < i; j++) {
            ExpectIntNE(XMEMCMP(ivOut[i], ivOut[j], sizeof(nonce)), 0);
        }

        if (i == 0) {
            ExpectIntEQ(XMEMCMP(ivOut[i], nonce, sizeof(nonce)), 0);
        }
        else {
            XMEMCPY(expected, ivOut[i - 1], sizeof(nonce));
            test_aes_nonce_inc(expected, (int)sizeof(nonce));
            ExpectIntEQ(XMEMCMP(ivOut[i], expected, sizeof(nonce)), 0);
        }

    #ifdef HAVE_AES_DECRYPT
        XMEMSET(plainOut, 0, sizeof(plainOut));
        ExpectIntEQ(wc_AesCcmDecrypt(&dec, plainOut, cipher,
            (word32)sizeof(cipher), ivOut[i], sizeof(nonce), tag, sizeof(tag),
            NULL, 0), 0);
        ExpectIntEQ(XMEMCMP(plainOut, plain, sizeof(plain)), 0);
    #endif
    }

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* A nonce cached before the key must survive the set-key. */
    ExpectIntEQ(wc_AesCcmSetNonce(&aes, nonce, sizeof(nonce)), 0);
    ExpectIntEQ(wc_AesCcmSetKey(&aes, key, sizeof(key)), 0);
    ExpectIntEQ(wc_AesCcmEncrypt_ex(&aes, cipher, plain,
        (word32)sizeof(plain), ivOut[0], sizeof(nonce), tag, sizeof(tag),
        NULL, 0), 0);
    ExpectIntEQ(XMEMCMP(ivOut[0], nonce, sizeof(nonce)), 0);
#endif

#ifdef HAVE_AES_DECRYPT
    wc_AesFree(&dec);
#endif
    wc_AesFree(&aes);
#endif /* !NO_AES && HAVE_AESCCM && WOLFSSL_AES_128 && !WC_NO_RNG &&
        * !HAVE_SELFTEST && modern FIPS */
    return EXPECT_RESULT();
} /* END test_wc_AesCcmEncrypt_ex_NonceUnique */

/*******************************************************************************
 * AES-XTS
 ******************************************************************************/

/*
 * test function for wc_AesXtsSetKey()
 */
int test_wc_AesXtsSetKey(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS)
    XtsAes aes;
#ifdef WOLFSSL_AES_128
    byte key16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    };
#endif
#if defined(WOLFSSL_AES_192) && !defined(HAVE_FIPS)
    byte key24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
#endif
#ifdef WOLFSSL_AES_256
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
#endif
    byte badKey16[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65
    };
    byte badKey24[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36
    };
    byte badKey32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x37, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65
    };
#if defined(HAVE_FIPS) || !defined(WC_AES_XTS_ALLOW_DUPLICATE_KEYS)
    static const byte dupKey32[AES_256_KEY_SIZE * 2] = { 0 };
#endif
    byte* key;
    word32 keyLen;

#ifdef WOLFSSL_AES_128
    key = key16;
    keyLen = sizeof(key16)/sizeof(byte);
#elif defined(WOLFSSL_AES_192)
    key = key24;
    keyLen = sizeof(key24)/sizeof(byte);
#else
    key = key32;
    keyLen = sizeof(key32)/sizeof(byte);
#endif

#ifdef WOLFSSL_AES_128
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key16, sizeof(key16)/sizeof(byte),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    wc_AesXtsFree(&aes);
#endif
#if defined(WOLFSSL_AES_192) && !defined(HAVE_FIPS)
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key24, sizeof(key24)/sizeof(byte),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    wc_AesXtsFree(&aes);
#endif
#ifdef WOLFSSL_AES_256
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32)/sizeof(byte),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    wc_AesXtsFree(&aes);
#endif

    /* Pass in bad args. */
    ExpectIntEQ(wc_AesXtsSetKey(NULL, NULL, keyLen, AES_ENCRYPTION, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsSetKey(NULL, key, keyLen, AES_ENCRYPTION, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, NULL, keyLen, AES_ENCRYPTION, NULL,
        INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, badKey16, sizeof(badKey16)/sizeof(byte),
        AES_ENCRYPTION, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(WC_KEY_SIZE_E));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, badKey24, sizeof(badKey24)/sizeof(byte),
        AES_ENCRYPTION, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(WC_KEY_SIZE_E));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, badKey32, sizeof(badKey32)/sizeof(byte),
        AES_ENCRYPTION, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(WC_KEY_SIZE_E));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key, keyLen, -2, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#if defined(HAVE_FIPS) || !defined(WC_AES_XTS_ALLOW_DUPLICATE_KEYS)
#ifdef WOLFSSL_AES_128
    ExpectIntEQ(wc_AesXtsSetKey(&aes, dupKey32, AES_128_KEY_SIZE * 2,
        AES_ENCRYPTION, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
#if defined(WOLFSSL_AES_192) && !defined(HAVE_FIPS)
    ExpectIntEQ(wc_AesXtsSetKey(&aes, dupKey32, AES_192_KEY_SIZE * 2,
        AES_ENCRYPTION, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
#ifdef WOLFSSL_AES_256
    ExpectIntEQ(wc_AesXtsSetKey(&aes, dupKey32, AES_256_KEY_SIZE * 2,
        AES_ENCRYPTION, NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
#endif /* HAVE_FIPS || !WC_AES_XTS_ALLOW_DUPLICATE_KEYS */

#endif
    return EXPECT_RESULT();
} /* END test_wc_AesXtsSetKey */

int test_wc_AesXtsEncryptDecrypt_Sizes(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_256) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    #define XTS_LEN     (WC_AES_BLOCK_SIZE * 16)
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte tweak[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    };
    XtsAes aes;
    word32 tweakLen = (word32)sizeof(tweak)/sizeof(byte);
    int sz;
    WC_DECLARE_VAR(plain, byte, XTS_LEN, NULL);
    WC_DECLARE_VAR(cipher, byte, XTS_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_DECLARE_VAR(decrypted, byte, XTS_LEN, NULL);
#endif

    WC_ALLOC_VAR(plain, byte, XTS_LEN, NULL);
    WC_ALLOC_VAR(cipher, byte, XTS_LEN, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_ALLOC_VAR(decrypted, byte, XTS_LEN, NULL);
#endif

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
#ifdef HAVE_AES_DECRYPT
    ExpectNotNull(decrypted);
#endif
#endif

    XMEMSET(&aes, 0, sizeof(Aes));
    XMEMSET(plain, 0xa5, XTS_LEN);

    for (sz = WC_AES_BLOCK_SIZE; sz <= XTS_LEN; sz *= 2) {
        ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32)/sizeof(byte),
            AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
        XMEMSET(cipher, 0, XTS_LEN);
        ExpectIntEQ(wc_AesXtsEncrypt(&aes, cipher, plain, sz, tweak, tweakLen),
            0);
        wc_AesXtsFree(&aes);

#ifdef HAVE_AES_DECRYPT
        ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32)/sizeof(byte),
            AES_DECRYPTION, NULL, INVALID_DEVID), 0);
        XMEMSET(decrypted, 0xff, XTS_LEN);
        ExpectIntEQ(wc_AesXtsDecrypt(&aes, decrypted, cipher, sz, tweak,
            tweakLen), 0);
        ExpectBufEQ(decrypted, plain, sz);
        wc_AesXtsFree(&aes);
#endif
    }

    WC_FREE_VAR(plain, NULL);
    WC_FREE_VAR(cipher, NULL);
#ifdef HAVE_AES_DECRYPT
    WC_FREE_VAR(decrypted, NULL);
#endif
#endif
    return EXPECT_RESULT();
}

/*
 * test function for wc_AesXtsEncrypt and wc_AesXtsDecrypt
 */
int test_wc_AesXtsEncryptDecrypt(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_256)
    XtsAes  aes;
    byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    byte vector[] = { /* Now is the time for all w/o trailing 0 */
        0x4e,0x6f,0x77,0x20,0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74,0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20,0x61,0x6c,0x6c,0x20
    };
    byte tweak[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    };
    word32 tweakLen = (word32)sizeof(tweak)/sizeof(byte);
    byte enc[sizeof(vector)];
    byte resultT[WC_AES_BLOCK_SIZE];
    byte dec[sizeof(vector)];

    /* Init stack variables. */
    XMEMSET(&aes, 0, sizeof(Aes));
    XMEMSET(enc, 0, sizeof(vector));
    XMEMSET(dec, 0, sizeof(vector));
    XMEMSET(resultT, 0, WC_AES_BLOCK_SIZE);

    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32)/sizeof(byte),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncrypt(&aes, enc, vector, sizeof(vector), tweak,
        tweakLen), 0);
    wc_AesXtsFree(&aes);
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32)/sizeof(byte),
        AES_DECRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsDecrypt(&aes, dec, enc, sizeof(vector), tweak,
        tweakLen), 0);
    ExpectIntEQ(XMEMCMP(vector, dec, sizeof(vector)), 0);
    wc_AesXtsFree(&aes);

    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32)/sizeof(byte),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    /* Test bad args for wc_AesXtsEncrypt and wc_AesXtsDecrypt */
    ExpectIntEQ(wc_AesXtsEncrypt(NULL, enc, vector, sizeof(vector), tweak,
        tweakLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsEncrypt(&aes, NULL, vector, sizeof(vector), tweak,
        tweakLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsEncrypt(&aes, enc, NULL, sizeof(vector), tweak,
        tweakLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesXtsFree(&aes);
    /* END wc_AesXtsEncrypt */

#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32)/sizeof(byte),
        AES_DECRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsDecrypt(NULL, dec, enc, sizeof(enc)/sizeof(byte),
        tweak, tweakLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsDecrypt(&aes, NULL, enc, sizeof(enc)/sizeof(byte),
        tweak, tweakLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsDecrypt(&aes, dec, NULL, sizeof(enc)/sizeof(byte),
        tweak, tweakLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesXtsFree(&aes);
#endif /* HAVE_AES_DECRYPT */
#endif

    return EXPECT_RESULT();
} /* END test_wc_AesXtsEncryptDecrypt */

/*******************************************************************************
 * AES-XTS overlapping (in-place) buffers
 ******************************************************************************/

/*
 * Verify that wc_AesXtsEncrypt / wc_AesXtsDecrypt work correctly when the
 * plaintext/ciphertext pointer is the same buffer (in == out).  The software
 * path explicitly handles this case by reading each input block into a local
 * copy before XOR-and-encrypt, so in-place operation is safe.
 */
int test_wc_AesXtsEncryptDecrypt_InPlace(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_256) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    XtsAes aes;
    static const byte key64[64] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    static const byte tweak[WC_AES_BLOCK_SIZE] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    /* 24 bytes: one full block + 8-byte partial block (CTS-style steal) */
    static const byte plain[24] = {
        0x4e, 0x6f, 0x77, 0x20, 0x69, 0x73, 0x20, 0x74,
        0x68, 0x65, 0x20, 0x74, 0x69, 0x6d, 0x65, 0x20,
        0x66, 0x6f, 0x72, 0x20, 0x61, 0x6c, 0x6c, 0x20
    };
    byte ref_ct[sizeof(plain)];
    byte buf[sizeof(plain)];

    XMEMSET(&aes, 0, sizeof(aes));

    /* Reference ciphertext with separate in/out buffers */
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key64, sizeof(key64),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncrypt(&aes, ref_ct, plain, sizeof(plain),
        tweak, sizeof(tweak)), 0);
    wc_AesXtsFree(&aes);

    /* Encrypt in-place (out == in) - must produce the same ciphertext */
    XMEMCPY(buf, plain, sizeof(buf));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key64, sizeof(key64),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncrypt(&aes, buf, buf, sizeof(buf),
        tweak, sizeof(tweak)), 0);
    wc_AesXtsFree(&aes);
    ExpectBufEQ(buf, ref_ct, sizeof(buf));

#ifdef HAVE_AES_DECRYPT
    /* Decrypt in-place - must recover original plaintext */
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key64, sizeof(key64),
        AES_DECRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsDecrypt(&aes, buf, buf, sizeof(buf),
        tweak, sizeof(tweak)), 0);
    wc_AesXtsFree(&aes);
    ExpectBufEQ(buf, plain, sizeof(buf));
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesXtsEncryptDecrypt_InPlace */

/*******************************************************************************
 * AES-XTS unaligned buffers
 ******************************************************************************/

/*
 * Verify that wc_AesXtsEncrypt / wc_AesXtsDecrypt produce correct results
 * when plaintext and ciphertext buffers are byte-offset (unaligned).  Tests
 * offsets 1, 2, and 3.  Same key/tweak/plain as InPlace test.
 */
int test_wc_AesXtsEncryptDecrypt_UnalignedBuffers(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_256) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    XtsAes aes;
    static const byte key64[64] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    static const byte tweak[WC_AES_BLOCK_SIZE] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    static const byte plain[24] = {
        0x4e, 0x6f, 0x77, 0x20, 0x69, 0x73, 0x20, 0x74,
        0x68, 0x65, 0x20, 0x74, 0x69, 0x6d, 0x65, 0x20,
        0x66, 0x6f, 0x72, 0x20, 0x61, 0x6c, 0x6c, 0x20
    };
    byte ref_ct[sizeof(plain)];
    byte in_buf[sizeof(plain) + 3], out_buf[sizeof(plain) + 3];
    int off;

    XMEMSET(&aes, 0, sizeof(aes));

    /* Reference ciphertext with naturally-aligned buffers */
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key64, sizeof(key64),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncrypt(&aes, ref_ct, plain, sizeof(plain),
        tweak, sizeof(tweak)), 0);
    wc_AesXtsFree(&aes);

    /* Encrypt with byte offsets 1, 2, 3 on both in and out */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMCPY(in_buf + off, plain, sizeof(plain));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        ExpectIntEQ(wc_AesXtsSetKey(&aes, key64, sizeof(key64),
            AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesXtsEncrypt(&aes, out_buf + off, in_buf + off,
            sizeof(plain), tweak, sizeof(tweak)), 0);
        wc_AesXtsFree(&aes);
        ExpectBufEQ(out_buf + off, ref_ct, sizeof(plain));
    }

#ifdef HAVE_AES_DECRYPT
    /* Decrypt with byte offsets 1, 2, 3 */
    for (off = 1; off <= 3 && EXPECT_SUCCESS(); off++) {
        XMEMCPY(in_buf + off, ref_ct, sizeof(plain));
        XMEMSET(out_buf, 0, sizeof(out_buf));
        ExpectIntEQ(wc_AesXtsSetKey(&aes, key64, sizeof(key64),
            AES_DECRYPTION, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesXtsDecrypt(&aes, out_buf + off, in_buf + off,
            sizeof(plain), tweak, sizeof(tweak)), 0);
        wc_AesXtsFree(&aes);
        ExpectBufEQ(out_buf + off, plain, sizeof(plain));
    }
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesXtsEncryptDecrypt_UnalignedBuffers */

/*******************************************************************************
 * AES-XTS streaming (Init/Update/Final)
 ******************************************************************************/

/*
 * test function for AES-XTS streaming encrypt/decrypt
 */
int test_wc_AesXtsStream(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_256) && defined(WOLFSSL_AESXTS_STREAM) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_KCAPI)
    /* Same key as test_wc_AesXtsEncryptDecrypt */
    static const byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    static const byte tweak[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    /* Non-block-aligned plaintext from test_wc_AesXtsEncryptDecrypt (24 bytes) */
    static const byte vector[] = {
        0x4e, 0x6f, 0x77, 0x20, 0x69, 0x73, 0x20, 0x74,
        0x68, 0x65, 0x20, 0x74, 0x69, 0x6d, 0x65, 0x20,
        0x66, 0x6f, 0x72, 0x20, 0x61, 0x6c, 0x6c, 0x20
    };
    const word32 tweakLen = (word32)sizeof(tweak);
    XtsAes aes;
    XtsAesStreamData xtsStream;
    byte plain3[WC_AES_BLOCK_SIZE * 3];  /* block-aligned plaintext */
    byte expEnc[sizeof(vector)];          /* expected ciphertext (non-aligned) */
    byte expEnc3[WC_AES_BLOCK_SIZE * 3];  /* expected ciphertext (3 blocks) */
    byte enc[WC_AES_BLOCK_SIZE * 3];
#ifdef HAVE_AES_DECRYPT
    byte dec[WC_AES_BLOCK_SIZE * 3];
#endif

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(plain3, 0xa5, sizeof(plain3));

    /* Get expected ciphertext for non-aligned vector via single-shot */
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncrypt(&aes, expEnc, vector, sizeof(vector), tweak,
        tweakLen), 0);
    wc_AesXtsFree(&aes);

    /* Get expected ciphertext for 3-block plain via single-shot */
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncrypt(&aes, expEnc3, plain3, sizeof(plain3), tweak,
        tweakLen), 0);
    wc_AesXtsFree(&aes);

    /* --- Stream encrypt: Init + Final(non-aligned, 24 bytes) --- */
    XMEMSET(enc, 0, sizeof(enc));
    XMEMSET(&xtsStream, 0, sizeof(xtsStream));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak, tweakLen, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptFinal(&aes, enc, vector, sizeof(vector),
        &xtsStream), 0);
    ExpectBufEQ(enc, expEnc, sizeof(expEnc));
    wc_AesXtsFree(&aes);

    /* --- Stream encrypt: Init + Update(2 blocks) + Final(1 block) --- */
    XMEMSET(enc, 0, sizeof(enc));
    XMEMSET(&xtsStream, 0, sizeof(xtsStream));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak, tweakLen, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, enc, plain3,
        WC_AES_BLOCK_SIZE * 2, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptFinal(&aes,
        enc + WC_AES_BLOCK_SIZE * 2,
        plain3 + WC_AES_BLOCK_SIZE * 2,
        WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectBufEQ(enc, expEnc3, sizeof(expEnc3));
    wc_AesXtsFree(&aes);

    /* --- Stream encrypt: Init + Update(1 block) x3 via individual calls +
     *     Final(0 bytes) --- */
    XMEMSET(enc, 0, sizeof(enc));
    XMEMSET(&xtsStream, 0, sizeof(xtsStream));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak, tweakLen, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, enc,
        plain3, WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes,
        enc + WC_AES_BLOCK_SIZE,
        plain3 + WC_AES_BLOCK_SIZE, WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes,
        enc + WC_AES_BLOCK_SIZE * 2,
        plain3 + WC_AES_BLOCK_SIZE * 2, WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptFinal(&aes, NULL, NULL, 0, &xtsStream), 0);
    ExpectBufEQ(enc, expEnc3, sizeof(expEnc3));
    wc_AesXtsFree(&aes);

#ifdef HAVE_AES_DECRYPT
    /* --- Stream decrypt: Init + Final(non-aligned, 24 bytes) --- */
    XMEMSET(dec, 0, sizeof(dec));
    XMEMSET(&xtsStream, 0, sizeof(xtsStream));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_DECRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsDecryptInit(&aes, tweak, tweakLen, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsDecryptFinal(&aes, dec, expEnc, sizeof(expEnc),
        &xtsStream), 0);
    ExpectBufEQ(dec, vector, sizeof(vector));
    wc_AesXtsFree(&aes);

    /* --- Stream decrypt: Init + Update(2 blocks) + Final(1 block) --- */
    XMEMSET(dec, 0, sizeof(dec));
    XMEMSET(&xtsStream, 0, sizeof(xtsStream));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_DECRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsDecryptInit(&aes, tweak, tweakLen, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsDecryptUpdate(&aes, dec, expEnc3,
        WC_AES_BLOCK_SIZE * 2, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsDecryptFinal(&aes,
        dec + WC_AES_BLOCK_SIZE * 2,
        expEnc3 + WC_AES_BLOCK_SIZE * 2,
        WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectBufEQ(dec, plain3, sizeof(plain3));
    wc_AesXtsFree(&aes);
#endif /* HAVE_AES_DECRYPT */

    /* --- Bad args --- */
    XMEMSET(&xtsStream, 0, sizeof(xtsStream));
    /* NULL aes */
    ExpectIntEQ(wc_AesXtsEncryptInit(NULL, tweak, tweakLen, &xtsStream),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* NULL tweak */
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, NULL, tweakLen, &xtsStream),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* NULL stream */
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak, tweakLen, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* sz not a multiple of block size */
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, enc, plain3, 1, &xtsStream),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* NULL stream to Update */
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, enc, plain3,
        WC_AES_BLOCK_SIZE, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* NULL stream to Final */
    ExpectIntEQ(wc_AesXtsEncryptFinal(&aes, enc, vector, sizeof(vector), NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesXtsDecryptInit(NULL, tweak, tweakLen, &xtsStream),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsDecryptInit(&aes, NULL, tweakLen, &xtsStream),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsDecryptInit(&aes, tweak, tweakLen, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsDecryptUpdate(&aes, dec, expEnc3,
        WC_AES_BLOCK_SIZE, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsDecryptFinal(&aes, dec, expEnc3, sizeof(plain3), NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif /* HAVE_AES_DECRYPT */
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesXtsStream */

/*******************************************************************************
 * AES-XTS streaming mid-stream state corruption
 ******************************************************************************/

/*
 * Verify that calling wc_AesXtsEncryptUpdate / wc_AesXtsDecryptUpdate after
 * wc_AesXtsEncryptFinal / wc_AesXtsDecryptFinal is rejected.
 *
 * AES-XTS tracks state through stream->bytes_crypted_with_this_tweak.  After
 * a Final call that processed a non-block-aligned chunk, this field is left
 * with a value whose low bits are non-zero.  A subsequent Update call checks
 * this condition and returns BAD_FUNC_ARG to prevent reuse of a completed
 * streaming session.
 */
int test_wc_AesXtsStream_MidStreamState(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_256) && defined(WOLFSSL_AESXTS_STREAM) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_KCAPI)
    static const byte key64[64] = {
        0x30,0x31,0x32,0x33, 0x34,0x35,0x36,0x37,
        0x30,0x31,0x32,0x33, 0x34,0x35,0x36,0x37,
        0x30,0x31,0x32,0x33, 0x34,0x35,0x36,0x37,
        0x30,0x31,0x32,0x33, 0x34,0x35,0x36,0x37,
        0x38,0x39,0x61,0x62, 0x63,0x64,0x65,0x66,
        0x38,0x39,0x61,0x62, 0x63,0x64,0x65,0x66,
        0x38,0x39,0x61,0x62, 0x63,0x64,0x65,0x66,
        0x38,0x39,0x61,0x62, 0x63,0x64,0x65,0x66
    };
    static const byte tweak[WC_AES_BLOCK_SIZE] = {
        0x30,0x31,0x32,0x33, 0x34,0x35,0x36,0x37,
        0x38,0x39,0x61,0x62, 0x63,0x64,0x65,0x66
    };
    /* 24-byte (non-block-aligned) vector - ensures Final leaves
     * bytes_crypted_with_this_tweak with a value whose low 4 bits are
     * non-zero, triggering the guard on the next Update call. */
    static const byte plain24[24] = {
        0x4e,0x6f,0x77,0x20, 0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74, 0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20, 0x61,0x6c,0x6c,0x20
    };
    /* One full block for the subsequent (illegal) Update call. */
    static const byte oneBlock[WC_AES_BLOCK_SIZE] = { 0 };
    XtsAes aes;
    XtsAesStreamData xtsStream;
    byte enc[24];
    byte dummy[WC_AES_BLOCK_SIZE];

    XMEMSET(&aes, 0, sizeof(aes));

    /* ------------------------------------------------------------------
     * Encrypt: Init -> Final (non-aligned 24 B) -> Update must fail
     * ------------------------------------------------------------------ */
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key64, sizeof(key64),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak, sizeof(tweak), &xtsStream), 0);
    /* Final processes all 24 bytes; bytes_crypted_with_this_tweak becomes 24
     * (not a multiple of WC_AES_BLOCK_SIZE=16). */
    ExpectIntEQ(wc_AesXtsEncryptFinal(&aes, enc, plain24, sizeof(plain24),
        &xtsStream), 0);
    /* The subsequent Update must be rejected because the stream is "done". */
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, dummy, oneBlock, sizeof(oneBlock),
        &xtsStream), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesXtsFree(&aes);

#ifdef HAVE_AES_DECRYPT
    /* ------------------------------------------------------------------
     * Decrypt: Init -> Final (non-aligned 24 B) -> Update must fail
     * ------------------------------------------------------------------ */
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key64, sizeof(key64),
        AES_DECRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsDecryptInit(&aes, tweak, sizeof(tweak), &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsDecryptFinal(&aes, enc, enc, sizeof(enc),
        &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsDecryptUpdate(&aes, dummy, oneBlock, sizeof(oneBlock),
        &xtsStream), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesXtsFree(&aes);
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesXtsStream_MidStreamState */

/*******************************************************************************
 * AES-XTS streaming re-initialization after Final
 ******************************************************************************/

/*
 * Verify that an AES-XTS streaming context can be re-initialized and reused
 * after wc_AesXtsEncryptFinal / wc_AesXtsDecryptFinal.
 *
 * wc_AesXtsEncryptInit unconditionally resets stream->bytes_crypted_with_this_tweak
 * to 0 and reloads the tweak, so it is safe to call it again after Final.
 *
 *  1. Re-init with the same key and tweak produces identical ciphertext.
 *  2. Re-init with a different tweak produces different ciphertext.
 *  3. Re-init after an abandoned session (Init + Update but no Final) works.
 *  4. Decrypt re-init: recover plaintext across two separate sessions.
 */
int test_wc_AesXtsStream_ReinitAfterFinal(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_256) && defined(WOLFSSL_AESXTS_STREAM) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_KCAPI)
    static const byte key64[64] = {
        0x30,0x31,0x32,0x33, 0x34,0x35,0x36,0x37,
        0x30,0x31,0x32,0x33, 0x34,0x35,0x36,0x37,
        0x30,0x31,0x32,0x33, 0x34,0x35,0x36,0x37,
        0x30,0x31,0x32,0x33, 0x34,0x35,0x36,0x37,
        0x38,0x39,0x61,0x62, 0x63,0x64,0x65,0x66,
        0x38,0x39,0x61,0x62, 0x63,0x64,0x65,0x66,
        0x38,0x39,0x61,0x62, 0x63,0x64,0x65,0x66,
        0x38,0x39,0x61,0x62, 0x63,0x64,0x65,0x66
    };
    /* Two distinct tweaks (sector numbers). */
    static const byte tweak1[WC_AES_BLOCK_SIZE] = {
        0x30,0x31,0x32,0x33, 0x34,0x35,0x36,0x37,
        0x38,0x39,0x61,0x62, 0x63,0x64,0x65,0x66
    };
    static const byte tweak2[WC_AES_BLOCK_SIZE] = {
        0x30,0x31,0x32,0x33, 0x34,0x35,0x36,0x37,
        0x38,0x39,0x61,0x62, 0x63,0x64,0x65,0x67  /* last byte differs */
    };
    /* Two-block-aligned plaintext + a partial tail (40 bytes total). */
    static const byte plain[40] = {
        0x4e,0x6f,0x77,0x20, 0x69,0x73,0x20,0x74,
        0x68,0x65,0x20,0x74, 0x69,0x6d,0x65,0x20,
        0x66,0x6f,0x72,0x20, 0x61,0x6c,0x6c,0x20,
        0x67,0x6f,0x6f,0x64, 0x20,0x6d,0x65,0x6e,
        0x20,0x74,0x6f,0x20, 0x63,0x6f,0x6d,0x65
    };
    XtsAes aes;
    XtsAesStreamData xtsStream;
    byte ct1[sizeof(plain)], ct2[sizeof(plain)], ct3[sizeof(plain)];
#ifdef HAVE_AES_DECRYPT
    byte pt[sizeof(plain)];
#endif

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key64, sizeof(key64),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);

    /* ---- Session 1: baseline ----
     * One full block via Update, the remaining 24 bytes via Final.
     * Note: AesXtsEncryptFinal forwards to the Update path, so the Final
     * size must be >= WC_AES_BLOCK_SIZE when sz > 0. */
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak1, sizeof(tweak1), &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, ct1, plain,
        WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptFinal(&aes, ct1 + WC_AES_BLOCK_SIZE,
        plain + WC_AES_BLOCK_SIZE,
        sizeof(plain) - WC_AES_BLOCK_SIZE, &xtsStream), 0);

    /* ---- Session 2: re-init with same tweak -> must match ---- */
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak1, sizeof(tweak1), &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, ct2, plain,
        WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptFinal(&aes, ct2 + WC_AES_BLOCK_SIZE,
        plain + WC_AES_BLOCK_SIZE,
        sizeof(plain) - WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectBufEQ(ct2, ct1, sizeof(ct1));

    /* ---- Session 3: re-init with different tweak -> must differ ---- */
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak2, sizeof(tweak2), &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, ct3, plain,
        WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptFinal(&aes, ct3 + WC_AES_BLOCK_SIZE,
        plain + WC_AES_BLOCK_SIZE,
        sizeof(plain) - WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectIntNE(XMEMCMP(ct3, ct1, sizeof(ct1)), 0);

    /* ---- Session 4: re-init after abandoned (no Final) session ---- */
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak2, sizeof(tweak2), &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, ct3, plain,
        WC_AES_BLOCK_SIZE, &xtsStream), 0);
    /* Abandon - re-init with tweak1, must give session-1 output. */
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak1, sizeof(tweak1), &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, ct2, plain,
        WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsEncryptFinal(&aes, ct2 + WC_AES_BLOCK_SIZE,
        plain + WC_AES_BLOCK_SIZE,
        sizeof(plain) - WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectBufEQ(ct2, ct1, sizeof(ct1));

    wc_AesXtsFree(&aes);

#ifdef HAVE_AES_DECRYPT
    /* ---- Decrypt: re-init recovers plaintext on each session ---- */
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key64, sizeof(key64),
        AES_DECRYPTION, NULL, INVALID_DEVID), 0);

    /* Session A: decrypt ct1 with tweak1 -> plaintext. */
    ExpectIntEQ(wc_AesXtsDecryptInit(&aes, tweak1, sizeof(tweak1), &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsDecryptUpdate(&aes, pt, ct1,
        WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsDecryptFinal(&aes, pt + WC_AES_BLOCK_SIZE,
        ct1 + WC_AES_BLOCK_SIZE,
        sizeof(ct1) - WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectBufEQ(pt, plain, sizeof(plain));

    /* Session B: re-init and decrypt again -> same plaintext. */
    ExpectIntEQ(wc_AesXtsDecryptInit(&aes, tweak1, sizeof(tweak1), &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsDecryptUpdate(&aes, pt, ct1,
        WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectIntEQ(wc_AesXtsDecryptFinal(&aes, pt + WC_AES_BLOCK_SIZE,
        ct1 + WC_AES_BLOCK_SIZE,
        sizeof(ct1) - WC_AES_BLOCK_SIZE, &xtsStream), 0);
    ExpectBufEQ(pt, plain, sizeof(plain));

    wc_AesXtsFree(&aes);
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesXtsStream_ReinitAfterFinal */

/*******************************************************************************
 * AES-XTS sector APIs
 ******************************************************************************/

/* A streaming request that would overflow the per-tweak byte counter is
 * refused before any data is touched, and the counter is left as it was. */
int test_wc_AesXtsStream_CounterOverflow(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_256) && defined(WOLFSSL_AESXTS_STREAM) && \
    !defined(WC_AESXTS_STREAM_NO_REQUEST_ACCOUNTING) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_KCAPI)
    static const byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    static const byte tweak[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    XtsAes aes;
    XtsAesStreamData xs;
    byte buf[WC_AES_BLOCK_SIZE * 2];

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(&xs, 0, sizeof(xs));
    XMEMSET(buf, 0x5a, sizeof(buf));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak, sizeof(tweak), &xs), 0);
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, buf, buf, WC_AES_BLOCK_SIZE,
        &xs), 0);
#if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)
    /* One block is counted, so this size overflows a 32-bit total. */
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, buf, buf,
        0xFFFFFFF0U, &xs), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
#if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)
    /* The refused request did not touch the counter: a block still fits. */
    ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, buf, buf, WC_AES_BLOCK_SIZE,
        &xs), 0);
    ExpectIntEQ(wc_AesXtsEncryptFinal(&aes, NULL, NULL, 0, &xs), 0);
#endif
    wc_AesXtsFree(&aes);
#endif
    return EXPECT_RESULT();
}

/* Callers hand AES plain byte buffers, so every entry must accept any
 * alignment; the 32-bit Arm bulk block routine once required word alignment. */
int test_wc_AesUnalignedBuffers(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    (defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_XTS)) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_KCAPI)
    /* XTS needs two distinct keys, so the halves differ. */
    static const byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x66, 0x65, 0x64, 0x63, 0x62, 0x61, 0x39, 0x38,
        0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31, 0x30
    };
    /* Eight blocks: enough for the four-block bulk path to run twice. */
    const word32 sz = WC_AES_BLOCK_SIZE * 8;
    byte in[WC_AES_BLOCK_SIZE * 8 + 4];
    byte out[WC_AES_BLOCK_SIZE * 8 + 4];
    byte ref[WC_AES_BLOCK_SIZE * 8];
    word32 i, offIn, offOut;

    for (i = 0; i < sizeof(in); i++)
        in[i] = (byte)(i * 7 + 3);

#ifdef HAVE_AES_ECB
    {
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, key32, 16, NULL, AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesEcbEncrypt(&aes, ref, in, sz), 0);
        for (offIn = 0; offIn < 4; offIn++) {
            for (offOut = 0; offOut < 4; offOut++) {
                XMEMMOVE(in + offIn, in, sz);
                XMEMSET(out, 0, sizeof(out));
                ExpectIntEQ(wc_AesEcbEncrypt(&aes, out + offOut, in + offIn,
                    sz), 0);
                ExpectBufEQ(out + offOut, ref, sz);
                XMEMMOVE(in, in + offIn, sz);
            }
        }
        wc_AesFree(&aes);
    }
#endif
#if defined(HAVE_AES_ECB) && defined(HAVE_AES_DECRYPT)
    {
        /* The bulk block routine has a separate decrypt entry, so cover it too. */
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, key32, 16, NULL, AES_DECRYPTION), 0);
        ExpectIntEQ(wc_AesEcbDecrypt(&aes, ref, in, sz), 0);
        for (offIn = 0; offIn < 4; offIn++) {
            for (offOut = 0; offOut < 4; offOut++) {
                XMEMMOVE(in + offIn, in, sz);
                XMEMSET(out, 0, sizeof(out));
                ExpectIntEQ(wc_AesEcbDecrypt(&aes, out + offOut, in + offIn,
                    sz), 0);
                ExpectBufEQ(out + offOut, ref, sz);
                XMEMMOVE(in, in + offIn, sz);
            }
        }
        wc_AesFree(&aes);
    }
#endif
#ifdef WOLFSSL_AES_XTS
    {
        static const byte tweak[WC_AES_BLOCK_SIZE] = {
            0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
            0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
        };
        XtsAes xaes;
        XMEMSET(&xaes, 0, sizeof(xaes));
        ExpectIntEQ(wc_AesXtsSetKey(&xaes, key32, sizeof(key32),
            AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesXtsEncrypt(&xaes, ref, in, sz, tweak,
            sizeof(tweak)), 0);
        for (offIn = 0; offIn < 4; offIn++) {
            for (offOut = 0; offOut < 4; offOut++) {
                XMEMMOVE(in + offIn, in, sz);
                XMEMSET(out, 0, sizeof(out));
                ExpectIntEQ(wc_AesXtsEncrypt(&xaes, out + offOut, in + offIn,
                    sz, tweak, sizeof(tweak)), 0);
                ExpectBufEQ(out + offOut, ref, sz);
                XMEMMOVE(in, in + offIn, sz);
            }
        }
        wc_AesXtsFree(&xaes);
    }
#endif
#if defined(WOLFSSL_AES_XTS) && defined(HAVE_AES_DECRYPT)
    {
        static const byte tweak2[WC_AES_BLOCK_SIZE] = {
            0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
            0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
        };
        XtsAes xaes;
        XMEMSET(&xaes, 0, sizeof(xaes));
        ExpectIntEQ(wc_AesXtsSetKey(&xaes, key32, sizeof(key32),
            AES_DECRYPTION, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesXtsDecrypt(&xaes, ref, in, sz, tweak2,
            sizeof(tweak2)), 0);
        for (offIn = 0; offIn < 4; offIn++) {
            for (offOut = 0; offOut < 4; offOut++) {
                XMEMMOVE(in + offIn, in, sz);
                XMEMSET(out, 0, sizeof(out));
                ExpectIntEQ(wc_AesXtsDecrypt(&xaes, out + offOut, in + offIn,
                    sz, tweak2, sizeof(tweak2)), 0);
                ExpectBufEQ(out + offOut, ref, sz);
                XMEMMOVE(in, in + offIn, sz);
            }
        }
        wc_AesXtsFree(&xaes);
    }
#endif
#endif
    return EXPECT_RESULT();
}

/* SP 800-38E section 4: a data unit (one tweak) is at most 2^20 AES blocks. */
int test_wc_AesXtsDataUnitLimit(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_256) && FIPS_VERSION3_GE(6,0,0) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_KCAPI)
    static const byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    static const byte tweak[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    const word32 tweakLen = (word32)sizeof(tweak);
    const word32 limit = FIPS_AES_XTS_MAX_BYTES_PER_TWEAK;
    XtsAes aes;
    byte buf[WC_AES_BLOCK_SIZE * 2];

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(buf, 0, sizeof(buf));

    /* One shot: one block over the limit is refused before any data is
     * touched, so a small buffer is fine. */
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncrypt(&aes, buf, buf, limit + WC_AES_BLOCK_SIZE,
        tweak, tweakLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesXtsFree(&aes);
#if defined(HAVE_AES_DECRYPT) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_DECRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsDecrypt(&aes, buf, buf, limit + WC_AES_BLOCK_SIZE,
        tweak, tweakLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesXtsFree(&aes);
#endif

#ifdef WOLFSSL_AESXTS_STREAM
    {
        /* Streaming: near the limit a request that would overflow is refused
         * and a smaller one still fits, proving the refusal was not counted. */
        XtsAesStreamData xs;
        const word32 chunk = 64 * 1024;
        word32 done = 0;
        byte* big = (byte*)XMALLOC(chunk * 2, NULL, DYNAMIC_TYPE_TMP_BUFFER);

        ExpectNotNull(big);
        if (big != NULL) {
            XMEMSET(big, 0x5a, chunk * 2);
            XMEMSET(&xs, 0, sizeof(xs));
            ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
                AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
            ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak, tweakLen,
                &xs), 0);
            while (EXPECT_SUCCESS() && done + chunk < limit) {
                ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, big, big, chunk,
                    &xs), 0);
                done += chunk;
            }
            ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, big, big, chunk * 2,
                &xs), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)
            ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, big, big, chunk,
                &xs), 0);
#endif
            ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, buf, buf,
                WC_AES_BLOCK_SIZE, &xs), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_AesXtsEncryptFinal(&aes, NULL, NULL, 0,
                &xs), 0);
            wc_AesXtsFree(&aes);

            /* A new tweak is a new data unit. */
            XMEMSET(&xs, 0, sizeof(xs));
            ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
                AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
            ExpectIntEQ(wc_AesXtsEncryptInit(&aes, tweak, tweakLen,
                &xs), 0);
            ExpectIntEQ(wc_AesXtsEncryptUpdate(&aes, big, big, chunk,
                &xs), 0);
            ExpectIntEQ(wc_AesXtsEncryptFinal(&aes, NULL, NULL, 0,
                &xs), 0);
            wc_AesXtsFree(&aes);

/* v6.0.0 limits only encryption; decryption over the limit succeeds. */
#if FIPS_VERSION3_GE(7,0,0) && defined(HAVE_AES_DECRYPT)
            done = 0;
            XMEMSET(&xs, 0, sizeof(xs));
            ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
                AES_DECRYPTION, NULL, INVALID_DEVID), 0);
            ExpectIntEQ(wc_AesXtsDecryptInit(&aes, tweak, tweakLen,
                &xs), 0);
            while (EXPECT_SUCCESS() && done + chunk < limit) {
                ExpectIntEQ(wc_AesXtsDecryptUpdate(&aes, big, big, chunk,
                    &xs), 0);
                done += chunk;
            }
            ExpectIntEQ(wc_AesXtsDecryptUpdate(&aes, big, big, chunk * 2,
                &xs), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_AesXtsDecryptUpdate(&aes, big, big, chunk,
                &xs), 0);
            ExpectIntEQ(wc_AesXtsDecryptUpdate(&aes, buf, buf,
                WC_AES_BLOCK_SIZE, &xs), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_AesXtsDecryptFinal(&aes, NULL, NULL, 0,
                &xs), 0);
            wc_AesXtsFree(&aes);
#endif
            XFREE(big, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }
#endif /* WOLFSSL_AESXTS_STREAM */
#endif
    return EXPECT_RESULT();
}

/*
 * test function for wc_AesXtsEncryptSector, wc_AesXtsDecryptSector,
 * wc_AesXtsEncryptConsecutiveSectors, and wc_AesXtsDecryptConsecutiveSectors
 */

int test_wc_AesXtsEncryptDecryptSector(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_256) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_KCAPI)
    /* Sector size used for consecutive-sector tests (2 AES blocks) */
    #define SECTOR_SZ   (WC_AES_BLOCK_SIZE * 2)
    #define NUM_SECTORS  3
    #define TOTAL_SZ    (SECTOR_SZ * NUM_SECTORS)

    static const byte key32[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66
    };
    XtsAes aes;
    byte plain[TOTAL_SZ];
    byte enc[TOTAL_SZ];
#ifdef HAVE_AES_DECRYPT
    byte dec[TOTAL_SZ];
#endif
    byte encRef[TOTAL_SZ];   /* sector-by-sector reference */
    byte zeroTweak[WC_AES_BLOCK_SIZE];
    byte encZeroTweak[SECTOR_SZ];
    byte encSector0[SECTOR_SZ];
    byte encSector1[SECTOR_SZ];
    int i;

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(zeroTweak, 0, sizeof(zeroTweak));

    /* Fill plaintext with a recognisable pattern */
    for (i = 0; i < (int)sizeof(plain); i++)
        plain[i] = (byte)i;

    /*
     * 1. wc_AesXtsEncryptSector / wc_AesXtsDecryptSector
     */

    /* Encrypt sector 0 and verify it matches wc_AesXtsEncrypt with zero tweak */
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncryptSector(&aes, encSector0, plain,
        SECTOR_SZ, 0), 0);
    ExpectIntEQ(wc_AesXtsEncrypt(&aes, encZeroTweak, plain, SECTOR_SZ,
        zeroTweak, WC_AES_BLOCK_SIZE), 0);
    ExpectBufEQ(encSector0, encZeroTweak, SECTOR_SZ);
    wc_AesXtsFree(&aes);

    /* Encrypt sector 1 and verify it differs from sector 0 */
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncryptSector(&aes, encSector1, plain,
        SECTOR_SZ, 1), 0);
    ExpectIntNE(XMEMCMP(encSector0, encSector1, SECTOR_SZ), 0);
    wc_AesXtsFree(&aes);

#ifdef HAVE_AES_DECRYPT
    /* Decrypt sector 0 and verify roundtrip */
    XMEMSET(dec, 0, sizeof(dec));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_DECRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsDecryptSector(&aes, dec, encSector0,
        SECTOR_SZ, 0), 0);
    ExpectBufEQ(dec, plain, SECTOR_SZ);
    wc_AesXtsFree(&aes);

    /* Decrypt sector 1 and verify roundtrip */
    XMEMSET(dec, 0, sizeof(dec));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_DECRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsDecryptSector(&aes, dec, encSector1,
        SECTOR_SZ, 1), 0);
    ExpectBufEQ(dec, plain, SECTOR_SZ);
    wc_AesXtsFree(&aes);
#endif /* HAVE_AES_DECRYPT */

    /*
     * 2. wc_AesXtsEncryptConsecutiveSectors
     */

    /* Build reference ciphertext by encrypting each sector individually */
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    for (i = 0; i < NUM_SECTORS; i++) {
        ExpectIntEQ(wc_AesXtsEncryptSector(&aes,
            encRef + i * SECTOR_SZ,
            plain  + i * SECTOR_SZ,
            SECTOR_SZ, (word64)(5 + i)), 0);
    }
    wc_AesXtsFree(&aes);

    /* Encrypt all sectors in one call and compare against reference */
    XMEMSET(enc, 0, sizeof(enc));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncryptConsecutiveSectors(&aes, enc, plain,
        TOTAL_SZ, 5, SECTOR_SZ), 0);
    ExpectBufEQ(enc, encRef, TOTAL_SZ);
    wc_AesXtsFree(&aes);

#ifdef HAVE_AES_DECRYPT
    /* Decrypt all sectors at once and verify roundtrip */
    XMEMSET(dec, 0, sizeof(dec));
    ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
        AES_DECRYPTION, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsDecryptConsecutiveSectors(&aes, dec, enc,
        TOTAL_SZ, 5, SECTOR_SZ), 0);
    ExpectBufEQ(dec, plain, TOTAL_SZ);
    wc_AesXtsFree(&aes);
#endif /* HAVE_AES_DECRYPT */

    /*
     * 3. ConsecutiveSectors with a remainder (total not a multiple of sectorSz)
     *    TOTAL_SZ + WC_AES_BLOCK_SIZE bytes: NUM_SECTORS full sectors plus one
     *    partial sector of exactly WC_AES_BLOCK_SIZE bytes.
     */
    {
        #define REMAINDER_SZ  (TOTAL_SZ + WC_AES_BLOCK_SIZE)
        byte plainR[REMAINDER_SZ];
        byte encR[REMAINDER_SZ];
#ifdef HAVE_AES_DECRYPT
        byte decR[REMAINDER_SZ];
#endif
        byte encRref[REMAINDER_SZ];

        for (i = 0; i < (int)sizeof(plainR); i++)
            plainR[i] = (byte)(i ^ 0xA5);

        /* Build reference: NUM_SECTORS full + 1 partial */
        ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
            AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
        for (i = 0; i < NUM_SECTORS; i++) {
            ExpectIntEQ(wc_AesXtsEncryptSector(&aes,
                encRref + i * SECTOR_SZ,
                plainR  + i * SECTOR_SZ,
                SECTOR_SZ, (word64)(10 + i)), 0);
        }
        /* Partial final sector */
        ExpectIntEQ(wc_AesXtsEncryptSector(&aes,
            encRref + TOTAL_SZ,
            plainR  + TOTAL_SZ,
            WC_AES_BLOCK_SIZE, (word64)(10 + NUM_SECTORS)), 0);
        wc_AesXtsFree(&aes);

        /* ConsecutiveSectors with same data */
        XMEMSET(encR, 0, sizeof(encR));
        ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
            AES_ENCRYPTION, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesXtsEncryptConsecutiveSectors(&aes, encR, plainR,
            REMAINDER_SZ, 10, SECTOR_SZ), 0);
        ExpectBufEQ(encR, encRref, REMAINDER_SZ);
        wc_AesXtsFree(&aes);

#ifdef HAVE_AES_DECRYPT
        XMEMSET(decR, 0, sizeof(decR));
        ExpectIntEQ(wc_AesXtsSetKey(&aes, key32, sizeof(key32),
            AES_DECRYPTION, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesXtsDecryptConsecutiveSectors(&aes, decR, encR,
            REMAINDER_SZ, 10, SECTOR_SZ), 0);
        ExpectBufEQ(decR, plainR, REMAINDER_SZ);
        wc_AesXtsFree(&aes);
#endif /* HAVE_AES_DECRYPT */

        #undef REMAINDER_SZ
    }

    /*
     * 4. Bad args for ConsecutiveSectors
     */
    ExpectIntEQ(wc_AesXtsEncryptConsecutiveSectors(NULL, enc, plain,
        TOTAL_SZ, 0, SECTOR_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsEncryptConsecutiveSectors(&aes, NULL, plain,
        TOTAL_SZ, 0, SECTOR_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsEncryptConsecutiveSectors(&aes, enc, NULL,
        TOTAL_SZ, 0, SECTOR_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* sectorSz == 0 */
    ExpectIntEQ(wc_AesXtsEncryptConsecutiveSectors(&aes, enc, plain,
        TOTAL_SZ, 0, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* sz < WC_AES_BLOCK_SIZE */
    ExpectIntEQ(wc_AesXtsEncryptConsecutiveSectors(&aes, enc, plain,
        WC_AES_BLOCK_SIZE - 1, 0, SECTOR_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesXtsDecryptConsecutiveSectors(NULL, dec, enc,
        TOTAL_SZ, 0, SECTOR_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsDecryptConsecutiveSectors(&aes, NULL, enc,
        TOTAL_SZ, 0, SECTOR_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsDecryptConsecutiveSectors(&aes, dec, NULL,
        TOTAL_SZ, 0, SECTOR_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsDecryptConsecutiveSectors(&aes, dec, enc,
        TOTAL_SZ, 0, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesXtsDecryptConsecutiveSectors(&aes, dec, enc,
        WC_AES_BLOCK_SIZE - 1, 0, SECTOR_SZ), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif /* HAVE_AES_DECRYPT */

    #undef SECTOR_SZ
    #undef NUM_SECTORS
    #undef TOTAL_SZ
#endif
    return EXPECT_RESULT();
} /* END test_wc_AesXtsEncryptDecryptSector */

#if defined(WOLFSSL_AES_EAX) && defined(WOLFSSL_AES_256) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5, 3)) && !defined(HAVE_SELFTEST)

/*******************************************************************************
 * AES-EAX
 ******************************************************************************/

/*
 * Testing test_wc_AesEaxVectors()
 */
int test_wc_AesEaxVectors(void)
{
    EXPECT_DECLS;

    typedef struct {
        byte key[AES_256_KEY_SIZE];
        int key_length;
        byte iv[WC_AES_BLOCK_SIZE];
        int iv_length;
        byte aad[WC_AES_BLOCK_SIZE * 2];
        int aad_length;
        byte msg[WC_AES_BLOCK_SIZE * 5];
        int msg_length;
        byte ct[WC_AES_BLOCK_SIZE * 5];
        int ct_length;
        byte tag[WC_AES_BLOCK_SIZE];
        int tag_length;
        int valid;
    } AadVector;

    /*  Test vectors obtained from Google wycheproof project
     *  https://github.com/google/wycheproof
     *  from testvectors/aes_eax_test.json
     */
    const AadVector vectors[] = {
    #ifdef WOLFSSL_AES_128
        {
            /* key, key length  */
            {0x23, 0x39, 0x52, 0xde, 0xe4, 0xd5, 0xed, 0x5f,
             0x9b, 0x9c, 0x6d, 0x6f, 0xf8, 0x0f, 0xf4, 0x78}, 16,
            /* iv, iv length  */
            {0x62, 0xec, 0x67, 0xf9, 0xc3, 0xa4, 0xa4, 0x07,
             0xfc, 0xb2, 0xa8, 0xc4, 0x90, 0x31, 0xa8, 0xb3}, 16,
            /* aad, aad length  */
            {0x6b, 0xfb, 0x91, 0x4f, 0xd0, 0x7e, 0xae, 0x6b}, 8,
            /* msg, msg length  */
            {0x00}, 0,
            /* ct, ct length  */
            {0x00}, 0,
            /* tag, tag length  */
            {0xe0, 0x37, 0x83, 0x0e, 0x83, 0x89, 0xf2, 0x7b,
             0x02, 0x5a, 0x2d, 0x65, 0x27, 0xe7, 0x9d, 0x01}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x91, 0x94, 0x5d, 0x3f, 0x4d, 0xcb, 0xee, 0x0b,
             0xf4, 0x5e, 0xf5, 0x22, 0x55, 0xf0, 0x95, 0xa4}, 16,
            /* iv, iv length  */
            {0xbe, 0xca, 0xf0, 0x43, 0xb0, 0xa2, 0x3d, 0x84,
             0x31, 0x94, 0xba, 0x97, 0x2c, 0x66, 0xde, 0xbd}, 16,
            /* aad, aad length  */
            {0xfa, 0x3b, 0xfd, 0x48, 0x06, 0xeb, 0x53, 0xfa}, 8,
            /* msg, msg length  */
            {0xf7, 0xfb}, 2,
            /* ct, ct length  */
            {0x19, 0xdd}, 2,
            /* tag, tag length  */
            {0x5c, 0x4c, 0x93, 0x31, 0x04, 0x9d, 0x0b, 0xda,
             0xb0, 0x27, 0x74, 0x08, 0xf6, 0x79, 0x67, 0xe5}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x01, 0xf7, 0x4a, 0xd6, 0x40, 0x77, 0xf2, 0xe7,
             0x04, 0xc0, 0xf6, 0x0a, 0xda, 0x3d, 0xd5, 0x23}, 16,
            /* iv, iv length  */
            {0x70, 0xc3, 0xdb, 0x4f, 0x0d, 0x26, 0x36, 0x84,
             0x00, 0xa1, 0x0e, 0xd0, 0x5d, 0x2b, 0xff, 0x5e}, 16,
            /* aad, aad length  */
            {0x23, 0x4a, 0x34, 0x63, 0xc1, 0x26, 0x4a, 0xc6}, 8,
            /* msg, msg length  */
            {0x1a, 0x47, 0xcb, 0x49, 0x33}, 5,
            /* ct, ct length  */
            {0xd8, 0x51, 0xd5, 0xba, 0xe0}, 5,
            /* tag, tag length  */
            {0x3a, 0x59, 0xf2, 0x38, 0xa2, 0x3e, 0x39, 0x19,
             0x9d, 0xc9, 0x26, 0x66, 0x26, 0xc4, 0x0f, 0x80}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0xd0, 0x7c, 0xf6, 0xcb, 0xb7, 0xf3, 0x13, 0xbd,
             0xde, 0x66, 0xb7, 0x27, 0xaf, 0xd3, 0xc5, 0xe8}, 16,
            /* iv, iv length  */
            {0x84, 0x08, 0xdf, 0xff, 0x3c, 0x1a, 0x2b, 0x12,
             0x92, 0xdc, 0x19, 0x9e, 0x46, 0xb7, 0xd6, 0x17}, 16,
            /* aad, aad length  */
            {0x33, 0xcc, 0xe2, 0xea, 0xbf, 0xf5, 0xa7, 0x9d}, 8,
            /* msg, msg length  */
            {0x48, 0x1c, 0x9e, 0x39, 0xb1}, 5,
            /* ct, ct length  */
            {0x63, 0x2a, 0x9d, 0x13, 0x1a}, 5,
            /* tag, tag length  */
            {0xd4, 0xc1, 0x68, 0xa4, 0x22, 0x5d, 0x8e, 0x1f,
             0xf7, 0x55, 0x93, 0x99, 0x74, 0xa7, 0xbe, 0xde}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x35, 0xb6, 0xd0, 0x58, 0x00, 0x05, 0xbb, 0xc1,
             0x2b, 0x05, 0x87, 0x12, 0x45, 0x57, 0xd2, 0xc2}, 16,
            /* iv, iv length  */
            {0xfd, 0xb6, 0xb0, 0x66, 0x76, 0xee, 0xdc, 0x5c,
             0x61, 0xd7, 0x42, 0x76, 0xe1, 0xf8, 0xe8, 0x16}, 16,
            /* aad, aad length  */
            {0xae, 0xb9, 0x6e, 0xae, 0xbe, 0x29, 0x70, 0xe9}, 8,
            /* msg, msg length  */
            {0x40, 0xd0, 0xc0, 0x7d, 0xa5, 0xe4}, 6,
            /* ct, ct length  */
            {0x07, 0x1d, 0xfe, 0x16, 0xc6, 0x75}, 6,
            /* tag, tag length  */
            {0xcb, 0x06, 0x77, 0xe5, 0x36, 0xf7, 0x3a, 0xfe,
             0x6a, 0x14, 0xb7, 0x4e, 0xe4, 0x98, 0x44, 0xdd}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0xbd, 0x8e, 0x6e, 0x11, 0x47, 0x5e, 0x60, 0xb2,
             0x68, 0x78, 0x4c, 0x38, 0xc6, 0x2f, 0xeb, 0x22}, 16,
            /* iv, iv length  */
            {0x6e, 0xac, 0x5c, 0x93, 0x07, 0x2d, 0x8e, 0x85,
             0x13, 0xf7, 0x50, 0x93, 0x5e, 0x46, 0xda, 0x1b}, 16,
            /* aad, aad length  */
            {0xd4, 0x48, 0x2d, 0x1c, 0xa7, 0x8d, 0xce, 0x0f}, 8,
            /* msg, msg length  */
            {0x4d, 0xe3, 0xb3, 0x5c, 0x3f, 0xc0, 0x39, 0x24,
             0x5b, 0xd1, 0xfb, 0x7d}, 12,
            /* ct, ct length  */
            {0x83, 0x5b, 0xb4, 0xf1, 0x5d, 0x74, 0x3e, 0x35,
             0x0e, 0x72, 0x84, 0x14}, 12,
            /* tag, tag length  */
            {0xab, 0xb8, 0x64, 0x4f, 0xd6, 0xcc, 0xb8, 0x69,
             0x47, 0xc5, 0xe1, 0x05, 0x90, 0x21, 0x0a, 0x4f}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x7c, 0x77, 0xd6, 0xe8, 0x13, 0xbe, 0xd5, 0xac,
             0x98, 0xba, 0xa4, 0x17, 0x47, 0x7a, 0x2e, 0x7d}, 16,
            /* iv, iv length  */
            {0x1a, 0x8c, 0x98, 0xdc, 0xd7, 0x3d, 0x38, 0x39,
             0x3b, 0x2b, 0xf1, 0x56, 0x9d, 0xee, 0xfc, 0x19}, 16,
            /* aad, aad length  */
            {0x65, 0xd2, 0x01, 0x79, 0x90, 0xd6, 0x25, 0x28}, 8,
            /* msg, msg length  */
            {0x8b, 0x0a, 0x79, 0x30, 0x6c, 0x9c, 0xe7, 0xed,
             0x99, 0xda, 0xe4, 0xf8, 0x7f, 0x8d, 0xd6, 0x16,
             0x36}, 17,
            /* ct, ct length  */
            {0x02, 0x08, 0x3e, 0x39, 0x79, 0xda, 0x01, 0x48,
             0x12, 0xf5, 0x9f, 0x11, 0xd5, 0x26, 0x30, 0xda,
             0x30}, 17,
            /* tag, tag length  */
            {0x13, 0x73, 0x27, 0xd1, 0x06, 0x49, 0xb0, 0xaa,
             0x6e, 0x1c, 0x18, 0x1d, 0xb6, 0x17, 0xd7, 0xf2}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x5f, 0xff, 0x20, 0xca, 0xfa, 0xb1, 0x19, 0xca,
             0x2f, 0xc7, 0x35, 0x49, 0xe2, 0x0f, 0x5b, 0x0d}, 16,
            /* iv, iv length  */
            {0xdd, 0xe5, 0x9b, 0x97, 0xd7, 0x22, 0x15, 0x6d,
             0x4d, 0x9a, 0xff, 0x2b, 0xc7, 0x55, 0x98, 0x26}, 16,
            /* aad, aad length  */
            {0x54, 0xb9, 0xf0, 0x4e, 0x6a, 0x09, 0x18, 0x9a}, 8,
            /* msg, msg length  */
            {0x1b, 0xda, 0x12, 0x2b, 0xce, 0x8a, 0x8d, 0xba,
             0xf1, 0x87, 0x7d, 0x96, 0x2b, 0x85, 0x92, 0xdd,
             0x2d, 0x56}, 18,
            /* ct, ct length  */
            {0x2e, 0xc4, 0x7b, 0x2c, 0x49, 0x54, 0xa4, 0x89,
             0xaf, 0xc7, 0xba, 0x48, 0x97, 0xed, 0xcd, 0xae,
             0x8c, 0xc3}, 18,
            /* tag, tag length  */
            {0x3b, 0x60, 0x45, 0x05, 0x99, 0xbd, 0x02, 0xc9,
             0x63, 0x82, 0x90, 0x2a, 0xef, 0x7f, 0x83, 0x2a}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0xa4, 0xa4, 0x78, 0x2b, 0xcf, 0xfd, 0x3e, 0xc5,
             0xe7, 0xef, 0x6d, 0x8c, 0x34, 0xa5, 0x61, 0x23}, 16,
            /* iv, iv length  */
            {0xb7, 0x81, 0xfc, 0xf2, 0xf7, 0x5f, 0xa5, 0xa8,
             0xde, 0x97, 0xa9, 0xca, 0x48, 0xe5, 0x22, 0xec}, 16,
            /* aad, aad length  */
            {0x89, 0x9a, 0x17, 0x58, 0x97, 0x56, 0x1d, 0x7e}, 8,
            /* msg, msg length  */
            {0x6c, 0xf3, 0x67, 0x20, 0x87, 0x2b, 0x85, 0x13,
             0xf6, 0xea, 0xb1, 0xa8, 0xa4, 0x44, 0x38, 0xd5,
             0xef, 0x11}, 18,
            /* ct, ct length  */
            {0x0d, 0xe1, 0x8f, 0xd0, 0xfd, 0xd9, 0x1e, 0x7a,
             0xf1, 0x9f, 0x1d, 0x8e, 0xe8, 0x73, 0x39, 0x38,
             0xb1, 0xe8}, 18,
            /* tag, tag length  */
            {0xe7, 0xf6, 0xd2, 0x23, 0x16, 0x18, 0x10, 0x2f,
             0xdb, 0x7f, 0xe5, 0x5f, 0xf1, 0x99, 0x17, 0x00}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x83, 0x95, 0xfc, 0xf1, 0xe9, 0x5b, 0xeb, 0xd6,
             0x97, 0xbd, 0x01, 0x0b, 0xc7, 0x66, 0xaa, 0xc3}, 16,
            /* iv, iv length  */
            {0x22, 0xe7, 0xad, 0xd9, 0x3c, 0xfc, 0x63, 0x93,
             0xc5, 0x7e, 0xc0, 0xb3, 0xc1, 0x7d, 0x6b, 0x44}, 16,
            /* aad, aad length  */
            {0x12, 0x67, 0x35, 0xfc, 0xc3, 0x20, 0xd2, 0x5a}, 8,
            /* msg, msg length  */
            {0xca, 0x40, 0xd7, 0x44, 0x6e, 0x54, 0x5f, 0xfa,
             0xed, 0x3b, 0xd1, 0x2a, 0x74, 0x0a, 0x65, 0x9f,
             0xfb, 0xbb, 0x3c, 0xea, 0xb7}, 21,
            /* ct, ct length  */
            {0xcb, 0x89, 0x20, 0xf8, 0x7a, 0x6c, 0x75, 0xcf,
             0xf3, 0x96, 0x27, 0xb5, 0x6e, 0x3e, 0xd1, 0x97,
             0xc5, 0x52, 0xd2, 0x95, 0xa7}, 21,
            /* tag, tag length  */
            {0xcf, 0xc4, 0x6a, 0xfc, 0x25, 0x3b, 0x46, 0x52,
             0xb1, 0xaf, 0x37, 0x95, 0xb1, 0x24, 0xab, 0x6e}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x3c, 0x8c, 0xc2, 0x97, 0x0a, 0x00, 0x8f, 0x75,
             0xcc, 0x5b, 0xea, 0xe2, 0x84, 0x72, 0x58, 0xc2}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}, 32,
            /* ct, ct length  */
            {0x3c, 0x44, 0x1f, 0x32, 0xce, 0x07, 0x82, 0x23,
             0x64, 0xd7, 0xa2, 0x99, 0x0e, 0x50, 0xbb, 0x13,
             0xd7, 0xb0, 0x2a, 0x26, 0x96, 0x9e, 0x4a, 0x93,
             0x7e, 0x5e, 0x90, 0x73, 0xb0, 0xd9, 0xc9, 0x68}, 32,
            /* tag, tag length  */
            {0xdb, 0x90, 0xbd, 0xb3, 0xda, 0x3d, 0x00, 0xaf,
             0xd0, 0xfc, 0x6a, 0x83, 0x55, 0x1d, 0xa9, 0x5e}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0xae, 0xf0, 0x3d, 0x00, 0x59, 0x84, 0x94, 0xe9,
             0xfb, 0x03, 0xcd, 0x7d, 0x8b, 0x59, 0x08, 0x66}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}, 32,
            /* ct, ct length  */
            {0xd1, 0x9a, 0xc5, 0x98, 0x49, 0x02, 0x6a, 0x91,
             0xaa, 0x1b, 0x9a, 0xec, 0x29, 0xb1, 0x1a, 0x20,
             0x2a, 0x4d, 0x73, 0x9f, 0xd8, 0x6c, 0x28, 0xe3,
             0xae, 0x3d, 0x58, 0x8e, 0xa2, 0x1d, 0x70, 0xc6}, 32,
            /* tag, tag length  */
            {0xc3, 0x0f, 0x6c, 0xd9, 0x20, 0x20, 0x74, 0xed,
             0x6e, 0x2a, 0x2a, 0x36, 0x0e, 0xac, 0x8c, 0x47}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x55, 0xd1, 0x25, 0x11, 0xc6, 0x96, 0xa8, 0x0d,
             0x05, 0x14, 0xd1, 0xff, 0xba, 0x49, 0xca, 0xda}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}, 32,
            /* ct, ct length  */
            {0x21, 0x08, 0x55, 0x8a, 0xc4, 0xb2, 0xc2, 0xd5,
             0xcc, 0x66, 0xce, 0xa5, 0x1d, 0x62, 0x10, 0xe0,
             0x46, 0x17, 0x7a, 0x67, 0x63, 0x1c, 0xd2, 0xdd,
             0x8f, 0x09, 0x46, 0x97, 0x33, 0xac, 0xb5, 0x17}, 32,
            /* tag, tag length  */
            {0xfc, 0x35, 0x5e, 0x87, 0xa2, 0x67, 0xbe, 0x3a,
             0xe3, 0xe4, 0x4c, 0x0b, 0xf3, 0xf9, 0x9b, 0x2b}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x79, 0x42, 0x2d, 0xdd, 0x91, 0xc4, 0xee, 0xe2,
             0xde, 0xae, 0xf1, 0xf9, 0x68, 0x30, 0x53, 0x04}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}, 32,
            /* ct, ct length  */
            {0x4d, 0x2c, 0x15, 0x24, 0xca, 0x4b, 0xaa, 0x4e,
             0xef, 0xcc, 0xe6, 0xb9, 0x1b, 0x22, 0x7e, 0xe8,
             0x3a, 0xba, 0xff, 0x81, 0x05, 0xdc, 0xaf, 0xa2,
             0xab, 0x19, 0x1f, 0x5d, 0xf2, 0x57, 0x50, 0x35}, 32,
            /* tag, tag length  */
            {0xe2, 0xc8, 0x65, 0xce, 0x2d, 0x7a, 0xbd, 0xac,
             0x02, 0x4c, 0x6f, 0x99, 0x1a, 0x84, 0x83, 0x90}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x0a, 0xf5, 0xaa, 0x7a, 0x76, 0x76, 0xe2, 0x83,
             0x06, 0x30, 0x6b, 0xcd, 0x9b, 0xf2, 0x00, 0x3a}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}, 32,
            /* ct, ct length  */
            {0x8e, 0xb0, 0x1e, 0x62, 0x18, 0x5d, 0x78, 0x2e,
             0xb9, 0x28, 0x7a, 0x34, 0x1a, 0x68, 0x62, 0xac,
             0x52, 0x57, 0xd6, 0xf9, 0xad, 0xc9, 0x9e, 0xe0,
             0xa2, 0x4d, 0x9c, 0x22, 0xb3, 0xe9, 0xb3, 0x8a}, 32,
            /* tag, tag length  */
            {0x39, 0xc3, 0x39, 0xbc, 0x8a, 0x74, 0xc7, 0x5e,
             0x2c, 0x65, 0xc6, 0x11, 0x95, 0x44, 0xd6, 0x1e}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0xaf, 0x5a, 0x03, 0xae, 0x7e, 0xdd, 0x73, 0x47,
             0x1b, 0xdc, 0xdf, 0xac, 0x5e, 0x19, 0x4a, 0x60}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}, 32,
            /* ct, ct length  */
            {0x94, 0xc5, 0xd2, 0xac, 0xa6, 0xdb, 0xbc, 0xe8,
             0xc2, 0x45, 0x13, 0xa2, 0x5e, 0x09, 0x5c, 0x0e,
             0x54, 0xa9, 0x42, 0x86, 0x0d, 0x32, 0x7a, 0x22,
             0x2a, 0x81, 0x5c, 0xc7, 0x13, 0xb1, 0x63, 0xb4}, 32,
            /* tag, tag length  */
            {0xf5, 0x0b, 0x30, 0x30, 0x4e, 0x45, 0xc9, 0xd4,
             0x11, 0xe8, 0xdf, 0x45, 0x08, 0xa9, 0x86, 0x12}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0xb3, 0x70, 0x87, 0x68, 0x0f, 0x0e, 0xdd, 0x5a,
             0x52, 0x22, 0x8b, 0x8c, 0x7a, 0xae, 0xa6, 0x64}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
             0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
             0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
             0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
             0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33}, 64,
            /* ct, ct length  */
            {0x3b, 0xb6, 0x17, 0x3e, 0x37, 0x72, 0xd4, 0xb6,
             0x2e, 0xef, 0x37, 0xf9, 0xef, 0x07, 0x81, 0xf3,
             0x60, 0xb6, 0xc7, 0x4b, 0xe3, 0xbf, 0x6b, 0x37,
             0x10, 0x67, 0xbc, 0x1b, 0x09, 0x0d, 0x9d, 0x66,
             0x22, 0xa1, 0xfb, 0xec, 0x6a, 0xc4, 0x71, 0xb3,
             0x34, 0x9c, 0xd4, 0x27, 0x7a, 0x10, 0x1d, 0x40,
             0x89, 0x0f, 0xbf, 0x27, 0xdf, 0xdc, 0xd0, 0xb4,
             0xe3, 0x78, 0x1f, 0x98, 0x06, 0xda, 0xab, 0xb6}, 64,
            /* tag, tag length  */
            {0xa0, 0x49, 0x87, 0x45, 0xe5, 0x99, 0x99, 0xdd,
             0xc3, 0x2d, 0x5b, 0x14, 0x02, 0x41, 0x12, 0x4e}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x4f, 0x80, 0x2d, 0xa6, 0x2a, 0x38, 0x45, 0x55,
             0xa1, 0x9b, 0xc2, 0xb3, 0x82, 0xeb, 0x25, 0xaf}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
             0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
             0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
             0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
             0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
             0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33,
             0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44,
             0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44}, 80,
            /* ct, ct length  */
            {0xe9, 0xb0, 0xbb, 0x88, 0x57, 0x81, 0x8c, 0xe3,
             0x20, 0x1c, 0x36, 0x90, 0xd2, 0x1d, 0xaa, 0x7f,
             0x26, 0x4f, 0xb8, 0xee, 0x93, 0xcc, 0x7a, 0x46,
             0x74, 0xea, 0x2f, 0xc3, 0x2b, 0xf1, 0x82, 0xfb,
             0x2a, 0x7e, 0x8a, 0xd5, 0x15, 0x07, 0xad, 0x4f,
             0x31, 0xce, 0xfc, 0x23, 0x56, 0xfe, 0x79, 0x36,
             0xa7, 0xf6, 0xe1, 0x9f, 0x95, 0xe8, 0x8f, 0xdb,
             0xf1, 0x76, 0x20, 0x91, 0x6d, 0x3a, 0x6f, 0x3d,
             0x01, 0xfc, 0x17, 0xd3, 0x58, 0x67, 0x2f, 0x77,
             0x7f, 0xd4, 0x09, 0x92, 0x46, 0xe4, 0x36, 0xe1}, 80,
            /* tag, tag length  */
            {0x67, 0x91, 0x0b, 0xe7, 0x44, 0xb8, 0x31, 0x5a,
             0xe0, 0xeb, 0x61, 0x24, 0x59, 0x0c, 0x5d, 0x8b}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0xb6, 0x7b, 0x1a, 0x6e, 0xfd, 0xd4, 0x0d, 0x37,
             0x08, 0x0f, 0xbe, 0x8f, 0x80, 0x47, 0xae, 0xb9}, 16,
            /* iv, iv length  */
            {0xfa, 0x29, 0x4b, 0x12, 0x99, 0x72, 0xf7, 0xfc,
             0x5b, 0xbd, 0x5b, 0x96, 0xbb, 0xa8, 0x37, 0xc9}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x00}, 0,
            /* ct, ct length  */
            {0x00}, 0,
            /* tag, tag length  */
            {0xb1, 0x4b, 0x64, 0xfb, 0x58, 0x98, 0x99, 0x69,
             0x95, 0x70, 0xcc, 0x91, 0x60, 0xe3, 0x98, 0x96}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x20, 0x9e, 0x6d, 0xbf, 0x2a, 0xd2, 0x6a, 0x10,
             0x54, 0x45, 0xfc, 0x02, 0x07, 0xcd, 0x9e, 0x9a}, 16,
            /* iv, iv length  */
            {0x94, 0x77, 0x84, 0x9d, 0x6c, 0xcd, 0xfc, 0xa1,
             0x12, 0xd9, 0x2e, 0x53, 0xfa, 0xe4, 0xa7, 0xca}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x01}, 1,
            /* ct, ct length  */
            {0x1d}, 1,
            /* tag, tag length  */
            {0x52, 0xa5, 0xf6, 0x00, 0xfe, 0x53, 0x38, 0x02,
             0x6a, 0x7c, 0xb0, 0x9c, 0x11, 0x64, 0x00, 0x82}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0xa5, 0x49, 0x44, 0x2e, 0x35, 0x15, 0x40, 0x32,
             0xd0, 0x7c, 0x86, 0x66, 0x00, 0x6a, 0xa6, 0xa2}, 16,
            /* iv, iv length  */
            {0x51, 0x71, 0x52, 0x45, 0x68, 0xe8, 0x1d, 0x97,
             0xe8, 0xc4, 0xde, 0x4b, 0xa5, 0x6c, 0x10, 0xa0}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x11, 0x82, 0xe9, 0x35, 0x96, 0xca, 0xc5, 0x60,
             0x89, 0x46, 0x40, 0x0b, 0xc7, 0x3f, 0x3a}, 15,
            /* ct, ct length  */
            {0xd7, 0xb8, 0xa6, 0xb4, 0x3d, 0x2e, 0x9f, 0x98,
             0xc2, 0xb4, 0x4c, 0xe5, 0xe3, 0xcf, 0xdb}, 15,
            /* tag, tag length  */
            {0x1b, 0xdd, 0x52, 0xfc, 0x98, 0x7d, 0xaf, 0x0e,
             0xe1, 0x92, 0x34, 0xc9, 0x05, 0xea, 0x64, 0x5f}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x95, 0x8b, 0xcd, 0xb6, 0x6a, 0x39, 0x52, 0xb5,
             0x37, 0x01, 0x58, 0x2a, 0x68, 0xa0, 0xe4, 0x74}, 16,
            /* iv, iv length  */
            {0x0e, 0x6e, 0xc8, 0x79, 0xb0, 0x2c, 0x6f, 0x51,
             0x69, 0x76, 0xe3, 0x58, 0x98, 0x42, 0x8d, 0xa7}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x14, 0x04, 0x15, 0x82, 0x3e, 0xcc, 0x89, 0x32,
             0xa0, 0x58, 0x38, 0x4b, 0x73, 0x8e, 0xa6, 0xea,
             0x6d, 0x4d, 0xfe, 0x3b, 0xbe, 0xee}, 22,
            /* ct, ct length  */
            {0x73, 0xe5, 0xc6, 0xf0, 0xe7, 0x03, 0xa5, 0x2d,
             0x02, 0xf7, 0xf7, 0xfa, 0xeb, 0x1b, 0x77, 0xfd,
             0x4f, 0xd0, 0xcb, 0x42, 0x1e, 0xaf}, 22,
            /* tag, tag length  */
            {0x6c, 0x15, 0x4a, 0x85, 0x96, 0x8e, 0xdd, 0x74,
             0x77, 0x65, 0x75, 0xa4, 0x45, 0x0b, 0xd8, 0x97}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x96, 0x5b, 0x75, 0x7b, 0xa5, 0x01, 0x8a, 0x8d,
             0x66, 0xed, 0xc7, 0x8e, 0x0c, 0xee, 0xe8, 0x6b}, 16,
            /* iv, iv length  */
            {0x2e, 0x35, 0x90, 0x1a, 0xe7, 0xd4, 0x91, 0xee,
             0xcc, 0x88, 0x38, 0xfe, 0xdd, 0x63, 0x14, 0x05}, 16,
            /* aad, aad length  */
            {0xdf, 0x10, 0xd0, 0xd2, 0x12, 0x24, 0x24, 0x50}, 8,
            /* msg, msg length  */
            {0x36, 0xe5, 0x7a, 0x76, 0x39, 0x58, 0xb0, 0x2c,
             0xea, 0x9d, 0x6a, 0x67, 0x6e, 0xbc, 0xe8, 0x1f}, 16,
            /* ct, ct length  */
            {0x93, 0x6b, 0x69, 0xb6, 0xc9, 0x55, 0xad, 0xfd,
             0x15, 0x53, 0x9b, 0x9b, 0xe4, 0x98, 0x9c, 0xb6}, 16,
            /* tag, tag length  */
            {0xee, 0x15, 0xa1, 0x45, 0x4e, 0x88, 0xfa, 0xad,
             0x8e, 0x48, 0xa8, 0xdf, 0x29, 0x83, 0xb4, 0x25}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x88, 0xd0, 0x20, 0x33, 0x78, 0x1c, 0x7b, 0x41,
             0x64, 0x71, 0x1a, 0x05, 0x42, 0x0f, 0x25, 0x6e}, 16,
            /* iv, iv length  */
            {0x7f, 0x29, 0x85, 0x29, 0x63, 0x15, 0x50, 0x7a,
             0xa4, 0xc0, 0xa9, 0x3d, 0x5c, 0x12, 0xbd, 0x77}, 16,
            /* aad, aad length  */
            {0x7c, 0x57, 0x1d, 0x2f, 0xbb, 0x5f, 0x62, 0x52,
             0x3c, 0x0e, 0xb3, 0x38, 0xbe, 0xf9, 0xa9}, 15,
            /* msg, msg length  */
            {0xd9, 0x8a, 0xdc, 0x03, 0xd9, 0xd5, 0x82, 0x73,
             0x2e, 0xb0, 0x7d, 0xf2, 0x3d, 0x7b, 0x9f, 0x74}, 16,
            /* ct, ct length  */
            {0x67, 0xca, 0xac, 0x35, 0x44, 0x3a, 0x31, 0x38,
             0xd2, 0xcb, 0x81, 0x1f, 0x0c, 0xe0, 0x4d, 0xd2}, 16,
            /* tag, tag length  */
            {0xb7, 0x96, 0x8e, 0x0b, 0x56, 0x40, 0xe3, 0xb2,
             0x36, 0x56, 0x96, 0x53, 0x20, 0x8b, 0x9d, 0xeb}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x51, 0x58, 0x40, 0xcf, 0x67, 0xd2, 0xe4, 0x0e,
             0xb6, 0x5e, 0x54, 0xa2, 0x4c, 0x72, 0xcb, 0xf2}, 16,
            /* iv, iv length  */
            {0xbf, 0x47, 0xaf, 0xdf, 0xd4, 0x92, 0x13, 0x7a,
             0x24, 0x23, 0x6b, 0xc3, 0x67, 0x97, 0xa8, 0x8e}, 16,
            /* aad, aad length  */
            {0x16, 0x84, 0x3c, 0x09, 0x1d, 0x43, 0xb0, 0xa1,
             0x91, 0xd0, 0xc7, 0x3d, 0x15, 0x60, 0x1b, 0xe9}, 16,
            /* msg, msg length  */
            {0xc8, 0x34, 0x58, 0x8c, 0xb6, 0xda, 0xf9, 0xf0,
             0x6d, 0xd2, 0x35, 0x19, 0xf4, 0xbe, 0x9f, 0x56}, 16,
            /* ct, ct length  */
            {0x20, 0x0a, 0xc4, 0x51, 0xfb, 0xeb, 0x0f, 0x61,
             0x51, 0xd6, 0x15, 0x83, 0xa4, 0x3b, 0x73, 0x43}, 16,
            /* tag, tag length  */
            {0x2a, 0xd4, 0x3e, 0x4c, 0xaa, 0x51, 0x98, 0x3a,
             0x9d, 0x4d, 0x24, 0x48, 0x1b, 0xf4, 0xc8, 0x39}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x2e, 0x44, 0x92, 0xd4, 0x44, 0xe5, 0xb6, 0xf4,
             0xce, 0xc8, 0xc2, 0xd3, 0x61, 0x5a, 0xc8, 0x58}, 16,
            /* iv, iv length  */
            {0xd0, 0x2b, 0xf0, 0x76, 0x3a, 0x9f, 0xef, 0xbf,
             0x70, 0xc3, 0x3a, 0xee, 0x1e, 0x9d, 0xa1, 0xd6}, 16,
            /* aad, aad length  */
            {0x90, 0x4d, 0x86, 0xf1, 0x33, 0xce, 0xc1, 0x5a,
             0x0c, 0x3c, 0xaf, 0x14, 0xd7, 0xe0, 0x29, 0xc8,
             0x2a, 0x07, 0x70, 0x5a, 0x23, 0xf0, 0xd0, 0x80}, 24,
            /* msg, msg length  */
            {0x9e, 0x62, 0xd6, 0x51, 0x1b, 0x0b, 0xda, 0x7d,
             0xd7, 0x74, 0x0b, 0x61, 0x4d, 0x97, 0xba, 0xe0}, 16,
            /* ct, ct length  */
            {0x27, 0xc6, 0xe9, 0xa6, 0x53, 0xc5, 0x25, 0x3c,
             0xa1, 0xc5, 0x67, 0x3f, 0x97, 0xb9, 0xb3, 0x3e}, 16,
            /* tag, tag length  */
            {0x2d, 0x58, 0x12, 0x71, 0xe1, 0xfa, 0x9e, 0x36,
             0x86, 0x13, 0x6c, 0xaa, 0x8f, 0x4d, 0x6c, 0x8e}, 16,
            /* valid */
            1,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe7, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe4, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0x66, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0f, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0xd0, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x12, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x11, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0x72,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x53, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0xd2, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0xb8, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb0, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9a, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x99, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x1b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa6}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa5}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xe7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0x27}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe7, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0xf2,
             0x53, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0xd0, 0x13, 0xa6, 0xdb, 0x72,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0xa7}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe6, 0x0e, 0x7c, 0x50, 0x13, 0xa6, 0xdb, 0x72,
             0x52, 0x98, 0xb1, 0x92, 0x9b, 0xc3, 0x56, 0x27}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0x19, 0xf1, 0x83, 0xaf, 0xec, 0x59, 0x24, 0x0d,
             0xad, 0x67, 0x4e, 0x6d, 0x64, 0x3c, 0xa9, 0x58}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
             0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
             0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0x66, 0x8e, 0xfc, 0xd0, 0x93, 0x26, 0x5b, 0x72,
             0xd2, 0x18, 0x31, 0x12, 0x1b, 0x43, 0xd6, 0x27}, 16,
            /* valid */
            0,
        },
        {
            /* key, key length  */
            {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
             0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f}, 16,
            /* iv, iv length  */
            {0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
             0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f}, 16,
            /* aad, aad length  */
            {0x00}, 0,
            /* msg, msg length  */
            {0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
             0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f}, 16,
            /* ct, ct length  */
            {0x29, 0xa0, 0x91, 0x4f, 0xec, 0x4b, 0xef, 0x54,
             0xba, 0xbf, 0x66, 0x13, 0xa9, 0xf9, 0xcd, 0x70}, 16,
            /* tag, tag length  */
            {0xe7, 0x0f, 0x7d, 0x51, 0x12, 0xa7, 0xda, 0xf3,
             0x53, 0x99, 0xb0, 0x93, 0x9a, 0xc2, 0x57, 0xa6}, 16,
            /* valid */
            0,
        },
    #endif
    };

    byte ciphertext[sizeof(vectors[0].ct)];
    byte authtag[sizeof(vectors[0].tag)];
    int i;
    int len;
    int ret;


    for (i = 0; i < (int)(sizeof(vectors)/sizeof(vectors[0])); i++) {

        XMEMSET(ciphertext, 0, sizeof(ciphertext));

        len = sizeof(authtag);
        ExpectIntEQ(wc_AesEaxEncryptAuth(vectors[i].key, vectors[i].key_length,
                                         ciphertext,
                                         vectors[i].msg, vectors[i].msg_length,
                                         vectors[i].iv, vectors[i].iv_length,
                                         authtag, len,
                                         vectors[i].aad, vectors[i].aad_length),
                                         0);

        /* check ciphertext matches vector */
        ExpectIntEQ(XMEMCMP(ciphertext, vectors[i].ct, vectors[i].ct_length),
                    0);

        /* check that computed tag matches vector only for vectors marked asx
         * valid */
        ret = XMEMCMP(authtag, vectors[i].tag, len);
        if (vectors[i].valid) {
            ExpectIntEQ(ret, 0);
        }
        else {
            ExpectIntNE(ret, 0);
        }

        XMEMSET(ciphertext, 0, sizeof(ciphertext));

        /* Decrypt, checking that the computed auth tags match */
        ExpectIntEQ(wc_AesEaxDecryptAuth(vectors[i].key, vectors[i].key_length,
                                         ciphertext,
                                         vectors[i].ct, vectors[i].ct_length,
                                         vectors[i].iv, vectors[i].iv_length,
                                         authtag, len,
                                         vectors[i].aad, vectors[i].aad_length),
                                         0);

        /* check decrypted ciphertext matches vector plaintext */
        ExpectIntEQ(XMEMCMP(ciphertext, vectors[i].msg, vectors[i].msg_length),
                    0);
    }
    return EXPECT_RESULT();
} /* END test_wc_AesEaxVectors */

/*
 * Testing test_wc_AesEaxEncryptAuth()
 */
int test_wc_AesEaxEncryptAuth(void)
{
    EXPECT_DECLS;

    const byte key[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
                        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    const byte iv[]  = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
                        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    const byte aad[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    const byte msg[] = {0x00, 0x01, 0x02, 0x03, 0x04};

    byte ciphertext[sizeof(msg)];
    byte authtag[WC_AES_BLOCK_SIZE];
    int i;
    int len;

    len = sizeof(authtag);
    ExpectIntEQ(wc_AesEaxEncryptAuth(key, sizeof(key),
                                     ciphertext,
                                     msg, sizeof(msg),
                                     iv, sizeof(iv),
                                     authtag, (word32)len,
                                     aad, sizeof(aad)),
                                     0);

    /* Test null checking */
    ExpectIntEQ(wc_AesEaxEncryptAuth(NULL, sizeof(key),
                                     ciphertext,
                                     msg, sizeof(msg),
                                     iv, sizeof(iv),
                                     authtag, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxEncryptAuth(key, sizeof(key),
                                     NULL,
                                     msg, sizeof(msg),
                                     iv, sizeof(iv),
                                     authtag, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxEncryptAuth(key, sizeof(key),
                                     ciphertext,
                                     NULL, sizeof(msg),
                                     iv, sizeof(iv),
                                     authtag, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxEncryptAuth(key, sizeof(key),
                                     ciphertext,
                                     msg, sizeof(msg),
                                     NULL, sizeof(iv),
                                     authtag, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxEncryptAuth(key, sizeof(key),
                                     ciphertext,
                                     msg, sizeof(msg),
                                     iv, sizeof(iv),
                                     NULL, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxEncryptAuth(key, sizeof(key),
                                     ciphertext,
                                     msg, sizeof(msg),
                                     iv, sizeof(iv),
                                     authtag, (word32)len,
                                     NULL, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Test bad key lengths */
    for (i = 0; i <= 32; i++) {
        int exp_ret;
    #ifdef WOLFSSL_AES_128
        if (i == AES_128_KEY_SIZE) {
            exp_ret = 0;
        }
        else
    #endif
    #ifdef WOLFSSL_AES_192
        if (i == AES_192_KEY_SIZE) {
            exp_ret = 0;
        }
        else
    #endif
    #ifdef WOLFSSL_AES_256
        if (i == AES_256_KEY_SIZE) {
            exp_ret = 0;
        }
        else
    #endif
        {
            exp_ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
        }

        ExpectIntEQ(wc_AesEaxEncryptAuth(key, (word32)i,
                                         ciphertext,
                                         msg, sizeof(msg),
                                         iv, sizeof(iv),
                                         authtag, (word32)len,
                                         aad, sizeof(aad)),
                                         exp_ret);
    }


    /* Test auth tag size out of range */
    len = WC_AES_BLOCK_SIZE + 1;
    ExpectIntEQ(wc_AesEaxEncryptAuth(key, sizeof(key),
                                     ciphertext,
                                     msg, sizeof(msg),
                                     iv, sizeof(iv),
                                     authtag, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    return EXPECT_RESULT();
} /* END test_wc_AesEaxEncryptAuth() */

/*
 * Testing test_wc_AesEaxDecryptAuth()
 */
int test_wc_AesEaxDecryptAuth(void)
{
    EXPECT_DECLS;

    const byte key[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
                        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    const byte iv[]  = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
                        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
                        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F};
    const byte aad[] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    const byte ct[] =  {0x00, 0x01, 0x02, 0x03, 0x04};
    /* Garbage tag that should always fail for above aad */
    const byte tag[] = {0xFE, 0xED, 0xBE, 0xEF, 0xDE, 0xAD, 0xC0, 0xDE,
                        0xCA, 0xFE, 0xBE, 0xEF, 0xDE, 0xAF, 0xBE, 0xEF};

    byte plaintext[sizeof(ct)];
    int i;
    int len;

    len = sizeof(tag);
    ExpectIntEQ(wc_AesEaxDecryptAuth(key, sizeof(key),
                                     plaintext,
                                     ct, sizeof(ct),
                                     iv, sizeof(iv),
                                     tag, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(AES_EAX_AUTH_E));

    /* Test null checking */
    ExpectIntEQ(wc_AesEaxDecryptAuth(NULL, sizeof(key),
                                     plaintext,
                                     ct, sizeof(ct),
                                     iv, sizeof(iv),
                                     tag, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxDecryptAuth(key, sizeof(key),
                                     NULL,
                                     ct, sizeof(ct),
                                     iv, sizeof(iv),
                                     tag, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxDecryptAuth(key, sizeof(key),
                                     plaintext,
                                     NULL, sizeof(ct),
                                     iv, sizeof(iv),
                                     tag, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxDecryptAuth(key, sizeof(key),
                                     plaintext,
                                     ct, sizeof(ct),
                                     NULL, sizeof(iv),
                                     tag, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxDecryptAuth(key, sizeof(key),
                                     plaintext,
                                     ct, sizeof(ct),
                                     iv, sizeof(iv),
                                     NULL, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxDecryptAuth(key, sizeof(key),
                                     plaintext,
                                     ct, sizeof(ct),
                                     iv, sizeof(iv),
                                     tag, (word32)len,
                                     NULL, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Test bad key lengths */
    for (i = 0; i <= 32; i++) {
        int exp_ret;
    #ifdef WOLFSSL_AES_128
        if (i == AES_128_KEY_SIZE) {
            exp_ret = WC_NO_ERR_TRACE(AES_EAX_AUTH_E);
        }
        else
    #endif
    #ifdef WOLFSSL_AES_192
        if (i == AES_192_KEY_SIZE) {
            exp_ret = WC_NO_ERR_TRACE(AES_EAX_AUTH_E);
        }
        else
    #endif
    #ifdef WOLFSSL_AES_256
        if (i == AES_256_KEY_SIZE) {
            exp_ret = WC_NO_ERR_TRACE(AES_EAX_AUTH_E);
        }
        else
    #endif
        {
            exp_ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
        }

        ExpectIntEQ(wc_AesEaxDecryptAuth(key, (word32)i,
                                         plaintext,
                                         ct, sizeof(ct),
                                         iv, sizeof(iv),
                                         tag, (word32)len,
                                         aad, sizeof(aad)),
                                         exp_ret);
    }


    /* Test auth tag size out of range */
    len = WC_AES_BLOCK_SIZE + 1;
    ExpectIntEQ(wc_AesEaxDecryptAuth(key, sizeof(key),
                                     plaintext,
                                     ct, sizeof(ct),
                                     iv, sizeof(iv),
                                     tag, (word32)len,
                                     aad, sizeof(aad)),
                                     WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    return EXPECT_RESULT();
} /* END test_wc_AesEaxDecryptAuth() */

/*
 * Testing AES-EAX streaming (incremental) API:
 *   wc_AesEaxInit, wc_AesEaxEncryptUpdate, wc_AesEaxAuthDataUpdate,
 *   wc_AesEaxEncryptFinal, wc_AesEaxDecryptUpdate, wc_AesEaxDecryptFinal,
 *   wc_AesEaxFree
 */
int test_wc_AesEaxStream(void)
{
    EXPECT_DECLS;

#ifdef WOLFSSL_AES_128
    /* Wycheproof AES-EAX 128-bit key vectors */

    /* Vector 1: empty plaintext - AAD passed via Init */
    const byte key1[]   = {0x23, 0x39, 0x52, 0xde, 0xe4, 0xd5, 0xed, 0x5f,
                            0x9b, 0x9c, 0x6d, 0x6f, 0xf8, 0x0f, 0xf4, 0x78};
    const byte nonce1[] = {0x62, 0xec, 0x67, 0xf9, 0xc3, 0xa4, 0xa4, 0x07,
                            0xfc, 0xb2, 0xa8, 0xc4, 0x90, 0x31, 0xa8, 0xb3};
    const byte aad1[]   = {0x6b, 0xfb, 0x91, 0x4f, 0xd0, 0x7e, 0xae, 0x6b};
    const byte tag1[]   = {0xe0, 0x37, 0x83, 0x0e, 0x83, 0x89, 0xf2, 0x7b,
                            0x02, 0x5a, 0x2d, 0x65, 0x27, 0xe7, 0x9d, 0x01};

    /* Vector 2: 2-byte plaintext - AAD passed via EncryptUpdate */
    const byte key2[]   = {0x91, 0x94, 0x5d, 0x3f, 0x4d, 0xcb, 0xee, 0x0b,
                            0xf4, 0x5e, 0xf5, 0x22, 0x55, 0xf0, 0x95, 0xa4};
    const byte nonce2[] = {0xbe, 0xca, 0xf0, 0x43, 0xb0, 0xa2, 0x3d, 0x84,
                            0x31, 0x94, 0xba, 0x97, 0x2c, 0x66, 0xde, 0xbd};
    const byte aad2[]   = {0xfa, 0x3b, 0xfd, 0x48, 0x06, 0xeb, 0x53, 0xfa};
    const byte pt2[]    = {0xf7, 0xfb};
    const byte ct2[]    = {0x19, 0xdd};
    const byte tag2[]   = {0x5c, 0x4c, 0x93, 0x31, 0x04, 0x9d, 0x0b, 0xda,
                            0xb0, 0x27, 0x74, 0x08, 0xf6, 0x79, 0x67, 0xe5};

    /* Vector 3: 5-byte plaintext - multi-chunk, AAD via AuthDataUpdate */
    const byte key3[]   = {0x01, 0xf7, 0x4a, 0xd6, 0x40, 0x77, 0xf2, 0xe7,
                            0x04, 0xc0, 0xf6, 0x0a, 0xda, 0x3d, 0xd5, 0x23};
    const byte nonce3[] = {0x70, 0xc3, 0xdb, 0x4f, 0x0d, 0x26, 0x36, 0x84,
                            0x00, 0xa1, 0x0e, 0xd0, 0x5d, 0x2b, 0xff, 0x5e};
    const byte aad3[]   = {0x23, 0x4a, 0x34, 0x63, 0xc1, 0x26, 0x4a, 0xc6};
    const byte pt3[]    = {0x1a, 0x47, 0xcb, 0x49, 0x33};
    const byte ct3[]    = {0xd8, 0x51, 0xd5, 0xba, 0xe0};
    const byte tag3[]   = {0x3a, 0x59, 0xf2, 0x38, 0xa2, 0x3e, 0x39, 0x19,
                            0x9d, 0xc9, 0x26, 0x66, 0x26, 0xc4, 0x0f, 0x80};

    AesEax eax;
    byte   out[16];
    byte   tagBuf[WC_AES_BLOCK_SIZE];

    XMEMSET(&eax, 0, sizeof(eax));
    XMEMSET(out, 0, sizeof(out));
    XMEMSET(tagBuf, 0, sizeof(tagBuf));

    /* --- Test 1: empty plaintext, AAD passed to Init --- */
    ExpectIntEQ(wc_AesEaxInit(&eax, key1, sizeof(key1),
                              nonce1, sizeof(nonce1),
                              aad1, sizeof(aad1)), 0);
    ExpectIntEQ(wc_AesEaxEncryptFinal(&eax, tagBuf, sizeof(tag1)), 0);
    ExpectBufEQ(tagBuf, tag1, sizeof(tag1));
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    /* --- Test 1d: empty plaintext decrypt --- */
    ExpectIntEQ(wc_AesEaxInit(&eax, key1, sizeof(key1),
                              nonce1, sizeof(nonce1),
                              aad1, sizeof(aad1)), 0);
    ExpectIntEQ(wc_AesEaxDecryptFinal(&eax, tag1, sizeof(tag1)), 0);
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    /* --- Test 2: 2-byte plaintext, single EncryptUpdate with inline AAD --- */
    ExpectIntEQ(wc_AesEaxInit(&eax, key2, sizeof(key2),
                              nonce2, sizeof(nonce2),
                              NULL, 0), 0);
    ExpectIntEQ(wc_AesEaxEncryptUpdate(&eax, out, pt2, sizeof(pt2),
                                       aad2, sizeof(aad2)), 0);
    ExpectBufEQ(out, ct2, sizeof(ct2));
    ExpectIntEQ(wc_AesEaxEncryptFinal(&eax, tagBuf, sizeof(tag2)), 0);
    ExpectBufEQ(tagBuf, tag2, sizeof(tag2));
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    /* --- Test 2d: 2-byte ciphertext, single DecryptUpdate with inline AAD --- */
    ExpectIntEQ(wc_AesEaxInit(&eax, key2, sizeof(key2),
                              nonce2, sizeof(nonce2),
                              NULL, 0), 0);
    ExpectIntEQ(wc_AesEaxDecryptUpdate(&eax, out, ct2, sizeof(ct2),
                                       aad2, sizeof(aad2)), 0);
    ExpectBufEQ(out, pt2, sizeof(pt2));
    ExpectIntEQ(wc_AesEaxDecryptFinal(&eax, tag2, sizeof(tag2)), 0);
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    /* --- Test 3: 5-byte plaintext, multi-chunk encrypt with AuthDataUpdate --- */
    ExpectIntEQ(wc_AesEaxInit(&eax, key3, sizeof(key3),
                              nonce3, sizeof(nonce3),
                              NULL, 0), 0);
    /* Feed AAD via AuthDataUpdate split into two calls */
    ExpectIntEQ(wc_AesEaxAuthDataUpdate(&eax, aad3, 4), 0);
    ExpectIntEQ(wc_AesEaxAuthDataUpdate(&eax, aad3 + 4, sizeof(aad3) - 4), 0);
    /* Encrypt plaintext in two chunks */
    ExpectIntEQ(wc_AesEaxEncryptUpdate(&eax, out, pt3, 2, NULL, 0), 0);
    ExpectBufEQ(out, ct3, 2);
    ExpectIntEQ(wc_AesEaxEncryptUpdate(&eax, out + 2, pt3 + 2,
                                       (word32)(sizeof(pt3) - 2), NULL, 0), 0);
    ExpectBufEQ(out + 2, ct3 + 2, sizeof(ct3) - 2);
    ExpectIntEQ(wc_AesEaxEncryptFinal(&eax, tagBuf, sizeof(tag3)), 0);
    ExpectBufEQ(tagBuf, tag3, sizeof(tag3));
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    /* --- Test 3d: 5-byte ciphertext, multi-chunk decrypt with AuthDataUpdate --- */
    ExpectIntEQ(wc_AesEaxInit(&eax, key3, sizeof(key3),
                              nonce3, sizeof(nonce3),
                              NULL, 0), 0);
    ExpectIntEQ(wc_AesEaxAuthDataUpdate(&eax, aad3, 4), 0);
    ExpectIntEQ(wc_AesEaxAuthDataUpdate(&eax, aad3 + 4, sizeof(aad3) - 4), 0);
    /* Decrypt ciphertext in two chunks */
    ExpectIntEQ(wc_AesEaxDecryptUpdate(&eax, out, ct3, 2, NULL, 0), 0);
    ExpectBufEQ(out, pt3, 2);
    ExpectIntEQ(wc_AesEaxDecryptUpdate(&eax, out + 2, ct3 + 2,
                                       (word32)(sizeof(ct3) - 2), NULL, 0), 0);
    ExpectBufEQ(out + 2, pt3 + 2, sizeof(pt3) - 2);
    ExpectIntEQ(wc_AesEaxDecryptFinal(&eax, tag3, sizeof(tag3)), 0);
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    /* --- Bad args --- */
    /* wc_AesEaxInit */
    ExpectIntEQ(wc_AesEaxInit(NULL, key1, sizeof(key1),
                              nonce1, sizeof(nonce1), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxInit(&eax, NULL, sizeof(key1),
                              nonce1, sizeof(nonce1), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxInit(&eax, key1, sizeof(key1),
                              NULL, sizeof(nonce1), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wc_AesEaxAuthDataUpdate */
    ExpectIntEQ(wc_AesEaxAuthDataUpdate(NULL, aad1, sizeof(aad1)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wc_AesEaxEncryptFinal */
    ExpectIntEQ(wc_AesEaxEncryptFinal(NULL, tagBuf, WC_AES_BLOCK_SIZE),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wc_AesEaxEncryptFinal authTagSz below WOLFSSL_MIN_AUTH_TAG_SZ must be
     * rejected, even on an otherwise valid context */
    ExpectIntEQ(wc_AesEaxInit(&eax, key1, sizeof(key1),
                              nonce1, sizeof(nonce1), NULL, 0), 0);
    ExpectIntEQ(wc_AesEaxEncryptFinal(&eax, tagBuf,
                                      WOLFSSL_MIN_AUTH_TAG_SZ - 1),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    /* wc_AesEaxDecryptFinal NULL eax */
    ExpectIntEQ(wc_AesEaxDecryptFinal(NULL, tag1, sizeof(tag1)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wc_AesEaxDecryptFinal authInSz > WC_AES_BLOCK_SIZE */
    ExpectIntEQ(wc_AesEaxInit(&eax, key1, sizeof(key1),
                              nonce1, sizeof(nonce1), NULL, 0), 0);
    ExpectIntEQ(wc_AesEaxDecryptFinal(&eax, tag1, WC_AES_BLOCK_SIZE + 1),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    /* wc_AesEaxFree NULL */
    ExpectIntEQ(wc_AesEaxFree(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#endif /* WOLFSSL_AES_128 */

    return EXPECT_RESULT();
} /* END test_wc_AesEaxStream() */

/*
 * Testing AES-EAX argument-validation MC/DC gaps:
 *   wc_AesEaxEncryptUpdate, wc_AesEaxDecryptUpdate,
 *   wc_AesEaxEncryptFinal, wc_AesEaxDecryptFinal
 */
int test_wc_AesEaxArgMcdc(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_AES_128
    const byte key[]   = {0x23, 0x39, 0x52, 0xde, 0xe4, 0xd5, 0xed, 0x5f,
                           0x9b, 0x9c, 0x6d, 0x6f, 0xf8, 0x0f, 0xf4, 0x78};
    const byte nonce[] = {0x62, 0xec, 0x67, 0xf9, 0xc3, 0xa4, 0xa4, 0x07,
                           0xfc, 0xb2, 0xa8, 0xc4, 0x90, 0x31, 0xa8, 0xb3};
    AesEax eax;
    byte   in[8]  = { 0 };
    byte   out[8] = { 0 };
    byte   tagBuf[WC_AES_BLOCK_SIZE];

    XMEMSET(&eax, 0, sizeof(eax));
    XMEMSET(tagBuf, 0, sizeof(tagBuf));

    /* ---- wc_AesEaxEncryptUpdate(): eax/out/in OR-chain ---- */
    ExpectIntEQ(wc_AesEaxInit(&eax, key, sizeof(key), nonce, sizeof(nonce),
                              NULL, 0), 0);
    /* baseline: all operands valid -> all conditions false. */
    ExpectIntEQ(wc_AesEaxEncryptUpdate(&eax, out, in, sizeof(in), NULL, 0),
                0);
    /* cond: eax == NULL */
    ExpectIntEQ(wc_AesEaxEncryptUpdate(NULL, out, in, sizeof(in), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* cond: out == NULL */
    ExpectIntEQ(wc_AesEaxEncryptUpdate(&eax, NULL, in, sizeof(in), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* cond: in == NULL */
    ExpectIntEQ(wc_AesEaxEncryptUpdate(&eax, out, NULL, sizeof(in), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* cond: authInSz > 0 && authIn == NULL -> BAD_FUNC_ARG (both the
     * authInSz>0 and authIn==NULL conditions true). */
    ExpectIntEQ(wc_AesEaxEncryptUpdate(&eax, out, in, sizeof(in), NULL,
                sizeof(in)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* cond: authInSz > 0 && authIn != NULL -> valid (authIn==NULL false while
     * authInSz>0 true), completing that pair. */
    ExpectIntEQ(wc_AesEaxEncryptUpdate(&eax, out, in, sizeof(in), in,
                sizeof(in)), 0);
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    /* ---- wc_AesEaxDecryptUpdate(): eax/out/in OR-chain ---- */
    ExpectIntEQ(wc_AesEaxInit(&eax, key, sizeof(key), nonce, sizeof(nonce),
                              NULL, 0), 0);
    /* baseline: all operands valid -> all conditions false. */
    ExpectIntEQ(wc_AesEaxDecryptUpdate(&eax, out, in, sizeof(in), NULL, 0),
                0);
    /* cond: eax == NULL */
    ExpectIntEQ(wc_AesEaxDecryptUpdate(NULL, out, in, sizeof(in), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* cond: out == NULL */
    ExpectIntEQ(wc_AesEaxDecryptUpdate(&eax, NULL, in, sizeof(in), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* cond: in == NULL */
    ExpectIntEQ(wc_AesEaxDecryptUpdate(&eax, out, NULL, sizeof(in), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* cond: authInSz > 0 && authIn == NULL -> BAD_FUNC_ARG. */
    ExpectIntEQ(wc_AesEaxDecryptUpdate(&eax, out, in, sizeof(in), NULL,
                sizeof(in)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* cond: authInSz > 0 && authIn != NULL -> valid, completing the pair. */
    ExpectIntEQ(wc_AesEaxDecryptUpdate(&eax, out, in, sizeof(in), in,
                sizeof(in)), 0);
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    /* ---- wc_AesEaxEncryptFinal(): authTag == NULL / authTagSz == 0 ---- */
    ExpectIntEQ(wc_AesEaxInit(&eax, key, sizeof(key), nonce, sizeof(nonce),
                              NULL, 0), 0);
    /* baseline: valid authTag/authTagSz -> conditions false. */
    ExpectIntEQ(wc_AesEaxEncryptFinal(&eax, tagBuf, sizeof(tagBuf)), 0);
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    ExpectIntEQ(wc_AesEaxInit(&eax, key, sizeof(key), nonce, sizeof(nonce),
                              NULL, 0), 0);
    /* cond: authTag == NULL (eax valid). */
    ExpectIntEQ(wc_AesEaxEncryptFinal(&eax, NULL, sizeof(tagBuf)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* cond: authTagSz == 0 (eax/authTag valid). */
    ExpectIntEQ(wc_AesEaxEncryptFinal(&eax, tagBuf, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    /* ---- wc_AesEaxDecryptFinal(): authIn == NULL ---- */
    ExpectIntEQ(wc_AesEaxInit(&eax, key, sizeof(key), nonce, sizeof(nonce),
                              NULL, 0), 0);
    /* baseline: valid authIn -> the arg-check decision is false (tag may
     * still legitimately mismatch, so only assert it isn't BAD_FUNC_ARG). */
    ExpectIntNE(wc_AesEaxDecryptFinal(&eax, tagBuf, sizeof(tagBuf)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

    ExpectIntEQ(wc_AesEaxInit(&eax, key, sizeof(key), nonce, sizeof(nonce),
                              NULL, 0), 0);
    /* cond: authIn == NULL (eax valid). */
    ExpectIntEQ(wc_AesEaxDecryptFinal(&eax, NULL, sizeof(tagBuf)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEaxFree(&eax), 0);

#endif /* WOLFSSL_AES_128 */

    return EXPECT_RESULT();
} /* END test_wc_AesEaxArgMcdc() */

#endif /* WOLFSSL_AES_EAX && WOLFSSL_AES_256
        * (!HAVE_FIPS || FIPS_VERSION_GE(5, 3)) && !HAVE_SELFTEST
        */

#if !defined(NO_AES) && defined(HAVE_AES_KEYWRAP) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
typedef struct test_aes_keywrap_vector {
    const byte* key;
    word32 keySz;
    const byte* msg;
    word32 msgSz;
    const byte* ct;
    word32 ctSz;
} test_aes_keywrap_vector;
#endif

int test_wc_AesKeyWrapVectors(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AES_KEYWRAP) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    static const byte key1[] = {
        0x6f, 0x67, 0x48, 0x6d, 0x1e, 0x91, 0x44, 0x19,
        0xcb, 0x43, 0xc2, 0x85, 0x09, 0xc7, 0xc1, 0xea
    };
    static const byte msg1[] = {
        0x8d, 0xc0, 0x63, 0x2d, 0x92, 0xee, 0x0b, 0xe4,
        0xf7, 0x40, 0x02, 0x84, 0x10, 0xb0, 0x82, 0x70
    };
    static const byte ct1[] = {
        0x9d, 0xe4, 0x53, 0xce, 0xd5, 0xd4, 0xab, 0x46,
        0xa5, 0x60, 0x17, 0x08, 0xee, 0xef, 0xef, 0xb5,
        0xe5, 0x93, 0xe6, 0xae, 0x8e, 0x86, 0xb2, 0x6b
    };
    static const byte key2[] = {
        0xa0, 0xb1, 0x71, 0x72, 0xbb, 0x29, 0x6d, 0xb7,
        0xf5, 0xc8, 0x69, 0xe9, 0xa3, 0x6b, 0x5c, 0xe3
    };
    static const byte msg2[] = {
        0x61, 0x5d, 0xd0, 0x22, 0xd6, 0x07, 0xc9, 0x10,
        0xf2, 0x01, 0x78, 0xcb, 0xdf, 0x42, 0x06, 0x0f
    };
    static const byte ct2[] = {
        0x8c, 0x3a, 0xba, 0x85, 0xcc, 0x0a, 0xe1, 0xae,
        0x10, 0xb3, 0x66, 0x58, 0xb0, 0x68, 0xf5, 0x95,
        0xba, 0xf8, 0xca, 0xaf, 0xb7, 0x45, 0xef, 0x3c
    };
    static const byte key3[] = {
        0x0e, 0x49, 0xd5, 0x71, 0xc1, 0x9b, 0x52, 0x50,
        0xef, 0xfd, 0x41, 0xd9, 0x4b, 0xde, 0x39, 0xd6
    };
    static const byte msg3[] = {
        0xf2, 0x5e, 0x4d, 0xe8, 0xca, 0xca, 0x36, 0x3f,
        0xd5, 0xf2, 0x94, 0x42, 0xeb, 0x14, 0x7b, 0x55
    };
    static const byte ct3[] = {
        0x1d, 0xe0, 0x93, 0x65, 0x48, 0x26, 0xf1, 0x8f,
        0xcd, 0x0f, 0x3f, 0xd4, 0x99, 0x41, 0x6f, 0xf2,
        0x2e, 0xd7, 0x5e, 0xe1, 0x2f, 0xe0, 0xb6, 0x24
    };
    static const byte key4[] = {
        0xe0, 0xe1, 0x29, 0x59, 0x10, 0x91, 0x03, 0xe3,
        0x0a, 0xe8, 0xb5, 0x68, 0x4a, 0x22, 0xe6, 0x62
    };
    static const byte msg4[] = {
        0xdb, 0xb0, 0xf2, 0xbb, 0x2b, 0xe9, 0x12, 0xa2,
        0x04, 0x30, 0x97, 0x2d, 0x98, 0x42, 0xce, 0x3f,
        0xd3, 0xb9, 0x28, 0xe5, 0x73, 0xe1, 0xac, 0x8e
    };
    static const byte ct4[] = {
        0x9c, 0x3d, 0xdc, 0x23, 0x82, 0x7b, 0x7b, 0x3c,
        0x13, 0x10, 0x5f, 0x9e, 0x8b, 0x11, 0x52, 0x3b,
        0xac, 0xcd, 0xfb, 0x6c, 0x8b, 0x7e, 0x78, 0x25,
        0x49, 0x6e, 0x7a, 0x84, 0x0b, 0xd3, 0x2a, 0xec
    };
    static const test_aes_keywrap_vector vectors[] = {
        { key1, sizeof(key1), msg1, sizeof(msg1), ct1, sizeof(ct1) },
        { key2, sizeof(key2), msg2, sizeof(msg2), ct2, sizeof(ct2) },
        { key3, sizeof(key3), msg3, sizeof(msg3), ct3, sizeof(ct3) },
        { key4, sizeof(key4), msg4, sizeof(msg4), ct4, sizeof(ct4) }
    };
    byte wrapped[40];
    byte unwrapped[32];
    byte tampered[sizeof(ct1)];
    word32 i;
    int wrapSz;
    int unwrapSz;

    for (i = 0; i < (word32)XELEM_CNT(vectors); i++) {
        XMEMSET(wrapped, 0, sizeof(wrapped));
        XMEMSET(unwrapped, 0, sizeof(unwrapped));

        wrapSz = wc_AesKeyWrap(vectors[i].key, vectors[i].keySz, vectors[i].msg,
            vectors[i].msgSz, wrapped, vectors[i].ctSz, NULL);
        ExpectIntEQ(wrapSz, (int)vectors[i].ctSz);
        ExpectBufEQ(wrapped, vectors[i].ct, vectors[i].ctSz);

        unwrapSz = wc_AesKeyUnWrap(vectors[i].key, vectors[i].keySz,
            vectors[i].ct, vectors[i].ctSz, unwrapped, vectors[i].msgSz, NULL);
        ExpectIntEQ(unwrapSz, (int)vectors[i].msgSz);
        ExpectBufEQ(unwrapped, vectors[i].msg, vectors[i].msgSz);
    }

    XMEMCPY(tampered, ct1, sizeof(tampered));
    tampered[sizeof(tampered) - 1] ^= 0x01;
    ExpectIntLT(wc_AesKeyUnWrap(key1, sizeof(key1), tampered, sizeof(tampered),
        unwrapped, sizeof(msg1), NULL), 0);
#endif

    return EXPECT_RESULT();
}

/*
 * MC/DC wave 2 - decision-targeted negative paths for AES KeyWrap.
 * Existing vector coverage above does not exercise the argument-check,
 * short-output-buffer, or misaligned-length decision branches in the
 * RFC 3394 wrap/unwrap implementation inside wolfcrypt/src/aes.c.
 */
int test_wc_AesKeyWrapDecisionCoverage(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AES_KEYWRAP) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    static const byte kek[16] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F
    };
    static const byte plain[16] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF
    };
    /* Non-multiple-of-8 length to exercise the length-alignment branch. */
    static const byte badLenPlain[15] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE
    };
    byte wrapped[24];
    byte unwrapped[16];

    /* wc_AesKeyWrap: null key, null in, null out decision branches. */
    ExpectIntEQ(wc_AesKeyWrap(NULL, sizeof(kek), plain, sizeof(plain),
        wrapped, sizeof(wrapped), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesKeyWrap(kek, sizeof(kek), NULL, sizeof(plain),
        wrapped, sizeof(wrapped), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesKeyWrap(kek, sizeof(kek), plain, sizeof(plain),
        NULL, sizeof(wrapped), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Output buffer smaller than inSz + KEYWRAP_BLOCK_SIZE: short-buffer
     * decision branch. */
    ExpectIntEQ(wc_AesKeyWrap(kek, sizeof(kek), plain, sizeof(plain),
        wrapped, sizeof(plain), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* inSz is not a multiple of KEYWRAP_BLOCK_SIZE (8): alignment branch. */
    ExpectIntLT(wc_AesKeyWrap(kek, sizeof(kek), badLenPlain,
        sizeof(badLenPlain), wrapped, sizeof(wrapped), NULL), 0);

    /* wc_AesKeyUnWrap: null key, null in, null out decision branches. */
    ExpectIntEQ(wc_AesKeyUnWrap(NULL, sizeof(kek), wrapped, sizeof(wrapped),
        unwrapped, sizeof(unwrapped), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesKeyUnWrap(kek, sizeof(kek), NULL, sizeof(wrapped),
        unwrapped, sizeof(unwrapped), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesKeyUnWrap(kek, sizeof(kek), wrapped, sizeof(wrapped),
        NULL, sizeof(unwrapped), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Output buffer smaller than unwrapped size: short-buffer branch. */
    ExpectIntEQ(wc_AesKeyUnWrap(kek, sizeof(kek), wrapped, sizeof(wrapped),
        unwrapped, sizeof(wrapped) - 9, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* inSz not a multiple of KEYWRAP_BLOCK_SIZE: alignment branch. */
    ExpectIntLT(wc_AesKeyUnWrap(kek, sizeof(kek), wrapped, sizeof(wrapped) - 1,
        unwrapped, sizeof(unwrapped), NULL), 0);

#ifdef WOLFSSL_AES_DIRECT
    /* wc_AesKeyWrap_ex / wc_AesKeyUnWrap_ex argument-check branches. */
    {
        Aes aes;
        /* At least two blocks long, so a misaligned length taken from it
         * gets past the shorter-than-two-blocks operand. */
        static const byte longPlain[24] = {
            0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
            0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,
            0x0F,0x1E,0x2D,0x3C,0x4B,0x5A,0x69,0x78
        };
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, kek, sizeof(kek), NULL, AES_ENCRYPTION),
            0);

        ExpectIntEQ(wc_AesKeyWrap_ex(NULL, plain, sizeof(plain),
            wrapped, sizeof(wrapped), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesKeyWrap_ex(&aes, NULL, sizeof(plain),
            wrapped, sizeof(wrapped), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesKeyWrap_ex(&aes, plain, sizeof(plain),
            NULL, sizeof(wrapped), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        ExpectIntEQ(wc_AesKeyUnWrap_ex(NULL, wrapped, sizeof(wrapped),
            unwrapped, sizeof(unwrapped), NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesKeyUnWrap_ex(&aes, NULL, sizeof(wrapped),
            unwrapped, sizeof(unwrapped), NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesKeyUnWrap_ex(&aes, wrapped, sizeof(wrapped),
            NULL, sizeof(unwrapped), NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* Length operands past the too-short one: inSz is at least two
         * (wrap) / three (unwrap) blocks, so the too-short operand is false
         * and the alignment and overflow operands are the ones evaluated.
         * Both are rejected before any input byte is read, which is why the
         * oversized lengths may exceed the buffers. */
        ExpectIntEQ(wc_AesKeyWrap_ex(&aes, longPlain, 17,
            wrapped, sizeof(wrapped), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesKeyWrap_ex(&aes, longPlain, 0x7FFFFFF8U,
            wrapped, sizeof(wrapped), NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        ExpectIntEQ(wc_AesKeyUnWrap_ex(&aes, wrapped, 25,
            unwrapped, sizeof(unwrapped), NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesKeyUnWrap_ex(&aes, wrapped, 0x80000000U,
            unwrapped, sizeof(unwrapped), NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        wc_AesFree(&aes);
    }
#endif /* WOLFSSL_AES_DIRECT */
#endif /* !NO_AES && HAVE_AES_KEYWRAP && !HAVE_FIPS && !HAVE_SELFTEST */
    return EXPECT_RESULT();
}

/*
 * MC/DC wave 2 - decision-targeted negative paths for AES-GCM SetExtIV
 * and the short-buffer / bad-length branches left uncovered by the existing
 * GCM tests.
 */
int test_wc_AesGcmDecisionCoverage(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM)
    static const byte key[16] = {
        0xFE,0xFF,0xE9,0x92,0x86,0x65,0x73,0x1C,
        0x6D,0x6A,0x8F,0x94,0x67,0x30,0x83,0x08
    };
    /* wc_AesGcmSetExtIV is built only when !WC_NO_RNG, and is absent from the
     * self-test module.
     */
#if !defined(WC_NO_RNG) && !defined(HAVE_SELFTEST)
    static const byte iv[GCM_NONCE_MID_SZ] = {
        0xCA,0xFE,0xBA,0xBE,0xFA,0xCE,0xDB,0xAD,
        0xDE,0xCA,0xF8,0x88
    };
#endif
    Aes aes;
    int initDone = 0;

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    if (EXPECT_SUCCESS()) initDone = 1;
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);

#if !defined(WC_NO_RNG) && !defined(HAVE_SELFTEST)
    /* wc_AesGcmSetExtIV null-argument decision branches. */
    ExpectIntEQ(wc_AesGcmSetExtIV(NULL, iv, sizeof(iv)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmSetExtIV(&aes, NULL, sizeof(iv)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Zero-length IV branch: should reject. */
    ExpectIntEQ(wc_AesGcmSetExtIV(&aes, iv, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if (FIPS_VERSION3_EQ(5,2,4) || FIPS_VERSION3_GE(7,0,0)) && \
        !defined(FIPS_NO_WRAPPERS)
    ExpectIntEQ(wc_AesGcmSetExtIV(&aes, iv, GCM_NONCE_MIN_SZ),
                WC_FIPS_NOT_APPROVED);
#else
    /* GCM_NONCE_MIN_SZ is missing from FIPS v2. */
    ExpectIntEQ(wc_AesGcmSetExtIV(&aes, iv, 8 /* GCM_NONCE_MIN_SZ */), 0);
#endif

#endif /* !WC_NO_RNG && !HAVE_SELFTEST */

    /* wc_AesGcmSetKey invalid key-length decision branch. */
    {
        static const byte badKey[15] = {0};
        ExpectIntEQ(wc_AesGcmSetKey(&aes, badKey, sizeof(badKey)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    if (initDone) wc_AesFree(&aes);
#endif /* !NO_AES && HAVE_AESGCM */
    return EXPECT_RESULT();
}

/*
 * MC/DC wave 2 - feature-oriented positive paths to lift aes.c MC/DC by
 * exercising real GCM stream / CCM / GMAC / key-wrap-ex code paths that the
 * existing tests skip.
 */
int test_wc_AesFeatureCoverage(void)
{
    EXPECT_DECLS;
/* This function's value is MC/DC of the *open* wolfcrypt/src/aes.c feature
 * paths. Frozen crypto modules (self-test v4.1.0, old FIPS v2/v5 = WCv4) do not
 * exercise that aes.c and predate some modern behaviours asserted here. The
 * GCM/GMAC block works on all of them (its late-AAD probes need FIPS v7+),
 * so it only excludes HAVE_SELFTEST; the
 * CCM block additionally excludes old FIPS (its AAD-only case diverges there,
 * see the per-block note); the key-wrap block excludes all FIPS + self-test.
 * The open MC/DC builds are unaffected. */
#if !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(HAVE_SELFTEST)
    /* ---- AES-GCM streaming API: multi-chunk AAD and data ---- */
    /* Uses a hardcoded 256-bit key, so requires AES-256. */
#if defined(WOLFSSL_AESGCM_STREAM) && defined(WOLFSSL_AES_256)
    {
        static const byte key[32] = {
            0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,
            0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08,
            0xfe,0xff,0xe9,0x92,0x86,0x65,0x73,0x1c,
            0x6d,0x6a,0x8f,0x94,0x67,0x30,0x83,0x08
        };
        static const byte iv[GCM_NONCE_MID_SZ] = {
            0xca,0xfe,0xba,0xbe,0xfa,0xce,0xdb,0xad,
            0xde,0xca,0xf8,0x88
        };
        static const byte aad1[5] = { 0xa1,0xa2,0xa3,0xa4,0xa5 };
        static const byte aad2[7] = { 0xb1,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7 };
        static const byte plain[40] = {
            0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
            0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
            0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
            0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,
            0x30,0x31,0x32,0x33,0x34,0x35,0x36,0x37
        };
        Aes aes;
        byte cipher[sizeof(plain)];
        byte recovered[sizeof(plain)];
        byte tag[AES_BLOCK_SIZE];
        int initDone = 0;

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        if (EXPECT_SUCCESS()) initDone = 1;

        /* Encrypt: feed AAD across two updates, then plaintext across three. */
        ExpectIntEQ(wc_AesGcmEncryptInit(&aes, key, sizeof(key), iv,
            sizeof(iv)), 0);
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, NULL, NULL, 0, aad1,
            sizeof(aad1)), 0);
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, cipher, plain, 16, aad2,
            sizeof(aad2)), 0);
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, cipher + 16, plain + 16, 16,
            NULL, 0), 0);
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, cipher + 32, plain + 32, 8,
            NULL, 0), 0);
    #if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)
        /* AAD after message data is refused and leaves the stream intact. */
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, NULL, NULL, 0, aad2,
            sizeof(aad2)), WC_NO_ERR_TRACE(BAD_STATE_E));
    #endif
        ExpectIntEQ(wc_AesGcmEncryptFinal(&aes, tag, sizeof(tag)), 0);

        /* Decrypt: same chunking, must recover plaintext and tag must match. */
        ExpectIntEQ(wc_AesGcmDecryptInit(&aes, key, sizeof(key), iv,
            sizeof(iv)), 0);
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, NULL, NULL, 0, aad1,
            sizeof(aad1)), 0);
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, recovered, cipher, 16, aad2,
            sizeof(aad2)), 0);
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, recovered + 16, cipher + 16,
            16, NULL, 0), 0);
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, recovered + 32, cipher + 32,
            8, NULL, 0), 0);
    #if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)
        /* AAD after message data is refused and leaves the stream intact. */
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, NULL, NULL, 0, aad2,
            sizeof(aad2)), WC_NO_ERR_TRACE(BAD_STATE_E));
    #endif
        ExpectIntEQ(wc_AesGcmDecryptFinal(&aes, tag, sizeof(tag)), 0);
        ExpectBufEQ(recovered, plain, sizeof(plain));

        /* Tampered tag must be rejected. */
        ExpectIntEQ(wc_AesGcmDecryptInit(&aes, key, sizeof(key), iv,
            sizeof(iv)), 0);
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, NULL, NULL, 0, aad1,
            sizeof(aad1)), 0);
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, recovered, cipher,
            sizeof(plain), aad2, sizeof(aad2)), 0);
        {
            byte badTag[AES_BLOCK_SIZE];
            XMEMCPY(badTag, tag, sizeof(badTag));
            badTag[0] ^= 0x01;
            ExpectIntLT(wc_AesGcmDecryptFinal(&aes, badTag, sizeof(badTag)),
                0);
        }

        if (initDone) wc_AesFree(&aes);
    }
#endif /* WOLFSSL_AESGCM_STREAM */

    /* ---- GMAC: multi-call setup with non-trivial AAD/IV ---- */
    {
        Gmac gmac;
        static const byte gmacKey[16] = {
            0x77,0xbe,0x63,0x70,0x89,0x71,0xc4,0xe2,
            0x40,0xd1,0xcb,0x79,0xe8,0xd7,0x7f,0xeb
        };
        static const byte gmacIv[12] = {
            0xe0,0xe0,0x0f,0x19,0xfe,0xd7,0xba,0x01,
            0x36,0xa7,0x97,0xf3
        };
        static const byte gmacAad[20] = {
            0x7a,0x43,0xec,0x1d,0x9c,0x0a,0x5a,0x78,
            0xa0,0xb1,0x65,0x33,0xa6,0x21,0x3c,0xab,
            0x10,0x11,0x12,0x13
        };
        byte gmacTag[16];

        XMEMSET(&gmac, 0, sizeof(gmac));
        ExpectIntEQ(wc_AesInit(&gmac.aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_GmacSetKey(&gmac, gmacKey, sizeof(gmacKey)), 0);
        ExpectIntEQ(wc_GmacUpdate(&gmac, gmacIv, sizeof(gmacIv), gmacAad,
            sizeof(gmacAad), gmacTag, sizeof(gmacTag)), 0);
        wc_AesFree(&gmac.aes);
    }
#endif /* !NO_AES && HAVE_AESGCM && !HAVE_SELFTEST */

/* The AAD-only wc_AesCcmEncrypt(NULL,NULL,0,...) case below returns 0 in
 * current wolfCrypt / FIPS v6 but BAD_FUNC_ARG in the frozen self-test (v4.1.0)
 * AND old FIPS modules (v2/v5 = WCv4), which reject in/out==NULL
 * unconditionally. Exclude both, matching the modern-API guard idiom. */
#if !defined(NO_AES) && defined(HAVE_AESCCM) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || !defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION > 6))
    /* ---- AES-CCM round trips with varied AAD / nonce / tag sizes ---- */
    {
        static const byte ccmKey[16] = {
            0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7,
            0xc8,0xc9,0xca,0xcb,0xcc,0xcd,0xce,0xcf
        };
        static const byte ccmNonce13[13] = {
            0x00,0x00,0x00,0x03,0x02,0x01,0x00,0xa0,
            0xa1,0xa2,0xa3,0xa4,0xa5
        };
        static const byte ccmNonce7[7] = {
            0x10,0x11,0x12,0x13,0x14,0x15,0x16
        };
        static const byte ccmAad[8] = {
            0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07
        };
        static const byte ccmPlain[23] = {
            0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
            0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,
            0x30,0x31,0x32,0x33,0x34,0x35,0x36
        };
        Aes aes;
        byte ccmCipher[sizeof(ccmPlain)];
        byte ccmTag[16] = { 0 };
        byte ccmRecovered[sizeof(ccmPlain)];
        int initDone = 0;

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        if (EXPECT_SUCCESS()) initDone = 1;
        ExpectIntEQ(wc_AesCcmSetKey(&aes, ccmKey, sizeof(ccmKey)), 0);

        /* 13-byte nonce, 16-byte tag, 8-byte AAD. */
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, ccmCipher, ccmPlain,
            sizeof(ccmPlain), ccmNonce13, sizeof(ccmNonce13),
            ccmTag, 16, ccmAad, sizeof(ccmAad)), 0);
        ExpectIntEQ(wc_AesCcmDecrypt(&aes, ccmRecovered, ccmCipher,
            sizeof(ccmPlain), ccmNonce13, sizeof(ccmNonce13),
            ccmTag, 16, ccmAad, sizeof(ccmAad)), 0);
        ExpectBufEQ(ccmRecovered, ccmPlain, sizeof(ccmPlain));

        /* 7-byte nonce, 8-byte tag, no AAD. A different tag length means a
         * different key, per SP 800-38C section 5.3. */
        ExpectIntEQ(wc_AesCcmSetKey(&aes, ccmKey, sizeof(ccmKey)), 0);
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, ccmCipher, ccmPlain,
            sizeof(ccmPlain), ccmNonce7, sizeof(ccmNonce7),
            ccmTag, 8, NULL, 0), 0);
        ExpectIntEQ(wc_AesCcmDecrypt(&aes, ccmRecovered, ccmCipher,
            sizeof(ccmPlain), ccmNonce7, sizeof(ccmNonce7),
            ccmTag, 8, NULL, 0), 0);
        ExpectBufEQ(ccmRecovered, ccmPlain, sizeof(ccmPlain));

        /* Tampered tag rejected. */
        ccmTag[0] ^= 0x01;
        ExpectIntLT(wc_AesCcmDecrypt(&aes, ccmRecovered, ccmCipher,
            sizeof(ccmPlain), ccmNonce7, sizeof(ccmNonce7),
            ccmTag, 8, NULL, 0), 0);

        /* Empty plaintext: AAD-only authentication. Back to a 16-byte tag,
         * so set the key again. */
        ExpectIntEQ(wc_AesCcmSetKey(&aes, ccmKey, sizeof(ccmKey)), 0);
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, NULL, NULL, 0,
            ccmNonce13, sizeof(ccmNonce13),
            ccmTag, 16, ccmAad, sizeof(ccmAad)), 0);
        ExpectIntEQ(wc_AesCcmDecrypt(&aes, NULL, NULL, 0,
            ccmNonce13, sizeof(ccmNonce13),
            ccmTag, 16, ccmAad, sizeof(ccmAad)), 0);

        if (initDone) wc_AesFree(&aes);
    }
#endif /* !NO_AES && HAVE_AESCCM && !HAVE_SELFTEST && (!FIPS || FIPS>6) */

/* kwKey below is a 192-bit key, so this block requires AES-192. */
#if !defined(NO_AES) && defined(HAVE_AES_KEYWRAP) && defined(WOLFSSL_AES_192) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* ---- AES-KeyWrap with explicit non-default IV ---- */
    {
        static const byte kwKey[24] = {
            0x8e,0x73,0xb0,0xf7,0xda,0x0e,0x64,0x52,
            0xc8,0x10,0xf3,0x2b,0x80,0x90,0x79,0xe5,
            0x62,0xf8,0xea,0xd2,0x52,0x2c,0x6b,0x7b
        };
        static const byte kwPlain[16] = {
            0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
            0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff
        };
        static const byte altIv[8] = {
            0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6
        };
        byte wrapped[sizeof(kwPlain) + KEYWRAP_BLOCK_SIZE];
        byte unwrapped[sizeof(kwPlain)];
        int wrapSz;

        wrapSz = wc_AesKeyWrap(kwKey, sizeof(kwKey), kwPlain, sizeof(kwPlain),
            wrapped, sizeof(wrapped), altIv);
        ExpectIntEQ(wrapSz, sizeof(wrapped));
        ExpectIntEQ(wc_AesKeyUnWrap(kwKey, sizeof(kwKey), wrapped,
            sizeof(wrapped), unwrapped, sizeof(unwrapped), altIv),
            sizeof(unwrapped));
        ExpectBufEQ(unwrapped, kwPlain, sizeof(kwPlain));

        /* Default-IV path: NULL iv selects RFC 3394 default. */
        wrapSz = wc_AesKeyWrap(kwKey, sizeof(kwKey), kwPlain, sizeof(kwPlain),
            wrapped, sizeof(wrapped), NULL);
        ExpectIntEQ(wrapSz, sizeof(wrapped));
        ExpectIntEQ(wc_AesKeyUnWrap(kwKey, sizeof(kwKey), wrapped,
            sizeof(wrapped), unwrapped, sizeof(unwrapped), NULL),
            sizeof(unwrapped));
        ExpectBufEQ(unwrapped, kwPlain, sizeof(kwPlain));
    }
#endif /* !NO_AES && HAVE_AES_KEYWRAP && !HAVE_FIPS && !HAVE_SELFTEST */

    return EXPECT_RESULT();
}

/*
 * MC/DC gap closure - wc_AesEncryptDirect()/wc_AesDecryptDirect() (aes.c
 * ~6015) NULL-argument OR-chain, plus the "r > 7 || r == 0" rounds-sanity
 * decision inside the internal wc_AesEncrypt()/wc_AesDecrypt() that they
 * wrap (aes.c ~3422, ~4274).  Neither rounds condition's independence is
 * exercised by the happy-path SetKey/EncryptDirect tests elsewhere in this
 * file; aes->rounds is a plain, non-opaque struct field (the same technique
 * is already used for aes->gcmKeySet/aes->nonceSet by
 * test_wc_AesGcmStream_MidStreamState()), so corrupt it directly to drive
 * each side of the decision.
 */
int test_wc_AesSetKeyArgMcdc(void)
{
    EXPECT_DECLS;
/* wc_AesEncryptDirect/wc_AesDecryptDirect return int (checkable) only in the
 * modern API; the older FIPS module declares them void. Match the guard used by
 * test_wc_AesEncryptDecryptDirect_WithKey above. */
#if !defined(NO_AES) && defined(WOLFSSL_AES_DIRECT) && defined(WOLFSSL_AES_128) && \
    (!defined(HAVE_FIPS) || !defined(HAVE_FIPS_VERSION) || \
        (HAVE_FIPS_VERSION > 6)) && !defined(HAVE_SELFTEST)
    Aes aes;
    byte key[AES_128_KEY_SIZE] = { 0 };
    byte in[WC_AES_BLOCK_SIZE] = { 0 };
    byte out[WC_AES_BLOCK_SIZE];

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION),
        0);

    /* wc_AesEncryptDirect() NULL-argument OR-chain (cond0 "aes == NULL" is
     * covered elsewhere; conditions 1 "out == NULL" and 2 "in == NULL" are
     * the reported gap). */
    ExpectIntEQ(wc_AesEncryptDirect(&aes, NULL, in),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Baseline: valid rounds (AES-128 -> 10 rounds, r = rounds>>1 = 5). */
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, in), 0);

    /* rounds-check only observable when the software AES runs (see note). */
#ifndef WC_TEST_AES_ROUNDS_OFFLOADED
    /* r > 7 independently drives KEYUSAGE_E. */
    aes.rounds = 17; /* r = 8 */
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, in),
        WC_NO_ERR_TRACE(KEYUSAGE_E));

    /* r == 0 independently drives KEYUSAGE_E. */
    aes.rounds = 0; /* r = 0 */
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, in),
        WC_NO_ERR_TRACE(KEYUSAGE_E));
#endif

#if defined(HAVE_AES_DECRYPT)
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_DECRYPTION),
        0);
    /* wc_AesDecryptDirect() NULL out/in, like the encrypt checks above.
     * The CAAM, AF_ALG and devcrypto versions make the same checks. */
    ExpectIntEQ(wc_AesDecryptDirect(&aes, NULL, in),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, in), 0);

#ifndef WC_TEST_AES_ROUNDS_OFFLOADED
    aes.rounds = 17; /* r = 8, r > 7 */
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, in),
        WC_NO_ERR_TRACE(KEYUSAGE_E));

    aes.rounds = 0; /* r = 0 */
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, in),
        WC_NO_ERR_TRACE(KEYUSAGE_E));
#endif
#endif /* HAVE_AES_DECRYPT */

    wc_AesFree(&aes);
#endif /* !NO_AES && WOLFSSL_AES_DIRECT && WOLFSSL_AES_128 */
    return EXPECT_RESULT();
}

/*
 * MC/DC gap closure - the AES-CTR/CFB/OFB software cores each finish with
 * an "if ((ret == 0) && sz)" decision (aes.c ~7910 wc_AesCtrEncrypt, ~15497
 * AesCfbEncrypt_C, ~15624 AesCfbDecrypt_C, ~15968 AesOfbCrypt_C) guarding
 * the leftover/partial-block encrypt step.  The happy-path streaming tests
 * elsewhere only ever observe ret == 0 there; corrupt aes->rounds (as in
 * test_wc_AesSetKeyArgMcdc()) so the first full-block AES core call inside
 * the preceding while loop fails, forcing ret != 0 while sz is still
 * non-zero (the while loop's "break" does not decrement sz), independently
 * flipping the decision to false.
 *
 * Also covers the wc_AesFeedbackCFB8()/wc_AesFeedbackCFB1() NULL-argument
 * OR-chains (aes.c ~15716, ~15776) and the "bit >= 0 && bit < 7" decision
 * inside wc_AesFeedbackCFB1() (aes.c ~15833).  NOTE: "bit" is only ever
 * incremented down to -1 immediately before being reset to 7 within the
 * same loop iteration, so it is never negative when this final check is
 * reached - "bit >= 0" is structurally always true at that point and its
 * false side is an unreachable defensive check; only "bit < 7" is
 * independently exercised here.
 */
int test_wc_AesModesArgMcdc(void)
{
    EXPECT_DECLS;
/* Uses AES_IV_FIXED_SZ and checkable wc_AesEncryptDirect/wc_AesGcmSetExtIV_ex,
 * absent/void in the older FIPS module; gate on the modern API. */
#if !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    (!defined(HAVE_FIPS) || !defined(HAVE_FIPS_VERSION) || \
        (HAVE_FIPS_VERSION > 6)) && !defined(HAVE_SELFTEST)
    byte key[AES_128_KEY_SIZE] = { 0 };
    byte in[64] = { 0 };
    byte out[64];

    /* Each mode below is independently guarded; without any of CTR/CFB/OFB
     * enabled these remain unused, so mark them to satisfy -Werror. */
    (void)key;
    (void)in;
    (void)out;

#ifdef WOLFSSL_AES_COUNTER
    {
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL,
            AES_ENCRYPTION), 0);

        /* sz < block size: no full-block loop iterations, ret stays 0 ->
         * decision true, leftover is processed. */
        ExpectIntEQ(wc_AesCtrEncrypt(&aes, out, in, 5), 0);

        /* Corrupted rounds + a NON-block-multiple size: the full blocks may be
         * consumed by a batch path that does not surface wc_AesEncrypt()'s
         * rounds check - the AES-NI batch, or the HAVE_AES_ECB fast path taken
         * when in != out, which ignores wc_AesEcbEncrypt()'s return. With an
         * exact block multiple that path leaves no leftover and can return 0.
         * Leaving a partial trailing block (WC_AES_BLOCK_SIZE + 4) forces the
         * "(ret == 0) && sz" leftover-handling call, which goes through
         * wc_AesEncrypt() and fails on the corrupted rounds in every backend. */
        /* Corrupting aes.rounds only fails the in-process software op. Under
         * a crypto callback the op is offloaded to (see note at top of file),
         * callback (even for INVALID_DEVID), which ignores the corrupted struct
         * and succeeds, so skip this internal-failure check there. */
#ifndef WC_TEST_AES_ROUNDS_OFFLOADED
        aes.rounds = 0;
        ExpectIntEQ(wc_AesCtrEncrypt(&aes, out, in, WC_AES_BLOCK_SIZE + 4),
            WC_NO_ERR_TRACE(KEYUSAGE_E));
#endif

        wc_AesFree(&aes);
    }

    /* "(ret == 0) && sz" cond0 (ret == 0) independence: force the
     * *first* full-block AES core call inside wc_AesCtrEncrypt()'s
     * software block loop to fail while sz is still non-zero, so the
     * decision is observed false (ret != 0) with sz left untouched by
     * the break.  Two things have to be steered to reach that loop
     * instead of a path that swallows the failure:
     *  - in == out skips the HAVE_AES_ECB "batch" branch, which calls
     *    wc_AesEcbEncrypt() without checking its return code;
     *  - use_aesni == 0 (when compiled in) skips the AES-NI batch path,
     *    which encrypts full blocks in asm without going through
     *    wc_AesEncrypt()'s rounds validity check at all. */
    {
        Aes aes;
        byte buf[2 * WC_AES_BLOCK_SIZE] = { 0 };
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL,
            AES_ENCRYPTION), 0);
#ifdef WOLFSSL_AESNI
        aes.use_aesni = 0;
#endif
        /* Offloaded to a crypto callback (see WC_TEST_AES_ROUNDS_OFFLOADED note above). */
#ifndef WC_TEST_AES_ROUNDS_OFFLOADED
        aes.rounds = 0;
        ExpectIntEQ(wc_AesCtrEncrypt(&aes, buf, buf, sizeof(buf)),
            WC_NO_ERR_TRACE(KEYUSAGE_E));
#endif
        (void)buf; /* only referenced by the offload-guarded check */

        wc_AesFree(&aes);
    }
#endif /* WOLFSSL_AES_COUNTER */

#ifdef WOLFSSL_AES_CFB
    {
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL,
            AES_ENCRYPTION), 0);

        ExpectIntEQ(wc_AesCfbEncrypt(&aes, out, in, 5), 0);
        /* Offloaded to a crypto callback (see WC_TEST_AES_ROUNDS_OFFLOADED note above). */
#ifndef WC_TEST_AES_ROUNDS_OFFLOADED
        aes.rounds = 0;
        ExpectIntEQ(wc_AesCfbEncrypt(&aes, out, in, 32),
            WC_NO_ERR_TRACE(KEYUSAGE_E));
#endif

        wc_AesFree(&aes);
    }
#if defined(HAVE_AES_DECRYPT)
    {
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL,
            AES_ENCRYPTION), 0);

        ExpectIntEQ(wc_AesCfbDecrypt(&aes, out, in, 5), 0);
        /* Offloaded to a crypto callback (see WC_TEST_AES_ROUNDS_OFFLOADED note above). */
#ifndef WC_TEST_AES_ROUNDS_OFFLOADED
        aes.rounds = 0;
        ExpectIntEQ(wc_AesCfbDecrypt(&aes, out, in, 32),
            WC_NO_ERR_TRACE(KEYUSAGE_E));
#endif

        wc_AesFree(&aes);
    }
#endif /* HAVE_AES_DECRYPT */

#ifndef WOLFSSL_NO_AES_CFB_1_8
    {
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL,
            AES_ENCRYPTION), 0);

        /* wc_AesCfb8Encrypt()/wc_AesCfb1Encrypt() NULL-argument OR-chains.
         */
        ExpectIntEQ(wc_AesCfb8Encrypt(NULL, out, in, 1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCfb8Encrypt(&aes, NULL, in, 1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCfb8Encrypt(&aes, out, NULL, 1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCfb8Encrypt(&aes, out, in, 1), 0);

        ExpectIntEQ(wc_AesCfb1Encrypt(NULL, out, in, 8),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCfb1Encrypt(&aes, NULL, in, 8),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCfb1Encrypt(&aes, out, NULL, 8),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* sz a multiple of 8 bits: loop finishes with bit reset to 7 ->
         * (bit >= 0 && bit < 7) false -> no extra partial-byte write. */
        ExpectIntEQ(wc_AesCfb1Encrypt(&aes, out, in, 8), 0);
        /* sz not a multiple of 8 bits: loop finishes with 0 <= bit < 7 ->
         * decision true -> partial-byte write happens. */
        ExpectIntEQ(wc_AesCfb1Encrypt(&aes, out, in, 5), 0);

#if defined(HAVE_AES_DECRYPT)
        ExpectIntEQ(wc_AesCfb8Decrypt(NULL, out, in, 1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCfb8Decrypt(&aes, NULL, in, 1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCfb8Decrypt(&aes, out, NULL, 1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        ExpectIntEQ(wc_AesCfb1Decrypt(NULL, out, in, 8),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCfb1Decrypt(&aes, NULL, in, 8),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCfb1Decrypt(&aes, out, NULL, 8),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif /* HAVE_AES_DECRYPT */

        wc_AesFree(&aes);
    }
#endif /* !WOLFSSL_NO_AES_CFB_1_8 */
#endif /* WOLFSSL_AES_CFB */

#ifdef WOLFSSL_AES_OFB
    {
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL,
            AES_ENCRYPTION), 0);

        ExpectIntEQ(wc_AesOfbEncrypt(&aes, out, in, 5), 0);
        /* Offloaded to a crypto callback (see WC_TEST_AES_ROUNDS_OFFLOADED note above). */
#ifndef WC_TEST_AES_ROUNDS_OFFLOADED
        aes.rounds = 0;
        ExpectIntEQ(wc_AesOfbEncrypt(&aes, out, in, 32),
            WC_NO_ERR_TRACE(KEYUSAGE_E));
#endif

        wc_AesFree(&aes);
    }
#endif /* WOLFSSL_AES_OFB */
#endif /* !NO_AES && WOLFSSL_AES_128 */
    return EXPECT_RESULT();
}

/*
 * MC/DC gap closure for the AES-GCM argument-validation and small
 * decision-only branches in wolfcrypt/src/aes.c that are not already
 * independence-covered by test_wc_AesGcmDecisionCoverage() /
 * test_wc_AesGcmStream_MidStreamState() / test_wc_AesFeatureCoverage().
 *
 * Covers (line numbers refer to wolfcrypt/src/aes.c as of this writing):
 *  - wc_AesGcmEncrypt()          ~10791  (sz/in/out/authTag/authIn chain)
 *  - wc_AesGcmInit()             ~13386  (ivSz/iv correlation terms)
 *  - wc_AesGcmEncryptInit_ex()   ~13494  (aes/ivOut/ivOutSz OR-chain)
 *  - wc_AesGcmEncryptUpdate()    ~13514,13533,13540 (sz term, overflow AND,
 *                                 ctrSet/aSz/cSz AND)
 *  - wc_AesGcmDecryptUpdate()    ~13670,13689 (sz term, overflow AND)
 *  - wc_AesGcmDecryptFinal()     ~13752  (nonceSet AND)
 *  - CheckAesGcmIvSize()/wc_AesGcmSetIV() ~13798,13836
 *  - wc_AesGcmEncrypt_ex()       ~13875  (full OR-chain)
 *
 * NOTE: The internal GHASH()/GHASH_UPDATE() helpers also have "aSz != 0 &&
 * a != NULL" / "cSz != 0 && c != NULL" decisions flagged in the MC/DC gap
 * report (aes.c ~9413, ~9442, ~10130, ~10168, ~10180).  Every public
 * wc_AesGcm*() caller of these helpers already rejects "size != 0 with a
 * NULL pointer" as BAD_FUNC_ARG before the helper is ever invoked (see the
 * "sz != 0 && (in == NULL || out == NULL)" / "authInSz > 0 && authIn ==
 * NULL" checks exercised throughout this function), so "size != 0" can
 * never reach GHASH()/GHASH_UPDATE() together with a NULL pointer - the
 * "pointer == NULL" half of those AND terms is an unreachable defensive
 * check and is intentionally not targeted here.
 *
 * NOTE: wc_AesGcmInit()'s "(ivSz == 0 && iv != NULL) || (ivSz > 0 && iv ==
 * NULL)" pair (aes.c ~13386-13388) and wc_AesGcmSetIV()'s "(ivFixed == NULL
 * && ivFixedSz != 0) || (ivFixed != NULL && ivFixedSz != AES_IV_FIXED_SZ)"
 * pair (aes.c ~13836-13838) each contain two conditions that are exact
 * logical complements of one another on the same underlying value (ivSz ==
 * 0 vs. ivSz > 0; ivFixed == NULL vs. ivFixed != NULL).  The first
 * condition of each pair (ivSz == 0 / ivFixed == NULL) is unconditionally
 * evaluated as soon as its clause is reached - it cannot be skipped - so it
 * is always evaluated together with, and always holds the opposite value
 * of, the second pair's leading condition (ivSz > 0 / ivFixed != NULL)
 * whenever the second clause is reached.  Masking MC/DC for the *second*
 * condition of each pair (ivSz > 0 / ivFixed != NULL - the reported gaps)
 * would require holding the first pair's leading condition constant while
 * this one flips, which is mathematically impossible given they are
 * complements of the same variable; masking MC/DC for the *first*
 * condition of each pair is achievable instead (and is already exercised
 * below), because it can be masked via the independent iv/ivFixed pointer
 * condition instead of via the ivSz/ivFixedSz-derived one.  This is a
 * structural defensive-check gap, not something a test can select.
 */
int test_wc_AesGcmArgMcdc(void)
{
    EXPECT_DECLS;
/* Uses AES_IV_FIXED_SZ, GCM_NONCE_MIN/MID/MAX_SZ (undeclared in the older FIPS
 * module); gate on the modern API. */
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    (!defined(HAVE_FIPS) || !defined(HAVE_FIPS_VERSION) || \
        (HAVE_FIPS_VERSION > 6)) && !defined(HAVE_SELFTEST)
    byte key[AES_128_KEY_SIZE] = { 0 };
    byte iv[GCM_NONCE_MID_SZ] = { 1 };
    byte authTag[WC_AES_BLOCK_SIZE];
    byte plain[8] = { 0 };
    byte cipher[8];
    byte aad[5] = { 0xaa, 0xbb, 0xcc, 0xdd, 0xee };

    /* ---- wc_AesGcmEncrypt(): sz/in/out/authTag/authIn chain ---- */
    {
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);

        /* baseline: sz == 0 -> in/out are don't-cares -> success. */
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, NULL, NULL, 0, iv, sizeof(iv),
            authTag, sizeof(authTag), NULL, 0), 0);

        /* cond: sz != 0 && in == NULL (out fixed non-NULL). */
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, cipher, NULL, sizeof(plain),
            iv, sizeof(iv), authTag, sizeof(authTag), NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* sz == 0 with the same in == NULL / out != NULL pattern -> false.
         */
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, cipher, NULL, 0, iv, sizeof(iv),
            authTag, sizeof(authTag), NULL, 0), 0);

        /* Real encrypt: in/out both valid -> inner OR false. */
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, cipher, plain, sizeof(plain),
            iv, sizeof(iv), authTag, sizeof(authTag), NULL, 0), 0);
        /* cond: sz != 0 && out == NULL (in fixed non-NULL). */
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, NULL, plain, sizeof(plain),
            iv, sizeof(iv), authTag, sizeof(authTag), NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* cond: authTag == NULL. */
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, NULL, NULL, 0, iv, sizeof(iv),
            NULL, sizeof(authTag), NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* cond: authInSz > 0 && authIn == NULL. */
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, NULL, NULL, 0, iv, sizeof(iv),
            authTag, sizeof(authTag), NULL, sizeof(aad)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* Real AAD: authIn != NULL, authInSz > 0 -> false. */
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, NULL, NULL, 0, iv, sizeof(iv),
            authTag, sizeof(authTag), aad, sizeof(aad)), 0);

        wc_AesFree(&aes);
    }

#ifdef WOLFSSL_AESGCM_STREAM
    /* ---- wc_AesGcmInit(): ivSz/iv correlation terms ---- */
    {
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);

        /* ivSz == 0, iv == NULL -> both correlation terms false (key only,
         * no IV yet - valid). */
        ExpectIntEQ(wc_AesGcmInit(&aes, key, sizeof(key), NULL, 0), 0);
        /* ivSz == 0, iv != NULL -> "ivSz==0 && iv!=NULL" true. */
        ExpectIntEQ(wc_AesGcmInit(&aes, key, sizeof(key), iv, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* ivSz != 0, iv == NULL -> "ivSz>0 && iv==NULL" true. */
        ExpectIntEQ(wc_AesGcmInit(&aes, key, sizeof(key), NULL,
            sizeof(iv)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* ivSz != 0, iv != NULL -> both correlation terms false (valid). */
        ExpectIntEQ(wc_AesGcmInit(&aes, key, sizeof(key), iv, sizeof(iv)),
            0);

        wc_AesFree(&aes);
    }

    /* ---- wc_AesGcmEncryptInit_ex(): aes/ivOut/ivOutSz OR-chain ---- */
    {
        Aes aes;
        byte ivOut[GCM_NONCE_MID_SZ];
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmInit(&aes, key, sizeof(key), iv, sizeof(iv)),
            0);

        /* baseline: ivOutSz == aes->nonceSz -> success. */
        ExpectIntEQ(wc_AesGcmEncryptInit_ex(&aes, NULL, 0, ivOut,
            sizeof(ivOut)), 0);
        /* cond: aes == NULL */
        ExpectIntEQ(wc_AesGcmEncryptInit_ex(NULL, NULL, 0, ivOut,
            sizeof(ivOut)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: ivOut == NULL */
        ExpectIntEQ(wc_AesGcmEncryptInit_ex(&aes, NULL, 0, NULL,
            sizeof(ivOut)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: ivOutSz != aes->nonceSz */
        ExpectIntEQ(wc_AesGcmEncryptInit_ex(&aes, NULL, 0, ivOut,
            sizeof(ivOut) - 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        wc_AesFree(&aes);
    }

    /* ---- wc_AesGcmEncryptUpdate(): sz term, overflow AND, ctrSet/aSz/cSz
     * AND, sz/authInSz OR ---- */
    {
        Aes aes;
        byte data[8] = { 0 };
        byte encOut[8];

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmInit(&aes, key, sizeof(key), iv, sizeof(iv)),
            0);

        /* cond: sz > 0 && (out == NULL || in == NULL); baseline sz == 0. */
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, NULL, NULL, 0, NULL, 0),
            0);
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, NULL, NULL, sizeof(data),
            NULL, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* Overflow AND: (ret==0) && (cSz>MAX-sz || aSz>MAX-authInSz).
         * cond ret == 0 independence: force ret != 0 (MISSING_KEY) first
         * with cSz already corrupted, then repeat with the key restored so
         * ret == 0 reaches the check with the same corrupted cSz. */
        aes.cSz = WOLFSSL_MAX_32BIT;
        aes.gcmKeySet = 0;
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, encOut, data, sizeof(data),
            NULL, 0), WC_NO_ERR_TRACE(MISSING_KEY));
        aes.gcmKeySet = 1;
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, encOut, data, sizeof(data),
            NULL, 0), WC_NO_ERR_TRACE(AES_GCM_OVERFLOW_E));
        /* cond cSz > MAX - sz independence: restore cSz/aSz -> false. */
        aes.cSz = 0;
        aes.aSz = 0;
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, encOut, data, sizeof(data),
            NULL, 0), 0);
        /* cond aSz > MAX - authInSz independence. */
        aes.aSz = WOLFSSL_MAX_32BIT;
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, encOut, data, sizeof(data),
            aad, sizeof(aad)), WC_NO_ERR_TRACE(AES_GCM_OVERFLOW_E));

        /* ctrSet && (sz||authInSz) && aSz==0 && cSz==0 (counter bump). This
         * has no externally-visible effect on the return code, so assert on
         * aes.invokeCtr directly (same white-box technique as above). */
        aes.aSz = 0;
        aes.cSz = 0;
        aes.ctrSet = 1;
        aes.invokeCtr[0] = 0;
        aes.invokeCtr[1] = 0;
        /* cond sz > 0 || authInSz > 0: an empty Update -> no bump. */
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, NULL, NULL, 0, NULL, 0),
            0);
        ExpectIntEQ(aes.invokeCtr[0], 0);
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, encOut, data, sizeof(data),
            NULL, 0), 0);
        ExpectIntEQ(aes.invokeCtr[0], 1);
        /* cond aSz == 0 independence: non-zero aSz -> no bump. */
        aes.aSz = 4;
        aes.cSz = 0;
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, encOut, data, sizeof(data),
            NULL, 0), 0);
        ExpectIntEQ(aes.invokeCtr[0], 1);
        /* cond cSz == 0 independence: non-zero cSz -> no bump. */
        aes.aSz = 0;
        aes.cSz = 4;
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, encOut, data, sizeof(data),
            NULL, 0), 0);
        ExpectIntEQ(aes.invokeCtr[0], 1);
        /* cond authInSz > 0 independence: AAD alone -> bump. */
        aes.cSz = 0;
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, NULL, NULL, 0, aad,
            sizeof(aad)), 0);
        ExpectIntEQ(aes.invokeCtr[0], 2);

        wc_AesFree(&aes);
    }

#if defined(HAVE_AES_DECRYPT) || defined(HAVE_AESGCM_DECRYPT)
    /* ---- wc_AesGcmDecryptUpdate(): sz term, overflow AND ---- */
    {
        Aes aes;
        byte data[8] = { 0 };
        byte decOut[8];

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmInit(&aes, key, sizeof(key), iv, sizeof(iv)),
            0);

        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, NULL, NULL, 0, NULL, 0),
            0);
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, NULL, NULL, sizeof(data),
            NULL, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        aes.cSz = WOLFSSL_MAX_32BIT;
        aes.gcmKeySet = 0;
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, decOut, data, sizeof(data),
            NULL, 0), WC_NO_ERR_TRACE(MISSING_KEY));
        aes.gcmKeySet = 1;
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, decOut, data, sizeof(data),
            NULL, 0), WC_NO_ERR_TRACE(AES_GCM_OVERFLOW_E));
        aes.cSz = 0;
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, decOut, data, sizeof(data),
            NULL, 0), 0);
        aes.aSz = WOLFSSL_MAX_32BIT;
        ExpectIntEQ(wc_AesGcmDecryptUpdate(&aes, decOut, data, sizeof(data),
            aad, sizeof(aad)), WC_NO_ERR_TRACE(AES_GCM_OVERFLOW_E));

        wc_AesFree(&aes);
    }

    /* ---- wc_AesGcmDecryptFinal(): nonceSet AND ---- */
    {
        Aes aes;
        byte tag[WC_AES_BLOCK_SIZE] = { 0 };

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmInit(&aes, key, sizeof(key), iv, sizeof(iv)),
            0);

        /* cond ret == 0 independence: force MISSING_KEY first (ret != 0
         * before the nonceSet check is reached) with nonceSet corrupted
         * the same way in both rows. */
        aes.nonceSet = 0;
        aes.gcmKeySet = 0;
        ExpectIntEQ(wc_AesGcmDecryptFinal(&aes, tag, sizeof(tag)),
            WC_NO_ERR_TRACE(MISSING_KEY));
        aes.gcmKeySet = 1;
        ExpectIntEQ(wc_AesGcmDecryptFinal(&aes, tag, sizeof(tag)),
            WC_NO_ERR_TRACE(MISSING_IV));

        /* cond !nonceSet independence: a freshly (re-)initialized decrypt
         * stream has nonceSet == 1, so the decision is false and execution
         * reaches the real tag comparison instead of MISSING_IV. */
        ExpectIntEQ(wc_AesGcmDecryptInit(&aes, key, sizeof(key), iv,
            sizeof(iv)), 0);
        ExpectIntNE(wc_AesGcmDecryptFinal(&aes, tag, sizeof(tag)),
            WC_NO_ERR_TRACE(MISSING_IV));

        wc_AesFree(&aes);
    }
#endif /* HAVE_AES_DECRYPT || HAVE_AESGCM_DECRYPT */
#endif /* WOLFSSL_AESGCM_STREAM */

#ifndef WC_NO_RNG
    /* ---- CheckAesGcmIvSize()/wc_AesGcmSetIV(): OR-chain ---- */
    {
        Aes aes;
        WC_RNG rng;
        byte fixedIv[AES_IV_FIXED_SZ] = { 0x11, 0x22, 0x33, 0x44 };
        byte longIv[AES_IV_FIXED_SZ + 1] = { 0 };

        XMEMSET(&aes, 0, sizeof(aes));
        XMEMSET(&rng, 0, sizeof(rng));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);
        ExpectIntEQ(wc_InitRng(&rng), 0);

        /* CheckAesGcmIvSize(): baseline invalid size (all 3 conditions
         * false), then GCM_NONCE_MIN_SZ / MID_SZ / MAX_SZ independently
         * (MIN_SZ and MAX_SZ are the reported gap; MID_SZ included for a
         * self-contained demonstration). */
        ExpectIntEQ(wc_AesGcmSetIV(&aes, 10, NULL, 0, &rng),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if (FIPS_VERSION3_EQ(5,2,4) || FIPS_VERSION3_GE(7,0,0)) && \
        !defined(FIPS_NO_WRAPPERS)
        ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MIN_SZ, NULL, 0, &rng),
            WC_FIPS_NOT_APPROVED);
#else
        ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MIN_SZ, NULL, 0, &rng), 0);
#endif
        ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MID_SZ, NULL, 0, &rng),
            0);
        ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MAX_SZ, NULL, 0, &rng),
            0);

        /* wc_AesGcmSetIV(): aes/rng == NULL OR-terms. */
        ExpectIntEQ(wc_AesGcmSetIV(NULL, GCM_NONCE_MID_SZ, NULL, 0, &rng),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MID_SZ, NULL, 0, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* (ivFixed == NULL && ivFixedSz != 0) AND term. */
        ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MID_SZ, NULL,
            AES_IV_FIXED_SZ, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* (ivFixed != NULL && ivFixedSz != AES_IV_FIXED_SZ) AND term:
         * cond ivFixed != NULL independence (ivFixedSz == 0 fixed, same as
         * the NULL/0 rows above). */
        ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MID_SZ, fixedIv, 0,
            &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* Normal fixed-IV usage: both AND terms false -> success. */
        ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MID_SZ, fixedIv,
            AES_IV_FIXED_SZ, &rng), 0);
        /* cond ivFixedSz != AES_IV_FIXED_SZ independence (ivFixed != NULL
         * fixed, same as the row above). */
        ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MID_SZ, longIv,
            sizeof(longIv), &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        wc_FreeRng(&rng);
        wc_AesFree(&aes);
    }

    /* ---- wc_AesGcmEncrypt_ex(): full OR-chain ---- */
    {
        Aes aes;
        WC_RNG rng;
        byte fixedIv[AES_IV_FIXED_SZ] = { 0x55, 0x66, 0x77, 0x88 };
        byte ivOut[GCM_NONCE_MID_SZ];
        byte tag[WC_AES_BLOCK_SIZE];
        byte data[8] = { 0 };
        byte encOut[8];

        XMEMSET(&aes, 0, sizeof(aes));
        XMEMSET(&rng, 0, sizeof(rng));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);
        ExpectIntEQ(wc_InitRng(&rng), 0);
        ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MID_SZ, fixedIv,
            AES_IV_FIXED_SZ, &rng), 0);

        /* baseline: sz == 0, ivOutSz == nonceSz, authIn == NULL/authInSz
         * == 0 -> all OR terms false -> success. */
        ExpectIntEQ(wc_AesGcmEncrypt_ex(&aes, NULL, NULL, 0, ivOut,
            sizeof(ivOut), tag, sizeof(tag), NULL, 0), 0);
        /* cond: aes == NULL */
        ExpectIntEQ(wc_AesGcmEncrypt_ex(NULL, NULL, NULL, 0, ivOut,
            sizeof(ivOut), tag, sizeof(tag), NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: sz != 0 && in == NULL (out fixed non-NULL). */
        ExpectIntEQ(wc_AesGcmEncrypt_ex(&aes, encOut, NULL, sizeof(data),
            ivOut, sizeof(ivOut), tag, sizeof(tag), NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* sz == 0 with the same pattern -> false. */
        ExpectIntEQ(wc_AesGcmEncrypt_ex(&aes, encOut, NULL, 0, ivOut,
            sizeof(ivOut), tag, sizeof(tag), NULL, 0), 0);
        /* Real encrypt: in/out both valid -> inner OR false. */
        ExpectIntEQ(wc_AesGcmEncrypt_ex(&aes, encOut, data, sizeof(data),
            ivOut, sizeof(ivOut), tag, sizeof(tag), NULL, 0), 0);
        /* cond: sz != 0 && out == NULL (in fixed non-NULL). */
        ExpectIntEQ(wc_AesGcmEncrypt_ex(&aes, NULL, data, sizeof(data),
            ivOut, sizeof(ivOut), tag, sizeof(tag), NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: ivOut == NULL */
        ExpectIntEQ(wc_AesGcmEncrypt_ex(&aes, NULL, NULL, 0, NULL,
            sizeof(ivOut), tag, sizeof(tag), NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: ivOutSz != aes->nonceSz */
        ExpectIntEQ(wc_AesGcmEncrypt_ex(&aes, NULL, NULL, 0, ivOut,
            sizeof(ivOut) - 1, tag, sizeof(tag), NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: authIn == NULL && authInSz != 0. */
        ExpectIntEQ(wc_AesGcmEncrypt_ex(&aes, NULL, NULL, 0, ivOut,
            sizeof(ivOut), tag, sizeof(tag), NULL, sizeof(aad)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: authIn != NULL (authInSz fixed non-zero) -> false, real
         * AAD. */
        ExpectIntEQ(wc_AesGcmEncrypt_ex(&aes, NULL, NULL, 0, ivOut,
            sizeof(ivOut), tag, sizeof(tag), aad, sizeof(aad)), 0);

        wc_FreeRng(&rng);
        wc_AesFree(&aes);
    }
#endif /* !WC_NO_RNG */
#endif /* !NO_AES && HAVE_AESGCM && WOLFSSL_AES_128 */
    return EXPECT_RESULT();
}

/*
 * MC/DC gap closure for wc_Gmac()/wc_GmacVerify()/wc_GmacSetKey() argument
 * validation (aes.c ~13911, ~13950, ~13992).
 */
int test_wc_AesGmacArgMcdc(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128)
/* wc_Gmac()/wc_GmacVerify() need an RNG and are absent from the self-test
 * module (present under FIPS); wc_GmacSetKey() below stays available. */
#if !defined(WC_NO_RNG) && !defined(HAVE_SELFTEST)
    {
        WC_RNG rng;
        byte key[AES_128_KEY_SIZE] = { 0 };
        byte iv[GCM_NONCE_MID_SZ];
        byte aad[5] = { 1, 2, 3, 4, 5 };
        byte authTag[WC_AES_BLOCK_SIZE];

        XMEMSET(&rng, 0, sizeof(rng));
        ExpectIntEQ(wc_InitRng(&rng), 0);

        /* ---- wc_Gmac(): full OR-chain ---- */
        /* baseline: authIn == NULL, authInSz == 0 -> success. */
        ExpectIntEQ(wc_Gmac(key, sizeof(key), iv, sizeof(iv), NULL, 0,
            authTag, sizeof(authTag), &rng), 0);
        /* cond: key == NULL */
        ExpectIntEQ(wc_Gmac(NULL, sizeof(key), iv, sizeof(iv), NULL, 0,
            authTag, sizeof(authTag), &rng),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: iv == NULL */
        ExpectIntEQ(wc_Gmac(key, sizeof(key), NULL, sizeof(iv), NULL, 0,
            authTag, sizeof(authTag), &rng),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: authIn == NULL && authInSz != 0 */
        ExpectIntEQ(wc_Gmac(key, sizeof(key), iv, sizeof(iv), NULL,
            sizeof(aad), authTag, sizeof(authTag), &rng),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: authIn != NULL (authInSz fixed non-zero) -> false. */
        ExpectIntEQ(wc_Gmac(key, sizeof(key), iv, sizeof(iv), aad,
            sizeof(aad), authTag, sizeof(authTag), &rng), 0);
        /* cond: authTag == NULL */
        ExpectIntEQ(wc_Gmac(key, sizeof(key), iv, sizeof(iv), NULL, 0,
            NULL, sizeof(authTag), &rng),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: authTagSz == 0 */
        ExpectIntEQ(wc_Gmac(key, sizeof(key), iv, sizeof(iv), NULL, 0,
            authTag, 0, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond: rng == NULL */
        ExpectIntEQ(wc_Gmac(key, sizeof(key), iv, sizeof(iv), NULL, 0,
            authTag, sizeof(authTag), NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifdef HAVE_AES_DECRYPT
        /* ---- wc_GmacVerify(): full OR-chain ---- */
        {
            byte goodTag[WC_AES_BLOCK_SIZE];
            ExpectIntEQ(wc_Gmac(key, sizeof(key), iv, sizeof(iv), NULL, 0,
                goodTag, sizeof(goodTag), &rng), 0);

            ExpectIntEQ(wc_GmacVerify(key, sizeof(key), iv, sizeof(iv),
                NULL, 0, goodTag, sizeof(goodTag)), 0);
            ExpectIntEQ(wc_GmacVerify(NULL, sizeof(key), iv, sizeof(iv),
                NULL, 0, goodTag, sizeof(goodTag)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_GmacVerify(key, sizeof(key), NULL, sizeof(iv),
                NULL, 0, goodTag, sizeof(goodTag)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_GmacVerify(key, sizeof(key), iv, sizeof(iv),
                NULL, sizeof(aad), goodTag, sizeof(goodTag)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            /* authIn != NULL (mismatches goodTag's AAD-less digest, so
             * AES_GCM_AUTH_E rather than 0, but reaches past arg
             * validation which is all this branch measures). */
            ExpectIntNE(wc_GmacVerify(key, sizeof(key), iv, sizeof(iv),
                aad, sizeof(aad), goodTag, sizeof(goodTag)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_GmacVerify(key, sizeof(key), iv, sizeof(iv),
                NULL, 0, NULL, sizeof(goodTag)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_GmacVerify(key, sizeof(key), iv, sizeof(iv),
                NULL, 0, goodTag, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_GmacVerify(key, sizeof(key), iv, sizeof(iv),
                NULL, 0, goodTag, WC_AES_BLOCK_SIZE + 1),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        }
#endif /* HAVE_AES_DECRYPT */

        wc_FreeRng(&rng);
    }
#endif /* !WC_NO_RNG */

    /* ---- wc_GmacSetKey(): gmac/key == NULL OR-chain ---- */
    {
        Gmac gmac;
        byte key[AES_128_KEY_SIZE] = { 0 };

        XMEMSET(&gmac, 0, sizeof(gmac));
        ExpectIntEQ(wc_AesInit(&gmac.aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_GmacSetKey(&gmac, key, sizeof(key)), 0);
        ExpectIntEQ(wc_GmacSetKey(NULL, key, sizeof(key)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_GmacSetKey(&gmac, NULL, sizeof(key)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        wc_AesFree(&gmac.aes);
    }
#endif /* !NO_AES && HAVE_AESGCM && WOLFSSL_AES_128 */
    return EXPECT_RESULT();
}

/*
 * MC/DC gap closure for AES-CCM argument validation in wolfcrypt/src/aes.c:
 *  - wc_AesCcmCheckTagSize()  ~14033 (7-way AND-of-inequalities chain)
 *  - wc_AesCcmEncrypt()       ~14346 (authTagSz), ~14353 (authIn),
 *                              ~14366 (nonce/length overflow), ~14412,
 *                              ~14415, ~14464, ~14467 ("ret == 0"
 *                              independence via a corrupted aes->rounds)
 *  - wc_AesCcmDecrypt()       ~14510, ~14517, ~14530 (mirror of the
 *                              above), ~14599, ~14602, ~14630 ("ret == 0"
 *                              independence, mirror of the encrypt-side)
 *  - wc_AesCcmSetNonce()      ~14683 (aes/nonce/nonceSz OR-chain)
 *  - wc_AesCcmEncrypt_ex()    ~14709 (full OR-chain)
 *
 * NOTE: roll_auth()'s own "(ret == 0) && (inSz > 0)" decision (~14268) is
 * NOT targeted here. Unlike the wc_AesCcmEncrypt()/wc_AesCcmDecrypt()
 * checkpoints above - each of which only needs the *first* internal AES
 * core call of the whole operation to fail - "ret == 0" being false at
 * ~14268 requires roll_auth()'s *own* internal AesEncrypt_preFetchOpt()
 * call to fail while the earlier wc_AesEncrypt(aes, B, A) call that must
 * gate entry into roll_auth() (~14412/~14628) already succeeded, on the
 * very same Aes object within a single library call. aes->rounds is a
 * single value fixed for the whole call, so it cannot be valid for one
 * internal call and invalid for a later one; there is no public argument
 * that selectively fails only roll_auth()'s internal AES op. This is a
 * structural gap, not something a test can select.
 */
int test_wc_AesCcmArgMcdc(void)
{
    EXPECT_DECLS;
/* This probes pure-C aes.c CCM internals: the inSz overflow check (via a 1-byte
 * buffer with a 65536 length, safe only because the pure-C path rejects before
 * writing) and the rounds=0 corruption. Under the FIPS/self-test module those
 * guards are absent, so the oversized encrypt writes past the buffer and
 * segfaults. The decisions being covered are not compiled in FIPS builds
 * anyway, so skip the whole test there. */
#if !defined(NO_AES) && defined(HAVE_AESCCM) && defined(WOLFSSL_AES_128) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    byte key[AES_128_KEY_SIZE] = { 0 };
    byte nonce13[13] = {
        0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00, 0xa0,
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5
    };
    byte nonce7[7] = { 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16 };
    byte aad[5] = { 1, 2, 3, 4, 5 };
    byte plain[8] = { 0 };
    byte cipher[8];
    byte tag[16];

    /* ---- wc_AesCcmCheckTagSize(): 7-way AND-of-inequalities chain ----
     * wc_AesCcmCheckTagSize is WOLFSSL_LOCAL (hidden visibility); it only links
     * into the test binary when the library is built with test-static
     * visibility. Guard so normal (shared) builds don't fail at link time. */
#ifdef WOLFSSL_TEST_STATIC_BUILD
    ExpectIntEQ(wc_AesCcmCheckTagSize(5), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesCcmCheckTagSize(4), 0);
    ExpectIntEQ(wc_AesCcmCheckTagSize(6), 0);
    ExpectIntEQ(wc_AesCcmCheckTagSize(8), 0);
    ExpectIntEQ(wc_AesCcmCheckTagSize(10), 0);
    ExpectIntEQ(wc_AesCcmCheckTagSize(12), 0);
    ExpectIntEQ(wc_AesCcmCheckTagSize(14), 0);
    ExpectIntEQ(wc_AesCcmCheckTagSize(16), 0);
#endif /* WOLFSSL_TEST_STATIC_BUILD */

    {
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesCcmSetKey(&aes, key, sizeof(key)), 0);

        /* wc_AesCcmSetKey() "aes != NULL" operand, false half: the NULL
         * context is rejected by the wc_AesSetKey() it forwards to, so the
         * call is safe in every build. */
        ExpectIntEQ(wc_AesCcmSetKey(NULL, key, sizeof(key)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* ---- wc_AesCcmEncrypt(): authTagSz > WC_AES_BLOCK_SIZE cond. */
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipher, plain, sizeof(plain),
            nonce13, sizeof(nonce13), tag, sizeof(tag), aad, sizeof(aad)),
            0);
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipher, plain, sizeof(plain),
            nonce13, sizeof(nonce13), tag, WC_AES_BLOCK_SIZE + 1, aad,
            sizeof(aad)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* ---- authIn == NULL && authInSz > 0. ---- */
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipher, plain, sizeof(plain),
            nonce13, sizeof(nonce13), tag, sizeof(tag), NULL,
            sizeof(aad)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipher, plain, sizeof(plain),
            nonce13, sizeof(nonce13), tag, sizeof(tag), NULL, 0), 0);

        /* ---- lenSz < sizeof(inSz) && inSz >= 1<<(lenSz*8). With a
         * 13-byte nonce, lenSz == 2 and the overflow threshold is 1<<16
         * (65536).  This check runs before any buffer is touched, so a
         * 1-byte dummy in/out buffer is safe even though inSz claims to be
         * much larger. ---- */
        {
            byte dummy[1] = { 0 };
            /* cond lenSz < sizeof(inSz) independence: a 7-byte nonce gives
             * lenSz == 8, so the term is false regardless of inSz. */
            ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipher, plain, sizeof(plain),
                nonce7, sizeof(nonce7), tag, sizeof(tag), NULL, 0), 0);
            /* cond inSz >= 1<<(lenSz*8) independence: same 13-byte nonce,
             * inSz below vs at the 65536 threshold. */
            ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipher, plain, sizeof(plain),
                nonce13, sizeof(nonce13), tag, sizeof(tag), NULL, 0), 0);
            ExpectIntEQ(wc_AesCcmEncrypt(&aes, dummy, dummy, 65536,
                nonce13, sizeof(nonce13), tag, sizeof(tag), NULL, 0),
                WC_NO_ERR_TRACE(AES_CCM_OVERFLOW_E));
        }

        /* ---- roll_auth(): "(ret == 0) && (inSz > 0)" cond1 (inSz > 0)
         * independence. roll_auth() encodes the authInSz length into the
         * first 2 (or 6) bytes of the first block, leaving
         * "remainder = WC_AES_BLOCK_SIZE - authLenSz" bytes of that block
         * for AAD.  With a 13-byte nonce authLenSz == 2, so remainder ==
         * 14: authInSz <= 14 (the 5-byte aad[] above) is fully absorbed by
         * the first block -> inSz == 0 -> false (already exercised).
         * authInSz > 14 leaves bulk AAD for roll_x() -> inSz > 0 -> true.
         */
        {
            byte aadBig[20] = { 0 };
            ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipher, plain, sizeof(plain),
                nonce13, sizeof(nonce13), tag, sizeof(tag), aadBig,
                sizeof(aadBig)), 0);
        }

        wc_AesFree(&aes);
    }

    /* ---- wc_AesCcmEncrypt(): "ret == 0" independence for the four
     * checkpoints that follow the B0 MAC-seed block (aes.c ~14412,
     * ~14415, ~14464, ~14467) - "(ret == 0) && (authInSz > 0))",
     * "(ret == 0) && (inSz > 0)" (twice more, guarding the final partial
     * block).  Corrupting aes->rounds (as in test_wc_AesSetKeyArgMcdc())
     * makes the very first internal AES core call
     * (wc_AesEncrypt(aes, B, A)) fail with KEYUSAGE_E; nothing resets
     * "ret" afterwards, so all four checkpoints independently observe
     * "ret == 0" as false (authInSz > 0 and inSz > 0 both true here, but
     * masked/don't-care once "ret == 0" is false) - paired against the
     * successful encrypts above, where "ret == 0" is true at each
     * checkpoint. ---- */
    {
        Aes aes;
        byte bigIn[32] = { 0 };
        byte bigOut[32];
        byte bigTag[WC_AES_BLOCK_SIZE];

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesCcmSetKey(&aes, key, sizeof(key)), 0);
        /* Offloaded to a crypto callback (see WC_TEST_AES_ROUNDS_OFFLOADED note above). */
#ifndef WC_TEST_AES_ROUNDS_OFFLOADED
        aes.rounds = 0;
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, bigOut, bigIn, sizeof(bigIn),
            nonce13, sizeof(nonce13), bigTag, sizeof(bigTag), aad,
            sizeof(aad)), WC_NO_ERR_TRACE(KEYUSAGE_E));
#endif
        (void)bigIn; (void)bigOut; (void)bigTag; /* CB_FIND-guarded above */
        wc_AesFree(&aes);
    }

#ifdef HAVE_AES_DECRYPT
    {
        Aes aes;
        byte recovered[8];

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesCcmSetKey(&aes, key, sizeof(key)), 0);
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipher, plain, sizeof(plain),
            nonce13, sizeof(nonce13), tag, sizeof(tag), aad, sizeof(aad)),
            0);

        /* ---- wc_AesCcmDecrypt(): mirror of the wc_AesCcmEncrypt() checks
         * above. ---- */
        ExpectIntEQ(wc_AesCcmDecrypt(&aes, recovered, cipher,
            sizeof(cipher), nonce13, sizeof(nonce13), tag, sizeof(tag),
            aad, sizeof(aad)), 0);
        ExpectBufEQ(recovered, plain, sizeof(plain));
        ExpectIntEQ(wc_AesCcmDecrypt(&aes, recovered, cipher,
            sizeof(cipher), nonce13, sizeof(nonce13), tag,
            WC_AES_BLOCK_SIZE + 1, aad, sizeof(aad)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        ExpectIntEQ(wc_AesCcmDecrypt(&aes, recovered, cipher,
            sizeof(cipher), nonce13, sizeof(nonce13), tag, sizeof(tag),
            NULL, sizeof(aad)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        {
            byte dummy[1] = { 0 };
            ExpectIntEQ(wc_AesCcmDecrypt(&aes, dummy, dummy, 65536,
                nonce13, sizeof(nonce13), tag, sizeof(tag), NULL, 0),
                WC_NO_ERR_TRACE(AES_CCM_OVERFLOW_E));
        }

        wc_AesFree(&aes);
    }

    /* ---- wc_AesCcmDecrypt(): "ret == 0" independence for the mirror of
     * the encrypt-side checkpoints above (aes.c ~14599, ~14602, ~14630) -
     * "(ret == 0) && (inSz > 0)" three times, guarding the final partial
     * block, the auth-tag setup, and the AAD roll-in.  inSz == 32 (two
     * full blocks, below the AES-NI 4-block batch threshold used by the
     * "aes->use_aesni" fast path at the top of wc_AesCcmDecrypt(), which
     * bypasses wc_AesEncrypt()'s rounds check entirely) drives the
     * per-block software loop instead, whose first
     * AesEncrypt_preFetchOpt() call fails via the corrupted rounds -
     * "ret" stays non-zero through all three checkpoints (paired against
     * the successful decrypt above, where "ret == 0" is true at each
     * checkpoint). use_aesni is also forced off defensively. ---- */
    {
        Aes aes;
        byte bigIn[32] = { 0 };
        byte bigOut[32];
        byte bigTag[WC_AES_BLOCK_SIZE] = { 0 };

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesCcmSetKey(&aes, key, sizeof(key)), 0);
#ifdef WOLFSSL_AESNI
        aes.use_aesni = 0;
#endif
        /* Offloaded to a crypto callback (see WC_TEST_AES_ROUNDS_OFFLOADED note above). */
#ifndef WC_TEST_AES_ROUNDS_OFFLOADED
        aes.rounds = 0;
        ExpectIntEQ(wc_AesCcmDecrypt(&aes, bigOut, bigIn, sizeof(bigIn),
            nonce13, sizeof(nonce13), bigTag, sizeof(bigTag), aad,
            sizeof(aad)), WC_NO_ERR_TRACE(KEYUSAGE_E));
#endif
        (void)bigIn; (void)bigOut; (void)bigTag; /* CB_FIND-guarded above */
        wc_AesFree(&aes);
    }
#endif /* HAVE_AES_DECRYPT */

    /* ---- wc_AesCcmSetNonce(): aes/nonce/nonceSz OR-chain ---- */
    {
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesCcmSetKey(&aes, key, sizeof(key)), 0);

        ExpectIntEQ(wc_AesCcmSetNonce(&aes, nonce13, sizeof(nonce13)), 0);
        ExpectIntEQ(wc_AesCcmSetNonce(NULL, nonce13, sizeof(nonce13)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCcmSetNonce(&aes, NULL, sizeof(nonce13)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCcmSetNonce(&aes, nonce13, CCM_NONCE_MIN_SZ - 1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesCcmSetNonce(&aes, nonce13, CCM_NONCE_MAX_SZ + 1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* ---- wc_AesCcmEncrypt_ex(): full OR-chain ---- */
        {
            byte ivOut[13];
            byte data[8] = { 0 };
            byte encOut[8];

            ExpectIntEQ(wc_AesCcmSetNonce(&aes, nonce13, sizeof(nonce13)),
                0);

            /* baseline: sz == 0, ivOutSz == nonceSz, authIn == NULL /
             * authInSz == 0 -> success. */
            ExpectIntEQ(wc_AesCcmEncrypt_ex(&aes, cipher, NULL, 0, ivOut,
                sizeof(ivOut), tag, sizeof(tag), NULL, 0), 0);
            /* cond: aes == NULL */
            ExpectIntEQ(wc_AesCcmEncrypt_ex(NULL, cipher, NULL, 0, ivOut,
                sizeof(ivOut), tag, sizeof(tag), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            /* cond: out == NULL */
            ExpectIntEQ(wc_AesCcmEncrypt_ex(&aes, NULL, NULL, 0, ivOut,
                sizeof(ivOut), tag, sizeof(tag), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            /* cond: in == NULL && sz != 0 */
            ExpectIntEQ(wc_AesCcmEncrypt_ex(&aes, encOut, NULL,
                sizeof(data), ivOut, sizeof(ivOut), tag, sizeof(tag), NULL,
                0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            /* Real encrypt: in != NULL, sz != 0 -> AND term false. */
            ExpectIntEQ(wc_AesCcmEncrypt_ex(&aes, encOut, data,
                sizeof(data), ivOut, sizeof(ivOut), tag, sizeof(tag), NULL,
                0), 0);
            /* cond: ivOut == NULL */
            ExpectIntEQ(wc_AesCcmEncrypt_ex(&aes, cipher, NULL, 0, NULL,
                sizeof(ivOut), tag, sizeof(tag), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            /* cond: authIn == NULL && authInSz != 0 */
            ExpectIntEQ(wc_AesCcmEncrypt_ex(&aes, cipher, NULL, 0, ivOut,
                sizeof(ivOut), tag, sizeof(tag), NULL, sizeof(aad)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            /* cond: authIn != NULL (authInSz fixed non-zero) -> false. */
            ExpectIntEQ(wc_AesCcmEncrypt_ex(&aes, cipher, NULL, 0, ivOut,
                sizeof(ivOut), tag, sizeof(tag), aad, sizeof(aad)), 0);
            /* cond: ivOutSz != aes->nonceSz */
            ExpectIntEQ(wc_AesCcmEncrypt_ex(&aes, cipher, NULL, 0, ivOut,
                sizeof(ivOut) - 1, tag, sizeof(tag), NULL, 0),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        }

        wc_AesFree(&aes);
    }
#endif /* !NO_AES && HAVE_AESCCM && WOLFSSL_AES_128 */
    return EXPECT_RESULT();
}

/*
 * MC/DC gap closure for:
 *  - wc_AesXtsSetKeyNoInit(): aes/key == NULL OR-chain (aes.c ~16330)
 *  - wc_AesXtsEncryptConsecutiveSectors()/
 *    wc_AesXtsDecryptConsecutiveSectors(): "remainder && ret == 0"
 *    (aes.c ~17807, ~17858)
 */
int test_wc_AesXtsArgMcdc(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && defined(WOLFSSL_AES_128)
    byte key32[AES_128_KEY_SIZE * 2] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37
    };

    /* ---- wc_AesXtsSetKeyNoInit(): aes/key == NULL OR-chain ---- */
    {
        XtsAes xaes;

        ExpectIntEQ(wc_AesXtsInit(&xaes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesXtsSetKeyNoInit(&xaes, key32, sizeof(key32),
            AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesXtsSetKeyNoInit(NULL, key32, sizeof(key32),
            AES_ENCRYPTION), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesXtsSetKeyNoInit(&xaes, NULL, sizeof(key32),
            AES_ENCRYPTION), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        wc_AesXtsFree(&xaes);
    }

    /* ---- wc_AesXtsEncryptConsecutiveSectors(): "remainder && ret == 0"
     * ---- */
    {
        XtsAes xaes;
        byte buf[64];
        byte out[64];

        XMEMSET(buf, 0, sizeof(buf));
        ExpectIntEQ(wc_AesXtsSetKey(&xaes, key32, sizeof(key32),
            AES_ENCRYPTION, NULL, INVALID_DEVID), 0);

        /* cond ret == 0 independence: a sector size smaller than
         * WC_AES_BLOCK_SIZE makes the very first whole-sector encrypt fail
         * immediately (ret != 0), while sz % sectorSz still leaves a
         * non-zero remainder -> decision false, remainder is skipped. */
        ExpectIntEQ(wc_AesXtsEncryptConsecutiveSectors(&xaes, out, buf, 21,
            0, 5), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* cond remainder != 0 independence: remainder == 0 by construction
         * (sz is an exact multiple of sectorSz) -> decision false via the
         * other operand, remainder step skipped, success either way. */
        ExpectIntEQ(wc_AesXtsEncryptConsecutiveSectors(&xaes, out, buf, 32,
            0, 32), 0);
        /* remainder != 0, ret == 0 (whole sector succeeds) -> the trailing
         * partial sector is also encrypted -> success. */
        ExpectIntEQ(wc_AesXtsEncryptConsecutiveSectors(&xaes, out, buf, 48,
            0, 32), 0);

        wc_AesXtsFree(&xaes);
    }
#ifdef HAVE_AES_DECRYPT
    {
        XtsAes xaes;
        byte buf[64];
        byte out[64];

        XMEMSET(buf, 0, sizeof(buf));
        ExpectIntEQ(wc_AesXtsSetKey(&xaes, key32, sizeof(key32),
            AES_DECRYPTION, NULL, INVALID_DEVID), 0);

        ExpectIntEQ(wc_AesXtsDecryptConsecutiveSectors(&xaes, out, buf, 21,
            0, 5), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesXtsDecryptConsecutiveSectors(&xaes, out, buf, 32,
            0, 32), 0);
        ExpectIntEQ(wc_AesXtsDecryptConsecutiveSectors(&xaes, out, buf, 48,
            0, 32), 0);

        wc_AesXtsFree(&xaes);
    }
#endif /* HAVE_AES_DECRYPT */
#endif /* !NO_AES && WOLFSSL_AES_XTS && WOLFSSL_AES_128 */
    return EXPECT_RESULT();
}

/*
 * MC/DC gap closure for wc_local_CmacUpdateAes() (aes.c ~17878, ~17886),
 * reached from the public wc_CmacUpdate() API.  struct Cmac embeds a plain,
 * non-opaque "Aes aes;" member, so the same aes->rounds corruption
 * technique used by test_wc_AesSetKeyArgMcdc() applies here too.
 */
int test_wc_AesCmacArgMcdc(void)
{
    EXPECT_DECLS;
/* Uses wc_CmacFree(), absent from the older FIPS module's CMAC API; gate on the
 * modern API (same idiom as the AES-DIRECT tests above). */
#if !defined(NO_AES) && defined(WOLFSSL_CMAC) && defined(WOLFSSL_AES_128) && \
    (!defined(HAVE_FIPS) || !defined(HAVE_FIPS_VERSION) || \
        (HAVE_FIPS_VERSION > 6)) && !defined(HAVE_SELFTEST)
    byte key[AES_128_KEY_SIZE] = { 0 };
    byte block1[WC_AES_BLOCK_SIZE] = { 0 };
    byte block2[WC_AES_BLOCK_SIZE] = { 1 };
    byte multi[WC_AES_BLOCK_SIZE + 4] = { 2 };
    byte out[WC_AES_BLOCK_SIZE];
    word32 outSz;

    /* Outer "while ((ret == 0) && (inSz != 0))": prime the internal
     * 16-byte buffer to exactly full without yet triggering an encrypt (no
     * more data pending), then corrupt rounds and feed more data so the
     * pending block's encrypt fails with data still outstanding - this
     * flips (ret == 0) to false while (inSz != 0) stays true, independent
     * of the loop's other condition. */
    {
        Cmac cmac;
        XMEMSET(&cmac, 0, sizeof(cmac));
        ExpectIntEQ(wc_InitCmac(&cmac, key, sizeof(key), WC_CMAC_AES, NULL),
            0);
        ExpectIntEQ(wc_CmacUpdate(&cmac, block1, sizeof(block1)), 0);
        /* wc_CmacUpdate is offloaded to a crypto callback (see WC_TEST_AES_ROUNDS_OFFLOADED note
         * above), bypassing the corrupted cmac.aes.rounds. */
#ifndef WC_TEST_AES_ROUNDS_OFFLOADED
        cmac.aes.rounds = 0;
        ExpectIntEQ(wc_CmacUpdate(&cmac, block2, sizeof(block2)),
            WC_NO_ERR_TRACE(KEYUSAGE_E));
#endif
        (void)block2; /* only referenced by the CB_FIND-guarded check */
        wc_CmacFree(&cmac);
    }

    /*
     * "cmac->bufferSz == WC_AES_BLOCK_SIZE && inSz != 0": a single update
     * spanning more than one block naturally fills the buffer to exactly
     * 16 with data still pending (decision true, mid-call block flush),
     * while a lone 16-byte update fills the buffer to exactly 16 with
     * nothing left pending (decision false).
     *
     * NOTE: the update loop's "add = min(inSz, 16 - bufferSz)" guarantees
     * that whenever data remains unconsumed (inSz != 0) after adding, the
     * buffer must have been filled to exactly 16 - "bufferSz == 16" can
     * never be false while "inSz != 0" is true.  That half of the reported
     * MC/DC pair is an unreachable dead combination (a structural
     * invariant of the loop), not a coverage gap, and is not targeted
     * here.
     */
    {
        Cmac cmac;
        XMEMSET(&cmac, 0, sizeof(cmac));
        ExpectIntEQ(wc_InitCmac(&cmac, key, sizeof(key), WC_CMAC_AES, NULL),
            0);
        ExpectIntEQ(wc_CmacUpdate(&cmac, block1, sizeof(block1)), 0);
        outSz = sizeof(out);
        ExpectIntEQ(wc_CmacFinal(&cmac, out, &outSz), 0);
    }
    {
        Cmac cmac;
        XMEMSET(&cmac, 0, sizeof(cmac));
        ExpectIntEQ(wc_InitCmac(&cmac, key, sizeof(key), WC_CMAC_AES, NULL),
            0);
        ExpectIntEQ(wc_CmacUpdate(&cmac, multi, sizeof(multi)), 0);
        outSz = sizeof(out);
        ExpectIntEQ(wc_CmacFinal(&cmac, out, &outSz), 0);
    }
#endif /* !NO_AES && WOLFSSL_CMAC && WOLFSSL_AES_128 */
    return EXPECT_RESULT();
}

/*
 * MC/DC gap closure for the AES private-key-ID / label construction and
 * lookup helpers in wolfcrypt/src/aes.c:
 *  - _AesNew_common() (via wc_AesNew_Id()/wc_AesNew_Label())  ~14766,14774,
 *    14783
 *  - wc_AesInit_Id()      ~14898
 *  - wc_AesInit_Label()   ~14917, ~14921
 *  - wc_AesGetKeySize()   ~15041
 */
int test_wc_AesKeyExportArgMcdc(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES)
#if defined(WOLF_PRIVATE_KEY_ID)
    byte id[4] = { 1, 2, 3, 4 };
    const char* label = "test-label";

#if !defined(WC_NO_CONSTRUCTORS) && !defined(WOLFSSL_KCAPI)
    /*
     * _AesNew_common() (aes.c ~14766, ~14774, ~14783) validates its
     * id/idLen/label arguments differently per construction path.  Each
     * public wrapper hard-codes two of the three arguments:
     *   - wc_AesNew_Id(id, idLen, ...):    always passes label == NULL
     *   - wc_AesNew_Label(label, ...):     always passes id == NULL,
     *                                       idLen == 0
     *   - wc_AesNew(...):                  always passes id == NULL,
     *                                       idLen == 0, label == NULL
     * so only "id == NULL" / "idLen == 0" (ID case) and "label == NULL"
     * (LABEL case) are reachable from the public API.  The "label !=
     * NULL" check in the ID case, the "id != NULL" / "idLen != 0" checks
     * in the LABEL case, and the entire default-case decision "id != NULL
     * || idLen != 0 || label != NULL" are unreachable defensive checks -
     * the switch cases that guard them are only ever entered with those
     * arguments hard-coded to NULL/0 by the wrapper that dispatched into
     * them - and are intentionally not targeted here.
     */
    {
        int rc = -1;
        Aes* aes;

        aes = wc_AesNew_Id(id, sizeof(id), NULL, INVALID_DEVID, &rc);
        ExpectNotNull(aes);
        ExpectIntEQ(rc, 0);
        if (aes != NULL) {
            wc_AesDelete(aes, NULL);
        }

        aes = wc_AesNew_Id(NULL, sizeof(id), NULL, INVALID_DEVID, &rc);
        ExpectNull(aes);
        ExpectIntEQ(rc, WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        aes = wc_AesNew_Id(id, 0, NULL, INVALID_DEVID, &rc);
        ExpectNull(aes);
        ExpectIntEQ(rc, WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        aes = wc_AesNew_Label(label, NULL, INVALID_DEVID, &rc);
        ExpectNotNull(aes);
        ExpectIntEQ(rc, 0);
        if (aes != NULL) {
            wc_AesDelete(aes, NULL);
        }

        aes = wc_AesNew_Label(NULL, NULL, INVALID_DEVID, &rc);
        ExpectNull(aes);
        ExpectIntEQ(rc, WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }
#endif /* !WC_NO_CONSTRUCTORS */

    /* wc_AesInit_Id(): cond ret == 0 independence (aes == NULL forces
     * ret != 0 before the len check, with the same "bad" len in both
     * rows), plus len < 0 / len > AES_MAX_ID_LEN independently, and both
     * sides of the NULL-id operand. */
    {
        Aes aes;
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit_Id(&aes, id, sizeof(id), NULL,
            INVALID_DEVID), 0);
        /* the NULL-id init below re-tags; free this one first */
        wc_AesFree(&aes);
        ExpectIntEQ(wc_AesInit_Id(NULL, id, -1, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)
        ExpectIntEQ(wc_AesInit_Id(&aes, NULL, sizeof(id), NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesInit_Id(&aes, NULL, 0, NULL, INVALID_DEVID), 0);
#endif
        ExpectIntEQ(wc_AesInit_Id(&aes, id, -1, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BUFFER_E));
#if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)
        /* a negative len is a length error whether or not id is NULL */
        ExpectIntEQ(wc_AesInit_Id(&aes, NULL, -1, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BUFFER_E));
#endif
        ExpectIntEQ(wc_AesInit_Id(&aes, id, AES_MAX_ID_LEN + 1, NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        wc_AesFree(&aes); /* paired with the NULL-id/zero-len init above */
    }

    /* wc_AesInit_Label(): aes/label == NULL OR-chain, plus labelLen == 0 /
     * labelLen > AES_MAX_LABEL_LEN independently. */
    {
        Aes aes;
        char longLabel[AES_MAX_LABEL_LEN + 2];
        char emptyLabel[1] = { '\0' };

        XMEMSET(longLabel, 'a', sizeof(longLabel) - 1);
        longLabel[sizeof(longLabel) - 1] = '\0';

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit_Label(&aes, label, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesInit_Label(NULL, label, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesInit_Label(&aes, NULL, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesInit_Label(&aes, emptyLabel, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(wc_AesInit_Label(&aes, longLabel, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BUFFER_E));
        wc_AesFree(&aes); /* first init succeeded; free its lifecycle tag */
    }
#endif /* WOLF_PRIVATE_KEY_ID */

    /* wc_AesGetKeySize(): aes == NULL || keySize == NULL OR-chain. */
#ifdef WOLFSSL_AES_128
    {
        Aes aes;
        word32 keySize = 0;
        byte key[AES_128_KEY_SIZE] = { 0 };

        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL,
            AES_ENCRYPTION), 0);

        ExpectIntEQ(wc_AesGetKeySize(&aes, &keySize), 0);
        ExpectIntEQ(keySize, AES_128_KEY_SIZE);
        ExpectIntEQ(wc_AesGetKeySize(NULL, &keySize),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesGetKeySize(&aes, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        wc_AesFree(&aes);
    }
#endif /* WOLFSSL_AES_128 */
#endif /* !NO_AES */
    return EXPECT_RESULT();
}

/*
 * MC/DC gap closure for AES-SIV in wolfcrypt/src/aes.c:
 *  - AesSivCipher(): key/siv/out == NULL OR-chain (~18051), keySz !=
 *    {32,48,64} AND-chain (~18056), enc == 0 branch (~18105), and the
 *    ConstantCompare() tamper check (~18112).
 *  - S2V(): numAssoc > 126 || (nonceSz > 0 && numAssoc > 125) (~17939),
 *    reached through wc_AesSivEncrypt_ex(); and the "(ret == 0) &&
 *    (nonceSz > 0)" nonce-AD step (~17967).
 *
 * NOTE on "ret == 0" independence at ~18105/~18112/~17967: AesSivCipher()'s
 * function-local Aes object (created on its own stack/heap) is never
 * exposed to the caller, so it cannot be corrupted the way
 * test_wc_AesSetKeyArgMcdc() corrupts aes->rounds.  Instead, "ret == 0" is
 * driven false via genuine public-API argument failures reached *after*
 * AesSivCipher()'s own NULL/keySz gate has already passed:
 *  - ~18105 (decrypt-only "ret == 0 && enc == 0" gate): wc_AesSivDecrypt()
 *    with in == NULL and inSz > 0 lets dataSz > 0 through (only key/siv/out
 *    are NULL-checked up front), so the internal wc_AesCtrEncrypt(aes, out,
 *    data, dataSz) call rejects data == NULL with BAD_FUNC_ARG before the
 *    enc == 0 re-verification step is reached.
 *  - ~18112 (ConstantCompare tamper check) and ~17967 (S2V's nonce-AD
 *    step): S2V() itself can be made to fail via public arguments - either
 *    numAssoc > 126 (its own explicit limit check, used for ~18112 with
 *    dataSz == 0 so no CTR step is involved) or an AesSivAssoc entry whose
 *    .assoc pointer is NULL with a non-zero .assocSz (used for ~17967 - the
 *    inner wc_AesCmacGenerate() call rejects NULL/non-zero-size input,
 *    which fails and breaks out of S2V()'s AD loop before the nonce-AD
 *    check is reached, independently driving its "ret == 0" to false).
 */
#if defined(WOLFSSL_AES_SIV) && defined(WOLFSSL_AES_128)
int test_wc_AesSivArgMcdc(void)
{
    EXPECT_DECLS;
    byte key32[AES_128_KEY_SIZE * 2] = {
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    byte assoc[4] = { 0x10, 0x11, 0x12, 0x13 };
    byte nonce[8] = { 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27 };
    byte plain[8] = { 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37 };
    byte siv[WC_AES_BLOCK_SIZE];
    byte cipher[sizeof(plain)];
    byte decoded[sizeof(plain)];

    /* ---- AesSivCipher(): key/siv/out == NULL OR-chain ---- */
    XMEMSET(siv, 0, sizeof(siv));
    ExpectIntEQ(wc_AesSivEncrypt(key32, sizeof(key32), assoc, sizeof(assoc),
        NULL, 0, plain, sizeof(plain), siv, cipher), 0);
    ExpectIntEQ(wc_AesSivEncrypt(NULL, sizeof(key32), assoc, sizeof(assoc),
        NULL, 0, plain, sizeof(plain), siv, cipher),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesSivEncrypt(key32, sizeof(key32), assoc, sizeof(assoc),
        NULL, 0, plain, sizeof(plain), NULL, cipher),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesSivEncrypt(key32, sizeof(key32), assoc, sizeof(assoc),
        NULL, 0, plain, sizeof(plain), siv, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* ---- AesSivCipher(): keySz != {32,48,64} AND-chain ---- */
    {
        byte badKey[20] = { 0 };

        /* cond ret == 0 independence: key == NULL (ret != 0 already) vs
         * key valid (ret == 0), same "bad" keySz in both rows so only the
         * ret==0 term differs. */
        ExpectIntEQ(wc_AesSivEncrypt(NULL, sizeof(badKey), assoc,
            sizeof(assoc), NULL, 0, plain, sizeof(plain), siv, cipher),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesSivEncrypt(badKey, sizeof(badKey), assoc,
            sizeof(assoc), NULL, 0, plain, sizeof(plain), siv, cipher),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#if defined(WOLFSSL_AES_192) && !defined(HAVE_FIPS)
        {
            byte key48[AES_192_KEY_SIZE * 2] = { 0 };
            ExpectIntEQ(wc_AesSivEncrypt(key48, sizeof(key48), assoc,
                sizeof(assoc), NULL, 0, plain, sizeof(plain), siv, cipher),
                0);
        }
#endif
#ifdef WOLFSSL_AES_256
        {
            byte key64[AES_256_KEY_SIZE * 2] = { 0 };
            ExpectIntEQ(wc_AesSivEncrypt(key64, sizeof(key64), assoc,
                sizeof(assoc), NULL, 0, plain, sizeof(plain), siv, cipher),
                0);
        }
#endif
    }

    /* ---- AesSivCipher(): enc == 0 branch / ConstantCompare tamper check
     * ---- */
    ExpectIntEQ(wc_AesSivEncrypt(key32, sizeof(key32), assoc, sizeof(assoc),
        nonce, sizeof(nonce), plain, sizeof(plain), siv, cipher), 0);
    /* enc == 0 true, ConstantCompare matches -> success. */
    ExpectIntEQ(wc_AesSivDecrypt(key32, sizeof(key32), assoc, sizeof(assoc),
        nonce, sizeof(nonce), cipher, sizeof(cipher), siv, decoded), 0);
    ExpectBufEQ(decoded, plain, sizeof(plain));
    /* Tampered SIV -> ConstantCompare mismatch -> AES_SIV_AUTH_E. */
    {
        byte badSiv[WC_AES_BLOCK_SIZE];
        XMEMCPY(badSiv, siv, sizeof(badSiv));
        badSiv[0] ^= 0x01;
        ExpectIntEQ(wc_AesSivDecrypt(key32, sizeof(key32), assoc,
            sizeof(assoc), nonce, sizeof(nonce), cipher, sizeof(cipher),
            badSiv, decoded), WC_NO_ERR_TRACE(AES_SIV_AUTH_E));
    }

    /* ---- AesSivCipher(): "ret == 0 && enc == 0" (~18105) cond "ret == 0"
     * independence. wc_AesSivDecrypt() only NULL-checks key/siv/out up
     * front, so in == NULL with inSz > 0 reaches the internal
     * wc_AesCtrEncrypt(aes, out, data, dataSz) call with data == NULL,
     * dataSz > 0, which fails with BAD_FUNC_ARG *before* the "enc == 0"
     * re-verification gate - independently driving that gate's "ret == 0"
     * to false (paired against the successful decrypt above, where "ret ==
     * 0" is true at the same checkpoint). ---- */
    ExpectIntEQ(wc_AesSivDecrypt(key32, sizeof(key32), assoc, sizeof(assoc),
        nonce, sizeof(nonce), NULL, sizeof(cipher), siv, decoded),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* ---- S2V(): numAssoc > 126 || (nonceSz > 0 && numAssoc > 125),
     * reached through wc_AesSivEncrypt_ex(). ---- */
    {
        AesSivAssoc many[127];
        int i;
        byte tinyAssoc = 0x42;
        byte sivMany[WC_AES_BLOCK_SIZE];

        for (i = 0; i < 127; i++) {
            many[i].assoc = &tinyAssoc;
            many[i].assocSz = 1;
        }

        /* cond numAssoc > 126 (nonceSz == 0 fixed) -> true. */
        ExpectIntEQ(wc_AesSivEncrypt_ex(key32, sizeof(key32), many, 127,
            NULL, 0, plain, sizeof(plain), sivMany, cipher),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* numAssoc == 126, nonceSz == 0 -> both OR terms false (valid). */
        ExpectIntEQ(wc_AesSivEncrypt_ex(key32, sizeof(key32), many, 126,
            NULL, 0, plain, sizeof(plain), sivMany, cipher), 0);
        /* cond nonceSz > 0 && numAssoc > 125, with numAssoc == 126 ->
         * true. */
        ExpectIntEQ(wc_AesSivEncrypt_ex(key32, sizeof(key32), many, 126,
            nonce, sizeof(nonce), plain, sizeof(plain), sivMany, cipher),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* numAssoc == 125, nonceSz > 0 -> numAssoc > 125 false (valid). */
        ExpectIntEQ(wc_AesSivEncrypt_ex(key32, sizeof(key32), many, 125,
            nonce, sizeof(nonce), plain, sizeof(plain), sivMany, cipher),
            0);

        /* ---- AesSivCipher(): "ret == 0 && ConstantCompare(...) != 0"
         * (~18112) cond "ret == 0" independence. Force S2V() to fail via
         * its own numAssoc > 126 check *inside* the enc == 0 branch by
         * calling wc_AesSivDecrypt_ex() with 127 associated-data entries
         * and dataSz == 0 (so no CTR step runs first) - "ret == 0" is
         * false by the time the ConstantCompare() check is reached (paired
         * against the successful-decrypt and tampered-SIV rows above,
         * where "ret == 0" is true at the same checkpoint). ---- */
        ExpectIntEQ(wc_AesSivDecrypt_ex(key32, sizeof(key32), many, 127,
            NULL, 0, NULL, 0, sivMany, decoded),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    /* ---- S2V(): "(ret == 0) && (nonceSz > 0)" nonce-AD step (~17967)
     * cond "ret == 0" independence. An AesSivAssoc entry with .assoc ==
     * NULL and .assocSz > 0 makes the inner wc_AesCmacGenerate() call in
     * S2V()'s AD loop reject the NULL/non-zero-size input, breaking out of
     * the loop with ret != 0 before the nonce-AD check is reached (paired
     * against the nonceSz > 0 encrypt calls above, where "ret == 0" is
     * true at the same checkpoint). ---- */
    {
        AesSivAssoc badAssoc;
        byte sivBad[WC_AES_BLOCK_SIZE];

        badAssoc.assoc = NULL;
        badAssoc.assocSz = sizeof(assoc);
        ExpectIntEQ(wc_AesSivEncrypt_ex(key32, sizeof(key32), &badAssoc, 1,
            nonce, sizeof(nonce), plain, sizeof(plain), sivBad, cipher),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }
    return EXPECT_RESULT();
}
#endif /* WOLFSSL_AES_SIV && WOLFSSL_AES_128 */

/*----------------------------------------------------------------------------*
 | AES Key Wrap with Padding (RFC 5649) Test
 *----------------------------------------------------------------------------*/

#if defined(HAVE_AES_KEYWRAP) && defined(WOLFSSL_AES_KEYWRAP_PADDING)

/* Test wc_AesKeyWrap_Pad / wc_AesKeyUnWrap_Pad (RFC 5649).  KAT vectors: RFC
 * 5649 s6 for 192-bit, OpenSSL aes-wrap-pad for 128/256 (cross-checked). */
int test_wc_AesKeyWrap_Pad(void)
{
    EXPECT_DECLS;

    /* shared plaintexts */
    const byte data20[] = { /* 20 octets -> 32-byte wrap (3394 loop path) */
        0xc3, 0x7b, 0x7e, 0x64, 0x92, 0x58, 0x43, 0x40,
        0xbe, 0xd1, 0x22, 0x07, 0x80, 0x89, 0x41, 0x15,
        0x50, 0x68, 0xf7, 0x38
    };
    const byte data7[] = {  /* 7 octets -> 16-byte wrap (single-block ECB) */
        0x46, 0x6f, 0x72, 0x50, 0x61, 0x73, 0x69
    };

#ifdef WOLFSSL_AES_128
    const byte kek128[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    const byte verify128_20[] = {
        0xe1, 0xf7, 0x17, 0x6e, 0xcb, 0xd7, 0x5d, 0x42,
        0xe8, 0x2b, 0x24, 0xf9, 0x89, 0xa2, 0x81, 0x6c,
        0x20, 0x9c, 0x6e, 0xf2, 0xd1, 0xaa, 0x94, 0xd2,
        0xa3, 0xe6, 0x02, 0x84, 0x90, 0x0d, 0x03, 0xa2
    };
    const byte verify128_7[] = {
        0xbe, 0x80, 0x53, 0x5e, 0x12, 0xe9, 0x39, 0x4c,
        0x8f, 0x8d, 0xf2, 0x6b, 0xd9, 0x52, 0x8a, 0x35
    };
#endif
#ifdef WOLFSSL_AES_192
    const byte kek192[] = {
        0x58, 0x40, 0xdf, 0x6e, 0x29, 0xb0, 0x2a, 0xf1,
        0xab, 0x49, 0x3b, 0x70, 0x5b, 0xf1, 0x6e, 0xa1,
        0xae, 0x83, 0x38, 0xf4, 0xdc, 0xc1, 0x76, 0xa8
    };
    const byte verify192_20[] = {
        0x13, 0x8b, 0xde, 0xaa, 0x9b, 0x8f, 0xa7, 0xfc,
        0x61, 0xf9, 0x77, 0x42, 0xe7, 0x22, 0x48, 0xee,
        0x5a, 0xe6, 0xae, 0x53, 0x60, 0xd1, 0xae, 0x6a,
        0x5f, 0x54, 0xf3, 0x73, 0xfa, 0x54, 0x3b, 0x6a
    };
    const byte verify192_7[] = {
        0xaf, 0xbe, 0xb0, 0xf0, 0x7d, 0xfb, 0xf5, 0x41,
        0x92, 0x00, 0xf2, 0xcc, 0xb5, 0x0b, 0xb2, 0x4f
    };
#endif
#ifdef WOLFSSL_AES_256
    const byte kek256[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    const byte verify256_20[] = {
        0x29, 0xb7, 0xfa, 0x19, 0x1c, 0x21, 0x65, 0x68,
        0x43, 0x74, 0xee, 0xe9, 0xf7, 0x45, 0x95, 0xe2,
        0xa4, 0x2b, 0xac, 0xe7, 0x5c, 0x42, 0x5b, 0x30,
        0x53, 0xef, 0xa2, 0x6f, 0xfe, 0x1b, 0xb3, 0x2f
    };
    const byte verify256_7[] = {
        0x44, 0x3b, 0x17, 0x83, 0x7b, 0xb3, 0x93, 0x48,
        0x61, 0x0d, 0x19, 0x20, 0x2d, 0xf8, 0xa1, 0xf9
    };
#endif

    struct kwpKat {
        const byte* kek;
        word32      kekSz;
        const byte* in;
        word32      inSz;
        const byte* exp;
        word32      expSz;
    };
    const struct kwpKat kats[] = {
    #ifdef WOLFSSL_AES_128
        {kek128, (word32)sizeof(kek128), data20, (word32)sizeof(data20),
         verify128_20, (word32)sizeof(verify128_20)},
        {kek128, (word32)sizeof(kek128), data7,  (word32)sizeof(data7),
         verify128_7,  (word32)sizeof(verify128_7)},
    #endif
    #ifdef WOLFSSL_AES_192
        {kek192, (word32)sizeof(kek192), data20, (word32)sizeof(data20),
         verify192_20, (word32)sizeof(verify192_20)},
        {kek192, (word32)sizeof(kek192), data7,  (word32)sizeof(data7),
         verify192_7,  (word32)sizeof(verify192_7)},
    #endif
    #ifdef WOLFSSL_AES_256
        {kek256, (word32)sizeof(kek256), data20, (word32)sizeof(data20),
         verify256_20, (word32)sizeof(verify256_20)},
        {kek256, (word32)sizeof(kek256), data7,  (word32)sizeof(data7),
         verify256_7,  (word32)sizeof(verify256_7)},
    #endif
    };
    word32 katCnt = (word32)(sizeof(kats) / sizeof(kats[0]));
    word32 i;
    byte   out[40];
    byte   plain[32];

    /* --- Known-answer + roundtrip for every KEK size and both paths --- */
    for (i = 0; i < katCnt; i++) {
        XMEMSET(out,   0, sizeof(out));
        XMEMSET(plain, 0, sizeof(plain));

        /* wrap matches the published / cross-checked vector */
        ExpectIntEQ(wc_AesKeyWrap_Pad(kats[i].kek, kats[i].kekSz,
                                      kats[i].in, kats[i].inSz,
                                      out, sizeof(out), NULL),
                    (int)kats[i].expSz);
        ExpectBufEQ(out, kats[i].exp, kats[i].expSz);

        /* unwrap recovers the original plaintext and length */
        ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[i].kek, kats[i].kekSz,
                                        out, kats[i].expSz,
                                        plain, sizeof(plain), NULL),
                    (int)kats[i].inSz);
        ExpectBufEQ(plain, kats[i].in, kats[i].inSz);
    }

    /* Everything below indexes kats[0]; when no AES key size is enabled kats[]
     * is empty (katCnt == 0), so skip it to keep the accesses in-bounds. */
    if (katCnt == 0)
        return EXPECT_RESULT();

    /* --- Negative: a corrupted wrap must fail the integrity check --- */
    XMEMSET(out, 0, sizeof(out));
    ExpectIntGE(wc_AesKeyWrap_Pad(kats[0].kek, kats[0].kekSz,
                                  kats[0].in, kats[0].inSz,
                                  out, sizeof(out), NULL), 0);
    out[0] ^= 0x01;
    ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[0].kek, kats[0].kekSz,
                                    out, kats[0].expSz,
                                    plain, sizeof(plain), NULL),
                WC_NO_ERR_TRACE(BAD_KEYWRAP_IV_E));

    /* --- Bad args: wrap --- */
    ExpectIntEQ(wc_AesKeyWrap_Pad(NULL, kats[0].kekSz, data7, sizeof(data7),
                                  out, sizeof(out), NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesKeyWrap_Pad(kats[0].kek, kats[0].kekSz, NULL,
                                  sizeof(data7), out, sizeof(out), NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesKeyWrap_Pad(kats[0].kek, kats[0].kekSz, data7, 0,
                                  out, sizeof(out), NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesKeyWrap_Pad(kats[0].kek, kats[0].kekSz, data7,
                                  sizeof(data7), NULL, sizeof(out), NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* 7 octets need 16 output bytes; an 8-byte buffer is too small */
    ExpectIntEQ(wc_AesKeyWrap_Pad(kats[0].kek, kats[0].kekSz, data7,
                                  sizeof(data7), out, 8, NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* an inSz that would overflow ceil(inSz/8)+1 blocks is rejected up front
     * (returns before reading 'in', so the short buffer is never accessed) */
    ExpectIntEQ(wc_AesKeyWrap_Pad(kats[0].kek, kats[0].kekSz, data7,
                                  0xFFFFFFF1U, out, sizeof(out), NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* --- Bad args: unwrap --- */
    ExpectIntEQ(wc_AesKeyUnWrap_Pad(NULL, kats[0].kekSz, out, 16,
                                    plain, sizeof(plain), NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[0].kek, kats[0].kekSz, NULL, 16,
                                    plain, sizeof(plain), NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[0].kek, kats[0].kekSz, out, 16,
                                    NULL, sizeof(plain), NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* input must be at least two 64-bit blocks and a multiple of 8 */
    ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[0].kek, kats[0].kekSz, out, 8,
                                    plain, sizeof(plain), NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[0].kek, kats[0].kekSz, out, 17,
                                    plain, sizeof(plain), NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* output buffer smaller than the recovered padded plaintext */
    ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[0].kek, kats[0].kekSz, out, 16,
                                    plain, 4, NULL),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* --- IV override: a custom 4-byte AIV high-half constant --- */
    {
        const byte altIv[4] = { 0x12, 0x34, 0x56, 0x78 };
        int sz;

        /* single-block (ECB) path */
        XMEMSET(out,   0, sizeof(out));
        XMEMSET(plain, 0, sizeof(plain));
        sz = wc_AesKeyWrap_Pad(kats[0].kek, kats[0].kekSz, data7, sizeof(data7),
                               out, sizeof(out), altIv);
        ExpectIntGE(sz, 0);
        ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[0].kek, kats[0].kekSz,
                        out, (word32)sz, plain, sizeof(plain), altIv),
                    (int)sizeof(data7));
        ExpectBufEQ(plain, data7, sizeof(data7));
        /* same blob must be rejected when unwrapped under the default AIV */
        ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[0].kek, kats[0].kekSz, out,
                                        (word32)sz, plain, sizeof(plain), NULL),
                    WC_NO_ERR_TRACE(BAD_KEYWRAP_IV_E));

        /* multi-block (RFC 3394 loop) path */
        XMEMSET(out,   0, sizeof(out));
        XMEMSET(plain, 0, sizeof(plain));
        sz = wc_AesKeyWrap_Pad(kats[0].kek, kats[0].kekSz, data20,
                               sizeof(data20), out, sizeof(out), altIv);
        ExpectIntGE(sz, 0);
        ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[0].kek, kats[0].kekSz,
                        out, (word32)sz, plain, sizeof(plain), altIv),
                    (int)sizeof(data20));
        ExpectBufEQ(plain, data20, sizeof(data20));
    }

    /* --- Invalid KEK size exercises the SetKey-failure path in wrappers --- */
    {
        byte badKey[32];
        XMEMSET(badKey, 0x0c, sizeof(badKey));
        /* 20 octets is not a valid AES key size */
        ExpectIntEQ(wc_AesKeyWrap_Pad(badKey, 20, data7, sizeof(data7),
                                      out, sizeof(out), NULL),
                    WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_AesKeyUnWrap_Pad(badKey, 20, out, 16,
                                        plain, sizeof(plain), NULL),
                    WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    /* Forge ciphertexts to drive unwrap checks 2 and 3: a decrypted block is
     * AIV(8)|P(8), so ECB-encrypting a chosen block fixes what unwrap sees. */
    {
        Aes  faes;
        byte forgeBlk[WC_AES_BLOCK_SIZE];
        byte forged[WC_AES_BLOCK_SIZE];

        XMEMSET(&faes, 0, sizeof(faes));

        /* check 2: correct AIV constant but MLI = 0 (fails 8*(n-1) < MLI) */
        XMEMSET(forgeBlk, 0, sizeof(forgeBlk));
        forgeBlk[0] = 0xa6; forgeBlk[1] = 0x59; forgeBlk[2] = 0x59;
        forgeBlk[3] = 0xa6;
        /* MLI bytes [4..7] remain 0 */
        forgeBlk[8] = 0x11; /* arbitrary recovered plaintext octet */
        ExpectIntEQ(wc_AesInit(&faes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&faes, kats[0].kek, kats[0].kekSz, NULL,
                                 AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesEncryptDirect(&faes, forged, forgeBlk), 0);
        wc_AesFree(&faes);
        ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[0].kek, kats[0].kekSz, forged, 16,
                                        plain, sizeof(plain), NULL),
                    WC_NO_ERR_TRACE(BAD_KEYWRAP_IV_E));

        /* check 3: correct AIV constant, MLI = 1, but a nonzero pad octet */
        XMEMSET(forgeBlk, 0, sizeof(forgeBlk));
        forgeBlk[0] = 0xa6; forgeBlk[1] = 0x59; forgeBlk[2] = 0x59;
        forgeBlk[3] = 0xa6;
        forgeBlk[7] = 0x01; /* MLI = 1 */
        forgeBlk[8] = 0x41; /* the one real octet... */
        forgeBlk[9] = 0xff; /* ...followed by a nonzero pad octet -> rejected */
        ExpectIntEQ(wc_AesInit(&faes, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&faes, kats[0].kek, kats[0].kekSz, NULL,
                                 AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesEncryptDirect(&faes, forged, forgeBlk), 0);
        wc_AesFree(&faes);
        ExpectIntEQ(wc_AesKeyUnWrap_Pad(kats[0].kek, kats[0].kekSz, forged, 16,
                                        plain, sizeof(plain), NULL),
                    WC_NO_ERR_TRACE(BAD_KEYWRAP_IV_E));
    }

#if defined(WOLFSSL_AES_128) || defined(WOLFSSL_AES_192) || \
    defined(WOLFSSL_AES_256)
    /* Extended coverage per key size: pyca/cryptography boundary-size KATs
     * (reproduce RFC 5649 s6), exhaustive round-trip 1..64, and in-place. */
    {
#ifdef WOLFSSL_AES_128
        static const byte k128_1[]  = {
            0xdc, 0x0c, 0xed, 0x32, 0x50, 0xa4, 0x92, 0x77, 0x59, 0xb4, 0xe9, 0x28,
            0x73, 0x2e, 0x16, 0x8a };
        static const byte k128_8[]  = {
            0x23, 0xe1, 0xcd, 0x73, 0x92, 0xf0, 0xcc, 0x69, 0xdc, 0x20, 0xdf, 0x56,
            0x48, 0x9f, 0xfd, 0xd7 };
        static const byte k128_9[]  = {
            0xe6, 0xe7, 0x6a, 0xfc, 0xf1, 0xf7, 0x1f, 0x43, 0x63, 0x4b, 0x96, 0x91,
            0x9c, 0x1e, 0x36, 0xa9, 0x5b, 0xf7, 0xb0, 0x26, 0x0f, 0x51, 0x9b, 0x4b };
        static const byte k128_16[] = {
            0xa7, 0x41, 0x46, 0x28, 0x3b, 0x00, 0x85, 0x06, 0x23, 0xd3, 0x02, 0xf4,
            0x57, 0xb1, 0x8c, 0x96, 0xac, 0xe5, 0xb5, 0xd3, 0x64, 0x7c, 0xc2, 0xf1 };
        static const byte k128_17[] = {
            0x8d, 0x69, 0xe5, 0xc5, 0x01, 0x98, 0x70, 0xd3, 0x50, 0x37, 0x3a, 0x00,
            0xa8, 0xe3, 0xa5, 0x32, 0xdf, 0xce, 0x76, 0x8a, 0x6b, 0x79, 0xef, 0x2c,
            0x34, 0xcf, 0xed, 0x5c, 0xb4, 0x09, 0xff, 0xf4 };
        static const byte k128_31[] = {
            0x50, 0x3e, 0xc4, 0xff, 0x2e, 0xd3, 0x01, 0x14, 0xfa, 0x5a, 0x02, 0x47,
            0x9f, 0x20, 0x4c, 0xb1, 0xd8, 0xcb, 0xa2, 0xa3, 0xa3, 0x7d, 0x7b, 0xa5,
            0x60, 0x77, 0x01, 0x46, 0xd6, 0x03, 0x93, 0xe0, 0xf0, 0x01, 0xf7, 0x88,
            0xb0, 0x4b, 0xc6, 0xb2 };
#endif
#ifdef WOLFSSL_AES_192
        static const byte k192_1[]  = {
            0x95, 0xf7, 0xba, 0x0a, 0x72, 0x6e, 0xed, 0x9a, 0x90, 0xa9, 0x90, 0x00,
            0x94, 0xc5, 0xd9, 0x2d };
        static const byte k192_8[]  = {
            0xaa, 0x6f, 0x7d, 0x3b, 0xab, 0x34, 0x91, 0xcc, 0xd9, 0x52, 0xc9, 0x86,
            0x64, 0x42, 0x8c, 0x40 };
        static const byte k192_9[]  = {
            0x52, 0xa0, 0xf3, 0xda, 0x5a, 0x48, 0xaf, 0xe9, 0xac, 0x1e, 0x8f, 0x96,
            0x84, 0x25, 0x93, 0x8e, 0xd5, 0x35, 0xaa, 0xe9, 0xbc, 0xe1, 0x0b, 0x52 };
        static const byte k192_16[] = {
            0xe8, 0xba, 0xab, 0xb4, 0xa1, 0xf3, 0x57, 0x6e, 0x72, 0xe4, 0x71, 0xca,
            0x51, 0x2b, 0x5b, 0x64, 0xfb, 0x25, 0x25, 0x97, 0xfc, 0x80, 0x75, 0xe3 };
        static const byte k192_17[] = {
            0xaf, 0x1e, 0xc0, 0xdf, 0x04, 0xef, 0xde, 0xb6, 0x0d, 0xa4, 0xdf, 0xf5,
            0x89, 0x84, 0x14, 0x91, 0x11, 0xdf, 0xda, 0x2d, 0xef, 0xc1, 0x30, 0x6e,
            0x54, 0x46, 0x2e, 0xc3, 0xac, 0x57, 0xf7, 0x8a };
        static const byte k192_31[] = {
            0x1d, 0x59, 0x4c, 0x1a, 0x06, 0x03, 0x33, 0x60, 0x03, 0x12, 0x1e, 0x69,
            0x81, 0xd8, 0xbe, 0xc6, 0x0a, 0xef, 0x71, 0x7f, 0x62, 0x1e, 0x95, 0xb1,
            0xfb, 0x29, 0x96, 0x61, 0x39, 0x78, 0xbb, 0x5f, 0x52, 0xee, 0xc6, 0xda,
            0xed, 0xd8, 0x48, 0x97 };
#endif
#ifdef WOLFSSL_AES_256
        static const byte k256_1[]  = {
            0xcc, 0xc4, 0x9f, 0xbf, 0x20, 0xf2, 0xac, 0xe7, 0xeb, 0x31, 0xa8, 0xdd,
            0xe2, 0x26, 0x50, 0x6a };
        static const byte k256_8[]  = {
            0xea, 0x91, 0xdd, 0x60, 0xe5, 0x9b, 0xd6, 0x8b, 0xad, 0x0d, 0x6e, 0x25,
            0x4b, 0x5e, 0x1c, 0x39 };
        static const byte k256_9[]  = {
            0xc9, 0x72, 0x2a, 0x95, 0x51, 0xdf, 0xa2, 0x83, 0x2a, 0xa1, 0xca, 0xe4,
            0x87, 0x82, 0x1e, 0x06, 0x99, 0x12, 0x94, 0xae, 0xbc, 0xe0, 0x98, 0x48 };
        static const byte k256_16[] = {
            0xb3, 0x33, 0x58, 0x13, 0x95, 0xce, 0xdf, 0x83, 0x56, 0xdc, 0x35, 0x6c,
            0x1c, 0xc7, 0x9e, 0x9a, 0x88, 0x5c, 0xb4, 0x98, 0x8e, 0xd6, 0x29, 0xb8 };
        static const byte k256_17[] = {
            0x18, 0x58, 0x36, 0x63, 0x5d, 0xea, 0xaf, 0x4d, 0xa8, 0x27, 0x0c, 0x04,
            0x89, 0x09, 0xae, 0xbf, 0xe9, 0x21, 0x11, 0x66, 0xca, 0x2f, 0xdb, 0x34,
            0xa0, 0x93, 0x69, 0xfe, 0x9b, 0xb8, 0x6b, 0x04 };
        static const byte k256_31[] = {
            0x16, 0x44, 0xf1, 0x8b, 0x57, 0xc7, 0xb3, 0xf1, 0x85, 0x51, 0xbe, 0x73,
            0xff, 0xd0, 0x9c, 0xa7, 0x42, 0xf7, 0xf1, 0x56, 0x26, 0x1d, 0x58, 0x95,
            0xaa, 0xc0, 0x97, 0xc4, 0xb6, 0x4e, 0x02, 0x80, 0xfc, 0x80, 0xbd, 0xac,
            0x45, 0x2c, 0x90, 0x10 };
#endif
        static const word32 bsz[] = {  1,  8,  9, 16, 17, 31 };
        static const word32 bes[] = { 16, 16, 24, 24, 32, 40 };
        const struct { const byte* kek; word32 kekSz; const byte* exp[6]; } ek[] = {
#ifdef WOLFSSL_AES_128
            { kek128, (word32)sizeof(kek128),
              { k128_1, k128_8, k128_9, k128_16, k128_17, k128_31 } },
#endif
#ifdef WOLFSSL_AES_192
            { kek192, (word32)sizeof(kek192),
              { k192_1, k192_8, k192_9, k192_16, k192_17, k192_31 } },
#endif
#ifdef WOLFSSL_AES_256
            { kek256, (word32)sizeof(kek256),
              { k256_1, k256_8, k256_9, k256_16, k256_17, k256_31 } },
#endif
        };
        byte   ewrap[80];
        byte   eback[80];
        byte   rpt[64];
        word32 ki, bi, s, t;

        for (t = 0; t < (word32)sizeof(rpt); t++)
            rpt[t] = (byte)(0xA0 + t);

        for (ki = 0; ki < (word32)(sizeof(ek) / sizeof(ek[0])); ki++) {
            /* boundary-size known-answer + round-trip */
            for (bi = 0; bi < (word32)(sizeof(bsz) / sizeof(bsz[0])); bi++) {
                XMEMSET(ewrap, 0, sizeof(ewrap));
                XMEMSET(eback, 0, sizeof(eback));
                ExpectIntEQ(wc_AesKeyWrap_Pad(ek[ki].kek, ek[ki].kekSz,
                                rpt, bsz[bi], ewrap, sizeof(ewrap), NULL),
                            (int)bes[bi]);
                ExpectBufEQ(ewrap, ek[ki].exp[bi], bes[bi]);
                ExpectIntEQ(wc_AesKeyUnWrap_Pad(ek[ki].kek, ek[ki].kekSz,
                                ewrap, bes[bi], eback, sizeof(eback), NULL),
                            (int)bsz[bi]);
                ExpectBufEQ(eback, rpt, bsz[bi]);
            }

            /* exhaustive round-trip for every input size 1..64 */
            for (s = 1; s <= (word32)sizeof(rpt); s++) {
                int    w;
                word32 expW = ((s + 7u) / 8u) * 8u + 8u;

                XMEMSET(ewrap, 0, sizeof(ewrap));
                XMEMSET(eback, 0, sizeof(eback));
                w = wc_AesKeyWrap_Pad(ek[ki].kek, ek[ki].kekSz,
                                      rpt, s, ewrap, sizeof(ewrap), NULL);
                ExpectIntEQ(w, (int)expW);
                ExpectIntEQ(wc_AesKeyUnWrap_Pad(ek[ki].kek, ek[ki].kekSz,
                                ewrap, (word32)w, eback, sizeof(eback), NULL),
                            (int)s);
                ExpectBufEQ(eback, rpt, s);
            }

            /* in-place (in == out aliasing must be supported) */
            {
                byte buf[80];
                int  w;

                XMEMSET(buf, 0, sizeof(buf));
                XMEMCPY(buf, data20, sizeof(data20));
                w = wc_AesKeyWrap_Pad(ek[ki].kek, ek[ki].kekSz, buf,
                                      (word32)sizeof(data20), buf,
                                      sizeof(buf), NULL);
                ExpectIntGE(w, 0);
                ExpectIntEQ(wc_AesKeyUnWrap_Pad(ek[ki].kek, ek[ki].kekSz, buf,
                                (word32)w, buf, sizeof(buf), NULL),
                            (int)sizeof(data20));
                ExpectBufEQ(buf, data20, sizeof(data20));
            }
        }
    }
#endif /* WOLFSSL_AES_128 || WOLFSSL_AES_192 || WOLFSSL_AES_256 */

    return EXPECT_RESULT();
} /* END test_wc_AesKeyWrap_Pad */

#endif /* HAVE_AES_KEYWRAP && WOLFSSL_AES_KEYWRAP_PADDING */

/*----------------------------------------------------------------------------*
 | AES-SIV Test
 *----------------------------------------------------------------------------*/

#if defined(WOLFSSL_AES_SIV) && defined(WOLFSSL_AES_128)

/*
 * Testing wc_AesSivEncrypt, wc_AesSivDecrypt,
 *         wc_AesSivEncrypt_ex, wc_AesSivDecrypt_ex.
 * Uses RFC 5297 Example A.1 (single assoc) and A.2 (two assocs).
 */
int test_wc_AesSivEncryptDecrypt(void)
{
    EXPECT_DECLS;

    /* RFC 5297 Example A.1: single associated data buffer */
    const byte key_a1[] = {
        0xff,0xfe,0xfd,0xfc,0xfb,0xfa,0xf9,0xf8,
        0xf7,0xf6,0xf5,0xf4,0xf3,0xf2,0xf1,0xf0,
        0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,
        0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff
    };
    const byte assoc_a1[] = {
        0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,
        0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27
    };
    const byte pt_a1[] = {
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,
        0x99,0xaa,0xbb,0xcc,0xdd,0xee
    };
    const byte siv_a1[] = {
        0x85,0x63,0x2d,0x07,0xc6,0xe8,0xf3,0x7f,
        0x95,0x0a,0xcd,0x32,0x0a,0x2e,0xcc,0x93
    };
    const byte ct_a1[] = {
        0x40,0xc0,0x2b,0x96,0x90,0xc4,0xdc,0x04,
        0xda,0xef,0x7f,0x6a,0xfe,0x5c
    };

    /* RFC 5297 Example A.2: two associated data buffers, no nonce */
    const byte key_a2[] = {
        0x7f,0x7e,0x7d,0x7c,0x7b,0x7a,0x79,0x78,
        0x77,0x76,0x75,0x74,0x73,0x72,0x71,0x70,
        0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,
        0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f
    };
    const byte assoc2_1_a2[] = {
        0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
        0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,
        0xde,0xad,0xda,0xda,0xde,0xad,0xda,0xda,
        0xff,0xee,0xdd,0xcc,0xbb,0xaa,0x99,0x88,
        0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x00
    };
    const byte assoc2_2_a2[] = {
        0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x80,
        0x90,0xa0
    };
    const byte nonce_a2[] = {
        0x09,0xf9,0x11,0x02,0x9d,0x74,0xe3,0x5b,
        0xd8,0x41,0x56,0xc5,0x63,0x56,0x88,0xc0
    };
    const byte pt_a2[] = {
        0x74,0x68,0x69,0x73,0x20,0x69,0x73,0x20,
        0x73,0x6f,0x6d,0x65,0x20,0x70,0x6c,0x61,
        0x69,0x6e,0x74,0x65,0x78,0x74,0x20,0x74,
        0x6f,0x20,0x65,0x6e,0x63,0x72,0x79,0x70,
        0x74,0x20,0x75,0x73,0x69,0x6e,0x67,0x20,
        0x53,0x49,0x56,0x2d,0x41,0x45,0x53
    };
    const byte siv_a2[] = {
        0x7b,0xdb,0x6e,0x3b,0x43,0x26,0x67,0xeb,
        0x06,0xf4,0xd1,0x4b,0xff,0x2f,0xbd,0x0f
    };
    const byte ct_a2[] = {
        0xcb,0x90,0x0f,0x2f,0xdd,0xbe,0x40,0x43,
        0x26,0x60,0x19,0x65,0xc8,0x89,0xbf,0x17,
        0xdb,0xa7,0x7c,0xeb,0x09,0x4f,0xa6,0x63,
        0xb7,0xa3,0xf7,0x48,0xba,0x8a,0xf8,0x29,
        0xea,0x64,0xad,0x54,0x4a,0x27,0x2e,0x9c,
        0x48,0x5b,0x62,0xa3,0xfd,0x5c,0x0d
    };

    byte siv[WC_AES_BLOCK_SIZE];
    byte ct[sizeof(pt_a2)];   /* large enough for both tests */
    byte pt[sizeof(pt_a2)];

    /* --- A.1: wc_AesSivEncrypt (single assoc, no nonce) --- */
    XMEMSET(siv, 0, sizeof(siv));
    XMEMSET(ct, 0, sizeof(ct));
    ExpectIntEQ(wc_AesSivEncrypt(key_a1, sizeof(key_a1),
                                 assoc_a1, sizeof(assoc_a1),
                                 NULL, 0,
                                 pt_a1, sizeof(pt_a1),
                                 siv, ct), 0);
    ExpectBufEQ(siv, siv_a1, sizeof(siv_a1));
    ExpectBufEQ(ct, ct_a1, sizeof(ct_a1));

    /* --- A.1: wc_AesSivDecrypt --- */
    XMEMSET(pt, 0, sizeof(pt));
    XMEMCPY(siv, siv_a1, sizeof(siv_a1));
    ExpectIntEQ(wc_AesSivDecrypt(key_a1, sizeof(key_a1),
                                 assoc_a1, sizeof(assoc_a1),
                                 NULL, 0,
                                 ct_a1, sizeof(ct_a1),
                                 siv, pt), 0);
    ExpectBufEQ(pt, pt_a1, sizeof(pt_a1));

    /* Corrupt SIV: decrypt must fail */
    siv[0] ^= 0xff;
    ExpectIntNE(wc_AesSivDecrypt(key_a1, sizeof(key_a1),
                                 assoc_a1, sizeof(assoc_a1),
                                 NULL, 0,
                                 ct_a1, sizeof(ct_a1),
                                 siv, pt), 0);

    /* --- A.2: wc_AesSivEncrypt_ex (two assocs + nonce) --- */
    {
        const AesSivAssoc assocs[2] = {
            { assoc2_1_a2, sizeof(assoc2_1_a2) },
            { assoc2_2_a2, sizeof(assoc2_2_a2) }
        };
        XMEMSET(siv, 0, sizeof(siv));
        XMEMSET(ct, 0, sizeof(ct));
        ExpectIntEQ(wc_AesSivEncrypt_ex(key_a2, sizeof(key_a2),
                                        assocs, 2,
                                        nonce_a2, sizeof(nonce_a2),
                                        pt_a2, sizeof(pt_a2),
                                        siv, ct), 0);
        ExpectBufEQ(siv, siv_a2, sizeof(siv_a2));
        ExpectBufEQ(ct, ct_a2, sizeof(ct_a2));

        /* wc_AesSivDecrypt_ex */
        XMEMSET(pt, 0, sizeof(pt));
        XMEMCPY(siv, siv_a2, sizeof(siv_a2));
        ExpectIntEQ(wc_AesSivDecrypt_ex(key_a2, sizeof(key_a2),
                                        assocs, 2,
                                        nonce_a2, sizeof(nonce_a2),
                                        ct_a2, sizeof(ct_a2),
                                        siv, pt), 0);
        ExpectBufEQ(pt, pt_a2, sizeof(pt_a2));
    }

    /* --- Bad args: wc_AesSivEncrypt --- */
    ExpectIntNE(wc_AesSivEncrypt(NULL, sizeof(key_a1),
                                 assoc_a1, sizeof(assoc_a1),
                                 NULL, 0, pt_a1, sizeof(pt_a1), siv, ct), 0);
    ExpectIntNE(wc_AesSivEncrypt(key_a1, 0,
                                 assoc_a1, sizeof(assoc_a1),
                                 NULL, 0, pt_a1, sizeof(pt_a1), siv, ct), 0);
    ExpectIntNE(wc_AesSivEncrypt(key_a1, sizeof(key_a1),
                                 assoc_a1, sizeof(assoc_a1),
                                 NULL, 0, pt_a1, sizeof(pt_a1), NULL, ct), 0);
    ExpectIntNE(wc_AesSivEncrypt(key_a1, sizeof(key_a1),
                                 assoc_a1, sizeof(assoc_a1),
                                 NULL, 0, pt_a1, sizeof(pt_a1), siv, NULL), 0);

    /* --- Bad args: wc_AesSivDecrypt --- */
    XMEMCPY(siv, siv_a1, sizeof(siv_a1));
    ExpectIntNE(wc_AesSivDecrypt(NULL, sizeof(key_a1),
                                 assoc_a1, sizeof(assoc_a1),
                                 NULL, 0, ct_a1, sizeof(ct_a1), siv, pt), 0);
    ExpectIntNE(wc_AesSivDecrypt(key_a1, 0,
                                 assoc_a1, sizeof(assoc_a1),
                                 NULL, 0, ct_a1, sizeof(ct_a1), siv, pt), 0);
    ExpectIntNE(wc_AesSivDecrypt(key_a1, sizeof(key_a1),
                                 assoc_a1, sizeof(assoc_a1),
                                 NULL, 0, ct_a1, sizeof(ct_a1), NULL, pt), 0);
    ExpectIntNE(wc_AesSivDecrypt(key_a1, sizeof(key_a1),
                                 assoc_a1, sizeof(assoc_a1),
                                 NULL, 0, ct_a1, sizeof(ct_a1), siv, NULL), 0);

    return EXPECT_RESULT();
} /* END test_wc_AesSivEncryptDecrypt */

#endif /* WOLFSSL_AES_SIV && WOLFSSL_AES_128 */

/*----------------------------------------------------------------------------*
 | CryptoCB AES Key Wrap Test
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && defined(HAVE_AES_KEYWRAP) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128)

#include <wolfssl/wolfcrypt/cryptocb.h>

/* Test CryptoCB device IDs must be unique across test_aes.c. Taken below:
 * 7 SetKey, 8 AES-GCM, 9 TLS13, 10 AES-CFB, 11 AES-OFB, 13 key wrap and
 * AES-ECB fail, 14 key wrap over ECB, 15 AES Direct. */
#define TEST_CRYPTOCB_KEYWRAP_DEVID  13

static int cbKwWrapCalled = 0;
static int cbKwUnwrapCalled = 0;

/* Mock device: run the (un)wrap in software via the op's own Aes (holds the
 * KEK) with devId cleared so the _ex call does not re-enter the callback. */
static int test_CryptoCb_KeyWrap_Cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    Aes*        aes;
    int         r;
    int         devIdSave;
    const byte* in;
    word32      inSz;
    byte*       out;
    word32      outSz;
    const byte* iv;
    int         pad;
    (void)ctx;

    if (devId != TEST_CRYPTOCB_KEYWRAP_DEVID)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (info->algo_type != WC_ALGO_TYPE_CIPHER ||
        info->cipher.type != WC_CIPHER_AES_KEYWRAP)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    aes   = info->cipher.aeskeywrap.aes;
    in    = info->cipher.aeskeywrap.in;
    inSz  = info->cipher.aeskeywrap.inSz;
    out   = info->cipher.aeskeywrap.out;
    outSz = info->cipher.aeskeywrap.outSz;
    iv    = info->cipher.aeskeywrap.iv;
    pad   = info->cipher.aeskeywrap.pad;

    devIdSave = aes->devId;
    aes->devId = INVALID_DEVID; /* force software, no callback re-entry */

    if (info->cipher.enc) {
        cbKwWrapCalled++;
    #ifdef WOLFSSL_AES_KEYWRAP_PADDING
        if (pad)
            r = wc_AesKeyWrap_Pad_ex(aes, in, inSz, out, outSz, iv);
        else
    #endif
            r = wc_AesKeyWrap_ex(aes, in, inSz, out, outSz, iv);
    }
    else {
        cbKwUnwrapCalled++;
    #ifdef WOLFSSL_AES_KEYWRAP_PADDING
        if (pad)
            r = wc_AesKeyUnWrap_Pad_ex(aes, in, inSz, out, outSz, iv);
        else
    #endif
            r = wc_AesKeyUnWrap_ex(aes, in, inSz, out, outSz, iv);
    }
    (void)pad;

    aes->devId = devIdSave;

    if (r < 0)
        return r;
    info->cipher.aeskeywrap.outResSz = (word32)r;
    return 0;
}

int test_wc_CryptoCb_AesKeyWrap(void)
{
    EXPECT_DECLS;
    Aes aes;
    int sz;
    /* RFC 3394 section 4.1: wrap 128 bits with a 128-bit KEK */
    WOLFSSL_SMALL_STACK_STATIC const byte kek[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    WOLFSSL_SMALL_STACK_STATIC const byte data[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };
    WOLFSSL_SMALL_STACK_STATIC const byte verify[] = {
        0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47,
        0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A, 0x7B, 0x82,
        0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5
    };
    byte out[40];
    byte plain[32];

    cbKwWrapCalled = 0;
    cbKwUnwrapCalled = 0;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_KEYWRAP_DEVID,
                    test_CryptoCb_KeyWrap_Cb, NULL), 0);

    /* RFC 3394 wrap: encryption-keyed Aes carrying the devId dispatches to the
     * device, which wraps in software and matches the KAT. */
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_KEYWRAP_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, kek, (word32)sizeof(kek), NULL,
                             AES_ENCRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    sz = wc_AesKeyWrap_ex(&aes, data, (word32)sizeof(data), out,
                          (word32)sizeof(out), NULL);
    ExpectIntEQ(sz, (int)sizeof(verify));
    ExpectBufEQ(out, verify, sizeof(verify));
    ExpectIntGE(cbKwWrapCalled, 1);
    wc_AesFree(&aes);

    /* RFC 3394 unwrap: decryption-keyed Aes carrying the devId. */
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_KEYWRAP_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, kek, (word32)sizeof(kek), NULL,
                             AES_DECRYPTION), 0);
    XMEMSET(plain, 0, sizeof(plain));
    sz = wc_AesKeyUnWrap_ex(&aes, verify, (word32)sizeof(verify), plain,
                            (word32)sizeof(plain), NULL);
    ExpectIntEQ(sz, (int)sizeof(data));
    ExpectBufEQ(plain, data, sizeof(data));
    ExpectIntGE(cbKwUnwrapCalled, 1);
    wc_AesFree(&aes);

#ifdef WOLFSSL_AES_KEYWRAP_PADDING
    /* RFC 5649 padded wrap/unwrap (7 octets -> single-block path) also
     * dispatches to the device and round-trips. */
    {
        WOLFSSL_SMALL_STACK_STATIC const byte pdata[] = {
            0x46, 0x6f, 0x72, 0x50, 0x61, 0x73, 0x69
        };
        cbKwWrapCalled = 0;
        cbKwUnwrapCalled = 0;

        /* padded wrap (encryption key) */
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_KEYWRAP_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, kek, (word32)sizeof(kek), NULL,
                                 AES_ENCRYPTION), 0);
        XMEMSET(out, 0, sizeof(out));
        sz = wc_AesKeyWrap_Pad_ex(&aes, pdata, (word32)sizeof(pdata), out,
                                  (word32)sizeof(out), NULL);
        ExpectIntGE(sz, 0);
        ExpectIntGE(cbKwWrapCalled, 1);
        wc_AesFree(&aes);

        /* padded unwrap (decryption key) */
        XMEMSET(&aes, 0, sizeof(aes));
        ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_KEYWRAP_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, kek, (word32)sizeof(kek), NULL,
                                 AES_DECRYPTION), 0);
        XMEMSET(plain, 0, sizeof(plain));
        sz = wc_AesKeyUnWrap_Pad_ex(&aes, out, (word32)sz, plain,
                                    (word32)sizeof(plain), NULL);
        ExpectIntEQ(sz, (int)sizeof(pdata));
        ExpectBufEQ(plain, pdata, sizeof(pdata));
        ExpectIntGE(cbKwUnwrapCalled, 1);
        wc_AesFree(&aes);
    }
#endif

    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_KEYWRAP_DEVID);

    return EXPECT_RESULT();
}

#if defined(HAVE_AES_ECB) && !defined(WOLF_CRYPTO_CB_ONLY_AES)
/* Second mock device: services only AES-ECB and declines key wrap. With
 * HAVE_AES_ECB the RFC 3394 loops call wc_AesEcbEncrypt/Decrypt per block, which
 * dispatch to a registered ECB crypto callback. This device counts those ECB
 * dispatches and declines them so the real work falls back to software - proving
 * key wrap routes its blocks through the ECB callback even when the device has
 * no key wrap support. (Needs a software AES fallback, so not for CB_ONLY_AES.) */
#define TEST_CRYPTOCB_KEYWRAP_ECB_DEVID 14

static int cbKwEcbEncCalled = 0;
static int cbKwEcbDecCalled = 0;

static int test_CryptoCb_KeyWrapEcb_Cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)ctx;
    if (devId != TEST_CRYPTOCB_KEYWRAP_ECB_DEVID)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
            info->cipher.type == WC_CIPHER_AES_ECB) {
        if (info->cipher.enc)
            cbKwEcbEncCalled++;
        else
            cbKwEcbDecCalled++;
    }
    /* Decline everything (key wrap and ECB): software performs the actual work;
     * we only prove the ECB dispatch is reached during key wrap. */
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

int test_wc_CryptoCb_AesKeyWrapEcbCompose(void)
{
    EXPECT_DECLS;
    Aes aes;
    int sz;
    /* RFC 3394 section 4.1: wrap 128 bits with a 128-bit KEK */
    WOLFSSL_SMALL_STACK_STATIC const byte kek[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    WOLFSSL_SMALL_STACK_STATIC const byte data[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };
    WOLFSSL_SMALL_STACK_STATIC const byte verify[] = {
        0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47,
        0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A, 0x7B, 0x82,
        0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5
    };
    byte out[40];
    byte plain[32];

    cbKwEcbEncCalled = 0;
    cbKwEcbDecCalled = 0;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_KEYWRAP_ECB_DEVID,
                    test_CryptoCb_KeyWrapEcb_Cb, NULL), 0);

    /* wrap: device offers only ECB, so key wrap composes RFC 3394 from ECB
     * block dispatches; software fallback produces the KAT output. */
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_KEYWRAP_ECB_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, kek, (word32)sizeof(kek), NULL,
                             AES_ENCRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    sz = wc_AesKeyWrap_ex(&aes, data, (word32)sizeof(data), out,
                          (word32)sizeof(out), NULL);
    ExpectIntEQ(sz, (int)sizeof(verify));
    ExpectBufEQ(out, verify, sizeof(verify));
    ExpectIntGE(cbKwEcbEncCalled, 1); /* ECB callback reached during wrap */
    wc_AesFree(&aes);

    /* unwrap: composes from ECB decrypt block dispatches. */
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_KEYWRAP_ECB_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, kek, (word32)sizeof(kek), NULL,
                             AES_DECRYPTION), 0);
    XMEMSET(plain, 0, sizeof(plain));
    sz = wc_AesKeyUnWrap_ex(&aes, verify, (word32)sizeof(verify), plain,
                            (word32)sizeof(plain), NULL);
    ExpectIntEQ(sz, (int)sizeof(data));
    ExpectBufEQ(plain, data, sizeof(data));
    ExpectIntGE(cbKwEcbDecCalled, 1); /* ECB callback reached during unwrap */
    wc_AesFree(&aes);

    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_KEYWRAP_ECB_DEVID);

    return EXPECT_RESULT();
}
#endif /* HAVE_AES_ECB && !WOLF_CRYPTO_CB_ONLY_AES */

#endif /* WOLF_CRYPTO_CB && HAVE_AES_KEYWRAP && !NO_AES && WOLFSSL_AES_128 */

/*----------------------------------------------------------------------------*
 | CryptoCB AES Direct Test
 *----------------------------------------------------------------------------*/

#if defined(WC_AES_DIRECT_CRYPTO_CB) && defined(WOLFSSL_AES_128) && \
    defined(HAVE_AES_DECRYPT)

#include <wolfssl/wolfcrypt/cryptocb.h>

/* Mock device: counts one-block ECB requests; declines, fails or does them. */
#define TEST_CRYPTOCB_AES_DIRECT_DEVID 15

/* Mock device output; software never makes it, so it proves no software run */
#define TEST_CRYPTOCB_AES_DIRECT_MARK 0xA5

static int cbDirectEncCalled = 0;
static int cbDirectDecCalled = 0;
static int cbDirectFail = 0;
static int cbDirectHandle = 0;

#ifdef WOLF_CRYPTO_CB_FIND
#ifdef WOLFSSL_SWDEV
    #include <tests/swdev/swdev_loader.h>
#endif
/* Finder for the find-mode section: sends "no device" to the mock */
static int test_CryptoCb_AesDirect_FindCb(int currentId, int algoType)
{
    (void)algoType;
    if (currentId == INVALID_DEVID)
        return TEST_CRYPTOCB_AES_DIRECT_DEVID;
    return currentId;
}
#endif

#if defined(WOLF_CRYPTO_CB_AES_SETKEY) || defined(WOLF_CRYPTO_CB_SETKEY)
    #define TEST_CRYPTOCB_AES_DIRECT_OWN_KEY
/* Device owns the key: it takes SetKey and runs each block with that key */
static int cbDirectOwnKey = 0;
static byte cbDirectKey[AES_MAX_KEY_SIZE / 8];
static word32 cbDirectKeySz = 0;

static int test_CryptoCb_AesDirect_SaveKey(const byte* key, word32 keySz)
{
    if (key == NULL || keySz == 0 || keySz > sizeof(cbDirectKey))
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    XMEMCPY(cbDirectKey, key, keySz);
    cbDirectKeySz = keySz;
    return 0;
}

/* Run one block in software with the key the device was given */
static int test_CryptoCb_AesDirect_OwnBlock(wc_CryptoInfo* info)
{
    Aes swAes;
    int ret;

    if (info == NULL || info->cipher.aesecb.out == NULL ||
            info->cipher.aesecb.in == NULL)
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    ret = wc_AesInit(&swAes, NULL, INVALID_DEVID);
    if (ret != 0)
        return ret;
    if (info->cipher.enc) {
        ret = wc_AesSetKey(&swAes, cbDirectKey, cbDirectKeySz, NULL,
                           AES_ENCRYPTION);
        if (ret == 0) {
            ret = wc_AesEncryptDirect(&swAes, info->cipher.aesecb.out,
                                      info->cipher.aesecb.in);
        }
    }
    else {
        ret = wc_AesSetKey(&swAes, cbDirectKey, cbDirectKeySz, NULL,
                           AES_DECRYPTION);
        if (ret == 0) {
            ret = wc_AesDecryptDirect(&swAes, info->cipher.aesecb.out,
                                      info->cipher.aesecb.in);
        }
    }
    wc_AesFree(&swAes);
    return ret;
}
#endif

static int test_CryptoCb_AesDirect_Cb(int devId, wc_CryptoInfo* info,
    void* ctx)
{
    (void)ctx;
    if (devId != TEST_CRYPTOCB_AES_DIRECT_DEVID || info == NULL)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
#ifdef TEST_CRYPTOCB_AES_DIRECT_OWN_KEY
    #ifdef WOLF_CRYPTO_CB_AES_SETKEY
    if (cbDirectOwnKey && info->algo_type == WC_ALGO_TYPE_CIPHER &&
            info->cipher.type == WC_CIPHER_AES) {
        return test_CryptoCb_AesDirect_SaveKey(info->cipher.aessetkey.key,
                                               info->cipher.aessetkey.keySz);
    }
    #endif
    #ifdef WOLF_CRYPTO_CB_SETKEY
    if (cbDirectOwnKey && info->algo_type == WC_ALGO_TYPE_SETKEY &&
            info->setkey.type == WC_SETKEY_AES) {
        return test_CryptoCb_AesDirect_SaveKey((const byte*)info->setkey.key,
                                               info->setkey.keySz);
    }
    #endif
#endif
    if (info->algo_type != WC_ALGO_TYPE_CIPHER ||
            info->cipher.type != WC_CIPHER_AES_ECB)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    /* Direct always asks for exactly one block */
    if (info->cipher.aesecb.sz != WC_AES_BLOCK_SIZE)
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    if (info->cipher.enc) {
        cbDirectEncCalled++;
    }
    else {
        cbDirectDecCalled++;
    }
    if (cbDirectFail) {
        return WC_NO_ERR_TRACE(WC_HW_E);
    }
#ifdef TEST_CRYPTOCB_AES_DIRECT_OWN_KEY
    if (cbDirectOwnKey) {
        return test_CryptoCb_AesDirect_OwnBlock(info);
    }
#endif
    if (cbDirectHandle) {
        if (info->cipher.aesecb.out == NULL)
            return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
        XMEMSET(info->cipher.aesecb.out, TEST_CRYPTOCB_AES_DIRECT_MARK,
                WC_AES_BLOCK_SIZE);
        return 0;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

int test_wc_CryptoCb_AesDirect(void)
{
    EXPECT_DECLS;
    Aes aes;
    /* FIPS-197 appendix C.1 */
    WOLFSSL_SMALL_STACK_STATIC const byte key[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    WOLFSSL_SMALL_STACK_STATIC const byte plain[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
    };
    WOLFSSL_SMALL_STACK_STATIC const byte cipher[] = {
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a
    };
    byte out[WC_AES_BLOCK_SIZE];
    byte mark[WC_AES_BLOCK_SIZE];

    cbDirectEncCalled = 0;
    cbDirectDecCalled = 0;
    cbDirectFail = 0;
    cbDirectHandle = 0;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_AES_DIRECT_DEVID,
                    test_CryptoCb_AesDirect_Cb, NULL), 0);

    /* Device declines: it is asked once, then software gives the answer */
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AES_DIRECT_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_ENCRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, plain), 0);
    ExpectBufEQ(out, cipher, sizeof(cipher));
    ExpectIntEQ(cbDirectEncCalled, 1);

    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_DECRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, cipher), 0);
    ExpectBufEQ(out, plain, sizeof(plain));
    ExpectIntEQ(cbDirectDecCalled, 1);
    wc_AesFree(&aes);

    /* Device fails: its error must reach the caller, not a software result */
    cbDirectFail = 1;
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AES_DIRECT_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, plain),
                WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, cipher),
                WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(cbDirectEncCalled, 2);
    ExpectIntEQ(cbDirectDecCalled, 2);
    wc_AesFree(&aes);
    cbDirectFail = 0;

    /* Device does the work: its output is returned as-is, no software run */
    cbDirectHandle = 1;
    XMEMSET(mark, TEST_CRYPTOCB_AES_DIRECT_MARK, sizeof(mark));
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AES_DIRECT_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_ENCRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, plain), 0);
    ExpectBufEQ(out, mark, sizeof(mark));
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_DECRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, cipher), 0);
    ExpectBufEQ(out, mark, sizeof(mark));
    ExpectIntEQ(cbDirectEncCalled, 3);
    ExpectIntEQ(cbDirectDecCalled, 3);
    wc_AesFree(&aes);

    /* No key: device is still asked first; if it declines, MISSING_KEY */
    cbDirectEncCalled = 0;
    cbDirectDecCalled = 0;
    cbDirectHandle = 1;
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AES_DIRECT_DEVID), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, plain), 0);
    ExpectBufEQ(out, mark, sizeof(mark));
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, cipher), 0);
    ExpectBufEQ(out, mark, sizeof(mark));
    cbDirectHandle = 0;
#ifdef WOLFSSL_AES_REQUIRE_KEY_SET
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, plain),
                WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, cipher),
                WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(cbDirectEncCalled, 2);
    ExpectIntEQ(cbDirectDecCalled, 2);
#endif
    wc_AesFree(&aes);

    /* No device on this Aes: the registered device is not asked */
    cbDirectEncCalled = 0;
    cbDirectDecCalled = 0;
    cbDirectHandle = 1;
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_ENCRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, plain), 0);
    ExpectBufEQ(out, cipher, sizeof(cipher));
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_DECRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, cipher), 0);
    ExpectBufEQ(out, plain, sizeof(plain));
    ExpectIntEQ(cbDirectEncCalled, 0);
    ExpectIntEQ(cbDirectDecCalled, 0);
    wc_AesFree(&aes);
    cbDirectHandle = 0;

#ifdef WOLF_CRYPTO_CB_FIND
    /* Find mode: a no-device Aes still reaches the mock through the finder */
    wc_CryptoCb_SetDeviceFindCb(test_CryptoCb_AesDirect_FindCb);
    cbDirectEncCalled = 0;
    cbDirectDecCalled = 0;
    cbDirectHandle = 1;
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_ENCRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, plain), 0);
    ExpectBufEQ(out, mark, sizeof(mark));
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_DECRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, cipher), 0);
    ExpectBufEQ(out, mark, sizeof(mark));
    ExpectIntEQ(cbDirectEncCalled, 1);
    ExpectIntEQ(cbDirectDecCalled, 1);
    wc_AesFree(&aes);
    cbDirectHandle = 0;
    /* Put back the finder the test harness uses */
#ifdef WOLFSSL_SWDEV
    wc_CryptoCb_SetDeviceFindCb(wc_SwDev_FindCb);
#else
    wc_CryptoCb_SetDeviceFindCb(NULL);
#endif
#endif /* WOLF_CRYPTO_CB_FIND */

#ifdef TEST_CRYPTOCB_AES_DIRECT_OWN_KEY
    /* Device owns the key: only the device can give the right answer */
    cbDirectOwnKey = 1;
    cbDirectEncCalled = 0;
    cbDirectDecCalled = 0;
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AES_DIRECT_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_ENCRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesEncryptDirect(&aes, out, plain), 0);
    ExpectBufEQ(out, cipher, sizeof(cipher));
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), NULL,
                             AES_DECRYPTION), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesDecryptDirect(&aes, out, cipher), 0);
    ExpectBufEQ(out, plain, sizeof(plain));
    ExpectIntEQ(cbDirectEncCalled, 1);
    ExpectIntEQ(cbDirectDecCalled, 1);
    wc_AesFree(&aes);
    cbDirectOwnKey = 0;
    XMEMSET(cbDirectKey, 0, sizeof(cbDirectKey));
    cbDirectKeySz = 0;
#endif

    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_AES_DIRECT_DEVID);

    return EXPECT_RESULT();
}

#endif /* WC_AES_DIRECT_CRYPTO_CB && WOLFSSL_AES_128 && HAVE_AES_DECRYPT */

/*----------------------------------------------------------------------------*
 | CryptoCB SetKey location API
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY) && \
    !defined(NO_AES)

#include <wolfssl/wolfcrypt/cryptocb.h>

int test_wc_CryptoCb_SetKeyLocation(void)
{
    EXPECT_DECLS;
    Aes aes;
    wc_CryptoInfo info;

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(&info, 0, sizeof(info));
    info.setkey.type = WC_SETKEY_AES;
    info.setkey.obj = &aes;

    /* Bad arguments */
    ExpectIntEQ(wc_CryptoCb_SetKeyLocation(NULL, WC_KEY_HW_STORED),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CryptoCb_SetKeyLocation(&info, WC_KEY_HW_STORED),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    info.algo_type = WC_ALGO_TYPE_SETKEY;
    info.setkey.obj = NULL;
    ExpectIntEQ(wc_CryptoCb_SetKeyLocation(&info, WC_KEY_HW_STORED),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    info.setkey.obj = &aes;
    ExpectIntEQ(wc_CryptoCb_SetKeyLocation(&info, 2),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* AES accepts both locations */
    ExpectIntEQ(wc_CryptoCb_SetKeyLocation(&info, WC_KEY_HW_STORED), 0);
    ExpectIntEQ(wc_CryptoCb_SetKeyLocation(&info, WC_KEY_SW_STORED), 0);

    /* A key type with no location support */
    info.setkey.type = WC_SETKEY_NONE;
    ExpectIntEQ(wc_CryptoCb_SetKeyLocation(&info, WC_KEY_HW_STORED),
                WC_NO_ERR_TRACE(NOT_COMPILED_IN));

    return EXPECT_RESULT();
}

#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_SETKEY && !NO_AES */

/*----------------------------------------------------------------------------*
 | CryptoCB AES SetKey: device-only key
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY) && \
    defined(HAVE_AES_CBC) && defined(HAVE_AES_DECRYPT) && \
    defined(WOLFSSL_AES_128) && defined(WOLFSSL_AES_REQUIRE_KEY_SET)

#include <wolfssl/wolfcrypt/cryptocb.h>

#define TEST_CRYPTOCB_AES_NOSW_DEVID 16

/* Set to make the mock decline SetKey, so software keeps the key. */
static int test_CryptoCb_AesNoSw_Decline = 0;

/* Mock device that keeps the key in hardware: the generic SetKey succeeds and
 * marks the key HW stored. Every other request is declined,
 * including the AES-specific SetKey, so the generic one is used. */
static int test_CryptoCb_AesNoSw_Cb(int devId, wc_CryptoInfo* info,
    void* ctx)
{
    (void)ctx;
    if (devId != TEST_CRYPTOCB_AES_NOSW_DEVID || info == NULL)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (info->algo_type == WC_ALGO_TYPE_SETKEY &&
            info->setkey.type == WC_SETKEY_AES &&
            !test_CryptoCb_AesNoSw_Decline) {
        return wc_CryptoCb_SetKeyLocation(info, WC_KEY_HW_STORED);
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

int test_wc_CryptoCb_AesNoSwKey(void)
{
    EXPECT_DECLS;
    Aes aes;
    WOLFSSL_SMALL_STACK_STATIC const byte key[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    byte iv[WC_AES_BLOCK_SIZE];
    byte in[WC_AES_BLOCK_SIZE];
    byte out[WC_AES_BLOCK_SIZE];
#ifdef WOLFSSL_AES_XTS
    XtsAes xts;
    WOLFSSL_SMALL_STACK_STATIC const byte xtsKey[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
#endif

    XMEMSET(iv, 0, sizeof(iv));
    XMEMSET(in, 0, sizeof(in));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_AES_NOSW_DEVID,
                    test_CryptoCb_AesNoSw_Cb, NULL), 0);
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AES_NOSW_DEVID), 0);

    /* The device took the key; software has none to fall back on */
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), iv,
                             AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&aes, out, in, sizeof(in)),
                WC_NO_ERR_TRACE(MISSING_KEY));

    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), iv,
                             AES_DECRYPTION), 0);
    ExpectIntEQ(wc_AesCbcDecrypt(&aes, out, in, sizeof(in)),
                WC_NO_ERR_TRACE(MISSING_KEY));

#if defined(HAVE_AESGCM) && defined(WOLFSSL_AESGCM_STREAM)
    /* Streaming GCM has no device path, so a HW-stored key must not pass */
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key, (word32)sizeof(key)), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, out, in, sizeof(in), NULL, 0),
                WC_NO_ERR_TRACE(MISSING_KEY));
    /* Init caches the IV until a usable key is set; data still fails */
    ExpectIntEQ(wc_AesGcmInit(&aes, NULL, 0, iv, GCM_NONCE_MID_SZ), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, out, in, sizeof(in), NULL, 0),
                WC_NO_ERR_TRACE(MISSING_KEY));
    ExpectIntEQ(wc_AesGcmInit(&aes, key, (word32)sizeof(key), iv,
                              GCM_NONCE_MID_SZ), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, out, in, sizeof(in), NULL, 0),
                WC_NO_ERR_TRACE(MISSING_KEY));

    /* A HW-stored rekey must also stop a streaming GCM started in software */
    test_CryptoCb_AesNoSw_Decline = 1;
    ExpectIntEQ(wc_AesGcmInit(&aes, key, (word32)sizeof(key), iv,
                              GCM_NONCE_MID_SZ), 0);
    test_CryptoCb_AesNoSw_Decline = 0;
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), iv,
                             AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(&aes, out, sizeof(out)),
                WC_NO_ERR_TRACE(MISSING_KEY));
#endif

    /* A new key the device declines is kept in software and must work */
    test_CryptoCb_AesNoSw_Decline = 1;
    ExpectIntEQ(wc_AesSetKey(&aes, key, (word32)sizeof(key), iv,
                             AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCbcEncrypt(&aes, out, in, sizeof(in)), 0);
    test_CryptoCb_AesNoSw_Decline = 0;

#ifdef WOLFSSL_AES_XTS
    /* A HW-stored key replacing a software one must not leave the old
     * schedule usable: XTS only checks rounds */
    XMEMSET(&xts, 0, sizeof(xts));
    ExpectIntEQ(wc_AesXtsInit(&xts, NULL, TEST_CRYPTOCB_AES_NOSW_DEVID), 0);
    test_CryptoCb_AesNoSw_Decline = 1;
    ExpectIntEQ(wc_AesXtsSetKeyNoInit(&xts, xtsKey, (word32)sizeof(xtsKey),
                                      AES_ENCRYPTION), 0);
    test_CryptoCb_AesNoSw_Decline = 0;
    ExpectIntEQ(wc_AesXtsSetKeyNoInit(&xts, xtsKey, (word32)sizeof(xtsKey),
                                      AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesXtsEncrypt(&xts, out, in, sizeof(in), iv, sizeof(iv)),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesXtsFree(&xts);
#endif

    wc_AesFree(&aes);
    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_AES_NOSW_DEVID);

    return EXPECT_RESULT();
}

#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_SETKEY && HAVE_AES_CBC &&
        * HAVE_AES_DECRYPT && WOLFSSL_AES_128 &&
        * WOLFSSL_AES_REQUIRE_KEY_SET */

/*----------------------------------------------------------------------------*
 | CryptoCB AES SetKey Test
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_AES_SETKEY) && \
    !defined(NO_AES) && defined(HAVE_AESGCM)

#include <wolfssl/wolfcrypt/cryptocb.h>

/* Test CryptoCB device IDs (must be unique across test_aes.c):
 *   7 = AES setkey + AES-GCM offload (see TEST_CRYPTOCB_AES_DEVID)
 *   9 = TLS 1.3 key-zeroing offload   (see TEST_TLS13_ZERO_DEVID) */
#define TEST_CRYPTOCB_AES_DEVID  7

/* Test state tracking */
static int cryptoCbAesSetKeyCalled = 0;
static int cryptoCbAesFreeCalled = 0;
static int cryptoCbAesDeclineSetKey = 0;

/* Simulated SE key storage - in real SE this would be in secure hardware */
typedef struct {
    byte key[AES_256_KEY_SIZE];
    word32 keySz;
    int valid;
} MockSeKeySlot;

static MockSeKeySlot mockSeKey = {0};

/* Mock handle pointing to our key slot */
static void* cryptoCbAesMockHandle = (void*)&mockSeKey;

/* Test CryptoCB callback for AES key import operations
 * This emulates a Secure Element by:
 * - Storing the key on SetKey (simulating SE key import)
 * - Using stored key for encrypt/decrypt (simulating SE crypto)
 * - Clearing key on Free (simulating SE key deletion)
 */
static int test_CryptoCb_Aes_Cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)ctx;

    if (devId != TEST_CRYPTOCB_AES_DEVID)
        return CRYPTOCB_UNAVAILABLE;

    /* AES SetKey operation - simulate SE key import */
    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
        info->cipher.type == WC_CIPHER_AES &&
        info->cipher.aessetkey.aes != NULL) {

        Aes* aes = info->cipher.aessetkey.aes;
        const byte* key = info->cipher.aessetkey.key;
        word32 keySz = info->cipher.aessetkey.keySz;

        if (cryptoCbAesDeclineSetKey) {
            /* Release the old key before declining the new one. */
            if (aes->devCtx == cryptoCbAesMockHandle) {
                ForceZero(&mockSeKey, sizeof(mockSeKey));
                aes->devCtx = NULL;
            }
            return CRYPTOCB_UNAVAILABLE;
        }

        /* Validate key */
        if (key == NULL || keySz == 0 || keySz > AES_256_KEY_SIZE) {
            return BAD_FUNC_ARG;
        }

        /* "Import" key to simulated SE storage */
        XMEMCPY(mockSeKey.key, key, keySz);
        mockSeKey.keySz = keySz;
        mockSeKey.valid = 1;

        /* Store handle in aes->devCtx - this is what wolfSSL will use */
        aes->devCtx = cryptoCbAesMockHandle;


        cryptoCbAesSetKeyCalled++;

        return 0;
    }

    /* AES-GCM Encrypt - simulate SE encryption using stored key */
    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
        info->cipher.type == WC_CIPHER_AES_GCM &&
        info->cipher.enc) {

        Aes* aes = info->cipher.aesgcm_enc.aes;
        MockSeKeySlot* slot;
        Aes tempAes;
        int ret;

        /* Verify handle points to our key slot */
        if (aes == NULL || aes->devCtx != cryptoCbAesMockHandle) {
            return BAD_FUNC_ARG;
        }

        slot = (MockSeKeySlot*)aes->devCtx;
        if (!slot->valid) {
            return BAD_STATE_E;
        }

        /* Initialize a temporary Aes for software crypto (simulating SE internal operation) */
        XMEMSET(&tempAes, 0, sizeof(tempAes));
        ret = wc_AesInit(&tempAes, NULL, INVALID_DEVID);  /* No CryptoCB for internal use */
        if (ret != 0) return ret;

        ret = wc_AesGcmSetKey(&tempAes, slot->key, slot->keySz);
        if (ret != 0) {
            wc_AesFree(&tempAes);
            return ret;
        }

        /* Perform the actual encryption */
        ret = wc_AesGcmEncrypt(&tempAes,
            info->cipher.aesgcm_enc.out,
            info->cipher.aesgcm_enc.in,
            info->cipher.aesgcm_enc.sz,
            info->cipher.aesgcm_enc.iv,
            info->cipher.aesgcm_enc.ivSz,
            info->cipher.aesgcm_enc.authTag,
            info->cipher.aesgcm_enc.authTagSz,
            info->cipher.aesgcm_enc.authIn,
            info->cipher.aesgcm_enc.authInSz);

        wc_AesFree(&tempAes);

        return ret;
    }

    /* AES-GCM Decrypt - simulate SE decryption using stored key */
    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
        info->cipher.type == WC_CIPHER_AES_GCM &&
        !info->cipher.enc) {

        Aes* aes = info->cipher.aesgcm_dec.aes;
        MockSeKeySlot* slot;
        Aes tempAes;
        int ret;

        /* Verify handle points to our key slot */
        if (aes == NULL || aes->devCtx != cryptoCbAesMockHandle) {
            return BAD_FUNC_ARG;
        }

        slot = (MockSeKeySlot*)aes->devCtx;
        if (!slot->valid) {
            return BAD_STATE_E;
        }

        /* Initialize a temporary Aes for software crypto (simulating SE internal operation) */
        XMEMSET(&tempAes, 0, sizeof(tempAes));
        ret = wc_AesInit(&tempAes, NULL, INVALID_DEVID);
        if (ret != 0) return ret;

        ret = wc_AesGcmSetKey(&tempAes, slot->key, slot->keySz);
        if (ret != 0) {
            wc_AesFree(&tempAes);
            return ret;
        }

        /* Perform the actual decryption */
        ret = wc_AesGcmDecrypt(&tempAes,
            info->cipher.aesgcm_dec.out,
            info->cipher.aesgcm_dec.in,
            info->cipher.aesgcm_dec.sz,
            info->cipher.aesgcm_dec.iv,
            info->cipher.aesgcm_dec.ivSz,
            info->cipher.aesgcm_dec.authTag,
            info->cipher.aesgcm_dec.authTagSz,
            info->cipher.aesgcm_dec.authIn,
            info->cipher.aesgcm_dec.authInSz);

        wc_AesFree(&tempAes);

        return ret;
    }

#ifdef WOLF_CRYPTO_CB_FREE
    /* Free operation - simulate SE key deletion */
    if (info->algo_type == WC_ALGO_TYPE_FREE &&
        info->free.algo == WC_ALGO_TYPE_CIPHER &&
        info->free.type == WC_CIPHER_AES) {

        Aes* aes = (Aes*)info->free.obj;

        if (aes != NULL && aes->devCtx == cryptoCbAesMockHandle) {
            /* "Delete" key from simulated SE */
            ForceZero(&mockSeKey, sizeof(mockSeKey));
            cryptoCbAesFreeCalled++;
        }

        return 0;
    }
#endif

    return CRYPTOCB_UNAVAILABLE;
}

/*
 * Test: CryptoCB AES SetKey hook for key import / secure element support
 */
int test_wc_CryptoCb_AesSetKey(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_SMALL_STACK
    Aes* aes = NULL;
    byte* key = NULL;
    byte* iv = NULL;
    byte* plain = NULL;
    byte* cipher = NULL;
    byte* decrypted = NULL;
    byte* authTag = NULL;
    byte* streamTag = NULL;
#else
    Aes aes[1];
    byte key[AES_128_KEY_SIZE];
    byte iv[GCM_NONCE_MID_SZ];
    byte plain[16];
    byte cipher[16];
    byte decrypted[16];
    byte authTag[AES_BLOCK_SIZE];
    byte streamTag[AES_BLOCK_SIZE];
#endif
    int ret;

#ifdef WOLFSSL_SMALL_STACK
    aes = WC_ALLOC_AES(NULL);
    key = (byte*)XMALLOC(AES_128_KEY_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    iv = (byte*)XMALLOC(GCM_NONCE_MID_SZ, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    plain = (byte*)XMALLOC(16, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    cipher = (byte*)XMALLOC(16, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    decrypted = (byte*)XMALLOC(16, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    authTag = (byte*)XMALLOC(AES_BLOCK_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    streamTag = (byte*)XMALLOC(AES_BLOCK_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    if (aes == NULL || key == NULL || iv == NULL || plain == NULL ||
        cipher == NULL || decrypted == NULL || authTag == NULL ||
        streamTag == NULL) {
        ret = MEMORY_E;
        goto out;
    }
#endif
    (void)streamTag;

    /* Initialize key, iv, plain arrays */
    {
        static const byte keyData[AES_128_KEY_SIZE] = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
        };
        static const byte plainData[16] = {
            0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x2c, 0x20, 0x77,
            0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x21, 0x00
        };
        XMEMCPY(key, keyData, AES_128_KEY_SIZE);
        XMEMSET(iv, 0, GCM_NONCE_MID_SZ);
        XMEMCPY(plain, plainData, 16);
    }

    XMEMSET(aes, 0, sizeof(Aes));
    XMEMSET(&mockSeKey, 0, sizeof(mockSeKey));

    /* Reset test state */
    cryptoCbAesSetKeyCalled = 0;
    cryptoCbAesFreeCalled = 0;
    cryptoCbAesDeclineSetKey = 0;

    /* Register test callback */
    ret = wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_AES_DEVID,
                                     test_CryptoCb_Aes_Cb, NULL);
    ExpectIntEQ(ret, 0);

    /* Initialize Aes with device ID */
    ret = wc_AesInit(aes, NULL, TEST_CRYPTOCB_AES_DEVID);
    ExpectIntEQ(ret, 0);
    ExpectIntEQ(aes->devId, TEST_CRYPTOCB_AES_DEVID);

    /* Direct callback entry guardrails. */
    ExpectIntEQ(wc_CryptoCb_AesSetKey(NULL, key, AES_128_KEY_SIZE),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CryptoCb_AesSetKey(aes, NULL, AES_128_KEY_SIZE),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_CryptoCb_AesSetKey(aes, key, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Set key - should trigger CryptoCB and "import" to mock SE */
    ret = wc_AesGcmSetKey(aes, key, AES_128_KEY_SIZE);
    ExpectIntEQ(ret, 0);

    /* Verify callback was invoked */
    ExpectIntEQ(cryptoCbAesSetKeyCalled, 1);

    /* Verify handle stored in devCtx */
    ExpectPtrEq(aes->devCtx, cryptoCbAesMockHandle);

    /* Verify key was "imported" to mock SE */
    ExpectIntEQ(mockSeKey.valid, 1);
    ExpectIntEQ(mockSeKey.keySz, AES_128_KEY_SIZE);

    /* Verify keylen metadata stored in Aes struct */
    ExpectIntEQ(aes->keylen, AES_128_KEY_SIZE);

    /* After SetKey succeeds via CryptoCB, verify key NOT in devKey */
    {
        byte zeroKey[AES_128_KEY_SIZE] = {0};
        /* Key should NOT be copied to devKey - SE owns it */
        ExpectIntEQ(XMEMCMP(aes->devKey, zeroKey, AES_128_KEY_SIZE), 0);
    }

#if defined(WOLFSSL_AESGCM_STREAM) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    /* Streaming GCM has no callback, so it must refuse a device-owned key. */
    ExpectIntEQ(wc_AesGcmInit(aes, NULL, 0, iv, GCM_NONCE_MID_SZ), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes, cipher, plain, 16, NULL, 0),
        WC_NO_ERR_TRACE(MISSING_KEY));
#endif
#if defined(HAVE_AES_CBC) && defined(WOLFSSL_AES_REQUIRE_KEY_SET) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    /* The device declines CBC and there is no software schedule. */
    ExpectIntEQ(wc_AesCbcEncrypt(aes, cipher, plain, 16),
        WC_NO_ERR_TRACE(MISSING_KEY));
#endif

    /* Missing device context should fail in the callback instead of falling
     * through as a successful offload path. */
    aes->devCtx = NULL;
    ExpectIntEQ(wc_AesGcmEncrypt(aes, cipher, plain, 16,
        iv, GCM_NONCE_MID_SZ, authTag, AES_BLOCK_SIZE, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Restore callback-owned state for the rest of the test. */
    ret = wc_AesGcmSetKey(aes, key, AES_128_KEY_SIZE);
    ExpectIntEQ(ret, 0);
    ExpectPtrEq(aes->devCtx, cryptoCbAesMockHandle);

    /* Test encrypt - callback performs crypto using stored key */
    ret = wc_AesGcmEncrypt(aes, cipher, plain, 16,
                           iv, GCM_NONCE_MID_SZ, authTag, AES_BLOCK_SIZE,
                           NULL, 0);
    ExpectIntEQ(ret, 0);

    /* Test decrypt - callback performs crypto using stored key */
    ret = wc_AesGcmDecrypt(aes, decrypted, cipher, 16,
                           iv, GCM_NONCE_MID_SZ, authTag, AES_BLOCK_SIZE,
                           NULL, 0);
    ExpectIntEQ(ret, 0);

    /* Verify round-trip */
    ExpectIntEQ(XMEMCMP(plain, decrypted, 16), 0);

#if defined(WOLFSSL_AESGCM_STREAM) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    /* A declined re-key to a new key: the device drops the old one. */
    key[0] ^= 0xff;
    cryptoCbAesDeclineSetKey = 1;
    ExpectIntEQ(wc_AesGcmSetKey(aes, key, AES_128_KEY_SIZE), 0);
    cryptoCbAesDeclineSetKey = 0;
    ExpectNull(aes->devCtx);
    ExpectIntEQ(wc_AesGcmEncrypt(aes, cipher, plain, 16,
        iv, GCM_NONCE_MID_SZ, authTag, AES_BLOCK_SIZE, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesGcmInit(aes, NULL, 0, iv, GCM_NONCE_MID_SZ), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes, cipher, plain, 16, NULL, 0), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, streamTag, AES_BLOCK_SIZE), 0);
    ExpectIntEQ(wc_AesGcmSetKey(aes, key, AES_128_KEY_SIZE), 0);
    ExpectPtrEq(aes->devCtx, cryptoCbAesMockHandle);
#endif

#ifdef WOLF_CRYPTO_CB_FREE
    /* Free should trigger callback and "delete" key from mock SE */
    cryptoCbAesFreeCalled = 0;
    wc_AesFree(aes);

    /* Verify free callback invoked */
    ExpectIntEQ(cryptoCbAesFreeCalled, 1);

    /* Verify devCtx cleared */
    ExpectPtrEq(aes->devCtx, NULL);

    /* Verify key was "deleted" from mock SE */
    ExpectIntEQ(mockSeKey.valid, 0);
#else
    wc_AesFree(aes);
#endif

    /* Cleanup */
    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_AES_DEVID);
    ExpectIntEQ(wc_CryptoCb_AesSetKey(aes, key, AES_128_KEY_SIZE),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));

    /* Test software path (no devId) still works */
    XMEMSET(aes, 0, sizeof(Aes));
    cryptoCbAesSetKeyCalled = 0;

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    ExpectIntEQ(ret, 0);

    ret = wc_AesGcmSetKey(aes, key, AES_128_KEY_SIZE);
    ExpectIntEQ(ret, 0);

    /* Callback should NOT have been invoked */
    ExpectIntEQ(cryptoCbAesSetKeyCalled, 0);

    /* devCtx should be NULL */
    ExpectPtrEq(aes->devCtx, NULL);

#if defined(WOLFSSL_AESGCM_STREAM) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_AesGcmInit(aes, NULL, 0, iv, GCM_NONCE_MID_SZ), 0);
    ExpectIntEQ(wc_AesGcmEncryptUpdate(aes, decrypted, plain, 16, NULL, 0), 0);
    ExpectIntEQ(wc_AesGcmEncryptFinal(aes, authTag, AES_BLOCK_SIZE), 0);
    ExpectBufEQ(streamTag, authTag, AES_BLOCK_SIZE);
#endif

    wc_AesFree(aes);

#ifdef WOLFSSL_SMALL_STACK
out:
    WC_FREE_AES(aes, NULL);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(iv, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(plain, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cipher, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(decrypted, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(authTag, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(streamTag, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return EXPECT_RESULT();
}

#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_AES_SETKEY && !NO_AES && HAVE_AESGCM */

/*----------------------------------------------------------------------------*
 | CryptoCB AES-GCM End-to-End Offload Test
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_AES_SETKEY) && \
    !defined(NO_AES) && defined(HAVE_AESGCM)

#define TEST_CRYPTOCB_AESGCM_OFFLOAD_DEVID  8

/* Test state tracking for end-to-end offload test */
static int cryptoCbAesGcmSetKeyCalled = 0;
static int cryptoCbAesGcmEncryptCalled = 0;
static int cryptoCbAesGcmDecryptCalled = 0;
static int cryptoCbAesGcmFreeCalled = 0;

/* Mock SE key storage for offload test */
typedef struct {
    byte key[AES_256_KEY_SIZE];
    word32 keySz;
    int valid;
} MockSeKeySlotOffload;

static MockSeKeySlotOffload mockSeKeyOffload = {0};

/* Mock handle pointing to our key slot */
static void* cryptoCbAesGcmMockHandle = (void*)&mockSeKeyOffload;

/* Mock CryptoCB callback for end-to-end AES-GCM offload test
 * This emulates a Secure Element that:
 * - Stores the key on SetKey (simulating SE key import)
 * - Performs encryption/decryption using stored key (simulating SE crypto)
 * - Tracks all callback invocations to verify offload is working
 * - Uses software AES internally (simulating SE internal operation)
 */
static int test_CryptoCb_AesGcm_Offload_Cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)ctx;

    if (devId != TEST_CRYPTOCB_AESGCM_OFFLOAD_DEVID)
        return CRYPTOCB_UNAVAILABLE;

    /* AES SetKey operation - simulate SE key import */
    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
        info->cipher.type == WC_CIPHER_AES &&
        info->cipher.aessetkey.aes != NULL) {

        Aes* aes = info->cipher.aessetkey.aes;
        const byte* key = info->cipher.aessetkey.key;
        word32 keySz = info->cipher.aessetkey.keySz;

        /* Validate key */
        if (key == NULL || keySz == 0 || keySz > AES_256_KEY_SIZE) {
            return BAD_FUNC_ARG;
        }

        /* "Import" key to simulated SE storage */
        XMEMCPY(mockSeKeyOffload.key, key, keySz);
        mockSeKeyOffload.keySz = keySz;
        mockSeKeyOffload.valid = 1;

        /* Store handle in aes->devCtx - this is what wolfSSL will use */
        aes->devCtx = cryptoCbAesGcmMockHandle;


        cryptoCbAesGcmSetKeyCalled++;

        return 0;
    }

    /* AES-GCM Encrypt - simulate SE encryption using stored key */
    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
        info->cipher.type == WC_CIPHER_AES_GCM &&
        info->cipher.enc) {

        Aes* aes = info->cipher.aesgcm_enc.aes;
        MockSeKeySlotOffload* slot;
        Aes tempAes;
        int ret;

        /* Verify handle points to our key slot */
        if (aes == NULL || aes->devCtx != cryptoCbAesGcmMockHandle) {
            return BAD_FUNC_ARG;
        }

        slot = (MockSeKeySlotOffload*)aes->devCtx;
        if (!slot->valid) {
            return BAD_STATE_E;
        }

        /* Track that encrypt callback was invoked */
        cryptoCbAesGcmEncryptCalled++;

        /* Initialize a temporary Aes for software crypto (simulating SE internal operation) */
        XMEMSET(&tempAes, 0, sizeof(tempAes));
        ret = wc_AesInit(&tempAes, NULL, INVALID_DEVID);  /* No CryptoCB for internal use */
        if (ret != 0) return ret;

        ret = wc_AesGcmSetKey(&tempAes, slot->key, slot->keySz);
        if (ret != 0) {
            wc_AesFree(&tempAes);
            return ret;
        }

        /* Perform the actual encryption using software AES (simulating SE internal operation) */
        ret = wc_AesGcmEncrypt(&tempAes,
            info->cipher.aesgcm_enc.out,
            info->cipher.aesgcm_enc.in,
            info->cipher.aesgcm_enc.sz,
            info->cipher.aesgcm_enc.iv,
            info->cipher.aesgcm_enc.ivSz,
            info->cipher.aesgcm_enc.authTag,
            info->cipher.aesgcm_enc.authTagSz,
            info->cipher.aesgcm_enc.authIn,
            info->cipher.aesgcm_enc.authInSz);

        wc_AesFree(&tempAes);

        return ret;
    }

    /* AES-GCM Decrypt - simulate SE decryption using stored key */
    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
        info->cipher.type == WC_CIPHER_AES_GCM &&
        !info->cipher.enc) {

        Aes* aes = info->cipher.aesgcm_dec.aes;
        MockSeKeySlotOffload* slot;
        Aes tempAes;
        int ret;

        /* Verify handle points to our key slot */
        if (aes == NULL || aes->devCtx != cryptoCbAesGcmMockHandle) {
            return BAD_FUNC_ARG;
        }

        slot = (MockSeKeySlotOffload*)aes->devCtx;
        if (!slot->valid) {
            return BAD_STATE_E;
        }

        /* Track that decrypt callback was invoked */
        cryptoCbAesGcmDecryptCalled++;

        /* Initialize a temporary Aes for software crypto (simulating SE internal operation) */
        XMEMSET(&tempAes, 0, sizeof(tempAes));
        ret = wc_AesInit(&tempAes, NULL, INVALID_DEVID);
        if (ret != 0) return ret;

        ret = wc_AesGcmSetKey(&tempAes, slot->key, slot->keySz);
        if (ret != 0) {
            wc_AesFree(&tempAes);
            return ret;
        }

        /* Perform the actual decryption using software AES (simulating SE internal operation) */
        ret = wc_AesGcmDecrypt(&tempAes,
            info->cipher.aesgcm_dec.out,
            info->cipher.aesgcm_dec.in,
            info->cipher.aesgcm_dec.sz,
            info->cipher.aesgcm_dec.iv,
            info->cipher.aesgcm_dec.ivSz,
            info->cipher.aesgcm_dec.authTag,
            info->cipher.aesgcm_dec.authTagSz,
            info->cipher.aesgcm_dec.authIn,
            info->cipher.aesgcm_dec.authInSz);

        wc_AesFree(&tempAes);

        return ret;
    }

#ifdef WOLF_CRYPTO_CB_FREE
    /* Free operation - simulate SE key deletion */
    if (info->algo_type == WC_ALGO_TYPE_FREE &&
        info->free.algo == WC_ALGO_TYPE_CIPHER &&
        info->free.type == WC_CIPHER_AES) {

        Aes* aes = (Aes*)info->free.obj;

        if (aes != NULL && aes->devCtx == cryptoCbAesGcmMockHandle) {
            /* "Delete" key from simulated SE */
            ForceZero(&mockSeKeyOffload, sizeof(mockSeKeyOffload));
            cryptoCbAesGcmFreeCalled++;
        }

        return 0;
    }
#endif

    return CRYPTOCB_UNAVAILABLE;
}

/*
 * Test: End-to-End AES-GCM Offload via CryptoCB
 * This test verifies that:
 * - AES-GCM encryption/decryption operations are routed through CryptoCb
 * - Software AES is bypassed when offload is enabled
 * - Encrypted output and auth tag are correct
 * - Decryption via CryptoCb restores the original plaintext
 */
int test_wc_CryptoCb_AesGcm_EncryptDecrypt(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_SMALL_STACK
    Aes* aes = NULL;
    byte* key = NULL;
    byte* iv = NULL;
    byte* aad = NULL;
    byte* plaintext = NULL;
    byte* ciphertext = NULL;
    byte* decrypted = NULL;
    byte* authTag = NULL;
#else
    Aes aes[1];
    byte key[AES_128_KEY_SIZE];
    byte iv[GCM_NONCE_MID_SZ];
    byte aad[16];
    byte plaintext[32];
    byte ciphertext[32];
    byte decrypted[32];
    byte authTag[AES_BLOCK_SIZE];
#endif
    int ret;
    int i;
    int hasNonZero = 0;

#ifdef WOLFSSL_SMALL_STACK
    aes = WC_ALLOC_AES(NULL);
    key = (byte*)XMALLOC(AES_128_KEY_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    iv = (byte*)XMALLOC(GCM_NONCE_MID_SZ, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    aad = (byte*)XMALLOC(16, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    plaintext = (byte*)XMALLOC(32, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    ciphertext = (byte*)XMALLOC(32, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    decrypted = (byte*)XMALLOC(32, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    authTag = (byte*)XMALLOC(AES_BLOCK_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    if (aes == NULL || key == NULL || iv == NULL || aad == NULL ||
        plaintext == NULL || ciphertext == NULL || decrypted == NULL ||
        authTag == NULL) {
        ret = MEMORY_E;
        goto out;
    }
#endif

    /* Initialize key, iv, aad, plaintext arrays */
    {
        static const byte keyData[AES_128_KEY_SIZE] = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
        };
        static const byte ivData[GCM_NONCE_MID_SZ] = {
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b
        };
        static const byte aadData[16] = {
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
        };
        static const byte plaintextData[32] = {
            0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x2c, 0x20, 0x77,
            0x6f, 0x6c, 0x66, 0x53, 0x53, 0x4c, 0x21, 0x00,
            0x54, 0x65, 0x73, 0x74, 0x20, 0x6d, 0x65, 0x73,
            0x73, 0x61, 0x67, 0x65, 0x20, 0x32, 0x21, 0x00
        };
        XMEMCPY(key, keyData, AES_128_KEY_SIZE);
        XMEMCPY(iv, ivData, GCM_NONCE_MID_SZ);
        XMEMCPY(aad, aadData, 16);
        XMEMCPY(plaintext, plaintextData, 32);
    }

    XMEMSET(aes, 0, sizeof(Aes));
    XMEMSET(&mockSeKeyOffload, 0, sizeof(mockSeKeyOffload));
    XMEMSET(ciphertext, 0, 32);
    XMEMSET(decrypted, 0, 32);
    XMEMSET(authTag, 0, AES_BLOCK_SIZE);

    /* Reset test state */
    cryptoCbAesGcmSetKeyCalled = 0;
    cryptoCbAesGcmEncryptCalled = 0;
    cryptoCbAesGcmDecryptCalled = 0;
    cryptoCbAesGcmFreeCalled = 0;

    /* Register test callback */
    ret = wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_AESGCM_OFFLOAD_DEVID,
                                     test_CryptoCb_AesGcm_Offload_Cb, NULL);
    ExpectIntEQ(ret, 0);

    /* Initialize Aes with device ID */
    ret = wc_AesInit(aes, NULL, TEST_CRYPTOCB_AESGCM_OFFLOAD_DEVID);
    ExpectIntEQ(ret, 0);
    ExpectIntEQ(aes->devId, TEST_CRYPTOCB_AESGCM_OFFLOAD_DEVID);

    /* Set key - should trigger CryptoCB and "import" to mock SE */
    ret = wc_AesGcmSetKey(aes, key, AES_128_KEY_SIZE);
    ExpectIntEQ(ret, 0);

    /* Verify SetKey callback was invoked */
    ExpectIntEQ(cryptoCbAesGcmSetKeyCalled, 1);

    /* Verify handle stored in devCtx */
    ExpectPtrEq(aes->devCtx, cryptoCbAesGcmMockHandle);

    /* Verify key was "imported" to mock SE */
    ExpectIntEQ(mockSeKeyOffload.valid, 1);
    ExpectIntEQ(mockSeKeyOffload.keySz, AES_128_KEY_SIZE);

    /* Verify keylen metadata stored in Aes struct */
    ExpectIntEQ(aes->keylen, AES_128_KEY_SIZE);

    /* Encrypt via wolfCrypt API - should route through CryptoCb */
    ret = wc_AesGcmEncrypt(aes, ciphertext, plaintext, 32,
                           iv, GCM_NONCE_MID_SZ, authTag, AES_BLOCK_SIZE,
                           aad, 16);
    ExpectIntEQ(ret, 0);

    /* Assert: Encrypt callback was invoked */
    ExpectIntEQ(cryptoCbAesGcmEncryptCalled, 1);

    /* Assert: Ciphertext is different from plaintext */
    ExpectIntNE(XMEMCMP(plaintext, ciphertext, 32), 0);

    /* Assert: Auth tag is non-zero */
    hasNonZero = 0;
    for (i = 0; i < AES_BLOCK_SIZE; i++) {
        if (authTag[i] != 0) {
            hasNonZero = 1;
            break;
        }
    }
    ExpectIntEQ(hasNonZero, 1);

    /* Decrypt via wolfCrypt API - should route through CryptoCb */
    ret = wc_AesGcmDecrypt(aes, decrypted, ciphertext, 32,
                           iv, GCM_NONCE_MID_SZ, authTag, AES_BLOCK_SIZE,
                           aad, 16);
    ExpectIntEQ(ret, 0);

    /* Assert: Decrypt callback was invoked */
    ExpectIntEQ(cryptoCbAesGcmDecryptCalled, 1);

    /* Assert: Decrypted plaintext matches original */
    ExpectIntEQ(XMEMCMP(plaintext, decrypted, 32), 0);

#ifdef WOLF_CRYPTO_CB_FREE
    /* Free should trigger callback and "delete" key from mock SE */
    cryptoCbAesGcmFreeCalled = 0;
    wc_AesFree(aes);

    /* Verify free callback invoked */
    ExpectIntEQ(cryptoCbAesGcmFreeCalled, 1);

    /* Verify devCtx cleared */
    ExpectPtrEq(aes->devCtx, NULL);

    /* Verify key was "deleted" from mock SE */
    ExpectIntEQ(mockSeKeyOffload.valid, 0);
#else
    wc_AesFree(aes);
#endif

    /* Cleanup */
    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_AESGCM_OFFLOAD_DEVID);

    /* Verify lifecycle: SetKey -> Encrypt -> Decrypt -> Free */
    ExpectIntEQ(cryptoCbAesGcmSetKeyCalled, 1);
    ExpectIntEQ(cryptoCbAesGcmEncryptCalled, 1);
    ExpectIntEQ(cryptoCbAesGcmDecryptCalled, 1);
#ifdef WOLF_CRYPTO_CB_FREE
    ExpectIntEQ(cryptoCbAesGcmFreeCalled, 1);
#endif

#ifdef WOLFSSL_SMALL_STACK
out:
    WC_FREE_AES(aes, NULL);
    XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(iv, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(aad, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(plaintext, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(ciphertext, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(decrypted, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(authTag, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    return EXPECT_RESULT();
}

#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_AES_SETKEY && !NO_AES && HAVE_AESGCM */


/*----------------------------------------------------------------------------*
 | CryptoCB AES-CFB End-to-End Offload Test
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && !defined(NO_AES) && defined(WOLFSSL_AES_CFB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES)

#if defined(WOLFSSL_AES_128)

#define TEST_CRYPTOCB_AESCFB_DEVID  10

static int cryptoCbAesCfbEncryptCalled = 0;
static int cryptoCbAesCfbDecryptCalled = 0;

/* Mock CryptoCB callback that "offloads" AES-CFB.  It routes the request back
 * to the software implementation, temporarily setting devId to INVALID_DEVID
 * so the nested wc_AesCfb*crypt() call runs in software instead of recursing
 * into the callback. */
static int test_CryptoCb_AesCfb_Cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)ctx;

    if (devId != TEST_CRYPTOCB_AESCFB_DEVID)
        return CRYPTOCB_UNAVAILABLE;

    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
        info->cipher.type == WC_CIPHER_AES_CFB) {
        Aes* aes = info->cipher.aescfb.aes;
        int ret;

        if (aes == NULL)
            return BAD_FUNC_ARG;

        /* run software, no recursion */
        aes->devId = INVALID_DEVID;
        if (info->cipher.enc) {
            cryptoCbAesCfbEncryptCalled++;
            ret = wc_AesCfbEncrypt(aes, info->cipher.aescfb.out,
                info->cipher.aescfb.in, info->cipher.aescfb.sz);
        }
#ifdef HAVE_AES_DECRYPT
        else {
            cryptoCbAesCfbDecryptCalled++;
            ret = wc_AesCfbDecrypt(aes, info->cipher.aescfb.out,
                info->cipher.aescfb.in, info->cipher.aescfb.sz);
        }
#else
        else {
            ret = NOT_COMPILED_IN;
        }
#endif
        aes->devId = TEST_CRYPTOCB_AESCFB_DEVID;

        return ret;
    }

    return CRYPTOCB_UNAVAILABLE;
}
#endif /* WOLFSSL_AES_128 */

/*
 * Test: End-to-End AES-CFB Offload via CryptoCB
 * Verifies that wc_AesCfbEncrypt/Decrypt route through a registered CryptoCB
 * device, that the callback is invoked for both directions, that the offloaded
 * ciphertext matches a software-only reference (correctness), and that the
 * offloaded round-trip recovers the plaintext.
 */
int test_wc_CryptoCb_AesCfb_EncryptDecrypt(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_AES_128)
    Aes enc;
#ifdef HAVE_AES_DECRYPT
    Aes dec;
#endif
    static const byte key[AES_128_KEY_SIZE] = {
        0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c
    };
    static const byte iv[WC_AES_BLOCK_SIZE] = {
        0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f
    };
    static const byte plain[2 * WC_AES_BLOCK_SIZE] = {
        0x6b,0xc1,0xbe,0xe2, 0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11, 0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57, 0x1e,0x03,0xac,0x9c,
        0x9e,0xb7,0x6f,0xac, 0x45,0xaf,0x8e,0x51
    };
    byte refCipher[2 * WC_AES_BLOCK_SIZE];
    byte cipher[2 * WC_AES_BLOCK_SIZE];
    byte decrypted[2 * WC_AES_BLOCK_SIZE];
    int devRegistered = 0;

    XMEMSET(&enc, 0, sizeof(enc));
#ifdef HAVE_AES_DECRYPT
    XMEMSET(&dec, 0, sizeof(dec));
#endif
    XMEMSET(refCipher, 0, sizeof(refCipher));
    XMEMSET(cipher, 0, sizeof(cipher));
    XMEMSET(decrypted, 0, sizeof(decrypted));

    cryptoCbAesCfbEncryptCalled = 0;
    cryptoCbAesCfbDecryptCalled = 0;

    /* Software-only reference ciphertext (no devId, no callback). */
    ExpectIntEQ(wc_AesInit(&enc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&enc, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesCfbEncrypt(&enc, refCipher, plain, sizeof(plain)), 0);
    wc_AesFree(&enc);
    XMEMSET(&enc, 0, sizeof(enc));

    /* Register the offload callback. */
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_AESCFB_DEVID,
        test_CryptoCb_AesCfb_Cb, NULL), 0);
    if (EXPECT_SUCCESS())
        devRegistered = 1;

    /* Both contexts carry the offload devId so the AES-CFB calls route through
     * the callback. */
    ExpectIntEQ(wc_AesInit(&enc, NULL, TEST_CRYPTOCB_AESCFB_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&enc, key, sizeof(key), iv, AES_ENCRYPTION), 0);
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesInit(&dec, NULL, TEST_CRYPTOCB_AESCFB_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&dec, key, sizeof(key), iv, AES_ENCRYPTION), 0);
#endif

    /* Encrypt - must route through the callback and match the SW reference. */
    ExpectIntEQ(wc_AesCfbEncrypt(&enc, cipher, plain, sizeof(plain)), 0);
    ExpectIntEQ(cryptoCbAesCfbEncryptCalled, 1);
    ExpectBufEQ(cipher, refCipher, sizeof(refCipher));

#ifdef HAVE_AES_DECRYPT
    /* Decrypt - must route through the callback and recover the plaintext. */
    ExpectIntEQ(wc_AesCfbDecrypt(&dec, decrypted, cipher, sizeof(cipher)), 0);
    ExpectIntEQ(cryptoCbAesCfbDecryptCalled, 1);
    ExpectBufEQ(decrypted, plain, sizeof(plain));
#endif

    wc_AesFree(&enc);
#ifdef HAVE_AES_DECRYPT
    wc_AesFree(&dec);
#endif

    if (devRegistered)
        wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_AESCFB_DEVID);
#endif /* WOLFSSL_AES_128 */
    return EXPECT_RESULT();
}

#endif /* WOLF_CRYPTO_CB && !NO_AES && WOLFSSL_AES_CFB && !WOLF_CRYPTO_CB_ONLY_AES */


/*----------------------------------------------------------------------------*
 | CryptoCB AES-OFB End-to-End Offload Test
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && !defined(NO_AES) && defined(WOLFSSL_AES_OFB) && \
    !defined(WOLF_CRYPTO_CB_ONLY_AES)

#if defined(WOLFSSL_AES_128)

#define TEST_CRYPTOCB_AESOFB_DEVID  11

static int cryptoCbAesOfbEncryptCalled = 0;
static int cryptoCbAesOfbDecryptCalled = 0;

/* Mock CryptoCB callback that "offloads" AES-OFB.  It routes the request back
 * to the software implementation, temporarily setting devId to INVALID_DEVID
 * so the nested wc_AesOfb*crypt() call runs in software instead of recursing
 * into the callback. */
static int test_CryptoCb_AesOfb_Cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)ctx;

    if (devId != TEST_CRYPTOCB_AESOFB_DEVID)
        return CRYPTOCB_UNAVAILABLE;

    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
        info->cipher.type == WC_CIPHER_AES_OFB) {
        Aes* aes = info->cipher.aesofb.aes;
        int ret;

        if (aes == NULL)
            return BAD_FUNC_ARG;

        /* run software, no recursion */
        aes->devId = INVALID_DEVID;
        if (info->cipher.enc) {
            cryptoCbAesOfbEncryptCalled++;
            ret = wc_AesOfbEncrypt(aes, info->cipher.aesofb.out,
                info->cipher.aesofb.in, info->cipher.aesofb.sz);
        }
#ifdef HAVE_AES_DECRYPT
        else {
            cryptoCbAesOfbDecryptCalled++;
            ret = wc_AesOfbDecrypt(aes, info->cipher.aesofb.out,
                info->cipher.aesofb.in, info->cipher.aesofb.sz);
        }
#else
        else {
            ret = NOT_COMPILED_IN;
        }
#endif
        aes->devId = TEST_CRYPTOCB_AESOFB_DEVID;

        return ret;
    }

    return CRYPTOCB_UNAVAILABLE;
}
#endif /* WOLFSSL_AES_128 */

/*
 * Test: End-to-End AES-OFB Offload via CryptoCB
 * Verifies that wc_AesOfbEncrypt/Decrypt route through a registered CryptoCB
 * device, that the callback is invoked for both directions, that the offloaded
 * ciphertext matches a software-only reference (correctness), and that the
 * offloaded round-trip recovers the plaintext.
 */
int test_wc_CryptoCb_AesOfb_EncryptDecrypt(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_AES_128)
    Aes enc;
#ifdef HAVE_AES_DECRYPT
    Aes dec;
#endif
    static const byte key[AES_128_KEY_SIZE] = {
        0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
        0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c
    };
    static const byte iv[WC_AES_BLOCK_SIZE] = {
        0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f
    };
    static const byte plain[2 * WC_AES_BLOCK_SIZE] = {
        0x6b,0xc1,0xbe,0xe2, 0x2e,0x40,0x9f,0x96,
        0xe9,0x3d,0x7e,0x11, 0x73,0x93,0x17,0x2a,
        0xae,0x2d,0x8a,0x57, 0x1e,0x03,0xac,0x9c,
        0x9e,0xb7,0x6f,0xac, 0x45,0xaf,0x8e,0x51
    };
    byte refCipher[2 * WC_AES_BLOCK_SIZE];
    byte cipher[2 * WC_AES_BLOCK_SIZE];
    byte decrypted[2 * WC_AES_BLOCK_SIZE];
    int devRegistered = 0;

    XMEMSET(&enc, 0, sizeof(enc));
#ifdef HAVE_AES_DECRYPT
    XMEMSET(&dec, 0, sizeof(dec));
#endif
    XMEMSET(refCipher, 0, sizeof(refCipher));
    XMEMSET(cipher, 0, sizeof(cipher));
    XMEMSET(decrypted, 0, sizeof(decrypted));

    cryptoCbAesOfbEncryptCalled = 0;
    cryptoCbAesOfbDecryptCalled = 0;

    /* Software-only reference ciphertext (no devId, no callback). */
    ExpectIntEQ(wc_AesInit(&enc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&enc, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    ExpectIntEQ(wc_AesOfbEncrypt(&enc, refCipher, plain, sizeof(plain)), 0);
    wc_AesFree(&enc);
    XMEMSET(&enc, 0, sizeof(enc));

    /* Register the offload callback. */
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_AESOFB_DEVID,
        test_CryptoCb_AesOfb_Cb, NULL), 0);
    if (EXPECT_SUCCESS())
        devRegistered = 1;

    /* Both contexts carry the offload devId so the AES-OFB calls route through
     * the callback. */
    ExpectIntEQ(wc_AesInit(&enc, NULL, TEST_CRYPTOCB_AESOFB_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&enc, key, sizeof(key), iv, AES_ENCRYPTION), 0);
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesInit(&dec, NULL, TEST_CRYPTOCB_AESOFB_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&dec, key, sizeof(key), iv, AES_ENCRYPTION), 0);
#endif

    /* Encrypt - must route through the callback and match the SW reference. */
    ExpectIntEQ(wc_AesOfbEncrypt(&enc, cipher, plain, sizeof(plain)), 0);
    ExpectIntEQ(cryptoCbAesOfbEncryptCalled, 1);
    ExpectBufEQ(cipher, refCipher, sizeof(refCipher));

#ifdef HAVE_AES_DECRYPT
    /* Decrypt - must route through the callback and recover the plaintext. */
    ExpectIntEQ(wc_AesOfbDecrypt(&dec, decrypted, cipher, sizeof(cipher)), 0);
    ExpectIntEQ(cryptoCbAesOfbDecryptCalled, 1);
    ExpectBufEQ(decrypted, plain, sizeof(plain));
#endif

    wc_AesFree(&enc);
#ifdef HAVE_AES_DECRYPT
    wc_AesFree(&dec);
#endif

    if (devRegistered)
        wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_AESOFB_DEVID);
#endif /* WOLFSSL_AES_128 */
    return EXPECT_RESULT();
}

#endif /* WOLF_CRYPTO_CB && !NO_AES && WOLFSSL_AES_OFB && !WOLF_CRYPTO_CB_ONLY_AES */


/*----------------------------------------------------------------------------*
 | CryptoCB AES-XTS Tests
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    defined(WOLFSSL_AES_128) && !defined(WOLF_CRYPTO_CB_ONLY_AES)

#include <wolfssl/wolfcrypt/cryptocb.h>

#define TEST_CRYPTOCB_AESXTS_DEVID 17

static int cbXtsCalled[3];      /* handled calls per wc_AesXtsOp */
static int cbXtsDeclineOp = -1; /* op the device declines */
static int cbXtsPendingOp = -1; /* op the device answers with WC_PENDING_E */
static XtsAes* cbXtsSoft = NULL; /* the device's own copy of the key */

/* Mock device: runs each op on its own software copy of the key, so it also
 * serves a key that has no software schedule in the caller's XtsAes. */
static int test_CryptoCb_AesXts_Cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    int op;
    int enc;
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    (void)ctx;

    if (devId != TEST_CRYPTOCB_AESXTS_DEVID ||
            info->algo_type != WC_ALGO_TYPE_CIPHER ||
            info->cipher.type != WC_CIPHER_AES_XTS || cbXtsSoft == NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    op = info->cipher.aesxts.op;
    enc = info->cipher.enc;
    if (info->cipher.aesxts.tweak != &info->cipher.aesxts.xaes->tweak)
        return BAD_FUNC_ARG;
    if (op == cbXtsPendingOp)
        return WC_NO_ERR_TRACE(WC_PENDING_E);
    if (op == cbXtsDeclineOp)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    if (op == WC_AES_XTS_OP_ONESHOT) {
        if (enc)
            ret = wc_AesXtsEncrypt(cbXtsSoft, info->cipher.aesxts.out,
                info->cipher.aesxts.in, info->cipher.aesxts.sz,
                info->cipher.aesxts.i, info->cipher.aesxts.iSz);
    #ifdef HAVE_AES_DECRYPT
        else
            ret = wc_AesXtsDecrypt(cbXtsSoft, info->cipher.aesxts.out,
                info->cipher.aesxts.in, info->cipher.aesxts.sz,
                info->cipher.aesxts.i, info->cipher.aesxts.iSz);
    #endif
    }
#ifdef WOLFSSL_AESXTS_STREAM
    else if (op == WC_AES_XTS_OP_INIT) {
        if (enc)
            ret = wc_AesXtsEncryptInit(cbXtsSoft, info->cipher.aesxts.i,
                info->cipher.aesxts.iSz, info->cipher.aesxts.stream);
    #ifdef HAVE_AES_DECRYPT
        else
            ret = wc_AesXtsDecryptInit(cbXtsSoft, info->cipher.aesxts.i,
                info->cipher.aesxts.iSz, info->cipher.aesxts.stream);
    #endif
    }
    else if (op == WC_AES_XTS_OP_UPDATE) {
        /* The caller keeps the byte count, so work on a copy. */
        XtsAesStreamData st = *info->cipher.aesxts.stream;
        word32 sz = info->cipher.aesxts.sz;
        int last = (sz % WC_AES_BLOCK_SIZE) != 0;

        if (enc)
            ret = last ? wc_AesXtsEncryptFinal(cbXtsSoft,
                             info->cipher.aesxts.out, info->cipher.aesxts.in,
                             sz, &st) :
                         wc_AesXtsEncryptUpdate(cbXtsSoft,
                             info->cipher.aesxts.out, info->cipher.aesxts.in,
                             sz, &st);
    #ifdef HAVE_AES_DECRYPT
        else
            ret = last ? wc_AesXtsDecryptFinal(cbXtsSoft,
                             info->cipher.aesxts.out, info->cipher.aesxts.in,
                             sz, &st) :
                         wc_AesXtsDecryptUpdate(cbXtsSoft,
                             info->cipher.aesxts.out, info->cipher.aesxts.in,
                             sz, &st);
    #endif
        if (ret == 0) {
            XMEMCPY(info->cipher.aesxts.stream->tweak_block, st.tweak_block,
                WC_AES_BLOCK_SIZE);
        }
    }
#endif /* WOLFSSL_AESXTS_STREAM */

    if (ret == 0 && op >= 0 && op < 3)
        cbXtsCalled[op]++;
    return ret;
}

#ifdef WOLFSSL_AESXTS_STREAM
/* Init, a two-block update and a final with the rest. */
static int test_CryptoCb_AesXts_Stream(XtsAes* xaes, int enc, byte* out,
    const byte* in, word32 sz, const byte* tweak)
{
    XtsAesStreamData xtsStream;
    word32 two = 2 * WC_AES_BLOCK_SIZE;
    int ret;

#ifdef HAVE_AES_DECRYPT
    if (!enc) {
        ret = wc_AesXtsDecryptInit(xaes, tweak, WC_AES_BLOCK_SIZE, &xtsStream);
        if (ret == 0)
            ret = wc_AesXtsDecryptUpdate(xaes, out, in, two, &xtsStream);
        if (ret == 0)
            ret = wc_AesXtsDecryptFinal(xaes, out + two, in + two, sz - two,
                &xtsStream);
        return ret;
    }
#endif
    (void)enc;
    ret = wc_AesXtsEncryptInit(xaes, tweak, WC_AES_BLOCK_SIZE, &xtsStream);
    if (ret == 0)
        ret = wc_AesXtsEncryptUpdate(xaes, out, in, two, &xtsStream);
    if (ret == 0)
        ret = wc_AesXtsEncryptFinal(xaes, out + two, in + two, sz - two,
            &xtsStream);
    return ret;
}
#endif

int test_wc_CryptoCb_AesXts(void)
{
    EXPECT_DECLS;
    WOLFSSL_SMALL_STACK_STATIC const byte key[2 * AES_128_KEY_SIZE] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
        0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f
    };
    WOLFSSL_SMALL_STACK_STATIC const byte tweak[WC_AES_BLOCK_SIZE] = {
        0x9a, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    XtsAes soft;
    XtsAes xaes;
#ifdef WOLFSSL_AESXTS_STREAM
    XtsAesStreamData xtsStream;
#endif
    byte msg[4 * WC_AES_BLOCK_SIZE + 5];
    byte ref[sizeof(msg)];
    byte out[sizeof(msg)];
    int devRegistered = 0;
    word32 j;

    for (j = 0; j < (word32)sizeof(msg); j++)
        msg[j] = (byte)(j * 7);
    XMEMSET(cbXtsCalled, 0, sizeof(cbXtsCalled));
    cbXtsDeclineOp = -1;
    cbXtsPendingOp = -1;
    XMEMSET(&soft, 0, sizeof(soft));
    XMEMSET(&xaes, 0, sizeof(xaes));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_AESXTS_DEVID,
        test_CryptoCb_AesXts_Cb, NULL), 0);
    if (EXPECT_SUCCESS())
        devRegistered = 1;

    /* Encrypt: software reference and the device's copy of the key. */
    ExpectIntEQ(wc_AesXtsSetKey(&soft, key, sizeof(key), AES_ENCRYPTION, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsEncrypt(&soft, ref, msg, sizeof(msg), tweak,
        sizeof(tweak)), 0);
    cbXtsSoft = &soft;
    ExpectIntEQ(wc_AesXtsSetKey(&xaes, key, sizeof(key), AES_ENCRYPTION, NULL,
        TEST_CRYPTOCB_AESXTS_DEVID), 0);

    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesXtsEncrypt(&xaes, out, msg, sizeof(msg), tweak,
        sizeof(tweak)), 0);
    ExpectBufEQ(out, ref, sizeof(ref));
    ExpectIntEQ(cbXtsCalled[WC_AES_XTS_OP_ONESHOT], 1);

    ExpectIntEQ(wc_AesXtsEncrypt(&xaes, out, msg, sizeof(msg), NULL,
        sizeof(tweak)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    cbXtsPendingOp = WC_AES_XTS_OP_ONESHOT;
    ExpectIntEQ(wc_AesXtsEncrypt(&xaes, out, msg, sizeof(msg), tweak,
        sizeof(tweak)), WC_NO_ERR_TRACE(BAD_STATE_E));
    cbXtsPendingOp = -1;
    ExpectIntEQ(cbXtsCalled[WC_AES_XTS_OP_ONESHOT], 1);

#ifdef WOLFSSL_AESXTS_STREAM
    /* INIT declined: software encrypts the tweak, the device does the rest. */
    cbXtsDeclineOp = WC_AES_XTS_OP_INIT;
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(test_CryptoCb_AesXts_Stream(&xaes, 1, out, msg, sizeof(msg),
        tweak), 0);
    ExpectBufEQ(out, ref, sizeof(ref));
    ExpectIntEQ(cbXtsCalled[WC_AES_XTS_OP_INIT], 0);
    ExpectIntEQ(cbXtsCalled[WC_AES_XTS_OP_UPDATE], 2);

    /* UPDATE declined: the device encrypts the tweak, software the data. */
    cbXtsDeclineOp = WC_AES_XTS_OP_UPDATE;
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(test_CryptoCb_AesXts_Stream(&xaes, 1, out, msg, sizeof(msg),
        tweak), 0);
    ExpectBufEQ(out, ref, sizeof(ref));
    ExpectIntEQ(cbXtsCalled[WC_AES_XTS_OP_INIT], 1);
    cbXtsDeclineOp = -1;
#endif

    /* A key with no software schedule works through the device only. */
    xaes.aes.rounds = 0;
    xaes.tweak.rounds = 0;
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesXtsEncrypt(&xaes, out, msg, sizeof(msg), tweak,
        sizeof(tweak)), 0);
    ExpectBufEQ(out, ref, sizeof(ref));
    cbXtsDeclineOp = WC_AES_XTS_OP_ONESHOT;
    ExpectIntEQ(wc_AesXtsEncrypt(&xaes, out, msg, sizeof(msg), tweak,
        sizeof(tweak)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WOLFSSL_AESXTS_STREAM
    cbXtsDeclineOp = WC_AES_XTS_OP_UPDATE;
    ExpectIntEQ(test_CryptoCb_AesXts_Stream(&xaes, 1, out, msg, sizeof(msg),
        tweak), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    cbXtsDeclineOp = -1;
    wc_AesXtsFree(&xaes);
    wc_AesXtsFree(&soft);

#ifdef HAVE_AES_DECRYPT
    /* Decrypt. */
    XMEMSET(&soft, 0, sizeof(soft));
    XMEMSET(&xaes, 0, sizeof(xaes));
    ExpectIntEQ(wc_AesXtsSetKey(&soft, key, sizeof(key), AES_DECRYPTION, NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesXtsSetKey(&xaes, key, sizeof(key), AES_DECRYPTION, NULL,
        TEST_CRYPTOCB_AESXTS_DEVID), 0);
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(wc_AesXtsDecrypt(&xaes, out, ref, sizeof(ref), tweak,
        sizeof(tweak)), 0);
    ExpectBufEQ(out, msg, sizeof(msg));
    ExpectIntEQ(wc_AesXtsDecrypt(&xaes, out, ref, sizeof(ref), NULL,
        sizeof(tweak)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WOLFSSL_AESXTS_STREAM
    XMEMSET(out, 0, sizeof(out));
    ExpectIntEQ(test_CryptoCb_AesXts_Stream(&xaes, 0, out, ref, sizeof(ref),
        tweak), 0);
    ExpectBufEQ(out, msg, sizeof(msg));

    /* A pending xtsStream step fails without advancing the byte count. */
    ExpectIntEQ(wc_AesXtsDecryptInit(&xaes, tweak, sizeof(tweak),
        &xtsStream), 0);
    cbXtsPendingOp = WC_AES_XTS_OP_UPDATE;
    ExpectIntEQ(wc_AesXtsDecryptUpdate(&xaes, out, ref, WC_AES_BLOCK_SIZE,
        &xtsStream), WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(xtsStream.bytes_crypted_with_this_tweak, 0);
    cbXtsPendingOp = WC_AES_XTS_OP_INIT;
    ExpectIntEQ(wc_AesXtsDecryptInit(&xaes, tweak, sizeof(tweak), &xtsStream),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_AesXtsDecryptInit(&xaes, NULL, sizeof(tweak), &xtsStream),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    cbXtsPendingOp = -1;
#endif
    wc_AesXtsFree(&xaes);
    wc_AesXtsFree(&soft);
#endif /* HAVE_AES_DECRYPT */

    cbXtsSoft = NULL;
    if (devRegistered)
        wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_AESXTS_DEVID);
    return EXPECT_RESULT();
}

#endif /* WOLF_CRYPTO_CB && !NO_AES && WOLFSSL_AES_XTS && WOLFSSL_AES_128 &&
        * !WOLF_CRYPTO_CB_ONLY_AES */


/*----------------------------------------------------------------------------*
 | CryptoCB AES-GCM TLS 1.3 Key Zeroing Tests
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_AES_SETKEY) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)

#define TEST_TLS13_ZERO_DEVID  9
#define TEST_TLS13_ZERO_MAX_SLOTS  16

typedef struct {
    byte key[AES_256_KEY_SIZE];
    word32 keySz;
    int valid;
} Tls13ZeroKeySlot;

static Tls13ZeroKeySlot tls13ZeroSlots[TEST_TLS13_ZERO_MAX_SLOTS];
static word32 tls13ZeroSlotCount = 0;

/* Try to reclaim a slot previously invalidated by the FREE path
 * (valid == 0) before expanding the pool.  Without this, a long-running
 * handshake + multiple KeyUpdate cycles can exhaust TEST_TLS13_ZERO_MAX_SLOTS
 * even though most slots have been freed. */
static Tls13ZeroKeySlot* tls13Zero_AllocSlot(void)
{
    word32 i;
    for (i = 0; i < tls13ZeroSlotCount; i++) {
        if (!tls13ZeroSlots[i].valid)
            return &tls13ZeroSlots[i];
    }
    if (tls13ZeroSlotCount >= (word32)TEST_TLS13_ZERO_MAX_SLOTS)
        return NULL;
    return &tls13ZeroSlots[tls13ZeroSlotCount++];
}

static int test_Tls13Zero_CryptoCb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)ctx;

    if (devId != TEST_TLS13_ZERO_DEVID)
        return CRYPTOCB_UNAVAILABLE;

    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
        info->cipher.type == WC_CIPHER_AES &&
        info->cipher.aessetkey.aes != NULL) {

        Aes* aes = info->cipher.aessetkey.aes;
        const byte* key = info->cipher.aessetkey.key;
        word32 keySz = info->cipher.aessetkey.keySz;
        Tls13ZeroKeySlot* slot;

        if (key == NULL || keySz == 0 || keySz > AES_256_KEY_SIZE)
            return BAD_FUNC_ARG;

        {
            word32 i;
            byte nonzero = 0;
            for (i = 0; i < keySz; i++)
                nonzero |= key[i];
            if (nonzero == 0)
                return WC_NO_ERR_TRACE(BAD_STATE_E);
        }

        slot = tls13Zero_AllocSlot();
        if (slot == NULL)
            return MEMORY_E;

        XMEMCPY(slot->key, key, keySz);
        slot->keySz = keySz;
        slot->valid = 1;
        aes->devCtx = slot;
        return 0;
    }

    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
        info->cipher.type == WC_CIPHER_AES_GCM &&
        info->cipher.enc) {

        Aes* aes = info->cipher.aesgcm_enc.aes;
        Tls13ZeroKeySlot* slot;
        Aes tempAes;
        int ret;

        if (aes == NULL || aes->devCtx == NULL)
            return BAD_FUNC_ARG;

        slot = (Tls13ZeroKeySlot*)aes->devCtx;
        if (!slot->valid)
            return BAD_STATE_E;

        ret = wc_AesInit(&tempAes, NULL, INVALID_DEVID);
        if (ret != 0) return ret;
        ret = wc_AesGcmSetKey(&tempAes, slot->key, slot->keySz);
        if (ret != 0) { wc_AesFree(&tempAes); return ret; }
        ret = wc_AesGcmEncrypt(&tempAes,
            info->cipher.aesgcm_enc.out,
            info->cipher.aesgcm_enc.in,
            info->cipher.aesgcm_enc.sz,
            info->cipher.aesgcm_enc.iv,
            info->cipher.aesgcm_enc.ivSz,
            info->cipher.aesgcm_enc.authTag,
            info->cipher.aesgcm_enc.authTagSz,
            info->cipher.aesgcm_enc.authIn,
            info->cipher.aesgcm_enc.authInSz);
        wc_AesFree(&tempAes);
        return ret;
    }

    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
        info->cipher.type == WC_CIPHER_AES_GCM &&
        !info->cipher.enc) {

        Aes* aes = info->cipher.aesgcm_dec.aes;
        Tls13ZeroKeySlot* slot;
        Aes tempAes;
        int ret;

        if (aes == NULL || aes->devCtx == NULL)
            return BAD_FUNC_ARG;

        slot = (Tls13ZeroKeySlot*)aes->devCtx;
        if (!slot->valid)
            return BAD_STATE_E;

        ret = wc_AesInit(&tempAes, NULL, INVALID_DEVID);
        if (ret != 0) return ret;
        ret = wc_AesGcmSetKey(&tempAes, slot->key, slot->keySz);
        if (ret != 0) { wc_AesFree(&tempAes); return ret; }
        ret = wc_AesGcmDecrypt(&tempAes,
            info->cipher.aesgcm_dec.out,
            info->cipher.aesgcm_dec.in,
            info->cipher.aesgcm_dec.sz,
            info->cipher.aesgcm_dec.iv,
            info->cipher.aesgcm_dec.ivSz,
            info->cipher.aesgcm_dec.authTag,
            info->cipher.aesgcm_dec.authTagSz,
            info->cipher.aesgcm_dec.authIn,
            info->cipher.aesgcm_dec.authInSz);
        wc_AesFree(&tempAes);
        return ret;
    }

#ifdef WOLF_CRYPTO_CB_FREE
    if (info->algo_type == WC_ALGO_TYPE_FREE &&
        info->free.algo == WC_ALGO_TYPE_CIPHER &&
        info->free.type == WC_CIPHER_AES) {

        Aes* aes = (Aes*)info->free.obj;
        if (aes != NULL && aes->devCtx != NULL) {
            Tls13ZeroKeySlot* slot = (Tls13ZeroKeySlot*)aes->devCtx;
            ForceZero(slot, sizeof(*slot));
            aes->devCtx = NULL;
        }
        return 0;
    }
#endif

    return CRYPTOCB_UNAVAILABLE;
}

/* Test helper; not constant-time.  Fine for zero-fill assertions in unit
 * tests, NOT for comparing secrets. */
static int isBufferAllZero(const byte* buf, word32 sz)
{
    word32 i;
    for (i = 0; i < sz; i++) {
        if (buf[i] != 0)
            return 0;
    }
    return 1;
}

#if defined(WOLFSSL_EARLY_DATA) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_TICKET_HAVE_ID) && !defined(NO_SESSION_CACHE) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
static int test_tls13_rejected_early_data_offload(void)
{
    EXPECT_DECLS;
    WOLFSSL_CTX *ctx_c = NULL, *ctx_s = NULL;
    WOLFSSL *ssl_c = NULL, *ssl_s = NULL;
    WOLFSSL_SESSION* session = NULL;
    struct test_memio_ctx io;
    byte ticketKeys[WOLFSSL_TICKET_KEYS_SZ];
    char msg[] = "early";
    char buf[64];
    int written = 0;
    int earlyRead = 0;

    XMEMSET(&io, 0, sizeof(io));
    ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c,
        "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"), WOLFSSL_SUCCESS);
    ExpectIntGE(wolfSSL_set_max_early_data(ssl_s, sizeof(buf)), 0);
    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
    ExpectIntEQ(wolfSSL_read(ssl_c, buf, sizeof(buf)), -1);
    ExpectIntEQ(wolfSSL_get_error(ssl_c, -1), WOLFSSL_ERROR_WANT_READ);
    ExpectNotNull(session = wolfSSL_get1_session(ssl_c));
    ExpectIntEQ(wolfSSL_CTX_get_tlsext_ticket_keys(ctx_s, ticketKeys,
        sizeof(ticketKeys)), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_s);
    ssl_c = ssl_s = NULL;
    ctx_s = NULL;
    XMEMSET(&io, 0, sizeof(io));
    ExpectIntEQ(test_memio_setup(&io, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
        wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);
    ExpectIntEQ(wolfSSL_CTX_set_tlsext_ticket_keys(ctx_s, ticketKeys,
        sizeof(ticketKeys)), WOLFSSL_SUCCESS);
    ExpectIntGE(wolfSSL_set_max_early_data(ssl_s, sizeof(buf)), 0);
    ExpectIntEQ(wolfSSL_set_session(ssl_c, session), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_c, TEST_TLS13_ZERO_DEVID), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c,
        "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"), WOLFSSL_SUCCESS);
    if (EXPECT_SUCCESS()) {
        /* Make the ticket predate the server context. */
        ctx_s->ticketStartTime += 5000;
        ExpectIntEQ(wolfSSL_write_early_data(ssl_c, msg, sizeof(msg),
            &written), (int)sizeof(msg));
        ExpectIntEQ(written, (int)sizeof(msg));
        (void)wolfSSL_read_early_data(ssl_s, buf, sizeof(buf), &earlyRead);
        ExpectIntEQ(earlyRead, 0);
        ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);
        ExpectIntEQ(wolfSSL_session_reused(ssl_c), 1);
        ExpectTrue(ssl_c->encrypt.aes != NULL &&
            ssl_c->encrypt.aes->devCtx != NULL);
    }

    wolfSSL_SESSION_free(session);
    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
    ForceZero(ticketKeys, sizeof(ticketKeys));
    return EXPECT_RESULT();
}
#endif

#endif /* WOLF_CRYPTO_CB && WOLF_CRYPTO_CB_AES_SETKEY && !NO_AES && HAVE_AESGCM
        * && WOLFSSL_TLS13 && HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES
        * && !NO_WOLFSSL_CLIENT && !NO_WOLFSSL_SERVER */

int test_wc_CryptoCb_Tls13_Key_Zero_After_Offload(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_AES_SETKEY) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    byte msg[] = "hello";
    byte reply[sizeof(msg)];
    word32 keySz;
    word32 ivSz;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));
    XMEMSET(tls13ZeroSlots, 0, sizeof(tls13ZeroSlots));
    tls13ZeroSlotCount = 0;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_TLS13_ZERO_DEVID,
                test_Tls13Zero_CryptoCb, NULL), 0);

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    ExpectIntEQ(wolfSSL_CTX_SetDevId(ctx_c, TEST_TLS13_ZERO_DEVID),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_SetDevId(ctx_s, TEST_TLS13_ZERO_DEVID),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_c, TEST_TLS13_ZERO_DEVID),
                WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetDevId(ssl_s, TEST_TLS13_ZERO_DEVID),
                WOLFSSL_SUCCESS);

    /* Pin the ciphersuite to AES-GCM.  The zeroing under test is gated on
     * AES offload (devCtx set by our CryptoCB); negotiating ChaCha20 or
     * any non-AES suite leaves encrypt.aes / decrypt.aes unset and turns
     * the test into either a no-op (offload never runs) or a crash when
     * we later dereference ssl_c->encrypt.aes.  Offer both AES-GCM sizes
     * so the pin succeeds regardless of WOLFSSL_AES_128 / WOLFSSL_AES_256
     * build configuration. */
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c,
        "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s,
        "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    if (ssl_c != NULL && ssl_s != NULL) {
        keySz = ssl_c->specs.key_size;
        ivSz  = ssl_c->specs.iv_size;
        ExpectTrue(keySz > 0);
        ExpectTrue(ivSz  > 0);

        ExpectTrue(isBufferAllZero(ssl_c->keys.client_write_key, keySz));
        ExpectTrue(isBufferAllZero(ssl_c->keys.server_write_key, keySz));
        ExpectTrue(isBufferAllZero(ssl_s->keys.client_write_key, keySz));
        ExpectTrue(isBufferAllZero(ssl_s->keys.server_write_key, keySz));

        /* The static IVs must be preserved: BuildTls13Nonce() reads
         * keys->aead_{enc,dec}_imp_IV on every AEAD record to build the
         * per-record nonce (RFC 8446 Section 5.3).  If a future change
         * starts zeroing these, both peers in this memio test would
         * silently agree on a degenerate all-zero IV and the handshake
         * would still pass, but the resulting wire format is
         * non-interoperable with any unpatched TLS 1.3 peer.  Assert
         * both the source buffers (client/server_write_IV) and the
         * AEAD copies BuildTls13Nonce() actually reads stay populated,
         * so a regression that zeroes either one is caught here. */
        ExpectTrue(!isBufferAllZero(ssl_c->keys.client_write_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_c->keys.server_write_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.client_write_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.server_write_IV, ivSz));

        ExpectTrue(!isBufferAllZero(ssl_c->keys.aead_enc_imp_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_c->keys.aead_dec_imp_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.aead_enc_imp_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.aead_dec_imp_IV, ivSz));

        /* Guard the Aes pointer dereferences: even though the Expect*
         * macros short-circuit after a prior failure via EXPECT_SUCCESS(),
         * a handshake that succeeded but negotiated a non-AES suite
         * would leave these NULL while _ret is still TEST_SUCCESS. */
        ExpectNotNull(ssl_c->encrypt.aes);
        ExpectNotNull(ssl_c->decrypt.aes);
        ExpectNotNull(ssl_s->encrypt.aes);
        ExpectNotNull(ssl_s->decrypt.aes);
        if (ssl_c->encrypt.aes && ssl_c->decrypt.aes &&
            ssl_s->encrypt.aes && ssl_s->decrypt.aes) {
            ExpectPtrNE(ssl_c->encrypt.aes->devCtx, NULL);
            ExpectPtrNE(ssl_c->decrypt.aes->devCtx, NULL);
            ExpectPtrNE(ssl_s->encrypt.aes->devCtx, NULL);
            ExpectPtrNE(ssl_s->decrypt.aes->devCtx, NULL);
        }

        ExpectIntEQ(wolfSSL_write(ssl_c, msg, sizeof(msg)),
                    (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_s, reply, sizeof(reply)),
                    (int)sizeof(msg));
        ExpectIntEQ(XMEMCMP(msg, reply, sizeof(msg)), 0);

        ExpectIntEQ(wolfSSL_write(ssl_s, msg, sizeof(msg)),
                    (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_c, reply, sizeof(reply)),
                    (int)sizeof(msg));
        ExpectIntEQ(XMEMCMP(msg, reply, sizeof(msg)), 0);

        /* Force a KeyUpdate so SetKeysSide runs again with a fresh
         * offload and we can re-check that the staging buffers remain
         * zeroed.  wolfSSL_update_keys is always available when
         * WOLFSSL_TLS13 is defined, which is part of the test gate. */
        ExpectIntEQ(wolfSSL_update_keys(ssl_c), WOLFSSL_SUCCESS);

        ExpectIntEQ(wolfSSL_write(ssl_c, msg, sizeof(msg)),
                    (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_s, reply, sizeof(reply)),
                    (int)sizeof(msg));
        ExpectIntEQ(XMEMCMP(msg, reply, sizeof(msg)), 0);

        ExpectIntEQ(wolfSSL_write(ssl_s, msg, sizeof(msg)),
                    (int)sizeof(msg));
        ExpectIntEQ(wolfSSL_read(ssl_c, reply, sizeof(reply)),
                    (int)sizeof(msg));
        ExpectIntEQ(XMEMCMP(msg, reply, sizeof(msg)), 0);

        keySz = ssl_c->specs.key_size;
        ivSz  = ssl_c->specs.iv_size;
        ExpectTrue(isBufferAllZero(ssl_c->keys.client_write_key, keySz));
        ExpectTrue(isBufferAllZero(ssl_c->keys.server_write_key, keySz));
        ExpectTrue(isBufferAllZero(ssl_s->keys.client_write_key, keySz));
        ExpectTrue(isBufferAllZero(ssl_s->keys.server_write_key, keySz));

        /* Same invariant as the post-handshake block above: the static
         * IVs (both the source *_write_IV buffers and the AEAD copies
         * BuildTls13Nonce() actually reads) are required on every
         * record and must survive SetKeysSide after KeyUpdate. */
        ExpectTrue(!isBufferAllZero(ssl_c->keys.client_write_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_c->keys.server_write_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.client_write_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.server_write_IV, ivSz));

        ExpectTrue(!isBufferAllZero(ssl_c->keys.aead_enc_imp_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_c->keys.aead_dec_imp_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.aead_enc_imp_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.aead_dec_imp_IV, ivSz));
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#if defined(WOLFSSL_EARLY_DATA) && defined(HAVE_SESSION_TICKET) && \
    defined(WOLFSSL_TICKET_HAVE_ID) && !defined(NO_SESSION_CACHE) && \
    !defined(WOLFSSL_NO_DEF_TICKET_ENC_CB)
    ForceZero(tls13ZeroSlots, sizeof(tls13ZeroSlots));
    tls13ZeroSlotCount = 0;
    ExpectIntEQ(test_tls13_rejected_early_data_offload(), TEST_SUCCESS);
#endif
    wc_CryptoCb_UnRegisterDevice(TEST_TLS13_ZERO_DEVID);
#endif
    return EXPECT_RESULT();
}

int test_wc_CryptoCb_Tls13_Key_No_Zero_Without_Offload(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_AES_SETKEY) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && \
    defined(WOLFSSL_TLS13) && defined(HAVE_MANUAL_MEMIO_TESTS_DEPENDENCIES) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_WOLFSSL_SERVER)
    WOLFSSL_CTX* ctx_c = NULL;
    WOLFSSL_CTX* ctx_s = NULL;
    WOLFSSL* ssl_c = NULL;
    WOLFSSL* ssl_s = NULL;
    struct test_memio_ctx test_ctx;
    word32 keySz;
    word32 ivSz;

    XMEMSET(&test_ctx, 0, sizeof(test_ctx));

    ExpectIntEQ(test_memio_setup(&test_ctx, &ctx_c, &ctx_s, &ssl_c, &ssl_s,
                wolfTLSv1_3_client_method, wolfTLSv1_3_server_method), 0);

    /* Pin the ciphersuite for the same reason as the offload test: so the
     * regression assertions below reference the same buffers the offload
     * test expects to see zeroed (or not zeroed, here).  See the companion
     * comment in test_wc_CryptoCb_Tls13_Key_Zero_After_Offload. */
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_c,
        "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_set_cipher_list(ssl_s,
        "TLS13-AES128-GCM-SHA256:TLS13-AES256-GCM-SHA384"), WOLFSSL_SUCCESS);

    ExpectIntEQ(test_memio_do_handshake(ssl_c, ssl_s, 10, NULL), 0);

    if (ssl_c != NULL && ssl_s != NULL) {
        keySz = ssl_c->specs.key_size;
        ivSz = ssl_c->specs.iv_size;
        ExpectTrue(keySz > 0);
        ExpectTrue(ivSz > 0);

        /* Check each buffer independently.  AND-combining these would
         * mask the case where one buffer was never populated, which
         * would produce a confusing "regression, keys were zeroed"
         * failure when the real issue is upstream. */
        ExpectTrue(!isBufferAllZero(ssl_c->keys.client_write_key, keySz));
        ExpectTrue(!isBufferAllZero(ssl_c->keys.server_write_key, keySz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.client_write_key, keySz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.server_write_key, keySz));

        ExpectTrue(!isBufferAllZero(ssl_c->keys.client_write_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_c->keys.server_write_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.client_write_IV, ivSz));
        ExpectTrue(!isBufferAllZero(ssl_s->keys.server_write_IV, ivSz));
    }

    wolfSSL_free(ssl_c);
    wolfSSL_free(ssl_s);
    wolfSSL_CTX_free(ctx_c);
    wolfSSL_CTX_free(ctx_s);
#endif
    return EXPECT_RESULT();
}


/*******************************************************************************
 * Monte Carlo tests for AES modes
 ******************************************************************************/

#define MC_CIPHER_TEST_COUNT 100
#define MC_AES_MAX_DATA_SZ   1024

/* Monte Carlo test for AES-CBC: random key, IV, and plaintext each iteration */
int test_wc_AesCbc_MonteCarlo(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(HAVE_AES_DECRYPT)
    static const word32 keySizes[] = {
#ifdef WOLFSSL_AES_128
        16,
#endif
#ifdef WOLFSSL_AES_192
        24,
#endif
#ifdef WOLFSSL_AES_256
        32,
#endif
    };
    int numKeySizes = (int)(sizeof(keySizes) / sizeof(keySizes[0]));
    Aes enc, dec;
    WC_RNG rng;
    byte key[AES_256_KEY_SIZE];
    byte iv[WC_AES_BLOCK_SIZE];
    word32 plainLen = 0, keyLen;
    int i;
    WC_DECLARE_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);

    WC_ALLOC_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
    ExpectNotNull(decrypted);
#endif

    XMEMSET(&enc, 0, sizeof(enc));
    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_AesInit(&enc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesInit(&dec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i < MC_CIPHER_TEST_COUNT && EXPECT_SUCCESS(); i++) {
        keyLen = keySizes[i % numKeySizes];
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, key, keyLen), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, iv, sizeof(iv)), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, (byte*)&plainLen,
            sizeof(plainLen)), 0);
        /* Length 1..1024, rounded up to AES block size */
        plainLen = (plainLen % MC_AES_MAX_DATA_SZ) + 1;
        plainLen = (plainLen + WC_AES_BLOCK_SIZE - 1) &
                   ~((word32)WC_AES_BLOCK_SIZE - 1);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, plain, plainLen), 0);

        ExpectIntEQ(wc_AesSetKey(&enc, key, keyLen, iv, AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesCbcEncrypt(&enc, cipher, plain, plainLen), 0);
        ExpectIntEQ(wc_AesSetKey(&dec, key, keyLen, iv, AES_DECRYPTION), 0);
        ExpectIntEQ(wc_AesCbcDecrypt(&dec, decrypted, cipher, plainLen), 0);
        ExpectBufEQ(decrypted, plain, plainLen);
    }

    wc_AesFree(&enc);
    wc_AesFree(&dec);
    wc_FreeRng(&rng);
    WC_FREE_VAR(plain,     NULL);
    WC_FREE_VAR(cipher,    NULL);
    WC_FREE_VAR(decrypted, NULL);
#endif
    return EXPECT_RESULT();
}

/* Monte Carlo test for AES-CTR: random key, IV, and plaintext each iteration */
int test_wc_AesCtr_MonteCarlo(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_COUNTER)
    static const word32 keySizes[] = {
#ifdef WOLFSSL_AES_128
        16,
#endif
#ifdef WOLFSSL_AES_192
        24,
#endif
#ifdef WOLFSSL_AES_256
        32,
#endif
    };
    int numKeySizes = (int)(sizeof(keySizes) / sizeof(keySizes[0]));
    Aes enc, dec;
    WC_RNG rng;
    byte key[AES_256_KEY_SIZE];
    byte iv[WC_AES_BLOCK_SIZE];
    word32 plainLen = 0, keyLen;
    int i;
    WC_DECLARE_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);

    WC_ALLOC_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
    ExpectNotNull(decrypted);
#endif

    XMEMSET(&enc, 0, sizeof(enc));
    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_AesInit(&enc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesInit(&dec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i < MC_CIPHER_TEST_COUNT && EXPECT_SUCCESS(); i++) {
        keyLen = keySizes[i % numKeySizes];
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, key, keyLen), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, iv, sizeof(iv)), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, (byte*)&plainLen,
            sizeof(plainLen)), 0);
        plainLen = (plainLen % MC_AES_MAX_DATA_SZ) + 1;
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, plain, plainLen), 0);

        /* CTR mode: decrypt is the same operation as encrypt */
        ExpectIntEQ(wc_AesSetKey(&enc, key, keyLen, iv, AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesCtrEncrypt(&enc, cipher, plain, plainLen), 0);
        ExpectIntEQ(wc_AesSetKey(&dec, key, keyLen, iv, AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesCtrEncrypt(&dec, decrypted, cipher, plainLen), 0);
        ExpectBufEQ(decrypted, plain, plainLen);
    }

    wc_AesFree(&enc);
    wc_AesFree(&dec);
    wc_FreeRng(&rng);
    WC_FREE_VAR(plain,     NULL);
    WC_FREE_VAR(cipher,    NULL);
    WC_FREE_VAR(decrypted, NULL);
#endif
    return EXPECT_RESULT();
}

/* Monte Carlo test for AES-GCM: random key, nonce, and plaintext each
 * iteration */
int test_wc_AesGcm_MonteCarlo(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(HAVE_AES_DECRYPT) && \
    !defined(WOLFSSL_AFALG) && !defined(WOLFSSL_DEVCRYPTO)
    static const word32 keySizes[] = {
#ifdef WOLFSSL_AES_128
        16,
#endif
#ifdef WOLFSSL_AES_192
        24,
#endif
#ifdef WOLFSSL_AES_256
        32,
#endif
    };
    int numKeySizes = (int)(sizeof(keySizes) / sizeof(keySizes[0]));
    Aes aes;
    WC_RNG rng;
    byte key[AES_256_KEY_SIZE];
    byte nonce[GCM_NONCE_MID_SZ];
    byte tag[WC_AES_BLOCK_SIZE];
    word32 plainLen = 0, keyLen;
    int i;
    WC_DECLARE_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);

    WC_ALLOC_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
    ExpectNotNull(decrypted);
#endif

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i < MC_CIPHER_TEST_COUNT && EXPECT_SUCCESS(); i++) {
        keyLen = keySizes[i % numKeySizes];
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, key, keyLen), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, nonce, sizeof(nonce)), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, (byte*)&plainLen,
            sizeof(plainLen)), 0);
        plainLen = (plainLen % MC_AES_MAX_DATA_SZ) + 1;
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, plain, plainLen), 0);

        ExpectIntEQ(wc_AesGcmSetKey(&aes, key, keyLen), 0);
        ExpectIntEQ(wc_AesGcmEncrypt(&aes, cipher, plain, plainLen,
            nonce, sizeof(nonce), tag, sizeof(tag), NULL, 0), 0);
        ExpectIntEQ(wc_AesGcmDecrypt(&aes, decrypted, cipher, plainLen,
            nonce, sizeof(nonce), tag, sizeof(tag), NULL, 0), 0);
        ExpectBufEQ(decrypted, plain, plainLen);
    }

    wc_AesFree(&aes);
    wc_FreeRng(&rng);
    WC_FREE_VAR(plain,     NULL);
    WC_FREE_VAR(cipher,    NULL);
    WC_FREE_VAR(decrypted, NULL);
#endif /* !NO_AES && HAVE_AESGCM && HAVE_AES_DECRYPT && !WOLFSSL_AFALG && */
       /* !WOLFSSL_DEVCRYPTO                                              */

    return EXPECT_RESULT();
}

/* Monte Carlo test for AES-CCM: random key, nonce, and plaintext each
 * iteration */
int test_wc_AesCcm_MonteCarlo(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESCCM) && defined(HAVE_AES_DECRYPT)
    static const word32 keySizes[] = {
#ifdef WOLFSSL_AES_128
        16,
#endif
#ifdef WOLFSSL_AES_192
        24,
#endif
#ifdef WOLFSSL_AES_256
        32,
#endif
    };
    int numKeySizes = (int)(sizeof(keySizes) / sizeof(keySizes[0]));
    Aes aes;
    WC_RNG rng;
    byte key[AES_256_KEY_SIZE];
    byte nonce[CCM_NONCE_MAX_SZ];
    byte tag[WC_AES_BLOCK_SIZE];
    word32 plainLen = 0, keyLen;
    int i;
    WC_DECLARE_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);

    WC_ALLOC_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
    ExpectNotNull(decrypted);
#endif

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i < MC_CIPHER_TEST_COUNT && EXPECT_SUCCESS(); i++) {
        keyLen = keySizes[i % numKeySizes];
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, key, keyLen), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, nonce, sizeof(nonce)), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, (byte*)&plainLen,
            sizeof(plainLen)), 0);
        plainLen = (plainLen % MC_AES_MAX_DATA_SZ) + 1;
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, plain, plainLen), 0);

        ExpectIntEQ(wc_AesCcmSetKey(&aes, key, keyLen), 0);
        ExpectIntEQ(wc_AesCcmEncrypt(&aes, cipher, plain, plainLen,
            nonce, sizeof(nonce), tag, sizeof(tag), NULL, 0), 0);
        ExpectIntEQ(wc_AesCcmDecrypt(&aes, decrypted, cipher, plainLen,
            nonce, sizeof(nonce), tag, sizeof(tag), NULL, 0), 0);
        ExpectBufEQ(decrypted, plain, plainLen);
    }

    wc_AesFree(&aes);
    wc_FreeRng(&rng);
    WC_FREE_VAR(plain,     NULL);
    WC_FREE_VAR(cipher,    NULL);
    WC_FREE_VAR(decrypted, NULL);
#endif
    return EXPECT_RESULT();
}

/* Monte Carlo test for AES-CFB: random key, IV, and plaintext each
 * iteration */
int test_wc_AesCfb_MonteCarlo(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_CFB) && defined(HAVE_AES_DECRYPT)
    static const word32 keySizes[] = {
#ifdef WOLFSSL_AES_128
        16,
#endif
#ifdef WOLFSSL_AES_192
        24,
#endif
#ifdef WOLFSSL_AES_256
        32,
#endif
    };
    int numKeySizes = (int)(sizeof(keySizes) / sizeof(keySizes[0]));
    Aes enc, dec;
    WC_RNG rng;
    byte key[AES_256_KEY_SIZE];
    byte iv[WC_AES_BLOCK_SIZE];
    word32 plainLen = 0, keyLen;
    int i;
    WC_DECLARE_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);

    WC_ALLOC_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
    ExpectNotNull(decrypted);
#endif

    XMEMSET(&enc, 0, sizeof(enc));
    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_AesInit(&enc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesInit(&dec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i < MC_CIPHER_TEST_COUNT && EXPECT_SUCCESS(); i++) {
        keyLen = keySizes[i % numKeySizes];
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, key, keyLen), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, iv, sizeof(iv)), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, (byte*)&plainLen,
            sizeof(plainLen)), 0);
        plainLen = (plainLen % MC_AES_MAX_DATA_SZ) + 1;
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, plain, plainLen), 0);

        ExpectIntEQ(wc_AesSetKey(&enc, key, keyLen, NULL, AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesSetIV(&enc, iv), 0);
        ExpectIntEQ(wc_AesCfbEncrypt(&enc, cipher, plain, plainLen), 0);
        ExpectIntEQ(wc_AesSetKey(&dec, key, keyLen, NULL, AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesSetIV(&dec, iv), 0);
        ExpectIntEQ(wc_AesCfbDecrypt(&dec, decrypted, cipher, plainLen), 0);
        if (XMEMCMP(decrypted, plain, plainLen) != 0) {
            PRINT_DATA("Key", key, keyLen);
            PRINT_DATA("IV", iv, sizeof(iv));
            PRINT_DATA("Plain", plain, plainLen);
            PRINT_DATA("Decrypted", decrypted, plainLen);
        }
        ExpectBufEQ(decrypted, plain, plainLen);
    }

    wc_AesFree(&enc);
    wc_AesFree(&dec);
    wc_FreeRng(&rng);
    WC_FREE_VAR(plain,     NULL);
    WC_FREE_VAR(cipher,    NULL);
    WC_FREE_VAR(decrypted, NULL);
#endif
    return EXPECT_RESULT();
}

/* Monte Carlo test for AES-OFB: random key, IV, and plaintext each
 * iteration */
int test_wc_AesOfb_MonteCarlo(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_OFB) && defined(HAVE_AES_DECRYPT)
    static const word32 keySizes[] = {
#ifdef WOLFSSL_AES_128
        16,
#endif
#ifdef WOLFSSL_AES_192
        24,
#endif
#ifdef WOLFSSL_AES_256
        32,
#endif
    };
    int numKeySizes = (int)(sizeof(keySizes) / sizeof(keySizes[0]));
    Aes enc, dec;
    WC_RNG rng;
    byte key[AES_256_KEY_SIZE];
    byte iv[WC_AES_BLOCK_SIZE];
    word32 plainLen = 0, keyLen;
    int i;
    WC_DECLARE_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_DECLARE_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);

    WC_ALLOC_VAR(plain,     byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(cipher,    byte, MC_AES_MAX_DATA_SZ, NULL);
    WC_ALLOC_VAR(decrypted, byte, MC_AES_MAX_DATA_SZ, NULL);
#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    ExpectNotNull(plain);
    ExpectNotNull(cipher);
    ExpectNotNull(decrypted);
#endif

    XMEMSET(&enc, 0, sizeof(enc));
    XMEMSET(&dec, 0, sizeof(dec));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_AesInit(&enc, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesInit(&dec, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i < MC_CIPHER_TEST_COUNT && EXPECT_SUCCESS(); i++) {
        keyLen = keySizes[i % numKeySizes];
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, key, keyLen), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, iv, sizeof(iv)), 0);
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, (byte*)&plainLen,
            sizeof(plainLen)), 0);
        plainLen = (plainLen % MC_AES_MAX_DATA_SZ) + 1;
        ExpectIntEQ(wc_RNG_GenerateBlock(&rng, plain, plainLen), 0);

        ExpectIntEQ(wc_AesSetKey(&enc, key, keyLen, NULL, AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesSetIV(&enc, iv), 0);
        ExpectIntEQ(wc_AesOfbEncrypt(&enc, cipher, plain, plainLen), 0);
        ExpectIntEQ(wc_AesSetKey(&dec, key, keyLen, NULL, AES_ENCRYPTION), 0);
        ExpectIntEQ(wc_AesSetIV(&dec, iv), 0);
        ExpectIntEQ(wc_AesOfbDecrypt(&dec, decrypted, cipher, plainLen), 0);
        if (XMEMCMP(decrypted, plain, plainLen) != 0) {
            PRINT_DATA("Key", key, keyLen);
            PRINT_DATA("IV", iv, sizeof(iv));
            PRINT_DATA("Plain", plain, plainLen);
            PRINT_DATA("Decrypted", decrypted, plainLen);
        }
        ExpectBufEQ(decrypted, plain, plainLen);
    }

    wc_AesFree(&enc);
    wc_AesFree(&dec);
    wc_FreeRng(&rng);
    WC_FREE_VAR(plain,     NULL);
    WC_FREE_VAR(cipher,    NULL);
    WC_FREE_VAR(decrypted, NULL);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLF_CRYPTO_CB) && !defined(NO_AES) && defined(HAVE_AES_ECB) && \
    defined(WOLFSSL_AES_128) && !defined(WOLF_CRYPTO_CB_ONLY_AES) && \
    (defined(WOLFSSL_AES_COUNTER) || defined(HAVE_AESGCM))

#define TEST_CRYPTOCB_AESECB_FAIL_DEVID  13

static int cryptoCbAesEcbFailCalled = 0;

static int test_CryptoCb_AesEcbFail_Cb(int devId, wc_CryptoInfo* info,
    void* ctx)
{
    (void)devId;
    (void)ctx;

    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
            info->cipher.type == WC_CIPHER_AES_ECB) {
        cryptoCbAesEcbFailCalled++;
        return WC_HW_E;
    }

    return CRYPTOCB_UNAVAILABLE;
}

#define TEST_AESECB_FAIL_SZ   (2 * WC_AES_BLOCK_SIZE)

int test_wc_AesEcb_RetCodeChecked(void)
{
    EXPECT_DECLS;
    const byte key[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };
    byte plain[TEST_AESECB_FAIL_SZ];
    byte out[TEST_AESECB_FAIL_SZ];
    byte zeros[TEST_AESECB_FAIL_SZ];
    int devRegistered = 0;
    int exercised = 0;

    XMEMSET(plain, 0x5a, sizeof(plain));
    XMEMSET(zeros, 0, sizeof(zeros));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_AESECB_FAIL_DEVID,
        test_CryptoCb_AesEcbFail_Cb, NULL), 0);
    if (EXPECT_SUCCESS())
        devRegistered = 1;

#ifdef WOLFSSL_AES_COUNTER
    {
        Aes aes;
        int ret = 0;
        byte iv[WC_AES_BLOCK_SIZE] = {
            0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
            0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0x00
        };

        XMEMSET(&aes, 0, sizeof(aes));
        XMEMSET(out, 0, sizeof(out));
        cryptoCbAesEcbFailCalled = 0;

        ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AESECB_FAIL_DEVID), 0);
        ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), iv, AES_ENCRYPTION), 0);
#ifdef WOLFSSL_AESNI
        aes.use_aesni = 0;
#endif
        if (EXPECT_SUCCESS())
            ret = wc_AesCtrEncrypt(&aes, out, plain, sizeof(plain));

        if (cryptoCbAesEcbFailCalled != 0) {
            exercised = 1;
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_HW_E));
            ExpectBufEQ(out, zeros, sizeof(out));
        }

        wc_AesFree(&aes);
    }
#endif /* WOLFSSL_AES_COUNTER */

#ifdef HAVE_AESGCM
    {
        Aes aes;
        int ret = 0;
        byte iv[GCM_NONCE_MID_SZ] = {
            0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5,
            0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb
        };
        byte tag[WC_AES_BLOCK_SIZE];

        XMEMSET(tag, 0, sizeof(tag));

        XMEMSET(&aes, 0, sizeof(aes));
        XMEMSET(out, 0, sizeof(out));
        cryptoCbAesEcbFailCalled = 0;

        ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AESECB_FAIL_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);
#ifdef WOLFSSL_AESNI
        aes.use_aesni = 0;
#endif
        if (EXPECT_SUCCESS()) {
            ret = wc_AesGcmEncrypt(&aes, out, plain, sizeof(plain),
                iv, sizeof(iv), tag, sizeof(tag), NULL, 0);
        }
        if (cryptoCbAesEcbFailCalled != 0) {
            exercised = 1;
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_HW_E));
            ExpectBufEQ(out, zeros, sizeof(out));
        }
        wc_AesFree(&aes);

        XMEMSET(&aes, 0, sizeof(aes));
        XMEMSET(out, 0, sizeof(out));
        cryptoCbAesEcbFailCalled = 0;

        ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AESECB_FAIL_DEVID), 0);
        ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);
#ifdef WOLFSSL_AESNI
        aes.use_aesni = 0;
#endif
        /* the tag is bogus, but the ECB failure is hit before it is checked
         * unless the build authenticates early */
        if (EXPECT_SUCCESS()) {
            ret = wc_AesGcmDecrypt(&aes, out, plain, sizeof(plain),
                iv, sizeof(iv), tag, sizeof(tag), NULL, 0);
        }
        if (cryptoCbAesEcbFailCalled != 0) {
            exercised = 1;
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_HW_E));
            ExpectBufEQ(out, zeros, sizeof(out));
        }
        wc_AesFree(&aes);

#ifdef WOLFSSL_AESGCM_STREAM
        XMEMSET(&aes, 0, sizeof(aes));
        XMEMSET(out, 0, sizeof(out));
        cryptoCbAesEcbFailCalled = 0;

        ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AESECB_FAIL_DEVID), 0);
        ExpectIntEQ(wc_AesGcmEncryptInit(&aes, key, sizeof(key), iv,
            sizeof(iv)), 0);
#ifdef WOLFSSL_AESNI
        aes.use_aesni = 0;
#endif
        if (EXPECT_SUCCESS()) {
            ret = wc_AesGcmEncryptUpdate(&aes, out, plain, sizeof(plain),
                NULL, 0);
        }
        if (cryptoCbAesEcbFailCalled != 0) {
            exercised = 1;
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(WC_HW_E));
            ExpectBufEQ(out, zeros, sizeof(out));
        }
        wc_AesFree(&aes);
#endif /* WOLFSSL_AESGCM_STREAM */
    }
#endif /* HAVE_AESGCM */

    if (devRegistered)
        wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_AESECB_FAIL_DEVID);

    /* no mode in this build stages its keystream with wc_AesEcbEncrypt() */
    if (EXPECT_SUCCESS() && !exercised)
        return TEST_SKIPPED;

    return EXPECT_RESULT();
}

#else

int test_wc_AesEcb_RetCodeChecked(void)
{
    return TEST_SKIPPED;
}

#endif /* WOLF_CRYPTO_CB && !NO_AES && HAVE_AES_ECB && WOLFSSL_AES_128 &&
        * !WOLF_CRYPTO_CB_ONLY_AES && (WOLFSSL_AES_COUNTER || HAVE_AESGCM) */

/* Exercise the portable block primitive's real KEYUSAGE_E path after GCM
 * setup. No callback or test-only failure hook is needed. */
int test_wc_AesGcm_PrimitiveFailureCleanup(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_128) && \
    defined(WOLFSSL_NO_ASM) && !defined(WOLF_CRYPTO_CB_ONLY_AES) && \
    !defined(HAVE_SELFTEST)
    Aes aes;
    const byte key[16] = {0};
    const byte iv[12] = {0};
    const byte aad[16] = {0};
    const byte zeros[5 * WC_AES_BLOCK_SIZE] = {0};
    byte tag[WC_AES_BLOCK_SIZE];
    int ret;

    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key, sizeof(key)), 0);
    XMEMSET(tag, 0xa5, sizeof(tag));
    aes.rounds = 0;
    /* Empty plaintext reaches GHASH before the first AES block operation. */
    ret = wc_AesGcmEncrypt(&aes, NULL, NULL, 0, iv, sizeof(iv), tag,
        sizeof(tag), aad, sizeof(aad));
    if (ret != WC_NO_ERR_TRACE(KEYUSAGE_E)) {
        wc_AesFree(&aes);
        return TEST_SKIPPED; /* backend does not use the portable primitive */
    }
    ExpectBufEQ(tag, zeros, sizeof(tag));
#if defined(WOLFSSL_AESGCM_STREAM) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    {
        byte in[17] = {0};
        byte out[17];
        ExpectIntEQ(wc_AesGcmEncryptInit(&aes, key, sizeof(key), iv, sizeof(iv)), 0);
        /* Retain fifteen bytes of keystream, then fail generating the next block. */
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, out, in, 1, NULL, 0), 0);
        aes.rounds = 0;
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, out, in, sizeof(in), NULL, 0),
                    WC_NO_ERR_TRACE(KEYUSAGE_E));
        ExpectBufEQ(aes.streamData, zeros, sizeof(zeros));
        ExpectIntEQ(aes.nonceSet, 0);
        ExpectIntEQ(aes.over, 0);
        /* A failed stream must require reinitialization. */
        ExpectIntLT(wc_AesGcmEncryptUpdate(&aes, out, in, 1, NULL, 0), 0);
        ExpectIntEQ(wc_AesGcmEncryptInit(&aes, key, sizeof(key), iv, sizeof(iv)), 0);
        ExpectIntEQ(wc_AesGcmEncryptUpdate(&aes, out, in, sizeof(in), NULL, 0), 0);
        ExpectIntEQ(wc_AesGcmEncryptFinal(&aes, tag, sizeof(tag)), 0);
    }
#endif
    wc_AesFree(&aes);
#else
    return TEST_SKIPPED;
#endif
    return EXPECT_RESULT();
}

/* MC/DC pairs the 2026 upstream aes.c changes left open: the GcmInit/
 * GcmSetIV argument-clause tails, the zero-length key id, the CTR
 * leftover-keystream loop with an empty request, and the XTS unset-key
 * guard on both sides.
 *
 * Excluded under HAVE_SELFTEST: the CAVP self-test leg compiles the frozen
 * wolfCrypt 4.1.0 aes.c, whose GCM-stream/XTS/CTR paths predate these
 * guards, so the open aes.c this measures is not the one built (same
 * exclusion as the AesFeatureCoverage GCM/CCM blocks). FIPS modules also
 * use different AES paths and do not provide every public size constant. */
int test_wc_AesReworkDecisionCoverage(void)
{
    EXPECT_DECLS;
#if !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    (defined(HAVE_AESGCM) || defined(WOLFSSL_AES_COUNTER) || \
     defined(WOLFSSL_AES_CFB) || defined(WOLFSSL_AES_XTS))
    Aes        aes;
    byte       key16[16];
    byte       iv[WC_AES_BLOCK_SIZE];
    byte       ivFixed[AES_IV_FIXED_SZ];
#if defined(HAVE_AESGCM)
    byte       tag[WC_AES_BLOCK_SIZE];
#endif
#if defined(WOLF_PRIVATE_KEY_ID)
    byte       id[8];
#endif
#if defined(HAVE_AESGCM) || defined(WOLFSSL_AES_COUNTER) || \
    defined(WOLFSSL_AES_CFB) || defined(WOLFSSL_AES_XTS)
    byte       in[32];
    byte       out[32];
#endif
#if !defined(WC_NO_RNG)
    WC_RNG     rng;
#endif
#if defined(WOLFSSL_AES_XTS)
    XtsAes     xaes;
#endif

    XMEMSET(key16, 1, sizeof(key16));
    XMEMSET(iv, 2, sizeof(iv));
    XMEMSET(ivFixed, 3, sizeof(ivFixed));
#if defined(HAVE_AESGCM)
    XMEMSET(tag, 4, sizeof(tag));
#endif
#if defined(WOLF_PRIVATE_KEY_ID)
    XMEMSET(id, 4, sizeof(id));
#endif
#if defined(HAVE_AESGCM) || defined(WOLFSSL_AES_COUNTER) || \
    defined(WOLFSSL_AES_CFB) || \
    defined(WOLFSSL_AES_XTS)
    XMEMSET(in, 5, sizeof(in));
#endif
#if !defined(WC_NO_RNG)
    XMEMSET(&rng, 0, sizeof(rng));
#endif

    /* wc_AesGcmEncryptInit() -> wc_AesGcmInit(): (ivSz > 0) false with iv
     * NULL, the clause tail (stream API only). */
#if defined(HAVE_AESGCM) && defined(WOLFSSL_AESGCM_STREAM)
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmEncryptInit(&aes, key16, sizeof(key16), NULL, 0),
        0);
    /* (ivSz > 0) true with iv NULL: the clause fires. */
    ExpectIntEQ(wc_AesGcmEncryptInit(&aes, key16, sizeof(key16), NULL, 12),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesFree(&aes);
#endif
    /* wc_AesGcmSetIV(): ivFixedSz == AES_IV_FIXED_SZ (clause tail); the
     * remaining IV bytes come from the RNG. */
#if defined(HAVE_AESGCM) && !defined(WC_NO_RNG)
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key16, sizeof(key16)), 0);
    ExpectIntEQ(wc_InitRng_ex(&rng, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MIN_SZ, ivFixed,
                               sizeof(ivFixed), &rng), 0);
    /* (ivFixedSz != AES_IV_FIXED_SZ) true: the clause fires. */
    ExpectIntEQ(wc_AesGcmSetIV(&aes, 12, ivFixed, 12, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* rng == NULL side of the guard, isolated with a valid fixed part. */
    ExpectIntEQ(wc_AesGcmSetIV(&aes, GCM_NONCE_MIN_SZ, ivFixed,
                               sizeof(ivFixed), NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* ivFixed == NULL: the whole IV comes from the RNG. */
    ExpectIntEQ(wc_AesGcmSetIV(&aes, 12, NULL, 0, &rng), 0);
    /* Invalid IV size: not 8, 12, or 16. */
    ExpectIntEQ(wc_AesGcmSetIV(&aes, 13, ivFixed, 12, &rng),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesFree(&aes);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif

    /* wc_AesInit_Id(): non-NULL id with zero length is a valid tag. */
#if defined(WOLF_PRIVATE_KEY_ID)
    ExpectIntEQ(wc_AesInit_Id(&aes, id, 0, NULL, INVALID_DEVID), 0);
    wc_AesFree(&aes);
#endif

    /* CTR leftover-keystream loop: a partial block leaves aes->left, an
     * empty request evaluates the loop with sz == 0, draining left to zero
     * with data pending evaluates the loop with left == 0. */
#if defined(WOLFSSL_AES_COUNTER)
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, key16, sizeof(key16), iv, AES_ENCRYPTION),
        0);
    ExpectIntEQ(wc_AesSetIV(&aes, iv), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, out, in, 5), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, out, in, 0), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, out, in, 3), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, out, in, 8), 0);
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, out, in, 3), 0);
    wc_AesFree(&aes);
#endif

    /* CFB decrypt chunk loop: exactly two blocks drains sz below the loop
     * threshold inside the loop, evaluating the false side. */
#if defined(WOLFSSL_AES_CFB) && defined(HAVE_AES_DECRYPT)
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    /* CFB always uses the forward cipher for both directions. */
    ExpectIntEQ(wc_AesSetKey(&aes, key16, sizeof(key16), iv, AES_ENCRYPTION),
        0);
    ExpectIntEQ(wc_AesSetIV(&aes, iv), 0);
    ExpectIntEQ(wc_AesCfbDecrypt(&aes, out, in, 2 * WC_AES_BLOCK_SIZE), 0);
    wc_AesFree(&aes);
#endif

#if defined(WOLFSSL_AES_XTS)
    XMEMSET(&xaes, 0, sizeof(xaes));
    /* keylen == 0 side of the unset-key guard, both directions. */
    ExpectIntEQ(wc_AesXtsEncrypt(&xaes, out, in, sizeof(in), iv, sizeof(iv)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesXtsDecrypt(&xaes, out, in, sizeof(in), iv, sizeof(iv)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    /* rounds == 0 side: a key length with no software schedule. */
    xaes.aes.keylen = (int)sizeof(key16);
    ExpectIntEQ(wc_AesXtsEncrypt(&xaes, out, in, sizeof(in), iv, sizeof(iv)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesXtsDecrypt(&xaes, out, in, sizeof(in), iv, sizeof(iv)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    /* keylen == 0 with rounds set: the OR's first operand alone. */
    xaes.aes.keylen = 0;
    xaes.aes.rounds = 10;
    ExpectIntEQ(wc_AesXtsEncrypt(&xaes, out, in, sizeof(in), iv, sizeof(iv)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef HAVE_AES_DECRYPT
    ExpectIntEQ(wc_AesXtsDecrypt(&xaes, out, in, sizeof(in), iv, sizeof(iv)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
#endif

    /* wc_AesGcmInit(): direct argument checks - (ivSz > 0) with iv NULL is
     * the last clause, (ivSz == 0) with iv NULL is the clean path. */
#if defined(HAVE_AESGCM) && defined(WOLFSSL_AESGCM_STREAM)
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmInit(&aes, key16, sizeof(key16), NULL, 0), 0);
    ExpectIntEQ(wc_AesGcmInit(&aes, key16, sizeof(key16), NULL, 12),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_AesFree(&aes);
#endif

    /* wc_AesGcmSetIV(): (ivFixed == NULL) with ivFixedSz == 0 - the pair
     * for the (ivFixed != NULL) clause against the size-mismatch failure
     * above. */
#if defined(HAVE_AESGCM) && !defined(WC_NO_RNG)
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key16, sizeof(key16)), 0);
    ExpectIntEQ(wc_InitRng_ex(&rng, HEAP_HINT, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetIV(&aes, 12, NULL, 0, &rng), 0);
    wc_AesFree(&aes);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif

    /* GCM tag-failure output wipe: a corrupted tag with out non-NULL and
     * sz > 0 wipes the unauthenticated plaintext (AES_GCM_AUTH_E). */
#if defined(HAVE_AESGCM) && \
    (defined(HAVE_AES_DECRYPT) || defined(HAVE_AESGCM_DECRYPT))
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesGcmSetKey(&aes, key16, sizeof(key16)), 0);
    ExpectIntEQ(wc_AesGcmEncrypt(&aes, out, in, sizeof(in), iv,
        GCM_NONCE_MID_SZ, tag, sizeof(tag), NULL, 0), 0);
    tag[0] ^= 0x01;
    ExpectIntEQ(wc_AesGcmDecrypt(&aes, out, out, sizeof(in), iv,
        GCM_NONCE_MID_SZ, tag, sizeof(tag), NULL, 0),
        WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
    wc_AesFree(&aes);
#endif

    /* CFB leftover-drain loop: a partial decrypt leaves aes->left, an empty
     * request evaluates the loop with sz == 0, and a call longer than the
     * leftover exits with left == 0 while sz is still positive. */
#if defined(WOLFSSL_AES_CFB) && defined(HAVE_AES_DECRYPT)
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    /* CFB always uses the forward cipher for both directions. */
    ExpectIntEQ(wc_AesSetKey(&aes, key16, sizeof(key16), iv, AES_ENCRYPTION),
        0);
    ExpectIntEQ(wc_AesSetIV(&aes, iv), 0);
    ExpectIntEQ(wc_AesCfbDecrypt(&aes, out, in, 5), 0);
    ExpectIntEQ(wc_AesCfbDecrypt(&aes, out, in, 0), 0);
    ExpectIntEQ(wc_AesCfbDecrypt(&aes, out, in, 3), 0);
    ExpectIntEQ(wc_AesCfbDecrypt(&aes, out, in, 10), 0);
    wc_AesFree(&aes);
#endif
#endif /* !NO_AES && !HAVE_SELFTEST && !HAVE_FIPS */
    return EXPECT_RESULT();
}

/*----------------------------------------------------------------------------*
 | CryptoCB generic SetKey with a NULL key
 *----------------------------------------------------------------------------*/

/* PPC asm has no generic SetKey callback; its wc_AesSetKey() rejects a NULL
 * key up front. The hardware ports do not ask a SetKey device either.
 * Update: PPC asm now runs the SetKey callback before the NULL check. */
#if !defined(STM32_CRYPTO) && !defined(HAVE_COLDFIRE_SEC) && \
    !defined(WOLFSSL_TI_CRYPT) && \
    !defined(FREESCALE_LTC) && !defined(WOLFSSL_NRF51_AES) && \
    !defined(WOLFSSL_ESP32_CRYPT) && !defined(WOLFSSL_CRYPTOCELL) && \
    !defined(WOLFSSL_IMX6_CAAM) && !defined(WOLFSSL_AFALG) && \
    !defined(WOLFSSL_DEVCRYPTO_AES) && !defined(WOLFSSL_SILABS_SE_ACCEL) && \
    !defined(WOLFSSL_RENESAS_FSPSM_CRYPTONLY) && \
    !defined(FREESCALE_MMCAU) && !defined(WOLFSSL_PSOC6_CRYPTO)
#define TEST_AES_SW_KEY
#endif
#if defined(TEST_AES_SW_KEY)
#define TEST_AES_SW_SETKEY
#endif
/* A key a device takes with no software key schedule is not marked set,
 * except in WOLF_CRYPTO_CB_ONLY_AES builds. */
#ifdef WOLF_CRYPTO_CB_ONLY_AES
#define TEST_AES_DEV_KEY_SET 1
#else
#define TEST_AES_DEV_KEY_SET 0
#endif

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    defined(TEST_AES_SW_SETKEY)
#define TEST_AES_SETKEY_CB_PATH
#endif

#ifdef TEST_AES_SETKEY_CB_PATH

#include <wolfssl/wolfcrypt/cryptocb.h>

#define TEST_CRYPTOCB_SETKEY_NULL_DEVID 0x4e554c4c /* "NULL" */

static int cbSetKeyNullCalled = 0;
static int cbSetKeyNullRet = 0;
static word32 cbSetKeyNullAuxSz = 0;

/* Generic SetKey device: counts NULL AES keys and returns cbSetKeyNullRet
 * (0 takes the key, CRYPTOCB_UNAVAILABLE hands it back to software). */
static int test_CryptoCb_SetKeyNull_Cb(int devId, wc_CryptoInfo* info,
    void* ctx)
{
    (void)ctx;

    if (devId != TEST_CRYPTOCB_SETKEY_NULL_DEVID)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (info->algo_type == WC_ALGO_TYPE_SETKEY &&
            info->setkey.type == WC_SETKEY_AES && info->setkey.key == NULL) {
        cbSetKeyNullCalled++;
        cbSetKeyNullAuxSz = info->setkey.auxSz;
        return cbSetKeyNullRet;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

int test_wc_CryptoCb_SetKey_NullKey(void)
{
    EXPECT_DECLS;
    Aes aes;
    byte iv[WC_AES_BLOCK_SIZE];
#if defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER)
    byte key[AES_128_KEY_SIZE];
#endif
#ifdef WOLF_CRYPTO_CB_AES_SETKEY
    /* wc_CryptoCb_AesSetKey() runs first and turns down a NULL key. */
    int expTake = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    int expErr = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    int expCalls = 0;
#else
    int expTake = 0;
    int expErr = WC_NO_ERR_TRACE(WC_HW_E);
    int expCalls = 1;
#endif

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(iv, 0, sizeof(iv));
#if defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER)
    XMEMSET(key, 0x11, sizeof(key));
#endif
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_SETKEY_NULL_DEVID,
        test_CryptoCb_SetKeyNull_Cb, NULL), 0);

    /* Device takes the NULL key. */
    cbSetKeyNullRet = 0;
    cbSetKeyNullCalled = 0;
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_SETKEY_NULL_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, NULL, AES_128_KEY_SIZE, iv,
        AES_ENCRYPTION), expTake);
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
#ifndef WOLF_CRYPTO_CB_AES_SETKEY
    ExpectIntEQ(aes.keyInstalled, TEST_AES_DEV_KEY_SET);
    ExpectIntEQ(aes.rounds, 0);
#endif
    /* No IV either: the device gets no IV. */
    cbSetKeyNullCalled = 0;
    cbSetKeyNullAuxSz = 1;
    ExpectIntEQ(wc_AesSetKey(&aes, NULL, AES_128_KEY_SIZE, NULL,
        AES_ENCRYPTION), expTake);
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
#ifndef WOLF_CRYPTO_CB_AES_SETKEY
    ExpectIntEQ(cbSetKeyNullAuxSz, 0);
#endif
#ifdef WOLFSSL_AES_COUNTER
    /* CtrSetKey must give the same answer as SetKey. */
    cbSetKeyNullCalled = 0;
    ExpectIntEQ(wc_AesCtrSetKey(&aes, NULL, AES_128_KEY_SIZE, iv,
        AES_ENCRYPTION), expTake);
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
#endif
#if defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER)
    /* SetKeyDirect must give the same answer as SetKey. */
    cbSetKeyNullCalled = 0;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, NULL, AES_128_KEY_SIZE, iv,
        AES_ENCRYPTION), expTake);
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
#ifndef WOLF_CRYPTO_CB_AES_SETKEY
    ExpectIntEQ(aes.keyInstalled, TEST_AES_DEV_KEY_SET);
    ExpectIntEQ(aes.rounds, 0);
#endif
    cbSetKeyNullCalled = 0;
    cbSetKeyNullAuxSz = 1;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, NULL, AES_128_KEY_SIZE, NULL,
        AES_ENCRYPTION), expTake);
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
#ifndef WOLF_CRYPTO_CB_AES_SETKEY
    ExpectIntEQ(cbSetKeyNullAuxSz, 0);
#endif
    /* The other AES key sizes reach the device too. */
#ifdef WOLFSSL_AES_192
    cbSetKeyNullCalled = 0;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, NULL, AES_192_KEY_SIZE, iv,
        AES_ENCRYPTION), expTake);
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
#endif
#ifdef WOLFSSL_AES_256
    cbSetKeyNullCalled = 0;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, NULL, AES_256_KEY_SIZE, iv,
        AES_ENCRYPTION), expTake);
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
#endif
    /* A key size AES does not have is turned down before the device. */
    cbSetKeyNullCalled = 0;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, NULL, AES_128_KEY_SIZE + 4, iv,
        AES_ENCRYPTION), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(cbSetKeyNullCalled, 0);
#endif
    wc_AesFree(&aes);

    /* Device fails: its error comes back unchanged. */
    /* With AES_SETKEY the NULL key is turned down before the device. */
    cbSetKeyNullRet = WC_NO_ERR_TRACE(WC_HW_E);
    cbSetKeyNullCalled = 0;
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_SETKEY_NULL_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, NULL, AES_128_KEY_SIZE, iv,
        AES_ENCRYPTION), expErr);
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
#if defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER)
    cbSetKeyNullCalled = 0;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, NULL, AES_128_KEY_SIZE, iv,
        AES_ENCRYPTION), expErr);
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
#endif
    wc_AesFree(&aes);

    /* Device hands it back: software turns down the NULL key. */
    /* With AES_SETKEY the NULL key is turned down before the device. */
    cbSetKeyNullRet = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    cbSetKeyNullCalled = 0;
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_SETKEY_NULL_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, NULL, AES_128_KEY_SIZE, iv,
        AES_ENCRYPTION), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
#ifdef WOLFSSL_AES_COUNTER
    cbSetKeyNullCalled = 0;
    ExpectIntEQ(wc_AesCtrSetKey(&aes, NULL, AES_128_KEY_SIZE, iv,
        AES_ENCRYPTION), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
#endif
#if defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER)
    cbSetKeyNullCalled = 0;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, NULL, AES_128_KEY_SIZE, iv,
        AES_ENCRYPTION), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
    /* A real key the device hands back gets a software key schedule. */
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, key, AES_128_KEY_SIZE, iv,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(cbSetKeyNullCalled, expCalls);
    ExpectIntEQ(aes.keyInstalled, 1);
    ExpectIntEQ(aes.rounds, 10);
#endif
    wc_AesFree(&aes);

    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_SETKEY_NULL_DEVID);

    return EXPECT_RESULT();
}

#else

int test_wc_CryptoCb_SetKey_NullKey(void)
{
    return TEST_SKIPPED;
}

#endif /* TEST_AES_SETKEY_CB_PATH */

/*----------------------------------------------------------------------------*
 | CryptoCB generic SetKey: the device sets up the IV from setkey.aux
 *----------------------------------------------------------------------------*/

/* These ports do CBC and CTR their own way and never ask the device. */
#if defined(TEST_AES_SETKEY_CB_PATH) && \
    (defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_COUNTER)) && \
    !defined(WOLFSSL_KCAPI_AES) && !defined(WOLFSSL_TI_CRYPT) && \
    !defined(WOLFSSL_XILINX_CRYPT) && !defined(WOLFSSL_NXP_HASHCRYPT_AES) && \
    !defined(WOLFSSL_HAVE_PSA) && !defined(WOLFSSL_DEVCRYPTO_CBC) && \
    !defined(WOLFSSL_IMXRT_DCP)

#include <wolfssl/wolfcrypt/cryptocb.h>

#define TEST_CRYPTOCB_SETKEY_IV_DEVID 0x4956534b /* "IVSK" */

static byte cbSetKeyIvSeen[WC_AES_BLOCK_SIZE];
static int cbSetKeyIvCalls = 0;
static const void* cbSetKeyIvAux = NULL;
static word32 cbSetKeyIvAuxSz = 0;
static int cbSetKeyIvFlags = 0;

/* Device takes AES keys through the generic SetKey callback and loads the IV
 * from setkey.aux, then does CBC and CTR itself. It records aes->reg. */
static int test_CryptoCb_SetKeyIv_Cb(int devId, wc_CryptoInfo* info,
    void* ctx)
{
    Aes* aes = NULL;

    (void)ctx;

    if (devId != TEST_CRYPTOCB_SETKEY_IV_DEVID)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (info->algo_type == WC_ALGO_TYPE_SETKEY &&
            info->setkey.type == WC_SETKEY_AES) {
        /* The IV comes to the device in aux; wolfCrypt does not set it. */
        aes = (Aes*)info->setkey.obj;
        cbSetKeyIvAux = info->setkey.aux;
        cbSetKeyIvAuxSz = info->setkey.auxSz;
        cbSetKeyIvFlags = info->setkey.flags;
        if (info->setkey.aux != NULL &&
                info->setkey.auxSz == WC_AES_BLOCK_SIZE)
            XMEMCPY(aes->reg, info->setkey.aux, WC_AES_BLOCK_SIZE);
        else
            XMEMSET(aes->reg, 0, WC_AES_BLOCK_SIZE);
        return 0;
    }
    if (info->algo_type != WC_ALGO_TYPE_CIPHER)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
#ifdef HAVE_AES_CBC
    if (info->cipher.type == WC_CIPHER_AES_CBC)
        aes = info->cipher.aescbc.aes;
#endif
#ifdef WOLFSSL_AES_COUNTER
    if (info->cipher.type == WC_CIPHER_AES_CTR)
        aes = info->cipher.aesctr.aes;
#endif
    if (aes == NULL)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    XMEMCPY(cbSetKeyIvSeen, aes->reg, WC_AES_BLOCK_SIZE);
    cbSetKeyIvCalls++;
    return 0;
}

int test_wc_CryptoCb_SetKey_Iv(void)
{
    EXPECT_DECLS;
    Aes aes;
    byte key[AES_128_KEY_SIZE];
    byte iv[WC_AES_BLOCK_SIZE];
    byte in[WC_AES_BLOCK_SIZE];
    byte out[WC_AES_BLOCK_SIZE];
    byte zero[WC_AES_BLOCK_SIZE];

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(key, 0x11, sizeof(key));
    XMEMSET(iv, 0xA5, sizeof(iv));
    XMEMSET(in, 0, sizeof(in));
    XMEMSET(zero, 0, sizeof(zero));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_SETKEY_IV_DEVID,
        test_CryptoCb_SetKeyIv_Cb, NULL), 0);

#ifdef HAVE_AES_CBC
    /* SetKey: the device's CBC must start from iv. */
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_SETKEY_IV_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), iv, AES_ENCRYPTION), 0);
    XMEMSET(cbSetKeyIvSeen, 0, sizeof(cbSetKeyIvSeen));
    cbSetKeyIvCalls = 0;
    ExpectIntEQ(wc_AesCbcEncrypt(&aes, out, in, sizeof(in)), 0);
    ExpectIntEQ(cbSetKeyIvCalls, 1);
    ExpectBufEQ(cbSetKeyIvSeen, iv, sizeof(iv));

    /* No IV: the device gets no aux and starts from zeros. */
    cbSetKeyIvAux = key;
    cbSetKeyIvAuxSz = 1;
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION),
        0);
    ExpectTrue(cbSetKeyIvAux == NULL);
    ExpectIntEQ(cbSetKeyIvAuxSz, 0);
    cbSetKeyIvCalls = 0;
    ExpectIntEQ(wc_AesCbcEncrypt(&aes, out, in, sizeof(in)), 0);
    ExpectIntEQ(cbSetKeyIvCalls, 1);
    ExpectBufEQ(cbSetKeyIvSeen, zero, sizeof(zero));

    /* The device is told the key is for decrypt. */
    cbSetKeyIvFlags = AES_ENCRYPTION;
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), iv, AES_DECRYPTION), 0);
    ExpectIntEQ(cbSetKeyIvFlags, AES_DECRYPTION);
    wc_AesFree(&aes);
#endif

#ifdef WOLFSSL_AES_COUNTER
    /* SetKeyDirect: the device's CTR must start from iv. */
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_SETKEY_IV_DEVID), 0);
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, key, sizeof(key), iv,
        AES_ENCRYPTION), 0);
    XMEMSET(cbSetKeyIvSeen, 0, sizeof(cbSetKeyIvSeen));
    cbSetKeyIvCalls = 0;
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, out, in, sizeof(in)), 0);
    ExpectIntEQ(cbSetKeyIvCalls, 1);
    ExpectBufEQ(cbSetKeyIvSeen, iv, sizeof(iv));

    /* No IV: the device gets no aux and starts from zeros. */
    cbSetKeyIvAux = key;
    cbSetKeyIvAuxSz = 1;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, key, sizeof(key), NULL,
        AES_ENCRYPTION), 0);
    ExpectTrue(cbSetKeyIvAux == NULL);
    ExpectIntEQ(cbSetKeyIvAuxSz, 0);
    cbSetKeyIvCalls = 0;
    ExpectIntEQ(wc_AesCtrEncrypt(&aes, out, in, sizeof(in)), 0);
    ExpectIntEQ(cbSetKeyIvCalls, 1);
    ExpectBufEQ(cbSetKeyIvSeen, zero, sizeof(zero));

    /* The device is told the key is for decrypt. */
    cbSetKeyIvFlags = AES_ENCRYPTION;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, key, sizeof(key), iv,
        AES_DECRYPTION), 0);
    ExpectIntEQ(cbSetKeyIvFlags, AES_DECRYPTION);
    wc_AesFree(&aes);
#endif

    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_SETKEY_IV_DEVID);

    return EXPECT_RESULT();
}

#else

int test_wc_CryptoCb_SetKey_Iv(void)
{
    return TEST_SKIPPED;
}

#endif /* TEST_AES_SETKEY_CB_PATH && (HAVE_AES_CBC || WOLFSSL_AES_COUNTER)
        * && !own CBC/CTR ports */

/*----------------------------------------------------------------------------*
 | CryptoCB AES_SETKEY through wc_AesSetKeyDirect
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_AES_SETKEY) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    defined(TEST_AES_SW_SETKEY) && \
    (defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER))

#include <wolfssl/wolfcrypt/cryptocb.h>

#define TEST_CRYPTOCB_AES_SETKEY_DIRECT_DEVID 0x4153444b /* "ASDK" */

static int cbAesSetKeyDirectCalled = 0;
static int cbAesSetKeyDirectRet = 0;

/* AES_SETKEY device: returns cbAesSetKeyDirectRet for every AES key. */
static int test_CryptoCb_AesSetKeyDirect_Cb(int devId, wc_CryptoInfo* info,
    void* ctx)
{
    (void)ctx;

    if (devId != TEST_CRYPTOCB_AES_SETKEY_DIRECT_DEVID)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (info->algo_type == WC_ALGO_TYPE_CIPHER &&
            info->cipher.type == WC_CIPHER_AES &&
            info->cipher.aessetkey.aes != NULL) {
        cbAesSetKeyDirectCalled++;
        return cbAesSetKeyDirectRet;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

int test_wc_CryptoCb_AesSetKeyDirect(void)
{
    EXPECT_DECLS;
    Aes aes;
    byte key[AES_128_KEY_SIZE];
    byte iv[WC_AES_BLOCK_SIZE];
    byte zero[WC_AES_BLOCK_SIZE];

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(key, 0x11, sizeof(key));
    XMEMSET(iv, 0xA5, sizeof(iv));
    XMEMSET(zero, 0, sizeof(zero));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(
        TEST_CRYPTOCB_AES_SETKEY_DIRECT_DEVID,
        test_CryptoCb_AesSetKeyDirect_Cb, NULL), 0);
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AES_SETKEY_DIRECT_DEVID),
        0);

    /* Device takes the key: it is marked set and the IV is loaded.
     * Update: with no software key schedule it is not marked set. */
    cbAesSetKeyDirectRet = 0;
    cbAesSetKeyDirectCalled = 0;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, key, sizeof(key), iv,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(cbAesSetKeyDirectCalled, 1);
    ExpectIntEQ(aes.keyInstalled, TEST_AES_DEV_KEY_SET);
    ExpectIntEQ(aes.keylen, AES_128_KEY_SIZE);
    ExpectBufEQ((byte*)aes.reg, iv, WC_AES_BLOCK_SIZE);

    /* No IV: the IV is zeroed. */
    cbAesSetKeyDirectCalled = 0;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, key, sizeof(key), NULL,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(cbAesSetKeyDirectCalled, 1);
    ExpectBufEQ((byte*)aes.reg, zero, WC_AES_BLOCK_SIZE);

    /* Device fails: its error comes back and its handle is dropped. */
    cbAesSetKeyDirectRet = WC_NO_ERR_TRACE(WC_HW_E);
    cbAesSetKeyDirectCalled = 0;
    aes.devCtx = &aes;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, key, sizeof(key), iv,
        AES_ENCRYPTION), WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(cbAesSetKeyDirectCalled, 1);
    ExpectNull(aes.devCtx);

    /* Device hands it back: software builds the key schedule. */
    cbAesSetKeyDirectRet = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    cbAesSetKeyDirectCalled = 0;
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, key, sizeof(key), iv,
        AES_ENCRYPTION), 0);
    ExpectIntEQ(cbAesSetKeyDirectCalled, 1);
    ExpectIntEQ(aes.keyInstalled, 1);
    ExpectIntEQ(aes.rounds, 10);

    wc_AesFree(&aes);
    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_AES_SETKEY_DIRECT_DEVID);

    return EXPECT_RESULT();
}

#else

int test_wc_CryptoCb_AesSetKeyDirect(void)
{
    return TEST_SKIPPED;
}

#endif

/*----------------------------------------------------------------------------*
 | CryptoCB: wc_AesSetKeyDirect keeps the raw key for the device
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    defined(TEST_AES_SW_KEY) && \
    (defined(WOLFSSL_AES_DIRECT) || defined(WOLFSSL_AES_COUNTER))

#include <wolfssl/wolfcrypt/cryptocb.h>

#define TEST_CRYPTOCB_AES_DEVKEY_DEVID 0x44564b59 /* "DVKY" */

/* wc_CryptoCb_AesSetKey() skips the finder, so only the generic SetKey
 * device is counted. PPC asm has no generic SetKey step.
 * Update: PPC asm now has the generic SetKey step. */
#if defined(WOLF_CRYPTO_CB_FIND) && defined(WOLF_CRYPTO_CB_SETKEY) && \
    defined(TEST_AES_SW_SETKEY)
#define TEST_AES_DEVKEY_COUNT
static int cbAesDevKeySetKeyCalled = 0;
#endif

/* Device that hands every request back to software. */
static int test_CryptoCb_AesDevKey_Cb(int devId, wc_CryptoInfo* info,
    void* ctx)
{
    (void)devId;
    (void)ctx;
    (void)info;
#ifdef TEST_AES_DEVKEY_COUNT
    if (info->algo_type == WC_ALGO_TYPE_SETKEY &&
            info->setkey.type == WC_SETKEY_AES) {
        cbAesDevKeySetKeyCalled++;
    }
#endif
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

#ifdef WOLF_CRYPTO_CB_FIND
#ifdef WOLFSSL_SWDEV
    #include <tests/swdev/swdev_loader.h>
#endif
/* Finder that sends an Aes with no device to the test device. */
static int test_CryptoCb_AesDevKey_FindCb(int devId, int algoType)
{
    (void)algoType;
    return (devId == INVALID_DEVID) ? TEST_CRYPTOCB_AES_DEVKEY_DEVID : devId;
}
#endif

int test_wc_CryptoCb_AesSetKeyDirect_DevKey(void)
{
    EXPECT_DECLS;
    Aes aes;
    byte keyA[AES_128_KEY_SIZE];
    byte keyB[AES_128_KEY_SIZE];
    byte keyLong[AES_256_KEY_SIZE + 1];

    XMEMSET(&aes, 0, sizeof(aes));
    XMEMSET(keyA, 0x11, sizeof(keyA));
    XMEMSET(keyB, 0x22, sizeof(keyB));
    XMEMSET(keyLong, 0x33, sizeof(keyLong));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_AES_DEVKEY_DEVID,
        test_CryptoCb_AesDevKey_Cb, NULL), 0);
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AES_DEVKEY_DEVID), 0);

    /* Software takes each key; devKey must follow so a device can use it. */
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, keyA, sizeof(keyA), NULL,
        AES_ENCRYPTION), 0);
    ExpectBufEQ((byte*)aes.devKey, keyA, sizeof(keyA));
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, keyB, sizeof(keyB), NULL,
        AES_ENCRYPTION), 0);
    ExpectBufEQ((byte*)aes.devKey, keyB, sizeof(keyB));

    /* Not an AES key size: turned down, and devKey keeps the last key. */
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, keyLong, AES_128_KEY_SIZE + 4, NULL,
        AES_ENCRYPTION), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectBufEQ((byte*)aes.devKey, keyB, sizeof(keyB));
    /* Too long for devKey: turned down, and devKey keeps the last key. */
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, keyLong, sizeof(keyLong), NULL,
        AES_ENCRYPTION), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectBufEQ((byte*)aes.devKey, keyB, sizeof(keyB));
    wc_AesFree(&aes);

#ifdef WOLF_CRYPTO_CB_FIND
    /* Find mode: an Aes with no device still keeps devKey, and the finder
     * sends its key to the device. */
    wc_CryptoCb_SetDeviceFindCb(test_CryptoCb_AesDevKey_FindCb);
#ifdef TEST_AES_DEVKEY_COUNT
    cbAesDevKeySetKeyCalled = 0;
#endif
    XMEMSET(&aes, 0, sizeof(aes));
    ExpectIntEQ(wc_AesInit(&aes, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, keyA, sizeof(keyA), NULL,
        AES_ENCRYPTION), 0);
    ExpectBufEQ((byte*)aes.devKey, keyA, sizeof(keyA));
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, keyB, sizeof(keyB), NULL,
        AES_ENCRYPTION), 0);
    ExpectBufEQ((byte*)aes.devKey, keyB, sizeof(keyB));
#ifdef TEST_AES_DEVKEY_COUNT
    ExpectIntEQ(cbAesDevKeySetKeyCalled, 2);
    /* A NULL key goes through the finder too, unless AES_SETKEY turns it
     * down first. The device hands it back, so software turns it down. */
    cbAesDevKeySetKeyCalled = 0;
    ExpectIntEQ(wc_AesSetKey(&aes, NULL, AES_128_KEY_SIZE, NULL,
        AES_ENCRYPTION), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_AesSetKeyDirect(&aes, NULL, AES_128_KEY_SIZE, NULL,
        AES_ENCRYPTION), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WOLF_CRYPTO_CB_AES_SETKEY
    ExpectIntEQ(cbAesDevKeySetKeyCalled, 0);
#else
    ExpectIntEQ(cbAesDevKeySetKeyCalled, 2);
#endif
#endif
    wc_AesFree(&aes);
    /* Put back the finder the test harness uses */
#ifdef WOLFSSL_SWDEV
    wc_CryptoCb_SetDeviceFindCb(wc_SwDev_FindCb);
#else
    wc_CryptoCb_SetDeviceFindCb(NULL);
#endif
#endif /* WOLF_CRYPTO_CB_FIND */

    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_AES_DEVKEY_DEVID);

    return EXPECT_RESULT();
}

#else

int test_wc_CryptoCb_AesSetKeyDirect_DevKey(void)
{
    return TEST_SKIPPED;
}

#endif

/*----------------------------------------------------------------------------*
 | CryptoCB: wc_AesFree wipes the key when the device handles the free
 *----------------------------------------------------------------------------*/

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE) && \
    !defined(NO_AES) && defined(WOLFSSL_AES_128) && \
    defined(TEST_AES_SW_KEY) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)

#include <wolfssl/wolfcrypt/cryptocb.h>

#define TEST_CRYPTOCB_AES_FREE_DEVID 0x41465245 /* "AFRE" */

/* Device that handles the free and needs the key while doing so. */
static int test_CryptoCb_AesFree_Cb(int devId, wc_CryptoInfo* info, void* ctx)
{
    (void)devId;

    if (info->algo_type == WC_ALGO_TYPE_FREE &&
            info->free.algo == WC_ALGO_TYPE_CIPHER &&
            info->free.type == WC_CIPHER_AES) {
        XMEMCPY(ctx, ((Aes*)info->free.obj)->devKey, AES_128_KEY_SIZE);
        return 0;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

int test_wc_CryptoCb_AesFree(void)
{
    EXPECT_DECLS;
    static const byte key[AES_128_KEY_SIZE] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
    };
    byte seen[AES_128_KEY_SIZE];
    Aes aes;
    byte left = 0;
    word32 i;

    XMEMSET(seen, 0, sizeof(seen));
    XMEMSET(&aes, 0, sizeof(aes));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_AES_FREE_DEVID,
        test_CryptoCb_AesFree_Cb, seen), 0);
    ExpectIntEQ(wc_AesInit(&aes, NULL, TEST_CRYPTOCB_AES_FREE_DEVID), 0);
    ExpectIntEQ(wc_AesSetKey(&aes, key, sizeof(key), NULL, AES_ENCRYPTION), 0);
    wc_AesFree(&aes);
    ExpectBufEQ(seen, key, sizeof(key));
    for (i = 0; i < (word32)sizeof(aes); i++)
        left |= ((const byte*)&aes)[i];
    ExpectIntEQ(left, 0);

    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_AES_FREE_DEVID);

    return EXPECT_RESULT();
}

#else

int test_wc_CryptoCb_AesFree(void)
{
    return TEST_SKIPPED;
}

#endif
