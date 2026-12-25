/* test_lms_xmss.c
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

#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/asn.h>
#ifdef HAVE_ECC
#include <wolfssl/wolfcrypt/ecc.h>
#endif
#ifdef WOLF_CRYPTO_CB
#include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#include <tests/api/api.h>
#include <tests/utils.h>
#include <tests/api/test_lms_xmss.h>

/* getpid() gives the stateful LMS/XMSS test key files a per-process name so
 * parallel unit.test runs in one directory do not clobber each other. */
#if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
#include <unistd.h>
#endif

/* A key bound to no device needs the software core, or swdev to route it. */
#if defined(WOLFSSL_HAVE_LMS) && \
    (!defined(WOLF_CRYPTO_CB_ONLY_LMS) || defined(WOLFSSL_SWDEV))
    #define TEST_LMS_SW_AVAILABLE
#endif
#if defined(WOLFSSL_HAVE_XMSS) && \
    (!defined(WOLF_CRYPTO_CB_ONLY_XMSS) || defined(WOLFSSL_SWDEV))
    #define TEST_XMSS_SW_AVAILABLE
#endif

/*----------------------------------------------------------------------------*/
/* LMS tests                                                                  */
/*----------------------------------------------------------------------------*/

#if defined(WOLFSSL_HAVE_LMS) && (!defined(WOLFSSL_LMS_VERIFY_ONLY) || \
    (defined(WOLF_CRYPTO_CB) && defined(WOLF_PRIVATE_KEY_ID)))

#include <wolfssl/wolfcrypt/wc_lms.h>

/* Helper: set the L1-H10-W8 params the tests share, H5 on small builds */
static int test_lms_set_params(LmsKey* key)
{
#if !defined(WOLFSSL_LMS_MAX_HEIGHT) || (WOLFSSL_LMS_MAX_HEIGHT >= 10)
    return wc_LmsKey_SetParameters(key, 1, 10, 8);
#else
    return wc_LmsKey_SetParameters(key, 1, 5, 8);
#endif
}
#endif

#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY)

#ifdef TEST_LMS_SW_AVAILABLE
/* Per-process temp file: parallel unit.test runs (e.g. CI shards sharing a
 * working directory) must not clobber each other's stateful LMS private key. */
static const char* lms_test_priv_key_file(void)
{
    static char lmsPath[64];
    if (lmsPath[0] == '\0') {
    #if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
        (void)XSNPRINTF(lmsPath, sizeof(lmsPath),
            "./wolfssl_test_lms_%d.key", (int)getpid());
    #else
        (void)XSNPRINTF(lmsPath, sizeof(lmsPath), "./wolfssl_test_lms.key");
    #endif
    }
    return lmsPath;
}
#define LMS_TEST_PRIV_KEY_FILE lms_test_priv_key_file()

/* Set to 1 to make test_lms_write_key() simulate a non-volatile storage write
 * that never completes. */
static int lms_write_key_fail = 0;

static int test_lms_write_key(const byte* priv, word32 privSz, void* context)
{
    FILE* f;
    int ret = WC_LMS_RC_SAVED_TO_NV_MEMORY;

    if (lms_write_key_fail)
        return -1;

    f = fopen((const char*)context, "wb");
    if (f == NULL)
        return -1;
    if (fwrite(priv, 1, privSz, f) != privSz)
        ret = -1;
    fclose(f);
    return ret;
}

static int test_lms_read_key(byte* priv, word32 privSz, void* context)
{
    FILE* f = fopen((const char*)context, "rb");
    if (f == NULL)
        return -1;
    if (fread(priv, 1, privSz, f) == 0) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return WC_LMS_RC_READ_TO_MEMORY;
}

/* Helper: init an LMS key on devId with callbacks and L1-H10-W8 params */
static int test_lms_init_key_ex(LmsKey* key, int devId)
{
    int ret;

    ret = wc_LmsKey_Init(key, NULL, devId);
    if (ret != 0) return ret;

    ret = test_lms_set_params(key);
    if (ret != 0) return ret;

    ret = wc_LmsKey_SetWriteCb(key, test_lms_write_key);
    if (ret != 0) return ret;

    ret = wc_LmsKey_SetReadCb(key, test_lms_read_key);
    if (ret != 0) return ret;

    ret = wc_LmsKey_SetContext(key, (void*)LMS_TEST_PRIV_KEY_FILE);
    if (ret != 0) return ret;

    return 0;
}

/* Helper: init an LMS key with callbacks and L1-H10-W8 params */
static int test_lms_init_key(LmsKey* key, WC_RNG* rng)
{
    (void)rng;
    return test_lms_init_key_ex(key, INVALID_DEVID);
}
#endif /* TEST_LMS_SW_AVAILABLE */

#endif /* WOLFSSL_HAVE_LMS && !WOLFSSL_LMS_VERIFY_ONLY */

#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY)
/* In-memory private key storage for the LMS key callbacks, so tests work
 * without a filesystem. */
typedef struct TestLmsMemKey {
    /* Private key data. */
    byte   priv[8192];
    /* Length of private key data in bytes. */
    word32 privSz;
} TestLmsMemKey;

/* Write the private key to the in-memory storage.
 *
 * @param [in] priv     Private key data.
 * @param [in] privSz   Length of private key data in bytes.
 * @param [in] context  TestLmsMemKey to write to.
 * @return  WC_LMS_RC_SAVED_TO_NV_MEMORY on success.
 * @return  WC_LMS_RC_WRITE_FAIL when the private key does not fit.
 */
static int test_lms_mem_write_key(const byte* priv, word32 privSz,
    void* context)
{
    TestLmsMemKey* mem = (TestLmsMemKey*)context;

    if (privSz > (word32)sizeof(mem->priv))
        return WC_LMS_RC_WRITE_FAIL;
    XMEMCPY(mem->priv, priv, privSz);
    mem->privSz = privSz;
    return WC_LMS_RC_SAVED_TO_NV_MEMORY;
}

#ifdef TEST_LMS_SW_AVAILABLE
/* Read the private key from the in-memory storage.
 *
 * @param [out] priv     Buffer to hold private key data.
 * @param [in]  privSz   Length of private key data in bytes.
 * @param [in]  context  TestLmsMemKey to read from.
 * @return  WC_LMS_RC_READ_TO_MEMORY on success.
 * @return  WC_LMS_RC_READ_FAIL when the stored length differs.
 */
static int test_lms_mem_read_key(byte* priv, word32 privSz, void* context)
{
    TestLmsMemKey* mem = (TestLmsMemKey*)context;

    if (privSz != mem->privSz)
        return WC_LMS_RC_READ_FAIL;
    XMEMCPY(priv, mem->priv, privSz);
    return WC_LMS_RC_READ_TO_MEMORY;
}
#endif /* TEST_LMS_SW_AVAILABLE */
#endif /* WOLFSSL_HAVE_LMS && !WOLFSSL_LMS_VERIFY_ONLY */

/*
 * Test basic LMS sign/verify with multiple signings.
 * Uses L1-H10-W8 (1024 total signatures, 32-entry leaf cache).
 */
int test_wc_LmsKey_sign_verify(void)
{
    EXPECT_DECLS;
#if defined(TEST_LMS_SW_AVAILABLE) && !defined(WOLFSSL_LMS_VERIFY_ONLY)
    LmsKey  key;
    WC_RNG  rng;
    byte    msg[] = "test message for LMS signing";
    byte    sig[2048];
    word32  sigSz;
    int     i;
    int     numSigs = 5;

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    (void)remove(LMS_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(test_lms_init_key(&key, &rng), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);

    for (i = 0; i < numSigs; i++) {
        sigSz = sizeof(sig);
        ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
    }

    wc_LmsKey_Free(&key);
    wc_FreeRng(&rng);
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLF_CRYPTO_CB_ONLY_LMS) && \
    !defined(WOLFSSL_NO_LMS_SHA256_256) && (LMS_MAX_LEVELS >= 2) && \
    (LMS_MAX_HEIGHT >= 10) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
/* RFC 8554 Appendix F, Test Case 2: two levels with different parameter sets.
 * Level 0: LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4.
 * Level 1: LMS_SHA256_M32_H5  / LMOTS_SHA256_N32_W8. */
static const byte lms_rfc8554_tc2_pub[60] = {
    0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x03,
    0xd0, 0x8f, 0xab, 0xd4, 0xa2, 0x09, 0x1f, 0xf0, 0xa8, 0xcb, 0x4e, 0xd8,
    0x34, 0xe7, 0x45, 0x34, 0x32, 0xa5, 0x88, 0x85, 0xcd, 0x9b, 0xa0, 0x43,
    0x12, 0x35, 0x46, 0x6b, 0xff, 0x96, 0x51, 0xc6, 0xc9, 0x21, 0x24, 0x40,
    0x4d, 0x45, 0xfa, 0x53, 0xcf, 0x16, 0x1c, 0x28, 0xf1, 0xad, 0x5a, 0x8e
};

static const byte lms_rfc8554_tc2_msg[131] = {
    0x54, 0x68, 0x65, 0x20, 0x65, 0x6e, 0x75, 0x6d, 0x65, 0x72, 0x61, 0x74,
    0x69, 0x6f, 0x6e, 0x20, 0x69, 0x6e, 0x20, 0x74, 0x68, 0x65, 0x20, 0x43,
    0x6f, 0x6e, 0x73, 0x74, 0x69, 0x74, 0x75, 0x74, 0x69, 0x6f, 0x6e, 0x2c,
    0x20, 0x6f, 0x66, 0x20, 0x63, 0x65, 0x72, 0x74, 0x61, 0x69, 0x6e, 0x20,
    0x72, 0x69, 0x67, 0x68, 0x74, 0x73, 0x2c, 0x20, 0x73, 0x68, 0x61, 0x6c,
    0x6c, 0x20, 0x6e, 0x6f, 0x74, 0x20, 0x62, 0x65, 0x20, 0x63, 0x6f, 0x6e,
    0x73, 0x74, 0x72, 0x75, 0x65, 0x64, 0x20, 0x74, 0x6f, 0x20, 0x64, 0x65,
    0x6e, 0x79, 0x20, 0x6f, 0x72, 0x20, 0x64, 0x69, 0x73, 0x70, 0x61, 0x72,
    0x61, 0x67, 0x65, 0x20, 0x6f, 0x74, 0x68, 0x65, 0x72, 0x73, 0x20, 0x72,
    0x65, 0x74, 0x61, 0x69, 0x6e, 0x65, 0x64, 0x20, 0x62, 0x79, 0x20, 0x74,
    0x68, 0x65, 0x20, 0x70, 0x65, 0x6f, 0x70, 0x6c, 0x65, 0x2e, 0x0a
};

static const byte lms_rfc8554_tc2_sig[3860] = {
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x03,
    0x3d, 0x46, 0xbe, 0xe8, 0x66, 0x0f, 0x8f, 0x21, 0x5d, 0x3f, 0x96, 0x40,
    0x8a, 0x7a, 0x64, 0xcf, 0x1c, 0x4d, 0xa0, 0x2b, 0x63, 0xa5, 0x5f, 0x62,
    0xc6, 0x66, 0xef, 0x57, 0x07, 0xa9, 0x14, 0xce, 0x06, 0x74, 0xe8, 0xcb,
    0x7a, 0x55, 0xf0, 0xc4, 0x8d, 0x48, 0x4f, 0x31, 0xf3, 0xaa, 0x4a, 0xf9,
    0x71, 0x9a, 0x74, 0xf2, 0x2c, 0xf8, 0x23, 0xb9, 0x44, 0x31, 0xd0, 0x1c,
    0x92, 0x6e, 0x2a, 0x76, 0xbb, 0x71, 0x22, 0x6d, 0x27, 0x97, 0x00, 0xec,
    0x81, 0xc9, 0xe9, 0x5f, 0xb1, 0x1a, 0x0d, 0x10, 0xd0, 0x65, 0x27, 0x9a,
    0x57, 0x96, 0xe2, 0x65, 0xae, 0x17, 0x73, 0x7c, 0x44, 0xeb, 0x8c, 0x59,
    0x45, 0x08, 0xe1, 0x26, 0xa9, 0xa7, 0x87, 0x0b, 0xf4, 0x36, 0x08, 0x20,
    0xbd, 0xeb, 0x9a, 0x01, 0xd9, 0x69, 0x37, 0x79, 0xe4, 0x16, 0x82, 0x8e,
    0x75, 0xbd, 0xdd, 0x7d, 0x8c, 0x70, 0xd5, 0x0a, 0x0a, 0xc8, 0xba, 0x39,
    0x81, 0x09, 0x09, 0xd4, 0x45, 0xf4, 0x4c, 0xb5, 0xbb, 0x58, 0xde, 0x73,
    0x7e, 0x60, 0xcb, 0x43, 0x45, 0x30, 0x27, 0x86, 0xef, 0x2c, 0x6b, 0x14,
    0xaf, 0x21, 0x2c, 0xa1, 0x9e, 0xde, 0xaa, 0x3b, 0xfc, 0xfe, 0x8b, 0xaa,
    0x66, 0x21, 0xce, 0x88, 0x48, 0x0d, 0xf2, 0x37, 0x1d, 0xd3, 0x7a, 0xdd,
    0x73, 0x2c, 0x9d, 0xe4, 0xea, 0x2c, 0xe0, 0xdf, 0xfa, 0x53, 0xc9, 0x26,
    0x49, 0xa1, 0x8d, 0x39, 0xa5, 0x07, 0x88, 0xf4, 0x65, 0x29, 0x87, 0xf2,
    0x26, 0xa1, 0xd4, 0x81, 0x68, 0x20, 0x5d, 0xf6, 0xae, 0x7c, 0x58, 0xe0,
    0x49, 0xa2, 0x5d, 0x49, 0x07, 0xed, 0xc1, 0xaa, 0x90, 0xda, 0x8a, 0xa5,
    0xe5, 0xf7, 0x67, 0x17, 0x73, 0xe9, 0x41, 0xd8, 0x05, 0x53, 0x60, 0x21,
    0x5c, 0x6b, 0x60, 0xdd, 0x35, 0x46, 0x3c, 0xf2, 0x24, 0x0a, 0x9c, 0x06,
    0xd6, 0x94, 0xe9, 0xcb, 0x54, 0xe7, 0xb1, 0xe1, 0xbf, 0x49, 0x4d, 0x0d,
    0x1a, 0x28, 0xc0, 0xd3, 0x1a, 0xcc, 0x75, 0x16, 0x1f, 0x4f, 0x48, 0x5d,
    0xfd, 0x3c, 0xb9, 0x57, 0x8e, 0x83, 0x6e, 0xc2, 0xdc, 0x72, 0x2f, 0x37,
    0xed, 0x30, 0x87, 0x2e, 0x07, 0xf2, 0xb8, 0xbd, 0x03, 0x74, 0xeb, 0x57,
    0xd2, 0x2c, 0x61, 0x4e, 0x09, 0x15, 0x0f, 0x6c, 0x0d, 0x87, 0x74, 0xa3,
    0x9a, 0x6e, 0x16, 0x82, 0x11, 0x03, 0x5d, 0xc5, 0x29, 0x88, 0xab, 0x46,
    0xea, 0xca, 0x9e, 0xc5, 0x97, 0xfb, 0x18, 0xb4, 0x93, 0x6e, 0x66, 0xef,
    0x2f, 0x0d, 0xf2, 0x6e, 0x8d, 0x1e, 0x34, 0xda, 0x28, 0xcb, 0xb3, 0xaf,
    0x75, 0x23, 0x13, 0x72, 0x0c, 0x7b, 0x34, 0x54, 0x34, 0xf7, 0x2d, 0x65,
    0x31, 0x43, 0x28, 0xbb, 0xb0, 0x30, 0xd0, 0xf0, 0xf6, 0xd5, 0xe4, 0x7b,
    0x28, 0xea, 0x91, 0x00, 0x8f, 0xb1, 0x1b, 0x05, 0x01, 0x77, 0x05, 0xa8,
    0xbe, 0x3b, 0x2a, 0xdb, 0x83, 0xc6, 0x0a, 0x54, 0xf9, 0xd1, 0xd1, 0xb2,
    0xf4, 0x76, 0xf9, 0xe3, 0x93, 0xeb, 0x56, 0x95, 0x20, 0x3d, 0x2b, 0xa6,
    0xad, 0x81, 0x5e, 0x6a, 0x11, 0x1e, 0xa2, 0x93, 0xdc, 0xc2, 0x10, 0x33,
    0xf9, 0x45, 0x3d, 0x49, 0xc8, 0xe5, 0xa6, 0x38, 0x7f, 0x58, 0x8b, 0x1e,
    0xa4, 0xf7, 0x06, 0x21, 0x7c, 0x15, 0x1e, 0x05, 0xf5, 0x5a, 0x6e, 0xb7,
    0x99, 0x7b, 0xe0, 0x9d, 0x56, 0xa3, 0x26, 0xa3, 0x2f, 0x9c, 0xba, 0x1f,
    0xbe, 0x1c, 0x07, 0xbb, 0x49, 0xfa, 0x04, 0xce, 0xcf, 0x9d, 0xf1, 0xa1,
    0xb8, 0x15, 0x48, 0x3c, 0x75, 0xd7, 0xa2, 0x7c, 0xc8, 0x8a, 0xd1, 0xb1,
    0x23, 0x8e, 0x5e, 0xa9, 0x86, 0xb5, 0x3e, 0x08, 0x70, 0x45, 0x72, 0x3c,
    0xe1, 0x61, 0x87, 0xed, 0xa2, 0x2e, 0x33, 0xb2, 0xc7, 0x07, 0x09, 0xe5,
    0x32, 0x51, 0x02, 0x5a, 0xbd, 0xe8, 0x93, 0x96, 0x45, 0xfc, 0x8c, 0x06,
    0x93, 0xe9, 0x77, 0x63, 0x92, 0x8f, 0x00, 0xb2, 0xe3, 0xc7, 0x5a, 0xf3,
    0x94, 0x2d, 0x8d, 0xda, 0xee, 0x81, 0xb5, 0x9a, 0x6f, 0x1f, 0x67, 0xef,
    0xda, 0x0e, 0xf8, 0x1d, 0x11, 0x87, 0x3b, 0x59, 0x13, 0x7f, 0x67, 0x80,
    0x0b, 0x35, 0xe8, 0x1b, 0x01, 0x56, 0x3d, 0x18, 0x7c, 0x4a, 0x15, 0x75,
    0xa1, 0xac, 0xb9, 0x2d, 0x08, 0x7b, 0x51, 0x7a, 0x88, 0x33, 0x38, 0x3f,
    0x05, 0xd3, 0x57, 0xef, 0x46, 0x78, 0xde, 0x0c, 0x57, 0xff, 0x9f, 0x1b,
    0x2d, 0xa6, 0x1d, 0xfd, 0xe5, 0xd8, 0x83, 0x18, 0xbc, 0xdd, 0xe4, 0xd9,
    0x06, 0x1c, 0xc7, 0x5c, 0x2d, 0xe3, 0xcd, 0x47, 0x40, 0xdd, 0x77, 0x39,
    0xca, 0x3e, 0xf6, 0x6f, 0x19, 0x30, 0x02, 0x6f, 0x47, 0xd9, 0xeb, 0xaa,
    0x71, 0x3b, 0x07, 0x17, 0x6f, 0x76, 0xf9, 0x53, 0xe1, 0xc2, 0xe7, 0xf8,
    0xf2, 0x71, 0xa6, 0xca, 0x37, 0x5d, 0xbf, 0xb8, 0x3d, 0x71, 0x9b, 0x16,
    0x35, 0xa7, 0xd8, 0xa1, 0x38, 0x91, 0x95, 0x79, 0x44, 0xb1, 0xc2, 0x9b,
    0xb1, 0x01, 0x91, 0x3e, 0x16, 0x6e, 0x11, 0xbd, 0x5f, 0x34, 0x18, 0x6f,
    0xa6, 0xc0, 0xa5, 0x55, 0xc9, 0x02, 0x6b, 0x25, 0x6a, 0x68, 0x60, 0xf4,
    0x86, 0x6b, 0xd6, 0xd0, 0xb5, 0xbf, 0x90, 0x62, 0x70, 0x86, 0xc6, 0x14,
    0x91, 0x33, 0xf8, 0x28, 0x2c, 0xe6, 0xc9, 0xb3, 0x62, 0x24, 0x42, 0x44,
    0x3d, 0x5e, 0xca, 0x95, 0x9d, 0x6c, 0x14, 0xca, 0x83, 0x89, 0xd1, 0x2c,
    0x40, 0x68, 0xb5, 0x03, 0xe4, 0xe3, 0xc3, 0x9b, 0x63, 0x5b, 0xea, 0x24,
    0x5d, 0x9d, 0x05, 0xa2, 0x55, 0x8f, 0x24, 0x9c, 0x96, 0x61, 0xc0, 0x42,
    0x7d, 0x2e, 0x48, 0x9c, 0xa5, 0xb5, 0xdd, 0xe2, 0x20, 0xa9, 0x03, 0x33,
    0xf4, 0x86, 0x2a, 0xec, 0x79, 0x32, 0x23, 0xc7, 0x81, 0x99, 0x7d, 0xa9,
    0x82, 0x66, 0xc1, 0x2c, 0x50, 0xea, 0x28, 0xb2, 0xc4, 0x38, 0xe7, 0xa3,
    0x79, 0xeb, 0x10, 0x6e, 0xca, 0x0c, 0x7f, 0xd6, 0x00, 0x6e, 0x9b, 0xf6,
    0x12, 0xf3, 0xea, 0x0a, 0x45, 0x4b, 0xa3, 0xbd, 0xb7, 0x6e, 0x80, 0x27,
    0x99, 0x2e, 0x60, 0xde, 0x01, 0xe9, 0x09, 0x4f, 0xdd, 0xeb, 0x33, 0x49,
    0x88, 0x39, 0x14, 0xfb, 0x17, 0xa9, 0x62, 0x1a, 0xb9, 0x29, 0xd9, 0x70,
    0xd1, 0x01, 0xe4, 0x5f, 0x82, 0x78, 0xc1, 0x4b, 0x03, 0x2b, 0xca, 0xb0,
    0x2b, 0xd1, 0x56, 0x92, 0xd2, 0x1b, 0x6c, 0x5c, 0x20, 0x4a, 0xbb, 0xf0,
    0x77, 0xd4, 0x65, 0x55, 0x3b, 0xd6, 0xed, 0xa6, 0x45, 0xe6, 0xc3, 0x06,
    0x5d, 0x33, 0xb1, 0x0d, 0x51, 0x8a, 0x61, 0xe1, 0x5e, 0xd0, 0xf0, 0x92,
    0xc3, 0x22, 0x26, 0x28, 0x1a, 0x29, 0xc8, 0xa0, 0xf5, 0x0c, 0xde, 0x0a,
    0x8c, 0x66, 0x23, 0x6e, 0x29, 0xc2, 0xf3, 0x10, 0xa3, 0x75, 0xce, 0xbd,
    0xa1, 0xdc, 0x6b, 0xb9, 0xa1, 0xa0, 0x1d, 0xae, 0x6c, 0x7a, 0xba, 0x8e,
    0xbe, 0xdc, 0x63, 0x71, 0xa7, 0xd5, 0x2a, 0xac, 0xb9, 0x55, 0xf8, 0x3b,
    0xd6, 0xe4, 0xf8, 0x4d, 0x29, 0x49, 0xdc, 0xc1, 0x98, 0xfb, 0x77, 0xc7,
    0xe5, 0xcd, 0xf6, 0x04, 0x0b, 0x0f, 0x84, 0xfa, 0xf8, 0x28, 0x08, 0xbf,
    0x98, 0x55, 0x77, 0xf0, 0xa2, 0xac, 0xf2, 0xec, 0x7e, 0xd7, 0xc0, 0xb0,
    0xae, 0x8a, 0x27, 0x0e, 0x95, 0x17, 0x43, 0xff, 0x23, 0xe0, 0xb2, 0xdd,
    0x12, 0xe9, 0xc3, 0xc8, 0x28, 0xfb, 0x55, 0x98, 0xa2, 0x24, 0x61, 0xaf,
    0x94, 0xd5, 0x68, 0xf2, 0x92, 0x40, 0xba, 0x28, 0x20, 0xc4, 0x59, 0x1f,
    0x71, 0xc0, 0x88, 0xf9, 0x6e, 0x09, 0x5d, 0xd9, 0x8b, 0xea, 0xe4, 0x56,
    0x57, 0x9e, 0xbb, 0xba, 0x36, 0xf6, 0xd9, 0xca, 0x26, 0x13, 0xd1, 0xc2,
    0x6e, 0xee, 0x4d, 0x8c, 0x73, 0x21, 0x7a, 0xc5, 0x96, 0x2b, 0x5f, 0x31,
    0x47, 0xb4, 0x92, 0xe8, 0x83, 0x15, 0x97, 0xfd, 0x89, 0xb6, 0x4a, 0xa7,
    0xfd, 0xe8, 0x2e, 0x19, 0x74, 0xd2, 0xf6, 0x77, 0x95, 0x04, 0xdc, 0x21,
    0x43, 0x5e, 0xb3, 0x10, 0x93, 0x50, 0x75, 0x6b, 0x9f, 0xda, 0xbe, 0x1c,
    0x6f, 0x36, 0x80, 0x81, 0xbd, 0x40, 0xb2, 0x7e, 0xbc, 0xb9, 0x81, 0x9a,
    0x75, 0xd7, 0xdf, 0x8b, 0xb0, 0x7b, 0xb0, 0x5d, 0xb1, 0xba, 0xb7, 0x05,
    0xa4, 0xb7, 0xe3, 0x71, 0x25, 0x18, 0x63, 0x39, 0x46, 0x4a, 0xd8, 0xfa,
    0xaa, 0x4f, 0x05, 0x2c, 0xc1, 0x27, 0x29, 0x19, 0xfd, 0xe3, 0xe0, 0x25,
    0xbb, 0x64, 0xaa, 0x8e, 0x0e, 0xb1, 0xfc, 0xbf, 0xcc, 0x25, 0xac, 0xb5,
    0xf7, 0x18, 0xce, 0x4f, 0x7c, 0x21, 0x82, 0xfb, 0x39, 0x3a, 0x18, 0x14,
    0xb0, 0xe9, 0x42, 0x49, 0x0e, 0x52, 0xd3, 0xbc, 0xa8, 0x17, 0xb2, 0xb2,
    0x6e, 0x90, 0xd4, 0xc9, 0xb0, 0xcc, 0x38, 0x60, 0x8a, 0x6c, 0xef, 0x5e,
    0xb1, 0x53, 0xaf, 0x08, 0x58, 0xac, 0xc8, 0x67, 0xc9, 0x92, 0x2a, 0xed,
    0x43, 0xbb, 0x67, 0xd7, 0xb3, 0x3a, 0xcc, 0x51, 0x93, 0x13, 0xd2, 0x8d,
    0x41, 0xa5, 0xc6, 0xfe, 0x6c, 0xf3, 0x59, 0x5d, 0xd5, 0xee, 0x63, 0xf0,
    0xa4, 0xc4, 0x06, 0x5a, 0x08, 0x35, 0x90, 0xb2, 0x75, 0x78, 0x8b, 0xee,
    0x7a, 0xd8, 0x75, 0xa7, 0xf8, 0x8d, 0xd7, 0x37, 0x20, 0x70, 0x8c, 0x6c,
    0x6c, 0x0e, 0xcf, 0x1f, 0x43, 0xbb, 0xaa, 0xda, 0xe6, 0xf2, 0x08, 0x55,
    0x7f, 0xdc, 0x07, 0xbd, 0x4e, 0xd9, 0x1f, 0x88, 0xce, 0x4c, 0x0d, 0xe8,
    0x42, 0x76, 0x1c, 0x70, 0xc1, 0x86, 0xbf, 0xda, 0xfa, 0xfc, 0x44, 0x48,
    0x34, 0xbd, 0x34, 0x18, 0xbe, 0x42, 0x53, 0xa7, 0x1e, 0xaf, 0x41, 0xd7,
    0x18, 0x75, 0x3a, 0xd0, 0x77, 0x54, 0xca, 0x3e, 0xff, 0xd5, 0x96, 0x0b,
    0x03, 0x36, 0x98, 0x17, 0x95, 0x72, 0x14, 0x26, 0x80, 0x35, 0x99, 0xed,
    0x5b, 0x2b, 0x75, 0x16, 0x92, 0x0e, 0xfc, 0xbe, 0x32, 0xad, 0xa4, 0xbc,
    0xf6, 0xc7, 0x3b, 0xd2, 0x9e, 0x3f, 0xa1, 0x52, 0xd9, 0xad, 0xec, 0xa3,
    0x60, 0x20, 0xfd, 0xee, 0xee, 0x1b, 0x73, 0x95, 0x21, 0xd3, 0xea, 0x8c,
    0x0d, 0xa4, 0x97, 0x00, 0x3d, 0xf1, 0x51, 0x38, 0x97, 0xb0, 0xf5, 0x47,
    0x94, 0xa8, 0x73, 0x67, 0x0b, 0x8d, 0x93, 0xbc, 0xca, 0x2a, 0xe4, 0x7e,
    0x64, 0x42, 0x4b, 0x74, 0x23, 0xe1, 0xf0, 0x78, 0xd9, 0x55, 0x4b, 0xb5,
    0x23, 0x2c, 0xc6, 0xde, 0x8a, 0xae, 0x9b, 0x83, 0xfa, 0x5b, 0x95, 0x10,
    0xbe, 0xb3, 0x9c, 0xcf, 0x4b, 0x4e, 0x1d, 0x9c, 0x0f, 0x19, 0xd5, 0xe1,
    0x7f, 0x58, 0xe5, 0xb8, 0x70, 0x5d, 0x9a, 0x68, 0x37, 0xa7, 0xd9, 0xbf,
    0x99, 0xcd, 0x13, 0x38, 0x7a, 0xf2, 0x56, 0xa8, 0x49, 0x16, 0x71, 0xf1,
    0xf2, 0xf2, 0x2a, 0xf2, 0x53, 0xbc, 0xff, 0x54, 0xb6, 0x73, 0x19, 0x9b,
    0xdb, 0x7d, 0x05, 0xd8, 0x10, 0x64, 0xef, 0x05, 0xf8, 0x0f, 0x01, 0x53,
    0xd0, 0xbe, 0x79, 0x19, 0x68, 0x4b, 0x23, 0xda, 0x8d, 0x42, 0xff, 0x3e,
    0xff, 0xdb, 0x7c, 0xa0, 0x98, 0x50, 0x33, 0xf3, 0x89, 0x18, 0x1f, 0x47,
    0x65, 0x91, 0x38, 0x00, 0x3d, 0x71, 0x2b, 0x5e, 0xc0, 0xa6, 0x14, 0xd3,
    0x1c, 0xc7, 0x48, 0x7f, 0x52, 0xde, 0x86, 0x64, 0x91, 0x6a, 0xf7, 0x9c,
    0x98, 0x45, 0x6b, 0x2c, 0x94, 0xa8, 0x03, 0x80, 0x83, 0xdb, 0x55, 0x39,
    0x1e, 0x34, 0x75, 0x86, 0x22, 0x50, 0x27, 0x4a, 0x1d, 0xe2, 0x58, 0x4f,
    0xec, 0x97, 0x5f, 0xb0, 0x95, 0x36, 0x79, 0x2c, 0xfb, 0xfc, 0xf6, 0x19,
    0x28, 0x56, 0xcc, 0x76, 0xeb, 0x5b, 0x13, 0xdc, 0x47, 0x09, 0xe2, 0xf7,
    0x30, 0x1d, 0xdf, 0xf2, 0x6e, 0xc1, 0xb2, 0x3d, 0xe2, 0xd1, 0x88, 0xc9,
    0x99, 0x16, 0x6c, 0x74, 0xe1, 0xe1, 0x4b, 0xbc, 0x15, 0xf4, 0x57, 0xcf,
    0x4e, 0x47, 0x1a, 0xe1, 0x3d, 0xcb, 0xdd, 0x9c, 0x50, 0xf4, 0xd6, 0x46,
    0xfc, 0x62, 0x78, 0xe8, 0xfe, 0x7e, 0xb6, 0xcb, 0x5c, 0x94, 0x10, 0x0f,
    0xa8, 0x70, 0x18, 0x73, 0x80, 0xb7, 0x77, 0xed, 0x19, 0xd7, 0x86, 0x8f,
    0xd8, 0xca, 0x7c, 0xeb, 0x7f, 0xa7, 0xd5, 0xcc, 0x86, 0x1c, 0x5b, 0xda,
    0xc9, 0x8e, 0x74, 0x95, 0xeb, 0x0a, 0x2c, 0xee, 0xc1, 0x92, 0x4a, 0xe9,
    0x79, 0xf4, 0x4c, 0x53, 0x90, 0xeb, 0xed, 0xdd, 0xc6, 0x5d, 0x6e, 0xc1,
    0x12, 0x87, 0xd9, 0x78, 0xb8, 0xdf, 0x06, 0x42, 0x19, 0xbc, 0x56, 0x79,
    0xf7, 0xd7, 0xb2, 0x64, 0xa7, 0x6f, 0xf2, 0x72, 0xb2, 0xac, 0x9f, 0x2f,
    0x7c, 0xfc, 0x9f, 0xdc, 0xfb, 0x6a, 0x51, 0x42, 0x82, 0x40, 0x02, 0x7a,
    0xfd, 0x9d, 0x52, 0xa7, 0x9b, 0x64, 0x7c, 0x90, 0xc2, 0x70, 0x9e, 0x06,
    0x0e, 0xd7, 0x0f, 0x87, 0x29, 0x9d, 0xd7, 0x98, 0xd6, 0x8f, 0x4f, 0xad,
    0xd3, 0xda, 0x6c, 0x51, 0xd8, 0x39, 0xf8, 0x51, 0xf9, 0x8f, 0x67, 0x84,
    0x0b, 0x96, 0x4e, 0xbe, 0x73, 0xf8, 0xce, 0xc4, 0x15, 0x72, 0x53, 0x8e,
    0xc6, 0xbc, 0x13, 0x10, 0x34, 0xca, 0x28, 0x94, 0xeb, 0x73, 0x6b, 0x3b,
    0xda, 0x93, 0xd9, 0xf5, 0xf6, 0xfa, 0x6f, 0x6c, 0x0f, 0x03, 0xce, 0x43,
    0x36, 0x2b, 0x84, 0x14, 0x94, 0x03, 0x55, 0xfb, 0x54, 0xd3, 0xdf, 0xdd,
    0x03, 0x63, 0x3a, 0xe1, 0x08, 0xf3, 0xde, 0x3e, 0xbc, 0x85, 0xa3, 0xff,
    0x51, 0xef, 0xee, 0xa3, 0xbc, 0x2c, 0xf2, 0x7e, 0x16, 0x58, 0xf1, 0x78,
    0x9e, 0xe6, 0x12, 0xc8, 0x3d, 0x0f, 0x5f, 0xd5, 0x6f, 0x7c, 0xd0, 0x71,
    0x93, 0x0e, 0x29, 0x46, 0xbe, 0xee, 0xca, 0xa0, 0x4d, 0xcc, 0xea, 0x9f,
    0x97, 0x78, 0x60, 0x01, 0x47, 0x5e, 0x02, 0x94, 0xbc, 0x28, 0x52, 0xf6,
    0x2e, 0xb5, 0xd3, 0x9b, 0xb9, 0xfb, 0xee, 0xf7, 0x59, 0x16, 0xef, 0xe4,
    0x4a, 0x66, 0x2e, 0xca, 0xe3, 0x7e, 0xde, 0x27, 0xe9, 0xd6, 0xea, 0xdf,
    0xde, 0xb8, 0xf8, 0xb2, 0xb2, 0xdb, 0xcc, 0xbf, 0x96, 0xfa, 0x6d, 0xba,
    0xf7, 0x32, 0x1f, 0xb0, 0xe7, 0x01, 0xf4, 0xd4, 0x29, 0xc2, 0xf4, 0xdc,
    0xd1, 0x53, 0xa2, 0x74, 0x25, 0x74, 0x12, 0x6e, 0x5e, 0xac, 0xcc, 0x77,
    0x68, 0x6a, 0xcf, 0x6e, 0x3e, 0xe4, 0x8f, 0x42, 0x37, 0x66, 0xe0, 0xfc,
    0x46, 0x68, 0x10, 0xa9, 0x05, 0xff, 0x54, 0x53, 0xec, 0x99, 0x89, 0x7b,
    0x56, 0xbc, 0x55, 0xdd, 0x49, 0xb9, 0x91, 0x14, 0x2f, 0x65, 0x04, 0x3f,
    0x2d, 0x74, 0x4e, 0xeb, 0x93, 0x5b, 0xa7, 0xf4, 0xef, 0x23, 0xcf, 0x80,
    0xcc, 0x5a, 0x8a, 0x33, 0x5d, 0x36, 0x19, 0xd7, 0x81, 0xe7, 0x45, 0x48,
    0x26, 0xdf, 0x72, 0x0e, 0xec, 0x82, 0xe0, 0x60, 0x34, 0xc4, 0x46, 0x99,
    0xb5, 0xf0, 0xc4, 0x4a, 0x87, 0x87, 0x75, 0x2e, 0x05, 0x7f, 0xa3, 0x41,
    0x9b, 0x5b, 0xb0, 0xe2, 0x5d, 0x30, 0x98, 0x1e, 0x41, 0xcb, 0x13, 0x61,
    0x32, 0x2d, 0xba, 0x8f, 0x69, 0x93, 0x1c, 0xf4, 0x2f, 0xad, 0x3f, 0x3b,
    0xce, 0x6d, 0xed, 0x5b, 0x8b, 0xfc, 0x3d, 0x20, 0xa2, 0x14, 0x88, 0x61,
    0xb2, 0xaf, 0xc1, 0x45, 0x62, 0xdd, 0xd2, 0x7f, 0x12, 0x89, 0x7a, 0xbf,
    0x06, 0x85, 0x28, 0x8d, 0xcc, 0x5c, 0x49, 0x82, 0xf8, 0x26, 0x02, 0x68,
    0x46, 0xa2, 0x4b, 0xf7, 0x7e, 0x38, 0x3c, 0x7a, 0xac, 0xab, 0x1a, 0xb6,
    0x92, 0xb2, 0x9e, 0xd8, 0xc0, 0x18, 0xa6, 0x5f, 0x3d, 0xc2, 0xb8, 0x7f,
    0xf6, 0x19, 0xa6, 0x33, 0xc4, 0x1b, 0x4f, 0xad, 0xb1, 0xc7, 0x87, 0x25,
    0xc1, 0xf8, 0xf9, 0x22, 0xf6, 0x00, 0x97, 0x87, 0xb1, 0x96, 0x42, 0x47,
    0xdf, 0x01, 0x36, 0xb1, 0xbc, 0x61, 0x4a, 0xb5, 0x75, 0xc5, 0x9a, 0x16,
    0xd0, 0x89, 0x91, 0x7b, 0xd4, 0xa8, 0xb6, 0xf0, 0x4d, 0x95, 0xc5, 0x81,
    0x27, 0x9a, 0x13, 0x9b, 0xe0, 0x9f, 0xcf, 0x6e, 0x98, 0xa4, 0x70, 0xa0,
    0xbc, 0xec, 0xa1, 0x91, 0xfc, 0xe4, 0x76, 0xf9, 0x37, 0x00, 0x21, 0xcb,
    0xc0, 0x55, 0x18, 0xa7, 0xef, 0xd3, 0x5d, 0x89, 0xd8, 0x57, 0x7c, 0x99,
    0x0a, 0x5e, 0x19, 0x96, 0x1b, 0xa1, 0x62, 0x03, 0xc9, 0x59, 0xc9, 0x18,
    0x29, 0xba, 0x74, 0x97, 0xcf, 0xfc, 0xbb, 0x4b, 0x29, 0x45, 0x46, 0x45,
    0x4f, 0xa5, 0x38, 0x8a, 0x23, 0xa2, 0x2e, 0x80, 0x5a, 0x5c, 0xa3, 0x5f,
    0x95, 0x65, 0x98, 0x84, 0x8b, 0xda, 0x67, 0x86, 0x15, 0xfe, 0xc2, 0x8a,
    0xfd, 0x5d, 0xa6, 0x1a, 0x00, 0x00, 0x00, 0x06, 0xb3, 0x26, 0x49, 0x33,
    0x13, 0x05, 0x3c, 0xed, 0x38, 0x76, 0xdb, 0x9d, 0x23, 0x71, 0x48, 0x18,
    0x1b, 0x71, 0x73, 0xbc, 0x7d, 0x04, 0x2c, 0xef, 0xb4, 0xdb, 0xe9, 0x4d,
    0x2e, 0x58, 0xcd, 0x21, 0xa7, 0x69, 0xdb, 0x46, 0x57, 0xa1, 0x03, 0x27,
    0x9b, 0xa8, 0xef, 0x3a, 0x62, 0x9c, 0xa8, 0x4e, 0xe8, 0x36, 0x17, 0x2a,
    0x9c, 0x50, 0xe5, 0x1f, 0x45, 0x58, 0x17, 0x41, 0xcf, 0x80, 0x83, 0x15,
    0x0b, 0x49, 0x1c, 0xb4, 0xec, 0xbb, 0xab, 0xec, 0x12, 0x8e, 0x7c, 0x81,
    0xa4, 0x6e, 0x62, 0xa6, 0x7b, 0x57, 0x64, 0x0a, 0x0a, 0x78, 0xbe, 0x1c,
    0xbf, 0x7d, 0xd9, 0xd4, 0x19, 0xa1, 0x0c, 0xd8, 0x68, 0x6d, 0x16, 0x62,
    0x1a, 0x80, 0x81, 0x6b, 0xfd, 0xb5, 0xbd, 0xc5, 0x62, 0x11, 0xd7, 0x2c,
    0xa7, 0x0b, 0x81, 0xf1, 0x11, 0x7d, 0x12, 0x95, 0x29, 0xa7, 0x57, 0x0c,
    0xf7, 0x9c, 0xf5, 0x2a, 0x70, 0x28, 0xa4, 0x85, 0x38, 0xec, 0xdd, 0x3b,
    0x38, 0xd3, 0xd5, 0xd6, 0x2d, 0x26, 0x24, 0x65, 0x95, 0xc4, 0xfb, 0x73,
    0xa5, 0x25, 0xa5, 0xed, 0x2c, 0x30, 0x52, 0x4e, 0xbb, 0x1d, 0x8c, 0xc8,
    0x2e, 0x0c, 0x19, 0xbc, 0x49, 0x77, 0xc6, 0x89, 0x8f, 0xf9, 0x5f, 0xd3,
    0xd3, 0x10, 0xb0, 0xba, 0xe7, 0x16, 0x96, 0xce, 0xf9, 0x3c, 0x6a, 0x55,
    0x24, 0x56, 0xbf, 0x96, 0xe9, 0xd0, 0x75, 0xe3, 0x83, 0xbb, 0x75, 0x43,
    0xc6, 0x75, 0x84, 0x2b, 0xaf, 0xbf, 0xc7, 0xcd, 0xb8, 0x84, 0x83, 0xb3,
    0x27, 0x6c, 0x29, 0xd4, 0xf0, 0xa3, 0x41, 0xc2, 0xd4, 0x06, 0xe4, 0x0d,
    0x46, 0x53, 0xb7, 0xe4, 0xd0, 0x45, 0x85, 0x1a, 0xcf, 0x6a, 0x0a, 0x0e,
    0xa9, 0xc7, 0x10, 0xb8, 0x05, 0xcc, 0xed, 0x46, 0x35, 0xee, 0x8c, 0x10,
    0x73, 0x62, 0xf0, 0xfc, 0x8d, 0x80, 0xc1, 0x4d, 0x0a, 0xc4, 0x9c, 0x51,
    0x67, 0x03, 0xd2, 0x6d, 0x14, 0x75, 0x2f, 0x34, 0xc1, 0xc0, 0xd2, 0xc4,
    0x24, 0x75, 0x81, 0xc1, 0x8c, 0x2c, 0xf4, 0xde, 0x48, 0xe9, 0xce, 0x94,
    0x9b, 0xe7, 0xc8, 0x88, 0xe9, 0xca, 0xeb, 0xe4, 0xa4, 0x15, 0xe2, 0x91,
    0xfd, 0x10, 0x7d, 0x21, 0xdc, 0x1f, 0x08, 0x4b, 0x11, 0x58, 0x20, 0x82,
    0x49, 0xf2, 0x8f, 0x4f, 0x7c, 0x7e, 0x93, 0x1b, 0xa7, 0xb3, 0xbd, 0x0d,
    0x82, 0x4a, 0x45, 0x70, 0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x04,
    0x21, 0x5f, 0x83, 0xb7, 0xcc, 0xb9, 0xac, 0xbc, 0xd0, 0x8d, 0xb9, 0x7b,
    0x0d, 0x04, 0xdc, 0x2b, 0xa1, 0xcd, 0x03, 0x58, 0x33, 0xe0, 0xe9, 0x00,
    0x59, 0x60, 0x3f, 0x26, 0xe0, 0x7a, 0xd2, 0xaa, 0xd1, 0x52, 0x33, 0x8e,
    0x7a, 0x5e, 0x59, 0x84, 0xbc, 0xd5, 0xf7, 0xbb, 0x4e, 0xba, 0x40, 0xb7,
    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x0e, 0xb1, 0xed, 0x54,
    0xa2, 0x46, 0x0d, 0x51, 0x23, 0x88, 0xca, 0xd5, 0x33, 0x13, 0x8d, 0x24,
    0x05, 0x34, 0xe9, 0x7b, 0x1e, 0x82, 0xd3, 0x3b, 0xd9, 0x27, 0xd2, 0x01,
    0xdf, 0xc2, 0x4e, 0xbb, 0x11, 0xb3, 0x64, 0x90, 0x23, 0x69, 0x6f, 0x85,
    0x15, 0x0b, 0x18, 0x9e, 0x50, 0xc0, 0x0e, 0x98, 0x85, 0x0a, 0xc3, 0x43,
    0xa7, 0x7b, 0x36, 0x38, 0x31, 0x9c, 0x34, 0x7d, 0x73, 0x10, 0x26, 0x9d,
    0x3b, 0x77, 0x14, 0xfa, 0x40, 0x6b, 0x8c, 0x35, 0xb0, 0x21, 0xd5, 0x4d,
    0x4f, 0xda, 0xda, 0x7b, 0x9c, 0xe5, 0xd4, 0xba, 0x5b, 0x06, 0x71, 0x9e,
    0x72, 0xaa, 0xf5, 0x8c, 0x5a, 0xae, 0x7a, 0xca, 0x05, 0x7a, 0xa0, 0xe2,
    0xe7, 0x4e, 0x7d, 0xcf, 0xd1, 0x7a, 0x08, 0x23, 0x42, 0x9d, 0xb6, 0x29,
    0x65, 0xb7, 0xd5, 0x63, 0xc5, 0x7b, 0x4c, 0xec, 0x94, 0x2c, 0xc8, 0x65,
    0xe2, 0x9c, 0x1d, 0xad, 0x83, 0xca, 0xc8, 0xb4, 0xd6, 0x1a, 0xac, 0xc4,
    0x57, 0xf3, 0x36, 0xe6, 0xa1, 0x0b, 0x66, 0x32, 0x3f, 0x58, 0x87, 0xbf,
    0x35, 0x23, 0xdf, 0xca, 0xde, 0xe1, 0x58, 0x50, 0x3b, 0xfa, 0xa8, 0x9d,
    0xc6, 0xbf, 0x59, 0xda, 0xa8, 0x2a, 0xfd, 0x2b, 0x5e, 0xbb, 0x2a, 0x9c,
    0xa6, 0x57, 0x2a, 0x60, 0x67, 0xce, 0xe7, 0xc3, 0x27, 0xe9, 0x03, 0x9b,
    0x3b, 0x6e, 0xa6, 0xa1, 0xed, 0xc7, 0xfd, 0xc3, 0xdf, 0x92, 0x7a, 0xad,
    0xe1, 0x0c, 0x1c, 0x9f, 0x2d, 0x5f, 0xf4, 0x46, 0x45, 0x0d, 0x2a, 0x39,
    0x98, 0xd0, 0xf9, 0xf6, 0x20, 0x2b, 0x5e, 0x07, 0xc3, 0xf9, 0x7d, 0x24,
    0x58, 0xc6, 0x9d, 0x3c, 0x81, 0x90, 0x64, 0x39, 0x78, 0xd7, 0xa7, 0xf4,
    0xd6, 0x4e, 0x97, 0xe3, 0xf1, 0xc4, 0xa0, 0x8a, 0x7c, 0x5b, 0xc0, 0x3f,
    0xd5, 0x56, 0x82, 0xc0, 0x17, 0xe2, 0x90, 0x7e, 0xab, 0x07, 0xe5, 0xbb,
    0x2f, 0x19, 0x01, 0x43, 0x47, 0x5a, 0x60, 0x43, 0xd5, 0xe6, 0xd5, 0x26,
    0x34, 0x71, 0xf4, 0xee, 0xcf, 0x6e, 0x25, 0x75, 0xfb, 0xc6, 0xff, 0x37,
    0xed, 0xfa, 0x24, 0x9d, 0x6c, 0xda, 0x1a, 0x09, 0xf7, 0x97, 0xfd, 0x5a,
    0x3c, 0xd5, 0x3a, 0x06, 0x67, 0x00, 0xf4, 0x58, 0x63, 0xf0, 0x4b, 0x6c,
    0x8a, 0x58, 0xcf, 0xd3, 0x41, 0x24, 0x1e, 0x00, 0x2d, 0x0d, 0x2c, 0x02,
    0x17, 0x47, 0x2b, 0xf1, 0x8b, 0x63, 0x6a, 0xe5, 0x47, 0xc1, 0x77, 0x13,
    0x68, 0xd9, 0xf3, 0x17, 0x83, 0x5c, 0x9b, 0x0e, 0xf4, 0x30, 0xb3, 0xdf,
    0x40, 0x34, 0xf6, 0xaf, 0x00, 0xd0, 0xda, 0x44, 0xf4, 0xaf, 0x78, 0x00,
    0xbc, 0x7a, 0x5c, 0xf8, 0xa5, 0xab, 0xdb, 0x12, 0xdc, 0x71, 0x8b, 0x55,
    0x9b, 0x74, 0xca, 0xb9, 0x09, 0x0e, 0x33, 0xcc, 0x58, 0xa9, 0x55, 0x30,
    0x09, 0x81, 0xc4, 0x20, 0xc4, 0xda, 0x8f, 0xfd, 0x67, 0xdf, 0x54, 0x08,
    0x90, 0xa0, 0x62, 0xfe, 0x40, 0xdb, 0xa8, 0xb2, 0xc1, 0xc5, 0x48, 0xce,
    0xd2, 0x24, 0x73, 0x21, 0x9c, 0x53, 0x49, 0x11, 0xd4, 0x8c, 0xca, 0xab,
    0xfb, 0x71, 0xbc, 0x71, 0x86, 0x2f, 0x4a, 0x24, 0xeb, 0xd3, 0x76, 0xd2,
    0x88, 0xfd, 0x4e, 0x6f, 0xb0, 0x6e, 0xd8, 0x70, 0x57, 0x87, 0xc5, 0xfe,
    0xdc, 0x81, 0x3c, 0xd2, 0x69, 0x7e, 0x5b, 0x1a, 0xac, 0x1c, 0xed, 0x45,
    0x76, 0x7b, 0x14, 0xce, 0x88, 0x40, 0x9e, 0xae, 0xbb, 0x60, 0x1a, 0x93,
    0x55, 0x9a, 0xae, 0x89, 0x3e, 0x14, 0x3d, 0x1c, 0x39, 0x5b, 0xc3, 0x26,
    0xda, 0x82, 0x1d, 0x79, 0xa9, 0xed, 0x41, 0xdc, 0xfb, 0xe5, 0x49, 0x14,
    0x7f, 0x71, 0xc0, 0x92, 0xf4, 0xf3, 0xac, 0x52, 0x2b, 0x5c, 0xc5, 0x72,
    0x90, 0x70, 0x66, 0x50, 0x48, 0x7b, 0xae, 0x9b, 0xb5, 0x67, 0x1e, 0xcc,
    0x9c, 0xcc, 0x2c, 0xe5, 0x1e, 0xad, 0x87, 0xac, 0x01, 0x98, 0x52, 0x68,
    0x52, 0x12, 0x22, 0xfb, 0x90, 0x57, 0xdf, 0x7e, 0xd4, 0x18, 0x10, 0xb5,
    0xef, 0x0d, 0x4f, 0x7c, 0xc6, 0x73, 0x68, 0xc9, 0x0f, 0x57, 0x3b, 0x1a,
    0xc2, 0xce, 0x95, 0x6c, 0x36, 0x5e, 0xd3, 0x8e, 0x89, 0x3c, 0xe7, 0xb2,
    0xfa, 0xe1, 0x5d, 0x36, 0x85, 0xa3, 0xdf, 0x2f, 0xa3, 0xd4, 0xcc, 0x09,
    0x8f, 0xa5, 0x7d, 0xd6, 0x0d, 0x2c, 0x97, 0x54, 0xa8, 0xad, 0xe9, 0x80,
    0xad, 0x0f, 0x93, 0xf6, 0x78, 0x70, 0x75, 0xc3, 0xf6, 0x80, 0xa2, 0xba,
    0x19, 0x36, 0xa8, 0xc6, 0x1d, 0x1a, 0xf5, 0x2a, 0xb7, 0xe2, 0x1f, 0x41,
    0x6b, 0xe0, 0x9d, 0x2a, 0x8d, 0x64, 0xc3, 0xd3, 0xd8, 0x58, 0x29, 0x68,
    0xc2, 0x83, 0x99, 0x02, 0x22, 0x9f, 0x85, 0xae, 0xe2, 0x97, 0xe7, 0x17,
    0xc0, 0x94, 0xc8, 0xdf, 0x4a, 0x23, 0xbb, 0x5d, 0xb6, 0x58, 0xdd, 0x37,
    0x7b, 0xf0, 0xf4, 0xff, 0x3f, 0xfd, 0x8f, 0xba, 0x5e, 0x38, 0x3a, 0x48,
    0x57, 0x48, 0x02, 0xed, 0x54, 0x5b, 0xbe, 0x7a, 0x6b, 0x47, 0x53, 0x53,
    0x33, 0x53, 0xd7, 0x37, 0x06, 0x06, 0x76, 0x40, 0x13, 0x5a, 0x7c, 0xe5,
    0x17, 0x27, 0x9c, 0xd6, 0x83, 0x03, 0x97, 0x47, 0xd2, 0x18, 0x64, 0x7c,
    0x86, 0xe0, 0x97, 0xb0, 0xda, 0xa2, 0x87, 0x2d, 0x54, 0xb8, 0xf3, 0xe5,
    0x08, 0x59, 0x87, 0x62, 0x95, 0x47, 0xb8, 0x30, 0xd8, 0x11, 0x81, 0x61,
    0xb6, 0x50, 0x79, 0xfe, 0x7b, 0xc5, 0x9a, 0x99, 0xe9, 0xc3, 0xc7, 0x38,
    0x0e, 0x3e, 0x70, 0xb7, 0x13, 0x8f, 0xe5, 0xd9, 0xbe, 0x25, 0x51, 0x50,
    0x2b, 0x69, 0x8d, 0x09, 0xae, 0x19, 0x39, 0x72, 0xf2, 0x7d, 0x40, 0xf3,
    0x8d, 0xea, 0x26, 0x4a, 0x01, 0x26, 0xe6, 0x37, 0xd7, 0x4a, 0xe4, 0xc9,
    0x2a, 0x62, 0x49, 0xfa, 0x10, 0x34, 0x36, 0xd3, 0xeb, 0x0d, 0x40, 0x29,
    0xac, 0x71, 0x2b, 0xfc, 0x7a, 0x5e, 0xac, 0xbd, 0xd7, 0x51, 0x8d, 0x6d,
    0x4f, 0xe9, 0x03, 0xa5, 0xae, 0x65, 0x52, 0x7c, 0xd6, 0x5b, 0xb0, 0xd4,
    0xe9, 0x92, 0x5c, 0xa2, 0x4f, 0xd7, 0x21, 0x4d, 0xc6, 0x17, 0xc1, 0x50,
    0x54, 0x4e, 0x42, 0x3f, 0x45, 0x0c, 0x99, 0xce, 0x51, 0xac, 0x80, 0x05,
    0xd3, 0x3a, 0xcd, 0x74, 0xf1, 0xbe, 0xd3, 0xb1, 0x7b, 0x72, 0x66, 0xa4,
    0xa3, 0xbb, 0x86, 0xda, 0x7e, 0xba, 0x80, 0xb1, 0x01, 0xe1, 0x5c, 0xb7,
    0x9d, 0xe9, 0xa2, 0x07, 0x85, 0x2c, 0xf9, 0x12, 0x49, 0xef, 0x48, 0x06,
    0x19, 0xff, 0x2a, 0xf8, 0xca, 0xbc, 0xa8, 0x31, 0x25, 0xd1, 0xfa, 0xa9,
    0x4c, 0xbb, 0x0a, 0x03, 0xa9, 0x06, 0xf6, 0x83, 0xb3, 0xf4, 0x7a, 0x97,
    0xc8, 0x71, 0xfd, 0x51, 0x3e, 0x51, 0x0a, 0x7a, 0x25, 0xf2, 0x83, 0xb1,
    0x96, 0x07, 0x57, 0x78, 0x49, 0x61, 0x52, 0xa9, 0x1c, 0x2b, 0xf9, 0xda,
    0x76, 0xeb, 0xe0, 0x89, 0xf4, 0x65, 0x48, 0x77, 0xf2, 0xd5, 0x86, 0xae,
    0x71, 0x49, 0xc4, 0x06, 0xe6, 0x63, 0xea, 0xde, 0xb2, 0xb5, 0xc7, 0xe8,
    0x24, 0x29, 0xb9, 0xe8, 0xcb, 0x48, 0x34, 0xc8, 0x34, 0x64, 0xf0, 0x79,
    0x99, 0x53, 0x32, 0xe4, 0xb3, 0xc8, 0xf5, 0xa7, 0x2b, 0xb4, 0xb8, 0xc6,
    0xf7, 0x4b, 0x0d, 0x45, 0xdc, 0x6c, 0x1f, 0x79, 0x95, 0x2c, 0x0b, 0x74,
    0x20, 0xdf, 0x52, 0x5e, 0x37, 0xc1, 0x53, 0x77, 0xb5, 0xf0, 0x98, 0x43,
    0x19, 0xc3, 0x99, 0x39, 0x21, 0xe5, 0xcc, 0xd9, 0x7e, 0x09, 0x75, 0x92,
    0x06, 0x45, 0x30, 0xd3, 0x3d, 0xe3, 0xaf, 0xad, 0x57, 0x33, 0xcb, 0xe7,
    0x70, 0x3c, 0x52, 0x96, 0x26, 0x3f, 0x77, 0x34, 0x2e, 0xfb, 0xf5, 0xa0,
    0x47, 0x55, 0xb0, 0xb3, 0xc9, 0x97, 0xc4, 0x32, 0x84, 0x63, 0xe8, 0x4c,
    0xaa, 0x2d, 0xe3, 0xff, 0xdc, 0xd2, 0x97, 0xba, 0xaa, 0xac, 0xd7, 0xae,
    0x64, 0x6e, 0x44, 0xb5, 0xc0, 0xf1, 0x60, 0x44, 0xdf, 0x38, 0xfa, 0xbd,
    0x29, 0x6a, 0x47, 0xb3, 0xa8, 0x38, 0xa9, 0x13, 0x98, 0x2f, 0xb2, 0xe3,
    0x70, 0xc0, 0x78, 0xed, 0xb0, 0x42, 0xc8, 0x4d, 0xb3, 0x4c, 0xe3, 0x6b,
    0x46, 0xcc, 0xb7, 0x64, 0x60, 0xa6, 0x90, 0xcc, 0x86, 0xc3, 0x02, 0x45,
    0x7d, 0xd1, 0xcd, 0xe1, 0x97, 0xec, 0x80, 0x75, 0xe8, 0x2b, 0x39, 0x3d,
    0x54, 0x20, 0x75, 0x13, 0x4e, 0x2a, 0x17, 0xee, 0x70, 0xa5, 0xe1, 0x87,
    0x07, 0x5d, 0x03, 0xae, 0x3c, 0x85, 0x3c, 0xff, 0x60, 0x72, 0x9b, 0xa4,
    0x00, 0x00, 0x00, 0x05, 0x4d, 0xe1, 0xf6, 0x96, 0x5b, 0xda, 0xbc, 0x67,
    0x6c, 0x5a, 0x4d, 0xc7, 0xc3, 0x5f, 0x97, 0xf8, 0x2c, 0xb0, 0xe3, 0x1c,
    0x68, 0xd0, 0x4f, 0x1d, 0xad, 0x96, 0x31, 0x4f, 0xf0, 0x9e, 0x6b, 0x3d,
    0xe9, 0x6a, 0xee, 0xe3, 0x00, 0xd1, 0xf6, 0x8b, 0xf1, 0xbc, 0xa9, 0xfc,
    0x58, 0xe4, 0x03, 0x23, 0x36, 0xcd, 0x81, 0x9a, 0xaf, 0x57, 0x87, 0x44,
    0xe5, 0x0d, 0x13, 0x57, 0xa0, 0xe4, 0x28, 0x67, 0x04, 0xd3, 0x41, 0xaa,
    0x0a, 0x33, 0x7b, 0x19, 0xfe, 0x4b, 0xc4, 0x3c, 0x2e, 0x79, 0x96, 0x4d,
    0x4f, 0x35, 0x10, 0x89, 0xf2, 0xe0, 0xe4, 0x1c, 0x7c, 0x43, 0xae, 0x0d,
    0x49, 0xe7, 0xf4, 0x04, 0xb0, 0xf7, 0x5b, 0xe8, 0x0e, 0xa3, 0xaf, 0x09,
    0x8c, 0x97, 0x52, 0x42, 0x0a, 0x8a, 0xc0, 0xea, 0x2b, 0xbb, 0x1f, 0x4e,
    0xeb, 0xa0, 0x52, 0x38, 0xae, 0xf0, 0xd8, 0xce, 0x63, 0xf0, 0xc6, 0xe5,
    0xe4, 0x04, 0x1d, 0x95, 0x39, 0x8a, 0x6f, 0x7f, 0x3e, 0x0e, 0xe9, 0x7c,
    0xc1, 0x59, 0x18, 0x49, 0xd4, 0xed, 0x23, 0x63, 0x38, 0xb1, 0x47, 0xab,
    0xde, 0x9f, 0x51, 0xef, 0x9f, 0xd4, 0xe1, 0xc1
};

/* Offsets into the Test Case 2 signature. */
#define LMS_TC2_SIG0_OTS_TYPE_OFF   (4 + 4)
#define LMS_TC2_PUB1_OFF            (4 + 2508)
/* Bottom LMS signature: q || lmots_type || C || y[34] || lms_type || path */
#define LMS_TC2_SIG1_LMS_TYPE_OFF   (4 + 2508 + 56 + 4 + 4 + 32 * (1 + 34))
#endif

/*
 * Verify an HSS signature whose levels use different LMS and LM-OTS
 * parameter sets (RFC 8554, Section 6).
 *
 * Each level's lengths come from the typecodes in that level's public key, not
 * from the root parameters, and the levels must consume exactly sigSz bytes.
 */
int test_wc_LmsKey_verify_mixed_params(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLF_CRYPTO_CB_ONLY_LMS) && \
    !defined(WOLFSSL_NO_LMS_SHA256_256) && (LMS_MAX_LEVELS >= 2) && \
    (LMS_MAX_HEIGHT >= 10) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    LmsKey key;
    byte*  sig = NULL;
    word32 sigSz = (word32)sizeof(lms_rfc8554_tc2_sig);

    XMEMSET(&key, 0, sizeof(key));
    ExpectNotNull(sig = (byte*)XMALLOC(sigSz + 1, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (sig != NULL) {
        XMEMCPY(sig, lms_rfc8554_tc2_sig, sigSz);
        sig[sigSz] = 0;
    }

    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&key, lms_rfc8554_tc2_pub,
        (word32)sizeof(lms_rfc8554_tc2_pub)), 0);

    /* Valid signature verifies. */
    ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, lms_rfc8554_tc2_msg,
        (int)sizeof(lms_rfc8554_tc2_msg)), 0);

    /* One byte more: trailing bytes after the bottom signature. */
    ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz + 1, lms_rfc8554_tc2_msg,
        (int)sizeof(lms_rfc8554_tc2_msg)), WC_NO_ERR_TRACE(BUFFER_E));
    /* One byte short: the bottom signature does not fit exactly. */
    ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz - 1, lms_rfc8554_tc2_msg,
        (int)sizeof(lms_rfc8554_tc2_msg)), WC_NO_ERR_TRACE(BUFFER_E));
    /* More than any HSS signature: rejected before reading the signature. */
    ExpectIntEQ(wc_LmsKey_Verify(&key, sig, (word32)HSS_MAX_SIG_LEN + 1,
        lms_rfc8554_tc2_msg, (int)sizeof(lms_rfc8554_tc2_msg)),
        WC_NO_ERR_TRACE(BUFFER_E));

    /* Wrong message. */
    ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, lms_rfc8554_tc2_msg,
        (int)sizeof(lms_rfc8554_tc2_msg) - 1), WC_NO_ERR_TRACE(SIG_VERIFY_E));

    if (sig != NULL) {
        /* Top LM-OTS signature type differs from the root public key. */
        sig[LMS_TC2_SIG0_OTS_TYPE_OFF + 3] = LMOTS_SHA256_N32_W8;
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, lms_rfc8554_tc2_msg,
            (int)sizeof(lms_rfc8554_tc2_msg)), WC_NO_ERR_TRACE(SIG_TYPE_E));
        sig[LMS_TC2_SIG0_OTS_TYPE_OFF + 3] = LMOTS_SHA256_N32_W4;

        /* Unknown LMS type in the signed level 1 public key. */
        sig[LMS_TC2_PUB1_OFF + 3] = 0x7f;
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, lms_rfc8554_tc2_msg,
            (int)sizeof(lms_rfc8554_tc2_msg)), WC_NO_ERR_TRACE(PUBLIC_KEY_E));
        sig[LMS_TC2_PUB1_OFF + 3] = LMS_SHA256_M32_H5;

        /* Structural checks of all levels come before any hashing: with the
         * top LM-OTS signature corrupted (a hash failure) and a structural
         * fault lower down, the structural fault is reported. */
        sig[LMS_TC2_SIG0_OTS_TYPE_OFF + LMS_TYPE_LEN] ^= 0x01;
        /* Bottom LMS signature's LMS typecode changed to H10. */
        sig[LMS_TC2_SIG1_LMS_TYPE_OFF + 3] = LMS_SHA256_M32_H10;
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, lms_rfc8554_tc2_msg,
            (int)sizeof(lms_rfc8554_tc2_msg)), WC_NO_ERR_TRACE(SIG_TYPE_E));
        sig[LMS_TC2_SIG1_LMS_TYPE_OFF + 3] = LMS_SHA256_M32_H5;
        /* Only the hash failure is left. */
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, lms_rfc8554_tc2_msg,
            (int)sizeof(lms_rfc8554_tc2_msg)), WC_NO_ERR_TRACE(SIG_VERIFY_E));
        sig[LMS_TC2_SIG0_OTS_TYPE_OFF + LMS_TYPE_LEN] ^= 0x01;

        /* Restored signature still verifies. */
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, lms_rfc8554_tc2_msg,
            (int)sizeof(lms_rfc8554_tc2_msg)), 0);
    }

    wc_LmsKey_Free(&key);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_LMS_SW_AVAILABLE) && !defined(WOLF_CRYPTO_CB_ONLY_LMS) && \
    !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    !defined(WOLFSSL_NO_LMS_SHA256_256) && (LMS_MAX_LEVELS >= 3) && \
    (LMS_MAX_HEIGHT >= 10) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
/* Number of levels in the HSS signature of test_wc_LmsKey_verify_levels. */
#define TEST_LMS_LEVELS     3

/* Make a single-level SHA-256 key with the given height and Winternitz width.
 *
 * @param [out] key         LMS key to make.
 * @param [in]  mem         Storage for the private key.
 * @param [in]  rng         Random number generator.
 * @param [in]  height      Height of the tree: 5 or 10.
 * @param [in]  winternitz  Winternitz width: 1, 2, 4 or 8.
 * @return  0 on success.
 * @return  Other value when making the key fails.
 */
static int test_lms_make_level_key(LmsKey* key, TestLmsMemKey* mem,
    WC_RNG* rng, int height, int winternitz)
{
    int ret;

    ret = wc_LmsKey_Init(key, NULL, INVALID_DEVID);
    if (ret == 0)
        ret = wc_LmsKey_SetParameters(key, 1, height, winternitz);
    if (ret == 0)
        ret = wc_LmsKey_SetWriteCb(key, test_lms_mem_write_key);
    if (ret == 0)
        ret = wc_LmsKey_SetReadCb(key, test_lms_mem_read_key);
    if (ret == 0)
        ret = wc_LmsKey_SetContext(key, mem);
    if (ret == 0)
        ret = wc_LmsKey_MakeKey(key, rng);
    return ret;
}

/* Verify the first len bytes of an HSS signature.
 *
 * The bytes after len in the buffer are set to 0xff, so a check that let a
 * level reach past len would read typecodes that are not in the table, or not
 * the public key's, and fail with another error than BUFFER_E.
 *
 * @param [in] key    LMS key with the public key.
 * @param [in] sig    Whole HSS signature.
 * @param [in] len    Number of bytes to keep. At most HSS_MAX_SIG_LEN.
 * @param [in] cut    Buffer of HSS_MAX_SIG_LEN bytes.
 * @param [in] msg    Message that was signed.
 * @param [in] msgSz  Length of message in bytes.
 * @return  Return value of wc_LmsKey_Verify().
 */
static int test_lms_verify_cut(LmsKey* key, const byte* sig, word32 len,
    byte* cut, const byte* msg, int msgSz)
{
    XMEMCPY(cut, sig, len);
    XMEMSET(cut + len, 0xff, HSS_MAX_SIG_LEN - len);
    return wc_LmsKey_Verify(key, cut, len, msg, msgSz);
}
#endif

/*
 * Verify a three-level SHA-256 HSS signature whose levels use different
 * parameter sets, built from single-level keys:
 *   level 0: H5, W4;  level 1: H10, W4;  level 2: H5, W8.
 * Level 1 differs from the root only in its height, so its parameters must
 * not be taken from the root on matching LM-OTS typecodes alone.
 * Checks one case for each way the structure check, the hash function check
 * and the verification of each level can fail.
 */
int test_wc_LmsKey_verify_levels(void)
{
    EXPECT_DECLS;
#if defined(TEST_LMS_SW_AVAILABLE) && !defined(WOLF_CRYPTO_CB_ONLY_LMS) && \
    !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    !defined(WOLFSSL_NO_LMS_SHA256_256) && (LMS_MAX_LEVELS >= 3) && \
    (LMS_MAX_HEIGHT >= 10) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    static const byte msg[] = "HSS levels with different parameter sets";
    static const int  hs[TEST_LMS_LEVELS] = { 5, 10, 5 };
    static const int  ws[TEST_LMS_LEVELS] = { 4, 4, 8 };
    static TestLmsMemKey mem[TEST_LMS_LEVELS];
    LmsKey  keys[TEST_LMS_LEVELS];
    byte    pubs[TEST_LMS_LEVELS][HSS_MAX_PUBLIC_KEY_LEN];
    word32  pubSz = 0;
    word32  sigEnd[TEST_LMS_LEVELS];
    LmsKey  vkey;
    WC_RNG  rng;
    byte*   sig = NULL;
    byte*   cut = NULL;
    byte*   lvlSig = NULL;
    word32  lvlSigSz;
    word32  sigSz = 0;
    word32  pubLen = LMS_PUBKEY_LEN(WC_SHA256_DIGEST_SIZE);
    int     msgSz = (int)sizeof(msg);
    int     i;

    XMEMSET(keys, 0, sizeof(keys));
    XMEMSET(mem, 0, sizeof(mem));
    XMEMSET(&vkey, 0, sizeof(vkey));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(sigEnd, 0, sizeof(sigEnd));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(HSS_MAX_SIG_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(cut = (byte*)XMALLOC(HSS_MAX_SIG_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(lvlSig = (byte*)XMALLOC(HSS_MAX_SIG_LEN, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    for (i = 0; i < TEST_LMS_LEVELS; i++) {
        ExpectIntEQ(test_lms_make_level_key(&keys[i], &mem[i], &rng, hs[i],
            ws[i]), 0);
        pubSz = (word32)sizeof(pubs[i]);
        ExpectIntEQ(wc_LmsKey_ExportPubRaw(&keys[i], pubs[i], &pubSz), 0);
        ExpectIntEQ(pubSz, LMS_L_LEN + pubLen);
    }

    /* HSS signature: Nspk = 2 || sig[0] || pub[1] || sig[1] || pub[2] ||
     * sig[2]. Each single-level signature is 0 || LMS signature; drop the 0.
     * Level i signs the LMS public key of level i + 1 (no leading L). */
    if (EXPECT_SUCCESS()) {
        c32toa(TEST_LMS_LEVELS - 1, sig);
        sigSz = LMS_L_LEN;
    }
    for (i = 0; EXPECT_SUCCESS() && (i < TEST_LMS_LEVELS); i++) {
        const byte* signMsg = msg;
        int         signMsgSz = msgSz;

        if (i + 1 < TEST_LMS_LEVELS) {
            signMsg = pubs[i + 1] + LMS_L_LEN;
            signMsgSz = (int)pubLen;
        }
        lvlSigSz = HSS_MAX_SIG_LEN;
        ExpectIntEQ(wc_LmsKey_Sign(&keys[i], lvlSig, &lvlSigSz, signMsg,
            signMsgSz), 0);
        if (EXPECT_SUCCESS()) {
            XMEMCPY(sig + sigSz, lvlSig + LMS_L_LEN, lvlSigSz - LMS_L_LEN);
            sigSz += lvlSigSz - LMS_L_LEN;
            sigEnd[i] = sigSz;
        }
        if (EXPECT_SUCCESS() && (i + 1 < TEST_LMS_LEVELS)) {
            XMEMCPY(sig + sigSz, signMsg, pubLen);
            sigSz += pubLen;
        }
    }

    /* Root HSS public key: L = 3 || level 0 LMS public key. */
    if (EXPECT_SUCCESS()) {
        c32toa(TEST_LMS_LEVELS, pubs[0]);
    }
    ExpectIntEQ(wc_LmsKey_Init(&vkey, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&vkey, pubs[0], LMS_L_LEN + pubLen),
        0);

    /* Valid signature verifies. */
    ExpectIntEQ(wc_LmsKey_Verify(&vkey, sig, sigSz, msg, msgSz), 0);
    /* A one-level key has one signature length: one byte more is rejected
     * before verifying. */
    ExpectIntEQ(wc_LmsKey_Verify(&keys[TEST_LMS_LEVELS - 1], lvlSig,
        lvlSigSz + 1, msg, msgSz), WC_NO_ERR_TRACE(BUFFER_E));

    /* Truncated one byte before the end of each LMS signature and each
     * signed public key. Levels 0 and 1 fail the check that the LMS
     * signature and the next public key fit, the bottom level the check
     * that its signature consumes exactly the bytes left. */
    for (i = 0; EXPECT_SUCCESS() && (i < TEST_LMS_LEVELS); i++) {
        ExpectIntEQ(test_lms_verify_cut(&vkey, sig, sigEnd[i] - 1, cut, msg,
            msgSz), WC_NO_ERR_TRACE(BUFFER_E));
        if (i + 1 < TEST_LMS_LEVELS) {
            ExpectIntEQ(test_lms_verify_cut(&vkey, sig,
                sigEnd[i] + pubLen - 1, cut, msg, msgSz),
                WC_NO_ERR_TRACE(BUFFER_E));
        }
    }

    if (EXPECT_SUCCESS()) {
        byte* pub1 = sig + sigEnd[0];
        byte  saved[LMS_TYPE_LEN + LMS_TYPE_LEN];

        XMEMCPY(saved, pub1, sizeof(saved));

        /* Level 1 public key with the root's typecodes: the level 1
         * signature's LMS typecode (H10) no longer matches it. */
        c32toa(LMS_SHA256_M32_H5, pub1);
        c32toa(LMOTS_SHA256_N32_W4, pub1 + LMS_TYPE_LEN);
        ExpectIntEQ(wc_LmsKey_Verify(&vkey, sig, sigSz, msg, msgSz),
            WC_NO_ERR_TRACE(SIG_TYPE_E));

    #ifdef WOLFSSL_LMS_SHA256_192
        /* Level 1 public key with another hash function (SP 800-208,
         * Section 4). */
        c32toa(LMS_SHA256_M24_H5 & LMS_H_W_MASK, pub1);
        c32toa(LMOTS_SHA256_N24_W4 & LMS_H_W_MASK, pub1 + LMS_TYPE_LEN);
        ExpectIntEQ(wc_LmsKey_Verify(&vkey, sig, sigSz, msg, msgSz),
            WC_NO_ERR_TRACE(PUBLIC_KEY_E));
    #endif
    #if defined(WOLFSSL_LMS_SHAKE256) && \
        !defined(WOLFSSL_NO_LMS_SHAKE256_256)
        c32toa(LMS_SHAKE_M32_H5 & LMS_H_W_MASK, pub1);
        c32toa(LMOTS_SHAKE_N32_W4 & LMS_H_W_MASK, pub1 + LMS_TYPE_LEN);
        ExpectIntEQ(wc_LmsKey_Verify(&vkey, sig, sigSz, msg, msgSz),
            WC_NO_ERR_TRACE(PUBLIC_KEY_E));
    #endif

        XMEMCPY(pub1, saved, sizeof(saved));

        /* Level 0 signature fails: C of its LM-OTS signature changed. */
        sig[LMS_L_LEN + LMS_Q_LEN + LMS_TYPE_LEN] ^= 0x01;
        ExpectIntEQ(wc_LmsKey_Verify(&vkey, sig, sigSz, msg, msgSz),
            WC_NO_ERR_TRACE(SIG_VERIFY_E));
        sig[LMS_L_LEN + LMS_Q_LEN + LMS_TYPE_LEN] ^= 0x01;
    }

    wc_LmsKey_Free(&vkey);
    for (i = 0; i < TEST_LMS_LEVELS; i++) {
        wc_LmsKey_Free(&keys[i]);
    }
    XFREE(lvlSig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(cut, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/*
 * Test that a failed private key write permanently invalidates the key.
 *
 * RFC 8554 section 5.4.1 requires the advanced leaf index to be stored before
 * the signature is released. The signature is computed with the one-time key
 * at the current leaf and only then is the index advanced and written out, so
 * a failed write leaves storage pointing at a leaf that has already been used.
 * The key must refuse to sign again rather than hand out a second signature
 * from the same one-time key.
 */
int test_wc_LmsKey_write_fail(void)
{
    EXPECT_DECLS;
#if defined(TEST_LMS_SW_AVAILABLE) && !defined(WOLFSSL_LMS_VERIFY_ONLY)
    LmsKey  key;
    WC_RNG  rng;
    byte    msg[] = "test message for LMS signing";
    byte    sig[2048];
    word32  sigSz;
    word32  goodSigSz = 0;
    word32  i;
    int     nonZero;

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    (void)remove(LMS_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(test_lms_init_key(&key, &rng), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);

    sigSz = sizeof(sig);
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
    goodSigSz = sigSz;

    /* A signature was really produced, so the check below is not vacuous. */
    nonZero = 0;
    for (i = 0; i < goodSigSz; i++) {
        if (sig[i] != 0)
            nonZero++;
    }
    ExpectIntGT(nonZero, 0);

    /* Fail the write of the advanced private key. */
    lms_write_key_fail = 1;
    sigSz = sizeof(sig);
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(IO_FAILED_E));
    lms_write_key_fail = 0;

    /* The signature has to be erased as well, not just reported as failed.
     * The leaf index was never stored, so releasing it would allow the same
     * one-time key to sign twice. */
    nonZero = 0;
    for (i = 0; i < goodSigSz; i++) {
        if (sig[i] != 0)
            nonZero++;
    }
    ExpectIntEQ(nonZero, 0);

    /* Storage works again but the key must stay unusable. */
    sigSz = sizeof(sig);
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(BAD_STATE_E));

    wc_LmsKey_Free(&key);
    wc_FreeRng(&rng);
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
#endif
    return EXPECT_RESULT();
}

/*
 * Test LMS key reload after advancing past the leaf cache window.
 *
 * Reproduces a heap-buffer-overflow bug in wc_lms_treehash_init() where the
 * leaf cache write uses (i * hash_len) instead of ((i - leaf->idx) * hash_len).
 * When q > max_cb (default 32), wc_LmsKey_Reload calls wc_hss_init_auth_path
 * which calls wc_lms_treehash_init with q > 0, causing writes past the end of
 * the leaf cache buffer.
 *
 * Reproduction steps:
 *   1. Generate L1-H10-W8 key (cacheBits=5, max_cb=32)
 *   2. Sign 33 times to advance q past the cache window
 *   3. Free the key and reload from persisted state
 *   4. Sign and verify after reload
 *
 * Without the fix: heap-buffer-overflow at wc_lms_impl.c:1965
 * With the fix:    all operations succeed, signatures verify
 */
int test_wc_LmsKey_reload_cache(void)
{
    EXPECT_DECLS;
#if !defined(WOLF_CRYPTO_CB_ONLY_LMS) && \
    (defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
     (!defined(WOLFSSL_LMS_MAX_HEIGHT) || (WOLFSSL_LMS_MAX_HEIGHT >= 10)))
    LmsKey  key;
    LmsKey  vkey;
    WC_RNG  rng;
    byte    msg[] = "test message for LMS signing";
    byte    sig[2048];
    word32  sigSz;
    byte    pub[64];
    word32  pubSz = sizeof(pub);
    int     i;
    /* Sign 33 times to advance q past the 32-entry cache window. */
    int     preSigs = 33;

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&vkey, 0, sizeof(vkey));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Phase 1: Generate key and sign past cache window */
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(test_lms_init_key(&key, &rng), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);

    for (i = 0; i < preSigs; i++) {
        sigSz = sizeof(sig);
        ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
    }

    /* Save public key for verification after reload */
    ExpectIntEQ(wc_LmsKey_ExportPubRaw(&key, pub, &pubSz), 0);

    wc_LmsKey_Free(&key);

    /* Phase 2: Reload key. Triggers wc_lms_treehash_init with q=33 */
    ExpectIntEQ(test_lms_init_key(&key, &rng), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);

    /* Phase 3: Sign after reload and verify with separate verify-only key */
    sigSz = sizeof(sig);
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);

    ExpectIntEQ(wc_LmsKey_Init(&vkey, NULL, INVALID_DEVID), 0);
#if !defined(WOLFSSL_LMS_MAX_HEIGHT) || (WOLFSSL_LMS_MAX_HEIGHT >= 10)
    ExpectIntEQ(wc_LmsKey_SetParameters(&vkey, 1, 10, 8), 0);
#else
    ExpectIntEQ(wc_LmsKey_SetParameters(&vkey, 1, 5, 8), 0);
#endif
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&vkey, pub, pubSz), 0);
    ExpectIntEQ(wc_LmsKey_Verify(&vkey, sig, sigSz, msg, sizeof(msg)), 0);

    wc_LmsKey_Free(&vkey);
    wc_LmsKey_Free(&key);
    wc_FreeRng(&rng);
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
#endif
    return EXPECT_RESULT();
}

/* Signatures made after reloading an HSS key just before a middle-level tree
 * boundary must all verify. L3-H5-W4 crosses its first one at index 1024. */
int test_wc_LmsKey_reload_subtree_boundary(void)
{
    EXPECT_DECLS;
#if defined(TEST_LMS_SW_AVAILABLE) && !defined(WOLF_CRYPTO_CB_ONLY_LMS) && \
    !defined(WOLFSSL_LMS_VERIFY_ONLY) && !defined(WOLFSSL_WC_LMS_SMALL) && \
    !defined(WOLFSSL_LMS_NO_SIGN_SMOOTHING) && \
    !defined(WOLFSSL_WC_LMS_SERIALIZE_STATE) && \
    (!defined(WOLFSSL_LMS_MAX_LEVELS) || (WOLFSSL_LMS_MAX_LEVELS >= 3)) && \
    (!defined(WOLFSSL_NO_LMS_SHA256_256) || \
     defined(WOLFSSL_LMS_SHA256_192)) && \
    (!defined(WOLFSSL_LMS_MAX_HEIGHT) || (WOLFSSL_LMS_MAX_HEIGHT >= 5))
    LmsKey  key;
    LmsKey  vkey;
    WC_RNG  rng;
    byte    msg[] = "lms subtree boundary message";
    byte    sig[8192];
    word32  sigSz;
    byte    pub[64];
    word32  pubSz = sizeof(pub);
    int     i;
    /* First middle-level boundary of an L3-H5 key. */
    const int boundary = 1024;
    const int reloadAt = boundary - 24;  /* inside the last 2^5 signatures */
    const int endAt    = boundary + 40;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&vkey, 0, sizeof(vkey));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    (void)remove(LMS_TEST_PRIV_KEY_FILE);

    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 3, 5, 4), 0);
    ExpectIntEQ(wc_LmsKey_SetWriteCb(&key, test_lms_write_key), 0);
    ExpectIntEQ(wc_LmsKey_SetReadCb(&key, test_lms_read_key), 0);
    ExpectIntEQ(wc_LmsKey_SetContext(&key, (void*)LMS_TEST_PRIV_KEY_FILE), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);

    ExpectIntEQ(wc_LmsKey_ExportPubRaw(&key, pub, &pubSz), 0);

    /* Advance to just inside the danger window before the boundary. */
    for (i = 0; (i < reloadAt) && (EXPECT_SUCCESS()); i++) {
        sigSz = sizeof(sig);
        ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
    }

    /* Reload as a fresh process would, then rebuild the next subtrees. */
    wc_LmsKey_Free(&key);
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 3, 5, 4), 0);
    ExpectIntEQ(wc_LmsKey_SetWriteCb(&key, test_lms_write_key), 0);
    ExpectIntEQ(wc_LmsKey_SetReadCb(&key, test_lms_read_key), 0);
    ExpectIntEQ(wc_LmsKey_SetContext(&key, (void*)LMS_TEST_PRIV_KEY_FILE), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);

    ExpectIntEQ(wc_LmsKey_Init(&vkey, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&vkey, 3, 5, 4), 0);
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&vkey, pub, pubSz), 0);

    /* Every signature across the boundary must verify. */
    for (i = reloadAt; (i < endAt) && (EXPECT_SUCCESS()); i++) {
        sigSz = sizeof(sig);
        ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
        ExpectIntEQ(wc_LmsKey_Verify(&vkey, sig, sigSz, msg, sizeof(msg)), 0);
    }

    wc_LmsKey_Free(&vkey);
    wc_LmsKey_Free(&key);
    wc_FreeRng(&rng);
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
#endif
    return EXPECT_RESULT();
}

/*----------------------------------------------------------------------------*/
/* Crypto callback devId reload tests                                         */
/*----------------------------------------------------------------------------*/

/* XMSS-SHA2_10_256 is only in the algorithm table when SHA-256 and a height
 * of 10 are both compiled in. */
#if defined(WC_XMSS_SHA256) && \
    (WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 256) && \
    (WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 256) && \
    (WOLFSSL_XMSS_MIN_HEIGHT <= 10) && (WOLFSSL_XMSS_MAX_HEIGHT >= 10)
    #define TEST_XMSS_H10_AVAILABLE
#endif

#ifdef WOLF_CRYPTO_CB
/* devId of the accelerators registered by the reload tests below. */
#define TEST_LMS_XMSS_CRYPTOCB_DEVID 0x4C4D5853 /* "LMXS" */
#endif

/* Must be the exact union of the two test guards below, or the callback has
 * no caller and -Wunused-function fails the build. */
#if defined(WOLF_CRYPTO_CB) && \
    ((defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
      !defined(NO_FILESYSTEM) && !defined(WOLF_CRYPTO_CB_ONLY_LMS)) || \
     (defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
      !defined(NO_FILESYSTEM) && defined(TEST_XMSS_H10_AVAILABLE) && \
      !defined(WOLF_CRYPTO_CB_ONLY_XMSS)))

/* An accelerator with no stateful hash-based signature support: declines
 * everything, so the software implementation is used. */
static int test_lms_xmss_cryptocb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    (void)devIdArg;
    (void)info;
    (void)ctx;
    return CRYPTOCB_UNAVAILABLE;
}
#endif

/* Must be the exact union of the guards of the tests that register it. */
#if defined(WOLF_CRYPTO_CB) && \
    ((defined(WOLFSSL_HAVE_LMS) && \
      (!defined(WOLFSSL_LMS_VERIFY_ONLY) || defined(WOLF_PRIVATE_KEY_ID))) || \
     (defined(WOLFSSL_HAVE_XMSS) && defined(TEST_XMSS_H10_AVAILABLE) && \
      (!defined(WOLFSSL_XMSS_VERIFY_ONLY) || defined(WOLF_PRIVATE_KEY_ID))))

/* Number of stateful signature verifications the accelerator below answered. */
static int test_lms_xmss_verify_calls;

/* An accelerator that owns the key: it answers stateful signature
 * verification and declines everything else. */
static int test_lms_xmss_verify_cryptocb(int devIdArg, wc_CryptoInfo* info,
    void* ctx)
{
    (void)devIdArg;
    (void)ctx;

    if ((info != NULL) && (info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_PQC_STATEFUL_SIG_VERIFY)) {
        test_lms_xmss_verify_calls++;
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
        if (ctx != NULL) {
            int result = *(const int*)ctx;
            if (result < 0) {
                return result;
            }
            *info->pk.pqc_stateful_sig_verify.res = result;
            return 0;
        }
#endif
        *info->pk.pqc_stateful_sig_verify.res = 1;
        return 0;
    }
    return CRYPTOCB_UNAVAILABLE;
}
#endif

/*
 * Test reloading an LMS key on a devId that keeps its state in software, the
 * case of a devId set only to route other algorithms to an accelerator. The
 * second half covers the device-backed arm, where no read callback is set,
 * and a named key with its device registered and unregistered.
 *
 * Without the fix: Reload does no work, priv_data is left NULL and the
 *                  following sign dereferences it.
 * With the fix:    the key is reloaded, and sign/verify succeed.
 */
int test_wc_LmsKey_reload_devid(void)
{
    EXPECT_DECLS;
#if !defined(WOLF_CRYPTO_CB_ONLY_LMS) && \
    (defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
     defined(WOLF_CRYPTO_CB) && !defined(NO_FILESYSTEM))
    LmsKey  key;
    LmsKey  vkey;
    LmsKey  hsmKey;
    WC_RNG  rng;
    byte    msg[] = "test message for LMS signing";
    byte    sig[2048];
    word32  sigSz;
    byte    pub[64];
    word32  pubSz = sizeof(pub);
    const byte* kid = NULL;
    word32  kidSz = 0;

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&vkey, 0, sizeof(vkey));
    XMEMSET(&hsmKey, 0, sizeof(hsmKey));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_cryptocb, NULL), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Generate on the devId. MakeKey falls back to software when the callback
     * declines. */
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(test_lms_init_key_ex(&key, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ(wc_LmsKey_ExportPubRaw(&key, pub, &pubSz), 0);
    wc_LmsKey_Free(&key);

    /* Reload the same key on the same devId. */
    ExpectIntEQ(test_lms_init_key_ex(&key, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    /* The reload must have expanded the private key, not been skipped. */
    ExpectNotNull(key.priv_data);
    ExpectIntEQ(wc_LmsKey_SigsLeft(&key), 1);
    ExpectIntEQ(wc_LmsKey_GetKid(&key, &kid, &kidSz), 0);
    ExpectIntEQ(kidSz, WC_LMS_I_LEN);

    /* Sign with the reloaded key and verify with a software-only key. */
    sigSz = sizeof(sig);
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);

    ExpectIntEQ(wc_LmsKey_Init(&vkey, NULL, INVALID_DEVID), 0);
#if !defined(WOLFSSL_LMS_MAX_HEIGHT) || (WOLFSSL_LMS_MAX_HEIGHT >= 10)
    ExpectIntEQ(wc_LmsKey_SetParameters(&vkey, 1, 10, 8), 0);
#else
    ExpectIntEQ(wc_LmsKey_SetParameters(&vkey, 1, 5, 8), 0);
#endif
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&vkey, pub, pubSz), 0);
    ExpectIntEQ(wc_LmsKey_Verify(&vkey, sig, sigSz, msg, sizeof(msg)), 0);

    /* Device-backed arm: no read callback, so the reload must still be a
     * no-op. */
    ExpectIntEQ(wc_LmsKey_Init(&hsmKey, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&hsmKey), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&hsmKey), 0);
    ExpectNull(hsmKey.priv_data);
    ExpectIntEQ(wc_LmsKey_GetKid(&hsmKey, &kid, &kidSz),
        WC_NO_ERR_TRACE(BAD_STATE_E));
#ifdef WOLF_PRIVATE_KEY_ID
    /* A named key with a read callback stays on the device under the keygen id
     * check, and otherwise reloads from the read callback and signs. */
    wc_LmsKey_Free(&hsmKey);
    XMEMSET(&hsmKey, 0, sizeof(hsmKey));
    ExpectIntEQ(wc_LmsKey_InitId(&hsmKey, (const unsigned char*)"lms", 3, NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&hsmKey), 0);
    ExpectIntEQ(wc_LmsKey_SetWriteCb(&hsmKey, test_lms_write_key), 0);
    ExpectIntEQ(wc_LmsKey_SetReadCb(&hsmKey, test_lms_read_key), 0);
    ExpectIntEQ(wc_LmsKey_SetContext(&hsmKey, (void*)LMS_TEST_PRIV_KEY_FILE),
        0);
    ExpectIntEQ(wc_LmsKey_Reload(&hsmKey), 0);
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    ExpectNull(hsmKey.priv_data);
    /* With no device registered for its devId it reloads in software. */
    wc_LmsKey_Free(&hsmKey);
    XMEMSET(&hsmKey, 0, sizeof(hsmKey));
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
    ExpectIntEQ(wc_LmsKey_InitId(&hsmKey, (const unsigned char*)"lms", 3, NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&hsmKey), 0);
    ExpectIntEQ(wc_LmsKey_SetWriteCb(&hsmKey, test_lms_write_key), 0);
    ExpectIntEQ(wc_LmsKey_SetReadCb(&hsmKey, test_lms_read_key), 0);
    ExpectIntEQ(wc_LmsKey_SetContext(&hsmKey, (void*)LMS_TEST_PRIV_KEY_FILE),
        0);
    ExpectIntEQ(wc_LmsKey_Reload(&hsmKey), 0);
#endif
    ExpectNotNull(hsmKey.priv_data);
    sigSz = sizeof(sig);
    ExpectIntEQ(wc_LmsKey_Sign(&hsmKey, sig, &sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_LmsKey_Verify(&vkey, sig, sigSz, msg, sizeof(msg)), 0);
#endif

    wc_LmsKey_Free(&hsmKey);
    wc_LmsKey_Free(&vkey);
    wc_LmsKey_Free(&key);
    wc_FreeRng(&rng);
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * Test that a reloaded LMS key refuses to hand out a public key.
 *
 * Neither Reload arm populates key->pub: the software path passes NULL as
 * wc_hss_reload_key()'s pub_root, and the HSM path does no work at all. The
 * key still reaches WC_LMS_STATE_OK so that it can sign.
 *
 * Without the fix: export returns 0 and an all-zero public key.
 * With the fix:    export and verify return BAD_STATE_E, signing still works.
 */
int test_wc_LmsKey_reload_no_pub(void)
{
    EXPECT_DECLS;
#if !defined(WOLF_CRYPTO_CB_ONLY_LMS) && \
    (defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
     !defined(NO_FILESYSTEM))
    LmsKey  key;
    LmsKey  dst;
    WC_RNG  rng;
    byte    msg[] = "test message for LMS signing";
    byte    sig[2048];
    word32  sigSz;
    byte    pub[64];
    word32  pubSz;

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&dst, 0, sizeof(dst));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* A generated key holds its public key and exports it. */
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(test_lms_init_key(&key, &rng), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
    pubSz = sizeof(pub);
    ExpectIntEQ(wc_LmsKey_ExportPubRaw(&key, pub, &pubSz), 0);
    wc_LmsKey_Free(&key);

    /* The same key reloaded from storage signs but holds no public key. */
    ExpectIntEQ(test_lms_init_key(&key, &rng), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    sigSz = sizeof(sig);
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);

    pubSz = sizeof(pub);
    ExpectIntEQ(wc_LmsKey_ExportPubRaw(&key, pub, &pubSz),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_LmsKey_ExportPub_ex(&dst, &key, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(BAD_STATE_E));

    wc_LmsKey_Free(&key);
    wc_FreeRng(&rng);
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
#endif
    return EXPECT_RESULT();
}

/*
 * Test that a device-backed LMS key reloaded from its device can still be
 * verified through the crypto callback.
 *
 * The HSM reload arm leaves the local public key unset by design, so the
 * public-key requirement must not be enforced before the device dispatch.
 *
 * Without the fix: Verify returns BAD_STATE_E and the callback never runs.
 * With the fix:    the callback answers and Verify succeeds.
 */
int test_wc_LmsKey_reload_devid_verify(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    defined(WOLF_CRYPTO_CB)
    LmsKey  key;
    byte    msg[] = "test message for LMS signing";
    byte*   sig = NULL;
    word32  sigSz = 0;
    void*   reply = NULL;
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    int     verifyResult = 1;
    reply = &verifyResult;
#endif

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    test_lms_xmss_verify_calls = 0;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_verify_cryptocb, reply), 0);

    /* No read callback, so the reload leaves the state with the device. */
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    ExpectIntEQ(wc_LmsKey_Reload(&key), WC_NO_ERR_TRACE(BAD_STATE_E));
#endif
    ExpectNull(key.priv_data);

    /* Only the signature length is checked before the device is asked, so the
     * buffer contents do not matter. */
    ExpectIntEQ(wc_LmsKey_GetSigLen(&key, &sigSz), 0);
    ExpectIntGT(sigSz, 0);
    ExpectNotNull(sig = (byte*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (sig != NULL) {
        XMEMSET(sig, 0, sigSz);
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
        ExpectIntEQ(test_lms_xmss_verify_calls, 1);
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
        verifyResult = 0;
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(SIG_VERIFY_E));
        verifyResult = WC_NO_ERR_TRACE(WC_HW_E);
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(WC_HW_E));
        ExpectIntEQ(test_lms_xmss_verify_calls, 3);
        verifyResult = 1;

        /* A one-level key has one signature length: a wrong length is
         * rejected without asking the device. */
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz - 1, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(test_lms_xmss_verify_calls, 3);
#endif
    }
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    sig = NULL;
    wc_LmsKey_Free(&key);

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_NO_LMS_SHA256_256) && (LMS_MAX_LEVELS >= 2)
    /* A multi-level key's signature length depends on the typecodes of its
     * levels, so only the HSS_MAX_SIG_LEN bound is checked before asking the
     * device. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 2, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(HSS_MAX_SIG_LEN + 1, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (sig != NULL) {
        XMEMSET(sig, 0, HSS_MAX_SIG_LEN + 1);
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, (word32)HSS_MAX_SIG_LEN + 1,
            msg, sizeof(msg)), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(test_lms_xmss_verify_calls, 3);
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, (word32)HSS_MAX_SIG_LEN,
            msg, sizeof(msg)), 0);
        ExpectIntEQ(test_lms_xmss_verify_calls, 4);
    }
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_LmsKey_Free(&key);
#endif

    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    defined(WOLF_CRYPTO_CB) && defined(WOLF_PRIVATE_KEY_ID) && \
    !defined(WOLF_CRYPTO_CB_ONLY_LMS)
static int test_lms_write_key_ok(const byte* priv, word32 privSz,
    void* context)
{
    (void)priv;
    (void)privSz;
    (void)context;
    return WC_LMS_RC_SAVED_TO_NV_MEMORY;
}
#endif

/*
 * Test that an LMS key named by id reports no signatures left, and is not
 * signed with in software, when the device declines.
 */
int test_wc_LmsKey_id_sigsleft(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    defined(WOLF_CRYPTO_CB) && defined(WOLF_PRIVATE_KEY_ID)
    LmsKey key;
    const byte id[] = { 0x01, 0x02, 0x03, 0x04 };
#ifndef WOLF_CRYPTO_CB_ONLY_LMS
    byte   msg[] = "test message for LMS signing";
    byte*  sig = NULL;
    word32 sigSz = 0;
#endif

    XMEMSET(&key, 0, sizeof(key));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_verify_cryptocb, NULL), 0);
    ExpectIntEQ(wc_LmsKey_InitId(&key, id, (int)sizeof(id), NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
#ifndef WOLF_CRYPTO_CB_ONLY_LMS
    ExpectIntEQ(wc_LmsKey_SetWriteCb(&key, test_lms_write_key_ok), 0);
#endif
    ExpectIntEQ(wc_LmsKey_Reload(&key), 0);
    ExpectIntEQ(wc_LmsKey_SigsLeft(&key), 0);

#ifndef WOLF_CRYPTO_CB_ONLY_LMS
    ExpectIntEQ(wc_LmsKey_GetSigLen(&key, &sigSz), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (sig != NULL) {
        ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    }
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    wc_LmsKey_Free(&key);
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * Test that an LMS key named by id verifies on its device with only its
 * parameters set, as a verify-only build has no Reload to call.
 */
int test_wc_LmsKey_id_verify(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_LMS) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_PRIVATE_KEY_ID)
    LmsKey key;
    const byte id[] = { 0x01, 0x02, 0x03, 0x04 };
    byte   msg[] = "test message for LMS signing";
    byte*  sig = NULL;
    word32 sigSz = 0;

    XMEMSET(&key, 0, sizeof(key));
    test_lms_xmss_verify_calls = 0;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_verify_cryptocb, NULL), 0);
    ExpectIntEQ(wc_LmsKey_InitId(&key, id, (int)sizeof(id), NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    ExpectIntEQ(wc_LmsKey_GetSigLen(&key, &sigSz), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (sig != NULL) {
        XMEMSET(sig, 0, sigSz);
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
        ExpectIntEQ(test_lms_xmss_verify_calls, 1);
    }
    wc_LmsKey_Free(&key);

    /* A key with no id, label or device context needs a public key. */
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    if (sig != NULL) {
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(BAD_STATE_E));
        ExpectIntEQ(test_lms_xmss_verify_calls, 1);
    }
    wc_LmsKey_Free(&key);

    /* A device context names the key as an id does. */
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    key.devCtx = msg;
    if (sig != NULL) {
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
        ExpectIntEQ(test_lms_xmss_verify_calls, 2);
    }
    key.devCtx = NULL;
    wc_LmsKey_Free(&key);

    /* Without a device the same key has no public key to verify with. */
    ExpectIntEQ(wc_LmsKey_InitId(&key, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    if (sig != NULL) {
    #if defined(WOLF_CRYPTO_CB_ONLY_LMS) && !defined(WOLFSSL_SWDEV)
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(NO_VALID_DEVID));
    #else
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    #endif
    }

    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_LmsKey_Free(&key);
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

/* Must be the exact union of the guards of the tests that register it. */
#if defined(WOLF_CRYPTO_CB) && \
    ((defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY)) || \
     (defined(WOLF_CRYPTO_CB_ONLY_XMSS) && !defined(WOLFSSL_SWDEV) && \
      !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
      defined(TEST_XMSS_H10_AVAILABLE)) || \
     (defined(WOLFSSL_HAVE_XMSS) && !defined(WOLF_CRYPTO_CB_ONLY_XMSS) && \
      !defined(WOLFSSL_XMSS_VERIFY_ONLY) && defined(TEST_XMSS_H10_AVAILABLE)))
/* An accelerator that generates keys and declines everything else. */
static int test_lms_xmss_keygen_cryptocb(int devIdArg, wc_CryptoInfo* info,
    void* ctx)
{
    (void)devIdArg;
    (void)ctx;

    if ((info != NULL) && (info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_PQC_STATEFUL_SIG_KEYGEN)) {
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
        if (ctx != NULL) {
            return ((const int*)ctx)[0];
        }
#endif
        return 0;
    }
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    if ((ctx != NULL) && (info != NULL) &&
            (info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_PQC_STATEFUL_SIG_SIGS_LEFT)) {
        *info->pk.pqc_stateful_sig_sigs_left.sigsLeft =
            (word32)((const int*)ctx)[1];
        return 0;
    }
#endif
    return CRYPTOCB_UNAVAILABLE;
}
#endif

/*
 * Test that an LMS key generated on a device without SIGS_LEFT support is
 * usable, as the device declining the query does not mean no signatures.
 */
int test_wc_LmsKey_keygen_no_sigsleft(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    defined(WOLF_CRYPTO_CB)
    LmsKey key;
    WC_RNG rng;
    const byte* kid = NULL;
    word32 kidSz = 0;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_keygen_cryptocb, NULL), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ(key.state, WC_LMS_STATE_OK);
    /* The device keeps the private key, which contains the key ID. */
    ExpectIntEQ(wc_LmsKey_GetKid(&key, &kid, &kidSz),
        WC_NO_ERR_TRACE(BAD_STATE_E));

    wc_LmsKey_Free(&key);
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    {
        static const struct {
            int reply[2]; /* Keygen result and remaining signatures. */
            int expected;
        } cases[] = {
            {{ 0, 1 }, 0},
            {{ 0, 0 }, WC_NO_ERR_TRACE(BAD_STATE_E)},
            {{ WC_NO_ERR_TRACE(WC_HW_E), 0 }, WC_NO_ERR_TRACE(WC_HW_E)}
        };
        unsigned int i;

        wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            int reply[2];
            XMEMCPY(reply, cases[i].reply, sizeof(reply));
            ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
                test_lms_xmss_keygen_cryptocb, reply), 0);
            ExpectIntEQ(wc_LmsKey_Init(&key, NULL,
                TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
            ExpectIntEQ(test_lms_set_params(&key), 0);
            ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), cases[i].expected);
            wc_LmsKey_Free(&key);
            wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
        }
    }
#endif
    wc_FreeRng(&rng);
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    !defined(WOLF_CRYPTO_CB_ONLY_LMS)
static int test_lms_read_key_fail(byte* priv, word32 privSz, void* context)
{
    (void)priv;
    (void)privSz;
    (void)context;
    return WC_LMS_RC_READ_FAIL;
}

static int test_lms_write_key_fail(const byte* priv, word32 privSz,
    void* context)
{
    (void)priv;
    (void)privSz;
    (void)context;
    return WC_LMS_RC_WRITE_FAIL;
}

/* Upper bound on priv_data for the parameters test_lms_set_params uses. */
#define TEST_LMS_PRIV_DATA_LEN                                          \
    (LMS_PRIV_DATA_LEN(1, 10, 8, LMS_ROOT_LEVELS, LMS_CACHE_BITS,       \
        LMS_MAX_NODE_LEN) + HSS_MAX_PRIVATE_KEY_LEN)
#endif

/* An LMS key whose MakeKey failed to save has no private key to count from. */
int test_wc_LmsKey_makekey_fail_sigsleft(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    !defined(WOLF_CRYPTO_CB_ONLY_LMS)
    LmsKey key;
    WC_RNG rng;
    static byte privData[TEST_LMS_PRIV_DATA_LEN];

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
    key.priv_data = privData;
    ExpectIntEQ(test_lms_set_params(&key), 0);
    ExpectIntEQ(wc_LmsKey_SetWriteCb(&key, test_lms_write_key_fail), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), WC_NO_ERR_TRACE(IO_FAILED_E));
    ExpectIntEQ(wc_LmsKey_SigsLeft(&key), 0);
    /* A caller-supplied buffer stays with the key for a retry. */
    ExpectPtrEq(key.priv_data, privData);

    key.priv_data = NULL;
    wc_LmsKey_Free(&key);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/* An LMS key whose Reload failed has no private key to count from. */
int test_wc_LmsKey_reload_fail_sigsleft(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    !defined(WOLF_CRYPTO_CB_ONLY_LMS)
    LmsKey key;
    static byte privData[TEST_LMS_PRIV_DATA_LEN];

    XMEMSET(&key, 0, sizeof(key));

    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
    key.priv_data = privData;
    ExpectIntEQ(test_lms_set_params(&key), 0);
    ExpectIntEQ(wc_LmsKey_SetReadCb(&key, test_lms_read_key_fail), 0);
    ExpectIntNE(wc_LmsKey_Reload(&key), 0);
    ExpectIntEQ(wc_LmsKey_SigsLeft(&key), 0);
    ExpectPtrEq(key.priv_data, privData);

    key.priv_data = NULL;
    wc_LmsKey_Free(&key);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLF_CRYPTO_CB_ONLY_LMS) && !defined(WOLFSSL_SWDEV) && \
    !defined(WOLFSSL_LMS_VERIFY_ONLY)
static int test_lms_read_fail(byte* priv, word32 privSz, void* context)
{
    (void)priv;
    (void)privSz;
    (void)context;
    return WC_LMS_RC_READ_FAIL;
}
#endif

/* Callback-only LMS returns NO_VALID_DEVID when no device does the work. */
int test_wc_LmsKey_cb_only_no_device(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB_ONLY_LMS) && !defined(WOLFSSL_SWDEV) && \
    !defined(WOLFSSL_LMS_VERIFY_ONLY)
    LmsKey key;
    LmsKey vkey;
    WC_RNG rng;
    byte   msg[] = "test message for LMS signing";
    byte*  sig = NULL;
    word32 sigSz = 0;

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&vkey, 0, sizeof(vkey));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_keygen_cryptocb, NULL), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* No device: nothing can make or reload the key. */
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    ExpectIntEQ(wc_LmsKey_Reload(&key), WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_LmsKey_Free(&key);

    /* A read callback skips the device no-op, and no software reload
     * exists to call it. */
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    ExpectIntEQ(wc_LmsKey_SetReadCb(&key, test_lms_read_fail), 0);
    ExpectIntEQ(wc_LmsKey_Reload(&key), WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_LmsKey_Free(&key);

    /* The device makes the key, then declines sign, verify and sigs left. */
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ(wc_LmsKey_SigsLeft(&key), 0);
    ExpectIntEQ(wc_LmsKey_GetSigLen(&key, &sigSz), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (sig != NULL) {
        XMEMSET(sig, 0, sigSz);
        ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(NO_VALID_DEVID));
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(NO_VALID_DEVID));

        /* The exported public key is bound to no device. */
        ExpectIntEQ(wc_LmsKey_ExportPub(&vkey, &key), 0);
        ExpectIntEQ(wc_LmsKey_Verify(&vkey, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(NO_VALID_DEVID));
    }

    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_LmsKey_Free(&vkey);
    wc_LmsKey_Free(&key);
    wc_FreeRng(&rng);
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    !defined(NO_FILESYSTEM) && defined(TEST_XMSS_H10_AVAILABLE) && \
    !defined(WOLF_CRYPTO_CB_ONLY_XMSS)
/* Per-process temp file so parallel unit.test runs sharing a working
 * directory do not clobber each other's stateful XMSS private key. */
static const char* xmss_devid_priv_key_file(void)
{
    static char xmssPath[64];
    if (xmssPath[0] == '\0') {
    #if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
        (void)XSNPRINTF(xmssPath, sizeof(xmssPath),
            "./wolfssl_test_xmss_devid_%d.key", (int)getpid());
    #else
        (void)XSNPRINTF(xmssPath, sizeof(xmssPath),
            "./wolfssl_test_xmss_devid.key");
    #endif
    }
    return xmssPath;
}
#define XMSS_DEVID_TEST_PRIV_KEY_FILE xmss_devid_priv_key_file()

static enum wc_XmssRc xmss_devid_write_key(const byte* priv, word32 privSz,
    void* context)
{
    XFILE f = XFOPEN((const char*)context, "wb");
    enum wc_XmssRc ret = WC_XMSS_RC_SAVED_TO_NV_MEMORY;
    if (f == XBADFILE)
        return WC_XMSS_RC_WRITE_FAIL;
    if (XFWRITE(priv, 1, privSz, f) != privSz)
        ret = WC_XMSS_RC_WRITE_FAIL;
    XFCLOSE(f);
    return ret;
}

static enum wc_XmssRc xmss_devid_read_key(byte* priv, word32 privSz,
    void* context)
{
    XFILE f = XFOPEN((const char*)context, "rb");
    enum wc_XmssRc ret = WC_XMSS_RC_READ_TO_MEMORY;
    if (f == XBADFILE)
        return WC_XMSS_RC_READ_FAIL;
    if (XFREAD(priv, 1, privSz, f) != privSz)
        ret = WC_XMSS_RC_READ_FAIL;
    XFCLOSE(f);
    return ret;
}

/* Init an XMSS key on devId with the reload test's persistence callbacks. */
static int test_xmss_init_key_ex(XmssKey* key, int devId)
{
    int ret = wc_XmssKey_Init(key, NULL, devId);
    if (ret == 0)
        ret = wc_XmssKey_SetParamStr(key, "XMSS-SHA2_10_256");
    if (ret == 0)
        ret = wc_XmssKey_SetWriteCb(key, xmss_devid_write_key);
    if (ret == 0)
        ret = wc_XmssKey_SetReadCb(key, xmss_devid_read_key);
    if (ret == 0)
        ret = wc_XmssKey_SetContext(key, (void*)XMSS_DEVID_TEST_PRIV_KEY_FILE);
    return ret;
}
#endif

/*
 * Same scenario as test_wc_LmsKey_reload_devid, for XMSS.
 *
 * Without the fix: Reload does no work, so key->sk is never allocated and the
 *                  following sign either fails or writes through NULL.
 * With the fix:    the key is reloaded, and sign/verify succeed.
 */
int test_wc_XmssKey_reload_devid(void)
{
    EXPECT_DECLS;
#if !defined(WOLF_CRYPTO_CB_ONLY_XMSS) && \
    (defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
     defined(WOLF_CRYPTO_CB) && !defined(NO_FILESYSTEM) && \
     defined(TEST_XMSS_H10_AVAILABLE))
    XmssKey key;
    XmssKey vkey;
    XmssKey hsmKey;
    WC_RNG  rng;
    byte    msg[] = "test message for XMSS signing";
    byte    sig[4096];
    word32  sigSz;
    byte    pub[128];
    word32  pubSz = sizeof(pub);

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&vkey, 0, sizeof(vkey));
    XMEMSET(&hsmKey, 0, sizeof(hsmKey));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_cryptocb, NULL), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    (void)remove(XMSS_DEVID_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(test_xmss_init_key_ex(&key, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ(wc_XmssKey_ExportPubRaw(&key, pub, &pubSz), 0);
    wc_XmssKey_Free(&key);

    /* Reload the same key on the same devId. */
    ExpectIntEQ(test_xmss_init_key_ex(&key, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_Reload(&key), 0);
    /* The reload must have allocated the secret key, not been skipped. */
    ExpectNotNull(key.sk);
    ExpectIntEQ(wc_XmssKey_SigsLeft(&key), 1);

    /* Sign with the reloaded key and verify with a software-only key. */
    sigSz = sizeof(sig);
    ExpectIntEQ(wc_XmssKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);

    ExpectIntEQ(wc_XmssKey_Init(&vkey, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&vkey, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_ImportPubRaw(&vkey, pub, pubSz), 0);
    ExpectIntEQ(wc_XmssKey_Verify(&vkey, sig, sigSz, msg, sizeof(msg)), 0);

    /* The device-backed arm: no read callback means the device holds the
     * state, so the reload must still be a no-op. */
    ExpectIntEQ(wc_XmssKey_Init(&hsmKey, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID),
        0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&hsmKey, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_Reload(&hsmKey), 0);
    ExpectNull(hsmKey.sk);
#ifdef WOLF_PRIVATE_KEY_ID
    /* A named key with a read callback stays on the device under the keygen id
     * check, and otherwise reloads from the read callback and signs. */
    wc_XmssKey_Free(&hsmKey);
    XMEMSET(&hsmKey, 0, sizeof(hsmKey));
    ExpectIntEQ(wc_XmssKey_InitId(&hsmKey, (const unsigned char*)"xmss", 4,
        NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&hsmKey, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_SetWriteCb(&hsmKey, xmss_devid_write_key), 0);
    ExpectIntEQ(wc_XmssKey_SetReadCb(&hsmKey, xmss_devid_read_key), 0);
    ExpectIntEQ(wc_XmssKey_SetContext(&hsmKey,
        (void*)XMSS_DEVID_TEST_PRIV_KEY_FILE), 0);
    ExpectIntEQ(wc_XmssKey_Reload(&hsmKey), 0);
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    ExpectNull(hsmKey.sk);
    /* With no device registered for its devId it reloads in software. */
    wc_XmssKey_Free(&hsmKey);
    XMEMSET(&hsmKey, 0, sizeof(hsmKey));
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
    ExpectIntEQ(wc_XmssKey_InitId(&hsmKey, (const unsigned char*)"xmss", 4,
        NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&hsmKey, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_SetWriteCb(&hsmKey, xmss_devid_write_key), 0);
    ExpectIntEQ(wc_XmssKey_SetReadCb(&hsmKey, xmss_devid_read_key), 0);
    ExpectIntEQ(wc_XmssKey_SetContext(&hsmKey,
        (void*)XMSS_DEVID_TEST_PRIV_KEY_FILE), 0);
    ExpectIntEQ(wc_XmssKey_Reload(&hsmKey), 0);
#endif
    ExpectNotNull(hsmKey.sk);
    sigSz = sizeof(sig);
    ExpectIntEQ(wc_XmssKey_Sign(&hsmKey, sig, &sigSz, msg, sizeof(msg)), 0);
    ExpectIntEQ(wc_XmssKey_Verify(&vkey, sig, sigSz, msg, sizeof(msg)), 0);
#endif

    wc_XmssKey_Free(&hsmKey);
    wc_XmssKey_Free(&vkey);
    wc_XmssKey_Free(&key);
    wc_FreeRng(&rng);
    (void)remove(XMSS_DEVID_TEST_PRIV_KEY_FILE);
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * Same scenario as test_wc_LmsKey_reload_no_pub, for XMSS. The software
 * reload reads the secret key only to sanity-check it and ForceZeros it
 * immediately, so key->pk is never populated.
 */
int test_wc_XmssKey_reload_no_pub(void)
{
    EXPECT_DECLS;
#if !defined(WOLF_CRYPTO_CB_ONLY_XMSS) && \
    (defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
     !defined(NO_FILESYSTEM) && defined(TEST_XMSS_H10_AVAILABLE))
    XmssKey key;
    XmssKey dst;
    WC_RNG  rng;
    byte    msg[] = "test message for XMSS signing";
    byte    sig[4096];
    word32  sigSz;
    byte    pub[128];
    word32  pubSz;

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&dst, 0, sizeof(dst));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* A generated key holds its public key and exports it. */
    (void)remove(XMSS_DEVID_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(test_xmss_init_key_ex(&key, INVALID_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, &rng), 0);
    pubSz = sizeof(pub);
    ExpectIntEQ(wc_XmssKey_ExportPubRaw(&key, pub, &pubSz), 0);
    wc_XmssKey_Free(&key);

    /* The same key reloaded from storage signs but holds no public key. */
    ExpectIntEQ(test_xmss_init_key_ex(&key, INVALID_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_Reload(&key), 0);
    sigSz = sizeof(sig);
    ExpectIntEQ(wc_XmssKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);

    pubSz = sizeof(pub);
    ExpectIntEQ(wc_XmssKey_ExportPubRaw(&key, pub, &pubSz),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_XmssKey_ExportPub_ex(&dst, &key, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(BAD_STATE_E));

    wc_XmssKey_Free(&key);
    wc_FreeRng(&rng);
    (void)remove(XMSS_DEVID_TEST_PRIV_KEY_FILE);
#endif
    return EXPECT_RESULT();
}

/*
 * Same scenario as test_wc_LmsKey_reload_devid_verify, for XMSS.
 */
int test_wc_XmssKey_reload_devid_verify(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    defined(WOLF_CRYPTO_CB) && defined(TEST_XMSS_H10_AVAILABLE)
    XmssKey key;
    byte    msg[] = "test message for XMSS signing";
    byte*   sig = NULL;
    word32  sigSz = 0;
    void*   reply = NULL;
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    int     verifyResult = 1;
    reply = &verifyResult;
#endif

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    test_lms_xmss_verify_calls = 0;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_verify_cryptocb, reply), 0);

    /* No read callback, so the reload leaves the state with the device. */
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_Reload(&key), 0);
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    ExpectIntEQ(wc_XmssKey_Reload(&key), WC_NO_ERR_TRACE(BAD_STATE_E));
#endif
    ExpectNull(key.sk);

    /* Only the signature length is checked before the device is asked, so the
     * buffer contents do not matter. */
    ExpectIntEQ(wc_XmssKey_GetSigLen(&key, &sigSz), 0);
    ExpectIntGT(sigSz, 0);
    ExpectNotNull(sig = (byte*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (sig != NULL) {
        XMEMSET(sig, 0, sigSz);
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
        ExpectIntEQ(test_lms_xmss_verify_calls, 1);
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
        verifyResult = 0;
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(SIG_VERIFY_E));
        verifyResult = WC_NO_ERR_TRACE(WC_HW_E);
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(WC_HW_E));
        ExpectIntEQ(test_lms_xmss_verify_calls, 3);
#endif
    }

    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_XmssKey_Free(&key);
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    defined(WOLF_CRYPTO_CB) && defined(TEST_XMSS_H10_AVAILABLE) && \
    !defined(WOLF_CRYPTO_CB_ONLY_XMSS)
static enum wc_XmssRc test_xmss_write_key_ok(const byte* priv, word32 privSz,
    void* context)
{
    (void)priv;
    (void)privSz;
    (void)context;
    return WC_XMSS_RC_SAVED_TO_NV_MEMORY;
}

static enum wc_XmssRc test_xmss_read_key_ok(byte* priv, word32 privSz,
    void* context)
{
    (void)priv;
    (void)privSz;
    (void)context;
    return WC_XMSS_RC_READ_TO_MEMORY;
}
#endif

/*
 * Test that an XMSS key generated on a device is not signed with in software
 * when the device declines.
 */
int test_wc_XmssKey_keygen_sign_declined(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    defined(WOLF_CRYPTO_CB) && defined(TEST_XMSS_H10_AVAILABLE) && \
    !defined(WOLF_CRYPTO_CB_ONLY_XMSS)
    XmssKey key;
    WC_RNG  rng;
    byte    msg[] = "test message for XMSS signing";
    byte*   sig = NULL;
    word32  sigSz = 0;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_keygen_cryptocb, NULL), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_SetWriteCb(&key, test_xmss_write_key_ok), 0);
    ExpectIntEQ(wc_XmssKey_SetReadCb(&key, test_xmss_read_key_ok), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, &rng), 0);
    ExpectNull(key.sk);

    ExpectIntEQ(wc_XmssKey_GetSigLen(&key, &sigSz), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (sig != NULL) {
        ExpectIntEQ(wc_XmssKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    }

    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_XmssKey_Free(&key);
    wc_FreeRng(&rng);
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * Same scenario as test_wc_LmsKey_id_sigsleft, for XMSS.
 */
int test_wc_XmssKey_id_sigsleft(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    defined(WOLF_CRYPTO_CB) && defined(TEST_XMSS_H10_AVAILABLE) && \
    defined(WOLF_PRIVATE_KEY_ID)
    XmssKey key;
    const byte id[] = { 0x01, 0x02, 0x03, 0x04 };

    XMEMSET(&key, 0, sizeof(key));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_verify_cryptocb, NULL), 0);
    ExpectIntEQ(wc_XmssKey_InitId(&key, id, (int)sizeof(id), NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_Reload(&key), 0);
    ExpectIntEQ(wc_XmssKey_SigsLeft(&key), 0);

    wc_XmssKey_Free(&key);
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

/*
 * Same scenario as test_wc_LmsKey_id_verify, for XMSS.
 */
int test_wc_XmssKey_id_verify(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_XMSS) && defined(WOLF_CRYPTO_CB) && \
    defined(TEST_XMSS_H10_AVAILABLE) && defined(WOLF_PRIVATE_KEY_ID)
    XmssKey key;
    const byte id[] = { 0x01, 0x02, 0x03, 0x04 };
    byte    msg[] = "test message for XMSS signing";
    byte*   sig = NULL;
    word32  sigSz = 0;

    XMEMSET(&key, 0, sizeof(key));
    test_lms_xmss_verify_calls = 0;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_verify_cryptocb, NULL), 0);
    ExpectIntEQ(wc_XmssKey_InitId(&key, id, (int)sizeof(id), NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_GetSigLen(&key, &sigSz), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (sig != NULL) {
        XMEMSET(sig, 0, sigSz);
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
        ExpectIntEQ(test_lms_xmss_verify_calls, 1);
    }
    wc_XmssKey_Free(&key);

    /* A key with no id, label or device context needs a public key. */
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    if (sig != NULL) {
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(BAD_STATE_E));
        ExpectIntEQ(test_lms_xmss_verify_calls, 1);
    }
    wc_XmssKey_Free(&key);

    /* A device context names the key as an id does. */
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    key.devCtx = msg;
    if (sig != NULL) {
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
        ExpectIntEQ(test_lms_xmss_verify_calls, 2);
    }
    key.devCtx = NULL;
    wc_XmssKey_Free(&key);

    /* Without a device the same key has no public key to verify with. */
    ExpectIntEQ(wc_XmssKey_InitId(&key, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    if (sig != NULL) {
    #if defined(WOLF_CRYPTO_CB_ONLY_XMSS) && !defined(WOLFSSL_SWDEV)
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(NO_VALID_DEVID));
    #else
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    #endif
    }

    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_XmssKey_Free(&key);
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLF_CRYPTO_CB_ONLY_XMSS) && !defined(WOLFSSL_SWDEV) && \
    !defined(WOLFSSL_XMSS_VERIFY_ONLY) && defined(TEST_XMSS_H10_AVAILABLE)
static enum wc_XmssRc test_xmss_read_fail(byte* priv, word32 privSz,
    void* context)
{
    (void)priv;
    (void)privSz;
    (void)context;
    return WC_XMSS_RC_READ_FAIL;
}
#endif

/* Same as test_wc_LmsKey_cb_only_no_device, for XMSS. */
int test_wc_XmssKey_cb_only_no_device(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB_ONLY_XMSS) && !defined(WOLFSSL_SWDEV) && \
    !defined(WOLFSSL_XMSS_VERIFY_ONLY) && defined(TEST_XMSS_H10_AVAILABLE)
    XmssKey key;
    XmssKey vkey;
    WC_RNG  rng;
    byte    msg[] = "test message for XMSS signing";
    byte*   sig = NULL;
    word32  sigSz = 0;

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&vkey, 0, sizeof(vkey));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_keygen_cryptocb, NULL), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* No device: nothing can make or reload the key. */
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    ExpectIntEQ(wc_XmssKey_Reload(&key), WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_XmssKey_Free(&key);

    /* A read callback skips the device no-op, and no software reload
     * exists to call it. */
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_SetReadCb(&key, test_xmss_read_fail), 0);
    ExpectIntEQ(wc_XmssKey_Reload(&key), WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_XmssKey_Free(&key);

    /* The device makes the key, then declines sign, verify and sigs left. */
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ(wc_XmssKey_SigsLeft(&key), 0);
    ExpectIntEQ(wc_XmssKey_GetSigLen(&key, &sigSz), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (sig != NULL) {
        XMEMSET(sig, 0, sigSz);
        ExpectIntEQ(wc_XmssKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(NO_VALID_DEVID));
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(NO_VALID_DEVID));

        /* The exported public key is bound to no device. */
        ExpectIntEQ(wc_XmssKey_ExportPub(&vkey, &key), 0);
        ExpectIntEQ(wc_XmssKey_Verify(&vkey, sig, sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(NO_VALID_DEVID));
    }

    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_XmssKey_Free(&vkey);
    wc_XmssKey_Free(&key);
    wc_FreeRng(&rng);
    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#endif
    return EXPECT_RESULT();
}

/*----------------------------------------------------------------------------*/
/* RFC 9802 (HSS/LMS and XMSS/XMSS^MT in X.509) tests                         */
/*----------------------------------------------------------------------------*/

/* For every committed self-signed test certificate confirm:
 *   - wc_ParseCert succeeds on the RFC 9802 AlgorithmIdentifier encoding
 *     (OID-only SEQUENCE, no NULL parameters)
 *   - keyOID and signatureOID are set to the expected values
 *   - loading as a trust anchor and verifying the same bytes through
 *     wolfSSL_CertManagerVerifyBuffer exercises the ConfirmSignature
 *     path and succeeds on a valid cert
 *   - flipping a byte in the signature AND flipping a byte in the
 *     TBSCertificate both cause verification to fail.
 *
 * Test vectors are in certs/lms/ and certs/xmss/, generated with Bouncy
 * Castle 1.81. BC's default XMSS / XMSS^MT X.509 encoding uses pre-
 * standard ISARA OIDs and wraps the raw RFC 8391 pub key in an OCTET
 * STRING, so the fixtures were produced with a small generator that
 * overrides the AlgorithmIdentifier and SPKI to match RFC 9802. */
/* Only the LMS interop-anchor verification still loads a committed fixture
 * (bc_lms_native_bc_root.der); everything else is generated in-process. Gate
 * these file helpers on exactly that call site to avoid an unused-function
 * warning in XMSS-only or truncated-hash builds. */
#if defined(TEST_LMS_SW_AVAILABLE) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_LMS_SHA256_256)
/* Sanity bound on a test fixture cert. 1 MiB is well above any realistic
 * RFC 9802 cert and catches a wild XFTELL. Typed as
 * long to match XFTELL's return so the size comparison below isn't
 * a mixed long-vs-int compare. */
#define RFC9802_TEST_MAX_CERT_SIZE ((long)(1L << 20))

/* Load a whole file into a freshly-allocated buffer. Caller frees. */
static int rfc9802_load_file(const char* path, byte** out, int* outLen)
{
    EXPECT_DECLS;
    XFILE  f = XBADFILE;
    long   sz = 0;
    size_t got = 0;
    byte*  buf = NULL;

    *out = NULL;
    *outLen = 0;
    ExpectTrue((f = XFOPEN(path, "rb")) != XBADFILE);
    if (f == XBADFILE)
        return TEST_FAIL;
    if (XFSEEK(f, 0, XSEEK_END) == 0)
        sz = XFTELL(f);
    (void)XFSEEK(f, 0, XSEEK_SET);
    ExpectIntGT(sz, 0);
    ExpectIntLT(sz, RFC9802_TEST_MAX_CERT_SIZE);
    /* Hard-fail before XMALLOC if XFSEEK / XFTELL produced an unusable
     * size: ExpectInt* records the failure but doesn't short-circuit,
     * so without this guard a -1 from XFTELL would cast to a multi-GiB
     * (size_t) allocation, and a 0 would request a zero-byte malloc. */
    if (sz <= 0 || sz >= RFC9802_TEST_MAX_CERT_SIZE) {
        XFCLOSE(f);
        return TEST_FAIL;
    }
    ExpectNotNull(buf = (byte*)XMALLOC((size_t)sz, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (buf != NULL) {
        got = XFREAD(buf, 1, (size_t)sz, f);
        ExpectIntEQ(got, (size_t)sz);
        /* On a short read the caller would otherwise proceed with a
         * partially-initialized buffer and produce cascading parse
         * failures driven by the uninitialized tail. Free here so the
         * caller's `if (buf == NULL) return TEST_FAIL;` short-circuits
         * cleanly with a single recorded failure. */
        if (got != (size_t)sz) {
            XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
            buf = NULL;
            sz = 0;
        }
    }
    XFCLOSE(f);
    *out = buf;
    *outLen = (int)sz;
    return EXPECT_RESULT();
}

static WC_MAYBE_UNUSED int rfc9802_verify_one_cert(const char* path,
    word32 expectedKeyOID, word32 expectedSigOID)
{
    EXPECT_DECLS;
    byte*                 buf = NULL;
    byte*                 tampered = NULL;
    int                   bytes = 0;
    DecodedCert           cert;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    word32                certBegin = 0;
    word32                sigIndex = 0;

    ExpectIntEQ(rfc9802_load_file(path, &buf, &bytes), TEST_SUCCESS);
    if (buf == NULL)
        return TEST_FAIL;

    /* Parse + check OIDs, capture certBegin and sigIndex for later tamper. */
    wc_InitDecodedCert(&cert, buf, (word32)bytes, NULL);
    ExpectIntEQ(wc_ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL), 0);
    ExpectIntEQ((int)cert.keyOID, (int)expectedKeyOID);
    ExpectIntEQ((int)cert.signatureOID, (int)expectedSigOID);
    certBegin = cert.certBegin;
    sigIndex  = cert.sigIndex;
    wc_FreeDecodedCert(&cert);

    /* Full verify against a self-installed trust anchor. */
    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, buf, (long)bytes,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, buf, (long)bytes,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    if (cm != NULL) {
        wolfSSL_CertManagerFree(cm);
        cm = NULL;
    }

    ExpectNotNull(tampered = (byte*)XMALLOC((size_t)bytes, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

    /* Negative 1: flip a byte inside the signatureValue BIT STRING.
     * Everything after sigIndex is the signatureAlgorithm + the BIT
     * STRING payload, so flipping the last byte is always inside the
     * signature content. */
    if (tampered != NULL) {
        XMEMCPY(tampered, buf, (size_t)bytes);
        tampered[bytes - 1] ^= 0x01;
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, buf, (long)bytes,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, tampered,
            (long)bytes, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        if (cm != NULL) {
            wolfSSL_CertManagerFree(cm);
            cm = NULL;
        }
    }

    /* Negative 2: flip a byte at the midpoint of the TBSCertificate. The
     * TBS is the first element of the outer Certificate SEQUENCE and
     * its bytes lie between (certBegin + outerSeqHeader) and sigIndex.
     * Picking the midpoint ensures we're inside TBS regardless of the
     * fixture's DN / extensions layout. */
    if (tampered != NULL && sigIndex > certBegin + 8U) {
        word32 midTbs = certBegin + 8 + ((sigIndex - (certBegin + 8)) / 2);
        XMEMCPY(tampered, buf, (size_t)bytes);
        tampered[midTbs] ^= 0x01;
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, buf, (long)bytes,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, tampered,
            (long)bytes, WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        if (cm != NULL) {
            wolfSSL_CertManagerFree(cm);
            cm = NULL;
        }
    }

    /* The fixtures MUST carry a KeyUsage extension with at least one of
     * digitalSignature / nonRepudiation / keyCertSign / cRLSign set per
     * RFC 9802 sec 3. Re-parse and assert that wolfSSL recorded a non-
     * empty set of KeyUsage bits from one of those values. */
    wc_InitDecodedCert(&cert, buf, (word32)bytes, NULL);
    ExpectIntEQ(wc_ParseCert(&cert, CERT_TYPE, NO_VERIFY, NULL), 0);
    ExpectIntEQ(cert.extKeyUsageSet, 1);
    ExpectIntNE(cert.extKeyUsage & (KEYUSE_DIGITAL_SIG | KEYUSE_CONTENT_COMMIT |
        KEYUSE_KEY_CERT_SIGN | KEYUSE_CRL_SIGN), 0);
    wc_FreeDecodedCert(&cert);

    XFREE(tampered, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif

/* Direct wolfCrypt-level negative tests for the parameter-derivation
 * helpers used by the RFC 9802 parse path. These exercise failure modes
 * (unknown algorithm bytes, truncated inputs, mismatches) that a real
 * cert body wouldn't easily reach. */
#if defined(WOLFSSL_HAVE_LMS)
static int rfc9802_lms_import_negative(void)
{
    EXPECT_DECLS;
    LmsKey key;
    /* 60-byte buffer matches HSS_PUBLIC_KEY_LEN(32), just like a valid
     * SHA-256/M32/H5 key; the algorithm-type bytes are junk so param
     * derivation must fail cleanly. */
    byte   junk[60];

    XMEMSET(junk, 0, sizeof(junk));
    /* levels=1, lmsType=0xFFFFFFFF, lmOtsType=0xFFFFFFFF. */
    junk[3] = 1;
    XMEMSET(junk + 4, 0xFF, 4);
    XMEMSET(junk + 8, 0xFF, 4);

    /* Unknown algorithm types must be rejected. */
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&key, junk, sizeof(junk)),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    wc_LmsKey_Free(&key);

    /* Too-short buffer: only L + lmsType, no lmOtsType. */
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&key, junk, 8),
        WC_NO_ERR_TRACE(BUFFER_E));
    wc_LmsKey_Free(&key);

#if !defined(WOLFSSL_NO_LMS_SHA256_256)
    /* The two cases below pin specific SHA-256/M32 parameter codes
     * (L1_H5_W8, L1_H5_W4, L1_H10_W2). Skip them in builds where the
     * SHA-256/M32 family is disabled -- the family-agnostic checks
     * above (junk algorithm types, too-short buffer, GetSigLen on
     * unconfigured key) still cover the universal invariants. */

    /* Pre-set params that disagree with the raw key's algorithm bytes:
     * configure H=5/W=8 but feed buffer that claims H=10 / W=2. */
    XMEMSET(junk, 0, sizeof(junk));
    junk[3] = 1;       /* levels=1     */
    junk[7] = 6;       /* lmsType = LMS_SHA256_M32_H10 = 6 */
    junk[11] = 2;      /* lmOtsType = LMOTS_SHA256_N32_W2 = 2 */
    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_ImportPubRaw(&key, junk, sizeof(junk)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_LmsKey_Free(&key);
#endif /* !WOLFSSL_NO_LMS_SHA256_256 */

    /* GetSigLen on a key with no params set must not NULL-deref the
     * params pointer; it must return BAD_FUNC_ARG instead. */
    {
        word32 sigLen = 0;
        ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_LmsKey_GetSigLen(&key, &sigLen),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        wc_LmsKey_Free(&key);
    }

#if !defined(WOLFSSL_NO_LMS_SHA256_256)
    /* Partial-write invariant: a length mismatch after a successful
     * auto-derive must leave key->params NULL. Build a buffer whose
     * leading u32str(L) || lmsType || lmOtsType identifies a known
     * parameter set, but truncate to one byte less than the real pub
     * key length so the post-derive length check fails. */
    {
        byte truncated[59];   /* HSS_PUBLIC_KEY_LEN(32) is 60 */
        XMEMSET(truncated, 0, sizeof(truncated));
        truncated[3] = 1;     /* L = 1 */
        truncated[7] = 5;     /* lmsType = LMS_SHA256_M32_H5 */
        truncated[11] = 4;    /* lmOtsType = LMOTS_SHA256_N32_W4 */
        ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectNull(key.params);
        ExpectIntEQ(wc_LmsKey_ImportPubRaw(&key, truncated,
            sizeof(truncated)), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectNull(key.params);
        wc_LmsKey_Free(&key);
    }
#endif /* !WOLFSSL_NO_LMS_SHA256_256 */

#if defined(WOLFSSL_LMS_SHA256_192) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    /* Auto-derive a SHA-256/192 parameter set: the wire typecodes have no
     * hash family flags, so the table lookup must mask them off. */
    {
        byte pub192[HSS_PUBLIC_KEY_LEN(WC_SHA256_192_DIGEST_SIZE)];
        int  levels = 0;
        int  height = 0;
        int  winternitz = 0;

        XMEMSET(pub192, 0, sizeof(pub192));
        c32toa(1, pub192);
        c32toa(LMS_SHA256_M24_H5 & LMS_H_W_MASK, pub192 + LMS_L_LEN);
        c32toa(LMOTS_SHA256_N24_W8 & LMS_H_W_MASK,
            pub192 + LMS_L_LEN + LMS_TYPE_LEN);
        ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_LmsKey_ImportPubRaw(&key, pub192, sizeof(pub192)), 0);
        ExpectNotNull(key.params);
        if (key.params != NULL) {
            ExpectIntEQ(key.params->hash_len, WC_SHA256_192_DIGEST_SIZE);
        }
        ExpectIntEQ(wc_LmsKey_GetParameters(&key, &levels, &height,
            &winternitz), 0);
        ExpectIntEQ(levels, 1);
        ExpectIntEQ(height, 5);
        ExpectIntEQ(winternitz, 8);
        wc_LmsKey_Free(&key);
    }
#endif

    return EXPECT_RESULT();
}
#endif

#if defined(WOLFSSL_HAVE_XMSS)
static int rfc9802_xmss_import_negative(void)
{
    EXPECT_DECLS;
    XmssKey key;
    byte    junk[8];

    XMEMSET(junk, 0, sizeof(junk));

    /* Too-short buffer. */
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, junk, 2, 0),
        WC_NO_ERR_TRACE(BUFFER_E));
    wc_XmssKey_Free(&key);

    /* Unknown OID (all-zero) for both XMSS and XMSS^MT. */
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, junk, sizeof(junk), 0),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    wc_XmssKey_Free(&key);
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, junk, sizeof(junk), 1),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    wc_XmssKey_Free(&key);

    /* NULL key / input. */
    ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(NULL, junk, sizeof(junk), 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, NULL, 8, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_XmssKey_Free(&key);

    /* GetSigLen on a key with no params set must not NULL-deref the
     * params pointer; it must return BAD_FUNC_ARG instead. */
    {
        word32 sigLen = 0;
        ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_XmssKey_GetSigLen(&key, &sigLen),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        wc_XmssKey_Free(&key);
    }

#if !defined(WOLFSSL_XMSS_MIN_HEIGHT) || (WOLFSSL_XMSS_MIN_HEIGHT <= 10)
    /* Once params have been configured (state != INITED), the OID
     * prefix in the raw key MUST match key->oid and is_xmssmt MUST
     * match key->is_xmssmt. Set XMSS-SHA2_10_256 and feed a valid-
     * sized buffer whose 4-byte OID prefix is bogus -> BAD_FUNC_ARG. */
    {
        byte mismatch[XMSS_SHA256_PUBLEN];
        ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
        XMEMSET(mismatch, 0, sizeof(mismatch));
        mismatch[3] = 0x77; /* nonsense OID */
        ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, mismatch,
            sizeof(mismatch), 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_ImportPubRaw(&key, mismatch,
            sizeof(mismatch)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* Same buffer with the correct OID, but is_xmssmt hint
         * contradicts the configured family -> BAD_FUNC_ARG. */
        mismatch[3] = 0x01; /* WC_XMSS_OID_SHA2_10_256 */
        ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, mismatch,
            sizeof(mismatch), 1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* Matching OID after the rejections: key is still PARMSET. */
        ExpectIntEQ(wc_XmssKey_ImportPubRaw(&key, mismatch,
            sizeof(mismatch)), 0);
        wc_XmssKey_Free(&key);
    }

    /* Partial-write invariant: a length mismatch after a successful
     * auto-derive must leave the key in its INITED state, with
     * key->params NULL. */
    {
        byte truncated[XMSS_SHA256_PUBLEN - 1];
        XMEMSET(truncated, 0, sizeof(truncated));
        truncated[3] = 0x01;
        ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectNull(key.params);
        ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, truncated,
            sizeof(truncated), 0), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectNull(key.params);
        wc_XmssKey_Free(&key);
    }

    /* is_xmssmt disambiguation: XMSS oid=1 and XMSS^MT oid=1 share
     * the wire-numeric value but resolve to different parameter sets.
     * Importing the same 68-byte buffer with hint=0 vs hint=1 must
     * land in different tables and produce distinct is_xmssmt. */
    {
        byte buf[XMSS_SHA256_PUBLEN];
        XMEMSET(buf, 0, sizeof(buf));
        buf[3] = 0x01;

        ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, buf, sizeof(buf), 0), 0);
        ExpectIntEQ((int)key.is_xmssmt, 0);
        wc_XmssKey_Free(&key);

    #if WOLFSSL_XMSS_MAX_HEIGHT >= 20
        ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, buf, sizeof(buf), 1), 0);
        ExpectIntEQ((int)key.is_xmssmt, 1);
        wc_XmssKey_Free(&key);
    #endif
    }

    /* Lenient state: re-importing the same pub key into a VERIFYONLY
     * key (params set, no private material) succeeds. The second
     * call exercises the lenient-state branch. */
    {
        byte buf[XMSS_SHA256_PUBLEN];
        XMEMSET(buf, 0, sizeof(buf));
        buf[3] = 0x01;

        ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, buf, sizeof(buf), 0), 0);
        ExpectIntEQ((int)key.state, (int)WC_XMSS_STATE_VERIFYONLY);
        ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, buf, sizeof(buf), 0), 0);
        ExpectIntEQ((int)key.state, (int)WC_XMSS_STATE_VERIFYONLY);
        wc_XmssKey_Free(&key);
    }

    /* Strict signature-length check: wc_XmssKey_Verify rejects any
     * sigLen != key->params->sig_len. This guards every consumer
     * (RFC 9802 X.509, PKCS#7, CMS, ...) against a longer wrapper that
     * happens to start with a valid signature. Construct a key in
     * VERIFYONLY state, then verify with sig_len + 1 and sig_len - 1
     * byte buffers; both must fail with BUFFER_E before any crypto
     * runs. The buffer contents are irrelevant since the length check
     * fires first. */
    {
        byte    pub[XMSS_SHA256_PUBLEN];
        byte*   sigBuf = NULL;
        word32  sigLen = 0;
        const byte msg[1] = { 0 };

        XMEMSET(pub, 0, sizeof(pub));
        pub[3] = 0x01;
        ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, pub, sizeof(pub), 0), 0);
        ExpectIntEQ((int)key.state, (int)WC_XMSS_STATE_VERIFYONLY);
        ExpectIntEQ(wc_XmssKey_GetSigLen(&key, &sigLen), 0);
        ExpectIntGT(sigLen, 0);
        ExpectNotNull(sigBuf = (byte*)XMALLOC((size_t)sigLen + 1, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        if (sigBuf != NULL) {
            XMEMSET(sigBuf, 0, (size_t)sigLen + 1);
            ExpectIntEQ(wc_XmssKey_Verify(&key, sigBuf, sigLen + 1,
                msg, (int)sizeof(msg)), WC_NO_ERR_TRACE(BUFFER_E));
            ExpectIntEQ(wc_XmssKey_Verify(&key, sigBuf, sigLen - 1,
                msg, (int)sizeof(msg)), WC_NO_ERR_TRACE(BUFFER_E));
            XFREE(sigBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        }
        wc_XmssKey_Free(&key);
    }

    /* BAD_STATE_E branch: WC_XMSS_STATE_OK must be rejected. Reaching
     * OK normally requires a successful private-key Reload / sign,
     * which is unavailable in WOLFSSL_XMSS_VERIFY_ONLY builds. Force
     * the state directly to exercise the rejection without coupling
     * this helper to the signing test fixture; sk stays NULL so Free
     * is still safe. */
    {
        byte pub[XMSS_SHA256_PUBLEN];

        XMEMSET(pub, 0, sizeof(pub));
        pub[3] = 0x01;
        ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
        key.state = WC_XMSS_STATE_OK;
        ExpectIntEQ(wc_XmssKey_ImportPubRaw_ex(&key, pub, sizeof(pub), 0),
            WC_NO_ERR_TRACE(BAD_STATE_E));
        wc_XmssKey_Free(&key);
    }
#endif

    return EXPECT_RESULT();
}
#endif

/* Collect the byte offset of the final sub-identifier of every
 * 1.3.6.1.5.5.7.6.<lastByte> OID in a DER cert (XMSS ends 0x22, XMSS^MT ends
 * 0x23). RFC 9802 reuses the same OID for the SubjectPublicKeyInfo algorithm,
 * the TBS signatureAlgorithm and the outer signatureAlgorithm, so a conformant
 * XMSS/XMSS^MT cert contains exactly three, in TBS-signature / SPKI-key /
 * outer-signature order. Returns the number of occurrences found. */
#if defined(WOLFSSL_ASN_TEMPLATE) && defined(TEST_XMSS_SW_AVAILABLE) && \
    !defined(WOLFSSL_XMSS_VERIFY_ONLY) && defined(WOLFSSL_CERT_GEN) && \
    !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
static int rfc9802_collect_hbs_oid_offsets(const byte* der, word32 derSz,
    byte lastByte, word32* offsets, int maxOff)
{
    /* OID body for 1.3.6.1.5.5.7.6: 2B 06 01 05 05 07 06, then <lastByte>. */
    static const byte pfx[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06 };
    int    n = 0;
    word32 i;

    for (i = 0; (word32)(i + sizeof(pfx)) < derSz; i++) {
        if (XMEMCMP(der + i, pfx, sizeof(pfx)) == 0 &&
                der[i + sizeof(pfx)] == lastByte) {
            if (n < maxOff)
                offsets[n] = i + (word32)sizeof(pfx);
            n++;
        }
    }
    return n;
}
#endif

int test_rfc9802_lms_x509_verify(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_LMS)
#if defined(TEST_LMS_SW_AVAILABLE) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_LMS_SHA256_256)
    /* Cross-implementation interop gate. bc_lms_native_bc_root.der is
     * generated through Bouncy Castle's stock JcaContentSignerBuilder("LMS")
     * + JcaX509v3CertificateBuilder with no overrides; BC's native LMS X.509
     * path is RFC 9802-compliant for HSS/LMS, so wolfSSL must accept it
     * end-to-end. This is the one fixture from an independent implementation
     * that we keep; wolfSSL's own generation is exercised by
     * test_rfc9802_lms_x509_gen instead of committed wolfSSL fixtures. */
    ExpectIntEQ(rfc9802_verify_one_cert("./certs/lms/bc_lms_native_bc_root.der",
        HSS_LMSk, CTC_HSS_LMS), TEST_SUCCESS);
#endif /* !NO_FILESYSTEM && !NO_CERTS && !WOLFSSL_NO_LMS_SHA256_256 */
    /* Pure wolfCrypt-level negative tests don't need filesystem or cert
     * support, so they run for any LMS-enabled build. */
    ExpectIntEQ(rfc9802_lms_import_negative(), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

int test_rfc9802_xmss_x509_verify(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_XMSS)
    /* No independent (RFC 9802-aligned) third-party XMSS X.509 implementation
     * exists to interop against - OpenSSL has no XMSS cert signing and Bouncy
     * Castle's XMSS encoding is not yet aligned with the final RFC - so there
     * is no committed interop fixture here. wolfSSL's own XMSS/XMSS^MT cert
     * generation, chain signing and the X.509-level signatureAlgorithm/SPKI
     * mismatch rejection are exercised in test_rfc9802_xmss_x509_gen.
     *
     * Pure wolfCrypt-level negative tests run for any XMSS-enabled build. */
    ExpectIntEQ(rfc9802_xmss_import_negative(), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
}

/* RFC 9802 certificate/CSR GENERATION tests.
 *
 * These exercise the cert-gen path (wc_MakeCert_ex / wc_SignCert_ex and
 * wc_MakeCertReq_ex) with a freshly generated LMS or XMSS key, then feed
 * the result back through the existing verification path to prove the
 * generated SubjectPublicKeyInfo, signatureAlgorithm and signature are
 * RFC 9802-compliant and self-consistent. */
/* RFC 9802 cert/CSR generation is only wired into the ASN.1 template
 * implementation (the original/non-template path has no LMS/XMSS support),
 * so all of these tests require WOLFSSL_ASN_TEMPLATE. */
#if defined(WOLFSSL_ASN_TEMPLATE) && defined(WOLFSSL_CERT_GEN) && \
    !defined(NO_FILESYSTEM) && !defined(NO_CERTS) && \
    ((defined(TEST_LMS_SW_AVAILABLE)  && !defined(WOLFSSL_LMS_VERIFY_ONLY)) || \
     (defined(TEST_XMSS_SW_AVAILABLE) && !defined(WOLFSSL_XMSS_VERIFY_ONLY)))
/* Populate a minimal self-consistent subject/issuer name. */
static void rfc9802_gen_set_names(Cert* cert)
{
    XSTRNCPY(cert->subject.country,    "US",                  CTC_NAME_SIZE);
    XSTRNCPY(cert->subject.state,      "OR",                  CTC_NAME_SIZE);
    XSTRNCPY(cert->subject.locality,   "Portland",            CTC_NAME_SIZE);
    XSTRNCPY(cert->subject.org,        "wolfSSL",             CTC_NAME_SIZE);
    XSTRNCPY(cert->subject.unit,       "Testing",             CTC_NAME_SIZE);
    XSTRNCPY(cert->subject.commonName, "RFC9802 Gen Root CA", CTC_NAME_SIZE);
}

/* Verify a self-signed DER cert by loading it as its own CA. */
static int rfc9802_gen_verify_selfsigned(const byte* der, int derSz)
{
    EXPECT_DECLS;
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(cm = wolfSSL_CertManagerNew());
    ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, der, (long)derSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, der, (long)derSz,
        WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
    if (cm != NULL)
        wolfSSL_CertManagerFree(cm);
    return EXPECT_RESULT();
}

#ifdef WOLFSSL_CERT_REQ
/* Parse a generated CSR and confirm its proof-of-possession signature. */
static int rfc9802_gen_verify_csr(const byte* der, int derSz)
{
    EXPECT_DECLS;
    DecodedCert dc;

    wc_InitDecodedCert(&dc, der, (word32)derSz, NULL);
    ExpectIntEQ(wc_ParseCert(&dc, CERTREQ_TYPE, VERIFY, NULL), 0);
    wc_FreeDecodedCert(&dc);
    return EXPECT_RESULT();
}
#endif /* WOLFSSL_CERT_REQ */

/* Generate a self-signed root CA (and, when CSRs are enabled, a PKCS#10
 * request) for an already-made key, then feed each back through the
 * verification path. keyType is the wc_MakeCert_ex/wc_SignCert_ex selector
 * (LMS_TYPE / XMSS_TYPE / XMSSMT_TYPE) and sigType the matching CTC_ OID.
 * key is void* to mirror the public wc_MakeCert_ex API; callers must pass a
 * key object whose type matches keyType. */
static int rfc9802_gen_roundtrip(void* key, int keyType, int sigType,
    WC_RNG* rng, word32 derCap)
{
    EXPECT_DECLS;
    byte* der = NULL;
    int   derSz = 0;

    ExpectNotNull(der = (byte*)XMALLOC(derCap, NULL, DYNAMIC_TYPE_TMP_BUFFER));

    /* Self-signed root CA: generate -> sign -> verify round trip. */
    if (EXPECT_SUCCESS() && der != NULL) {
        Cert cert;
        ExpectIntEQ(wc_InitCert(&cert), 0);
        rfc9802_gen_set_names(&cert);
        cert.sigType    = sigType;
        cert.isCA       = 1;
        cert.selfSigned = 1;
        cert.daysValid  = 365;
        ExpectIntGT(wc_MakeCert_ex(&cert, der, derCap, keyType, key, rng), 0);
        ExpectIntGT(derSz = wc_SignCert_ex(cert.bodySz, cert.sigType, der,
            derCap, keyType, key, rng), 0);
        ExpectIntEQ(rfc9802_gen_verify_selfsigned(der, derSz), TEST_SUCCESS);
    }

#ifdef WOLFSSL_CERT_REQ
    /* PKCS#10 CSR: generate -> self-sign proof-of-possession -> parse. */
    if (EXPECT_SUCCESS() && der != NULL) {
        Cert cert;
        ExpectIntEQ(wc_InitCert(&cert), 0);
        rfc9802_gen_set_names(&cert);
        cert.sigType = sigType;
        ExpectIntGT(wc_MakeCertReq_ex(&cert, der, derCap, keyType, key), 0);
        ExpectIntGT(derSz = wc_SignCert_ex(cert.bodySz, cert.sigType, der,
            derCap, keyType, key, rng), 0);
        ExpectIntEQ(rfc9802_gen_verify_csr(der, derSz), TEST_SUCCESS);
    }
#endif /* WOLFSSL_CERT_REQ */

    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}

/* wc_ecc_make_key is available with HAVE_ECC; HAVE_ECC_KEY_EXPORT is needed
 * for the leaf SPKI and !WC_NO_RNG for key generation. */
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG)
/* Subject name for the generated leaf (distinct from the CA subject). */
static void rfc9802_gen_set_leaf_names(Cert* cert)
{
    XSTRNCPY(cert->subject.country,    "US",                CTC_NAME_SIZE);
    XSTRNCPY(cert->subject.state,      "OR",                CTC_NAME_SIZE);
    XSTRNCPY(cert->subject.locality,   "Portland",          CTC_NAME_SIZE);
    XSTRNCPY(cert->subject.org,        "wolfSSL",           CTC_NAME_SIZE);
    XSTRNCPY(cert->subject.unit,       "Testing",           CTC_NAME_SIZE);
    XSTRNCPY(cert->subject.commonName, "RFC9802 Gen Leaf",  CTC_NAME_SIZE);
}

/* Generate a self-signed LMS/XMSS CA, then an ECC leaf issued and signed by
 * that CA, and confirm the leaf chains to the CA (and fails without it). This
 * is the real RFC 9802 use case - a hash-based CA signing another cert - that
 * self-signed roots and CSRs don't cover. caKey is the already-made CA key;
 * caKeyType/caSigType select its algorithm. */
static int rfc9802_gen_chain(void* caKey, int caKeyType, int caSigType,
    WC_RNG* rng, word32 derCap)
{
    EXPECT_DECLS;
    ecc_key leafKey;
    int     leafKeyInit = 0;
    byte*   caDer   = NULL;
    byte*   leafDer = NULL;
    int     caSz   = 0;
    int     leafSz = 0;
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(caDer = (byte*)XMALLOC(derCap, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(leafDer = (byte*)XMALLOC(derCap, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    if (wc_ecc_init(&leafKey) == 0) /* only flag for free if init succeeded */
        leafKeyInit = 1;
    ExpectIntEQ(leafKeyInit, 1);
    ExpectIntEQ(wc_ecc_make_key(rng, 32, &leafKey), 0);

    /* Self-signed CA root. */
    if (EXPECT_SUCCESS() && caDer != NULL) {
        Cert ca;
        ExpectIntEQ(wc_InitCert(&ca), 0);
        rfc9802_gen_set_names(&ca);
        ca.sigType    = caSigType;
        ca.isCA       = 1;
        ca.selfSigned = 1;
        ca.daysValid  = 365;
        ExpectIntGT(wc_MakeCert_ex(&ca, caDer, derCap, caKeyType, caKey, rng),
            0);
        ExpectIntGT(caSz = wc_SignCert_ex(ca.bodySz, caSigType, caDer, derCap,
            caKeyType, caKey, rng), 0);
    }

    /* ECC leaf, issued by the CA's subject and signed with the CA key. */
    if (EXPECT_SUCCESS() && leafDer != NULL && caSz > 0) {
        Cert leaf;
        ExpectIntEQ(wc_InitCert(&leaf), 0);
        rfc9802_gen_set_leaf_names(&leaf);
        leaf.sigType   = caSigType;
        leaf.daysValid = 365;
        ExpectIntEQ(wc_SetIssuerBuffer(&leaf, caDer, caSz), 0);
        ExpectIntGT(wc_MakeCert_ex(&leaf, leafDer, derCap, ECC_TYPE, &leafKey,
            rng), 0);
        ExpectIntGT(leafSz = wc_SignCert_ex(leaf.bodySz, caSigType, leafDer,
            derCap, caKeyType, caKey, rng), 0);
    }

    /* Leaf verifies only when the CA is the trust anchor. */
    if (EXPECT_SUCCESS() && leafSz > 0) {
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, caDer, (long)caSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntEQ(wolfSSL_CertManagerVerifyBuffer(cm, leafDer, (long)leafSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        if (cm != NULL) {
            wolfSSL_CertManagerFree(cm);
            cm = NULL;
        }
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, leafDer, (long)leafSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        if (cm != NULL) {
            wolfSSL_CertManagerFree(cm);
            cm = NULL;
        }
    }

    /* Negative: corrupt the leaf's signature (last byte of the DER, in the
     * signatureValue) and confirm verification fails even with the CA loaded.
     * This proves the CA's hash-based signature is cryptographically checked,
     * not accepted on issuer-name chaining alone. */
    if (EXPECT_SUCCESS() && leafSz > 0) {
        byte saved = leafDer[leafSz - 1];
        leafDer[leafSz - 1] ^= 0xFF;
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        ExpectIntEQ(wolfSSL_CertManagerLoadCABuffer(cm, caDer, (long)caSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, leafDer, (long)leafSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        if (cm != NULL) {
            wolfSSL_CertManagerFree(cm);
            cm = NULL;
        }
        leafDer[leafSz - 1] = saved;
    }

    if (leafKeyInit)
        wc_ecc_free(&leafKey);
    XFREE(leafDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(caDer, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif /* HAVE_ECC && HAVE_ECC_KEY_EXPORT */
#endif /* gen test support */

#if defined(WOLFSSL_ASN_TEMPLATE) && defined(TEST_LMS_SW_AVAILABLE) && \
    !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    defined(WOLFSSL_CERT_GEN) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_LMS_SHA256_256)
/* Init an LMS key with the shared persistence callbacks and given params. */
static int rfc9802_gen_lms_init(LmsKey* key, int levels, int height, int win)
{
    int ret = wc_LmsKey_Init(key, NULL, INVALID_DEVID);
    if (ret == 0)
        ret = wc_LmsKey_SetParameters(key, levels, height, win);
    if (ret == 0)
        ret = wc_LmsKey_SetWriteCb(key, test_lms_write_key);
    if (ret == 0)
        ret = wc_LmsKey_SetReadCb(key, test_lms_read_key);
    if (ret == 0)
        ret = wc_LmsKey_SetContext(key, (void*)LMS_TEST_PRIV_KEY_FILE);
    return ret;
}
#endif

int test_rfc9802_lms_x509_gen(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_ASN_TEMPLATE) && defined(TEST_LMS_SW_AVAILABLE) && \
    !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    defined(WOLFSSL_CERT_GEN) && !defined(NO_FILESYSTEM) && \
    !defined(NO_CERTS) && !defined(WOLFSSL_NO_LMS_SHA256_256)
    LmsKey  key;
    WC_RNG  rng;

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Single-level LMS (L1-H5-W8). */
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(rfc9802_gen_lms_init(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ(rfc9802_gen_roundtrip(&key, LMS_TYPE, CTC_HSS_LMS, &rng, 8192),
        TEST_SUCCESS);

    /* Negative: signing an LMS key with a non-LMS signature OID must be
     * rejected rather than emit a cert whose signatureAlgorithm contradicts
     * its public key. The check fires before any signature is produced, so
     * the key's one-time signatures are not consumed. */
    if (EXPECT_SUCCESS()) {
        Cert  cert;
        byte* tmp = NULL;
        ExpectNotNull(tmp = (byte*)XMALLOC(8192, NULL, DYNAMIC_TYPE_TMP_BUFFER));
        ExpectIntEQ(wc_InitCert(&cert), 0);
        rfc9802_gen_set_names(&cert);
        cert.sigType    = CTC_HSS_LMS;
        cert.isCA       = 1;
        cert.selfSigned = 1;
        cert.daysValid  = 365;
        if (tmp != NULL) {
            ExpectIntGT(wc_MakeCert_ex(&cert, tmp, 8192, LMS_TYPE, &key,
                &rng), 0);
            ExpectIntEQ(wc_SignCert_ex(cert.bodySz, CTC_XMSS, tmp, 8192,
                LMS_TYPE, &key, &rng), WC_NO_ERR_TRACE(ALGO_ID_E));
        }
        XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG)
    /* Real CA use case: the LMS CA signs an ECC leaf; the leaf must chain to
     * the CA. Reuses the L1 key (plenty of one-time signatures remain). */
    ExpectIntEQ(rfc9802_gen_chain(&key, LMS_TYPE, CTC_HSS_LMS, &rng, 8192),
        TEST_SUCCESS);
#endif

    wc_LmsKey_Free(&key);
    (void)remove(LMS_TEST_PRIV_KEY_FILE);

#if !defined(WOLFSSL_LMS_MAX_LEVELS) || (WOLFSSL_LMS_MAX_LEVELS >= 2)
    /* Multi-level HSS (L2-H5-W8): the signature embeds a lower-level LMS
     * public key + signature, exercising the larger, multi-level encoding. */
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(rfc9802_gen_lms_init(&key, 2, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ(rfc9802_gen_roundtrip(&key, LMS_TYPE, CTC_HSS_LMS, &rng, 8192),
        TEST_SUCCESS);
    wc_LmsKey_Free(&key);
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
#endif

#if !defined(WOLFSSL_LMS_MAX_LEVELS) || (WOLFSSL_LMS_MAX_LEVELS >= 3)
    /* Three-level HSS with Winternitz 4 (L3-H5-W4): exercises the deepest
     * multi-level encoding and a different Winternitz parameter than the
     * W8 cases above. */
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(rfc9802_gen_lms_init(&key, 3, 5, 4), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ(rfc9802_gen_roundtrip(&key, LMS_TYPE, CTC_HSS_LMS, &rng, 8192),
        TEST_SUCCESS);
    wc_LmsKey_Free(&key);
    (void)remove(LMS_TEST_PRIV_KEY_FILE);
#endif

    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

#if defined(WOLFSSL_ASN_TEMPLATE) && defined(TEST_XMSS_SW_AVAILABLE) && \
    !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    defined(WOLFSSL_CERT_GEN) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
/* Per-process temp file: parallel unit.test runs (e.g. CI shards sharing a
 * working directory) must not clobber each other's stateful XMSS private key. */
static const char* xmss_gen_priv_key_file(void)
{
    static char xmssPath[64];
    if (xmssPath[0] == '\0') {
    #if defined(HAVE_GETPID) && !defined(WOLFSSL_NO_GETPID)
        (void)XSNPRINTF(xmssPath, sizeof(xmssPath),
            "./wolfssl_test_xmss_gen_%d.key", (int)getpid());
    #else
        (void)XSNPRINTF(xmssPath, sizeof(xmssPath),
            "./wolfssl_test_xmss_gen.key");
    #endif
    }
    return xmssPath;
}
#define XMSS_GEN_TEST_PRIV_KEY_FILE xmss_gen_priv_key_file()
static enum wc_XmssRc xmss_gen_write_key(const byte* priv, word32 privSz,
    void* context)
{
    XFILE f = XFOPEN((const char*)context, "wb");
    enum wc_XmssRc ret = WC_XMSS_RC_SAVED_TO_NV_MEMORY;
    if (f == XBADFILE)
        return WC_XMSS_RC_WRITE_FAIL;
    if (XFWRITE(priv, 1, privSz, f) != privSz)
        ret = WC_XMSS_RC_WRITE_FAIL;
    XFCLOSE(f);
    return ret;
}
static enum wc_XmssRc xmss_gen_read_key(byte* priv, word32 privSz,
    void* context)
{
    XFILE f = XFOPEN((const char*)context, "rb");
    enum wc_XmssRc ret = WC_XMSS_RC_READ_TO_MEMORY;
    if (f == XBADFILE)
        return WC_XMSS_RC_READ_FAIL;
    if (XFREAD(priv, 1, privSz, f) != privSz)
        ret = WC_XMSS_RC_READ_FAIL;
    XFCLOSE(f);
    return ret;
}

/* Init an XMSS/XMSS^MT key with the shared persistence callbacks. */
static int rfc9802_gen_xmss_init(XmssKey* key, const char* paramStr)
{
    int ret = wc_XmssKey_Init(key, NULL, INVALID_DEVID);
    if (ret == 0)
        ret = wc_XmssKey_SetParamStr(key, paramStr);
    if (ret == 0)
        ret = wc_XmssKey_SetWriteCb(key, xmss_gen_write_key);
    if (ret == 0)
        ret = wc_XmssKey_SetReadCb(key, xmss_gen_read_key);
    if (ret == 0)
        ret = wc_XmssKey_SetContext(key, (void*)XMSS_GEN_TEST_PRIV_KEY_FILE);
    return ret;
}

/* X.509-level negative tests on a wolfSSL-generated XMSS/XMSS^MT cert, run
 * against the already-made key (no extra keygen). oidLast is the cert's true
 * final OID byte (XMSS 0x22, XMSS^MT 0x23) and oidSwap the other family's:
 *
 *  (a) flip only the outer signatureAlgorithm OID -> it no longer equals the
 *      TBS signatureAlgorithm, which the generic X.509 algId-consistency check
 *      rejects (ASN_SIG_OID_E at parse);
 *  (b) flip both signatureAlgorithm copies (TBS + outer) but leave the SPKI
 *      key OID -> outer == TBS (that check passes), yet the signature
 *      algorithm now disagrees with the public-key algorithm, which RFC 9802
 *      requires verification to reject (SigOidMatchesKeyOid, before the - now
 *      also invalid - signature is even checked).
 *
 * Either way verification must fail. */
static int rfc9802_gen_xmss_oid_tamper(void* key, int keyType, int sigType,
    WC_RNG* rng, byte oidLast, byte oidSwap)
{
    EXPECT_DECLS;
    byte*  der = NULL;
    int    derSz = 0;
    word32 off[8];
    int    n = 0;
    WOLFSSL_CERT_MANAGER* cm = NULL;

    ExpectNotNull(der = (byte*)XMALLOC(16384, NULL, DYNAMIC_TYPE_TMP_BUFFER));

    if (EXPECT_SUCCESS() && der != NULL) {
        Cert cert;
        ExpectIntEQ(wc_InitCert(&cert), 0);
        rfc9802_gen_set_names(&cert);
        cert.sigType    = sigType;
        cert.isCA       = 1;
        cert.selfSigned = 1;
        cert.daysValid  = 365;
        ExpectIntGT(wc_MakeCert_ex(&cert, der, 16384, keyType, key, rng), 0);
        ExpectIntGT(derSz = wc_SignCert_ex(cert.bodySz, sigType, der, 16384,
            keyType, key, rng), 0);
    }

    if (EXPECT_SUCCESS() && derSz > 0) {
        n = rfc9802_collect_hbs_oid_offsets(der, (word32)derSz, oidLast, off, 8);
        /* TBS-signature, SPKI-key, outer-signature - in that order. */
        ExpectIntEQ(n, 3);
    }

    /* (a) Outer signatureAlgorithm != TBS signatureAlgorithm. */
    if (EXPECT_SUCCESS() && n == 3) {
        der[off[2]] = oidSwap;
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        (void)wolfSSL_CertManagerLoadCABuffer(cm, der, (long)derSz,
            WOLFSSL_FILETYPE_ASN1);
        ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, der, (long)derSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        if (cm != NULL) {
            wolfSSL_CertManagerFree(cm);
            cm = NULL;
        }
        der[off[2]] = oidLast; /* restore */
    }

    /* (b) signatureAlgorithm (both copies) disagrees with the SPKI key OID. */
    if (EXPECT_SUCCESS() && n == 3) {
        der[off[0]] = oidSwap;
        der[off[2]] = oidSwap;
        ExpectNotNull(cm = wolfSSL_CertManagerNew());
        (void)wolfSSL_CertManagerLoadCABuffer(cm, der, (long)derSz,
            WOLFSSL_FILETYPE_ASN1);
        ExpectIntNE(wolfSSL_CertManagerVerifyBuffer(cm, der, (long)derSz,
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);
        if (cm != NULL) {
            wolfSSL_CertManagerFree(cm);
            cm = NULL;
        }
    }

    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return EXPECT_RESULT();
}
#endif /* XMSS gen support */

int test_rfc9802_xmss_x509_gen(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_ASN_TEMPLATE) && defined(TEST_XMSS_SW_AVAILABLE) && \
    !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    defined(WOLFSSL_CERT_GEN) && !defined(NO_FILESYSTEM) && !defined(NO_CERTS)
    XmssKey key;
    WC_RNG  rng;

    /* Zero so cleanup is safe if an early alloc failure skips init. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Single-tree XMSS. */
    (void)remove(XMSS_GEN_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(rfc9802_gen_xmss_init(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ((int)key.is_xmssmt, 0);
    ExpectIntEQ(rfc9802_gen_roundtrip(&key, XMSS_TYPE, CTC_XMSS, &rng, 16384),
        TEST_SUCCESS);

    /* Negative: the XMSSMT_TYPE selector must not be accepted for a
     * single-tree XMSS key, and signing a single-tree key as XMSS^MT must be
     * rejected. Both checks fire before signing, so no signature is used. */
    if (EXPECT_SUCCESS()) {
        Cert  cert;
        byte* tmp = NULL;
        ExpectNotNull(tmp = (byte*)XMALLOC(16384, NULL,
            DYNAMIC_TYPE_TMP_BUFFER));
        ExpectIntEQ(wc_InitCert(&cert), 0);
        rfc9802_gen_set_names(&cert);
        cert.sigType    = CTC_XMSS;
        cert.isCA       = 1;
        cert.selfSigned = 1;
        cert.daysValid  = 365;
        /* Wrong selector for the key's tree variant. */
        if (tmp != NULL) {
            ExpectIntEQ(wc_MakeCert_ex(&cert, tmp, 16384, XMSSMT_TYPE, &key,
                &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            /* Correct selector, but signed with the XMSS^MT OID. */
            ExpectIntGT(wc_MakeCert_ex(&cert, tmp, 16384, XMSS_TYPE, &key,
                &rng), 0);
            ExpectIntEQ(wc_SignCert_ex(cert.bodySz, CTC_XMSSMT, tmp, 16384,
                XMSS_TYPE, &key, &rng), WC_NO_ERR_TRACE(ALGO_ID_E));
        }
        XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }

#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG)
    /* Real CA use case: the XMSS CA signs an ECC leaf; the leaf must chain. */
    ExpectIntEQ(rfc9802_gen_chain(&key, XMSS_TYPE, CTC_XMSS, &rng, 16384),
        TEST_SUCCESS);
#endif
    /* X.509-level signatureAlgorithm/SPKI OID consistency, reusing this key. */
    ExpectIntEQ(rfc9802_gen_xmss_oid_tamper(&key, XMSS_TYPE, CTC_XMSS, &rng,
        /* XMSS */ 0x22, /* swap */ 0x23), TEST_SUCCESS);

    wc_XmssKey_Free(&key);
    (void)remove(XMSS_GEN_TEST_PRIV_KEY_FILE);

    /* Multi-tree XMSS^MT: exercises the XMSSMT_TYPE selector, the
     * XMSSMTk public-key OID branch and the CTC_XMSSMT signature OID. */
    (void)remove(XMSS_GEN_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(rfc9802_gen_xmss_init(&key, "XMSSMT-SHA2_20/2_256"), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ((int)key.is_xmssmt, 1);
    ExpectIntEQ(rfc9802_gen_roundtrip(&key, XMSSMT_TYPE, CTC_XMSSMT, &rng,
        16384), TEST_SUCCESS);
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG)
    ExpectIntEQ(rfc9802_gen_chain(&key, XMSSMT_TYPE, CTC_XMSSMT, &rng, 16384),
        TEST_SUCCESS);
#endif
    ExpectIntEQ(rfc9802_gen_xmss_oid_tamper(&key, XMSSMT_TYPE, CTC_XMSSMT, &rng,
        /* XMSS^MT */ 0x23, /* swap */ 0x22), TEST_SUCCESS);
    wc_XmssKey_Free(&key);
    (void)remove(XMSS_GEN_TEST_PRIV_KEY_FILE);

    /* A second XMSS^MT parameter set (different embedded param-set OID and a
     * larger signature) to keep the encoder/auto-derive decoder exercised
     * across sizes now that the committed multi-size fixtures are gone. */
    (void)remove(XMSS_GEN_TEST_PRIV_KEY_FILE);
    ExpectIntEQ(rfc9802_gen_xmss_init(&key, "XMSSMT-SHA2_20/4_256"), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, &rng), 0);
    ExpectIntEQ((int)key.is_xmssmt, 1);
    ExpectIntEQ(rfc9802_gen_roundtrip(&key, XMSSMT_TYPE, CTC_XMSSMT, &rng,
        16384), TEST_SUCCESS);
    wc_XmssKey_Free(&key);
    (void)remove(XMSS_GEN_TEST_PRIV_KEY_FILE);

    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/*----------------------------------------------------------------------------*/
/* MC/DC decision + feature coverage: LMS                                     */
/*                                                                            */
/* Per-argument negative (decision) tests and positive multi-sign/verify      */
/* (feature) tests that drive the public wc_LmsKey_* API and, through it, the  */
/* wc_lms.c / wc_lms_impl.c decisions. Both are additive to the group above.   */
/*----------------------------------------------------------------------------*/

#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY)
#ifdef TEST_LMS_SW_AVAILABLE
/* Private key storage of the feature coverage tests. Guarded identically to
 * its callers to avoid an unused-variable warning under -Werror. */
static TestLmsMemKey lms_mc_mem;

/* One hash-family roundtrip: parameter-select via SetParameters_ex(hash),
 * keygen, a short multi-sign/verify loop (drives the treehash / auth-path
 * loop true-sides), the GetSigLen / SigsLeft / short-buffer decisions, then
 * free. Returns TEST_SUCCESS / TEST_FAIL. */
static int lms_mc_family_roundtrip(WC_RNG* rng, int hash)
{
    EXPECT_DECLS;
    LmsKey key;
    byte   msg[] = "lms feature-coverage message";
    byte   sig[8192];
    word32 sigSz;
    word32 sigLen = 0;
    int    i;

    XMEMSET(&key, 0, sizeof(key));
    lms_mc_mem.privSz = 0;

    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
    /* L1/H5/W8 exists in every compiled-in hash family and keygen is fast. */
    ExpectIntEQ(wc_LmsKey_SetParameters_ex(&key, 1, 5, 8, hash), 0);
    ExpectIntEQ(wc_LmsKey_SetWriteCb(&key, test_lms_mem_write_key), 0);
    ExpectIntEQ(wc_LmsKey_SetReadCb(&key, test_lms_mem_read_key), 0);
    ExpectIntEQ(wc_LmsKey_SetContext(&key, &lms_mc_mem), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, rng), 0);

    ExpectIntEQ(wc_LmsKey_GetSigLen(&key, &sigLen), 0);
    ExpectIntGT((int)sigLen, 0);
    ExpectIntLE((int)sigLen, (int)sizeof(sig));
    ExpectIntGT(wc_LmsKey_SigsLeft(&key), 0);

    /* Short-buffer decision: *sigSz < sig_len -> BUFFER_E. */
    sigSz = 1;
    ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
        WC_NO_ERR_TRACE(BUFFER_E));

    for (i = 0; i < 3; i++) {
        sigSz = sizeof(sig);
        ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
        /* Negative verify: flip a signature byte -> must not verify. */
        sig[sigSz - 1] ^= 0x01;
        ExpectIntNE(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
        sig[sigSz - 1] ^= 0x01;
    }

    wc_LmsKey_Free(&key);
    return EXPECT_RESULT();
}
#endif /* TEST_LMS_SW_AVAILABLE */
#endif /* WOLFSSL_HAVE_LMS && !WOLFSSL_LMS_VERIFY_ONLY */

int test_wc_LmsDecisionCoverage(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_LMS)
    LmsKey key;
    word32 sigLen = 0;
    int    levels = 0;
    int    height = 0;
    int    width  = 0;

    XMEMSET(&key, 0, sizeof(key));

    /* wc_LmsKey_Init: NULL key operand. */
    ExpectIntEQ(wc_LmsKey_Init(NULL, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);

#if defined(WOLF_PRIVATE_KEY_ID) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
    {
        static const byte id[] = {1};
        char label[LMS_MAX_LABEL_LEN + 2];
        LmsKey identified;

        XMEMSET(&identified, 0, sizeof(identified));
        ExpectIntEQ(wc_LmsKey_InitId(NULL, id, 1, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_LmsKey_InitId(&identified, NULL, 1, NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_LmsKey_InitId(&identified, id, -1, NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(wc_LmsKey_InitId(&identified, id, LMS_MAX_ID_LEN + 1,
            NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(wc_LmsKey_InitId(&identified, NULL, 0, NULL,
            INVALID_DEVID), 0);
        wc_LmsKey_Free(&identified);
        ExpectIntEQ(wc_LmsKey_InitId(&identified, id, 0, NULL,
            INVALID_DEVID), 0);
        wc_LmsKey_Free(&identified);
        ExpectIntEQ(wc_LmsKey_InitId(&identified, id, 1, NULL,
            INVALID_DEVID), 0);
        wc_LmsKey_Free(&identified);

        XMEMSET(label, 'a', sizeof(label) - 1);
        label[sizeof(label) - 1] = '\0';
        ExpectIntEQ(wc_LmsKey_InitLabel(NULL, "key", NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_LmsKey_InitLabel(&identified, NULL, NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_LmsKey_InitLabel(&identified, "", NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(wc_LmsKey_InitLabel(&identified, label, NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(wc_LmsKey_InitLabel(&identified, "key", NULL,
            INVALID_DEVID), 0);
        wc_LmsKey_Free(&identified);
    }
#endif

    /* wc_LmsKey_SetParameters: unknown (levels,height,winternitz) triple ->
     * table search exhausts and returns BAD_FUNC_ARG. Independence: vary one
     * coordinate at a time away from the known-good L1/H5/W8 set (the others
     * held at valid values), plus the NULL-key operand. */
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 99, 5, 8),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 99, 8),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 99),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_LmsKey_SetParameters(NULL, 1, 5, 8),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wc_LmsKey_SetParameters_ex: BAD_STATE_E once params are already set
     * (state != INITED). Valid set first, then a second call must fail on the
     * state operand, not the table search. */
    ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
    ExpectIntEQ(wc_LmsKey_SetParameters_ex(&key, 1, 5, 8, LMS_SHA256),
        WC_NO_ERR_TRACE(BAD_STATE_E));

    /* wc_LmsKey_GetParameters: each NULL out operand, then success. */
    ExpectIntEQ(wc_LmsKey_GetParameters(&key, NULL, &height, &width),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_LmsKey_GetParameters(&key, &levels, NULL, &width),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_LmsKey_GetParameters(&key, &levels, &height, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_LmsKey_GetParameters(&key, &levels, &height, &width), 0);

    /* wc_LmsKey_GetSigLen: NULL len operand (params set), then a params==NULL
     * key -> BAD_FUNC_ARG on the params operand. */
    ExpectIntEQ(wc_LmsKey_GetSigLen(&key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_LmsKey_GetSigLen(&key, &sigLen), 0);
    ExpectIntGT((int)sigLen, 0);
    {
        LmsKey bare;
        XMEMSET(&bare, 0, sizeof(bare));
        ExpectIntEQ(wc_LmsKey_Init(&bare, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_LmsKey_GetSigLen(&bare, &sigLen),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        wc_LmsKey_Free(&bare);
    }

    /* wc_LmsKey_ExportPubRaw: params are set but no key has been made, so
     * key->pub is still zeroed. Exporting it must fail on the state operand
     * rather than hand back a buffer of zeros. */
    {
        byte   pub[64];
        word32 pubSz = (word32)sizeof(pub);
        ExpectIntEQ(wc_LmsKey_ExportPubRaw(&key, pub, &pubSz),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    }

    /* wc_LmsKey_Verify: each NULL operand and msgSz < 0. The arg checks fire
     * before any state/crypto, so the params-set (non-verifiable) key is fine.
     * Independence: exactly one operand invalid per call. */
    {
        byte vsig[4] = {0};
        byte vmsg[4] = {0};
        ExpectIntEQ(wc_LmsKey_Verify(NULL, vsig, sizeof(vsig), vmsg,
            sizeof(vmsg)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_LmsKey_Verify(&key, NULL, sizeof(vsig), vmsg,
            sizeof(vmsg)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_LmsKey_Verify(&key, vsig, sizeof(vsig), NULL,
            sizeof(vmsg)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_LmsKey_Verify(&key, vsig, sizeof(vsig), vmsg, -1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

#ifndef WOLFSSL_LMS_VERIFY_ONLY
    /* wc_LmsKey_SetWriteCb: NULL key vs NULL callback (independence pair). */
    ExpectIntEQ(wc_LmsKey_SetWriteCb(NULL, test_lms_mem_write_key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_LmsKey_SetWriteCb(&key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wc_LmsKey_MakeKey: NULL key vs NULL rng (independence pair). Both fail on
     * the arg check before any allocation. */
    ExpectIntEQ(wc_LmsKey_MakeKey(NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wc_LmsKey_Sign: each NULL operand + msgSz < 0, all before crypto. */
    {
        byte   ssig[4] = {0};
        word32 ssigSz  = sizeof(ssig);
        byte   smsg[4] = {0};
        ExpectIntEQ(wc_LmsKey_Sign(NULL, ssig, &ssigSz, smsg, sizeof(smsg)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_LmsKey_Sign(&key, NULL, &ssigSz, smsg, sizeof(smsg)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_LmsKey_Sign(&key, ssig, NULL, smsg, sizeof(smsg)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_LmsKey_Sign(&key, ssig, &ssigSz, NULL, sizeof(smsg)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_LmsKey_Sign(&key, ssig, &ssigSz, smsg, -1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    /* wc_LmsKey_SigsLeft: NULL, a key with no parameters set and a
     * verify-only key report no signatures left. No keygen needed. */
    ExpectIntEQ(wc_LmsKey_SigsLeft(NULL), 0);
    {
        LmsKey bare;
        XMEMSET(&bare, 0, sizeof(bare));
        ExpectIntEQ(wc_LmsKey_Init(&bare, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_LmsKey_SigsLeft(&bare), 0);
        wc_LmsKey_Free(&bare);
    }
#if !defined(WOLFSSL_NO_LMS_SHA256_256)
    {
        /* HSS public key: L=1 || LMS_SHA256_M32_H5 || LMOTS_SHA256_N32_W8 ||
         * I || T[1]. */
        LmsKey vkey;
        byte   pub[60];
        XMEMSET(&vkey, 0, sizeof(vkey));
        XMEMSET(pub, 0, sizeof(pub));
        pub[3]  = 1;
        pub[7]  = LMS_SHA256_M32_H5;
        pub[11] = LMOTS_SHA256_N32_W8;
        ExpectIntEQ(wc_LmsKey_Init(&vkey, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_LmsKey_ImportPubRaw(&vkey, pub, sizeof(pub)), 0);
        ExpectIntEQ(wc_LmsKey_SigsLeft(&vkey), 0);
        wc_LmsKey_Free(&vkey);
    }
#endif
#endif /* !WOLFSSL_LMS_VERIFY_ONLY */

    wc_LmsKey_Free(&key);
#endif /* WOLFSSL_HAVE_LMS */
    return EXPECT_RESULT();
}

int test_wc_LmsFeatureCoverage(void)
{
    EXPECT_DECLS;
#if defined(TEST_LMS_SW_AVAILABLE) && !defined(WOLFSSL_LMS_VERIFY_ONLY)
    WC_RNG rng;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);

#ifndef WOLFSSL_NO_LMS_SHA256_256
    /* Default SHA-256/256 family. */
    ExpectIntEQ(lms_mc_family_roundtrip(&rng, LMS_SHA256), TEST_SUCCESS);
#endif

#ifdef WOLFSSL_LMS_SHA256_192
    /* Truncated 192-bit SHA-256 family: exercises the wc_lms_*sha256_192*
     * hash helpers and the LMS_SHA256_192 map entries. */
    ExpectIntEQ(lms_mc_family_roundtrip(&rng, LMS_SHA256_192), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_LMS_SHAKE256
    /* SHAKE256 family: exercises the wc_lms_shake256_* hash helpers. */
    ExpectIntEQ(lms_mc_family_roundtrip(&rng, LMS_SHAKE256), TEST_SUCCESS);
#endif

    /* Multi-level HSS (L2): drives the wc_hss_* subtree init / auth-path /
     * presign helpers and the level>1 branches that a single-level key skips.
     * Guarded on the compiled-in level bound, and on the SHA-256/256 family,
     * the only one with an L2/H5/W8 parameter set. */
#if !defined(WOLFSSL_NO_LMS_SHA256_256) && \
    (!defined(WOLFSSL_LMS_MAX_LEVELS) || (WOLFSSL_LMS_MAX_LEVELS >= 2))
    {
        LmsKey key;
        byte   msg[] = "lms hss L2 message";
        byte   sig[8192];
        word32 sigSz;
        int    i;

        XMEMSET(&key, 0, sizeof(key));
        lms_mc_mem.privSz = 0;
        ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_LmsKey_SetParameters(&key, 2, 5, 8), 0);
        ExpectIntEQ(wc_LmsKey_SetWriteCb(&key, test_lms_mem_write_key), 0);
        ExpectIntEQ(wc_LmsKey_SetReadCb(&key, test_lms_mem_read_key), 0);
        ExpectIntEQ(wc_LmsKey_SetContext(&key, &lms_mc_mem), 0);
        ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
        for (i = 0; i < 2; i++) {
            sigSz = sizeof(sig);
            ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
            ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
        }
        wc_LmsKey_Free(&key);
    }
#endif

    /* Keygen and sign need only the write callback. */
    {
        LmsKey key;
        byte   msg[] = "lms write-only message";
        byte   sig[8192];
        word32 sigSz = sizeof(sig);

        XMEMSET(&key, 0, sizeof(key));
        lms_mc_mem.privSz = 0;
        ExpectIntEQ(wc_LmsKey_Init(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_LmsKey_SetParameters(&key, 1, 5, 8), 0);
        ExpectIntEQ(wc_LmsKey_SetWriteCb(&key, test_lms_mem_write_key), 0);
        ExpectIntEQ(wc_LmsKey_SetContext(&key, &lms_mc_mem), 0);
        ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), 0);
        ExpectIntEQ(wc_LmsKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
        ExpectIntEQ(wc_LmsKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
        wc_LmsKey_Free(&key);
    }

    wc_FreeRng(&rng);
#endif /* WOLFSSL_HAVE_LMS && !WOLFSSL_LMS_VERIFY_ONLY */
    return EXPECT_RESULT();
}

/*----------------------------------------------------------------------------*/
/* MC/DC decision + feature coverage: XMSS                                    */
/*----------------------------------------------------------------------------*/

#if defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY)
/* In-memory XMSS private-key persistence (filesystem-independent). Sized for
 * the tall XMSS^MT parameter set used below; skipped at run time if a key's
 * private length ever exceeds it. Guarded identically to its only caller. */
static byte   xmss_mc_priv[262144];
static word32 xmss_mc_privSz = 0;

static enum wc_XmssRc xmss_mc_write_key(const byte* priv, word32 privSz,
    void* context)
{
    (void)context;
    if (privSz > (word32)sizeof(xmss_mc_priv))
        return WC_XMSS_RC_WRITE_FAIL;
    XMEMCPY(xmss_mc_priv, priv, privSz);
    xmss_mc_privSz = privSz;
    return WC_XMSS_RC_SAVED_TO_NV_MEMORY;
}

#ifdef TEST_XMSS_SW_AVAILABLE
static enum wc_XmssRc xmss_mc_read_key(byte* priv, word32 privSz, void* context)
{
    (void)context;
    if (privSz != xmss_mc_privSz)
        return WC_XMSS_RC_READ_FAIL;
    XMEMCPY(priv, xmss_mc_priv, privSz);
    return WC_XMSS_RC_READ_TO_MEMORY;
}

/* One parameter-set roundtrip: init, param-string select, keygen, a short
 * multi-sign/verify loop, GetSigLen / GetPubLen / SigsLeft and the
 * short-buffer decisions, then free. */
static int xmss_mc_param_roundtrip(WC_RNG* rng, const char* paramStr)
{
    EXPECT_DECLS;
    XmssKey key;
    byte    msg[] = "xmss feature-coverage message";
    byte*   sig = NULL;
    word32  sigSz;
    word32  sigLen = 0;
    word32  pubLen = 0;
    word32  privLen = 0;
    int     i;

    XMEMSET(&key, 0, sizeof(key));
    xmss_mc_privSz = 0;

    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, paramStr), 0);
    ExpectIntEQ(wc_XmssKey_SetWriteCb(&key, xmss_mc_write_key), 0);
    ExpectIntEQ(wc_XmssKey_SetReadCb(&key, xmss_mc_read_key), 0);
    ExpectIntEQ(wc_XmssKey_SetContext(&key, (void*)xmss_mc_priv), 0);

    ExpectIntEQ(wc_XmssKey_GetPrivLen(&key, &privLen), 0);
    /* Skip cleanly (no failure) if this param set's secret key is larger than
     * the in-memory scratch buffer. */
    if (EXPECT_SUCCESS() && privLen > (word32)sizeof(xmss_mc_priv)) {
        wc_XmssKey_Free(&key);
        return TEST_SUCCESS;
    }

    ExpectIntEQ(wc_XmssKey_MakeKey(&key, rng), 0);
    ExpectIntEQ(wc_XmssKey_GetPubLen(&key, &pubLen), 0);
    ExpectIntGT((int)pubLen, 0);
    ExpectIntEQ(wc_XmssKey_GetSigLen(&key, &sigLen), 0);
    ExpectIntGT((int)sigLen, 0);
    ExpectIntGT(wc_XmssKey_SigsLeft(&key), 0);

    ExpectNotNull(sig = (byte*)XMALLOC(sigLen, NULL, DYNAMIC_TYPE_TMP_BUFFER));

    /* Short-buffer decision: *sigLen < sig_len -> BUFFER_E. */
    if (sig != NULL) {
        sigSz = 1;
        ExpectIntEQ(wc_XmssKey_Sign(&key, sig, &sigSz, msg, (int)sizeof(msg)),
            WC_NO_ERR_TRACE(BUFFER_E));
    }

    for (i = 0; sig != NULL && i < 2; i++) {
        sigSz = sigLen;
        ExpectIntEQ(wc_XmssKey_Sign(&key, sig, &sigSz, msg, (int)sizeof(msg)),
            0);
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, (int)sizeof(msg)),
            0);
        /* Negative verify: flip a signature byte. */
        sig[sigSz - 1] ^= 0x01;
        ExpectIntNE(wc_XmssKey_Verify(&key, sig, sigSz, msg, (int)sizeof(msg)),
            0);
        sig[sigSz - 1] ^= 0x01;
    }

    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_XmssKey_Free(&key);
    return EXPECT_RESULT();
}
#endif /* TEST_XMSS_SW_AVAILABLE */
#endif /* WOLFSSL_HAVE_XMSS && !WOLFSSL_XMSS_VERIFY_ONLY */

int test_wc_XmssDecisionCoverage(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_XMSS)
    XmssKey key;
    word32  len = 0;

    XMEMSET(&key, 0, sizeof(key));

    /* wc_XmssKey_Init: NULL key operand. */
    ExpectIntEQ(wc_XmssKey_Init(NULL, NULL, INVALID_DEVID),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_XmssKey_Init(&key, NULL, INVALID_DEVID), 0);

#if defined(WOLF_PRIVATE_KEY_ID) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
    {
        static const byte id[] = {1};
        char label[XMSS_MAX_LABEL_LEN + 2];
        XmssKey identified;

        XMEMSET(&identified, 0, sizeof(identified));
        ExpectIntEQ(wc_XmssKey_InitId(NULL, id, 1, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_InitId(&identified, NULL, 1, NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_InitId(&identified, id, -1, NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(wc_XmssKey_InitId(&identified, id, XMSS_MAX_ID_LEN + 1,
            NULL, INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(wc_XmssKey_InitId(&identified, NULL, 0, NULL,
            INVALID_DEVID), 0);
        wc_XmssKey_Free(&identified);
        ExpectIntEQ(wc_XmssKey_InitId(&identified, id, 0, NULL,
            INVALID_DEVID), 0);
        wc_XmssKey_Free(&identified);
        ExpectIntEQ(wc_XmssKey_InitId(&identified, id, 1, NULL,
            INVALID_DEVID), 0);
        wc_XmssKey_Free(&identified);

        XMEMSET(label, 'a', sizeof(label) - 1);
        label[sizeof(label) - 1] = '\0';
        ExpectIntEQ(wc_XmssKey_InitLabel(NULL, "key", NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_InitLabel(&identified, NULL, NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_InitLabel(&identified, "", NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(wc_XmssKey_InitLabel(&identified, label, NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        ExpectIntEQ(wc_XmssKey_InitLabel(&identified, "key", NULL,
            INVALID_DEVID), 0);
        wc_XmssKey_Free(&identified);
    }
#endif

    /* wc_XmssKey_SetParamStr: NULL key vs NULL str (independence pair), then
     * an unknown parameter string -> BAD_FUNC_ARG from the lookup. */
    ExpectIntEQ(wc_XmssKey_SetParamStr(NULL, "XMSS-SHA2_10_256"),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-NOT-A-REAL-PARAM"),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wc_XmssKey_SetParamStr: BAD_STATE_E once params are set (state !=
     * INITED). Valid set first, then a second call fails on the state operand.
     * Guard on the compiled-in minimum height (H10 must be available). */
#if !defined(WOLFSSL_XMSS_MIN_HEIGHT) || (WOLFSSL_XMSS_MIN_HEIGHT <= 10)
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"),
        WC_NO_ERR_TRACE(BAD_STATE_E));

    /* wc_XmssKey_GetPubLen / GetSigLen: NULL len operand (params set). */
    ExpectIntEQ(wc_XmssKey_GetPubLen(&key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_XmssKey_GetPubLen(&key, &len), 0);
    ExpectIntGT((int)len, 0);
    ExpectIntEQ(wc_XmssKey_GetSigLen(&key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_XmssKey_GetSigLen(&key, &len), 0);
    ExpectIntGT((int)len, 0);

    /* wc_XmssKey_ExportPub_ex / ExportPubRaw: params are set but no key has
     * been made, so key->pk is still zeroed. Both exports must fail on the
     * state operand rather than hand back a zeroed public key. */
    {
        XmssKey dst;
        byte    pub[2 * WC_XMSS_MAX_N + XMSS_OID_LEN];
        word32  pubSz = (word32)sizeof(pub);

        XMEMSET(&dst, 0, sizeof(dst));
        ExpectIntEQ(wc_XmssKey_ExportPub_ex(&dst, &key, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_STATE_E));
        ExpectIntEQ(wc_XmssKey_ExportPubRaw(&key, pub, &pubSz),
            WC_NO_ERR_TRACE(BAD_STATE_E));
    }
#endif

    /* wc_XmssKey_Verify: each NULL operand and mLen < 0 (arg check before any
     * state/crypto). Independence: exactly one operand invalid per call. */
    {
        byte vsig[4] = {0};
        byte vmsg[4] = {0};
        ExpectIntEQ(wc_XmssKey_Verify(NULL, vsig, sizeof(vsig), vmsg,
            (int)sizeof(vmsg)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_Verify(&key, NULL, sizeof(vsig), vmsg,
            (int)sizeof(vmsg)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_Verify(&key, vsig, sizeof(vsig), NULL,
            (int)sizeof(vmsg)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_Verify(&key, vsig, sizeof(vsig), vmsg, -1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

#ifndef WOLFSSL_XMSS_VERIFY_ONLY
    /* wc_XmssKey_SetWriteCb: NULL key vs NULL callback (independence pair). */
    ExpectIntEQ(wc_XmssKey_SetWriteCb(NULL, xmss_mc_write_key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_XmssKey_SetWriteCb(&key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wc_XmssKey_MakeKey: NULL key vs NULL rng (independence pair). */
    ExpectIntEQ(wc_XmssKey_MakeKey(NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* wc_XmssKey_Sign: each NULL operand + mLen < 0, all before crypto. */
    {
        byte   ssig[4] = {0};
        word32 ssigSz  = sizeof(ssig);
        byte   smsg[4] = {0};
        ExpectIntEQ(wc_XmssKey_Sign(NULL, ssig, &ssigSz, smsg,
            (int)sizeof(smsg)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_Sign(&key, NULL, &ssigSz, smsg,
            (int)sizeof(smsg)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_Sign(&key, ssig, NULL, smsg,
            (int)sizeof(smsg)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_Sign(&key, ssig, &ssigSz, NULL,
            (int)sizeof(smsg)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_XmssKey_Sign(&key, ssig, &ssigSz, smsg, -1),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }
#endif /* !WOLFSSL_XMSS_VERIFY_ONLY */

    wc_XmssKey_Free(&key);
#endif /* WOLFSSL_HAVE_XMSS */
    return EXPECT_RESULT();
}

int test_wc_XmssFeatureCoverage(void)
{
    EXPECT_DECLS;
#if defined(TEST_XMSS_SW_AVAILABLE) && !defined(WOLFSSL_XMSS_VERIFY_ONLY)
    WC_RNG rng;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Single-tree XMSS, one per compiled-in hash family. H10 keeps keygen
     * fast; each family drives its own wc_xmss_impl.c hash-address helpers. */
#if !defined(WOLFSSL_XMSS_MIN_HEIGHT) || (WOLFSSL_XMSS_MIN_HEIGHT <= 10)
#ifdef WC_XMSS_SHA256
    ExpectIntEQ(xmss_mc_param_roundtrip(&rng, "XMSS-SHA2_10_256"),
        TEST_SUCCESS);
#endif
#ifdef WC_XMSS_SHA512
    ExpectIntEQ(xmss_mc_param_roundtrip(&rng, "XMSS-SHA2_10_512"),
        TEST_SUCCESS);
#endif
#ifdef WC_XMSS_SHAKE128
    ExpectIntEQ(xmss_mc_param_roundtrip(&rng, "XMSS-SHAKE_10_256"),
        TEST_SUCCESS);
#endif
#ifdef WC_XMSS_SHAKE256
    ExpectIntEQ(xmss_mc_param_roundtrip(&rng, "XMSS-SHAKE256_10_256"),
        TEST_SUCCESS);
#endif
#endif /* min height <= 10 */

    /* Multi-tree XMSS^MT with total height 20 (2 layers): drives the
     * XMSS^MT-specific subtree / BDS-state helpers a single tree skips. */
#if defined(WC_XMSS_SHA256) && (WOLFSSL_XMSS_MAX_HEIGHT >= 20) && \
    (!defined(WOLFSSL_XMSS_MIN_HEIGHT) || (WOLFSSL_XMSS_MIN_HEIGHT <= 20))
    ExpectIntEQ(xmss_mc_param_roundtrip(&rng, "XMSSMT-SHA2_20/2_256"),
        TEST_SUCCESS);
#endif

    /* Tall XMSS^MT (total height 40): the actual key height > 32 drives the
     * 64-bit tree-index runtime path inside the mixed (MAX>32 && MIN<=32)
     * index arm. 8 layers keep each subtree small (H5) so keygen stays fast.
     * Only reachable when the compiled-in window admits height 40. Skipped
     * under WOLFSSL_WC_XMSS_SMALL, whose recompute-signing makes a height-40
     * tree slow; the 64-bit index path is unioned from the fast variant. */
#if defined(WC_XMSS_SHA256) && !defined(WOLFSSL_WC_XMSS_SMALL) && \
    (WOLFSSL_XMSS_MAX_HEIGHT >= 40) && \
    (!defined(WOLFSSL_XMSS_MIN_HEIGHT) || (WOLFSSL_XMSS_MIN_HEIGHT <= 40))
    ExpectIntEQ(xmss_mc_param_roundtrip(&rng, "XMSSMT-SHA2_40/8_256"),
        TEST_SUCCESS);
#endif

    wc_FreeRng(&rng);
#endif /* WOLFSSL_HAVE_XMSS && !WOLFSSL_XMSS_VERIFY_ONLY */
    return EXPECT_RESULT();
}

/*
 * Testing wc_LmsKey_MakeKey() on an id or label key whose device declines
 * keygen.
 */
int test_wc_LmsKey_make_key_id_dev(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_LMS) && !defined(WOLFSSL_LMS_VERIFY_ONLY) && \
    defined(WC_CRYPTOCB_KEYGEN_ID_CHECK) && \
    !defined(HAVE_FIPS)
    LmsKey key;
    WC_RNG rng;
    static const byte id[] = { 0x01, 0x02, 0x03, 0x04 };

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_verify_cryptocb, NULL), 0);

    ExpectIntEQ(wc_LmsKey_InitId(&key, id, (int)sizeof(id), NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_LmsKey_Free(&key);

    ExpectIntEQ(wc_LmsKey_InitLabel(&key, "dev-key", NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_LmsKey_Free(&key);

    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLF_CRYPTO_CB_ONLY_LMS) && !defined(WOLF_CRYPTO_CB_FIND)
    /* Without the registered device, key generation checks the software
     * key's storage callbacks. The fresh key has no write callback. */
    ExpectIntEQ(wc_LmsKey_InitId(&key, id, (int)sizeof(id), NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(test_lms_set_params(&key), 0);
    ExpectIntEQ(wc_LmsKey_MakeKey(&key, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_LmsKey_Free(&key);
#endif
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_XmssKey_MakeKey() on an id or label key whose device declines
 * keygen.
 */
int test_wc_XmssKey_make_key_id_dev(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_XMSS) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    defined(WC_CRYPTOCB_KEYGEN_ID_CHECK) && \
    !defined(HAVE_FIPS) && \
    defined(TEST_XMSS_H10_AVAILABLE)
    XmssKey key;
    WC_RNG rng;
    static const byte id[] = { 0x01, 0x02, 0x03, 0x04 };

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID,
        test_lms_xmss_verify_cryptocb, NULL), 0);

    ExpectIntEQ(wc_XmssKey_InitId(&key, id, (int)sizeof(id), NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_XmssKey_Free(&key);

    ExpectIntEQ(wc_XmssKey_InitLabel(&key, "dev-key", NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, &rng),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_XmssKey_Free(&key);

    wc_CryptoCb_UnRegisterDevice(TEST_LMS_XMSS_CRYPTOCB_DEVID);
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLF_CRYPTO_CB_ONLY_XMSS) && !defined(WOLF_CRYPTO_CB_FIND)
    /* Without the registered device, key generation checks the software
     * key's storage callbacks. The fresh key has no write callback. */
    ExpectIntEQ(wc_XmssKey_InitId(&key, id, (int)sizeof(id), NULL,
        TEST_LMS_XMSS_CRYPTOCB_DEVID), 0);
    ExpectIntEQ(wc_XmssKey_SetParamStr(&key, "XMSS-SHA2_10_256"), 0);
    ExpectIntEQ(wc_XmssKey_MakeKey(&key, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    wc_XmssKey_Free(&key);
#endif
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}

#if defined(TEST_XMSS_SW_AVAILABLE) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    (defined(TEST_XMSS_H10_AVAILABLE) || (defined(WC_XMSS_SHA256) && \
    (WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 256) && \
    (WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 256) && \
    (WOLFSSL_XMSS_MIN_HEIGHT <= 20) && (WOLFSSL_XMSS_MAX_HEIGHT >= 40)))
typedef struct test_xmss_mem_key {
    byte*  buf;
    word32 sz;
} test_xmss_mem_key;

static enum wc_XmssRc test_xmss_mem_write_key(const byte* priv,
    word32 privSz, void* context)
{
    test_xmss_mem_key* mem = (test_xmss_mem_key*)context;

    if ((mem == NULL) || (mem->buf == NULL) || (privSz != mem->sz))
        return WC_XMSS_RC_WRITE_FAIL;
    XMEMCPY(mem->buf, priv, privSz);
    return WC_XMSS_RC_SAVED_TO_NV_MEMORY;
}

static enum wc_XmssRc test_xmss_mem_read_key(byte* priv, word32 privSz,
    void* context)
{
    test_xmss_mem_key* mem = (test_xmss_mem_key*)context;

    if ((mem == NULL) || (mem->buf == NULL) || (privSz != mem->sz))
        return WC_XMSS_RC_READ_FAIL;
    XMEMCPY(priv, mem->buf, privSz);
    return WC_XMSS_RC_READ_TO_MEMORY;
}

static int test_xmss_mem_make_key(XmssKey* key, const char* param,
    test_xmss_mem_key* mem, WC_RNG* rng)
{
    int ret = wc_XmssKey_Init(key, NULL, INVALID_DEVID);
    if (ret == 0)
        ret = wc_XmssKey_SetParamStr(key, param);
    if (ret == 0)
        ret = wc_XmssKey_SetWriteCb(key, test_xmss_mem_write_key);
    if (ret == 0)
        ret = wc_XmssKey_SetReadCb(key, test_xmss_mem_read_key);
    if (ret == 0)
        ret = wc_XmssKey_SetContext(key, mem);
    if (ret == 0)
        ret = wc_XmssKey_GetPrivLen(key, &mem->sz);
    if (ret == 0) {
        mem->buf = (byte*)XMALLOC(mem->sz, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (mem->buf == NULL)
            ret = MEMORY_E;
    }
    if (ret == 0)
        ret = wc_XmssKey_MakeKey(key, rng);
    return ret;
}
#endif

/*
 * RFC 8391 4.1: a tree of height h has 2^h one-time keys, numbered 0 to
 * 2^h - 1. The last one must sign and verify; only then is the key
 * exhausted.
 */
int test_wc_XmssKey_sign_last_leaf(void)
{
    EXPECT_DECLS;
#if defined(TEST_XMSS_SW_AVAILABLE) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    defined(TEST_XMSS_H10_AVAILABLE) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)
    XmssKey key;
    WC_RNG rng;
    test_xmss_mem_key mem;
    byte msg[4];
    byte* sig = NULL;
    word32 sigSz = 0;
    word32 i;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&mem, 0, sizeof(mem));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(test_xmss_mem_make_key(&key, "XMSS-SHA2_10_256", &mem, &rng),
        0);
    ExpectIntEQ(wc_XmssKey_GetSigLen(&key, &sigSz), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));

#ifdef WOLFSSL_WC_XMSS_SMALL
    /* No BDS state to keep in step: start at the last leaf. */
    i = (1U << 10) - 1U;
    if (mem.buf != NULL)
        c32toa(i, mem.buf);
#else
    i = 0;
#endif
    for (; EXPECT_SUCCESS() && (i < (1U << 10)); i++) {
        c32toa(i, msg);
        ExpectIntNE(wc_XmssKey_SigsLeft(&key), 0);
        ExpectIntEQ(wc_XmssKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
    }
    /* The signature from the last leaf, index 1023. */
    if (sig != NULL) {
        ExpectIntEQ(sig[3], 0xff);
        ExpectIntEQ(sig[2], 0x03);
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
    }
    ExpectIntEQ(wc_XmssKey_SigsLeft(&key), 0);
    if (sig != NULL) {
        ExpectIntEQ(wc_XmssKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(KEY_EXHAUSTED_E));
    }

    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_XmssKey_Free(&key);
    XFREE(mem.buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}

/*
 * XMSS^MT: index 2^h - 1 is the last valid one-time key. With h = 40 the
 * 5-byte index field cannot hold 2^h, and 2^40 - 1 is the exhausted-key
 * marker, so that last index stays unusable.
 */
int test_wc_XmssKey_mt_last_leaf(void)
{
    EXPECT_DECLS;
#if defined(TEST_XMSS_SW_AVAILABLE) && !defined(WOLFSSL_XMSS_VERIFY_ONLY) && \
    defined(WC_XMSS_SHA256) && (WOLFSSL_WC_XMSS_MIN_HASH_SIZE <= 256) && \
    (WOLFSSL_WC_XMSS_MAX_HASH_SIZE >= 256) && \
    (WOLFSSL_XMSS_MIN_HEIGHT <= 20) && (WOLFSSL_XMSS_MAX_HEIGHT >= 40) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    XmssKey key;
    WC_RNG rng;
    test_xmss_mem_key mem;
    byte msg[] = "last leaf";
    byte* sig = NULL;
    word32 sigSz = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* h = 20, 3-byte index. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&mem, 0, sizeof(mem));
    ExpectIntEQ(test_xmss_mem_make_key(&key, "XMSSMT-SHA2_20/4_256", &mem,
        &rng), 0);
    ExpectIntEQ(wc_XmssKey_GetSigLen(&key, &sigSz), 0);
    ExpectNotNull(sig = (byte*)XMALLOC(sigSz, NULL, DYNAMIC_TYPE_TMP_BUFFER));
    if (mem.buf != NULL) {
        mem.buf[0] = 0x0f;
        mem.buf[1] = 0xff;
        mem.buf[2] = 0xff;
    }
    ExpectIntNE(wc_XmssKey_SigsLeft(&key), 0);
    if (sig != NULL) {
        ExpectIntEQ(wc_XmssKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)), 0);
    #ifdef WOLFSSL_WC_XMSS_SMALL
        /* Only the small build has no BDS state to keep in step with the
         * index written above. */
        ExpectIntEQ(wc_XmssKey_Verify(&key, sig, sigSz, msg, sizeof(msg)), 0);
    #endif
    }
    ExpectIntEQ(wc_XmssKey_SigsLeft(&key), 0);
    if (sig != NULL) {
        ExpectIntEQ(wc_XmssKey_Sign(&key, sig, &sigSz, msg, sizeof(msg)),
            WC_NO_ERR_TRACE(KEY_EXHAUSTED_E));
    }
    XFREE(sig, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    sig = NULL;
    wc_XmssKey_Free(&key);
    XFREE(mem.buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    /* h = 40, 5-byte index. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&mem, 0, sizeof(mem));
    ExpectIntEQ(test_xmss_mem_make_key(&key, "XMSSMT-SHA2_40/8_256", &mem,
        &rng), 0);
    if (mem.buf != NULL) {
        XMEMSET(mem.buf, 0xff, 5);
        mem.buf[4] = 0xfe;
    }
    ExpectIntNE(wc_XmssKey_SigsLeft(&key), 0);
    if (mem.buf != NULL) {
        mem.buf[4] = 0xff;
    }
    ExpectIntEQ(wc_XmssKey_SigsLeft(&key), 0);
    wc_XmssKey_Free(&key);
    XFREE(mem.buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);

#if WOLFSSL_XMSS_MAX_HEIGHT >= 60
    /* h = 60, 8-byte index. */
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&mem, 0, sizeof(mem));
    ExpectIntEQ(test_xmss_mem_make_key(&key, "XMSSMT-SHA2_60/12_256", &mem,
        &rng), 0);
    if (mem.buf != NULL) {
        XMEMSET(mem.buf, 0xff, 8);
        mem.buf[0] = 0x0f;
    }
    ExpectIntNE(wc_XmssKey_SigsLeft(&key), 0);
    if (mem.buf != NULL) {
        XMEMSET(mem.buf, 0, 8);
        mem.buf[0] = 0x10;
    }
    ExpectIntEQ(wc_XmssKey_SigsLeft(&key), 0);
    wc_XmssKey_Free(&key);
    XFREE(mem.buf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif

    wc_FreeRng(&rng);
#endif
    return EXPECT_RESULT();
}
