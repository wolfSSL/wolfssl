/* test_ecc.c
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

#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/types.h>
#include <tests/api/api.h>
#include <tests/api/test_ecc.h>

#ifdef WOLFSSL_NRF54L_CRACEN
    #include <wolfssl/wolfcrypt/port/nordic/cracen_cryptocb.h>
#endif

int test_wc_ecc_get_curve_size_from_name(void)
{
    EXPECT_DECLS;
#ifdef HAVE_ECC
    #if !defined(NO_ECC256) && !defined(NO_ECC_SECP)
        ExpectIntEQ(wc_ecc_get_curve_size_from_name("SECP256R1"), 32);
    #endif
    /* invalid case */
    ExpectIntEQ(wc_ecc_get_curve_size_from_name("BADCURVE"), -1);
    /* NULL input */
    ExpectIntEQ(wc_ecc_get_curve_size_from_name(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif /* HAVE_ECC */
    return EXPECT_RESULT();
}

int test_wc_ecc_get_curve_id_from_name(void)
{
    EXPECT_DECLS;
#ifdef HAVE_ECC
    #if !defined(NO_ECC256) && !defined(NO_ECC_SECP)
        ExpectIntEQ(wc_ecc_get_curve_id_from_name("SECP256R1"),
            ECC_SECP256R1);
    #endif
    /* invalid case */
    ExpectIntEQ(wc_ecc_get_curve_id_from_name("BADCURVE"), -1);
    /* NULL input */
    ExpectIntEQ(wc_ecc_get_curve_id_from_name(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif /* HAVE_ECC */
    return EXPECT_RESULT();
}

int test_wc_ecc_get_curve_id_from_params(void)
{
    EXPECT_DECLS;
#ifdef HAVE_ECC
    const byte prime[] =
    {
        0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x01,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
    };

    const byte primeInvalid[] =
    {
        0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x01,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0x01,0x01
    };

    const byte Af[] =
    {
        0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x01,
        0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
        0x00,0x00,0x00,0x00,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFC
    };

    const byte Bf[] =
    {
        0x5A,0xC6,0x35,0xD8,0xAA,0x3A,0x93,0xE7,
        0xB3,0xEB,0xBD,0x55,0x76,0x98,0x86,0xBC,
        0x65,0x1D,0x06,0xB0,0xCC,0x53,0xB0,0xF6,
        0x3B,0xCE,0x3C,0x3E,0x27,0xD2,0x60,0x4B
    };

    const byte order[] =
    {
        0xFF,0xFF,0xFF,0xFF,0x00,0x00,0x00,0x00,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xBC,0xE6,0xFA,0xAD,0xA7,0x17,0x9E,0x84,
        0xF3,0xB9,0xCA,0xC2,0xFC,0x63,0x25,0x51
    };

    const byte Gx[] =
    {
        0x6B,0x17,0xD1,0xF2,0xE1,0x2C,0x42,0x47,
        0xF8,0xBC,0xE6,0xE5,0x63,0xA4,0x40,0xF2,
        0x77,0x03,0x7D,0x81,0x2D,0xEB,0x33,0xA0,
        0xF4,0xA1,0x39,0x45,0xD8,0x98,0xC2,0x96
    };

    const byte Gy[] =
    {
        0x4F,0xE3,0x42,0xE2,0xFE,0x1A,0x7F,0x9B,
        0x8E,0xE7,0xEB,0x4A,0x7C,0x0F,0x9E,0x16,
        0x2B,0xCE,0x33,0x57,0x6B,0x31,0x5E,0xCE,
        0xCB,0xB6,0x40,0x68,0x37,0xBF,0x51,0xF5
    };

    int cofactor = 1;
    int fieldSize = 256;

    #if !defined(NO_ECC256) && !defined(NO_ECC_SECP)
        ExpectIntEQ(wc_ecc_get_curve_id_from_params(fieldSize,
            prime, sizeof(prime), Af, sizeof(Af), Bf, sizeof(Bf),
            order, sizeof(order), Gx, sizeof(Gx), Gy, sizeof(Gy), cofactor),
            ECC_SECP256R1);
    #endif

    /* invalid case, fieldSize = 0 */
    ExpectIntEQ(wc_ecc_get_curve_id_from_params(0, prime, sizeof(prime),
        Af, sizeof(Af), Bf, sizeof(Bf), order, sizeof(order),
        Gx, sizeof(Gx), Gy, sizeof(Gy), cofactor), ECC_CURVE_INVALID);

    /* invalid case, NULL prime */
    ExpectIntEQ(wc_ecc_get_curve_id_from_params(fieldSize, NULL, sizeof(prime),
        Af, sizeof(Af), Bf, sizeof(Bf), order, sizeof(order),
        Gx, sizeof(Gx), Gy, sizeof(Gy), cofactor),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* invalid case, invalid prime */
    ExpectIntEQ(wc_ecc_get_curve_id_from_params(fieldSize,
        primeInvalid, sizeof(primeInvalid),
        Af, sizeof(Af), Bf, sizeof(Bf), order, sizeof(order),
        Gx, sizeof(Gx), Gy, sizeof(Gy), cofactor), ECC_CURVE_INVALID);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_ECC) && (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST)
/* Decode an ecc_sets[] hex parameter, length can be odd */
static word32 ecc_curve_param_to_bin(const char* hex, byte* bin)
{
    word32 hexSz;
    word32 binSz = 0;
    word32 i;

    hexSz = (word32)XSTRLEN(hex);
    i = hexSz % 2;

    if (i == 1) {
        bin[binSz] = (byte)HexCharToByte(hex[0]);
        binSz++;
    }

    for (; i < hexSz; i += 2) {
        bin[binSz] = (byte)(((byte)HexCharToByte(hex[i]) << 4) |
            (byte)HexCharToByte(hex[i + 1]));
        binSz++;
    }

    return binSz;
}
#endif

/* Test that wc_ecc_get_curve_id_from_params() finds every enabled curve */
int test_wc_ecc_get_curve_id_from_params_all(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST)
    const ecc_set_type* dp;
    byte prime[MAX_ECC_ORDER_BYTES];
    byte Af[MAX_ECC_ORDER_BYTES];
    byte Bf[MAX_ECC_ORDER_BYTES];
    byte order[MAX_ECC_ORDER_BYTES];
    byte Gx[MAX_ECC_ORDER_BYTES];
    byte Gy[MAX_ECC_ORDER_BYTES];
    word32 primeSz, AfSz, BfSz, orderSz, GxSz, GySz;
    int primeBits;
    byte topByte;

    XMEMSET(prime, 0, sizeof(prime));

    for (dp = ecc_sets; dp->size != 0; dp++) {
    #ifdef WOLFSSL_CUSTOM_CURVES
        if (dp->id == ECC_CURVE_CUSTOM) {
            continue;
        }
    #endif
        primeSz = ecc_curve_param_to_bin(dp->prime, prime);
        AfSz    = ecc_curve_param_to_bin(dp->Af, Af);
        BfSz    = ecc_curve_param_to_bin(dp->Bf, Bf);
        orderSz = ecc_curve_param_to_bin(dp->order, order);
        GxSz    = ecc_curve_param_to_bin(dp->Gx, Gx);
        GySz    = ecc_curve_param_to_bin(dp->Gy, Gy);

        /* fieldSize is the prime's exact bit length, 521 for P-521 */
        primeBits = (int)(primeSz - 1) * 8;
        for (topByte = prime[0]; topByte != 0; topByte >>= 1) {
            primeBits++;
        }
        ExpectIntEQ(wc_ecc_get_curve_id_from_params(primeBits, prime, primeSz,
            Af, AfSz, Bf, BfSz, order, orderSz, Gx, GxSz, Gy, GySz,
            dp->cofactor), dp->id);
    }
#endif
    return EXPECT_RESULT();
}

int test_wc_ecc_get_curve_id_from_dp_params(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC) && \
    !defined(HAVE_SELFTEST) && \
    !(defined(HAVE_FIPS) || defined(HAVE_FIPS_VERSION))
#if !defined(NO_ECC256) && !defined(NO_ECC_SECP)
    ecc_key* key;
    const ecc_set_type* params = NULL;
    int ret;
#endif
    WOLFSSL_EC_KEY *ecKey = NULL;

    #if !defined(NO_ECC256) && !defined(NO_ECC_SECP)
        ExpectIntEQ(wc_ecc_get_curve_id_from_name("SECP256R1"), ECC_SECP256R1);
        ExpectNotNull(ecKey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));

        if (EXPECT_SUCCESS()) {
            ret = EC_KEY_generate_key(ecKey);
        } else
            ret = 0;

        if (ret == 1) {
            /* normal test */
            key = (ecc_key*)ecKey->internal;
            if (key != NULL) {
                params = key->dp;
            }

            ExpectIntEQ(wc_ecc_get_curve_id_from_dp_params(params),
                ECC_SECP256R1);
        }
    #endif
    /* invalid case, NULL input */
    ExpectIntEQ(wc_ecc_get_curve_id_from_dp_params(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wolfSSL_EC_KEY_free(ecKey);
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_ecc_make_key.
 */
int test_wc_ecc_make_key(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG)
    ecc_key key;
    WC_RNG  rng;
    int     ret;

    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, KEY14, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    /* Generate again into the same key; the first private scalar and public
     * point must be released, not orphaned. */
    ret = wc_ecc_make_key(&rng, KEY14, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    /* Pass in bad args. */
    ExpectIntEQ(wc_ecc_make_key(NULL, KEY14, &key),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY14, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#if FIPS_VERSION3_GE(7,0,0)
    /* v7 refuses key generation on a named curve below 224 bits even when
     * the requested key size is large enough. */
    wc_ecc_free(&key);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 32, &key, ECC_SECP192R1),
        WC_NO_ERR_TRACE(ECC_CURVE_OID_E));
#endif

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_make_key */


/*
 * Testing wc_ecc_init()
 */
int test_wc_ecc_init(void)
{
    EXPECT_DECLS;
#ifdef HAVE_ECC
    ecc_key key;

    XMEMSET(&key, 0, sizeof(ecc_key));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    /* Pass in bad args. */
    ExpectIntEQ(wc_ecc_init(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_init */

/*
 * Testing wc_ecc_check_key()
 */
int test_wc_ecc_check_key(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG)
    ecc_key key;
    WC_RNG  rng;
    int     ret;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&key, 0, sizeof(key));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, KEY14, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_ecc_check_key(&key), 0);

    /* Pass in bad args. */
    ExpectIntEQ(wc_ecc_check_key(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_check_key */

/* wc_ecc_check_key() with a private key reaches sp_ecc_check_key_*(), which
 * copies the scalar into a digit buffer. With WOLFSSL_SMALL_STACK that buffer
 * is heap allocated, so check that no block freed during the call still holds
 * the scalar. The digit width differs between the SP implementations (25 to 58
 * bits in the C code, full words in the assembly code), so the freed blocks
 * are searched for the scalar in every width from 24 to 64 bits.
 * Platforms where XMALLOC()/XFREE() bypass the hooks are detected at run time
 * and the test is reported as skipped. WOLFSSL_CHECK_MEM_ZERO and
 * WOLFSSL_MEMORY_LOG put a header in front of each allocation, so the hooks
 * would not see the pointers the library uses; NO_ECC_SECP removes the curves
 * tested. Hardware ports that check keys themselves (see the
 * HAVE_ECC_CHECK_PUBKEY_ORDER guard in ecc.c) never reach the SP code, and the
 * CAAM ports, which use the check to detect black keys, are left out too.
 * KCAPI keeps the private key in the kernel, so there is no scalar to look
 * for. */
#if defined(HAVE_ECC) && defined(WOLFSSL_HAVE_SP_ECC) && \
    !defined(NO_ECC_SECP) && defined(WOLFSSL_SMALL_STACK) && \
    !defined(WOLFSSL_SP_NO_MALLOC) && \
    !defined(NO_ECC_CHECK_PUBKEY_ORDER) && defined(HAVE_ECC_KEY_EXPORT) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_SILABS_SE_ACCEL) && \
    !defined(WOLFSSL_SE050) && !defined(WOLFSSL_STM32_PKA) && \
    !defined(WOLFSSL_KCAPI_ECC) && \
    !defined(WOLFSSL_IMXRT1170_CAAM) && !defined(WOLFSSL_QNX_CAAM) && \
    !defined(WC_NO_RNG) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_ASYNC_CRYPT) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(WOLFSSL_STATIC_MEMORY) && !defined(WOLFSSL_MEMORY_LOG) && \
    !defined(WOLFSSL_CHECK_MEM_ZERO)
#define TEST_ECC_CHECK_KEY_ZEROIZE

#ifdef WOLFSSL_DEBUG_MEMORY
    #define ECC_ZERO_CB_TAIL   , const char* func, unsigned int line
    #define ECC_ZERO_CB_ARGS   , func, line
#else
    #define ECC_ZERO_CB_TAIL
    #define ECC_ZERO_CB_ARGS
#endif

#define ECC_ZERO_MIN_BITS   24
#define ECC_ZERO_MAX_BITS   64
#define ECC_ZERO_WIDTHS     (ECC_ZERO_MAX_BITS - ECC_ZERO_MIN_BITS + 1)
/* Largest pattern: a 521-bit scalar in 33-bit digits, each stored in a 64-bit
 * word (16 words). Widths up to 32 bits use 32-bit words and need less. */
#define ECC_ZERO_PAT_MAX    (((521 + 33 - 1) / 33) * 8)
#define ECC_ZERO_MAX_BLOCKS 512

static wolfSSL_Malloc_cb  ecc_zero_prev_mc;
static wolfSSL_Free_cb    ecc_zero_prev_fc;
static wolfSSL_Realloc_cb ecc_zero_prev_rc;

/* The scalar in each digit width. */
static byte   ecc_zero_pat[ECC_ZERO_WIDTHS][ECC_ZERO_PAT_MAX];
static size_t ecc_zero_patSz[ECC_ZERO_WIDTHS];
static size_t ecc_zero_patAlign[ECC_ZERO_WIDTHS];

/* Blocks allocated while watching, so their size is known when freed. */
static int         ecc_zero_watching;
static const void* ecc_zero_blk[ECC_ZERO_MAX_BLOCKS];
static size_t      ecc_zero_blkSz[ECC_ZERO_MAX_BLOCKS];
static int         ecc_zero_blkCnt;
static int         ecc_zero_overflow;
static int         ecc_zero_allocs;
static int         ecc_zero_leaks;

static const void* ecc_zero_probe_alloc;
static int         ecc_zero_probe_freed;
static int         ecc_zero_probing;

/* Store the big-endian scalar as little-endian digits of each width, each
 * digit in a 32-bit word (width up to 32) or a 64-bit word, native order.
 * bits is the curve's order size, not dSz * 8: the SP code sizes its digit
 * arrays for that (P-521 is 521 bits in 66 bytes), so a pattern built for
 * dSz * 8 bits can be a digit longer than the buffer and never match. */
static void ecc_zero_set_scalar(const byte* d, word32 dSz, word32 bits)
{
    int w;

    for (w = ECC_ZERO_MIN_BITS; w <= ECC_ZERO_MAX_BITS; w++) {
        int idx = w - ECC_ZERO_MIN_BITS;
        size_t ds = (w <= 32) ? sizeof(word32) : sizeof(word64);
        word32 n = (bits + (word32)w - 1) / (word32)w;
        word32 i;
        word32 b;

        XMEMSET(ecc_zero_pat[idx], 0, sizeof(ecc_zero_pat[idx]));
        if ((size_t)n * ds > sizeof(ecc_zero_pat[idx])) {
            /* Cannot happen with ECC_ZERO_PAT_MAX sized as above. Leave a
             * pattern that no block can hold rather than an empty one, which
             * would match everything. */
            ecc_zero_patSz[idx] = (size_t)-1;
            ecc_zero_patAlign[idx] = ds;
            continue;
        }
        for (i = 0; i < n; i++) {
            word64 v = 0;
            for (b = 0; (b < (word32)w) && (i * (word32)w + b < bits); b++) {
                word32 bit = i * (word32)w + b;
                if ((d[dSz - 1 - bit / 8] >> (bit % 8)) & 1) {
                    v |= (word64)1 << b;
                }
            }
            if (ds == sizeof(word32)) {
                word32 v32 = (word32)v;
                XMEMCPY(ecc_zero_pat[idx] + i * ds, &v32, ds);
            }
            else {
                XMEMCPY(ecc_zero_pat[idx] + i * ds, &v, ds);
            }
        }
        ecc_zero_patSz[idx] = n * ds;
        ecc_zero_patAlign[idx] = ds;
    }
}

static void ecc_zero_scan(const void* ptr, size_t sz)
{
    int idx;

    for (idx = 0; idx < ECC_ZERO_WIDTHS; idx++) {
        size_t o;
        if (ecc_zero_patSz[idx] > sz) {
            continue;
        }
        for (o = 0; o + ecc_zero_patSz[idx] <= sz;
                o += ecc_zero_patAlign[idx]) {
            if (XMEMCMP((const byte*)ptr + o, ecc_zero_pat[idx],
                    ecc_zero_patSz[idx]) == 0) {
                ecc_zero_leaks++;
            }
        }
    }
}

static void ecc_zero_track(const void* p, size_t size)
{
    if (ecc_zero_blkCnt < ECC_ZERO_MAX_BLOCKS) {
        ecc_zero_blk[ecc_zero_blkCnt] = p;
        ecc_zero_blkSz[ecc_zero_blkCnt] = size;
        ecc_zero_blkCnt++;
    }
    else {
        ecc_zero_overflow = 1;
    }
}

/* Forgets the block if it was allocated while watching, scanning it first
 * when scan is set. Returns the block's size, or 0 when it was not tracked. */
static size_t ecc_zero_untrack(const void* p, int scan)
{
    int i;
    size_t sz = 0;

    for (i = 0; i < ecc_zero_blkCnt; i++) {
        if (ecc_zero_blk[i] == p) {
            sz = ecc_zero_blkSz[i];
            if (scan) {
                ecc_zero_scan(p, sz);
            }
            ecc_zero_blkCnt--;
            ecc_zero_blk[i] = ecc_zero_blk[ecc_zero_blkCnt];
            ecc_zero_blkSz[i] = ecc_zero_blkSz[ecc_zero_blkCnt];
            break;
        }
    }
    return sz;
}

static void* ecc_zero_malloc_cb(size_t size ECC_ZERO_CB_TAIL)
{
    void* p;

    if (ecc_zero_prev_mc != NULL) {
        p = ecc_zero_prev_mc(size ECC_ZERO_CB_ARGS);
    }
    else {
        p = malloc(size);
    }
    if (ecc_zero_probing && (ecc_zero_probe_alloc == NULL)) {
        ecc_zero_probe_alloc = p;
    }
    if (ecc_zero_watching && (p != NULL)) {
        /* Zero the block so the scan at free never reads bytes the library
         * left uninitialized (memory checkers report those). */
        XMEMSET(p, 0, size);
        ecc_zero_allocs++;
        ecc_zero_track(p, size);
    }
    return p;
}

static void ecc_zero_free_cb(void* ptr ECC_ZERO_CB_TAIL)
{
    if (ecc_zero_probing && (ptr != NULL) && (ptr == ecc_zero_probe_alloc)) {
        ecc_zero_probe_freed = 1;
    }
    if (ptr != NULL) {
        (void)ecc_zero_untrack(ptr, 1);
    }
    if (ecc_zero_prev_fc != NULL) {
        ecc_zero_prev_fc(ptr ECC_ZERO_CB_ARGS);
    }
    else {
        free(ptr);
    }
}

static void* ecc_zero_realloc_cb(void* ptr, size_t size ECC_ZERO_CB_TAIL)
{
    void* p;
    size_t oldSz = 0;
    /* Decide before the call: ptr may be dangling afterwards. */
    int isNew = (ptr == NULL);

    /* A block being resized is still live, so it is not scanned. */
    if (ptr != NULL) {
        oldSz = ecc_zero_untrack(ptr, 0);
    }
    if (ecc_zero_prev_rc != NULL) {
        p = ecc_zero_prev_rc(ptr, size ECC_ZERO_CB_ARGS);
    }
    else {
        p = realloc(ptr, size);
    }
    if (p == NULL) {
        /* The original block is unchanged and still live. */
        if (oldSz != 0) {
            ecc_zero_track(ptr, oldSz);
        }
    }
    else if (isNew && ecc_zero_watching) {
        /* Same as malloc. */
        XMEMSET(p, 0, size);
        ecc_zero_allocs++;
        ecc_zero_track(p, size);
    }
    else if (oldSz != 0) {
        /* A tracked block is fully initialized: zero any new tail. Blocks
         * allocated before watching may hold uninitialized bytes, so they
         * stay untracked. */
        if (size > oldSz) {
            XMEMSET((byte*)p + oldSz, 0, size - oldSz);
        }
        ecc_zero_track(p, size);
    }
    return p;
}

/* Returns 1 when XMALLOC()/XFREE() reach the hooks with the pointer
 * unchanged, 0 when both bypass them and -1 otherwise (a failure). */
static int ecc_zero_probe(void)
{
    void* probe;
    int ret;

    ecc_zero_probe_alloc = NULL;
    ecc_zero_probe_freed = 0;
    ecc_zero_probing = 1;
    probe = XMALLOC(8, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (probe == NULL) {
        ret = -1;
    }
    else {
        ret = (ecc_zero_probe_alloc == probe) ? 1 :
              (ecc_zero_probe_alloc == NULL) ? 0 : -1;
        XFREE(probe, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (ecc_zero_probe_freed != ret) {
            ret = -1;
        }
    }
    ecc_zero_probing = 0;
    return ret;
}

/* Makes a key on the curve and checks it, watching the frees.
 * expAlloc: the SP code is expected to allocate during the check. */
static int ecc_zero_check_curve(WC_RNG* rng, int curveId, int keySz,
    word32 bits, int hooked, int expAlloc)
{
    EXPECT_DECLS;
    ecc_key key;
    byte d[MAX_ECC_BYTES];
    word32 dSz = sizeof(d);

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(rng, keySz, &key, curveId), 0);
    ExpectIntEQ(wc_ecc_export_private_only(&key, d, &dSz), 0);
    ExpectIntEQ(dSz, keySz);
    if (EXPECT_SUCCESS()) {
        ecc_zero_set_scalar(d, dSz, bits);
    }

    ecc_zero_blkCnt = 0;
    ecc_zero_overflow = 0;
    ecc_zero_allocs = 0;
    ecc_zero_leaks = 0;
    ecc_zero_watching = 1;
    ExpectIntEQ(wc_ecc_check_key(&key), 0);
    ecc_zero_watching = 0;
    /* Blocks allocated during the check and still live are not scanned. */
    ecc_zero_blkCnt = 0;

    if (hooked == 1) {
        ExpectIntEQ(ecc_zero_overflow, 0);
        if (expAlloc) {
            ExpectIntGT(ecc_zero_allocs, 0);
        }
        ExpectIntEQ(ecc_zero_leaks, 0);
    }

    ForceZero(d, sizeof(d));
    wc_ecc_free(&key);
    return EXPECT_RESULT();
}
#endif /* TEST_ECC_CHECK_KEY_ZEROIZE */

int test_wc_ecc_check_key_zeroizes_priv(void)
{
    EXPECT_DECLS;
#if defined(TEST_ECC_CHECK_KEY_ZEROIZE) && defined(USE_WOLFSSL_MEMORY)
    WC_RNG rng;
    int hooked = 0;
    int saved;
    int installed = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    ecc_zero_prev_mc = NULL;
    ecc_zero_prev_fc = NULL;
    ecc_zero_prev_rc = NULL;
    ecc_zero_watching = 0;

    /* Save the current allocators before anything else can fail, so they are
     * only ever put back when they were read. */
    saved = (wolfSSL_GetAllocators(&ecc_zero_prev_mc, &ecc_zero_prev_fc,
        &ecc_zero_prev_rc) == 0);
    ExpectTrue(saved);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS()) {
        installed = (wolfSSL_SetAllocators(ecc_zero_malloc_cb,
            ecc_zero_free_cb, ecc_zero_realloc_cb) == 0);
        ExpectTrue(installed);
    }
    if (EXPECT_SUCCESS()) {
        hooked = ecc_zero_probe();
        ExpectIntGE(hooked, 0);
    }

#if !defined(WOLFSSL_SP_NO_256) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 256)
    /* The tiny P-256 code keeps all of its state on the stack. */
    #ifdef WOLFSSL_SP_TINY
    ExpectIntEQ(ecc_zero_check_curve(&rng, ECC_SECP256R1, 32, 256, hooked,
        0), TEST_SUCCESS);
    #else
    ExpectIntEQ(ecc_zero_check_curve(&rng, ECC_SECP256R1, 32, 256, hooked,
        1), TEST_SUCCESS);
    #endif
#endif
#if defined(WOLFSSL_SP_384) && \
    (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 384)
    /* The tiny P-384 code keeps all of its state on the stack. */
    #ifdef WOLFSSL_SP_TINY
    ExpectIntEQ(ecc_zero_check_curve(&rng, ECC_SECP384R1, 48, 384, hooked,
        0), TEST_SUCCESS);
    #else
    ExpectIntEQ(ecc_zero_check_curve(&rng, ECC_SECP384R1, 48, 384, hooked,
        1), TEST_SUCCESS);
    #endif
#endif
#if defined(WOLFSSL_SP_521) && \
    (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 521)
    ExpectIntEQ(ecc_zero_check_curve(&rng, ECC_SECP521R1, 66, 521, hooked, 1),
        TEST_SUCCESS);
#endif

    if (installed) {
        (void)wolfSSL_SetAllocators(ecc_zero_prev_mc, ecc_zero_prev_fc,
            ecc_zero_prev_rc);
    }
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
    if ((hooked == 0) && EXPECT_SUCCESS()) {
        return TEST_SKIPPED;
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_check_key_zeroizes_priv */

/*
 * Negative coverage for the public-key checks in wc_ecc_check_key. A point off
 * the curve must be rejected with IS_POINT_E, and a coordinate outside
 * [0, p-1] with ECC_OUT_OF_RANGE_E. Uses secp224r1, which is not single
 * precision accelerated, so the software validation path runs even in SP
 * builds that offload P-256.
 */
int test_wc_ecc_check_key_invalid_pubkey(void)
{
    EXPECT_DECLS;
    /* Older FIPS-certified modules ship a frozen source tree where these
     * imports and checks behave differently, so restrict to non-FIPS or
     * FIPS v7 and later, and skip the CAVP selftest build. */
#if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && \
    defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    !defined(NO_ECC_CHECK_PUBKEY_ORDER) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    (defined(HAVE_ECC224) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 224) && \
    !defined(WOLFSSL_VALIDATE_ECC_IMPORT) && !defined(WOLFSSL_SP_MATH) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(WOLFSSL_SILABS_SE_ACCEL) && !defined(WOLFSSL_SE050) && \
    !defined(WOLFSSL_STM32_PKA) && !defined(WOLFSSL_KCAPI_ECC)
    ecc_key key;
    const char* qx =
        "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21";
    const char* qy =
        "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34";
    /* Qy with its low bit flipped: still less than p, but not on the curve. */
    const char* qyOffCurve =
        "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e35";
    /* p, the SECP224R1 field prime, used as an out-of-range coordinate. */
    const char* pModulus =
        "ffffffffffffffffffffffffffffffff000000000000000000000001";

    /* Point not on the curve: rejected by the on-curve check. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, qyOffCurve, NULL, "SECP224R1"), 0);
    ExpectIntEQ(wc_ecc_check_key(&key), WC_NO_ERR_TRACE(IS_POINT_E));
    wc_ecc_free(&key);

    /* Qx == p: rejected by the coordinate-range check. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_raw(&key, pModulus, qy, NULL, "SECP224R1"), 0);
    ExpectIntEQ(wc_ecc_check_key(&key), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    wc_ecc_free(&key);

    /* Qy == p: rejected by the coordinate-range check. */
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, pModulus, NULL, "SECP224R1"), 0);
    ExpectIntEQ(wc_ecc_check_key(&key), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_check_key_invalid_pubkey */

/* A generator passes validation. A coordinate equal to the field prime
 * fits in the field width and must fail the field range check. */
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(WOLFSSL_HAVE_SP_ECC) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_NO_ECC_SW) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_SILABS_SE_ACCEL) && \
    !defined(WOLFSSL_SE050) && !defined(WOLFSSL_STM32_PKA) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(NO_ECC_CHECK_PUBKEY_ORDER)
#define TEST_ECC_SP_PUBKEY_RANGE
static int ecc_check_raw(int curveId, const char* x, const char* y)
{
    ecc_key key;
    int ret;

    ret = wc_ecc_init(&key);
    if (ret == 0) {
        ret = wc_ecc_import_raw_ex(&key, x, y, NULL, curveId);
        if (ret == 0)
            ret = wc_ecc_check_key(&key);
        wc_ecc_free(&key);
    }

    return ret;
}

#ifdef WOLFSSL_SP_INT_NEGATIVE
static int ecc_check_negative_point(const ecc_set_type* curve, int negateY)
{
    EXPECT_DECLS;
    ecc_key key;
    int ret = wc_ecc_init(&key);

    ExpectIntEQ(ret, 0);
    if (ret == 0) {
        ExpectIntEQ(wc_ecc_import_raw_ex(&key, curve->Gx, curve->Gy, NULL,
            curve->id), 0);
        if (EXPECT_SUCCESS()) {
            mp_int* coord = negateY ? key.pubkey.y : key.pubkey.x;
            mp_setneg(coord);
            ExpectIntEQ(wc_ecc_check_key(&key),
                WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
        }
        wc_ecc_free(&key);
    }
    return EXPECT_RESULT();
}
#endif
#endif

int test_wc_ecc_sp_pubkey_range(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECC_SP_PUBKEY_RANGE
    /* Each curve, with an optional valid point that has a coordinate needing
     * a second carry fold when converted to Montgomery form. */
    static const struct {
        int curveId;
        const char* carryX;
        const char* carryY;
    } curves[] = {
    #ifndef WOLFSSL_SP_NO_256
        { ECC_SECP256R1,
          "9cbcc8cac371c3e2deba7994e443d69d4b8d33fde8291f7e02bf2b0bc5560bd6",
          "00000000fffffffd00000002fffffffdffffffff00000001fffffffcffffffff" },
    #endif
    #ifdef WOLFSSL_SP_384
        { ECC_SECP384R1,
          "e16a97dbb9f5b373d99ef0a3dbc05e6dfccabd2a22de8005df42edc441c770f7"
          "02e1ba073cb7d08af6d7c3424423c25d",
          "94e4e74946f6c42760ae767069d05532e0346e0de92a0d2e6ed8cf73d983cf22"
          "e03b21616d64531b386f9280c4e0247a" },
    #endif
    #ifdef WOLFSSL_SP_521
        { ECC_SECP521R1, NULL, NULL },
    #endif
        { ECC_CURVE_INVALID, NULL, NULL }
    };
    int i;

    for (i = 0; EXPECT_SUCCESS() && curves[i].curveId != ECC_CURVE_INVALID;
            i++) {
        int curveId = curves[i].curveId;
        int idx = wc_ecc_get_curve_idx(curveId);
        const ecc_set_type* curve;

        if (idx < 0)
            continue;
        curve = wc_ecc_get_curve_params(idx);
        ExpectNotNull(curve);
        if (EXPECT_SUCCESS()) {
            ExpectIntEQ(ecc_check_raw(curveId, curve->Gx, curve->Gy), 0);
            if (curves[i].carryX != NULL) {
                ExpectIntEQ(ecc_check_raw(curveId, curves[i].carryX,
                    curves[i].carryY), 0);
            }
            ExpectIntEQ(ecc_check_raw(curveId, curve->prime, curve->Gy),
                WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
            ExpectIntEQ(ecc_check_raw(curveId, curve->Gx, curve->prime),
                WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
        #ifdef WOLFSSL_SP_INT_NEGATIVE
            EXPECT_TEST(ecc_check_negative_point(curve, 0));
            EXPECT_TEST(ecc_check_negative_point(curve, 1));
        #endif
        }
    }
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_sp_pubkey_range */

/*
 * Testing wc_ecc_get_generator()
 */
int test_wc_ecc_get_generator(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && defined(OPENSSL_EXTRA)
    ecc_point* pt = NULL;

    ExpectNotNull(pt = wc_ecc_new_point());

    ExpectIntEQ(wc_ecc_get_generator(pt, wc_ecc_get_curve_idx(ECC_SECP256R1)),
        MP_OKAY);

    /* Test bad args. */
    /* Returns Zero for bad arg. */
    ExpectIntNE(wc_ecc_get_generator(pt, -1), MP_OKAY);
    ExpectIntNE(wc_ecc_get_generator(NULL, wc_ecc_get_curve_idx(ECC_SECP256R1)),
        MP_OKAY);
    /* If we ever get to 1000 curves increase this number */
    ExpectIntNE(wc_ecc_get_generator(pt, 1000), MP_OKAY);
    ExpectIntNE(wc_ecc_get_generator(NULL, -1), MP_OKAY);

    wc_ecc_del_point(pt);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_get_generator */

/*
 * Testing wc_ecc_size()
 */
int test_wc_ecc_size(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG)
    WC_RNG      rng;
    ecc_key     key;
    int         ret;

    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, KEY14, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_ecc_size(&key), KEY14);
    /* Test bad args. */
    /* Returns Zero for bad arg. */
    ExpectIntEQ(wc_ecc_size(NULL), 0);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_size */

int test_wc_ecc_params(void)
{
    EXPECT_DECLS;
    /* FIPS/CAVP self-test modules do not have `wc_ecc_get_curve_params`.
        It was added after certifications */
#if defined(HAVE_ECC) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    const ecc_set_type* ecc_set = NULL;
#if !defined(NO_ECC256) && !defined(NO_ECC_SECP)
    /* Test for SECP256R1 curve */
    int curve_id = ECC_SECP256R1;
    int curve_idx = 0;

    ExpectIntNE(curve_idx = wc_ecc_get_curve_idx(curve_id), ECC_CURVE_INVALID);
    ExpectNotNull(ecc_set = wc_ecc_get_curve_params(curve_idx));
    ExpectIntEQ(ecc_set->id, curve_id);
#endif
    /* Test case when SECP256R1 is not enabled */
    /* Test that we get curve params for index 0 */
    ExpectNotNull(ecc_set = wc_ecc_get_curve_params(0));
#endif /* HAVE_ECC && !HAVE_FIPS && !HAVE_SELFTEST */
    return EXPECT_RESULT();
}

/*
 * Testing wc_ecc_sign_hash() and wc_ecc_verify_hash()
 */
int test_wc_ecc_signVerify_hash(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && !defined(NO_ASN) && \
    !defined(WC_NO_RNG)
    ecc_key key;
    WC_RNG  rng;
    int     ret;
#ifdef HAVE_ECC_VERIFY
    int     verify = 0;
#endif
    word32  siglen = ECC_BUFSIZE;
    byte    sig[ECC_BUFSIZE];
    byte    adjustedSig[ECC_BUFSIZE+1];
    byte    digest[] = TEST_STRING;
    word32  digestlen = (word32)TEST_STRING_SZ;

    /* Init stack var */
    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(sig, 0, siglen);
    XMEMSET(adjustedSig, 0, ECC_BUFSIZE+1);

    /* Init structs. */
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, KEY14, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_ecc_sign_hash(digest, digestlen, sig, &siglen, &rng, &key),
        0);

    /* Check bad args. */
    ExpectIntEQ(wc_ecc_sign_hash(NULL, digestlen, sig, &siglen, &rng, &key),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sign_hash(digest, digestlen, NULL, &siglen, &rng, &key),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sign_hash(digest, digestlen, sig, NULL, &rng, &key),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sign_hash(digest, digestlen, sig, &siglen, NULL, &key),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sign_hash(digest, digestlen, sig, &siglen, &rng, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GT(7,0)) && !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_sign_hash(digest, WC_MAX_DIGEST_SIZE+1, sig, &siglen,
        &rng, &key), WC_NO_ERR_TRACE(BAD_LENGTH_E));
#endif

#ifdef HAVE_ECC_VERIFY
    ExpectIntEQ(wc_ecc_verify_hash(sig, siglen, digest, digestlen, &verify,
        &key), 0);
    ExpectIntEQ(verify, 1);

    /* test check on length of signature passed in */
    XMEMCPY(adjustedSig, sig, siglen);
    adjustedSig[1] = adjustedSig[1] + 1; /* add 1 to length for extra byte */
#ifndef NO_STRICT_ECDSA_LEN
    ExpectIntNE(wc_ecc_verify_hash(adjustedSig, siglen+1, digest, digestlen,
        &verify, &key), 0);
#else
    /* if NO_STRICT_ECDSA_LEN is set then extra bytes after the signature
     * is allowed */
    ExpectIntEQ(wc_ecc_verify_hash(adjustedSig, siglen+1, digest, digestlen,
        &verify, &key), 0);
#endif

    /* Test bad args. */
    ExpectIntEQ(wc_ecc_verify_hash(NULL, siglen, digest, digestlen, &verify,
        &key), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_verify_hash(sig, siglen, NULL, digestlen, &verify, &key),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_verify_hash(sig, siglen, digest, digestlen, NULL, &key),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_verify_hash(sig, siglen, digest, digestlen, &verify,
        NULL), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
#if (!defined(HAVE_FIPS) || FIPS_VERSION_GT(7,0)) && !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_verify_hash(sig, siglen, digest, WC_MAX_DIGEST_SIZE+1,
        &verify, &key), WC_NO_ERR_TRACE(BAD_LENGTH_E));
#endif
#endif /* HAVE_ECC_VERIFY */

#if FIPS_VERSION3_GE(7,0,0) && \
    (defined(HAVE_ECC192) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 192)
    /* v7 refuses to sign on a curve below 224 bits.  Key generation there is
     * refused too, so import a P-192 key (d = 1, Q = G). */
    wc_ecc_free(&key);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_raw_ex(&key,
        "188DA80EB03090F67CBF20EB43A18800F4FF0AFD82FF1012",
        "07192B95FFC8DA78631011ED6B24CDD573F977A11E794811",
        "000000000000000000000000000000000000000000000001",
        ECC_SECP192R1), 0);
    siglen = ECC_BUFSIZE;
    ExpectIntEQ(wc_ecc_sign_hash(digest, digestlen, sig, &siglen, &rng, &key),
        WC_NO_ERR_TRACE(SIG_TYPE_E));
#endif

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /*  END test_wc_ecc_sign_hash */

/* Compare CRACEN and software with digests on either side of prime239v1's
 * 239-bit order, exercising both byte and bit truncation. */
int test_wc_ecc_cracen_hash_truncation(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_NRF54L_CRACEN) && defined(WOLFSSL_CRACEN_PK) && \
    defined(WOLFSSL_CRACEN_HOST_EMULATE) && defined(HAVE_ECC) && \
    defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    defined(HAVE_ECC_DHE) && !defined(WC_NO_RNG) && !defined(NO_ASN) && \
    (defined(HAVE_ECC239) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 239 && !defined(NO_ECC_SECP) && \
    !defined(WOLFSSL_SP_MATH) && defined(WOLFSSL_SHA224) && \
    !defined(NO_SHA256)
    static const word32 hashLens[] = {28, 30, 32};
    ecc_key key;
    WC_RNG  rng;
    byte    hash[32];
    byte    sig[ECC_BUFSIZE];
    word32  sigLen;
    int     verify;
    int     registered;
    int     i;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(hash, 0xa5, sizeof(hash));
    registered = wc_CryptoCb_IsDeviceRegistered(WOLFSSL_CRACEN_DEVID);
    if (!registered) {
        ExpectIntEQ(wc_CracenInit(), 0);
    }
    ExpectIntEQ(wc_CracenPkReady(), 1);
    ExpectIntEQ(wc_InitRng_ex(&rng, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_ecc_init_ex(&key, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 30, &key, ECC_PRIME239V1), 0);

    for (i = 0; i < (int)(sizeof(hashLens) / sizeof(hashLens[0])); i++) {
        key.devId = WOLFSSL_CRACEN_DEVID;
        sigLen = (word32)sizeof(sig);
        ExpectIntEQ(wc_ecc_sign_hash(hash, hashLens[i], sig, &sigLen, &rng,
            &key), 0);
        key.devId = INVALID_DEVID;
        verify = 0;
        ExpectIntEQ(wc_ecc_verify_hash(sig, sigLen, hash, hashLens[i],
            &verify, &key), 0);
        ExpectIntEQ(verify, 1);

        sigLen = (word32)sizeof(sig);
        ExpectIntEQ(wc_ecc_sign_hash(hash, hashLens[i], sig, &sigLen, &rng,
            &key), 0);
        key.devId = WOLFSSL_CRACEN_DEVID;
        verify = 0;
        ExpectIntEQ(wc_ecc_verify_hash(sig, sigLen, hash, hashLens[i],
            &verify, &key), 0);
        ExpectIntEQ(verify, 1);
    }

    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    if (!registered) {
        wc_CracenCleanup();
    }
#endif
    return EXPECT_RESULT();
}

/* Offloaded operations must erase the unblinded private scalar even when
 * they fail. Verifying with a private-only key also exercises public-key
 * recovery inside the CRACEN verifier. */
int test_wc_ecc_cracen_blind_k(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_NRF54L_CRACEN) && defined(WOLFSSL_CRACEN_PK) && \
    defined(WOLFSSL_CRACEN_HOST_EMULATE) && defined(WOLFSSL_ECC_BLIND_K) && \
    defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && \
    defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    defined(HAVE_ECC_CHECK_KEY) && !defined(WC_NO_RNG) && !defined(NO_ASN) && \
    !defined(NO_ECC256) && !defined(NO_ECC_SECP) && ECC_MIN_KEY_SZ <= 256 && \
    !defined(NO_SHA256) && !defined(WOLF_CRYPTO_CB_ONLY_ECC)
    ecc_key key;
    ecc_key peer;
    WC_RNG  rng;
    byte    hash[32];
    byte    sig[ECC_BUFSIZE];
    byte    secret[32];
    byte    peerSecret[32];
    word32  sigLen;
    word32  outLen;
    int     verify;
    int     registered;
    int     expected;
    int     i;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&peer, 0, sizeof(peer));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(hash, 0xa5, sizeof(hash));
    registered = wc_CryptoCb_IsDeviceRegistered(WOLFSSL_CRACEN_DEVID);
    if (!registered) {
        ExpectIntEQ(wc_CracenInit(), 0);
    }
    ExpectIntEQ(wc_CracenPkReady(), 1);
    ExpectIntEQ(wc_InitRng_ex(&rng, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_ecc_init_ex(&peer, NULL, INVALID_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 32, &peer, ECC_SECP256R1), 0);
    ExpectIntEQ(wc_ecc_set_rng(&peer, &rng), 0);

    for (i = 0; i < 2 && EXPECT_SUCCESS(); i++) {
        ExpectIntEQ(wc_ecc_init_ex(&key, NULL, INVALID_DEVID), 0);
        ExpectIntEQ(wc_ecc_make_key_ex(&rng, 32, &key, ECC_SECP256R1), 0);
        ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
        sigLen = (word32)sizeof(sig);
        ExpectIntEQ(wc_ecc_sign_hash(hash, sizeof(hash), sig, &sigLen,
            &rng, &key), 0);

        /* Keep a valid signature and public point to reach the private-key
         * checks with a zero scalar, without relying on import validation. */
        if (i == 1 && EXPECT_SUCCESS()) {
            mp_zero(ecc_get_k_raw(&key));
            mp_zero(key.kb);
        }
        expected = i == 0 ? 0 : WC_NO_ERR_TRACE(ECC_PRIV_KEY_E);
        key.devId = WOLFSSL_CRACEN_DEVID;

        outLen = (word32)sizeof(secret);
        ExpectIntEQ(wc_ecc_shared_secret(&key, &peer, secret, &outLen),
            expected);
        ExpectIntEQ(mp_iszero(key.ku), MP_YES);
        if (i == 0) {
            outLen = (word32)sizeof(peerSecret);
            ExpectIntEQ(wc_ecc_shared_secret(&peer, &key, peerSecret,
                &outLen), 0);
            ExpectBufEQ(secret, peerSecret, sizeof(secret));
        }

        outLen = (word32)sizeof(sig);
        ExpectIntEQ(wc_ecc_sign_hash(hash, sizeof(hash), sig, &outLen,
            &rng, &key), expected);
        ExpectIntEQ(mp_iszero(key.ku), MP_YES);
        /* On failure the signer leaves the valid signature untouched. */
        if (i == 0)
            sigLen = outLen;

        ExpectIntEQ(wc_ecc_check_key(&key), expected);
        ExpectIntEQ(mp_iszero(key.ku), MP_YES);

        key.type = ECC_PRIVATEKEY_ONLY;
        verify = 0;
        ExpectIntEQ(wc_ecc_verify_hash(sig, sigLen, hash, sizeof(hash),
            &verify, &key), expected);
        ExpectIntEQ(mp_iszero(key.ku), MP_YES);
        if (i == 0) {
            ExpectIntEQ(verify, 1);
        }

        ExpectIntEQ(wc_ecc_make_pub(&key, NULL), expected);
        ExpectIntEQ(mp_iszero(key.ku), MP_YES);

        if (i == 0) {
            /* A late signing error still has a nonzero private scalar. */
            outLen = 1;
            ExpectIntEQ(wc_ecc_sign_hash(hash, sizeof(hash), sig, &outLen,
                &rng, &key), WC_NO_ERR_TRACE(BUFFER_E));
            ExpectIntEQ(mp_iszero(key.ku), MP_YES);

            /* A valid public point belonging to another private key fails
             * only after the callback reads this key's private scalar. */
            ExpectIntEQ(mp_copy(peer.pubkey.x, key.pubkey.x), MP_OKAY);
            ExpectIntEQ(mp_copy(peer.pubkey.y, key.pubkey.y), MP_OKAY);
            ExpectIntEQ(wc_ecc_check_key(&key),
                WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
            ExpectIntEQ(mp_iszero(key.ku), MP_YES);
        }
        wc_ecc_free(&key);
    }

    wc_ecc_free(&peer);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    if (!registered) {
        wc_CracenCleanup();
    }
#endif
    return EXPECT_RESULT();
}

/* Testing deterministic signing with a digest length that does not match the
 * hash type. */
int test_wc_ecc_deterministic_hash_type(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && !defined(WC_NO_RNG) && \
    (defined(WOLFSSL_ECDSA_DETERMINISTIC_K) || \
     defined(WOLFSSL_ECDSA_DETERMINISTIC_K_VARIANT)) && \
    !defined(NO_ECC256) && !defined(NO_SHA256) && defined(WOLFSSL_SHA384) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(PLUTON_CRYPTO_ECC) && \
    !defined(WOLFSSL_SILABS_SE_ACCEL) && !defined(WOLFSSL_KCAPI_ECC) && \
    !defined(WOLFSSL_SE050) && !defined(WOLFSSL_STM32_PKA)
    ecc_key key;
    WC_RNG  rng;
    byte    digest[WC_SHA384_DIGEST_SIZE];
    byte    sig[ECC_BUFSIZE];
    word32  sigLen;

    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(digest, 0x5c, sizeof(digest));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &key), 0);

    /* SHA-256 hash type with a SHA-256 sized digest. */
    ExpectIntEQ(wc_ecc_set_deterministic_ex(&key, 1, WC_HASH_TYPE_SHA256), 0);
    sigLen = (word32)sizeof(sig);
    ExpectIntEQ(wc_ecc_sign_hash(digest, WC_SHA256_DIGEST_SIZE, sig, &sigLen,
        &rng, &key), 0);

    /* SHA-256 hash type with a SHA-384 sized digest. */
    sigLen = (word32)sizeof(sig);
    ExpectIntEQ(wc_ecc_sign_hash(digest, WC_SHA384_DIGEST_SIZE, sig, &sigLen,
        &rng, &key), WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));

    /* SHA-384 hash type with a SHA-256 sized digest. */
    ExpectIntEQ(wc_ecc_set_deterministic_ex(&key, 1, WC_HASH_TYPE_SHA384), 0);
    sigLen = (word32)sizeof(sig);
    ExpectIntEQ(wc_ecc_sign_hash(digest, WC_SHA256_DIGEST_SIZE, sig, &sigLen,
        &rng, &key), WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_ecc_shared_secret()
 */
int test_wc_ecc_shared_secret(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && !defined(WC_NO_RNG)
    ecc_key     key;
    ecc_key     pubKey;
    WC_RNG      rng;
#if defined(NO_ECC256)
    int         ret;
#endif
    byte        out[KEY32];
    int         keySz = sizeof(out);
    word32      outlen = (word32)sizeof(out);

#if defined(HAVE_ECC) && !defined(NO_ECC256)
    const char* qx =
        "bb33ac4c27504ac64aa504c33cde9f36db722dce94ea2bfacb2009392c16e861";
    const char* qy =
        "02e9af4dd302939a315b9792217ff0cf18da9111023486e82058330b803489d8";
    const char* d  =
        "45b66902739c6c85a1385b72e8e8c7acc4038d533504fa6c28dc348de1a8098c";
    const char* curveName = "SECP256R1";
    const byte expected_shared_secret[] =
        {
            0x65, 0xc0, 0xd4, 0x61, 0x17, 0xe6, 0x09, 0x75,
            0xf0, 0x12, 0xa0, 0x4d, 0x0b, 0x41, 0x30, 0x7a,
            0x51, 0xf0, 0xb3, 0xaf, 0x23, 0x8f, 0x0f, 0xdf,
            0xf1, 0xff, 0x23, 0x64, 0x28, 0xca, 0xf8, 0x06
        };
#endif

    PRIVATE_KEY_UNLOCK();

    /* Initialize variables. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&pubKey, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(out, 0, keySz);

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

#if !defined(NO_ECC256)
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, qy, d, curveName), 0);
    ExpectIntEQ(wc_ecc_import_raw(&pubKey, qx, qy, NULL, curveName), 0);
#else
    ret = wc_ecc_make_key(&rng, keySz, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
    ret = wc_ecc_make_key(&rng, keySz, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
#endif

#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
#endif

    ExpectIntEQ(wc_ecc_shared_secret(&key, &pubKey, out, &outlen), 0);

#if !defined(NO_ECC256)
    ExpectIntEQ(XMEMCMP(out, expected_shared_secret, outlen), 0);
#endif

    /* Test bad args. */
    ExpectIntEQ(wc_ecc_shared_secret(NULL, &pubKey, out, &outlen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_shared_secret(&key, NULL, out, &outlen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_shared_secret(&key, &pubKey, NULL, &outlen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_shared_secret(&key, &pubKey, out, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    /* Invalid length */
    outlen = 1;
    ExpectIntEQ(wc_ecc_shared_secret(&key, &pubKey, out, &outlen),
        WC_NO_ERR_TRACE(BUFFER_E));

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&pubKey);
    wc_ecc_free(&key);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif

    PRIVATE_KEY_LOCK();
#endif
    return EXPECT_RESULT();
} /* END tests_wc_ecc_shared_secret */

/* Custom curves have a common id, so ECDH must also compare their domain
 * parameters before using the peer point. */
int test_wc_ecc_shared_secret_custom_curve_match(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && \
    defined(WOLFSSL_CUSTOM_CURVES) && defined(HAVE_ECC_KEY_IMPORT) && \
    !defined(WC_NO_RNG) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    static const ecc_set_type curve = {
        1, ECC_CURVE_CUSTOM, "toy-E17", "11", "02", "02", "13", "05",
        "01",
    #ifndef WOLFSSL_ECC_CURVE_STATIC
        NULL, 0,
    #else
        {0}, 0,
    #endif
        0, 1
    };
    static const ecc_set_type sameCurve = {
        1, ECC_CURVE_CUSTOM, "toy-E17-copy", "11", "02", "02", "13", "05",
        "01",
    #ifndef WOLFSSL_ECC_CURVE_STATIC
        NULL, 0,
    #else
        {0}, 0,
    #endif
        0, 1
    };
    static const ecc_set_type otherCurve = {
        1, ECC_CURVE_CUSTOM, "toy-E17-alt", "11", "02", "00", "05", "08",
        "01",
    #ifndef WOLFSSL_ECC_CURVE_STATIC
        NULL, 0,
    #else
        {0}, 0,
    #endif
        0, 4
    };
    static const byte d[] = {13};
    static const byte privatePub[] = {0x04, 16, 4};
    static const byte sameCurvePub[] = {0x04, 5, 1};
    static const byte otherCurvePub[] = {0x04, 8, 1};
    ecc_key privateKey;
    ecc_key sameCurveKey;
    ecc_key offCurveKey;
    ecc_key otherCurveKey;
    WC_RNG rng;
    byte out[1];
    word32 outLen;

    XMEMSET(&privateKey, 0, sizeof(privateKey));
    XMEMSET(&sameCurveKey, 0, sizeof(sameCurveKey));
    XMEMSET(&offCurveKey, 0, sizeof(offCurveKey));
    XMEMSET(&otherCurveKey, 0, sizeof(otherCurveKey));
    XMEMSET(&rng, 0, sizeof(rng));

    PRIVATE_KEY_UNLOCK();
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&privateKey), 0);
    ExpectIntEQ(wc_ecc_init(&sameCurveKey), 0);
    ExpectIntEQ(wc_ecc_init(&offCurveKey), 0);
    ExpectIntEQ(wc_ecc_init(&otherCurveKey), 0);
    ExpectIntEQ(wc_ecc_set_custom_curve(&privateKey, &curve), 0);
    ExpectIntEQ(wc_ecc_set_rng(&privateKey, &rng), 0);
    ExpectIntEQ(wc_ecc_import_private_key_ex(d, sizeof(d), privatePub,
        sizeof(privatePub), &privateKey, ECC_CURVE_CUSTOM), 0);

    /* Use a separate object so every stored parameter is compared. */
    ExpectIntEQ(wc_ecc_set_custom_curve(&sameCurveKey, &sameCurve), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(sameCurvePub, sizeof(sameCurvePub),
        &sameCurveKey, ECC_CURVE_CUSTOM), 0);
    outLen = sizeof(out);
    ExpectIntEQ(wc_ecc_shared_secret(&privateKey, &sameCurveKey, out,
        &outLen), 0);

    /* (8, 1) is not on y^2 = x^3 + 2x + 2 over F_17. */
    ExpectIntEQ(wc_ecc_set_custom_curve(&offCurveKey, &curve), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(otherCurvePub, sizeof(otherCurvePub),
        &offCurveKey, ECC_CURVE_CUSTOM), WC_NO_ERR_TRACE(IS_POINT_E));

    ExpectIntEQ(wc_ecc_set_custom_curve(&otherCurveKey, &otherCurve), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(otherCurvePub, sizeof(otherCurvePub),
        &otherCurveKey, ECC_CURVE_CUSTOM), 0);
    outLen = sizeof(out);
    ExpectIntEQ(wc_ecc_shared_secret(&privateKey, &otherCurveKey, out,
        &outLen), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    wc_ecc_free(&otherCurveKey);
    wc_ecc_free(&offCurveKey);
    wc_ecc_free(&sameCurveKey);
    wc_ecc_free(&privateKey);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    PRIVATE_KEY_LOCK();
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && !defined(WC_NO_RNG) && \
    defined(HAVE_ECC_KEY_IMPORT) && defined(HAVE_ECC_KEY_EXPORT) && \
    !defined(WOLFSSL_SP_MATH) && !defined(WOLFSSL_VALIDATE_ECC_IMPORT) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(NO_ECC_MAKE_PUB)
#define TEST_ECC_ORDER_WIDER_THAN_FIELD
/* Load a private key from raw bytes or DER and check its ECDH result with
 * peer is expected. */
static int test_ecc_order_key_ecdh(const byte* priv, word32 privSz,
    const byte* der, word32 derSz, ecc_key* peer, int curveId, WC_RNG* rng,
    const byte* expected, word32 expectedSz)
{
    EXPECT_DECLS;
    ecc_key key;
    byte    secret[MAX_ECC_ORDER_BYTES];
    word32  secretSz = (word32)sizeof(secret);
    word32  idx = 0;

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    if (der == NULL) {
        ExpectIntEQ(wc_ecc_import_private_key_ex(priv, privSz, NULL, 0, &key,
            curveId), 0);
    }
#if !defined(NO_ASN) && !defined(NO_ASN_CRYPT)
    else {
        ExpectIntEQ(wc_EccPrivateKeyDecode(der, &idx, &key, derSz), 0);
    }
#else
    (void)derSz;
    (void)idx;
#endif
#ifdef ECC_TIMING_RESISTANT
    ExpectIntEQ(wc_ecc_set_rng(&key, rng), 0);
#else
    (void)rng;
#endif
    ExpectIntEQ(wc_ecc_shared_secret(&key, peer, secret, &secretSz), 0);
    ExpectIntEQ(secretSz, expectedSz);
    ExpectBufEQ(secret, expected, expectedSz);
    wc_ecc_free(&key);

    return EXPECT_RESULT();
}
#endif

/*
 * Testing the private key n - 1 on curves whose order has one bit more than
 * the field. [n - 1]G is -G, so its x-ordinate is Gx.
 */
int test_wc_ecc_order_wider_than_field(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECC_ORDER_WIDER_THAN_FIELD
    static const int curves[] = {
        ECC_SECP160R1, ECC_SECP160R2, ECC_SECP160K1, ECC_SECP224K1
    };
    const ecc_set_type* dp = NULL;
    ecc_key key;
    ecc_key peer;
    WC_RNG  rng;
    char    d[2 * MAX_ECC_ORDER_BYTES + 1];
    byte    secret[MAX_ECC_ORDER_BYTES];
    byte    gx[MAX_ECC_ORDER_BYTES];
    byte    gy[MAX_ECC_ORDER_BYTES];
    byte    x[MAX_ECC_ORDER_BYTES];
    byte    y[MAX_ECC_ORDER_BYTES];
    byte    priv[MAX_ECC_ORDER_BYTES];
#if !defined(NO_ASN) && !defined(NO_ASN_CRYPT)
    byte    der[ECC_BUFSIZE];
    int     derSz = 0;
#endif
    word32  privSz;
    word32  secretSz;
    word32  gxSz;
    word32  gySz;
    word32  xSz;
    word32  ySz;
    size_t  len = 0;
    int     i;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i < (int)(sizeof(curves) / sizeof(curves[0])); i++) {
        if (wc_ecc_get_curve_idx(curves[i]) < 0) {
            continue;
        }
        ExpectNotNull(dp = wc_ecc_get_curve_params(
            wc_ecc_get_curve_idx(curves[i])));
        if (dp == NULL) {
            break;
        }
        /* The order is prime, so n - 1 only changes the last hex digit. */
        if (dp != NULL) {
            len = XSTRLEN(dp->order);
        }
        ExpectIntGT(len, 0);
        ExpectIntLT(len, sizeof(d));
        if (EXPECT_SUCCESS()) {
            XMEMCPY(d, dp->order, len + 1);
            d[len - 1]--;
        }

        XMEMSET(&key, 0, sizeof(key));
        XMEMSET(&peer, 0, sizeof(peer));
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_ecc_init(&peer), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&peer, dp->Gx, dp->Gy, NULL,
            curves[i]), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&key, dp->Gx, dp->Gy, d, curves[i]),
            0);
    #ifdef ECC_TIMING_RESISTANT
        ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
    #endif
        gxSz = (word32)sizeof(gx);
        gySz = (word32)sizeof(gy);
        ExpectIntEQ(wc_ecc_export_public_raw(&peer, gx, &gxSz, gy, &gySz), 0);

        secretSz = (word32)sizeof(secret);
        ExpectIntEQ(wc_ecc_shared_secret(&key, &peer, secret, &secretSz), 0);
        ExpectIntEQ(secretSz, gxSz);
        ExpectBufEQ(secret, gx, gxSz);

        /* The public key made from n - 1 is -G: same x, other y. */
        ExpectIntEQ(wc_ecc_make_pub(&key, NULL), 0);
        xSz = (word32)sizeof(x);
        ySz = (word32)sizeof(y);
        ExpectIntEQ(wc_ecc_export_public_raw(&key, x, &xSz, y, &ySz), 0);
        ExpectIntEQ(xSz, gxSz);
        ExpectBufEQ(x, gx, gxSz);
        ExpectIntEQ(ySz, gySz);
        ExpectBufNE(y, gy, gySz);

        /* The raw export stays at the prime size, which n - 1 exceeds. */
        privSz = (word32)sizeof(priv);
        ExpectIntEQ(wc_ecc_export_private_only(&key, priv, &privSz),
            WC_NO_ERR_TRACE(BUFFER_E));

    #if !defined(NO_ASN) && !defined(NO_ASN_CRYPT)
        /* DER holds the private key at the size of the order. */
        ExpectIntGT(derSz = wc_EccKeyToDer(&key, der, (word32)sizeof(der)), 0);
        ExpectIntEQ(wc_EccKeyDerSize(&key, 1), derSz);
        ExpectIntEQ(test_ecc_order_key_ecdh(NULL, 0, der, (word32)derSz,
            &peer, curves[i], &rng, gx, gxSz), TEST_SUCCESS);
        ExpectIntGT(derSz = wc_EccPrivateKeyToDer(&key, der,
            (word32)sizeof(der)), 0);
        ExpectIntEQ(wc_EccKeyDerSize(&key, 0), derSz);
        ExpectIntEQ(der[5], ASN_OCTET_STRING);
        ExpectIntEQ(der[6], gxSz + 1);
        ExpectIntEQ(test_ecc_order_key_ecdh(NULL, 0, der, (word32)derSz,
            &peer, curves[i], &rng, gx, gxSz), TEST_SUCCESS);
        /* Without a curve id the order size still selects the curve. */
        if ((curves[i] == ECC_SECP160R1) || (curves[i] == ECC_SECP224K1)) {
            ExpectIntEQ(test_ecc_order_key_ecdh(der + 7, gxSz + 1, NULL, 0,
                &peer, ECC_CURVE_DEF, &rng, gx, gxSz), TEST_SUCCESS);
        }
        ExpectIntLT(wc_EccPrivateKeyToDer(&key, der, (word32)derSz - 1), 0);
    #endif

        /* A small key exports raw at the prime size, which
         * wc_ecc_import_unsigned() reads, and in DER at the order size. */
        wc_ecc_free(&key);
        XMEMSET(&key, 0, sizeof(key));
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&key, dp->Gx, dp->Gy, "01",
            curves[i]), 0);
        privSz = (word32)sizeof(priv);
        ExpectIntEQ(wc_ecc_export_private_only(&key, priv, &privSz), 0);
        ExpectIntEQ(privSz, gxSz);
        ExpectIntEQ(priv[privSz - 1], 1);
        ExpectIntEQ(test_ecc_order_key_ecdh(priv, privSz, NULL, 0, &peer,
            curves[i], &rng, gx, gxSz), TEST_SUCCESS);
        xSz = (word32)sizeof(x);
        ySz = (word32)sizeof(y);
        privSz = (word32)sizeof(priv);
        ExpectIntEQ(wc_ecc_export_private_raw(&key, x, &xSz, y, &ySz, priv,
            &privSz), 0);
        ExpectIntEQ(privSz, gxSz);
        ExpectIntEQ(priv[privSz - 1], 1);
    #if !defined(NO_ASN) && !defined(NO_ASN_CRYPT)
        ExpectIntGT(wc_EccPrivateKeyToDer(&key, der, (word32)sizeof(der)), 0);
        ExpectIntEQ(der[6], gxSz + 1);
        ExpectIntEQ(der[7], 0);
    #endif

        wc_ecc_free(&peer);
        wc_ecc_free(&key);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_order_wider_than_field */

/* ECC_INF_E rejection is not present in the frozen ecc.c of older
 * FIPS-certified modules, so restrict to non-FIPS or FIPS v7 and later, and
 * skip the CAVP selftest build. The hardware ports listed here either do not
 * compile wc_ecc_shared_secret_gen_sync at all or offload agreement to a
 * secure element, so the software rejection never runs. */
#if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && \
    defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(WOLFSSL_SILABS_SE_ACCEL) && !defined(WOLFSSL_SE050) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLF_CRYPTO_CB_ONLY_ECC)
#define TEST_ECC_SHARED_SECRET_AT_INFINITY

/* Agree with a private scalar equal to the curve order n. Every point on these
 * curves has order n, so n times the peer point is the identity for any peer
 * point, and wc_ecc_shared_secret() must fail instead of handing back an
 * all-zero secret. */
static int ecc_shared_secret_inf_case(const char* qx, const char* qy,
    const char* order, const char* curveName)
{
    EXPECT_DECLS;
    ecc_key key;
    ecc_key pubKey;
    WC_RNG  rng;
#if defined(WOLFSSL_PUBLIC_MP) && !defined(WOLFSSL_ECC_BLIND_K)
    byte    out[MAX_ECC_BYTES];
    word32  outlen = (word32)sizeof(out);
#endif

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&pubKey, 0, sizeof(pubKey));
    XMEMSET(&rng, 0, sizeof(rng));

    PRIVATE_KEY_UNLOCK();

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* A scalar equal to the order is out of range - the import must reject
     * it. */
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, qy, order, curveName),
        WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));

#if defined(WOLFSSL_PUBLIC_MP) && !defined(WOLFSSL_ECC_BLIND_K)
    /* Plant the order past the import check so the identity check inside
     * wc_ecc_shared_secret() stays covered. Needs direct mp access because
     * the import above now rejects the only input that reaches it, and a
     * stable k, so it is skipped where the scalar is kept blinded. The
     * all-public-mp CI entry exists to keep this arm compiled in. */
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, qy, NULL, curveName), 0);
    ExpectIntEQ(mp_read_radix(wc_ecc_key_get_priv(&key), order,
        MP_RADIX_HEX), 0);
    if (EXPECT_SUCCESS()) {
        key.type = ECC_PRIVATEKEY;
    }
    ExpectIntEQ(wc_ecc_import_raw(&pubKey, qx, qy, NULL, curveName), 0);
#endif

#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
#endif

#if defined(WOLFSSL_PUBLIC_MP) && !defined(WOLFSSL_ECC_BLIND_K)
    ExpectIntEQ(wc_ecc_shared_secret(&key, &pubKey, out, &outlen),
        WC_NO_ERR_TRACE(ECC_INF_E));
#ifdef WC_ECC_NONBLOCK
    /* The non-blocking generators must reject the identity too. */
    {
        ecc_nb_ctx_t nbCtx;
        int ret;

        XMEMSET(&nbCtx, 0, sizeof(nbCtx));
        outlen = (word32)sizeof(out);
        ExpectIntEQ(wc_ecc_set_nonblock(&key, &nbCtx), 0);
        do {
            ret = wc_ecc_shared_secret(&key, &pubKey, out, &outlen);
        } while (ret == WC_NO_ERR_TRACE(FP_WOULDBLOCK));
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(ECC_INF_E));
    }
#endif
#endif

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&pubKey);
    wc_ecc_free(&key);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
    PRIVATE_KEY_LOCK();

    return EXPECT_RESULT();
}
#endif

/*
 * A shared secret that computes to the point at infinity must be rejected
 * (SP 800-56Ar3 5.7.1.2), not returned as an all-zero secret. Both math
 * backends are covered because they detect the identity differently: the
 * software path checks the mapped point in wc_ecc_shared_secret(), while each
 * single precision generator makes its own check.
 */
int test_wc_ecc_shared_secret_at_infinity(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECC_SHARED_SECRET_AT_INFINITY
#if (defined(HAVE_ECC224) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 224) && !defined(WOLFSSL_SP_MATH) && \
    !(FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
      !defined(FIPS_NO_WRAPPERS))
    /* secp224r1 is not single precision accelerated, so this drives the
     * software ECDH path even in SP builds that offload P-256.  The v7
     * module refuses ECDH on P-224 (outside its KAS-ECC-SSC curve set), so
     * there the P-256 case below carries the identity check. */
    ExpectIntEQ(ecc_shared_secret_inf_case(
        "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
        "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
        "ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
        "SECP224R1"), 1);
#endif
#if (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 256) && \
    (!defined(WOLFSSL_SP_MATH) || \
     (defined(WOLFSSL_HAVE_SP_ECC) && !defined(WOLFSSL_SP_NO_256)))
    /* secp256r1 covers the single precision path in --enable-sp builds, the
     * common TLS configuration. Uses the curve generator as the peer point. */
    ExpectIntEQ(ecc_shared_secret_inf_case(
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        "SECP256R1"), 1);
#endif
#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 384) && \
    (!defined(WOLFSSL_SP_MATH) || \
     (defined(WOLFSSL_HAVE_SP_ECC) && defined(WOLFSSL_SP_384)))
    ExpectIntEQ(ecc_shared_secret_inf_case(
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e08254"
        "2a385502f25dbf55296c3a545e3872760ab7",
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0"
        "b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f437"
        "2ddf581a0db248b0a77aecec196accc52973",
        "SECP384R1"), 1);
#endif
#if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 521) && \
    (!defined(WOLFSSL_SP_MATH) || \
     (defined(WOLFSSL_HAVE_SP_ECC) && defined(WOLFSSL_SP_521)))
    ExpectIntEQ(ecc_shared_secret_inf_case(
        "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af60"
        "6b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e"
        "7e31c2e5bd66",
        "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17"
        "273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be"
        "94769fd16650",
        "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
        "fffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6f"
        "b71e91386409",
        "SECP521R1"), 1);
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_shared_secret_at_infinity */

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(WOLFSSL_SILABS_SE_ACCEL) && !defined(WOLFSSL_SE050) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLF_CRYPTO_CB_ONLY_ECC)
#define TEST_ECC_SHARED_SECRET_X_ZERO

/* Agree on a shared point whose x-coordinate is 0. The point is finite, so
 * wc_ecc_shared_secret() must succeed and return an all-zero secret, not
 * mistake it for the point at infinity. */
static int ecc_shared_secret_x_zero_case(const char* qx, const char* qy,
    const char* d, const char* curveName, word32 fieldSz)
{
    EXPECT_DECLS;
    ecc_key key;
    ecc_key pubKey;
    WC_RNG  rng;
    byte    out[MAX_ECC_BYTES];
    byte    zero[MAX_ECC_BYTES];
    byte    priv[MAX_ECC_BYTES];
    word32  privSz;
    word32  outlen = (word32)sizeof(out);

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&pubKey, 0, sizeof(pubKey));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(out, 0xff, sizeof(out));
    XMEMSET(zero, 0, sizeof(zero));

    PRIVATE_KEY_UNLOCK();

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    /* Import only the private scalar: the vectors give no matching public
     * key, and the peer point belongs to pubKey. */
    privSz = ecc_curve_param_to_bin(d, priv);
    ExpectIntEQ(wc_ecc_import_private_key_ex(priv, privSz, NULL, 0, &key,
        wc_ecc_get_curve_id_from_name(curveName)), 0);
    ExpectIntEQ(wc_ecc_import_raw(&pubKey, qx, qy, NULL, curveName), 0);
    ExpectIntEQ(wc_ecc_check_key(&pubKey), 0);
#if defined(ECC_TIMING_RESISTANT)
    ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
#endif

    ExpectIntEQ(wc_ecc_shared_secret(&key, &pubKey, out, &outlen), 0);
    ExpectIntEQ(outlen, fieldSz);
    ExpectBufEQ(out, zero, fieldSz);

#ifdef WC_ECC_NONBLOCK
    /* The non-blocking generators must tell x = 0 from the identity too. */
    {
        ecc_nb_ctx_t nbCtx;
        int ret;

        XMEMSET(&nbCtx, 0, sizeof(nbCtx));
        XMEMSET(out, 0xff, sizeof(out));
        outlen = (word32)sizeof(out);
        ExpectIntEQ(wc_ecc_set_nonblock(&key, &nbCtx), 0);
        do {
            ret = wc_ecc_shared_secret(&key, &pubKey, out, &outlen);
        } while (ret == WC_NO_ERR_TRACE(FP_WOULDBLOCK));
        ExpectIntEQ(ret, 0);
        ExpectIntEQ(outlen, fieldSz);
        ExpectBufEQ(out, zero, fieldSz);
    }
#endif

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&pubKey);
    wc_ecc_free(&key);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
    PRIVATE_KEY_LOCK();

    return EXPECT_RESULT();
}
#endif

/*
 * A shared point with x = 0 is finite on P-256, P-384 and P-521. The single
 * precision implementations encode it the same way as the point at infinity
 * (all-zero x), so it must not be rejected with ECC_INF_E. Vectors are
 * Wycheproof ecdh_secp*r1_test.json tcId 3, "shared secret has x-coordinate
 * that satisfies x**2 = 0".
 */
int test_wc_ecc_shared_secret_x_zero(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECC_SHARED_SECRET_X_ZERO
#if (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 256) && \
    (!defined(WOLFSSL_SP_MATH) || \
     (defined(WOLFSSL_HAVE_SP_ECC) && !defined(WOLFSSL_SP_NO_256)))
    ExpectIntEQ(ecc_shared_secret_x_zero_case(
        "58fd4168a87795603e2b04390285bdca6e57de6027fe211dd9d25e2212d29e62",
        "080d36bd224d7405509295eed02a17150e03b314f96da37445b0d1d29377d12c",
        "0a0d622a47e48f6bc1038ace438c6f528aa00ad2bd1da5f13ee46bf5f633d71a",
        "SECP256R1", 32), 1);
#endif
#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 384) && \
    (!defined(WOLFSSL_SP_MATH) || \
     (defined(WOLFSSL_HAVE_SP_ECC) && defined(WOLFSSL_SP_384)))
    ExpectIntEQ(ecc_shared_secret_x_zero_case(
        "490e96d17f4c6ceccd45def408cea33e9704a5f1b01a3de2"
        "eaaa3409fd160d78d395d6b3b003d71fd1f590fad95bf1c9",
        "d8665efc2070d059aa847125c2f707435955535c7c5df6d6"
        "c079ec806dce6b6849d337140db7ca50616f9456de1323c4",
        "a2b6442a37f8a3759d2cb91df5eca75b14f5a6766da8035c"
        "c1943b15a8e4ebb6025f373be334080f22ab821a3535a6a7",
        "SECP384R1", 48), 1);
#endif
#if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 521) && \
    (!defined(WOLFSSL_SP_MATH) || \
     (defined(WOLFSSL_HAVE_SP_ECC) && defined(WOLFSSL_SP_521)))
    ExpectIntEQ(ecc_shared_secret_x_zero_case(
        "014c643329691ba27459a40dfe7c4ce17b3ea14d0cd7aa47b01f1315404d"
        "b51436fbbfe6de0842e0f7e1265f6ff3aca28750677d3370b2fb2a6ef497"
        "356f4b958112",
        "01051b14178639a09a41465c72d3743436ee1c191ff7388a40140b34d531"
        "7de5911ea03cdbb0329fdeb446695a3b92d437271a9f3c318b02dec4d473"
        "908158140e97",
        "00a2b6442a37f8a3759d2cb91df5eca75af6b89e27baf2f6cbf971dee505"
        "8ffa9d8dac805c7bc72f3718489d6a9cb2787af8c93a17ddeb1a19211ab2"
        "3604d47b7646",
        "SECP521R1", 66), 1);
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_shared_secret_x_zero */

#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(WC_NO_RNG) && \
    (defined(HAVE_ECC112) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 112) && defined(HAVE_ECC_SECPR2) && \
    defined(HAVE_ECC_KOBLITZ) && !defined(WOLFSSL_SP_MATH) && \
    !defined(WOLFSSL_VALIDATE_ECC_IMPORT) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !(FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
      !defined(FIPS_NO_WRAPPERS)) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(WOLFSSL_SILABS_SE_ACCEL) && !defined(WOLFSSL_SE050) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLFSSL_STM32_PKA) && \
    !defined(FREESCALE_LTC_ECC) && !defined(WOLF_CRYPTO_CB_ONLY_ECC)
#define TEST_ECC_SHARED_SECRET_COFACTOR_CURVE

/* Agree with a secp112r2 peer point of order 2n, outside the order-n
 * subgroup. Repeated so an FP_ECC build also runs its fixed point comb. */
static int ecc_shared_secret_112r2_case(const char* d, int cofactor,
    const char* expX)
{
    EXPECT_DECLS;
    ecc_key key;
    ecc_key pubKey;
    WC_RNG  rng;
    byte    out[MAX_ECC_BYTES];
    byte    exp[MAX_ECC_BYTES];
    byte    priv[MAX_ECC_BYTES];
    word32  privSz;
    word32  expSz;
    word32  outlen;
    int     i;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&pubKey, 0, sizeof(pubKey));
    XMEMSET(&rng, 0, sizeof(rng));

    PRIVATE_KEY_UNLOCK();

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);

    privSz = ecc_curve_param_to_bin(d, priv);
    expSz = ecc_curve_param_to_bin(expX, exp);
    ExpectIntEQ(wc_ecc_import_private_key_ex(priv, privSz, NULL, 0, &key,
        ECC_SECP112R2), 0);
    ExpectIntEQ(wc_ecc_import_raw_ex(&pubKey,
        "35bfc9e9c616612e7696a6cecc1b", "2b59a67caf6434414190f266a3d6",
        NULL, ECC_SECP112R2), 0);
    ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
    if (cofactor) {
        ExpectIntEQ(wc_ecc_set_flags(&key, WC_ECC_FLAG_COFACTOR), 0);
    }

    for (i = 0; (i < 3) && EXPECT_SUCCESS(); i++) {
        XMEMSET(out, 0, sizeof(out));
        outlen = (word32)sizeof(out);
        ExpectIntEQ(wc_ecc_shared_secret(&key, &pubKey, out, &outlen), 0);
        ExpectIntEQ(outlen, expSz);
        ExpectBufEQ(out, exp, expSz);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&pubKey);
    wc_ecc_free(&key);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
    PRIVATE_KEY_LOCK();

    return EXPECT_RESULT();
}
#endif

/* ECDH on secp112r2 (cofactor 4) with a peer point outside the order-n
 * subgroup. Expected values are x(d * Q), or x(4 * d * Q) for cofactor ECDH. */
int test_wc_ecc_shared_secret_cofactor_curve(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECC_SHARED_SECRET_COFACTOR_CURVE
    /* d = n - 1: [n - 1]Q is not -Q when [n]Q is not infinity. */
    ExpectIntEQ(ecc_shared_secret_112r2_case("36df0aafd8b8d7597ca10520d04a",
        0, "273a3dcc425ce6c8303013a2e675"), TEST_SUCCESS);
#ifdef HAVE_ECC_CDH
    /* Cofactor ECDH, d = n - 2: 4 * d is longer than the order. */
    ExpectIntEQ(ecc_shared_secret_112r2_case("36df0aafd8b8d7597ca10520d049",
        1, "22048dc70e1235dd00a5773ebce6"), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_shared_secret_cofactor_curve */

/* Testing wc_ecc_shared_secret() on P-521 with peer points whose doubling
 * makes the small SP multiply leave a digit one bit over its size. */
int test_wc_ecc_shared_secret_p521_carry(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(WC_NO_RNG) && \
    (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 521 && !defined(NO_ECC_SECP) && \
    (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_521)) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100)
    /* x ordinate of [2](x, y) for each peer point below. */
    static const byte secret58[] = {
        0x01, 0xa9, 0x52, 0x87, 0xab, 0x8d, 0xc2, 0xcf, 0x67, 0xc8, 0x81,
        0x18, 0x08, 0x31, 0xad, 0xe8, 0x50, 0x90, 0x83, 0x49, 0xc1, 0xf3,
        0x34, 0x1b, 0x0e, 0xb7, 0x2f, 0xe5, 0x4c, 0xe4, 0x41, 0xa0, 0x8e,
        0x03, 0x6b, 0x65, 0x4d, 0x63, 0xc2, 0xd8, 0x27, 0x6a, 0x14, 0x58,
        0x21, 0xf3, 0x70, 0xde, 0xff, 0x0f, 0x38, 0x77, 0x3b, 0x25, 0x1b,
        0x2e, 0x0f, 0xd4, 0x44, 0xc2, 0x85, 0x89, 0x14, 0x36, 0x3f, 0x83
    };
    static const byte secret25[] = {
        0x00, 0x4d, 0xf2, 0x98, 0x49, 0x3f, 0xca, 0xf8, 0x77, 0x1d, 0x13,
        0x14, 0x1c, 0x47, 0x76, 0xe2, 0x99, 0x0b, 0x74, 0xe4, 0x6e, 0xcc,
        0x1c, 0x9c, 0x99, 0x35, 0x4c, 0x1f, 0xb9, 0xf9, 0xbc, 0xbc, 0x90,
        0xe4, 0x99, 0x26, 0x32, 0x9d, 0xcb, 0xcf, 0x91, 0x4c, 0xeb, 0x86,
        0xb8, 0xdd, 0xba, 0xf6, 0xc7, 0x15, 0x23, 0x71, 0x68, 0x64, 0x53,
        0x82, 0xf8, 0x29, 0x8f, 0xb9, 0x54, 0xad, 0xb6, 0x31, 0xcb, 0xa6
    };
    static const struct {
        const char* x;
        const char* y;
        const byte* secret;
    } peers[] = {
        { "01ffffffffffffffffffffffffffffe00000000000000000000000000000000000"
          "000000000000000000000000000000000000000000000000000000000000000000",
          "00d09dde5f6d186fffe98aee431cbe678c87e703e53a9fc5be383b21d2cd34d073"
          "801d3c02e53e172edee13f3134ef8f0dd61d700a02f61a04fc3dc6cb7f23e5294d",
          secret58 },
        { "01ffffffffffffffffe00000000000000000000000000000000000000000000000"
          "000000000000000000000000000000000000000000000000000000000000000000",
          "00e1e99408ea44cc0b80956bdbedd57d406d94600c184734f62d9072bb73e33afd"
          "ab55ad82c770864a3a3a2683927f8d8a404a12cbdab9789b6052a5fd41c38df423",
          secret25 },
    };
    /* [2]G: the public key of private key 2. */
    const char* qx =
        "00433c219024277e7e682fcb288148c282747403279b1ccc06352c6e5505d769be"
        "97b3b204da6ef55507aa104a3a35c5af41cf2fa364d60fd967f43e3933ba6d783d";
    const char* qy =
        "00f4bb8cc7f86db26700a7f3eceeeed3f0b5c6b5107c4da97740ab21a29906c42d"
        "bbb3e377de9f251f6b93937fa99a3248f4eafcbe95edc0f4f71be356d661f41b02";
    ecc_key key;
    ecc_key peer;
    WC_RNG  rng;
    byte    secret[MAX_ECC_BYTES];
    word32  secretSz;
    int     i;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));

    PRIVATE_KEY_UNLOCK();

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_import_raw_ex(&key, qx, qy, "02", ECC_SECP521R1), 0);
#ifdef ECC_TIMING_RESISTANT
    ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
#endif

    for (i = 0; i < (int)(sizeof(peers) / sizeof(peers[0])); i++) {
        XMEMSET(&peer, 0, sizeof(peer));
        ExpectIntEQ(wc_ecc_init(&peer), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&peer, peers[i].x, peers[i].y, NULL,
            ECC_SECP521R1), 0);
        secretSz = (word32)sizeof(secret);
        ExpectIntEQ(wc_ecc_shared_secret(&key, &peer, secret, &secretSz), 0);
        ExpectIntEQ(secretSz, (word32)sizeof(secret58));
        ExpectBufEQ(secret, peers[i].secret, sizeof(secret58));
        wc_ecc_free(&peer);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
    PRIVATE_KEY_LOCK();
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_shared_secret_p521_carry */

/* Curves the unreduced Montgomery form tests can run on: built in, with
 * WOLFSSL_SP_MATH supported by the SP code and, with the direct Silicon Labs
 * port, supported by the Secure Element (Vault Mid has no P-384). They test
 * the software arithmetic, so need it compiled in. */
#if !defined(WOLFSSL_NO_ECC_SW) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 256) && \
    (!defined(WOLFSSL_SP_MATH) || \
     (defined(WOLFSSL_HAVE_SP_ECC) && !defined(WOLFSSL_SP_NO_256)))
    #define TEST_ECC_UNREDUCED_NORM_256
#endif
#if !defined(WOLFSSL_NO_ECC_SW) && \
    (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
    (ECC_MIN_KEY_SZ <= 384) && \
    (!defined(WOLFSSL_SILABS_SE_ACCEL) || \
     defined(SL_SE_KEY_TYPE_ECC_P384)) && \
    (!defined(WOLFSSL_SP_MATH) || \
     (defined(WOLFSSL_HAVE_SP_ECC) && defined(WOLFSSL_SP_384)))
    #define TEST_ECC_UNREDUCED_NORM_384
#endif

/* Testing wc_ecc_shared_secret() with valid peer points whose y ordinate,
 * once converted to Montgomery form by the SP code, was left as t + p rather
 * than t. Point negation (p - y) and doubling then gave wrong results and a
 * wrong shared secret was returned with success. */
#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && !defined(WC_NO_RNG) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(NO_ECC_SECP) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_KCAPI_ECC) && \
    (defined(TEST_ECC_UNREDUCED_NORM_256) || \
     defined(TEST_ECC_UNREDUCED_NORM_384))
struct ecc_unreduced_norm_case {
    int         curveId;
    const char* peerX;
    const char* peerY;
    const char* qx;
    const char* qy;
    const char* d;
    const byte* secret;
    word32      secretSz;
};

static int ecc_shared_secret_unreduced_norm(WC_RNG* rng,
    const struct ecc_unreduced_norm_case* c)
{
    EXPECT_DECLS;
    ecc_key key;
    ecc_key peer;
    byte    secret[MAX_ECC_BYTES];
    word32  secretSz = (word32)sizeof(secret);

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&peer, 0, sizeof(peer));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_init(&peer), 0);
    ExpectIntEQ(wc_ecc_import_raw_ex(&key, c->qx, c->qy, c->d, c->curveId),
        0);
#ifdef ECC_TIMING_RESISTANT
    ExpectIntEQ(wc_ecc_set_rng(&key, rng), 0);
#else
    (void)rng;
#endif
    ExpectIntEQ(wc_ecc_import_raw_ex(&peer, c->peerX, c->peerY, NULL,
        c->curveId), 0);
    ExpectIntEQ(wc_ecc_shared_secret(&key, &peer, secret, &secretSz), 0);
    ExpectIntEQ(secretSz, c->secretSz);
    ExpectBufEQ(secret, c->secret, c->secretSz);

    wc_ecc_free(&peer);
    wc_ecc_free(&key);
    return EXPECT_RESULT();
}
#endif

int test_wc_ecc_shared_secret_unreduced_norm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && !defined(WC_NO_RNG) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(NO_ECC_SECP) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_KCAPI_ECC) && \
    (defined(TEST_ECC_UNREDUCED_NORM_256) || \
     defined(TEST_ECC_UNREDUCED_NORM_384))
#ifdef TEST_ECC_UNREDUCED_NORM_256
    static const byte secretcase2[] = {
        0xf2, 0xfd, 0x3e, 0x68, 0x01, 0xb2, 0x85, 0x6e, 0xaa, 0x3a, 0x15, 0xbe,
        0xec, 0xae, 0xa3, 0xd7, 0x53, 0x28, 0x20, 0x65, 0x6b, 0x25, 0x25, 0xb9,
        0xd3, 0x59, 0xce, 0xd5, 0x36, 0x30, 0xb0, 0x1b
    };
#endif
#ifdef TEST_ECC_UNREDUCED_NORM_384
    static const byte secretcase1[] = {
        0x23, 0x76, 0xb7, 0xff, 0x17, 0xb4, 0x98, 0x09, 0xd1, 0x9e, 0x72, 0xeb,
        0x58, 0xcc, 0x7d, 0xb9, 0xe0, 0xba, 0xb0, 0xd5, 0xf7, 0x8e, 0xfc, 0xbe,
        0x0c, 0x9e, 0x02, 0x24, 0xa4, 0x45, 0xbc, 0xbe, 0xa3, 0xbb, 0x47, 0xf7,
        0x41, 0x57, 0x8f, 0xa0, 0x25, 0x7e, 0x2b, 0x74, 0x0a, 0x55, 0x51, 0xbb
    };
    static const byte secretcase3[] = {
        0xd5, 0xb0, 0xf4, 0xed, 0x15, 0x17, 0xee, 0x50, 0x6b, 0x86, 0x7d, 0x52,
        0x91, 0x92, 0x8f, 0x91, 0x06, 0x1c, 0xb8, 0x8b, 0xa8, 0x32, 0x73, 0x50,
        0xa7, 0xda, 0xd6, 0x74, 0x03, 0x0d, 0xd3, 0x54, 0x5d, 0xe4, 0x0d, 0xcd,
        0x95, 0xe3, 0x5a, 0xa1, 0x27, 0x7f, 0x34, 0xe4, 0x2d, 0xe0, 0x78, 0xc3
    };
#endif
    /* Peer point, our public key, our private key and x(d * peer). */
    static const struct ecc_unreduced_norm_case cases[] = {
#ifdef TEST_ECC_UNREDUCED_NORM_256
        { ECC_SECP256R1,
          "0ae642e2e9a376bd3acfe1f16bcb56e6f9e557eefff418453b01974ada5145c2",
          "c48fba62ee8301d6fa962ddb1f37a09783a20bc982f8492bdb9f99cad2b8f43c",
          "6a9501d85bf5dc802a1f28a08acc7d8fdf53c8af01a7cd3832a290825d8bdac1",
          "ca640ad19347374381c6c6e44a3c56a3f8461b5c697a6f3530aff53d5f1ef1a3",
          "3f", secretcase2, (word32)sizeof(secretcase2) },
#endif
#ifdef TEST_ECC_UNREDUCED_NORM_384
        { ECC_SECP384R1,
          "7f034242c639c93353a3943dbba217541b80ec9141909de10688ea66e3af5ee9"
          "74496942ea3e5d8d91e4cff2a70ecfdf",
          "18020fb11ccae2abd3208d9d96fa10136dcec2e74886e80a7b529a6b5b821868"
          "6733fd097ec8b3493cae680da5018dfc",
          "b1bf8e0438e51d73f2f8a6531f4cb505c2a79264f1359ebc3cd777f69d0b449f"
          "b21cfd125b4a8e585379c698abac5088",
          "7a506386d01aba848b7b3a8c91982680ebdc4317e79dfa77d0ec2093e8f80419"
          "a3e20f294088055eaae1c6554debf300",
          "3ade98ea", secretcase1, (word32)sizeof(secretcase1) },
        { ECC_SECP384R1,
          "87d64439e188c5c8cbf7823f7737aafa4dd946a202d7fa76b169bb45a2410e3a"
          "353021235f19f6a447653c566e90a8ea",
          "00105108001051080009ca380002728dfffd8d71fffbebbdfffcbc97fffe5e4b"
          "ffefaef7ffe02ec9ffe6b59a0004e51c",
          "b32e89eb942aab112cae508f5164ca6cac334769de358b333c968cfbb83c8f7b"
          "941560583def5431afd574f7e008f8af",
          "b1e3ae7166d9710324e2bf69603ffd5ba770fc48b73edc0679cddd7a04990095"
          "35daedff59e74a1ac81abe0944e11e2c",
          "3f", secretcase3, (word32)sizeof(secretcase3) },
#endif
    };
    WC_RNG rng;
    int    i;

    XMEMSET(&rng, 0, sizeof(rng));

    PRIVATE_KEY_UNLOCK();
    ExpectIntEQ(wc_InitRng(&rng), 0);
    for (i = 0; i < (int)(sizeof(cases) / sizeof(cases[0])); i++) {
        ExpectIntEQ(ecc_shared_secret_unreduced_norm(&rng, &cases[i]),
            TEST_SUCCESS);
    }
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
    PRIVATE_KEY_LOCK();
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_shared_secret_unreduced_norm */

/* Testing wc_ecc_verify_hash() on P-384 with public keys whose y ordinate was
 * left as t + p by the SP conversion to Montgomery form: a valid signature
 * must verify and an invalid one must not. */
int test_wc_ecc_verify_hash_unreduced_norm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_VERIFY) && !defined(NO_ASN) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(NO_ECC_SECP) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_KCAPI_ECC) && \
    !defined(WOLFSSL_XILINX_CRYPT_VERSAL) && \
    (!defined(WOLFSSL_SE050) || \
     defined(WOLFSSL_SE050_NO_ECDSA_VERIFY) || \
     defined(WOLFSSL_SE050_ONLY_KEY_ID)) && \
    defined(TEST_ECC_UNREDUCED_NORM_384)
    static const struct {
        const char* qx;
        const char* qy;
        byte        r[48];
        byte        s[48];
        byte        hash[48];
        int         valid;
    } cases[] = {
        { "2d549a2f958d13276bec0be0d7ff5f477ea2c3d376e552e1060edc63c378d5bc"
          "3e7eab7bfc00ceeb0b50e977d09f2ea2",
          "00000014000000140000000c00000002fffffffcfffffffafffffffbfffffffd"
          "ffffffebffffffd8ffffffe100000006",
          {
            0xf0, 0x95, 0xb1, 0x98, 0x9a, 0x30, 0x6d, 0x4e, 0xb7, 0x51,
            0xa1, 0xb8, 0x34, 0xc4, 0x79, 0x4e, 0xef, 0xa2, 0x4d, 0xd9,
            0x99, 0xdc, 0xee, 0x68, 0x0f, 0x15, 0x46, 0x73, 0xf8, 0x42,
            0x88, 0xb3, 0x50, 0x1a, 0xc4, 0x7c, 0xe4, 0x14, 0x9a, 0xce,
            0x35, 0xf6, 0x3c, 0xf3, 0xb3, 0x5c, 0xe6, 0x9d
          },
          {
            0x96, 0xdb, 0x23, 0x6d, 0x07, 0xfc, 0x05, 0x29, 0x76, 0x99,
            0xee, 0x2b, 0x95, 0x81, 0x51, 0x88, 0xe9, 0xc1, 0xcb, 0x37,
            0x56, 0x5f, 0x71, 0x64, 0x30, 0x5a, 0x69, 0xc3, 0xc2, 0x1d,
            0x80, 0x64, 0xed, 0xa8, 0xeb, 0x7b, 0xba, 0xf5, 0x9a, 0x8c,
            0x6e, 0x7e, 0xe8, 0x59, 0x7c, 0xc2, 0xad, 0xc4
          },
          {
            0x58, 0xf1, 0x72, 0xaf, 0x7d, 0x8a, 0x5a, 0x54, 0xf2, 0x60,
            0x34, 0x1b, 0xa5, 0x4d, 0x22, 0x4a, 0x61, 0xa0, 0xba, 0x93,
            0x6e, 0xb5, 0xd9, 0x25, 0xe0, 0x83, 0xa7, 0xef, 0x5a, 0x10,
            0x30, 0xb9, 0xec, 0x00, 0xd2, 0x77, 0x74, 0x62, 0xf4, 0x56,
            0x28, 0xa7, 0xd3, 0xc0, 0xa3, 0xb2, 0x31, 0xde
          },
          1 },
        { "ca3b9d9fc1086b32a5c65143d2dcc8b4c94f246b862a769d210701b8c76d3cd3"
          "4c255e239c3aaf6a8f24b78b0ba335c7",
          "000c2bc8000c2bc800074d780001d35dfffe2ca1fffcf50dfffd90d7fffec86b"
          "fff3d437ffe84439ffed228a0003a6bc",
          {
            0xdd, 0xe9, 0xe4, 0x7d, 0x83, 0x68, 0xc3, 0x97, 0x45, 0x43,
            0x6a, 0x7e, 0x9e, 0x17, 0x57, 0xe8, 0x49, 0x25, 0x5e, 0x07,
            0x3e, 0xfb, 0x9b, 0xbc, 0x94, 0x6d, 0x0f, 0x47, 0x09, 0x58,
            0x1d, 0xcf, 0x5e, 0x14, 0x68, 0x78, 0x54, 0x7c, 0x17, 0xb1,
            0x64, 0x78, 0x80, 0x4b, 0xcc, 0xda, 0x66, 0xbd
          },
          {
            0x55, 0xf0, 0x17, 0x8a, 0x8b, 0x1c, 0x28, 0x71, 0xaa, 0xdd,
            0xe8, 0xd1, 0x90, 0xbd, 0xea, 0x1d, 0xd2, 0xb4, 0x0f, 0x02,
            0x81, 0xb2, 0xef, 0xfa, 0x2f, 0x21, 0x5f, 0xe0, 0xe0, 0xdb,
            0x92, 0x34, 0x67, 0xfe, 0xe5, 0xaf, 0x96, 0x48, 0x26, 0x87,
            0x7b, 0x08, 0x64, 0x09, 0xee, 0x03, 0x79, 0xed
          },
          {
            0x0e, 0x67, 0x62, 0xeb, 0x2f, 0xa5, 0x97, 0x24, 0xf2, 0x10,
            0x3c, 0xe7, 0xbc, 0x77, 0xd0, 0xf7, 0xd5, 0xc9, 0x4f, 0xcd,
            0xf1, 0x44, 0xa8, 0xb8, 0x6a, 0x45, 0x4c, 0xc7, 0x6f, 0x07,
            0x0c, 0x6b, 0x3a, 0x1f, 0x4d, 0x85, 0x26, 0xcd, 0xd5, 0x8f,
            0x61, 0xf0, 0xff, 0xcd, 0x01, 0x82, 0x42, 0xb8
          },
          0 },
    };
    ecc_key key;
    byte    sig[ECC_MAX_SIG_SIZE];
    word32  sigSz;
    int     verified;
    int     i;

    /* Verify rejects hash sizes outside the configured bounds. */
    if (((int)sizeof(cases[0].hash) > WC_MAX_DIGEST_SIZE) ||
            ((int)sizeof(cases[0].hash) < WC_MIN_DIGEST_SIZE_FOR_VERIFY)) {
        return EXPECT_RESULT();
    }
    for (i = 0; i < (int)(sizeof(cases) / sizeof(cases[0])); i++) {
        XMEMSET(&key, 0, sizeof(key));
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&key, cases[i].qx, cases[i].qy, NULL,
            ECC_SECP384R1), 0);
        sigSz = (word32)sizeof(sig);
        ExpectIntEQ(wc_ecc_rs_raw_to_sig(cases[i].r, sizeof(cases[i].r),
            cases[i].s, sizeof(cases[i].s), sig, &sigSz), 0);
        verified = -1;
        ExpectIntEQ(wc_ecc_verify_hash(sig, sigSz, cases[i].hash,
            sizeof(cases[i].hash), &verified, &key), 0);
        ExpectIntEQ(verified, cases[i].valid);
        wc_ecc_free(&key);
    }
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_verify_hash_unreduced_norm */

/* Testing wc_ecc_shared_secret() on P-256 with peer points for which, while
 * building the point table, S1 + S2 of an add-sub point operation was in
 * [p, 2^256). The SP assembly negated it with a plain subtraction from p,
 * ignoring the borrow, so a table entry and the shared secret were wrong. */
int test_wc_ecc_shared_secret_add_sub_neg(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && !defined(WC_NO_RNG) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(NO_ECC_SECP) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_KCAPI_ECC) && \
    defined(TEST_ECC_UNREDUCED_NORM_256)
    static const byte secret29[] = {
        0x97, 0x1e, 0xc9, 0x91, 0x91, 0x67, 0x2f, 0x9e, 0x46, 0xa2, 0x3c, 0xcd,
        0xec, 0x8a, 0x50, 0x01, 0x11, 0x23, 0x8f, 0x1b, 0x93, 0x30, 0xdd, 0xa1,
        0x7d, 0x2e, 0xe1, 0xa6, 0x16, 0x78, 0xaf, 0xa1
    };
    static const byte secret21[] = {
        0x1d, 0x27, 0x3d, 0x8b, 0x2b, 0xaa, 0xdd, 0xdd, 0xa5, 0xab, 0xc6, 0x33,
        0x80, 0x03, 0x43, 0x45, 0x18, 0xab, 0x9f, 0x23, 0x1e, 0x73, 0x93, 0x22,
        0xe0, 0x2c, 0x49, 0xb9, 0x73, 0x4c, 0x45, 0x91
    };
    /* Peer point, our public key, our private key and x(d * peer).
     * The private keys use the corrupted table entry (29 and 21). */
    static const struct ecc_unreduced_norm_case cases[] = {
        { ECC_SECP256R1,
          "1234567890abcdef53504144445355420000000000000009000000000074fae0",
          "ff6fbd4d8461b2c3b861853c0240f13b41191b4ac0f258cea937c8218749d50e",
          "bce59450c1e984ba887800a64306d8234a22d8716bb752720d1dcea1463239fb",
          "f98e6d90656bd4e41a80d83b942427c35397572a101b55e923a5429bb4e64902",
          "74000000000000000000001d00000000000000000074000000001d",
          secret29, (word32)sizeof(secret29) },
        { ECC_SECP256R1,
          "1234567890abcdef5350414444535542000000000000000800000000052cb3db",
          "2d02286bd0141e13dc7e407c7fa568a400fc18f5a28b61a9b853acea0c3f279a",
          "466d20ea1699cab280277af520cb1a7a032b954edd9dc4de147f86820094b610",
          "e293ca424bbcb1bf51d6ac09ca7e2ac4633bbe4a1b4553b9feab1d0c3c385a26",
          "540000000000000000000015000000000000000000540000000015",
          secret21, (word32)sizeof(secret21) },
    };
    WC_RNG rng;
    int    i;

    XMEMSET(&rng, 0, sizeof(rng));

    PRIVATE_KEY_UNLOCK();
    ExpectIntEQ(wc_InitRng(&rng), 0);
    for (i = 0; i < (int)(sizeof(cases) / sizeof(cases[0])); i++) {
        ExpectIntEQ(ecc_shared_secret_unreduced_norm(&rng, &cases[i]),
            TEST_SUCCESS);
    }
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
    PRIVATE_KEY_LOCK();
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_shared_secret_add_sub_neg */

/* Testing wc_ecc_verify_hash() on P-256 with public keys for which an add-sub
 * point operation, building the point table, negated an unreduced S1 + S2.
 * The valid signatures were rejected. The points are the negations of
 * those in test_wc_ecc_shared_secret_add_sub_neg so that an FP_ECC cache
 * entry from that test is not used. */
int test_wc_ecc_verify_hash_add_sub_neg(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_VERIFY) && !defined(NO_ASN) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(NO_ECC_SECP) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_KCAPI_ECC) && \
    defined(TEST_ECC_UNREDUCED_NORM_256)
    static const struct {
        const char* qx;
        const char* qy;
        byte        r[32];
        byte        s[32];
        byte        hash[32];
    } cases[] = {
        { "1234567890abcdef53504144445355420000000000000009000000000074fae0",
          "009042b17b9e4d3d479e7ac3fdbf0ec4bee6e4b63f0da73156c837de78b62af1",
          {
            0x02, 0x26, 0x90, 0xef, 0xeb, 0x24, 0x40, 0x17, 0xb1, 0x7c,
            0xbf, 0x4e, 0x8c, 0x40, 0x39, 0xd0, 0x78, 0x03, 0xff, 0xd3,
            0xa2, 0xe6, 0xd1, 0x51, 0x4f, 0x03, 0x9e, 0x76, 0xb7, 0x6f,
            0x5a, 0x67
          },
          {
            0xdf, 0xef, 0x3d, 0xfc, 0x1b, 0xc9, 0xe7, 0xdf, 0x33, 0xe5,
            0x5c, 0x58, 0x0f, 0x45, 0x0a, 0x16, 0xe1, 0xc2, 0x6c, 0x1d,
            0x0e, 0x4f, 0xbd, 0xe3, 0x72, 0x4b, 0xb7, 0x68, 0x7f, 0x8f,
            0x24, 0xec
          },
          {
            0x0f, 0xfc, 0x28, 0x0a, 0x62, 0x3e, 0x3c, 0xde, 0xbd, 0xe3,
            0x89, 0x16, 0x5e, 0xbb, 0xeb, 0x8b, 0xb0, 0x2f, 0x0b, 0x8d,
            0x17, 0x46, 0x40, 0x6a, 0x32, 0xb8, 0x22, 0xe6, 0xa8, 0x63,
            0xaf, 0x9a
          } },
        { "1234567890abcdef5350414444535542000000000000000800000000052cb3db",
          "d2fdd7932febe1ed2381bf83805a975bff03e70b5d749e5647ac5315f3c0d865",
          {
            0xeb, 0x93, 0x03, 0x71, 0x2a, 0x8b, 0x78, 0x8f, 0x12, 0xfc,
            0x90, 0x54, 0xca, 0x16, 0x78, 0x6f, 0xf7, 0x46, 0xc1, 0xf7,
            0x6f, 0xa9, 0x02, 0x37, 0xd1, 0xea, 0x92, 0x7a, 0xbe, 0xe0,
            0x17, 0xcb
          },
          {
            0x48, 0xb3, 0xf7, 0xe2, 0x6e, 0x40, 0x14, 0x94, 0xa1, 0x03,
            0xe8, 0x13, 0xd4, 0x78, 0xe8, 0xb5, 0x36, 0x17, 0xa6, 0x6f,
            0xaf, 0xc9, 0xe4, 0x2f, 0x02, 0xbe, 0x8e, 0x53, 0x4b, 0x28,
            0x5b, 0xae
          },
          {
            0xad, 0x3c, 0xa5, 0x70, 0xda, 0x60, 0x07, 0xa9, 0xca, 0xb1,
            0xff, 0xa7, 0x6d, 0x20, 0xc9, 0x29, 0x46, 0x80, 0x5f, 0xf8,
            0x46, 0x15, 0xd1, 0xe8, 0x79, 0x95, 0xc8, 0xf1, 0xed, 0x27,
            0xbc, 0xe9
          } },
    };
    ecc_key key;
    byte    sig[ECC_MAX_SIG_SIZE];
    word32  sigSz;
    int     verified;
    int     i;

    /* Verify rejects hash sizes outside the configured bounds. */
    if (((int)sizeof(cases[0].hash) > WC_MAX_DIGEST_SIZE) ||
            ((int)sizeof(cases[0].hash) < WC_MIN_DIGEST_SIZE_FOR_VERIFY)) {
        return EXPECT_RESULT();
    }
    for (i = 0; i < (int)(sizeof(cases) / sizeof(cases[0])); i++) {
        XMEMSET(&key, 0, sizeof(key));
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&key, cases[i].qx, cases[i].qy, NULL,
            ECC_SECP256R1), 0);
        sigSz = (word32)sizeof(sig);
        ExpectIntEQ(wc_ecc_rs_raw_to_sig(cases[i].r, sizeof(cases[i].r),
            cases[i].s, sizeof(cases[i].s), sig, &sigSz), 0);
        verified = 0;
        ExpectIntEQ(wc_ecc_verify_hash(sig, sigSz, cases[i].hash,
            sizeof(cases[i].hash), &verified, &key), 0);
        ExpectIntEQ(verified, 1);
        wc_ecc_free(&key);
    }
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_verify_hash_add_sub_neg */

#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && !defined(WC_NO_RNG) && \
    (defined(HAVE_ECC384) || defined(HAVE_ECC521) || \
     defined(HAVE_ALL_CURVES)) && \
    (!defined(WOLFSSL_SP_521) || \
     ((!defined(HAVE_FIPS) || FIPS_VERSION_GT(7,0)) && !defined(HAVE_SELFTEST)))
/* Verify the output-buffer size contract of wc_ecc_shared_secret() at the
 * field-size boundary. The single-precision (SP) math secret generators for
 * P-384/P-521 historically validated the caller's buffer against the wrong
 * length (e.g. P-521 checked 65 but writes 66), so a buffer declared one byte
 * short of the field size slipped past the check and was overwritten. Assert
 * that fieldSz-1 is rejected with BUFFER_E and fieldSz succeeds, for whichever
 * math backend is built.
 *
 * Coverage note: this drives the blocking generators only (wc_ecc_shared_secret
 * is synchronous). The fix also corrected the non-blocking (_nb) variants
 * (sp_ecc_secret_gen_384_nb / _521_nb), which need WOLFSSL_SP_NONBLOCK plus the
 * specialized SP build and are not exercised here. Of the blocking cases only
 * P-521 (65->66) actually fails without the fix; P-384 already used 48, so its
 * case is a guard against regression rather than a reproduction. */
static int ecc_shared_secret_size_bound(WC_RNG* rng, int curveId, int fieldSz)
{
    EXPECT_DECLS;
    ecc_key key;
    ecc_key pub;
    byte    out[80]; /* >= P-521 field size (66) */
    word32  outlen;
    int     keyInit = 0, pubInit = 0;
    int     ret;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&pub, 0, sizeof(pub));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    if (EXPECT_SUCCESS()) keyInit = 1;
    ExpectIntEQ(wc_ecc_init(&pub), 0);
    if (EXPECT_SUCCESS()) pubInit = 1;

    ret = wc_ecc_make_key_ex(rng, fieldSz, &key, curveId);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ret = wc_ecc_make_key_ex(rng, fieldSz, &pub, curveId);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &pub.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_set_rng(&key, rng), 0);
#endif

    /* One byte short of the field size: must be rejected, not written past. */
    outlen = (word32)(fieldSz - 1);
    ExpectIntEQ(wc_ecc_shared_secret(&key, &pub, out, &outlen),
        WC_NO_ERR_TRACE(BUFFER_E));

    /* Exactly the field size: must succeed and report the field size. */
    outlen = (word32)fieldSz;
    ExpectIntEQ(wc_ecc_shared_secret(&key, &pub, out, &outlen), 0);
    ExpectIntEQ(outlen, (word32)fieldSz);

    if (pubInit)
        wc_ecc_free(&pub);
    if (keyInit)
        wc_ecc_free(&key);
    return EXPECT_RESULT();
}
#endif

/* wc_ecc_shared_secret_ex fully validates a raw peer point, SP 800-56Ar3
 * 5.6.2.3.3. Rejections run first: a pending async call leaves key state set. */
int test_wc_ecc_shared_secret_ex_peer_point(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(WC_NO_RNG) && \
    !defined(NO_ECC256) && !defined(WOLFSSL_ATECC508A) && \
    !defined(WOLFSSL_ATECC608A) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(PLUTON_CRYPTO_ECC) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_NO_ECC_SW)
    /* P-256 base point G, uncompressed X9.63 encoding. Not const: older
     * wc_ecc_import_point_der() takes byte*. */
    byte g[] = {
        0x04,
        0x6B,0x17,0xD1,0xF2,0xE1,0x2C,0x42,0x47,0xF8,0xBC,0xE6,0xE5,
        0x63,0xA4,0x40,0xF2,0x77,0x03,0x7D,0x81,0x2D,0xEB,0x33,0xA0,
        0xF4,0xA1,0x39,0x45,0xD8,0x98,0xC2,0x96,
        0x4F,0xE3,0x42,0xE2,0xFE,0x1A,0x7F,0x9B,0x8E,0xE7,0xEB,0x4A,
        0x7C,0x0F,0x9E,0x16,0x2B,0xCE,0x33,0x57,0x6B,0x31,0x5E,0xCE,
        0xCB,0xB6,0x40,0x68,0x37,0xBF,0x51,0xF5
    };
    byte bad[sizeof(g)];
    ecc_key key;
    ecc_point* peer = NULL;
    WC_RNG rng;
    byte out[MAX_ECC_BYTES];
    word32 outLen;
    int idx = wc_ecc_get_curve_idx(ECC_SECP256R1);
    int ret;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    PRIVATE_KEY_UNLOCK();
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ret = wc_ecc_make_key_ex(&rng, 32, &key, ECC_SECP256R1);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
#endif
    ExpectNotNull(peer = wc_ecc_new_point());

    /* Older FIPS and selftest modules keep an ecc.c without this check, and
     * SE050, STM32 PKA and SILABS hardware are not covered here. */
#if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_SE050) && \
    !defined(WOLFSSL_STM32_PKA) && !defined(WOLFSSL_SILABS_SE_ACCEL)
    /* G with one bit of y flipped is off the curve. */
    XMEMCPY(bad, g, sizeof(g));
    bad[sizeof(bad) - 1] ^= 0x01;
    ExpectIntEQ(wc_ecc_import_point_der(bad, (word32)sizeof(bad), idx, peer),
        0);
    outLen = sizeof(out);
    ExpectIntNE(wc_ecc_shared_secret_ex(&key, peer, out, &outLen), 0);
#if defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)
    {
        /* A P-384 point is not on P-256. */
        ecc_key key2;

        XMEMSET(&key2, 0, sizeof(key2));
        ExpectIntEQ(wc_ecc_init(&key2), 0);
        ret = wc_ecc_make_key_ex(&rng, 48, &key2, ECC_SECP384R1);
    #if defined(WOLFSSL_ASYNC_CRYPT)
        ret = wc_AsyncWait(ret, &key2.asyncDev, WC_ASYNC_FLAG_NONE);
    #endif
        ExpectIntEQ(ret, 0);
        outLen = sizeof(out);
        ExpectIntNE(wc_ecc_shared_secret_ex(&key, &key2.pubkey, out, &outLen),
            0);
        wc_ecc_free(&key2);
    }
#endif
#ifdef WOLFSSL_PUBLIC_MP
    /* G with Z = 2: ECDH would use the Jacobian point (x/4, y/8), not the
     * affine (x, y) that the checks read. */
    ExpectIntEQ(wc_ecc_import_point_der(g, (word32)sizeof(g), idx, peer), 0);
    ExpectIntEQ(mp_set(peer->z, 2), MP_OKAY);
    outLen = sizeof(out);
    ExpectIntNE(wc_ecc_shared_secret_ex(&key, peer, out, &outLen), 0);
#endif
#else
    (void)bad;
#endif

    ExpectIntEQ(wc_ecc_import_point_der(g, (word32)sizeof(g), idx, peer), 0);
    outLen = sizeof(out);
    ret = wc_ecc_shared_secret_ex(&key, peer, out, &outLen);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    wc_ecc_del_point(peer);
    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    PRIVATE_KEY_LOCK();
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_ecc_shared_secret() output buffer bounds at the field-size edge.
 */
int test_wc_ecc_shared_secret_size_bounds(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && !defined(WC_NO_RNG) && \
    (defined(HAVE_ECC384) || defined(HAVE_ECC521) || \
     defined(HAVE_ALL_CURVES)) && \
    (!defined(WOLFSSL_SP_521) || \
     ((!defined(HAVE_FIPS) || FIPS_VERSION_GT(7,0)) && !defined(HAVE_SELFTEST)))
    WC_RNG rng;
    int    rngInit = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    PRIVATE_KEY_UNLOCK();
    ExpectIntEQ(wc_InitRng(&rng), 0);
    if (EXPECT_SUCCESS())
        rngInit = 1;

#if defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)
    ExpectIntEQ(ecc_shared_secret_size_bound(&rng, ECC_SECP384R1, 48), 1);
#endif
#if defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)
    ExpectIntEQ(ecc_shared_secret_size_bound(&rng, ECC_SECP521R1, 66), 1);
#endif

    if (rngInit)
        DoExpectIntEQ(wc_FreeRng(&rng), 0);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
    PRIVATE_KEY_LOCK();
#endif
    return EXPECT_RESULT();
}

/*
 * testint wc_ecc_export_x963()
 */
int test_wc_ecc_export_x963(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG)
    ecc_key key;
    WC_RNG  rng;
    byte    out[ECC_ASN963_MAX_BUF_SZ];
    word32  outlen = sizeof(out);
    int     ret;

    PRIVATE_KEY_UNLOCK();

    /* Initialize variables. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(out, 0, outlen);

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, KEY20, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_ecc_export_x963(&key, out, &outlen), 0);

    /* Test bad args. */
    ExpectIntEQ(wc_ecc_export_x963(NULL, out, &outlen),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_export_x963(&key, NULL, &outlen),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(wc_ecc_export_x963(&key, out, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    key.idx = -4;
    ExpectIntEQ(wc_ecc_export_x963(&key, out, &outlen),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif

    PRIVATE_KEY_LOCK();
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_export_x963 */

/*
 * Testing wc_ecc_export_x963_ex()
 * compile with --enable-compkey will use compression.
 */
int test_wc_ecc_export_x963_ex(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG)
    ecc_key key;
    WC_RNG  rng;
    int     ret;
    byte    out[ECC_ASN963_MAX_BUF_SZ];
    word32  outlen = sizeof(out);
    #ifdef HAVE_COMP_KEY
        word32  badOutLen = 5;
    #endif

    /* Init stack variables. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(out, 0, outlen);
    PRIVATE_KEY_UNLOCK();

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, KEY64, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

#ifdef HAVE_COMP_KEY
    ExpectIntEQ(wc_ecc_export_x963_ex(&key, out, &outlen, COMP), 0);
#else
    ExpectIntEQ(ret = wc_ecc_export_x963_ex(&key, out, &outlen, NOCOMP), 0);
#endif

    /* Test bad args. */
#ifdef HAVE_COMP_KEY
    ExpectIntEQ(wc_ecc_export_x963_ex(NULL, out, &outlen, COMP),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_export_x963_ex(&key, NULL, &outlen, COMP),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_export_x963_ex(&key, out, NULL, COMP),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if (defined(HAVE_FIPS) && (!defined(FIPS_VERSION_LT) || FIPS_VERSION_LT(5,3)))\
    || defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_export_x963_ex(&key, out, &badOutLen, COMP),
        WC_NO_ERR_TRACE(BUFFER_E));
#else
    ExpectIntEQ(wc_ecc_export_x963_ex(&key, out, &badOutLen, COMP),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
#endif
    key.idx = -4;
    ExpectIntEQ(wc_ecc_export_x963_ex(&key, out, &outlen, COMP),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
#else
    ExpectIntEQ(wc_ecc_export_x963_ex(NULL, out, &outlen, NOCOMP),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_export_x963_ex(&key, NULL, &outlen, NOCOMP),
        WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    ExpectIntEQ(wc_ecc_export_x963_ex(&key, out, &outlen, 1),
        WC_NO_ERR_TRACE(NOT_COMPILED_IN));
    ExpectIntEQ(wc_ecc_export_x963_ex(&key, out, NULL, NOCOMP),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    key.idx = -4;
    ExpectIntEQ(wc_ecc_export_x963_ex(&key, out, &outlen, NOCOMP),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
#endif
    PRIVATE_KEY_LOCK();

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_export_x963_ex */

/*
 * testing wc_ecc_import_x963()
 */
int test_wc_ecc_import_x963(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG)
    ecc_key pubKey;
    ecc_key key;
    WC_RNG  rng;
    byte    x963[ECC_ASN963_MAX_BUF_SZ];
    word32  x963Len = (word32)sizeof(x963);
    int     ret;

    /* Init stack variables. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&pubKey, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(x963, 0, x963Len);

    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
#if FIPS_VERSION3_GE(6,0,0)
    ret = wc_ecc_make_key(&rng, KEY32, &key);
#else
    ret = wc_ecc_make_key(&rng, KEY24, &key);
#endif
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif

    ExpectIntEQ(ret, 0);

    PRIVATE_KEY_UNLOCK();
    ExpectIntEQ(wc_ecc_export_x963(&key, x963, &x963Len), 0);
    PRIVATE_KEY_LOCK();

    ExpectIntEQ(wc_ecc_import_x963(x963, x963Len, &pubKey), 0);
    /* Import again into the same key; the first values must be released,
     * not orphaned. */
    ExpectIntEQ(wc_ecc_import_x963(x963, x963Len, &pubKey), 0);

    /* Test bad args. */
    ExpectIntEQ(wc_ecc_import_x963(NULL, x963Len, &pubKey),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_import_x963(x963, x963Len, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_import_x963(x963, x963Len + 1, &pubKey),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);
    wc_ecc_free(&pubKey);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END wc_ecc_import_x963 */

#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_ECC_KEY_EXPORT) && defined(HAVE_COMP_KEY) && \
    !defined(WC_NO_RNG) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_NO_ECC_SW) && \
    !defined(NO_ECC_SECP) && \
    (((!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
      ECC_MIN_KEY_SZ <= 256) || \
     ((defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
      ECC_MIN_KEY_SZ <= 384) || \
     ((defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
      ECC_MIN_KEY_SZ <= 521))
/* Import a compressed x ordinate that no point on the curve has through the
 * trusted importer and expect it to be refused, import an x that hits a
 * reduction boundary of the SP Montgomery arithmetic and expect it to be
 * accepted, then round trip a generated key through the same importer
 * to show a valid compressed point still decompresses to the right y. */
static int test_ecc_import_compressed_no_root(int curveId, const byte* noRoot,
    word32 noRootSz, const byte* boundary, word32 boundarySz)
{
    EXPECT_DECLS;
    ecc_key key;
    ecc_point* pt = NULL;
    WC_RNG rng;
    byte out[ECC_ASN963_MAX_BUF_SZ];
    word32 outLen = (word32)sizeof(out);
    int idx = wc_ecc_get_curve_idx(curveId);
    int ret;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntNE(idx, ECC_CURVE_INVALID);
    ExpectNotNull(pt = wc_ecc_new_point());

    ExpectIntEQ(wc_ecc_import_point_der_ex(noRoot, noRootSz, idx, pt, 0),
        WC_NO_ERR_TRACE(MP_VAL));
    if (boundary != NULL) {
        ExpectIntEQ(wc_ecc_import_point_der_ex(boundary, boundarySz, idx, pt,
            0), 0);
    }

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key_ex(&rng, 0, &key, curveId);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
    PRIVATE_KEY_UNLOCK();
    ExpectIntEQ(wc_ecc_export_x963_ex(&key, out, &outLen, 1), 0);
    PRIVATE_KEY_LOCK();
    ExpectIntEQ(wc_ecc_import_point_der_ex(out, outLen, idx, pt, 0), 0);
    ExpectIntEQ(wc_ecc_cmp_point(&key.pubkey, pt), MP_EQ);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);
    wc_ecc_del_point(pt);

    return EXPECT_RESULT();
}
#endif

/*
 * testing compressed point import on each class of field prime: P-224
 * (p = 1 mod 8) and secp224k1 (p = 5 mod 8) decompress to the generator's y,
 * and an x ordinate with no square root is refused on P-256, P-384 and P-521.
 */
int test_wc_ecc_import_compressed_sqrt(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_ECC_KEY_EXPORT) && defined(HAVE_COMP_KEY) && \
    !defined(WC_NO_RNG) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_NO_ECC_SW) && \
    !defined(NO_ECC_SECP)
#if (defined(HAVE_ECC224) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 224 && !defined(WOLFSSL_SP_MATH)
#ifndef SQRTMOD_USE_MOD_EXP
    /* 02 || Gx of P-224 and the expected Gy. The single exponentiation
     * square root does not support this prime (1 mod 8). */
    static const byte p224G[] = {
        0x02, 0xb7, 0x0e, 0x0c, 0xbd, 0x6b, 0xb4, 0xbf, 0x7f, 0x32, 0x13,
        0x90, 0xb9, 0x4a, 0x03, 0xc1, 0xd3, 0x56, 0xc2, 0x11, 0x22, 0x34,
        0x32, 0x80, 0xd6, 0x11, 0x5c, 0x1d, 0x21
    };
    static const byte p224Gy[] = {
        0xbd, 0x37, 0x63, 0x88, 0xb5, 0xf7, 0x23, 0xfb, 0x4c, 0x22, 0xdf,
        0xe6, 0xcd, 0x43, 0x75, 0xa0, 0x5a, 0x07, 0x47, 0x64, 0x44, 0xd5,
        0x81, 0x99, 0x85, 0x00, 0x7e, 0x34
    };
#endif
#if defined(HAVE_ECC_KOBLITZ) && !defined(FP_ECC)
    /* 03 || Gx of secp224k1 and the expected Gy. */
    static const byte k224G[] = {
        0x03, 0xa1, 0x45, 0x5b, 0x33, 0x4d, 0xf0, 0x99, 0xdf, 0x30, 0xfc,
        0x28, 0xa1, 0x69, 0xa4, 0x67, 0xe9, 0xe4, 0x70, 0x75, 0xa9, 0x0f,
        0x7e, 0x65, 0x0e, 0xb6, 0xb7, 0xa4, 0x5c
    };
    static const byte k224Gy[] = {
        0x7e, 0x08, 0x9f, 0xed, 0x7f, 0xba, 0x34, 0x42, 0x82, 0xca, 0xfb,
        0xd6, 0xf7, 0xe3, 0x19, 0xf7, 0xc0, 0xb0, 0xbd, 0x59, 0xe2, 0xca,
        0x4b, 0xdb, 0x55, 0x6d, 0x61, 0xa5
    };
#endif
#if !defined(SQRTMOD_USE_MOD_EXP) || \
    (defined(HAVE_ECC_KOBLITZ) && !defined(FP_ECC))
    ecc_key key;
    byte out[ECC_ASN963_MAX_BUF_SZ];
    word32 outLen;
#endif
#endif
#if (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
    /* 02 || x with x^3 - 3x + b congruent to R^-1 mod p, so its Montgomery
     * form is 1 and a non-canonical helper may hold it as p + 1. */
    static const byte p256Boundary[] = {
        0x02, 0xa0, 0x4a, 0x5c, 0xf3, 0x2f, 0x3a, 0x01, 0xbc, 0x8a, 0xba,
        0x5d, 0x63, 0xfa, 0x20, 0x7c, 0x70, 0x53, 0xaf, 0xd9, 0xf4, 0x9c,
        0xa1, 0x01, 0xc8, 0x19, 0x24, 0xc5, 0x74, 0xf5, 0x3c, 0x1e, 0x49
    };
    /* 02 || x with x = 1: x^3 - 3x + b has no square root mod p. */
    static const byte p256NoRoot[] = {
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    };
#endif
#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 384
    /* 02 || x with x * 2^384 mod p between 2^384 - p and 2 * (2^384 - p), so
     * converting x to Montgomery form needs a second carry fold. */
    static const byte p384Boundary[] = {
        0x02, 0xe1, 0x6a, 0x97, 0xdb, 0xb9, 0xf5, 0xb3, 0x73, 0xd9, 0x9e,
        0xf0, 0xa3, 0xdb, 0xc0, 0x5e, 0x6d, 0xfc, 0xca, 0xbd, 0x2a, 0x22,
        0xde, 0x80, 0x05, 0xdf, 0x42, 0xed, 0xc4, 0x41, 0xc7, 0x70, 0xf7,
        0x02, 0xe1, 0xba, 0x07, 0x3c, 0xb7, 0xd0, 0x8a, 0xf6, 0xd7, 0xc3,
        0x42, 0x44, 0x23, 0xc2, 0x5d
    };
    /* 02 || x with x = 1. */
    static const byte p384NoRoot[] = {
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01
    };
#endif
#if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 521
    /* 02 || x with x = 0x5701500: the square of the recovered y carries an
     * unpropagated limb in the 32-bit SP arithmetic. */
    static const byte p521Boundary[] = {
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x70, 0x15,
        0x00
    };
    /* 02 || x with x = 3. */
    static const byte p521NoRoot[] = {
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x03
    };
#endif

#if (defined(HAVE_ECC224) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 224 && !defined(WOLFSSL_SP_MATH)
#ifndef SQRTMOD_USE_MOD_EXP
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(p224G, (word32)sizeof(p224G), &key,
        ECC_SECP224R1), 0);
    outLen = (word32)sizeof(out);
    ExpectIntEQ(wc_ecc_export_x963(&key, out, &outLen), 0);
    ExpectIntEQ(outLen, 1 + 2 * (word32)sizeof(p224Gy));
    ExpectBufEQ(out + 1 + sizeof(p224Gy), p224Gy, sizeof(p224Gy));
    wc_ecc_free(&key);
#endif

#if defined(HAVE_ECC_KOBLITZ) && !defined(FP_ECC)
    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(k224G, (word32)sizeof(k224G), &key,
        ECC_SECP224K1), 0);
    outLen = (word32)sizeof(out);
    ExpectIntEQ(wc_ecc_export_x963(&key, out, &outLen), 0);
    ExpectIntEQ(outLen, 1 + 2 * (word32)sizeof(k224Gy));
    ExpectBufEQ(out + 1 + sizeof(k224Gy), k224Gy, sizeof(k224Gy));
    wc_ecc_free(&key);
#endif
#endif

#if (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
    ExpectIntEQ(test_ecc_import_compressed_no_root(ECC_SECP256R1, p256NoRoot,
        (word32)sizeof(p256NoRoot), p256Boundary, (word32)sizeof(p256Boundary)),
        TEST_SUCCESS);
#endif
#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 384
    ExpectIntEQ(test_ecc_import_compressed_no_root(ECC_SECP384R1, p384NoRoot,
        (word32)sizeof(p384NoRoot), p384Boundary, (word32)sizeof(p384Boundary)),
        TEST_SUCCESS);
#endif
#if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 521
    ExpectIntEQ(test_ecc_import_compressed_no_root(ECC_SECP521R1, p521NoRoot,
        (word32)sizeof(p521NoRoot), p521Boundary, (word32)sizeof(p521Boundary)),
        TEST_SUCCESS);
#endif

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_import_compressed_sqrt */

/* Decompressing a point on a custom curve whose modulus is a Carmichael number
 * returns an error. */
int test_wc_ecc_import_compressed_composite(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_COMP_KEY) && defined(WOLFSSL_CUSTOM_CURVES) && \
    !defined(SQRTMOD_USE_MOD_EXP) && !defined(WOLFSSL_SP_MATH) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_NO_ECC_SW) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100)
    /* y^2 = x^3 + 2 over 561 = 3 * 11 * 17 */
    static const ecc_set_type composite = {
        2, ECC_CURVE_CUSTOM, "COMPOSITE", "0231", "0", "2", "0231", "1", "1",
    #ifdef WOLFSSL_ECC_CURVE_STATIC
        {0},
    #else
        NULL,
    #endif
        0, 0, 1
    };
    static const byte point[] = { ECC_POINT_COMP_EVEN, 0x00, 0x00 };
    ecc_key key;

    XMEMSET(&key, 0, sizeof(key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_set_custom_curve(&key, &composite), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(point, (word32)sizeof(point), &key,
        ECC_CURVE_CUSTOM), WC_NO_ERR_TRACE(MP_VAL));
    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_import_compressed_composite */

/*
 * testing wc_ecc_import_x963() rejects an off-curve public point.
 *
 * Regression coverage for the invalid-curve attack: the legacy wrapper
 * wc_ecc_import_x963_ex (called by wc_ecc_import_x963()) must pass untrusted=1
 * to wc_ecc_import_x963_ex2 so that ECIES, PKCS#7 KARI, and EVP ECDH callers
 * validate that the imported point actually lies on the curve. Without that,
 * an attacker can feed a point from a weak twist and leak the victim's private
 * scalar modulo small primes (Biehl-Meyer-Mueller).
 */
int test_wc_ecc_import_x963_off_curve(void)
{
    EXPECT_DECLS;
/* point-on-curve validation inside wc_ecc_import_x963 is raw math stripped
 * by WOLF_CRYPTO_CB_ONLY_ECC; swdev cannot reach below the dispatch layer. */
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    !defined(NO_ECC256) && !defined(NO_ECC_SECP) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && !defined(HAVE_SELFTEST) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC)
    ecc_key pubKey;
    /* Uncompressed X9.63 P-256 point: 0x04 || Gx || Gy with the last byte
     * of Gy flipped by 1. Gx/Gy are the NIST P-256 generator coordinates;
     * modifying a single bit of Gy produces a point that is not on the
     * curve, so wc_ecc_import_x963 must reject it. */
    static const byte offCurveX963[] = {
        0x04,
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47,
        0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
        0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0,
        0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
        0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B,
        0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
        0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE,
        0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF4
    };

    /* CarryN: the square has a carry pending in an N-bit digit of the small
     * SP C product */
    static const byte p256Carry52[] = {
        0x04,
        0x83, 0xA0, 0x4E, 0x54, 0xA5, 0x2D, 0x77, 0x20,
        0x1C, 0xD8, 0x32, 0xAD, 0x0E, 0x25, 0x91, 0x20,
        0xC8, 0x53, 0xDC, 0xB7, 0x58, 0xDF, 0xBA, 0xB0,
        0x5F, 0x81, 0x50, 0xA4, 0xAF, 0x15, 0xAC, 0x32,
        0x7A, 0xA4, 0x6B, 0xE3, 0x8C, 0x06, 0xEB, 0xE6,
        0x50, 0x0C, 0xD3, 0xBA, 0xEB, 0x52, 0xE3, 0x11,
        0xC1, 0x4D, 0xDC, 0x5D, 0xB4, 0x4D, 0x1C, 0x0F,
        0xA4, 0x9C, 0xE2, 0x9B, 0x70, 0xC3, 0xE7, 0xB8
    };
    static const byte p256Carry29[] = {
        0x04,
        0x5A, 0xB7, 0xB6, 0x8B, 0xF0, 0xB6, 0xC5, 0x91,
        0x66, 0x1A, 0x5E, 0x9F, 0xBA, 0x93, 0xE9, 0x4B,
        0xA2, 0x04, 0x76, 0xD6, 0x24, 0x5C, 0xE5, 0xD5,
        0xF8, 0xF7, 0xB0, 0x07, 0x5D, 0x24, 0x64, 0x88,
        0x87, 0x8C, 0x98, 0x37, 0x27, 0x32, 0x95, 0x36,
        0x0A, 0xC2, 0x2F, 0xAE, 0x42, 0xED, 0x99, 0x87,
        0xFD, 0x48, 0x44, 0x8D, 0xE3, 0x00, 0x86, 0xD3,
        0x5E, 0x33, 0x10, 0x4F, 0xA9, 0x35, 0xA9, 0x76
    };
#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 384
    static const byte p384Carry55[] = {
        0x04,
        0x84, 0x6D, 0xCF, 0xE5, 0x0B, 0x9C, 0xFD, 0x32,
        0xA5, 0x99, 0x25, 0xE6, 0x99, 0xDF, 0xBC, 0xDF,
        0x01, 0xC0, 0x23, 0x86, 0x6A, 0xBE, 0x34, 0x63,
        0xA4, 0xC9, 0xB0, 0x64, 0x7C, 0x3C, 0xBC, 0xD6,
        0xB0, 0xBA, 0x1A, 0x5B, 0xC9, 0xBA, 0xFC, 0xD0,
        0x34, 0x11, 0x7A, 0x79, 0x86, 0x3A, 0x7D, 0x5D,
        0x90, 0x7D, 0x32, 0xB2, 0xCB, 0x8E, 0x86, 0xBB,
        0xCA, 0xB5, 0x0B, 0x58, 0x6F, 0x7C, 0x12, 0x49,
        0xB2, 0x8B, 0x5D, 0x2B, 0x84, 0x60, 0xCF, 0xB9,
        0xC8, 0xA0, 0x88, 0x5C, 0xA8, 0x64, 0x3B, 0xD4,
        0x79, 0xF4, 0x42, 0x81, 0x63, 0x86, 0x59, 0x93,
        0x7F, 0xCE, 0x8F, 0xB1, 0x0C, 0x09, 0xF4, 0x55
    };
    static const byte p384Carry26[] = {
        0x04,
        0x6B, 0xEC, 0xD9, 0xA7, 0xFF, 0x46, 0x4B, 0x4E,
        0xCD, 0x41, 0xB9, 0x51, 0x2F, 0xDC, 0xCA, 0x70,
        0x7B, 0x7C, 0x66, 0x56, 0x1E, 0xF5, 0x85, 0x6A,
        0xB9, 0x8C, 0xBE, 0x48, 0x56, 0x06, 0x01, 0x1F,
        0x73, 0xA4, 0xAF, 0x76, 0x84, 0x2E, 0x25, 0xF0,
        0xE4, 0xFF, 0x2E, 0x9E, 0x99, 0x6F, 0x78, 0x5C,
        0x2D, 0x66, 0x9F, 0x91, 0x50, 0xCB, 0xAC, 0xE0,
        0x10, 0x2D, 0x15, 0xA1, 0xB4, 0x8A, 0xCA, 0x34,
        0x4C, 0x17, 0xA9, 0xC9, 0xDE, 0x67, 0xD7, 0x9B,
        0x1F, 0xF3, 0xFB, 0xF6, 0x31, 0xA8, 0xAD, 0x30,
        0x5B, 0x83, 0x2A, 0x33, 0x9A, 0xB7, 0xA3, 0x40,
        0xD8, 0x84, 0x29, 0x23, 0x57, 0xC7, 0xED, 0xB2
    };
#endif
#if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 521
    static const byte p521Carry58[] = {
        0x04,
        0x01, 0x35, 0x15, 0x00, 0x7F, 0x1E, 0x98, 0x47,
        0xF0, 0x9E, 0x69, 0x64, 0x13, 0x91, 0x0C, 0xBC,
        0x01, 0xA2, 0xAE, 0x4E, 0x18, 0xBB, 0x9A, 0xB9,
        0x21, 0x93, 0x0D, 0x91, 0xD7, 0xE2, 0xF1, 0x6D,
        0xC8, 0x6C, 0x0B, 0x19, 0x97, 0x62, 0x9E, 0x06,
        0xF3, 0x98, 0x67, 0x00, 0xA0, 0x53, 0x40, 0x4A,
        0xE3, 0x34, 0x5E, 0x43, 0x32, 0x5C, 0x76, 0x53,
        0x33, 0xE4, 0x17, 0x8A, 0xC6, 0x41, 0x19, 0xDF,
        0x78, 0x3C,
        0x00, 0x81, 0x41, 0x3F, 0x22, 0xAD, 0x71, 0x89,
        0x2E, 0xEA, 0x26, 0xAD, 0x0E, 0x6C, 0xDE, 0xAD,
        0x88, 0x5D, 0xB7, 0x8E, 0xB1, 0x4B, 0x38, 0xF2,
        0xA2, 0x6F, 0x24, 0x49, 0x70, 0x49, 0x94, 0x77,
        0xEC, 0xA8, 0x6F, 0x0F, 0x73, 0x1C, 0x02, 0x39,
        0xEF, 0xF9, 0x1C, 0xAF, 0xA6, 0x10, 0x6D, 0xE8,
        0x6C, 0x9F, 0xF2, 0x17, 0x3F, 0xC7, 0x32, 0x1F,
        0x35, 0x9F, 0xEF, 0xBF, 0x80, 0x35, 0x1E, 0x0A,
        0x0A, 0x78
    };
    static const byte p521Carry25[] = {
        0x04,
        0x00, 0xC4, 0xC9, 0xCC, 0x2E, 0xA4, 0x10, 0x03,
        0x7D, 0x80, 0x02, 0x4D, 0x7D, 0xAF, 0x27, 0xDD,
        0xA1, 0x37, 0x63, 0xA1, 0x16, 0x48, 0x43, 0x30,
        0x98, 0xDD, 0x04, 0x7F, 0xDA, 0x0F, 0xD6, 0xBA,
        0x3A, 0x0D, 0xD8, 0x2A, 0x58, 0x4F, 0xF8, 0x81,
        0xF8, 0xED, 0xAF, 0xDA, 0xA5, 0x08, 0x13, 0xB3,
        0x91, 0x6C, 0x7C, 0xE7, 0x30, 0x08, 0xB0, 0xBE,
        0xB9, 0xB5, 0x4D, 0x84, 0x88, 0x1C, 0x7F, 0x62,
        0xFD, 0x2D,
        0x01, 0xEF, 0x8E, 0x6B, 0x21, 0x16, 0xED, 0xFB,
        0x5A, 0xA0, 0xFE, 0x41, 0xC3, 0x7E, 0x92, 0x47,
        0xA7, 0x17, 0xAA, 0x2F, 0xB4, 0x5E, 0x5C, 0xD0,
        0x21, 0x5E, 0x29, 0x58, 0x4A, 0xA0, 0xF1, 0x36,
        0xAB, 0xDD, 0x68, 0x8D, 0x7A, 0x5A, 0x99, 0x8E,
        0x62, 0x3A, 0xF8, 0x9A, 0xCF, 0x64, 0xBA, 0xD4,
        0x9F, 0x8F, 0x72, 0x56, 0x33, 0x3B, 0x5E, 0x93,
        0x50, 0x09, 0xDD, 0xBE, 0x5C, 0x08, 0xD9, 0x30,
        0x67, 0xDE
    };
    /* BorrowXN, BorrowYN: x^2 or y^2 loses a borrow in the P-521 division
     * with N-bit digits */
    static const byte p521BorrowX58[] = {
        0x04,
        0x00, 0x00, 0x00, 0x00, 0x47, 0x8D, 0xDE, 0x6E,
        0x5F, 0xD2, 0x9F, 0x05, 0x7C, 0xE7, 0x30, 0x18,
        0x17, 0x3B, 0x72, 0x0D, 0x04, 0x20, 0x89, 0xDA,
        0xFC, 0xE8, 0x9C, 0x94, 0x7E, 0x1B, 0x1A, 0x84,
        0x74, 0x30, 0x63, 0xA5, 0x49, 0xD9, 0xFC, 0x2C,
        0x54, 0xF4, 0x9E, 0xDF, 0xC0, 0xD1, 0xC1, 0x16,
        0xD6, 0xFC, 0x60, 0x9F, 0xC0, 0x62, 0x1B, 0xC2,
        0x4A, 0x10, 0x0C, 0x00, 0xB0, 0x75, 0x92, 0xE9,
        0x03, 0xCC,
        0x00, 0x11, 0xFD, 0x40, 0x17, 0x81, 0xF8, 0x74,
        0x12, 0x88, 0xDF, 0xDE, 0x0B, 0x76, 0xBC, 0x05,
        0xED, 0xBB, 0xFC, 0x30, 0xA1, 0xF5, 0x3F, 0xBD,
        0x38, 0x07, 0x73, 0x64, 0xA5, 0x02, 0xED, 0x9D,
        0xA7, 0x78, 0x27, 0xC6, 0xB6, 0xA3, 0x55, 0x53,
        0xE7, 0x37, 0x66, 0x6B, 0x51, 0x02, 0xC2, 0xF7,
        0x4F, 0xAE, 0xB9, 0x10, 0x16, 0x2D, 0xC6, 0x81,
        0x6F, 0x79, 0x94, 0xF5, 0x7C, 0xF5, 0xA1, 0x1C,
        0x62, 0xC6
    };
    static const byte p521BorrowY58[] = {
        0x04,
        0x00, 0xFF, 0xE6, 0x24, 0x38, 0x1C, 0x64, 0x1B,
        0xA4, 0x6D, 0x32, 0x11, 0x03, 0x14, 0x65, 0x4A,
        0x5D, 0x72, 0x8E, 0x59, 0xAE, 0x99, 0x8C, 0x57,
        0x43, 0x84, 0x01, 0x15, 0x03, 0x83, 0x54, 0x23,
        0xA7, 0x27, 0x1E, 0x96, 0x80, 0x1C, 0xF8, 0xFF,
        0xDC, 0x20, 0x2B, 0x10, 0x8E, 0xC4, 0x47, 0x63,
        0x3D, 0xEF, 0xC9, 0x40, 0x7B, 0x0E, 0x31, 0xD8,
        0x01, 0x97, 0x60, 0x16, 0x09, 0xCF, 0xE5, 0xA7,
        0x90, 0x0D,
        0x00, 0x02, 0xD4, 0x13, 0xCC, 0xCF, 0xE7, 0x79,
        0x92, 0x11, 0x65, 0xF6, 0x26, 0xCE, 0x02, 0x6C,
        0x37, 0x49, 0x74, 0x35, 0x1C, 0x0B, 0x3B, 0x4E,
        0x03, 0xA0, 0x90, 0x47, 0x57, 0xD7, 0x6C, 0x36,
        0x7F, 0xBA, 0xC5, 0x8D, 0xFB, 0x10, 0xBF, 0x54,
        0x81, 0x51, 0x2B, 0xD9, 0x3D, 0x0F, 0xE0, 0x47,
        0x46, 0x05, 0xE9, 0x13, 0x7F, 0x9C, 0x61, 0x79,
        0xC2, 0xD3, 0xC8, 0xA3, 0x62, 0x5C, 0x64, 0xAD,
        0x7B, 0xC9
    };
    static const byte p521BorrowX25[] = {
        0x04,
        0x00, 0x01, 0xA8, 0x87, 0x29, 0x3F, 0xD6, 0xF3,
        0x41, 0x68, 0xEF, 0x24, 0xF1, 0x98, 0x72, 0x15,
        0xA6, 0x5D, 0x94, 0xDD, 0x2D, 0x22, 0xA9, 0x8B,
        0x70, 0x63, 0x2A, 0x83, 0xE6, 0x8C, 0x74, 0xF2,
        0x8F, 0x34, 0xA7, 0xCD, 0x88, 0xE4, 0x08, 0x04,
        0xD0, 0x18, 0x71, 0xE9, 0xBB, 0xAF, 0x8A, 0xA9,
        0xC2, 0xE3, 0x24, 0x49, 0x10, 0xB1, 0x93, 0xC4,
        0x7D, 0x98, 0x20, 0xC9, 0x0E, 0xDC, 0x7F, 0x75,
        0x9C, 0x61,
        0x01, 0x4B, 0xB7, 0xC1, 0x81, 0x4A, 0xAC, 0xE5,
        0x5E, 0x1C, 0x62, 0x1A, 0xC1, 0xD5, 0x4D, 0xA9,
        0xD8, 0xB7, 0x24, 0x4F, 0xE2, 0x5F, 0x27, 0xBC,
        0x1F, 0x06, 0x84, 0x3C, 0xE8, 0x1E, 0xE6, 0xD2,
        0x95, 0xA6, 0xDD, 0x67, 0x10, 0x0B, 0x29, 0xAB,
        0x09, 0x37, 0xAB, 0x29, 0xCA, 0x7E, 0x69, 0x7A,
        0xAA, 0xE2, 0x28, 0x33, 0xA9, 0x58, 0x74, 0x2C,
        0xC3, 0xA1, 0x4E, 0x1F, 0xAB, 0x47, 0xB3, 0x8D,
        0x4A, 0x86
    };
    static const byte p521BorrowY25[] = {
        0x04,
        0x00, 0x10, 0x0E, 0x8A, 0x0E, 0xBD, 0x4B, 0x9C,
        0xCE, 0x3C, 0x9F, 0xBA, 0x13, 0x6D, 0x58, 0x30,
        0x1F, 0x15, 0x57, 0x43, 0xE4, 0x65, 0x83, 0xD3,
        0x79, 0x4F, 0xD0, 0x70, 0x1D, 0x2A, 0x8C, 0xC6,
        0xC9, 0xBB, 0x2D, 0xD4, 0x25, 0x2D, 0xD6, 0x63,
        0x05, 0xC5, 0xE1, 0x1E, 0xCA, 0x01, 0x14, 0x75,
        0xAF, 0x76, 0x7E, 0x6A, 0xAB, 0x82, 0x6B, 0xE0,
        0xEE, 0xAE, 0xB2, 0x80, 0x7E, 0x76, 0xDE, 0x2B,
        0x3A, 0xD1,
        0x00, 0x67, 0x03, 0x1B, 0x4A, 0xFF, 0x2B, 0xA3,
        0x05, 0x8B, 0x13, 0x17, 0x5E, 0x35, 0x8B, 0xDE,
        0x29, 0xF4, 0xB5, 0x18, 0x66, 0x97, 0x02, 0x24,
        0xFF, 0x7E, 0x68, 0xBA, 0x3F, 0x13, 0x54, 0x91,
        0xBE, 0xB4, 0x9D, 0x96, 0x4B, 0x43, 0x1F, 0x23,
        0x21, 0x0B, 0xC9, 0xFF, 0xA3, 0x8D, 0x0D, 0x8E,
        0xD6, 0x79, 0xFC, 0xF9, 0x5D, 0xBD, 0xAC, 0x4A,
        0x11, 0xEF, 0x8B, 0xBF, 0xE3, 0x18, 0x66, 0x4F,
        0x9B, 0x1B
    };
    /* DivNN: x^2/x^3 hits a top word equal to the divisor in the P-521
     * division with NN-bit words; ValidNN is on the curve */
#if !defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_521)
    static const byte p521Div64Valid[] = {
        0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x25, 0xA7, 0x3F, 0xBA, 0x8E, 0x42,
        0x8A, 0xF8,
        0x01, 0xEA, 0xC7, 0xB1, 0xA3, 0x8A, 0x5B, 0x97,
        0xE5, 0x10, 0x3C, 0xE2, 0x06, 0x49, 0x8A, 0xFF,
        0x20, 0xE7, 0x6D, 0xD8, 0xD7, 0x18, 0x3A, 0xF8,
        0x41, 0xF0, 0x4C, 0x81, 0xE7, 0x9D, 0x0A, 0x6B,
        0xC3, 0xB0, 0xD6, 0xF6, 0xF8, 0x2C, 0x96, 0x50,
        0x53, 0x30, 0x3C, 0x68, 0x28, 0x34, 0x0F, 0xCF,
        0x67, 0xB4, 0xB0, 0x98, 0xEE, 0xD5, 0x39, 0xD6,
        0xB7, 0xC9, 0x2C, 0x66, 0x58, 0x65, 0x20, 0x59,
        0x36, 0x65
    };
#endif
    static const byte p521Div64Off[] = {
        0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x25, 0xA7, 0x3F, 0xBB, 0x8E, 0x42, 0x8A,
        0xF8, 0x00,
        0x00, 0x06, 0xEA, 0x1A, 0x8F, 0xDC, 0xF9, 0xCD,
        0x54, 0x28, 0x02, 0x12, 0xC6, 0x70, 0xA1, 0x58,
        0x8B, 0x22, 0x5A, 0x75, 0x58, 0x30, 0x72, 0xBD,
        0xA9, 0x51, 0xE9, 0x3C, 0x66, 0x3E, 0x5E, 0x35,
        0xB1, 0xB1, 0x1A, 0xD2, 0x99, 0xF8, 0x1A, 0x1E,
        0xDC, 0xAB, 0xD3, 0x8A, 0x52, 0x8B, 0xCA, 0xFD,
        0xB5, 0x6C, 0x61, 0x15, 0x7F, 0xC3, 0x44, 0x93,
        0xEC, 0x3B, 0x12, 0x11, 0xEC, 0x29, 0x2E, 0xD5,
        0x94, 0xB8
    };
#if !defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_521)
    static const byte p521Div32Valid[] = {
        0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x16, 0xA0, 0x9E,
        0x66, 0x73, 0xEB, 0x7D, 0x5D, 0x48, 0xBD, 0xB7,
        0x21, 0x57, 0xBF, 0xFB, 0xC0, 0x32, 0x1D, 0x47,
        0x0D, 0x87, 0x31, 0x9E, 0x9D, 0x9E, 0x4D, 0x9D,
        0x48, 0x0A, 0x9A, 0xEF, 0x31, 0x86, 0x86, 0xAC,
        0xCB, 0xB8, 0x92, 0x43, 0x95, 0xAF, 0xF6, 0x8D,
        0x4A, 0x83,
        0x01, 0xD2, 0xF4, 0xE0, 0x60, 0xC0, 0x80, 0xF4,
        0x91, 0x3F, 0xBC, 0x04, 0x9F, 0xFD, 0x3B, 0x4A,
        0x68, 0xBB, 0xCF, 0x9B, 0xE8, 0xD0, 0x24, 0x6F,
        0xBC, 0x15, 0xC6, 0xB8, 0x49, 0x5D, 0x29, 0xE9,
        0x00, 0x17, 0x84, 0x6B, 0x2D, 0x33, 0x82, 0x3F,
        0xF4, 0xDE, 0xBC, 0x9B, 0xB3, 0x51, 0x5A, 0xAF,
        0x81, 0x86, 0xA6, 0x07, 0x1B, 0x84, 0xB4, 0xEE,
        0xBB, 0x9F, 0x5E, 0x94, 0xBA, 0x39, 0x9D, 0xE2,
        0x52, 0x1E
    };
#endif
    static const byte p521Div32Off[] = {
        0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x16, 0xA0, 0x9E,
        0x66, 0x73, 0xEB, 0x7D, 0x5D, 0x48, 0xBD, 0xB7,
        0x21, 0x57, 0xBF, 0xFB, 0xC0, 0x32, 0x1D, 0x47,
        0x0D, 0x87, 0x31, 0x9E, 0x9D, 0x9E, 0x4D, 0x9D,
        0x48, 0x0A, 0x9A, 0xEF, 0x31, 0x86, 0x86, 0xAC,
        0xCB, 0xB8, 0x92, 0x43, 0x95, 0xAF, 0xF6, 0x8D,
        0x4A, 0x82, 0xB5, 0x39, 0x98, 0x73, 0x0D, 0xEE,
        0xEF, 0x00,
        0x01, 0xF2, 0xCD, 0x76, 0xD6, 0xA4, 0x8F, 0xFC,
        0xA3, 0x6F, 0xF9, 0xF4, 0x43, 0xE4, 0x09, 0x62,
        0x82, 0x44, 0xC3, 0xB8, 0x5F, 0x2F, 0xC3, 0x21,
        0x25, 0x40, 0x9B, 0x71, 0x83, 0x1E, 0x12, 0x93,
        0x4B, 0xCA, 0x5E, 0xCC, 0xDC, 0x27, 0x22, 0x31,
        0x4A, 0x26, 0xB3, 0xA5, 0xF7, 0x41, 0x92, 0xE7,
        0xFD, 0x7B, 0xB9, 0x9D, 0xEF, 0xE7, 0xF1, 0x8C,
        0x55, 0x37, 0x0A, 0x16, 0x25, 0x55, 0x74, 0x19,
        0x32, 0x11
    };
#endif
    static const struct {
        int         curveId;
        const byte* point;
        word32      pointSz;
    } offCurve[] = {
        { ECC_SECP256R1, p256Carry52, (word32)sizeof(p256Carry52) },
        { ECC_SECP256R1, p256Carry29, (word32)sizeof(p256Carry29) },
#if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 384
        { ECC_SECP384R1, p384Carry55, (word32)sizeof(p384Carry55) },
        { ECC_SECP384R1, p384Carry26, (word32)sizeof(p384Carry26) },
#endif
#if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 521
        { ECC_SECP521R1, p521Carry58, (word32)sizeof(p521Carry58) },
        { ECC_SECP521R1, p521Carry25, (word32)sizeof(p521Carry25) },
        { ECC_SECP521R1, p521BorrowX58, (word32)sizeof(p521BorrowX58) },
        { ECC_SECP521R1, p521BorrowY58, (word32)sizeof(p521BorrowY58) },
        { ECC_SECP521R1, p521BorrowX25, (word32)sizeof(p521BorrowX25) },
        { ECC_SECP521R1, p521BorrowY25, (word32)sizeof(p521BorrowY25) },
        { ECC_SECP521R1, p521Div64Off, (word32)sizeof(p521Div64Off) },
        { ECC_SECP521R1, p521Div32Off, (word32)sizeof(p521Div32Off) },
#endif
    };
    int i;

    XMEMSET(&pubKey, 0, sizeof(ecc_key));

    ExpectIntEQ(wc_ecc_init(&pubKey), 0);

    /* Importing an off-curve point must fail. wc_ecc_import_x963() calls
     * wc_ecc_import_x963_ex() which ultimately calls wc_ecc_import_x963_ex2()
     * with the required untrusted=1 flag. */
    ExpectIntNE(wc_ecc_import_x963(offCurveX963, (word32)sizeof(offCurveX963),
                                   &pubKey), 0);

    wc_ecc_free(&pubKey);

    for (i = 0; i < (int)(sizeof(offCurve) / sizeof(offCurve[0])); i++) {
        XMEMSET(&pubKey, 0, sizeof(ecc_key));
        ExpectIntEQ(wc_ecc_init(&pubKey), 0);
        ExpectIntNE(wc_ecc_import_x963_ex(offCurve[i].point,
            offCurve[i].pointSz, &pubKey, offCurve[i].curveId), 0);
        wc_ecc_free(&pubKey);
    }

#if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 521 && \
    (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_521))
    XMEMSET(&pubKey, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(p521Div64Valid,
        (word32)sizeof(p521Div64Valid), &pubKey, ECC_SECP521R1), 0);
    wc_ecc_free(&pubKey);

    XMEMSET(&pubKey, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(p521Div32Valid,
        (word32)sizeof(p521Div32Valid), &pubKey, ECC_SECP521R1), 0);
    wc_ecc_free(&pubKey);
#endif

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_import_x963_off_curve */

/*
 * testing wc_ecc_import_x963() rejects a point whose ordinates are not the
 * size of the curve.
 *
 * _ecc_import_x963_ex2() took the ordinate size from the input length, so a
 * P-256 point carrying 64-byte ordinates became a P-256 key holding 512-bit
 * ordinates. SP builds accepted it because sp_ecc_is_point_256() looked only
 * at the low limbs, and wolfSSL_EC_POINT_point2hex() then wrote before its
 * buffer.
 */
int test_wc_ecc_import_x963_oversized(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_ECC_KEY_EXPORT) && \
    !defined(NO_ECC256) && !defined(NO_ECC_SECP) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && !defined(HAVE_SELFTEST) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC)
    ecc_key pubKey;
    byte    out[80];
    word32  outLen = (word32)sizeof(out);
    /* The P-256 generator, canonically encoded. */
    static const byte canonX963[] = {
        0x04,
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47,
        0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
        0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0,
        0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
        0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B,
        0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
        0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE,
        0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5
    };
    /* The same point with each ordinate left-padded to 64 bytes. The
     * zero byte below each ordinate keeps the truncated point on the curve
     * for the 5 x 52-bit back end, so the padding alone decides the result. */
    static const byte oversizedX963[] = {
        0x04,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
        0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x00,
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47,
        0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2,
        0x77, 0x03, 0x7D, 0x81, 0x2D, 0xEB, 0x33, 0xA0,
        0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,
        0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x00,
        0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B,
        0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16,
        0x2B, 0xCE, 0x33, 0x57, 0x6B, 0x31, 0x5E, 0xCE,
        0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5
    };

    XMEMSET(&pubKey, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(canonX963, (word32)sizeof(canonX963),
        &pubKey, ECC_SECP256R1), 0);
    ExpectIntEQ(wc_ecc_export_x963(&pubKey, out, &outLen), 0);
    ExpectIntEQ(outLen, (word32)sizeof(canonX963));
    wc_ecc_free(&pubKey);

    XMEMSET(&pubKey, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(oversizedX963,
        (word32)sizeof(oversizedX963), &pubKey, ECC_SECP256R1),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    wc_ecc_free(&pubKey);

    /* The size-based curve lookup must reject it as well. */
    XMEMSET(&pubKey, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntNE(wc_ecc_import_x963(oversizedX963,
        (word32)sizeof(oversizedX963), &pubKey), 0);
    wc_ecc_free(&pubKey);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_import_x963_oversized */

/*
 * testing wc_ecc_import_x963() rejects an ordinate that is not less than the
 * field prime.
 *
 * sp_ecc_is_point_256/384/521() reduced the ordinates implicitly, so SP builds
 * accepted the non-canonical encoding 04 || (x + p) || y of a valid point that
 * every other back end, and SEC 1 section 2.3.4, rejects.
 */
int test_wc_ecc_import_x963_non_canonical(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    !defined(NO_ECC256) && !defined(NO_ECC_SECP) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(7,0)) && !defined(HAVE_SELFTEST) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC)
    ecc_key pubKey;
    /* P-256 point (5, y). */
    static const byte canonX963[] = {
        0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        0x45, 0x92, 0x43, 0xB9, 0xAA, 0x58, 0x18, 0x06,
        0xFE, 0x91, 0x3B, 0xCE, 0x99, 0x81, 0x7A, 0xDE,
        0x11, 0xCA, 0x50, 0x3C, 0x64, 0xD9, 0xA3, 0xC5,
        0x33, 0x41, 0x5C, 0x08, 0x32, 0x48, 0xFB, 0xCC
    };
    /* The same point with x replaced by x + p; still 32 bytes wide. */
    static const byte nonCanonX963[] = {
        0x04,
        0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04,
        0x45, 0x92, 0x43, 0xB9, 0xAA, 0x58, 0x18, 0x06,
        0xFE, 0x91, 0x3B, 0xCE, 0x99, 0x81, 0x7A, 0xDE,
        0x11, 0xCA, 0x50, 0x3C, 0x64, 0xD9, 0xA3, 0xC5,
        0x33, 0x41, 0x5C, 0x08, 0x32, 0x48, 0xFB, 0xCC
    };

    XMEMSET(&pubKey, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(canonX963, (word32)sizeof(canonX963),
        &pubKey, ECC_SECP256R1), 0);
    wc_ecc_free(&pubKey);

    XMEMSET(&pubKey, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    ExpectIntEQ(wc_ecc_import_x963_ex(nonCanonX963,
        (word32)sizeof(nonCanonX963), &pubKey, ECC_SECP256R1),
        WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    wc_ecc_free(&pubKey);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_import_x963_non_canonical */

#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(WOLFSSL_CUSTOM_CURVES) && defined(WOLFSSL_VALIDATE_ECC_IMPORT) && \
    !defined(WOLFSSL_SP_MATH) && !defined(NO_ECC_CHECK_PUBKEY_ORDER) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_NO_ECC_SW) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_SILABS_SE_ACCEL) && \
    !defined(WOLFSSL_SE050) && !defined(WOLFSSL_STM32_PKA) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLFSSL_NO_MALLOC) && \
    defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WOLFSSL_HAVE_SP_ECC) && !defined(NO_ECC_SECP) && \
    (((!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
      ECC_MIN_KEY_SZ <= 256) || \
     ((defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
      ECC_MIN_KEY_SZ <= 384) || \
     ((defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
      ECC_MIN_KEY_SZ <= 521))
    #define TEST_ECC_CHECK_GENERATOR_PAIR
#endif

#ifdef TEST_ECC_CHECK_GENERATOR_PAIR
static int ecc_check_generator_pair(int curveId)
{
    EXPECT_DECLS;
    const ecc_set_type* dp = wc_ecc_get_curve_params(
        wc_ecc_get_curve_idx(curveId));
    ecc_set_type custom;
    ecc_key key;
    mp_int prime;

    ExpectNotNull(dp);
    if (dp != NULL) {
        XMEMSET(&key, 0, sizeof(key));
        XMEMSET(&prime, 0, sizeof(prime));
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(mp_init(&prime), MP_OKAY);

        /* The named curve checks the public-only key and then the pair. */
        ExpectIntEQ(wc_ecc_import_raw_ex(&key, dp->Gx, dp->Gy, NULL,
            curveId), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&key, dp->Gx, dp->Gy, "01",
            curveId), 0);

        /* The same pair as a custom curve skips the named SP dispatch. */
        custom = *dp;
        custom.id = ECC_CURVE_CUSTOM;
        ExpectIntEQ(wc_ecc_set_custom_curve(&key, &custom), 0);
        ExpectIntEQ(wc_ecc_check_key(&key), 0);

        /* -G is valid and shares G's x coordinate, but differs in y. */
        ExpectIntEQ(mp_read_radix(&prime, dp->prime, MP_RADIX_HEX), MP_OKAY);
        ExpectIntEQ(mp_sub(&prime, key.pubkey.y, key.pubkey.y), MP_OKAY);
        ExpectIntEQ(wc_ecc_check_key(&key), WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));

        /* 2G differs from G in x, so the first comparison rejects it. */
        ExpectIntEQ(wc_ecc_import_raw_ex(&key, dp->Gx, dp->Gy, "02",
            ECC_CURVE_CUSTOM), WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));

        mp_clear(&prime);
        wc_ecc_free(&key);
    }
    return EXPECT_RESULT();
}
#endif

int test_ecc_check_privkey_gen_DecisionCoverage(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECC_CHECK_GENERATOR_PAIR
    #if (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 256
    ExpectIntEQ(ecc_check_generator_pair(ECC_SECP256R1), TEST_SUCCESS);
    #endif
    #if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 384
    ExpectIntEQ(ecc_check_generator_pair(ECC_SECP384R1), TEST_SUCCESS);
    #endif
    #if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
        ECC_MIN_KEY_SZ <= 521
    ExpectIntEQ(ecc_check_generator_pair(ECC_SECP521R1), TEST_SUCCESS);
    #endif
#endif
    return EXPECT_RESULT();
}

int test_wc_ecc_import_point_der_ex_DecisionCoverage(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_COMP_KEY) && !defined(WOLFSSL_HAVE_SP_ECC) && \
    !defined(WOLFSSL_SP_MATH) && !defined(WOLFSSL_NO_ECC_SW) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(NO_ECC_SECP) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
    byte compressed[33] = { ECC_POINT_COMP_EVEN };
    ecc_point* pt = NULL;
    int idx = wc_ecc_get_curve_idx(ECC_SECP256R1);

    ExpectNotNull(pt = wc_ecc_new_point());

    /* P-256 square roots for x = 5 and x = 6 have opposite parity.
     * Hold the requested parity even to toggle the even-root condition. */
    compressed[32] = 5;
    ExpectIntEQ(wc_ecc_import_point_der_ex(compressed, sizeof(compressed),
        idx, pt, 0), 0);
#ifdef WOLFSSL_PUBLIC_MP
    ExpectIntEQ(mp_isodd(pt->y), MP_NO);
#endif
    ExpectIntEQ(wc_ecc_point_is_on_curve(pt, idx), 0);

    compressed[32] = 6;
    ExpectIntEQ(wc_ecc_import_point_der_ex(compressed, sizeof(compressed),
        idx, pt, 0), 0);
#ifdef WOLFSSL_PUBLIC_MP
    ExpectIntEQ(mp_isodd(pt->y), MP_NO);
#endif
    ExpectIntEQ(wc_ecc_point_is_on_curve(pt, idx), 0);
    wc_ecc_del_point(pt);
#endif
    return EXPECT_RESULT();
}

int test_ecc_import_x963_custom_DecisionCoverage(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_COMP_KEY) && defined(WOLFSSL_CUSTOM_CURVES) && \
    defined(WOLFSSL_VALIDATE_ECC_IMPORT) && !defined(WOLFSSL_SP_MATH) && \
    !defined(WOLFSSL_NO_ECC_SW) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_ATECC508A) && \
    !defined(WOLFSSL_ATECC608A) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(WOLFSSL_SILABS_SE_ACCEL) && !defined(WOLFSSL_SE050) && \
    !defined(WOLFSSL_STM32_PKA) && !defined(WOLFSSL_KCAPI_ECC) && \
    !defined(NO_ECC_SECP) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
    byte compressed[33] = { ECC_POINT_COMP_EVEN };
    const ecc_set_type* dp = wc_ecc_get_curve_params(
        wc_ecc_get_curve_idx(ECC_SECP256R1));
    ecc_set_type custom;
    ecc_set_type composite;
    ecc_key key;

    ExpectNotNull(dp);
    if (dp != NULL) {
        XMEMSET(&key, 0, sizeof(key));
        ExpectIntEQ(wc_ecc_init(&key), 0);
        custom = *dp;
        custom.id = ECC_CURVE_CUSTOM;
        composite = custom;
    #ifdef WOLFSSL_ECC_CURVE_STATIC
        XMEMCPY(composite.prime, "0F", sizeof("0F"));
    #else
        composite.prime = "0F";
    #endif

        /* The same x coordinate succeeds under the named and custom prime. */
        compressed[32] = 5;
        ExpectIntEQ(wc_ecc_import_x963_ex(compressed, sizeof(compressed),
            &key, ECC_SECP256R1), 0);
        ExpectIntEQ(wc_ecc_set_custom_curve(&key, &custom), 0);
        ExpectIntEQ(wc_ecc_import_x963_ex(compressed, sizeof(compressed),
            &key, ECC_CURVE_CUSTOM), 0);
#ifdef WOLFSSL_PUBLIC_MP
        ExpectIntEQ(mp_isodd(key.pubkey.y), MP_NO);
#endif

        compressed[32] = 6;
        ExpectIntEQ(wc_ecc_import_x963_ex(compressed, sizeof(compressed),
            &key, ECC_CURVE_CUSTOM), 0);
#ifdef WOLFSSL_PUBLIC_MP
        ExpectIntEQ(mp_isodd(key.pubkey.y), MP_NO);
#endif

        /* Only the modulus changes. The primality check rejects 15. */
        ExpectIntEQ(wc_ecc_set_custom_curve(&key, &composite), 0);
        ExpectIntEQ(wc_ecc_import_x963_ex(compressed, sizeof(compressed),
            &key, ECC_CURVE_CUSTOM), WC_NO_ERR_TRACE(MP_VAL));

        wc_ecc_free(&key);
    }
#endif
    return EXPECT_RESULT();
}

/*
 * testing wc_ecc_import_private_key()
 */
int test_wc_ecc_import_private_key(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG)
    ecc_key key;
    ecc_key keyImp;
    WC_RNG  rng;
    byte    privKey[ECC_PRIV_KEY_BUF]; /* Raw private key.*/
    byte    x963Key[ECC_ASN963_MAX_BUF_SZ];
    word32  privKeySz = (word32)sizeof(privKey);
    word32  x963KeySz = (word32)sizeof(x963Key);
    int     ret;

    /* Init stack variables. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&keyImp, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(privKey, 0, privKeySz);
    XMEMSET(x963Key, 0, x963KeySz);
    PRIVATE_KEY_UNLOCK();

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_init(&keyImp), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, KEY48, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    PRIVATE_KEY_UNLOCK();
    ExpectIntEQ(wc_ecc_export_x963(&key, x963Key, &x963KeySz), 0);
    PRIVATE_KEY_LOCK();
    ExpectIntEQ(wc_ecc_export_private_only(&key, privKey, &privKeySz), 0);

    ExpectIntEQ(wc_ecc_import_private_key(privKey, privKeySz, x963Key,
        x963KeySz, &keyImp), 0);
    /* Pass in bad args. */
    ExpectIntEQ(wc_ecc_import_private_key(privKey, privKeySz, x963Key,
        x963KeySz, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_import_private_key(NULL, privKeySz, x963Key, x963KeySz,
        &keyImp), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(HAVE_SELFTEST) && !defined(WOLFSSL_CRYPTOCELL) && \
    !defined(WOLFSSL_SE050) && !defined(WOLFSSL_SILABS_SE_ACCEL) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !(defined(WOLF_CRYPTO_CB_SETKEY) && defined(WOLF_CRYPTO_CB_FIND))
    /* Rejecting a private scalar must also revoke private-key capability.
     * The device set-key path imports into a temporary key first, so a
     * rejected scalar never touches this key and its type stays as it was.
     * Use a fresh key: importing over a live one is not a supported path. */
    wc_ecc_free(&keyImp);
    ExpectIntEQ(wc_ecc_init(&keyImp), 0);
    XMEMSET(privKey, 0, privKeySz);
    ExpectIntEQ(wc_ecc_import_private_key(privKey, privKeySz, x963Key,
        x963KeySz, &keyImp), WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
    ExpectIntEQ(keyImp.type, ECC_PUBLICKEY);
    ExpectIntEQ(wc_ecc_import_private_key(privKey, privKeySz, NULL, 0,
        &keyImp), WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
    ExpectIntEQ(keyImp.type, 0);
#endif
    PRIVATE_KEY_LOCK();

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&keyImp);
    wc_ecc_free(&key);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_import_private_key */

/*
 * Testing wc_ecc_make_pub_ex() with private key d = n - 1 on secp256k1, whose
 * public key is -G. The timing-resistant ladder ends by adding two points
 * that are negatives of each other; the result must still be -G, including
 * when FP_ECC takes the secret scalar through its cached comb.
 */
int test_wc_ecc_make_pub_order_minus_1(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KOBLITZ) && \
    defined(HAVE_ECC_KEY_IMPORT) && defined(HAVE_ECC_KEY_EXPORT) && \
    !defined(WC_NO_RNG) && !defined(NO_ECC256) && \
    !defined(HAVE_SELFTEST) && !defined(NO_ECC_MAKE_PUB) && \
    !defined(WOLFSSL_NO_ECC_SW) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_CRYPTOCELL) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLFSSL_SILABS_SE_ACCEL) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(6,0,0))
    ecc_key key;
    WC_RNG  rng;
    /* secp256k1 order n, minus 1. */
    static const byte d[32] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
        0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x40
    };
    /* -G = (Gx, p - Gy). */
    static const byte expX[32] = {
        0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC,
        0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B, 0x07,
        0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9,
        0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98
    };
    static const byte expY[32] = {
        0xB7, 0xC5, 0x25, 0x88, 0xD9, 0x5C, 0x3B, 0x9A,
        0xA2, 0x5B, 0x04, 0x03, 0xF1, 0xEE, 0xF7, 0x57,
        0x02, 0xE8, 0x4B, 0xB7, 0x59, 0x7A, 0xAB, 0xE6,
        0x63, 0xB8, 0x2F, 0x6F, 0x04, 0xEF, 0x27, 0x77
    };
    byte    qx[32];
    byte    qy[32];
    word32  qxSz = (word32)sizeof(qx);
    word32  qySz = (word32)sizeof(qy);
    int     i;

    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_import_private_key_ex(d, (word32)sizeof(d), NULL, 0,
        &key, ECC_SECP256K1), 0);

    /* Repeat so an FP_ECC build would have warmed its cache for G. */
    for (i = 0; (i < 3) && EXPECT_SUCCESS(); i++) {
        PRIVATE_KEY_UNLOCK();
        ExpectIntEQ(wc_ecc_make_pub_ex(&key, NULL, &rng), 0);
        PRIVATE_KEY_LOCK();
        qxSz = (word32)sizeof(qx);
        qySz = (word32)sizeof(qy);
        ExpectIntEQ(wc_ecc_export_public_raw(&key, qx, &qxSz, qy, &qySz), 0);
        ExpectIntEQ(qxSz, sizeof(expX));
        ExpectIntEQ(qySz, sizeof(expY));
        ExpectBufEQ(qx, expX, sizeof(expX));
        ExpectBufEQ(qy, expY, sizeof(expY));
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_make_pub_order_minus_1 */

/*
 * Testing that FP_ECC gives the same public key once its table is built as
 * from the first, uncached, multiplications.
 */
int test_wc_ecc_fp_cached_matches_uncached(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(FP_ECC) && !defined(WOLFSSL_SP_MATH) && \
    defined(HAVE_ECC_KEY_IMPORT) && defined(HAVE_ECC_KEY_EXPORT) && \
    !defined(WC_NO_RNG) && !defined(NO_ECC256) && !defined(NO_ECC_SECP) && \
    !defined(HAVE_SELFTEST) && !defined(NO_ECC_MAKE_PUB) && \
    !defined(WOLFSSL_NO_ECC_SW) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_CRYPTOCELL) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLFSSL_SILABS_SE_ACCEL) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(6,0,0))
    ecc_key key;
    WC_RNG  rng;
    /* 1, 2, the top bit alone, the P-256 order - 1, and 2^43, for which with
     * the default FP_LUT the comb's accumulator equals the table entry being
     * added. */
    static const byte d[5][32] = {
        { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
          0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
          0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 },
        { 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
          0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        { 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
          0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
          0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
          0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x50 },
        { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
          0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0, 0, 0, 0, 0 }
    };
    byte    firstX[32];
    byte    firstY[32];
    byte    qx[32];
    byte    qy[32];
    word32  qxSz;
    word32  qySz;
    int     i;
    int     j;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; (i < 5) && EXPECT_SUCCESS(); i++) {
        wc_ecc_fp_free();
        XMEMSET(&key, 0, sizeof(ecc_key));
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_ecc_import_private_key_ex(d[i], (word32)sizeof(d[i]),
            NULL, 0, &key, ECC_SECP256R1), 0);
        for (j = 0; (j < 4) && EXPECT_SUCCESS(); j++) {
            PRIVATE_KEY_UNLOCK();
            ExpectIntEQ(wc_ecc_make_pub_ex(&key, NULL, &rng), 0);
            PRIVATE_KEY_LOCK();
            qxSz = (word32)sizeof(qx);
            qySz = (word32)sizeof(qy);
            ExpectIntEQ(wc_ecc_export_public_raw(&key, qx, &qxSz, qy, &qySz),
                0);
            if (j == 0) {
                XMEMCPY(firstX, qx, sizeof(qx));
                XMEMCPY(firstY, qy, sizeof(qy));
            }
            else {
                ExpectBufEQ(qx, firstX, sizeof(qx));
                ExpectBufEQ(qy, firstY, sizeof(qy));
            }
        }
        wc_ecc_free(&key);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_fp_free();
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_fp_cached_matches_uncached */

/*
 * Testing wc_ecc_export_private_only()
 */
int test_wc_ecc_export_private_only(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG)
    ecc_key key;
    WC_RNG  rng;
    byte    out[ECC_PRIV_KEY_BUF];
    word32  outlen = sizeof(out);
    int     ret;

    /* Init stack variables. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(out, 0, outlen);
    PRIVATE_KEY_UNLOCK();

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, KEY32, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_ecc_export_private_only(&key, out, &outlen), 0);
    /* Pass in bad args. */
    ExpectIntEQ(wc_ecc_export_private_only(NULL, out, &outlen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_export_private_only(&key, NULL, &outlen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_export_private_only(&key, out, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    PRIVATE_KEY_LOCK();

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_export_private_only */

/*
 * Testing wc_ecc_export_private_only() encodes the scalar at the fixed width
 * of the curve, zero padded at the front, whatever its bit length.
 */
int test_wc_ecc_export_private_only_fixed_width(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(NO_ECC_SECP) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && ECC_MIN_KEY_SZ <= 256
    ecc_key key;
    byte    one[1] = { 0x01 };
    byte    full[32] = {
        0x80, 0x35, 0x79, 0xbd, 0x24, 0x68, 0xac, 0xe1,
        0x17, 0x5b, 0x9f, 0xd3, 0x46, 0x8a, 0xce, 0xf2,
        0x29, 0x6d, 0xa1, 0xe5, 0x38, 0x7c, 0xb0, 0xf4,
        0x4a, 0x8e, 0xc2, 0x16, 0x5a, 0x9e, 0xd2, 0x27
    };
    byte    expOne[32];
    byte    fill[40];
    byte    out[40];
    word32  outLen;

    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(expOne, 0, sizeof(expOne));
    expOne[31] = 0x01;
    XMEMSET(fill, 0xa5, sizeof(fill));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    PRIVATE_KEY_UNLOCK();

    /* A scalar of 1 is all padding but the last byte. Only the 32 bytes of
     * the encoding are written into the larger buffer. */
    ExpectIntEQ(wc_ecc_import_private_key_ex(one, (word32)sizeof(one), NULL,
        0, &key, ECC_SECP256R1), 0);
    XMEMCPY(out, fill, sizeof(out));
    outLen = (word32)sizeof(out);
    ExpectIntEQ(wc_ecc_export_private_only(&key, out, &outLen), 0);
    ExpectIntEQ(outLen, 32);
    ExpectBufEQ(out, expOne, sizeof(expOne));
    ExpectBufEQ(out + 32, fill + 32, sizeof(out) - 32);

    /* A buffer one byte short fails, reports the size needed and is left
     * alone. */
    XMEMCPY(out, fill, sizeof(out));
    outLen = 31;
    ExpectIntEQ(wc_ecc_export_private_only(&key, out, &outLen),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(outLen, 32);
    ExpectBufEQ(out, fill, sizeof(out));

    /* A full width scalar fills every byte. */
    ExpectIntEQ(wc_ecc_import_private_key_ex(full, (word32)sizeof(full), NULL,
        0, &key, ECC_SECP256R1), 0);
    XMEMCPY(out, fill, sizeof(out));
    outLen = 32;
    ExpectIntEQ(wc_ecc_export_private_only(&key, out, &outLen), 0);
    ExpectIntEQ(outLen, 32);
    ExpectBufEQ(out, full, sizeof(full));

    PRIVATE_KEY_LOCK();
    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_export_private_only_fixed_width */

/*
 * Testing wc_ecc_rs_to_sig()
 */
int test_wc_ecc_rs_to_sig(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(NO_ASN)
    /* first [P-192,SHA-1] vector from FIPS 186-3 NIST vectors */
    const char* R = "6994d962bdd0d793ffddf855ec5bf2f91a9698b46258a63e";
    const char* S = "02ba6465a234903744ab02bc8521405b73cf5fc00e1a9f41";
    const char* zeroStr = "0";
    byte        sig[ECC_MAX_SIG_SIZE];
    word32      siglen = (word32)sizeof(sig);
    /* R and S max size is the order of curve. 2^192.*/
    int         keySz = KEY24;
    byte        r[KEY24];
    byte        s[KEY24];
    word32      rlen = (word32)sizeof(r);
    word32      slen = (word32)sizeof(s);
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    word32      zeroLen = 0;
#endif

    /* Init stack variables. */
    XMEMSET(sig, 0, ECC_MAX_SIG_SIZE);
    XMEMSET(r, 0, keySz);
    XMEMSET(s, 0, keySz);

    ExpectIntEQ(wc_ecc_rs_to_sig(R, S, sig, &siglen), 0);
    ExpectIntEQ(wc_ecc_sig_to_rs(sig, siglen, r, &rlen, s, &slen), 0);
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_rs_to_sig(NULL, S, sig, &siglen),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_rs_to_sig(R, NULL, sig, &siglen),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_rs_to_sig(R, S, sig, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_rs_to_sig(R, S, NULL, &siglen),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_rs_to_sig(R, zeroStr, sig, &siglen),
        WC_NO_ERR_TRACE(MP_ZERO_E));
    ExpectIntEQ(wc_ecc_rs_to_sig(zeroStr, S, sig, &siglen),
        WC_NO_ERR_TRACE(MP_ZERO_E));
    ExpectIntEQ(wc_ecc_sig_to_rs(NULL, siglen, r, &rlen, s, &slen),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sig_to_rs(sig, siglen, NULL, &rlen, s, &slen),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sig_to_rs(sig, siglen, r, NULL, s, &slen),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sig_to_rs(sig, siglen, r, &rlen, NULL, &slen),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sig_to_rs(sig, siglen, r, &rlen, s, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    ExpectIntEQ(wc_ecc_sig_to_rs(sig, siglen, r, &zeroLen, s, &slen),
        WC_NO_ERR_TRACE(BUFFER_E));
    ExpectIntEQ(wc_ecc_sig_to_rs(sig, siglen, r, &rlen, s, &zeroLen),
        WC_NO_ERR_TRACE(BUFFER_E));
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_rs_to_sig */

/*
 * A private scalar must be in [1, n-1] (SP 800-56Ar3 5.6.2.1.2). The check is
 * cheap - no scalar multiply - so it runs on every import, not just under
 * WOLFSSL_VALIDATE_ECC_IMPORT: these cases hold in a default build too.
 */
int test_wc_ecc_import_privkey_range(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(NO_ECC256) && \
    defined(HAVE_ECC_KEY_IMPORT) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_ATECC508A) && !defined(WOLFSSL_ATECC608A) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(WOLFSSL_SILABS_SE_ACCEL) && !defined(WOLFSSL_SE050) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_QNX_CAAM) && !defined(WOLFSSL_IMXRT1170_CAAM)
    ecc_key     key;
    const char* qx =
        "bb33ac4c27504ac64aa504c33cde9f36db722dce94ea2bfacb2009392c16e861";
    const char* qy =
        "02e9af4dd302939a315b9792217ff0cf18da9111023486e82058330b803489d8";
    const char* d  =
        "45b66902739c6c85a1385b72e8e8c7acc4038d533504fa6c28dc348de1a8098c";
    /* n for SECP256R1 */
    const char* order =
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    const char* curveName = "SECP256R1";
    /* Binary form of d above - in range. */
    static const byte dBin[] = {
        0x45, 0xb6, 0x69, 0x02, 0x73, 0x9c, 0x6c, 0x85,
        0xa1, 0x38, 0x5b, 0x72, 0xe8, 0xe8, 0xc7, 0xac,
        0xc4, 0x03, 0x8d, 0x53, 0x35, 0x04, 0xfa, 0x6c,
        0x28, 0xdc, 0x34, 0x8d, 0xe1, 0xa8, 0x09, 0x8c
    };
    /* Above n for every 256-bit curve. */
    static const byte dTooBig[] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };
    static const byte dZero[sizeof(dBin)] = { 0 };

    /* A scalar equal to the order is out of range. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, qy, order, curveName),
        WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
    wc_ecc_free(&key);

    /* A zero scalar is out of range at the other end. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntLT(wc_ecc_import_raw(&key, qx, qy, "0", curveName), 0);
    wc_ecc_free(&key);

    /* The matching in-range key still imports. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, qy, d, curveName), 0);
    wc_ecc_free(&key);

    /* Same three through the unsigned-binary import. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_unsigned(&key, (byte*)dTooBig, (byte*)dTooBig,
        (byte*)dTooBig, ECC_SECP256R1), WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
    wc_ecc_free(&key);

    /* Same path with no public key to check against, so the range check is
     * the only guard. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_private_key_ex(dTooBig, (word32)sizeof(dTooBig),
        NULL, 0, &key, ECC_SECP256R1), WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
    wc_ecc_free(&key);

    XMEMSET(&key, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_private_key_ex(dZero, (word32)sizeof(dZero),
        NULL, 0, &key, ECC_SECP256R1), WC_NO_ERR_TRACE(ECC_PRIV_KEY_E));
    wc_ecc_free(&key);

    XMEMSET(&key, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_import_private_key_ex(dBin, (word32)sizeof(dBin),
        NULL, 0, &key, ECC_SECP256R1), 0);
    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
}

int test_wc_ecc_import_raw(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(NO_ECC256)
    ecc_key     key;
    const char* qx =
        "bb33ac4c27504ac64aa504c33cde9f36db722dce94ea2bfacb2009392c16e861";
    const char* qy =
        "02e9af4dd302939a315b9792217ff0cf18da9111023486e82058330b803489d8";
    const char* d  =
        "45b66902739c6c85a1385b72e8e8c7acc4038d533504fa6c28dc348de1a8098c";
    const char* curveName = "SECP256R1";
#ifdef WOLFSSL_VALIDATE_ECC_IMPORT
    const char* kNullStr = "";
    int ret;
#endif

    XMEMSET(&key, 0, sizeof(ecc_key));

    ExpectIntEQ(wc_ecc_init(&key), 0);

    /* Test good import */
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, qy, d, curveName), 0);
    /* Import again into the same key; the first values must be released,
     * not orphaned. */
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, qy, d, curveName), 0);

    /* Test bad args. */
    ExpectIntEQ(wc_ecc_import_raw(NULL, qx, qy, d, curveName),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_import_raw(&key, NULL, qy, d, curveName),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, NULL, d, curveName),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, qy, d, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WOLFSSL_VALIDATE_ECC_IMPORT
    #if !defined(USE_FAST_MATH) && !defined(WOLFSSL_SP_MATH)
        wc_ecc_free(&key);
    #endif
    ExpectIntLT(ret = wc_ecc_import_raw(&key, kNullStr, kNullStr, kNullStr,
        curveName), 0);
    ExpectTrue((ret == WC_NO_ERR_TRACE(ECC_INF_E)) ||
               (ret == WC_NO_ERR_TRACE(BAD_FUNC_ARG)));
#endif
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    #if !defined(USE_FAST_MATH) && !defined(WOLFSSL_SP_MATH)
        wc_ecc_free(&key);
    #endif
#ifdef WOLFSSL_VALIDATE_ECC_IMPORT
    ExpectIntLT(ret = wc_ecc_import_raw(&key, "0", qy, d, curveName), 0);
    ExpectTrue((ret == WC_NO_ERR_TRACE(BAD_FUNC_ARG)) ||
               (ret == WC_NO_ERR_TRACE(MP_VAL)));
#else
    ExpectIntEQ(wc_ecc_import_raw(&key, "0", qy, d, curveName), 0);
#endif
    #if !defined(USE_FAST_MATH) && !defined(WOLFSSL_SP_MATH)
        wc_ecc_free(&key);
    #endif
#ifdef WOLFSSL_VALIDATE_ECC_IMPORT
    ExpectIntLT(ret = wc_ecc_import_raw(&key, qx, "0", d, curveName), 0);
    ExpectTrue((ret == WC_NO_ERR_TRACE(BAD_FUNC_ARG)) ||
               (ret == WC_NO_ERR_TRACE(MP_VAL)));
#else
    ExpectIntEQ(wc_ecc_import_raw(&key, qx, "0", d, curveName), 0);
#endif
    #if !defined(USE_FAST_MATH) && !defined(WOLFSSL_SP_MATH)
        wc_ecc_free(&key);
    #endif
    ExpectIntEQ(wc_ecc_import_raw(&key, "0", "0", d, curveName),
        WC_NO_ERR_TRACE(ECC_INF_E));
#endif

    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_import_raw */

int test_wc_ecc_import_unsigned(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(NO_ECC256) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && \
     HAVE_FIPS_VERSION >= 2))
    ecc_key    key;
    const byte qx[] = {
        0xbb, 0x33, 0xac, 0x4c, 0x27, 0x50, 0x4a, 0xc6,
        0x4a, 0xa5, 0x04, 0xc3, 0x3c, 0xde, 0x9f, 0x36,
        0xdb, 0x72, 0x2d, 0xce, 0x94, 0xea, 0x2b, 0xfa,
        0xcb, 0x20, 0x09, 0x39, 0x2c, 0x16, 0xe8, 0x61
    };
    const byte qy[] = {
        0x02, 0xe9, 0xaf, 0x4d, 0xd3, 0x02, 0x93, 0x9a,
        0x31, 0x5b, 0x97, 0x92, 0x21, 0x7f, 0xf0, 0xcf,
        0x18, 0xda, 0x91, 0x11, 0x02, 0x34, 0x86, 0xe8,
        0x20, 0x58, 0x33, 0x0b, 0x80, 0x34, 0x89, 0xd8
    };
    const byte d[] = {
        0x45, 0xb6, 0x69, 0x02, 0x73, 0x9c, 0x6c, 0x85,
        0xa1, 0x38, 0x5b, 0x72, 0xe8, 0xe8, 0xc7, 0xac,
        0xc4, 0x03, 0x8d, 0x53, 0x35, 0x04, 0xfa, 0x6c,
        0x28, 0xdc, 0x34, 0x8d, 0xe1, 0xa8, 0x09, 0x8c
    };
#ifdef WOLFSSL_VALIDATE_ECC_IMPORT
    const byte nullBytes[32] = {0};
    int ret;
#endif
    int        curveId = ECC_SECP256R1;

    XMEMSET(&key, 0, sizeof(ecc_key));

    ExpectIntEQ(wc_ecc_init(&key), 0);

    ExpectIntEQ(wc_ecc_import_unsigned(&key, (byte*)qx, (byte*)qy, (byte*)d,
        curveId), 0);
    /* Import again into the same key; the first values must be released,
     * not orphaned. */
    ExpectIntEQ(wc_ecc_import_unsigned(&key, (byte*)qx, (byte*)qy, (byte*)d,
        curveId), 0);
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_import_unsigned(NULL, (byte*)qx, (byte*)qy, (byte*)d,
        curveId), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_import_unsigned(&key, NULL, (byte*)qy, (byte*)d,
        curveId), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_import_unsigned(&key, (byte*)qx, NULL, (byte*)d,
        curveId), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_import_unsigned(&key, (byte*)qx, (byte*)qy, (byte*)d,
        ECC_CURVE_INVALID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WOLFSSL_VALIDATE_ECC_IMPORT
    ExpectIntLT(ret = wc_ecc_import_unsigned(&key, (byte*)nullBytes,
        (byte*)nullBytes, (byte*)nullBytes, curveId), 0);
    ExpectTrue((ret == WC_NO_ERR_TRACE(ECC_INF_E)) ||
               (ret == WC_NO_ERR_TRACE(BAD_FUNC_ARG)));
#endif

    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_import_unsigned */

/*
 * Testing wc_ecc_sig_size()
 */
int test_wc_ecc_sig_size(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG)
    ecc_key key;
    WC_RNG  rng;
    int     keySz = KEY16;
    int     ret;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&key, 0, sizeof(key));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, keySz, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ExpectIntLE(wc_ecc_sig_size(&key),
         (2 * keySz + SIG_HEADER_SZ + ECC_MAX_PAD_SZ));

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_sig_size */

/*
 * Testing wc_ecc_ctx_new()
 */
int test_wc_ecc_ctx_new(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG)
    WC_RNG    rng;
    ecEncCtx* cli = NULL;
    ecEncCtx* srv = NULL;

    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(cli = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));
    ExpectNotNull(srv = wc_ecc_ctx_new(REQ_RESP_SERVER, &rng));
    wc_ecc_ctx_free(cli);
    cli = NULL;
    wc_ecc_ctx_free(srv);

    /* Test bad args. */
    /* wc_ecc_ctx_new_ex() will free if returned NULL. */
    ExpectNull(cli = wc_ecc_ctx_new(0, &rng));
    ExpectNull(cli = wc_ecc_ctx_new(100, &rng));
    ExpectNull(cli = wc_ecc_ctx_new(-3, &rng));
    /* Must not be truncated to a valid (byte) flag value. */
    ExpectNull(cli = wc_ecc_ctx_new(REQ_RESP_CLIENT + 256, &rng));
    ExpectNull(cli = wc_ecc_ctx_new(REQ_RESP_CLIENT, NULL));
    ExpectNull(cli = wc_ecc_ctx_new(REQ_RESP_CLIENT | REQ_RESP_SERVER, &rng));

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_ctx_free(cli);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_ctx_new */

/*
 * Tesing wc_ecc_reset()
 */
int test_wc_ecc_ctx_reset(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG)
    ecEncCtx* ctx = NULL;
    WC_RNG    rng;

    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(ctx = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));

    ExpectIntEQ(wc_ecc_ctx_reset(ctx, &rng), 0);

    /* Pass in bad args. */
    ExpectIntEQ(wc_ecc_ctx_reset(NULL, &rng), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_ctx_reset(ctx, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_ecc_ctx_free(ctx);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_ctx_reset */

/*
 * Testing wc_ecc_ctx_set_peer_salt() and wc_ecc_ctx_get_own_salt()
 */
int test_wc_ecc_ctx_set_peer_salt(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG)
    WC_RNG      rng;
    ecEncCtx*   cliCtx      = NULL;
    ecEncCtx*   servCtx     = NULL;
    const byte* cliSalt     = NULL;
    const byte* servSalt    = NULL;

    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(cliCtx = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));
    ExpectNotNull(servCtx = wc_ecc_ctx_new(REQ_RESP_SERVER, &rng));

    /* Test bad args. */
    ExpectNull(cliSalt = wc_ecc_ctx_get_own_salt(NULL));

    ExpectNotNull(cliSalt = wc_ecc_ctx_get_own_salt(cliCtx));
    ExpectNotNull(servSalt = wc_ecc_ctx_get_own_salt(servCtx));

    ExpectIntEQ(wc_ecc_ctx_set_peer_salt(cliCtx, servSalt), 0);
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_ctx_set_peer_salt(NULL, servSalt),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_ctx_set_peer_salt(cliCtx, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_ecc_ctx_free(cliCtx);
    wc_ecc_ctx_free(servCtx);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();

} /* END test_wc_ecc_ctx_set_peer_salt */

/*
 * Testing wc_ecc_ctx_set_info()
 */
int test_wc_ecc_ctx_set_info(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG)
    ecEncCtx*   ctx = NULL;
    WC_RNG      rng;
    const char* optInfo = "Optional Test Info.";
    int         optInfoSz = (int)XSTRLEN(optInfo);
    const char* badOptInfo = NULL;

    XMEMSET(&rng, 0, sizeof(rng));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(ctx = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));

    ExpectIntEQ(wc_ecc_ctx_set_info(ctx, (byte*)optInfo, optInfoSz), 0);
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_ctx_set_info(NULL, (byte*)optInfo, optInfoSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_ctx_set_info(ctx, (byte*)badOptInfo, optInfoSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_ctx_set_info(ctx, (byte*)optInfo, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    wc_ecc_ctx_free(ctx);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_ctx_set_info */

/*
 * Testing the crypto-callback context accessors wc_ecc_ctx_get_algo,
 * wc_ecc_ctx_get_kdf_salt, wc_ecc_ctx_get_info, wc_ecc_ctx_get_mac_salt,
 * wc_ecc_ctx_get_protocol, wc_ecc_ctx_get_rng and the
 * wc_ecc_ctx_set_dev_id / wc_ecc_ctx_get_dev_id pair (built only when
 * WOLF_CRYPTO_CB is enabled).
 */
int test_wc_ecc_ctx_getters(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_NO_MALLOC)
    ecEncCtx*   ctx = NULL;
    WC_RNG      rng;
    byte        encAlgo = 0, kdfAlgo = 0, macAlgo = 0;
    const byte* got = NULL;
    word32      gotSz = 0;
    WOLFSSL_SMALL_STACK_STATIC const byte salt[EXCHANGE_SALT_SZ] = {
        0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
        0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
    };
    const char* info   = "ctx getter info";
    word32      infoSz = (word32)XSTRLEN(info);

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectNotNull(ctx = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));

    /* get_algo: set then read back */
    ExpectIntEQ(wc_ecc_ctx_set_algo(ctx, ecAES_256_GCM, ecHKDF_SHA256,
        ecHMAC_SHA256), 0);
    ExpectIntEQ(wc_ecc_ctx_get_algo(ctx, &encAlgo, &kdfAlgo, &macAlgo), 0);
    ExpectIntEQ(encAlgo, ecAES_256_GCM);
    ExpectIntEQ(kdfAlgo, ecHKDF_SHA256);
    ExpectIntEQ(macAlgo, ecHMAC_SHA256);
    /* individual NULL out-params are allowed (skipped) */
    encAlgo = 0;
    ExpectIntEQ(wc_ecc_ctx_get_algo(ctx, &encAlgo, NULL, NULL), 0);
    ExpectIntEQ(encAlgo, ecAES_256_GCM);
    /* bad arg: NULL ctx */
    ExpectIntEQ(wc_ecc_ctx_get_algo(NULL, &encAlgo, &kdfAlgo, &macAlgo),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* get_kdf_salt: set then read back */
    ExpectIntEQ(wc_ecc_ctx_set_kdf_salt(ctx, salt, (word32)sizeof(salt)), 0);
    ExpectIntEQ(wc_ecc_ctx_get_kdf_salt(ctx, &got, &gotSz), 0);
    ExpectIntEQ(gotSz, (word32)sizeof(salt));
    ExpectNotNull(got);
    ExpectIntEQ(XMEMCMP(got, salt, sizeof(salt)), 0);
    /* bad args */
    ExpectIntEQ(wc_ecc_ctx_get_kdf_salt(NULL, &got, &gotSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_ctx_get_kdf_salt(ctx, NULL, &gotSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_ctx_get_kdf_salt(ctx, &got, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* get_info: set then read back */
    got = NULL; gotSz = 0;
    ExpectIntEQ(wc_ecc_ctx_set_info(ctx, (const byte*)info, (int)infoSz), 0);
    ExpectIntEQ(wc_ecc_ctx_get_info(ctx, &got, &gotSz), 0);
    ExpectIntEQ(gotSz, infoSz);
    ExpectNotNull(got);
    ExpectIntEQ(XMEMCMP(got, info, infoSz), 0);
    /* bad args */
    ExpectIntEQ(wc_ecc_ctx_get_info(NULL, &got, &gotSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_ctx_get_info(ctx, NULL, &gotSz),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_ctx_get_info(ctx, &got, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Setting the KDF salt and info must leave the MAC salt empty. The ASU
     * ECIES offload only runs when that salt is empty. */
    got = salt; gotSz = 123;
    ExpectIntEQ(wc_ecc_ctx_get_mac_salt(ctx, &got, &gotSz), 0);
    ExpectIntEQ(gotSz, 0);
    ExpectNull(got);

    /* get_mac_salt: macSalt is only populated after the own-salt/peer-salt
     * handshake, so drive that on a fresh context then read it back. */
    {
        ecEncCtx*   ctx2 = NULL;
        const byte* macGot = NULL;
        word32      macGotSz = 0;

        ExpectNotNull(ctx2 = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));
        /* Before the salt exchange the MAC salt is empty, which is the state
         * the ASU offload looks for. Both out-parameters are set to something
         * else first, so the checks fail if the getter never writes. */
        macGot = salt;
        macGotSz = 0xFFFFFFFFU;
        ExpectIntEQ(wc_ecc_ctx_get_mac_salt(ctx2, &macGot, &macGotSz), 0);
        ExpectIntEQ(macGotSz, 0);
        ExpectNull(macGot);
        ExpectNotNull(wc_ecc_ctx_get_own_salt(ctx2));
        ExpectIntEQ(wc_ecc_ctx_set_peer_salt(ctx2, salt), 0);
        ExpectIntEQ(wc_ecc_ctx_get_mac_salt(ctx2, &macGot, &macGotSz), 0);
        ExpectIntEQ(macGotSz, (word32)EXCHANGE_SALT_SZ);
        ExpectNotNull(macGot);
        /* The two salts differ in their second half, so a getter that returns
         * the wrong one fails this check. */
        ExpectIntEQ(XMEMCMP(macGot + (EXCHANGE_SALT_SZ / 2),
            salt + (EXCHANGE_SALT_SZ / 2), EXCHANGE_SALT_SZ / 2), 0);
        /* bad args: NULL ctx / salt / size */
        ExpectIntEQ(wc_ecc_ctx_get_mac_salt(NULL, &macGot, &macGotSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_ctx_get_mac_salt(ctx2, NULL, &macGotSz),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_ctx_get_mac_salt(ctx2, &macGot, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        wc_ecc_ctx_free(ctx2);
    }

    /* Read both roles back and check the NULL guards. The ASU offload picks
     * different paths for each role, so they must not be mixed up. */
    {
        ecEncCtx* sctx = NULL;
        int proto = 0;
        ExpectIntEQ(wc_ecc_ctx_get_protocol(ctx, &proto), 0);
        ExpectIntEQ(proto, REQ_RESP_CLIENT);
        ExpectNotNull(sctx = wc_ecc_ctx_new(REQ_RESP_SERVER, &rng));
        proto = 0;
        ExpectIntEQ(wc_ecc_ctx_get_protocol(sctx, &proto), 0);
        ExpectIntEQ(proto, REQ_RESP_SERVER);
        wc_ecc_ctx_free(sctx);
        ExpectIntEQ(wc_ecc_ctx_get_protocol(NULL, &proto),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_ctx_get_protocol(ctx, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    /* get_rng: the caller's RNG must come back out unchanged. The ASU ECIES
     * offload uses it for the GCM nonce instead of standing up its own DRBG,
     * so a getter that returned NULL or a different RNG would silently change
     * where that nonce comes from. */
    {
        WC_RNG  rng2;
        WC_RNG* gotRng = NULL;

        XMEMSET(&rng2, 0, sizeof(rng2));

        /* Point the out-parameter somewhere else first, so the checks fail if
         * the getter never writes it. */
        gotRng = &rng2;
        ExpectIntEQ(wc_ecc_ctx_get_rng(ctx, &gotRng), 0);
        ExpectPtrEq(gotRng, &rng);

        /* wc_ecc_ctx_reset() swaps the RNG, and the getter has to follow. */
        ExpectIntEQ(wc_InitRng(&rng2), 0);
        ExpectIntEQ(wc_ecc_ctx_reset(ctx, &rng2), 0);
        gotRng = NULL;
        ExpectIntEQ(wc_ecc_ctx_get_rng(ctx, &gotRng), 0);
        ExpectPtrEq(gotRng, &rng2);
        /* Put the original RNG back so rng2 can be freed here. */
        ExpectIntEQ(wc_ecc_ctx_reset(ctx, &rng), 0);
        DoExpectIntEQ(wc_FreeRng(&rng2), 0);

        /* bad args: NULL ctx / NULL out-parameter */
        ExpectIntEQ(wc_ecc_ctx_get_rng(NULL, &gotRng),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_ctx_get_rng(ctx, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    /* devId: the ECIES crypto callback and the AES/HMAC steps both use this,
     * so a wrong value here sends the whole operation somewhere else. */
    {
        int gotDevId = 0;

        /* A fresh context is software.  ecc_ctx_init() zeroes the struct and
         * devId 0 is a real device, so INVALID_DEVID has to be written on
         * purpose.  A 0 here means it was not. */
        gotDevId = 0x5a5a;
        ExpectIntEQ(wc_ecc_ctx_get_dev_id(ctx, &gotDevId), 0);
        ExpectIntEQ(gotDevId, INVALID_DEVID);

        ExpectIntEQ(wc_ecc_ctx_set_dev_id(ctx, 0x1234), 0);
        gotDevId = 0;
        ExpectIntEQ(wc_ecc_ctx_get_dev_id(ctx, &gotDevId), 0);
        ExpectIntEQ(gotDevId, 0x1234);

        /* devId 0 is a legal device and must not read back as "unset" */
        ExpectIntEQ(wc_ecc_ctx_set_dev_id(ctx, 0), 0);
        gotDevId = 0x5a5a;
        ExpectIntEQ(wc_ecc_ctx_get_dev_id(ctx, &gotDevId), 0);
        ExpectIntEQ(gotDevId, 0);

        /* the device is the caller's setting and is kept across a reset */
        ExpectIntEQ(wc_ecc_ctx_set_dev_id(ctx, 0x4d43), 0);
        ExpectIntEQ(wc_ecc_ctx_reset(ctx, &rng), 0);
        gotDevId = 0;
        ExpectIntEQ(wc_ecc_ctx_get_dev_id(ctx, &gotDevId), 0);
        ExpectIntEQ(gotDevId, 0x4d43);

        /* and can be set back to software */
        ExpectIntEQ(wc_ecc_ctx_set_dev_id(ctx, INVALID_DEVID), 0);
        gotDevId = 0;
        ExpectIntEQ(wc_ecc_ctx_get_dev_id(ctx, &gotDevId), 0);
        ExpectIntEQ(gotDevId, INVALID_DEVID);

        /* bad args: NULL ctx / NULL out-parameter */
        ExpectIntEQ(wc_ecc_ctx_set_dev_id(NULL, 0x1234),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_ctx_get_dev_id(NULL, &gotDevId),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_ctx_get_dev_id(ctx, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    wc_ecc_ctx_free(ctx);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_ctx_getters */

/*
 * Testing wc_ecc_encrypt() and wc_ecc_decrypt()
 */
int test_wc_ecc_encryptDecrypt(void)
{
    EXPECT_DECLS;
/* The test drives the default DEM (NULL ctx). That is AES-CBC when available;
 * otherwise ecc_ctx_init falls back to AES-GCM, which in the default IV mode
 * needs an opt-in (GEN_IV, OLD, or STATIC_GCM_NONCE) or wc_ecc_encrypt returns
 * NOT_COMPILED_IN. Only build the test when the default DEM actually works. */
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    (defined(HAVE_AES_CBC) || \
     (defined(HAVE_AESGCM) && (defined(WOLFSSL_ECIES_GEN_IV) || \
        defined(WOLFSSL_ECIES_OLD) || \
        defined(WOLFSSL_ECIES_STATIC_GCM_NONCE)))) && defined(WOLFSSL_AES_128)
    ecc_key     srvKey;
    ecc_key     cliKey;
    ecc_key     tmpKey;
    WC_RNG      rng;
    int         ret;
    const char* msg   = "EccBlock Size 16";
    word32      msgSz = (word32)XSTRLEN("EccBlock Size 16");
#ifdef WOLFSSL_ECIES_OLD
    byte        out[(sizeof("EccBlock Size 16") - 1) + WC_SHA256_DIGEST_SIZE];
#elif defined(WOLFSSL_ECIES_GEN_IV)
    byte        out[KEY20 * 2 + 1 + AES_BLOCK_SIZE +
                    (sizeof("EccBlock Size 16") - 1) + WC_SHA256_DIGEST_SIZE];
#else
    byte        out[KEY20 * 2 + 1 + (sizeof("EccBlock Size 16") - 1) +
                    WC_SHA256_DIGEST_SIZE];
#endif
    word32      outSz = (word32)sizeof(out);
    byte        plain[sizeof("EccBlock Size 16")];
    word32      plainSz = (word32)sizeof(plain);
    int         keySz = KEY20;

    /* Init stack variables. */
    XMEMSET(out, 0, outSz);
    XMEMSET(plain, 0, plainSz);
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&srvKey, 0, sizeof(ecc_key));
    XMEMSET(&cliKey, 0, sizeof(ecc_key));
    XMEMSET(&tmpKey, 0, sizeof(ecc_key));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&cliKey), 0);
    ret = wc_ecc_make_key(&rng, keySz, &cliKey);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &cliKey.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_ecc_init(&srvKey), 0);
    ret = wc_ecc_make_key(&rng, keySz, &srvKey);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &srvKey.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_ecc_init(&tmpKey), 0);

#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_set_rng(&srvKey, &rng), 0);
    ExpectIntEQ(wc_ecc_set_rng(&cliKey, &rng), 0);
#endif

    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, (byte*)msg, msgSz, out,
        &outSz, NULL), 0);
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_encrypt(NULL, &srvKey, (byte*)msg, msgSz, out, &outSz,
        NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, NULL, (byte*)msg, msgSz, out, &outSz,
        NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, NULL, msgSz, out, &outSz,
        NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, (byte*)msg, msgSz, NULL,
        &outSz, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, (byte*)msg, msgSz, out, NULL,
        NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifdef WOLFSSL_ECIES_OLD
    tmpKey.dp = cliKey.dp;
    tmpKey.idx = cliKey.idx;
    ExpectIntEQ(wc_ecc_copy_point(&cliKey.pubkey, &tmpKey.pubkey), 0);
#endif

    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &tmpKey, out, outSz, plain, &plainSz,
         NULL), 0);
    ExpectIntEQ(wc_ecc_decrypt(NULL, &tmpKey, out, outSz, plain, &plainSz,
         NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifdef WOLFSSL_ECIES_OLD
    /* NULL parameter allowed in new implementations - public key comes from
     * the message. */
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, NULL, out, outSz, plain, &plainSz,
        NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &tmpKey, NULL, outSz, plain, &plainSz,
        NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &tmpKey, out, outSz, NULL, &plainSz,
        NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &tmpKey, out, outSz, plain, NULL, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(XMEMCMP(msg, plain, msgSz), 0);

    wc_ecc_free(&tmpKey);
    wc_ecc_free(&srvKey);
    wc_ecc_free(&cliKey);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_encryptDecrypt */

/*
 * In the default ECIES message format the sender's ephemeral public key is
 * carried in the message, so wc_ecc_decrypt() must not free or overwrite a
 * caller-supplied pubKey object. Confirm the object is byte-for-byte preserved
 * across a decrypt.
 */
int test_wc_ecc_decrypt_pubkey_preserved(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_ECIES_OLD) && defined(HAVE_ECC_KEY_EXPORT) && \
    defined(HAVE_ECC_KEY_IMPORT) && \
    (defined(HAVE_AES_CBC) || \
     (defined(HAVE_AESGCM) && (defined(WOLFSSL_ECIES_GEN_IV) || \
        defined(WOLFSSL_ECIES_STATIC_GCM_NONCE)))) && defined(WOLFSSL_AES_128)
    ecc_key     cliKey;
    ecc_key     srvKey;
    ecc_key     pubKey;
    WC_RNG      rng;
    const char* msg   = "EccBlock Size 16";
    word32      msgSz = (word32)XSTRLEN("EccBlock Size 16");
#ifdef WOLFSSL_ECIES_GEN_IV
    /* GEN_IV mode carries the nonce in the message as well */
    byte        out[KEY20 * 2 + 1 + AES_BLOCK_SIZE +
                    (sizeof("EccBlock Size 16") - 1) + WC_SHA256_DIGEST_SIZE];
#else
    byte        out[KEY20 * 2 + 1 + (sizeof("EccBlock Size 16") - 1) +
                    WC_SHA256_DIGEST_SIZE];
#endif
    word32      outSz = (word32)sizeof(out);
    byte        plain[sizeof("EccBlock Size 16")];
    word32      plainSz = (word32)sizeof(plain);
    byte        before[ECC_BUFSIZE];
    byte        after[ECC_BUFSIZE];
    word32      beforeSz = (word32)sizeof(before);
    word32      afterSz  = (word32)sizeof(after);

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&cliKey, 0, sizeof(cliKey));
    XMEMSET(&srvKey, 0, sizeof(srvKey));
    XMEMSET(&pubKey, 0, sizeof(pubKey));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&cliKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY20, &cliKey), 0);
    ExpectIntEQ(wc_ecc_init(&srvKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY20, &srvKey), 0);
    ExpectIntEQ(wc_ecc_init(&pubKey), 0);
    /* Load a public key distinct from the sender's ephemeral (embedded in the
     * message) so that overwriting pubKey would be detectable. */
    ExpectIntEQ(wc_ecc_export_x963(&srvKey, before, &beforeSz), 0);
    ExpectIntEQ(wc_ecc_import_x963(before, beforeSz, &pubKey), 0);

#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_set_rng(&srvKey, &rng), 0);
    ExpectIntEQ(wc_ecc_set_rng(&cliKey, &rng), 0);
#endif

    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, (byte*)msg, msgSz, out,
        &outSz, NULL), 0);
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &pubKey, out, outSz, plain, &plainSz,
        NULL), 0);
    ExpectIntEQ(XMEMCMP(msg, plain, msgSz), 0);

    /* the caller's pubKey object must be unchanged after the decrypt */
    ExpectIntEQ(wc_ecc_export_x963(&pubKey, after, &afterSz), 0);
    ExpectIntEQ(afterSz, beforeSz);
    ExpectIntEQ(XMEMCMP(before, after, beforeSz), 0);

    /* pubKey is optional in this format: NULL must decrypt too */
    XMEMSET(plain, 0, sizeof(plain));
    plainSz = (word32)sizeof(plain);
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, NULL, out, outSz, plain, &plainSz,
        NULL), 0);
    ExpectIntEQ(plainSz, msgSz);
    ExpectIntEQ(XMEMCMP(msg, plain, msgSz), 0);

    wc_ecc_free(&pubKey);
    wc_ecc_free(&srvKey);
    wc_ecc_free(&cliKey);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_decrypt_pubkey_preserved */

/*
 * Testing ECIES with the AES-256-GCM DEM. Exercises, each with its own
 * single-use client/server ctx pair:
 *   tc 0: round-trip succeeds and matches
 *   tc 1: tag corruption -> decrypt rejected (GCM authentication)
 *   tc 2: encrypt into too-small output buffer -> BUFFER_E
 *   tc 3: decrypt truncated input -> BAD_FUNC_ARG
 *   tc 4: decrypt into too-small plaintext buffer -> BUFFER_E
 */
int test_wc_ecc_ecies_gcm(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && defined(WOLFSSL_AES_256) && \
    defined(HAVE_HKDF) && defined(WOLFSSL_ECIES_STATIC_GCM_NONCE) && \
    !defined(WOLFSSL_NO_MALLOC)
    WC_RNG      rng;
    int         tc;

    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (tc = 0; tc <= 4 && EXPECT_SUCCESS(); tc++) {
        ecc_key    cliKey;
        ecc_key    srvKey;
        ecEncCtx*  cliCtx = NULL;
        ecEncCtx*  srvCtx = NULL;
        byte       msg[32];
        byte       out[256];
        byte       plain[64];
        word32     outSz   = (word32)sizeof(out);
        word32     plainSz = (word32)sizeof(plain);
        byte       cliSalt[EXCHANGE_SALT_SZ];
        byte       srvSalt[EXCHANGE_SALT_SZ];
        const byte* tmpSalt = NULL;
        /* OLD format has no embedded ephemeral key, so decrypt needs the
         * sender's public key; newer formats read it from the message. */
#ifdef WOLFSSL_ECIES_OLD
        ecc_key*   decPub;
#else
        ecc_key*   decPub = NULL;
#endif
        int        i;

        XMEMSET(&cliKey, 0, sizeof(cliKey));
        XMEMSET(&srvKey, 0, sizeof(srvKey));
        for (i = 0; i < (int)sizeof(msg); i++)
            msg[i] = (byte)i;

        ExpectIntEQ(wc_ecc_init(&cliKey), 0);
        ExpectIntEQ(wc_ecc_init(&srvKey), 0);
        ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &cliKey), 0);
        ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &srvKey), 0);
#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
        ExpectIntEQ(wc_ecc_set_rng(&cliKey, &rng), 0);
        ExpectIntEQ(wc_ecc_set_rng(&srvKey, &rng), 0);
#endif
#ifdef WOLFSSL_ECIES_OLD
        decPub = &cliKey;
#endif

        ExpectNotNull(cliCtx = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));
        ExpectNotNull(srvCtx = wc_ecc_ctx_new(REQ_RESP_SERVER, &rng));
        ExpectIntEQ(wc_ecc_ctx_set_algo(cliCtx, ecAES_256_GCM, ecHKDF_SHA256,
            ecHMAC_SHA256), 0);
        ExpectIntEQ(wc_ecc_ctx_set_algo(srvCtx, ecAES_256_GCM, ecHKDF_SHA256,
            ecHMAC_SHA256), 0);

        /* exchange salts */
        ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(cliCtx));
        if (tmpSalt != NULL)
            XMEMCPY(cliSalt, tmpSalt, EXCHANGE_SALT_SZ);
        ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(srvCtx));
        if (tmpSalt != NULL)
            XMEMCPY(srvSalt, tmpSalt, EXCHANGE_SALT_SZ);
        ExpectIntEQ(wc_ecc_ctx_set_peer_salt(cliCtx, srvSalt), 0);
        ExpectIntEQ(wc_ecc_ctx_set_peer_salt(srvCtx, cliSalt), 0);

        if (tc == 2) {
            /* encrypt into a buffer too small for pubKey+nonce+ct+tag */
            word32 smallSz = 8;
            ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out,
                &smallSz, cliCtx), WC_NO_ERR_TRACE(BUFFER_E));
        }
        else {
            ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out,
                &outSz, cliCtx), 0);

            if (tc == 0) {
                ExpectIntEQ(wc_ecc_decrypt(&srvKey, decPub, out, outSz, plain,
                    &plainSz, srvCtx), 0);
                ExpectIntEQ(plainSz, sizeof(msg));
                ExpectIntEQ(XMEMCMP(plain, msg, sizeof(msg)), 0);
            }
            else if (tc == 1) {
                /* flip a bit in the trailing GCM tag -> auth must reject with
                 * the specific GCM authentication error, proving the tag check
                 * (not an earlier size check) rejected it. */
                if (EXPECT_SUCCESS() && outSz > 0)
                    out[outSz - 1] ^= 0x01;
                ExpectIntEQ(wc_ecc_decrypt(&srvKey, decPub, out, outSz, plain,
                    &plainSz, srvCtx), WC_NO_ERR_TRACE(AES_GCM_AUTH_E));
            }
            else if (tc == 3) {
                /* truncated input: below the smallest valid size in any IV
                 * mode (OLD needs only the tag, so use < digestSz) */
                ExpectIntEQ(wc_ecc_decrypt(&srvKey, decPub, out, 8, plain,
                    &plainSz, srvCtx), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            }
            else { /* tc == 4: plaintext buffer too small */
                plainSz = 4;
                ExpectIntEQ(wc_ecc_decrypt(&srvKey, decPub, out, outSz, plain,
                    &plainSz, srvCtx), WC_NO_ERR_TRACE(BUFFER_E));
            }
        }

        wc_ecc_ctx_free(cliCtx);
        wc_ecc_ctx_free(srvCtx);
        wc_ecc_free(&srvKey);
        wc_ecc_free(&cliKey);
    }

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_ecies_gcm */

#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(NO_SHA256) && \
    (defined(HAVE_AES_CBC) || \
     (defined(HAVE_AESGCM) && (defined(WOLFSSL_ECIES_GEN_IV) || \
        defined(WOLFSSL_ECIES_OLD) || \
        defined(WOLFSSL_ECIES_STATIC_GCM_NONCE)))) && defined(WOLFSSL_AES_128)
/* CryptoCb that services ECIES by forwarding to software (proving the dispatch
 * path is reached), and reports UNAVAILABLE for everything else. The registered
 * ctx is an int* invocation flag, set per direction; passing it through ctx (not
 * a shared global) keeps the test safe if run concurrently. */
static int myEciesApiCryptoCb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    int* invoked = (int*)ctx;

    (void)devIdArg;

    if (info->algo_type == WC_ALGO_TYPE_PK) {
        if (info->pk.type == WC_PK_TYPE_ECIES_ENCRYPT) {
            ecEncCtx* eCtx = info->pk.eciesencrypt.ctx;
            int       savedDevId = INVALID_DEVID;

            if (invoked != NULL)
                *invoked = 1;
            /* ECIES picks its device from the context devId, so clear that,
             * not the caller's key, so the call back into wolfSSL stays in
             * software.  A NULL context is already software-only. */
            if (eCtx != NULL) {
                (void)wc_ecc_ctx_get_dev_id(eCtx, &savedDevId);
                (void)wc_ecc_ctx_set_dev_id(eCtx, INVALID_DEVID);
            }
            ret = wc_ecc_encrypt_ex(info->pk.eciesencrypt.privKey,
                info->pk.eciesencrypt.pubKey, info->pk.eciesencrypt.msg,
                info->pk.eciesencrypt.msgSz, info->pk.eciesencrypt.out,
                info->pk.eciesencrypt.outSz, info->pk.eciesencrypt.ctx,
                info->pk.eciesencrypt.compressed);
            if (eCtx != NULL)
                (void)wc_ecc_ctx_set_dev_id(eCtx, savedDevId);
        }
        else if (info->pk.type == WC_PK_TYPE_ECIES_DECRYPT) {
            ecEncCtx* eCtx = info->pk.eciesdecrypt.ctx;
            int       savedDevId = INVALID_DEVID;

            if (invoked != NULL)
                *invoked = 1;
            if (eCtx != NULL) {
                (void)wc_ecc_ctx_get_dev_id(eCtx, &savedDevId);
                (void)wc_ecc_ctx_set_dev_id(eCtx, INVALID_DEVID);
            }
            ret = wc_ecc_decrypt(info->pk.eciesdecrypt.privKey,
                info->pk.eciesdecrypt.pubKey, info->pk.eciesdecrypt.msg,
                info->pk.eciesdecrypt.msgSz, info->pk.eciesdecrypt.out,
                info->pk.eciesdecrypt.outSz, info->pk.eciesdecrypt.ctx);
            if (eCtx != NULL)
                (void)wc_ecc_ctx_set_dev_id(eCtx, savedDevId);
        }
    }
    return ret;
}

/* A device completing the whole ECIES operation leaves protocol bookkeeping
 * to wolfCrypt. The mock returns an empty result or the injected error. */
static int test_ecc_ecies_device_result(int devId, wc_CryptoInfo* info,
                                       void* context)
{
    word32* outSz;
    int result = *(int*)context;

    (void)devId;
    if (info->algo_type != WC_ALGO_TYPE_PK)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (info->pk.type == WC_PK_TYPE_ECIES_ENCRYPT)
        outSz = info->pk.eciesencrypt.outSz;
    else if (info->pk.type == WC_PK_TYPE_ECIES_DECRYPT)
        outSz = info->pk.eciesdecrypt.outSz;
    else
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (result == 0)
        *outSz = 0;
    return result;
}
#endif

/*
 * Testing ECIES encrypt/decrypt dispatch through the CryptoCb framework.
 */
int test_wc_ecc_ecies_cryptocb(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(NO_SHA256) && \
    (defined(HAVE_AES_CBC) || \
     (defined(HAVE_AESGCM) && (defined(WOLFSSL_ECIES_GEN_IV) || \
        defined(WOLFSSL_ECIES_OLD) || \
        defined(WOLFSSL_ECIES_STATIC_GCM_NONCE)))) && defined(WOLFSSL_AES_128)
    const int   cbDevId = 0x45434230; /* 'ECB0' */
    ecc_key     cliKey;
    ecc_key     srvKey;
    WC_RNG      rng;
    ecEncCtx*   cliCtx = NULL;
    ecEncCtx*   srvCtx = NULL;
    byte        cliSalt[EXCHANGE_SALT_SZ];
    byte        srvSalt[EXCHANGE_SALT_SZ];
    const byte* tmpSalt = NULL;
    byte        msg[32];
    byte        out[256];
    byte        plain[64];
    word32      outSz   = (word32)sizeof(out);
    word32      plainSz = (word32)sizeof(plain);
    int         i;
    int         registered = 0;
    int         cbInvoked  = 0;
    int         deviceRet = WC_NO_ERR_TRACE(WC_HW_E);

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&cliKey, 0, sizeof(cliKey));
    XMEMSET(&srvKey, 0, sizeof(srvKey));
    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(cbDevId, myEciesApiCryptoCb,
        &cbInvoked), 0);
    if (EXPECT_SUCCESS())
        registered = 1;

    ExpectIntEQ(wc_InitRng(&rng), 0);
    /* build keys with software, then route ECIES through the callback */
    ExpectIntEQ(wc_ecc_init(&cliKey), 0);
    ExpectIntEQ(wc_ecc_init(&srvKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &cliKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &srvKey), 0);
#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_set_rng(&cliKey, &rng), 0);
    ExpectIntEQ(wc_ecc_set_rng(&srvKey, &rng), 0);
#endif
    /* The keys name the device too, but that no longer picks where ECIES
     * runs.  The contexts below are what reach the callback.  Leaving these
     * set shows the two are independent. */
    cliKey.devId = cbDevId;
    srvKey.devId = cbDevId;

    ExpectNotNull(cliCtx = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));
    ExpectNotNull(srvCtx = wc_ecc_ctx_new(REQ_RESP_SERVER, &rng));
    ExpectIntEQ(wc_ecc_ctx_set_dev_id(cliCtx, cbDevId), 0);
    ExpectIntEQ(wc_ecc_ctx_set_dev_id(srvCtx, cbDevId), 0);
    ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(cliCtx));
    if (tmpSalt != NULL)
        XMEMCPY(cliSalt, tmpSalt, EXCHANGE_SALT_SZ);
    ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(srvCtx));
    if (tmpSalt != NULL)
        XMEMCPY(srvSalt, tmpSalt, EXCHANGE_SALT_SZ);
    ExpectIntEQ(wc_ecc_ctx_set_peer_salt(cliCtx, srvSalt), 0);
    ExpectIntEQ(wc_ecc_ctx_set_peer_salt(srvCtx, cliSalt), 0);

    cbInvoked = 0;
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out, &outSz,
        cliCtx), 0);
    /* callback must have serviced the encrypt */
    ExpectIntEQ(cbInvoked, 1);

    cbInvoked = 0;
    /* OLD format needs the sender's public key supplied; newer formats take
     * NULL and read the ephemeral key from the message. */
#ifdef WOLFSSL_ECIES_OLD
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &cliKey, out, outSz, plain, &plainSz,
        srvCtx), 0);
#else
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, NULL, out, outSz, plain, &plainSz,
        srvCtx), 0);
#endif
    ExpectIntEQ(cbInvoked, 1);
    ExpectIntEQ(plainSz, sizeof(msg));
    ExpectIntEQ(XMEMCMP(plain, msg, sizeof(msg)), 0);

    /* The peer replies in the opposite direction. Re-entry must advance
     * only once, whether the callback changes the server or client state. */
    outSz = sizeof(out);
    plainSz = sizeof(plain);
    ExpectIntEQ(wc_ecc_encrypt(&srvKey, &cliKey, msg, sizeof(msg), out,
        &outSz, srvCtx), 0);
    ExpectIntEQ(wc_ecc_decrypt(&cliKey, &srvKey, out, outSz, plain,
        &plainSz, cliCtx), 0);
    ExpectIntEQ(plainSz, sizeof(msg));
    ExpectBufEQ(plain, msg, sizeof(msg));

    if (registered) {
        wc_CryptoCb_UnRegisterDevice(cbDevId);
        registered = 0;
    }
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(cbDevId, test_ecc_ecies_device_result,
        &deviceRet), 0);
    if (EXPECT_SUCCESS())
        registered = 1;
    ExpectIntEQ(wc_ecc_ctx_reset(cliCtx, &rng), 0);
    ExpectIntEQ(wc_ecc_ctx_reset(srvCtx, &rng), 0);
    ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(cliCtx));
    if (tmpSalt != NULL)
        XMEMCPY(cliSalt, tmpSalt, sizeof(cliSalt));
    ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(srvCtx));
    if (tmpSalt != NULL)
        XMEMCPY(srvSalt, tmpSalt, sizeof(srvSalt));
    ExpectIntEQ(wc_ecc_ctx_set_peer_salt(cliCtx, srvSalt), 0);
    ExpectIntEQ(wc_ecc_ctx_set_peer_salt(srvCtx, cliSalt), 0);

    /* A device failure leaves both sides able to retry. Once the device
     * succeeds the library consumes that operation, even though the device
     * itself would accept a duplicate. */
    outSz = sizeof(out);
    plainSz = sizeof(plain);
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out,
        &outSz, cliCtx), deviceRet);
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &cliKey, msg, sizeof(msg), plain,
        &plainSz, srvCtx), deviceRet);
    deviceRet = 0;
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out,
        &outSz, cliCtx), 0);
    ExpectIntEQ(outSz, 0);
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &cliKey, msg, sizeof(msg), plain,
        &plainSz, srvCtx), 0);
    ExpectIntEQ(plainSz, 0);
    outSz = sizeof(out);
    plainSz = sizeof(plain);
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out,
        &outSz, cliCtx), WC_NO_ERR_TRACE(BAD_STATE_E));
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &cliKey, msg, sizeof(msg), plain,
        &plainSz, srvCtx), WC_NO_ERR_TRACE(BAD_STATE_E));

    wc_ecc_ctx_free(srvCtx);
    wc_ecc_ctx_free(cliCtx);
    cliKey.devId = INVALID_DEVID;
    srvKey.devId = INVALID_DEVID;
    wc_ecc_free(&srvKey);
    wc_ecc_free(&cliKey);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(cbDevId);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_ecies_cryptocb */

/*
 * ECIES used to take its device from privKey->devId.  It now takes it from the
 * context only.  Both checks below fail silently if this breaks: the call
 * still succeeds, it just runs somewhere else.
 *   1. a key with a device, and a context with none, runs in software;
 *   2. a NULL context is software-only no matter what the key says.
 * ECDH is unchanged and still uses the key's device; that is not tested here.
 */
int test_wc_ecc_ecies_devid_not_inherited(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(NO_SHA256) && \
    (defined(HAVE_AES_CBC) || \
     (defined(HAVE_AESGCM) && (defined(WOLFSSL_ECIES_GEN_IV) || \
        defined(WOLFSSL_ECIES_OLD) || \
        defined(WOLFSSL_ECIES_STATIC_GCM_NONCE)))) && defined(WOLFSSL_AES_128)
    const int   cbDevId = 0x45434231; /* 'ECB1' */
    ecc_key     cliKey;
    ecc_key     srvKey;
    WC_RNG      rng;
    ecEncCtx*   cliCtx = NULL;
    ecEncCtx*   srvCtx = NULL;
    byte        cliSalt[EXCHANGE_SALT_SZ];
    byte        srvSalt[EXCHANGE_SALT_SZ];
    const byte* tmpSalt = NULL;
    byte        msg[32];
    byte        out[256];
    byte        plain[64];
    word32      outSz   = (word32)sizeof(out);
    word32      plainSz = (word32)sizeof(plain);
    int         i;
    int         registered = 0;
    int         cbInvoked  = 0;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&cliKey, 0, sizeof(cliKey));
    XMEMSET(&srvKey, 0, sizeof(srvKey));
    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(cbDevId, myEciesApiCryptoCb,
        &cbInvoked), 0);
    if (EXPECT_SUCCESS())
        registered = 1;

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&cliKey), 0);
    ExpectIntEQ(wc_ecc_init(&srvKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &cliKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &srvKey), 0);
#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_set_rng(&cliKey, &rng), 0);
    ExpectIntEQ(wc_ecc_set_rng(&srvKey, &rng), 0);
#endif
    /* Both keys are bound to the device for the whole test. */
    cliKey.devId = cbDevId;
    srvKey.devId = cbDevId;

    /* (1) contexts given, but no devId set: software, callback never called. */
    ExpectNotNull(cliCtx = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));
    ExpectNotNull(srvCtx = wc_ecc_ctx_new(REQ_RESP_SERVER, &rng));
    ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(cliCtx));
    if (tmpSalt != NULL)
        XMEMCPY(cliSalt, tmpSalt, EXCHANGE_SALT_SZ);
    ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(srvCtx));
    if (tmpSalt != NULL)
        XMEMCPY(srvSalt, tmpSalt, EXCHANGE_SALT_SZ);
    ExpectIntEQ(wc_ecc_ctx_set_peer_salt(cliCtx, srvSalt), 0);
    ExpectIntEQ(wc_ecc_ctx_set_peer_salt(srvCtx, cliSalt), 0);

    cbInvoked = 0;
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out, &outSz,
        cliCtx), 0);
    ExpectIntEQ(cbInvoked, 0);
#ifdef WOLFSSL_ECIES_OLD
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &cliKey, out, outSz, plain, &plainSz,
        srvCtx), 0);
#else
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, NULL, out, outSz, plain, &plainSz,
        srvCtx), 0);
#endif
    ExpectIntEQ(cbInvoked, 0);
    ExpectIntEQ(plainSz, sizeof(msg));
    ExpectIntEQ(XMEMCMP(plain, msg, sizeof(msg)), 0);

    /* (2) no context at all: still software. */
    cbInvoked = 0;
    XMEMSET(plain, 0, sizeof(plain));
    outSz = (word32)sizeof(out);
    plainSz = (word32)sizeof(plain);
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out, &outSz,
        NULL), 0);
    ExpectIntEQ(cbInvoked, 0);
#ifdef WOLFSSL_ECIES_OLD
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &cliKey, out, outSz, plain, &plainSz,
        NULL), 0);
#else
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, NULL, out, outSz, plain, &plainSz,
        NULL), 0);
#endif
    ExpectIntEQ(cbInvoked, 0);
    ExpectIntEQ(plainSz, sizeof(msg));
    ExpectIntEQ(XMEMCMP(plain, msg, sizeof(msg)), 0);

    /* (3) Check: same keys, device now set on the contexts.  Without this
     * step, (1) and (2) would also pass if the callback were never
     * registered at all. */
    ExpectIntEQ(wc_ecc_ctx_reset(cliCtx, &rng), 0);
    ExpectIntEQ(wc_ecc_ctx_reset(srvCtx, &rng), 0);
    ExpectIntEQ(wc_ecc_ctx_set_dev_id(cliCtx, cbDevId), 0);
    ExpectIntEQ(wc_ecc_ctx_set_dev_id(srvCtx, cbDevId), 0);
    ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(cliCtx));
    if (tmpSalt != NULL)
        XMEMCPY(cliSalt, tmpSalt, EXCHANGE_SALT_SZ);
    ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(srvCtx));
    if (tmpSalt != NULL)
        XMEMCPY(srvSalt, tmpSalt, EXCHANGE_SALT_SZ);
    ExpectIntEQ(wc_ecc_ctx_set_peer_salt(cliCtx, srvSalt), 0);
    ExpectIntEQ(wc_ecc_ctx_set_peer_salt(srvCtx, cliSalt), 0);

    cbInvoked = 0;
    outSz = (word32)sizeof(out);
    plainSz = (word32)sizeof(plain);
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out, &outSz,
        cliCtx), 0);
    ExpectIntEQ(cbInvoked, 1);
    cbInvoked = 0;
    XMEMSET(plain, 0, sizeof(plain));
#ifdef WOLFSSL_ECIES_OLD
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &cliKey, out, outSz, plain, &plainSz,
        srvCtx), 0);
#else
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, NULL, out, outSz, plain, &plainSz,
        srvCtx), 0);
#endif
    ExpectIntEQ(cbInvoked, 1);
    ExpectIntEQ(plainSz, sizeof(msg));
    ExpectIntEQ(XMEMCMP(plain, msg, sizeof(msg)), 0);

    wc_ecc_ctx_free(srvCtx);
    wc_ecc_ctx_free(cliCtx);
    cliKey.devId = INVALID_DEVID;
    srvKey.devId = INVALID_DEVID;
    wc_ecc_free(&srvKey);
    wc_ecc_free(&cliKey);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(cbDevId);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_ecies_devid_not_inherited */

#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(NO_SHA256) && \
    (defined(HAVE_AES_CBC) || \
     (defined(HAVE_AESGCM) && (defined(WOLFSSL_ECIES_GEN_IV) || \
        defined(WOLFSSL_ECIES_OLD) || \
        defined(WOLFSSL_ECIES_STATIC_GCM_NONCE)))) && defined(WOLFSSL_AES_128)
/* Counts how often a device is asked to do a KDF, cipher or HMAC step.  It
 * always says no, so each step then runs in software. */
typedef struct EciesStepCount {
    int kdf;
    int cipher;
    int hmac;
    int kdfHandle;   /* do the HKDF here instead of turning it down */
} EciesStepCount;

static int myEciesStepCountCb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    EciesStepCount* cnt = (EciesStepCount*)ctx;

    (void)devIdArg;

    if (cnt != NULL) {
        if (info->algo_type == WC_ALGO_TYPE_KDF) {
            cnt->kdf++;
            if (cnt->kdfHandle && info->kdf.type == WC_KDF_TYPE_HKDF) {
                return wc_HKDF(info->kdf.hkdf.hashType, info->kdf.hkdf.inKey,
                    info->kdf.hkdf.inKeySz, info->kdf.hkdf.salt,
                    info->kdf.hkdf.saltSz, info->kdf.hkdf.info,
                    info->kdf.hkdf.infoSz, info->kdf.hkdf.out,
                    info->kdf.hkdf.outSz);
            }
        }
        else if (info->algo_type == WC_ALGO_TYPE_CIPHER)
            cnt->cipher++;
        else if (info->algo_type == WC_ALGO_TYPE_HMAC)
            cnt->hmac++;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif

/*
 * The software ECIES path hands the context devId to its KDF, cipher and MAC
 * steps.  The other ECIES tests never see this: their callbacks take the whole
 * job and clear the devId.  Here the callback turns down the whole job but
 * counts the KDF, cipher and HMAC steps.  Three modes per direction:
 *   0  no device: every count stays at zero;
 *   1  the device turns the KDF down: the software HKDF then runs with the
 *      same device, so its own HMAC calls reach the callback as well;
 *   2  the device does the KDF: the only HMAC calls left are the ECIES MAC,
 *      which GCM does not have.
 * Both HKDF hashes run.
 */
int test_wc_ecc_ecies_ctx_devid_steps(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(NO_SHA256) && \
    (defined(HAVE_AES_CBC) || \
     (defined(HAVE_AESGCM) && (defined(WOLFSSL_ECIES_GEN_IV) || \
        defined(WOLFSSL_ECIES_OLD) || \
        defined(WOLFSSL_ECIES_STATIC_GCM_NONCE)))) && defined(WOLFSSL_AES_128)
    const int      cbDevId = 0x45434232; /* 'ECB2' */
    const byte     kdfAlgos[] = {
        ecHKDF_SHA256,
    #ifndef NO_SHA
        ecHKDF_SHA1,
    #endif
    };
    EciesStepCount cnt;
    ecc_key        cliKey;
    ecc_key        srvKey;
    WC_RNG         rng;
    ecEncCtx*      cliCtx = NULL;
    ecEncCtx*      srvCtx = NULL;
    byte           cliSalt[EXCHANGE_SALT_SZ];
    byte           srvSalt[EXCHANGE_SALT_SZ];
    const byte*    tmpSalt = NULL;
    byte           encAlgo = 0;
    byte           macAlgo = 0;
    byte           msg[32];
    byte           out[256];
    byte           plain[64];
    word32         outSz;
    word32         plainSz;
    int            i;
    int            k;
    int            mode;
    int            useDev;
    int            isGcm = 0;
    int            registered = 0;

    XMEMSET(&cnt, 0, sizeof(cnt));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&cliKey, 0, sizeof(cliKey));
    XMEMSET(&srvKey, 0, sizeof(srvKey));
    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(cbDevId, myEciesStepCountCb,
        &cnt), 0);
    if (EXPECT_SUCCESS())
        registered = 1;

    ExpectIntEQ(wc_InitRng(&rng), 0);
    /* Keys stay in software so only the context can reach the device. */
    ExpectIntEQ(wc_ecc_init(&cliKey), 0);
    ExpectIntEQ(wc_ecc_init(&srvKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &cliKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &srvKey), 0);
#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_set_rng(&cliKey, &rng), 0);
    ExpectIntEQ(wc_ecc_set_rng(&srvKey, &rng), 0);
#endif
    ExpectNotNull(cliCtx = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));
    ExpectNotNull(srvCtx = wc_ecc_ctx_new(REQ_RESP_SERVER, &rng));
    /* keep the build's default cipher and MAC, only the KDF changes below */
    ExpectIntEQ(wc_ecc_ctx_get_algo(cliCtx, &encAlgo, NULL, &macAlgo), 0);
#ifdef HAVE_AESGCM
    /* GCM authenticates on its own, so ECIES skips the HMAC step for it. */
    isGcm = (encAlgo == ecAES_128_GCM || encAlgo == ecAES_256_GCM);
#endif

    for (k = 0; k < (int)sizeof(kdfAlgos) && EXPECT_SUCCESS(); k++) {
        for (mode = 2; mode >= 0 && EXPECT_SUCCESS(); mode--) {
            useDev = (mode != 0);
            /* a context is single use, so start each message fresh */
            ExpectIntEQ(wc_ecc_ctx_reset(cliCtx, &rng), 0);
            ExpectIntEQ(wc_ecc_ctx_reset(srvCtx, &rng), 0);
            ExpectIntEQ(wc_ecc_ctx_set_dev_id(cliCtx,
                useDev ? cbDevId : INVALID_DEVID), 0);
            ExpectIntEQ(wc_ecc_ctx_set_dev_id(srvCtx,
                useDev ? cbDevId : INVALID_DEVID), 0);
            ExpectIntEQ(wc_ecc_ctx_set_algo(cliCtx, encAlgo, kdfAlgos[k],
                macAlgo), 0);
            ExpectIntEQ(wc_ecc_ctx_set_algo(srvCtx, encAlgo, kdfAlgos[k],
                macAlgo), 0);
            ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(cliCtx));
            if (tmpSalt != NULL)
                XMEMCPY(cliSalt, tmpSalt, EXCHANGE_SALT_SZ);
            ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(srvCtx));
            if (tmpSalt != NULL)
                XMEMCPY(srvSalt, tmpSalt, EXCHANGE_SALT_SZ);
            ExpectIntEQ(wc_ecc_ctx_set_peer_salt(cliCtx, srvSalt), 0);
            ExpectIntEQ(wc_ecc_ctx_set_peer_salt(srvCtx, cliSalt), 0);

            XMEMSET(plain, 0, sizeof(plain));
            outSz = (word32)sizeof(out);
            plainSz = (word32)sizeof(plain);

            /* Count each direction on its own so neither can hide the other. */
            XMEMSET(&cnt, 0, sizeof(cnt));
            cnt.kdfHandle = (mode == 2);
            ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg),
                out, &outSz, cliCtx), 0);
            if (useDev) {
                ExpectIntGT(cnt.kdf, 0);
                ExpectIntGT(cnt.cipher, 0);
            }
            else {
                ExpectIntEQ(cnt.kdf, 0);
                ExpectIntEQ(cnt.cipher, 0);
            }
            if (mode == 1 || (mode == 2 && !isGcm)) {
                ExpectIntGT(cnt.hmac, 0);
            }
            else {
                ExpectIntEQ(cnt.hmac, 0);
            }

            XMEMSET(&cnt, 0, sizeof(cnt));
            cnt.kdfHandle = (mode == 2);
        #ifdef WOLFSSL_ECIES_OLD
            ExpectIntEQ(wc_ecc_decrypt(&srvKey, &cliKey, out, outSz, plain,
                &plainSz, srvCtx), 0);
        #else
            ExpectIntEQ(wc_ecc_decrypt(&srvKey, NULL, out, outSz, plain,
                &plainSz, srvCtx), 0);
        #endif
            ExpectIntEQ(plainSz, sizeof(msg));
            ExpectIntEQ(XMEMCMP(plain, msg, sizeof(msg)), 0);
            if (useDev) {
                ExpectIntGT(cnt.kdf, 0);
                ExpectIntGT(cnt.cipher, 0);
            }
            else {
                ExpectIntEQ(cnt.kdf, 0);
                ExpectIntEQ(cnt.cipher, 0);
            }
            if (mode == 1 || (mode == 2 && !isGcm)) {
                ExpectIntGT(cnt.hmac, 0);
            }
            else {
                ExpectIntEQ(cnt.hmac, 0);
            }
        }
    }

    wc_ecc_ctx_free(srvCtx);
    wc_ecc_ctx_free(cliCtx);
    wc_ecc_free(&srvKey);
    wc_ecc_free(&cliKey);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(cbDevId);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_ecies_ctx_devid_steps */

#if defined(WOLF_CRYPTO_CB_FIND) && defined(HAVE_ECC) && \
    defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(NO_SHA256) && \
    (defined(HAVE_AES_CBC) || \
     (defined(HAVE_AESGCM) && (defined(WOLFSSL_ECIES_GEN_IV) || \
        defined(WOLFSSL_ECIES_OLD) || \
        defined(WOLFSSL_ECIES_STATIC_GCM_NONCE)))) && defined(WOLFSSL_AES_128)
/* What the finder-routed callback saw: whether it ran and which devId the
 * finder handed it. */
typedef struct EciesFindSeen {
    int invoked;
    int devId;
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    int error;
#endif
} EciesFindSeen;

static int eciesFindArmed = 0;
static int eciesFindDevId = INVALID_DEVID;

/* Finder: send untagged public-key work to the test device, but only while
 * armed, so the callback's own call back into software is not routed again. */
static int myEciesFindCb(int devId, int algoType)
{
    if (eciesFindArmed && devId == INVALID_DEVID &&
            algoType == WC_ALGO_TYPE_PK) {
        return eciesFindDevId;
    }
    return devId;
}

static int myEciesFindCryptoCb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    EciesFindSeen* seen = (EciesFindSeen*)ctx;
    int ret;

    if (info->algo_type != WC_ALGO_TYPE_PK ||
            (info->pk.type != WC_PK_TYPE_ECIES_ENCRYPT &&
             info->pk.type != WC_PK_TYPE_ECIES_DECRYPT)) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    seen->devId = devIdArg;
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    if (seen->error != 0) {
        seen->invoked = 1;
        return seen->error;
    }
#endif
    eciesFindArmed = 0;
    ret = myEciesApiCryptoCb(devIdArg, info, &seen->invoked);
    eciesFindArmed = 1;
    return ret;
}
#endif

/*
 * With WOLF_CRYPTO_CB_FIND a context that was never given a device is not
 * software by itself: the registered finder is asked, and it can hand the
 * ECIES job to a device.  Check that the callback is reached that way, with
 * the finder's devId, and that it is not reached once the finder is gone.
 */
int test_wc_ecc_ecies_find_cb(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB_FIND) && defined(HAVE_ECC) && \
    defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_NO_MALLOC) && \
    !defined(NO_SHA256) && \
    (defined(HAVE_AES_CBC) || \
     (defined(HAVE_AESGCM) && (defined(WOLFSSL_ECIES_GEN_IV) || \
        defined(WOLFSSL_ECIES_OLD) || \
        defined(WOLFSSL_ECIES_STATIC_GCM_NONCE)))) && defined(WOLFSSL_AES_128)
    const int     cbDevId = 0x45434233; /* 'ECB3' */
    EciesFindSeen seen;
    ecc_key       cliKey;
    ecc_key       srvKey;
    WC_RNG        rng;
    ecEncCtx*     cliCtx = NULL;
    ecEncCtx*     srvCtx = NULL;
    byte          cliSalt[EXCHANGE_SALT_SZ];
    byte          srvSalt[EXCHANGE_SALT_SZ];
    const byte*   tmpSalt = NULL;
    byte          msg[32];
    byte          out[256];
    byte          plain[64];
    word32        outSz;
    word32        plainSz;
    int           i;
    int           withFinder;
    int           registered = 0;

    XMEMSET(&seen, 0, sizeof(seen));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&cliKey, 0, sizeof(cliKey));
    XMEMSET(&srvKey, 0, sizeof(srvKey));
    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(cbDevId, myEciesFindCryptoCb,
        &seen), 0);
    if (EXPECT_SUCCESS())
        registered = 1;

    ExpectIntEQ(wc_InitRng(&rng), 0);
    /* Neither the keys nor the contexts ever get a device id. */
    ExpectIntEQ(wc_ecc_init(&cliKey), 0);
    ExpectIntEQ(wc_ecc_init(&srvKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &cliKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &srvKey), 0);
#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_set_rng(&cliKey, &rng), 0);
    ExpectIntEQ(wc_ecc_set_rng(&srvKey, &rng), 0);
#endif
    ExpectNotNull(cliCtx = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));
    ExpectNotNull(srvCtx = wc_ecc_ctx_new(REQ_RESP_SERVER, &rng));

    /* First with the finder in place, then without it. */
    for (withFinder = 1; withFinder >= 0 && EXPECT_SUCCESS(); withFinder--) {
        ExpectIntEQ(wc_ecc_ctx_reset(cliCtx, &rng), 0);
        ExpectIntEQ(wc_ecc_ctx_reset(srvCtx, &rng), 0);
        ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(cliCtx));
        if (tmpSalt != NULL)
            XMEMCPY(cliSalt, tmpSalt, EXCHANGE_SALT_SZ);
        ExpectNotNull(tmpSalt = wc_ecc_ctx_get_own_salt(srvCtx));
        if (tmpSalt != NULL)
            XMEMCPY(srvSalt, tmpSalt, EXCHANGE_SALT_SZ);
        ExpectIntEQ(wc_ecc_ctx_set_peer_salt(cliCtx, srvSalt), 0);
        ExpectIntEQ(wc_ecc_ctx_set_peer_salt(srvCtx, cliSalt), 0);

        eciesFindDevId = cbDevId;
        eciesFindArmed = withFinder;
        wc_CryptoCb_SetDeviceFindCb(withFinder ? myEciesFindCb : NULL);

        XMEMSET(&seen, 0, sizeof(seen));
        seen.devId = INVALID_DEVID;
        outSz = (word32)sizeof(out);
        ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out,
            &outSz, cliCtx), 0);
        ExpectIntEQ(seen.invoked, withFinder);
        ExpectIntEQ(seen.devId, withFinder ? cbDevId : INVALID_DEVID);

        XMEMSET(&seen, 0, sizeof(seen));
        seen.devId = INVALID_DEVID;
        XMEMSET(plain, 0, sizeof(plain));
        plainSz = (word32)sizeof(plain);
    #ifdef WOLFSSL_ECIES_OLD
        ExpectIntEQ(wc_ecc_decrypt(&srvKey, &cliKey, out, outSz, plain,
            &plainSz, srvCtx), 0);
    #else
        ExpectIntEQ(wc_ecc_decrypt(&srvKey, NULL, out, outSz, plain,
            &plainSz, srvCtx), 0);
    #endif
        ExpectIntEQ(seen.invoked, withFinder);
        ExpectIntEQ(seen.devId, withFinder ? cbDevId : INVALID_DEVID);
        ExpectIntEQ(plainSz, sizeof(msg));
        ExpectIntEQ(XMEMCMP(plain, msg, sizeof(msg)), 0);
    }

#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    (defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_COUNTER) || \
        !defined(WOLFSSL_ECIES_GEN_IV))
    /* The finder can route a NULL context, too. Exercise both device
     * errors and a successful round trip through that route. */
    eciesFindArmed = 1;
    wc_CryptoCb_SetDeviceFindCb(myEciesFindCb);
    seen.error = WC_NO_ERR_TRACE(WC_HW_E);
    seen.invoked = 0;
    outSz = (word32)sizeof(out);
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out,
        &outSz, NULL), WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(seen.invoked, 1);

    seen.error = 0;
    seen.invoked = 0;
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out,
        &outSz, NULL), 0);
    ExpectIntEQ(seen.invoked, 1);

    seen.error = WC_NO_ERR_TRACE(WC_HW_E);
    seen.invoked = 0;
    plainSz = (word32)sizeof(plain);
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &cliKey, out, outSz, plain,
        &plainSz, NULL), WC_NO_ERR_TRACE(WC_HW_E));
    ExpectIntEQ(seen.invoked, 1);

    seen.error = 0;
    seen.invoked = 0;
    ExpectIntEQ(wc_ecc_decrypt(&srvKey, &cliKey, out, outSz, plain,
        &plainSz, NULL), 0);
    ExpectIntEQ(seen.invoked, 1);
    ExpectIntEQ(plainSz, sizeof(msg));
    ExpectBufEQ(plain, msg, sizeof(msg));
#endif

    wc_CryptoCb_SetDeviceFindCb(NULL);
    eciesFindArmed = 0;
    wc_ecc_ctx_free(srvCtx);
    wc_ecc_ctx_free(cliCtx);
    wc_ecc_free(&srvKey);
    wc_ecc_free(&cliKey);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    if (registered)
        wc_CryptoCb_UnRegisterDevice(cbDevId);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_ecies_find_cb */

/*
 * The ECIES AES-GCM DEM needs an RNG only in GEN_IV mode, where it generates a
 * random per-message nonce (default mode uses a fixed nonce and OLD derives it
 * from the KDF - neither needs an RNG).  MISSING_RNG_E is therefore observable
 * only when GCM is the *default* DEM (no AES-CBC/CTR in the build) AND
 * WOLFSSL_ECIES_GEN_IV is set, so that encrypting with a NULL context (no RNG)
 * and a key with no RNG hits the guard.  Otherwise the test compiles out.
 */
int test_wc_ecc_ecies_gcm_no_rng(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_ENCRYPT) && !defined(WC_NO_RNG) && \
    !defined(NO_AES) && defined(HAVE_AESGCM) && !defined(HAVE_AES_CBC) && \
    !defined(WOLFSSL_AES_COUNTER) && defined(WOLFSSL_ECIES_GEN_IV) && \
    !defined(WOLFSSL_NO_MALLOC) && \
    (defined(WOLFSSL_AES_128) || defined(WOLFSSL_AES_256))
    WC_RNG   rng;
    ecc_key  cliKey;
    ecc_key  srvKey;
    byte     msg[32];
    byte     out[256];
    word32   outSz = (word32)sizeof(out);
    int      i;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&cliKey, 0, sizeof(cliKey));
    XMEMSET(&srvKey, 0, sizeof(srvKey));
    for (i = 0; i < (int)sizeof(msg); i++)
        msg[i] = (byte)i;

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&cliKey), 0);
    ExpectIntEQ(wc_ecc_init(&srvKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &cliKey), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, KEY32, &srvKey), 0);

    /* Deliberately do NOT call wc_ecc_set_rng() on cliKey, and pass a NULL
     * context so no RNG is available for the GCM nonce. */
    ExpectIntEQ(wc_ecc_encrypt(&cliKey, &srvKey, msg, sizeof(msg), out, &outSz,
        NULL), WC_NO_ERR_TRACE(MISSING_RNG_E));

    wc_ecc_free(&srvKey);
    wc_ecc_free(&cliKey);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_ecies_gcm_no_rng */

/*
 * Testing wc_ecc_del_point() and wc_ecc_new_point()
 */
int test_wc_ecc_del_point(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC)
    ecc_point* pt = NULL;

    ExpectNotNull(pt = wc_ecc_new_point());
    wc_ecc_del_point(pt);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_del_point */

/*
 * Testing wc_ecc_point_is_at_infinity(), wc_ecc_export_point_der(),
 * wc_ecc_import_point_der(), wc_ecc_copy_point(), wc_ecc_point_is_on_curve(),
 * and wc_ecc_cmp_point()
 */
int test_wc_ecc_pointFns(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && \
    !defined(WC_NO_RNG) && !defined(WOLFSSL_ATECC508A) && \
    !defined(WOLFSSL_ATECC608A) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(WOLFSSL_NO_ECC_SW)
    ecc_key    key;
    WC_RNG     rng;
    int        ret;
    ecc_point* point = NULL;
    ecc_point* cpypt = NULL;
    int        idx = 0;
    int        keySz = KEY32;
    byte       der[DER_SZ(KEY32)];
    word32     derlenChk = 0;
    word32     derSz = DER_SZ(KEY32);

    /* Init stack variables. */
    XMEMSET(der, 0, derSz);
    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ret = wc_ecc_make_key(&rng, keySz, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ExpectNotNull(point = wc_ecc_new_point());
    ExpectNotNull(cpypt = wc_ecc_new_point());

    /* Export */
    ExpectIntEQ(wc_ecc_export_point_der((idx = key.idx), &key.pubkey, NULL,
        &derlenChk), WC_NO_ERR_TRACE(LENGTH_ONLY_E));
    /* Check length value. */
    ExpectIntEQ(derSz, derlenChk);
    ExpectIntEQ(wc_ecc_export_point_der((idx = key.idx), &key.pubkey, der,
        &derSz), 0);
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_export_point_der(-2, &key.pubkey, der, &derSz),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_export_point_der((idx = key.idx), NULL, der, &derSz),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_export_point_der((idx = key.idx), &key.pubkey, der,
        NULL), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    /* Import */
    ExpectIntEQ(wc_ecc_import_point_der(der, derSz, idx, point), 0);
    ExpectIntEQ(wc_ecc_cmp_point(&key.pubkey, point), 0);
    /* Test bad args. */
    ExpectIntEQ( wc_ecc_import_point_der(NULL, derSz, idx, point),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_import_point_der(der, derSz, idx, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_import_point_der(der, derSz, -1, point),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_import_point_der(der, derSz + 1, idx, point),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    /* Copy */
    ExpectIntEQ(wc_ecc_copy_point(point, cpypt), 0);
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_copy_point(NULL, cpypt), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_copy_point(point, NULL), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    /* Compare point */
    ExpectIntEQ(wc_ecc_cmp_point(point, cpypt), 0);
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_cmp_point(NULL, cpypt), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_cmp_point(point, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* At infinity if return == 1, otherwise return == 0. */
    ExpectIntEQ(wc_ecc_point_is_at_infinity(point), 0);
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_point_is_at_infinity(NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION>2)))
    /* On curve if ret == 0 */
    ExpectIntEQ(wc_ecc_point_is_on_curve(point, idx), 0);
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_point_is_on_curve(NULL, idx),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_point_is_on_curve(point, 1000),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
#endif /* !HAVE_SELFTEST && (!HAVE_FIPS || HAVE_FIPS_VERSION > 2) */

    /* Free */
    wc_ecc_del_point(point);
    wc_ecc_del_point(cpypt);
    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_pointFns */

/*
 * Testing wc_ecc_shared_secret_ssh()
 */
int test_wc_ecc_shared_secret_ssh(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && \
    !defined(WC_NO_RNG) && !defined(WOLFSSL_ATECC508A) && \
    !defined(WOLFSSL_ATECC608A) && !defined(PLUTON_CRYPTO_ECC) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_MICROCHIP_TA100) && !defined(WOLFSSL_NO_ECC_SW)
    ecc_key key;
    ecc_key key2;
    WC_RNG  rng;
    int     ret;
    int     keySz = KEY32;
    /* ECDH needs both keys on one curve, SP 800-56A Rev 3 sec 5.7.1.2. */
    int     key2Sz = KEY32;
    byte    secret[KEY32];
    word32  secretLen = (word32)keySz;

    /* Init stack variables. */
    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&key2, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(secret, 0, secretLen);
    PRIVATE_KEY_UNLOCK();

    /* Make keys */
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, keySz, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);

    ExpectIntEQ(wc_ecc_init(&key2), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, key2Sz, &key2);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key2.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

#if defined(ECC_TIMING_RESISTANT) && (!defined(HAVE_FIPS) || \
    (!defined(HAVE_FIPS_VERSION) || (HAVE_FIPS_VERSION != 2))) && \
    !defined(HAVE_SELFTEST)
    ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
#endif

    ExpectIntEQ(wc_ecc_shared_secret_ssh(&key, &key2.pubkey, secret,
        &secretLen), 0);
    /* Pass in bad args. */
    ExpectIntEQ(wc_ecc_shared_secret_ssh(NULL, &key2.pubkey, secret,
        &secretLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_shared_secret_ssh(&key, NULL, secret, &secretLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_shared_secret_ssh(&key, &key2.pubkey, NULL, &secretLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_shared_secret_ssh(&key, &key2.pubkey, secret, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    key.type = ECC_PUBLICKEY;
    ExpectIntEQ(wc_ecc_shared_secret_ssh(&key, &key2.pubkey, secret,
        &secretLen), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    PRIVATE_KEY_LOCK();

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);
    wc_ecc_free(&key2);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_shared_secret_ssh */

/*
 * Testing wc_ecc_verify_hash_ex() and wc_ecc_verify_hash_ex()
 */
int test_wc_ecc_verify_hash_ex(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && defined(WOLFSSL_PUBLIC_MP) \
    && !defined(WC_NO_RNG) && !defined(WOLFSSL_ATECC508A) && \
       !defined(WOLFSSL_ATECC608A) && !defined(WOLFSSL_KCAPI_ECC) && \
       !defined(WOLFSSL_MICROCHIP_TA100)
    ecc_key       key;
    WC_RNG        rng;
    int           ret;
    mp_int        r;
    mp_int        s;
    mp_int        z;
    unsigned char hash[] = "Everyone gets Friday off.EccSig";
    unsigned char iHash[] = "Everyone gets Friday off.......";
    unsigned char shortHash[] = TEST_STRING;
    word32        hashlen = sizeof(hash);
    word32        iHashLen = sizeof(iHash);
    word32        shortHashLen = sizeof(shortHash);
    int           keySz = KEY32;
    int           verify_ok = 0;

    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(&r, 0, sizeof(mp_int));
    XMEMSET(&s, 0, sizeof(mp_int));
    XMEMSET(&z, 0, sizeof(mp_int));

    /* Initialize r, s and z. */
    ExpectIntEQ(mp_init_multi(&r, &s, &z, NULL, NULL, NULL), MP_OKAY);

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, keySz, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_ecc_sign_hash_ex(hash, hashlen, &rng, &key, &r, &s), 0);
    /* verify_ok should be 1. */
    ExpectIntEQ(wc_ecc_verify_hash_ex(&r, &s, hash, hashlen, &verify_ok, &key),
        0);
    ExpectIntEQ(verify_ok, 1);

    /* verify_ok should be 0 */
    ExpectIntEQ(wc_ecc_verify_hash_ex(&r, &s, iHash, iHashLen, &verify_ok,
        &key), 0);
    ExpectIntEQ(verify_ok, 0);

    /* verify_ok should be 0. */
    ExpectIntEQ(wc_ecc_verify_hash_ex(&r, &s, shortHash, shortHashLen,
        &verify_ok, &key), 0);
    ExpectIntEQ(verify_ok, 0);

    /* Test bad args. */
    ExpectIntEQ(wc_ecc_sign_hash_ex(NULL, hashlen, &rng, &key, &r, &s),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sign_hash_ex(hash, hashlen, NULL, &key, &r, &s),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sign_hash_ex(hash, hashlen, &rng, NULL, &r, &s),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sign_hash_ex(hash, hashlen, &rng, &key, NULL, &s),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_sign_hash_ex(hash, hashlen, &rng, &key, &r, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_verify_hash_ex(NULL, &s, shortHash, shortHashLen,
        &verify_ok, &key), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_verify_hash_ex(&r, NULL, shortHash, shortHashLen,
        &verify_ok, &key), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_verify_hash_ex(&z, &s, shortHash, shortHashLen,
        &verify_ok, &key), WC_NO_ERR_TRACE(MP_ZERO_E));
    ExpectIntEQ(wc_ecc_verify_hash_ex(&r, &z, shortHash, shortHashLen,
        &verify_ok, &key), WC_NO_ERR_TRACE(MP_ZERO_E));
    ExpectIntEQ(wc_ecc_verify_hash_ex(&z, &z, shortHash, shortHashLen,
        &verify_ok, &key), WC_NO_ERR_TRACE(MP_ZERO_E));
    ExpectIntEQ(wc_ecc_verify_hash_ex(&r, &s, NULL, shortHashLen, &verify_ok,
        &key), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_verify_hash_ex(&r, &s, shortHash, shortHashLen, NULL,
        &key), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_verify_hash_ex(&r, &s, shortHash, shortHashLen,
        &verify_ok, NULL), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    wc_ecc_free(&key);
    mp_free(&r);
    mp_free(&s);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_verify_hash_ex */

/* A non-blocking verify judges the r it was started with: resuming with an r
 * chosen to match the point computed for a decoy must not be accepted. */
int test_wc_ecc_verify_hash_ex_nonblock_resume_r(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_VERIFY) && defined(WC_ECC_NONBLOCK) && \
    defined(WOLFSSL_HAVE_SP_ECC) && !defined(WOLFSSL_SP_NO_256) && \
    defined(WOLFSSL_PUBLIC_MP) && defined(HAVE_ECC_KEY_EXPORT) && \
    !defined(WC_NO_RNG)
    ecc_key      key;
    WC_RNG       rng;
    ecc_nb_ctx_t nbCtx;
    ecc_point*   p = NULL;
    mp_int       one;
    mp_int       rStar;
    mp_int       k;
    mp_int       order;
    mp_int       prime;
    mp_int       a;
    byte         priv[32];
    word32       privSz = (word32)sizeof(priv);
    int          ret = 0;
    int          res = 0;
    static const byte hash[32] = {
        0x8d, 0x28, 0xa3, 0x8b, 0x0b, 0xa9, 0xfe, 0xd4, 0x0e, 0x54, 0xc4, 0x17,
        0x3d, 0x54, 0x66, 0x34, 0xbf, 0x5d, 0x6f, 0x46, 0xc2, 0x20, 0xcb, 0xc3,
        0x22, 0xe9, 0xb0, 0xdf, 0xe7, 0x64, 0x3f, 0xd9
    };

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&nbCtx, 0, sizeof(nbCtx));

    ExpectIntEQ(mp_init_multi(&one, &rStar, &k, &order, &prime, &a), MP_OKAY);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, KEY32, &key, ECC_SECP256R1), 0);
    ExpectNotNull(p = wc_ecc_new_point());

    /* With r = s = 1 the verify computes e.G + Q = (e + d).G. Its x mod n is
     * the r that would pass if r were taken from the resumed call. */
    ExpectIntEQ(mp_set(&one, 1), MP_OKAY);
    ExpectIntEQ(wc_ecc_export_private_only(&key, priv, &privSz), 0);
    ExpectIntEQ(mp_read_unsigned_bin(&k, priv, privSz), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&rStar, hash, sizeof(hash)), MP_OKAY);
    ExpectNotNull(key.dp);
    if (key.dp != NULL) {
        ExpectIntEQ(mp_read_radix(&order, key.dp->order, MP_RADIX_HEX),
            MP_OKAY);
        ExpectIntEQ(mp_read_radix(&prime, key.dp->prime, MP_RADIX_HEX),
            MP_OKAY);
        ExpectIntEQ(mp_read_radix(&a, key.dp->Af, MP_RADIX_HEX), MP_OKAY);
    }
    if ((key.dp != NULL) && (p != NULL)) {
        ExpectIntEQ(mp_read_radix(p->x, key.dp->Gx, MP_RADIX_HEX), MP_OKAY);
        ExpectIntEQ(mp_read_radix(p->y, key.dp->Gy, MP_RADIX_HEX), MP_OKAY);
        ExpectIntEQ(mp_set(p->z, 1), MP_OKAY);
    }
    ExpectIntEQ(mp_addmod(&k, &rStar, &order, &k), MP_OKAY);
    ExpectIntEQ(wc_ecc_mulmod(&k, p, p, &a, &prime, 1), MP_OKAY);
    ExpectIntEQ(mp_mod(p->x, &order, &rStar), MP_OKAY);

    ExpectIntEQ(wc_ecc_set_nonblock(&key, &nbCtx), 0);

    /* Start with the decoy, then resume with r*. */
    ret = wc_ecc_verify_hash_ex(&one, &one, hash, sizeof(hash), &res, &key);
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    do {
        ret = wc_ecc_verify_hash_ex(&rStar, &one, hash, sizeof(hash), &res,
            &key);
    } while (ret == WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    ExpectIntEQ(ret, 0);
    ExpectIntEQ(res, 0);

    /* Verified on its own from the start, r* with s = 1 is also invalid. */
    res = 1;
    do {
        ret = wc_ecc_verify_hash_ex(&rStar, &one, hash, sizeof(hash), &res,
            &key);
    } while (ret == WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    ExpectIntEQ(ret, 0);
    ExpectIntEQ(res, 0);

    wc_ecc_del_point(p);
    mp_free(&a);
    mp_free(&prime);
    mp_free(&order);
    mp_free(&k);
    mp_free(&rStar);
    mp_free(&one);
    ForceZero(priv, sizeof(priv));
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
}

/* A non-blocking ECDH that is abandoned must not let the next shared secret
 * skip the peer point check, after wc_ecc_set_nonblock() resets the context
 * or turns non-blocking mode off. */
int test_wc_ecc_shared_secret_nonblock_reset(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE) && defined(WC_ECC_NONBLOCK) && \
    defined(WOLFSSL_HAVE_SP_ECC) && !defined(WOLFSSL_SP_NO_256) && \
    defined(WOLFSSL_PUBLIC_MP) && !defined(WC_NO_RNG)
    ecc_key      key;
    ecc_key      peer;
    WC_RNG       rng;
    ecc_nb_ctx_t nbCtx;
    ecc_point*   bad = NULL;
    byte         out[MAX_ECC_BYTES];
    word32       outLen;
    int          ret;
    int          i;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&peer, 0, sizeof(peer));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&nbCtx, 0, sizeof(nbCtx));

    ret = wc_ecc_init(&key);
    ExpectIntEQ(ret, 0);
    ret = wc_ecc_init(&peer);
    ExpectIntEQ(ret, 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, KEY32, &key, ECC_SECP256R1), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, KEY32, &peer, ECC_SECP256R1), 0);
#ifdef ECC_TIMING_RESISTANT
    ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
#endif

    /* bad is the peer's point with y changed, so it is not on the curve. */
    ExpectNotNull(bad = wc_ecc_new_point());
    ExpectIntEQ(wc_ecc_copy_point(&peer.pubkey, bad), 0);
    ExpectIntEQ(mp_add_d(bad->y, 1, bad->y), MP_OKAY);
    outLen = (word32)sizeof(out);
    ExpectIntNE(wc_ecc_shared_secret_ex(&key, bad, out, &outLen), 0);

    for (i = 0; i < 2; i++) {
        ExpectIntEQ(wc_ecc_set_nonblock(&key, &nbCtx), 0);

        /* Start with the valid peer point and abandon the operation. */
        outLen = (word32)sizeof(out);
        ret = wc_ecc_shared_secret_ex(&key, &peer.pubkey, out, &outLen);
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(MP_WOULDBLOCK));

        /* Reset the context, or turn non-blocking mode off. */
        ExpectIntEQ(wc_ecc_set_nonblock(&key, (i == 0) ? &nbCtx : NULL), 0);

        /* The point that is not on the curve is still rejected. */
        outLen = (word32)sizeof(out);
        do {
            ret = wc_ecc_shared_secret_ex(&key, bad, out, &outLen);
        } while (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK));
        ExpectIntNE(ret, 0);
    }

    wc_ecc_del_point(bad);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&peer);
    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
}

#if defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    defined(WC_ECC_NONBLOCK) && defined(WOLFSSL_HAVE_SP_ECC) && \
    !defined(WC_NO_RNG)
static int ecc_nb_verify_all(const byte* sig, word32 sigLen, const byte* hash,
    word32 hashLen, int* res, ecc_key* key)
{
    int ret;

    do {
        ret = wc_ecc_verify_hash(sig, sigLen, hash, hashLen, res, key);
    } while (ret == WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    return ret;
}

static int ecc_nb_sign_all(const byte* hash, word32 hashLen, byte* sig,
    word32* sigLen, WC_RNG* rng, ecc_key* key, int* calls)
{
    word32 sz = *sigLen;
    int ret;

    *calls = 0;
    do {
        *sigLen = sz;
        ret = wc_ecc_sign_hash(hash, hashLen, sig, sigLen, rng, key);
        (*calls)++;
    } while (ret == WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    return ret;
}

#ifdef HAVE_ECC_DHE
static int ecc_nb_secret_all(ecc_key* key, ecc_point* point, byte* out,
    word32* outLen)
{
    int ret;

    do {
        ret = wc_ecc_shared_secret_ex(key, point, out, outLen);
    } while (ret == WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    return ret;
}
#endif

/* Abandon a non-blocking operation, then start another on the same key with
 * other inputs: the new one must not resume the old one. */
static int ecc_nb_restart_curve(int curveId, int keySz, word32 hashSz)
{
    EXPECT_DECLS;
    ecc_key      key;
    ecc_key      peerA;
    ecc_key      peerB;
    WC_RNG       rng;
    ecc_nb_ctx_t nbCtx;
    byte         hashA[MAX_ECC_BYTES];
    byte         hashB[MAX_ECC_BYTES];
    byte         sigA[ECC_MAX_SIG_SIZE];
    byte         sigB[ECC_MAX_SIG_SIZE];
    word32       sigALen = (word32)sizeof(sigA);
    word32       sigBLen;
#ifdef HAVE_ECC_DHE
    byte         secret[MAX_ECC_BYTES];
    byte         expect[MAX_ECC_BYTES];
    word32       outLen;
    word32       expectLen = (word32)sizeof(expect);
#ifdef WOLFSSL_PUBLIC_MP
    ecc_point*   bad = NULL;
#endif
#endif
    int          res = 0;
    int          calls = 0;
    int          ret;
    int          i;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&peerA, 0, sizeof(peerA));
    XMEMSET(&peerB, 0, sizeof(peerB));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&nbCtx, 0, sizeof(nbCtx));
    XMEMSET(hashA, 0x11, sizeof(hashA));
    XMEMSET(hashB, 0x22, sizeof(hashB));
    if (hashSz > WC_MAX_DIGEST_SIZE) {
        hashSz = WC_MAX_DIGEST_SIZE;
    }

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_init(&peerA), 0);
    ExpectIntEQ(wc_ecc_init(&peerB), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, keySz, &key, curveId), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, keySz, &peerA, curveId), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, keySz, &peerB, curveId), 0);
#ifdef ECC_TIMING_RESISTANT
    ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
#endif
    ExpectIntEQ(wc_ecc_sign_hash(hashA, hashSz, sigA, &sigALen, &rng,
        &key), 0);

    ExpectIntEQ(wc_ecc_set_nonblock(&key, &nbCtx), 0);

    /* Verify a good signature, abandon it, then verify the signature against
     * another hash. */
    ret = wc_ecc_verify_hash(sigA, sigALen, hashA, hashSz, &res, &key);
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    res = 1;
    ExpectIntEQ(ecc_nb_verify_all(sigA, sigALen, hashB, hashSz, &res,
        &key), 0);
    ExpectIntEQ(res, 0);
    ExpectIntEQ(ecc_nb_verify_all(sigA, sigALen, hashA, hashSz, &res,
        &key), 0);
    ExpectIntEQ(res, 1);

    /* Sign one hash up to its last step, then sign another. */
    sigBLen = (word32)sizeof(sigB);
    ExpectIntEQ(ecc_nb_sign_all(hashA, hashSz, sigB, &sigBLen, &rng,
        &key, &calls), 0);
    ExpectIntGT(calls, 1);
    for (i = 0; i < calls - 1; i++) {
        sigBLen = (word32)sizeof(sigB);
        ret = wc_ecc_sign_hash(hashA, hashSz, sigB, &sigBLen, &rng,
            &key);
        if (ret != WC_NO_ERR_TRACE(FP_WOULDBLOCK)) {
            break;
        }
    }
    sigBLen = (word32)sizeof(sigB);
    ExpectIntEQ(ecc_nb_sign_all(hashB, hashSz, sigB, &sigBLen, &rng,
        &key, &calls), 0);
    ExpectIntEQ(ecc_nb_verify_all(sigB, sigBLen, hashB, hashSz, &res,
        &key), 0);
    ExpectIntEQ(res, 1);

    /* The same hash bytes with a shorter length are another hash. */
    for (i = 0; i < calls - 1; i++) {
        sigBLen = (word32)sizeof(sigB);
        ret = wc_ecc_sign_hash(hashB, hashSz, sigB, &sigBLen, &rng, &key);
        if (ret != WC_NO_ERR_TRACE(FP_WOULDBLOCK)) {
            break;
        }
    }
    sigBLen = (word32)sizeof(sigB);
    ExpectIntEQ(ecc_nb_sign_all(hashB, hashSz - 4, sigB, &sigBLen,
        &rng, &key, &calls), 0);
    ExpectIntEQ(ecc_nb_verify_all(sigB, sigBLen, hashB, hashSz - 4,
        &res, &key), 0);
    ExpectIntEQ(res, 1);

    /* Abandon a verify half way, then sign on the same key. */
    calls = 0;
    do {
        ret = wc_ecc_verify_hash(sigA, sigALen, hashA, hashSz, &res, &key);
        calls++;
    } while (ret == WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    for (i = 0; i < calls / 2; i++) {
        ExpectIntEQ(wc_ecc_verify_hash(sigA, sigALen, hashA, hashSz, &res,
            &key), WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    }
    sigBLen = (word32)sizeof(sigB);
    ExpectIntEQ(ecc_nb_sign_all(hashB, hashSz, sigB, &sigBLen, &rng, &key,
        &calls), 0);
    res = 0;
    ExpectIntEQ(ecc_nb_verify_all(sigB, sigBLen, hashB, hashSz, &res, &key),
        0);
    ExpectIntEQ(res, 1);

#ifdef HAVE_ECC_DHE
    /* Agree with one peer, abandon it, then agree with another. */
    ExpectIntEQ(ecc_nb_secret_all(&key, &peerB.pubkey, expect, &expectLen), 0);
    outLen = (word32)sizeof(secret);
    ExpectIntEQ(wc_ecc_shared_secret_ex(&key, &peerA.pubkey, secret, &outLen),
        WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    outLen = (word32)sizeof(secret);
    ExpectIntEQ(ecc_nb_secret_all(&key, &peerB.pubkey, secret, &outLen), 0);
    ExpectIntEQ(outLen, expectLen);
    ExpectBufEQ(secret, expect, expectLen);

    /* A smaller output buffer than the abandoned agreement had is checked. */
    outLen = (word32)sizeof(secret);
    ExpectIntEQ(wc_ecc_shared_secret_ex(&key, &peerA.pubkey, secret, &outLen),
        WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    outLen = 1;
    ExpectIntEQ(ecc_nb_secret_all(&key, &peerA.pubkey, secret, &outLen),
        WC_NO_ERR_TRACE(BUFFER_E));

    /* Another output buffer of the same size starts over too. */
    outLen = (word32)sizeof(secret);
    ExpectIntEQ(wc_ecc_shared_secret_ex(&key, &peerA.pubkey, secret, &outLen),
        WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    expectLen = (word32)sizeof(expect);
    ExpectIntEQ(ecc_nb_secret_all(&key, &peerB.pubkey, expect, &expectLen),
        0);
    outLen = (word32)sizeof(secret);
    ExpectIntEQ(ecc_nb_secret_all(&key, &peerB.pubkey, secret, &outLen), 0);
    ExpectBufEQ(secret, expect, expectLen);

    /* A verify, then a sign, each after an abandoned agreement. */
    outLen = (word32)sizeof(secret);
    ExpectIntEQ(wc_ecc_shared_secret_ex(&key, &peerA.pubkey, secret, &outLen),
        WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    ExpectIntEQ(ecc_nb_verify_all(sigA, sigALen, hashA, hashSz, &res, &key),
        0);
    ExpectIntEQ(res, 1);
    outLen = (word32)sizeof(secret);
    ExpectIntEQ(wc_ecc_shared_secret_ex(&key, &peerA.pubkey, secret, &outLen),
        WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    sigBLen = (word32)sizeof(sigB);
    ExpectIntEQ(ecc_nb_sign_all(hashB, hashSz, sigB, &sigBLen, &rng, &key,
        &calls), 0);
    ExpectIntEQ(ecc_nb_verify_all(sigB, sigBLen, hashB, hashSz, &res, &key),
        0);
    ExpectIntEQ(res, 1);

#ifdef WOLFSSL_PUBLIC_MP
    /* A point off the curve is checked even when an agreement on a valid
     * point was abandoned. */
    ExpectNotNull(bad = wc_ecc_new_point());
    ExpectIntEQ(wc_ecc_copy_point(&peerA.pubkey, bad), 0);
    ExpectIntEQ(mp_add_d(bad->y, 1, bad->y), MP_OKAY);
    outLen = (word32)sizeof(secret);
    ExpectIntEQ(wc_ecc_shared_secret_ex(&key, &peerA.pubkey, secret, &outLen),
        WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    outLen = (word32)sizeof(secret);
    ExpectIntNE(ecc_nb_secret_all(&key, bad, secret, &outLen), 0);

    /* The peer's x plus 2^(8 * size) is wider than the curve: it fails,
     * fresh or after an abandoned call on the peer's own point. */
    ExpectIntEQ(mp_2expt(bad->x, keySz * 8), MP_OKAY);
    ExpectIntEQ(mp_add(bad->x, peerA.pubkey.x, bad->x), MP_OKAY);
    ExpectIntEQ(mp_copy(peerA.pubkey.y, bad->y), MP_OKAY);
    outLen = (word32)sizeof(secret);
    ret = wc_ecc_shared_secret_ex(&key, bad, secret, &outLen);
    ExpectIntNE(ret, 0);
    ExpectIntNE(ret, WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    ExpectIntEQ(wc_ecc_shared_secret_ex(&key, &peerA.pubkey, secret, &outLen),
        WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    ret = wc_ecc_shared_secret_ex(&key, bad, secret, &outLen);
    ExpectIntNE(ret, 0);
    ExpectIntNE(ret, WC_NO_ERR_TRACE(FP_WOULDBLOCK));

#ifdef WOLFSSL_SP_INT_NEGATIVE
    /* The peer's point with -y does not resume the agreement on +y. */
    ExpectIntEQ(wc_ecc_copy_point(&peerA.pubkey, bad), 0);
    if (EXPECT_SUCCESS()) {
        bad->y->sign = MP_NEG;
    }
    outLen = (word32)sizeof(secret);
    ExpectIntEQ(wc_ecc_shared_secret_ex(&key, &peerA.pubkey, secret, &outLen),
        WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    ret = wc_ecc_shared_secret_ex(&key, bad, secret, &outLen);
    ExpectIntNE(ret, 0);
    ExpectIntNE(ret, WC_NO_ERR_TRACE(FP_WOULDBLOCK));
#endif
    wc_ecc_del_point(bad);
#endif
#endif

    wc_ecc_free(&peerB);
    wc_ecc_free(&peerA);
    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    return EXPECT_RESULT();
}
#if !defined(WOLFSSL_SP_NO_256) && defined(WOLFSSL_SP_384) && \
    !defined(WOLFSSL_VALIDATE_ECC_KEYGEN)
/* A key generation abandoned on one curve, then run on another. */
static int ecc_nb_keygen_switch_curve(void)
{
    EXPECT_DECLS;
    ecc_key      key;
    WC_RNG       rng;
    ecc_nb_ctx_t nbCtx;
    int          ret;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_set_nonblock(&key, &nbCtx), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 32, &key, ECC_SECP256R1),
        WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 32, &key, ECC_SECP256R1),
        WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    do {
        ret = wc_ecc_make_key_ex(&rng, 48, &key, ECC_SECP384R1);
    } while (ret == WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    ExpectIntEQ(ret, 0);
    ExpectIntEQ(wc_ecc_set_nonblock(&key, NULL), 0);
    ExpectIntEQ(wc_ecc_check_key(&key), 0);
    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    return EXPECT_RESULT();
}
#endif

#ifndef WOLFSSL_SP_NO_256
static int ecc_nb_ctx_is_zero(const ecc_nb_ctx_t* nbCtx)
{
    const byte* p = (const byte*)nbCtx;
    byte acc = 0;
    word32 i;

    for (i = 0; i < (word32)sizeof(*nbCtx); i++) {
        acc |= p[i];
    }
    return acc == 0;
}

/* Detaching the context of an abandoned operation wipes it. */
static int ecc_nb_detach_wipes(void)
{
    EXPECT_DECLS;
    ecc_key      key;
    WC_RNG       rng;
    ecc_nb_ctx_t nbCtx;
    byte         hash[32];
    byte         sig[ECC_MAX_SIG_SIZE];
    word32       sigLen = (word32)sizeof(sig);
#ifdef HAVE_ECC_DHE
    ecc_key      peer;
    byte         secret[MAX_ECC_BYTES];
    word32       outLen = (word32)sizeof(secret);
#endif

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&nbCtx, 0, sizeof(nbCtx));
    XMEMSET(hash, 0x44, sizeof(hash));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 32, &key, ECC_SECP256R1), 0);
#ifdef ECC_TIMING_RESISTANT
    ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
#endif
    ExpectIntEQ(wc_ecc_set_nonblock(&key, &nbCtx), 0);
    ExpectIntEQ(wc_ecc_sign_hash(hash, sizeof(hash), sig, &sigLen, &rng,
        &key), WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    ExpectIntEQ(ecc_nb_ctx_is_zero(&nbCtx), 0);
    ExpectIntEQ(wc_ecc_set_nonblock(&key, NULL), 0);
    ExpectIntEQ(ecc_nb_ctx_is_zero(&nbCtx), 1);
    ExpectPtrEq(key.nb_ctx, NULL);
    wc_ecc_free(&key);

#ifdef HAVE_ECC_DHE
    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&peer, 0, sizeof(peer));
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_init(&peer), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 32, &key, ECC_SECP256R1), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 32, &peer, ECC_SECP256R1), 0);
#ifdef ECC_TIMING_RESISTANT
    ExpectIntEQ(wc_ecc_set_rng(&key, &rng), 0);
#endif
    ExpectIntEQ(wc_ecc_set_nonblock(&key, &nbCtx), 0);
    ExpectIntEQ(wc_ecc_shared_secret_ex(&key, &peer.pubkey, secret, &outLen),
        WC_NO_ERR_TRACE(FP_WOULDBLOCK));
    ExpectIntEQ(ecc_nb_ctx_is_zero(&nbCtx), 0);
    ExpectIntEQ(wc_ecc_set_nonblock(&key, NULL), 0);
    ExpectIntEQ(ecc_nb_ctx_is_zero(&nbCtx), 1);
    ExpectPtrEq(key.nb_ctx, NULL);
    wc_ecc_free(&key);
    wc_ecc_free(&peer);
#endif

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    return EXPECT_RESULT();
}
#endif

#if (defined(HAVE_ECC224) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 224 && !defined(WOLFSSL_SP_MATH)
/* A curve SP does not run ignores the non-blocking context. */
static int ecc_nb_other_curve(void)
{
    EXPECT_DECLS;
    ecc_key      key;
    WC_RNG       rng;
    ecc_nb_ctx_t nbCtx;
    byte         hash[28];
    byte         sig[ECC_MAX_SIG_SIZE];
    word32       sigLen = (word32)sizeof(sig);
    int          res = 0;

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(hash, 0x33, sizeof(hash));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 28, &key, ECC_SECP224R1), 0);
    ExpectIntEQ(wc_ecc_set_nonblock(&key, &nbCtx), 0);
    ExpectIntEQ(wc_ecc_sign_hash(hash, sizeof(hash), sig, &sigLen, &rng,
        &key), 0);
    ExpectIntEQ(wc_ecc_verify_hash(sig, sigLen, hash, sizeof(hash), &res,
        &key), 0);
    ExpectIntEQ(res, 1);
    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    return EXPECT_RESULT();
}
#endif
#endif

int test_wc_ecc_nonblock_restart(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    defined(WC_ECC_NONBLOCK) && defined(WOLFSSL_HAVE_SP_ECC) && \
    !defined(WC_NO_RNG)
#ifndef WOLFSSL_SP_NO_256
    ExpectIntEQ(ecc_nb_restart_curve(ECC_SECP256R1, 32, 32), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SP_384
    ExpectIntEQ(ecc_nb_restart_curve(ECC_SECP384R1, 48, 48), TEST_SUCCESS);
#endif
#ifdef WOLFSSL_SP_521
    ExpectIntEQ(ecc_nb_restart_curve(ECC_SECP521R1, 66, 64), TEST_SUCCESS);
#endif
#if !defined(WOLFSSL_SP_NO_256) && defined(WOLFSSL_SP_384) && \
    !defined(WOLFSSL_VALIDATE_ECC_KEYGEN)
    ExpectIntEQ(ecc_nb_keygen_switch_curve(), TEST_SUCCESS);
#endif
#ifndef WOLFSSL_SP_NO_256
    ExpectIntEQ(ecc_nb_detach_wipes(), TEST_SUCCESS);
#endif
#if (defined(HAVE_ECC224) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 224 && !defined(WOLFSSL_SP_MATH)
    ExpectIntEQ(ecc_nb_other_curve(), TEST_SUCCESS);
#endif
#endif
    return EXPECT_RESULT();
}

/*
 * Testing wc_ecc_mulmod()
 */
int test_wc_ecc_mulmod(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG) && \
    !(defined(WOLFSSL_ATECC508A) || defined(WOLFSSL_ATECC608A) || \
      defined(WOLFSSL_MICROCHIP_TA100) || \
      defined(WOLFSSL_VALIDATE_ECC_IMPORT)) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_NO_ECC_SW)
    ecc_key     key1;
    ecc_key     key2;
    ecc_key     key3;
    ecc_key     key4;
    WC_RNG      rng;
    int         ret;

    XMEMSET(&key1, 0, sizeof(ecc_key));
    XMEMSET(&key2, 0, sizeof(ecc_key));
    XMEMSET(&key3, 0, sizeof(ecc_key));
    XMEMSET(&key4, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_ecc_init(&key1), 0);
    ExpectIntEQ(wc_ecc_init(&key2), 0);
    ExpectIntEQ(wc_ecc_init(&key3), 0);
    ExpectIntEQ(wc_ecc_init(&key4), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, KEY32, &key1);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key1.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);

    /* key2/key3 carry the base point and the result point; key4 carries the
     * curve parameter A and the prime. Those two are curve constants, not
     * private keys, so they ride in as public coordinates - the private key
     * import path rejects values outside [1, n-1]. */
    ExpectIntEQ(wc_ecc_import_raw_ex(&key2, key1.dp->Gx, key1.dp->Gy,
        NULL, ECC_SECP256R1), 0);
    ExpectIntEQ(wc_ecc_import_raw_ex(&key3, key1.dp->Gx, key1.dp->Gy,
        NULL, ECC_SECP256R1), 0);
    ExpectIntEQ(wc_ecc_import_raw_ex(&key4, key1.dp->Af, key1.dp->prime,
        NULL, ECC_SECP256R1), 0);

    ExpectIntEQ(wc_ecc_mulmod(wc_ecc_key_get_priv(&key1), &key2.pubkey,
        &key3.pubkey, key4.pubkey.x, key4.pubkey.y,
        1), 0);

    /* Test bad args. */
    ExpectIntEQ(ret = wc_ecc_mulmod(NULL, &key2.pubkey, &key3.pubkey,
        key4.pubkey.x, key4.pubkey.y, 1),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_mulmod(wc_ecc_key_get_priv(&key1), NULL, &key3.pubkey,
        key4.pubkey.x, key4.pubkey.y, 1),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_mulmod(wc_ecc_key_get_priv(&key1), &key2.pubkey, NULL,
        key4.pubkey.x, key4.pubkey.y, 1),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(wc_ecc_mulmod(wc_ecc_key_get_priv(&key1), &key2.pubkey,
        &key3.pubkey, key4.pubkey.x, NULL, 1),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));

    wc_ecc_free(&key1);
    wc_ecc_free(&key2);
    wc_ecc_free(&key3);
    wc_ecc_free(&key4);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif /* HAVE_ECC && !WOLFSSL_ATECC508A */
    return EXPECT_RESULT();
} /* END test_wc_ecc_mulmod */

/*
 * Testing wc_ecc_mulmod() with base point ordinates that are not reduced
 * modulo the prime.
 *
 * P-521's prime is 2^521 - 1 so, with SP int math, the Montgomery
 * normalizer is 1 and the base point was not converted (and so not reduced)
 * before being used in the point arithmetic. An unreduced y, or a negative
 * ordinate, always failed and an unreduced x failed for some scalars, such as
 * the one below.
 */
int test_wc_ecc_mulmod_unreduced(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(WOLFSSL_SP_MATH) && \
    (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
    !defined(NO_ECC_SECP) && \
    !(defined(WOLFSSL_ATECC508A) || defined(WOLFSSL_ATECC608A) || \
      defined(WOLFSSL_MICROCHIP_TA100) || \
      defined(WOLFSSL_VALIDATE_ECC_IMPORT)) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_NO_ECC_SW)
    static const byte kBin[] = {
        0x01, 0xDE, 0x4A, 0xF6, 0xFB, 0xF8, 0x87, 0x41,
        0x33, 0x94, 0xD4, 0x05, 0x67, 0xFC, 0xAD, 0x4E,
        0x5F, 0x61, 0x98, 0xC9, 0xDE, 0x3D, 0x23, 0x1A,
        0xE0, 0x9A, 0xEE, 0x35, 0xB3, 0x24, 0x6D, 0xFF,
        0x6B, 0xC8, 0x77, 0x46, 0x6C, 0x6A, 0xB3, 0x74,
        0xAF, 0x48, 0xE3, 0x28, 0x68, 0xA4, 0xE7, 0x96,
        0x77, 0x27, 0xE1, 0x76, 0x27, 0x75, 0x5D, 0xB8,
        0x5D, 0x12, 0x7A, 0xCA, 0x91, 0xBD, 0x5A, 0xC3,
        0x20, 0x48
    };
    const ecc_set_type* dp = NULL;
    ecc_key     base;
    ecc_key     curve;
    ecc_point*  g = NULL;
    ecc_point*  r = NULL;
    ecc_point*  expected = NULL;
    mp_int      k;
    mp_int*     ord = NULL;
    int         i;
    int         cnt = 3;

    XMEMSET(&base, 0, sizeof(ecc_key));
    XMEMSET(&curve, 0, sizeof(ecc_key));
    XMEMSET(&k, 0, sizeof(mp_int));

    ExpectNotNull(dp = wc_ecc_get_curve_params(
        wc_ecc_get_curve_idx(ECC_SECP521R1)));
    ExpectIntEQ(wc_ecc_init(&base), 0);
    ExpectIntEQ(wc_ecc_init(&curve), 0);
    ExpectIntEQ(mp_init(&k), 0);
    ExpectIntEQ(mp_read_unsigned_bin(&k, kBin, (word32)sizeof(kBin)), 0);
    ExpectNotNull(g = wc_ecc_new_point());
    ExpectNotNull(r = wc_ecc_new_point());
    ExpectNotNull(expected = wc_ecc_new_point());

    /* base carries the base point; curve carries a and the prime as x and y,
     * as in test_wc_ecc_mulmod(). */
    if (dp != NULL) {
        ExpectIntEQ(wc_ecc_import_raw_ex(&base, dp->Gx, dp->Gy, NULL,
            ECC_SECP521R1), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&curve, dp->Af, dp->prime, NULL,
            ECC_SECP521R1), 0);
    }

    /* Expected result from the reduced base point. */
    ExpectIntEQ(wc_ecc_mulmod(&k, &base.pubkey, expected, curve.pubkey.x,
        curve.pubkey.y, 1), 0);

#if !defined(WOLFSSL_SP_MATH_ALL) || defined(WOLFSSL_SP_INT_NEGATIVE)
    /* Also subtract the prime, making each ordinate negative in turn. */
    cnt = 6;
#endif

    /* Change each ordinate in turn by the prime: still the same point. */
    for (i = 0; i < cnt; i++) {
        ExpectIntEQ(wc_ecc_copy_point(&base.pubkey, g), 0);
        if (g != NULL) {
            ord = ((i % 3) == 0) ? g->x : (((i % 3) == 1) ? g->y : g->z);
        }
        if (i < 3) {
            ExpectIntEQ(mp_add(ord, curve.pubkey.y, ord), 0);
        }
        else {
            ExpectIntEQ(mp_sub(ord, curve.pubkey.y, ord), 0);
        }
    #ifdef FP_ECC
        /* Don't let a cached table hide the result of the normal path. */
        wc_ecc_fp_free();
    #endif
        ExpectIntEQ(wc_ecc_mulmod(&k, g, r, curve.pubkey.x, curve.pubkey.y,
            1), 0);
        ExpectIntEQ(wc_ecc_cmp_point(r, expected), MP_EQ);
    }

    wc_ecc_del_point(expected);
    wc_ecc_del_point(r);
    wc_ecc_del_point(g);
    mp_free(&k);
    wc_ecc_free(&curve);
    wc_ecc_free(&base);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_mulmod_unreduced */

#if defined(HAVE_ECC) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(NO_ECC_SECP) && \
    !(defined(WOLFSSL_ATECC508A) || defined(WOLFSSL_ATECC608A) || \
      defined(WOLFSSL_MICROCHIP_TA100)) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && !defined(WOLFSSL_NO_ECC_SW)
    #if (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
        (ECC_MIN_KEY_SZ <= 256) && \
        (!defined(WOLFSSL_SP_MATH) || !defined(WOLFSSL_SP_NO_256))
        #define TEST_ECC_K_LEN_P256
    #endif
    #if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
        (ECC_MIN_KEY_SZ <= 521) && \
        (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_521))
        #define TEST_ECC_K_LEN_P521
    #endif
    #if defined(TEST_ECC_K_LEN_P256) || defined(TEST_ECC_K_LEN_P521)
        #define TEST_ECC_MULMOD_K_LEN
    #endif
#endif

#ifdef TEST_ECC_MULMOD_K_LEN
/* Set k to 2^bit. */
static int test_ecc_k_pow2(mp_int* k, int bit)
{
    byte buf[80];
    int len = bit / 8 + 1;

    if ((bit < 0) || (len > (int)sizeof(buf))) {
        return BAD_FUNC_ARG;
    }
    XMEMSET(buf, 0, sizeof(buf));
    buf[0] = (byte)(1 << (bit % 8));
    return mp_read_unsigned_bin(k, buf, (word32)len);
}

/* Check the scalar length limit of wc_ecc_mulmod() on one curve. */
static int test_ecc_mulmod_k_len_curve(int curveId)
{
    EXPECT_DECLS;
    const ecc_set_type* dp = NULL;
    ecc_point* g = NULL;
    ecc_point* r = NULL;
    mp_int a;
    mp_int prime;
    mp_int k;
    int bits = 0;

    XMEMSET(&a, 0, sizeof(mp_int));
    XMEMSET(&prime, 0, sizeof(mp_int));
    XMEMSET(&k, 0, sizeof(mp_int));

    ExpectNotNull(dp = wc_ecc_get_curve_params(
        wc_ecc_get_curve_idx(curveId)));
    ExpectIntEQ(mp_init_multi(&a, &prime, &k, NULL, NULL, NULL), 0);
    ExpectNotNull(g = wc_ecc_new_point());
    ExpectNotNull(r = wc_ecc_new_point());
    if ((dp != NULL) && (g != NULL)) {
        ExpectIntEQ(mp_read_radix(&a, dp->Af, MP_RADIX_HEX), 0);
        ExpectIntEQ(mp_read_radix(&prime, dp->prime, MP_RADIX_HEX), 0);
        ExpectIntEQ(mp_read_radix(g->x, dp->Gx, MP_RADIX_HEX), 0);
        ExpectIntEQ(mp_read_radix(g->y, dp->Gy, MP_RADIX_HEX), 0);
        ExpectIntEQ(mp_set(g->z, 1), 0);
        bits = mp_count_bits(&prime);
    }

    /* A scalar one bit shorter than the prime is accepted. */
    ExpectIntEQ(test_ecc_k_pow2(&k, bits - 1), 0);
    ExpectIntEQ(wc_ecc_mulmod(&k, g, r, &a, &prime, 1), 0);
    /* Two bits longer than the prime is rejected. One bit longer is not
     * checked: some paths allow it. */
    ExpectIntEQ(test_ecc_k_pow2(&k, bits + 1), 0);
    ExpectIntEQ(wc_ecc_mulmod(&k, g, r, &a, &prime, 1),
        WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    /* A bit in a digit above the prime's top digit is rejected. */
    ExpectIntEQ(test_ecc_k_pow2(&k, bits + 64), 0);
    ExpectIntEQ(wc_ecc_mulmod(&k, g, r, &a, &prime, 1),
        WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));

    wc_ecc_del_point(r);
    wc_ecc_del_point(g);
    mp_free(&k);
    mp_free(&prime);
    mp_free(&a);

    return EXPECT_RESULT();
}
#endif

/*
 * Testing the scalar length limit of wc_ecc_mulmod() around the bit length of
 * the prime.
 */
int test_wc_ecc_mulmod_k_len(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECC_MULMOD_K_LEN
#ifdef TEST_ECC_K_LEN_P256
    ExpectIntEQ(test_ecc_mulmod_k_len_curve(ECC_SECP256R1), TEST_SUCCESS);
#endif
#ifdef TEST_ECC_K_LEN_P521
    ExpectIntEQ(test_ecc_mulmod_k_len_curve(ECC_SECP521R1), TEST_SUCCESS);
#endif
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_mulmod_k_len */

#if defined(HAVE_ECC) && defined(WOLFSSL_PUBLIC_MP) && \
    defined(WOLFSSL_PUBLIC_ECC_ADD_DBL) && !defined(WOLFSSL_SP_MATH) && \
    !defined(NO_ECC256) && !defined(NO_ECC_SECP) && \
    !(defined(WOLFSSL_ATECC508A) || defined(WOLFSSL_ATECC608A) || \
      defined(WOLFSSL_MICROCHIP_TA100) || \
      defined(WOLFSSL_VALIDATE_ECC_IMPORT)) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLFSSL_STM32_PKA) && \
    !defined(FREESCALE_LTC_ECC) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    !defined(WOLFSSL_NO_ECC_SW)
#define TEST_ECC_MULMOD_ZERO
/* Point at infinity is (0, 0, 1). */
static int test_ecc_point_is_inf(ecc_point* p)
{
    return (p != NULL) && mp_iszero(p->x) && mp_iszero(p->y) &&
           (mp_cmp_d(p->z, 1) == MP_EQ);
}

static void test_ecc_fp_reset(void)
{
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
}
#endif

/*
 * Testing scalar multiplication with a scalar that is 0 modulo the order.
 */
int test_wc_ecc_mulmod_zero(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECC_MULMOD_ZERO
    const ecc_set_type* dp = NULL;
    ecc_key     base;
    ecc_key     curve;
    ecc_point*  g = NULL;
    ecc_point*  b = NULL;
    ecc_point*  r = NULL;
    mp_int      zero;
    mp_int      two;
    mp_int      order;
    mp_int      order2;
    mp_int      orderm2;
    mp_int      three;
    int         i;

    XMEMSET(&base, 0, sizeof(ecc_key));
    XMEMSET(&curve, 0, sizeof(ecc_key));
    XMEMSET(&zero, 0, sizeof(mp_int));
    XMEMSET(&two, 0, sizeof(mp_int));
    XMEMSET(&order, 0, sizeof(mp_int));
    XMEMSET(&order2, 0, sizeof(mp_int));
    XMEMSET(&orderm2, 0, sizeof(mp_int));
    XMEMSET(&three, 0, sizeof(mp_int));

    test_ecc_fp_reset();

    ExpectNotNull(dp = wc_ecc_get_curve_params(
        wc_ecc_get_curve_idx(ECC_SECP256R1)));
    ExpectIntEQ(wc_ecc_init(&base), 0);
    ExpectIntEQ(wc_ecc_init(&curve), 0);
    ExpectIntEQ(mp_init_multi(&zero, &two, &order, &order2, &orderm2,
        &three), 0);
    ExpectIntEQ(mp_set(&two, 2), 0);
    ExpectIntEQ(mp_set(&three, 3), 0);
    ExpectNotNull(g = wc_ecc_new_point());
    ExpectNotNull(b = wc_ecc_new_point());
    ExpectNotNull(r = wc_ecc_new_point());

    /* base carries the base point; curve carries a and the prime as x and y,
     * as in test_wc_ecc_mulmod(). */
    if (dp != NULL) {
        ExpectIntEQ(wc_ecc_import_raw_ex(&base, dp->Gx, dp->Gy, NULL,
            ECC_SECP256R1), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&curve, dp->Af, dp->prime, NULL,
            ECC_SECP256R1), 0);
        ExpectIntEQ(mp_read_radix(&order, dp->order, MP_RADIX_HEX), 0);
    }
    /* 2n has one bit more than the prime and is 0 modulo the order. */
    ExpectIntEQ(mp_add(&order, &order, &order2), 0);
    ExpectIntEQ(mp_sub_d(&order, 2, &orderm2), 0);
    /* Second base point for ecc_mul2add(): 2G. */
    ExpectIntEQ(wc_ecc_mulmod(&two, &base.pubkey, b, curve.pubkey.x,
        curve.pubkey.y, 1), 0);

    /* k == 0, with R holding a point beforehand. */
    for (i = 0; i < 2; i++) {
        ExpectIntEQ(wc_ecc_copy_point(&base.pubkey, r), 0);
        ExpectIntEQ(wc_ecc_mulmod_ex(&zero, &base.pubkey, r, curve.pubkey.x,
            curve.pubkey.y, i, NULL), 0);
        ExpectTrue(test_ecc_point_is_inf(r));

        ExpectIntEQ(wc_ecc_copy_point(&base.pubkey, r), 0);
        ExpectIntEQ(wc_ecc_mulmod_ex2(&zero, &base.pubkey, r, curve.pubkey.x,
            curve.pubkey.y, &order, NULL, i, NULL), 0);
        ExpectTrue(test_ecc_point_is_inf(r));
    }

    /* k == 0 with R the same point as G. */
    ExpectIntEQ(wc_ecc_copy_point(&base.pubkey, g), 0);
    ExpectIntEQ(wc_ecc_mulmod_ex(&zero, g, g, curve.pubkey.x, curve.pubkey.y,
        1, NULL), 0);
    ExpectTrue(test_ecc_point_is_inf(g));

    /* k == 2n. */
    test_ecc_fp_reset();
    for (i = 0; i < 3; i++) {
        ExpectIntEQ(wc_ecc_copy_point(&base.pubkey, r), 0);
        ExpectIntEQ(wc_ecc_mulmod_ex(&order2, &base.pubkey, r, curve.pubkey.x,
            curve.pubkey.y, 1, NULL), 0);
        ExpectTrue(test_ecc_point_is_inf(r));
    }

#ifdef ECC_SHAMIR
    /* kA == kB == 0, and kA == kB == 2n. */
    test_ecc_fp_reset();
    for (i = 0; i < 3; i++) {
        ExpectIntEQ(wc_ecc_copy_point(&base.pubkey, r), 0);
        ExpectIntEQ(ecc_mul2add(&base.pubkey, &zero, b, &zero, r,
            curve.pubkey.x, curve.pubkey.y, NULL), 0);
        ExpectTrue(test_ecc_point_is_inf(r));
    }
    test_ecc_fp_reset();
    for (i = 0; i < 3; i++) {
        ExpectIntEQ(wc_ecc_copy_point(&base.pubkey, r), 0);
        ExpectIntEQ(ecc_mul2add(&base.pubkey, &order2, b, &order2, r,
            curve.pubkey.x, curve.pubkey.y, NULL), 0);
        ExpectTrue(test_ecc_point_is_inf(r));
    }
    /* (n - 2)G + 3G = G. With FP_ECC the comb's last column adds kA's part
     * to reach infinity, then adds kB's part to that. */
    test_ecc_fp_reset();
    for (i = 0; i < 3; i++) {
        ExpectIntEQ(ecc_mul2add(&base.pubkey, &orderm2, &base.pubkey, &three,
            r, curve.pubkey.x, curve.pubkey.y, NULL), 0);
        ExpectIntEQ(wc_ecc_cmp_point(r, &base.pubkey), MP_EQ);
    }
#endif

    wc_ecc_del_point(r);
    wc_ecc_del_point(b);
    wc_ecc_del_point(g);
    mp_free(&three);
    mp_free(&orderm2);
    mp_free(&order2);
    mp_free(&order);
    mp_free(&two);
    mp_free(&zero);
    wc_ecc_free(&curve);
    wc_ecc_free(&base);

    test_ecc_fp_reset();
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_mulmod_zero */

#if defined(TEST_ECC_MULMOD_ZERO) && defined(ECC_SHAMIR)
#if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 521
    #define TEST_ECC_WIDE_P521
#endif
#if defined(HAVE_ECC_KOBLITZ) && ECC_MIN_KEY_SZ <= 256
    #define TEST_ECC_WIDE_K256
#endif
#if defined(HAVE_ECC_BRAINPOOL) && ECC_MIN_KEY_SZ <= 256
    #define TEST_ECC_WIDE_BP256
#endif
#if defined(FP_ECC) && (defined(HAVE_ECC112) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 112 && defined(HAVE_ECC_SECPR2) && \
    defined(HAVE_ECC_KOBLITZ)
    #define TEST_ECC_WIDE_112
#endif
#endif

#if defined(TEST_ECC_WIDE_P521) || defined(TEST_ECC_WIDE_K256) || \
    defined(TEST_ECC_WIDE_BP256) || defined(TEST_ECC_WIDE_112)
/* Calculate (5 + n * 2^16)G + (7 + n * 2^16)(2G) with ecc_mul2add() a few
 * times so that, with FP_ECC, the fixed point tables are used. Each result must
 * be 19G. When the curve can't be told from its prime the calls that use the
 * tables fail instead. */
static int test_ecc_mul2add_wide(int curveId, int ambiguous)
{
    EXPECT_DECLS;
    const ecc_set_type* dp = NULL;
    ecc_key     base;
    ecc_key     curve;
    ecc_point*  b = NULL;
    ecc_point*  r = NULL;
    ecc_point*  expect = NULL;
    mp_int      order;
    mp_int      k;
    mp_int      wideA;
    mp_int      wideB;
    int         i;
    int         ret = 0;

    XMEMSET(&base, 0, sizeof(ecc_key));
    XMEMSET(&curve, 0, sizeof(ecc_key));
    XMEMSET(&order, 0, sizeof(mp_int));
    XMEMSET(&k, 0, sizeof(mp_int));
    XMEMSET(&wideA, 0, sizeof(mp_int));
    XMEMSET(&wideB, 0, sizeof(mp_int));

    test_ecc_fp_reset();

    ExpectNotNull(dp = wc_ecc_get_curve_params(wc_ecc_get_curve_idx(curveId)));
    ExpectIntEQ(wc_ecc_init(&base), 0);
    ExpectIntEQ(wc_ecc_init(&curve), 0);
    ExpectIntEQ(mp_init_multi(&order, &k, &wideA, &wideB, NULL, NULL), 0);
    ExpectNotNull(b = wc_ecc_new_point());
    ExpectNotNull(r = wc_ecc_new_point());
    ExpectNotNull(expect = wc_ecc_new_point());

    if (dp != NULL) {
        ExpectIntEQ(wc_ecc_import_raw_ex(&base, dp->Gx, dp->Gy, NULL,
            curveId), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&curve, dp->Af, dp->prime, NULL,
            curveId), 0);
        ExpectIntEQ(mp_read_radix(&order, dp->order, MP_RADIX_HEX), 0);
    }
    ExpectIntEQ(mp_mul_2d(&order, 16, &wideA), 0);
    ExpectIntEQ(mp_add_d(&wideA, 5, &wideA), 0);
    ExpectIntEQ(mp_mul_2d(&order, 16, &wideB), 0);
    ExpectIntEQ(mp_add_d(&wideB, 7, &wideB), 0);
    ExpectIntGT(mp_unsigned_bin_size(&wideA),
        mp_unsigned_bin_size(curve.pubkey.y));
    ExpectIntEQ(mp_set(&k, 2), 0);
    ExpectIntEQ(wc_ecc_mulmod(&k, &base.pubkey, b, curve.pubkey.x,
        curve.pubkey.y, 1), 0);
    ExpectIntEQ(mp_set(&k, 19), 0);
    ExpectIntEQ(wc_ecc_mulmod(&k, &base.pubkey, expect, curve.pubkey.x,
        curve.pubkey.y, 1), 0);

    for (i = 0; (EXPECT_SUCCESS()) && (i < 3); i++) {
        ret = ecc_mul2add(&base.pubkey, &wideA, b, &wideB, r, curve.pubkey.x,
            curve.pubkey.y, NULL);
        if (ret == 0) {
            ExpectIntEQ(wc_ecc_cmp_point(r, expect), MP_EQ);
        }
        else if (ambiguous) {
            ExpectIntEQ(ret, WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        }
        else {
            ExpectIntEQ(ret, 0);
        }
    }
    if (ambiguous) {
        ExpectIntEQ(ret, WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    }

    wc_ecc_del_point(expect);
    wc_ecc_del_point(r);
    wc_ecc_del_point(b);
    mp_free(&wideB);
    mp_free(&wideA);
    mp_free(&k);
    mp_free(&order);
    wc_ecc_free(&curve);
    wc_ecc_free(&base);

    test_ecc_fp_reset();
    return EXPECT_RESULT();
}
#endif

/*
 * Testing that ecc_mul2add() reduces a scalar wider than the prime by the
 * order of the point's curve, including once the fixed point tables are in
 * use.
 */
int test_wc_ecc_mul2add_wide_scalar(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECC_WIDE_P521
    ExpectIntEQ(test_ecc_mul2add_wide(ECC_SECP521R1, 0), TEST_SUCCESS);
#endif
#ifdef TEST_ECC_WIDE_K256
    ExpectIntEQ(test_ecc_mul2add_wide(ECC_SECP256K1, 0), TEST_SUCCESS);
#endif
#ifdef TEST_ECC_WIDE_BP256
    ExpectIntEQ(test_ecc_mul2add_wide(ECC_BRAINPOOLP256R1, 0), TEST_SUCCESS);
#endif
#ifdef TEST_ECC_WIDE_112
    /* secp112r1 and secp112r2 share a prime but not an order. */
    ExpectIntEQ(test_ecc_mul2add_wide(ECC_SECP112R1, 1), TEST_SUCCESS);
    ExpectIntEQ(test_ecc_mul2add_wide(ECC_SECP112R2, 1), TEST_SUCCESS);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_mul2add_wide_scalar */

#if defined(HAVE_ECC) && defined(WOLFSSL_PUBLIC_MP) && \
    defined(WOLFSSL_PUBLIC_ECC_ADD_DBL) && \
    !defined(NO_ECC256) && !defined(NO_ECC_SECP) && \
    (!defined(ECC_MIN_KEY_SZ) || (ECC_MIN_KEY_SZ <= 256)) && \
    !(defined(WOLFSSL_ATECC508A) || defined(WOLFSSL_ATECC608A) || \
      defined(WOLFSSL_MICROCHIP_TA100) || \
      defined(WOLFSSL_VALIDATE_ECC_IMPORT)) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLFSSL_STM32_PKA) && \
    !defined(FREESCALE_LTC_ECC) && \
    !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_NO_ECC_SW) && (defined(USE_FAST_MATH) || \
    defined(USE_INTEGER_HEAP_MATH) || defined(WOLFSSL_SP_INT_NEGATIVE))
#define TEST_ECC_MULMOD_NEGATIVE
#endif

/*
 * Testing that scalar multiplication rejects a negative or oversized scalar.
 */
int test_wc_ecc_mulmod_negative(void)
{
    EXPECT_DECLS;
#ifdef TEST_ECC_MULMOD_NEGATIVE
    const ecc_set_type* dp = NULL;
    ecc_key     base;
    ecc_key     curve;
    ecc_point*  r = NULL;
    mp_int      neg;
    mp_int      five;
    mp_int      order;
    mp_int      wide;

    XMEMSET(&base, 0, sizeof(ecc_key));
    XMEMSET(&curve, 0, sizeof(ecc_key));
    XMEMSET(&neg, 0, sizeof(mp_int));
    XMEMSET(&five, 0, sizeof(mp_int));
    XMEMSET(&order, 0, sizeof(mp_int));
    XMEMSET(&wide, 0, sizeof(mp_int));

    ExpectNotNull(dp = wc_ecc_get_curve_params(
        wc_ecc_get_curve_idx(ECC_SECP256R1)));
    ExpectIntEQ(wc_ecc_init(&base), 0);
    ExpectIntEQ(wc_ecc_init(&curve), 0);
    ExpectIntEQ(mp_init_multi(&neg, &five, &order, &wide, NULL, NULL), 0);
    ExpectIntEQ(mp_read_radix(&neg, "-5", MP_RADIX_HEX), 0);
    /* 2^258 */
    ExpectIntEQ(mp_read_radix(&wide, "4"
        "0000000000000000000000000000000000000000000000000000000000000000",
        MP_RADIX_HEX), 0);
    ExpectIntEQ(mp_set(&five, 5), 0);
    ExpectNotNull(r = wc_ecc_new_point());

    if (dp != NULL) {
        ExpectIntEQ(wc_ecc_import_raw_ex(&base, dp->Gx, dp->Gy, NULL,
            ECC_SECP256R1), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&curve, dp->Af, dp->prime, NULL,
            ECC_SECP256R1), 0);
        ExpectIntEQ(mp_read_radix(&order, dp->order, MP_RADIX_HEX), 0);
    }
    ExpectTrue(mp_isneg(&neg));

    ExpectIntEQ(wc_ecc_mulmod(&neg, &base.pubkey, r, curve.pubkey.x,
        curve.pubkey.y, 1), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    ExpectIntEQ(wc_ecc_mulmod_ex(&neg, &base.pubkey, r, curve.pubkey.x,
        curve.pubkey.y, 0, NULL), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    ExpectIntEQ(wc_ecc_mulmod_ex2(&neg, &base.pubkey, r, curve.pubkey.x,
        curve.pubkey.y, &order, NULL, 1, NULL),
        WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    ExpectIntEQ(wc_ecc_mulmod(&wide, &base.pubkey, r, curve.pubkey.x,
        curve.pubkey.y, 1), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    ExpectIntEQ(wc_ecc_mulmod_ex(&wide, &base.pubkey, r, curve.pubkey.x,
        curve.pubkey.y, 1, NULL), WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    ExpectIntEQ(wc_ecc_mulmod_ex2(&wide, &base.pubkey, r, curve.pubkey.x,
        curve.pubkey.y, &order, NULL, 1, NULL),
        WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
#if defined(ECC_SHAMIR) && !defined(WOLFSSL_SP_MATH)
    ExpectIntEQ(ecc_mul2add(&base.pubkey, &neg, &base.pubkey, &five, r,
        curve.pubkey.x, curve.pubkey.y, NULL),
        WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    ExpectIntEQ(ecc_mul2add(&base.pubkey, &five, &base.pubkey, &neg, r,
        curve.pubkey.x, curve.pubkey.y, NULL),
        WC_NO_ERR_TRACE(ECC_OUT_OF_RANGE_E));
    ExpectIntEQ(ecc_mul2add(&base.pubkey, NULL, &base.pubkey, &five, r,
        curve.pubkey.x, curve.pubkey.y, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(ecc_mul2add(NULL, &five, &base.pubkey, &five, r,
        curve.pubkey.x, curve.pubkey.y, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(ecc_mul2add(&base.pubkey, &five, NULL, &five, r,
        curve.pubkey.x, curve.pubkey.y, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(ecc_mul2add(&base.pubkey, &five, &base.pubkey, NULL, r,
        curve.pubkey.x, curve.pubkey.y, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(ecc_mul2add(&base.pubkey, &five, &base.pubkey, &five, NULL,
        curve.pubkey.x, curve.pubkey.y, NULL),
        WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(ecc_mul2add(&base.pubkey, &five, &base.pubkey, &five, r,
        curve.pubkey.x, NULL, NULL), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    ExpectIntEQ(ecc_mul2add(&base.pubkey, &five, &base.pubkey, &five, r,
        curve.pubkey.x, curve.pubkey.y, NULL), 0);
#endif
    /* Positive scalars are still accepted. */
    ExpectIntEQ(wc_ecc_mulmod(&five, &base.pubkey, r, curve.pubkey.x,
        curve.pubkey.y, 1), 0);
    ExpectIntEQ(wc_ecc_mulmod_ex(&five, &base.pubkey, r, curve.pubkey.x,
        curve.pubkey.y, 1, NULL), 0);
    ExpectIntEQ(wc_ecc_mulmod_ex2(&five, &base.pubkey, r, curve.pubkey.x,
        curve.pubkey.y, &order, NULL, 1, NULL), 0);

    wc_ecc_del_point(r);
    mp_free(&wide);
    mp_free(&order);
    mp_free(&five);
    mp_free(&neg);
    wc_ecc_free(&curve);
    wc_ecc_free(&base);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_mulmod_negative */

/*
 * Testing that wc_ecc_mulmod() of the private key and the base point gives
 * the public key, on every curve compiled in. This covers curves the SP code
 * implements and other curves of the same size, which must not be handed to
 * the SP code.
 */
int test_wc_ecc_mulmod_curves(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG) && \
    !(defined(WOLFSSL_ATECC508A) || defined(WOLFSSL_ATECC608A) || \
      defined(WOLFSSL_MICROCHIP_TA100) || \
      defined(WOLFSSL_VALIDATE_ECC_IMPORT)) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_NO_ECC_SW)
    static const int curves[] = {
        ECC_SECP256R1, ECC_SECP384R1, ECC_SECP521R1, ECC_SECP256K1,
        ECC_BRAINPOOLP256R1, ECC_BRAINPOOLP384R1, ECC_BRAINPOOLP512R1
    };
    ecc_key     key1;
    ecc_key     key2;
    ecc_key     key3;
    ecc_key     key4;
#if defined(WOLFSSL_PUBLIC_MP) && !defined(WOLFSSL_SP_MATH)
    mp_int      negY;
#endif
    WC_RNG      rng;
    int         ret;
    int         i;
    int         tested = 0;

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    ExpectIntEQ(wc_InitRng(&rng), 0);

    for (i = 0; i < (int)(sizeof(curves) / sizeof(curves[0])); i++) {
        const ecc_set_type* dp;
        int idx = wc_ecc_get_curve_idx(curves[i]);

        if (idx < 0) {
            continue;
        }
        dp = wc_ecc_get_curve_params(idx);
        ExpectNotNull(dp);
        if (dp == NULL) {
            break;
        }

        XMEMSET(&key1, 0, sizeof(ecc_key));
        XMEMSET(&key2, 0, sizeof(ecc_key));
        XMEMSET(&key3, 0, sizeof(ecc_key));
        XMEMSET(&key4, 0, sizeof(ecc_key));
        ExpectIntEQ(wc_ecc_init(&key1), 0);
        ExpectIntEQ(wc_ecc_init(&key2), 0);
        ExpectIntEQ(wc_ecc_init(&key3), 0);
        ExpectIntEQ(wc_ecc_init(&key4), 0);

        ret = wc_ecc_make_key_ex(&rng, dp->size, &key1, curves[i]);
    #if defined(WOLFSSL_ASYNC_CRYPT)
        ret = wc_AsyncWait(ret, &key1.asyncDev, WC_ASYNC_FLAG_NONE);
    #endif
        ExpectIntEQ(ret, 0);

        /* As in test_wc_ecc_mulmod(): the base point, the result point, and
         * the curve parameter A and the prime as public coordinates. */
        ExpectIntEQ(wc_ecc_import_raw_ex(&key2, dp->Gx, dp->Gy, NULL,
            curves[i]), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&key3, dp->Gx, dp->Gy, NULL,
            curves[i]), 0);
        ExpectIntEQ(wc_ecc_import_raw_ex(&key4, dp->Af, dp->prime, NULL,
            curves[i]), 0);

        ExpectIntEQ(wc_ecc_mulmod(wc_ecc_key_get_priv(&key1), &key2.pubkey,
            &key3.pubkey, key4.pubkey.x, key4.pubkey.y, 1), 0);
        ExpectIntEQ(wc_ecc_cmp_point(&key3.pubkey, &key1.pubkey), MP_EQ);
    #if defined(WOLFSSL_PUBLIC_MP) && !defined(WOLFSSL_SP_MATH)
        /* The same base point with z = 1 + prime, a coordinate that is not
         * reduced (and wider than the curve for most primes), must give the
         * same result. WOLFSSL_SP_MATH builds reject coordinates wider than
         * the curve instead. */
        ExpectIntEQ(mp_add(key2.pubkey.z, key4.pubkey.y, key2.pubkey.z),
            MP_OKAY);
        ExpectIntEQ(wc_ecc_mulmod(wc_ecc_key_get_priv(&key1), &key2.pubkey,
            &key3.pubkey, key4.pubkey.x, key4.pubkey.y, 1), 0);
        ExpectIntEQ(wc_ecc_cmp_point(&key3.pubkey, &key1.pubkey), MP_EQ);

        /* With z = prime - 1 the base point is its negation, (x, -y), so the
         * result is the negated public key. The SP code's FP_ECC cache
         * matches tables by x and y only, so this must not leave a table for
         * the negation that the affine base point then uses: multiply the
         * affine point again, with the generic code's cache emptied so that
         * the SP code is reached. */
        XMEMSET(&negY, 0, sizeof(negY));
        ExpectIntEQ(mp_init(&negY), MP_OKAY);
        ExpectIntEQ(mp_sub_d(key4.pubkey.y, 1, key2.pubkey.z), MP_OKAY);
        ExpectIntEQ(wc_ecc_mulmod(wc_ecc_key_get_priv(&key1), &key2.pubkey,
            &key3.pubkey, key4.pubkey.x, key4.pubkey.y, 1), 0);
        ExpectIntEQ(mp_sub(key4.pubkey.y, key1.pubkey.y, &negY), MP_OKAY);
        ExpectIntEQ(mp_cmp(key3.pubkey.x, key1.pubkey.x), MP_EQ);
        ExpectIntEQ(mp_cmp(key3.pubkey.y, &negY), MP_EQ);
        ExpectIntEQ(mp_cmp_d(key3.pubkey.z, 1), MP_EQ);
        mp_free(&negY);
        ExpectIntEQ(mp_set(key2.pubkey.z, 1), MP_OKAY);
    #ifdef FP_ECC
        wc_ecc_fp_free();
    #endif
        ExpectIntEQ(wc_ecc_mulmod(wc_ecc_key_get_priv(&key1), &key2.pubkey,
            &key3.pubkey, key4.pubkey.x, key4.pubkey.y, 1), 0);
        ExpectIntEQ(wc_ecc_cmp_point(&key3.pubkey, &key1.pubkey), MP_EQ);
    #if !defined(WOLFSSL_SP_MATH_ALL) || defined(WOLFSSL_SP_INT_NEGATIVE)
        /* A result point with negative ordinates must be given the result
         * with positive ordinates. */
        mp_zero(key3.pubkey.x);
        mp_zero(key3.pubkey.y);
        mp_zero(key3.pubkey.z);
        ExpectIntEQ(mp_sub(key3.pubkey.x, key4.pubkey.y, key3.pubkey.x),
            MP_OKAY);
        ExpectIntEQ(mp_sub(key3.pubkey.y, key4.pubkey.y, key3.pubkey.y),
            MP_OKAY);
        ExpectIntEQ(mp_sub(key3.pubkey.z, key4.pubkey.y, key3.pubkey.z),
            MP_OKAY);
    #ifdef FP_ECC
        wc_ecc_fp_free();
    #endif
        ExpectIntEQ(wc_ecc_mulmod(wc_ecc_key_get_priv(&key1), &key2.pubkey,
            &key3.pubkey, key4.pubkey.x, key4.pubkey.y, 1), 0);
        ExpectIntEQ(wc_ecc_cmp_point(&key3.pubkey, &key1.pubkey), MP_EQ);
    #endif
    #endif
        tested++;

        wc_ecc_free(&key1);
        wc_ecc_free(&key2);
        wc_ecc_free(&key3);
        wc_ecc_free(&key4);
    }
    ExpectIntGT(tested, 0);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_mulmod_curves */

/*
 * Testing wc_ecc_mulmod() and wc_ecc_mulmod_ex2() with a base point that is
 * not affine.
 *
 * With FP_ECC, the SP code caches a table for a point keyed on its x and y
 * ordinates only. (Gx, Gy, p - 1) is -G but has the same x and y as G, so with
 * SP math only a table built from one was used for the other. That build now
 * rejects a point whose z is not 1; other builds return the right point.
 */
int test_wc_ecc_mulmod_projective(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(WOLFSSL_PUBLIC_MP) && \
    !defined(NO_ECC_SECP) && \
    !(defined(WOLFSSL_ATECC508A) || defined(WOLFSSL_ATECC608A) || \
      defined(WOLFSSL_MICROCHIP_TA100) || \
      defined(WOLFSSL_VALIDATE_ECC_IMPORT)) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(HAVE_SELFTEST) && \
    !defined(WOLFSSL_KCAPI_ECC) && !defined(WOLFSSL_STM32_PKA) && \
    !defined(FREESCALE_LTC_ECC) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_NO_ECC_SW)
    static const int curves[] = {
    #if (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
        (ECC_MIN_KEY_SZ <= 256) && \
        (!defined(WOLFSSL_SP_MATH) || !defined(WOLFSSL_SP_NO_256))
        ECC_SECP256R1,
    #endif
    #if (defined(HAVE_ECC384) || defined(HAVE_ALL_CURVES)) && \
        (ECC_MIN_KEY_SZ <= 384) && \
        (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_384))
        ECC_SECP384R1,
    #endif
    #if (defined(HAVE_ECC521) || defined(HAVE_ALL_CURVES)) && \
        (ECC_MIN_KEY_SZ <= 521) && \
        (!defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_521))
        ECC_SECP521R1,
    #endif
        ECC_CURVE_INVALID
    };
#if defined(WOLFSSL_SP_MATH) && defined(FP_ECC)
    const int   projRet = WC_NO_ERR_TRACE(ECC_BAD_ARG_E);
#else
    const int   projRet = 0;
#endif
    const ecc_set_type* dp = NULL;
    ecc_point*  g = NULL;
    ecc_point*  r = NULL;
    ecc_point*  kG = NULL;
    ecc_point*  negKG = NULL;
    mp_int      k;
    mp_int      a;
    mp_int      prime;
    mp_int      order;
    int         c;
    int         i;
    int         cnt = 1;

    XMEMSET(&k, 0, sizeof(mp_int));
    XMEMSET(&a, 0, sizeof(mp_int));
    XMEMSET(&prime, 0, sizeof(mp_int));
    XMEMSET(&order, 0, sizeof(mp_int));

    ExpectIntEQ(mp_init_multi(&k, &a, &prime, &order, NULL, NULL), 0);
    ExpectIntEQ(mp_read_radix(&k,
        "1A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F80",
        MP_RADIX_HEX), 0);
    ExpectNotNull(g = wc_ecc_new_point());
    ExpectNotNull(r = wc_ecc_new_point());
    ExpectNotNull(kG = wc_ecc_new_point());
    ExpectNotNull(negKG = wc_ecc_new_point());

#ifdef WOLFSSL_PUBLIC_ECC_ADD_DBL
    /* Also test wc_ecc_mulmod_ex2(). */
    cnt = 2;
#endif

    for (c = 0; curves[c] != ECC_CURVE_INVALID; c++) {
        ExpectNotNull(dp = wc_ecc_get_curve_params(
            wc_ecc_get_curve_idx(curves[c])));
        if (dp != NULL) {
            ExpectIntEQ(mp_read_radix(&a, dp->Af, MP_RADIX_HEX), 0);
            ExpectIntEQ(mp_read_radix(&prime, dp->prime, MP_RADIX_HEX), 0);
            ExpectIntEQ(mp_read_radix(&order, dp->order, MP_RADIX_HEX), 0);
            ExpectIntEQ(mp_read_radix(g->x, dp->Gx, MP_RADIX_HEX), 0);
            ExpectIntEQ(mp_read_radix(g->y, dp->Gy, MP_RADIX_HEX), 0);
        }
        ExpectIntEQ(mp_set(g->z, 1), 0);

        /* kG from the affine base point, and -kG. */
        ExpectIntEQ(wc_ecc_mulmod(&k, g, kG, &a, &prime, 1), 0);
        ExpectIntEQ(wc_ecc_copy_point(kG, negKG), 0);
        ExpectIntEQ(mp_sub(&prime, kG->y, negKG->y), 0);

        for (i = 0; i < cnt; i++) {
            /* (Gx, Gy, p - 1) is -G. */
            ExpectIntEQ(mp_sub_d(&prime, 1, g->z), 0);
        #ifdef FP_ECC
            /* Don't let a table in the generic cache hide the SP code. */
            wc_ecc_fp_free();
        #endif
            if (i == 0) {
                ExpectIntEQ(wc_ecc_mulmod(&k, g, r, &a, &prime, 1), projRet);
            }
        #ifdef WOLFSSL_PUBLIC_ECC_ADD_DBL
            else {
                ExpectIntEQ(wc_ecc_mulmod_ex2(&k, g, r, &a, &prime, &order,
                    NULL, 1, NULL), projRet);
            }
        #endif
        #if !defined(WOLFSSL_SP_MATH) || !defined(FP_ECC)
            ExpectIntEQ(wc_ecc_cmp_point(r, negKG), MP_EQ);
        #endif

            /* G again: a table of -G must not be used. */
            ExpectIntEQ(mp_set(g->z, 1), 0);
        #ifdef FP_ECC
            wc_ecc_fp_free();
        #endif
            ExpectIntEQ(wc_ecc_mulmod(&k, g, r, &a, &prime, 1), 0);
            ExpectIntEQ(wc_ecc_cmp_point(r, kG), MP_EQ);
        }
    }

    wc_ecc_del_point(negKG);
    wc_ecc_del_point(kG);
    wc_ecc_del_point(r);
    wc_ecc_del_point(g);
    mp_free(&order);
    mp_free(&prime);
    mp_free(&a);
    mp_free(&k);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_mulmod_projective */

/*
 * Testing wc_ecc_is_valid_idx()
 */
int test_wc_ecc_is_valid_idx(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG)
    ecc_key key;
    WC_RNG  rng;
    int     ret;
    int     iVal = -2;
    int     iVal2 = 3000;

    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, 32, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    ExpectIntEQ(wc_ecc_is_valid_idx(key.idx), 1);
    /* Test bad args. */
    ExpectIntEQ(wc_ecc_is_valid_idx(iVal), 0);
    ExpectIntEQ(wc_ecc_is_valid_idx(iVal2), 0);

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);

#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_is_valid_idx */

/*
 * Testing wc_ecc_get_curve_id_from_oid()
 */
int test_wc_ecc_get_curve_id_from_oid(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(NO_ECC256) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
    const byte oid[] = {0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07};
    word32 len = sizeof(oid);

    /* Bad Cases */
    ExpectIntEQ(wc_ecc_get_curve_id_from_oid(NULL, len),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_get_curve_id_from_oid(oid, 0), ECC_CURVE_INVALID);
    /* Good Case */
    ExpectIntEQ(wc_ecc_get_curve_id_from_oid(oid, len), ECC_SECP256R1);

#ifdef HAVE_OID_DECODING
    {
        /* Length must stay just over the array's element capacity but under
         * MAX_OID_SZ, or a byte-sized limit would also accept it. */
        #define ECC_OID_ELEMS (MAX_OID_SZ / (int)sizeof(word16))
        byte   longOid[ECC_OID_ELEMS + 3];
        word32 i;

        longOid[0] = 0x2A;                  /* two arcs */
        for (i = 1; i < (word32)sizeof(longOid); i++)
            longOid[i] = 0x01;              /* one arc each */

        ExpectIntEQ(wc_ecc_get_curve_id_from_oid(longOid, sizeof(longOid)),
            WC_NO_ERR_TRACE(BUFFER_E));
        #undef ECC_OID_ELEMS
    }
#endif
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_get_curve_id_from_oid */

/*
 * Testing wc_ecc_sig_size_calc()
 */
int test_wc_ecc_sig_size_calc(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG) && !defined(HAVE_SELFTEST)
    ecc_key key;
    WC_RNG  rng;
    int     sz = 0;
    int     ret;

    XMEMSET(&key, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));

    ExpectIntEQ(wc_ecc_init(&key), 0);
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ret = wc_ecc_make_key(&rng, 16, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
#if FIPS_VERSION3_GE(6,0,0)
    ExpectIntEQ(ret, WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#else
    ExpectIntEQ(ret, 0);
#endif
#if FIPS_VERSION3_LT(6,0,0)
    sz = key.dp->size;
    ExpectIntGT(wc_ecc_sig_size_calc(sz), 0);
#else
    (void) sz;
#endif

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_free(&key);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_sig_size_calc */

/*
 * Testing wc_EccPrivateKeyToDer
 */
int test_wc_EccPrivateKeyToDer(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(HAVE_ECC_KEY_EXPORT) && !defined(WC_NO_RNG)
    byte    output[ONEK_BUF];
    ecc_key eccKey;
    WC_RNG  rng;
    word32  inLen = 0;
    word32  outLen = 0;
    int     ret;

    XMEMSET(&eccKey, 0, sizeof(ecc_key));
    XMEMSET(&rng, 0, sizeof(WC_RNG));
    PRIVATE_KEY_UNLOCK();

    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&eccKey), 0);
    ret = wc_ecc_make_key(&rng, KEY14, &eccKey);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &eccKey.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);

    /* Bad Cases */
    ExpectIntEQ(wc_EccPrivateKeyToDer(NULL, NULL, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_EccPrivateKeyToDer(NULL, output, inLen),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    inLen = wc_EccPrivateKeyToDer(&eccKey, NULL, 0);
    ExpectIntGT(inLen, 0);
    ExpectIntEQ(wc_EccPrivateKeyToDer(&eccKey, output, 0),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Good Case */
    ExpectIntGT(outLen = (word32)wc_EccPrivateKeyToDer(&eccKey, output, inLen),
        0);

    wc_ecc_free(&eccKey);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);

#if defined(OPENSSL_EXTRA) && defined(HAVE_ALL_CURVES)
    {
        /* test importing private only into a PKEY struct */
        EC_KEY*   ec = NULL;
        EVP_PKEY* pkey = NULL;
        const unsigned char* der;

        der = output;
        ExpectNotNull(pkey = d2i_PrivateKey(EVP_PKEY_EC, NULL, &der, outLen));

        der = output;
        ExpectNotNull(ec = d2i_ECPrivateKey(NULL, &der, outLen));
        ExpectIntEQ(EVP_PKEY_assign_EC_KEY(pkey, ec), SSL_SUCCESS);
        if (EXPECT_FAIL()) {
            EC_KEY_free(ec);
        }
        EVP_PKEY_free(pkey); /* EC_KEY should be free'd by free'ing pkey */
    }
#endif
    PRIVATE_KEY_LOCK();
#endif
    return EXPECT_RESULT();
} /* End test_wc_EccPrivateKeyToDer */

#if defined(HAVE_ECC) && !defined(WC_NO_RNG) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLFSSL_PUBLIC_MP) && !defined(WOLFSSL_ECC_GEN_REJECT_SAMPLING) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
/* RNG device that returns the 8 bytes in ctx, so gen_k sees a chosen c. */
static int ecc_gen_k_fixed_rng_cb(int devIdArg, wc_CryptoInfo* info,
    void* ctx)
{
    (void)devIdArg;
    if (info->algo_type != WC_ALGO_TYPE_RNG || info->rng.sz != 8)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    XMEMCPY(info->rng.out, ctx, 8);
    return 0;
}
#endif

/* wc_ecc_gen_k maps c to (c mod (n - 1)) + 1, FIPS 186-5 A.4.1. */
int test_wc_ecc_gen_k_boundaries(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLFSSL_PUBLIC_MP) && !defined(WOLFSSL_ECC_GEN_REJECT_SAMPLING) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    int    devId = 4486;
    byte   c[8];
    byte   n[4]   = { 0xFF, 0xFF, 0xFF, 0xFF };
    byte   nm1[4] = { 0xFF, 0xFF, 0xFF, 0xFE };
    WC_RNG rng;
    mp_int k, order, want;

    XMEMSET(c, 0, sizeof(c));
    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&k, 0, sizeof(k));
    XMEMSET(&order, 0, sizeof(order));
    XMEMSET(&want, 0, sizeof(want));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId, ecc_gen_k_fixed_rng_cb, c),
        0);
    ExpectIntEQ(wc_InitRng_ex(&rng, NULL, devId), 0);
    ExpectIntEQ(mp_init(&k), MP_OKAY);
    ExpectIntEQ(mp_init(&order), MP_OKAY);
    ExpectIntEQ(mp_init(&want), MP_OKAY);

    /* n = 0xFFFFFFFF, read from bytes so any digit size holds it; size 0
     * makes gen_k read 8 bytes. */
    ExpectIntEQ(mp_read_unsigned_bin(&order, n, sizeof(n)), MP_OKAY);
    ExpectIntEQ(mp_read_unsigned_bin(&want, nm1, sizeof(nm1)), MP_OKAY);
    ExpectIntEQ(wc_ecc_gen_k(&rng, 0, &k, &order), 0); /* c = 0 */
    ExpectIntEQ(mp_cmp_d(&k, 1), MP_EQ);
    c[4] = 0xFF; c[5] = 0xFF; c[6] = 0xFF; c[7] = 0xFD; /* c = n - 2 */
    ExpectIntEQ(wc_ecc_gen_k(&rng, 0, &k, &order), 0);
    ExpectIntEQ(mp_cmp(&k, &want), MP_EQ);
    c[7] = 0xFE; /* c = n - 1 */
    ExpectIntEQ(wc_ecc_gen_k(&rng, 0, &k, &order), 0);
    ExpectIntEQ(mp_cmp_d(&k, 1), MP_EQ);

    ExpectIntEQ(mp_set(&order, 1), MP_OKAY);
    ExpectIntEQ(wc_ecc_gen_k(&rng, 0, &k, &order),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    mp_zero(&order);
    ExpectIntEQ(wc_ecc_gen_k(&rng, 0, &k, &order),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    mp_clear(&k);
    mp_clear(&order);
    mp_clear(&want);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_CryptoCb_UnRegisterDevice(devId);
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_gen_k_boundaries */

/*
 * MC/DC wave 1 - decision-targeted negative/edge paths for wolfcrypt/src/
 * ecc.c that the existing (already extensive) API tests above do not drive.
 * Each block cites the the uncovered-condition report line:col:cond it targets. No library source
 * is changed; every case is reached through the public wc_ecc_* API.
 *
 * Split into several functions (test_wc_EccDecisionCoverage{,2,3,4}) rather
 * than one large one: a single function covering this many independent
 * decisions produced a stack-corrupting crash under this suite's
 * -fcoverage-mcdc + -O0 combination (reproduced with gdb: a plain on-stack
 * mp_int's used/size fields were already garbage immediately after its own
 * mp_init(), and clearing it then walked off the end of its dp[] array and
 * stomped an unrelated local). Splitting into smaller functions -- each well
 * under the size of the pre-existing test_wc_RsaDecisionCoverage -- avoids
 * the failure mode entirely and keeps every function's own local mp_int/
 * ecc_key set small.
 */
int test_wc_EccDecisionCoverage(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_ATECC508A) && \
    !defined(WOLFSSL_ATECC608A) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS) && \
    !defined(WOLFSSL_NO_ECC_SW)
    WC_RNG  rng;
    ecc_key key;
    int     ret = WC_NO_ERR_TRACE(MEMORY_E);

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(&key, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    if (EXPECT_SUCCESS()) {
        ret = wc_ecc_make_key(&rng, KEY32, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
        ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    }
    ExpectIntEQ(ret, 0);

    /* ---- wc_ecc_set_curve: the uncovered-condition report 1927 ----
     * if (key == NULL || (keysize <= 0 && curve_id < 0))
     * key==NULL true side is already exercised elsewhere (BAD_FUNC_ARG on a
     * NULL key is a common pattern); complete the compound's other operand
     * with a valid key but both keysize<=0 AND curve_id<0 (all-false needs a
     * legitimate positive keysize OR non-negative curve id, already shown by
     * every successful wc_ecc_make_key call in this suite). */
    ExpectIntEQ(wc_ecc_set_curve(NULL, KEY32, ECC_SECP256R1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#if !defined(NO_ECC256) && !defined(NO_ECC_SECP)
    ExpectIntEQ(wc_ecc_set_curve(&key, 0, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_ecc_set_curve(&key, 0, ECC_SECP256R1), 0);
    ExpectIntEQ(wc_ecc_set_curve(&key, KEY32, -1), 0);
#endif

    /* ---- wc_ecc_get_curve_id: the uncovered-condition report 4317 ----
     * if (wc_ecc_is_valid_idx(curve_idx) && curve_idx >= 0)
     * curve_idx == -1 makes wc_ecc_is_valid_idx() true (ECC_CUSTOM_IDX is
     * a valid "user-supplied params" index) but curve_idx>=0 false: the
     * independence pair for the second operand. */
    ExpectIntEQ(wc_ecc_get_curve_id(-1), WC_NO_ERR_TRACE(ECC_CURVE_INVALID));
    ExpectIntEQ(wc_ecc_get_curve_id(-2), WC_NO_ERR_TRACE(ECC_CURVE_INVALID));
#if !defined(NO_ECC256) && !defined(NO_ECC_SECP)
    ExpectIntEQ(wc_ecc_get_curve_id(key.idx), ECC_SECP256R1);
#endif

    /* ---- wc_ecc_get_curve_params: the uncovered-condition report 4654 ----
     * if (curve_idx >= 0 && curve_idx < (int)ECC_SET_COUNT)
     * both boundary violations (negative, and >= COUNT) plus a valid idx. */
    ExpectNull(wc_ecc_get_curve_params(-1));
    ExpectNull(wc_ecc_get_curve_params(1000000));
    ExpectNotNull(wc_ecc_get_curve_params(key.idx));

    /* ---- wc_ecc_point_is_at_infinity: the uncovered-condition report 5320 ----
     * if (mp_iszero(p->x) && mp_iszero(p->y))
     * Unique-cause MC/DC for a 2-operand AND needs THREE vectors within
     * this same binary: (T,T), (F,T), (T,F) (the existing pointFns test's
     * real, non-infinity public point supplies the (F,F) "both false" one
     * elsewhere in this same "ecc" group). A freshly allocated point has
     * x=y=0 by construction (T,T); mp_set() one ordinate nonzero for the
     * mixed (T,F)/(F,T) pair. */
    {
        ecc_point* inf = NULL;
        ExpectNotNull(inf = wc_ecc_new_point());
        ExpectIntEQ(wc_ecc_point_is_at_infinity(inf), 1);
#if defined(WOLFSSL_PUBLIC_MP)
        if (inf != NULL) {
            /* x zero, y nonzero: idx0 (x) TRUE, idx1 (y) FALSE. */
            ExpectIntEQ(mp_set(inf->y, 1), MP_OKAY);
            ExpectIntEQ(wc_ecc_point_is_at_infinity(inf), 0);
            /* x nonzero, y zero: idx0 (x) FALSE, idx1 (y) TRUE. */
            ExpectIntEQ(mp_set(inf->x, 1), MP_OKAY);
            mp_zero(inf->y);
            ExpectIntEQ(wc_ecc_point_is_at_infinity(inf), 0);
        }
#endif
        wc_ecc_del_point(inf);
    }

    /* ---- wc_ecc_gen_k: the uncovered-condition report 5335 ----
     * if (rng==NULL || size<0 || size+8>ECC_MAXSIZE_GEN || k==NULL ||
     *                                                       order==NULL)
     * Exercise each operand's TRUE side individually against an otherwise
     * valid call. */
#if !defined(WOLFSSL_ECC_GEN_REJECT_SAMPLING) && defined(WOLFSSL_PUBLIC_MP)
    {
        mp_int k, order;
        XMEMSET(&k, 0, sizeof(k));
        XMEMSET(&order, 0, sizeof(order));
        ExpectIntEQ(mp_init(&k), MP_OKAY);
        ExpectIntEQ(mp_init(&order), MP_OKAY);
        ExpectIntEQ(mp_set(&order, 0xFFFFFFFF), MP_OKAY);
        ExpectIntEQ(wc_ecc_gen_k(NULL, KEY32, &k, &order),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_gen_k(&rng, -1, &k, &order),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_gen_k(&rng, ECC_MAXSIZE_GEN, &k, &order),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG)); /* size+8 > ECC_MAXSIZE_GEN */
        ExpectIntEQ(wc_ecc_gen_k(&rng, KEY32, NULL, &order),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_gen_k(&rng, KEY32, &k, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_gen_k(&rng, KEY32, &k, &order), 0);
        mp_clear(&k);
        mp_clear(&order);
    }
#endif

    /* ---- wc_ecc_init_id: the uncovered-condition report 6479, 6483 ----
     * if (ret == 0 && (len < 0 || len > ECC_MAX_ID_LEN)) -> BUFFER_E
     * if (ret == 0 && id != NULL && len != 0) -> copy branch
     * Exercise: len<0, len>MAX, id==NULL (len!=0 skipped), len==0 (id!=NULL
     * skipped), and the true/true "copy" case. */
    #ifdef WOLF_PRIVATE_KEY_ID
    {
        ecc_key idKey;
        unsigned char idbuf[4] = { 1, 2, 3, 4 };

        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_ecc_init_id(NULL, idbuf, sizeof(idbuf), NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_init_id(&idKey, idbuf, -1, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BUFFER_E));
        wc_ecc_free(&idKey);
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_ecc_init_id(&idKey, idbuf, ECC_MAX_ID_LEN + 1, NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        wc_ecc_free(&idKey);
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_ecc_init_id(&idKey, NULL, 0, NULL, INVALID_DEVID), 0);
        wc_ecc_free(&idKey);
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_ecc_init_id(&idKey, NULL, sizeof(idbuf), NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* id != NULL, len == 0: the uncovered-condition report 6483's 3rd operand (len != 0)
         * independence pair -- id!=NULL fixed TRUE across this call and
         * the all-true "copy" call below, len toggled 0 vs nonzero. */
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_ecc_init_id(&idKey, idbuf, 0, NULL, INVALID_DEVID), 0);
        wc_ecc_free(&idKey);
        XMEMSET(&idKey, 0, sizeof(idKey));
        ExpectIntEQ(wc_ecc_init_id(&idKey, idbuf, sizeof(idbuf), NULL,
            INVALID_DEVID), 0);
        wc_ecc_free(&idKey);
    }
    #endif

    /* ---- wc_ecc_init_label: the uncovered-condition report 6503, 6507 ----
     * if (key == NULL || label == NULL)
     * if (labelLen == 0 || labelLen > ECC_MAX_LABEL_LEN) */
    #ifdef WOLF_PRIVATE_KEY_ID
    {
        ecc_key lblKey;
        char longLabel[ECC_MAX_LABEL_LEN + 2];

        XMEMSET(&lblKey, 0, sizeof(lblKey));
        XMEMSET(longLabel, 'A', sizeof(longLabel) - 1);
        longLabel[sizeof(longLabel) - 1] = '\0';

        ExpectIntEQ(wc_ecc_init_label(NULL, "x", NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_init_label(&lblKey, NULL, NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_init_label(&lblKey, "", NULL, INVALID_DEVID),
            WC_NO_ERR_TRACE(BUFFER_E));
        wc_ecc_free(&lblKey);
        XMEMSET(&lblKey, 0, sizeof(lblKey));
        ExpectIntEQ(wc_ecc_init_label(&lblKey, longLabel, NULL,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
        wc_ecc_free(&lblKey);
        XMEMSET(&lblKey, 0, sizeof(lblKey));
        ExpectIntEQ(wc_ecc_init_label(&lblKey, "x", NULL, INVALID_DEVID), 0);
        wc_ecc_free(&lblKey);
    }
    #endif

#if defined(HAVE_ECC_SIGN) && !defined(NO_ASN)
    /* ---- wc_ecc_sign_hash / wc_ecc_sign_hash_ex: the uncovered-condition report 6909, 7443 ----
     * if ((inlen > WC_MAX_DIGEST_SIZE) || (inlen < WC_MIN_DIGEST_SIZE_FOR_SIGN))
     * The signVerify_hash test above already shows the ">MAX" true side;
     * complete the other operand with a too-short digest. */
    {
        byte    sig[ECC_MAX_SIG_SIZE];
        word32  siglen = (word32)sizeof(sig);
        byte    shortDigest[1] = { 0x42 };

        ExpectIntEQ(wc_ecc_sign_hash(shortDigest, 1, sig, &siglen, &rng,
            &key), WC_NO_ERR_TRACE(BAD_LENGTH_E));
#ifdef HAVE_ECC_VERIFY
        {
            int verify = 0;
            siglen = (word32)sizeof(sig);
            ExpectIntEQ(wc_ecc_verify_hash(sig, siglen, shortDigest, 1,
                &verify, &key), WC_NO_ERR_TRACE(BAD_LENGTH_E));
        }
#endif
        /* wc_ecc_sign_hash() has its OWN copy of this length check (it does
         * not delegate to wc_ecc_sign_hash_ex() before running it), so
         * the uncovered-condition report 7443 (wc_ecc_sign_hash_ex's identical check) needs a
         * direct call in the SAME test binary to independently show its own
         * MC/DC pair -- llvm-cov computes independence per-binary, so
         * showing the FALSE side via signVerify_hash's normal-length call
         * elsewhere in this same "ecc" group and the TRUE side here (both
         * within tests/unit.test) is what actually closes it. */
#if defined(WOLFSSL_PUBLIC_MP)
        {
            mp_int r, s;
            byte   longDigest[WC_MAX_DIGEST_SIZE + 1];

            XMEMSET(longDigest, 0x24, sizeof(longDigest));
            XMEMSET(&r, 0, sizeof(r));
            XMEMSET(&s, 0, sizeof(s));
            ExpectIntEQ(mp_init(&r), MP_OKAY);
            ExpectIntEQ(mp_init(&s), MP_OKAY);
            ExpectIntEQ(wc_ecc_sign_hash_ex(shortDigest, 1, &rng, &key, &r,
                &s), WC_NO_ERR_TRACE(BAD_LENGTH_E));
            /* idx0 (inlen > WC_MAX_DIGEST_SIZE): independent of the
             * idx1 (< MIN) pair just shown above. */
            ExpectIntEQ(wc_ecc_sign_hash_ex(longDigest, sizeof(longDigest),
                &rng, &key, &r, &s), WC_NO_ERR_TRACE(BAD_LENGTH_E));
            mp_clear(&r);
            mp_clear(&s);
        }
#endif
    }
#endif /* HAVE_ECC_SIGN && !NO_ASN */

#if defined(HAVE_ECC_VERIFY) && defined(WOLFSSL_PUBLIC_MP)
    /* ---- wc_ecc_verify_hash_ex: the uncovered-condition report 9476 ----
     * Same reasoning as wc_ecc_sign_hash_ex above: wc_ecc_verify_hash()
     * does not delegate through this check, so it needs its own direct
     * short-hash call in this binary. */
    {
        mp_int r, s;
        int    res = 0;
        byte   shortHash[1] = { 0x42 };
        byte   longHash[WC_MAX_DIGEST_SIZE + 1];

        XMEMSET(longHash, 0x24, sizeof(longHash));
        XMEMSET(&r, 0, sizeof(r));
        XMEMSET(&s, 0, sizeof(s));
        ExpectIntEQ(mp_init(&r), MP_OKAY);
        ExpectIntEQ(mp_init(&s), MP_OKAY);
        ExpectIntEQ(wc_ecc_verify_hash_ex(&r, &s, shortHash, 1, &res, &key),
            WC_NO_ERR_TRACE(BAD_LENGTH_E));
        /* idx0 (hashlen > WC_MAX_DIGEST_SIZE) independence pair. */
        ExpectIntEQ(wc_ecc_verify_hash_ex(&r, &s, longHash,
            sizeof(longHash), &res, &key), WC_NO_ERR_TRACE(BAD_LENGTH_E));
        mp_clear(&r);
        mp_clear(&s);
    }
#endif

    /* ---- wc_ecc_free: the uncovered-condition report 8209 ----
     * if (key->deallocSet && key->dp != NULL)
     * Exercise the "deallocSet but dp already NULL" and "dp set but
     * deallocSet false" independence halves via wc_ecc_set_custom_curve
     * (which sets deallocSet) vs. a normal wc_ecc_make_key (deallocSet
     * stays 0, dp points at the static ecc_sets table). */
#if defined(WOLFSSL_CUSTOM_CURVES)
    {
        ecc_key ccKey;
        ecc_set_type customDp;

        XMEMSET(&ccKey, 0, sizeof(ccKey));
        XMEMSET(&customDp, 0, sizeof(customDp));
        ExpectIntEQ(wc_ecc_init(&ccKey), 0);
        if (key.dp != NULL) {
            customDp = *key.dp;
        }
        ExpectIntEQ(wc_ecc_set_custom_curve(&ccKey, &customDp), 0);
        wc_ecc_free(&ccKey); /* deallocSet && dp != NULL: TRUE/TRUE */
    }
#endif
    wc_ecc_free(&key); /* !deallocSet: FALSE short-circuit */

    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif /* HAVE_ECC && !WC_NO_RNG && !WOLF_CRYPTO_CB_ONLY_ECC */
    return EXPECT_RESULT();
} /* END test_wc_EccDecisionCoverage */

int test_wc_EccDecisionCoverage2(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_ATECC508A) && \
    !defined(WOLFSSL_ATECC608A) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    WC_RNG  rng;
    ecc_key key;
    int     ret = WC_NO_ERR_TRACE(MEMORY_E);

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(&key, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    if (EXPECT_SUCCESS()) {
        ret = wc_ecc_make_key(&rng, KEY32, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
        ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    }
    ExpectIntEQ(ret, 0);

#if defined(HAVE_ECC_VERIFY) && !defined(WOLFSSL_SP_MATH) && \
    defined(WOLFSSL_PUBLIC_MP)
    /* ---- wc_ecc_check_r_s_range (via wc_ecc_verify_hash_ex): the uncovered-condition report
     * 8939, 8942 ----
     * if ((err == 0) && (mp_cmp(r, curve->order) != MP_LT)) -> r >= order
     * if ((err == 0) && (mp_cmp(s, curve->order) != MP_LT)) -> s >= order
     * Both independence pairs need a real (positive) order value with a
     * TRUE (r/s >= order) and FALSE (r/s < order, shown by every
     * successful verify elsewhere) side; here the TRUE side. */
    if (key.dp != NULL)
    {
        mp_int r, s, bigVal;
        int    verify = 0;
        byte   digest[] = TEST_STRING;

        XMEMSET(&r, 0, sizeof(r));
        XMEMSET(&s, 0, sizeof(s));
        XMEMSET(&bigVal, 0, sizeof(bigVal));
        ExpectIntEQ(mp_init(&r), MP_OKAY);
        ExpectIntEQ(mp_init(&s), MP_OKAY);
        ExpectIntEQ(mp_init(&bigVal), MP_OKAY);
        ExpectIntEQ(mp_read_radix(&bigVal, key.dp->order, MP_RADIX_HEX),
            MP_OKAY);
        ExpectIntEQ(mp_copy(&bigVal, &r), MP_OKAY);
        ExpectIntEQ(mp_copy(&bigVal, &s), MP_OKAY);
        /* r == order: not < order -> MP_VAL by the range check */
        ExpectIntEQ(ret = wc_ecc_verify_hash_ex(&r, &s, digest,
            (word32)TEST_STRING_SZ, &verify, &key),
            WC_NO_ERR_TRACE(MP_VAL));
        mp_clear(&r);
        mp_clear(&s);
        mp_clear(&bigVal);
    }
#endif

    /* ---- wc_ecc_import_point_der_ex / wc_ecc_export_point_der{,_compressed}:
     * the uncovered-condition report 9710, 9964, 9970, 9975, 9984, 10030, 10037, 10042 ---- */
#if defined(HAVE_ECC_KEY_EXPORT) && defined(HAVE_ECC_KEY_IMPORT)
    {
        ecc_point* point = NULL;
        byte       der[DER_SZ(KEY32)];
        word32     derSz = DER_SZ(KEY32);
        word32     lenOnly = 0;

        ExpectNotNull(point = wc_ecc_new_point());
        ExpectIntEQ(wc_ecc_export_point_der(key.idx, &key.pubkey, der,
            &derSz), 0);

        /* import_point_der_ex bad args: in==NULL, point==NULL, curve_idx<0,
         * invalid curve_idx (all before the compressed-point deref). */
        ExpectIntEQ(wc_ecc_import_point_der_ex(NULL, derSz, key.idx, point,
            1), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        ExpectIntEQ(wc_ecc_import_point_der_ex(der, derSz, key.idx, NULL,
            1), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        ExpectIntEQ(wc_ecc_import_point_der_ex(der, derSz, -1, point, 1),
            WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        ExpectIntEQ(wc_ecc_import_point_der_ex(der, derSz, 1000000, point,
            1), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        ExpectIntEQ(wc_ecc_import_point_der_ex(der, derSz, key.idx, point,
            1), 0);

        /* export_point_der: length-only request (point!=NULL, out==NULL,
         * outLen!=NULL) vs. the ECC_BAD_ARG_E "any of point/out/outLen
         * NULL" branch reached via out==NULL WITH outLen==NULL too. */
        ExpectIntEQ(wc_ecc_export_point_der(key.idx, &key.pubkey, NULL,
            &lenOnly), WC_NO_ERR_TRACE(LENGTH_ONLY_E));
        ExpectIntEQ(lenOnly, derSz);
        ExpectIntEQ(wc_ecc_export_point_der(key.idx, NULL, NULL, NULL),
            WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        /* short output buffer -> BUFFER_E (buffer-size check runs before
         * the point-ordinate sanity check). */
        {
            byte   shortDer[4];
            word32 shortLen = sizeof(shortDer);
            ExpectIntEQ(wc_ecc_export_point_der(key.idx, &key.pubkey,
                shortDer, &shortLen), WC_NO_ERR_TRACE(BUFFER_E));
        }

#ifdef HAVE_COMP_KEY
        {
            /* wc_ecc_export_point_der_compressed is WOLFSSL_LOCAL (hidden in a
             * shared library), so it is not linkable from the shared-library
             * unit test; its own decision coverage is driven by the
             * ecc white-box (which includes ecc.c directly). The public
             * compressed export path wc_ecc_export_x963_ex(..., 1) is exercised
             * here (the uncovered-condition report 16058, the static wc_ecc_export_x963_compressed
             * helper). */
#ifdef HAVE_ECC_KEY_EXPORT
            {
                byte   x963c[ECC_BUFSIZE];
                word32 x963cLen = sizeof(x963c);
                PRIVATE_KEY_UNLOCK();
                ExpectIntEQ(wc_ecc_export_x963_ex(&key, x963c, &x963cLen,
                    1), 0);
                PRIVATE_KEY_LOCK();
            }
#endif
        }
#endif /* HAVE_COMP_KEY */

        wc_ecc_del_point(point);
    }
#endif /* HAVE_ECC_KEY_EXPORT && HAVE_ECC_KEY_IMPORT */

    /* ---- wc_ecc_is_point: the uncovered-condition report 10304, 10329, 10332, 10390, 10396,
     * 10403 ----
     * Direct call (rather than through wc_ecc_point_is_on_curve) with a
     * point that is genuinely ON the curve (the generator) and the
     * existing off-curve regression (test_wc_ecc_import_x963_off_curve)
     * supplies the FALSE side elsewhere; this adds the argument-NULL
     * independence pairs plus a real on-curve TRUE result. */
#if defined(HAVE_ECC_KEY_EXPORT) && defined(WOLFSSL_PUBLIC_MP)
    if (key.dp != NULL)
    {
        mp_int a, b, prime;

        XMEMSET(&a, 0, sizeof(a));
        XMEMSET(&b, 0, sizeof(b));
        XMEMSET(&prime, 0, sizeof(prime));
        ExpectIntEQ(mp_init(&a), MP_OKAY);
        ExpectIntEQ(mp_init(&b), MP_OKAY);
        ExpectIntEQ(mp_init(&prime), MP_OKAY);
        ExpectIntEQ(mp_read_radix(&a, key.dp->Af, MP_RADIX_HEX), MP_OKAY);
        ExpectIntEQ(mp_read_radix(&b, key.dp->Bf, MP_RADIX_HEX), MP_OKAY);
        ExpectIntEQ(mp_read_radix(&prime, key.dp->prime, MP_RADIX_HEX),
            MP_OKAY);

        ExpectIntEQ(wc_ecc_is_point(&key.pubkey, &a, &b, &prime), 0);
        ExpectIntEQ(wc_ecc_is_point(NULL, &a, &b, &prime),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_is_point(&key.pubkey, NULL, &b, &prime),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_is_point(&key.pubkey, &a, NULL, &prime),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_is_point(&key.pubkey, &a, &b, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        mp_clear(&a);
        mp_clear(&b);
        mp_clear(&prime);
    }
#endif

    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif /* HAVE_ECC && !WC_NO_RNG && !WOLF_CRYPTO_CB_ONLY_ECC */
    return EXPECT_RESULT();
} /* END test_wc_EccDecisionCoverage2 */

int test_wc_EccDecisionCoverage3(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_ATECC508A) && \
    !defined(WOLFSSL_ATECC608A) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    WC_RNG  rng;
    ecc_key key;
    int     ret = WC_NO_ERR_TRACE(MEMORY_E);

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(&key, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    if (EXPECT_SUCCESS()) {
        ret = wc_ecc_make_key(&rng, KEY32, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
        ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    }
    ExpectIntEQ(ret, 0);

    /* ---- wc_ecc_export_public_raw / wc_ecc_export_private_raw:
     * the uncovered-condition report 11477, 11484, 11538, 11548 ---- */
#if defined(HAVE_ECC_KEY_EXPORT)
    {
        byte   qx[MAX_ECC_BYTES], qy[MAX_ECC_BYTES], d[MAX_ECC_BYTES];
        word32 qxLen, qyLen, dLen;
        ecc_key noDpKey;

        /* key->dp == NULL (never curve-assigned): _ecc_export_ex's
         * wc_ecc_is_valid_idx()==0||dp==NULL branch, TRUE side. */
        XMEMSET(&noDpKey, 0, sizeof(noDpKey));
        ExpectIntEQ(wc_ecc_init(&noDpKey), 0);
        qxLen = sizeof(qx); qyLen = sizeof(qy);
        ExpectIntEQ(wc_ecc_export_public_raw(&noDpKey, qx, &qxLen, qy,
            &qyLen), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        wc_ecc_free(&noDpKey);

        /* d != NULL but dLen == NULL: the uncovered-condition report 11484 first operand. */
        qxLen = sizeof(qx); qyLen = sizeof(qy);
        ExpectIntEQ(wc_ecc_export_private_raw(&key, qx, &qxLen, qy, &qyLen,
            d, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* d != NULL, dLen != NULL, but key type is public-only: the uncovered-condition report
         * 11484 second operand. */
        {
            ecc_key pubOnly;
            byte    qxb[MAX_ECC_BYTES], qyb[MAX_ECC_BYTES];
            word32  qxbLen = sizeof(qxb), qybLen = sizeof(qyb);

            XMEMSET(&pubOnly, 0, sizeof(pubOnly));
            ExpectIntEQ(wc_ecc_init(&pubOnly), 0);
            ExpectIntEQ(wc_ecc_export_public_raw(&key, qxb, &qxbLen, qyb,
                &qybLen), 0);
            ExpectIntEQ(wc_ecc_import_unsigned(&pubOnly, qxb, qyb, NULL,
                key.dp ? key.dp->id : ECC_SECP256R1), 0);
            dLen = sizeof(d);
            ExpectIntEQ(wc_ecc_export_private_raw(&pubOnly, NULL, NULL,
                NULL, NULL, d, &dLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

            /* qx != NULL, qxLen == NULL: the uncovered-condition report 11538 first operand. */
            ExpectIntEQ(wc_ecc_export_private_raw(&key, qx, NULL, NULL,
                NULL, NULL, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            /* qy != NULL, qyLen == NULL: the uncovered-condition report 11548 first operand. */
            ExpectIntEQ(wc_ecc_export_private_raw(&key, NULL, NULL, qy,
                NULL, NULL, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            /* qx != NULL against a PRIVATEKEY_ONLY key: the uncovered-condition report 11538
             * second operand (type == ECC_PRIVATEKEY_ONLY). */
            pubOnly.type = ECC_PRIVATEKEY_ONLY;
            qxbLen = sizeof(qxb);
            ExpectIntEQ(wc_ecc_export_private_raw(&pubOnly, qxb, &qxbLen,
                NULL, NULL, NULL, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            qybLen = sizeof(qyb);
            ExpectIntEQ(wc_ecc_export_private_raw(&pubOnly, NULL, NULL,
                qyb, &qybLen, NULL, NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

            wc_ecc_free(&pubOnly);
        }
    }
#endif /* HAVE_ECC_KEY_EXPORT */

    /* ---- wc_ecc_rs_raw_to_sig: the uncovered-condition report 12015 ---- */
    {
        byte   r[KEY32], s[KEY32], sig[ECC_MAX_SIG_SIZE];
        word32 sigLen = sizeof(sig);
        byte   rBig[66], sBig[66], sigBig[140];
        word32 sigBigLen;

        XMEMSET(r, 0x11, sizeof(r));
        XMEMSET(s, 0x22, sizeof(s));
        ExpectIntEQ(wc_ecc_rs_raw_to_sig(r, sizeof(r), s, sizeof(s), sig,
            &sigLen), 0);

        /* P-521 sized r and s: SEQUENCE content of 128 bytes or more takes
         * a 3 byte header. Top bit of r set: 30 81 89 02 43 00 .. 02 42 .. */
        XMEMSET(rBig, 0x11, sizeof(rBig));
        XMEMSET(sBig, 0x22, sizeof(sBig));
        rBig[0] = 0x80;
        sBig[0] = 0x01;
        sigBigLen = 139;
        ExpectIntEQ(wc_ecc_rs_raw_to_sig(rBig, sizeof(rBig), sBig,
            sizeof(sBig), sigBig, &sigBigLen), WC_NO_ERR_TRACE(BUFFER_E));
        sigBigLen = 140;
        ExpectIntEQ(wc_ecc_rs_raw_to_sig(rBig, sizeof(rBig), sBig,
            sizeof(sBig), sigBig, &sigBigLen), 0);
        ExpectIntEQ(sigBigLen, 140);
        ExpectIntEQ(sigBig[1], 0x81);
        ExpectIntEQ(sigBig[2], 0x89);
        /* No top bit set: 30 81 88 02 42 .. 02 42 .. */
        rBig[0] = 0x01;
        sigBigLen = 138;
        ExpectIntEQ(wc_ecc_rs_raw_to_sig(rBig, sizeof(rBig), sBig,
            sizeof(sBig), sigBig, &sigBigLen), WC_NO_ERR_TRACE(BUFFER_E));
        sigBigLen = 139;
        ExpectIntEQ(wc_ecc_rs_raw_to_sig(rBig, sizeof(rBig), sBig,
            sizeof(sBig), sigBig, &sigBigLen), 0);
        ExpectIntEQ(sigBigLen, 139);
        ExpectIntEQ(wc_ecc_rs_raw_to_sig(NULL, sizeof(r), s, sizeof(s), sig,
            &sigLen), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        ExpectIntEQ(wc_ecc_rs_raw_to_sig(r, sizeof(r), NULL, sizeof(s), sig,
            &sigLen), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        ExpectIntEQ(wc_ecc_rs_raw_to_sig(r, sizeof(r), s, sizeof(s), NULL,
            &sigLen), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        ExpectIntEQ(wc_ecc_rs_raw_to_sig(r, sizeof(r), s, sizeof(s), sig,
            NULL), WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
    }

    /* ---- wc_ecc_import_private_key_ex: the uncovered-condition report 11671 (_ecc_import_
     * private_key_ex key==NULL||priv==NULL, reached via the public
     * wrapper's own identical pre-check, same independence pair) ---- */
#if defined(HAVE_ECC_KEY_IMPORT)
    {
        byte   priv[MAX_ECC_BYTES];
        XMEMSET(priv, 0x33, sizeof(priv));
        ExpectIntEQ(wc_ecc_import_private_key_ex(priv, sizeof(priv), NULL,
            0, NULL, ECC_SECP256R1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_import_private_key_ex(NULL, 0, NULL, 0, &key,
            ECC_SECP256R1), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }
#endif

    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif /* HAVE_ECC && !WC_NO_RNG && !WOLF_CRYPTO_CB_ONLY_ECC */
    return EXPECT_RESULT();
} /* END test_wc_EccDecisionCoverage3 */

int test_wc_EccDecisionCoverage4(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(WC_NO_RNG) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(WOLFSSL_ATECC508A) && \
    !defined(WOLFSSL_ATECC608A) && !defined(WOLFSSL_MICROCHIP_TA100) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    WC_RNG  rng;
    ecc_key key;
    int     ret = WC_NO_ERR_TRACE(MEMORY_E);

    XMEMSET(&rng, 0, sizeof(WC_RNG));
    XMEMSET(&key, 0, sizeof(ecc_key));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&key), 0);
    if (EXPECT_SUCCESS()) {
        ret = wc_ecc_make_key(&rng, KEY32, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
        ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    }
    ExpectIntEQ(ret, 0);

    /* ---- wc_ecc_ctx_set_kdf_salt: the uncovered-condition report 14607 ----
     * if (ctx == NULL || (salt == NULL && sz != 0))
     * ctx==NULL already the common BAD_FUNC_ARG idiom shown elsewhere; add
     * the salt==NULL/sz!=0 half here with a live ctx. */
#if defined(HAVE_ECC_ENCRYPT)
    {
        ecEncCtx* ctx = NULL;
        ExpectNotNull(ctx = wc_ecc_ctx_new(REQ_RESP_CLIENT, &rng));
        ExpectIntEQ(wc_ecc_ctx_set_kdf_salt(NULL, NULL, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_ctx_set_kdf_salt(ctx, NULL, 4),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_ctx_set_kdf_salt(ctx, NULL, 0), 0);
        wc_ecc_ctx_free(ctx);
    }
#endif

    /* ---- wc_ecc_set_custom_curve: the uncovered-condition report 16181 ---- */
#if defined(WOLFSSL_CUSTOM_CURVES)
    {
        ecc_key ccKey2;
        ecc_set_type customDp;

        XMEMSET(&ccKey2, 0, sizeof(ccKey2));
        ExpectIntEQ(wc_ecc_init(&ccKey2), 0);
        ExpectIntEQ(wc_ecc_set_custom_curve(NULL, key.dp),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_ecc_set_custom_curve(&ccKey2, NULL),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectNotNull(key.dp);
        if (EXPECT_SUCCESS()) {
            XMEMCPY(&customDp, key.dp, sizeof(customDp));
            customDp.size = 0;
            ExpectIntEQ(wc_ecc_set_custom_curve(&ccKey2, &customDp),
                WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
            customDp.size = MAX_ECC_BYTES + 1;
            ExpectIntEQ(wc_ecc_set_custom_curve(&ccKey2, &customDp),
                WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
            customDp.size = key.dp->size;
            ExpectIntEQ(wc_ecc_set_custom_curve(&ccKey2, &customDp), 0);
        }
        wc_ecc_free(&ccKey2);
    }
#endif

    /* ---- wc_X963_KDF: the uncovered-condition report 16217, 16221 ---- */
    #ifdef HAVE_X963_KDF
    {
        byte   secret[16];
        byte   out[16];
        word32 outLen = sizeof(out);

        XMEMSET(secret, 0x44, sizeof(secret));
        ExpectIntEQ(wc_X963_KDF(WC_HASH_TYPE_SHA256, NULL, sizeof(secret),
            NULL, 0, out, outLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_X963_KDF(WC_HASH_TYPE_SHA256, secret, 0, NULL, 0,
            out, outLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_X963_KDF(WC_HASH_TYPE_SHA256, secret, sizeof(secret),
            NULL, 0, NULL, outLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* invalid hash type: neither of the five X9.63-allowed algos */
        ExpectIntEQ(wc_X963_KDF(WC_HASH_TYPE_MD5, secret, sizeof(secret),
            NULL, 0, out, outLen), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef NO_SHA256
        ExpectIntEQ(wc_X963_KDF(WC_HASH_TYPE_SHA256, secret, sizeof(secret),
            NULL, 0, out, outLen), 0);
#endif
    }
    #endif

    wc_ecc_free(&key);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#ifdef FP_ECC
    wc_ecc_fp_free();
#endif
#endif /* HAVE_ECC && !WC_NO_RNG && !WOLF_CRYPTO_CB_ONLY_ECC */
    return EXPECT_RESULT();
} /* END test_wc_EccDecisionCoverage4 */

#if defined(HAVE_ECC) && defined(WOLFSSL_CUSTOM_CURVES) && \
    defined(WOLFSSL_ASN_TEMPLATE) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_ECC_KEY_EXPORT) && !defined(NO_ASN)

#define ECC_SPEC_COORD_SZ   MAX_ECC_BYTES
#define ECC_SPEC_MAX_PRIME  300
#define ECC_SPEC_BUF_SZ     ((ECC_SPEC_MAX_PRIME * 7) + 512)

static void EccSpecFill(byte* buf, word32* idx, byte val, word32 len)
{
    *idx -= len;
    XMEMSET(buf + *idx, val, len);
}

static void EccSpecHdr(byte* buf, word32* idx, byte tag, word32 len)
{
    if (len < 128) {
        buf[--(*idx)] = (byte)len;
    }
    else if (len < 256) {
        buf[--(*idx)] = (byte)len;
        buf[--(*idx)] = 0x81;
    }
    else {
        buf[--(*idx)] = (byte)len;
        buf[--(*idx)] = (byte)(len >> 8);
        buf[--(*idx)] = 0x82;
    }
    buf[--(*idx)] = tag;
}

/* Build an ecPublicKey SubjectPublicKeyInfo carrying explicit
 * SpecifiedECDomain parameters with a prime of primeSz bytes. Encoded back to
 * front, so each item is wrapped once its content is in place. */
static word32 EccSpecifiedSpki(byte* buf, word32 primeSz)
{
    static const byte ecPubKeyOid[] = {
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01
    };
    static const byte primeFldOid[] = {
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x01, 0x01
    };
    word32 idx = ECC_SPEC_BUF_SZ;
    word32 end = ECC_SPEC_BUF_SZ;
    word32 domEnd;

    /* Subject public key: (0, 1) on y^2 = x^3 + 1. */
    EccSpecFill(buf, &idx, 0x00, ECC_SPEC_COORD_SZ);
    buf[idx + ECC_SPEC_COORD_SZ - 1] = 0x01;
    EccSpecFill(buf, &idx, 0x00, ECC_SPEC_COORD_SZ);
    buf[--idx] = 0x04;
    buf[--idx] = 0x00;
    EccSpecHdr(buf, &idx, ASN_BIT_STRING, end - idx);
    domEnd = idx;

    /* SpecifiedECDomain: version, field, curve, base point, order. */
    EccSpecFill(buf, &idx, 0x7f, primeSz);
    EccSpecHdr(buf, &idx, ASN_INTEGER, primeSz);
    end = idx;
    EccSpecFill(buf, &idx, 0x00, primeSz);
    buf[idx + primeSz - 1] = 0x01;
    EccSpecFill(buf, &idx, 0x00, primeSz);
    buf[--idx] = 0x04;
    EccSpecHdr(buf, &idx, ASN_OCTET_STRING, end - idx);
    end = idx;
    EccSpecFill(buf, &idx, 0x00, primeSz);
    buf[idx + primeSz - 1] = 0x01;
    EccSpecHdr(buf, &idx, ASN_OCTET_STRING, primeSz);
    EccSpecFill(buf, &idx, 0x00, primeSz);
    EccSpecHdr(buf, &idx, ASN_OCTET_STRING, primeSz);
    EccSpecHdr(buf, &idx, ASN_SEQUENCE | ASN_CONSTRUCTED, end - idx);
    end = idx;
    EccSpecFill(buf, &idx, 0x7f, primeSz);
    EccSpecHdr(buf, &idx, ASN_INTEGER, primeSz);
    idx -= sizeof(primeFldOid);
    XMEMCPY(buf + idx, primeFldOid, sizeof(primeFldOid));
    EccSpecHdr(buf, &idx, ASN_OBJECT_ID, sizeof(primeFldOid));
    EccSpecHdr(buf, &idx, ASN_SEQUENCE | ASN_CONSTRUCTED, end - idx);
    buf[--idx] = 0x01;
    EccSpecHdr(buf, &idx, ASN_INTEGER, 1);
    EccSpecHdr(buf, &idx, ASN_SEQUENCE | ASN_CONSTRUCTED, domEnd - idx);

    /* AlgorithmIdentifier and the enclosing SubjectPublicKeyInfo. */
    idx -= sizeof(ecPubKeyOid);
    XMEMCPY(buf + idx, ecPubKeyOid, sizeof(ecPubKeyOid));
    EccSpecHdr(buf, &idx, ASN_OBJECT_ID, sizeof(ecPubKeyOid));
    EccSpecHdr(buf, &idx, ASN_SEQUENCE | ASN_CONSTRUCTED, domEnd - idx);
    EccSpecHdr(buf, &idx, ASN_SEQUENCE | ASN_CONSTRUCTED,
        ECC_SPEC_BUF_SZ - idx);

    XMEMMOVE(buf, buf + idx, ECC_SPEC_BUF_SZ - idx);
    return ECC_SPEC_BUF_SZ - idx;
}
#endif

int test_wc_EccPublicKeyDecode_explicit_curve_size(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(WOLFSSL_CUSTOM_CURVES) && \
    defined(WOLFSSL_ASN_TEMPLATE) && defined(HAVE_ECC_KEY_IMPORT) && \
    defined(HAVE_ECC_KEY_EXPORT) && !defined(NO_ASN)
    ecc_key key;
    byte*  der = NULL;
    byte*  out = NULL;
    word32 derSz;
    word32 idx;
#ifndef WOLFSSL_VALIDATE_ECC_IMPORT
    word32 outSz;
#endif

    ExpectNotNull(der = (byte*)XMALLOC(ECC_SPEC_BUF_SZ, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));
    ExpectNotNull(out = (byte*)XMALLOC((ECC_SPEC_MAX_PRIME * 2) + 1, NULL,
        DYNAMIC_TYPE_TMP_BUFFER));

#ifndef WOLFSSL_VALIDATE_ECC_IMPORT
    /* A prime the ECC code is dimensioned for still decodes and exports. */
    if (EXPECT_SUCCESS()) {
        XMEMSET(&key, 0, sizeof(key));
        derSz = EccSpecifiedSpki(der, MAX_ECC_BYTES);
        idx = 0;
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_EccPublicKeyDecode(der, &idx, &key, derSz), 0);
        ExpectNotNull(key.dp);
        ExpectIntEQ(key.dp != NULL ? key.dp->size : 0, MAX_ECC_BYTES);
        outSz = (MAX_ECC_BYTES * 2) + 1;
        ExpectIntEQ(wc_ecc_export_x963(&key, out, &outSz), 0);
        ExpectIntEQ(outSz, (MAX_ECC_BYTES * 2) + 1);
        wc_ecc_free(&key);
    }
#endif

    /* A prime past MAX_ECC_BYTES must be rejected at decode: the curve size
     * drives the padding offset into a fixed ECC_BUFSIZE stack buffer in
     * _ecc_export_x963(). */
    if (EXPECT_SUCCESS()) {
        XMEMSET(&key, 0, sizeof(key));
        derSz = EccSpecifiedSpki(der, ECC_SPEC_MAX_PRIME);
        idx = 0;
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_EccPublicKeyDecode(der, &idx, &key, derSz),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_ecc_free(&key);
    }

    /* The same bound applies to a custom curve set through the API. */
    if (EXPECT_SUCCESS()) {
        ecc_set_type dp;

        XMEMSET(&key, 0, sizeof(key));
        XMEMSET(&dp, 0, sizeof(dp));
        dp.size = ECC_SPEC_MAX_PRIME;
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_ecc_set_custom_curve(&key, &dp),
            WC_NO_ERR_TRACE(ECC_BAD_ARG_E));
        wc_ecc_free(&key);
    }

    XFREE(out, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
} /* END test_wc_EccPublicKeyDecode_explicit_curve_size */

/* Explicit EC-domain parameters A, B and the order are bounded to
 * MAX_ECC_BYTES like the prime (issue 11288). Oversize each field in turn
 * with the others at the bound, then check that the all-at-bound control is
 * not rejected by the length check. The SPKI is built at run time so the
 * sizes track this build's MAX_ECC_BYTES. */
#if defined(HAVE_ECC) && defined(WOLFSSL_CUSTOM_CURVES) && \
    defined(WOLFSSL_ASN_TEMPLATE) && defined(HAVE_ECC_KEY_IMPORT) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(NO_ASN)
/* Append a DER definite length. */
static word32 ecc11288_len(byte* out, word32 n)
{
    if (n < 0x80U) {
        out[0] = (byte)n;
        return 1;
    }
    if (n < 0x100U) {
        out[0] = 0x81U;
        out[1] = (byte)n;
        return 2;
    }
    out[0] = 0x82U;
    out[1] = (byte)(n >> 8);
    out[2] = (byte)(n & 0xffU);
    return 3;
}
/* Append tag || length || value at off; return the new offset. */
static word32 ecc11288_tlv(byte* out, word32 off, byte tag, const byte* val,
    word32 vlen)
{
    out[off++] = tag;
    off += ecc11288_len(out + off, vlen);
    if (vlen > 0) {
        XMEMCPY(out + off, val, vlen);
    }
    return off + vlen;
}
/* Build an explicit-parameter EC SubjectPublicKeyInfo with the requested
 * field byte lengths (prime length is also the curve size). out must hold at
 * least 2048 bytes. Returns the encoded length. */
static word32 ecc11288_build(byte* out, word32 primeLen, word32 aLen,
    word32 bLen, word32 orderLen)
{
    static const byte primeFieldOid[] =
        { 0x2a,0x86,0x48,0xce,0x3d,0x01,0x01 };  /* 1.2.840.10045.1.1 */
    static const byte ecPubKeyOid[] =
        { 0x2a,0x86,0x48,0xce,0x3d,0x02,0x01 };  /* 1.2.840.10045.2.1 */
    static const byte ver2[1] = { 0x02 };
    static const byte cof1[1] = { 0x01 };
    byte num[512];
    byte inner[1024];
    byte body[2048];
    word32 io, bo, i;

    /* fieldID ::= SEQ { OID prime-field, INTEGER prime } */
    num[0] = 0x01;                       /* positive: MSB clear, no pad */
    for (i = 1; i < primeLen; i++) num[i] = 0x11;
    io = ecc11288_tlv(inner, 0, 0x06, primeFieldOid, sizeof(primeFieldOid));
    io = ecc11288_tlv(inner, io, 0x02, num, primeLen);
    bo = ecc11288_tlv(body, 0, 0x02, ver2, 1);       /* version 2 */
    bo = ecc11288_tlv(body, bo, 0x30, inner, io);

    /* curve ::= SEQ { OCTET a, OCTET b } */
    XMEMSET(num, 0x00, sizeof(num));
    io = ecc11288_tlv(inner, 0, 0x04, num, aLen);
    io = ecc11288_tlv(inner, io, 0x04, num, bLen);
    bo = ecc11288_tlv(body, bo, 0x30, inner, io);

    /* base ::= OCTET { 0x04 || X(size) || Y(size) }, size == primeLen */
    inner[0] = 0x04;
    for (i = 0; i < primeLen; i++) inner[1 + i] = 0x22;
    for (i = 0; i < primeLen; i++) inner[1 + primeLen + i] = 0x33;
    bo = ecc11288_tlv(body, bo, 0x04, inner, 1 + 2 * primeLen);

    /* order INTEGER, cofactor INTEGER */
    num[0] = 0x01;
    for (i = 1; i < orderLen; i++) num[i] = 0x11;
    bo = ecc11288_tlv(body, bo, 0x02, num, orderLen);
    bo = ecc11288_tlv(body, bo, 0x02, cof1, 1);      /* cofactor 1 */

    /* AlgorithmIdentifier SEQ { OID ecPublicKey, ECParameters SEQ } */
    io = ecc11288_tlv(inner, 0, 0x06, ecPubKeyOid, sizeof(ecPubKeyOid));
    io = ecc11288_tlv(inner, io, 0x30, body, bo);   /* wrap params content */

    /* SubjectPublicKeyInfo SEQ { AlgId, BIT STRING pubkey } */
    bo = ecc11288_tlv(body, 0, 0x30, inner, io);
    {
        /* Point is 0x04 || X || Y with each ordinate the curve size
         * (primeLen), so the encoded point length tracks MAX_ECC_BYTES rather
         * than a fixed 32 bytes and the at-bound control decodes a
         * correctly-sized point. */
        byte pub[2 + 2 * (MAX_ECC_BYTES + 8)];
        word32 pl = 0;
        pub[pl++] = 0x00;                 /* BIT STRING unused-bits */
        pub[pl++] = 0x04;                 /* uncompressed point */
        for (i = 0; i < primeLen; i++) pub[pl++] = 0x44;
        for (i = 0; i < primeLen; i++) pub[pl++] = 0x55;
        bo = ecc11288_tlv(body, bo, 0x03, pub, pl);
    }
    return ecc11288_tlv(out, 0, 0x30, body, bo);
}
#endif /* HAVE_ECC && WOLFSSL_CUSTOM_CURVES && WOLFSSL_ASN_TEMPLATE &&
        * HAVE_ECC_KEY_IMPORT && !WOLFSSL_NO_MALLOC && !NO_ASN */

int test_wc_EccPublicKeyDecode_specifiedOverflow(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(WOLFSSL_CUSTOM_CURVES) && \
    defined(WOLFSSL_ASN_TEMPLATE) && defined(HAVE_ECC_KEY_IMPORT) && \
    !defined(WOLFSSL_NO_MALLOC) && !defined(NO_ASN)
    const word32 mb = (word32)MAX_ECC_BYTES;   /* largest representable field */
    const word32 ov = (word32)MAX_ECC_BYTES + 8; /* one field, over the limit */
    byte* der = (byte*)XMALLOC(2048, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    word32 len;
    word32 idx;
    ecc_key key;

    ExpectNotNull(der);

    /* Each oversized field, in turn, must be rejected (not overflow). */
    if (der != NULL) {
        len = ecc11288_build(der, ov, mb, mb, mb);   /* prime / base X,Y */
        idx = 0;
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_EccPublicKeyDecode(der, &idx, &key, len),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_ecc_free(&key);

        len = ecc11288_build(der, mb, ov, mb, mb);   /* parameter A */
        idx = 0;
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_EccPublicKeyDecode(der, &idx, &key, len),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_ecc_free(&key);

        len = ecc11288_build(der, mb, mb, ov, mb);   /* parameter B */
        idx = 0;
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_EccPublicKeyDecode(der, &idx, &key, len),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_ecc_free(&key);

        len = ecc11288_build(der, mb, mb, mb, ov);   /* order */
        idx = 0;
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntEQ(wc_EccPublicKeyDecode(der, &idx, &key, len),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_ecc_free(&key);

        /* Boundary: every field exactly MAX_ECC_BYTES must NOT be rejected by
         * the length check (the largest size the fixed buffers can hold). */
        len = ecc11288_build(der, mb, mb, mb, mb);
        idx = 0;
        ExpectIntEQ(wc_ecc_init(&key), 0);
        ExpectIntNE(wc_EccPublicKeyDecode(der, &idx, &key, len),
            WC_NO_ERR_TRACE(ASN_PARSE_E));
        wc_ecc_free(&key);
    }

    XFREE(der, NULL, DYNAMIC_TYPE_TMP_BUFFER);
#endif
    return EXPECT_RESULT();
} /* END test_wc_EccPublicKeyDecode_specifiedOverflow */

#if defined(HAVE_ECC) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLF_PRIVATE_KEY_ID) && !defined(WC_NO_RNG) && \
    !defined(NO_ECC256) && !defined(NO_ECC_SECP) && \
    (!defined(ECC_MIN_KEY_SZ) || (ECC_MIN_KEY_SZ <= 256)) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define TEST_ECC_KEYGEN_ID
#endif

#ifdef TEST_ECC_KEYGEN_ID
#define ECC_KEYGEN_ID_DEVID 2401

static int ecc_keygen_decline_cb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    (void)devIdArg;
    (void)info;
    (void)ctx;
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
static int ecc_keygen_clear_cb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    (void)devIdArg;
    (void)ctx;

    if ((info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_EC_KEYGEN)) {
        info->pk.eckg.key->devId = INVALID_DEVID;
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}

#ifdef WOLF_CRYPTO_CB_FIND
#ifdef WOLFSSL_SWDEV
    #include <tests/swdev/swdev_loader.h>
#endif
static int ecc_keygen_find_cb(int devIdArg, int algoType)
{
    if ((devIdArg == INVALID_DEVID) && (algoType == WC_ALGO_TYPE_PK))
        return ECC_KEYGEN_ID_DEVID;
    return devIdArg;
}
#endif

#if defined(HAVE_ECC_DHE) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ASYNC_CRYPT)
/* Generates in software on the caller's key, as many device callbacks do. */
static int ecc_keygen_sw_cb(int devIdArg, wc_CryptoInfo* info, void* ctx)
{
    int ret = WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);

    (void)ctx;

    if ((info->algo_type == WC_ALGO_TYPE_PK) &&
            (info->pk.type == WC_PK_TYPE_EC_KEYGEN)) {
        info->pk.eckg.key->devId = INVALID_DEVID;
        ret = wc_ecc_make_key_ex(info->pk.eckg.rng, info->pk.eckg.size,
            info->pk.eckg.key, info->pk.eckg.curveId);
        info->pk.eckg.key->devId = devIdArg;
    }
    return ret;
}
#endif
#endif /* WC_CRYPTOCB_KEYGEN_ID_CHECK */
#endif /* TEST_ECC_KEYGEN_ID */

/*
 * Testing wc_ecc_make_key() on an id or label key whose device declines keygen.
 */
int test_wc_ecc_make_key_id_dev(void)
{
    EXPECT_DECLS;
#if defined(TEST_ECC_KEYGEN_ID) && defined(WC_CRYPTOCB_KEYGEN_ID_CHECK)
    int devId = ECC_KEYGEN_ID_DEVID;
#ifndef WOLF_CRYPTO_CB_ONLY_ECC
    int ret;
#endif
    ecc_key key;
    WC_RNG rng;
    byte id[] = { 0x01, 0x02, 0x03, 0x04 };

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId, ecc_keygen_decline_cb, NULL),
        0);

    ExpectIntEQ(wc_ecc_init_id(&key, id, (int)sizeof(id), NULL, devId), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &key),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_ecc_free(&key);

    ExpectIntEQ(wc_ecc_init_label(&key, "dev-key", NULL, devId), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &key),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_ecc_free(&key);

    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId + 300, ecc_keygen_clear_cb,
        NULL), 0);
    ExpectIntEQ(wc_ecc_init_id(&key, id, (int)sizeof(id), NULL, devId + 300),
        0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &key),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_ecc_free(&key);
    wc_CryptoCb_UnRegisterDevice(devId + 300);

#if !defined(WOLF_CRYPTO_CB_ONLY_ECC)
    /* Without a registered device the key stays in software. */
    ExpectIntEQ(wc_ecc_init_id(&key, id, (int)sizeof(id), NULL, devId + 100),
        0);
    ret = wc_ecc_make_key(&rng, 32, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
    wc_ecc_free(&key);

    ExpectIntEQ(wc_ecc_init_ex(&key, NULL, devId), 0);
    ret = wc_ecc_make_key(&rng, 32, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, 0);
    wc_ecc_free(&key);
#endif

#ifdef WOLF_CRYPTO_CB_FIND
    wc_CryptoCb_SetDeviceFindCb(ecc_keygen_find_cb);
    ExpectIntEQ(wc_ecc_init_id(&key, id, (int)sizeof(id), NULL,
        INVALID_DEVID), 0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &key),
        WC_NO_ERR_TRACE(NO_VALID_DEVID));
    wc_ecc_free(&key);
#ifdef WOLFSSL_SWDEV
    wc_CryptoCb_SetDeviceFindCb(wc_SwDev_FindCb);
#else
    wc_CryptoCb_SetDeviceFindCb(NULL);
#endif
#endif

#if defined(HAVE_ECC_DHE) && !defined(WOLF_CRYPTO_CB_ONLY_ECC) && \
    !defined(WOLFSSL_ASYNC_CRYPT)
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId + 200, ecc_keygen_sw_cb,
        NULL), 0);
    ExpectIntEQ(wc_ecc_init_id(&key, id, (int)sizeof(id), NULL, devId + 200),
        0);
    ExpectIntEQ(wc_ecc_make_key(&rng, 32, &key), 0);
    wc_ecc_free(&key);
    wc_CryptoCb_UnRegisterDevice(devId + 200);
#endif

    wc_CryptoCb_UnRegisterDevice(devId);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#elif defined(TEST_ECC_KEYGEN_ID)
    int devId = ECC_KEYGEN_ID_DEVID;
    int ret;
    ecc_key key;
    WC_RNG rng;
    byte id[] = { 0x01, 0x02, 0x03, 0x04 };
#ifdef WOLF_CRYPTO_CB_ONLY_ECC
    int expRet = WC_NO_ERR_TRACE(NO_VALID_DEVID);
#else
    int expRet = 0;
#endif

    XMEMSET(&key, 0, sizeof(key));
    XMEMSET(&rng, 0, sizeof(rng));
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(devId, ecc_keygen_decline_cb, NULL),
        0);

    ExpectIntEQ(wc_ecc_init_id(&key, id, (int)sizeof(id), NULL, devId), 0);
    ret = wc_ecc_make_key(&rng, 32, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, expRet);
    wc_ecc_free(&key);

    ExpectIntEQ(wc_ecc_init_label(&key, "dev-key", NULL, devId), 0);
    ret = wc_ecc_make_key(&rng, 32, &key);
#if defined(WOLFSSL_ASYNC_CRYPT)
    ret = wc_AsyncWait(ret, &key.asyncDev, WC_ASYNC_FLAG_NONE);
#endif
    ExpectIntEQ(ret, expRet);
    wc_ecc_free(&key);

    wc_CryptoCb_UnRegisterDevice(devId);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
#endif
    return EXPECT_RESULT();
}
/* SubjectPublicKeyInfo with explicit SpecifiedECDomain parameters and
 * brainpoolP256r1's generator as both base point and public key. The prime,
 * A and B windows are patched per case so the point remains on each curve. */
#if defined(HAVE_ECC) && defined(FP_ECC) && defined(ECC_SHAMIR) && \
    defined(WOLFSSL_CUSTOM_CURVES) && defined(HAVE_ECC_BRAINPOOL) && \
    defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_SP_MATH) && !defined(NO_ASN) && \
    !defined(WOLFSSL_VALIDATE_ECC_IMPORT) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)

#define ECC_FP_SPKI_PRIME_OFF   36
#define ECC_FP_SPKI_A_OFF       72
#define ECC_FP_SPKI_B_OFF       106
#define ECC_FP_SPKI_FIELD_SZ    32

static const byte eccFpSpki[] = {
    0x30, 0x82, 0x01, 0x33, 0x30, 0x81, 0xec, 0x06, 0x07, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x02, 0x01, 0x30, 0x81, 0xe0, 0x02, 0x01, 0x01, 0x30, 0x2c,
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x01, 0x01, 0x02, 0x21, 0x00,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x30, 0x44, 0x04, 0x20,
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfc, 0x04, 0x20, 0x5a, 0xc6,
    0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98,
    0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce,
    0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b, 0x04, 0x41, 0x04, 0x8b, 0xd2, 0xae,
    0xb9, 0xcb, 0x7e, 0x57, 0xcb, 0x2c, 0x4b, 0x48, 0x2f, 0xfc, 0x81, 0xb7,
    0xaf, 0xb9, 0xde, 0x27, 0xe1, 0xe3, 0xbd, 0x23, 0xc2, 0x3a, 0x44, 0x53,
    0xbd, 0x9a, 0xce, 0x32, 0x62, 0x54, 0x7e, 0xf8, 0x35, 0xc3, 0xda, 0xc4,
    0xfd, 0x97, 0xf8, 0x46, 0x1a, 0x14, 0x61, 0x1d, 0xc9, 0xc2, 0x77, 0x45,
    0x13, 0x2d, 0xed, 0x8e, 0x54, 0x5c, 0x1d, 0x54, 0xc7, 0x2f, 0x04, 0x69,
    0x97, 0x02, 0x21, 0x00, 0xa9, 0xfb, 0x57, 0xdb, 0xa1, 0xee, 0xa9, 0xbc,
    0x3e, 0x66, 0x0a, 0x90, 0x9d, 0x83, 0x8d, 0x71, 0x8c, 0x39, 0x7a, 0xa3,
    0xb5, 0x61, 0xa6, 0xf7, 0x90, 0x1e, 0x0e, 0x82, 0x97, 0x48, 0x56, 0xa7,
    0x02, 0x01, 0x01, 0x03, 0x42, 0x00, 0x04, 0x8b, 0xd2, 0xae, 0xb9, 0xcb,
    0x7e, 0x57, 0xcb, 0x2c, 0x4b, 0x48, 0x2f, 0xfc, 0x81, 0xb7, 0xaf, 0xb9,
    0xde, 0x27, 0xe1, 0xe3, 0xbd, 0x23, 0xc2, 0x3a, 0x44, 0x53, 0xbd, 0x9a,
    0xce, 0x32, 0x62, 0x54, 0x7e, 0xf8, 0x35, 0xc3, 0xda, 0xc4, 0xfd, 0x97,
    0xf8, 0x46, 0x1a, 0x14, 0x61, 0x1d, 0xc9, 0xc2, 0x77, 0x45, 0x13, 0x2d,
    0xed, 0x8e, 0x54, 0x5c, 0x1d, 0x54, 0xc7, 0x2f, 0x04, 0x69, 0x97
};

/* brainpoolP256r1's own prime and A, for the control case. */
static const byte eccFpBpPrime[] = {
    0xa9, 0xfb, 0x57, 0xdb, 0xa1, 0xee, 0xa9, 0xbc, 0x3e, 0x66, 0x0a, 0x90,
    0x9d, 0x83, 0x8d, 0x72, 0x6e, 0x3b, 0xf6, 0x23, 0xd5, 0x26, 0x20, 0x28,
    0x20, 0x13, 0x48, 0x1d, 0x1f, 0x6e, 0x53, 0x77
};
static const byte eccFpBpA[] = {
    0x7d, 0x5a, 0x09, 0x75, 0xfc, 0x2c, 0x30, 0x57, 0xee, 0xf6, 0x75, 0x30,
    0x41, 0x7a, 0xff, 0xe7, 0xfb, 0x80, 0x55, 0xc1, 0x26, 0xdc, 0x5c, 0x6c,
    0xe9, 0x4a, 0x4b, 0x44, 0xf3, 0x30, 0xb5, 0xd9
};
static const byte eccFpBpB[] = {
    0x26, 0xdc, 0x5c, 0x6c, 0xe9, 0x4a, 0x4b, 0x44, 0xf3, 0x30, 0xb5, 0xd9,
    0xbb, 0xd7, 0x7c, 0xbf, 0x95, 0x84, 0x16, 0x29, 0x5c, 0xf7, 0xe1, 0xce,
    0x6b, 0xcc, 0xdc, 0x18, 0xff, 0x8c, 0x07, 0xb6
};
/* B chosen so brainpoolP256r1's generator is also on the foreign curve. */
static const byte eccFpForeignB[] = {
    0x75, 0xa2, 0xde, 0x07, 0x46, 0xef, 0x71, 0x97, 0x5d, 0x44, 0x49, 0x64,
    0x4c, 0xe5, 0x2a, 0xd3, 0x97, 0xa3, 0xf4, 0x1f, 0xd4, 0xb7, 0x23, 0x26,
    0x88, 0x7d, 0xef, 0xb3, 0x88, 0xe8, 0xaa, 0xc5
};

/* Verify a known-good signature three times, asserting each one succeeds.
 * Three is the minimum that exercises the cached path: the first use of a
 * point only records it, the second builds its table, and only then is the
 * table consumed. */
static void EccFpVerifyThrice(ecc_key* key, const byte* sig, word32 sigSz,
    const byte* hash, word32 hashSz, int* pRet)
{
    int i;
    int res;

    for (i = 0; i < 3; i++) {
        res = 0;
        if (wc_ecc_verify_hash(sig, sigSz, hash, hashSz, &res, key) != 0) {
            *pRet = -1;
            return;
        }
        if (res != 1) {
            *pRet = i;
            return;
        }
    }
    *pRet = 3;
}
#endif

int test_wc_ecc_fp_cache_curve_binding(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && defined(FP_ECC) && defined(ECC_SHAMIR) && \
    defined(WOLFSSL_CUSTOM_CURVES) && defined(HAVE_ECC_BRAINPOOL) && \
    defined(HAVE_ECC_SIGN) && defined(HAVE_ECC_VERIFY) && \
    defined(HAVE_ECC_KEY_IMPORT) && !defined(WC_NO_RNG) && \
    !defined(WOLFSSL_SP_MATH) && !defined(NO_ASN) && \
    !defined(WOLFSSL_VALIDATE_ECC_IMPORT) && !defined(WOLFSSL_ASYNC_CRYPT) && \
    !defined(WOLF_CRYPTO_CB_ONLY_ECC) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
    WC_RNG rng;
    ecc_key victim;
    ecc_key att;
    byte    hash[32];
    byte    sig[ECC_MAX_SIG_SIZE];
    byte    der[sizeof(eccFpSpki)];
    word32  sigSz = (word32)sizeof(sig);
    word32  idx;
    int     res;
    int     good;

    XMEMSET(&rng, 0, sizeof(rng));
    XMEMSET(&victim, 0, sizeof(victim));
    XMEMSET(hash, 0x42, sizeof(hash));

    /* A brainpoolP256r1 key and one valid signature from it. Brainpool is
     * computed by the generic code rather than by SP, so it uses the cache. */
    ExpectIntEQ(wc_InitRng(&rng), 0);
    ExpectIntEQ(wc_ecc_init(&victim), 0);
    ExpectIntEQ(wc_ecc_make_key_ex(&rng, 32, &victim, ECC_BRAINPOOLP256R1), 0);
    ExpectIntEQ(wc_ecc_sign_hash(hash, (word32)sizeof(hash), sig, &sigSz, &rng,
        &victim), 0);

    /* Control: the same key, declaring brainpoolP256r1's own curve. */
    if (EXPECT_SUCCESS()) {
        XMEMSET(&att, 0, sizeof(att));
        XMEMCPY(der, eccFpSpki, sizeof(der));
        XMEMCPY(der + ECC_FP_SPKI_PRIME_OFF, eccFpBpPrime,
            ECC_FP_SPKI_FIELD_SZ);
        XMEMCPY(der + ECC_FP_SPKI_A_OFF, eccFpBpA, ECC_FP_SPKI_FIELD_SZ);
        XMEMCPY(der + ECC_FP_SPKI_B_OFF, eccFpBpB, ECC_FP_SPKI_FIELD_SZ);

        wc_ecc_fp_free();
        idx = 0;
        ExpectIntEQ(wc_ecc_init(&att), 0);
        ExpectIntEQ(wc_EccPublicKeyDecode(der, &idx, &att, (word32)sizeof(der)),
            0);
        res = 1;
        ExpectIntEQ(wc_ecc_verify_hash(sig, sigSz, hash, (word32)sizeof(hash),
            &res, &att), 0);
        ExpectIntEQ(res, 0);
        wc_ecc_free(&att);

        good = -2;
        if (EXPECT_SUCCESS()) {
            EccFpVerifyThrice(&victim, sig, sigSz, hash, (word32)sizeof(hash),
                &good);
        }
        ExpectIntEQ(good, 3);
    }

    /* A key declaring a foreign prime and A over the same generator must not
     * change the result of any later operation on the real curve. */
    if (EXPECT_SUCCESS()) {
        XMEMSET(&att, 0, sizeof(att));
        XMEMCPY(der, eccFpSpki, sizeof(der));
        XMEMCPY(der + ECC_FP_SPKI_B_OFF, eccFpForeignB,
            ECC_FP_SPKI_FIELD_SZ);

        wc_ecc_fp_free();
        idx = 0;
        ExpectIntEQ(wc_ecc_init(&att), 0);
        ExpectIntEQ(wc_EccPublicKeyDecode(der, &idx, &att, (word32)sizeof(der)),
            0);
        res = 1;
        ExpectIntEQ(wc_ecc_verify_hash(sig, sigSz, hash, (word32)sizeof(hash),
            &res, &att), 0);
        ExpectIntEQ(res, 0);
        wc_ecc_free(&att);

        good = -2;
        if (EXPECT_SUCCESS()) {
            EccFpVerifyThrice(&victim, sig, sigSz, hash, (word32)sizeof(hash),
                &good);
        }
        ExpectIntEQ(good, 3);
    }

    wc_ecc_free(&victim);
    DoExpectIntEQ(wc_FreeRng(&rng), 0);
    wc_ecc_fp_free();
#endif
    return EXPECT_RESULT();
} /* END test_wc_ecc_fp_cache_curve_binding */
