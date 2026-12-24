/* psoc6_crypto.c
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

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

#include <wolfssl/wolfcrypt/settings.h>
#ifdef NO_INLINE
#include <wolfssl/wolfcrypt/misc.h>
#else
#define WOLFSSL_MISC_INCLUDED
#include <wolfcrypt/src/misc.c>
#endif

#if defined(WOLFSSL_PSOC6_CRYPTO)

#include <stdint.h>
#include <string.h>

#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/logging.h>
#include <wolfssl/wolfcrypt/port/cypress/psoc6_crypto.h>
#include <wolfssl/wolfcrypt/random.h>

#include "cy_crypto_common.h"
#include "cy_crypto_core_hw_v2.h"
#include "cy_crypto_core_mem.h"
#if defined(PSOC6_CRYPTO_TRNG)
#include "cy_crypto_core_trng.h"
#endif

/* The engine's FIFOs reach memory over the system bus, so a code-bus alias
 * (such as XIP flash on PSOC Edge) is translated the way the PDL translates
 * its own buffers. This is the identity on PSoC6. */
#if defined(CY_REMAP_ADDRESS_FOR_CRYPTO)
    #define PSOC6_CRYPTO_REMAP(p) \
        ((const uint8_t*)CY_REMAP_ADDRESS_FOR_CRYPTO(p))
#else
    #define PSOC6_CRYPTO_REMAP(p) ((const uint8_t*)(p))
#endif

/* With a data cache (CY_CRYPTO_DCACHE_ENABLED in the PDL), the FIFOs neither
 * see CPU writes still in the cache nor update it: clean a buffer before the
 * engine reads it and invalidate it before the CPU reads what the engine
 * wrote. Done on the CPU address, the way the PDL wrappers do it. */
#if defined(CY_CRYPTO_DCACHE_ENABLED) && (CY_CRYPTO_DCACHE_ENABLED == 1)
    #define PSOC6_CRYPTO_CLEAN(p, sz) CY_CRYPTO_CLEAN_DCACHE((p), (sz))
    #define PSOC6_CRYPTO_INVALIDATE(p, sz) \
        CY_CRYPTO_INVALIDATE_DCACHE((p), (sz))
#else
    #define PSOC6_CRYPTO_CLEAN(p, sz) \
        do { (void)(p); (void)(sz); } while (0)
    #define PSOC6_CRYPTO_INVALIDATE(p, sz) \
        do { (void)(p); (void)(sz); } while (0)
#endif

#ifdef HAVE_ECC
#include <wolfssl/wolfcrypt/ecc.h>
#endif /* HAVE_ECC */

#ifndef NO_AES
#include <wolfssl/wolfcrypt/aes.h>

#include "cy_crypto_common.h"
#include "cy_crypto_core_aes.h"
#include "cy_crypto_core_aes_v2.h"
#endif /* NO_AES */

#ifndef NO_SHA256
#include "wolfssl/wolfcrypt/sha256.h"
#endif

#ifdef WOLFSSL_SHA3
#include "wolfssl/wolfcrypt/sha3.h"
#endif

#if defined(WOLFSSL_SHA512) || defined(WOLFSSL_SHA384)
#include "wolfssl/wolfcrypt/sha512.h"
#endif

#if defined(PSOC6_HASH_SHA3)

/* Number of bits in a byte */
#define BITS_IN_BYTE 8U

/* Number of bytes of SHA3 to store in 1st partition of register buffer
 * (reg_buff[1023:0]) */
#define PSOC6_CRYPTO_SHA3_RB_LOWER 128U

/* Number of bytes of SHA3 to store in 2nd partition of register buffer
 * (reg_buff[2047:1024]) */
#define PSOC6_CRYPTO_SHA3_RB_UPPER 72U

#endif /* PSOC6_HASH_SHA3 */

static CRYPTO_Type* crypto_base = PSOC6_CRYPTO_BASE;

/* Hook for device specific initialization */
int psoc6_crypto_port_init(void)
{
    Cy_Crypto_Core_Enable(crypto_base);
    return 0;
}

#if defined(PSOC6_CRYPTO_TRNG)

/* Each output bit combines 16 samples of the oscillators. With the PDL default
 * of one sample per bit, neighbouring bits are measurably correlated on some
 * parts. */
#define PSOC6_TRNG_REDUCED_DIV   15U
/* SP 800-90B health test limits for at least 0.5 bits of entropy per bit and a
 * false alarm rate of 2^-30. The PDL leaves both tests off. */
#define PSOC6_TRNG_RC_CUTOFF     61U
#define PSOC6_TRNG_AP_CUTOFF     810U
#define PSOC6_TRNG_AP_WINDOW     1024U
#define PSOC6_TRNG_STARTUP_WORDS (PSOC6_TRNG_AP_WINDOW / 32U)
#define PSOC6_TRNG_INIT_TRIES    100000U

static int psoc6_trng_read(uint32_t* val)
{
    cy_en_crypto_status_t res;

    res = Cy_Crypto_Core_Trng_Start(crypto_base, 32U);
    if (res == CY_CRYPTO_SUCCESS) {
        res = Cy_Crypto_Core_Trng_ReadData(crypto_base, val);
    }
    return (res == CY_CRYPTO_SUCCESS) ? 0 : RNG_FAILURE_E;
}

/* Generate a seed with the TRNG.
 *
 * output    Buffer to hold the seed.
 * sz        Number of bytes to generate.
 * returns   0 on success, BAD_FUNC_ARG, or RNG_FAILURE_E when the TRNG or one
 *           of its health tests fails.
 */
int wc_Psoc6_GenerateSeed(byte* output, word32 sz)
{
    cy_stc_crypto_trng_config_t cfg = cy_trngDefaultConfig;
    uint32_t val = 0;
    word32 i;
    word32 n;
    int ret;

    if (output == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }

    if (!Cy_Crypto_Core_IsEnabled(crypto_base)) {
        Cy_Crypto_Core_Enable(crypto_base);
    }

    cfg.reducedClockDiv = PSOC6_TRNG_REDUCED_DIV;
    cfg.monCutoffCount8 = PSOC6_TRNG_RC_CUTOFF;
    cfg.monCutoffCount16 = PSOC6_TRNG_AP_CUTOFF;
    cfg.monWindowSize = PSOC6_TRNG_AP_WINDOW - 1U;
    /* Test the bits before the von Neumann corrector. If the oscillators stop
     * toggling, the corrector emits nothing and only a health test failure
     * ends the wait for data. */
    cfg.monBitStreamSelect = CY_CRYPTO_TRMON_BS_RED;
    Cy_Crypto_Core_Trng_Init(crypto_base, &cfg);
    Cy_Crypto_Core_Trng_MonEnableRcTest(crypto_base);
    Cy_Crypto_Core_Trng_MonEnableApTest(crypto_base);

    /* Wait out the oscillators' start-up delay */
    for (i = 0; !Cy_Crypto_Core_Trng_IsInitialized(crypto_base); i++) {
        if (i >= PSOC6_TRNG_INIT_TRIES) {
            ret = RNG_FAILURE_E;
            break;
        }
    }

    /* Test one full window before using any output */
    for (i = 0; (i < PSOC6_TRNG_STARTUP_WORDS) && (ret == 0); i++) {
        ret = psoc6_trng_read(&val);
    }

    for (i = 0; (i < sz) && (ret == 0); i += n) {
        ret = psoc6_trng_read(&val);
        n = min(sz - i, (word32)sizeof(val));
        if (ret == 0) {
            XMEMCPY(output + i, &val, n);
        }
    }

    Cy_Crypto_Core_Trng_DeInit(crypto_base);
    ForceZero(&val, sizeof(val));
    if (ret != 0) {
        ForceZero(output, sz);
    }

    wolfSSL_CryptHwMutexUnLock();
    return ret;
}
#endif /* PSOC6_CRYPTO_TRNG */

/* Initialize the PSoC6 hardware crypto engine for SHA-1, SHA-2, or SHA-512
 * operation.
 *
 * sha       Pointer to hash context structure (wc_Sha, wc_Sha224, wc_Sha256,
 * wc_Sha384, wc_Sha512). hash_mode Hash mode selector (WC_PSOC6_SHA1,
 * WC_PSOC6_SHA224, WC_PSOC6_SHA256, etc.). init_hash If 1, initializes the hash
 * state; if 0, does not initialize. returns   0 on success, BAD_FUNC_ARG or
 * hardware error code on failure.
 */
int wc_Psoc6_Sha1_Sha2_Init(void* sha, wc_psoc6_hash_sha1_sha2_t hash_mode,
                            int init_hash)
{
    cy_en_crypto_status_t res;
    if (sha == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Enable CRYPTO block if not enabled */
    if (!Cy_Crypto_Core_IsEnabled(crypto_base)) {
        Cy_Crypto_Core_Enable(crypto_base);
    }

    switch (hash_mode) {
#if !defined(NO_SHA) && defined(PSOC6_HASH_SHA1)
        case WC_PSOC6_SHA1:
            /* Initialize the PSoC6 hash state and configure the SHA mode */
            res = Cy_Crypto_Core_Sha_Init(
                crypto_base, &((wc_Sha*)sha)->hash_state, CY_CRYPTO_MODE_SHA1,
                &((wc_Sha*)sha)->sha_buffers);
            /* Initialize the hash state to the SHA1 initial values if requested
             * (init_hash set to 1) */
            if ((res == CY_CRYPTO_SUCCESS) && (init_hash == 1))
                res = Cy_Crypto_Core_Sha_Start(crypto_base,
                                               &((wc_Sha*)sha)->hash_state);
            break;
#endif
#if defined(PSOC6_HASH_SHA2)

#if !defined(NO_SHA256)
#if defined(WOLFSSL_SHA224)
        case WC_PSOC6_SHA224:
            res = Cy_Crypto_Core_Sha_Init(
                crypto_base, &((wc_Sha224*)sha)->hash_state,
                CY_CRYPTO_MODE_SHA224, &((wc_Sha224*)sha)->sha_buffers);
            if ((res == CY_CRYPTO_SUCCESS) && (init_hash == 1))
                res = Cy_Crypto_Core_Sha_Start(crypto_base,
                                               &((wc_Sha224*)sha)->hash_state);
            break;
#endif /* WOLFSSL_SHA224 */
        case WC_PSOC6_SHA256:
            res = Cy_Crypto_Core_Sha_Init(
                crypto_base, &((wc_Sha256*)sha)->hash_state,
                CY_CRYPTO_MODE_SHA256, &((wc_Sha256*)sha)->sha_buffers);
            if ((res == CY_CRYPTO_SUCCESS) && (init_hash == 1))
                res = Cy_Crypto_Core_Sha_Start(crypto_base,
                                               &((wc_Sha256*)sha)->hash_state);
            break;
#endif /* !NO_SHA256 */

#if defined(WOLFSSL_SHA384)
        case WC_PSOC6_SHA384:
            res = Cy_Crypto_Core_Sha_Init(
                crypto_base, &((wc_Sha384*)sha)->hash_state,
                CY_CRYPTO_MODE_SHA384, &((wc_Sha384*)sha)->sha_buffers);
            if ((res == CY_CRYPTO_SUCCESS) && (init_hash == 1))
                res = Cy_Crypto_Core_Sha_Start(crypto_base,
                                               &((wc_Sha384*)sha)->hash_state);
            break;
#endif /* WOLFSSL_SHA384 */

#if defined(WOLFSSL_SHA512)
        case WC_PSOC6_SHA512:
            res = Cy_Crypto_Core_Sha_Init(
                crypto_base, &((wc_Sha512*)sha)->hash_state,
                CY_CRYPTO_MODE_SHA512, &((wc_Sha512*)sha)->sha_buffers);
            if ((res == CY_CRYPTO_SUCCESS) && (init_hash == 1))
                res = Cy_Crypto_Core_Sha_Start(crypto_base,
                                               &((wc_Sha512*)sha)->hash_state);
            break;
#if !defined(WOLFSSL_NOSHA512_224)

        case WC_PSOC6_SHA512_224:
            res = Cy_Crypto_Core_Sha_Init(
                crypto_base, &((wc_Sha512*)sha)->hash_state,
                CY_CRYPTO_MODE_SHA512_224, &((wc_Sha512*)sha)->sha_buffers);
            if ((res == CY_CRYPTO_SUCCESS) && (init_hash == 1))
                res = Cy_Crypto_Core_Sha_Start(crypto_base,
                                               &((wc_Sha512*)sha)->hash_state);
            break;
#endif /* !WOLFSSL_NOSHA512_224 */

#if !defined(WOLFSSL_NOSHA512_256)
        case WC_PSOC6_SHA512_256:
            res = Cy_Crypto_Core_Sha_Init(
                crypto_base, &((wc_Sha512*)sha)->hash_state,
                CY_CRYPTO_MODE_SHA512_256, &((wc_Sha512*)sha)->sha_buffers);
            if ((res == CY_CRYPTO_SUCCESS) && (init_hash == 1))
                res = Cy_Crypto_Core_Sha_Start(crypto_base,
                                               &((wc_Sha512*)sha)->hash_state);
            break;
#endif /* !WOLFSSL_NOSHA512_256 */

#endif /* WOLFSSL_SHA512 */

#endif /* PSOC6_HASH_SHA2 */
        default:
            return BAD_FUNC_ARG;
    }

    return res;
}

/* Free resources and clear the register buffer for the PSoC6 hardware crypto
 * engine.
 *
 * No parameters.
 * returns   0 on success, error code if mutex lock fails.
 */
int wc_Psoc6_Sha_Free(void)
{
    int ret;

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Clear the register buffer */
        Cy_Crypto_Core_V2_RBClear(crypto_base);

        /* Wait until the instruction is complete */
        Cy_Crypto_Core_V2_Sync(crypto_base);

        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

/* SHA */
#if !defined(NO_SHA) && defined(PSOC6_HASH_SHA1)

int wc_InitSha_ex(wc_Sha* sha, void* heap, int devid)
{
    int ret;
    if (sha == NULL)
        return BAD_FUNC_ARG;

    (void)heap;
    XMEMSET(sha, 0, sizeof(wc_Sha));
    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Initialize the PSoC6 hash buffers for SHA1 */
        ret = wc_Psoc6_Sha1_Sha2_Init(sha, WC_PSOC6_SHA1, 1);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }
    return ret;
}

int wc_ShaUpdate(wc_Sha* sha, const byte* in, word32 sz)
{
    int ret;
    if (sha == NULL || (in == NULL && sz > 0)) {
        return BAD_FUNC_ARG;
    }

    if (in == NULL && sz == 0) {
        /* valid, but do nothing */
        return 0;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Perform the SHA calculation input data */
        ret = Cy_Crypto_Core_Sha_Update(crypto_base, &sha->hash_state, in, sz);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }
    return ret;
}

int wc_ShaFinal(wc_Sha* sha, byte* hash)
{
    int ret;

    if (sha == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Complete the SHA calculation */
        ret =
            (int)Cy_Crypto_Core_Sha_Finish(crypto_base, &sha->hash_state, hash);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    if (ret != 0)
        return ret;

    /* Reset state */
    return wc_InitSha(sha);
}

#endif /* !NO_SHA && PSOC6_HASH_SHA1 */

/* SHA2 */
#if defined(PSOC6_HASH_SHA2)

/* Sha-256 */
#if !defined(NO_SHA256)

int wc_InitSha256_ex(wc_Sha256* sha, void* heap, int devid)
{
    int ret;
    if (sha == NULL)
        return BAD_FUNC_ARG;

    (void)heap;
    (void)devid;
    XMEMSET(sha, 0, sizeof(wc_Sha256));
    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Initialize the PSoC6 hash buffers for SHA256 */
        ret = wc_Psoc6_Sha1_Sha2_Init(sha, WC_PSOC6_SHA256, 1);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }
    return ret;
}

int wc_Sha256Update(wc_Sha256* sha, const byte* in, word32 sz)
{
    int ret;
    if (sha == NULL || (in == NULL && sz > 0)) {
        return BAD_FUNC_ARG;
    }

    if (in == NULL && sz == 0) {
        /* valid, but do nothing */
        return 0;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Perform the SHA calculation input data */
        ret = Cy_Crypto_Core_Sha_Update(crypto_base, &sha->hash_state, in, sz);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

int wc_Sha256Final(wc_Sha256* sha, byte* hash)
{
    int ret;
    if (sha == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Complete the SHA calculation */
        ret =
            (int)Cy_Crypto_Core_Sha_Finish(crypto_base, &sha->hash_state, hash);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    if (ret != 0)
        return ret;

    /* Reset state */
    return wc_InitSha256(sha);
}

/* Sha-224 */
#if defined(WOLFSSL_SHA224)

int wc_InitSha224_ex(wc_Sha224* sha, void* heap, int devid)
{
    int ret;
    if (sha == NULL)
        return BAD_FUNC_ARG;

    (void)heap;
    (void)devid;
    XMEMSET(sha, 0, sizeof(wc_Sha224));
    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Initialize the PSoC6 hash buffers for SHA224 */
        ret = wc_Psoc6_Sha1_Sha2_Init(sha, WC_PSOC6_SHA224, 1);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }
    return ret;
}

int wc_Sha224Update(wc_Sha224* sha, const byte* in, word32 sz)
{
    int ret;
    if (sha == NULL || (in == NULL && sz > 0)) {
        return BAD_FUNC_ARG;
    }

    if (in == NULL && sz == 0) {
        /* valid, but do nothing */
        return 0;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Perform the SHA calculation input data */
        ret = Cy_Crypto_Core_Sha_Update(crypto_base, &sha->hash_state, in, sz);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

int wc_Sha224Final(wc_Sha224* sha, byte* hash)
{
    int ret;
    if (sha == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Complete the SHA calculation */
        ret =
            (int)Cy_Crypto_Core_Sha_Finish(crypto_base, &sha->hash_state, hash);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    if (ret != 0)
        return ret;

    /* Reset state */
    return wc_InitSha224(sha);
}

#endif /* WOLFSSL_SHA224 */
#endif /* !NO_SHA256 */

/* SHA-384 */
#if defined(WOLFSSL_SHA384)

int wc_InitSha384_ex(wc_Sha384* sha, void* heap, int devid)
{
    int ret;
    if (sha == NULL)
        return BAD_FUNC_ARG;

    (void)heap;
    (void)devid;
    XMEMSET(sha, 0, sizeof(wc_Sha384));
    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Initialize the PSoC6 hash buffers for SHA384 */
        ret = wc_Psoc6_Sha1_Sha2_Init(sha, WC_PSOC6_SHA384, 1);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }
    return ret;
}

int wc_Sha384Update(wc_Sha384* sha, const byte* in, word32 sz)
{
    int ret;
    if (sha == NULL || (in == NULL && sz > 0)) {
        return BAD_FUNC_ARG;
    }

    if (in == NULL && sz == 0) {
        /* valid, but do nothing */
        return 0;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Perform the SHA calculation input data */
        ret = Cy_Crypto_Core_Sha_Update(crypto_base, &sha->hash_state, in, sz);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }
    return ret;
}

int wc_Sha384Final(wc_Sha384* sha, byte* hash)
{
    int ret;

    if (sha == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Complete the SHA calculation */
        ret =
            (int)Cy_Crypto_Core_Sha_Finish(crypto_base, &sha->hash_state, hash);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    if (ret != 0)
        return ret;

    /* Reset state */
    return wc_InitSha384(sha);
}

#endif /* WOLFSSL_SHA384 */

/* Sha-512 */
#if defined(WOLFSSL_SHA512)

int wc_InitSha512_ex(wc_Sha512* sha, void* heap, int devid)
{
    int ret;
    (void)heap;
    (void)devid;
    if (sha == NULL) {
        return BAD_FUNC_ARG;
    }
    XMEMSET(sha, 0, sizeof(wc_Sha512));
    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Initialize the PSoC6 hash buffers for SHA512 */
        ret = wc_Psoc6_Sha1_Sha2_Init(sha, WC_PSOC6_SHA512, 1);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }
#if defined(WOLFSSL_SHA512_HASHTYPE)
    if (ret == 0) {
        sha->hashType = WC_HASH_TYPE_SHA512;
    }
#endif
    return ret;
}

int wc_Sha512Update(wc_Sha512* sha, const byte* in, word32 sz)
{
    int ret;
    if (sha == NULL || (in == NULL && sz > 0)) {
        return BAD_FUNC_ARG;
    }

    if (in == NULL && sz == 0) {
        /* valid, but do nothing */
        return 0;
    }

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Perform the SHA calculation input data */
        ret = Cy_Crypto_Core_Sha_Update(crypto_base, &sha->hash_state, in, sz);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }
    return ret;
}

int wc_Sha512Final(wc_Sha512* sha, byte* hash)
{
    int ret;
    if (sha == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Complete the SHA calculation */
        ret =
            (int)Cy_Crypto_Core_Sha_Finish(crypto_base, &sha->hash_state, hash);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    if (ret != 0)
        return ret;

    /* Reset state */
    return wc_InitSha512(sha);
}

/* SHA-512_224 */

#ifndef WOLFSSL_NOSHA512_224

int wc_InitSha512_224_ex(wc_Sha512* sha, void* heap, int devid)
{
    int ret;
    if (sha == NULL)
        return BAD_FUNC_ARG;

    (void)heap;
    (void)devid;
    XMEMSET(sha, 0, sizeof(wc_Sha512));
    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Initialize the PSoC6 hash buffers for SHA512_224 */
        ret = wc_Psoc6_Sha1_Sha2_Init(sha, WC_PSOC6_SHA512_224, 1);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }
#if defined(WOLFSSL_SHA512_HASHTYPE)
    if (ret == 0) {
        sha->hashType = WC_HASH_TYPE_SHA512_224;
    }
#endif
    return ret;
}

int wc_Sha512_224Update(wc_Sha512* sha, const byte* in, word32 sz)
{
    return wc_Sha512Update(sha, in, sz);
}

int wc_Sha512_224Final(wc_Sha512* sha, byte* hash)
{
    int ret;

    if (sha == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Complete the SHA calculation */
        ret =
            (int)Cy_Crypto_Core_Sha_Finish(crypto_base, &sha->hash_state, hash);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }

    if (ret != 0)
        return ret;

    /* Reset state */
    return wc_InitSha512_224(sha);
}

#endif /* !WOLFSSL_NOSHA512_224 */

/* SHA-512_256 */

#ifndef WOLFSSL_NOSHA512_256

int wc_InitSha512_256_ex(wc_Sha512* sha, void* heap, int devid)
{
    int ret;
    if (sha == NULL)
        return BAD_FUNC_ARG;

    (void)heap;
    (void)devid;
    XMEMSET(sha, 0, sizeof(wc_Sha512));
    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Initialize the PSoC6 hash buffers for SHA512_256 */
        ret = wc_Psoc6_Sha1_Sha2_Init(sha, WC_PSOC6_SHA512_256, 1);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }
#if defined(WOLFSSL_SHA512_HASHTYPE)
    if (ret == 0) {
        sha->hashType = WC_HASH_TYPE_SHA512_256;
    }
#endif
    return ret;
}

int wc_Sha512_256Update(wc_Sha512* sha, const byte* in, word32 sz)
{
    return wc_Sha512Update(sha, in, sz);
}

int wc_Sha512_256Final(wc_Sha512* sha, byte* hash)
{
    int ret;

    if (sha == NULL || hash == NULL)
        return BAD_FUNC_ARG;

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        /* Complete the SHA calculation */
        ret =
            (int)Cy_Crypto_Core_Sha_Finish(crypto_base, &sha->hash_state, hash);
        /* Release the lock */
        wolfSSL_CryptHwMutexUnLock();
    }
    if (ret != 0)
        return ret;

    /* Reset state */
    return wc_InitSha512_256(sha);
}

#endif /* !WOLFSSL_NOSHA512_256 */
#endif /* WOLFSSL_SHA512 */
#endif /* PSOC6_HASH_SHA2 */

/* SHA3 */
#if defined(WOLFSSL_SHA3) && defined(PSOC6_HASH_SHA3)

/* Initialize the state for a SHA-3 hash operation using the PSoC6 hardware
 * crypto engine.
 *
 * sha3   wc_Sha3 object holding state.
 * returns 0 on success.
 */
int wc_Psoc6_Sha3_Init(void* sha3)
{
    wc_Sha3* sha3_ctx = (wc_Sha3*)sha3;

    /* Enable CRYPTO block if not enabled */
    if (!Cy_Crypto_Core_IsEnabled(crypto_base)) {
        Cy_Crypto_Core_Enable(crypto_base);
    }

    /* Clear the data in sha3 structure */
    Cy_Crypto_Core_MemSet(crypto_base, sha3, 0, sizeof(wc_Sha3));

    /* Initialise the hash pointer in hash_state structure */
    sha3_ctx->hash_state.hash =
        (uint8_t*)((cy_stc_crypto_v2_sha3_buffers_t*)&sha3_ctx->sha_buffers)
            ->hash;

    /* Set the SHA mode to SHA3 */
    sha3_ctx->hash_state.modeHw = (uint32_t)CY_CRYPTO_V2_SHA3_OPC;

    /* Initialize the hashsize to 0 */
    sha3_ctx->hash_state.hashSize = 0;

    /* Set the init_done flag to false. It will be updated in */
    /* Sha3Update once the mode and blockSize are updated */
    sha3_ctx->init_done = false;

    return 0;
}

/* Update the SHA-3 hash state with input data using the PSoC6 hardware crypto
 * engine.
 *
 * sha3   wc_Sha3 object holding state.
 * data   Input data buffer.
 * len    Length of input data.
 * p      SHA-3 parameter (block size/count).
 * returns 0 on success, BAD_FUNC_ARG or hardware error code on failure.
 */
int wc_Psoc6_Sha3_Update(void* sha3, const byte* data, word32 len, byte p)
{
    wc_Sha3* sha3_ctx = (wc_Sha3*)sha3;
    word32 idx;
    word32 part;
    int ret;

    /* If the initialization is not done, set it up */
    if (!sha3_ctx->init_done) {
        /* Set the SHA mode, blockSize and digestSize (for applicable ones) */
        switch (p) {
            case WC_SHA3_128_COUNT:
                /* For SHAKE-128 Cy_Crypto_Core_Sha_Update requires mode to be
                 * valid (SHA3_224 fits) */
                sha3_ctx->hash_state.mode = CY_CRYPTO_MODE_SHA3_224;
                sha3_ctx->hash_state.blockSize =
                    WC_SHA3_128_COUNT * BITS_IN_BYTE;
                break;
            case WC_SHA3_224_COUNT:
                sha3_ctx->hash_state.mode       = CY_CRYPTO_MODE_SHA3_224;
                sha3_ctx->hash_state.blockSize  = CY_CRYPTO_SHA3_224_BLOCK_SIZE;
                sha3_ctx->hash_state.digestSize = CY_CRYPTO_SHA224_DIGEST_SIZE;
                break;
            case WC_SHA3_256_COUNT:
                sha3_ctx->hash_state.mode       = CY_CRYPTO_MODE_SHA3_256;
                sha3_ctx->hash_state.blockSize  = CY_CRYPTO_SHA3_256_BLOCK_SIZE;
                sha3_ctx->hash_state.digestSize = CY_CRYPTO_SHA256_DIGEST_SIZE;
                break;
            case WC_SHA3_384_COUNT:
                sha3_ctx->hash_state.mode       = CY_CRYPTO_MODE_SHA3_384;
                sha3_ctx->hash_state.blockSize  = CY_CRYPTO_SHA3_384_BLOCK_SIZE;
                sha3_ctx->hash_state.digestSize = CY_CRYPTO_SHA384_DIGEST_SIZE;
                break;
            case WC_SHA3_512_COUNT:
                sha3_ctx->hash_state.mode       = CY_CRYPTO_MODE_SHA3_512;
                sha3_ctx->hash_state.blockSize  = CY_CRYPTO_SHA3_512_BLOCK_SIZE;
                sha3_ctx->hash_state.digestSize = CY_CRYPTO_SHA512_DIGEST_SIZE;
                break;
            default:
                return BAD_FUNC_ARG;
        }

        /* Update the init_done flag */
        sha3_ctx->init_done = true;
    }

    /* The PDL XORs the wrong length when an update starts part way into the
     * lower register buffer partition and ends in the upper one without filling
     * the block. Split the data at the partition boundary to avoid that. */
    idx = sha3_ctx->hash_state.blockIdx;
    if (idx > 0 && idx < PSOC6_CRYPTO_SHA3_RB_LOWER) {
        part = PSOC6_CRYPTO_SHA3_RB_LOWER - idx;
        if (len > part && len < sha3_ctx->hash_state.blockSize - idx) {
            ret = (int)Cy_Crypto_Core_Sha_Update(crypto_base,
                                                 &sha3_ctx->hash_state, data,
                                                 part);
            if (ret != 0)
                return ret;
            data += part;
            len  -= part;
        }
    }

    /* Perform the SHA calculation input data */
    return Cy_Crypto_Core_Sha_Update(crypto_base, &sha3_ctx->hash_state, data,
                                     len);
}

/* Finalize the SHA-3 hash operation and produce the digest using the PSoC6
 * hardware crypto engine.
 *
 * sha3    wc_Sha3 object holding state.
 * padChar Padding character for SHA-3.
 * hash    Output buffer for hash result.
 * p       SHA-3 parameter (block size/count).
 * l       Output length.
 * returns 0 on success, BAD_FUNC_ARG or hardware error code on failure.
 */
int wc_Psoc6_Sha3_Final(void* sha3, byte padChar, byte* hash, byte p, word32 l)
{
    word32 rate = p * BITS_IN_BYTE;
    word32 offset;
    wc_Sha3* sha3_ctx = (wc_Sha3*)sha3;

    /* For KECCCAK256 specific padding */
#ifdef WOLFSSL_HASH_FLAGS
    if ((p == WC_SHA3_256_COUNT) && (sha3_ctx->flags & WC_HASH_SHA3_KECCAK256))
        padChar = 0x01;
#endif

    /* The engine wrote the state; pad it on the CPU, then hand it back. */
    PSOC6_CRYPTO_INVALIDATE(sha3_ctx->hash_state.hash,
                            CY_CRYPTO_SHA3_STATE_SIZE);
    sha3_ctx->hash_state.hash[sha3_ctx->hash_state.blockIdx] ^= padChar;
    sha3_ctx->hash_state.hash[rate - 1] ^= 0x80;
    PSOC6_CRYPTO_CLEAN(sha3_ctx->hash_state.hash, CY_CRYPTO_SHA3_STATE_SIZE);
    PSOC6_CRYPTO_CLEAN(hash, l);

    /* Clear the register buffer */
    Cy_Crypto_Core_V2_RBClear(crypto_base);

    /* Wait until the instruction is complete */
    Cy_Crypto_Core_V2_Sync(crypto_base);

    /* Start streaming data in sha3_ctx->sha_buffers.hash into LOAD_FIFO0 */
    Cy_Crypto_Core_V2_FFStart(crypto_base, CY_CRYPTO_V2_RB_FF_LOAD0,
                              PSOC6_CRYPTO_REMAP(sha3_ctx->sha_buffers.hash),
                              CY_CRYPTO_SHA3_STATE_SIZE);

    /* XOR data present in lower register buffer partition with data streamed
     * from LOAD0_FIF0 */
    Cy_Crypto_Core_V2_RBXor(crypto_base, 0U, PSOC6_CRYPTO_SHA3_RB_LOWER);

    /* Swap the data present in the two register buffer partitions
     * (swap(reg_buff[1023:0], reg_buff[2047:1024])) */
    Cy_Crypto_Core_V2_RBSwap(crypto_base);

    /* XOR data present in upper register buffer partition with data streamed
     * from LOAD0_FIF0 */
    Cy_Crypto_Core_V2_RBXor(crypto_base, 0U, PSOC6_CRYPTO_SHA3_RB_UPPER);

    /* Swap the data present in the two register buffer partitions. The recently
     * XOR'ed data will be now present in 2nd partition */
    Cy_Crypto_Core_V2_RBSwap(crypto_base);

    /* Wait until the instruction is complete */
    Cy_Crypto_Core_V2_Sync(crypto_base);

    /* Process full blocks and write output to hash buffer */
    for (offset = 0; l - offset >= rate; offset += rate) {
        /* Perform SHA3 on current state. */
        Cy_Crypto_Core_V2_Run(crypto_base, sha3_ctx->hash_state.modeHw);

        /* Wait until the instruction is complete */
        Cy_Crypto_Core_V2_Sync(crypto_base);

        /* If the rate is more than 128, then we have to copy the data in 2nd
         * partition of register buffer as well */
        if (rate > PSOC6_CRYPTO_SHA3_RB_LOWER) {
            /* Start streaming data in 1st partition of register buffer into
             * hash buffer */
            Cy_Crypto_Core_V2_FFStart(crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                                      PSOC6_CRYPTO_REMAP(hash + offset),
                                      PSOC6_CRYPTO_SHA3_RB_LOWER);

            /* Copy the data in register buffer lower partition into hash buffer
             */
            Cy_Crypto_Core_V2_RBStore(crypto_base, 0U,
                                      PSOC6_CRYPTO_SHA3_RB_LOWER);

            /* Wait until FF_STORE operation is completed */
            Cy_Crypto_Core_V2_FFStoreSync(crypto_base);

            /* Swap the data present in the two register buffer partitions
             * (swap(reg_buff[1023:0], reg_buff[2047:1024])) */
            Cy_Crypto_Core_V2_RBSwap(crypto_base);

            /* Wait until the instruction is complete */
            Cy_Crypto_Core_V2_Sync(crypto_base);

            /* Now the 1st partition have 2nd partition data, start streaming
             * remaining extra data in register buffer into hash buffer */
            Cy_Crypto_Core_V2_FFStart(crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                                      PSOC6_CRYPTO_REMAP(hash + offset +
                                          PSOC6_CRYPTO_SHA3_RB_LOWER),
                                      (rate - PSOC6_CRYPTO_SHA3_RB_LOWER));

            /* Copy the remaining data in register buffer lower partition into
             * hash buffer */
            Cy_Crypto_Core_V2_RBStore(crypto_base, 0U,
                                      (rate - PSOC6_CRYPTO_SHA3_RB_LOWER));

            /* Wait until FF_STORE operation is completed */
            Cy_Crypto_Core_V2_FFStoreSync(crypto_base);

            /* Swap back the register buffer partitions */
            Cy_Crypto_Core_V2_RBSwap(crypto_base);
        }
        else {
            /* Start streaming data in 1st partition of register buffer into
             * hash buffer */
            Cy_Crypto_Core_V2_FFStart(crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                                      PSOC6_CRYPTO_REMAP(hash + offset), rate);

            /* Copy the remaining data in register buffer lower partition into
             * hash buffer */
            Cy_Crypto_Core_V2_RBStore(crypto_base, 0U, rate);

            /* Wait until FF_STORE operation is completed */
            Cy_Crypto_Core_V2_FFStoreSync(crypto_base);
        }
    }

    /* If more data need to be processed */
    if (offset != l) {
        /* Perform SHA3 on current state. */
        Cy_Crypto_Core_V2_Run(crypto_base, sha3_ctx->hash_state.modeHw);

        /* Wait until the instruction is complete */
        Cy_Crypto_Core_V2_Sync(crypto_base);

        /* If amount of data to be copied is more than length of register buffer
         * partition (128), */
        /* then we have to copy the data in 2nd partition of register buffer as
         * well */
        if ((l - offset) > PSOC6_CRYPTO_SHA3_RB_LOWER) {
            /* Start streaming data in 1st partition of register buffer into
             * hash buffer */
            Cy_Crypto_Core_V2_FFStart(crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                                      PSOC6_CRYPTO_REMAP(hash + offset),
                                      PSOC6_CRYPTO_SHA3_RB_LOWER);

            /* Copy the data in register buffer lower partition into hash buffer
             */
            Cy_Crypto_Core_V2_RBStore(crypto_base, 0U,
                                      PSOC6_CRYPTO_SHA3_RB_LOWER);

            /* Wait until FF_STORE operation is completed */
            Cy_Crypto_Core_V2_FFStoreSync(crypto_base);

            /* Swap the data present in the two register buffer partitions
             * (swap(reg_buff[1023:0], reg_buff[2047:1024])) */
            Cy_Crypto_Core_V2_RBSwap(crypto_base);

            /* Wait until the instruction is complete */
            Cy_Crypto_Core_V2_Sync(crypto_base);

            /* Now the 1st partition have 2nd partition data, start streaming
             * remaining extra data in register buffer into hash buffer */
            Cy_Crypto_Core_V2_FFStart(
                crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                PSOC6_CRYPTO_REMAP(hash + offset + PSOC6_CRYPTO_SHA3_RB_LOWER),
                ((l - offset) - PSOC6_CRYPTO_SHA3_RB_LOWER));

            /* Copy the remaining data in register buffer lower partition into
             * hash buffer */
            Cy_Crypto_Core_V2_RBStore(
                crypto_base, 0U, ((l - offset) - PSOC6_CRYPTO_SHA3_RB_LOWER));

            /* Wait until FF_STORE operation is completed */
            Cy_Crypto_Core_V2_FFStoreSync(crypto_base);
        }
        else {
            /* Start streaming data in 1st partition of register buffer into
             * hash buffer */
            Cy_Crypto_Core_V2_FFStart(crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                                      PSOC6_CRYPTO_REMAP(hash + offset),
                                      l - offset);

            /* Copy the data in register buffer lower partition into hash buffer
             */
            Cy_Crypto_Core_V2_RBStore(crypto_base, 0U, l - offset);

            /* Wait until FF_STORE operation is completed */
            Cy_Crypto_Core_V2_FFStoreSync(crypto_base);
        }
    }
    PSOC6_CRYPTO_INVALIDATE(hash, l);

    return 0;
}

#if defined(WOLFSSL_SHAKE128) || defined(WOLFSSL_SHAKE256)

/* Squeeze output blocks from a SHAKE state using the PSoC6 hardware crypto
 * engine.
 *
 * shake    wc_Shake object holding state.
 * out      Output buffer for squeezed blocks.
 * blockCnt Number of blocks to squeeze.
 * returns 0 on success, BAD_FUNC_ARG or hardware error code on failure.
 */
int wc_Psoc6_Shake_SqueezeBlocks(void* shake, byte* out, word32 blockCnt)
{
    wc_Shake* shake_ctx = (wc_Shake*)shake;
    byte* start = out;
    word32 outSz = blockCnt * shake_ctx->hash_state.blockSize;

    PSOC6_CRYPTO_CLEAN(start, outSz);
    for (; (blockCnt > 0); blockCnt--) {
        /* Perform SHA3 on the current state */
        Cy_Crypto_Core_V2_Run(crypto_base, shake_ctx->hash_state.modeHw);

        /* Wait until the instruction is complete */
        Cy_Crypto_Core_V2_Sync(crypto_base);

        /* Start streaming data in 1st partition of register buffer into hash
         * buffer */
        Cy_Crypto_Core_V2_FFStart(crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                                  PSOC6_CRYPTO_REMAP(out),
                                  PSOC6_CRYPTO_SHA3_RB_LOWER);

        /* Copy the data in register buffer lower partition into hash buffer */
        Cy_Crypto_Core_V2_RBStore(crypto_base, 0U, PSOC6_CRYPTO_SHA3_RB_LOWER);

        /* Wait until FF_STORE operation is completed */
        Cy_Crypto_Core_V2_FFStoreSync(crypto_base);

        /* Swap the data present in the two register buffer partitions
         * (swap(reg_buff[1023:0], reg_buff[2047:1024])) */
        Cy_Crypto_Core_V2_RBSwap(crypto_base);

        /* Wait until the instruction is complete */
        Cy_Crypto_Core_V2_Sync(crypto_base);

        /* Now the 1st partition have 2nd partition data, start streaming
         * remaining extra data in register buffer into hash buffer */
        Cy_Crypto_Core_V2_FFStart(crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                                  PSOC6_CRYPTO_REMAP(out +
                                      PSOC6_CRYPTO_SHA3_RB_LOWER),
                                  shake_ctx->hash_state.blockSize -
                                      PSOC6_CRYPTO_SHA3_RB_LOWER);

        /* Copy the remaining data in register buffer lower partition into hash
         * buffer */
        Cy_Crypto_Core_V2_RBStore(crypto_base, 0U,
                                  shake_ctx->hash_state.blockSize -
                                      PSOC6_CRYPTO_SHA3_RB_LOWER);

        /* Wait until FF_STORE operation is completed */
        Cy_Crypto_Core_V2_FFStoreSync(crypto_base);

        /* Swap back the register buffer partitions */
        Cy_Crypto_Core_V2_RBSwap(crypto_base);

        /* Move to the next block */
        out += shake_ctx->hash_state.blockSize;
    }
    PSOC6_CRYPTO_INVALIDATE(start, outSz);

    return 0;
}

#endif /* WOLFSSL_SHAKE128 || WOLFSSL_SHAKE256 */

#endif /* WOLFSSL_SHA3 && PSOC6_HASH_SHA3 */

#if defined(PSOC6_CRYPTO_AES)

/* Convert wolfSSL AES key length to PSoC6 crypto key length enumeration.
 *
 * This helper function maps standard AES key sizes to the corresponding
 * PSoC6 hardware crypto enumeration values.
 *
 * keyLen   AES key length in bytes (16, 24, or 32)
 * returns  Corresponding PSoC6 key length enumeration value
 *          - CY_CRYPTO_KEY_AES_128 for 16-byte keys (AES-128)
 *          - CY_CRYPTO_KEY_AES_192 for 24-byte keys (AES-192)
 *          - CY_CRYPTO_KEY_AES_256 for 32-byte keys (AES-256)
 *          - CY_CRYPTO_KEY_AES_128 as safe default (key validation done
 * earlier)
 */
static cy_en_crypto_aes_key_length_t psoc6_get_aes_key_length(word32 keyLen)
{
    switch (keyLen) {
        case 16:
            return CY_CRYPTO_KEY_AES_128;
        case 24:
            return CY_CRYPTO_KEY_AES_192;
        case 32:
            return CY_CRYPTO_KEY_AES_256;
        default:
            /* Safe default - validation done in wc_Psoc6_Aes_SetKey */
            return CY_CRYPTO_KEY_AES_128;
    }
}

/* Initialize AES context with key and optional IV for PSoC6 hardware
 * acceleration.
 *
 * Sets up the AES context structure with the provided key and optional
 * initialization vector. This function validates key length, stores key
 * information, and prepares the context for subsequent crypto operations.
 * The actual hardware key scheduling is performed during encrypt/decrypt calls.
 *
 * aes     Pointer to AES context structure to initialize
 * userKey Pointer to AES key buffer (16, 24, or 32 bytes)
 * len     Key length in bytes (must be 16, 24, or 32)
 * iv      Pointer to initialization vector (AES_BLOCK_SIZE bytes, optional)
 * dir     Encryption direction (currently unused, direction handled
 * per-operation)
 *
 * returns 0 on success, BAD_FUNC_ARG for invalid parameters
 *
 * Note: This function only stores the key and IV in the wolfSSL context.
 *       Hardware initialization occurs during actual crypto operations.
 */
int wc_Psoc6_Aes_SetKey(Aes* aes, const byte* userKey, word32 len,
                        const byte* iv, int dir)
{
    int ret = 0;

    if (aes == NULL || userKey == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Validate key length */
    if (len != 16 && len != 24 && len != 32) {
        return BAD_FUNC_ARG;
    }

    /* Store key information in wolfSSL structure */
    aes->keylen = len;
    aes->rounds = len / 4 + 6;

#if defined(WOLFSSL_AES_CFB) || defined(WOLFSSL_AES_COUNTER) || \
    defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_XTS) || \
    defined(WOLFSSL_AES_CTS)
    aes->left = 0;
#endif

    XMEMCPY(aes->key, userKey, len);

    /* Store IV if provided */
    if (iv != NULL) {
        XMEMCPY(aes->reg, iv, AES_BLOCK_SIZE);
    }

    (void)dir; /* Direction is handled per-operation */

    return ret;
}

/* Free the internal AES buffers used by PSOC6 CRYPTO block.
 *
 * This function clears the internal AES buffers allocated
 * in the AES context. It is called after encryption/decryption operations
 * to ensure sensitive data is not left in memory.
 *
 * aes   Pointer to initialized AES context
 *
 * Note: Thread safety is implemented in the functions it is called, so no
 * need to lock the mutex again here.
 */
void wc_Psoc6_Aes_Free(Aes* aes)
{
    /* Only aes_buffers are cleared here. aes_state is cleared in wc_AesFree()
     */
    if (aes->aes_state.buffers != NULL) {
        Cy_Crypto_Core_V2_MemSet(
            crypto_base, (void*)aes->aes_state.buffers, 0u,
            ((uint16_t)sizeof(cy_stc_crypto_aes_buffers_t)));
    }

#ifdef HAVE_AESGCM
    /* No need to clear the buffers again if internal buffers are not
     * initialized */
    if (aes->aes_gcm_state.aes_buffer != NULL) {
        Cy_Crypto_Core_Aes_GCM_Free(crypto_base, &aes->aes_gcm_state);
    }
#endif /* HAVE_AESGCM */
}

/* Encrypt a single AES block using PSoC6 hardware acceleration.
 *
 * Performs AES encryption on exactly one block (16 bytes) of data using
 * the PSoC6 crypto hardware in ECB mode. The function initializes the
 * hardware with the key from the AES context, performs the encryption,
 * and cleans up resources.
 *
 * aes   Pointer to initialized AES context containing key
 * in    Pointer to input plaintext block (exactly AES_BLOCK_SIZE bytes)
 * out   Pointer to output ciphertext buffer (exactly AES_BLOCK_SIZE bytes)
 *
 * returns 0 on success, BAD_FUNC_ARG for invalid parameters, WC_HW_E for
 *         hardware errors, or mutex error codes
 */
int wc_Psoc6_Aes_Encrypt(Aes* aes, const byte* in, byte* out)
{
    int ret = 0;
    cy_en_crypto_status_t status;
    cy_en_crypto_aes_key_length_t keyLength;
    int aesInited = 0;

    if (aes == NULL || in == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    keyLength = psoc6_get_aes_key_length(aes->keylen);

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }

    /* Initialize AES state with key */
    status = Cy_Crypto_Core_Aes_Init(crypto_base, (const uint8_t*)aes->key,
                                     keyLength, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    aesInited = 1;

    /* Encrypt single block using ECB mode */
    status = Cy_Crypto_Core_Aes_Ecb(crypto_base, CY_CRYPTO_ENCRYPT, out, in,
                                    &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

cleanup:
    if (aesInited) {
        wc_Psoc6_Aes_Free(aes);
    }

    /* Release the lock */
    wolfSSL_CryptHwMutexUnLock();
    return ret;
}

#ifdef WOLFSSL_AES_DIRECT
/* Direct AES encryption wrapper with parameter order compatibility.
 *
 * Provides parameter order compatibility with wolfSSL's direct AES interface.
 * This is a simple wrapper around wc_Psoc6_Aes_Encrypt that reorders parameters
 * to match the expected direct encryption API.
 *
 * aes   Pointer to initialized AES context containing key
 * out   Pointer to output ciphertext buffer (exactly AES_BLOCK_SIZE bytes)
 * in    Pointer to input plaintext block (exactly AES_BLOCK_SIZE bytes)
 *
 * returns 0 on success, or error codes from wc_Psoc6_Aes_Encrypt
 */
int wc_Psoc6_Aes_EncryptDirect(Aes* aes, byte* out, const byte* in)
{
    return wc_Psoc6_Aes_Encrypt(aes, in, out);
}
#endif /* WOLFSSL_AES_DIRECT */

#ifdef HAVE_AES_DECRYPT
/* Decrypt a single AES block using PSoC6 hardware acceleration.
 *
 * Performs AES decryption on exactly one block (16 bytes) of data using
 * the PSoC6 crypto hardware in ECB mode. The function initializes the
 * hardware with the key from the AES context, performs the decryption,
 * and cleans up resources.
 *
 * aes   Pointer to initialized AES context containing key
 * in    Pointer to input ciphertext block (exactly AES_BLOCK_SIZE bytes)
 * out   Pointer to output plaintext buffer (exactly AES_BLOCK_SIZE bytes)
 *
 * returns 0 on success, BAD_FUNC_ARG for invalid parameters, WC_HW_E for
 *         hardware errors, or mutex error codes
 */
int wc_Psoc6_Aes_Decrypt(Aes* aes, const byte* in, byte* out)
{
    int ret = 0;
    cy_en_crypto_status_t status;
    cy_en_crypto_aes_key_length_t keyLength;
    int aesInited = 0;

    if (aes == NULL || in == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    keyLength = psoc6_get_aes_key_length(aes->keylen);

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }

    /* Initialize AES state with key */
    status = Cy_Crypto_Core_Aes_Init(crypto_base, (const uint8_t*)aes->key,
                                     keyLength, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    aesInited = 1;

    /* Decrypt single block using ECB mode */
    status = Cy_Crypto_Core_Aes_Ecb(crypto_base, CY_CRYPTO_DECRYPT, out, in,
                                    &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

cleanup:
    if (aesInited) {
        wc_Psoc6_Aes_Free(aes);
    }

    /* Release the lock */
    wolfSSL_CryptHwMutexUnLock();
    return ret;
}

#ifdef WOLFSSL_AES_DIRECT
/* Direct AES decryption wrapper with parameter order compatibility.
 *
 * Provides parameter order compatibility with wolfSSL's direct AES interface.
 * This is a simple wrapper around wc_Psoc6_Aes_Decrypt that reorders parameters
 * to match the expected direct decryption API.
 *
 * aes   Pointer to initialized AES context containing key
 * out   Pointer to output plaintext buffer (exactly AES_BLOCK_SIZE bytes)
 * in    Pointer to input ciphertext block (exactly AES_BLOCK_SIZE bytes)
 *
 * returns 0 on success, or error codes from wc_Psoc6_Aes_Decrypt
 */
int wc_Psoc6_Aes_DecryptDirect(Aes* aes, byte* out, const byte* in)
{
    return wc_Psoc6_Aes_Decrypt(aes, in, out);
}
#endif /* WOLFSSL_AES_DIRECT */
#endif /* HAVE_AES_DECRYPT */

#if defined(HAVE_AES_ECB)
/* Encrypt multiple blocks using AES-ECB mode with PSoC6 hardware.
 *
 * Performs AES encryption on multiple blocks of data using Electronic
 * Codebook (ECB) mode. Each block is encrypted independently using the
 * same key. The input size must be a multiple of AES_BLOCK_SIZE.
 *
 * aes   Pointer to initialized AES context containing key
 * out   Pointer to output ciphertext buffer (sz bytes)
 * in    Pointer to input plaintext buffer (sz bytes)
 * sz    Size of data in bytes (must be multiple of AES_BLOCK_SIZE)
 *
 * returns 0 on success, BAD_FUNC_ARG for invalid parameters (including
 *         non-block-aligned sizes), WC_HW_E for hardware errors, or
 *         mutex error codes
 */
int wc_Psoc6_Aes_EcbEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    int ret = 0;
    cy_en_crypto_status_t status;
    cy_en_crypto_aes_key_length_t keyLength;
    int aesInited = 0;
    word32 outSz = 0;

    if (aes == NULL || in == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    if (sz % AES_BLOCK_SIZE != 0) {
        return BAD_FUNC_ARG;
    }

    keyLength = psoc6_get_aes_key_length(aes->keylen);

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }

    /* Initialize AES state once for all blocks */
    status = Cy_Crypto_Core_Aes_Init(crypto_base, (const uint8_t*)aes->key,
                                     keyLength, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    aesInited = 1;
    Cy_Crypto_Core_V2_Aes_LoadEncKey(crypto_base, &aes->aes_state);
    PSOC6_CRYPTO_CLEAN(in, sz);
    PSOC6_CRYPTO_CLEAN(out, sz);
    outSz = sz;
    Cy_Crypto_Core_V2_FFContinue(crypto_base, CY_CRYPTO_V2_RB_FF_LOAD0,
                                 PSOC6_CRYPTO_REMAP(in), sz);
    Cy_Crypto_Core_V2_FFStart(crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                              PSOC6_CRYPTO_REMAP(out), sz);

    for (; sz > 0; sz -= CY_CRYPTO_AES_BLOCK_SIZE) {
        Cy_Crypto_Core_V2_BlockMov(crypto_base, CY_CRYPTO_V2_RB_BLOCK0,
                                   CY_CRYPTO_V2_RB_FF_LOAD0,
                                   CY_CRYPTO_AES_BLOCK_SIZE);
        Cy_Crypto_Core_V2_RunAes(crypto_base);

        Cy_Crypto_Core_V2_BlockMov(crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                                   CY_CRYPTO_V2_RB_BLOCK1,
                                   CY_CRYPTO_AES_BLOCK_SIZE);
    }

    Cy_Crypto_Core_WaitForReady(crypto_base);
    PSOC6_CRYPTO_INVALIDATE(out, outSz);

cleanup:
    if (aesInited) {
        wc_Psoc6_Aes_Free(aes);
    }

    /* Release the lock */
    wolfSSL_CryptHwMutexUnLock();
    return ret;
}

#ifdef HAVE_AES_DECRYPT
/* Decrypt multiple blocks using AES-ECB mode with PSoC6 hardware.
 *
 * Performs AES decryption on multiple blocks of data using Electronic
 * Codebook (ECB) mode. Each block is decrypted independently using the
 * same key. The input size must be a multiple of AES_BLOCK_SIZE.
 *
 * aes   Pointer to initialized AES context containing key
 * out   Pointer to output plaintext buffer (sz bytes)
 * in    Pointer to input ciphertext buffer (sz bytes)
 * sz    Size of data in bytes (must be multiple of AES_BLOCK_SIZE)
 *
 * returns 0 on success, BAD_FUNC_ARG for invalid parameters (including
 *         non-block-aligned sizes), WC_HW_E for hardware errors, or
 *         mutex error codes
 */
int wc_Psoc6_Aes_EcbDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    int ret = 0;
    cy_en_crypto_status_t status;
    cy_en_crypto_aes_key_length_t keyLength;
    int aesInited = 0;
    word32 outSz = 0;

    if (aes == NULL || in == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    if (sz % AES_BLOCK_SIZE != 0) {
        return BAD_FUNC_ARG;
    }

    keyLength = psoc6_get_aes_key_length(aes->keylen);

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }

    /* Initialize AES state once for all blocks */
    status = Cy_Crypto_Core_Aes_Init(crypto_base, (const uint8_t*)aes->key,
                                     keyLength, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    aesInited = 1;

    Cy_Crypto_Core_V2_Aes_LoadDecKey(crypto_base, &aes->aes_state);
    PSOC6_CRYPTO_CLEAN(in, sz);
    PSOC6_CRYPTO_CLEAN(out, sz);
    outSz = sz;
    Cy_Crypto_Core_V2_FFContinue(crypto_base, CY_CRYPTO_V2_RB_FF_LOAD0,
                                 PSOC6_CRYPTO_REMAP(in), sz);
    Cy_Crypto_Core_V2_FFStart(crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                              PSOC6_CRYPTO_REMAP(out), sz);

    for (; sz > 0; sz -= CY_CRYPTO_AES_BLOCK_SIZE) {
        Cy_Crypto_Core_V2_BlockMov(crypto_base, CY_CRYPTO_V2_RB_BLOCK0,
                                   CY_CRYPTO_V2_RB_FF_LOAD0,
                                   CY_CRYPTO_AES_BLOCK_SIZE);
        Cy_Crypto_Core_V2_RunAesInv(crypto_base);

        Cy_Crypto_Core_V2_BlockMov(crypto_base, CY_CRYPTO_V2_RB_FF_STORE,
                                   CY_CRYPTO_V2_RB_BLOCK1,
                                   CY_CRYPTO_AES_BLOCK_SIZE);
    }

    Cy_Crypto_Core_WaitForReady(crypto_base);
    PSOC6_CRYPTO_INVALIDATE(out, outSz);

cleanup:
    if (aesInited) {
        wc_Psoc6_Aes_Free(aes);
    }

    /* Release the lock */
    wolfSSL_CryptHwMutexUnLock();
    return ret;
}
#endif /* HAVE_AES_DECRYPT */
#endif /* HAVE_AES_ECB */

/* AES CBC */
#ifdef HAVE_AES_CBC
/* Encrypt multiple blocks using AES-CBC mode with PSoC6 hardware.
 *
 * Performs AES encryption using Cipher Block Chaining (CBC) mode where
 * each plaintext block is XORed with the previous ciphertext block before
 * encryption. The initialization vector (IV) from the AES context is used
 * for the first block and updated during the operation.
 *
 * aes   Pointer to initialized AES context containing key and IV
 * out   Pointer to output ciphertext buffer (sz bytes)
 * in    Pointer to input plaintext buffer (sz bytes)
 * sz    Size of data in bytes (must be multiple of AES_BLOCK_SIZE)
 *
 * returns 0 on success, BAD_FUNC_ARG for invalid parameters (including
 *         non-block-aligned sizes), WC_HW_E for hardware errors, or
 *         mutex error codes
 */
int wc_Psoc6_Aes_CbcEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    int ret = 0;
    cy_en_crypto_status_t status;
    cy_en_crypto_aes_key_length_t keyLength;
    int aesInited = 0;

    if (aes == NULL || in == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    if (sz % AES_BLOCK_SIZE != 0) {
        return BAD_FUNC_ARG;
    }

    keyLength = psoc6_get_aes_key_length(aes->keylen);

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }

    /* Initialize AES state with key */
    status = Cy_Crypto_Core_Aes_Init(crypto_base, (const uint8_t*)aes->key,
                                     keyLength, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    aesInited = 1;
    status =
        Cy_Crypto_Core_Aes_Cbc(crypto_base, CY_CRYPTO_ENCRYPT, sz,
                               (uint8_t*)aes->reg, out, in, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

cleanup:
    if (aesInited) {
        wc_Psoc6_Aes_Free(aes);
    }

    /* Release the lock */
    wolfSSL_CryptHwMutexUnLock();
    return ret;
}

#ifdef HAVE_AES_DECRYPT
/* Decrypt multiple blocks using AES-CBC mode with PSoC6 hardware.
 *
 * Performs AES decryption using Cipher Block Chaining (CBC) mode where
 * each ciphertext block is decrypted and XORed with the previous ciphertext
 * block. The initialization vector (IV) from the AES context is used for
 * the first block and updated during the operation.
 *
 * aes   Pointer to initialized AES context containing key and IV
 * out   Pointer to output plaintext buffer (sz bytes)
 * in    Pointer to input ciphertext buffer (sz bytes)
 * sz    Size of data in bytes (must be multiple of AES_BLOCK_SIZE)
 *
 * returns 0 on success, BAD_FUNC_ARG for invalid parameters (including
 *         non-block-aligned sizes), WC_HW_E for hardware errors, or
 *         mutex error codes
 */
int wc_Psoc6_Aes_CbcDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    int ret = 0;
    cy_en_crypto_status_t status;
    cy_en_crypto_aes_key_length_t keyLength;
    int aesInited = 0;

    if (aes == NULL || in == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    if (sz % AES_BLOCK_SIZE != 0) {
        return BAD_FUNC_ARG;
    }

    keyLength = psoc6_get_aes_key_length(aes->keylen);

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }

    /* Initialize AES state with key */
    status = Cy_Crypto_Core_Aes_Init(crypto_base, (const uint8_t*)aes->key,
                                     keyLength, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    aesInited = 1;

    status =
        Cy_Crypto_Core_Aes_Cbc(crypto_base, CY_CRYPTO_DECRYPT, sz,
                               (uint8_t*)aes->reg, out, in, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

cleanup:
    if (aesInited) {
        wc_Psoc6_Aes_Free(aes);
    }

    /* Release the lock */
    wolfSSL_CryptHwMutexUnLock();
    return ret;
}
#endif /* HAVE_AES_DECRYPT */
#endif /* HAVE_AES_CBC */

/* AES CFB */
#ifdef WOLFSSL_AES_CFB
/* Encrypt data using AES-CFB mode with PSoC6 hardware acceleration.
 *
 * Performs AES encryption using Cipher Feedback (CFB) mode, which operates
 * as a stream cipher. CFB can handle data that is not block-aligned and
 * maintains state between calls for streaming operations. The IV and
 * partial block state are managed automatically.
 *
 * aes   Pointer to initialized AES context containing key, IV, and state
 * out   Pointer to output ciphertext buffer (sz bytes)
 * in    Pointer to input plaintext buffer (sz bytes)
 * sz    Size of data in bytes (can be any length, not limited to block size)
 *
 * returns 0 on success, BAD_FUNC_ARG for invalid parameters, WC_HW_E for
 *         hardware errors, or mutex error codes
 */
int wc_Psoc6_Aes_CfbEncrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    int ret = 0;
    cy_en_crypto_status_t status;
    cy_en_crypto_aes_key_length_t keyLength;
    int aesInited = 0;

    if (aes == NULL || in == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    keyLength = psoc6_get_aes_key_length(aes->keylen);

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }

    /* Initialize AES state with key */
    status = Cy_Crypto_Core_Aes_Init(crypto_base, (const uint8_t*)aes->key,
                                     keyLength, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    aesInited = 1;

    /* Setup CFB mode */
    status = Cy_Crypto_Core_Aes_Cfb_Setup(crypto_base, CY_CRYPTO_ENCRYPT,
                                          &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Set IV */
    status = Cy_Crypto_Core_Aes_Cfb_Set_IV(crypto_base, (uint8_t*)aes->reg,
                                           &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Copy the unprocessed bytes */
    aes->aes_state.unProcessedBytes = aes->left;
    XMEMCPY(aes->aes_state.buffers->unProcessedData, aes->tmp, AES_BLOCK_SIZE);

    /* Update operation */
    status = Cy_Crypto_Core_Aes_Cfb_Update(crypto_base, sz, out, in,
                                           &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Finish operation */
    status = Cy_Crypto_Core_Aes_Cfb_Finish(crypto_base, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Copy the updated IV into the AES context */
    XMEMCPY(aes->reg, aes->aes_state.buffers->iv, AES_BLOCK_SIZE);

    /* Copy the number of bytes processed in the current block */
    aes->left = aes->aes_state.unProcessedBytes;
    XMEMCPY(aes->tmp, aes->aes_state.buffers->unProcessedData, AES_BLOCK_SIZE);

cleanup:
    if (aesInited) {
        wc_Psoc6_Aes_Free(aes);
    }

    /* Release the lock */
    wolfSSL_CryptHwMutexUnLock();
    return ret;
}

#ifdef HAVE_AES_DECRYPT
/* Decrypt data using AES-CFB mode with PSoC6 hardware acceleration.
 *
 * Performs AES decryption using Cipher Feedback (CFB) mode, which operates
 * as a stream cipher. CFB can handle data that is not block-aligned and
 * maintains state between calls for streaming operations. The IV and
 * partial block state are managed automatically.
 *
 * aes   Pointer to initialized AES context containing key, IV, and state
 * out   Pointer to output plaintext buffer (sz bytes)
 * in    Pointer to input ciphertext buffer (sz bytes)
 * sz    Size of data in bytes (can be any length, not limited to block size)
 *
 * returns 0 on success, BAD_FUNC_ARG for invalid parameters, WC_HW_E for
 *         hardware errors, or mutex error codes
 */
int wc_Psoc6_Aes_CfbDecrypt(Aes* aes, byte* out, const byte* in, word32 sz)
{
    int ret = 0;
    cy_en_crypto_status_t status;
    cy_en_crypto_aes_key_length_t keyLength;
    int aesInited = 0;

    if (aes == NULL || in == NULL || out == NULL) {
        return BAD_FUNC_ARG;
    }

    keyLength = psoc6_get_aes_key_length(aes->keylen);

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }

    /* Initialize AES state with key */
    status = Cy_Crypto_Core_Aes_Init(crypto_base, (const uint8_t*)aes->key,
                                     keyLength, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    aesInited = 1;

    /* Setup CFB mode */
    status = Cy_Crypto_Core_Aes_Cfb_Setup(crypto_base, CY_CRYPTO_DECRYPT,
                                          &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Set IV */
    status = Cy_Crypto_Core_Aes_Cfb_Set_IV(crypto_base, (uint8_t*)aes->reg,
                                           &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Copy the unprocessed bytes */
    aes->aes_state.unProcessedBytes = aes->left;
    XMEMCPY(aes->aes_state.buffers->unProcessedData, aes->tmp, AES_BLOCK_SIZE);

    /* Update operation */
    status = Cy_Crypto_Core_Aes_Cfb_Update(crypto_base, sz, out, in,
                                           &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Finish operation */
    status = Cy_Crypto_Core_Aes_Cfb_Finish(crypto_base, &aes->aes_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Copy the updated IV into the AES context */
    XMEMCPY(aes->reg, aes->aes_state.buffers->iv, AES_BLOCK_SIZE);

    /* Copy the number of bytes processed in the current block */
    aes->left = aes->aes_state.unProcessedBytes;
    XMEMCPY(aes->tmp, aes->aes_state.buffers->unProcessedData, AES_BLOCK_SIZE);

cleanup:
    if (aesInited) {
        wc_Psoc6_Aes_Free(aes);
    }

    /* Release the lock */
    wolfSSL_CryptHwMutexUnLock();
    return ret;
}
#endif /* HAVE_AES_DECRYPT */
#endif /* WOLFSSL_AES_CFB */

/* AES GCM */
#ifdef HAVE_AESGCM

/* Perform authenticated AES-GCM encryption using PSoC6 hardware.
 *
 * Encrypts plaintext data and generates an authentication tag using
 * AES-GCM (Galois/Counter Mode). This mode provides both confidentiality
 * and authenticity in a single operation, making it ideal for secure
 * communications.
 *
 * aes        Pointer to initialized AES-GCM context (key must be set)
 * out        Pointer to output ciphertext buffer (sz bytes, can be NULL if
 * sz=0) in         Pointer to input plaintext buffer (sz bytes, can be NULL if
 * sz=0) sz         Size of plaintext/ciphertext data in bytes iv Pointer to
 * initialization vector/nonce buffer ivSz       Size of IV in bytes
 * (recommended: 12 bytes for GCM) authTag    Pointer to output authentication
 * tag buffer (authTagSz bytes) authTagSz  Size of authentication tag (typically
 * 12 or 16 bytes) authIn     Pointer to additional authenticated data (AAD),
 * can be NULL authInSz   Size of AAD in bytes (0 if no AAD)
 *
 * returns 0 on success WC_HW_E for hardware errors, or mutex error codes
 */
int wc_Psoc6_Aes_GcmEncrypt(Aes* aes, byte* out, const byte* in, word32 sz,
                            const byte* iv, word32 ivSz, byte* authTag,
                            word32 authTagSz, const byte* authIn,
                            word32 authInSz)
{
    int ret = 0;
    cy_en_crypto_status_t status;
    cy_en_crypto_aes_key_length_t keyLength;
    int aesInited = 0;

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }

    keyLength = psoc6_get_aes_key_length(aes->keylen);

    /* Initialize AES GCM state */
    cy_stc_crypto_aes_gcm_buffers_t* aesBuffers =
        (cy_stc_crypto_aes_gcm_buffers_t*)((
            void*)Cy_Crypto_Core_GetVuMemoryAddress(crypto_base));
    status = Cy_Crypto_Core_Aes_GCM_Init(crypto_base, aesBuffers,
                                         &aes->aes_gcm_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    aesInited = 1;

    /* Set the key */
    status = Cy_Crypto_Core_Aes_GCM_SetKey(crypto_base, (uint8_t*)aes->key,
                                           keyLength, &aes->aes_gcm_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Start GCM operation */
    status = Cy_Crypto_Core_Aes_GCM_Start(crypto_base, CY_CRYPTO_ENCRYPT, iv,
                                          ivSz, &aes->aes_gcm_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Process AAD if present */
    if (authIn != NULL && authInSz > 0) {
        status = Cy_Crypto_Core_Aes_GCM_AAD_Update(
            crypto_base, (uint8_t*)authIn, authInSz, &aes->aes_gcm_state);
        if (status != CY_CRYPTO_SUCCESS) {
            ret = WC_HW_E;
            goto cleanup;
        }
    }

    /* Encrypt data if present */
    if (sz > 0) {
        status = Cy_Crypto_Core_Aes_GCM_Update(crypto_base, in, sz, out,
                                               &aes->aes_gcm_state);
        if (status != CY_CRYPTO_SUCCESS) {
            ret = WC_HW_E;
            goto cleanup;
        }
    }

    /* Finalize and get tag */
    status = Cy_Crypto_Core_Aes_GCM_Finish(crypto_base, authTag, authTagSz,
                                           &aes->aes_gcm_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

cleanup:
    if (aesInited) {
        wc_Psoc6_Aes_Free(aes);
    }

    /* Release the lock */
    wolfSSL_CryptHwMutexUnLock();
    return ret;
}

#if defined(HAVE_AES_DECRYPT) || defined(HAVE_AESGCM_DECRYPT)
/* Perform authenticated AES-GCM decryption using PSoC6 hardware.
 *
 * Decrypts ciphertext data and verifies the authentication tag using
 * AES-GCM (Galois/Counter Mode). The authentication tag is verified
 * before returning the plaintext to ensure data authenticity and integrity.
 *
 * aes        Pointer to initialized AES-GCM context (key must be set)
 * out        Pointer to output plaintext buffer (sz bytes, can be NULL if sz=0)
 * in         Pointer to input ciphertext buffer (sz bytes, can be NULL if sz=0)
 * sz         Size of ciphertext/plaintext data in bytes
 * iv         Pointer to initialization vector/nonce buffer (same as encryption)
 * ivSz       Size of IV in bytes (must match encryption)
 * authTag    Pointer to authentication tag from encryption (authTagSz bytes)
 * authTagSz  Size of authentication tag (must match encryption)
 * authIn     Pointer to additional authenticated data (AAD), can be NULL
 * authInSz   Size of AAD in bytes (must match encryption, 0 if no AAD)
 *
 * returns 0 on success and valid authentication, AES_GCM_AUTH_E for
 * authentication failure (tag mismatch), WC_HW_E for hardware errors, or mutex
 * error codes
 */
int wc_Psoc6_Aes_GcmDecrypt(Aes* aes, byte* out, const byte* in, word32 sz,
                            const byte* iv, word32 ivSz, const byte* authTag,
                            word32 authTagSz, const byte* authIn,
                            word32 authInSz)
{
    int ret = 0;
    cy_en_crypto_status_t status;
    cy_en_crypto_aes_key_length_t keyLength;
    byte computedTag[AES_BLOCK_SIZE];
    int aesInited = 0;

    /* Lock the mutex to perform crypto operations */
    ret = wolfSSL_CryptHwMutexLock();
    if (ret != 0) {
        return ret;
    }

    keyLength = psoc6_get_aes_key_length(aes->keylen);

    /* Initialize AES GCM state */
    cy_stc_crypto_aes_gcm_buffers_t* aesBuffers =
        (cy_stc_crypto_aes_gcm_buffers_t*)((
            void*)Cy_Crypto_Core_GetVuMemoryAddress(crypto_base));
    status = Cy_Crypto_Core_Aes_GCM_Init(crypto_base, aesBuffers,
                                         &aes->aes_gcm_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    aesInited = 1;

    /* Set the key */
    status = Cy_Crypto_Core_Aes_GCM_SetKey(crypto_base, (uint8_t*)aes->key,
                                           keyLength, &aes->aes_gcm_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Start GCM operation */
    status = Cy_Crypto_Core_Aes_GCM_Start(crypto_base, CY_CRYPTO_DECRYPT, iv,
                                          ivSz, &aes->aes_gcm_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Process AAD if present */
    if (authIn != NULL && authInSz > 0) {
        status = Cy_Crypto_Core_Aes_GCM_AAD_Update(
            crypto_base, (uint8_t*)authIn, authInSz, &aes->aes_gcm_state);
        if (status != CY_CRYPTO_SUCCESS) {
            ret = WC_HW_E;
            goto cleanup;
        }
    }

    /* Decrypt data if present */
    if (sz > 0) {
        status = Cy_Crypto_Core_Aes_GCM_Update(crypto_base, in, sz, out,
                                               &aes->aes_gcm_state);
        if (status != CY_CRYPTO_SUCCESS) {
            ret = WC_HW_E;
            goto cleanup;
        }
    }

    /* Finalize and get computed tag */
    status = Cy_Crypto_Core_Aes_GCM_Finish(crypto_base, computedTag, authTagSz,
                                           &aes->aes_gcm_state);
    if (status != CY_CRYPTO_SUCCESS) {
        ret = WC_HW_E;
        goto cleanup;
    }

    /* Verify tag */
    if (ConstantCompare(computedTag, authTag, authTagSz) != 0) {
        ret = AES_GCM_AUTH_E;
        goto cleanup;
    }

cleanup:
    /* Never release plaintext that failed authentication. */
    if ((ret != 0) && (out != NULL) && (sz > 0)) {
        ForceZero(out, sz);
    }
    if (aesInited) {
        wc_Psoc6_Aes_Free(aes);
    }

    /* Release the lock */
    wolfSSL_CryptHwMutexUnLock();
    return ret;
}
#endif /* HAVE_AES_DECRYPT || HAVE_AESGCM_DECRYPT */
#endif /* HAVE_AESGCM */
#endif /* PSOC6_CRYPTO_AES */

/* ECDSA */
#ifdef PSOC6_CRYPTO_ECC

#define MAX_ECC_KEYSIZE 66 /* Supports up to secp521r1 */
static cy_en_crypto_ecc_curve_id_t psoc6_get_curve_id(int size)
{
    switch (size) {
        case 24:
            return CY_CRYPTO_ECC_ECP_SECP192R1;
        case 28:
            return CY_CRYPTO_ECC_ECP_SECP224R1;
        case 32:
            return CY_CRYPTO_ECC_ECP_SECP256R1;
        case 48:
            return CY_CRYPTO_ECC_ECP_SECP384R1;
        case 66:
            return CY_CRYPTO_ECC_ECP_SECP521R1;
        default:
            return CY_CRYPTO_ECC_ECP_NONE;
    }
}

int psoc6_ecc_verify_hash_ex(MATH_INT_T* r, MATH_INT_T* s, const byte* hash,
                             word32 hashlen, int* verif_res,
                             struct ecc_key* key)
{
    uint8_t signature_buf[MAX_ECC_KEYSIZE * 2] = { 0 };
    cy_stc_crypto_ecc_key ecc_key;
    bool loadPublicKey = false;
    uint8_t stat       = 0;
    int res            = -1;
    int keySz;
    int rSz, sSz, qxSz, qySz;
    uint8_t x[MAX_ECC_KEYSIZE] = { 0 };
    uint8_t y[MAX_ECC_KEYSIZE] = { 0 };
    uint8_t k[MAX_ECC_KEYSIZE] = { 0 };

    if (!key || !verif_res || !r || !s || !hash)
        return BAD_FUNC_ARG;

    /* Fail closed on both channels: every early return below leaves the
     * caller's result flag in the failed state. */
    *verif_res = 0;

    /* Enable CRYPTO block if not enabled */
    if (!Cy_Crypto_Core_IsEnabled(crypto_base)) {
        Cy_Crypto_Core_Enable(crypto_base);
    }

    keySz = wc_ecc_size(key);
    rSz   = mp_unsigned_bin_size(r);
    sSz   = mp_unsigned_bin_size(s);

    if (keySz > MAX_ECC_KEYSIZE)
        return BAD_FUNC_ARG;

    /* Reject r or s values that would overflow their keySz slot in
     * signature_buf when serialized. */
    if (rSz > keySz || sSz > keySz)
        return BAD_FUNC_ARG;

    /* Prepare ECC key */
    ecc_key.type     = PK_PUBLIC;
    ecc_key.curveID  = psoc6_get_curve_id(keySz);
    ecc_key.k        = NULL;
    ecc_key.pubkey.x = x;
    ecc_key.pubkey.y = y;

    /* If the key is private only, generate the public key before */
    if (key->type == ECC_PRIVATEKEY_ONLY) {
        /* Get the private key as bytes */
        res = mp_to_unsigned_bin(ecc_get_k(key), k);
        if (res == MP_OKAY) {
            /* Convert the private key into little endian */
            Cy_Crypto_Core_InvertEndianness(k, keySz);

            /* Make the public key from the private key */
            res = Cy_Crypto_Core_ECC_MakePublicKey(crypto_base, ecc_key.curveID,
                                                   k, &ecc_key);

            /* Load the public key into the key structure. */
            if (res == CY_RSLT_SUCCESS) {
                loadPublicKey = true;
            }
        }

        if (res != CY_RSLT_SUCCESS) {
            return WC_FAILURE;
        }
    }
    else {
        qxSz = mp_unsigned_bin_size(key->pubkey.x);
        qySz = mp_unsigned_bin_size(key->pubkey.y);

        res = mp_to_unsigned_bin(key->pubkey.x, x);
        if (res == MP_OKAY) {
            res = mp_to_unsigned_bin(key->pubkey.y, y);
            if (res == MP_OKAY) {
                Cy_Crypto_Core_InvertEndianness(x, qxSz);
                Cy_Crypto_Core_InvertEndianness(y, qySz);
            }
        }
    }

    /* Note: keySz is used for the offset of the s component in signature_buf
     * because the hardware expects r and s to be packed as [r (keySz bytes)][s
     * (keySz bytes)]. However, rSz and sSz are used for endianness conversion
     * since they represent the actual sizes of the r and s values as produced
     * by mp_to_unsigned_bin.
     */
    if (res == MP_OKAY) {
        /* Copy r component */
        res = mp_to_unsigned_bin(r, signature_buf);
        if (res == MP_OKAY) {
            /* Copy s component. */
            res = mp_to_unsigned_bin(s, signature_buf + keySz);
            if (res == MP_OKAY) {
                /* Convert to little endian */
                Cy_Crypto_Core_InvertEndianness(signature_buf, rSz);
                Cy_Crypto_Core_InvertEndianness(signature_buf + keySz, sSz);
            }
        }
    }

    /* perform HW ECDSA */
    if (res == MP_OKAY) {
        res = Cy_Crypto_Core_ECC_VerifyHash(crypto_base, signature_buf, hash,
                                            hashlen, &stat, &ecc_key);
        if (res == CY_RSLT_SUCCESS) {
            *verif_res = stat;

            if (loadPublicKey == true) {
                Cy_Crypto_Core_InvertEndianness(ecc_key.pubkey.x, keySz);
                Cy_Crypto_Core_InvertEndianness(ecc_key.pubkey.y, keySz);
                res = mp_read_unsigned_bin(key->pubkey.x, ecc_key.pubkey.x,
                                           keySz);
                if (res == MP_OKAY) {
                    res = mp_read_unsigned_bin(key->pubkey.y, ecc_key.pubkey.y,
                                               keySz);
                }

                if (res == MP_OKAY) {
                    key->type = ECC_PRIVATEKEY;
                }
            }
        }
        else {
            res = WC_FAILURE;
        }
        return res;
    }

    return WC_FAILURE;
}
#endif /* PSOC6_CRYPTO_ECC */

#endif /* WOLFSSL_PSOC6_CRYPTO */
