/* wc_mlkem.c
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

/* Implementation based on FIPS 203:
 *   https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
 *
 * Original implementation based on NIST 3rd Round submission package.
 * See link at:
 *   https://csrc.nist.gov/Projects/post-quantum-cryptography/
 *   post-quantum-cryptography-standardization/round-3-submissions
 */

/* Possible ML-KEM options:
 *
 * WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM                                 Default: OFF
 *   Uses less dynamic memory to perform key generation.
 *   Matrix A is generated a polynomial at a time.
 *   Has a small performance trade-off.
 *   Only usable with C implementation.
 *
 * WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM                             Default: OFF
 *   Uses less dynamic memory to perform encapsulation.
 *   Affects decapsulation too as encapsulation called.
 *   Matrix A and u are handled a polynomial at a time.
 *   Has a small performance trade-off.
 *   Only usable with C implementation.
 *
 * WOLFSSL_MLKEM_NO_MAKE_KEY                                       Default: OFF
 *   Disable the make key or key generation API.
 *   Reduces the code size.
 *   Turn on when only doing encapsulation.
 *
 * WOLFSSL_MLKEM_NO_ENCAPSULATE                                    Default: OFF
 *   Disable the encapsulation API.
 *   Reduces the code size.
 *   Turn on when doing make key/decapsulation.
 *
 * WOLFSSL_MLKEM_NO_DECAPSULATE                                    Default: OFF
 *   Disable the decapsulation API.
 *   Reduces the code size.
 *   Turn on when only doing encapsulation.
 *
 * WOLFSSL_MLKEM_CACHE_A                                           Default: OFF
 *   Stores the matrix A during key generation for use in encapsulation when
 *   performing decapsulation.
 *   MlKemKey is 8KB larger but decapsulation is significantly faster.
 *   Turn on when performing make key and decapsulation with same object.
 *   Also usable with the small memory options.
 *   Encapsulation also keeps A for a decoded key that has room for it.
 *
 * WOLFSSL_MLKEM_DYNAMIC_KEYS                                      Default: OFF
 *   Dynamically allocates private and public key buffers instead of using
 *   static arrays in the MlKemKey struct. Right-sizes buffers to the actual
 *   ML-KEM level and only allocates the needed key parts (e.g., no private
 *   key buffer for encapsulate-only use).
 *   Cannot be used with WOLFSSL_NO_MALLOC.
 *
 * WC_MLKEM_FAULT_HARDEN                                           Default: OFF
 *   Checks for faults, such as a repeated, zero or out of range noise
 *   polynomial in key generation and encapsulation. Set by
 *   --enable-faultharden.
 *   Polynomials are compared on their first 64 values, or 32 in small memory
 *   builds, so a fault-free call fails with a chance below 2^-110, or about
 *   2^-55 with small memory.
 *   Not applied to operations done by a crypto callback device.
 */

#define WC_FIPS_LL_CRYPTO
#define _WC_BUILDING_WC_MLKEM_C

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#ifdef WOLFSSL_HAVE_MLKEM

#if FIPS_VERSION3_GE(7,0,0)
    #if defined(USE_WINDOWS_API) && defined(_MSC_VER)
        #pragma code_seg(".fipsA$na")
        #pragma const_seg(".fipsB$na")
    #endif
#endif

/* Include sha3.h before undefining the assembly macros: the wc_Sha3 layout
 * (WC_SHA3_HAVE_N) must match the rest of the library. */
#include <wolfssl/wolfcrypt/sha3.h>

#ifdef WC_MLKEM_NO_ASM
    #undef USE_INTEL_SPEEDUP
    #undef WOLFSSL_ARMASM
    #undef WOLFSSL_RISCV_ASM
#endif

#include <wolfssl/wolfcrypt/wc_mlkem.h>

#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/memory.h>

/* aarch64 claim around the NEON helpers in wc_mlkem_poly.c.  stmt runs only
 * when ret is 0; other builds run stmt as is. */
#if defined(__aarch64__) && defined(WOLFSSL_ARMASM)
    #define MLKEM_ARM64_SVR(stmt)                   \
        do {                                        \
            ret = SAVE_VECTOR_REGISTERS2();         \
            if (ret == 0) {                         \
                stmt;                               \
                RESTORE_VECTOR_REGISTERS();         \
            }                                       \
        } while (0)
#else
    #define MLKEM_ARM64_SVR(stmt) do { stmt; } while (0)
#endif
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#ifndef WOLFSSL_MLKEM_NO_ASN1
    #include <wolfssl/wolfcrypt/asn.h>
#endif

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#if defined(USE_INTEL_SPEEDUP) || \
    (defined(__aarch64__) && defined(WOLFSSL_ARMASM))
    #if defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) || \
        defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM)
        #error "Can't use small memory with assembly optimized code"
    #endif
#endif

#if defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && \
    defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) && \
    defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
    #error "No ML-KEM operations to be built."
#endif
#if defined(WOLFSSL_MLKEM_DYNAMIC_KEYS) && defined(WOLFSSL_NO_MALLOC)
    #error "Cannot use dynamic key buffers without malloc"
#endif

/* Non-blocking (chunked) keygen/encapsulate/decapsulate is built only on the
 * small-memory paths, which already process a row/polynomial at a time. */
#ifdef WC_MLKEM_NONBLOCK
    #ifdef WOLF_CRYPTO_CB_ONLY_MLKEM
        #error "WC_MLKEM_NONBLOCK needs the software implementation"
    #endif
    #if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && \
        !defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM)
        #error "WC_MLKEM_NONBLOCK requires WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM"
    #endif
    /* Decapsulate re-encrypts, so it needs the small-mem encapsulate path
     * too. */
    #if (!defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
         !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)) && \
        !defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM)
        #error "WC_MLKEM_NONBLOCK requires WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM"
    #endif
    #if !defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && \
        (FIPS_VERSION3_GE(7,0,0) || defined(WOLFSSL_VALIDATE_MLKEM_KEYGEN))
        #error "WC_MLKEM_NONBLOCK keygen unsupported with the keygen PCT"
    #endif
    #ifdef WOLFSSL_NO_MALLOC
        #error "WC_MLKEM_NONBLOCK keeps working vectors on the heap"
    #endif
/* Operation that owns a non-blocking context. */
#define MLKEM_NB_OP_MAKE    1
#define MLKEM_NB_OP_ENCAP   2
#define MLKEM_NB_OP_DECAP   3

static void mlkemkey_nb_release(MlKemKey* key);
static int mlkemkey_nb_begin(MlKemKey* key, byte op, const byte* bind,
    word32 sz, const void* arg);
#endif /* WC_MLKEM_NONBLOCK */

#if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
    #define MLKEM_MAX_COMP_POLY_SZ  MLKEM_POLY_COMPRESSED_SZ(11)
#else
    #define MLKEM_MAX_COMP_POLY_SZ  MLKEM_POLY_COMPRESSED_SZ(10)
#endif

#if FIPS_VERSION3_GE(7,0,0)
    const unsigned int wolfCrypt_FIPS_mlkem_ro_sanity[2] =
                                                     { 0x1a2b3c4d, 0x00000019 };
    int wolfCrypt_FIPS_MLKEM_sanity(void)
    {
        return 0;
    }
#endif

#ifdef DEBUG_MLKEM
void print_polys(const char* name, const sword16* a, int d1, int d2);
void print_polys(const char* name, const sword16* a, int d1, int d2)
{
    int i;
    int j;
    int k;

    fprintf(stderr, "%s: %d %d\n", name, d1, d2);
    for (i = 0; i < d1; i++) {
        for (j = 0; j < d2; j++) {
            for (k = 0; k < 256; k++) {
                fprintf(stderr, "%9d,", a[(i*d2*256) + (j*256) + k]);
                if ((k % 8) == 7) fprintf(stderr, "\n");
            }
            fprintf(stderr, "\n");
        }
    }
}
#endif

#ifdef DEBUG_MLKEM
void print_data(const char* name, const byte* d, int len);
void print_data(const char* name, const byte* d, int len)
{
    int i;

    fprintf(stderr, "%s\n", name);
    for (i = 0; i < len; i++) {
        fprintf(stderr, "0x%02x,", d[i]);
        if ((i % 16) == 15) fprintf(stderr, "\n");
    }
    fprintf(stderr, "\n");
}
#endif

/******************************************************************************/

/* Use SHA3-256 to generate 32-bytes of hash. */
#define MLKEM_HASH_H            mlkem_hash256
/* Use SHA3-512 to generate 64-bytes of hash. */
#define MLKEM_HASH_G            mlkem_hash512
/* Use SHAKE-256 as a key derivation function (KDF). */
#ifdef WOLF_CRYPTO_CB
    #define MLKEM_KEY_DEVID(key)    ((key)->devId)
#else
    #define MLKEM_KEY_DEVID(key)    INVALID_DEVID
#endif
#define MLKEM_KDF_API(key, in, inLen, out, outLen)                           \
    wc_Shake256Hash_ex(in, inLen, out, outLen, (key)->heap,                  \
        MLKEM_KEY_DEVID(key))
#if !defined(USE_INTEL_SPEEDUP) && \
        !(defined(WOLFSSL_ARMASM) && defined(__aarch64__))
    #define MLKEM_KDF               MLKEM_KDF_API
#elif !defined(WOLF_CRYPTO_CB)
    #define MLKEM_KDF(key, in, inLen, out, outLen)                           \
        mlkem_kdf(in, inLen, out, outLen)
#else
    /* The assembly works on a Keccak state of its own, which a crypto
     * callback device would not see. */
    #define MLKEM_KDF(key, in, inLen, out, outLen)                           \
        (!wc_CryptoCb_HasHashDevice((key)->devId) ?                          \
            mlkem_kdf(in, inLen, out, outLen) :                              \
            MLKEM_KDF_API(key, in, inLen, out, outLen))
#endif

/* A key named by id, label or device context is held by a device. */
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_PRIVATE_KEY_ID)
    #define MLKEM_KEY_ON_DEVICE(key) (((key)->devCtx != NULL) || \
        ((key)->idLen > 0) || ((key)->labelLen > 0))
#elif defined(WOLF_CRYPTO_CB)
    #define MLKEM_KEY_ON_DEVICE(key) ((key)->devCtx != NULL)
#else
    #define MLKEM_KEY_ON_DEVICE(key) 0
#endif

/******************************************************************************/

/* Helper function with volatile variable, to force compiler not to optimize
 * code in mlkem_from_msg().
 */
sword16 wc_mlkem_opt_blocker(void);
sword16 wc_mlkem_opt_blocker(void) {
    static volatile sword16 static_mlkem_opt_blocker = 0;
    return static_mlkem_opt_blocker;
}

/******************************************************************************/

/* Forget the seed d the private key was generated from.
 *
 * @param  [in, out]  key  ML-KEM key object.
 */
static void mlkemkey_wipe_seed(MlKemKey* key)
{
#ifndef WOLFSSL_MLKEM_NO_MAKE_KEY
    ForceZero(key->d, sizeof(key->d));
#endif
    key->flags &= ~MLKEM_FLAG_SEED_SET;
}

/* Wipe the private key, z and the seed, and mark the private key as not set.
 *
 * @param  [in, out]  key  ML-KEM key object.
 */
void mlkemkey_wipe_priv(MlKemKey* key)
{
#ifdef WOLFSSL_MLKEM_DYNAMIC_KEYS
    if (key->priv != NULL) {
        ForceZero(key->priv, key->privAllocSz);
    }
#else
    ForceZero(key->priv, sizeof(key->priv));
#endif
    ForceZero(key->z, sizeof(key->z));
    mlkemkey_wipe_seed(key);
    key->flags &= ~MLKEM_FLAG_PRIV_SET;
}

#ifndef WOLFSSL_MLKEM_NO_MAKE_KEY
/* Get the k value (number of polynomials in a vector) from the key type.
 *
 * @param  [in]  key  ML-KEM key object.
 * @return  k value for the key type, or 0 if not recognized.
 */
#ifndef WOLF_CRYPTO_CB_ONLY_MLKEM
static int mlkemkey_get_k(const MlKemKey* key)
{
    switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        case WC_ML_KEM_512:
            return WC_ML_KEM_512_K;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        case WC_ML_KEM_768:
            return WC_ML_KEM_768_K;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        case WC_ML_KEM_1024:
            return WC_ML_KEM_1024_K;
    #endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    #ifdef WOLFSSL_KYBER512
        case KYBER512:
            return KYBER512_K;
    #endif
    #ifdef WOLFSSL_KYBER768
        case KYBER768:
            return KYBER768_K;
    #endif
    #ifdef WOLFSSL_KYBER1024
        case KYBER1024:
            return KYBER1024_K;
    #endif
#endif
        default:
            return 0;
    }
}
#endif /* !WOLF_CRYPTO_CB_ONLY_MLKEM */
#endif

#ifdef WOLFSSL_MLKEM_DYNAMIC_KEYS
/* Allocate (or reallocate) the private key buffer, right-sized for k.
 *
 * @param  [in, out]  key  ML-KEM key object.
 * @param  [in]       k    Number of polynomials in a vector.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
static int mlkemkey_alloc_priv(MlKemKey* key, unsigned int k)
{
    word32 sz = (word32)(k * MLKEM_N * sizeof(sword16));
    if (key->priv != NULL) {
        ForceZero(key->priv, key->privAllocSz);
        XFREE(key->priv, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        key->priv = NULL;
        key->privAllocSz = 0;
    }
    key->priv = (sword16*)XMALLOC(sz, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (key->priv == NULL) {
        return MEMORY_E;
    }
    key->privAllocSz = sz;
    return 0;
}

/* Allocate (or reallocate) the public key buffer, right-sized for k.
 *
 * @param  [in, out]  key  ML-KEM key object.
 * @param  [in]       k    Number of polynomials in a vector.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
static int mlkemkey_alloc_pub(MlKemKey* key, unsigned int k)
{
    if (key->pub != NULL) {
        XFREE(key->pub, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        key->pub = NULL;
    }
    key->pub = (sword16*)XMALLOC(k * MLKEM_N * sizeof(sword16), key->heap,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (key->pub == NULL) {
        return MEMORY_E;
    }
    return 0;
}

#if defined(WOLFSSL_MLKEM_CACHE_A) && !defined(WOLFSSL_MLKEM_NO_MAKE_KEY)
/* Allocate (or reallocate) the A matrix buffer, right-sized for k.
 *
 * @param  [in, out]  key  ML-KEM key object.
 * @param  [in]       k    Number of polynomials in a vector.
 * @return  0 on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
static int mlkemkey_alloc_a(MlKemKey* key, unsigned int k)
{
    int ret = 0;

    if (key->a != NULL) {
        XFREE(key->a, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        key->a = NULL;
    }
    key->a = (sword16*)XMALLOC(k * k * MLKEM_N * sizeof(sword16), key->heap,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (key->a == NULL) {
        ret = MEMORY_E;
    }

    return ret;
}
#endif /* WOLFSSL_MLKEM_CACHE_A && !WOLFSSL_MLKEM_NO_MAKE_KEY */
#endif /* WOLFSSL_MLKEM_DYNAMIC_KEYS */

/******************************************************************************/

#ifndef WC_NO_CONSTRUCTORS
/**
 * Create a new ML-KEM key object.
 *
 * Allocates and initializes a ML-KEM key object.
 *
 * @param  [in]  type   Type of key:
 *                        WC_ML_KEM_512, WC_ML_KEM_768, WC_ML_KEM_1024,
 *                        KYBER512, KYBER768, KYBER1024.
 * @param  [in]  heap   Dynamic memory hint.
 * @param  [in]  devId  Device Id.
 * @return  Pointer to new MlKemKey object on success.
 * @return  NULL on failure.
 */
MlKemKey* wc_MlKemKey_New(int type, void* heap, int devId)
{
    int ret;
    MlKemKey* key;

    key = (MlKemKey*)XMALLOC(sizeof(MlKemKey), heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (key != NULL) {
        ret = wc_MlKemKey_Init(key, type, heap, devId);
        if (ret != 0) {
            XFREE(key, heap, DYNAMIC_TYPE_TMP_BUFFER);
            key = NULL;
        }
    }

    return key;
}

/**
 * Delete and free a ML-KEM key object.
 *
 * Frees resources associated with a ML-KEM key object and sets pointer to NULL.
 *
 * @param  [in]       key    ML-KEM key object to delete.
 * @param  [in, out]  key_p  Pointer to key pointer to set to NULL.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key is NULL.
 */
int wc_MlKemKey_Delete(MlKemKey* key, MlKemKey** key_p)
{
    int ret = 0;

    if (key == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else {
        void* heap = key->heap;

        ret = wc_MlKemKey_Free(key);
        XFREE(key, heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (key_p != NULL) {
            *key_p = NULL;
        }
    }

    return ret;
}
#endif /* !WC_NO_CONSTRUCTORS */

/**
 * Initialize the ML-KEM key.
 *
 * @param  [out]  key    ML-KEM key object to initialize.
 * @param  [in]   type   Type of key:
 *                         WC_ML_KEM_512, WC_ML_KEM_768, WC_ML_KEM_1024,
 *                         KYBER512, KYBER768, KYBER1024.
 * @param  [in]   heap   Dynamic memory hint.
 * @param  [in]   devId  Device Id.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key is NULL or type is unrecognized.
 * @return  NOT_COMPILED_IN when key type is not supported.
 */
int wc_MlKemKey_Init(MlKemKey* key, int type, void* heap, int devId)
{
    int ret = 0;

    /* Validate key. */
    if (key == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        /* Validate type. */
        switch (type) {
    #ifndef WOLFSSL_NO_ML_KEM
        case WC_ML_KEM_512:
        #ifndef WOLFSSL_WC_ML_KEM_512
            /* Code not compiled in for ML-KEM-512. */
            ret = NOT_COMPILED_IN;
        #endif
            break;
        case WC_ML_KEM_768:
        #ifndef WOLFSSL_WC_ML_KEM_768
            /* Code not compiled in for ML-KEM-768. */
            ret = NOT_COMPILED_IN;
        #endif
            break;
        case WC_ML_KEM_1024:
        #ifndef WOLFSSL_WC_ML_KEM_1024
            /* Code not compiled in for ML-KEM-1024. */
            ret = NOT_COMPILED_IN;
        #endif
            break;
    #endif
    #ifdef WOLFSSL_MLKEM_KYBER
        case KYBER512:
        #ifndef WOLFSSL_KYBER512
            /* Code not compiled in for Kyber-512. */
            ret = NOT_COMPILED_IN;
        #endif
            break;
        case KYBER768:
        #ifndef WOLFSSL_KYBER768
            /* Code not compiled in for Kyber-768. */
            ret = NOT_COMPILED_IN;
        #endif
            break;
        case KYBER1024:
        #ifndef WOLFSSL_KYBER1024
            /* Code not compiled in for Kyber-1024. */
            ret = NOT_COMPILED_IN;
        #endif
            break;
    #endif
        case WC_ML_KEM_TYPE_UNSET:
            /* Caller will let a DER decode name the parameter set. */
            break;
        default:
            /* No other values supported. */
            ret = BAD_FUNC_ARG;
            break;
        }
    }
    if (ret == 0) {
        /* Keep type for parameters. */
        key->type = type;
        /* Cache heap pointer. */
        key->heap = heap;
    #ifdef WOLF_CRYPTO_CB
        key->devCtx = NULL;
        key->devId = devId;
    #endif
#ifdef WOLF_PRIVATE_KEY_ID
        key->idLen = 0;
        key->labelLen = 0;
#endif
        /* A zeroed object reads as WC_ML_KEM_512, so record the difference
         * here rather than inferring it from the type. */
        key->flags = (type == WC_ML_KEM_TYPE_UNSET) ? 0 : MLKEM_FLAG_TYPE_SET;
    #ifdef WC_MLKEM_NONBLOCK
        key->nb = NULL;
    #endif
    #ifdef WOLFSSL_ASYNC_CRYPT
        XMEMSET(&key->asyncDev, 0, sizeof(key->asyncDev));
    #endif

    #ifdef WOLFSSL_MLKEM_DYNAMIC_KEYS
        key->priv = NULL;
        key->pub = NULL;
        key->privAllocSz = 0;
    #ifdef WOLFSSL_MLKEM_CACHE_A
        key->a = NULL;
    #endif
    #endif

        /* Zero out the PRF object. */
        XMEMSET(&key->prf, 0, sizeof(key->prf));

        /* Initialize the hash algorithm object. */
        ret = mlkem_hash_new(&key->hash, heap, devId);
    }
    if (ret == 0) {
        /* Initialize the PRF algorithm object. */
        ret = mlkem_prf_new(&key->prf, heap, devId);
    }
    if (ret == 0) {
        mlkem_init();
    }
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_MLKEM) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_MLKEM_NONBLOCK)
    if (ret == 0) {
        ret = wolfAsync_DevCtxInit(&key->asyncDev, WOLFSSL_ASYNC_MARKER_MLKEM,
            heap, devId);
    }
#endif

    (void)devId;

    return ret;
}

#ifdef WOLF_PRIVATE_KEY_ID
/**
 * Initialize the ML-KEM key with an id.
 *
 * @param  [out]  key    ML-KEM key object to initialize.
 * @param  [in]   type   Type of key:
 *                         WC_ML_KEM_512, WC_ML_KEM_768, WC_ML_KEM_1024,
 *                         KYBER512, KYBER768, KYBER1024.
 * @param  [in]   id     Identifier of key.
 * @param  [in]   len    Length of key identifier in bytes.
 * @param  [in]   heap   Dynamic memory hint.
 * @param  [in]   devId  Device Id.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key is NULL, id is NULL but len is not zero, or
 *          type is unrecognized.
 * @return  BUFFER_E when len is out of range.
 * @return  NOT_COMPILED_IN when key type is not supported.
 */
int wc_MlKemKey_Init_Id(MlKemKey* key, int type, const unsigned char* id,
    int len, void* heap, int devId)
{
    int ret = 0;

    /* Validate parameters. */
    if ((key == NULL) || (id == NULL && len != 0)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && ((len < 0) || (len > MLKEM_MAX_ID_LEN))) {
        ret = BUFFER_E;
    }

    if (ret == 0) {
        /* Initialize key. */
        ret = wc_MlKemKey_Init(key, type, heap, devId);
    }
    if ((ret == 0) && (id != NULL) && (len != 0)) {
        /* Store key identifier. */
        XMEMCPY(key->id, id, (size_t)len);
        key->idLen = len;
    }

    return ret;
}

/**
 * Initialize the ML-KEM key with a label.
 *
 * @param  [out]  key    ML-KEM key object to initialize.
 * @param  [in]   type   Type of key:
 *                         WC_ML_KEM_512, WC_ML_KEM_768, WC_ML_KEM_1024,
 *                         KYBER512, KYBER768, KYBER1024.
 * @param  [in]   label  Label of key. Must be a null-terminated string.
 * @param  [in]   heap   Dynamic memory hint.
 * @param  [in]   devId  Device Id.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or label is NULL, or type is unrecognized.
 * @return  BUFFER_E when label is too small or big.
 * @return  NOT_COMPILED_IN when key type is not supported.
 */
int wc_MlKemKey_Init_Label(MlKemKey* key, int type, const char* label,
    void* heap, int devId)
{
    int ret = 0;
    int labelLen = 0;

    /* Validate parameters. */
    if ((key == NULL) || (label == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        /* Validate label length. */
        labelLen = (int)XSTRLEN(label);
        if ((labelLen == 0) || (labelLen > MLKEM_MAX_LABEL_LEN)) {
            ret = BUFFER_E;
        }
    }

    if (ret == 0) {
        /* Initialize key. */
        ret = wc_MlKemKey_Init(key, type, heap, devId);
    }
    if (ret == 0) {
        /* Don't save string in key->label with null terminator.
         * Use key->labelLen to get the length if required. */
        XMEMCPY(key->label, label, (size_t)labelLen);
        key->labelLen = labelLen;
    }

    return ret;
}
#endif

/**
 * Free the ML-KEM key object.
 *
 * @param  [in, out]  key   ML-KEM key object to dispose of.
 * @return  0 on success.
 */
int wc_MlKemKey_Free(MlKemKey* key)
{
    if (key != NULL) {
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
        if (key->devId != INVALID_DEVID) {
            (void)wc_CryptoCb_Free(key->devId, WC_ALGO_TYPE_PK,
                WC_PK_TYPE_PQC_KEM_KEYGEN, WC_PQC_KEM_TYPE_MLKEM, (void*)key);
            /* always continue to software cleanup */
        }
#endif
        /* Dispose of PRF object. */
        mlkem_prf_free(&key->prf);
        /* Dispose of hash object. */
        mlkem_hash_free(&key->hash);
        /* Ensure all private data is zeroed. */
        ForceZero(&key->hash, sizeof(key->hash));
        ForceZero(&key->prf, sizeof(key->prf));
#ifdef WOLF_CRYPTO_CB
        key->hash.devId = INVALID_DEVID;
        key->prf.devId = INVALID_DEVID;
#endif
#ifdef WOLFSSL_MLKEM_DYNAMIC_KEYS
        if (key->priv != NULL) {
            ForceZero(key->priv, key->privAllocSz);
            XFREE(key->priv, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
            key->priv = NULL;
            key->privAllocSz = 0;
        }
        if (key->pub != NULL) {
            XFREE(key->pub, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
            key->pub = NULL;
        }
    #ifdef WOLFSSL_MLKEM_CACHE_A
        if (key->a != NULL) {
            XFREE(key->a, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
            key->a = NULL;
        }
    #endif
#else
        ForceZero(key->priv, sizeof(key->priv));
#endif
        ForceZero(key->z, sizeof(key->z));
        mlkemkey_wipe_seed(key);

        /* Clear flags as values are no longer set. */
        key->flags = 0;
#ifdef WC_MLKEM_NONBLOCK
        /* An operation abandoned mid-flight must not leak its scratch. */
        mlkemkey_nb_release(key);
        key->nb = NULL;
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_MLKEM) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_MLKEM_NONBLOCK)
        wolfAsync_DevCtxFree(&key->asyncDev, WOLFSSL_ASYNC_MARKER_MLKEM);
#endif
#ifdef WOLF_CRYPTO_CB
        /* Mark the key as having no device so a second free does not call
         * out to it again. */
        key->devCtx = NULL;
        key->devId = INVALID_DEVID;
#endif
    }

    return 0;
}

#ifdef WC_MLKEM_NONBLOCK
/* Release whatever an in-flight non-blocking operation left in the attached
 * context and reset it, so an abandoned operation neither leaks nor leaves
 * secret material behind. */
static void mlkemkey_nb_release(MlKemKey* key)
{
    wc_MlKemNonBlock* nb = key->nb;

    if (nb != NULL) {
        if (nb->work != NULL) {
            ForceZero(nb->work, nb->workSz);
            XFREE(nb->work, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        }
        if (nb->decWork != NULL) {
            ForceZero(nb->decWork, nb->decWorkSz);
            XFREE(nb->decWork, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        }
        ForceZero(nb, sizeof(*nb));
    }
}

/* Claim the context for an operation.
 *
 * The operation resumes when the context is in flight on the same operation,
 * cipher text buffer and bound value. Otherwise whatever another operation
 * left behind is released and the context starts this one.
 *
 * @param [in, out] key   ML-KEM key.
 * @param [in]      op    Operation: MLKEM_NB_OP_*.
 * @param [in]      bind  Value the operation is bound to. NULL when sz is 0.
 * @param [in]      sz    Size of the value in bytes.
 * @param [in]      arg   Cipher text buffer of the operation, or NULL.
 * @return  1 when the operation is starting, 0 when it resumes or there is
 *          no context.
 */
static int mlkemkey_nb_begin(MlKemKey* key, byte op, const byte* bind,
    word32 sz, const void* arg)
{
    wc_MlKemNonBlock* nb = key->nb;
    int fresh = 0;

    if ((nb != NULL) && ((nb->op != op) || (nb->arg != arg) ||
            ((sz != 0) && (ConstantCompare(nb->rand, bind, (int)sz) != 0)))) {
        mlkemkey_nb_release(key);
        nb->op = op;
        nb->arg = arg;
        if (sz != 0) {
            XMEMCPY(nb->rand, bind, sz);
        }
        fresh = 1;
    }

    return fresh;
}

/* Attach a non-blocking context to the key, or clear it with nb == NULL. While
 * set, MakeKey/Encapsulate/Decapsulate run one chunk per call and return
 * MP_WOULDBLOCK until the operation completes. The context is owned by the
 * caller and must outlive the operation. Attaching, clearing or freeing the
 * key abandons any operation still in flight on the current context, as do
 * starting another operation and decoding a key into the key. Decoding a
 * private key always runs to completion. */
int wc_MlKemKey_set_nonblock(MlKemKey* key, wc_MlKemNonBlock* nb)
{
    int ret = 0;

    if (key == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else {
        mlkemkey_nb_release(key);
        if (nb != NULL) {
            XMEMSET(nb, 0, sizeof(*nb));
        }
        key->nb = nb;
    }

    return ret;
}
#endif /* WC_MLKEM_NONBLOCK */

#if !defined(WOLF_CRYPTO_CB_ONLY_MLKEM) && \
    (!defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || \
     !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
     !defined(WOLFSSL_MLKEM_NO_DECAPSULATE))
/* Destroy operation intermediates without losing the reusable hash object
 * configuration (FIPS 203 section 3.3). */
static void mlkemkey_hash_wipe(wc_Sha3* h, int isPrf)
{
#ifndef PSOC6_HASH_SHA3
    ForceZero(h->s, sizeof(h->s));
    ForceZero(h->t, sizeof(h->t));
#ifdef WC_SHA3_HAVE_N
    ForceZero(h->n, sizeof(h->n));
#endif
    h->i = 0;
    #ifdef WOLF_CRYPTO_CB
    /* A device holding the operation has to drop it too. */
    #ifndef WOLF_CRYPTO_CB_FIND
    if (h->devId != INVALID_DEVID)
    #endif
    {
        int ret;

        /* The free callback sees the type the object was created with. */
        h->hashType = isPrf ? WC_HASH_TYPE_SHAKE256 : WC_HASH_TYPE_SHA3_256;
        ret = isPrf ? wc_Shake256_Reset(h) : wc_Sha3_256_Reset(h);

        if (ret != 0)
            WOLFSSL_MSG("ML-KEM hash wipe failed");
    }
    #endif
    (void)isPrf;
#else
    (void)isPrf;
    if (wc_Sha3_256_Reset(h) != 0)
        WOLFSSL_MSG("ML-KEM hash wipe failed");
#endif
}

#ifdef WOLFSSL_CHECK_MEM_ZERO
/* Register the hash and PRF state that mlkemkey_hash_wipe() must clear. */
static void mlkemkey_hash_memzero_add(MlKemKey* key)
{
#ifndef PSOC6_HASH_SHA3
    wc_MemZero_Add("mlkem key hash s", key->hash.s, sizeof(key->hash.s));
    wc_MemZero_Add("mlkem key hash t", key->hash.t, sizeof(key->hash.t));
    wc_MemZero_Add("mlkem key prf s", key->prf.s, sizeof(key->prf.s));
    wc_MemZero_Add("mlkem key prf t", key->prf.t, sizeof(key->prf.t));
#ifdef WC_SHA3_HAVE_N
    wc_MemZero_Add("mlkem key hash n", key->hash.n, sizeof(key->hash.n));
    wc_MemZero_Add("mlkem key prf n", key->prf.n, sizeof(key->prf.n));
#endif
#else
    (void)key;
#endif
}

static void mlkemkey_hash_memzero_check(MlKemKey* key)
{
#ifndef PSOC6_HASH_SHA3
    wc_MemZero_Check(key->hash.s, sizeof(key->hash.s));
    wc_MemZero_Check(key->hash.t, sizeof(key->hash.t));
    wc_MemZero_Check(key->prf.s, sizeof(key->prf.s));
    wc_MemZero_Check(key->prf.t, sizeof(key->prf.t));
#ifdef WC_SHA3_HAVE_N
    wc_MemZero_Check(key->hash.n, sizeof(key->hash.n));
    wc_MemZero_Check(key->prf.n, sizeof(key->prf.n));
#endif
#else
    (void)key;
#endif
}
#endif
#endif

/******************************************************************************/

#if defined(WC_MLKEM_FAULT_HARDEN) && !defined(WOLF_CRYPTO_CB_ONLY_MLKEM) && \
    ((!defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && \
      !defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM)) || \
     (!defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
      (!defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
       !defined(WOLFSSL_MLKEM_NO_DECAPSULATE))))
/* Leading coefficients compared between two noise polynomials. */
#define MLKEM_NOISE_CMP_N    64

/* Check that each noise polynomial is valid and that its first values differ
 * from those of the others, as a faulted PRF nonce makes two equal.
 *
 * @param  [in]  v1  First vector of polynomials.
 * @param  [in]  n1  Number of polynomials in v1.
 * @param  [in]  v2  Second vector of polynomials.
 * @param  [in]  n2  Number of polynomials in v2.
 * @return  0 when all polynomials are valid and differ.
 * @return  BAD_COND_E when a polynomial is invalid or two start the same.
 */
static int mlkem_check_noise(const sword16* v1, int n1, const sword16* v2,
    int n2)
{
    int ret = 0;
    int i;
    int j;
    int c;
    word16 diff;
    const sword16* p;
    const sword16* q;

    for (i = 0; (ret == 0) && (i < n1 + n2); i++) {
        p = (i < n1) ? v1 + i * MLKEM_N : v2 + (i - n1) * MLKEM_N;
        ret = mlkem_check_noise_poly(p);
        for (j = 0; (ret == 0) && (j < i); j++) {
            q = (j < n1) ? v1 + j * MLKEM_N : v2 + (j - n1) * MLKEM_N;
            diff = 0;
            for (c = 0; c < MLKEM_NOISE_CMP_N; c++) {
                diff |= (word16)(p[c] ^ q[c]);
            }
            if (diff == 0) {
                ret = BAD_COND_E;
            }
        }
    }

    return ret;
}
#endif

#ifndef WOLFSSL_MLKEM_NO_MAKE_KEY
/**
 * Make a ML-KEM key object using a random number generator.
 *
 * FIPS 203 - Algorithm 19: ML-KEM.KeyGen()
 * Generates an encapsulation key and a corresponding decapsulation key.
 *   1: d <- B_32                                        >  d is 32 random bytes
 *   2: z <- B_32                                        >  z is 32 random bytes
 *   3: if d == NULL or z == NULL then
 *   4:   return falsum
 *                  > return an error indication if random bit generation failed
 *   5: end if
 *   6: (ek,dk) <- ML-KEM.KeyGen_Internal(d, z)
 *                                       > run internal key generation algorithm
 *   7: return (ek,dk)
 *
 * @param  [in, out]  key   ML-KEM key object.
 * @param  [in]       rng   Random number generator.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or rng is NULL.
 * @return  MEMORY_E when dynamic memory allocation failed.
 * @return  RNG_FAILURE_E when generating random numbers failed.
 * @return  DRBG_CONT_FAILURE when random number generator health check fails.
 * @return  ML_KEM_PCT_E when pairwise consistency test fails. FIPS only.
 * @return  BAD_COND_E when fault attack detected.
 * @return  NOT_COMPILED_IN when no random number generator is compiled in or
 *          key type is not supported.
 */
int wc_MlKemKey_MakeKey(MlKemKey* key, WC_RNG* rng)
{
#ifndef WC_NO_RNG
    int ret = 0;
    unsigned char rand[WC_ML_KEM_MAKEKEY_RAND_SZ];
#ifdef WOLF_CRYPTO_CB
    int seedSet = 0;
#endif
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    int idKey = 0;
    int idDevId = INVALID_DEVID;
#endif

    /* Validate parameters. */
    if ((key == NULL) || (rng == NULL)) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    if (ret == 0) {
        idKey = WC_CRYPTOCB_HAS_ID(key);
        idDevId = key->devId;
    }
#endif
#ifdef WOLF_CRYPTO_CB
#ifndef WOLF_CRYPTO_CB_FIND
    if ((ret == 0) && (key->devId != INVALID_DEVID)) {
#else
    if (ret == 0) {
#endif
        /* A device keeps the seed only if it sets one. */
        seedSet = key->flags & MLKEM_FLAG_SEED_SET;
        key->flags &= ~MLKEM_FLAG_SEED_SET;
        ret = wc_CryptoCb_MakePqcKemKey(rng, WC_PQC_KEM_TYPE_MLKEM, key->type,
            key);
        if (ret == WC_NO_ERR_TRACE(WC_PENDING_E))
            ret = BAD_STATE_E; /* async unsupported for KEM keygen */
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            if ((ret != 0) || ((key->flags & MLKEM_FLAG_SEED_SET) == 0)) {
                mlkemkey_wipe_seed(key);
            }
            return ret;
        }
        key->flags |= seedSet;
        /* fall-through when unavailable */
        ret = 0;
    }
#ifdef WC_CRYPTOCB_KEYGEN_ID_CHECK
    if ((ret == 0) && idKey && wc_CryptoCb_HasPkDevice(idDevId)) {
        ret = NO_VALID_DEVID;
    }
#endif
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_MLKEM) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_MLKEM_NONBLOCK) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLKEM)
    if ((ret == 0) && (key->asyncDev.marker == WOLFSSL_ASYNC_MARKER_MLKEM) &&
            (key->nb != NULL)) {
        if (wc_AsyncSwInit(&key->asyncDev, ASYNC_SW_MLKEM_MAKE)) {
            WC_ASYNC_SW* sw = &key->asyncDev.sw;
            sw->mlkemMake.key = key;
            sw->mlkemMake.rng = rng;
            return WC_PENDING_E;
        }
    }
#endif

    if (ret == 0) {
#ifdef WC_MLKEM_NONBLOCK
        if ((key->nb != NULL) && (key->nb->op == MLKEM_NB_OP_MAKE) &&
                key->nb->fromRng) {
            /* Resume: reuse the seeds drawn on the first call so each resumed
             * phase derives the same key. Only a generation started here: one
             * started from a caller's seeds is not this operation. */
            XMEMCPY(rand, key->nb->rand, sizeof(rand));
        }
        else
#endif
        {
        /* Generate random to use with PRFs.
         * Step 1: d is 32 random bytes
         * Step 2: z is 32 random bytes
         */
        ret = wc_RNG_GenerateBlock(rng, rand, WC_ML_KEM_SYM_SZ * 2);
        }
        /* Step 3: ret is not zero when d == NULL or z == NULL. */
        /* rand now holds the secret seeds d||z; register before key gen /
         * PCT so any future early-exit before the ForceZero is caught. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mlkem makekey rand", (void*)rand, (word32)sizeof(rand));
#endif
    }
    if (ret == 0) {
        /* Make a key pair from the random.
         * Step 6. run internal key generation algorithm
         * Step 7. public and private key are stored in key
         */
        ret = wc_MlKemKey_MakeKeyWithRandom(key, rand, sizeof(rand));
#ifdef WC_MLKEM_NONBLOCK
        if ((key->nb != NULL) && (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
            key->nb->fromRng = 1;
        }
#endif
    }

    /* No key-pair test here: wc_MlKemKey_MakeKeyWithRandom(), called above,
     * runs it whenever the build tests new key pairs. */

    /* Ensure seeds are zeroized. */
    ForceZero((void*)rand, (word32)sizeof(rand));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check((void*)rand, (word32)sizeof(rand));
#endif

    /* Step 4: return ret != 0 on falsum or internal key generation failure. */
    return ret;
#else
    (void)key;
    (void)rng;
    return NOT_COMPILED_IN;
#endif /* WC_NO_RNG */
}

/**
 * Make a ML-KEM key object using random data.
 *
 * FIPS 203 - Algorithm 16: ML-KEM.KeyGen_internal(d,z)
 * Uses randomness to generate an encapsulation key and a corresponding
 * decapsulation key.
 *   1: (ek_PKE,dk_PKE) <- K-PKE.KeyGen(d)        > run key generation for K-PKE
 *   ...
 *
 * FIPS 203 - Algorithm 13: K-PKE.KeyGen(d)
 * Uses randomness to generate an encryption key and a corresponding decryption
 * key.
 *   1: (rho,sigma) <- G(d||k)
 *                         > expand 32+1 bytes to two pseudorandom 32-byte seeds
 *   2: N <- 0
 *   3-7: generate matrix A_hat
 *   8-11: generate s
 *   12-15: generate e
 *   16-18: calculate t_hat from A_hat, s and e
 *   ...
 *
 * @param  [in, out]  key   ML-KEM key object.
 * @param  [in]       rand  Random data.
 * @param  [in]       len   Length of random data in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or rand is NULL.
 * @return  BUFFER_E when length is not WC_ML_KEM_MAKEKEY_RAND_SZ.
 * @return  NOT_COMPILED_IN when key type is not supported.
 * @return  MEMORY_E when dynamic memory allocation failed.
 * @return  BAD_COND_E when fault attack detected.
 * @return  ML_KEM_PCT_E when the key pair fails its consistency test.  On
 *          any error from that test the key is freed and must be
 *          re-initialised before reuse.
 */
int wc_MlKemKey_MakeKeyWithRandom(MlKemKey* key, const unsigned char* rand,
    int len)
{
#ifdef WOLF_CRYPTO_CB_ONLY_MLKEM
    /* Validate as the software path does, so the reported error stays the
     * same for a bad call. */
    if ((key == NULL) || (rand == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (len != WC_ML_KEM_MAKEKEY_RAND_SZ) {
        return BUFFER_E;
    }
    return NO_VALID_DEVID;
#else
    byte buf[2 * WC_ML_KEM_SYM_SZ + 1];
    byte* rho = buf;
#ifndef WC_MLKEM_FAULT_HARDEN
    byte* sigma = buf + WC_ML_KEM_SYM_SZ;
#else
    byte sigma[WC_ML_KEM_SYM_SZ + 1];
#endif
#ifndef WOLFSSL_NO_MALLOC
    sword16* e = NULL;
#else
#ifndef WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM
#ifndef WOLFSSL_MLKEM_CACHE_A
    sword16 e[(WC_ML_KEM_MAX_K + 1) * WC_ML_KEM_MAX_K * MLKEM_N];
#else
    sword16 e[WC_ML_KEM_MAX_K * MLKEM_N];
#endif
#else
    /* Small memory generation only holds one polynomial at a time. */
#ifndef WC_MLKEM_FAULT_HARDEN
    sword16 e[MLKEM_N];
#else
    sword16 e[MLKEM_N + 2 * WC_ML_KEM_MAX_K * MLKEM_NOISE_FP_N];
#endif
#endif
#endif
#ifdef WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM
    /* Noise fingerprints, kept after e when hardened against faults. */
    sword16* fp = NULL;
#endif
    /* Matrix A. NULL when it is streamed and not kept. */
    sword16* a = NULL;
    sword16* s = NULL;
    sword16* t = NULL;
    /* Number of bytes of e holding secret noise, to be zeroized. */
    size_t eSz = 0;
    int ret = 0;
    int k = 0;

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* buf is only conditionally filled by G() below; define it on all paths so
     * the later registration/Check are safe. */
    XMEMSET(buf, 0, sizeof(buf));
#endif

    /* Validate parameters. */
    if ((key == NULL) || (rand == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (len != WC_ML_KEM_MAKEKEY_RAND_SZ)) {
        ret = BUFFER_E;
    }
#ifdef WC_MLKEM_NONBLOCK
    if (ret == 0) {
        /* Resume only the generation from these seeds. */
        if (mlkemkey_nb_begin(key, MLKEM_NB_OP_MAKE, rand,
                WC_ML_KEM_MAKEKEY_RAND_SZ, NULL) == 1) {
            WOLFSSL_MSG("ML-KEM non-blocking make key starting");
        } else {
            WOLFSSL_MSG("ML-KEM non-blocking make key resuming or unset");
        }
    }
#endif

    if (ret == 0) {
        int hadPriv = (key->flags & MLKEM_FLAG_PRIV_SET) != 0;

        /* Discards the key material, not the parameter set. */
        key->flags &= MLKEM_FLAG_TYPE_SET;

        /* Establish parameters based on key type. */
        k = mlkemkey_get_k(key);
#ifdef WOLFSSL_CHECK_MEM_ZERO
        if (k != 0) {
            mlkemkey_hash_memzero_add(key);
        }
#endif
        if (k == 0) {
            ret = NOT_COMPILED_IN;
        }
        else {
#ifndef WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM
            eSz = (size_t)(k * MLKEM_N) * sizeof(sword16);
#elif !defined(WC_MLKEM_FAULT_HARDEN)
            eSz = (size_t)MLKEM_N * sizeof(sword16);
#else
            eSz = (size_t)(MLKEM_N + 2 * k * MLKEM_NOISE_FP_N) *
                sizeof(sword16);
#endif
        }
        if ((ret == 0) && hadPriv) {
            /* Do not write the new key over the old one. */
#ifndef WOLFSSL_MLKEM_DYNAMIC_KEYS
            ForceZero(key->priv, (size_t)k * MLKEM_N * sizeof(sword16));
#endif
            ForceZero(key->z, sizeof(key->z));
            mlkemkey_wipe_seed(key);
        }
    }

#ifndef WOLFSSL_NO_MALLOC
    if (ret == 0) {
        /* Allocate dynamic memory for matrix and error vector. */
#ifndef WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM
#ifndef WOLFSSL_MLKEM_CACHE_A
        /* e (v) | a (m) */
        e = (sword16*)XMALLOC((size_t)((k + 1) * k * MLKEM_N) * sizeof(sword16),
            key->heap, DYNAMIC_TYPE_TMP_BUFFER);
#else
        /* e (v) */
        e = (sword16*)XMALLOC((size_t)(k * MLKEM_N) * sizeof(sword16),
            key->heap, DYNAMIC_TYPE_TMP_BUFFER);
#endif
#else
        /* e (p) - matrix A is generated a polynomial at a time into it. */
    #ifdef WC_MLKEM_NONBLOCK
        if ((key->nb != NULL) && (key->nb->work != NULL)) {
            /* Resume: reuse the noise scratch from the previous call. */
            e = (sword16*)key->nb->work;
        }
        else
    #endif
        {
            e = (sword16*)XMALLOC(eSz, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        #ifdef WC_MLKEM_NONBLOCK
            if ((e != NULL) && (key->nb != NULL)) {
                key->nb->work = e;
                key->nb->workSz = (word32)eSz;
            }
        #endif
        }
#endif
        if (e == NULL) {
            ret = MEMORY_E;
        }
    }
#endif
#ifdef WOLFSSL_MLKEM_DYNAMIC_KEYS
    /* The allocators discard what the buffers hold, so a resumed non-blocking
     * call must keep the vectors the first call allocated. */
#ifdef WC_MLKEM_NONBLOCK
    if ((ret == 0) && ((key->nb == NULL) || (key->nb->state == 0)))
#else
    if (ret == 0)
#endif
    {
        ret = mlkemkey_alloc_priv(key, (unsigned int)k);
        if (ret == 0) {
            ret = mlkemkey_alloc_pub(key, (unsigned int)k);
        }
#ifdef WOLFSSL_MLKEM_CACHE_A
        if (ret == 0) {
            ret = mlkemkey_alloc_a(key, (unsigned int)k);
        }
#endif
    }
#endif
    if (ret == 0) {
        const byte* d = rand;

#ifdef WOLFSSL_MLKEM_CACHE_A
        a = key->a;
#elif !defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM)
        /* Matrix A allocated at end of error vector. */
        a = e + (k * MLKEM_N);
#endif
#if defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM) && defined(WC_MLKEM_FAULT_HARDEN)
        fp = e + MLKEM_N;
#endif

#if defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_ML_KEM)
        if (key->type & MLKEM_KYBER)
#endif
#ifdef WOLFSSL_MLKEM_KYBER
        {
            /* Expand 32 bytes of random to 64. */
            ret = MLKEM_HASH_G(&key->hash, d, WC_ML_KEM_SYM_SZ, NULL, 0, buf);
        }
#endif
#if defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_ML_KEM)
        else
#endif
#ifndef WOLFSSL_NO_ML_KEM
        {
            buf[0] = (byte)k;
            /* Expand 33 bytes of random to 64.
             * Alg 13: Step 1: (rho,sigma) <- G(d||k)
             */
            ret = MLKEM_HASH_G(&key->hash, d, WC_ML_KEM_SYM_SZ, buf, 1, buf);
        }
#endif
    }
#ifdef WC_MLKEM_FAULT_HARDEN
    if (ret == 0) {
        XMEMCPY(sigma, buf + WC_ML_KEM_SYM_SZ, WC_ML_KEM_SYM_SZ);
        /* sigma now holds the secret noise seed; register it (FAULT_HARDEN
         * build only, where sigma is its own stack buffer). */
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mlkem keygen sigma", sigma, sizeof(sigma));
#endif
        /* Check that correct data was copied and pointer was not faulted. */
        if (XMEMCMP(sigma, rho, WC_ML_KEM_SYM_SZ) == 0) {
            ret = BAD_COND_E;
        }
        /* Check that sigma is after rho - rho pointer may have been modified.
         */
        if (XMEMCMP(sigma, rho + WC_ML_KEM_SYM_SZ, WC_ML_KEM_SYM_SZ) != 0) {
            ret = BAD_COND_E;
        }
    }
#endif
    /* buf holds rho||sigma; sigma is the secret noise seed. Now that G() has
     * filled it, register buf before key generation so any later exit before
     * the ForceZero is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem keygen buf", buf, sizeof(buf));
#endif
    if (ret == 0) {
        const byte* z = rand + WC_ML_KEM_SYM_SZ;
        s = key->priv;
        t = key->pub;

        /* Cache the public seed for use in encapsulation and encoding public
         * key. */
        XMEMCPY(key->pubSeed, rho, WC_ML_KEM_SYM_SZ);
        /* Cache the z value for decapsulation and encoding private key. */
        XMEMCPY(key->z, z, sizeof(key->z));

        /* Initialize PRF for use in noise generation. */
        ret = mlkem_prf_reset(&key->prf);
    }
    if (ret == 0) {
#ifndef WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM
        /* Generate noise using PRF and the matrix A.
         * Alg 13: Steps 8-15: generate s and e
         * Alg 13: Steps 3-7
         */
        ret = mlkem_gen_noise_matrix(&key->prf, s, e, NULL, sigma, a, k, rho,
            0);
    }
#ifdef WC_MLKEM_FAULT_HARDEN
    if (ret == 0) {
        ret = mlkem_check_noise(s, k, e, k);
    }
#endif
    if (ret == 0) {
        /* Generate key pair from random data.
         * Alg 13: Steps 16-18.
         */
        ret = mlkem_keygen(s, t, e, a, k);
    }
    if (ret == 0) {
#else
        /* Generate noise s (Alg 13 Steps 8-11) and NTT it (Step 16). Both run
         * once; a non-blocking resume must not repeat them - get_noise would
         * overwrite s (key->priv) and the NTT would be applied twice. */
#ifdef WC_MLKEM_NONBLOCK
        if ((key->nb == NULL) || (key->nb->state == 0))
#endif
        {
#ifdef WC_MLKEM_FAULT_HARDEN
            int i;
#endif

            ret = mlkem_get_noise(&key->prf, k, s, NULL, NULL, sigma);
#ifdef WC_MLKEM_FAULT_HARDEN
            for (i = 0; (ret == 0) && (i < k); i++) {
                ret = mlkem_noise_fp_add(fp, i, s + i * MLKEM_N);
            }
#endif
            if (ret == 0) {
                mlkem_keygen_ntt_priv(s, k);
            }
#ifdef WC_MLKEM_NONBLOCK
            if ((ret == 0) && (key->nb != NULL)) {
                /* Yield after the prelude; the per-row loop resumes below. */
                key->nb->state = 1;
                key->nb->row = 0;
                ret = MP_WOULDBLOCK;
            }
#endif
        }
    }
    if (ret == 0) {
        /* Generate the public vector t one row at a time from A_hat, s_hat and
         * e. Alg 13 Steps 3-7, 12-15, 17-18. s is already NTT transformed; t
         * (key->pub) and s (key->priv) carry the result across yields. */
        int i;
        int i0 = 0;
#ifdef WC_MLKEM_NONBLOCK
        if (key->nb != NULL) {
            i0 = key->nb->row;
        }
#endif
        for (i = i0; (ret == 0) && (i < k); i++) {
            ret = mlkem_keygen_seeds_row(s, t, &key->prf, e, a, k, rho, sigma,
                i, fp);
#ifdef WC_MLKEM_NONBLOCK
            /* Yield per row so one slice is about a single row's work. */
            if ((key->nb != NULL) && (ret == 0) && (i + 1 < k)) {
                key->nb->row = (word16)(i + 1);
                ret = MP_WOULDBLOCK;
            }
#endif
        }
        if ((ret != 0)
#ifdef WC_MLKEM_NONBLOCK
            && (ret != WC_NO_ERR_TRACE(MP_WOULDBLOCK))
#endif
            ) {
            ForceZero(t, (size_t)k * MLKEM_N * sizeof(sword16));
        }
    }
    if (ret == 0) {
#endif
        /* Private and public key are set/available. */
        key->flags |= MLKEM_FLAG_PRIV_SET | MLKEM_FLAG_PUB_SET;
#ifdef WOLFSSL_MLKEM_CACHE_A
        key->flags |= MLKEM_FLAG_A_SET;
#endif
        /* Keep d for exporting the seed d||z. */
        XMEMCPY(key->d, rand, sizeof(key->d));
        key->flags |= MLKEM_FLAG_SEED_SET;
    }
    else if ((key != NULL) && (k != 0)
#ifdef WC_MLKEM_NONBLOCK
             && (ret != WC_NO_ERR_TRACE(MP_WOULDBLOCK))
#endif
             ) {
        /* Keygen failed after s and z were written; k is 0 until the
         * argument checks passed (ISO/IEC 19790:2012 7.9.7). A non-blocking
         * yield is not a failure, so it must not wipe the partial key. */
        mlkemkey_wipe_priv(key);
    }

    /* Zeroize the secret seed material in rho||sigma (sigma) before return. */
    ForceZero(buf, sizeof(buf));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(buf, sizeof(buf));
#endif
#ifdef WC_MLKEM_FAULT_HARDEN
    ForceZero(sigma, sizeof(sigma));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(sigma, sizeof(sigma));
#endif
#endif

#ifndef WOLFSSL_NO_MALLOC
    /* Free dynamic memory allocated in function. */
#ifdef WC_MLKEM_NONBLOCK
    if ((key != NULL) && (key->nb != NULL) &&
            (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
        /* Yielding: keep the noise scratch for the next call. */
    }
    else if ((key != NULL) && (key->nb != NULL)) {
        /* Final success or error: release the noise scratch, which the
         * context owns even when this call failed before picking it up, and
         * reset the context. */
        mlkemkey_nb_release(key);
    }
    else
#endif
    if (e != NULL) {
        ForceZero(e, eSz);
        XFREE(e, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }
#else
    /* e is a stack buffer holding the secret noise; zeroize it. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem keygen e", e, eSz);
#endif
    ForceZero(e, eSz);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(e, eSz);
#endif
#endif

/* ML-KEM, ML-DSA, SLH-DSA, LMS and XMSS were never FIPS approved before the v7
 * module, so this test stays gated on v7 and must never be widened to plain
 * HAVE_FIPS.  WOLFSSL_VALIDATE_MLKEM_KEYGEN opts a non-FIPS build in, off by
 * default. */
#if FIPS_VERSION3_GE(7,0,0) || defined(WOLFSSL_VALIDATE_MLKEM_KEYGEN)
#if defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
    #error "ML-KEM key generation needs encapsulate and decapsulate for the \
key-pair test required by ISO/IEC 19790:2012 sec 7.10.3.3"
#endif
    /* Test every new key pair: encapsulate with it, decapsulate with it, and
     * check the shared secrets match.  ISO/IEC 19790:2012 sec 7.10.3.3;
     * FIPS 140-3 IG 10.3.A Additional Comment 1 spells this test out for
     * FIPS 203.  Fixed `m` because this path takes no RNG, and a self-test
     * needs a working round trip, not an unpredictable one. */
    if (ret == 0) {
        WC_DECLARE_VAR(pct_ct, byte, WC_ML_KEM_MAX_CIPHER_TEXT_SIZE,
            key->heap);
        byte pct_ss1[WC_ML_KEM_SS_SZ];
        byte pct_ss2[WC_ML_KEM_SS_SZ];
        word32 pct_ctSz = 0;
        /* Fixed test pattern for the FIPS 203 Alg 17 `m` input; the value is
         * arbitrary - a PCT roundtrip does not require unpredictability. */
        static const byte pct_m[WC_ML_KEM_ENC_RAND_SZ] = {
            0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
            0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
            0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB,
            0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB
        };

        WC_ALLOC_VAR_EX(pct_ct, byte, WC_ML_KEM_MAX_CIPHER_TEXT_SIZE,
            key->heap, DYNAMIC_TYPE_TMP_BUFFER, ret = MEMORY_E);

        /* Zero and register the shared secrets up front so the leak checker
         * covers them for the whole block. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
        XMEMSET(pct_ss1, 0, sizeof(pct_ss1));
        XMEMSET(pct_ss2, 0, sizeof(pct_ss2));
        wc_MemZero_Add("mlkem pct ss1", pct_ss1, sizeof(pct_ss1));
        wc_MemZero_Add("mlkem pct ss2", pct_ss2, sizeof(pct_ss2));
        /* Register the ciphertext too, so an early exit added later between
         * here and the ForceZero below is caught the same way. */
        if (WC_VAR_OK(pct_ct))
            wc_MemZero_Add("mlkem pct ct", pct_ct,
                WC_ML_KEM_MAX_CIPHER_TEXT_SIZE);
#endif
        if (ret == 0)
            ret = wc_MlKemKey_CipherTextSize(key, &pct_ctSz);

        if (ret == 0)
            ret = wc_MlKemKey_EncapsulateWithRandom(key, pct_ct, pct_ss1,
                pct_m, (int)sizeof(pct_m));

        if (ret == 0)
            ret = wc_MlKemKey_Decapsulate(key, pct_ss2, pct_ct, pct_ctSz);

        if (ret == 0) {
            if (XMEMCMP(pct_ss1, pct_ss2, WC_ML_KEM_SS_SZ) != 0)
                ret = ML_KEM_PCT_E;
        }

        ForceZero(pct_ss1, sizeof(pct_ss1));
        ForceZero(pct_ss2, sizeof(pct_ss2));
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(pct_ss1, sizeof(pct_ss1));
        wc_MemZero_Check(pct_ss2, sizeof(pct_ss2));
#endif
        if (WC_VAR_OK(pct_ct)) {
            ForceZero(pct_ct, WC_ML_KEM_MAX_CIPHER_TEXT_SIZE);
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            /* Must run before the free, or the registration outlives the
             * allocation. */
            wc_MemZero_Check(pct_ct, WC_ML_KEM_MAX_CIPHER_TEXT_SIZE);
        #endif
        }

        WC_FREE_VAR_EX(pct_ct, key->heap, DYNAMIC_TYPE_TMP_BUFFER);

        /* Free a key that failed or could not finish the test.
         * ISO/IEC 19790:2012 sec 7.10.3.3: every generated key pair is tested. */
        if (ret != 0) {
            int freeRet = wc_MlKemKey_Free(key);
            if (freeRet != 0)
                ret = freeRet;
        }
    }
#endif /* FIPS v7 or WOLFSSL_VALIDATE_MLKEM_KEYGEN */

    if ((key != NULL) && (k != 0)) {
        mlkemkey_hash_wipe(&key->hash, 0);
        mlkemkey_hash_wipe(&key->prf, 1);
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        mlkemkey_hash_memzero_check(key);
    #endif
    }

    return ret;
#endif /* WOLF_CRYPTO_CB_ONLY_MLKEM */
}

/**
 * Export the seed d||z the ML-KEM private key was generated from.
 *
 * @param  [in]       key      ML-KEM key object.
 * @param  [out]      seed     Buffer to hold the seed.
 * @param  [in, out]  seedLen  On in, size of buffer in bytes.
 *                             On out, WC_ML_KEM_MAKEKEY_RAND_SZ.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a parameter is NULL.
 * @return  MISSING_KEY when the key holds no seed.
 * @return  BUFFER_E when seedLen is less than WC_ML_KEM_MAKEKEY_RAND_SZ.
 */
int wc_MlKemKey_ExportSeed(MlKemKey* key, unsigned char* seed,
    word32* seedLen)
{
    int ret = 0;

    if ((key == NULL) || (seed == NULL) || (seedLen == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    else if ((key->flags & MLKEM_FLAG_SEED_SET) == 0) {
        ret = MISSING_KEY;
    }
    else if (*seedLen < WC_ML_KEM_MAKEKEY_RAND_SZ) {
        *seedLen = WC_ML_KEM_MAKEKEY_RAND_SZ;
        ret = BUFFER_E;
    }
    else {
        XMEMCPY(seed, key->d, WC_ML_KEM_SYM_SZ);
        XMEMCPY(seed + WC_ML_KEM_SYM_SZ, key->z, WC_ML_KEM_SYM_SZ);
        *seedLen = WC_ML_KEM_MAKEKEY_RAND_SZ;
    }

    return ret;
}
#endif /* !WOLFSSL_MLKEM_NO_MAKE_KEY */

/******************************************************************************/

/**
 * Get the size in bytes of cipher text for key.
 *
 * @param  [in]   key  ML-KEM key object.
 * @param  [out]  len  Length of cipher text in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or len is NULL.
 * @return  NOT_COMPILED_IN when key type is not supported.
 */
int wc_MlKemKey_CipherTextSize(MlKemKey* key, word32* len)
{
    int ret = 0;

    /* Validate parameters. */
    if ((key == NULL) || (len == NULL)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        /* Return in 'len' size of the cipher text for the type of this key. */
        switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        case WC_ML_KEM_512:
            *len = WC_ML_KEM_512_CIPHER_TEXT_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        case WC_ML_KEM_768:
            *len = WC_ML_KEM_768_CIPHER_TEXT_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        case WC_ML_KEM_1024:
            *len = WC_ML_KEM_1024_CIPHER_TEXT_SIZE;
            break;
    #endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    #ifdef WOLFSSL_KYBER512
        case KYBER512:
            *len = KYBER512_CIPHER_TEXT_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER768
        case KYBER768:
            *len = KYBER768_CIPHER_TEXT_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER1024
        case KYBER1024:
            *len = KYBER1024_CIPHER_TEXT_SIZE;
            break;
    #endif
#endif
        default:
            /* No other values supported. */
            ret = NOT_COMPILED_IN;
            break;
        }
    }

    return ret;
}

/**
 * Size of a shared secret in bytes. Always WC_ML_KEM_SS_SZ.
 *
 * @param  [in]   key  ML-KEM key object. Not used.
 * @param  [out]  len  Size of the shared secret created with a ML-KEM key.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when len is NULL.
 */
int wc_MlKemKey_SharedSecretSize(MlKemKey* key, word32* len)
{
    int ret = 0;

    if (len == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else {
        *len = WC_ML_KEM_SS_SZ;
    }

    (void)key;
    return ret;
}

#if !defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
#ifndef WOLF_CRYPTO_CB_ONLY_MLKEM
/* Encrypt a message to cipher text with the encryption key.
 *
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE, m, r)
 * Uses the encryption key to encrypt a plaintext message using the randomness
 * r.
 *   1: N <- 0
 *   2: t_hat <- ByteDecode_12(ek_PKE[0:384k])
 *                                   > run ByteDecode_12 k times to decode t_hat
 *   3: rho <- ek_PKE[384k : 384k + 32]
 *                                            > extract 32-byte seed from ek_PKE
 *   4-8: generate matrix A_hat
 *   9-12: generate y
 *   13-16: generate e_1
 *   17: generate e_2
 *   18-19: calculate u
 *   20: mu <- Decompress_1(ByteDecode_1(m))
 *   21: calculate v
 *   22: c_1 <- ByteEncode_d_u(Compress_d_u(u))
 *                                 > run ByteEncode_d_u and Compress_d_u k times
 *   23: c_2 <- ByteEncode_d_v(Compress_d_v(v))
 *   24: return c <- (c_1||c_2)
 *
 * @param  [in]      key   ML-KEM key object.
 * @param  [in]      m     Random bytes.
 * @param  [in]      r     Seed to feed to PRF when generating y, e1 and e2.
 * @param  [out]     c     Calculated cipher text. Unused when comparing.
 * @param  [in]      cmp   Cipher text to compare against. May be NULL.
 * @param  [out]     fail  Set to 0 on a match and -1 on a mismatch, once every
 *                         block is compared. Only used when cmp is not NULL.
 * @param  [in]      jct   Cipher text to derive J(z || c) from. May be NULL.
 * @param  [in]      jctSz Length of jct in bytes.
 * @param  [out]     jss   J(z || c) when it was derived with the matrix.
 * @param  [out]     jSet  Set to 1 when jss was written. Not NULL when jct is
 *                         not NULL.
 *                         Decapsulation passes jSet, or cmp with small memory,
 *                         which skips the noise check as an error there would
 *                         be a plaintext-checking oracle.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when cmp is not NULL and comparing is not compiled in.
 * @return  BAD_COND_E when fault attack detected.
 * @return  NOT_COMPILED_IN when key type is not supported.
 */
static int mlkemkey_encapsulate(MlKemKey* key, const byte* m, byte* r, byte* c,
    const byte* cmp, int* fail, const byte* jct, word32 jctSz, byte* jss,
    int* jSet)
{
    int ret = 0;
    sword16* a = NULL;
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
    sword16* mu = NULL;
    sword16* e1 = NULL;
    sword16* e2 = NULL;
#endif
    unsigned int k = 0;
    unsigned int compVecSz = 0;
#ifndef WOLFSSL_NO_MALLOC
    sword16* y = NULL;
    size_t yAllocSz = 0;
#else
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
    sword16 y[((WC_ML_KEM_MAX_K + 3) * WC_ML_KEM_MAX_K + 3) * MLKEM_N];
#elif !defined(WC_MLKEM_FAULT_HARDEN)
    sword16 y[(WC_ML_KEM_MAX_K + 2) * MLKEM_N];
#else
    sword16 y[(WC_ML_KEM_MAX_K + 2) * MLKEM_N +
              (2 * WC_ML_KEM_MAX_K + 1) * MLKEM_NOISE_FP_N];
#endif
#ifdef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
    byte block[MLKEM_MAX_COMP_POLY_SZ];
#endif
#endif
#endif
    sword16* u = 0;
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
    sword16* v = 0;
#else
    /* Noise fingerprints, kept after a when hardened against faults. */
    sword16* fp = NULL;
    /* Matrix A from key generation, when it was kept. */
#ifdef WOLFSSL_MLKEM_CACHE_A
    const sword16* cachedA = ((key->flags & MLKEM_FLAG_A_SET) != 0) ?
        key->a : NULL;
    /* A decoded key has no cached matrix, so keep the one generated here. */
    sword16* fillA = NULL;
#else
    const sword16* cachedA = NULL;
    sword16* fillA = NULL;
#endif
#endif

    /* Establish parameters based on key type. */
    switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
#ifdef WOLFSSL_WC_ML_KEM_512
    case WC_ML_KEM_512:
        k = WC_ML_KEM_512_K;
        compVecSz = WC_ML_KEM_512_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#ifdef WOLFSSL_WC_ML_KEM_768
    case WC_ML_KEM_768:
        k = WC_ML_KEM_768_K;
        compVecSz = WC_ML_KEM_768_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#ifdef WOLFSSL_WC_ML_KEM_1024
    case WC_ML_KEM_1024:
        k = WC_ML_KEM_1024_K;
        compVecSz = WC_ML_KEM_1024_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
#ifdef WOLFSSL_KYBER512
    case KYBER512:
        k = KYBER512_K;
        compVecSz = KYBER512_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#ifdef WOLFSSL_KYBER768
    case KYBER768:
        k = KYBER768_K;
        compVecSz = KYBER768_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#ifdef WOLFSSL_KYBER1024
    case KYBER1024:
        k = KYBER1024_K;
        compVecSz = KYBER1024_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#endif
    default:
        /* No other values supported. */
        ret = NOT_COMPILED_IN;
        break;
    }
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
    if ((ret == 0) && (cmp != NULL)) {
        ret = BAD_FUNC_ARG;
    }
#endif
#ifdef WOLFSSL_MLKEM_CACHE_A
    /* The noise and matrix are generated apart around the cached matrix. */
    jct = NULL;
#endif
#if defined(WOLFSSL_NO_ML_KEM) || defined(WOLFSSL_MLKEM_NO_DECAPSULATE) || \
    defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM)
    /* J(z || c) is only derived here for ML-KEM decapsulation. */
    (void)jct;
    (void)jctSz;
    (void)jss;
    (void)jSet;
#endif

#ifndef WOLFSSL_NO_MALLOC
    if (ret == 0) {
        /* Allocate dynamic memory for all matrices, vectors and polynomials. */
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
        yAllocSz = ((k + 3) * k + 3) * MLKEM_N * sizeof(sword16);
#else
        yAllocSz = (k + 2) * MLKEM_N * sizeof(sword16);
    #ifdef WC_MLKEM_FAULT_HARDEN
        if (cmp == NULL) {
            yAllocSz += (2 * k + 1) * MLKEM_NOISE_FP_N * sizeof(sword16);
        }
    #endif
        if (cmp != NULL) {
            /* One block of cipher text to compare against. */
            yAllocSz += MLKEM_MAX_COMP_POLY_SZ;
        }
#endif
    #ifdef WC_MLKEM_NONBLOCK
        if ((key->nb != NULL) && (key->nb->work != NULL)) {
            /* Resume: reuse the working vectors from the previous call. */
            y = (sword16*)key->nb->work;
        }
        else
    #endif
        {
            y = (sword16*)XMALLOC(yAllocSz, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        #ifdef WC_MLKEM_NONBLOCK
            if ((y != NULL) && (key->nb != NULL)) {
                key->nb->work = y;
                key->nb->workSz = (word32)yAllocSz;
            }
        #endif
        }
        if (y == NULL) {
            ret = MEMORY_E;
        }
    }
#endif

#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
    if (ret == 0) {
        /* Assign allocated dynamic memory to pointers.
         * y (b) | a (m) | mu (p) | e1 (p) | e2 (v) | u (v) | v (p) */
        a  = y  + MLKEM_N * k;
        mu = a  + MLKEM_N * k * k;
        e1 = mu + MLKEM_N;
        e2 = e1 + MLKEM_N * k;

        /* Convert msg to a polynomial.
         * Step 20: mu <- Decompress_1(ByteDecode_1(m)) */
        MLKEM_ARM64_SVR(ret = mlkem_from_msg(mu, m));
    }
    if (ret == 0) {
        /* Initialize the PRF for use in the noise generation. */
        ret = mlkem_prf_reset(&key->prf);
    }
    if (ret == 0) {
    #ifdef WOLFSSL_MLKEM_CACHE_A
        /* Generate noise using PRF.
         * Steps 9-17: generate y, e_1, e_2
         * Without the cached matrix, it is generated with the matrix. */
        ret = mlkem_get_noise(&key->prf, (int)k, y, e1, e2, r);
    #endif
    }
    #ifdef WOLFSSL_MLKEM_CACHE_A
    if ((ret == 0) && ((key->flags & MLKEM_FLAG_A_SET) == 0)) {
        sword16* fillA = key->a;

        if (fillA != NULL) {
            ret = mlkem_gen_matrix(&key->prf, fillA, (int)k, key->pubSeed, 0);
        }
        if ((ret == 0) && (fillA != NULL)) {
            key->flags |= MLKEM_FLAG_A_SET;
        }
    }
    if ((ret == 0) && ((key->flags & MLKEM_FLAG_A_SET) != 0)) {
        unsigned int i;
        /* Transpose matrix.
         *   Steps 4-8: generate matrix A_hat (from original) */
        for (i = 0; i < k; i++) {
            unsigned int j;
            for (j = 0; j < k; j++) {
                XMEMCPY(&a[(i * k + j) * MLKEM_N],
                        &key->a[(j * k + i) * MLKEM_N],
                        MLKEM_N * 2);
            }
        }
    }
    else
    #endif /* WOLFSSL_MLKEM_CACHE_A */
#if !defined(WOLFSSL_NO_ML_KEM) && !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
    if ((ret == 0) && (jct != NULL)) {
        /* Generate the noise and transposed matrix, and derive J(z || c)
         * with them.
         *   Steps 9-17: generate y, e_1, e_2
         *   Step 4-8: generate matrix A_hat
         *   FIPS 203, Algorithm 18, Step 7: K_bar <- J(z || c) */
        ret = mlkem_gen_noise_matrix_derive_secret(&key->prf, y, e1, e2, r,
            a, (int)k, key->pubSeed, 1, key->z, jct, jctSz, jss);
        if (ret == 0) {
            *jSet = 1;
        }
    }
    else
#endif
    if (ret == 0) {
    #ifndef WOLFSSL_MLKEM_CACHE_A
        /* Generate the noise and transposed matrix.
         *   Steps 9-17: generate y, e_1, e_2
         *   Step 4-8: generate matrix A_hat */
        ret = mlkem_gen_noise_matrix(&key->prf, y, e1, e2, r, a, (int)k,
            key->pubSeed, 1);
    #else
        /* Generate the transposed matrix.
         *   Step 4-8: generate matrix A_hat */
        ret = mlkem_gen_matrix(&key->prf, a, (int)k, key->pubSeed, 1);
    #endif
    }
#ifdef WC_MLKEM_FAULT_HARDEN
    if ((ret == 0) && (jSet == NULL)) {
        ret = mlkem_check_noise(y, (int)k, e1, (int)k + 1);
    }
#endif
    if (ret == 0) {
        /* Assign remaining allocated dynamic memory to pointers.
         * y (b) | a (m) | mu (p) | e1 (p) | e2 (v) | u (v) | v (p) */
        u  = e2 + MLKEM_N;
        v  = u  + MLKEM_N * k;

        /* Perform encapsulation maths.
         *   Steps 18-19, 21: calculate u and v */
        ret = mlkem_encapsulate(key->pub, u, v, a, y, e1, e2, mu, (int)k);
    }
#else /* WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM */
    if (ret == 0) {
        /* Assign allocated dynamic memory to pointers.
         * y (v) | u (p) | a (p) [| fp or block] */
        u = y + MLKEM_N * k;
        a = u + MLKEM_N;
#ifdef WC_MLKEM_FAULT_HARDEN
        fp = (cmp == NULL) ? a + MLKEM_N : NULL;
#endif
    }
    /* Steps 9-12: generate y and transform it. Both run once; a non-blocking
     * resume must not repeat them, as the NTT would be applied twice. */
#ifdef WC_MLKEM_NONBLOCK
    if ((ret == 0) && ((key->nb == NULL) || (key->nb->encState == 0)))
#else
    if (ret == 0)
#endif
    {
#ifdef WC_MLKEM_FAULT_HARDEN
        unsigned int i;
#endif

        /* Initialize the PRF for use in the noise generation. */
        ret = mlkem_prf_reset(&key->prf);
        if (ret == 0) {
            /* Generate noise using PRF.
             * Steps 9-12: generate y */
            ret = mlkem_get_noise(&key->prf, (int)k, y, NULL, NULL, r);
        }
#ifdef WC_MLKEM_FAULT_HARDEN
        for (i = 0; (ret == 0) && (fp != NULL) && (i < k); i++) {
            ret = mlkem_noise_fp_add(fp, (int)i, y + i * MLKEM_N);
        }
#endif
        if (ret == 0) {
            mlkem_encapsulate_ntt_y(y, (int)k);
        }
#ifdef WC_MLKEM_NONBLOCK
        if ((ret == 0) && (key->nb != NULL)) {
            key->nb->encState = 1;
            key->nb->row = 0;
            key->nb->cmpFail = 0;
            ret = MP_WOULDBLOCK;
        }
#endif
    }
    if (ret == 0) {
        byte* cb = c;
        int cmpFail = 0;
        int* cmpFailP = &cmpFail;
        unsigned int i;
        unsigned int i0 = 0;

        if (cmp != NULL) {
            /* Cipher text is compared a block at a time as it is calculated. */
#ifndef WOLFSSL_NO_MALLOC
            cb = (byte*)(a + MLKEM_N);
#elif !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
            cb = block;
#else
            ret = BAD_FUNC_ARG;
#endif
        }
#ifdef WOLFSSL_MLKEM_CACHE_A
        if (cachedA == NULL) {
            fillA = key->a;
        }
#endif
#ifdef WC_MLKEM_NONBLOCK
        if (key->nb != NULL) {
            /* The row cursor and the compare result so far survive yields. */
            i0 = key->nb->row;
            cmpFailP = &key->nb->cmpFail;
        }
#endif

        /* Perform encapsulation maths and encode the cipher text.
         *   Steps 13-16, 18-19, 22: one row of u per call when non-blocking */
#ifdef WC_MLKEM_NONBLOCK
        if ((key->nb == NULL) || (key->nb->encState == 1))
#endif
        {
            for (i = i0; (ret == 0) && (i < k); i++) {
                ret = mlkem_encapsulate_seeds_row(&key->prf, cb, cmp, cmpFailP,
                    u, a, y, (int)k, key->pubSeed, r, cachedA, fillA, (int)i,
                    fp);
#ifdef WC_MLKEM_NONBLOCK
                /* Yield per row; the last row hands over to the v phase. */
                if ((key->nb != NULL) && (ret == 0)) {
                    key->nb->row = (word16)(i + 1);
                    if (i + 1 == k) {
                        key->nb->encState = 2;
                    }
                    ret = MP_WOULDBLOCK;
                }
#endif
            }
        }
        /*   Steps 17, 20-21, 23-24: e_2, the message, v and c_2 */
        if (ret == 0) {
            ret = mlkem_encapsulate_seeds_tail(key->pub, &key->prf, cb, cmp,
                fail, *cmpFailP, u, a, y, (int)k, m, r, fp);
        }
#ifdef WOLFSSL_MLKEM_CACHE_A
        if ((ret == 0) && (fillA != NULL)) {
            key->flags |= MLKEM_FLAG_A_SET;
        }
#endif
        ForceZero(&cmpFail, sizeof(cmpFail));
    }
    (void)compVecSz;
#endif /* WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM */

#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
    if (ret == 0) {
        byte* c1 = c;
        byte* c2 = c + compVecSz;

    #if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
        if (k == WC_ML_KEM_512_K) {
            /* Step 22: c_1 <- ByteEncode_d_u(Compress_d_u(u))
             * Step 23: c_2 <- ByteEncode_d_v(Compress_d_v(v)) */
            MLKEM_ARM64_SVR({
                ret = mlkem_vec_compress_10(c1, u, k);
                if (ret == 0)
                    ret = mlkem_compress_4(c2, v);
            });
            /* Step 24: return c <- (c_1||c_2) */
        }
    #endif
    #if defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
        if (k == WC_ML_KEM_768_K) {
            /* Step 22: c_1 <- ByteEncode_d_u(Compress_d_u(u))
             * Step 23: c_2 <- ByteEncode_d_v(Compress_d_v(v)) */
            MLKEM_ARM64_SVR({
                ret = mlkem_vec_compress_10(c1, u, k);
                if (ret == 0)
                    ret = mlkem_compress_4(c2, v);
            });
            /* Step 24: return c <- (c_1||c_2) */
        }
    #endif
    #if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
        if (k == WC_ML_KEM_1024_K) {
            /* Step 22: c_1 <- ByteEncode_d_u(Compress_d_u(u))
             * Step 23: c_2 <- ByteEncode_d_v(Compress_d_v(v)) */
            MLKEM_ARM64_SVR({
                ret = mlkem_vec_compress_11(c1, u, k);
                if (ret == 0)
                    ret = mlkem_compress_5(c2, v);
            });
            /* Step 24: return c <- (c_1||c_2) */
        }
    #endif
    }
    (void)fail;
#endif /* !WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM */

#ifndef WOLFSSL_NO_MALLOC
    /* Dispose of dynamic memory allocated in function. The buffer holds secret
     * material: y (ephemeral noise) and, in the default layout, mu (message
     * polynomial) and e1/e2 (noise vectors). Zeroize the whole allocation
     * before release - FIPS 203 section 3.3. */
#ifdef WC_MLKEM_NONBLOCK
    if ((key->nb != NULL) && (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
        /* Yielding: keep the working vectors for the next call. */
    }
    else if (key->nb != NULL) {
        /* Final success or error: release the working vectors, which the
         * context owns even when this call failed before picking them up,
         * and reset the cursor. The caller resets the rest. */
        if (key->nb->work != NULL) {
            ForceZero(key->nb->work, key->nb->workSz);
            XFREE(key->nb->work, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        }
        key->nb->work = NULL;
        key->nb->workSz = 0;
        key->nb->encState = 0;
        key->nb->cmpFail = 0;
        key->nb->row = 0;
    }
    else
#endif
    {
        if (y != NULL) {
            ForceZero(y, yAllocSz);
            XFREE(y, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }
#else
    /* y is a stack buffer holding secret noise/message material; zeroize it. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem encrypt y", y, sizeof(y));
#endif
    ForceZero(y, sizeof(y));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(y, sizeof(y));
#endif
#if defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM) && \
    !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)
    /* block holds cipher text re-encapsulated from the secret message. */
    if (cmp != NULL) {
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mlkem encrypt block", block, sizeof(block));
    #endif
        ForceZero(block, sizeof(block));
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(block, sizeof(block));
    #endif
    }
#endif
#endif

    return ret;
}
#endif /* !WOLF_CRYPTO_CB_ONLY_MLKEM */
#endif

static int wc_mlkemkey_check_h(MlKemKey* key)
{
    int ret = 0;

    /* If public hash (h) is not stored against key, calculate it
     * (fields set explicitly instead of using decode).
     * Step 1: ... H(ek)...
     */
    if ((key->flags & MLKEM_FLAG_H_SET) == 0) {
    #ifndef WOLFSSL_NO_MALLOC
        byte* pubKey = NULL;
        word32 pubKeyLen;
    #else
        byte pubKey[WC_ML_KEM_MAX_PUBLIC_KEY_SIZE];
        word32 pubKeyLen;
    #endif

        /* Determine how big an encoded public key will be. */
        ret = wc_MlKemKey_PublicKeySize(key, &pubKeyLen);
        if (ret == 0) {
    #ifndef WOLFSSL_NO_MALLOC
            /* Allocate dynamic memory for encoded public key. */
            pubKey = (byte*)XMALLOC(pubKeyLen, key->heap,
                DYNAMIC_TYPE_TMP_BUFFER);
            if (pubKey == NULL) {
                ret = MEMORY_E;
            }
        }
        if (ret == 0) {
    #endif
            /* Encode public key - h is hash of encoded public key. */
            ret = wc_MlKemKey_EncodePublicKey(key, pubKey, pubKeyLen);
        }
    #ifndef WOLFSSL_NO_MALLOC
        /* Dispose of encoded public key. */
        XFREE(pubKey, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    #endif
    }

    return ret;
}

#ifndef WOLFSSL_MLKEM_NO_ENCAPSULATE
/**
 * Encapsulate with random number generator and derive secret.
 *
 * FIPS 203, Algorithm 20: ML-KEM.Encaps(ek)
 * Uses the encapsulation key to generate a shared secret key and an associated
 * ciphertext.
 *   1: m <- B_32                                         > m is 32 random bytes
 *   2: if m == NULL then
 *   3:     return falsum
 *   4: end if
 *   5: (K,c) <- ML-KEM.Encaps_internal(ek,m)
 *                                        > run internal encapsulation algorithm
 *   6: return (K,c)
 *
 * @param  [in]   key  ML-KEM key object.
 * @param  [out]  ct   Cipher text.
 * @param  [out]  ss   Shared secret generated.
 * @param  [in]   rng  Random number generator.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key, ct, ss or rng is NULL.
 * @return  BAD_STATE_E when public key not set.
 * @return  NOT_COMPILED_IN when key type is not supported.
 * @return  MEMORY_E when dynamic memory allocation failed.
 * @return  BAD_COND_E when fault attack detected.
 */
int wc_MlKemKey_Encapsulate(MlKemKey* key, unsigned char* ct, unsigned char* ss,
    WC_RNG* rng)
{
#ifndef WC_NO_RNG
    int ret = 0;
    unsigned char m[WC_ML_KEM_ENC_RAND_SZ];
#ifdef WOLF_CRYPTO_CB
    word32 ctlen = 0;
#endif

    /* Validate parameters. */
    if ((key == NULL) || (ct == NULL) || (ss == NULL) || (rng == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    else if (((key->flags & MLKEM_FLAG_PUB_SET) == 0) &&
             !MLKEM_KEY_ON_DEVICE(key)) {
        ret = BAD_STATE_E;
    }

#ifdef WOLF_CRYPTO_CB
    if (ret == 0) {
        ret = wc_MlKemKey_CipherTextSize(key, &ctlen);
    }
#ifndef WOLF_CRYPTO_CB_FIND
    if ((ret == 0) && (key->devId != INVALID_DEVID)) {
#else
    if (ret == 0) {
#endif
        ret = wc_CryptoCb_PqcEncapsulate(ct, ctlen, ss, WC_ML_KEM_SS_SZ, rng,
            WC_PQC_KEM_TYPE_MLKEM, key);
        if (ret == WC_NO_ERR_TRACE(WC_PENDING_E))
            ret = BAD_STATE_E; /* async unsupported for KEM encaps */
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
        ret = 0;
    }
#endif
    /* Only software needs a local public key. */
    if ((ret == 0) && ((key->flags & MLKEM_FLAG_PUB_SET) == 0)) {
        ret = BAD_STATE_E;
    }

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_MLKEM) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_MLKEM_NONBLOCK) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLKEM)
    if ((ret == 0) && (key->asyncDev.marker == WOLFSSL_ASYNC_MARKER_MLKEM) &&
            (key->nb != NULL)) {
        if (wc_AsyncSwInit(&key->asyncDev, ASYNC_SW_MLKEM_ENCAP)) {
            WC_ASYNC_SW* sw = &key->asyncDev.sw;
            sw->mlkemEncap.key = key;
            sw->mlkemEncap.ct = ct;
            sw->mlkemEncap.ss = ss;
            sw->mlkemEncap.rng = rng;
            return WC_PENDING_E;
        }
    }
#endif

    if (ret == 0) {
#ifdef WC_MLKEM_NONBLOCK
        if ((key->nb != NULL) && (key->nb->op == MLKEM_NB_OP_ENCAP) &&
                (key->nb->arg == ct) && key->nb->fromRng) {
            /* Resume: reuse the randomness drawn on the first call so each
             * resumed phase produces the same ciphertext and secret. Only an
             * encapsulation started here: one started with a caller's m is
             * not this operation. */
            XMEMCPY(m, key->nb->rand, sizeof(m));
        }
        else
#endif
        {
        /* Generate seed for use with PRFs.
         * Step 1: m is 32 random bytes
         */
        ret = wc_RNG_GenerateBlock(rng, m, sizeof(m));
        }
        /* m now holds the encapsulation randomness (the shared secret is
         * derived from it); register before the encapsulate call. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mlkem encapsulate m", m, sizeof(m));
#endif
        /* Step 2: ret is not zero when m == NULL. */
    }
    if (ret == 0) {
        /* Encapsulate with the random.
         * Step 5: run internal encapsulation algorithm
         */
        ret = wc_MlKemKey_EncapsulateWithRandom(key, ct, ss, m, sizeof(m));
#ifdef WC_MLKEM_NONBLOCK
        if ((key->nb != NULL) && (ret == WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
            key->nb->fromRng = 1;
        }
#endif
    }

    /* Zeroize the random message seed before return - it is the encapsulation
     * randomness from which the shared secret is derived (FIPS 203 Alg 17). */
    ForceZero(m, sizeof(m));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(m, sizeof(m));
#endif

    /* Step 3: return ret != 0 on falsum or internal key generation failure. */
    return ret;
#else
    (void)key;
    (void)ct;
    (void)ss;
    (void)rng;
    return NOT_COMPILED_IN;
#endif /* WC_NO_RNG */
}

/**
 * Encapsulate with random data and derive secret.
 *
 * FIPS 203, Algorithm 17: ML-KEM.Encaps_internal(ek, m)
 * Uses the encapsulation key and randomness to generate a key and an associated
 * ciphertext.
 *   Step 1: (K,r) <- G(m||H(ek))
 *                                 > derive shared secret key K and randomness r
 *   Step 2: c <- K-PKE.Encrypt(ek, m, r)
 *                                     > encrypt m using K-PKE with randomness r
 *   Step 3: return (K,c)
 *
 * @param  [in]   key   ML-KEM key object.
 * @param  [out]  ct    Cipher text.
 * @param  [out]  ss    Shared secret generated.
 * @param  [in]   rand  Random bytes.
 * @param  [in]   len   Length of random bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key, ct, ss or rand is NULL.
 * @return  BUFFER_E when len is not WC_ML_KEM_ENC_RAND_SZ.
 * @return  BAD_STATE_E when public key not set.
 * @return  NOT_COMPILED_IN when key type is not supported.
 * @return  MEMORY_E when dynamic memory allocation failed.
 * @return  BAD_COND_E when fault attack detected.
 */
int wc_MlKemKey_EncapsulateWithRandom(MlKemKey* key, unsigned char* ct,
    unsigned char* ss, const unsigned char* rand, int len)
{
#ifdef WOLF_CRYPTO_CB_ONLY_MLKEM
    /* Validate as the software path does, so the reported error stays the
     * same for a bad call. */
    if ((key == NULL) || (ct == NULL) || (ss == NULL) || (rand == NULL)) {
        return BAD_FUNC_ARG;
    }
    if (len != WC_ML_KEM_ENC_RAND_SZ) {
        return BUFFER_E;
    }
    if ((key->flags & MLKEM_FLAG_PUB_SET) == 0) {
        return BAD_STATE_E;
    }
    return NO_VALID_DEVID;
#else
#ifdef WOLFSSL_MLKEM_KYBER
    byte msg[WC_ML_KEM_SYM_SZ];
#endif
    byte kr[2 * WC_ML_KEM_SYM_SZ + 1];
    int ret = 0;
    word32 ctSz = 0;
#ifdef WOLFSSL_MLKEM_KYBER
    unsigned int cSz = 0;
#endif

    /* msg (Kyber only) and kr hold secret encapsulation material; baseline-zero
     * and register up front (single-exit function) so any later exit before the
     * ForceZero is covered. */
#if defined(WOLFSSL_MLKEM_KYBER) && defined(WOLFSSL_CHECK_MEM_ZERO)
    XMEMSET(msg, 0, sizeof(msg));
    wc_MemZero_Add("mlkem encapsulate msg", msg, sizeof(msg));
#endif
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(kr, 0, sizeof(kr));
    wc_MemZero_Add("mlkem encapsulate kr", kr, sizeof(kr));
    if (key != NULL) {
        mlkemkey_hash_memzero_add(key);
    }
#endif
    /* Validate parameters. */
    if ((key == NULL) || (ct == NULL) || (ss == NULL) || (rand == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && (len != WC_ML_KEM_ENC_RAND_SZ)) {
        ret = BUFFER_E;
    }
#ifdef WC_MLKEM_NONBLOCK
    if (ret == 0) {
        /* Resume only the encapsulation of this m into this buffer. */
        if (mlkemkey_nb_begin(key, MLKEM_NB_OP_ENCAP, rand,
                WC_ML_KEM_ENC_RAND_SZ, ct) == 1) {
            WOLFSSL_MSG("ML-KEM non-blocking encapsulate starting");
        } else {
            WOLFSSL_MSG("ML-KEM non-blocking encapsulate resuming or unset");
        }
    }
#endif
    /* Check the public key has been set. */
    if ((ret == 0) && ((key->flags & MLKEM_FLAG_PUB_SET) == 0)) {
        ret = BAD_STATE_E;
    }

#ifdef WOLFSSL_MLKEM_KYBER
    if (ret == 0) {
        /* Establish parameters based on key type. */
        switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        case WC_ML_KEM_512:
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        case WC_ML_KEM_768:
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        case WC_ML_KEM_1024:
    #endif
            break;
#endif
    #ifdef WOLFSSL_KYBER512
        case KYBER512:
            cSz = KYBER512_CIPHER_TEXT_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER768
        case KYBER768:
            cSz = KYBER768_CIPHER_TEXT_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER1024
        case KYBER1024:
            cSz = KYBER1024_CIPHER_TEXT_SIZE;
            break;
    #endif
        default:
            /* No other values supported. */
            ret = NOT_COMPILED_IN;
            break;
        }
    }
#endif

    if (ret == 0) {
        ret = wc_mlkemkey_check_h(key);
    }

#ifdef WOLFSSL_MLKEM_KYBER
    if (ret == 0) {
#ifndef WOLFSSL_NO_ML_KEM
        if (key->type & MLKEM_KYBER)
#endif
        {
            /* Hash random to anonymize as seed data. */
            ret = MLKEM_HASH_H(&key->hash, rand, WC_ML_KEM_SYM_SZ, msg);
        }
    }
#endif
    if (ret == 0) {
        /* Hash message into seed buffer. */
#if defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_ML_KEM)
        if (key->type & MLKEM_KYBER)
#endif
#ifdef WOLFSSL_MLKEM_KYBER
        {
            ret = MLKEM_HASH_G(&key->hash, msg, WC_ML_KEM_SYM_SZ, key->h,
                WC_ML_KEM_SYM_SZ, kr);
        }
#endif
#if defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_ML_KEM)
        else
#endif
#ifndef WOLFSSL_NO_ML_KEM
        {
            /* Step 1: (K,r) <- G(m||H(ek)) */
            ret = MLKEM_HASH_G(&key->hash, rand, WC_ML_KEM_SYM_SZ, key->h,
                WC_ML_KEM_SYM_SZ, kr);
        }
#endif
    }

    if (ret == 0) {
        /* Encapsulate the message using the key and the seed. */
#if defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_ML_KEM)
        if (key->type & MLKEM_KYBER)
#endif
#ifdef WOLFSSL_MLKEM_KYBER
        {
            ret = mlkemkey_encapsulate(key, msg, kr + WC_ML_KEM_SYM_SZ, ct,
                NULL, NULL, NULL, 0, NULL, NULL);
        }
#endif
#if defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_ML_KEM)
        else
#endif
#ifndef WOLFSSL_NO_ML_KEM
        {
            /* Step 2: c <- K-PKE.Encrypt(ek,m,r) */
            ret = mlkemkey_encapsulate(key, rand, kr + WC_ML_KEM_SYM_SZ, ct,
                NULL, NULL, NULL, 0, NULL, NULL);
        }
#endif
    }

#if defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_ML_KEM)
    /* key may be NULL here; reading it lets the compiler drop later checks. */
    if ((ret == 0) && (key->type & MLKEM_KYBER))
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    {
        if (ret == 0) {
            /* Hash the cipher text after the seed. */
            ret = MLKEM_HASH_H(&key->hash, ct, cSz, kr + WC_ML_KEM_SYM_SZ);
        }
        if (ret == 0) {
            /* Derive the secret from the seed and hash of cipher text. */
            ret = MLKEM_KDF(key, kr, 2 * WC_ML_KEM_SYM_SZ, ss,
                    WC_ML_KEM_SS_SZ);
        }
    }
#endif
#if defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_ML_KEM)
    else
#endif
#ifndef WOLFSSL_NO_ML_KEM
    {
        if (ret == 0) {
            /* return (K,c) */
            XMEMCPY(ss, kr, WC_ML_KEM_SS_SZ);
        }
    }
#endif

    if ((ret != 0) &&
#ifdef WC_MLKEM_NONBLOCK
            (ret != WC_NO_ERR_TRACE(MP_WOULDBLOCK)) &&
#endif
            (ct != NULL) && (wc_MlKemKey_CipherTextSize(key, &ctSz) == 0)) {
        /* FIPS 203 3.3: a failed encapsulation leaves no ciphertext. */
        ForceZero(ct, ctSz);
    }
#ifdef WC_MLKEM_NONBLOCK
    if ((key != NULL) && (ret != WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
        /* Final success or error: reset the context. */
        mlkemkey_nb_release(key);
    }
#endif
    if (key != NULL) {
        mlkemkey_hash_wipe(&key->hash, 0);
        mlkemkey_hash_wipe(&key->prf, 1);
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        mlkemkey_hash_memzero_check(key);
    #endif
    }

#ifdef WOLFSSL_MLKEM_KYBER
    /* msg holds the secret message H(rand) used for Kyber encapsulation;
     * zeroize it before return (the ML-KEM path uses the caller's rand). */
    ForceZero(msg, sizeof(msg));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(msg, sizeof(msg));
#endif
#endif
    ForceZero(kr, sizeof(kr));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(kr, sizeof(kr));
#endif

    return ret;
#endif /* WOLF_CRYPTO_CB_ONLY_MLKEM */
}
#endif /* !WOLFSSL_MLKEM_NO_ENCAPSULATE */

/******************************************************************************/

#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
#ifndef WOLF_CRYPTO_CB_ONLY_MLKEM
/* Decapsulate cipher text to the message using key.
 *
 * FIPS 203, Algorithm 15: K-PKE.Decrypt(dk_PKE,c)
 * Uses the decryption key to decrypt a ciphertext.
 *   1: c1 <- c[0 : 32.d_u.k]
 *   2: c2 <- c[32.d_u.k : 32(d_u.k + d_v)]
 *   3: u' <- Decompress_d_u(ByteDecode_d_u(c1))
 *   4: v' <- Decompress_d_v(ByteDecode_d_v(c2))
 *   ...
 *   6: w <- v' - InvNTT(s_hat_trans o NTT(u'))
 *   7: m <- ByteEncode_1(Compress_1(w))
 *   8: return m
 *
 * @param  [in]   key  ML-KEM key object.
 * @param  [out]  m    Message that was encapsulated.
 * @param  [in]   c    Cipher text.
 * @return  0 on success.
 * @return  NOT_COMPILED_IN when key type is not supported.
 * @return  MEMORY_E when dynamic memory allocation failed.
 */
static MLKEM_NOINLINE int mlkemkey_decapsulate(MlKemKey* key, byte* m,
    const byte* c)
{
    int ret = 0;
    sword16* v;
    sword16* w = NULL;
    unsigned int k = 0;
    unsigned int compVecSz = 0;
#if defined(WOLFSSL_SMALL_STACK) || \
    (!defined(USE_INTEL_SPEEDUP) && !defined(WOLFSSL_NO_MALLOC))
    sword16* u = NULL;
    size_t uAllocSz = 0;
#else
    sword16 u[(WC_ML_KEM_MAX_K + 1) * MLKEM_N];
#endif

    /* Establish parameters based on key type. */
    switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
#ifdef WOLFSSL_WC_ML_KEM_512
    case WC_ML_KEM_512:
        k = WC_ML_KEM_512_K;
        compVecSz = WC_ML_KEM_512_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#ifdef WOLFSSL_WC_ML_KEM_768
    case WC_ML_KEM_768:
        k = WC_ML_KEM_768_K;
        compVecSz = WC_ML_KEM_768_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#ifdef WOLFSSL_WC_ML_KEM_1024
    case WC_ML_KEM_1024:
        k = WC_ML_KEM_1024_K;
        compVecSz = WC_ML_KEM_1024_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
#ifdef WOLFSSL_KYBER512
    case KYBER512:
        k = KYBER512_K;
        compVecSz = KYBER512_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#ifdef WOLFSSL_KYBER768
    case KYBER768:
        k = KYBER768_K;
        compVecSz = KYBER768_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#ifdef WOLFSSL_KYBER1024
    case KYBER1024:
        k = KYBER1024_K;
        compVecSz = KYBER1024_POLY_VEC_COMPRESSED_SZ;
        break;
#endif
#endif
    default:
        /* No other values supported. */
        ret = NOT_COMPILED_IN;
        break;
    }

#if defined(WOLFSSL_SMALL_STACK) || \
    (!defined(USE_INTEL_SPEEDUP) && !defined(WOLFSSL_NO_MALLOC))
    if (ret == 0) {
        /* Allocate dynamic memory for a vector and a polynomial. */
        uAllocSz = (k + 1) * MLKEM_N * sizeof(sword16);
        u = (sword16*)XMALLOC(uAllocSz, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (u == NULL) {
            ret = MEMORY_E;
        }
    }
#endif
    if (ret == 0) {
        /* Step 1: c1 <- c[0 : 32.d_u.k] */
        const byte* c1 = c;
        /* Step 2: c2 <- c[32.d_u.k : 32(d_u.k + d_v)] */
        const byte* c2 = c + compVecSz;

        /* Assign allocated dynamic memory to pointers.
         * u (v) | v (p) */
        v = u + k * MLKEM_N;
        w = u;

    #if defined(WOLFSSL_KYBER512) || defined(WOLFSSL_WC_ML_KEM_512)
        if (k == WC_ML_KEM_512_K) {
            /* Step 3: u' <- Decompress_d_u(ByteDecode_d_u(c1)) */
            if (ret == 0) {
                ret = mlkem_vec_decompress_10(u, c1, k);
            }
            /* Step 4: v' <- Decompress_d_v(ByteDecode_d_v(c2)) */
            if (ret == 0) {
                ret = mlkem_decompress_4(v, c2);
            }
        }
    #endif
    #if defined(WOLFSSL_KYBER768) || defined(WOLFSSL_WC_ML_KEM_768)
        if (k == WC_ML_KEM_768_K) {
            /* Step 3: u' <- Decompress_d_u(ByteDecode_d_u(c1)) */
            if (ret == 0) {
                ret = mlkem_vec_decompress_10(u, c1, k);
            }
            /* Step 4: v' <- Decompress_d_v(ByteDecode_d_v(c2)) */
            if (ret == 0) {
                ret = mlkem_decompress_4(v, c2);
            }
        }
    #endif
    #if defined(WOLFSSL_KYBER1024) || defined(WOLFSSL_WC_ML_KEM_1024)
        if (k == WC_ML_KEM_1024_K) {
            /* Step 3: u' <- Decompress_d_u(ByteDecode_d_u(c1)) */
            if (ret == 0) {
                ret = mlkem_vec_decompress_11(u, c1);
            }
            /* Step 4: v' <- Decompress_d_v(ByteDecode_d_v(c2)) */
            if (ret == 0) {
                ret = mlkem_decompress_5(v, c2);
            }
        }
    #endif

        /* Decapsulate the cipher text into polynomial.
         * Step 6: w <- v' - InvNTT(s_hat_trans o NTT(u')) */
        if (ret == 0) {
            ret = mlkem_decapsulate(key->priv, w, u, v, (int)k);
        }
    }
    if (ret == 0) {

        /* Convert the polynomial into a array of bytes (message).
         * Step 7: m <- ByteEncode_1(Compress_1(w)) */
        MLKEM_ARM64_SVR(ret = mlkem_to_msg(m, w));
        /* Step 8: return m */
    }

#if defined(WOLFSSL_SMALL_STACK) || \
    (!defined(USE_INTEL_SPEEDUP) && !defined(WOLFSSL_NO_MALLOC))
    /* Dispose of dynamic memory allocated in function. u (aliased as w) holds
     * the secret decrypted polynomial w = v' - InvNTT(s_hat^T o NTT(u')) from
     * K-PKE.Decrypt; zeroize the whole buffer before release - FIPS 203
     * section 3.3. */
    if (u != NULL) {
        ForceZero(u, uAllocSz);
        XFREE(u, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }
#else
    /* u is a stack buffer holding the secret decrypted polynomial; zeroize. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("mlkem decrypt u", u, sizeof(u));
#endif
    ForceZero(u, sizeof(u));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(u, sizeof(u));
#endif
#endif

    return ret;
}
#endif /* !WOLF_CRYPTO_CB_ONLY_MLKEM */

/**
 * Decapsulate the cipher text to calculate the shared secret.
 *
 * Validates the cipher text by encapsulating and comparing with data passed in.
 *
 * FIPS 203, Algorithm 21: ML-KEM.Decaps(dk, c)
 * Uses the decapsulation key to produce a shared secret key from a ciphertext.
 *   1: K' <- ML-KEM.Decaps_internal(dk,c)
 *                                        > run internal decapsulation algorithm
 *   2: return K'
 *
 * FIPS 203, Algorithm 18: ML-KEM.Decaps_internal(dk, c)
 * Uses the decapsulation key to produce a shared secret key from a ciphertext.
 *   ...
 *   1: dk_PKE <- dk[0 : 384k]
 *                        > extract (from KEM decaps key) the PKE decryption key
 *   2: ek_PKE <- dk[384k : 768k + 32]
 *                                                  > extract PKE encryption key
 *   3: h <- dk[768k + 32 : 768k + 64]
 *                                          > extract hash of PKE encryption key
 *   4: z <- dk[768k + 64 : 768k + 96]
 *                                            > extract implicit rejection value
 *   5: m' <- K-PKE.Decrypt(dk_PKE, c)                      > decrypt ciphertext
 *   6: (K', r') <- G(m'||h)
 *   7: K_bar <- J(z||c)
 *   8: c' <- K-PKE.Encrypt(ek_PKE, m', r')
 *                                  > re-encrypt using the derived randomness r'
 *   9: if c != c' then
 *  10:      K' <- K_bar
 *                            > if ciphertexts do not match, "implicitly reject"
 *  11: end if
 *  12: return K'
 *
 * @param  [in]   key  ML-KEM key object.
 * @param  [out]  ss   Shared secret.
 * @param  [in]   ct   Cipher text.
 * @param  [in]   len  Length of cipher text.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key, ss or ct are NULL.
 * @return  BAD_STATE_E when private key is not set.
 * @return  NOT_COMPILED_IN when key type is not supported.
 * @return  BUFFER_E when len is not the length of cipher text for the key type.
 * @return  MEMORY_E when dynamic memory allocation failed.
 */
int wc_MlKemKey_Decapsulate(MlKemKey* key, unsigned char* ss,
    const unsigned char* ct, word32 len)
{
    int ret = 0;
    unsigned int ctSz = 0;
#ifndef WOLF_CRYPTO_CB_ONLY_MLKEM
    byte msg[WC_ML_KEM_SYM_SZ];
    byte kr[2 * WC_ML_KEM_SYM_SZ + 1];
    unsigned int i = 0;
    int fail = -1; /* mismatch until mlkem_cmp() says otherwise */
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
    /* J(z || c) when derived alongside the matrix of the re-encryption. */
    byte jss[WC_ML_KEM_SS_SZ];
    int jSet = 0;
#if defined(WOLFSSL_SMALL_STACK) || \
    (!defined(USE_INTEL_SPEEDUP) && !defined(WOLFSSL_NO_MALLOC))
    byte* cmp = NULL;
#else
    byte cmp[WC_ML_KEM_MAX_CIPHER_TEXT_SIZE];
#endif
#endif
#endif

    /* Validate parameters. */
    if ((key == NULL) || (ss == NULL) || (ct == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == 0) {
        /* Establish cipher text size based on key type. */
        switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        case WC_ML_KEM_512:
            ctSz = WC_ML_KEM_512_CIPHER_TEXT_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        case WC_ML_KEM_768:
            ctSz = WC_ML_KEM_768_CIPHER_TEXT_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        case WC_ML_KEM_1024:
            ctSz = WC_ML_KEM_1024_CIPHER_TEXT_SIZE;
            break;
    #endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    #ifdef WOLFSSL_KYBER512
        case KYBER512:
            ctSz = KYBER512_CIPHER_TEXT_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER768
        case KYBER768:
            ctSz = KYBER768_CIPHER_TEXT_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER1024
        case KYBER1024:
            ctSz = KYBER1024_CIPHER_TEXT_SIZE;
            break;
    #endif
#endif
        default:
            /* No other values supported. */
            ret = NOT_COMPILED_IN;
            break;
        }
    }

    /* Ensure the cipher text passed in is the correct size. */
    if ((ret == 0) && (len != ctSz)) {
        ret = BUFFER_E;
    }

#ifdef WOLF_CRYPTO_CB
#ifndef WOLF_CRYPTO_CB_FIND
    if ((ret == 0) && (key->devId != INVALID_DEVID)) {
#else
    if (ret == 0) {
#endif
        ret = wc_CryptoCb_PqcDecapsulate(ct, ctSz, ss, WC_ML_KEM_SS_SZ,
            WC_PQC_KEM_TYPE_MLKEM, key);
        if (ret == WC_NO_ERR_TRACE(WC_PENDING_E))
            ret = BAD_STATE_E; /* async unsupported for KEM decaps */
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
        ret = 0;
    }
#endif
    /* Only software needs a local private key; a key named by id has none */
    if ((ret == 0) && ((key->flags & MLKEM_FLAG_PRIV_SET) == 0)) {
        ret = BAD_STATE_E;
    }
    /* Software decapsulation re-encrypts with the public key (FIPS 203,
     * Algorithm 18, steps 2 and 8), so refuse before decrypting without it. */
    if ((ret == 0) && ((key->flags & MLKEM_FLAG_PUB_SET) == 0)) {
        ret = BAD_STATE_E;
    }
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_MLKEM) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW) && defined(WC_MLKEM_NONBLOCK) && \
    !defined(WOLF_CRYPTO_CB_ONLY_MLKEM)
    if ((ret == 0) && (key->asyncDev.marker == WOLFSSL_ASYNC_MARKER_MLKEM) &&
            (key->nb != NULL)) {
        if (wc_AsyncSwInit(&key->asyncDev, ASYNC_SW_MLKEM_DECAP)) {
            WC_ASYNC_SW* sw = &key->asyncDev.sw;
            sw->mlkemDecap.key = key;
            sw->mlkemDecap.ss = ss;
            sw->mlkemDecap.ct = ct;
            sw->mlkemDecap.ctLen = len;
            return WC_PENDING_E;
        }
    }
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_MLKEM
    if (ret == 0) {
        ret = NO_VALID_DEVID;
    }
#else

#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
#if defined(WOLFSSL_SMALL_STACK) || \
    (!defined(USE_INTEL_SPEEDUP) && !defined(WOLFSSL_NO_MALLOC))
    if (ret == 0) {
        /* Allocate memory for cipher text that is generated. */
        cmp = (byte*)XMALLOC(ctSz, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (cmp == NULL) {
            ret = MEMORY_E;
        }
    }
#endif
#endif

    /* msg and kr hold secret decapsulation material; baseline-zero and register
     * them here (below the crypto-callback early return) so any later exit
     * before the ForceZero is covered. */
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(msg, 0, sizeof(msg));
    XMEMSET(kr, 0, sizeof(kr));
    wc_MemZero_Add("mlkem decapsulate msg", msg, sizeof(msg));
    wc_MemZero_Add("mlkem decapsulate kr", kr, sizeof(kr));
    wc_MemZero_Add("mlkem decapsulate fail", &fail, sizeof(fail));
    if (key != NULL) {
        mlkemkey_hash_memzero_add(key);
    }
#endif
#ifdef WC_MLKEM_NONBLOCK
    if (ret == 0) {
        /* Resume only the decapsulation of the cipher text here. */
        if (mlkemkey_nb_begin(key, MLKEM_NB_OP_DECAP, NULL, 0, ct) == 1) {
            WOLFSSL_MSG("ML-KEM non-blocking decapsulate starting");
        } else {
            WOLFSSL_MSG("ML-KEM non-blocking decapsulate resuming or unset");
        }
    }
#endif
    /* Decrypt and derive the re-encryption inputs. Runs once; a non-blocking
     * resume carries msg and kr in the scratch and goes straight to the
     * re-encryption. */
#ifdef WC_MLKEM_NONBLOCK
    if ((ret == 0) && ((key->nb == NULL) || (key->nb->state == 0)))
#else
    if (ret == 0)
#endif
    {
        /* Decapsulate the cipher text. */
        ret = mlkemkey_decapsulate(key, msg, ct);
        if (ret == 0) {
            /* Check we have H, hash of public, set. */
            ret = wc_mlkemkey_check_h(key);
        }
        if (ret == 0) {
            /* Hash message into seed buffer. */
            ret = MLKEM_HASH_G(&key->hash, msg, WC_ML_KEM_SYM_SZ, key->h,
                WC_ML_KEM_SYM_SZ, kr);
        }
#ifdef WC_MLKEM_NONBLOCK
        if ((ret == 0) && (key->nb != NULL)) {
            /* The re-encryption is compared with the cipher text a block per
             * call: bind the operation to all of it. */
            ret = MLKEM_HASH_H(&key->hash, ct, ctSz, key->nb->rand);
        }
        if ((ret == 0) && (key->nb != NULL)) {
            /* msg and kr must outlive the per-row yields of re-encryption. */
            if (key->nb->decWork != NULL) {
                ForceZero(key->nb->decWork, key->nb->decWorkSz);
                XFREE(key->nb->decWork, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
            }
            key->nb->decWork = XMALLOC(sizeof(msg) + 2 * WC_ML_KEM_SYM_SZ,
                key->heap, DYNAMIC_TYPE_TMP_BUFFER);
            if (key->nb->decWork == NULL) {
                key->nb->decWorkSz = 0;
                ret = MEMORY_E;
            }
            else {
                key->nb->decWorkSz = (word32)(sizeof(msg) +
                    2 * WC_ML_KEM_SYM_SZ);
                XMEMCPY((byte*)key->nb->decWork, msg, sizeof(msg));
                XMEMCPY((byte*)key->nb->decWork + sizeof(msg), kr,
                    2 * WC_ML_KEM_SYM_SZ);
                key->nb->state = 1;
                ret = MP_WOULDBLOCK;
            }
        }
#endif
    }
#ifdef WC_MLKEM_NONBLOCK
    if ((ret == 0) && (key->nb != NULL) && (key->nb->state == 1)) {
        XMEMCPY(msg, (byte*)key->nb->decWork, sizeof(msg));
        XMEMCPY(kr, (byte*)key->nb->decWork + sizeof(msg),
            2 * WC_ML_KEM_SYM_SZ);
    }
#endif
    if (ret == 0) {
        /* Encapsulate the message. Non-blocking, this yields per row and the
         * compare completes on the call that finishes it. */
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
        /* ML-KEM derives J(z || c) with the matrix, when it can. */
        const byte* jct = ct;
    #ifdef WOLFSSL_MLKEM_KYBER
        if (key->type & MLKEM_KYBER) {
            jct = NULL;
        }
    #endif
    #ifdef WOLFSSL_NO_ML_KEM
        jct = NULL;
    #endif
    #ifdef WC_MLKEM_NONBLOCK
        if (key->nb != NULL) {
            jct = NULL;
        }
    #endif
        ret = mlkemkey_encapsulate(key, msg, kr + WC_ML_KEM_SYM_SZ, cmp, NULL,
            NULL, jct, ctSz, jss, &jSet);
#else
        ret = mlkemkey_encapsulate(key, msg, kr + WC_ML_KEM_SYM_SZ, NULL, ct,
            &fail, NULL, 0, NULL, NULL);
#endif
    }
#ifdef WC_MLKEM_NONBLOCK
    if ((ret == 0) && (key->nb != NULL)) {
        /* The cipher text must still be the one the operation started on. */
        byte ctHash[WC_ML_KEM_SYM_SZ];

        ret = MLKEM_HASH_H(&key->hash, ct, ctSz, ctHash);
        if ((ret == 0) && (XMEMCMP(ctHash, key->nb->rand,
                WC_ML_KEM_SYM_SZ) != 0)) {
            ret = BAD_STATE_E;
        }
    }
#endif
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
    if (ret == 0) {
        /* Compare generated cipher text with that passed in. */
        MLKEM_ARM64_SVR(ret = mlkem_cmp(ct, cmp, (int)ctSz, &fail));
    }
#endif
    if (ret == 0) {
#if defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_ML_KEM)
        if (key->type & MLKEM_KYBER)
#endif
#ifdef WOLFSSL_MLKEM_KYBER
        {
            /* Hash the cipher text after the seed. */
            ret = MLKEM_HASH_H(&key->hash, ct, ctSz, kr + WC_ML_KEM_SYM_SZ);
            if (ret == 0) {
                /* Change seed to z on comparison failure. */
                for (i = 0; i < WC_ML_KEM_SYM_SZ; i++) {
                    kr[i] ^= (kr[i] ^ key->z[i]) & fail;
                }

                /* Derive the secret from the seed and hash of cipher text. */
                ret = MLKEM_KDF(key, kr, 2 * WC_ML_KEM_SYM_SZ, ss,
                    WC_ML_KEM_SS_SZ);
            }
        }
#endif
#if defined(WOLFSSL_MLKEM_KYBER) && !defined(WOLFSSL_NO_ML_KEM)
        else
#endif
#ifndef WOLFSSL_NO_ML_KEM
        {
        #ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
            if (jSet) {
                XMEMCPY(msg, jss, WC_ML_KEM_SS_SZ);
            }
            else
        #endif
            {
                ret = mlkem_derive_secret(&key->prf, key->z, ct, ctSz, msg);
            }
            if (ret == 0) {
               /* Set secret to kr or fake secret on comparison failure. */
               for (i = 0; i < WC_ML_KEM_SYM_SZ; i++) {
                   ss[i] = (byte)(kr[i] ^ ((kr[i] ^ msg[i]) & fail));
               }
            }
        }
#endif
    }

#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
#if defined(WOLFSSL_SMALL_STACK) || \
    (!defined(USE_INTEL_SPEEDUP) && !defined(WOLFSSL_NO_MALLOC))
    /* Dispose of dynamic memory allocated in function. cmp holds the
     * re-encrypted ciphertext computed from the secret decrypted message;
     * zeroize before release - FIPS 203 section 3.3 (consistent with the PCT
     * ciphertext handling in wc_MlKemKey_MakeKey). */
    if (cmp != NULL) {
        ForceZero(cmp, ctSz);
        XFREE(cmp, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }
#else
    /* cmp is a stack buffer holding the re-encrypted ciphertext; zeroize it. */
    ForceZero(cmp, sizeof(cmp));
#endif
#endif
#ifdef WC_MLKEM_NONBLOCK
    if ((key != NULL) && (key->nb != NULL) &&
            (ret != WC_NO_ERR_TRACE(MP_WOULDBLOCK))) {
        /* Final success or error: release the carried msg and kr, and what a
         * failure after a yield left of the re-encryption. */
        mlkemkey_nb_release(key);
    }
#endif

    ForceZero(msg, sizeof(msg));
    ForceZero(kr, sizeof(kr));
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
    ForceZero(jss, sizeof(jss));
#endif
    /* The implicit-rejection flag is destroyed too (FIPS 203 6.3). */
    ForceZero(&fail, sizeof(fail));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(msg, sizeof(msg));
    wc_MemZero_Check(kr, sizeof(kr));
    wc_MemZero_Check(&fail, sizeof(fail));
#endif
    if (key != NULL) {
        mlkemkey_hash_wipe(&key->hash, 0);
        mlkemkey_hash_wipe(&key->prf, 1);
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        mlkemkey_hash_memzero_check(key);
    #endif
    }
#endif /* WOLF_CRYPTO_CB_ONLY_MLKEM */

    return ret;
}
#endif /* WOLFSSL_MLKEM_NO_DECAPSULATE */

/******************************************************************************/

/**
 * Get the public key and public seed from bytes.
 *
 * FIPS 203, Algorithm 14: K-PKE.Encrypt(ek_PKE, m, r)
 *   ...
 *   2: t <- ByteDecode_12(ek_PKE[0 : 384k])
 *   3: rho <- ek_PKE[384k :  384k + 32]
 *   ...
 *
 * @param [out] pub      Public key - vector.
 * @param [out] pubSeed  Public seed.
 * @param [in]  p        Public key data.
 * @param [in]  k        Number of polynomials in vector.
 * @return  0 on success, or the error from a refused vector-register save.
 */
static int mlkemkey_decode_public(sword16* pub, byte* pubSeed, const byte* p,
    unsigned int k)
{
    int ret;
    unsigned int i;

    /* Decode public key that is vector of polynomials.
     * Step 2: t <- ByteDecode_12(ek_PKE[0 : 384k]) */
    ret = mlkem_from_bytes(pub, p, (int)k);
    p += k * WC_ML_KEM_POLY_SIZE;

    /* Read public key seed.
     * Step 3: rho <- ek_PKE[384k :  384k + 32] */
    for (i = 0; i < WC_ML_KEM_SYM_SZ; i++) {
        pubSeed[i] = p[i];
    }
    return ret;
}

/**
 * Decode the private key.
 *
 * Private Vector | Public Key | Public Hash | Randomizer
 *
 * FIPS 203, Algorithm 18: ML-KEM.Decaps_internal(dk, c)
 *   1: dk_PKE <- dk[0 : 384k]
 *                        > extract (from KEM decaps key) the PKE decryption key
 *   2: ek_PKE <- dk[384k : 768k + 32]
 *                                                  > extract PKE encryption key
 *   3: h <- dk[768k + 32 : 768k + 64]
 *                                          > extract hash of PKE encryption key
 *   4: z <- dk[768k + 64 : 768k + 96]
 *                                            > extract implicit rejection value
 *
 * FIPS 203, Algorithm 15: K-PKE.Decrypt(dk_PKE, c)
 *   ...
 *   5: s_hat <- ByteDecode_12(dk_PKE)
 *   ...
 *
 * @param  [in, out]  key  ML-KEM key object.
 * @param  [in]       in   Buffer holding encoded key.
 * @param  [in]       len  Length of data in buffer.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or in is NULL.
 * @return  NOT_COMPILED_IN when key type is not supported.
 * @return  BUFFER_E when len is not the correct size.
 * @return  PUBLIC_KEY_E when the private or public vector has a coefficient
 *          that is not reduced modulo q, or public key data doesn't match
 *          parameters.
 * @return  MLKEM_PUB_HASH_E when public key hash doesn't match stored hash.
 * @return  MEMORY_E when dynamic memory allocation failed.
 */
int wc_MlKemKey_DecodePrivateKey(MlKemKey* key, const unsigned char* in,
    word32 len)
{
    int ret = 0;
    word32 privLen = 0;
    word32 pubLen = 0;
    unsigned int k = 0;
    const unsigned char* p = in;

    /* Validate parameters. */
    if ((key == NULL) || (in == NULL)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        /* Establish parameters based on key type. */
        switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        case WC_ML_KEM_512:
            k = WC_ML_KEM_512_K;
            privLen = WC_ML_KEM_512_PRIVATE_KEY_SIZE;
            pubLen = WC_ML_KEM_512_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        case WC_ML_KEM_768:
            k = WC_ML_KEM_768_K;
            privLen = WC_ML_KEM_768_PRIVATE_KEY_SIZE;
            pubLen = WC_ML_KEM_768_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        case WC_ML_KEM_1024:
            k = WC_ML_KEM_1024_K;
            privLen = WC_ML_KEM_1024_PRIVATE_KEY_SIZE;
            pubLen = WC_ML_KEM_1024_PUBLIC_KEY_SIZE;
            break;
    #endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    #ifdef WOLFSSL_KYBER512
        case KYBER512:
            k = KYBER512_K;
            privLen = KYBER512_PRIVATE_KEY_SIZE;
            pubLen = KYBER512_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER768
        case KYBER768:
            k = KYBER768_K;
            privLen = KYBER768_PRIVATE_KEY_SIZE;
            pubLen = KYBER768_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER1024
        case KYBER1024:
            k = KYBER1024_K;
            privLen = KYBER1024_PRIVATE_KEY_SIZE;
            pubLen = KYBER1024_PUBLIC_KEY_SIZE;
            break;
    #endif
#endif
        default:
            /* No other values supported. */
            ret = NOT_COMPILED_IN;
            break;
        }
    }
    /* Ensure the data is the correct length for the key type. */
    if ((ret == 0) && (len != privLen)) {
        ret = BUFFER_E;
    }
    if (ret == 0) {
#ifdef WC_MLKEM_NONBLOCK
        mlkemkey_nb_release(key);
#endif
        /* Forget the old key before its buffers are replaced, so a failure
         * from here on leaves the key unusable. */
        if (key->flags & MLKEM_FLAG_PRIV_SET) {
            /* Do not write the new key over the old one. */
#ifndef WOLFSSL_MLKEM_DYNAMIC_KEYS
            ForceZero(key->priv, (size_t)k * MLKEM_N * sizeof(sword16));
#endif
            ForceZero(key->z, sizeof(key->z));
        }
        mlkemkey_wipe_seed(key);
        key->flags &= ~(MLKEM_FLAG_BOTH_SET | MLKEM_FLAG_H_SET |
                        MLKEM_FLAG_A_SET);
    }

#ifdef WOLFSSL_MLKEM_DYNAMIC_KEYS
    if (ret == 0) {
        ret = mlkemkey_alloc_priv(key, k);
    }
    if (ret == 0) {
        ret = mlkemkey_alloc_pub(key, k);
    }
#endif
    if (ret == 0) {
        /* Decode private key that is vector of polynomials.
         * Alg 18 Step 1: dk_PKE <- dk[0 : 384k]
         * Alg 15 Step 5: s_hat <- ByteDecode_12(dk_PKE) */
        ret = mlkem_from_bytes(key->priv, p, (int)k);
        p += k * WC_ML_KEM_POLY_SIZE;

        /* Both vectors must decode to coefficients reduced modulo q. */
        if (ret == 0) {
            ret = mlkem_check_reduced(key->priv, (int)k);
        }
        if (ret == 0) {
            /* Decode the public key that is after the private key. */
            ret = mlkemkey_decode_public(key->pub, key->pubSeed, p, k);
        }
        if (ret == 0) {
            ret = mlkem_check_reduced(key->pub, (int)k);
        }
        if (ret != 0) {
            ForceZero(key->priv, k * MLKEM_N * sizeof(sword16));
        }
    }
    if (ret == 0) {
        /* Compute the hash of the public key. */
        ret = MLKEM_HASH_H(&key->hash, p, pubLen, key->h);
        if (ret != 0) {
            ForceZero(key->priv, k * MLKEM_N * sizeof(sword16));
        }
    }

    if (ret == 0) {
        p += pubLen;
        /* Compare computed public key hash with stored hash */
        if (XMEMCMP(key->h, p, WC_ML_KEM_SYM_SZ) != 0) {
            ForceZero(key->priv, k * MLKEM_N * sizeof(sword16));
            ret = MLKEM_PUB_HASH_E;
        }
    }

    if (ret == 0) {
        /* Copy the hash of the encoded public key that is after public key. */
        XMEMCPY(key->h, p, sizeof(key->h));
        p += WC_ML_KEM_SYM_SZ;
        /* Copy the z (randomizer) that is after hash. */
        XMEMCPY(key->z, p, sizeof(key->z));

        /* Set flags */
        key->flags |= MLKEM_FLAG_H_SET | MLKEM_FLAG_BOTH_SET;
    }

    return ret;
}

/**
 * Decode public key.
 *
 * Public vector | Public Seed
 *
 * @param  [in, out]  key  ML-KEM key object.
 * @param  [in]       in   Buffer holding encoded key.
 * @param  [in]       len  Length of data in buffer.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or in is NULL.
 * @return  NOT_COMPILED_IN when key type is not supported.
 * @return  BUFFER_E when len is not the correct size.
 * @return  PUBLIC_KEY_E when public key data doesn't match parameters.
 * @return  MEMORY_E when dynamic memory allocation failed.
 */
int wc_MlKemKey_DecodePublicKey(MlKemKey* key, const unsigned char* in,
    word32 len)
{
    int ret = 0;
    word32 pubLen = 0;
    unsigned int k = 0;
    const unsigned char* p = in;
    byte h[WC_ML_KEM_SYM_SZ];

    if ((key == NULL) || (in == NULL)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        /* Establish parameters based on key type. */
        switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        case WC_ML_KEM_512:
            k = WC_ML_KEM_512_K;
            pubLen = WC_ML_KEM_512_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        case WC_ML_KEM_768:
            k = WC_ML_KEM_768_K;
            pubLen = WC_ML_KEM_768_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        case WC_ML_KEM_1024:
            k = WC_ML_KEM_1024_K;
            pubLen = WC_ML_KEM_1024_PUBLIC_KEY_SIZE;
            break;
    #endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    #ifdef WOLFSSL_KYBER512
        case KYBER512:
            k = KYBER512_K;
            pubLen = KYBER512_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER768
        case KYBER768:
            k = KYBER768_K;
            pubLen = KYBER768_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER1024
        case KYBER1024:
            k = KYBER1024_K;
            pubLen = KYBER1024_PUBLIC_KEY_SIZE;
            break;
    #endif
#endif
        default:
            /* No other values supported. */
            ret = NOT_COMPILED_IN;
            break;
        }
    }
    /* Ensure the data is the correct length for the key type. */
    if ((ret == 0) && (len != pubLen)) {
        ret = BUFFER_E;
    }
#ifdef WC_MLKEM_NONBLOCK
    if (ret == 0) {
        mlkemkey_nb_release(key);
    }
#endif
    if ((ret == 0) && ((key->flags & MLKEM_FLAG_PRIV_SET) != 0)) {
        /* Make sure key->h is H(ek) of the private key's own public key. */
        ret = wc_mlkemkey_check_h(key);
    }
    if (ret == 0) {
        ret = MLKEM_HASH_H(&key->hash, in, len, h);
    }
    if (ret == 0) {
        /* Wipe a private key or seed that does not match the new public key.
         * key->h is kept over a re-init, so it only counts when set. */
        if (((key->flags & (MLKEM_FLAG_PRIV_SET | MLKEM_FLAG_SEED_SET)) != 0) &&
                (((key->flags & MLKEM_FLAG_H_SET) == 0) ||
                 (XMEMCMP(h, key->h, WC_ML_KEM_SYM_SZ) != 0))) {
            mlkemkey_wipe_priv(key);
        }
        /* Forget the old public key and its cached matrix before they are
         * replaced, so a failure from here on leaves no public key. */
        key->flags &= ~(MLKEM_FLAG_PUB_SET | MLKEM_FLAG_A_SET);
        /* A kept private key still matches key->h, so a retry can compare. */
        if ((key->flags & MLKEM_FLAG_PRIV_SET) == 0) {
            key->flags &= ~MLKEM_FLAG_H_SET;
        }
    }

#ifdef WOLFSSL_MLKEM_DYNAMIC_KEYS
    if (ret == 0) {
        ret = mlkemkey_alloc_pub(key, k);
    }
#endif
    if (ret == 0) {
        /* Decode public key and check public key matches parameters. */
        ret = mlkemkey_decode_public(key->pub, key->pubSeed, p, k);
    }
    if (ret == 0) {
        ret = mlkem_check_reduced(key->pub, (int)k);
    }
    if (ret == 0) {
        XMEMCPY(key->h, h, WC_ML_KEM_SYM_SZ);
        /* Record public key and public hash set. */
        key->flags |= MLKEM_FLAG_PUB_SET | MLKEM_FLAG_H_SET;
    }

    return ret;
}

/**
 * Get the size in bytes of encoded private key for the key.
 *
 * @param  [in]   key  ML-KEM key object.
 * @param  [out]  len  Length of encoded private key in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or len is NULL.
 * @return  NOT_COMPILED_IN when key type is not supported.
 */
int wc_MlKemKey_PrivateKeySize(MlKemKey* key, word32* len)
{
    int ret = 0;

    /* Validate parameters. */
    if ((key == NULL) || (len == NULL)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        /* Return in 'len' size of the encoded private key for the type of this
         * key. */
        switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        case WC_ML_KEM_512:
            *len = WC_ML_KEM_512_PRIVATE_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        case WC_ML_KEM_768:
            *len = WC_ML_KEM_768_PRIVATE_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        case WC_ML_KEM_1024:
            *len = WC_ML_KEM_1024_PRIVATE_KEY_SIZE;
            break;
    #endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    #ifdef WOLFSSL_KYBER512
        case KYBER512:
            *len = KYBER512_PRIVATE_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER768
        case KYBER768:
            *len = KYBER768_PRIVATE_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER1024
        case KYBER1024:
            *len = KYBER1024_PRIVATE_KEY_SIZE;
            break;
    #endif
#endif
        default:
            /* No other values supported. */
            ret = NOT_COMPILED_IN;
            break;
        }
    }

    return ret;
}

/**
 * Get the size in bytes of encoded public key for the key.
 *
 * @param  [in]   key  ML-KEM key object.
 * @param  [out]  len  Length of encoded public key in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or len is NULL.
 * @return  NOT_COMPILED_IN when key type is not supported.
 */
int wc_MlKemKey_PublicKeySize(MlKemKey* key, word32* len)
{
    int ret = 0;

    /* Validate parameters. */
    if ((key == NULL) || (len == NULL)) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0) {
        /* Return in 'len' size of the encoded public key for the type of this
         * key. */
        switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        case WC_ML_KEM_512:
            *len = WC_ML_KEM_512_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        case WC_ML_KEM_768:
            *len = WC_ML_KEM_768_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        case WC_ML_KEM_1024:
            *len = WC_ML_KEM_1024_PUBLIC_KEY_SIZE;
            break;
    #endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    #ifdef WOLFSSL_KYBER512
        case KYBER512:
            *len = KYBER512_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER768
        case KYBER768:
            *len = KYBER768_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER1024
        case KYBER1024:
            *len = KYBER1024_PUBLIC_KEY_SIZE;
            break;
    #endif
#endif
        default:
            /* No other values supported. */
            ret = NOT_COMPILED_IN;
            break;
        }
    }

    return ret;
}

/**
 * Encode the private key.
 *
 * Private Vector | Public Key | Public Hash | Randomizer
 *
 * FIPS 203, Algorithm 16: ML-KEM.KeyGen_internal(d,z)
 *   ...
 *   3: dk <- (dk_PKE||ek||H(ek)||z)
 *   ...
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 *   ...
 *   20: dk_PKE  <- ByteEncode_12(s_hat)
 *   ...
 *
 * @param  [in]   key  ML-KEM key object.
 * @param  [out]  out  Buffer to hold data.
 * @param  [in]   len  Size of buffer in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or out is NULL.
 * @return  BAD_STATE_E when private/public key not available.
 * @return  NOT_COMPILED_IN when key type is not supported.
 */
int wc_MlKemKey_EncodePrivateKey(MlKemKey* key, unsigned char* out, word32 len)
{
    int ret = 0;
    unsigned int k = 0;
    unsigned int pubLen = 0;
    unsigned int privLen = 0;
    unsigned char* p = out;

    if ((key == NULL) || (out == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) &&
            ((key->flags & MLKEM_FLAG_BOTH_SET) != MLKEM_FLAG_BOTH_SET)) {
        ret = BAD_STATE_E;
    }

    if (ret == 0) {
        switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        case WC_ML_KEM_512:
            k = WC_ML_KEM_512_K;
            pubLen = WC_ML_KEM_512_PUBLIC_KEY_SIZE;
            privLen = WC_ML_KEM_512_PRIVATE_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        case WC_ML_KEM_768:
            k = WC_ML_KEM_768_K;
            pubLen = WC_ML_KEM_768_PUBLIC_KEY_SIZE;
            privLen = WC_ML_KEM_768_PRIVATE_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        case WC_ML_KEM_1024:
            k = WC_ML_KEM_1024_K;
            pubLen = WC_ML_KEM_1024_PUBLIC_KEY_SIZE;
            privLen = WC_ML_KEM_1024_PRIVATE_KEY_SIZE;
            break;
    #endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    #ifdef WOLFSSL_KYBER512
        case KYBER512:
            k = KYBER512_K;
            pubLen = KYBER512_PUBLIC_KEY_SIZE;
            privLen = KYBER512_PRIVATE_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER768
        case KYBER768:
            k = KYBER768_K;
            pubLen = KYBER768_PUBLIC_KEY_SIZE;
            privLen = KYBER768_PRIVATE_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER1024
        case KYBER1024:
            k = KYBER1024_K;
            pubLen = KYBER1024_PUBLIC_KEY_SIZE;
            privLen = KYBER1024_PRIVATE_KEY_SIZE;
            break;
    #endif
#endif
        default:
            /* No other values supported. */
            ret = NOT_COMPILED_IN;
            break;
        }
    }
    /* Check buffer is big enough for encoding. */
    if ((ret == 0) && (len != privLen)) {
        ret = BUFFER_E;
    }

    if (ret == 0) {
        /* Encode private key that is vector of polynomials. */
        MLKEM_ARM64_SVR(ret = mlkem_to_bytes(p, key->priv, (int)k));
    }
    if (ret == 0) {
        p += WC_ML_KEM_POLY_SIZE * k;

        /* Encode public key - calculates hash of public key. */
        ret = wc_MlKemKey_EncodePublicKey(key, p, pubLen);
        p += pubLen;
        if (ret != 0) {
            /* s_hat is already in the buffer. */
            ForceZero(out, privLen);
        }
    }
    if (ret == 0) {
        /* Append public hash. */
        XMEMCPY(p, key->h, sizeof(key->h));
        p += WC_ML_KEM_SYM_SZ;
        /* Append z (randomizer). */
        XMEMCPY(p, key->z, sizeof(key->z));
    }

    return ret;
}

/**
 * Encode the public key.
 *
 * Public vector | Public Seed
 *
 * FIPS 203, Algorithm 16: ML-KEM.KeyGen_internal(d,z)
 *   ...
 *   2: ek <- ek_PKE
 *   ...
 * FIPS 203, Algorithm 13: K-PKE.KeyGen(d)
 *   ...
 *   19: ek_PKE  <- ByteEncode_12(t_hat)||rho
 *   ...
 *
 * @param  [in]   key  ML-KEM key object.
 * @param  [out]  out  Buffer to hold data.
 * @param  [in]   len  Size of buffer in bytes.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when key or out is NULL.
 * @return  BAD_STATE_E when public key not available.
 * @return  NOT_COMPILED_IN when key type is not supported.
 */
int wc_MlKemKey_EncodePublicKey(MlKemKey* key, unsigned char* out, word32 len)
{
    int ret = 0;
    unsigned int k = 0;
    unsigned int pubLen = 0;
    unsigned char* p = out;

    if ((key == NULL) || (out == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) &&
            ((key->flags & MLKEM_FLAG_PUB_SET) != MLKEM_FLAG_PUB_SET)) {
        ret = BAD_STATE_E;
    }

    if (ret == 0) {
        switch (key->type) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        case WC_ML_KEM_512:
            k = WC_ML_KEM_512_K;
            pubLen = WC_ML_KEM_512_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        case WC_ML_KEM_768:
            k = WC_ML_KEM_768_K;
            pubLen = WC_ML_KEM_768_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        case WC_ML_KEM_1024:
            k = WC_ML_KEM_1024_K;
            pubLen = WC_ML_KEM_1024_PUBLIC_KEY_SIZE;
            break;
    #endif
#endif
#ifdef WOLFSSL_MLKEM_KYBER
    #ifdef WOLFSSL_KYBER512
        case KYBER512:
            k = KYBER512_K;
            pubLen = KYBER512_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER768
        case KYBER768:
            k = KYBER768_K;
            pubLen = KYBER768_PUBLIC_KEY_SIZE;
            break;
    #endif
    #ifdef WOLFSSL_KYBER1024
        case KYBER1024:
            k = KYBER1024_K;
            pubLen = KYBER1024_PUBLIC_KEY_SIZE;
            break;
    #endif
#endif
        default:
            /* No other values supported. */
            ret = NOT_COMPILED_IN;
            break;
        }
    }
    /* Check buffer is big enough for encoding. */
    if ((ret == 0) && (len != pubLen)) {
        ret = BUFFER_E;
    }

    if (ret == 0) {
        /* Encode public key polynomial by polynomial. */
        MLKEM_ARM64_SVR(ret = mlkem_to_bytes(p, key->pub, (int)k));
    }
    if (ret == 0) {
        int i;

        p += k * WC_ML_KEM_POLY_SIZE;

        /* Append public seed. */
        for (i = 0; i < WC_ML_KEM_SYM_SZ; i++) {
            p[i] = key->pubSeed[i];
        }

        /* Make sure public hash is set. */
        if ((key->flags & MLKEM_FLAG_H_SET) == 0) {
            ret = MLKEM_HASH_H(&key->hash, out, len, key->h);
        }
    }
    if (ret == 0) {
        /* Public hash is set. wc_mlkemkey_check_h() relies on this happening on
         * every successful path: it calls this function to establish the flag
         * and does not test it again afterwards. */
        key->flags |= MLKEM_FLAG_H_SET;
    }

    return ret;
}

#ifndef WOLFSSL_MLKEM_NO_ASN1
#if defined(WC_ENABLE_ASYM_KEY_EXPORT) || defined(WC_ENABLE_ASYM_KEY_IMPORT)

/* Map an ML-KEM key type to its FIPS 203 key-OID sum.
 *
 * @param  [in]   type    ML-KEM key type (WC_ML_KEM_512/768/1024).
 * @param  [out]  oidSum  OID sum (ML_KEM_512k/768k/1024k).
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when the type is not an ML-KEM parameter set.
 */
static int mlkem_type_to_oid_sum(int type, int* oidSum)
{
    int ret = 0;

    switch (type) {
        case WC_ML_KEM_512:
            *oidSum = ML_KEM_512k;
            break;
        case WC_ML_KEM_768:
            *oidSum = ML_KEM_768k;
            break;
        case WC_ML_KEM_1024:
            *oidSum = ML_KEM_1024k;
            break;
        default:
            /* Kyber round-3 types have no standardised OID. */
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}

#endif /* WC_ENABLE_ASYM_KEY_EXPORT || WC_ENABLE_ASYM_KEY_IMPORT */

/* Map an ML-KEM key-OID sum to its parameter set.
 *
 * The inverse of mlkem_type_to_oid_sum, for callers that already hold the OID
 * and want to pin the key to it rather than let a decode adopt one.
 *
 * @param  [in]   oidSum  OID sum (ML_KEM_512k/768k/1024k).
 * @param  [out]  type    ML-KEM key type (WC_ML_KEM_512/768/1024).
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when type is NULL or the OID is not an ML-KEM key OID.
 */
int mlkem_type_from_oid_sum(int oidSum, int* type)
{
    int ret = 0;

    if (type == NULL)
        return BAD_FUNC_ARG;

    switch (oidSum) {
        case ML_KEM_512k:
            *type = WC_ML_KEM_512;
            break;
        case ML_KEM_768k:
            *type = WC_ML_KEM_768;
            break;
        case ML_KEM_1024k:
            *type = WC_ML_KEM_1024;
            break;
        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}

#ifdef WC_ENABLE_ASYM_KEY_EXPORT
/* Encode the ML-KEM public key as a DER SubjectPublicKeyInfo.
 *
 * Pass NULL for output to get the size of the encoding.
 *
 * @param  [in]   key      ML-KEM key object with public key set.
 * @param  [out]  output   Buffer for the DER, or NULL to get the length.
 * @param  [in]   len      Size of output buffer in bytes.
 * @param  [in]   withAlg  Include the SubjectPublicKeyInfo wrapper (1) or emit
 *                         only the raw public key bytes (0).
 * @return  Length of the encoding in bytes on success.
 * @return  BAD_FUNC_ARG when key is NULL or the type has no OID.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int wc_MlKemKey_PublicKeyToDer(MlKemKey* key, byte* output, word32 len,
    int withAlg)
{
    int ret = 0;
    int oidSum = 0;
    word32 pubLen = 0;
    int sz = 0;

    if (key == NULL)
        return BAD_FUNC_ARG;

    if (ret == 0) {
        ret = mlkem_type_to_oid_sum(key->type, &oidSum);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_PublicKeySize(key, &pubLen);
    }
    if (ret == 0) {
        /* Length of the encoding. pubKey is only read when output is given,
         * so any non-NULL pointer satisfies the argument check here. */
        sz = SetAsymKeyDerPublic((const byte*)key, pubLen, NULL, 0, oidSum,
            withAlg);
        if (sz < 0)
            ret = sz;
    }
    if ((ret == 0) && (output != NULL)) {
        if (len < (word32)sz) {
            ret = BUFFER_E;
        }
        else {
            /* The raw key is the last field of the encoding, so write it
             * where it will live and let the header be built around it. That
             * is what removes the temporary, and with it the need for a heap
             * in a WOLFSSL_NO_MALLOC build. */
            ret = wc_MlKemKey_EncodePublicKey(key,
                output + ((word32)sz - pubLen), pubLen);
        }
    }
    if ((ret == 0) && (output != NULL)) {
        ret = SetAsymKeyDerPublic(output + ((word32)sz - pubLen), pubLen,
            output, len, oidSum, withAlg);
    }
    else if (ret == 0) {
        ret = sz;
    }

    return ret;
}

/* Encode the ML-KEM private key as a DER PKCS#8 OneAsymmetricKey.
 *
 * The expanded decapsulation key is emitted. wc_MlKemKey_PrivateKeyToDer_ex()
 * emits the seed forms.
 *
 * Pass NULL for output to get the size of the encoding.
 *
 * @param  [in]   key     ML-KEM key object with private key set.
 * @param  [out]  output  Buffer for the DER, or NULL to get the length.
 * @param  [in]   len     Size of output buffer in bytes.
 * @return  Length of the encoding in bytes on success.
 * @return  BAD_FUNC_ARG when key is NULL or the type has no OID.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int wc_MlKemKey_PrivateKeyToDer(MlKemKey* key, byte* output, word32 len)
{
    int ret = 0;
    int oidSum = 0;
    word32 privLen = 0;
    int sz = 0;

    if (key == NULL)
        return BAD_FUNC_ARG;

    if (ret == 0) {
        ret = mlkem_type_to_oid_sum(key->type, &oidSum);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_PrivateKeySize(key, &privLen);
    }
    if (ret == 0) {
        /* Length of the encoding. privKey is only read when output is given,
         * so any non-NULL pointer satisfies the argument check here. The
         * ML-KEM private key embeds the public key, so none is appended. */
        sz = SetAsymKeyDer((const byte*)key, privLen, NULL, 0, NULL, 0,
            oidSum);
        if (sz < 0)
            ret = sz;
    }
    if ((ret == 0) && (output != NULL)) {
        if (len < (word32)sz) {
            ret = BUFFER_E;
        }
        else {
            /* Written where it will live, so the header is built around it
             * and no temporary is needed. See wc_MlKemKey_PublicKeyToDer. */
            ret = wc_MlKemKey_EncodePrivateKey(key,
                output + ((word32)sz - privLen), privLen);
        }
    }
    if ((ret == 0) && (output != NULL)) {
        ret = SetAsymKeyDer(output + ((word32)sz - privLen), privLen, NULL, 0,
            output, len, oidSum);
        if (ret < 0) {
            ForceZero(output + ((word32)sz - privLen), privLen);
        }
    }
    else if (ret == 0) {
        ret = sz;
    }

    return ret;
}

/* Encode the ML-KEM private key as a DER PKCS#8 OneAsymmetricKey, in one of
 * the privateKey forms of RFC 9935.
 *
 * Pass NULL for output to get the size of the encoding.
 *
 * @param  [in]   key     ML-KEM key object with a private key or its seed.
 * @param  [out]  output  Buffer for the DER, or NULL to get the length.
 * @param  [in]   len     Size of output buffer in bytes.
 * @param  [in]   form    WC_ML_KEM_PRIVKEY_EXPANDED, WC_ML_KEM_PRIVKEY_SEED or
 *                        WC_ML_KEM_PRIVKEY_BOTH.
 * @return  Length of the encoding in bytes on success.
 * @return  BAD_FUNC_ARG when key is NULL, the type has no OID or form is not
 *          valid.
 * @return  MISSING_KEY when a seed form is asked for and the key holds no
 *          seed.
 * @return  BAD_STATE_E when the key has no private key for the both form, or
 *          for the expanded form when output is given.
 * @return  BUFFER_E when output is too small.
 * @return  NOT_COMPILED_IN for a seed form when WOLFSSL_MLKEM_NO_MAKE_KEY or
 *          without WOLFSSL_ASN_TEMPLATE.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int wc_MlKemKey_PrivateKeyToDer_ex(MlKemKey* key, byte* output, word32 len,
    int form)
{
    int ret = 0;
#ifndef WOLFSSL_MLKEM_NO_MAKE_KEY
    int oidSum = 0;
    word32 privLen = 0;
    int sz = 0;
    byte* priv = NULL;
    byte seed[WC_ML_KEM_MAKEKEY_RAND_SZ];
#endif

    if (key == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else if (form == WC_ML_KEM_PRIVKEY_EXPANDED) {
        ret = wc_MlKemKey_PrivateKeyToDer(key, output, len);
    }
    else if ((form != WC_ML_KEM_PRIVKEY_SEED) &&
             (form != WC_ML_KEM_PRIVKEY_BOTH)) {
        ret = BAD_FUNC_ARG;
    }
#ifdef WOLFSSL_MLKEM_NO_MAKE_KEY
    else {
        ret = NOT_COMPILED_IN;
    }
#else
    else if ((key->flags & MLKEM_FLAG_SEED_SET) == 0) {
        ret = MISSING_KEY;
    }
    else if ((form == WC_ML_KEM_PRIVKEY_BOTH) &&
             ((key->flags & MLKEM_FLAG_PRIV_SET) == 0)) {
        ret = BAD_STATE_E;
    }
    else {
        XMEMCPY(seed, key->d, WC_ML_KEM_SYM_SZ);
        XMEMCPY(seed + WC_ML_KEM_SYM_SZ, key->z, WC_ML_KEM_SYM_SZ);
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("mlkem der seed", seed, sizeof(seed));
    #endif
        if (form == WC_ML_KEM_PRIVKEY_BOTH) {
            /* privKey is only read when output is given. */
            priv = (byte*)key;
            ret = wc_MlKemKey_PrivateKeySize(key, &privLen);
        }
        if (ret == 0) {
            ret = mlkem_type_to_oid_sum(key->type, &oidSum);
        }
        if (ret == 0) {
            sz = SetAsymKeyDerSeed(seed, sizeof(seed), priv, privLen, NULL, 0,
                oidSum);
            if (sz < 0) {
                ret = sz;
            }
            else if (output == NULL) {
                ret = sz;
            }
            else if (len < (word32)sz) {
                ret = BUFFER_E;
            }
            else {
                if (priv != NULL) {
                    /* The expanded key is last, so encode it in place. */
                    priv = output + ((word32)sz - privLen);
                    ret = wc_MlKemKey_EncodePrivateKey(key, priv, privLen);
                }
                if (ret == 0) {
                    ret = SetAsymKeyDerSeed(seed, sizeof(seed), priv, privLen,
                        output, len, oidSum);
                }
                if (ret < 0) {
                    ForceZero(output, (word32)sz);
                }
            }
        }
        ForceZero(seed, sizeof(seed));
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(seed, sizeof(seed));
    #endif
    }
#endif

    return ret;
}
#endif /* WC_ENABLE_ASYM_KEY_EXPORT */

#ifdef WC_ENABLE_ASYM_KEY_IMPORT
/* Take the parameter set from a DER algorithm OID sum.
 *
 * @param  [in, out]  key     ML-KEM key object with no parameter set yet.
 * @param  [in]       oidSum  Key OID sum read from the DER.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when the OID is not an ML-KEM key OID.
 * @return  NOT_COMPILED_IN when the parameter set is not in this build.
 */
static int mlkem_key_adopt_type(MlKemKey* key, int oidSum)
{
    int type = 0;
    int ret = mlkem_type_from_oid_sum(oidSum, &type);

    if (ret == 0) {
        switch (type) {
#ifndef WOLFSSL_NO_ML_KEM
    #ifdef WOLFSSL_WC_ML_KEM_512
        case WC_ML_KEM_512:
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_768
        case WC_ML_KEM_768:
            break;
    #endif
    #ifdef WOLFSSL_WC_ML_KEM_1024
        case WC_ML_KEM_1024:
            break;
    #endif
#endif
        default:
            ret = NOT_COMPILED_IN;
            break;
        }
    }
    if (ret == 0) {
        key->type = type;
        key->flags |= MLKEM_FLAG_TYPE_SET;
    }

    return ret;
}

/* Decode a DER SubjectPublicKeyInfo into an ML-KEM public key.
 *
 * Takes wrapped DER, unlike wc_MlKemKey_DecodePublicKey which takes the raw
 * encoded key. A key initialized for a parameter set holds the DER to it; one
 * initialized WC_ML_KEM_TYPE_UNSET takes it from the algorithm OID.
 *
 * @param  [in, out]  key       ML-KEM key object.
 * @param  [in]       input     DER buffer.
 * @param  [in]       inSz      Size of DER buffer in bytes.
 * @param  [in, out]  inOutIdx  On in, index into buffer; on out, index after.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a pointer is NULL.
 * @return  ASN_PARSE_E when the DER is invalid or names another parameter set.
 */
int wc_MlKemKey_PublicKeyDecode(MlKemKey* key, const byte* input, word32 inSz,
    word32* inOutIdx)
{
    int ret = 0;
    int keyType = ANONk;
    const byte* pubKey = NULL;
    word32 pubKeyLen = 0;

    if ((key == NULL) || (input == NULL) || (inOutIdx == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && ((key->flags & MLKEM_FLAG_TYPE_SET) != 0)) {
        /* A parameter set was named at init, so hold the DER to it. */
        ret = mlkem_type_to_oid_sum(key->type, &keyType);
    }
    if (ret == 0) {
        /* keyType is ANONk when none was named, which auto-detects. */
        ret = DecodeAsymKeyPublic_Assign(input, inOutIdx, inSz, &pubKey,
            &pubKeyLen, &keyType);
    }
    if ((ret == 0) && ((key->flags & MLKEM_FLAG_TYPE_SET) == 0)) {
        ret = mlkem_key_adopt_type(key, keyType);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_DecodePublicKey(key, pubKey, pubKeyLen);
    }

    return ret;
}

#if defined(WOLFSSL_MLKEM_NO_MAKE_KEY) || defined(WOLF_CRYPTO_CB_ONLY_MLKEM)
    #define MLKEM_NO_SEED_EXPAND
#endif

/* Decode a DER PKCS#8 OneAsymmetricKey into an ML-KEM private key.
 *
 * All three RFC 9935 Section 6 CHOICE shapes are accepted: the 64 byte seed
 * under an implicit [0], the expanded decapsulation key as an OCTET STRING,
 * and the SEQUENCE carrying both. A seed is expanded with
 * ML-KEM.KeyGen_internal(d,z); when both forms are present the expanded key
 * is regenerated from the seed and the two are compared, per RFC 9935
 * Section 8. The parameter set must match the initialized key object, as
 * described for wc_MlKemKey_PublicKeyDecode.
 *
 * A WOLFSSL_MLKEM_NO_MAKE_KEY or WOLF_CRYPTO_CB_ONLY_MLKEM build cannot
 * expand a seed, so it cannot run the Section 8 check either and rejects any
 * key carrying one, including the "both" shape.
 *
 * @param  [in, out]  key       ML-KEM key object.
 * @param  [in]       input     DER buffer.
 * @param  [in]       inSz      Size of DER buffer in bytes.
 * @param  [in, out]  inOutIdx  On in, index into buffer; on out, index after.
 * @return  0 on success.
 * @return  BAD_FUNC_ARG when a pointer is NULL.
 * @return  ASN_PARSE_E when the DER is invalid, names another parameter set,
 *          carries a seed that is not 64 bytes, or carries a seed and an
 *          expanded key that disagree.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  NOT_COMPILED_IN when a key carrying a seed is decoded in a
 *          WOLFSSL_MLKEM_NO_MAKE_KEY or WOLF_CRYPTO_CB_ONLY_MLKEM build.
 * @return  BAD_COND_E when fault attack detected.
 */
int wc_MlKemKey_PrivateKeyDecode(MlKemKey* key, const byte* input, word32 inSz,
    word32* inOutIdx)
{
    int ret = 0;
    int keyType = ANONk;
    const byte* seed = NULL;
    word32 seedLen = 0;
    const byte* privKey = NULL;
    word32 privKeyLen = 0;
    const byte* pubKey = NULL;
    word32 pubKeyLen = 0;
#ifndef MLKEM_NO_SEED_EXPAND
    int keyExpanded = 0;
#endif

    if ((key == NULL) || (input == NULL) || (inOutIdx == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && ((key->flags & MLKEM_FLAG_TYPE_SET) != 0)) {
        /* A parameter set was named at init, so hold the DER to it. */
        ret = mlkem_type_to_oid_sum(key->type, &keyType);
    }
    if (ret == 0) {
        /* RFC 9935 Section 6 gives privateKey three CHOICE shapes: a 64 byte
         * seed under an implicit [0], the expanded key as an OCTET STRING, or
         * a SEQUENCE carrying both. The template decoder reports which. */
        ret = DecodeAsymKey_Assign(input, inOutIdx, inSz, &seed, &seedLen,
            &privKey, &privKeyLen, &pubKey, &pubKeyLen, &keyType);
    }
    if ((ret == 0) && ((key->flags & MLKEM_FLAG_TYPE_SET) == 0)) {
        ret = mlkem_key_adopt_type(key, keyType);
    }
#ifdef MLKEM_NO_SEED_EXPAND
    /* Expanding a seed needs key generation, which this build lacks. That
     * rules out the "both" shape too: without the RFC 9935 Section 8
     * comparison, trusting the expanded half would accept a tampered file. */
    if ((ret == 0) && (seed != NULL)) {
        WOLFSSL_MSG("ML-KEM seed needs key generation, which is not built");
        ret = NOT_COMPILED_IN;
    }
    if (ret == 0) {
        ret = wc_MlKemKey_DecodePrivateKey(key, privKey, privKeyLen);
    }
#else
    if ((ret == 0) && (seed != NULL)) {
        if (seedLen != WC_ML_KEM_MAKEKEY_RAND_SZ) {
            ret = ASN_PARSE_E;
        }
        else {
            /* Expand with ML-KEM.KeyGen_internal(d,z), FIPS 203 algorithm 16,
             * taking the first 32 octets as d and the rest as z. */
        #ifdef WC_MLKEM_NONBLOCK
            /* A decode runs to completion: abandon what is in flight on the
             * key being replaced and expand the seed blocking. */
            wc_MlKemNonBlock* nb = key->nb;

            mlkemkey_nb_release(key);
            key->nb = NULL;
        #endif
            ret = wc_MlKemKey_MakeKeyWithRandom(key, seed, (int)seedLen);
        #ifdef WC_MLKEM_NONBLOCK
            key->nb = nb;
        #endif
            if (ret == 0) {
                keyExpanded = 1;
            }
        }
    }
    if ((ret == 0) && (seed != NULL) && (privKey != NULL)) {
        /* The "both" shape. RFC 9935 Section 8: regenerate the expanded form
         * from the seed and reject the key when the two disagree. */
        byte* expanded = NULL;
        word32 expandedLen = 0;

        ret = wc_MlKemKey_PrivateKeySize(key, &expandedLen);
        if ((ret == 0) && (expandedLen != privKeyLen)) {
            ret = ASN_PARSE_E;
        }
        if (ret == 0) {
            expanded = (byte*)XMALLOC(expandedLen, key->heap,
                DYNAMIC_TYPE_TMP_BUFFER);
            if (expanded == NULL) {
                ret = MEMORY_E;
            }
        }
        if (ret == 0) {
            ret = wc_MlKemKey_EncodePrivateKey(key, expanded, expandedLen);
        }
        if (ret == 0) {
            if (XMEMCMP(expanded, privKey, expandedLen) != 0) {
                WOLFSSL_MSG("ML-KEM seed and expandedKey disagree");
                ret = ASN_PARSE_E;
            }
        }
        if (expanded != NULL) {
            ForceZero(expanded, expandedLen);
            XFREE(expanded, key->heap, DYNAMIC_TYPE_TMP_BUFFER);
        }
    }
    if ((ret != 0) && keyExpanded) {
        /* The seed was expanded before it could be checked, so scrub it; a
         * failure must not leave a usable private key behind. Gated on the
         * expansion having run, not on seed != NULL: a wrong-length seed never
         * reaches it, and priv may still be NULL under DYNAMIC_KEYS. */
        mlkemkey_wipe_priv(key);
        key->flags &= MLKEM_FLAG_TYPE_SET;
    }
    else if ((ret == 0) && (seed == NULL)) {
        ret = wc_MlKemKey_DecodePrivateKey(key, privKey, privKeyLen);
    }
#endif /* MLKEM_NO_SEED_EXPAND */

    return ret;
}
#endif /* WC_ENABLE_ASYM_KEY_IMPORT */

#endif /* !WOLFSSL_MLKEM_NO_ASN1 */

#endif /* WOLFSSL_HAVE_MLKEM */
