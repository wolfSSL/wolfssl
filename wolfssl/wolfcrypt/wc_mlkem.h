/* wc_mlkem.h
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

/*!
    \file wolfssl/wolfcrypt/wc_mlkem.h
 */

#ifndef WOLF_CRYPT_WC_MLKEM_H
#define WOLF_CRYPT_WC_MLKEM_H

#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/sha3.h>
#ifdef WOLFSSL_ASYNC_CRYPT
    #include <wolfssl/wolfcrypt/async.h>
#endif
#if defined(WOLFSSL_SHA3) && defined(V5_NONFIPS_SHAKE)
    /* Must come after sha3.h here, unlike the other override sites: sha3.h
    * processes first with SHAKE off, so shake.h's own fallback typedef and
    * prototypes are what actually declare wc_Shake here. Moving it ahead
    * breaks the build. */
    #include <wolfssl/wolfcrypt/shake.h>
#endif

#ifdef WOLFSSL_HAVE_MLKEM

#ifdef __cplusplus
    extern "C" {
#endif

#if FIPS_VERSION3_GE(7,0,0)
    extern const unsigned int wolfCrypt_FIPS_mlkem_ro_sanity[2];
    WOLFSSL_LOCAL int wolfCrypt_FIPS_MLKEM_sanity(void);
#endif

#ifdef WOLFSSL_KYBER_NO_MAKE_KEY
    #define WOLFSSL_MLKEM_NO_MAKE_KEY
#endif
#ifdef WOLFSSL_KYBER_NO_ENCAPSULATE
    #define WOLFSSL_MLKEM_NO_ENCAPSULATE
#endif
#ifdef WOLFSSL_KYBER_NO_DECAPSULATE
    #define WOLFSSL_MLKEM_NO_DECAPSULATE
#endif

#define MLKEM_NOINLINE      WC_NO_INLINE

/* SHAKE128 rate. */
#define XOF_BLOCK_SIZE      168

/* Modulus of co-efficients of polynomial. */
#define MLKEM_Q             3329

/* Number of co-efficients in polynomial. */
#define MLKEM_N             256

/* Define algorithm type when not excluded. */
#ifndef WOLFSSL_NO_ML_KEM
    #if !defined(WOLFSSL_NO_ML_KEM_512)
        #define WOLFSSL_WC_ML_KEM_512
    #endif
    #if !defined(WOLFSSL_NO_ML_KEM_768)
        #define WOLFSSL_WC_ML_KEM_768
    #endif
    #if !defined(WOLFSSL_NO_ML_KEM_1024)
        #define WOLFSSL_WC_ML_KEM_1024
    #endif

    #if !defined(WOLFSSL_WC_ML_KEM_512) && !defined(WOLFSSL_WC_ML_KEM_768) && \
        !defined(WOLFSSL_WC_ML_KEM_1024)
        #error "No ML-KEM key size chosen."
    #endif
#endif

#ifdef WOLFSSL_MLKEM_KYBER
    #ifndef WOLFSSL_NO_KYBER512
        #define WOLFSSL_KYBER512
        #define WOLFSSL_WC_ML_KEM_512
    #endif
    #ifndef WOLFSSL_NO_KYBER768
        #define WOLFSSL_KYBER768
        #define WOLFSSL_WC_ML_KEM_768
    #endif
    #ifndef WOLFSSL_NO_KYBER1024
        #define WOLFSSL_KYBER1024
        #define WOLFSSL_WC_ML_KEM_1024
    #endif

    #if !defined(WOLFSSL_KYBER512) && !defined(WOLFSSL_KYBER768) && \
        !defined(WOLFSSL_KYBER1024)
        #error "No Kyber key size chosen."
    #endif
#endif

/* Size of a polynomial vector based on dimensions. */
#define MLKEM_POLY_VEC_SZ(k) ((k) * WC_ML_KEM_POLY_SIZE)
/* Size of a compressed polynomial based on bits per coefficient. */
#define MLKEM_POLY_COMPRESSED_SZ(b) ((b) * (MLKEM_N / 8))
/* Size of a compressed vector polynomial based on dimensions and bits per
 * coefficient. */
#define MLKEM_POLY_VEC_COMPRESSED_SZ(k, b) ((k) * ((b) * (MLKEM_N / 8)))

#ifdef WOLFSSL_WC_ML_KEM_512
#define WC_ML_KEM_512_K                     2
/* Number of bits of random to create noise from. */
#define WC_ML_KEM_512_ETA1                  MLKEM_CBD_ETA3
/* Size of a polynomial vector. */
#define WC_ML_KEM_512_POLY_VEC_SZ           MLKEM_POLY_VEC_SZ(WC_ML_KEM_512_K)
/* Size of a compressed polynomial based on bits per coefficient. */
#define WC_ML_KEM_512_POLY_COMPRESSED_SZ    MLKEM_POLY_COMPRESSED_SZ(4)
/* Size of a compressed vector polynomial based on dimensions and bits per
 * coefficient. */
#define WC_ML_KEM_512_POLY_VEC_COMPRESSED_SZ  \
    MLKEM_POLY_VEC_COMPRESSED_SZ(WC_ML_KEM_512_K, 10)

/* Public key size. */
#define WC_ML_KEM_512_PUBLIC_KEY_SIZE  \
    (WC_ML_KEM_512_POLY_VEC_SZ + WC_ML_KEM_SYM_SZ)
/* Private key size. */
#define WC_ML_KEM_512_PRIVATE_KEY_SIZE \
    (WC_ML_KEM_512_POLY_VEC_SZ + WC_ML_KEM_512_PUBLIC_KEY_SIZE + \
     2 * WC_ML_KEM_SYM_SZ)
/* Cipher text size. */
#define WC_ML_KEM_512_CIPHER_TEXT_SIZE \
    (WC_ML_KEM_512_POLY_VEC_COMPRESSED_SZ + WC_ML_KEM_512_POLY_COMPRESSED_SZ)
#endif

#ifdef WOLFSSL_WC_ML_KEM_768
#define WC_ML_KEM_768_K                     3
/* Number of bits of random to create noise from. */
#define WC_ML_KEM_768_ETA1                  MLKEM_CBD_ETA2

/* Size of a polynomial vector. */
#define WC_ML_KEM_768_POLY_VEC_SZ           MLKEM_POLY_VEC_SZ(WC_ML_KEM_768_K)
/* Size of a compressed polynomial based on bits per coefficient. */
#define WC_ML_KEM_768_POLY_COMPRESSED_SZ    MLKEM_POLY_COMPRESSED_SZ(4)
/* Size of a compressed vector polynomial based on dimensions and bits per
 * coefficient. */
#define WC_ML_KEM_768_POLY_VEC_COMPRESSED_SZ  \
    MLKEM_POLY_VEC_COMPRESSED_SZ(WC_ML_KEM_768_K, 10)

/* Public key size. */
#define WC_ML_KEM_768_PUBLIC_KEY_SIZE  \
    (WC_ML_KEM_768_POLY_VEC_SZ + WC_ML_KEM_SYM_SZ)
/* Private key size. */
#define WC_ML_KEM_768_PRIVATE_KEY_SIZE \
    (WC_ML_KEM_768_POLY_VEC_SZ + WC_ML_KEM_768_PUBLIC_KEY_SIZE + \
     2 * WC_ML_KEM_SYM_SZ)
/* Cipher text size. */
#define WC_ML_KEM_768_CIPHER_TEXT_SIZE \
    (WC_ML_KEM_768_POLY_VEC_COMPRESSED_SZ + WC_ML_KEM_768_POLY_COMPRESSED_SZ)
#endif

#ifdef WOLFSSL_WC_ML_KEM_1024
#define WC_ML_KEM_1024_K                    4
/* Number of bits of random to create noise from. */
#define WC_ML_KEM_1024_ETA1                 MLKEM_CBD_ETA2

/* Size of a polynomial vector. */
#define WC_ML_KEM_1024_POLY_VEC_SZ          MLKEM_POLY_VEC_SZ(WC_ML_KEM_1024_K)
/* Size of a compressed polynomial based on bits per coefficient. */
#define WC_ML_KEM_1024_POLY_COMPRESSED_SZ   MLKEM_POLY_COMPRESSED_SZ(5)
/* Size of a compressed vector polynomial based on dimensions and bits per
 * coefficient. */
#define WC_ML_KEM_1024_POLY_VEC_COMPRESSED_SZ \
    MLKEM_POLY_VEC_COMPRESSED_SZ(WC_ML_KEM_1024_K, 11)

/* Public key size. */
#define WC_ML_KEM_1024_PUBLIC_KEY_SIZE  \
    (WC_ML_KEM_1024_POLY_VEC_SZ + WC_ML_KEM_SYM_SZ)
/* Private key size. */
#define WC_ML_KEM_1024_PRIVATE_KEY_SIZE \
    (WC_ML_KEM_1024_POLY_VEC_SZ + WC_ML_KEM_1024_PUBLIC_KEY_SIZE + \
     2 * WC_ML_KEM_SYM_SZ)
/* Cipher text size. */
#define WC_ML_KEM_1024_CIPHER_TEXT_SIZE \
    (WC_ML_KEM_1024_POLY_VEC_COMPRESSED_SZ + WC_ML_KEM_1024_POLY_COMPRESSED_SZ)
#endif

#ifndef WC_ML_KEM_MAX_K
#ifdef WOLFSSL_WC_ML_KEM_1024
#define WC_ML_KEM_MAX_K                 WC_ML_KEM_1024_K
#define WC_ML_KEM_MAX_PRIVATE_KEY_SIZE  WC_ML_KEM_1024_PRIVATE_KEY_SIZE
#define WC_ML_KEM_MAX_PUBLIC_KEY_SIZE   WC_ML_KEM_1024_PUBLIC_KEY_SIZE
#define WC_ML_KEM_MAX_CIPHER_TEXT_SIZE  WC_ML_KEM_1024_CIPHER_TEXT_SIZE
#elif defined(WOLFSSL_WC_ML_KEM_768)
#define WC_ML_KEM_MAX_K                 WC_ML_KEM_768_K
#define WC_ML_KEM_MAX_PRIVATE_KEY_SIZE  WC_ML_KEM_768_PRIVATE_KEY_SIZE
#define WC_ML_KEM_MAX_PUBLIC_KEY_SIZE   WC_ML_KEM_768_PUBLIC_KEY_SIZE
#define WC_ML_KEM_MAX_CIPHER_TEXT_SIZE  WC_ML_KEM_768_CIPHER_TEXT_SIZE
#elif defined(WOLFSSL_WC_ML_KEM_512)
#define WC_ML_KEM_MAX_K                 WC_ML_KEM_512_K
#define WC_ML_KEM_MAX_PRIVATE_KEY_SIZE  WC_ML_KEM_512_PRIVATE_KEY_SIZE
#define WC_ML_KEM_MAX_PUBLIC_KEY_SIZE   WC_ML_KEM_512_PUBLIC_KEY_SIZE
#define WC_ML_KEM_MAX_CIPHER_TEXT_SIZE  WC_ML_KEM_512_CIPHER_TEXT_SIZE
#endif
#endif /* WC_ML_KEM_MAX_K */

#define KYBER_N             MLKEM_N

/* Size of a polynomial vector based on dimensions. */
#define KYBER_POLY_VEC_SZ(k) ((k) * KYBER_POLY_SIZE)
/* Size of a compressed polynomial based on bits per coefficient. */
#define KYBER_POLY_COMPRESSED_SZ(b) ((b) * (KYBER_N / 8))
/* Size of a compressed vector polynomial based on dimensions and bits per
 * coefficient. */
#define KYBER_POLY_VEC_COMPRESSED_SZ(k, b) ((k) * ((b) * (KYBER_N / 8)))


/* Kyber-512 parameters */
/* Number of polynomials in a vector and vectors in a matrix. */
#define KYBER512_K          2

/* Size of a polynomial vector. */
#define KYBER512_POLY_VEC_SZ             KYBER_POLY_VEC_SZ(KYBER512_K)
/* Size of a compressed polynomial based on bits per coefficient. */
#define KYBER512_POLY_COMPRESSED_SZ      KYBER_POLY_COMPRESSED_SZ(4)
/* Size of a compressed vector polynomial based on dimensions and bits per
 * coefficient. */
#define KYBER512_POLY_VEC_COMPRESSED_SZ  \
    KYBER_POLY_VEC_COMPRESSED_SZ(KYBER512_K, 10)

/* Public key size. */
#define KYBER512_PUBLIC_KEY_SIZE  \
    (KYBER512_POLY_VEC_SZ + KYBER_SYM_SZ)
/* Private key size. */
#define KYBER512_PRIVATE_KEY_SIZE \
    (KYBER512_POLY_VEC_SZ + KYBER512_PUBLIC_KEY_SIZE + 2 * KYBER_SYM_SZ)
/* Cipher text size. */
#define KYBER512_CIPHER_TEXT_SIZE \
    (KYBER512_POLY_VEC_COMPRESSED_SZ + KYBER512_POLY_COMPRESSED_SZ)

/* Kyber-768 parameters */
/* Number of polynomials in a vector and vectors in a matrix. */
#define KYBER768_K          3

/* Size of a polynomial vector. */
#define KYBER768_POLY_VEC_SZ             KYBER_POLY_VEC_SZ(KYBER768_K)
/* Size of a compressed polynomial based on bits per coefficient. */
#define KYBER768_POLY_COMPRESSED_SZ      KYBER_POLY_COMPRESSED_SZ(4)
/* Size of a compressed vector polynomial based on dimensions and bits per
 * coefficient. */
#define KYBER768_POLY_VEC_COMPRESSED_SZ  \
    KYBER_POLY_VEC_COMPRESSED_SZ(KYBER768_K, 10)

/* Public key size. */
#define KYBER768_PUBLIC_KEY_SIZE  \
    (KYBER768_POLY_VEC_SZ + KYBER_SYM_SZ)
/* Private key size. */
#define KYBER768_PRIVATE_KEY_SIZE \
    (KYBER768_POLY_VEC_SZ + KYBER768_PUBLIC_KEY_SIZE + 2 * KYBER_SYM_SZ)
/* Cipher text size. */
#define KYBER768_CIPHER_TEXT_SIZE \
    (KYBER768_POLY_VEC_COMPRESSED_SZ + KYBER768_POLY_COMPRESSED_SZ)

/* Kyber-1024 parameters */
/* Number of polynomials in a vector and vectors in a matrix. */
#define KYBER1024_K         4

/* Size of a polynomial vector. */
#define KYBER1024_POLY_VEC_SZ             KYBER_POLY_VEC_SZ(KYBER1024_K)
/* Size of a compressed polynomial based on bits per coefficient. */
#define KYBER1024_POLY_COMPRESSED_SZ      KYBER_POLY_COMPRESSED_SZ(5)
/* Size of a compressed vector polynomial based on dimensions and bits per
 * coefficient. */
#define KYBER1024_POLY_VEC_COMPRESSED_SZ \
    KYBER_POLY_VEC_COMPRESSED_SZ(KYBER1024_K, 11)

/* Public key size. */
#define KYBER1024_PUBLIC_KEY_SIZE  \
    (KYBER1024_POLY_VEC_SZ + KYBER_SYM_SZ)
/* Private key size. */
#define KYBER1024_PRIVATE_KEY_SIZE \
    (KYBER1024_POLY_VEC_SZ + KYBER1024_PUBLIC_KEY_SIZE + 2 * KYBER_SYM_SZ)
/* Cipher text size. */
#define KYBER1024_CIPHER_TEXT_SIZE \
    (KYBER1024_POLY_VEC_COMPRESSED_SZ + KYBER1024_POLY_COMPRESSED_SZ)


/* Maximum dimensions and sizes of supported key types. */
#ifdef WOLFSSL_KYBER1024
#define KYBER_MAX_K                 KYBER1024_K
#define KYBER_MAX_PRIVATE_KEY_SIZE  KYBER1024_PRIVATE_KEY_SIZE
#define KYBER_MAX_PUBLIC_KEY_SIZE   KYBER1024_PUBLIC_KEY_SIZE
#define KYBER_MAX_CIPHER_TEXT_SIZE  KYBER1024_CIPHER_TEXT_SIZE
#elif defined(WOLFSSL_KYBER768)
#define KYBER_MAX_K                 KYBER768_K
#define KYBER_MAX_PRIVATE_KEY_SIZE  KYBER768_PRIVATE_KEY_SIZE
#define KYBER_MAX_PUBLIC_KEY_SIZE   KYBER768_PUBLIC_KEY_SIZE
#define KYBER_MAX_CIPHER_TEXT_SIZE  KYBER768_CIPHER_TEXT_SIZE
#elif defined(WOLFSSL_KYBER512)
#define KYBER_MAX_K                 KYBER512_K
#define KYBER_MAX_PRIVATE_KEY_SIZE  KYBER512_PRIVATE_KEY_SIZE
#define KYBER_MAX_PUBLIC_KEY_SIZE   KYBER512_PUBLIC_KEY_SIZE
#define KYBER_MAX_CIPHER_TEXT_SIZE  KYBER512_CIPHER_TEXT_SIZE
#endif

#define KYBER_SYM_SZ            WC_ML_KEM_SYM_SZ
#define KYBER_SS_SZ             WC_ML_KEM_SS_SZ
#define KYBER_MAKEKEY_RAND_SZ   WC_ML_KEM_MAKEKEY_RAND_SZ
#define KYBER_ENC_RAND_SZ       WC_ML_KEM_ENC_RAND_SZ
#define KYBER_POLY_SIZE         WC_ML_KEM_POLY_SIZE


enum {
    WC_ML_KEM_512  = 0,
    WC_ML_KEM_768  = 1,
    WC_ML_KEM_1024 = 2,

    MLKEM_KYBER = 0x10,
    KYBER512  = 0 | MLKEM_KYBER,
    KYBER768  = 1 | MLKEM_KYBER,
    KYBER1024 = 2 | MLKEM_KYBER,

    KYBER_LEVEL1 = KYBER512,
    KYBER_LEVEL3 = KYBER768,
    KYBER_LEVEL5 = KYBER1024,

    /* Pass to wc_MlKemKey_Init to set the object up without committing to a
     * parameter set, leaving a DER decode to take it from the algorithm OID.
     * Deliberately not 0: a zeroed object is indistinguishable from one
     * holding WC_ML_KEM_512, so MLKEM_FLAG_TYPE_SET is what actually
     * separates the two. */
    WC_ML_KEM_TYPE_UNSET = 0x20,

    /* Symmetric data size. */
    WC_ML_KEM_SYM_SZ            = 32,
    /* Shared secret size. */
    WC_ML_KEM_SS_SZ             = 32,
    /* Size of random required for making a key. */
    WC_ML_KEM_MAKEKEY_RAND_SZ   = 2 * WC_ML_KEM_SYM_SZ,
    /* Size of random required for encapsulation. */
    WC_ML_KEM_ENC_RAND_SZ       = WC_ML_KEM_SYM_SZ,

    /* Encoded polynomial size. */
    WC_ML_KEM_POLY_SIZE         = 384,

    /* Flags of ML-KEM keys. */
    MLKEM_FLAG_PRIV_SET = 0x0001,
    MLKEM_FLAG_PUB_SET  = 0x0002,
    MLKEM_FLAG_BOTH_SET = 0x0003,
    MLKEM_FLAG_H_SET    = 0x0004,
    MLKEM_FLAG_A_SET    = 0x0008,
    /* Set by wc_MlKemKey_Init when a parameter set was named. */
    MLKEM_FLAG_TYPE_SET = 0x0010,

    /* 2 bits of random used to create noise value. */
    MLKEM_CBD_ETA2      = 2,
    /* 3 bits of random used to create noise value. */
    MLKEM_CBD_ETA3      = 3,

    /* Number of bits to compress to. */
    MLKEM_COMP_4BITS    =  4,
    MLKEM_COMP_5BITS    =  5,
    MLKEM_COMP_10BITS   = 10,
    MLKEM_COMP_11BITS   = 11
};

#ifdef WOLF_PRIVATE_KEY_ID
    #define MLKEM_MAX_ID_LEN    32
    #define MLKEM_MAX_LABEL_LEN 32
#endif

/* The data type of the hash function. */
#define MLKEM_HASH_T    wc_Sha3

/* The data type of the pseudo-random function. */
#define MLKEM_PRF_T     wc_Shake

/* ML-KEM key. */
#ifdef WC_MLKEM_NONBLOCK
/* Resumable state for a non-blocking ML-KEM operation. Attach one to a key with
 * wc_MlKemKey_set_nonblock(); the operation then runs one chunk per call,
 * returning MP_WOULDBLOCK at each yield point until it returns a final result.
 * Only the small-memory build (WOLFSSL_MLKEM_*_SMALL_MEM) is supported.
 *
 * Re-invoke the same function with the same arguments until it stops returning
 * MP_WOULDBLOCK. The context records which operation owns it and what that
 * operation was started with: calling a different operation, or the same one
 * with other arguments, releases what was in flight and starts over. So does
 * decoding a key into the key. A resumed decapsulation whose cipher text was
 * rewritten in place since it started returns BAD_STATE_E. A key generation
 * from an RNG has no arguments to tell it from the one in flight, so it
 * resumes that one: re-attach the context to start another.
 *
 * With the software async device (WOLFSSL_ASYNC_CRYPT_SW) and a key opened on
 * it, the operation instead returns WC_PENDING_E once and the poll runs it to
 * completion: finish it with wc_AsyncWait(..., WC_ASYNC_FLAG_NONE) and do not
 * call it again, as for X25519. */
typedef struct wc_MlKemNonBlock {
    void*  work;     /* keygen/encapsulate vectors, kept alive across yields */
    void*  decWork;  /* decapsulate scratch: msg and kr for the re-encryption */
    const void* arg; /* cipher text buffer the operation was started with */
    word32 workSz;   /* sizes of the two above, for release on abandon */
    word32 decWorkSz;
    int    state;    /* keygen / decapsulate phase cursor */
    int    encState; /* encapsulate phase cursor (direct or re-encryption) */
    int    cmpFail;  /* re-encryption block compare result so far */
    word16 row;      /* per-row loop cursor */
    byte   op;       /* operation that owns the context, 0 when idle */
    byte   fromRng;  /* its randomness was drawn here, not passed in */
    /* What the operation is bound to. keygen: d||z. encapsulate: m.
     * decapsulate: hash of the cipher text. */
    byte   rand[WC_ML_KEM_MAKEKEY_RAND_SZ];
} wc_MlKemNonBlock;
#endif /* WC_MLKEM_NONBLOCK */

struct MlKemKey {
    /* Type of key: WC_ML_KEM_512, WC_ML_KEM_768, WC_ML_KEM_1024 */
    int type;
#ifdef WOLFSSL_MLKEM_DYNAMIC_KEYS
    /* Allocated size of priv buffer in bytes. */
    word32 privAllocSz;
#endif
    /* Dynamic memory allocation hint. */
    void* heap;
#if defined(WOLF_CRYPTO_CB)
    /* Device context for hardware key handle. */
    void* devCtx;
    /* Device Id. */
    int devId;
#endif
    /* Flags indicating what is stored in the key. */
    int flags;

#ifdef WOLF_PRIVATE_KEY_ID
    byte id[MLKEM_MAX_ID_LEN];
    int  idLen;
    char label[MLKEM_MAX_LABEL_LEN];
    int  labelLen;
#endif

    /* A hash function object. */
    MLKEM_HASH_T hash;
    /* A pseudo-random function object. */
    MLKEM_PRF_T prf;
#ifdef WC_MLKEM_NONBLOCK
    /* Non-NULL selects resumable (non-blocking) operation. */
    wc_MlKemNonBlock* nb;
#endif
#ifdef WOLFSSL_ASYNC_CRYPT
    WC_ASYNC_DEV asyncDev;
#endif

#ifndef WOLFSSL_MLKEM_DYNAMIC_KEYS
    /* Private key as a vector. */
    sword16 priv[WC_ML_KEM_MAX_K * MLKEM_N];
    /* Public key as a vector. */
    sword16 pub[WC_ML_KEM_MAX_K * MLKEM_N];
#else
    /* Private key as a vector (dynamically allocated). */
    sword16* priv;
    /* Public key as a vector (dynamically allocated). */
    sword16* pub;
#endif
    /* Public seed. */
    byte pubSeed[WC_ML_KEM_SYM_SZ];
    /* Public hash - hash of encoded public key. */
    byte h[WC_ML_KEM_SYM_SZ];
    /* Randomizer for decapsulation. */
    byte z[WC_ML_KEM_SYM_SZ];
#ifdef WOLFSSL_MLKEM_CACHE_A
#ifndef WOLFSSL_MLKEM_DYNAMIC_KEYS
    /* Cached matrix A. */
    sword16 a[WC_ML_KEM_MAX_K * WC_ML_KEM_MAX_K * MLKEM_N];
#else
    /* Cached matrix A (dynamically allocated). */
    sword16* a;
#endif
#endif
};

#ifndef WC_MLKEMKEY_TYPE_DEFINED
    typedef struct MlKemKey MlKemKey;
    #define WC_MLKEMKEY_TYPE_DEFINED
#endif

#ifndef WC_NO_CONSTRUCTORS
WOLFSSL_API MlKemKey* wc_MlKemKey_New(int type, void* heap, int devId);
WOLFSSL_API int wc_MlKemKey_Delete(MlKemKey* key, MlKemKey** key_p);
#endif /* !WC_NO_CONSTRUCTORS */

WOLFSSL_API int wc_MlKemKey_Init(MlKemKey* key, int type, void* heap,
    int devId);
WOLFSSL_API int wc_MlKemKey_Free(MlKemKey* key);
#ifdef WC_MLKEM_NONBLOCK
WOLFSSL_API int wc_MlKemKey_set_nonblock(MlKemKey* key, wc_MlKemNonBlock* nb);
#endif
#ifdef WOLF_PRIVATE_KEY_ID
WOLFSSL_API int wc_MlKemKey_Init_Id(MlKemKey* key, int type,
    const unsigned char* id, int len, void* heap, int devId);
WOLFSSL_API int wc_MlKemKey_Init_Label(MlKemKey* key, int type,
    const char* label, void* heap, int devId);
#endif

#ifndef WOLFSSL_MLKEM_NO_MAKE_KEY
WOLFSSL_API int wc_MlKemKey_MakeKey(MlKemKey* key, WC_RNG* rng);
WOLFSSL_API int wc_MlKemKey_MakeKeyWithRandom(MlKemKey* key,
    const unsigned char* rand, int len);
#endif

WOLFSSL_API int wc_MlKemKey_CipherTextSize(MlKemKey* key, word32* len);
WOLFSSL_API int wc_MlKemKey_SharedSecretSize(MlKemKey* key, word32* len);

#ifndef WOLFSSL_MLKEM_NO_ENCAPSULATE
WOLFSSL_API int wc_MlKemKey_Encapsulate(MlKemKey* key, unsigned char* ct,
    unsigned char* ss, WC_RNG* rng);
WOLFSSL_API int wc_MlKemKey_EncapsulateWithRandom(MlKemKey* key,
    unsigned char* ct, unsigned char* ss, const unsigned char* rand, int len);
#endif

#ifndef WOLFSSL_MLKEM_NO_DECAPSULATE
WOLFSSL_API int wc_MlKemKey_Decapsulate(MlKemKey* key, unsigned char* ss,
    const unsigned char* ct, word32 len);
#endif

WOLFSSL_API int wc_MlKemKey_DecodePrivateKey(MlKemKey* key,
    const unsigned char* in, word32 len);
WOLFSSL_API int wc_MlKemKey_DecodePublicKey(MlKemKey* key,
    const unsigned char* in, word32 len);

#ifndef WOLFSSL_MLKEM_NO_ASN1
/* DER (SubjectPublicKeyInfo / PKCS#8) encoding overhead over the raw key. */
#define MLKEM_ASN1_PUB_OVERHEAD  32
#define MLKEM_ASN1_PRV_OVERHEAD  40
/* Maximum DER-encoded key sizes over the enabled parameter sets. Callers may
 * also pass a NULL output to the *ToDer functions to get the exact length. */
#define MLKEM_MAX_PUB_KEY_DER_SIZE \
    (WC_ML_KEM_MAX_PUBLIC_KEY_SIZE + MLKEM_ASN1_PUB_OVERHEAD)
#define MLKEM_MAX_PRV_KEY_DER_SIZE \
    (WC_ML_KEM_MAX_PRIVATE_KEY_SIZE + MLKEM_ASN1_PRV_OVERHEAD)

WOLFSSL_LOCAL
int mlkem_type_from_oid_sum(int oidSum, int* type);
#ifdef WC_ENABLE_ASYM_KEY_EXPORT
WOLFSSL_API int wc_MlKemKey_PublicKeyToDer(MlKemKey* key, byte* output,
    word32 len, int withAlg);
WOLFSSL_API int wc_MlKemKey_PrivateKeyToDer(MlKemKey* key, byte* output,
    word32 len);
#endif /* WC_ENABLE_ASYM_KEY_EXPORT */
#ifdef WC_ENABLE_ASYM_KEY_IMPORT
WOLFSSL_API int wc_MlKemKey_PublicKeyDecode(MlKemKey* key, const byte* input,
    word32 inSz, word32* inOutIdx);
WOLFSSL_API int wc_MlKemKey_PrivateKeyDecode(MlKemKey* key, const byte* input,
    word32 inSz, word32* inOutIdx);
#endif /* WC_ENABLE_ASYM_KEY_IMPORT */
#endif /* !WOLFSSL_MLKEM_NO_ASN1 */

WOLFSSL_API int wc_MlKemKey_PrivateKeySize(MlKemKey* key, word32* len);
WOLFSSL_API int wc_MlKemKey_PublicKeySize(MlKemKey* key, word32* len);
WOLFSSL_API int wc_MlKemKey_EncodePrivateKey(MlKemKey* key, unsigned char* out,
    word32 len);
WOLFSSL_API int wc_MlKemKey_EncodePublicKey(MlKemKey* key, unsigned char* out,
    word32 len);


#define KyberKey            MlKemKey

#define wc_KyberKey_Init(type, key, heap, devId) \
        wc_MlKemKey_Init(key, type, heap, devId)
#define wc_KyberKey_Free                    wc_MlKemKey_Free
#ifdef WOLF_PRIVATE_KEY_ID
#define wc_KyberKey_Init_Id                 wc_MlKemKey_Init_Id
#define wc_KyberKey_Init_Label              wc_MlKemKey_Init_Label
#endif
#define wc_KyberKey_MakeKey                 wc_MlKemKey_MakeKey
#define wc_KyberKey_MakeKeyWithRandom       wc_MlKemKey_MakeKeyWithRandom
#define wc_KyberKey_CipherTextSize          wc_MlKemKey_CipherTextSize
#define wc_KyberKey_SharedSecretSize        wc_MlKemKey_SharedSecretSize
#define wc_KyberKey_Encapsulate             wc_MlKemKey_Encapsulate
#define wc_KyberKey_EncapsulateWithRandom   wc_MlKemKey_EncapsulateWithRandom
#define wc_KyberKey_Decapsulate             wc_MlKemKey_Decapsulate
#define wc_KyberKey_DecodePrivateKey        wc_MlKemKey_DecodePrivateKey
#define wc_KyberKey_DecodePublicKey         wc_MlKemKey_DecodePublicKey
#define wc_KyberKey_PrivateKeySize          wc_MlKemKey_PrivateKeySize
#define wc_KyberKey_PublicKeySize           wc_MlKemKey_PublicKeySize
#define wc_KyberKey_EncodePrivateKey        wc_MlKemKey_EncodePrivateKey
#define wc_KyberKey_EncodePublicKey         wc_MlKemKey_EncodePublicKey


WOLFSSL_LOCAL
void mlkem_init(void);

#ifndef WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM
WOLFSSL_LOCAL
int mlkem_keygen(sword16* priv, sword16* pub, sword16* e, const sword16* a,
    int kp);
#else
WOLFSSL_LOCAL
void mlkem_keygen_ntt_priv(sword16* priv, int kp);
WOLFSSL_LOCAL
int mlkem_keygen_seeds_row(sword16* priv, sword16* pub, MLKEM_PRF_T* prf,
    sword16* e, sword16* cacheA, int kp, byte* seed, byte* noiseSeed, int i);
#endif
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
WOLFSSL_LOCAL
int mlkem_encapsulate(const sword16* pub, sword16* bp, sword16* v,
    const sword16* at, sword16* sp, const sword16* ep, const sword16* epp,
    const sword16* m, int kp);
#else
WOLFSSL_LOCAL
void mlkem_encapsulate_ntt_y(sword16* sp, int kp);
WOLFSSL_LOCAL
int mlkem_encapsulate_seeds_row(MLKEM_PRF_T* prf, byte* c, const byte* cmp,
    int* cmpFail, sword16* bp, sword16* tp, sword16* sp, int kp, byte* seed,
    byte* coins, const sword16* cacheA, sword16* fillA, int i);
WOLFSSL_LOCAL
int mlkem_encapsulate_seeds_tail(const sword16* pub, MLKEM_PRF_T* prf,
    byte* c, const byte* cmp, int* fail, int cmpFail, sword16* bp,
    sword16* tp, sword16* sp, int kp, const byte* msg, byte* coins);
#endif
WOLFSSL_LOCAL
int mlkem_decapsulate(const sword16* priv, sword16* mp, sword16* bp,
    const sword16* v, int kp);

WOLFSSL_LOCAL
int mlkem_gen_matrix(MLKEM_PRF_T* prf, sword16* a, int kp, byte* seed,
    int transposed);
WOLFSSL_LOCAL
int mlkem_get_noise(MLKEM_PRF_T* prf, int kp, sword16* vec1, sword16* vec2,
    sword16* poly, byte* seed);

#if defined(USE_INTEL_SPEEDUP) || \
        (defined(WOLFSSL_ARMASM) && defined(__aarch64__))
WOLFSSL_LOCAL
int mlkem_kdf(const byte* seed, int seedLen, byte* out, int outLen);
#endif
WOLFSSL_LOCAL
int mlkem_hash_new(MLKEM_HASH_T* hash, void* heap, int devId);
WOLFSSL_LOCAL
void mlkem_hash_free(MLKEM_HASH_T* hash);
WOLFSSL_LOCAL
int mlkem_hash256(wc_Sha3* hash, const byte* data, word32 dataLen, byte* out);
WOLFSSL_LOCAL
int mlkem_hash512(wc_Sha3* hash, const byte* data1, word32 data1Len,
    const byte* data2, word32 data2Len, byte* out);

WOLFSSL_LOCAL
int mlkem_derive_secret(MLKEM_PRF_T* prf, const byte* z, const byte* ct,
    word32 ctSz, byte* ss);
#ifndef WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM
WOLFSSL_LOCAL
int mlkem_gen_noise_matrix_derive_secret(MLKEM_PRF_T* prf, sword16* vec1,
    sword16* vec2, sword16* poly, byte* r, sword16* a, int k, byte* seed,
    int transposed, const byte* z, const byte* ct, word32 ctSz, byte* ss);
#endif

/* Noise and matrix generated together: key generation and encapsulation
 * without the small memory implementations, and decapsulation's
 * re-encryption. */
#if (!defined(WOLFSSL_MLKEM_NO_MAKE_KEY) && \
     !defined(WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM)) || \
    ((!defined(WOLFSSL_MLKEM_NO_ENCAPSULATE) || \
      !defined(WOLFSSL_MLKEM_NO_DECAPSULATE)) && \
     !defined(WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM))
    #define MLKEM_GEN_NOISE_MATRIX
#endif
#ifdef MLKEM_GEN_NOISE_MATRIX
WOLFSSL_LOCAL
int mlkem_gen_noise_matrix(MLKEM_PRF_T* prf, sword16* vec1, sword16* vec2,
    sword16* poly, byte* r, sword16* a, int k, byte* seed, int transposed);
#endif

WOLFSSL_LOCAL
int mlkem_prf_reset(MLKEM_PRF_T* prf);
WOLFSSL_LOCAL
int mlkem_prf_new(MLKEM_PRF_T* prf, void* heap, int devId);
WOLFSSL_LOCAL
void mlkem_prf_free(MLKEM_PRF_T* prf);

WOLFSSL_LOCAL
int mlkem_cmp(const byte* a, const byte* b, int sz, int* fail);

WOLFSSL_LOCAL
int mlkem_vec_compress_10(byte* r, sword16* v, unsigned int kp);
WOLFSSL_LOCAL
int mlkem_vec_compress_11(byte* r, sword16* v, unsigned int kp);
WOLFSSL_LOCAL
int mlkem_vec_decompress_10(sword16* v, const unsigned char* b,
    unsigned int kp);
WOLFSSL_LOCAL
int mlkem_vec_decompress_11(sword16* v, const unsigned char* b);

WOLFSSL_LOCAL
int mlkem_compress_4(byte* b, sword16* p);
WOLFSSL_LOCAL
int mlkem_compress_5(byte* b, sword16* p);
WOLFSSL_LOCAL
int mlkem_decompress_4(sword16* p, const unsigned char* b);
WOLFSSL_LOCAL
int mlkem_decompress_5(sword16* p, const unsigned char* b);

WOLFSSL_LOCAL
int mlkem_from_msg(sword16* p, const byte* msg);
WOLFSSL_LOCAL
int mlkem_to_msg(byte* msg, sword16* p);
WOLFSSL_LOCAL
int mlkem_from_bytes(sword16* p, const byte* b, int k);
WOLFSSL_LOCAL
int mlkem_to_bytes(byte* b, sword16* p, int k);
WOLFSSL_LOCAL
int mlkem_check_reduced(const sword16* p, int k);

#ifdef USE_INTEL_SPEEDUP
/* AVX512 assembly for ML-KEM is built (and dispatched at runtime on capable
 * CPUs) whenever the Intel speedups are enabled and AVX512 is not opted out.
 * Matches the HAVE_INTEL_AVX512 guard around the generated assembly. */
#ifndef NO_AVX512_SUPPORT
    #define WOLFSSL_MLKEM_HAVE_INTEL_AVX512
    /* AVX512VBMI (vpermb) functions are built and dispatched at runtime when
     * CPUID reports VBMI. Opt out with NO_AVX512_VBMI_SUPPORT if the assembler
     * cannot emit the vpermb-based *_vbmi routines. VBMI2 (vpcompressw) is a
     * separate opt-out (NO_AVX512_VBMI2_SUPPORT), handled below. */
    #ifndef NO_AVX512_VBMI_SUPPORT
        #define WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
    #endif
    /* AVX512VBMI2 (vpcompressw) is used only by the rejection samplers; every
     * other AVX512 routine is plain AVX512F/BW or VBMI. Opt out with
     * NO_AVX512_VBMI2_SUPPORT when the assembler cannot emit VBMI2 - the
     * AVX512F/BW rej variants (vpcompressd) are then used instead. */
    #ifndef NO_AVX512_VBMI2_SUPPORT
        #define WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI2
    #endif
#endif
WOLFSSL_LOCAL
void mlkem_keygen_avx2(sword16* priv, sword16* pub, sword16* e,
    const sword16* a, int kp);
WOLFSSL_LOCAL
void mlkem_encapsulate_avx2(const sword16* pub, sword16* bp, sword16* v,
    const sword16* at, sword16* sp, const sword16* ep, const sword16* epp,
    const sword16* m, int kp);
WOLFSSL_LOCAL
void mlkem_decapsulate_avx2(const sword16* priv, sword16* mp, sword16* bp,
    const sword16* v, int kp);

WOLFSSL_LOCAL
unsigned int mlkem_rej_uniform_n_avx2(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen);
WOLFSSL_LOCAL
unsigned int mlkem_rej_uniform_avx2(sword16* p, unsigned int len, const byte* r,
    unsigned int rLen);
WOLFSSL_LOCAL
void mlkem_redistribute_21_rand_avx2(const word64* s, byte* r0, byte* r1,
    byte* r2, byte* r3);
WOLFSSL_LOCAL
void mlkem_redistribute_17_rand_avx2(const word64* s, byte* r0, byte* r1,
    byte* r2, byte* r3);
WOLFSSL_LOCAL
void mlkem_redistribute_16_rand_avx2(const word64* s, byte* r0, byte* r1,
    byte* r2, byte* r3);
WOLFSSL_LOCAL
void mlkem_redistribute_8_rand_avx2(const word64* s, byte* r0, byte* r1,
    byte* r2, byte* r3);

WOLFSSL_LOCAL
void mlkem_cbd_eta2_avx2(sword16* p, const byte* r);
WOLFSSL_LOCAL
void mlkem_cbd_eta3_avx2(sword16* p, const byte* r);

WOLFSSL_LOCAL
void mlkem_from_msg_avx2(sword16* p, const byte* msg);
WOLFSSL_LOCAL
void mlkem_to_msg_avx2(byte* msg, sword16* p);

WOLFSSL_LOCAL
void mlkem_from_bytes_avx2(sword16* p, const byte* b);
WOLFSSL_LOCAL
void mlkem_to_bytes_avx2(byte* b, sword16* p);

WOLFSSL_LOCAL
void mlkem_compress_10_avx2(byte* r, const sword16* p, int n);
WOLFSSL_LOCAL
void mlkem_decompress_10_avx2(sword16* p, const byte* r, int n);
WOLFSSL_LOCAL
void mlkem_compress_11_avx2(byte* r, const sword16* p, int n);
WOLFSSL_LOCAL
void mlkem_decompress_11_avx2(sword16* p, const byte* r, int n);

WOLFSSL_LOCAL
void mlkem_compress_4_avx2(byte* r, const sword16* p);
WOLFSSL_LOCAL
void mlkem_decompress_4_avx2(sword16* p, const byte* r);
WOLFSSL_LOCAL
void mlkem_compress_5_avx2(byte* r, const sword16* p);
WOLFSSL_LOCAL
void mlkem_decompress_5_avx2(sword16* p, const byte* r);


WOLFSSL_LOCAL
int mlkem_cmp_avx2(const byte* a, const byte* b, int sz);

#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512
WOLFSSL_LOCAL
void mlkem_keygen_avx512(sword16* priv, sword16* pub, sword16* e,
    const sword16* a, int kp);
WOLFSSL_LOCAL
void mlkem_encapsulate_avx512(const sword16* pub, sword16* bp, sword16* v,
    const sword16* at, sword16* sp, const sword16* ep, const sword16* epp,
    const sword16* m, int kp);
WOLFSSL_LOCAL
void mlkem_decapsulate_avx512(const sword16* priv, sword16* mp, sword16* bp,
    const sword16* v, int kp);
WOLFSSL_LOCAL
void mlkem_csubq_avx512(sword16* p);
WOLFSSL_LOCAL
int mlkem_cmp_avx512(const byte* a, const byte* b, int sz);
WOLFSSL_LOCAL
void mlkem_from_bytes_avx512(sword16* p, const byte* b);
WOLFSSL_LOCAL
void mlkem_to_bytes_avx512(byte* b, sword16* p);
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
WOLFSSL_LOCAL
void mlkem_from_bytes_avx512_vbmi(sword16* p, const byte* b);
WOLFSSL_LOCAL
void mlkem_to_bytes_avx512_vbmi(byte* b, sword16* p);
#endif
WOLFSSL_LOCAL
void mlkem_from_msg_avx512(sword16* p, const byte* msg);
WOLFSSL_LOCAL
void mlkem_to_msg_avx512(byte* msg, sword16* p);
WOLFSSL_LOCAL
void mlkem_compress_10_avx512(byte* r, const sword16* p, int n);
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
WOLFSSL_LOCAL
void mlkem_compress_10_avx512_vbmi(byte* r, const sword16* p, int n);
#endif
WOLFSSL_LOCAL
void mlkem_decompress_10_avx512(sword16* p, const byte* r, int n);
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
WOLFSSL_LOCAL
void mlkem_decompress_10_avx512_vbmi(sword16* p, const byte* r, int n);
#endif
WOLFSSL_LOCAL
void mlkem_compress_11_avx512(byte* r, const sword16* p, int n);
WOLFSSL_LOCAL
void mlkem_decompress_11_avx512(sword16* p, const byte* r, int n);
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
WOLFSSL_LOCAL
void mlkem_decompress_11_avx512_vbmi(sword16* p, const byte* r, int n);
#endif
WOLFSSL_LOCAL
void mlkem_compress_4_avx512(byte* r, const sword16* p);
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
WOLFSSL_LOCAL
void mlkem_compress_4_avx512_vbmi(byte* r, const sword16* p);
#endif
WOLFSSL_LOCAL
void mlkem_decompress_4_avx512(sword16* p, const byte* r);
WOLFSSL_LOCAL
void mlkem_compress_5_avx512(byte* r, const sword16* p);
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
WOLFSSL_LOCAL
void mlkem_compress_5_avx512_vbmi(byte* r, const sword16* p);
#endif
WOLFSSL_LOCAL
void mlkem_decompress_5_avx512(sword16* p, const byte* r);
WOLFSSL_LOCAL
unsigned int mlkem_rej_uniform_n_avx512(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen);
WOLFSSL_LOCAL
unsigned int mlkem_rej_uniform_avx512(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen);
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI2
WOLFSSL_LOCAL
unsigned int mlkem_rej_uniform_n_avx512_vbmi2(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen);
WOLFSSL_LOCAL
unsigned int mlkem_rej_uniform_avx512_vbmi2(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen);
#endif
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI
WOLFSSL_LOCAL
unsigned int mlkem_rej_uniform_n_avx512_vbmi(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen);
WOLFSSL_LOCAL
unsigned int mlkem_rej_uniform_avx512_vbmi(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen);
#ifdef WOLFSSL_MLKEM_HAVE_INTEL_AVX512_VBMI2
WOLFSSL_LOCAL
unsigned int mlkem_rej_uniform_n_avx512_vbmi_vbmi2(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen);
WOLFSSL_LOCAL
unsigned int mlkem_rej_uniform_avx512_vbmi_vbmi2(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen);
#endif
#endif
WOLFSSL_LOCAL
void mlkem_redistribute_8_rand_avx512(const word64* s, byte* r0, byte* r1,
    byte* r2, byte* r3);
WOLFSSL_LOCAL
void mlkem_redistribute_16_rand_avx512(const word64* s, byte* r0, byte* r1,
    byte* r2, byte* r3);
WOLFSSL_LOCAL
void mlkem_redistribute_17_rand_avx512(const word64* s, byte* r0, byte* r1,
    byte* r2, byte* r3);
WOLFSSL_LOCAL
void mlkem_redistribute_21_rand_avx512(const word64* s, byte* r0, byte* r1,
    byte* r2, byte* r3);
WOLFSSL_LOCAL
void mlkem_redistribute_8_rand_x8_avx512(const word64* s, byte* out,
    word32 stride);
WOLFSSL_LOCAL
void mlkem_redistribute_16_rand_x8_avx512(const word64* s, byte* out,
    word32 stride);
WOLFSSL_LOCAL
void mlkem_redistribute_17_rand_x8_avx512(const word64* s, byte* out,
    word32 stride);
WOLFSSL_LOCAL
void mlkem_redistribute_21_rand_x8_avx512(const word64* s, byte* out,
    word32 stride);
WOLFSSL_LOCAL
void mlkem_cbd_eta2_avx512(sword16* p, const byte* r);
WOLFSSL_LOCAL
void mlkem_cbd_eta3_avx512(sword16* p, const byte* r);
#endif /* WOLFSSL_MLKEM_HAVE_INTEL_AVX512 */
#elif defined(__aarch64__) && defined(WOLFSSL_ARMASM)
WOLFSSL_LOCAL void mlkem_ntt(sword16* r);
WOLFSSL_LOCAL void mlkem_invntt(sword16* r);
WOLFSSL_LOCAL void mlkem_ntt_sqrdmlsh(sword16* r);
WOLFSSL_LOCAL void mlkem_invntt_sqrdmlsh(sword16* r);
WOLFSSL_LOCAL void mlkem_basemul_mont(sword16* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void mlkem_basemul_mont_add(sword16* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void mlkem_add_reduce(sword16* r, const sword16* a);
WOLFSSL_LOCAL void mlkem_add3_reduce(sword16* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void mlkem_rsub_reduce(sword16* r, const sword16* a);
WOLFSSL_LOCAL void mlkem_to_mont(sword16* p);
WOLFSSL_LOCAL void mlkem_to_mont_sqrdmlsh(sword16* p);
WOLFSSL_LOCAL unsigned int mlkem_rej_uniform_neon(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen);
WOLFSSL_LOCAL int mlkem_cmp_neon(const byte* a, const byte* b, int sz);
WOLFSSL_LOCAL void mlkem_csubq_neon(sword16* p);
WOLFSSL_LOCAL void mlkem_from_msg_neon(sword16* p, const byte* msg);
WOLFSSL_LOCAL void mlkem_to_msg_neon(byte* msg, sword16* p);
#elif defined(WOLFSSL_ARMASM_THUMB2) && defined(WOLFSSL_ARMASM)
#define mlkem_ntt                   mlkem_thumb2_ntt
#define mlkem_invntt                mlkem_thumb2_invntt
#define mlkem_basemul_mont          mlkem_thumb2_basemul_mont
#define mlkem_basemul_mont_add      mlkem_thumb2_basemul_mont_add
#define mlkem_rej_uniform_c         mlkem_thumb2_rej_uniform

WOLFSSL_LOCAL void mlkem_thumb2_ntt(sword16* r);
WOLFSSL_LOCAL void mlkem_thumb2_invntt(sword16* r);
WOLFSSL_LOCAL void mlkem_thumb2_basemul_mont(sword16* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void mlkem_thumb2_basemul_mont_add(sword16* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void mlkem_thumb2_csubq(sword16* p);
WOLFSSL_LOCAL void mlkem_thumb2_vec_compress_10(byte* r, sword16* v,
    unsigned int k);
WOLFSSL_LOCAL void mlkem_thumb2_vec_compress_11(byte* r, sword16* v,
    unsigned int k);
WOLFSSL_LOCAL unsigned int mlkem_thumb2_rej_uniform(sword16* p,
    unsigned int len, const byte* r, unsigned int rLen);
#elif defined(WOLFSSL_ARMASM)
#define mlkem_ntt                   mlkem_arm32_ntt
#define mlkem_invntt                mlkem_arm32_invntt
#define mlkem_basemul_mont          mlkem_arm32_basemul_mont
#define mlkem_basemul_mont_add      mlkem_arm32_basemul_mont_add
#define mlkem_rej_uniform_c         mlkem_arm32_rej_uniform

WOLFSSL_LOCAL void mlkem_arm32_ntt(sword16* r);
WOLFSSL_LOCAL void mlkem_arm32_invntt(sword16* r);
WOLFSSL_LOCAL void mlkem_arm32_basemul_mont(sword16* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void mlkem_arm32_basemul_mont_add(sword16* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void mlkem_arm32_csubq(sword16* p);
WOLFSSL_LOCAL unsigned int mlkem_arm32_rej_uniform(sword16* p, unsigned int len,
    const byte* r, unsigned int rLen);
#elif defined(WOLFSSL_RISCV_ASM)
/* RISC-V 64-bit: base (RV64GC) implementation, or vector (RVV 1.0) with
 * WOLFSSL_RISCV_VECTOR - selected when the assembly is compiled. */
#define mlkem_ntt                   mlkem_riscv64_ntt
#define mlkem_invntt                mlkem_riscv64_invntt
#define mlkem_basemul_mont          mlkem_riscv64_basemul_mont
#define mlkem_basemul_mont_add      mlkem_riscv64_basemul_mont_add
#define mlkem_rej_uniform_c         mlkem_riscv64_rej_uniform

WOLFSSL_LOCAL void mlkem_riscv64_ntt(sword16* r);
WOLFSSL_LOCAL void mlkem_riscv64_invntt(sword16* r);
WOLFSSL_LOCAL void mlkem_riscv64_basemul_mont(sword16* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void mlkem_riscv64_basemul_mont_add(sword16* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void mlkem_riscv64_csubq(sword16* p);
WOLFSSL_LOCAL unsigned int mlkem_riscv64_rej_uniform(sword16* p,
    unsigned int len, const byte* r, unsigned int rLen);
/* Polynomial glue: r = BARRETT_RED(r + a), BARRETT_RED(r + a + b),
 * BARRETT_RED(a - r); p = MONT_RED(p * (2^32 mod q)). */
WOLFSSL_LOCAL void mlkem_riscv64_add_reduce(sword16* r, const sword16* a);
WOLFSSL_LOCAL void mlkem_riscv64_add3_reduce(sword16* r, const sword16* a,
    const sword16* b);
WOLFSSL_LOCAL void mlkem_riscv64_rsub_reduce(sword16* r, const sword16* a);
WOLFSSL_LOCAL void mlkem_riscv64_to_mont(sword16* r);
#ifdef WOLFSSL_RISCV_VECTOR
WOLFSSL_LOCAL void mlkem_riscv64_cbd_eta2(sword16* p, const byte* r);
WOLFSSL_LOCAL void mlkem_riscv64_cbd_eta3(sword16* p, const byte* r);
WOLFSSL_LOCAL void mlkem_riscv64_vec_compress_10(byte* b, sword16* p,
    unsigned int k);
WOLFSSL_LOCAL void mlkem_riscv64_vec_compress_11(byte* b, sword16* p,
    unsigned int k);
WOLFSSL_LOCAL void mlkem_riscv64_compress_4(byte* b, sword16* p);
WOLFSSL_LOCAL void mlkem_riscv64_compress_5(byte* b, sword16* p);
WOLFSSL_LOCAL void mlkem_riscv64_to_msg(byte* b, sword16* p);
WOLFSSL_LOCAL void mlkem_riscv64_to_bytes(byte* b, sword16* p, int k);
WOLFSSL_LOCAL void mlkem_riscv64_vec_decompress_10(sword16* p, const byte* b,
    unsigned int k);
WOLFSSL_LOCAL void mlkem_riscv64_vec_decompress_11(sword16* p, const byte* b);
WOLFSSL_LOCAL void mlkem_riscv64_decompress_4(sword16* p, const byte* b);
WOLFSSL_LOCAL void mlkem_riscv64_decompress_5(sword16* p, const byte* b);
WOLFSSL_LOCAL void mlkem_riscv64_from_msg(sword16* p, const byte* b);
WOLFSSL_LOCAL void mlkem_riscv64_from_bytes(sword16* p, const byte* b, int k);
#endif
#endif

#ifdef __cplusplus
    } /* extern "C" */
#endif

/* Native implementation core (internal). The public wc_MlKemKey_* functions
 * in wc_mlkem.c wrap it with cryptocb dispatch and argument checking. With
 * WOLF_CRYPTO_CB_ONLY_MLKEM the lattice math is not compiled: key generation,
 * encapsulation and decapsulation all go through the crypto callback. The
 * encode and decode helpers stay, since a callback that returns key material
 * needs them. */
#ifndef WOLF_CRYPTO_CB_ONLY_MLKEM
/* Signals that native key generation, encapsulation and decapsulation are
 * available. Tests gate on this rather than on the build switch, so a test
 * says what it needs rather than which configuration removed it. */
#define WC_MLKEM_HAVE_NATIVE
#endif

#endif /* WOLFSSL_HAVE_MLKEM */

#endif /* WOLF_CRYPT_WC_MLKEM_H */
