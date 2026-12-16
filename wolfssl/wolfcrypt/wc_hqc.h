/* wc_hqc.h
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
    \file wolfssl/wolfcrypt/wc_hqc.h
*/

/* HQC (Hamming Quasi-Cyclic) Key Encapsulation Mechanism.
 *
 * EXPERIMENTAL: there is no NIST standard document describing HQC yet. The
 * implementation follows the HQC specification v5.1 and the reference
 * implementation release v5.1.0 (https://gitlab.com/pqc-hqc/hqc). The wire
 * formats may change when NIST publishes a standard.
 *
 * The API mirrors the wolfCrypt ML-KEM API (see wc_mlkem.h), using Hqc in the
 * names in place of MlKem.
 */

#ifndef WOLF_CRYPT_WC_HQC_H
#define WOLF_CRYPT_WC_HQC_H

#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/sha3.h>

#ifdef WOLFSSL_HAVE_HQC

#ifndef WOLFSSL_EXPERIMENTAL_SETTINGS
    #error "HQC is experimental: build with WOLFSSL_EXPERIMENTAL_SETTINGS."
#endif
#if !defined(WOLFSSL_SHA3) || !defined(WOLFSSL_SHAKE256)
    #error "HQC requires SHA-3 and SHAKE256."
#endif
#if defined(WOLFSSL_NOSHA3_256) || defined(WOLFSSL_NOSHA3_512)
    #error "HQC requires SHA3-256 and SHA3-512."
#endif
#ifdef WOLFSSL_WIDE_BYTE
    /* XOF output is read straight into word arrays: a byte must be 8 bits. */
    #error "HQC is not supported where a byte is wider than 8 bits."
#endif

#ifdef __cplusplus
    extern "C" {
#endif

/* Define algorithm parameter sets when not excluded. */
#ifndef WOLFSSL_NO_HQC_1
    #define WOLFSSL_WC_HQC_1
#endif
#ifndef WOLFSSL_NO_HQC_3
    #define WOLFSSL_WC_HQC_3
#endif
#ifndef WOLFSSL_NO_HQC_5
    #define WOLFSSL_WC_HQC_5
#endif

#if !defined(WOLFSSL_WC_HQC_1) && !defined(WOLFSSL_WC_HQC_3) && \
    !defined(WOLFSSL_WC_HQC_5)
    #error "No HQC parameter set chosen."
#endif

/* Size in bytes of a seed. */
#define WC_HQC_SEED_SZ              32
/* Size in bytes of the salt in a ciphertext. */
#define WC_HQC_SALT_SZ              16
/* Size in bytes of a shared secret. */
#define WC_HQC_SS_SZ                32
/* Size in bytes of the random data needed to make a key. */
#define WC_HQC_MAKEKEY_RAND_SZ      WC_HQC_SEED_SZ

/* Number of bytes needed to hold a vector of n bits.
 *
 * @param [in] n  Number of bits.
 *
 * @return  Number of bytes.
 */
#define WC_HQC_VEC_BYTES(n)         (((n) + 7) / 8)
/* Size in bytes of an encoded public key (seed_ek || s).
 *
 * @param [in] n  Length of the ambient space in bits.
 *
 * @return  Public key size in bytes.
 */
#define WC_HQC_PUB_KEY_SZ(n)        (WC_HQC_SEED_SZ + WC_HQC_VEC_BYTES(n))
/* Size in bytes of a ciphertext (u || v || salt).
 *
 * @param [in] n     Length of the ambient space in bits.
 * @param [in] n1n2  Length of the concatenated code in bits.
 *
 * @return  Ciphertext size in bytes.
 */
#define WC_HQC_CT_SZ(n, n1n2)                                  \
    (WC_HQC_VEC_BYTES(n) + WC_HQC_VEC_BYTES(n1n2) + WC_HQC_SALT_SZ)

/* HQC-1 parameters. */
/* Length of the ambient space in bits. */
#define WC_HQC_1_N                  17669
/* Length of the concatenated code in bits. */
#define WC_HQC_1_N1N2               17664
/* Weight of the secret vectors x and y. */
#define WC_HQC_1_W                  67
/* Size in bytes of the message: Reed-Solomon code dimension. */
#define WC_HQC_1_K                  16
/* Size in bytes of an encoded private key (seed_kem). */
#define WC_HQC_1_PRIVATE_KEY_SIZE   WC_HQC_SEED_SZ
/* Size in bytes of an encoded public key. */
#define WC_HQC_1_PUBLIC_KEY_SIZE    WC_HQC_PUB_KEY_SZ(WC_HQC_1_N)
/* Size in bytes of a ciphertext. */
#define WC_HQC_1_CIPHER_TEXT_SIZE   WC_HQC_CT_SZ(WC_HQC_1_N, WC_HQC_1_N1N2)
/* Size in bytes of the random data needed to encapsulate: m || salt. */
#define WC_HQC_1_ENC_RAND_SZ        (WC_HQC_1_K + WC_HQC_SALT_SZ)

/* HQC-3 parameters. */
/* Length of the ambient space in bits. */
#define WC_HQC_3_N                  35851
/* Length of the concatenated code in bits. */
#define WC_HQC_3_N1N2               35840
/* Weight of the secret vectors x and y. */
#define WC_HQC_3_W                  101
/* Size in bytes of the message: Reed-Solomon code dimension. */
#define WC_HQC_3_K                  24
/* Size in bytes of an encoded private key (seed_kem). */
#define WC_HQC_3_PRIVATE_KEY_SIZE   WC_HQC_SEED_SZ
/* Size in bytes of an encoded public key. */
#define WC_HQC_3_PUBLIC_KEY_SIZE    WC_HQC_PUB_KEY_SZ(WC_HQC_3_N)
/* Size in bytes of a ciphertext. */
#define WC_HQC_3_CIPHER_TEXT_SIZE   WC_HQC_CT_SZ(WC_HQC_3_N, WC_HQC_3_N1N2)
/* Size in bytes of the random data needed to encapsulate: m || salt. */
#define WC_HQC_3_ENC_RAND_SZ        (WC_HQC_3_K + WC_HQC_SALT_SZ)

/* HQC-5 parameters. */
/* Length of the ambient space in bits. */
#define WC_HQC_5_N                  57637
/* Length of the concatenated code in bits. */
#define WC_HQC_5_N1N2               57600
/* Weight of the secret vectors x and y. */
#define WC_HQC_5_W                  132
/* Size in bytes of the message: Reed-Solomon code dimension. */
#define WC_HQC_5_K                  32
/* Size in bytes of an encoded private key (seed_kem). */
#define WC_HQC_5_PRIVATE_KEY_SIZE   WC_HQC_SEED_SZ
/* Size in bytes of an encoded public key. */
#define WC_HQC_5_PUBLIC_KEY_SIZE    WC_HQC_PUB_KEY_SZ(WC_HQC_5_N)
/* Size in bytes of a ciphertext. */
#define WC_HQC_5_CIPHER_TEXT_SIZE   WC_HQC_CT_SZ(WC_HQC_5_N, WC_HQC_5_N1N2)
/* Size in bytes of the random data needed to encapsulate: m || salt. */
#define WC_HQC_5_ENC_RAND_SZ        (WC_HQC_5_K + WC_HQC_SALT_SZ)

/* Maximum sizes over the enabled parameter sets. */
#if defined(WOLFSSL_WC_HQC_5)
    #define WC_HQC_MAX_N                WC_HQC_5_N
    #define WC_HQC_MAX_K                WC_HQC_5_K
    #define WC_HQC_MAX_W                WC_HQC_5_W
    #define WC_HQC_MAX_PUBLIC_KEY_SIZE  WC_HQC_5_PUBLIC_KEY_SIZE
    #define WC_HQC_MAX_CIPHER_TEXT_SIZE WC_HQC_5_CIPHER_TEXT_SIZE
    #define WC_HQC_MAX_ENC_RAND_SZ      WC_HQC_5_ENC_RAND_SZ
#elif defined(WOLFSSL_WC_HQC_3)
    #define WC_HQC_MAX_N                WC_HQC_3_N
    #define WC_HQC_MAX_K                WC_HQC_3_K
    #define WC_HQC_MAX_W                WC_HQC_3_W
    #define WC_HQC_MAX_PUBLIC_KEY_SIZE  WC_HQC_3_PUBLIC_KEY_SIZE
    #define WC_HQC_MAX_CIPHER_TEXT_SIZE WC_HQC_3_CIPHER_TEXT_SIZE
    #define WC_HQC_MAX_ENC_RAND_SZ      WC_HQC_3_ENC_RAND_SZ
#else
    #define WC_HQC_MAX_N                WC_HQC_1_N
    #define WC_HQC_MAX_K                WC_HQC_1_K
    #define WC_HQC_MAX_W                WC_HQC_1_W
    #define WC_HQC_MAX_PUBLIC_KEY_SIZE  WC_HQC_1_PUBLIC_KEY_SIZE
    #define WC_HQC_MAX_CIPHER_TEXT_SIZE WC_HQC_1_CIPHER_TEXT_SIZE
    #define WC_HQC_MAX_ENC_RAND_SZ      WC_HQC_1_ENC_RAND_SZ
#endif
/* Maximum size of an encoded private key. */
#define WC_HQC_MAX_PRIVATE_KEY_SIZE     WC_HQC_SEED_SZ
/* Maximum number of 64-bit words in a vector of the ambient space. */
#define WC_HQC_MAX_WORDS                ((WC_HQC_MAX_N + 63) / 64)

#ifdef WOLFSSL_NO_MALLOC
/* Without dynamic memory, the workspaces of key generation, encapsulation and
 * decapsulation are in the key object rather than on the stack. Their sizes
 * are checked in wc_hqc.c. */
#if (defined(WOLFSSL_HQC_MAKEKEY_SMALL_MEM) || \
     defined(WOLFSSL_HQC_NO_MAKE_KEY)) && \
    (defined(WOLFSSL_HQC_ENCAPSULATE_SMALL_MEM) || \
     (defined(WOLFSSL_HQC_NO_ENCAPSULATE) && \
      defined(WOLFSSL_HQC_NO_DECAPSULATE)))
    /* Number of 64-bit words for vectors: small memory operations. */
    #define WC_HQC_WS_VEC_WORDS         (4 * WC_HQC_MAX_WORDS)
#else
    /* Number of 64-bit words for vectors: the fast multiplication with room
     * for the temporary of the assembly. */
    #define WC_HQC_WS_VEC_WORDS         (6 * WC_HQC_MAX_WORDS + 16)
#endif
/* Number of bytes for the supports of sampled vectors, the decapsulation
 * scratch memory and the multi-way Keccak state. */
#if defined(WOLFSSL_WC_HQC_5)
    #define WC_HQC_WS_EXTRA_SZ          7168
#elif defined(WOLFSSL_WC_HQC_3)
    #define WC_HQC_WS_EXTRA_SZ          6144
#else
    #define WC_HQC_WS_EXTRA_SZ          5120
#endif
/* Number of 64-bit words of workspace in a key. */
#define WC_HQC_WS_WORDS                 \
    (WC_HQC_WS_VEC_WORDS + WC_HQC_WS_EXTRA_SZ / 8)
#endif /* WOLFSSL_NO_MALLOC */

/* Keep h, generated from the public key, in the key object: encapsulation and
 * decapsulation do not generate it again. Not with small memory encapsulation
 * as h is then read from its encoding. */
#if defined(WOLFSSL_HQC_CACHE_H) && \
    !defined(WOLFSSL_HQC_ENCAPSULATE_SMALL_MEM) && \
    (!defined(WOLFSSL_HQC_NO_ENCAPSULATE) || \
     !defined(WOLFSSL_HQC_NO_DECAPSULATE))
    #define WC_HQC_CACHE_H
#endif

/* Keep H(ek) in the key object unless WOLFSSL_HQC_NO_CACHE_HEK. Only
 * encapsulation and decapsulation use it. It is calculated when the key is
 * made or decoded, or with WOLFSSL_HQC_LAZY_HEK, on first use. */
#if !defined(WOLFSSL_HQC_NO_CACHE_HEK) && \
    (!defined(WOLFSSL_HQC_NO_ENCAPSULATE) || \
     !defined(WOLFSSL_HQC_NO_DECAPSULATE))
    #define WC_HQC_CACHE_HEK
    #ifdef WOLFSSL_HQC_LAZY_HEK
        #define WC_HQC_LAZY_HEK
    #endif
#endif


enum {
    /* Parameter sets. */
    WC_HQC_1 = 0,
    WC_HQC_3 = 1,
    WC_HQC_5 = 2,

    /* Flags indicating what is stored in a key. */
    HQC_FLAG_PRIV_SET = 0x0001,
    HQC_FLAG_PUB_SET  = 0x0002,
    HQC_FLAG_BOTH_SET = 0x0003,
    /* H(ek) is in the key: calculated on first use (WOLFSSL_HQC_LAZY_HEK). */
    HQC_FLAG_HEK_SET  = 0x0004
};


/* Run-time parameters for an HQC parameter set. The definition is internal
 * (see wc_hqc.c); a key only holds a pointer to a constant instance. */
typedef struct HqcParams HqcParams;


/* HQC key. */
typedef struct HqcKey {
    /* Type of key: WC_HQC_1, WC_HQC_3 or WC_HQC_5. */
    int type;
    /* Parameters for this key type (points to a constant). Set by Init. */
    const HqcParams* params;
    /* Dynamic memory allocation hint. */
    void* heap;
    /* Device Id. */
    int devId;
    /* Flags indicating what is stored in the key. */
    int flags;

    /* KEM master seed: the encoded private key (dk_kem). */
    byte seedKem[WC_HQC_SEED_SZ];
#ifndef WOLFSSL_HQC_NO_DECAPSULATE
#ifdef WOLFSSL_HQC_NO_CACHE_Y
    /* PKE decryption key seed (seed_dk) derived from seedKem: the support of
     * y is sampled from it in each decapsulation. */
    byte seedDk[WC_HQC_SEED_SZ];
#else
    /* Support of the secret vector y, sampled from seed_dk. */
    word32 ySupp[WC_HQC_MAX_W];
#endif
    /* Implicit rejection value derived from seedKem (k bytes). */
    byte sigma[WC_HQC_MAX_K];
#endif

    /* Encoded public key: seed_ek || s. */
    byte pub[WC_HQC_MAX_PUBLIC_KEY_SIZE];
#ifdef WC_HQC_CACHE_HEK
    /* Hash H of the public key. */
    byte hEk[WC_HQC_SEED_SZ];
#endif
#ifdef WC_HQC_CACHE_H
    /* h generated from seed_ek of the public key. */
    word64 h[WC_HQC_MAX_WORDS];
#endif

    /* Reusable SHA-3/SHAKE object for all hashing and XOF output. Embedded
     * (not allocated); every use re-initializes it. */
    wc_Shake shake;
    /* Buffered SHAKE256 output block for byte granular XOF reads. */
    byte xofBuf[WC_SHA3_256_BLOCK_SIZE];
    /* Number of bytes of xofBuf already consumed. */
    word32 xofPos;
#ifdef WOLFSSL_NO_MALLOC
    /* Workspace of key generation, encapsulation and decapsulation as there
     * is no dynamic memory. Zeroized after each operation. */
    word64 ws[WC_HQC_WS_WORDS];
#endif
} HqcKey;


#ifndef WC_NO_CONSTRUCTORS
WOLFSSL_API HqcKey* wc_HqcKey_New(int type, void* heap, int devId);
WOLFSSL_API int wc_HqcKey_Delete(HqcKey* key, HqcKey** key_p);
#endif /* !WC_NO_CONSTRUCTORS */

WOLFSSL_API int wc_HqcKey_Init(HqcKey* key, int type, void* heap, int devId);
WOLFSSL_API int wc_HqcKey_Free(HqcKey* key);

#ifndef WOLFSSL_HQC_NO_MAKE_KEY
WOLFSSL_API int wc_HqcKey_MakeKey(HqcKey* key, WC_RNG* rng);
WOLFSSL_API int wc_HqcKey_MakeKeyWithRandom(HqcKey* key,
    const unsigned char* rand, int len);
#endif

WOLFSSL_API int wc_HqcKey_CipherTextSize(HqcKey* key, word32* len);
WOLFSSL_API int wc_HqcKey_SharedSecretSize(HqcKey* key, word32* len);

#ifndef WOLFSSL_HQC_NO_ENCAPSULATE
WOLFSSL_API int wc_HqcKey_Encapsulate(HqcKey* key, unsigned char* ct,
    unsigned char* ss, WC_RNG* rng);
WOLFSSL_API int wc_HqcKey_EncapsulateWithRandom(HqcKey* key,
    unsigned char* ct, unsigned char* ss, const unsigned char* rand, int len);
#endif

#ifndef WOLFSSL_HQC_NO_DECAPSULATE
WOLFSSL_API int wc_HqcKey_Decapsulate(HqcKey* key, unsigned char* ss,
    const unsigned char* ct, word32 len);
#endif

WOLFSSL_API int wc_HqcKey_DecodePrivateKey(HqcKey* key,
    const unsigned char* in, word32 len);
WOLFSSL_API int wc_HqcKey_DecodePublicKey(HqcKey* key,
    const unsigned char* in, word32 len);

WOLFSSL_API int wc_HqcKey_PrivateKeySize(HqcKey* key, word32* len);
WOLFSSL_API int wc_HqcKey_PublicKeySize(HqcKey* key, word32* len);
WOLFSSL_API int wc_HqcKey_EncodePrivateKey(HqcKey* key, unsigned char* out,
    word32 len);
WOLFSSL_API int wc_HqcKey_EncodePublicKey(HqcKey* key, unsigned char* out,
    word32 len);

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLFSSL_HAVE_HQC */

#endif /* WOLF_CRYPT_WC_HQC_H */
