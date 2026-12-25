/* cryptocb.h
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

#ifndef _WOLF_CRYPTO_CB_H_
#define _WOLF_CRYPTO_CB_H_

#include <wolfssl/wolfcrypt/types.h>

#ifdef __cplusplus
    extern "C" {
#endif

/* Defines the Crypto Callback interface version, for compatibility */
/* Increment this when Crypto Callback interface changes are made */
#define CRYPTO_CB_VER   7


#ifdef WOLF_CRYPTO_CB

#ifndef NO_DH
    #include <wolfssl/wolfcrypt/dh.h>
#endif
#ifndef NO_RSA
    #include <wolfssl/wolfcrypt/rsa.h>
#endif
#ifdef HAVE_ECC
    #include <wolfssl/wolfcrypt/ecc.h>
#endif
#ifndef NO_AES
    #include <wolfssl/wolfcrypt/aes.h>
#endif
#ifndef NO_SHA
    #include <wolfssl/wolfcrypt/sha.h>
#endif
#ifndef NO_SHA256
    #include <wolfssl/wolfcrypt/sha256.h>
#endif
#ifdef WOLFSSL_SHA3
    #include <wolfssl/wolfcrypt/sha3.h>
#endif
#ifndef NO_HMAC
    #include <wolfssl/wolfcrypt/hmac.h>
#endif
#ifndef WC_NO_RNG
    #include <wolfssl/wolfcrypt/random.h>
#endif
#ifndef NO_DES3
    #include <wolfssl/wolfcrypt/des3.h>
#endif
#ifdef WOLFSSL_CMAC
    #include <wolfssl/wolfcrypt/cmac.h>
#endif
#ifdef WOLFSSL_SHE
    #include <wolfssl/wolfcrypt/wc_she.h>
#endif
#ifdef HAVE_ED25519
    #include <wolfssl/wolfcrypt/ed25519.h>
#endif
#ifdef HAVE_ED448
    #include <wolfssl/wolfcrypt/ed448.h>
#endif
#ifdef HAVE_CURVE25519
    #include <wolfssl/wolfcrypt/curve25519.h>
#endif
#ifdef HAVE_CURVE448
    #include <wolfssl/wolfcrypt/curve448.h>
#endif
#if defined(WOLFSSL_SHA512) || defined(WOLFSSL_SHA384)
    #include <wolfssl/wolfcrypt/sha512.h>
#endif
#ifdef WOLFSSL_HAVE_MLKEM
    #include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif
#ifdef WOLFSSL_HAVE_FRODOKEM
    #include <wolfssl/wolfcrypt/wc_frodokem.h>
#endif
#if defined(WOLFSSL_HAVE_MLDSA)
    #include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif
#if defined(HAVE_FALCON)
    #include <wolfssl/wolfcrypt/falcon.h>
#endif
#if defined(WOLFSSL_HAVE_SLHDSA)
    #include <wolfssl/wolfcrypt/wc_slhdsa.h>
#endif
#if defined(WOLFSSL_HAVE_LMS)
    #include <wolfssl/wolfcrypt/wc_lms.h>
#endif
#if defined(WOLFSSL_HAVE_XMSS)
    #include <wolfssl/wolfcrypt/wc_xmss.h>
#endif
#ifdef WOLFSSL_SM2
    #include <wolfssl/wolfcrypt/sm2.h>
#endif
#ifdef WOLFSSL_SM3
    #include <wolfssl/wolfcrypt/sm3.h>
#endif
#ifdef WOLFSSL_SM4
    #include <wolfssl/wolfcrypt/sm4.h>
#endif


#ifdef WOLF_CRYPTO_CB_CMD
/* CryptoCb Commands */
enum wc_CryptoCbCmdType {
    WC_CRYPTOCB_CMD_TYPE_NONE = 0,
    WC_CRYPTOCB_CMD_TYPE_REGISTER,
    WC_CRYPTOCB_CMD_TYPE_UNREGISTER,

    WC_CRYPTOCB_CMD_TYPE_MAX = WC_CRYPTOCB_CMD_TYPE_UNREGISTER
};
#endif



#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM)
typedef struct {
    Aes*        aes;
    byte*       out;
    const byte* in;
    word32      sz;
    const byte* nonce;
    word32      nonceSz;
    const byte* iv;
    word32      ivSz;
    byte*       authTag;
    word32      authTagSz;
    const byte* authIn;
    word32      authInSz;
} wc_CryptoCb_AesAuthEnc;
typedef struct {
    Aes*        aes;
    byte*       out;
    const byte* in;
    word32      sz;
    const byte* nonce;
    word32      nonceSz;
    const byte* iv;
    word32      ivSz;
    const byte* authTag;
    word32      authTagSz;
    const byte* authIn;
    word32      authInSz;
} wc_CryptoCb_AesAuthDec;
#endif

#if defined(WOLFSSL_SM4) && \
    (defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM))
/* GCM and CCM both pass the IV through nonce/nonceSz. */
typedef struct {
    wc_Sm4*     sm4;
    byte*       out;
    const byte* in;
    word32      sz;
    const byte* nonce;
    word32      nonceSz;
    byte*       authTag;
    word32      authTagSz;
    const byte* authIn;
    word32      authInSz;
} wc_CryptoCb_Sm4AuthEnc;
typedef struct {
    wc_Sm4*     sm4;
    byte*       out;
    const byte* in;
    word32      sz;
    const byte* nonce;
    word32      nonceSz;
    const byte* authTag;
    word32      authTagSz;
    const byte* authIn;
    word32      authInSz;
} wc_CryptoCb_Sm4AuthDec;
#endif

#ifdef WOLF_CRYPTO_CB_SETKEY
enum wc_SetKeyType {
    WC_SETKEY_NONE      = 0,
    WC_SETKEY_HMAC      = 1,
    WC_SETKEY_RSA_PUB   = 2,
    WC_SETKEY_RSA_PRIV  = 3,
    WC_SETKEY_ECC_PUB   = 4,
    WC_SETKEY_ECC_PRIV  = 5,
    WC_SETKEY_AES       = 6,
};

/* Where a key given to a SetKey callback is kept; see
 * wc_CryptoCb_SetKeyLocation() */
#define WC_KEY_SW_STORED    0   /* default: software has the key */
#define WC_KEY_HW_STORED    1   /* the key is on the device only */
#endif /* WOLF_CRYPTO_CB_SETKEY */

#ifdef WOLF_CRYPTO_CB_KEYSTORE
/* Lifetime operations on a key held in a hardware key store. SETKEY and
 * EXPORT_KEY cannot express these: both are bound to a wolfCrypt key object
 * and carry material for that object's own use. */
enum wc_KeyStoreType {
    WC_KEYSTORE_NONE           = 0,
    WC_KEYSTORE_IMPORT_PLAIN   = 1, /* plaintext key -> slot          */
    WC_KEYSTORE_EXPORT_PLAIN   = 2, /* slot -> plaintext key          */
    WC_KEYSTORE_IMPORT_WRAPPED = 3, /* wrapped blob -> slot           */
    WC_KEYSTORE_EXPORT_WRAPPED = 4, /* slot -> wrapped blob           */
    WC_KEYSTORE_DERIVE         = 5, /* slot -> slot, never in RAM     */
    WC_KEYSTORE_DELETE         = 6, /* destroy a stored key           */
    WC_KEYSTORE_GET_INFO       = 7, /* what is in this slot?          */
    WC_KEYSTORE_COPY           = 8, /* copy/extract slot -> slot      */
    WC_KEYSTORE_DERIVE_KDF     = 9  /* parameterized KDF slot -> slot */
};

/* What a stored key is for. Also fixes the plaintext encoding: raw bytes for a
 * symmetric type, DER for an asymmetric one. RSA and ECC are split because a
 * key store grants their two purposes separately. */
enum wc_KeyStoreKeyType {
    WC_KEYSTORE_KEY_NONE       = 0,
    WC_KEYSTORE_KEY_WRAP       = 1,  /* wraps and unwraps other keys */
    WC_KEYSTORE_KEY_DERIVE     = 2,  /* parent of derived keys */
    WC_KEYSTORE_KEY_AES        = 3,
    WC_KEYSTORE_KEY_HMAC       = 4,
    WC_KEYSTORE_KEY_CMAC       = 5,
    WC_KEYSTORE_KEY_RSA_SIGN   = 6,  /* signature */
    WC_KEYSTORE_KEY_RSA_ENC    = 7,  /* key transport */
    WC_KEYSTORE_KEY_ECC_SIGN   = 8,  /* ECDSA */
    WC_KEYSTORE_KEY_ECC_DH     = 9,  /* ECDH */
    WC_KEYSTORE_KEY_ED25519    = 10,
    WC_KEYSTORE_KEY_CURVE25519 = 11,
    WC_KEYSTORE_KEY_ED448      = 12,
    WC_KEYSTORE_KEY_CURVE448   = 13,
    WC_KEYSTORE_KEY_MLDSA      = 14,
    WC_KEYSTORE_KEY_MLKEM      = 15
};

/* Wrapped blob formats. A device that only speaks one format ignores this. */
enum wc_KeyWrapFormat {
    WC_KEYWRAP_FORMAT_NONE   = 0,
    WC_KEYWRAP_FORMAT_VENDOR = 1, /* device-defined container          */
    WC_KEYWRAP_FORMAT_AESKW  = 2  /* bare RFC 3394, no vendor wrapper  */
};

/* Attributes requested when a key is created, fixed for its lifetime; there is
 * no operation to change them afterwards. A device that can express one must
 * report it back through WC_KEYSTORE_GET_INFO. Attributes it cannot represent
 * read as absent. A backend must fail (e.g. BAD_FUNC_ARG or NOT_COMPILED_IN)
 * if a caller requests WC_KEYSTORE_ATTR_ENCRYPT or WC_KEYSTORE_ATTR_DECRYPT
 * and the backend cannot enforce that usage restriction. */
#define WC_KEYSTORE_ATTR_EXPORTABLE   0x0001 /* may later be wrapped out    */
#define WC_KEYSTORE_ATTR_UNWRAP_ONLY  0x0002 /* KWK may unwrap, never wrap  */
#define WC_KEYSTORE_ATTR_PERSISTENT   0x0004 /* survives reset, if supported */
#define WC_KEYSTORE_ATTR_ENCRYPT      0x0008 /* key may encrypt (if neither
                                              * ENCRYPT nor DECRYPT is set,
                                              * backend default applies)    */
#define WC_KEYSTORE_ATTR_DECRYPT      0x0010 /* key may decrypt             */
#endif /* WOLF_CRYPTO_CB_KEYSTORE */

/* SHAKE ops in hash.shakeOp. WC_SHAKE_OP_NONE is an update (hash.in set)
 * and/or final (hash.digest set). WC_SHAKE_OP_RESET has no data and discards
 * any stream on the object; when it is declined the object is freed and
 * initialized again instead.
 * A stream runs from init or reset to a final or the next reset. A device may
 * decline the first operation of a stream: the whole stream then runs in
 * software and none of it is offered to the device again. Once it has
 * handled an operation it has to handle the rest of the stream, as
 * software has no state to continue from: a later CRYPTOCB_UNAVAILABLE is
 * returned to the caller as BAD_STATE_E. A squeeze of more bytes than outSz
 * holds is dispatched in parts. */
enum wc_ShakeOp {
    WC_SHAKE_OP_NONE    = 0,
    WC_SHAKE_OP_ABSORB  = 1,
    WC_SHAKE_OP_SQUEEZE = 2,
    WC_SHAKE_OP_RESET   = 3
};

/* AES-XTS ops in cipher.aesxts.op. The device keeps no stream state and
 * leaves stream->tweak_block unchanged on a decline or error, so software can
 * continue the stream. WC_PENDING_E is returned as BAD_STATE_E. */
enum wc_AesXtsOp {
    WC_AES_XTS_OP_ONESHOT = 0, /* whole data unit with tweak i */
    WC_AES_XTS_OP_INIT    = 1, /* encrypt tweak i into stream->tweak_block */
    WC_AES_XTS_OP_UPDATE  = 2  /* in to out, advancing stream->tweak_block;
                                * only the last call may be a partial block */
};

/* Crypto Information Structure for callbacks */
typedef struct wc_CryptoInfo {
    int algo_type; /* enum wc_AlgoType */
#ifdef HAVE_ANONYMOUS_INLINE_AGGREGATES
    union {
#endif
    struct {
        int type; /* enum wc_PkType */
#ifdef HAVE_ANONYMOUS_INLINE_AGGREGATES
        union {
#endif
        #ifndef NO_RSA
            struct {
                const byte* in;
                word32      inLen;
                byte*       out;
                word32*     outLen;
                int         type;
                RsaKey*     key;
                WC_RNG*     rng;
            #ifdef WOLF_CRYPTO_CB_RSA_PAD
                RsaPadding *padding;
            #endif
            } rsa;
        #ifdef WOLFSSL_KEY_GEN
            struct {
                RsaKey* key;
                int     size;
                long    e;
                WC_RNG* rng;
            } rsakg;
        #endif
            struct {
                RsaKey*     key;
                const byte* pubKey;
                word32      pubKeySz;
            } rsa_check;
            struct {
                const RsaKey* key;
                int*          keySize;
            } rsa_get_size;
        #ifdef WOLF_CRYPTO_CB_RSA_PAD
            /* WC_PK_TYPE_RSA_PSS_VERIFY handler: return 0 with *res set
             * (1 good, 0 bad), or a negative error. Anything positive is
             * counted as a failed verify. Filling out is optional. */
            struct {
                const byte*      sig;
                word32           sigSz;
                const byte*      digest;
                word32           digestSz;
                enum wc_HashType hash;
                int              mgf;
                int              saltLen;
                RsaKey*          key;
                int*             res;
                byte*            out;
                word32           outSz;
                word32*          outLen;
            } rsa_pss_verify;
        #endif
        #endif
        #ifndef NO_DH
            /* Finite field Diffie-Hellman shared secret. Key generation is
             * deliberately not routed: the private exponent should come from
             * the caller's WC_RNG, not from a device. */
            struct {
                DhKey*      key;
                const byte* priv;
                word32      privSz;
                const byte* otherPub;
                word32      pubSz;
                byte*       agree;
                word32*     agreeSz;
            } dh;
        #endif
        #ifdef HAVE_ECC
            #ifdef HAVE_ECC_DHE
            struct {
                WC_RNG*  rng;
                int      size;
                ecc_key* key;
                int      curveId;
            } eckg;
            struct {
                ecc_key* private_key;
                ecc_key* public_key;
                byte*    out;
                word32*  outlen;
            } ecdh;
            #endif
            #ifdef HAVE_ECC_SIGN
            struct {
                const byte* in;
                word32      inlen;
                byte*       out;
                word32*     outlen;
                WC_RNG*     rng;
                ecc_key*    key;
            } eccsign;
            #endif
            #ifdef HAVE_ECC_VERIFY
            struct {
                const byte* sig;
                word32      siglen;
                const byte* hash;
                word32      hashlen;
                int*        res;
                ecc_key*    key;
            } eccverify;
            #endif
            #ifdef HAVE_ECC_CHECK_KEY
            struct {
                ecc_key*    key;
                const byte* pubKey;
                word32      pubKeySz;
            } ecc_check;
            #endif
            struct {
                const ecc_key* key;
                int*           keySize;
            } ecc_get_size;
            struct {
                const ecc_key* key;
                int*           sigSize;
            } ecc_get_sig_size;
            struct {
                ecc_key* key;       /* routing (devId), curve (key->dp), heap,
                                     * resident/sw private scalar d            */
                byte*    pubOut;    /* [out] X9.63 0x04||X||Y, uncompressed     */
                word32*  pubOutSz;  /* in: buf size; out: bytes written         */
            } ecc_make_pub;
            #ifdef HAVE_ECC_CHECK_KEY
            struct {
                ecc_key*    key;      /* routing, curve, heap, resident priv    */
                const byte* pubKey;   /* X9.63 0x04||X||Y of key->pubkey; NULL
                                       * when key state is ECC_PRIVATEKEY_ONLY  */
                word32      pubKeySz;  /* 0 when pubKey is NULL                 */
                int         checkOrder; /* 1: validate the point has the curve
                                          * order (point * order == infinity)   */
                int         checkPriv;  /* 1: also validate the private part
                                          * (scalar range, consistency with the
                                          * public point)                       */
            } ecc_check_pub;          /* distinct from ecc_check (priv-key cmp)  */
            #endif
            #ifdef HAVE_ECC_ENCRYPT
            struct {
                ecc_key*    privKey;
                ecc_key*    pubKey;
                const byte* msg;
                word32      msgSz;
                byte*       out;
                word32*     outSz;
                ecEncCtx*   ctx;
                int         compressed;
            } eciesencrypt;
            struct {
                ecc_key*    privKey;
                ecc_key*    pubKey;
                const byte* msg;
                word32      msgSz;
                byte*       out;
                word32*     outSz;
                ecEncCtx*   ctx;
            } eciesdecrypt;
            #endif /* HAVE_ECC_ENCRYPT */
        #endif /* HAVE_ECC */
        #if defined(WOLFSSL_SM2)
            struct {
                const byte* in;
                word32      inlen;
                byte*       out;
                word32*     outlen;
                WC_RNG*     rng;
                ecc_key*    key;
            } sm2sign;
            struct {
                const byte* sig;
                word32      siglen;
                const byte* hash;
                word32      hashlen;
                int*        res;
                ecc_key*    key;
            } sm2verify;
            struct {
                ecc_key* private_key;
                ecc_key* public_key;
                byte*    out;
                word32*  outlen;
            } sm2dh;
            /* Digest binds the signer id and public key point, so it needs
             * the key the device holds. */
            struct {
                const byte*      id;
                word16           idSz;
                const byte*      msg;
                int              msgSz;
                enum wc_HashType hashType;
                byte*            out;
                int              outSz;
                ecc_key*         key;
            } sm2digest;
        #endif /* WOLFSSL_SM2 */
        #ifdef HAVE_CURVE25519
            struct {
                WC_RNG*  rng;
                int      size;
                curve25519_key* key;
                int      curveId;
            } curve25519kg;
            struct {
                curve25519_key* private_key;
                curve25519_key* public_key;
                byte*    out;
                word32*  outlen;
                int      endian;
            } curve25519;
            struct {
                byte*        pub;
                word32       pubSz;
                const byte*  priv;
                word32       privSz;
            } curve25519makepub;
            struct {
                byte*        pub;
                word32       pubSz;
                const byte*  priv;
                word32       privSz;
                const byte*  basepoint;
                word32       basepointSz;
            } curve25519generic;
        #endif
        #ifdef HAVE_ED25519
            struct {
                WC_RNG*  rng;
                int      size;
                ed25519_key* key;
                int      curveId;
            } ed25519kg;
            struct {
                const byte*  in;
                word32       inLen;
                byte*        out;
                word32*      outLen;
                ed25519_key* key;
                byte         type;
                const byte*  context;
                byte         contextLen;
            } ed25519sign;
            struct {
                const byte*  sig;
                word32       sigLen;
                const byte*  msg;
                word32       msgLen;
                int*         res;
                ed25519_key* key;
                byte         type;
                const byte*  context;
                byte         contextLen;
            } ed25519verify;
            struct {
                ed25519_key* key;      /* routing (devId), heap, private key
                                        * in key->k (or device-resident)     */
                byte*        pubOut;   /* [out] compressed public key        */
                word32       pubOutSz; /* buffer size, ED25519_PUB_KEY_SIZE  */
            } ed25519makepub;
            struct {
                ed25519_key* key;       /* routing, heap, resident/sw priv   */
                const byte*  pubKey;    /* compressed public key (key->p)    */
                word32       pubKeySz;  /* ED25519_PUB_KEY_SIZE              */
                int          checkPriv; /* 1: private key set or referenced by
                                         * id/label; also check priv/pub     */
            } ed25519checkkey;
        #endif
        #ifdef HAVE_CURVE448
            struct {
                WC_RNG*  rng;
                int      size;
                curve448_key* key;
                int      curveId;
            } curve448kg;
            struct {
                curve448_key* private_key;
                curve448_key* public_key;
                byte*    out;
                word32*  outlen;
                int      endian;
            } curve448;
            struct {
                byte*        pub;
                word32       pubSz;
                const byte*  priv;
                word32       privSz;
            } curve448makepub;
            struct {
                byte*        pub;
                word32       pubSz;
                const byte*  priv;
                word32       privSz;
                const byte*  basepoint;
                word32       basepointSz;
            } curve448generic;
        #endif /* HAVE_CURVE448 */
        #ifdef HAVE_ED448
            struct {
                const byte*  in;
                word32       inLen;
                byte*        out;
                word32*      outLen;
                ed448_key*   key;
                byte         type;
                const byte*  context;
                byte         contextLen;
            } ed448sign;
            struct {
                const byte*  sig;
                word32       sigLen;
                const byte*  msg;
                word32       msgLen;
                int*         res;
                ed448_key*   key;
                byte         type;
                const byte*  context;
                byte         contextLen;
            } ed448verify;
            struct {
                ed448_key*   key;
                byte*        pubOut;
                word32       pubOutSz;
            } ed448makepub;
            struct {
                ed448_key*   key;
                const byte*  pubKey;
                word32       pubKeySz;
                int          checkPriv;
            } ed448checkkey;
            struct {
                WC_RNG*      rng;
                int          size;
                ed448_key*   key;
            } ed448kg;
        #endif
        #if defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_HAVE_FRODOKEM)
            struct {
                WC_RNG*     rng;
                int         size;
                void*       key;
                int         type; /* enum wc_PqcKemType */
            } pqc_kem_kg;
            struct {
                byte*       ciphertext;
                word32      ciphertextLen;
                byte*       sharedSecret;
                word32      sharedSecretLen;
                WC_RNG*     rng;
                void*       key;
                int         type; /* enum wc_PqcKemType */
            } pqc_encaps;
            struct {
                const byte* ciphertext;
                word32      ciphertextLen;
                byte*       sharedSecret;
                word32      sharedSecretLen;
                void*       key;
                int         type; /* enum wc_PqcKemType */
            } pqc_decaps;
        #endif
        #if defined(HAVE_FALCON) || defined(WOLFSSL_HAVE_MLDSA) || \
            defined(WOLFSSL_HAVE_SLHDSA)
            struct {
                WC_RNG*     rng;
                int         size;
                void*       key;
                int         type; /* enum wc_PqcSignatureType */
                /* Caller supplied key generation seed, in the order the
                 * algorithm defines. NULL when the device is to generate
                 * its own from rng. ML-DSA is the 32-byte xi; SLH-DSA is
                 * SK.seed || SK.prf || PK.seed, each of n bytes. */
                const byte* seed;
                word32      seedSz;
            } pqc_sig_kg;
            struct {
                const byte* in;
                word32      inlen;
                byte*       out;
                word32*     outlen;
                WC_RNG*     rng;
                void*       key;
                int         type; /* enum wc_PqcSignatureType */
                const byte* context;
                byte        contextLen;
                word32      preHashType; /* enum wc_HashType */
                /* Caller supplied signing randomness. NULL when the device
                 * is to generate its own from rng. context, contextLen and
                 * preHashType are unused by the internal interface. */
                const byte* addRnd;
                byte        addRndSz;
            } pqc_sign;
            struct {
                const byte* sig;
                word32      siglen;
                const byte* msg;
                word32      msglen;
                int*        res;
                void*       key;
                int         type; /* enum wc_PqcSignatureType */
                const byte* context;
                byte        contextLen;
                word32      preHashType; /* enum wc_HashType */
            } pqc_verify;
            struct {
                void*       key;
                const byte* pubKey;
                word32      pubKeySz;
                int         type; /* enum wc_PqcSignatureType */
            } pqc_sig_check;
            struct {
                void*       key;
                byte*       pubOut;   /* caller's buffer, not the key's */
                word32*     pubOutSz; /* in: buffer size, out: written */
                int         type; /* enum wc_PqcSignatureType */
            } pqc_sig_make_pub;
        #endif
        #if defined(WOLFSSL_HAVE_LMS) || defined(WOLFSSL_HAVE_XMSS)
            struct {
                WC_RNG*     rng;
                void*       key;
                int         type; /* enum wc_PqcStatefulSignatureType */
            } pqc_stateful_sig_kg;
            struct {
                const byte* msg;
                word32      msgSz;
                byte*       out;
                word32*     outSz;
                void*       key;
                int         type; /* enum wc_PqcStatefulSignatureType */
            } pqc_stateful_sig_sign;
            /* For a multi-level LMS key, sigSz is only bounded by
             * HSS_MAX_SIG_LEN: the levels below the root may use other
             * parameter sets, so the callback must check that sigSz is the
             * length given by the typecodes of each level. */
            struct {
                const byte* sig;
                word32      sigSz;
                const byte* msg;
                word32      msgSz;
                int*        res;
                void*       key;
                int         type; /* enum wc_PqcStatefulSignatureType */
            } pqc_stateful_sig_verify;
            struct {
                void*       key;
                word32*     sigsLeft;
                int         type; /* enum wc_PqcStatefulSignatureType */
            } pqc_stateful_sig_sigs_left;
        #endif
#ifdef HAVE_ANONYMOUS_INLINE_AGGREGATES
        };
#endif
    } pk;
#if !defined(NO_AES) || !defined(NO_DES3) || defined(WOLFSSL_SM4) || \
    (defined(HAVE_CHACHA) && defined(HAVE_POLY1305))
    struct {
        int type; /* enum wc_CipherType */
        int enc;
#ifdef HAVE_ANONYMOUS_INLINE_AGGREGATES
        union {
#endif
        #ifdef HAVE_AESGCM
            wc_CryptoCb_AesAuthEnc aesgcm_enc;
            wc_CryptoCb_AesAuthDec aesgcm_dec;
        #endif /* HAVE_AESGCM */
        #ifdef HAVE_AESCCM
            wc_CryptoCb_AesAuthEnc aesccm_enc;
            wc_CryptoCb_AesAuthDec aesccm_dec;
        #endif /* HAVE_AESCCM */
        #if defined(HAVE_AES_CBC)
            struct {
                Aes*        aes;
                byte*       out;
                const byte* in;
                word32      sz;
            } aescbc;
        #endif /* HAVE_AES_CBC */
        #if defined(WOLFSSL_AES_COUNTER)
            struct {
                Aes*        aes;
                byte*       out;
                const byte* in;
                word32      sz;
            } aesctr;
        #endif /* WOLFSSL_AES_COUNTER */
        #if defined(WOLFSSL_AES_CFB)
            struct {
                Aes*        aes;
                byte*       out;
                const byte* in;
                word32      sz;
            } aescfb;
        #endif /* WOLFSSL_AES_CFB */
        #if defined(WOLFSSL_AES_OFB)
            struct {
                Aes*        aes;
                byte*       out;
                const byte* in;
                word32      sz;
            } aesofb;
        #endif /* WOLFSSL_AES_OFB */
        #if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT) || \
            defined(WOLF_CRYPTO_CB_ONLY_AES)
            struct {
                Aes*        aes;
                byte*       out;
                const byte* in;
                word32      sz;
            } aesecb;
        #endif /* HAVE_AES_ECB || WOLFSSL_AES_DIRECT || WOLF_CRYPTO_CB_ONLY_AES */
        #ifdef WOLFSSL_AES_XTS
            struct {
                XtsAes*           xaes;
                Aes*              aes;    /* data key for the direction */
                Aes*              tweak;  /* tweak key */
                byte*             out;
                const byte*       in;
                word32            sz;
                const byte*       i;      /* tweak, for ONESHOT and INIT */
                word32            iSz;
                XtsAesStreamData* stream; /* NULL for WC_AES_XTS_OP_ONESHOT */
                int               op;     /* enum wc_AesXtsOp */
            } aesxts;
        #endif /* WOLFSSL_AES_XTS */
        #ifndef NO_DES3
            struct {
                Des3*       des;
                byte*       out;
                const byte* in;
                word32      sz;
            } des3;
        #endif
        #if !defined(NO_AES) && defined(WOLF_CRYPTO_CB_AES_SETKEY)
            struct {
                Aes*        aes;
                const byte* key;
                word32      keySz;
            } aessetkey;
        #endif
        #if !defined(NO_AES) && defined(HAVE_AES_KEYWRAP)
            struct {
                Aes*        aes;
                const byte* in;
                word32      inSz;
                byte*       out;
                word32      outSz;    /* size of out buffer (input) */
                word32      outResSz; /* bytes produced (output, set by cb) */
                const byte* iv;
                int         pad;      /* 1 = RFC 5649 padded, 0 = RFC 3394 */
            } aeskeywrap;
        #endif
        #if defined(WOLFSSL_SM4)
            #ifdef WOLFSSL_SM4_GCM
            wc_CryptoCb_Sm4AuthEnc sm4gcm_enc;
            wc_CryptoCb_Sm4AuthDec sm4gcm_dec;
            #endif /* WOLFSSL_SM4_GCM */
            #ifdef WOLFSSL_SM4_CCM
            wc_CryptoCb_Sm4AuthEnc sm4ccm_enc;
            wc_CryptoCb_Sm4AuthDec sm4ccm_dec;
            #endif /* WOLFSSL_SM4_CCM */
            #ifdef WOLFSSL_SM4_CBC
            struct {
                wc_Sm4*     sm4;
                byte*       out;
                const byte* in;
                word32      sz;
            } sm4cbc;
            #endif /* WOLFSSL_SM4_CBC */
            #ifdef WOLFSSL_SM4_CTR
            struct {
                wc_Sm4*     sm4;
                byte*       out;
                const byte* in;
                word32      sz;
            } sm4ctr;
            #endif /* WOLFSSL_SM4_CTR */
            #ifdef WOLFSSL_SM4_ECB
            struct {
                wc_Sm4*     sm4;
                byte*       out;
                const byte* in;
                word32      sz;
            } sm4ecb;
            #endif /* WOLFSSL_SM4_ECB */
        #endif /* WOLFSSL_SM4 */
        #if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
            struct {                   /* ChaCha20-Poly1305 AEAD one-shot */
                const byte* inKey;     /* CHACHA20_POLY1305_AEAD_KEYSIZE */
                const byte* inIV;      /* CHACHA20_POLY1305_AEAD_IV_SIZE */
                const byte* inAAD;     /* optional additional data */
                const byte* in;        /* plaintext */
                byte*       out;       /* ciphertext */
                byte*       outAuthTag;/* CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE */
                word32      inAADSz;
                word32      inSz;
            } chacha20_poly1305_enc;
            struct {
                const byte* inKey;
                const byte* inIV;
                const byte* inAAD;
                const byte* in;        /* ciphertext */
                const byte* inAuthTag; /* tag to verify */
                byte*       out;       /* plaintext */
                word32      inAADSz;
                word32      inSz;
            } chacha20_poly1305_dec;
        #endif /* HAVE_CHACHA && HAVE_POLY1305 */
            void* ctx;
#ifdef HAVE_ANONYMOUS_INLINE_AGGREGATES
        };
#endif
    } cipher;
#endif /* !NO_AES || !NO_DES3 || WOLFSSL_SM4 ||
        * (HAVE_CHACHA && HAVE_POLY1305) */
#if !defined(NO_SHA) || !defined(NO_SHA256) || \
    defined(WOLFSSL_SHA384) || defined(WOLFSSL_SHA512) || \
    defined(WOLFSSL_SHA3) || defined(WOLFSSL_SM3)
    struct {
        int type; /* enum wc_HashType */
        const byte* in;
        word32 inSz;
        byte* digest;
        word32 outSz; /* SHAKE extendable output length (0 for fixed hashes) */
#ifdef WOLF_CRYPTO_CB_SHAKE_XOF
        int shakeOp;  /* enum wc_ShakeOp; 0 for update and final */
#endif
#ifdef HAVE_ANONYMOUS_INLINE_AGGREGATES
        union {
#endif
        #ifndef NO_SHA
            wc_Sha* sha1;
        #endif
        #ifdef WOLFSSL_SHA224
            wc_Sha224* sha224;
        #endif
        #ifndef NO_SHA256
            wc_Sha256* sha256;
        #endif
        #ifdef WOLFSSL_SHA384
            wc_Sha384* sha384;
        #endif
        #ifdef WOLFSSL_SHA512
            wc_Sha512* sha512;
        #endif
        #ifdef WOLFSSL_SHA3
            wc_Sha3* sha3;
        #endif
        #if defined(WOLFSSL_SM3)
            wc_Sm3* sm3;
        #endif
            void* ctx;
#ifdef HAVE_ANONYMOUS_INLINE_AGGREGATES
        };
#endif
    } hash;
#endif /* !NO_SHA || !NO_SHA256 || SHA384 || SHA512 || SHA3 || SM3 */
#ifndef NO_HMAC
    struct {
        int macType; /* enum wc_HashType */
        const byte* in;
        word32 inSz;
        byte* digest;
        Hmac* hmac;
        /* Set only for the one-shot call, see WC_CRYPTOCB_HMAC_IS_ONESHOT */
        const byte* key;
        word32 keySz;
    } hmac;
#endif
#ifndef WC_NO_RNG
    struct {
        WC_RNG* rng;
        byte* out;
        word32 sz;
    } rng;
    struct {
        OS_Seed* os;
        byte* seed;
        word32 sz;
    } seed;
#endif
#ifdef WOLFSSL_CMAC
    struct {
        Cmac* cmac;
        void* ctx;
        const byte* key;
        const byte* in;
        byte*       out;
        word32* outSz;
        word32  keySz;
        word32  inSz;
        int type;
    } cmac;
#endif
#ifdef WOLFSSL_SHE
    struct {
        void*       she;        /* wc_SHE* context */
        int         type;       /* enum wc_SheType - discriminator */
        const void* ctx;        /* read-only caller context */
        union {
            struct {
                byte*       uid;
                word32      uidSz;
            } getUid;
            struct {
                word32*     counter;
            } getCounter;
            struct {
                const byte* uid;
                word32      uidSz;
                byte        authKeyId;
                const byte* authKey;
                word32      authKeySz;
                byte        targetKeyId;
                const byte* newKey;
                word32      newKeySz;
                word32      counter;
                byte        flags;
                byte*       m1;
                word32      m1Sz;
                byte*       m2;
                word32      m2Sz;
                byte*       m3;
                word32      m3Sz;
            } generateM1M2M3;
            struct {
                const byte* uid;
                word32      uidSz;
                byte        authKeyId;
                byte        targetKeyId;
                const byte* newKey;
                word32      newKeySz;
                word32      counter;
                byte*       m4;
                word32      m4Sz;
                byte*       m5;
                word32      m5Sz;
            } generateM4M5;
            struct {
                byte*       m1;
                word32      m1Sz;
                byte*       m2;
                word32      m2Sz;
                byte*       m3;
                word32      m3Sz;
                byte*       m4;
                word32      m4Sz;
                byte*       m5;
                word32      m5Sz;
            } exportKey;
        } op;
    } she;
#endif
#ifndef NO_CERTS
    struct {
        const byte *id;
        word32 idLen;
        const char *label;
        word32 labelLen;
        byte **certDataOut;
        word32 *certSz;
        int *certFormatOut;
        void *heap;
    } cert;
#endif
#ifdef WOLF_CRYPTO_CB_CMD
    struct {      /* uses wc_AlgoType=ALGO_NONE */
        int type; /* enum wc_CryptoCbCmdType */
        void *ctx;
    } cmd;
#endif
#ifdef WOLF_CRYPTO_CB_COPY
    struct {      /* uses wc_AlgoType=WC_ALGO_TYPE_COPY */
        int algo; /* enum wc_AlgoType - HASH, CIPHER, etc */
        int type; /* For HASH: wc_HashType, CIPHER: wc_CipherType */
        void *src; /* Source structure to copy from */
        void *dst; /* Destination structure to copy to */
    } copy;
#endif /* WOLF_CRYPTO_CB_COPY */
#ifdef WOLF_CRYPTO_CB_FREE
    struct {      /* uses wc_AlgoType=WC_ALGO_TYPE_FREE */
        int algo; /* enum wc_AlgoType - HASH, CIPHER, etc */
        int type; /* For HASH: wc_HashType, CIPHER: wc_CipherType */
        int subType; /* For PQC: wc_PqcKemType, wc_PqcSignatureType */
        void *obj; /* Object structure to free */
    } free;
#endif /* WOLF_CRYPTO_CB_FREE */
#ifdef WOLF_CRYPTO_CB_SETKEY
    struct {                    /* uses wc_AlgoType=WC_ALGO_TYPE_SETKEY */
        int type;               /* enum wc_SetKeyType */
        void* obj;              /* Aes*, Hmac*, RsaKey*, ecc_key* */
        void* key;              /* Raw key bytes or temp struct to export from */
                                /* AES: NULL when the key lives on the device */
        word32 keySz;           /* Key size (0 when key is a struct ptr) */
        void* aux;              /* Auxiliary data (IV, etc.) or NULL */
                                /* AES: the IV; a device that takes the key */
                                /* must load it itself */
        word32 auxSz;           /* Aux data size, 0 if unused */
        int flags;              /* AES: direction (AES_ENCRYPTION/DECRYPTION) */
    } setkey;
#endif /* WOLF_CRYPTO_CB_SETKEY */
#ifdef WOLF_CRYPTO_CB_EXPORT_KEY
    struct {                    /* uses wc_AlgoType=WC_ALGO_TYPE_EXPORT_KEY */
        int type;               /* enum wc_PkType (WC_PK_TYPE_RSA, etc.) */
        const void* obj;        /* Hardware key (has devCtx/id[]) */
        void* out;              /* Software key to fill (same type as obj) */
    } export_key;
#endif /* WOLF_CRYPTO_CB_EXPORT_KEY */
#ifdef WOLF_CRYPTO_CB_KEYSTORE
    struct {                       /* uses wc_AlgoType=WC_ALGO_TYPE_KEYSTORE */
        int         type;          /* enum wc_KeyStoreType - discriminator */
        const void* ctx;           /* read-only caller context */
        union {
            struct {                       /* WC_KEYSTORE_IMPORT_PLAIN */
                const byte* keyRef;        /* opaque: where it should land */
                word32      keyRefSz;
                word32      keyType;       /* enum wc_KeyStoreKeyType */
                const byte* key;           /* plaintext key material */
                word32      keySz;         /* in bytes */
                word32      attrs;         /* WC_KEYSTORE_ATTR_* */
            } importPlain;
            struct {                       /* WC_KEYSTORE_EXPORT_PLAIN */
                const byte* keyRef;        /* opaque: the key to export */
                word32      keyRefSz;
                byte*       key;           /* out: plaintext key material */
                word32*     keySz;         /* in: capacity, out: written */
            } exportPlain;
            struct {                       /* WC_KEYSTORE_IMPORT_WRAPPED */
                const byte* keyRef;        /* opaque: where it should land */
                word32      keyRefSz;
                word32      keyType;       /* enum wc_KeyStoreKeyType */
                const byte* wrapKeyRef;    /* opaque: the wrapping key */
                word32      wrapKeyRefSz;
                const byte* blob;          /* the wrapped container */
                word32      blobSz;
                word32      format;        /* enum wc_KeyWrapFormat */
                word32      attrs;         /* WC_KEYSTORE_ATTR_* */
            } importWrapped;
            struct {                       /* WC_KEYSTORE_EXPORT_WRAPPED */
                const byte* keyRef;        /* opaque: the key to export */
                word32      keyRefSz;
                const byte* wrapKeyRef;
                word32      wrapKeyRefSz;
                byte*       blob;          /* out: the wrapped container */
                word32*     blobSz;        /* in: capacity, out: written */
                word32      format;
            } exportWrapped;
            struct {                       /* WC_KEYSTORE_DERIVE /
                                            * WC_KEYSTORE_DERIVE_KDF */
                const byte* keyRef;        /* opaque: where it should land */
                word32      keyRefSz;
                word32      keyType;       /* enum wc_KeyStoreKeyType */
                word32      keySz;         /* bytes; 0 = device or KDF default
                                            * (e.g. HKDF-Extract PRK size) */
                word32      attrs;         /* WC_KEYSTORE_ATTR_* */
                const byte* srcKeyRef;     /* opaque: the derivation key */
                word32      srcKeyRefSz;
                word32      kdfType;       /* enum wc_KdfType */
                const byte* deriv;         /* derivation data / info */
                word32      derivSz;       /* size is algorithm-specific */
                int         hashType;      /* enum wc_HashType;
                                            * WC_HASH_TYPE_NONE = default */
                const byte* salt;          /* optional KDF salt */
                word32      saltSz;
            } derive;
            struct {                       /* WC_KEYSTORE_COPY: destination
                                            * attrs may not widen source attrs
                                            * (e.g. non-exportable to
                                            * EXPORTABLE must fail) */
                const byte* keyRef;        /* opaque: destination slot */
                word32      keyRefSz;
                word32      keyType;       /* enum wc_KeyStoreKeyType */
                word32      keySz;         /* bytes to copy; 0 = device default
                                            * (e.g. full source from
                                            * startOffset) */
                word32      attrs;         /* WC_KEYSTORE_ATTR_* (no widen) */
                const byte* srcKeyRef;     /* opaque: source key/secret slot */
                word32      srcKeyRefSz;
                word32      startOffset;   /* byte offset in source key */
            } copy;
            struct {                       /* WC_KEYSTORE_DELETE */
                const byte* keyRef;
                word32      keyRefSz;
            } deleteKey;
            struct {                       /* WC_KEYSTORE_GET_INFO */
                const byte* keyRef;
                word32      keyRefSz;
                word32*     keyType;       /* out: enum wc_KeyStoreKeyType */
                word32*     keyBits;       /* out: key size in bits */
                word32*     attrs;         /* out: WC_KEYSTORE_ATTR_* */
            } getInfo;
        } op;
    } keystore;
#endif /* WOLF_CRYPTO_CB_KEYSTORE */
#if defined(HAVE_HKDF) || defined(HAVE_CMAC_KDF) || \
    defined(WC_KDF_NIST_SP_800_56C) || \
    (defined(HAVE_PBKDF2) && !defined(NO_HMAC) && !defined(NO_PWDBASED))
    struct {
        int type; /* enum wc_KdfType */
    #ifdef HAVE_ANONYMOUS_INLINE_AGGREGATES
        union {
    #endif
        #ifdef HAVE_HKDF
            struct {                  /* HKDF one-shot */
                int         hashType; /* WC_SHA256, etc. */
                const byte* inKey;    /* Input keying material */
                word32      inKeySz;
                const byte* salt;   /* Optional salt */
                word32      saltSz;
                const byte* info;   /* Optional info */
                word32      infoSz;
                byte*       out;    /* Output key material */
                word32      outSz;
            } hkdf;
            struct {                  /* HKDF extract */
                int         hashType; /* WC_SHA256, etc. */
                const byte* salt;     /* Optional salt */
                word32      saltSz;   /* must be 0 if salt==NULL */
                const byte* inKey;    /* Input keying material */
                word32      inKeySz;
                byte*       out; /* out must be size of the hashType digest */
            } hkdf_extract;
            struct {                  /* HKDF expand */
                int         hashType; /* WC_SHA256, etc. */
                const byte* inKey;    /* Input keying material */
                word32      inKeySz;
                const byte* info; /* Optional info */
                word32      infoSz;
                byte*       out; /* Output key material */
                word32      outSz;
            } hkdf_expand;
        #endif
        #if defined(HAVE_CMAC_KDF)
            struct {                 /* NIST.SP.800-56Cr2 two-step cmac KDF */
                const byte* salt;    /* Input keying material for cmac. */
                word32      saltSz;
                const byte* z;       /* The input shared secret to cmac. */
                word32      zSz;
                const byte* fixedInfo;    /* The fixed information for kdf.*/
                word32      fixedInfoSz;
                byte*       out;     /* Output key material */
                word32      outSz;   /* Desired size of out key material. */
            } twostep_cmac;
        #endif /* HAVE_CMAC_KDf */
        #ifdef WC_KDF_NIST_SP_800_56C
            struct {                 /* NIST SP 800-56C one-step hash KDF */
                int         hashType; /* enum wc_HashType */
                const byte* z;        /* shared secret */
                word32      zSz;
                const byte* fixedInfo; /* optional (NULL if fixedInfoSz==0) */
                word32      fixedInfoSz;
                byte*       out;      /* derived key material */
                word32      outSz;    /* desired derivedSecretSz */
                void*       heap;     /* optional heap hint */
            } onestep_hash;
        #endif /* WC_KDF_NIST_SP_800_56C */
        #if (defined(HAVE_PBKDF2) && !defined(NO_HMAC) && !defined(NO_PWDBASED))
            struct {                   /* PBKDF2 (PKCS#5 v2.0) */
                byte*       output;    /* derived key out, kLen bytes */
                const byte* passwd;
                const byte* salt;
                int         pLen;
                int         sLen;
                int         iterations;
                int         kLen;
                int         hashType;  /* enum wc_HashType */
            } pbkdf2;
        #endif /* HAVE_PBKDF2 && !NO_HMAC && !NO_PWDBASED */
            /* Future KDF type structures here */
    #ifdef HAVE_ANONYMOUS_INLINE_AGGREGATES
        };
    #endif
    } kdf;
#endif /* HAVE_HKDF || HAVE_CMAC_KDF || WC_KDF_NIST_SP_800_56C ||
        * (HAVE_PBKDF2 && !NO_HMAC && !NO_PWDBASED) */
#ifdef HAVE_ANONYMOUS_INLINE_AGGREGATES
    };
#endif
} wc_CryptoInfo;

#ifndef NO_HMAC
/* True for the one-shot HMAC call from wc_HmacGenerate_ex(), which has both
 * an input pointer and a digest. With hmac.key set, only the devId of
 * hmac.hmac is set. Without it, the caller initialized hmac.hmac and it names
 * the key. */
#define WC_CRYPTOCB_HMAC_IS_ONESHOT(info)                              \
    (((info)->hmac.in != NULL) && ((info)->hmac.digest != NULL))
#endif

typedef int (*CryptoDevCallbackFunc)(int devId, struct wc_CryptoInfo* info, void* ctx);

/* Maximum number of crypto callback devices that can be registered. */
#ifndef MAX_CRYPTO_DEVID_CALLBACKS
#define MAX_CRYPTO_DEVID_CALLBACKS 8
#endif

WOLFSSL_LOCAL void wc_CryptoCb_Init(void);
WOLFSSL_LOCAL int wc_CryptoCb_Cleanup(void);
WOLFSSL_LOCAL int wc_CryptoCb_GetDevIdAtIndex(int startIdx);
WOLFSSL_API int  wc_CryptoCb_RegisterDevice(int devId, CryptoDevCallbackFunc cb, void* ctx);
WOLFSSL_API void wc_CryptoCb_UnRegisterDevice(int devId);
WOLFSSL_API int  wc_CryptoCb_UnRegisterDeviceEx(int devId);
WOLFSSL_API int wc_CryptoCb_DefaultDevID(void);
WOLFSSL_API int wc_CryptoCb_IsDeviceRegistered(int devId);
WOLFSSL_LOCAL int wc_CryptoCb_HasDevice(int devId, int algoType);
#define wc_CryptoCb_HasHashDevice(devId) \
    wc_CryptoCb_HasDevice((devId), WC_ALGO_TYPE_HASH)

#if defined(WOLF_PRIVATE_KEY_ID) && !defined(WOLF_CRYPTO_CB_KEYGEN_SW_FALLBACK)
#define WC_CRYPTOCB_KEYGEN_ID_CHECK
#define wc_CryptoCb_HasPkDevice(devId) \
    wc_CryptoCb_HasDevice((devId), WC_ALGO_TYPE_PK)
#define WC_CRYPTOCB_HAS_ID(key) (((key)->idLen > 0) || ((key)->labelLen > 0))
#endif

#ifdef WOLF_CRYPTO_CB_FIND
typedef int (*CryptoDevCallbackFind)(int devId, int algoType);
WOLFSSL_API void wc_CryptoCb_SetDeviceFindCb(CryptoDevCallbackFind cb);
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WOLF_CRYPTO_CB_ASYNC_POLL)
/* Poll completion for bulk cipher ops: on WC_PENDING_E the callback saves
 * the output pointers; wolfSSL_AsyncPoll() re-enters it with
 * WC_ALGO_TYPE_ASYNC_POLL to finish the job and fill the buffer. The event
 * queue lock is held for that call, so the callback must not use the queue. */
WOLFSSL_LOCAL int wc_CryptoCb_Poll(int devId);
#endif

#ifdef DEBUG_CRYPTOCB
WOLFSSL_API void wc_CryptoCb_InfoString(wc_CryptoInfo* info);
#endif

/* old function names */
#define wc_CryptoDev_RegisterDevice   wc_CryptoCb_RegisterDevice
#define wc_CryptoDev_UnRegisterDevice wc_CryptoCb_UnRegisterDevice


#ifndef NO_RSA
WOLFSSL_LOCAL int wc_CryptoCb_Rsa(const byte* in, word32 inLen, byte* out,
    word32* outLen, int type, RsaKey* key, WC_RNG* rng);

#ifdef WOLF_CRYPTO_CB_RSA_PAD
WOLFSSL_LOCAL int wc_CryptoCb_RsaPad(const byte* in, word32 inLen, byte* out,
    word32* outLen, int type, RsaKey* key, WC_RNG* rng, RsaPadding *padding);
WOLFSSL_LOCAL int wc_CryptoCb_RsaPssVerify(const byte* sig, word32 sigSz,
    const byte* digest, word32 digestSz, enum wc_HashType hash, int mgf,
    int saltLen, RsaKey* key, int* res, byte* out, word32 outSz,
    word32* outLen);
#endif

#ifdef WOLFSSL_KEY_GEN
WOLFSSL_LOCAL int wc_CryptoCb_MakeRsaKey(RsaKey* key, int size, long e,
    WC_RNG* rng);
#endif /* WOLFSSL_KEY_GEN */

WOLFSSL_LOCAL int wc_CryptoCb_RsaCheckPrivKey(RsaKey* key, const byte* pubKey,
    word32 pubKeySz);
WOLFSSL_LOCAL int wc_CryptoCb_RsaGetSize(const RsaKey* key, int* keySize);
#endif /* !NO_RSA */

#ifndef NO_DH
WOLFSSL_LOCAL int wc_CryptoCb_Dh(DhKey* key, const byte* priv, word32 privSz,
    const byte* otherPub, word32 pubSz, byte* agree, word32* agreeSz);
#endif

#ifdef HAVE_ECC
WOLFSSL_LOCAL int wc_CryptoCb_MakeEccKey(WC_RNG* rng, int keySize,
    ecc_key* key, int curveId);

WOLFSSL_LOCAL int wc_CryptoCb_Ecdh(ecc_key* private_key, ecc_key* public_key,
    byte* out, word32* outlen);

WOLFSSL_LOCAL int wc_CryptoCb_EccSign(const byte* in, word32 inlen, byte* out,
    word32 *outlen, WC_RNG* rng, ecc_key* key);

WOLFSSL_LOCAL int wc_CryptoCb_EccVerify(const byte* sig, word32 siglen,
    const byte* hash, word32 hashlen, int* res, ecc_key* key);

WOLFSSL_LOCAL int wc_CryptoCb_EccCheckPrivKey(ecc_key* key, const byte* pubKey,
    word32 pubKeySz);

WOLFSSL_LOCAL int wc_CryptoCb_EccGetSize(const ecc_key* key, int* keySize);
WOLFSSL_LOCAL int wc_CryptoCb_EccGetSigSize(const ecc_key* key, int* sigSize);

WOLFSSL_LOCAL int wc_CryptoCb_EccMakePub(ecc_key* key, ecc_point* pubOut);
#ifdef HAVE_ECC_CHECK_KEY
WOLFSSL_LOCAL int wc_CryptoCb_EccCheckPubKey(ecc_key* key, int checkOrder,
    int checkPriv);
#endif
#ifdef HAVE_ECC_ENCRYPT
/* devId is the ECIES context's device (see wc_ecc_ctx_set_dev_id), not
 * privKey->devId.  A key with a device does not by itself send ECIES to
 * that device.  INVALID_DEVID means software. */
WOLFSSL_LOCAL int wc_CryptoCb_EciesEncrypt(int devId, ecc_key* privKey,
    ecc_key* pubKey, const byte* msg, word32 msgSz, byte* out, word32* outSz,
    ecEncCtx* ctx, int compressed);
WOLFSSL_LOCAL int wc_CryptoCb_EciesDecrypt(int devId, ecc_key* privKey,
    ecc_key* pubKey, const byte* msg, word32 msgSz, byte* out, word32* outSz,
    ecEncCtx* ctx);
#endif
#endif /* HAVE_ECC */

#if defined(WOLFSSL_SM2)
WOLFSSL_LOCAL int wc_CryptoCb_Sm2Sign(const byte* in, word32 inlen, byte* out,
    word32* outlen, WC_RNG* rng, ecc_key* key);

WOLFSSL_LOCAL int wc_CryptoCb_Sm2Verify(const byte* sig, word32 siglen,
    const byte* hash, word32 hashlen, int* res, ecc_key* key);

WOLFSSL_LOCAL int wc_CryptoCb_Sm2SharedSecret(ecc_key* private_key,
    ecc_key* public_key, byte* out, word32* outlen);

WOLFSSL_LOCAL int wc_CryptoCb_Sm2CreateDigest(const byte* id, word16 idSz,
    const byte* msg, int msgSz, enum wc_HashType hashType, byte* out,
    int outSz, ecc_key* key);
#endif /* WOLFSSL_SM2 */

#ifdef HAVE_CURVE25519
WOLFSSL_LOCAL int wc_CryptoCb_Curve25519Gen(WC_RNG* rng, int keySize,
    curve25519_key* key);

WOLFSSL_LOCAL int wc_CryptoCb_Curve25519(curve25519_key* private_key,
    curve25519_key* public_key, byte* out, word32* outlen, int endian);

/* devId names the only device allowed to see the private scalar; a caller with
 * no devId at all passes INVALID_DEVID and settles for the first registered
 * device. */
WOLFSSL_LOCAL int wc_CryptoCb_Curve25519MakePub(int devId, int public_size,
    byte* pub, int private_size, const byte* priv);

/* devId means the same here, but every current caller is a bare-vector entry
 * point with no key, so it is reserved for a future key-aware variant. */
WOLFSSL_LOCAL int wc_CryptoCb_Curve25519Generic(int devId, int public_size,
    byte* pub, int private_size, const byte* priv, int basepoint_size,
    const byte* basepoint);
#endif /* HAVE_CURVE25519 */

#ifdef HAVE_ED25519
WOLFSSL_LOCAL int wc_CryptoCb_Ed25519Gen(WC_RNG* rng, int keySize,
    ed25519_key* key);
WOLFSSL_LOCAL int wc_CryptoCb_Ed25519Sign(const byte* in, word32 inLen,
    byte* out, word32 *outLen, ed25519_key* key, byte type, const byte* context,
    byte contextLen);
WOLFSSL_LOCAL int wc_CryptoCb_Ed25519Verify(const byte* sig, word32 sigLen,
    const byte* msg, word32 msgLen, int* res, ed25519_key* key, byte type,
    const byte* context, byte contextLen);
WOLFSSL_LOCAL int wc_CryptoCb_Ed25519MakePub(ed25519_key* key, byte* pubKey,
    word32 pubKeySz);
WOLFSSL_LOCAL int wc_CryptoCb_Ed25519CheckKey(ed25519_key* key);
#endif /* HAVE_ED25519 */

#ifdef HAVE_CURVE448
WOLFSSL_LOCAL int wc_CryptoCb_Curve448Gen(WC_RNG* rng, int keySize,
    curve448_key* key);
WOLFSSL_LOCAL int wc_CryptoCb_Curve448(curve448_key* private_key,
    curve448_key* public_key, byte* out, word32* outlen, int endian);
WOLFSSL_LOCAL int wc_CryptoCb_Curve448MakePub(int devId, int public_size,
    byte* pub, int private_size, const byte* priv);
WOLFSSL_LOCAL int wc_CryptoCb_Curve448Generic(int devId, int public_size,
    byte* pub, int private_size, const byte* priv, int basepoint_size,
    const byte* basepoint);
#endif /* HAVE_CURVE448 */

#ifdef HAVE_ED448
WOLFSSL_LOCAL int wc_CryptoCb_Ed448Gen(WC_RNG* rng, int keySize,
    ed448_key* key);
WOLFSSL_LOCAL int wc_CryptoCb_Ed448Sign(const byte* in, word32 inLen,
    byte* out, word32 *outLen, ed448_key* key, byte type, const byte* context,
    byte contextLen);
WOLFSSL_LOCAL int wc_CryptoCb_Ed448Verify(const byte* sig, word32 sigLen,
    const byte* msg, word32 msgLen, int* res, ed448_key* key, byte type,
    const byte* context, byte contextLen);
WOLFSSL_LOCAL int wc_CryptoCb_Ed448MakePub(ed448_key* key, byte* pubKey,
    word32 pubKeySz);
WOLFSSL_LOCAL int wc_CryptoCb_Ed448CheckKey(ed448_key* key);
#endif /* HAVE_ED448 */

#if defined(WOLFSSL_HAVE_LMS) || defined(WOLFSSL_HAVE_XMSS)
WOLFSSL_LOCAL int wc_CryptoCb_PqcStatefulSigGetDevId(int type, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_PqcStatefulSigKeyGen(int type, void* key,
    WC_RNG* rng);
WOLFSSL_LOCAL int wc_CryptoCb_PqcStatefulSigSign(const byte* msg,
    word32 msgSz, byte* out, word32* outSz, int type, void* key);
WOLFSSL_LOCAL int wc_CryptoCb_PqcStatefulSigVerify(const byte* sig,
    word32 sigSz, const byte* msg, word32 msgSz, int* res, int type,
    void* key);
WOLFSSL_LOCAL int wc_CryptoCb_PqcStatefulSigSigsLeft(int type, void* key,
    word32* sigsLeft);
#endif /* WOLFSSL_HAVE_LMS || WOLFSSL_HAVE_XMSS */

#if defined(WOLFSSL_HAVE_MLKEM) || defined(WOLFSSL_HAVE_FRODOKEM)
WOLFSSL_LOCAL int wc_CryptoCb_PqcKemGetDevId(int type, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_MakePqcKemKey(WC_RNG* rng, int type,
    int keySize, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_PqcEncapsulate(byte* ciphertext,
    word32 ciphertextLen, byte* sharedSecret, word32 sharedSecretLen,
    WC_RNG* rng, int type, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_PqcDecapsulate(const byte* ciphertext,
    word32 ciphertextLen, byte* sharedSecret, word32 sharedSecretLen,
    int type, void* key);
#endif /* WOLFSSL_HAVE_MLKEM || WOLFSSL_HAVE_FRODOKEM */

#if defined(HAVE_FALCON) || defined(WOLFSSL_HAVE_MLDSA) || \
    defined(WOLFSSL_HAVE_SLHDSA)
WOLFSSL_LOCAL int wc_CryptoCb_PqcSigGetDevId(int type, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_MakePqcSignatureKey(WC_RNG* rng, int type,
    int keySize, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_MakePqcSignatureKeyEx(WC_RNG* rng, int type,
    int keySize, const byte* seed, word32 seedSz, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_PqcSign(const byte* in, word32 inlen, byte* out,
    word32 *outlen, const byte* context, byte contextLen, word32 preHashType,
    WC_RNG* rng, int type, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_PqcSignEx(const byte* in, word32 inlen,
    byte* out, word32 *outlen, const byte* context, byte contextLen,
    word32 preHashType, WC_RNG* rng, const byte* addRnd, byte addRndSz,
    int type, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_PqcVerify(const byte* sig, word32 siglen,
    const byte* msg, word32 msglen, const byte* context, byte contextLen,
    word32 preHashType, int* res, int type, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_PqcSignMsg(const byte* mprime, word32 mprimeSz,
    byte* out, word32* outlen, WC_RNG* rng, const byte* addRnd, byte addRndSz,
    int type, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_PqcVerifyMsg(const byte* sig, word32 siglen,
    const byte* mprime, word32 mprimeSz, int* res, int type, void* key);

WOLFSSL_LOCAL int wc_CryptoCb_PqcSignatureCheckPrivKey(void* key, int type,
    const byte* pubKey, word32 pubKeySz);

/* pubOut is a buffer owned by the caller: the device writes the public key
 * there, not into the key object. pubOut is valid only for the duration of
 * the callback: the device must finish before returning and must not keep
 * the pointer (WC_PENDING_E is not supported). The device must set
 * *pubOutSz to the size it wrote (ML-DSA fails a size that is not a
 * parameter set's with BUFFER_E). It must not change the key's parameter set
 * (ML-DSA fails that with BAD_STATE_E), and must never deallocate the key
 * object itself. */
WOLFSSL_LOCAL int wc_CryptoCb_PqcSignatureMakePub(void* key, int type,
    byte* pubOut, word32* pubOutSz);
#endif /* HAVE_FALCON || WOLFSSL_HAVE_MLDSA || WOLFSSL_HAVE_SLHDSA */

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
/* ChaCha20-Poly1305 AEAD, dispatched on the devId bound by
 * wc_Chacha_SetKey_ex() or wc_ChaCha20Poly1305_Init_ex(). The legacy one-shot
 * wc_ChaCha20Poly1305_Encrypt()/_Decrypt() carry no devId and are not routed
 * here - there would be nothing to select a device on. */
WOLFSSL_LOCAL int wc_CryptoCb_Chacha20Poly1305Encrypt(int devId,
    const byte* inKey, const byte* inIV, const byte* inAAD, word32 inAADSz,
    const byte* in, word32 inSz, byte* out, byte* outAuthTag);

WOLFSSL_LOCAL int wc_CryptoCb_Chacha20Poly1305Decrypt(int devId,
    const byte* inKey, const byte* inIV, const byte* inAAD, word32 inAADSz,
    const byte* in, word32 inSz, const byte* inAuthTag, byte* out);
#endif /* HAVE_CHACHA && HAVE_POLY1305 */

#ifndef NO_AES
#ifdef HAVE_AESGCM
WOLFSSL_LOCAL int wc_CryptoCb_AesGcmEncrypt(Aes* aes, byte* out,
     const byte* in, word32 sz, const byte* iv, word32 ivSz,
     byte* authTag, word32 authTagSz, const byte* authIn, word32 authInSz);

WOLFSSL_LOCAL int wc_CryptoCb_AesGcmDecrypt(Aes* aes, byte* out,
     const byte* in, word32 sz, const byte* iv, word32 ivSz,
     const byte* authTag, word32 authTagSz,
     const byte* authIn, word32 authInSz);
#endif /* HAVE_AESGCM */
#ifdef HAVE_AESCCM
WOLFSSL_LOCAL int wc_CryptoCb_AesCcmEncrypt(Aes* aes, byte* out,
    const byte* in, word32 sz,
    const byte* nonce, word32 nonceSz,
    byte* authTag, word32 authTagSz,
    const byte* authIn, word32 authInSz);

WOLFSSL_LOCAL int wc_CryptoCb_AesCcmDecrypt(Aes* aes, byte* out,
    const byte* in, word32 sz,
    const byte* nonce, word32 nonceSz,
    const byte* authTag, word32 authTagSz,
    const byte* authIn, word32 authInSz);
#endif /* HAVE_AESCCM */
#ifdef HAVE_AES_CBC
WOLFSSL_LOCAL int wc_CryptoCb_AesCbcEncrypt(Aes* aes, byte* out,
                               const byte* in, word32 sz);
WOLFSSL_LOCAL int wc_CryptoCb_AesCbcDecrypt(Aes* aes, byte* out,
                               const byte* in, word32 sz);
#endif /* HAVE_AES_CBC */
#ifdef WOLFSSL_AES_COUNTER
WOLFSSL_LOCAL int wc_CryptoCb_AesCtrEncrypt(Aes* aes, byte* out,
                               const byte* in, word32 sz);
#endif /* WOLFSSL_AES_COUNTER */
#ifdef WOLFSSL_AES_CFB
WOLFSSL_LOCAL int wc_CryptoCb_AesCfbEncrypt(Aes* aes, byte* out,
                               const byte* in, word32 sz);
WOLFSSL_LOCAL int wc_CryptoCb_AesCfbDecrypt(Aes* aes, byte* out,
                               const byte* in, word32 sz);
#endif /* WOLFSSL_AES_CFB */
#ifdef WOLFSSL_AES_OFB
WOLFSSL_LOCAL int wc_CryptoCb_AesOfbEncrypt(Aes* aes, byte* out,
                               const byte* in, word32 sz);
WOLFSSL_LOCAL int wc_CryptoCb_AesOfbDecrypt(Aes* aes, byte* out,
                               const byte* in, word32 sz);
#endif /* WOLFSSL_AES_OFB */
#if defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_DIRECT) || \
    defined(WOLF_CRYPTO_CB_ONLY_AES)
WOLFSSL_LOCAL int wc_CryptoCb_AesEcbEncrypt(Aes* aes, byte* out,
                               const byte* in, word32 sz);
WOLFSSL_LOCAL int wc_CryptoCb_AesEcbDecrypt(Aes* aes, byte* out,
                               const byte* in, word32 sz);
#endif /* HAVE_AES_ECB || WOLFSSL_AES_DIRECT || WOLF_CRYPTO_CB_ONLY_AES */
#ifdef WOLFSSL_AES_XTS
WOLFSSL_LOCAL int wc_CryptoCb_AesXts(XtsAes* xaes, Aes* aes, int enc,
    int op, byte* out, const byte* in, word32 sz, const byte* i, word32 iSz,
    XtsAesStreamData* stream);
#endif /* WOLFSSL_AES_XTS */
#ifdef WOLF_CRYPTO_CB_AES_SETKEY
WOLFSSL_API int wc_CryptoCb_AesSetKey(Aes* aes, const byte* key, word32 keySz);
#endif /* WOLF_CRYPTO_CB_AES_SETKEY */
#ifdef HAVE_AES_KEYWRAP
WOLFSSL_LOCAL int wc_CryptoCb_AesKeyWrap(Aes* aes, const byte* in,
    word32 inSz, byte* out, word32 outSz, const byte* iv, int pad);
WOLFSSL_LOCAL int wc_CryptoCb_AesKeyUnWrap(Aes* aes, const byte* in,
    word32 inSz, byte* out, word32 outSz, const byte* iv, int pad);
#endif /* HAVE_AES_KEYWRAP */
#endif /* !NO_AES */

#ifndef NO_DES3
WOLFSSL_LOCAL int wc_CryptoCb_Des3Encrypt(Des3* des3, byte* out,
                               const byte* in, word32 sz);
WOLFSSL_LOCAL int wc_CryptoCb_Des3Decrypt(Des3* des3, byte* out,
                               const byte* in, word32 sz);
#endif /* !NO_DES3 */

#if defined(WOLFSSL_SM4)
#ifdef WOLFSSL_SM4_GCM
WOLFSSL_LOCAL int wc_CryptoCb_Sm4GcmEncrypt(wc_Sm4* sm4, byte* out,
    const byte* in, word32 sz,
    const byte* nonce, word32 nonceSz,
    byte* authTag, word32 authTagSz,
    const byte* authIn, word32 authInSz);

WOLFSSL_LOCAL int wc_CryptoCb_Sm4GcmDecrypt(wc_Sm4* sm4, byte* out,
    const byte* in, word32 sz,
    const byte* nonce, word32 nonceSz,
    const byte* authTag, word32 authTagSz,
    const byte* authIn, word32 authInSz);
#endif /* WOLFSSL_SM4_GCM */
#ifdef WOLFSSL_SM4_CCM
WOLFSSL_LOCAL int wc_CryptoCb_Sm4CcmEncrypt(wc_Sm4* sm4, byte* out,
    const byte* in, word32 sz,
    const byte* nonce, word32 nonceSz,
    byte* authTag, word32 authTagSz,
    const byte* authIn, word32 authInSz);

WOLFSSL_LOCAL int wc_CryptoCb_Sm4CcmDecrypt(wc_Sm4* sm4, byte* out,
    const byte* in, word32 sz,
    const byte* nonce, word32 nonceSz,
    const byte* authTag, word32 authTagSz,
    const byte* authIn, word32 authInSz);
#endif /* WOLFSSL_SM4_CCM */
#ifdef WOLFSSL_SM4_CBC
WOLFSSL_LOCAL int wc_CryptoCb_Sm4CbcEncrypt(wc_Sm4* sm4, byte* out,
                               const byte* in, word32 sz);
WOLFSSL_LOCAL int wc_CryptoCb_Sm4CbcDecrypt(wc_Sm4* sm4, byte* out,
                               const byte* in, word32 sz);
#endif /* WOLFSSL_SM4_CBC */
#ifdef WOLFSSL_SM4_CTR
WOLFSSL_LOCAL int wc_CryptoCb_Sm4CtrEncrypt(wc_Sm4* sm4, byte* out,
                               const byte* in, word32 sz);
#endif /* WOLFSSL_SM4_CTR */
#ifdef WOLFSSL_SM4_ECB
WOLFSSL_LOCAL int wc_CryptoCb_Sm4EcbEncrypt(wc_Sm4* sm4, byte* out,
                               const byte* in, word32 sz);
WOLFSSL_LOCAL int wc_CryptoCb_Sm4EcbDecrypt(wc_Sm4* sm4, byte* out,
                               const byte* in, word32 sz);
#endif /* WOLFSSL_SM4_ECB */
#endif /* WOLFSSL_SM4 */

#ifndef NO_SHA
WOLFSSL_LOCAL int wc_CryptoCb_ShaHash(wc_Sha* sha, const byte* in,
    word32 inSz, byte* digest);
#endif /* !NO_SHA */

#ifdef WOLFSSL_SHA224
WOLFSSL_LOCAL int wc_CryptoCb_Sha224Hash(wc_Sha224* sha224, const byte* in,
    word32 inSz, byte* digest);
#endif /* WOLFSSL_SHA224 */
#ifndef NO_SHA256
WOLFSSL_LOCAL int wc_CryptoCb_Sha256Hash(wc_Sha256* sha256, const byte* in,
    word32 inSz, byte* digest);
#endif /* !NO_SHA256 */
#ifdef WOLFSSL_SHA384
WOLFSSL_LOCAL int wc_CryptoCb_Sha384Hash(wc_Sha384* sha384, const byte* in,
    word32 inSz, byte* digest);
#endif
#ifdef WOLFSSL_SHA512
WOLFSSL_LOCAL int wc_CryptoCb_Sha512Hash(wc_Sha512* sha512, const byte* in,
    word32 inSz, byte* digest
#if !(defined(HAVE_FIPS) && FIPS_VERSION_LT(7,0))
    , size_t digestSz
#endif
    );
#endif

#ifdef WOLFSSL_SHA3
WOLFSSL_LOCAL int wc_CryptoCb_Sha3Hash(wc_Sha3* sha3, int type, const byte* in,
    word32 inSz, byte* digest);
#if defined(WOLFSSL_SHAKE128) || defined(WOLFSSL_SHAKE256)
/* SHAKE is an extendable output function: out/outSz carry the requested output
 * on the final call (in/inSz carry message data on update calls). */
WOLFSSL_LOCAL int wc_CryptoCb_Shake(wc_Sha3* shake, int type, const byte* in,
    word32 inSz, byte* out, word32 outSz, int shakeOp);
#endif
#endif

#if defined(WOLFSSL_SM3)
WOLFSSL_LOCAL int wc_CryptoCb_Sm3Hash(wc_Sm3* sm3, const byte* in,
    word32 inSz, byte* digest);
#endif /* WOLFSSL_SM3 */

#ifndef NO_HMAC
WOLFSSL_LOCAL int wc_CryptoCb_Hmac(Hmac* hmac, int macType, const byte* key,
    word32 keySz, const byte* in, word32 inSz, byte* digest);
#endif /* !NO_HMAC */

#if defined(HAVE_HKDF) && !defined(NO_HMAC)
WOLFSSL_LOCAL int wc_CryptoCb_Hkdf(int hashType, const byte* inKey,
                                   word32 inKeySz, const byte* salt,
                                   word32 saltSz, const byte* info,
                                   word32 infoSz, byte* out, word32 outSz,
                                   int devId);
WOLFSSL_LOCAL int wc_CryptoCb_Hkdf_Extract(int hashType, const byte* salt,
    word32 saltSz, const byte* inKey, word32 inKeySz, byte* out, int devId);
WOLFSSL_LOCAL int wc_CryptoCb_Hkdf_Expand(int hashType, const byte* inKey,
                    word32 inKeySz, const byte* info, word32 infoSz,
                    byte* out, word32 outSz, int devId);
#endif /* HAVE_HKDF && !NO_HMAC */

#if (defined(HAVE_PBKDF2) && !defined(NO_HMAC) && !defined(NO_PWDBASED))
WOLFSSL_LOCAL int wc_CryptoCb_Pbkdf2(byte* output, const byte* passwd, int pLen,
    const byte* salt, int sLen, int iterations, int kLen, int hashType,
    int devId);
#endif /* HAVE_PBKDF2 && !NO_HMAC && !NO_PWDBASED */

#if defined(HAVE_CMAC_KDF)
WOLFSSL_LOCAL int wc_CryptoCb_Kdf_TwostepCmac(const byte * salt, word32 saltSz,
                                              const byte* z, word32 zSz,
                                              const byte* fixedInfo,
                                              word32 fixedInfoSz,
                                              byte* output, word32 outputSz,
                                              int devId);
#endif /* HAVE_CMAC_KDF */
#ifdef WC_KDF_NIST_SP_800_56C
WOLFSSL_LOCAL int wc_CryptoCb_Kdf_Onestep(int hashType,
                                          const byte* z, word32 zSz,
                                          const byte* fixedInfo,
                                          word32 fixedInfoSz,
                                          byte* output, word32 outputSz,
                                          void* heap, int devId);
#endif /* WC_KDF_NIST_SP_800_56C */

#ifndef WC_NO_RNG
WOLFSSL_TEST_VIS int wc_CryptoCb_RandomBlock(WC_RNG* rng, byte* out, word32 sz);
WOLFSSL_LOCAL int wc_CryptoCb_RandomSeed(OS_Seed* os, byte* seed, word32 sz);
#endif

#ifdef WOLFSSL_CMAC
WOLFSSL_LOCAL int wc_CryptoCb_Cmac(Cmac* cmac, const byte* key, word32 keySz,
        const byte* in, word32 inSz, byte* out, word32* outSz, int type,
        void* ctx);
#endif

#ifdef WOLFSSL_SHE
WOLFSSL_LOCAL int wc_CryptoCb_SheGetUid(wc_SHE* she, byte* uid,
                                         word32 uidSz, const void* ctx);
WOLFSSL_LOCAL int wc_CryptoCb_SheGetCounter(wc_SHE* she, word32* counter,
                                             const void* ctx);
WOLFSSL_LOCAL int wc_CryptoCb_SheGenerateM1M2M3(wc_SHE* she,
                      const byte* uid, word32 uidSz,
                      byte authKeyId, const byte* authKey, word32 authKeySz,
                      byte targetKeyId, const byte* newKey, word32 newKeySz,
                      word32 counter, byte flags,
                      byte* m1, word32 m1Sz,
                      byte* m2, word32 m2Sz,
                      byte* m3, word32 m3Sz);
WOLFSSL_LOCAL int wc_CryptoCb_SheGenerateM4M5(wc_SHE* she,
                      const byte* uid, word32 uidSz,
                      byte authKeyId, byte targetKeyId,
                      const byte* newKey, word32 newKeySz,
                      word32 counter,
                      byte* m4, word32 m4Sz,
                      byte* m5, word32 m5Sz);
WOLFSSL_LOCAL int wc_CryptoCb_SheExportKey(wc_SHE* she,
                                            byte* m1, word32 m1Sz,
                                            byte* m2, word32 m2Sz,
                                            byte* m3, word32 m3Sz,
                                            byte* m4, word32 m4Sz,
                                            byte* m5, word32 m5Sz,
                                            const void* ctx);
#endif

#ifndef NO_CERTS
WOLFSSL_LOCAL int wc_CryptoCb_GetCert(int devId, const char *label,
    word32 labelLen, const byte *id, word32 idLen, byte** out,
    word32* outSz, int *format, void *heap);
#endif

#ifdef WOLF_CRYPTO_CB_COPY
WOLFSSL_LOCAL int wc_CryptoCb_Copy(int devId, int algo, int type, void* src,
                                    void* dst);
#endif /* WOLF_CRYPTO_CB_COPY */
#ifdef WOLF_CRYPTO_CB_FREE
WOLFSSL_LOCAL int wc_CryptoCb_Free(int devId, int algo, int type, int subType,
    void* obj);
#endif /* WOLF_CRYPTO_CB_FREE */
#ifdef WOLF_CRYPTO_CB_SETKEY
WOLFSSL_API int wc_CryptoCb_SetKeyLocation(wc_CryptoInfo* info,
                                           int location);
WOLFSSL_LOCAL int wc_CryptoCb_SetKey(int devId, int type, void* obj,
                                      void* key, word32 keySz,
                                      void* aux, word32 auxSz,
                                      int flags);
#endif /* WOLF_CRYPTO_CB_SETKEY */
#ifdef WOLF_CRYPTO_CB_EXPORT_KEY
WOLFSSL_LOCAL int wc_CryptoCb_ExportKey(int devId, int type,
                                         const void* obj, void* out);
#endif /* WOLF_CRYPTO_CB_EXPORT_KEY */
#ifdef WOLF_CRYPTO_CB_KEYSTORE
WOLFSSL_LOCAL int wc_CryptoCb_KeyStoreImportPlain(int devId,
    const byte* keyRef, word32 keyRefSz,
    word32 keyType, const byte* key, word32 keySz,
    word32 attrs, const void* ctx);
WOLFSSL_LOCAL int wc_CryptoCb_KeyStoreExportPlain(int devId,
    const byte* keyRef, word32 keyRefSz,
    byte* key, word32* keySz, const void* ctx);
WOLFSSL_LOCAL int wc_CryptoCb_KeyStoreImportWrapped(int devId,
    const byte* keyRef, word32 keyRefSz, word32 keyType,
    const byte* wrapKeyRef, word32 wrapKeyRefSz,
    word32 format, const byte* blob, word32 blobSz,
    word32 attrs, const void* ctx);
WOLFSSL_LOCAL int wc_CryptoCb_KeyStoreExportWrapped(int devId,
    const byte* keyRef, word32 keyRefSz,
    const byte* wrapKeyRef, word32 wrapKeyRefSz,
    word32 format, byte* blob, word32* blobSz, const void* ctx);
WOLFSSL_LOCAL int wc_CryptoCb_KeyStoreDerive(int devId,
    const byte* keyRef, word32 keyRefSz, word32 keyType, word32 keySz,
    const byte* srcKeyRef, word32 srcKeyRefSz,
    word32 kdfType, const byte* deriv, word32 derivSz,
    word32 attrs, const void* ctx);
WOLFSSL_LOCAL int wc_CryptoCb_KeyStoreDeriveKdf(int devId,
    const byte* keyRef, word32 keyRefSz, word32 keyType, word32 keySz,
    const byte* srcKeyRef, word32 srcKeyRefSz,
    word32 kdfType, int hashType,
    const byte* salt, word32 saltSz,
    const byte* info, word32 infoSz,
    word32 attrs, const void* ctx);
WOLFSSL_LOCAL int wc_CryptoCb_KeyStoreCopy(int devId,
    const byte* keyRef, word32 keyRefSz, word32 keyType, word32 keySz,
    const byte* srcKeyRef, word32 srcKeyRefSz, word32 startOffset,
    word32 attrs, const void* ctx);
WOLFSSL_LOCAL int wc_CryptoCb_KeyStoreDelete(int devId,
    const byte* keyRef, word32 keyRefSz, const void* ctx);
WOLFSSL_LOCAL int wc_CryptoCb_KeyStoreGetInfo(int devId,
    const byte* keyRef, word32 keyRefSz,
    word32* keyType, word32* keyBits, word32* attrs, const void* ctx);
#endif /* WOLF_CRYPTO_CB_KEYSTORE */

#endif /* WOLF_CRYPTO_CB */

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* _WOLF_CRYPTO_CB_H_ */
