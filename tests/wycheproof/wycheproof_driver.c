/* wycheproof_driver.c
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

/* Line-oriented driver used by tests/wycheproof/wycheproof.py to run the
 * Project Wycheproof test vectors (https://github.com/C2SP/wycheproof)
 * against wolfCrypt.
 *
 * Each line read from stdin is one operation:
 *     <OP> <arg> <arg> ...
 * Byte strings are hex encoded ("-" is the empty string); numbers are
 * decimal. Each operation writes exactly one line to stdout:
 *     OK [<hex> ...]       the operation succeeded, with its outputs
 *     ERR <code>           wolfCrypt returned an error (or the input was
 *                          refused before reaching wolfCrypt)
 * Verify operations answer "OK 01" (valid) or "OK 00" (invalid).
 *
 * Only public wolfCrypt APIs are used, so that what is tested is what an
 * application gets. The driver does no cryptography of its own, except
 * PKCS#7 padding for Camellia-CBC (wolfCrypt has no padded Camellia mode).
 * Algorithms that are not compiled in answer "ERR UNSUPPORTED".
 */

#ifndef WOLFSSL_USER_SETTINGS
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/sha3.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/cmac.h>
#include <wolfssl/wolfcrypt/camellia.h>
#include <wolfssl/wolfcrypt/chacha.h>
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#include <wolfssl/wolfcrypt/siphash.h>
#include <wolfssl/wolfcrypt/pwdbased.h>
#include <wolfssl/wolfcrypt/kdf.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include <wolfssl/wolfcrypt/ed448.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/curve448.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/dsa.h>
#include <wolfssl/wolfcrypt/wolfmath.h>
#ifdef HAVE_ASCON
    #include <wolfssl/wolfcrypt/ascon.h>
#endif
#ifdef HAVE_HPKE
    #include <wolfssl/wolfcrypt/hpke.h>
#endif
#ifdef WOLFSSL_HAVE_MLKEM
    #include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif
#ifdef WOLFSSL_HAVE_MLDSA
    #include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif
#ifdef OPENSSL_EXTRA
    #include <wolfssl/openssl/evp.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* PEM keys need both decoders: wc_KeyPemToDer and wc_PubKeyPemToDer. */
#if defined(WOLFSSL_PEM_TO_DER) && \
    (defined(WOLFSSL_CERT_EXT) || defined(WOLFSSL_PUB_PEM_TO_DER))
    #define DRIVER_PEM_KEYS
#endif

#define MAX_ARG_BYTES (1 << 20)
#define MAX_ARGS      12

static WC_RNG rng;
static char   line[2 * MAX_ARG_BYTES * 2];
static byte   arg[MAX_ARGS][MAX_ARG_BYTES];
static word32 argSz[MAX_ARGS];
static char*  tok[MAX_ARGS + 1];
static int    ntok;
static byte   out[MAX_ARG_BYTES + 64];
static byte   out2[MAX_ARG_BYTES + 64];

/* -------------------------------------------------------------- I/O --- */

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static word32 unhex(const char* s, byte* dst)
{
    word32 n = 0;
    if (strcmp(s, "-") == 0)
        return 0;
    /* Every token goes through here, names included: stop at the first
     * character that is not a hex digit. */
    while (s[0] != '\0' && s[1] != '\0' && n < MAX_ARG_BYTES) {
        int hi = hexval(s[0]), lo = hexval(s[1]);
        if (hi < 0 || lo < 0)
            break;
        dst[n++] = (byte)((hi << 4) | lo);
        s += 2;
    }
    return n;
}

static void put_hex(const byte* b, word32 n)
{
    word32 i;
    putchar(' ');
    if (n == 0)
        putchar('-');
    for (i = 0; i < n; i++)
        printf("%02x", b[i]);
}

static void reply_err(int code)  { printf("ERR %d\n", code); }
static void reply_unsupported(void) { printf("ERR UNSUPPORTED\n"); }
static void reply_bool(int ok, int code) { printf("OK %02x %d\n", ok ? 1 : 0, code); }
static void reply1(const byte* a, word32 aSz)
{
    printf("OK"); put_hex(a, aSz); printf("\n");
}
static void reply2(const byte* a, word32 aSz, const byte* b, word32 bSz)
{
    printf("OK"); put_hex(a, aSz); put_hex(b, bSz); printf("\n");
}

#define ARGN(i)  (atoi(tok[i]))
#define NEED(n)  do { if (ntok < (n)) { reply_err(-1); return; } } while (0)
#define IS(s, v) (strcmp((s), (v)) == 0)

/* ----------------------------------------------------------- hashes --- */

static enum wc_HashType hash_type(const char* n)
{
    if (IS(n, "SHA-1"))       return WC_HASH_TYPE_SHA;
    if (IS(n, "SHA-224"))     return WC_HASH_TYPE_SHA224;
    if (IS(n, "SHA-256"))     return WC_HASH_TYPE_SHA256;
    if (IS(n, "SHA-384"))     return WC_HASH_TYPE_SHA384;
    if (IS(n, "SHA-512"))     return WC_HASH_TYPE_SHA512;
    if (IS(n, "SHA-512/224")) return WC_HASH_TYPE_SHA512_224;
    if (IS(n, "SHA-512/256")) return WC_HASH_TYPE_SHA512_256;
    if (IS(n, "SHA3-224"))    return WC_HASH_TYPE_SHA3_224;
    if (IS(n, "SHA3-256"))    return WC_HASH_TYPE_SHA3_256;
    if (IS(n, "SHA3-384"))    return WC_HASH_TYPE_SHA3_384;
    if (IS(n, "SHA3-512"))    return WC_HASH_TYPE_SHA3_512;
    if (IS(n, "SHAKE128"))    return WC_HASH_TYPE_SHAKE128;
    if (IS(n, "SHAKE256"))    return WC_HASH_TYPE_SHAKE256;
    return WC_HASH_TYPE_NONE;
}

#ifndef NO_RSA
static int mgf_type(const char* n)
{
    switch (hash_type(n)) {
        case WC_HASH_TYPE_SHA:        return WC_MGF1SHA1;
        case WC_HASH_TYPE_SHA224:     return WC_MGF1SHA224;
        case WC_HASH_TYPE_SHA256:     return WC_MGF1SHA256;
        case WC_HASH_TYPE_SHA384:     return WC_MGF1SHA384;
        case WC_HASH_TYPE_SHA512:     return WC_MGF1SHA512;
    #ifdef WC_MGF1SHA512_224
        case WC_HASH_TYPE_SHA512_224: return WC_MGF1SHA512_224;
    #endif
    #ifdef WC_MGF1SHA512_256
        case WC_HASH_TYPE_SHA512_256: return WC_MGF1SHA512_256;
    #endif
        default:                      return WC_MGF1NONE;
    }
}
#endif

/* Message digest as used by the signature schemes: SHAKE128 gives 32 bytes
 * and SHAKE256 64 bytes (FIPS 186-5). Returns the digest size or < 0. */
static int digest(const char* name, const byte* msg, word32 msgSz, byte* d)
{
    enum wc_HashType t = hash_type(name);
    int ret;
#if defined(WOLFSSL_SHAKE128) || defined(WOLFSSL_SHAKE256)
    wc_Shake shake;
#endif

    if (t == WC_HASH_TYPE_SHAKE128) {
#ifdef WOLFSSL_SHAKE128
        ret = wc_InitShake128(&shake, NULL, INVALID_DEVID);
        if (ret == 0) ret = wc_Shake128_Update(&shake, msg, msgSz);
        if (ret == 0) ret = wc_Shake128_Final(&shake, d, 32);
        wc_Shake128_Free(&shake);
        return ret == 0 ? 32 : ret;
#else
        return NOT_COMPILED_IN;
#endif
    }
    if (t == WC_HASH_TYPE_SHAKE256) {
#ifdef WOLFSSL_SHAKE256
        ret = wc_InitShake256(&shake, NULL, INVALID_DEVID);
        if (ret == 0) ret = wc_Shake256_Update(&shake, msg, msgSz);
        if (ret == 0) ret = wc_Shake256_Final(&shake, d, 64);
        wc_Shake256_Free(&shake);
        return ret == 0 ? 64 : ret;
#else
        return NOT_COMPILED_IN;
#endif
    }
    if (t == WC_HASH_TYPE_NONE)
        return NOT_COMPILED_IN;
    ret = wc_HashGetDigestSize(t);
    if (ret <= 0)
        return NOT_COMPILED_IN;
    {
        int sz = ret;
        ret = wc_Hash(t, msg, msgSz, d, (word32)sz);
        return ret == 0 ? sz : ret;
    }
}

/* ------------------------------------------------------------- AEAD --- */

/* AEAD <alg> E <key> <iv> <aad> <msg> <tagSz>  -> ct tag
 * AEAD <alg> D <key> <iv> <aad> <ct> <tag>     -> msg
 * alg: AES-GCM AES-CCM AES-EAX CHACHA20-POLY1305 XCHACHA20-POLY1305
 *      ASCON-AEAD128 AEAD-AES-SIV-CMAC */
static void op_aead(void)
{
    const char* alg;
    int enc, ret = NOT_COMPILED_IN;
    byte tag[32];
    word32 tagSz;
    const byte *key, *iv, *aad, *in;
    word32 keySz, ivSz, aadSz, inSz;

    NEED(8);
    alg = tok[1];
    enc = IS(tok[2], "E");
    key = arg[3]; keySz = argSz[3];
    iv  = arg[4]; ivSz  = argSz[4];
    aad = arg[5]; aadSz = argSz[5];
    in  = arg[6]; inSz  = argSz[6];
    tagSz = enc ? (word32)ARGN(7) : argSz[7];
    if (!enc)
        XMEMCPY(tag, arg[7], tagSz > sizeof(tag) ? sizeof(tag) : tagSz);
    if (tagSz > sizeof(tag)) { reply_err(BAD_FUNC_ARG); return; }

    if (IS(alg, "AES-GCM")) {
#ifdef HAVE_AESGCM
        Aes aes;
        ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
        if (ret == 0) ret = wc_AesGcmSetKey(&aes, key, keySz);
        if (ret == 0)
            ret = enc ? wc_AesGcmEncrypt(&aes, out, in, inSz, iv, ivSz, tag,
                                         tagSz, aad, aadSz)
                      : wc_AesGcmDecrypt(&aes, out, in, inSz, iv, ivSz, tag,
                                         tagSz, aad, aadSz);
        wc_AesFree(&aes);
#endif
    }
    else if (IS(alg, "AES-CCM")) {
#ifdef HAVE_AESCCM
        Aes aes;
        ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
        if (ret == 0) ret = wc_AesCcmSetKey(&aes, key, keySz);
        if (ret == 0)
            ret = enc ? wc_AesCcmEncrypt(&aes, out, in, inSz, iv, ivSz, tag,
                                         tagSz, aad, aadSz)
                      : wc_AesCcmDecrypt(&aes, out, in, inSz, iv, ivSz, tag,
                                         tagSz, aad, aadSz);
        wc_AesFree(&aes);
#endif
    }
    else if (IS(alg, "AES-EAX")) {
#ifdef WOLFSSL_AES_EAX
        ret = enc ? wc_AesEaxEncryptAuth(key, keySz, out, in, inSz, iv, ivSz,
                                         tag, tagSz, aad, aadSz)
                  : wc_AesEaxDecryptAuth(key, keySz, out, in, inSz, iv, ivSz,
                                         tag, tagSz, aad, aadSz);
#endif
    }
    else if (IS(alg, "CHACHA20-POLY1305")) {
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        /* The one-shot API takes fixed-size key, nonce and tag. */
        if (keySz != CHACHA20_POLY1305_AEAD_KEYSIZE ||
                ivSz != CHACHA20_POLY1305_AEAD_IV_SIZE ||
                tagSz != CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE)
            ret = BAD_FUNC_ARG;
        else
            ret = enc ? wc_ChaCha20Poly1305_Encrypt(key, iv, aad, aadSz, in,
                                                    inSz, out, tag)
                      : wc_ChaCha20Poly1305_Decrypt(key, iv, aad, aadSz, in,
                                                    inSz, tag, out);
#endif
    }
    else if (IS(alg, "XCHACHA20-POLY1305")) {
#if defined(HAVE_XCHACHA) && defined(HAVE_POLY1305)
        if (tagSz != CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE)
            ret = BAD_FUNC_ARG;
        else if (enc) {
            ret = wc_XChaCha20Poly1305_Encrypt(out, inSz + tagSz, in, inSz,
                                               aad, aadSz, iv, ivSz, key,
                                               keySz);
            if (ret == 0)
                XMEMCPY(tag, out + inSz, tagSz);
        }
        else {
            XMEMCPY(out2, in, inSz);
            XMEMCPY(out2 + inSz, tag, tagSz);
            ret = wc_XChaCha20Poly1305_Decrypt(out, inSz, out2, inSz + tagSz,
                                               aad, aadSz, iv, ivSz, key,
                                               keySz);
        }
#endif
    }
    else if (IS(alg, "ASCON-AEAD128")) {
#ifdef HAVE_ASCON
        /* Key, nonce and tag are fixed at 16 bytes by the API. */
        wc_AsconAEAD128 a;
        if (keySz != ASCON_AEAD128_KEY_SZ || ivSz != ASCON_AEAD128_NONCE_SZ ||
                tagSz != ASCON_AEAD128_TAG_SZ)
            ret = BAD_FUNC_ARG;
        else {
            ret = wc_AsconAEAD128_Init(&a);
            if (ret == 0) ret = wc_AsconAEAD128_SetKey(&a, key);
            if (ret == 0) ret = wc_AsconAEAD128_SetNonce(&a, iv);
            if (ret == 0) ret = wc_AsconAEAD128_SetAD(&a, aad, aadSz);
            if (ret == 0 && enc) {
                ret = wc_AsconAEAD128_EncryptUpdate(&a, out, in, inSz);
                if (ret == 0) ret = wc_AsconAEAD128_EncryptFinal(&a, tag);
            }
            else if (ret == 0) {
                ret = wc_AsconAEAD128_DecryptUpdate(&a, out, in, inSz);
                if (ret == 0) ret = wc_AsconAEAD128_DecryptFinal(&a, tag);
            }
            wc_AsconAEAD128_Clear(&a);
        }
#endif
    }
    else if (IS(alg, "AEAD-AES-SIV-CMAC")) {
#ifdef WOLFSSL_AES_SIV
        /* RFC 5297 nonce-based mode: the nonce is the last AD component and
         * the "tag" is the synthetic IV. */
        if (tagSz != AES_BLOCK_SIZE)
            ret = BAD_FUNC_ARG;
        else
            ret = enc ? wc_AesSivEncrypt(key, keySz, aad, aadSz, iv, ivSz, in,
                                         inSz, tag, out)
                      : wc_AesSivDecrypt(key, keySz, aad, aadSz, iv, ivSz, in,
                                         inSz, tag, out);
#endif
    }
    else {
        reply_unsupported();
        return;
    }

    if (ret == NOT_COMPILED_IN) { reply_unsupported(); return; }
    if (ret != 0) { reply_err(ret); return; }
    if (enc)
        reply2(out, inSz, tag, tagSz);
    else
        reply1(out, inSz);
}

/* DAEAD E <key> <aad> <msg>       -> siv||ct   (RFC 5297, no nonce)
 * DAEAD D <key> <aad> <siv||ct>   -> msg */
static void op_daead(void)
{
#ifdef WOLFSSL_AES_SIV
    int ret;
    word32 n;
    NEED(5);
    if (IS(tok[1], "E")) {
        n = argSz[4];
        ret = wc_AesSivEncrypt(arg[2], argSz[2], arg[3], argSz[3], NULL, 0,
                               arg[4], n, out, out + AES_BLOCK_SIZE);
        if (ret != 0) { reply_err(ret); return; }
        reply1(out, n + AES_BLOCK_SIZE);
    }
    else {
        if (argSz[4] < AES_BLOCK_SIZE) { reply_err(BAD_FUNC_ARG); return; }
        n = argSz[4] - AES_BLOCK_SIZE;
        XMEMCPY(out2, arg[4], AES_BLOCK_SIZE);
        ret = wc_AesSivDecrypt(arg[2], argSz[2], arg[3], argSz[3], NULL, 0,
                               arg[4] + AES_BLOCK_SIZE, n, out2, out);
        if (ret != 0) { reply_err(ret); return; }
        reply1(out, n);
    }
#else
    reply_unsupported();
#endif
}

/* -------------------------------------------------- block cipher modes --- */

#ifdef HAVE_CAMELLIA
/* PKCS#7 padding for Camellia-CBC, done here because wolfCrypt only offers
 * the unpadded mode. */
static int camellia_cbc_pkcs7(int enc, const byte* key, word32 keySz,
                              const byte* iv, word32 ivSz, const byte* in,
                              word32 inSz, word32* outSz)
{
    wc_Camellia cam;
    int ret;
    word32 i, n, pad;

    if (ivSz != CAMELLIA_BLOCK_SIZE)
        return BAD_FUNC_ARG;
    ret = wc_CamelliaSetKey(&cam, key, keySz, iv);
    if (ret != 0)
        return ret;
    if (enc) {
        pad = CAMELLIA_BLOCK_SIZE - (inSz % CAMELLIA_BLOCK_SIZE);
        XMEMCPY(out2, in, inSz);
        for (i = 0; i < pad; i++)
            out2[inSz + i] = (byte)pad;
        n = inSz + pad;
        ret = wc_CamelliaCbcEncrypt(&cam, out, out2, n);
        *outSz = n;
        return ret;
    }
    if (inSz == 0 || (inSz % CAMELLIA_BLOCK_SIZE) != 0)
        return BAD_PADDING_E;
    ret = wc_CamelliaCbcDecrypt(&cam, out, in, inSz);
    if (ret != 0)
        return ret;
    pad = out[inSz - 1];
    if (pad == 0 || pad > CAMELLIA_BLOCK_SIZE)
        return BAD_PADDING_E;
    for (i = 0; i < pad; i++)
        if (out[inSz - 1 - i] != pad)
            return BAD_PADDING_E;
    *outSz = inSz - pad;
    return 0;
}
#endif

/* CBC <AES|CAMELLIA> <E|D> <key> <iv> <in>  -> out (PKCS#7 padded) */
static void op_cbc(void)
{
    int ret = NOT_COMPILED_IN, enc;
    word32 outSz = 0;
    NEED(6);
    enc = IS(tok[2], "E");
    (void)enc;  /* unused when neither cipher is compiled in */
    if (IS(tok[1], "AES")) {
#if defined(OPENSSL_EXTRA) && defined(HAVE_AES_CBC)
        /* The padded mode wolfSSL offers is the EVP layer. */
        const WOLFSSL_EVP_CIPHER* c = NULL;
        WOLFSSL_EVP_CIPHER_CTX* ctx;
        int l1 = 0, l2 = 0;
        switch (argSz[3]) {
            case 16: c = wolfSSL_EVP_aes_128_cbc(); break;
            case 24: c = wolfSSL_EVP_aes_192_cbc(); break;
            case 32: c = wolfSSL_EVP_aes_256_cbc(); break;
            default: break;
        }
        ret = BAD_FUNC_ARG;
        if (c != NULL && argSz[4] == AES_BLOCK_SIZE &&
                (ctx = wolfSSL_EVP_CIPHER_CTX_new()) != NULL) {
            if (wolfSSL_EVP_CipherInit(ctx, c, arg[3], arg[4], enc) == 1 &&
                    wolfSSL_EVP_CipherUpdate(ctx, out, &l1, arg[5],
                                             (int)argSz[5]) == 1 &&
                    wolfSSL_EVP_CipherFinal(ctx, out + l1, &l2) == 1) {
                ret = 0;
                outSz = (word32)(l1 + l2);
            }
            else
                ret = BAD_PADDING_E;
            wolfSSL_EVP_CIPHER_CTX_free(ctx);
        }
#endif
    }
    else if (IS(tok[1], "CAMELLIA")) {
#ifdef HAVE_CAMELLIA
        ret = camellia_cbc_pkcs7(enc, arg[3], argSz[3], arg[4], argSz[4],
                                 arg[5], argSz[5], &outSz);
#endif
    }
    if (ret == NOT_COMPILED_IN) { reply_unsupported(); return; }
    if (ret != 0) { reply_err(ret); return; }
    reply1(out, outSz);
}

/* XTS <E|D> <key> <tweak> <in>  -> out */
static void op_xts(void)
{
#ifdef WOLFSSL_AES_XTS
    XtsAes xts;
    int ret, enc;
    NEED(5);
    enc = IS(tok[1], "E");
    ret = wc_AesXtsSetKey(&xts, arg[2], argSz[2],
                          enc ? AES_ENCRYPTION : AES_DECRYPTION, NULL,
                          INVALID_DEVID);
    if (ret == 0)
        ret = enc ? wc_AesXtsEncrypt(&xts, out, arg[4], argSz[4], arg[3],
                                     argSz[3])
                  : wc_AesXtsDecrypt(&xts, out, arg[4], argSz[4], arg[3],
                                     argSz[3]);
    wc_AesXtsFree(&xts);
    if (ret != 0) { reply_err(ret); return; }
    reply1(out, argSz[4]);
#else
    reply_unsupported();
#endif
}

/* KW <W|U> <kek> <in>  -> out   (RFC 3394, default IV) */
static void op_keywrap(void)
{
#ifdef HAVE_AES_KEYWRAP
    int ret;
    NEED(4);
    if (IS(tok[1], "W"))
        ret = wc_AesKeyWrap(arg[2], argSz[2], arg[3], argSz[3], out,
                            sizeof(out), NULL);
    else
        ret = wc_AesKeyUnWrap(arg[2], argSz[2], arg[3], argSz[3], out,
                              sizeof(out), NULL);
    if (ret < 0) { reply_err(ret); return; }
    reply1(out, (word32)ret);
#else
    reply_unsupported();
#endif
}

/* STREAM <CHACHA20|XCHACHA20> <key> <iv> <counter> <msg>  -> ct
 * counter is the little-endian initial block counter. */
static void op_stream(void)
{
#ifdef HAVE_CHACHA
    ChaCha c;
    int ret;
    word32 ctr = 0, i;
    NEED(6);
    /* The API takes a 32-bit counter. */
    for (i = 0; i < argSz[4]; i++) {
        if (i >= 4) {
            if (arg[4][i] != 0) { reply_unsupported(); return; }
        }
        else
            ctr |= (word32)arg[4][i] << (8 * i);
    }
    XMEMSET(&c, 0, sizeof(c));
    if (IS(tok[1], "CHACHA20")) {
        ret = wc_Chacha_SetKey(&c, arg[2], argSz[2]);
        if (ret == 0 && argSz[3] != CHACHA_IV_BYTES)
            ret = BAD_FUNC_ARG;
        if (ret == 0)
            ret = wc_Chacha_SetIV(&c, arg[3], ctr);
    }
    else {
    #ifdef HAVE_XCHACHA
        ret = wc_XChacha_SetKey(&c, arg[2], argSz[2], arg[3], argSz[3], ctr);
    #else
        reply_unsupported();
        return;
    #endif
    }
    if (ret == 0)
        ret = wc_Chacha_Process(&c, out, arg[5], argSz[5]);
    if (ret != 0) { reply_err(ret); return; }
    reply1(out, argSz[5]);
#else
    reply_unsupported();
#endif
}

/* -------------------------------------------------------------- MACs --- */

/* MAC <alg> <key> <msg> <outSz>  -> tag
 * alg: HMAC-<hash> AES-CMAC KMAC128 KMAC256 SIPHASH-2-4 */
static void op_mac(void)
{
    int ret = NOT_COMPILED_IN;
    word32 outSz;
    NEED(5);
    outSz = (word32)ARGN(4);
    if (outSz > sizeof(out)) { reply_err(BAD_FUNC_ARG); return; }

    if (XSTRNCMP(tok[1], "HMAC-", 5) == 0) {
#ifndef NO_HMAC
        Hmac h;
        enum wc_HashType t = hash_type(tok[1] + 5);
        int full = wc_HashGetDigestSize(t);
        if (t == WC_HASH_TYPE_NONE || full <= 0)
            ret = NOT_COMPILED_IN;
        else {
            ret = wc_HmacInit(&h, NULL, INVALID_DEVID);
            if (ret == 0)
                ret = wc_HmacSetKey(&h, (int)t, arg[2], argSz[2]);
            if (ret == 0) ret = wc_HmacUpdate(&h, arg[3], argSz[3]);
            if (ret == 0) ret = wc_HmacFinal(&h, out);
            wc_HmacFree(&h);
            if (ret == 0 && outSz > (word32)full)
                ret = BAD_FUNC_ARG;
        }
#endif
    }
    else if (IS(tok[1], "AES-CMAC")) {
#if defined(WOLFSSL_CMAC) && !defined(NO_AES)
        word32 sz = AES_BLOCK_SIZE;
        ret = wc_AesCmacGenerate(out, &sz, arg[3], argSz[3], arg[2], argSz[2]);
        if (ret == 0 && outSz > sz)
            ret = BAD_FUNC_ARG;
#endif
    }
    else if (IS(tok[1], "KMAC128")) {
#ifdef WOLFSSL_KMAC
        ret = wc_Kmac128Hash(arg[2], argSz[2], NULL, 0, arg[3], argSz[3], out,
                             outSz);
#endif
    }
    else if (IS(tok[1], "KMAC256")) {
#ifdef WOLFSSL_KMAC
        ret = wc_Kmac256Hash(arg[2], argSz[2], NULL, 0, arg[3], argSz[3], out,
                             outSz);
#endif
    }
    else if (IS(tok[1], "SIPHASH-2-4")) {
#ifdef WOLFSSL_SIPHASH
        if (argSz[2] != SIPHASH_KEY_SIZE)
            ret = BAD_FUNC_ARG;
        else
            ret = wc_SipHash(arg[2], arg[3], argSz[3], out, (unsigned char)outSz);
#endif
    }
    else {
        reply_unsupported();
        return;
    }
    if (ret == NOT_COMPILED_IN) { reply_unsupported(); return; }
    if (ret != 0) { reply_err(ret); return; }
    reply1(out, outSz);
}

/* GMAC <key> <iv> <msg> <tag>  -> 01 | 00 */
static void op_gmac(void)
{
#ifdef HAVE_AESGCM
    int ret;
    NEED(5);
    ret = wc_GmacVerify(arg[1], argSz[1], arg[2], argSz[2], arg[3], argSz[3],
                        arg[4], argSz[4]);
    reply_bool(ret == 0, ret);
#else
    reply_unsupported();
#endif
}

/* -------------------------------------------------------------- KDFs --- */

/* HKDF <hash> <ikm> <salt> <info> <len>  -> okm */
static void op_hkdf(void)
{
#ifdef HAVE_HKDF
    int ret;
    word32 len;
    enum wc_HashType t;
    NEED(6);
    t = hash_type(tok[1]);
    len = (word32)ARGN(5);
    if (t == WC_HASH_TYPE_NONE || len > sizeof(out)) { reply_unsupported(); return; }
    ret = wc_HKDF((int)t, arg[2], argSz[2], argSz[3] ? arg[3] : NULL, argSz[3],
                  arg[4], argSz[4], out, len);
    if (ret != 0) { reply_err(ret); return; }
    reply1(out, len);
#else
    reply_unsupported();
#endif
}

/* PBKDF2 <hash> <password> <salt> <iterations> <len>  -> dk */
static void op_pbkdf2(void)
{
#if defined(HAVE_PBKDF2) && !defined(NO_HMAC)
    int ret, len;
    enum wc_HashType t;
    NEED(6);
    t = hash_type(tok[1]);
    len = ARGN(5);
    if (t == WC_HASH_TYPE_NONE || len < 0 || (word32)len > sizeof(out)) {
        reply_unsupported();
        return;
    }
    ret = wc_PBKDF2(out, arg[2], (int)argSz[2], arg[3], (int)argSz[3],
                    ARGN(4), len, (int)t);
    if (ret != 0) { reply_err(ret); return; }
    reply1(out, (word32)len);
#else
    reply_unsupported();
#endif
}

/* --------------------------------------------------------------- ECC --- */

#ifdef HAVE_ECC
/* Number of bytes of the curve order, for IEEE P1363 signatures. */
static word32 ecc_order_size(const ecc_key* key)
{
    const char* o = key->dp->order;
    word32 digits;
    while (*o == '0')
        o++;
    digits = (word32)XSTRLEN(o);
    return (digits + 1) / 2;
}

static int ecc_load_public(const char* fmt, int curveId, const byte* in,
                           word32 inSz, ecc_key* key)
{
    word32 idx = 0;
    int ret;
    if (IS(fmt, "POINT"))
        return wc_ecc_import_x963_ex(in, inSz, key, curveId);
    if (IS(fmt, "PEM")) {
    #ifdef DRIVER_PEM_KEYS
        ret = wc_PubKeyPemToDer(in, (int)inSz, out2, (int)sizeof(out2));
        if (ret < 0)
            return ret;
        return wc_EccPublicKeyDecode(out2, &idx, key, (word32)ret);
    #else
        return NOT_COMPILED_IN;
    #endif
    }
    ret = wc_EccPublicKeyDecode(in, &idx, key, inSz);
    if (ret == 0 && idx != inSz)
        ret = ASN_PARSE_E;     /* trailing data after the SPKI */
    return ret;
}
#endif

/* CURVE <name>  -> OK if the named curve is compiled in */
static void op_curve(void)
{
#ifdef HAVE_ECC
    NEED(2);
    if (wc_ecc_get_curve_id_from_name(tok[1]) >= 0)
        printf("OK\n");
    else
        reply_unsupported();
#else
    reply_unsupported();
#endif
}

/* ECDH <DER|PEM|POINT> <curve> <private> <public>  -> shared
 * curve is a wolfSSL curve name (e.g. SECP256R1). The private key is a
 * big-endian integer, except for PEM where both keys are PEM. */
static void op_ecdh(void)
{
#if defined(HAVE_ECC) && defined(HAVE_ECC_DHE)
    ecc_key priv, pub;
    int ret, curveId;
    word32 sz = sizeof(out);
    NEED(5);
    curveId = wc_ecc_get_curve_id_from_name(tok[2]);
    if (curveId < 0) { reply_unsupported(); return; }
    wc_ecc_init(&priv);
    wc_ecc_init(&pub);
    if (IS(tok[1], "PEM")) {
    #ifdef DRIVER_PEM_KEYS
        static byte der[4096];
        word32 idx = 0;
        ret = wc_KeyPemToDer(arg[3], (int)argSz[3], der, sizeof(der), NULL);
        if (ret >= 0)
            ret = wc_EccPrivateKeyDecode(der, &idx, &priv, (word32)ret);
    #else
        ret = NOT_COMPILED_IN;
    #endif
    }
    else
        ret = wc_ecc_import_private_key_ex(arg[3], argSz[3], NULL, 0, &priv,
                                           curveId);
    if (ret == 0) ret = wc_ecc_set_rng(&priv, &rng);
    if (ret == 0) ret = ecc_load_public(tok[1], curveId, arg[4], argSz[4], &pub);
    if (ret == 0) ret = wc_ecc_shared_secret(&priv, &pub, out, &sz);
    wc_ecc_free(&priv);
    wc_ecc_free(&pub);
    if (ret == NOT_COMPILED_IN) { reply_unsupported(); return; }
    if (ret != 0) { reply_err(ret); return; }
    reply1(out, sz);
#else
    reply_unsupported();
#endif
}

/* ECDSA <DER|P1363> <hash> <publicKeyDer> <msg> <sig>  -> 01 | 00 */
static void op_ecdsa(void)
{
#if defined(HAVE_ECC) && defined(HAVE_ECC_VERIFY)
    ecc_key key;
    int ret, res = 0, dSz;
    byte d[WC_MAX_DIGEST_SIZE];
    const byte* sig = arg[5];
    word32 sigSz = argSz[5];
    NEED(6);
    dSz = digest(tok[2], arg[4], argSz[4], d);
    if (dSz < 0) { reply_unsupported(); return; }
    wc_ecc_init(&key);
    ret = ecc_load_public("DER", 0, arg[3], argSz[3], &key);
    if (ret == 0 && IS(tok[1], "P1363")) {
        word32 n = ecc_order_size(&key);
        word32 derSz = sizeof(out2);
        if (sigSz != 2 * n)
            ret = SIG_VERIFY_E;
        else
            ret = wc_ecc_rs_raw_to_sig(sig, n, sig + n, n, out2, &derSz);
        sig = out2;
        sigSz = derSz;
    }
    if (ret == 0)
        ret = wc_ecc_verify_hash(sig, sigSz, d, (word32)dSz, &res, &key);
    wc_ecc_free(&key);
    if (ret == NOT_COMPILED_IN) { reply_unsupported(); return; }
    reply_bool(ret == 0 && res == 1, ret);
#else
    reply_unsupported();
#endif
}

/* ------------------------------------------------------------- EdDSA --- */

/* EDDSA <ED25519|ED448> <pub> <msg> <sig>  -> 01 | 00 */
static void op_eddsa(void)
{
    int ret = NOT_COMPILED_IN, res = 0;
    NEED(5);
    if (IS(tok[1], "ED25519")) {
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_VERIFY)
        ed25519_key k;
        wc_ed25519_init(&k);
        ret = wc_ed25519_import_public(arg[2], argSz[2], &k);
        if (ret == 0)
            ret = wc_ed25519_verify_msg(arg[4], argSz[4], arg[3], argSz[3],
                                        &res, &k);
        wc_ed25519_free(&k);
#endif
    }
    else if (IS(tok[1], "ED448")) {
#if defined(HAVE_ED448) && defined(HAVE_ED448_VERIFY)
        ed448_key k;
        wc_ed448_init(&k);
        ret = wc_ed448_import_public(arg[2], argSz[2], &k);
        if (ret == 0)
            ret = wc_ed448_verify_msg(arg[4], argSz[4], arg[3], argSz[3],
                                      &res, &k, NULL, 0);
        wc_ed448_free(&k);
#endif
    }
    if (ret == NOT_COMPILED_IN) { reply_unsupported(); return; }
    reply_bool(ret == 0 && res == 1, ret);
}

/* --------------------------------------------------------------- XDH --- */

/* XDH <RAW|DER|PEM> <X25519|X448> <private> <public>  -> shared
 * RAW keys are the RFC 7748 byte strings; DER/PEM are PKCS#8 and SPKI. */
static void op_xdh(void)
{
    int ret = NOT_COMPILED_IN;
    word32 sz = sizeof(out), idx;
    const byte *priv, *pub;
    word32 privSz, pubSz;
    int raw, pem;
    NEED(5);
    raw = IS(tok[1], "RAW");
    pem = IS(tok[1], "PEM");
    priv = arg[3]; privSz = argSz[3];
    pub = arg[4]; pubSz = argSz[4];
    if (pem) {
    #ifdef DRIVER_PEM_KEYS
        static byte privDer[4096];
        int n = wc_KeyPemToDer(priv, (int)privSz, privDer, sizeof(privDer),
                               NULL);
        int m = (n < 0) ? n : wc_PubKeyPemToDer(pub, (int)pubSz, out2,
                                                (int)sizeof(out2));
        if (n < 0 || m < 0) { reply_err(n < 0 ? n : m); return; }
        priv = privDer; privSz = (word32)n;
        pub = out2; pubSz = (word32)m;
    #else
        reply_unsupported();
        return;
    #endif
    }

    if (IS(tok[2], "X25519")) {
#ifdef HAVE_CURVE25519
        curve25519_key a, b;
        wc_curve25519_init(&a);
        wc_curve25519_init(&b);
    #ifdef WOLFSSL_CURVE25519_BLINDING
        wc_curve25519_set_rng(&a, &rng);
    #endif
        if (raw) {
            ret = wc_curve25519_import_private_ex(priv, privSz, &a,
                                                  EC25519_LITTLE_ENDIAN);
            if (ret == 0)
                ret = wc_curve25519_import_public_ex(pub, pubSz, &b,
                                                     EC25519_LITTLE_ENDIAN);
        }
        else {
            idx = 0;
            ret = wc_Curve25519PrivateKeyDecode(priv, &idx, &a, privSz);
            idx = 0;
            if (ret == 0)
                ret = wc_Curve25519PublicKeyDecode(pub, &idx, &b, pubSz);
        }
        if (ret == 0)
            ret = wc_curve25519_shared_secret_ex(&a, &b, out, &sz,
                                                 EC25519_LITTLE_ENDIAN);
        wc_curve25519_free(&a);
        wc_curve25519_free(&b);
#endif
    }
    else if (IS(tok[2], "X448")) {
#ifdef HAVE_CURVE448
        curve448_key a, b;
        wc_curve448_init(&a);
        wc_curve448_init(&b);
        if (raw) {
            ret = wc_curve448_import_private_ex(priv, privSz, &a,
                                                EC448_LITTLE_ENDIAN);
            if (ret == 0)
                ret = wc_curve448_import_public_ex(pub, pubSz, &b,
                                                   EC448_LITTLE_ENDIAN);
        }
        else {
            idx = 0;
            ret = wc_Curve448PrivateKeyDecode(priv, &idx, &a, privSz);
            idx = 0;
            if (ret == 0)
                ret = wc_Curve448PublicKeyDecode(pub, &idx, &b, pubSz);
        }
        if (ret == 0)
            ret = wc_curve448_shared_secret_ex(&a, &b, out, &sz,
                                               EC448_LITTLE_ENDIAN);
        wc_curve448_free(&a);
        wc_curve448_free(&b);
#endif
    }
    if (ret == NOT_COMPILED_IN) { reply_unsupported(); return; }
    if (ret != 0) { reply_err(ret); return; }
    reply1(out, sz);
}

/* --------------------------------------------------------------- RSA --- */

#ifndef NO_RSA
static int rsa_load(RsaKey* key, int priv, byte* der, word32 derSz)
{
    word32 idx = 0;
    int ret = wc_InitRsaKey(key, NULL);
    if (ret != 0)
        return ret;
    if (priv) {
        /* Wycheproof gives PKCS#8; skip to the RSAPrivateKey inside. */
        int off = wc_GetPkcs8TraditionalOffset(der, &idx, derSz);
        if (off < 0)
            idx = 0;
        ret = wc_RsaPrivateKeyDecode(der, &idx, key, derSz);
    }
    else
        ret = wc_RsaPublicKeyDecode(der, &idx, key, derSz);
    if (ret == 0)
        ret = wc_RsaSetRNG(key, &rng);
    return ret;
}
#endif

#ifndef NO_RSA
/* DER DigestInfo of the message, as wolfSSL builds it for TLS. The
 * signature wrapper (wc_SignatureVerify) is not used because it refuses
 * empty messages, some hashes and large keys. */
static int rsa_digest_info(const char* hashName, const byte* msg,
                           word32 msgSz, byte* info, word32* infoSz)
{
    byte d[WC_MAX_DIGEST_SIZE];
    int dSz, oid;
    enum wc_HashType t = hash_type(hashName);
    if (t == WC_HASH_TYPE_SHAKE128 || t == WC_HASH_TYPE_SHAKE256)
        return NOT_COMPILED_IN;
    dSz = digest(hashName, msg, msgSz, d);
    if (dSz < 0)
        return dSz;
    oid = wc_HashGetOID(t);
    if (oid <= 0)
        return NOT_COMPILED_IN;
    *infoSz = wc_EncodeSignature(info, d, (word32)dSz, oid);
    return *infoSz == 0 ? BAD_FUNC_ARG : 0;
}
#endif

/* RSAPKCS1V <hash> <publicKeyDer> <msg> <sig>  -> 01 | 00 */
static void op_rsa_pkcs1_verify(void)
{
#ifndef NO_RSA
    RsaKey key;
    int ret;
    byte info[MAX_ENCODED_SIG_SZ];
    word32 infoSz = 0;
    byte* dec = NULL;
    NEED(5);
    ret = rsa_digest_info(tok[1], arg[3], argSz[3], info, &infoSz);
    if (ret == NOT_COMPILED_IN) { reply_unsupported(); return; }
    if (ret == 0)
        ret = rsa_load(&key, 0, arg[2], argSz[2]);
    if (ret == 0) {
        ret = wc_RsaSSL_VerifyInline(arg[4], argSz[4], &dec, &key);
        if (ret >= 0)
            ret = ((word32)ret == infoSz &&
                   XMEMCMP(dec, info, infoSz) == 0) ? 0 : SIG_VERIFY_E;
        wc_FreeRsaKey(&key);
    }
    reply_bool(ret == 0, ret);
#else
    reply_unsupported();
#endif
}

/* RSAPKCS1S <hash> <privateKeyPkcs8> <msg>  -> sig */
static void op_rsa_pkcs1_sign(void)
{
#ifndef NO_RSA
    RsaKey key;
    int ret;
    byte info[MAX_ENCODED_SIG_SZ];
    word32 infoSz = 0;
    NEED(4);
    ret = rsa_digest_info(tok[1], arg[3], argSz[3], info, &infoSz);
    if (ret == NOT_COMPILED_IN) { reply_unsupported(); return; }
    if (ret == 0)
        ret = rsa_load(&key, 1, arg[2], argSz[2]);
    if (ret == 0) {
        ret = wc_RsaSSL_Sign(info, infoSz, out, sizeof(out), &key, &rng);
        wc_FreeRsaKey(&key);
    }
    if (ret < 0) { reply_err(ret); return; }
    reply1(out, (word32)ret);
#else
    reply_unsupported();
#endif
}

/* RSAPSSV <hash> <mgfHash> <sLen> <publicKeyDer> <msg> <sig>  -> 01 | 00 */
static void op_rsa_pss_verify(void)
{
#if !defined(NO_RSA) && defined(WC_RSA_PSS)
    RsaKey key;
    int ret, dSz, mgf, sLen;
    byte d[WC_MAX_DIGEST_SIZE];
    enum wc_HashType t;
    NEED(7);
    t = hash_type(tok[1]);
    mgf = mgf_type(tok[2]);
    sLen = ARGN(3);
    if (t == WC_HASH_TYPE_SHAKE128 || t == WC_HASH_TYPE_SHAKE256 ||
            mgf == WC_MGF1NONE) {
        reply_unsupported();
        return;
    }
    dSz = digest(tok[1], arg[5], argSz[5], d);
    if (dSz < 0) { reply_unsupported(); return; }
    ret = rsa_load(&key, 0, arg[4], argSz[4]);
    if (ret == 0) {
        ret = wc_RsaPSS_Verify_ex(arg[6], argSz[6], out, sizeof(out), t, mgf,
                                  sLen, &key);
        if (ret >= 0)
            ret = wc_RsaPSS_CheckPadding_ex(d, (word32)dSz, out, (word32)ret,
                                            t, sLen,
                                            wc_RsaEncryptSize(&key) * 8);
    }
    wc_FreeRsaKey(&key);
    reply_bool(ret == 0, ret);
#else
    reply_unsupported();
#endif
}

/* RSAOAEPD <hash> <mgfHash> <privateKeyPkcs8> <label> <ct>  -> msg */
static void op_rsa_oaep_decrypt(void)
{
#if !defined(NO_RSA) && !defined(WC_NO_RSA_OAEP)
    RsaKey key;
    int ret, mgf;
    enum wc_HashType t;
    NEED(6);
    t = hash_type(tok[1]);
    mgf = mgf_type(tok[2]);
    if (t == WC_HASH_TYPE_NONE || mgf == WC_MGF1NONE ||
            wc_HashGetDigestSize(t) <= 0) {
        reply_unsupported();
        return;
    }
    ret = rsa_load(&key, 1, arg[3], argSz[3]);
    if (ret == 0)
        ret = wc_RsaPrivateDecrypt_ex(arg[5], argSz[5], out, sizeof(out), &key,
                                      WC_RSA_OAEP_PAD, t, mgf,
                                      argSz[4] ? arg[4] : NULL, argSz[4]);
    wc_FreeRsaKey(&key);
    if (ret < 0) { reply_err(ret); return; }
    reply1(out, (word32)ret);
#else
    reply_unsupported();
#endif
}

/* RSAPKCS1D <privateKeyPkcs8> <ct>  -> msg */
static void op_rsa_pkcs1_decrypt(void)
{
#ifndef NO_RSA
    RsaKey key;
    int ret;
    NEED(3);
    ret = rsa_load(&key, 1, arg[1], argSz[1]);
    if (ret == 0)
        ret = wc_RsaPrivateDecrypt(arg[2], argSz[2], out, sizeof(out), &key);
    wc_FreeRsaKey(&key);
    if (ret < 0) { reply_err(ret); return; }
    reply1(out, (word32)ret);
#else
    reply_unsupported();
#endif
}

/* --------------------------------------------------------------- DSA --- */

/* DSAV <DER|P1363> <hash> <publicKeyDer> <msg> <sig>  -> 01 | 00 */
static void op_dsa_verify(void)
{
#ifndef NO_DSA
    DsaKey key;
    int ret, res = 0, dSz;
    word32 idx = 0, qSz;
    byte d[WC_MAX_DIGEST_SIZE];
    byte rs[2 * 64];
    NEED(6);
    dSz = digest(tok[2], arg[4], argSz[4], d);
    if (dSz < 0) { reply_unsupported(); return; }
    ret = wc_InitDsaKey(&key);
    if (ret == 0)
        ret = wc_DsaPublicKeyDecode(arg[3], &idx, &key, argSz[3]);
    if (ret == 0 && idx != argSz[3])
        ret = ASN_PARSE_E;
    if (ret == 0) {
        qSz = (word32)mp_unsigned_bin_size(&key.q);
        if (qSz > 64)
            ret = BAD_FUNC_ARG;
        else if (IS(tok[1], "P1363")) {
            if (argSz[5] != 2 * qSz)
                ret = SIG_VERIFY_E;
            else
                XMEMCPY(rs, arg[5], 2 * qSz);
        }
        else {
    #ifdef HAVE_ECC
            /* DER SEQUENCE { r INTEGER, s INTEGER } is the same as ECDSA's. */
            byte r[72], s[72];
            word32 rSz = sizeof(r), sSz = sizeof(s);
            ret = wc_ecc_sig_to_rs(arg[5], argSz[5], r, &rSz, s, &sSz);
            if (ret == 0 && (rSz > qSz || sSz > qSz))
                ret = SIG_VERIFY_E;
            if (ret == 0) {
                XMEMSET(rs, 0, 2 * qSz);
                XMEMCPY(rs + qSz - rSz, r, rSz);
                XMEMCPY(rs + 2 * qSz - sSz, s, sSz);
            }
    #else
            ret = NOT_COMPILED_IN;
    #endif
        }
    }
    if (ret == 0)
        ret = wc_DsaVerify_ex(d, (word32)dSz, rs, &key, &res);
    wc_FreeDsaKey(&key);
    if (ret == NOT_COMPILED_IN) { reply_unsupported(); return; }
    reply_bool(ret == 0 && res == 1, ret);
#else
    reply_unsupported();
#endif
}

/* ------------------------------------------------------------- prime --- */

/* PRIME <n>  -> 01 | 00   (n is a non-negative big-endian integer) */
static void op_prime(void)
{
#if defined(WOLFSSL_PUBLIC_MP) && \
    (defined(WOLFSSL_KEY_GEN) || defined(HAVE_COMP_KEY) || !defined(NO_DH) || \
     !defined(NO_DSA) || !defined(NO_RSA))
    mp_int n;
    int ret, res = 0;
    NEED(2);
    ret = mp_init(&n);
    if (ret == 0)
        ret = mp_read_unsigned_bin(&n, arg[1], argSz[1]);
    if (ret == 0)
        ret = mp_prime_is_prime_ex(&n, 40, &res, &rng);
    mp_clear(&n);
    if (ret != 0) { reply_err(ret); return; }
    reply_bool(res == MP_YES, 0);
#else
    reply_unsupported();
#endif
}

/* ------------------------------------------------------------ ML-KEM --- */

#ifdef WOLFSSL_HAVE_MLKEM
static int mlkem_type(const char* n)
{
    if (IS(n, "ML-KEM-512"))  return WC_ML_KEM_512;
    if (IS(n, "ML-KEM-768"))  return WC_ML_KEM_768;
    if (IS(n, "ML-KEM-1024")) return WC_ML_KEM_1024;
    return -1;
}
#endif

/* MLKEMKG  <set> <seed d||z>      -> ek dk
 * MLKEMENC <set> <ek> <m>         -> c K
 * MLKEMDEC <set> <dk> <c>         -> K
 * MLKEMSDEC <set> <seed> <c>      -> K     (key from seed, then decaps) */
static void op_mlkem(void)
{
#ifdef WOLFSSL_HAVE_MLKEM
    MlKemKey k;
    int t, ret;
    word32 ekSz = 0, dkSz = 0, ctSz = 0;
    byte ss[WC_ML_KEM_SS_SZ];
    NEED(3);
    t = mlkem_type(tok[1]);
    if (t < 0) { reply_unsupported(); return; }
    ret = wc_MlKemKey_Init(&k, t, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_MlKemKey_PublicKeySize(&k, &ekSz);
    if (ret == 0) ret = wc_MlKemKey_PrivateKeySize(&k, &dkSz);
    if (ret == 0) ret = wc_MlKemKey_CipherTextSize(&k, &ctSz);
    if (ret == 0 && IS(tok[0], "MLKEMKG")) {
        ret = wc_MlKemKey_MakeKeyWithRandom(&k, arg[2], (int)argSz[2]);
        if (ret == 0) ret = wc_MlKemKey_EncodePublicKey(&k, out, ekSz);
        if (ret == 0) ret = wc_MlKemKey_EncodePrivateKey(&k, out2, dkSz);
        if (ret == 0) reply2(out, ekSz, out2, dkSz);
    }
    else if (ret == 0 && IS(tok[0], "MLKEMENC")) {
        NEED(4);
        ret = wc_MlKemKey_DecodePublicKey(&k, arg[2], argSz[2]);
        if (ret == 0)
            ret = wc_MlKemKey_EncapsulateWithRandom(&k, out, ss, arg[3],
                                                    (int)argSz[3]);
        if (ret == 0) reply2(out, ctSz, ss, sizeof(ss));
    }
    else if (ret == 0) {
        NEED(4);
        if (IS(tok[0], "MLKEMSDEC"))
            ret = wc_MlKemKey_MakeKeyWithRandom(&k, arg[2], (int)argSz[2]);
        else
            ret = wc_MlKemKey_DecodePrivateKey(&k, arg[2], argSz[2]);
        if (ret == 0)
            ret = wc_MlKemKey_Decapsulate(&k, ss, arg[3], argSz[3]);
        if (ret == 0) reply1(ss, sizeof(ss));
    }
    wc_MlKemKey_Free(&k);
    if (ret != 0) reply_err(ret);
#else
    reply_unsupported();
#endif
}

/* ------------------------------------------------------------ ML-DSA --- */

#ifdef WOLFSSL_HAVE_MLDSA
static int mldsa_level(const char* n)
{
    if (IS(n, "ML-DSA-44")) return WC_ML_DSA_44;
    if (IS(n, "ML-DSA-65")) return WC_ML_DSA_65;
    if (IS(n, "ML-DSA-87")) return WC_ML_DSA_87;
    return -1;
}
#endif

/* MLDSAV <set> <pk> <msg> <ctx> <sig>                   -> 01 | 00
 * MLDSAS <set> <SEED|SK> <key> <msg> <ctx> <rnd32>       -> sig
 * MLDSAMU <set> <SEED|SK> <key> <mu> <rnd32>             -> sig */
static void op_mldsa(void)
{
#ifdef WOLFSSL_HAVE_MLDSA
    wc_MlDsaKey k;
    int lv, ret, res = 0;
    word32 sz = sizeof(out);
    NEED(3);
    lv = mldsa_level(tok[1]);
    if (lv < 0) { reply_unsupported(); return; }
    ret = wc_MlDsaKey_Init(&k, NULL, INVALID_DEVID);
    if (ret == 0) ret = wc_MlDsaKey_SetParams(&k, (byte)lv);
    if (IS(tok[0], "MLDSAV")) {
        NEED(6);
        if (argSz[4] > 255)
            ret = BAD_FUNC_ARG;
        if (ret == 0) ret = wc_MlDsaKey_ImportPubRaw(&k, arg[2], argSz[2]);
        if (ret == 0)
            ret = wc_MlDsaKey_VerifyCtx(&k, arg[5], argSz[5], arg[4],
                                        (byte)argSz[4], arg[3], argSz[3],
                                        &res);
        wc_MlDsaKey_Free(&k);
        reply_bool(ret == 0 && res == 1, ret);
        return;
    }
    NEED(6);
    if (ret == 0) {
        if (IS(tok[2], "SEED"))
            ret = (argSz[3] == 32) ? wc_MlDsaKey_MakeKeyFromSeed(&k, arg[3])
                                   : BAD_FUNC_ARG;
        else
            ret = wc_MlDsaKey_ImportPrivRaw(&k, arg[3], argSz[3]);
    }
    if (IS(tok[0], "MLDSAS")) {
        NEED(7);
        if (ret == 0 && (argSz[5] > 255 || argSz[6] != 32))
            ret = BAD_FUNC_ARG;
        if (ret == 0)
            ret = wc_MlDsaKey_SignCtxWithSeed(&k, arg[5], (byte)argSz[5], out,
                                              &sz, arg[4], argSz[4], arg[6]);
    }
    else {
        if (ret == 0 && argSz[5] != 32)
            ret = BAD_FUNC_ARG;
        if (ret == 0)
            ret = wc_MlDsaKey_SignMuWithSeed(&k, out, &sz, arg[4], argSz[4],
                                             arg[5]);
    }
    wc_MlDsaKey_Free(&k);
    if (ret != 0) { reply_err(ret); return; }
    reply1(out, sz);
#else
    reply_unsupported();
#endif
}

/* -------------------------------------------------------------- HPKE --- */

/* HPKEOPEN <kem> <kdf> <aead> <skR> <pkR> <enc> <info> <aad> <ct||tag> -> pt
 * HPKESEQ  <kem> <kdf> <aead> <skR> <pkR> <enc> <info> <n>, then n lines
 *          "<seq> <aad> <ct||tag>"
 *          -> pt for each message, in order; the context is reused and
 *             seq must be strictly increasing. */
#define HPKE_SEQ_MAX      4096
#define HPKE_SEQ_LINE_MAX (1 << 17)
static char* hpkeSeqLine[HPKE_SEQ_MAX];
static int   hpkeSeqCount;

static void hpke_free_sequence(void)
{
    int i;
    for (i = 0; i < hpkeSeqCount; i++) {
        free(hpkeSeqLine[i]);
        hpkeSeqLine[i] = NULL;
    }
    hpkeSeqCount = 0;
}

/* HPKESEQ is followed by n message lines. Read them all first, so that no
 * exit path (unsupported suite, error, HPKE compiled out) leaves them to
 * be parsed as requests. Lines past HPKE_SEQ_MAX are read and dropped. */
static void hpke_read_sequence(void)
{
    static char buf[HPKE_SEQ_LINE_MAX];
    int n = (ntok > 8) ? ARGN(8) : 0, i;
    for (i = 0; i < n; i++) {
        if (fgets(buf, sizeof(buf), stdin) == NULL)
            break;
        if (hpkeSeqCount < HPKE_SEQ_MAX) {
            size_t len = strlen(buf) + 1;
            char* p = (char*)malloc(len);
            if (p == NULL)
                break;
            memcpy(p, buf, len);
            hpkeSeqLine[hpkeSeqCount++] = p;
        }
    }
}

static void hpke_run(void)
{
#if defined(HAVE_HPKE) && defined(HAVE_CURVE25519)
    Hpke hpke;
    curve25519_key skR;
    int ret, kem, kdf, aead;
    NEED(9);
    kem = ARGN(1); kdf = ARGN(2); aead = ARGN(3);
    if (kem != DHKEM_X25519_HKDF_SHA256) { reply_unsupported(); return; }
    ret = wc_HpkeInit(&hpke, kem, kdf, aead, NULL);
    if (ret == BAD_FUNC_ARG) { reply_unsupported(); return; }
    wc_curve25519_init(&skR);
    #ifdef WOLFSSL_CURVE25519_BLINDING
    wc_curve25519_set_rng(&skR, &rng);
    #endif
    /* The receiver key pair: wolfCrypt needs the public part too, and HPKE
     * private keys are not clamped, so it is passed in rather than derived. */
    if (ret == 0)
        ret = wc_curve25519_import_private_raw_ex(arg[4], argSz[4], arg[5],
                                                  argSz[5], &skR,
                                                  EC25519_LITTLE_ENDIAN);
    if (ret == 0 && IS(tok[0], "HPKEOPEN")) {
        NEED(10);
        if (argSz[9] < (word32)hpke.Nt)
            ret = BAD_FUNC_ARG;
        if (ret == 0)
            ret = wc_HpkeOpenBase(&hpke, &skR, arg[6], (word16)argSz[6],
                                  arg[7], argSz[7], arg[8], argSz[8], arg[9],
                                  argSz[9] - hpke.Nt, out);
        if (ret == 0)
            reply1(out, argSz[9] - hpke.Nt);
    }
    else if (ret == 0) {
        /* Sequence messages are passed on the following stdin lines, one
         * "<seq> <aad> <ct>" per line, because they do not fit in argv. */
        HpkeBaseContext ctx;
        int n, i;
        NEED(9);
        n = ARGN(8);
        ret = wc_HpkeInitOpenContext(&hpke, &ctx, &skR, arg[6],
                                     (word16)argSz[6], arg[7], argSz[7]);
        printf("OK");
        if (n > hpkeSeqCount)
            n = hpkeSeqCount;
        for (i = 0; i < n; i++) {
            static char seqTok[32], aadHex[1 << 12], ctHex[1 << 16];
            static byte aad[1 << 11], ct[1 << 15];
            word32 aadSz, ctSz;
            int r;
            if (sscanf(hpkeSeqLine[i], "%31s %4095s %65535s", seqTok, aadHex,
                       ctHex) != 3) {
                printf(" ERR:%d", BAD_FUNC_ARG);
                continue;
            }
            aadSz = unhex(aadHex, aad);
            ctSz = unhex(ctHex, ct);
            if (ret != 0) {
                printf(" ERR:%d", ret);
                continue;
            }
            /* The API has no way to open at a given sequence number: the
             * context uses its own counter. A message the vector presents
             * at another number than the context's is refused here. */
            if ((long)ctx.seq != atol(seqTok) || ctSz < (word32)hpke.Nt) {
                printf(" ERR:%d", BAD_FUNC_ARG);
                continue;
            }
            r = wc_HpkeContextOpenBase(&hpke, &ctx, aad, aadSz, ct,
                                       ctSz - hpke.Nt, out);
            if (r != 0)
                printf(" ERR:%d", r);
            else
                put_hex(out, ctSz - hpke.Nt);
        }
        printf("\n");
        ret = 0;
    }
    wc_curve25519_free(&skR);
    if (ret != 0) reply_err(ret);
#else
    reply_unsupported();
#endif
}

static void op_hpke(void)
{
    if (IS(tok[0], "HPKESEQ"))
        hpke_read_sequence();
    hpke_run();
    hpke_free_sequence();
}

/* -------------------------------------------------------------- main --- */

static const struct {
    const char* name;
    void (*fn)(void);
} ops[] = {
    { "AEAD",      op_aead },
    { "DAEAD",     op_daead },
    { "CBC",       op_cbc },
    { "XTS",       op_xts },
    { "KW",        op_keywrap },
    { "STREAM",    op_stream },
    { "MAC",       op_mac },
    { "GMAC",      op_gmac },
    { "HKDF",      op_hkdf },
    { "PBKDF2",    op_pbkdf2 },
    { "CURVE",     op_curve },
    { "ECDH",      op_ecdh },
    { "ECDSA",     op_ecdsa },
    { "EDDSA",     op_eddsa },
    { "XDH",       op_xdh },
    { "RSAPKCS1V", op_rsa_pkcs1_verify },
    { "RSAPKCS1S", op_rsa_pkcs1_sign },
    { "RSAPSSV",   op_rsa_pss_verify },
    { "RSAOAEPD",  op_rsa_oaep_decrypt },
    { "RSAPKCS1D", op_rsa_pkcs1_decrypt },
    { "DSAV",      op_dsa_verify },
    { "PRIME",     op_prime },
    { "MLKEMKG",   op_mlkem },
    { "MLKEMENC",  op_mlkem },
    { "MLKEMDEC",  op_mlkem },
    { "MLKEMSDEC", op_mlkem },
    { "MLDSAV",    op_mldsa },
    { "MLDSAS",    op_mldsa },
    { "MLDSAMU",   op_mldsa },
    { "HPKEOPEN",  op_hpke },
    { "HPKESEQ",   op_hpke },
    { NULL, NULL }
};

int main(void)
{
    char* p;
    int i;

    setvbuf(stdout, NULL, _IOLBF, 0);
    if (wolfCrypt_Init() != 0 || wc_InitRng(&rng) != 0) {
        fprintf(stderr, "wolfCrypt init failed\n");
        return 1;
    }
    while (fgets(line, sizeof(line), stdin) != NULL) {
        p = strtok(line, " \t\r\n");
        if (p == NULL)
            continue;
        ntok = 0;
        while (p != NULL && ntok < MAX_ARGS) {
            tok[ntok] = p;
            argSz[ntok] = unhex(p, arg[ntok]);
            ntok++;
            p = strtok(NULL, " \t\r\n");
        }
        tok[ntok] = NULL;
        for (i = 0; ops[i].name != NULL; i++) {
            if (IS(tok[0], ops[i].name)) {
                ops[i].fn();
                break;
            }
        }
        if (ops[i].name == NULL)
            reply_unsupported();
        fflush(stdout);
    }
    wc_FreeRng(&rng);
    wolfCrypt_Cleanup();
    return 0;
}
