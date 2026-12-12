/* evp.c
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

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if !defined(WOLFSSL_EVP_INCLUDED)
    #ifndef WOLFSSL_IGNORE_FILE_WARN
        #warning evp.c does not need to be compiled separately from ssl.c
    #endif
#elif defined(WOLFCRYPT_ONLY)
#else

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL) || \
    defined(HAVE_CURL)

#if !defined(HAVE_PKCS7) && \
      ((defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION) && \
       (HAVE_FIPS_VERSION == 2)) || defined(HAVE_SELFTEST))
    #include <wolfssl/wolfcrypt/aes.h>
#endif

#include <wolfssl/openssl/ecdsa.h>
#include <wolfssl/openssl/evp.h>
#include <wolfssl/openssl/kdf.h>
#include <wolfssl/wolfcrypt/wolfmath.h>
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

#include <wolfssl/wolfcrypt/wc_compat.h>

static const struct s_ent {
    const enum wc_HashType macType;
    const int nid;
    const char *name;
} md_tbl[] = {
#ifndef NO_MD4
    {WC_HASH_TYPE_MD4, WC_NID_md4, WC_SN_md4},
#endif /* NO_MD4 */

#ifndef NO_MD5
    {WC_HASH_TYPE_MD5, WC_NID_md5, WC_SN_md5},
#endif /* NO_MD5 */

#ifndef NO_SHA
    {WC_HASH_TYPE_SHA, WC_NID_sha1, WC_SN_sha1},
    {WC_HASH_TYPE_SHA, WC_NID_sha1, "SHA"}, /* Leave for backwards compatibility */
#endif /* NO_SHA */

#ifdef WOLFSSL_SHA224
    {WC_HASH_TYPE_SHA224, WC_NID_sha224, WC_SN_sha224},
#endif /* WOLFSSL_SHA224 */
#ifndef NO_SHA256
    {WC_HASH_TYPE_SHA256, WC_NID_sha256, WC_SN_sha256},
#endif

#ifdef WOLFSSL_SHA384
    {WC_HASH_TYPE_SHA384, WC_NID_sha384, WC_SN_sha384},
#endif /* WOLFSSL_SHA384 */

#ifdef WOLFSSL_SHA512
    {WC_HASH_TYPE_SHA512, WC_NID_sha512, WC_SN_sha512},
#endif /* WOLFSSL_SHA512 */

#if defined(WOLFSSL_SHA512) && !defined(WOLFSSL_NOSHA512_224)
    {WC_HASH_TYPE_SHA512_224, WC_NID_sha512_224, WC_SN_sha512_224},
#endif /* WOLFSSL_SHA512 && !WOLFSSL_NOSHA512_224 */

#if defined(WOLFSSL_SHA512) && !defined(WOLFSSL_NOSHA512_256)
    {WC_HASH_TYPE_SHA512_256, WC_NID_sha512_256, WC_SN_sha512_256},
#endif /* WOLFSSL_SHA512 && !WOLFSSL_NOSHA512_256 */

#ifndef WOLFSSL_NOSHA3_224
    {WC_HASH_TYPE_SHA3_224, WC_NID_sha3_224, WC_SN_sha3_224},
#endif
#ifndef WOLFSSL_NOSHA3_256
    {WC_HASH_TYPE_SHA3_256, WC_NID_sha3_256, WC_SN_sha3_256},
#endif
#ifndef WOLFSSL_NOSHA3_384
    {WC_HASH_TYPE_SHA3_384, WC_NID_sha3_384, WC_SN_sha3_384},
#endif
#ifndef WOLFSSL_NOSHA3_512
    {WC_HASH_TYPE_SHA3_512, WC_NID_sha3_512, WC_SN_sha3_512},
#endif
#ifdef WOLFSSL_SM3
    {WC_HASH_TYPE_SM3, WC_NID_sm3, WC_SN_sm3},
#endif /* WOLFSSL_SHA512 */
#ifdef HAVE_BLAKE2B
    {WC_HASH_TYPE_BLAKE2B, WC_NID_blake2b512, WC_SN_blake2b512},
#endif
#ifdef HAVE_BLAKE2S
    {WC_HASH_TYPE_BLAKE2S, WC_NID_blake2s256, WC_SN_blake2s256},
#endif
#ifdef WOLFSSL_SHAKE128
    {WC_HASH_TYPE_SHAKE128, WC_NID_shake128, WC_SN_shake128},
#endif
#ifdef WOLFSSL_SHAKE256
    {WC_HASH_TYPE_SHAKE256, WC_NID_shake256, WC_SN_shake256},
#endif
    {WC_HASH_TYPE_NONE, 0, NULL}
};
#endif /* OPENSSL_EXTRA || HAVE_CURL */

#if defined(OPENSSL_EXTRA)

#ifndef NO_AES
    #if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
    #ifdef WOLFSSL_AES_128
        static const char EVP_AES_128_CBC[] = "AES-128-CBC";
    #endif
    #ifdef WOLFSSL_AES_192
        static const char EVP_AES_192_CBC[] = "AES-192-CBC";
    #endif
    #ifdef WOLFSSL_AES_256
        static const char EVP_AES_256_CBC[] = "AES-256-CBC";
    #endif
    #endif /* HAVE_AES_CBC || WOLFSSL_AES_DIRECT */

    #ifdef WOLFSSL_AES_OFB
    #ifdef WOLFSSL_AES_128
        static const char EVP_AES_128_OFB[] = "AES-128-OFB";
    #endif
    #ifdef WOLFSSL_AES_192
        static const char EVP_AES_192_OFB[] = "AES-192-OFB";
    #endif
    #ifdef WOLFSSL_AES_256
        static const char EVP_AES_256_OFB[] = "AES-256-OFB";
    #endif
    #endif /* WOLFSSL_AES_OFB */

    #if defined(WOLFSSL_AES_XTS) && \
        (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
    #ifdef WOLFSSL_AES_128
        static const char EVP_AES_128_XTS[] = "AES-128-XTS";
    #endif
    #ifdef WOLFSSL_AES_256
        static const char EVP_AES_256_XTS[] = "AES-256-XTS";
    #endif
    #endif /* WOLFSSL_AES_XTS &&
              (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) */

    #if defined(WOLFSSL_EVP_AES_KEYWRAP)
    /* OpenSSL's short names for these ciphers. */
    #ifdef WOLFSSL_AES_128
        static const char EVP_AES_128_WRAP[] = "id-aes128-wrap";
    #endif
    #ifdef WOLFSSL_AES_192
        static const char EVP_AES_192_WRAP[] = "id-aes192-wrap";
    #endif
    #ifdef WOLFSSL_AES_256
        static const char EVP_AES_256_WRAP[] = "id-aes256-wrap";
    #endif
    #ifdef WOLFSSL_AES_KEYWRAP_PADDING
    #ifdef WOLFSSL_AES_128
        static const char EVP_AES_128_WRAP_PAD[] = "id-aes128-wrap-pad";
    #endif
    #ifdef WOLFSSL_AES_192
        static const char EVP_AES_192_WRAP_PAD[] = "id-aes192-wrap-pad";
    #endif
    #ifdef WOLFSSL_AES_256
        static const char EVP_AES_256_WRAP_PAD[] = "id-aes256-wrap-pad";
    #endif
    #endif /* WOLFSSL_AES_KEYWRAP_PADDING */
    #endif /* WOLFSSL_EVP_AES_KEYWRAP */

    #ifdef WOLFSSL_AES_CFB
    #ifndef WOLFSSL_NO_AES_CFB_1_8
    #ifdef WOLFSSL_AES_128
        static const char EVP_AES_128_CFB1[] = "AES-128-CFB1";
    #endif
    #ifdef WOLFSSL_AES_192
        static const char EVP_AES_192_CFB1[] = "AES-192-CFB1";
    #endif
    #ifdef WOLFSSL_AES_256
        static const char EVP_AES_256_CFB1[] = "AES-256-CFB1";
    #endif

    #ifdef WOLFSSL_AES_128
        static const char EVP_AES_128_CFB8[] = "AES-128-CFB8";
    #endif
    #ifdef WOLFSSL_AES_192
        static const char EVP_AES_192_CFB8[] = "AES-192-CFB8";
    #endif
    #ifdef WOLFSSL_AES_256
        static const char EVP_AES_256_CFB8[] = "AES-256-CFB8";
    #endif
    #endif /* !WOLFSSL_NO_AES_CFB_1_8 */

    #ifdef WOLFSSL_AES_128
        static const char EVP_AES_128_CFB128[] = "AES-128-CFB128";
    #endif
    #ifdef WOLFSSL_AES_192
        static const char EVP_AES_192_CFB128[] = "AES-192-CFB128";
    #endif
    #ifdef WOLFSSL_AES_256
        static const char EVP_AES_256_CFB128[] = "AES-256-CFB128";
    #endif
    #endif /* WOLFSSL_AES_CFB */

    #ifdef HAVE_AESGCM
        #ifdef WOLFSSL_AES_128
            static const char EVP_AES_128_GCM[] = "AES-128-GCM";
        #endif
        #ifdef WOLFSSL_AES_192
            static const char EVP_AES_192_GCM[] = "AES-192-GCM";
        #endif
        #ifdef WOLFSSL_AES_256
            static const char EVP_AES_256_GCM[] = "AES-256-GCM";
        #endif
    #endif /* HAVE_AESGCM */

    #ifdef HAVE_AESCCM
        #ifdef WOLFSSL_AES_128
            static const char EVP_AES_128_CCM[] = "AES-128-CCM";
        #endif
        #ifdef WOLFSSL_AES_192
            static const char EVP_AES_192_CCM[] = "AES-192-CCM";
        #endif
        #ifdef WOLFSSL_AES_256
            static const char EVP_AES_256_CCM[] = "AES-256-CCM";
        #endif
    #endif /* HAVE_AESCCM */

    #ifdef WOLFSSL_AES_COUNTER
    #ifdef WOLFSSL_AES_128
        static const char EVP_AES_128_CTR[] = "AES-128-CTR";
    #endif
    #ifdef WOLFSSL_AES_192
        static const char EVP_AES_192_CTR[] = "AES-192-CTR";
    #endif
    #ifdef WOLFSSL_AES_256
        static const char EVP_AES_256_CTR[] = "AES-256-CTR";
    #endif
    #endif

    #ifdef HAVE_AES_ECB
    #ifdef WOLFSSL_AES_128
        static const char EVP_AES_128_ECB[] = "AES-128-ECB";
    #endif
    #ifdef WOLFSSL_AES_192
        static const char EVP_AES_192_ECB[] = "AES-192-ECB";
    #endif
    #ifdef WOLFSSL_AES_256
        static const char EVP_AES_256_ECB[] = "AES-256-ECB";
    #endif
    #endif
#endif

#ifdef HAVE_ARIA
    #include <wolfssl/wolfcrypt/port/aria/aria-crypt.h>
    static const char EVP_ARIA_128_GCM[] = "ARIA-128-GCM";
    static const char EVP_ARIA_192_GCM[] = "ARIA-192-GCM";
    static const char EVP_ARIA_256_GCM[] = "ARIA-256-GCM";
#endif

#ifndef NO_DES3
    static const char EVP_DES_CBC[] = "DES-CBC";
    static const char EVP_DES_ECB[] = "DES-ECB";

    static const char EVP_DES_EDE3_CBC[] = "DES-EDE3-CBC";
    static const char EVP_DES_EDE3_ECB[] = "DES-EDE3-ECB";
#endif

#ifndef NO_RC4
    static const char EVP_ARC4[] = "ARC4";
#endif

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    static const char EVP_CHACHA20_POLY1305[] = "CHACHA20-POLY1305";
#endif

#ifdef HAVE_CHACHA
    static const char EVP_CHACHA20[] = "CHACHA20";
#endif

#ifdef WOLFSSL_SM4_ECB
    static const char EVP_SM4_ECB[] = "SM4-ECB";
#endif /* WOLFSSL_SM4_ECB */
#ifdef WOLFSSL_SM4_CBC
    static const char EVP_SM4_CBC[] = "SM4-CBC";
#endif /* WOLFSSL_SM4_CBC */
#ifdef WOLFSSL_SM4_CTR
    static const char EVP_SM4_CTR[] = "SM4-CTR";
#endif /* WOLFSSL_SM4_CTR */
#ifdef WOLFSSL_SM4_GCM
    static const char EVP_SM4_GCM[] = "SM4-GCM";
#endif /* WOLFSSL_SM4_GCM */
#ifdef WOLFSSL_SM4_CCM
    static const char EVP_SM4_CCM[] = "SM4-CCM";
#endif /* WOLFSSL_SM4_CCM */

static const char EVP_NULL[] = "NULL";

static const struct pkey_type_name_ent {
    int type;
    const char *name;
} pkey_type_names[] = {
    { WC_EVP_PKEY_RSA,     "RSA" },
    { WC_EVP_PKEY_EC,      "EC" },
    { WC_EVP_PKEY_DH,      "DH" },
    { WC_EVP_PKEY_DSA,     "DSA" }
};

static int pkey_type_by_name(const char *name) {
    unsigned int i;
    if (name == NULL)
        return WC_EVP_PKEY_NONE;
    for (i = 0; i < XELEM_CNT(pkey_type_names); ++i) {
        if (XSTRCMP(name, pkey_type_names[i].name) == 0)
            return pkey_type_names[i].type;
    }
    return WC_EVP_PKEY_NONE;
}

int wolfSSL_EVP_PKEY_is_a(const WOLFSSL_EVP_PKEY *pkey, const char *name) {
    int type;

    if (pkey == NULL)
        return WOLFSSL_FAILURE;

    type = pkey_type_by_name(name);
    if (type == WC_EVP_PKEY_NONE)
        return WOLFSSL_FAILURE;

    return (pkey->type == type) ? WOLFSSL_SUCCESS : WOLFSSL_FAILURE;
}

#define EVP_CIPHER_TYPE_MATCHES(x, y) (XSTRCMP(x,y) == 0)

#define WOLFSSL_EVP_PKEY_PRINT_LINE_WIDTH_MAX  80
#define WOLFSSL_EVP_PKEY_PRINT_DIGITS_PER_LINE 15
#define WOLFSSL_EVP_EXPONENT_PRINT_MAX         24

static unsigned int cipherType(const WOLFSSL_EVP_CIPHER *cipher);

static enum wc_HashType EvpMd2MacType(const WOLFSSL_EVP_MD *md);

/* Getter function for cipher key length
 *
 * c  WOLFSSL_EVP_CIPHER structure to get key length from
 *
 * NOTE: OpenSSL_add_all_ciphers() should be called first before using this
 *       function
 *
 * Returns size of key in bytes
 */
int wolfSSL_EVP_Cipher_key_length(const WOLFSSL_EVP_CIPHER* c)
{
    WOLFSSL_ENTER("wolfSSL_EVP_Cipher_key_length");

    if (c == NULL) {
        return 0;
    }

    switch (cipherType(c)) {
#if !defined(NO_AES)
  #if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
      case WC_AES_128_CBC_TYPE: return 16;
      case WC_AES_192_CBC_TYPE: return 24;
      case WC_AES_256_CBC_TYPE: return 32;
  #endif
  #if defined(WOLFSSL_AES_CFB)
      case WC_AES_128_CFB1_TYPE: return 16;
      case WC_AES_192_CFB1_TYPE: return 24;
      case WC_AES_256_CFB1_TYPE: return 32;
      case WC_AES_128_CFB8_TYPE: return 16;
      case WC_AES_192_CFB8_TYPE: return 24;
      case WC_AES_256_CFB8_TYPE: return 32;
      case WC_AES_128_CFB128_TYPE: return 16;
      case WC_AES_192_CFB128_TYPE: return 24;
      case WC_AES_256_CFB128_TYPE: return 32;
  #endif
  #if defined(WOLFSSL_AES_OFB)
      case WC_AES_128_OFB_TYPE: return 16;
      case WC_AES_192_OFB_TYPE: return 24;
      case WC_AES_256_OFB_TYPE: return 32;
  #endif
  #if defined(WOLFSSL_AES_XTS) && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
      /* Two keys for XTS. */
      case WC_AES_128_XTS_TYPE: return 16 * 2;
      case WC_AES_256_XTS_TYPE: return 32 * 2;
  #endif
  #if defined(WOLFSSL_EVP_AES_KEYWRAP)
      case WC_AES_128_WRAP_TYPE: return 16;
      case WC_AES_192_WRAP_TYPE: return 24;
      case WC_AES_256_WRAP_TYPE: return 32;
  #endif
  #if defined(WOLFSSL_EVP_AES_KEYWRAP) && \
      defined(WOLFSSL_AES_KEYWRAP_PADDING)
      case WC_AES_128_WRAP_PAD_TYPE: return 16;
      case WC_AES_192_WRAP_PAD_TYPE: return 24;
      case WC_AES_256_WRAP_PAD_TYPE: return 32;
  #endif
  #if defined(HAVE_AESGCM)
      case WC_AES_128_GCM_TYPE: return 16;
      case WC_AES_192_GCM_TYPE: return 24;
      case WC_AES_256_GCM_TYPE: return 32;
  #endif
  #if defined(HAVE_AESCCM)
      case WC_AES_128_CCM_TYPE: return 16;
      case WC_AES_192_CCM_TYPE: return 24;
      case WC_AES_256_CCM_TYPE: return 32;
  #endif
  #if defined(WOLFSSL_AES_COUNTER)
      case WC_AES_128_CTR_TYPE: return 16;
      case WC_AES_192_CTR_TYPE: return 24;
      case WC_AES_256_CTR_TYPE: return 32;
  #endif
  #if defined(HAVE_AES_ECB)
      case WC_AES_128_ECB_TYPE: return 16;
      case WC_AES_192_ECB_TYPE: return 24;
      case WC_AES_256_ECB_TYPE: return 32;
  #endif
#endif /* !NO_AES */
  #ifndef NO_DES3
      case WC_DES_CBC_TYPE:      return 8;
      case WC_DES_EDE3_CBC_TYPE: return 24;
      case WC_DES_ECB_TYPE:      return 8;
      case WC_DES_EDE3_ECB_TYPE: return 24;
  #endif
  #ifndef NO_RC4
      case WC_ARC4_TYPE:         return 16;
  #endif
  #if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
      case WC_CHACHA20_POLY1305_TYPE: return 32;
  #endif
  #ifdef HAVE_CHACHA
      case WC_CHACHA20_TYPE: return CHACHA_MAX_KEY_SZ;
  #endif
  #ifdef WOLFSSL_SM4_ECB
      case WC_SM4_ECB_TYPE:      return 16;
  #endif
  #ifdef WOLFSSL_SM4_CBC
      case WC_SM4_CBC_TYPE:      return 16;
  #endif
  #ifdef WOLFSSL_SM4_CTR
      case WC_SM4_CTR_TYPE:      return 16;
  #endif
  #ifdef WOLFSSL_SM4_GCM
      case WC_SM4_GCM_TYPE:      return 16;
  #endif
  #ifdef WOLFSSL_SM4_CCM
      case WC_SM4_CCM_TYPE:      return 16;
  #endif
      default:
          return 0;
      }
}


int  wolfSSL_EVP_EncryptInit(WOLFSSL_EVP_CIPHER_CTX* ctx,
                                        const WOLFSSL_EVP_CIPHER* type,
                                        const unsigned char* key,
                                        const unsigned char* iv)
{
    return wolfSSL_EVP_CipherInit(ctx, type, (byte*)key, (byte*)iv, 1);
}

int  wolfSSL_EVP_EncryptInit_ex(WOLFSSL_EVP_CIPHER_CTX* ctx,
                                        const WOLFSSL_EVP_CIPHER* type,
                                        WOLFSSL_ENGINE *impl,
                                        const unsigned char* key,
                                        const unsigned char* iv)
{
    (void) impl;
    return wolfSSL_EVP_CipherInit(ctx, type, (byte*)key, (byte*)iv, 1);
}

int  wolfSSL_EVP_DecryptInit(WOLFSSL_EVP_CIPHER_CTX* ctx,
                                        const WOLFSSL_EVP_CIPHER* type,
                                        const unsigned char* key,
                                        const unsigned char* iv)
{
    WOLFSSL_ENTER("wolfSSL_EVP_CipherInit");
    return wolfSSL_EVP_CipherInit(ctx, type, (byte*)key, (byte*)iv, 0);
}

int  wolfSSL_EVP_DecryptInit_ex(WOLFSSL_EVP_CIPHER_CTX* ctx,
                                        const WOLFSSL_EVP_CIPHER* type,
                                        WOLFSSL_ENGINE *impl,
                                        const unsigned char* key,
                                        const unsigned char* iv)
{
    (void) impl;
    WOLFSSL_ENTER("wolfSSL_EVP_DecryptInit");
    return wolfSSL_EVP_CipherInit(ctx, type, (byte*)key, (byte*)iv, 0);
}


WOLFSSL_EVP_CIPHER_CTX *wolfSSL_EVP_CIPHER_CTX_new(void)
{
    WOLFSSL_EVP_CIPHER_CTX *ctx = (WOLFSSL_EVP_CIPHER_CTX*)XMALLOC(sizeof(*ctx),
                                                 NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (ctx) {
        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_new");
        wolfSSL_EVP_CIPHER_CTX_init(ctx);
    }
    return ctx;
}

void wolfSSL_EVP_CIPHER_CTX_free(WOLFSSL_EVP_CIPHER_CTX *ctx)
{
    if (ctx) {
        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_free");
        wolfSSL_EVP_CIPHER_CTX_cleanup(ctx);
        XFREE(ctx, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    }
}

int wolfSSL_EVP_CIPHER_CTX_reset(WOLFSSL_EVP_CIPHER_CTX *ctx)
{
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);

    if (ctx != NULL) {
        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_reset");
        wolfSSL_EVP_CIPHER_CTX_cleanup(ctx);
        ret = WOLFSSL_SUCCESS;
    }

    return ret;
}

int wolfSSL_EVP_CIPHER_CTX_mode(const WOLFSSL_EVP_CIPHER_CTX *ctx)
{
  if (ctx == NULL) return 0;
#if defined(WOLFSSL_EVP_AES_KEYWRAP)
  /* WOLFSSL_EVP_CIPH_MODE covers only the low three bits, so the wrap mode
   * does not survive the mask; report it from the cipher type. */
  switch (ctx->cipherType) {
      case WC_AES_128_WRAP_TYPE:
      case WC_AES_192_WRAP_TYPE:
      case WC_AES_256_WRAP_TYPE:
  #ifdef WOLFSSL_AES_KEYWRAP_PADDING
      case WC_AES_128_WRAP_PAD_TYPE:
      case WC_AES_192_WRAP_PAD_TYPE:
      case WC_AES_256_WRAP_PAD_TYPE:
  #endif
          return WOLFSSL_EVP_CIPH_WRAP_MODE;
      default:
          break;
  }
#endif
  return (int)(ctx->flags & WOLFSSL_EVP_CIPH_MODE);
}

unsigned long wolfSSL_EVP_CIPHER_CTX_flags(const WOLFSSL_EVP_CIPHER_CTX *ctx)
{
    if (ctx == NULL) return 0;
    return ctx->flags;
}

/* Returns 1 when ctx is set up to encrypt, 0 when it decrypts. */
int wolfSSL_EVP_CIPHER_CTX_is_encrypting(const WOLFSSL_EVP_CIPHER_CTX *ctx)
{
    if (ctx == NULL)
        return 0;
    return ctx->enc ? 1 : 0;
}

int  wolfSSL_EVP_EncryptFinal(WOLFSSL_EVP_CIPHER_CTX *ctx,
                                   unsigned char *out, int *outl)
{
    if (ctx && ctx->enc) {
        WOLFSSL_ENTER("wolfSSL_EVP_EncryptFinal");
        return wolfSSL_EVP_CipherFinal(ctx, out, outl);
    }
    else
        return WOLFSSL_FAILURE;
}


int  wolfSSL_EVP_CipherInit_ex(WOLFSSL_EVP_CIPHER_CTX* ctx,
                                    const WOLFSSL_EVP_CIPHER* type,
                                    WOLFSSL_ENGINE *impl,
                                    const unsigned char* key,
                                    const unsigned char* iv,
                                    int enc)
{
    (void)impl;
    return wolfSSL_EVP_CipherInit(ctx, type, key, iv, enc);
}

int  wolfSSL_EVP_EncryptFinal_ex(WOLFSSL_EVP_CIPHER_CTX *ctx,
                                   unsigned char *out, int *outl)
{
    if (ctx && ctx->enc) {
        WOLFSSL_ENTER("wolfSSL_EVP_EncryptFinal_ex");
        return wolfSSL_EVP_CipherFinal(ctx, out, outl);
    }
    else
        return WOLFSSL_FAILURE;
}

int  wolfSSL_EVP_DecryptFinal(WOLFSSL_EVP_CIPHER_CTX *ctx,
                                   unsigned char *out, int *outl)
{
    if (ctx && !ctx->enc) {
        WOLFSSL_ENTER("wolfSSL_EVP_DecryptFinal");
        return wolfSSL_EVP_CipherFinal(ctx, out, outl);
    }
    else {
        return WOLFSSL_FAILURE;
    }
}

int  wolfSSL_EVP_DecryptFinal_ex(WOLFSSL_EVP_CIPHER_CTX *ctx,
                                   unsigned char *out, int *outl)
{
    if (ctx && !ctx->enc) {
        WOLFSSL_ENTER("wolfSSL_EVP_DecryptFinal_ex");
        return wolfSSL_EVP_CipherFinal(ctx, out, outl);
    }
    else {
        return WOLFSSL_FAILURE;
    }
}

#ifdef DEBUG_WOLFSSL_EVP
#define PRINT_BUF(b, sz) { int _i; for(_i=0; _i<(sz); _i++) { \
  printf("%02x(%c),", (b)[_i], (b)[_i]); if ((_i+1)%8==0)printf("\n");}}
#else
#define PRINT_BUF(b, sz) WC_DO_NOTHING
#endif

static int fillBuff(WOLFSSL_EVP_CIPHER_CTX *ctx, const unsigned char *in, int sz)
{
    if (sz > 0) {
        int fill;

        if (sz > ctx->block_size - ctx->bufUsed) {
            fill = ctx->block_size - ctx->bufUsed;
        } else {
            fill = sz;
        }
        XMEMCPY(&(ctx->buf[ctx->bufUsed]), in, (size_t)fill);
        ctx->bufUsed += fill;
        return fill;
    } else return 0;
}

static int evpCipherBlock(WOLFSSL_EVP_CIPHER_CTX *ctx,
                                   unsigned char *out,
                                   const unsigned char *in, int inLen)
{
    int ret = 0;
    word32 inl = (word32)inLen;

    switch (ctx->cipherType) {
#if !defined(NO_AES)
    #if defined(HAVE_AES_CBC)
        case WC_AES_128_CBC_TYPE:
        case WC_AES_192_CBC_TYPE:
        case WC_AES_256_CBC_TYPE:
            if (ctx->enc)
                ret = wc_AesCbcEncrypt(&ctx->cipher.aes, out, in, inl);
            else
                ret = wc_AesCbcDecrypt(&ctx->cipher.aes, out, in, inl);
            break;
    #endif
    #if defined(WOLFSSL_AES_COUNTER)
        case WC_AES_128_CTR_TYPE:
        case WC_AES_192_CTR_TYPE:
        case WC_AES_256_CTR_TYPE:
            ret = wc_AesCtrEncrypt(&ctx->cipher.aes, out, in, inl);
            break;
    #endif
    #if defined(HAVE_AES_ECB)
        case WC_AES_128_ECB_TYPE:
        case WC_AES_192_ECB_TYPE:
        case WC_AES_256_ECB_TYPE:
            if (ctx->enc)
                ret = wc_AesEcbEncrypt(&ctx->cipher.aes, out, in, inl);
            else
                ret = wc_AesEcbDecrypt(&ctx->cipher.aes, out, in, inl);
            break;
    #endif
    #if defined(WOLFSSL_AES_OFB)
        case WC_AES_128_OFB_TYPE:
        case WC_AES_192_OFB_TYPE:
        case WC_AES_256_OFB_TYPE:
            if (ctx->enc)
                ret = wc_AesOfbEncrypt(&ctx->cipher.aes, out, in, inl);
            else
                ret = wc_AesOfbDecrypt(&ctx->cipher.aes, out, in, inl);
            break;
    #endif
    #if defined(WOLFSSL_AES_CFB)
    #if !defined(WOLFSSL_NO_AES_CFB_1_8)
        case WC_AES_128_CFB1_TYPE:
        case WC_AES_192_CFB1_TYPE:
        case WC_AES_256_CFB1_TYPE:
            if (inl > WOLFSSL_MAX_32BIT / WOLFSSL_BIT_SIZE)
                return WOLFSSL_FAILURE;
            if (ctx->enc)
                ret = wc_AesCfb1Encrypt(&ctx->cipher.aes, out, in,
                        inl * WOLFSSL_BIT_SIZE);
            else
                ret = wc_AesCfb1Decrypt(&ctx->cipher.aes, out, in,
                        inl * WOLFSSL_BIT_SIZE);
            break;

        case WC_AES_128_CFB8_TYPE:
        case WC_AES_192_CFB8_TYPE:
        case WC_AES_256_CFB8_TYPE:
            if (ctx->enc)
                ret = wc_AesCfb8Encrypt(&ctx->cipher.aes, out, in, inl);
            else
                ret = wc_AesCfb8Decrypt(&ctx->cipher.aes, out, in, inl);
            break;
    #endif /* !WOLFSSL_NO_AES_CFB_1_8 */

        case WC_AES_128_CFB128_TYPE:
        case WC_AES_192_CFB128_TYPE:
        case WC_AES_256_CFB128_TYPE:
            if (ctx->enc)
                ret = wc_AesCfbEncrypt(&ctx->cipher.aes, out, in, inl);
            else
                ret = wc_AesCfbDecrypt(&ctx->cipher.aes, out, in, inl);
            break;
    #endif
#if defined(WOLFSSL_AES_XTS) && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
    case WC_AES_128_XTS_TYPE:
    case WC_AES_256_XTS_TYPE:
        if (ctx->enc)
            ret = wc_AesXtsEncrypt(&ctx->cipher.xts, out, in, inl,
                    ctx->iv, (word32)ctx->ivSz);
        else
            ret = wc_AesXtsDecrypt(&ctx->cipher.xts, out, in, inl,
                    ctx->iv, (word32)ctx->ivSz);
        break;
#endif
#endif /* !NO_AES */
    #ifndef NO_DES3
        case WC_DES_CBC_TYPE:
            if (ctx->enc)
                ret = wc_Des_CbcEncrypt(&ctx->cipher.des, out, in, inl);
            else
                ret = wc_Des_CbcDecrypt(&ctx->cipher.des, out, in, inl);
            break;
        case WC_DES_EDE3_CBC_TYPE:
            if (ctx->enc)
                ret = wc_Des3_CbcEncrypt(&ctx->cipher.des3, out, in, inl);
            else
                ret = wc_Des3_CbcDecrypt(&ctx->cipher.des3, out, in, inl);
            break;
        #if defined(WOLFSSL_DES_ECB)
        case WC_DES_ECB_TYPE:
            if (ctx->enc)
                ret = wc_Des_EcbEncrypt(&ctx->cipher.des, out, in, inl);
            else
                ret = wc_Des_EcbDecrypt(&ctx->cipher.des, out, in, inl);
            break;
        case WC_DES_EDE3_ECB_TYPE:
            if (ctx->enc)
                ret = wc_Des3_EcbEncrypt(&ctx->cipher.des3, out, in, inl);
            else
                ret = wc_Des3_EcbDecrypt(&ctx->cipher.des3, out, in, inl);
            break;
        #endif
    #endif
    #ifndef NO_RC4
        case WC_ARC4_TYPE:
            wc_Arc4Process(&ctx->cipher.arc4, out, in, inl);
            break;
    #endif
#if defined(WOLFSSL_SM4_ECB)
        case WC_SM4_ECB_TYPE:
            if (ctx->enc)
                wc_Sm4EcbEncrypt(&ctx->cipher.sm4, out, in, inl);
            else
                wc_Sm4EcbDecrypt(&ctx->cipher.sm4, out, in, inl);
            break;
#endif
#if defined(WOLFSSL_SM4_CBC)
        case WC_SM4_CBC_TYPE:
            if (ctx->enc)
                wc_Sm4CbcEncrypt(&ctx->cipher.sm4, out, in, inl);
            else
                wc_Sm4CbcDecrypt(&ctx->cipher.sm4, out, in, inl);
            break;
#endif
#if defined(WOLFSSL_SM4_CTR)
        case WC_SM4_CTR_TYPE:
            wc_Sm4CtrEncrypt(&ctx->cipher.sm4, out, in, inl);
            break;
#endif

        default:
            ret = WOLFSSL_FAILURE;
    }

    (void)in;
    (void)inl;
    (void)out;

    return (ret == 0) ? WOLFSSL_SUCCESS : WOLFSSL_FAILURE;
}

#if defined(HAVE_AESGCM) || defined(WOLFSSL_SM4_GCM)
#if defined(WOLFSSL_SM4_GCM) || !defined(WOLFSSL_AESGCM_STREAM)
static int wolfSSL_EVP_CipherUpdate_GCM_AAD(WOLFSSL_EVP_CIPHER_CTX *ctx,
        const unsigned char *in, int inl) {
    if (in && inl > 0) {
        byte* tmp;
        if (inl > INT_MAX - ctx->authInSz) {
            WOLFSSL_MSG("AuthIn overflow");
            return BAD_FUNC_ARG;
        }
    #ifdef WOLFSSL_NO_REALLOC
        tmp = (byte*)XMALLOC((size_t)(ctx->authInSz + inl), NULL,
                DYNAMIC_TYPE_OPENSSL);
        if (tmp != NULL) {
            XMEMCPY(tmp, ctx->authIn, (size_t)ctx->authInSz);
            XFREE(ctx->authIn, NULL, DYNAMIC_TYPE_OPENSSL);
            ctx->authIn = NULL;
        }
    #else
        tmp = (byte*)XREALLOC(ctx->authIn,
                (size_t)(ctx->authInSz + inl), NULL, DYNAMIC_TYPE_OPENSSL);
    #endif
        if (tmp) {
            ctx->authIn = tmp;
            XMEMCPY(ctx->authIn + ctx->authInSz, in, (size_t)inl);
            ctx->authInSz += inl;
        }
        else {
            WOLFSSL_MSG("realloc error");
            return MEMORY_E;
        }
    }
    return 0;
}
#endif /* WOLFSSL_AESGCM_STREAM */

static int wolfSSL_EVP_CipherUpdate_GCM(WOLFSSL_EVP_CIPHER_CTX *ctx,
                                   unsigned char *out, int *outl,
                                   const unsigned char *in, int inLen)
{
    word32 inl = (word32)inLen;

#if defined(WOLFSSL_SM4_GCM) || !defined(WOLFSSL_AESGCM_STREAM)
#if defined(WOLFSSL_SM4_GCM) && defined(WOLFSSL_AESGCM_STREAM)
    if (ctx->cipherType == WC_SM4_GCM_TYPE)
#endif
    {
        int ret = 0;

        *outl = inl;
        if (out) {
            /* Buffer input for one-shot API */
            if (inl > 0) {
                byte* tmp;
                if ((int)inl > INT_MAX - ctx->authBufferLen) {
                    return MEMORY_E;
                }
            #ifdef WOLFSSL_NO_REALLOC
                tmp = (byte*)XMALLOC((size_t)(ctx->authBufferLen + inl), NULL,
                        DYNAMIC_TYPE_OPENSSL);
                if (tmp != NULL) {
                    XMEMCPY(tmp, ctx->authBuffer, (size_t)ctx->authBufferLen);
                    XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
                    ctx->authBuffer = NULL;
                }
            #else
                tmp = (byte*)XREALLOC(ctx->authBuffer,
                        (size_t)(ctx->authBufferLen + inl), NULL,
                        DYNAMIC_TYPE_OPENSSL);
            #endif
                if (tmp) {
                    XMEMCPY(tmp + ctx->authBufferLen, in, (size_t)inl);
                    ctx->authBufferLen += inl;
                    ctx->authBuffer = tmp;
                    *outl = 0;
                }
                else {
                    ret = MEMORY_E;
                }
            }
        }
        else {
            ret = wolfSSL_EVP_CipherUpdate_GCM_AAD(ctx, in, inl);
        }

        if (ret != 0) {
            *outl = 0;
            return WOLFSSL_FAILURE;
        }

        return WOLFSSL_SUCCESS;
    }
#endif
#if defined(WOLFSSL_SM4_GCM) && defined(WOLFSSL_AESGCM_STREAM)
    else
#endif
#if defined(WOLFSSL_AESGCM_STREAM)
    {
        int ret;

        /* When out is NULL then this is AAD. */
        if (out == NULL) {
            if (ctx->enc) {
                ret = wc_AesGcmEncryptUpdate(&ctx->cipher.aes, NULL, NULL, 0,
                    in, inl);
            }
            else {
                ret = wc_AesGcmDecryptUpdate(&ctx->cipher.aes, NULL, NULL, 0,
                    in, inl);
            }
        }
        /* When out is not NULL then this is plaintext/cipher text. */
        else {
            if (ctx->enc) {
                ret = wc_AesGcmEncryptUpdate(&ctx->cipher.aes, out, in, inl,
                    NULL, 0);
            }
            else {
                ret = wc_AesGcmDecryptUpdate(&ctx->cipher.aes, out, in, inl,
                    NULL, 0);
            }
        }
        *outl = (int)inl;
        if (ret == 0) {
            ret = WOLFSSL_SUCCESS;
        }
        else {
            ret = WOLFSSL_FAILURE;
        }
        return ret;
    }
#endif /* WOLFSSL_AESGCM_STREAM */
}
#endif /* HAVE_AESGCM || WOLFSSL_SM4_GCM */

#if defined(HAVE_AESCCM) || defined(WOLFSSL_SM4_CCM)
static int wolfSSL_EVP_CipherUpdate_CCM_AAD(WOLFSSL_EVP_CIPHER_CTX *ctx,
        const unsigned char *in, int inl) {
    if (in && inl > 0) {
        byte* tmp;
        if (inl > INT_MAX - ctx->authInSz) {
            WOLFSSL_MSG("AuthIn overflow");
            return BAD_FUNC_ARG;
        }
    #ifdef WOLFSSL_NO_REALLOC
        tmp = (byte*)XMALLOC((size_t)(ctx->authInSz + inl), NULL,
                DYNAMIC_TYPE_OPENSSL);
        if (tmp != NULL) {
            XMEMCPY(tmp, ctx->authIn, (size_t)ctx->authInSz);
            XFREE(ctx->authIn, NULL, DYNAMIC_TYPE_OPENSSL);
            ctx->authIn = NULL;
        }
    #else
        tmp = (byte*)XREALLOC(ctx->authIn,
                (size_t)(ctx->authInSz + inl), NULL, DYNAMIC_TYPE_OPENSSL);
    #endif
        if (tmp) {
            ctx->authIn = tmp;
            XMEMCPY(ctx->authIn + ctx->authInSz, in, (size_t)inl);
            ctx->authInSz += inl;
        }
        else {
            WOLFSSL_MSG("realloc error");
            return MEMORY_E;
        }
    }
    return 0;
}

static int wolfSSL_EVP_CipherUpdate_CCM(WOLFSSL_EVP_CIPHER_CTX *ctx,
                                   unsigned char *out, int *outl,
                                   const unsigned char *in, int inl)
{
    int ret = 0;

    *outl = inl;
    if (out) {
        /* Buffer input for one-shot API */
        if (inl > 0) {
            byte* tmp;
            if (inl > INT_MAX - ctx->authBufferLen) {
                return MEMORY_E;
            }
        #ifdef WOLFSSL_NO_REALLOC
            tmp = (byte*)XMALLOC((size_t)(ctx->authBufferLen + inl), NULL,
                    DYNAMIC_TYPE_OPENSSL);
            if (tmp != NULL) {
                XMEMCPY(tmp, ctx->authBuffer, (size_t)ctx->authBufferLen);
                XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
                ctx->authBuffer = NULL;
            }
        #else
            tmp = (byte*)XREALLOC(ctx->authBuffer,
                    (size_t)(ctx->authBufferLen + inl), NULL,
                    DYNAMIC_TYPE_OPENSSL);
        #endif
            if (tmp) {
                XMEMCPY(tmp + ctx->authBufferLen, in, (size_t)inl);
                ctx->authBufferLen += inl;
                ctx->authBuffer = tmp;
                *outl = 0;
            }
            else {
                ret = MEMORY_E;
            }
        }
    }
    else {
        ret = wolfSSL_EVP_CipherUpdate_CCM_AAD(ctx, in, inl);
    }

    if (ret != 0) {
        *outl = 0;
        return WOLFSSL_FAILURE;
    }

    return WOLFSSL_SUCCESS;
}
#endif /* HAVE_AESCCM || WOLFSSL_SM4_CCM */

#if defined(HAVE_ARIA)
static int wolfSSL_EVP_CipherUpdate_AriaGCM_AAD(WOLFSSL_EVP_CIPHER_CTX *ctx,
        const unsigned char *in, int inl)
{
    if (in && inl > 0) {
        byte* tmp;
        if (inl > INT_MAX - ctx->authInSz) {
            WOLFSSL_MSG("AuthIn overflow");
            return BAD_FUNC_ARG;
        }
    #ifdef WOLFSSL_NO_REALLOC
        tmp = (byte*)XMALLOC((size_t)(ctx->authInSz + inl), NULL,
                DYNAMIC_TYPE_OPENSSL);
        if (tmp != NULL) {
            XMEMCPY(tmp, ctx->authIn, (size_t)ctx->authInSz);
            XFREE(ctx->authIn, NULL, DYNAMIC_TYPE_OPENSSL);
            ctx->authIn = NULL;
        }
    #else
        tmp = (byte*)XREALLOC(ctx->authIn,
                (size_t)(ctx->authInSz + inl), NULL, DYNAMIC_TYPE_OPENSSL);
    #endif
        if (tmp) {
            ctx->authIn = tmp;
            XMEMCPY(ctx->authIn + ctx->authInSz, in, (size_t)inl);
            ctx->authInSz += inl;
        }
        else {
            WOLFSSL_MSG("realloc error");
            return MEMORY_E;
        }
    }
    return 0;
}

static int wolfSSL_EVP_CipherUpdate_AriaGCM(WOLFSSL_EVP_CIPHER_CTX *ctx,
                                   unsigned char *out, int *outl,
                                   const unsigned char *in, int inl)
{
    int ret = 0;

    *outl = inl;
    if (out) {
        /* Buffer input for one-shot API */
        if (inl > 0) {
            byte* tmp;
            int size = ctx->authBufferLen + inl;
            if (ctx->enc == 0) { /* Append extra space for the tag */
                size = WC_ARIA_GCM_GET_CIPHERTEXT_SIZE(size);
            }
        #ifdef WOLFSSL_NO_REALLOC
            tmp = (byte*)XMALLOC((size_t)size, NULL,
                DYNAMIC_TYPE_OPENSSL);
            if (tmp != NULL) {
                XMEMCPY(tmp, ctx->authBuffer, (size_t)ctx->authBufferLen);
                XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
                ctx->authBuffer = NULL;
            }
        #else
            tmp = (byte*)XREALLOC(ctx->authBuffer, (size_t)size, NULL,
                DYNAMIC_TYPE_OPENSSL);
        #endif
            if (tmp) {
                XMEMCPY(tmp + ctx->authBufferLen, in, (size_t)inl);
                ctx->authBufferLen += inl;
                ctx->authBuffer = tmp;
                *outl = 0;
            }
            else {
                ret = MEMORY_E;
            }
        }
    }
    else {
        ret = wolfSSL_EVP_CipherUpdate_AriaGCM_AAD(ctx, in, inl);
    }

    if (ret != 0) {
        *outl = 0;
        return WOLFSSL_FAILURE;
    }

    return WOLFSSL_SUCCESS;
}
#endif /* HAVE_ARIA */


/* returns WOLFSSL_SUCCESS on success and WOLFSSL_FAILURE on failure */
#if defined(WOLFSSL_EVP_AES_KEYWRAP)
/* Wrap or unwrap a key with AES-KW (RFC 3394).
 *
 * One shot: the whole key must be present at once, so CipherFinal emits
 * nothing and a second call carrying data is refused - wrapping the pieces
 * separately would not unwrap.
 *
 * Returns WOLFSSL_SUCCESS on success, WOLFSSL_FAILURE otherwise.
 */
static int wolfSSL_EVP_Cipher_Wrap(WOLFSSL_EVP_CIPHER_CTX *ctx,
    unsigned char *out, int *outl, const unsigned char *in, int inl)
{
    int ret;
    const byte* iv = NULL;
    int pad = 0;

    *outl = 0;

    if (ctx->bufUsed != 0) {
        WOLFSSL_MSG("AES key wrap takes all of its input at once");
        return WOLFSSL_FAILURE;
    }

#ifdef WOLFSSL_AES_KEYWRAP_PADDING
    switch (ctx->cipherType) {
        case WC_AES_128_WRAP_PAD_TYPE:
        case WC_AES_192_WRAP_PAD_TYPE:
        case WC_AES_256_WRAP_PAD_TYPE:
            pad = 1;
            break;
        default:
            break;
    }
#endif

    if (in == NULL || inl <= 0) {
        WOLFSSL_MSG("Bad argument");
        return WOLFSSL_FAILURE;
    }

    /* Unwrapping needs the integrity check value plus one semiblock, RFC 3394
     * two.  Rejected here too, so a size query cannot answer negative. */
    if (!ctx->enc) {
        int minIn = pad ? (2 * KEYWRAP_BLOCK_SIZE) : (3 * KEYWRAP_BLOCK_SIZE);

        if ((inl < minIn) || ((inl % KEYWRAP_BLOCK_SIZE) != 0)) {
            WOLFSSL_MSG("AES key wrap input too short");
            return WOLFSSL_FAILURE;
        }
    }

    /* Report the size needed, as OpenSSL does for a NULL output.  RFC 5649
     * rounds up to a semiblock, and unwrapping only knows the true length
     * once the header is checked, so this is the largest it can be. */
    if (out == NULL) {
        if (ctx->enc) {
            *outl = pad ?
                (((inl + KEYWRAP_BLOCK_SIZE - 1) / KEYWRAP_BLOCK_SIZE) *
                    KEYWRAP_BLOCK_SIZE) + KEYWRAP_BLOCK_SIZE :
                (inl + KEYWRAP_BLOCK_SIZE);
        }
        else {
            *outl = inl - KEYWRAP_BLOCK_SIZE;
        }
        return WOLFSSL_SUCCESS;
    }

    /* Recorded at init rather than guessed from the value, since all-zero is
     * a legitimate ICV and has to stay distinct from the RFC default. */
    if (ctx->kwIvSupplied) {
        iv = ctx->iv;
    }

#ifdef WOLFSSL_AES_KEYWRAP_PADDING
    if (pad) {
        word32 outSz = ctx->enc ?
            (word32)((((inl + KEYWRAP_BLOCK_SIZE - 1) / KEYWRAP_BLOCK_SIZE) *
                KEYWRAP_BLOCK_SIZE) + KEYWRAP_BLOCK_SIZE) :
            (word32)(inl - KEYWRAP_BLOCK_SIZE);

        if (ctx->enc) {
            ret = wc_AesKeyWrap_Pad_ex(&ctx->cipher.aes, in, (word32)inl, out,
                outSz, iv);
        }
        else {
            ret = wc_AesKeyUnWrap_Pad_ex(&ctx->cipher.aes, in, (word32)inl,
                out, outSz, iv);
        }
    }
    else
#endif
    if (ctx->enc) {
        ret = wc_AesKeyWrap_ex(&ctx->cipher.aes, in, (word32)inl, out,
            (word32)(inl + KEYWRAP_BLOCK_SIZE), iv);
    }
    else {
        ret = wc_AesKeyUnWrap_ex(&ctx->cipher.aes, in, (word32)inl, out,
            (word32)(inl - KEYWRAP_BLOCK_SIZE), iv);
    }

    if (ret < 0) {
        WOLFSSL_MSG("AES key wrap failed");
        return WOLFSSL_FAILURE;
    }

    *outl = ret;
    /* Remember that the one shot has been taken, so a second update with
     * data is caught above. */
    ctx->bufUsed = 1;

    return WOLFSSL_SUCCESS;
}
#endif /* WOLFSSL_EVP_AES_KEYWRAP */

int wolfSSL_EVP_CipherUpdate(WOLFSSL_EVP_CIPHER_CTX *ctx,
                                   unsigned char *out, int *outl,
                                   const unsigned char *in, int inl)
{
    int blocks;

    WOLFSSL_ENTER("wolfSSL_EVP_CipherUpdate");
    if ((ctx == NULL) || (outl == NULL)) {
        WOLFSSL_MSG("Bad argument");
        return WOLFSSL_FAILURE;
    }

    *outl = 0;

    if ((inl == 0) && (in == NULL)) {
        /* Nothing to do in this case. Just return. */
        return WOLFSSL_SUCCESS;
    }

    if ((inl < 0) || (in == NULL)) {
        WOLFSSL_MSG("Bad argument");
        return WOLFSSL_FAILURE;
    }

    switch (ctx->cipherType) {
#if defined(WOLFSSL_EVP_AES_KEYWRAP)
        case WC_AES_128_WRAP_TYPE:
        case WC_AES_192_WRAP_TYPE:
        case WC_AES_256_WRAP_TYPE:
            WOLFSSL_MSG("AES key wrap");
            return wolfSSL_EVP_Cipher_Wrap(ctx, out, outl, in, inl);
#ifdef WOLFSSL_AES_KEYWRAP_PADDING
        case WC_AES_128_WRAP_PAD_TYPE:
        case WC_AES_192_WRAP_PAD_TYPE:
        case WC_AES_256_WRAP_PAD_TYPE:
            WOLFSSL_MSG("AES key wrap with padding");
            return wolfSSL_EVP_Cipher_Wrap(ctx, out, outl, in, inl);
#endif
#endif /* WOLFSSL_EVP_AES_KEYWRAP */
        case WC_NULL_CIPHER_TYPE:
            if (out == NULL) {
                WOLFSSL_MSG("Bad argument");
                return WOLFSSL_FAILURE;
            }
            XMEMMOVE(out, in, inl);
            *outl = inl;
            return WOLFSSL_SUCCESS;
#if !defined(NO_AES) && defined(HAVE_AESGCM)
        case WC_AES_128_GCM_TYPE:
        case WC_AES_192_GCM_TYPE:
        case WC_AES_256_GCM_TYPE:
            /* if out == NULL, in/inl contains the additional auth data */
            return wolfSSL_EVP_CipherUpdate_GCM(ctx, out, outl, in, inl);
#endif /* !defined(NO_AES) && defined(HAVE_AESGCM) */
#if !defined(NO_AES) && defined(HAVE_AESCCM)
        case WC_AES_128_CCM_TYPE:
        case WC_AES_192_CCM_TYPE:
        case WC_AES_256_CCM_TYPE:
            /* if out == NULL, in/inl contains the
             * additional auth data */
            return wolfSSL_EVP_CipherUpdate_CCM(ctx, out, outl, in, inl);
#endif /* !defined(NO_AES) && defined(HAVE_AESCCM) */
#if defined(HAVE_ARIA)
        case WC_ARIA_128_GCM_TYPE:
        case WC_ARIA_192_GCM_TYPE:
        case WC_ARIA_256_GCM_TYPE:
            /* if out == NULL, in/inl contains the additional auth data */
            return wolfSSL_EVP_CipherUpdate_AriaGCM(ctx, out, outl, in, inl);
#endif /* defined(HAVE_ARIA) */
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        case WC_CHACHA20_POLY1305_TYPE:
            if (out == NULL) {
                if (wc_ChaCha20Poly1305_UpdateAad(&ctx->cipher.chachaPoly, in,
                                                  (word32)inl) != 0) {
                    WOLFSSL_MSG("wc_ChaCha20Poly1305_UpdateAad failed");
                    return WOLFSSL_FAILURE;
                }
                else {
                    *outl = inl;
                    return WOLFSSL_SUCCESS;
                }
            }
            else {
                if (wc_ChaCha20Poly1305_UpdateData(&ctx->cipher.chachaPoly, in,
                                                   out, (word32)inl) != 0) {
                    WOLFSSL_MSG("wc_ChaCha20Poly1305_UpdateData failed");
                    return WOLFSSL_FAILURE;
                }
                else {
                    *outl = inl;
                    return WOLFSSL_SUCCESS;
                }
            }
#endif
#ifdef HAVE_CHACHA
        case WC_CHACHA20_TYPE:
            if (wc_Chacha_Process(&ctx->cipher.chacha, out, in, (word32)inl) !=
                    0) {
                WOLFSSL_MSG("wc_ChaCha_Process failed");
                return WOLFSSL_FAILURE;
            }
            *outl = inl;
            return WOLFSSL_SUCCESS;
#endif
#ifdef WOLFSSL_SM4_GCM
        case WC_SM4_GCM_TYPE:
            /* if out == NULL, in/inl contains the additional auth data */
            return wolfSSL_EVP_CipherUpdate_GCM(ctx, out, outl, in, inl);
#endif
#ifdef WOLFSSL_SM4_CCM
        case WC_SM4_CCM_TYPE:
            /* if out == NULL, in/inl contains the
             * additional auth data */
            return wolfSSL_EVP_CipherUpdate_CCM(ctx, out, outl, in, inl);
#endif
        default:
            /* fall-through */
            break;
    }

    if (out == NULL) {
        return WOLFSSL_FAILURE;
    }

    /* if(inl == 0)wolfSSL_EVP_CipherUpdate_GCM to get tag */
    if (inl == 0) {
        return WOLFSSL_SUCCESS;
    }

    /* More input has arrived so a stored block is not the last one. Output it
     * here: it must never coexist with a partial block in buf. */
    if ((ctx->enc == 0) && (ctx->lastUsed == 1)) {
        PRINT_BUF(ctx->lastBlock, ctx->block_size);
        XMEMCPY(out, ctx->lastBlock, (size_t)ctx->block_size);
        *outl += ctx->block_size;
        out += ctx->block_size;
        ctx->lastUsed = 0;
    }

    if (ctx->bufUsed > 0) { /* concatenate them if there is anything */
        int fill = fillBuff(ctx, in, inl);
        inl -= fill;
        in  += fill;
    }

    /* check if the buff is full, and if so flash it out */
    if (ctx->bufUsed == ctx->block_size) {
        byte* output = out;

        /* Store the block for the padding check in Final only when it can
         * still be the last one and Final would look at it. */
        if ((ctx->enc == 0) && (inl == 0) && (ctx->block_size != 1) &&
                !(ctx->flags & WOLFSSL_EVP_CIPH_NO_PADDING)) {
            output = ctx->lastBlock; /* redirect output to last block buffer */
            ctx->lastUsed = 1;
        }

        PRINT_BUF(ctx->buf, ctx->block_size);
        if (evpCipherBlock(ctx, output, ctx->buf, ctx->block_size) == 0) {
            return WOLFSSL_FAILURE;
        }
        PRINT_BUF(output, ctx->block_size);
        ctx->bufUsed = 0;

        /* nothing to report when the block was stored for Final */
        if (output == out) {
            *outl+= ctx->block_size;
            out  += ctx->block_size;
        }
    }

    blocks = inl / ctx->block_size;
    if (blocks > 0) {
        /* process blocks */
        if (evpCipherBlock(ctx, out, in, blocks * ctx->block_size) == 0) {
            return WOLFSSL_FAILURE;
        }
        PRINT_BUF(in, ctx->block_size*blocks);
        PRINT_BUF(out,ctx->block_size*blocks);
        inl  -= ctx->block_size * blocks;
        in   += ctx->block_size * blocks;
        if (ctx->enc == 0) {
            if ((ctx->flags & WOLFSSL_EVP_CIPH_NO_PADDING) ||
                    (ctx->block_size == 1)) {
                ctx->lastUsed = 0;
                *outl += ctx->block_size * blocks;
            } else {
                /* in the case of decryption and padding, store the last block
                 * here in order to verify the padding when Final is called */
                if (inl == 0) { /* if not 0 then we know leftovers are checked*/
                    ctx->lastUsed = 1;
                    blocks = blocks - 1; /* save last block to check padding in
                                          * EVP_CipherFinal call */
                    XMEMCPY(ctx->lastBlock, &out[ctx->block_size * blocks],
                            (size_t)ctx->block_size);
                }
                *outl += ctx->block_size * blocks;
            }
        } else {
            *outl += ctx->block_size * blocks;
        }
    }


    if (inl > 0) {
        /* put fraction into buff */
        fillBuff(ctx, in, inl);
        /* no increase of outl */
    }
    (void)out; /* silence warning in case not read */

    return WOLFSSL_SUCCESS;
}

static void padBlock(WOLFSSL_EVP_CIPHER_CTX *ctx)
{
    int i;
    for (i = ctx->bufUsed; i < ctx->block_size; i++)
        ctx->buf[i] = (byte)(ctx->block_size - ctx->bufUsed);
}

static int checkPad(WOLFSSL_EVP_CIPHER_CTX *ctx, unsigned char *buff)
{
    int i;
    int n;
    byte mask = 0;
    n = buff[ctx->block_size-1];
    /* Encode invalid n into mask constant-time instead of early-returning,
     * so the loop always runs and timing does not reveal padding length. */
    mask |= ctMaskEq(n, 0) | ctMaskGT(n, ctx->block_size);
    for (i = 0; i < ctx->block_size; i++) {
        byte in_padding = ctMaskLT(i, n);
        mask |= ctMaskSel(in_padding,
                    ctMaskNotEq(buff[ctx->block_size - 1 - i], n), 0);
    }
    return ctMaskSelInt(ctMaskEq(mask, 0), ctx->block_size - n, -1);
}

#if (defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
     defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM) || \
     defined(HAVE_ARIA)) && \
    ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || FIPS_VERSION_GE(2,0))
/* Advance only the 64-bit invocation field so a wrap never alters the fixed
 * field, as OpenSSL does for EVP_CTRL_GCM_IV_GEN. */
static WC_INLINE void IncCtr(byte* ctr, word32 ctrSz)
{
    int i;
    int end = (ctrSz > 8) ? (int)ctrSz - 8 : 0;
    for (i = (int)ctrSz-1; i >= end; i--) {
        if (++ctr[i])
            break;
    }
}
#endif

#if defined(HAVE_AESGCM) && defined(WOLFSSL_AESGCM_STREAM) && \
    ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || FIPS_VERSION_GE(2,0))
/* wc_AesGcmEncryptFinal advances the whole nonce; keep the fixed field as
 * IncCtr does. A failed final still advances (Update may have exposed
 * ciphertext); any nonce value skipped that way is intended, never reused. */
static int EvpAesGcmEncryptFinal(WOLFSSL_EVP_CIPHER_CTX* ctx)
{
    int ret;
    byte fixed[WC_AES_BLOCK_SIZE];
    word32 fixedSz = 0;

    if (ctx->cipher.aes.nonceSz > 8) {
        fixedSz = ctx->cipher.aes.nonceSz - 8;
    }
    if (fixedSz > sizeof(fixed)) {
        return BAD_FUNC_ARG;
    }
    XMEMCPY(fixed, ctx->cipher.aes.reg, fixedSz);
    ret = wc_AesGcmEncryptFinal(&ctx->cipher.aes, ctx->authTag,
        (word32)ctx->authTagSz);
    if (ret == 0) {
        XMEMCPY(ctx->cipher.aes.reg, fixed, fixedSz);
    }
    else {
        IncCtr((byte*)ctx->cipher.aes.reg, ctx->cipher.aes.nonceSz);
    }
    return ret;
}
#endif

#if (defined(HAVE_AESCCM) && ((!defined(HAVE_FIPS) && \
    !defined(HAVE_SELFTEST)) || FIPS_VERSION_GE(2,0))) || \
    defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM)
/* Drops a message rejected for a consumed IV so none of it carries over. */
static void EvpAeadDiscardMessage(WOLFSSL_EVP_CIPHER_CTX* ctx)
{
    if (ctx->authBuffer != NULL) {
        ForceZero(ctx->authBuffer, (word32)ctx->authBufferLen);
    }
    XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
    ctx->authBuffer = NULL;
    ctx->authBufferLen = 0;
    XFREE(ctx->authIn, NULL, DYNAMIC_TYPE_OPENSSL);
    ctx->authIn = NULL;
    ctx->authInSz = 0;
    ctx->authIncIv = 0;
}
#endif

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
/* Computes the tag and, on decrypt, checks it. Returns 0 on success. */
static int EvpChaCha20Poly1305Final(WOLFSSL_EVP_CIPHER_CTX* ctx)
{
    int ret = 0;
    byte computedTag[CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE];
    byte empty = 0;

    /* _Final() needs AAD or data first; an empty message has neither. */
    if (ctx->cipher.chachaPoly.state == CHACHA20_POLY1305_STATE_READY) {
        ret = wc_ChaCha20Poly1305_UpdateData(&ctx->cipher.chachaPoly, &empty,
                                             &empty, 0);
    }
    if (ret == 0) {
        ret = wc_ChaCha20Poly1305_Final(&ctx->cipher.chachaPoly,
                                        computedTag);
    }
    if (ret != 0) {
        WOLFSSL_MSG("wc_ChaCha20Poly1305_Final failed");
    }
    else if (ctx->enc) {
        XMEMCPY(ctx->authTag, computedTag, sizeof(computedTag));
    }
    else {
        /* A failed open leaves the received tag in ctx->authTag. */
        ret = wc_ChaCha20Poly1305_CheckTag(ctx->authTag, computedTag);
        if (ret != 0) {
            WOLFSSL_MSG("ChaCha20-Poly1305 tag mismatch");
        }
    }
    ForceZero(computedTag, sizeof(computedTag));
    return ret;
}
#endif

#if defined(HAVE_ARIA) && ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
    || FIPS_VERSION_GE(2,0))
/* The ARIA-GCM wrappers write the tag after the ciphertext on seal and read it
 * from after the ciphertext on open, so give them a buffer with room for it. */
static int EvpAriaGcmCrypt(WOLFSSL_EVP_CIPHER_CTX* ctx, byte* out,
                           const byte* in, word32 inSz)
{
    int ret;
    byte* tmp;

    if (out == NULL || in == NULL) {
        return BAD_FUNC_ARG;
    }
    tmp = (byte*)XMALLOC((size_t)inSz + (size_t)ctx->authTagSz, NULL,
                         DYNAMIC_TYPE_TMP_BUFFER);
    if (tmp == NULL) {
        return MEMORY_E;
    }
    if (ctx->enc) {
        ret = wc_AriaEncrypt(&ctx->cipher.aria, tmp, (byte*)in, inSz,
                             ctx->iv, (word32)ctx->ivSz, ctx->authIn,
                             (word32)ctx->authInSz, ctx->authTag,
                             (word32)ctx->authTagSz);
        if (ret == 0) {
            XMEMCPY(out, tmp, inSz);
        }
    }
    else {
        XMEMCPY(tmp, in, inSz);
        ret = wc_AriaDecrypt(&ctx->cipher.aria, out, tmp, inSz,
                             ctx->iv, (word32)ctx->ivSz, ctx->authIn,
                             (word32)ctx->authInSz, ctx->authTag,
                             (word32)ctx->authTagSz);
    }
    XFREE(tmp, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#endif

int wolfSSL_EVP_CipherFinal(WOLFSSL_EVP_CIPHER_CTX *ctx, unsigned char *out,
                            int *outl)
{
    int ret = WOLFSSL_SUCCESS;

    if (!ctx || !outl)
        return WOLFSSL_FAILURE;

    WOLFSSL_ENTER("wolfSSL_EVP_CipherFinal");
    switch (ctx->cipherType) {
#if defined(WOLFSSL_EVP_AES_KEYWRAP)
        case WC_AES_128_WRAP_TYPE:
        case WC_AES_192_WRAP_TYPE:
        case WC_AES_256_WRAP_TYPE:
            /* The wrap was done by CipherUpdate, so there is nothing left to
             * emit here, as with OpenSSL's wrap ciphers. */
#ifdef WOLFSSL_AES_KEYWRAP_PADDING
        case WC_AES_128_WRAP_PAD_TYPE:
        case WC_AES_192_WRAP_PAD_TYPE:
        case WC_AES_256_WRAP_PAD_TYPE:
#endif
            *outl = 0;
            ret = WOLFSSL_SUCCESS;
            break;
#endif /* WOLFSSL_EVP_AES_KEYWRAP */
#if defined(HAVE_AESGCM) && ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
    || FIPS_VERSION_GE(2,0))
        case WC_AES_128_GCM_TYPE:
        case WC_AES_192_GCM_TYPE:
        case WC_AES_256_GCM_TYPE:
#ifndef WOLFSSL_AESGCM_STREAM
            if ((ctx->authBuffer && ctx->authBufferLen > 0)
             || (ctx->authBufferLen == 0)) {
                if (ctx->authBufferLen > 0 && out == NULL) {
                    ret = WOLFSSL_FAILURE;
                    *outl = 0;
                }
                else if (ctx->enc)
                    ret = wc_AesGcmEncrypt(&ctx->cipher.aes, out,
                            ctx->authBuffer, ctx->authBufferLen,
                            ctx->iv, ctx->ivSz, ctx->authTag, ctx->authTagSz,
                            ctx->authIn, ctx->authInSz);
                else
                    ret = wc_AesGcmDecrypt(&ctx->cipher.aes, out,
                            ctx->authBuffer, ctx->authBufferLen,
                            ctx->iv, ctx->ivSz, ctx->authTag, ctx->authTagSz,
                            ctx->authIn, ctx->authInSz);

                if (ret == 0) {
                    ret = WOLFSSL_SUCCESS;
                    *outl = ctx->authBufferLen;
                }
                else {
                    ret = WOLFSSL_FAILURE;
                    *outl = 0;
                }

                XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
                ctx->authBuffer = NULL;
                ctx->authBufferLen = 0;

                /* Only a failed open keeps its IV; a failed seal may have
                 * exposed ciphertext. */
                if (((ret == WOLFSSL_SUCCESS) || ctx->enc) && ctx->authIncIv) {
                    IncCtr((byte*)ctx->cipher.aes.reg, ctx->cipher.aes.nonceSz);
                    ctx->authIncIv = 0;
                }
                else if (ctx->enc) {
                    /* IV_GEN must not reissue this sealed nonce. */
                    ctx->authIvUsed = 1;
                }
            }
            else {
                *outl = 0;
            }
#else
            /* No data to return - all handled in Update. */
            *outl = 0;
            if (ctx->enc) {
                ret = EvpAesGcmEncryptFinal(ctx);
            }
            else {
                ret = wc_AesGcmDecryptFinal(&ctx->cipher.aes, ctx->authTag,
                    (word32)ctx->authTagSz);
                if ((ret == 0) && ctx->authIncIv) {
                    IncCtr((byte*)ctx->cipher.aes.reg, ctx->cipher.aes.nonceSz);
                }
            }

            if (ret == 0)
                ret = WOLFSSL_SUCCESS;
            else
                ret = WOLFSSL_FAILURE;

            /* Reinitialize for subsequent wolfSSL_EVP_Cipher calls. */
            if (wc_AesGcmInit(&ctx->cipher.aes, NULL, 0,
                              (byte*)ctx->cipher.aes.reg,
                              (word32)ctx->ivSz) != 0)
            {
                WOLFSSL_MSG("wc_AesGcmInit failed");
                ret = WOLFSSL_FAILURE;
            }
#endif /* WOLFSSL_AESGCM_STREAM */
            if ((ret == WOLFSSL_SUCCESS) || ctx->enc) {
                if (ctx->authIncIv) {
                    ctx->authIncIv = 0;
                }
                else {
                    /* Clear IV, since IV reuse is not recommended for AES GCM. */
                    XMEMSET(ctx->iv, 0, WC_AES_BLOCK_SIZE);
                }
                if (wolfSSL_StoreExternalIV(ctx) != WOLFSSL_SUCCESS) {
                    ret = WOLFSSL_FAILURE;
                }
            }
            break;
#endif /* HAVE_AESGCM && ((!HAVE_FIPS && !HAVE_SELFTEST) ||
        * HAVE_FIPS_VERSION >= 2 */
#if defined(HAVE_AESCCM) && ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
    || FIPS_VERSION_GE(2,0))
        case WC_AES_128_CCM_TYPE:
        case WC_AES_192_CCM_TYPE:
        case WC_AES_256_CCM_TYPE:
            if (ctx->enc && ctx->authIvUsed) {
                EvpAeadDiscardMessage(ctx);
                *outl = 0;
                ret = WOLFSSL_FAILURE;
                break;
            }
            if ((ctx->authBuffer && ctx->authBufferLen > 0)
             || (ctx->authBufferLen == 0)) {
                if (ctx->authBufferLen > 0 && out == NULL) {
                    ret = WOLFSSL_FAILURE;
                    *outl = 0;
                }
                else if (ctx->enc) {
                    ret = wc_AesCcmEncrypt(&ctx->cipher.aes, out,
                        ctx->authBuffer, (word32)ctx->authBufferLen,
                        ctx->iv, (word32)ctx->ivSz, ctx->authTag,
                        (word32)ctx->authTagSz, ctx->authIn,
                        (word32)ctx->authInSz);
                }
                else {
                    ret = wc_AesCcmDecrypt(&ctx->cipher.aes, out,
                        ctx->authBuffer, (word32)ctx->authBufferLen,
                        ctx->iv, (word32)ctx->ivSz, ctx->authTag,
                        (word32)ctx->authTagSz, ctx->authIn,
                        (word32)ctx->authInSz);
                }

                if (ret == 0) {
                    ret = WOLFSSL_SUCCESS;
                    *outl = ctx->authBufferLen;
                }
                else {
                    ret = WOLFSSL_FAILURE;
                    *outl = 0;
                }

                XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
                ctx->authBuffer = NULL;
                ctx->authBufferLen = 0;

                /* Only a failed open keeps its IV; a failed seal may have
                 * exposed ciphertext. */
                if (ctx->authIncIv) {
                    if ((ret == WOLFSSL_SUCCESS) || ctx->enc) {
                        IncCtr(ctx->iv, (word32)ctx->ivSz);
                    }
                }
                else {
                    ctx->authIvUsed = 1;
                }
            }
            else {
                *outl = 0;
            }
            if ((ret == WOLFSSL_SUCCESS) || ctx->enc) {
                /* ctx->iv stays for a NULL-IV decrypt reinit; authIvUsed
                 * blocks encrypting under it again. */
                ctx->authIncIv = 0;
                if (wolfSSL_StoreExternalIV(ctx) != WOLFSSL_SUCCESS) {
                    ret = WOLFSSL_FAILURE;
                }
            }
            break;
#endif /* HAVE_AESCCM && ((!HAVE_FIPS && !HAVE_SELFTEST) ||
        * HAVE_FIPS_VERSION >= 2 */
#if defined(HAVE_ARIA) && ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
    || FIPS_VERSION_GE(2,0))
        case WC_ARIA_128_GCM_TYPE:
        case WC_ARIA_192_GCM_TYPE:
        case WC_ARIA_256_GCM_TYPE:
            if (ctx->enc && (ctx->cipher.aria.nonceSz == 0 ||
                             ctx->authIvUsed)) {
                XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
                ctx->authBuffer = NULL;
                ctx->authBufferLen = 0;
                *outl = 0;
                ret = WOLFSSL_FAILURE;
                break;
            }
            if ((ctx->authBuffer && ctx->authBufferLen > 0)
             || (ctx->authBufferLen == 0)) {
                ret = EvpAriaGcmCrypt(ctx, out, ctx->authBuffer,
                                      (word32)ctx->authBufferLen);

                if (ret == 0) {
                    ret = WOLFSSL_SUCCESS;
                    *outl = ctx->authBufferLen;
                }
                else {
                    ret = WOLFSSL_FAILURE;
                    *outl = 0;
                }

                XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
                ctx->authBuffer = NULL;
                ctx->authBufferLen = 0;

                /* Only a failed open keeps its IV. */
                if (((ret == WOLFSSL_SUCCESS) || ctx->enc) && ctx->authIncIv) {
                    IncCtr((byte*)ctx->cipher.aria.nonce,
                           ctx->cipher.aria.nonceSz);
                }
            }
            else {
                *outl = 0;
            }
            if ((ret == WOLFSSL_SUCCESS) || ctx->enc) {
                if (ctx->authIncIv) {
                    /* The advanced nonce has not sealed a record yet. */
                    ctx->authIncIv = 0;
                    ctx->authIvUsed = 0;
                }
                else {
                    /* Clear IV since ARIA GCM must not reuse an IV. */
                    XMEMSET(ctx->iv, 0, ARIA_BLOCK_SIZE);
                    ctx->authIvUsed = 1;
                }
                if (wolfSSL_StoreExternalIV(ctx) != WOLFSSL_SUCCESS) {
                    ret = WOLFSSL_FAILURE;
                }
            }
            break;
#endif /* HAVE_AESGCM && ((!HAVE_FIPS && !HAVE_SELFTEST) ||
        * HAVE_FIPS_VERSION >= 2 */
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        case WC_CHACHA20_POLY1305_TYPE:
            if (EvpChaCha20Poly1305Final(ctx) != 0) {
                return WOLFSSL_FAILURE;
            }
            *outl = 0;
            return WOLFSSL_SUCCESS;
#endif
#ifdef WOLFSSL_SM4_GCM
        case WC_SM4_GCM_TYPE:
            if (ctx->enc && ctx->authIvUsed) {
                EvpAeadDiscardMessage(ctx);
                *outl = 0;
                ret = WOLFSSL_FAILURE;
                break;
            }
            if ((ctx->authBuffer && ctx->authBufferLen > 0) ||
                     (ctx->authBufferLen == 0)) {
                if (ctx->enc)
                    ret = wc_Sm4GcmEncrypt(&ctx->cipher.sm4, out,
                            ctx->authBuffer, ctx->authBufferLen,
                            ctx->iv, ctx->ivSz, ctx->authTag, ctx->authTagSz,
                            ctx->authIn, ctx->authInSz);
                else
                    ret = wc_Sm4GcmDecrypt(&ctx->cipher.sm4, out,
                            ctx->authBuffer, ctx->authBufferLen,
                            ctx->iv, ctx->ivSz, ctx->authTag, ctx->authTagSz,
                            ctx->authIn, ctx->authInSz);

                if (ret == 0) {
                    ret = WOLFSSL_SUCCESS;
                    *outl = ctx->authBufferLen;
                }
                else {
                    ret = WOLFSSL_FAILURE;
                    *outl = 0;
                }

                XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
                ctx->authBuffer = NULL;
                ctx->authBufferLen = 0;

                /* SM4 AEAD nonce lives only in ctx->iv; only a failed open
                 * keeps it. */
                if (ctx->authIncIv) {
                    if ((ret == WOLFSSL_SUCCESS) || ctx->enc) {
                        IncCtr(ctx->iv, (word32)ctx->ivSz);
                    }
                }
                else {
                    ctx->authIvUsed = 1;
                }
            }
            else {
                *outl = 0;
            }
            if ((ret == WOLFSSL_SUCCESS) || ctx->enc) {
                if (ctx->authIncIv) {
                    ctx->authIncIv = 0;
                }
                else {
                    /* Clear IV, since IV reuse is not recommended
                     * for SM4 GCM. */
                    XMEMSET(ctx->iv, 0, SM4_BLOCK_SIZE);
                }
                if (wolfSSL_StoreExternalIV(ctx) != WOLFSSL_SUCCESS) {
                    ret = WOLFSSL_FAILURE;
                }
            }
            break;
#endif
#ifdef WOLFSSL_SM4_CCM
        case WC_SM4_CCM_TYPE:
            if (ctx->enc && ctx->authIvUsed) {
                EvpAeadDiscardMessage(ctx);
                *outl = 0;
                ret = WOLFSSL_FAILURE;
                break;
            }
            if ((ctx->authBuffer && ctx->authBufferLen > 0) ||
                    (ctx->authBufferLen == 0)) {
                if (ctx->enc)
                    ret = wc_Sm4CcmEncrypt(&ctx->cipher.sm4, out,
                            ctx->authBuffer, ctx->authBufferLen,
                            ctx->iv, ctx->ivSz, ctx->authTag, ctx->authTagSz,
                            ctx->authIn, ctx->authInSz);
                else
                    ret = wc_Sm4CcmDecrypt(&ctx->cipher.sm4, out,
                            ctx->authBuffer, ctx->authBufferLen,
                            ctx->iv, ctx->ivSz, ctx->authTag, ctx->authTagSz,
                            ctx->authIn, ctx->authInSz);

                if (ret == 0) {
                    ret = WOLFSSL_SUCCESS;
                    *outl = ctx->authBufferLen;
                }
                else {
                    ret = WOLFSSL_FAILURE;
                    *outl = 0;
                }

                XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
                ctx->authBuffer = NULL;
                ctx->authBufferLen = 0;

                /* SM4 AEAD nonce lives only in ctx->iv; only a failed open
                 * keeps it. */
                if (ctx->authIncIv) {
                    if ((ret == WOLFSSL_SUCCESS) || ctx->enc) {
                        IncCtr(ctx->iv, (word32)ctx->ivSz);
                    }
                }
                else {
                    ctx->authIvUsed = 1;
                }
            }
            else {
                *outl = 0;
            }
            if ((ret == WOLFSSL_SUCCESS) || ctx->enc) {
                if (ctx->authIncIv) {
                    ctx->authIncIv = 0;
                }
                else {
                    /* Clear IV, since IV reuse is not recommended
                     * for SM4 CCM. */
                    XMEMSET(ctx->iv, 0, SM4_BLOCK_SIZE);
                }
                if (wolfSSL_StoreExternalIV(ctx) != WOLFSSL_SUCCESS) {
                    ret = WOLFSSL_FAILURE;
                }
            }
            break;
#endif
        default:
            if (!out)
                return WOLFSSL_FAILURE;

            if (ctx->flags & WOLFSSL_EVP_CIPH_NO_PADDING) {
                if (ctx->bufUsed != 0) return WOLFSSL_FAILURE;
                *outl = 0;
                /* padding may have been turned off after Update stored a
                 * block; with no pad to strip it is all plaintext */
                if ((ctx->enc == 0) && (ctx->lastUsed == 1)) {
                    XMEMCPY(out, ctx->lastBlock, (size_t)ctx->block_size);
                    *outl = ctx->block_size;
                    ctx->lastUsed = 0;
                }
            }
            else if (ctx->enc) {
                if (ctx->block_size == 1) {
                    *outl = 0;
                }
                else if ((ctx->bufUsed >= 0) && (ctx->block_size != 1)) {
                    padBlock(ctx);
                    PRINT_BUF(ctx->buf, ctx->block_size);
                    if (evpCipherBlock(ctx, out, ctx->buf, ctx->block_size) == 0) {
                        WOLFSSL_MSG("Final Cipher Block failed");
                        ret = WOLFSSL_FAILURE;
                    }
                    else {
                        PRINT_BUF(out, ctx->block_size);
                        *outl = ctx->block_size;
                    }
                }
            }
            else {
                if (ctx->block_size == 1) {
                    *outl = 0;
                }
                else if ((ctx->bufUsed % ctx->block_size) != 0) {
                    *outl = 0;
                    /* not enough padding for decrypt */
                    WOLFSSL_MSG("Final Cipher Block not enough padding");
                    ret = WOLFSSL_FAILURE;
                }
                else if (ctx->lastUsed) {
                    int fl;
                    PRINT_BUF(ctx->lastBlock, ctx->block_size);
                    if ((fl = checkPad(ctx, ctx->lastBlock)) >= 0) {
                        XMEMCPY(out, ctx->lastBlock, (size_t)fl);
                        *outl = fl;
                        if (ctx->lastUsed == 0 && ctx->bufUsed == 0) {
                            /* return error in cases where the block length is
                             * incorrect */
                            WOLFSSL_MSG("Final Cipher Block bad length");
                            ret = WOLFSSL_FAILURE;
                        }
                    }
                    else {
                        ret = WOLFSSL_FAILURE;
                    }
                }
                else if (ctx->lastUsed == 0 && ctx->bufUsed == 0) {
                    /* return error in cases where the block length is
                     * incorrect */
                    ret = WOLFSSL_FAILURE;
                }
            }
            break;
    }

    if (ret == WOLFSSL_SUCCESS) {
#if (defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
     defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM) || \
     defined(HAVE_ARIA)) && \
        ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
            || FIPS_VERSION_GE(2,0))
        byte tmp = 0;
        int tagSz = ctx->authTagSz;

        /*
         * This flag needs to retain its value between wolfSSL_EVP_CipherFinal
         * calls. wolfSSL_EVP_CipherInit will clear it, so we save and restore
         * it here.
         */
        if (FALSE
        #ifdef HAVE_AESGCM
            || ctx->cipherType == WC_AES_128_GCM_TYPE ||
            ctx->cipherType == WC_AES_192_GCM_TYPE ||
            ctx->cipherType == WC_AES_256_GCM_TYPE
        #endif
        #ifdef HAVE_AESCCM
            || ctx->cipherType == WC_AES_128_CCM_TYPE ||
            ctx->cipherType == WC_AES_192_CCM_TYPE ||
            ctx->cipherType == WC_AES_256_CCM_TYPE
        #endif
        #ifdef WOLFSSL_SM4_GCM
            || ctx->cipherType == WC_SM4_GCM_TYPE
        #endif
        #ifdef WOLFSSL_SM4_CCM
            || ctx->cipherType == WC_SM4_CCM_TYPE
        #endif
        #ifdef HAVE_ARIA
            || ctx->cipherType == WC_ARIA_128_GCM_TYPE ||
            ctx->cipherType == WC_ARIA_192_GCM_TYPE ||
            ctx->cipherType == WC_ARIA_256_GCM_TYPE
        #endif
            ) {
            tmp = ctx->authIvGenEnable;
        }
#endif

        /* reset cipher state after final */
        ret = wolfSSL_EVP_CipherInit(ctx, NULL, NULL, NULL, -1);

#if (defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
     defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM) || \
     defined(HAVE_ARIA)) && \
    ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || FIPS_VERSION_GE(2,0))
        if (FALSE
        #ifdef HAVE_AESGCM
            || ctx->cipherType == WC_AES_128_GCM_TYPE ||
            ctx->cipherType == WC_AES_192_GCM_TYPE ||
            ctx->cipherType == WC_AES_256_GCM_TYPE
        #endif
        #ifdef HAVE_AESCCM
            || ctx->cipherType == WC_AES_128_CCM_TYPE ||
            ctx->cipherType == WC_AES_192_CCM_TYPE ||
            ctx->cipherType == WC_AES_256_CCM_TYPE
        #endif
        #ifdef WOLFSSL_SM4_GCM
            || ctx->cipherType == WC_SM4_GCM_TYPE
        #endif
        #ifdef WOLFSSL_SM4_CCM
            || ctx->cipherType == WC_SM4_CCM_TYPE
        #endif
        #ifdef HAVE_ARIA
            || ctx->cipherType == WC_ARIA_128_GCM_TYPE ||
            ctx->cipherType == WC_ARIA_192_GCM_TYPE ||
            ctx->cipherType == WC_ARIA_256_GCM_TYPE
        #endif
            ) {
            ctx->authIvGenEnable = (tmp == 1);
            /* The re-init above also resets a caller-selected tag length. */
            ctx->authTagSz = tagSz;
        }
#endif
    }

    return ret;
}


#ifdef WOLFSSL_EVP_DECRYPT_LEGACY
/* This is a version of DecryptFinal to work with data encrypted with
 * wolfSSL_EVP_EncryptFinal() with the broken padding. (pre-v3.12.0)
 * Only call this after wolfSSL_EVP_CipherFinal() fails on a decrypt.
 * Note, you don't know if the padding is good or bad with the old
 * encrypt, but it is likely to be or bad. It will update the output
 * length with the block_size so the last block is still captured. */
int  wolfSSL_EVP_DecryptFinal_legacy(WOLFSSL_EVP_CIPHER_CTX *ctx,
        unsigned char *out, int *outl)
{
    int fl;
    if (ctx == NULL || out == NULL || outl == NULL)
        return WOLFSSL_FAILURE;

    WOLFSSL_ENTER("wolfSSL_EVP_DecryptFinal_legacy");
    if (ctx->block_size == 1) {
        *outl = 0;
        return WOLFSSL_SUCCESS;
    }
    if ((ctx->bufUsed % ctx->block_size) != 0) {
        *outl = 0;
        /* not enough padding for decrypt */
        return WOLFSSL_FAILURE;
    }
    /* The original behavior of CipherFinal() was like it is now,
     * but checkPad would return 0 in case of a bad pad. It would
     * treat the pad as 0, and leave the data in the output buffer,
     * and not try to copy anything. This converts checkPad's -1 error
     * code to block_size.
     */
    if (ctx->lastUsed) {
        PRINT_BUF(ctx->lastBlock, ctx->block_size);
        if ((fl = checkPad(ctx, ctx->lastBlock)) < 0) {
            fl = ctx->block_size;
        }
        else {
            XMEMCPY(out, ctx->lastBlock, (size_t)fl);
        }
        *outl = fl;
    }
    /* return error in cases where the block length is incorrect */
    if (ctx->lastUsed == 0 && ctx->bufUsed == 0) {
        return WOLFSSL_FAILURE;
    }

    return WOLFSSL_SUCCESS;
}
#endif

int wolfSSL_EVP_CIPHER_CTX_block_size(const WOLFSSL_EVP_CIPHER_CTX *ctx)
{
    if (ctx == NULL) return WOLFSSL_FAILURE;
    switch (ctx->cipherType) {
#if !defined(NO_AES) || !defined(NO_DES3) || defined(WOLFSSL_SM4)
#if !defined(NO_AES)
#if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
    case WC_AES_128_CBC_TYPE:
    case WC_AES_192_CBC_TYPE:
    case WC_AES_256_CBC_TYPE:
#endif
#if defined(HAVE_AESGCM)
    case WC_AES_128_GCM_TYPE:
    case WC_AES_192_GCM_TYPE:
    case WC_AES_256_GCM_TYPE:
#endif
#if defined(HAVE_AESCCM)
    case WC_AES_128_CCM_TYPE:
    case WC_AES_192_CCM_TYPE:
    case WC_AES_256_CCM_TYPE:
#endif
#if defined(WOLFSSL_AES_COUNTER)
    case WC_AES_128_CTR_TYPE:
    case WC_AES_192_CTR_TYPE:
    case WC_AES_256_CTR_TYPE:
#endif
#if defined(WOLFSSL_AES_CFB)
    case WC_AES_128_CFB1_TYPE:
    case WC_AES_192_CFB1_TYPE:
    case WC_AES_256_CFB1_TYPE:
    case WC_AES_128_CFB8_TYPE:
    case WC_AES_192_CFB8_TYPE:
    case WC_AES_256_CFB8_TYPE:
    case WC_AES_128_CFB128_TYPE:
    case WC_AES_192_CFB128_TYPE:
    case WC_AES_256_CFB128_TYPE:
#endif
#if defined(WOLFSSL_AES_OFB)
    case WC_AES_128_OFB_TYPE:
    case WC_AES_192_OFB_TYPE:
    case WC_AES_256_OFB_TYPE:
#endif
#if defined(WOLFSSL_AES_XTS) && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
    case WC_AES_128_XTS_TYPE:
    case WC_AES_256_XTS_TYPE:
#endif
#if defined(HAVE_ARIA)
    case WC_ARIA_128_GCM_TYPE:
    case WC_ARIA_192_GCM_TYPE:
    case WC_ARIA_256_GCM_TYPE:
#endif

    case WC_AES_128_ECB_TYPE:
    case WC_AES_192_ECB_TYPE:
    case WC_AES_256_ECB_TYPE:
#endif /* !NO_AES */
#ifndef NO_DES3
    case WC_DES_CBC_TYPE:
    case WC_DES_ECB_TYPE:
    case WC_DES_EDE3_CBC_TYPE:
    case WC_DES_EDE3_ECB_TYPE:
#endif
#ifdef WOLFSSL_SM4_ECB
    case WC_SM4_ECB_TYPE:
#endif
#ifdef WOLFSSL_SM4_CBC
    case WC_SM4_CBC_TYPE:
#endif
#ifdef WOLFSSL_SM4_CTR
    case WC_SM4_CTR_TYPE:
#endif
#ifdef WOLFSSL_SM4_GCM
    case WC_SM4_GCM_TYPE:
#endif
#ifdef WOLFSSL_SM4_CCM
    case WC_SM4_CCM_TYPE:
#endif
        return ctx->block_size;
#if defined(WOLFSSL_EVP_AES_KEYWRAP)
    case WC_AES_128_WRAP_TYPE:
    case WC_AES_192_WRAP_TYPE:
    case WC_AES_256_WRAP_TYPE:
        return ctx->block_size;
#endif
#if defined(WOLFSSL_EVP_AES_KEYWRAP) && \
    defined(WOLFSSL_AES_KEYWRAP_PADDING)
    case WC_AES_128_WRAP_PAD_TYPE:
    case WC_AES_192_WRAP_PAD_TYPE:
    case WC_AES_256_WRAP_PAD_TYPE:
        return ctx->block_size;
#endif
#endif /* !NO_AES || !NO_DES3 || WOLFSSL_SM4 */
    default:
        return 0;
    }
}

static unsigned int cipherType(const WOLFSSL_EVP_CIPHER *cipher)
{
    if (cipher == NULL) return 0; /* dummy for #ifdef */
#ifndef NO_DES3
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_DES_CBC))
        return WC_DES_CBC_TYPE;
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_DES_EDE3_CBC))
        return WC_DES_EDE3_CBC_TYPE;
#if !defined(NO_DES3)
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_DES_ECB))
        return WC_DES_ECB_TYPE;
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_DES_EDE3_ECB))
        return WC_DES_EDE3_ECB_TYPE;
#endif /* NO_DES3 && HAVE_AES_ECB */
#endif
#if !defined(NO_AES)
#if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_CBC))
        return WC_AES_128_CBC_TYPE;
    #endif
    #ifdef WOLFSSL_AES_192
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_192_CBC))
        return WC_AES_192_CBC_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_CBC))
        return WC_AES_256_CBC_TYPE;
    #endif
#endif /* HAVE_AES_CBC || WOLFSSL_AES_DIRECT */
#if defined(HAVE_AESGCM)
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_GCM))
        return WC_AES_128_GCM_TYPE;
    #endif
    #ifdef WOLFSSL_AES_192
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_192_GCM))
        return WC_AES_192_GCM_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_GCM))
        return WC_AES_256_GCM_TYPE;
    #endif
#endif /* HAVE_AESGCM */
#if defined(HAVE_AESCCM)
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_CCM))
        return WC_AES_128_CCM_TYPE;
    #endif
    #ifdef WOLFSSL_AES_192
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_192_CCM))
        return WC_AES_192_CCM_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_CCM))
        return WC_AES_256_CCM_TYPE;
    #endif
#endif /* HAVE_AESCCM */
#if defined(WOLFSSL_AES_COUNTER)
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_CTR))
        return WC_AES_128_CTR_TYPE;
    #endif
    #ifdef WOLFSSL_AES_192
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_192_CTR))
        return WC_AES_192_CTR_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_CTR))
        return WC_AES_256_CTR_TYPE;
    #endif
#endif /* HAVE_AES_CBC */
#if defined(HAVE_AES_ECB)
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_ECB))
        return WC_AES_128_ECB_TYPE;
    #endif
    #ifdef WOLFSSL_AES_192
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_192_ECB))
        return WC_AES_192_ECB_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_ECB))
        return WC_AES_256_ECB_TYPE;
    #endif
#endif /*HAVE_AES_CBC */
#if defined(WOLFSSL_AES_XTS) && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_XTS))
        return WC_AES_128_XTS_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_XTS))
        return WC_AES_256_XTS_TYPE;
    #endif
#endif /* WOLFSSL_AES_XTS */
#if defined(WOLFSSL_EVP_AES_KEYWRAP)
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_WRAP))
        return WC_AES_128_WRAP_TYPE;
    #endif
    #ifdef WOLFSSL_AES_192
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_192_WRAP))
        return WC_AES_192_WRAP_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_WRAP))
        return WC_AES_256_WRAP_TYPE;
    #endif
#endif /* WOLFSSL_EVP_AES_KEYWRAP */
#if defined(WOLFSSL_EVP_AES_KEYWRAP) && \
    defined(WOLFSSL_AES_KEYWRAP_PADDING)
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_WRAP_PAD))
        return WC_AES_128_WRAP_PAD_TYPE;
    #endif
    #ifdef WOLFSSL_AES_192
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_192_WRAP_PAD))
        return WC_AES_192_WRAP_PAD_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_WRAP_PAD))
        return WC_AES_256_WRAP_PAD_TYPE;
    #endif
#endif /* ... WOLFSSL_AES_KEYWRAP_PADDING */
#if defined(WOLFSSL_AES_CFB)
#ifndef WOLFSSL_NO_AES_CFB_1_8
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_CFB1))
        return WC_AES_128_CFB1_TYPE;
    #endif
    #ifdef WOLFSSL_AES_192
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_192_CFB1))
        return WC_AES_192_CFB1_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_CFB1))
        return WC_AES_256_CFB1_TYPE;
    #endif
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_CFB8))
        return WC_AES_128_CFB8_TYPE;
    #endif
    #ifdef WOLFSSL_AES_192
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_192_CFB8))
        return WC_AES_192_CFB8_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_CFB8))
        return WC_AES_256_CFB8_TYPE;
    #endif
#endif /* !WOLFSSL_NO_AES_CFB_1_8 */
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_CFB128))
        return WC_AES_128_CFB128_TYPE;
    #endif
    #ifdef WOLFSSL_AES_192
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_192_CFB128))
        return WC_AES_192_CFB128_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_CFB128))
        return WC_AES_256_CFB128_TYPE;
    #endif
#endif /*HAVE_AES_CBC */
#if defined(WOLFSSL_AES_OFB)
    #ifdef WOLFSSL_AES_128
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_128_OFB))
      return WC_AES_128_OFB_TYPE;
    #endif
    #ifdef WOLFSSL_AES_192
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_192_OFB))
      return WC_AES_192_OFB_TYPE;
    #endif
    #ifdef WOLFSSL_AES_256
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_AES_256_OFB))
      return WC_AES_256_OFB_TYPE;
    #endif
#endif
#endif /* !NO_AES */
#if defined(HAVE_ARIA)
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_ARIA_128_GCM))
        return WC_ARIA_128_GCM_TYPE;
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_ARIA_192_GCM))
        return WC_ARIA_192_GCM_TYPE;
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_ARIA_256_GCM))
        return WC_ARIA_256_GCM_TYPE;
#endif /* HAVE_ARIA */

#ifndef NO_RC4
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_ARC4))
      return WC_ARC4_TYPE;
#endif

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_CHACHA20_POLY1305))
        return WC_CHACHA20_POLY1305_TYPE;
#endif

#ifdef HAVE_CHACHA
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_CHACHA20))
        return WC_CHACHA20_TYPE;
#endif

#ifdef WOLFSSL_SM4_ECB
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_SM4_ECB))
        return WC_SM4_ECB_TYPE;
#endif
#ifdef WOLFSSL_SM4_CBC
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_SM4_CBC))
        return WC_SM4_CBC_TYPE;
#endif
#ifdef WOLFSSL_SM4_CTR
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_SM4_CTR))
        return WC_SM4_CTR_TYPE;
#endif
#ifdef WOLFSSL_SM4_GCM
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_SM4_GCM))
        return WC_SM4_GCM_TYPE;
#endif
#ifdef WOLFSSL_SM4_CCM
    else if (EVP_CIPHER_TYPE_MATCHES(cipher, EVP_SM4_CCM))
        return WC_SM4_CCM_TYPE;
#endif

      else return 0;
}

/* Getter function for cipher type string
 *
 * cipherType  cipherType enum value to get string for
 *
 * Returns string representation of the cipher type or NULL if not found
 */
const char* wolfSSL_EVP_CIPHER_type_string(unsigned int cipherType)
{
    WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_type_string");

    switch (cipherType) {
#ifndef NO_DES3
        case WC_DES_CBC_TYPE:           return EVP_DES_CBC;
        case WC_DES_EDE3_CBC_TYPE:      return EVP_DES_EDE3_CBC;
        case WC_DES_ECB_TYPE:           return EVP_DES_ECB;
        case WC_DES_EDE3_ECB_TYPE:      return EVP_DES_EDE3_ECB;
#endif
#if !defined(NO_AES)
    #if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
        #ifdef WOLFSSL_AES_128
        case WC_AES_128_CBC_TYPE:       return EVP_AES_128_CBC;
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_AES_192_CBC_TYPE:       return EVP_AES_192_CBC;
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_AES_256_CBC_TYPE:       return EVP_AES_256_CBC;
        #endif
    #endif /* HAVE_AES_CBC || WOLFSSL_AES_DIRECT */
    #if defined(WOLFSSL_AES_CFB)
        #ifndef WOLFSSL_NO_AES_CFB_1_8
            #ifdef WOLFSSL_AES_128
            case WC_AES_128_CFB1_TYPE:      return EVP_AES_128_CFB1;
            #endif
            #ifdef WOLFSSL_AES_192
            case WC_AES_192_CFB1_TYPE:      return EVP_AES_192_CFB1;
            #endif
            #ifdef WOLFSSL_AES_256
            case WC_AES_256_CFB1_TYPE:      return EVP_AES_256_CFB1;
            #endif
            #ifdef WOLFSSL_AES_128
            case WC_AES_128_CFB8_TYPE:      return EVP_AES_128_CFB8;
            #endif
            #ifdef WOLFSSL_AES_192
            case WC_AES_192_CFB8_TYPE:      return EVP_AES_192_CFB8;
            #endif
            #ifdef WOLFSSL_AES_256
            case WC_AES_256_CFB8_TYPE:      return EVP_AES_256_CFB8;
            #endif
        #endif /* !WOLFSSL_NO_AES_CFB_1_8 */
        #ifdef WOLFSSL_AES_128
        case WC_AES_128_CFB128_TYPE:    return EVP_AES_128_CFB128;
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_AES_192_CFB128_TYPE:    return EVP_AES_192_CFB128;
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_AES_256_CFB128_TYPE:    return EVP_AES_256_CFB128;
        #endif
    #endif /* WOLFSSL_AES_CFB */
    #if defined(WOLFSSL_AES_OFB)
        #ifdef WOLFSSL_AES_128
        case WC_AES_128_OFB_TYPE:       return EVP_AES_128_OFB;
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_AES_192_OFB_TYPE:       return EVP_AES_192_OFB;
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_AES_256_OFB_TYPE:       return EVP_AES_256_OFB;
        #endif
    #endif /* WOLFSSL_AES_OFB */
    #if defined(WOLFSSL_AES_XTS) && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
        #ifdef WOLFSSL_AES_128
        case WC_AES_128_XTS_TYPE:       return EVP_AES_128_XTS;
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_AES_256_XTS_TYPE:       return EVP_AES_256_XTS;
        #endif
    #endif /* WOLFSSL_AES_XTS && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) */
    #if defined(WOLFSSL_EVP_AES_KEYWRAP)
        #ifdef WOLFSSL_AES_128
        case WC_AES_128_WRAP_TYPE:      return EVP_AES_128_WRAP;
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_AES_192_WRAP_TYPE:      return EVP_AES_192_WRAP;
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_AES_256_WRAP_TYPE:      return EVP_AES_256_WRAP;
        #endif
    #endif /* WOLFSSL_EVP_AES_KEYWRAP */
    #if defined(WOLFSSL_EVP_AES_KEYWRAP) && \
        defined(WOLFSSL_AES_KEYWRAP_PADDING)
        #ifdef WOLFSSL_AES_128
        case WC_AES_128_WRAP_PAD_TYPE:  return EVP_AES_128_WRAP_PAD;
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_AES_192_WRAP_PAD_TYPE:  return EVP_AES_192_WRAP_PAD;
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_AES_256_WRAP_PAD_TYPE:  return EVP_AES_256_WRAP_PAD;
        #endif
    #endif /* ... WOLFSSL_AES_KEYWRAP_PADDING */
    #if defined(HAVE_AESGCM)
        #ifdef WOLFSSL_AES_128
        case WC_AES_128_GCM_TYPE:       return EVP_AES_128_GCM;
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_AES_192_GCM_TYPE:       return EVP_AES_192_GCM;
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_AES_256_GCM_TYPE:       return EVP_AES_256_GCM;
        #endif
    #endif /* HAVE_AESGCM */
    #if defined(HAVE_AESCCM)
        #ifdef WOLFSSL_AES_128
        case WC_AES_128_CCM_TYPE:       return EVP_AES_128_CCM;
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_AES_192_CCM_TYPE:       return EVP_AES_192_CCM;
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_AES_256_CCM_TYPE:       return EVP_AES_256_CCM;
        #endif
    #endif /* HAVE_AESCCM */
    #if defined(WOLFSSL_AES_COUNTER)
        #ifdef WOLFSSL_AES_128
        case WC_AES_128_CTR_TYPE:       return EVP_AES_128_CTR;
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_AES_192_CTR_TYPE:       return EVP_AES_192_CTR;
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_AES_256_CTR_TYPE:       return EVP_AES_256_CTR;
        #endif
    #endif /* WOLFSSL_AES_COUNTER */
    #if defined(HAVE_AES_ECB)
        #ifdef WOLFSSL_AES_128
        case WC_AES_128_ECB_TYPE:       return EVP_AES_128_ECB;
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_AES_192_ECB_TYPE:       return EVP_AES_192_ECB;
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_AES_256_ECB_TYPE:       return EVP_AES_256_ECB;
        #endif
    #endif /* HAVE_AES_ECB */
#endif /* !NO_AES */
#if defined(HAVE_ARIA)
        case WC_ARIA_128_GCM_TYPE:      return EVP_ARIA_128_GCM;
        case WC_ARIA_192_GCM_TYPE:      return EVP_ARIA_192_GCM;
        case WC_ARIA_256_GCM_TYPE:      return EVP_ARIA_256_GCM;
#endif /* HAVE_ARIA */
#ifndef NO_RC4
        case WC_ARC4_TYPE:              return EVP_ARC4;
#endif
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        case WC_CHACHA20_POLY1305_TYPE: return EVP_CHACHA20_POLY1305;
#endif
#ifdef HAVE_CHACHA
        case WC_CHACHA20_TYPE:          return EVP_CHACHA20;
#endif
#ifdef WOLFSSL_SM4_ECB
        case WC_SM4_ECB_TYPE:           return EVP_SM4_ECB;
#endif
#ifdef WOLFSSL_SM4_CBC
        case WC_SM4_CBC_TYPE:           return EVP_SM4_CBC;
#endif
#ifdef WOLFSSL_SM4_CTR
        case WC_SM4_CTR_TYPE:           return EVP_SM4_CTR;
#endif
#ifdef WOLFSSL_SM4_GCM
        case WC_SM4_GCM_TYPE:           return EVP_SM4_GCM;
#endif
#ifdef WOLFSSL_SM4_CCM
        case WC_SM4_CCM_TYPE:           return EVP_SM4_CCM;
#endif
        case WC_NULL_CIPHER_TYPE:       return EVP_NULL;
        default:
            return NULL;
    }
}

int wolfSSL_EVP_CIPHER_block_size(const WOLFSSL_EVP_CIPHER *cipher)
{
    if (cipher == NULL)
        return WOLFSSL_FAILURE;

    switch (cipherType(cipher)) {
#if !defined(NO_AES)
    #if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
        case WC_AES_128_CBC_TYPE:
        case WC_AES_192_CBC_TYPE:
        case WC_AES_256_CBC_TYPE:
            return WC_AES_BLOCK_SIZE;
    #endif
    #if defined(HAVE_AESGCM)
        case WC_AES_128_GCM_TYPE:
        case WC_AES_192_GCM_TYPE:
        case WC_AES_256_GCM_TYPE:
            return 1;
    #endif
    #if defined(HAVE_AESCCM)
        case WC_AES_128_CCM_TYPE:
        case WC_AES_192_CCM_TYPE:
        case WC_AES_256_CCM_TYPE:
            return 1;
    #endif
    #if defined(WOLFSSL_AES_COUNTER)
        case WC_AES_128_CTR_TYPE:
        case WC_AES_192_CTR_TYPE:
        case WC_AES_256_CTR_TYPE:
            return 1;
    #endif
    #if defined(HAVE_AES_ECB)
        case WC_AES_128_ECB_TYPE:
        case WC_AES_192_ECB_TYPE:
        case WC_AES_256_ECB_TYPE:
            return WC_AES_BLOCK_SIZE;
    #endif
    #if defined(WOLFSSL_AES_CFB)
        case WC_AES_128_CFB1_TYPE:
        case WC_AES_192_CFB1_TYPE:
        case WC_AES_256_CFB1_TYPE:
        case WC_AES_128_CFB8_TYPE:
        case WC_AES_192_CFB8_TYPE:
        case WC_AES_256_CFB8_TYPE:
        case WC_AES_128_CFB128_TYPE:
        case WC_AES_192_CFB128_TYPE:
        case WC_AES_256_CFB128_TYPE:
            return 1;
    #endif
    #if defined(WOLFSSL_AES_OFB)
        case WC_AES_128_OFB_TYPE:
        case WC_AES_192_OFB_TYPE:
        case WC_AES_256_OFB_TYPE:
            return 1;
    #endif
    #if defined(WOLFSSL_AES_XTS) && \
        (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
        case WC_AES_128_XTS_TYPE:
        case WC_AES_256_XTS_TYPE:
            return 1;
    #endif
    #if defined(WOLFSSL_EVP_AES_KEYWRAP)
        case WC_AES_128_WRAP_TYPE:
        case WC_AES_192_WRAP_TYPE:
        case WC_AES_256_WRAP_TYPE:
            return 8;
    #endif
    #if defined(WOLFSSL_EVP_AES_KEYWRAP) && \
        defined(WOLFSSL_AES_KEYWRAP_PADDING)
        case WC_AES_128_WRAP_PAD_TYPE:
        case WC_AES_192_WRAP_PAD_TYPE:
        case WC_AES_256_WRAP_PAD_TYPE:
            return 8;
    #endif /* ... WOLFSSL_AES_KEYWRAP_PADDING */
  #endif /* NO_AES */

  #ifndef NO_RC4
        case WC_ARC4_TYPE:
            return 1;
  #endif
#if defined(HAVE_ARIA)
    case WC_ARIA_128_GCM_TYPE:
    case WC_ARIA_192_GCM_TYPE:
    case WC_ARIA_256_GCM_TYPE:
        return 1;
#endif

#ifndef NO_DES3
        case WC_DES_CBC_TYPE: return 8;
        case WC_DES_EDE3_CBC_TYPE: return 8;
        case WC_DES_ECB_TYPE: return 8;
        case WC_DES_EDE3_ECB_TYPE: return 8;
#endif

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        case WC_CHACHA20_POLY1305_TYPE:
            return 1;
#endif

#ifdef HAVE_CHACHA
        case WC_CHACHA20_TYPE:
            return 1;
#endif

#ifdef WOLFSSL_SM4_ECB
       case WC_SM4_ECB_TYPE:
            return SM4_BLOCK_SIZE;
#endif
#ifdef WOLFSSL_SM4_CBC
       case WC_SM4_CBC_TYPE:
            return SM4_BLOCK_SIZE;
#endif
#ifdef WOLFSSL_SM4_CTR
       case WC_SM4_CTR_TYPE:
            return 1;
#endif
#ifdef WOLFSSL_SM4_GCM
       case WC_SM4_GCM_TYPE:
            return 1;
#endif
#ifdef WOLFSSL_SM4_CCM
       case WC_SM4_CCM_TYPE:
            return 1;
#endif

        default:
            return 0;
    }
}

unsigned long WOLFSSL_CIPHER_mode(const WOLFSSL_EVP_CIPHER *cipher)
{
    switch (cipherType(cipher)) {
#if !defined(NO_AES)
    #if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
        case WC_AES_128_CBC_TYPE:
        case WC_AES_192_CBC_TYPE:
        case WC_AES_256_CBC_TYPE:
            return WOLFSSL_EVP_CIPH_CBC_MODE;
    #endif
    #if defined(HAVE_AESGCM)
        case WC_AES_128_GCM_TYPE:
        case WC_AES_192_GCM_TYPE:
        case WC_AES_256_GCM_TYPE:
            return WOLFSSL_EVP_CIPH_GCM_MODE |
                    WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
    #endif
    #if defined(HAVE_AESCCM)
        case WC_AES_128_CCM_TYPE:
        case WC_AES_192_CCM_TYPE:
        case WC_AES_256_CCM_TYPE:
            return WOLFSSL_EVP_CIPH_CCM_MODE |
                    WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
    #endif
    #if defined(WOLFSSL_AES_COUNTER)
        case WC_AES_128_CTR_TYPE:
        case WC_AES_192_CTR_TYPE:
        case WC_AES_256_CTR_TYPE:
            return WOLFSSL_EVP_CIPH_CTR_MODE;
    #endif
    #if defined(WOLFSSL_AES_CFB)
        case WC_AES_128_CFB1_TYPE:
        case WC_AES_192_CFB1_TYPE:
        case WC_AES_256_CFB1_TYPE:
        case WC_AES_128_CFB8_TYPE:
        case WC_AES_192_CFB8_TYPE:
        case WC_AES_256_CFB8_TYPE:
        case WC_AES_128_CFB128_TYPE:
        case WC_AES_192_CFB128_TYPE:
        case WC_AES_256_CFB128_TYPE:
            return WOLFSSL_EVP_CIPH_CFB_MODE;
    #endif
    #if defined(WOLFSSL_AES_OFB)
        case WC_AES_128_OFB_TYPE:
        case WC_AES_192_OFB_TYPE:
        case WC_AES_256_OFB_TYPE:
            return WOLFSSL_EVP_CIPH_OFB_MODE;
    #endif
    #if defined(WOLFSSL_AES_XTS) && \
        (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
        case WC_AES_128_XTS_TYPE:
        case WC_AES_256_XTS_TYPE:
            return WOLFSSL_EVP_CIPH_XTS_MODE;
    #endif
    #if defined(WOLFSSL_EVP_AES_KEYWRAP)
        case WC_AES_128_WRAP_TYPE:
        case WC_AES_192_WRAP_TYPE:
        case WC_AES_256_WRAP_TYPE:
            return WOLFSSL_EVP_CIPH_WRAP_MODE;
    #endif
    #if defined(WOLFSSL_EVP_AES_KEYWRAP) && \
        defined(WOLFSSL_AES_KEYWRAP_PADDING)
        case WC_AES_128_WRAP_PAD_TYPE:
        case WC_AES_192_WRAP_PAD_TYPE:
        case WC_AES_256_WRAP_PAD_TYPE:
            return WOLFSSL_EVP_CIPH_WRAP_MODE;
    #endif /* ... WOLFSSL_AES_KEYWRAP_PADDING */
        case WC_AES_128_ECB_TYPE:
        case WC_AES_192_ECB_TYPE:
        case WC_AES_256_ECB_TYPE:
            return WOLFSSL_EVP_CIPH_ECB_MODE;
#endif /* !NO_AES */
    #if defined(HAVE_ARIA)
        case WC_ARIA_128_GCM_TYPE:
        case WC_ARIA_192_GCM_TYPE:
        case WC_ARIA_256_GCM_TYPE:
            return WOLFSSL_EVP_CIPH_GCM_MODE |
                    WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
    #endif
    #ifndef NO_DES3
        case WC_DES_CBC_TYPE:
        case WC_DES_EDE3_CBC_TYPE:
            return WOLFSSL_EVP_CIPH_CBC_MODE;
        case WC_DES_ECB_TYPE:
        case WC_DES_EDE3_ECB_TYPE:
            return WOLFSSL_EVP_CIPH_ECB_MODE;
    #endif
    #ifndef NO_RC4
        case WC_ARC4_TYPE:
            return WOLFSSL_EVP_CIPH_STREAM_CIPHER;
    #endif
    #if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        case WC_CHACHA20_POLY1305_TYPE:
            return WOLFSSL_EVP_CIPH_STREAM_CIPHER |
                    WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
    #endif
    #ifdef HAVE_CHACHA
        case WC_CHACHA20_TYPE:
            return WOLFSSL_EVP_CIPH_STREAM_CIPHER;
    #endif
    #ifdef WOLFSSL_SM4_ECB
        case WC_SM4_ECB_TYPE:
            return WOLFSSL_EVP_CIPH_ECB_MODE;
    #endif
    #ifdef WOLFSSL_SM4_CBC
        case WC_SM4_CBC_TYPE:
            return WOLFSSL_EVP_CIPH_CBC_MODE;
    #endif
    #ifdef WOLFSSL_SM4_CTR
        case WC_SM4_CTR_TYPE:
            return WOLFSSL_EVP_CIPH_CTR_MODE;
    #endif
    #ifdef WOLFSSL_SM4_GCM
        case WC_SM4_GCM_TYPE:
            return WOLFSSL_EVP_CIPH_GCM_MODE |
                    WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
    #endif
    #ifdef WOLFSSL_SM4_CCM
        case WC_SM4_CCM_TYPE:
            return WOLFSSL_EVP_CIPH_CCM_MODE |
                    WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
    #endif
        default:
            return 0;
    }
}

int WOLFSSL_EVP_CIPHER_mode(const WOLFSSL_EVP_CIPHER *cipher)
{
    if (cipher == NULL)
        return 0;
    /* The wrap mode bit is outside WOLFSSL_EVP_CIPH_MODE, so masking with
     * that alone would drop it and disagree with EVP_CIPHER_CTX_mode(). */
    return (int)(WOLFSSL_CIPHER_mode(cipher) &
        (WOLFSSL_EVP_CIPH_MODE | WOLFSSL_EVP_CIPH_WRAP_MODE));
}

void wolfSSL_EVP_CIPHER_CTX_set_flags(WOLFSSL_EVP_CIPHER_CTX *ctx, int flags)
{
    if (ctx != NULL) {
        ctx->flags |= (unsigned long)flags;
    }
}

void wolfSSL_EVP_CIPHER_CTX_clear_flags(WOLFSSL_EVP_CIPHER_CTX *ctx, int flags)
{
    if (ctx != NULL) {
        ctx->flags &= (unsigned long)~flags;
    }
}

unsigned long wolfSSL_EVP_CIPHER_flags(const WOLFSSL_EVP_CIPHER *cipher)
{
    if (cipher == NULL)
        return 0;
    return WOLFSSL_CIPHER_mode(cipher);
}

int  wolfSSL_EVP_CIPHER_CTX_set_padding(WOLFSSL_EVP_CIPHER_CTX *ctx,
    int padding)
{
    if (ctx == NULL)
        return WOLFSSL_FAILURE;
    if (padding) {
        ctx->flags &= (unsigned long)~WOLFSSL_EVP_CIPH_NO_PADDING;
    }
    else {
        ctx->flags |=  WOLFSSL_EVP_CIPH_NO_PADDING;
    }
    return 1;
}

int wolfSSL_EVP_add_digest(const WOLFSSL_EVP_MD *digest)
{
    /* nothing to do */
    if (digest == NULL)
        return WOLFSSL_FAILURE;
    return WOLFSSL_SUCCESS;
}


/* Frees the WOLFSSL_EVP_PKEY_CTX passed in.
 *
 * return WOLFSSL_SUCCESS on success
 */
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
void wolfSSL_EVP_PKEY_CTX_free(WOLFSSL_EVP_PKEY_CTX *ctx)
#else
int wolfSSL_EVP_PKEY_CTX_free(WOLFSSL_EVP_PKEY_CTX *ctx)
#endif
{
    if (ctx == NULL)
#if defined(OPENSSL_VERSION_NUMBER) && OPENSSL_VERSION_NUMBER >= 0x10100000L
        return;
#else
        return 0;
#endif
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_free");
    if (ctx->pkey != NULL)
        wolfSSL_EVP_PKEY_free(ctx->pkey);
    if (ctx->peerKey != NULL)
        wolfSSL_EVP_PKEY_free(ctx->peerKey);
    XFREE(ctx, NULL, DYNAMIC_TYPE_PUBLIC_KEY);
#if !defined(OPENSSL_VERSION_NUMBER) || OPENSSL_VERSION_NUMBER < 0x10100000L
    return WOLFSSL_SUCCESS;
#endif
}


/* Creates a new WOLFSSL_EVP_PKEY_CTX structure.
 *
 * pkey  key structure to use with new WOLFSSL_EVP_PKEY_CTX
 * e     engine to use. It should be NULL at this time.
 *
 * return the new structure on success and NULL if failed.
 */
WOLFSSL_EVP_PKEY_CTX *wolfSSL_EVP_PKEY_CTX_new(WOLFSSL_EVP_PKEY *pkey, WOLFSSL_ENGINE *e)
{
    WOLFSSL_EVP_PKEY_CTX* ctx;

    if (pkey == NULL) return 0;
    if (e != NULL) return 0;
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_new");

    ctx = (WOLFSSL_EVP_PKEY_CTX*)XMALLOC(sizeof(WOLFSSL_EVP_PKEY_CTX), NULL,
            DYNAMIC_TYPE_PUBLIC_KEY);
    if (ctx == NULL) return NULL;
    XMEMSET(ctx, 0, sizeof(WOLFSSL_EVP_PKEY_CTX));
    ctx->pkey = pkey;
#ifndef NO_RSA
    ctx->padding = WC_RSA_PKCS1_PADDING;
    ctx->md = NULL;
    ctx->mgf1_md = NULL;
    ctx->saltlen = 0;
#endif
#ifdef HAVE_ECC
    if (pkey->ecc && pkey->ecc->group) {
        /* set curve NID from pkey if available */
        ctx->curveNID = pkey->ecc->group->curve_nid;
    }
    else {
        ctx->curveNID = ECC_CURVE_DEF;
    }
#endif
    if (wolfSSL_EVP_PKEY_up_ref(pkey) != WOLFSSL_SUCCESS) {
        WOLFSSL_MSG("Couldn't increase key reference count");
    }
    return ctx;
}


/* Sets the type of RSA padding to use.
 *
 * ctx     structure to set padding in.
 * padding RSA padding type
 *
 * returns WOLFSSL_SUCCESS on success.
 */
int wolfSSL_EVP_PKEY_CTX_set_rsa_padding(WOLFSSL_EVP_PKEY_CTX *ctx, int padding)
{
    if (ctx == NULL) return 0;
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_set_rsa_padding");
    ctx->padding = padding;
    return WOLFSSL_SUCCESS;
}

/* Sets the message digest type for RSA padding to use.
 *
 * ctx  structure to set padding in.
 * md   Message digest
 *
 * returns WOLFSSL_SUCCESS on success.
 */
int wolfSSL_EVP_PKEY_CTX_set_signature_md(WOLFSSL_EVP_PKEY_CTX *ctx,
    const WOLFSSL_EVP_MD* md)
{
    if (ctx == NULL) return 0;
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_set_signature_md");
#ifndef NO_RSA
    ctx->md = md;
#else
    (void)md;
#endif
    return WOLFSSL_SUCCESS;
}

int wolfSSL_EVP_PKEY_CTX_set_rsa_oaep_md(WOLFSSL_EVP_PKEY_CTX *ctx,
    const WOLFSSL_EVP_MD *md)
{
    wolfSSL_EVP_PKEY_CTX_set_rsa_padding(ctx, WC_RSA_PKCS1_OAEP_PADDING);
    return wolfSSL_EVP_PKEY_CTX_set_signature_md(ctx, md);
}

int wolfSSL_EVP_PKEY_CTX_set_rsa_pss_saltlen(WOLFSSL_EVP_PKEY_CTX *ctx,
                                             int saltlen)
{
    if (ctx == NULL) return 0;
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_set_rsa_pss_saltlen");
    wolfSSL_EVP_PKEY_CTX_set_rsa_padding(ctx, WC_RSA_PKCS1_PSS_PADDING);
#ifndef NO_RSA
    ctx->saltlen = saltlen;
#else
    (void)saltlen;
#endif
    return WOLFSSL_SUCCESS;
}

int wolfSSL_EVP_PKEY_CTX_set_rsa_mgf1_md(WOLFSSL_EVP_PKEY_CTX *ctx,
                                         const WOLFSSL_EVP_MD *md)
{
    if (ctx == NULL) return 0;
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_set_rsa_mgf1_md");
#ifndef NO_RSA
    /* Hash digest algorithm used with Mask Generation Function 1 (MGF1) for
     * RSA-PSS and RSA-OAEP. */
    ctx->mgf1_md = md;
#else
    (void)md;
#endif
    return WOLFSSL_SUCCESS;
}

/* create a PKEY context and return it */
WOLFSSL_EVP_PKEY_CTX *wolfSSL_EVP_PKEY_CTX_new_id(int id, WOLFSSL_ENGINE *e)
{
    WOLFSSL_EVP_PKEY* pkey;
    WOLFSSL_EVP_PKEY_CTX* ctx = NULL;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_new_id");

    pkey = wolfSSL_EVP_PKEY_new_ex(NULL);
    if (pkey) {
        pkey->type = id;
        ctx = wolfSSL_EVP_PKEY_CTX_new(pkey, e);
        /* wolfSSL_EVP_PKEY_CTX_new calls wolfSSL_EVP_PKEY_up_ref so we need
         * to always call wolfSSL_EVP_PKEY_free (either to free it if an
         * error occurred in the previous function or to decrease the reference
         * count so that pkey is actually free'd when wolfSSL_EVP_PKEY_CTX_free
         * is called) */
        wolfSSL_EVP_PKEY_free(pkey);
    }
    return ctx;
}

/* Returns WOLFSSL_SUCCESS or error */
int wolfSSL_EVP_PKEY_CTX_set_rsa_keygen_bits(WOLFSSL_EVP_PKEY_CTX *ctx, int bits)
{
    if (ctx) {
        ctx->nbits = bits;
    }
    return WOLFSSL_SUCCESS;
}


int wolfSSL_EVP_PKEY_derive_init(WOLFSSL_EVP_PKEY_CTX *ctx)
{
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_derive_init");

    if (!ctx) {
        return WOLFSSL_FAILURE;
    }
    wolfSSL_EVP_PKEY_free(ctx->peerKey);
    ctx->peerKey = NULL;
    ctx->op = WC_EVP_PKEY_OP_DERIVE;
    ctx->padding = 0;
    ctx->nbits = 0;
    return WOLFSSL_SUCCESS;
}

int wolfSSL_EVP_PKEY_derive_set_peer(WOLFSSL_EVP_PKEY_CTX *ctx, WOLFSSL_EVP_PKEY *peer)
{
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_derive_set_peer");

    if (!ctx || ctx->op != WC_EVP_PKEY_OP_DERIVE) {
        return WOLFSSL_FAILURE;
    }
    wolfSSL_EVP_PKEY_free(ctx->peerKey);
    ctx->peerKey = peer;
    if (!wolfSSL_EVP_PKEY_up_ref(peer)) {
        ctx->peerKey = NULL;
        return WOLFSSL_FAILURE;
    }
    return WOLFSSL_SUCCESS;
}

#ifndef NO_WOLFSSL_STUB
int wolfSSL_EVP_PKEY_CTX_ctrl_str(WOLFSSL_EVP_PKEY_CTX *ctx,
                          const char *name, const char *value)
{
    WOLFSSL_STUB("wolfSSL_EVP_PKEY_CTX_ctrl_str");
    (void)ctx;
    (void)name;
    (void)value;
    return WOLFSSL_FAILURE;
}
#endif /* NO_WOLFSSL_STUB */

#if (!defined(NO_DH) && defined(WOLFSSL_DH_EXTRA)) || defined(HAVE_ECC) || \
    defined(HAVE_HKDF) || defined(HAVE_CURVE25519) || defined(HAVE_CURVE448)
int wolfSSL_EVP_PKEY_derive(WOLFSSL_EVP_PKEY_CTX *ctx, unsigned char *key, size_t *keylen)
{
    int len;
#ifdef HAVE_HKDF
    enum wc_HashType hkdfHashType;
#endif

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_derive");

    if (!ctx || ctx->op != WC_EVP_PKEY_OP_DERIVE || !ctx->pkey || (!ctx->peerKey
        && ctx->pkey->type != WC_EVP_PKEY_HKDF) || !keylen || (ctx->pkey->type
        != WC_EVP_PKEY_HKDF && ctx->pkey->type != ctx->peerKey->type)) {
        return WOLFSSL_FAILURE;
    }
    switch (ctx->pkey->type) {
#ifndef NO_DH
    case WC_EVP_PKEY_DH:
        /* Use DH */
        if (!ctx->pkey->dh || !ctx->peerKey->dh) {
            return WOLFSSL_FAILURE;
        }
        /* set internal peer key if not done */
        if (!ctx->peerKey->dh->inSet) {
            if (SetDhInternal(ctx->peerKey->dh) != WOLFSSL_SUCCESS) {
                WOLFSSL_MSG("SetDhInternal failed");
                return WOLFSSL_FAILURE;
            }
        }
        if (!ctx->peerKey->dh->pub_key) {
            WOLFSSL_MSG("SetDhInternal failed, pub_key is NULL");
            return WOLFSSL_FAILURE;
        }
        if ((len = wolfSSL_DH_size(ctx->pkey->dh)) <= 0) {
            return WOLFSSL_FAILURE;
        }
        if (key) {
            if (*keylen < (size_t)len) {
                return WOLFSSL_FAILURE;
            }
            /* computed DH agreement can be less than DH size if leading zeros */
            if (wolfSSL_DH_compute_key(key, ctx->peerKey->dh->pub_key,
                                       ctx->pkey->dh) <= 0) {
                return WOLFSSL_FAILURE;
            }
        }
        *keylen = (size_t)len;
        break;
#endif
#if defined(HAVE_ECC) && !defined(WOLF_CRYPTO_CB_ONLY_ECC)
    case WC_EVP_PKEY_EC:
        /* Use ECDH */
        if (!ctx->pkey->ecc || !ctx->peerKey->ecc) {
            return WOLFSSL_FAILURE;
        }
        /* set internal key if not done */
        if (!ctx->pkey->ecc->inSet) {
            if (SetECKeyInternal(ctx->pkey->ecc) != WOLFSSL_SUCCESS) {
                WOLFSSL_MSG("SetECKeyInternal failed");
                return WOLFSSL_FAILURE;
            }
        }
        if (!ctx->peerKey->ecc->exSet || !ctx->peerKey->ecc->pub_key->internal) {
            if (SetECKeyExternal(ctx->peerKey->ecc) != WOLFSSL_SUCCESS) {
                WOLFSSL_MSG("SetECKeyExternal failed");
                return WOLFSSL_FAILURE;
            }
        }
        if (!(len = wc_ecc_size((ecc_key*)ctx->pkey->ecc->internal))) {
            return WOLFSSL_FAILURE;
        }
        if (key) {
            word32 len32 = (word32)len;
#if defined(ECC_TIMING_RESISTANT) && !defined(HAVE_SELFTEST) \
    && (!defined(HAVE_FIPS) || \
         (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION > 2))

            WC_RNG rng;
            if (wc_InitRng(&rng) != MP_OKAY) {
                WOLFSSL_MSG("Init RNG failed");
                return WOLFSSL_FAILURE;
            }
            ((ecc_key*)ctx->pkey->ecc->internal)->rng = &rng;
#endif
            if (*keylen < len32) {
                WOLFSSL_MSG("buffer too short");
#if defined(ECC_TIMING_RESISTANT) && !defined(HAVE_SELFTEST) \
    && (!defined(HAVE_FIPS) || \
         (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION > 2))
                ((ecc_key*)ctx->pkey->ecc->internal)->rng = NULL;
                wc_FreeRng(&rng);
#endif
                return WOLFSSL_FAILURE;
            }
            if (wc_ecc_shared_secret((ecc_key*)ctx->pkey->ecc->internal,
                    (ecc_key*)ctx->peerKey->ecc->internal, key, &len32)
                    != MP_OKAY) {
                WOLFSSL_MSG("wc_ecc_shared_secret failed");
#if defined(ECC_TIMING_RESISTANT) && !defined(HAVE_SELFTEST) \
    && (!defined(HAVE_FIPS) || \
         (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION > 2))
                ((ecc_key*)ctx->pkey->ecc->internal)->rng = NULL;
                wc_FreeRng(&rng);
#endif
                return WOLFSSL_FAILURE;
            }
#if defined(ECC_TIMING_RESISTANT) && !defined(HAVE_SELFTEST) \
    && (!defined(HAVE_FIPS) || \
         (defined(HAVE_FIPS_VERSION) && HAVE_FIPS_VERSION > 2))
            ((ecc_key*)ctx->pkey->ecc->internal)->rng = NULL;
            wc_FreeRng(&rng);
#endif
            len = (int)len32;
        }
        *keylen = (size_t)len;
        break;
#endif
#ifdef HAVE_CURVE25519
    case WC_EVP_PKEY_X25519:
        if (!ctx->pkey->curve25519 || !ctx->peerKey->curve25519) {
            return WOLFSSL_FAILURE;
        }
        len = CURVE25519_KEYSIZE;
        if (key) {
            word32 len32 = (word32)*keylen;
            if (*keylen < (size_t)len) {
                WOLFSSL_MSG("buffer too short");
                return WOLFSSL_FAILURE;
            }
            /* X25519 shared secret is little-endian (RFC 7748). */
            if (wc_curve25519_shared_secret_ex(ctx->pkey->curve25519,
                    ctx->peerKey->curve25519, key, &len32,
                    EC25519_LITTLE_ENDIAN) != 0) {
                WOLFSSL_MSG("wc_curve25519_shared_secret_ex failed");
                return WOLFSSL_FAILURE;
            }
            len = (int)len32;
        }
        *keylen = (size_t)len;
        break;
#endif
#ifdef HAVE_CURVE448
    case WC_EVP_PKEY_X448:
        if (!ctx->pkey->curve448 || !ctx->peerKey->curve448) {
            return WOLFSSL_FAILURE;
        }
        len = CURVE448_KEY_SIZE;
        if (key) {
            word32 len32 = (word32)*keylen;
            if (*keylen < (size_t)len) {
                WOLFSSL_MSG("buffer too short");
                return WOLFSSL_FAILURE;
            }
            /* X448 shared secret is little-endian (RFC 7748). */
            if (wc_curve448_shared_secret_ex(ctx->pkey->curve448,
                    ctx->peerKey->curve448, key, &len32,
                    EC448_LITTLE_ENDIAN) != 0) {
                WOLFSSL_MSG("wc_curve448_shared_secret_ex failed");
                return WOLFSSL_FAILURE;
            }
            len = (int)len32;
        }
        *keylen = (size_t)len;
        break;
#endif
#ifdef HAVE_HKDF
    case WC_EVP_PKEY_HKDF:
        (void)len;

        hkdfHashType = EvpMd2MacType(ctx->pkey->hkdfMd);
        if (hkdfHashType == WC_HASH_TYPE_NONE) {
            WOLFSSL_MSG("Invalid hash type for HKDF.");
            return WOLFSSL_FAILURE;
        }
        if (ctx->pkey->hkdfMode == WOLFSSL_EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND) {
            if (wc_HKDF((int)hkdfHashType, ctx->pkey->hkdfKey, ctx->pkey->hkdfKeySz,
                        ctx->pkey->hkdfSalt, ctx->pkey->hkdfSaltSz,
                        ctx->pkey->hkdfInfo, ctx->pkey->hkdfInfoSz, key,
                        (word32)*keylen) != 0) {
                WOLFSSL_MSG("wc_HKDF failed.");
                return WOLFSSL_FAILURE;
            }
        }
        else if (ctx->pkey->hkdfMode == WOLFSSL_EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY) {
            if (wc_HKDF_Extract((int)hkdfHashType, ctx->pkey->hkdfSalt,
                                ctx->pkey->hkdfSaltSz, ctx->pkey->hkdfKey,
                                ctx->pkey->hkdfKeySz, key) != 0) {
                WOLFSSL_MSG("wc_HKDF_Extract failed.");
                return WOLFSSL_FAILURE;
            }
            else {
                int hkdfHashSz = wolfSSL_EVP_MD_size(ctx->pkey->hkdfMd);
                if (hkdfHashSz <= 0) {
                    WOLFSSL_MSG("Failed to get block size for HKDF hash.");
                    return WOLFSSL_FAILURE;
                }
                /* Length of extract only is always the length of the hash. */
                *keylen = (size_t)hkdfHashSz;
            }
        }
        else if (ctx->pkey->hkdfMode == WOLFSSL_EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) {
            if (wc_HKDF_Expand((int)hkdfHashType, ctx->pkey->hkdfKey,
                               ctx->pkey->hkdfKeySz, ctx->pkey->hkdfInfo,
                               ctx->pkey->hkdfInfoSz, key,
                               (word32)*keylen) != 0) {
                WOLFSSL_MSG("wc_HKDF_Expand failed.");
                return WOLFSSL_FAILURE;
            }
        }
        else {
            WOLFSSL_MSG("Invalid HKDF mode.");
            return WOLFSSL_FAILURE;
        }
        break;
#endif /* HAVE_HKDF */
    default:
        WOLFSSL_MSG("Unknown key type");
        return WOLFSSL_FAILURE;
    }
    return WOLFSSL_SUCCESS;
}
#endif /* (!NO_DH && WOLFSSL_DH_EXTRA) || HAVE_ECC || HAVE_HKDF */

#ifdef HAVE_HKDF
int wolfSSL_EVP_PKEY_CTX_set_hkdf_md(WOLFSSL_EVP_PKEY_CTX* ctx,
                                     const WOLFSSL_EVP_MD* md)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_set_hkdf_md");

    if (ctx == NULL || ctx->pkey == NULL || md == NULL) {
        WOLFSSL_MSG("Bad argument.");
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS) {
        ctx->pkey->hkdfMd = md;
    }

    WOLFSSL_LEAVE("wolfSSL_EVP_PKEY_CTX_set_hkdf_md", ret);

    return ret;
}

int wolfSSL_EVP_PKEY_CTX_set1_hkdf_salt(WOLFSSL_EVP_PKEY_CTX* ctx,
                                        const byte* salt, int saltSz)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_set1_hkdf_salt");

    if (ctx == NULL || ctx->pkey == NULL || saltSz < 0) {
        WOLFSSL_MSG("Bad argument.");
        ret = WOLFSSL_FAILURE;
    }
    if (ret == WOLFSSL_SUCCESS && ctx->pkey->type != WC_EVP_PKEY_HKDF) {
        WOLFSSL_MSG("WOLFSSL_EVP_PKEY type is not HKDF.");
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS && salt != NULL && saltSz > 0) {
        XFREE(ctx->pkey->hkdfSalt, NULL, DYNAMIC_TYPE_SALT);
        ctx->pkey->hkdfSalt = (byte*)XMALLOC((size_t)saltSz, NULL,
            DYNAMIC_TYPE_SALT);
        if (ctx->pkey->hkdfSalt == NULL) {
            WOLFSSL_MSG("Failed to allocate HKDF salt buffer.");
            ret = WOLFSSL_FAILURE;
        }
        else {
            XMEMCPY(ctx->pkey->hkdfSalt, salt, (size_t)saltSz);
            ctx->pkey->hkdfSaltSz = (word32)saltSz;
        }
    }

    WOLFSSL_LEAVE("wolfSSL_EVP_PKEY_CTX_set1_hkdf_salt", ret);

    return ret;
}

int wolfSSL_EVP_PKEY_CTX_set1_hkdf_key(WOLFSSL_EVP_PKEY_CTX* ctx,
                                       const byte* key, int keySz)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_set1_hkdf_key");

    if (ctx == NULL || ctx->pkey == NULL || key == NULL || keySz <= 0) {
        WOLFSSL_MSG("Bad argument.");
        ret = WOLFSSL_FAILURE;
    }
    if (ret == WOLFSSL_SUCCESS && ctx->pkey->type != WC_EVP_PKEY_HKDF) {
        WOLFSSL_MSG("WOLFSSL_EVP_PKEY type is not HKDF.");
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS) {
        if (ctx->pkey->hkdfKey != NULL && ctx->pkey->hkdfKeySz > 0) {
            ForceZero(ctx->pkey->hkdfKey, ctx->pkey->hkdfKeySz);
        }
        XFREE(ctx->pkey->hkdfKey, NULL, DYNAMIC_TYPE_KEY);
        ctx->pkey->hkdfKey = (byte*)XMALLOC((size_t)keySz, NULL,
            DYNAMIC_TYPE_KEY);
        if (ctx->pkey->hkdfKey == NULL) {
            WOLFSSL_MSG("Failed to allocate HKDF key buffer.");
            ret = WOLFSSL_FAILURE;
        }
        else {
            XMEMCPY(ctx->pkey->hkdfKey, key, (size_t)keySz);
            ctx->pkey->hkdfKeySz = (word32)keySz;
        }
    }

    WOLFSSL_LEAVE("wolfSSL_EVP_PKEY_CTX_set1_hkdf_key", ret);

    return ret;
}

int wolfSSL_EVP_PKEY_CTX_add1_hkdf_info(WOLFSSL_EVP_PKEY_CTX* ctx,
                                        const byte* info, int infoSz)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_add1_hkdf_info");

    if (ctx == NULL || ctx->pkey == NULL || infoSz < 0) {
        WOLFSSL_MSG("Bad argument.");
        ret = WOLFSSL_FAILURE;
    }
    if (ret == WOLFSSL_SUCCESS && ctx->pkey->type != WC_EVP_PKEY_HKDF) {
        WOLFSSL_MSG("WOLFSSL_EVP_PKEY type is not HKDF.");
        ret = WOLFSSL_FAILURE;
    }
    if (ret == WOLFSSL_SUCCESS && info != NULL && infoSz > 0 &&
            ctx->pkey->hkdfInfoSz > (WOLFSSL_MAX_32BIT - (word32)infoSz)) {
        WOLFSSL_MSG("HKDF info length overflow.");
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS && info != NULL && infoSz > 0) {
        unsigned char* p;
        /* If there's already info in the buffer, append. */
    #ifdef WOLFSSL_NO_REALLOC
        p = (byte*)XMALLOC((size_t)(ctx->pkey->hkdfInfoSz + (word32)infoSz), NULL,
            DYNAMIC_TYPE_INFO);
        if (p != NULL) {
            XMEMCPY(p, ctx->pkey->hkdfInfo, (size_t)ctx->pkey->hkdfInfoSz);
            XFREE(ctx->pkey->hkdfInfo, NULL, DYNAMIC_TYPE_INFO);
            ctx->pkey->hkdfInfo = NULL;
        }
    #else
        p = (byte*)XREALLOC(ctx->pkey->hkdfInfo,
            (size_t)(ctx->pkey->hkdfInfoSz + (word32)infoSz), NULL,
            DYNAMIC_TYPE_INFO);
    #endif
        if (p == NULL) {
            WOLFSSL_MSG("Failed to reallocate larger HKDF info buffer.");
            ret = WOLFSSL_FAILURE;
        }
        else {
            ctx->pkey->hkdfInfo = p;
            XMEMCPY(ctx->pkey->hkdfInfo + ctx->pkey->hkdfInfoSz, info,
                    (size_t)infoSz);
            ctx->pkey->hkdfInfoSz += (word32)infoSz;
        }
    }

    WOLFSSL_LEAVE("wolfSSL_EVP_PKEY_CTX_add1_hkdf_info", ret);

    return ret;
}

int wolfSSL_EVP_PKEY_CTX_hkdf_mode(WOLFSSL_EVP_PKEY_CTX* ctx, int mode)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_hkdf_mode");

    if (ctx == NULL || ctx->pkey == NULL) {
        WOLFSSL_MSG("Bad argument.");
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS &&
        mode != WOLFSSL_EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND &&
        mode != WOLFSSL_EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY &&
        mode != WOLFSSL_EVP_PKEY_HKDEF_MODE_EXPAND_ONLY)
    {
        WOLFSSL_MSG("Invalid HKDF mode.");
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS) {
        ctx->pkey->hkdfMode = mode;
    }

    WOLFSSL_LEAVE("wolfSSL_EVP_PKEY_CTX_hkdf_mode", ret);

    return ret;
}
#endif /* HAVE_HKDF */

/* Uses the WOLFSSL_EVP_PKEY_CTX to decrypt a buffer.
 *
 * ctx    EVP_PKEY context of operation.
 * out    Decrypted output buffer. If NULL, puts the maximum output buffer size
          in outLen and returns success.
 * outLen If out is NULL, see above. If out is non-NULL, on input outLen holds
 *        the size of out. On output holds the length of actual decryption.
 * in     Encrypted input buffer.
 * inLen  Length of encrypted data.
 *
 * Returns WOLFSSL_SUCCESS on success and WOLFSSL_FAILURE on failure.
 */
int wolfSSL_EVP_PKEY_decrypt(WOLFSSL_EVP_PKEY_CTX *ctx,
                     unsigned char *out, size_t *outLen,
                     const unsigned char *in, size_t inLen)
{
    int len = 0;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_decrypt");

    if (ctx == NULL || ctx->pkey == NULL) {
        WOLFSSL_MSG("Bad parameter.");
        return 0;
    }

    if (ctx->op != WC_EVP_PKEY_OP_DECRYPT) {
        WOLFSSL_MSG("ctx->op must be set to WC_EVP_PKEY_OP_DECRYPT. Use "
            "wolfSSL_EVP_PKEY_decrypt_init.");
        return WOLFSSL_FAILURE;
    }

    (void)out;
    (void)outLen;
    (void)in;
    (void)inLen;
    (void)len;

    switch (ctx->pkey->type) {
#if !defined(NO_RSA)
    case WC_EVP_PKEY_RSA:
    {
        int rsaSz;

        if (ctx->pkey->rsa == NULL) {
            WOLFSSL_MSG("Internal wolfCrypt RSA object is NULL.");
            return WOLFSSL_FAILURE;
        }
        if (outLen == NULL) {
            WOLFSSL_MSG("outLen is NULL.");
            return WOLFSSL_FAILURE;
        }
        rsaSz = wolfSSL_RSA_size(ctx->pkey->rsa);
        if (rsaSz <= 0) {
            WOLFSSL_MSG("Error getting RSA size.");
            return WOLFSSL_FAILURE;
        }

        if (out == NULL) {
            *outLen = (size_t)rsaSz;
            return WOLFSSL_SUCCESS;
        }

        /* wolfSSL_RSA_private_decrypt() writes into a buffer of RSA_size()
         * bytes. */
        if (*outLen < (size_t)rsaSz) {
            WOLFSSL_MSG("Output buffer too small.");
            return WOLFSSL_FAILURE;
        }

        len = wolfSSL_RSA_private_decrypt((int)inLen, (unsigned char*)in, out,
              ctx->pkey->rsa, ctx->padding);
        if (len < 0) break;
        else {
            *outLen = (size_t)len;
            return WOLFSSL_SUCCESS;
        }
    }
#endif /* NO_RSA */

    case WC_EVP_PKEY_EC:
        WOLFSSL_MSG("WC_EVP_PKEY_EC not implemented.");
        FALL_THROUGH;
    default:
        break;
    }

    return WOLFSSL_FAILURE;
}


/* Initialize a WOLFSSL_EVP_PKEY_CTX structure for decryption
 *
 * ctx    WOLFSSL_EVP_PKEY_CTX structure to use with decryption
 *
 * Returns WOLFSSL_FAILURE on failure and WOLFSSL_SUCCESS on success
 */
int wolfSSL_EVP_PKEY_decrypt_init(WOLFSSL_EVP_PKEY_CTX *ctx)
{
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_decrypt_init");
    if (ctx == NULL || ctx->pkey == NULL) return WOLFSSL_FAILURE;
    switch (ctx->pkey->type) {
    case WC_EVP_PKEY_RSA:
        ctx->op = WC_EVP_PKEY_OP_DECRYPT;
        return WOLFSSL_SUCCESS;
    case WC_EVP_PKEY_EC:
        WOLFSSL_MSG("not implemented");
        FALL_THROUGH;
    default:
        break;
    }
    return WOLFSSL_FAILURE;
}


/* Uses the WOLFSSL_EVP_PKEY_CTX to encrypt a buffer.
 *
 * ctx    EVP_PKEY context of operation.
 * out    Encrypted output buffer. If NULL, puts the maximum output buffer size
 *        in outlen and returns success.
 * outLen If out is NULL, see above. If out is non-NULL, on input outLen holds
 *        the size of out. On output holds the length of actual encryption.
 * in     Plaintext input buffer.
 * inLen  Length of plaintext.
 *
 * Returns WOLFSSL_SUCCESS on success and WOLFSSL_FAILURE on failure.
 */
int wolfSSL_EVP_PKEY_encrypt(WOLFSSL_EVP_PKEY_CTX *ctx,
                     unsigned char *out, size_t *outLen,
                     const unsigned char *in, size_t inLen)
{
    int len = 0;
#if !defined(NO_RSA)
    int rsaSz;
#endif

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_encrypt");

    if (ctx == NULL || ctx->pkey == NULL) {
        WOLFSSL_MSG("Bad parameter.");
        return 0;
    }

    if (ctx->op != WC_EVP_PKEY_OP_ENCRYPT) {
        WOLFSSL_MSG("ctx->op must be set to WC_EVP_PKEY_OP_ENCRYPT. Use "
            "wolfSSL_EVP_PKEY_encrypt_init.");
        return WOLFSSL_FAILURE;
    }

    (void)out;
    (void)outLen;
    (void)in;
    (void)inLen;
    (void)len;

    switch (ctx->pkey->type) {
#if !defined(NO_RSA)
    case WC_EVP_PKEY_RSA:
        if (ctx->pkey->rsa == NULL) {
            WOLFSSL_MSG("Internal wolfCrypt RSA object is NULL.");
            return WOLFSSL_FAILURE;
        }
        if (outLen == NULL) {
            WOLFSSL_MSG("outLen is NULL.");
            return WOLFSSL_FAILURE;
        }
        rsaSz = wolfSSL_RSA_size(ctx->pkey->rsa);
        if (rsaSz <= 0) {
            WOLFSSL_MSG("Error getting RSA size.");
            return WOLFSSL_FAILURE;
        }

        if (out == NULL) {
            *outLen = (size_t)rsaSz;
            return WOLFSSL_SUCCESS;
        }

        if (*outLen < (size_t)rsaSz) {
            WOLFSSL_MSG("Output buffer too small.");
            return WOLFSSL_FAILURE;
        }

        len = wolfSSL_RSA_public_encrypt((int)inLen, (unsigned char *)in, out,
                  ctx->pkey->rsa, ctx->padding);
        if (len < 0)
            break;
        else {
            *outLen = (size_t)len;
            return WOLFSSL_SUCCESS;
        }
#endif /* NO_RSA */

    case WC_EVP_PKEY_EC:
        WOLFSSL_MSG("WC_EVP_PKEY_EC not implemented");
        FALL_THROUGH;
    default:
        break;
    }

    return WOLFSSL_FAILURE;
}


/* Initialize a WOLFSSL_EVP_PKEY_CTX structure to encrypt data
 *
 * ctx    WOLFSSL_EVP_PKEY_CTX structure to use with encryption
 *
 * Returns WOLFSSL_FAILURE on failure and WOLFSSL_SUCCESS on success
 */
int wolfSSL_EVP_PKEY_encrypt_init(WOLFSSL_EVP_PKEY_CTX *ctx)
{
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_encrypt_init");
    if (ctx == NULL || ctx->pkey == NULL) return WOLFSSL_FAILURE;

    switch (ctx->pkey->type) {
    case WC_EVP_PKEY_RSA:
        ctx->op = WC_EVP_PKEY_OP_ENCRYPT;
        return WOLFSSL_SUCCESS;
    case WC_EVP_PKEY_EC:
        WOLFSSL_MSG("not implemented");
        FALL_THROUGH;
    default:
        break;
    }
    return WOLFSSL_FAILURE;
}
/******************************************************************************
* wolfSSL_EVP_PKEY_sign_init -  initializes a public key algorithm context for
* a signing operation.
*
* RETURNS:
* returns WOLFSSL_SUCCESS on success, otherwise returns -2
*/
int wolfSSL_EVP_PKEY_sign_init(WOLFSSL_EVP_PKEY_CTX *ctx)
{
    int ret = -2;

    WOLFSSL_MSG("wolfSSL_EVP_PKEY_sign_init");
    if (!ctx  || !ctx->pkey)
        return ret;

    switch (ctx->pkey->type) {
#if !defined(NO_RSA)
        case WC_EVP_PKEY_RSA:
            ctx->op = WC_EVP_PKEY_OP_SIGN;
            ret = WOLFSSL_SUCCESS;
            break;
#endif /* NO_RSA */

#ifndef NO_DSA
        case WC_EVP_PKEY_DSA:
            ctx->op = WC_EVP_PKEY_OP_SIGN;
            ret = WOLFSSL_SUCCESS;
            break;
#endif /* NO_DSA */

#ifdef HAVE_ECC
        case WC_EVP_PKEY_EC:
            ctx->op = WC_EVP_PKEY_OP_SIGN;
            ret = WOLFSSL_SUCCESS;
            break;
#endif /* HAVE_ECC */

        default:
            ret = -2;
    }
    return ret;
}
/******************************************************************************
* wolfSSL_EVP_PKEY_sign - performs a public key signing operation using ctx
* The data to be signed should be hashed since the function does not hash the data.
*
* RETURNS:
* returns WOLFSSL_SUCCESS on success, otherwise returns WOLFSSL_FAILURE
*/

int wolfSSL_EVP_PKEY_sign(WOLFSSL_EVP_PKEY_CTX *ctx, unsigned char *sig,
                        size_t *siglen, const unsigned char *tbs, size_t tbslen)
{
    WOLFSSL_MSG("wolfSSL_EVP_PKEY_sign");

    if (!ctx || ctx->op != WC_EVP_PKEY_OP_SIGN || !ctx->pkey || !siglen)
        return WOLFSSL_FAILURE;

    (void)sig;
    (void)siglen;
    (void)tbs;
    (void)tbslen;

    switch (ctx->pkey->type) {
#ifndef NO_RSA
    case WC_EVP_PKEY_RSA: {
        unsigned int usiglen = (unsigned int)*siglen;
        if (!sig) {
            int len;
            if (!ctx->pkey->rsa)
                return WOLFSSL_FAILURE;
            len = wc_RsaEncryptSize((RsaKey*)ctx->pkey->rsa->internal);
            if (len < 0)
                return WOLFSSL_FAILURE;
            *siglen = (size_t)len;
            return WOLFSSL_SUCCESS;
        }

        if (wolfSSL_RSA_sign_mgf(wolfSSL_EVP_MD_type(ctx->md), tbs,
            (unsigned int)tbslen, sig, &usiglen, ctx->pkey->rsa, 1,
            ctx->padding, wolfSSL_EVP_MD_type(ctx->mgf1_md), ctx->saltlen
        ) != WOLFSSL_SUCCESS) {
            return WOLFSSL_FAILURE;
        }
        *siglen = (size_t)usiglen;
        return WOLFSSL_SUCCESS;
    }
#endif /* !NO_RSA */

#ifndef NO_DSA
    case WC_EVP_PKEY_DSA: {
        int bytes;
        int ret;
        if (!ctx->pkey->dsa)
            return WOLFSSL_FAILURE;
        bytes = wolfSSL_BN_num_bytes(ctx->pkey->dsa->q);
        if (bytes == WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
            return WOLFSSL_FAILURE;
        bytes *= 2;
        if (!sig) {
            *siglen = (size_t)bytes;
            return WOLFSSL_SUCCESS;
        }
        if ((int)*siglen < bytes)
            return WOLFSSL_FAILURE;
        /* wolfssl_local_dsa_do_sign() takes the length as an int, and wolfCrypt
         * rejects anything longer than this anyway. */
        if (tbslen > WC_MAX_DIGEST_SIZE)
            return WOLFSSL_FAILURE;
        ret = wolfssl_local_dsa_do_sign(tbs, (int)tbslen, sig, ctx->pkey->dsa);
        /* wolfssl_local_dsa_do_sign() can return WOLFSSL_FATAL_ERROR */
        if (ret != WOLFSSL_SUCCESS)
            return ret;
        if (bytes == WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
            return WOLFSSL_FAILURE;
        *siglen = (size_t)bytes;
        return WOLFSSL_SUCCESS;
    }
#endif /* NO_DSA */

#ifdef HAVE_ECC
    case WC_EVP_PKEY_EC: {
        int ret;
        WOLFSSL_ECDSA_SIG *ecdsaSig;
        if (!sig) {
            WOLFSSL_EC_KEY *key = ctx->pkey->ecc;
            ecc_key* eckey;
            if (!key)
                return WOLFSSL_FAILURE;
            /* set internal key if not done */
            if (key->inSet == 0 && SetECKeyInternal(key) != WOLFSSL_SUCCESS)
                return WOLFSSL_FAILURE;
            eckey = (ecc_key*)ctx->pkey->ecc->internal;
            if (!eckey)
                return WOLFSSL_FAILURE;
            ret = wc_ecc_sig_size(eckey);
            if (ret == 0)
                return WOLFSSL_FAILURE;
            *siglen = (size_t)ret;
            return WOLFSSL_SUCCESS;
        }
        ecdsaSig = wolfSSL_ECDSA_do_sign(tbs, (int)tbslen, ctx->pkey->ecc);
        if (ecdsaSig == NULL)
            return WOLFSSL_FAILURE;
        ret = wolfSSL_i2d_ECDSA_SIG(ecdsaSig, NULL);
        if (ret == 0 || ret > (int)*siglen) {
            wolfSSL_ECDSA_SIG_free(ecdsaSig);
            return WOLFSSL_FAILURE;
        }
        ret = wolfSSL_i2d_ECDSA_SIG(ecdsaSig, &sig);
        wolfSSL_ECDSA_SIG_free(ecdsaSig);
        if (ret == 0)
            return WOLFSSL_FAILURE;
        *siglen = (size_t)ret;
        return WOLFSSL_SUCCESS;
    }
#endif /* HAVE_ECC */

    default:
        break;
    }
    return WOLFSSL_FAILURE;
}

/******************************************************************************
* wolfSSL_EVP_PKEY_verify_init - initializes a public key algorithm context for
* a verification operation.
*
* RETURNS:
* returns WOLFSSL_SUCCESS on success, WOLFSSL_FAILURE on failure. In particular
* a return value of -2 indicates the operation is not supported by the public
* key algorithm.
*/

int wolfSSL_EVP_PKEY_verify_init(WOLFSSL_EVP_PKEY_CTX *ctx)
{
    WOLFSSL_MSG("wolfSSL_EVP_PKEY_verify_init");

    if (!ctx || !ctx->pkey)
        return WOLFSSL_FAILURE;

    switch (ctx->pkey->type) {
#if !defined(NO_RSA)
        case WC_EVP_PKEY_RSA:
            ctx->op = WC_EVP_PKEY_OP_VERIFY;
            return WOLFSSL_SUCCESS;
#endif /* NO_RSA */

#ifndef NO_DSA
        case WC_EVP_PKEY_DSA:
            ctx->op = WC_EVP_PKEY_OP_VERIFY;
            return WOLFSSL_SUCCESS;
#endif /* NO_DSA */

#ifdef HAVE_ECC
        case WC_EVP_PKEY_EC:
            ctx->op = WC_EVP_PKEY_OP_VERIFY;
            return WOLFSSL_SUCCESS;
#endif /* HAVE_ECC */

        default:
            return -2;
    }
}

/******************************************************************************
* wolfSSL_EVP_PKEY_verify - verifies a signature using ctx
*
* RETURNS:
* returns WOLFSSL_SUCCESS on success, WOLFSSL_FAILURE on failure. In particular
* a return value of -2 indicates the operation is not supported by the public
* key algorithm.
*/

int wolfSSL_EVP_PKEY_verify(WOLFSSL_EVP_PKEY_CTX *ctx, const unsigned char *sig,
                            size_t siglen, const unsigned char *tbs,
                            size_t tbslen)
{
    WOLFSSL_MSG("wolfSSL_EVP_PKEY_verify");

    if (!ctx || ctx->op != WC_EVP_PKEY_OP_VERIFY || !ctx->pkey)
        return WOLFSSL_FAILURE;

    switch (ctx->pkey->type) {
#ifndef NO_RSA
    case WC_EVP_PKEY_RSA:
        return wolfSSL_RSA_verify_mgf(wolfSSL_EVP_MD_type(ctx->md), tbs,
            (unsigned int)tbslen, sig, (unsigned int)siglen, ctx->pkey->rsa,
            ctx->padding, wolfSSL_EVP_MD_type(ctx->mgf1_md), ctx->saltlen);
#endif /* !NO_RSA */

#ifndef NO_DSA
     case WC_EVP_PKEY_DSA: {
        int dsacheck = 0;
        int bytes;
        if (!ctx->pkey->dsa || tbslen < WC_SHA_DIGEST_SIZE)
            return WOLFSSL_FAILURE;
        bytes = wolfSSL_BN_num_bytes(ctx->pkey->dsa->q);
        if (bytes <= 0 || siglen < (size_t)bytes * 2)
            return WOLFSSL_FAILURE;
        /* wolfssl_local_dsa_do_verify() takes the length as an int, and wolfCrypt
         * rejects anything longer than this anyway. */
        if (tbslen > WC_MAX_DIGEST_SIZE)
            return WOLFSSL_FAILURE;
        if (wolfssl_local_dsa_do_verify(tbs, (int)tbslen, (unsigned char *)sig,
            ctx->pkey->dsa, &dsacheck) != WOLFSSL_SUCCESS || dsacheck != 1)
            return WOLFSSL_FAILURE;
        return WOLFSSL_SUCCESS;
     }
#endif /* NO_DSA */

#ifdef HAVE_ECC
    case WC_EVP_PKEY_EC: {
        int ret;
        WOLFSSL_ECDSA_SIG *ecdsaSig = wolfSSL_d2i_ECDSA_SIG(
            NULL, (const unsigned char **)&sig, (long)siglen);
        if (ecdsaSig == NULL)
            return WOLFSSL_FAILURE;
        ret = wolfSSL_ECDSA_do_verify(tbs, (int)tbslen, ecdsaSig,
            ctx->pkey->ecc);
        wolfSSL_ECDSA_SIG_free(ecdsaSig);
        return ret;
    }
#endif /* HAVE_ECC */

    default:
        return -2;
    }
}

/* Get the size in bits for WOLFSSL_EVP_PKEY key
 *
 * pkey WOLFSSL_EVP_PKEY structure to get key size of
 *
 * returns the size in bits of key on success
 */
int wolfSSL_EVP_PKEY_bits(const WOLFSSL_EVP_PKEY *pkey)
{
    int ret = 0;

    if (pkey == NULL)
        return 0;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_bits");

    switch (pkey->type) {
#ifndef NO_RSA
    case WC_EVP_PKEY_RSA:
        ret = (int)wolfSSL_RSA_size((const WOLFSSL_RSA*)(pkey->rsa));
        break;
#endif /* !NO_RSA */

#ifndef NO_DSA
    case WC_EVP_PKEY_DSA:
        if (pkey->dsa == NULL ||
                (!pkey->dsa->exSet &&
                        SetDsaExternal(pkey->dsa) != WOLFSSL_SUCCESS))
            break;
        ret = wolfSSL_BN_num_bytes(pkey->dsa->p);
        break;
#endif

#ifdef HAVE_ECC
    case WC_EVP_PKEY_EC:
        if (pkey->ecc == NULL || pkey->ecc->internal == NULL) {
            WOLFSSL_MSG("No ECC key has been set");
            break;
        }
        ret = wc_ecc_size((ecc_key*)(pkey->ecc->internal));
        break;
#endif /* HAVE_ECC */

    default:
        break;
    }
    return ret > 0 ? ret * 8 : 0;
}


int wolfSSL_EVP_PKEY_paramgen_init(WOLFSSL_EVP_PKEY_CTX *ctx)
{
    (void)ctx;
    return WOLFSSL_SUCCESS;
}

int wolfSSL_EVP_PKEY_CTX_set_ec_paramgen_curve_nid(WOLFSSL_EVP_PKEY_CTX *ctx,
        int nid)
{
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_CTX_set_ec_paramgen_curve_nid");
#ifdef HAVE_ECC
    if (ctx != NULL && ctx->pkey != NULL && ctx->pkey->type == WC_EVP_PKEY_EC) {
        ctx->curveNID = nid;
        return WOLFSSL_SUCCESS;
    }
    else
#endif
    {
#ifndef HAVE_ECC
        (void)ctx;
        (void)nid;
        WOLFSSL_MSG("Support not compiled in");
#else
        WOLFSSL_MSG("Bad parameter");
#endif
        return WOLFSSL_FAILURE;
    }
}

int wolfSSL_EVP_PKEY_paramgen(WOLFSSL_EVP_PKEY_CTX* ctx,
                              WOLFSSL_EVP_PKEY** pkey)
{
    int ret = WOLFSSL_SUCCESS;
    int ownPkey = 0;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_paramgen");

    if (ctx == NULL || pkey == NULL) {
        WOLFSSL_MSG("Bad parameter");
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS && *pkey == NULL) {
        /* Only ECC is supported currently. */
        if (ctx->pkey == NULL || ctx->pkey->type != WC_EVP_PKEY_EC) {
            WOLFSSL_MSG("Key not set or key type not supported.");
            ret = WOLFSSL_FAILURE;
        }
        else {
            *pkey = wolfSSL_EVP_PKEY_new();
            if (*pkey == NULL) {
                WOLFSSL_MSG("Failed to create WOLFSSL_EVP_PKEY.");
                ret = WOLFSSL_FAILURE;
            }
            else {
                (*pkey)->type = ctx->pkey->type;
                ownPkey = 1;
            }
        }
    }
    if (ret == WOLFSSL_SUCCESS) {
        switch ((*pkey)->type) {
        #ifdef HAVE_ECC
            /* For ECC parameter generation we just need to set the group, which
             * wolfSSL_EC_KEY_new_by_curve_name will do. */
            case WC_EVP_PKEY_EC:
                (*pkey)->ecc = wolfSSL_EC_KEY_new_by_curve_name(ctx->curveNID);
                if ((*pkey)->ecc == NULL) {
                    WOLFSSL_MSG("Failed to create WOLFSSL_EC_KEY.");
                    ret = WOLFSSL_FAILURE;
                }
                else {
                    (*pkey)->ownEcc = 1;
                }
                break;
        #endif
            default:
                ret = WOLFSSL_FAILURE;
                break;
        }
    }

    if (ret != WOLFSSL_SUCCESS && ownPkey) {
        wolfSSL_EVP_PKEY_free(*pkey);
        *pkey = NULL;
    }

    WOLFSSL_LEAVE("wolfSSL_EVP_PKEY_paramgen", ret);

    return ret;
}

/* wolfSSL only supports writing out named curves so no need to store the flag.
 * In short, it is preferred to write out the name of the curve chosen instead
 * of the explicit parameters.
 * The difference is nicely explained and illustrated in section
 * "ECDH and Named Curves" of
 * https://wiki.openssl.org/index.php/Elliptic_Curve_Diffie_Hellman */
int wolfSSL_EVP_PKEY_CTX_set_ec_param_enc(WOLFSSL_EVP_PKEY_CTX *ctx,
        int flag)
{
    (void)ctx;
    (void)flag;
    return WOLFSSL_SUCCESS;
}

int wolfSSL_EVP_PKEY_keygen_init(WOLFSSL_EVP_PKEY_CTX *ctx)
{
    (void)ctx;
    return WOLFSSL_SUCCESS;
}

#ifdef HAVE_ECC
static int ECC_populate_EVP_PKEY(WOLFSSL_EVP_PKEY* pkey, WOLFSSL_EC_KEY *key);
#endif
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_TO_DER)
static int PopulateRSAEvpPkeyDer(WOLFSSL_EVP_PKEY *pkey);
#endif

#if defined(HAVE_CURVE25519) || defined(HAVE_CURVE448) || \
    (defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_EXPORT) && \
     defined(HAVE_ED25519_MAKE_KEY))
/* Drop the cached encoding an EVP_PKEY was built from.
 *
 * The getters prefer a cached raw or DER encoding over the key object, so one
 * left from the key being replaced would report a private key from the
 * encoding and a public key from the new object.  Nothing needs the cache -
 * X25519, X448 and Ed25519 export from the object, and RSA and EC rebuild
 * their encoding rather than coming through here.
 *
 * @param [in, out] pkey  Key whose cached encoding is no longer valid.
 */
static void wolfssl_evp_pkey_drop_encoding(WOLFSSL_EVP_PKEY* pkey)
{
    if (pkey->pkey.ptr != NULL) {
        if (pkey->pkey_sz > 0) {
            ForceZero(pkey->pkey.ptr, (word32)pkey->pkey_sz);
        }
        XFREE(pkey->pkey.ptr, pkey->heap, DYNAMIC_TYPE_PUBLIC_KEY);
        pkey->pkey.ptr = NULL;
    }
    pkey->pkey_sz = 0;
    pkey->isRaw = 0;
    /* A header size left over from the discarded encoding would make the
     * export paths slice bytes off whatever replaces it. */
    pkey->pkcs8HeaderSz = 0;
}
#endif

int wolfSSL_EVP_PKEY_keygen(WOLFSSL_EVP_PKEY_CTX *ctx,
  WOLFSSL_EVP_PKEY **ppkey)
{
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    int ownPkey = 0;
    WOLFSSL_EVP_PKEY* pkey;
#if defined(WOLFSSL_KEY_GEN) && !defined(NO_RSA)
    WOLFSSL_RSA* rsaTmp;
#endif
#if !defined(NO_DH) && (!defined(HAVE_FIPS) || FIPS_VERSION_GT(2,0))
    WOLFSSL_DH* dhTmp;
#endif

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_keygen");

    if (ctx == NULL || ppkey == NULL) {
        return WOLFSSL_FAILURE;
    }

    pkey = *ppkey;
    if (pkey == NULL) {
        if (ctx->pkey == NULL ||
                (ctx->pkey->type != WC_EVP_PKEY_EC &&
                 ctx->pkey->type != WC_EVP_PKEY_RSA &&
            #ifdef HAVE_CURVE25519
                 ctx->pkey->type != WC_EVP_PKEY_X25519 &&
            #endif
            #ifdef HAVE_CURVE448
                 ctx->pkey->type != WC_EVP_PKEY_X448 &&
            #endif
            #if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_EXPORT) && \
                defined(HAVE_ED25519_MAKE_KEY)
                 ctx->pkey->type != WC_EVP_PKEY_ED25519 &&
            #endif
                 ctx->pkey->type != WC_EVP_PKEY_DH)) {
            WOLFSSL_MSG("Key not set or key type not supported");
            return WOLFSSL_FAILURE;
        }
        pkey = wolfSSL_EVP_PKEY_new();
        if (pkey == NULL) {
            return MEMORY_E;
        }
        ownPkey = 1;
        pkey->type = ctx->pkey->type;
    }

    switch (pkey->type) {
#if defined(WOLFSSL_KEY_GEN) && !defined(NO_RSA)
        case WC_EVP_PKEY_RSA:
            rsaTmp = wolfSSL_RSA_generate_key(ctx->nbits, WC_RSA_EXPONENT,
                NULL, NULL);
            if (rsaTmp != NULL) {
                if (pkey->rsa != NULL && pkey->ownRsa == 1)
                    wolfSSL_RSA_free(pkey->rsa);
                pkey->rsa = rsaTmp;
                pkey->ownRsa = 1;
                /* PopulateRSAEvpPkeyDer() wraps the encoding in PKCS#8 only
                 * when the RSA key carries a header size, so take the new
                 * key's value. A size left over from a wrapped predecessor
                 * would make the export paths slice bytes off the encoding. */
                pkey->pkcs8HeaderSz = rsaTmp->pkcs8HeaderSz;
                ret = PopulateRSAEvpPkeyDer(pkey);
            }
            break;
#endif
#ifdef HAVE_ECC
        case WC_EVP_PKEY_EC:
            /* pkey->ecc may not be NULL, if, for example, it was populated by a
             * prior call to wolfSSL_EVP_PKEY_paramgen. */
            if (pkey->ecc == NULL) {
                pkey->ecc = wolfSSL_EC_KEY_new_by_curve_name(ctx->curveNID);
                /* Ownership is claimed where the key is created. Claiming it
                 * for a key that was already on the pkey would hand the free
                 * to a second owner. */
                if (pkey->ecc != NULL)
                    pkey->ownEcc = 1;
            }
            if (pkey->ecc) {
                ret = wolfSSL_EC_KEY_generate_key(pkey->ecc);
                if (ret == WOLFSSL_SUCCESS) {
                    if (ECC_populate_EVP_PKEY(pkey, pkey->ecc) != WOLFSSL_SUCCESS)
                        ret = WOLFSSL_FAILURE;
                }
            }
            break;
#endif
#if !defined(NO_DH) && (!defined(HAVE_FIPS) || FIPS_VERSION_GT(2,0))
        case WC_EVP_PKEY_DH:
            dhTmp = wolfSSL_DH_new();
            if (dhTmp != NULL) {
                /* A caller supplied pkey may already carry a DH object, so
                 * release it rather than overwrite the only reference to it. */
                if (pkey->dh != NULL && pkey->ownDh == 1)
                    wolfSSL_DH_free(pkey->dh);
                pkey->dh = dhTmp;
                pkey->ownDh = 1;
                /* load DH params from CTX */
                ret = wolfSSL_DH_LoadDer(pkey->dh,
                        (const unsigned char*)ctx->pkey->pkey.ptr,
                        ctx->pkey->pkey_sz);
                if (ret == WOLFSSL_SUCCESS) {
                    ret = wolfSSL_DH_generate_key(pkey->dh);
                }
                if (ret == WOLFSSL_SUCCESS) {
                    /* copy private/public key from external to internal */
                    ret = SetDhInternal(pkey->dh);
                }
            }
            break;
#endif
#ifdef HAVE_CURVE25519
        case WC_EVP_PKEY_X25519:
            wolfssl_evp_pkey_drop_encoding(pkey);
            if (pkey->curve25519 == NULL) {
                pkey->curve25519 = (curve25519_key*)XMALLOC(
                    sizeof(curve25519_key), pkey->heap, DYNAMIC_TYPE_CURVE25519);
                if (pkey->curve25519 == NULL) {
                    ret = MEMORY_E;
                    break;
                }
                if (wc_curve25519_init_ex(pkey->curve25519, pkey->heap,
                        INVALID_DEVID) != 0) {
                    XFREE(pkey->curve25519, pkey->heap, DYNAMIC_TYPE_CURVE25519);
                    pkey->curve25519 = NULL;
                    break;
                }
            #ifdef WOLFSSL_CURVE25519_BLINDING
                /* Use the EVP_PKEY's RNG for scalar blinding on derive. */
                (void)wc_curve25519_set_rng(pkey->curve25519, &pkey->rng);
            #endif
                pkey->ownCurve25519 = 1;
            }
            /* Reuse the RNG already initialized on the EVP_PKEY. */
            if (wc_curve25519_make_key(&pkey->rng, CURVE25519_KEYSIZE,
                    pkey->curve25519) == 0) {
                ret = WOLFSSL_SUCCESS;
            }
            break;
#endif
#ifdef HAVE_CURVE448
        case WC_EVP_PKEY_X448:
            wolfssl_evp_pkey_drop_encoding(pkey);
            if (pkey->curve448 == NULL) {
                pkey->curve448 = (curve448_key*)XMALLOC(sizeof(curve448_key),
                    pkey->heap, DYNAMIC_TYPE_CURVE448);
                if (pkey->curve448 == NULL) {
                    ret = MEMORY_E;
                    break;
                }
                if (wc_curve448_init_ex(pkey->curve448, pkey->heap,
                        INVALID_DEVID) != 0) {
                    XFREE(pkey->curve448, pkey->heap, DYNAMIC_TYPE_CURVE448);
                    pkey->curve448 = NULL;
                    break;
                }
                pkey->ownCurve448 = 1;
            }
            /* Reuse the RNG already initialized on the EVP_PKEY. */
            if (wc_curve448_make_key(&pkey->rng, CURVE448_KEY_SIZE,
                    pkey->curve448) == 0) {
                ret = WOLFSSL_SUCCESS;
            }
            break;
#endif
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_EXPORT) && \
    defined(HAVE_ED25519_MAKE_KEY)
        case WC_EVP_PKEY_ED25519: {
            /* Only free a key THIS call allocated on the failure path; a
             * caller-supplied key (ownEd25519 already set) must survive. */
            int newEd25519 = 0;
            wolfssl_evp_pkey_drop_encoding(pkey);
            if (pkey->ed25519 == NULL) {
                pkey->ed25519 = wolfSSL_ED25519_new(pkey->heap, INVALID_DEVID);
                if (pkey->ed25519 == NULL) {
                    ret = MEMORY_E;
                    break;
                }
                pkey->ownEd25519 = 1;
                newEd25519 = 1;
            }
            /* Reuse the RNG already initialized on the EVP_PKEY. */
            if (wc_ed25519_make_key(&pkey->rng, ED25519_KEY_SIZE,
                    pkey->ed25519) == 0) {
                /* Cache the PKCS#8 PrivateKeyInfo DER so the EVP/SSL paths
                 * (use_PrivateKey, EVP_PKEY2PKCS8) can load and serialize the
                 * key, mirroring the state the decode path produces. */
                int edDerSz = wc_Ed25519PrivateKeyToDer(pkey->ed25519, NULL, 0);
                if (edDerSz > 0) {
                    /* DYNAMIC_TYPE_PUBLIC_KEY: the tag wolfSSL_EVP_PKEY_free()
                     * and the d2i path use for pkey.ptr. */
                    byte* edDer = (byte*)XMALLOC((size_t)edDerSz, pkey->heap,
                        DYNAMIC_TYPE_PUBLIC_KEY);
                    if (edDer != NULL) {
                        word32 hdrIdx = 0;
                        word32 hdrAlg = 0;
                        /* Locate the PKCS#8 header in the DER just built: its
                         * length marks pkey.ptr as PKCS#8-wrapped, exactly as
                         * d2i_evp_pkey() does on the decode path, and the
                         * i2d_PrivateKey / EVP_PKEY2PKCS8 paths rely on it.
                         * A blob we cannot parse back is unusable, so treat a
                         * failure here as a keygen failure rather than caching
                         * a DER whose pkcs8HeaderSz says "not PKCS#8". */
                        if (wc_Ed25519PrivateKeyToDer(pkey->ed25519, edDer,
                                (word32)edDerSz) == edDerSz &&
                                ToTraditionalInline_ex(edDer, &hdrIdx,
                                    (word32)edDerSz, &hdrAlg) >= 0) {
                            XFREE(pkey->pkey.ptr, pkey->heap,
                                DYNAMIC_TYPE_PUBLIC_KEY);
                            pkey->pkey.ptr = (char*)edDer;
                            pkey->pkey_sz = edDerSz;
                            pkey->pkcs8HeaderSz = (word16)hdrIdx;
                            pkey->isPriv = 1;
                            pkey->isRaw = 0;
                            ret = WOLFSSL_SUCCESS;
                        }
                        else {
                            ForceZero(edDer, (word32)edDerSz);
                            XFREE(edDer, pkey->heap, DYNAMIC_TYPE_PUBLIC_KEY);
                        }
                    }
                }
            }
            /* Do not leave a half-initialized object behind on a FAILURE
             * return.  wc_ed25519_make_key() has already overwritten (or, on
             * its own failure, cleared) whatever key the EVP_PKEY held, so any
             * cached DER now describes a key that is gone - drop it even for a
             * caller-supplied EVP_PKEY, where the key object itself must
             * survive because we did not allocate it. */
            if (ret != WOLFSSL_SUCCESS) {
                if (pkey->pkey.ptr != NULL) {
                    if (pkey->pkey_sz > 0) {
                        ForceZero(pkey->pkey.ptr, (word32)pkey->pkey_sz);
                    }
                    XFREE(pkey->pkey.ptr, pkey->heap, DYNAMIC_TYPE_PUBLIC_KEY);
                    pkey->pkey.ptr = NULL;
                }
                pkey->pkey_sz = 0;
                pkey->pkcs8HeaderSz = 0;
                if (newEd25519) {
                    wolfSSL_ED25519_free(pkey->ed25519);
                    pkey->ed25519 = NULL;
                    pkey->ownEd25519 = 0;
                }
            }
            break;
        }
#endif
        default:
            break;
    }

    if (ret != WOLFSSL_SUCCESS && ownPkey) {
        wolfSSL_EVP_PKEY_free(pkey);
        pkey = NULL;
    }

    *ppkey = pkey;

    return ret;
}

/* Get the maximum suitable size for the operations that can be done with pkey
 *
 * pkey WOLFSSL_EVP_PKEY structure to get key size of
 *
 * returns the recommended size of buffers
 */
int wolfSSL_EVP_PKEY_size(WOLFSSL_EVP_PKEY *pkey)
{
    if (pkey == NULL) return 0;
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_size");

    switch (pkey->type) {
#ifndef NO_RSA
    case WC_EVP_PKEY_RSA:
        return (int)wolfSSL_RSA_size((const WOLFSSL_RSA*)(pkey->rsa));
#endif /* !NO_RSA */

#ifndef NO_DSA
    case WC_EVP_PKEY_DSA:
        if (pkey->dsa == NULL ||
                (!pkey->dsa->exSet &&
                        SetDsaExternal(pkey->dsa) != WOLFSSL_SUCCESS))
            return WOLFSSL_FAILURE;
        return wolfSSL_BN_num_bytes(pkey->dsa->p);
#endif

#ifdef HAVE_ECC
    case WC_EVP_PKEY_EC:
        if (pkey->ecc == NULL || pkey->ecc->internal == NULL) {
            WOLFSSL_MSG("No ECC key has been set");
            break;
        }
        return wc_ecc_sig_size((ecc_key*)(pkey->ecc->internal));
#endif /* HAVE_ECC */

#ifdef HAVE_CURVE25519
    case WC_EVP_PKEY_X25519:
        return CURVE25519_KEYSIZE;
#endif

#ifdef HAVE_CURVE448
    case WC_EVP_PKEY_X448:
        return CURVE448_KEY_SIZE;
#endif

    default:
        break;
    }
    return 0;
}


int wolfSSL_EVP_PKEY_copy_parameters(WOLFSSL_EVP_PKEY *to,
        const WOLFSSL_EVP_PKEY *from)
{
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_copy_parameters");

    if (!to || !from) {
        WOLFSSL_MSG("Bad parameter");
        return WOLFSSL_FAILURE;
    }

    if (to->type == WC_EVP_PKEY_NONE) {
        to->type = from->type;
    }
    else if (to->type != from->type) {
        WOLFSSL_MSG("Different key types");
        return WOLFSSL_FAILURE;
    }

    switch(from->type) {
#ifdef HAVE_ECC
    case WC_EVP_PKEY_EC:
        if (from->ecc) {
            if (!to->ecc) {
                if ((to->ecc = wolfSSL_EC_KEY_new()) == NULL) {
                    WOLFSSL_MSG("wolfSSL_EC_KEY_new error");
                    return WOLFSSL_FAILURE;
                }
                to->ownEcc = 1;
            }
            to->ecc->group->curve_idx = from->ecc->group->curve_idx;
            to->ecc->group->curve_nid = from->ecc->group->curve_nid;
            to->ecc->group->curve_oid = from->ecc->group->curve_oid;
        }
        else {
            WOLFSSL_MSG("Missing ECC struct");
            return WOLFSSL_FAILURE;
        }
        break;
#endif
#ifndef NO_DSA
    case WC_EVP_PKEY_DSA:
        if (from->dsa) {
            WOLFSSL_BIGNUM* cpy;
            if (!to->dsa) {
                if ((to->dsa = wolfSSL_DSA_new()) == NULL) {
                    WOLFSSL_MSG("wolfSSL_DSA_new error");
                    return WOLFSSL_FAILURE;
                }
                to->ownDsa = 1;
            }

            /* free existing BIGNUMs if needed before copying over new */
            wolfSSL_BN_free(to->dsa->p);
            wolfSSL_BN_free(to->dsa->g);
            wolfSSL_BN_free(to->dsa->q);
            to->dsa->p = NULL;
            to->dsa->g = NULL;
            to->dsa->q = NULL;

            if (!(cpy = wolfSSL_BN_dup(from->dsa->p))) {
                WOLFSSL_MSG("wolfSSL_BN_dup error");
                return WOLFSSL_FAILURE;
            }
            to->dsa->p = cpy;
            if (!(cpy = wolfSSL_BN_dup(from->dsa->q))) {
                WOLFSSL_MSG("wolfSSL_BN_dup error");
                return WOLFSSL_FAILURE;
            }
            to->dsa->q = cpy;
            if (!(cpy = wolfSSL_BN_dup(from->dsa->g))) {
                WOLFSSL_MSG("wolfSSL_BN_dup error");
                return WOLFSSL_FAILURE;
            }
            to->dsa->g = cpy;
        }
        else {
            WOLFSSL_MSG("Missing DSA struct");
            return WOLFSSL_FAILURE;
        }
        break;
#endif
#ifndef NO_DH
    case WC_EVP_PKEY_DH:
        if (from->dh) {
            WOLFSSL_BIGNUM* cpy;
            if (!to->dh) {
                if ((to->dh = wolfSSL_DH_new()) == NULL) {
                    WOLFSSL_MSG("wolfSSL_DH_new error");
                    return WOLFSSL_FAILURE;
                }
                to->ownDh = 1;
            }

            /* free existing BIGNUMs if needed before copying over new */
            wolfSSL_BN_free(to->dh->p);
            wolfSSL_BN_free(to->dh->g);
            wolfSSL_BN_free(to->dh->q);
            to->dh->p = NULL;
            to->dh->g = NULL;
            to->dh->q = NULL;

            if (!(cpy = wolfSSL_BN_dup(from->dh->p))) {
                WOLFSSL_MSG("wolfSSL_BN_dup error, DH p");
                return WOLFSSL_FAILURE;
            }
            to->dh->p = cpy;
            if (!(cpy = wolfSSL_BN_dup(from->dh->g))) {
                WOLFSSL_MSG("wolfSSL_BN_dup error, DH g");
                return WOLFSSL_FAILURE;
            }
            to->dh->g = cpy;
            if (!(cpy = wolfSSL_BN_dup(from->dh->q))) {
                WOLFSSL_MSG("wolfSSL_BN_dup error, DH q");
                return WOLFSSL_FAILURE;
            }
            to->dh->q = cpy;
        }
        else {
            WOLFSSL_MSG("Missing DH struct");
            return WOLFSSL_FAILURE;
        }
        break;
#endif
#ifndef NO_RSA
    case WC_EVP_PKEY_RSA:
#endif
    default:
        WOLFSSL_MSG("Copy parameters not available for this key type");
        return WOLFSSL_FAILURE;
    }

    return WOLFSSL_SUCCESS;
}

#ifndef NO_WOLFSSL_STUB
int wolfSSL_EVP_PKEY_missing_parameters(WOLFSSL_EVP_PKEY *pkey)
{
    (void)pkey;
    /* not using missing params callback and returning zero to indicate success */
    return 0;
}
#endif

/* wolfSSL_EVP_PKEY_cmp
 * returns 0 on success, -1 on failure.
 *
 * This behavior is different from openssl.
 *  EVP_PKEY_cmp returns:
 *    1 : two keys match
 *    0 : do not match
 *    -1: key types are different
 *    -2: the operation is not supported
 * If you want this function behave the same as openSSL,
 * define WOLFSSL_ERROR_CODE_OPENSSL so that WS_RETURN_CODE translates return
 * codes to match OpenSSL equivalent behavior.
 */
int wolfSSL_EVP_PKEY_cmp(const WOLFSSL_EVP_PKEY *a, const WOLFSSL_EVP_PKEY *b)
{
    int ret = -1; /* failure */

    if (a == NULL || b == NULL)
        return WS_RETURN_CODE(ret, WOLFSSL_FAILURE);

    /* check its the same type of key */
    if (a->type != b->type)
        return WS_RETURN_CODE(ret, -1);

    /* get size based on key type */
    switch (a->type) {
#ifndef NO_RSA
    case WC_EVP_PKEY_RSA:
        if (wolfSSL_RSA_size((const WOLFSSL_RSA*)(a->rsa)) <= 0 ||
                wolfSSL_RSA_size((const WOLFSSL_RSA*)(b->rsa)) <= 0) {
            return WS_RETURN_CODE(ret, WOLFSSL_FAILURE);
        }

        if (mp_cmp(&((RsaKey*)a->rsa->internal)->n,
                   &((RsaKey*)b->rsa->internal)->n) != MP_EQ) {
            return WS_RETURN_CODE(ret, WOLFSSL_FAILURE);
        }

        if (mp_cmp(&((RsaKey*)a->rsa->internal)->e,
                   &((RsaKey*)b->rsa->internal)->e) != MP_EQ) {
            return WS_RETURN_CODE(ret, WOLFSSL_FAILURE);
        }
        break;
#endif /* !NO_RSA */
#ifdef HAVE_ECC
    case WC_EVP_PKEY_EC:
    {
        ecc_key* ecc_key_a;
        ecc_key* ecc_key_b;

        if (a->ecc == NULL || b->ecc == NULL ||
            a->ecc->group == NULL || b->ecc->group == NULL) {
            return ret;
        }

        /* Ensure internal ecc_key is synced from external representation.
         * After d2i_PrivateKey, the external BIGNUMs may be set but the
         * internal ecc_key.pubkey may not be populated. */
        if (a->ecc->inSet == 0) {
            if (SetECKeyInternal((WOLFSSL_EC_KEY*)a->ecc) != 1) {
                return ret;
            }
        }
        if (b->ecc->inSet == 0) {
            if (SetECKeyInternal((WOLFSSL_EC_KEY*)b->ecc) != 1) {
                return ret;
            }
        }

        if (a->ecc->internal == NULL || b->ecc->internal == NULL ||
            wc_ecc_size((ecc_key*)a->ecc->internal) <= 0 ||
            wc_ecc_size((ecc_key*)b->ecc->internal) <= 0) {
            return ret;
        }

        ecc_key_a = (ecc_key*)a->ecc->internal;
        ecc_key_b = (ecc_key*)b->ecc->internal;

        /* If a key was imported as private-only (e.g. RFC 5915 without the
         * optional public key), the pubkey point will not be populated.
         * Derive it from the private key so the comparison can succeed. */
        if (ecc_key_a->type == ECC_PRIVATEKEY_ONLY) {
            if (wc_ecc_make_pub(ecc_key_a, NULL) != MP_OKAY) {
                return ret;
            }
            ecc_key_a->type = ECC_PRIVATEKEY;
        }
        if (ecc_key_b->type == ECC_PRIVATEKEY_ONLY) {
            if (wc_ecc_make_pub(ecc_key_b, NULL) != MP_OKAY) {
                return ret;
            }
            ecc_key_b->type = ECC_PRIVATEKEY;
        }

        /* check curve */
        if (a->ecc->group->curve_idx != b->ecc->group->curve_idx) {
            return WS_RETURN_CODE(ret, WOLFSSL_FAILURE);
        }

        if (wc_ecc_cmp_point(&ecc_key_a->pubkey,
                             &ecc_key_b->pubkey) != 0) {
            return WS_RETURN_CODE(ret, WOLFSSL_FAILURE);
        }
        break;
    }
#endif /* HAVE_ECC */
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_EXPORT)
    case WC_EVP_PKEY_ED25519:
    {
        byte   pubA[ED25519_PUB_KEY_SIZE];
        byte   pubB[ED25519_PUB_KEY_SIZE];
        word32 pubASz = (word32)sizeof(pubA);
        word32 pubBSz = (word32)sizeof(pubB);

        if (a->ed25519 == NULL || b->ed25519 == NULL) {
            return ret;
        }
        /* Compare the raw 32-byte public keys. */
        if (wc_ed25519_export_public(a->ed25519, pubA, &pubASz) != 0 ||
            wc_ed25519_export_public(b->ed25519, pubB, &pubBSz) != 0) {
            return ret;
        }
        if (pubASz != pubBSz || XMEMCMP(pubA, pubB, pubASz) != 0) {
            return WS_RETURN_CODE(ret, WOLFSSL_FAILURE);
        }
        break;
    }
#endif /* HAVE_ED25519 && HAVE_ED25519_KEY_EXPORT */
    default:
        return WS_RETURN_CODE(ret, -2);
    } /* switch (a->type) */

#if defined(WOLFSSL_ERROR_CODE_OPENSSL)
    ret = 1; /* the keys match */
#else
    ret = 0; /* success */
#endif
    return ret;
}

/**
 * validate DH algorithm parameters
 * @param dh_key  a pointer to WOLFSSL_EVP_PKEY_CTX structure
 * @return WOLFSSL_SUCCESS on success, otherwise failure
 */
static int DH_param_check(WOLFSSL_DH* dh_key)
{
    int ret = WOLFSSL_SUCCESS;
    WOLFSSL_BIGNUM *num1 = NULL;
    WOLFSSL_BIGNUM *num2 = NULL;

    WOLFSSL_ENTER("DH_param_check");

    num1 = wolfSSL_BN_new();
    num2 = wolfSSL_BN_new();
    if (num1 == NULL || num2 == NULL) {
        WOLFSSL_MSG("failed to assign big number");
        ret = WOLFSSL_FAILURE;
    }

    /* prime check */
    if (ret == WOLFSSL_SUCCESS &&
        wolfSSL_BN_is_odd(dh_key->p) == 0){
        WOLFSSL_MSG("dh_key->p is not prime");
        ret = WOLFSSL_FAILURE;
    } /* TODO safe prime check. need BN_rshift1 */

    /* generator check */
    if (ret == WOLFSSL_SUCCESS &&
       (wolfSSL_BN_is_one(dh_key->g) ||
        wolfSSL_BN_is_negative(dh_key->g) ||
        wolfSSL_BN_is_zero(dh_key->g))) {
        WOLFSSL_MSG("dh_key->g is not suitable generator");
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS &&
        wolfSSL_BN_cmp(dh_key->p, dh_key->g) <= 0) {
        WOLFSSL_MSG("dh_key->g is not suitable generator");
        ret = WOLFSSL_FAILURE;
    }

    if (ret == WOLFSSL_SUCCESS &&
        dh_key->q != NULL)
    {
        if (ret == WOLFSSL_SUCCESS &&
            wolfSSL_BN_mod_exp(num1, dh_key->g, dh_key->q, dh_key->p, NULL)
               == WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        {
            WOLFSSL_MSG("BN_mod_exp failed");
            ret = WOLFSSL_FAILURE;
        }
        else
            if (ret == WOLFSSL_SUCCESS &&
                wolfSSL_BN_is_one(num1) == WC_NO_ERR_TRACE(WOLFSSL_FAILURE)) {
                WOLFSSL_MSG("dh_key->g is not suitable generator");
                ret = WOLFSSL_FAILURE;
            }
#if !defined(NO_RSA) && defined(WOLFSSL_KEY_GEN)
        /* test if the number q is prime. */
        if (ret == WOLFSSL_SUCCESS &&
            (wolfSSL_BN_is_prime_ex(dh_key->q, 64, NULL, NULL) <= 0)) {
            WOLFSSL_MSG("dh_key->q is not prime or error during check.");
            ret = WOLFSSL_FAILURE;
        } /* else TODO check q div q - 1. need BN_div */
#endif
    }

    /* clean up */
    wolfSSL_BN_free(num1);
    wolfSSL_BN_free(num2);

    WOLFSSL_LEAVE("DH_param_check", WOLFSSL_SUCCESS);
    return ret;
}
/**
 * validate the algorithm parameters
 * @param ctx  a pointer to WOLFSSL_EVP_PKEY_CTX structure
 * @return WOLFSSL_SUCCESS on success, otherwise failure
 */
int wolfSSL_EVP_PKEY_param_check(WOLFSSL_EVP_PKEY_CTX* ctx)
{
    int type;
    int ret;
    WOLFSSL_DH* dh_key = NULL;

    /* sanity check */
    if (ctx == NULL) {
        return WOLFSSL_FAILURE;
    }

    type = wolfSSL_EVP_PKEY_type(wolfSSL_EVP_PKEY_base_id(ctx->pkey));
    switch (type) {
        #if !defined(NO_RSA)
            case WC_EVP_PKEY_RSA:
                WOLFSSL_MSG("WC_EVP_PKEY_RSA not yet implemented");
                return WOLFSSL_FAILURE;
        #endif
        #if defined(HAVE_ECC)
            case WC_EVP_PKEY_EC:
                WOLFSSL_MSG("WC_EVP_PKEY_EC not yet implemented");
                return WOLFSSL_FAILURE;
        #endif
        #if !defined(NO_DSA)
            case WC_EVP_PKEY_DSA:
                WOLFSSL_MSG("WC_EVP_PKEY_DSA not yet implemented");
                return WOLFSSL_FAILURE;
        #endif
        #if defined(OPENSSL_ALL) || defined(WOLFSSL_QT) || defined(WOLFSSL_OPENSSH)
        #if !defined(NO_DH) && defined(WOLFSSL_DH_EXTRA) && !defined(NO_FILESYSTEM)
            case WC_EVP_PKEY_DH:
                dh_key = wolfSSL_EVP_PKEY_get1_DH(ctx->pkey);
                if (dh_key != NULL) {
                    ret = DH_param_check(dh_key);
                    wolfSSL_DH_free(dh_key);
                }
                else
                    ret = WOLFSSL_FAILURE;
            return ret;
        #endif
        #endif
        default:
            WOLFSSL_MSG("Unknown PKEY type");
            break;
    }

    (void)ret;
    (void)DH_param_check;
    (void)dh_key;
    return WOLFSSL_FAILURE;
}

/* Initialize structure for signing
 *
 * ctx  WOLFSSL_EVP_MD_CTX structure to initialize
 * type is the type of message digest to use
 *
 * returns WOLFSSL_SUCCESS on success
 */
int wolfSSL_EVP_SignInit(WOLFSSL_EVP_MD_CTX *ctx, const WOLFSSL_EVP_MD *type)
{
    if (ctx == NULL) return WOLFSSL_FAILURE;
    WOLFSSL_ENTER("EVP_SignInit");
    return wolfSSL_EVP_DigestInit(ctx,type);
}

int wolfSSL_EVP_SignInit_ex(WOLFSSL_EVP_MD_CTX* ctx,
                                     const WOLFSSL_EVP_MD* type,
                                     WOLFSSL_ENGINE *impl)
{
    if (ctx == NULL) return WOLFSSL_FAILURE;
    WOLFSSL_ENTER("EVP_SignInit");
    return wolfSSL_EVP_DigestInit_ex(ctx,type,impl);
}


/* Update structure with data for signing
 *
 * ctx  WOLFSSL_EVP_MD_CTX structure to update
 * data buffer holding data to update with for sign
 * len  length of data buffer
 *
 * returns WOLFSSL_SUCCESS on success
 */
int wolfSSL_EVP_SignUpdate(WOLFSSL_EVP_MD_CTX *ctx, const void *data, size_t len)
{
    if (ctx == NULL) return 0;
    WOLFSSL_ENTER("EVP_SignUpdate(");
    return wolfSSL_EVP_DigestUpdate(ctx, data, len);
}
static const WOLFSSL_EVP_MD* wolfSSL_macType2EVP_md(enum wc_HashType type)
{
    const struct s_ent *ent ;

    for (ent = md_tbl; ent->name != NULL; ent++) {
        if (ent->macType == type) {
            return ent->name;
        }
    }
    return NULL;
}

/* Finalize structure for signing
 *
 * ctx    WOLFSSL_EVP_MD_CTX structure to finalize
 * sigret buffer to hold resulting signature
 * siglen length of sigret buffer
 * pkey   key to sign with
 *
 * returns WOLFSSL_SUCCESS on success and WOLFSSL_FAILURE on failure
 */
int wolfSSL_EVP_SignFinal(WOLFSSL_EVP_MD_CTX *ctx, unsigned char *sigret,
                  unsigned int *siglen, WOLFSSL_EVP_PKEY *pkey)
{
    unsigned int mdsize;
    unsigned char md[WC_MAX_DIGEST_SIZE];
    int ret;
    (void)sigret;
    (void)siglen;

    WOLFSSL_ENTER("EVP_SignFinal");
    if (ctx == NULL || sigret == NULL || siglen == NULL || pkey == NULL)
        return WOLFSSL_FAILURE;

    ret = wolfSSL_EVP_DigestFinal(ctx, md, &mdsize);
    if (ret <= 0)
        return ret;

    switch (pkey->type) {
#if !defined(NO_RSA)
    case WC_EVP_PKEY_RSA: {
        int nid;
        const WOLFSSL_EVP_MD *ctxmd;

        ctxmd = wolfSSL_EVP_MD_CTX_md(ctx);
        if (ctxmd == NULL)
            return WOLFSSL_FAILURE;

        nid = wolfSSL_EVP_MD_type(ctxmd);
        if (nid < 0)
            return WOLFSSL_FAILURE;
        return wolfSSL_RSA_sign(nid, md, mdsize, sigret,
                                siglen, pkey->rsa);
    }
#endif /* NO_RSA */
#ifndef NO_DSA
    case WC_EVP_PKEY_DSA: {
        int bytes;
        bytes = wolfSSL_BN_num_bytes(pkey->dsa->q);
        if (bytes == WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
            bytes * 2 > (int)*siglen)
        {
            return WOLFSSL_FAILURE;
        }
        ret = wolfssl_local_dsa_do_sign(md, (int)mdsize, sigret, pkey->dsa);
        /* wolfssl_local_dsa_do_sign() can return WOLFSSL_FATAL_ERROR */
        if (ret != WOLFSSL_SUCCESS)
            return ret;
        *siglen = (unsigned int)(bytes * 2);
        return WOLFSSL_SUCCESS;
    }
#endif
#ifdef HAVE_ECC
    case WC_EVP_PKEY_EC: {
        WOLFSSL_ECDSA_SIG *ecdsaSig = wolfSSL_ECDSA_do_sign(md, (int)mdsize,
                pkey->ecc);
        if (ecdsaSig == NULL)
            return WOLFSSL_FAILURE;
        /* get signature length only */
        ret = wolfSSL_i2d_ECDSA_SIG(ecdsaSig, NULL);
        if (ret <= 0 || ret > (int)*siglen) {
            wolfSSL_ECDSA_SIG_free(ecdsaSig);
            return WOLFSSL_FAILURE;
        }
        /* perform validation of signature */
        ret = wolfSSL_i2d_ECDSA_SIG(ecdsaSig, &sigret);
        wolfSSL_ECDSA_SIG_free(ecdsaSig);
        if (ret <= 0 || ret > (int)*siglen)
            return WOLFSSL_FAILURE;
        *siglen = (unsigned int)ret;
        return WOLFSSL_SUCCESS;
    }
#endif
    default:
        break;
    }
    return WOLFSSL_FAILURE;
}


/* Initialize structure for verifying signature
 *
 * ctx  WOLFSSL_EVP_MD_CTX structure to initialize
 * type is the type of message digest to use
 *
 * returns WOLFSSL_SUCCESS on success
 */
int wolfSSL_EVP_VerifyInit(WOLFSSL_EVP_MD_CTX *ctx, const WOLFSSL_EVP_MD *type)
{
    if (ctx == NULL) return WOLFSSL_FAILURE;
    WOLFSSL_ENTER("EVP_VerifyInit");
    return wolfSSL_EVP_DigestInit(ctx,type);
}


/* Update structure for verifying signature
 *
 * ctx  WOLFSSL_EVP_MD_CTX structure to update
 * data buffer holding data to update with for verify
 * len  length of data buffer
 *
 * returns WOLFSSL_SUCCESS on success and WOLFSSL_FAILURE on failure
 */
int wolfSSL_EVP_VerifyUpdate(WOLFSSL_EVP_MD_CTX *ctx, const void *data, size_t len)
{
    if (ctx == NULL) return WOLFSSL_FAILURE;
    WOLFSSL_ENTER("EVP_VerifyUpdate");
    return wolfSSL_EVP_DigestUpdate(ctx, data, len);
}


/* Finalize structure for verifying signature
 *
 * ctx    WOLFSSL_EVP_MD_CTX structure to finalize
 * sig    buffer holding signature
 * siglen length of sig buffer
 * pkey   key to verify with
 *
 * returns WOLFSSL_SUCCESS on success and WOLFSSL_FAILURE on failure
 */
int wolfSSL_EVP_VerifyFinal(WOLFSSL_EVP_MD_CTX *ctx,
        const unsigned char*sig, unsigned int siglen, WOLFSSL_EVP_PKEY *pkey)
{
    int ret;
    unsigned char md[WC_MAX_DIGEST_SIZE];
    unsigned int mdsize;

    if (ctx == NULL || pkey == NULL || sig == NULL)
        return WOLFSSL_FAILURE;
    WOLFSSL_ENTER("EVP_VerifyFinal");
    ret = wolfSSL_EVP_DigestFinal(ctx, md, &mdsize);
    if (ret <= 0)
        return ret;

    (void)sig;
    (void)siglen;

    switch (pkey->type) {
#if !defined(NO_RSA)
    case WC_EVP_PKEY_RSA: {
        int nid;
        const WOLFSSL_EVP_MD *ctxmd = wolfSSL_EVP_MD_CTX_md(ctx);
        if (ctxmd == NULL) break;
        nid = wolfSSL_EVP_MD_type(ctxmd);
        if (nid < 0) break;
        return wolfSSL_RSA_verify(nid, md, mdsize, sig,
                (unsigned int)siglen, pkey->rsa);
    }
#endif /* NO_RSA */
#ifdef HAVE_ECC
    case WC_EVP_PKEY_EC: {
        WOLFSSL_ECDSA_SIG *ecdsaSig = wolfSSL_d2i_ECDSA_SIG(
            NULL, (const unsigned char **)&sig, (long)siglen);
        if (ecdsaSig == NULL)
            return WOLFSSL_FAILURE;
        ret = wolfSSL_ECDSA_do_verify(md, (int)mdsize, ecdsaSig,
            pkey->ecc);
        wolfSSL_ECDSA_SIG_free(ecdsaSig);
        return ret;
    }
#endif
    case WC_EVP_PKEY_DSA:
        WOLFSSL_MSG("not implemented");
        FALL_THROUGH;
    default:
        break;
    }
    return WOLFSSL_FAILURE;
}

int wolfSSL_EVP_add_cipher(const WOLFSSL_EVP_CIPHER *cipher)
{
    /* nothing to do */
    if (cipher == NULL)
        return WOLFSSL_FAILURE;
    return WOLFSSL_SUCCESS;
}


WOLFSSL_EVP_PKEY* wolfSSL_EVP_PKEY_new_mac_key(int type, WOLFSSL_ENGINE* e,
                                          const unsigned char* key, int keylen)
{
    WOLFSSL_EVP_PKEY* pkey;

    (void)e;

    if (type != WC_EVP_PKEY_HMAC || (key == NULL && keylen != 0))
        return NULL;

    if (keylen < 0)
        return NULL;

    pkey = wolfSSL_EVP_PKEY_new();
    if (pkey != NULL) {
        pkey->pkey.ptr = (char*)XMALLOC((size_t)keylen, NULL,
            DYNAMIC_TYPE_PUBLIC_KEY);
        if (pkey->pkey.ptr == NULL && keylen > 0) {
            wolfSSL_EVP_PKEY_free(pkey);
            pkey = NULL;
        }
        else {
            if (keylen) {
                XMEMCPY(pkey->pkey.ptr, key, (size_t)keylen);
            }
            pkey->pkey_sz = keylen;
            pkey->type = pkey->save_type = type;
            pkey->isPriv = 1;
            pkey->isRaw = 1;
        }
    }

    return pkey;
}


#if defined(WOLFSSL_CMAC) && !defined(NO_AES) && defined(WOLFSSL_AES_DIRECT)
WOLFSSL_EVP_PKEY* wolfSSL_EVP_PKEY_new_CMAC_key(WOLFSSL_ENGINE* e,
        const unsigned char* priv, size_t len, const WOLFSSL_EVP_CIPHER *cipher)
{
    WOLFSSL_EVP_PKEY* pkey;
    WOLFSSL_CMAC_CTX* ctx;
    int ret = 0;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_new_CMAC_key");

    if (priv == NULL || len == 0 || cipher == NULL) {
        WOLFSSL_LEAVE("wolfSSL_EVP_PKEY_new_CMAC_key", BAD_FUNC_ARG);
        return NULL;
    }

    ctx = wolfSSL_CMAC_CTX_new();
    if (ctx == NULL) {
        WOLFSSL_LEAVE("wolfSSL_EVP_PKEY_new_CMAC_key", 0);
        return NULL;
    }

    ret = wolfSSL_CMAC_Init(ctx, priv, len, cipher, e);
    if (ret == WC_NO_ERR_TRACE(WOLFSSL_FAILURE)) {
        wolfSSL_CMAC_CTX_free(ctx);
        WOLFSSL_LEAVE("wolfSSL_EVP_PKEY_new_CMAC_key", 0);
        return NULL;
    }

    pkey = wolfSSL_EVP_PKEY_new();
    if (pkey != NULL) {
        pkey->pkey.ptr = (char*)XMALLOC((size_t)len, NULL,
            DYNAMIC_TYPE_PUBLIC_KEY);
        if (pkey->pkey.ptr == NULL && len > 0) {
            wolfSSL_EVP_PKEY_free(pkey);
            pkey = NULL;
            wolfSSL_CMAC_CTX_free(ctx);
        }
        else {
            if (len) {
                XMEMCPY(pkey->pkey.ptr, priv, (size_t)len);
            }
            pkey->pkey_sz = (int)len;
            pkey->type = pkey->save_type = WC_EVP_PKEY_CMAC;
            pkey->cmacCtx = ctx;
            pkey->isPriv = 1;
            pkey->isRaw = 1;
        }
    }
    else {
        wolfSSL_CMAC_CTX_free(ctx);
    }

    WOLFSSL_LEAVE("wolfSSL_EVP_PKEY_new_CMAC_key", 0);
    return pkey;
}
#endif /* defined(WOLFSSL_CMAC) && !defined(NO_AES) && defined(WOLFSSL_AES_DIRECT) */

const unsigned char* wolfSSL_EVP_PKEY_get0_hmac(const WOLFSSL_EVP_PKEY* pkey,
                                                size_t* len)
{
    if (pkey == NULL || len == NULL)
        return NULL;

    *len = (size_t)pkey->pkey_sz;

    return (const unsigned char*)pkey->pkey.ptr;
}

static int wolfssl_evp_md_to_hash_type(const WOLFSSL_EVP_MD *type,
    int* hashType)
{
    int ret = 0;

#ifndef NO_SHA256
    if (XSTRCMP(type, WC_SN_sha256) == 0) {
        *hashType = WC_SHA256;
    }
    else
#endif
#ifndef NO_SHA
    if ((XSTRCMP(type, "SHA") == 0) || (XSTRCMP(type, WC_SN_sha1) == 0)) {
        *hashType = WC_SHA;
    }
    else
#endif /* NO_SHA */
#ifdef WOLFSSL_SHA224
    if (XSTRCMP(type, WC_SN_sha224) == 0) {
        *hashType = WC_SHA224;
    }
    else
#endif
#ifdef WOLFSSL_SHA384
    if (XSTRCMP(type, WC_SN_sha384) == 0) {
        *hashType = WC_SHA384;
    }
    else
#endif
#ifdef WOLFSSL_SHA512
    if (XSTRCMP(type, WC_SN_sha512) == 0) {
        *hashType = WC_SHA512;
    }
    else
#endif
#ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        if (XSTRCMP(type, WC_SN_sha3_224) == 0) {
            *hashType = WC_SHA3_224;
        }
        else
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        if (XSTRCMP(type, WC_SN_sha3_256) == 0) {
            *hashType = WC_SHA3_256;
        }
        else
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        if (XSTRCMP(type, WC_SN_sha3_384) == 0) {
            *hashType = WC_SHA3_384;
        }
        else
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        if (XSTRCMP(type, WC_SN_sha3_512) == 0) {
            *hashType = WC_SHA3_512;
        }
        else
    #endif
#endif
#ifdef WOLFSSL_SM3
    if (XSTRCMP(type, WC_SN_sm3) == 0) {
        *hashType = WC_SM3;
    }
    else
#endif
#if !defined(NO_MD5) && (!defined(HAVE_FIPS) || FIPS_VERSION3_LT(5,0,0))
    if (XSTRCMP(type, WC_SN_md5) == 0) {
        *hashType = WC_MD5;
    }
    else
#endif
    {
        ret = BAD_FUNC_ARG;
    }

    return ret;
}

/* Initialize an EVP_DigestSign/Verify operation.
 * Initialize a digest for RSA and ECC keys, or HMAC for HMAC key.
 */
static int wolfSSL_evp_digest_pk_init(WOLFSSL_EVP_MD_CTX *ctx,
                                      WOLFSSL_EVP_PKEY_CTX **pctx,
                                      const WOLFSSL_EVP_MD *type,
                                      WOLFSSL_ENGINE *e,
                                      WOLFSSL_EVP_PKEY *pkey)
{
    if (!type) {
        int default_digest;
        if (wolfSSL_EVP_PKEY_get_default_digest_nid(pkey, &default_digest)
                != WOLFSSL_SUCCESS) {
            WOLFSSL_MSG("Could not get default digest");
            return WOLFSSL_FAILURE;
        }
        type = wolfSSL_EVP_get_digestbynid(default_digest);
        if (type == NULL) {
            return WOLFSSL_FAILURE;
        }
    }

    if (pkey->type == WC_EVP_PKEY_HMAC) {
        int hashType;
        int ret;
        size_t keySz = 0;
        const unsigned char* key;

        ret = wolfssl_evp_md_to_hash_type(type, &hashType);
        if (ret != 0) {
             return ret;
        }

        key = wolfSSL_EVP_PKEY_get0_hmac(pkey, &keySz);
        if (wc_HmacInit(&ctx->hash.hmac, NULL, INVALID_DEVID) != 0)
            return WOLFSSL_FAILURE;

        if (wc_HmacSetKey(&ctx->hash.hmac, hashType, key, (word32)keySz) != 0)
            return WOLFSSL_FAILURE;

        ctx->isHMAC = 1;
    }
    else if (wolfSSL_EVP_DigestInit(ctx, type) != 1)
            return WOLFSSL_FAILURE;

    if (ctx->pctx == NULL) {
        ctx->pctx = wolfSSL_EVP_PKEY_CTX_new(pkey, e);
        if (ctx->pctx == NULL)
            return WOLFSSL_FAILURE;
    }
    if (pctx != NULL)
        *pctx = ctx->pctx;
    return WOLFSSL_SUCCESS;
}

/* Finalize an EVP_DigestSign/Verify operation - common part only.
 * Finalize a digest for RSA and ECC keys, or HMAC for HMAC key.
 * Copies the digest so that you can keep updating.
 */
static int wolfssl_evp_digest_pk_final(WOLFSSL_EVP_MD_CTX *ctx,
                                       unsigned char *md, unsigned int* mdlen)
{
    int  ret;

    if (ctx->isHMAC) {
#ifdef WOLFSSL_SMALL_STACK
        Hmac *hmacCopy = (Hmac *)XMALLOC(sizeof(Hmac), NULL, DYNAMIC_TYPE_OPENSSL);
        if (hmacCopy == NULL)
            return WOLFSSL_FAILURE;
#else
        Hmac hmacCopy[1];
#endif
        ret = wolfSSL_HmacCopy(hmacCopy, &ctx->hash.hmac);
        if (ret == WOLFSSL_SUCCESS)
            ret = wc_HmacFinal(hmacCopy, md) == 0;
        wc_HmacFree(hmacCopy);
        WC_FREE_VAR_EX(hmacCopy, NULL, DYNAMIC_TYPE_OPENSSL);
        return ret;
    }
    else {
#ifdef WOLFSSL_SMALL_STACK
        WOLFSSL_EVP_MD_CTX *ctxCopy = (WOLFSSL_EVP_MD_CTX *)XMALLOC(sizeof(WOLFSSL_EVP_MD_CTX), NULL, DYNAMIC_TYPE_OPENSSL);
        if (ctxCopy == NULL)
            return WOLFSSL_FAILURE;
#else
        WOLFSSL_EVP_MD_CTX ctxCopy[1];
#endif
        wolfSSL_EVP_MD_CTX_init(ctxCopy);

        ret = wolfSSL_EVP_MD_CTX_copy_ex(ctxCopy, ctx);
        if (ret == WOLFSSL_SUCCESS)
            ret = wolfSSL_EVP_DigestFinal(ctxCopy, md, mdlen);
        wolfSSL_EVP_MD_CTX_cleanup(ctxCopy);
        WC_FREE_VAR_EX(ctxCopy, NULL, DYNAMIC_TYPE_OPENSSL);
        return ret;
    }
}

/* Get the length of the mac based on the digest algorithm. */
static unsigned int wolfssl_mac_len(unsigned char macType)
{
    unsigned int hashLen;

    switch (macType) {
    #ifndef NO_MD5
        case WC_MD5:
            hashLen = WC_MD5_DIGEST_SIZE;
            break;
    #endif /* !NO_MD5 */

    #ifndef NO_SHA
        case WC_SHA:
            hashLen = WC_SHA_DIGEST_SIZE;
            break;
    #endif /* !NO_SHA */

    #ifdef WOLFSSL_SHA224
        case WC_SHA224:
            hashLen = WC_SHA224_DIGEST_SIZE;
            break;
    #endif /* WOLFSSL_SHA224 */

    #ifndef NO_SHA256
        case WC_SHA256:
            hashLen = WC_SHA256_DIGEST_SIZE;
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            hashLen = WC_SHA384_DIGEST_SIZE;
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            hashLen = WC_SHA512_DIGEST_SIZE;
            break;
    #endif /* WOLFSSL_SHA512 */

    #ifdef HAVE_BLAKE2B
        case BLAKE2B_ID:
            hashLen = BLAKE2B_OUTBYTES;
            break;
    #endif /* HAVE_BLAKE2B */

    #ifdef WOLFSSL_SHA3
        #ifndef WOLFSSL_NOSHA3_224
        case WC_SHA3_224:
            hashLen = WC_SHA3_224_DIGEST_SIZE;
            break;
        #endif
        #ifndef WOLFSSL_NOSHA3_256
        case WC_SHA3_256:
            hashLen = WC_SHA3_256_DIGEST_SIZE;
            break;
        #endif
        #ifndef WOLFSSL_NOSHA3_384
        case WC_SHA3_384:
            hashLen = WC_SHA3_384_DIGEST_SIZE;
            break;
        #endif
        #ifndef WOLFSSL_NOSHA3_512
        case WC_SHA3_512:
            hashLen = WC_SHA3_512_DIGEST_SIZE;
            break;
        #endif
    #endif

    #ifdef WOLFSSL_SM3
        case WC_SM3:
            hashLen = WC_SM3_DIGEST_SIZE;
            break;
    #endif /* WOLFSSL_SM3 */

        default:
            hashLen = 0;
    }

    return hashLen;
}

int wolfSSL_EVP_DigestSignInit(WOLFSSL_EVP_MD_CTX *ctx,
                               WOLFSSL_EVP_PKEY_CTX **pctx,
                               const WOLFSSL_EVP_MD *type,
                               WOLFSSL_ENGINE *e,
                               WOLFSSL_EVP_PKEY *pkey)
{
    WOLFSSL_ENTER("EVP_DigestSignInit");

    if (ctx == NULL || pkey == NULL)
        return WOLFSSL_FAILURE;

    return wolfSSL_evp_digest_pk_init(ctx, pctx, type, e, pkey);
}


int wolfSSL_EVP_DigestSignUpdate(WOLFSSL_EVP_MD_CTX *ctx, const void *d,
                                 size_t cnt)
{
    WOLFSSL_ENTER("EVP_DigestSignUpdate");

    if (ctx == NULL || d == NULL)
        return WOLFSSL_FAILURE;

    return wolfSSL_EVP_DigestUpdate(ctx, d, cnt);
}

int wolfSSL_EVP_DigestSignFinal(WOLFSSL_EVP_MD_CTX *ctx, unsigned char *sig,
                                size_t *siglen)
{
    unsigned char digest[WC_MAX_DIGEST_SIZE];
    unsigned int  hashLen;
    int           ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);

    WOLFSSL_ENTER("EVP_DigestSignFinal");

    if (ctx == NULL || siglen == NULL)
        return WOLFSSL_FAILURE;

    /* Return the maximum size of the signature when sig is NULL. */
    if (ctx->isHMAC) {
        hashLen = wolfssl_mac_len(ctx->hash.hmac.macType);

        if (sig == NULL) {
            *siglen = hashLen;
            return WOLFSSL_SUCCESS;
        }
    }
    else if (ctx->pctx == NULL || ctx->pctx->pkey == NULL) {
        return WOLFSSL_FAILURE;
    }
#ifndef NO_RSA
    else if (ctx->pctx->pkey->type == WC_EVP_PKEY_RSA) {
        if (sig == NULL) {
            *siglen = (size_t)wolfSSL_RSA_size(ctx->pctx->pkey->rsa);
            return WOLFSSL_SUCCESS;
        }
    }
#endif /* !NO_RSA */
#ifdef HAVE_ECC
    else if (ctx->pctx->pkey->type == WC_EVP_PKEY_EC) {
        if (sig == NULL) {
            WOLFSSL_EC_KEY* key = ctx->pctx->pkey->ecc;
            int sigSz;

            if (key == NULL || (key->inSet == 0 &&
                    SetECKeyInternal(key) != WOLFSSL_SUCCESS)) {
                return WOLFSSL_FAILURE;
            }
            sigSz = wc_ecc_sig_size((ecc_key*)key->internal);
            if (sigSz <= 0)
                return WOLFSSL_FAILURE;
            *siglen = (size_t)sigSz;
            return WOLFSSL_SUCCESS;
        }
    }
#endif

    if (wolfssl_evp_digest_pk_final(ctx, digest, &hashLen) <= 0)
        return WOLFSSL_FAILURE;

    if (ctx->isHMAC) {
        /* Copy the HMAC result as signature. */
        if ((unsigned int)(*siglen) > hashLen)
            *siglen = hashLen;
        /* May be a truncated signature. */

        XMEMCPY(sig, digest, (size_t)*siglen);
        ret = WOLFSSL_SUCCESS;
    }
    else {
        /* Sign the digest. */
        switch (ctx->pctx->pkey->type) {
    #if !defined(NO_RSA)
        case WC_EVP_PKEY_RSA: {
            unsigned int sigSz = (unsigned int)*siglen;
            int nid;
            const WOLFSSL_EVP_MD *md = wolfSSL_EVP_MD_CTX_md(ctx);
            if (md == NULL)
                break;
            nid = wolfSSL_EVP_MD_type(md);
            if (nid < 0)
                break;
            ret = wolfSSL_RSA_sign_generic_padding(nid, digest, hashLen,
                    sig, &sigSz, ctx->pctx->pkey->rsa, 1, ctx->pctx->padding);
            if (ret >= 0)
                *siglen = sigSz;
            break;
        }
    #endif /* NO_RSA */

    #ifdef HAVE_ECC
        case WC_EVP_PKEY_EC: {
            int len;
            WOLFSSL_ECDSA_SIG *ecdsaSig;
            ecdsaSig = wolfSSL_ECDSA_do_sign(digest, (int)hashLen,
                                             ctx->pctx->pkey->ecc);
            if (ecdsaSig == NULL)
                break;
            len = wolfSSL_i2d_ECDSA_SIG(ecdsaSig, NULL);
            if (len > 0 && (size_t)len <= *siglen)
                len = wolfSSL_i2d_ECDSA_SIG(ecdsaSig, &sig);
            else
                len = 0;
            wolfSSL_ECDSA_SIG_free(ecdsaSig);
            if (len <= 0)
                break;
            *siglen = (size_t)len;
            ret = WOLFSSL_SUCCESS;
            break;
        }
    #endif
        default:
            break;
        }
    }

    ForceZero(digest, sizeof(digest));
    return ret;
}

int wolfSSL_EVP_DigestSign(WOLFSSL_EVP_MD_CTX *ctx, unsigned char *sigret,
                           size_t *siglen, const unsigned char *tbs,
                           size_t tbslen)
{
    WOLFSSL_ENTER("EVP_DigestSign");

    if (ctx == NULL || siglen == NULL)
        return WOLFSSL_FAILURE;

    if (sigret != NULL) {
        if (tbs == NULL)
            return WOLFSSL_FAILURE;
        if (wolfSSL_EVP_DigestSignUpdate(ctx, tbs, tbslen)
                != WOLFSSL_SUCCESS)
            return WOLFSSL_FAILURE;
    }
    return wolfSSL_EVP_DigestSignFinal(ctx, sigret, siglen);
}

int wolfSSL_EVP_DigestVerifyInit(WOLFSSL_EVP_MD_CTX *ctx,
                                 WOLFSSL_EVP_PKEY_CTX **pctx,
                                 const WOLFSSL_EVP_MD *type,
                                 WOLFSSL_ENGINE *e,
                                 WOLFSSL_EVP_PKEY *pkey)
{
    WOLFSSL_ENTER("EVP_DigestVerifyInit");

    if (ctx == NULL || type == NULL || pkey == NULL)
        return WOLFSSL_FAILURE;

    return wolfSSL_evp_digest_pk_init(ctx, pctx, type, e, pkey);
}


int wolfSSL_EVP_DigestVerifyUpdate(WOLFSSL_EVP_MD_CTX *ctx, const void *d,
                                   size_t cnt)
{
    WOLFSSL_ENTER("EVP_DigestVerifyUpdate");

    if (ctx == NULL || d == NULL)
        return WOLFSSL_FAILURE;

    return wolfSSL_EVP_DigestUpdate(ctx, d, cnt);
}


int wolfSSL_EVP_DigestVerifyFinal(WOLFSSL_EVP_MD_CTX *ctx,
                                  const unsigned char *sig, size_t siglen)
{
    unsigned char digest[WC_MAX_DIGEST_SIZE];
    unsigned int  hashLen;

    WOLFSSL_ENTER("EVP_DigestVerifyFinal");

    if (ctx == NULL || sig == NULL)
        return WOLFSSL_FAILURE;

    if (ctx->isHMAC) {

        hashLen = wolfssl_mac_len(ctx->hash.hmac.macType);

        if (hashLen == 0 || siglen != hashLen)
            return WOLFSSL_FAILURE;
    }

    if (wolfssl_evp_digest_pk_final(ctx, digest, &hashLen) <= 0)
        return WOLFSSL_FAILURE;

    if (ctx->isHMAC) {
        /* Check HMAC result matches the signature. */
        if (ConstantCompare(sig, digest, (int)siglen) == 0)
            return WOLFSSL_SUCCESS;
        return WOLFSSL_FAILURE;
    }
    else {
        if (ctx->pctx == NULL || ctx->pctx->pkey == NULL)
            return WOLFSSL_FAILURE;
        /* Verify the signature with the digest. */
        switch (ctx->pctx->pkey->type) {
    #if !defined(NO_RSA)
        case WC_EVP_PKEY_RSA: {
            int nid;
            const WOLFSSL_EVP_MD *md = wolfSSL_EVP_MD_CTX_md(ctx);
            if (md == NULL)
                return WOLFSSL_FAILURE;
            nid = wolfSSL_EVP_MD_type(md);
            if (nid < 0)
                return WOLFSSL_FAILURE;
            return wolfSSL_RSA_verify_ex(nid, digest, hashLen, sig,
                                      (unsigned int)siglen,
                                      ctx->pctx->pkey->rsa, ctx->pctx->padding);
        }
    #endif /* NO_RSA */

    #ifdef HAVE_ECC
        case WC_EVP_PKEY_EC: {
            int ret;
            WOLFSSL_ECDSA_SIG *ecdsaSig;
            ecdsaSig = wolfSSL_d2i_ECDSA_SIG(NULL, &sig, (long)siglen);
            if (ecdsaSig == NULL)
                return WOLFSSL_FAILURE;
            ret = wolfSSL_ECDSA_do_verify(digest, (int)hashLen, ecdsaSig,
                                          ctx->pctx->pkey->ecc);
            wolfSSL_ECDSA_SIG_free(ecdsaSig);
            return ret;
        }
    #endif
        default:
            break;
        }
    }

    return WOLFSSL_FAILURE;
}

int wolfSSL_EVP_DigestVerify(WOLFSSL_EVP_MD_CTX *ctx,
                             const unsigned char *sigret, size_t siglen,
                             const unsigned char *tbs, size_t tbslen)
{
    WOLFSSL_ENTER("EVP_DigestVerify");

    if (ctx == NULL || sigret == NULL || tbs == NULL)
        return WOLFSSL_FAILURE;

    if (wolfSSL_EVP_DigestVerifyUpdate(ctx, tbs, tbslen) != WOLFSSL_SUCCESS)
        return WOLFSSL_FAILURE;

    return wolfSSL_EVP_DigestVerifyFinal(ctx, sigret, siglen);
}


#ifdef WOLFSSL_APACHE_HTTPD
#if !defined(USE_WINDOWS_API) && !defined(MICROCHIP_PIC32)
    #include <termios.h>
#endif

#ifndef XGETPASSWD
    static int XGETPASSWD(char* buf, int bufSz) {
        int ret = WOLFSSL_SUCCESS;

        /* turn off echo for passwords */
    #ifdef USE_WINDOWS_API
        DWORD originalTerm;
        DWORD newTerm;
        CONSOLE_SCREEN_BUFFER_INFO screenOrig;
        HANDLE stdinHandle = GetStdHandle(STD_INPUT_HANDLE);
        if (GetConsoleMode(stdinHandle, &originalTerm) == 0) {
            WOLFSSL_MSG("Couldn't get the original terminal settings");
            return WOLFSSL_FAILURE;
        }
        newTerm = originalTerm;
        newTerm &= ~ENABLE_ECHO_INPUT;
        if (SetConsoleMode(stdinHandle, newTerm) == 0) {
            WOLFSSL_MSG("Couldn't turn off echo");
            return WOLFSSL_FAILURE;
        }
    #else
        struct termios originalTerm;
        struct termios newTerm;
        if (tcgetattr(STDIN_FILENO, &originalTerm) != 0) {
            WOLFSSL_MSG("Couldn't get the original terminal settings");
            return WOLFSSL_FAILURE;
        }
        XMEMCPY(&newTerm, &originalTerm, sizeof(struct termios));

        newTerm.c_lflag &= ~ECHO;
        newTerm.c_lflag |= (ICANON | ECHONL);
        if (tcsetattr(STDIN_FILENO, TCSANOW, &newTerm) != 0) {
            WOLFSSL_MSG("Couldn't turn off echo");
            return WOLFSSL_FAILURE;
        }
    #endif

        if (XFGETS(buf, bufSz, stdin) == NULL) {
            ret = WOLFSSL_FAILURE;
        }

        /* restore default echo */
    #ifdef USE_WINDOWS_API
        if (SetConsoleMode(stdinHandle, originalTerm) == 0) {
            WOLFSSL_MSG("Couldn't restore the terminal settings");
            return WOLFSSL_FAILURE;
        }
    #else
        if (tcsetattr(STDIN_FILENO, TCSANOW, &originalTerm) != 0) {
            WOLFSSL_MSG("Couldn't restore the terminal settings");
            return WOLFSSL_FAILURE;
        }
    #endif
        return ret;
    }
#endif

/* returns 0 on success and -2 or -1 on failure */
int wolfSSL_EVP_read_pw_string(char* buf, int bufSz, const char* banner, int v)
{
    printf("%s", banner);
    if (XGETPASSWD(buf, bufSz) == WC_NO_ERR_TRACE(WOLFSSL_FAILURE)) {
        return -1;
    }
    (void)v; /* fgets always sanity checks size of input vs buffer */
    return 0;
}
#endif /* WOLFSSL_APACHE_HTTPD */

#if defined(HAVE_PBKDF2) && !defined(NO_PWDBASED) && !defined(NO_SHA) && \
    !defined(NO_HMAC)
int wolfSSL_PKCS5_PBKDF2_HMAC_SHA1(const char *pass, int passlen,
                                               const unsigned char *salt,
                                               int saltlen, int iter,
                                               int keylen, unsigned char *out)
{
    const char *nostring = "";
    int ret = 0;

    if (pass == NULL) {
        passlen = 0;
        pass = nostring;
    }
    else if (passlen == -1) {
        passlen = (int)XSTRLEN(pass);
    }

    ret = wc_PBKDF2((byte*)out, (byte*)pass, passlen, (byte*)salt, saltlen,
                    iter, keylen, WC_SHA);
#if FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
    !defined(FIPS_NO_WRAPPERS)
    /* Key is derived; a salt under 128 bits is the expected indicator
     * (SP 800-132 sec 5.1). Any other one fails below. */
    if (ret == WC_FIPS_NOT_APPROVED && saltlen < 16)
        ret = 0;
#endif
    if (ret == 0)
        return WOLFSSL_SUCCESS;
    else
        return WOLFSSL_FAILURE;
}
#endif /* HAVE_PBKDF2 && !NO_PWDBASED && !NO_SHA && !NO_HMAC */

#if defined(HAVE_PBKDF2) && !defined(NO_PWDBASED) && !defined(NO_HMAC)
int wolfSSL_PKCS5_PBKDF2_HMAC(const char *pass, int passlen,
                                           const unsigned char *salt,
                                           int saltlen, int iter,
                                           const WOLFSSL_EVP_MD *digest,
                                           int keylen, unsigned char *out)
{
    const char *nostring = "";
    int ret = 0;
    enum wc_HashType pbkdf2HashType;

    if (pass == NULL) {
        passlen = 0;
        pass = nostring;
    } else if (passlen == -1) {
        passlen = (int)XSTRLEN(pass);
    }

    pbkdf2HashType = EvpMd2MacType(digest);

    ret = wc_PBKDF2((byte*)out, (byte*)pass, passlen, (byte*)salt, saltlen,
                    iter, keylen, pbkdf2HashType);
#if FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
    !defined(FIPS_NO_WRAPPERS)
    /* Key is derived; a salt under 128 bits is the expected indicator
     * (SP 800-132 sec 5.1). Any other one fails below. */
    if (ret == WC_FIPS_NOT_APPROVED && saltlen < 16)
        ret = 0;
#endif
    if (ret == 0)
        return WOLFSSL_SUCCESS;
    else
        return WOLFSSL_FAILURE;
}
#endif /* HAVE_PBKDF2 && !NO_PWDBASED && !NO_HMAC */


#if defined(HAVE_SCRYPT) && defined(HAVE_PBKDF2) && !defined(NO_PWDBASED) && \
                                                    !defined(NO_SHA256)
/**
 * Derives a key from the specified password and the salt using SCRYPT
 * algorithm.
 *
 * Parameters:
 * - pass      :password data. no need to be null-terminated. NULL is accepted.
 * - passlen   :length of the password. Must be 0 when pass is NULL.
 * - salt      :salt. NULL is accepted.
 * - saltlen   :length of the salt. Must be 0 when salt is NULL.
 * - N         :cost parameter. Must be grater or equal to 2 and be a power of 2.
 * - r         :block size. Must 1 or greater.
 * - p         :parallelism
 * - maxmem    :maximum size of buffer used for calculation in definition,
 *              Not referred in this implementation.
 * - key       :derived key.
 * - keylen    :length of the derived key
 *
 * Returns:
 *   1 on success, otherwise 0.
 */
int wolfSSL_EVP_PBE_scrypt(const char *pass, size_t passlen,
                            const unsigned char *salt, size_t saltlen,
                            word64 N, word64 r, word64 p,
                            word64 maxmem, unsigned char *key, size_t keylen)
{
    int ret;
    int exp = 0;

    (void)maxmem;

    WOLFSSL_ENTER("wolfSSL_EVP_PBE_scrypt");

    if (r > INT32_MAX || p > INT32_MAX) {
        WOLFSSL_MSG("Doesn't support greater than 32 bit values of r and p");
        return WOLFSSL_FAILURE;
    }
    /* N must be a power of 2 and > 2.
       if (N & (N-1)) is zero, it means N is a power of 2.
     */
    if (N < 2 || (N & (N-1)) || r <= 0 || p <= 0)
        return WOLFSSL_FAILURE;

    if (key == NULL)
        return WOLFSSL_SUCCESS;

    /* get exponent of power of 2. Confirmed N is power of 2. */
    while (N != 1) {
        N >>= 1;
        exp++;
    }

    ret = wc_scrypt(key, (const byte*)pass, (int)passlen, salt, (int)saltlen,
                                            exp, (int)r, (int)p, (int)keylen);

    WOLFSSL_LEAVE("wolfSSL_EVP_PBE_scrypt", ret);

    if (ret == 0)
        return WOLFSSL_SUCCESS;
    else
        return WOLFSSL_FAILURE;
}
#endif /* HAVE_SCRYPT && HAVE_PBKDF2 && !NO_PWDBASED && !NO_SHA */

static const struct cipher{
        unsigned char type;
        const char *name;
        int nid;
} cipher_tbl[] = {

#ifndef NO_AES
    #if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
    #ifdef WOLFSSL_AES_128
    {WC_AES_128_CBC_TYPE, EVP_AES_128_CBC, WC_NID_aes_128_cbc},
    #endif
    #ifdef WOLFSSL_AES_192
    {WC_AES_192_CBC_TYPE, EVP_AES_192_CBC, WC_NID_aes_192_cbc},
    #endif
    #ifdef WOLFSSL_AES_256
    {WC_AES_256_CBC_TYPE, EVP_AES_256_CBC, WC_NID_aes_256_cbc},
    #endif
    #endif

    #ifdef WOLFSSL_AES_CFB
    #ifndef WOLFSSL_NO_AES_CFB_1_8
    #ifdef WOLFSSL_AES_128
    {WC_AES_128_CFB1_TYPE, EVP_AES_128_CFB1, WC_NID_aes_128_cfb1},
    #endif
    #ifdef WOLFSSL_AES_192
    {WC_AES_192_CFB1_TYPE, EVP_AES_192_CFB1, WC_NID_aes_192_cfb1},
    #endif
    #ifdef WOLFSSL_AES_256
    {WC_AES_256_CFB1_TYPE, EVP_AES_256_CFB1, WC_NID_aes_256_cfb1},
    #endif

    #ifdef WOLFSSL_AES_128
    {WC_AES_128_CFB8_TYPE, EVP_AES_128_CFB8, WC_NID_aes_128_cfb8},
    #endif
    #ifdef WOLFSSL_AES_192
    {WC_AES_192_CFB8_TYPE, EVP_AES_192_CFB8, WC_NID_aes_192_cfb8},
    #endif
    #ifdef WOLFSSL_AES_256
    {WC_AES_256_CFB8_TYPE, EVP_AES_256_CFB8, WC_NID_aes_256_cfb8},
    #endif
    #endif /* !WOLFSSL_NO_AES_CFB_1_8 */

    #ifdef WOLFSSL_AES_128
    {WC_AES_128_CFB128_TYPE, EVP_AES_128_CFB128, WC_NID_aes_128_cfb128},
    #endif
    #ifdef WOLFSSL_AES_192
    {WC_AES_192_CFB128_TYPE, EVP_AES_192_CFB128, WC_NID_aes_192_cfb128},
    #endif
    #ifdef WOLFSSL_AES_256
    {WC_AES_256_CFB128_TYPE, EVP_AES_256_CFB128, WC_NID_aes_256_cfb128},
    #endif
    #endif /* WOLFSSL_AES_CFB */

    #ifdef WOLFSSL_AES_OFB
    #ifdef WOLFSSL_AES_128
    {WC_AES_128_OFB_TYPE, EVP_AES_128_OFB, WC_NID_aes_128_ofb},
    #endif
    #ifdef WOLFSSL_AES_192
    {WC_AES_192_OFB_TYPE, EVP_AES_192_OFB, WC_NID_aes_192_ofb},
    #endif
    #ifdef WOLFSSL_AES_256
    {WC_AES_256_OFB_TYPE, EVP_AES_256_OFB, WC_NID_aes_256_ofb},
    #endif
    #endif

    #if defined(WOLFSSL_AES_XTS) && \
        (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
    #ifdef WOLFSSL_AES_128
    {WC_AES_128_XTS_TYPE, EVP_AES_128_XTS, WC_NID_aes_128_xts},
    #endif
    #ifdef WOLFSSL_AES_256
    {WC_AES_256_XTS_TYPE, EVP_AES_256_XTS, WC_NID_aes_256_xts},
    #endif
    #endif
    #if defined(WOLFSSL_EVP_AES_KEYWRAP)
    #ifdef WOLFSSL_AES_128
    {WC_AES_128_WRAP_TYPE, EVP_AES_128_WRAP, WC_NID_id_aes128_wrap},
    #endif
    #ifdef WOLFSSL_AES_192
    {WC_AES_192_WRAP_TYPE, EVP_AES_192_WRAP, WC_NID_id_aes192_wrap},
    #endif
    #ifdef WOLFSSL_AES_256
    {WC_AES_256_WRAP_TYPE, EVP_AES_256_WRAP, WC_NID_id_aes256_wrap},
    #endif
    #endif /* WOLFSSL_EVP_AES_KEYWRAP */
    #if defined(WOLFSSL_EVP_AES_KEYWRAP) && \
        defined(WOLFSSL_AES_KEYWRAP_PADDING)
    #ifdef WOLFSSL_AES_128
    {WC_AES_128_WRAP_PAD_TYPE, EVP_AES_128_WRAP_PAD,
        WC_NID_id_aes128_wrap_pad},
    #endif
    #ifdef WOLFSSL_AES_192
    {WC_AES_192_WRAP_PAD_TYPE, EVP_AES_192_WRAP_PAD,
        WC_NID_id_aes192_wrap_pad},
    #endif
    #ifdef WOLFSSL_AES_256
    {WC_AES_256_WRAP_PAD_TYPE, EVP_AES_256_WRAP_PAD,
        WC_NID_id_aes256_wrap_pad},
    #endif
    #endif /* ... WOLFSSL_AES_KEYWRAP_PADDING */

    #ifdef HAVE_AESGCM
    #ifdef WOLFSSL_AES_128
    {WC_AES_128_GCM_TYPE, EVP_AES_128_GCM, WC_NID_aes_128_gcm},
    #endif
    #ifdef WOLFSSL_AES_192
    {WC_AES_192_GCM_TYPE, EVP_AES_192_GCM, WC_NID_aes_192_gcm},
    #endif
    #ifdef WOLFSSL_AES_256
    {WC_AES_256_GCM_TYPE, EVP_AES_256_GCM, WC_NID_aes_256_gcm},
    #endif
    #endif

    #ifdef HAVE_AESCCM
    #ifdef WOLFSSL_AES_128
    {WC_AES_128_CCM_TYPE, EVP_AES_128_CCM, WC_NID_aes_128_ccm},
    #endif
    #ifdef WOLFSSL_AES_192
    {WC_AES_192_CCM_TYPE, EVP_AES_192_CCM, WC_NID_aes_192_ccm},
    #endif
    #ifdef WOLFSSL_AES_256
    {WC_AES_256_CCM_TYPE, EVP_AES_256_CCM, WC_NID_aes_256_ccm},
    #endif
    #endif

    #ifdef WOLFSSL_AES_COUNTER
    #ifdef WOLFSSL_AES_128
        {WC_AES_128_CTR_TYPE, EVP_AES_128_CTR, WC_NID_aes_128_ctr},
    #endif
    #ifdef WOLFSSL_AES_192
        {WC_AES_192_CTR_TYPE, EVP_AES_192_CTR, WC_NID_aes_192_ctr},
    #endif
    #ifdef WOLFSSL_AES_256
        {WC_AES_256_CTR_TYPE, EVP_AES_256_CTR, WC_NID_aes_256_ctr},
    #endif
    #endif

    #ifdef HAVE_AES_ECB
    #ifdef WOLFSSL_AES_128
        {WC_AES_128_ECB_TYPE, EVP_AES_128_ECB, WC_NID_aes_128_ecb},
    #endif
    #ifdef WOLFSSL_AES_192
        {WC_AES_192_ECB_TYPE, EVP_AES_192_ECB, WC_NID_aes_192_ecb},
    #endif
    #ifdef WOLFSSL_AES_256
        {WC_AES_256_ECB_TYPE, EVP_AES_256_ECB, WC_NID_aes_256_ecb},
    #endif
    #endif
#endif

#ifdef HAVE_ARIA
    {WC_ARIA_128_GCM_TYPE, EVP_ARIA_128_GCM, WC_NID_aria_128_gcm},
    {WC_ARIA_192_GCM_TYPE, EVP_ARIA_192_GCM, WC_NID_aria_192_gcm},
    {WC_ARIA_256_GCM_TYPE, EVP_ARIA_256_GCM, WC_NID_aria_256_gcm},
#endif

#ifndef NO_DES3
    {WC_DES_CBC_TYPE, EVP_DES_CBC, WC_NID_des_cbc},
    {WC_DES_ECB_TYPE, EVP_DES_ECB, WC_NID_des_ecb},

    {WC_DES_EDE3_CBC_TYPE, EVP_DES_EDE3_CBC, WC_NID_des_ede3_cbc},
    {WC_DES_EDE3_ECB_TYPE, EVP_DES_EDE3_ECB, WC_NID_des_ede3_ecb},
#endif

#ifndef NO_RC4
    {WC_ARC4_TYPE, EVP_ARC4, WC_NID_undef},
#endif

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    {WC_CHACHA20_POLY1305_TYPE, EVP_CHACHA20_POLY1305, WC_NID_chacha20_poly1305},
#endif

#ifdef HAVE_CHACHA
    {WC_CHACHA20_TYPE, EVP_CHACHA20, WC_NID_chacha20},
#endif

#ifdef WOLFSSL_SM4_ECB
    {WC_SM4_ECB_TYPE, EVP_SM4_ECB, WC_NID_sm4_ecb},
#endif
#ifdef WOLFSSL_SM4_CBC
    {WC_SM4_CBC_TYPE, EVP_SM4_CBC, WC_NID_sm4_cbc},
#endif
#ifdef WOLFSSL_SM4_CTR
    {WC_SM4_CTR_TYPE, EVP_SM4_CTR, WC_NID_sm4_ctr},
#endif
#ifdef WOLFSSL_SM4_GCM
    {WC_SM4_GCM_TYPE, EVP_SM4_GCM, WC_NID_sm4_gcm},
#endif
#ifdef WOLFSSL_SM4_CCM
    {WC_SM4_CCM_TYPE, EVP_SM4_CCM, WC_NID_sm4_ccm},
#endif

    { 0, NULL, 0}
};

/* returns cipher using provided ctx type */
const WOLFSSL_EVP_CIPHER *wolfSSL_EVP_CIPHER_CTX_cipher(
    const WOLFSSL_EVP_CIPHER_CTX *ctx)
{
    const struct cipher* c;

    if (!ctx || !ctx->cipherType) {
        return NULL;
    }

    for (c = cipher_tbl; c->type != 0; c++) {
        if (ctx->cipherType == c->type) {
            return wolfSSL_EVP_get_cipherbyname(c->name);
        }
    }

    return NULL;
}

int wolfSSL_EVP_CIPHER_nid(const WOLFSSL_EVP_CIPHER *cipher)
{
    const struct cipher* c;

    if (!cipher) {
        return 0;
    }

    for (c = cipher_tbl; c->type != 0; c++) {
        if (XSTRCMP(cipher, c->name) == 0) {
            return c->nid;
        }
    }

    return 0;
}

const WOLFSSL_EVP_CIPHER *wolfSSL_EVP_get_cipherbyname(const char *name)
{
    const struct alias {
        const char *name;
        const char *alias;
    } cipher_alias_tbl[] = {
#ifndef NO_DES3
        {EVP_DES_CBC, "des"},
        {EVP_DES_ECB, "des-ecb"},
        {EVP_DES_EDE3_CBC, "des3"},
        {EVP_DES_EDE3_CBC, "3des"},
        {EVP_DES_EDE3_ECB, "des-ede3"},
        {EVP_DES_EDE3_ECB, "des-ede3-ecb"},
#endif
#ifndef NO_AES
    #ifdef HAVE_AES_CBC
        #ifdef WOLFSSL_AES_128
            {EVP_AES_128_CBC, "aes128-cbc"},
            {EVP_AES_128_CBC, "aes128"},
        #endif
        #ifdef WOLFSSL_AES_192
            {EVP_AES_192_CBC, "aes192-cbc"},
            {EVP_AES_192_CBC, "aes192"},
        #endif
        #ifdef WOLFSSL_AES_256
            {EVP_AES_256_CBC, "aes256-cbc"},
            {EVP_AES_256_CBC, "aes256"},
        #endif
    #endif
    #ifdef HAVE_AES_ECB
        #ifdef WOLFSSL_AES_128
            {EVP_AES_128_ECB, "aes128-ecb"},
        #endif
        #ifdef WOLFSSL_AES_192
            {EVP_AES_192_ECB, "aes192-ecb"},
        #endif
        #ifdef WOLFSSL_AES_256
            {EVP_AES_256_ECB, "aes256-ecb"},
        #endif
    #endif
    #ifdef HAVE_AESGCM
        #ifdef WOLFSSL_AES_128
            {EVP_AES_128_GCM, "aes-128-gcm"},
            {EVP_AES_128_GCM, "id-aes128-GCM"},
        #endif
        #ifdef WOLFSSL_AES_192
            {EVP_AES_192_GCM, "aes-192-gcm"},
            {EVP_AES_192_GCM, "id-aes192-GCM"},
        #endif
        #ifdef WOLFSSL_AES_256
            {EVP_AES_256_GCM, "aes-256-gcm"},
            {EVP_AES_256_GCM, "id-aes256-GCM"},
        #endif
    #endif
    #ifdef HAVE_AESCCM
        #ifdef WOLFSSL_AES_128
            {EVP_AES_128_CCM, "aes-128-ccm"},
            {EVP_AES_128_CCM, "id-aes128-CCM"},
        #endif
        #ifdef WOLFSSL_AES_192
            {EVP_AES_192_CCM, "aes-192-ccm"},
            {EVP_AES_192_CCM, "id-aes192-CCM"},
        #endif
        #ifdef WOLFSSL_AES_256
            {EVP_AES_256_CCM, "aes-256-ccm"},
            {EVP_AES_256_CCM, "id-aes256-CCM"},
        #endif
    #endif
#endif
#ifdef HAVE_ARIA
        {EVP_ARIA_128_GCM, "aria-128-gcm"},
        {EVP_ARIA_128_GCM, "id-aria128-GCM"},
        {EVP_ARIA_192_GCM, "aria-192-gcm"},
        {EVP_ARIA_192_GCM, "id-aria192-GCM"},
        {EVP_ARIA_256_GCM, "aria-256-gcm"},
        {EVP_ARIA_256_GCM, "id-aria256-GCM"},
#endif
#ifdef WOLFSSL_SM4_ECB
        {EVP_SM4_ECB, "sm4-ecb"},
#endif
#ifdef WOLFSSL_SM4_CBC
        {EVP_SM4_CBC, "sm4"},
        {EVP_SM4_CBC, "sm4-cbc"},
#endif
#ifdef WOLFSSL_SM4_CTR
        {EVP_SM4_CTR, "sm4-ctr"},
#endif
#ifdef WOLFSSL_SM4_GCM
        {EVP_SM4_GCM, "sm4-gcm"},
#endif
#ifdef WOLFSSL_SM4_CCM
        {EVP_SM4_CCM, "sm4-ccm"},
#endif
#ifndef NO_RC4
        {EVP_ARC4, "RC4"},
#endif
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        {EVP_CHACHA20_POLY1305, "chacha20-poly1305"},
#endif
#ifdef HAVE_CHACHA
        {EVP_CHACHA20, "chacha20"},
#endif
        { NULL, NULL}
    };

    const struct cipher *ent;
    const struct alias  *al;

    WOLFSSL_ENTER("EVP_get_cipherbyname");

    for (al = cipher_alias_tbl; al->name != NULL; al++) {
        /* Accept any case alternative version of an alias. */
        if (XSTRCASECMP(name, al->alias) == 0) {
            name = al->name;
            break;
        }
    }

    for (ent = cipher_tbl; ent->name != NULL; ent++) {
        /* Accept any case alternative version of name. */
        if (XSTRCASECMP(name, ent->name) == 0) {
            return (WOLFSSL_EVP_CIPHER *)ent->name;
        }
    }

    return NULL;
}

/*
 * return an EVP_CIPHER structure when cipher NID is passed.
 *
 * id  cipher NID
 *
 * return WOLFSSL_EVP_CIPHER
*/
const WOLFSSL_EVP_CIPHER *wolfSSL_EVP_get_cipherbynid(int id)
{
    WOLFSSL_ENTER("EVP_get_cipherbynid");

    switch(id) {

#ifndef NO_AES
    #if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
        #ifdef WOLFSSL_AES_128
        case WC_NID_aes_128_cbc:
            return wolfSSL_EVP_aes_128_cbc();
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_NID_aes_192_cbc:
            return wolfSSL_EVP_aes_192_cbc();
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_NID_aes_256_cbc:
            return wolfSSL_EVP_aes_256_cbc();
        #endif
    #endif
    #ifdef WOLFSSL_AES_COUNTER
        #ifdef WOLFSSL_AES_128
        case WC_NID_aes_128_ctr:
            return wolfSSL_EVP_aes_128_ctr();
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_NID_aes_192_ctr:
            return wolfSSL_EVP_aes_192_ctr();
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_NID_aes_256_ctr:
            return wolfSSL_EVP_aes_256_ctr();
        #endif
    #endif /* WOLFSSL_AES_COUNTER */
    #ifdef HAVE_AES_ECB
        #ifdef WOLFSSL_AES_128
        case WC_NID_aes_128_ecb:
            return wolfSSL_EVP_aes_128_ecb();
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_NID_aes_192_ecb:
            return wolfSSL_EVP_aes_192_ecb();
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_NID_aes_256_ecb:
            return wolfSSL_EVP_aes_256_ecb();
        #endif
    #endif /* HAVE_AES_ECB */
    #ifdef HAVE_AESGCM
        #ifdef WOLFSSL_AES_128
        case WC_NID_aes_128_gcm:
            return wolfSSL_EVP_aes_128_gcm();
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_NID_aes_192_gcm:
            return wolfSSL_EVP_aes_192_gcm();
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_NID_aes_256_gcm:
            return wolfSSL_EVP_aes_256_gcm();
        #endif
    #endif
    #ifdef HAVE_AESCCM
        #ifdef WOLFSSL_AES_128
        case WC_NID_aes_128_ccm:
            return wolfSSL_EVP_aes_128_ccm();
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_NID_aes_192_ccm:
            return wolfSSL_EVP_aes_192_ccm();
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_NID_aes_256_ccm:
            return wolfSSL_EVP_aes_256_ccm();
        #endif
    #endif
    #ifdef WOLFSSL_AES_OFB
        #ifdef WOLFSSL_AES_128
        case WC_NID_aes_128_ofb:
            return wolfSSL_EVP_aes_128_ofb();
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_NID_aes_192_ofb:
            return wolfSSL_EVP_aes_192_ofb();
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_NID_aes_256_ofb:
            return wolfSSL_EVP_aes_256_ofb();
        #endif
    #endif /* WOLFSSL_AES_OFB */
    #ifdef WOLFSSL_AES_CFB
        #ifdef WOLFSSL_AES_128
        case WC_NID_aes_128_cfb128:
            return wolfSSL_EVP_aes_128_cfb128();
        #endif
        #ifdef WOLFSSL_AES_192
        case WC_NID_aes_192_cfb128:
            return wolfSSL_EVP_aes_192_cfb128();
        #endif
        #ifdef WOLFSSL_AES_256
        case WC_NID_aes_256_cfb128:
            return wolfSSL_EVP_aes_256_cfb128();
        #endif
    #endif /* WOLFSSL_AES_CFB */
#endif

#ifdef HAVE_ARIA
    case WC_NID_aria_128_gcm:
        return wolfSSL_EVP_aria_128_gcm();
    case WC_NID_aria_192_gcm:
        return wolfSSL_EVP_aria_192_gcm();
    case WC_NID_aria_256_gcm:
        return wolfSSL_EVP_aria_256_gcm();
#endif

#ifndef NO_DES3
        case WC_NID_des_cbc:
            return wolfSSL_EVP_des_cbc();
#ifdef WOLFSSL_DES_ECB
        case WC_NID_des_ecb:
            return wolfSSL_EVP_des_ecb();
#endif
        case WC_NID_des_ede3_cbc:
            return wolfSSL_EVP_des_ede3_cbc();
#ifdef WOLFSSL_DES_ECB
        case WC_NID_des_ede3_ecb:
            return wolfSSL_EVP_des_ede3_ecb();
#endif
#endif /*NO_DES3*/

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        case WC_NID_chacha20_poly1305:
            return wolfSSL_EVP_chacha20_poly1305();
#endif

#ifdef HAVE_CHACHA
        case WC_NID_chacha20:
            return wolfSSL_EVP_chacha20();
#endif

#ifdef WOLFSSL_SM4_ECB
        case WC_NID_sm4_ecb:
            return wolfSSL_EVP_sm4_ecb();
#endif
#ifdef WOLFSSL_SM4_CBC
        case WC_NID_sm4_cbc:
            return wolfSSL_EVP_sm4_cbc();
#endif
#ifdef WOLFSSL_SM4_CTR
        case WC_NID_sm4_ctr:
            return wolfSSL_EVP_sm4_ctr();
#endif
#ifdef WOLFSSL_SM4_GCM
        case WC_NID_sm4_gcm:
            return wolfSSL_EVP_sm4_gcm();
#endif
#ifdef WOLFSSL_SM4_CCM
        case WC_NID_sm4_ccm:
            return wolfSSL_EVP_sm4_ccm();
#endif

        default:
            WOLFSSL_MSG("Bad cipher id value");
    }

    return NULL;
}

void wolfSSL_EVP_init(void)
{
    /* Does nothing. */
}

    /* returns WOLFSSL_SUCCESS on success */
    int wolfSSL_EVP_MD_CTX_copy(WOLFSSL_EVP_MD_CTX *out, const WOLFSSL_EVP_MD_CTX *in)
    {
        return wolfSSL_EVP_MD_CTX_copy_ex(out, in);
    }
    /* Deep copy of EVP_MD hasher
     * return WOLFSSL_SUCCESS on success */
    static int wolfSSL_EVP_MD_Copy_Hasher(WOLFSSL_EVP_MD_CTX* des,
            const WOLFSSL_EVP_MD_CTX* src)
    {
        if (src->isHMAC) {
            return wolfSSL_HmacCopy(&des->hash.hmac, (Hmac*)&src->hash.hmac);
        }
        else {
            int ret;

            switch (src->macType) {
                case WC_HASH_TYPE_MD5:
            #ifndef NO_MD5
                    ret = wc_Md5Copy((wc_Md5*)&src->hash.digest,
                            (wc_Md5*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif /* !NO_MD5 */
                    break;
                case WC_HASH_TYPE_SHA:
            #ifndef NO_SHA
                    ret = wc_ShaCopy((wc_Sha*)&src->hash.digest,
                            (wc_Sha*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif /* !NO_SHA */
                    break;
                case WC_HASH_TYPE_SHA224:
            #ifdef WOLFSSL_SHA224
                    ret = wc_Sha224Copy((wc_Sha224*)&src->hash.digest,
                            (wc_Sha224*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif /* WOLFSSL_SHA224 */
                    break;
                case WC_HASH_TYPE_SHA256:
            #ifndef NO_SHA256
                    ret = wc_Sha256Copy((wc_Sha256*)&src->hash.digest,
                            (wc_Sha256*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif /* !NO_SHA256 */
                    break;
                case WC_HASH_TYPE_SHA384:
            #ifdef WOLFSSL_SHA384
                    ret = wc_Sha384Copy((wc_Sha384*)&src->hash.digest,
                            (wc_Sha384*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif /* WOLFSSL_SHA384 */
                    break;
                case WC_HASH_TYPE_SHA512:
            #ifdef WOLFSSL_SHA512
                    ret = wc_Sha512Copy((wc_Sha512*)&src->hash.digest,
                        (wc_Sha512*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif /* WOLFSSL_SHA512 */
                    break;
                case WC_HASH_TYPE_SHA512_224:
            #if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
                !defined(HAVE_SELFTEST) && defined(WOLFSSL_SHA512) && \
                !defined(WOLFSSL_NOSHA512_224)
                    ret = wc_Sha512_224Copy((wc_Sha512*)&src->hash.digest,
                        (wc_Sha512*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif
                    break;
                case WC_HASH_TYPE_SHA512_256:
            #if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
                !defined(HAVE_SELFTEST) && defined(WOLFSSL_SHA512) && \
                !defined(WOLFSSL_NOSHA512_256)
                    ret = wc_Sha512_256Copy((wc_Sha512*)&src->hash.digest,
                        (wc_Sha512*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif
                    break;
                case WC_HASH_TYPE_SHA3_224:
            #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_224)
                    ret = wc_Sha3_224_Copy((wc_Sha3*)&src->hash.digest,
                            (wc_Sha3*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif
                    break;
                case WC_HASH_TYPE_SHA3_256:
            #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
                    ret = wc_Sha3_256_Copy((wc_Sha3*)&src->hash.digest,
                            (wc_Sha3*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif
                    break;
                case WC_HASH_TYPE_SHA3_384:
            #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_384)
                    ret = wc_Sha3_384_Copy((wc_Sha3*)&src->hash.digest,
                            (wc_Sha3*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif
                    break;
                case WC_HASH_TYPE_SHA3_512:
            #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_512)
                    ret = wc_Sha3_512_Copy((wc_Sha3*)&src->hash.digest,
                        (wc_Sha3*)&des->hash.digest);
            #else
                    ret = NOT_COMPILED_IN;
            #endif
                    break;
                case WC_HASH_TYPE_SM3:
            #ifdef WOLFSSL_SM3
                    ret = wc_Sm3Copy(&src->hash.digest.sm3,
                        &des->hash.digest.sm3);
            #else
                    ret = NOT_COMPILED_IN;
            #endif
                    break;
                case WC_HASH_TYPE_SHAKE128:
            #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE128)
                    ret = wc_Shake128_Copy((wc_Shake*)&src->hash.digest.shake,
                            (wc_Shake*)&des->hash.digest.shake);
            #else
                    ret = NOT_COMPILED_IN;
            #endif
                    break;
                case WC_HASH_TYPE_SHAKE256:
            #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE256)
                    ret = wc_Shake256_Copy((wc_Shake*)&src->hash.digest.shake,
                            (wc_Shake*)&des->hash.digest.shake);
            #else
                    ret = NOT_COMPILED_IN;
            #endif
                    break;
                case WC_HASH_TYPE_NONE:
                case WC_HASH_TYPE_MD2:
                case WC_HASH_TYPE_MD4:
                case WC_HASH_TYPE_MD5_SHA:
                case WC_HASH_TYPE_BLAKE2B:
                case WC_HASH_TYPE_BLAKE2S:
                default:
                    ret = BAD_FUNC_ARG;
                    break;
            }
            return ret == 0 ? WOLFSSL_SUCCESS : WOLFSSL_FAILURE;
        }
    }

    /* copies structure in to the structure out
     *
     * returns WOLFSSL_SUCCESS on success */
    int wolfSSL_EVP_MD_CTX_copy_ex(WOLFSSL_EVP_MD_CTX *out, const WOLFSSL_EVP_MD_CTX *in)
    {
        if ((out == NULL) || (in == NULL)) return WOLFSSL_FAILURE;
        WOLFSSL_ENTER("EVP_CIPHER_MD_CTX_copy_ex");
        wolfSSL_EVP_MD_CTX_cleanup(out);
        XMEMCPY(out, in, sizeof(WOLFSSL_EVP_MD_CTX));
        /* Zero hash context after shallow copy to prevent shared sub-pointers
         * with src, even if the pctx allocation below fails. The hash Copy
         * function will perform the proper deep copy. */
        XMEMSET(&out->hash, 0, sizeof(out->hash));
        if (in->pctx != NULL) {
            out->pctx = wolfSSL_EVP_PKEY_CTX_new(in->pctx->pkey, NULL);
            if (out->pctx == NULL)
                return WOLFSSL_FAILURE;
        }
        return wolfSSL_EVP_MD_Copy_Hasher(out, (WOLFSSL_EVP_MD_CTX*)in);
    }
    #ifndef NO_AES

    #if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_cbc(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_cbc");
        return EVP_AES_128_CBC;
    }
    #endif /* WOLFSSL_AES_128 */


    #ifdef WOLFSSL_AES_192
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_192_cbc(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_192_cbc");
        return EVP_AES_192_CBC;
    }
    #endif /* WOLFSSL_AES_192 */


    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_cbc(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_cbc");
        return EVP_AES_256_CBC;
    }
    #endif /* WOLFSSL_AES_256 */
    #endif /* HAVE_AES_CBC */

    #ifdef WOLFSSL_AES_CFB
    #ifndef WOLFSSL_NO_AES_CFB_1_8
    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_cfb1(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_cfb1");
        return EVP_AES_128_CFB1;
    }
    #endif /* WOLFSSL_AES_128 */

    #ifdef WOLFSSL_AES_192
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_192_cfb1(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_192_cfb1");
        return EVP_AES_192_CFB1;
    }
    #endif /* WOLFSSL_AES_192 */

    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_cfb1(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_cfb1");
        return EVP_AES_256_CFB1;
    }
    #endif /* WOLFSSL_AES_256 */

    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_cfb8(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_cfb8");
        return EVP_AES_128_CFB8;
    }
    #endif /* WOLFSSL_AES_128 */

    #ifdef WOLFSSL_AES_192
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_192_cfb8(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_192_cfb8");
        return EVP_AES_192_CFB8;
    }
    #endif /* WOLFSSL_AES_192 */

    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_cfb8(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_cfb8");
        return EVP_AES_256_CFB8;
    }
    #endif /* WOLFSSL_AES_256 */
    #endif /* !WOLFSSL_NO_AES_CFB_1_8 */

    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_cfb128(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_cfb128");
        return EVP_AES_128_CFB128;
    }
    #endif /* WOLFSSL_AES_128 */

    #ifdef WOLFSSL_AES_192
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_192_cfb128(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_192_cfb128");
        return EVP_AES_192_CFB128;
    }
    #endif /* WOLFSSL_AES_192 */

    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_cfb128(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_cfb128");
        return EVP_AES_256_CFB128;
    }
    #endif /* WOLFSSL_AES_256 */
    #endif /* WOLFSSL_AES_CFB */

    #ifdef WOLFSSL_AES_OFB
    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_ofb(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_ofb");
        return EVP_AES_128_OFB;
    }
    #endif /* WOLFSSL_AES_128 */

    #ifdef WOLFSSL_AES_192
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_192_ofb(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_192_ofb");
        return EVP_AES_192_OFB;
    }
    #endif /* WOLFSSL_AES_192 */

    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_ofb(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_ofb");
        return EVP_AES_256_OFB;
    }
    #endif /* WOLFSSL_AES_256 */
    #endif /* WOLFSSL_AES_OFB */

    #if defined(WOLFSSL_AES_XTS) && \
        (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_xts(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_xts");
        return EVP_AES_128_XTS;
    }
    #endif /* WOLFSSL_AES_128 */

    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_xts(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_xts");
        return EVP_AES_256_XTS;
    }
    #endif /* WOLFSSL_AES_256 */
    #endif /* WOLFSSL_AES_XTS &&
              (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) */

    #if defined(WOLFSSL_EVP_AES_KEYWRAP)
    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_wrap(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_wrap");
        return EVP_AES_128_WRAP;
    }
    #endif /* WOLFSSL_AES_128 */
    #ifdef WOLFSSL_AES_192
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_192_wrap(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_192_wrap");
        return EVP_AES_192_WRAP;
    }
    #endif /* WOLFSSL_AES_192 */
    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_wrap(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_wrap");
        return EVP_AES_256_WRAP;
    }
    #endif /* WOLFSSL_AES_256 */
    #ifdef WOLFSSL_AES_KEYWRAP_PADDING
    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_wrap_pad(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_wrap_pad");
        return EVP_AES_128_WRAP_PAD;
    }
    #endif /* WOLFSSL_AES_128 */
    #ifdef WOLFSSL_AES_192
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_192_wrap_pad(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_192_wrap_pad");
        return EVP_AES_192_WRAP_PAD;
    }
    #endif /* WOLFSSL_AES_192 */
    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_wrap_pad(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_wrap_pad");
        return EVP_AES_256_WRAP_PAD;
    }
    #endif /* WOLFSSL_AES_256 */
    #endif /* WOLFSSL_AES_KEYWRAP_PADDING */
    #endif /* WOLFSSL_EVP_AES_KEYWRAP */

    #ifdef HAVE_AESGCM
    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_gcm(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_gcm");
        return EVP_AES_128_GCM;
    }
    #endif /* WOLFSSL_GCM_128 */

    #ifdef WOLFSSL_AES_192
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_192_gcm(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_192_gcm");
        return EVP_AES_192_GCM;
    }
    #endif /* WOLFSSL_AES_192 */

    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_gcm(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_gcm");
        return EVP_AES_256_GCM;
    }
    #endif /* WOLFSSL_AES_256 */
    #endif /* HAVE_AESGCM */

    #ifdef HAVE_AESCCM
    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_ccm(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_ccm");
        return EVP_AES_128_CCM;
    }
    #endif /* WOLFSSL_CCM_128 */

    #ifdef WOLFSSL_AES_192
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_192_ccm(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_192_ccm");
        return EVP_AES_192_CCM;
    }
    #endif /* WOLFSSL_AES_192 */

    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_ccm(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_ccm");
        return EVP_AES_256_CCM;
    }
    #endif /* WOLFSSL_AES_256 */
    #endif /* HAVE_AESCCM */

    #ifdef WOLFSSL_AES_COUNTER
    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_ctr(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_ctr");
        return EVP_AES_128_CTR;
    }
    #endif /* WOLFSSL_AES_2128 */

    #ifdef WOLFSSL_AES_192
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_192_ctr(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_192_ctr");
        return EVP_AES_192_CTR;
    }
    #endif /* WOLFSSL_AES_192 */


    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_ctr(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_ctr");
        return EVP_AES_256_CTR;
    }
    #endif /* WOLFSSL_AES_256 */
    #endif /* WOLFSSL_AES_COUNTER */

    #ifdef HAVE_AES_ECB
    #ifdef WOLFSSL_AES_128
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_128_ecb(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_128_ecb");
        return EVP_AES_128_ECB;
    }
    #endif /* WOLFSSL_AES_128 */


    #ifdef WOLFSSL_AES_192
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_192_ecb(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_192_ecb");
        return EVP_AES_192_ECB;
    }
    #endif /* WOLFSSL_AES_192*/


    #ifdef WOLFSSL_AES_256
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aes_256_ecb(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aes_256_ecb");
        return EVP_AES_256_ECB;
    }
    #endif /* WOLFSSL_AES_256 */
    #endif /* HAVE_AES_ECB */
    #endif /* NO_AES */

#ifdef HAVE_ARIA
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aria_128_gcm(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aria_128_gcm");
        return EVP_ARIA_128_GCM;
    }
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aria_192_gcm(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aria_192_gcm");
        return EVP_ARIA_192_GCM;
    }
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_aria_256_gcm(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_aria_256_gcm");
        return EVP_ARIA_256_GCM;
    }
#endif /* HAVE_ARIA */

#ifndef NO_DES3
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_des_cbc(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_des_cbc");
        return EVP_DES_CBC;
    }
#ifdef WOLFSSL_DES_ECB
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_des_ecb(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_des_ecb");
        return EVP_DES_ECB;
    }
#endif
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_des_ede3_cbc(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_des_ede3_cbc");
        return EVP_DES_EDE3_CBC;
    }
#ifdef WOLFSSL_DES_ECB
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_des_ede3_ecb(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_des_ede3_ecb");
        return EVP_DES_EDE3_ECB;
    }
#endif
#endif /* NO_DES3 */

#ifndef NO_RC4
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_rc4(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_rc4");
        return EVP_ARC4;
    }
#endif

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_chacha20_poly1305(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_chacha20_poly1305");
        return EVP_CHACHA20_POLY1305;
    }
#endif

#ifdef HAVE_CHACHA
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_chacha20(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_chacha20");
        return EVP_CHACHA20;
    }
#endif

#ifdef WOLFSSL_SM4_ECB
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_sm4_ecb(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_sm4_ecb");
        return EVP_SM4_ECB;
    }
#endif
#ifdef WOLFSSL_SM4_CBC
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_sm4_cbc(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_sm4_cbc");
        return EVP_SM4_CBC;
    }
#endif
#ifdef WOLFSSL_SM4_CTR
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_sm4_ctr(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_sm4_ctr");
        return EVP_SM4_CTR;
    }
#endif
#ifdef WOLFSSL_SM4_GCM
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_sm4_gcm(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_sm4_gcm");
        return EVP_SM4_GCM;
    }
#endif
#ifdef WOLFSSL_SM4_CCM
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_sm4_ccm(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_sm4_ccm");
        return EVP_SM4_CCM;
    }
#endif

    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_enc_null(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_enc_null");
        return EVP_NULL;
    }
    void wolfSSL_EVP_CIPHER_CTX_init(WOLFSSL_EVP_CIPHER_CTX* ctx)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_init");
        if (ctx) {
            XMEMSET(ctx, 0, sizeof(WOLFSSL_EVP_CIPHER_CTX));
            ctx->cipherType = WOLFSSL_EVP_CIPH_TYPE_INIT;   /* not yet initialized */
            ctx->keyLen     = 0;
            ctx->enc        = 1;      /* start in encrypt mode */
        }
    }

    /* This function allows cipher specific parameters to be
    determined and set. */
    int wolfSSL_EVP_CIPHER_CTX_ctrl(WOLFSSL_EVP_CIPHER_CTX *ctx, int type, \
                                    int arg, void *ptr)
    {
        int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || defined(HAVE_ARIA) || \
    defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM) || \
    (defined(HAVE_CHACHA) && defined(HAVE_POLY1305))
        int authTagSz;
#ifndef WC_NO_RNG
        WC_RNG rng;
#endif
#endif
        if (ctx == NULL)
            return WOLFSSL_FAILURE;

        (void)arg;
        (void)ptr;

        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_ctrl");

        switch(type) {
            case WOLFSSL_EVP_CTRL_INIT:
                wolfSSL_EVP_CIPHER_CTX_init(ctx);
                if(ctx)
                    ret = WOLFSSL_SUCCESS;
                break;
            case WOLFSSL_EVP_CTRL_SET_KEY_LENGTH:
                ret = wolfSSL_EVP_CIPHER_CTX_set_key_length(ctx, arg);
                break;
#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || defined(HAVE_ARIA) || \
        defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM) || \
        (defined(HAVE_CHACHA) && defined(HAVE_POLY1305))
            case WOLFSSL_EVP_CTRL_AEAD_SET_IVLEN:
                if ((ctx->flags & WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER) == 0)
                    break;
            #if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
                if (ctx->cipherType == WC_CHACHA20_POLY1305_TYPE) {
                    if (arg != CHACHA20_POLY1305_AEAD_IV_SIZE) {
                        break;
                    }
                }
                else
            #endif /* HAVE_CHACHA && HAVE_POLY1305 */
            #if defined(WOLFSSL_SM4_GCM)
                if (ctx->cipherType == WC_SM4_GCM_TYPE) {
                    if (arg <= 0 || arg > SM4_BLOCK_SIZE) {
                        break;
                    }
                }
                else
            #endif
            #if defined(WOLFSSL_SM4_CCM)
                if (ctx->cipherType == WC_SM4_CCM_TYPE) {
                    if (arg <= 0 || arg > SM4_BLOCK_SIZE) {
                        break;
                    }
                }
                else
            #endif
                {
                    if (arg <= 0 || arg > WC_AES_BLOCK_SIZE)
                        break;
                }
                ret = wolfSSL_EVP_CIPHER_CTX_set_iv_length(ctx, arg);
                break;

#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || defined(HAVE_ARIA) || \
    defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM) || \
    (defined(HAVE_CHACHA) && defined(HAVE_POLY1305))
            case WOLFSSL_EVP_CTRL_AEAD_SET_IV_FIXED:
                if (((ctx->flags & WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER) == 0) ||
                        (ptr == NULL))
                    break;
                /* Re-initializing the cipher IV resets the tag length. */
                authTagSz = ctx->authTagSz;
                if (arg == -1) {
                    /* arg == -1 copies ctx->ivSz from ptr */
                    ret = wolfSSL_EVP_CIPHER_CTX_set_iv(ctx, (byte*)ptr, ctx->ivSz);
                }
#ifndef WC_NO_RNG
                else {
                    /*
                     * Fixed field must be at least 4 bytes and invocation
                     * field at least 8.
                     */
                    if ((arg < 4) || (ctx->ivSz - arg) < 8) {
                        WOLFSSL_MSG("Fixed field or invocation field too short");
                        break;
                    }
                    /* arg is 4...(ctx->ivSz - 8) */
                    XMEMCPY(ctx->iv, ptr, (size_t)arg);
                    if (wc_InitRng(&rng) != 0) {
                        WOLFSSL_MSG("wc_InitRng failed");
                        break;
                    }
                    if (wc_RNG_GenerateBlock(&rng, ctx->iv + arg,
                            (word32)(ctx->ivSz - arg)) == 0) {
                    #if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
                        defined(HAVE_ARIA) || defined(WOLFSSL_SM4_GCM) || \
                        defined(WOLFSSL_SM4_CCM)
                        ctx->authIvUsed = 0;
                        ctx->authIncIv = 0;
                    #endif
                        ret = WOLFSSL_SUCCESS;
                    } else {
                        /* rng is freed immediately after if block so no need
                         * to do it here
                         */
                        WOLFSSL_MSG("wc_RNG_GenerateBlock failed");
                    }
                    if (wc_FreeRng(&rng) != 0) {
                        WOLFSSL_MSG("wc_FreeRng failed");
                        ret = WOLFSSL_FAILURE;
                        break;
                    }
                    if (ret == WOLFSSL_SUCCESS) {
                        ret = wolfSSL_EVP_CipherInit(ctx, NULL, NULL, ctx->iv,
                                                     -1);
                    }
                }
#endif /* !WC_NO_RNG */
                if (ret == WOLFSSL_SUCCESS) {
                    ctx->authTagSz = authTagSz;
                }
#ifndef WC_NO_RNG
            #if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || \
                defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM) || \
                defined(HAVE_ARIA)
                if (ret == WOLFSSL_SUCCESS) {
                    /*
                     * OpenSSL requires that a EVP_CTRL_AEAD_SET_IV_FIXED
                     * command be issued before a EVP_CTRL_GCM_IV_GEN command.
                     * This flag is used to enforce that.
                     */
                    ctx->authIvGenEnable = 1;
                    /* A new IV supersedes any generated one not yet used. */
                    ctx->authIncIv = 0;
                    ctx->authIvUsed = 0;
                }
            #endif
#endif /* !WC_NO_RNG */
                break;
#endif /* HAVE_AESGCM || HAVE_AESCCM || WOLFSSL_SM4_GCM || WOLFSSL_SM4_CCM ||
        * (HAVE_CHACHA && HAVE_POLY1305) */
#if (defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || defined(HAVE_ARIA) || \
     defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM)) && \
    !defined(_WIN32) && !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(2,0))
            /*
             * Using EVP_CTRL_GCM_IV_GEN is a way to do AES-GCM encrypt/decrypt
             * multiple times with EVP_Cipher without having to call
             * EVP_CipherInit between each iteration. The IV is incremented for
             * each subsequent EVP_Cipher call to prevent IV reuse.
             */
            case WOLFSSL_EVP_CTRL_GCM_IV_GEN:
                if ((ctx->flags & WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER) == 0)
                    break;
            #if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
                if (ctx->cipherType == WC_CHACHA20_POLY1305_TYPE) {
                    WOLFSSL_MSG("IV generation not supported for "
                                "ChaCha20-Poly1305");
                    break;
                }
            #endif
                if (!ctx->authIvGenEnable) {
                    WOLFSSL_MSG("Must use EVP_CTRL_AEAD_SET_IV_FIXED before "
                                "EVP_CTRL_GCM_IV_GEN");
                    break;
                }
            #if defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM)
                if ((ctx->cipherType == WC_SM4_GCM_TYPE) ||
                        (ctx->cipherType == WC_SM4_CCM_TYPE)) {
                    if (!ctx->cipher.sm4.keySet || ctx->ivSz == 0) {
                        WOLFSSL_MSG("Key or IV not set");
                        break;
                    }
                }
                else
            #endif
            #ifdef HAVE_ARIA
                if ((ctx->cipherType == WC_ARIA_128_GCM_TYPE) ||
                        (ctx->cipherType == WC_ARIA_192_GCM_TYPE) ||
                        (ctx->cipherType == WC_ARIA_256_GCM_TYPE)) {
                    if (ctx->cipher.aria.hKey == NULL || ctx->ivSz == 0) {
                        WOLFSSL_MSG("Key or IV not set");
                        break;
                    }
                }
                else
            #endif
            #ifndef NO_AES
                if (ctx->cipher.aes.keylen == 0 || ctx->ivSz == 0) {
                    WOLFSSL_MSG("Key or IV not set");
                    break;
                }
            #else
                {
                    WOLFSSL_MSG("IV generation not supported for this cipher");
                    break;
                }
            #endif
                if (ptr == NULL) {
                    WOLFSSL_MSG("Destination buffer for IV bytes NULL.");
                    break;
                }
                if (ctx->authIvUsed) {
                    WOLFSSL_MSG("IV already used to seal a record");
                    break;
                }
                if (ctx->authIncIv) {
                    /* OpenSSL advances the counter on every IV_GEN; we instead
                     * refuse a second IV_GEN before the generated IV is used so
                     * a caller cannot silently skip and waste a nonce. */
                    WOLFSSL_MSG("EVP_CTRL_GCM_IV_GEN called twice without a "
                                "cipher operation");
                    break;
                }
                if (arg <= 0 || arg > ctx->ivSz) {
                    XMEMCPY(ptr, ctx->iv, (size_t)ctx->ivSz);
                }
                else {
                    /*
                     * Copy the last "arg" bytes of ctx->iv into the buffer at
                     * "ptr." Not sure why OpenSSL does this, but it does.
                     */
                    XMEMCPY(ptr, ctx->iv + ctx->ivSz - arg, (size_t)arg);
                }

                /*
                 * The gcmIncIV flag indicates that the IV should be incremented
                 * after the next cipher operation.
                 */
                ctx->authIncIv = 1;
                ctx->authMsgTried = 0;
                ctx->authMsgDone = 0;
                ret = WOLFSSL_SUCCESS;
                break;
#endif /* (HAVE_AESGCM || HAVE_AESCCM || WOLFSSL_SM4_GCM || WOLFSSL_SM4_CCM) &&
        * !_WIN32 && !HAVE_SELFTEST && (!HAVE_FIPS || FIPS_VERSION >= 2) */
            case WOLFSSL_EVP_CTRL_AEAD_SET_TAG:
                if ((ctx->flags & WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER) == 0)
                    break;
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
                if (ctx->cipherType == WC_CHACHA20_POLY1305_TYPE) {
                    if (arg != CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE) {
                        break;
                    }
                    ctx->authTagSz = arg;
                    ret = WOLFSSL_SUCCESS;
                    if (ptr != NULL) {
                        XMEMCPY(ctx->authTag, ptr, (size_t)arg);
                    }
                    break;
                }
                else
#endif /* HAVE_CHACHA && HAVE_POLY1305 */
#if defined(WOLFSSL_SM4_GCM)
                if (ctx->cipherType == WC_SM4_GCM_TYPE) {
                    if ((arg <= 0) || (arg > SM4_BLOCK_SIZE) || (ptr == NULL)) {
                        break;
                    }

                    XMEMCPY(ctx->authTag, ptr, (size_t)arg);
                    ctx->authTagSz = arg;
                    ret = WOLFSSL_SUCCESS;
                    break;
                }
                else
#endif
#if defined(WOLFSSL_SM4_CCM)
                if (ctx->cipherType == WC_SM4_CCM_TYPE) {
                    if ((arg <= 0) || (arg > SM4_BLOCK_SIZE) || (ptr == NULL)) {
                        break;
                    }

                    XMEMCPY(ctx->authTag, ptr, (size_t)arg);
                    ctx->authTagSz = arg;
                    ret = WOLFSSL_SUCCESS;
                    break;
                }
                else
#endif
                {
                    if(arg <= 0 || arg > 16 || (ptr == NULL))
                        break;

                    XMEMCPY(ctx->authTag, ptr, (size_t)arg);
                    ctx->authTagSz = arg;
                    ret = WOLFSSL_SUCCESS;
                    break;
                }
            case WOLFSSL_EVP_CTRL_AEAD_GET_TAG:
                if ((ctx->flags & WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER) == 0)
                    break;

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
                if (ctx->cipherType == WC_CHACHA20_POLY1305_TYPE) {
                    if (arg != CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE) {
                        break;
                    }
                }
                else
#endif /* HAVE_CHACHA && HAVE_POLY1305 */
#if defined(WOLFSSL_SM4_GCM)
                if (ctx->cipherType == WC_SM4_GCM_TYPE) {
                    if (arg <= 0 || arg > SM4_BLOCK_SIZE) {
                        break;
                    }
                }
                else
#endif
#if defined(WOLFSSL_SM4_CCM)
                if (ctx->cipherType == WC_SM4_CCM_TYPE) {
                    if (arg <= 0 || arg > SM4_BLOCK_SIZE) {
                        break;
                    }
                }
                else
#endif
                {
                    if (arg <= 0 || arg > WC_AES_BLOCK_SIZE)
                        break;
                }

                if (ptr != NULL) {
                    XMEMCPY(ptr, ctx->authTag, (size_t)arg);
                    ret = WOLFSSL_SUCCESS;
                }
                break;
#endif /* HAVE_AESGCM || HAVE_AESCCM || WOLFSSL_SM4_GCM || WOLFSSL_SM4_CCM ||
        * HAVE_ARIA || (HAVE_CHACHA && HAVE_POLY1305) */
            default:
                WOLFSSL_MSG("EVP_CIPHER_CTX_ctrl operation not yet handled");
                break;
        }
        return ret;
    }

    /* WOLFSSL_SUCCESS on ok */
    static int wolfSSL_EVP_CIPHER_CTX_cleanup_cipher(
        WOLFSSL_EVP_CIPHER_CTX* ctx)
    {
        int ret = WOLFSSL_SUCCESS;
        if (ctx) {
#if (!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2))
            switch (ctx->cipherType) {
#if (defined(HAVE_AESGCM) && defined(WOLFSSL_AESGCM_STREAM)) || \
    defined(HAVE_AESCCM) || \
    defined(HAVE_AES_CBC) || \
    defined(WOLFSSL_AES_COUNTER) || \
    defined(HAVE_AES_ECB) || \
    defined(WOLFSSL_AES_CFB) || \
    defined(WOLFSSL_AES_OFB) || \
    defined(WOLFSSL_AES_XTS) || \
    defined(WOLFSSL_EVP_AES_KEYWRAP)

    #if defined(HAVE_AESGCM)
                case WC_AES_128_GCM_TYPE:
                case WC_AES_192_GCM_TYPE:
                case WC_AES_256_GCM_TYPE:
    #endif /* HAVE_AESGCM */
    #if defined(HAVE_AESCCM)
                case WC_AES_128_CCM_TYPE:
                case WC_AES_192_CCM_TYPE:
                case WC_AES_256_CCM_TYPE:
    #endif /* HAVE_AESCCM */
    #ifdef HAVE_AES_CBC
                case WC_AES_128_CBC_TYPE:
                case WC_AES_192_CBC_TYPE:
                case WC_AES_256_CBC_TYPE:
    #endif
    #ifdef WOLFSSL_AES_COUNTER
                case WC_AES_128_CTR_TYPE:
                case WC_AES_192_CTR_TYPE:
                case WC_AES_256_CTR_TYPE:
    #endif
    #ifdef HAVE_AES_ECB
                case WC_AES_128_ECB_TYPE:
                case WC_AES_192_ECB_TYPE:
                case WC_AES_256_ECB_TYPE:
    #endif
    #ifdef WOLFSSL_AES_CFB
                case WC_AES_128_CFB1_TYPE:
                case WC_AES_192_CFB1_TYPE:
                case WC_AES_256_CFB1_TYPE:
                case WC_AES_128_CFB8_TYPE:
                case WC_AES_192_CFB8_TYPE:
                case WC_AES_256_CFB8_TYPE:
                case WC_AES_128_CFB128_TYPE:
                case WC_AES_192_CFB128_TYPE:
                case WC_AES_256_CFB128_TYPE:
    #endif
    #ifdef WOLFSSL_AES_OFB
                case WC_AES_128_OFB_TYPE:
                case WC_AES_192_OFB_TYPE:
                case WC_AES_256_OFB_TYPE:
    #endif
    #ifdef WOLFSSL_EVP_AES_KEYWRAP
                /* Key wrap keys an Aes of its own in EVP_CipherInit(). */
                case WC_AES_128_WRAP_TYPE:
                case WC_AES_192_WRAP_TYPE:
                case WC_AES_256_WRAP_TYPE:
        #ifdef WOLFSSL_AES_KEYWRAP_PADDING
                case WC_AES_128_WRAP_PAD_TYPE:
                case WC_AES_192_WRAP_PAD_TYPE:
                case WC_AES_256_WRAP_PAD_TYPE:
        #endif
    #endif
                    wc_AesFree(&ctx->cipher.aes);
                    ctx->flags &=
                        (unsigned long)~WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
                    break;
    #if defined(WOLFSSL_AES_XTS) && \
        (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
                case WC_AES_128_XTS_TYPE:
                case WC_AES_256_XTS_TYPE:
                    wc_AesXtsFree(&ctx->cipher.xts);
                    ctx->flags &=
                        (unsigned long)~WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
                    break;
    #endif
#endif /* AES */
    #ifdef HAVE_ARIA
                case WC_ARIA_128_GCM_TYPE:
                case WC_ARIA_192_GCM_TYPE:
                case WC_ARIA_256_GCM_TYPE:
                    {
                        int result = wc_AriaFreeCrypt(&ctx->cipher.aria);
                        if (result != 0) {
                            WOLFSSL_MSG("wc_AriaFreeCrypt failure");
                            ret = result;
                        }
                    }
                    break;
    #endif
            }

#endif /* not FIPS or FIPS v2+ */

#ifdef WOLFSSL_SM4
            switch (ctx->cipherType) {
    #ifdef WOLFSSL_SM4_ECB
                case WC_SM4_ECB_TYPE:
    #endif
    #ifdef WOLFSSL_SM4_CBC
                case WC_SM4_CBC_TYPE:
    #endif
    #ifdef WOLFSSL_SM4_CTR
                case WC_SM4_CTR_TYPE:
    #endif
    #ifdef WOLFSSL_SM4_GCM
                case WC_SM4_GCM_TYPE:
    #endif
    #ifdef WOLFSSL_SM4_CCM
                case WC_SM4_CCM_TYPE:
    #endif
                    wc_Sm4Free(&ctx->cipher.sm4);
            }
#endif
        }
        return ret;
    }

    int wolfSSL_EVP_CIPHER_CTX_cleanup(WOLFSSL_EVP_CIPHER_CTX* ctx)
    {
        int ret = WOLFSSL_SUCCESS;
        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_cleanup");
        if (ctx) {
            wolfSSL_EVP_CIPHER_CTX_cleanup_cipher(ctx);
            ctx->cipherType = WOLFSSL_EVP_CIPH_TYPE_INIT;  /* not yet initialized  */
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
            if (ctx->key) {
                ForceZero(ctx->key, CHACHA20_POLY1305_AEAD_KEYSIZE);
                XFREE(ctx->key, NULL, DYNAMIC_TYPE_OPENSSL);
                ctx->key = NULL;
            }
#endif
            ctx->keyLen     = 0;
#ifdef HAVE_WOLFSSL_EVP_CIPHER_CTX_IV
            ctx->ivSz       = 0;
#endif
#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || defined(HAVE_ARIA) || \
    defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM)
            XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
            ctx->authBuffer = NULL;
            ctx->authBufferLen = 0;
            XFREE(ctx->authIn, NULL, DYNAMIC_TYPE_OPENSSL);
            ctx->authIn = NULL;
            ctx->authInSz = 0;
            ctx->authIvGenEnable = 0;
            ctx->authIncIv = 0;
            ctx->authIvUsed = 1;
            ctx->authMsgTried = 0;
            ctx->authMsgDone = 0;
#endif
#ifdef WOLFSSL_EVP_AES_KEYWRAP
            ctx->kwIvSupplied = 0;
#endif
        }

        return ret;
    }

    /* Permanent stub for Qt compilation. */
    #if defined(WOLFSSL_QT) && !defined(NO_WOLFSSL_STUB)
    const WOLFSSL_EVP_CIPHER* wolfSSL_EVP_rc2_cbc(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_rc2_cbc");
        WOLFSSL_STUB("EVP_rc2_cbc");
        return NULL;
    }
    #endif

#if defined(WOLFSSL_ENCRYPTED_KEYS) && !defined(NO_PWDBASED)

    int wolfSSL_EVP_BytesToKey(const WOLFSSL_EVP_CIPHER* type,
                       const WOLFSSL_EVP_MD* md, const byte* salt,
                       const byte* data, int sz, int count, byte* key, byte* iv)
    {
        int ret;
        int hashType = WC_HASH_TYPE_NONE;
        int saltSz = 0;
        WC_DECLARE_VAR(info, EncryptedInfo, 1, 0);

    #ifdef WOLFSSL_SMALL_STACK
        info = (EncryptedInfo*)XMALLOC(sizeof(EncryptedInfo), NULL,
                                       DYNAMIC_TYPE_ENCRYPTEDINFO);
        if (info == NULL) {
            WOLFSSL_MSG("malloc failed");
            return WOLFSSL_FAILURE;
        }
    #endif

        XMEMSET(info, 0, sizeof(EncryptedInfo));

        ret = wc_EncryptedInfoGet(info, type);
        if (ret < 0)
            goto end;

        if (data == NULL) {
            ret = (int)info->keySz;
            goto end;
        }

        ret = wolfSSL_EVP_get_hashinfo(md, &hashType, NULL);
        if (ret == WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
            goto end;

        /* OpenSSL treats count <= 0 as 1 iteration */
        if (count <= 0)
            count = 1;

        if (salt != NULL)
            saltSz = EVP_SALT_SIZE;

        ret = wc_PBKDF1_ex(key, (int)info->keySz, iv, (int)info->ivSz, data, sz,
                           salt, saltSz, count, hashType, NULL);
        if (ret == 0)
            ret = (int)info->keySz;

    end:
        WC_FREE_VAR_EX(info, NULL, DYNAMIC_TYPE_ENCRYPTEDINFO);
        if (ret < 0)
            return 0; /* failure - for compatibility */

        return ret;
    }

#endif /* WOLFSSL_ENCRYPTED_KEYS && !NO_PWDBASED */


#ifndef NO_AES
#if defined(WOLFSSL_AES_128) || defined(WOLFSSL_AES_192) || \
    defined(WOLFSSL_AES_256)
    #define AES_SIZE_ANY
#endif

#if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_COUNTER) || \
    defined(HAVE_AES_ECB) || defined(WOLFSSL_AES_CFB) || \
    defined(WOLFSSL_AES_OFB) || defined(WOLFSSL_AES_DIRECT)
    #define AES_SET_KEY
#endif

#if defined(AES_SIZE_ANY) && defined(AES_SET_KEY)
    static int   AesSetKey_ex(Aes* aes, const byte* key, word32 len,
                              const byte* iv, int dir, int direct)
    {
        int ret;
        /* wc_AesSetKey clear aes.reg if iv == NULL.
           Keep IV for openSSL compatibility */
        if (iv == NULL)
            XMEMCPY((byte *)aes->tmp, (byte *)aes->reg, WC_AES_BLOCK_SIZE);
        if (direct) {
        #if defined(WOLFSSL_AES_DIRECT)
            ret = wc_AesSetKeyDirect(aes, key, len, iv, dir);
        #else
            ret = NOT_COMPILED_IN;
        #endif
        }
        else {
            ret = wc_AesSetKey(aes, key, len, iv, dir);
        }
        if (iv == NULL)
            XMEMCPY((byte *)aes->reg, (byte *)aes->tmp, WC_AES_BLOCK_SIZE);
        return ret;
    }
#endif /* AES_ANY_SIZE && AES_SET_KEY */
#endif /* NO_AES */

#if defined(HAVE_AESGCM) && ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
    || FIPS_VERSION_GE(2,0))
    static int EvpCipherInitAesGCM(WOLFSSL_EVP_CIPHER_CTX* ctx,
                                   const WOLFSSL_EVP_CIPHER* type,
                                   const byte* key, const byte* iv, int enc)
    {
        int ret = WOLFSSL_SUCCESS;

        XFREE(ctx->authIn, NULL, DYNAMIC_TYPE_OPENSSL);
        ctx->authIn = NULL;
        ctx->authInSz = 0;
        ctx->authMsgTried = 0;
        ctx->authMsgDone = 0;

        ctx->block_size = WC_AES_BLOCK_SIZE;
        ctx->authTagSz = WC_AES_BLOCK_SIZE;
        if (ctx->ivSz == 0) {
            ctx->ivSz = GCM_NONCE_MID_SZ;
        }
        ctx->flags &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
        ctx->flags |= WOLFSSL_EVP_CIPH_GCM_MODE |
                      WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
        if (enc == 0 || enc == 1) {
            ctx->enc = enc ? 1 : 0;
        }

    #ifdef WOLFSSL_AES_128
        if (ctx->cipherType == WC_AES_128_GCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_GCM))) {
            WOLFSSL_MSG("EVP_AES_128_GCM");
            ctx->cipherType = WC_AES_128_GCM_TYPE;
            ctx->keyLen = AES_128_KEY_SIZE;
        }
    #endif
    #ifdef WOLFSSL_AES_192
        if (ctx->cipherType == WC_AES_192_GCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_GCM))) {
            WOLFSSL_MSG("EVP_AES_192_GCM");
            ctx->cipherType = WC_AES_192_GCM_TYPE;
            ctx->keyLen = AES_192_KEY_SIZE;
        }
    #endif
    #ifdef WOLFSSL_AES_256
        if (ctx->cipherType == WC_AES_256_GCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_GCM))) {
            WOLFSSL_MSG("EVP_AES_256_GCM");
            ctx->cipherType = WC_AES_256_GCM_TYPE;
            ctx->keyLen = AES_256_KEY_SIZE;
        }
    #endif

        if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
            if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                ret = WOLFSSL_FAILURE;
            else
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
        }

    #ifndef WOLFSSL_AESGCM_STREAM
        if (ret == WOLFSSL_SUCCESS && key &&
            wc_AesGcmSetKey(&ctx->cipher.aes, key, ctx->keyLen)) {
            WOLFSSL_MSG("wc_AesGcmSetKey() failed");
            ret = WOLFSSL_FAILURE;
        }
    #endif /* !WOLFSSL_AESGCM_STREAM */
        if (ret == WOLFSSL_SUCCESS && iv &&
            wc_AesGcmSetExtIV(&ctx->cipher.aes, iv, (word32)ctx->ivSz)) {
            WOLFSSL_MSG("wc_AesGcmSetExtIV() failed");
            ret = WOLFSSL_FAILURE;
        }
    #ifdef WOLFSSL_AESGCM_STREAM
        /*
         * Initialize with key and IV if available. wc_AesGcmInit will fail
         * if called with IV only and no key has been set.
         */
        if (ret == WOLFSSL_SUCCESS &&
            (key || (iv && ctx->cipher.aes.gcmKeySet)) &&
            wc_AesGcmInit(&ctx->cipher.aes, key,
                          (key == NULL) ? 0 : (word32)ctx->keyLen, iv,
                          (iv == NULL) ? 0 : (word32)ctx->ivSz) != 0) {
            WOLFSSL_MSG("wc_AesGcmInit() failed");
            ret = WOLFSSL_FAILURE;
        }
    #endif /* WOLFSSL_AESGCM_STREAM */

        /*
         * OpenSSL clears this flag, which permits subsequent use of
         * EVP_CTRL_GCM_IV_GEN, when EVP_CipherInit is called with no key.
         * If a key is provided, the flag retains its value.
         */
        if (ret == WOLFSSL_SUCCESS && key == NULL) {
            ctx->authIvGenEnable = 0;
        }

        return ret;
    }

    static int EvpCipherAesGCM(WOLFSSL_EVP_CIPHER_CTX* ctx, byte* dst,
                               const byte* src, word32 len)
    {
        int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);

    #ifndef WOLFSSL_AESGCM_STREAM
        /* No destination means only AAD. */
        if (src != NULL && dst == NULL) {
            ret = wolfSSL_EVP_CipherUpdate_GCM_AAD(ctx, src, len);
            ctx->authMsgTried = 0;
            ctx->authMsgDone = 0;
        }
        /* A final with no payload call seals or opens an empty message. */
        else if (src != NULL || (len == 0 && !ctx->authMsgTried)) {
            if (ctx->enc) {
                ret = wc_AesGcmEncrypt(&ctx->cipher.aes,
                        (src != NULL) ? dst : ctx->buf,
                        (src != NULL) ? src : ctx->buf, len,
                        ctx->iv, ctx->ivSz, ctx->authTag,
                        ctx->authTagSz, ctx->authIn,
                        ctx->authInSz);
            }
            else {
                /* Some backends reject NULL even for an empty message. */
                ret = wc_AesGcmDecrypt(&ctx->cipher.aes,
                        (src != NULL) ? dst : ctx->buf,
                        (src != NULL) ? src : ctx->buf, len,
                        ctx->iv, ctx->ivSz, ctx->authTag,
                        ctx->authTagSz, ctx->authIn,
                        ctx->authInSz);
            }
            /* Only a failed open keeps its IV; a failed seal may have
             * exposed ciphertext. */
            if (((ret == 0) || ctx->enc) && ctx->authIncIv) {
                IncCtr((byte*)ctx->cipher.aes.reg,
                       ctx->cipher.aes.nonceSz);
                ctx->authIncIv = 0;
            }
            else if (ctx->enc) {
                /* IV_GEN must not reissue this sealed nonce. */
                ctx->authIvUsed = 1;
            }
            if ((ret != 0) && ctx->enc &&
                    (wolfSSL_StoreExternalIV(ctx) != WOLFSSL_SUCCESS)) {
                WOLFSSL_MSG("wolfSSL_StoreExternalIV failed");
            }
            ctx->authMsgTried = 1;
            ctx->authMsgDone = (ret == 0);
        }
        else if (!ctx->enc && !ctx->authMsgDone) {
            ret = WC_NO_ERR_TRACE(AES_GCM_AUTH_E);
        }
    #else
        /*
         * No need to call wc_AesGcmInit. Should have been called by
         * wolfSSL_EVP_CipherInit.
         */
        /* NULL dst and non-NULL src means only AAD. */
        if (src != NULL && dst == NULL) {
            if (ctx->enc) {
                ret = wc_AesGcmEncryptUpdate(&ctx->cipher.aes, NULL,
                    NULL, 0, src, len);
            }
            else {
                ret = wc_AesGcmDecryptUpdate(&ctx->cipher.aes, NULL,
                    NULL, 0, src, len);
            }
        }
        /* Only plain/cipher text. */
        else if (src != NULL && dst != NULL) {
            if (ctx->enc) {
                ret = wc_AesGcmEncryptUpdate(&ctx->cipher.aes, dst, src,
                    len, NULL, 0);
            }
            else {
                ret = wc_AesGcmDecryptUpdate(&ctx->cipher.aes, dst, src,
                    len, NULL, 0);
            }
        }
        /*
         * src == NULL is analogous to other "final"-type functions
         * (e.g. EVP_CipherFinal). Calculates tag on encrypt
         * and checks tag on decrypt.
         */
        else {
            if (ctx->enc) {
                /* Calculate authentication tag. */
                ret = EvpAesGcmEncryptFinal(ctx);
                /*
                 * wc_AesGcmEncryptFinal increments the IV in
                 * ctx->cipher.aes.reg, so we don't call IncCtr here.
                 */
            }
            else {
                /* Calculate authentication tag and compare. */
                ret = wc_AesGcmDecryptFinal(&ctx->cipher.aes,
                    ctx->authTag, (word32)ctx->authTagSz);
                if ((ret == 0) && ctx->authIncIv) {
                    IncCtr((byte*)ctx->cipher.aes.reg,
                           ctx->cipher.aes.nonceSz);
                }
            }
            /* Reinitialize for subsequent wolfSSL_EVP_Cipher calls. */
            if (wc_AesGcmInit(&ctx->cipher.aes, NULL, 0,
                              (byte*)ctx->cipher.aes.reg,
                              (word32)ctx->ivSz) != 0) {
                WOLFSSL_MSG("wc_AesGcmInit failed");
                return WOLFSSL_FAILURE;
            }
            /* Only a failed open keeps its generated IV for a retry. */
            if ((ret == 0) || ctx->enc) {
                ctx->authIncIv = 0;
            }
            if ((ret != 0) && ctx->enc &&
                    (wolfSSL_StoreExternalIV(ctx) != WOLFSSL_SUCCESS)) {
                WOLFSSL_MSG("wolfSSL_StoreExternalIV failed");
            }
        }
    #endif /* WOLFSSL_AESGCM_STREAM */
        if (src == NULL) {
            /*
             * Clear any leftover AAD on final (final is when src is
             * NULL).
             */
            if (ctx->authIn != NULL) {
                XMEMSET(ctx->authIn, 0, (size_t)ctx->authInSz);
            }
            ctx->authInSz = 0;
        }
        if (ret == 0) {
            ret = (int)len;
        }

        return ret;
    }
#endif /* HAVE_AESGCM && ((!HAVE_FIPS && !HAVE_SELFTEST) ||
        * HAVE_FIPS_VERSION >= 2 */

    /* return WOLFSSL_SUCCESS on ok, 0 on failure to match API compatibility */
#if defined(HAVE_AESCCM) && ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
    || FIPS_VERSION_GE(2,0))
    static int EvpCipherInitAesCCM(WOLFSSL_EVP_CIPHER_CTX* ctx,
                                   const WOLFSSL_EVP_CIPHER* type,
                                   const byte* key, const byte* iv, int enc)
    {
        int ret = WOLFSSL_SUCCESS;

        XFREE(ctx->authIn, NULL, DYNAMIC_TYPE_OPENSSL);
        ctx->authIn = NULL;
        ctx->authInSz = 0;
        ctx->authMsgTried = 0;
        ctx->authMsgDone = 0;

        ctx->block_size = WC_AES_BLOCK_SIZE;
        ctx->authTagSz = WC_AES_BLOCK_SIZE;
        if (ctx->ivSz == 0) {
            ctx->ivSz = GCM_NONCE_MID_SZ;
        }
        ctx->flags &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
        ctx->flags |= WOLFSSL_EVP_CIPH_CCM_MODE |
                      WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
        if (enc == 0 || enc == 1) {
            ctx->enc = enc ? 1 : 0;
        }

    #ifdef WOLFSSL_AES_128
        if (ctx->cipherType == WC_AES_128_CCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_CCM))) {
            WOLFSSL_MSG("EVP_AES_128_CCM");
            ctx->cipherType = WC_AES_128_CCM_TYPE;
            ctx->keyLen = AES_128_KEY_SIZE;
        }
    #endif
    #ifdef WOLFSSL_AES_192
        if (ctx->cipherType == WC_AES_192_CCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_CCM))) {
            WOLFSSL_MSG("EVP_AES_192_CCM");
            ctx->cipherType = WC_AES_192_CCM_TYPE;
            ctx->keyLen = AES_192_KEY_SIZE;
        }
    #endif
    #ifdef WOLFSSL_AES_256
        if (ctx->cipherType == WC_AES_256_CCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_CCM))) {
            WOLFSSL_MSG("EVP_AES_256_CCM");
            ctx->cipherType = WC_AES_256_CCM_TYPE;
            ctx->keyLen = AES_256_KEY_SIZE;
        }
    #endif

        if (ret == WOLFSSL_SUCCESS) {
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0) {
                    WOLFSSL_MSG("wc_AesInit() failed");
                    ret = WOLFSSL_FAILURE;
                } else
                    ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
        }

        if (ret == WOLFSSL_SUCCESS && key &&
            wc_AesCcmSetKey(&ctx->cipher.aes, key, (word32)ctx->keyLen)) {
            WOLFSSL_MSG("wc_AesCcmSetKey() failed");
            ret = WOLFSSL_FAILURE;
        }
        if (ret == WOLFSSL_SUCCESS && iv &&
            wc_AesCcmSetNonce(&ctx->cipher.aes, iv, (word32)ctx->ivSz)) {
            WOLFSSL_MSG("wc_AesCcmSetNonce() failed");
            ret = WOLFSSL_FAILURE;
        }
        if (ret == WOLFSSL_SUCCESS && iv && iv != ctx->iv) {
            XMEMCPY(ctx->iv, iv, (size_t)ctx->ivSz);
        }
        /*
         * OpenSSL clears this flag, which permits subsequent use of
         * EVP_CTRL_CCM_IV_GEN, when EVP_CipherInit is called with no key.
         * If a key is provided, the flag retains its value.
         */
        if (ret == WOLFSSL_SUCCESS && key == NULL) {
            ctx->authIvGenEnable = 0;
        }

        return ret;
    }

    static int EvpCipherAesCCM(WOLFSSL_EVP_CIPHER_CTX* ctx, byte* dst,
                               const byte* src, word32 len)
    {
        int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);

        /* No destination means only AAD. */
        if (src != NULL && dst == NULL) {
            ret = wolfSSL_EVP_CipherUpdate_CCM_AAD(ctx, src, (int)len);
            ctx->authMsgTried = 0;
            ctx->authMsgDone = 0;
        }
        /* No source and no payload call yet seals or opens an empty
         * message. */
        else if (src != NULL || (dst != NULL && len == 0 &&
                !ctx->authMsgTried)) {
            if (ctx->enc) {
                if (ctx->authIvUsed) {
                    EvpAeadDiscardMessage(ctx);
                    return WC_NO_ERR_TRACE(BAD_STATE_E);
                }
                ret = wc_AesCcmEncrypt(&ctx->cipher.aes,
                        (src != NULL) ? dst : ctx->buf,
                        (src != NULL) ? src : ctx->buf, len,
                        ctx->iv, (word32)ctx->ivSz, ctx->authTag,
                        (word32)ctx->authTagSz, ctx->authIn,
                        (word32)ctx->authInSz);
            }
            else {
                /* Some backends reject NULL even for an empty message. */
                ret = wc_AesCcmDecrypt(&ctx->cipher.aes,
                        (src != NULL) ? dst : ctx->buf,
                        (src != NULL) ? src : ctx->buf, len,
                        ctx->iv, (word32)ctx->ivSz, ctx->authTag,
                        (word32)ctx->authTagSz, ctx->authIn,
                        (word32)ctx->authInSz);
            }
            /* Only a failed open keeps its IV and AAD; a failed seal may
             * have exposed ciphertext. */
            if (ctx->authIncIv) {
                if ((ret == 0) || ctx->enc) {
                    IncCtr(ctx->iv, (word32)ctx->ivSz);
                    ctx->authIncIv = 0;
                }
            }
            else {
                ctx->authIvUsed = 1;
            }
            if ((ret == 0) || ctx->enc) {
                EvpAeadDiscardMessage(ctx);
            }
            ctx->authMsgTried = 1;
            ctx->authMsgDone = (ret == 0);
        }
        if (src == NULL) {
            /*
             * Clear any leftover AAD on final (final is when src is
             * NULL).
             */
            if (ctx->authIn != NULL) {
                XMEMSET(ctx->authIn, 0, (size_t)ctx->authInSz);
            }
            ctx->authInSz = 0;
        }
        if (ret == 0) {
            ret = (int)len;
        }

        return ret;
    }
#endif /* HAVE_AESCCM && ((!HAVE_FIPS && !HAVE_SELFTEST) ||
        * HAVE_FIPS_VERSION >= 2 */

#if defined(HAVE_ARIA) && ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
    || FIPS_VERSION_GE(2,0))
    static int EvpCipherInitAriaGCM(WOLFSSL_EVP_CIPHER_CTX* ctx,
                                    const WOLFSSL_EVP_CIPHER* type,
                                    const byte* key, const byte* iv, int enc)
    {
        int ret = WOLFSSL_SUCCESS;

        if (ctx->cipherType == WC_ARIA_128_GCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_ARIA_128_GCM))) {
            WOLFSSL_MSG("EVP_ARIA_128_GCM");
            ctx->cipherType = WC_ARIA_128_GCM_TYPE;
            ctx->keyLen = ARIA_128_KEY_SIZE;
        } else if (ctx->cipherType == WC_ARIA_192_GCM_TYPE ||
                   (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_ARIA_192_GCM))) {
            WOLFSSL_MSG("EVP_ARIA_192_GCM");
            ctx->cipherType = WC_ARIA_192_GCM_TYPE;
            ctx->keyLen = ARIA_192_KEY_SIZE;
        } else if (ctx->cipherType == WC_ARIA_256_GCM_TYPE ||
                   (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_ARIA_256_GCM))) {
            WOLFSSL_MSG("EVP_ARIA_256_GCM");
            ctx->cipherType = WC_ARIA_256_GCM_TYPE;
            ctx->keyLen = ARIA_256_KEY_SIZE;
        } else {
            WOLFSSL_MSG("Unrecognized cipher type");
            return WOLFSSL_FAILURE;
        }

        XFREE(ctx->authIn, NULL, DYNAMIC_TYPE_OPENSSL);
        ctx->authIn = NULL;
        ctx->authInSz = 0;

        ctx->block_size = WC_AES_BLOCK_SIZE;
        ctx->authTagSz = WC_AES_BLOCK_SIZE;
        if (ctx->ivSz == 0) {
            ctx->ivSz = GCM_NONCE_MID_SZ;
        }
        ctx->flags &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
        ctx->flags |= WOLFSSL_EVP_CIPH_GCM_MODE |
                      WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
        if (enc == 0 || enc == 1) {
            ctx->enc = enc ? 1 : 0;
        }

        /* Re-opening the session destroys the key and nonce, so only a new
         * cipher selection opens one; wc_AriaSetKey replaces the key. */
        if ((type != NULL) || (ctx->cipher.aria.hSession == NULL)) {
            switch(ctx->cipherType) {
                case WC_ARIA_128_GCM_TYPE:
                    ret = wc_AriaInitCrypt(&ctx->cipher.aria,
                                           MC_ALGID_ARIA_128BITKEY);
                    break;
                case WC_ARIA_192_GCM_TYPE:
                    ret = wc_AriaInitCrypt(&ctx->cipher.aria,
                                           MC_ALGID_ARIA_192BITKEY);
                    break;
                case WC_ARIA_256_GCM_TYPE:
                    ret = wc_AriaInitCrypt(&ctx->cipher.aria,
                                           MC_ALGID_ARIA_256BITKEY);
                    break;
                default:
                    /* This should never happen */
                    WOLFSSL_MSG("Unimplemented cipherType");
                    return WOLFSSL_NOT_IMPLEMENTED;
            }
            if (ret != 0) {
                WOLFSSL_MSG(MC_GetErrorString(ret));
                WOLFSSL_MSG(MC_GetError(ctx->cipher.aria.hSession));
                return WOLFSSL_FAILURE;
            }
        }

        if (key && wc_AriaSetKey(&ctx->cipher.aria, (byte *)key)) {
            WOLFSSL_MSG("wc_AriaSetKey() failed");
            return WOLFSSL_FAILURE;
        }
        if (iv && wc_AriaGcmSetExtIV(&ctx->cipher.aria, iv, ctx->ivSz)) {
            WOLFSSL_MSG("wc_AriaGcmSetIV() failed");
            return WOLFSSL_FAILURE;
        }
        /* As for AES: a keyless init disarms EVP_CTRL_GCM_IV_GEN. */
        if (key == NULL) {
            ctx->authIvGenEnable = 0;
        }

        return WOLFSSL_SUCCESS;
    }
#endif /* HAVE_ARIA && ((!HAVE_FIPS && !HAVE_SELFTEST) ||
        * HAVE_FIPS_VERSION >= 2 */

    /* return WOLFSSL_SUCCESS on ok, 0 on failure to match API compatibility */
    int wolfSSL_EVP_CipherInit(WOLFSSL_EVP_CIPHER_CTX* ctx,
                               const WOLFSSL_EVP_CIPHER* type, const byte* key,
                               const byte* iv, int enc)
    {
        int ret = 0;
        unsigned long keepFlags = 0;
#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || defined(HAVE_ARIA) || \
    defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM) || \
    defined(WOLFSSL_EVP_AES_KEYWRAP)
        /* Recorded before a NULL IV is replaced with the context's own
         * buffer below. */
        int ivProvided = (iv != NULL);
#endif
        (void)key;
        (void)iv;
        (void)enc;

        WOLFSSL_ENTER("wolfSSL_EVP_CipherInit");
        if (ctx == NULL) {
            WOLFSSL_MSG("no ctx");
            return WOLFSSL_FAILURE;
        }

        if (type == NULL && ctx->cipherType == WOLFSSL_EVP_CIPH_TYPE_INIT) {
            WOLFSSL_MSG("no type set");
            return WOLFSSL_FAILURE;
        }
        if (type != NULL) {
            int newType = (int)cipherType(type);
            if ((newType == 0) && EVP_CIPHER_TYPE_MATCHES(type, EVP_NULL))
                newType = WC_NULL_CIPHER_TYPE;
            /* Re-initializing a used context for a different cipher must
             * discard the previous cipher's key, IV and state so that only the
             * requested cipher's setup runs below. */
            if ((newType != 0) &&
                    (ctx->cipherType != WOLFSSL_EVP_CIPH_TYPE_INIT) &&
                    ((int)ctx->cipherType != newType)) {
                /* A change of cipher keeps the no-padding flag, as OpenSSL
                 * does; a reset does not. */
                keepFlags = ctx->flags & WOLFSSL_EVP_CIPH_NO_PADDING;
                wolfSSL_EVP_CIPHER_CTX_cleanup(ctx);
                if ((enc == 0) || (enc == 1))
                    ctx->enc = (unsigned char)enc;
            }
        }
        if (ctx->cipherType == WOLFSSL_EVP_CIPH_TYPE_INIT){
            /* only first EVP_CipherInit invoke. ctx->cipherType is set below */
            XMEMSET(&ctx->cipher, 0, sizeof(ctx->cipher));
            ctx->flags   = keepFlags;
#ifdef HAVE_WOLFSSL_EVP_CIPHER_CTX_IV
            /* Don't let a NULL-IV init reuse the previous cipher's IV. */
            if (iv == NULL)
                XMEMSET(ctx->iv, 0, sizeof(ctx->iv));
#endif
        }

        /* always clear buffer state */
        ctx->bufUsed = 0;
        ctx->lastUsed = 0;
#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || defined(HAVE_ARIA) || \
    defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM)
        /* Init starts a new message: drop data of an unfinished one. */
        if (ctx->authBuffer != NULL) {
            ForceZero(ctx->authBuffer, (word32)ctx->authBufferLen);
        }
        XFREE(ctx->authBuffer, NULL, DYNAMIC_TYPE_OPENSSL);
        ctx->authBuffer = NULL;
        ctx->authBufferLen = 0;
#endif

#ifdef HAVE_WOLFSSL_EVP_CIPHER_CTX_IV
        if (!iv && ctx->ivSz) {
            iv = ctx->iv;
        }
#endif

#ifndef NO_AES
    #if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
        #ifdef WOLFSSL_AES_128
        if (ctx->cipherType == WC_AES_128_CBC_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_CBC))) {
            WOLFSSL_MSG("EVP_AES_128_CBC");
            ctx->cipherType = WC_AES_128_CBC_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CBC_MODE;
            ctx->keyLen     = 16;
            ctx->block_size = WC_AES_BLOCK_SIZE;
            ctx->ivSz       = WC_AES_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                            iv, ctx->enc ? AES_ENCRYPTION : AES_DECRYPTION, 0);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_128 */
        #ifdef WOLFSSL_AES_192
        if (ctx->cipherType == WC_AES_192_CBC_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_CBC))) {
            WOLFSSL_MSG("EVP_AES_192_CBC");
            ctx->cipherType = WC_AES_192_CBC_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CBC_MODE;
            ctx->keyLen     = 24;
            ctx->block_size = WC_AES_BLOCK_SIZE;
            ctx->ivSz       = WC_AES_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                            iv, ctx->enc ? AES_ENCRYPTION : AES_DECRYPTION, 0);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_192 */
        #ifdef WOLFSSL_AES_256
        if (ctx->cipherType == WC_AES_256_CBC_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_CBC))) {
            WOLFSSL_MSG("EVP_AES_256_CBC");
            ctx->cipherType = WC_AES_256_CBC_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CBC_MODE;
            ctx->keyLen     = 32;
            ctx->block_size = WC_AES_BLOCK_SIZE;
            ctx->ivSz       = WC_AES_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                            iv, ctx->enc ? AES_ENCRYPTION : AES_DECRYPTION, 0);
                if (ret != 0){
                    WOLFSSL_MSG("AesSetKey() failed");
                    return WOLFSSL_FAILURE;
                }
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0){
                    WOLFSSL_MSG("wc_AesSetIV() failed");
                    return WOLFSSL_FAILURE;
                }
            }
        }
        #endif /* WOLFSSL_AES_256 */
    #endif /* HAVE_AES_CBC || WOLFSSL_AES_DIRECT */
    #if defined(HAVE_AESGCM) && ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
        || FIPS_VERSION_GE(2,0))
        if (FALSE
        #ifdef WOLFSSL_AES_128
            || ctx->cipherType == WC_AES_128_GCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_GCM))
        #endif
        #ifdef WOLFSSL_AES_192
            || ctx->cipherType == WC_AES_192_GCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_GCM))
        #endif
        #ifdef WOLFSSL_AES_256
            || ctx->cipherType == WC_AES_256_GCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_GCM))
        #endif
          ) {
            if (EvpCipherInitAesGCM(ctx, type, key, iv, enc)
                != WOLFSSL_SUCCESS) {
                return WOLFSSL_FAILURE;
            }
        }
    #endif /* HAVE_AESGCM && ((!HAVE_FIPS && !HAVE_SELFTEST) ||
            * HAVE_FIPS_VERSION >= 2 */
    #if defined(HAVE_AESCCM) && \
        ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
            || FIPS_VERSION_GE(2,0))
        if (FALSE
        #ifdef WOLFSSL_AES_128
            || ctx->cipherType == WC_AES_128_CCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_CCM))
        #endif
        #ifdef WOLFSSL_AES_192
            || ctx->cipherType == WC_AES_192_CCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_CCM))
        #endif
        #ifdef WOLFSSL_AES_256
            || ctx->cipherType == WC_AES_256_CCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_CCM))
        #endif
          )
        {
            if (EvpCipherInitAesCCM(ctx, type, key, iv, enc)
                != WOLFSSL_SUCCESS) {
                return WOLFSSL_FAILURE;
            }
            if (ivProvided) {
                ctx->authIvUsed = 0;
                ctx->authIncIv = 0;
            }
            else if (type != NULL)
                ctx->authIvUsed = 1;
        }
    #endif /* HAVE_AESCCM && ((!HAVE_FIPS && !HAVE_SELFTEST) ||
            * HAVE_FIPS_VERSION >= 2 */
#ifdef WOLFSSL_AES_COUNTER
        #ifdef WOLFSSL_AES_128
        if (ctx->cipherType == WC_AES_128_CTR_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_CTR))) {
            WOLFSSL_MSG("EVP_AES_128_CTR");
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->cipherType = WC_AES_128_CTR_TYPE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CTR_MODE;
            ctx->keyLen     = 16;
            ctx->block_size = WOLFSSL_NO_PADDING_BLOCK_SIZE;
            ctx->ivSz       = WC_AES_BLOCK_SIZE;
#if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB)
            ctx->cipher.aes.left = 0;
#endif
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret =  AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 1);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_128 */
        #ifdef WOLFSSL_AES_192
        if (ctx->cipherType == WC_AES_192_CTR_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_CTR))) {
            WOLFSSL_MSG("EVP_AES_192_CTR");
            ctx->cipherType = WC_AES_192_CTR_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CTR_MODE;
            ctx->keyLen     = 24;
            ctx->block_size = WOLFSSL_NO_PADDING_BLOCK_SIZE;
            ctx->ivSz       = WC_AES_BLOCK_SIZE;
#if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB)
            ctx->cipher.aes.left = 0;
#endif
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 1);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_192 */
        #ifdef WOLFSSL_AES_256
        if (ctx->cipherType == WC_AES_256_CTR_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_CTR))) {
            WOLFSSL_MSG("EVP_AES_256_CTR");
            ctx->cipherType = WC_AES_256_CTR_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CTR_MODE;
            ctx->keyLen     = 32;
            ctx->block_size = WOLFSSL_NO_PADDING_BLOCK_SIZE;
            ctx->ivSz       = WC_AES_BLOCK_SIZE;
#if defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_CFB)
            ctx->cipher.aes.left = 0;
#endif
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 1);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_256 */
#endif /* WOLFSSL_AES_COUNTER */
    #ifdef HAVE_AES_ECB
        #ifdef WOLFSSL_AES_128
        if (ctx->cipherType == WC_AES_128_ECB_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_ECB))) {
            WOLFSSL_MSG("EVP_AES_128_ECB");
            ctx->cipherType = WC_AES_128_ECB_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_ECB_MODE;
            ctx->keyLen     = 16;
            ctx->block_size = WC_AES_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    NULL, ctx->enc ? AES_ENCRYPTION : AES_DECRYPTION, 1);
            }
            if (ret != 0)
                return WOLFSSL_FAILURE;
        }
        #endif /* WOLFSSL_AES_128 */
        #ifdef WOLFSSL_AES_192
        if (ctx->cipherType == WC_AES_192_ECB_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_ECB))) {
            WOLFSSL_MSG("EVP_AES_192_ECB");
            ctx->cipherType = WC_AES_192_ECB_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_ECB_MODE;
            ctx->keyLen     = 24;
            ctx->block_size = WC_AES_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    NULL, ctx->enc ? AES_ENCRYPTION : AES_DECRYPTION, 1);
            }
            if (ret != 0)
                return WOLFSSL_FAILURE;
        }
        #endif /* WOLFSSL_AES_192 */
        #ifdef WOLFSSL_AES_256
        if (ctx->cipherType == WC_AES_256_ECB_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_ECB))) {
            WOLFSSL_MSG("EVP_AES_256_ECB");
            ctx->cipherType = WC_AES_256_ECB_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_ECB_MODE;
            ctx->keyLen     = 32;
            ctx->block_size = WC_AES_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    NULL, ctx->enc ? AES_ENCRYPTION : AES_DECRYPTION, 1);
            }
            if (ret != 0)
                return WOLFSSL_FAILURE;
        }
        #endif /* WOLFSSL_AES_256 */
    #endif /* HAVE_AES_ECB */
    #ifdef WOLFSSL_AES_CFB
    #ifndef WOLFSSL_NO_AES_CFB_1_8
        #ifdef WOLFSSL_AES_128
        if (ctx->cipherType == WC_AES_128_CFB1_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_CFB1))) {
            WOLFSSL_MSG("EVP_AES_128_CFB1");
            ctx->cipherType = WC_AES_128_CFB1_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CFB_MODE;
            ctx->keyLen     = 16;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_128 */
        #ifdef WOLFSSL_AES_192
        if (ctx->cipherType == WC_AES_192_CFB1_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_CFB1))) {
            WOLFSSL_MSG("EVP_AES_192_CFB1");
            ctx->cipherType = WC_AES_192_CFB1_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CFB_MODE;
            ctx->keyLen     = 24;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_192 */
        #ifdef WOLFSSL_AES_256
        if (ctx->cipherType == WC_AES_256_CFB1_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_CFB1))) {
            WOLFSSL_MSG("EVP_AES_256_CFB1");
            ctx->cipherType = WC_AES_256_CFB1_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CFB_MODE;
            ctx->keyLen     = 32;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0){
                    WOLFSSL_MSG("AesSetKey() failed");
                    return WOLFSSL_FAILURE;
                }
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0){
                    WOLFSSL_MSG("wc_AesSetIV() failed");
                    return WOLFSSL_FAILURE;
                }
            }
        }
        #endif /* WOLFSSL_AES_256 */
        #ifdef WOLFSSL_AES_128
        if (ctx->cipherType == WC_AES_128_CFB8_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_CFB8))) {
            WOLFSSL_MSG("EVP_AES_128_CFB8");
            ctx->cipherType = WC_AES_128_CFB8_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CFB_MODE;
            ctx->keyLen     = 16;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_128 */
        #ifdef WOLFSSL_AES_192
        if (ctx->cipherType == WC_AES_192_CFB8_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_CFB8))) {
            WOLFSSL_MSG("EVP_AES_192_CFB8");
            ctx->cipherType = WC_AES_192_CFB8_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CFB_MODE;
            ctx->keyLen     = 24;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_192 */
        #ifdef WOLFSSL_AES_256
        if (ctx->cipherType == WC_AES_256_CFB8_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_CFB8))) {
            WOLFSSL_MSG("EVP_AES_256_CFB8");
            ctx->cipherType = WC_AES_256_CFB8_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CFB_MODE;
            ctx->keyLen     = 32;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0){
                    WOLFSSL_MSG("AesSetKey() failed");
                    return WOLFSSL_FAILURE;
                }
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0){
                    WOLFSSL_MSG("wc_AesSetIV() failed");
                    return WOLFSSL_FAILURE;
                }
            }
        }
        #endif /* WOLFSSL_AES_256 */
        #endif /* !WOLFSSL_NO_AES_CFB_1_8 */
        #ifdef WOLFSSL_AES_128
        if (ctx->cipherType == WC_AES_128_CFB128_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_CFB128))) {
            WOLFSSL_MSG("EVP_AES_128_CFB128");
            ctx->cipherType = WC_AES_128_CFB128_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CFB_MODE;
            ctx->keyLen     = 16;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_128 */
        #ifdef WOLFSSL_AES_192
        if (ctx->cipherType == WC_AES_192_CFB128_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_CFB128))) {
            WOLFSSL_MSG("EVP_AES_192_CFB128");
            ctx->cipherType = WC_AES_192_CFB128_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CFB_MODE;
            ctx->keyLen     = 24;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_192 */
        #ifdef WOLFSSL_AES_256
        if (ctx->cipherType == WC_AES_256_CFB128_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_CFB128))) {
            WOLFSSL_MSG("EVP_AES_256_CFB128");
            ctx->cipherType = WC_AES_256_CFB128_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CFB_MODE;
            ctx->keyLen     = 32;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0){
                    WOLFSSL_MSG("AesSetKey() failed");
                    return WOLFSSL_FAILURE;
                }
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0){
                    WOLFSSL_MSG("wc_AesSetIV() failed");
                    return WOLFSSL_FAILURE;
                }
            }
        }
        #endif /* WOLFSSL_AES_256 */
    #endif /* WOLFSSL_AES_CFB */
    #ifdef WOLFSSL_AES_OFB
        #ifdef WOLFSSL_AES_128
        if (ctx->cipherType == WC_AES_128_OFB_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_OFB))) {
            WOLFSSL_MSG("EVP_AES_128_OFB");
            ctx->cipherType = WC_AES_128_OFB_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_OFB_MODE;
            ctx->keyLen     = 16;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_128 */
        #ifdef WOLFSSL_AES_192
        if (ctx->cipherType == WC_AES_192_OFB_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_OFB))) {
            WOLFSSL_MSG("EVP_AES_192_OFB");
            ctx->cipherType = WC_AES_192_OFB_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_OFB_MODE;
            ctx->keyLen     = 24;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        #endif /* WOLFSSL_AES_192 */
        #ifdef WOLFSSL_AES_256
        if (ctx->cipherType == WC_AES_256_OFB_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_OFB))) {
            WOLFSSL_MSG("EVP_AES_256_OFB");
            ctx->cipherType = WC_AES_256_OFB_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_OFB_MODE;
            ctx->keyLen     = 32;
            ctx->block_size = 1;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                if (wc_AesInit(&ctx->cipher.aes, NULL, INVALID_DEVID) != 0)
                    return WOLFSSL_FAILURE;
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }
            if (key) {
                ret = AesSetKey_ex(&ctx->cipher.aes, key, (word32)ctx->keyLen,
                    iv, AES_ENCRYPTION, 0);
                if (ret != 0){
                    WOLFSSL_MSG("AesSetKey() failed");
                    return WOLFSSL_FAILURE;
                }
            }
            if (iv && key == NULL) {
                ret = wc_AesSetIV(&ctx->cipher.aes, iv);
                if (ret != 0){
                    WOLFSSL_MSG("wc_AesSetIV() failed");
                    return WOLFSSL_FAILURE;
                }
            }
        }
        #endif /* WOLFSSL_AES_256 */
    #endif /* WOLFSSL_AES_OFB */
        #if defined(WOLFSSL_AES_XTS) && \
            (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
        #ifdef WOLFSSL_AES_128
        if (ctx->cipherType == WC_AES_128_XTS_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_XTS))) {
            WOLFSSL_MSG("EVP_AES_128_XTS");
            ctx->cipherType = WC_AES_128_XTS_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_XTS_MODE;
            ctx->keyLen     = 32;
            ctx->block_size = 1;
            ctx->ivSz       = WC_AES_BLOCK_SIZE;

            if (iv != NULL) {
                if (iv != ctx->iv) /* Valgrind error when src == dst */
                    XMEMCPY(ctx->iv, iv, (size_t)ctx->ivSz);
            }
            else
                XMEMSET(ctx->iv, 0, WC_AES_BLOCK_SIZE);

            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;

            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                ret = wc_AesXtsInit(&ctx->cipher.xts, NULL, INVALID_DEVID);
                if (ret != 0) {
                    WOLFSSL_MSG("wc_AesXtsInit() failed");
                    return WOLFSSL_FAILURE;
                }
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }

            if (key) {
                ret = wc_AesXtsSetKeyNoInit(&ctx->cipher.xts, key,
                    (word32)ctx->keyLen,
                    ctx->enc ? AES_ENCRYPTION : AES_DECRYPTION);
                if (ret != 0) {
                    WOLFSSL_MSG("wc_AesXtsSetKey() failed");
                    return WOLFSSL_FAILURE;
                }
            }
        }
        #endif /* WOLFSSL_AES_128 */
        #ifdef WOLFSSL_AES_256
        if (ctx->cipherType == WC_AES_256_XTS_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_XTS))) {
            WOLFSSL_MSG("EVP_AES_256_XTS");
            ctx->cipherType = WC_AES_256_XTS_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_XTS_MODE;
            ctx->keyLen     = 64;
            ctx->block_size = 1;
            ctx->ivSz       = WC_AES_BLOCK_SIZE;

            if (iv != NULL) {
                if (iv != ctx->iv) /* Valgrind error when src == dst */
                    XMEMCPY(ctx->iv, iv, (size_t)ctx->ivSz);
            }
            else
                XMEMSET(ctx->iv, 0, WC_AES_BLOCK_SIZE);

            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;

            if (! (ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                ret = wc_AesXtsInit(&ctx->cipher.xts, NULL, INVALID_DEVID);
                if (ret != 0) {
                    WOLFSSL_MSG("wc_AesXtsInit() failed");
                    return WOLFSSL_FAILURE;
                }
                ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
            }

            if (key) {
                ret = wc_AesXtsSetKeyNoInit(&ctx->cipher.xts, key,
                    (word32)ctx->keyLen,
                    ctx->enc ? AES_ENCRYPTION : AES_DECRYPTION);
                if (ret != 0) {
                    WOLFSSL_MSG("wc_AesXtsSetKey() failed");
                    return WOLFSSL_FAILURE;
                }
            }
        }
        #endif /* WOLFSSL_AES_256 */
    #endif /* WOLFSSL_AES_XTS &&
              (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) */

    #if defined(WOLFSSL_EVP_AES_KEYWRAP)
        /* AES Key Wrap (RFC 3394).  The KEK is an ordinary AES key and the
         * wrapping is done in one shot by CipherUpdate, so only the key
         * schedule is needed here. */
        {
            int wrapKeyLen = 0;

            /* One cascade, as at most one can match, each branch keeping its
             * trailing else inside its own guard; nothing matching leaves
             * wrapKeyLen at 0.  A named cipher decides by itself and the
             * stored type is read only by a partial re-init naming none:
             * accepting either would let a stale stored type win, wrapping
             * for AES-256-WRAP under the first 16 bytes of the new KEK. */
        #ifdef WOLFSSL_AES_128
            if ((type != NULL) ?
                    EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_WRAP) :
                    (ctx->cipherType == WC_AES_128_WRAP_TYPE)) {
                WOLFSSL_MSG("EVP_AES_128_WRAP");
                ctx->cipherType = WC_AES_128_WRAP_TYPE;
                wrapKeyLen = 16;
            }
            else
        #endif
        #ifdef WOLFSSL_AES_192
            if ((type != NULL) ?
                    EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_WRAP) :
                    (ctx->cipherType == WC_AES_192_WRAP_TYPE)) {
                WOLFSSL_MSG("EVP_AES_192_WRAP");
                ctx->cipherType = WC_AES_192_WRAP_TYPE;
                wrapKeyLen = 24;
            }
            else
        #endif
        #ifdef WOLFSSL_AES_256
            if ((type != NULL) ?
                    EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_WRAP) :
                    (ctx->cipherType == WC_AES_256_WRAP_TYPE)) {
                WOLFSSL_MSG("EVP_AES_256_WRAP");
                ctx->cipherType = WC_AES_256_WRAP_TYPE;
                wrapKeyLen = 32;
            }
            else
        #endif
        #ifdef WOLFSSL_AES_KEYWRAP_PADDING
        #ifdef WOLFSSL_AES_128
            if ((type != NULL) ?
                    EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_128_WRAP_PAD) :
                    (ctx->cipherType == WC_AES_128_WRAP_PAD_TYPE)) {
                WOLFSSL_MSG("EVP_AES_128_WRAP_PAD");
                ctx->cipherType = WC_AES_128_WRAP_PAD_TYPE;
                wrapKeyLen = 16;
            }
            else
        #endif
        #ifdef WOLFSSL_AES_192
            if ((type != NULL) ?
                    EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_192_WRAP_PAD) :
                    (ctx->cipherType == WC_AES_192_WRAP_PAD_TYPE)) {
                WOLFSSL_MSG("EVP_AES_192_WRAP_PAD");
                ctx->cipherType = WC_AES_192_WRAP_PAD_TYPE;
                wrapKeyLen = 24;
            }
            else
        #endif
        #ifdef WOLFSSL_AES_256
            if ((type != NULL) ?
                    EVP_CIPHER_TYPE_MATCHES(type, EVP_AES_256_WRAP_PAD) :
                    (ctx->cipherType == WC_AES_256_WRAP_PAD_TYPE)) {
                WOLFSSL_MSG("EVP_AES_256_WRAP_PAD");
                ctx->cipherType = WC_AES_256_WRAP_PAD_TYPE;
                wrapKeyLen = 32;
            }
            else
        #endif
        #endif /* WOLFSSL_AES_KEYWRAP_PADDING */
            {
                /* Not one of the key wrap ciphers - the handling below is
                 * skipped and the usual cipher setup runs instead. */
            }

            if (wrapKeyLen != 0) {
                ctx->flags &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
                ctx->flags |= WOLFSSL_EVP_CIPH_WRAP_MODE;
                ctx->keyLen = wrapKeyLen;
                /* RFC 3394 works in 8 byte semiblocks. */
                ctx->block_size = 8;
                /* The unpadded form takes the whole 8 byte integrity check
                 * value; the padded form's AIV holds the message length in
                 * its low half, so only the constant half can be given. */
                ctx->ivSz = KEYWRAP_BLOCK_SIZE;
            #ifdef WOLFSSL_AES_KEYWRAP_PADDING
                if ((ctx->cipherType == WC_AES_128_WRAP_PAD_TYPE) ||
                        (ctx->cipherType == WC_AES_192_WRAP_PAD_TYPE) ||
                        (ctx->cipherType == WC_AES_256_WRAP_PAD_TYPE)) {
                    ctx->ivSz = KEYWRAP_BLOCK_SIZE / 2;
                }
            #endif

                /* Remember whether an ICV was given, so CipherUpdate can
                 * tell the RFC default from an explicit all-zero value.
                 * ivProvided rather than iv, since a NULL iv has by now been
                 * replaced with the context's own buffer, which on a reused
                 * context still holds the previous value.  As in OpenSSL's
                 * aes_wrap_init_key(), an init supplying a key establishes
                 * the ICV and one supplying neither leaves it alone. */
                if (ivProvided) {
                    if (iv != ctx->iv) {
                        XMEMCPY(ctx->iv, iv, (size_t)ctx->ivSz);
                    }
                    ctx->kwIvSupplied = 1;
                }
                else if (key != NULL) {
                    XMEMSET(ctx->iv, 0, (size_t)ctx->ivSz);
                    ctx->kwIvSupplied = 0;
                }

                if (enc == 0 || enc == 1) {
                    ctx->enc = enc ? 1 : 0;
                }

                /* Only once per context, as the context may be initialised
                 * again to change key or direction: a second wc_AesInit()
                 * would orphan what the first allocated. */
                if (!(ctx->flags & WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED)) {
                    if (wc_AesInit(&ctx->cipher.aes, NULL,
                            INVALID_DEVID) != 0) {
                        WOLFSSL_MSG("wc_AesInit() failed");
                        return WOLFSSL_FAILURE;
                    }
                    ctx->flags |= WOLFSSL_EVP_CIPH_LOW_LEVEL_INITED;
                }

                if (key != NULL) {
                    /* Wrapping uses the forward AES function and unwrapping
                     * the inverse, so the schedule direction follows enc. */
                    ret = AesSetKey_ex(&ctx->cipher.aes, key,
                        (word32)ctx->keyLen, NULL,
                        ctx->enc ? AES_ENCRYPTION : AES_DECRYPTION, 1);
                    if (ret != 0) {
                        WOLFSSL_MSG("AesSetKey_ex() failed");
                        return WOLFSSL_FAILURE;
                    }
                }
            }
        }
    #endif /* WOLFSSL_EVP_AES_KEYWRAP */
#endif /* NO_AES */
    #if defined(HAVE_ARIA)
        if (ctx->cipherType == WC_ARIA_128_GCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_ARIA_128_GCM))
            || ctx->cipherType == WC_ARIA_192_GCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_ARIA_192_GCM))
            || ctx->cipherType == WC_ARIA_256_GCM_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_ARIA_256_GCM))
          ) {
            if (EvpCipherInitAriaGCM(ctx, type, key, iv, enc)
                != WOLFSSL_SUCCESS) {
                return WOLFSSL_FAILURE;
            }
            if (ivProvided)
                ctx->authIvUsed = 0;
            else if (type != NULL)
                ctx->authIvUsed = 1;
        }
    #endif /* HAVE_ARIA */


#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        if (ctx->cipherType == WC_CHACHA20_POLY1305_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_CHACHA20_POLY1305))) {
            WOLFSSL_MSG("EVP_CHACHA20_POLY1305");
            ctx->cipherType = WC_CHACHA20_POLY1305_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
            ctx->keyLen     = CHACHA20_POLY1305_AEAD_KEYSIZE;
            ctx->block_size = CHACHA_CHUNK_BYTES;
            ctx->authTagSz  = CHACHA20_POLY1305_AEAD_AUTHTAG_SIZE;
            ctx->ivSz       = CHACHA20_POLY1305_AEAD_IV_SIZE;
            if (enc == 0 || enc == 1) {
                ctx->enc    = (byte) enc;
            }

            /* wolfSSL_EVP_CipherInit() may be called multiple times to
             * set key or iv alone. A common use case is to set key
             * and then init with another iv again and again after
             * update/finals. We need to preserve the key for those calls
             * since wc_ChaCha20Poly1305_Init() does not. */
            if (key != NULL) {
                if (!ctx->key) {
                    ctx->key = (byte*)XMALLOC((size_t)ctx->keyLen, NULL,
                                              DYNAMIC_TYPE_OPENSSL);
                    if (!ctx->key) {
                        return MEMORY_E;
                    }
                }
                XMEMCPY(ctx->key, key, (size_t)ctx->keyLen);
            }
            if ((ctx->key != NULL && iv != NULL) && wc_ChaCha20Poly1305_Init(
                    &ctx->cipher.chachaPoly, ctx->key, iv, ctx->enc) != 0) {
                WOLFSSL_MSG("wc_ChaCha20Poly1305_Init() failed");
                return WOLFSSL_FAILURE;
            }
        }
#endif
#ifdef HAVE_CHACHA
        if (ctx->cipherType == WC_CHACHA20_TYPE ||
            (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_CHACHA20))) {
            WOLFSSL_MSG("EVP_CHACHA20");
            ctx->cipherType = WC_CHACHA20_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->keyLen     = CHACHA_MAX_KEY_SZ;
            ctx->block_size = 1;
            ctx->ivSz       = WOLFSSL_EVP_CHACHA_IV_BYTES;
            if (enc == 0 || enc == 1) {
                ctx->enc    = (byte) enc;
            }
            if (key != NULL && wc_Chacha_SetKey(&ctx->cipher.chacha, key,
                    (word32)ctx->keyLen) != 0) {
                WOLFSSL_MSG("wc_Chacha_SetKey() failed");
                return WOLFSSL_FAILURE;
            }
            if (iv != NULL) {
                /* a bit silly. chacha takes an iv+counter and internally
                 * combines them to a new iv. EVP is given exactly *one* iv,
                 * so to pass it into chacha, we have to revert that first.
                 * The counter comes first in little-endian */
                word32 counter = (word32)iv[0] | ((word32)iv[1] << 8) |
                    ((word32)iv[2] << 16) | ((word32)iv[3] << 24);
                if (wc_Chacha_SetIV(&ctx->cipher.chacha,
                                    iv + sizeof(counter), counter) != 0) {

                    WOLFSSL_MSG("wc_Chacha_SetIV() failed");
                    return WOLFSSL_FAILURE;
                }
                /* OpenSSL carries the 32-bit counter into the next IV word */
                ctx->cipher.chacha.cntCarry = 1;
            }
        }
#endif
#ifdef WOLFSSL_SM4_ECB
        if (ctx->cipherType == WC_SM4_ECB_TYPE ||
                (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_SM4_ECB))) {
            WOLFSSL_MSG("EVP_SM4_ECB");
            ctx->cipherType = WC_SM4_ECB_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_ECB_MODE;
            ctx->keyLen     = SM4_KEY_SIZE;
            ctx->block_size = SM4_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (key) {
                ret = wc_Sm4SetKey(&ctx->cipher.sm4, key, ctx->keyLen);
            }
            if (ret != 0) {
                return WOLFSSL_FAILURE;
            }
        }
#endif
#ifdef WOLFSSL_SM4_CBC
        if (ctx->cipherType == WC_SM4_CBC_TYPE ||
                (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_SM4_CBC))) {
            WOLFSSL_MSG("EVP_SM4_CBC");
            ctx->cipherType = WC_SM4_CBC_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CBC_MODE;
            ctx->keyLen     = SM4_KEY_SIZE;
            ctx->block_size = SM4_BLOCK_SIZE;
            ctx->ivSz       = SM4_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (key != NULL) {
                ret = wc_Sm4SetKey(&ctx->cipher.sm4, key, ctx->keyLen);
                if (ret != 0) {
                    return WOLFSSL_FAILURE;
                }
            }
            if (iv != NULL) {
                ret = wc_Sm4SetIV(&ctx->cipher.sm4, iv);
                if (ret != 0) {
                    return WOLFSSL_FAILURE;
                }
            }
        }
#endif
#ifdef WOLFSSL_SM4_CTR
        if (ctx->cipherType == WC_SM4_CTR_TYPE ||
                (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_SM4_CTR))) {
            WOLFSSL_MSG("EVP_SM4_CTR");
            ctx->cipherType = WC_SM4_CTR_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CTR_MODE;
            ctx->keyLen     = SM4_KEY_SIZE;
            ctx->block_size = WOLFSSL_NO_PADDING_BLOCK_SIZE;
            ctx->ivSz       = SM4_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (key != NULL) {
                ret = wc_Sm4SetKey(&ctx->cipher.sm4, key, ctx->keyLen);
                if (ret != 0) {
                    return WOLFSSL_FAILURE;
                }
            }
            if (iv != NULL) {
                ret = wc_Sm4SetIV(&ctx->cipher.sm4, iv);
                if (ret != 0) {
                    return WOLFSSL_FAILURE;
                }
            }
        }
#endif
#ifdef WOLFSSL_SM4_GCM
        if (ctx->cipherType == WC_SM4_GCM_TYPE ||
                (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_SM4_GCM))) {
            WOLFSSL_MSG("EVP_SM4_GCM");
            ctx->cipherType = WC_SM4_GCM_TYPE;
            ctx->flags &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags |= WOLFSSL_EVP_CIPH_GCM_MODE |
                          WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
            ctx->block_size = WOLFSSL_NO_PADDING_BLOCK_SIZE;
            ctx->keyLen     = SM4_KEY_SIZE;
            if (ctx->ivSz == 0) {
                ctx->ivSz = GCM_NONCE_MID_SZ;
            }
            ctx->authTagSz  = SM4_BLOCK_SIZE;
            XFREE(ctx->authIn, NULL, DYNAMIC_TYPE_OPENSSL);
            ctx->authIn = NULL;
            ctx->authInSz = 0;
            ctx->authMsgTried = 0;
            ctx->authMsgDone = 0;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (key != NULL) {
                ret = wc_Sm4GcmSetKey(&ctx->cipher.sm4, key, ctx->keyLen);
                if (ret != 0) {
                    return WOLFSSL_FAILURE;
                }
            }
            if ((iv != NULL) && (iv != ctx->iv)) {
                XMEMCPY(ctx->iv, iv, (size_t)ctx->ivSz);
            }
            /* As for AES: a keyless init disarms EVP_CTRL_GCM_IV_GEN. */
            if (key == NULL) {
                ctx->authIvGenEnable = 0;
            }
            if (ivProvided) {
                ctx->authIvUsed = 0;
                ctx->authIncIv = 0;
            }
            else if (type != NULL)
                ctx->authIvUsed = 1;
        }
#endif
#ifdef WOLFSSL_SM4_CCM
        if (ctx->cipherType == WC_SM4_CCM_TYPE ||
                (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_SM4_CCM))) {
            WOLFSSL_MSG("EVP_SM4_CCM");
            ctx->cipherType = WC_SM4_CCM_TYPE;
            ctx->flags &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags |= WOLFSSL_EVP_CIPH_CCM_MODE |
                          WOLFSSL_EVP_CIPH_FLAG_AEAD_CIPHER;
            ctx->block_size = WOLFSSL_NO_PADDING_BLOCK_SIZE;
            ctx->keyLen     = SM4_KEY_SIZE;
            if (ctx->ivSz == 0) {
                ctx->ivSz = GCM_NONCE_MID_SZ;
            }
            ctx->authTagSz  = SM4_BLOCK_SIZE;
            XFREE(ctx->authIn, NULL, DYNAMIC_TYPE_OPENSSL);
            ctx->authIn = NULL;
            ctx->authInSz = 0;
            ctx->authMsgTried = 0;
            ctx->authMsgDone = 0;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (key != NULL) {
                ret = wc_Sm4SetKey(&ctx->cipher.sm4, key, ctx->keyLen);
                if (ret != 0) {
                    return WOLFSSL_FAILURE;
                }
            }
            if ((iv != NULL) && (iv != ctx->iv)) {
                XMEMCPY(ctx->iv, iv, (size_t)ctx->ivSz);
            }
            /* As for AES: a keyless init disarms EVP_CTRL_GCM_IV_GEN. */
            if (key == NULL) {
                ctx->authIvGenEnable = 0;
            }
            if (ivProvided) {
                ctx->authIvUsed = 0;
                ctx->authIncIv = 0;
            }
            else if (type != NULL)
                ctx->authIvUsed = 1;
        }
#endif
#ifndef NO_DES3
        if (ctx->cipherType == WC_DES_CBC_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_DES_CBC))) {
            WOLFSSL_MSG("EVP_DES_CBC");
            ctx->cipherType = WC_DES_CBC_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CBC_MODE;
            ctx->keyLen     = 8;
            ctx->block_size = DES_BLOCK_SIZE;
            ctx->ivSz       = DES_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (key) {
                ret = wc_Des_SetKey(&ctx->cipher.des, key, iv,
                          ctx->enc ? DES_ENCRYPTION : DES_DECRYPTION);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }

            if (iv && key == NULL)
                wc_Des_SetIV(&ctx->cipher.des, iv);
        }
#ifdef WOLFSSL_DES_ECB
        else if (ctx->cipherType == WC_DES_ECB_TYPE ||
                 (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_DES_ECB))) {
            WOLFSSL_MSG("EVP_DES_ECB");
            ctx->cipherType = WC_DES_ECB_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_ECB_MODE;
            ctx->keyLen     = 8;
            ctx->block_size = DES_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (key) {
                WOLFSSL_MSG("Des_SetKey");
                ret = wc_Des_SetKey(&ctx->cipher.des, key, NULL,
                          ctx->enc ? DES_ENCRYPTION : DES_DECRYPTION);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
#endif
        else if (ctx->cipherType == WC_DES_EDE3_CBC_TYPE ||
                 (type &&
                  EVP_CIPHER_TYPE_MATCHES(type, EVP_DES_EDE3_CBC))) {
            WOLFSSL_MSG("EVP_DES_EDE3_CBC");
            ctx->cipherType = WC_DES_EDE3_CBC_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_CBC_MODE;
            ctx->keyLen     = 24;
            ctx->block_size = DES_BLOCK_SIZE;
            ctx->ivSz       = DES_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (key) {
                ret = wc_Des3_SetKey(&ctx->cipher.des3, key, iv,
                          ctx->enc ? DES_ENCRYPTION : DES_DECRYPTION);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }

            if (iv && key == NULL) {
                ret = wc_Des3_SetIV(&ctx->cipher.des3, iv);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
        else if (ctx->cipherType == WC_DES_EDE3_ECB_TYPE ||
                 (type &&
                  EVP_CIPHER_TYPE_MATCHES(type, EVP_DES_EDE3_ECB))) {
            WOLFSSL_MSG("EVP_DES_EDE3_ECB");
            ctx->cipherType = WC_DES_EDE3_ECB_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_ECB_MODE;
            ctx->keyLen     = 24;
            ctx->block_size = DES_BLOCK_SIZE;
            if (enc == 0 || enc == 1)
                ctx->enc = enc ? 1 : 0;
            if (key) {
                ret = wc_Des3_SetKey(&ctx->cipher.des3, key, NULL,
                          ctx->enc ? DES_ENCRYPTION : DES_DECRYPTION);
                if (ret != 0)
                    return WOLFSSL_FAILURE;
            }
        }
#endif /* NO_DES3 */
#ifndef NO_RC4
        if (ctx->cipherType == WC_ARC4_TYPE ||
                (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_ARC4))) {
            WOLFSSL_MSG("ARC4");
            ctx->cipherType = WC_ARC4_TYPE;
            ctx->flags     &= (unsigned long)~WOLFSSL_EVP_CIPH_MODE;
            ctx->flags     |= WOLFSSL_EVP_CIPH_STREAM_CIPHER;
            ctx->block_size = 1;
            if (ctx->keyLen == 0)  /* user may have already set */
                ctx->keyLen = 16;  /* default to 128 */
            if (key)
                wc_Arc4SetKey(&ctx->cipher.arc4, key, (word32)ctx->keyLen);
        }
#endif /* NO_RC4 */
        if (ctx->cipherType == WC_NULL_CIPHER_TYPE ||
                (type && EVP_CIPHER_TYPE_MATCHES(type, EVP_NULL))) {
            WOLFSSL_MSG("NULL cipher");
            ctx->cipherType = WC_NULL_CIPHER_TYPE;
            ctx->keyLen = 0;
            ctx->block_size = 16;
        }
#ifdef HAVE_WOLFSSL_EVP_CIPHER_CTX_IV
        if (iv && iv != ctx->iv) {
            if (wolfSSL_StoreExternalIV(ctx) != WOLFSSL_SUCCESS) {
                return WOLFSSL_FAILURE;
            }
        }
#endif
#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || defined(HAVE_ARIA) || \
    defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM)
        if (ivProvided) {
            /* A caller-supplied IV replaces any pending or sealed one. */
            ctx->authIncIv = 0;
            ctx->authIvUsed = 0;
        }
#endif
        (void)ret; /* remove warning. If execution reaches this point, ret=0 */
        return WOLFSSL_SUCCESS;
    }


    int wolfSSL_EVP_CIPHER_CTX_nid(const WOLFSSL_EVP_CIPHER_CTX *ctx)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_nid");
        if (ctx == NULL) {
            WOLFSSL_ERROR_MSG("Bad parameters");
            return WC_NID_undef;
        }

        switch (ctx->cipherType) {
#ifndef NO_AES
#if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
            case WC_AES_128_CBC_TYPE :
                return WC_NID_aes_128_cbc;
            case WC_AES_192_CBC_TYPE :
                return WC_NID_aes_192_cbc;
            case WC_AES_256_CBC_TYPE :
                return WC_NID_aes_256_cbc;
#endif
#if defined(WOLFSSL_EVP_AES_KEYWRAP)
            case WC_AES_128_WRAP_TYPE :
                return WC_NID_id_aes128_wrap;
            case WC_AES_192_WRAP_TYPE :
                return WC_NID_id_aes192_wrap;
            case WC_AES_256_WRAP_TYPE :
                return WC_NID_id_aes256_wrap;
#endif
#if defined(WOLFSSL_EVP_AES_KEYWRAP) && \
    defined(WOLFSSL_AES_KEYWRAP_PADDING)
            case WC_AES_128_WRAP_PAD_TYPE :
                return WC_NID_id_aes128_wrap_pad;
            case WC_AES_192_WRAP_PAD_TYPE :
                return WC_NID_id_aes192_wrap_pad;
            case WC_AES_256_WRAP_PAD_TYPE :
                return WC_NID_id_aes256_wrap_pad;
#endif
#ifdef HAVE_AESGCM
            case WC_AES_128_GCM_TYPE :
                return WC_NID_aes_128_gcm;
            case WC_AES_192_GCM_TYPE :
                return WC_NID_aes_192_gcm;
            case WC_AES_256_GCM_TYPE :
                return WC_NID_aes_256_gcm;
#endif
#ifdef HAVE_AESCCM
            case WC_AES_128_CCM_TYPE :
                return WC_NID_aes_128_ccm;
            case WC_AES_192_CCM_TYPE :
                return WC_NID_aes_192_ccm;
            case WC_AES_256_CCM_TYPE :
                return WC_NID_aes_256_ccm;
#endif
#ifdef HAVE_AES_ECB
            case WC_AES_128_ECB_TYPE :
                return WC_NID_aes_128_ecb;
            case WC_AES_192_ECB_TYPE :
                return WC_NID_aes_192_ecb;
            case WC_AES_256_ECB_TYPE :
                return WC_NID_aes_256_ecb;
#endif
#ifdef WOLFSSL_AES_COUNTER
            case WC_AES_128_CTR_TYPE :
                return WC_NID_aes_128_ctr;
            case WC_AES_192_CTR_TYPE :
                return WC_NID_aes_192_ctr;
            case WC_AES_256_CTR_TYPE :
                return WC_NID_aes_256_ctr;
#endif

#endif /* NO_AES */

#ifdef HAVE_ARIA
            case WC_ARIA_128_GCM_TYPE :
                return WC_NID_aria_128_gcm;
            case WC_ARIA_192_GCM_TYPE :
                return WC_NID_aria_192_gcm;
            case WC_ARIA_256_GCM_TYPE :
                return WC_NID_aria_256_gcm;
#endif

#ifndef NO_DES3
            case WC_DES_CBC_TYPE :
                return WC_NID_des_cbc;

            case WC_DES_EDE3_CBC_TYPE :
                return WC_NID_des_ede3_cbc;
#endif
#ifdef WOLFSSL_DES_ECB
            case WC_DES_ECB_TYPE :
                return WC_NID_des_ecb;
            case WC_DES_EDE3_ECB_TYPE :
                return WC_NID_des_ede3_ecb;
#endif

            case WC_ARC4_TYPE :
                return WC_NID_rc4;

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
            case WC_CHACHA20_POLY1305_TYPE:
                return WC_NID_chacha20_poly1305;
#endif

#ifdef HAVE_CHACHA
            case WC_CHACHA20_TYPE:
                return WC_NID_chacha20;
#endif

#ifdef WOLFSSL_SM4_ECB
            case WC_SM4_ECB_TYPE:
                return WC_NID_sm4_ecb;
#endif

#ifdef WOLFSSL_SM4_CBC
            case WC_SM4_CBC_TYPE:
                return WC_NID_sm4_cbc;
#endif

#ifdef WOLFSSL_SM4_CTR
            case WC_SM4_CTR_TYPE:
                return WC_NID_sm4_ctr;
#endif

#ifdef WOLFSSL_SM4_GCM
            case WC_SM4_GCM_TYPE:
                return WC_NID_sm4_gcm;
#endif

#ifdef WOLFSSL_SM4_CCM
            case WC_SM4_CCM_TYPE:
                return WC_NID_sm4_ccm;
#endif

            case WC_NULL_CIPHER_TYPE :
                WOLFSSL_ERROR_MSG("Null cipher has no NID");
                FALL_THROUGH;
            default:
                return WC_NID_undef;
        }
    }

    /* WOLFSSL_SUCCESS on ok */
    int wolfSSL_EVP_CIPHER_CTX_key_length(WOLFSSL_EVP_CIPHER_CTX* ctx)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_key_length");
        if (ctx)
            return ctx->keyLen;
        else
            return WOLFSSL_FAILURE;
    }

    /* WOLFSSL_SUCCESS on ok */
    int wolfSSL_EVP_CIPHER_CTX_set_key_length(WOLFSSL_EVP_CIPHER_CTX* ctx,
                                             int keylen)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_set_key_length");
        if (ctx)
            ctx->keyLen = keylen;
        else
            return WOLFSSL_FAILURE;

        return WOLFSSL_SUCCESS;
    }

#ifdef HAVE_WOLFSSL_EVP_CIPHER_CTX_IV
    /* returns WOLFSSL_SUCCESS on success, otherwise returns WOLFSSL_FAILURE */
    int wolfSSL_EVP_CIPHER_CTX_set_iv_length(WOLFSSL_EVP_CIPHER_CTX* ctx,
                                             int ivLen)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_set_iv_length");
        if (ctx == NULL) {
            return WOLFSSL_FAILURE;
        }

        if (ivLen < 0 || ivLen > (int) sizeof(ctx->iv)) {
            return WOLFSSL_FAILURE;
        }

        ctx->ivSz = ivLen;

        return WOLFSSL_SUCCESS;
    }
#endif

#if defined(HAVE_AESGCM) || defined(HAVE_AESCCM) || defined(HAVE_ARIA) || \
    defined(WOLFSSL_SM4_GCM) || defined(WOLFSSL_SM4_CCM) || \
    (defined(HAVE_CHACHA) && defined(HAVE_POLY1305))
    /* returns WOLFSSL_SUCCESS on success, otherwise returns WOLFSSL_FAILURE */
    int wolfSSL_EVP_CIPHER_CTX_set_iv(WOLFSSL_EVP_CIPHER_CTX* ctx, byte* iv,
                                             int ivLen)
    {
        int expectedIvLen;

        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_set_iv");
        if (!ctx || !iv || !ivLen) {
            return WOLFSSL_FAILURE;
        }

        expectedIvLen = wolfSSL_EVP_CIPHER_CTX_iv_length(ctx);

        if (expectedIvLen == 0 || expectedIvLen != ivLen) {
            WOLFSSL_MSG("Wrong ivLen value");
            return WOLFSSL_FAILURE;
        }

        return wolfSSL_EVP_CipherInit(ctx, NULL, NULL, iv, -1);
    }
#endif

#if !defined(NO_AES) || !defined(NO_DES3)
    /* returns WOLFSSL_SUCCESS on success, otherwise returns WOLFSSL_FAILURE */
    int wolfSSL_EVP_CIPHER_CTX_get_iv(WOLFSSL_EVP_CIPHER_CTX* ctx, byte* iv,
                                      int ivLen)
    {
        int expectedIvLen;

        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_get_iv");

        if (ctx == NULL || iv == NULL || ivLen == 0) {
            WOLFSSL_MSG("Bad parameter");
            return WOLFSSL_FAILURE;
        }

        expectedIvLen = wolfSSL_EVP_CIPHER_CTX_iv_length(ctx);
        if (expectedIvLen == 0 || expectedIvLen != ivLen) {
            WOLFSSL_MSG("Wrong ivLen value");
            return WOLFSSL_FAILURE;
        }

        XMEMCPY(iv, ctx->iv, (size_t)ivLen);

        return WOLFSSL_SUCCESS;
    }
#endif /* !NO_AES || !NO_DES3 */

/* Guard matches the condition on the iv field of WOLFSSL_EVP_CIPHER_CTX. */
#if !defined(NO_AES) || defined(WOLFSSL_SM4) || \
    (defined(HAVE_CHACHA) && defined(HAVE_POLY1305)) || !defined(NO_DES3)
    /* Locate the working IV of a cipher context.
     *
     * wolfCrypt keeps the chaining value in the cipher, so point at it there
     * rather than copying it into ctx->iv, which would change what
     * EVP_CIPHER_CTX_get_iv() reports.  ECB and the AEAD modes have none and
     * report the IV as it was set.
     *
     * @param [in] ctx  Cipher context.
     * @return  The working IV for the chaining modes, otherwise the IV as it
     *          was set.
     */
    static unsigned char* wolfssl_evp_cipher_working_iv(
        WOLFSSL_EVP_CIPHER_CTX* ctx)
    {
        switch (ctx->cipherType) {
    /* Each mode below is optional: with none built there is no case label
     * left and the return would be unreachable. */
    #if !defined(NO_AES) && (defined(HAVE_AES_CBC) || \
        defined(WOLFSSL_AES_COUNTER) || defined(WOLFSSL_AES_OFB) || \
        defined(WOLFSSL_AES_CFB))
        #ifdef HAVE_AES_CBC
            case WC_AES_128_CBC_TYPE:
            case WC_AES_192_CBC_TYPE:
            case WC_AES_256_CBC_TYPE:
        #endif
        #ifdef WOLFSSL_AES_COUNTER
            case WC_AES_128_CTR_TYPE:
            case WC_AES_192_CTR_TYPE:
            case WC_AES_256_CTR_TYPE:
        #endif
        #ifdef WOLFSSL_AES_OFB
            case WC_AES_128_OFB_TYPE:
            case WC_AES_192_OFB_TYPE:
            case WC_AES_256_OFB_TYPE:
        #endif
        #ifdef WOLFSSL_AES_CFB
            case WC_AES_128_CFB1_TYPE:
            case WC_AES_192_CFB1_TYPE:
            case WC_AES_256_CFB1_TYPE:
            case WC_AES_128_CFB8_TYPE:
            case WC_AES_192_CFB8_TYPE:
            case WC_AES_256_CFB8_TYPE:
            case WC_AES_128_CFB128_TYPE:
            case WC_AES_192_CFB128_TYPE:
            case WC_AES_256_CFB128_TYPE:
        #endif
                return (unsigned char*)ctx->cipher.aes.reg;
    #endif
    #ifndef NO_DES3
            case WC_DES_CBC_TYPE:
                return (unsigned char*)ctx->cipher.des.reg;
            case WC_DES_EDE3_CBC_TYPE:
                return (unsigned char*)ctx->cipher.des3.reg;
    #endif
    /* SM4 keeps its chaining value in the cipher too, under its own name. */
    #ifdef WOLFSSL_SM4_CBC
            case WC_SM4_CBC_TYPE:
                return (unsigned char*)&ctx->cipher.sm4.iv;
    #endif
    #ifdef WOLFSSL_SM4_CTR
            case WC_SM4_CTR_TYPE:
                return (unsigned char*)&ctx->cipher.sm4.iv;
    #endif
            default:
                return ctx->iv;
        }
    }

    /* Get a pointer to the working IV of a cipher context.
     *
     * For a chaining mode this changes as data is processed: after a CBC
     * encryption it is the last ciphertext block, as in OpenSSL.  It points
     * into the cipher's state, so a value written back takes effect at once.
     *
     * @param [in] ctx  Cipher context.
     * @return  Pointer to the working IV on success.
     * @return  NULL when ctx is NULL.
     */
    const unsigned char* wolfSSL_EVP_CIPHER_CTX_iv(
        const WOLFSSL_EVP_CIPHER_CTX* ctx)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_iv");

        if (ctx == NULL) {
            WOLFSSL_MSG("Bad parameter");
            return NULL;
        }

        return wolfssl_evp_cipher_working_iv(
            (WOLFSSL_EVP_CIPHER_CTX*)ctx);
    }

    /* Get a modifiable pointer to the working IV of a cipher context.
     *
     * @param [in] ctx  Cipher context.
     * @return  Pointer to the working IV on success.
     * @return  NULL when ctx is NULL.
     */
    unsigned char* wolfSSL_EVP_CIPHER_CTX_iv_noconst(
        WOLFSSL_EVP_CIPHER_CTX* ctx)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_CIPHER_CTX_iv_noconst");

        if (ctx == NULL) {
            WOLFSSL_MSG("Bad parameter");
            return NULL;
        }

        return wolfssl_evp_cipher_working_iv(
            (WOLFSSL_EVP_CIPHER_CTX*)ctx);
    }
#endif /* !NO_AES || WOLFSSL_SM4 || (HAVE_CHACHA && HAVE_POLY1305) ||
        * !NO_DES3 */

    static int IsCipherTypeAEAD(unsigned int type)
    {
        switch (type) {
            case WC_AES_128_GCM_TYPE:
            case WC_AES_192_GCM_TYPE:
            case WC_AES_256_GCM_TYPE:
            case WC_AES_128_CCM_TYPE:
            case WC_AES_192_CCM_TYPE:
            case WC_AES_256_CCM_TYPE:
            case WC_ARIA_128_GCM_TYPE:
            case WC_ARIA_192_GCM_TYPE:
            case WC_ARIA_256_GCM_TYPE:
            case WC_SM4_GCM_TYPE:
            case WC_SM4_CCM_TYPE:
            case WC_CHACHA20_POLY1305_TYPE:
                return 1;
            default:
                return 0;
        }
    }

    /* Return length on ok */
    int wolfSSL_EVP_Cipher(WOLFSSL_EVP_CIPHER_CTX* ctx, byte* dst,
                           const byte* src, word32 len)
    {
        int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);

        WOLFSSL_ENTER("wolfSSL_EVP_Cipher");

        if (ctx == NULL || len > (word32)INT_MAX) {
            WOLFSSL_MSG("Bad argument.");
            return WOLFSSL_FATAL_ERROR;
        }

        if (!IsCipherTypeAEAD(ctx->cipherType)) {
            /* No-op for non-AEAD ciphers */
            if (src == NULL && dst == NULL && len == 0)
                return 0;
            if (src == NULL || dst == NULL) {
                WOLFSSL_MSG("Bad argument.");
                return WOLFSSL_FATAL_ERROR;
            }
        }

        if (ctx->cipherType == WOLFSSL_EVP_CIPH_TYPE_INIT) {
            WOLFSSL_MSG("Cipher operation not initialized. Call "
                        "wolfSSL_EVP_CipherInit.");
            return WOLFSSL_FATAL_ERROR;
        }

        switch (ctx->cipherType) {

#ifndef NO_AES
#ifdef HAVE_AES_CBC
            case WC_AES_128_CBC_TYPE :
            case WC_AES_192_CBC_TYPE :
            case WC_AES_256_CBC_TYPE :
                WOLFSSL_MSG("AES CBC");
                if (ctx->enc)
                    ret = wc_AesCbcEncrypt(&ctx->cipher.aes, dst, src, len);
                else
                    ret = wc_AesCbcDecrypt(&ctx->cipher.aes, dst, src, len);
                if (ret == 0)
                    ret = (int)((len / WC_AES_BLOCK_SIZE) * WC_AES_BLOCK_SIZE);
                break;
#endif /* HAVE_AES_CBC */

#ifdef WOLFSSL_AES_CFB
#if !defined(WOLFSSL_NO_AES_CFB_1_8)
            case WC_AES_128_CFB1_TYPE:
            case WC_AES_192_CFB1_TYPE:
            case WC_AES_256_CFB1_TYPE:
                WOLFSSL_MSG("AES CFB1");
                if (len > WOLFSSL_MAX_32BIT / WOLFSSL_BIT_SIZE) {
                    ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);
                }
                else if (ctx->enc)
                    ret = wc_AesCfb1Encrypt(&ctx->cipher.aes, dst, src,
                            len * WOLFSSL_BIT_SIZE);
                else
                    ret = wc_AesCfb1Decrypt(&ctx->cipher.aes, dst, src,
                            len * WOLFSSL_BIT_SIZE);
                if (ret == 0)
                    ret = (int)len;
                break;
            case WC_AES_128_CFB8_TYPE:
            case WC_AES_192_CFB8_TYPE:
            case WC_AES_256_CFB8_TYPE:
                WOLFSSL_MSG("AES CFB8");
                if (ctx->enc)
                    ret = wc_AesCfb8Encrypt(&ctx->cipher.aes, dst, src, len);
                else
                    ret = wc_AesCfb8Decrypt(&ctx->cipher.aes, dst, src, len);
                if (ret == 0)
                    ret = (int)len;
                break;
#endif /* !WOLFSSL_NO_AES_CFB_1_8 */
            case WC_AES_128_CFB128_TYPE:
            case WC_AES_192_CFB128_TYPE:
            case WC_AES_256_CFB128_TYPE:
                WOLFSSL_MSG("AES CFB128");
                if (ctx->enc)
                    ret = wc_AesCfbEncrypt(&ctx->cipher.aes, dst, src, len);
                else
                    ret = wc_AesCfbDecrypt(&ctx->cipher.aes, dst, src, len);
                if (ret == 0)
                    ret = (int)len;
                break;
#endif /* WOLFSSL_AES_CFB */
#if defined(WOLFSSL_AES_OFB)
            case WC_AES_128_OFB_TYPE:
            case WC_AES_192_OFB_TYPE:
            case WC_AES_256_OFB_TYPE:
                WOLFSSL_MSG("AES OFB");
                if (ctx->enc)
                    ret = wc_AesOfbEncrypt(&ctx->cipher.aes, dst, src, len);
                else
                    ret = wc_AesOfbDecrypt(&ctx->cipher.aes, dst, src, len);
                if (ret == 0)
                    ret = (int)len;
                break;
#endif /* WOLFSSL_AES_OFB */
#if defined(WOLFSSL_AES_XTS) && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
            case WC_AES_128_XTS_TYPE:
            case WC_AES_256_XTS_TYPE:
                WOLFSSL_MSG("AES XTS");
                if (ctx->enc)
                    ret = wc_AesXtsEncrypt(&ctx->cipher.xts, dst, src, len,
                            ctx->iv, (word32)ctx->ivSz);
                else
                    ret = wc_AesXtsDecrypt(&ctx->cipher.xts, dst, src, len,
                            ctx->iv, (word32)ctx->ivSz);
                if (ret == 0)
                    ret = (int)len;
                break;
#endif /* WOLFSSL_AES_XTS && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) */

#if defined(HAVE_AESGCM) && ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
    || FIPS_VERSION_GE(2,0))
            case WC_AES_128_GCM_TYPE :
            case WC_AES_192_GCM_TYPE :
            case WC_AES_256_GCM_TYPE :
                WOLFSSL_MSG("AES GCM");
                ret = EvpCipherAesGCM(ctx, dst, src, len);
                break;
#endif /* HAVE_AESGCM && ((!HAVE_FIPS && !HAVE_SELFTEST) ||
        * HAVE_FIPS_VERSION >= 2 */
#if defined(HAVE_AESCCM) && ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
    || FIPS_VERSION_GE(2,0))
            case WC_AES_128_CCM_TYPE :
            case WC_AES_192_CCM_TYPE :
            case WC_AES_256_CCM_TYPE :
                WOLFSSL_MSG("AES CCM");
                ret = EvpCipherAesCCM(ctx, dst, src, len);
                break;
#endif /* HAVE_AESCCM && ((!HAVE_FIPS && !HAVE_SELFTEST) ||
        * HAVE_FIPS_VERSION >= 2 */
#ifdef HAVE_AES_ECB
            case WC_AES_128_ECB_TYPE :
            case WC_AES_192_ECB_TYPE :
            case WC_AES_256_ECB_TYPE :
                WOLFSSL_MSG("AES ECB");
                if (ctx->enc)
                    ret = wc_AesEcbEncrypt(&ctx->cipher.aes, dst, src, len);
                else
                    ret = wc_AesEcbDecrypt(&ctx->cipher.aes, dst, src, len);
                if (ret == 0)
                    ret = (int)((len / WC_AES_BLOCK_SIZE) * WC_AES_BLOCK_SIZE);
                break;
#endif
#ifdef WOLFSSL_AES_COUNTER
            case WC_AES_128_CTR_TYPE :
            case WC_AES_192_CTR_TYPE :
            case WC_AES_256_CTR_TYPE :
                WOLFSSL_MSG("AES CTR");
                ret = wc_AesCtrEncrypt(&ctx->cipher.aes, dst, src, len);
                if (ret == 0)
                    ret = (int)len;
                break;
#endif /* WOLFSSL_AES_COUNTER */
#endif /* NO_AES */

#if defined(HAVE_ARIA) && ((!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) \
    || FIPS_VERSION_GE(2,0))
            case WC_ARIA_128_GCM_TYPE :
            case WC_ARIA_192_GCM_TYPE :
            case WC_ARIA_256_GCM_TYPE :
                WOLFSSL_MSG("ARIA GCM");
                if (ctx->enc) {
                    if (ctx->cipher.aria.nonceSz == 0 || ctx->authIvUsed)
                        return WC_NO_ERR_TRACE(BAD_STATE_E);
                    /* A failed seal may have exposed ciphertext too. */
                    ctx->authIvUsed = 1;
                }
                ret = EvpAriaGcmCrypt(ctx, dst, src, len);
                if (((ret == 0) || ctx->enc) && ctx->authIncIv) {
                    IncCtr((byte*)ctx->cipher.aria.nonce,
                           ctx->cipher.aria.nonceSz);
                    ctx->authIncIv = 0;
                    /* The advanced nonce has not sealed a record yet. */
                    ctx->authIvUsed = 0;
                    if ((ret != 0) &&
                            (wolfSSL_StoreExternalIV(ctx) != WOLFSSL_SUCCESS)) {
                        WOLFSSL_MSG("wolfSSL_StoreExternalIV failed");
                    }
                }
                /* AAD belongs to this record only; keep it for a retry. */
                if (ret == 0) {
                    if (ctx->authIn != NULL) {
                        XMEMSET(ctx->authIn, 0, (size_t)ctx->authInSz);
                    }
                    ctx->authInSz = 0;
                }
                break;
#endif /* HAVE_ARIA&& ((!HAVE_FIPS && !HAVE_SELFTEST) ||
        * HAVE_FIPS_VERSION >= 2 */

#ifndef NO_DES3
            case WC_DES_CBC_TYPE :
                WOLFSSL_MSG("DES CBC");
                if (ctx->enc)
                    ret = wc_Des_CbcEncrypt(&ctx->cipher.des, dst, src, len);
                else
                    ret = wc_Des_CbcDecrypt(&ctx->cipher.des, dst, src, len);
                if (ret == 0)
                    ret = (int)((len / DES_BLOCK_SIZE) * DES_BLOCK_SIZE);
                break;
            case WC_DES_EDE3_CBC_TYPE :
                WOLFSSL_MSG("DES3 CBC");
                if (ctx->enc)
                    ret = wc_Des3_CbcEncrypt(&ctx->cipher.des3, dst, src, len);
                else
                    ret = wc_Des3_CbcDecrypt(&ctx->cipher.des3, dst, src, len);
                if (ret == 0)
                    ret = (int)((len / DES_BLOCK_SIZE) * DES_BLOCK_SIZE);
                break;
#ifdef WOLFSSL_DES_ECB
            case WC_DES_ECB_TYPE :
                WOLFSSL_MSG("DES ECB");
                if (ctx->enc)
                    ret = wc_Des_EcbEncrypt(&ctx->cipher.des, dst, src, len);
                else
                    ret = wc_Des_EcbDecrypt(&ctx->cipher.des, dst, src, len);
                if (ret == 0)
                    ret = (int)((len / DES_BLOCK_SIZE) * DES_BLOCK_SIZE);
                break;
            case WC_DES_EDE3_ECB_TYPE :
                WOLFSSL_MSG("DES3 ECB");
                if (ctx->enc)
                    ret = wc_Des3_EcbEncrypt(&ctx->cipher.des3, dst, src, len);
                else
                    ret = wc_Des3_EcbDecrypt(&ctx->cipher.des3, dst, src, len);
                if (ret == 0)
                    ret = (int)((len / DES_BLOCK_SIZE) * DES_BLOCK_SIZE);
                break;
#endif
#endif /* !NO_DES3 */

#ifndef NO_RC4
            case WC_ARC4_TYPE :
                WOLFSSL_MSG("ARC4");
                wc_Arc4Process(&ctx->cipher.arc4, dst, src, len);
                if (ret == 0)
                    ret = (int)len;
                break;
#endif

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
            case WC_CHACHA20_POLY1305_TYPE:
                WOLFSSL_MSG("ChaCha20-Poly1305");
                /* Only the final call is supported. */
                if (src != NULL || dst != NULL || len != 0) {
                    return WOLFSSL_FATAL_ERROR;
                }
                ret = EvpChaCha20Poly1305Final(ctx);
                break;
#endif

#ifdef WOLFSSL_SM4_ECB
            case WC_SM4_ECB_TYPE :
                WOLFSSL_MSG("Sm4 ECB");
                if (ctx->enc)
                    ret = wc_Sm4EcbEncrypt(&ctx->cipher.sm4, dst, src, len);
                else
                    ret = wc_Sm4EcbDecrypt(&ctx->cipher.sm4, dst, src, len);
                if (ret == 0)
                    ret = (int)((len / SM4_BLOCK_SIZE) * SM4_BLOCK_SIZE);
                break;
#endif
#ifdef WOLFSSL_SM4_CBC
            case WC_SM4_CBC_TYPE :
                WOLFSSL_MSG("Sm4 CBC");
                if (ctx->enc)
                    ret = wc_Sm4CbcEncrypt(&ctx->cipher.sm4, dst, src, len);
                else
                    ret = wc_Sm4CbcDecrypt(&ctx->cipher.sm4, dst, src, len);
                if (ret == 0)
                    ret = (int)((len / SM4_BLOCK_SIZE) * SM4_BLOCK_SIZE);
                break;
#endif
#ifdef WOLFSSL_SM4_CTR
            case WC_SM4_CTR_TYPE :
                WOLFSSL_MSG("Sm4 CTR");
                ret = wc_Sm4CtrEncrypt(&ctx->cipher.sm4, dst, src, len);
                if (ret == 0)
                    ret = (int)len;
                break;
#endif
#ifdef WOLFSSL_SM4_GCM
            case WC_SM4_GCM_TYPE :
                WOLFSSL_MSG("SM4 GCM");
                /* No destination means only AAD. */
                if (src != NULL && dst == NULL) {
                    ret = wolfSSL_EVP_CipherUpdate_GCM_AAD(ctx, src, len);
                    ctx->authMsgTried = 0;
                    ctx->authMsgDone = 0;
                }
                /* A final with no payload call seals or opens an empty
                 * message. */
                else if (src != NULL ||
                        (len == 0 && !ctx->authMsgTried)) {
                    if (ctx->enc) {
                        if (ctx->authIvUsed) {
                            EvpAeadDiscardMessage(ctx);
                            return WC_NO_ERR_TRACE(BAD_STATE_E);
                        }
                        ret = wc_Sm4GcmEncrypt(&ctx->cipher.sm4,
                                (src != NULL) ? dst : ctx->buf,
                                (src != NULL) ? src : ctx->buf, len,
                                ctx->iv, ctx->ivSz, ctx->authTag,
                                ctx->authTagSz, ctx->authIn,
                                ctx->authInSz);
                    }
                    else {
                        /* Some backends reject NULL even when empty. */
                        ret = wc_Sm4GcmDecrypt(&ctx->cipher.sm4,
                                (src != NULL) ? dst : ctx->buf,
                                (src != NULL) ? src : ctx->buf, len,
                                ctx->iv, ctx->ivSz, ctx->authTag,
                                ctx->authTagSz, ctx->authIn,
                                ctx->authInSz);
                    }
                    /* Only a failed open keeps its IV and AAD. */
                    if (ctx->authIncIv) {
                        if ((ret == 0) || ctx->enc) {
                            IncCtr(ctx->iv, (word32)ctx->ivSz);
                            ctx->authIncIv = 0;
                        }
                    }
                    else {
                        ctx->authIvUsed = 1;
                    }
                    if ((ret == 0) || ctx->enc) {
                        EvpAeadDiscardMessage(ctx);
                    }
                    ctx->authMsgTried = 1;
                    ctx->authMsgDone = (ret == 0);
                }
                else if (!ctx->enc && !ctx->authMsgDone) {
                    ret = WC_NO_ERR_TRACE(SM4_GCM_AUTH_E);
                }
                if (src == NULL) {
                    /* Final call: drop the completed record's AAD. */
                    if (ctx->authIn != NULL) {
                        XMEMSET(ctx->authIn, 0, (size_t)ctx->authInSz);
                    }
                    ctx->authInSz = 0;
                }
                if ((ret == 0) && (src != NULL)) {
                    ret = (int)len;
                }
                break;
#endif
#ifdef WOLFSSL_SM4_CCM
            case WC_SM4_CCM_TYPE :
                WOLFSSL_MSG("SM4 CCM");
                /* No destination means only AAD. */
                if (src != NULL && dst == NULL) {
                    ret = wolfSSL_EVP_CipherUpdate_CCM_AAD(ctx, src, len);
                    ctx->authMsgTried = 0;
                    ctx->authMsgDone = 0;
                }
                /* No source and no payload call yet seals or opens an
                 * empty message. */
                else if (src != NULL || (dst != NULL && len == 0 &&
                        !ctx->authMsgTried)) {
                    if (ctx->enc) {
                        if (ctx->authIvUsed) {
                            EvpAeadDiscardMessage(ctx);
                            return WC_NO_ERR_TRACE(BAD_STATE_E);
                        }
                        ret = wc_Sm4CcmEncrypt(&ctx->cipher.sm4,
                                (src != NULL) ? dst : ctx->buf,
                                (src != NULL) ? src : ctx->buf, len,
                                ctx->iv, ctx->ivSz, ctx->authTag,
                                ctx->authTagSz, ctx->authIn,
                                ctx->authInSz);
                    }
                    else {
                        /* Some backends reject NULL even when empty. */
                        ret = wc_Sm4CcmDecrypt(&ctx->cipher.sm4,
                                (src != NULL) ? dst : ctx->buf,
                                (src != NULL) ? src : ctx->buf, len,
                                ctx->iv, ctx->ivSz, ctx->authTag,
                                ctx->authTagSz, ctx->authIn,
                                ctx->authInSz);
                    }
                    /* Only a failed open keeps its IV and AAD. */
                    if (ctx->authIncIv) {
                        if ((ret == 0) || ctx->enc) {
                            IncCtr(ctx->iv, (word32)ctx->ivSz);
                            ctx->authIncIv = 0;
                        }
                    }
                    else {
                        ctx->authIvUsed = 1;
                    }
                    if ((ret == 0) || ctx->enc) {
                        EvpAeadDiscardMessage(ctx);
                    }
                    ctx->authMsgTried = 1;
                    ctx->authMsgDone = (ret == 0);
                }
                if (src == NULL) {
                    /*
                     * Clear any leftover AAD on final (final is when src is
                     * NULL).
                     */
                    if (ctx->authIn != NULL) {
                        XMEMSET(ctx->authIn, 0, (size_t)ctx->authInSz);
                    }
                    ctx->authInSz = 0;
                }
                if ((ret == 0) && (src != NULL)) {
                    ret = (int)len;
                }
                break;
#endif

            case WC_NULL_CIPHER_TYPE :
                WOLFSSL_MSG("NULL CIPHER");
                XMEMCPY(dst, src, (size_t)len);
                ret = (int)len;
                break;

            default: {
                WOLFSSL_MSG("bad type");
                return WOLFSSL_FATAL_ERROR;
            }
        }

        if (ret < 0) {
            if (ret == WC_NO_ERR_TRACE(AES_GCM_AUTH_E)) {
                WOLFSSL_MSG("wolfSSL_EVP_Cipher failure: bad AES-GCM tag.");
            }
            WOLFSSL_MSG("wolfSSL_EVP_Cipher failure");
            return WOLFSSL_FATAL_ERROR;
        }

        if (wolfSSL_StoreExternalIV(ctx) != WOLFSSL_SUCCESS) {
            return WOLFSSL_FATAL_ERROR;
        }

        WOLFSSL_MSG("wolfSSL_EVP_Cipher success");
        return ret;
    }

static void clearEVPPkeyKeys(WOLFSSL_EVP_PKEY *pkey)
{
    if(pkey == NULL)
        return;
    WOLFSSL_ENTER("clearEVPPkeyKeys");
    pkey->isPriv = 0;
#ifndef NO_RSA
    if (pkey->rsa != NULL && pkey->ownRsa == 1) {
        wolfSSL_RSA_free(pkey->rsa);
        pkey->rsa = NULL;
    }
    pkey->ownRsa = 0;
#endif
#ifndef NO_DSA
    if (pkey->dsa != NULL && pkey->ownDsa == 1) {
        wolfSSL_DSA_free(pkey->dsa);
        pkey->dsa = NULL;
    }
    pkey->ownDsa = 0;
#endif
#ifndef NO_DH
    if (pkey->dh != NULL && pkey->ownDh == 1) {
        wolfSSL_DH_free(pkey->dh);
        pkey->dh = NULL;
    }
    pkey->ownDh = 0;
#endif
#ifdef HAVE_ECC
    if (pkey->ecc != NULL && pkey->ownEcc == 1) {
        wolfSSL_EC_KEY_free(pkey->ecc);
        pkey->ecc = NULL;
    }
    pkey->ownEcc = 0;
#endif
#ifdef HAVE_ED25519
    if (pkey->ed25519 != NULL && pkey->ownEd25519 == 1) {
        wc_ed25519_free(pkey->ed25519);
        XFREE(pkey->ed25519, pkey->heap, DYNAMIC_TYPE_ED25519);
        pkey->ed25519 = NULL;
    }
    pkey->ownEd25519 = 0;
#endif
#ifdef HAVE_ED448
    if (pkey->ed448 != NULL && pkey->ownEd448 == 1) {
        wc_ed448_free(pkey->ed448);
        XFREE(pkey->ed448, pkey->heap, DYNAMIC_TYPE_ED448);
        pkey->ed448 = NULL;
    }
    pkey->ownEd448 = 0;
#endif
#ifdef HAVE_CURVE25519
    if (pkey->curve25519 != NULL && pkey->ownCurve25519 == 1) {
        wc_curve25519_free(pkey->curve25519);
        XFREE(pkey->curve25519, pkey->heap, DYNAMIC_TYPE_CURVE25519);
        pkey->curve25519 = NULL;
    }
    pkey->ownCurve25519 = 0;
#endif
#ifdef HAVE_CURVE448
    if (pkey->curve448 != NULL && pkey->ownCurve448 == 1) {
        wc_curve448_free(pkey->curve448);
        XFREE(pkey->curve448, pkey->heap, DYNAMIC_TYPE_CURVE448);
        pkey->curve448 = NULL;
    }
    pkey->ownCurve448 = 0;
#endif
#ifdef HAVE_HKDF
    XFREE(pkey->hkdfSalt, NULL, DYNAMIC_TYPE_SALT);
    pkey->hkdfSalt = NULL;
    if (pkey->hkdfKey != NULL && pkey->hkdfKeySz > 0) {
        ForceZero(pkey->hkdfKey, pkey->hkdfKeySz);
    }
    XFREE(pkey->hkdfKey, NULL, DYNAMIC_TYPE_KEY);
    pkey->hkdfKey = NULL;
    XFREE(pkey->hkdfInfo, NULL, DYNAMIC_TYPE_INFO);
    pkey->hkdfInfo = NULL;
    pkey->hkdfSaltSz = 0;
    pkey->hkdfKeySz = 0;
    pkey->hkdfInfoSz = 0;
#endif
#if defined(WOLFSSL_CMAC) && defined(OPENSSL_EXTRA) && \
    defined(WOLFSSL_AES_DIRECT)
    if (pkey->cmacCtx != NULL) {
        wolfSSL_CMAC_CTX_free(pkey->cmacCtx);
        pkey->cmacCtx = NULL;
    }
#endif
}

#ifndef NO_RSA
#ifdef WOLFSSL_KEY_TO_DER
static int PopulateRSAEvpPkeyDer(WOLFSSL_EVP_PKEY *pkey)
{
    int ret = 0;
    int derSz = 0;
    word32 pkcs8Sz = 0;
    byte* derBuf = NULL;
    RsaKey* rsa = NULL;
    WOLFSSL_RSA *key = NULL;

    if (pkey == NULL || pkey->rsa == NULL || pkey->rsa->internal == NULL) {
        WOLFSSL_MSG("bad parameter");
        return WOLFSSL_FAILURE;
    }

    key = pkey->rsa;
    rsa = (RsaKey*)pkey->rsa->internal;

    /* Get DER size */
    if (rsa->type == RSA_PRIVATE) {
        ret = wc_RsaKeyToDer(rsa, NULL, 0);
        if (ret > 0) {
            derSz = ret;
        #ifdef HAVE_PKCS8
            if (key->pkcs8HeaderSz) {
                ret = wc_CreatePKCS8Key(NULL, &pkcs8Sz, NULL, (word32)derSz,
                    RSAk, NULL, 0);
                if (ret == WC_NO_ERR_TRACE(LENGTH_ONLY_E))
                    ret = 0;
            }
        #endif
        }
    }
    else {
        ret = wc_RsaKeyToPublicDer(rsa, NULL, 0);
        if (ret > 0)
            derSz = ret;
    }

    if (derSz == 0 || ret < 0) {
        WOLFSSL_MSG("Error getting RSA DER size");
        return WOLFSSL_FAILURE;
    }

#ifdef WOLFSSL_NO_REALLOC
    /* The new buffer can be smaller than the old encoding, and the encoding
     * below fills it completely, so nothing is carried over. Allocate before
     * the old buffer is touched, so that a failure here leaves the encoding
     * held so far in place. */
    derBuf = (byte*)XMALLOC((size_t)derSz, pkey->heap, DYNAMIC_TYPE_DER);
    if (derBuf != NULL) {
        /* On a private key the outgoing buffer holds a full RSA DER, so wipe
         * it before it is returned to the allocator. The size is dropped with
         * the contents so a failure below cannot leave pkey_sz describing a
         * buffer that no longer holds an encoding. */
        if (pkey->pkey.ptr != NULL && pkey->pkey_sz > 0) {
            ForceZero(pkey->pkey.ptr, (word32)pkey->pkey_sz);
        }
        XFREE(pkey->pkey.ptr, pkey->heap, DYNAMIC_TYPE_DER);
        pkey->pkey.ptr = NULL;
        pkey->pkey_sz = 0;
    }
#else
    /* XREALLOC consumes the old pointer, so the buffer has to be wiped before
     * the call: on a private key it holds a full RSA DER. Nothing is carried
     * over, as the encoding below fills the new buffer completely. The size is
     * dropped with the contents so a failure below cannot leave pkey_sz
     * describing a buffer that no longer holds an encoding. */
    if (pkey->pkey.ptr != NULL && pkey->pkey_sz > 0) {
        ForceZero(pkey->pkey.ptr, (word32)pkey->pkey_sz);
        pkey->pkey_sz = 0;
    }

    derBuf = (byte*)XREALLOC(pkey->pkey.ptr, (size_t)derSz,
            pkey->heap, DYNAMIC_TYPE_DER);
#endif
    if (derBuf == NULL) {
        WOLFSSL_MSG("PopulateRSAEvpPkeyDer malloc failed");
        if (pkey->pkey_sz == 0) {
            /* No encoding is described any more, so the header size has to go
             * as well or the export paths subtract it from zero and
             * underflow. */
            pkey->pkcs8HeaderSz = 0;
        }
        return WOLFSSL_FAILURE;
    }

    /* Old pointer is invalid from this point on. The new buffer holds no
     * encoding yet and can be smaller than the old one, so drop the old size
     * rather than let a failure below return with the two out of step. */
    pkey->pkey.ptr = (char*)derBuf;
    pkey->pkey_sz = 0;

    if (rsa->type == RSA_PRIVATE) {
        ret = wc_RsaKeyToDer(rsa, derBuf, (word32)derSz);
        if (ret > 0) {
            derSz = ret;
        #ifdef HAVE_PKCS8
            if (key->pkcs8HeaderSz) {
                byte* keyBuf = derBuf;
                int keySz = derSz;
                word32 sz = pkcs8Sz;
                /* Need new buffer for PKCS8 since we can't
                 * do this in-place */
                derBuf = (byte*)XMALLOC((size_t)pkcs8Sz, pkey->heap,
                    DYNAMIC_TYPE_DER);
                if (derBuf != NULL) {
                    ret = wc_CreatePKCS8Key(derBuf, &sz, keyBuf, (word32)keySz,
                        RSAk, NULL, 0);
                    /* keyBuf holds the unwrapped private key. */
                    ForceZero(keyBuf, (word32)keySz);
                    XFREE(keyBuf, pkey->heap, DYNAMIC_TYPE_DER);
                    pkey->pkey.ptr = (char*)derBuf;
                    pkey->pkey_sz  = (int)pkcs8Sz;
                    if (ret > 0) {
                        word32 hdrIdx = 0;
                        word32 hdrAlg = 0;
                        /* Locate the header in the DER just built. */
                        ret = ToTraditionalInline_ex(derBuf, &hdrIdx, sz,
                            &hdrAlg);
                        if (ret >= 0) {
                            pkey->pkcs8HeaderSz = (word16)hdrIdx;
                        }
                    }
                    if (ret < 0) {
                        ForceZero(derBuf, pkcs8Sz);
                        XFREE(derBuf, pkey->heap, DYNAMIC_TYPE_DER);
                        pkey->pkey.ptr = NULL;
                        pkey->pkey_sz = 0;
                    }
                }
                else {
                    /* The encoding is abandoned but keyBuf stays on the pkey,
                     * so do not leave the key material behind in it. */
                    ForceZero(keyBuf, (word32)keySz);
                    ret = MEMORY_E;
                }
                derSz = (int)sz;
            }
        #endif
        }
    }
    else {
        /* Public key to DER */
        ret = wc_RsaKeyToPublicDer(rsa, derBuf, (word32)derSz);
        if (ret > 0)
            derSz = ret;
    }

    if (ret < 0) {
        WOLFSSL_MSG("PopulateRSAEvpPkeyDer failed");
        /* As above: pkey_sz is zero here, so the header size cannot stay. */
        pkey->pkcs8HeaderSz = 0;
        return WOLFSSL_FAILURE;
    }
    else {
        pkey->pkey_sz = derSz;
        pkey->isPriv = (rsa->type == RSA_PRIVATE);
        pkey->isRaw = 0;
        return WOLFSSL_SUCCESS;
    }
}
#endif /* WOLFSSL_KEY_TO_DER */

WOLFSSL_RSA* wolfSSL_EVP_PKEY_get0_RSA(WOLFSSL_EVP_PKEY *pkey)
{
    WOLFSSL_MSG("wolfSSL_EVP_PKEY_get0_RSA");

    if (pkey == NULL)
        return NULL;

    return pkey->rsa;
}

WOLFSSL_RSA* wolfSSL_EVP_PKEY_get1_RSA(WOLFSSL_EVP_PKEY* pkey)
{
    WOLFSSL_MSG("wolfSSL_EVP_PKEY_get1_RSA");

    if (pkey == NULL || pkey->rsa == NULL)
        return NULL;

    if (wolfSSL_RSA_up_ref(pkey->rsa) != WOLFSSL_SUCCESS)
        return NULL;

    return pkey->rsa;
}

/* with set1 functions the pkey struct does not own the RSA structure
 *
 * returns WOLFSSL_SUCCESS on success and WOLFSSL_FAILURE on failure
 */
int wolfSSL_EVP_PKEY_set1_RSA(WOLFSSL_EVP_PKEY *pkey, WOLFSSL_RSA *key)
{
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_set1_RSA");
    if (pkey == NULL || key == NULL)
        return WOLFSSL_FAILURE;

    if (wolfSSL_RSA_up_ref(key) != WOLFSSL_SUCCESS) {
        WOLFSSL_MSG("wolfSSL_RSA_up_ref failed");
        return WOLFSSL_FAILURE;
    }

    clearEVPPkeyKeys(pkey);
    pkey->rsa    = key;
    pkey->ownRsa = 1; /* pkey does not own RSA but needs to call free on it */
    pkey->type   = WC_EVP_PKEY_RSA;
    pkey->pkcs8HeaderSz = key->pkcs8HeaderSz;
    if (key->inSet == 0) {
        if (SetRsaInternal(key) != WOLFSSL_SUCCESS) {
            WOLFSSL_MSG("SetRsaInternal failed");
            return WOLFSSL_FAILURE;
        }
    }

#ifdef WOLFSSL_KEY_TO_DER
    if (PopulateRSAEvpPkeyDer(pkey) != WOLFSSL_SUCCESS) {
        WOLFSSL_MSG("PopulateRSAEvpPkeyDer failed");
        return WOLFSSL_FAILURE;
    }
#endif

#ifdef WC_RSA_BLINDING
    if (key->ownRng == 0) {
        if (wc_RsaSetRNG((RsaKey*)pkey->rsa->internal, &pkey->rng) != 0) {
            WOLFSSL_MSG("Error setting RSA rng");
            return WOLFSSL_FAILURE;
        }
    }
#endif
    return WOLFSSL_SUCCESS;
}
#endif /* !NO_RSA */

#if !defined (NO_DSA) && !defined(HAVE_SELFTEST) && defined(WOLFSSL_KEY_GEN)
/* with set1 functions the pkey struct does not own the DSA structure
 *
 * returns WOLFSSL_SUCCESS on success and WOLFSSL_FAILURE on failure
 */
int wolfSSL_EVP_PKEY_set1_DSA(WOLFSSL_EVP_PKEY *pkey, WOLFSSL_DSA *key)
{
    int derMax = 0;
    int derSz  = 0;
    DsaKey* dsa  = NULL;
    byte* derBuf = NULL;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_set1_DSA");

    if((pkey == NULL) || (key == NULL))return WOLFSSL_FAILURE;
    clearEVPPkeyKeys(pkey);
    pkey->dsa    = key;
    pkey->ownDsa = 0; /* pkey does not own DSA */
    pkey->type   = WC_EVP_PKEY_DSA;
    if (key->inSet == 0) {
        if (SetDsaInternal(key) != WOLFSSL_SUCCESS) {
            WOLFSSL_MSG("SetDsaInternal failed");
            return WOLFSSL_FAILURE;
        }
    }
    dsa = (DsaKey*)key->internal;

    /* 4 > size of pub, priv, p, q, g + ASN.1 additional information */
    derMax = 4 * wolfSSL_BN_num_bytes(key->g) + WC_AES_BLOCK_SIZE;

    derBuf = (byte*)XMALLOC((size_t)derMax, pkey->heap,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (derBuf == NULL) {
        WOLFSSL_MSG("malloc failed");
        return WOLFSSL_FAILURE;
    }

    if (dsa->type == DSA_PRIVATE) {
        /* Private key to DER */
        derSz = wc_DsaKeyToDer(dsa, derBuf, (word32)derMax);
    }
    else {
        /* Public key to DER */
        derSz = wc_DsaKeyToPublicDer(dsa, derBuf, (word32)derMax);
    }

    if (derSz < 0) {
        if (dsa->type == DSA_PRIVATE) {
            WOLFSSL_MSG("wc_DsaKeyToDer failed");
        }
        else {
            WOLFSSL_MSG("wc_DsaKeyToPublicDer failed");
        }
        XFREE(derBuf, pkey->heap, DYNAMIC_TYPE_TMP_BUFFER);
        return WOLFSSL_FAILURE;
    }

    pkey->pkey.ptr = (char*)XMALLOC((size_t)derSz, pkey->heap,
        DYNAMIC_TYPE_DER);
    if (pkey->pkey.ptr == NULL) {
        WOLFSSL_MSG("key malloc failed");
        XFREE(derBuf, pkey->heap, DYNAMIC_TYPE_TMP_BUFFER);
        return WOLFSSL_FAILURE;
    }
    pkey->pkey_sz = derSz;
    pkey->isPriv = (dsa->type == DSA_PRIVATE);
    pkey->isRaw = 0;
    XMEMCPY(pkey->pkey.ptr, derBuf, (size_t)derSz);
    XFREE(derBuf, pkey->heap, DYNAMIC_TYPE_TMP_BUFFER);

    return WOLFSSL_SUCCESS;
}

WOLFSSL_DSA* wolfSSL_EVP_PKEY_get0_DSA(struct WOLFSSL_EVP_PKEY *pkey)
{
    if (!pkey) {
        return NULL;
    }
    return pkey->dsa;
}

WOLFSSL_DSA* wolfSSL_EVP_PKEY_get1_DSA(WOLFSSL_EVP_PKEY* key)
{
    WOLFSSL_DSA* local;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_get1_DSA");

    if (key == NULL) {
        WOLFSSL_MSG("Bad function argument");
        return NULL;
    }

    local = wolfSSL_DSA_new();
    if (local == NULL) {
        WOLFSSL_MSG("Error creating a new WOLFSSL_DSA structure");
        return NULL;
    }

    if (key->type == WC_EVP_PKEY_DSA) {
        if (wolfSSL_DSA_LoadDer(local, (const unsigned char*)key->pkey.ptr,
                    key->pkey_sz) != WOLFSSL_SUCCESS) {
            /* now try public key */
            if (wolfSSL_DSA_LoadDer_ex(local,
                        (const unsigned char*)key->pkey.ptr, key->pkey_sz,
                        WOLFSSL_DSA_LOAD_PUBLIC) != WOLFSSL_SUCCESS) {
                wolfSSL_DSA_free(local);
                local = NULL;
            }
        }
    }
    else {
        WOLFSSL_MSG("WOLFSSL_EVP_PKEY does not hold a DSA key");
        wolfSSL_DSA_free(local);
        local = NULL;
    }
    return local;
}
#endif /* !NO_DSA && !HAVE_SELFTEST && WOLFSSL_KEY_GEN */

#ifdef HAVE_ECC
WOLFSSL_EC_KEY *wolfSSL_EVP_PKEY_get0_EC_KEY(WOLFSSL_EVP_PKEY *pkey)
{
    WOLFSSL_EC_KEY *eckey = NULL;
    if (pkey && pkey->type == WC_EVP_PKEY_EC) {
#ifdef HAVE_ECC
        eckey = pkey->ecc;
#endif
    }
    return eckey;
}

WOLFSSL_EC_KEY* wolfSSL_EVP_PKEY_get1_EC_KEY(WOLFSSL_EVP_PKEY* key)
{
    WOLFSSL_EC_KEY* local = NULL;
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_get1_EC_KEY");

    if (key == NULL || key->type != WC_EVP_PKEY_EC) {
        return NULL;
    }
    if (key->type == WC_EVP_PKEY_EC) {
        if (key->ecc != NULL) {
            if (wolfSSL_EC_KEY_up_ref(key->ecc) != WOLFSSL_SUCCESS) {
                return NULL;
            }
            local = key->ecc;
        }
        else {
            key->ecc = local = wolfSSL_EC_KEY_new();
            if (local == NULL) {
                WOLFSSL_MSG("Error creating a new WOLFSSL_EC_KEY structure");
                return NULL;
            }
            if (wolfSSL_EC_KEY_LoadDer(local,
                        (const unsigned char*)key->pkey.ptr,
                        key->pkey_sz) != WOLFSSL_SUCCESS) {
                /* now try public key */
                if (wolfSSL_EC_KEY_LoadDer_ex(local,
                        (const unsigned char*)key->pkey.ptr, key->pkey_sz,
                        WOLFSSL_EC_KEY_LOAD_PUBLIC) != WOLFSSL_SUCCESS) {

                    wolfSSL_EC_KEY_free(local);
                    /* The pkey must not keep a pointer to the freed key. */
                    key->ecc = NULL;
                    local = NULL;
                }
            }
            if (local != NULL) {
                /* The key was created with a single reference. It stays on the
                 * pkey, so that one belongs to the pkey and the caller needs
                 * its own, which it releases as the get1 contract requires. */
                key->ownEcc = 1;
                if (wolfSSL_EC_KEY_up_ref(local) != WOLFSSL_SUCCESS) {
                    local = NULL;
                }
            }
        }
    }
    else {
        WOLFSSL_MSG("WOLFSSL_EVP_PKEY does not hold an EC key");
    }

    return local;
}
#endif /* HAVE_ECC */

#if defined(OPENSSL_ALL) || defined(WOLFSSL_QT) || defined(WOLFSSL_OPENSSH)
#if !defined(NO_DH) && defined(WOLFSSL_DH_EXTRA) && !defined(NO_FILESYSTEM)
/* with set1 functions the pkey struct does not own the DH structure
 * Build the following DH Key format from the passed in WOLFSSL_DH
 * then store in WOLFSSL_EVP_PKEY in DER format.
 *
 * returns WOLFSSL_SUCCESS on success and WOLFSSL_FAILURE on failure
 */
int wolfSSL_EVP_PKEY_set1_DH(WOLFSSL_EVP_PKEY *pkey, WOLFSSL_DH *key)
{
    byte havePublic = 0, havePrivate = 0;
    int ret;
    word32 derSz = 0;
    byte* derBuf = NULL;
    DhKey* dhkey = NULL;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_set1_DH");

    /* DER encoding needs a generator. */
    if (pkey == NULL || key == NULL || key->g == NULL)
        return WOLFSSL_FAILURE;

    clearEVPPkeyKeys(pkey);

    if (wolfSSL_DH_up_ref(key) != WOLFSSL_SUCCESS) {
        WOLFSSL_MSG("Failed to increase dh key ref count");
        return WOLFSSL_FAILURE;
    }

    pkey->dh    = key;
    pkey->ownDh = 1; /* pkey does not own DH but needs to call free on it */
    pkey->type  = WC_EVP_PKEY_DH;
    if (key->inSet == 0) {
        if (SetDhInternal(key) != WOLFSSL_SUCCESS) {
            WOLFSSL_MSG("SetDhInternal failed");
            return WOLFSSL_FAILURE;
        }
    }

    dhkey = (DhKey*)key->internal;

    havePublic  = mp_unsigned_bin_size(&dhkey->pub)  > 0;
    havePrivate = mp_unsigned_bin_size(&dhkey->priv) > 0;

    /* Get size of DER buffer only */
    if (havePublic && !havePrivate) {
        ret = wc_DhPubKeyToDer(dhkey, NULL, &derSz);
    } else if (havePrivate) {
        ret = wc_DhPrivKeyToDer(dhkey, NULL, &derSz);
    } else {
        ret = wc_DhParamsToDer(dhkey,NULL,&derSz);
    }

    if (derSz == 0 || ret != WC_NO_ERR_TRACE(LENGTH_ONLY_E)) {
       WOLFSSL_MSG("Failed to get size of DH Key");
       return WOLFSSL_FAILURE;
    }

    derBuf = (byte*)XMALLOC((size_t)derSz, pkey->heap, DYNAMIC_TYPE_TMP_BUFFER);
    if (derBuf == NULL) {
        WOLFSSL_MSG("malloc failed");
        return WOLFSSL_FAILURE;
    }

    /* Fill DER buffer */
    if (havePublic && !havePrivate) {
        ret = wc_DhPubKeyToDer(dhkey, derBuf, &derSz);
    } else if (havePrivate) {
        ret = wc_DhPrivKeyToDer(dhkey, derBuf, &derSz);
    } else {
        ret = wc_DhParamsToDer(dhkey,derBuf,&derSz);
    }

    if (ret <= 0) {
        WOLFSSL_MSG("Failed to export DH Key");
        XFREE(derBuf, pkey->heap, DYNAMIC_TYPE_TMP_BUFFER);
        return WOLFSSL_FAILURE;
    }

    /* Store DH key into pkey (DER format) */
    pkey->pkey.ptr = (char*)derBuf;
    pkey->pkey_sz = (int)derSz;
    pkey->isPriv = (havePrivate != 0);
    pkey->isRaw = 0;

    return WOLFSSL_SUCCESS;
}

WOLFSSL_DH* wolfSSL_EVP_PKEY_get0_DH(WOLFSSL_EVP_PKEY* key)
{
    if (!key) {
        return NULL;
    }
    return key->dh;
}

WOLFSSL_DH* wolfSSL_EVP_PKEY_get1_DH(WOLFSSL_EVP_PKEY* key)
{
    WOLFSSL_DH* local = NULL;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_get1_DH");

    if (key == NULL || key->dh == NULL) {
        WOLFSSL_MSG("Bad function argument");
        return NULL;
    }

    if (key->type == WC_EVP_PKEY_DH) {
        /* if key->dh already exists copy instead of re-importing from DER */
        if (key->dh != NULL) {
            if (wolfSSL_DH_up_ref(key->dh) != WOLFSSL_SUCCESS) {
                return NULL;
            }
            local = key->dh;
        }
        else {
#if !defined(NO_DH) && (!defined(HAVE_FIPS) || (defined(HAVE_FIPS_VERSION) && \
    (HAVE_FIPS_VERSION>2)))
            local = wolfSSL_DH_new();
            if (local == NULL) {
                WOLFSSL_MSG("Error creating a new WOLFSSL_DH structure");
                return NULL;
            }
            if (wolfSSL_DH_LoadDer(local, (const unsigned char*)key->pkey.ptr,
                        key->pkey_sz) != WOLFSSL_SUCCESS) {
                wolfSSL_DH_free(local);
                WOLFSSL_MSG("Error wolfSSL_DH_LoadDer");
                local = NULL;
            }
#else
            WOLFSSL_MSG("EVP_PKEY does not hold DH struct");
            return NULL;
#endif
        }
    }
    else {
        WOLFSSL_MSG("WOLFSSL_EVP_PKEY does not hold a DH key");
        wolfSSL_DH_free(local);
        return NULL;
    }

    return local;
}
#endif /* NO_DH && WOLFSSL_DH_EXTRA && NO_FILESYSTEM */

int wolfSSL_EVP_PKEY_assign(WOLFSSL_EVP_PKEY *pkey, int type, void *key)
{
    int ret;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_assign");

    /* pkey and key checked if NULL in subsequent assign functions */
    switch(type) {
    #ifndef NO_RSA
        case WC_EVP_PKEY_RSA:
            ret = wolfSSL_EVP_PKEY_assign_RSA(pkey, (WOLFSSL_RSA*)key);
            break;
    #endif
    #ifndef NO_DSA
        case WC_EVP_PKEY_DSA:
            ret = wolfSSL_EVP_PKEY_assign_DSA(pkey, (WOLFSSL_DSA*)key);
            break;
    #endif
    #ifdef HAVE_ECC
        case WC_EVP_PKEY_EC:
            ret = wolfSSL_EVP_PKEY_assign_EC_KEY(pkey, (WOLFSSL_EC_KEY*)key);
            break;
    #endif
    #ifndef NO_DH
         case WC_EVP_PKEY_DH:
            ret = wolfSSL_EVP_PKEY_assign_DH(pkey, (WOLFSSL_DH*)key);
            break;
    #endif
        default:
            WOLFSSL_MSG("Unknown EVP_PKEY type in wolfSSL_EVP_PKEY_assign.");
            ret = WOLFSSL_FAILURE;
    }

    return ret;
}
#endif /* WOLFSSL_QT || OPENSSL_ALL */

#if defined(HAVE_ECC)
/* try and populate public pkey_sz and pkey.ptr */
static int ECC_populate_EVP_PKEY(WOLFSSL_EVP_PKEY* pkey, WOLFSSL_EC_KEY *key)
{
    int derSz = 0;
    word32 derSzOut = 0;
    byte* derBuf = NULL;
    ecc_key* ecc;

    if (pkey == NULL || key == NULL || key->internal == NULL)
        return WOLFSSL_FAILURE;

    ecc = (ecc_key*)key->internal;
    if (ecc->type == ECC_PRIVATEKEY || ecc->type == ECC_PRIVATEKEY_ONLY) {
#ifdef HAVE_PKCS8
        if (key->pkcs8HeaderSz) {
            /* when key has pkcs8 header the pkey should too */
            if (wc_EccKeyToPKCS8(ecc, NULL, &derSzOut) ==
                    WC_NO_ERR_TRACE(LENGTH_ONLY_E)) {
                derSz = (int)derSzOut;
                derBuf = (byte*)XMALLOC((size_t)derSz, pkey->heap,
                    DYNAMIC_TYPE_OPENSSL);
                if (derBuf) {
                    word32 hdrIdx = 0;
                    word32 hdrAlg = 0;
                    /* Encode key as PKCS#8. */
                    if (wc_EccKeyToPKCS8(ecc, derBuf, &derSzOut) < 0) {
                        XFREE(derBuf, pkey->heap, DYNAMIC_TYPE_OPENSSL);
                        derBuf = NULL;
                    }
                    /* Locate the PKCS#8 header in the DER just built. */
                    else if (ToTraditionalInline_ex(derBuf, &hdrIdx, derSzOut,
                                 &hdrAlg) >= 0) {
                        derSz = (int)derSzOut;
                        if (pkey->pkey.ptr) {
                            /* The outgoing buffer can hold a private key
                             * encoding, so wipe it before it is returned to
                             * the allocator. */
                            if (pkey->pkey_sz > 0) {
                                ForceZero(pkey->pkey.ptr,
                                    (word32)pkey->pkey_sz);
                            }
                            XFREE(pkey->pkey.ptr, pkey->heap, DYNAMIC_TYPE_OPENSSL);
                        }
                        pkey->pkey_sz = (int)derSz;
                        pkey->pkey.ptr = (char*)derBuf;
                        /* The header size of the DER just built, not the one
                         * the EC key carried in: key->pkcs8HeaderSz can be
                         * larger than this encoding and would then point past
                         * the key material. */
                        pkey->pkcs8HeaderSz = (word16)hdrIdx;
                        pkey->isPriv = 1;
                        pkey->isRaw = 0;
                        return WOLFSSL_SUCCESS;
                    }
                    else {
                        /* The buffer can hold a private key encoding. */
                        ForceZero(derBuf, (word32)derSz);
                        XFREE(derBuf, pkey->heap, DYNAMIC_TYPE_OPENSSL);
                        derBuf = NULL;
                    }
                }
            }
        }
        else
#endif /* HAVE_PKCS8 */
        {
            if (ecc->type == ECC_PRIVATEKEY_ONLY ||
                    (ecc->type == ECC_PRIVATEKEY &&
                     mp_iszero(ecc->pubkey.x) &&
                     mp_iszero(ecc->pubkey.y))) {
                /* Reconstruct public key from private scalar.  This covers
                 * both ECC_PRIVATEKEY_ONLY keys and ECC_PRIVATEKEY keys whose
                 * public-key point was never populated (e.g. when only
                 * EC_KEY_set_private_key was called, SetECKeyInternal copies
                 * the zero-initialized pub_key point and marks the type as
                 * ECC_PRIVATEKEY, leaving pubkey.x == 0). */
                if (wc_ecc_make_pub(ecc, NULL) != MP_OKAY) {
                    return WOLFSSL_FAILURE;
                }
            }

            /* if not, the pkey will be traditional ecc key */
            if ((derSz = wc_EccKeyDerSize(ecc, 1)) > 0) {
                derBuf = (byte*)XMALLOC((size_t)derSz, pkey->heap,
                    DYNAMIC_TYPE_OPENSSL);
                if (derBuf) {
                    if (wc_EccKeyToDer(ecc, derBuf, (word32)derSz) >= 0) {
                        if (pkey->pkey.ptr) {
                            /* As above, the outgoing buffer can hold a
                             * private key encoding. */
                            if (pkey->pkey_sz > 0) {
                                ForceZero(pkey->pkey.ptr,
                                    (word32)pkey->pkey_sz);
                            }
                            XFREE(pkey->pkey.ptr, pkey->heap, DYNAMIC_TYPE_OPENSSL);
                        }
                        pkey->pkey_sz = (int)derSz;
                        pkey->pkey.ptr = (char*)derBuf;
                        /* The encoding carries no PKCS#8 wrapper, so a header
                         * size left from a wrapped predecessor has to go with
                         * it, or the export paths start inside the new
                         * encoding. */
                        pkey->pkcs8HeaderSz = 0;
                        pkey->isPriv = 1;
                        pkey->isRaw = 0;
                        return WOLFSSL_SUCCESS;
                    }
                    else {
                        XFREE(derBuf, pkey->heap, DYNAMIC_TYPE_OPENSSL);
                        derBuf = NULL;
                    }
                }
            }
        }
    }
    else if (ecc->type == ECC_PUBLICKEY) {
        if ((derSz = wc_EccPublicKeyDerSize(ecc, 1)) > 0) {
        #ifdef WOLFSSL_NO_REALLOC
            /* The encoding below fills the new buffer, so nothing is carried
             * over from the old one. It can be smaller than the old encoding.
             * Allocate before the old buffer is touched, so that a failure
             * here leaves the encoding held so far in place. */
            derBuf = (byte*)XMALLOC((size_t)derSz, pkey->heap,
                    DYNAMIC_TYPE_OPENSSL);
            if (derBuf != NULL) {
                /* The buffer being released can hold a private key encoding,
                 * so wipe it first. The size is dropped with the contents so
                 * a failure below cannot leave pkey_sz describing a buffer
                 * that no longer holds an encoding. A SubjectPublicKeyInfo
                 * carries no PKCS#8 wrapper, so the header size has to go
                 * with it as well, or a header size left from a wrapped
                 * predecessor would make the export paths start inside the
                 * new encoding. */
                if (pkey->pkey.ptr != NULL && pkey->pkey_sz > 0) {
                    ForceZero(pkey->pkey.ptr, (word32)pkey->pkey_sz);
                }
                XFREE(pkey->pkey.ptr, pkey->heap, DYNAMIC_TYPE_OPENSSL);
                pkey->pkey.ptr = NULL;
                pkey->pkey_sz = 0;
                pkey->pkcs8HeaderSz = 0;
            }
        #else
            /* XREALLOC consumes the old pointer, so the buffer has to be
             * wiped before the call: it can hold a private key encoding. The
             * size is dropped with the contents so a failure below cannot
             * leave pkey_sz describing a buffer that no longer holds an
             * encoding. A SubjectPublicKeyInfo carries no PKCS#8 wrapper, so
             * the header size has to go with it as well, or a header size
             * left from a wrapped predecessor would make the export paths
             * start inside the new encoding. */
            if (pkey->pkey.ptr != NULL && pkey->pkey_sz > 0) {
                ForceZero(pkey->pkey.ptr, (word32)pkey->pkey_sz);
            }
            pkey->pkey_sz = 0;
            pkey->pkcs8HeaderSz = 0;

            derBuf = (byte*)XREALLOC(pkey->pkey.ptr, (size_t)derSz, pkey->heap,
                    DYNAMIC_TYPE_OPENSSL);
        #endif
            if (derBuf != NULL) {
                pkey->pkey.ptr = (char*)derBuf;
                if ((derSz = wc_EccPublicKeyToDer(ecc, derBuf, (word32)derSz,
                        1)) < 0) {
                    XFREE(derBuf, pkey->heap, DYNAMIC_TYPE_OPENSSL);
                    derBuf = NULL;
                    pkey->pkey.ptr = NULL;
                }
            }
        }
    }
    if (derBuf != NULL) {
        pkey->pkey_sz = (int)derSz;
        pkey->isPriv = 0;
        pkey->isRaw = 0;
        return WOLFSSL_SUCCESS;
    }
    else {
        return WOLFSSL_FAILURE;
    }
}

int wolfSSL_EVP_PKEY_set1_EC_KEY(WOLFSSL_EVP_PKEY *pkey, WOLFSSL_EC_KEY *key)
{
#ifdef HAVE_ECC
    int ret;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_set1_EC_KEY");
    if (pkey == NULL || key == NULL)
        return WOLFSSL_FAILURE;
    clearEVPPkeyKeys(pkey);
    if (wolfSSL_EC_KEY_up_ref(key) != WOLFSSL_SUCCESS) {
        WOLFSSL_MSG("wolfSSL_EC_KEY_up_ref failed");
        return WOLFSSL_FAILURE;
    }
    pkey->ecc    = key;
    pkey->ownEcc = 1; /* pkey needs to call free on key */
    pkey->type   = WC_EVP_PKEY_EC;
    ret = ECC_populate_EVP_PKEY(pkey, key);
    if (ret != WOLFSSL_SUCCESS) {
        /* Free stale buffer from old key. */
        if (pkey->pkey.ptr != NULL) {
            if (pkey->pkey_sz > 0) {
                ForceZero(pkey->pkey.ptr, (word32)pkey->pkey_sz);
            }
            XFREE(pkey->pkey.ptr, pkey->heap, DYNAMIC_TYPE_OPENSSL);
        }
        pkey->pkey.ptr = NULL;
        pkey->pkey_sz = 0;
        pkey->pkcs8HeaderSz = 0;
    }
    return ret;
#else
    (void)pkey;
    (void)key;
    return WOLFSSL_FAILURE;
#endif /* HAVE_ECC */
}

void* wolfSSL_EVP_X_STATE(const WOLFSSL_EVP_CIPHER_CTX* ctx)
{
    WOLFSSL_MSG("wolfSSL_EVP_X_STATE");

    if (ctx) {
        switch (ctx->cipherType) {
            case WC_ARC4_TYPE:
                WOLFSSL_MSG("returning arc4 state");
                return (void*)&ctx->cipher.arc4.x;

            default:
                WOLFSSL_MSG("bad x state type");
                return 0;
        }
    }

    return NULL;
}
int wolfSSL_EVP_PKEY_assign_EC_KEY(WOLFSSL_EVP_PKEY* pkey, WOLFSSL_EC_KEY* key)
{
    int ret;
    int isPriv;

    if (pkey == NULL || key == NULL)
        return WOLFSSL_FAILURE;

    /* try and populate public pkey_sz and pkey.ptr */
    ret = ECC_populate_EVP_PKEY(pkey, key);
    if (ret == WOLFSSL_SUCCESS) { /* take ownership of key if can be used */
        /* The encoding just cached describes the new key, so carry its
         * private/public state over the clear below. */
        isPriv = pkey->isPriv;
        clearEVPPkeyKeys(pkey); /* clear out any previous keys */
        pkey->isPriv = (isPriv != 0);

        pkey->type = WC_EVP_PKEY_EC;
        pkey->ecc = key;
        pkey->ownEcc = 1;
    }
    return ret;
}
#endif /* HAVE_ECC */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
/* Get the public key from a key as an encoded point / raw octet string.
 *
 * This is the implementation behind both EVP_PKEY_get1_encoded_public_key()
 * and the deprecated (but functionally identical) EVP_PKEY_get1_tls_encodedpoint().
 *
 * For EC keys the encoding is the uncompressed octet point (0x04 || X || Y).
 * For X25519/X448 keys it is the raw little-endian public key (RFC 7748).
 *
 * The buffer returned through ppub is allocated here and must be released by
 * the caller with OPENSSL_free().
 *
 * @param [in]  pkey  Key to encode the public part of.
 * @param [out] ppub  Reference into which the allocated buffer is returned.
 * @return  Length of the encoding in bytes on success.
 * @return  0 on error.
 */
size_t wolfSSL_EVP_PKEY_get1_encoded_public_key(WOLFSSL_EVP_PKEY* pkey,
    unsigned char** ppub)
{
    size_t ret = 0;

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_get1_encoded_public_key");

    if ((pkey == NULL) || (ppub == NULL)) {
        WOLFSSL_MSG("Bad parameter");
        return 0;
    }
    /* Always initialize the output so the caller never uses or frees a stale
     * pointer when this function returns 0. */
    *ppub = NULL;

    switch (pkey->type) {
#if defined(HAVE_ECC) && defined(OPENSSL_EXTRA)
        case WC_EVP_PKEY_EC: {
            int len;
            WOLFSSL_EC_KEY* ec = wolfSSL_EVP_PKEY_get1_EC_KEY(pkey);
            if (ec == NULL) {
                WOLFSSL_MSG("No EC key in EVP_PKEY");
                break;
            }
            /* *ppub is NULL here, so i2o allocates the buffer for us. */
            len = wolfSSL_i2o_ECPublicKey(ec, ppub);
            wolfSSL_EC_KEY_free(ec);
            if (len > 0) {
                ret = (size_t)len;
            }
            break;
        }
#endif /* HAVE_ECC && OPENSSL_EXTRA */
#ifdef HAVE_CURVE25519
        case WC_EVP_PKEY_X25519: {
            word32 len = CURVE25519_PUB_KEY_SIZE;
            byte* buf;

            if (pkey->curve25519 == NULL) {
                WOLFSSL_MSG("No X25519 key in EVP_PKEY");
                break;
            }
            buf = (byte*)XMALLOC(len, NULL, DYNAMIC_TYPE_OPENSSL);
            if (buf == NULL) {
                WOLFSSL_MSG("malloc failed");
                break;
            }
            /* TLS wire format is little-endian (RFC 7748). */
            if (wc_curve25519_export_public_ex(pkey->curve25519, buf, &len,
                    EC25519_LITTLE_ENDIAN) != 0) {
                WOLFSSL_MSG("wc_curve25519_export_public_ex error");
                XFREE(buf, NULL, DYNAMIC_TYPE_OPENSSL);
                break;
            }
            *ppub = buf;
            ret = (size_t)len;
            break;
        }
#endif /* HAVE_CURVE25519 */
#ifdef HAVE_CURVE448
        case WC_EVP_PKEY_X448: {
            word32 len = CURVE448_PUB_KEY_SIZE;
            byte* buf;

            if (pkey->curve448 == NULL) {
                WOLFSSL_MSG("No X448 key in EVP_PKEY");
                break;
            }
            buf = (byte*)XMALLOC(len, NULL, DYNAMIC_TYPE_OPENSSL);
            if (buf == NULL) {
                WOLFSSL_MSG("malloc failed");
                break;
            }
            /* TLS wire format is little-endian (RFC 7748). */
            if (wc_curve448_export_public_ex(pkey->curve448, buf, &len,
                    EC448_LITTLE_ENDIAN) != 0) {
                WOLFSSL_MSG("wc_curve448_export_public_ex error");
                XFREE(buf, NULL, DYNAMIC_TYPE_OPENSSL);
                break;
            }
            *ppub = buf;
            ret = (size_t)len;
            break;
        }
#endif /* HAVE_CURVE448 */
        default:
            WOLFSSL_MSG("Unsupported key type");
            break;
    }

    return ret;
}

/* Set the public key in a key from an encoded point / raw octet string.
 *
 * This is the implementation behind both EVP_PKEY_set1_encoded_public_key()
 * and the deprecated (but functionally identical) EVP_PKEY_set1_tls_encodedpoint().
 *
 * For EC keys the EVP_PKEY must already hold the curve parameters; pub is
 * decoded as an octet point. For X25519/X448 keys pkey->type must already be
 * set; pub is the raw little-endian public key (RFC 7748).
 *
 * @param [in, out] pkey    Key to set the public part of.
 * @param [in]      pub     Encoded public key.
 * @param [in]      publen  Length of encoded public key in bytes.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FAILURE on error.
 */
int wolfSSL_EVP_PKEY_set1_encoded_public_key(WOLFSSL_EVP_PKEY* pkey,
    const unsigned char* pub, size_t publen)
{
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_set1_encoded_public_key");

    if ((pkey == NULL) || (pub == NULL) || (publen == 0) ||
            (publen > INT_MAX)) {
        WOLFSSL_MSG("Bad parameter");
        return WOLFSSL_FAILURE;
    }

    switch (pkey->type) {
#if defined(HAVE_ECC) && defined(OPENSSL_EXTRA)
        case WC_EVP_PKEY_EC: {
            const unsigned char* in = pub;
            /* Need the EC key (with its group) to decode the point into. */
            WOLFSSL_EC_KEY* ec = wolfSSL_EVP_PKEY_get1_EC_KEY(pkey);
            if (ec == NULL) {
                WOLFSSL_MSG("No EC parameters in EVP_PKEY");
                break;
            }
            /* Decode the octet point into the external public key. */
            if (wolfSSL_o2i_ECPublicKey(&ec, &in, (long)publen) == NULL) {
                WOLFSSL_MSG("wolfSSL_o2i_ECPublicKey error");
                wolfSSL_EC_KEY_free(ec);
                break;
            }
            /* Push the new public point into the internal wolfCrypt key so
             * that consumers such as EVP_PKEY_derive() can use it. */
            ec->inSet = 0;
            if (SetECKeyInternal(ec) != WOLFSSL_SUCCESS) {
                WOLFSSL_MSG("SetECKeyInternal error");
                wolfSSL_EC_KEY_free(ec);
                break;
            }
            /* Refresh the cached DER representation in the EVP_PKEY. */
            ret = ECC_populate_EVP_PKEY(pkey, ec);
            wolfSSL_EC_KEY_free(ec);
            break;
        }
#endif /* HAVE_ECC && OPENSSL_EXTRA */
#ifdef HAVE_CURVE25519
        case WC_EVP_PKEY_X25519: {
            curve25519_key* key;

            /* Build the replacement in a temporary first; only commit (and
             * free the old key) once the import has succeeded, so a failure
             * leaves the original EVP_PKEY intact. */
            key = (curve25519_key*)XMALLOC(sizeof(curve25519_key), pkey->heap,
                DYNAMIC_TYPE_CURVE25519);
            if (key == NULL) {
                WOLFSSL_MSG("malloc failed");
                break;
            }
            if (wc_curve25519_init_ex(key, pkey->heap, INVALID_DEVID) != 0) {
                XFREE(key, pkey->heap, DYNAMIC_TYPE_CURVE25519);
                break;
            }
            /* Raw X25519 keys are little-endian (RFC 7748). */
            if (wc_curve25519_import_public_ex(pub, (word32)publen, key,
                    EC25519_LITTLE_ENDIAN) != 0) {
                WOLFSSL_MSG("wc_curve25519_import_public_ex error");
                wc_curve25519_free(key);
                XFREE(key, pkey->heap, DYNAMIC_TYPE_CURVE25519);
                break;
            }
            /* Import succeeded - replace any existing key. */
            if ((pkey->curve25519 != NULL) && (pkey->ownCurve25519 == 1)) {
                wc_curve25519_free(pkey->curve25519);
                XFREE(pkey->curve25519, pkey->heap, DYNAMIC_TYPE_CURVE25519);
            }
            pkey->curve25519 = key;
            pkey->ownCurve25519 = 1;
            ret = WOLFSSL_SUCCESS;
            break;
        }
#endif /* HAVE_CURVE25519 */
#ifdef HAVE_CURVE448
        case WC_EVP_PKEY_X448: {
            curve448_key* key;

            /* Build the replacement in a temporary first; only commit (and
             * free the old key) once the import has succeeded, so a failure
             * leaves the original EVP_PKEY intact. */
            key = (curve448_key*)XMALLOC(sizeof(curve448_key), pkey->heap,
                DYNAMIC_TYPE_CURVE448);
            if (key == NULL) {
                WOLFSSL_MSG("malloc failed");
                break;
            }
            if (wc_curve448_init_ex(key, pkey->heap, INVALID_DEVID) != 0) {
                XFREE(key, pkey->heap, DYNAMIC_TYPE_CURVE448);
                break;
            }
            /* Raw X448 keys are little-endian (RFC 7748). */
            if (wc_curve448_import_public_ex(pub, (word32)publen, key,
                    EC448_LITTLE_ENDIAN) != 0) {
                WOLFSSL_MSG("wc_curve448_import_public_ex error");
                wc_curve448_free(key);
                XFREE(key, pkey->heap, DYNAMIC_TYPE_CURVE448);
                break;
            }
            /* Import succeeded - replace any existing key. */
            if ((pkey->curve448 != NULL) && (pkey->ownCurve448 == 1)) {
                wc_curve448_free(pkey->curve448);
                XFREE(pkey->curve448, pkey->heap, DYNAMIC_TYPE_CURVE448);
            }
            pkey->curve448 = key;
            pkey->ownCurve448 = 1;
            ret = WOLFSSL_SUCCESS;
            break;
        }
#endif /* HAVE_CURVE448 */
        default:
            WOLFSSL_MSG("Unsupported key type");
            break;
    }

    return ret;
}
#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#ifndef NO_WOLFSSL_STUB
const WOLFSSL_EVP_MD* wolfSSL_EVP_ripemd160(void)
{
    WOLFSSL_MSG("wolfSSL_ripemd160");
    WOLFSSL_STUB("EVP_ripemd160");
    return NULL;
}
#endif


int wolfSSL_EVP_MD_pkey_type(const WOLFSSL_EVP_MD* type)
{
    int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);

    WOLFSSL_ENTER("wolfSSL_EVP_MD_pkey_type");

    if (type != NULL) {
        if (XSTRCMP(type, WC_SN_md5) == 0) {
            ret = WC_NID_md5WithRSAEncryption;
        }
        else if (XSTRCMP(type, WC_SN_sha1) == 0) {
            ret = WC_NID_sha1WithRSAEncryption;
        }
        else if (XSTRCMP(type, WC_SN_sha224) == 0) {
            ret = WC_NID_sha224WithRSAEncryption;
        }
        else if (XSTRCMP(type, WC_SN_sha256) == 0) {
            ret = WC_NID_sha256WithRSAEncryption;
        }
        else if (XSTRCMP(type, WC_SN_sha384) == 0) {
            ret = WC_NID_sha384WithRSAEncryption;
        }
        else if (XSTRCMP(type, WC_SN_sha512) == 0) {
            ret = WC_NID_sha512WithRSAEncryption;
        }
    }
    else {
        ret = WOLFSSL_FAILURE;
    }

    WOLFSSL_LEAVE("wolfSSL_EVP_MD_pkey_type", ret);

    return ret;
}



int wolfSSL_EVP_CIPHER_CTX_iv_length(const WOLFSSL_EVP_CIPHER_CTX* ctx)
{
    WOLFSSL_MSG("wolfSSL_EVP_CIPHER_CTX_iv_length");

    if (ctx == NULL) {
        WOLFSSL_MSG("No context");
        return 0;
    }

    switch (ctx->cipherType) {

#if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
        case WC_AES_128_CBC_TYPE :
        case WC_AES_192_CBC_TYPE :
        case WC_AES_256_CBC_TYPE :
            WOLFSSL_MSG("AES CBC");
            return WC_AES_BLOCK_SIZE;
#endif
#if defined(WOLFSSL_EVP_AES_KEYWRAP)
        case WC_AES_128_WRAP_TYPE :
        case WC_AES_192_WRAP_TYPE :
        case WC_AES_256_WRAP_TYPE :
            WOLFSSL_MSG("AES key wrap");
            return KEYWRAP_BLOCK_SIZE;
#ifdef WOLFSSL_AES_KEYWRAP_PADDING
        case WC_AES_128_WRAP_PAD_TYPE :
        case WC_AES_192_WRAP_PAD_TYPE :
        case WC_AES_256_WRAP_PAD_TYPE :
            WOLFSSL_MSG("AES key wrap with padding");
            /* Only the constant half of the AIV can be given. */
            return KEYWRAP_BLOCK_SIZE / 2;
#endif
#endif
#if (!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2))
#ifdef HAVE_AESGCM
        case WC_AES_128_GCM_TYPE :
        case WC_AES_192_GCM_TYPE :
        case WC_AES_256_GCM_TYPE :
            WOLFSSL_MSG("AES GCM");
            if (ctx->ivSz != 0) {
                return ctx->ivSz;
            }
            return GCM_NONCE_MID_SZ;
#endif
#ifdef HAVE_AESCCM
        case WC_AES_128_CCM_TYPE :
        case WC_AES_192_CCM_TYPE :
        case WC_AES_256_CCM_TYPE :
            WOLFSSL_MSG("AES CCM");
            if (ctx->ivSz != 0) {
                return ctx->ivSz;
            }
            return CCM_NONCE_MIN_SZ;
#endif
#endif /* (HAVE_FIPS && !HAVE_SELFTEST) || HAVE_FIPS_VERSION >= 2 */
#ifdef WOLFSSL_AES_COUNTER
        case WC_AES_128_CTR_TYPE :
        case WC_AES_192_CTR_TYPE :
        case WC_AES_256_CTR_TYPE :
            WOLFSSL_MSG("AES CTR");
            return WC_AES_BLOCK_SIZE;
#endif
#ifndef NO_DES3
        case WC_DES_CBC_TYPE :
            WOLFSSL_MSG("DES CBC");
            return DES_BLOCK_SIZE;

        case WC_DES_EDE3_CBC_TYPE :
            WOLFSSL_MSG("DES EDE3 CBC");
            return DES_BLOCK_SIZE;
#endif
#ifndef NO_RC4
        case WC_ARC4_TYPE :
            WOLFSSL_MSG("ARC4");
            return 0;
#endif
#ifdef WOLFSSL_AES_CFB
#if !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
        case WC_AES_128_CFB1_TYPE:
        case WC_AES_192_CFB1_TYPE:
        case WC_AES_256_CFB1_TYPE:
            WOLFSSL_MSG("AES CFB1");
            return WC_AES_BLOCK_SIZE;
        case WC_AES_128_CFB8_TYPE:
        case WC_AES_192_CFB8_TYPE:
        case WC_AES_256_CFB8_TYPE:
            WOLFSSL_MSG("AES CFB8");
            return WC_AES_BLOCK_SIZE;
#endif /* !HAVE_SELFTEST && !HAVE_FIPS */
        case WC_AES_128_CFB128_TYPE:
        case WC_AES_192_CFB128_TYPE:
        case WC_AES_256_CFB128_TYPE:
            WOLFSSL_MSG("AES CFB128");
            return WC_AES_BLOCK_SIZE;
#endif /* WOLFSSL_AES_CFB */
#if defined(WOLFSSL_AES_OFB)
        case WC_AES_128_OFB_TYPE:
        case WC_AES_192_OFB_TYPE:
        case WC_AES_256_OFB_TYPE:
            WOLFSSL_MSG("AES OFB");
            return WC_AES_BLOCK_SIZE;
#endif /* WOLFSSL_AES_OFB */
#if defined(WOLFSSL_AES_XTS) && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
        case WC_AES_128_XTS_TYPE:
        case WC_AES_256_XTS_TYPE:
            WOLFSSL_MSG("AES XTS");
            return WC_AES_BLOCK_SIZE;
#endif /* WOLFSSL_AES_XTS && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) */
#ifdef HAVE_ARIA
        case WC_ARIA_128_GCM_TYPE :
        case WC_ARIA_192_GCM_TYPE :
        case WC_ARIA_256_GCM_TYPE :
            WOLFSSL_MSG("ARIA GCM");
            if (ctx->ivSz != 0) {
                return ctx->ivSz;
            }
            return GCM_NONCE_MID_SZ;
#endif
#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
        case WC_CHACHA20_POLY1305_TYPE:
            WOLFSSL_MSG("CHACHA20 POLY1305");
            return CHACHA20_POLY1305_AEAD_IV_SIZE;
#endif /* HAVE_CHACHA HAVE_POLY1305 */
#ifdef HAVE_CHACHA
        case WC_CHACHA20_TYPE:
            WOLFSSL_MSG("CHACHA20");
            return WOLFSSL_EVP_CHACHA_IV_BYTES;
#endif /* HAVE_CHACHA */
#ifdef WOLFSSL_SM4_CBC
        case WC_SM4_CBC_TYPE :
            WOLFSSL_MSG("SM4 CBC");
            return SM4_BLOCK_SIZE;
#endif
#ifdef WOLFSSL_SM4_CTR
        case WC_SM4_CTR_TYPE :
            WOLFSSL_MSG("SM4 CTR");
            return SM4_BLOCK_SIZE;
#endif
#ifdef WOLFSSL_SM4_GCM
        case WC_SM4_GCM_TYPE :
            WOLFSSL_MSG("SM4 GCM");
            if (ctx->ivSz != 0) {
                return ctx->ivSz;
            }
            return GCM_NONCE_MID_SZ;
#endif
#ifdef WOLFSSL_SM4_CCM
        case WC_SM4_CCM_TYPE :
            WOLFSSL_MSG("SM4 CCM");
            if (ctx->ivSz != 0) {
                return ctx->ivSz;
            }
            return CCM_NONCE_MIN_SZ;
#endif

        case WC_NULL_CIPHER_TYPE :
            WOLFSSL_MSG("NULL");
            return 0;

        default: {
            WOLFSSL_MSG("bad type");
        }
    }
    return 0;
}

int wolfSSL_EVP_CIPHER_iv_length(const WOLFSSL_EVP_CIPHER* cipher)
{
    const char *name = (const char *)cipher;
    WOLFSSL_MSG("wolfSSL_EVP_CIPHER_iv_length");

#ifndef NO_AES
#ifdef WOLFSSL_EVP_AES_KEYWRAP
    /* The unpadded form takes the whole 8 byte integrity check value, the
     * padded form only the constant half of its AIV, as in OpenSSL. */
    #ifdef WOLFSSL_AES_128
    if (XSTRCMP(name, EVP_AES_128_WRAP) == 0) {
        return KEYWRAP_BLOCK_SIZE;
    }
    #endif
    #ifdef WOLFSSL_AES_192
    if (XSTRCMP(name, EVP_AES_192_WRAP) == 0) {
        return KEYWRAP_BLOCK_SIZE;
    }
    #endif
    #ifdef WOLFSSL_AES_256
    if (XSTRCMP(name, EVP_AES_256_WRAP) == 0) {
        return KEYWRAP_BLOCK_SIZE;
    }
    #endif
    #ifdef WOLFSSL_AES_KEYWRAP_PADDING
    #ifdef WOLFSSL_AES_128
    if (XSTRCMP(name, EVP_AES_128_WRAP_PAD) == 0) {
        return KEYWRAP_BLOCK_SIZE / 2;
    }
    #endif
    #ifdef WOLFSSL_AES_192
    if (XSTRCMP(name, EVP_AES_192_WRAP_PAD) == 0) {
        return KEYWRAP_BLOCK_SIZE / 2;
    }
    #endif
    #ifdef WOLFSSL_AES_256
    if (XSTRCMP(name, EVP_AES_256_WRAP_PAD) == 0) {
        return KEYWRAP_BLOCK_SIZE / 2;
    }
    #endif
    #endif
#endif /* WOLFSSL_EVP_AES_KEYWRAP */
#if defined(HAVE_AES_CBC) || defined(WOLFSSL_AES_DIRECT)
    #ifdef WOLFSSL_AES_128
    if (XSTRCMP(name, EVP_AES_128_CBC) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_192
    if (XSTRCMP(name, EVP_AES_192_CBC) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_256
    if (XSTRCMP(name, EVP_AES_256_CBC) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
#endif /* HAVE_AES_CBC || WOLFSSL_AES_DIRECT */
#if (!defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2))
#ifdef HAVE_AESGCM
    #ifdef WOLFSSL_AES_128
    if (XSTRCMP(name, EVP_AES_128_GCM) == 0)
        return GCM_NONCE_MID_SZ;
    #endif
    #ifdef WOLFSSL_AES_192
    if (XSTRCMP(name, EVP_AES_192_GCM) == 0)
        return GCM_NONCE_MID_SZ;
    #endif
    #ifdef WOLFSSL_AES_256
    if (XSTRCMP(name, EVP_AES_256_GCM) == 0)
        return GCM_NONCE_MID_SZ;
    #endif
#endif /* HAVE_AESGCM */
#ifdef HAVE_AESCCM
    #ifdef WOLFSSL_AES_128
    if (XSTRCMP(name, EVP_AES_128_CCM) == 0)
        return CCM_NONCE_MIN_SZ;
    #endif
    #ifdef WOLFSSL_AES_192
    if (XSTRCMP(name, EVP_AES_192_CCM) == 0)
        return CCM_NONCE_MIN_SZ;
    #endif
    #ifdef WOLFSSL_AES_256
    if (XSTRCMP(name, EVP_AES_256_CCM) == 0)
        return CCM_NONCE_MIN_SZ;
    #endif
#endif /* HAVE_AESCCM */
#endif /* (HAVE_FIPS && !HAVE_SELFTEST) || HAVE_FIPS_VERSION >= 2 */
#ifdef WOLFSSL_AES_COUNTER
    #ifdef WOLFSSL_AES_128
    if (XSTRCMP(name, EVP_AES_128_CTR) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_192
    if (XSTRCMP(name, EVP_AES_192_CTR) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_256
    if (XSTRCMP(name, EVP_AES_256_CTR) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
#endif
#if defined(WOLFSSL_AES_XTS) && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3))
    #ifdef WOLFSSL_AES_128
    if (XSTRCMP(name, EVP_AES_128_XTS) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif /* WOLFSSL_AES_128 */

    #ifdef WOLFSSL_AES_256
    if (XSTRCMP(name, EVP_AES_256_XTS) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif /* WOLFSSL_AES_256 */
#endif /* WOLFSSL_AES_XTS && (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,3)) */

#ifdef WOLFSSL_AES_OFB
    #ifdef WOLFSSL_AES_128
    if (XSTRCMP(name, EVP_AES_128_OFB) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_192
    if (XSTRCMP(name, EVP_AES_192_OFB) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_256
    if (XSTRCMP(name, EVP_AES_256_OFB) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
#endif /* WOLFSSL_AES_OFB */
#ifdef WOLFSSL_AES_CFB
#ifndef WOLFSSL_NO_AES_CFB_1_8
    #ifdef WOLFSSL_AES_128
    if (XSTRCMP(name, EVP_AES_128_CFB1) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_192
    if (XSTRCMP(name, EVP_AES_192_CFB1) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_256
    if (XSTRCMP(name, EVP_AES_256_CFB1) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_128
    if (XSTRCMP(name, EVP_AES_128_CFB8) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_192
    if (XSTRCMP(name, EVP_AES_192_CFB8) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_256
    if (XSTRCMP(name, EVP_AES_256_CFB8) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
#endif /* !WOLFSSL_NO_AES_CFB_1_8 */
    #ifdef WOLFSSL_AES_128
    if (XSTRCMP(name, EVP_AES_128_CFB128) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_192
    if (XSTRCMP(name, EVP_AES_192_CFB128) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
    #ifdef WOLFSSL_AES_256
    if (XSTRCMP(name, EVP_AES_256_CFB128) == 0)
        return WC_AES_BLOCK_SIZE;
    #endif
#endif /* WOLFSSL_AES_CFB */

#endif
#ifdef HAVE_ARIA
    if (XSTRCMP(name, EVP_ARIA_128_GCM) == 0)
        return GCM_NONCE_MID_SZ;
    if (XSTRCMP(name, EVP_ARIA_192_GCM) == 0)
        return GCM_NONCE_MID_SZ;
    if (XSTRCMP(name, EVP_ARIA_256_GCM) == 0)
        return GCM_NONCE_MID_SZ;
#endif /* HAVE_ARIA */

#ifndef NO_DES3
    if ((XSTRCMP(name, EVP_DES_CBC) == 0) ||
           (XSTRCMP(name, EVP_DES_EDE3_CBC) == 0)) {
        return DES_BLOCK_SIZE;
    }
#endif

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    if (XSTRCMP(name, EVP_CHACHA20_POLY1305) == 0)
        return CHACHA20_POLY1305_AEAD_IV_SIZE;
#endif

#ifdef HAVE_CHACHA
    if (XSTRCMP(name, EVP_CHACHA20) == 0)
        return WOLFSSL_EVP_CHACHA_IV_BYTES;
#endif

#ifdef WOLFSSL_SM4_CBC
    if (XSTRCMP(name, EVP_SM4_CBC) == 0)
        return SM4_BLOCK_SIZE;
#endif
#ifdef WOLFSSL_SM4_CTR
    if (XSTRCMP(name, EVP_SM4_CTR) == 0)
        return SM4_BLOCK_SIZE;
#endif
#ifdef WOLFSSL_SM4_GCM
    if (XSTRCMP(name, EVP_SM4_GCM) == 0)
        return GCM_NONCE_MID_SZ;
#endif
#ifdef WOLFSSL_SM4_CCM
    if (XSTRCMP(name, EVP_SM4_CCM) == 0)
        return CCM_NONCE_MIN_SZ;
#endif

    (void)name;

    return 0;
}


int wolfSSL_EVP_X_STATE_LEN(const WOLFSSL_EVP_CIPHER_CTX* ctx)
{
    WOLFSSL_MSG("wolfSSL_EVP_X_STATE_LEN");

    if (ctx) {
        switch (ctx->cipherType) {
            case WC_ARC4_TYPE:
                WOLFSSL_MSG("returning arc4 state size");
                return sizeof(Arc4);

            default:
                WOLFSSL_MSG("bad x state type");
                return 0;
        }
    }

    return 0;
}


/* return of pkey->type which will be WC_EVP_PKEY_RSA for example.
 *
 * type  type of EVP_PKEY
 *
 * returns type or if type is not found then WC_NID_undef
 */
int wolfSSL_EVP_PKEY_type(int type)
{
    WOLFSSL_MSG("wolfSSL_EVP_PKEY_type");

    switch (type) {
        case WC_EVP_PKEY_RSA:
            return WC_EVP_PKEY_RSA;
        case WC_EVP_PKEY_DSA:
            return WC_EVP_PKEY_DSA;
        case WC_EVP_PKEY_EC:
            return WC_EVP_PKEY_EC;
        case WC_EVP_PKEY_DH:
            return WC_EVP_PKEY_DH;
    #ifdef WOLFSSL_HAVE_MLDSA
        case WC_EVP_PKEY_DILITHIUM:
            return WC_EVP_PKEY_DILITHIUM;
    #endif
        default:
            return WC_NID_undef;
    }
}


int wolfSSL_EVP_PKEY_id(const WOLFSSL_EVP_PKEY *pkey)
{
    if (pkey != NULL)
        return pkey->type;
    return 0;
}


int wolfSSL_EVP_PKEY_base_id(const WOLFSSL_EVP_PKEY *pkey)
{
    if (pkey == NULL)
        return WC_NID_undef;
    return wolfSSL_EVP_PKEY_type(pkey->type);
}

int wolfSSL_EVP_PKEY_get_default_digest_nid(WOLFSSL_EVP_PKEY *pkey, int *pnid)
{
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_get_default_digest_nid");

    if (!pkey || !pnid) {
        WOLFSSL_MSG("Bad parameter");
        return WOLFSSL_FAILURE;
    }

    switch (pkey->type) {
    case WC_EVP_PKEY_HMAC:
#ifndef NO_DSA
    case WC_EVP_PKEY_DSA:
#endif
#ifndef NO_RSA
    case WC_EVP_PKEY_RSA:
#endif
#ifdef HAVE_ECC
    case WC_EVP_PKEY_EC:
#endif
        *pnid = WC_NID_sha256;
        return WOLFSSL_SUCCESS;
    default:
        return WOLFSSL_FAILURE;
    }
}

#if defined(OPENSSL_ALL) || defined(WOLFSSL_WPAS_SMALL)
WOLFSSL_EVP_PKEY* wolfSSL_EVP_PKCS82PKEY(const WOLFSSL_PKCS8_PRIV_KEY_INFO* p8)
{
    if (p8 == NULL || p8->pkey.ptr == NULL) {
        return NULL;
    }

    return wolfSSL_d2i_PrivateKey_EVP(NULL, (unsigned char**)&p8->pkey.ptr,
        p8->pkey_sz);
}

/* in wolf PKCS8_PRIV_KEY_INFO and WOLFSSL_EVP_PKEY are same type */
/* this function just casts and returns pointer */
WOLFSSL_PKCS8_PRIV_KEY_INFO* wolfSSL_EVP_PKEY2PKCS8(const WOLFSSL_EVP_PKEY* pkey)
{
    if (pkey == NULL || pkey->pkey.ptr == NULL) {
        return NULL;
    }

    return wolfSSL_d2i_PrivateKey_EVP(NULL, (unsigned char**)&pkey->pkey.ptr,
        pkey->pkey_sz);
}
#endif

/* increments ref count of WOLFSSL_EVP_PKEY. Return 1 on success, 0 on error */
int wolfSSL_EVP_PKEY_up_ref(WOLFSSL_EVP_PKEY* pkey)
{
    if (pkey) {
        int ret;
        wolfSSL_RefInc(&pkey->ref, &ret);
    #ifdef WOLFSSL_REFCNT_ERROR_RETURN
        if (ret != 0) {
            WOLFSSL_MSG("Failed to lock pkey mutex");
        }
    #else
        (void)ret;
    #endif

        return WOLFSSL_SUCCESS;
    }

    return WOLFSSL_FAILURE;
}

#if !defined(NO_RSA) && defined(WOLFSSL_KEY_TO_DER)
int wolfSSL_EVP_PKEY_assign_RSA(WOLFSSL_EVP_PKEY* pkey, WOLFSSL_RSA* key)
{
    if (pkey == NULL || key == NULL)
        return WOLFSSL_FAILURE;

    clearEVPPkeyKeys(pkey);
    pkey->type = WC_EVP_PKEY_RSA;
    pkey->rsa = key;
    pkey->ownRsa = 1;

    /* try and populate pkey_sz and pkey.ptr */
    if (key->internal) {
        RsaKey* rsa = (RsaKey*)key->internal;
        int ret = wc_RsaKeyToDer(rsa, NULL, 0);
        if (ret > 0) {
            word32 derSz = (word32)ret;
            byte* derBuf = (byte*)XMALLOC((size_t)derSz, NULL,
                DYNAMIC_TYPE_TMP_BUFFER);
            if (derBuf != NULL) {
                ret = wc_RsaKeyToDer(rsa, derBuf, derSz);
                if (ret >= 0) {
                    pkey->pkey_sz = ret;
                    pkey->pkey.ptr = (char*)derBuf;
                    pkey->isPriv = 1;
                    pkey->isRaw = 0;
                }
                else { /* failure - okay to ignore */
                    XFREE(derBuf, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                    derBuf = NULL;
                }
            }
        }
    }

    return WOLFSSL_SUCCESS;
}
#endif /* !NO_RSA && WOLFSSL_KEY_TO_DER */

#ifndef NO_DSA
int wolfSSL_EVP_PKEY_assign_DSA(WOLFSSL_EVP_PKEY* pkey, WOLFSSL_DSA* key)
{
    if (pkey == NULL || key == NULL)
        return WOLFSSL_FAILURE;

    clearEVPPkeyKeys(pkey);
    pkey->type = WC_EVP_PKEY_DSA;
    pkey->dsa = key;
    pkey->ownDsa = 1;

    return WOLFSSL_SUCCESS;
}
#endif /* !NO_DSA */

#ifndef NO_DH
int wolfSSL_EVP_PKEY_assign_DH(WOLFSSL_EVP_PKEY* pkey, WOLFSSL_DH* key)
{
    if (pkey == NULL || key == NULL)
        return WOLFSSL_FAILURE;

    clearEVPPkeyKeys(pkey);
    pkey->type = WC_EVP_PKEY_DH;
    pkey->dh = key;
    pkey->ownDh = 1;

    return WOLFSSL_SUCCESS;
}
#endif /* !NO_DH */
#endif /* OPENSSL_EXTRA */

#if defined(OPENSSL_EXTRA) || defined(HAVE_CURL)
/* EVP Digest functions used with cURL build too */

static enum wc_HashType EvpMd2MacType(const WOLFSSL_EVP_MD *md)
{
    if (md != NULL) {
        const struct s_ent *ent;
        for (ent = md_tbl; ent->name != NULL; ent++) {
            if (XSTRCMP((const char *)md, ent->name) == 0) {
                return ent->macType;
            }
        }
    }
    return WC_HASH_TYPE_NONE;
}

int wolfSSL_EVP_DigestInit_ex(WOLFSSL_EVP_MD_CTX* ctx,
                                     const WOLFSSL_EVP_MD* type,
                                     WOLFSSL_ENGINE *impl)
{
    (void) impl;
    WOLFSSL_ENTER("wolfSSL_EVP_DigestInit_ex");
    return wolfSSL_EVP_DigestInit(ctx, type);
}

/* this function makes the assumption that out buffer is big enough for digest*/
int wolfSSL_EVP_Digest(const unsigned char* in, int inSz, unsigned char* out,
                              unsigned int* outSz, const WOLFSSL_EVP_MD* evp,
                              WOLFSSL_ENGINE* eng)
{
    int err;
    int hashType = WC_HASH_TYPE_NONE;
    int hashSz;

    WOLFSSL_ENTER("wolfSSL_EVP_Digest");
    if (in == NULL || out == NULL || evp == NULL) {
        WOLFSSL_MSG("Null argument passed in");
        return WOLFSSL_FAILURE;
    }

    if (inSz < 0)
        return WOLFSSL_FAILURE;

    err = wolfSSL_EVP_get_hashinfo(evp, &hashType, &hashSz);
    if (err != WOLFSSL_SUCCESS)
        return err;

    if (wc_Hash((enum wc_HashType)hashType, in, (word32)inSz, out,
            (word32)hashSz) != 0) {
        return WOLFSSL_FAILURE;
    }

    if (outSz != NULL)
        *outSz = (unsigned int)hashSz;

    (void)eng;
    return WOLFSSL_SUCCESS;
}

static const struct alias {
            const char *name;
            const char *alias;
} digest_alias_tbl[] =
{
    {WC_SN_md4, "md4"},
    {WC_SN_md5, "md5"},
    {WC_SN_sha1, "sha1"},
    {WC_SN_sha1, "SHA"},
    {WC_SN_sha224, "sha224"},
    {WC_SN_sha256, "sha256"},
    {WC_SN_sha384, "sha384"},
    {WC_SN_sha512, "sha512"},
    {WC_SN_sha512_224, "sha512_224"},
    {WC_SN_sha3_224, "sha3_224"},
    {WC_SN_sha3_256, "sha3_256"},
    {WC_SN_sha3_384, "sha3_384"},
    {WC_SN_sha3_512, "sha3_512"},
    {WC_SN_sm3, "sm3"},
    {WC_SN_blake2b512, "blake2b512"},
    {WC_SN_blake2s256, "blake2s256"},
    {WC_SN_shake128, "shake128"},
    {WC_SN_shake256, "shake256"},
    { NULL, NULL}
};

const WOLFSSL_EVP_MD *wolfSSL_EVP_get_digestbyname(const char *name)
{
    const struct alias  *al;
    const struct s_ent *ent;

    for (al = digest_alias_tbl; al->name != NULL; al++) {
        if(XSTRCMP(name, al->alias) == 0) {
            name = al->name;
            break;
        }
    }

    for (ent = md_tbl; ent->name != NULL; ent++) {
        if(XSTRCMP(name, ent->name) == 0) {
            return (WOLFSSL_EVP_MD *)ent->name;
        }
    }
    return NULL;
}

/* Returns the NID of the WOLFSSL_EVP_MD passed in.
 *
 * type - pointer to WOLFSSL_EVP_MD for which to return NID value
 *
 * Returns NID on success, or WC_NID_undef if none exists.
 */
int wolfSSL_EVP_MD_type(const WOLFSSL_EVP_MD* type)
{
    const struct s_ent *ent ;
    WOLFSSL_ENTER("EVP_MD_type");

    if (type == NULL) {
        WOLFSSL_MSG("MD type arg is NULL");
        return WC_NID_undef;
    }

    for (ent = md_tbl; ent->name != NULL; ent++) {
        if (XSTRCMP((const char *)type, ent->name) == 0) {
            return ent->nid;
        }
    }
    return WC_NID_undef;
}

/* Return the "null" message digest.
 *
 * A WOLFSSL_EVP_MD is a digest name, and this one matches no real digest, so
 * it is only useful for identity comparison, which is what callers use it
 * for.  The digest routines reject it rather than hashing with it.
 *
 * @return  The null message digest.
 */
const WOLFSSL_EVP_MD* wolfSSL_EVP_md_null(void)
{
    static const WOLFSSL_EVP_MD wolfssl_evp_md_null[] = "NULL";

    WOLFSSL_ENTER("EVP_md_null");
    return wolfssl_evp_md_null;
}

#ifndef NO_MD4

    /* return a pointer to MD4 EVP type */
    const WOLFSSL_EVP_MD* wolfSSL_EVP_md4(void)
    {
        WOLFSSL_ENTER("EVP_md4");
        return wolfSSL_EVP_get_digestbyname(WC_SN_md4);
    }

#endif /* !NO_MD4 */


#ifndef NO_MD5

    const WOLFSSL_EVP_MD* wolfSSL_EVP_md5(void)
    {
        WOLFSSL_ENTER("EVP_md5");
        return wolfSSL_EVP_get_digestbyname(WC_SN_md5);
    }

#endif /* !NO_MD5 */

#ifdef HAVE_BLAKE2B
    /* return EVP_MD
     * @param none
     * @return "blake2b512"
     */
    const WOLFSSL_EVP_MD* wolfSSL_EVP_blake2b512(void)
    {
        WOLFSSL_ENTER("wolfSSL_EVP_blake2b512");
        return wolfSSL_EVP_get_digestbyname(WC_SN_blake2b512);
    }

#endif

#ifdef HAVE_BLAKE2S
    /* return EVP_MD
     * @param none
     * @return "blake2s256"
     */
    const WOLFSSL_EVP_MD* wolfSSL_EVP_blake2s256(void)
    {
        WOLFSSL_ENTER("EVP_blake2s256");
        return wolfSSL_EVP_get_digestbyname("BLAKE2s256");
    }

#endif


#ifndef NO_WOLFSSL_STUB
    void wolfSSL_EVP_set_pw_prompt(const char *prompt)
    {
        (void)prompt;
        WOLFSSL_STUB("EVP_set_pw_prompt");
    }
#endif

#ifndef NO_WOLFSSL_STUB
    const WOLFSSL_EVP_MD* wolfSSL_EVP_mdc2(void)
    {
        WOLFSSL_STUB("EVP_mdc2");
        return NULL;
    }
#endif

#ifndef NO_SHA
    const WOLFSSL_EVP_MD* wolfSSL_EVP_sha1(void)
    {
        WOLFSSL_ENTER("EVP_sha1");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sha1);
    }
#endif /* NO_SHA */

#ifdef WOLFSSL_SHA224

    const WOLFSSL_EVP_MD* wolfSSL_EVP_sha224(void)
    {
        WOLFSSL_ENTER("EVP_sha224");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sha224);
    }

#endif /* WOLFSSL_SHA224 */


    const WOLFSSL_EVP_MD* wolfSSL_EVP_sha256(void)
    {
        WOLFSSL_ENTER("EVP_sha256");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sha256);
    }

#ifdef WOLFSSL_SHA384

    const WOLFSSL_EVP_MD* wolfSSL_EVP_sha384(void)
    {
        WOLFSSL_ENTER("EVP_sha384");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sha384);
    }

#endif /* WOLFSSL_SHA384 */

#ifdef WOLFSSL_SHA512

    const WOLFSSL_EVP_MD* wolfSSL_EVP_sha512(void)
    {
        WOLFSSL_ENTER("EVP_sha512");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sha512);
    }

#ifndef WOLFSSL_NOSHA512_224

    const WOLFSSL_EVP_MD* wolfSSL_EVP_sha512_224(void)
    {
        WOLFSSL_ENTER("EVP_sha512_224");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sha512_224);
    }

#endif /* !WOLFSSL_NOSHA512_224 */

#ifndef WOLFSSL_NOSHA512_256
    const WOLFSSL_EVP_MD* wolfSSL_EVP_sha512_256(void)
    {
        WOLFSSL_ENTER("EVP_sha512_256");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sha512_256);
    }

#endif /* !WOLFSSL_NOSHA512_224 */

#endif /* WOLFSSL_SHA512 */

#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_224
    const WOLFSSL_EVP_MD* wolfSSL_EVP_sha3_224(void)
    {
        WOLFSSL_ENTER("EVP_sha3_224");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sha3_224);
    }
#endif /* WOLFSSL_NOSHA3_224 */


#ifndef WOLFSSL_NOSHA3_256
    const WOLFSSL_EVP_MD* wolfSSL_EVP_sha3_256(void)
    {
        WOLFSSL_ENTER("EVP_sha3_256");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sha3_256);
    }
#endif /* WOLFSSL_NOSHA3_256 */

#ifndef WOLFSSL_NOSHA3_384
    const WOLFSSL_EVP_MD* wolfSSL_EVP_sha3_384(void)
    {
        WOLFSSL_ENTER("EVP_sha3_384");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sha3_384);
    }
#endif /* WOLFSSL_NOSHA3_384 */

#ifndef WOLFSSL_NOSHA3_512
    const WOLFSSL_EVP_MD* wolfSSL_EVP_sha3_512(void)
    {
        WOLFSSL_ENTER("EVP_sha3_512");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sha3_512);
    }
#endif /* WOLFSSL_NOSHA3_512 */

#ifdef WOLFSSL_SHAKE128
    const WOLFSSL_EVP_MD* wolfSSL_EVP_shake128(void)
    {
        WOLFSSL_ENTER("EVP_shake128");
        return wolfSSL_EVP_get_digestbyname("SHAKE128");
    }
#endif /* WOLFSSL_SHAKE128 */

#ifdef WOLFSSL_SHAKE256
    const WOLFSSL_EVP_MD* wolfSSL_EVP_shake256(void)
    {
        WOLFSSL_ENTER("EVP_shake256");
        return wolfSSL_EVP_get_digestbyname("SHAKE256");
    }
#endif /* WOLFSSL_SHAKE256 */

#endif /* WOLFSSL_SHA3 */

#ifdef WOLFSSL_SM3
    const WOLFSSL_EVP_MD* wolfSSL_EVP_sm3(void)
    {
        WOLFSSL_ENTER("EVP_sm3");
        return wolfSSL_EVP_get_digestbyname(WC_SN_sm3);
    }
#endif /* WOLFSSL_SM3 */


    WOLFSSL_EVP_MD_CTX *wolfSSL_EVP_MD_CTX_new(void)
    {
        WOLFSSL_EVP_MD_CTX* ctx;
        WOLFSSL_ENTER("EVP_MD_CTX_new");
        ctx = (WOLFSSL_EVP_MD_CTX*)XMALLOC(sizeof(*ctx), NULL,
                                                       DYNAMIC_TYPE_OPENSSL);
        if (ctx){
            wolfSSL_EVP_MD_CTX_init(ctx);
        }
        return ctx;
    }

    void wolfSSL_EVP_MD_CTX_free(WOLFSSL_EVP_MD_CTX *ctx)
    {
        if (ctx) {
            WOLFSSL_ENTER("EVP_MD_CTX_free");
            wolfSSL_EVP_MD_CTX_cleanup(ctx);
            XFREE(ctx, NULL, DYNAMIC_TYPE_OPENSSL);
        }
    }

    /* returns the NID of message digest used by the ctx */
    int wolfSSL_EVP_MD_CTX_type(const WOLFSSL_EVP_MD_CTX *ctx)
    {
        WOLFSSL_ENTER("EVP_MD_CTX_type");

        if (ctx) {
            const struct s_ent *ent;

            if (ctx->isHMAC) {
                return WC_NID_hmac;
            }

            for(ent = md_tbl; ent->name != NULL; ent++) {
                if (ctx->macType == ent->macType) {
                    return ent->nid;
                }
            }
            /* Return whatever we got */
            return ctx->macType;
        }
        return 0;
    }


    /* returns digest size */
    int wolfSSL_EVP_MD_CTX_size(const WOLFSSL_EVP_MD_CTX *ctx) {
        return(wolfSSL_EVP_MD_size(wolfSSL_EVP_MD_CTX_md(ctx)));
    }
    /* returns block size */
    int wolfSSL_EVP_MD_CTX_block_size(const WOLFSSL_EVP_MD_CTX *ctx) {
        return(wolfSSL_EVP_MD_block_size(wolfSSL_EVP_MD_CTX_md(ctx)));
    }

    void wolfSSL_EVP_MD_CTX_init(WOLFSSL_EVP_MD_CTX* ctx)
    {
        WOLFSSL_ENTER("EVP_CIPHER_MD_CTX_init");
        XMEMSET(ctx, 0, sizeof(WOLFSSL_EVP_MD_CTX));
    }

    const WOLFSSL_EVP_MD *wolfSSL_EVP_MD_CTX_md(const WOLFSSL_EVP_MD_CTX *ctx)
    {
        const struct s_ent *ent;
        if (ctx == NULL)
            return NULL;
        WOLFSSL_ENTER("EVP_MD_CTX_md");
        if (ctx->isHMAC) {
            return "HMAC";
        }
        for(ent = md_tbl; ent->name != NULL; ent++) {
            if(ctx->macType == ent->macType) {
                return (const WOLFSSL_EVP_MD *)ent->name;
            }
        }
        return (WOLFSSL_EVP_MD *)NULL;
    }

    /* return alias name if has
     * @param n message digest type name
     * @return alias name, otherwise NULL
     */
    static const char* getMdAliasName(const char* n)
    {

        const char* aliasnm = NULL;
        const struct alias  *al;

        for (al = digest_alias_tbl; al->name != NULL; al++)
            if(XSTRCMP(n, al->name) == 0) {
                aliasnm = al->alias;
                break;
            }

        return aliasnm;
    }


    struct do_all_md {
        void *arg;
        void (*fn) (const WOLFSSL_EVP_MD *m,
                    const char* from, const char* to, void *arg);
    };

    /* do all md algorithm
     * @param nm a pointer to WOLFSSL_OBJ_NAME
     * @param arg arguments to pass to the callback
     * @return none
     */
    static void md_do_all_func(const WOLFSSL_OBJ_NAME* nm, void* arg)
    {
        struct do_all_md *md = (struct do_all_md*)arg;

        /* sanity check */
        if (md == NULL || nm == NULL || md->fn == NULL ||
            nm->type != WOLFSSL_OBJ_NAME_TYPE_MD_METH)
            return;

        if (nm->alias)
            md->fn(NULL, nm->name, nm->data, md->arg);
        else
            md->fn((const WOLFSSL_EVP_MD *)nm->data, nm->name, NULL, md->arg);
    }

    /* call md_do_all function to do all md algorithm via a callback function
     * @param fn a callback function to be called with all 'md'
     * @param args arguments to pass to the callback
     * @return none
     */
    void wolfSSL_EVP_MD_do_all(void (*fn) (const WOLFSSL_EVP_MD *m,
                 const char* from, const char* to, void* xx), void* args)
    {
        struct do_all_md md;

        md.fn = fn;
        md.arg = args;

        wolfSSL_OBJ_NAME_do_all(WOLFSSL_OBJ_NAME_TYPE_MD_METH,
                        md_do_all_func, &md);
    }

    /* call "fn" based on OBJ_NAME type
     * @param type OBJ_NAME type
     * @param fn a callback function
     * @param args arguments to pass to the callback
     * @return none
     */
    void wolfSSL_OBJ_NAME_do_all(int type,
                void (*fn)(const WOLFSSL_OBJ_NAME*, void* arg), void* arg)
    {
        WOLFSSL_OBJ_NAME objnm;

        /* sanity check */
        if (!fn)
            return;

        switch(type) {
            case WOLFSSL_OBJ_NAME_TYPE_MD_METH:
                {
                    const struct s_ent *ent;
                    /* loop all md */
                    for (ent = md_tbl; ent->name != NULL; ent++){
                        XMEMSET(&objnm, 0, sizeof(objnm));

                        /* populate objnm with info about the md */
                        objnm.type = WOLFSSL_OBJ_NAME_TYPE_MD_METH;
                        objnm.name = ent->name;
                        objnm.data = (const char*)
                                wolfSSL_EVP_get_digestbyname(ent->name);
                        fn(&objnm, arg);

                        /* check if the md has alias and also call fn with it */
                        objnm.name = getMdAliasName(ent->name);
                        if (objnm.name != NULL) {
                            objnm.alias |= WOLFSSL_OBJ_NAME_ALIAS;
                            objnm.data = ent->name;
                            fn(&objnm, arg);
                        }
                    }
                }
                break;
            case WOLFSSL_OBJ_NAME_TYPE_CIPHER_METH:
            case WOLFSSL_OBJ_NAME_TYPE_PKEY_METH:
            case WOLFSSL_OBJ_NAME_TYPE_COMP_METH:
            case WOLFSSL_OBJ_NAME_TYPE_NUM:
                WOLFSSL_MSG("not implemented");
                FALL_THROUGH;
            case WOLFSSL_OBJ_NAME_TYPE_UNDEF:
            default:
                break;
        }
    }

    int wolfSSL_EVP_MD_CTX_cleanup(WOLFSSL_EVP_MD_CTX* ctx)
    {
        int ret = WOLFSSL_SUCCESS;
        WOLFSSL_ENTER("wolfSSL_EVP_MD_CTX_cleanup");
    #ifdef OPENSSL_EXTRA
        if (ctx->pctx != NULL)
            wolfSSL_EVP_PKEY_CTX_free(ctx->pctx);
    #endif

        if (ctx->isHMAC) {
            wc_HmacFree(&ctx->hash.hmac);
        }
        else {
            switch (ctx->macType) {
                case WC_HASH_TYPE_MD5:
            #ifndef NO_MD5
                    wc_Md5Free((wc_Md5*)&ctx->hash.digest);
            #endif /* !NO_MD5 */
                    break;
                case WC_HASH_TYPE_SHA:
            #ifndef NO_SHA
                    wc_ShaFree((wc_Sha*)&ctx->hash.digest);
            #endif /* !NO_SHA */
                    break;
                case WC_HASH_TYPE_SHA224:
            #ifdef WOLFSSL_SHA224
                    wc_Sha224Free((wc_Sha224*)&ctx->hash.digest);
            #endif /* WOLFSSL_SHA224 */
                    break;
                case WC_HASH_TYPE_SHA256:
            #ifndef NO_SHA256
                    wc_Sha256Free((wc_Sha256*)&ctx->hash.digest);
            #endif /* !NO_SHA256 */
                    break;
                case WC_HASH_TYPE_SHA384:
            #ifdef WOLFSSL_SHA384
                    wc_Sha384Free((wc_Sha384*)&ctx->hash.digest);
            #endif /* WOLFSSL_SHA384 */
                    break;
                case WC_HASH_TYPE_SHA512:
            #ifdef WOLFSSL_SHA512
                    wc_Sha512Free((wc_Sha512*)&ctx->hash.digest);
            #endif /* WOLFSSL_SHA512 */
                    break;
                case WC_HASH_TYPE_SHA512_224:
            #if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
                !defined(HAVE_SELFTEST) && defined(WOLFSSL_SHA512) && \
                !defined(WOLFSSL_NOSHA512_224)
                    wc_Sha512_224Free((wc_Sha512*)&ctx->hash.digest);
            #endif
                    break;
                case WC_HASH_TYPE_SHA512_256:
            #if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
                !defined(HAVE_SELFTEST) && defined(WOLFSSL_SHA512) && \
                !defined(WOLFSSL_NOSHA512_256)
                    wc_Sha512_256Free((wc_Sha512*)&ctx->hash.digest);
            #endif
                    break;
                case WC_HASH_TYPE_SHA3_224:
            #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_224)
                    wc_Sha3_224_Free((wc_Sha3*)&ctx->hash.digest);
            #endif
                    break;
                case WC_HASH_TYPE_SHA3_256:
            #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
                    wc_Sha3_256_Free((wc_Sha3*)&ctx->hash.digest);
            #endif
                    break;
                case WC_HASH_TYPE_SHA3_384:
            #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_384)
                    wc_Sha3_384_Free((wc_Sha3*)&ctx->hash.digest);
            #endif
                    break;
                case WC_HASH_TYPE_SHA3_512:
            #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_512)
                    wc_Sha3_512_Free((wc_Sha3*)&ctx->hash.digest);
            #endif
                    break;
                case WC_HASH_TYPE_SM3:
            #ifdef WOLFSSL_SM3
                    wc_Sm3Free(&ctx->hash.digest.sm3);
            #endif
                    break;
                case WC_HASH_TYPE_NONE:
                    /* Not an error since an unused struct could be free'd or
                     * reset. */
                    break;
                case WC_HASH_TYPE_SHAKE128:
            #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE128)
                    wc_Shake128_Free(&ctx->hash.digest.shake);
            #endif
                    break;
                case WC_HASH_TYPE_SHAKE256:
            #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE256)
                    wc_Shake256_Free(&ctx->hash.digest.shake);
            #endif
                    break;
                case WC_HASH_TYPE_MD2:
                case WC_HASH_TYPE_MD4:
                case WC_HASH_TYPE_MD5_SHA:
                case WC_HASH_TYPE_BLAKE2B:
                case WC_HASH_TYPE_BLAKE2S:
                default:
                    ret = WOLFSSL_FAILURE;
                    break;
            }
        }
        ForceZero(ctx, sizeof(*ctx));
        ctx->macType = WC_HASH_TYPE_NONE;
        return ret;
    }

    /* WOLFSSL_SUCCESS on ok */
    int wolfSSL_EVP_DigestInit(WOLFSSL_EVP_MD_CTX* ctx,
                               const WOLFSSL_EVP_MD* md)
    {
        int ret = WOLFSSL_SUCCESS;
    #ifdef WOLFSSL_ASYNC_CRYPT
        wc_static_assert(WC_ASYNC_DEV_SIZE >= sizeof(WC_ASYNC_DEV));
    #endif

        WOLFSSL_ENTER("EVP_DigestInit");

        if (ctx == NULL) {
            return WOLFSSL_FAILURE;
        }

        wolfSSL_EVP_MD_CTX_init(ctx);

        /* Set to 0 if no match */
        ctx->macType = EvpMd2MacType(md);
        if (md == NULL) {
             XMEMSET(&ctx->hash.digest, 0, sizeof(WOLFSSL_Hasher));
        } else
    #ifndef NO_SHA
        if ((XSTRCMP(md, "SHA") == 0) || (XSTRCMP(md, WC_SN_sha1) == 0)) {
             ret = wolfSSL_SHA_Init(&(ctx->hash.digest.sha));
        } else
    #endif
    #ifndef NO_SHA256
        if (XSTRCMP(md, WC_SN_sha256) == 0) {
             ret = wolfSSL_SHA256_Init(&(ctx->hash.digest.sha256));
        } else
    #endif
    #ifdef WOLFSSL_SHA224
        if (XSTRCMP(md, WC_SN_sha224) == 0) {
             ret = wolfSSL_SHA224_Init(&(ctx->hash.digest.sha224));
        } else
    #endif
    #ifdef WOLFSSL_SHA384
        if (XSTRCMP(md, WC_SN_sha384) == 0) {
             ret = wolfSSL_SHA384_Init(&(ctx->hash.digest.sha384));
        } else
    #endif
    #if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
        !defined(HAVE_SELFTEST) && \
        defined(WOLFSSL_SHA512) && !defined(WOLFSSL_NOSHA512_224)
        if (XSTRCMP(md, WC_SN_sha512_224) == 0) {
             ret = wolfSSL_SHA512_224_Init(&(ctx->hash.digest.sha512));
        } else
    #endif
    #if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
        !defined(HAVE_SELFTEST) && \
        defined(WOLFSSL_SHA512) && !defined(WOLFSSL_NOSHA512_256)
        if (XSTRCMP(md, WC_SN_sha512_256) == 0) {
             ret = wolfSSL_SHA512_256_Init(&(ctx->hash.digest.sha512));
        } else
    #endif
    #ifdef WOLFSSL_SHA512
        if (XSTRCMP(md, WC_SN_sha512) == 0) {
             ret = wolfSSL_SHA512_Init(&(ctx->hash.digest.sha512));
        } else
    #endif
    #ifndef NO_MD4
        if (XSTRCMP(md, WC_SN_md4) == 0) {
            wolfSSL_MD4_Init(&(ctx->hash.digest.md4));
        } else
    #endif
    #ifndef NO_MD5
        if (XSTRCMP(md, WC_SN_md5) == 0) {
            ret = wolfSSL_MD5_Init(&(ctx->hash.digest.md5));
        } else
    #endif
#ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        if (XSTRCMP(md, WC_SN_sha3_224) == 0) {
             ret = wolfSSL_SHA3_224_Init(&(ctx->hash.digest.sha3_224));
        } else
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        if (XSTRCMP(md, WC_SN_sha3_256) == 0) {
             ret = wolfSSL_SHA3_256_Init(&(ctx->hash.digest.sha3_256));
        } else
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        if (XSTRCMP(md, WC_SN_sha3_384) == 0) {
             ret = wolfSSL_SHA3_384_Init(&(ctx->hash.digest.sha3_384));
        } else
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        if (XSTRCMP(md, WC_SN_sha3_512) == 0) {
             ret = wolfSSL_SHA3_512_Init(&(ctx->hash.digest.sha3_512));
        } else
    #endif
    #ifdef WOLFSSL_SHAKE128
        if (XSTRCMP(md, WC_SN_shake128) == 0) {
            if (wc_InitShake128(&(ctx->hash.digest.shake), NULL,
                INVALID_DEVID) != 0) {
                ret = WOLFSSL_FAILURE;
            }
        } else
    #endif
    #ifdef WOLFSSL_SHAKE256
        if (XSTRCMP(md, WC_SN_shake256) == 0) {
            if (wc_InitShake256(&(ctx->hash.digest.shake), NULL,
                INVALID_DEVID) != 0) {
                ret = WOLFSSL_FAILURE;
            }
        } else
    #endif
#endif
    #ifdef WOLFSSL_SM3
        if (XSTRCMP(md, WC_SN_sm3) == 0) {
             ret = wc_InitSm3(&ctx->hash.digest.sm3, NULL, INVALID_DEVID);
             if (ret == 0) {
                ret = WOLFSSL_SUCCESS;
             }
             else {
                ret = WOLFSSL_FAILURE;
             }
        } else
    #endif
    #ifdef HAVE_BLAKE2B
        if (XSTRCMP(md, WC_SN_blake2b512) == 0) {
            if (wc_InitBlake2b(&ctx->hash.digest.blake2b,
                    WC_BLAKE2B_DIGEST_SIZE) != 0) {
                ret = WOLFSSL_FAILURE;
            }
        } else
    #endif
    #ifdef HAVE_BLAKE2S
        if (XSTRCMP(md, WC_SN_blake2s256) == 0) {
            if (wc_InitBlake2s(&ctx->hash.digest.blake2s,
                    WC_BLAKE2S_DIGEST_SIZE) != 0) {
                ret = WOLFSSL_FAILURE;
            }
        } else
    #endif
        {
             ctx->macType = WC_HASH_TYPE_NONE;
             return WOLFSSL_FAILURE;
        }

        return ret;
    }

    /* Update the digest with at most a word32 of data.
     * WOLFSSL_SUCCESS on ok, WOLFSSL_FAILURE on failure */
    static int wolfssl_evp_digest_update_chunk(WOLFSSL_EVP_MD_CTX* ctx,
                                const void* data, word32 sz)
    {
        int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
        enum wc_HashType macType;

        macType = EvpMd2MacType(wolfSSL_EVP_MD_CTX_md(ctx));
        switch (macType) {
            case WC_HASH_TYPE_MD4:
        #ifndef NO_MD4
                wolfSSL_MD4_Update((WOLFSSL_MD4_CTX*)&ctx->hash, data,
                                  (unsigned long)sz);
                ret = WOLFSSL_SUCCESS;
        #endif
                break;
            case WC_HASH_TYPE_MD5:
        #ifndef NO_MD5
                ret = wolfSSL_MD5_Update((WOLFSSL_MD5_CTX*)&ctx->hash, data,
                                  (unsigned long)sz);
        #endif
                break;
            case WC_HASH_TYPE_SHA:
        #ifndef NO_SHA
                ret = wolfSSL_SHA_Update((WOLFSSL_SHA_CTX*)&ctx->hash, data,
                                  (unsigned long)sz);
        #endif
                break;
            case WC_HASH_TYPE_SHA224:
        #ifdef WOLFSSL_SHA224
                ret = wolfSSL_SHA224_Update((WOLFSSL_SHA224_CTX*)&ctx->hash, data,
                                     (unsigned long)sz);
        #endif
                break;
            case WC_HASH_TYPE_SHA256:
        #ifndef NO_SHA256
                ret = wolfSSL_SHA256_Update((WOLFSSL_SHA256_CTX*)&ctx->hash, data,
                                     (unsigned long)sz);
        #endif /* !NO_SHA256 */
                break;
            case WC_HASH_TYPE_SHA384:
        #ifdef WOLFSSL_SHA384
                ret = wolfSSL_SHA384_Update((WOLFSSL_SHA384_CTX*)&ctx->hash, data,
                                     (unsigned long)sz);
        #endif
                break;
            case WC_HASH_TYPE_SHA512:
        #ifdef WOLFSSL_SHA512
                ret = wolfSSL_SHA512_Update((WOLFSSL_SHA512_CTX*)&ctx->hash, data,
                                     (unsigned long)sz);
        #endif /* WOLFSSL_SHA512 */
                break;

            case WC_HASH_TYPE_SHA512_224:
        #if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
            !defined(HAVE_SELFTEST) && defined(WOLFSSL_SHA512) && \
            !defined(WOLFSSL_NOSHA512_224)
                ret = wolfSSL_SHA512_224_Update((WOLFSSL_SHA512_CTX*)&ctx->hash, data,
                                     (unsigned long)sz);
        #else
                ret = NOT_COMPILED_IN;
        #endif
                break;

            case WC_HASH_TYPE_SHA512_256:
        #if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
            !defined(HAVE_SELFTEST) && defined(WOLFSSL_SHA512) && \
            !defined(WOLFSSL_NOSHA512_256)
                ret = wolfSSL_SHA512_256_Update((WOLFSSL_SHA512_CTX*)&ctx->hash, data,
                                     (unsigned long)sz);
        #else
                ret = NOT_COMPILED_IN;
        #endif /* WOLFSSL_SHA512 */
                break;

            case WC_HASH_TYPE_SHA3_224:
        #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_224)
                ret = wolfSSL_SHA3_224_Update((WOLFSSL_SHA3_224_CTX*)&ctx->hash, data,
                                     (unsigned long)sz);
        #endif
                break;
            case WC_HASH_TYPE_SHA3_256:
        #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
                ret = wolfSSL_SHA3_256_Update((WOLFSSL_SHA3_256_CTX*)&ctx->hash, data,
                                     (unsigned long)sz);
        #endif
                break;
            case WC_HASH_TYPE_SHA3_384:
        #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_384)
                ret = wolfSSL_SHA3_384_Update((WOLFSSL_SHA3_384_CTX*)&ctx->hash, data,
                                     (unsigned long)sz);
        #endif
                break;
            case WC_HASH_TYPE_SHA3_512:
        #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_512)
                ret = wolfSSL_SHA3_512_Update((WOLFSSL_SHA3_512_CTX*)&ctx->hash, data,
                                     (unsigned long)sz);
        #endif
                break;
            case WC_HASH_TYPE_SM3:
        #ifdef WOLFSSL_SM3
                ret = wc_Sm3Update(&ctx->hash.digest.sm3, data, (word32)sz);
                if (ret == 0) {
                    ret = WOLFSSL_SUCCESS;
                }
                else {
                    ret = WOLFSSL_FAILURE;
                }
        #else
                ret = NOT_COMPILED_IN;
        #endif
                break;
            case WC_HASH_TYPE_SHAKE128:
        #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE128)
                if (wc_Shake128_Update(&ctx->hash.digest.shake,
                        (const byte*)data, (word32)sz) == 0) {

                    ret = WOLFSSL_SUCCESS;
                }
        #else
                ret = NOT_COMPILED_IN;
        #endif
                break;
            case WC_HASH_TYPE_SHAKE256:
        #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE256)
                if (wc_Shake256_Update(&ctx->hash.digest.shake,
                        (const byte*)data, (word32)sz) == 0) {
                    ret = WOLFSSL_SUCCESS;
                }
        #else
                ret = NOT_COMPILED_IN;
        #endif
                break;
        #ifdef HAVE_BLAKE2B
            case WC_HASH_TYPE_BLAKE2B:
                if (wc_Blake2bUpdate(&ctx->hash.digest.blake2b,
                        (const byte*)data, (word32)sz) == 0) {
                    ret = WOLFSSL_SUCCESS;
                }
                break;
        #endif
        #ifdef HAVE_BLAKE2S
            case WC_HASH_TYPE_BLAKE2S:
                if (wc_Blake2sUpdate(&ctx->hash.digest.blake2s,
                        (const byte*)data, (word32)sz) == 0) {
                    ret = WOLFSSL_SUCCESS;
                }
                break;
        #endif
            case WC_HASH_TYPE_NONE:
            case WC_HASH_TYPE_MD2:
            case WC_HASH_TYPE_MD5_SHA:
        #ifndef HAVE_BLAKE2B
            case WC_HASH_TYPE_BLAKE2B:
        #endif
        #ifndef HAVE_BLAKE2S
            case WC_HASH_TYPE_BLAKE2S:
        #endif
            default:
                return WOLFSSL_FAILURE;
        }

        return ret;
    }

    /* WOLFSSL_SUCCESS on ok, WOLFSSL_FAILURE on failure */
    int wolfSSL_EVP_DigestUpdate(WOLFSSL_EVP_MD_CTX* ctx, const void* data,
                                size_t sz)
    {
        int ret;

        WOLFSSL_ENTER("EVP_DigestUpdate");

        if (ctx == NULL)
            return WOLFSSL_FAILURE;
        /* A NULL buffer with nothing to hash is a valid no-op, as in
         * wc_ShaUpdate(); a NULL buffer with data to hash is not. */
        if (sz == 0)
            return WOLFSSL_SUCCESS;
        if (data == NULL)
            return WOLFSSL_FAILURE;

        /* The underlying update functions take a word32 length. Feed the data
         * in chunks so the whole of sz is hashed instead of sz mod 2^32.
         * Detect the narrowing by round-tripping rather than comparing against
         * a constant, so this holds for any width of size_t. */
        do {
            word32 chunk = (word32)sz;
            if ((size_t)chunk != sz)
                chunk = WC_MAX_UINT_OF(word32);

        #ifndef NO_HMAC
            if (ctx->isHMAC) {
                if (wc_HmacUpdate(&ctx->hash.hmac, (const byte*)data,
                        chunk) != 0) {
                    return WOLFSSL_FAILURE;
                }
            }
            else
        #endif
            {
                /* pass the sub-call's code through, e.g. NOT_COMPILED_IN */
                ret = wolfssl_evp_digest_update_chunk(ctx, data, chunk);
                if (ret != WOLFSSL_SUCCESS)
                    return ret;
            }

            data = (const byte*)data + chunk;
            sz -= chunk;
        } while (sz > 0);

        return WOLFSSL_SUCCESS;
    }

    /* WOLFSSL_SUCCESS on ok */
    static int wolfSSL_EVP_DigestFinal_Common(WOLFSSL_EVP_MD_CTX* ctx,
            unsigned char* md, unsigned int* s, enum wc_HashType macType)
    {
        int ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);

        switch (macType) {
            case WC_HASH_TYPE_MD4:
        #ifndef NO_MD4
                wolfSSL_MD4_Final(md, (WOLFSSL_MD4_CTX*)&ctx->hash);
                if (s) *s = WC_MD4_DIGEST_SIZE;
                ret = WOLFSSL_SUCCESS;
        #endif
                break;
            case WC_HASH_TYPE_MD5:
        #ifndef NO_MD5
                ret = wolfSSL_MD5_Final(md, (WOLFSSL_MD5_CTX*)&ctx->hash);
                if (s) *s = WC_MD5_DIGEST_SIZE;
        #endif
                break;
            case WC_HASH_TYPE_SHA:
        #ifndef NO_SHA
                ret = wolfSSL_SHA_Final(md, (WOLFSSL_SHA_CTX*)&ctx->hash);
                if (s) *s = WC_SHA_DIGEST_SIZE;
        #endif
                break;
            case WC_HASH_TYPE_SHA224:
        #ifdef WOLFSSL_SHA224
                ret = wolfSSL_SHA224_Final(md, (WOLFSSL_SHA224_CTX*)&ctx->hash);
                if (s) *s = WC_SHA224_DIGEST_SIZE;
        #endif
                break;
            case WC_HASH_TYPE_SHA256:
        #ifndef NO_SHA256
                ret = wolfSSL_SHA256_Final(md, (WOLFSSL_SHA256_CTX*)&ctx->hash);
                if (s) *s = WC_SHA256_DIGEST_SIZE;
        #endif /* !NO_SHA256 */
                break;
            case WC_HASH_TYPE_SHA384:
        #ifdef WOLFSSL_SHA384
                ret = wolfSSL_SHA384_Final(md, (WOLFSSL_SHA384_CTX*)&ctx->hash);
                if (s) *s = WC_SHA384_DIGEST_SIZE;
        #endif
                break;
            case WC_HASH_TYPE_SHA512:
        #ifdef WOLFSSL_SHA512
                ret = wolfSSL_SHA512_Final(md, (WOLFSSL_SHA512_CTX*)&ctx->hash);
                if (s) *s = WC_SHA512_DIGEST_SIZE;
        #endif /* WOLFSSL_SHA512 */
                break;
            case WC_HASH_TYPE_SHA512_224:
        #if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
            !defined(HAVE_SELFTEST) && defined(WOLFSSL_SHA512) && \
            !defined(WOLFSSL_NOSHA512_224)
                ret = wolfSSL_SHA512_224_Final(md, (WOLFSSL_SHA512_CTX*)&ctx->hash);
                if (s) *s = WC_SHA512_224_DIGEST_SIZE;
        #else
                ret = NOT_COMPILED_IN;
        #endif
                break;
            case WC_HASH_TYPE_SHA512_256:
        #if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
            !defined(HAVE_SELFTEST) && defined(WOLFSSL_SHA512) && \
            !defined(WOLFSSL_NOSHA512_256)
                ret = wolfSSL_SHA512_256_Final(md, (WOLFSSL_SHA512_CTX*)&ctx->hash);
                if (s) *s = WC_SHA512_256_DIGEST_SIZE;
        #else
                ret = NOT_COMPILED_IN;
        #endif
                break;
            case WC_HASH_TYPE_SHA3_224:
        #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_224)
                ret = wolfSSL_SHA3_224_Final(md, (WOLFSSL_SHA3_224_CTX*)&ctx->hash);
                if (s) *s = WC_SHA3_224_DIGEST_SIZE;
        #endif
                break;
            case WC_HASH_TYPE_SHA3_256:
        #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_256)
                ret = wolfSSL_SHA3_256_Final(md, (WOLFSSL_SHA3_256_CTX*)&ctx->hash);
                if (s) *s = WC_SHA3_256_DIGEST_SIZE;
        #endif
                break;
            case WC_HASH_TYPE_SHA3_384:
        #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_384)
                ret = wolfSSL_SHA3_384_Final(md, (WOLFSSL_SHA3_384_CTX*)&ctx->hash);
                if (s) *s = WC_SHA3_384_DIGEST_SIZE;
        #endif
                break;
            case WC_HASH_TYPE_SHA3_512:
        #if defined(WOLFSSL_SHA3) && !defined(WOLFSSL_NOSHA3_512)
                ret = wolfSSL_SHA3_512_Final(md, (WOLFSSL_SHA3_512_CTX*)&ctx->hash);
                if (s) *s = WC_SHA3_512_DIGEST_SIZE;
        #endif
                break;
            case WC_HASH_TYPE_SM3:
        #ifdef WOLFSSL_SM3
                ret = wc_Sm3Final(&ctx->hash.digest.sm3, md);
                if (ret == 0) {
                    ret = WOLFSSL_SUCCESS;
                }
                else {
                    ret = WOLFSSL_FAILURE;
                }
                if (s) *s = WC_SM3_DIGEST_SIZE;
        #else
                ret = NOT_COMPILED_IN;
        #endif
                break;
            case WC_HASH_TYPE_SHAKE128:
        #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE128)
                if (wc_Shake128_Final(&ctx->hash.digest.shake, md, *s) == 0) {
                    ret = WOLFSSL_SUCCESS;
                }
        #else
                ret = NOT_COMPILED_IN;
        #endif
                break;
            case WC_HASH_TYPE_SHAKE256:
        #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE256)
                if (wc_Shake256_Final(&ctx->hash.digest.shake, md, *s) == 0) {
                    ret = WOLFSSL_SUCCESS;
                }
        #else
                ret = NOT_COMPILED_IN;
        #endif
                break;
            case WC_HASH_TYPE_BLAKE2B:
        #ifdef HAVE_BLAKE2B
                if (wc_Blake2bFinal(&ctx->hash.digest.blake2b, md,
                        WC_BLAKE2B_DIGEST_SIZE) == 0) {
                    if (s) *s = WC_BLAKE2B_DIGEST_SIZE;
                    ret = WOLFSSL_SUCCESS;
                }
        #else
                ret = NOT_COMPILED_IN;
        #endif
                break;
            case WC_HASH_TYPE_BLAKE2S:
        #ifdef HAVE_BLAKE2S
                if (wc_Blake2sFinal(&ctx->hash.digest.blake2s, md,
                        WC_BLAKE2S_DIGEST_SIZE) == 0) {
                    if (s) *s = WC_BLAKE2S_DIGEST_SIZE;
                    ret = WOLFSSL_SUCCESS;
                }
        #else
                ret = NOT_COMPILED_IN;
        #endif
                break;
            case WC_HASH_TYPE_NONE:
            case WC_HASH_TYPE_MD2:
            case WC_HASH_TYPE_MD5_SHA:
            default:
                return WOLFSSL_FAILURE;
        }

        return ret;
    }

    int wolfSSL_EVP_DigestFinal(WOLFSSL_EVP_MD_CTX* ctx, unsigned char* md,
                               unsigned int* s)
    {
        enum wc_HashType macType;
    #if defined(WOLFSSL_SHA3) && (defined(WOLFSSL_SHAKE128) || \
        defined(WOLFSSL_SHAKE256))
        unsigned int defaultSz = 0;
    #endif

        WOLFSSL_ENTER("wolfSSL_EVP_DigestFinal");

        macType = EvpMd2MacType(wolfSSL_EVP_MD_CTX_md(ctx));
        switch (macType) {
            case WC_HASH_TYPE_MD4:
            case WC_HASH_TYPE_MD5:
            case WC_HASH_TYPE_SHA:
            case WC_HASH_TYPE_SHA224:
            case WC_HASH_TYPE_SHA256:
            case WC_HASH_TYPE_SHA384:
            case WC_HASH_TYPE_SHA512:
            case WC_HASH_TYPE_SHA512_224:
            case WC_HASH_TYPE_SHA512_256:
            case WC_HASH_TYPE_SHA3_224:
            case WC_HASH_TYPE_SHA3_256:
            case WC_HASH_TYPE_SHA3_384:
            case WC_HASH_TYPE_SHA3_512:
            case WC_HASH_TYPE_SM3:
            case WC_HASH_TYPE_BLAKE2B:
            case WC_HASH_TYPE_BLAKE2S:
            case WC_HASH_TYPE_NONE:
            case WC_HASH_TYPE_MD2:
            case WC_HASH_TYPE_MD5_SHA:
                break;

            case WC_HASH_TYPE_SHAKE128:
        #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE128)
                if (s == NULL)
                    s = &defaultSz;
                *s = 16; /* if mixing up XOF with plain digest 128 bit is
                            * default for SHAKE128 */

        #else
                return WOLFSSL_FAILURE;
        #endif
                break;
            case WC_HASH_TYPE_SHAKE256:
        #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE256)
                if (s == NULL)
                    s = &defaultSz;
                *s = 32; /* if mixing up XOF with plain digest 256 bit is
                            * default for SHAKE256 */
        #else
                return WOLFSSL_FAILURE;
        #endif
                break;
            default:
                return WOLFSSL_FAILURE;
        }
        return wolfSSL_EVP_DigestFinal_Common(ctx, md, s, macType);
    }

    /* WOLFSSL_SUCCESS on ok */
    int wolfSSL_EVP_DigestFinal_ex(WOLFSSL_EVP_MD_CTX* ctx, unsigned char* md,
                                   unsigned int* s)
    {
        WOLFSSL_ENTER("EVP_DigestFinal_ex");
        return wolfSSL_EVP_DigestFinal(ctx, md, s);
    }


    /* XOF stands for extendable-output functions. This is used for algos such
     * as SHAKE256.
     *
     * returns 1 (WOLFSSL_SUCCESS) on success and 0 (WOLFSSL_FAILURE) on fail */
    int wolfSSL_EVP_DigestFinalXOF(WOLFSSL_EVP_MD_CTX *ctx, unsigned char *md,
        size_t sz)
    {
        unsigned int len;
        enum wc_HashType macType;

        WOLFSSL_ENTER("wolfSSL_EVP_DigestFinalXOF");
        if (sz > (size_t)WC_MAX_UINT_OF(unsigned int))
            return WOLFSSL_FAILURE;
        len = (unsigned int)sz;

        macType = EvpMd2MacType(wolfSSL_EVP_MD_CTX_md(ctx));
        return wolfSSL_EVP_DigestFinal_Common(ctx, md, &len, macType);
    }


    unsigned long wolfSSL_EVP_MD_flags(const WOLFSSL_EVP_MD *md)
    {
        enum wc_HashType macType;

        macType = EvpMd2MacType(md);
        switch ((int)macType) {
            case WC_HASH_TYPE_BLAKE2B:
            case WC_HASH_TYPE_BLAKE2S:
        #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE128)
            case WC_HASH_TYPE_SHAKE128:
        #endif
        #if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE256)
            case WC_HASH_TYPE_SHAKE256:
        #endif
                return WOLFSSL_EVP_MD_FLAG_XOF;
            default:
                return 0;
        }
    }


    void wolfSSL_EVP_cleanup(void)
    {
        /* nothing to do here */
    }

const WOLFSSL_EVP_MD* wolfSSL_EVP_get_digestbynid(int id)
{
    WOLFSSL_MSG("wolfSSL_get_digestbynid");

    switch(id) {
#ifndef NO_MD4
        case WC_NID_md4:
            return wolfSSL_EVP_md4();
#endif
#ifndef NO_MD5
        case WC_NID_md5:
            return wolfSSL_EVP_md5();
#endif
#ifndef NO_SHA
        case WC_NID_sha1:
            return wolfSSL_EVP_sha1();
#endif
#ifdef WOLFSSL_SHA224
        case WC_NID_sha224:
            return wolfSSL_EVP_sha224();
#endif
#ifndef NO_SHA256
        case WC_NID_sha256:
            return wolfSSL_EVP_sha256();
#endif
#ifdef WOLFSSL_SHA384
        case WC_NID_sha384:
            return wolfSSL_EVP_sha384();
#endif
#ifdef WOLFSSL_SHA512
        case WC_NID_sha512:
            return wolfSSL_EVP_sha512();
#endif
#ifdef WOLFSSL_SM3
        case WC_NID_sm3:
            return wolfSSL_EVP_sm3();
#endif
#ifdef WOLFSSL_SHAKE128
        case WC_NID_shake128:
            return wolfSSL_EVP_shake128();
#endif
#ifdef WOLFSSL_SHAKE256
        case WC_NID_shake256:
            return wolfSSL_EVP_shake256();
#endif
        default:
            WOLFSSL_MSG("Bad digest id value");
    }

    return NULL;
}
int wolfSSL_EVP_MD_block_size(const WOLFSSL_EVP_MD* type)
{
    WOLFSSL_MSG("wolfSSL_EVP_MD_block_size");

    if (type == NULL) {
        WOLFSSL_MSG("No md type arg");
        return WOLFSSL_FAILURE;
    }

#ifndef NO_SHA
    if ((XSTRCMP(type, "SHA") == 0) || (XSTRCMP(type, WC_SN_sha1) == 0)) {
        return WC_SHA_BLOCK_SIZE;
    } else
#endif
#ifndef NO_SHA256
    if (XSTRCMP(type, WC_SN_sha256) == 0) {
        return WC_SHA256_BLOCK_SIZE;
    } else
#endif
#ifndef NO_MD4
    if (XSTRCMP(type, WC_SN_md4) == 0) {
        return WC_MD4_BLOCK_SIZE;
    } else
#endif
#ifndef NO_MD5
    if (XSTRCMP(type, WC_SN_md5) == 0) {
        return WC_MD5_BLOCK_SIZE;
    } else
#endif
#ifdef WOLFSSL_SHA224
    if (XSTRCMP(type, WC_SN_sha224) == 0) {
        return WC_SHA224_BLOCK_SIZE;
    } else
#endif
#ifdef WOLFSSL_SHA384
    if (XSTRCMP(type, WC_SN_sha384) == 0) {
        return WC_SHA384_BLOCK_SIZE;
    } else
#endif
#ifdef WOLFSSL_SHA512
    if (XSTRCMP(type, WC_SN_sha512) == 0) {
        return WC_SHA512_BLOCK_SIZE;
    } else
#endif
#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_224
    if (XSTRCMP(type, WC_SN_sha3_224) == 0) {
        return WC_SHA3_224_BLOCK_SIZE;
    } else
#endif
#ifndef WOLFSSL_NOSHA3_256
    if (XSTRCMP(type, WC_SN_sha3_256) == 0) {
        return WC_SHA3_256_BLOCK_SIZE;
    } else
#endif
#ifndef WOLFSSL_NOSHA3_384
    if (XSTRCMP(type, WC_SN_sha3_384) == 0) {
        return WC_SHA3_384_BLOCK_SIZE;
    } else
#endif
#ifndef WOLFSSL_NOSHA3_512
    if (XSTRCMP(type, WC_SN_sha3_512) == 0) {
        return WC_SHA3_512_BLOCK_SIZE;
    } else
#endif
#if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE128)
    if (XSTRCMP(type, WC_SN_shake128) == 0) {
        return WC_SHA3_128_BLOCK_SIZE;
    } else
#endif
#if defined(WOLFSSL_SHA3) && defined(WOLFSSL_SHAKE256)
    if (XSTRCMP(type, WC_SN_shake256) == 0) {
        return WC_SHA3_256_BLOCK_SIZE;
    } else
#endif
#endif /* WOLFSSL_SHA3 */
#ifdef WOLFSSL_SM3
    if (XSTRCMP(type, WC_SN_sm3) == 0) {
        return WC_SM3_BLOCK_SIZE;
    } else
#endif

    return WOLFSSL_FAILURE;
}

int wolfSSL_EVP_MD_size(const WOLFSSL_EVP_MD* type)
{
    WOLFSSL_MSG("wolfSSL_EVP_MD_size");

    if (type == NULL) {
        WOLFSSL_MSG("No md type arg");
        return WOLFSSL_FAILURE;
    }

#ifndef NO_SHA
    if ((XSTRCMP(type, "SHA") == 0) || (XSTRCMP(type, WC_SN_sha1) == 0)) {
        return WC_SHA_DIGEST_SIZE;
    } else
#endif
#ifndef NO_SHA256
    if (XSTRCMP(type, WC_SN_sha256) == 0) {
        return WC_SHA256_DIGEST_SIZE;
    } else
#endif
#ifndef NO_MD4
    if (XSTRCMP(type, WC_SN_md4) == 0) {
        return WC_MD4_DIGEST_SIZE;
    } else
#endif
#ifndef NO_MD5
    if (XSTRCMP(type, WC_SN_md5) == 0) {
        return WC_MD5_DIGEST_SIZE;
    } else
#endif
#ifdef WOLFSSL_SHA224
    if (XSTRCMP(type, WC_SN_sha224) == 0) {
        return WC_SHA224_DIGEST_SIZE;
    } else
#endif
#ifdef WOLFSSL_SHA384
    if (XSTRCMP(type, WC_SN_sha384) == 0) {
        return WC_SHA384_DIGEST_SIZE;
    } else
#endif
#ifdef WOLFSSL_SHA512
    if (XSTRCMP(type, WC_SN_sha512) == 0) {
        return WC_SHA512_DIGEST_SIZE;
    } else
#ifndef WOLFSSL_NOSHA512_224
    if (XSTRCMP(type, WC_SN_sha512_224) == 0) {
        return WC_SHA512_224_DIGEST_SIZE;
    } else
#endif
#ifndef WOLFSSL_NOSHA512_256
    if (XSTRCMP(type, WC_SN_sha512_256) == 0) {
        return WC_SHA512_256_DIGEST_SIZE;
    } else
#endif
#endif
#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_224
    if (XSTRCMP(type, WC_SN_sha3_224) == 0) {
        return WC_SHA3_224_DIGEST_SIZE;
    } else
#endif
#ifndef WOLFSSL_NOSHA3_256
    if (XSTRCMP(type, WC_SN_sha3_256) == 0) {
        return WC_SHA3_256_DIGEST_SIZE;
    } else
#endif
#ifndef WOLFSSL_NOSHA3_384
    if (XSTRCMP(type, WC_SN_sha3_384) == 0) {
        return WC_SHA3_384_DIGEST_SIZE;
    } else
#endif
#ifndef WOLFSSL_NOSHA3_512
    if (XSTRCMP(type, WC_SN_sha3_512) == 0) {
        return WC_SHA3_512_DIGEST_SIZE;
    } else
#endif
#endif /* WOLFSSL_SHA3 */
#ifdef WOLFSSL_SM3
    if (XSTRCMP(type, WC_SN_sm3) == 0) {
        return WC_SM3_DIGEST_SIZE;
    }
#endif

    return WOLFSSL_FAILURE;
}

#endif /* OPENSSL_EXTRA  || HAVE_CURL */

#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
/* Subset of OPENSSL_EXTRA for PKEY operations PKEY free is needed by the
 * subset of X509 API */

WOLFSSL_EVP_PKEY* wolfSSL_EVP_PKEY_new(void){
    return wolfSSL_EVP_PKEY_new_ex(NULL);
}

WOLFSSL_EVP_PKEY* wolfSSL_EVP_PKEY_new_ex(void* heap)
{
    WOLFSSL_EVP_PKEY* pkey;
    int ret;
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_new_ex");
    pkey = (WOLFSSL_EVP_PKEY*)XMALLOC(sizeof(WOLFSSL_EVP_PKEY), heap,
            DYNAMIC_TYPE_PUBLIC_KEY);
    if (pkey != NULL) {
        XMEMSET(pkey, 0, sizeof(WOLFSSL_EVP_PKEY));
        pkey->heap = heap;
        pkey->type = WOLFSSL_EVP_PKEY_DEFAULT;

#ifndef HAVE_FIPS
        ret = wc_InitRng_ex(&pkey->rng, heap, INVALID_DEVID);
#else
        ret = wc_InitRng(&pkey->rng);
#endif
        if (ret != 0){
            /* Free directly since mutex for ref count not set yet */
            XFREE(pkey, heap, DYNAMIC_TYPE_PUBLIC_KEY);
            WOLFSSL_MSG("Issue initializing RNG");
            return NULL;
        }

        wolfSSL_RefInit(&pkey->ref, &ret);
    #ifdef WOLFSSL_REFCNT_ERROR_RETURN
        if (ret != 0){
            wolfSSL_EVP_PKEY_free(pkey);
            WOLFSSL_MSG("Issue initializing mutex");
            return NULL;
        }
    #else
        (void)ret;
    #endif
    }
    else {
        WOLFSSL_MSG("memory failure");
    }

    return pkey;
}

void wolfSSL_EVP_PKEY_free(WOLFSSL_EVP_PKEY* key)
{
    int doFree = 0;
    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_free");
    if (key != NULL) {
        int ret;
        wolfSSL_RefDec(&key->ref, &doFree, &ret);
    #ifdef WOLFSSL_REFCNT_ERROR_RETURN
        if (ret != 0) {
            WOLFSSL_MSG("Couldn't lock pkey mutex");
        }
    #else
        (void)ret;
    #endif

        if (doFree) {
            wc_FreeRng(&key->rng);

            if (key->pkey.ptr != NULL) {
                /* Holds the private key DER for a private pkey. */
                if (key->pkey_sz > 0)
                    ForceZero(key->pkey.ptr, (word32)key->pkey_sz);
                XFREE(key->pkey.ptr, key->heap, DYNAMIC_TYPE_PUBLIC_KEY);
                key->pkey.ptr = NULL;
                key->pkey_sz = 0;
            }
            switch(key->type)
            {
                #ifndef NO_RSA
                case WC_EVP_PKEY_RSA:
                    if (key->rsa != NULL && key->ownRsa == 1) {
                        wolfSSL_RSA_free(key->rsa);
                        key->rsa = NULL;
                    }
                    break;
                #endif /* NO_RSA */

                #if defined(HAVE_ECC) && defined(OPENSSL_EXTRA)
                case WC_EVP_PKEY_EC:
                    if (key->ecc != NULL && key->ownEcc == 1) {
                        wolfSSL_EC_KEY_free(key->ecc);
                        key->ecc = NULL;
                    }
                    break;
                #endif /* HAVE_ECC && OPENSSL_EXTRA */

                #ifndef NO_DSA
                case WC_EVP_PKEY_DSA:
                    if (key->dsa != NULL && key->ownDsa == 1) {
                        wolfSSL_DSA_free(key->dsa);
                        key->dsa = NULL;
                    }
                    break;
                #endif /* NO_DSA */

                #if !defined(NO_DH) && (defined(WOLFSSL_QT) || \
                       defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL))
                case WC_EVP_PKEY_DH:
                    if (key->dh != NULL && key->ownDh == 1) {
                        wolfSSL_DH_free(key->dh);
                        key->dh = NULL;
                    }
                    break;
                #endif /* ! NO_DH ... */

                #ifdef HAVE_ED25519
                case WC_EVP_PKEY_ED25519:
                    if (key->ed25519 != NULL && key->ownEd25519 == 1) {
                        wc_ed25519_free(key->ed25519);
                        XFREE(key->ed25519, key->heap, DYNAMIC_TYPE_ED25519);
                        key->ed25519 = NULL;
                    }
                    break;
                #endif /* HAVE_ED25519 */

                #ifdef HAVE_ED448
                case WC_EVP_PKEY_ED448:
                    if (key->ed448 != NULL && key->ownEd448 == 1) {
                        wc_ed448_free(key->ed448);
                        XFREE(key->ed448, key->heap, DYNAMIC_TYPE_ED448);
                        key->ed448 = NULL;
                    }
                    break;
                #endif /* HAVE_ED448 */

                #ifdef HAVE_CURVE25519
                case WC_EVP_PKEY_X25519:
                    if (key->curve25519 != NULL && key->ownCurve25519 == 1) {
                        wc_curve25519_free(key->curve25519);
                        XFREE(key->curve25519, key->heap,
                            DYNAMIC_TYPE_CURVE25519);
                        key->curve25519 = NULL;
                    }
                    break;
                #endif /* HAVE_CURVE25519 */

                #ifdef HAVE_CURVE448
                case WC_EVP_PKEY_X448:
                    if (key->curve448 != NULL && key->ownCurve448 == 1) {
                        wc_curve448_free(key->curve448);
                        XFREE(key->curve448, key->heap, DYNAMIC_TYPE_CURVE448);
                        key->curve448 = NULL;
                    }
                    break;
                #endif /* HAVE_CURVE448 */

                #ifdef HAVE_HKDF
                case WC_EVP_PKEY_HKDF:
                    XFREE(key->hkdfSalt, NULL, DYNAMIC_TYPE_SALT);
                    key->hkdfSalt = NULL;
                    if (key->hkdfKey != NULL && key->hkdfKeySz > 0) {
                        ForceZero(key->hkdfKey, key->hkdfKeySz);
                    }
                    XFREE(key->hkdfKey, NULL, DYNAMIC_TYPE_KEY);
                    key->hkdfKey = NULL;
                    XFREE(key->hkdfInfo, NULL, DYNAMIC_TYPE_INFO);
                    key->hkdfInfo = NULL;
                    key->hkdfSaltSz = 0;
                    key->hkdfKeySz = 0;
                    key->hkdfInfoSz = 0;
                    break;
                #endif /* HAVE_HKDF */

                #if defined(WOLFSSL_CMAC) && defined(OPENSSL_EXTRA) && \
                    defined(WOLFSSL_AES_DIRECT)
                case WC_EVP_PKEY_CMAC:
                    if (key->cmacCtx != NULL) {
                        wolfSSL_CMAC_CTX_free(key->cmacCtx);
                        key->cmacCtx = NULL;
                    }
                    break;
                #endif /* defined(WOLFSSL_CMAC) ... */

                default:
                    break;
            }

            wolfSSL_RefFree(&key->ref);
            XFREE(key, key->heap, DYNAMIC_TYPE_PUBLIC_KEY);
        }
    }
}
#if defined(OPENSSL_EXTRA) && !defined(NO_BIO)

/* Indent writes white spaces of the number specified by "indents"
 * to the BIO. The number of white spaces is limited from 0 to
 * EVP_PKEY_PRINT_INDENT_MAX.
 * returns the amount written to BIO.
 */
static int Indent(WOLFSSL_BIO* out, int indents)
{
    int i;
    char space = ' ';
    if (out == NULL) {
        return 0;
    }
    if (indents > WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX) {
        indents = WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX;
    }
    for (i = 0; i < indents; i++) {
        if (wolfSSL_BIO_write(out, &space, 1) < 0) {
            break;
        }
    }
    return indents -i;
}
/* PrintHexWithColon dump byte-data specified by "input" to the "out".
 * Each line has leading white spaces( "indent" gives the number ) plus
 * four spaces, then hex coded 15 byte data with separator ":" follow.
 * Each line looks like:
 * "    00:e6:ab: --- 9f:ef:"
 * Parameters:
 * out     bio to output dump data
 * input   buffer holding data to dump
 * inlen   input data size
 * indent  the number of spaces for indent
 * blower  true if lower case uses
 * Returns 1 on success, 0 on failure.
 */
static int PrintHexWithColon(WOLFSSL_BIO* out, const byte* input,
    int inlen, int indent, byte blower)
{
#ifdef WOLFSSL_SMALL_STACK
    byte*  buff = NULL;
#else
    byte   buff[WOLFSSL_EVP_PKEY_PRINT_LINE_WIDTH_MAX] = { 0 };
#endif /* WOLFSSL_SMALL_STACK */
    int    ret = WOLFSSL_SUCCESS;
    word32 in = 0;
    word32 i;
    int    idx;
    const  byte* data;
    word32 outSz;
    byte   outHex[3];

    if (!out || !input || inlen <= 0) {
        return WOLFSSL_FAILURE;
    }

    if (indent < 0) {
        indent = 0;
    }
    if (indent > WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX) {
        indent = WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX;
    }

    data = input;

#ifdef WOLFSSL_SMALL_STACK
    buff = (byte*)XMALLOC(WOLFSSL_EVP_PKEY_PRINT_LINE_WIDTH_MAX, NULL,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (!buff) {
        return WOLFSSL_FAILURE;
    }
#endif

    /* print pub element */
    idx = 0;

    for (in = 0; in < (word32)inlen && ret == WOLFSSL_SUCCESS; in +=
             WOLFSSL_EVP_PKEY_PRINT_DIGITS_PER_LINE ) {
        if (Indent(out, indent) < 0) {
            ret = WOLFSSL_FAILURE;
            break;
        }
        for (i = 0; (i < WOLFSSL_EVP_PKEY_PRINT_DIGITS_PER_LINE) &&
                                        (in + i < (word32)inlen); i++) {

            if (ret == WOLFSSL_SUCCESS) {
                outSz = sizeof(outHex);
                ret = Base16_Encode((const byte*)&data[in + i], 1,
                                                    outHex, &outSz) == 0;
            }
            if (ret == WOLFSSL_SUCCESS) {
                if (blower) {
                    outHex[0] = (byte)XTOLOWER(outHex[0]);
                    outHex[1] = (byte)XTOLOWER(outHex[1]);
                }
                XMEMCPY(buff + idx, outHex, 2);
                idx += 2;

                if (in + i != (word32)inlen -1) {
                    XMEMSET(buff + idx, ':', 1);
                    idx += 1;
                }
            }
        }
        if (ret == WOLFSSL_SUCCESS) {
            ret = wolfSSL_BIO_write(out, buff, idx) > 0;
        }
        if (ret == WOLFSSL_SUCCESS) {
            ret = wolfSSL_BIO_write(out, "\n", 1) > 0;
        }
        if (ret == WOLFSSL_SUCCESS) {
            XMEMSET(buff, 0, WOLFSSL_EVP_PKEY_PRINT_LINE_WIDTH_MAX);
            idx = 0;
        }
    }
    WC_FREE_VAR_EX(buff, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#if !defined(NO_RSA)
/* PrintPubKeyRSA is a helper function for wolfSSL_EVP_PKEY_print_public
 * to parse a DER format RSA public key specified in the second parameter.
 * Parameters:
 * out     bio to output dump data
 * pkey    buffer holding public key data
 * pkeySz  public key data size
 * indent  the number of spaces for indent
 * bitlen  bit size of the given key
 * pctx    context(not used)
 * Returns 1 on success, 0 on failure.
*/
static int PrintPubKeyRSA(WOLFSSL_BIO* out, const byte* pkey, int pkeySz,
    int indent, int bitlen, WOLFSSL_ASN1_PCTX* pctx)
{
    byte   buff[WOLFSSL_EVP_EXPONENT_PRINT_MAX] = { 0 };
    int    res = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    word32 inOutIdx = 0;
    word32 nSz;             /* size of modulus */
    word32 eSz;             /* size of public exponent */
    const byte*  n   = NULL;
    const byte*  e   = NULL; /* pointer to modulus/exponent */
    word32 i;
    unsigned long exponent = 0;
    WC_DECLARE_VAR(a, mp_int, 1, 0);
    char line[32] = { 0 };

    (void)pctx;

    WC_ALLOC_VAR_EX(a, mp_int, 1, NULL, DYNAMIC_TYPE_BIGINT,
        return WOLFSSL_FAILURE);

    if( mp_init(a) != 0) {
        WC_FREE_VAR_EX(a, NULL, DYNAMIC_TYPE_BIGINT);
        return WOLFSSL_FAILURE;
    }
    if (indent < 0) {
        indent = 0;
    }
    if (indent > WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX) {
        indent = WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX;
    }

    do {
        int idx;
        int wsz;

        /* parse key to get modulus and exponent */
        if (wc_RsaPublicKeyDecode_ex(pkey, &inOutIdx, (word32)pkeySz,
                                                &n, &nSz, &e, &eSz) != 0) {
            break;
        }

        /* print out public key elements */
        idx = 0;
        XMEMSET(buff, 0, sizeof(buff));
        Indent(out, indent);
        XSTRNCPY(line, "RSA Public-Key: (", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        if (mp_set_int(a, (unsigned long)bitlen) != 0) {
            break;
        }
        if (mp_todecimal(a, (char*)buff) != 0) {
            break;
        }
        wsz = (int)XSTRLEN((const char*)buff);

        if (wolfSSL_BIO_write(out, buff + idx, wsz) <= 0) {
            break;
        }
        XSTRNCPY(line, " bit)\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        /* print Modulus */
        Indent(out, indent);
        XSTRNCPY(line, "Modulus:\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }

        /* print modulus with leading zero if exists */
        if (*n & 0x80 && *(n-1) == 0) {
            n--;
            nSz++;
        }

        if (PrintHexWithColon(out, n, (int)nSz,
                    indent + 4, 1/* lower case */) != WOLFSSL_SUCCESS) {
            break;
        }
        /* print public Exponent */
        idx = 0;
        Indent(out, indent);
        XSTRNCPY(line, "Exponent: ", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        for (i = 0; i < eSz; i++) {
            exponent <<= 8;
            exponent += e[i];
        }

        XMEMSET(buff, 0, sizeof(buff));
        if (mp_set_int(a, exponent) != 0) {
            break;
        }
        if (mp_todecimal(a, (char*)buff) != 0) {
            break;
        }
        wsz = (int)XSTRLEN((const char*)buff);

        if (wolfSSL_BIO_write(out, buff + idx, wsz) <= 0) {
            break;
        }
        XSTRNCPY(line, " (0x", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        XMEMSET(buff, 0, sizeof(buff));
        if (mp_tohex(a, (char*)buff) != 0) {
            break;
        }
        if (wolfSSL_BIO_write(out, buff, (int)XSTRLEN((char*)buff)) <= 0) {
            break;
        }
        XSTRNCPY(line, ")\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }

        res = WOLFSSL_SUCCESS;
    } while (0);

    mp_free(a);
    WC_FREE_VAR_EX(a, NULL, DYNAMIC_TYPE_BIGINT);
    return res;
}
#endif /* !NO_RSA */

#if defined(HAVE_ECC)
/* PrintPubKeyEC is a helper function for wolfSSL_EVP_PKEY_print_public
 * to parse a DER format ECC public key specified in the second parameter.
 * Parameters:
 * out     bio to output dump data
 * pkey    buffer holding public key data
 * pkeySz  public key data size
 * indent  the number of spaces for indent
 * bitlen  bit size of the given key
 * pctx    context(not used)
 * Returns 1 on success, 0 on failure.
*/
static int PrintPubKeyEC(WOLFSSL_BIO* out, const byte* pkey, int pkeySz,
    int indent, int bitlen, WOLFSSL_ASN1_PCTX* pctx)
{
    byte*   pub = NULL;
    word32  pubSz = 0;
    byte    buff[WOLFSSL_EVP_EXPONENT_PRINT_MAX] = { 0 };
    int     res = WOLFSSL_SUCCESS;
    word32  inOutIdx = 0;
    int     curveId = 0;
    const byte* curveOID = NULL;
    word32  oidSz = 0;
    const char* OIDName = NULL;
    const char* nistCurveName = NULL;
    int idx = 0;
    int wsz = 0;
#ifdef WOLFSSL_SMALL_STACK
    mp_int* a = NULL;
    ecc_key* key = NULL;
#else
    mp_int  a[1];
    ecc_key key[1];
#endif
    char line[32] = { 0 };
    (void)pctx;

#ifdef WOLFSSL_SMALL_STACK
    a = (mp_int*)XMALLOC(sizeof(mp_int), NULL, DYNAMIC_TYPE_BIGINT);
    if (a == NULL) {
        WOLFSSL_MSG("Failed to allocate memory for mp_int");
        return WOLFSSL_FAILURE;
    }
    XMEMSET(a, 0, sizeof(mp_int));

    key = (ecc_key*)XMALLOC(sizeof(ecc_key), NULL, DYNAMIC_TYPE_ECC);
    if (key == NULL) {
        WOLFSSL_MSG("Failed to allocate memory for ecc_key");
        XFREE(a, NULL, DYNAMIC_TYPE_BIGINT);
        return WOLFSSL_FAILURE;
    }
#endif

    if (mp_init(a) != 0) {
        WC_FREE_VAR_EX(key, NULL, DYNAMIC_TYPE_ECC);
        WC_FREE_VAR_EX(a, NULL, DYNAMIC_TYPE_BIGINT);
        return WOLFSSL_FAILURE;
    }

    if (wc_ecc_init(key) != 0) {
        /* Return early so we don't have to remember if init succeeded
         * or not. */
        mp_free(a);
        WC_FREE_VAR_EX(key, NULL, DYNAMIC_TYPE_ECC);
        WC_FREE_VAR_EX(a, NULL, DYNAMIC_TYPE_BIGINT);
        return WOLFSSL_FAILURE;
    }

    if (indent < 0) {
        indent = 0;
    }
    else if (indent > WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX) {
        indent = WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX;
    }

    if (res == WOLFSSL_SUCCESS) {
        res = wc_EccPublicKeyDecode(pkey, &inOutIdx, key, (word32)pkeySz) == 0;
    }

    if (res == WOLFSSL_SUCCESS) {
        curveId = wc_ecc_get_oid(key->dp->oidSum, &curveOID, &oidSz);
        res = curveId > 0 && oidSz > 0;
    }

    /* get NIST curve name */
    if (res == WOLFSSL_SUCCESS) {
        int nid = EccEnumToNID(curveId);
        if (nid != -1) {
            /* look up object name and nist curve name*/
            OIDName = wolfSSL_OBJ_nid2sn(nid);
            nistCurveName = wolfSSL_EC_curve_nid2nist(nid);
            res = (nistCurveName != NULL) && (OIDName != NULL);
        }
        else {
            res = WOLFSSL_FAILURE;
        }
    }
    if (res == WOLFSSL_SUCCESS) {
        pub = (byte*)XMALLOC(ECC_BUFSIZE, NULL, DYNAMIC_TYPE_ECC_BUFFER);
        if (pub != NULL) {
            pubSz = ECC_BUFSIZE;
            XMEMSET(pub, 0, ECC_BUFSIZE);

            PRIVATE_KEY_UNLOCK();
            res = wc_ecc_export_x963(key, pub, &pubSz) == 0;
            PRIVATE_KEY_LOCK();
        }
        else {
            res = WOLFSSL_FAILURE;
        }
    }
    if (res == WOLFSSL_SUCCESS) {
        idx = 0;
        res = Indent(out, indent) >= 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        XSTRNCPY(line, "Public-Key: (", sizeof(line));
        res = wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) > 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = mp_set_int(a, (unsigned long)bitlen) == 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = mp_todecimal(a, (char*)buff) == 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        wsz = (int)XSTRLEN((const char*)buff);
    }
    if (res == WOLFSSL_SUCCESS) {
        res = wolfSSL_BIO_write(out, buff + idx, wsz) >= 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        XSTRNCPY(line, " bit)\n", sizeof(line));
        res = wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) > 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = Indent(out, indent) >= 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        /* print pub element */
        XSTRNCPY(line, "pub:\n", sizeof(line));
        res = wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) > 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        /* upper case */
        res = PrintHexWithColon(out, pub, (int)pubSz, indent + 4, 0);
    }
    if (res == WOLFSSL_SUCCESS) {
        res = Indent(out, indent) >= 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        /* print OID in name */
        XSTRNCPY(line, "ASN1 OID: ", sizeof(line));
        res = wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) > 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = wolfSSL_BIO_write(out, OIDName, (int)XSTRLEN(OIDName)) > 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = wolfSSL_BIO_write(out, "\n", 1) > 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = Indent(out, indent) >= 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        /* print NIST curve name */
        XSTRNCPY(line, "NIST CURVE: ", sizeof(line));
        res = wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) > 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = wolfSSL_BIO_write(out, nistCurveName,
            (int)XSTRLEN(nistCurveName)) > 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = wolfSSL_BIO_write(out, "\n", 1) > 0;
    }

    XFREE(pub, NULL, DYNAMIC_TYPE_ECC_BUFFER);
    pub = NULL;

    wc_ecc_free(key);
    mp_free(a);

    WC_FREE_VAR_EX(key, NULL, DYNAMIC_TYPE_ECC);
    WC_FREE_VAR_EX(a, NULL, DYNAMIC_TYPE_BIGINT);

    return res;
}
#endif /* HAVE_ECC */

#if !defined(NO_DSA)
/* PrintPubKeyDSA is a helper function for wolfSSL_EVP_PKEY_print_public
 * to parse a DER format DSA public key specified in the second parameter.
 * Parameters:
 * out     bio to output dump data
 * pkey    buffer holding public key data
 * pkeySz  public key data size
 * indent  the number of spaces for indent
 * bitlen  bit size of the given key
 * pctx    context(not used)
 * Returns 1 on success, 0 on failure.
*/
static int PrintPubKeyDSA(WOLFSSL_BIO* out, const byte* pkey, int pkeySz,
    int indent, int bitlen, WOLFSSL_ASN1_PCTX* pctx)
{

    byte    buff[WOLFSSL_EVP_EXPONENT_PRINT_MAX] = { 0 };
    int     length;
    int     res = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    word32  inOutIdx = 0;
    word32  oid;
    byte    tagFound;
    WC_DECLARE_VAR(a, mp_int, 1, 0);
    char line[32] = { 0 };

    WC_ALLOC_VAR_EX(a, mp_int, 1, NULL, DYNAMIC_TYPE_BIGINT,
        return WOLFSSL_FAILURE);

    if( mp_init(a) != 0) {
        WC_FREE_VAR_EX(a, NULL, DYNAMIC_TYPE_BIGINT);
        return WOLFSSL_FAILURE;
    }

    inOutIdx = 0;
    (void)pctx;

    if (indent < 0) {
        indent = 0;
    }
    if (indent > WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX) {
        indent = WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX;
    }

    do {
        byte *p = NULL, * q = NULL, * g = NULL, * y = NULL;
        int pSz, qSz, gSz, ySz;
        int idx;
        int wsz;

        if (GetSequence(pkey, &inOutIdx, &length, (word32)pkeySz) < 0) {
            break;
        }
        if (GetSequence(pkey, &inOutIdx, &length, (word32)pkeySz) < 0) {
            break;
        }
        if (GetObjectId(pkey, &inOutIdx, &oid, oidIgnoreType, (word32)pkeySz) !=
                0) {
            break;
        }
        if (GetSequence(pkey, &inOutIdx, &length, (word32)pkeySz) < 0) {
            break;
        }
        /* find P */
        if (GetASNTag(pkey, &inOutIdx, &tagFound, (word32)pkeySz) != 0) {
            break;
        }
        if (tagFound != ASN_INTEGER) {
            break;
        }
        if (GetLength(pkey, &inOutIdx, &length, (word32)pkeySz) <= 0) {
            break;
        }
        p   = (byte*)(pkey + inOutIdx);
        pSz = length;

        if (bitlen == 0) {
            if (*p == 0) {
                bitlen = (pSz - 1) * 8;    /* remove leading zero */
            }
            else {
                bitlen = pSz * 8;
            }
        }

        inOutIdx += (word32)length;
        /* find Q */
        if (GetASNTag(pkey, &inOutIdx, &tagFound, (word32)pkeySz) != 0) {
            break;
        }
        if (tagFound != ASN_INTEGER) {
            break;
        }
        if (GetLength(pkey, &inOutIdx, &length, (word32)pkeySz) <= 0) {
            break;
        }
        q = (byte*)(pkey + inOutIdx);
        qSz = length;
        inOutIdx += (word32)length;

        /* find G */
        if (GetASNTag(pkey, &inOutIdx, &tagFound, (word32)pkeySz) != 0) {
            break;
        }
        if (tagFound != ASN_INTEGER) {
            break;
        }
        if (GetLength(pkey, &inOutIdx, &length, (word32)pkeySz) <= 0) {
            break;
        }
        g = (byte*)(pkey + inOutIdx);
        gSz = length;
        inOutIdx += (word32)length;
        /* find Y */
        if (GetASNTag(pkey, &inOutIdx, &tagFound, (word32)pkeySz) != 0) {
            break;
        }
        if (tagFound != ASN_BIT_STRING) {
            break;
        }
        if (GetLength(pkey, &inOutIdx, &length, (word32)pkeySz) <= 0) {
            break;
        }
        inOutIdx++;     /* skip the first byte( unused byte number)*/

        if (GetASNTag(pkey, &inOutIdx, &tagFound, (word32)pkeySz) != 0) {
            break;
        }
        if (tagFound != ASN_INTEGER) {
            break;
        }
        if (GetLength(pkey, &inOutIdx, &length, (word32)pkeySz) <= 0) {
            break;
        }
        y = (byte*)(pkey + inOutIdx);
        ySz = length;

        idx = 0;
        XMEMSET(buff, 0, sizeof(buff));
        Indent(out, indent);
        XSTRNCPY(line, "DSA Public-Key: (", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        if (mp_set_int(a, (unsigned long)bitlen) != 0) {
            break;
        }
        if (mp_todecimal(a, (char*)buff) != 0) {
            break;
        }
        wsz = (int)XSTRLEN((const char*)buff);
        if (wolfSSL_BIO_write(out, buff + idx, wsz) <= 0) {
            break;
        }
        XSTRNCPY(line, " bit)\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        /* print pub element */
        Indent(out, indent);
        XSTRNCPY(line, "pub:\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        if (PrintHexWithColon(out, y, ySz, indent + 4, 0/* upper case */)
                                                        != WOLFSSL_SUCCESS) {
            break;
        }
        /* print P element */
        Indent(out, indent);
        XSTRNCPY(line, "P:\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        if (PrintHexWithColon(out, p, pSz, indent + 4, 0/* upper case */)
                                                        != WOLFSSL_SUCCESS) {
            break;
        }
        /* print Q element */
        Indent(out, indent);
        XSTRNCPY(line, "Q:\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        if (PrintHexWithColon(out, q, qSz, indent + 4, 0/* upper case */)
                                                         != WOLFSSL_SUCCESS) {
            break;
        }
        /* print G element */
        Indent(out, indent);
        XSTRNCPY(line, "G:\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        if (PrintHexWithColon(out, g, gSz, indent + 4, 0/* upper case */)
                                                        != WOLFSSL_SUCCESS) {
            break;
        }

        res = WOLFSSL_SUCCESS;
    } while (0);

    mp_free(a);
    WC_FREE_VAR_EX(a, NULL, DYNAMIC_TYPE_BIGINT);
    return res;
}
#endif /* !NO_DSA */

#if defined(WOLFSSL_DH_EXTRA)
/* PrintPubKeyDH is a helper function for wolfSSL_EVP_PKEY_print_public
 * to parse a DER format DH public key specified in the second parameter.
 * Parameters:
 * out     bio to output dump data
 * pkey    buffer holding public key data
 * pkeySz  public key data size
 * indent  the number of spaces for indent
 * bitlen  bit size of the given key
 * pctx    context(not used)
 * Returns 1 on success, 0 on failure.
*/
static int PrintPubKeyDH(WOLFSSL_BIO* out, const byte* pkey, int pkeySz,
    int indent, int bitlen, WOLFSSL_ASN1_PCTX* pctx)
{

    byte    buff[WOLFSSL_EVP_EXPONENT_PRINT_MAX] = { 0 };
    int     res = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    /* int (not word32) to match the int* out-parameter of GetSequence/GetLength;
     * casting &length aliased a word32 and corrupted it on platforms where
     * sizeof(int) != sizeof(word32). Values are non-negative ASN.1 lengths. */
    int     length;
    word32  inOutIdx;
    word32  oid;
    byte    tagFound;
    byte*   prime = NULL;
    byte    generator;
    byte*   publicKey = NULL;
    word32  outSz;
    byte    outHex[3];
    WC_DECLARE_VAR(a, mp_int, 1, 0);
    char line[32] = { 0 };

    WC_ALLOC_VAR_EX(a, mp_int, 1, NULL, DYNAMIC_TYPE_BIGINT,
        return WOLFSSL_FAILURE);

    if( mp_init(a) != 0) {
        WC_FREE_VAR_EX(a, NULL, DYNAMIC_TYPE_BIGINT);
        return WOLFSSL_FAILURE;
    }

    inOutIdx = 0;
    (void)pctx;

    if (indent < 0) {
        indent = 0;
    }
    if (indent > WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX) {
        indent = WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX;
    }

    do {
        int primeSz;
        int publicKeySz;
        int idx;
        int wsz;

        if (GetSequence(pkey, &inOutIdx, &length, (word32)pkeySz) < 0) {
            break;
        }
        if (GetSequence(pkey, &inOutIdx, &length, (word32)pkeySz) < 0) {
            break;
        }
        if (GetObjectId(pkey, &inOutIdx, &oid, oidIgnoreType, (word32)pkeySz) <
                0) {
            break;
        }
        if (GetSequence(pkey, &inOutIdx, &length, (word32)pkeySz) < 0) {
            break;
        }
        /* get prime element */
        if (GetASNTag(pkey, &inOutIdx, &tagFound, (word32)pkeySz) != 0) {
            break;
        }
        if (tagFound != ASN_INTEGER) {
            break;
        }
        if (GetLength(pkey, &inOutIdx, &length, (word32)pkeySz) <= 0) {
            break;
        }
        prime     = (byte*)(pkey + inOutIdx);
        primeSz   = (int)length;
        inOutIdx += length;

        /* get generator element */
        if (GetASNTag(pkey, &inOutIdx, &tagFound, (word32)pkeySz) != 0) {
            break;
        }
        if (tagFound != ASN_INTEGER) {
            break;
        }
        if (GetLength(pkey, &inOutIdx, &length, (word32)pkeySz) <= 0) {
            break;
        }
        if (length != 1) {
            break;
        }
        generator = *(pkey + inOutIdx);
        inOutIdx += length;

        /* get public-key element */
        if (GetASNTag(pkey, &inOutIdx, &tagFound, (word32)pkeySz) != 0) {
            break;
        }
        if (tagFound != ASN_BIT_STRING) {
            break;
        }
        if (GetLength(pkey, &inOutIdx, &length, (word32)pkeySz) <= 0) {
            break;
        }
        inOutIdx ++;
        if (GetASNTag(pkey, &inOutIdx, &tagFound, (word32)pkeySz) != 0) {
            break;
        }
        if (tagFound != ASN_INTEGER) {
            break;
        }
        if (GetLength(pkey, &inOutIdx, &length, (word32)pkeySz) <= 0) {
            break;
        }
        publicKeySz = (int)length;
        publicKey = (byte*)(pkey + inOutIdx);

        if (bitlen == 0) {
            if (*publicKey == 0) {
                bitlen = (publicKeySz - 1) * 8;
            }
            else {
                bitlen = publicKeySz * 8;
            }
        }

        /* print elements */
        idx = 0;
        Indent(out, indent);
        XSTRNCPY(line, "DH Public-Key: (", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        if (mp_set_int(a, (unsigned long)bitlen) != 0) {
            break;
        }
        if (mp_todecimal(a, (char*)buff) != 0) {
            break;
        }
        wsz = (int)XSTRLEN((const char*)buff);
        if (wolfSSL_BIO_write(out, buff + idx, wsz) <= 0) {
            break;
        }
        XSTRNCPY(line, " bit)\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        Indent(out, indent);
        XSTRNCPY(line, "public-key:\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        if (PrintHexWithColon(out, publicKey,
                                publicKeySz, indent + 4, 0/* upper case */)
                                                    != WOLFSSL_SUCCESS) {
            break;
        }
        Indent(out, indent);
        XSTRNCPY(line, "prime:\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        if (PrintHexWithColon(out, prime, primeSz,
                                            indent + 4, 0/* upper case */)
                != WOLFSSL_SUCCESS) {
            break;
        }
        idx = 0;
        XMEMSET(buff, 0, sizeof(buff));
        Indent(out, indent);
        XSTRNCPY(line, "generator: ", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        if (mp_set_int(a, generator) != 0) {
            break;
        }
        if (mp_todecimal(a, (char*)buff) != 0) {
            break;
        }
        wsz = (int)XSTRLEN((const char*)buff);
        if (wolfSSL_BIO_write(out, buff + idx, wsz) <= 0) {
            break;
        }
        XSTRNCPY(line, " (0x", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }
        idx = 0;
        XMEMSET(buff, 0, sizeof(buff));
        outSz = sizeof(outHex);
        if (Base16_Encode((const byte*)&generator, 1, outHex, &outSz ) != 0) {
            break;
        }
        if (idx + 2 < (int)sizeof(buff) ) {
            XMEMCPY(buff + idx, outHex, 2);
            idx += 2;
        }
        if (wolfSSL_BIO_write(out, buff, idx) <= 0 ) {
            break;
        }
        XSTRNCPY(line, ")\n", sizeof(line));
        if (wolfSSL_BIO_write(out, line, (int)XSTRLEN(line)) <= 0) {
            break;
        }

        res = WOLFSSL_SUCCESS;
    } while (0);

    mp_free(a);
    WC_FREE_VAR_EX(a, NULL, DYNAMIC_TYPE_BIGINT);
    return res;
}
#endif /* WOLFSSL_DH_EXTRA */

#if (defined(WOLFSSL_HAVE_MLDSA) && defined(WOLFSSL_MLDSA_PUBLIC_KEY) && \
     !defined(WOLFSSL_MLDSA_NO_ASN1) && defined(WC_ENABLE_ASYM_KEY_EXPORT) && \
     defined(WC_ENABLE_ASYM_KEY_IMPORT)) || \
    (defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT)) || \
    (defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT))
/* PrintPubKeyRaw is a helper function for wolfSSL_EVP_PKEY_print_public
 * to print a public key held as a single byte string.
 * Parameters:
 * out     bio to output dump data
 * keyType key OID sum, used for the name
 * pub     public key data
 * pubSz   public key data size
 * indent  the number of spaces for indent
 * Returns 1 on success, 0 on failure.
*/
static int PrintPubKeyRaw(WOLFSSL_BIO* out, int keyType, const byte* pub,
    word32 pubSz, int indent)
{
    const char* nameStr;
    int res;

    nameStr = wolfSSL_OBJ_nid2ln(oid2nid((word32)keyType, oidKeyType));
    res = nameStr != NULL;
    if (res == WOLFSSL_SUCCESS) {
        res = Indent(out, indent) >= 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = wolfSSL_BIO_write(out, nameStr, (int)XSTRLEN(nameStr)) > 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = wolfSSL_BIO_write(out, " Public-Key:\n", 13) > 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = Indent(out, indent) >= 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        /* print pub element */
        res = wolfSSL_BIO_write(out, "pub:\n", 5) > 0;
    }
    if (res == WOLFSSL_SUCCESS) {
        /* upper case */
        res = PrintHexWithColon(out, pub, (int)pubSz, indent + 4, 0);
    }

    return res;
}
#endif

#if defined(WOLFSSL_HAVE_MLDSA) && defined(WOLFSSL_MLDSA_PUBLIC_KEY) && \
    !defined(WOLFSSL_MLDSA_NO_ASN1) && defined(WC_ENABLE_ASYM_KEY_EXPORT) && \
    defined(WC_ENABLE_ASYM_KEY_IMPORT)
/* PrintPubKeyMlDsa is a helper function for wolfSSL_EVP_PKEY_print_public
 * to parse a DER format ML-DSA public key specified in the second parameter.
 * Parameters:
 * out     bio to output dump data
 * pkey    buffer holding public key data
 * pkeySz  public key data size
 * indent  the number of spaces for indent
 * pctx    context(not used)
 * Returns 1 on success, 0 on failure.
*/
static int PrintPubKeyMlDsa(WOLFSSL_BIO* out, const byte* pkey, int pkeySz,
    int indent, WOLFSSL_ASN1_PCTX* pctx)
{
    const byte* pub = NULL;
    word32  pubSz = 0;
    word32  inOutIdx = 0;
    int     keyType = ANONk;
    int     res = WOLFSSL_SUCCESS;
    (void)pctx;

    if (out == NULL || pkey == NULL || pkeySz <= 0) {
        return WOLFSSL_FAILURE;
    }

    /* the cached key is a SubjectPublicKeyInfo, its OID gives the level */
    if (DecodeAsymKeyPublic_Assign(pkey, &inOutIdx, (word32)pkeySz, &pub,
            &pubSz, &keyType) != 0) {
        res = WOLFSSL_FAILURE;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = keyType == ML_DSA_44k ||
              keyType == ML_DSA_65k ||
              keyType == ML_DSA_87k
        #ifdef WOLFSSL_MLDSA_FIPS204_DRAFT
              || keyType == DILITHIUM_LEVEL2k
              || keyType == DILITHIUM_LEVEL3k
              || keyType == DILITHIUM_LEVEL5k
        #endif
              ;
    }
    if (res == WOLFSSL_SUCCESS) {
        res = PrintPubKeyRaw(out, keyType, pub, pubSz, indent);
    }

    return res;
}
#endif /* WOLFSSL_HAVE_MLDSA && WOLFSSL_MLDSA_PUBLIC_KEY &&
        * !WOLFSSL_MLDSA_NO_ASN1 && WC_ENABLE_ASYM_KEY_EXPORT &&
        * WC_ENABLE_ASYM_KEY_IMPORT */

/* wolfSSL_EVP_PKEY_print_public parses the specified key then
 * outputs public key info in human readable format to the specified BIO.
 * White spaces of the same number which 'indent' gives, will be added to
 * each line to output and ignores pctx parameter.
 * Parameters:
 * out     bio to output dump data
 * pkey    buffer holding public key data
 * indent  the number of spaces for indent
 * pctx    context(not used)
 * Returns 1 on success, 0 or negative on error, -2 means specified key
 * algo is not supported.
 * Can handle RSA, ECC, DSA, DH and ML-DSA public keys.
 */
int wolfSSL_EVP_PKEY_print_public(WOLFSSL_BIO* out,
    const WOLFSSL_EVP_PKEY* pkey, int indent, WOLFSSL_ASN1_PCTX* pctx)
{
    int res;
#if !defined(NO_RSA) || defined(HAVE_ECC) || !defined(NO_DSA) || \
    defined(WOLFSSL_DH_EXTRA)
    int keybits;    /* bit length of the key */
#endif

    WOLFSSL_ENTER("wolfSSL_EVP_PKEY_print_public");

    if (pkey == NULL || out == NULL) {
        return 0;
    }
#if !defined(NO_RSA) || defined(HAVE_ECC) || !defined(NO_DSA) || \
    defined(WOLFSSL_DH_EXTRA) || \
    (defined(WOLFSSL_HAVE_MLDSA) && defined(WOLFSSL_MLDSA_PUBLIC_KEY) && \
     !defined(WOLFSSL_MLDSA_NO_ASN1) && defined(WC_ENABLE_ASYM_KEY_EXPORT) && \
     defined(WC_ENABLE_ASYM_KEY_IMPORT)) || \
    (defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT)) || \
    (defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT))
    if (indent < 0) {
        indent = 0;
    }
    if (indent > WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX) {
        indent = WOLFSSL_EVP_PKEY_PRINT_INDENT_MAX;
    }
#endif

    switch (pkey->type) {
        case WC_EVP_PKEY_RSA:

#if !defined(NO_RSA)
            keybits = wolfSSL_EVP_PKEY_bits((WOLFSSL_EVP_PKEY*)pkey);
            res     = PrintPubKeyRSA(
                        out,
                        (byte*)(pkey->pkey.ptr), /* buffer for pkey raw data */
                        pkey->pkey_sz,           /* raw pkey size */
                        indent,                  /* indent size */
                        keybits,                 /* bit length of the key */
                        pctx);                   /* not used */
#else
            res = WOLFSSL_UNKNOWN;       /* not supported algo */
#endif
            break;

        case WC_EVP_PKEY_EC:

#if defined(HAVE_ECC)
            keybits = wolfSSL_EVP_PKEY_bits((WOLFSSL_EVP_PKEY*)pkey);
            res     = PrintPubKeyEC(
                        out,
                        (byte*)(pkey->pkey.ptr),  /* buffer for pkey raw data */
                        pkey->pkey_sz,            /* raw pkey size */
                        indent,                   /* indent size */
                        keybits,                  /* bit length of the key */
                        pctx);                    /* not used */
#else
            res = WOLFSSL_UNKNOWN;       /* not supported algo */
#endif
            break;

        case WC_EVP_PKEY_DSA:

#if !defined(NO_DSA)
            keybits = wolfSSL_EVP_PKEY_bits((WOLFSSL_EVP_PKEY*)pkey);
            res     = PrintPubKeyDSA(
                        out,
                        (byte*)(pkey->pkey.ptr),  /* buffer for pkey raw data */
                        pkey->pkey_sz,            /* raw pkey size */
                        indent,                   /* indent size */
                        keybits,                  /* bit length of the key */
                        pctx);                    /* not used */
#else
            res = WOLFSSL_UNKNOWN;       /* not supported algo */
#endif
            break;

        case WC_EVP_PKEY_DH:

#if defined(WOLFSSL_DH_EXTRA)
            keybits = wolfSSL_EVP_PKEY_bits((WOLFSSL_EVP_PKEY*)pkey);
            res     = PrintPubKeyDH(
                        out,
                        (byte*)(pkey->pkey.ptr),  /* buffer for pkey raw data */
                        pkey->pkey_sz,            /* raw pkey size */
                        indent,                   /* indent size */
                        keybits,                  /* bit length of the key */
                        pctx);                    /* not used */
#else
            res = WOLFSSL_UNKNOWN;       /* not supported algo */
#endif
            break;

        case WC_EVP_PKEY_DILITHIUM:

#if defined(WOLFSSL_HAVE_MLDSA) && defined(WOLFSSL_MLDSA_PUBLIC_KEY) && \
    !defined(WOLFSSL_MLDSA_NO_ASN1) && defined(WC_ENABLE_ASYM_KEY_EXPORT) && \
    defined(WC_ENABLE_ASYM_KEY_IMPORT)
            res     = PrintPubKeyMlDsa(
                        out,
                        (byte*)(pkey->pkey.ptr),  /* buffer for pkey raw data */
                        pkey->pkey_sz,            /* raw pkey size */
                        indent,                   /* indent size */
                        pctx);                    /* not used */
#else
            res = WOLFSSL_UNKNOWN;       /* not supported algo */
#endif
            break;

#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT)
        case WC_EVP_PKEY_ED25519:
            if (pkey->ed25519 == NULL) {
                res = WOLFSSL_FAILURE;
            }
            else if (!pkey->ed25519->pubKeySet) {
                res = WOLFSSL_UNKNOWN;
            }
            else {
                res = PrintPubKeyRaw(out, ED25519k, pkey->ed25519->p,
                    ED25519_PUB_KEY_SIZE, indent);
            }
            break;
#endif

#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT)
        case WC_EVP_PKEY_ED448:
            if (pkey->ed448 == NULL) {
                res = WOLFSSL_FAILURE;
            }
            else if (!pkey->ed448->pubKeySet) {
                res = WOLFSSL_UNKNOWN;
            }
            else {
                res = PrintPubKeyRaw(out, ED448k, pkey->ed448->p,
                    ED448_PUB_KEY_SIZE, indent);
            }
            break;
#endif

        default:
            res = WOLFSSL_UNKNOWN;      /* not supported algo */
            break;
    }
    return res;
}
#endif /* OPENSSL_EXTRA && !NO_BIO */

int wolfSSL_EVP_get_hashinfo(const WOLFSSL_EVP_MD* evp,
    int* pHash, int* pHashSz)
{
    enum wc_HashType hash = WC_HASH_TYPE_NONE;
    int hashSz;

    if (XSTRLEN(evp) < 3) {
        /* do not try comparing strings if size is too small */
        return WOLFSSL_FAILURE;
    }

#ifndef NO_SHA
    if ((XSTRCMP("SHA", evp) == 0) || (XSTRCMP(WC_SN_sha1, evp) == 0)) {
        hash = WC_HASH_TYPE_SHA;
    } else
#endif
#ifdef WOLFSSL_SHA224
    if (XSTRCMP(WC_SN_sha224, evp) == 0) {
        hash = WC_HASH_TYPE_SHA224;
    } else
#endif
#ifndef NO_SHA256
    if (XSTRCMP(WC_SN_sha256, evp) == 0) {
        hash = WC_HASH_TYPE_SHA256;
    } else
#endif
#ifdef WOLFSSL_SHA384
    if (XSTRCMP(WC_SN_sha384, evp) == 0) {
        hash = WC_HASH_TYPE_SHA384;
    } else
#endif
#ifdef WOLFSSL_SHA512
    if (XSTRCMP(WC_SN_sha512, evp) == 0) {
        hash = WC_HASH_TYPE_SHA512;
    } else
#ifndef WOLFSSL_NOSHA512_224
    if (XSTRCMP(WC_SN_sha512_224, evp) == 0) {
        hash = WC_HASH_TYPE_SHA512_224;
    } else
#endif
#ifndef WOLFSSL_NOSHA512_256
    if (XSTRCMP(WC_SN_sha512_256, evp) == 0) {
        hash = WC_HASH_TYPE_SHA512_256;
    } else
#endif
#endif
#ifdef WOLFSSL_SHA3
#ifndef WOLFSSL_NOSHA3_224
    if (XSTRCMP(WC_SN_sha3_224, evp) == 0) {
        hash = WC_HASH_TYPE_SHA3_224;
    } else
#endif
#ifndef WOLFSSL_NOSHA3_256
    if (XSTRCMP(WC_SN_sha3_256, evp) == 0) {
        hash = WC_HASH_TYPE_SHA3_256;
    } else
#endif
#ifndef WOLFSSL_NOSHA3_384
    if (XSTRCMP(WC_SN_sha3_384, evp) == 0) {
        hash = WC_HASH_TYPE_SHA3_384;
    } else
#endif
#ifndef WOLFSSL_NOSHA3_512
    if (XSTRCMP(WC_SN_sha3_512, evp) == 0) {
        hash = WC_HASH_TYPE_SHA3_512;
    } else
#endif
#endif /* WOLFSSL_SHA3 */
#ifdef WOLFSSL_SM3
    if (XSTRCMP(WC_SN_sm3, evp) == 0) {
        hash = WC_HASH_TYPE_SM3;
    } else
#endif
#ifdef WOLFSSL_MD2
    if (XSTRCMP("MD2", evp) == 0) {
        hash = WC_HASH_TYPE_MD2;
    } else
#endif
#ifndef NO_MD4
    if (XSTRCMP(WC_SN_md4, evp) == 0) {
        hash = WC_HASH_TYPE_MD4;
    } else
#endif
#ifndef NO_MD5
    if (XSTRCMP(WC_SN_md5, evp) == 0) {
        hash = WC_HASH_TYPE_MD5;
    } else
#endif
    {
        if (XSTRNCMP("SHA", evp, 3) == 0) {
            WOLFSSL_MSG("Unknown SHA hash");
        }
        return WOLFSSL_FAILURE;
    }

    if (pHash)
        *pHash = hash;

    hashSz = wc_HashGetDigestSize(hash);
    if (pHashSz)
        *pHashSz = hashSz;

    if (hashSz < 0) {
        return WOLFSSL_FAILURE;
    }

    return WOLFSSL_SUCCESS;
}

/* Base64 encoding APIs */
#if defined(WOLFSSL_BASE64_ENCODE) || defined(WOLFSSL_BASE64_DECODE)

/*  wolfSSL_EVP_ENCODE_CTX_new allocates WOLFSSL_EVP_ENCODE_CTX
 *  Returns WOLFSSL_EVP_ENCODE_CTX structure on success, NULL on failure.
 */
struct WOLFSSL_EVP_ENCODE_CTX* wolfSSL_EVP_ENCODE_CTX_new(void)
{
    WOLFSSL_EVP_ENCODE_CTX* ctx = NULL;
    WOLFSSL_ENTER("wolfSSL_EVP_ENCODE_CTX_new");
    ctx = (WOLFSSL_EVP_ENCODE_CTX*)XMALLOC(sizeof(WOLFSSL_EVP_ENCODE_CTX),
             NULL, DYNAMIC_TYPE_OPENSSL );

    if (ctx != NULL) {
        XMEMSET(ctx, 0, sizeof(WOLFSSL_EVP_ENCODE_CTX) );
        ctx->heap = NULL;
        return ctx;
    }
    return NULL;
}
/*  wolfSSL_EVP_ENCODE_CTX_free frees specified WOLFSSL_EVP_ENCODE_CTX struct.
 */
void wolfSSL_EVP_ENCODE_CTX_free(WOLFSSL_EVP_ENCODE_CTX* ctx)
{
    WOLFSSL_ENTER("wolfSSL_EVP_ENCODE_CTX_free");
    if (ctx != NULL) {
        XFREE(ctx, ctx->heap, DYNAMIC_TYPE_OPENSSL);
    }
}
#endif /* WOLFSSL_BASE64_ENCODE || WOLFSSL_BASE64_DECODE */
#if defined(WOLFSSL_BASE64_ENCODE)

/* Assume that out has enough space */
int wolfSSL_EVP_EncodeBlock(unsigned char *out, const unsigned char *in,
                            int inLen)
{
    word32 ret = (word32)-1;
    WOLFSSL_ENTER("wolfSSL_EVP_EncodeBlock");

    if (out == NULL || in == NULL)
        return WOLFSSL_FATAL_ERROR;

    if (inLen < 0)
        return WOLFSSL_FATAL_ERROR;

    /* Reject lengths whose base64 output would overflow a positive int. This
     * also guards against reads far past the caller's input allocation. */
    if (inLen > (INT_MAX / 4) * 3)
        return WOLFSSL_FATAL_ERROR;

    if (Base64_Encode_NoNl(in, (word32)inLen, out, &ret) == 0)
        return (int)ret;
    else
        return WOLFSSL_FATAL_ERROR;
}

/* Assume that out has enough space */
int wolfSSL_EVP_DecodeBlock(unsigned char *out, const unsigned char *in,
                            int inLen)
{
    word32 ret = (word32)-1;
    WOLFSSL_ENTER("wolfSSL_EVP_DecodeBlock");

    if (out == NULL || in == NULL)
        return WOLFSSL_FATAL_ERROR;

    if (inLen < 0)
        return WOLFSSL_FATAL_ERROR;

    if (Base64_Decode(in, (word32)inLen, out, &ret) == 0)
        return (int)ret;
    else
        return WOLFSSL_FATAL_ERROR;

}

/*  wolfSSL_EVP_EncodeInit initializes specified WOLFSSL_EVP_ENCODE_CTX object
 *  for the subsequent wolfSSL_EVP_EncodeUpdate.
 */
void wolfSSL_EVP_EncodeInit(WOLFSSL_EVP_ENCODE_CTX* ctx)
{
    WOLFSSL_ENTER("wolfSSL_EVP_EncodeInit");

    /* clean up ctx */
    if (ctx != NULL) {
        ctx->remaining = 0;
        XMEMSET(ctx->data, 0, sizeof(ctx->data));
    }
}
/*  wolfSSL_EVP_EncodeUpdate encodes the input data in 48-byte units
 *  and outputs it to out. If less than 48 bytes of data remain, save it in
 *  ctx. The data given in the subsequent wolfSSL_EVP_EncodeUpdate
 *  is combined with the data stored in CTX and used for encoding.
 *  Returns 1 on success, 0 on error.
 */
int  wolfSSL_EVP_EncodeUpdate(WOLFSSL_EVP_ENCODE_CTX* ctx,
            unsigned char* out, int* outl, const unsigned char* in, int inl)
{
    int res;
    word32 outsz = 0;

    WOLFSSL_ENTER("wolfSSL_EVP_EncodeUpdate");

    if (ctx == NULL || out == NULL || in == NULL || outl == NULL)
        return 0;

    *outl = 0;

    if (inl < 0)
        return 0;

    /* Reject lengths whose base64 output would overflow a positive int. This
     * also guards against reads far past the caller's input allocation. */
    if (inl > (INT_MAX / (BASE64_ENCODE_RESULT_BLOCK_SIZE + 1)) *
            BASE64_ENCODE_BLOCK_SIZE)
        return 0;

    /* if the remaining data exists in the ctx, add input data to them
     * to create a block(48bytes) for encoding
     */
    if (ctx->remaining > 0 && inl > 0) {
        int cpysz = (int)min(
            (word32)(BASE64_ENCODE_BLOCK_SIZE - ctx->remaining), (word32)inl);
        XMEMCPY(ctx->data + ctx->remaining, in, (size_t)cpysz);
        ctx->remaining += cpysz;
        in             += cpysz;
        inl            -= cpysz;

        /* check if a block for encoding exists in ctx.data, if so encode it */
        if (ctx->remaining >= BASE64_ENCODE_BLOCK_SIZE) {
            /* Base64_Encode asks the out buff size via the 4th param*/
            outsz = BASE64_ENCODE_RESULT_BLOCK_SIZE + 1;
            res = Base64_Encode(ctx->data, BASE64_ENCODE_BLOCK_SIZE, out,
                &outsz);
            if (res == 0) {
                ctx->remaining = 0;
                *outl = (int)outsz;
            }
            else
                return 0;   /* return with error */
        }
        else {
            /* could not create a block */
            *outl = 0;
            return  1;
        }
    }
    /* Here, there is no data left in ctx, so try processing the data of
     * the specified input data.
     */

    while (inl >= BASE64_ENCODE_BLOCK_SIZE) {
        outsz = BASE64_ENCODE_RESULT_BLOCK_SIZE + 1;/* 64 byte and one for LF*/
        res = Base64_Encode(in, BASE64_ENCODE_BLOCK_SIZE,out,&outsz);
        if (res == 0) {
            in    += BASE64_ENCODE_BLOCK_SIZE;
            inl   -= BASE64_ENCODE_BLOCK_SIZE;
            out   += outsz;
            *outl += (int)outsz;
        }
        else {
            *outl = 0;
            return  0;
        }
    }

    /* if remaining data exists, copy them into ctx for the next call*/
    if (inl > 0) {
        XMEMSET(ctx->data, 0, sizeof(ctx->data));
        XMEMCPY(ctx->data, in, (size_t)inl);
        ctx->remaining = inl;
    }

    return 1;   /* returns 1 on success, 0 on error */
}
/*  wolfSSL_EVP_EncodeFinal encodes data in ctx and outputs to out.
 */
void wolfSSL_EVP_EncodeFinal(WOLFSSL_EVP_ENCODE_CTX* ctx,
                unsigned char* out, int* outl)
{
    word32 outsz = 0;
    int res;

    WOLFSSL_ENTER("wolfSSL_EVP_EncodeFinal");

    if (outl == NULL)
        return;

    if (ctx == NULL || out == NULL) {
        *outl = 0;
        return;
    }
    if (ctx->remaining >= BASE64_ENCODE_RESULT_BLOCK_SIZE) {
        *outl = 0;
        return;
    }
    /* process remaining data in ctx */
    outsz = BASE64_ENCODE_RESULT_BLOCK_SIZE + 1; /* 64 byte and one for LF*/
    res = Base64_Encode(ctx->data, (word32)ctx->remaining, out, &outsz);
    if (res == 0)
        *outl = (int)outsz;
    else
        *outl = 0;

    ctx->remaining = 0;
    XMEMSET(ctx->data, 0, sizeof(ctx->data));

    return;
}
#endif /* WOLFSSL_BASE64_ENCODE */
#if defined(WOLFSSL_BASE64_DECODE)

/*  wolfSSL_EVP_DecodeInit initializes specified WOLFSSL_EVP_ENCODE_CTX struct
 *  for subsequent wolfSSL_EVP_DecodeUpdate.
 */
void wolfSSL_EVP_DecodeInit(WOLFSSL_EVP_ENCODE_CTX* ctx)
{
    WOLFSSL_ENTER("wolfSSL_EVP_DecodeInit");
    /* clean up ctx */
    if (ctx != NULL) {
        ctx->remaining = 0;
        XMEMSET(ctx->data, 0, sizeof(ctx->data));
    }
}
/*  wolfSSL_EVP_DecodeUpdate encodes the input data in 4-byte units
 *  and outputs it to out. If less than 4 bytes of data remain, save it in
 *  ctx. The data given in the subsequent wolfSSL_EVP_DecodeUpdate
 *  is combined with the data stored in CTX and used for decoding.
 *  Returns 1 or 0 on success, -1 on error. Return value 0 indicates that
 *  clients should call wolfSSL_EVP_DecodeFinal as next call.
 */
int  wolfSSL_EVP_DecodeUpdate(WOLFSSL_EVP_ENCODE_CTX* ctx,
            unsigned char* out, int* outl, const unsigned char* in, int inl)
{
    word32 outsz = 0;
    word32 j = 0;
    word32 inLen;
    int    res;
    int    pad = 0;
    int    i;
    unsigned char c;
    int pad3 = 0;
    int pad4 = 0;
    byte e[4];

    WOLFSSL_ENTER("wolfSSL_EVP_DecodeUpdate");

    if (outl == NULL)
        return -1;

    if (ctx == NULL || out == NULL || in == NULL || inl < 0) {
        *outl = 0;
        return -1;
    }

    if (inl == 0) {
        *outl = 0;
        return 1;
    }

    inLen = (word32)inl;
    *outl = 0;

    /* if the remaining data exist in the ctx, add input data to them to create
    a block(4bytes) for decoding*/
    if (ctx->remaining > 0 && inl > 0) {

        int cpySz = (int)min(
            (word32)(BASE64_DECODE_BLOCK_SIZE - ctx->remaining), (word32)inl);

        for ( i = 0; cpySz > 0 && inLen > 0; i++) {
            if (Base64_SkipNewline(in, &inLen, &j) == WC_NO_ERR_TRACE(ASN_INPUT_E)) {
                return -1;  /* detected an illegal char in input */
            }
            c = in[j++];

            if (c == '=')
                pad = 1;

            *(ctx->data + ctx->remaining + i) = c;
            inLen--;
            cpySz--;
        }

        outsz = sizeof(ctx->data);
        res = Base64_Decode( ctx->data, BASE64_DECODE_BLOCK_SIZE, out, &outsz);
        if (res == 0) {
            *outl += (int)outsz;
            out   += outsz;

            ctx->remaining = 0;
            XMEMSET(ctx->data, 0, sizeof(ctx->data));
        }
        else {
            *outl = 0;
            return -1;   /* return with error */
        }
    }

    /* Base64_Decode is not a streaming process, so it processes
     * the input data and exits. If a line break or whitespace
     * character is found in the input data, it will be skipped,
     * but if the end point of the input data is reached as a result,
     * Base64_Decode will stop processing there. The data cleansing is
     * required before Base64_Decode so that the processing does not
     * stop within 4 bytes, which is the unit of Base64 decoding processing.
     * The logic that exists before calling Base64_Decode in a While Loop is
     * a data cleansing process that removes line breaks and whitespace.
     */
    while (inLen > 3) {
        if ((res = Base64_SkipNewline(in, &inLen, &j)) != 0) {
            if (res == WC_NO_ERR_TRACE(BUFFER_E)) {
                break;
            }
            else {
                *outl = 0;
                return -1;
            }
        }
        e[0] = in[j++];
        if (e[0] == '\0') {
            /* a NUL byte ends the input, nothing is left to buffer */
            inLen = 0;
            break;
        }
        inLen--;
        if ((res = Base64_SkipNewline(in, &inLen, &j)) != 0) {
            if (res == WC_NO_ERR_TRACE(BUFFER_E)) {
                break;
            }
            else {
                *outl = 0;
                return -1;
            }
        }
        e[1] = in[j++];
        inLen--;
        if ((res = Base64_SkipNewline(in, &inLen, &j)) != 0) {
            if (res == WC_NO_ERR_TRACE(BUFFER_E)) {
                break;
            }
            else {
                *outl = 0;
                return -1;
            }
        }
        e[2] = in[j++];
        inLen--;
        if ((res = Base64_SkipNewline(in, &inLen, &j)) != 0) {
            if (res == WC_NO_ERR_TRACE(BUFFER_E)) {
                break;
            }
            else {
                *outl = 0;
                return -1;
            }
        }
        e[3] = in[j++];
        inLen--;

        if (e[0] == '=')
            pad = 1;
        if (e[1] == '=')
            pad = 1;
        if (e[2] == '=') {
            pad = 1;
            pad3 = 1;
        }
        if (e[3] == '=') {
            pad = 1;
            pad4 = 1;
        }
        if (pad3 && !pad4) {
            *outl = 0;
            return -1;
        }

        /* decode four bytes */
        outsz = sizeof(ctx->data);
        res = Base64_Decode( e, BASE64_DECODE_BLOCK_SIZE, out, &outsz);
        if (res < 0) {
            *outl = 0;
            return -1;
        }

        *outl += (int)outsz;
        out   += outsz;
    }
    /* copy left data to ctx */
    if (inLen > 0) {

        XMEMSET(ctx->data, 0, sizeof(ctx->data));

        i = 0;
        while (inLen > 0) {
            c = in[j++];
            if (c== '\n' || c == '\r' || c == ' ') {
                inLen--;
                continue;
            }
            if (c == '=') {
                pad = 1;
            }
            if (i >= BASE64_DECODE_BLOCK_SIZE) {
                /* More leftover data than one decode block can hold. The loops
                 * above leave at most a partial block behind, so this is a
                 * bound on the buffer and not a reachable input error. */
                XMEMSET(ctx->data, 0, sizeof(ctx->data));
                ctx->remaining = 0;
                *outl = 0;
                return -1;
            }
            ctx->data[i++] = c;
            ctx->remaining++;
            inLen--;
        }

        if (pad)
            return 0;   /* indicates that clients should call DecodeFinal */
        else
            return 1;

    }
    /* If the last data is '\n', remove it */
    if (j > 0) {
        c = in[j - 1];
        if (c == '\n' && (j > 1)) {
            c = (in[j - 2]);
            if (c == '=')
                return 0;
            else
                return 1;
        } else if (c == '\n') {
            return 1;
        }
        if (c == '=')
            return 0;
        else
            return 1;
    }

    /* j == 0 */
    return 1;
}
/*  wolfSSL_EVP_DecodeFinal decode remaining data in ctx
 *  to outputs to out.
 *  Returns 1 on success, -1 on failure.
 */
int  wolfSSL_EVP_DecodeFinal(WOLFSSL_EVP_ENCODE_CTX* ctx,
                unsigned char* out, int* outl)
{
    word32 outsz = 0;
    word32 inLen;
    word32 j = 0;

    WOLFSSL_ENTER("wolfSSL_EVP_DecodeFinal");

    if (outl == NULL)
        return -1;

    if (ctx == NULL || out == NULL ) {
        *outl = 0;
        return -1;
    }

    if (ctx->remaining > 0) {
        int res;

        inLen = (word32)ctx->remaining;
        if ((res = Base64_SkipNewline(ctx->data, &inLen, &j)) != 0) {
            *outl = 0;
            if (res == WC_NO_ERR_TRACE(BUFFER_E)) {
                /* means no valid data to decode in buffer */
                return  1; /* returns as success with no output */
            }
            else
                return -1;
        }


        outsz = (word32)ctx->remaining;
        res = Base64_Decode(ctx->data, (word32)ctx->remaining, out, &outsz);
        if (res == 0) {
            *outl = (int)outsz;
            return 1;
        }
        else {
            *outl = 0;
            return -1;
        }
    }
    else {
        *outl = 0;
        return 1;
    }
}
#endif /* WOLFSSL_BASE64_DECODE */

#endif /* OPENSSL_EXTRA || OPENSSL_EXTRA_X509_SMALL */

#endif /* WOLFSSL_EVP_INCLUDED */
