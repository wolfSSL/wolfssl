/* wc_encrypt.c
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

#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/des3.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/rc2.h>
#include <wolfssl/wolfcrypt/arc4.h>
#include <wolfssl/wolfcrypt/wc_encrypt.h>
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    #include <wolfssl/wolfcrypt/fips_test.h>
#endif
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/coding.h>
#include <wolfssl/wolfcrypt/pwdbased.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#if !defined(NO_AES) && defined(HAVE_AES_CBC)
#ifdef HAVE_AES_DECRYPT
int wc_AesCbcDecryptWithKey(byte* out, const byte* in, word32 inSz,
                                  const byte* key, word32 keySz, const byte* iv)
{
    int  ret = 0;
    WC_DECLARE_VAR(aes, Aes, 1, 0);

    if (out == NULL || in == NULL || key == NULL || iv == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    aes = WC_ALLOC_AES(NULL);
    if (aes == NULL)
        return MEMORY_E;
#endif

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_AesSetKey(aes, key, keySz, iv, AES_DECRYPTION);
        if (ret == 0)
            ret = wc_AesCbcDecrypt(aes, out, in, inSz);

        wc_AesFree(aes);
    }

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    WC_FREE_AES(aes, NULL);
#endif

    return ret;
}
#endif /* HAVE_AES_DECRYPT */

int wc_AesCbcEncryptWithKey(byte* out, const byte* in, word32 inSz,
                            const byte* key, word32 keySz, const byte* iv)
{
    int  ret = 0;
    WC_DECLARE_VAR(aes, Aes, 1, 0);

    if (out == NULL || in == NULL || key == NULL || iv == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    aes = WC_ALLOC_AES(NULL);
    if (aes == NULL)
        return MEMORY_E;
#endif

    ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_AesSetKey(aes, key, keySz, iv, AES_ENCRYPTION);
        if (ret == 0)
            ret = wc_AesCbcEncrypt(aes, out, in, inSz);

        wc_AesFree(aes);
    }

#ifdef WC_DECLARE_VAR_IS_HEAP_ALLOC
    WC_FREE_AES(aes, NULL);
#endif

    return ret;
}
#endif /* !NO_AES && HAVE_AES_CBC */


#if !defined(NO_DES3) && !defined(WOLFSSL_TI_CRYPT)
int wc_Des_CbcEncryptWithKey(byte* out, const byte* in, word32 sz,
                             const byte* key, const byte* iv)
{
    int ret  = 0;
    WC_DECLARE_VAR(des, Des, 1, 0);

    if (out == NULL || in == NULL || key == NULL) {
        return BAD_FUNC_ARG;
    }

    WC_ALLOC_VAR_EX(des, Des, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    ret = wc_Des_SetKey(des, key, iv, DES_ENCRYPTION);
    if (ret == 0)
        ret = wc_Des_CbcEncrypt(des, out, in, sz);

    WC_FREE_VAR_EX(des, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

int wc_Des_CbcDecryptWithKey(byte* out, const byte* in, word32 sz,
                             const byte* key, const byte* iv)
{
    int ret  = 0;
    WC_DECLARE_VAR(des, Des, 1, 0);

    if (out == NULL || in == NULL || key == NULL) {
        return BAD_FUNC_ARG;
    }

    WC_ALLOC_VAR_EX(des, Des, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    ret = wc_Des_SetKey(des, key, iv, DES_DECRYPTION);
    if (ret == 0)
        ret = wc_Des_CbcDecrypt(des, out, in, sz);

    WC_FREE_VAR_EX(des, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}


int wc_Des3_CbcEncryptWithKey(byte* out, const byte* in, word32 sz,
                              const byte* key, const byte* iv)
{
    int ret    = 0;
    WC_DECLARE_VAR(des3, Des3, 1, 0);

    WC_ALLOC_VAR_EX(des3, Des3, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    ret = wc_Des3Init(des3, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_Des3_SetKey(des3, key, iv, DES_ENCRYPTION);
        if (ret == 0)
            ret = wc_Des3_CbcEncrypt(des3, out, in, sz);
        wc_Des3Free(des3);
    }

    WC_FREE_VAR_EX(des3, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}


int wc_Des3_CbcDecryptWithKey(byte* out, const byte* in, word32 sz,
                              const byte* key, const byte* iv)
{
    int ret    = 0;
    WC_DECLARE_VAR(des3, Des3, 1, 0);

    WC_ALLOC_VAR_EX(des3, Des3, 1, NULL, DYNAMIC_TYPE_TMP_BUFFER,
        return MEMORY_E);

    ret = wc_Des3Init(des3, NULL, INVALID_DEVID);
    if (ret == 0) {
        ret = wc_Des3_SetKey(des3, key, iv, DES_DECRYPTION);
        if (ret == 0)
            ret = wc_Des3_CbcDecrypt(des3, out, in, sz);
        wc_Des3Free(des3);
    }

    WC_FREE_VAR_EX(des3, NULL, DYNAMIC_TYPE_TMP_BUFFER);

    return ret;
}

#endif /* !NO_DES3 */


#if !defined(NO_ASN) && defined(WOLFSSL_ENCRYPTED_KEYS)

int wc_BufferKeyDecrypt(EncryptedInfo* info, byte* der, word32 derSz,
    const byte* password, int passwordSz, int hashType)
{
    int ret = 0;
#if defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING) || \
    (FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
     !defined(FIPS_NO_WRAPPERS))
    int svcIndication = 0;
#endif
    WC_DECLARE_VAR(key, byte, WC_MAX_SYM_KEY_SIZE, 0);

    (void)derSz;
    (void)passwordSz;
    (void)hashType;

    if (der == NULL || password == NULL || info == NULL || info->keySz == 0 ||
            info->keySz > WC_MAX_SYM_KEY_SIZE) {
        return BAD_FUNC_ARG;
    }

    /* use file's salt for key derivation, hex decode first */
    if (Base16_Decode(info->iv, info->ivSz, info->iv, &info->ivSz) != 0) {
        WOLFSSL_ERROR_VERBOSE(BUFFER_E);
        return BUFFER_E;
    }
    if (info->ivSz < PKCS5_SALT_SZ) {
        WOLFSSL_ERROR_VERBOSE(BUFFER_E);
        return BUFFER_E;
    }

    WC_ALLOC_VAR_EX(key, byte, WC_MAX_SYM_KEY_SIZE, NULL,
        DYNAMIC_TYPE_SYMMETRIC_KEY, return MEMORY_E);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("wc_BufferKeyDecrypt key", key, WC_MAX_SYM_KEY_SIZE);
#endif

    (void)XMEMSET(key, 0, WC_MAX_SYM_KEY_SIZE);

#ifndef NO_PWDBASED
    ret = wc_PBKDF1(key, password, passwordSz, info->iv, PKCS5_SALT_SZ, 1,
                                        (int)info->keySz, hashType);
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    /* PBKDF1 is not an approved KDF (SP 800-132 approves PBKDF2 only): the
     * key is derived with the indication, and this never-approved public
     * service re-delivers it at return. */
    if (ret == WC_FIPS_SERVICE_INDICATION) {
        svcIndication = ret;
        ret = 0;
    }
#elif FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
    !defined(FIPS_NO_WRAPPERS)
    /* The same, through the v7.x service layer. */
    if (ret == WC_FIPS_NOT_APPROVED) {
        svcIndication = ret;
        ret = 0;
    }
#endif
#else
    ret = NOT_COMPILED_IN;
#endif

    if (ret == 0) {
        switch (info->cipherType) {
        case WC_CIPHER_DES:
#ifndef NO_DES3
            ret = wc_Des_CbcDecryptWithKey(der, der, derSz, key, info->iv);
#else
            ret = NOT_COMPILED_IN;
#endif
            break;
        case WC_CIPHER_DES3:
#ifndef NO_DES3
            ret = wc_Des3_CbcDecryptWithKey(der, der, derSz, key, info->iv);
#else
            ret = NOT_COMPILED_IN;
#endif
            break;
        case WC_CIPHER_AES_CBC:
#if !defined(NO_AES) && defined(HAVE_AES_CBC) && defined(HAVE_AES_DECRYPT)
            ret = wc_AesCbcDecryptWithKey(der, der, derSz, key, info->keySz,
                info->iv);
#else
            ret = NOT_COMPILED_IN;
#endif /* !NO_AES && HAVE_AES_CBC && HAVE_AES_DECRYPT */
            break;
        default:
            ret = ALGO_ID_E;
            break;
        }
    }

    ForceZero(key, WC_MAX_SYM_KEY_SIZE);
#ifdef WOLFSSL_SMALL_STACK
    XFREE(key, NULL, DYNAMIC_TYPE_SYMMETRIC_KEY);
#elif defined(WOLFSSL_CHECK_MEM_ZERO)
    wc_MemZero_Check(key, WC_MAX_SYM_KEY_SIZE);
#endif

#if defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING) || \
    (FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
     !defined(FIPS_NO_WRAPPERS))
    if ((ret == 0) && (svcIndication != 0))
        ret = svcIndication;
#endif

    return ret;
}

int wc_BufferKeyEncrypt(EncryptedInfo* info, byte* der, word32 derSz,
    const byte* password, int passwordSz, int hashType)
{
    int ret = 0;
#if defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING) || \
    (FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
     !defined(FIPS_NO_WRAPPERS))
    int svcIndication = 0;
#endif
    WC_DECLARE_VAR(key, byte, WC_MAX_SYM_KEY_SIZE, 0);

    (void)derSz;
    (void)passwordSz;
    (void)hashType;

    if (der == NULL || password == NULL || info == NULL || info->keySz == 0 ||
            info->keySz > WC_MAX_SYM_KEY_SIZE || info->ivSz < PKCS5_SALT_SZ) {
        return BAD_FUNC_ARG;
    }

    WC_ALLOC_VAR_EX(key, byte, WC_MAX_SYM_KEY_SIZE, NULL,
        DYNAMIC_TYPE_SYMMETRIC_KEY, return MEMORY_E);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(key, 0xff, WC_MAX_SYM_KEY_SIZE);
    wc_MemZero_Add("wc_BufferKeyEncrypt key", key, WC_MAX_SYM_KEY_SIZE);
#endif

    (void)XMEMSET(key, 0, WC_MAX_SYM_KEY_SIZE);

#ifndef NO_PWDBASED
    ret = wc_PBKDF1(key, password, passwordSz, info->iv, PKCS5_SALT_SZ, 1,
                                        (int)info->keySz, hashType);
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    /* PBKDF1 is not an approved KDF (SP 800-132 approves PBKDF2 only): the
     * key is derived with the indication, and this never-approved public
     * service re-delivers it at return. */
    if (ret == WC_FIPS_SERVICE_INDICATION) {
        svcIndication = ret;
        ret = 0;
    }
#elif FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
    !defined(FIPS_NO_WRAPPERS)
    /* The same, through the v7.x service layer. */
    if (ret == WC_FIPS_NOT_APPROVED) {
        svcIndication = ret;
        ret = 0;
    }
#endif
#else
    ret = NOT_COMPILED_IN;
#endif

    if (ret == 0) {
        switch (info->cipherType) {
        case WC_CIPHER_DES:
#ifndef NO_DES3
            ret = wc_Des_CbcEncryptWithKey(der, der, derSz, key, info->iv);
#else
            ret = NOT_COMPILED_IN;
#endif
            break;
        case WC_CIPHER_DES3:
#ifndef NO_DES3
            ret = wc_Des3_CbcEncryptWithKey(der, der, derSz, key, info->iv);
#else
            ret = NOT_COMPILED_IN;
#endif
            break;
        case WC_CIPHER_AES_CBC:
#if !defined(NO_AES) && defined(HAVE_AES_CBC)
            ret = wc_AesCbcEncryptWithKey(der, der, derSz, key, info->keySz,
                info->iv);
#else
            ret = NOT_COMPILED_IN;
#endif /* !NO_AES && HAVE_AES_CBC */
            break;
        default:
            ret = ALGO_ID_E;
            break;
        }
    }

    ForceZero(key, WC_MAX_SYM_KEY_SIZE);
#ifdef WOLFSSL_SMALL_STACK
    XFREE(key, NULL, DYNAMIC_TYPE_SYMMETRIC_KEY);
#elif defined(WOLFSSL_CHECK_MEM_ZERO)
    wc_MemZero_Check(key, WC_MAX_SYM_KEY_SIZE);
#endif

#if defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING) || \
    (FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
     !defined(FIPS_NO_WRAPPERS))
    if ((ret == 0) && (svcIndication != 0))
        ret = svcIndication;
#endif

    return ret;
}

#endif /* !NO_ASN && WOLFSSL_ENCRYPTED_KEYS */


#if !defined(NO_PWDBASED) && !defined(NO_ASN)

#if defined(HAVE_PKCS8) || defined(HAVE_PKCS12)
/* Decrypt/Encrypt input in place from parameters based on id
 *
 * returns a negative value on fail case
 */
int wc_CryptKey(const char* password, int passwordSz, const byte* salt,
                      int saltSz, int iterations, int id, byte* input,
                      int length, int version, byte* cbcIv, int enc, int shaOid)
{
    int typeH = WC_HASH_TYPE_NONE;
    word32 derivedLen = 0;
    int ret = 0;
    WC_DECLARE_VAR(key, byte, PKCS_MAX_KEY_SIZE, 0);

    (void)input;
    (void)length;
    (void)enc;

    WOLFSSL_ENTER("wc_CryptKey");

    if (password == NULL || salt == NULL || input == NULL)
        return BAD_FUNC_ARG;

    if (length < 0)
        return BAD_LENGTH_E;

    switch (id) {
    #ifndef NO_DES3
        #ifndef NO_MD5
        case PBE_MD5_DES:
            typeH = WC_MD5;
            derivedLen = 16;           /* may need iv for v1.5 */
            break;
        #endif
        #ifndef NO_SHA
        case PBE_SHA1_DES:
            typeH = WC_SHA;
            derivedLen = 16;           /* may need iv for v1.5 */
            break;
        #endif /* !NO_SHA */
        #if !defined(NO_SHA) || !defined(NO_SHA256)
        case PBE_SHA1_DES3:
            switch (shaOid) {
            #ifndef NO_SHA256
                case HMAC_SHA256_OID:
                    typeH = WC_SHA256;
                    derivedLen = 32;
                    break;
            #endif
            #ifndef NO_SHA
                default:
                    typeH = WC_SHA;
                    derivedLen = 32;           /* may need iv for v1.5 */
                    break;
            #endif
            }
        break;
        #endif
    #endif /* !NO_DES3 */
    #if !defined(NO_SHA) && !defined(NO_RC4)
        case PBE_SHA1_RC4_128:
            typeH = WC_SHA;
            derivedLen = 16;
            break;
    #endif
    #if defined(WOLFSSL_AES_256)
        case PBE_AES256_CBC:
            switch(shaOid) {
            #ifndef NO_SHA256
                case HMAC_SHA256_OID:
                    typeH = WC_SHA256;
                    derivedLen = 32;
                    break;
            #endif
            #ifndef NO_SHA
                default:
                    typeH = WC_SHA;
                    derivedLen = 32;
                    break;
            #endif
            }
            break;
    #endif /* WOLFSSL_AES_256 && !NO_SHA */
    #if defined(WOLFSSL_AES_128)
        case PBE_AES128_CBC:
            switch(shaOid) {
            #ifndef NO_SHA256
                case HMAC_SHA256_OID:
                    typeH = WC_SHA256;
                    derivedLen = 16;
                    break;
            #endif
            #ifndef NO_SHA
                default:
                    typeH = WC_SHA;
                    derivedLen = 16;
                    break;
            #endif
            }
            break;
    #endif /* WOLFSSL_AES_128 && !NO_SHA */
    #ifdef WC_RC2
        case PBE_SHA1_40RC2_CBC:
            typeH = WC_SHA;
            derivedLen = 5;
            break;
    #endif
        default:
            WOLFSSL_MSG("Unknown/Unsupported encrypt/decrypt id");
            (void)shaOid;
            ret = ALGO_ID_E;
            WOLFSSL_ERROR_VERBOSE(ret);
    }

    #ifdef WOLFSSL_SMALL_STACK
    if (ret == 0) {
        key = (byte*)XMALLOC(PKCS_MAX_KEY_SIZE, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        if (key == NULL)
            ret = MEMORY_E;
    }
    #endif

    if (ret == 0) {
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        XMEMSET(key, 0xff, PKCS_MAX_KEY_SIZE);
        wc_MemZero_Add("wc_CryptKey key", key, PKCS_MAX_KEY_SIZE);
    #endif

        switch (version) {
    #if defined(HAVE_PBKDF2) && !defined(NO_HMAC)
            case PKCS5v2:
                PRIVATE_KEY_UNLOCK();
                ret = wc_PBKDF2(key, (const byte*)password, passwordSz,
                                salt, saltSz, iterations, (int)derivedLen, typeH);
                PRIVATE_KEY_LOCK();
            #ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
                /* Key is derived; a salt under 128 bits is the expected
                 * indication (SP 800-132 sec 5.1). Any other one fails. */
                if (ret == WC_FIPS_SERVICE_INDICATION && saltSz < 16)
                    ret = 0;
                else if (ret == WC_FIPS_SERVICE_INDICATION) {
                    ret = FIPS_UNAPPROVED_E;
                    WOLFSSL_ERROR_VERBOSE(ret);
                }
            #elif FIPS_VERSION3_GE(7,0,0) && \
                defined(WC_HAVE_FIPS_INDICATOR) && \
                !defined(FIPS_NO_WRAPPERS)
                /* The same, through the v7.x service layer. */
                if (ret == WC_FIPS_NOT_APPROVED && saltSz < 16)
                    ret = 0;
                else if (ret == WC_FIPS_NOT_APPROVED) {
                    ret = FIPS_UNAPPROVED_E;
                    WOLFSSL_ERROR_VERBOSE(ret);
                }
            #endif
                break;
    #endif
    #if !defined(NO_MD5) || !defined(NO_SHA)
            case PKCS5:
                ret = wc_PBKDF1(key, (const byte*)password, passwordSz,
                                salt, saltSz, iterations, (int)derivedLen, typeH);
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
                /* PBKDF1: derived, with the expected indication (not an
                 * approved KDF; SP 800-132 approves PBKDF2 only). */
                WC_FIPS_SERVICE_ABSORB(ret);
#elif FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
    !defined(FIPS_NO_WRAPPERS)
                /* The same, through the v7.x service layer. */
                if (ret == WC_FIPS_NOT_APPROVED)
                    ret = 0;
#endif
                break;
    #endif
    #ifdef HAVE_PKCS12
            case PKCS12v1:
            {
                int  i, idx = 0;
                byte unicodePasswd[MAX_UNICODE_SZ];

                if (passwordSz < 0 ||
                    passwordSz >= MAX_UNICODE_SZ ||
                   (passwordSz * 2 + 2) > MAX_UNICODE_SZ) {
                    ret = UNICODE_SIZE_E;
                    break;
                }

                for (i = 0; i < passwordSz; i++) {
                    unicodePasswd[idx++] = 0x00;
                    unicodePasswd[idx++] = (byte)password[i];
                }
                /* add trailing NULL */
                unicodePasswd[idx++] = 0x00;
                unicodePasswd[idx++] = 0x00;

                ret =  wc_PKCS12_PBKDF(key, unicodePasswd, idx, salt, saltSz,
                                    iterations, (int)derivedLen, typeH, 1);
                if (ret < 0) {
                    ForceZero(unicodePasswd, MAX_UNICODE_SZ);
                    break;
                }
                if (id != PBE_SHA1_RC4_128) {
                    i = ret;
                    ret = wc_PKCS12_PBKDF(cbcIv, unicodePasswd, idx, salt,
                                    saltSz, iterations, 8, typeH, 2);
                    if (ret < 0) {
                        ForceZero(unicodePasswd, MAX_UNICODE_SZ);
                        break;
                    }
                    ret += i;
                }
                ForceZero(unicodePasswd, MAX_UNICODE_SZ);
                break;
            }
    #endif /* HAVE_PKCS12 */
            default:
                WOLFSSL_MSG("Unknown/Unsupported PKCS version");
                ret = ALGO_ID_E;
                WOLFSSL_ERROR_VERBOSE(ret);
        } /* switch (version) */
    }

    if (ret == 0) {
        switch (id) {
    #ifndef NO_DES3
        #if !defined(NO_SHA) || !defined(NO_MD5)
            case PBE_MD5_DES:
            case PBE_SHA1_DES:
            {
                Des    des;
                byte*  desIv = key + 8;

                if (version == PKCS5v2 || version == PKCS12v1)
                    desIv = cbcIv;

                if (enc) {
                    ret = wc_Des_SetKey(&des, key, desIv, DES_ENCRYPTION);
                }
                else {
                    ret = wc_Des_SetKey(&des, key, desIv, DES_DECRYPTION);
                }
                if (ret == 0) {
                    if (enc) {
                        ret = wc_Des_CbcEncrypt(&des, input, input,
                            (word32)length);
                    }
                    else {
                        ret = wc_Des_CbcDecrypt(&des, input, input,
                            (word32)length);
                    }
                }
                ForceZero(&des, sizeof(Des));
                break;
            }
        #endif /* !NO_SHA || !NO_MD5 */

        #ifndef NO_SHA
            case PBE_SHA1_DES3:
            {
                Des3   des;
                byte*  desIv = key + 24;

                if (version == PKCS5v2 || version == PKCS12v1)
                    desIv = cbcIv;

                ret = wc_Des3Init(&des, NULL, INVALID_DEVID);
                if (ret != 0) {
                    break;
                }
                if (enc) {
                    ret = wc_Des3_SetKey(&des, key, desIv, DES_ENCRYPTION);
                }
                else {
                    ret = wc_Des3_SetKey(&des, key, desIv, DES_DECRYPTION);
                }
                if (ret == 0) {
                    if (enc) {
                        ret = wc_Des3_CbcEncrypt(&des, input, input, (word32)length);
                    }
                    else {
                        ret = wc_Des3_CbcDecrypt(&des, input, input, (word32)length);
                    }
                }
                wc_Des3Free(&des);
                break;
            }
        #endif /* !NO_SHA */
    #endif
    #if !defined(NO_RC4) && !defined(NO_SHA)
            case PBE_SHA1_RC4_128:
            {
                Arc4    dec;

                ret = wc_Arc4SetKey(&dec, key, derivedLen);
                if (ret == 0) {
                    ret = wc_Arc4Process(&dec, input, input, (word32)length);
                }
                ForceZero(&dec, sizeof(Arc4));
                break;
            }
    #endif
    #if !defined(NO_AES) && defined(HAVE_AES_CBC) && \
        (defined(WOLFSSL_AES_256) || defined(WOLFSSL_AES_128))
        #ifdef WOLFSSL_AES_256
            case PBE_AES256_CBC:
        #endif /* WOLFSSL_AES_256 */
        #ifdef WOLFSSL_AES_128
            case PBE_AES128_CBC:
        #endif /* WOLFSSL_AES_128 */
            {
                int free_aes;

            #ifdef WOLFSSL_SMALL_STACK
                Aes *aes;
                aes = WC_ALLOC_AES(NULL);
                if (aes == NULL) {
                    ret = MEMORY_E;
                    break;
                }
            #else
                Aes aes[1];
            #endif
                free_aes = 0;
                ret = wc_AesInit(aes, NULL, INVALID_DEVID);
                if (ret == 0) {
                    free_aes = 1;
                    if (enc) {
                        ret = wc_AesSetKey(aes, key, derivedLen, cbcIv,
                                                            AES_ENCRYPTION);
                    }
                    else {
                    #ifdef HAVE_AES_DECRYPT
                        ret = wc_AesSetKey(aes, key, derivedLen, cbcIv,
                                                            AES_DECRYPTION);
                    #else
                        ret = NOT_COMPILED_IN;
                    #endif
                    }
                }
                if (ret == 0) {
                    if (enc)
                        ret = wc_AesCbcEncrypt(aes, input, input, (word32)length);
                    #ifdef HAVE_AES_DECRYPT
                    else
                        ret = wc_AesCbcDecrypt(aes, input, input, (word32)length);
                    #endif
                }
                if (free_aes)
                    wc_AesFree(aes);
                ForceZero(aes, sizeof(Aes));
            #ifdef WOLFSSL_SMALL_STACK
                WC_FREE_AES(aes, NULL);
            #endif
                break;
            }
    #endif /* !NO_AES && HAVE_AES_CBC && (WOLFSSL_AES_256 || WOLFSSL_AES_128) */
    #ifdef WC_RC2
            case PBE_SHA1_40RC2_CBC:
            {
                Rc2 rc2;
                /* effective key size for RC2-40-CBC is 40 bits */
                ret = wc_Rc2SetKey(&rc2, key, derivedLen, cbcIv, 40);
                if (ret == 0) {
                    if (enc)
                        ret = wc_Rc2CbcEncrypt(&rc2, input, input, length);
                    else
                        ret = wc_Rc2CbcDecrypt(&rc2, input, input, length);
                }
                wc_Rc2Free(&rc2);
                break;
            }
    #endif

            default:
                WOLFSSL_MSG("Unknown/Unsupported encrypt/decryption algorithm");
                ret = ALGO_ID_E;
                WOLFSSL_ERROR_VERBOSE(ret);
        }
    }

#ifdef WOLFSSL_SMALL_STACK
    if (key != NULL)
#endif
    {
        ForceZero(key, PKCS_MAX_KEY_SIZE);
    #ifdef WOLFSSL_SMALL_STACK
        XFREE(key, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    #elif defined(WOLFSSL_CHECK_MEM_ZERO)
        wc_MemZero_Check(key, PKCS_MAX_KEY_SIZE);
    #endif
    }

    return ret;
}

#endif /* HAVE_PKCS8 || HAVE_PKCS12 */
#endif /* !NO_PWDBASED && !NO_ASN */
