/* hmac.c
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


/*
 * HMAC Build Options:
 *
 * NO_HMAC:                  Disable HMAC support entirely         default: off
 * HAVE_HKDF:                Enable HKDF (RFC 5869) key derivation default: off
 * WOLFSSL_HMAC_COPY_HASH:   Copy hash state instead of re-init   default: off
 *                            for HMAC operations (performance)
 * STM32_HMAC:               STM32 hardware HMAC acceleration     default: off
 *
 * Hardware Acceleration (HMAC-specific):
 * WC_ASYNC_ENABLE_HMAC:     Enable async HMAC operations          default: off
 * WOLFSSL_DEVCRYPTO_HMAC:   /dev/crypto HMAC acceleration        default: off
 * WOLFSSL_KCAPI_HMAC:       Linux kernel crypto API for HMAC     default: off
 */

#define WC_FIPS_LL_CRYPTO
#define _WC_BUILDING_HMAC_C

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#ifndef NO_HMAC

#if FIPS_VERSION3_GE(2,0,0)
    #if defined(USE_WINDOWS_API) && defined(_MSC_VER)
        #pragma code_seg(".fipsA$g")
        #pragma const_seg(".fipsB$g")
    #endif
#endif

#include <wolfssl/wolfcrypt/hmac.h>

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    #include <wolfssl/wolfcrypt/fips_test.h>
#endif

#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>

    /* Is this HMAC a cryptocb candidate? WOLF_CRYPTO_CB_FIND can map any id
     * (INVALID_DEVID included) to a device, so every HMAC qualifies there. */
    #ifdef WOLF_CRYPTO_CB_FIND
        #define WC_HMAC_USE_CRYPTOCB(hmac)  1
    #else
        #define WC_HMAC_USE_CRYPTOCB(hmac)  ((hmac)->devId != INVALID_DEVID)
    #endif
#endif

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#ifdef WOLFSSL_KCAPI_HMAC
    #include <wolfssl/wolfcrypt/port/kcapi/kcapi_hmac.h>

    /* map the _Software calls used by kcapi_hmac.c */
    #define wc_HmacSetKey  wc_HmacSetKey_Software
    #define wc_HmacSetKey_ex wc_HmacSetKey_ex_Software
    #define wc_HmacUpdate  wc_HmacUpdate_Software
    #define wc_HmacFinal   wc_HmacFinal_Software
#endif

#if FIPS_VERSION3_GE(6,0,0)
    const unsigned int wolfCrypt_FIPS_hmac_ro_sanity[2] =
                                                     { 0x1a2b3c4d, 0x00000008 };
    int wolfCrypt_FIPS_HMAC_sanity(void)
    {
        return 0;
    }
#endif

int wc_HmacSizeByType(int type)
{
    int ret;

    if (!(type == WC_MD5 || type == WC_SHA ||
    #ifdef WOLFSSL_SM3
            type == WC_SM3 ||
    #endif
    #ifndef WOLFSSL_NOSHA512_224
            type == WC_SHA512_224 ||
    #endif
    #ifndef WOLFSSL_NOSHA512_256
            type == WC_SHA512_256 ||
    #endif
            type == WC_SHA224 || type == WC_SHA256 ||
            type == WC_SHA384 || type == WC_SHA512 ||
            type == WC_SHA3_224 || type == WC_SHA3_256 ||
            type == WC_SHA3_384 || type == WC_SHA3_512)) {
        return BAD_FUNC_ARG;
    }

    switch (type) {
    #ifndef NO_MD5
        case WC_MD5:
            ret = WC_MD5_DIGEST_SIZE;
            break;
    #endif /* !NO_MD5 */

    #ifndef NO_SHA
        case WC_SHA:
            ret = WC_SHA_DIGEST_SIZE;
            break;
    #endif /* !NO_SHA */

    #ifdef WOLFSSL_SHA224
        case WC_SHA224:
            ret = WC_SHA224_DIGEST_SIZE;
            break;
    #endif /* WOLFSSL_SHA224 */

    #ifndef NO_SHA256
        case WC_SHA256:
            ret = WC_SHA256_DIGEST_SIZE;
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            ret = WC_SHA384_DIGEST_SIZE;
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            ret = WC_SHA512_DIGEST_SIZE;
            break;
    #ifndef WOLFSSL_NOSHA512_224
        case WC_SHA512_224:
            ret = WC_SHA512_224_DIGEST_SIZE;
            break;
    #endif
    #ifndef WOLFSSL_NOSHA512_256
        case WC_SHA512_256:
            ret = WC_SHA512_256_DIGEST_SIZE;
            break;
    #endif
    #endif /* WOLFSSL_SHA512 */

    #ifdef WOLFSSL_SHA3
        case WC_SHA3_224:
            ret = WC_SHA3_224_DIGEST_SIZE;
            break;

        case WC_SHA3_256:
            ret = WC_SHA3_256_DIGEST_SIZE;
            break;

        case WC_SHA3_384:
            ret = WC_SHA3_384_DIGEST_SIZE;
            break;

        case WC_SHA3_512:
            ret = WC_SHA3_512_DIGEST_SIZE;
            break;
    #endif /* WOLFSSL_SHA3 */

    #ifdef WOLFSSL_SM3
        case WC_SM3:
            ret = WC_SM3_DIGEST_SIZE;
            break;
    #endif

        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}

static int HmacKeyInitHash(wc_HmacHash* hash, int type, void* heap, int devId)
{
    int ret = 0;

    switch (type) {
    #ifndef NO_MD5
        case WC_MD5:
            ret = wc_InitMd5_ex(&hash->md5, heap, devId);
            break;
    #endif /* !NO_MD5 */

    #ifndef NO_SHA
        case WC_SHA:
            ret = wc_InitSha_ex(&hash->sha, heap, devId);
            break;
    #endif /* !NO_SHA */

    #ifdef WOLFSSL_SHA224
        case WC_SHA224:
            ret = wc_InitSha224_ex(&hash->sha224, heap, devId);
            break;
    #endif /* WOLFSSL_SHA224 */

    #ifndef NO_SHA256
        case WC_SHA256:
            ret = wc_InitSha256_ex(&hash->sha256, heap, devId);
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            ret = wc_InitSha384_ex(&hash->sha384, heap, devId);
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            ret = wc_InitSha512_ex(&hash->sha512, heap, devId);
            break;
    #ifndef WOLFSSL_NOSHA512_224
        case WC_SHA512_224:
            ret = wc_InitSha512_224_ex(&hash->sha512, heap, devId);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA512_256
        case WC_SHA512_256:
            ret = wc_InitSha512_256_ex(&hash->sha512, heap, devId);
            break;
    #endif
    #endif /* WOLFSSL_SHA512 */

    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case WC_SHA3_224:
            ret = wc_InitSha3_224(&hash->sha3, heap, devId);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case WC_SHA3_256:
            ret = wc_InitSha3_256(&hash->sha3, heap, devId);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case WC_SHA3_384:
            ret = wc_InitSha3_384(&hash->sha3, heap, devId);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case WC_SHA3_512:
            ret = wc_InitSha3_512(&hash->sha3, heap, devId);
            break;
    #endif
    #endif

    #ifdef WOLFSSL_SM3
        case WC_SM3:
            ret = wc_InitSm3(&hash->sm3, heap, devId);
            break;
    #endif

        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}

int _InitHmac(Hmac* hmac, int type, void* heap)
{
    int ret;
#ifdef WOLF_CRYPTO_CB
    int devId = hmac->devId;
#else
    int devId = INVALID_DEVID;
#endif

    ret = HmacKeyInitHash(&hmac->hash, type, heap, devId);
    if (ret != 0)
        return ret;

    /* default to NULL heap hint or test value */
#ifdef WOLFSSL_HEAP_TEST
    hmac->heap = (void*)WOLFSSL_HEAP_TEST;
#else
    hmac->heap = heap;
#endif /* WOLFSSL_HEAP_TEST */

    return ret;
}

static int HmacKeyCopyHash(byte macType, wc_HmacHash* src, wc_HmacHash* dst)
{
    int ret = 0;

    switch (macType) {
    #ifndef NO_MD5
        case WC_MD5:
            ret = wc_Md5Copy(&src->md5, &dst->md5);
            break;
    #endif /* !NO_MD5 */

    #ifndef NO_SHA
        case WC_SHA:
            ret = wc_ShaCopy(&src->sha, &dst->sha);
            break;
    #endif /* !NO_SHA */

    #ifdef WOLFSSL_SHA224
        case WC_SHA224:
            ret = wc_Sha224Copy(&src->sha224, &dst->sha224);
            break;
    #endif /* WOLFSSL_SHA224 */
    #ifndef NO_SHA256
        case WC_SHA256:
            ret = wc_Sha256Copy(&src->sha256, &dst->sha256);
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            ret = wc_Sha384Copy(&src->sha384, &dst->sha384);
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            ret = wc_Sha512Copy(&src->sha512, &dst->sha512);
            break;
    #ifndef WOLFSSL_NOSHA512_224
        case WC_SHA512_224:
            ret = wc_Sha512_224Copy(&src->sha512, &dst->sha512);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA512_256
        case WC_SHA512_256:
            ret = wc_Sha512_256Copy(&src->sha512, &dst->sha512);
            break;
    #endif
    #endif /* WOLFSSL_SHA512 */

    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case WC_SHA3_224:
            ret = wc_Sha3_224_Copy(&src->sha3, &dst->sha3);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case WC_SHA3_256:
            ret = wc_Sha3_256_Copy(&src->sha3, &dst->sha3);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case WC_SHA3_384:
            ret = wc_Sha3_384_Copy(&src->sha3, &dst->sha3);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case WC_SHA3_512:
            ret = wc_Sha3_512_Copy(&src->sha3, &dst->sha3);
            break;
    #endif
    #endif /* WOLFSSL_SHA3 */

    #ifdef WOLFSSL_SM3
        case WC_SM3:
            ret = wc_Sm3Copy(&src->sm3, &dst->sm3);
            break;
    #endif

        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}

/* Free a hash context of the given macType.  Tolerates zeroed,
 * never-initialized contexts, matching wc_HmacFree()'s existing contract
 * (e.g. i_hash/o_hash on device-keyed paths).
 */
static void HmacKeyFreeHash(byte macType, wc_HmacHash* hash)
{
    switch (macType) {
    #ifndef NO_MD5
        case WC_MD5:
            wc_Md5Free(&hash->md5);
            break;
    #endif /* !NO_MD5 */

    #ifndef NO_SHA
        case WC_SHA:
            wc_ShaFree(&hash->sha);
            break;
    #endif /* !NO_SHA */

    #ifdef WOLFSSL_SHA224
        case WC_SHA224:
            wc_Sha224Free(&hash->sha224);
            break;
    #endif /* WOLFSSL_SHA224 */
    #ifndef NO_SHA256
        case WC_SHA256:
            wc_Sha256Free(&hash->sha256);
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            wc_Sha384Free(&hash->sha384);
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            wc_Sha512Free(&hash->sha512);
            break;
    #ifndef WOLFSSL_NOSHA512_224
        case WC_SHA512_224:
            wc_Sha512_224Free(&hash->sha512);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA512_256
        case WC_SHA512_256:
            wc_Sha512_256Free(&hash->sha512);
            break;
    #endif
    #endif /* WOLFSSL_SHA512 */

    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case WC_SHA3_224:
            wc_Sha3_224_Free(&hash->sha3);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case WC_SHA3_256:
            wc_Sha3_256_Free(&hash->sha3);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case WC_SHA3_384:
            wc_Sha3_384_Free(&hash->sha3);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case WC_SHA3_512:
            wc_Sha3_512_Free(&hash->sha3);
            break;
    #endif
    #endif /* WOLFSSL_SHA3 */

    #ifdef WOLFSSL_SM3
        case WC_SM3:
            wc_Sm3Free(&hash->sm3);
            break;
    #endif

        default:
            break;
    }
}

int wc_HmacCopy(Hmac* src, Hmac* dst) {
    int ret;
    int hashes_copied = 0;

    if ((src == NULL) || (dst == NULL) || (src == dst))
        return BAD_FUNC_ARG;
#ifdef WC_CTX_IS_ALIGNED
    if (!WC_CTX_IS_ALIGNED(dst, Hmac))
        return BAD_ALIGN_E;
#endif

    XMEMCPY(dst, src, sizeof(*dst));

    /* Zero the hash contexts after the shallow copy to prevent shared
     * sub-pointers (e.g., msg, W buffers) with src.  Each corresponding hash
     * Copy call below then performs the proper deep copy.  Under
     * WOLFSSL_HMAC_COPY_HASH, i_hash and o_hash own state of their own and
     * need the same treatment as hash (freeing both src and a shallow-aliased
     * dst would otherwise double-free their sub-objects).
     */
    XMEMSET(&dst->hash, 0, sizeof(wc_HmacHash));
#ifdef WOLFSSL_HMAC_COPY_HASH
    XMEMSET(&dst->i_hash, 0, sizeof(wc_HmacHash));
    XMEMSET(&dst->o_hash, 0, sizeof(wc_HmacHash));
#endif

    ret = HmacKeyCopyHash(src->macType, &src->hash, &dst->hash);
    if (ret == 0)
        hashes_copied++;
#ifdef WOLFSSL_HMAC_COPY_HASH
    if (ret == 0) {
        ret = HmacKeyCopyHash(src->macType, &src->i_hash, &dst->i_hash);
        if (ret == 0)
            hashes_copied++;
    }
    if (ret == 0) {
        ret = HmacKeyCopyHash(src->macType, &src->o_hash, &dst->o_hash);
        if (ret == 0)
            hashes_copied++;
    }
#endif

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_COPY)
    /* The shallow copy above left dst sharing any per-context state a device
     * hung off devCtx; let the device give dst its own copy. The struct and the
     * hash contexts are already copied, so the callback only fixes up devCtx.
     */
    #ifndef WOLF_CRYPTO_CB_FIND
    if ((ret == 0) && (src->devId != INVALID_DEVID))
    #else
    if (ret == 0)
    #endif
    {
        int cbRet = wc_CryptoCb_Copy(src->devId, WC_ALGO_TYPE_HMAC,
            src->macType, (void*)src, (void*)dst);
        if (cbRet != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            ret = cbRet;
    }
#endif

    if (ret != 0) {
        /* Release whichever deep copies succeeded before zeroing dst, lest
         * their owned sub-objects leak.
         */
        if (hashes_copied >= 1)
            HmacKeyFreeHash(src->macType, &dst->hash);
#ifdef WOLFSSL_HMAC_COPY_HASH
        if (hashes_copied >= 2)
            HmacKeyFreeHash(src->macType, &dst->i_hash);
        if (hashes_copied >= 3)
            HmacKeyFreeHash(src->macType, &dst->o_hash);
#endif
        ForceZero(dst, sizeof(*dst));
    }
    return ret;
}

static int HmacKeyHashUpdate(byte macType, wc_HmacHash* hash, byte* pad)
{
    int ret = 0;

    switch (macType) {
    #ifndef NO_MD5
        case WC_MD5:
            ret = wc_Md5Update(&hash->md5, pad, WC_MD5_BLOCK_SIZE);
            break;
    #endif /* !NO_MD5 */

    #ifndef NO_SHA
        case WC_SHA:
            ret = wc_ShaUpdate(&hash->sha, pad, WC_SHA_BLOCK_SIZE);
            break;
    #endif /* !NO_SHA */

    #ifdef WOLFSSL_SHA224
        case WC_SHA224:
            ret = wc_Sha224Update(&hash->sha224, pad, WC_SHA224_BLOCK_SIZE);
            break;
    #endif /* WOLFSSL_SHA224 */
    #ifndef NO_SHA256
        case WC_SHA256:
            ret = wc_Sha256Update(&hash->sha256, pad, WC_SHA256_BLOCK_SIZE);
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            ret = wc_Sha384Update(&hash->sha384, pad, WC_SHA384_BLOCK_SIZE);
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            ret = wc_Sha512Update(&hash->sha512, pad, WC_SHA512_BLOCK_SIZE);
            break;
    #ifndef WOLFSSL_NOSHA512_224
        case WC_SHA512_224:
            ret = wc_Sha512_224Update(&hash->sha512, pad,
                                                  WC_SHA512_224_BLOCK_SIZE);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA512_256
        case WC_SHA512_256:
            ret = wc_Sha512_256Update(&hash->sha512, pad,
                                                  WC_SHA512_256_BLOCK_SIZE);
            break;
    #endif
    #endif /* WOLFSSL_SHA512 */

    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case WC_SHA3_224:
            ret = wc_Sha3_224_Update(&hash->sha3, pad, WC_SHA3_224_BLOCK_SIZE);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case WC_SHA3_256:
            ret = wc_Sha3_256_Update(&hash->sha3, pad, WC_SHA3_256_BLOCK_SIZE);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case WC_SHA3_384:
            ret = wc_Sha3_384_Update(&hash->sha3, pad, WC_SHA3_384_BLOCK_SIZE);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case WC_SHA3_512:
            ret = wc_Sha3_512_Update(&hash->sha3, pad, WC_SHA3_512_BLOCK_SIZE);
            break;
    #endif
    #endif /* WOLFSSL_SHA3 */

    #ifdef WOLFSSL_SM3
        case WC_SM3:
            ret = wc_Sm3Update(&hash->sm3, pad, WC_SM3_BLOCK_SIZE);
            break;
    #endif

        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}

#ifdef WOLFSSL_HMAC_COPY_HASH
int _HmacInitIOHashes(Hmac* hmac)
{
    int ret;
#ifdef WOLF_CRYPTO_CB
    int devId = hmac->devId;
#else
    int devId = INVALID_DEVID;
#endif

    ret = HmacKeyInitHash(&hmac->i_hash, hmac->macType, hmac->heap, devId);
    if (ret == 0) {
        ret = HmacKeyInitHash(&hmac->o_hash, hmac->macType, hmac->heap, devId);
    }
    if (ret == 0) {
        ret = HmacKeyHashUpdate(hmac->macType, &hmac->i_hash,
            (byte*)hmac->ipad);
    }
    if (ret == 0) {
        ret = HmacKeyHashUpdate(hmac->macType, &hmac->o_hash,
            (byte*)hmac->opad);
    }

    return ret;
}
#endif

int wc_HmacSetKey_ex(Hmac* hmac, int type, const byte* key, word32 length,
                     int allowFlag)
{
    byte*  ip;
    byte*  op;
    word32 hmac_block_size = 0;
    int    ret = 0;
    void*  heap = NULL;
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY)
    int    cbRet;
#endif

    if (hmac == NULL || (key == NULL && length != 0) ||
       !(type == WC_MD5 || type == WC_SHA ||
    #ifdef WOLFSSL_SM3
            type == WC_SM3 ||
    #endif
    #ifndef WOLFSSL_NOSHA512_224
            type == WC_SHA512_224 ||
    #endif
    #ifndef WOLFSSL_NOSHA512_256
            type == WC_SHA512_256 ||
    #endif
            type == WC_SHA224 || type == WC_SHA256 ||
            type == WC_SHA384 || type == WC_SHA512 ||
            type == WC_SHA3_224 || type == WC_SHA3_256 ||
            type == WC_SHA3_384 || type == WC_SHA3_512)) {
        return BAD_FUNC_ARG;
    }

#ifdef HAVE_FIPS
#ifndef NO_MD5
    if (type == WC_MD5)
        return BAD_FUNC_ARG;
#endif
#ifdef WOLFSSL_SM3
    /* SM3 is not an approved hash (FIPS 198-1 Section 3). */
    if (type == WC_SM3)
        return BAD_FUNC_ARG;
#endif
#endif

#ifdef WOLF_CRYPTO_CB
    /* A crypto callback device is given the key length in hmac->keyLen, which
     * is a word16. */
    if (length > WOLFSSL_MAX_16BIT)
        return BAD_FUNC_ARG;
#endif

    heap = hmac->heap;
#if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(6,0,0)
    /* if set key has already been run then make sure and free existing */
    /* This is for async and PIC32MZ situations, and just normally OK,
       provided the user calls wc_HmacInit() first. That function is not
       available in FIPS builds. In current FIPS builds, the hashes are
       not allocating resources. */
    if (hmac->macType != WC_HASH_TYPE_NONE) {
    #ifdef WOLF_CRYPTO_CB
        int devId = hmac->devId;
    #endif
    #ifdef WOLF_PRIVATE_KEY_ID
        byte id[HMAC_MAX_ID_LEN];
        int idLen = hmac->idLen;
        char label[HMAC_MAX_LABEL_LEN];
        int labelLen = hmac->labelLen;

        XMEMCPY(id, hmac->id, sizeof(id));
        XMEMCPY(label, hmac->label, sizeof(label));
    #endif
        wc_HmacFree(hmac);
    #ifdef WOLF_CRYPTO_CB
        hmac->devId = devId;
    #endif
    #ifdef WOLF_PRIVATE_KEY_ID
        XMEMCPY(hmac->id, id, sizeof(id));
        hmac->idLen = idLen;
        XMEMCPY(hmac->label, label, sizeof(label));
        hmac->labelLen = labelLen;
    #endif
    }
#endif

    hmac->innerHashKeyed = 0;
    hmac->macType = (byte)type;
#ifdef WC_HMAC_HAVE_KEY_LOCATION
    hmac->keyLocation = WC_KEY_SW_STORED;
#endif

    ret = _InitHmac(hmac, type, heap);
    if (ret != 0)
        return ret;

    /* Regarding the password length:
     * SP800-107r1 ss 5.3.2 states: "An HMAC key shall have a security strength
     * that meets or exceeds the security strength required to protect the data
     * over which the HMAC is computed" then refers to SP800-133 for HMAC keys
     * generation.
     *
     * SP800-133r2 ss 6.2.3 states: "When a key is generated from a password,
     * the entropy provided (and thus, the maximum security strength that can be
     * supported by the generated key) shall be considered to be zero unless the
     * password is generated using an approved RBG"
     *
     * wolfSSL Notes: The statement from SP800-133r2 applies to
     * all password lengths. Any human generated password is considered to have
     * 0 security strength regardless of length, there is no minimum length that
     * is OK or will provide any amount of security strength other than 0. If
     * a security strength is required users shall generate random passwords
     * using a FIPS approved RBG of sufficient length that any HMAC key
     * generated from that password can claim to inherit the needed security
     * strength from that input.
     */

    /* In light of the above, Loosen past restriction that limited passwords to
     * no less than 14-bytes to allow for shorter Passwords.
     * User needs to pass true (non-zero) to override historical behavior that
     * prevented use of any password less than 14-bytes. ALL non-RBG generated
     * passwords shall inherit a security strength of zero
     * (no security strength)
     */
    if (!allowFlag) {
        if (length < HMAC_FIPS_MIN_KEY) {
            WOLFSSL_ERROR_VERBOSE(HMAC_MIN_KEYLEN_E);
            return HMAC_MIN_KEYLEN_E;
        }
    }

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY)
    #ifndef WOLF_CRYPTO_CB_FIND
    if (hmac->devId != INVALID_DEVID)
    #endif
    {
        cbRet = wc_CryptoCb_SetKey(hmac->devId,
            WC_SETKEY_HMAC, hmac, (void*)key, length, NULL, 0, 0);
        if (cbRet != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return cbRet;
        /* fall-through to software when unavailable */
    }
#endif

#ifdef WOLF_CRYPTO_CB
    hmac->keyRaw = key; /* use buffer directly */
    /* Checked above to fit. */
    hmac->keyLen = (word16)length;
#endif

#if defined(STM32_HASH) && defined(STM32_HMAC)
    {
        word32 stmAlgo, stmBlockSize, stmDigestSize;
        /* Check if this hash type is supported by STM32 HMAC hardware */
        if (wc_Stm32_Hmac_GetAlgoInfo(type, &stmAlgo, &stmBlockSize,
                                       &stmDigestSize) == 0) {
            /* Cache algo info for Update/Final */
            hmac->stmAlgo = stmAlgo;
            hmac->stmBlockSize = stmBlockSize;
            hmac->stmDigestSize = stmDigestSize;

            /* Store raw key in ipad (unused in HW HMAC mode).
             * Pre-hash if longer than hash block size. */
            if (length <= stmBlockSize) {
                if (key != NULL) {
                    XMEMCPY(hmac->ipad, key, length);
                }
                hmac->stmKeyLen = length;
            }
            else {
                /* Pre-hash long key using stmCtx (re-initialized below) */
                wc_Stm32_Hash_Init(&hmac->stmCtx);
                ret = wolfSSL_CryptHwMutexLock();
                if (ret == 0) {
                    ret = wc_Stm32_Hash_Update(&hmac->stmCtx, stmAlgo,
                        key, length, stmBlockSize);
                    if (ret == 0) {
                        ret = wc_Stm32_Hash_Final(&hmac->stmCtx, stmAlgo,
                            (byte*)hmac->ipad, stmDigestSize);
                    }
                    wolfSSL_CryptHwMutexUnLock();
                }
                if (ret != 0)
                    return ret;
                hmac->stmKeyLen = stmDigestSize;
            }

            /* HW HMAC Phase 1: feed key */
            ret = wolfSSL_CryptHwMutexLock();
            if (ret == 0) {
                ret = wc_Stm32_Hmac_SetKey(&hmac->stmCtx, type,
                    (const byte*)hmac->ipad, hmac->stmKeyLen);
                wolfSSL_CryptHwMutexUnLock();
            }
            if (ret == 0) {
                hmac->innerHashKeyed = WC_HMAC_INNER_HASH_KEYED_DEV;
            }
            return ret;
        }
        /* Unsupported algo falls through to software */
    }
#endif /* STM32_HASH && STM32_HMAC */

    ip = (byte*)hmac->ipad;
    op = (byte*)hmac->opad;

    switch (hmac->macType) {
    #ifndef NO_MD5
        case WC_MD5:
            hmac_block_size = WC_MD5_BLOCK_SIZE;
            if (length <= WC_MD5_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Md5Update(&hmac->hash.md5, key, length);
                if (ret != 0)
                    break;
                ret = wc_Md5Final(&hmac->hash.md5, ip);
                if (ret != 0)
                    break;
                length = WC_MD5_DIGEST_SIZE;
            }
            break;
    #endif /* !NO_MD5 */

    #ifndef NO_SHA
        case WC_SHA:
            hmac_block_size = WC_SHA_BLOCK_SIZE;
            if (length <= WC_SHA_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_ShaUpdate(&hmac->hash.sha, key, length);
                if (ret != 0)
                    break;
                ret = wc_ShaFinal(&hmac->hash.sha, ip);
                if (ret != 0)
                    break;

                length = WC_SHA_DIGEST_SIZE;
            }
            break;
    #endif /* !NO_SHA */

    #ifdef WOLFSSL_SHA224
        case WC_SHA224:
            hmac_block_size = WC_SHA224_BLOCK_SIZE;
            if (length <= WC_SHA224_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Sha224Update(&hmac->hash.sha224, key, length);
                if (ret != 0)
                    break;
                ret = wc_Sha224Final(&hmac->hash.sha224, ip);
                if (ret != 0)
                    break;

                length = WC_SHA224_DIGEST_SIZE;
            }
            break;
    #endif /* WOLFSSL_SHA224 */
    #ifndef NO_SHA256
        case WC_SHA256:
            hmac_block_size = WC_SHA256_BLOCK_SIZE;
            if (length <= WC_SHA256_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Sha256Update(&hmac->hash.sha256, key, length);
                if (ret != 0)
                    break;
                ret = wc_Sha256Final(&hmac->hash.sha256, ip);
                if (ret != 0)
                    break;

                length = WC_SHA256_DIGEST_SIZE;
            }
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            hmac_block_size = WC_SHA384_BLOCK_SIZE;
            if (length <= WC_SHA384_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Sha384Update(&hmac->hash.sha384, key, length);
                if (ret != 0)
                    break;
                ret = wc_Sha384Final(&hmac->hash.sha384, ip);
                if (ret != 0)
                    break;

                length = WC_SHA384_DIGEST_SIZE;
            }
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            hmac_block_size = WC_SHA512_BLOCK_SIZE;
            if (length <= WC_SHA512_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Sha512Update(&hmac->hash.sha512, key, length);
                if (ret != 0)
                    break;
                ret = wc_Sha512Final(&hmac->hash.sha512, ip);
                if (ret != 0)
                    break;

                length = WC_SHA512_DIGEST_SIZE;
            }
            break;
    #ifndef WOLFSSL_NOSHA512_224
        case WC_SHA512_224:
            hmac_block_size = WC_SHA512_224_BLOCK_SIZE;
            if (length <= WC_SHA512_224_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Sha512_224Update(&hmac->hash.sha512, key, length);
                if (ret != 0)
                    break;
                ret = wc_Sha512_224Final(&hmac->hash.sha512, ip);
                if (ret != 0)
                    break;

                length = WC_SHA512_224_DIGEST_SIZE;
            }
            break;
    #endif
    #ifndef WOLFSSL_NOSHA512_256
        case WC_SHA512_256:
            hmac_block_size = WC_SHA512_256_BLOCK_SIZE;
            if (length <= WC_SHA512_256_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Sha512_256Update(&hmac->hash.sha512, key, length);
                if (ret != 0)
                    break;
                ret = wc_Sha512_256Final(&hmac->hash.sha512, ip);
                if (ret != 0)
                    break;

                length = WC_SHA512_256_DIGEST_SIZE;
            }
            break;
    #endif
    #endif /* WOLFSSL_SHA512 */

    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case WC_SHA3_224:
            hmac_block_size = WC_SHA3_224_BLOCK_SIZE;
            if (length <= WC_SHA3_224_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Sha3_224_Update(&hmac->hash.sha3, key, length);
                if (ret != 0)
                    break;
                ret = wc_Sha3_224_Final(&hmac->hash.sha3, ip);
                if (ret != 0)
                    break;

                length = WC_SHA3_224_DIGEST_SIZE;
            }
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case WC_SHA3_256:
            hmac_block_size = WC_SHA3_256_BLOCK_SIZE;
            if (length <= WC_SHA3_256_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Sha3_256_Update(&hmac->hash.sha3, key, length);
                if (ret != 0)
                    break;
                ret = wc_Sha3_256_Final(&hmac->hash.sha3, ip);
                if (ret != 0)
                    break;

                length = WC_SHA3_256_DIGEST_SIZE;
            }
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case WC_SHA3_384:
            hmac_block_size = WC_SHA3_384_BLOCK_SIZE;
            if (length <= WC_SHA3_384_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Sha3_384_Update(&hmac->hash.sha3, key, length);
                if (ret != 0)
                    break;
                ret = wc_Sha3_384_Final(&hmac->hash.sha3, ip);
                if (ret != 0)
                    break;

                length = WC_SHA3_384_DIGEST_SIZE;
            }
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case WC_SHA3_512:
            hmac_block_size = WC_SHA3_512_BLOCK_SIZE;
            if (length <= WC_SHA3_512_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Sha3_512_Update(&hmac->hash.sha3, key, length);
                if (ret != 0)
                    break;
                ret = wc_Sha3_512_Final(&hmac->hash.sha3, ip);
                if (ret != 0)
                    break;

                length = WC_SHA3_512_DIGEST_SIZE;
            }
            break;
    #endif
    #endif /* WOLFSSL_SHA3 */

    #ifdef WOLFSSL_SM3
        case WC_SM3:
            hmac_block_size = WC_SM3_BLOCK_SIZE;
            if (length <= WC_SM3_BLOCK_SIZE) {
                if (key != NULL) {
                    XMEMCPY(ip, key, length);
                }
            }
            else {
                ret = wc_Sm3Update(&hmac->hash.sm3, key, length);
                if (ret != 0)
                    break;
                ret = wc_Sm3Final(&hmac->hash.sm3, ip);
                if (ret != 0)
                    break;

                length = WC_SM3_DIGEST_SIZE;
            }
            break;
    #endif

        default:
            return BAD_FUNC_ARG;
    }

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_HMAC)
    if (hmac->asyncDev.marker == WOLFSSL_ASYNC_MARKER_HMAC) {
    #if defined(HAVE_INTEL_QA) || defined(HAVE_CAVIUM)
        #ifdef HAVE_INTEL_QA
        if (IntelQaHmacGetType(hmac->macType, NULL) == 0)
        #endif
        {
            if (length > hmac_block_size)
                length = hmac_block_size;
            /* update key length */
            hmac->keyLen = (word16)length;

            return ret;
        }
        /* no need to pad below */
    #endif
    }
#endif

    if (ret == 0) {
        word32 i;

        if (length < hmac_block_size)
            XMEMSET(ip + length, 0, hmac_block_size - length);

        for(i = 0; i < hmac_block_size; i++) {
            op[i] = (byte)(ip[i] ^ OPAD);
            ip[i] ^= IPAD;
        }
    }

#ifdef WOLFSSL_HMAC_COPY_HASH
    if (ret == 0) {
        ret = _HmacInitIOHashes(hmac);
    }
#endif

#if !defined(HAVE_FIPS) || FIPS_VERSION3_GE(6,0,0)
    if (ret != 0) {
    #ifdef WOLF_CRYPTO_CB
        int devId = hmac->devId;
    #endif
        /* The key entered the object; clear it (ISO/IEC 19790 7.9.7). */
        wc_HmacFree(hmac);
        hmac->heap = heap;
    #ifdef WOLF_CRYPTO_CB
        hmac->devId = devId;
    #endif
    }
#endif

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    if (ret == 0) {
        if (length < HMAC_FIPS_MIN_KEY) {
            /* Sub-strength key admitted by override (allowFlag): the SSP
             * carries the provenance mark and the admission is indicated;
             * every later MAC on it is indicated too. */
            WC_FIPS_KEY_TAINT_SET(hmac, WC_FIPS_TAINT_GENESIS);
            ret = WC_FIPS_KEY_TAINT_INDICATION;
        }
        else {
            WC_FIPS_KEY_TAINT_CLEAR(hmac); /* approved re-genesis */
        }
    }
#endif

    return ret;
}

int wc_HmacSetKey(Hmac* hmac, int type, const byte* key, word32 length)
{
    int allowFlag;
    #if defined(HAVE_FIPS)
        allowFlag = 0; /* default false for FIPS cases */
    #else
        allowFlag = 1; /* default true for all non-FIPS cases */
    #endif
    return wc_HmacSetKey_ex(hmac, type, key, length, allowFlag);
}

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_PRIVATE_KEY_ID)
/* A key named by id or label has no key bytes for software to use. */
static int HmacKeyNotInSoftware(const Hmac* hmac)
{
    return ((hmac->idLen > 0) || (hmac->labelLen > 0)) &&
           (hmac->keyRaw == NULL);
}
#endif

#ifdef WC_HMAC_HAVE_KEY_LOCATION
/* Records where the key is kept, for wc_CryptoCb_SetKeyLocation().
 * WC_KEY_HW_STORED makes software Update and Final fail with MISSING_KEY.
 * Returns 0, or BAD_FUNC_ARG for an unknown location. */
int wc_HmacSetKeyLocation(Hmac* hmac, int location)
{
    if (location != WC_KEY_SW_STORED && location != WC_KEY_HW_STORED) {
        return BAD_FUNC_ARG;
    }
    hmac->keyLocation = (byte)location;
    return 0;
}
#endif

int wc_HmacUpdate(Hmac* hmac, const byte* msg, word32 length)
{
    int ret = 0;

    if (hmac == NULL || (msg == NULL && length > 0)) {
        return BAD_FUNC_ARG;
    }

#if WC_MAX_INPUT_SZ < WOLFSSL_MAX_32BIT
    if (length > WC_MAX_INPUT_SZ) {
        return BAD_FUNC_ARG;
    }
#endif
    if (length == 0) {
        return 0; /* nothing to do, return success */
    }

#ifdef WOLF_CRYPTO_CB
    if (WC_HMAC_USE_CRYPTOCB(hmac)) {
        ret = wc_CryptoCb_Hmac(hmac, hmac->macType, NULL, 0, msg, length, NULL);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_PRIVATE_KEY_ID)
    if (HmacKeyNotInSoftware(hmac))
        return MISSING_KEY;
#endif
#ifdef WC_HMAC_HAVE_KEY_LOCATION
    /* The key is on the device only: software has no ipad/opad to use. */
    if (hmac->keyLocation == WC_KEY_HW_STORED) {
        return MISSING_KEY;
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_HMAC)
    if (hmac->asyncDev.marker == WOLFSSL_ASYNC_MARKER_HMAC) {
    #if defined(HAVE_CAVIUM)
        return NitroxHmacUpdate(hmac, msg, length);
    #elif defined(HAVE_INTEL_QA)
        if (IntelQaHmacGetType(hmac->macType, NULL) == 0) {
            return IntelQaHmac(&hmac->asyncDev, hmac->macType,
                (byte*)hmac->ipad, hmac->keyLen, NULL, msg, length);
        }
    #endif
    }
#endif /* WOLFSSL_ASYNC_CRYPT */

#if defined(STM32_HASH) && defined(STM32_HMAC)
    if (hmac->innerHashKeyed == WC_HMAC_INNER_HASH_KEYED_DEV) {
        ret = wolfSSL_CryptHwMutexLock();
        if (ret == 0) {
            ret = wc_Stm32_Hmac_Update(&hmac->stmCtx, hmac->stmAlgo,
                msg, length, hmac->stmBlockSize);
            wolfSSL_CryptHwMutexUnLock();
        }
        return ret;
    }
#endif /* STM32_HASH && STM32_HMAC */

    if (!hmac->innerHashKeyed) {
#ifndef WOLFSSL_HMAC_COPY_HASH
        ret = HmacKeyHashUpdate(hmac->macType, &hmac->hash, (byte*)hmac->ipad);
#else
        ret = HmacKeyCopyHash(hmac->macType, &hmac->i_hash, &hmac->hash);
#endif
        if (ret != 0)
            return ret;
        hmac->innerHashKeyed = WC_HMAC_INNER_HASH_KEYED_SW;
    }

    switch (hmac->macType) {
    #ifndef NO_MD5
        case WC_MD5:
            ret = wc_Md5Update(&hmac->hash.md5, msg, length);
            break;
    #endif /* !NO_MD5 */

    #ifndef NO_SHA
        case WC_SHA:
            ret = wc_ShaUpdate(&hmac->hash.sha, msg, length);
            break;
    #endif /* !NO_SHA */

    #ifdef WOLFSSL_SHA224
        case WC_SHA224:
            ret = wc_Sha224Update(&hmac->hash.sha224, msg, length);
            break;
    #endif /* WOLFSSL_SHA224 */

    #ifndef NO_SHA256
        case WC_SHA256:
            ret = wc_Sha256Update(&hmac->hash.sha256, msg, length);
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            ret = wc_Sha384Update(&hmac->hash.sha384, msg, length);
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            ret = wc_Sha512Update(&hmac->hash.sha512, msg, length);
            break;
    #ifndef WOLFSSL_NOSHA512_224
        case WC_SHA512_224:
            ret = wc_Sha512_224Update(&hmac->hash.sha512, msg, length);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA512_256
        case WC_SHA512_256:
            ret = wc_Sha512_256Update(&hmac->hash.sha512, msg, length);
            break;
    #endif
    #endif /* WOLFSSL_SHA512 */

    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case WC_SHA3_224:
            ret = wc_Sha3_224_Update(&hmac->hash.sha3, msg, length);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case WC_SHA3_256:
            ret = wc_Sha3_256_Update(&hmac->hash.sha3, msg, length);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case WC_SHA3_384:
            ret = wc_Sha3_384_Update(&hmac->hash.sha3, msg, length);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case WC_SHA3_512:
            ret = wc_Sha3_512_Update(&hmac->hash.sha3, msg, length);
            break;
    #endif
    #endif /* WOLFSSL_SHA3 */

    #ifdef WOLFSSL_SM3
        case WC_SM3:
            ret = wc_Sm3Update(&hmac->hash.sm3, msg, length);
            break;
    #endif

        default:
            ret = BAD_FUNC_ARG;
            break;
    }

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    ret = WC_FIPS_KEY_TAINT_RESULT(hmac, ret);
#endif

    return ret;
}


int wc_HmacFinal(Hmac* hmac, byte* hash)
{
    int ret;

    if (hmac == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLF_CRYPTO_CB
    if (WC_HMAC_USE_CRYPTOCB(hmac)) {
        ret = wc_CryptoCb_Hmac(hmac, hmac->macType, NULL, 0, NULL, 0, hash);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif
#if defined(WOLF_CRYPTO_CB) && defined(WOLF_PRIVATE_KEY_ID)
    if (HmacKeyNotInSoftware(hmac))
        return MISSING_KEY;
#endif
#ifdef WC_HMAC_HAVE_KEY_LOCATION
    /* The key is on the device only: software has no ipad/opad to use. */
    if (hmac->keyLocation == WC_KEY_HW_STORED) {
        return MISSING_KEY;
    }
#endif
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_HMAC)
    if (hmac->asyncDev.marker == WOLFSSL_ASYNC_MARKER_HMAC) {
        int hashLen = wc_HmacSizeByType(hmac->macType);
        if (hashLen <= 0)
            return hashLen;

    #if defined(HAVE_CAVIUM)
        return NitroxHmacFinal(hmac, hash, hashLen);
    #elif defined(HAVE_INTEL_QA)
        if (IntelQaHmacGetType(hmac->macType, NULL) == 0) {
            return IntelQaHmac(&hmac->asyncDev, hmac->macType,
                (byte*)hmac->ipad, hmac->keyLen, hash, NULL, hashLen);
        }
    #endif
    }
#endif /* WOLFSSL_ASYNC_CRYPT */

#if defined(STM32_HASH) && defined(STM32_HMAC)
    if (hmac->innerHashKeyed == WC_HMAC_INNER_HASH_KEYED_DEV) {
        ret = wolfSSL_CryptHwMutexLock();
        if (ret == 0) {
            ret = wc_Stm32_Hmac_Final(&hmac->stmCtx, hmac->stmAlgo,
                (const byte*)hmac->ipad, hmac->stmKeyLen, hash,
                hmac->stmDigestSize);
            /* Re-run Phase 1 so HMAC is ready for next Update/Final cycle
             * (needed for PRF/HKDF loops that reuse the same key) */
            if (ret == 0) {
                ret = wc_Stm32_Hmac_SetKey(&hmac->stmCtx, hmac->macType,
                    (const byte*)hmac->ipad, hmac->stmKeyLen);
            }
            wolfSSL_CryptHwMutexUnLock();
        }
        return ret;
    }
#endif /* STM32_HASH && STM32_HMAC */

    if (!hmac->innerHashKeyed) {
#ifndef WOLFSSL_HMAC_COPY_HASH
        ret = HmacKeyHashUpdate(hmac->macType, &hmac->hash, (byte*)hmac->ipad);
#else
        ret = HmacKeyCopyHash(hmac->macType, &hmac->i_hash, &hmac->hash);
#endif
        if (ret != 0)
            return ret;
        hmac->innerHashKeyed = WC_HMAC_INNER_HASH_KEYED_SW;
    }

    switch (hmac->macType) {
    #ifndef NO_MD5
        case WC_MD5:
            ret = wc_Md5Final(&hmac->hash.md5, (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Md5Update(&hmac->hash.md5, (byte*)hmac->opad,
                                                             WC_MD5_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_MD5, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Md5Update(&hmac->hash.md5, (byte*)hmac->innerHash,
                                                            WC_MD5_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Md5Final(&hmac->hash.md5, hash);
            break;
    #endif /* !NO_MD5 */

    #ifndef NO_SHA
        case WC_SHA:
            ret = wc_ShaFinal(&hmac->hash.sha, (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_ShaUpdate(&hmac->hash.sha, (byte*)hmac->opad,
                                                             WC_SHA_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SHA, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_ShaUpdate(&hmac->hash.sha, (byte*)hmac->innerHash,
                                                            WC_SHA_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_ShaFinal(&hmac->hash.sha, hash);
            break;
    #endif /* !NO_SHA */

    #ifdef WOLFSSL_SHA224
        case WC_SHA224:
            ret = wc_Sha224Final(&hmac->hash.sha224, (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Sha224Update(&hmac->hash.sha224, (byte*)hmac->opad,
                                                          WC_SHA224_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SHA224, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Sha224Update(&hmac->hash.sha224, (byte*)hmac->innerHash,
                                                         WC_SHA224_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Sha224Final(&hmac->hash.sha224, hash);
            if (ret != 0)
                break;
            break;
    #endif /* WOLFSSL_SHA224 */
    #ifndef NO_SHA256
        case WC_SHA256:
            ret = wc_Sha256Final(&hmac->hash.sha256, (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Sha256Update(&hmac->hash.sha256, (byte*)hmac->opad,
                                                          WC_SHA256_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SHA256, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Sha256Update(&hmac->hash.sha256, (byte*)hmac->innerHash,
                                                         WC_SHA256_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Sha256Final(&hmac->hash.sha256, hash);
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            ret = wc_Sha384Final(&hmac->hash.sha384, (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Sha384Update(&hmac->hash.sha384, (byte*)hmac->opad,
                                                          WC_SHA384_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SHA384, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Sha384Update(&hmac->hash.sha384, (byte*)hmac->innerHash,
                                                         WC_SHA384_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Sha384Final(&hmac->hash.sha384, hash);
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            ret = wc_Sha512Final(&hmac->hash.sha512, (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Sha512Update(&hmac->hash.sha512, (byte*)hmac->opad,
                                                          WC_SHA512_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SHA512, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Sha512Update(&hmac->hash.sha512, (byte*)hmac->innerHash,
                                                         WC_SHA512_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Sha512Final(&hmac->hash.sha512, hash);
            break;
    #ifndef WOLFSSL_NOSHA512_224
        case WC_SHA512_224:
            ret = wc_Sha512_224Final(&hmac->hash.sha512,
                                                    (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Sha512_224Update(&hmac->hash.sha512, (byte*)hmac->opad,
                                                      WC_SHA512_224_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SHA512_224, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Sha512_224Update(&hmac->hash.sha512,
                              (byte*)hmac->innerHash, WC_SHA512_224_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Sha512_224Final(&hmac->hash.sha512, hash);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA512_256
        case WC_SHA512_256:
            ret = wc_Sha512_256Final(&hmac->hash.sha512,
                                                    (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Sha512_256Update(&hmac->hash.sha512, (byte*)hmac->opad,
                                                      WC_SHA512_256_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SHA512_256, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Sha512_256Update(&hmac->hash.sha512,
                              (byte*)hmac->innerHash, WC_SHA512_256_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Sha512_256Final(&hmac->hash.sha512, hash);
            break;
    #endif
    #endif /* WOLFSSL_SHA512 */

    #ifdef WOLFSSL_SHA3
    #ifndef WOLFSSL_NOSHA3_224
        case WC_SHA3_224:
            ret = wc_Sha3_224_Final(&hmac->hash.sha3, (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Sha3_224_Update(&hmac->hash.sha3, (byte*)hmac->opad,
                                                        WC_SHA3_224_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SHA3_224, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Sha3_224_Update(&hmac->hash.sha3, (byte*)hmac->innerHash,
                                                       WC_SHA3_224_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Sha3_224_Final(&hmac->hash.sha3, hash);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_256
        case WC_SHA3_256:
            ret = wc_Sha3_256_Final(&hmac->hash.sha3, (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Sha3_256_Update(&hmac->hash.sha3, (byte*)hmac->opad,
                                                        WC_SHA3_256_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SHA3_256, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Sha3_256_Update(&hmac->hash.sha3, (byte*)hmac->innerHash,
                                                       WC_SHA3_256_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Sha3_256_Final(&hmac->hash.sha3, hash);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_384
        case WC_SHA3_384:
            ret = wc_Sha3_384_Final(&hmac->hash.sha3, (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Sha3_384_Update(&hmac->hash.sha3, (byte*)hmac->opad,
                                                        WC_SHA3_384_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SHA3_384, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Sha3_384_Update(&hmac->hash.sha3, (byte*)hmac->innerHash,
                                                       WC_SHA3_384_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Sha3_384_Final(&hmac->hash.sha3, hash);
            break;
    #endif
    #ifndef WOLFSSL_NOSHA3_512
        case WC_SHA3_512:
            ret = wc_Sha3_512_Final(&hmac->hash.sha3, (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Sha3_512_Update(&hmac->hash.sha3, (byte*)hmac->opad,
                                                        WC_SHA3_512_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SHA3_512, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Sha3_512_Update(&hmac->hash.sha3, (byte*)hmac->innerHash,
                                                       WC_SHA3_512_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Sha3_512_Final(&hmac->hash.sha3, hash);
            break;
    #endif
    #endif /* WOLFSSL_SHA3 */

    #ifdef WOLFSSL_SM3
        case WC_SM3:
            ret = wc_Sm3Final(&hmac->hash.sm3, (byte*)hmac->innerHash);
            if (ret != 0)
                break;
       #ifndef WOLFSSL_HMAC_COPY_HASH
            ret = wc_Sm3Update(&hmac->hash.sm3, (byte*)hmac->opad,
                                                             WC_SM3_BLOCK_SIZE);
       #else
            ret = HmacKeyCopyHash(WC_SM3, &hmac->o_hash, &hmac->hash);
       #endif
            if (ret != 0)
                break;
            ret = wc_Sm3Update(&hmac->hash.sm3, (byte*)hmac->innerHash,
                                                            WC_SM3_DIGEST_SIZE);
            if (ret != 0)
                break;
            ret = wc_Sm3Final(&hmac->hash.sm3, hash);
            break;
    #endif

        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    if (ret == 0) {
        hmac->innerHashKeyed = 0;
    }

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    ret = WC_FIPS_KEY_TAINT_RESULT(hmac, ret);
#endif

    return ret;
}

#ifdef WOLFSSL_KCAPI_HMAC
    /* implemented in wolfcrypt/src/port/kcapi/kcapi_hmac.c */

    /* unmap the _Software calls used by kcapi_hmac.c */
    #undef wc_HmacSetKey
    #undef wc_HmacSetKey_ex
    #undef wc_HmacUpdate
    #undef wc_HmacFinal

#else
/* Initialize Hmac for use with async device */
int wc_HmacInit(Hmac* hmac, void* heap, int devId)
{
    int ret = 0;

    if (hmac == NULL)
        return BAD_FUNC_ARG;
#ifdef WC_CTX_IS_ALIGNED
    if (!WC_CTX_IS_ALIGNED(hmac, Hmac))
        return BAD_ALIGN_E;
#endif

    XMEMSET(hmac, 0, sizeof(Hmac));
    hmac->macType = WC_HASH_TYPE_NONE;
    hmac->heap = heap;
#ifdef WOLF_CRYPTO_CB
    hmac->devId = devId;
    hmac->devCtx = NULL;
#endif
#if defined(WOLFSSL_DEVCRYPTO_HMAC)
    hmac->ctx.inited = 0;
    hmac->ctx.cfd    = -1;
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_HMAC)
    ret = wolfAsync_DevCtxInit(&hmac->asyncDev, WOLFSSL_ASYNC_MARKER_HMAC,
                                                         hmac->heap, devId);
#else
    (void)devId;
#endif /* WOLFSSL_ASYNC_CRYPT */

    return ret;
}

#ifdef WOLF_PRIVATE_KEY_ID
int  wc_HmacInit_Id(Hmac* hmac, unsigned char* id, int len, void* heap,
                    int devId)
{
    int ret = 0;

    if (hmac == NULL || (id == NULL && len > 0))
        ret = BAD_FUNC_ARG;
    if (ret == 0 && (len < 0 || len > HMAC_MAX_ID_LEN))
        ret = BUFFER_E;

    if (ret == 0)
        ret = wc_HmacInit(hmac, heap, devId);
    if (ret == 0 && id != NULL && len != 0) {
        XMEMCPY(hmac->id, id, (size_t)len);
        hmac->idLen = len;
    }

    return ret;
}

int wc_HmacInit_Label(Hmac* hmac, const char* label, void* heap, int devId)
{
    int ret = 0;
    int labelLen = 0;

    if (hmac == NULL || label == NULL)
        ret = BAD_FUNC_ARG;
    if (ret == 0) {
        labelLen = (int)XSTRLEN(label);
        if (labelLen == 0 || labelLen > HMAC_MAX_LABEL_LEN)
            ret = BUFFER_E;
    }

    if (ret == 0)
        ret  = wc_HmacInit(hmac, heap, devId);
    if (ret == 0) {
        XMEMCPY(hmac->label, label, (size_t)labelLen);
        hmac->labelLen = labelLen;
    }

    return ret;
}
#endif /* WOLF_PRIVATE_KEY_ID */

/* Free Hmac from use with async device */
void wc_HmacFree(Hmac* hmac)
{
    if (hmac == NULL)
        return;
#ifdef WC_CTX_IS_ALIGNED
    if (!WC_CTX_IS_ALIGNED(hmac, Hmac)) {
        ForceZero(hmac, sizeof(*hmac));
        return;
    }
#endif

#if defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_FREE)
    /* Let a device release any per-context state it hung off devCtx directly. If
     * a device handles it, devCtx is cleared and the finalize fallback below is
     * skipped; otherwise this is a no-op and the fallback still runs. */
    #ifndef WOLF_CRYPTO_CB_FIND
    if (hmac->devId != INVALID_DEVID && hmac->devCtx != NULL)
    #else
    if (hmac->devCtx != NULL)
    #endif
    {
        (void)wc_CryptoCb_Free(hmac->devId, WC_ALGO_TYPE_HMAC, hmac->macType, 0,
            (void*)hmac);
    }
#endif

#ifdef WOLF_CRYPTO_CB
    /* cleanup when final was not called; devCtx is set only by a device, so
     * under WOLF_CRYPTO_CB_FIND it alone marks an op still owned by one. */
    if (WC_HMAC_USE_CRYPTOCB(hmac) && hmac->devCtx != NULL) {
        int  ret;
        byte finalHash[WC_HMAC_BLOCK_SIZE];
        ret = wc_CryptoCb_Hmac(hmac, hmac->macType, NULL, 0, NULL, 0,
                               finalHash);
        (void)ret; /* must ignore return code here */
        (void)finalHash;
    }
#endif

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_HMAC)
    wolfAsync_DevCtxFree(&hmac->asyncDev, WOLFSSL_ASYNC_MARKER_HMAC);
#endif /* WOLFSSL_ASYNC_CRYPT */

    HmacKeyFreeHash(hmac->macType, &hmac->hash);
#ifdef WOLFSSL_HMAC_COPY_HASH
    HmacKeyFreeHash(hmac->macType, &hmac->i_hash);
    HmacKeyFreeHash(hmac->macType, &hmac->o_hash);
#endif

    ForceZero(hmac, sizeof(*hmac));
}
#endif /* WOLFSSL_KCAPI_HMAC */

int wolfSSL_GetHmacMaxSize(void)
{
    return WC_MAX_DIGEST_SIZE;
}

/* Wait out an async HMAC sub-op: the one-shot and HKDF callers cannot resume
 * mid-chain. QAT/Cavium only (not covered by CI); a crypto callback pending
 * must instead propagate so the caller can re-invoke. */
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_HMAC) && \
    (defined(HAVE_INTEL_QA) || defined(HAVE_CAVIUM))
    /* QAT/Cavium only: WOLFSSL_ASYNC_REINVOKE is never defined for these
     * backends (see internal.h), so an HMAC sub-op can only pend on the
     * hardware device, never on a re-invokable crypto callback. Wait
     * unconditionally: the callers cannot resume mid-chain. */
    #define HMAC_SUBOP_WAIT(ret, hmac)                                     \
        do {                                                               \
            (ret) = wc_AsyncWait((ret), &(hmac)->asyncDev,                 \
                                 WC_ASYNC_FLAG_NONE);                      \
        } while (0)
#else
    /* No HMAC device to wait on, or the pending must reach the caller
     * (crypto callback re-invocation); hmac is unevaluated. */
    #define HMAC_SUBOP_WAIT(ret, hmac) WC_DO_NOTHING
#endif

/* One-shot HMAC for use with a crypto callback device. Without one, use
 * wc_HmacGenerate().
 *
 * The device is offered the whole operation in one call, with the key in the
 * call. If it declines, the key is set and the device gets the update and
 * final calls.
 *
 * With a NULL key, hmac must be initialized by the caller. A NULL key is only
 * for a key on the device, which hmac then names, see wc_HmacInit_Id() and
 * wc_HmacInit_Label(). If no device computes the tag, the call fails with
 * MISSING_KEY. A NULL key is never used as a key of zero length.
 *
 * hmac     Storage for the HMAC context. Initialized and freed here, unless
 *          key is NULL. Then the caller initializes it and frees it.
 * type     The hash algorithm type.
 * out      Buffer to hold the tag.
 * outSz    On input, the size of out (at least the digest size). On output,
 *          the digest size.
 * in       The message.
 * inSz     The size of the message.
 * key      The HMAC key, or NULL to use the key on the device. For a key of
 *          zero length, give a key pointer and a keySz of 0.
 * keySz    The size of the key.
 * heap     The heap hint.
 * devId    The device ID.
 * returns 0 on success, BUFFER_E when out is too small, otherwise failure.
 */
int wc_HmacGenerate_ex(Hmac* hmac, int type, byte* out, word32* outSz,
                       const byte* in, word32 inSz,
                       const byte* key, word32 keySz,
                       void* heap, int devId)
{
    int    ret;
    word32 digestSz;
    /* With no key, the caller initialized the context. */
    int    callerCtx = (key == NULL);
#ifdef WOLF_CRYPTO_CB
    const byte noInput = 0;
#endif

    if (hmac == NULL || out == NULL || outSz == NULL ||
            (in == NULL && inSz != 0) || (key == NULL && keySz != 0)) {
        return BAD_FUNC_ARG;
    }

    ret = wc_HmacSizeByType(type);
    if (ret < 0) {
        return ret;
    }
    digestSz = (word32)ret;
    if (*outSz < digestSz) {
        return BUFFER_E;
    }

#ifdef WOLF_CRYPTO_CB
    /* The device ID of the call is used, not the one of the context. */
    hmac->devId = devId;
    #ifndef WOLF_CRYPTO_CB_FIND
    if (devId != INVALID_DEVID)
    #endif
    {
        /* Offer the whole operation before the context is set up. The call
         * always has an input pointer, so that it differs from a final. */
        ret = wc_CryptoCb_Hmac(hmac, type, key, keySz,
                               (in != NULL) ? in : &noInput, inSz, out);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            if (ret == 0) {
                *outSz = digestSz;
            }
            return ret;
        }
        /* fall-through when unavailable */
    }
#endif

    if (callerCtx) {
        /* No device computed the tag. Without a key named by id or label,
         * fail here so that an empty key is never set. */
    #if defined(WOLF_CRYPTO_CB) && defined(WOLF_PRIVATE_KEY_ID)
        if ((hmac->idLen <= 0) && (hmac->labelLen <= 0))
    #endif
        {
            return MISSING_KEY;
        }
    }

    ret = 0;
    if (!callerCtx) {
        ret = wc_HmacInit(hmac, heap, devId);
    }
    if (ret == 0) {
        ret = wc_HmacSetKey(hmac, type, key, keySz);
        if (ret == 0) {
            ret = wc_HmacUpdate(hmac, in, inSz);
            HMAC_SUBOP_WAIT(ret, hmac);
        }
        if (ret == 0) {
            ret = wc_HmacFinal(hmac, out);
            HMAC_SUBOP_WAIT(ret, hmac);
        }
        /* The caller frees a context that it initialized. */
        if (!callerCtx) {
            wc_HmacFree(hmac);
        }
    }
    if (ret == 0) {
        *outSz = digestSz;
    }

    return ret;
}

int wc_HmacGenerate(int type, byte* out, word32* outSz,
                    const byte* in, word32 inSz,
                    const byte* key, word32 keySz)
{
    int ret;
    const byte emptyKey = 0;
    WC_DECLARE_VAR(hmac, Hmac, 1, 0);

    /* No context from the caller here, so a NULL key is a key of zero
     * length. */
    if (key == NULL) {
        if (keySz != 0) {
            return BAD_FUNC_ARG;
        }
        key = &emptyKey;
    }

    WC_ALLOC_VAR_EX(hmac, Hmac, 1, NULL, DYNAMIC_TYPE_HMAC,
        return MEMORY_E);

    ret = wc_HmacGenerate_ex(hmac, type, out, outSz, in, inSz, key, keySz,
                             NULL, INVALID_DEVID);

    WC_FREE_VAR_EX(hmac, NULL, DYNAMIC_TYPE_HMAC);

    return ret;
}

/* One-shot HMAC verify for use with a crypto callback device. Without one, use
 * wc_HmacVerify(). hmac and key are used as in wc_HmacGenerate_ex(): with a
 * NULL key, hmac must be initialized by the caller.
 * checkSz must be the digest size of type.
 *
 * returns 0 when the tag matches, MAC_CMP_FAILED_E when it does not,
 * otherwise failure.
 */
int wc_HmacVerify_ex(Hmac* hmac, int type, const byte* check, word32 checkSz,
                     const byte* in, word32 inSz,
                     const byte* key, word32 keySz,
                     void* heap, int devId)
{
    int    ret;
    byte   tag[WC_MAX_DIGEST_SIZE];
    word32 tagSz = sizeof(tag);

    if (check == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = wc_HmacSizeByType(type);
    if (ret < 0) {
        return ret;
    }
    if (checkSz != (word32)ret) {
        return BAD_FUNC_ARG;
    }

    XMEMSET(tag, 0, sizeof(tag));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("wc_HmacVerify_ex tag", tag, sizeof(tag));
#endif

    ret = wc_HmacGenerate_ex(hmac, type, tag, &tagSz, in, inSz, key, keySz,
                             heap, devId);
    if (ret == 0 && ConstantCompare(check, tag, (int)checkSz) != 0) {
        ret = MAC_CMP_FAILED_E;
    }

    ForceZero(tag, sizeof(tag));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(tag, sizeof(tag));
#endif

    return ret;
}

int wc_HmacVerify(int type, const byte* check, word32 checkSz,
                  const byte* in, word32 inSz,
                  const byte* key, word32 keySz)
{
    int ret;
    const byte emptyKey = 0;
    WC_DECLARE_VAR(hmac, Hmac, 1, 0);

    /* No context from the caller here, so a NULL key is a key of zero
     * length. */
    if (key == NULL) {
        if (keySz != 0) {
            return BAD_FUNC_ARG;
        }
        key = &emptyKey;
    }

    WC_ALLOC_VAR_EX(hmac, Hmac, 1, NULL, DYNAMIC_TYPE_HMAC,
        return MEMORY_E);

    ret = wc_HmacVerify_ex(hmac, type, check, checkSz, in, inSz, key, keySz,
                           NULL, INVALID_DEVID);

    WC_FREE_VAR_EX(hmac, NULL, DYNAMIC_TYPE_HMAC);

    return ret;
}

#ifdef HAVE_HKDF

    /* HMAC-KDF-Extract.
     * RFC 5869 - HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
     *
     * type     The hash algorithm type.
     * salt     The optional salt value.
     * saltSz   The size of the salt.
     * inKey    The input keying material.
     * inKeySz  The size of the input keying material.
     * out      The pseudorandom key with the length that of the hash.
     * returns 0 on success, otherwise failure.
     */
    int wc_HKDF_Extract_ex(int type, const byte* salt, word32 saltSz,
        const byte* inKey, word32 inKeySz, byte* out, void* heap, int devId)
    {
        byte   tmp[WC_MAX_DIGEST_SIZE]; /* localSalt helper */
        WC_DECLARE_VAR(myHmac, Hmac, 1, 0);
        int    ret;
        const  byte* localSalt;  /* either points to user input or tmp */
        word32 hashSz;

        if (out == NULL || (inKey == NULL && inKeySz > 0) ||
                (salt == NULL && saltSz > 0)) {
            return BAD_FUNC_ARG;
        }

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
        /* The HKDF digest roster is SHA-256/384/512, refused rather than
         * indicated (mirrors fips.c HkdfDigestAllowed()). */
        switch (type) {
            case WC_SHA256:
            case WC_SHA384:
            case WC_SHA512:
                break;
            default:
                return FIPS_BAD_VALUE_E;
        }
#endif

#ifdef WOLF_CRYPTO_CB
        /* Try crypto callback first. Only CRYPTOCB_UNAVAILABLE falls back
         * to software. WC_PENDING_E is returned as-is: the caller polls,
         * re-invoking with identical arguments until it clears. */
        if (devId != INVALID_DEVID) {
            ret = wc_CryptoCb_Hkdf_Extract(type, salt, saltSz, inKey, inKeySz,
                                           out, devId);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
        }
#endif

        ret = wc_HmacSizeByType(type);
        if (ret < 0) {
            return ret;
        }
        hashSz = (word32)ret;

        WC_ALLOC_VAR_EX(myHmac, Hmac, 1, NULL, DYNAMIC_TYPE_HMAC,
            return MEMORY_E);

        localSalt = salt;
        if (localSalt == NULL) {
            XMEMSET(tmp, 0, hashSz);
            localSalt = tmp;
            saltSz    = hashSz;
        }

        ret = wc_HmacInit(myHmac, heap, devId);
        if (ret == 0) {
        #if FIPS_VERSION3_GE(6,0,0)
            ret = wc_HmacSetKey_ex(myHmac, type, localSalt, saltSz,
                                   FIPS_ALLOW_SHORT);
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
            /* The salt is HKDF's own input, not an HMAC-service SSP: the
             * extract keying is internal, so the admission is neither
             * marked nor indicated here (SP 800-56C governs the KDF's own
             * approval accounting). */
            if (ret == WC_FIPS_KEY_TAINT_INDICATION) {
                WC_FIPS_KEY_TAINT_CLEAR(myHmac);
                ret = 0;
            }
#endif
        #else
            ret = wc_HmacSetKey(myHmac, type, localSalt, saltSz);
        #endif
            if (ret == 0) {
                ret = wc_HmacUpdate(myHmac, inKey, inKeySz);
                HMAC_SUBOP_WAIT(ret, myHmac);
            }
            if (ret == 0) {
                ret = wc_HmacFinal(myHmac,  out);
                HMAC_SUBOP_WAIT(ret, myHmac);
            }
            wc_HmacFree(myHmac);
        }
        WC_FREE_VAR_EX(myHmac, NULL, DYNAMIC_TYPE_HMAC);

        return ret;
    }

    int wc_HKDF_Extract(int type, const byte* salt, word32 saltSz,
                        const byte* inKey, word32 inKeySz, byte* out)
    {
        return wc_HKDF_Extract_ex(type, salt, saltSz, inKey, inKeySz, out, NULL,
            INVALID_DEVID);
    }

    /* RFC 5869 sec 2.3: HKDF-Expand outputs at most 255 hash blocks. */
    #define HKDF_MAX_BLOCKS 255

    /* HMAC-KDF-Expand.
     * RFC 5869 - HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
     *
     * type     The hash algorithm type.
     * inKey    The input key.
     * inKeySz  The size of the input key.
     * info     The application specific information.
     * infoSz   The size of the application specific information.
     * out      The output keying material.
     * returns 0 on success, otherwise failure.
     */
    int wc_HKDF_Expand_ex(int type, const byte* inKey, word32 inKeySz,
                       const byte* info, word32 infoSz, byte* out, word32 outSz,
                       void* heap, int devId)
    {
        byte   tmp[WC_MAX_DIGEST_SIZE];
        WC_DECLARE_VAR(myHmac, Hmac, 1, 0);
        int    ret = 0;
        word32 outIdx = 0;
        word32 hashSz;
        byte   n = 0x1;
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
        int    shortPrk = 0;
#endif

        if (out == NULL || (inKey == NULL && inKeySz > 0)) {
            return BAD_FUNC_ARG;
        }

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
        /* The HKDF digest roster is SHA-256/384/512, refused rather than
         * indicated (mirrors fips.c HkdfDigestAllowed()). */
        switch (type) {
            case WC_SHA256:
            case WC_SHA384:
            case WC_SHA512:
                break;
            default:
                return FIPS_BAD_VALUE_E;
        }
#endif

        ret = wc_HmacSizeByType(type);
        if (ret < 0) {
            return ret;
        }
        else if (ret == 0)
            return BAD_FUNC_ARG;

        hashSz = (word32)ret;

        /* RFC 5869 sec 2.3: L <= 255*HashLen, so N = ceil(L/HashLen) is at
         * most HKDF_MAX_BLOCKS. */
        if (outSz/hashSz + ((outSz % hashSz) != 0) > HKDF_MAX_BLOCKS)
            return BAD_FUNC_ARG;

#ifdef WOLF_CRYPTO_CB
        /* Try crypto callback first. WC_PENDING_E is returned to the
         * caller to poll, as in wc_HKDF_Extract_ex(). */
        if (devId != INVALID_DEVID) {
            ret = wc_CryptoCb_Hkdf_Expand(type, inKey, inKeySz, info, infoSz,
                                           out, outSz, devId);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
        }
#endif

        WC_ALLOC_VAR_EX(myHmac, Hmac, 1, NULL, DYNAMIC_TYPE_HMAC,
            return MEMORY_E);

        ret = wc_HmacInit(myHmac, heap, devId);
        if (ret != 0) {
            WC_FREE_VAR_EX(myHmac, NULL, DYNAMIC_TYPE_HMAC);
            return ret;
        }

        XMEMSET(tmp, 0, WC_MAX_DIGEST_SIZE);
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("wc_HKDF_Expand_ex tmp", tmp, WC_MAX_DIGEST_SIZE);
#endif

        while (outIdx < outSz) {
            word32 tmpSz = (n == 1) ? 0 : hashSz;
            word32 left = outSz - outIdx;

        #if FIPS_VERSION3_GE(6,0,0)
            ret = wc_HmacSetKey_ex(myHmac, type, inKey, inKeySz,
                                   FIPS_ALLOW_SHORT);
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
            /* A PRK under 112 bits is admitted and the expansion computed:
             * the keying is internal, so fold the admission and retire its
             * mark, and deliver the indication once, at the tail, with the
             * completed OKM. */
            if (ret == WC_FIPS_KEY_TAINT_INDICATION) {
                WC_FIPS_KEY_TAINT_CLEAR(myHmac);
                shortPrk = 1;
                ret = 0;
            }
#endif
        #else
            ret = wc_HmacSetKey(myHmac, type, inKey, inKeySz);
        #endif
            if (ret != 0)
                break;
            ret = wc_HmacUpdate(myHmac, tmp, tmpSz);
            HMAC_SUBOP_WAIT(ret, myHmac);
            if (ret != 0)
                break;
            ret = wc_HmacUpdate(myHmac, info, infoSz);
            HMAC_SUBOP_WAIT(ret, myHmac);
            if (ret != 0)
                break;
            ret = wc_HmacUpdate(myHmac, &n, 1);
            HMAC_SUBOP_WAIT(ret, myHmac);
            if (ret != 0)
                break;
            ret = wc_HmacFinal(myHmac, tmp);
            HMAC_SUBOP_WAIT(ret, myHmac);
            if (ret != 0)
                break;

            left = min(left, hashSz);
            XMEMCPY(out+outIdx, tmp, left);

            outIdx += left;
            n++;
        }
        if (ret != 0) {
            /* Partial OKM is not released (ISO/IEC 19790 7.9.7). */
            ForceZero(out, outSz);
        }

        ForceZero(tmp, WC_MAX_DIGEST_SIZE);
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(tmp, WC_MAX_DIGEST_SIZE);
#endif
        wc_HmacFree(myHmac);
        WC_FREE_VAR_EX(myHmac, NULL, DYNAMIC_TYPE_HMAC);

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
        /* SP 800-56C Rev. 2 sec 5: an expansion keyed below 112 bits of
         * security strength is computed, with the non-approved indication
         * (FIPS 140-3 IG 2.4.C).  A failed expansion keeps its own code,
         * and its wiped output. */
        if (shortPrk)
            ret = WC_FIPS_SERVICE_RESULT(ret);
#endif

        return ret;
    }

    int wc_HKDF_Expand(int type, const byte* inKey, word32 inKeySz,
                       const byte* info, word32 infoSz, byte* out, word32 outSz)
    {
        return wc_HKDF_Expand_ex(type, inKey, inKeySz, info, infoSz, out, outSz,
            NULL, INVALID_DEVID);
    }

    /* HMAC-KDF.
     * RFC 5869 - HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
     *
     * type     The hash algorithm type.
     * inKey    The input keying material.
     * inKeySz  The size of the input keying material.
     * salt     The optional salt value.
     * saltSz   The size of the salt.
     * info     The application specific information.
     * infoSz   The size of the application specific information.
     * out      The output keying material.
     * returns 0 on success, otherwise failure.
     */
    int wc_HKDF_ex(int type, const byte* inKey, word32 inKeySz,
                   const byte* salt, word32 saltSz, const byte* info,
                   word32 infoSz, byte* out, word32 outSz, void* heap,
                   int devId)
    {
        byte   prk[WC_MAX_DIGEST_SIZE];
        word32 hashSz;
        int    ret;

        (void)devId; /* suppress unused parameter warning */

#ifdef WOLF_CRYPTO_CB
        /* Try crypto callback first. WC_PENDING_E is returned to the
         * caller to poll, as in wc_HKDF_Extract_ex(). */
        if (devId != INVALID_DEVID) {
             ret = wc_CryptoCb_Hkdf(type, inKey, inKeySz, salt, saltSz, info,
                                   infoSz, out, outSz, devId);
            if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
                return ret;
        }
#endif

        ret = wc_HmacSizeByType(type);
        if (ret < 0)
            return ret;
        hashSz = (word32)ret;

#ifdef WOLFSSL_CHECK_MEM_ZERO
        XMEMSET(prk, 0, WC_MAX_DIGEST_SIZE);
        wc_MemZero_Add("wc_HKDF_ex prk", prk, WC_MAX_DIGEST_SIZE);
#endif
        /* Restartable, not resumable: the retry redoes extract, so a
         * device that pends must serve the repeat from its result. */
        ret = wc_HKDF_Extract_ex(type, salt, saltSz, inKey, inKeySz, prk, heap,
                                 devId);
        if (ret == 0) {
            ret = wc_HKDF_Expand_ex(type, prk, hashSz, info, infoSz,
                                    out, outSz, heap, devId);
        }
        ForceZero(prk, WC_MAX_DIGEST_SIZE);
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(prk, WC_MAX_DIGEST_SIZE);
#endif
        return ret;
    }

    int wc_HKDF(int type, const byte* inKey, word32 inKeySz, const byte* salt,
                word32 saltSz, const byte* info, word32 infoSz, byte* out,
                word32 outSz)
    {
        return wc_HKDF_ex(type, inKey, inKeySz, salt, saltSz, info, infoSz, out,
                          outSz, NULL, INVALID_DEVID);
    }

#endif /* HAVE_HKDF */

#undef HMAC_SUBOP_WAIT

#endif /* NO_HMAC */
