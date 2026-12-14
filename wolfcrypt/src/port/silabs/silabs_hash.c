/* silabs_hash.c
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

/* Silicon Labs Secure Element Manager Hashing Function */

#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif


#include <wolfssl/wolfcrypt/settings.h>

#if defined(WOLFSSL_SILABS_SE_TYPES)

#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

#include <wolfssl/wolfcrypt/port/silabs/silabs_hash.h>

static sl_se_hash_type_t wc_silabs_gethashtype(enum wc_HashType type)
{
 /* set init state */
    switch ((int)type) {
    case WC_HASH_TYPE_SHA:
        return SL_SE_HASH_SHA1;
        break;
    case WC_HASH_TYPE_SHA224:
        return SL_SE_HASH_SHA224;
        break;
    case WC_HASH_TYPE_SHA256:
        return SL_SE_HASH_SHA256;
#ifdef WOLFSSL_SILABS_SE_SHA384
    case WC_HASH_TYPE_SHA384:
        return SL_SE_HASH_SHA384;
#endif
#ifdef WOLFSSL_SILABS_SE_SHA512
    case WC_HASH_TYPE_SHA512:
        return SL_SE_HASH_SHA512;
#endif
    default:
        break;
    }
    return SL_SE_HASH_NONE;
}

/* The _status variants hand back the raw SE Manager status so an unimplemented
 * command (which the callback port turns into a software fallback) can be told
 * from a hardware failure. The plain wrappers still return 0 or WC_HW_E. */
int wc_silabs_se_hash_init_status(wc_silabs_sha_t* sha, enum wc_HashType type)
{
    sl_se_hash_type_t ht = wc_silabs_gethashtype(type);

    if (ht == SL_SE_HASH_NONE) {
        return (int)SL_STATUS_NOT_SUPPORTED;
    }

    /* set sizes and state */
    XMEMSET(sha, 0, sizeof(wc_silabs_sha_t));

    /* set init state */
#ifdef WOLFSSL_SILABS_SE_ACCEL_3
    return (int)sl_se_hash_starts(&sha->hash_ctx, &sha->cmd_ctx, ht,
        &sha->hash_type_ctx);
#else
    return (int)sl_se_hash_multipart_starts(&sha->hash_type_ctx, &sha->cmd_ctx,
        ht);
#endif
}

int wc_silabs_se_hash_update_status(wc_silabs_sha_t* sha, const byte* data,
    word32 len)
{
#ifdef WOLFSSL_SILABS_SE_ACCEL_3
    return (int)sl_se_hash_update(&sha->hash_ctx, data, len);
#else
    return (int)sl_se_hash_multipart_update(&sha->hash_type_ctx, &sha->cmd_ctx,
        data, len);
#endif
}

int wc_silabs_se_hash_final_status(wc_silabs_sha_t* sha, byte* hash, word32 len)
{
#ifdef WOLFSSL_SILABS_SE_ACCEL_3
    return (int)sl_se_hash_finish(&sha->hash_ctx, hash, len);
#else
    return (int)sl_se_hash_multipart_finish(&sha->hash_type_ctx, &sha->cmd_ctx,
        hash, len);
#endif
}

int wc_silabs_se_hash_init (wc_silabs_sha_t* sha, enum wc_HashType type)
{
    int status = wc_silabs_se_hash_init_status(sha, type);

    if ((sl_status_t)status == SL_STATUS_NOT_SUPPORTED) {
        return NOT_COMPILED_IN;
    }

    return ((sl_status_t)status == SL_STATUS_OK) ? 0 : WC_HW_E;
}

int wc_silabs_se_hash_update(wc_silabs_sha_t* sha, const byte* data,
    word32 len)
{
    int status = wc_silabs_se_hash_update_status(sha, data, len);

    return ((sl_status_t)status == SL_STATUS_OK) ? 0 : WC_HW_E;
}

int wc_silabs_se_hash_final(wc_silabs_sha_t* sha, byte* hash, word32 len)
{
    int status = wc_silabs_se_hash_final_status(sha, hash, len);

    return ((sl_status_t)status == SL_STATUS_OK) ? 0 : WC_HW_E;
}


#if defined(WOLFSSL_SILABS_SE_ACCEL)
/* Below this point the SE replaces the software hash implementations outright.
 * The crypto callback port leaves them in place and drives the SE through the
 * wc_silabs_se_hash_* helpers above instead. */

static int wc_HashUpdate_ex(wc_silabs_sha_t* sha, const byte* data, word32 len)
{
    int ret = 0;

    if (sha == NULL || (data == NULL && len > 0)) {
        return BAD_FUNC_ARG;
    }

    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        ret = wc_silabs_se_hash_update(sha, data, len);
        wolfSSL_CryptHwMutexUnLock();
    }
    return ret;
}

static int wc_HashFinal_ex(wc_silabs_sha_t* sha, byte* hash, word32 len)
{
    int ret = 0;

    if (sha == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

    ret = wolfSSL_CryptHwMutexLock();
    if (ret == 0) {
        ret = wc_silabs_se_hash_final(sha, hash, len);
        wolfSSL_CryptHwMutexUnLock();
    }

    return ret;
}

#ifndef NO_SHA

int wc_InitSha_ex(wc_Sha* sha, void* heap, int devId)
{
    if (sha == NULL) {
        return BAD_FUNC_ARG;
    }
#ifdef WOLFSSL_HASH_KEEP
    sha->msg = NULL;
    sha->used = 0;
    sha->len = 0;
#endif
    (void)devId;
    (void)heap;

    return wc_silabs_se_hash_init(&sha->silabsCtx, WC_HASH_TYPE_SHA);
}

int wc_ShaUpdate(wc_Sha* sha, const byte* data, word32 len)
{
    return wc_HashUpdate_ex(&sha->silabsCtx, data, len);
}

int wc_ShaFinal(wc_Sha* sha, byte* hash)
{
    int ret = wc_HashFinal_ex(&sha->silabsCtx, hash, WC_SHA_DIGEST_SIZE);

    (void)wc_InitSha(sha);  /* reset state */

    return ret;
}

#endif /* ! NO_SHA */

#ifndef NO_SHA256
int wc_InitSha256_ex(wc_Sha256* sha, void* heap, int devId)
{
    if (sha == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)devId;
    (void)heap;

    return wc_silabs_se_hash_init(&sha->silabsCtx, WC_HASH_TYPE_SHA256);
}


int wc_Sha256Update(wc_Sha256* sha, const byte* data, word32 len)
{
    return wc_HashUpdate_ex(&sha->silabsCtx, data, len);
}

int wc_Sha256Final(wc_Sha256* sha, byte* hash)
{
    int ret = wc_HashFinal_ex(&sha->silabsCtx, hash, WC_SHA256_DIGEST_SIZE);

    (void)wc_InitSha256(sha);  /* reset state */

    return ret;
}
#endif /* ! NO_SHA256 */

#ifdef WOLFSSL_SHA224
int wc_InitSha224_ex(wc_Sha224* sha, void* heap, int devId)
{
    if (sha == NULL) {
        return BAD_FUNC_ARG;
    }

    /* Only the silabs context hashes, but Free reads the other fields,
     * such as the kept message buffer. */
    XMEMSET(sha, 0, sizeof(*sha));
    sha->heap = heap;
#ifdef WOLF_CRYPTO_CB
    sha->devId = devId;
#else
    (void)devId;
#endif

    return wc_silabs_se_hash_init(&sha->silabsCtx, WC_HASH_TYPE_SHA224);
}


int wc_Sha224Update(wc_Sha224* sha, const byte* data, word32 len)
{
    return wc_HashUpdate_ex(&sha->silabsCtx, data, len);
}

int wc_Sha224Final(wc_Sha224* sha, byte* hash)
{
    int ret = wc_HashFinal_ex(&sha->silabsCtx, hash, WC_SHA224_DIGEST_SIZE);

    /* reset only the SE state; keep heap and any kept message buffer */
    (void)wc_silabs_se_hash_init(&sha->silabsCtx, WC_HASH_TYPE_SHA224);

    return ret;
}
#endif /* WOLFSSL_SHA224 */

#ifdef WOLFSSL_SILABS_SHA384
int wc_InitSha384_ex(wc_Sha384* sha, void* heap, int devId)
{
    if (sha == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)devId;
    (void)heap;

    return wc_silabs_se_hash_init(&sha->silabsCtx, WC_HASH_TYPE_SHA384);
}


int wc_Sha384Update(wc_Sha384* sha, const byte* data, word32 len)
{
    return wc_HashUpdate_ex(&sha->silabsCtx, data, len);
}

int wc_Sha384Final(wc_Sha384* sha, byte* hash)
{
    int ret = wc_HashFinal_ex(&sha->silabsCtx, hash, WC_SHA384_DIGEST_SIZE);

    (void)wc_InitSha384(sha);  /* reset state */

    return ret;
}
#endif /* WOLFSSL_SILABS_SHA384 */

#ifdef WOLFSSL_SILABS_SHA512
int wc_InitSha512_ex(wc_Sha512* sha, void* heap, int devId)
{
    int ret;
    if (sha == NULL) {
        return BAD_FUNC_ARG;
    }

    (void)devId;
    (void)heap;

    ret = wc_silabs_se_hash_init(&sha->silabsCtx, WC_HASH_TYPE_SHA512);
#if defined(WOLFSSL_SHA512_HASHTYPE)
    if (ret == 0) {
        sha->hashType = WC_HASH_TYPE_SHA512;
    }
#endif
    return ret;
}


int wc_Sha512Update(wc_Sha512* sha, const byte* data, word32 len)
{
    return wc_HashUpdate_ex(&sha->silabsCtx, data, len);
}

int wc_Sha512Final(wc_Sha512* sha, byte* hash)
{
    int ret = wc_HashFinal_ex(&sha->silabsCtx, hash, WC_SHA512_DIGEST_SIZE);

    (void)wc_InitSha512(sha);  /* reset state */

    return ret;
}
#endif /* WOLFSSL_SILABS_SHA512 */

#endif /* WOLFSSL_SILABS_SE_ACCEL */

#endif /* WOLFSSL_SILABS_SE_TYPES */
