/* wolfmath.c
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

/* common functions between all math libraries */

/* HAVE_WOLF_BIGINT: Used with asynchronous crypto hardware where "raw" math
 *                   buffers are required.
 * NO_BIG_INT: Disable support for all multi-precision math libraries
 */

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#include <wolfssl/wolfcrypt/wolfmath.h>

#ifdef WC_ECC_DERIVE_PUB_HELPER
    #include <wolfssl/wolfcrypt/ecc.h>
#endif

#ifdef WOLFSSL_ASYNC_CRYPT
    #include <wolfssl/wolfcrypt/async.h>
#endif

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#if !defined(NO_BIG_INT) || defined(WOLFSSL_SP_MATH)

#if !defined(WC_NO_GLOBAL_OBJECT_POINTERS) && \
    ((!defined(WC_NO_CACHE_RESISTANT) && \
      ((defined(HAVE_ECC) && defined(ECC_TIMING_RESISTANT)) || \
       (defined(USE_FAST_MATH) && defined(TFM_TIMING_RESISTANT)))) || \
     ((defined(WOLFSSL_SP_MATH_ALL) && !defined(WOLFSSL_RSA_VERIFY_ONLY) && \
       !defined(WOLFSSL_RSA_PUBLIC_ONLY)) || !defined(NO_DH) || \
      defined(OPENSSL_ALL) && defined(WC_PROTECT_ENCRYPTED_MEM)))

    /* all off / all on pointer addresses for constant calculations */
    /* ecc.c uses same table */
    const wc_ptr_t wc_off_on_addr[2] =
    {
    #if defined(WC_64BIT_CPU)
        W64LIT(0x0000000000000000),
        W64LIT(0xffffffffffffffff)
    #elif defined(WC_16BIT_CPU)
        0x0000U,
        0xffffU
    #else
        /* 32 bit */
        0x00000000U,
        0xffffffffU
    #endif
    };
#endif


/* reverse an array, used for radix code */
void mp_reverse(unsigned char *s, int len)
{
    int ix, iy;

    if (s == NULL)
        return;

    ix = 0;
    iy = len - 1;
    while (ix < iy) {
        unsigned char t = s[ix];
        s[ix] = s[iy];
        s[iy] = t;
        ++ix;
        --iy;
    }
}

int mp_get_digit_count(const mp_int* a)
{
    if (a == NULL)
        return 0;

    return (int)a->used;
}

mp_digit mp_get_digit(const mp_int* a, int n)
{
    if (a == NULL || n < 0)
        return 0;

    return ((unsigned int)n >= (unsigned int)a->used) ? 0 : a->dp[n];
}

#if defined(HAVE_ECC) || defined(WOLFSSL_MP_COND_COPY)
/* Conditionally copy a into b. Performed in constant time.
 *
 * a     MP integer to copy.
 * copy  On 1, copy a into b. on 0 leave b unchanged.
 * b     MP integer to copy into.
 * returns BAD_FUNC_ARG when a or b is NULL, MEMORY_E when growing b fails and
 *         MP_OKAY otherwise.
 */
int mp_cond_copy(mp_int* a, int copy, mp_int* b)
{
    int err = MP_OKAY;
#if defined(SP_WORD_SIZE) && SP_WORD_SIZE == 8
    unsigned int mask = (unsigned int)0 - copy;
#else
    mp_digit mask = (mp_digit)0 - (mp_digit)copy;
#endif

    if (a == NULL || b == NULL)
        err = BAD_FUNC_ARG;

    /* Ensure b has enough space to copy a into */
    if (err == MP_OKAY)
        err = mp_grow(b, (int)a->used + 1);
    if (err == MP_OKAY) {
    #if defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)
        unsigned int i;
    #else
        int i;
    #endif
        /* When mask 0, b is unchanged2
         * When mask all set, b ^ b ^ a = a
         */
        /* Conditionally copy all digits and then number of used digits.
         * mp_get_digit() returns 0 when index greater than available digit.
         */
        for (i = 0; i < a->used; i++) {
            b->dp[i] ^= (mp_get_digit(a, (int)i) ^ mp_get_digit(b, (int)i)) & mask;
        }
        for (; i < b->used; i++) {
            b->dp[i] ^= (mp_get_digit(a, (int)i) ^ mp_get_digit(b, (int)i)) & mask;
        }
        b->used ^= (a->used ^ b->used) & (wc_mp_size_t)mask;
#if (!defined(WOLFSSL_SP_MATH) && !defined(WOLFSSL_SP_MATH_ALL)) || \
    defined(WOLFSSL_SP_INT_NEGATIVE)
        b->sign ^= (wc_mp_sign_t)(a->sign ^ b->sign) & (wc_mp_sign_t)mask;
#endif
    }

    return err;
}
#endif /* HAVE_ECC || WOLFSSL_MP_COND_COPY */


#ifndef WC_NO_RNG
int mp_get_rand_digit(WC_RNG* rng, mp_digit* d)
{
    return wc_RNG_GenerateBlock(rng, (byte*)d, sizeof(mp_digit));
}

int mp_rand(mp_int* a, int digits, WC_RNG* rng)
{
    int ret = 0;
    int cnt = digits * (int)sizeof(mp_digit);

    if (rng == NULL) {
        ret = MISSING_RNG_E;
    }
    else if (a == NULL || digits <= 0) {
        ret = BAD_FUNC_ARG;
    }

#ifdef USE_INTEGER_HEAP_MATH
    /* allocate space for digits */
    if (ret == MP_OKAY) {
        /* Zeroed first, so no wider value already in a survives. */
        ret = mp_2expt(a, digits * DIGIT_BIT - 1);
    }
#else
#if defined(WOLFSSL_SP_MATH) || defined(WOLFSSL_SP_MATH_ALL)
    if ((ret == MP_OKAY) && ((unsigned int)digits > a->size))
#else
    if ((ret == MP_OKAY) && (digits > FP_SIZE))
#endif
    {
        ret = BAD_FUNC_ARG;
    }
    if (ret == MP_OKAY) {
#ifdef USE_FAST_MATH
        mp_zero(a);
#endif
        a->used = (wc_mp_size_t)digits;
    }
#endif
    /* fill the data with random bytes */
    if (ret == MP_OKAY) {
        ret = wc_RNG_GenerateBlock(rng, (byte*)a->dp, (word32)cnt);
    }
    if (ret == MP_OKAY) {
#ifdef USE_INTEGER_HEAP_MATH
        int i;
        /* Mask down each digit to only bits used */
        for (i = 0; i < a->used; i++) {
            a->dp[i] &= MP_MASK;
        }
#endif
        /* ensure top digit is not zero */
        while ((ret == MP_OKAY) && (a->dp[a->used - 1] == 0)) {
            ret = mp_get_rand_digit(rng, &a->dp[a->used - 1]);
#ifdef USE_INTEGER_HEAP_MATH
            a->dp[a->used - 1] &= MP_MASK;
#endif
        }
    }

    return ret;
}
#endif /* !WC_NO_RNG */

#if defined(HAVE_ECC) || defined(WOLFSSL_EXPORT_INT)
/* export an mp_int as unsigned char or hex string
 * encType is WC_TYPE_UNSIGNED_BIN or WC_TYPE_HEX_STR
 * return MP_OKAY on success */
int wc_export_int(mp_int* mp, byte* buf, word32* len, word32 keySz,
    int encType)
{
    int err;

    if (mp == NULL || buf == NULL || len == NULL)
        return BAD_FUNC_ARG;

    if (encType == WC_TYPE_HEX_STR) {
        /* for WC_TYPE_HEX_STR the keySz is not used.
         * The size is computed via mp_radix_size and checked with len input */
    #ifdef WC_MP_TO_RADIX
        int size = 0;
        err = mp_radix_size(mp, MP_RADIX_HEX, &size);
        if (err == MP_OKAY) {
            /* make sure we can fit result */
            if (*len < (word32)size) {
                *len = (word32)size;
                return BUFFER_E;
            }
            *len = (word32)size;
            err = mp_tohex(mp, (char*)buf);
        }
    #else
        err = NOT_COMPILED_IN;
    #endif
    }
    else {
        /* for WC_TYPE_UNSIGNED_BIN keySz is used to zero pad.
         * The key size is always returned as the size */
        int mpSz = 0;
        if (*len < keySz) {
            *len = keySz;
            return BUFFER_E;
        }
        *len = keySz;
        mpSz = mp_unsigned_bin_size(mp);
        if (mpSz < 0 || (word32)mpSz > keySz) {
            return BUFFER_E;
        }
        XMEMSET(buf, 0, *len);
        err = mp_to_unsigned_bin(mp, buf + (keySz - (word32)mpSz));
    }

    return err;
}
#endif

#ifdef HAVE_WOLF_BIGINT
void wc_bigint_init(WC_BIGINT* a)
{
    if (a != NULL) {
        a->buf = NULL;
        a->len = 0;
        a->heap = NULL;
    }
}

int wc_bigint_alloc(WC_BIGINT* a, word32 sz)
{
    int err = MP_OKAY;

    if (a == NULL)
        return BAD_FUNC_ARG;

    if (sz > 0) {
        if (a->buf && sz > a->len) {
            wc_bigint_free(a);
        }
        if (a->buf == NULL) {
            a->buf = (byte*)XMALLOC(sz, a->heap, DYNAMIC_TYPE_WOLF_BIGINT);
            if (a->buf == NULL) {
                err = MP_MEM;
            }
        }
        else {
            XMEMSET(a->buf, 0, sz);
        }
    }
    a->len = sz;

    return err;
}

/* assumes input is big endian format */
int wc_bigint_from_unsigned_bin(WC_BIGINT* a, const byte* in, word32 inlen)
{
    int err;

    if (a == NULL || in == NULL || inlen == 0)
        return BAD_FUNC_ARG;

    err = wc_bigint_alloc(a, inlen);
    if (err == 0) {
        XMEMCPY(a->buf, in, inlen);
    }

    return err;
}

int wc_bigint_to_unsigned_bin(WC_BIGINT* a, byte* out, word32* outlen)
{
    word32 sz;

    if (a == NULL || out == NULL || outlen == NULL || *outlen == 0)
        return BAD_FUNC_ARG;

    /* trim to fit into output buffer */
    sz = a->len;
    if (a->len > *outlen) {
        WOLFSSL_MSG("wc_bigint_export: Truncating output");
        sz = *outlen;
    }

    if (a->buf) {
        XMEMCPY(out, a->buf, sz);
    }

    *outlen = sz;

    return MP_OKAY;
}

void wc_bigint_zero(WC_BIGINT* a)
{
    if (a && a->buf) {
        ForceZero(a->buf, a->len);
    }
}

void wc_bigint_free(WC_BIGINT* a)
{
    if (a) {
        XFREE(a->buf, a->heap, DYNAMIC_TYPE_WOLF_BIGINT);
        a->buf = NULL;
        a->len = 0;
    }
}

/* sz: make sure the buffer is at least that size and zero padded.
 *     A `sz == 0` will use the size of `src`.
 *     The calculated sz is stored into dst->len in `wc_bigint_alloc`.
 */
int wc_mp_to_bigint_sz(mp_int* src, WC_BIGINT* dst, word32 sz)
{
    int err;
    word32 x;

    if (src == NULL || dst == NULL)
        return BAD_FUNC_ARG;

    /* get size of source */
    x = mp_unsigned_bin_size(src);
    if (sz < x)
        sz = x;

    /* make sure destination is allocated and large enough */
    err = wc_bigint_alloc(dst, sz);
    if (err == MP_OKAY && sz > 0) {
        /* leading zero pad */
        word32 y = sz - x;
        XMEMSET(dst->buf, 0, y);

        /* export src as unsigned bin to destination buf */
        err = mp_to_unsigned_bin(src, dst->buf + y);
    }

    return err;
}

int wc_mp_to_bigint(mp_int* src, WC_BIGINT* dst)
{
    if (src == NULL || dst == NULL)
        return BAD_FUNC_ARG;

    return wc_mp_to_bigint_sz(src, dst, 0);
}

int wc_bigint_to_mp(WC_BIGINT* src, mp_int* dst)
{
    int err;

    if (src == NULL || dst == NULL)
        return BAD_FUNC_ARG;

    if (src->buf == NULL)
        return BAD_FUNC_ARG;

    err = mp_read_unsigned_bin(dst, src->buf, src->len);
    wc_bigint_free(src);

    return err;
}
#endif /* HAVE_WOLF_BIGINT */

#ifdef WC_ECC_DERIVE_PUB_HELPER
/* ecc.c's ecc_check_privkey_range() is the range check. FIPS and self-test
 * copies of ecc.c may predate it, so those builds use a copy of it here. */
#if defined(HAVE_FIPS) || defined(HAVE_SELFTEST) || \
    !defined(HAVE_ECC_KEY_IMPORT)
    #define WM_ECC_PRIV_RANGE_COPY
#endif

#ifdef WM_ECC_PRIV_RANGE_COPY
/* The scalar of a key, and dropping any unblinded copy of it. FIPS and
 * self-test copies of ecc.h may predate both. src/pk_ec.c has the same
 * split. */
#ifdef WOLFSSL_HAVE_ECC_KEY_GET_PRIV
    #define wm_ecc_get_priv(key)    wc_ecc_key_get_priv(key)
#else
    #define wm_ecc_get_priv(key)    (&((key)->k))
#endif
#if defined(HAVE_FIPS) || defined(HAVE_SELFTEST)
    #define wm_ecc_put_k(key)       WC_DO_NOTHING
#else
    #define wm_ecc_put_k(key)       ecc_put_k(key)
#endif

/* Copy of ecc_check_privkey_range() in ecc.c; keep the two in step. */
static int ecc_priv_only_check_range_copy(ecc_key* key)
{
    int ret = 0;
    mp_int* k;
    WC_DECLARE_VAR(order, mp_int, 1, 0);

    if (key->dp == NULL) {
        return BAD_FUNC_ARG;
    }
    k = wm_ecc_get_priv(key);
#ifdef WOLFSSL_SE050
    /* A key held in the secure element has a zero scalar in software. */
    if (mp_iszero(k)) {
        wm_ecc_put_k(key);
        return 0;
    }
#endif
    if (mp_iszero(k) || mp_isneg(k)) {
        wm_ecc_put_k(key);
        return ECC_PRIV_KEY_E;
    }

    WC_ALLOC_VAR_EX(order, mp_int, 1, key->heap, DYNAMIC_TYPE_ECC,
        ret=MEMORY_E);
    if (ret == 0) {
        ret = mp_init(order);
    }
    if (ret == 0) {
        ret = mp_read_radix(order, key->dp->order, MP_RADIX_HEX);
    #ifdef WOLFSSL_SM2
        /* SM2: the scalar must be less than order - 1. dp is &ecc_sets[idx]
         * for a named curve, as ecc.c tests. */
        if ((ret == 0) && (key->idx != ECC_CUSTOM_IDX) &&
                (key->dp->id == ECC_SM2P256V1)) {
            ret = mp_sub_d(order, 1, order);
        }
    #endif
        if ((ret == 0) && (mp_cmp(k, order) != MP_LT)) {
            ret = ECC_PRIV_KEY_E;
        }
        mp_clear(order);
    }
    WC_FREE_VAR_EX(order, key->heap, DYNAMIC_TYPE_ECC);
    wm_ecc_put_k(key);

    return ret;
}
#endif /* WM_ECC_PRIV_RANGE_COPY */

/* Check the scalar of a key left private-only is in [1, n-1], SP 800-56Ar3
 * section 5.6.2.1.2: the one check a scalar without its point allows, as
 * wc_ecc_check_key() needs the point. ecc.c checks it on import, but FIPS
 * copies of ecc.c may predate that. A KCAPI key whose scalar the kernel holds
 * (key->handle set) is exempt, as _ecc_validate_public_key() in ecc.c exempts
 * it, since this also runs after import.
 *
 * key  private-only key, cannot be NULL
 *
 * returns 0 when the scalar is in range, ECC_PRIV_KEY_E when it is not, or
 *         another error.
 */
static int ecc_priv_only_check_range(ecc_key* key)
{
#ifdef WOLFSSL_KCAPI_ECC
    /* The scalar is held by the kernel. */
    if (key->handle != NULL) {
        return 0;
    }
#endif
#ifdef WM_ECC_PRIV_RANGE_COPY
    return ecc_priv_only_check_range_copy(key);
#else
    return ecc_check_privkey_range(key);
#endif
}

/* One attempt at caching the public point of a private-only key. */
static int ecc_derive_pub(ecc_key* key, WC_RNG* rng)
{
#ifndef ALT_ECC_SIZE
    /* The derivation re-initializes the coordinates. With heap math they can
     * still own digits, e.g. from a full key the EC_KEY held before. */
    mp_clear(key->pubkey.x);
    mp_clear(key->pubkey.y);
    mp_clear(key->pubkey.z);
#endif
#if defined(HAVE_SELFTEST) || \
    (defined(HAVE_FIPS) && FIPS_VERSION_LT(5,0))
    (void)rng;
    return wc_ecc_make_pub(key, NULL);
#else
    return wc_ecc_make_pub_ex(key, NULL, rng);
#endif
}

/* Derive and cache the public point of a private-only key.
 *
 * SEC1/RFC 5915 makes the publicKey field optional, so
 * wc_EccPrivateKeyDecode() can leave key->type == ECC_PRIVATEKEY_ONLY.
 * Lives here rather than in ecc.c so FIPS builds, which swap ecc.c for a
 * tagged copy, have it too.
 *
 * Completes synchronously: a pending crypto callback is called again in place,
 * up to WOLFSSL_ASYNC_MAX_REINVOKE times, and WC_PENDING_E is never returned.
 * A caller that can resume an async operation does not get to yield here.
 *
 * key  private key to complete, cannot be NULL
 * rng  RNG for blinding the generic multiply, may be NULL: key->rng is used
 *      instead. Required, on every curve, in builds that can run the generic
 *      multiply. The SP base-point multiply does not use it.
 *
 * returns 0 when the key holds a public point, ECC_PRIVATEONLY_E when the
 *         build or device has no derivation and the key was left
 *         private-only with its scalar in range (a CAAM black key, whose
 *         private part is an encrypted blob, is returned private-only
 *         unchecked), ECC_PRIV_KEY_E when such a
 *         key's scalar is out of range, MISSING_RNG_E when neither rng
 *         nor key->rng is set in a build that needs one, WC_HW_WAIT_E when a
 *         crypto callback stayed pending, or another error when the
 *         derivation failed.
 */
int wc_ecc_derive_pub_if_needed(ecc_key* key, WC_RNG* rng)
{
    int ret;

    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    if (key->type != ECC_PRIVATEKEY_ONLY) {
        return 0;
    }
#ifdef WOLFSSL_CAAM
    /* A black key holds an encrypted blob, not a scalar. */
    if (key->blackKey != 0) {
        return WC_NO_ERR_TRACE(ECC_PRIVATEONLY_E);
    }
#endif

#if !defined(HAVE_SELFTEST) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION_GE(5,0)) && \
    defined(ECC_TIMING_RESISTANT)
    if (rng == NULL) {
        rng = key->rng;
    }
#endif
#ifdef WC_ECC_DERIVE_PUB_NEEDS_RNG
    /* Fail rather than multiply by the private scalar unblinded, as RSA
     * private operations do. Required on every curve and for device keys:
     * whether the SP base-point multiply, which ignores the RNG, or the
     * generic one runs is decided in ecc.c, and a FIPS copy of ecc.c may not
     * decide as the current one does. */
    if (rng == NULL) {
        return MISSING_RNG_E;
    }
#endif
    ret = ecc_derive_pub(key, rng);
#ifdef WOLFSSL_ASYNC_CRYPT
    /* Callers read key->type and key->pubkey as soon as this returns. */
    #if defined(WOLF_CRYPTO_CB) && !defined(WOLFSSL_ASYNC_CRYPT_SW) && \
        !defined(HAVE_INTEL_QA) && !defined(HAVE_CAVIUM)
    {
        /* Crypto callbacks are the only async backend. A pending ECC callback
         * completes only when called again: wc_AsyncWait() polls, which never
         * runs it, and would wait forever. Each call restarts the derivation
         * from the private-only key. */
        int reinvoke = 0;

        while ((ret == WC_NO_ERR_TRACE(WC_PENDING_E)) &&
                (reinvoke++ < WOLFSSL_ASYNC_MAX_REINVOKE)) {
            ret = ecc_derive_pub(key, rng);
        }
        if (ret == WC_NO_ERR_TRACE(WC_PENDING_E)) {
            WOLFSSL_MSG("ECC make-pub callback still pending after retry "
                        "limit");
            ret = WC_HW_WAIT_E;
        }
    }
    #else
    ret = wc_AsyncWait(ret, &key->asyncDev, WC_ASYNC_FLAG_NONE);
    #endif
#endif

    if (ret != 0) {
        /* FIPS copies of ecc.c promote the key even when make-pub fails, and
         * a pending derivation is promoted before the device has a point. */
        key->type = ECC_PRIVATEKEY_ONLY;
    }
    /* No derivation in this build or device. WC_KEY_SIZE_E is an SP-only
     * build without this curve. */
    if ((ret == WC_NO_ERR_TRACE(NOT_COMPILED_IN)) ||
            (ret == WC_NO_ERR_TRACE(NO_VALID_DEVID)) ||
            (ret == WC_NO_ERR_TRACE(WC_KEY_SIZE_E))) {
        ret = WC_NO_ERR_TRACE(ECC_PRIVATEONLY_E);
    }
    /* A key handed back private-only has at least a scalar in range. */
    if (ret == WC_NO_ERR_TRACE(ECC_PRIVATEONLY_E)) {
        int rangeRet = ecc_priv_only_check_range(key);

        if (rangeRet != 0) {
            ret = rangeRet;
        }
    }

    return ret;
}
#endif /* WC_ECC_DERIVE_PUB_HELPER */

#endif /* !NO_BIG_INT || WOLFSSL_SP_MATH */

#ifdef HAVE_WC_INTROSPECTION
const char *wc_GetMathInfo(void)
{
    return
        "\tMulti-Precision: "
    #ifdef WOLFSSL_SP_MATH_ALL
        "Wolf(SP)"
        #ifdef WOLFSSL_SP_NO_DYN_STACK
            " no-dyn-stack"
        #endif
        " word-size=" WC_STRINGIFY(SP_WORD_SIZE)
        " bits=" WC_STRINGIFY(SP_INT_BITS)
        " sp_int.c"
    #elif defined(USE_FAST_MATH)
        "Fast"
        " max-bits=" WC_STRINGIFY(FP_MAX_BITS)
        #ifndef TFM_TIMING_RESISTANT
        " not-constant-time"
        #endif
        " tfm.c"
    #elif defined(USE_INTEGER_HEAP_MATH)
        "Heap"
        " not-constant-time"
        " integer.c"
    #elif defined(NO_BIG_INT) || defined(WOLFSSL_SP_MATH)
        "Disabled"
    #else
        "Unknown"
    #endif

    #if defined(WOLFSSL_HAVE_SP_ECC) || defined(WOLFSSL_HAVE_SP_DH) || \
        defined(WOLFSSL_HAVE_SP_RSA)
         "\n\tSingle Precision:"
        #ifdef WOLFSSL_HAVE_SP_ECC
            " ecc"
            #ifndef WOLFSSL_SP_NO_256
                " 256"
            #endif
            #ifdef WOLFSSL_SP_384
                " 384"
            #endif
            #ifdef WOLFSSL_SP_521
                " 521"
            #endif
        #endif
        #if defined(WOLFSSL_HAVE_SP_RSA) && defined(WOLFSSL_HAVE_SP_DH)
            " rsa/dh"
        #elif defined(WOLFSSL_HAVE_SP_RSA)
            " rsa"
        #elif defined(WOLFSSL_HAVE_SP_DH)
            " dh"
        #endif
        #if defined(WOLFSSL_HAVE_SP_RSA) || defined(WOLFSSL_HAVE_SP_DH)
            #ifndef WOLFSSL_SP_NO_2048
                " 2048"
            #endif
            #ifndef WOLFSSL_SP_NO_3072
                " 3072"
            #endif
            #ifdef WOLFSSL_SP_4096
                " 4096"
            #endif
        #endif
        #ifdef WOLFSSL_SP_ASM
            " asm"
        #endif

        #if !defined(WOLFSSL_SP_ASM)
            #if defined(SP_WORD_SIZE) && SP_WORD_SIZE == 32
            " sp_c32.c"
            #else
            " sp_c64.c"
            #endif
        #elif defined(WOLFSSL_SP_ARM32_ASM)
            " sp_arm32.c"
        #elif defined(WOLFSSL_SP_ARM64_ASM)
            " sp_arm64.c"
        #elif defined(WOLFSSL_SP_ARM_THUMB_ASM)
            " sp_armthumb.c"
        #elif defined(WOLFSSL_SP_ARM_CORTEX_M_ASM)
            " sp_cortexm.c"
        #elif defined(WOLFSSL_SP_X86_64_ASM)
            " sp_x86_64.c"
        #else
            " sp_[arch].c"
        #endif
    #endif

    /* other SP math options */
    #if defined(WOLFSSL_SP_MATH_ALL) || defined(WOLFSSL_HAVE_SP_ECC) || \
        defined(WOLFSSL_HAVE_SP_DH) || defined(WOLFSSL_HAVE_SP_RSA)
        #ifdef WOLFSSL_SP_SMALL
            " small"
        #endif
        #ifdef WOLFSSL_SP_NO_MALLOC
            " no-malloc"
        #endif
    #endif

    /* ARM Assembly speedups */
    #if defined(WOLFSSL_ARMASM) || defined(USE_INTEL_SPEEDUP) || \
        defined(WOLFSSL_RISCV_ASM) || defined(WOLFSSL_PPC32_ASM)
        "\n\tAssembly Speedups:"

        #ifdef WOLFSSL_ARMASM
            " ARMASM"
            #ifdef WOLFSSL_ARMASM_THUMB2
                " THUMB2"
            #endif
            #ifdef WOLFSSL_ARMASM_INLINE
                " INLINE"
            #endif
            #ifdef WOLFSSL_ARMASM_NO_HW_CRYPTO
                " NO_HW_CRYPTO"
            #endif
            #ifdef WOLFSSL_ARMASM_NO_NEON
                " NO_NEON"
            #endif
            #ifdef WOLFSSL_ARM_ARCH
                " ARM ARCH=" WC_STRINGIFY(WOLFSSL_ARM_ARCH)
            #endif
        #endif /* WOLFSSL_ARMASM */

        #ifdef USE_INTEL_SPEEDUP
            " INTELASM"
            #ifdef USE_INTEL_SPEEDUP_FOR_AES
                " AES"
            #endif
        #endif

        #ifdef WOLFSSL_RISCV_ASM
            " RISCVASM"
            #ifdef WOLFSSL_RISCV_BASE_BIT_MANIPULATION
                " REV8"
            #endif
            #ifdef WOLFSSL_RISCV_CARRYLESS
                " CLMUL CLMULH"
            #endif
            #ifdef WOLFSSL_RISCV_BIT_MANIPULATION
                " PACK"
            #endif
            #ifdef WOLFSSL_RISCV_BIT_MANIPULATION_TERNARY
                " FSL FSR FSRI CMOV CMIX"
            #endif
            #ifdef WOLFSSL_RISCV_VECTOR_BASE_BIT_MANIPULATION
                " VBREV8"
            #endif
            #ifdef WOLFSSL_RISCV_VECTOR_CARRYLESS
                " VCLMUL VCLMULH"
            #endif
            #ifdef WOLFSSL_RISCV_VECTOR_GCM
                " VGMUL VHHSH"
            #endif
            #ifdef WOLFSSL_RISCV_VECTOR_CRYPTO_ASM
                " Vector AES SHA-2"
            #endif
            #ifdef WOLFSSL_RISCV_SCALAR_CRYPTO_ASM
                " AES encrypt/decrpyt SHA-2"
            #endif
        #endif /* WOLFSSL_RISCV_ASM */

        #ifdef WOLFSSL_PPC32_ASM
            " PPC32ASM"
            #ifdef WOLFSSL_PPC32_ASM_INLINE
                " INLINE"
            #endif
            #ifdef WOLFSSL_PPC32_ASM_SMALL
                " SMALL"
            #endif
            #ifdef WOLFSSL_PPC32_ASM_SPE
                " SPE"
            #endif
        #endif /* WOLFSSL_PPC32_ASM */

        #ifdef WOLFSSL_USE_ALIGN
            " ALIGN"
        #endif
        #ifdef HAVE_INTEL_RDRAND
            " INTEL_RDRAND"
        #endif
        #ifdef HAVE_AMD_RDSEED
            " AMD_RDSEED"
        #endif
        #ifdef WOLFSSL_X86_64_BUILD
            " X86_64_BUILD"
        #endif
        #ifdef WOLFSSL_X86_BUILD
            " X86_BUILD"
        #endif
    #endif

    ;
}
#endif /* HAVE_WC_INTROSPECTION */
