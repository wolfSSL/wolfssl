/* curve25519.c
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


 /* Based On Daniel J Bernstein's curve25519 Public Domain ref10 work. */

/*
 * X25519 configuration macros:
 *
 * WC_X25519_NONBLOCK: Enable non-blocking support for key gen and shared
 *                     secret. Requires CURVE25519_SMALL. Default: off.
 */

#define _WC_BUILDING_CURVE25519_C

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#ifdef NO_CURVED25519_X64
    #undef USE_INTEL_SPEEDUP
#endif

#ifdef HAVE_CURVE25519

#if FIPS_VERSION3_GE(7,0,0)
    #if defined(USE_WINDOWS_API) && defined(_MSC_VER)
        #pragma code_seg(".fipsA$nj")
        #pragma const_seg(".fipsB$nj")
    #endif
#endif

#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/ge_operations.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <wolfssl/wolfcrypt/logging.h>
#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#if FIPS_VERSION3_GE(7,0,0)
    const unsigned int wolfCrypt_FIPS_curve25519_ro_sanity[2] =
                                                     { 0x1a2b3c4d, 0x00000024 };
    int wolfCrypt_FIPS_CURVE25519_sanity(void)
    {
        return 0;
    }
#endif

#if defined(FREESCALE_LTC_ECC)
    #include <wolfssl/wolfcrypt/port/nxp/ksdk_port.h>
#endif
#ifdef WOLFSSL_SE050
    #include <wolfssl/wolfcrypt/port/nxp/se050_port.h>
#endif

#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

#if defined(WOLFSSL_CURVE25519_BLINDING)
    #if defined(CURVE25519_SMALL)
        #error "Blinding not needed nor available for small implementation"
    #elif defined(USE_INTEL_SPEEDUP) || defined(WOLFSSL_ARMASM)
        #error "Blinding not needed nor available for assembly implementation"
    #elif defined(WOLFSSL_CURVE25519_USE_ED25519)
        #error "Ed25519 base scalar mult cannot be used with blinding "
    #endif
#endif

#if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS) && !defined(USE_INTEL_SPEEDUP)
    /* force off unneeded vector register save/restore. */
    #undef SAVE_VECTOR_REGISTERS
    #define SAVE_VECTOR_REGISTERS(fail_clause) SAVE_NO_VECTOR_REGISTERS(fail_clause)
    #undef RESTORE_VECTOR_REGISTERS
    #define RESTORE_VECTOR_REGISTERS() RESTORE_NO_VECTOR_REGISTERS()
#endif

const curve25519_set_type curve25519_sets[] = {
    {
        CURVE25519_KEYSIZE,
        "CURVE25519",
    }
};

/* base point is only referenced by the software scalar-mult paths, which are
 * compiled out under WOLF_CRYPTO_CB_ONLY_CURVE25519 */
#if !defined(WOLF_CRYPTO_CB_ONLY_CURVE25519) && \
    ((!defined(WOLFSSL_CURVE25519_USE_ED25519) && \
     !(defined(CURVED25519_X64) || (defined(WOLFSSL_ARMASM) && \
     defined(__aarch64__)))) || defined(WOLFSSL_CURVE25519_BLINDING) || \
     defined(WC_X25519_NONBLOCK))
static const word32 kCurve25519BasePoint[CURVE25519_KEYSIZE/sizeof(word32)] = {
#ifdef BIG_ENDIAN_ORDER
    0x09000000
#else
    9
#endif
};
#endif /* !WOLFSSL_CURVE25519_USE_ED25519 || WOLFSSL_CURVE25519_BLINDING */

/* Curve25519 private key must be less than order */
/* These functions clamp private k and check it */
static WC_INLINE int curve25519_priv_clamp(byte* priv)
{
    priv[0]  &= 248;
    priv[CURVE25519_KEYSIZE-1] &= 127;
    priv[CURVE25519_KEYSIZE-1] |= 64;
    return 0;
}
static WC_INLINE int curve25519_priv_clamp_check(const byte* priv)
{
    /* check that private part of key has been clamped per RFC 7748 section 5:
     *   bits 0-2 of byte 0 must be clear  (priv[0] &= 248)
     *   bit 7 of byte 31 must be clear    (priv[31] &= 127)
     *   bit 6 of byte 31 must be set      (priv[31] |= 64)  */
    int ret = 0;
    if ((priv[0] & ~248) ||
        (priv[CURVE25519_KEYSIZE-1] & 128) ||
        !(priv[CURVE25519_KEYSIZE-1] & 64)) {
        ret = ECC_BAD_ARG_E;
    }
    return ret;
}

static WC_INLINE void curve25519_copy_point(byte* out, const byte* point,
    int endian)
{
    if (endian == EC25519_BIG_ENDIAN) {
        int i;
        /* put shared secret key in Big Endian format */
        for (i = 0; i < CURVE25519_KEYSIZE; i++) {
            out[i] = point[CURVE25519_KEYSIZE - i -1];
        }
    }
    else { /* put shared secret key in Little Endian format */
        XMEMCPY(out, point, CURVE25519_KEYSIZE);
    }
}

#if defined(WOLFSSL_CURVE25519_BLINDING) && !defined(FREESCALE_LTC_ECC) && \
    !defined(WOLF_CRYPTO_CB_ONLY_CURVE25519)
static int curve25519_make_pub_blind_sw(int public_size, byte* pub,
    const byte* priv, WC_RNG* rng);
#endif

/* Compute pub = priv * basepoint(9).
 *
 * devId  [in]  Device to offer the private scalar to, or INVALID_DEVID to keep
 *              it in software.  A key passes its own devId, so an unbound key
 *              is never offloaded to whichever device happens to be registered
 *              first; a caller holding no key passes the build default.
 */
static int curve25519_make_pub_ex(int public_size, byte* pub, int private_size,
                                  const byte* priv, int devId)
{
    int ret;
#if defined(FREESCALE_LTC_ECC) && !defined(WOLF_CRYPTO_CB_ONLY_CURVE25519)
    const ECPoint* basepoint = nxp_ltc_curve25519_GetBasePoint();
    ECPoint wc_pub;
#endif

    if ((public_size != CURVE25519_KEYSIZE) ||
        (private_size != CURVE25519_KEYSIZE)) {
        return ECC_BAD_ARG_E;
    }
    if ((pub == NULL) || (priv == NULL)) {
        return ECC_BAD_ARG_E;
    }

    /* check clamping */
    ret = curve25519_priv_clamp_check(priv);
    if (ret != 0)
        return ret;

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Curve25519MakePub(devId, public_size, pub,
            private_size, priv);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#else
    (void)devId;
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_CURVE25519
    return NO_VALID_DEVID;
#else
#ifdef FREESCALE_LTC_ECC
    /* input basepoint on Weierstrass curve */
    ret = nxp_ltc_curve25519(&wc_pub, priv, basepoint, kLTC_Weierstrass);
    if (ret == 0) {
        XMEMCPY(pub, wc_pub.point, CURVE25519_KEYSIZE);
    }
#else
#ifndef WOLFSSL_CURVE25519_BLINDING
    fe_init();

    SAVE_VECTOR_REGISTERS(return _svr_ret;);

#if defined(WOLFSSL_CURVE25519_USE_ED25519)
    {
        ge_p3 A;

        ge_scalarmult_base(&A, priv);
    #ifndef CURVE25519_SMALL
        fe_add(A.X, A.Z, A.Y);
        fe_sub(A.T, A.Z, A.Y);
        fe_invert(A.T, A.T);
        fe_mul(A.T, A.X, A.T);
        fe_tobytes(pub, A.T);
    #else
        lm_add(A.X, A.Z, A.Y);
        lm_sub(A.T, A.Z, A.Y);
        lm_invert(A.T, A.T);
        lm_mul(pub, A.X, A.T);
    #endif
        ret = 0;
    }
#elif defined(CURVED25519_X64) || (defined(WOLFSSL_ARMASM) && \
    defined(__aarch64__))
    ret = curve25519_base(pub, priv);
#else
    ret = curve25519(pub, priv, (byte*)kCurve25519BasePoint);
#endif

    RESTORE_VECTOR_REGISTERS();
#else
    {
        WC_RNG rng;

        ret = wc_InitRng(&rng);
        if (ret == 0) {
            ret = curve25519_make_pub_blind_sw(public_size, pub, priv, &rng);

            wc_FreeRng(&rng);
        }
    }
#endif /* !WOLFSSL_CURVE25519_BLINDING */
#endif /* FREESCALE_LTC_ECC */

/* If WOLFSSL_CURVE25519_BLINDING is defined, this check is run in
 * curve25519_make_pub_blind_sw since it could be reached directly. */
#if !defined(WOLFSSL_CURVE25519_BLINDING) || defined(FREESCALE_LTC_ECC)
    if (ret == 0) {
        ret = wc_curve25519_check_public(pub, (word32)public_size,
                                    EC25519_LITTLE_ENDIAN);
    }
#endif

    return ret;
#endif /* WOLF_CRYPTO_CB_ONLY_CURVE25519 */
}

/* compute the public key from an existing private key, using bare vectors.
 *
 * return value is propagated from curve25519() (0 on success), or
 * ECC_BAD_ARG_E, and the byte vectors are little endian.
 */
int wc_curve25519_make_pub(int public_size, byte* pub, int private_size,
                           const byte* priv)
{
#ifdef WOLF_CRYPTO_CB
    /* no key names a device, so offer the scalar to the build default one */
    const int devId = wc_CryptoCb_DefaultDevID();
#else
    const int devId = INVALID_DEVID;
#endif

    return curve25519_make_pub_ex(public_size, pub, private_size, priv, devId);
}

#ifdef WOLFSSL_CURVE25519_BLINDING
#ifndef FREESCALE_LTC_ECC
#ifndef WOLFSSL_CURVE25519_BLINDING_RAND_CNT
    #define WOLFSSL_CURVE25519_BLINDING_RAND_CNT    10
#endif
#ifndef WOLF_CRYPTO_CB_ONLY_CURVE25519
static int curve25519_smul_blind(byte* rp, const byte* n, const byte* p,
    WC_RNG* rng)
{
    int ret;
    byte a[CURVE25519_KEYSIZE];
    byte n_a[CURVE25519_KEYSIZE];
    byte rz[CURVE25519_KEYSIZE];
    int i;
    int cnt;

    SAVE_VECTOR_REGISTERS(return _svr_ret;);

#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Register the blinding scalar/value buffers up front (but below the
     * SAVE_VECTOR_REGISTERS early return) so every path to the cleanup
     * ForceZero is checked. XMEMSET makes them defined before first use. */
    XMEMSET(a, 0, sizeof(a));
    XMEMSET(n_a, 0, sizeof(n_a));
    XMEMSET(rz, 0, sizeof(rz));
    wc_MemZero_Add("curve25519_smul_blind a", a, sizeof(a));
    wc_MemZero_Add("curve25519_smul_blind n_a", n_a, sizeof(n_a));
    wc_MemZero_Add("curve25519_smul_blind rz", rz, sizeof(rz));
#endif

    /* Generate random z. */
    for (cnt = 0; cnt < WOLFSSL_CURVE25519_BLINDING_RAND_CNT; cnt++) {
        ret = wc_RNG_GenerateBlock(rng, rz, sizeof(rz));
        if (ret < 0) {
            goto cleanup;
        }
        for (i = CURVE25519_KEYSIZE - 1; i >= 0; i--) {
            if (rz[i] != 0xff)
                break;
        }
        if ((i >= 0) || (rz[0] <= 0xec)) {
            break;
        }
    }
    if (cnt == WOLFSSL_CURVE25519_BLINDING_RAND_CNT) {
        ret = RNG_FAILURE_E;
        goto cleanup;
    }

    /* Generate 253 random bits. */
    ret = wc_RNG_GenerateBlock(rng, a, sizeof(a));
    if (ret != 0)
        goto cleanup;
    a[CURVE25519_KEYSIZE-1] &= 0x7f;
    /* k' = k ^ 2k ^ a */
    n_a[0] = n[0] ^ (byte)(n[0] << 1) ^ a[0];
    for (i = 1; i < CURVE25519_KEYSIZE; i++) {
        byte b1, b2, b3;
        b1 = n[i] ^ a[i];
        b2 = (byte)(n[i] << 1) ^ a[i];
        b3 = (n[i-1] >> 7) ^ a[i];
        n_a[i] = b1 ^ b2 ^ b3;
    }
    /* Scalar multiple blinded scalar with blinding value. */
    ret = curve25519_blind(rp, n_a, a, p, rz);

cleanup:
    ForceZero(a, sizeof(a));
    ForceZero(n_a, sizeof(n_a));
    ForceZero(rz, sizeof(rz));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(rz, sizeof(rz));
    wc_MemZero_Check(n_a, sizeof(n_a));
    wc_MemZero_Check(a, sizeof(a));
#endif

    RESTORE_VECTOR_REGISTERS();

    return ret;
}

/* Software half of curve25519_make_pub_blind_ex, so a caller that has already
 * offered the scalar to a device does not offer it a second time. */
static int curve25519_make_pub_blind_sw(int public_size, byte* pub,
    const byte* priv, WC_RNG* rng)
{
    int ret;

    fe_init();

    ret = curve25519_smul_blind(pub, priv, (const byte*)kCurve25519BasePoint,
                                rng);
    if (ret == 0) {
        ret = wc_curve25519_check_public(pub, (word32)public_size,
                                    EC25519_LITTLE_ENDIAN);
    }

    return ret;
}

#ifndef WC_X25519_HYBRID_ONLY
/* Software half of wc_curve25519_generic_blind; same reason. */
static int curve25519_generic_blind_sw(byte* pub, const byte* priv,
    const byte* basepoint, WC_RNG* rng)
{
    fe_init();

    return curve25519_smul_blind(pub, priv, basepoint, rng);
}
#endif
#endif /* !WOLF_CRYPTO_CB_ONLY_CURVE25519 */
#endif

/* Blinded form of curve25519_make_pub_ex; devId means the same. */
static int curve25519_make_pub_blind_ex(int public_size, byte* pub,
    int private_size, const byte* priv, WC_RNG* rng, int devId)
{
    int ret;
#if defined(FREESCALE_LTC_ECC) && !defined(WOLF_CRYPTO_CB_ONLY_CURVE25519)
    const ECPoint* basepoint = nxp_ltc_curve25519_GetBasePoint();
    ECPoint wc_pub;
#endif

    if ( (public_size != CURVE25519_KEYSIZE) ||
        (private_size != CURVE25519_KEYSIZE)) {
        return ECC_BAD_ARG_E;
    }
    if ((pub == NULL) || (priv == NULL)) {
        return ECC_BAD_ARG_E;
    }
#ifndef FREESCALE_LTC_ECC
    if (rng == NULL) {
        return ECC_BAD_ARG_E;
    }
#endif

    /* check clamping */
    ret = curve25519_priv_clamp_check(priv);
    if (ret != 0)
        return ret;

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Curve25519MakePub(devId, public_size, pub,
            private_size, priv);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#else
    (void)devId;
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_CURVE25519
    /* the LTC path checks the rng, the callback path has no use for it */
    (void)rng;
    return NO_VALID_DEVID;
#else
#ifdef FREESCALE_LTC_ECC
    /* input basepoint on Weierstrass curve */
    ret = nxp_ltc_curve25519(&wc_pub, priv, basepoint, kLTC_Weierstrass);
    if (ret == 0) {
        XMEMCPY(pub, wc_pub.point, CURVE25519_KEYSIZE);
    }

    if (ret == 0) {
        ret = wc_curve25519_check_public(pub, (word32)public_size,
                                    EC25519_LITTLE_ENDIAN);
    }
#else
    ret = curve25519_make_pub_blind_sw(public_size, pub, priv, rng);
#endif

    return ret;
#endif /* WOLF_CRYPTO_CB_ONLY_CURVE25519 */
}

int wc_curve25519_make_pub_blind(int public_size, byte* pub, int private_size,
                                 const byte* priv, WC_RNG* rng)
{
#ifdef WOLF_CRYPTO_CB
    /* no key names a device, so offer the scalar to the build default one */
    const int devId = wc_CryptoCb_DefaultDevID();
#else
    const int devId = INVALID_DEVID;
#endif

    return curve25519_make_pub_blind_ex(public_size, pub, private_size, priv,
        rng, devId);
}
#endif

/* Derive a key's public point from its own private scalar.
 *
 * Only wc_curve25519_make_key() and the public key export use this, so the
 * guard below is the union of their two call-site conditions: the software
 * key generation must be compiled in and not replaced by the SE050 key
 * creation, or the public key export must be enabled.
 */
#if (!defined(WOLF_CRYPTO_CB_ONLY_CURVE25519) && \
     (!defined(WOLFSSL_SE050) || defined(WOLFSSL_SE050_ONLY_KEY_ID))) || \
    defined(HAVE_CURVE25519_KEY_EXPORT)
static int curve25519_key_make_pub(curve25519_key* key, WC_RNG* rng)
{
#ifdef WOLF_CRYPTO_CB
    const int devId = key->devId;
#else
    const int devId = INVALID_DEVID;
#endif

#ifdef WOLFSSL_CURVE25519_BLINDING
    return curve25519_make_pub_blind_ex((int)sizeof(key->p.point), key->p.point,
        (int)sizeof(key->k), key->k, rng, devId);
#else
    (void)rng;
    return curve25519_make_pub_ex((int)sizeof(key->p.point), key->p.point,
        (int)sizeof(key->k), key->k, devId);
#endif
}
#endif /* (!WOLF_CRYPTO_CB_ONLY_CURVE25519 &&
        *  (!WOLFSSL_SE050 || WOLFSSL_SE050_ONLY_KEY_ID)) ||
        * HAVE_CURVE25519_KEY_EXPORT */

/* compute the public key from an existing private key, with supplied basepoint,
 * using bare vectors.
 *
 * return value is propagated from curve25519() (0 on success),
 * and the byte vectors are little endian.
 */
int wc_curve25519_generic(int public_size, byte* pub,
                          int private_size, const byte* priv,
                          int basepoint_size, const byte* basepoint)
{
#if defined(WC_X25519_HYBRID_ONLY)
    /* X25519 runs only inside the ML-KEM hybrid join (IG D.S Scenario 2). */
    (void)public_size;
    (void)pub;
    (void)private_size;
    (void)priv;
    (void)basepoint_size;
    (void)basepoint;
    return FIPS_WRONG_API_E;
#elif defined(FREESCALE_LTC_ECC)
    /* unsupported with NXP LTC, only supports single basepoint with
     * nxp_ltc_curve25519_GetBasePoint() */
    return WC_HW_E;
#else
    int ret;
#ifndef WOLFSSL_X25519_NO_MASK_PEER
    byte pubVal[CURVE25519_KEYSIZE];
#endif

    if ((public_size != CURVE25519_KEYSIZE) ||
        (private_size != CURVE25519_KEYSIZE) ||
        (basepoint_size != CURVE25519_KEYSIZE)) {
        return ECC_BAD_ARG_E;
    }
    if ((pub == NULL) || (priv == NULL) || (basepoint == NULL))
        return ECC_BAD_ARG_E;

    /* check clamping */
    ret = curve25519_priv_clamp_check(priv);
    if (ret != 0)
        return ret;

#ifdef WOLFSSL_X25519_NO_MASK_PEER
    /* avoid implementation fingerprinting - make sure signed bit is not set */
    if (basepoint[CURVE25519_KEYSIZE-1] & 0x80) {
        return ECC_BAD_ARG_E;
    }
#else
    /* RFC 7748 section 5: clear the reserved top bit of the u-coordinate.
     * basepoint is const, and the backends do not allow pub to alias it. */
    XMEMCPY(pubVal, basepoint, CURVE25519_KEYSIZE);
    pubVal[CURVE25519_KEYSIZE-1] &= 0x7f;
    basepoint = pubVal;
#endif

#ifdef WOLF_CRYPTO_CB
    /* no key names a device, so offer the scalar to the build default one */
    ret = wc_CryptoCb_Curve25519Generic(wc_CryptoCb_DefaultDevID(), public_size,
        pub, private_size, priv, basepoint_size, basepoint);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
        return ret;
    /* fall-through when unavailable */
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_CURVE25519
    return NO_VALID_DEVID;
#elif !defined(WOLFSSL_CURVE25519_BLINDING)
    {
        byte bp[CURVE25519_KEYSIZE];

        /* RFC 7748 sec 5: X25519 masks the top bit of the u-coordinate. */
        XMEMCPY(bp, basepoint, CURVE25519_KEYSIZE);
        bp[CURVE25519_KEYSIZE - 1] &= 0x7f;

        fe_init();

        SAVE_VECTOR_REGISTERS(return _svr_ret;);

        ret = curve25519(pub, priv, bp);

        RESTORE_VECTOR_REGISTERS();
    }

    return ret;
#else
    {
        WC_RNG rng;

        ret = wc_InitRng(&rng);
        if (ret == 0) {
            ret = curve25519_generic_blind_sw(pub, priv, basepoint, &rng);

            wc_FreeRng(&rng);
        }
    }

    return ret;
#endif
#endif /* FREESCALE_LTC_ECC */
}

#ifdef WOLFSSL_CURVE25519_BLINDING
/* compute the public key from an existing private key, with supplied basepoint,
 * using bare vectors.
 *
 * return value is propagated from curve25519() (0 on success),
 * and the byte vectors are little endian.
 */
int wc_curve25519_generic_blind(int public_size, byte* pub,
                                int private_size, const byte* priv,
                                int basepoint_size, const byte* basepoint,
                                WC_RNG* rng)
{
#if defined(WC_X25519_HYBRID_ONLY)
    /* X25519 runs only inside the ML-KEM hybrid join (IG D.S Scenario 2). */
    (void)public_size;
    (void)pub;
    (void)private_size;
    (void)priv;
    (void)basepoint_size;
    (void)basepoint;
    (void)rng;
    return FIPS_WRONG_API_E;
#elif defined(FREESCALE_LTC_ECC)
    /* unsupported with NXP LTC, only supports single basepoint with
     * nxp_ltc_curve25519_GetBasePoint() */
    return WC_HW_E;
#else
    int ret;
#ifndef WOLFSSL_X25519_NO_MASK_PEER
    byte pubVal[CURVE25519_KEYSIZE];
#endif

    if ((public_size != CURVE25519_KEYSIZE) ||
        (private_size != CURVE25519_KEYSIZE) ||
        (basepoint_size != CURVE25519_KEYSIZE)) {
        return ECC_BAD_ARG_E;
    }
    if ((pub == NULL) || (priv == NULL) || (basepoint == NULL))
        return ECC_BAD_ARG_E;
    if (rng == NULL) {
        return ECC_BAD_ARG_E;
    }

    /* check clamping */
    ret = curve25519_priv_clamp_check(priv);
    if (ret != 0)
        return ret;

#ifdef WOLFSSL_X25519_NO_MASK_PEER
    /* avoid implementation fingerprinting - make sure signed bit is not set */
    if (basepoint[CURVE25519_KEYSIZE-1] & 0x80) {
        return ECC_BAD_ARG_E;
    }
#else
    /* RFC 7748 section 5: clear the reserved top bit of the u-coordinate.
     * basepoint is const, and the backends do not allow pub to alias it. */
    XMEMCPY(pubVal, basepoint, CURVE25519_KEYSIZE);
    pubVal[CURVE25519_KEYSIZE-1] &= 0x7f;
    basepoint = pubVal;
#endif

#ifdef WOLF_CRYPTO_CB
    /* no key names a device, so offer the scalar to the build default one */
    ret = wc_CryptoCb_Curve25519Generic(wc_CryptoCb_DefaultDevID(), public_size,
        pub, private_size, priv, basepoint_size, basepoint);
    if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
        return ret;
    /* fall-through when unavailable */
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_CURVE25519
    return NO_VALID_DEVID;
#else
    return curve25519_generic_blind_sw(pub, priv, basepoint, rng);
#endif /* WOLF_CRYPTO_CB_ONLY_CURVE25519 */
#endif /* FREESCALE_LTC_ECC */
}
#endif

/* generate a new private key, as a bare vector.
 *
 * return value is propagated from wc_RNG_GenerateBlock(() (0 on success),
 * or BAD_FUNC_ARG/ECC_BAD_ARG_E, and the byte vector is little endian.
 */
int wc_curve25519_make_priv(WC_RNG* rng, int keysize, byte* key)
{
    int ret;

    if (key == NULL || rng == NULL)
        return BAD_FUNC_ARG;

    /* currently only a key size of 32 bytes is used */
    if (keysize != CURVE25519_KEYSIZE)
        return ECC_BAD_ARG_E;

    /* random number for private key */
    ret = wc_RNG_GenerateBlock(rng, key, (word32)keysize);
    if (ret == 0) {
        /* Clamp the private key */
        ret = curve25519_priv_clamp(key);
    }

    return ret;
}

#ifdef WC_X25519_NONBLOCK

static int wc_curve25519_make_pub_nb(curve25519_key* key)
{
    int ret = 0;

    if (key == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else if (key->nb_ctx == NULL) {
        WOLFSSL_MSG("wc_curve25519_make_pub_nb called with NULL non-blocking "
            "context.");
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0 && key->nb_ctx->state == 0) {
        /* check clamping */
        ret = curve25519_priv_clamp_check(key->k);
        if (ret == 0) {
            fe_init();
        }
    }
    if (ret == 0) {
        ret = curve25519_nb(key->p.point, key->k, (byte*)kCurve25519BasePoint,
                  key->nb_ctx);
    }

    return ret;
}

static int wc_curve25519_make_key_nb(WC_RNG* rng, int keysize,
    curve25519_key* key)
{
    int ret = 0;

    if (key == NULL || rng == NULL) {
        ret = BAD_FUNC_ARG;
    }
    else if (key->nb_ctx == NULL) {
        WOLFSSL_MSG("wc_curve25519_make_key_nb called with NULL non-blocking "
            "context.");
        ret = BAD_FUNC_ARG;
    }

    if (ret == 0 && key->nb_ctx->state == 0) {
        ret = wc_curve25519_make_priv(rng, keysize, key->k);
        if (ret == 0) {
            key->privSet = 1;
        }
    }
    if (ret == 0) {
        ret = wc_curve25519_make_pub_nb(key);
        if (ret == 0)  {
            key->pubSet = 1;
        }
    }

    return ret;
}

int wc_curve25519_set_nonblock(curve25519_key* key, x25519_nb_ctx_t* ctx)
{
    if (key == NULL) {
        return BAD_FUNC_ARG;
    }
    /* If a different context is already set, clear it before replacing.
     * The caller is responsible for freeing any heap-allocated context. */
    if (key->nb_ctx != NULL && key->nb_ctx != ctx) {
        XMEMSET(key->nb_ctx, 0, sizeof(x25519_nb_ctx_t));
    }
    if (ctx != NULL) {
        XMEMSET(ctx, 0, sizeof(x25519_nb_ctx_t));
    }
    key->nb_ctx = ctx;
    return 0;
}

#endif /* WC_X25519_NONBLOCK */

/* generate a new keypair.
 *
 * return value is propagated from wc_curve25519_make_private() or
 * wc_curve25519_make_pub() (0 on success).
 */
int wc_curve25519_make_key(WC_RNG* rng, int keysize, curve25519_key* key)
{
    int ret;

    if (key == NULL || rng == NULL)
        return BAD_FUNC_ARG;

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (key->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Curve25519Gen(rng, keysize, key);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE))
            return ret;
        /* fall-through when unavailable */
    }
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_CURVE25519
    /* software path stripped; callback is the only provider */
    return NO_VALID_DEVID;
#else
#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_X25519) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW)
    if (key->asyncDev.marker == WOLFSSL_ASYNC_MARKER_X25519) {
        if (wc_AsyncSwInit(&key->asyncDev, ASYNC_SW_X25519_MAKE)) {
            WC_ASYNC_SW* sw = &key->asyncDev.sw;
            sw->x25519Make.rng = rng;
            sw->x25519Make.size = keysize;
            sw->x25519Make.key = key;
            return WC_PENDING_E;
        }
    }
#endif /* WOLFSSL_ASYNC_CRYPT && WC_ASYNC_ENABLE_X25519 &&
        * WOLFSSL_ASYNC_CRYPT_SW */

#if defined(WOLFSSL_SE050) && !defined(WOLFSSL_SE050_ONLY_KEY_ID)
    ret = se050_curve25519_create_key(key, keysize);
#elif defined(WC_X25519_NONBLOCK)
    if (key->nb_ctx != NULL) {
        ret = wc_curve25519_make_key_nb(rng, keysize, key);
    }
    else
#endif
    /* Under WOLFSSL_SE050_ONLY_KEY_ID, generate a software key (keyIdSet == 0);
     * its shared-secret computation routes through software (privSet == 1). */
#if !defined(WOLFSSL_SE050) || defined(WOLFSSL_SE050_ONLY_KEY_ID)
    {
        ret = wc_curve25519_make_priv(rng, keysize, key->k);
        if (ret == 0) {
            key->privSet = 1;
            ret = curve25519_key_make_pub(key, rng);
#ifdef WOLFSSL_CURVE25519_BLINDING
            if (ret == 0) {
                ret = wc_curve25519_set_rng(key, rng);
            }
#endif
            key->pubSet = (ret == 0);
        }
    }
#endif /* !WOLFSSL_SE050 */

    return ret;
#endif /* WOLF_CRYPTO_CB_ONLY_CURVE25519 */
}

#ifdef HAVE_CURVE25519_SHARED_SECRET

int wc_curve25519_shared_secret(curve25519_key* private_key,
                                curve25519_key* public_key,
                                byte* out, word32* outlen)
{
    return wc_curve25519_shared_secret_ex(private_key, public_key,
                                          out, outlen, EC25519_BIG_ENDIAN);
}

#ifdef WC_X25519_NONBLOCK

static int wc_curve25519_shared_secret_nb(curve25519_key* privKey,
    curve25519_key* pubKey, byte* out, word32* outlen, int endian)
{
    int ret = FP_WOULDBLOCK;

    switch (privKey->nb_ctx->ssState) {
        case 0:
            privKey->nb_ctx->ssState = 1;
            break;
        case 1:
        {
        #ifdef WOLFSSL_X25519_NO_MASK_PEER
            const byte* pubVal = pubKey->p.point;
        #else
            /* RFC 7748 section 5: curve25519_nb() does not clear the reserved
             * top bit, so pass a masked copy. curve25519_nb() reads the point
             * on every resumption but never keeps the pointer, so rebuilding
             * the copy each call is equivalent. */
            byte pubVal[CURVE25519_KEYSIZE];

            XMEMCPY(pubVal, pubKey->p.point, CURVE25519_KEYSIZE);
            pubVal[CURVE25519_KEYSIZE-1] &= 0x7f;
        #endif
            /* Write the result directly into the caller's 'out' buffer.
             * curve25519_nb() zeroes the non-blocking context on completion,
             * so any output buffer that lives inside nb_ctx (e.g.
             * nb_ctx->o.point) would be clobbered to zero before we could
             * read it. The output is little-endian; case 2 handles the
             * optional byte-reversal for EC25519_BIG_ENDIAN. */
            ret = curve25519_nb(out, privKey->k, pubVal, privKey->nb_ctx);
            if (ret == 0) {
                ret = FP_WOULDBLOCK;
                privKey->nb_ctx->ssState = 2;
            }
            break;
        }
        case 2:
        #ifndef WOLFSSL_NO_ECDHX_SHARED_ZERO_CHECK
            if (ConstantIsZero(out, CURVE25519_PUB_KEY_SIZE)) {
                ForceZero(out, CURVE25519_PUB_KEY_SIZE);
                ret = ECC_OUT_OF_RANGE_E;
                break;
            }
        #endif /* !WOLFSSL_NO_ECDHX_SHARED_ZERO_CHECK */
            if (endian == EC25519_BIG_ENDIAN) {
                /* Reverse the little-endian result in place. */
                int i;
                byte tmp;
                for (i = 0; i < CURVE25519_KEYSIZE / 2; i++) {
                    tmp = out[i];
                    out[i] = out[CURVE25519_KEYSIZE - 1 - i];
                    out[CURVE25519_KEYSIZE - 1 - i] = tmp;
                }
            }
            *outlen = CURVE25519_KEYSIZE;
            ret = 0;
            break;
    }

    if (ret != FP_WOULDBLOCK) {
        XMEMSET(privKey->nb_ctx, 0, sizeof(x25519_nb_ctx_t));
    }

    return ret;
}

#endif /* WC_X25519_NONBLOCK */

/* The X25519 shared secret.  Under WC_X25519_HYBRID_ONLY only the module's
 * ML-KEM hybrid join, wc_Tls13_HybridSharedSecretX25519(), calls this. */
int wc_curve25519_shared_secret_internal(curve25519_key* private_key,
                                         curve25519_key* public_key,
                                         byte* out, word32* outlen, int endian)
{
    int ret = 0;

    /* sanity check */
    if (private_key == NULL || public_key == NULL ||
        out == NULL || outlen == NULL || *outlen < CURVE25519_KEYSIZE) {
        return BAD_FUNC_ARG;
    }

    /* make sure we have a populated private and public key */
    if (!public_key->pubSet
    #ifndef WOLFSSL_SE050
        || !private_key->privSet
    #endif
    ) {
        return ECC_BAD_ARG_E;
    }

#ifdef WOLFSSL_X25519_NO_MASK_PEER
    /* avoid implementation fingerprinting - make sure signed bit is not set */
    if (public_key->p.point[CURVE25519_KEYSIZE-1] & 0x80) {
        return ECC_BAD_ARG_E;
    }
#endif

#ifdef WOLF_CRYPTO_CB
    #ifndef WOLF_CRYPTO_CB_FIND
    if (private_key->devId != INVALID_DEVID)
    #endif
    {
        ret = wc_CryptoCb_Curve25519(private_key, public_key, out, outlen,
            endian);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
#ifndef WOLFSSL_NO_ECDHX_SHARED_ZERO_CHECK
            /* RFC 7748: reject an all-zero secret from the callback too */
            if ((ret == 0) && ConstantIsZero(out, CURVE25519_PUB_KEY_SIZE)) {
                ret = ECC_OUT_OF_RANGE_E;
            }
#endif
            return ret;
        }
    }
#endif

#ifdef WOLF_CRYPTO_CB_ONLY_CURVE25519
    /* software path stripped; callback is the only provider */
    return NO_VALID_DEVID;
#else
#ifdef WC_X25519_NONBLOCK

#if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_X25519) && \
    defined(WOLFSSL_ASYNC_CRYPT_SW)
    if (private_key->asyncDev.marker == WOLFSSL_ASYNC_MARKER_X25519) {
        if (wc_AsyncSwInit(&private_key->asyncDev,
                ASYNC_SW_X25519_SHARED_SEC)) {
            WC_ASYNC_SW* sw = &private_key->asyncDev.sw;
            sw->x25519SharedSec.priv = private_key;
            sw->x25519SharedSec.pub = public_key;
            sw->x25519SharedSec.out = out;
            sw->x25519SharedSec.outLen = outlen;
            sw->x25519SharedSec.endian = endian;
            return WC_PENDING_E;
        }
    }
#endif /* WOLFSSL_ASYNC_CRYPT && WC_ASYNC_ENABLE_X25519 &&
        * WOLFSSL_ASYNC_CRYPT_SW */

    if (private_key->nb_ctx != NULL) {
        ret = wc_curve25519_shared_secret_nb(private_key, public_key, out,
                  outlen, endian);
    }
    else
#endif /* WC_X25519_NONBLOCK */
    {
        ECPoint o;

        XMEMSET(&o, 0, sizeof(o));

#ifdef FREESCALE_LTC_ECC
        {
            /* input point P on Curve25519 */
        #ifdef WOLFSSL_X25519_NO_MASK_PEER
            const ECPoint* pub = &public_key->p;
        #else
            ECPoint pubMasked;
            const ECPoint* pub = &pubMasked;

            XMEMCPY(&pubMasked, &public_key->p, sizeof(pubMasked));
            pubMasked.point[CURVE25519_KEYSIZE-1] &= 0x7f;
        #endif
            ret = nxp_ltc_curve25519(&o, private_key->k, pub,
                kLTC_Curve25519);
        }
#else
    #ifdef WOLFSSL_SE050
        if (!private_key->privSet) {
            /* use NXP SE050: "privSet" is not set */
            ret = se050_curve25519_shared_secret(private_key, public_key, &o);
        }
        else
    #endif /* WOLFSSL_SE050 */
        {
        #ifdef WOLFSSL_X25519_NO_MASK_PEER
            byte* pubVal = public_key->p.point;
        #else
            byte pubVal[CURVE25519_KEYSIZE];

            XMEMCPY(pubVal, public_key->p.point, CURVE25519_KEYSIZE);
            pubVal[CURVE25519_KEYSIZE-1] &= 0x7f;
        #endif

#ifndef WOLFSSL_CURVE25519_BLINDING
            SAVE_VECTOR_REGISTERS(return _svr_ret;);

            ret = curve25519(o.point, private_key->k, pubVal);

            RESTORE_VECTOR_REGISTERS();
#else
            ret = curve25519_smul_blind(o.point, private_key->k, pubVal,
                      private_key->rng);
#endif
        }
#endif /* FREESCALE_LTC_ECC */
#ifdef WOLFSSL_CHECK_MEM_ZERO
        /* Past the SAVE_VECTOR_REGISTERS early-return: o now holds the shared
         * secret and every remaining path reaches the ForceZero below. */
        wc_MemZero_Add("wc_curve25519_shared_secret_ex o", &o, sizeof(o));
#endif
#ifndef WOLFSSL_NO_ECDHX_SHARED_ZERO_CHECK
        if ((ret == 0) && ConstantIsZero(o.point, CURVE25519_KEYSIZE)) {
            ret = ECC_OUT_OF_RANGE_E;
        }
#endif /* !WOLFSSL_NO_ECDHX_SHARED_ZERO_CHECK */
        if (ret == 0) {
            curve25519_copy_point(out, o.point, endian);
            *outlen = CURVE25519_KEYSIZE;
        }

        ForceZero(&o, sizeof(o));
#ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(&o, sizeof(o));
#endif
    }

    return ret;
#endif /* WOLF_CRYPTO_CB_ONLY_CURVE25519 */
}

int wc_curve25519_shared_secret_ex(curve25519_key* private_key,
                                   curve25519_key* public_key,
                                   byte* out, word32* outlen, int endian)
{
#ifdef WC_X25519_HYBRID_ONLY
    /* X25519 runs only inside the ML-KEM hybrid join (IG D.S Scenario 2). */
    (void)private_key;
    (void)public_key;
    (void)out;
    (void)outlen;
    (void)endian;
    return FIPS_WRONG_API_E;
#else
    return wc_curve25519_shared_secret_internal(private_key, public_key, out,
                                                outlen, endian);
#endif
}

#endif /* HAVE_CURVE25519_SHARED_SECRET */

#ifdef HAVE_CURVE25519_KEY_EXPORT

/* export curve25519 public key (Big endian)
 * return 0 on success */
int wc_curve25519_export_public(curve25519_key* key, byte* out, word32* outLen)
{
    return wc_curve25519_export_public_ex(key, out, outLen, EC25519_BIG_ENDIAN);
}

/* export curve25519 public key (Big or Little endian)
 * return 0 on success */
int wc_curve25519_export_public_ex(curve25519_key* key, byte* out,
                                   word32* outLen, int endian)
{
    int ret = 0;

    if (key == NULL || out == NULL || outLen == NULL) {
        return BAD_FUNC_ARG;
    }

    /* check and set outgoing key size */
    if (*outLen < CURVE25519_KEYSIZE) {
        *outLen = CURVE25519_KEYSIZE;
        return ECC_BAD_ARG_E;
    }

    /* calculate public if missing */
    if (!key->pubSet) {
#ifdef WOLFSSL_CURVE25519_BLINDING
        ret = curve25519_key_make_pub(key, key->rng);
#else
        ret = curve25519_key_make_pub(key, NULL);
#endif
        key->pubSet = (ret == 0);
    }
    /* export public point with endianness */
    curve25519_copy_point(out, key->p.point, endian);
    *outLen = CURVE25519_KEYSIZE;

    return ret;
}

#endif /* HAVE_CURVE25519_KEY_EXPORT */

#ifdef HAVE_CURVE25519_KEY_IMPORT

/* import curve25519 public key (Big endian)
 *  return 0 on success */
int wc_curve25519_import_public(const byte* in, word32 inLen,
                                curve25519_key* key)
{
    return wc_curve25519_import_public_ex(in, inLen, key, EC25519_BIG_ENDIAN);
}

/* import curve25519 public key (Big or Little endian)
 * return 0 on success */
int wc_curve25519_import_public_ex(const byte* in, word32 inLen,
                                curve25519_key* key, int endian)
{
#ifdef FREESCALE_LTC_ECC
    ltc_pkha_ecc_point_t ltcPoint;
#endif

    /* sanity check */
    if (key == NULL || in == NULL) {
        return BAD_FUNC_ARG;
    }

    /* check size of incoming keys */
    if (inLen != CURVE25519_KEYSIZE) {
       return ECC_BAD_ARG_E;
    }

    /* import public point with endianness */
    curve25519_copy_point(key->p.point, in, endian);
    key->pubSet = 1;

    key->dp = &curve25519_sets[0];

    /* LTC needs also Y coordinate - let's compute it */
#ifdef FREESCALE_LTC_ECC
    ltcPoint.X = &key->p.point[0];
    ltcPoint.Y = &key->p.pointY[0];
    LTC_PKHA_Curve25519ComputeY(&ltcPoint);
#endif

    return 0;
}

/* Check the public key value (big or little endian)
 *
 * pub     Public key bytes.
 * pubSz   Size of public key in bytes.
 * endian  Public key bytes passed in as big-endian or little-endian.
 * returns BAD_FUNC_ARGS when pub is NULL,
 *         BUFFER_E when size of public key is zero;
 *         ECC_OUT_OF_RANGE_E if the high bit is set;
 *         ECC_BAD_ARG_E if key length is not 32 bytes, or the public key
 *         value is a cheaply detectable low-order point: 0, 1, p-1 (u = -1)
 *         or the non-canonical encodings p and p+1 (p = 2^255-19); and
 *         0 otherwise.
 *
 * RFC 7748 Section 5 requires the non-canonical range [p, 2^255-1] to be
 * accepted and processed as if reduced modulo p, so p+2 .. p+18 are valid
 * inputs (the field arithmetic performs the reduction) and are not rejected
 * here.
 */
int wc_curve25519_check_public(const byte* pub, word32 pubSz, int endian)
{
    word32 i;

    if (pub == NULL)
        return BAD_FUNC_ARG;

    /* Check for empty key data */
    if (pubSz == 0)
        return BUFFER_E;

    /* Check key length */
    if (pubSz != CURVE25519_KEYSIZE)
        return ECC_BAD_ARG_E;


    if (endian == EC25519_LITTLE_ENDIAN) {
        /* Check for value of zero or one */
        for (i = CURVE25519_KEYSIZE - 1; i > 0; i--) {
            if (pub[i] != 0)
                break;
        }
        if (i == 0 && (pub[0] == 0 || pub[0] == 1))
            return ECC_BAD_ARG_E;

        /* Check high bit set */
        if (pub[CURVE25519_KEYSIZE - 1] & 0x80)
            return ECC_OUT_OF_RANGE_E;

        /* Check for p-1, p or p+1: 0x7fff..ffec, 0x7fff..ffed, 0x7fff..ffee.
         * p-1 is the low-order point u = -1; p and p+1 reduce to 0 and 1.
         * Larger values (p+2 .. p+18) are non-canonical encodings of 2 .. 18
         * and must be accepted (RFC 7748 Section 5). */
        if (pub[CURVE25519_KEYSIZE - 1] == 0x7f) {
            for (i = CURVE25519_KEYSIZE - 2; i > 0; i--) {
                if (pub[i] != 0xff)
                    break;
            }
            if (i == 0 && (pub[0] >= 0xec) && (pub[0] <= 0xee))
                return ECC_BAD_ARG_E;
        }
    }
    else {
        /* Check for value of zero or one */
        for (i = 0; i < CURVE25519_KEYSIZE - 1; i++) {
            if (pub[i] != 0)
                break;
        }
        if (i == CURVE25519_KEYSIZE - 1 && (pub[i] == 0 || pub[i] == 1))
            return ECC_BAD_ARG_E;

        /* Check high bit set */
        if (pub[0] & 0x80)
            return ECC_OUT_OF_RANGE_E;

        /* Check for p-1, p or p+1 (see little-endian case above). */
        if (pub[0] == 0x7f) {
            for (i = 1; i < CURVE25519_KEYSIZE - 1; i++) {
                if (pub[i] != 0xff)
                    break;
            }
            if (i == CURVE25519_KEYSIZE - 1 && (pub[i] >= 0xec) &&
                    (pub[i] <= 0xee))
                return ECC_BAD_ARG_E;
        }
    }

    return 0;
}

#endif /* HAVE_CURVE25519_KEY_IMPORT */


#ifdef HAVE_CURVE25519_KEY_EXPORT

/* export curve25519 private key only raw (Big endian)
 * outLen is in/out size
 * return 0 on success */
int wc_curve25519_export_private_raw(curve25519_key* key, byte* out,
                                     word32* outLen)
{
    return wc_curve25519_export_private_raw_ex(key, out, outLen,
                                               EC25519_BIG_ENDIAN);
}

/* export curve25519 private key only raw (Big or Little endian)
 * outLen is in/out size
 * return 0 on success */
int wc_curve25519_export_private_raw_ex(curve25519_key* key, byte* out,
                                        word32* outLen, int endian)
{
    /* sanity check */
    if (key == NULL || out == NULL || outLen == NULL)
        return BAD_FUNC_ARG;

    if (!key->privSet)
        return ECC_BAD_ARG_E;

    /* check size of outgoing buffer */
    if (*outLen < CURVE25519_KEYSIZE) {
        *outLen = CURVE25519_KEYSIZE;
        return ECC_BAD_ARG_E;
    }

    /* export private scalar with endianness */
    curve25519_copy_point(out, key->k, endian);
    *outLen = CURVE25519_KEYSIZE;

    return 0;
}

/* curve25519 key pair export (Big or Little endian)
 * return 0 on success */
int wc_curve25519_export_key_raw(curve25519_key* key,
                                 byte* priv, word32 *privSz,
                                 byte* pub, word32 *pubSz)
{
    return wc_curve25519_export_key_raw_ex(key, priv, privSz,
                                           pub, pubSz, EC25519_BIG_ENDIAN);
}

/* curve25519 key pair export (Big or Little endian)
 * return 0 on success */
int wc_curve25519_export_key_raw_ex(curve25519_key* key,
                                    byte* priv, word32 *privSz,
                                    byte* pub, word32 *pubSz,
                                    int endian)
{
    int ret;

    /* export private part */
    ret = wc_curve25519_export_private_raw_ex(key, priv, privSz, endian);
    if (ret != 0)
        return ret;

    /* export public part */
    return wc_curve25519_export_public_ex(key, pub, pubSz, endian);
}

#endif /* HAVE_CURVE25519_KEY_EXPORT */

#ifdef HAVE_CURVE25519_KEY_IMPORT

/* curve25519 private key import (Big endian)
 * Public key to match private key needs to be imported too
 * return 0 on success */
int wc_curve25519_import_private_raw(const byte* priv, word32 privSz,
                                     const byte* pub, word32 pubSz,
                                     curve25519_key* key)
{
    return wc_curve25519_import_private_raw_ex(priv, privSz, pub, pubSz,
                                               key, EC25519_BIG_ENDIAN);
}

/* curve25519 private key import (Big or Little endian)
 * Public key to match private key needs to be imported too
 * return 0 on success */
int wc_curve25519_import_private_raw_ex(const byte* priv, word32 privSz,
                                        const byte* pub, word32 pubSz,
                                        curve25519_key* key, int endian)
{
    int ret;

    /* import private part */
    ret = wc_curve25519_import_private_ex(priv, privSz, key, endian);
    if (ret != 0)
        return ret;

    /* import public part */
    return wc_curve25519_import_public_ex(pub, pubSz, key, endian);
}

/* curve25519 private key import only. (Big endian)
 * return 0 on success */
int wc_curve25519_import_private(const byte* priv, word32 privSz,
                                 curve25519_key* key)
{
    return wc_curve25519_import_private_ex(priv, privSz,
                                           key, EC25519_BIG_ENDIAN);
}

/* curve25519 private key import only. (Big or Little endian)
 * return 0 on success */
int wc_curve25519_import_private_ex(const byte* priv, word32 privSz,
                                    curve25519_key* key, int endian)
{
    /* sanity check */
    if (key == NULL || priv == NULL) {
        return BAD_FUNC_ARG;
    }

    /* check size of incoming keys */
    if ((int)privSz != CURVE25519_KEYSIZE) {
        return ECC_BAD_ARG_E;
    }

#ifdef WOLFSSL_SE050
#ifdef WOLFSSL_SE050_AUTO_ERASE
    wc_se050_erase_object(key->keyId);
#endif
    /* release NXP resources if set */
    se050_curve25519_free_key(key);
#endif

    /* import private scalar with endianness */
    curve25519_copy_point(key->k, priv, endian);
    key->privSet = 1;

    key->dp = &curve25519_sets[0];

    /* Clamp the key */
    return curve25519_priv_clamp(key->k);
}

#endif /* HAVE_CURVE25519_KEY_IMPORT */

#ifndef WC_NO_CONSTRUCTORS
curve25519_key* wc_curve25519_new(void* heap, int devId, int *result_code)
{
    int ret;
    curve25519_key* key = (curve25519_key*)XMALLOC(sizeof(curve25519_key), heap,
                           DYNAMIC_TYPE_CURVE25519);
    if (key == NULL) {
        ret = MEMORY_E;
    }
    else {
        ret = wc_curve25519_init_ex(key, heap, devId);
        if (ret != 0) {
            XFREE(key, heap, DYNAMIC_TYPE_CURVE25519);
            key = NULL;
        }
    }

    if (result_code != NULL)
        *result_code = ret;

    return key;
}

int wc_curve25519_delete(curve25519_key* key, curve25519_key** key_p) {
    void* heap;
    if (key == NULL)
        return BAD_FUNC_ARG;
    heap = key->heap;
    wc_curve25519_free(key);
    XFREE(key, heap, DYNAMIC_TYPE_CURVE25519);
    if (key_p != NULL)
        *key_p = NULL;
    return 0;
}
#endif /* !WC_NO_CONSTRUCTORS */

int wc_curve25519_init_ex(curve25519_key* key, void* heap, int devId)
{
    int ret = 0;

    if (key == NULL) {
       ret = BAD_FUNC_ARG;
    }
#ifdef WC_CTX_IS_ALIGNED
    else if (!WC_CTX_IS_ALIGNED(key, curve25519_key)) {
        ret = BAD_ALIGN_E;
    }
#endif
    else {
        XMEMSET(key, 0, sizeof(*key));

        /* currently the format for curve25519 */
        key->dp = &curve25519_sets[0];
        key->heap = heap;

    #ifdef WOLF_CRYPTO_CB
        key->devId = devId;
    #else
        (void)devId;
    #endif
        (void)heap; /* if needed for XMALLOC/XFREE in future */

    /* field math is implemented in the callback in crypto cb only */
    #if !defined(FREESCALE_LTC_ECC) && !defined(WOLF_CRYPTO_CB_ONLY_CURVE25519)
        fe_init();
    #endif

    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("wc_curve25519_init_ex key->k", key->k,
            CURVE25519_KEYSIZE);
    #endif

    #if defined(WOLFSSL_ASYNC_CRYPT) && defined(WC_ASYNC_ENABLE_X25519)
        ret = wolfAsync_DevCtxInit(&key->asyncDev, WOLFSSL_ASYNC_MARKER_X25519,
                  heap, devId);
    #endif
    }

    return ret;
}

int wc_curve25519_init(curve25519_key* key)
{
    return wc_curve25519_init_ex(key, NULL, INVALID_DEVID);
}

/* Clean the memory of a key */
void wc_curve25519_free(curve25519_key* key)
{
    if (key == NULL)
       return;
#ifdef WC_CTX_IS_ALIGNED
    if (!WC_CTX_IS_ALIGNED(key, curve25519_key)) {
        ForceZero(key, sizeof(*key));
        return;
    }
#endif

#ifdef WOLFSSL_SE050
    se050_curve25519_free_key(key);
#endif

    ForceZero(key, sizeof(*key));

#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(key, sizeof(curve25519_key));
#endif
}

#ifdef WOLFSSL_CURVE25519_BLINDING
int wc_curve25519_set_rng(curve25519_key* key, WC_RNG* rng)
{
    if (key == NULL)
        return BAD_FUNC_ARG;
    key->rng = rng;
    return 0;
}

/* Companion to wc_curve25519_set_rng(): detach the key's RNG association.
 * Subsequent blinded operations then fail in the RNG service (BAD_FUNC_ARG
 * on the NULL WC_RNG) until a new one is set. */
int wc_curve25519_clear_rng(curve25519_key* key)
{
    if (key == NULL)
        return BAD_FUNC_ARG;
    key->rng = NULL;
    return 0;
}
#endif

/* get key size */
int wc_curve25519_size(curve25519_key* key)
{
    if (key == NULL)
        return 0;

    return key->dp->size;
}

#endif /*HAVE_CURVE25519*/
