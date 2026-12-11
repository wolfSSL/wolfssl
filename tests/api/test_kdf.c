/* test_kdf.c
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

#include <tests/unit.h>

#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/kdf.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/hash.h>
#if defined(WC_SRTP_KDF) || defined(HAVE_CMAC_KDF)
    #include <wolfssl/wolfcrypt/aes.h>
#endif
#ifdef HAVE_CMAC_KDF
    #include <wolfssl/wolfcrypt/cmac.h>
#endif
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif
#include <tests/api/api.h>
#include <tests/api/test_kdf.h>

/* The _ex TLS 1.3 HKDF variants (wc_Tls13_HKDF_Extract_ex /
 * wc_Tls13_HKDF_Expand_Label_ex) postdate the frozen FIPS/selftest kdf.h and
 * are neither declared nor exported in those build contexts, so only exercise
 * them outside FIPS/selftest. The thin non-_ex wrappers exist everywhere. */
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define WOLFSSL_TEST_HKDF_EX
#endif

#if defined(WC_KDF_NIST_SP_800_56C) && defined(WOLF_CRYPTO_CB) && \
    !defined(NO_SHA256) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(NO_KDF) && defined(WOLFSSL_SMALL_STACK) && \
    defined(USE_WOLFSSL_MEMORY) && !defined(WOLFSSL_STATIC_MEMORY) && \
    !defined(WOLFSSL_DEBUG_MEMORY) && !defined(WOLFSSL_NO_MALLOC)
#define TEST_KDF_ONESTEP_SMALL_STACK_OOM
static wolfSSL_Malloc_cb  kdf_oom_prev_mc = NULL;
static wolfSSL_Free_cb    kdf_oom_prev_fc = NULL;
static wolfSSL_Realloc_cb kdf_oom_prev_rc = NULL;
static int                kdf_oom_fail_next = 0;
static int                kdf_oom_allocs = 0;
static int                kdf_oom_live = 0;

static void* kdf_oom_malloc(size_t n)
{
    void* p;
    kdf_oom_allocs++;
    if (kdf_oom_fail_next) {
        kdf_oom_fail_next = 0;
        return NULL;
    }
    p = kdf_oom_prev_mc ? kdf_oom_prev_mc(n) : malloc(n);
    if (p != NULL) {
        kdf_oom_live++;
    }
    return p;
}

static void kdf_oom_free(void* ptr)
{
    if (ptr != NULL) {
        kdf_oom_live--;
    }
    if (kdf_oom_prev_fc != NULL) {
        kdf_oom_prev_fc(ptr);
    }
    else {
        free(ptr);
    }
}

static void* kdf_oom_realloc(void* ptr, size_t n)
{
    return kdf_oom_prev_rc ? kdf_oom_prev_rc(ptr, n) : realloc(ptr, n);
}
#endif

#if defined(WC_KDF_NIST_SP_800_56C) && defined(WOLF_CRYPTO_CB) && \
    !defined(NO_SHA256)
#define TEST_ONESTEP_CB_DEVID 0x4b444631 /* "KDF1" */

typedef struct OnestepCbSeen {
    int         calls;
    int         hashCalls;
    int         hashUpdateCalls;
    int         hashFinalCalls;
    int         failHashOnFinal;
    int         failHashOnUpdateAfterFinal;
    int         serveHash;
    int         hashErr;
    int         hashType;
    const byte* z;
    word32      zSz;
    const byte* fixedInfo;
    word32      fixedInfoSz;
    byte*       out;
    word32      outSz;
    void*       heap;
    void*       hashHeaps[4];
    int         decline;
    int         forceErr;
} OnestepCbSeen;

static WC_MAYBE_UNUSED int test_onestep_cryptocb(int cbDevId,
    wc_CryptoInfo* info, void* ctx)
{
    OnestepCbSeen* seen = (OnestepCbSeen*)ctx;

    (void)cbDevId;
    if (info == NULL) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (info->algo_type == WC_ALGO_TYPE_HASH) {
        seen->hashCalls++;
        if (info->hash.digest != NULL) {
            if (seen->hashFinalCalls < 4 && info->hash.sha256 != NULL) {
                seen->hashHeaps[seen->hashFinalCalls] =
                    info->hash.sha256->heap;
            }
            seen->hashFinalCalls++;
            if (seen->failHashOnFinal > 0 &&
                seen->hashFinalCalls == seen->failHashOnFinal) {
                return seen->hashErr;
            }
            if (seen->serveHash) {
                XMEMSET(info->hash.digest, (byte)(0xB0 + seen->hashFinalCalls),
                    WC_SHA256_DIGEST_SIZE);
                return 0;
            }
        }
        else {
            seen->hashUpdateCalls++;
            if (seen->failHashOnUpdateAfterFinal > 0 &&
                seen->hashFinalCalls == seen->failHashOnUpdateAfterFinal) {
                return seen->hashErr;
            }
            if (seen->serveHash) {
                return 0;
            }
        }
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    if (info->algo_type != WC_ALGO_TYPE_KDF ||
        info->kdf.type != WC_KDF_TYPE_ONESTEP_HASH) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }

    seen->calls++;
    seen->hashType    = info->kdf.onestep_hash.hashType;
    seen->z           = info->kdf.onestep_hash.z;
    seen->zSz         = info->kdf.onestep_hash.zSz;
    seen->fixedInfo   = info->kdf.onestep_hash.fixedInfo;
    seen->fixedInfoSz = info->kdf.onestep_hash.fixedInfoSz;
    seen->out         = info->kdf.onestep_hash.out;
    seen->outSz       = info->kdf.onestep_hash.outSz;
    seen->heap        = info->kdf.onestep_hash.heap;

    if (seen->decline) {
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    }
    XMEMSET(info->kdf.onestep_hash.out, 0x5A, info->kdf.onestep_hash.outSz);
    if (seen->forceErr != 0) {
        return seen->forceErr;
    }
    return 0;
}
#endif

/* ------------------------------------------------------------------ */
/* WOLF_CRYPTO_CB support for wc_KDA_KDF_twostep_cmac's dispatch guard */
/* ------------------------------------------------------------------ */
#if defined(HAVE_CMAC_KDF) && defined(WOLF_CRYPTO_CB) && \
    defined(WOLFSSL_USER_SETTINGS)
#define TEST_KDF_CRYPTOCB_DEVID 0x4b444630 /* "KDF0" */

/* Toggled by the test below: when set, the callback fails outright instead
 * of computing the KDF, giving the CRYPTOCB_UNAVAILABLE fall-through guard in
 * wc_KDA_KDF_twostep_cmac an independence pair (dispatch-taken-and-fails vs
 * dispatch-taken-and-succeeds), both within this one registered devId. */
static int test_kdf_cryptocb_force_fail = 0;

static WC_MAYBE_UNUSED int test_kdf_cryptocb(int cbDevId, wc_CryptoInfo* info, void* ctx)
{
    (void)ctx;
    if (cbDevId != TEST_KDF_CRYPTOCB_DEVID)
        return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
    if (test_kdf_cryptocb_force_fail)
        return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
    if (info->algo_type == WC_ALGO_TYPE_KDF &&
            info->kdf.type == WC_KDF_TYPE_TWOSTEP_CMAC) {
        /* Compute the real (software) answer via a devId-less call so we
         * do not recurse back into this same callback. */
        return wc_KDA_KDF_twostep_cmac(info->kdf.twostep_cmac.salt,
            info->kdf.twostep_cmac.saltSz, info->kdf.twostep_cmac.z,
            info->kdf.twostep_cmac.zSz, info->kdf.twostep_cmac.fixedInfo,
            info->kdf.twostep_cmac.fixedInfoSz, info->kdf.twostep_cmac.out,
            info->kdf.twostep_cmac.outSz, NULL, INVALID_DEVID);
    }
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif /* HAVE_CMAC_KDF && WOLF_CRYPTO_CB && WOLFSSL_USER_SETTINGS */

/*
 * MC/DC decision coverage: negative / argument-check / bad-selector /
 * short-buffer branches across kdf.c's public API (wc_PRF family, TLS 1.3
 * HKDF label expansion, SSH KDF, SRTP/SRTCP KDF, and the SP 800-56C /
 * SP 800-108 KDA KDFs). Each guarded sub-block auto-TEST_SKIPPED's when the
 * owning feature is compiled out.
 */
int test_wc_KdfDecisionCoverage(void)
{
    EXPECT_DECLS;
    /* FIPS/selftest builds diverge on KDF behavior: wc_HmacSetKey enforces the
     * 14-byte HMAC_FIPS_MIN_KEY (returns HMAC_MIN_KEYLEN_E for the short keys
     * these probes use), the MD5/TLS1.0 PRF is disallowed, and several argument
     * checks differ, so these OPEN-build MC/DC assertions do not hold. kdf.c
     * coverage is measured only in non-FIPS variants, so skip the whole
     * suite under FIPS/selftest. */
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#ifndef NO_KDF

    /* ---------------------------------------------------------------- */
    /* wc_PRF(): switch(hash) default arm, and times==0 (resLen==0).     */
    /* ---------------------------------------------------------------- */
#if defined(WOLFSSL_HAVE_PRF) && !defined(NO_HMAC)
    {
        byte result[64] = {0};
        byte secret[16] = {0};
        byte seed[16] = {0};

        /* Unknown/unsupported mac id: falls through every enabled case to
         * the switch's default arm. */
        ExpectIntEQ(wc_PRF(result, 16, secret, sizeof(secret), seed,
            sizeof(seed), -1, HEAP_HINT, INVALID_DEVID),
            WC_NO_ERR_TRACE(HASH_TYPE_E));

#ifndef NO_SHA256
        /* resLen == 0: times computes to 0 (clang-static-analyzer-safe
         * guard), independent of which hash arm matched. */
        ExpectIntEQ(wc_PRF(result, 0, secret, sizeof(secret), seed,
            sizeof(seed), sha256_mac, HEAP_HINT, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    }
#endif /* WOLFSSL_HAVE_PRF && !NO_HMAC */

    /* ---------------------------------------------------------------- */
    /* wc_PRF_TLSv1(): the 3-operand OR buffer-size guard.                */
    /* ---------------------------------------------------------------- */
#if defined(WOLFSSL_HAVE_PRF) && !defined(NO_HMAC) && !defined(NO_OLD_TLS) && \
    !defined(NO_MD5) && !defined(NO_SHA)
    {
        /* half = (secLen+1)/2, so secLen = 2*MAX_PRF_HALF + 1 forces
         * half = MAX_PRF_HALF + 1 in every configuration (the limit
         * varies with HAVE_FFDHE_6144/8192).
         */
        static byte secretBig[2*MAX_PRF_HALF + 2] = {0};
        static byte labelBuf[150] = {0};
        static byte seedBuf[150] = {0};
        static byte digestBuf[300] = {0};

        /* c0 = half > MAX_PRF_HALF: true, others held at trivial values. */
        ExpectIntEQ(wc_PRF_TLSv1(digestBuf, 16, secretBig, 2*MAX_PRF_HALF + 1,
                           labelBuf, 4, seedBuf, 4, HEAP_HINT, INVALID_DEVID),
            WC_NO_ERR_TRACE(BUFFER_E));

        /* c0 false (small secLen), c1 = labLen+seedLen > MAX_PRF_LABSEED
         * (128): true. */
        ExpectIntEQ(wc_PRF_TLSv1(digestBuf, 16, secretBig, 2, labelBuf, 70,
            seedBuf, 70, HEAP_HINT, INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));

        /* c0, c1 false; c2 = digLen > MAX_PRF_DIG (224): true. */
        ExpectIntEQ(wc_PRF_TLSv1(digestBuf, 225, secretBig, 2, labelBuf, 4,
            seedBuf, 4, HEAP_HINT, INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));

        /* Baseline: every leaf false, a real PRF computation. */
        ExpectIntEQ(wc_PRF_TLSv1(digestBuf, 16, secretBig, 4, labelBuf, 4,
            seedBuf, 4, HEAP_HINT, INVALID_DEVID), 0);
    }
#endif /* WOLFSSL_HAVE_PRF && !NO_HMAC && !NO_OLD_TLS && !NO_MD5 && !NO_SHA */

    /* ---------------------------------------------------------------- */
    /* wc_PRF_TLS(): useAtLeastSha256 branch + its labLen/seedLen guard.  */
    /* ---------------------------------------------------------------- */
#if defined(WOLFSSL_HAVE_PRF) && !defined(NO_HMAC)
    {
        static byte secretBuf[16] = {0};
        static byte labelBuf[150] = {0};
        static byte seedBuf[150] = {0};
        static byte digestBuf[64] = {0};

        /* useAtLeastSha256 true, labLen+seedLen > MAX_PRF_LABSEED (128). */
        ExpectIntEQ(wc_PRF_TLS(digestBuf, 16, secretBuf, sizeof(secretBuf),
            labelBuf, 70, seedBuf, 70, 1, sha256_mac, HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));

        /* useAtLeastSha256 false: BAD_FUNC_ARG when TLSv1 is compiled out,
         * else falls through to wc_PRF_TLSv1() successfully. */
#ifdef NO_OLD_TLS
        ExpectIntEQ(wc_PRF_TLS(digestBuf, 16, secretBuf, sizeof(secretBuf),
            labelBuf, 4, seedBuf, 4, 0, sha_mac, HEAP_HINT, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#elif !defined(NO_MD5) && !defined(NO_SHA)
        ExpectIntEQ(wc_PRF_TLS(digestBuf, 16, secretBuf, sizeof(secretBuf),
            labelBuf, 4, seedBuf, 4, 0, sha_mac, HEAP_HINT, INVALID_DEVID),
            0);
#endif
    }
#endif /* WOLFSSL_HAVE_PRF && !NO_HMAC */

    /* ---------------------------------------------------------------- */
    /* wc_Tls13_HKDF_Extract_ex(): switch(digest) default arm.           */
    /* ---------------------------------------------------------------- */
#if defined(HAVE_HKDF) && !defined(NO_HMAC) && defined(WOLFSSL_TEST_HKDF_EX)
    {
        byte prk[WC_MAX_DIGEST_SIZE] = {0};
        byte salt[8] = {0};
        byte ikm[WC_MAX_DIGEST_SIZE] = {0};

        /* WC_MD5 is not one of the switch's supported digest arms
         * (SHA256/SHA384/SHA512/SM3 only). */
        ExpectIntEQ(wc_Tls13_HKDF_Extract_ex(prk, salt, sizeof(salt), ikm, 4,
            WC_MD5, HEAP_HINT, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }
#endif /* HAVE_HKDF && !NO_HMAC */

    /* ---------------------------------------------------------------- */
    /* wc_Tls13_HKDF_Expand_Label_ex(): label-buffer size guard.          */
    /* ---------------------------------------------------------------- */
#if defined(HAVE_HKDF) && !defined(NO_HMAC) && !defined(NO_SHA256) && \
    defined(WOLFSSL_TEST_HKDF_EX)
    {
        byte okm[64] = {0};
        byte prk[WC_SHA256_DIGEST_SIZE] = {0};
        static byte big[64] = {0};

        /* idx = 4 + protocolLen + labelLen + infoLen > MAX_TLS13_HKDF_LABEL_SZ
         * (47 + WC_MAX_DIGEST_SIZE). Using 3*50 = 150 bytes of payload is
         * larger than any realistic WC_MAX_DIGEST_SIZE bound. */
        ExpectIntEQ(wc_Tls13_HKDF_Expand_Label_ex(okm, sizeof(okm), prk,
            sizeof(prk), big, 50, big, 50, big, 50, WC_SHA256, HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BUFFER_E));
    }
#endif /* HAVE_HKDF && !NO_HMAC && !NO_SHA256 */

    /* ---------------------------------------------------------------- */
    /* wc_SSH_KDF(): NULL/zero-length arg checks (one leaf at a time),   */
    /* wc_HmacSizeByType() rejection, and _HashInit()'s switch default.  */
    /* ---------------------------------------------------------------- */
#if defined(WOLFSSL_WOLFSSH) && !defined(NO_SHA)
    {
        byte key[64] = {0};
        byte k[8] = {0x01};
        byte h[8] = {0x02};
        byte sessionId[8] = {0x03};

        /* Each leaf of the 8-operand OR shown true, in isolation, against
         * an otherwise-valid call. */
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'A', NULL, sizeof(key), k, sizeof(k),
            h, sizeof(h), sessionId, sizeof(sessionId)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'A', key, 0, k, sizeof(k), h,
            sizeof(h), sessionId, sizeof(sessionId)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'A', key, sizeof(key), NULL,
            sizeof(k), h, sizeof(h), sessionId, sizeof(sessionId)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'A', key, sizeof(key), k, 0, h,
            sizeof(h), sessionId, sizeof(sessionId)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'A', key, sizeof(key), k, sizeof(k),
            NULL, sizeof(h), sessionId, sizeof(sessionId)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'A', key, sizeof(key), k, sizeof(k),
            h, 0, sessionId, sizeof(sessionId)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'A', key, sizeof(key), k, sizeof(k),
            h, sizeof(h), NULL, sizeof(sessionId)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'A', key, sizeof(key), k, sizeof(k),
            h, sizeof(h), sessionId, 0),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* wc_HmacSizeByType() itself rejects the hashId (ret <= 0),
         * independent of _HashInit()'s own switch below. */
        ExpectIntEQ(wc_SSH_KDF(0xFF, 'A', key, sizeof(key), k, sizeof(k), h,
            sizeof(h), sessionId, sizeof(sessionId)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

#ifdef WOLFSSL_SHA3
        /* wc_HmacSizeByType() accepts WC_SHA3_256, but the SSH KDF's own
         * hash union / _HashInit() switch does not implement SHA3: falls
         * through to _HashInit()'s default arm. */
        ExpectIntEQ(wc_SSH_KDF(WC_SHA3_256, 'A', key, sizeof(key), k,
            sizeof(k), h, sizeof(h), sessionId, sizeof(sessionId)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    }
#endif /* WOLFSSL_WOLFSSH && !NO_SHA */

    /* ---------------------------------------------------------------- */
    /* wc_SRTP_KDF(): the compound argument-validation OR (last leaf is  */
    /* itself an AND: (kdrIdx >= 0) && (idx == NULL)).                   */
    /* ---------------------------------------------------------------- */
#ifdef WC_SRTP_KDF
    {
        byte key[AES_128_KEY_SIZE] = {0};
        byte salt[WC_SRTP_MAX_SALT] = {0};
        byte idx[WC_SRTP_INDEX_LEN] = {0};
        byte key1[16] = {0};
        byte key2[16] = {0};
        byte key3[14] = {0};

        /* c0 = key == NULL: true. */
        ExpectIntEQ(wc_SRTP_KDF(NULL, sizeof(key), salt, sizeof(salt), -1,
            NULL, key1, sizeof(key1), key2, sizeof(key2), key3, sizeof(key3)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* c1 = keySz > AES_256_KEY_SIZE: true. */
        ExpectIntEQ(wc_SRTP_KDF(key, AES_256_KEY_SIZE + 1, salt,
            sizeof(salt), -1, NULL, key1, sizeof(key1), key2, sizeof(key2),
            key3, sizeof(key3)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* c2 = salt == NULL: true. */
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), NULL, sizeof(salt), -1,
            NULL, key1, sizeof(key1), key2, sizeof(key2), key3, sizeof(key3)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* c3 = saltSz > WC_SRTP_MAX_SALT: true. */
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt,
            WC_SRTP_MAX_SALT + 1, -1, NULL, key1, sizeof(key1), key2,
            sizeof(key2), key3, sizeof(key3)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* c4 = kdrIdx < -1: true. */
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), -2,
            NULL, key1, sizeof(key1), key2, sizeof(key2), key3, sizeof(key3)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* c5 = kdrIdx > 24: true. */
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), 25,
            idx, key1, sizeof(key1), key2, sizeof(key2), key3, sizeof(key3)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* c6a = kdrIdx >= 0: true; c6b = idx == NULL: true -> AND true. */
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), 0,
            NULL, key1, sizeof(key1), key2, sizeof(key2), key3, sizeof(key3)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* c6a true, c6b false (idx supplied): AND false; every other leaf
         * false too -> success. */
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), 0,
            idx, key1, sizeof(key1), key2, sizeof(key2), key3, sizeof(key3)),
            0);

        /* c6a false (kdrIdx == -1) masks c6b regardless of idx: success. */
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), -1,
            NULL, key1, sizeof(key1), key2, sizeof(key2), key3, sizeof(key3)),
            0);

        /* key1/key2/key3 independently NULL-skippable. */
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), -1,
            NULL, NULL, 0, key2, sizeof(key2), key3, sizeof(key3)), 0);
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), -1,
            NULL, key1, sizeof(key1), NULL, 0, key3, sizeof(key3)), 0);
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), -1,
            NULL, key1, sizeof(key1), key2, sizeof(key2), NULL, 0), 0);
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), -1,
            NULL, NULL, 0, NULL, 0, NULL, 0), 0);
    }

    /* wc_SRTCP_KDF_ex(): idxLenIndicator's own 3-way switch (its own
     * decision, independent of wc_SRTP_KDF's identical arg-validation
     * pattern above). */
    {
        byte key[AES_128_KEY_SIZE] = {0};
        byte salt[WC_SRTP_MAX_SALT] = {0};
        byte key1[16] = {0};

        ExpectIntEQ(wc_SRTCP_KDF_ex(key, sizeof(key), salt, sizeof(salt), -1,
            NULL, key1, sizeof(key1), NULL, 0, NULL, 0, 2 /* invalid */),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTCP_KDF_ex(key, sizeof(key), salt, sizeof(salt), -1,
            NULL, key1, sizeof(key1), NULL, 0, NULL, 0, WC_SRTCP_32BIT_IDX),
            0);
        ExpectIntEQ(wc_SRTCP_KDF_ex(key, sizeof(key), salt, sizeof(salt), -1,
            NULL, key1, sizeof(key1), NULL, 0, NULL, 0, WC_SRTCP_48BIT_IDX),
            0);

        /* One representative negative leaf in THIS function's own copy of
         * the arg-validation decision (key == NULL). */
        ExpectIntEQ(wc_SRTCP_KDF_ex(NULL, sizeof(key), salt, sizeof(salt),
            -1, NULL, key1, sizeof(key1), NULL, 0, NULL, 0,
            WC_SRTCP_32BIT_IDX), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    /* wc_SRTP_KDF_label() / wc_SRTCP_KDF_label(): same pattern plus an
     * outKey == NULL leaf, each in its own function body. */
    {
        byte key[AES_128_KEY_SIZE] = {0};
        byte salt[WC_SRTP_MAX_SALT] = {0};
        byte outKey[16] = {0};

        ExpectIntEQ(wc_SRTP_KDF_label(key, sizeof(key), salt, sizeof(salt),
            -1, NULL, WC_SRTP_LABEL_ENCRYPTION, NULL, sizeof(outKey)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTP_KDF_label(key, sizeof(key), salt, sizeof(salt),
            -1, NULL, WC_SRTP_LABEL_ENCRYPTION, outKey, sizeof(outKey)), 0);
        /* A 15-byte key passes the outer size check, then fails AES setup.
         * This exercises the initialized-AES error cleanup. */
        XMEMSET(outKey, 0xA5, sizeof(outKey));
        ExpectIntEQ(wc_SRTP_KDF_label(key, sizeof(key) - 1, salt,
            sizeof(salt), -1, NULL, WC_SRTP_LABEL_ENCRYPTION, outKey,
            sizeof(outKey)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTP_KDF_label(NULL, sizeof(key), salt, sizeof(salt),
            -1, NULL, WC_SRTP_LABEL_ENCRYPTION, outKey, sizeof(outKey)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        ExpectIntEQ(wc_SRTCP_KDF_label(key, sizeof(key), salt, sizeof(salt),
            -1, NULL, WC_SRTCP_LABEL_ENCRYPTION, NULL, sizeof(outKey)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTCP_KDF_label(key, sizeof(key), salt, sizeof(salt),
            -1, NULL, WC_SRTCP_LABEL_ENCRYPTION, outKey, sizeof(outKey)), 0);
        XMEMSET(outKey, 0xA5, sizeof(outKey));
        ExpectIntEQ(wc_SRTCP_KDF_label(key, sizeof(key) - 1, salt,
            sizeof(salt), -1, NULL, WC_SRTCP_LABEL_ENCRYPTION, outKey,
            sizeof(outKey)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTCP_KDF_label(NULL, sizeof(key), salt, sizeof(salt),
            -1, NULL, WC_SRTCP_LABEL_ENCRYPTION, outKey, sizeof(outKey)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* Each remaining leaf of wc_SRTP_KDF_label()'s own copy of the
         * compound arg-validation OR, shown true in isolation. */
        ExpectIntEQ(wc_SRTP_KDF_label(key, AES_256_KEY_SIZE + 1, salt,
            sizeof(salt), -1, NULL, WC_SRTP_LABEL_ENCRYPTION, outKey,
            sizeof(outKey)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTP_KDF_label(key, sizeof(key), NULL, sizeof(salt),
            -1, NULL, WC_SRTP_LABEL_ENCRYPTION, outKey, sizeof(outKey)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTP_KDF_label(key, sizeof(key), salt,
            WC_SRTP_MAX_SALT + 1, -1, NULL, WC_SRTP_LABEL_ENCRYPTION, outKey,
            sizeof(outKey)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTP_KDF_label(key, sizeof(key), salt, sizeof(salt),
            -2, NULL, WC_SRTP_LABEL_ENCRYPTION, outKey, sizeof(outKey)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTP_KDF_label(key, sizeof(key), salt, sizeof(salt),
            25, NULL, WC_SRTP_LABEL_ENCRYPTION, outKey, sizeof(outKey)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* Same 5 leaves for wc_SRTCP_KDF_label()'s own copy of the same
         * decision (a distinct source location from the above). */
        ExpectIntEQ(wc_SRTCP_KDF_label(key, AES_256_KEY_SIZE + 1, salt,
            sizeof(salt), -1, NULL, WC_SRTCP_LABEL_ENCRYPTION, outKey,
            sizeof(outKey)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTCP_KDF_label(key, sizeof(key), NULL, sizeof(salt),
            -1, NULL, WC_SRTCP_LABEL_ENCRYPTION, outKey, sizeof(outKey)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTCP_KDF_label(key, sizeof(key), salt,
            WC_SRTP_MAX_SALT + 1, -1, NULL, WC_SRTCP_LABEL_ENCRYPTION, outKey,
            sizeof(outKey)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTCP_KDF_label(key, sizeof(key), salt, sizeof(salt),
            -2, NULL, WC_SRTCP_LABEL_ENCRYPTION, outKey, sizeof(outKey)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        ExpectIntEQ(wc_SRTCP_KDF_label(key, sizeof(key), salt, sizeof(salt),
            25, NULL, WC_SRTCP_LABEL_ENCRYPTION, outKey, sizeof(outKey)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    }

    /* wc_SRTP_KDF_kdr_to_idx(): while(kdr != 0) loop, false-immediately vs
     * true-at-least-once-then-false. */
    {
        ExpectIntEQ(wc_SRTP_KDF_kdr_to_idx(0), -1);
        ExpectIntEQ(wc_SRTP_KDF_kdr_to_idx(1), 0);
        ExpectIntEQ(wc_SRTP_KDF_kdr_to_idx(4), 2);
    }
#endif /* WC_SRTP_KDF */

    /* ---------------------------------------------------------------- */
    /* wc_KDA_KDF_onestep(): arg checks + hashType rejection + the       */
    /* while/if-tail loop decisions.                                    */
    /* ---------------------------------------------------------------- */
#if defined(WC_KDF_NIST_SP_800_56C) && !defined(NO_SHA256)
    {
        byte z[16] = {0};
        byte fixedInfo[8] = {0};
        byte output[128] = {0};

        /* output == NULL. */
        ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), fixedInfo,
            sizeof(fixedInfo), 16, WC_SHA256, NULL, 16),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* outputSz < derivedSecretSz. */
        ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), fixedInfo,
            sizeof(fixedInfo), 16, WC_SHA256, output, 8),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* z == NULL. */
        ExpectIntEQ(wc_KDA_KDF_onestep(NULL, sizeof(z), fixedInfo,
            sizeof(fixedInfo), 16, WC_SHA256, output, sizeof(output)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* zSz == 0. */
        ExpectIntEQ(wc_KDA_KDF_onestep(z, 0, fixedInfo, sizeof(fixedInfo),
            16, WC_SHA256, output, sizeof(output)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* fixedInfoSz > 0 && fixedInfo == NULL. */
        ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), NULL, 4, 16, WC_SHA256,
            output, sizeof(output)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* derivedSecretSz == 0. */
        ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), fixedInfo,
            sizeof(fixedInfo), 0, WC_SHA256, output, sizeof(output)),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* Bad hashType: wc_HashGetDigestSize() returns <= 0. */
        ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), fixedInfo,
            sizeof(fixedInfo), 16, WC_HASH_TYPE_NONE, output,
            sizeof(output)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* Baseline: exact multiple of the digest size (loop runs once,
         * outIdx reaches derivedSecretSz exactly, tail if-branch false). */
        ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), fixedInfo,
            sizeof(fixedInfo), WC_SHA256_DIGEST_SIZE, WC_SHA256, output,
            sizeof(output)), 0);

        /* Not a multiple: loop runs once then the remainder tail runs
         * (outIdx < derivedSecretSz -> true). */
        ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), fixedInfo,
            sizeof(fixedInfo), WC_SHA256_DIGEST_SIZE + 5, WC_SHA256, output,
            sizeof(output)), 0);

        /* Two full blocks exactly: loop iterates twice (while-condition
         * true then false), tail if-branch false again. */
        ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), fixedInfo,
            sizeof(fixedInfo), 2 * WC_SHA256_DIGEST_SIZE, WC_SHA256, output,
            sizeof(output)), 0);

    #ifdef WOLF_CRYPTO_CB
        {
            OnestepCbSeen seen;
            int  dummyHeap = 0;
            byte swOut[20] = {0};
            byte sw32[WC_SHA256_DIGEST_SIZE] = {0};
            byte sw48[WC_SHA256_DIGEST_SIZE + 16] = {0};
            byte zeroBuf[2 * WC_SHA256_DIGEST_SIZE] = {0};
            byte cbOut[2 * WC_SHA256_DIGEST_SIZE] = {0};
            int  hashCallsAfterFallback;

            XMEMSET(&seen, 0, sizeof(seen));
            ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(swOut), WC_SHA256, swOut,
                sizeof(swOut)), 0);
            ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(sw32), WC_SHA256, sw32,
                sizeof(sw32)), 0);
            ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(sw48), WC_SHA256, sw48,
                sizeof(sw48)), 0);

            /* Independent KAT through legacy wc_KDA_KDF_onestep() with output
             * buffer larger than derivedSecretSz: verify derived bytes against
             * direct SHA-256(00000001 || z || fixedInfo) and unchanged suffix. */
            {
                wc_Sha256 refSha;
                int       refShaInited = 0;
                byte      ctr[4] = { 0, 0, 0, 1 };
                byte      refDigest[WC_SHA256_DIGEST_SIZE];
                byte      legacyBuf[48];
                byte      sentinel[28];

                XMEMSET(legacyBuf, 0xCC, sizeof(legacyBuf));
                XMEMSET(sentinel, 0xCC, sizeof(sentinel));
                ExpectIntEQ(wc_InitSha256(&refSha), 0);
                if (EXPECT_SUCCESS()) {
                    refShaInited = 1;
                }
                ExpectIntEQ(wc_Sha256Update(&refSha, ctr, sizeof(ctr)), 0);
                ExpectIntEQ(wc_Sha256Update(&refSha, z, sizeof(z)), 0);
                ExpectIntEQ(wc_Sha256Update(&refSha, fixedInfo,
                    sizeof(fixedInfo)), 0);
                ExpectIntEQ(wc_Sha256Final(&refSha, refDigest), 0);
                if (refShaInited) {
                    wc_Sha256Free(&refSha);
                }

                ExpectIntEQ(wc_KDA_KDF_onestep(z, sizeof(z), fixedInfo,
                    sizeof(fixedInfo), sizeof(swOut), WC_SHA256, legacyBuf,
                    sizeof(legacyBuf)), 0);
                ExpectBufEQ(legacyBuf, refDigest, sizeof(swOut));
                ExpectBufEQ(legacyBuf, swOut, sizeof(swOut));
                ExpectBufEQ(legacyBuf + sizeof(swOut), sentinel,
                    sizeof(sentinel));
            }

#if defined(TEST_KDF_ONESTEP_SMALL_STACK_OOM) && defined(USE_WOLFSSL_MEMORY)
            /* Verify temporary wc_HashAlg alloc/free balance and MEMORY_E
             * propagation + output clearing on allocation failure. */
            {
                int haveAlloc = 0;

                ExpectIntEQ(wolfSSL_GetAllocators(&kdf_oom_prev_mc,
                    &kdf_oom_prev_fc, &kdf_oom_prev_rc), 0);
                if (EXPECT_SUCCESS()) {
                    kdf_oom_allocs = 0;
                    kdf_oom_live = 0;
                    kdf_oom_fail_next = 0;
                    ExpectIntEQ(wolfSSL_SetAllocators(kdf_oom_malloc,
                        kdf_oom_free, kdf_oom_realloc), 0);
                    haveAlloc = EXPECT_SUCCESS();
                }
                if (haveAlloc) {
                    int restoreRet;
                    XMEMSET(cbOut, 0, sizeof(cbOut));
                    ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                        sizeof(fixedInfo), sizeof(sw48), WC_SHA256, cbOut,
                        sizeof(cbOut), &dummyHeap, INVALID_DEVID), 0);
                    ExpectIntEQ(kdf_oom_live, 0);
                    ExpectIntGT(kdf_oom_allocs, 0);
                    ExpectBufEQ(cbOut, sw48, sizeof(sw48));

                    XMEMSET(cbOut, 0xAA, sizeof(cbOut));
                    kdf_oom_fail_next = 1;
                    ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                        sizeof(fixedInfo), sizeof(sw48), WC_SHA256, cbOut,
                        sizeof(cbOut), &dummyHeap, INVALID_DEVID),
                        WC_NO_ERR_TRACE(MEMORY_E));
                    ExpectIntEQ(kdf_oom_live, 0);
                    ExpectBufEQ(cbOut, zeroBuf, sizeof(sw48));

                    restoreRet = wolfSSL_SetAllocators(kdf_oom_prev_mc,
                        kdf_oom_prev_fc, kdf_oom_prev_rc);
                    ExpectIntEQ(restoreRet, 0);
                }
            }
#endif

            ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_ONESTEP_CB_DEVID,
                test_onestep_cryptocb, &seen), 0);

            /* Callback handles WC_KDF_TYPE_ONESTEP_HASH and receives
             * derivedSecretSz (even when outputSz is larger) and heap hint. */
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(swOut), WC_SHA256, cbOut,
                sizeof(cbOut), &dummyHeap, TEST_ONESTEP_CB_DEVID), 0);
            ExpectIntEQ(seen.calls, 1);
            ExpectIntEQ(seen.hashCalls, 0);
            ExpectIntEQ(seen.hashType, (int)WC_SHA256);
            ExpectPtrEq(seen.z, z);
            ExpectIntEQ(seen.zSz, (word32)sizeof(z));
            ExpectPtrEq(seen.fixedInfo, fixedInfo);
            ExpectIntEQ(seen.fixedInfoSz, (word32)sizeof(fixedInfo));
            ExpectPtrEq(seen.out, cbOut);
            ExpectIntEQ(seen.outSz, (word32)sizeof(swOut));
            ExpectPtrEq(seen.heap, &dummyHeap);
            ExpectIntEQ(cbOut[0], 0x5A);
            ExpectIntEQ(cbOut[sizeof(swOut)], 0);

            /* Invalid inputs fail before callback dispatch */
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(NULL, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(swOut), WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(swOut), WC_SHA256, cbOut,
                sizeof(swOut) - 1, HEAP_HINT, TEST_ONESTEP_CB_DEVID),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(swOut), WC_HASH_TYPE_NONE, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(seen.calls, 1);

            /* Hard callback error does not fall back to SW, wipes exactly
             * derivedSecretSz bytes, and preserves unused output suffix. */
            XMEMSET(cbOut, 0xA5, sizeof(cbOut));
            seen.forceErr = WC_NO_ERR_TRACE(WC_HW_E);
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(swOut), WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID),
                WC_NO_ERR_TRACE(WC_HW_E));
            ExpectIntEQ(seen.calls, 2);
            ExpectIntEQ(seen.hashCalls, 0);
            ExpectBufEQ(cbOut, zeroBuf, sizeof(swOut));
            {
                size_t tailIdx;
                for (tailIdx = sizeof(swOut); tailIdx < sizeof(cbOut);
                     tailIdx++) {
                    ExpectIntEQ(cbOut[tailIdx], 0xA5);
                }
            }
            seen.forceErr = 0;

            /* Callback declines -> falls back to software, still forwarding
             * devId to wc_HashInit_ex, and matches swOut (partial-only). */
            seen.decline = 1;
            seen.hashCalls = 0;
            seen.hashFinalCalls = 0;
            XMEMSET(cbOut, 0, sizeof(cbOut));
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(swOut), WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID), 0);
            ExpectIntEQ(seen.calls, 3);
            ExpectIntGT(seen.hashCalls, 0);
            ExpectIntEQ(seen.hashFinalCalls, 1);
            ExpectBufEQ(cbOut, swOut, sizeof(swOut));

            /* Exact digest-length fallback exercises full-block loop only. */
            seen.hashCalls = 0;
            seen.hashFinalCalls = 0;
            XMEMSET(cbOut, 0, sizeof(cbOut));
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(sw32), WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID), 0);
            ExpectIntEQ(seen.calls, 4);
            ExpectIntGT(seen.hashCalls, 0);
            ExpectIntEQ(seen.hashFinalCalls, 1);
            ExpectBufEQ(cbOut, sw32, sizeof(sw32));

            /* Multi-block (48B) fallback exercises both full-block and tail
             * wc_KDA_KDF_iteration() call sites and propagates heap hint. */
            {
            #ifndef WOLFSSL_STATIC_MEMORY
                void* fallbackHeap = &dummyHeap;
            #else
                void* fallbackHeap = HEAP_HINT;
            #endif
                seen.hashCalls = 0;
                seen.hashFinalCalls = 0;
                XMEMSET(seen.hashHeaps, 0, sizeof(seen.hashHeaps));
                XMEMSET(cbOut, 0, sizeof(cbOut));
                ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                    sizeof(fixedInfo), sizeof(sw48), WC_SHA256, cbOut,
                    sizeof(cbOut), fallbackHeap, TEST_ONESTEP_CB_DEVID), 0);
                ExpectIntEQ(seen.calls, 5);
                ExpectIntGE(seen.hashCalls, 2);
                ExpectIntEQ(seen.hashFinalCalls, 2);
                ExpectPtrEq(seen.hashHeaps[0], fallbackHeap);
                ExpectPtrEq(seen.hashHeaps[1], fallbackHeap);
                ExpectBufEQ(cbOut, sw48, sizeof(sw48));
            }

            /* Mid-loop device hash error on 2nd full block (64B) must fail and
             * wipe previously written first block. */
            seen.hashCalls = 0;
            seen.hashFinalCalls = 0;
            seen.failHashOnFinal = 2;
            seen.hashErr = WC_NO_ERR_TRACE(WC_HW_E);
            XMEMSET(cbOut, 0xA5, sizeof(cbOut));
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), 2 * WC_SHA256_DIGEST_SIZE, WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID),
                WC_NO_ERR_TRACE(WC_HW_E));
            ExpectIntEQ(seen.hashFinalCalls, 2);
            ExpectBufEQ(cbOut, zeroBuf, 2 * WC_SHA256_DIGEST_SIZE);

            /* Tail-block device hash error on 2nd finalization (48B) must fail,
             * wipe previously written 48B, and preserve trailing 16B suffix. */
            seen.hashCalls = 0;
            seen.hashFinalCalls = 0;
            XMEMSET(cbOut, 0xA5, sizeof(cbOut));
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(sw48), WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID),
                WC_NO_ERR_TRACE(WC_HW_E));
            ExpectIntEQ(seen.hashFinalCalls, 2);
            ExpectBufEQ(cbOut, zeroBuf, sizeof(sw48));
            {
                size_t tailIdx;
                for (tailIdx = sizeof(sw48); tailIdx < sizeof(cbOut);
                     tailIdx++) {
                    ExpectIntEQ(cbOut[tailIdx], 0xA5);
                }
            }
            seen.failHashOnFinal = 0;
            seen.hashErr = 0;

            /* Successful device hash offload after KDF fallback: 48B SHA-256
             * consumes full block-1 digest (0xB1) + 16B of block-2 (0xB2)
             * while preserving unused suffix (0xA5). */
            seen.hashCalls = 0;
            seen.hashUpdateCalls = 0;
            seen.hashFinalCalls = 0;
            seen.serveHash = 1;
            XMEMSET(cbOut, 0xA5, sizeof(cbOut));
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(sw48), WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID), 0);
            ExpectIntGT(seen.hashUpdateCalls, 0);
            ExpectIntEQ(seen.hashFinalCalls, 2);
            {
                byte expDev[48];
                size_t tailIdx;
                XMEMSET(expDev, 0xB1, WC_SHA256_DIGEST_SIZE);
                XMEMSET(expDev + WC_SHA256_DIGEST_SIZE, 0xB2,
                    sizeof(expDev) - WC_SHA256_DIGEST_SIZE);
                ExpectBufEQ(cbOut, expDev, sizeof(expDev));
                for (tailIdx = sizeof(expDev); tailIdx < sizeof(cbOut);
                     tailIdx++) {
                    ExpectIntEQ(cbOut[tailIdx], 0xA5);
                }
            }
            seen.serveHash = 0;

            /* Device hash update error on block 2 must abort before 2nd
             * finalization, wipe requested 48B, and preserve suffix. */
            seen.hashCalls = 0;
            seen.hashUpdateCalls = 0;
            seen.hashFinalCalls = 0;
            seen.failHashOnUpdateAfterFinal = 1;
            seen.hashErr = WC_NO_ERR_TRACE(WC_HW_E);
            XMEMSET(cbOut, 0xA5, sizeof(cbOut));
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(sw48), WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID),
                WC_NO_ERR_TRACE(WC_HW_E));
            ExpectIntEQ(seen.hashFinalCalls, 1);
            ExpectBufEQ(cbOut, zeroBuf, sizeof(sw48));
            {
                size_t tailIdx;
                for (tailIdx = sizeof(sw48); tailIdx < sizeof(cbOut);
                     tailIdx++) {
                    ExpectIntEQ(cbOut[tailIdx], 0xA5);
                }
            }
            seen.failHashOnUpdateAfterFinal = 0;
            seen.hashErr = 0;

            /* Equivalent INVALID_DEVID call must not hit the device hash CB */
            hashCallsAfterFallback = seen.hashCalls;
            XMEMSET(cbOut, 0, sizeof(cbOut));
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(swOut), WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, INVALID_DEVID), 0);
            ExpectIntEQ(seen.hashCalls, hashCallsAfterFallback);
            ExpectBufEQ(cbOut, swOut, sizeof(swOut));

            /* Optional fixedInfo through registered KDF callback: NULL with
             * non-zero length fails before dispatch; NULL with 0 length
             * reaches the callback unchanged. */
            seen.decline = 0;
            seen.calls = 0;
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), NULL, 1,
                sizeof(swOut), WC_SHA256, cbOut, sizeof(cbOut),
                HEAP_HINT, TEST_ONESTEP_CB_DEVID),
                WC_NO_ERR_TRACE(BAD_FUNC_ARG));
            ExpectIntEQ(seen.calls, 0);
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), NULL, 0,
                sizeof(swOut), WC_SHA256, cbOut, sizeof(cbOut),
                HEAP_HINT, TEST_ONESTEP_CB_DEVID), 0);
            ExpectIntEQ(seen.calls, 1);
            ExpectNull(seen.fixedInfo);
            ExpectIntEQ(seen.fixedInfoSz, 0);

            /* WC_PENDING_E from the KDF callback returns without wiping output
             * or falling back to per-iteration hashing, then succeeds on
             * retry. */
            seen.hashCalls = 0;
            seen.forceErr = WC_NO_ERR_TRACE(WC_PENDING_E);
            XMEMSET(cbOut, 0xA5, sizeof(cbOut));
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(swOut), WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID),
                WC_NO_ERR_TRACE(WC_PENDING_E));
            ExpectIntEQ(seen.calls, 2);
            ExpectIntEQ(seen.hashCalls, 0);
            ExpectIntEQ(cbOut[0], 0x5A);
            ExpectIntEQ(cbOut[sizeof(swOut)], 0xA5);
            seen.forceErr = 0;
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(swOut), WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID), 0);
            ExpectIntEQ(seen.calls, 3);
            ExpectIntEQ(seen.hashCalls, 0);
            ExpectIntEQ(cbOut[0], 0x5A);

            wc_CryptoCb_UnRegisterDevice(TEST_ONESTEP_CB_DEVID);

            /* Unregistered devId: dev == NULL -> falls back to software */
            XMEMSET(cbOut, 0, sizeof(cbOut));
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), fixedInfo,
                sizeof(fixedInfo), sizeof(swOut), WC_SHA256, cbOut,
                sizeof(cbOut), HEAP_HINT, TEST_ONESTEP_CB_DEVID), 0);
            ExpectBufEQ(cbOut, swOut, sizeof(swOut));

            /* fixedInfo == NULL with fixedInfoSz == 0 succeeds */
            ExpectIntEQ(wc_KDA_KDF_onestep_ex(z, sizeof(z), NULL, 0,
                sizeof(swOut), WC_SHA256, cbOut, sizeof(cbOut),
                HEAP_HINT, INVALID_DEVID), 0);
        }
    #endif /* WOLF_CRYPTO_CB */
    }
#endif /* WC_KDF_NIST_SP_800_56C && !NO_SHA256 */

    /* ---------------------------------------------------------------- */
    /* wc_KDA_KDF_PRF_cmac() / wc_KDA_KDF_twostep_cmac(): arg checks +   */
    /* the while(len_rem >= BLOCK)/tail-if loop decisions.               */
    /* ---------------------------------------------------------------- */
#if defined(HAVE_CMAC_KDF) && defined(WOLFSSL_AES_128)
    {
        byte kin[AES_128_KEY_SIZE] = {0};
        byte fixedInfo[8] = {0};
        byte kout[64] = {0};

        /* Kin == NULL. */
        ExpectIntEQ(wc_KDA_KDF_PRF_cmac(NULL, sizeof(kin), fixedInfo,
            sizeof(fixedInfo), kout, 16, WC_CMAC_AES, HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* Kout == NULL. */
        ExpectIntEQ(wc_KDA_KDF_PRF_cmac(kin, sizeof(kin), fixedInfo,
            sizeof(fixedInfo), NULL, 16, WC_CMAC_AES, HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* fixedInfoSz > 0 && fixedInfo == NULL. */
        ExpectIntEQ(wc_KDA_KDF_PRF_cmac(kin, sizeof(kin), NULL, 4, kout, 16,
            WC_CMAC_AES, HEAP_HINT, INVALID_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* KoutSz == 0. */
        ExpectIntEQ(wc_KDA_KDF_PRF_cmac(kin, sizeof(kin), fixedInfo,
            sizeof(fixedInfo), kout, 0, WC_CMAC_AES, HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* type != WC_CMAC_AES (only supported PRF type). */
        ExpectIntEQ(wc_KDA_KDF_PRF_cmac(kin, sizeof(kin), fixedInfo,
            sizeof(fixedInfo), kout, 16, (CmacType)0, HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* KoutSz < WC_AES_BLOCK_SIZE: main loop body never runs, tail
         * if(len_rem) true. */
        ExpectIntEQ(wc_KDA_KDF_PRF_cmac(kin, sizeof(kin), fixedInfo,
            sizeof(fixedInfo), kout, 8, WC_CMAC_AES, HEAP_HINT,
            INVALID_DEVID), 0);

        /* KoutSz not a multiple of WC_AES_BLOCK_SIZE: loop runs once, tail
         * if(len_rem) true. */
        ExpectIntEQ(wc_KDA_KDF_PRF_cmac(kin, sizeof(kin), fixedInfo,
            sizeof(fixedInfo), kout, 20, WC_CMAC_AES, HEAP_HINT,
            INVALID_DEVID), 0);

        /* KoutSz exact multiple: loop runs twice, tail if(len_rem) false. */
        ExpectIntEQ(wc_KDA_KDF_PRF_cmac(kin, sizeof(kin), fixedInfo,
            sizeof(fixedInfo), kout, 32, WC_CMAC_AES, HEAP_HINT,
            INVALID_DEVID), 0);

        /* Loop body's own "ret == 0 && fixedInfoSz > 0" guard: fixedInfoSz
         * operand false (fixedInfoSz == 0), ret == 0 held true, with a
         * KoutSz spanning one full block so the loop body actually runs. */
        ExpectIntEQ(wc_KDA_KDF_PRF_cmac(kin, sizeof(kin), NULL, 0, kout, 16,
            WC_CMAC_AES, HEAP_HINT, INVALID_DEVID), 0);

        /* Same guard's ret == 0 operand false: an invalid Kin length (not
         * 16/24/32) makes wc_InitCmac_ex() fail on the first loop
         * iteration, forcing ret != 0 by the time this guard is reached
         * (fixedInfoSz > 0 held true, as in the baseline calls above). */
        {
            byte kinBad[AES_128_KEY_SIZE + 4] = {0};
            ExpectIntEQ(wc_KDA_KDF_PRF_cmac(kinBad, sizeof(kinBad), fixedInfo,
                sizeof(fixedInfo), kout, 16, WC_CMAC_AES, HEAP_HINT,
                INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        }
    }

    {
        byte salt[AES_128_KEY_SIZE] = {0};
        byte z[16] = {0};
        byte fixedInfo[8] = {0};
        byte output[32] = {0};

        /* Bad salt_len: switch default arm. */
        ExpectIntEQ(wc_KDA_KDF_twostep_cmac(salt, 15, z, sizeof(z),
            fixedInfo, sizeof(fixedInfo), output, sizeof(output), HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* zSz == 0. */
        ExpectIntEQ(wc_KDA_KDF_twostep_cmac(salt, sizeof(salt), z, 0,
            fixedInfo, sizeof(fixedInfo), output, sizeof(output), HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* outputSz == 0. */
        ExpectIntEQ(wc_KDA_KDF_twostep_cmac(salt, sizeof(salt), z,
            sizeof(z), fixedInfo, sizeof(fixedInfo), output, 0, HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* fixedInfoSz > 0 && fixedInfo == NULL. */
        ExpectIntEQ(wc_KDA_KDF_twostep_cmac(salt, sizeof(salt), z,
            sizeof(z), NULL, 4, output, sizeof(output), HEAP_HINT,
            INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* salt == NULL. */
        ExpectIntEQ(wc_KDA_KDF_twostep_cmac(NULL, sizeof(salt), z,
            sizeof(z), fixedInfo, sizeof(fixedInfo), output, sizeof(output),
            HEAP_HINT, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* z == NULL. */
        ExpectIntEQ(wc_KDA_KDF_twostep_cmac(salt, sizeof(salt), NULL,
            sizeof(z), fixedInfo, sizeof(fixedInfo), output, sizeof(output),
            HEAP_HINT, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* output == NULL. */
        ExpectIntEQ(wc_KDA_KDF_twostep_cmac(salt, sizeof(salt), z,
            sizeof(z), fixedInfo, sizeof(fixedInfo), NULL, sizeof(output),
            HEAP_HINT, INVALID_DEVID), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

        /* Baseline: valid two-step derivation, dispatch not taken
         * (devId == INVALID_DEVID). */
        ExpectIntEQ(wc_KDA_KDF_twostep_cmac(salt, sizeof(salt), z,
            sizeof(z), fixedInfo, sizeof(fixedInfo), output, sizeof(output),
            HEAP_HINT, INVALID_DEVID), 0);

#if defined(WOLF_CRYPTO_CB) && defined(WOLFSSL_USER_SETTINGS)
        /* devId != INVALID_DEVID: dispatch taken. Independence pair for
         * the CRYPTOCB_UNAVAILABLE fall-through guard: succeeds, then fails
         * outright, both via the SAME registered devId. */
        ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_KDF_CRYPTOCB_DEVID,
            test_kdf_cryptocb, NULL), 0);

        test_kdf_cryptocb_force_fail = 0;
        ExpectIntEQ(wc_KDA_KDF_twostep_cmac(salt, sizeof(salt), z,
            sizeof(z), fixedInfo, sizeof(fixedInfo), output, sizeof(output),
            HEAP_HINT, TEST_KDF_CRYPTOCB_DEVID), 0);

        test_kdf_cryptocb_force_fail = 1;
        ExpectIntEQ(wc_KDA_KDF_twostep_cmac(salt, sizeof(salt), z,
            sizeof(z), fixedInfo, sizeof(fixedInfo), output, sizeof(output),
            HEAP_HINT, TEST_KDF_CRYPTOCB_DEVID),
            WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        test_kdf_cryptocb_force_fail = 0;

        wc_CryptoCb_UnRegisterDevice(TEST_KDF_CRYPTOCB_DEVID);
#endif /* WOLF_CRYPTO_CB && WOLFSSL_USER_SETTINGS */
    }
#endif /* HAVE_CMAC_KDF && WOLFSSL_AES_128 */

#endif /* !NO_KDF */
#endif /* !HAVE_FIPS && !HAVE_SELFTEST */
    return EXPECT_RESULT();
} /* END test_wc_KdfDecisionCoverage */

/*
 * MC/DC feature coverage: positive multi-hash / multi-chunk paths driving
 * true-side loop and switch-arm coverage for kdf.c's public API.
 */
int test_wc_KdfFeatureCoverage(void)
{
    EXPECT_DECLS;
    /* See test_wc_KdfDecisionCoverage: FIPS/selftest builds diverge on KDF
     * behavior (14-byte minimum HMAC key, MD5/TLS1.0 PRF disallowed, differing
     * argument checks), so skip this OPEN-build positive-path suite there;
     * kdf.c is measured only in non-FIPS variants. */
#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#ifndef NO_KDF

    /* wc_PRF() across every enabled hash arm, and both the
     * exact-multiple-of-digest-length and partial-last-block sides of
     * "(i != lastTime) || !lastLen". */
#if defined(WOLFSSL_HAVE_PRF) && !defined(NO_HMAC)
    {
        byte secret[32] = {0};
        byte seed[16] = {0};
        byte result[256] = {0};

#ifndef NO_MD5
        ExpectIntEQ(wc_PRF(result, WC_MD5_DIGEST_SIZE, secret,
            sizeof(secret), seed, sizeof(seed), md5_mac, HEAP_HINT,
            INVALID_DEVID), 0);
#endif
#ifndef NO_SHA
        ExpectIntEQ(wc_PRF(result, WC_SHA_DIGEST_SIZE - 4, secret,
            sizeof(secret), seed, sizeof(seed), sha_mac, HEAP_HINT,
            INVALID_DEVID), 0);
#endif
#ifndef NO_SHA256
        /* Exact multiple over two blocks: lastLen == 0 on the final
         * iteration. */
        ExpectIntEQ(wc_PRF(result, 2 * WC_SHA256_DIGEST_SIZE, secret,
            sizeof(secret), seed, sizeof(seed), sha256_mac, HEAP_HINT,
            INVALID_DEVID), 0);
        /* Multi-block with a partial tail: lastLen != 0 on the final
         * iteration. */
        ExpectIntEQ(wc_PRF(result, 2 * WC_SHA256_DIGEST_SIZE + 4, secret,
            sizeof(secret), seed, sizeof(seed), sha256_mac, HEAP_HINT,
            INVALID_DEVID), 0);
#endif
#ifdef WOLFSSL_SHA384
        ExpectIntEQ(wc_PRF(result, WC_SHA384_DIGEST_SIZE, secret,
            sizeof(secret), seed, sizeof(seed), sha384_mac, HEAP_HINT,
            INVALID_DEVID), 0);
#endif
#ifdef WOLFSSL_SHA512
        ExpectIntEQ(wc_PRF(result, WC_SHA512_DIGEST_SIZE, secret,
            sizeof(secret), seed, sizeof(seed), sha512_mac, HEAP_HINT,
            INVALID_DEVID), 0);
#endif
    }
#endif /* WOLFSSL_HAVE_PRF && !NO_HMAC */

    /* wc_PRF_TLS(): drive the hash_type override guard's 3 MC/DC leaves
     * (TF/FT/FF) plus both sides of useAtLeastSha256. */
#if defined(WOLFSSL_HAVE_PRF) && !defined(NO_HMAC) && !defined(NO_SHA256)
    {
        byte secret[16] = {0};
        byte label[8] = {0};
        byte seed[8] = {0};
        byte digest[64] = {0};

#ifndef NO_SHA
        /* c0 (hash_type < sha256_mac) true: forced up to sha256_mac. */
        ExpectIntEQ(wc_PRF_TLS(digest, WC_SHA256_DIGEST_SIZE, secret,
            sizeof(secret), label, sizeof(label), seed, sizeof(seed), 1,
            sha_mac, HEAP_HINT, INVALID_DEVID), 0);
#endif
        /* c0 false, c1 (hash_type == blake2b_mac) true: forced up. */
        ExpectIntEQ(wc_PRF_TLS(digest, WC_SHA256_DIGEST_SIZE, secret,
            sizeof(secret), label, sizeof(label), seed, sizeof(seed), 1,
            blake2b_mac, HEAP_HINT, INVALID_DEVID), 0);
        /* c0, c1 both false: hash_type left as-is (already sha256_mac). */
        ExpectIntEQ(wc_PRF_TLS(digest, WC_SHA256_DIGEST_SIZE, secret,
            sizeof(secret), label, sizeof(label), seed, sizeof(seed), 1,
            sha256_mac, HEAP_HINT, INVALID_DEVID), 0);
#ifdef WOLFSSL_SHA384
        /* c0, c1 both false with a hash_type genuinely above sha256_mac:
         * no override, sha384_mac used directly. */
        ExpectIntEQ(wc_PRF_TLS(digest, WC_SHA384_DIGEST_SIZE, secret,
            sizeof(secret), label, sizeof(label), seed, sizeof(seed), 1,
            sha384_mac, HEAP_HINT, INVALID_DEVID), 0);
#endif

#if !defined(NO_OLD_TLS) && !defined(NO_MD5) && !defined(NO_SHA)
        /* useAtLeastSha256 == 0: routed to wc_PRF_TLSv1(). */
        ExpectIntEQ(wc_PRF_TLS(digest, 16, secret, sizeof(secret), label,
            sizeof(label), seed, sizeof(seed), 0, sha_mac, HEAP_HINT,
            INVALID_DEVID), 0);
#endif
    }
#endif /* WOLFSSL_HAVE_PRF && !NO_HMAC && !NO_SHA256 */

    /* wc_Tls13_HKDF_Extract()/_ex(): ikmLen == 0 zero-fill branch vs a
     * caller-supplied IKM, across each supported digest, plus the thin
     * non-_ex wrapper. */
#if defined(HAVE_HKDF) && !defined(NO_HMAC)
    {
        byte prk[WC_MAX_DIGEST_SIZE] = {0};
        byte salt[8] = {0};
        byte ikm[WC_MAX_DIGEST_SIZE] = {0};

#ifndef NO_SHA256
        ikm[0] = 0x11;
#ifdef WOLFSSL_TEST_HKDF_EX
        /* ikmLen == 0: internal zero-fill branch (ikm ignored when len 0). */
        ExpectIntEQ(wc_Tls13_HKDF_Extract_ex(prk, salt, sizeof(salt), ikm, 0,
            WC_SHA256, HEAP_HINT, INVALID_DEVID), 0);
        /* ikmLen != 0: caller-supplied IKM used as-is. */
        ExpectIntEQ(wc_Tls13_HKDF_Extract_ex(prk, salt, sizeof(salt), ikm,
            WC_SHA256_DIGEST_SIZE, WC_SHA256, HEAP_HINT, INVALID_DEVID), 0);
#endif
        /* Thin (non-_ex) wrapper. */
        ExpectIntEQ(wc_Tls13_HKDF_Extract(prk, salt, sizeof(salt), ikm,
            WC_SHA256_DIGEST_SIZE, WC_SHA256), 0);
#endif
#if defined(WOLFSSL_SHA384) && defined(WOLFSSL_TEST_HKDF_EX)
        ExpectIntEQ(wc_Tls13_HKDF_Extract_ex(prk, salt, sizeof(salt), ikm, 0,
            WC_SHA384, HEAP_HINT, INVALID_DEVID), 0);
#endif
#if defined(WOLFSSL_TLS13_SHA512) && defined(WOLFSSL_SHA512) && \
    defined(WOLFSSL_TEST_HKDF_EX)
        ExpectIntEQ(wc_Tls13_HKDF_Extract_ex(prk, salt, sizeof(salt), ikm, 0,
            WC_SHA512, HEAP_HINT, INVALID_DEVID), 0);
#endif
    }
#endif /* HAVE_HKDF && !NO_HMAC */

    /* wc_Tls13_HKDF_Expand_Label()/_ex(): protocolLen/labelLen/infoLen
     * each independently zero vs non-zero, across each supported digest,
     * plus the thin non-_ex wrapper. */
#if defined(HAVE_HKDF) && !defined(NO_HMAC) && !defined(NO_SHA256)
    {
        byte okm[32] = {0};
        byte prk[WC_SHA256_DIGEST_SIZE] = {0};
        byte protocol[8] = { 't','l','s','1','3',' ',0,0 };
        byte label[8] = { 'l','a','b','e','l',0,0,0 };
        byte info[8] = {0};

#ifdef WOLFSSL_TEST_HKDF_EX
        /* All three zero. */
        ExpectIntEQ(wc_Tls13_HKDF_Expand_Label_ex(okm, sizeof(okm), prk,
            sizeof(prk), protocol, 0, label, 0, info, 0, WC_SHA256,
            HEAP_HINT, INVALID_DEVID), 0);
        /* All three non-zero. */
        ExpectIntEQ(wc_Tls13_HKDF_Expand_Label_ex(okm, sizeof(okm), prk,
            sizeof(prk), protocol, 6, label, 5, info, 4, WC_SHA256,
            HEAP_HINT, INVALID_DEVID), 0);
#endif
        /* Thin (non-_ex) wrapper. */
        ExpectIntEQ(wc_Tls13_HKDF_Expand_Label(okm, sizeof(okm), prk,
            sizeof(prk), protocol, 6, label, 5, info, 4, WC_SHA256), 0);

#if defined(WOLFSSL_SHA384) && defined(WOLFSSL_TEST_HKDF_EX)
        ExpectIntEQ(wc_Tls13_HKDF_Expand_Label_ex(okm, sizeof(okm), prk,
            sizeof(prk), protocol, 6, label, 5, info, 4, WC_SHA384,
            HEAP_HINT, INVALID_DEVID), 0);
#endif
    }
#endif /* HAVE_HKDF && !NO_HMAC && !NO_SHA256 */

    /* wc_Tls13_HKDF_Expand_Label_Alloc(): only compiled with
     * WOLFSSL_TICKET_NONCE_MALLOC (its own dedicated variant). */
#if defined(HAVE_HKDF) && !defined(NO_HMAC) && !defined(NO_SHA256) && \
    defined(WOLFSSL_TICKET_NONCE_MALLOC) && \
    (!defined(HAVE_FIPS) || (defined(FIPS_VERSION_GE) && \
     FIPS_VERSION_GE(5,3)))
    {
        byte okm[32] = {0};
        byte prk[WC_SHA256_DIGEST_SIZE] = {0};
        byte protocol[6] = { 't','l','s','1','3',' ' };
        byte label[5] = { 'l','a','b','e','l' };
        byte info[4] = {0};

        ExpectIntEQ(wc_Tls13_HKDF_Expand_Label_Alloc(okm, sizeof(okm), prk,
            sizeof(prk), protocol, sizeof(protocol), label, sizeof(label),
            info, sizeof(info), WC_SHA256, HEAP_HINT), 0);
    }
#endif

    /* wc_SSH_KDF() across each supported hashId and several keyIds,
     * driving blocks==0 vs blocks>0, the tail remainder branch, and the
     * kPad (top-bit-of-k[0]) branch. */
#ifdef WOLFSSL_WOLFSSH
    {
        byte k[8] = {0x01};
#ifndef NO_SHA
        byte kPadded[8] = {0}; /* top bit set: exercises kPad path */
#endif
        byte h[8] = {0x02};
        byte sessionId[8] = {0x03};
        byte key[160] = {0};

#ifndef NO_SHA
        kPadded[0] = 0x80;

        /* digestSz(SHA1)=20: keySz=10 -> blocks==0, remainder>0. */
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'A', key, 10, k, sizeof(k), h,
            sizeof(h), sessionId, sizeof(sessionId)), 0);
        /* keySz==20 -> blocks==1 (loop body skipped), remainder==0. */
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'B', key, 20, k, sizeof(k), h,
            sizeof(h), sessionId, sizeof(sessionId)), 0);
        /* keySz==43 -> blocks==2 (loop runs once), remainder>0, with kPad
         * (k[0] top bit set) true. */
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'C', key, 43, kPadded, sizeof(kPadded),
            h, sizeof(h), sessionId, sizeof(sessionId)), 0);
        /* keySz==40 -> blocks==2, remainder==0. */
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'D', key, 40, k, sizeof(k), h,
            sizeof(h), sessionId, sizeof(sessionId)), 0);
        /* keySz==43 -> blocks==2 (loop runs once), remainder>0, with kPad
         * (k[0] top bit clear) false: independence pair for the
         * remainder-tail's "ret == 0 && kPad" guard's kPad operand,
         * against the 'C' case above (same ret == 0, kPad true). */
        ExpectIntEQ(wc_SSH_KDF(WC_SHA, 'E', key, 43, k, sizeof(k), h,
            sizeof(h), sessionId, sizeof(sessionId)), 0);
#endif
#ifndef NO_SHA256
        ExpectIntEQ(wc_SSH_KDF(WC_SHA256, 'A', key, 16, k, sizeof(k), h,
            sizeof(h), sessionId, sizeof(sessionId)), 0);
#endif
#ifdef WOLFSSL_SHA384
        ExpectIntEQ(wc_SSH_KDF(WC_SHA384, 'A', key, 16, k, sizeof(k), h,
            sizeof(h), sessionId, sizeof(sessionId)), 0);
#endif
#ifdef WOLFSSL_SHA512
        ExpectIntEQ(wc_SSH_KDF(WC_SHA512, 'A', key, 16, k, sizeof(k), h,
            sizeof(h), sessionId, sizeof(sessionId)), 0);
#endif
    }
#endif /* WOLFSSL_WOLFSSH */

    /* wc_SRTP_KDF()/wc_SRTCP_KDF() happy paths, including kdrIdx >= 0 with
     * a real index (bit-shift XOR branch) and kdrIdx == -1 (no XOR). */
#ifdef WC_SRTP_KDF
    {
        byte key[AES_128_KEY_SIZE] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
            0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10 };
        byte salt[WC_SRTP_MAX_SALT] = {0};
        byte idx[WC_SRTP_INDEX_LEN] = { 0, 0, 0, 0, 0, 1 };
        byte key1[16] = {0};
        byte key2[20] = {0};
        byte key3[14] = {0};

        /* kdrIdx == -1: no XOR of idx (idx may be NULL). */
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), -1,
            NULL, key1, sizeof(key1), key2, sizeof(key2), key3,
            sizeof(key3)), 0);
        /* kdrIdx a multiple of 8 (bits == 0): plain byte-aligned XOR. */
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), 8, idx,
            key1, sizeof(key1), key2, sizeof(key2), key3, sizeof(key3)), 0);
        /* kdrIdx not a multiple of 8: bit-shifted XOR path. */
        ExpectIntEQ(wc_SRTP_KDF(key, sizeof(key), salt, sizeof(salt), 3, idx,
            key1, sizeof(key1), key2, sizeof(key2), key3, sizeof(key3)), 0);

        ExpectIntEQ(wc_SRTCP_KDF(key, sizeof(key), salt, sizeof(salt), -1,
            NULL, key1, sizeof(key1), key2, sizeof(key2), key3,
            sizeof(key3)), 0);
    }
#endif /* WC_SRTP_KDF */

#endif /* !NO_KDF */
#endif /* !HAVE_FIPS && !HAVE_SELFTEST */
    return EXPECT_RESULT();
} /* END test_wc_KdfFeatureCoverage */

/* RFC 4253 section 7.2 fixtures computed independently with Python hashlib:
 * K = a5 * 32 (positive mpint with a leading zero), H = 39 * 32,
 * session_id = 17 * 32, key ID = A. K1 = HASH(mpint(K)||H||A||session_id),
 * Kn = HASH(mpint(K)||H||K1||...||K(n-1)). The 133-byte output exercises
 * repeated Final/reuse and the partial last block for every supported hash.
 */
int test_wc_SshKdfReuse(void)
{
    EXPECT_DECLS;
    /* Note, must skip on old FIPS with _SMALL_STACK_CACHE, due to leak in
     * wc_SSH_KDF() via _HashInit() over already-initialized hash, fixed by
     * 827807d2efd. */
#if defined(WOLFSSL_WOLFSSH) && !defined(NO_HMAC) && \
    (!defined(HAVE_FIPS) || \
     FIPS_VERSION3_GE(7,0,0) || \
     !defined(WOLFSSL_SMALL_STACK_CACHE))
    static const struct {
        byte hashId;
        const char* expected;
    } vectors[] = {
#if !defined(NO_SHA)
        { WC_SHA,
            "\x1c\x9f\x61\x4a\x3b\xa5\x27\x49\x39\xc0\x53\x1d\x22\xe5\xf3\xa2"
            "\xe4\x07\xd3\x28\x19\xe0\xc7\xa4\x82\x83\x16\x15\x5c\x0c\x31\xe5"
            "\x78\xe4\xe8\x24\x70\x0e\xf8\x66\xe2\x66\x9b\x3a\xac\x26\xa1\x2c"
            "\xd4\x5e\xb7\x58\xeb\xbf\xaf\x6f\xb9\x09\xa2\x25\xe8\xf9\x3c\x1f"
            "\x23\x3c\x08\xfc\x4e\x78\x5c\x35\x10\x51\x4c\x0a\x6e\x85\xf5\x94"
            "\xcc\xaf\x3d\xf8\xb5\x61\x79\xd4\x3c\x9e\x3c\x18\xa0\x19\x55\x54"
            "\xce\x85\x86\xbc\x6e\x74\x30\x4a\xf6\x00\x5a\x08\x15\x70\xeb\x35"
            "\xb1\x20\xc4\xca\xd7\xc3\x66\xe9\xe0\x83\x38\x61\x34\x39\x36\x2a"
            "\xda\xaa\x28\xbb\x22"
        },
#endif
#if !defined(NO_SHA256)
        { WC_SHA256,
            "\x34\xb2\x16\x40\xeb\x59\x97\x50\x70\x19\x97\x5c\x8c\xc0\x0c\xfb"
            "\x1a\xef\x39\xcc\x7a\x25\x8a\x6c\x33\xb0\x7b\xe4\xe9\x0f\x81\xfa"
            "\x20\xed\x94\xb1\xe1\x26\x97\x58\x1d\xe8\x94\x04\xb9\x7e\x52\x03"
            "\x79\x8a\xf1\x91\x38\x62\x15\x65\xd2\x5e\x9e\xa7\x96\x70\x51\x75"
            "\x3d\x8a\x11\x41\x77\xdd\x7a\x33\x32\x12\x78\x69\xcd\xfc\x69\x55"
            "\xed\xa9\xdd\x87\xea\xef\xe1\x0b\x28\xb6\x71\x72\xdb\xc8\x9d\x08"
            "\x45\xbc\x2d\x85\x9c\x4c\xa0\x33\x80\x99\xcc\x1f\x9f\x23\x82\x68"
            "\x32\xbf\xad\x27\x1d\x0c\xfe\x43\xa4\xf9\xbc\xb6\xd6\xee\x6a\x70"
            "\xf9\xdf\x8f\xa1\xe3"
        },
#endif
#if defined(WOLFSSL_SHA384)
        { WC_SHA384,
            "\x82\x6a\xb6\x8b\x6d\x81\x42\xa2\x85\x12\x32\x61\x8c\xaf\xf4\x3b"
            "\xad\xad\x88\x2d\x7f\x9d\xea\x63\x75\x40\x66\xe9\x9f\xb3\x42\x1e"
            "\x26\x30\x4e\xb2\x99\xda\xe3\x56\x2e\x5a\xde\x44\xc7\x8d\x3d\x59"
            "\x45\xf9\xe1\x5c\xe8\x8b\x01\x55\xc9\x87\xb7\x95\x74\x32\x9b\xe8"
            "\xcc\x12\x69\x25\xba\x88\x43\x5f\x27\x78\xc3\x35\x18\x6e\x3d\x32"
            "\x36\x74\xa0\x44\xd8\x84\xb6\x2a\x1b\xdf\x01\x23\x7f\x62\x38\xb8"
            "\xca\x9e\x55\x08\xf6\x3b\x60\xce\x1b\x2b\xe1\x0c\xdb\x15\x90\x54"
            "\x16\x3b\x04\xbb\x71\x98\x6d\x20\xc9\x9e\xd6\x3b\xf2\xd1\x8f\xf4"
            "\xbb\x0d\xaf\x6a\xf1"
        },
#endif
#if defined(WOLFSSL_SHA512)
        { WC_SHA512,
            "\xb9\xcb\x49\xf0\x5f\xac\x25\xca\x6d\x9a\xfa\x68\x87\x57\xa2\x17"
            "\x2a\x61\xcc\x56\xea\x71\x0f\xef\x07\xac\xb1\x7e\x7e\xaf\x54\x8f"
            "\x15\x3b\x12\x9f\xbd\x6f\x79\xc9\x89\x14\xe6\x40\x43\x07\x27\x01"
            "\x93\x1d\xda\xc8\x4b\x8b\xeb\xdf\x6a\xa3\xf8\xed\x8a\x8d\x9d\x49"
            "\xc4\x5d\x90\xdd\x56\xd3\x64\x83\x5a\x63\x47\x3a\x69\xf9\x11\xaf"
            "\x50\x7f\x3b\x18\xbc\x37\xec\xf9\xdd\xad\x98\x80\xab\x58\xb5\xd3"
            "\x72\x6e\x2c\xce\xae\x7f\xde\x5e\x4f\xb9\xf5\x57\x5a\x65\x2d\x88"
            "\xb0\xc8\xc9\x74\x9e\x75\xec\x51\xb9\x23\x64\x26\xb8\x7c\x05\x74"
            "\xa2\xe7\x3d\x30\xf8"
        },
#endif
        { 0, NULL }
    };
    static const word32 lengths[] = { 1, 32, 64, 96, 128, 133 };
    byte k[32], h[32], sessionId[32], key[133];
    word32 i, j;

    XMEMSET(k, 0xa5, sizeof(k));
    XMEMSET(h, 0x39, sizeof(h));
    XMEMSET(sessionId, 0x17, sizeof(sessionId));
    for (i = 0; vectors[i].expected != NULL; i++) {
        for (j = 0; j < sizeof(lengths) / sizeof(lengths[0]); j++) {
            ExpectIntEQ(wc_SSH_KDF(vectors[i].hashId, 'A', key, lengths[j],
                k, sizeof(k), h, sizeof(h), sessionId, sizeof(sessionId)), 0);
            ExpectBufEQ(key, vectors[i].expected, lengths[j]);
        }
    }
#endif
    return EXPECT_RESULT();
}

/* Same fixtures with K as an RFC 4251 sec 5 string (uint32 length || K, no
 * sign pad), as RFC 10042 sec 2.5 requires. */
int test_wc_SshKdfStringK(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_WOLFSSH) && !defined(NO_HMAC) && \
    (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0))
    static const struct {
        byte hashId;
        const char* expected;
    } vectors[] = {
#if !defined(NO_SHA)
        { WC_SHA,
            "\x44\x5e\xcb\x8a\xfb\x09\x8a\xb1\x84\xe8\x39\xe7\x04\xa2\xe9\xaa"
            "\x6d\x70\xab\x80\x9f\x8e\x33\x71\x0b\x66\xfb\xed\xc4\x83\x89\x55"
            "\xf5\x79\xe7\x6c\xc2\x77\x37\x0f\x8d\xff\xab\x69\xfb\xa6\x0c\x39"
            "\x01\x47\x04\x40\xac\x38\x18\x81\xb3\xd9\x40\x36\x83\xac\x4f\x68"
            "\x4b\x73\x55\xb2\x5c\x6d\x42\xaa\xbd\x54\x4e\x03\x43\xea\x9a\x97"
            "\x41\xbc\xea\xb1\x59\x3a\x43\x89\x85\xd8\x99\x8d\xb4\x68\x7b\xa9"
            "\xc8\x74\x8a\x6f\xee\xe8\x00\x71\xaf\xf7\xe8\x73\xb4\x92\xc8\xb9"
            "\x66\x8e\x2d\x43\x3d\x94\x15\x7b\x9c\xec\x55\x17\x57\x8b\x49\x1a"
            "\x6b\xb9\x1a\xaa\xf7"
        },
#endif
#if !defined(NO_SHA256)
        { WC_SHA256,
            "\xdb\xe0\x95\x46\x84\xdb\x4a\x75\xe9\xb0\x4a\x06\x7a\x27\xcf\x4a"
            "\x28\x51\x69\xb7\xd2\x74\x6c\x08\x4b\x9c\xc2\x47\xab\x6a\x27\x0e"
            "\xe7\x9c\xd1\x6a\x37\x0d\x81\x76\x7e\xcc\xe9\x5c\xb7\xa5\x05\x8c"
            "\xe2\x91\x17\x6b\x1d\x7d\x2c\x58\x3d\xe8\x48\x2c\x4c\xd9\x87\xf9"
            "\xce\x36\x25\xb8\x2f\xe8\x69\x2a\xd8\x68\xba\x04\x41\x9f\x4f\x7c"
            "\xf8\xa8\x36\x69\xec\x2e\xf3\x56\xfc\xe5\xa9\x22\x1e\x4f\x04\x54"
            "\xa8\xdb\x01\xb5\x29\x0d\x1f\x56\xfc\x47\xb5\xe8\x3e\xd0\xcd\x7b"
            "\xfb\xda\x53\xeb\x3d\xb3\x03\xd6\x14\xdc\xde\xaa\xba\x30\x44\x77"
            "\xbf\x95\x76\x19\x1f"
        },
#endif
#if defined(WOLFSSL_SHA384)
        { WC_SHA384,
            "\xc1\xbb\xbd\xfa\x7d\x44\xc2\x4a\xd9\xfe\xca\x20\xc7\x51\xaa\x71"
            "\x47\xd3\xf6\xa9\xf5\xd0\x21\xbc\x4b\x4f\x71\xeb\xf2\x29\xce\x86"
            "\x3b\xf8\xf2\x20\x79\x3f\x5c\x31\x1b\x76\xd4\x86\x1f\x1f\xb1\x0d"
            "\x2f\x27\x48\xfd\x61\xc2\xf6\xa6\xce\x1c\x04\x6e\xfb\x4f\xab\xf4"
            "\x20\xc6\xe4\xb7\x2a\xd5\x04\xba\xb0\x23\x49\xd9\x3c\x7b\xf0\x2e"
            "\x97\x16\x3f\xc7\xe7\x59\xb6\x0d\xc6\xfb\x91\x5c\xc4\xeb\x22\x5a"
            "\xbe\xc6\x43\x71\x3d\x89\x62\x0d\xa8\x27\xbe\x27\x69\xf3\x81\xf2"
            "\x3a\xf9\xd0\x30\x27\x76\x9e\x6e\x95\xa7\x70\x63\xe3\x84\x2c\x8d"
            "\xd8\x79\x55\x99\xd4"
        },
#endif
#if defined(WOLFSSL_SHA512)
        { WC_SHA512,
            "\x67\xcd\xb7\x8e\xfb\x27\xd2\xa0\x35\x60\x07\x81\xb7\x01\x4f\xbb"
            "\xa8\x37\x49\xbb\x94\x16\xdd\x29\x2f\xd0\x14\x3a\x99\x74\xaf\x58"
            "\x7c\xa1\x34\xeb\x86\x34\x87\xb7\x8c\x50\x59\x77\xc4\x76\x4e\x51"
            "\x55\xb0\xd2\xa4\x61\x00\x08\x2b\xca\xd2\xe4\x0a\x0e\xab\x2e\x98"
            "\x50\x12\x54\x64\x39\x53\xa8\x78\x8c\xc8\xf8\x77\x6a\xc0\x6c\xe5"
            "\x9c\xfd\x27\x1b\x48\xb1\x2b\x48\x6f\x9d\x05\x4f\x55\x73\x9e\xb7"
            "\x31\xae\x1c\x4a\x8c\x75\xfa\x07\x83\x1b\x4d\x2e\x08\x39\x2b\xe3"
            "\xf3\x3f\x2e\xa7\xeb\x17\x52\xdc\x06\x1f\x6d\x74\x5b\x85\x5b\x73"
            "\xe7\xa3\xd8\xe0\x72"
        },
#endif
        { 0, NULL }
    };
    static const word32 lengths[] = { 1, 32, 64, 133 };
    byte k[32], h[32], sessionId[32], key[133], keyM[133];
    word32 i, j;
#if FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
    !defined(FIPS_NO_WRAPPERS)
    /* The hybrid KEX's K = HASH(K_PQ || K_CL) is not an approved combiner. */
    const int stringRet = WC_FIPS_NOT_APPROVED;
#else
    const int stringRet = 0;
#endif

    XMEMSET(k, 0xa5, sizeof(k));
    XMEMSET(h, 0x39, sizeof(h));
    XMEMSET(sessionId, 0x17, sizeof(sessionId));
    for (i = 0; vectors[i].expected != NULL; i++) {
        for (j = 0; j < sizeof(lengths) / sizeof(lengths[0]); j++) {
            ExpectIntEQ(wc_SSH_KDF_ex(vectors[i].hashId, 'A', key, lengths[j],
                k, sizeof(k), WC_SSH_KDF_K_STRING, h, sizeof(h), sessionId,
                sizeof(sessionId)), stringRet);
            ExpectBufEQ(key, vectors[i].expected, lengths[j]);
        }
        /* The mpint form is exactly wc_SSH_KDF(). */
        ExpectIntEQ(wc_SSH_KDF_ex(vectors[i].hashId, 'A', key, sizeof(key),
            k, sizeof(k), WC_SSH_KDF_K_MPINT, h, sizeof(h), sessionId,
            sizeof(sessionId)), 0);
        ExpectIntEQ(wc_SSH_KDF(vectors[i].hashId, 'A', keyM, sizeof(keyM),
            k, sizeof(k), h, sizeof(h), sessionId, sizeof(sessionId)), 0);
        ExpectBufEQ(key, keyM, sizeof(key));
    }
    ExpectIntEQ(wc_SSH_KDF_ex(vectors[0].hashId, 'A', key, sizeof(key), k,
        sizeof(k), 2, h, sizeof(h), sessionId, sizeof(sessionId)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    return EXPECT_RESULT();
}

/* RFC 4251 sec 5: K is hashed as an mpint, so the leading zero bytes of a
 * fixed-width shared secret are dropped and one zero byte is put back only
 * when the top bit of the first remaining byte is set. The expected key is
 * HASH(mpint(K) || H || 'A' || session_id), built here by hand. */
int test_wc_SshKdfMpintK(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_WOLFSSH) && !defined(NO_HMAC) && !defined(NO_SHA256) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    static const byte zero = 0;
    const byte keyId = 'A';
    byte k[32], h[32], sessionId[32];
    byte key[WC_SHA256_DIGEST_SIZE], expected[WC_SHA256_DIGEST_SIZE];
    byte lenFlat[4];
    wc_Sha256 sha;
    int pad;

    XMEMSET(h, 0x39, sizeof(h));
    XMEMSET(sessionId, 0x17, sizeof(sessionId));
    for (pad = 0; pad <= 1; pad++) {
        /* Three leading zero bytes, then a byte with the top bit clear or
         * set. */
        XMEMSET(k, 0xa5, sizeof(k));
        XMEMSET(k, 0, 3);
        k[3] = (pad == 0) ? 0x12 : 0x92;

        c32toa((word32)(sizeof(k) - 3 + (word32)pad), lenFlat);
        XMEMSET(&sha, 0, sizeof(sha));
        ExpectIntEQ(wc_InitSha256(&sha), 0);
        ExpectIntEQ(wc_Sha256Update(&sha, lenFlat, sizeof(lenFlat)), 0);
        if (pad == 1) {
            ExpectIntEQ(wc_Sha256Update(&sha, &zero, 1), 0);
        }
        ExpectIntEQ(wc_Sha256Update(&sha, k + 3, sizeof(k) - 3), 0);
        ExpectIntEQ(wc_Sha256Update(&sha, h, sizeof(h)), 0);
        ExpectIntEQ(wc_Sha256Update(&sha, &keyId, 1), 0);
        ExpectIntEQ(wc_Sha256Update(&sha, sessionId, sizeof(sessionId)), 0);
        ExpectIntEQ(wc_Sha256Final(&sha, expected), 0);
        wc_Sha256Free(&sha);

        /* Fixed-width K with leading zeros. */
        XMEMSET(key, 0, sizeof(key));
        ExpectIntEQ(wc_SSH_KDF(WC_SHA256, keyId, key, sizeof(key), k,
            sizeof(k), h, sizeof(h), sessionId, sizeof(sessionId)), 0);
        ExpectBufEQ(key, expected, sizeof(key));

        /* Already-shortest K: no zeros, or the one pad byte. */
        XMEMSET(key, 0, sizeof(key));
        ExpectIntEQ(wc_SSH_KDF(WC_SHA256, keyId, key, sizeof(key),
            k + 3 - pad, (word32)(sizeof(k) - 3 + (word32)pad), h, sizeof(h),
            sessionId, sizeof(sessionId)), 0);
        ExpectBufEQ(key, expected, sizeof(key));
    }

    /* K == 0 has no mpint bytes left to hash. */
    XMEMSET(k, 0, sizeof(k));
    ExpectIntEQ(wc_SSH_KDF(WC_SHA256, keyId, key, sizeof(key), k, sizeof(k),
        h, sizeof(h), sessionId, sizeof(sessionId)),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
    return EXPECT_RESULT();
}

/* draft-ietf-tls-ecdhe-mlkem-03 sec 4.3: X25519MLKEM768 puts the ML-KEM secret
 * first, SecP256r1MLKEM768 and SecP384r1MLKEM1024 put the ECDH secret first. */
int test_wc_Tls13_HybridSharedSecret(void)
{
    EXPECT_DECLS;
#ifdef WOLFSSL_HAVE_TLS13_HYBRID_SECRET
    byte ec[48], kem[32], ss[96], want[96];
    word32 ssSz;
    word32 i;

    /* Distinct bytes, so a wrong offset or length inside a part shows. */
    for (i = 0; i < sizeof(ec); i++)
        ec[i] = (byte)i;
    for (i = 0; i < sizeof(kem); i++)
        kem[i] = (byte)(0x80 | i);

    /* SecP256r1MLKEM768: ECDH (32) then ML-KEM (32), exact fit */
    XMEMCPY(ss, ec, 32);
    ssSz = 32;
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP256R1MLKEM768, 0, ss,
        64, &ssSz, kem, sizeof(kem)), 0);
    ExpectIntEQ(ssSz, 64);
    XMEMCPY(want, ec, 32);
    XMEMCPY(want + 32, kem, sizeof(kem));
    ExpectBufEQ(ss, want, 64);

    /* SecP384r1MLKEM1024: ECDH (48) then ML-KEM (32) */
    XMEMCPY(ss, ec, 48);
    ssSz = 48;
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP384R1MLKEM1024, 0, ss,
        sizeof(ss), &ssSz, kem, sizeof(kem)), 0);
    ExpectIntEQ(ssSz, 80);
    XMEMCPY(want, ec, 48);
    XMEMCPY(want + 48, kem, sizeof(kem));
    ExpectBufEQ(ss, want, 80);

    /* X25519MLKEM768: ML-KEM (32) then X25519 (32), exact fit */
    XMEMCPY(ss, ec, 32);
    ssSz = 32;
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_X25519MLKEM768, 1, ss,
        64, &ssSz, kem, sizeof(kem)), 0);
    ExpectIntEQ(ssSz, 64);
    XMEMCPY(want, kem, sizeof(kem));
    XMEMCPY(want + 32, ec, 32);
    ExpectBufEQ(ss, want, 64);

    /* Bad arguments and a result that does not fit. */
    ssSz = 32;
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP256R1MLKEM768, 0, NULL,
        sizeof(ss), &ssSz, kem, sizeof(kem)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP256R1MLKEM768, 0, ss,
        sizeof(ss), NULL, kem, sizeof(kem)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP256R1MLKEM768, 0, ss,
        sizeof(ss), &ssSz, NULL, sizeof(kem)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP256R1MLKEM768, 0, ss,
        sizeof(ss), &ssSz, kem, 0), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP256R1MLKEM768, 0, ss,
        63, &ssSz, kem, sizeof(kem)), WC_NO_ERR_TRACE(BUFFER_E));
    ssSz = 0;
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP256R1MLKEM768, 0, ss,
        sizeof(ss), &ssSz, kem, sizeof(kem)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#ifndef HAVE_FIPS
    ssSz = 97;
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP256R1MLKEM768, 0, ss,
        sizeof(ss), &ssSz, kem, sizeof(kem)), WC_NO_ERR_TRACE(BUFFER_E));
#else
    /* FIPS: only the module's groups, each in its own order and sizes. */
    ssSz = 32;
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP256R1MLKEM768, 1, ss,
        sizeof(ss), &ssSz, kem, sizeof(kem)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_X25519MLKEM768, 0, ss,
        sizeof(ss), &ssSz, kem, sizeof(kem)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP256R1MLKEM512, 0, ss,
        sizeof(ss), &ssSz, kem, sizeof(kem)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP384R1MLKEM1024, 0, ss,
        sizeof(ss), &ssSz, kem, sizeof(kem)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wc_Tls13_HybridSharedSecret(WOLFSSL_SECP256R1MLKEM768, 0, ss,
        sizeof(ss), &ssSz, kem, 16), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
#endif
#endif
    return EXPECT_RESULT();
}
/*
 * MC/DC decision coverage for the wolfcrypt/src/cryptocb.c dispatch guards:
 * each wc_CryptoCb_* operation starts with
 *     dev = wc_CryptoCb_FindDevice(devId, algoType);
 *     if (dev && dev->cb) { ... }
 * The four decisions below had never seen a registered device, so both
 * operands were uncovered. Three calls per site:
 *   - an unregistered devId: dev == NULL (operand 0 false)
 *   - a registered device with a real, declining callback: both operands
 *     true, the body runs and the callback declines
 *   - a registered device with a NULL callback: operand 1 false
 * Every call returns CRYPTOCB_UNAVAILABLE in all three rows.
 */
#if defined(WOLF_CRYPTO_CB) && defined(WOLFSSL_USER_SETTINGS) && \
    defined(WOLFSSL_TEST_STATIC_BUILD)
#define TEST_CRYPTOCB_DISPATCH_DEVID 0x44495350 /* "DISP" */

static int test_cryptocb_dispatch_decline_cb(int cbDevId, wc_CryptoInfo* info,
    void* ctx)
{
    (void)cbDevId;
    (void)info;
    (void)ctx;
    return WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE);
}
#endif /* WOLF_CRYPTO_CB && WOLFSSL_USER_SETTINGS */

int test_wc_CryptoCbDispatchDecisionCoverage(void)
{
    EXPECT_DECLS;
#if defined(WOLF_CRYPTO_CB) && defined(WOLFSSL_USER_SETTINGS) && \
    defined(WOLFSSL_TEST_STATIC_BUILD)
    byte   in[8] = {0};
    byte   out[16] = {0};
    byte   tag[16] = {0};
    byte   passwd[8] = {0};
    byte   salt[8] = {0};
    word32 agreeSz = 0;

#ifndef NO_DH
    DhKey dh;
    XMEMSET(&dh, 0, sizeof(dh));

    /* --- wc_CryptoCb_Dh: (dev) && (dev->cb). --- */
    dh.devId = TEST_CRYPTOCB_DISPATCH_DEVID + 1; /* unregistered slot */
    agreeSz = sizeof(out);
    ExpectIntEQ(wc_CryptoCb_Dh(&dh, in, 1, in, 1, out, &agreeSz),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    dh.devId = TEST_CRYPTOCB_DISPATCH_DEVID;
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID,
        test_cryptocb_dispatch_decline_cb, NULL), 0);
    agreeSz = sizeof(out);
    ExpectIntEQ(wc_CryptoCb_Dh(&dh, in, 1, in, 1, out, &agreeSz),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID,
        NULL, NULL), 0);
    agreeSz = sizeof(out);
    ExpectIntEQ(wc_CryptoCb_Dh(&dh, in, 1, in, 1, out, &agreeSz),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID);
#endif /* !NO_DH */

#if defined(HAVE_CHACHA) && defined(HAVE_POLY1305)
    /* --- wc_CryptoCb_Chacha20Poly1305Encrypt / Decrypt: (dev) && (dev->cb).
     *     The buffers are never dereferenced: the declining callback and the
     *     skipped body both leave them untouched. --- */
    ExpectIntEQ(wc_CryptoCb_Chacha20Poly1305Encrypt(
        TEST_CRYPTOCB_DISPATCH_DEVID + 1, in, in, NULL, 0, in, sizeof(in),
        out, tag), WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID,
        test_cryptocb_dispatch_decline_cb, NULL), 0);
    ExpectIntEQ(wc_CryptoCb_Chacha20Poly1305Encrypt(
        TEST_CRYPTOCB_DISPATCH_DEVID, in, in, NULL, 0, in, sizeof(in),
        out, tag), WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectIntEQ(wc_CryptoCb_Chacha20Poly1305Decrypt(
        TEST_CRYPTOCB_DISPATCH_DEVID, in, in, NULL, 0, in, sizeof(in),
        tag, out), WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID,
        NULL, NULL), 0);
    ExpectIntEQ(wc_CryptoCb_Chacha20Poly1305Encrypt(
        TEST_CRYPTOCB_DISPATCH_DEVID, in, in, NULL, 0, in, sizeof(in),
        out, tag), WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectIntEQ(wc_CryptoCb_Chacha20Poly1305Decrypt(
        TEST_CRYPTOCB_DISPATCH_DEVID, in, in, NULL, 0, in, sizeof(in),
        tag, out), WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID);
#endif /* HAVE_CHACHA && HAVE_POLY1305 */

#if defined(HAVE_PBKDF2) && !defined(NO_HMAC) && !defined(NO_PWDBASED)
    /* --- wc_CryptoCb_Pbkdf2: (dev) && (dev->cb). --- */
    ExpectIntEQ(wc_CryptoCb_Pbkdf2(out, passwd, (int)sizeof(passwd), salt,
        (int)sizeof(salt), 1000, 32, WC_HASH_TYPE_SHA256,
        TEST_CRYPTOCB_DISPATCH_DEVID + 1),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID,
        test_cryptocb_dispatch_decline_cb, NULL), 0);
    ExpectIntEQ(wc_CryptoCb_Pbkdf2(out, passwd, (int)sizeof(passwd), salt,
        (int)sizeof(salt), 1000, 32, WC_HASH_TYPE_SHA256,
        TEST_CRYPTOCB_DISPATCH_DEVID),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID);
    ExpectIntEQ(wc_CryptoCb_RegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID,
        NULL, NULL), 0);
    ExpectIntEQ(wc_CryptoCb_Pbkdf2(out, passwd, (int)sizeof(passwd), salt,
        (int)sizeof(salt), 1000, 32, WC_HASH_TYPE_SHA256,
        TEST_CRYPTOCB_DISPATCH_DEVID),
        WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE));
    wc_CryptoCb_UnRegisterDevice(TEST_CRYPTOCB_DISPATCH_DEVID);
#endif /* HAVE_PBKDF2 && !NO_HMAC && !NO_PWDBASED */

    (void)out;
    (void)tag;
#endif /* WOLF_CRYPTO_CB && WOLFSSL_USER_SETTINGS */
    return EXPECT_RESULT();
} /* END test_wc_CryptoCbDispatchDecisionCoverage */
