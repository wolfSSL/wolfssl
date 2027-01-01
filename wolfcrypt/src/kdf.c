/* kdf.c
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

#define WC_FIPS_LL_CRYPTO
#define _WC_BUILDING_KDF_C

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#ifndef NO_KDF

#if FIPS_VERSION3_GE(5,0,0)
    #if defined(USE_WINDOWS_API) && defined(_MSC_VER)
        #pragma code_seg(".fipsA$h")
        #pragma const_seg(".fipsB$h")
    #endif
#endif


#ifdef NO_INLINE
    #include <wolfssl/wolfcrypt/misc.h>
#else
    #define WOLFSSL_MISC_INCLUDED
    #include <wolfcrypt/src/misc.c>
#endif

#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/kdf.h>
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    #include <wolfssl/wolfcrypt/fips_test.h>
#endif
#if defined(WC_SRTP_KDF) || defined(HAVE_CMAC_KDF)
    #include <wolfssl/wolfcrypt/aes.h>
#endif
#ifdef WOLF_CRYPTO_CB
    #include <wolfssl/wolfcrypt/cryptocb.h>
#endif

#if FIPS_VERSION3_GE(6,0,0)
    const unsigned int wolfCrypt_FIPS_kdf_ro_sanity[2] =
                                                     { 0x1a2b3c4d, 0x00000009 };
    int wolfCrypt_FIPS_KDF_sanity(void)
    {
        return 0;
    }
#endif

#if defined(WOLFSSL_HAVE_PRF) && !defined(NO_HMAC)

#ifdef WOLFSSL_SHA512
    #define P_HASH_MAX_SIZE WC_SHA512_DIGEST_SIZE
#elif defined(WOLFSSL_SHA384)
    #define P_HASH_MAX_SIZE WC_SHA384_DIGEST_SIZE
#else
    #define P_HASH_MAX_SIZE WC_SHA256_DIGEST_SIZE
#endif

/* Pseudo Random Function for MD5, SHA-1, SHA-256, SHA-384, or SHA-512 */
int wc_PRF(byte* result, word32 resLen, const byte* secret,
                  word32 secLen, const byte* seed, word32 seedLen,
                  int hash_type, void* heap, int devId)
{
    word32 len = P_HASH_MAX_SIZE;
    word32 times;
    word32 lastLen;
    word32 lastTime;
    int    ret = 0;
#ifdef WOLFSSL_SMALL_STACK
    byte*  current;
    Hmac*  hmac;
#else
    byte   current[P_HASH_MAX_SIZE];   /* max size */
    Hmac   hmac[1];
#endif

    if ((result == NULL && resLen != 0) || (secret == NULL && secLen != 0) ||
       (seed == NULL && seedLen != 0))
        return BAD_FUNC_ARG;

    switch (hash_type) {
    #ifndef NO_MD5
        case md5_mac:
            hash_type = WC_MD5;
            len  = WC_MD5_DIGEST_SIZE;
        break;
    #endif

    #ifndef NO_SHA256
        case sha256_mac:
            hash_type = WC_SHA256;
            len  = WC_SHA256_DIGEST_SIZE;
        break;
    #endif

    #ifdef WOLFSSL_SHA384
        case sha384_mac:
            hash_type = WC_SHA384;
            len  = WC_SHA384_DIGEST_SIZE;
        break;
    #endif

    #ifdef WOLFSSL_SHA512
        case sha512_mac:
            hash_type = WC_SHA512;
            len  = WC_SHA512_DIGEST_SIZE;
        break;
    #endif

    #ifdef WOLFSSL_SM3
        case sm3_mac:
            hash_type = WC_SM3;
            len  = WC_SM3_DIGEST_SIZE;
        break;
    #endif

    #ifndef NO_SHA
        case sha_mac:
            hash_type = WC_SHA;
            len  = WC_SHA_DIGEST_SIZE;
        break;
    #endif
        default:
            return HASH_TYPE_E;
    }

    times   = resLen / len;
    lastLen = resLen % len;

    if (lastLen)
        times += 1;

    /* times == 0 if resLen == 0, but times == 0 abides clang static analyzer
       while resLen == 0 doesn't */
    if (times == 0)
        return BAD_FUNC_ARG;

    lastTime = times - 1;

#ifdef WOLFSSL_SMALL_STACK
    current = (byte*)XMALLOC(P_HASH_MAX_SIZE, heap, DYNAMIC_TYPE_DIGEST);
    hmac    = (Hmac*)XMALLOC(sizeof(Hmac),    heap, DYNAMIC_TYPE_HMAC);
    if (current == NULL || hmac == NULL) {
        XFREE(current, heap, DYNAMIC_TYPE_DIGEST);
        XFREE(hmac, heap, DYNAMIC_TYPE_HMAC);
        return MEMORY_E;
    }
#endif
#ifdef WOLFSSL_CHECK_MEM_ZERO
    XMEMSET(current, 0xff, P_HASH_MAX_SIZE);
    wc_MemZero_Add("wc_PRF current", current, P_HASH_MAX_SIZE);
    wc_MemZero_Add("wc_PRF hmac", hmac, sizeof(Hmac));
#endif

    ret = wc_HmacInit(hmac, heap, devId);
    if (ret == 0) {
        ret = wc_HmacSetKey(hmac, hash_type, secret, secLen);
        if (ret == 0)
            ret = wc_HmacUpdate(hmac, seed, seedLen); /* A0 = seed */
        if (ret == 0)
            ret = wc_HmacFinal(hmac, current);        /* A1 */
        if (ret == 0) {
            word32 i;
            word32 idx = 0;

            for (i = 0; i < times; i++) {
                ret = wc_HmacUpdate(hmac, current, len);
                if (ret != 0)
                    break;
                ret = wc_HmacUpdate(hmac, seed, seedLen);
                if (ret != 0)
                    break;
                if ((i != lastTime) || !lastLen) {
                    ret = wc_HmacFinal(hmac, &result[idx]);
                    if (ret != 0)
                        break;
                    idx += len;

                    ret = wc_HmacUpdate(hmac, current, len);
                    if (ret != 0)
                        break;
                    ret = wc_HmacFinal(hmac, current);
                    if (ret != 0)
                        break;
                }
                else {
                    ret = wc_HmacFinal(hmac, current);
                    if (ret != 0)
                        break;
                    XMEMCPY(&result[idx], current,
                                             min(lastLen, P_HASH_MAX_SIZE));
                }
            }
        }
        wc_HmacFree(hmac);
    }
    if (ret != 0) {
        /* Partial PRF output is not released (ISO/IEC 19790 7.9.7). */
        ForceZero(result, resLen);
    }

    ForceZero(current, P_HASH_MAX_SIZE);
    ForceZero(hmac,    sizeof(Hmac));

#if defined(WOLFSSL_CHECK_MEM_ZERO)
    wc_MemZero_Check(current, P_HASH_MAX_SIZE);
    wc_MemZero_Check(hmac,    sizeof(Hmac));
#endif

    WC_FREE_VAR_EX(current, heap, DYNAMIC_TYPE_DIGEST);
    WC_FREE_VAR_EX(hmac, heap, DYNAMIC_TYPE_HMAC);

    return ret;
}
#undef P_HASH_MAX_SIZE

/* compute PRF (pseudo random function) using SHA1 and MD5 for TLSv1 */
int wc_PRF_TLSv1(byte* digest, word32 digLen, const byte* secret,
           word32 secLen, const byte* label, word32 labLen,
           const byte* seed, word32 seedLen, void* heap, int devId)
{
    int         ret  = 0;
    word32      half = (secLen + 1) / 2;
    const byte* md5_half;
    const byte* sha_half;
    byte*      md5_result;
    WC_DECLARE_VAR(sha_result, byte, MAX_PRF_DIG, heap); /* digLen is real size */
    WC_DECLARE_VAR(labelSeed, byte, MAX_PRF_LABSEED, heap);

    if ((digest == NULL && digLen  != 0) ||
        (secret == NULL && secLen  != 0) ||
        (label  == NULL && labLen  != 0) ||
        (seed   == NULL && seedLen != 0)) {
        return BAD_FUNC_ARG;
    }

    /* labLen + seedLen is checked with subtraction to avoid word32 wraparound
     * (the labLen bound first ensures MAX_PRF_LABSEED - labLen cannot
     * underflow). */
    if (half > MAX_PRF_HALF ||
        labLen > MAX_PRF_LABSEED || seedLen > (MAX_PRF_LABSEED - labLen) ||
        digLen > MAX_PRF_DIG)
    {
        return BUFFER_E;
    }

    WC_ALLOC_VAR_EX(sha_result, byte, MAX_PRF_DIG, heap, DYNAMIC_TYPE_DIGEST,
                    return MEMORY_E);
    WC_ALLOC_VAR_EX(labelSeed, byte, MAX_PRF_LABSEED, heap, DYNAMIC_TYPE_DIGEST,
                    { WC_FREE_VAR_EX(sha_result, heap, DYNAMIC_TYPE_DIGEST);
                      return MEMORY_E; });

    md5_half = secret;
    sha_half = secret + half - secLen % 2;
    md5_result = digest;

    if (labLen != 0)
        XMEMCPY(labelSeed, label, labLen);
    if (seedLen != 0)
        XMEMCPY(labelSeed + labLen, seed, seedLen);

    if ((ret = wc_PRF(md5_result, digLen, md5_half, half, labelSeed,
                                labLen + seedLen, md5_mac, heap, devId)) == 0) {
        if ((ret = wc_PRF(sha_result, digLen, sha_half, half, labelSeed,
                                labLen + seedLen, sha_mac, heap, devId)) == 0) {
        #ifdef WOLFSSL_CHECK_MEM_ZERO
            wc_MemZero_Add("wc_PRF_TLSv1 sha_result", sha_result, digLen);
        #endif
            /* calculate XOR for TLSv1 PRF */
            /* md5 result is placed directly in digest */
            xorbuf(digest, sha_result, digLen);
            ForceZero(sha_result, digLen);
        }
    }

#if defined(WOLFSSL_CHECK_MEM_ZERO)
    wc_MemZero_Check(sha_result, MAX_PRF_DIG);
#endif

    WC_FREE_VAR_EX(sha_result, heap, DYNAMIC_TYPE_DIGEST);
    WC_FREE_VAR_EX(labelSeed, heap, DYNAMIC_TYPE_DIGEST);

    return ret;
}

/* Wrapper for TLS 1.2 and TLSv1 cases to calculate PRF */
/* In TLS 1.2 case call straight thru to wc_PRF */
int wc_PRF_TLS(byte* digest, word32 digLen, const byte* secret, word32 secLen,
            const byte* label, word32 labLen, const byte* seed, word32 seedLen,
            int useAtLeastSha256, int hash_type, void* heap, int devId)
{
    int ret = 0;

    if ((digest == NULL && digLen  != 0) ||
        (secret == NULL && secLen  != 0) ||
        (label  == NULL && labLen  != 0) ||
        (seed   == NULL && seedLen != 0)) {
        return BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_DEBUG_TLS
    WOLFSSL_DEBUG_TLS_SECRET("  secret", secret, secLen);
    WOLFSSL_MSG("  label");
    WOLFSSL_BUFFER(label, labLen);
    WOLFSSL_MSG("  seed");
    WOLFSSL_BUFFER(seed, seedLen);
#endif

    if (useAtLeastSha256) {
        WC_DECLARE_VAR(labelSeed, byte, MAX_PRF_LABSEED, 0);

        /* Checked with subtraction to avoid word32 wraparound of
         * labLen + seedLen. */
        if (labLen > MAX_PRF_LABSEED || seedLen > (MAX_PRF_LABSEED - labLen)) {
            return BUFFER_E;
        }

        WC_ALLOC_VAR_EX(labelSeed, byte, MAX_PRF_LABSEED, heap,
            DYNAMIC_TYPE_DIGEST, return MEMORY_E);

        if (labLen != 0)
            XMEMCPY(labelSeed, label, labLen);
        if (seedLen != 0)
            XMEMCPY(labelSeed + labLen, seed, seedLen);

        /* If a cipher suite wants an algorithm better than sha256, it
         * should use better. */
        if (hash_type < sha256_mac || hash_type == blake2b_mac) {
            hash_type = sha256_mac;
        }
        /* compute PRF for MD5, SHA-1, SHA-256, or SHA-384 for TLSv1.2 PRF */
        ret = wc_PRF(digest, digLen, secret, secLen, labelSeed,
                     labLen + seedLen, hash_type, heap, devId);

        WC_FREE_VAR_EX(labelSeed, heap, DYNAMIC_TYPE_DIGEST);
    }
    else {
#ifndef NO_OLD_TLS
        /* compute TLSv1 PRF (pseudo random function using HMAC) */
        ret = wc_PRF_TLSv1(digest, digLen, secret, secLen, label, labLen, seed,
                          seedLen, heap, devId);
#else
        ret = BAD_FUNC_ARG;
#endif
    }

#ifdef WOLFSSL_DEBUG_TLS
    WOLFSSL_DEBUG_TLS_SECRET("  digest", digest, digLen);
    WOLFSSL_MSG_EX("hash_type %d", hash_type);
#endif

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    /* FIPS 140-3 IG D.Q: TLS 1.2 key derivation is approved only for the
     * extended master secret (RFC 7627): an RFC 5246 "master secret"
     * derivation is computed, with the non-approved indication. */
    if ((labLen == 13) && (XMEMCMP(label, "master secret", 13) == 0))
        ret = WC_FIPS_SERVICE_RESULT(ret);
#endif

    return ret;
}
#endif /* WOLFSSL_HAVE_PRF && !NO_HMAC */


#if defined(HAVE_HKDF) && !defined(NO_HMAC)

    /* Extract data using HMAC, salt and input.
     * RFC 5869 - HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
     */
    int wc_Tls13_HKDF_Extract_ex(byte* prk, const byte* salt, word32 saltLen,
        byte* ikm, word32 ikmLen, int digest, void* heap, int devId)
    {
        byte   tmp[WC_MAX_DIGEST_SIZE]; /* localIkm helper */
        const  byte* localIkm;  /* either points to user input or tmp */
        int    ret;
        word32 len = 0;

        if (prk == NULL || (ikm == NULL && ikmLen > 0)) {
            return BAD_FUNC_ARG;
        }

        switch (digest) {
            #ifndef NO_SHA256
            case WC_SHA256:
                len = WC_SHA256_DIGEST_SIZE;
                break;
            #endif

            #ifdef WOLFSSL_SHA384
            case WC_SHA384:
                len = WC_SHA384_DIGEST_SIZE;
                break;
            #endif

            #ifdef WOLFSSL_TLS13_SHA512
            case WC_SHA512:
                len = WC_SHA512_DIGEST_SIZE;
                break;
            #endif

            #ifdef WOLFSSL_SM3
            case WC_SM3:
                len = WC_SM3_DIGEST_SIZE;
                break;
            #endif

            default:
                return BAD_FUNC_ARG;
        }

        /* When length is 0 then use zeroed data of digest length. The caller's
         * buffer is not sized for this, so use a local one. */
        localIkm = ikm;
        if (ikmLen == 0) {
            XMEMSET(tmp, 0, len);
            localIkm = tmp;
            ikmLen = len;
        }

#ifdef WOLFSSL_DEBUG_TLS
        WOLFSSL_DEBUG_TLS_SECRET("  Salt", salt, saltLen);
        WOLFSSL_DEBUG_TLS_SECRET("  IKM", localIkm, ikmLen);
#endif

#if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
    (defined(FIPS_VERSION_GE) && FIPS_VERSION_GE(5,3)))
        ret = wc_HKDF_Extract_ex(digest, salt, saltLen, localIkm, ikmLen, prk,
            heap, devId);
#else
        ret = wc_HKDF_Extract(digest, salt, saltLen, localIkm, ikmLen, prk);
        (void)heap;
        (void)devId;
#endif

#ifdef WOLFSSL_DEBUG_TLS
        WOLFSSL_DEBUG_TLS_SECRET("  PRK", prk, len);
#endif

        return ret;
    }

    int wc_Tls13_HKDF_Extract(byte* prk, const byte* salt, word32 saltLen,
                                 byte* ikm, word32 ikmLen, int digest)
    {
        return wc_Tls13_HKDF_Extract_ex(prk, salt, saltLen, ikm, ikmLen, digest,
            NULL, INVALID_DEVID);
    }

    /* RFC 8446 sec 7.1 HkdfLabel: uint16 length, label and context at most
     * 255 bytes each. Checked one by one so the sum of lengths cannot wrap. */
    static int Tls13HkdfLabelCheck(word32 okmLen, const byte* protocol,
        word32 protocolLen, const byte* label, word32 labelLen,
        const byte* info, word32 infoLen)
    {
        if ((protocol == NULL && protocolLen > 0) ||
            (label == NULL && labelLen > 0) || (info == NULL && infoLen > 0) ||
            protocolLen > WOLFSSL_MAX_8BIT ||
            labelLen > WOLFSSL_MAX_8BIT - protocolLen ||
            infoLen > WOLFSSL_MAX_8BIT || okmLen > WOLFSSL_MAX_16BIT) {
            return BAD_FUNC_ARG;
        }
        return 0;
    }

    /* Expand data using HMAC, salt and label and info.
     * TLS v1.3 defines this function. */
    int wc_Tls13_HKDF_Expand_Label_ex(byte* okm, word32 okmLen,
                                 const byte* prk, word32 prkLen,
                                 const byte* protocol, word32 protocolLen,
                                 const byte* label, word32 labelLen,
                                 const byte* info, word32 infoLen,
                                 int digest, void* heap, int devId)
    {
        int    ret = 0;
        word32 idx = 0;
        WC_DECLARE_VAR(data, byte, MAX_TLS13_HKDF_LABEL_SZ, 0);

        ret = Tls13HkdfLabelCheck(okmLen, protocol, protocolLen, label,
            labelLen, info, infoLen);
        if (ret != 0) {
            return ret;
        }

        /* okmLen (2) + protocol|label len (1) + info len(1) + protocollen +
         * labellen + infolen */
        idx = 4 + protocolLen + labelLen + infoLen;
        if (idx > MAX_TLS13_HKDF_LABEL_SZ) {
            return BUFFER_E;
        }

        WC_ALLOC_VAR_EX(data, byte, idx, NULL, DYNAMIC_TYPE_TMP_BUFFER,
            return MEMORY_E);
        idx = 0;

        /* Output length. */
        data[idx++] = (byte)(okmLen >> 8);
        data[idx++] = (byte)okmLen;
        /* Length of protocol | label. */
        data[idx++] = (byte)(protocolLen + labelLen);
        if (protocolLen > 0) {
            /* Protocol */
            XMEMCPY(&data[idx], protocol, protocolLen);
            idx += protocolLen;
        }
        if (labelLen > 0) {
            /* Label */
            XMEMCPY(&data[idx], label, labelLen);
            idx += labelLen;
        }
        /* Length of hash of messages */
        data[idx++] = (byte)infoLen;
        if (infoLen > 0) {
            /* Hash of messages */
            XMEMCPY(&data[idx], info, infoLen);
            idx += infoLen;
        }

    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("wc_Tls13_HKDF_Expand_Label data", data, idx);
    #endif

#ifdef WOLFSSL_DEBUG_TLS
        WOLFSSL_DEBUG_TLS_SECRET("  PRK", prk, prkLen);
        WOLFSSL_MSG("  Info");
        WOLFSSL_BUFFER(data, idx);
        WOLFSSL_MSG_EX("  Digest %d", digest);
#endif

#if !defined(HAVE_SELFTEST) && (!defined(HAVE_FIPS) || \
    (defined(FIPS_VERSION_GE) && FIPS_VERSION_GE(5,3)))
        ret = wc_HKDF_Expand_ex(digest, prk, prkLen, data, idx, okm, okmLen,
            heap, devId);
#else
        ret = wc_HKDF_Expand(digest, prk, prkLen, data, idx, okm, okmLen);
        (void)heap;
        (void)devId;
#endif

#ifdef WOLFSSL_DEBUG_TLS
        WOLFSSL_DEBUG_TLS_SECRET("  OKM", okm, okmLen);
#endif

        ForceZero(data, idx);

    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(data, idx);
    #endif
        WC_FREE_VAR_EX(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return ret;
    }

    int wc_Tls13_HKDF_Expand_Label(byte* okm, word32 okmLen,
                                 const byte* prk, word32 prkLen,
                                 const byte* protocol, word32 protocolLen,
                                 const byte* label, word32 labelLen,
                                 const byte* info, word32 infoLen,
                                 int digest)
    {
        return wc_Tls13_HKDF_Expand_Label_ex(okm, okmLen, prk, prkLen, protocol,
            protocolLen, label, labelLen, info, infoLen, digest,
            NULL, INVALID_DEVID);
    }

#if defined(WOLFSSL_TICKET_NONCE_MALLOC) &&                                    \
    (!defined(HAVE_FIPS) || (defined(FIPS_VERSION_GE) && FIPS_VERSION_GE(5,3)))
    /* Expand data using HMAC, salt and label and info.
     * TLS v1.3 defines this function. */
    int wc_Tls13_HKDF_Expand_Label_Alloc(byte* okm, word32 okmLen,
        const byte* prk, word32 prkLen, const byte* protocol,
        word32 protocolLen, const byte* label, word32 labelLen,
        const byte* info, word32 infoLen, int digest, void* heap)
    {
        int    ret = 0;
        word32 idx = 0;
        size_t len;
        byte   *data;

        (void)heap;
        ret = Tls13HkdfLabelCheck(okmLen, protocol, protocolLen, label,
            labelLen, info, infoLen);
        if (ret != 0) {
            return ret;
        }
        /* okmLen (2) + protocol|label len (1) + info len(1) + protocollen +
         * labellen + infolen */
        len = 4U + protocolLen + labelLen + infoLen;

        data = (byte*)XMALLOC(len, heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (data == NULL)
            return BUFFER_E;

        /* Output length. */
        data[idx++] = (byte)(okmLen >> 8);
        data[idx++] = (byte)okmLen;
        /* Length of protocol | label. */
        data[idx++] = (byte)(protocolLen + labelLen);
        /* Protocol */
        XMEMCPY(&data[idx], protocol, protocolLen);
        idx += protocolLen;
        /* Label */
        XMEMCPY(&data[idx], label, labelLen);
        idx += labelLen;
        /* Length of hash of messages */
        data[idx++] = (byte)infoLen;
        /* Hash of messages */
        XMEMCPY(&data[idx], info, infoLen);
        idx += infoLen;

    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("wc_Tls13_HKDF_Expand_Label data", data, idx);
    #endif

#ifdef WOLFSSL_DEBUG_TLS
        WOLFSSL_DEBUG_TLS_SECRET("  PRK", prk, prkLen);
        WOLFSSL_MSG("  Info");
        WOLFSSL_BUFFER(data, idx);
        WOLFSSL_MSG_EX("  Digest %d", digest);
#endif

        ret = wc_HKDF_Expand(digest, prk, prkLen, data, idx, okm, okmLen);

#ifdef WOLFSSL_DEBUG_TLS
        WOLFSSL_DEBUG_TLS_SECRET("  OKM", okm, okmLen);
#endif

        ForceZero(data, idx);

    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(data, len);
    #endif
        XFREE(data, heap, DYNAMIC_TYPE_TMP_BUFFER);
        return ret;
    }

#endif
/* defined(WOLFSSL_TICKET_NONCE_MALLOC) && (!defined(HAVE_FIPS) ||
 *  FIPS_VERSION_GE(5,3)) */

#endif /* HAVE_HKDF && !NO_HMAC */

#ifdef WOLFSSL_HAVE_MLKEM
/* Puts the ML-KEM secret after the ECDH secret in ss, or before it if kemFirst.
 * FIPS allows only the groups, orders and sizes of RFC 10024 sec 4.3. */
static int Tls13HybridJoin(word16 group, int kemFirst, byte* ss,
    word32 ssMax, word32* ssSz, const byte* kemSs, word32 kemSsSz)
{
#ifdef HAVE_FIPS
    /* TLS code point, ML-KEM first, ECDH size; ML-KEM is 32 (FIPS 203). */
    static const word16 hybrid[][3] = {
        { WC_SECP256R1MLKEM768,  0, 32 },
        { WC_X25519MLKEM768,     1, 32 },
        { WC_SECP384R1MLKEM1024, 0, 48 }
    };
    word32 i;
#endif
    word32 ecSz;

    if ((ss == NULL) || (ssSz == NULL) || (kemSs == NULL) || (*ssSz == 0) ||
            (kemSsSz == 0))
        return BAD_FUNC_ARG;
    kemFirst = (kemFirst != 0);

#ifdef HAVE_FIPS
    for (i = 0; i < sizeof(hybrid) / sizeof(hybrid[0]); i++) {
        if (hybrid[i][0] == group)
            break;
    }
    if ((i == sizeof(hybrid) / sizeof(hybrid[0])) ||
            (hybrid[i][1] != kemFirst) || (hybrid[i][2] != *ssSz) ||
            (kemSsSz != 32))
        return BAD_FUNC_ARG;
#else
    (void)group;
#endif

    ecSz = *ssSz;
    if ((ecSz > ssMax) || (kemSsSz > ssMax - ecSz))
        return BUFFER_E;

    if (kemFirst) {
        XMEMMOVE(ss + kemSsSz, ss, ecSz);
        XMEMCPY(ss, kemSs, kemSsSz);
    }
    else {
        XMEMCPY(ss + ecSz, kemSs, kemSsSz);
    }
    *ssSz = ecSz + kemSsSz;

    return 0;
}

int wc_Tls13_HybridSharedSecret(word16 group, int kemFirst, byte* ss,
    word32 ssMax, word32* ssSz, const byte* kemSs, word32 kemSsSz)
{
#ifdef WC_X25519_HYBRID_ONLY
    /* X25519MLKEM768 is joined only where the module computes the X25519. */
    if (group == WC_X25519MLKEM768)
        return BAD_FUNC_ARG;
#endif
    return Tls13HybridJoin(group, kemFirst, ss, ssMax, ssSz, kemSs, kemSsSz);
}

#if defined(HAVE_CURVE25519) && defined(HAVE_CURVE25519_SHARED_SECRET)
/* Compute the X25519 secret and join it with the ML-KEM secret, so the X25519
 * secret only leaves the module joined (IG D.S Scenario 2, item 5). */
int wc_Tls13_HybridSharedSecretX25519(word16 group, int kemFirst,
    curve25519_key* privKey, curve25519_key* peerKey, byte* ss, word32 ssMax,
    word32* ssSz, const byte* kemSs, word32 kemSsSz)
{
    int ret;
    word32 ecSz = CURVE25519_KEYSIZE;

    if ((ss == NULL) || (ssSz == NULL) || (kemSs == NULL) ||
            (ssMax < CURVE25519_KEYSIZE))
        return BAD_FUNC_ARG;
#ifdef HAVE_FIPS
    /* X25519MLKEM768 is the only hybrid with X25519 (RFC 10024 sec 4.3). */
    if (group != WC_X25519MLKEM768)
        return BAD_FUNC_ARG;
#endif

    ret = wc_curve25519_shared_secret_internal(privKey, peerKey, ss, &ecSz,
                                               EC25519_LITTLE_ENDIAN);
    if (ret == 0) {
        *ssSz = ecSz;
        ret = Tls13HybridJoin(group, kemFirst, ss, ssMax, ssSz, kemSs,
                              kemSsSz);
    }
    if (ret != 0) {
        ForceZero(ss, ssMax);
    }
    return ret;
}
#endif /* HAVE_CURVE25519 && HAVE_CURVE25519_SHARED_SECRET */
#endif /* WOLFSSL_HAVE_MLKEM */


#ifdef WOLFSSL_WOLFSSH

/* hash union */
typedef union {
#ifndef NO_MD5
    wc_Md5 md5;
#endif
#ifndef NO_SHA
    wc_Sha sha;
#endif
#ifdef WOLFSSL_SHA224
    wc_Sha224 sha224;
#endif
#ifndef NO_SHA256
    wc_Sha256 sha256;
#endif
#ifdef WOLFSSL_SHA384
    wc_Sha384 sha384;
#endif
#ifdef WOLFSSL_SHA512
    wc_Sha512 sha512;
#endif
#ifdef WOLFSSL_SHA3
    wc_Sha3 sha3;
#endif
} _hash;

static
int _HashInit(byte hashId, _hash* hash)
{
    int ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    switch (hashId) {
    #ifndef NO_SHA
        case WC_SHA:
            ret = wc_InitSha(&hash->sha);
            break;
    #endif /* !NO_SHA */

    #ifndef NO_SHA256
        case WC_SHA256:
            ret = wc_InitSha256(&hash->sha256);
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            ret = wc_InitSha384(&hash->sha384);
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            ret = wc_InitSha512(&hash->sha512);
            break;
    #endif /* WOLFSSL_SHA512 */
        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}

static
int _HashUpdate(byte hashId, _hash* hash,
        const byte* data, word32 dataSz)
{
    int ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    switch (hashId) {
    #ifndef NO_SHA
        case WC_SHA:
            ret = wc_ShaUpdate(&hash->sha, data, dataSz);
            break;
    #endif /* !NO_SHA */

    #ifndef NO_SHA256
        case WC_SHA256:
            ret = wc_Sha256Update(&hash->sha256, data, dataSz);
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            ret = wc_Sha384Update(&hash->sha384, data, dataSz);
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            ret = wc_Sha512Update(&hash->sha512, data, dataSz);
            break;
    #endif /* WOLFSSL_SHA512 */
        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}

static
int _HashFinal(byte hashId, _hash* hash, byte* digest)
{
    int ret = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

    switch (hashId) {
    #ifndef NO_SHA
        case WC_SHA:
            ret = wc_ShaFinal(&hash->sha, digest);
            break;
    #endif /* !NO_SHA */

    #ifndef NO_SHA256
        case WC_SHA256:
            ret = wc_Sha256Final(&hash->sha256, digest);
            break;
    #endif /* !NO_SHA256 */

    #ifdef WOLFSSL_SHA384
        case WC_SHA384:
            ret = wc_Sha384Final(&hash->sha384, digest);
            break;
    #endif /* WOLFSSL_SHA384 */
    #ifdef WOLFSSL_SHA512
        case WC_SHA512:
            ret = wc_Sha512Final(&hash->sha512, digest);
            break;
    #endif /* WOLFSSL_SHA512 */
        default:
            ret = BAD_FUNC_ARG;
            break;
    }

    return ret;
}

static
void _HashFree(byte hashId, _hash* hash)
{
    switch (hashId) {
    #ifndef NO_SHA
        case WC_SHA:
            wc_ShaFree(&hash->sha);
            break;
    #endif /* !NO_SHA */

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
    #endif /* WOLFSSL_SHA512 */
    }
}


#define LENGTH_SZ 4

/* SP 800-135r1 sec 5.2 SSH KDF; K is an RFC 4251 sec 5 mpint (RFC 4253) or
 * string (RFC 10042 sec 2.5), as kEncoding says. */
int wc_SSH_KDF_ex(byte hashId, byte keyId, byte* key, word32 keySz,
        const byte* k, word32 kSz, int kEncoding, const byte* h, word32 hSz,
        const byte* sessionId, word32 sessionIdSz)
{
    word32 blocks, remainder;
    _hash hash;
    enum wc_HashType enmhashId = (enum wc_HashType)hashId;
    byte kPad = 0;
    byte pad = 0;
    byte kSzFlat[LENGTH_SZ];
    word32 digestSz;
    int ret;

    if (key == NULL || keySz == 0 ||
        k == NULL || kSz == 0 ||
        h == NULL || hSz == 0 ||
        sessionId == NULL || sessionIdSz == 0 ||
        (kEncoding != WC_SSH_KDF_K_MPINT &&
         kEncoding != WC_SSH_KDF_K_STRING)) {

        return BAD_FUNC_ARG;
    }

    ret = wc_HmacSizeByType((int)enmhashId);
    if (ret <= 0) {
        return BAD_FUNC_ARG;
    }
    digestSz = (word32)ret;

    /* An mpint has no leading zero bytes and gets one zero byte when its top
     * bit is set; a string is hashed as given. */
    if (kEncoding == WC_SSH_KDF_K_MPINT) {
        while ((kSz > 0) && (k[0] == 0)) {
            k++;
            kSz--;
        }
        if (kSz == 0)
            return BAD_FUNC_ARG;
        if (k[0] & 0x80)
            kPad = 1;
    }
    /* The encoded length, kSz plus the pad byte, is a uint32. */
    if (kSz > WOLFSSL_MAX_32BIT - kPad)
        return BAD_FUNC_ARG;
    c32toa(kSz + kPad, kSzFlat);

    blocks = keySz / digestSz;
    remainder = keySz % digestSz;

    ret = _HashInit(enmhashId, &hash);
    if (ret != 0)
        return ret;
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Add("wc_SSH_KDF hash", &hash, sizeof(hash));
#endif

    ret = _HashUpdate(enmhashId, &hash, kSzFlat, LENGTH_SZ);
    if (ret == 0 && kPad)
        ret = _HashUpdate(enmhashId, &hash, &pad, 1);
    if (ret == 0)
        ret = _HashUpdate(enmhashId, &hash, k, kSz);
    if (ret == 0)
        ret = _HashUpdate(enmhashId, &hash, h, hSz);
    if (ret == 0)
        ret = _HashUpdate(enmhashId, &hash, &keyId, sizeof(keyId));
    if (ret == 0)
        ret = _HashUpdate(enmhashId, &hash, sessionId, sessionIdSz);

    if (ret == 0) {
        if (blocks == 0) {
            if (remainder > 0) {
                byte lastBlock[WC_MAX_DIGEST_SIZE];
            #ifdef WOLFSSL_CHECK_MEM_ZERO
                wc_MemZero_Add("wc_SSH_KDF lastBlock", lastBlock,
                    sizeof(lastBlock));
            #endif
                ret = _HashFinal(enmhashId, &hash, lastBlock);
                if (ret == 0)
                    XMEMCPY(key, lastBlock, remainder);
                /* lastBlock held derived key material (ISO/IEC 19790 7.9). */
                ForceZero(lastBlock, sizeof(lastBlock));
            #ifdef WOLFSSL_CHECK_MEM_ZERO
                wc_MemZero_Check(lastBlock, sizeof(lastBlock));
            #endif
            }
        }
        else {
            word32 runningKeySz, curBlock;

            runningKeySz = digestSz;
            ret = _HashFinal(enmhashId, &hash, key);

            for (curBlock = 1; (ret == 0) && (curBlock < blocks); curBlock++) {
                /* Final resets the hash for reuse. Reinitializing here would
                 * lose owned resources such as the cached SHA-256 schedule. */
                ret = _HashUpdate(enmhashId, &hash, kSzFlat, LENGTH_SZ);
                if (ret != 0) break;
                if (kPad)
                    ret = _HashUpdate(enmhashId, &hash, &pad, 1);
                if (ret != 0) break;
                ret = _HashUpdate(enmhashId, &hash, k, kSz);
                if (ret != 0) break;
                ret = _HashUpdate(enmhashId, &hash, h, hSz);
                if (ret != 0) break;
                ret = _HashUpdate(enmhashId, &hash, key, runningKeySz);
                if (ret != 0) break;
                ret = _HashFinal(enmhashId, &hash, key + runningKeySz);
                if (ret != 0) break;
                runningKeySz += digestSz;
            }

            if (remainder > 0) {
                byte lastBlock[WC_MAX_DIGEST_SIZE];
            #ifdef WOLFSSL_CHECK_MEM_ZERO
                wc_MemZero_Add("wc_SSH_KDF lastBlock", lastBlock,
                    sizeof(lastBlock));
            #endif
                /* Reuse the reset context from the preceding Final. */
                if (ret == 0)
                    ret = _HashUpdate(enmhashId, &hash, kSzFlat, LENGTH_SZ);
                if (ret == 0 && kPad)
                    ret = _HashUpdate(enmhashId, &hash, &pad, 1);
                if (ret == 0)
                    ret = _HashUpdate(enmhashId, &hash, k, kSz);
                if (ret == 0)
                    ret = _HashUpdate(enmhashId, &hash, h, hSz);
                if (ret == 0)
                    ret = _HashUpdate(enmhashId, &hash, key, runningKeySz);
                if (ret == 0)
                    ret = _HashFinal(enmhashId, &hash, lastBlock);
                if (ret == 0)
                    XMEMCPY(key + runningKeySz, lastBlock, remainder);
                /* lastBlock held derived key material (ISO/IEC 19790 7.9). */
                ForceZero(lastBlock, sizeof(lastBlock));
            #ifdef WOLFSSL_CHECK_MEM_ZERO
                wc_MemZero_Check(lastBlock, sizeof(lastBlock));
            #endif
            }
        }
    }

    _HashFree(enmhashId, &hash);
    /* hash absorbed the shared secret K (ISO/IEC 19790:2012 7.9.7). */
    ForceZero(&hash, sizeof(hash));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(&hash, sizeof(hash));
#endif
    if (ret != 0) {
        ForceZero(key, keySz);
    }

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    /* The string K encoding carries a hybrid KEX's K = HASH(K_PQ || K_CL),
     * which is not an approved combiner: computed, with the non-approved
     * indication. */
    if (kEncoding == WC_SSH_KDF_K_STRING)
        ret = WC_FIPS_SERVICE_RESULT(ret);
#endif

    return ret;
}

int wc_SSH_KDF(byte hashId, byte keyId, byte* key, word32 keySz,
        const byte* k, word32 kSz, const byte* h, word32 hSz,
        const byte* sessionId, word32 sessionIdSz)
{
    return wc_SSH_KDF_ex(hashId, keyId, key, keySz, k, kSz,
        WC_SSH_KDF_K_MPINT, h, hSz, sessionId, sessionIdSz);
}

#endif /* WOLFSSL_WOLFSSH */

#ifdef WC_SRTP_KDF
/* Calculate first block to encrypt.
 *
 * @param [in]  salt     Random value to XOR in.
 * @param [in]  saltSz   Size of random value in bytes.
 * @param [in]  kdrIdx   Key derivation rate. kdr = 0 when -1, otherwise
 *                       kdr = 2^kdrIdx.
 * @param [in]  idx      Index value to XOR in.
 * @param [in]  idxSz    Size of index value in bytes.
 * @param [out] block    First block to encrypt.
 */
static void wc_srtp_kdf_first_block(const byte* salt, word32 saltSz, int kdrIdx,
        const byte* idx, int idxSz, unsigned char* block)
{
    int i;

    /* XOR salt into zeroized buffer. */
    for (i = 0; i < WC_SRTP_MAX_SALT - (int)saltSz; i++) {
        block[i] = 0;
    }
    XMEMCPY(block + WC_SRTP_MAX_SALT - saltSz, salt, saltSz);
    /* block[14-15] are counter. */

    /* When kdrIdx is -1, don't XOR in index. */
    if (kdrIdx >= 0) {
        /* Get the number of bits to shift index by. */
        word32 bits = kdrIdx & 0x7;
        /* Reduce index size by number of bytes to remove. */
        idxSz -= kdrIdx >> 3;

        if ((kdrIdx & 0x7) == 0) {
            /* Just XOR in as no bit shifting. */
            for (i = 0; i < idxSz; i++) {
                block[i + WC_SRTP_MAX_SALT - idxSz] ^= idx[i];
            }
        }
        else {
            /* XOR in as bit shifted index. */
            block[WC_SRTP_MAX_SALT - idxSz] ^= (byte)(idx[0] >> bits);
            for (i = 1; i < idxSz; i++) {
                block[i + WC_SRTP_MAX_SALT - idxSz] ^=
                    (byte)((idx[i-1] << (8 - bits)) |
                           (idx[i+0] >>      bits ));
            }
        }
    }
}

/* Derive a key given the first block.
 *
 * @param [in, out] block    First block to encrypt. Need label XORed in.
 * @param [in]      indexSz  Size of index in bytes to calculate where label is
 *                           XORed into.
 * @param [in]      label    Label byte that differs for each key.
 * @param [out]     key      Derived key.
 * @param [in]      keySz    Size of key to derive in bytes.
 * @param [in]      aes      AES object to encrypt with.
 * @return  0 on success.
 */
static int wc_srtp_kdf_derive_key(byte* block, int idxSz, byte label,
        byte* key, word32 keySz, Aes* aes)
{
    int i;
    int ret = 0;
    /* Calculate the number of full blocks needed for derived key. */
    int blocks = (int)(keySz / WC_AES_BLOCK_SIZE);

    /* XOR in label. */
    block[WC_SRTP_MAX_SALT - idxSz - 1] ^= label;
    for (i = 0; (ret == 0) && (i < blocks); i++) {
        /* Set counter. */
        block[14] = (byte)(i >> 8);
        block[15] = (byte)i;
        /* Encrypt block into key buffer. */
        ret = wc_AesEcbEncrypt(aes, key, block, WC_AES_BLOCK_SIZE);
        /* Reposition for more derived key. */
        key += WC_AES_BLOCK_SIZE;
        /* Reduce the count of key bytes required. */
        keySz -= WC_AES_BLOCK_SIZE;
    }
    /* Do any partial blocks. */
    if ((ret == 0) && (keySz > 0)) {
        byte enc[WC_AES_BLOCK_SIZE];
        /* Set counter. */
        block[14] = (byte)(i >> 8);
        block[15] = (byte)i;
        /* Encrypt block into temporary. */
        ret = wc_AesEcbEncrypt(aes, enc, block, WC_AES_BLOCK_SIZE);
        if (ret == 0) {
            /* Copy into key required amount. */
            XMEMCPY(key, enc, keySz);
        }
        ForceZero(enc, sizeof(enc));
    }
    /* XOR out label. */
    block[WC_SRTP_MAX_SALT - idxSz - 1] ^= label;

    return ret;
}

/* Derive keys using SRTP KDF algorithm.
 *
 * SP 800-135 (RFC 3711).
 *
 * @param [in]  key      Key to use with encryption.
 * @param [in]  keySz    Size of key in bytes.
 * @param [in]  salt     Random non-secret value.
 * @param [in]  saltSz   Size of random in bytes.
 * @param [in]  kdrIdx   Key derivation rate. kdr = 0 when -1, otherwise
 *                       kdr = 2^kdrIdx.
 * @param [in]  idx      Index value to XOR in.
 * @param [out] key1     First key. Label value of 0x00.
 * @param [in]  key1Sz   Size of first key in bytes.
 * @param [out] key2     Second key. Label value of 0x01.
 * @param [in]  key2Sz   Size of second key in bytes.
 * @param [out] key3     Third key. Label value of 0x02.
 * @param [in]  key3Sz   Size of third key in bytes.
 * @return  BAD_FUNC_ARG when key or salt is NULL.
 * @return  BAD_FUNC_ARG when key length is not 16, 24 or 32.
 * @return  BAD_FUNC_ARG when saltSz is larger than 14.
 * @return  BAD_FUNC_ARG when kdrIdx is less than -1 or larger than 24.
 * @return  MEMORY_E on dynamic memory allocation failure.
 * @return  0 on success.
 */
int wc_SRTP_KDF(const byte* key, word32 keySz, const byte* salt, word32 saltSz,
        int kdrIdx, const byte* idx, byte* key1, word32 key1Sz, byte* key2,
        word32 key2Sz, byte* key3, word32 key3Sz)
{
    int ret = 0;
    byte block[WC_AES_BLOCK_SIZE];
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    int aes_inited = 0;

    /* Validate parameters. */
    if ((key == NULL) || (keySz > AES_256_KEY_SIZE) || (salt == NULL) ||
            (saltSz > WC_SRTP_MAX_SALT) || (kdrIdx < -1) || (kdrIdx > 24) ||
            ((kdrIdx >= 0) && (idx == NULL))) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK
    if (ret == 0) {
        aes = WC_ALLOC_AES(NULL);
        if (aes == NULL) {
            ret = MEMORY_E;
        }
    }
#endif

    /* Setup AES object. */
    if (ret == 0) {
        ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    }
    if (ret == 0) {
        aes_inited = 1;
        ret = wc_AesSetKey(aes, key, keySz, NULL, AES_ENCRYPTION);
    }

    /* Calculate first block that can be used in each derivation. */
    if (ret == 0) {
        wc_srtp_kdf_first_block(salt, saltSz, kdrIdx, idx, WC_SRTP_INDEX_LEN,
            block);
    }

    /* Calculate first key if required. */
    if ((ret == 0) && (key1 != NULL)) {
        ret = wc_srtp_kdf_derive_key(block, WC_SRTP_INDEX_LEN,
            WC_SRTP_LABEL_ENCRYPTION, key1, key1Sz, aes);
    }
    /* Calculate second key if required. */
    if ((ret == 0) && (key2 != NULL)) {
        ret = wc_srtp_kdf_derive_key(block, WC_SRTP_INDEX_LEN,
            WC_SRTP_LABEL_MSG_AUTH, key2, key2Sz, aes);
    }
    /* Calculate third key if required. */
    if ((ret == 0) && (key3 != NULL)) {
        ret = wc_srtp_kdf_derive_key(block, WC_SRTP_INDEX_LEN,
            WC_SRTP_LABEL_SALT, key3, key3Sz, aes);
    }
    if ((ret != 0) && aes_inited) {
        /* Derived keys are not released (ISO/IEC 19790 7.9.7). */
        if (key1 != NULL)
            ForceZero(key1, key1Sz);
        if (key2 != NULL)
            ForceZero(key2, key2Sz);
        if (key3 != NULL)
            ForceZero(key3, key3Sz);
    }

    if (aes_inited)
        wc_AesFree(aes);
#ifdef WOLFSSL_SMALL_STACK
    WC_FREE_AES(aes, NULL);
#endif
    return ret;
}

/* Derive keys using SRTCP KDF algorithm.
 *
 * SP 800-135 (RFC 3711).
 *
 * @param [in]  key      Key to use with encryption.
 * @param [in]  keySz    Size of key in bytes.
 * @param [in]  salt     Random non-secret value.
 * @param [in]  saltSz   Size of random in bytes.
 * @param [in]  kdrIdx   Key derivation rate index. kdr = 0 when -1, otherwise
 *                       kdr = 2^kdrIdx. See wc_SRTP_KDF_kdr_to_idx()
 * @param [in]  idx      Index value to XOR in.
 * @param [out] key1     First key. Label value of 0x03.
 * @param [in]  key1Sz   Size of first key in bytes.
 * @param [out] key2     Second key. Label value of 0x04.
 * @param [in]  key2Sz   Size of second key in bytes.
 * @param [out] key3     Third key. Label value of 0x05.
 * @param [in]  key3Sz   Size of third key in bytes.
 * @return  BAD_FUNC_ARG when key or salt is NULL.
 * @return  BAD_FUNC_ARG when key length is not 16, 24 or 32.
 * @return  BAD_FUNC_ARG when saltSz is larger than 14.
 * @return  BAD_FUNC_ARG when kdrIdx is less than -1 or larger than 24.
 * @return  MEMORY_E on dynamic memory allocation failure.
 * @return  0 on success.
 */
int wc_SRTCP_KDF_ex(const byte* key, word32 keySz, const byte* salt, word32 saltSz,
        int kdrIdx, const byte* idx, byte* key1, word32 key1Sz, byte* key2,
        word32 key2Sz, byte* key3, word32 key3Sz, int idxLenIndicator)
{
    int ret = 0;
    byte block[WC_AES_BLOCK_SIZE];
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    int aes_inited = 0;
    int idxLen;

    if (idxLenIndicator == WC_SRTCP_32BIT_IDX) {
        idxLen = WC_SRTCP_INDEX_LEN;
    } else if (idxLenIndicator == WC_SRTCP_48BIT_IDX) {
        idxLen = WC_SRTP_INDEX_LEN;
    } else {
        return BAD_FUNC_ARG; /* bad or invalid idxLenIndicator */
    }

    /* Validate parameters. */
    if ((key == NULL) || (keySz > AES_256_KEY_SIZE) || (salt == NULL) ||
            (saltSz > WC_SRTP_MAX_SALT) || (kdrIdx < -1) || (kdrIdx > 24) ||
            ((kdrIdx >= 0) && (idx == NULL))) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK
    if (ret == 0) {
        aes = WC_ALLOC_AES(NULL);
        if (aes == NULL) {
            ret = MEMORY_E;
        }
    }
#endif

    /* Setup AES object. */
    if (ret == 0) {
        ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    }
    if (ret == 0) {
        aes_inited = 1;
        ret = wc_AesSetKey(aes, key, keySz, NULL, AES_ENCRYPTION);
    }

    /* Calculate first block that can be used in each derivation. */
    if (ret == 0) {
        wc_srtp_kdf_first_block(salt, saltSz, kdrIdx, idx, idxLen, block);
    }

    /* Calculate first key if required. */
    if ((ret == 0) && (key1 != NULL)) {
        ret = wc_srtp_kdf_derive_key(block, idxLen,
            WC_SRTCP_LABEL_ENCRYPTION, key1, key1Sz, aes);
    }
    /* Calculate second key if required. */
    if ((ret == 0) && (key2 != NULL)) {
        ret = wc_srtp_kdf_derive_key(block, idxLen,
            WC_SRTCP_LABEL_MSG_AUTH, key2, key2Sz, aes);
    }
    /* Calculate third key if required. */
    if ((ret == 0) && (key3 != NULL)) {
        ret = wc_srtp_kdf_derive_key(block, idxLen,
            WC_SRTCP_LABEL_SALT, key3, key3Sz, aes);
    }
    if ((ret != 0) && aes_inited) {
        /* Derived keys are not released (ISO/IEC 19790 7.9.7). */
        if (key1 != NULL)
            ForceZero(key1, key1Sz);
        if (key2 != NULL)
            ForceZero(key2, key2Sz);
        if (key3 != NULL)
            ForceZero(key3, key3Sz);
    }

    if (aes_inited)
        wc_AesFree(aes);
#ifdef WOLFSSL_SMALL_STACK
    WC_FREE_AES(aes, NULL);
#endif
    return ret;
}

int wc_SRTCP_KDF(const byte* key, word32 keySz, const byte* salt, word32 saltSz,
        int kdrIdx, const byte* idx, byte* key1, word32 key1Sz, byte* key2,
        word32 key2Sz, byte* key3, word32 key3Sz)
{
    /* The default 32-bit IDX expected by many implementations */
    return wc_SRTCP_KDF_ex(key, keySz, salt, saltSz, kdrIdx, idx,
                           key1, key1Sz, key2, key2Sz, key3, key3Sz,
                           WC_SRTCP_32BIT_IDX);
}
/* Derive key with label using SRTP KDF algorithm.
 *
 * SP 800-135 (RFC 3711).
 *
 * @param [in]  key       Key to use with encryption.
 * @param [in]  keySz     Size of key in bytes.
 * @param [in]  salt      Random non-secret value.
 * @param [in]  saltSz    Size of random in bytes.
 * @param [in]  kdrIdx    Key derivation rate index. kdr = 0 when -1, otherwise
 *                        kdr = 2^kdrIdx. See wc_SRTP_KDF_kdr_to_idx()
 * @param [in]  idx       Index value to XOR in.
 * @param [in]  label     Label to use when deriving key.
 * @param [out] outKey    Derived key.
 * @param [in]  outKeySz  Size of derived key in bytes.
 * @return  BAD_FUNC_ARG when key, salt or outKey is NULL.
 * @return  BAD_FUNC_ARG when key length is not 16, 24 or 32.
 * @return  BAD_FUNC_ARG when saltSz is larger than 14.
 * @return  BAD_FUNC_ARG when kdrIdx is less than -1 or larger than 24.
 * @return  MEMORY_E on dynamic memory allocation failure.
 * @return  0 on success.
 */
int wc_SRTP_KDF_label(const byte* key, word32 keySz, const byte* salt,
        word32 saltSz, int kdrIdx, const byte* idx, byte label, byte* outKey,
        word32 outKeySz)
{
    int ret = 0;
    byte block[WC_AES_BLOCK_SIZE];
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    int aes_inited = 0;

    /* Validate parameters. */
    if ((key == NULL) || (keySz > AES_256_KEY_SIZE) || (salt == NULL) ||
            (saltSz > WC_SRTP_MAX_SALT) || (kdrIdx < -1) || (kdrIdx > 24) ||
            (outKey == NULL) || ((kdrIdx >= 0) && (idx == NULL))) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK
    if (ret == 0) {
        aes = WC_ALLOC_AES(NULL);
        if (aes == NULL) {
            ret = MEMORY_E;
        }
    }
#endif

    /* Setup AES object. */
    if (ret == 0) {
        ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    }
    if (ret == 0) {
        aes_inited = 1;
        ret = wc_AesSetKey(aes, key, keySz, NULL, AES_ENCRYPTION);
    }

    /* Calculate first block that can be used in each derivation. */
    if (ret == 0) {
        wc_srtp_kdf_first_block(salt, saltSz, kdrIdx, idx, WC_SRTP_INDEX_LEN,
            block);
    }
    if (ret == 0) {
        /* Calculate key. */
        ret = wc_srtp_kdf_derive_key(block, WC_SRTP_INDEX_LEN, label, outKey,
            outKeySz, aes);
    }
    if ((ret != 0) && aes_inited) {
        ForceZero(outKey, outKeySz);
    }

    if (aes_inited)
        wc_AesFree(aes);
#ifdef WOLFSSL_SMALL_STACK
    WC_FREE_AES(aes, NULL);
#endif
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    /* SP 800-135r1 sec 5.3 defines labels 0x00 to 0x05 only: a private-use
     * label is computed, with the indication (mirrors fips.c
     * SrtpLabelResult()). */
    if ((ret == 0) && (label > WC_SRTCP_LABEL_SALT))
        ret = WC_FIPS_SERVICE_RESULT(ret);
#endif
    return ret;

}

/* Derive key with label using SRTCP KDF algorithm.
 *
 * SP 800-135 (RFC 3711).
 *
 * @param [in]  key       Key to use with encryption.
 * @param [in]  keySz     Size of key in bytes.
 * @param [in]  salt      Random non-secret value.
 * @param [in]  saltSz    Size of random in bytes.
 * @param [in]  kdrIdx    Key derivation rate index. kdr = 0 when -1, otherwise
 *                        kdr = 2^kdrIdx. See wc_SRTP_KDF_kdr_to_idx()
 * @param [in]  idx       Index value to XOR in.
 * @param [in]  label     Label to use when deriving key.
 * @param [out] outKey    Derived key.
 * @param [in]  outKeySz  Size of derived key in bytes.
 * @return  BAD_FUNC_ARG when key, salt or outKey is NULL.
 * @return  BAD_FUNC_ARG when key length is not 16, 24 or 32.
 * @return  BAD_FUNC_ARG when saltSz is larger than 14.
 * @return  BAD_FUNC_ARG when kdrIdx is less than -1 or larger than 24.
 * @return  MEMORY_E on dynamic memory allocation failure.
 * @return  0 on success.
 */
int wc_SRTCP_KDF_label(const byte* key, word32 keySz, const byte* salt,
        word32 saltSz, int kdrIdx, const byte* idx, byte label, byte* outKey,
        word32 outKeySz)
{
    int ret = 0;
    byte block[WC_AES_BLOCK_SIZE];
    WC_DECLARE_VAR(aes, Aes, 1, 0);
    int aes_inited = 0;

    /* Validate parameters. */
    if ((key == NULL) || (keySz > AES_256_KEY_SIZE) || (salt == NULL) ||
            (saltSz > WC_SRTP_MAX_SALT) || (kdrIdx < -1) || (kdrIdx > 24) ||
            (outKey == NULL) || ((kdrIdx >= 0) && (idx == NULL))) {
        ret = BAD_FUNC_ARG;
    }

#ifdef WOLFSSL_SMALL_STACK
    if (ret == 0) {
        aes = WC_ALLOC_AES(NULL);
        if (aes == NULL) {
            ret = MEMORY_E;
        }
    }
#endif

    /* Setup AES object. */
    if (ret == 0) {
        ret = wc_AesInit(aes, NULL, INVALID_DEVID);
    }
    if (ret == 0) {
        aes_inited = 1;
        ret = wc_AesSetKey(aes, key, keySz, NULL, AES_ENCRYPTION);
    }

    /* Calculate first block that can be used in each derivation. */
    if (ret == 0) {
        wc_srtp_kdf_first_block(salt, saltSz, kdrIdx, idx, WC_SRTCP_INDEX_LEN,
            block);
    }
    if (ret == 0) {
        /* Calculate key. */
        ret = wc_srtp_kdf_derive_key(block, WC_SRTCP_INDEX_LEN, label, outKey,
            outKeySz, aes);
    }
    if ((ret != 0) && aes_inited) {
        ForceZero(outKey, outKeySz);
    }

    if (aes_inited)
        wc_AesFree(aes);
#ifdef WOLFSSL_SMALL_STACK
    WC_FREE_AES(aes, NULL);
#endif
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    /* SP 800-135r1 sec 5.3 defines labels 0x00 to 0x05 only: a private-use
     * label is computed, with the indication (mirrors fips.c
     * SrtpLabelResult()). */
    if ((ret == 0) && (label > WC_SRTCP_LABEL_SALT))
        ret = WC_FIPS_SERVICE_RESULT(ret);
#endif
    return ret;

}

/* Converts a kdr value to an index to use in SRTP/SRTCP KDF API.
 *
 * @param [in] kdr  Key derivation rate to convert.
 * @return  Key derivation rate as an index.
 */
int wc_SRTP_KDF_kdr_to_idx(word32 kdr)
{
    int idx = -1;

    /* Keep shifting value down and incrementing index until top bit is gone. */
    while (kdr != 0) {
        kdr >>= 1;
        idx++;
    }

    /* Index of top bit set. */
    return idx;
}
#endif /* WC_SRTP_KDF */

#ifdef WC_KDF_NIST_SP_800_56C
static int wc_KDA_KDF_iteration(const byte* z, word32 zSz, word32 counter,
    const byte* fixedInfo, word32 fixedInfoSz, enum wc_HashType hashType,
    byte* output, void* heap, int devId)
{
    byte counterBuf[4];
    WC_DECLARE_VAR(hash, wc_HashAlg, 1, heap);
    int ret;

    WC_ALLOC_VAR_EX(hash, wc_HashAlg, 1, heap, DYNAMIC_TYPE_HASHES,
                    return MEMORY_E);

    ret = wc_HashInit_ex(hash, hashType, heap, devId);
    if (ret != 0) {
        WC_FREE_VAR_EX(hash, heap, DYNAMIC_TYPE_HASHES);
        return ret;
    }
    c32toa(counter, counterBuf);
    ret = wc_HashUpdate(hash, hashType, counterBuf, 4);
    if (ret == 0) {
        ret = wc_HashUpdate(hash, hashType, z, zSz);
    }
    if (ret == 0 && fixedInfoSz > 0) {
        ret = wc_HashUpdate(hash, hashType, fixedInfo, fixedInfoSz);
    }
    if (ret == 0) {
        ret = wc_HashFinal(hash, hashType, output);
    }
    wc_HashFree(hash, hashType);
    WC_FREE_VAR_EX(hash, heap, DYNAMIC_TYPE_HASHES);
    return ret;
}

/**
 * \brief Performs the single-step key derivation function (KDF) as specified in
 * SP800-56C option 1. This implementation uses a 32 bit counter. When
 * devId != INVALID_DEVID and WOLF_CRYPTO_CB is enabled, dispatches
 * WC_ALGO_TYPE_KDF / WC_KDF_TYPE_ONESTEP_HASH first (before checking software
 * hash support), leaving output untouched on WC_PENDING_E for retry, wiping
 * derivedSecretSz bytes of output on other callback errors, and falling back
 * to per-iteration hashing using devId on CRYPTOCB_UNAVAILABLE.
 *
 * \param [in] z The input keying material.
 * \param [in] zSz The size of the input keying material.
 * \param [in] fixedInfo The fixed information to be included in the KDF.
 * \param [in] fixedInfoSz The size of the fixed information.
 * \param [in] derivedSecretSz The desired size of the derived secret.
 * \param [in] hashType The hash algorithm to be used in the KDF.
 * \param [out] output The buffer to store the derived secret.
 * \param [in] outputSz The size of the output buffer.
 * \param [in] heap The heap hint.
 * \param [in] devId The crypto callback device ID.
 *
 * \return 0 if the KDF operation is successful.
 * \return BAD_FUNC_ARG if the input parameters are invalid.
 * \return negative error code if the KDF operation fails.
 */
int wc_KDA_KDF_onestep_ex(const byte* z, word32 zSz, const byte* fixedInfo,
    word32 fixedInfoSz, word32 derivedSecretSz, enum wc_HashType hashType,
    byte* output, word32 outputSz, void* heap, int devId)
{
    byte hashTempBuf[WC_MAX_DIGEST_SIZE];
    word32 counter, outIdx;
    int hashOutSz;
    int ret;

    if (output == NULL || outputSz < derivedSecretSz)
        return BAD_FUNC_ARG;
    if (z == NULL || zSz == 0 || (fixedInfoSz > 0 && fixedInfo == NULL))
        return BAD_FUNC_ARG;
    if (derivedSecretSz == 0)
        return BAD_FUNC_ARG;

#ifdef WOLF_CRYPTO_CB
    if (devId != INVALID_DEVID) {
        ret = wc_CryptoCb_Kdf_Onestep((int)hashType, z, zSz, fixedInfo,
            fixedInfoSz, output, derivedSecretSz, heap, devId);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            if (ret != 0 && ret != WC_NO_ERR_TRACE(WC_PENDING_E)) {
                ForceZero(output, derivedSecretSz);
            }
            return ret;
        }
    }
#endif

    hashOutSz = wc_HashGetDigestSize(hashType);
    if (hashOutSz <= 0)
        return BAD_FUNC_ARG;

    /* According to SP800_56C, table 1, the max input size (max_H_inputBits)
     * depends on the HASH algo. The smaller value in the table is (2**64-1)/8.
     * This is larger than the possible length using word32 integers. */

    counter = 1; /* init counter to 1, from SP800-56C section 4.1 */
    outIdx = 0;
    ret = 0;

    /* According to SP800_56C the number of iterations shall not be greater than
     * 2**32-1. This is not possible using word32 integers.*/
    while (outIdx + (word32) hashOutSz <= derivedSecretSz) {
        ret = wc_KDA_KDF_iteration(z, zSz, counter, fixedInfo, fixedInfoSz,
            hashType, output + outIdx, heap, devId);
        if (ret != 0)
            break;
        counter++;
        outIdx += (word32) hashOutSz;
    }

    if (ret == 0 && outIdx < derivedSecretSz) {
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        /* poison so a missed ForceZero on any path is caught by the check */
        XMEMSET(hashTempBuf, 0xff, (word32) hashOutSz);
        wc_MemZero_Add("wc_KDA_KDF_onestep hashTempBuf", hashTempBuf,
            (word32) hashOutSz);
    #endif
        ret = wc_KDA_KDF_iteration(z, zSz, counter, fixedInfo, fixedInfoSz,
            hashType, hashTempBuf, heap, devId);
        if (ret == 0) {
            XMEMCPY(output + outIdx, hashTempBuf, derivedSecretSz - outIdx);
        }
        /* All of hashTempBuf, so the compiler knows the length fits. */
        ForceZero(hashTempBuf, sizeof(hashTempBuf));
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(hashTempBuf, (word32) hashOutSz);
    #endif
    }

    if (ret != 0) {
        ForceZero(output, derivedSecretSz);
    }

    return ret;
}

int wc_KDA_KDF_onestep(const byte* z, word32 zSz, const byte* fixedInfo,
    word32 fixedInfoSz, word32 derivedSecretSz, enum wc_HashType hashType,
    byte* output, word32 outputSz)
{
    return wc_KDA_KDF_onestep_ex(z, zSz, fixedInfo, fixedInfoSz,
        derivedSecretSz, hashType, output, outputSz, NULL, INVALID_DEVID);
}
#endif /* WC_KDF_NIST_SP_800_56C */

#ifdef HAVE_CMAC_KDF
/**
 * \brief Performs the two-step cmac key derivation function (KDF) as
 * specified in SP800-56C, section 5.1, in counter mode.
 *
 *            Z                               fixedInfo
 *        ____|_________________________________|___________
 *       |    |                                 |           |
 *       |    ________________                ___________   |
 * salt--|-> | Randomness     |              | Key       |  |
 *       |   | Extract        | --Key_kdk--> | Expansion | -|-output-->
 *       |    ----------------                -----------   |
 *        --------------------------------------------------
 *
 * \param [in]  salt         The input keying material for cmac.
 * \param [in]  salt_len     The size of the input keying material.
 * \param [in]  z            The input shared secret (message to cmac).
 * \param [in]  zSz          The size of the input shared secret.
 * \param [in]  fixedInfo    The fixed information in the KDF.
 * \param [in]  fixedInfoSz  The size of the fixed information.
 * \param [out] output       The buffer to store the derived secret.
 * \param [in]  outputSz     The desired size of the output secret.
 * \param [in]  heap         The heap hint.
 * \param [in]  devId        The device id.
 *
 * \return 0 if the KDF operation is successful.
 * \return BAD_FUNC_ARG if the input parameters are invalid.
 * \return negative error code if the KDF operation fails.
 */
int wc_KDA_KDF_twostep_cmac(const byte * salt, word32 salt_len,
                            const byte* z, word32 zSz,
                            const byte* fixedInfo, word32 fixedInfoSz,
                            byte* output, word32 outputSz,
                            void * heap, int devId)
{
    byte   Key_kdk[WC_AES_BLOCK_SIZE]; /* key derivation key*/
    word32 kdk_len = sizeof(Key_kdk);
    word32 tag_len = WC_AES_BLOCK_SIZE;
    #ifdef WOLFSSL_SMALL_STACK
    Cmac * cmac = NULL;
    #else
    Cmac   cmac[1];
    #endif /* WOLFSSL_SMALL_STACK */
    int    ret = 0;

    /* screen out bad args. */
    switch (salt_len) {
    case AES_128_KEY_SIZE:
    case AES_192_KEY_SIZE:
    case AES_256_KEY_SIZE:
        break; /* salt ok */
    default:
        WOLFSSL_MSG_EX("KDF twostep cmac: bad salt len: %d", salt_len);
        return BAD_FUNC_ARG;
    }

    if (zSz == 0 || outputSz == 0) {
        return BAD_FUNC_ARG;
    }

    if (fixedInfoSz > 0 && fixedInfo == NULL) {
        return BAD_FUNC_ARG;
    }

    if (salt == NULL || z == NULL || output == NULL) {
        return BAD_FUNC_ARG;
    }

    #ifdef WOLF_CRYPTO_CB
    /* Try crypto callback first for complete operation */
    if (devId != INVALID_DEVID) {
         ret = wc_CryptoCb_Kdf_TwostepCmac(salt, salt_len, z, zSz,
                                           fixedInfo, fixedInfoSz,
                                           output, outputSz, devId);
        if (ret != WC_NO_ERR_TRACE(CRYPTOCB_UNAVAILABLE)) {
            return ret;
        }
        /* fall-through when unavailable */
    }
    #endif

    XMEMSET(Key_kdk, 0, kdk_len);
#ifdef WOLFSSL_CHECK_MEM_ZERO
    /* register at the 0 baseline; every exit below checks it */
    wc_MemZero_Add("wc_KDA_KDF_twostep_cmac Key_kdk", Key_kdk,
        sizeof(Key_kdk));
#endif

    #ifdef WOLFSSL_SMALL_STACK
    cmac = WC_ALLOC_CMAC(heap);
    if (cmac == NULL) {
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(Key_kdk, sizeof(Key_kdk));
    #endif
        return MEMORY_E;
    }
    #ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Aes part is checked by wc_AesFree. */
    wc_MemZero_Add("wc_KDA_KDF_twostep_cmac cmac",
        ((unsigned char *)cmac) + sizeof(Aes), sizeof(Cmac) - sizeof(Aes));
    #endif
    #endif

    /* step 1: cmac extract */
    ret = wc_AesCmacGenerate_ex(cmac, Key_kdk, &tag_len, z, zSz, salt, salt_len,
                                heap, devId);

    if (ret == 0) {
        if (tag_len != WC_AES_BLOCK_SIZE) {
            WOLFSSL_MSG_EX("KDF twostep cmac: got %d, expected %d\n",
                           tag_len, WC_AES_BLOCK_SIZE);
            ret = BUFFER_E;
        }
    }

    #ifdef WOLFSSL_SMALL_STACK
    if (cmac) {
        ForceZero(cmac, sizeof(Cmac));
        WC_FREE_CMAC(cmac, heap);
        cmac = NULL;
    }
    #endif /* WOLFSSL_SMALL_STACK */

    /* step 2: cmac expand with SP 800-108 PRF.
     * If AES-128-CMAC, AES-192-CMAC, or AES-256-CMAC is used in the
     * randomness extraction step, then only AES-128-CMAC is used in the
     * key-expansion step.*/
    if (ret == 0) {
        ret = wc_KDA_KDF_PRF_cmac(Key_kdk, kdk_len, fixedInfo, fixedInfoSz,
                                  output, outputSz, WC_CMAC_AES,
                                  heap, devId);
    }

    /* always force zero the intermediate key derivation key. */
    ForceZero(Key_kdk, sizeof(Key_kdk));
#ifdef WOLFSSL_CHECK_MEM_ZERO
    wc_MemZero_Check(Key_kdk, sizeof(Key_kdk));
#endif

    return ret;
}

/**
 * \brief Performs the KDF PRF as specified in SP800-108r1.
 * At the moment, only AES-CMAC counter mode (section 4.1) is
 * implemented. This implementation uses a 32 bit counter.
 *
 * \param [in]  Kin       The input keying material.
 * \param [in]  KinSz     The size of the input keying material.
 * \param [in]  fixedInfo The fixed information to be included in the KDF.
 * \param [in]  fixedInfo Sz The size of the fixed information.
 * \param [out] Kout      The output keying material.
 * \param [in]  KoutSz    The desired size of the output key.
 * \param [in]  type      The type of cmac.
 * \param [in]  heap      The heap hint.
 * \param [in]  devId     The device id.
 *
 * \return 0 if the KDF operation is successful.
 * \return BAD_FUNC_ARG if the input parameters are invalid.
 * \return negative error code if the KDF operation fails.
 */
int wc_KDA_KDF_PRF_cmac(const byte* Kin, word32 KinSz,
                        const byte* fixedInfo, word32 fixedInfoSz,
                        byte* Kout, word32 KoutSz, CmacType type,
                        void * heap, int devId)
{
    word32 len_rem = KoutSz;
    word32 tag_len = WC_AES_BLOCK_SIZE;
    word32 counter = 1; /* init counter to 1, from SP800-108r1 section 4.1 */
    #ifdef WOLFSSL_SMALL_STACK
    Cmac * cmac = NULL;
    #else
    Cmac   cmac[1];
    #endif /* WOLFSSL_SMALL_STACK */
    byte   counterBuf[4];
    int    ret = 0;
    int    freeRet;

    /* screen out bad args. */
    if (Kin == NULL || Kout == NULL) {
        return BAD_FUNC_ARG;
    }

    if (fixedInfoSz > 0 && fixedInfo == NULL) {
        return BAD_FUNC_ARG;
    }

    if (KoutSz == 0) {
        return BAD_FUNC_ARG;
    }

    /* Only AES-CMAC PRF supported at this time. */
    if (type != WC_CMAC_AES) {
        return BAD_FUNC_ARG;
    }

    #ifdef WOLFSSL_SMALL_STACK
    cmac = WC_ALLOC_CMAC(heap);
    if (cmac == NULL) {
        return MEMORY_E;
    }
    #ifdef WOLFSSL_CHECK_MEM_ZERO
    /* Aes part is checked by wc_AesFree. */
    wc_MemZero_Add("wc_KDA_KDF_PRF_cmac cmac",
        ((unsigned char *)cmac) + sizeof(Aes), sizeof(Cmac) - sizeof(Aes));
    #endif
    #endif

    while (len_rem >= WC_AES_BLOCK_SIZE) {
        int cmac_inited = 0;
        /* cmac in place in block size increments */
        c32toa(counter, counterBuf);
        #ifdef WOLFSSL_DEBUG_KDF
        WOLFSSL_MSG_EX("wc_KDA_KDF_PRF_cmac: in place: "
                       "len_rem = %d, i = %d", len_rem, counter);
        #endif /* WOLFSSL_DEBUG_KDF */

        ret = wc_InitCmac_ex(cmac, Kin, KinSz, WC_CMAC_AES, NULL, heap, devId);

        if (ret == 0) {
            cmac_inited = 1;
            ret = wc_CmacUpdate(cmac, counterBuf, sizeof(counterBuf));
        }

        if (ret == 0 && fixedInfoSz > 0) {
            ret = wc_CmacUpdate(cmac, fixedInfo, fixedInfoSz);
        }

        if (ret == 0) {
            ret = wc_CmacFinalNoFree(cmac, &Kout[KoutSz - len_rem], &tag_len);

            if (tag_len != WC_AES_BLOCK_SIZE) {
                WOLFSSL_MSG_EX("wc_KDA_KDF_PRF_cmac: got %d, expected %d\n",
                               tag_len, WC_AES_BLOCK_SIZE);
                ret = BUFFER_E;
            }
        }

        /* A failed wipe outranks an earlier error. */
        if (cmac_inited) {
            freeRet = wc_CmacFree(cmac);
            if (freeRet != 0)
                ret = freeRet;
        }

        if (ret != 0) { break; }

        len_rem -= WC_AES_BLOCK_SIZE;
        ++counter;
    }

    if (ret == 0 && len_rem) {
        /* cmac the last little bit that wouldn't fit in a block size. */
        byte rem[WC_AES_BLOCK_SIZE];
        int cmac_inited = 0;
        XMEMSET(rem, 0, sizeof(rem));
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Add("wc_KDA_KDF_PRF_cmac rem", rem, sizeof(rem));
    #endif
        c32toa(counter, counterBuf);

        #ifdef WOLFSSL_DEBUG_KDF
        WOLFSSL_MSG_EX("wc_KDA_KDF_PRF_cmac: last little bit: "
                       "len_rem = %d, i = %d", len_rem, counter);
        #endif /* WOLFSSL_DEBUG_KDF */

        ret = wc_InitCmac_ex(cmac, Kin, KinSz, WC_CMAC_AES, NULL, heap, devId);

        if (ret == 0) {
            cmac_inited = 1;
            ret = wc_CmacUpdate(cmac, counterBuf, sizeof(counterBuf));
        }

        if (ret == 0 && fixedInfoSz > 0) {
            ret = wc_CmacUpdate(cmac, fixedInfo, fixedInfoSz);
        }

        if (ret == 0) {
            ret = wc_CmacFinalNoFree(cmac, rem, &tag_len);

            if (tag_len != WC_AES_BLOCK_SIZE) {
                WOLFSSL_MSG_EX("wc_KDA_KDF_PRF_cmac: got %d, expected %d\n",
                               tag_len, WC_AES_BLOCK_SIZE);
                ret = BUFFER_E;
            }
        }

        if (ret == 0) {
            XMEMCPY(&Kout[KoutSz - len_rem], rem, len_rem);
        }

        ForceZero(rem, sizeof(rem));
    #ifdef WOLFSSL_CHECK_MEM_ZERO
        wc_MemZero_Check(rem, sizeof(rem));
    #endif
        if (cmac_inited) {
            freeRet = wc_CmacFree(cmac);
            if (freeRet != 0)
                ret = freeRet;
        }
    }

    #ifdef WOLFSSL_SMALL_STACK
    if (cmac) {
        ForceZero(cmac, sizeof(Cmac));
        WC_FREE_CMAC(cmac, heap);
        cmac = NULL;
    }
    #endif /* WOLFSSL_SMALL_STACK */

    if (ret != 0) {
        ForceZero(Kout, KoutSz);
    }

    return ret;
}
#endif /* HAVE_CMAC_KDF */

#endif /* NO_KDF */
