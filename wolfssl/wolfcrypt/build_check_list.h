/* build_check_list.h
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

/* The wolfCrypt build configuration fingerprint list, used by
 * wolfssl/wolfcrypt/build_check.h. The TLS layer has its own list,
 * wolfssl/build_check_list.h, used by wolfssl/build_check.h.
 *
 * Do not include this file directly. It has no include guard: it is
 * expanded in wc_BuildConfig_Local() to compute the fingerprint, in
 * wolfcrypt/src/logging.c to build the name table behind
 * wc_BuildConfigFeatureName(), wc_BuildConfigSizeName() and
 * wc_BuildConfigMismatchString(), and in tests/api.c to check that no bit
 * or slot is used twice.
 *
 * The includer defines:
 *
 *   WC_BCF(word, bit, NAME)     feature macro NAME is defined
 *   WC_BCF_NO(word, bit, NAME)  feature macro NAME is not defined
 *   WC_BCS(slot, TYPE)          TYPE is available; record sizeof(TYPE)
 *   WC_BCS_NO(slot, TYPE)       TYPE is compiled out; slot stays 0
 *   WC_BCS_UNKNOWN(slot, TYPE)  TYPE exists in this configuration but this
 *                               translation unit cannot see it; record
 *                               WC_BUILD_SIZE_UNKNOWN, which comparisons skip
 *   WC_BCV(slot, MACRO)         MACRO is defined; record its value
 *   WC_BCV_UNKNOWN(slot, MACRO) MACRO is not visible here; record
 *                               WC_BUILD_SIZE_UNKNOWN
 *
 * NAME is only ever stringified, never expanded, so it does not matter what
 * value the macro has. TYPE is stringified and, in WC_BCS, used in
 * sizeof(); WC_BCS_NO and WC_BCS_UNKNOWN must not use it, as the type may
 * not be declared.
 *
 * Each guard must match the conditions under which its type is declared in
 * the public headers (build_check.h includes them): broader fails to compile
 * in some configurations, narrower silently reports 0.
 *
 * Rules:
 *  - List a feature macro when it changes the layout of a public wolfCrypt
 *    struct (in wolfssl/wolfcrypt/), changes which public wolfCrypt APIs
 *    exist or their signatures, or selects the math backend. Macros that
 *    only change naming (OPENSSL_COEXIST, NO_OLD_*_NAMES, ...) are
 *    deliberately not listed.
 *  - A macro that changes only the TLS layer or the OpenSSL compatibility
 *    layer goes in wolfssl/build_check_list.h instead, so that the wolfCrypt
 *    check does not depend on the TLS configuration; one that changes both
 *    goes in both. Nothing here may need a TLS header: build_check.h
 *    includes only wolfCrypt headers, and the CI checker enforces it.
 *  - Each entry gives both branches, so that every bit and slot has a name.
 *  - Bit positions and size slots are append-only: never move or reuse one.
 *    WC_BUILD_FEATURE_WORDS and WC_BUILD_SIZE_COUNT in build_check.h bound
 *    them. Free bits: word 7 bits 9-31. Free slots:
 *    98-127. Beyond those, more need a new field at the end of
 *    wc_BuildConfig and a WC_BUILD_CONFIG_VERSION bump.
 *  - A macro that sets the length of an array in a public struct and that
 *    can be overridden gets a value slot (WC_BCV), so that a change the
 *    struct's padding absorbs is still caught. CI enforces this too.
 *  - CI (.github/scripts/check-build-config-list.py) fails when a public
 *    wolfCrypt struct's layout depends on a macro that nothing here covers.
 *    Fix it by sizing the struct (WC_BCS), adding the macro (WC_BCF), or, if
 *    applications never allocate or read the struct, allowlisting it in
 *    that script with the reason. A size slot is not enough for a macro
 *    whose guarded members are all bitfields, pointers or single scalar
 *    members (byte, int, word32, ...): a struct can be aligned to 16 bytes
 *    or more, so they can fit into its padding without changing the size
 *    while moving the members after them. Such a macro needs a feature bit
 *    too. So does a macro that chooses between definitions of a public
 *    struct, or of a member's typedef, that keep a member inline in one and
 *    point to it in the other (WOLFSSL_ECC_CURVE_STATIC).
 *  - A value slot's macro must reach its final value on both sides: when a
 *    header build_check.h always includes defines it, every header that can
 *    redefine it must be always included too (hash.h for
 *    WC_MAX_BLOCK_SIZE).
 *  - A header that defines or undefines a listed macro itself must be
 *    included by build_check.h, so that the library and the application
 *    see the same value whatever else they include. Where that is not
 *    possible (sp.h), or build_check.h includes the header only in some
 *    configurations while an application may include it in any (sp_int.h,
 *    aes.h, ...), the entry repeats the header's derivation, or records
 *    the bit only where build_check.h includes the header. The CI checker
 *    enforces this.
 */

/* Included without any of the macros defined, the file expands to nothing,
 * so that it compiles standalone; defining only some of them is an error.
 */

#if defined(WC_BCF) || defined(WC_BCF_NO) || defined(WC_BCS) || \
    defined(WC_BCS_NO) || defined(WC_BCS_UNKNOWN) || defined(WC_BCV) || \
    defined(WC_BCV_UNKNOWN)

#if !defined(WC_BCF) || !defined(WC_BCF_NO) || !defined(WC_BCS) || \
    !defined(WC_BCS_NO) || !defined(WC_BCS_UNKNOWN) || !defined(WC_BCV) || \
    !defined(WC_BCV_UNKNOWN)
    #error "wolfcrypt/build_check_list.h: define all of WC_BCF, WC_BCF_NO, WC_BCS*, WC_BCV*"
#endif

/* ---- Math backend and core library behavior ---- */
#ifdef WOLFSSL_SP_MATH
    WC_BCF(0, 0, WOLFSSL_SP_MATH)
#else
    WC_BCF_NO(0, 0, WOLFSSL_SP_MATH)
#endif
#ifdef WOLFSSL_SP_MATH_ALL
    WC_BCF(0, 1, WOLFSSL_SP_MATH_ALL)
#else
    WC_BCF_NO(0, 1, WOLFSSL_SP_MATH_ALL)
#endif
#ifdef USE_FAST_MATH
    WC_BCF(0, 2, USE_FAST_MATH)
#else
    WC_BCF_NO(0, 2, USE_FAST_MATH)
#endif
#ifdef USE_INTEGER_HEAP_MATH
    WC_BCF(0, 3, USE_INTEGER_HEAP_MATH)
#else
    WC_BCF_NO(0, 3, USE_INTEGER_HEAP_MATH)
#endif
#ifdef NO_BIG_INT
    WC_BCF(0, 4, NO_BIG_INT)
#else
    WC_BCF_NO(0, 4, NO_BIG_INT)
#endif
#ifdef WOLFSSL_HAVE_SP_RSA
    WC_BCF(0, 5, WOLFSSL_HAVE_SP_RSA)
#else
    WC_BCF_NO(0, 5, WOLFSSL_HAVE_SP_RSA)
#endif
#ifdef WOLFSSL_HAVE_SP_DH
    WC_BCF(0, 6, WOLFSSL_HAVE_SP_DH)
#else
    WC_BCF_NO(0, 6, WOLFSSL_HAVE_SP_DH)
#endif
/* sp.h, which no public header includes, undefines WOLFSSL_HAVE_SP_ECC
 * without HAVE_ECC; record the value it leaves, whether or not sp.h was
 * included. */
#if defined(WOLFSSL_HAVE_SP_ECC) && defined(HAVE_ECC)
    WC_BCF(0, 7, WOLFSSL_HAVE_SP_ECC)
#else
    WC_BCF_NO(0, 7, WOLFSSL_HAVE_SP_ECC)
#endif
#ifdef WOLFSSL_SP_384
    WC_BCF(0, 8, WOLFSSL_SP_384)
#else
    WC_BCF_NO(0, 8, WOLFSSL_SP_384)
#endif
#ifdef WOLFSSL_SP_521
    WC_BCF(0, 9, WOLFSSL_SP_521)
#else
    WC_BCF_NO(0, 9, WOLFSSL_SP_521)
#endif
#ifdef WOLFSSL_SP_4096
    WC_BCF(0, 10, WOLFSSL_SP_4096)
#else
    WC_BCF_NO(0, 10, WOLFSSL_SP_4096)
#endif
#ifdef WOLFSSL_PUBLIC_MP
    WC_BCF(0, 11, WOLFSSL_PUBLIC_MP)
#else
    WC_BCF_NO(0, 11, WOLFSSL_PUBLIC_MP)
#endif
#ifdef WOLFSSL_SMALL_STACK
    WC_BCF(0, 12, WOLFSSL_SMALL_STACK)
#else
    WC_BCF_NO(0, 12, WOLFSSL_SMALL_STACK)
#endif
#ifdef WOLFSSL_SMALL_STACK_CACHE
    WC_BCF(0, 13, WOLFSSL_SMALL_STACK_CACHE)
#else
    WC_BCF_NO(0, 13, WOLFSSL_SMALL_STACK_CACHE)
#endif
#ifdef WOLFSSL_STATIC_MEMORY
    WC_BCF(0, 14, WOLFSSL_STATIC_MEMORY)
#else
    WC_BCF_NO(0, 14, WOLFSSL_STATIC_MEMORY)
#endif
#ifdef WOLFSSL_NO_MALLOC
    WC_BCF(0, 15, WOLFSSL_NO_MALLOC)
#else
    WC_BCF_NO(0, 15, WOLFSSL_NO_MALLOC)
#endif
#ifdef SINGLE_THREADED
    WC_BCF(0, 16, SINGLE_THREADED)
#else
    WC_BCF_NO(0, 16, SINGLE_THREADED)
#endif
#ifdef WOLF_CRYPTO_CB
    WC_BCF(0, 17, WOLF_CRYPTO_CB)
#else
    WC_BCF_NO(0, 17, WOLF_CRYPTO_CB)
#endif
#ifdef WOLFSSL_ASYNC_CRYPT
    WC_BCF(0, 18, WOLFSSL_ASYNC_CRYPT)
#else
    WC_BCF_NO(0, 18, WOLFSSL_ASYNC_CRYPT)
#endif
#ifdef HAVE_FIPS
    WC_BCF(0, 19, HAVE_FIPS)
#else
    WC_BCF_NO(0, 19, HAVE_FIPS)
#endif
#ifdef WC_RSA_BLINDING
    WC_BCF(0, 20, WC_RSA_BLINDING)
#else
    WC_BCF_NO(0, 20, WC_RSA_BLINDING)
#endif
#ifdef ECC_TIMING_RESISTANT
    WC_BCF(0, 21, ECC_TIMING_RESISTANT)
#else
    WC_BCF_NO(0, 21, ECC_TIMING_RESISTANT)
#endif
#ifdef TFM_TIMING_RESISTANT
    WC_BCF(0, 22, TFM_TIMING_RESISTANT)
#else
    WC_BCF_NO(0, 22, TFM_TIMING_RESISTANT)
#endif
#ifdef WOLF_PRIVATE_KEY_ID
    WC_BCF(0, 23, WOLF_PRIVATE_KEY_ID)
#else
    WC_BCF_NO(0, 23, WOLF_PRIVATE_KEY_ID)
#endif
#ifdef WC_NO_RNG
    WC_BCF(0, 24, WC_NO_RNG)
#else
    WC_BCF_NO(0, 24, WC_NO_RNG)
#endif
#ifdef HAVE_HASHDRBG
    WC_BCF(0, 25, HAVE_HASHDRBG)
#else
    WC_BCF_NO(0, 25, HAVE_HASHDRBG)
#endif
#ifdef WC_RSA_NONBLOCK
    WC_BCF(0, 26, WC_RSA_NONBLOCK)
#else
    WC_BCF_NO(0, 26, WC_RSA_NONBLOCK)
#endif
#ifdef WC_ECC_NONBLOCK
    WC_BCF(0, 27, WC_ECC_NONBLOCK)
#else
    WC_BCF_NO(0, 27, WC_ECC_NONBLOCK)
#endif
#ifdef WOLFSSL_AESNI
    WC_BCF(0, 28, WOLFSSL_AESNI)
#else
    WC_BCF_NO(0, 28, WOLFSSL_AESNI)
#endif
#ifdef WOLFSSL_ARMASM
    WC_BCF(0, 29, WOLFSSL_ARMASM)
#else
    WC_BCF_NO(0, 29, WOLFSSL_ARMASM)
#endif
#ifdef NO_ASN
    WC_BCF(0, 30, NO_ASN)
#else
    WC_BCF_NO(0, 30, NO_ASN)
#endif
#ifdef NO_CODING
    WC_BCF(0, 31, NO_CODING)
#else
    WC_BCF_NO(0, 31, NO_CODING)
#endif

/* ---- Algorithms ---- */
#ifdef NO_RSA
    WC_BCF(1, 0, NO_RSA)
#else
    WC_BCF_NO(1, 0, NO_RSA)
#endif
#ifdef WC_RSA_PSS
    WC_BCF(1, 1, WC_RSA_PSS)
#else
    WC_BCF_NO(1, 1, WC_RSA_PSS)
#endif
#ifdef WOLFSSL_RSA_PUBLIC_ONLY
    WC_BCF(1, 2, WOLFSSL_RSA_PUBLIC_ONLY)
#else
    WC_BCF_NO(1, 2, WOLFSSL_RSA_PUBLIC_ONLY)
#endif
#ifdef NO_DH
    WC_BCF(1, 3, NO_DH)
#else
    WC_BCF_NO(1, 3, NO_DH)
#endif
#ifdef HAVE_ECC
    WC_BCF(1, 4, HAVE_ECC)
#else
    WC_BCF_NO(1, 4, HAVE_ECC)
#endif
#ifdef NO_AES
    WC_BCF(1, 5, NO_AES)
#else
    WC_BCF_NO(1, 5, NO_AES)
#endif
#ifdef HAVE_AESGCM
    WC_BCF(1, 6, HAVE_AESGCM)
#else
    WC_BCF_NO(1, 6, HAVE_AESGCM)
#endif
#ifdef HAVE_AESCCM
    WC_BCF(1, 7, HAVE_AESCCM)
#else
    WC_BCF_NO(1, 7, HAVE_AESCCM)
#endif
#ifdef WOLFSSL_AES_COUNTER
    WC_BCF(1, 8, WOLFSSL_AES_COUNTER)
#else
    WC_BCF_NO(1, 8, WOLFSSL_AES_COUNTER)
#endif
#ifdef WOLFSSL_AES_XTS
    WC_BCF(1, 9, WOLFSSL_AES_XTS)
#else
    WC_BCF_NO(1, 9, WOLFSSL_AES_XTS)
#endif
#ifdef WOLFSSL_AES_DIRECT
    WC_BCF(1, 10, WOLFSSL_AES_DIRECT)
#else
    WC_BCF_NO(1, 10, WOLFSSL_AES_DIRECT)
#endif
#ifdef WOLFSSL_AES_CFB
    WC_BCF(1, 11, WOLFSSL_AES_CFB)
#else
    WC_BCF_NO(1, 11, WOLFSSL_AES_CFB)
#endif
#ifdef WOLFSSL_AES_OFB
    WC_BCF(1, 12, WOLFSSL_AES_OFB)
#else
    WC_BCF_NO(1, 12, WOLFSSL_AES_OFB)
#endif
#ifdef NO_SHA
    WC_BCF(1, 13, NO_SHA)
#else
    WC_BCF_NO(1, 13, NO_SHA)
#endif
#ifdef NO_SHA256
    WC_BCF(1, 14, NO_SHA256)
#else
    WC_BCF_NO(1, 14, NO_SHA256)
#endif
#ifdef WOLFSSL_SHA224
    WC_BCF(1, 15, WOLFSSL_SHA224)
#else
    WC_BCF_NO(1, 15, WOLFSSL_SHA224)
#endif
#ifdef WOLFSSL_SHA384
    WC_BCF(1, 16, WOLFSSL_SHA384)
#else
    WC_BCF_NO(1, 16, WOLFSSL_SHA384)
#endif
#ifdef WOLFSSL_SHA512
    WC_BCF(1, 17, WOLFSSL_SHA512)
#else
    WC_BCF_NO(1, 17, WOLFSSL_SHA512)
#endif
#ifdef WOLFSSL_SHA3
    WC_BCF(1, 18, WOLFSSL_SHA3)
#else
    WC_BCF_NO(1, 18, WOLFSSL_SHA3)
#endif
#ifdef NO_MD5
    WC_BCF(1, 19, NO_MD5)
#else
    WC_BCF_NO(1, 19, NO_MD5)
#endif
#ifdef NO_HMAC
    WC_BCF(1, 20, NO_HMAC)
#else
    WC_BCF_NO(1, 20, NO_HMAC)
#endif
#ifdef NO_DES3
    WC_BCF(1, 21, NO_DES3)
#else
    WC_BCF_NO(1, 21, NO_DES3)
#endif
#ifdef HAVE_CHACHA
    WC_BCF(1, 22, HAVE_CHACHA)
#else
    WC_BCF_NO(1, 22, HAVE_CHACHA)
#endif
#ifdef HAVE_POLY1305
    WC_BCF(1, 23, HAVE_POLY1305)
#else
    WC_BCF_NO(1, 23, HAVE_POLY1305)
#endif
#ifdef HAVE_CURVE25519
    WC_BCF(1, 24, HAVE_CURVE25519)
#else
    WC_BCF_NO(1, 24, HAVE_CURVE25519)
#endif
#ifdef HAVE_ED25519
    WC_BCF(1, 25, HAVE_ED25519)
#else
    WC_BCF_NO(1, 25, HAVE_ED25519)
#endif
#ifdef HAVE_CURVE448
    WC_BCF(1, 26, HAVE_CURVE448)
#else
    WC_BCF_NO(1, 26, HAVE_CURVE448)
#endif
#ifdef HAVE_ED448
    WC_BCF(1, 27, HAVE_ED448)
#else
    WC_BCF_NO(1, 27, HAVE_ED448)
#endif
#ifdef WOLFSSL_HAVE_MLKEM
    WC_BCF(1, 28, WOLFSSL_HAVE_MLKEM)
#else
    WC_BCF_NO(1, 28, WOLFSSL_HAVE_MLKEM)
#endif
#if defined(WOLFSSL_HAVE_MLDSA) || defined(HAVE_DILITHIUM)
    WC_BCF(1, 29, WOLFSSL_HAVE_MLDSA)
#else
    WC_BCF_NO(1, 29, WOLFSSL_HAVE_MLDSA)
#endif
#ifdef WOLFSSL_CMAC
    WC_BCF(1, 30, WOLFSSL_CMAC)
#else
    WC_BCF_NO(1, 30, WOLFSSL_CMAC)
#endif
#ifdef HAVE_HKDF
    WC_BCF(1, 31, HAVE_HKDF)
#else
    WC_BCF_NO(1, 31, HAVE_HKDF)
#endif

/* ---- TLS library layer ---- */
#ifdef OPENSSL_EXTRA
    WC_BCF(2, 0, OPENSSL_EXTRA)
#else
    WC_BCF_NO(2, 0, OPENSSL_EXTRA)
#endif
#ifdef OPENSSL_EXTRA_X509_SMALL
    WC_BCF(2, 1, OPENSSL_EXTRA_X509_SMALL)
#else
    WC_BCF_NO(2, 1, OPENSSL_EXTRA_X509_SMALL)
#endif
#ifdef OPENSSL_ALL
    WC_BCF(2, 2, OPENSSL_ALL)
#else
    WC_BCF_NO(2, 2, OPENSSL_ALL)
#endif
#ifdef NO_FILESYSTEM
    WC_BCF(2, 3, NO_FILESYSTEM)
#else
    WC_BCF_NO(2, 3, NO_FILESYSTEM)
#endif
#ifdef HAVE_PK_CALLBACKS
    WC_BCF(2, 4, HAVE_PK_CALLBACKS)
#else
    WC_BCF_NO(2, 4, HAVE_PK_CALLBACKS)
#endif
#ifdef HAVE_SECRET_CALLBACK
    WC_BCF(2, 5, HAVE_SECRET_CALLBACK)
#else
    WC_BCF_NO(2, 5, HAVE_SECRET_CALLBACK)
#endif
#ifdef SESSION_CERTS
    WC_BCF(2, 6, SESSION_CERTS)
#else
    WC_BCF_NO(2, 6, SESSION_CERTS)
#endif

/* ---- TLS extensions and PKI ---- */
#ifdef HAVE_OCSP
    WC_BCF(2, 7, HAVE_OCSP)
#else
    WC_BCF_NO(2, 7, HAVE_OCSP)
#endif
#ifdef HAVE_CRL
    WC_BCF(2, 8, HAVE_CRL)
#else
    WC_BCF_NO(2, 8, HAVE_CRL)
#endif
#ifdef WOLFSSL_KEY_GEN
    WC_BCF(2, 9, WOLFSSL_KEY_GEN)
#else
    WC_BCF_NO(2, 9, WOLFSSL_KEY_GEN)
#endif
#ifdef WOLFSSL_CERT_GEN
    WC_BCF(2, 10, WOLFSSL_CERT_GEN)
#else
    WC_BCF_NO(2, 10, WOLFSSL_CERT_GEN)
#endif
#ifdef WOLFSSL_CERT_REQ
    WC_BCF(2, 11, WOLFSSL_CERT_REQ)
#else
    WC_BCF_NO(2, 11, WOLFSSL_CERT_REQ)
#endif
#ifdef WOLFSSL_CERT_EXT
    WC_BCF(2, 12, WOLFSSL_CERT_EXT)
#else
    WC_BCF_NO(2, 12, WOLFSSL_CERT_EXT)
#endif
#ifdef HAVE_PKCS7
    WC_BCF(2, 13, HAVE_PKCS7)
#else
    WC_BCF_NO(2, 13, HAVE_PKCS7)
#endif
#ifdef HAVE_PKCS12
    WC_BCF(2, 14, HAVE_PKCS12)
#else
    WC_BCF_NO(2, 14, HAVE_PKCS12)
#endif
#ifdef NO_PWDBASED
    WC_BCF(2, 15, NO_PWDBASED)
#else
    WC_BCF_NO(2, 15, NO_PWDBASED)
#endif

/* ---- More algorithms ---- */
#ifdef HAVE_ARIA
    WC_BCF(2, 16, HAVE_ARIA)
#else
    WC_BCF_NO(2, 16, HAVE_ARIA)
#endif
#ifdef HAVE_CAMELLIA
    WC_BCF(2, 17, HAVE_CAMELLIA)
#else
    WC_BCF_NO(2, 17, HAVE_CAMELLIA)
#endif
#ifdef WOLFSSL_SM2
    WC_BCF(2, 18, WOLFSSL_SM2)
#else
    WC_BCF_NO(2, 18, WOLFSSL_SM2)
#endif
#ifdef WOLFSSL_SM3
    WC_BCF(2, 19, WOLFSSL_SM3)
#else
    WC_BCF_NO(2, 19, WOLFSSL_SM3)
#endif
#ifdef WOLFSSL_SM4
    WC_BCF(2, 20, WOLFSSL_SM4)
#else
    WC_BCF_NO(2, 20, WOLFSSL_SM4)
#endif
#ifdef WOLFSSL_HAVE_SLHDSA
    WC_BCF(2, 21, WOLFSSL_HAVE_SLHDSA)
#else
    WC_BCF_NO(2, 21, WOLFSSL_HAVE_SLHDSA)
#endif
#ifdef WOLFSSL_HAVE_LMS
    WC_BCF(2, 22, WOLFSSL_HAVE_LMS)
#else
    WC_BCF_NO(2, 22, WOLFSSL_HAVE_LMS)
#endif
#ifdef WOLFSSL_HAVE_XMSS
    WC_BCF(2, 23, WOLFSSL_HAVE_XMSS)
#else
    WC_BCF_NO(2, 23, WOLFSSL_HAVE_XMSS)
#endif
#ifdef HAVE_FALCON
    WC_BCF(2, 24, HAVE_FALCON)
#else
    WC_BCF_NO(2, 24, HAVE_FALCON)
#endif
#ifdef WOLFSSL_HAVE_FRODOKEM
    WC_BCF(2, 25, WOLFSSL_HAVE_FRODOKEM)
#else
    WC_BCF_NO(2, 25, WOLFSSL_HAVE_FRODOKEM)
#endif
#ifdef HAVE_BLAKE2B
    WC_BCF(2, 26, HAVE_BLAKE2B)
#else
    WC_BCF_NO(2, 26, HAVE_BLAKE2B)
#endif
#ifdef HAVE_BLAKE2S
    WC_BCF(2, 27, HAVE_BLAKE2S)
#else
    WC_BCF_NO(2, 27, HAVE_BLAKE2S)
#endif
#ifdef WOLFSSL_RIPEMD
    WC_BCF(2, 28, WOLFSSL_RIPEMD)
#else
    WC_BCF_NO(2, 28, WOLFSSL_RIPEMD)
#endif
#ifdef WOLFSSL_SHAKE128
    WC_BCF(2, 29, WOLFSSL_SHAKE128)
#else
    WC_BCF_NO(2, 29, WOLFSSL_SHAKE128)
#endif
#ifdef WOLFSSL_SHAKE256
    WC_BCF(2, 30, WOLFSSL_SHAKE256)
#else
    WC_BCF_NO(2, 30, WOLFSSL_SHAKE256)
#endif
#ifdef HAVE_XCHACHA
    WC_BCF(2, 31, HAVE_XCHACHA)
#else
    WC_BCF_NO(2, 31, HAVE_XCHACHA)
#endif
#ifdef WOLFSSL_AES_SIV
    WC_BCF(3, 0, WOLFSSL_AES_SIV)
#else
    WC_BCF_NO(3, 0, WOLFSSL_AES_SIV)
#endif
#ifdef WOLFSSL_AES_EAX
    WC_BCF(3, 1, WOLFSSL_AES_EAX)
#else
    WC_BCF_NO(3, 1, WOLFSSL_AES_EAX)
#endif
#ifdef HAVE_AES_KEYWRAP
    WC_BCF(3, 2, HAVE_AES_KEYWRAP)
#else
    WC_BCF_NO(3, 2, HAVE_AES_KEYWRAP)
#endif
#ifdef HAVE_AES_ECB
    WC_BCF(3, 3, HAVE_AES_ECB)
#else
    WC_BCF_NO(3, 3, HAVE_AES_ECB)
#endif
#ifdef WOLFSSL_AESGCM_STREAM
    WC_BCF(3, 4, WOLFSSL_AESGCM_STREAM)
#else
    WC_BCF_NO(3, 4, WOLFSSL_AESGCM_STREAM)
#endif
#ifdef NO_DSA
    WC_BCF(3, 5, NO_DSA)
#else
    WC_BCF_NO(3, 5, NO_DSA)
#endif
#ifdef NO_RC4
    WC_BCF(3, 6, NO_RC4)
#else
    WC_BCF_NO(3, 6, NO_RC4)
#endif
#ifdef NO_MD4
    WC_BCF(3, 7, NO_MD4)
#else
    WC_BCF_NO(3, 7, NO_MD4)
#endif
#ifdef WOLFSSL_MD2
    WC_BCF(3, 8, WOLFSSL_MD2)
#else
    WC_BCF_NO(3, 8, WOLFSSL_MD2)
#endif
#ifdef HAVE_ECC_ENCRYPT
    WC_BCF(3, 9, HAVE_ECC_ENCRYPT)
#else
    WC_BCF_NO(3, 9, HAVE_ECC_ENCRYPT)
#endif
#ifdef HAVE_COMP_KEY
    WC_BCF(3, 10, HAVE_COMP_KEY)
#else
    WC_BCF_NO(3, 10, HAVE_COMP_KEY)
#endif
#ifdef WOLFSSL_CUSTOM_CURVES
    WC_BCF(3, 11, WOLFSSL_CUSTOM_CURVES)
#else
    WC_BCF_NO(3, 11, WOLFSSL_CUSTOM_CURVES)
#endif
#ifdef HAVE_X963_KDF
    WC_BCF(3, 12, HAVE_X963_KDF)
#else
    WC_BCF_NO(3, 12, HAVE_X963_KDF)
#endif
#ifdef WC_SRTP_KDF
    WC_BCF(3, 13, WC_SRTP_KDF)
#else
    WC_BCF_NO(3, 13, WC_SRTP_KDF)
#endif
#ifdef WOLFSSL_SIPHASH
    WC_BCF(3, 14, WOLFSSL_SIPHASH)
#else
    WC_BCF_NO(3, 14, WOLFSSL_SIPHASH)
#endif
#ifdef HAVE_HPKE
    WC_BCF(3, 15, HAVE_HPKE)
#else
    WC_BCF_NO(3, 15, HAVE_HPKE)
#endif

/* ---- More TLS, PKI and platform ---- */
#ifdef HAVE_ECH
    WC_BCF(3, 16, HAVE_ECH)
#else
    WC_BCF_NO(3, 16, HAVE_ECH)
#endif
#ifdef HAVE_RPK
    WC_BCF(3, 17, HAVE_RPK)
#else
    WC_BCF_NO(3, 17, HAVE_RPK)
#endif
#ifdef WOLFSSL_DUAL_ALG_CERTS
    WC_BCF(3, 18, WOLFSSL_DUAL_ALG_CERTS)
#else
    WC_BCF_NO(3, 18, WOLFSSL_DUAL_ALG_CERTS)
#endif
#ifdef HAVE_FFDHE
    WC_BCF(3, 19, HAVE_FFDHE)
#else
    WC_BCF_NO(3, 19, HAVE_FFDHE)
#endif
#ifdef WOLFSSL_WPAS_SMALL
    WC_BCF(3, 20, WOLFSSL_WPAS_SMALL)
#else
    WC_BCF_NO(3, 20, WOLFSSL_WPAS_SMALL)
#endif
#ifdef HAVE_CURL
    WC_BCF(3, 21, HAVE_CURL)
#else
    WC_BCF_NO(3, 21, HAVE_CURL)
#endif
#ifdef WOLFSSL_ENCRYPTED_KEYS
    WC_BCF(3, 22, WOLFSSL_ENCRYPTED_KEYS)
#else
    WC_BCF_NO(3, 22, WOLFSSL_ENCRYPTED_KEYS)
#endif
#ifdef WOLFSSL_CERT_NAME_ALL
    WC_BCF(3, 23, WOLFSSL_CERT_NAME_ALL)
#else
    WC_BCF_NO(3, 23, WOLFSSL_CERT_NAME_ALL)
#endif
#ifdef WOLFSSL_CUSTOM_OID
    WC_BCF(3, 24, WOLFSSL_CUSTOM_OID)
#else
    WC_BCF_NO(3, 24, WOLFSSL_CUSTOM_OID)
#endif
#ifdef HAVE_PKCS8
    WC_BCF(3, 25, HAVE_PKCS8)
#else
    WC_BCF_NO(3, 25, HAVE_PKCS8)
#endif
#ifdef HAVE_OCSP_RESPONDER
    WC_BCF(3, 26, HAVE_OCSP_RESPONDER)
#else
    WC_BCF_NO(3, 26, HAVE_OCSP_RESPONDER)
#endif
#ifdef NO_CERTS
    WC_BCF(3, 27, NO_CERTS)
#else
    WC_BCF_NO(3, 27, NO_CERTS)
#endif
#ifdef WOLFSSL_ACERT
    WC_BCF(3, 28, WOLFSSL_ACERT)
#else
    WC_BCF_NO(3, 28, WOLFSSL_ACERT)
#endif
#ifdef HAVE_PKCS11
    WC_BCF(3, 29, HAVE_PKCS11)
#else
    WC_BCF_NO(3, 29, HAVE_PKCS11)
#endif
#ifdef WOLFSSL_ATOMIC_OPS
    WC_BCF(3, 30, WOLFSSL_ATOMIC_OPS)
#else
    WC_BCF_NO(3, 30, WOLFSSL_ATOMIC_OPS)
#endif
#ifdef HAVE_THREAD_LS
    WC_BCF(3, 31, HAVE_THREAD_LS)
#else
    WC_BCF_NO(3, 31, HAVE_THREAD_LS)
#endif
#ifdef WC_RNG_SEED_CB
    WC_BCF(4, 0, WC_RNG_SEED_CB)
#else
    WC_BCF_NO(4, 0, WC_RNG_SEED_CB)
#endif
#ifdef WOLFSSL_TSP
    WC_BCF(4, 1, WOLFSSL_TSP)
#else
    WC_BCF_NO(4, 1, WOLFSSL_TSP)
#endif

/* ---- Macros that guard only bitfields or single bytes in sized
 * structs. Such a member can fit into existing padding, so the
 * struct's size does not change and only a feature bit tells the
 * builds apart. ---- */
#ifdef IGNORE_NAME_CONSTRAINTS
    WC_BCF(4, 2, IGNORE_NAME_CONSTRAINTS)
#else
    WC_BCF_NO(4, 2, IGNORE_NAME_CONSTRAINTS)
#endif
#ifdef IGNORE_NETSCAPE_CERT_TYPE
    WC_BCF(4, 3, IGNORE_NETSCAPE_CERT_TYPE)
#else
    WC_BCF_NO(4, 3, IGNORE_NETSCAPE_CERT_TYPE)
#endif
#ifdef USE_INTEL_SPEEDUP
    WC_BCF(4, 4, USE_INTEL_SPEEDUP)
#else
    WC_BCF_NO(4, 4, USE_INTEL_SPEEDUP)
#endif
#ifdef WC_SLHDSA_NEED_SHA512
    WC_BCF(4, 5, WC_SLHDSA_NEED_SHA512)
#else
    WC_BCF_NO(4, 5, WC_SLHDSA_NEED_SHA512)
#endif
#ifdef WOLFSSL_AKID_NAME
    WC_BCF(4, 6, WOLFSSL_AKID_NAME)
#else
    WC_BCF_NO(4, 6, WOLFSSL_AKID_NAME)
#endif
#ifdef WOLFSSL_ALLOW_ENCODING_CA_FALSE
    WC_BCF(4, 7, WOLFSSL_ALLOW_ENCODING_CA_FALSE)
#else
    WC_BCF_NO(4, 7, WOLFSSL_ALLOW_ENCODING_CA_FALSE)
#endif
#ifdef WOLFSSL_ALT_NAMES
    WC_BCF(4, 8, WOLFSSL_ALT_NAMES)
#else
    WC_BCF_NO(4, 8, WOLFSSL_ALT_NAMES)
#endif
/* aes.h derives it; build_check.h includes aes.h only without NO_AES. */
#if defined(WOLFSSL_ARM32_AES_HW_FLAGS) || \
    (defined(WOLFSSL_ARMASM) && !defined(__aarch64__) && \
     !defined(WOLFSSL_ARMASM_THUMB2) && \
     !defined(WOLFSSL_ARMASM_NO_HW_CRYPTO) && \
     !defined(WOLFSSL_ARMASM_NO_BASE_IMPL))
    WC_BCF(4, 9, WOLFSSL_ARM32_AES_HW_FLAGS)
#else
    WC_BCF_NO(4, 9, WOLFSSL_ARM32_AES_HW_FLAGS)
#endif
#ifdef WOLFSSL_ARMASM_NO_HW_CRYPTO
    WC_BCF(4, 10, WOLFSSL_ARMASM_NO_HW_CRYPTO)
#else
    WC_BCF_NO(4, 10, WOLFSSL_ARMASM_NO_HW_CRYPTO)
#endif
#ifdef WOLFSSL_CHACHA20_POLY1305_FUSED
    WC_BCF(4, 11, WOLFSSL_CHACHA20_POLY1305_FUSED)
#else
    WC_BCF_NO(4, 11, WOLFSSL_CHACHA20_POLY1305_FUSED)
#endif
#ifdef WOLFSSL_CHACHA20_POLY1305_FUSED_IFMA
    WC_BCF(4, 12, WOLFSSL_CHACHA20_POLY1305_FUSED_IFMA)
#else
    WC_BCF_NO(4, 12, WOLFSSL_CHACHA20_POLY1305_FUSED_IFMA)
#endif
#ifdef WOLFSSL_LMS_NO_SIG_CACHE
    WC_BCF(4, 13, WOLFSSL_LMS_NO_SIG_CACHE)
#else
    WC_BCF_NO(4, 13, WOLFSSL_LMS_NO_SIG_CACHE)
#endif
#ifdef WOLFSSL_LMS_VERIFY_ONLY
    WC_BCF(4, 14, WOLFSSL_LMS_VERIFY_ONLY)
#else
    WC_BCF_NO(4, 14, WOLFSSL_LMS_VERIFY_ONLY)
#endif
#ifdef WOLFSSL_MICROCHIP_TA100
    WC_BCF(4, 15, WOLFSSL_MICROCHIP_TA100)
#else
    WC_BCF_NO(4, 15, WOLFSSL_MICROCHIP_TA100)
#endif
#if defined(WOLFSSL_MLDSA_ASSIGN_KEY) || \
    (!defined(WOLFSSL_NO_DILITHIUM_LEGACY_GATES) && \
     defined(WOLFSSL_DILITHIUM_ASSIGN_KEY))
    WC_BCF(4, 16, WOLFSSL_MLDSA_ASSIGN_KEY)
#else
    WC_BCF_NO(4, 16, WOLFSSL_MLDSA_ASSIGN_KEY)
#endif
/* dilithium.h maps the legacy WOLFSSL_DILITHIUM_* names. */
#if defined(WOLFSSL_MLDSA_DYNAMIC_KEYS) || \
    (!defined(WOLFSSL_NO_DILITHIUM_LEGACY_GATES) && \
     defined(WOLFSSL_DILITHIUM_DYNAMIC_KEYS))
    WC_BCF(4, 17, WOLFSSL_MLDSA_DYNAMIC_KEYS)
#else
    WC_BCF_NO(4, 17, WOLFSSL_MLDSA_DYNAMIC_KEYS)
#endif
#ifdef WOLFSSL_RENESAS_FSPSM_TLS
    WC_BCF(4, 18, WOLFSSL_RENESAS_FSPSM_TLS)
#else
    WC_BCF_NO(4, 18, WOLFSSL_RENESAS_FSPSM_TLS)
#endif
#ifdef WOLFSSL_RENESAS_TSIP
    WC_BCF(4, 19, WOLFSSL_RENESAS_TSIP)
#else
    WC_BCF_NO(4, 19, WOLFSSL_RENESAS_TSIP)
#endif
#ifdef WOLFSSL_RSA_VERIFY_INLINE
    WC_BCF(4, 20, WOLFSSL_RSA_VERIFY_INLINE)
#else
    WC_BCF_NO(4, 20, WOLFSSL_RSA_VERIFY_INLINE)
#endif
#ifdef WOLFSSL_RSA_VERIFY_ONLY
    WC_BCF(4, 21, WOLFSSL_RSA_VERIFY_ONLY)
#else
    WC_BCF_NO(4, 21, WOLFSSL_RSA_VERIFY_ONLY)
#endif
#ifdef WOLFSSL_SE050
    WC_BCF(4, 22, WOLFSSL_SE050)
#else
    WC_BCF_NO(4, 22, WOLFSSL_SE050)
#endif
#ifdef WOLFSSL_SEP
    WC_BCF(4, 23, WOLFSSL_SEP)
#else
    WC_BCF_NO(4, 23, WOLFSSL_SEP)
#endif
#ifdef WOLFSSL_SM4_CCM
    WC_BCF(4, 24, WOLFSSL_SM4_CCM)
#else
    WC_BCF_NO(4, 24, WOLFSSL_SM4_CCM)
#endif
#ifdef WOLFSSL_SM4_GCM
    WC_BCF(4, 25, WOLFSSL_SM4_GCM)
#else
    WC_BCF_NO(4, 25, WOLFSSL_SM4_GCM)
#endif
#ifdef WOLFSSL_SUBJ_DIR_ATTR
    WC_BCF(4, 26, WOLFSSL_SUBJ_DIR_ATTR)
#else
    WC_BCF_NO(4, 26, WOLFSSL_SUBJ_DIR_ATTR)
#endif
#ifdef WOLFSSL_SUBJ_INFO_ACC
    WC_BCF(4, 27, WOLFSSL_SUBJ_INFO_ACC)
#else
    WC_BCF_NO(4, 27, WOLFSSL_SUBJ_INFO_ACC)
#endif
#ifdef WOLFSSL_WOLFSSH
    WC_BCF(4, 28, WOLFSSL_WOLFSSH)
#else
    WC_BCF_NO(4, 28, WOLFSSL_WOLFSSH)
#endif

/* ---- Macros guarding members narrower than 8 bytes (int, word32,
 * ...), which can sit in padding before an 8-byte-aligned member
 * without changing sizeof() but move the members after them. ---- */
#ifdef ALT_ECC_SIZE
    WC_BCF(4, 29, ALT_ECC_SIZE)
#else
    WC_BCF_NO(4, 29, ALT_ECC_SIZE)
#endif
#ifdef HAVE_CAVIUM_OCTEON_SYNC
    WC_BCF(4, 30, HAVE_CAVIUM_OCTEON_SYNC)
#else
    WC_BCF_NO(4, 30, HAVE_CAVIUM_OCTEON_SYNC)
#endif
#ifdef HAVE_GETPID
    WC_BCF(4, 31, HAVE_GETPID)
#else
    WC_BCF_NO(4, 31, HAVE_GETPID)
#endif
#ifdef HAVE_WOLF_BIGINT
    WC_BCF(5, 0, HAVE_WOLF_BIGINT)
#else
    WC_BCF_NO(5, 0, HAVE_WOLF_BIGINT)
#endif
#ifdef WC_ASN_NO_HEAP
    WC_BCF(5, 1, WC_ASN_NO_HEAP)
#else
    WC_BCF_NO(5, 1, WC_ASN_NO_HEAP)
#endif
#ifdef WC_RNG_BANK_HAVE_INST_OP_GATE
    WC_BCF(5, 2, WC_RNG_BANK_HAVE_INST_OP_GATE)
#else
    WC_BCF_NO(5, 2, WC_RNG_BANK_HAVE_INST_OP_GATE)
#endif
#ifdef WC_RNG_DEBUG_STATS
    WC_BCF(5, 3, WC_RNG_DEBUG_STATS)
#else
    WC_BCF_NO(5, 3, WC_RNG_DEBUG_STATS)
#endif
#ifdef WC_RNG_HAVE_AUTO_LOCK
    WC_BCF(5, 4, WC_RNG_HAVE_AUTO_LOCK)
#else
    WC_BCF_NO(5, 4, WC_RNG_HAVE_AUTO_LOCK)
#endif
#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    WC_BCF(5, 5, WC_RNG_HAVE_ENTROPY_EPOCH)
#else
    WC_BCF_NO(5, 5, WC_RNG_HAVE_ENTROPY_EPOCH)
#endif
#ifdef WC_RNG_HAVE_LOCK
    WC_BCF(5, 6, WC_RNG_HAVE_LOCK)
#else
    WC_BCF_NO(5, 6, WC_RNG_HAVE_LOCK)
#endif
#ifdef WC_RNG_HAVE_LOCK_FULL_MUTEX
    WC_BCF(5, 7, WC_RNG_HAVE_LOCK_FULL_MUTEX)
#else
    WC_BCF_NO(5, 7, WC_RNG_HAVE_LOCK_FULL_MUTEX)
#endif
#ifdef WC_RNG_HAVE_NEXT_SEED
    WC_BCF(5, 8, WC_RNG_HAVE_NEXT_SEED)
#else
    WC_BCF_NO(5, 8, WC_RNG_HAVE_NEXT_SEED)
#endif
#ifdef WC_RNG_HAVE_RBGC
    WC_BCF(5, 9, WC_RNG_HAVE_RBGC)
#else
    WC_BCF_NO(5, 9, WC_RNG_HAVE_RBGC)
#endif
#ifdef WC_RNG_LOCK_ATFORK
    WC_BCF(5, 10, WC_RNG_LOCK_ATFORK)
#else
    WC_BCF_NO(5, 10, WC_RNG_LOCK_ATFORK)
#endif
#ifdef WC_RSA_NONBLOCK_TIME
    WC_BCF(5, 11, WC_RSA_NONBLOCK_TIME)
#else
    WC_BCF_NO(5, 11, WC_RSA_NONBLOCK_TIME)
#endif
#ifdef WOLFSSL_AES_CTS
    WC_BCF(5, 12, WOLFSSL_AES_CTS)
#else
    WC_BCF_NO(5, 12, WOLFSSL_AES_CTS)
#endif
#ifdef WOLFSSL_AFALG_XILINX_RSA
    WC_BCF(5, 13, WOLFSSL_AFALG_XILINX_RSA)
#else
    WC_BCF_NO(5, 13, WOLFSSL_AFALG_XILINX_RSA)
#endif
#ifdef WOLFSSL_APACHE_HTTPD
    WC_BCF(5, 14, WOLFSSL_APACHE_HTTPD)
#else
    WC_BCF_NO(5, 14, WOLFSSL_APACHE_HTTPD)
#endif
#ifdef WOLFSSL_CAAM
    WC_BCF(5, 15, WOLFSSL_CAAM)
#else
    WC_BCF_NO(5, 15, WOLFSSL_CAAM)
#endif
#ifdef WOLFSSL_ECDSA_DETERMINISTIC_K
    WC_BCF(5, 16, WOLFSSL_ECDSA_DETERMINISTIC_K)
#else
    WC_BCF_NO(5, 16, WOLFSSL_ECDSA_DETERMINISTIC_K)
#endif
#ifdef WOLFSSL_ECDSA_DETERMINISTIC_K_VARIANT
    WC_BCF(5, 17, WOLFSSL_ECDSA_DETERMINISTIC_K_VARIANT)
#else
    WC_BCF_NO(5, 17, WOLFSSL_ECDSA_DETERMINISTIC_K_VARIANT)
#endif
#ifdef WOLFSSL_FPKI
    WC_BCF(5, 18, WOLFSSL_FPKI)
#else
    WC_BCF_NO(5, 18, WOLFSSL_FPKI)
#endif
#ifdef WOLFSSL_HASH_FLAGS
    WC_BCF(5, 19, WOLFSSL_HASH_FLAGS)
#else
    WC_BCF_NO(5, 19, WOLFSSL_HASH_FLAGS)
#endif
#ifdef WOLFSSL_MAXQ10XX_TLS
    WC_BCF(5, 20, WOLFSSL_MAXQ10XX_TLS)
#else
    WC_BCF_NO(5, 20, WOLFSSL_MAXQ10XX_TLS)
#endif
#ifdef WOLFSSL_MLKEM_DYNAMIC_KEYS
    WC_BCF(5, 21, WOLFSSL_MLKEM_DYNAMIC_KEYS)
#else
    WC_BCF_NO(5, 21, WOLFSSL_MLKEM_DYNAMIC_KEYS)
#endif
#ifdef WOLFSSL_NO_GETPID
    WC_BCF(5, 22, WOLFSSL_NO_GETPID)
#else
    WC_BCF_NO(5, 22, WOLFSSL_NO_GETPID)
#endif
#ifdef WOLFSSL_PUF_TEST
    WC_BCF(5, 23, WOLFSSL_PUF_TEST)
#else
    WC_BCF_NO(5, 23, WOLFSSL_PUF_TEST)
#endif
#ifdef WOLFSSL_SHA512_HASHTYPE
    WC_BCF(5, 24, WOLFSSL_SHA512_HASHTYPE)
#else
    WC_BCF_NO(5, 24, WOLFSSL_SHA512_HASHTYPE)
#endif
#ifdef WOLFSSL_SP_FAST_MODEXP
    WC_BCF(5, 25, WOLFSSL_SP_FAST_MODEXP)
#else
    WC_BCF_NO(5, 25, WOLFSSL_SP_FAST_MODEXP)
#endif
/* sp_int.h defines it with OPENSSL_EXTRA and ASN, but build_check.h only
 * reaches sp_int.h in SP math builds. */
#if defined(WOLFSSL_SP_INT_NEGATIVE) || \
    (defined(OPENSSL_EXTRA) && !defined(NO_ASN))
    WC_BCF(5, 26, WOLFSSL_SP_INT_NEGATIVE)
#else
    WC_BCF_NO(5, 26, WOLFSSL_SP_INT_NEGATIVE)
#endif
#ifdef WOLFSSL_SP_NONBLOCK
    WC_BCF(5, 27, WOLFSSL_SP_NONBLOCK)
#else
    WC_BCF_NO(5, 27, WOLFSSL_SP_NONBLOCK)
#endif
#ifdef WOLFSSL_SP_SMALL
    WC_BCF(5, 28, WOLFSSL_SP_SMALL)
#else
    WC_BCF_NO(5, 28, WOLFSSL_SP_SMALL)
#endif
#ifdef WOLF_CRYPTO_CB_SHAKE_XOF
    WC_BCF(5, 29, WOLF_CRYPTO_CB_SHAKE_XOF)
#else
    WC_BCF_NO(5, 29, WOLF_CRYPTO_CB_SHAKE_XOF)
#endif
/* hmac.h derives it (Hmac.keyLocation, a byte); build_check.h includes
 * hmac.h only without NO_HMAC. */
#if defined(WC_HMAC_HAVE_KEY_LOCATION) || \
    (defined(WOLF_CRYPTO_CB) && defined(WOLF_CRYPTO_CB_SETKEY) && \
     !defined(WOLFSSL_NO_HMAC_KEY_LOCATION))
    WC_BCF(5, 30, WC_HMAC_HAVE_KEY_LOCATION)
#else
    WC_BCF_NO(5, 30, WC_HMAC_HAVE_KEY_LOCATION)
#endif

/* ---- Macros guarding pointers (and narrower members). A struct can be
 * aligned to 16 bytes or more (ALIGN16, WOLFSSL_USE_ALIGN), so even an
 * 8-byte pointer can sit in its padding without changing sizeof() while
 * moving the members after it. ---- */
#ifdef HAVE_CAVIUM_V
    WC_BCF(5, 31, HAVE_CAVIUM_V)
#else
    WC_BCF_NO(5, 31, HAVE_CAVIUM_V)
#endif
#ifdef HAVE_FFDHE_Q
    WC_BCF(6, 0, HAVE_FFDHE_Q)
#else
    WC_BCF_NO(6, 0, HAVE_FFDHE_Q)
#endif
#ifdef HAVE_PKCS11_STATIC
    WC_BCF(6, 1, HAVE_PKCS11_STATIC)
#else
    WC_BCF_NO(6, 1, HAVE_PKCS11_STATIC)
#endif
#ifdef HAVE_PKCS11_V3_STATIC
    WC_BCF(6, 2, HAVE_PKCS11_V3_STATIC)
#else
    WC_BCF_NO(6, 2, HAVE_PKCS11_V3_STATIC)
#endif
#ifdef NO_PKCS7_STREAM
    WC_BCF(6, 3, NO_PKCS7_STREAM)
#else
    WC_BCF_NO(6, 3, NO_PKCS7_STREAM)
#endif
#ifdef PLUTON_CRYPTO_ECC
    WC_BCF(6, 4, PLUTON_CRYPTO_ECC)
#else
    WC_BCF_NO(6, 4, PLUTON_CRYPTO_ECC)
#endif
#ifdef WC_DEBUG_CIPHER_LIFECYCLE
    WC_BCF(6, 5, WC_DEBUG_CIPHER_LIFECYCLE)
#else
    WC_BCF_NO(6, 5, WC_DEBUG_CIPHER_LIFECYCLE)
#endif
#ifdef WC_DH_NONBLOCK
    WC_BCF(6, 6, WC_DH_NONBLOCK)
#else
    WC_BCF_NO(6, 6, WC_DH_NONBLOCK)
#endif
#ifdef WC_FALCON_CACHE_PRIV_BASIS
    WC_BCF(6, 7, WC_FALCON_CACHE_PRIV_BASIS)
#else
    WC_BCF_NO(6, 7, WC_FALCON_CACHE_PRIV_BASIS)
#endif
#ifdef WC_FALCON_CACHE_TREE
    WC_BCF(6, 8, WC_FALCON_CACHE_TREE)
#else
    WC_BCF_NO(6, 8, WC_FALCON_CACHE_TREE)
#endif
#ifdef WC_HAVE_RNG_BANKREF
    WC_BCF(6, 9, WC_HAVE_RNG_BANKREF)
#else
    WC_BCF_NO(6, 9, WC_HAVE_RNG_BANKREF)
#endif
/* dilithium.h maps the legacy WC_DILITHIUM_* name. */
#if defined(WC_MLDSA_CACHE_PRIV_VECTORS) || \
    (!defined(WOLFSSL_NO_DILITHIUM_LEGACY_GATES) && \
     defined(WC_DILITHIUM_CACHE_PRIV_VECTORS))
    WC_BCF(6, 10, WC_MLDSA_CACHE_PRIV_VECTORS)
#else
    WC_BCF_NO(6, 10, WC_MLDSA_CACHE_PRIV_VECTORS)
#endif
/* dilithium.h maps the legacy WC_DILITHIUM_* name. */
#if defined(WC_MLDSA_CACHE_PUB_VECTORS) || \
    (!defined(WOLFSSL_NO_DILITHIUM_LEGACY_GATES) && \
     defined(WC_DILITHIUM_CACHE_PUB_VECTORS))
    WC_BCF(6, 11, WC_MLDSA_CACHE_PUB_VECTORS)
#else
    WC_BCF_NO(6, 11, WC_MLDSA_CACHE_PUB_VECTORS)
#endif
#ifdef WC_MLDSA_NONBLOCK
    WC_BCF(6, 12, WC_MLDSA_NONBLOCK)
#else
    WC_BCF_NO(6, 12, WC_MLDSA_NONBLOCK)
#endif
#ifdef WC_MLKEM_NONBLOCK
    WC_BCF(6, 13, WC_MLKEM_NONBLOCK)
#else
    WC_BCF_NO(6, 13, WC_MLKEM_NONBLOCK)
#endif
#ifdef WC_NO_CONSTRUCTORS
    WC_BCF(6, 14, WC_NO_CONSTRUCTORS)
#else
    WC_BCF_NO(6, 14, WC_NO_CONSTRUCTORS)
#endif
#ifdef WC_RNG_BANK_HAVE_DAEMON_SUPPORT
    WC_BCF(6, 15, WC_RNG_BANK_HAVE_DAEMON_SUPPORT)
#else
    WC_BCF_NO(6, 15, WC_RNG_BANK_HAVE_DAEMON_SUPPORT)
#endif
#ifdef WC_RNG_BANK_STATIC
    WC_BCF(6, 16, WC_RNG_BANK_STATIC)
#else
    WC_BCF_NO(6, 16, WC_RNG_BANK_STATIC)
#endif
#ifdef WC_RNG_HAVE_POOL
    WC_BCF(6, 17, WC_RNG_HAVE_POOL)
#else
    WC_BCF_NO(6, 17, WC_RNG_HAVE_POOL)
#endif
#ifdef WC_SHA2_NO_SMALL_STACK
    WC_BCF(6, 18, WC_SHA2_NO_SMALL_STACK)
#else
    WC_BCF_NO(6, 18, WC_SHA2_NO_SMALL_STACK)
#endif
#ifdef WC_X25519_NONBLOCK
    WC_BCF(6, 19, WC_X25519_NONBLOCK)
#else
    WC_BCF_NO(6, 19, WC_X25519_NONBLOCK)
#endif
#ifdef WOLFCRYPT_SAKKE_CLIENT
    WC_BCF(6, 20, WOLFCRYPT_SAKKE_CLIENT)
#else
    WC_BCF_NO(6, 20, WOLFCRYPT_SAKKE_CLIENT)
#endif
#ifdef WOLFSSL_ARGON2_THREADS
    WC_BCF(6, 21, WOLFSSL_ARGON2_THREADS)
#else
    WC_BCF_NO(6, 21, WOLFSSL_ARGON2_THREADS)
#endif
#ifdef WOLFSSL_ASN_CA_ISSUER
    WC_BCF(6, 22, WOLFSSL_ASN_CA_ISSUER)
#else
    WC_BCF_NO(6, 22, WOLFSSL_ASN_CA_ISSUER)
#endif
#ifdef WOLFSSL_CURVE25519_BLINDING
    WC_BCF(6, 23, WOLFSSL_CURVE25519_BLINDING)
#else
    WC_BCF_NO(6, 23, WOLFSSL_CURVE25519_BLINDING)
#endif
#ifdef WOLFSSL_DEVCRYPTO_HASH
    WC_BCF(6, 24, WOLFSSL_DEVCRYPTO_HASH)
#else
    WC_BCF_NO(6, 24, WOLFSSL_DEVCRYPTO_HASH)
#endif
#ifdef WOLFSSL_ECC_NO_SMALL_STACK
    WC_BCF(6, 25, WOLFSSL_ECC_NO_SMALL_STACK)
#else
    WC_BCF_NO(6, 25, WOLFSSL_ECC_NO_SMALL_STACK)
#endif
#ifdef WOLFSSL_FALCON_DYNAMIC_KEYS
    WC_BCF(6, 26, WOLFSSL_FALCON_DYNAMIC_KEYS)
#else
    WC_BCF_NO(6, 26, WOLFSSL_FALCON_DYNAMIC_KEYS)
#endif
/* Also defined by the MAX3266x port header for one-shot hashing. */
#if defined(WOLFSSL_HASH_KEEP) || \
    ((defined(WOLFSSL_MAX3266X) || defined(WOLFSSL_MAX3266X_OLD)) && \
     defined(WOLFSSL_MAX3266X_SHA_ONESHOT))
    WC_BCF(6, 27, WOLFSSL_HASH_KEEP)
#else
    WC_BCF_NO(6, 27, WOLFSSL_HASH_KEEP)
#endif
#ifdef WOLFSSL_IP_ALT_NAME
    WC_BCF(6, 28, WOLFSSL_IP_ALT_NAME)
#else
    WC_BCF_NO(6, 28, WOLFSSL_IP_ALT_NAME)
#endif
#ifdef WOLFSSL_KCAPI_AES
    WC_BCF(6, 29, WOLFSSL_KCAPI_AES)
#else
    WC_BCF_NO(6, 29, WOLFSSL_KCAPI_AES)
#endif
#ifdef WOLFSSL_KCAPI_DH
    WC_BCF(6, 30, WOLFSSL_KCAPI_DH)
#else
    WC_BCF_NO(6, 30, WOLFSSL_KCAPI_DH)
#endif
#ifdef WOLFSSL_KCAPI_HMAC
    WC_BCF(6, 31, WOLFSSL_KCAPI_HMAC)
#else
    WC_BCF_NO(6, 31, WOLFSSL_KCAPI_HMAC)
#endif
#ifdef WOLFSSL_KCAPI_RSA
    WC_BCF(7, 0, WOLFSSL_KCAPI_RSA)
#else
    WC_BCF_NO(7, 0, WOLFSSL_KCAPI_RSA)
#endif
#ifdef WOLFSSL_RID_ALT_NAME
    WC_BCF(7, 1, WOLFSSL_RID_ALT_NAME)
#else
    WC_BCF_NO(7, 1, WOLFSSL_RID_ALT_NAME)
#endif
#ifdef WOLF_CRYPTO_CB_RSA_PAD
    WC_BCF(7, 2, WOLF_CRYPTO_CB_RSA_PAD)
#else
    WC_BCF_NO(7, 2, WOLF_CRYPTO_CB_RSA_PAD)
#endif

/* ---- Macros that choose whether a public struct keeps its strings and
 * OIDs inline or points to them: same size possible, different layout. ---- */
/* settings.h also defines it with WC_SYM_RELOC_TABLES and for IAR ROPI, and
 * ecc.h for Windows. */
#if defined(WOLFSSL_ECC_CURVE_STATIC) || \
    (defined(HAVE_ECC) && defined(USE_WINDOWS_API) && !defined(__WATCOMC__))
    WC_BCF(7, 3, WOLFSSL_ECC_CURVE_STATIC)
#else
    WC_BCF_NO(7, 3, WOLFSSL_ECC_CURVE_STATIC)
#endif
#ifdef WOLFSSL_NAMES_STATIC
    WC_BCF(7, 4, WOLFSSL_NAMES_STATIC)
#else
    WC_BCF_NO(7, 4, WOLFSSL_NAMES_STATIC)
#endif
#ifdef HAVE_OID_ENCODING
    WC_BCF(7, 5, HAVE_OID_ENCODING)
#else
    WC_BCF_NO(7, 5, HAVE_OID_ENCODING)
#endif

/* ---- Guards of OS_Seed and WOLF_EVENT, which applications allocate. ---- */
#ifdef WOLFSSL_KEEP_RNG_SEED_FD_OPEN
    WC_BCF(7, 6, WOLFSSL_KEEP_RNG_SEED_FD_OPEN)
#else
    WC_BCF_NO(7, 6, WOLFSSL_KEEP_RNG_SEED_FD_OPEN)
#endif
#ifdef USE_WINDOWS_API
    WC_BCF(7, 7, USE_WINDOWS_API)
#else
    WC_BCF_NO(7, 7, USE_WINDOWS_API)
#endif
#ifdef WOLFSSL_NITROX_DEBUG
    WC_BCF(7, 8, WOLFSSL_NITROX_DEBUG)
#else
    WC_BCF_NO(7, 8, WOLFSSL_NITROX_DEBUG)
#endif

/* ---- Struct sizes ----
 * Platform basics (void*, long, size_t), then wolfCrypt keys and
 * contexts, then structs applications allocate or read fields of, found
 * by .github/scripts/check-build-config-list.py (certificates, PKCS#7,
 * crypto callback info, non-blocking contexts, ...), driver contexts
 * applications allocate and hand to an init function (PKCS#11 device,
 * PUF, SHE, RNG bank), DNS_entry (alt-name list node apps walk), and
 * mp_digit and DIGIT_BIT (the math radix, which heap-math mp_int sizes
 * do not show). The TLS layer and the OpenSSL compatibility layer are
 * in wolfssl/build_check_list.h. */
    WC_BCS(0, void*)
    WC_BCS(1, long)
    WC_BCS(2, size_t)
#ifndef WC_NO_RNG
    WC_BCS(3, WC_RNG)
#else
    WC_BCS_NO(3, WC_RNG)
#endif
#ifndef NO_BIG_INT
    WC_BCS(4, mp_int)
#else
    WC_BCS_NO(4, mp_int)
#endif
#ifndef NO_AES
    WC_BCS(5, Aes)
#else
    WC_BCS_NO(5, Aes)
#endif
#ifndef NO_RSA
    WC_BCS(6, RsaKey)
#else
    WC_BCS_NO(6, RsaKey)
#endif
#ifdef HAVE_ECC
    WC_BCS(7, ecc_key)
#else
    WC_BCS_NO(7, ecc_key)
#endif
#ifndef NO_DH
    WC_BCS(8, DhKey)
#else
    WC_BCS_NO(8, DhKey)
#endif
#ifndef NO_SHA256
    WC_BCS(9, wc_Sha256)
#else
    WC_BCS_NO(9, wc_Sha256)
#endif
#if (defined(WOLFSSL_SHA512) || defined(WOLFSSL_SHA384))
    WC_BCS(10, wc_Sha512)
#else
    WC_BCS_NO(10, wc_Sha512)
#endif
#ifndef NO_HMAC
    WC_BCS(11, Hmac)
#else
    WC_BCS_NO(11, Hmac)
#endif
#ifdef HAVE_CURVE25519
    WC_BCS(12, curve25519_key)
#else
    WC_BCS_NO(12, curve25519_key)
#endif
#ifdef HAVE_ED25519
    WC_BCS(13, ed25519_key)
#else
    WC_BCS_NO(13, ed25519_key)
#endif
#ifdef WOLFSSL_HAVE_MLKEM
    WC_BCS(14, MlKemKey)
#else
    WC_BCS_NO(14, MlKemKey)
#endif
#ifdef WOLFSSL_SHA3
    WC_BCS(15, wc_Sha3)
#else
    WC_BCS_NO(15, wc_Sha3)
#endif
#ifndef NO_SHA
    WC_BCS(16, wc_Sha)
#else
    WC_BCS_NO(16, wc_Sha)
#endif
#ifndef NO_MD5
    WC_BCS(17, wc_Md5)
#else
    WC_BCS_NO(17, wc_Md5)
#endif
#ifndef NO_DES3
    WC_BCS(18, Des3)
#else
    WC_BCS_NO(18, Des3)
#endif
#if defined(WOLFSSL_CMAC) && !defined(NO_AES) && \
    (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)))
    WC_BCS(19, Cmac)
#else
    WC_BCS_NO(19, Cmac)
#endif
#ifdef HAVE_CHACHA
    WC_BCS(20, ChaCha)
#else
    WC_BCS_NO(20, ChaCha)
#endif
#ifdef HAVE_POLY1305
    WC_BCS(21, Poly1305)
#else
    WC_BCS_NO(21, Poly1305)
#endif
#if defined(HAVE_AESGCM) && !defined(NO_AES) && \
    (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)))
    WC_BCS(22, Gmac)
#else
    WC_BCS_NO(22, Gmac)
#endif
#ifndef NO_DSA
    WC_BCS(23, DsaKey)
#else
    WC_BCS_NO(23, DsaKey)
#endif
#ifdef HAVE_ED448
    WC_BCS(24, ed448_key)
#else
    WC_BCS_NO(24, ed448_key)
#endif
#ifdef HAVE_CURVE448
    WC_BCS(25, curve448_key)
#else
    WC_BCS_NO(25, curve448_key)
#endif
#ifdef WOLFSSL_HAVE_MLDSA
    WC_BCS(26, struct wc_MlDsaKey)
#else
    WC_BCS_NO(26, struct wc_MlDsaKey)
#endif
#ifdef WOLFSSL_HAVE_SLHDSA
    WC_BCS(27, SlhDsaKey)
#else
    WC_BCS_NO(27, SlhDsaKey)
#endif
#ifdef WOLFSSL_HAVE_LMS
    WC_BCS(28, LmsKey)
#else
    WC_BCS_NO(28, LmsKey)
#endif
#ifdef WOLFSSL_HAVE_XMSS
    WC_BCS(29, XmssKey)
#else
    WC_BCS_NO(29, XmssKey)
#endif
#ifndef NO_HASH_WRAPPER
    WC_BCS(30, wc_HashAlg)
#else
    WC_BCS_NO(30, wc_HashAlg)
#endif
/* The struct tag: the Camellia typedef does not exist with OPENSSL_COEXIST. */
#ifdef HAVE_CAMELLIA
    WC_BCS(31, struct wc_Camellia)
#else
    WC_BCS_NO(31, struct wc_Camellia)
#endif
    WC_BCS(32, Cert)
/* An application that includes openssl/obj_mac.h before anything else that
 * pulls in asn.h gets only asn.h's SN_* names, and can then never see
 * DecodedCert: record "unknown" rather than a size that would not match. */
#if !defined(NO_ASN) && defined(WC_DECODEDCERT_DEFINED)
    WC_BCS(33, DecodedCert)
#elif !defined(NO_ASN)
    WC_BCS_UNKNOWN(33, DecodedCert)
#else
    WC_BCS_NO(33, DecodedCert)
#endif
#if !defined(NO_ASN) && defined(WOLFSSL_ACERT) && \
    defined(WC_DECODEDCERT_DEFINED)
    WC_BCS(34, DecodedAcert)
#elif !defined(NO_ASN) && defined(WOLFSSL_ACERT)
    WC_BCS_UNKNOWN(34, DecodedAcert)
#else
    WC_BCS_NO(34, DecodedAcert)
#endif
#ifdef HAVE_PKCS7
    WC_BCS(35, wc_PKCS7)
#else
    WC_BCS_NO(35, wc_PKCS7)
#endif
#ifdef WOLF_CRYPTO_CB
    WC_BCS(36, wc_CryptoInfo)
#else
    WC_BCS_NO(36, wc_CryptoInfo)
#endif
#ifndef NO_DH
    WC_BCS(37, DhParams)
#else
    WC_BCS_NO(37, DhParams)
#endif
#if !defined(NO_RSA) && defined(WC_RSA_NONBLOCK) && \
    (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)))
    WC_BCS(38, RsaNb)
#else
    WC_BCS_NO(38, RsaNb)
#endif
#if !defined(NO_DH) && defined(WC_DH_NONBLOCK)
    WC_BCS(39, DhNb)
#else
    WC_BCS_NO(39, DhNb)
#endif
#if defined(HAVE_ECC) && defined(WC_ECC_NONBLOCK)
    WC_BCS(40, ecc_nb_ctx_t)
#else
    WC_BCS_NO(40, ecc_nb_ctx_t)
#endif
#ifdef HAVE_FALCON
    WC_BCS(41, falcon_key)
#else
    WC_BCS_NO(41, falcon_key)
#endif
#ifdef WOLFSSL_HAVE_FRODOKEM
    WC_BCS(42, FrodoKemKey)
#else
    WC_BCS_NO(42, FrodoKemKey)
#endif
#ifdef WOLFCRYPT_HAVE_ECCSI
    WC_BCS(43, EccsiKey)
#else
    WC_BCS_NO(43, EccsiKey)
#endif
#ifdef WOLFCRYPT_HAVE_SAKKE
    WC_BCS(44, SakkeKey)
#else
    WC_BCS_NO(44, SakkeKey)
#endif
#ifdef HAVE_ARGON2
    WC_BCS(45, Argon2Ctx)
#else
    WC_BCS_NO(45, Argon2Ctx)
#endif
#ifdef HAVE_ASCON
    WC_BCS(46, wc_AsconAEAD128)
#else
    WC_BCS_NO(46, wc_AsconAEAD128)
#endif
#if !defined(NO_AES) && defined(WOLFSSL_AES_XTS) && \
    (!defined(HAVE_FIPS) || \
    (defined(HAVE_FIPS_VERSION) && (HAVE_FIPS_VERSION >= 2)))
    WC_BCS(47, XtsAes)
#else
    WC_BCS_NO(47, XtsAes)
#endif
#ifdef HAVE_PKCS11
    WC_BCS(48, Pkcs11Dev)
#else
    WC_BCS_NO(48, Pkcs11Dev)
#endif
#ifdef WOLFSSL_PUF
    WC_BCS(49, wc_PufCtx)
#else
    WC_BCS_NO(49, wc_PufCtx)
#endif
#ifdef WOLFSSL_SHE
    WC_BCS(50, wc_SHE)
#else
    WC_BCS_NO(50, wc_SHE)
#endif
#ifdef HAVE_WC_RNG_BANK
    WC_BCS(51, struct wc_rng_bank)
#else
    WC_BCS_NO(51, struct wc_rng_bank)
#endif
/* In the same part of asn.h as DecodedCert (see slot 33). */
#if !defined(NO_ASN) && defined(WC_DECODEDCERT_DEFINED)
    WC_BCS(52, DNS_entry)
#elif !defined(NO_ASN)
    WC_BCS_UNKNOWN(52, DNS_entry)
#else
    WC_BCS_NO(52, DNS_entry)
#endif
/* The digit type and radix: mp_int holds only a pointer to its digits
 * in heap math, so its size does not show them. */
#ifndef NO_BIG_INT
    WC_BCS(53, mp_digit)
#else
    WC_BCS_NO(53, mp_digit)
#endif
#if !defined(NO_BIG_INT) && defined(DIGIT_BIT)
    WC_BCV(54, DIGIT_BIT)
#else
    WC_BCV_UNKNOWN(54, DIGIT_BIT)
#endif

/* Applications allocate these for wc_GenerateSeed() and the event API. */
#ifndef WC_NO_RNG
    WC_BCS(89, OS_Seed)
#else
    WC_BCS_NO(89, OS_Seed)
#endif
#ifdef HAVE_WOLF_EVENT
    WC_BCS(90, WOLF_EVENT)
#else
    WC_BCS_NO(90, WOLF_EVENT)
#endif
/* Applications allocate it for wc_ReadDirFirst(); guard as wc_port.h. */
#if !defined(NO_FILESYSTEM) && !defined(NO_WOLFSSL_DIR) && \
    !defined(WOLFSSL_NUCLEUS) && !defined(WOLFSSL_NUCLEUS_1_2)
    WC_BCS(95, ReadDirCtx)
#else
    WC_BCS_NO(95, ReadDirCtx)
#endif
#ifdef WOLFSSL_HAVE_HQC
    WC_BCS(97, HqcKey)
#else
    WC_BCS_NO(97, HqcKey)
#endif

/* ---- Values: array lengths in public structs ----
 * Each macro sets the length of an array in a public struct and may be
 * overridden (user_settings.h, CFLAGS). A longer array can fit into the
 * struct's padding, so sizeof() alone can miss it while the members after it
 * move. Where this translation unit cannot see the macro, the slot is
 * unknown and not compared. */
/* Symmetric ciphers and digests. */
#ifdef AES_MAX_KEY_SIZE
    WC_BCV(55, AES_MAX_KEY_SIZE)
#else
    WC_BCV_UNKNOWN(55, AES_MAX_KEY_SIZE)
#endif
#ifdef GCM_NONCE_MID_SZ
    WC_BCV(56, GCM_NONCE_MID_SZ)
#else
    WC_BCV_UNKNOWN(56, GCM_NONCE_MID_SZ)
#endif
#ifdef WC_MAX_BLOCK_SIZE
    WC_BCV(57, WC_MAX_BLOCK_SIZE)
#else
    WC_BCV_UNKNOWN(57, WC_MAX_BLOCK_SIZE)
#endif
#ifdef WC_MAX_DIGEST_SIZE
    WC_BCV(58, WC_MAX_DIGEST_SIZE)
#else
    WC_BCV_UNKNOWN(58, WC_MAX_DIGEST_SIZE)
#endif
#ifdef WOLFSSL_MAX_SIG_SZ
    WC_BCV(59, WOLFSSL_MAX_SIG_SZ)
#else
    WC_BCV_UNKNOWN(59, WOLFSSL_MAX_SIG_SZ)
#endif
/* Math and ECC. */
#ifdef MAX_ECC_BITS
    WC_BCV(60, MAX_ECC_BITS)
#else
    WC_BCV_UNKNOWN(60, MAX_ECC_BITS)
#endif
#ifdef FP_MAX_BITS
    WC_BCV(61, FP_MAX_BITS)
#else
    WC_BCV_UNKNOWN(61, FP_MAX_BITS)
#endif
#ifdef FP_MAX_BITS_ECC
    WC_BCV(62, FP_MAX_BITS_ECC)
#else
    WC_BCV_UNKNOWN(62, FP_MAX_BITS_ECC)
#endif
#ifdef SP_INT_BITS
    WC_BCV(63, SP_INT_BITS)
#else
    WC_BCV_UNKNOWN(63, SP_INT_BITS)
#endif
#ifdef SP_INT_DIGITS
    WC_BCV(64, SP_INT_DIGITS)
#else
    WC_BCV_UNKNOWN(64, SP_INT_DIGITS)
#endif
#ifdef SP_WORD_SIZE
    WC_BCV(65, SP_WORD_SIZE)
#else
    WC_BCV_UNKNOWN(65, SP_WORD_SIZE)
#endif
/* RNG, entropy and drivers. */
#ifdef DRBG_SEED_LEN
    WC_BCV(66, DRBG_SEED_LEN)
#else
    WC_BCV_UNKNOWN(66, DRBG_SEED_LEN)
#endif
#ifdef RNG_SECURITY_STRENGTH
    WC_BCV(67, RNG_SECURITY_STRENGTH)
#else
    WC_BCV_UNKNOWN(67, RNG_SECURITY_STRENGTH)
#endif
#ifdef SEED_BLOCK_SZ
    WC_BCV(68, SEED_BLOCK_SZ)
#else
    WC_BCV_UNKNOWN(68, SEED_BLOCK_SZ)
#endif
#ifdef ENTROPY_SCALE_FACTOR
    WC_BCV(69, ENTROPY_SCALE_FACTOR)
#else
    WC_BCV_UNKNOWN(69, ENTROPY_SCALE_FACTOR)
#endif
#ifdef WC_RNG_BANK_STATIC_SIZE
    WC_BCV(70, WC_RNG_BANK_STATIC_SIZE)
#else
    WC_BCV_UNKNOWN(70, WC_RNG_BANK_STATIC_SIZE)
#endif
#ifdef WC_NOISE_SRC_MAX
    WC_BCV(71, WC_NOISE_SRC_MAX)
#else
    WC_BCV_UNKNOWN(71, WC_NOISE_SRC_MAX)
#endif
#ifdef WC_PUF_NUM_CODEWORDS
    WC_BCV(72, WC_PUF_NUM_CODEWORDS)
#else
    WC_BCV_UNKNOWN(72, WC_PUF_NUM_CODEWORDS)
#endif
#ifdef WOLFMEM_MAX_BUCKETS
    WC_BCV(73, WOLFMEM_MAX_BUCKETS)
#else
    WC_BCV_UNKNOWN(73, WOLFMEM_MAX_BUCKETS)
#endif
/* Certificates, PKCS#7 and time-stamps. */
#ifdef CTC_MAX_ATTRIB
    WC_BCV(74, CTC_MAX_ATTRIB)
#else
    WC_BCV_UNKNOWN(74, CTC_MAX_ATTRIB)
#endif
#ifdef CTC_MAX_EKU_NB
    WC_BCV(75, CTC_MAX_EKU_NB)
#else
    WC_BCV_UNKNOWN(75, CTC_MAX_EKU_NB)
#endif
#ifdef CTC_MAX_EKU_OID_SZ
    WC_BCV(76, CTC_MAX_EKU_OID_SZ)
#else
    WC_BCV_UNKNOWN(76, CTC_MAX_EKU_OID_SZ)
#endif
#ifdef NUM_CUSTOM_EXT
    WC_BCV(77, NUM_CUSTOM_EXT)
#else
    WC_BCV_UNKNOWN(77, NUM_CUSTOM_EXT)
#endif
#ifdef EXTERNAL_SERIAL_SIZE
    WC_BCV(78, EXTERNAL_SERIAL_SIZE)
#else
    WC_BCV_UNKNOWN(78, EXTERNAL_SERIAL_SIZE)
#endif
#ifdef WC_ASN_NAME_MAX
    WC_BCV(79, WC_ASN_NAME_MAX)
#else
    WC_BCV_UNKNOWN(79, WC_ASN_NAME_MAX)
#endif
#ifdef WC_ASN_MAX_ALTNAMES
    WC_BCV(80, WC_ASN_MAX_ALTNAMES)
#else
    WC_BCV_UNKNOWN(80, WC_ASN_MAX_ALTNAMES)
#endif
#ifdef WOLFSSL_MAX_AIA_ENTRIES
    WC_BCV(81, WOLFSSL_MAX_AIA_ENTRIES)
#else
    WC_BCV_UNKNOWN(81, WOLFSSL_MAX_AIA_ENTRIES)
#endif
#ifdef MAX_PKCS7_CERTS
    WC_BCV(82, MAX_PKCS7_CERTS)
#else
    WC_BCV_UNKNOWN(82, MAX_PKCS7_CERTS)
#endif
#ifdef MAX_TS_NONCE_SZ
    WC_BCV(83, MAX_TS_NONCE_SZ)
#else
    WC_BCV_UNKNOWN(83, MAX_TS_NONCE_SZ)
#endif
/* Post-quantum. */
#ifdef WC_ML_KEM_MAX_K
    WC_BCV(84, WC_ML_KEM_MAX_K)
#else
    WC_BCV_UNKNOWN(84, WC_ML_KEM_MAX_K)
#endif
#ifdef LMS_MAX_ID_LEN
    WC_BCV(85, LMS_MAX_ID_LEN)
#else
    WC_BCV_UNKNOWN(85, LMS_MAX_ID_LEN)
#endif
#ifdef LMS_MAX_LABEL_LEN
    WC_BCV(86, LMS_MAX_LABEL_LEN)
#else
    WC_BCV_UNKNOWN(86, LMS_MAX_LABEL_LEN)
#endif
#ifdef XMSS_MAX_ID_LEN
    WC_BCV(87, XMSS_MAX_ID_LEN)
#else
    WC_BCV_UNKNOWN(87, XMSS_MAX_ID_LEN)
#endif
#ifdef XMSS_MAX_LABEL_LEN
    WC_BCV(88, XMSS_MAX_LABEL_LEN)
#else
    WC_BCV_UNKNOWN(88, XMSS_MAX_LABEL_LEN)
#endif
/* Certificate generation and ASN.1 buffers (asn_public.h, asn.h, types.h). */
#ifdef WC_CTC_NAME_SIZE
    WC_BCV(91, WC_CTC_NAME_SIZE)
#else
    WC_BCV_UNKNOWN(91, WC_CTC_NAME_SIZE)
#endif
#ifdef WC_CTC_MAX_ALT_SIZE
    WC_BCV(92, WC_CTC_MAX_ALT_SIZE)
#else
    WC_BCV_UNKNOWN(92, WC_CTC_MAX_ALT_SIZE)
#endif
#ifdef WC_CTC_MAX_CRLINFO_SZ
    WC_BCV(93, WC_CTC_MAX_CRLINFO_SZ)
#else
    WC_BCV_UNKNOWN(93, WC_CTC_MAX_CRLINFO_SZ)
#endif
#ifdef WOLFSSL_ASN_MAX_LENGTH_SZ
    WC_BCV(94, WOLFSSL_ASN_MAX_LENGTH_SZ)
#else
    WC_BCV_UNKNOWN(94, WOLFSSL_ASN_MAX_LENGTH_SZ)
#endif
/* ReadDirCtx's name buffer (wc_port.h). */
#ifdef MAX_FILENAME_SZ
    WC_BCV(96, MAX_FILENAME_SZ)
#else
    WC_BCV_UNKNOWN(96, MAX_FILENAME_SZ)
#endif

#endif /* WC_BCF || WC_BCF_NO || WC_BCS* || WC_BCV* */
