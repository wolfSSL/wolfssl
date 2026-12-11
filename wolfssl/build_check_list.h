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

/* The TLS layer build configuration fingerprint list, used by
 * wolfssl/build_check.h. wolfCrypt has its own list,
 * wolfssl/wolfcrypt/build_check_list.h, used by
 * wolfssl/wolfcrypt/build_check.h.
 *
 * Do not include this file directly. It has no include guard: it is
 * expanded in wolfSSL_BuildConfig_Local() to compute the fingerprint, in
 * src/ssl.c to build the name table behind wolfSSL_BuildConfigFeatureName(),
 * wolfSSL_BuildConfigSizeName() and wolfSSL_BuildConfigMismatchString(), and
 * in tests/api.c to check that no bit or slot is used twice.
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
 * the public headers (wolfssl/build_check.h includes them): broader fails
 * to compile in some configurations, narrower silently reports 0.
 *
 * Rules:
 *  - List a feature macro when it changes the layout of a public TLS or
 *    OpenSSL compatibility struct (in wolfssl/ or wolfssl/openssl/), or
 *    changes which of their public APIs exist or their signatures. That
 *    includes wolfCrypt macros that do so (NO_RSA, HAVE_ECC, ...): this
 *    check may depend on the wolfCrypt configuration, but the wolfCrypt
 *    check never depends on this one.
 *  - This check complements the wolfCrypt one: wolfCrypt structs embedded
 *    in the structs sized here are checked there.
 *  - Each entry gives both branches, so that every bit and slot has a name.
 *  - Bit positions and size slots are append-only: never move or reuse one.
 *    WOLFSSL_BUILD_FEATURE_WORDS and WOLFSSL_BUILD_SIZE_COUNT in
 *    wolfssl/build_check.h bound them. Free bits: word 4 bits 27-31, and
 *    words 5 to 7. Free slots: 25-63. Beyond those, more need a new
 *    field at the end of wolfSSL_BuildConfig and a
 *    WOLFSSL_BUILD_CONFIG_VERSION bump.
 *  - A macro that sets the length of an array in a public struct and that
 *    can be overridden gets a value slot (WC_BCV), as in the wolfCrypt list.
 *  - CI (.github/scripts/check-build-config-list.py) fails when a public TLS
 *    or compatibility struct's layout depends on a macro that nothing here
 *    covers; fix it as for the wolfCrypt list.
 *  - A header that defines or undefines a listed macro itself must be
 *    included by wolfssl/build_check.h. Where that is not possible
 *    (internal.h, sp.h), the entry repeats the header's derivation. The CI
 *    checker enforces this.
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
    #error "build_check_list.h: define all of WC_BCF, WC_BCF_NO, WC_BCS*, WC_BCV*"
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
#ifdef WOLFSSL_STATIC_MEMORY
    WC_BCF(0, 5, WOLFSSL_STATIC_MEMORY)
#else
    WC_BCF_NO(0, 5, WOLFSSL_STATIC_MEMORY)
#endif
#ifdef SINGLE_THREADED
    WC_BCF(0, 6, SINGLE_THREADED)
#else
    WC_BCF_NO(0, 6, SINGLE_THREADED)
#endif
#ifdef WOLF_CRYPTO_CB
    WC_BCF(0, 7, WOLF_CRYPTO_CB)
#else
    WC_BCF_NO(0, 7, WOLF_CRYPTO_CB)
#endif
#ifdef WOLFSSL_ASYNC_CRYPT
    WC_BCF(0, 8, WOLFSSL_ASYNC_CRYPT)
#else
    WC_BCF_NO(0, 8, WOLFSSL_ASYNC_CRYPT)
#endif
#ifdef HAVE_FIPS
    WC_BCF(0, 9, HAVE_FIPS)
#else
    WC_BCF_NO(0, 9, HAVE_FIPS)
#endif
#ifdef WOLF_PRIVATE_KEY_ID
    WC_BCF(0, 10, WOLF_PRIVATE_KEY_ID)
#else
    WC_BCF_NO(0, 10, WOLF_PRIVATE_KEY_ID)
#endif
#ifdef WC_NO_RNG
    WC_BCF(0, 11, WC_NO_RNG)
#else
    WC_BCF_NO(0, 11, WC_NO_RNG)
#endif
#ifdef HAVE_HASHDRBG
    WC_BCF(0, 12, HAVE_HASHDRBG)
#else
    WC_BCF_NO(0, 12, HAVE_HASHDRBG)
#endif
#ifdef NO_ASN
    WC_BCF(0, 13, NO_ASN)
#else
    WC_BCF_NO(0, 13, NO_ASN)
#endif

/* ---- Algorithms ---- */
#ifdef NO_RSA
    WC_BCF(0, 14, NO_RSA)
#else
    WC_BCF_NO(0, 14, NO_RSA)
#endif
#ifdef WC_RSA_PSS
    WC_BCF(0, 15, WC_RSA_PSS)
#else
    WC_BCF_NO(0, 15, WC_RSA_PSS)
#endif
#ifdef NO_DH
    WC_BCF(0, 16, NO_DH)
#else
    WC_BCF_NO(0, 16, NO_DH)
#endif
#ifdef HAVE_ECC
    WC_BCF(0, 17, HAVE_ECC)
#else
    WC_BCF_NO(0, 17, HAVE_ECC)
#endif
#ifdef NO_AES
    WC_BCF(0, 18, NO_AES)
#else
    WC_BCF_NO(0, 18, NO_AES)
#endif
#ifdef HAVE_AESGCM
    WC_BCF(0, 19, HAVE_AESGCM)
#else
    WC_BCF_NO(0, 19, HAVE_AESGCM)
#endif
#ifdef HAVE_AESCCM
    WC_BCF(0, 20, HAVE_AESCCM)
#else
    WC_BCF_NO(0, 20, HAVE_AESCCM)
#endif
#ifdef WOLFSSL_AES_XTS
    WC_BCF(0, 21, WOLFSSL_AES_XTS)
#else
    WC_BCF_NO(0, 21, WOLFSSL_AES_XTS)
#endif
#ifdef WOLFSSL_AES_DIRECT
    WC_BCF(0, 22, WOLFSSL_AES_DIRECT)
#else
    WC_BCF_NO(0, 22, WOLFSSL_AES_DIRECT)
#endif
#ifdef WOLFSSL_AES_CFB
    WC_BCF(0, 23, WOLFSSL_AES_CFB)
#else
    WC_BCF_NO(0, 23, WOLFSSL_AES_CFB)
#endif
#ifdef WOLFSSL_AES_OFB
    WC_BCF(0, 24, WOLFSSL_AES_OFB)
#else
    WC_BCF_NO(0, 24, WOLFSSL_AES_OFB)
#endif
#ifdef NO_SHA
    WC_BCF(0, 25, NO_SHA)
#else
    WC_BCF_NO(0, 25, NO_SHA)
#endif
#ifdef NO_SHA256
    WC_BCF(0, 26, NO_SHA256)
#else
    WC_BCF_NO(0, 26, NO_SHA256)
#endif
#ifdef WOLFSSL_SHA224
    WC_BCF(0, 27, WOLFSSL_SHA224)
#else
    WC_BCF_NO(0, 27, WOLFSSL_SHA224)
#endif
#ifdef WOLFSSL_SHA384
    WC_BCF(0, 28, WOLFSSL_SHA384)
#else
    WC_BCF_NO(0, 28, WOLFSSL_SHA384)
#endif
#ifdef WOLFSSL_SHA512
    WC_BCF(0, 29, WOLFSSL_SHA512)
#else
    WC_BCF_NO(0, 29, WOLFSSL_SHA512)
#endif
#ifdef WOLFSSL_SHA3
    WC_BCF(0, 30, WOLFSSL_SHA3)
#else
    WC_BCF_NO(0, 30, WOLFSSL_SHA3)
#endif
#ifdef NO_MD5
    WC_BCF(0, 31, NO_MD5)
#else
    WC_BCF_NO(0, 31, NO_MD5)
#endif
#ifdef NO_HMAC
    WC_BCF(1, 0, NO_HMAC)
#else
    WC_BCF_NO(1, 0, NO_HMAC)
#endif
#ifdef NO_DES3
    WC_BCF(1, 1, NO_DES3)
#else
    WC_BCF_NO(1, 1, NO_DES3)
#endif
#ifdef HAVE_CHACHA
    WC_BCF(1, 2, HAVE_CHACHA)
#else
    WC_BCF_NO(1, 2, HAVE_CHACHA)
#endif
#ifdef HAVE_POLY1305
    WC_BCF(1, 3, HAVE_POLY1305)
#else
    WC_BCF_NO(1, 3, HAVE_POLY1305)
#endif
#ifdef HAVE_CURVE25519
    WC_BCF(1, 4, HAVE_CURVE25519)
#else
    WC_BCF_NO(1, 4, HAVE_CURVE25519)
#endif
#ifdef HAVE_ED25519
    WC_BCF(1, 5, HAVE_ED25519)
#else
    WC_BCF_NO(1, 5, HAVE_ED25519)
#endif
#ifdef HAVE_CURVE448
    WC_BCF(1, 6, HAVE_CURVE448)
#else
    WC_BCF_NO(1, 6, HAVE_CURVE448)
#endif
#ifdef HAVE_ED448
    WC_BCF(1, 7, HAVE_ED448)
#else
    WC_BCF_NO(1, 7, HAVE_ED448)
#endif
#ifdef WOLFSSL_HAVE_MLKEM
    WC_BCF(1, 8, WOLFSSL_HAVE_MLKEM)
#else
    WC_BCF_NO(1, 8, WOLFSSL_HAVE_MLKEM)
#endif
#if defined(WOLFSSL_HAVE_MLDSA) || defined(HAVE_DILITHIUM)
    WC_BCF(1, 9, WOLFSSL_HAVE_MLDSA)
#else
    WC_BCF_NO(1, 9, WOLFSSL_HAVE_MLDSA)
#endif
#ifdef WOLFSSL_CMAC
    WC_BCF(1, 10, WOLFSSL_CMAC)
#else
    WC_BCF_NO(1, 10, WOLFSSL_CMAC)
#endif
#ifdef HAVE_HKDF
    WC_BCF(1, 11, HAVE_HKDF)
#else
    WC_BCF_NO(1, 11, HAVE_HKDF)
#endif

/* ---- TLS library layer ---- */
#ifdef NO_WOLFSSL_CLIENT
    WC_BCF(1, 12, NO_WOLFSSL_CLIENT)
#else
    WC_BCF_NO(1, 12, NO_WOLFSSL_CLIENT)
#endif
#ifdef NO_WOLFSSL_SERVER
    WC_BCF(1, 13, NO_WOLFSSL_SERVER)
#else
    WC_BCF_NO(1, 13, NO_WOLFSSL_SERVER)
#endif
#ifdef NO_TLS
    WC_BCF(1, 14, NO_TLS)
#else
    WC_BCF_NO(1, 14, NO_TLS)
#endif
#ifdef NO_OLD_TLS
    WC_BCF(1, 15, NO_OLD_TLS)
#else
    WC_BCF_NO(1, 15, NO_OLD_TLS)
#endif
/* Under NO_TLS, ssl.h defines WOLFSSL_NO_TLS12 and undefines WOLFSSL_TLS13
 * for the TLS layer, while the crypto layer keeps the configured values,
 * which decide whether the TLS KDFs are built. Record the crypto-layer
 * values, undoing ssl.h's change through its markers, so that the bits are
 * the same whether or not ssl.h was included first. */
#if defined(WOLFSSL_NO_TLS12) && !defined(WOLFSSL_NO_TLS12_SET_BY_SSL_H)
    WC_BCF(1, 16, WOLFSSL_NO_TLS12)
#else
    WC_BCF_NO(1, 16, WOLFSSL_NO_TLS12)
#endif
#if defined(WOLFSSL_TLS13) || defined(WOLFSSL_TLS13_UNSET_BY_SSL_H)
    WC_BCF(1, 17, WOLFSSL_TLS13)
#else
    WC_BCF_NO(1, 17, WOLFSSL_TLS13)
#endif
#ifdef WOLFSSL_DTLS
    WC_BCF(1, 18, WOLFSSL_DTLS)
#else
    WC_BCF_NO(1, 18, WOLFSSL_DTLS)
#endif
#ifdef WOLFSSL_DTLS13
    WC_BCF(1, 19, WOLFSSL_DTLS13)
#else
    WC_BCF_NO(1, 19, WOLFSSL_DTLS13)
#endif
#ifdef WOLFSSL_DTLS_CID
    WC_BCF(1, 20, WOLFSSL_DTLS_CID)
#else
    WC_BCF_NO(1, 20, WOLFSSL_DTLS_CID)
#endif
#ifdef WOLFSSL_QUIC
    WC_BCF(1, 21, WOLFSSL_QUIC)
#else
    WC_BCF_NO(1, 21, WOLFSSL_QUIC)
#endif
#ifdef OPENSSL_EXTRA
    WC_BCF(1, 22, OPENSSL_EXTRA)
#else
    WC_BCF_NO(1, 22, OPENSSL_EXTRA)
#endif
#ifdef OPENSSL_EXTRA_X509_SMALL
    WC_BCF(1, 23, OPENSSL_EXTRA_X509_SMALL)
#else
    WC_BCF_NO(1, 23, OPENSSL_EXTRA_X509_SMALL)
#endif
#ifdef OPENSSL_ALL
    WC_BCF(1, 24, OPENSSL_ALL)
#else
    WC_BCF_NO(1, 24, OPENSSL_ALL)
#endif
#ifdef HAVE_EX_DATA
    WC_BCF(1, 25, HAVE_EX_DATA)
#else
    WC_BCF_NO(1, 25, HAVE_EX_DATA)
#endif
#ifdef NO_FILESYSTEM
    WC_BCF(1, 26, NO_FILESYSTEM)
#else
    WC_BCF_NO(1, 26, NO_FILESYSTEM)
#endif
#ifdef NO_SESSION_CACHE
    WC_BCF(1, 27, NO_SESSION_CACHE)
#else
    WC_BCF_NO(1, 27, NO_SESSION_CACHE)
#endif
#ifdef HAVE_EXT_CACHE
    WC_BCF(1, 28, HAVE_EXT_CACHE)
#else
    WC_BCF_NO(1, 28, HAVE_EXT_CACHE)
#endif
#ifdef HAVE_PK_CALLBACKS
    WC_BCF(1, 29, HAVE_PK_CALLBACKS)
#else
    WC_BCF_NO(1, 29, HAVE_PK_CALLBACKS)
#endif
#ifdef WOLFSSL_CALLBACKS
    WC_BCF(1, 30, WOLFSSL_CALLBACKS)
#else
    WC_BCF_NO(1, 30, WOLFSSL_CALLBACKS)
#endif
#ifdef HAVE_SECRET_CALLBACK
    WC_BCF(1, 31, HAVE_SECRET_CALLBACK)
#else
    WC_BCF_NO(1, 31, HAVE_SECRET_CALLBACK)
#endif
#ifdef WOLFSSL_CERT_SETUP_CB
    WC_BCF(2, 0, WOLFSSL_CERT_SETUP_CB)
#else
    WC_BCF_NO(2, 0, WOLFSSL_CERT_SETUP_CB)
#endif
#ifdef KEEP_PEER_CERT
    WC_BCF(2, 1, KEEP_PEER_CERT)
#else
    WC_BCF_NO(2, 1, KEEP_PEER_CERT)
#endif
#ifdef SESSION_CERTS
    WC_BCF(2, 2, SESSION_CERTS)
#else
    WC_BCF_NO(2, 2, SESSION_CERTS)
#endif
#ifdef WOLFSSL_SESSION_EXPORT
    WC_BCF(2, 3, WOLFSSL_SESSION_EXPORT)
#else
    WC_BCF_NO(2, 3, WOLFSSL_SESSION_EXPORT)
#endif
#ifdef HAVE_WRITE_DUP
    WC_BCF(2, 4, HAVE_WRITE_DUP)
#else
    WC_BCF_NO(2, 4, HAVE_WRITE_DUP)
#endif
/* wolfio.h defines this and WOLFSSL_NO_SOCK on some platforms, and
 * build_check.h includes wolfio.h only for TLS builds, where they matter. */
#if defined(WOLFSSL_USER_IO) && !defined(WOLFCRYPT_ONLY)
    WC_BCF(2, 5, WOLFSSL_USER_IO)
#else
    WC_BCF_NO(2, 5, WOLFSSL_USER_IO)
#endif
#if defined(WOLFSSL_NO_SOCK) && !defined(WOLFCRYPT_ONLY)
    WC_BCF(2, 6, WOLFSSL_NO_SOCK)
#else
    WC_BCF_NO(2, 6, WOLFSSL_NO_SOCK)
#endif
#ifdef WOLFSSL_SNIFFER
    WC_BCF(2, 7, WOLFSSL_SNIFFER)
#else
    WC_BCF_NO(2, 7, WOLFSSL_SNIFFER)
#endif
#ifdef WOLFSSL_WOLFSENTRY_HOOKS
    WC_BCF(2, 8, WOLFSSL_WOLFSENTRY_HOOKS)
#else
    WC_BCF_NO(2, 8, WOLFSSL_WOLFSENTRY_HOOKS)
#endif
/* Changes the OpenSSL compat RC4 key layout. */
#ifdef WC_NO_PTR_INT_CAST
    WC_BCF(2, 9, WC_NO_PTR_INT_CAST)
#else
    WC_BCF_NO(2, 9, WC_NO_PTR_INT_CAST)
#endif

/* ---- TLS extensions and PKI ---- */
#ifdef HAVE_SNI
    WC_BCF(2, 10, HAVE_SNI)
#else
    WC_BCF_NO(2, 10, HAVE_SNI)
#endif
#ifdef HAVE_ALPN
    WC_BCF(2, 11, HAVE_ALPN)
#else
    WC_BCF_NO(2, 11, HAVE_ALPN)
#endif
#ifdef HAVE_MAX_FRAGMENT
    WC_BCF(2, 12, HAVE_MAX_FRAGMENT)
#else
    WC_BCF_NO(2, 12, HAVE_MAX_FRAGMENT)
#endif
#ifdef HAVE_TRUNCATED_HMAC
    WC_BCF(2, 13, HAVE_TRUNCATED_HMAC)
#else
    WC_BCF_NO(2, 13, HAVE_TRUNCATED_HMAC)
#endif
#ifdef HAVE_SUPPORTED_CURVES
    WC_BCF(2, 14, HAVE_SUPPORTED_CURVES)
#else
    WC_BCF_NO(2, 14, HAVE_SUPPORTED_CURVES)
#endif
#ifdef HAVE_SESSION_TICKET
    WC_BCF(2, 15, HAVE_SESSION_TICKET)
#else
    WC_BCF_NO(2, 15, HAVE_SESSION_TICKET)
#endif
#ifdef HAVE_EXTENDED_MASTER
    WC_BCF(2, 16, HAVE_EXTENDED_MASTER)
#else
    WC_BCF_NO(2, 16, HAVE_EXTENDED_MASTER)
#endif
#ifdef HAVE_ENCRYPT_THEN_MAC
    WC_BCF(2, 17, HAVE_ENCRYPT_THEN_MAC)
#else
    WC_BCF_NO(2, 17, HAVE_ENCRYPT_THEN_MAC)
#endif
#ifdef HAVE_SECURE_RENEGOTIATION
    WC_BCF(2, 18, HAVE_SECURE_RENEGOTIATION)
#else
    WC_BCF_NO(2, 18, HAVE_SECURE_RENEGOTIATION)
#endif
#ifdef WOLFSSL_EARLY_DATA
    WC_BCF(2, 19, WOLFSSL_EARLY_DATA)
#else
    WC_BCF_NO(2, 19, WOLFSSL_EARLY_DATA)
#endif
#ifdef WOLFSSL_POST_HANDSHAKE_AUTH
    WC_BCF(2, 20, WOLFSSL_POST_HANDSHAKE_AUTH)
#else
    WC_BCF_NO(2, 20, WOLFSSL_POST_HANDSHAKE_AUTH)
#endif
#ifdef WOLFSSL_SRTP
    WC_BCF(2, 21, WOLFSSL_SRTP)
#else
    WC_BCF_NO(2, 21, WOLFSSL_SRTP)
#endif
#ifdef WOLFSSL_SCTP
    WC_BCF(2, 22, WOLFSSL_SCTP)
#else
    WC_BCF_NO(2, 22, WOLFSSL_SCTP)
#endif
#ifdef HAVE_OCSP
    WC_BCF(2, 23, HAVE_OCSP)
#else
    WC_BCF_NO(2, 23, HAVE_OCSP)
#endif
#ifdef HAVE_CERTIFICATE_STATUS_REQUEST
    WC_BCF(2, 24, HAVE_CERTIFICATE_STATUS_REQUEST)
#else
    WC_BCF_NO(2, 24, HAVE_CERTIFICATE_STATUS_REQUEST)
#endif
#ifdef HAVE_CERTIFICATE_STATUS_REQUEST_V2
    WC_BCF(2, 25, HAVE_CERTIFICATE_STATUS_REQUEST_V2)
#else
    WC_BCF_NO(2, 25, HAVE_CERTIFICATE_STATUS_REQUEST_V2)
#endif
#ifdef HAVE_CRL
    WC_BCF(2, 26, HAVE_CRL)
#else
    WC_BCF_NO(2, 26, HAVE_CRL)
#endif
#ifdef WOLFSSL_KEY_GEN
    WC_BCF(2, 27, WOLFSSL_KEY_GEN)
#else
    WC_BCF_NO(2, 27, WOLFSSL_KEY_GEN)
#endif
#ifdef WOLFSSL_CERT_GEN
    WC_BCF(2, 28, WOLFSSL_CERT_GEN)
#else
    WC_BCF_NO(2, 28, WOLFSSL_CERT_GEN)
#endif
#ifdef WOLFSSL_CERT_REQ
    WC_BCF(2, 29, WOLFSSL_CERT_REQ)
#else
    WC_BCF_NO(2, 29, WOLFSSL_CERT_REQ)
#endif
#ifdef WOLFSSL_CERT_EXT
    WC_BCF(2, 30, WOLFSSL_CERT_EXT)
#else
    WC_BCF_NO(2, 30, WOLFSSL_CERT_EXT)
#endif
#ifdef HAVE_PKCS7
    WC_BCF(2, 31, HAVE_PKCS7)
#else
    WC_BCF_NO(2, 31, HAVE_PKCS7)
#endif
#ifdef HAVE_PKCS12
    WC_BCF(3, 0, HAVE_PKCS12)
#else
    WC_BCF_NO(3, 0, HAVE_PKCS12)
#endif
#ifdef NO_PWDBASED
    WC_BCF(3, 1, NO_PWDBASED)
#else
    WC_BCF_NO(3, 1, NO_PWDBASED)
#endif

/* ---- More algorithms ---- */
#ifdef HAVE_ARIA
    WC_BCF(3, 2, HAVE_ARIA)
#else
    WC_BCF_NO(3, 2, HAVE_ARIA)
#endif
#ifdef WOLFSSL_SM2
    WC_BCF(3, 3, WOLFSSL_SM2)
#else
    WC_BCF_NO(3, 3, WOLFSSL_SM2)
#endif
#ifdef WOLFSSL_SM3
    WC_BCF(3, 4, WOLFSSL_SM3)
#else
    WC_BCF_NO(3, 4, WOLFSSL_SM3)
#endif
#ifdef WOLFSSL_SM4
    WC_BCF(3, 5, WOLFSSL_SM4)
#else
    WC_BCF_NO(3, 5, WOLFSSL_SM4)
#endif
#ifdef WOLFSSL_HAVE_SLHDSA
    WC_BCF(3, 6, WOLFSSL_HAVE_SLHDSA)
#else
    WC_BCF_NO(3, 6, WOLFSSL_HAVE_SLHDSA)
#endif
#ifdef WOLFSSL_HAVE_LMS
    WC_BCF(3, 7, WOLFSSL_HAVE_LMS)
#else
    WC_BCF_NO(3, 7, WOLFSSL_HAVE_LMS)
#endif
#ifdef WOLFSSL_HAVE_XMSS
    WC_BCF(3, 8, WOLFSSL_HAVE_XMSS)
#else
    WC_BCF_NO(3, 8, WOLFSSL_HAVE_XMSS)
#endif
#ifdef HAVE_FALCON
    WC_BCF(3, 9, HAVE_FALCON)
#else
    WC_BCF_NO(3, 9, HAVE_FALCON)
#endif
#ifdef HAVE_BLAKE2B
    WC_BCF(3, 10, HAVE_BLAKE2B)
#else
    WC_BCF_NO(3, 10, HAVE_BLAKE2B)
#endif
#ifdef HAVE_BLAKE2S
    WC_BCF(3, 11, HAVE_BLAKE2S)
#else
    WC_BCF_NO(3, 11, HAVE_BLAKE2S)
#endif
#ifdef WOLFSSL_RIPEMD
    WC_BCF(3, 12, WOLFSSL_RIPEMD)
#else
    WC_BCF_NO(3, 12, WOLFSSL_RIPEMD)
#endif
#ifdef WOLFSSL_SHAKE128
    WC_BCF(3, 13, WOLFSSL_SHAKE128)
#else
    WC_BCF_NO(3, 13, WOLFSSL_SHAKE128)
#endif
#ifdef WOLFSSL_SHAKE256
    WC_BCF(3, 14, WOLFSSL_SHAKE256)
#else
    WC_BCF_NO(3, 14, WOLFSSL_SHAKE256)
#endif
#ifdef NO_DSA
    WC_BCF(3, 15, NO_DSA)
#else
    WC_BCF_NO(3, 15, NO_DSA)
#endif
#ifdef NO_MD4
    WC_BCF(3, 16, NO_MD4)
#else
    WC_BCF_NO(3, 16, NO_MD4)
#endif

/* ---- More TLS, PKI and platform ---- */
#ifdef HAVE_ECH
    WC_BCF(3, 17, HAVE_ECH)
#else
    WC_BCF_NO(3, 17, HAVE_ECH)
#endif
#ifdef WOLFSSL_DTLS_CH_FRAG
    WC_BCF(3, 18, WOLFSSL_DTLS_CH_FRAG)
#else
    WC_BCF_NO(3, 18, WOLFSSL_DTLS_CH_FRAG)
#endif
#ifdef WOLFSSL_SEND_HRR_COOKIE
    WC_BCF(3, 19, WOLFSSL_SEND_HRR_COOKIE)
#else
    WC_BCF_NO(3, 19, WOLFSSL_SEND_HRR_COOKIE)
#endif
#ifdef HAVE_TRUSTED_CA
    WC_BCF(3, 20, HAVE_TRUSTED_CA)
#else
    WC_BCF_NO(3, 20, HAVE_TRUSTED_CA)
#endif
#ifdef HAVE_RPK
    WC_BCF(3, 21, HAVE_RPK)
#else
    WC_BCF_NO(3, 21, HAVE_RPK)
#endif
#ifdef WOLFSSL_DUAL_ALG_CERTS
    WC_BCF(3, 22, WOLFSSL_DUAL_ALG_CERTS)
#else
    WC_BCF_NO(3, 22, WOLFSSL_DUAL_ALG_CERTS)
#endif
#ifdef WOLFSSL_STATIC_EPHEMERAL
    WC_BCF(3, 23, WOLFSSL_STATIC_EPHEMERAL)
#else
    WC_BCF_NO(3, 23, WOLFSSL_STATIC_EPHEMERAL)
#endif
#ifdef HAVE_FFDHE
    WC_BCF(3, 24, HAVE_FFDHE)
#else
    WC_BCF_NO(3, 24, HAVE_FFDHE)
#endif
#ifdef WOLFSSL_WPAS_SMALL
    WC_BCF(3, 25, WOLFSSL_WPAS_SMALL)
#else
    WC_BCF_NO(3, 25, WOLFSSL_WPAS_SMALL)
#endif
#ifdef HAVE_CURL
    WC_BCF(3, 26, HAVE_CURL)
#else
    WC_BCF_NO(3, 26, HAVE_CURL)
#endif
#ifdef WOLFSSL_ALT_CERT_CHAINS
    WC_BCF(3, 27, WOLFSSL_ALT_CERT_CHAINS)
#else
    WC_BCF_NO(3, 27, WOLFSSL_ALT_CERT_CHAINS)
#endif
#ifdef WOLFSSL_ENCRYPTED_KEYS
    WC_BCF(3, 28, WOLFSSL_ENCRYPTED_KEYS)
#else
    WC_BCF_NO(3, 28, WOLFSSL_ENCRYPTED_KEYS)
#endif
#ifdef WOLFSSL_CERT_NAME_ALL
    WC_BCF(3, 29, WOLFSSL_CERT_NAME_ALL)
#else
    WC_BCF_NO(3, 29, WOLFSSL_CERT_NAME_ALL)
#endif
#ifdef WOLFSSL_CUSTOM_OID
    WC_BCF(3, 30, WOLFSSL_CUSTOM_OID)
#else
    WC_BCF_NO(3, 30, WOLFSSL_CUSTOM_OID)
#endif
#ifdef WOLFSSL_SYS_CA_CERTS
    WC_BCF(3, 31, WOLFSSL_SYS_CA_CERTS)
#else
    WC_BCF_NO(3, 31, WOLFSSL_SYS_CA_CERTS)
#endif
#ifdef HAVE_CRL_IO
    WC_BCF(4, 0, HAVE_CRL_IO)
#else
    WC_BCF_NO(4, 0, HAVE_CRL_IO)
#endif
#ifdef HAVE_PKCS8
    WC_BCF(4, 1, HAVE_PKCS8)
#else
    WC_BCF_NO(4, 1, HAVE_PKCS8)
#endif
/* internal.h defines WOLFSSL_TICKET_HAVE_ID itself with early data and
 * session tickets; record the value it leaves, whether or not internal.h
 * was included. */
#if defined(WOLFSSL_TICKET_HAVE_ID) || \
    (defined(WOLFSSL_EARLY_DATA) && defined(HAVE_SESSION_TICKET))
    WC_BCF(4, 2, WOLFSSL_TICKET_HAVE_ID)
#else
    WC_BCF_NO(4, 2, WOLFSSL_TICKET_HAVE_ID)
#endif
#ifdef HAVE_OCSP_RESPONDER
    WC_BCF(4, 3, HAVE_OCSP_RESPONDER)
#else
    WC_BCF_NO(4, 3, HAVE_OCSP_RESPONDER)
#endif
#ifdef WOLFSSL_MULTICAST
    WC_BCF(4, 4, WOLFSSL_MULTICAST)
#else
    WC_BCF_NO(4, 4, WOLFSSL_MULTICAST)
#endif
/* ssl.h defines it with OPENSSL_ALL and DTLS. */
#if defined(WOLFSSL_DTLS_MTU) || \
    (defined(OPENSSL_ALL) && defined(WOLFSSL_DTLS))
    WC_BCF(4, 5, WOLFSSL_DTLS_MTU)
#else
    WC_BCF_NO(4, 5, WOLFSSL_DTLS_MTU)
#endif
#ifdef NO_CERTS
    WC_BCF(4, 6, NO_CERTS)
#else
    WC_BCF_NO(4, 6, NO_CERTS)
#endif
#ifdef NO_PSK
    WC_BCF(4, 7, NO_PSK)
#else
    WC_BCF_NO(4, 7, NO_PSK)
#endif
#ifdef WOLFSSL_ACERT
    WC_BCF(4, 8, WOLFSSL_ACERT)
#else
    WC_BCF_NO(4, 8, WOLFSSL_ACERT)
#endif
#ifdef HAVE_KEYING_MATERIAL
    WC_BCF(4, 9, HAVE_KEYING_MATERIAL)
#else
    WC_BCF_NO(4, 9, HAVE_KEYING_MATERIAL)
#endif
#ifdef WOLFSSL_HAVE_TLS_UNIQUE
    WC_BCF(4, 10, WOLFSSL_HAVE_TLS_UNIQUE)
#else
    WC_BCF_NO(4, 10, WOLFSSL_HAVE_TLS_UNIQUE)
#endif
#ifdef HAVE_PKCS11
    WC_BCF(4, 11, HAVE_PKCS11)
#else
    WC_BCF_NO(4, 11, HAVE_PKCS11)
#endif
#ifdef WOLFSSL_EITHER_SIDE
    WC_BCF(4, 12, WOLFSSL_EITHER_SIDE)
#else
    WC_BCF_NO(4, 12, WOLFSSL_EITHER_SIDE)
#endif
#ifdef WOLFSSL_ATOMIC_OPS
    WC_BCF(4, 13, WOLFSSL_ATOMIC_OPS)
#else
    WC_BCF_NO(4, 13, WOLFSSL_ATOMIC_OPS)
#endif
#ifdef HAVE_THREAD_LS
    WC_BCF(4, 14, HAVE_THREAD_LS)
#else
    WC_BCF_NO(4, 14, HAVE_THREAD_LS)
#endif
#ifdef WC_RNG_SEED_CB
    WC_BCF(4, 15, WC_RNG_SEED_CB)
#else
    WC_BCF_NO(4, 15, WC_RNG_SEED_CB)
#endif
#ifdef WOLFSSL_TSP
    WC_BCF(4, 16, WOLFSSL_TSP)
#else
    WC_BCF_NO(4, 16, WOLFSSL_TSP)
#endif

/* ---- Macros that guard only bitfields or single bytes in sized
 * structs. Such a member can fit into existing padding, so the
 * struct's size does not change and only a feature bit tells the
 * builds apart. ---- */
#ifdef IGNORE_NAME_CONSTRAINTS
    WC_BCF(4, 17, IGNORE_NAME_CONSTRAINTS)
#else
    WC_BCF_NO(4, 17, IGNORE_NAME_CONSTRAINTS)
#endif
#ifdef IGNORE_NETSCAPE_CERT_TYPE
    WC_BCF(4, 18, IGNORE_NETSCAPE_CERT_TYPE)
#else
    WC_BCF_NO(4, 18, IGNORE_NETSCAPE_CERT_TYPE)
#endif
#ifdef WOLFSSL_RSA_VERIFY_ONLY
    WC_BCF(4, 19, WOLFSSL_RSA_VERIFY_ONLY)
#else
    WC_BCF_NO(4, 19, WOLFSSL_RSA_VERIFY_ONLY)
#endif
#ifdef WOLFSSL_SEP
    WC_BCF(4, 20, WOLFSSL_SEP)
#else
    WC_BCF_NO(4, 20, WOLFSSL_SEP)
#endif
#ifdef WOLFSSL_SM4_CCM
    WC_BCF(4, 21, WOLFSSL_SM4_CCM)
#else
    WC_BCF_NO(4, 21, WOLFSSL_SM4_CCM)
#endif
#ifdef WOLFSSL_SM4_GCM
    WC_BCF(4, 22, WOLFSSL_SM4_GCM)
#else
    WC_BCF_NO(4, 22, WOLFSSL_SM4_GCM)
#endif

/* ---- Macros guarding members narrower than 8 bytes (int, word32,
 * ...), which can sit in padding before an 8-byte-aligned member
 * without changing sizeof() but move the members after them. ---- */
#ifdef HAVE_WOLF_BIGINT
    WC_BCF(4, 23, HAVE_WOLF_BIGINT)
#else
    WC_BCF_NO(4, 23, HAVE_WOLF_BIGINT)
#endif
#ifdef WOLFSSL_APACHE_HTTPD
    WC_BCF(4, 24, WOLFSSL_APACHE_HTTPD)
#else
    WC_BCF_NO(4, 24, WOLFSSL_APACHE_HTTPD)
#endif

/* ---- Macros guarding pointers (and narrower members). A struct can be
 * aligned to 16 bytes or more (ALIGN16, WOLFSSL_USE_ALIGN), so even an
 * 8-byte pointer can sit in its padding without changing sizeof() while
 * moving the members after it. ---- */
#ifdef WOLFSSL_ASIO
    WC_BCF(4, 25, WOLFSSL_ASIO)
#else
    WC_BCF_NO(4, 25, WOLFSSL_ASIO)
#endif
#ifdef WOLFSSL_QT
    WC_BCF(4, 26, WOLFSSL_QT)
#else
    WC_BCF_NO(4, 26, WOLFSSL_QT)
#endif

/* ---- Struct sizes ----
 * Platform basics (void*, long, size_t), then WOLFSSL_X509_STORE_CTX
 * (read by verify callbacks in every TLS build) and the OpenSSL
 * compatibility structs applications allocate or read fields of (only
 * with OPENSSL_EXTRA). The library's WOLFSSL and WOLFSSL_CTX are opaque
 * to applications (only defined in internal.h) and so are not part of
 * this check. */
    WC_BCS(0, void*)
    WC_BCS(1, long)
    WC_BCS(2, size_t)
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY)
    WC_BCS(3, struct WOLFSSL_EVP_MD_CTX)
#else
    WC_BCS_NO(3, struct WOLFSSL_EVP_MD_CTX)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY)
    WC_BCS(4, struct WOLFSSL_EVP_CIPHER_CTX)
#else
    WC_BCS_NO(4, struct WOLFSSL_EVP_CIPHER_CTX)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY) && !defined(NO_HMAC)
    WC_BCS(5, struct WOLFSSL_HMAC_CTX)
#else
    WC_BCS_NO(5, struct WOLFSSL_HMAC_CTX)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY) && !defined(NO_SHA)
    WC_BCS(6, struct WOLFSSL_SHA_CTX)
#else
    WC_BCS_NO(6, struct WOLFSSL_SHA_CTX)
#endif
#if defined(OPENSSL_EXTRA) && \
    !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_SHA224)
    WC_BCS(7, struct WOLFSSL_SHA224_CTX)
#else
    WC_BCS_NO(7, struct WOLFSSL_SHA224_CTX)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY) && !defined(NO_SHA256)
    WC_BCS(8, struct WOLFSSL_SHA256_CTX)
#else
    WC_BCS_NO(8, struct WOLFSSL_SHA256_CTX)
#endif
#if defined(OPENSSL_EXTRA) && \
    !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_SHA512)
    WC_BCS(9, struct WOLFSSL_SHA512_CTX)
#else
    WC_BCS_NO(9, struct WOLFSSL_SHA512_CTX)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY) && defined(WOLFSSL_SHA3)
    WC_BCS(10, struct WOLFSSL_SHA3_CTX)
#else
    WC_BCS_NO(10, struct WOLFSSL_SHA3_CTX)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY) && !defined(NO_MD5)
    WC_BCS(11, struct WOLFSSL_MD5_CTX)
#else
    WC_BCS_NO(11, struct WOLFSSL_MD5_CTX)
#endif
#ifndef WOLFCRYPT_ONLY
    /* Not compat-only: verify callbacks read it in every TLS build. */
    WC_BCS(12, struct WOLFSSL_X509_STORE_CTX)
#else
    WC_BCS_NO(12, struct WOLFSSL_X509_STORE_CTX)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY)
    WC_BCS(13, struct WOLFSSL_EVP_PKEY)
#else
    WC_BCS_NO(13, struct WOLFSSL_EVP_PKEY)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY)
    WC_BCS(14, struct WOLFSSL_ASN1_STRING)
#else
    WC_BCS_NO(14, struct WOLFSSL_ASN1_STRING)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY)
    WC_BCS(15, struct WOLFSSL_ASN1_OBJECT)
#else
    WC_BCS_NO(15, struct WOLFSSL_ASN1_OBJECT)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY)
    WC_BCS(16, struct WOLFSSL_BIGNUM)
#else
    WC_BCS_NO(16, struct WOLFSSL_BIGNUM)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY) && !defined(NO_RSA)
    WC_BCS(17, struct WOLFSSL_RSA)
#else
    WC_BCS_NO(17, struct WOLFSSL_RSA)
#endif
#if defined(OPENSSL_EXTRA) && !defined(WOLFCRYPT_ONLY) && defined(HAVE_ECC)
    WC_BCS(18, struct WOLFSSL_EC_KEY)
#else
    WC_BCS_NO(18, struct WOLFSSL_EC_KEY)
#endif

/* ---- Values: array lengths in public structs ----
 * Each macro sets the length of an array in a public struct and may be
 * overridden (user_settings.h, CFLAGS). A longer array can fit into the
 * struct's padding, so sizeof() alone can miss it while the members after it
 * move. Where this translation unit cannot see the macro, the slot is
 * unknown and not compared. */
/* TLS and compatibility layer structs. */
#ifdef CRL_MAX_NUM_SZ
    WC_BCV(19, CRL_MAX_NUM_SZ)
#else
    WC_BCV_UNKNOWN(19, CRL_MAX_NUM_SZ)
#endif
#ifdef MAX_BIO_METHOD_NAME
    WC_BCV(20, MAX_BIO_METHOD_NAME)
#else
    WC_BCV_UNKNOWN(20, MAX_BIO_METHOD_NAME)
#endif
#ifdef WC_ASYNC_DEV_SIZE
    WC_BCV(21, WC_ASYNC_DEV_SIZE)
#else
    WC_BCV_UNKNOWN(21, WC_ASYNC_DEV_SIZE)
#endif
#ifdef WC_MAX_BLOCK_SIZE
    WC_BCV(22, WC_MAX_BLOCK_SIZE)
#else
    WC_BCV_UNKNOWN(22, WC_MAX_BLOCK_SIZE)
#endif
#ifdef WOLFSSL_MAX_IPSTR
    WC_BCV(23, WOLFSSL_MAX_IPSTR)
#else
    WC_BCV_UNKNOWN(23, WOLFSSL_MAX_IPSTR)
#endif
/* WOLFSSL_ASN1_STRING's inline buffer. */
#ifdef WC_CTC_NAME_SIZE
    WC_BCV(24, WC_CTC_NAME_SIZE)
#else
    WC_BCV_UNKNOWN(24, WC_CTC_NAME_SIZE)
#endif

#endif /* WC_BCF || WC_BCF_NO || WC_BCS* || WC_BCV* */
