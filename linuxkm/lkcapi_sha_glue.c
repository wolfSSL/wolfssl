/* lkcapi_sha_glue.c -- glue logic for SHA*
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

/* included by linuxkm/lkcapi_glue.c */
#ifndef WC_SKIP_INCLUDED_C_FILES

#ifndef LINUXKM_LKCAPI_REGISTER
    #error lkcapi_sha_glue.c included in non-LINUXKM_LKCAPI_REGISTER project.
#endif

#if defined(WC_LINUXKM_C_FALLBACK_IN_SHIMS) && defined(USE_INTEL_SPEEDUP) && \
    !defined(WC_DEBUG_FORCE_KERNEL_SETTINGS)
    #error SHA* WC_LINUXKM_C_FALLBACK_IN_SHIMS is not currently supported.
#endif

#ifdef NO_LINUXKM_DRBG_GET_RANDOM_BYTES
    #undef LINUXKM_DRBG_GET_RANDOM_BYTES
/* setup for LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT is in linuxkm_wc_port.h */
#elif defined(LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT) && \
    (defined(WOLFSSL_LINUXKM_HAVE_GET_RANDOM_CALLBACKS) || \
     defined(WOLFSSL_LINUXKM_USE_GET_RANDOM_KPROBES))
    #ifndef LINUXKM_DRBG_GET_RANDOM_BYTES
        #define LINUXKM_DRBG_GET_RANDOM_BYTES
    #endif
#else
    #ifdef LINUXKM_DRBG_GET_RANDOM_BYTES
        #error LINUXKM_DRBG_GET_RANDOM_BYTES configured with no callback model configured.
        #undef LINUXKM_DRBG_GET_RANDOM_BYTES
    #endif
#endif

#include <wolfssl/wolfcrypt/sha.h>
#include <wolfssl/wolfcrypt/hmac.h>

#ifdef LINUXKM_LKCAPI_REGISTER
    _Pragma("GCC diagnostic push");
    _Pragma("GCC diagnostic ignored \"-Wunused-parameter\"");
    _Pragma("GCC diagnostic ignored \"-Wpointer-arith\"");
    _Pragma("GCC diagnostic ignored \"-Wshadow\"");
    _Pragma("GCC diagnostic ignored \"-Wnested-externs\"");
    _Pragma("GCC diagnostic ignored \"-Wredundant-decls\"");
    _Pragma("GCC diagnostic ignored \"-Wsign-compare\"");
    _Pragma("GCC diagnostic ignored \"-Wpointer-sign\"");
    _Pragma("GCC diagnostic ignored \"-Wbad-function-cast\"");
#ifndef __clang__
    _Pragma("GCC diagnostic ignored \"-Wdiscarded-qualifiers\"");
#endif
#if defined(__GNUC__) && (__GNUC__ >= 17)
    _Pragma("GCC diagnostic ignored \"-Wconstant-logical-operand\"");
#endif
    #include <linux/acpi.h>
    #include <linux/io.h>
    #include <linux/percpu.h>
    _Pragma("GCC diagnostic pop");
#endif

#define WOLFKM_SHA1_NAME "sha1"
#define WOLFKM_SHA2_224_NAME "sha224"
#define WOLFKM_SHA2_256_NAME "sha256"
#define WOLFKM_SHA2_384_NAME "sha384"
#define WOLFKM_SHA2_512_NAME "sha512"
#define WOLFKM_SHA3_224_NAME "sha3-224"
#define WOLFKM_SHA3_256_NAME "sha3-256"
#define WOLFKM_SHA3_384_NAME "sha3-384"
#define WOLFKM_SHA3_512_NAME "sha3-512"

#define WOLFKM_SHA1_HMAC_NAME "hmac(sha1)"
#define WOLFKM_SHA2_224_HMAC_NAME "hmac(sha224)"
#define WOLFKM_SHA2_256_HMAC_NAME "hmac(sha256)"
#define WOLFKM_SHA2_384_HMAC_NAME "hmac(sha384)"
#define WOLFKM_SHA2_512_HMAC_NAME "hmac(sha512)"
#define WOLFKM_SHA3_224_HMAC_NAME "hmac(sha3-224)"
#define WOLFKM_SHA3_256_HMAC_NAME "hmac(sha3-256)"
#define WOLFKM_SHA3_384_HMAC_NAME "hmac(sha3-384)"
#define WOLFKM_SHA3_512_HMAC_NAME "hmac(sha3-512)"

#define WOLFKM_STDRNG_NAME "stdrng"

#if defined(USE_INTEL_SPEEDUP)
    #ifndef NO_AVX2_SUPPORT
        #define WOLFKM_SHA_DRIVER_ISA_EXT "-avx2"
    #else
        #define WOLFKM_SHA_DRIVER_ISA_EXT "-avx"
    #endif
#else
    #define WOLFKM_SHA_DRIVER_ISA_EXT ""
#endif

#define WOLFKM_SHA_DRIVER_SUFFIX \
    WOLFKM_SHA_DRIVER_ISA_EXT WOLFKM_DRIVER_SUFFIX_BASE

#define WOLFKM_SHA1_DRIVER ("sha1" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA2_224_DRIVER ("sha224" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA2_256_DRIVER ("sha256" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA2_384_DRIVER ("sha384" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA2_512_DRIVER ("sha512" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA3_224_DRIVER ("sha3-224" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA3_256_DRIVER ("sha3-256" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA3_384_DRIVER ("sha3-384" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA3_512_DRIVER ("sha3-512" WOLFKM_SHA_DRIVER_SUFFIX)

#define WOLFKM_SHA1_HMAC_DRIVER ("hmac-sha1" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA2_224_HMAC_DRIVER ("hmac-sha224" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA2_256_HMAC_DRIVER ("hmac-sha256" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA2_384_HMAC_DRIVER ("hmac-sha384" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA2_512_HMAC_DRIVER ("hmac-sha512" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA3_224_HMAC_DRIVER ("hmac-sha3-224" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA3_256_HMAC_DRIVER ("hmac-sha3-256" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA3_384_HMAC_DRIVER ("hmac-sha3-384" WOLFKM_SHA_DRIVER_SUFFIX)
#define WOLFKM_SHA3_512_HMAC_DRIVER ("hmac-sha3-512" WOLFKM_SHA_DRIVER_SUFFIX)

/* "nopr" signifies no "prediction resistance".  Prediction resistance entails
 * implicit reseeding of the DRBG each time its generator method is called,
 * which reduces performance and can rapidly lead to temporary entropy
 * exhaustion.  A caller that really needs PR can pass in seed data in its call
 * to our rng_alg.generate() implementation.
 */

#ifdef HAVE_ENTROPY_MEMUSE
    #define WOLFKM_STDRNG_WOLFENTROPY "-wolfentropy"
#else
    #define WOLFKM_STDRNG_WOLFENTROPY ""
#endif

#if defined(HAVE_INTEL_RDSEED) || defined(HAVE_AMD_RDSEED)
    #define WOLFKM_STDRNG_RDSEED "-rdseed"
#else
    #define WOLFKM_STDRNG_RDSEED ""
#endif

#if defined(WOLFSSL_DRBG_CTR) && defined(WOLFSSL_DRBG_CTR_AES256)
    #define WOLFKM_STDRNG_DRIVER_BASE "ctr-aes256-drbg-nopr"
#elif defined(WOLFSSL_DRBG_CTR)
    #define WOLFKM_STDRNG_DRIVER_BASE "ctr-aes128-drbg-nopr"
#elif defined(WOLFSSL_DRBG_SHA512)
    #define WOLFKM_STDRNG_DRIVER_BASE "sha2-512-drbg-nopr"
#else
    #define WOLFKM_STDRNG_DRIVER_BASE "sha2-256-drbg-nopr"
#endif

#ifdef LINUXKM_DRBG_GET_RANDOM_BYTES
    #define WOLFKM_STDRNG_DRIVER (WOLFKM_STDRNG_DRIVER_BASE \
                                  WOLFKM_STDRNG_WOLFENTROPY \
                                  WOLFKM_STDRNG_RDSEED \
                                  WOLFKM_DRIVER_SUFFIX_BASE \
                                  "-with-global-replace")
#else
    #define WOLFKM_STDRNG_DRIVER (WOLFKM_STDRNG_DRIVER_BASE \
                                  WOLFKM_STDRNG_WOLFENTROPY \
                                  WOLFKM_STDRNG_RDSEED \
                                  WOLFKM_DRIVER_SUFFIX_BASE)
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA_ALL
    #define LINUXKM_LKCAPI_REGISTER_SHA1
    #define LINUXKM_LKCAPI_REGISTER_SHA2
    #define LINUXKM_LKCAPI_REGISTER_SHA3
#endif

#ifdef LINUXKM_LKCAPI_DONT_REGISTER_SHA_ALL
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA1
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA2
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA3
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_HMAC_ALL
    #define LINUXKM_LKCAPI_REGISTER_SHA1_HMAC
    #define LINUXKM_LKCAPI_REGISTER_SHA2_HMAC
    #define LINUXKM_LKCAPI_REGISTER_SHA3_HMAC
#endif

#ifdef LINUXKM_LKCAPI_DONT_REGISTER_HMAC_ALL
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA1_HMAC
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA2_HMAC
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA3_HMAC
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA2
    #define LINUXKM_LKCAPI_REGISTER_SHA2_224
    #define LINUXKM_LKCAPI_REGISTER_SHA2_256
    #define LINUXKM_LKCAPI_REGISTER_SHA2_384
    #define LINUXKM_LKCAPI_REGISTER_SHA2_512
#endif

#ifdef LINUXKM_LKCAPI_DONT_REGISTER_SHA2
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA2_224
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA2_256
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA2_384
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA2_512
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_HMAC
    #define LINUXKM_LKCAPI_REGISTER_SHA2_224_HMAC
    #define LINUXKM_LKCAPI_REGISTER_SHA2_256_HMAC
    #define LINUXKM_LKCAPI_REGISTER_SHA2_384_HMAC
    #define LINUXKM_LKCAPI_REGISTER_SHA2_512_HMAC
#endif

#ifdef LINUXKM_LKCAPI_DONT_REGISTER_SHA2_HMAC
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA2_224_HMAC
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA2_256_HMAC
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA2_384_HMAC
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA2_512_HMAC
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA3
    #define LINUXKM_LKCAPI_REGISTER_SHA3_224
    #define LINUXKM_LKCAPI_REGISTER_SHA3_256
    #define LINUXKM_LKCAPI_REGISTER_SHA3_384
    #define LINUXKM_LKCAPI_REGISTER_SHA3_512
#endif

#ifdef LINUXKM_LKCAPI_DONT_REGISTER_SHA3
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA3_224
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA3_256
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA3_384
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA3_512
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_HMAC
    #define LINUXKM_LKCAPI_REGISTER_SHA3_224_HMAC
    #define LINUXKM_LKCAPI_REGISTER_SHA3_256_HMAC
    #define LINUXKM_LKCAPI_REGISTER_SHA3_384_HMAC
    #define LINUXKM_LKCAPI_REGISTER_SHA3_512_HMAC
#endif

#ifdef LINUXKM_LKCAPI_DONT_REGISTER_SHA3_HMAC
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA3_224_HMAC
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA3_256_HMAC
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA3_384_HMAC
    #define LINUXKM_LKCAPI_DONT_REGISTER_SHA3_512_HMAC
#endif

#if defined(NO_HMAC) && defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_HMAC) && \
    !defined(LINUXKM_LKCAPI_DONT_REGISTER_HMAC_ALL)
    #error Config conflict: target kernel has CONFIG_CRYPTO_HMAC, but module has NO_HMAC
#endif

#ifndef NO_SHA
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA1))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA1) && \
        !defined(LINUXKM_LKCAPI_REGISTER_SHA1)
        #define LINUXKM_LKCAPI_REGISTER_SHA1
    #endif
    #ifdef NO_HMAC
        #undef LINUXKM_LKCAPI_REGISTER_SHA1_HMAC
    #elif (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
           (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA1))) && \
          !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA1_HMAC) && \
          !defined(LINUXKM_LKCAPI_REGISTER_SHA1_HMAC)
        #define LINUXKM_LKCAPI_REGISTER_SHA1_HMAC
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA1) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA1)
        #error Config conflict: target kernel has CONFIG_CRYPTO_SHA1, but module has NO_SHA
    #endif

    #undef LINUXKM_LKCAPI_REGISTER_SHA1
    #undef LINUXKM_LKCAPI_REGISTER_SHA1_HMAC
#endif

#ifdef WOLFSSL_SHA224
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA256))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_224) &&            \
        !defined(LINUXKM_LKCAPI_REGISTER_SHA2_224)
        #define LINUXKM_LKCAPI_REGISTER_SHA2_224
    #endif
    #ifdef NO_HMAC
        #undef LINUXKM_LKCAPI_REGISTER_SHA2_224_HMAC
    #elif (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
           (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA256))) && \
          !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_224_HMAC) &&        \
          !defined(LINUXKM_LKCAPI_REGISTER_SHA2_224_HMAC)
        #define LINUXKM_LKCAPI_REGISTER_SHA2_224_HMAC
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA256) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_224)
        #error Config conflict: target kernel has CONFIG_CRYPTO_SHA256, but module is missing WOLFSSL_SHA224
    #endif

    #undef LINUXKM_LKCAPI_REGISTER_SHA2_224
    #undef LINUXKM_LKCAPI_REGISTER_SHA2_224_HMAC
#endif

#ifndef NO_SHA256
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA256))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_256) && \
        !defined(LINUXKM_LKCAPI_REGISTER_SHA2_256)
        #define LINUXKM_LKCAPI_REGISTER_SHA2_256
    #endif
    #ifdef NO_HMAC
        #undef LINUXKM_LKCAPI_REGISTER_SHA2_256_HMAC
    #elif (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
           (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA256))) && \
          !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_256_HMAC) &&  \
          !defined(LINUXKM_LKCAPI_REGISTER_SHA2_256_HMAC)
        #define LINUXKM_LKCAPI_REGISTER_SHA2_256_HMAC
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA256) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_256)
        #error Config conflict: target kernel has CONFIG_CRYPTO_SHA256, but module has NO_SHA256
    #endif

    #undef LINUXKM_LKCAPI_REGISTER_SHA2_256
    #undef LINUXKM_LKCAPI_REGISTER_SHA2_256_HMAC
#endif

#ifdef WOLFSSL_SHA384
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA512))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_384) && \
        !defined(LINUXKM_LKCAPI_REGISTER_SHA2_384)
        #define LINUXKM_LKCAPI_REGISTER_SHA2_384
    #endif
    #ifdef NO_HMAC
        #undef LINUXKM_LKCAPI_REGISTER_SHA2_384_HMAC
    #elif (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
           (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA512))) && \
          !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_384_HMAC) &&  \
          !defined(LINUXKM_LKCAPI_REGISTER_SHA2_384_HMAC)
        #define LINUXKM_LKCAPI_REGISTER_SHA2_384_HMAC
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA512) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_384)
        #error Config conflict: target kernel has CONFIG_CRYPTO_SHA512, but module is missing WOLFSSL_SHA384
    #endif

    #undef LINUXKM_LKCAPI_REGISTER_SHA2_384
    #undef LINUXKM_LKCAPI_REGISTER_SHA2_384_HMAC
#endif

#ifdef WOLFSSL_SHA512
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
         (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA512))) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_512) && \
        !defined(LINUXKM_LKCAPI_REGISTER_SHA2_512)
        #define LINUXKM_LKCAPI_REGISTER_SHA2_512
    #endif
    #ifdef NO_HMAC
        #undef LINUXKM_LKCAPI_REGISTER_SHA2_512_HMAC
    #elif (defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
           (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA512))) && \
          !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_512_HMAC) &&  \
          !defined(LINUXKM_LKCAPI_REGISTER_SHA2_512_HMAC)
        #define LINUXKM_LKCAPI_REGISTER_SHA2_512_HMAC
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA512) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA2_512)
        #error Config conflict: target kernel has CONFIG_CRYPTO_SHA512, but module is missing WOLFSSL_SHA512
    #endif

    #undef LINUXKM_LKCAPI_REGISTER_SHA2_512
    #undef LINUXKM_LKCAPI_REGISTER_SHA2_512_HMAC
#endif

#ifdef WOLFSSL_SHA3
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
        (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA3))
        #if !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA3_224) && \
            !defined(LINUXKM_LKCAPI_REGISTER_SHA3_224)
            #define LINUXKM_LKCAPI_REGISTER_SHA3_224
        #endif
        #if !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA3_256) && \
            !defined(LINUXKM_LKCAPI_REGISTER_SHA3_256)
            #define LINUXKM_LKCAPI_REGISTER_SHA3_256
        #endif
        #if !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA3_384) && \
            !defined(LINUXKM_LKCAPI_REGISTER_SHA3_384)
            #define LINUXKM_LKCAPI_REGISTER_SHA3_384
        #endif
        #if !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA3_512) && \
            !defined(LINUXKM_LKCAPI_REGISTER_SHA3_512)
            #define LINUXKM_LKCAPI_REGISTER_SHA3_512
        #endif
    #endif
    #ifdef NO_HMAC
        #undef LINUXKM_LKCAPI_REGISTER_SHA3_224_HMAC
        #undef LINUXKM_LKCAPI_REGISTER_SHA3_256_HMAC
        #undef LINUXKM_LKCAPI_REGISTER_SHA3_384_HMAC
        #undef LINUXKM_LKCAPI_REGISTER_SHA3_512_HMAC
    #elif defined(LINUXKM_LKCAPI_REGISTER_ALL) || \
        (defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA3))
        #if !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA3_224_HMAC) && \
            !defined(LINUXKM_LKCAPI_REGISTER_SHA3_224_HMAC)
            #define LINUXKM_LKCAPI_REGISTER_SHA3_224_HMAC
        #endif
        #if !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA3_256_HMAC) && \
            !defined(LINUXKM_LKCAPI_REGISTER_SHA3_256_HMAC)
            #define LINUXKM_LKCAPI_REGISTER_SHA3_256_HMAC
        #endif
        #if !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA3_384_HMAC) && \
            !defined(LINUXKM_LKCAPI_REGISTER_SHA3_384_HMAC)
            #define LINUXKM_LKCAPI_REGISTER_SHA3_384_HMAC
        #endif
        #if !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA3_512_HMAC) && \
            !defined(LINUXKM_LKCAPI_REGISTER_SHA3_512_HMAC)
            #define LINUXKM_LKCAPI_REGISTER_SHA3_512_HMAC
        #endif
    #endif
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_SHA3) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_SHA3)
        #error Config conflict: target kernel has CONFIG_CRYPTO_SHA3, but module is missing WOLFSSL_SHA3
    #endif

    #undef LINUXKM_LKCAPI_REGISTER_SHA3_224
    #undef LINUXKM_LKCAPI_REGISTER_SHA3_256
    #undef LINUXKM_LKCAPI_REGISTER_SHA3_384
    #undef LINUXKM_LKCAPI_REGISTER_SHA3_512
    #undef LINUXKM_LKCAPI_REGISTER_SHA3_224_HMAC
    #undef LINUXKM_LKCAPI_REGISTER_SHA3_256_HMAC
    #undef LINUXKM_LKCAPI_REGISTER_SHA3_384_HMAC
    #undef LINUXKM_LKCAPI_REGISTER_SHA3_512_HMAC
#endif

#ifdef HAVE_HASHDRBG
    #if (defined(LINUXKM_LKCAPI_REGISTER_ALL) && !defined(LINUXKM_LKCAPI_DONT_REGISTER_HASH_DRBG)) && \
        !defined(LINUXKM_LKCAPI_REGISTER_HASH_DRBG)
        #define LINUXKM_LKCAPI_REGISTER_HASH_DRBG
    #endif
    /* setup for LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT is in linuxkm_wc_port.h */
#else
    #if defined(LINUXKM_LKCAPI_REGISTER_ALL_KCONFIG) && defined(CONFIG_CRYPTO_DRBG) && \
        !defined(LINUXKM_LKCAPI_DONT_REGISTER_HASH_DRBG)
        #error Config conflict: target kernel has CONFIG_CRYPTO_DRBG, but module is missing HAVE_HASHDRBG
    #endif
    #undef LINUXKM_LKCAPI_REGISTER_HASH_DRBG
#endif

#ifndef HASH_MAX_DESCSIZE
    /* HASH_MAX_DESCSIZE debuted in 4.20 (Kees Cook's VLA-removal series) as a
     * plain 360, and was corrected in 5.2 to sizeof(struct shash_desc) + 360,
     * the descsize of the worst in-tree case, hmac(sha3-224-generic) (a nested
     * shash_desc holding a struct sha3_state).  The 5.2 definition is used
     * here.  Pre-4.20 the kernel's real registration ceiling is looser --
     * shash_prepare_alg() checks descsize/statesize against PAGE_SIZE / 8 --
     * so enforcing the modern bound is strictly safe.
     */
    #define HASH_MAX_DESCSIZE (sizeof(struct shash_desc) + 360)
#endif

/* HASH_MAX_STATESIZE added by 2b1a29ce33, kernel 6.16.  Before that it was
 * implicitly same as HASH_MAX_DESCSIZE.
 */
#ifndef HASH_MAX_STATESIZE
    #define HASH_MAX_STATESIZE HASH_MAX_DESCSIZE
#endif

#if defined(WOLFSSL_SHA3) && \
    (defined(LINUXKM_LKCAPI_REGISTER_SHA3_224) || \
     defined(LINUXKM_LKCAPI_REGISTER_SHA3_256) || \
     defined(LINUXKM_LKCAPI_REGISTER_SHA3_384) || \
     defined(LINUXKM_LKCAPI_REGISTER_SHA3_512))

struct km_sha3_state {
    union {
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_224
        struct wc_Sha3 sha3_224_state;
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_256
        struct wc_Sha3 sha3_256_state;
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_384
        struct wc_Sha3 sha3_384_state;
#endif
#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_512
        struct wc_Sha3 sha3_512_state;
#endif
        struct wc_Sha3 sha3_state;
    };
    /* pointers for the cleanup list */
    struct list_head desc_ent;
};

/* struct wc_Sha3 won't fit in HASH_MAX_DESCSIZE. */
struct km_sha3_state_by_pointer {
    struct km_sha3_state *sha3_state;
};

wc_static_assert(sizeof(struct km_sha3_state_by_pointer) <= HASH_MAX_DESCSIZE);

#ifdef WOLFSSL_LINUXKM_USE_MUTEXES
    #error LINUXKM_LKCAPI_REGISTER_SHA3 requires spinlock-based mutexes.
#endif

/* The kernel list macros provoke "pointer of type `void *' used in arithmetic",
 * and on older kernels, "nested extern declaration of
 * `__compiletime_assert_foo'".
 */
PRAGMA_DIAG_PUSH
PRAGMA("GCC diagnostic ignored \"-Wpointer-arith\"");
PRAGMA("GCC diagnostic ignored \"-Wnested-externs\"");

#include <linux/list.h>

struct km_Sha3TfmCtx {
    wolfSSL_Mutex desc_list_lock;
    struct list_head desc_list;
};

WC_MAYBE_UNUSED static int km_sha3_init_tfm(struct crypto_shash *tfm)
{
    struct km_Sha3TfmCtx *t_ctx = (struct km_Sha3TfmCtx *)crypto_shash_ctx(tfm);
    if (wc_InitMutex(&t_ctx->desc_list_lock) != 0)
        return -EINVAL;
    INIT_LIST_HEAD(&t_ctx->desc_list);
    return 0;
}

WC_MAYBE_UNUSED static void km_sha3_exit_tfm(struct crypto_shash *tfm)
{
    struct km_Sha3TfmCtx *t_ctx = (struct km_Sha3TfmCtx *)crypto_shash_ctx(tfm);
    struct km_sha3_state *s_ctx_i;
    struct km_sha3_state *next_ent;

    /* Don't need to lock the mutex to clean up, because the API contract
     * forbids any use of descs at/after exit of the associated TFM -- i.e. the
     * list holds only abandoned descs -- and we're deallocating the lock
     * besides.  Moreover, we definitely don't want to lock, so that the
     * iteration and heap operations aren't in a locked context that might make
     * desc deallocation awkward or impossible (leak).
     */
    list_for_each_entry_safe(s_ctx_i, next_ent, &t_ctx->desc_list, desc_ent) {
        list_del(&s_ctx_i->desc_ent);
        /* Use wc_Sha3_256_Free() as a proxy for unexported wc_Sha3Free()
         * (currently a no-op in kernel configs, but that could change).
         */
        wc_Sha3_256_Free(&s_ctx_i->sha3_state);
        ForceZero(s_ctx_i, sizeof(*s_ctx_i));
        free(s_ctx_i);
    }
    (void)wc_FreeMutex(&t_ctx->desc_list_lock);
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 6, 0)
/* Trampolines for WC_LINUXKM_SHA3_CRA_LIFECYCLE_INITIALIZERS, defined later. */
WC_MAYBE_UNUSED static int km_sha3_cra_init(struct crypto_tfm *tfm)
{
    return km_sha3_init_tfm(__crypto_shash_cast(tfm));
}
WC_MAYBE_UNUSED static void km_sha3_cra_exit(struct crypto_tfm *tfm)
{
    km_sha3_exit_tfm(__crypto_shash_cast(tfm));
}
#endif

WC_MAYBE_UNUSED static int km_sha3_alloc_tstate(struct shash_desc *desc) {
    struct km_Sha3TfmCtx *t_ctx =
        (struct km_Sha3TfmCtx *)crypto_shash_ctx(desc->tfm);
    struct km_sha3_state_by_pointer *s_ctx = (struct km_sha3_state_by_pointer *)shash_desc_ctx(desc);
    s_ctx->sha3_state = (struct km_sha3_state *)malloc(sizeof(struct km_sha3_state));
    if (! s_ctx->sha3_state)
        return -ENOMEM;

    /* Must zero here to make unconditionally safe for wc_Sha3_256_Free() in
     * km_sha3_exit_tfm() (currently a no-op in kernel configs, but that could
     * change).
     */
    XMEMSET(&s_ctx->sha3_state->sha3_state, 0, sizeof s_ctx->sha3_state->sha3_state);

    if (wc_LockMutex(&t_ctx->desc_list_lock) != 0) {
        free(s_ctx->sha3_state);
        s_ctx->sha3_state = NULL;
        return -EINVAL;
    }
    list_add(&s_ctx->sha3_state->desc_ent, &t_ctx->desc_list);
    (void)wc_UnLockMutex(&t_ctx->desc_list_lock);

    return 0;
}

WC_MAYBE_UNUSED static void km_sha3_free_tstate(struct shash_desc *desc) {
    struct km_Sha3TfmCtx *t_ctx =
        (struct km_Sha3TfmCtx *)crypto_shash_ctx(desc->tfm);
    struct km_sha3_state_by_pointer *s_ctx = (struct km_sha3_state_by_pointer *)shash_desc_ctx(desc);

    if (s_ctx->sha3_state == NULL)
        return;

    if (wc_LockMutex(&t_ctx->desc_list_lock) != 0)
        return;
    list_del(&s_ctx->sha3_state->desc_ent);
    (void)wc_UnLockMutex(&t_ctx->desc_list_lock);

    wc_Sha3_256_Free(&s_ctx->sha3_state->sha3_state);
    ForceZero(s_ctx->sha3_state, sizeof *s_ctx->sha3_state);
    free(s_ctx->sha3_state);
    s_ctx->sha3_state = NULL;
}

WC_MAYBE_UNUSED static int sha3_test_once(void) {
    static int once = 0;
    static int ret;
    if (! once) {
        ret = sha3_test();
        once = 1;
    }
    return ret;
}

PRAGMA_DIAG_POP

/* Serialized SHA-3 state for .export / .import.  This is the canonical
 * {core, block, len} form the kernel budgets HASH_MAX_STATESIZE for -- worst
 * case sha3-224, 200 + 144 + 1.  Deliberately NOT a struct copy of wc_Sha3:
 * that carries the full 200-byte t[] plus heap/devId/fn-ptrs, which would both
 * blow the statesize budget and ship non-portable, non-state fields across
 * descs.  s[] and t[] are stored in native byte order -- export/import always
 * round-trips within one host, so no canonical encoding is needed. */
struct km_sha3_export_state {
    byte   s[sizeof(((struct wc_Sha3 *)0)->s)]; /* KECCAK sponge, 200 bytes */
    byte   t[WC_SHA3_224_BLOCK_SIZE];           /* pending block; 144 = max rate
                                                 * of the registered SHA-3
                                                 * variants (sha3-224) */
    byte   i;                                   /* valid bytes in t[]; always
                                                 * < rate <= 144, since
                                                 * Sha3Final rejects i >= rate */
};

wc_static_assert(sizeof(struct km_sha3_export_state) <= HASH_MAX_STATESIZE);

/* Non-destructive: serialize the live sponge into the caller's statesize
 * buffer, leaving the desc (and its cleanup-list node) intact for continued
 * streaming.  Variant-agnostic -- s/t/i live at the same offset in every union
 * member, so the generic .sha3_state accessor serves all four. */
WC_MAYBE_UNUSED static int km_sha3_export(struct shash_desc *desc, void *out)
{
    struct km_sha3_state_by_pointer *ctx = (struct km_sha3_state_by_pointer *)shash_desc_ctx(desc);
    struct km_sha3_export_state *blob = (struct km_sha3_export_state *)out;
    const struct wc_Sha3 *sha3;

    if (ctx->sha3_state == NULL)
        return -EINVAL;
    sha3 = &ctx->sha3_state->sha3_state;

    /* i < rate <= sizeof(blob->t) always; guard defensively so a corrupted
     * live state can't overrun blob->t. */
    if (sha3->i > sizeof(blob->t))
        return -EINVAL;

    XMEMCPY(blob->s, sha3->s, sizeof(blob->s));
    XMEMSET(blob->t, 0, sizeof(blob->t));
    XMEMCPY(blob->t, sha3->t, sha3->i);
    blob->i = (byte)sha3->i;

    return 0;
}

/* Kernel-API export/import test coverage.  Exercises the cross-desc path that
 * distinguishes real state serialization from pointer aliasing: testmgr's
 * reimport divisions are same-desc, so a default memcpy of the desc pointer
 * would round-trip within one desc yet double-free across two.  Here we export
 * mid-stream, import into a distinct poisoned desc, finish BOTH independently,
 * and require both to match a one-shot reference -- plus statesize and
 * malformed-blob rejection probes.
 */
WC_MAYBE_UNUSED static int km_sha3_test_export_import(
    const char *cra_name, const char *cra_driver_name, unsigned int block_size)
{
    int ret;
    struct crypto_shash *tfm = NULL;
    struct shash_desc *desc = NULL;
    struct shash_desc *desc2 = NULL;
    struct km_sha3_export_state *blob = NULL;
    size_t desc_size = 0;
    unsigned int split, i;
    byte msg[300];
    byte ref[WC_SHA3_512_DIGEST_SIZE];
    byte tag[WC_SHA3_512_DIGEST_SIZE];

    for (i = 0; i < (unsigned int)sizeof(msg); i++)
        msg[i] = (byte)(i * 7 + 1);

    tfm = crypto_alloc_shash(cra_name, 0, 0);
    if (IS_ERR(tfm)) {
        ret = (int)PTR_ERR(tfm);
        pr_err("error: crypto_alloc_shash(%s) failed: %d\n", cra_name, ret);
        return ret;
    }

    if (crypto_shash_statesize(tfm) != sizeof(struct km_sha3_export_state)) {
        pr_err("error: %s statesize %u != expected %u\n", cra_driver_name,
               crypto_shash_statesize(tfm),
               (unsigned int)sizeof(struct km_sha3_export_state));
        ret = -EINVAL;
        goto out;
    }

    desc_size = sizeof(struct shash_desc) + crypto_shash_descsize(tfm);
    desc = (struct shash_desc *)malloc(desc_size);
    desc2 = (struct shash_desc *)malloc(desc_size);
    blob = (struct km_sha3_export_state *)malloc(sizeof(*blob));
    if ((desc == NULL) || (desc2 == NULL) || (blob == NULL)) {
        ret = -ENOMEM;
        goto out;
    }
    XMEMSET(desc, 0, desc_size);
    desc->tfm = tfm;

    /* Reference digest over the whole message. */
    ret = crypto_shash_init(desc);
    if (ret == 0)
        ret = crypto_shash_update(desc, msg, sizeof(msg));
    if (ret == 0)
        ret = crypto_shash_final(desc, ref);
    if (ret) {
        pr_err("error: %s reference digest failed: %d\n", cra_driver_name, ret);
        goto out;
    }

    /* Split leaves block_size/2 unabsorbed bytes, so the export blob carries a
     * non-empty partial block for every variant (rate 72..144).
     */
    split = block_size + block_size / 2;

    ret = crypto_shash_init(desc);
    if (ret == 0)
        ret = crypto_shash_update(desc, msg, split);
    if (ret == 0)
        ret = crypto_shash_export(desc, blob);
    if (ret) {
        pr_err("error: %s export sequence failed: %d\n", cra_driver_name, ret);
        goto out;
    }

    /* Import into a poisoned second desc: import must not read prior ctx. */
    XMEMSET(desc2, 0xa5, desc_size);
    desc2->tfm = tfm;
    ret = crypto_shash_import(desc2, blob);
    if (ret == 0)
        ret = crypto_shash_update(desc2, msg + split, sizeof(msg) - split);
    if (ret == 0)
        ret = crypto_shash_final(desc2, tag);
    if (ret) {
        pr_err("error: %s import sequence failed: %d\n", cra_driver_name, ret);
        goto out;
    }
    if (XMEMCMP(tag, ref, crypto_shash_digestsize(tfm)) != 0) {
        pr_err("error: %s import-continuation digest mismatch\n",
               cra_driver_name);
        ret = -EBADMSG;
        goto out;
    }

    /* The exporting desc must remain live and independent of desc2. */
    ret = crypto_shash_update(desc, msg + split, sizeof(msg) - split);
    if (ret == 0)
        ret = crypto_shash_final(desc, tag);
    if (ret) {
        pr_err("error: %s post-export continuation failed: %d\n",
               cra_driver_name, ret);
        goto out;
    }
    if (XMEMCMP(tag, ref, crypto_shash_digestsize(tfm)) != 0) {
        pr_err("error: %s post-export digest mismatch\n", cra_driver_name);
        ret = -EBADMSG;
        goto out;
    }

    /* Malformed state (partial length >= rate) must be rejected before any
     * allocation or installation.
     */
    blob->i = (byte)block_size;
    if (crypto_shash_import(desc2, blob) == 0) {
        pr_err("error: %s import accepted out-of-range partial length\n",
               cra_driver_name);
        ret = -EINVAL;
        goto out;
    }

    ret = 0;

out:

    free(blob);
    free(desc2);
    free(desc);
    if (tfm)
        crypto_free_shash(tfm);

    return ret;
}

#endif /* WOLFSSL_SHA3 && LINUXKM_LKCAPI_REGISTER_SHA3_* */

#define WC_LINUXKM_SHA1_IMPLEMENT(name, s_name, digest_size, block_size,   \
                                  this_cra_name, this_cra_driver_name,     \
                                  init_f, update_f, final_f,               \
                                  free_f, test_routine)                    \
                                                                           \
                                                                           \
wc_static_assert(sizeof(struct s_name) <= HASH_MAX_DESCSIZE);              \
wc_static_assert(sizeof(struct s_name) <= HASH_MAX_STATESIZE);             \
                                                                           \
static int km_ ## name ## _init(struct shash_desc *desc) {                 \
    struct s_name *ctx = (struct s_name *)shash_desc_ctx(desc);            \
                                                                           \
    int ret = init_f(ctx);                                                 \
    if (ret == 0)                                                          \
        return 0;                                                          \
    else                                                                   \
        return lkcapi_wc_errno(ret, -EINVAL);                              \
}                                                                          \
                                                                           \
static int km_ ## name ## _update(struct shash_desc *desc, const u8 *data, \
                                  unsigned int len)                        \
{                                                                          \
    struct s_name *ctx = (struct s_name *)shash_desc_ctx(desc);            \
                                                                           \
    int ret = update_f(ctx, data, len);                                    \
                                                                           \
    if (ret == 0)                                                          \
        return 0;                                                          \
    else {                                                                 \
        free_f(ctx);                                                       \
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);                     \
    }                                                                      \
}                                                                          \
                                                                           \
static int km_ ## name ## _final(struct shash_desc *desc, u8 *out) {       \
    struct s_name *ctx = (struct s_name *)shash_desc_ctx(desc);            \
                                                                           \
    int ret = final_f(ctx, out);                                           \
                                                                           \
    free_f(ctx);                                                           \
                                                                           \
    if (ret == 0)                                                          \
        return 0;                                                          \
    else                                                                   \
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);                     \
}                                                                          \
                                                                           \
static int km_ ## name ## _finup(struct shash_desc *desc, const u8 *data,  \
                                 unsigned int len, u8 *out)                \
{                                                                          \
    struct s_name *ctx = (struct s_name *)shash_desc_ctx(desc);            \
                                                                           \
    int ret = update_f(ctx, data, len);                                    \
                                                                           \
    if (ret != 0) {                                                        \
        free_f(ctx);                                                       \
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);                     \
    }                                                                      \
                                                                           \
    return km_ ## name ## _final(desc, out);                               \
}                                                                          \
                                                                           \
static int km_ ## name ## _digest(struct shash_desc *desc, const u8 *data, \
                                  unsigned int len, u8 *out)               \
{                                                                          \
    int ret = km_ ## name ## _init(desc);                                  \
    if (ret != 0)                                                          \
        return ret;                                                        \
    return km_ ## name ## _finup(desc, data, len, out);                    \
}                                                                          \
                                                                           \
                                                                           \
static struct shash_alg name ## _alg =                                     \
{                                                                          \
    .digestsize     =       (digest_size),                                 \
    .init           =       km_ ## name ## _init,                          \
    .update         =       km_ ## name ## _update,                        \
    .final          =       km_ ## name ## _final,                         \
    .finup          =       km_ ## name ## _finup,                         \
    .digest         =       km_ ## name ## _digest,                        \
    .descsize       =       sizeof(struct s_name),                         \
    .base           =       {                                              \
        .cra_name        =      (this_cra_name),                           \
        .cra_driver_name =      (this_cra_driver_name),                    \
        .cra_priority    =      WOLFSSL_LINUXKM_LKCAPI_PRIORITY,           \
        .cra_blocksize   =      (block_size),                              \
        .cra_module      =      THIS_MODULE                                \
    }                                                                      \
};                                                                         \
static int name ## _alg_loaded = 0;                                        \
                                                                           \
static int linuxkm_test_ ## name(void) {                                   \
    wc_test_ret_t ret = test_routine();                                    \
    if (ret >= 0)                                                          \
        return check_shash_driver_masking(NULL /* tfm */, this_cra_name,   \
                                          this_cra_driver_name);           \
    else {                                                                 \
        wc_test_render_error_message("linuxkm_test_" #name " failed: ",    \
                                     ret);                                 \
        return WC_TEST_RET_DEC_EC(ret);                                    \
    }                                                                      \
}                                                                          \
                                                                           \
struct wc_swallow_the_semicolon

#if defined(WOLFSSL_SMALL_STACK_CACHE) && \
    (!defined(WC_HAVE_SHA2_NO_SMALL_STACK) || !defined(WC_SHA2_NO_SMALL_STACK))
    /* The glue layer needs to take ownership of the .W working buffer to assure
     * it can't leak on abandoned descs, or double-free on export-import cycled
     * descs.  It's small enough to fit comfortably on the stack, so there's
     * almost no overhead associated with this.
     *
     * Eager allocation of .W in SHA-2 init is to assure no heap operations in
     * SHA-2 after init, mitigating an infinite recursion:  The wolfCrypt DRBG
     * sits atop SHA-2, and when LINUXKM_DRBG_GET_RANDOM_BYTES &&
     * WOLFSSL_LINUXKM_HAVE_GET_RANDOM_CALLBACKS && CONFIG_SLAB_FREELIST_RANDOM,
     * it sits _under_ the kernel heap.
     */
    #define WC_LINUXKM_SHA2_FREE_W(s) do { free((s)->W); (s)->W = NULL; } while (0)
    #define WC_LINUXKM_SHA2_DECL_W(s, l) wc_static_assert((l) % sizeof (s)->W[0] == 0); \
                                         typeof((s)->W[0]) w_buf[(l) / sizeof (s)->W[0]]
    #define WC_LINUXKM_SHA2_PUSH_W(s) { (s)->W = w_buf
    #define WC_LINUXKM_SHA2_POP_W(s) ForceZero(w_buf, sizeof w_buf); (s)->W = NULL; } WC_DO_NOTHING
#else
    #define WC_LINUXKM_SHA2_FREE_W(s) WC_DO_NOTHING
    #define WC_LINUXKM_SHA2_DECL_W(s, l) struct wc_swallow_the_semicolon
    #define WC_LINUXKM_SHA2_PUSH_W(s) { WC_DO_NOTHING
    #define WC_LINUXKM_SHA2_POP_W(s) } WC_DO_NOTHING
#endif

/* WC_SHA*_W_SIZE are only used when WC_LINUXKM_SHA2_FREE_W() and friends are
 * substantively implemented.
 */
#ifndef WC_SHA256_W_SIZE
    #ifdef WC_SHA256_TSCRATCH_SIZE
        /* The transform reads W as its full caller-owned scratch. */
        #define WC_SHA256_W_SIZE WC_SHA256_TSCRATCH_SIZE
    #else /* old FIPS */
        #define WC_SHA256_W_SIZE (sizeof(word32) * WC_SHA256_BLOCK_SIZE)
    #endif
#endif
#ifndef WC_SHA512_W_SIZE
    #ifdef WC_SHA512_TSCRATCH_SIZE
        #define WC_SHA512_W_SIZE \
            (WC_SHA512_TSCRATCH_SIZE + WC_SHA512_BLOCK_SIZE)
    #else /* old FIPS */
        #define WC_SHA512_W_SIZE ((sizeof(word64) * 16) + WC_SHA512_BLOCK_SIZE)
    #endif
#endif

#define WC_LINUXKM_SHA2_IMPLEMENT(name, s_name, digest_size, block_size,   \
                                  W_size,                                  \
                                  this_cra_name, this_cra_driver_name,     \
                                  init_f, update_f, final_f,               \
                                  free_f, test_routine)                    \
                                                                           \
                                                                           \
wc_static_assert(sizeof(struct s_name) <= HASH_MAX_DESCSIZE);              \
wc_static_assert(sizeof(struct s_name) <= HASH_MAX_STATESIZE);             \
                                                                           \
static int km_ ## name ## _init(struct shash_desc *desc) {                 \
    struct s_name *ctx = (struct s_name *)shash_desc_ctx(desc);            \
                                                                           \
    int ret = init_f(ctx);                                                 \
    if (ret == 0) {                                                        \
        WC_LINUXKM_SHA2_FREE_W(ctx);                                       \
        return 0;                                                          \
    }                                                                      \
    else                                                                   \
        return lkcapi_wc_errno(ret, -EINVAL);                              \
}                                                                          \
                                                                           \
static int km_ ## name ## _update(struct shash_desc *desc, const u8 *data, \
                                  unsigned int len)                        \
{                                                                          \
    struct s_name *ctx = (struct s_name *)shash_desc_ctx(desc);            \
    int ret;                                                               \
    WC_LINUXKM_SHA2_DECL_W(ctx, W_size);                                   \
                                                                           \
    WC_LINUXKM_SHA2_PUSH_W(ctx);                                           \
    ret = update_f(ctx, data, len);                                        \
    WC_LINUXKM_SHA2_POP_W(ctx);                                            \
                                                                           \
    if (ret == 0)                                                          \
        return 0;                                                          \
    else {                                                                 \
        free_f(ctx);                                                       \
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);                     \
    }                                                                      \
}                                                                          \
                                                                           \
static int km_ ## name ## _final(struct shash_desc *desc, u8 *out) {       \
    struct s_name *ctx = (struct s_name *)shash_desc_ctx(desc);            \
    int ret;                                                               \
    WC_LINUXKM_SHA2_DECL_W(ctx, W_size);                                   \
                                                                           \
    WC_LINUXKM_SHA2_PUSH_W(ctx);                                           \
    ret = final_f(ctx, out);                                               \
    WC_LINUXKM_SHA2_POP_W(ctx);                                            \
                                                                           \
    free_f(ctx);                                                           \
                                                                           \
    if (ret == 0)                                                          \
        return 0;                                                          \
    else                                                                   \
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);                     \
}                                                                          \
                                                                           \
static int km_ ## name ## _finup(struct shash_desc *desc, const u8 *data,  \
                                 unsigned int len, u8 *out)                \
{                                                                          \
    struct s_name *ctx = (struct s_name *)shash_desc_ctx(desc);            \
    int ret;                                                               \
    WC_LINUXKM_SHA2_DECL_W(ctx, W_size);                                   \
                                                                           \
    WC_LINUXKM_SHA2_PUSH_W(ctx);                                           \
    ret = update_f(ctx, data, len);                                        \
    WC_LINUXKM_SHA2_POP_W(ctx);                                            \
                                                                           \
    if (ret != 0) {                                                        \
        free_f(ctx);                                                       \
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);                     \
    }                                                                      \
                                                                           \
    WC_LINUXKM_SHA2_PUSH_W(ctx);                                           \
    ret = final_f(ctx, out);                                               \
    WC_LINUXKM_SHA2_POP_W(ctx);                                            \
                                                                           \
    free_f(ctx);                                                           \
                                                                           \
    if (ret == 0)                                                          \
        return 0;                                                          \
    else                                                                   \
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);                     \
}                                                                          \
                                                                           \
static int km_ ## name ## _digest(struct shash_desc *desc, const u8 *data, \
                                  unsigned int len, u8 *out)               \
{                                                                          \
    struct s_name *ctx = (struct s_name *)shash_desc_ctx(desc);            \
    int ret;                                                               \
                                                                           \
    ret = init_f(ctx);                                                     \
    if (ret != 0)                                                          \
        return lkcapi_wc_errno(ret, -EINVAL);                              \
                                                                           \
    ret = update_f(ctx, data, len);                                        \
                                                                           \
    if (ret == 0)                                                          \
        ret = final_f(ctx, out);                                           \
                                                                           \
    free_f(ctx);                                                           \
                                                                           \
    if (ret == 0)                                                          \
        return 0;                                                          \
    else                                                                   \
        return lkcapi_wc_errno(ret, -EINVAL);                              \
}                                                                          \
                                                                           \
                                                                           \
static struct shash_alg name ## _alg =                                     \
{                                                                          \
    .digestsize     =       (digest_size),                                 \
    .init           =       km_ ## name ## _init,                          \
    .update         =       km_ ## name ## _update,                        \
    .final          =       km_ ## name ## _final,                         \
    .finup          =       km_ ## name ## _finup,                         \
    .digest         =       km_ ## name ## _digest,                        \
    .descsize       =       sizeof(struct s_name),                         \
    .base           =       {                                              \
        .cra_name        =      (this_cra_name),                           \
        .cra_driver_name =      (this_cra_driver_name),                    \
        .cra_priority    =      WOLFSSL_LINUXKM_LKCAPI_PRIORITY,           \
        .cra_blocksize   =      (block_size),                              \
        .cra_module      =      THIS_MODULE                                \
    }                                                                      \
};                                                                         \
static int name ## _alg_loaded = 0;                                        \
                                                                           \
static int linuxkm_test_ ## name(void) {                                   \
    wc_test_ret_t ret = test_routine();                                    \
    if (ret >= 0)                                                          \
        return check_shash_driver_masking(NULL /* tfm */, this_cra_name,   \
                                          this_cra_driver_name);           \
    else {                                                                 \
        wc_test_render_error_message("linuxkm_test_" #name " failed: ",    \
                                     ret);                                 \
        return WC_TEST_RET_DEC_EC(ret);                                    \
    }                                                                      \
}                                                                          \
                                                                           \
struct wc_swallow_the_semicolon

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
    #define WC_LINUXKM_SHA3_TFM_LIFECYCLE_INITIALIZERS                     \
        .init_tfm       =       km_sha3_init_tfm,                          \
        .exit_tfm       =       km_sha3_exit_tfm,
    #define WC_LINUXKM_SHA3_CRA_LIFECYCLE_INITIALIZERS
#else
    /* shash_alg.init_tfm/.exit_tfm debuted in kernel 5.6.  On earlier
     * kernels, route the tfm lifecycle through base.cra_init/.cra_exit,
     * which crypto_create_tfm() has honored (after the shash frontend init,
     * with the same ctx at the same pointer) on every kernel.  The
     * state-by-pointer scheme itself is version-independent.
     *
     * Note the core calls cra_init/cra_exit only while tfm->exit is NULL.
     * The pre-5.6 shash frontend never sets it, so both always fire on the
     * shash tfm proper.  Wrapper tfms (ahash-over-shash, and the crypto_hash
     * compat shim of <4.6) do set it, so neither fires on the wrapper, whose
     * ctx is a bare pointer -- the wrapper instead creates/frees an inner
     * shash tfm, which is where these run.
     *
     * The trampolines themselves (km_sha3_cra_init/_exit) are defined beside
     * km_sha3_init_tfm/_exit_tfm, inside the SHA-3 registration gate.
     */
    #define WC_LINUXKM_SHA3_TFM_LIFECYCLE_INITIALIZERS
    #define WC_LINUXKM_SHA3_CRA_LIFECYCLE_INITIALIZERS                     \
        .cra_init        =      km_sha3_cra_init,                          \
        .cra_exit        =      km_sha3_cra_exit,
#endif

#define WC_LINUXKM_SHA3_IMPLEMENT(name, digest_size, block_size,           \
                                  this_cra_name, this_cra_driver_name,     \
                                  init_f, update_f, final_f,               \
                                  free_f, test_routine)                    \
                                                                           \
                                                                           \
static int km_ ## name ## _init(struct shash_desc *desc) {                 \
    struct km_sha3_state_by_pointer *ctx =                                 \
        (struct km_sha3_state_by_pointer *)shash_desc_ctx(desc);           \
    int ret;                                                               \
                                                                           \
    ret = km_sha3_alloc_tstate(desc);                                      \
    if (ret)                                                               \
        return ret;                                                        \
    ret = init_f(&ctx->sha3_state-> name ## _state, NULL, INVALID_DEVID);  \
    if (ret == 0)                                                          \
        return 0;                                                          \
    else {                                                                 \
        km_sha3_free_tstate(desc);                                         \
        return lkcapi_wc_errno(ret, -EINVAL);                              \
    }                                                                      \
}                                                                          \
                                                                           \
static int km_ ## name ## _update(struct shash_desc *desc, const u8 *data, \
                                  unsigned int len)                        \
{                                                                          \
    struct km_sha3_state_by_pointer *ctx =                                 \
        (struct km_sha3_state_by_pointer *)shash_desc_ctx(desc);           \
                                                                           \
    int ret = update_f(&ctx->sha3_state-> name ## _state, data, len);      \
                                                                           \
    if (ret == 0)                                                          \
        return 0;                                                          \
    else {                                                                 \
        km_sha3_free_tstate(desc);                                         \
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);                     \
    }                                                                      \
}                                                                          \
                                                                           \
static int km_ ## name ## _final(struct shash_desc *desc, u8 *out) {       \
    struct km_sha3_state_by_pointer *ctx =                                 \
        (struct km_sha3_state_by_pointer *)shash_desc_ctx(desc);           \
                                                                           \
    int ret = final_f(&ctx->sha3_state-> name ## _state, out);             \
                                                                           \
    km_sha3_free_tstate(desc);                                             \
    if (ret == 0)                                                          \
        return 0;                                                          \
    else                                                                   \
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);                     \
}                                                                          \
                                                                           \
static int km_ ## name ## _finup(struct shash_desc *desc, const u8 *data,  \
                                 unsigned int len, u8 *out)                \
{                                                                          \
    struct km_sha3_state_by_pointer *ctx =                                 \
        (struct km_sha3_state_by_pointer *)shash_desc_ctx(desc);           \
                                                                           \
    int ret = update_f(&ctx->sha3_state-> name ## _state, data, len);      \
                                                                           \
    if (ret != 0) {                                                        \
        km_sha3_free_tstate(desc);                                         \
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);                     \
    }                                                                      \
                                                                           \
    return km_ ## name ## _final(desc, out);                               \
}                                                                          \
                                                                           \
static int km_ ## name ## _digest(struct shash_desc *desc, const u8 *data, \
                                  unsigned int len, u8 *out)               \
{                                                                          \
    struct km_sha3_state sha3_state;                                       \
    int ret;                                                               \
                                                                           \
    (void)desc;                                                            \
    ret = init_f(&sha3_state. name ## _state, NULL, INVALID_DEVID);        \
    if (ret != 0)                                                          \
        return lkcapi_wc_errno(ret, -EINVAL);                              \
    ret = update_f(&sha3_state. name ## _state, data, len);                \
    if (ret == 0)                                                          \
        ret = final_f(&sha3_state. name ## _state, out);                   \
                                                                           \
    free_f(&sha3_state. name ## _state);                                   \
    ForceZero(&sha3_state, sizeof sha3_state);                             \
                                                                           \
    return ret == 0 ? 0 : lkcapi_wc_errno(ret, -EINVAL);                   \
}                                                                          \
                                                                           \
static int km_ ## name ## _import(struct shash_desc *desc,                 \
                                  const void *in)                          \
{                                                                          \
    struct km_sha3_state_by_pointer *ctx =                                 \
        (struct km_sha3_state_by_pointer *)shash_desc_ctx(desc);           \
    const struct km_sha3_export_state *blob =                              \
        (const struct km_sha3_export_state *)in;                           \
    struct wc_Sha3 *sha3;                                                  \
    int ret;                                                               \
                                                                           \
    if (blob->i >= (block_size))                                           \
        return -EINVAL;                                                    \
                                                                           \
    ret = km_sha3_alloc_tstate(desc);                                      \
    if (ret)                                                               \
        return ret;                                                        \
                                                                           \
    sha3 = &ctx->sha3_state-> name ## _state;                              \
    ret = init_f(sha3, NULL, INVALID_DEVID);                               \
    if (ret != 0) {                                                        \
        km_sha3_free_tstate(desc);                                         \
        return lkcapi_wc_errno(ret, -EINVAL);                              \
    }                                                                      \
                                                                           \
    XMEMCPY(sha3->s, blob->s, sizeof(sha3->s));                            \
    XMEMCPY(sha3->t, blob->t, blob->i);                                    \
    XMEMSET(sha3->t + blob->i, 0, sizeof(sha3->t) - blob->i);              \
    sha3->i = blob->i;                                                     \
                                                                           \
    return 0;                                                              \
}                                                                          \
                                                                           \
wc_static_assert((block_size) <=                                           \
                 sizeof(((struct km_sha3_export_state *)0)->t));           \
                                                                           \
                                                                           \
static struct shash_alg name ## _alg =                                     \
{                                                                          \
    WC_LINUXKM_SHA3_TFM_LIFECYCLE_INITIALIZERS                             \
    .digestsize     =       (digest_size),                                 \
    .init           =       km_ ## name ## _init,                          \
    .update         =       km_ ## name ## _update,                        \
    .final          =       km_ ## name ## _final,                         \
    .finup          =       km_ ## name ## _finup,                         \
    .digest         =       km_ ## name ## _digest,                        \
    .descsize       =       sizeof(struct km_sha3_state_by_pointer),       \
    .export         =       km_sha3_export,                                \
    .import         =       km_ ## name ## _import,                        \
    .statesize      =       sizeof(struct km_sha3_export_state),           \
    .base           =       {                                              \
        .cra_name        =      (this_cra_name),                           \
        .cra_driver_name =      (this_cra_driver_name),                    \
        .cra_priority    =      WOLFSSL_LINUXKM_LKCAPI_PRIORITY,           \
        .cra_blocksize   =      (block_size),                              \
        .cra_ctxsize     =      sizeof(struct km_Sha3TfmCtx),              \
        WC_LINUXKM_SHA3_CRA_LIFECYCLE_INITIALIZERS                         \
        .cra_module      =      THIS_MODULE                                \
    }                                                                      \
};                                                                         \
static int name ## _alg_loaded = 0;                                        \
                                                                           \
static int linuxkm_test_ ## name(void) {                                   \
    wc_test_ret_t ret = test_routine();                                    \
    if (ret < 0) {                                                         \
        wc_test_render_error_message("linuxkm_test_" #name " failed: ",    \
                                     ret);                                 \
        return WC_TEST_RET_DEC_EC(ret);                                    \
    }                                                                      \
    ret = check_shash_driver_masking(NULL /* tfm */, this_cra_name,        \
                                      this_cra_driver_name);               \
    if (ret)                                                               \
        return ret;                                                        \
    return km_sha3_test_export_import(this_cra_name, this_cra_driver_name, \
                                      (block_size));                       \
}                                                                          \
                                                                           \
struct wc_swallow_the_semicolon

#ifdef LINUXKM_LKCAPI_REGISTER_SHA1
    WC_LINUXKM_SHA1_IMPLEMENT(sha1, wc_Sha, WC_SHA_DIGEST_SIZE, WC_SHA_BLOCK_SIZE,
                             WOLFKM_SHA1_NAME, WOLFKM_SHA1_DRIVER,
                             wc_InitSha, wc_ShaUpdate, wc_ShaFinal,
                             wc_ShaFree, sha_test);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_224
    WC_LINUXKM_SHA2_IMPLEMENT(sha2_224, wc_Sha256, WC_SHA224_DIGEST_SIZE, WC_SHA224_BLOCK_SIZE,
                             WC_SHA256_W_SIZE,
                             WOLFKM_SHA2_224_NAME, WOLFKM_SHA2_224_DRIVER,
                             wc_InitSha224, wc_Sha224Update, wc_Sha224Final,
                             wc_Sha224Free, sha224_test);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_256
    WC_LINUXKM_SHA2_IMPLEMENT(sha2_256, wc_Sha256, WC_SHA256_DIGEST_SIZE, WC_SHA256_BLOCK_SIZE,
                             WC_SHA256_W_SIZE,
                             WOLFKM_SHA2_256_NAME, WOLFKM_SHA2_256_DRIVER,
                             wc_InitSha256, wc_Sha256Update, wc_Sha256Final,
                             wc_Sha256Free, sha256_test);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_384
    WC_LINUXKM_SHA2_IMPLEMENT(sha2_384, wc_Sha512, WC_SHA384_DIGEST_SIZE, WC_SHA384_BLOCK_SIZE,
                             WC_SHA512_W_SIZE,
                             WOLFKM_SHA2_384_NAME, WOLFKM_SHA2_384_DRIVER,
                             wc_InitSha384, wc_Sha384Update, wc_Sha384Final,
                             wc_Sha384Free, sha384_test);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_512
    WC_LINUXKM_SHA2_IMPLEMENT(sha2_512, wc_Sha512, WC_SHA512_DIGEST_SIZE, WC_SHA512_BLOCK_SIZE,
                             WC_SHA512_W_SIZE,
                             WOLFKM_SHA2_512_NAME, WOLFKM_SHA2_512_DRIVER,
                             wc_InitSha512, wc_Sha512Update, wc_Sha512Final,
                             wc_Sha512Free, sha512_test);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_224
    WC_LINUXKM_SHA3_IMPLEMENT(sha3_224, WC_SHA3_224_DIGEST_SIZE, WC_SHA3_224_BLOCK_SIZE,
                             WOLFKM_SHA3_224_NAME, WOLFKM_SHA3_224_DRIVER,
                             wc_InitSha3_224, wc_Sha3_224_Update, wc_Sha3_224_Final,
                             wc_Sha3_224_Free, sha3_test_once);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_256
    WC_LINUXKM_SHA3_IMPLEMENT(sha3_256, WC_SHA3_256_DIGEST_SIZE, WC_SHA3_256_BLOCK_SIZE,
                             WOLFKM_SHA3_256_NAME, WOLFKM_SHA3_256_DRIVER,
                             wc_InitSha3_256, wc_Sha3_256_Update, wc_Sha3_256_Final,
                             wc_Sha3_256_Free, sha3_test_once);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_384
    WC_LINUXKM_SHA3_IMPLEMENT(sha3_384, WC_SHA3_384_DIGEST_SIZE, WC_SHA3_384_BLOCK_SIZE,
                             WOLFKM_SHA3_384_NAME, WOLFKM_SHA3_384_DRIVER,
                             wc_InitSha3_384, wc_Sha3_384_Update, wc_Sha3_384_Final,
                             wc_Sha3_384_Free, sha3_test_once);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_512
    WC_LINUXKM_SHA3_IMPLEMENT(sha3_512, WC_SHA3_512_DIGEST_SIZE, WC_SHA3_512_BLOCK_SIZE,
                             WOLFKM_SHA3_512_NAME, WOLFKM_SHA3_512_DRIVER,
                             wc_InitSha3_512, wc_Sha3_512_Update, wc_Sha3_512_Final,
                             wc_Sha3_512_Free, sha3_test_once);
#endif

#if !defined(NO_HMAC)

struct km_sha_hmac_node {
    struct Hmac wc_hmac;
    /* linkage for the tfm-owned cleanup list */
    struct list_head desc_ent;
    word64 desc_id;
};
struct km_sha_hmac_state {
    /* HASH_MAX_DESCSIZE is 368, but sizeof(struct Hmac) is 832, so the working
     * Hmac lives in a heap node hung off the desc and tracked on the tfm
     * cleanup list for garbage collection at .exit_tfm. */
    struct km_sha_hmac_node *node;
};
struct km_sha_hmac_pstate {
    /* keyed, pristine Hmac, deep-copied into each desc's node at .init */
    struct Hmac wc_hmac;
    /* desc_list_lock guards BOTH lists below. */
    wolfSSL_Mutex desc_list_lock;
    /* cleanup list of live/abandoned desc working nodes (abandonment GC) */
    struct list_head desc_list;
    /* bounded ring of .export snapshots; import validates handles against it */
    struct list_head export_list;
    unsigned int export_list_len;
    word64 cur_desc_id;
    word64 tfm_cookie;
};

/* Serialized HMAC state for .export / .import.  sizeof(struct Hmac) is 832, and
 * an HMAC-over-SHA-3 state is two full sponges, so real state cannot fit
 * HASH_MAX_STATESIZE (345).  .export deep-copies the live Hmac into a snapshot
 * node on the tfm's export_list and the blob carries only a desc_id; .import
 * looks it up by desc_id, validated using the tfm_cookie, and copies from the
 * snapshot.  Snapshots are deallocated at exit_tfm.
 */
#define WC_LINUXKM_HMAC_EXPORT_MAGIC W64LIT(0x57435F484d414331) /* "WC_HMAC1" */

/* Upper bound on live .export snapshots per tfm.  Bounds worst-case memory to
 * this many nodes (~832B each): without it, algif_hash's export-on-accept lets
 * userspace grow the parent's list without limit (close(accept(fd)) in a loop).
 * The accept-clone path imports immediately after export, so a snapshot is
 * consumed long before it can be evicted; this need only exceed the max
 * concurrent in-flight export->import pairs on one tfm (accept drops the sock
 * lock between the two).  Over-cap merely degrades a stale import to graceful
 * -EINVAL, never corruption.  Override at build time if a workload needs more.
 *
 * Note the default expression is runtime-evaluated to scale with host size.
 */
#ifndef WC_LINUXKM_HMAC_EXPORT_LIST_MAX
    #define WC_LINUXKM_HMAC_EXPORT_LIST_MAX ((unsigned)nr_cpu_ids * 2)
#else
    wc_static_assert_if_const(WC_LINUXKM_HMAC_EXPORT_LIST_MAX > 0,
                              "WC_LINUXKM_HMAC_EXPORT_LIST_MAX must be positive.");
#endif

struct km_sha_hmac_export_state {
    word64 magic;      /* identifies the export as an HMAC handle. */
    word64 tfm_cookie; /* associates the export unambiguously with this TFM. */
    word64 desc_id;    /* local to this TFM, allocated serially from zero. */
};

wc_static_assert(sizeof(struct km_sha_hmac_state) <= HASH_MAX_DESCSIZE);

wc_static_assert(sizeof(struct km_sha_hmac_export_state) <= HASH_MAX_STATESIZE);

#ifdef WOLFSSL_LINUXKM_USE_MUTEXES
    #error LINUXKM_LKCAPI_REGISTER_HMAC requires spinlock-based mutexes.
#endif

/* The kernel list macros provoke "pointer of type `void *' used in arithmetic",
 * and on older kernels, "nested extern declaration of
 * `__compiletime_assert_foo'".
 */
PRAGMA_DIAG_PUSH
PRAGMA("GCC diagnostic ignored \"-Wpointer-arith\"");
PRAGMA("GCC diagnostic ignored \"-Wnested-externs\"");

#include <linux/list.h>

WC_MAYBE_UNUSED static int linuxkm_hmac_setkey_common(struct crypto_shash *tfm,
                                                      int type, const byte* key, word32 length)
{
    struct km_sha_hmac_pstate *p_ctx = (struct km_sha_hmac_pstate *)crypto_shash_ctx(tfm);
    int ret;

#if defined(HAVE_FIPS) && FIPS_VERSION3_GE(6, 0, 0) && \
    (LINUX_VERSION_CODE < KERNEL_VERSION(5, 18, 0))
    /* Short-key admission needs two conditions, one per axis.
     *
     * The version (what the tester expects): kernels before 5.18 run
     * the testmgr hash suites without per-vector FIPS filtering, so the
     * non-approved short-key vectors (e.g. RFC 2202 "Jefe") arrive here
     * in fips mode expecting 0.  From 5.18, the generic hmac enforces
     * the 112-bit FIPS minimum and the short-key vectors carry
     * fips_skip (both landed in that release), so testmgr derives an
     * EXPECTED REFUSAL from the generic wherever a short key is offered
     * at all -- admitting it there fails the driver on an unexpected
     * success.  So on 5.18+ the module's honest refusal stands even
     * inside the window.
     *
     * The window (who is calling): while CRYPTO_ALG_TESTED (in-kernel
     * since 2.6.28) is still clear on the alg, the only possible caller
     * is the crypto manager's own self-test -- every other lookup waits
     * on the test larval until the flag is set -- so the admission is
     * never visible to a runtime caller, whether the crypto manager is
     * built in, modular, or absent.  Outside the window, every runtime
     * caller gets the module's honest refusal, on every kernel.
     */
    if (! (crypto_shash_alg(tfm)->base.cra_flags & CRYPTO_ALG_TESTED)) {
        ret = wc_HmacSetKey_ex(&p_ctx->wc_hmac, type, key, length,
                               1 /* allowFlag */);
        #if FIPS_VERSION3_GE(7,0,0) && defined(WC_HAVE_FIPS_INDICATOR) && \
            !defined(FIPS_NO_WRAPPERS)
            /* The v7 allowFlag path carries the short-key indicator
             * (SP 800-131Ar2 Table 9) instead of returning 0; absorb it
             * to complete this branch's success contract. */
            if (ret == WC_FIPS_NOT_APPROVED)
                ret = 0;
        #endif
    }
    else
#endif
    {
        ret = wc_HmacSetKey(&p_ctx->wc_hmac, type, key, length);
    }

    if (ret == 0)
        return 0;
    else
        return lkcapi_wc_errno(ret, -EINVAL);
}

WC_MAYBE_UNUSED static int km_hmac_alloc_tstate(struct shash_desc *desc) {
    struct km_sha_hmac_pstate *p_ctx =
        (struct km_sha_hmac_pstate *)crypto_shash_ctx(desc->tfm);
    struct km_sha_hmac_state *s_ctx = (struct km_sha_hmac_state *)shash_desc_ctx(desc);
    s_ctx->node = (struct km_sha_hmac_node *)malloc(sizeof(struct km_sha_hmac_node));
    if (! s_ctx->node)
        return -ENOMEM;
    /* Must zero to assure the Hmac object is safe to pass to wc_HmacFree() even
     * if init fails.
     */
    XMEMSET(s_ctx->node, 0, sizeof *s_ctx->node);

    if (wc_LockMutex(&p_ctx->desc_list_lock) != 0) {
        free(s_ctx->node);
        s_ctx->node = NULL;
        return -EINVAL;
    }
    s_ctx->node->desc_id = p_ctx->cur_desc_id++;
    list_add(&s_ctx->node->desc_ent, &p_ctx->desc_list);
    (void)wc_UnLockMutex(&p_ctx->desc_list_lock);

    return 0;
}

WC_MAYBE_UNUSED static void km_hmac_free_tstate(struct shash_desc *desc) {
    struct km_sha_hmac_pstate *p_ctx =
        (struct km_sha_hmac_pstate *)crypto_shash_ctx(desc->tfm);
    struct km_sha_hmac_state *s_ctx = (struct km_sha_hmac_state *)shash_desc_ctx(desc);

    if (s_ctx->node == NULL)
        return;

    if (wc_LockMutex(&p_ctx->desc_list_lock) != 0)
        return;
    list_del(&s_ctx->node->desc_ent);
    (void)wc_UnLockMutex(&p_ctx->desc_list_lock);

    /* wc_HmacFree is NOT a no-op: a wc_HmacCopy'd node can own inner/outer hash
     * heap (e.g. SMALL_STACK_CACHE W buffers), so it must run before free().
     */
    wc_HmacFree(&s_ctx->node->wc_hmac);
#if defined(HAVE_FIPS) && FIPS_VERSION3_LT(6,0,0)
    ForceZero(s_ctx->node, sizeof *s_ctx->node);
#endif
    free(s_ctx->node);
    s_ctx->node = NULL;
}

WC_MAYBE_UNUSED static int km_hmac_init_tfm(struct crypto_shash *tfm)
{
    struct km_sha_hmac_pstate *p_ctx = (struct km_sha_hmac_pstate *)crypto_shash_ctx(tfm);
    int ret = wc_HmacInit(&p_ctx->wc_hmac, NULL /* heap */, INVALID_DEVID);
    if (ret != 0)
        return lkcapi_wc_errno_ex(ret, -EBUSY, -EINVAL);
    if (wc_InitMutex(&p_ctx->desc_list_lock) != 0) {
        wc_HmacFree(&p_ctx->wc_hmac);
        return -EINVAL;
    }
    INIT_LIST_HEAD(&p_ctx->desc_list);
    INIT_LIST_HEAD(&p_ctx->export_list);
    p_ctx->export_list_len = 0;
    p_ctx->cur_desc_id = 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
    p_ctx->tfm_cookie = get_random_u64();
#else
    get_random_bytes(&p_ctx->tfm_cookie, sizeof p_ctx->tfm_cookie);
#endif
    return 0;
}

WC_MAYBE_UNUSED static void km_hmac_exit_tfm(struct crypto_shash *tfm)
{
    struct km_sha_hmac_pstate *p_ctx = (struct km_sha_hmac_pstate *)crypto_shash_ctx(tfm);
    struct km_sha_hmac_node *node_i;
    struct km_sha_hmac_node *next_ent;

    /* Don't need to lock the mutex to clean up, because the API contract
     * forbids any use of descs at/after exit of the associated TFM -- i.e. the
     * list holds only abandoned descs -- and we're deallocating the lock
     * besides.  Moreover, we definitely don't want to lock, so that the
     * iteration and heap operations aren't in a locked context that might make
     * desc deallocation awkward or impossible (leak).
     */
    list_for_each_entry_safe(node_i, next_ent, &p_ctx->desc_list, desc_ent) {
        list_del(&node_i->desc_ent);
        wc_HmacFree(&node_i->wc_hmac);
#if defined(HAVE_FIPS) && FIPS_VERSION3_LT(6,0,0)
        ForceZero(node_i, sizeof(*node_i));
#endif
        free(node_i);
    }
    list_for_each_entry_safe(node_i, next_ent, &p_ctx->export_list, desc_ent) {
        list_del(&node_i->desc_ent);
        wc_HmacFree(&node_i->wc_hmac);
#if defined(HAVE_FIPS) && FIPS_VERSION3_LT(6,0,0)
        ForceZero(node_i, sizeof(*node_i));
#endif
        free(node_i);
    }
    wc_HmacFree(&p_ctx->wc_hmac);
    (void)wc_FreeMutex(&p_ctx->desc_list_lock);
}

WC_MAYBE_UNUSED static int km_hmac_init(struct shash_desc *desc) {
    int ret;
    struct km_sha_hmac_state *s_ctx = (struct km_sha_hmac_state *)shash_desc_ctx(desc);
    struct km_sha_hmac_pstate *p_ctx = (struct km_sha_hmac_pstate *)crypto_shash_ctx(desc->tfm);

    ret = km_hmac_alloc_tstate(desc);
    if (ret)
        return ret;

    ret = wc_HmacCopy(&p_ctx->wc_hmac, &s_ctx->node->wc_hmac);
    if (ret != 0) {
        km_hmac_free_tstate(desc);
        return lkcapi_wc_errno(ret, -EINVAL);
    }

    return 0;
}

/* A WC_FIPS_NOT_APPROVED from HMAC update/final proves a sub-strength key
 * admitted inside the crypto-manager test window above -- the only path that
 * establishes a tainted Hmac (GENESIS): a full-strength setkey clears the
 * mark, and a short key outside the window is refused -- so the indication
 * is absorbed here to complete that window's success contract.  (The
 * manager's tests run in the cryptomgr kthread, so the registering-pid
 * gate in LKCAPI_ABSORB_SEED_INDICATOR() can't be used for this.) */
#if defined(HAVE_FIPS) && defined(WC_HAVE_FIPS_TAINT) && \
    !defined(FIPS_NO_WRAPPERS)
    #define KM_HMAC_ABSORB_TAINT(ret)          \
        do {                                   \
            if ((ret) == WC_FIPS_NOT_APPROVED) \
                (ret) = 0;                     \
        } while (0)
#else
    #define KM_HMAC_ABSORB_TAINT(ret) WC_DO_NOTHING
#endif

WC_MAYBE_UNUSED static int km_hmac_update(struct shash_desc *desc, const u8 *data,
                          unsigned int len)
{
    struct km_sha_hmac_state *ctx = (struct km_sha_hmac_state *)shash_desc_ctx(desc);

    int ret = wc_HmacUpdate(&ctx->node->wc_hmac, data, len);

    KM_HMAC_ABSORB_TAINT(ret);
    if (ret == 0)
        return 0;
    else {
        km_hmac_free_tstate(desc);
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);
    }
}

WC_MAYBE_UNUSED static int km_hmac_final(struct shash_desc *desc, u8 *out) {
    struct km_sha_hmac_state *ctx = (struct km_sha_hmac_state *)shash_desc_ctx(desc);

    int ret = wc_HmacFinal(&ctx->node->wc_hmac, out);

    KM_HMAC_ABSORB_TAINT(ret);
    km_hmac_free_tstate(desc);

    if (ret == 0)
        return 0;
    else
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);
}

WC_MAYBE_UNUSED static int km_hmac_finup(struct shash_desc *desc, const u8 *data,
                      unsigned int len, u8 *out)
{
    struct km_sha_hmac_state *ctx = (struct km_sha_hmac_state *)shash_desc_ctx(desc);

    int ret = wc_HmacUpdate(&ctx->node->wc_hmac, data, len);

    KM_HMAC_ABSORB_TAINT(ret);
    if (ret != 0) {
        km_hmac_free_tstate(desc);
        return lkcapi_wc_errno_ex(ret, -EIO, -EINVAL);
    }

    return km_hmac_final(desc, out);
}

WC_MAYBE_UNUSED static int km_hmac_digest(struct shash_desc *desc, const u8 *data,
                      unsigned int len, u8 *out)
{
    /* One-shot: no abandonment or export window, so skip the cleanup list.
     * sizeof(struct Hmac) is 832 -- too large for the stack (cf. the SHA-3
     * digest's stack state), so use a bare heap Hmac that is always freed
     * here rather than a listed node.
     */
    struct km_sha_hmac_pstate *p_ctx = (struct km_sha_hmac_pstate *)crypto_shash_ctx(desc->tfm);
    struct Hmac *h;
    int ret;

    h = (struct Hmac *)malloc(sizeof *h);
    if (! h)
        return -ENOMEM;

    ret = wc_HmacCopy(&p_ctx->wc_hmac, h);
    if (ret != 0) {
        ForceZero(h, sizeof *h);
        free(h);
        return lkcapi_wc_errno(ret, -EINVAL);
    }
    ret = wc_HmacUpdate(h, data, len);
    KM_HMAC_ABSORB_TAINT(ret);
    if (ret == 0) {
        ret = wc_HmacFinal(h, out);
        KM_HMAC_ABSORB_TAINT(ret);
    }

    wc_HmacFree(h);
#if defined(HAVE_FIPS) && FIPS_VERSION3_LT(6,0,0)
    ForceZero(h, sizeof(*h));
#endif
    free(h);

    return ret == 0 ? 0 : lkcapi_wc_errno(ret, -EINVAL);
}

/* Note that km_hmac_export() is implementing a pseudo-export -- the "out"
 * buffer only gets a pointer to the actual deep-copied HMAC state, not a bona
 * fide serialization of it, because HASH_MAX_STATESIZE is simply too small to
 * accommodate the full state.
 */
WC_MAYBE_UNUSED static int km_hmac_export(struct shash_desc *desc, void *out)
{
    struct km_sha_hmac_pstate *p_ctx = (struct km_sha_hmac_pstate *)crypto_shash_ctx(desc->tfm);
    struct km_sha_hmac_state *s_ctx = (struct km_sha_hmac_state *)shash_desc_ctx(desc);
    struct km_sha_hmac_export_state *blob = (struct km_sha_hmac_export_state *)out;
    struct km_sha_hmac_node *snapshot;
    struct km_sha_hmac_node *evicted = NULL;
    int ret;
    typeof(snapshot->desc_id) snapshot_desc_id;

    if (s_ctx->node == NULL)
        return -EINVAL;

    /* Snapshot the live state into a fresh node.  Allocate and deep-copy
     * OUTSIDE the lock -- wc_HmacCopy may allocate inner-hash heap.  Copying
     * from this desc's own working node needs no lock (a desc is not used
     * concurrently); the lock protects the lists, not the nodes. */
    snapshot = (struct km_sha_hmac_node *)malloc(sizeof(struct km_sha_hmac_node));
    if (! snapshot)
        return -ENOMEM;
    ret = wc_HmacCopy(&s_ctx->node->wc_hmac, &snapshot->wc_hmac);
    if (ret != 0) {
        ForceZero(snapshot, sizeof(*snapshot));
        free(snapshot);
        return lkcapi_wc_errno(ret, -EINVAL);
    }

    if (wc_LockMutex(&p_ctx->desc_list_lock) != 0) {
        wc_HmacFree(&snapshot->wc_hmac);
#if defined(HAVE_FIPS) && FIPS_VERSION3_LT(6,0,0)
        ForceZero(snapshot, sizeof(*snapshot));
#endif
        free(snapshot);
        return -EINVAL;
    }
    /* Bound the ring: at capacity, unlink the oldest (list tail) under the lock;
     * it is freed below, outside the lock.  Unlinking under the lock is what
     * lets .import lookup-and-copy under the same lock without racing a free.
     */
    if (p_ctx->export_list_len >= WC_LINUXKM_HMAC_EXPORT_LIST_MAX) {
        evicted = list_last_entry(&p_ctx->export_list,
                                  struct km_sha_hmac_node, desc_ent);
        list_del(&evicted->desc_ent);
        p_ctx->export_list_len--;
    }
    snapshot_desc_id = snapshot->desc_id = p_ctx->cur_desc_id++;
    /* list_add() prepends, so the tail from list_last_entry() is the oldest. */
    list_add(&snapshot->desc_ent, &p_ctx->export_list);
    p_ctx->export_list_len++;
    (void)wc_UnLockMutex(&p_ctx->desc_list_lock);

    /* The evicted node is now unlinked and unreachable (any outstanding handle
     * to it will fail import lookup), so free it outside the lock.
     */
    if (evicted != NULL) {
        wc_HmacFree(&evicted->wc_hmac);
#if defined(HAVE_FIPS) && FIPS_VERSION3_LT(6,0,0)
        ForceZero(evicted, sizeof(*evicted));
#endif
        free(evicted);
    }

    /* Zero first so no uninitialized padding leaks into the caller's buffer. */
    XMEMSET(blob, 0, sizeof(*blob));
    blob->magic = WC_LINUXKM_HMAC_EXPORT_MAGIC;
    blob->tfm_cookie = p_ctx->tfm_cookie;
    blob->desc_id = snapshot_desc_id;

    return 0;
}

WC_MAYBE_UNUSED static int km_hmac_import(struct shash_desc *desc, const void *in)
{
    struct km_sha_hmac_pstate *p_ctx = (struct km_sha_hmac_pstate *)crypto_shash_ctx(desc->tfm);
    struct km_sha_hmac_state *s_ctx = (struct km_sha_hmac_state *)shash_desc_ctx(desc);
    const struct km_sha_hmac_export_state *blob = (const struct km_sha_hmac_export_state *)in;
    struct km_sha_hmac_node *node_i;
    struct km_sha_hmac_node *newnode;
    int found = 0;
    int ret;

    if (blob->magic != WC_LINUXKM_HMAC_EXPORT_MAGIC)
        return -EINVAL;

    if (blob->tfm_cookie != p_ctx->tfm_cookie)
        return -EINVAL;

    /* Fresh working node, allocated outside the lock; its inner Hmac heap is
     * populated by the copy under the lock below.
     */
    newnode = (struct km_sha_hmac_node *)malloc(sizeof(struct km_sha_hmac_node));
    if (! newnode)
        return -ENOMEM;

    /* Validate the handle AND copy from the snapshot under ONE lock hold, so a
     * concurrent export's eviction cannot free the snapshot between the match
     * and the copy.  A handle from another tfm, an evicted snapshot, or a
     * forged/poisoned blob is not a live member -> graceful -EINVAL, with no
     * dereference of attacker-influenced memory.
     */
    if (wc_LockMutex(&p_ctx->desc_list_lock) != 0) {
        free(newnode);
        return -EINVAL;
    }
    list_for_each_entry(node_i, &p_ctx->export_list, desc_ent) {
        if (node_i->desc_id == blob->desc_id) {
            found = 1;
            break;
        }
    }
    if (! found) {
        (void)wc_UnLockMutex(&p_ctx->desc_list_lock);
        free(newnode);
        return -EINVAL;
    }
    ret = wc_HmacCopy(&node_i->wc_hmac, &newnode->wc_hmac);
    if (ret != 0) {
        (void)wc_UnLockMutex(&p_ctx->desc_list_lock);
        /* No need for wc_HmacFree() here -- failed wc_HmacCopy() guarantees no
         * allocations are held under the Hmac -- in fact, it leaves the object
         * in an indeterminate state that's unsafe to pass to wc_HmacFree(),
         * since we aren't zeroing it after the malloc() (zeroing would be
         * frivolous for allocations to be handed immediately to wc_HmacCopy()).
         */
        ForceZero(newnode, sizeof(*newnode));
        free(newnode);
        return -EINVAL;
    }
    /* Publish: link the working node onto desc_list and into the desc ctx,
     * overwriting any poisoned prior pointer without reading it.  A real prior
     * node orphans onto desc_list and is reaped at exit_tfm.
     */
    newnode->desc_id = p_ctx->cur_desc_id++;
    list_add(&newnode->desc_ent, &p_ctx->desc_list);
    s_ctx->node = newnode;
    (void)wc_UnLockMutex(&p_ctx->desc_list_lock);

    return 0;
}

/* Kernel-API export/import test coverage: cross-desc round-trip through a
 * poisoned desc; the two rejection cases the design relies on (corrupted
 * handle, and a valid handle presented to a different tfm); and eviction of an
 * aged-out handle once WC_LINUXKM_HMAC_EXPORT_LIST_MAX exports have intervened.
 */
WC_MAYBE_UNUSED static int km_hmac_test_export_import(
    const char *cra_name, const char *cra_driver_name)
{
    int ret;
    struct crypto_shash *tfm = NULL;
    struct crypto_shash *tfm2 = NULL;
    struct shash_desc *desc = NULL;
    struct shash_desc *desc2 = NULL;
    struct km_sha_hmac_export_state *blob = NULL;
    struct km_sha_hmac_export_state old_blob;
    size_t desc_size = 0;
    unsigned int split, i, dsz;
    byte key[32];
    byte msg[300];
    byte ref[WC_MAX_DIGEST_SIZE];
    byte tag[WC_MAX_DIGEST_SIZE];

    for (i = 0; i < (unsigned int)sizeof(key); i++)
        key[i] = (byte)(i + 1);
    for (i = 0; i < (unsigned int)sizeof(msg); i++)
        msg[i] = (byte)(i * 7 + 1);

    tfm = crypto_alloc_shash(cra_name, 0, 0);
    if (IS_ERR(tfm)) {
        ret = (int)PTR_ERR(tfm);
        pr_err("error: crypto_alloc_shash(%s) failed: %d\n", cra_name, ret);
        return ret;
    }

    ret = crypto_shash_setkey(tfm, key, sizeof(key));
    if (ret) {
        pr_err("error: %s setkey failed: %d\n", cra_driver_name, ret);
        goto out;
    }

    if (crypto_shash_statesize(tfm) != sizeof(struct km_sha_hmac_export_state)) {
        pr_err("error: %s statesize %u != expected %u\n", cra_driver_name,
               crypto_shash_statesize(tfm),
               (unsigned int)sizeof(struct km_sha_hmac_export_state));
        ret = -EINVAL;
        goto out;
    }

    dsz = crypto_shash_digestsize(tfm);
    desc_size = sizeof(struct shash_desc) + crypto_shash_descsize(tfm);
    desc = (struct shash_desc *)malloc(desc_size);
    desc2 = (struct shash_desc *)malloc(desc_size);
    blob = (struct km_sha_hmac_export_state *)malloc(sizeof(*blob));
    if ((desc == NULL) || (desc2 == NULL) || (blob == NULL)) {
        ret = -ENOMEM;
        goto out;
    }
    XMEMSET(desc, 0, desc_size);
    desc->tfm = tfm;

    /* Reference digest over the whole message. */
    ret = crypto_shash_init(desc);
    if (ret == 0)
        ret = crypto_shash_update(desc, msg, sizeof(msg));
    if (ret == 0)
        ret = crypto_shash_final(desc, ref);
    if (ret) {
        pr_err("error: %s reference digest failed: %d\n", cra_driver_name, ret);
        goto out;
    }

    /* Export mid-stream, import into a poisoned desc, finish BOTH, require both
     * to match the reference.
     */
    split = 150;
    ret = crypto_shash_init(desc);
    if (ret == 0)
        ret = crypto_shash_update(desc, msg, split);
    if (ret == 0)
        ret = crypto_shash_export(desc, blob);
    if (ret) {
        pr_err("error: %s export sequence failed: %d\n", cra_driver_name, ret);
        goto out;
    }

    XMEMSET(desc2, 0xa5, desc_size);
    desc2->tfm = tfm;
    ret = crypto_shash_import(desc2, blob);
    if (ret == 0)
        ret = crypto_shash_update(desc2, msg + split, sizeof(msg) - split);
    if (ret == 0)
        ret = crypto_shash_final(desc2, tag);
    if (ret) {
        pr_err("error: %s import sequence failed: %d\n", cra_driver_name, ret);
        goto out;
    }
    if (XMEMCMP(tag, ref, dsz) != 0) {
        pr_err("error: %s import-continuation digest mismatch\n", cra_driver_name);
        ret = -EBADMSG;
        goto out;
    }

    /* Exporting desc stays live and independent. */
    ret = crypto_shash_update(desc, msg + split, sizeof(msg) - split);
    if (ret == 0)
        ret = crypto_shash_final(desc, tag);
    if (ret) {
        pr_err("error: %s post-export continuation failed: %d\n", cra_driver_name, ret);
        goto out;
    }
    if (XMEMCMP(tag, ref, dsz) != 0) {
        pr_err("error: %s post-export digest mismatch\n", cra_driver_name);
        ret = -EBADMSG;
        goto out;
    }

    /* Corrupted handle (bad magic) must be rejected. */
    ret = crypto_shash_init(desc);
    if (ret == 0)
        ret = crypto_shash_update(desc, msg, split);
    if (ret == 0)
        ret = crypto_shash_export(desc, blob);
    if (ret) {
        pr_err("error: %s re-export failed: %d\n", cra_driver_name, ret);
        goto out;
    }
    old_blob = *blob;
    blob->magic ^= 0xffffffffU;
    XMEMSET(desc2, 0xa5, desc_size);
    desc2->tfm = tfm;
    if (crypto_shash_import(desc2, blob) == 0) {
        pr_err("error: %s import accepted a corrupted handle magic\n", cra_driver_name);
        ret = -EINVAL;
        goto out;
    }

    /* Valid handle, wrong tfm: snapshot is on tfm's list, not tfm2's. */
    tfm2 = crypto_alloc_shash(cra_name, 0, 0);
    if (IS_ERR(tfm2)) {
        ret = (int)PTR_ERR(tfm2);
        tfm2 = NULL;
        pr_err("error: %s second crypto_alloc_shash failed: %d\n", cra_driver_name, ret);
        goto out;
    }
    ret = crypto_shash_setkey(tfm2, key, sizeof(key));
    if (ret) {
        pr_err("error: %s tfm2 setkey failed: %d\n", cra_driver_name, ret);
        goto out;
    }
    XMEMSET(desc2, 0xa5, desc_size);
    desc2->tfm = tfm2;
    if (crypto_shash_import(desc2, &old_blob) == 0) {
        pr_err("error: %s cross-tfm import was accepted\n", cra_driver_name);
        ret = -EINVAL;
        goto out;
    }

    /* Eviction: after WC_LINUXKM_HMAC_EXPORT_LIST_MAX further exports, the aged
     * handle (old_blob) is evicted and no longer importable, while the newest
     * remains valid.
     */
    for (i = 0; i < WC_LINUXKM_HMAC_EXPORT_LIST_MAX; i++) {
        ret = crypto_shash_export(desc, blob);
        if (ret) {
            pr_err("error: %s eviction-fill export failed: %d\n", cra_driver_name, ret);
            goto out;
        }
    }
    XMEMSET(desc2, 0xa5, desc_size);
    desc2->tfm = tfm;
    if (crypto_shash_import(desc2, &old_blob) == 0) {
        pr_err("error: %s evicted handle still importable\n", cra_driver_name);
        ret = -EINVAL;
        goto out;
    }
    XMEMSET(desc2, 0xa5, desc_size);
    desc2->tfm = tfm;
    ret = crypto_shash_import(desc2, blob);
    if (ret == 0)
        ret = crypto_shash_final(desc2, tag);
    if (ret) {
        pr_err("error: %s newest handle not importable: %d\n", cra_driver_name, ret);
        goto out;
    }

    /* Finish the still-open exporting desc to free its working node. */
    (void)crypto_shash_final(desc, tag);

    ret = 0;

out:

    free(blob);
    free(desc2);
    free(desc);
    if (tfm2)
        crypto_free_shash(tfm2);
    if (tfm)
        crypto_free_shash(tfm);

    return ret;
}

PRAGMA_DIAG_POP /* -Wno-pointer-arith -Wno-nested-externs, for linux/list.h */

WC_MAYBE_UNUSED static int hmac_sha3_test_once(void) {
    static int once = 0;
    static int ret;
    if (! once) {
        ret = hmac_sha3_test();
        once = 1;
    }
    return ret;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
    #define WC_LINUXKM_HMAC_TFM_LIFECYCLE_INITIALIZERS                    \
        .init_tfm       =       km_hmac_init_tfm,                         \
        .exit_tfm       =       km_hmac_exit_tfm,
    #define WC_LINUXKM_HMAC_CRA_LIFECYCLE_INITIALIZERS
#else
    /* Same regime as the WC_LINUXKM_SHA3_*_LIFECYCLE_INITIALIZERS above. */
    WC_MAYBE_UNUSED static int km_hmac_cra_init(struct crypto_tfm *tfm)
    {
        return km_hmac_init_tfm(__crypto_shash_cast(tfm));
    }
    WC_MAYBE_UNUSED static void km_hmac_cra_exit(struct crypto_tfm *tfm)
    {
        km_hmac_exit_tfm(__crypto_shash_cast(tfm));
    }
    #define WC_LINUXKM_HMAC_TFM_LIFECYCLE_INITIALIZERS
    #define WC_LINUXKM_HMAC_CRA_LIFECYCLE_INITIALIZERS                    \
        .cra_init        =      km_hmac_cra_init,                         \
        .cra_exit        =      km_hmac_cra_exit,
#endif

#define WC_LINUXKM_HMAC_IMPLEMENT(name, id, digest_size, block_size,      \
                                  this_cra_name, this_cra_driver_name,    \
                                  test_routine)                           \
                                                                          \
static int km_ ## name ## _setkey(struct crypto_shash *tfm, const u8 *key,\
                                  unsigned int keylen)                    \
{                                                                         \
    return linuxkm_hmac_setkey_common(tfm, id, key, keylen);              \
}                                                                         \
                                                                          \
static struct shash_alg name ## _alg =                                    \
{                                                                         \
    .digestsize     =       (digest_size),                                \
    .init           =       km_hmac_init,                                 \
    .update         =       km_hmac_update,                               \
    .final          =       km_hmac_final,                                \
    .finup          =       km_hmac_finup,                                \
    .digest         =       km_hmac_digest,                               \
    .export         =       km_hmac_export,                               \
    .import         =       km_hmac_import,                               \
    .statesize      =       sizeof(struct km_sha_hmac_export_state),      \
    .setkey         =       km_ ## name ## _setkey,                       \
    WC_LINUXKM_HMAC_TFM_LIFECYCLE_INITIALIZERS                            \
    .descsize       =       sizeof(struct km_sha_hmac_state),             \
    .base           =       {                                             \
        .cra_name        =      (this_cra_name),                          \
        .cra_driver_name =      (this_cra_driver_name),                   \
        .cra_priority    =      WOLFSSL_LINUXKM_LKCAPI_PRIORITY,          \
        .cra_blocksize   =      (block_size),                             \
        .cra_ctxsize     =      sizeof(struct km_sha_hmac_pstate),        \
        WC_LINUXKM_HMAC_CRA_LIFECYCLE_INITIALIZERS                        \
        .cra_module      =      THIS_MODULE                               \
    }                                                                     \
};                                                                        \
static int name ## _alg_loaded = 0;                                       \
                                                                          \
static int linuxkm_test_ ## name(void) {                                  \
    wc_test_ret_t ret = test_routine();                                   \
    if (ret < 0) {                                                        \
        wc_test_render_error_message("linuxkm_test_" #name " failed: ",   \
                                     ret);                                \
        return WC_TEST_RET_DEC_EC(ret);                                   \
    }                                                                     \
    ret = check_shash_driver_masking(NULL /* tfm */, this_cra_name,       \
                                      this_cra_driver_name);              \
    if (ret)                                                              \
        return ret;                                                       \
    return km_hmac_test_export_import(this_cra_name, this_cra_driver_name);\
}                                                                         \
                                                                          \
struct wc_swallow_the_semicolon

#ifdef LINUXKM_LKCAPI_REGISTER_SHA1_HMAC
    WC_LINUXKM_HMAC_IMPLEMENT(sha1_hmac, WC_SHA, WC_SHA_DIGEST_SIZE,
                              WC_SHA_BLOCK_SIZE, WOLFKM_SHA1_HMAC_NAME,
                              WOLFKM_SHA1_HMAC_DRIVER, hmac_sha_test);
#endif /* LINUXKM_LKCAPI_REGISTER_SHA1_HMAC */

#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_224_HMAC
    WC_LINUXKM_HMAC_IMPLEMENT(sha2_224_hmac, WC_SHA224, WC_SHA224_DIGEST_SIZE,
                              WC_SHA224_BLOCK_SIZE, WOLFKM_SHA2_224_HMAC_NAME,
                              WOLFKM_SHA2_224_HMAC_DRIVER, hmac_sha224_test);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_256_HMAC
    WC_LINUXKM_HMAC_IMPLEMENT(sha2_256_hmac, WC_SHA256, WC_SHA256_DIGEST_SIZE,
                              WC_SHA256_BLOCK_SIZE, WOLFKM_SHA2_256_HMAC_NAME,
                              WOLFKM_SHA2_256_HMAC_DRIVER, hmac_sha256_test);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_384_HMAC
    WC_LINUXKM_HMAC_IMPLEMENT(sha2_384_hmac, WC_SHA384, WC_SHA384_DIGEST_SIZE,
                              WC_SHA384_BLOCK_SIZE, WOLFKM_SHA2_384_HMAC_NAME,
                              WOLFKM_SHA2_384_HMAC_DRIVER, hmac_sha384_test);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA2_512_HMAC
    WC_LINUXKM_HMAC_IMPLEMENT(sha2_512_hmac, WC_SHA512, WC_SHA512_DIGEST_SIZE,
                              WC_SHA512_BLOCK_SIZE, WOLFKM_SHA2_512_HMAC_NAME,
                              WOLFKM_SHA2_512_HMAC_DRIVER, hmac_sha512_test);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_224_HMAC
    WC_LINUXKM_HMAC_IMPLEMENT(sha3_224_hmac, WC_SHA3_224, WC_SHA3_224_DIGEST_SIZE,
                              WC_SHA3_224_BLOCK_SIZE, WOLFKM_SHA3_224_HMAC_NAME,
                              WOLFKM_SHA3_224_HMAC_DRIVER, hmac_sha3_test_once);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_256_HMAC
    WC_LINUXKM_HMAC_IMPLEMENT(sha3_256_hmac, WC_SHA3_256, WC_SHA3_256_DIGEST_SIZE,
                              WC_SHA3_256_BLOCK_SIZE, WOLFKM_SHA3_256_HMAC_NAME,
                              WOLFKM_SHA3_256_HMAC_DRIVER, hmac_sha3_test_once);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_384_HMAC
    WC_LINUXKM_HMAC_IMPLEMENT(sha3_384_hmac, WC_SHA3_384, WC_SHA3_384_DIGEST_SIZE,
                              WC_SHA3_384_BLOCK_SIZE, WOLFKM_SHA3_384_HMAC_NAME,
                              WOLFKM_SHA3_384_HMAC_DRIVER, hmac_sha3_test_once);
#endif

#ifdef LINUXKM_LKCAPI_REGISTER_SHA3_512_HMAC
    WC_LINUXKM_HMAC_IMPLEMENT(sha3_512_hmac, WC_SHA3_512, WC_SHA3_512_DIGEST_SIZE,
                              WC_SHA3_512_BLOCK_SIZE, WOLFKM_SHA3_512_HMAC_NAME,
                              WOLFKM_SHA3_512_HMAC_DRIVER, hmac_sha3_test_once);
#endif

#endif /* !NO_HMAC */

#ifdef LINUXKM_LKCAPI_REGISTER_HASH_DRBG

#ifdef HAVE_ENTROPY_MEMUSE
    #include <wolfssl/wolfcrypt/wolfentropy.h>
#endif
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/rng_bank.h>

#ifndef WC_RNG_BANK_DEFAULT_SUPPORT
    #error LINUXKM_LKCAPI_REGISTER_HASH_DRBG requires WC_RNG_BANK_DEFAULT_SUPPORT.
#endif

#ifdef WC_RNG_DEBUG_STATS
    #if defined(SIZEOF_LONG) && (SIZEOF_LONG == 8)
        #define WC_RNG_STAT_FMT "%ld"
    #else
        #define WC_RNG_STAT_FMT "%lld"
    #endif
#endif

static volatile int wc_linuxkm_rng_initing_default_bank_flag = 0;
static struct wc_rng_bank *default_bank;

#ifndef WC_LINUXKM_INITRNG_TIMEOUT_SEC
    #define WC_LINUXKM_INITRNG_TIMEOUT_SEC 30
#endif

static int linuxkm_affinity_lock(void *arg) {
    (void)arg;
    if (! wc_linuxkm_can_block())
        return ALREADY_E;

#ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS

    /* Must use SVR to pin the core, so that we can unconditionally use RVR to
     * unpin it in linuxkm_affinity_unlock().  This gives the default DRBG full
     * access to vector acceleration, while keeping it fully compatible with
     * DEBUG_VECTOR_REGISTER_ACCESS_FUZZING.
     */
    return SAVE_VECTOR_REGISTERS_MAYBE_INHIBIT();

#else /* !WOLFSSL_USE_SAVE_VECTOR_REGISTERS */

#if defined(CONFIG_SMP) && (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 7, 0))
    migrate_disable(); /* this actually makes irq_count() nonzero, so that
                        * DISABLE_VECTOR_REGISTERS() is superfluous, but
                        * don't depend on that.
                        */
#endif
    local_bh_disable();
    return 0;

#endif /* !WOLFSSL_USE_SAVE_VECTOR_REGISTERS */
}

/* RNG bank sizing:
 *
 * One per CPU for each of task, softirq, hardirq, and NMI, plus spare to absorb
 * failovers from degraded/contended RNGs without cascading affinity disruption.
 * Contention can be by inline reseed in wc_linuxkm_drbg_seed() or
 * wc_crng_reseed().  Degradation persists until recovered by the entropy
 * daemon.  4 is the historical value for this, and empirically adequate.
 */
#ifndef LINUXKM_RNG_BANK_SPARE
    #define LINUXKM_RNG_BANK_SPARE 4
#endif
#define LINUXKM_RNG_BANK_SIZE (nr_cpu_ids * 4 + LINUXKM_RNG_BANK_SPARE)
#define LINUXKM_RNG_BANK_LAST_SAFELY_CONTENDABLE (nr_cpu_ids * 2 - 1)
#define LINUXKM_RNG_BANK_FIRST_FAILOVER (nr_cpu_ids * 4)

static int linuxkm_affinity_get_id(void *arg, int *id) {
    (void)arg;
    *id = raw_smp_processor_id();
    /* Stratify by execution context class -- one band of nr_cpu_ids
     * instances each for task, softirq, hardirq, and NMI -- so that
     * same-CPU context nesting never contends for an instance.  Note
     * in_serving_softirq(), NOT in_softirq(): the latter is also true
     * whenever softirqs are merely disabled (local_bh_disable(),
     * spin_lock_bh(), including our own affinity-lock callback), which
     * would misroute task-context callers into the softirq band.
     * Order matters: NMI context also carries hardirq state.
     * Misclassification is never unsafe -- the per-instance CAS lease
     * is the enforcement -- it only costs the structural-noncontention
     * property.
     */
    if (in_nmi())
        *id += nr_cpu_ids * 3;
    else if (hardirq_count())
        *id += nr_cpu_ids * 2;
    else if (in_serving_softirq())
        *id += nr_cpu_ids * 1;
    return 0;
}

static int linuxkm_affinity_unlock(void *arg) {
    (void)arg;

#ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS

    RESTORE_VECTOR_REGISTERS_MAYBE_INHIBITED();
    return 0;

#else /* !WOLFSSL_USE_SAVE_VECTOR_REGISTERS */

    local_bh_enable();
#if defined(CONFIG_SMP) && (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 7, 0))
    migrate_enable();
#endif
    return 0;

#endif /* !WOLFSSL_USE_SAVE_VECTOR_REGISTERS */
}

#define WC_LINUXKM_ENTROPY_DAEMON_MAGIC 0x6f77666c

#ifdef WC_RNG_HAVE_RBGC
    #define WC_LKM_BANK_RBGC_FLAG WC_RNG_BANK_FLAG_RBGC
#else
    #define WC_LKM_BANK_RBGC_FLAG WC_RNG_BANK_FLAG_NONE
#endif

/* Kernel-log rule for the RNG control plane: a transient code
 * (WC_RNG_ERR_IS_TRANSIENT()) is one pass away from resolving on its own --
 * a held lease, a source not ready, a latch the next pass discharges -- and
 * is not an error, so it never earns an ERROR line.  The SP 800-90B seed
 * health-test codes are the exception among them: still transient (the next
 * draw is tested afresh), but each one is a verdict on the entropy source,
 * and worth a WARNING.
 * Excludes permanent failure codes so they log as ERROR rather than WARNING. */
#define WC_LKM_RNG_ERR_IS_HEALTH(e) \
    (((e) == WC_NO_ERR_TRACE(ENTROPY_RT_E)) || \
     ((e) == WC_NO_ERR_TRACE(ENTROPY_APT_E)))

#if (!defined(HAVE_FIPS) || FIPS_VERSION3_GE(7,0,0)) && \
    defined(WC_RNG_HAVE_FREE_HOOK) && defined(WC_RNG_HAVE_LOCK)

#define WC_LINUXKM_HAVE_RNG_REGISTRY
#define WC_LINUXKM_HAVE_RNG_INVALIDATION

/* Registry of every kernel-module RNG object needing state-invalidation
 * coverage: banks (default and tfm-private) and long-lived process-context
 * RBGC leaves from LKCAPI_INITRNG().  Atomic-born leaves are deliberately
 * excluded (see linuxkm_InitRng_DefaultRBGC()): the mutex is thereby never
 * taken from atomic context, so it can sleep, and the daemon's leaf pass
 * may gather entropy under it.
 *
 * Not usable on old FIPS because the mechanism fundamentally depends on
 * wc_RNG_register_free_hook(), nor under WC_RNG_NO_FREE_HOOK or
 * WC_RNG_NO_LOCK, which remove wc_RNG_register_free_hook() and
 * wc_RNG_invalidate_entropy() respectively.
 */
struct linuxkm_rng_object {
    struct linuxkm_rng_object *prev, *next;
    int is_bank;
    union {
        WC_RNG *rng;
        struct wc_rng_bank *bank;
    };
};
static DEFINE_MUTEX(wc_linuxkm_rng_registry_mutex);
static struct linuxkm_rng_object *wc_linuxkm_rng_registry_head;
/* Generation counter gating the daemon's registered-leaf recovery sweep:
 * incremented by wc_linuxkm_rng_state_invalidate() before it releases the registry
 * mutex, snapshotted by the daemon at sweep start, CAS'd from the snapshot
 * to 0 at completion.  A CAS failure means an invalidation landed since
 * the snapshot -- the counter stays hot and the next pass re-sweeps.  The
 * daemon thereby pays one atomic load per iteration instead of a mutexed
 * list walk. */
static wolfSSL_Atomic_Int wc_linuxkm_rng_registry_needs_recovery = 0;

static void wc_linuxkm_rng_registry_link(struct linuxkm_rng_object *obj)
{
    mutex_lock(&wc_linuxkm_rng_registry_mutex);
    obj->prev = NULL;
    obj->next = wc_linuxkm_rng_registry_head;
    if (obj->next)
        obj->next->prev = obj;
    wc_linuxkm_rng_registry_head = obj;
    mutex_unlock(&wc_linuxkm_rng_registry_mutex);
}

static void wc_linuxkm_rng_registry_unlink(struct linuxkm_rng_object *obj)
{
    mutex_lock(&wc_linuxkm_rng_registry_mutex);
    if (obj->prev)
        obj->prev->next = obj->next;
    else
        wc_linuxkm_rng_registry_head = obj->next;
    if (obj->next)
        obj->next->prev = obj->prev;
    mutex_unlock(&wc_linuxkm_rng_registry_mutex);
}

/* wc_FreeRng() free hook for registered leaves: O(1) unlink (arg is the
 * registry entry), then free the entry.  Process context by the atomic-born
 * exclusion rule. */
static int wc_linuxkm_rng_registry_free_hook(const WC_RNG *rng, void *arg)
{
    struct linuxkm_rng_object *obj = (struct linuxkm_rng_object *)arg;
    (void)rng;
    wc_linuxkm_rng_registry_unlink(obj);
    kfree(obj);
    return 0;
}

static WARN_UNUSED_RESULT int wc_linuxkm_rng_registry_add_rng(WC_RNG *rng)
{
    struct linuxkm_rng_object *obj = kmalloc(sizeof(*obj), GFP_KERNEL);
    int ret;
    if (obj == NULL)
        return MEMORY_E;
    obj->is_bank = 0;
    obj->rng = rng;
    ret = wc_RNG_register_free_hook(rng, wc_linuxkm_rng_registry_free_hook,
                                    obj);
    if (ret != 0) {
        kfree(obj);
        return ret;
    }
    wc_linuxkm_rng_registry_link(obj);
    return 0;
}

static int wc_linuxkm_rng_registry_bank_free_hook(
    const struct wc_rng_bank *bank, void *arg)
{
    struct linuxkm_rng_object *obj = (struct linuxkm_rng_object *)arg;
    (void)bank;
    wc_linuxkm_rng_registry_unlink(obj);
    kfree(obj);
    return 0;
}

static WARN_UNUSED_RESULT int wc_linuxkm_rng_registry_add_bank(struct wc_rng_bank *bank)
{
    struct linuxkm_rng_object *obj = kmalloc(sizeof(*obj), GFP_KERNEL);
    int ret;
    if (obj == NULL)
        return MEMORY_E;
    obj->is_bank = 1;
    obj->bank = bank;
    ret = wc_rng_bank_register_free_hook(
        bank, wc_linuxkm_rng_registry_bank_free_hook, obj);
    if (ret != 0) {
        kfree(obj);
        return ret;
    }
    wc_linuxkm_rng_registry_link(obj);
    return 0;
}

/* platform announcement (VM fork/clone, resume from hibernation) that RNG
 * state assumptions no longer hold.  Without the entropy epoch: latch every
 * registered object synchronously -- each bank's root and members under the
 * bank's instance-op gate, standalone leaves lease-free, which is
 * wc_RNG_invalidate_entropy()'s designed use.  With it: bump the epoch, and
 * let each instance propagate the event on its own next aperture (lazy
 * delivery, so a consumer is admitted to a still-unlatched member and
 * recovers it under its own lease rather than waiting out a quarantine) --
 * except the bank's root, whose latch is materialized here and now
 * (wc_RNG_entropy_needs_recovery(), lease-free and idempotent, the same
 * call the daemon makes at its loop head), because
 * rng_invalidation_pre_check() keys on that bit: left to the daemon's
 * wake-up latency, the waiting room would stand open and atomic consumers
 * would run the generate all the way down the ladder to a refusal instead
 * of being turned away at the door.  Then wake the daemon: its loop-head
 * check recovers the root first, and consumers recover per-instance
 * through the NEEDS_RECOVERY_E protocol and the daemon's recovery pass. */

static volatile unsigned long last_invalidation_at;

static int wc_linuxkm_rng_state_invalidate(void) {
    struct linuxkm_rng_object *obj;
    int ret = 0;

#ifdef WC_RNG_HAVE_ENTROPY_EPOCH
    wc_RNG_global_invalidate_entropy();
#endif

    last_invalidation_at = jiffies;

    /* Process context (vmfork notifier / pm notifier); the registry mutex
     * is sleepable and never taken from atomic context. */
    mutex_lock(&wc_linuxkm_rng_registry_mutex);
    for (obj = wc_linuxkm_rng_registry_head; obj != NULL; obj = obj->next) {
        if (obj->is_bank) {
            int this_ret;
#ifndef WC_RNG_HAVE_ENTROPY_EPOCH
            this_ret = wc_rng_bank_invalidate_entropy(obj->bank, 0);
            if ((this_ret != 0) && (ret == 0))
                ret = this_ret;
#elif defined(WC_RNG_BANK_HAVE_ROOT_RNG)
            {
                /* root only (see above): members stay lazy. */
                WC_RNG *root_rng = wc_rng_bank_root_rng_get(obj->bank);
                if (root_rng != NULL)
                    (void)wc_RNG_entropy_needs_recovery(root_rng);
            }
#endif
#ifndef WC_LINUXKM_NO_ENTROPY_DAEMON
            if (WOLFSSL_ATOMIC_LOAD(obj->bank->daemon_magic) ==
                WC_LINUXKM_ENTROPY_DAEMON_MAGIC)
            {
                struct task_struct *t = (struct task_struct *)obj->bank->daemon;
                if (t != NULL)
                    wake_up_process(t);
            }
            else
#endif
            {
                /* daemon-less bank: recover synchronously -- the
                 * FOR_RECOVERY claim path in wc_rng_bank_reseed_range()'s
                 * checkouts claims the quarantined instances. */
                unsigned long uncredited_nonce = random_get_entropy();
                int can_wait = wc_linuxkm_can_block();
                this_ret = wc_rng_bank_reseed_range(
                    obj->bank, 0, -1,
                    (byte *)&uncredited_nonce, (word32)sizeof uncredited_nonce,
                    WC_LINUXKM_INITRNG_TIMEOUT_SEC,
                    (can_wait ? WC_RNG_BANK_FLAG_CAN_WAIT : 0) |
                    WC_LKM_BANK_RBGC_FLAG);
                ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
                /* A transient code is the first member that could not be
                 * reseeded here and now (held, or its source not ready);
                 * the walk completed and that member is marked due, so its
                 * recovery is deferred to its next entropy-capable generate
                 * -- the invalidation itself is delivered, and that's the
                 * contract here.  Anything else is a real failure. */
                if (WC_RNG_ERR_IS_TRANSIENT(this_ret)) {
                    pr_info_ratelimited(
                        "wolfssl: RNG state invalidation: daemon-less bank "
                        "member reseed deferred to in-boundary recovery "
                        "(%d).\n", this_ret);
                }
                else if ((this_ret != 0) && (ret == 0)) {
                    ret = this_ret;
                }
            }
        }
#ifndef WC_RNG_HAVE_ENTROPY_EPOCH
        else {
            /* a registered standalone leaf: lease-free latch, the designed
             * use (see wc_RNG_invalidate_entropy()). */
            (void)wc_RNG_invalidate_entropy(obj->rng);
        }
#endif
    }
    (void)wolfSSL_Atomic_Int_FetchAdd(&wc_linuxkm_rng_registry_needs_recovery,
                                      1);
    mutex_unlock(&wc_linuxkm_rng_registry_mutex);

    if (ret != 0) {
        pr_err("ERROR: wc_linuxkm_rng_state_invalidate() walk returned err %d.\n", ret);
        return -EINVAL;
    }
    pr_notice("wolfssl: RNG state invalidated; all instances will recover by credited reseed\n");
    return 0;
}

static WC_INLINE int rng_invalidation_pre_check(WC_RNG *rng, size_t n) {
    while (jiffies_to_msecs(jiffies - last_invalidation_at) < 1000) {
        WC_RNG_lock_arg_t lock_state;
        if (wc_RNG_lock_read(rng, &lock_state) != 0)
        {
            /* something's wrong, but it's not ours to fix. */
            return 0;
        }
        if (! (lock_state & WC_RNG_LOCK_ENTROPY_INVALIDATED)) {
            /* all is well, at least in terms of _ENTROPY_INVALIDATED. */
            return 0;
        }
        if (! wc_linuxkm_can_block()) {
#ifdef WOLFSSL_LINUXKM_VERBOSE_DEBUG
            pr_info_ratelimited(
                "libwolfssl: RNG call (%zu B) from non-blockable "
                "context with root RNG in invalidation recovery "
                "(CPU %d, preempt_count 0x%x).\n",
                n, raw_smp_processor_id(), preempt_count());
#else
            (void)n;
#endif
            return -EBUSY;
        }
        if (wc_linuxkm_check_for_intr_signals() == WC_NO_ERR_TRACE(INTERRUPTED_E)) {
            return -EINTR;
        }
        wc_linuxkm_relax_long_loop();
    }
    /* either not in invalidation/recovery at all, or it's been more than a
     * second since the most recent invalidation. proceed as usual either
     * way. */
    return 0;
}

static WC_INLINE int rng_invalidation_post_check(const char *caller, int genret) {
    if (genret != -WC_NO_ERR_TRACE(EAGAIN))
        return genret;
    if (jiffies_to_msecs(jiffies - last_invalidation_at) >= 1000) {
        pr_err_ratelimited("%s: RNG invalidation recovery window exceeded; "
                           "failing RNG request.\n", caller);
        return -ETIMEDOUT;
    }
    if (! wc_linuxkm_can_block()) {
#ifdef WOLFSSL_LINUXKM_VERBOSE_DEBUG
        pr_info_ratelimited(
            "libwolfssl: RNG call from non-blockable "
            "context with root RNG in invalidation recovery "
            "(CPU %d, preempt_count 0x%x).\n",
            raw_smp_processor_id(), preempt_count());
#endif
        return -EBUSY;
    }
    if (wc_linuxkm_check_for_intr_signals() == WC_NO_ERR_TRACE(INTERRUPTED_E))
        return -EINTR;
    wc_linuxkm_relax_long_loop();
    return -EAGAIN;
}

/* Stock-kernel event coverage for the invalidation machinery: the kernel
 * already broadcasts the two state-duplication events publicly -- VM fork
 * (vmgenid, via the random_vmfork notifier chain, kernels >= 5.18) and
 * resume from hibernation (pm notifier) -- so no kernel patch is needed to
 * receive them.  Both chains are blocking (process context), so the
 * handler's registry mutex is legal, and both unregister calls return only
 * after in-flight callbacks complete, so uninstall-before-teardown is
 * race-free. */

#if IS_ENABLED(CONFIG_VMGENID)
static int wc_linuxkm_rng_vmfork_notify(struct notifier_block *nb,
                                        unsigned long action, void *data)
{
    int ret;
    (void)nb;
    (void)action;
    (void)data; /* the vmfork chain carries no payload; on kernels with the
                 * callback patch, the fork id itself reaches the module as
                 * harvest via the mix_pool_bytes hook. */
    ret = wc_linuxkm_rng_state_invalidate();
    if (ret != 0)
        pr_err("libwolfssl: wc_linuxkm_rng_vmfork_notify: "
               "wc_linuxkm_rng_state_invalidate failed with code %d.\n", ret);
    return NOTIFY_OK;
}
static struct notifier_block wc_linuxkm_rng_vmfork_nb = {
    .notifier_call = wc_linuxkm_rng_vmfork_notify
};
#endif /* CONFIG_VMGENID */

#ifdef CONFIG_PM_SLEEP
static int wc_linuxkm_rng_pm_notify(struct notifier_block *nb,
                                    unsigned long action, void *data)
{
    (void)nb;
    (void)data;
    /* mirror the native crng's policy: hibernation writes RNG state to
     * disk (duplication-class); suspend-to-RAM does not. */
    if ((action == PM_POST_HIBERNATION) || (action == PM_POST_RESTORE)) {
        int ret = wc_linuxkm_rng_state_invalidate();
        if (ret != 0)
            pr_err("libwolfssl: wc_linuxkm_rng_pm_notify for action 0x%lx: "
                   "wc_linuxkm_rng_state_invalidate failed with code %d.\n", action, ret);
    }
    return NOTIFY_OK;
}
static struct notifier_block wc_linuxkm_rng_pm_nb = {
    .notifier_call = wc_linuxkm_rng_pm_notify
};
#endif /* CONFIG_PM_SLEEP */

static int wc_linuxkm_rng_notifiers_installed = 0;

static void wc_linuxkm_rng_notifiers_install(void)
{
    if (wc_linuxkm_rng_notifiers_installed)
        return;
#if IS_ENABLED(CONFIG_VMGENID)
    if (register_random_vmfork_notifier(&wc_linuxkm_rng_vmfork_nb) != 0)
        pr_warn("libwolfssl: register_random_vmfork_notifier failed -- "
                "no VM-fork RNG invalidation coverage.\n");
#endif
#ifdef CONFIG_PM_SLEEP
    if (register_pm_notifier(&wc_linuxkm_rng_pm_nb) != 0)
        pr_warn("libwolfssl: register_pm_notifier failed -- "
                "no hibernation RNG invalidation coverage.\n");
#endif
    wc_linuxkm_rng_notifiers_installed = 1;
}

static void wc_linuxkm_rng_notifiers_uninstall(void)
{
    if (! wc_linuxkm_rng_notifiers_installed)
        return;
#ifdef CONFIG_PM_SLEEP
    (void)unregister_pm_notifier(&wc_linuxkm_rng_pm_nb);
#endif
#if IS_ENABLED(CONFIG_VMGENID)
    (void)unregister_random_vmfork_notifier(&wc_linuxkm_rng_vmfork_nb);
#endif
    wc_linuxkm_rng_notifiers_installed = 0;
}

static ssize_t wc_linuxkm_rng_state_invalidate_handler(
    WC_MODULE_ATTR_CONST struct module_attribute *mattr,
    struct module_kobject *mk,
    const char *buf, size_t count)
{
    int mode = 0;
    int ret;

    (void)mattr;
    (void)mk;

    if (kstrtoint(buf, 10, &mode) < 0)
        return -EINVAL;
    if (mode == 1) {
        /* direct local exercise */
        ret = wc_linuxkm_rng_state_invalidate();
#ifdef WOLFSSL_LINUXKM_VERBOSE_DEBUG
        pr_info("wc_linuxkm_rng_state_invalidate_handler: called "
                "wc_linuxkm_rng_state_invalidate, retval %d.\n", ret);
#endif
        return ret ? -EIO : (ssize_t)count;
    }
#if IS_ENABLED(CONFIG_VMGENID)
    if (mode == 2) {
        u8 fake_id[16];
#if !IS_MODULE(CONFIG_VMGENID) && defined(WC_LINUXKM_HAVE_MY_KALLSYMS_LOOKUP_NAME)
        static typeof(add_vmfork_randomness) *my_add_vmfork_randomness = NULL;
#endif

        get_random_bytes(fake_id, sizeof fake_id);  /* any unique blob */

#if IS_MODULE(CONFIG_VMGENID)
        add_vmfork_randomness(fake_id, sizeof fake_id);  /* full wire */
#elif defined(WC_LINUXKM_HAVE_MY_KALLSYMS_LOOKUP_NAME)
        /* add_vmfork_randomness() is exported only if vmgenid is a module --
         * work around it. */
        if (my_add_vmfork_randomness == NULL)
            my_add_vmfork_randomness = my_kallsyms_lookup_name("add_vmfork_randomness");
        if (my_add_vmfork_randomness == NULL)
            return -ENOSYS;
        my_add_vmfork_randomness(fake_id, sizeof fake_id);  /* full wire */
#else
        return -ENOSYS;
#endif

#ifdef WOLFSSL_LINUXKM_VERBOSE_DEBUG
        pr_info("wc_linuxkm_rng_state_invalidate_handler: called add_vmfork_randomness.\n");
#endif
        return (ssize_t)count;
    }
#endif /* CONFIG_VMGENID */
#if IS_ENABLED(CONFIG_PM_SLEEP)
    if (mode == 3) {
        /* synthetic PM_POST_HIBERNATION delivered directly to our own pm
         * callback: exercises the wake-from-hibernation leg from the
         * notifier boundary inward.  (Injecting into the kernel's pm chain
         * itself would deliver a fake hibernation event to every
         * registered subsystem -- not a test, an incident.) */
        ret = wc_linuxkm_rng_pm_notify(&wc_linuxkm_rng_pm_nb,
                                       PM_POST_HIBERNATION, NULL);
#ifdef WOLFSSL_LINUXKM_VERBOSE_DEBUG
        pr_info("wc_linuxkm_rng_state_invalidate_handler: called "
                "wc_linuxkm_rng_pm_notify(PM_POST_HIBERNATION), retval %d.\n", ret);
#endif
        return (ret == NOTIFY_OK) ? (ssize_t)count : -EIO;
    }
#endif /* CONFIG_PM_SLEEP */

    return -EINVAL;
}

static struct module_attribute wc_linuxkm_rng_state_invalidate_attr =
    __ATTR(rng_state_invalidate, 0220, NULL, wc_linuxkm_rng_state_invalidate_handler);

#define WC_LINUXKM_HAVE_RNG_STATE_INVALIDATE_HANDLER

#endif /* !HAVE_FIPS || FIPS_VERSION3_GE(7,0,0) */

#ifndef WC_LINUXKM_HAVE_RNG_INVALIDATION

static WC_INLINE int rng_invalidation_pre_check(WC_RNG *rng, size_t n) {
    (void)rng;
    (void)n;
    return 0;
}

static WC_INLINE int rng_invalidation_post_check(const char *caller, int genret) {
    (void)caller;
    return genret;
}

#endif

#ifndef WC_LINUXKM_NO_ENTROPY_DAEMON

#if defined(WC_LINUXKM_HAVE_RNG_REGISTRY) && defined(WC_LINUXKM_HAVE_RNG_INVALIDATION)

#if defined(CONFIG_ACPI) && \
    (defined(WC_LINUXKM_VMGENID_POLL) || !IS_BUILTIN(CONFIG_VMGENID))
/* Without CONFIG_VMGENID, or with it modularized and possibly unloaded, we can
 * only detect VM fork events by polling.  Mainline gained vmgenid and the
 * random_vmfork notifier chain together in kernel 5.18, so on older kernels and
 * kernels with CONFIG_VMGENID configured off, there is no event to subscribe to
 * -- but the ACPI VM Generation ID device (Microsoft spec; exposed by QEMU,
 * Hyper-V, VMware) is still present, and its 16-byte counter changes exactly
 * when the hypervisor forks/clones/restores the VM.  The daemon polls it each
 * iteration (a 16-byte compare of a memremap'd page -- effectively free) and,
 * on change, invalidates all module RNG state and recovers its own root
 * immediately, folding the new generation id into the credited recovery reseed
 * as nonce.  Detection latency is bounded by the daemon nap.
 *
 * All state is per-daemon, on the daemon's stack: wc_linuxkm_entropy_daemon()
 * is threadsafe, and concurrent daemons discover, map, and poll
 * independently.  Redundant detections by multiple daemons are benign:
 * wc_linuxkm_rng_state_invalidate() is idempotent, and the sweep generation
 * counter dedups the recovery work.
 */

#ifndef WC_LINUXKM_VMGENID_POLL
    #define WC_LINUXKM_VMGENID_POLL
#endif

struct wc_linuxkm_vmgenid_poll_state {
    void *map;
    int state; /* 0 untried, 1 mapped, -1 absent */
    u8 last[16];
};

static acpi_status wc_linuxkm_vmgenid_acpi_cb(acpi_handle handle, u32 depth,
                                              void *context, void **ret)
{
    struct wc_linuxkm_vmgenid_poll_state *st =
        (struct wc_linuxkm_vmgenid_poll_state *)context;
    struct acpi_buffer buf = { ACPI_ALLOCATE_BUFFER, NULL };
    union acpi_object *obj;
    u64 gpa;

    (void)depth;

    if (ACPI_FAILURE(acpi_evaluate_object(handle, (acpi_string)"ADDR", NULL, &buf)))
        return AE_OK; /* not it -- keep walking */
    obj = (union acpi_object *)buf.pointer;
    if ((obj != NULL) && (obj->type == ACPI_TYPE_PACKAGE) &&
        (obj->package.count == 2) &&
        (obj->package.elements[0].type == ACPI_TYPE_INTEGER) &&
        (obj->package.elements[1].type == ACPI_TYPE_INTEGER))
    {
        gpa = (obj->package.elements[0].integer.value & 0xffffffffULL) |
              (obj->package.elements[1].integer.value << 32);
        if (gpa != 0) {
            st->map = memremap(gpa, 16, MEMREMAP_WB);
            if (st->map != NULL) {
                kfree(buf.pointer);
                *ret = st->map;
                return AE_CTRL_TERMINATE;
            }
        }
    }
    kfree(buf.pointer);
    return AE_OK;
}

static void wc_linuxkm_vmgenid_poll(struct wc_linuxkm_vmgenid_poll_state *st
  #ifdef WC_RNG_BANK_HAVE_ROOT_RNG
                                    , struct wc_rng_bank *bank
  #else
                                    , WC_RNG *local_root
  #endif
    )
{
    if (st->state == 0) {
        /* one-time discovery, in daemon task context.  ACPICA uppercases
         * _HID/_CID strings when building the namespace, and
         * acpi_get_devices() matches by strcmp, so the IDs here mirror
         * the kernel vmgenid driver's own table verbatim: "VMGENCTR"
         * (Microsoft spec _HID) and "VM_GEN_COUNTER" (the _CID as
         * stored -- QEMU, Hyper-V, VMware all present it). */
        void *found = NULL;
        (void)acpi_get_devices("VMGENCTR", wc_linuxkm_vmgenid_acpi_cb,
                               st, &found);
        if (found == NULL)
            (void)acpi_get_devices("VM_GEN_COUNTER",
                                   wc_linuxkm_vmgenid_acpi_cb,
                                   st, &found);
        if (found != NULL) {
            memcpy(st->last, st->map, 16);
            st->state = 1;
            pr_info("libwolfssl: vmgenid ACPI poller active (VM-fork "
                    "RNG invalidation coverage).\n");
        }
        else {
            st->state = -1; /* bare metal or no device */
        }
        return;
    }
    if (st->state != 1)
        return;

    if (memcmp(st->map, st->last, 16) != 0) {
        memcpy(st->last, st->map, 16);
        pr_notice("libwolfssl: VM generation change detected by poller.\n");
        (void)wc_linuxkm_rng_state_invalidate();
        /* recover our root immediately, folding the new generation id in
         * as the credited reseed's nonce, so that the loop-head recovery
         * check finds the latch already clear.  (Invalidate-then-reseed
         * ordering keeps the recovery-entry scrub ahead of the fold.)  The
         * root is _LOCK_REQUIRED, so the reseed needs its lease, taken
         * unconditionally as in the loop-head arm (the standing latch is
         * the point); if the lease can't be had this instant, the loop
         * head recovers the root on this same pass, without the fold. */

  #ifdef WC_RNG_BANK_HAVE_ROOT_RNG
        (void)wc_rng_bank_root_rng_reseed_now(bank,
                                              (const byte *)st->last, 16);
  #else
        if (local_root != NULL) {
            /* The memberless root is daemon-private -- its only reference
             * is on this thread's stack, and the invalidation walk's root
             * arm doesn't exist in this configuration -- so nothing
             * concurrent can touch it, and unlocked access is trivially
             * safe.  The flip side: no invalidation event can ever reach
             * it, so this fold and the periodic countdown reseed are its
             * entire freshness regime. */
            (void)wc_RNG_DRBG_Reseed_Now(local_root, (const byte *)st->last,
                                         16);
        }
  #endif
    }
}

static void wc_linuxkm_vmgenid_poll_teardown(
    struct wc_linuxkm_vmgenid_poll_state *st)
{
    if (st->map != NULL) {
        memunmap(st->map);
        st->map = NULL;
    }
    st->state = 0;
}
#endif /* CONFIG_ACPI && !IS_BUILTIN(CONFIG_VMGENID) */

#endif /* WC_LINUXKM_HAVE_RNG_REGISTRY && WC_LINUXKM_HAVE_RNG_INVALIDATION */

/* Entropy-banking daemon for the default rng bank: cycles the bank's
 * instances, keeping each DRBG's nextSeed aperture full so that
 * WC_RNG_BANK_FLAG_CONSUME_NEXT_SEED checkouts can perform credited
 * reseeds as pure computation, patrolling for out-of-service
 * instances (taking their lease and reinitializing them, per
 * wc_rng_bank_recover_inst()), and topping off each instance's output
 * pool (wc_RNG_Pool_Collect2()) from a daemon-local source DRBG --
 * serviced by the module's normal inline reseed machinery, in task
 * context -- so that lease-holding extractors in atomic contexts find
 * pre-generated output.  The daemon is a control plane only for seed
 * material -- entropy moves from the module's seed source to the
 * in-boundary aperture without ever crossing into daemon-visible
 * storage -- and the pool top-off path likewise never holds a lease on
 * the destination: publication is by CAS against the pool aperture,
 * with lost races abandoned in place per the pool protocol.
 *
 * Policy: the daemon sleeps only when it runs out of work, or makes no
 * progress on any instance -- it must keep pace with a consumer
 * draining nextSeeds as fast as it can.  Per-turn classification of
 * wc_rng_bank_next_seed_generate() returns:
 *   0        gathered/published -- progress;
 *   ALREADY_E  ready or consuming -- no work on this instance;
 *   BUSY_E   instance-op gate held by a reinit -- no progress here,
 *            but the gate holder is making it;
 *   WRONG_TYPE_OBJECT_E  no DRBG behind the instance -- nothing to bank,
 *            permanently (RDRAND et al.) or until the recovery pass
 *            reinstantiates it;
 *   other transient codes (WC_RNG_ERR_IS_TRANSIENT()): one pass away --
 *            no progress here, nothing to say;
 *   ENTROPY_RT_E / ENTROPY_APT_E: entropy source suspect; warn;
 *   anything else: code defect; shout (unconditionally -- the library
 *            layer deliberately doesn't), and treat as no-progress so
 *            retry is nap-paced, not spin-paced.
 *
 * Lifecycle: spawned when the default bank is installed, reaped
 * (kthread_stop(), which joins) in wc_linuxkm_drbg_exit_tfm() before
 * wc_rng_bank_default_clear()/wc_rng_bank_fini() -- the join is what
 * makes the daemon's use of the bank safe without a separate refcount
 * hold.
 */

#ifndef WC_LINUXKM_ENTROPY_DAEMON_NAP_MS
    #define WC_LINUXKM_ENTROPY_DAEMON_NAP_MS 100
#endif
#ifndef WC_LINUXKM_ENTROPY_DAEMON_GRANULE
    #ifdef WC_RNG_HAVE_RBGC
        #define WC_LINUXKM_ENTROPY_DAEMON_GRANULE WC_DRBG_NEXT_SEED_LEN
    #else
        /* wc_Entropy_Get() gathers and hashes in 32 byte blocks -- smaller
         * requests cost the same. */
        #define WC_LINUXKM_ENTROPY_DAEMON_GRANULE 32
    #endif
#endif
#if !defined(WC_LINUXKM_BONUS_RESEED_INTERVAL)
    /* Opportunistic supplementary reseed interval, for daemon seeding and
     * wc_RNG_DRBG_NextSeedNow().  Pass rate is load-variable (e.g. nap-paced
     * when idle, cond_resched()-paced when busy), so a busy RNG reseeds more
     * often -- the conservative direction.  wolfcrypt's internal
     * WC_RESEED_INTERVAL auto-reseed remains the backstop if this schedule is
     * somehow starved. */
    #define WC_LINUXKM_BONUS_RESEED_INTERVAL 1000
    #if WC_LINUXKM_BONUS_RESEED_INTERVAL >= WC_RESEED_INTERVAL / 2
        #undef WC_LINUXKM_BONUS_RESEED_INTERVAL
        #define WC_LINUXKM_BONUS_RESEED_INTERVAL (WC_RESEED_INTERVAL / 2)
    #endif
#endif

wc_static_assert(WC_LINUXKM_BONUS_RESEED_INTERVAL >= 0 &&
                 WC_LINUXKM_BONUS_RESEED_INTERVAL < WC_RESEED_INTERVAL / 2);

#if defined(WC_RNG_HAVE_POOL) && !defined(WC_LINUXKM_RNG_POOL_SIZE)
    /* per-instance output pool ring size (2..65535).  256 = 8 native
     * get_random_u32-batch-sized draws between top-offs. */
    #define WC_LINUXKM_RNG_POOL_SIZE 256
#endif

static int wc_linuxkm_entropy_daemon(void *arg)
{
    struct wc_rng_bank *bank = (struct wc_rng_bank *)arg;
    int i;
    int ret;
#ifdef WC_LINUXKM_VMGENID_POLL
    struct wc_linuxkm_vmgenid_poll_state vmgenid_poll_state = {};
#endif
    struct WC_RNG *root_rng;
#ifdef WC_RNG_HAVE_GLOBAL_FALLBACK_RNG
    WC_RNG *global_fallback_rng = NULL;
#endif
    int root_rng_reseed_countdown = 0;

    if (WOLFSSL_ATOMIC_LOAD(bank->daemon_magic) != WC_LINUXKM_ENTROPY_DAEMON_MAGIC)
        return -EINVAL;

#ifdef WC_RNG_HAVE_GLOBAL_FALLBACK_RNG
    if (bank->flags & WC_RNG_BANK_FLAG_DEFAULT_BANK) {
        /* note wc_RNG_global_fallback_get() just gets the pointer to the static
         * WC_RNG, not a hold. */
        ret = wc_RNG_global_fallback_get(&global_fallback_rng);
        if (ret != 0) {
            pr_err("wc_linuxkm_entropy_daemon: wc_RNG_global_fallback_get() failed with "
                   "code %d -- continuing without.\n", ret);
        }
    }
#endif

#ifdef WC_RNG_BANK_HAVE_ROOT_RNG
    root_rng = wc_rng_bank_root_rng_get(bank);
#else
    root_rng = (struct WC_RNG *)malloc(sizeof(*root_rng));
    if (root_rng == NULL) {
        ret = MEMORY_E;
    }
    else {
        ret = wc_InitRng(root_rng);
        if (ret != 0) {
            free(root_rng);
            root_rng = NULL;
        }
    }
    if (ret != 0) {
        pr_err("wc_linuxkm_entropy_daemon: could not instantiate root_rng "
               "(code %d) -- continuing without.\n", ret);
    }
#endif

    /* No up-front pool allocation: the pooling pass (re)equips any instance
     * it finds poolless, every turn -- first start, daemon restart, and
     * after every reinstantiation (wc_FreeRng() is the only deallocation
     * site, so a reinit always leaves the instance poolless). */

    while (! kthread_should_stop()) {
        int progress = 0;
        int congested_progress = 0;

#ifdef WC_LINUXKM_VMGENID_POLL
        wc_linuxkm_vmgenid_poll(&vmgenid_poll_state
  #ifdef WC_RNG_BANK_HAVE_ROOT_RNG
                                , bank
  #else
                                , root_rng
  #endif
            );
#endif

#ifdef WC_RNG_HAVE_LOCK
        /* deterministic root_rng recovery after a state-invalidation
         * event.  Under the lock facility the invalidation walk leaves
         * exactly two marks -- the _ENTROPY_INVALIDATED latch and the
         * epoch stamp (the reseed counter is the SP 800-90A budget only,
         * and is never saturated here) -- and
         * wc_RNG_entropy_needs_recovery() reads both; its verdict is the
         * authoritative signal and this is the authoritative response.
         *
         * Note, any nonzero retval from wc_RNG_entropy_needs_recovery()
         * triggers recovery -- a dire code here means the root needs the
         * reinit-based recovery below.
         */
        if ((root_rng != NULL) && ((ret = wc_RNG_entropy_needs_recovery(root_rng)) != 0)) {
            unsigned long uncredited_nonce = random_get_entropy();
            int inv_ret = wc_RNG_lock_get_unconditional(root_rng);
            if (inv_ret != 0) {
                /* a try-lock: BUSY_E means a consumer holds the root this
                 * instant -- routine, and the next pass is a nap away. */
                if (WC_RNG_ERR_IS_TRANSIENT(inv_ret)) {
                    pr_info_ratelimited("wc_linuxkm_entropy_daemon: root_rng held, deferring recovery (code %d).\n", inv_ret);
                }
                else {
                    pr_err_ratelimited("wc_linuxkm_entropy_daemon: could not lock root_rng for recovery (code %d).\n", inv_ret);
                }
                goto next_pass;
            }

  #if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
            pr_info("wc_linuxkm_entropy_daemon: starting root recovery reseed (%d).\n", ret);
  #endif

  #if !defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS) || defined(WC_SVR_USE_NATIVE_REG_BUFS)
            /* all RNGs depend on the default root reseed -- try a pass with
             * preemption inhibited to maximize our chances. */
            if (bank->flags & WC_RNG_BANK_FLAG_DEFAULT_BANK) {
                preempt_disable();
                inv_ret = wc_RNG_DRBG_Reseed_Now(
                    root_rng,
                    (byte *)&uncredited_nonce, (word32)sizeof uncredited_nonce);
                preempt_enable();
            }
            if ((! (bank->flags & WC_RNG_BANK_FLAG_DEFAULT_BANK)) || (inv_ret != 0))
  #endif
            {
                inv_ret = wc_RNG_DRBG_Reseed_Now(
                    root_rng,
                    (byte *)&uncredited_nonce, (word32)sizeof uncredited_nonce);
            }

            wc_RNG_lock_put_unconditional(root_rng);

            if (inv_ret == 0) {
  #if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
                pr_info("wc_linuxkm_entropy_daemon: finished root recovery reseed.\n");
  #endif
                progress = 1;
            }
            else {
                if ((inv_ret == WC_NO_ERR_TRACE(BUSY_E)) ||
                    (inv_ret == WC_NO_ERR_TRACE(NOT_READY_E)))
                {
                    pr_info_ratelimited("wc_entropyd: post-invalidation "
                                   "root_rng reseed failed: %d\n", inv_ret);
                    goto next_pass;
                }
                if ((inv_ret == WC_NO_ERR_TRACE(ENTROPY_RT_E)) ||
                    (inv_ret == WC_NO_ERR_TRACE(ENTROPY_APT_E)))
                {
                    pr_warn_ratelimited("wc_entropyd: post-invalidation "
                                   "root_rng reseed RCT/APT failure: %d\n", inv_ret);
                    goto next_pass;
                }

                /* One last ditch effort to recover. */

                if (bank->flags & WC_RNG_BANK_FLAG_DEFAULT_BANK) {
                    pr_err_ratelimited(
                        "wc_entropyd: default root_rng recovery via reseed "
                        "failed (%d) -- attempting reinit\n", inv_ret);
                }
                else {
                    pr_err_ratelimited(
                        "wc_entropyd: root_rng recovery via reseed "
                        "failed (%d) -- attempting reinit\n", inv_ret);
                }

  #ifdef WC_RNG_BANK_HAVE_ROOT_RNG
                /* Gate-bracketed free+reinstantiate: the inst-op gate
                 * excludes concurrent invalidation walkers, which
                 * dereference the root's DRBG state, for the span of
                 * the transition. */
                inv_ret = wc_rng_bank_root_rng_reinit(
                    bank,
                    (byte *)&uncredited_nonce, (word32)sizeof uncredited_nonce,
                    NULL, 0, 0);
  #else
                /* Standalone (memberless) root: daemon-private, never
                 * reachable by the invalidation walk -- no gating
                 * needed or possible. */
                inv_ret = wc_FreeRng(root_rng);
                if (inv_ret == 0)
                    inv_ret = wc_InitRng(root_rng);
  #endif
                if (inv_ret == 0) {
                    progress = 1;
                    if (bank->flags & WC_RNG_BANK_FLAG_DEFAULT_BANK) {
                        pr_notice("wc_entropyd: default root_rng reinitialization "
                                  "succeeded.\n");
                    }
                    else {
                        pr_info("wc_entropyd: root_rng reinitialization "
                                "succeeded.\n");
                    }
                    /* Valid recovery: successful wc_InitRng() always clears
                     * WC_RNG_LOCK_ENTROPY_INVALIDATED and (of course) only
                     * succeeds if seeding succeeded -- fall through to the
                     * sweeps.
                     */
                }
                else if (WC_RNG_ERR_IS_TRANSIENT(inv_ret))
                    goto next_pass;
                else {
                    if (bank->flags & WC_RNG_BANK_FLAG_DEFAULT_BANK) {
                        pr_emerg(
                            "wc_entropyd: default root_rng reinitialization "
                            "failed (%d) -- daemon exiting; bank instances "
                            "will self-reseed\n", inv_ret);
                    }
                    else {
                        pr_crit(
                            "wc_entropyd: root_rng reinitialization "
                            "failed (%d) -- daemon exiting; bank instances "
                            "will self-reseed\n", inv_ret);
                    }
                    break;
                }
            }

            ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
        }
#else /* !WC_RNG_HAVE_LOCK */
        /* Deterministic root recovery without the lock facility.
         *
         * Bank root: the invalidation walk's only root-side record in
         * this configuration is the saturated reseed counter
         * (wc_rng_bank_invalidate_entropy() ->
         * wc_RNG_DRBG_ScheduleReseed()), so recovery is
         * threshold-driven: the threshold form of the root reseed
         * service reads the counter and reseeds under a single hold of
         * the inst-op gate.  Ordinary wear-out (a counter at
         * WC_RESEED_INTERVAL with no event) is absorbed by the same
         * remedy.
         *
         * Memberless root: no event can reach it (daemon-private; see
         * wc_linuxkm_vmgenid_poll()), but when WC_RNG_HAVE_ENTROPY_EPOCH
         * is available the global epoch is detection without
         * notification, so check it and reseed on staleness.  Without
         * the epoch facility, the vmgenid fold and the periodic
         * countdown reseed are the complete freshness regime, by
         * design. */
  #ifdef WC_RNG_BANK_HAVE_ROOT_RNG
        if (root_rng != NULL) {
            if (wc_RNG_GetStatus(root_rng) != WC_DRBG_OK) {
                /* Out-of-service root: the reseed paths refuse a failed
                 * instance, so recovery is by reinstantiation --
                 * gate-serialized inside wc_rng_bank_root_rng_reinit()
                 * (spin-entered; task context).  The status peek is
                 * lockless and possibly stale: worst case it reinits a
                 * root another party just fixed (a fresh seed, no harm)
                 * or misses one cycle.  Unlike the lock-facility arm,
                 * a hard failure does not exit the daemon: without the
                 * lock facility the members cannot self-reseed inline,
                 * so the daemon stays and retries. */
                unsigned long uncredited_nonce = random_get_entropy();
                ret = wc_rng_bank_root_rng_reinit(
                    bank,
                    (byte *)&uncredited_nonce,
                    (word32)sizeof uncredited_nonce,
                    NULL, 0, 0);
                ForceZero(&uncredited_nonce,
                          (word32)sizeof uncredited_nonce);
                if (ret == 0) {
                    pr_notice("wc_entropyd: root_rng reinitialization "
                              "succeeded.\n");
                    progress = 1;
                }
                else if (WC_LKM_RNG_ERR_IS_HEALTH(ret)) {
                    pr_warn_ratelimited(
                        "wc_entropyd: root_rng reinitialization failed "
                        "the seed health test: %d -- entropy source "
                        "suspect\n", ret);
                }
                else if (! WC_RNG_ERR_IS_TRANSIENT(ret)) {
                    pr_err_ratelimited(
                        "wc_entropyd: root_rng reinitialization failed: "
                        "%d\n", ret);
                }
                /* else transient codes (a busy seed source -- gate
                 * contention is spun out, not returned) are deliberately
                 * unlogged: the next pass retries. */
            }
            else {
                unsigned long uncredited_nonce = random_get_entropy();
                ret = wc_rng_bank_root_rng_reseed_if_due(
                    bank,
                    (byte *)&uncredited_nonce,
                    (word32)sizeof uncredited_nonce,
                    (wc_drbg_reseed_ctr_t)WC_RESEED_INTERVAL);
                ForceZero(&uncredited_nonce,
                          (word32)sizeof uncredited_nonce);
                if (ret == 0) {
    #if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
                    pr_info("wc_linuxkm_entropy_daemon: root recovery "
                            "reseed (saturated counter).\n");
    #endif
                    progress = 1;
                }
                else if (WC_LKM_RNG_ERR_IS_HEALTH(ret)) {
                    pr_warn_ratelimited(
                        "wc_entropyd: root_rng recovery reseed failed the "
                        "seed health test: %d -- entropy source suspect\n",
                        ret);
                }
                else if ((ret != WC_NO_ERR_TRACE(ALREADY_E)) &&
                         (ret != WC_NO_ERR_TRACE(WRONG_TYPE_OBJECT_E)) &&
                         (! WC_RNG_ERR_IS_TRANSIENT(ret)))
                {
                    /* ALREADY_E: not due -- the steady state.
                     * WRONG_TYPE_OBJECT_E: no DRBG behind the root
                     * (RDRAND et al.) -- permanently nothing to do.
                     * Transient codes (the gate held) are one pass away.
                     * A root that failed between the status peek and the
                     * reseed logs once here; the status branch above
                     * reinstantiates it next pass. */
                    pr_err_ratelimited(
                        "wc_entropyd: root_rng recovery reseed failed: "
                        "%d\n", ret);
                }
                /* else don't log -- see above comment. */
            }
        }
  #else /* !WC_RNG_BANK_HAVE_ROOT_RNG */
        if (root_rng != NULL) {
            if (wc_RNG_GetStatus(root_rng) != WC_DRBG_OK) {
                /* Daemon-private root: free+reinstantiate, no
                 * serialization needed or possible. */
                ret = wc_FreeRng(root_rng);
                if (ret == 0)
                    ret = wc_InitRng(root_rng);
                if (ret == 0) {
                    pr_info("wc_entropyd: root_rng reinitialization "
                            "succeeded.\n");
                    progress = 1;
                }
                else if (! WC_RNG_ERR_IS_TRANSIENT(ret)) {
                    pr_err_ratelimited(
                        "wc_entropyd: root_rng reinitialization failed: "
                        "%d\n", ret);
                }
                /* else transient -- don't log. */
            }
    #ifdef WC_RNG_HAVE_ENTROPY_EPOCH
            else if (wc_RNG_entropy_needs_recovery(root_rng) != 0) {
                unsigned long uncredited_nonce = random_get_entropy();
                ret = wc_RNG_DRBG_Reseed_Now(
                    root_rng,
                    (byte *)&uncredited_nonce,
                    (word32)sizeof uncredited_nonce);
                ForceZero(&uncredited_nonce,
                          (word32)sizeof uncredited_nonce);
                if (ret == 0)
                    progress = 1;
                else if (! WC_RNG_ERR_IS_TRANSIENT(ret)) {
                    pr_err_ratelimited(
                        "wc_entropyd: root_rng recovery reseed failed: "
                        "%d\n", ret);
                }
                /* else transient -- don't log. */
            }
    #endif /* WC_RNG_HAVE_ENTROPY_EPOCH */
        }
  #endif /* !WC_RNG_BANK_HAVE_ROOT_RNG */
#endif /* WC_RNG_HAVE_LOCK */

#ifdef WC_RNG_HAVE_GLOBAL_FALLBACK_RNG
        if ((global_fallback_rng != NULL) &&
            (wc_RNG_entropy_needs_recovery(global_fallback_rng) == WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)))
        {
            unsigned long uncredited_nonce = random_get_entropy();
            ret = wc_RNG_lock_get_unconditional(global_fallback_rng);
            if (ret == 0) {
                ret = wc_RNG_DRBG_Reseed_Now(
                    global_fallback_rng,
                    (byte *)&uncredited_nonce, (word32)sizeof uncredited_nonce);
                wc_RNG_lock_put_unconditional(global_fallback_rng);
            }
            ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
            if (ret == 0)
                progress = 1;
        }
#endif /* WC_RNG_HAVE_GLOBAL_FALLBACK_RNG */

#ifdef HAVE_HASHDRBG
        /* recovery pass: if WC_RNG_HAVE_NEXT_SEED, push seeds to all
         * WC_RNG_LOCK_ENTROPY_INVALIDATED instances that need them; if not, run
         * inline reseeds of all instances that need them.  Both are implicitly
         * RBGC when the instance has a chain parent, else primary-sourced:
         * invalidated instances need recovery whether or not the build has
         * RBGC, since invalidation never saturates the reseed counter on
         * lock-facility builds, so no other pass would collect them. */
        {
#if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
            int n_rbgc_recovered = 0;
            int n_self_recovered = 0;
            int n_busy = 0;
            int n_unhealthy = 0;
#endif
            for (i = 0; i < bank->n_rngs; i++) {
                WC_RNG *rng = WC_RNG_BANK_INST_TO_RNG(&bank->rngs[i]);

  #ifndef WC_RNG_HAVE_ENTROPY_EPOCH
                /* Backward-compat invalidation check for
                 * !WC_RNG_HAVE_ENTROPY_EPOCH builds -- old FIPS, or any
                 * build with WC_RNG_NO_ENTROPY_EPOCH, which random.h
                 * allows independently of the lock and next-seed
                 * facilities.  This one arm serves them all: the
                 * wc_rng_bank_inst lock accessors map to WC_RNG.lock when
                 * the lock facility is present and to the
                 * wc_rng_bank_inst.lock stand-in otherwise, and the
                 * reseed epilogue's latch clear is epoch-independent
                 * (wolfcrypt/src/random.c), so the latch sensing and the
                 * reseed protocol below are configuration-agnostic. */

                WC_RNG_lock_arg_t rng_inst_lock_state;

                if (wc_RNG_GetStatus(rng) != WC_DRBG_OK) {
    #if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
                    ++n_unhealthy;
    #endif
                    continue;
                }

                if (wc_rng_bank_inst_lock_read(&bank->rngs[i], &rng_inst_lock_state) != 0) {
    #if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
                    ++n_unhealthy;
    #endif
                    continue;
                }

                if (! (rng_inst_lock_state & WC_RNG_LOCK_ENTROPY_INVALIDATED)) {
    #if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
                    ++n_self_recovered;
    #endif
                    continue;
                }

  #else /* WC_RNG_HAVE_ENTROPY_EPOCH */

                ret = wc_RNG_entropy_needs_recovery(rng);
    #ifndef WC_RNG_HAVE_LOCK
                if (ret == 0) {
                    /* The bank-side stand-in latch is invisible to
                     * wc_RNG_entropy_needs_recovery(): a member
                     * invalidated while checked out is latched without
                     * counter saturation, and a bank-scoped invalidation
                     * (wc_rng_bank_invalidate_entropy()) moves no global
                     * epoch, so the member can read as healthy here while
                     * ordinary checkouts refuse it.  Read the latch
                     * directly; RNG-level verdicts above are preserved. */
                    WC_RNG_lock_arg_t inst_lock_state;
                    if ((wc_rng_bank_inst_lock_read(
                             &bank->rngs[i], &inst_lock_state) == 0) &&
                        (inst_lock_state & WC_RNG_LOCK_ENTROPY_INVALIDATED))
                    {
                        ret = NEEDS_RECOVERY_E;
                    }
                }
    #endif /* !WC_RNG_HAVE_LOCK */
                if (ret != WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) {
    #if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
                    if (ret == 0)
                        ++n_self_recovered;
                    else
                        ++n_unhealthy;
    #endif
                    continue;
                }
  #endif /* WC_RNG_HAVE_ENTROPY_EPOCH */

  #ifdef WC_RNG_HAVE_NEXT_SEED
                /* wc_RNG_DRBG_NextSeedGenerate() uses RBGC reseed implicitly
                 * for reseeds of RBGC RNGs. */
                ret = wc_RNG_DRBG_NextSeedGenerate(rng, WC_DRBG_NEXT_SEED_LEN);
  #else /* !WC_RNG_HAVE_NEXT_SEED */
                /* Without _NEXT_SEED support, just perform an inline reseed
                 * (again, implicitly RBGC). */
                {
                    unsigned long uncredited_nonce = random_get_entropy();
                    ret = wc_rng_bank_inst_lock_get_unconditional(&bank->rngs[i]);
                    if (ret == 0) {
                        ret = wc_rng_bank_inst_reseed_now(
                            &bank->rngs[i],
                            (byte *)&uncredited_nonce,
                            (word32)sizeof uncredited_nonce);
                        wc_rng_bank_inst_lock_put_unconditional(&bank->rngs[i]);
                    }
                    ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
                }
  #endif /* !WC_RNG_HAVE_NEXT_SEED */

                if (ret == 0) {
  #if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
                    ++n_rbgc_recovered;
  #endif
                    congested_progress = 1;
                    progress = 1;
                }
  #if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
                else if (ret == WC_NO_ERR_TRACE(ALREADY_E))
                    ++n_self_recovered;
                else if (ret == WC_NO_ERR_TRACE(BUSY_E))
                    ++n_busy; /* gate held by a reinit, or a claim in flight */
                else
                    ++n_unhealthy;
  #endif
            }
  #if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
            if (n_rbgc_recovered > 0) {
                pr_info("wc_linuxkm_entropy_daemon: recovery of %d/%d "
                        "insts, %d self-recovered, %d skipped (busy), "
                        "%d failed.\n",
                        n_rbgc_recovered, bank->n_rngs, n_self_recovered,
                        n_busy, n_unhealthy);
            }
  #endif
        }
#endif /* HAVE_HASHDRBG */

        /* recovery pass: fix out-of-service instances.  The status
         * peek is lockless and possibly stale -- worst case it sends a
         * recover_inst() at a healthy instance (no-op) or misses one
         * cycle; the instance-op gate arbitrates any race with an
         * inline recovery (BUSY_E). */
        for (i = 0; i < bank->n_rngs; i++) {
            if (wc_RNG_GetStatus(WC_RNG_BANK_INST_TO_RNG(&bank->rngs[i]))
                == WC_DRBG_OK)
            {
                continue;
            }
            ret = wc_rng_bank_recover_inst(
                bank, i, 0 /* timeout_secs */,
                WC_LKM_BANK_RBGC_FLAG
  #ifdef WC_RNG_HAVE_NEXT_SEED
                | WC_RNG_BANK_FLAG_AUTO_UPGRADE_FROM_NEXT_SEED
  #endif
                );
            if (ret == 0) {
                (void)wc_rng_bank_inst_flags_down(
                    &bank->rngs[i], WC_RNG_BANK_INST_FLAG_ALREADY_WARNED);
                progress = 1;
            }
            else if (WC_LKM_RNG_ERR_IS_HEALTH(ret)) {
                if (wc_rng_bank_inst_flags_up(
                        &bank->rngs[i], WC_RNG_BANK_INST_FLAG_ALREADY_WARNED))
                {
                    pr_warn_ratelimited(
                        "WARNING: wc_entropyd: recovery of DRBG inst %d failed "
                        "the seed health test: %d -- entropy source suspect\n",
                        i, ret);
                }
            }
            else if (! WC_RNG_ERR_IS_TRANSIENT(ret)) {
                /* a transient code -- the gate held (BUSY_E), the chain
                 * root not serving right now (NOT_READY_E,
                 * NEEDS_RECOVERY_E: wc_rng_bank_inst_reinit() retries
                 * rather than substituting a primary reseed) -- is one
                 * pass away; this instance stays on the list. */
                if (wc_rng_bank_inst_flags_up(
                        &bank->rngs[i], WC_RNG_BANK_INST_FLAG_ALREADY_WARNED))
                {
                    pr_err_ratelimited(
                        "ERROR: wc_entropyd: recovery of DRBG inst %d failed: %d\n",
                        i, ret);
                }
            }
        }

#ifdef WC_RNG_HAVE_NEXT_SEED
        if (root_rng != NULL) {
            /* congestion-triggered RBGC seed pass.  The reseed counter
             * read is lease-free and advisory: it only decides whether to
             * pre-bank a seed this turn, and a stale or (on a 32-bit kernel
             * with a 64-bit counter beyond 2^32) torn value costs at worst
             * one spurious or one deferred pre-bank.  Same at the fallback
             * below. */
            for (i = 0; i < bank->n_rngs; i++) {
                wc_drbg_reseed_ctr_t this_reseedCtr;
                ret = wc_RNG_DRBG_GetReseedCtr(WC_RNG_BANK_INST_TO_RNG(&bank->rngs[i]),
                                               &this_reseedCtr);
                if ((ret == 0) && (this_reseedCtr > WC_RESEED_INTERVAL / 2)) {
                    WC_ATOMIC_INT_ARG this_NextSeedCurrent;
                    ret = wc_RNG_DRBG_NextSeedCurrent(
                        WC_RNG_BANK_INST_TO_RNG(&bank->rngs[i]), &this_NextSeedCurrent);
                    if ((ret == 0) &&
                        (this_NextSeedCurrent != WC_DRBG_NEXT_SEED_READY) &&
                        (this_NextSeedCurrent != WC_DRBG_NEXT_SEED_CONSUMING))
                    {
                        ret = wc_rng_bank_next_seed_generate_rbgc(
                            bank, i, WC_DRBG_NEXT_SEED_LEN);
                        if (ret == 0) {
                            congested_progress = 1;
                            progress = 1;
                        }
                    }
                }
            }
        }
#endif /* WC_RNG_HAVE_NEXT_SEED */

        /* Periodic explicit reseed of the root_rng, with a fresh cycle-counter
         * nonce -- scheduled fresh entropy in task context, rather than waiting
         * for the counter-forced internal reseed. */
        if ((root_rng != NULL) && (--root_rng_reseed_countdown < 0) && (! congested_progress)
#ifdef WC_RNG_HAVE_LOCK
            && (wc_RNG_lock_get(root_rng, 0) == 0)
#endif
           )
        {
            /* The nonce lands on every boundary: natively in the credited
             * reseed on current code and the 5.2.4 backport, and as an
             * uncredited stir transition following the reseed in the
             * legacy-boundary fallback. */
            unsigned long uncredited_nonce = random_get_entropy();
#if !defined(WC_RNG_HAVE_LOCK) && defined(WC_RNG_BANK_HAVE_ROOT_RNG)
            /* bank-root DRBG access serializes on the inst-op gate -- see
             * wc_rng_bank_root_rng_reseed_now().  A BUSY_E refusal is
             * transient: the countdown stays expired and the next pass
             * retries. */
            ret = wc_rng_bank_root_rng_reseed_now(
                bank,
                (byte *)&uncredited_nonce, (word32)sizeof uncredited_nonce);
#else
            ret = wc_RNG_DRBG_Reseed_Now(
                root_rng,
                (byte *)&uncredited_nonce, (word32)sizeof uncredited_nonce);
#endif
            ForceZero(&uncredited_nonce, sizeof uncredited_nonce);
            if (ret == 0) {
                root_rng_reseed_countdown =
                    WC_LINUXKM_BONUS_RESEED_INTERVAL;
            }
            else if (WC_LKM_RNG_ERR_IS_HEALTH(ret)) {
                pr_warn_ratelimited(
                    "wc_entropyd: root_rng bonus reseed failed the seed "
                    "health test: %d -- entropy source suspect\n", ret);
            }
            else if (! WC_RNG_ERR_IS_TRANSIENT(ret)) {
                /* a transient code (source not ready, or a latch landing
                 * under our hold) leaves the countdown expired, so the
                 * next pass simply tries again. */
                pr_err_ratelimited(
                    "wc_entropyd: root_rng reseed failed: %d\n", ret);
            }
#ifdef WC_RNG_HAVE_LOCK
            ret = wc_RNG_lock_put(root_rng, 0);
            if (ret == WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) {
                /* the invalidation walk landed under our hold: not a
                 * failure, the recovery pass above owns it next turn. */
            }
            else if (ret != 0) {
                pr_crit_ratelimited(
                    "wc_entropyd: root_rng unlock failed: %d\n", ret);
            }
#endif
        }

#ifdef WC_RNG_HAVE_GLOBAL_FALLBACK_RNG
        if (global_fallback_rng != NULL) {
            wc_drbg_reseed_ctr_t this_reseedCtr;
            ret = wc_RNG_DRBG_GetReseedCtr(global_fallback_rng, &this_reseedCtr);
            if ((ret == 0) && (this_reseedCtr >= WC_LINUXKM_BONUS_RESEED_INTERVAL)) {
                unsigned long uncredited_nonce = random_get_entropy();
#ifdef WC_RNG_HAVE_NEXT_SEED
                /* use the NextSeed aperture to minimize held time. */
                WC_ATOMIC_INT_ARG n;
                ret = wc_RNG_DRBG_NextSeedCurrent(global_fallback_rng, &n);
                if ((ret == 0) && (n >= 0)) {
                    ret = wc_RNG_DRBG_NextSeedGenerate(global_fallback_rng,
                                                       WC_DRBG_NEXT_SEED_LEN);
                }
                if (ret == 0) {
                    ret = wc_RNG_lock_get_unconditional(global_fallback_rng);
                    if (ret == 0) {
                        ret = wc_RNG_DRBG_NextSeedNow_AddIn(
                            global_fallback_rng,
                            (byte *)&uncredited_nonce,
                            (word32)sizeof uncredited_nonce);
                        wc_RNG_lock_put_unconditional(global_fallback_rng);
                        if (ret == 0)
                            progress = 1;
                    }
                }
#else
                ret = wc_RNG_lock_get_unconditional(global_fallback_rng);
                if (ret == 0) {
                    ret = wc_RNG_DRBG_Reseed_Now(
                        global_fallback_rng,
                        (byte *)&uncredited_nonce, (word32)sizeof uncredited_nonce);
                    wc_RNG_lock_put_unconditional(global_fallback_rng);
                }
                if (ret == 0)
                    progress = 1;
#endif
                ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
            }
        }
#endif /* WC_RNG_HAVE_GLOBAL_FALLBACK_RNG */

#ifdef WC_RNG_HAVE_POOL
        /* pooling pass -- run this pass even if there was high-load seed
         * generation, as it is good defense against high load scenarios.
         */
        if (root_rng != NULL) {
            for (i = 0; i < bank->n_rngs; i++) {
                /* pool top-off: fill whatever free span the ring reports.
                 * The fullness peek is a lockless aperture load; Collect2()
                 * re-clamps against a fresh snapshot and publishes by CAS,
                 * so staleness costs at most a wasted attempt.  Progress
                 * accounting keys on the peek, not the call: a full ring is
                 * not work, and NOT_READY_E means a racing consumer is making
                 * the progress. */
                word32 pool_n = 0;
                WC_RNG *inst_rng = WC_RNG_BANK_INST_TO_RNG(&bank->rngs[i]);

                /* (Re)equip, leaselessly: _Alloc() is a no-op on a live
                 * ring (ALREADY_E), refuses a torn-down one (BAD_STATE_E)
                 * until its reinstantiation lands, and arbitrates against
                 * a concurrent teardown through the aperture word itself.
                 * The daemon's whole lifecycle role is this one call. */
                ret = wc_RNG_Pool_Alloc(inst_rng, WC_LINUXKM_RNG_POOL_SIZE);
                if ((ret != 0) && (ret != WC_NO_ERR_TRACE(ALREADY_E))) {
                    if (ret != WC_NO_ERR_TRACE(BAD_STATE_E)) {
                        pr_err_ratelimited(
                            "wc_entropyd: pool alloc for DRBG inst %d "
                            "failed: %d\n", i, ret);
                    }
                    continue;
                }

                if ((wc_RNG_Pool_Current(inst_rng, &pool_n) == 0) &&
                    (pool_n < (word32)inst_rng->poolSize)
#ifdef WC_RNG_HAVE_LOCK
                    && (wc_RNG_lock_get(root_rng, 0) == 0)
#endif
                   )
                {
                    unsigned long uncredited_nonce = random_get_entropy();
                    (void)wc_RNG_DRBG_Stir(root_rng,
                                           (byte *)&uncredited_nonce,
                                           (word32)sizeof uncredited_nonce);
                    ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
                    ret = wc_RNG_Pool_Collect2(inst_rng, root_rng,
                                               (word32)inst_rng->poolSize
                                               - pool_n);
                    if (ret == 0) {
                        progress = 1;
                    }
#if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
                    else if ((ret == WC_NO_ERR_TRACE(NOT_READY_E)) ||
                             (ret == WC_NO_ERR_TRACE(BAD_STATE_E)) ||
                             (ret == WC_NO_ERR_TRACE(BUSY_E)) ||
                             (ret == WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)))
                    {
                        /* NOT_READY_E: a purge pending the reader's resync,
                         * or (from the fail-fast root generate) root's
                         * reseed budget -- the two-phase reseed pass owns
                         * that; BUSY_E: a purge landed during the generate,
                         * or a claim is held; BAD_STATE_E: the ring was torn
                         * down since _Alloc() above; NEEDS_RECOVERY_E: root
                         * latched, the recovery pass owns that.  Nothing to
                         * do here this turn. */
                    }
                    else {
                        pr_err_ratelimited(
                            "wc_entropyd: pool top-off on DRBG inst %d "
                            "returned %d\n", i, ret);
                    }
#endif
#ifdef WC_RNG_HAVE_LOCK
                    ret = wc_RNG_lock_put(root_rng, 0);
                    if (ret == WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) {
                        /* the invalidation walk landed under our hold: not a
                         * failure, the recovery pass above owns it next turn. */
                    }
                    else if (ret != 0) {
                        pr_crit_ratelimited(
                            "wc_entropyd: root_rng unlock failed: %d\n", ret);
                    }
#endif
                }
            }
        }
#endif /* WC_RNG_HAVE_POOL */

#if defined(WC_LINUXKM_HAVE_RNG_REGISTRY) && \
    (defined(WC_RNG_HAVE_LOCK) || defined(WC_RNG_HAVE_NEXT_SEED))
        /* The sweep compiles wherever it has a safe action: the next-seed
         * aperture, or a lock-bracketed inline reseed (the !_NEXT_SEED
         * arm below is lock-facility API, so the gate guarantees
         * WC_RNG_HAVE_LOCK whenever that arm compiles).  The entropy
         * epoch is not a precondition: wc_RNG_entropy_needs_recovery()
         * reads the invalidation latch independently of epochs.  Without
         * either facility, standalone leaves have no lock word to sense
         * or exclude by, and recover owner-side instead. */
        /* reseed pass for long-lived leaves that need it: if _HAVE_NEXT_SEED,
         * then reseed is by RBGC from parent, after which their next generate
         * recovers/promotes in place (WC_RNG_INIT_FLAG_UPGRADE_FROM_NEXT_SEED);
         * if !_HAVE_NEXT_SEED, reseed inline.  Sleepable-mutex context; entropy
         * gathers are legal under it by the atomic-born exclusion rule. */
        {
            WC_ATOMIC_INT_ARG needs_recovery_snapshot =
                WOLFSSL_ATOMIC_LOAD(wc_linuxkm_rng_registry_needs_recovery);
            if (needs_recovery_snapshot != 0) {
                struct linuxkm_rng_object *obj;
                int sweep_incomplete = 0;
                mutex_lock(&wc_linuxkm_rng_registry_mutex);
                for (obj = wc_linuxkm_rng_registry_head; obj != NULL;
                     obj = obj->next)
                {
                    if (obj->is_bank)
                        continue;

  #ifdef WC_RNG_HAVE_NEXT_SEED
                    /* Note, _BONUS_RESEED_INTERVAL reseeds are only possible in
                     * _HAVE_NEXT_SEED configurations, otherwise the entropy
                     * daemon's wc_RNG_lock_get_unconditional(obj->rng) will
                     * contend with application callers, glitching the
                     * application.
                     */

                    {
                        word32 this_flags;
                        if (wc_RNG_GetFlags(obj->rng, &this_flags) != 0)
                            continue;
                        if (this_flags & WC_RNG_FLAG_UPGRADE_FROM_NEXT_SEED) {
                            wc_drbg_reseed_ctr_t this_reseedCtr;
                            ret = wc_RNG_DRBG_GetReseedCtr(obj->rng, &this_reseedCtr);
                            if ((ret != 0) ||
                                ((this_reseedCtr < WC_LINUXKM_BONUS_RESEED_INTERVAL) &&
                                 (wc_RNG_entropy_needs_recovery(obj->rng) != WC_NO_ERR_TRACE(NEEDS_RECOVERY_E))))
                            {
                                continue;
                            }
                        }
                        else {
                            if (wc_RNG_entropy_needs_recovery(obj->rng) != WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) {
                                continue;
                            }
                        }
                    }
                    /* If obj->rng has a parent, wc_RNG_DRBG_NextSeedGenerate()
                     * is implicitly RBGC. */
                    ret = wc_RNG_DRBG_NextSeedGenerate(obj->rng, WC_DRBG_NEXT_SEED_LEN);
  #else /* !WC_RNG_HAVE_NEXT_SEED */
                    if (wc_RNG_entropy_needs_recovery(obj->rng) != WC_NO_ERR_TRACE(NEEDS_RECOVERY_E))
                        continue;
                    /* If the leaf isn't enforcing locks, then we have no thread
                     * synchronization mechanism to lean on and we can't reseed
                     * from here.
                     *
                     * This limitation doesn't exist for bank leaves, because
                     * they are always _LOCK_REQUIRED or the equivalent thereof,
                     * either directly via WC_RNG.lock or via the
                     * wc_rng_bank_inst.lock stand-in, and are accessed only
                     * through the bank checkout API.
                     *
                     * Moreover, this limitation doesn't exist in the
                     * WC_RNG_HAVE_NEXT_SEED configuration because
                     * wc_RNG_DRBG_NextSeedGenerate() has its own atomics-based
                     * thread synchronization mechanism pivoting on
                     * WC_RNG.nextSeedLen.
                     *
                     * Notice that _needs_recovery() above has already
                     * propagated an invalidation event if any; only the inline
                     * reseed operation is inhibited.
                     */
                    {
                        WC_RNG_lock_arg_t this_lock;
                        if (wc_RNG_lock_read(obj->rng, &this_lock) != 0)
                            continue;
                        if (! (this_lock & WC_RNG_LOCK_REQUIRED))
                            continue;
                    }

                    /* Without _NEXT_SEED support, just perform an inline reseed
                     * (again, implicitly RBGC). */
                    {
                        unsigned long uncredited_nonce = random_get_entropy();
                        ret = wc_RNG_lock_get_unconditional(obj->rng);
                        if (ret == 0) {
                            ret = wc_RNG_DRBG_Reseed_Now(
                                obj->rng,
                                (byte *)&uncredited_nonce,
                                (word32)sizeof uncredited_nonce);
                            wc_RNG_lock_put_unconditional(obj->rng);
                        }
                        ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
                    }
  #endif /* !WC_RNG_HAVE_NEXT_SEED */
                    if (ret == 0) {
                        progress = 1;
                        congested_progress = 1;
                    }
                    else if (WC_RNG_ERR_IS_TRANSIENT(ret)) {
                        /* Refused this pass -- contention, source not
                         * ready, or a standing latch.  A lock-required
                         * leaf's own consumers are refused by the same
                         * latch, so this sweep is its only recovery
                         * agent: keep the needs-recovery counter hot
                         * below rather than consuming the only signal
                         * that brings the sweep back. */
                        sweep_incomplete = 1;
                    }
                }
                mutex_unlock(&wc_linuxkm_rng_registry_mutex);
                /* Clear the counter only after a complete sweep.  A CAS
                 * failure means an invalidation landed since the
                 * snapshot; sweep_incomplete means a leaf was refused on
                 * a transient.  Either way the counter stays hot and the
                 * next pass re-sweeps. */
                if (! sweep_incomplete) {
                    (void)wolfSSL_Atomic_Int_CompareExchange(
                        &wc_linuxkm_rng_registry_needs_recovery,
                        &needs_recovery_snapshot, 0);
                }
            }
        }
#endif /* WC_LINUXKM_HAVE_RNG_REGISTRY &&
        * (WC_RNG_HAVE_LOCK || WC_RNG_HAVE_NEXT_SEED) */

        /* if we're coping with congestion hits, continue here, don't bog down
         * in primary seed ops. */
        if (congested_progress)
            goto next_pass;

#ifdef WC_RNG_HAVE_NEXT_SEED
        /* seed banking pass: one gather granule per instance per turn.
         * Generators will reseed opportunistically, using the banked seed, at
         * the WC_LINUXKM_BONUS_RESEED_INTERVAL. */

        for (i = 0; i < bank->n_rngs; i++) {
            ret = wc_rng_bank_next_seed_generate(
                bank, i, WC_LINUXKM_ENTROPY_DAEMON_GRANULE);
            if (ret == 0) {
                progress = 1;
            }
            else if ((ret == WC_NO_ERR_TRACE(ALREADY_E)) ||
                     (ret == WC_NO_ERR_TRACE(WRONG_TYPE_OBJECT_E)))
            {
                /* nothing to do here this turn: the bank is full or being
                 * consumed, or there's no DRBG behind the instance --
                 * permanently (RDRAND et al.), or out of service pending
                 * the recovery pass above, which does the shouting. */
            }
            else if (WC_LKM_RNG_ERR_IS_HEALTH(ret)) {
                pr_warn_ratelimited(
                    "WARNING: wc_entropyd: seed health test failed on DRBG inst "
                    "%d: %d -- entropy source suspect\n", i, ret);
            }
            else if (! WC_RNG_ERR_IS_TRANSIENT(ret)) {
                /* a transient code -- the gate held by a reinit (BUSY_E),
                 * the source not ready, a latch the recovery pass owns --
                 * is one pass away. */
                pr_err_ratelimited(
                    "ERROR: wc_entropyd: next_seed_generate on DRBG inst %d "
                    "returned %d\n", i, ret);
            }
        }
#elif defined(WC_RNG_HAVE_LOCK)
        /* !_HAVE_NEXT_SEED: bank leaf bonus reseed pass on current
            (WC_RNG.lock) code. */

        for (i = 0; i < bank->n_rngs; i++) {
            WC_RNG *leaf = WC_RNG_BANK_INST_TO_RNG(&bank->rngs[i]);
            wc_drbg_reseed_ctr_t cur_counter = 0;
            ret = wc_RNG_DRBG_GetReseedCtr(leaf, &cur_counter);
            if ((ret == 0) &&
                (cur_counter >= WC_LINUXKM_BONUS_RESEED_INTERVAL) &&
                (wc_RNG_lock_get_unconditional(leaf) == 0))
            {
                unsigned long uncredited_nonce = random_get_entropy();
                ret = wc_RNG_DRBG_Reseed_Now(leaf,
                                             (byte *)&uncredited_nonce,
                                             (word32)sizeof uncredited_nonce);
                ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
                if (ret == 0)
                    progress = 1;
                wc_RNG_lock_put_unconditional(leaf);
            }
        }
#else /* !WC_RNG_HAVE_NEXT_SEED && !WC_RNG_HAVE_LOCK */
        /* !_HAVE_NEXT_SEED && !_HAVE_LOCK: bank leaf bonus reseed pass on
            legacy FIPS. */

        for (i = 0; i < bank->n_rngs; i++) {
            wc_drbg_reseed_ctr_t cur_counter = 0;

            /* Note, we have to get the lock first to exclude competing reinits,
             * because on legacy code, wc_RNG_DRBG_GetReseedCtr() requires
             * dereferencing the internal DRBG state. */

            if (wc_rng_bank_inst_lock_get_unconditional(&bank->rngs[i]) != 0)
                continue;
            ret = wc_RNG_DRBG_GetReseedCtr(WC_RNG_BANK_INST_TO_RNG(&bank->rngs[i]),
                                           &cur_counter);
            if ((ret == 0) &&
                (cur_counter >= WC_LINUXKM_BONUS_RESEED_INTERVAL))
            {
                unsigned long uncredited_nonce = random_get_entropy();
                ret = wc_rng_bank_inst_reseed_now(&bank->rngs[i],
                                                  (byte *)&uncredited_nonce,
                                                  (word32)sizeof uncredited_nonce);
                ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
                if (ret == 0)
                    progress = 1;
            }
            wc_rng_bank_inst_lock_put_unconditional(&bank->rngs[i]);
        }
#endif /* !WC_RNG_HAVE_NEXT_SEED && !WC_RNG_HAVE_LOCK */

    next_pass:

        if (progress) {
            cond_resched();
        }
        else {
            if (! kthread_should_stop())
                schedule_timeout_interruptible(msecs_to_jiffies(WC_LINUXKM_ENTROPY_DAEMON_NAP_MS));
        }
    }

#ifdef WC_LINUXKM_VMGENID_POLL
    wc_linuxkm_vmgenid_poll_teardown(&vmgenid_poll_state);
#endif

#ifndef WC_RNG_BANK_HAVE_ROOT_RNG
    if (root_rng != NULL) {
        wc_FreeRng(root_rng);
        free(root_rng);
    }
#endif

    return 0;
}

#endif /* !WC_LINUXKM_NO_ENTROPY_DAEMON */

#if defined(WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG) || defined(LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT)
static int wc_linuxkm_rng_bank_init(struct wc_rng_bank *ctx)
{
    int ret;
    int can_wait = wc_linuxkm_can_block();
    word32 flags = WC_RNG_BANK_FLAG_AUTO_UPGRADE_FROM_NEXT_SEED |
        (can_wait ? WC_RNG_BANK_FLAG_CAN_WAIT : 0) |
        WC_RNG_BANK_FLAG_NO_CHECKOUT_REFCOUNTING | WC_LKM_BANK_RBGC_FLAG;
    unsigned long uncredited_nonce = random_get_entropy();

    if (wc_linuxkm_rng_initing_default_bank_flag && (default_bank != NULL)) {
        pr_err("BUG: wc_linuxkm_rng_bank_init() called with "
               "wc_linuxkm_rng_initing_default_bank_flag asserted and default_bank != NULL.\n");
        return -EINVAL;
    }

#if defined(WOLFSSL_USE_SAVE_VECTOR_REGISTERS) && \
    defined(HAVE_FIPS) && FIPS_VERSION3_LT(7,0,0)
    /* before v7, the SHA-2 implementations couldn't dynamically switch between
     * C and asm in a given wc_Sha256 instance.  With WC_SVR_USE_NATIVE_REG_BUFS
     * built in, the pin is needed only if the native facility failed to come
     * up at runtime (missing OSXSAVE/FXSR, allocation failure, or selftest
     * failure) -- wc_svr_native_init() runs from
     * allocate_wolfcrypt_linuxkm_fpu_states() during module setup, before any
     * bank init, so wc_linuxkm_svr_native_is_ready() is settled here.
     */
    if (wc_linuxkm_rng_initing_default_bank_flag
#ifdef WC_SVR_USE_NATIVE_REG_BUFS
        && (! wc_linuxkm_svr_native_is_ready())
#endif
        )
    {
        flags |= WC_RNG_BANK_FLAG_NO_VECTOR_OPS;
    }
#endif

    /* The bank is embedded in the tfm context: its lifetime encloses all
     * checkouts by kernel crypto API teardown ordering, so per-checkout
     * refcounting buys nothing here and is the one bank-global RMW pair
     * on the readout hot path. */
    ret = wc_rng_bank_init_nonce(
        ctx, LINUXKM_RNG_BANK_SIZE,
        flags,
        WC_LINUXKM_INITRNG_TIMEOUT_SEC,
        NULL /* heap */, INVALID_DEVID,
        (byte *)&uncredited_nonce, (word32)sizeof uncredited_nonce, NULL, 0);

    #ifdef WC_LINUXKM_HAVE_RNG_REGISTRY
    if (ret == 0) {
        ret = wc_linuxkm_rng_registry_add_bank(ctx);
        if (ret != 0) {
            (void)wc_rng_bank_fini(ctx);
            pr_err("ERROR: wc_linuxkm_rng_registry_add_bank() in "
                           "wc_linuxkm_rng_bank_init() returned err %d\n", ret);
            return ret;
        }
    }
    #endif

    if (ret == 0) {
        (void)wc_rng_bank_first_failover_inst_set(ctx, LINUXKM_RNG_BANK_FIRST_FAILOVER);
        ret = wc_rng_bank_set_affinity_handlers(
            ctx,
            linuxkm_affinity_lock,
            linuxkm_affinity_get_id,
            linuxkm_affinity_unlock,
            NULL);
        if (ret == 0) {
            if (wc_linuxkm_rng_initing_default_bank_flag) {
                ret = wc_rng_bank_default_set(ctx);
                if (ret != 0) {
                    (void)wc_rng_bank_fini(ctx);
                    pr_err("ERROR: wc_rng_bank_default_set() in "
                           "wc_linuxkm_rng_bank_init() returned err %d\n", ret);
                    WC_DUMP_BACKTRACE_NONDEBUG;
                }
                else {
                    default_bank = ctx;
#ifndef WC_LINUXKM_NO_ENTROPY_DAEMON
                    /* Try to launch the entropy daemon.  Failure is nonfatal:
                     * the inline reseed and recovery paths serve daemonless
                     * operation. */
                    ret = wc_rng_bank_daemon_reserve(
                        ctx, WC_LINUXKM_ENTROPY_DAEMON_MAGIC);
                    if (ret != 0) {
                        pr_err("ERROR: wc_rng_bank_daemon_reserve() in "
                               "wc_linuxkm_rng_bank_init() returned err %d\n",
                               ret);
                        ret = 0;
                    }
                    else {
                        struct task_struct *t = kthread_run(
                            wc_linuxkm_entropy_daemon, ctx, "wc_entropyd");
                        if (IS_ERR(t)) {
                            (void)wc_rng_bank_daemon_release(
                                ctx, WC_LINUXKM_ENTROPY_DAEMON_MAGIC);
                            pr_err("WARNING: wc_entropyd spawn failed: %d "
                                   "(falling back to synchronous entropy strategy)\n",
                                   (int)PTR_ERR(t));
                        }
                        else {
                            ret = wc_rng_bank_daemon_register(
                                ctx, t, WC_LINUXKM_ENTROPY_DAEMON_MAGIC);
                            if (ret != 0) {
                                pr_err("ERROR: wc_rng_bank_daemon_register() "
                                       "in wc_linuxkm_rng_bank_init() returned err %d\n",
                                       ret);
                                (void)kthread_stop(t);
                                (void)wc_rng_bank_daemon_release(
                                    ctx, WC_LINUXKM_ENTROPY_DAEMON_MAGIC);
                                ret = 0;
                            }
                        }
                    }
#endif /* !WC_LINUXKM_NO_ENTROPY_DAEMON */
                }
            }
        }
        else {
            (void)wc_rng_bank_fini(ctx);
            pr_err("ERROR: wc_rng_bank_set_affinity_handlers() in "
                   "wc_linuxkm_rng_bank_init() returned err %d\n", ret);
            WC_DUMP_BACKTRACE_NONDEBUG;
        }
    }
    else {
        pr_err("ERROR: wc_rng_bank_init() in wc_linuxkm_rng_bank_init() "
               "returned err %d\n", ret);
        if (ret == WC_NO_ERR_TRACE(MEMORY_E))
            ret = -ENOMEM;
        else if (ret == WC_NO_ERR_TRACE(WC_TIMEOUT_E))
            ret = -ETIMEDOUT;
        else if (ret == WC_NO_ERR_TRACE(INTERRUPTED_E))
            ret = -EINTR;
        else
            ret = -EINVAL;
    }

    return ret;
}
#endif /* WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG || LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT */

#ifdef WC_RNG_DEBUG_STATS
/* Dump the default bank's aggregate stats, and (when reachable via the
 * daemon-root slot) the entropy daemon's root stats, to the kernel log.
 * Snapshots are racy by design (debug stats doctrine); callable any time
 * from task context. */
static void wc_linuxkm_rng_dump_stats(struct wc_rng_bank *ctx)
{
    struct wc_rng_debug_stats_snapshot s;

    #ifdef WC_RNG_BANK_HAVE_ROOT_RNG
    {
        WC_RNG *root_rng = wc_rng_bank_root_rng_get(ctx);
        if ((root_rng != NULL) &&
            (wc_rng_debug_stats_snap(&s, root_rng) == 0))
        {
            pr_info("RNG INFO: default bank root total_bytes_requested=" WC_RNG_STAT_FMT "\n"
                    "    total_bytes_produced=" WC_RNG_STAT_FMT
                        " total_requests=" WC_RNG_STAT_FMT "\n"
                    "    reseeds=" WC_RNG_STAT_FMT
                        " stirs=" WC_RNG_STAT_FMT
                        " seed_failures=" WC_RNG_STAT_FMT "\n"
#ifdef WC_RNG_HAVE_NEXT_SEED
                    "    stirs_banked=" WC_RNG_STAT_FMT
                        " stirs_redeemed=" WC_RNG_STAT_FMT "\n"
#endif
                    ,
                    s._stats_total_bytes_requested,
                    s._stats_total_bytes_produced,
                    s._stats_total_requests,
                    s._stats_reseeds,
                    s._stats_stirs,
                    s._stats_seed_failures
#ifdef WC_RNG_HAVE_NEXT_SEED
                    ,
                    s._stats_nextstirs_banked,
                    s._stats_nextstirs_redeemed
#endif
                    );
        }
    }
    #endif /* WC_RNG_BANK_HAVE_ROOT_RNG */

    if (wc_rng_bank_debug_stats_snap(&s, ctx) == 0) {
            pr_info("RNG INFO: default bank size=%d total_bytes_requested=" WC_RNG_STAT_FMT "\n"
                    "    total_bytes_produced=" WC_RNG_STAT_FMT
                        " total_requests=" WC_RNG_STAT_FMT "\n"
                    "    reseeds=" WC_RNG_STAT_FMT
                        " stirs=" WC_RNG_STAT_FMT
                        " seed_failures=" WC_RNG_STAT_FMT "\n"
                    "    locks_taken=" WC_RNG_STAT_FMT
                        " locks_released=" WC_RNG_STAT_FMT
                        " locks_refused=" WC_RNG_STAT_FMT "\n"
#ifdef WC_RNG_HAVE_RBGC
                    "    RBGC_bytes_produced=" WC_RNG_STAT_FMT
                        " RBGC_reseeds=" WC_RNG_STAT_FMT "\n"
#endif
#ifdef WC_RNG_HAVE_POOL
                    "    pool_bytes_produced=" WC_RNG_STAT_FMT
                        " pool_bytes_missed=" WC_RNG_STAT_FMT "\n"
#endif
#ifdef WC_RNG_HAVE_NEXT_SEED
                    "    nextseedsprimary_redeemed=" WC_RNG_STAT_FMT
                        " nextseedsRBGC_redeemed=" WC_RNG_STAT_FMT "\n"
                    "    nextseedsbanked=" WC_RNG_STAT_FMT
                        " nextstirs_banked=" WC_RNG_STAT_FMT
                        " nextstirs_redeemed=" WC_RNG_STAT_FMT "\n"
#endif
                    ,
                    ctx->n_rngs,
                    s._stats_total_bytes_requested,
                    s._stats_total_bytes_produced,
                    s._stats_total_requests,
                    s._stats_reseeds,
                    s._stats_stirs,
                    s._stats_seed_failures,
                    s._stats_locks_taken,
                    s._stats_locks_released,
                    s._stats_locks_refused
#ifdef WC_RNG_HAVE_RBGC
                    ,s._stats_RBGC_bytes_produced
                    ,s._stats_RBGC_reseeds
#endif
#ifdef WC_RNG_HAVE_POOL
                    ,s._stats_pool_bytes_produced
                    ,s._stats_pool_bytes_missed
#endif
#ifdef WC_RNG_HAVE_NEXT_SEED
                    ,s._stats_nextseedsprimary_redeemed
                    ,s._stats_nextseedsRBGC_redeemed
                    ,s._stats_nextseedsbanked
                    ,s._stats_nextstirs_banked
                    ,s._stats_nextstirs_redeemed
#endif
                );
    }
}
#endif /* WC_RNG_DEBUG_STATS */

#if defined(WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG) || defined(LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT)
static int wc_linuxkm_rng_bank_fini(struct wc_rng_bank *ctx) {
    int ret;

#ifndef WC_LINUXKM_NO_ENTROPY_DAEMON
    if (WOLFSSL_ATOMIC_LOAD(ctx->daemon_magic) == WC_LINUXKM_ENTROPY_DAEMON_MAGIC) {
        struct task_struct *t;
        ret = wc_rng_bank_daemon_unregister(
            ctx, (void **)&t, WC_LINUXKM_ENTROPY_DAEMON_MAGIC);
        if ((ret == 0) || (ret == WC_NO_ERR_TRACE(ALREADY_E))) {
            if (ret == 0)
                (void)kthread_stop(t);
            ret = wc_rng_bank_daemon_release(
                ctx, WC_LINUXKM_ENTROPY_DAEMON_MAGIC);
            if (ret != 0)
                pr_err("ERROR: wc_rng_bank_daemon_release() in "
                       "wc_linuxkm_rng_bank_fini() returned code %d\n", ret);
        }
        else
            pr_err("ERROR: wc_rng_bank_daemon_unregister() in "
                   "wc_linuxkm_rng_bank_fini() returned code %d\n", ret);
    }
#endif /* !WC_LINUXKM_NO_ENTROPY_DAEMON */

    if (ctx->flags & WC_RNG_BANK_FLAG_DEFAULT_BANK) {
        /* clear the _inited flag unconditionally -- if either
         * wc_rng_bank_default_clear() or wc_rng_bank_fini() fails, then the ctx
         * is in an indeterminate state and should not be accessed. */
        default_bank = NULL;

        ret = wc_rng_bank_default_clear(ctx);
        if (ret != 0)
            pr_err("ERROR: wc_rng_bank_default_clear() in "
                   "wc_linuxkm_rng_bank_fini() returned code %d\n", ret);

#ifdef WC_RNG_DEBUG_STATS
        wc_linuxkm_rng_dump_stats(ctx);
#endif
    }

    ret = wc_rng_bank_fini(ctx);

    if (ret != 0)
        pr_err("ERROR: wc_rng_bank_fini() in wc_linuxkm_rng_bank_fini() "
               "returned err %d\n", ret);

    return ret;
}
#endif /* WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG || LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT */

#ifdef WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG
static int wc_linuxkm_drbg_init_tfm(struct crypto_tfm *tfm)
{
    return wc_linuxkm_rng_bank_init((struct wc_rng_bank *)crypto_tfm_ctx(tfm));
}

static void wc_linuxkm_drbg_exit_tfm(struct crypto_tfm *tfm)
{
    struct wc_rng_bank *ctx = (struct wc_rng_bank *)crypto_tfm_ctx(tfm);

    (void)wc_linuxkm_rng_bank_fini(ctx);
}

static int wc_linuxkm_drbg_default_instance_registered = 0;
#endif /* WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG */

#if defined(WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG) || defined(LINUXKM_DRBG_GET_RANDOM_BYTES)
static struct wc_rng_bank_inst *linuxkm_get_drbg(struct wc_rng_bank *ctx) {
    int err;
    struct wc_rng_bank_inst *ret;
    int can_wait = wc_linuxkm_can_block();
    word32 flags =
        WC_RNG_BANK_FLAG_CAN_FAIL_OVER_INST |
        (can_wait ? WC_RNG_BANK_FLAG_CAN_WAIT : 0) |
        WC_RNG_BANK_FLAG_PREFER_AFFINITY_INST;

#ifdef WC_SVR_USE_NATIVE_REG_BUFS
    if (wc_linuxkm_svr_native_is_ready())
        flags |= WC_RNG_BANK_FLAG_AFFINITY_LOCK;
    else
#endif
    if (wc_linuxkm_can_block())
        flags |= WC_RNG_BANK_FLAG_AFFINITY_LOCK;
#if defined(HAVE_FIPS) && FIPS_VERSION3_LT(7,0,0)
    else
        flags |= WC_RNG_BANK_FLAG_NO_VECTOR_OPS;
#endif

    if (! wc_linuxkm_can_block()) {
        /* atomic-context callers can't wait out a quarantine: accept
         * admission to an invalidated instance and recover it inline
         * (below) with a synchronous credited primary reseed.  The
         * entropy gather rides wc_LockMutex()'s atomic-context arm. */
        flags |= WC_RNG_BANK_FLAG_MAYBE_FOR_RECOVERY;
    }

    err = wc_rng_bank_checkout(ctx, &ret, 0, WC_LINUXKM_INITRNG_TIMEOUT_SEC, flags);

    if ((err == WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) && (ret != NULL)) {
        /* leased-but-quarantined per WC_RNG_BANK_FLAG_MAYBE_FOR_RECOVERY:
         * we own the recovery obligation. */
        unsigned long uncredited_nonce = random_get_entropy();
        err = wc_RNG_DRBG_Reseed_Now(
            WC_RNG_BANK_INST_TO_RNG(ret),
            (byte *)&uncredited_nonce, (word32)sizeof uncredited_nonce);
        ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
        if (err == 0)
            return ret;
        pr_err_ratelimited("ERROR: inline recovery reseed in "
                           "linuxkm_get_drbg() returned err %d.\n", err);
        (void)wc_rng_bank_inst_checkin(&ret);
        return NULL;
    }

    if (err != 0) {
        pr_err("ERROR: wc_rng_bank_checkout() in linuxkm_get_drbg() returned "
               "err %d.\n", err);
        WC_DUMP_BACKTRACE_NONDEBUG;
        return NULL;
    }

    return ret;
}

static int linuxkm_put_drbg(struct wc_rng_bank_inst **drbg) {
    int ret = wc_rng_bank_inst_checkin(drbg);
    if (ret == WC_NO_ERR_TRACE(NEEDS_RECOVERY_E)) {
        /* informational: checked in successfully; the instance is
         * entropy-invalidated (e.g. a state-invalidation event landed
         * mid-lease) and recovers via the checkout admissions or the patrol.
         * The caller is notified to give it the option of regenerating the
         * random bytes generated under the previous lease. */
        return -EAGAIN;
    }
    else if (ret != 0) {
        pr_err("ERROR: wc_rng_bank_inst_checkin() in linuxkm_put_drbg() "
               "returned err %d.\n", ret);
        WC_DUMP_BACKTRACE_NONDEBUG;
        return -EFAULT;
    }
    else
        return 0;
}
#endif /* WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG || LINUXKM_DRBG_GET_RANDOM_BYTES */

#if defined(LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT) && defined(HAVE_HASHDRBG)

#ifdef WC_RNG_HAVE_RBGC

WC_MAYBE_UNUSED static int linuxkm_InitRng_DefaultRBGC(WC_RNG* rng) {
    unsigned long uncredited_nonce = random_get_entropy();
    int ret = wc_rng_bank_spawn(NULL /* bank */, rng, (byte *)&uncredited_nonce,
                                sizeof uncredited_nonce,
                                NULL, 0,
                                0 /* preferred_inst_offset */,
                                0 /* timeout_secs */,
                                WC_RNG_BANK_FLAG_CAN_FAIL_OVER_INST |
                                WC_RNG_BANK_FLAG_PREFER_AFFINITY_INST |
                                WC_RNG_BANK_FLAG_AUTO_UPGRADE_FROM_NEXT_SEED);
    ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
    if (ret != 0) {
        pr_warn_ratelimited("WARNING: linuxkm_InitRng_DefaultRBGC() failed "
                            "with code %d; falling through to wc_InitRng().\n",
                            ret);
        ret = wc_InitRng(rng);
    }
#ifdef WC_LINUXKM_HAVE_RNG_REGISTRY
    if (ret == 0) {
        /* Long-lived process-context leaves join the invalidation registry;
         * atomic-born leaves are excluded by rule (and are transient by
         * nature). */
        if (wc_linuxkm_can_block()) {
            ret = wc_linuxkm_rng_registry_add_rng(rng);
            if (ret != 0)
                (void)wc_FreeRng(rng);
        }
    }
#endif
    return ret;
}

#define LKCAPI_INITRNG(rng) linuxkm_InitRng_DefaultRBGC(rng)

#elif defined(WC_HAVE_RNG_BANKREF)

WC_MAYBE_UNUSED static int linuxkm_InitRng_DefaultRef(WC_RNG* rng) {
    struct wc_rng_bank *ctx;
    int ret = wc_rng_bank_default_checkout(&ctx);

    if (ret == 0) {
        ret = wc_InitRng_BankRef(ctx, rng);
        (void)wc_rng_bank_default_checkin(&ctx);
        return ret;
    }
    else {
        pr_warn_once("WARNING: linuxkm_InitRng_DefaultRef() called with null "
                     "default_wc_rng_bank; falling through to wc_InitRng().\n");
        return wc_InitRng(rng);
    }

    __builtin_unreachable();
}
#define LKCAPI_INITRNG(rng) linuxkm_InitRng_DefaultRef(rng)

#else /* !WC_RNG_HAVE_RBGC && !WC_HAVE_RNG_BANKREF */

    #error LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT requires WC_RNG_HAVE_RBGC or WC_HAVE_RNG_BANKREF.

#endif /* !WC_RNG_HAVE_RBGC && !WC_HAVE_RNG_BANKREF */

#endif /* LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT && HAVE_HASHDRBG */

#ifndef WC_LINUXKM_DRBG_SMALL_LIMIT
    #define WC_LINUXKM_DRBG_SMALL_LIMIT 8
#endif
#ifndef WC_LINUXKM_IN_TREE_RNG_POOL_BYTES
    /* "1.5x a ChaCha block" (drivers/char/random.c) */
    #define WC_LINUXKM_IN_TREE_RNG_POOL_BYTES 96
#endif

/* Reinstantiations attempted when a generate keeps failing.  Each one gathers
 * a fresh seed and health tests it, so this never re-judges rejected data. */
#ifndef WC_LINUXKM_DRBG_REINIT_TRIES
    #define WC_LINUXKM_DRBG_REINIT_TRIES 3
#endif
/* Zero would silently turn off recovery rather than bounding it. */
#if WC_LINUXKM_DRBG_REINIT_TRIES < 1
    #error WC_LINUXKM_DRBG_REINIT_TRIES must be at least 1
#endif

#ifdef WC_RNG_HAVE_POOL
wc_static_assert(WC_LINUXKM_DRBG_SMALL_LIMIT <= WC_LINUXKM_RNG_POOL_SIZE);
wc_static_assert(WC_LINUXKM_IN_TREE_RNG_POOL_BYTES <= WC_LINUXKM_RNG_POOL_SIZE);
#endif

#if defined(WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG) || defined(LINUXKM_DRBG_GET_RANDOM_BYTES)
static int wc_linuxkm_drbg_generate(struct wc_rng_bank *ctx,
                                    const u8 *src, unsigned int slen,
                                    u8 *dst, unsigned int dlen, int pr)
{
    int ret, retried = 0;
    /* can_block() is false whenever the affinity lock is held -- blockability
     * must be sampled before checkout. */
    int can_wait = wc_linuxkm_can_block();
    wc_drbg_reseed_ctr_t cur_counter = 0;
    struct wc_rng_bank_inst *drbg;

    if (pr && !can_wait) {
        /* -EBUSY is the module's meaning for "non-blockable context, service
         * requires waiting" (rng_invalidation_{pre,post}_check()), and
         * PR-from-atomic is exactly that -- prediction resistance mandates a
         * fresh gather, and the current procedure for PR gathering arranges for
         * preemptibility, which is incompatible with calls from atomic
         * context. Returning -EBUSY here keeps the kernel layer's error
         * language two-valued and clean: -EBUSY = your context can't be served,
         * -EAGAIN = regenerate protocol.
         */
        return -EBUSY;
    }

    drbg = linuxkm_get_drbg(ctx);

    if (! drbg) {
        pr_err_once("BUG: linuxkm_get_drbg() failed.\n");
        return -EFAULT;
    }

#ifdef WC_RNG_HAVE_POOL
    if ((! can_wait) &&
        (! pr) &&
        (slen == 0) &&
        ((dlen <= WC_LINUXKM_DRBG_SMALL_LIMIT) ||
         (dlen == WC_LINUXKM_IN_TREE_RNG_POOL_BYTES)))
    {
        for (retried = 0; retried < 2; ++retried) {
            word32 dlen_before_pool_extraction = dlen;
            if (wc_RNG_Pool_Extract(WC_RNG_BANK_INST_TO_RNG(drbg), dst, &dlen) == 0) {
                dst += dlen;
                dlen = dlen_before_pool_extraction - dlen;
                if (dlen == 0) {
                    ret = 0;
                    goto out;
                }
            }
            else {
                if (wc_RNG_Pool_Collect(WC_RNG_BANK_INST_TO_RNG(drbg),
                                        can_wait
                                        ? WC_LINUXKM_RNG_POOL_SIZE
                                        : WC_LINUXKM_IN_TREE_RNG_POOL_BYTES)
                    != 0)
                {
                    break;
                }
            }
        }
    }
    retried = 0;
#endif

    if (slen > 0) {
        /* The kernel crypto API's generate-op src is additional data (cf.
         * crypto/drbg.c, which passes it as SP 800-90A additional input).
         * Mix it in without entropy credit -- the reseed counter is
         * unmodified, so only the module's own seed source resets the
         * reseed schedule. */
        ret = wc_RNG_DRBG_Stir(WC_RNG_BANK_INST_TO_RNG(drbg),
                                            src, slen);
        if (ret != 0) {
            pr_warn_once("WARNING: wc_RNG_DRBG_Stir returned %d\n",ret);
            ret = -EINVAL;
            goto out;
        }
    }

    if (pr || (wc_RNG_DRBG_GetReseedCtr(
                   WC_RNG_BANK_INST_TO_RNG(drbg), &cur_counter) == 0))
    {
#ifdef WC_RNG_HAVE_NEXT_SEED
        WC_ATOMIC_INT_ARG NextSeedCurrent;
        ret = wc_RNG_DRBG_NextSeedCurrent(
            WC_RNG_BANK_INST_TO_RNG(drbg), &NextSeedCurrent);
        if ((! pr) &&
            (ret == 0) &&
            (NextSeedCurrent == WC_DRBG_NEXT_SEED_READY) &&
            ((cur_counter >= WC_LINUXKM_BONUS_RESEED_INTERVAL)
#ifdef WC_RNG_HAVE_RBGC
             ||
             ((wc_RNG_DRBG_GetRBGCStratum(WC_RNG_BANK_INST_TO_RNG(drbg)) > 0) &&
              (wc_RNG_DRBG_GetNextSeedRBGCStratum(WC_RNG_BANK_INST_TO_RNG(drbg)) == 0)))
#endif
           )
        {
            unsigned long uncredited_nonce = random_get_entropy();
            ret = wc_RNG_DRBG_NextSeedNow_AddIn(WC_RNG_BANK_INST_TO_RNG(drbg),
                                                (byte *)&uncredited_nonce,
                                                (word32)sizeof uncredited_nonce);
            ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
            if (ret == 0)
            {
                /* Consumed a daemon-banked seed: full reseed, counter reset, no
                 * entropy gathering, safe in any context -- nothing more to do.
                 * On any nonzero return (typically nothing banked), fall through
                 * to the direct-reseed leg below.
                 */
                cur_counter = 0;
            }
        }
#endif
        if (pr || (can_wait && (cur_counter > WC_RESEED_INTERVAL / 2))) {
#ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
            /* carefully restore preemptibility for the reseed operation. */

            #if defined(CONFIG_SMP) && (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0))
            migrate_disable();
            #endif

            /* wc_RNG_lock_read()/wc_RNG_lock_clear_extra() suffice here without
             * stronger synchronization: WC_RNG_LOCK_HELD is held invariantly
             * across the span, so this holder is the latch's sole writer -- the
             * exact owner-only contract those accessors encode. */

            /* both levels can be held (an affinity-locked check-out with
             * WC_RNG_BANK_FLAG_NO_VECTOR_OPS, whether from the caller's flags
             * or bank-wide bank->flags, also takes the vector-ops inhibit) --
             * release each held level separately, innermost first, mirroring
             * wc_rng_bank_inst_checkin(). */
            {
                WC_RNG_lock_arg_t lock_state = 0;
                (void)wc_rng_bank_inst_lock_read(drbg, &lock_state);
                if (lock_state & WC_RNG_BANK_INST_LOCK_VEC_OPS_INH)
                    REENABLE_VECTOR_REGISTERS();
                if (lock_state & WC_RNG_BANK_INST_LOCK_AFFINITY_LOCKED)
                    RESTORE_VECTOR_REGISTERS_MAYBE_INHIBITED();
            }
#endif

#ifndef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
            /* The non-vector checkout hold is migrate_disable() +
             * local_bh_disable().  Only BH-off blocks sleeping; drop it for
             * the blockable reseed and retake it after.  The checkout's
             * migrate_disable() legally persists across the sleep,
             * preserving the CPU pinning preemptibly -- the same property
             * the vector arm's migrate_disable() bracket provides. */
            local_bh_enable();
#endif

            /* Reseed synchronously.  wc_RNG_DRBG_Reseed_Now() resets the reseed
             * counter iff the reseed succeeds; on failure it leaves the counter
             * unmodified (the WC_RESEED_INTERVAL backstop still governs) and
             * marks the instance out of service, exactly as an interval-forced
             * reseed failure would. */
#if defined(HAVE_FIPS) && FIPS_VERSION3_LT(7,0,0)
            ret = wc_RNG_DRBG_Reseed_Now(WC_RNG_BANK_INST_TO_RNG(drbg), NULL, 0);
#else
            {
                unsigned long uncredited_nonce = random_get_entropy();
                ret = wc_RNG_DRBG_Reseed_Now(WC_RNG_BANK_INST_TO_RNG(drbg),
                                             (byte *)&uncredited_nonce,
                                             (word32)sizeof uncredited_nonce);

                ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);
            }
#endif
            if (ret != 0) {
                pr_warn_ratelimited("WARNING: wc_RNG_DRBG_Reseed_Now() failed "
                                    "for RNG #%d: %d\n",
                                    wc_rng_bank_get_inst_id(drbg), ret);
            }

#ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
            /* re-establish each level separately, in acquisition order (the
             * affinity save first, then the vector-ops inhibit), mirroring
             * wc_rng_bank_checkout(); a failed re-acquisition clears only its
             * own lock bit, so check-in unwinds exactly the levels actually
             * held. */
            {
                WC_RNG_lock_arg_t lock_state = 0;
                (void)wc_rng_bank_inst_lock_read(drbg, &lock_state);
                if (lock_state & WC_RNG_BANK_INST_LOCK_AFFINITY_LOCKED) {
                    int ret2 = SAVE_VECTOR_REGISTERS2();
                    if (ret2 != 0)
                        (void)wc_rng_bank_inst_lock_clear_extra(drbg,
                            WC_RNG_BANK_INST_LOCK_AFFINITY_LOCKED);
                }
                if (lock_state & WC_RNG_BANK_INST_LOCK_VEC_OPS_INH) {
                    int ret2 = DISABLE_VECTOR_REGISTERS();
                    if (ret2 != 0)
                        (void)wc_rng_bank_inst_lock_clear_extra(drbg,
                            WC_RNG_BANK_INST_LOCK_VEC_OPS_INH);
                }
            }

            #if defined(CONFIG_SMP) && (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0))
            migrate_enable();
            #endif
#else /* !WOLFSSL_USE_SAVE_VECTOR_REGISTERS */
            /* retake the checkout's BH-off hold. */
            local_bh_disable();
#endif
        }
    }

    for (;;) {
        #define RNG_MAX_BLOCK_LEN_ROUNDED (RNG_MAX_BLOCK_LEN & ~0xfU)
        if (dlen > RNG_MAX_BLOCK_LEN_ROUNDED) {
            ret = wc_RNG_GenerateBlock(
                WC_RNG_BANK_INST_TO_RNG(drbg), dst, RNG_MAX_BLOCK_LEN_ROUNDED);
            if (ret == 0) {
                dlen -= RNG_MAX_BLOCK_LEN_ROUNDED;
                dst += RNG_MAX_BLOCK_LEN_ROUNDED;
            }
        }
        #undef RNG_MAX_BLOCK_LEN_ROUNDED
        else {
            ret = wc_RNG_GenerateBlock(WC_RNG_BANK_INST_TO_RNG(drbg), dst, dlen);
            if (ret == 0)
                dlen = 0;
        }

        if (dlen == 0)
            break;

        if (ret == 0)
            continue;

        /* A seed health-test alarm now arrives as its own SP 800-90B code;
         * it is the same recoverable condition as RNG_FAILURE_E. */
        if (unlikely((ret == WC_NO_ERR_TRACE(RNG_FAILURE_E)) ||
                     (ret == WC_NO_ERR_TRACE(ENTROPY_RT_E)) ||
                     (ret == WC_NO_ERR_TRACE(ENTROPY_APT_E))))
        {
            /* The health codes also percolate from an instance left
             * healthy: the module's in-band entropy-hold recovery
             * returns the probe gather's own verdict while the
             * instance keeps its runway and its WC_DRBG_OK status.
             * Reinitializing such an instance would spend blocking
             * work on a good DRBG only to reseed it from the same
             * failing source; the episode's exoneration -- any
             * completed gather-and-test, the entropy daemon's
             * included -- is what releases it.  Reinit is for
             * condemned instances, so key on instance status, not
             * on the code. */
            if (wc_RNG_GetStatus(WC_RNG_BANK_INST_TO_RNG(drbg))
                == WC_DRBG_OK)
            {
                break;
            }

            if (slen > 0)
                break;

            if (retried >= WC_LINUXKM_DRBG_REINIT_TRIES)
                break;
            ++retried;

            if (! can_wait)
                break;

#ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
            /* carefully restore preemptibility for the reinit operation. */

            #if defined(CONFIG_SMP) && (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0))
            migrate_disable();
            #endif

            /* both levels can be held (an affinity-locked checkout with
             * WC_RNG_BANK_FLAG_NO_VECTOR_OPS, whether from the caller's flags
             * or bank-wide bank->flags, also takes the vector-ops inhibit) --
             * release each held level separately, innermost first, mirroring
             * wc_rng_bank_inst_checkin(). */
            {
                WC_RNG_lock_arg_t lock_state = 0;
                (void)wc_rng_bank_inst_lock_read(drbg, &lock_state);
                if (lock_state & WC_RNG_BANK_INST_LOCK_VEC_OPS_INH)
                    REENABLE_VECTOR_REGISTERS();
                if (lock_state & WC_RNG_BANK_INST_LOCK_AFFINITY_LOCKED)
                    RESTORE_VECTOR_REGISTERS_MAYBE_INHIBITED();
            }
#else /* !WOLFSSL_USE_SAVE_VECTOR_REGISTERS */
            /* The non-vector checkout hold is migrate_disable() +
             * local_bh_disable().  Only BH-off blocks sleeping; drop it for
             * the blockable reinit and retake it after (see the reseed leg
             * above). */
            local_bh_enable();
#endif

            /* can_wait is a given here (the !can_wait break above). */
            ret = wc_rng_bank_inst_reinit(NULL, drbg,
                                          WC_LINUXKM_INITRNG_TIMEOUT_SEC,
                                          WC_RNG_BANK_FLAG_CAN_WAIT);

#ifdef WOLFSSL_USE_SAVE_VECTOR_REGISTERS
            /* re-establish each level separately, in acquisition order (the
             * affinity save first, then the vector-ops inhibit), mirroring
             * wc_rng_bank_checkout(); a failed re-acquisition clears only its
             * own lock bit, so check-in unwinds exactly the levels actually
             * held. */
            {
                /* the latch (annotation bits included) is preserved
                 * across wc_rng_bank_inst_reinit()'s _InitRng() by the
                 * module, so this post-reinit read is authoritative. */
                WC_RNG_lock_arg_t lock_state = 0;
                (void)wc_rng_bank_inst_lock_read(drbg, &lock_state);
                if (lock_state & WC_RNG_BANK_INST_LOCK_AFFINITY_LOCKED) {
                    int ret2 = SAVE_VECTOR_REGISTERS2();
                    if (ret2 != 0)
                        (void)wc_rng_bank_inst_lock_clear_extra(drbg,
                            WC_RNG_BANK_INST_LOCK_AFFINITY_LOCKED);
                }
                if (lock_state & WC_RNG_BANK_INST_LOCK_VEC_OPS_INH) {
                    int ret2 = DISABLE_VECTOR_REGISTERS();
                    if (ret2 != 0)
                        (void)wc_rng_bank_inst_lock_clear_extra(drbg,
                            WC_RNG_BANK_INST_LOCK_VEC_OPS_INH);
                }
            }

            #if defined(CONFIG_SMP) && (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0))
            migrate_enable();
            #endif
#else /* !WOLFSSL_USE_SAVE_VECTOR_REGISTERS */
            /* retake the checkout's BH-off hold. */
            local_bh_disable();
#endif

            if (ret == 0) {
                pr_warn_ratelimited("WARNING: reinitialized DRBG #%d after "
                                    "a seed health or RNG failure from wc_RNG_GenerateBlock().\n",
                                    wc_rng_bank_get_inst_id(drbg));
                continue;
            }
            else {
                /* a transient code -- the instance-op gate held by the
                 * daemon's own recovery pass, or the chain root not serving
                 * this instant -- is the daemon's to finish; the caller
                 * gets the refusal below, not an ERROR line. */
                if (! WC_RNG_ERR_IS_TRANSIENT(ret)) {
                    pr_err_ratelimited("ERROR: reinitialization of DRBG #%d "
                                       "after a seed health or RNG failure "
                                       "failed with ret %d.\n",
                                       wc_rng_bank_get_inst_id(drbg), ret);
                }
                break;
            }
        }
        else
            break;
    }

    if (ret != 0) {
        WC_RNG_lock_arg_t lock_state = 0;
        (void)wc_rng_bank_inst_lock_read(drbg, &lock_state);
        /* Errors are always percolated, but only logged when anomalous, and
         * the kernel-facing language is two-valued: -EIO, a verdict -- on
         * the instance (a non-transient code) or on the entropy source
         * (ENTROPY_RT_E / ENTROPY_APT_E) -- else -EBUSY, your context can't
         * be served right now.  Every "not now" code
         * (WC_RNG_ERR_IS_TRANSIENT(), less the health verdicts) is -EBUSY:
         * BUSY_E, a contended source or a held lease; NOT_READY_E,
         * NEEDS_RECOVERY_E and RAN_BLOCK_E, which a caller sees whenever
         * its instance is due for a reseed that can't be performed this
         * instant -- routine inside the invalidation window in particular
         * (rng_invalidation_pre_check() turns most such callers away at
         * the door, but a latch set after the check, or an instance-level
         * reseed obligation, lands here).  The one transient that is
         * logged as an error: BUSY_E outside the invalidation window
         * with no entropy-source hold standing, which means every
         * instance was held at once -- an undersized bank, a sizing
         * verdict rather than a "not now".  (Under a standing hold,
         * BUSY_E is also the module's single-flight refusal
         * serializing the recovery probe at the gather leaf: routine,
         * not a sizing verdict.) */
        if (ret == WC_NO_ERR_TRACE(INTERRUPTED_E)) {
            ret = -EINTR;
        }
        else if (WC_LKM_RNG_ERR_IS_HEALTH(ret) || !WC_RNG_ERR_IS_TRANSIENT(ret))
        {
            pr_err_ratelimited("ERROR: wc_linuxkm_drbg_generate() failing on "
                               "wolfCrypt code %d.\n", ret);
            ret = -EIO;
        }
        else {
            if (! (lock_state & WC_RNG_LOCK_ENTROPY_INVALIDATED)) {
                if (ret == WC_NO_ERR_TRACE(BUSY_E)
#ifdef WC_FIPS_HAVE_RNG_ESCALATION
                    /* The boundary is consulted through its status
                     * service only (the hold cause is AS10.07
                     * status-visible, and under the allowlist it can
                     * only be one of the two 90B codes); glue never
                     * calls boundary internals. */
                    && (wolfCrypt_GetStatus_fips() !=
                        WC_NO_ERR_TRACE(ENTROPY_RT_E))
                    && (wolfCrypt_GetStatus_fips() !=
                        WC_NO_ERR_TRACE(ENTROPY_APT_E))
#endif
                    )
                {
                    pr_err_ratelimited("ERROR: wc_linuxkm_drbg_generate() "
                                       "failing on wolfCrypt code %d.\n", ret);
                }
#ifdef WOLFSSL_LINUXKM_VERBOSE_DEBUG
                else {
                    pr_info_ratelimited(
                        "libwolfssl: RNG call refused with wolfCrypt code %d "
                        "(instance due for a reseed it can't perform this "
                        "instant).\n", ret);
                }
#endif
            }
            ret = -EBUSY;
        }
    }

out:

    {
        int checkin_ret = linuxkm_put_drbg(&drbg);
        if (ret == 0)
            ret = checkin_ret;
    }

    return ret;
}
#endif /* WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG || LINUXKM_DRBG_GET_RANDOM_BYTES */

#ifdef WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG
static int wc_linuxkm_drbg_generate_tfm(struct crypto_rng *tfm,
                        const u8 *src, unsigned int slen,
                        u8 *dst, unsigned int dlen)
{
    int ret;

    if (tfm->base.__crt_alg->cra_init != wc_linuxkm_drbg_init_tfm)
    {
        pr_err_once("BUG: mismatched tfm.\n");
        return -EFAULT;
    }

    for (;;) {
        ret = wc_linuxkm_drbg_generate((struct wc_rng_bank *)crypto_rng_ctx(tfm),
                                           src, slen, dst, dlen, 0 /* pr */);
#if defined(WC_LINUXKM_HAVE_RNG_INVALIDATION) && defined(WC_RNG_BANK_HAVE_ROOT_RNG)
        ret = rng_invalidation_post_check(__func__, ret);
        if (ret != -WC_NO_ERR_TRACE(EAGAIN))
#endif
        {
            break;

        }
    }

    /* Failure may be due to an invalidation, which may be unique to this VM,
     * leaving these bytes live in another VM -- wipe them here. */
    if (ret != 0)
        ForceZero(dst, dlen);

    return ret;
}

/* Note, this call always fails in FIPS v7+ configurations, because the RNGs are
 * initialized with ESV provenance and will refuse subsequent demotion to
 * user-provenance strata. */
static int wc_linuxkm_drbg_seed(struct wc_rng_bank *ctx,
                        const u8 *seed, unsigned int slen)
{
    int ret;
    int can_wait = wc_linuxkm_can_block();

    if (slen == 0)
        return 0;

    /* The kernel crypto API's seed op carries caller-supplied material (cf.
     * crypto/drbg.c, which maps it to an SP 800-90A personalization string /
     * additional input, never crediting it as entropy).  Mix it into every
     * instance without credit; the reseed schedule stays governed solely by
     * the module's own seed source. */
    ret = wc_rng_bank_seed_range(ctx, 0,
                                 LINUXKM_RNG_BANK_LAST_SAFELY_CONTENDABLE,
                                 seed, slen, NULL, 0,
                                 WC_LINUXKM_INITRNG_TIMEOUT_SEC,
                                 (can_wait ? WC_RNG_BANK_FLAG_CAN_WAIT : 0) |
                                 WC_RNG_BANK_FLAG_STIR);
    if (ret != 0) {
        pr_err("wc_rng_bank_seed() in wc_linuxkm_drbg_seed() returned err %d.\n", ret);
        ret = -EINVAL;
    }

    return ret;
}

static int wc_linuxkm_drbg_seed_tfm(struct crypto_rng *tfm,
                                    const u8 *seed, unsigned int slen)
{
    if (tfm->base.__crt_alg->cra_init != wc_linuxkm_drbg_init_tfm)
    {
        pr_err_once("BUG: mismatched tfm.\n");
        return -EFAULT;
    }

    return wc_linuxkm_drbg_seed((struct wc_rng_bank *)crypto_rng_ctx(tfm),
                                seed, slen);
}

static struct rng_alg wc_linuxkm_drbg = {
    .generate = wc_linuxkm_drbg_generate_tfm,
    .seed =     wc_linuxkm_drbg_seed_tfm,
    .seedsize = 0,
    .base           =       {
        .cra_name        =      WOLFKM_STDRNG_NAME,
        .cra_driver_name =      WOLFKM_STDRNG_DRIVER,
        .cra_priority    =      WOLFSSL_LINUXKM_LKCAPI_PRIORITY,
        .cra_ctxsize     =      sizeof(struct wc_rng_bank),
        .cra_init        =      wc_linuxkm_drbg_init_tfm,
        .cra_exit        =      wc_linuxkm_drbg_exit_tfm,
        .cra_module      =      THIS_MODULE
    }
};
#endif /* WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG */

/* if WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG, wc_linuxkm_drbg_loaded follows the
 * results of crypto_register_rng(), otherwise it follows the results of
 * wc_linuxkm_rng_bank_init().
 */
static int wc_linuxkm_drbg_loaded = 0;

#ifdef LINUXKM_DRBG_GET_RANDOM_BYTES

#ifndef WOLFSSL_SMALL_STACK_CACHE
    /* WOLFSSL_SMALL_STACK_CACHE eliminates post-init heap allocations in SHA-2
     * and the Hash DRBG, fixing circular call dependencies between
     * get_random_u32() from kernel heap and wolfCrypt DRBG.
     */
    #error LINUXKM_DRBG_GET_RANDOM_BYTES requires WOLFSSL_SMALL_STACK_CACHE.
#endif

#if !(defined(HAVE_ENTROPY_MEMUSE) || defined(HAVE_INTEL_RDSEED) ||    \
      defined(HAVE_AMD_RDSEED) || defined(WC_LINUXKM_RDSEED_IN_GLUE_LAYER))
    #error LINUXKM_DRBG_GET_RANDOM_BYTES requires a native or intrinsic entropy source.
#endif

#if defined(WOLFSSL_LINUXKM_HAVE_GET_RANDOM_CALLBACKS) && defined(WOLFSSL_LINUXKM_USE_GET_RANDOM_KPROBES)
    #error Conflicting callback model for LINUXKM_DRBG_GET_RANDOM_BYTES.
#endif

#ifdef WOLFSSL_LINUXKM_HAVE_GET_RANDOM_CALLBACKS

/* Note that kernel native _get_random_bytes() is a void function, and must
 * succeed unconditionally.  This makes it inherently unsuitable for use as a
 * FIPS supported service interface.  We implement a callback here that replaces
 * it, but the contract we meet is best-effort, not unconditional-success: we
 * can, will, and indeed must refuse service when called from an atomic context
 * immediately after a global invalidation (resume from hibernation, VM fork
 * event, etc.).  In that event, the FIPS module is unable to provide any random
 * bytes until after primary reseed completes, which takes too long for an
 * atomic caller to wait.  The callback returns failure, and kernel
 * _get_random_bytes() falls through gracefully to the same native RNG it used
 * before the FIPS module was loaded.  As soon as the module is done with the
 * primary reseed, normal service resumes.
 */
static int wc__get_random_bytes(void *buf, size_t len)
{
    struct wc_rng_bank *current_default_wc_rng_bank;
    int ret;

    if (len > WC_MAX_UINT_OF(unsigned int))
        return -EINVAL;

    ret = wc_rng_bank_default_checkout(&current_default_wc_rng_bank);
    if (ret) {
        /* errors are only logged when anomalous -- BUSY_E from a non-blockable
         * caller is retryable contention -- the caller falls through gracefully
         * to the native DRBG. */
        if (((ret != WC_NO_ERR_TRACE(BUSY_E)) || wc_linuxkm_can_block()) &&
            (ret != WC_NO_ERR_TRACE(INTERRUPTED_E)))
        {
            pr_err_ratelimited("ERROR: FIPS RNG source failed in wc__get_random_bytes(): "
                               "wc_rng_bank_default_checkout() returned %d with "
                               "preempt_count 0x%x.\n", ret, preempt_count());
        }
        /* kernel must-succeed call used from hard IRQ contexts etc. -- the
         * callback dispatch point will always fall through to native DRBG. */
        return -ECANCELED;
    }
    else {

#if defined(WC_LINUXKM_HAVE_RNG_INVALIDATION) && defined(WC_RNG_BANK_HAVE_ROOT_RNG)
        /* if in a recovery window, defer the request until done, if possible. */

    try_again:

        ret = rng_invalidation_pre_check(&current_default_wc_rng_bank->root_rng, len);
        if (ret != 0) {
            (void)wc_rng_bank_default_checkin(&current_default_wc_rng_bank);
            return ret;
        }
#endif /* WC_LINUXKM_HAVE_RNG_INVALIDATION && WC_RNG_BANK_HAVE_ROOT_RNG */

        ret = wc_linuxkm_drbg_generate(current_default_wc_rng_bank,
                                       NULL, 0, buf, (unsigned int)len, 0 /* pr */);

#if defined(WC_LINUXKM_HAVE_RNG_INVALIDATION) && defined(WC_RNG_BANK_HAVE_ROOT_RNG)
        if (ret == -WC_NO_ERR_TRACE(EAGAIN)) {
            /* An invalidation may be unique to this VM, leaving these bytes
             * live in another VM -- wipe them here. */
            ForceZero(buf, (word32)len);
            ret = rng_invalidation_post_check(__func__, ret);
            if (ret == -WC_NO_ERR_TRACE(EAGAIN))
                goto try_again;
            /* else terminal: -ETIMEDOUT/-EBUSY/-EINTR from the post-check. */
        }
#endif /* WC_LINUXKM_HAVE_RNG_INVALIDATION && WC_RNG_BANK_HAVE_ROOT_RNG */

        (void)wc_rng_bank_default_checkin(&current_default_wc_rng_bank);
        if (ret != 0) {
            /* An invalidation may be unique to this VM, leaving these bytes
             * live in another VM -- wipe them here. */
            ForceZero(buf, (word32)len);
            if ((ret != -WC_NO_ERR_TRACE(EBUSY)) &&
                (ret != -WC_NO_ERR_TRACE(EINTR)))
            {
                pr_err_ratelimited("ERROR: FIPS RNG source failed in "
                                    "wc__get_random_bytes(): wc_linuxkm_drbg_generate() "
                                    "failed with code %d.\n", ret);
            }
        }
        return ret;
    }
    __builtin_unreachable();
}

/* used by kernel >=5.14.0 */
static ssize_t wc_get_random_bytes_user(struct iov_iter *iter) {
    struct wc_rng_bank *current_default_wc_rng_bank;
    ssize_t ret;

    if (unlikely(!iov_iter_count(iter)))
        return 0;

    ret = wc_rng_bank_default_checkout(&current_default_wc_rng_bank);
    if (ret) {
        pr_err_ratelimited("ERROR: wc_rng_bank_default_checkout() in "
                             "wc_get_random_bytes_user() returned %zd.\n", ret);
        return -EIO; /* no fallthrough to native randomness */
    }

#if defined(WC_LINUXKM_HAVE_RNG_INVALIDATION) && defined(WC_RNG_BANK_HAVE_ROOT_RNG)
    ret = rng_invalidation_pre_check(&current_default_wc_rng_bank->root_rng, iov_iter_count(iter));
    if (ret != 0) {
        (void)wc_rng_bank_default_checkin(&current_default_wc_rng_bank);
        if (ret == -WC_NO_ERR_TRACE(EINTR))
            return -ERESTARTSYS; /* as at the end with no output -- SA_RESTART contract */
        else
            return ret;
    }
#endif

    {
        size_t this_copied, total_copied = 0;
        byte *block;
        byte block_small[WC_SHA256_BLOCK_SIZE];
        size_t block_size;

        if (iov_iter_count(iter) <= sizeof block_small)
            block = NULL;
        else
            block = (byte *)malloc(PAGE_SIZE);
        if (block == NULL) {
            block = block_small;
            block_size = sizeof block_small;
        }
        else
            block_size = PAGE_SIZE;

        for (;;) {
            size_t n = min_t(size_t, iov_iter_count(iter), block_size);
            ret = wc_linuxkm_drbg_generate(current_default_wc_rng_bank,
                                           NULL, 0, block, (word32)n, 0 /* pr */);
#if defined(WC_LINUXKM_HAVE_RNG_INVALIDATION) && defined(WC_RNG_BANK_HAVE_ROOT_RNG)
            if (ret == -WC_NO_ERR_TRACE(EAGAIN))
                ForceZero(block, n);
            ret = rng_invalidation_post_check(__func__, (int)ret);
            if (ret == -WC_NO_ERR_TRACE(EAGAIN)) {
                continue;
            }
#endif
            if (unlikely(ret != 0)) {
                if (ret != -WC_NO_ERR_TRACE(EINTR)) {
                    pr_err_ratelimited(
                        "ERROR: %s: wc_linuxkm_drbg_generate() returned %zd.\n",
                        __func__, ret);
                }
                break;
            }

            /* note copy_to_iter() cannot be safely executed with
             * DISABLE_VECTOR_REGISTERS() or kprobes status, i.e.
             * irq_count() must be zero here.
             */
            this_copied = copy_to_iter(block, n, iter);
            total_copied += this_copied;
            if (!iov_iter_count(iter) || this_copied != n)
                break;

            if (signal_pending(current))
                break;
            cond_resched();
        }

        /* NEEDS_RECOVERY_E here is a duplicate of the epoch flag: daemon is
         * already woken, gates already armed, and this caller's only remaining
         * duty is honest accounting of total_copied. Next read parks at
         * pre_check. */
        (void)wc_rng_bank_default_checkin(&current_default_wc_rng_bank);

        ForceZero(block, block_size);

        if (block != block_small)
            free(block);

        if (total_copied == 0) {
            if (ret == 0)
                return -EFAULT;
            else if (ret == -WC_NO_ERR_TRACE(EINTR))
                return -ERESTARTSYS;
            else
                return ret;
        }

        return (ssize_t)total_copied;
    }
    __builtin_unreachable();
}

/* used by kernel 4.9.0-5.13.x */
static ssize_t wc_extract_crng_user(void __user *buf, size_t nbytes) {
    ssize_t ret;
    struct wc_rng_bank *current_default_wc_rng_bank;

    if (unlikely(!nbytes))
        return 0;

    ret = wc_rng_bank_default_checkout(&current_default_wc_rng_bank);
    if (ret) {
        pr_err_ratelimited("ERROR: wc_rng_bank_default_checkout() in "
                             "wc_extract_crng_user() returned %zd.\n", ret);
        return -EIO; /* no fallthrough to native randomness */
    }

#if defined(WC_LINUXKM_HAVE_RNG_INVALIDATION) && defined(WC_RNG_BANK_HAVE_ROOT_RNG)
    ret = rng_invalidation_pre_check(&current_default_wc_rng_bank->root_rng, nbytes);
    if (ret != 0) {
        (void)wc_rng_bank_default_checkin(&current_default_wc_rng_bank);
        if (ret == -WC_NO_ERR_TRACE(EINTR))
            return -ERESTARTSYS; /* as at the end with no output -- SA_RESTART contract */
        else
            return ret;
    }
#endif

    {
        size_t this_copied, total_copied = 0;
        byte *block;
        byte block_small[WC_SHA256_BLOCK_SIZE];
        size_t block_size;

        if (nbytes <= sizeof block_small)
            block = NULL;
        else
            block = (byte *)malloc(PAGE_SIZE);
        if (block == NULL) {
            block = block_small;
            block_size = sizeof block_small;
        }
        else
            block_size = PAGE_SIZE;

        for (;;) {
            size_t n = min_t(size_t, nbytes - total_copied, block_size);
            ret = wc_linuxkm_drbg_generate(current_default_wc_rng_bank,
                                           NULL, 0, block, (word32)n, 0 /* pr */);
#if defined(WC_LINUXKM_HAVE_RNG_INVALIDATION) && defined(WC_RNG_BANK_HAVE_ROOT_RNG)
            if (ret == -WC_NO_ERR_TRACE(EAGAIN))
                ForceZero(block, n);
            ret = rng_invalidation_post_check(__func__, (int)ret);
            if (ret == -WC_NO_ERR_TRACE(EAGAIN))
                continue;
#endif
            if (unlikely(ret != 0)) {
                if (ret != -WC_NO_ERR_TRACE(EINTR)) {
                    pr_err_ratelimited(
                        "ERROR: %s: wc_linuxkm_drbg_generate() returned %zd.\n",
                        __func__, ret);
                }
                break;
            }

            /* note copy_to_user() cannot be safely executed with
             * DISABLE_VECTOR_REGISTERS() or kprobes status, i.e.
             * irq_count() must be zero here.
             */
            this_copied = n - copy_to_user((byte *)buf + total_copied,
                                           block, n);
            total_copied += this_copied;
            if ((total_copied == nbytes) || (this_copied != n))
                break;

            if (signal_pending(current))
                break;
            cond_resched();
        }

        (void)wc_rng_bank_default_checkin(&current_default_wc_rng_bank);

        ForceZero(block, block_size);

        if (block != block_small)
            free(block);

        if (total_copied == 0) {
            if (ret == 0)
                return -EFAULT;
            else if (ret == -WC_NO_ERR_TRACE(EINTR))
                return -ERESTARTSYS;
            else
                return ret;
        }

        return (ssize_t)total_copied;
    }
    __builtin_unreachable();
}

/* Note, wc_mix_pool_bytes() only injects the supplied entropy into one RNG,
 * selection dependent on WC_RNG_HAVE_NEXT_SEED and the size of the input.  This
 * routine can be pegged by unprivileged users, so with large input, it tries to
 * keep its impact as CPU-local as possible. */
static int wc_mix_pool_bytes(const void *buf, size_t len) {
    int ret;
    struct wc_rng_bank *ctx = NULL;
    unsigned long uncredited_nonce;
    int can_sleep = wc_linuxkm_can_block();

    if (len > WC_MAX_UINT_OF(word32))
        return -EFBIG;

    if (len == 0) {
        uncredited_nonce = random_get_entropy();
        buf = &uncredited_nonce;
        len = sizeof uncredited_nonce;
    }

    if (! can_sleep) {
#ifdef WC_RNG_HAVE_NEXT_SEED
        if (len > WC_RNG_NEXT_STIR_LEN)
            len = WC_RNG_NEXT_STIR_LEN;
#else
        if (len > 64)
            len = 64;
#endif
    }

    ret = wc_rng_bank_default_checkout(&ctx);
    if (ret) {
#if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
        pr_err_ratelimited("ERROR: wc_rng_bank_default_checkout() in "
                           "wc_mix_pool_bytes() returned %d.\n", ret);
#endif
        return -EFAULT;
    }

#ifdef WC_RNG_HAVE_NEXT_SEED
    {
        WC_RNG *stir_root = wc_rng_bank_root_rng_get(ctx);

        /* Small input, fast path: lock-free XMEMCPY/xorbuf. */
        if (len <= WC_RNG_NEXT_STIR_LEN) {
            static DEFINE_PER_CPU(int, stir_index) = -2;
            int this_index = this_cpu_inc_return(stir_index);
            /* at startup, stagger them across the bank, to get wider spread and
             * less contentious coverage. */
            if (this_index < 0) {
                int stride = ctx->n_rngs / nr_cpu_ids;
                if (stride < 1)
                    stride = 1;
                this_index = raw_smp_processor_id() * stride;
                this_cpu_write(stir_index, this_index);
            }
            /* Note, this_index can be >= ctx->n_rngs here even if this_index
             * was < 0 on entry. */
            if (this_index >= ctx->n_rngs) {
                this_index %= ctx->n_rngs;
                /* we may have been migrated since this_cpu_inc_return() --
                 * tolerate the harmless reset of a different counter. */
                this_cpu_write(stir_index, this_index);
            }
            (void)wc_RNG_DRBG_NextStirStore(
                WC_RNG_BANK_OFFSET_TO_RNG(ctx, this_index), (const byte *)buf,
                (word32)len);
        }

        if (stir_root != NULL) {
            /* note that input beyond WC_RNG_NEXT_STIR_LEN is discarded. */
            (void)wc_RNG_DRBG_NextStirStore(stir_root, (const byte *)buf,
                                            (word32)len);
        }
    }

    if (len > WC_RNG_NEXT_STIR_LEN)
#endif /* WC_RNG_HAVE_NEXT_SEED */
    {
        word32 flags =
            WC_RNG_BANK_FLAG_CAN_FAIL_OVER_INST |
            WC_RNG_BANK_FLAG_PREFER_AFFINITY_INST;
        struct wc_rng_bank_inst *drbg = NULL;

#ifdef WC_SVR_USE_NATIVE_REG_BUFS
        if (wc_linuxkm_svr_native_is_ready())
            flags |= WC_RNG_BANK_FLAG_AFFINITY_LOCK;
        else
#endif
        if (can_sleep)
            flags |= WC_RNG_BANK_FLAG_AFFINITY_LOCK;
#if defined(HAVE_FIPS) && FIPS_VERSION3_LT(7,0,0)
        else
            flags |= WC_RNG_BANK_FLAG_NO_VECTOR_OPS;
#endif

        ret = wc_rng_bank_checkout(ctx, &drbg, 0, 0, flags);
        if (ret != 0) {
            ret = -EINVAL;
            goto out;
        }

        if (! wc_RNG_DRBG_Present(WC_RNG_BANK_INST_TO_RNG(drbg))) {
            ret = 0; /* consistent with wc_RNG_DRBG_Reseed() behavior in RDRAND configs. */
            goto out;
        }

        /* Mix without crediting the contributed entropy --
         * wc_RNG_DRBG_Stir() leaves the reseed counter unmodified,
         * so only the module's own seed source resets the reseed schedule. */
        ret = wc_RNG_DRBG_Stir(WC_RNG_BANK_INST_TO_RNG(drbg), buf,
                               (word32)len);

    out:

        if (drbg)
            (void)wc_rng_bank_inst_checkin(&drbg);
    }

    if (buf == &uncredited_nonce)
        ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);

    if (ret != 0)
        ret = -EINVAL;

    if (ctx)
        (void)wc_rng_bank_default_checkin(&ctx);

    return ret;
}

static int wc_crng_reseed(void) {
    struct wc_rng_bank *ctx;
    int can_sleep = wc_linuxkm_can_block();
    int ret = wc_rng_bank_default_checkout(&ctx);
    unsigned long uncredited_nonce;

    if (ret) {
#if defined(WC_VERBOSE_RNG) || defined(WC_VERBOSE_RNG_BANK)
        pr_err_ratelimited("ERROR: wc_rng_bank_default_checkout() in "
                           "wc_crng_reseed() returned %d.\n", ret);
#endif
        return -EFAULT;
    }

    uncredited_nonce = random_get_entropy();
    ret = wc_rng_bank_reseed_range(ctx, 0,
                                   LINUXKM_RNG_BANK_LAST_SAFELY_CONTENDABLE,
                                   (byte *)&uncredited_nonce,
                                   (word32)sizeof uncredited_nonce,
                                   WC_LINUXKM_INITRNG_TIMEOUT_SEC,
                                   can_sleep
                                   ?
                                   WC_RNG_BANK_FLAG_CAN_WAIT
                                   :
                                   WC_RNG_BANK_FLAG_NONE);
    ForceZero(&uncredited_nonce, (word32)sizeof uncredited_nonce);

    (void)wc_rng_bank_default_checkin(&ctx);

    if (ret != 0) {
        pr_err("ERROR: wc_rng_bank_reseed_range() returned err %d.\n", ret);
        return -EINVAL;
    }
    else {
        return 0;
    }
}

struct wolfssl_linuxkm_random_bytes_handlers random_bytes_handlers = {
    ._get_random_bytes = wc__get_random_bytes,

    /* pass handlers for both old and new user-mode rng, and let the kernel
     * patch decide which one to use.
     */
    .get_random_bytes_user = wc_get_random_bytes_user,
    .extract_crng_user = wc_extract_crng_user,

    .mix_pool_bytes = wc_mix_pool_bytes,
    /* .credit_init_bits not implemented */
    .crng_reseed = wc_crng_reseed,
};

static int wc_get_random_bytes_callbacks_installed = 0;

#elif defined(WOLFSSL_LINUXKM_USE_GET_RANDOM_KPROBES)

#ifndef WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG
    #error WOLFSSL_LINUXKM_USE_GET_RANDOM_KPROBES requires WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG.
#endif

#ifndef WOLFSSL_EXPERIMENTAL_SETTINGS
    #error WOLFSSL_LINUXKM_USE_GET_RANDOM_KPROBES requires WOLFSSL_EXPERIMENTAL_SETTINGS.
#endif

#ifndef CONFIG_KPROBES
    #error WOLFSSL_LINUXKM_USE_GET_RANDOM_KPROBES without CONFIG_KPROBES.
#endif

#ifndef CONFIG_X86
    #error WOLFSSL_LINUXKM_USE_GET_RANDOM_KPROBES requires CONFIG_X86.
#endif

static int wc_get_random_bytes_by_kprobe(struct kprobe *p, struct pt_regs *regs)
{
    void *buf = (void *)regs->di;
    size_t len = (size_t)regs->si;

    if (wc_linuxkm_drbg_default_instance_registered) {
        int ret = crypto_rng_get_bytes(crypto_default_rng, buf, len);
        if (ret == 0) {
            regs->ip = (unsigned long)p->addr + p->ainsn.size;
            return 1; /* Handled. */
        }
        pr_err_ratelimited("ERROR: wc_get_random_bytes_by_kprobe falling "
                            "through to native get_random_bytes with "
                            "wc_linuxkm_drbg_default_instance_registered, ret=%d.\n", ret);
    }
    else {
        pr_warn("BUG: wc_get_random_bytes_by_kprobe called without "
                "wc_linuxkm_drbg_default_instance_registered.\n");
    }

    /* Not handled.  Fall through to native implementation, given
     * that the alternative is an immediate kernel panic.
     *
     * Because we're jumping straight to the native implementation, we need to
     * restore the argument registers first.
     */

    asm volatile (
        "movq %0, %%rsi\n\t"
        "movq %1, %%rdi\n\t"
        "pushq %2\n\t"       /* Push original flags */
        "popfq\n\t"          /* Restore flags */
        :
        : "r" (regs->si),
          "r" (regs->di),
          "r" (regs->flags)
        : "memory"
    );

    return 0;
}

static struct kprobe wc_get_random_bytes_kprobe = {
    .symbol_name = "get_random_bytes",
    .pre_handler = wc_get_random_bytes_by_kprobe,
};
static int wc_get_random_bytes_kprobe_installed = 0;

/* note, we can't kprobe _get_random_bytes() because it's inlined. */

#ifdef WOLFSSL_LINUXKM_USE_GET_RANDOM_USER_KRETPROBE

#warning Interception of /dev/random, /dev/urandom, and getrandom() using \
    wc_get_random_bytes_user_kretprobe_enter() is known to destabilize large \
    one-shot reads of randomness, due to conflicts with the kretprobe run \
    context (uninterruptible).  In particular, cryptsetup will fail on \
    /dev/urandom reads.  When in doubt, patch your kernel, activating \
    WOLFSSL_LINUXKM_HAVE_GET_RANDOM_CALLBACKS.

struct wc_get_random_bytes_user_kretprobe_ctx {
    unsigned long retval;
};

static int wc_get_random_bytes_user_kretprobe_enter(struct kretprobe_instance *p, struct pt_regs *regs)
{
    struct iov_iter *iter = (struct iov_iter *)regs->di;
    struct wc_get_random_bytes_user_kretprobe_ctx *ctx = (struct wc_get_random_bytes_user_kretprobe_ctx *)p->data;

    int ret;
    size_t this_copied = (size_t)(-1L), total_copied = 0;
    byte block[WC_SHA256_BLOCK_SIZE];

    if (unlikely(!wc_linuxkm_drbg_default_instance_registered)) {
        pr_warn("BUG: wc_get_random_bytes_user_kretprobe_enter() without wc_linuxkm_drbg_default_instance_registered.\n");
        ret = -ENOENT;
        goto out;
    }

    if (unlikely(!iov_iter_count(iter))) {
        ret = 0;
        goto out;
    }

    for (;;) {
        ret = crypto_rng_get_bytes(crypto_default_rng, block, sizeof block);
        if (ret != 0) {
            pr_err("ERROR: wc_get_random_bytes_user_kretprobe_enter() crypto_rng_get_bytes() returned %d.\n", ret);
            break;
        }

        /* note, in a kprobe/kretprobe, this can persistently return 0 (no
         * progress) with nonzero iov_iter_count(iter).
         */
        this_copied = copy_to_iter(block, sizeof(block), iter);

        total_copied += this_copied;
        if ((!iov_iter_count(iter)) || (this_copied != sizeof block))
            break;

        wc_static_assert(PAGE_SIZE % sizeof(block) == 0);
        /* we are in a kprobe context here, so we can't do any scheduler ops. */
        #if 0
        if (total_copied % PAGE_SIZE == 0) {
            if (signal_pending(current))
                break;
            cond_resched();
        }
        #endif
    }

    ForceZero(block, sizeof(block));

    if ((total_copied == 0) && (ret == 0))
        total_copied = (size_t)(-EFAULT);

out:

    if ((ret != 0) && (this_copied == (size_t)(-1L))) {
        /* crypto_rng_get_bytes() failed on the first call, before any update to the iov_iter. */
        pr_warn("WARNING: wc_get_random_bytes_user_kretprobe_enter() falling through to native get_random_bytes_user().\n");
        return -EFAULT;
    }

    /* if any progress was made, report that progress.  crypto_rng_get_bytes()
     * failing after some progress is benign.
     */

    regs->ax = ctx->retval = total_copied;

    /* skip the native get_random_bytes_user() by telling kprobes to jump
     * straight to the return address.
     */
    regs->ip = (unsigned long)get_kretprobe_retaddr(p);

    /* return 0 to tell kprobes that the handler succeeded, so that
     * wc_get_random_bytes_user_kretprobe_exit() will be called -- fixing up the
     * return value (regs->ax) is necessary.
     */
    return 0;
}

static int wc_get_random_bytes_user_kretprobe_exit(struct kretprobe_instance *p, struct pt_regs *regs)
{
    struct wc_get_random_bytes_user_kretprobe_ctx *ctx = (struct wc_get_random_bytes_user_kretprobe_ctx *)p->data;

    if (unlikely(!wc_linuxkm_drbg_default_instance_registered)) {
        pr_warn("BUG: wc_get_random_bytes_user_kretprobe_exit without wc_linuxkm_drbg_default_instance_registered.\n");
        return -EFAULT;
    }

    regs->ax = ctx->retval;

    return 0;
}

static struct kretprobe wc_get_random_bytes_user_kretprobe = {
    .kp.symbol_name = "get_random_bytes_user",
    .entry_handler  = wc_get_random_bytes_user_kretprobe_enter,
    .handler        = wc_get_random_bytes_user_kretprobe_exit,
    .data_size      = sizeof(struct wc_get_random_bytes_user_kretprobe_ctx)
};
static int wc_get_random_bytes_user_kretprobe_installed = 0;

#endif /* WOLFSSL_LINUXKM_USE_GET_RANDOM_USER_KRETPROBE */

#else /* !WOLFSSL_LINUXKM_HAVE_GET_RANDOM_CALLBACKS && !(CONFIG_KPROBES && CONFIG_X86) */
    #error LINUXKM_DRBG_GET_RANDOM_BYTES implementation missing for target architecture/configuration.
#endif

#endif /* LINUXKM_DRBG_GET_RANDOM_BYTES */

#ifdef WC_RNG_DEBUG_STATS
/* control channel at /sys/module/libwolfssl/rng_stats: echo 1 to dump the
 * current RNG stats to the kernel log on demand (they otherwise appear
 * only at teardown). */
static ssize_t wc_linuxkm_rng_stats_handler(WC_MODULE_ATTR_CONST struct module_attribute *mattr,
                                            struct module_kobject *mk,
                                            const char *buf, size_t count)
{
    int arg;

    (void)mattr;
    (void)mk;

    if (kstrtoint(buf, 10, &arg) || (arg != 1))
        return -EINVAL;
    if (! default_bank)
        return -ENODEV;
    wc_linuxkm_rng_dump_stats(default_bank);
    return (ssize_t)count;
}
static struct module_attribute wc_linuxkm_rng_stats_attr =
    __ATTR(rng_stats, 0220, NULL, wc_linuxkm_rng_stats_handler);
#endif /* WC_RNG_DEBUG_STATS */

static int wc_linuxkm_drbg_startup(void)
{
    int ret;
#ifdef LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT
    int local_default_bank_inited = 0;
#endif

    if (wc_linuxkm_drbg_loaded) {
        pr_err("ERROR: wc_linuxkm_drbg_set_default called with wc_linuxkm_drbg_loaded.\n");
        return -EBUSY;
    }

    ret = random_test();
    if (ret) {
        pr_err("ERROR: self-test for RNG failed "
                           "with return code %d.\n", ret);
        return -EINVAL;
    }

/* return early if configuration has no persistent or registered RNG. */
#if !defined(LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT) && !defined(WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG)
    wc_linuxkm_drbg_loaded = 1;
    return 0;
#endif

#ifdef WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG
    ret = crypto_register_rng(&wc_linuxkm_drbg);
    if (ret != 0) {
        pr_err("ERROR: crypto_register_rng: %d\n", ret);
        return ret;
    }

    {
        struct crypto_rng *tfm = crypto_alloc_rng(wc_linuxkm_drbg.base.cra_name, 0, 0);
        if (IS_ERR(tfm)) {
            pr_err("ERROR: allocating rng algorithm %s failed: %d\n",
                   wc_linuxkm_drbg.base.cra_name, (int)PTR_ERR(tfm));
            ret = PTR_ERR(tfm);
            tfm = NULL;
        }
        else
            ret = 0;
#ifndef LINUXKM_LKCAPI_PRIORITY_ALLOW_MASKING
        if (! ret) {
            const char *actual_driver_name = crypto_tfm_alg_driver_name(crypto_rng_tfm(tfm));
            if (strcmp(actual_driver_name, wc_linuxkm_drbg.base.cra_driver_name)) {
                pr_err("ERROR: unexpected implementation for %s: %s (expected %s)\n",
                       wc_linuxkm_drbg.base.cra_name,
                       actual_driver_name,
                       wc_linuxkm_drbg.base.cra_driver_name);
                ret = -ENOENT;
            }
        }
#endif

        if (! ret) {
            u8 buf1[16], buf2[17];
            int i, j;

            XMEMSET(buf1, 0, sizeof buf1);
            XMEMSET(buf2, 0, sizeof buf2);

            ret = crypto_rng_generate(tfm, NULL, 0, buf1, (unsigned int)sizeof buf1);
            if (! ret)
                ret = crypto_rng_generate(tfm, buf1, (unsigned int)sizeof buf1, buf2, (unsigned int)sizeof buf2);
            if (! ret) {
                if (memcmp(buf1, buf2, sizeof buf1) == 0)
                    ret = -EBADMSG;
            }

            if (! ret) {
                /*
                 * Given a correctly functioning PRNG (perfectly rectangular
                 * PDF), There's a 94% chance that 17 random bytes will all be
                 * nonzero, or a 6% chance that at least one of them will be
                 * zero.  Iterate up to 20 times to push that 6% chance to 1.5
                 * E-24, an effective certainty on a functioning PRNG.  With the
                 * contributions from iterations on shorter blocks, the overall
                 * expectation of failure is 2.13 E-24.
                 */
                for (i = 1; i <= (int)sizeof buf2; ++i) {
                    for (j = 0; j < 20; ++j) {
                        XMEMSET(buf2, 0, (size_t)i);
                        ret = crypto_rng_generate(tfm, NULL, 0, buf2, (unsigned int)i);
                        if (ret)
                            break;
                        ret = -EBADMSG;
                        if (! memchr(buf2, 0, (size_t)i)) {
                            ret = 0;
                            break;
                        }
                    }
                    if (ret)
                        break;
                }

                if (ret)
                    pr_err("ERROR: wc_linuxkm_drbg_startup: PRNG quality test failed, block length %d, iters %d, ret %d\n",
                           i, j, ret);
            }
        }

        if (tfm)
            crypto_free_rng(tfm);

        if (ret) {
            crypto_unregister_rng(&wc_linuxkm_drbg);
            return ret;
        }

    }

    wc_linuxkm_drbg_loaded = 1;

    WOLFKM_INSTALL_NOTICE(wc_linuxkm_drbg);
#endif /* WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG */

#ifdef LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT
    /* for the default RNG, make sure we don't cache an underlying SHA256
     * method that uses vector insns (forbidden from irq handlers).
     */
    wc_linuxkm_rng_initing_default_bank_flag = 1;

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 1, 0) && defined(WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG)

    ret = crypto_del_default_rng();
    if (ret) {
        wc_linuxkm_rng_initing_default_bank_flag = 0;
        pr_err("ERROR: crypto_del_default_rng returned %d\n", ret);
        return ret;
    }

    ret = crypto_get_default_rng();

    wc_linuxkm_rng_initing_default_bank_flag = 0;

    if (ret) {
        pr_err("ERROR: crypto_get_default_rng returned %d\n", ret);
        return ret;
    }

    {
        int cur_refcnt = WC_LKM_REFCOUNT_TO_INT(wc_linuxkm_drbg.base.cra_refcnt);
        if (cur_refcnt < 2) {
            pr_err("ERROR: wc_linuxkm_drbg refcnt = %d after crypto_get_default_rng()\n", cur_refcnt);
            crypto_put_default_rng();
            return -EINVAL;
        }
    }

    if (! crypto_default_rng) {
        pr_err("ERROR: crypto_default_rng is null\n");
        crypto_put_default_rng();
        return -EINVAL;
    }

    if (crypto_default_rng->base.__crt_alg->cra_init != wc_linuxkm_drbg_init_tfm) {
        pr_err("ERROR: %s NOT registered as systemwide default stdrng -- found \"%s\".\n",
               wc_linuxkm_drbg.base.cra_driver_name, crypto_tfm_alg_driver_name(&crypto_default_rng->base));
        crypto_put_default_rng();
        return -EINVAL;
    }

    crypto_put_default_rng();

#else /* >= 7.1.0 || !WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG */

#if defined(CONFIG_CRYPTO_FIPS) && defined(WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG)
    /* On >=7.1 <7.5, iff fips_enabled, crypto_stdrng_get_bytes() still uses the
     * top-priority stdrng. */
    if (fips_enabled) {
        char buf[16];

        ret = crypto_del_default_rng();
        if (ret) {
            wc_linuxkm_rng_initing_default_bank_flag = 0;
            pr_err("ERROR: crypto_del_default_rng returned %d\n", ret);
            return ret;
        }

        ret = __crypto_stdrng_get_bytes(buf, (unsigned int)sizeof buf);

        wc_linuxkm_rng_initing_default_bank_flag = 0;

        if (ret) {
            pr_err("ERROR: __crypto_stdrng_get_bytes returned %d\n", ret);
            return ret;
        }
    }
    else
#endif /* CONFIG_CRYPTO_FIPS && WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG */
    {
        static struct wc_rng_bank local_default_bank;
        ret = wc_linuxkm_rng_bank_init(&local_default_bank);
        wc_linuxkm_rng_initing_default_bank_flag = 0;
        if (ret) {
            pr_err("ERROR: wc_linuxkm_rng_bank_init returned %d\n", ret);
            return ret;
        }
        local_default_bank_inited = 1;
#ifndef WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG
        wc_linuxkm_drbg_loaded = 1;
#endif
    }

#endif /* >= 7.1.0 */

    {
        struct wc_rng_bank *current_default_wc_rng_bank;
        ret = wc_rng_bank_default_checkout(&current_default_wc_rng_bank);
        if (ret)
            pr_err("ERROR: wc_rng_bank_default_checkout() after default stdrng registration returned %d\n", ret);
        else {
            ret = wc_rng_bank_default_checkin(&current_default_wc_rng_bank);
            if (ret)
                pr_err("ERROR: wc_rng_bank_default_checkin() after wc_rng_bank_default_checkout() returned %d\n", ret);
        }
        if (ret != 0) {
            if (local_default_bank_inited) {
                ret = wc_linuxkm_rng_bank_fini(default_bank);
                if (ret != 0)
                    pr_err("ERROR: wc_linuxkm_rng_bank_fini() for error path cleanup returned %d\n", ret);
                default_bank = NULL;
#ifndef WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG
                wc_linuxkm_drbg_loaded = 0;
#endif
            }
            return -ECANCELED;
        }
    }

#ifdef WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG
    wc_linuxkm_drbg_default_instance_registered = 1;
    pr_info("%s registered as systemwide default stdrng.\n", wc_linuxkm_drbg.base.cra_driver_name);
    pr_info("libwolfssl: to unload module, first echo 1 > /sys/module/libwolfssl/deinstall_algs\n");
#endif

#ifdef WC_LINUXKM_HAVE_RNG_REGISTRY
    /* stock-notifier invalidation coverage rides with the registered
     * DRBGs, patched and unpatched kernels alike. */
    wc_linuxkm_rng_notifiers_install();
#endif

#ifdef LINUXKM_DRBG_GET_RANDOM_BYTES

    #ifdef WOLFSSL_LINUXKM_HAVE_GET_RANDOM_CALLBACKS

    ret = wolfssl_linuxkm_register_random_bytes_handlers(
        THIS_MODULE,
        &random_bytes_handlers);

    if (ret == 0) {
        wc_get_random_bytes_callbacks_installed = 1;
        pr_info("libwolfssl: kernel global random_bytes handlers installed.\n");
    }
    else {
        pr_err("ERROR: wolfssl_linuxkm_register_random_bytes_handlers() failed: %d\n", ret);
        return ret;
    }

    #elif defined(WOLFSSL_LINUXKM_USE_GET_RANDOM_KPROBES)

    ret = register_kprobe(&wc_get_random_bytes_kprobe);
    if (ret == 0) {
        wc_get_random_bytes_kprobe_installed = 1;
        pr_info("libwolfssl: wc_get_random_bytes_kprobe installed\n");
    }
    else {
        pr_err("ERROR: wc_get_random_bytes_kprobe installation failed: %d\n", ret);
        return ret;
    }

    #ifdef WOLFSSL_LINUXKM_USE_GET_RANDOM_USER_KRETPROBE
    ret = register_kretprobe(&wc_get_random_bytes_user_kretprobe);
    if (ret == 0) {
        wc_get_random_bytes_user_kretprobe_installed = 1;
        pr_info("libwolfssl: wc_get_random_bytes_user_kretprobe installed\n");
    }
    else {
        pr_err("ERROR: wc_get_random_bytes_user_kprobe installation failed: %d\n", ret);
        return ret;
    }
    #endif /* WOLFSSL_LINUXKM_USE_GET_RANDOM_USER_KRETPROBE */

    #else
        #error LINUXKM_DRBG_GET_RANDOM_BYTES missing installation calls.
    #endif

    #ifdef DEBUG_DRBG_RESEEDS
    {
        byte scratch[4];
        ret = wc__get_random_bytes(scratch, sizeof(scratch));
        if (ret != 0) {
            pr_err("ERROR: wc__get_random_bytes() returned %d\n", ret);
            return -EINVAL;
        }
        ret = wc_mix_pool_bytes(scratch, sizeof(scratch));
        if (ret != 0) {
            pr_err("ERROR: wc_mix_pool_bytes() returned %d\n", ret);
            return -EINVAL;
        }
        ret = wc_crng_reseed();
        if (ret != 0) {
            pr_err("ERROR: wc_crng_reseed() returned %d\n", ret);
            return -EINVAL;
        }
        ret = wc__get_random_bytes(scratch, sizeof(scratch));
        if (ret != 0) {
            pr_err("ERROR: wc__get_random_bytes() returned %d\n", ret);
            return -EINVAL;
        }
    }
    #endif

#endif /* LINUXKM_DRBG_GET_RANDOM_BYTES */

#endif /* LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT */

#if defined(LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT) || defined(WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG)
    return 0;
#else
    /* not reachable */
#endif
}

static int wc_linuxkm_drbg_cleanup(void) {
    if (! wc_linuxkm_drbg_loaded) {
        pr_err("ERROR: wc_linuxkm_drbg_cleanup called with ! wc_linuxkm_drbg_loaded\n");
        return -EINVAL;
    }

#ifdef LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT
  #ifdef WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG
    if (wc_linuxkm_drbg_default_instance_registered)
  #endif
    {
        /* These deinstallations are racey, but the kernel doesn't provide any other
         * way.  It's written to be retryable.
         */
        int ret;

#ifdef WC_LINUXKM_HAVE_RNG_REGISTRY
        /* the notifier callbacks walk the RNG registry: uninstall them
         * before any of what they reference is dismantled.  unregister
         * returns only after in-flight callbacks complete. */
        wc_linuxkm_rng_notifiers_uninstall();
#endif

    #ifdef LINUXKM_DRBG_GET_RANDOM_BYTES

        /* we need to unregister the get_random_bytes handlers first to remove
         * the chance that a caller will race with the crypto_unregister_rng()
         * below.
         */

        #ifdef WOLFSSL_LINUXKM_HAVE_GET_RANDOM_CALLBACKS

        if (wc_get_random_bytes_callbacks_installed) {
            ret = wolfssl_linuxkm_unregister_random_bytes_handlers();
            if (ret != 0) {
                pr_err("ERROR: wolfssl_linuxkm_unregister_random_bytes_handlers returned %d\n", ret);
                return ret;
            }
            pr_info("libwolfssl: kernel global random_bytes handlers uninstalled\n");
            wc_get_random_bytes_callbacks_installed = 0;
        }

        #elif defined(WOLFSSL_LINUXKM_USE_GET_RANDOM_KPROBES)

        if (wc_get_random_bytes_kprobe_installed) {
            unregister_kprobe(&wc_get_random_bytes_kprobe);
            barrier();
            wc_get_random_bytes_kprobe_installed = 0;
            pr_info("libwolfssl: wc_get_random_bytes_kprobe uninstalled\n");
        }
        #ifdef WOLFSSL_LINUXKM_USE_GET_RANDOM_USER_KRETPROBE
        if (wc_get_random_bytes_user_kretprobe_installed) {
            unregister_kretprobe(&wc_get_random_bytes_user_kretprobe);
            barrier();
            wc_get_random_bytes_user_kretprobe_installed = 0;
            pr_info("libwolfssl: wc_get_random_bytes_user_kretprobe uninstalled\n");
        }
        #endif /* WOLFSSL_LINUXKM_USE_GET_RANDOM_USER_KRETPROBE */

        #else
            #error LINUXKM_DRBG_GET_RANDOM_BYTES missing deinstallation calls.
        #endif

    #endif /* LINUXKM_DRBG_GET_RANDOM_BYTES */

#if LINUX_VERSION_CODE < KERNEL_VERSION(7, 1, 0) && defined(WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG)
        ret = crypto_del_default_rng();
        if (ret) {
            pr_err("ERROR: crypto_del_default_rng failed: %d\n", ret);
            return ret;
        }
#else /* >= 7.1.0 || !WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG */

#if defined(CONFIG_CRYPTO_FIPS) && defined(WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG)
        if (fips_enabled) {
            ret = crypto_del_default_rng();
            if (ret) {
                pr_err("ERROR: crypto_del_default_rng failed: %d\n", ret);
                return ret;
            }
        }
        else
#endif /* CONFIG_CRYPTO_FIPS */
        if (default_bank) {
            ret = wc_linuxkm_rng_bank_fini(default_bank);
            if (ret)
                pr_err("ERROR: wc_linuxkm_rng_bank_fini in wc_linuxkm_drbg_cleanup failed: %d\n", ret);
            else
                default_bank = NULL;
        }
#endif /* >= 7.1.0 */

#ifdef WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG
        wc_linuxkm_drbg_default_instance_registered = 0;
#endif
    }
#endif /* LINUXKM_LKCAPI_REGISTER_HASH_DRBG_DEFAULT */

#ifdef WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG
    {
        int cur_refcnt = WC_LKM_REFCOUNT_TO_INT(wc_linuxkm_drbg.base.cra_refcnt);

        if (cur_refcnt != 1) {
            pr_err("ERROR: wc_linuxkm_drbg_cleanup called with refcnt = %d\n", cur_refcnt);
            return -EBUSY;
        }

        crypto_unregister_rng(&wc_linuxkm_drbg);

        if (! (wc_linuxkm_drbg.base.cra_flags & CRYPTO_ALG_DEAD)) {
            pr_warn("WARNING: wc_linuxkm_drbg_cleanup: after crypto_unregister_rng, wc_linuxkm_drbg isn't dead.\n");
            return -EBUSY;
        }
    }
#endif /* WOLFSSL_LINUXKM_LKCAPI_HAVE_STDRNG */

    wc_linuxkm_drbg_loaded = 0;

    return 0;
}

#endif /* LINUXKM_LKCAPI_REGISTER_HASH_DRBG */

#ifndef wc_linux_kernel_rng_is_wolfcrypt
int wc_linux_kernel_rng_is_wolfcrypt(struct crypto_rng *rng) {
  #ifdef LINUXKM_LKCAPI_REGISTER_HASH_DRBG
    if (rng &&
        wc_linuxkm_drbg_default_instance_registered &&
        (rng->base.__crt_alg->cra_init == wc_linuxkm_drbg_init_tfm))
    {
        return 1;
    }
    else {
        return 0;
    }
  #else
    (void)rng;
    return 0;
  #endif
}
#endif /* !wc_linux_kernel_rng_is_wolfcrypt */

#ifndef LKCAPI_INITRNG
    #define LKCAPI_INITRNG(rng) wc_InitRng(rng)
#endif

#endif /* !WC_SKIP_INCLUDED_C_FILES */
