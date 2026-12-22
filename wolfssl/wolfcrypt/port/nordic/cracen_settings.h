/* cracen_settings.h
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

/* CRACEN defaults, included by settings.h before tests and benchmarks read
 * WC_USE_DEVID. Defining any engine macro selects only those engines;
 * otherwise all engines supported by the build are enabled.
 * See wolfcrypt/src/port/nordic/README.md for build options. */

#ifndef WOLFSSL_CRACEN_SETTINGS_H
#define WOLFSSL_CRACEN_SETTINGS_H

#ifdef WOLFSSL_NRF54L_CRACEN

#ifndef WOLF_CRYPTO_CB
    #define WOLF_CRYPTO_CB
#endif

#if defined(WOLFSSL_CRACEN_HOST_EMULATE) && !defined(WOLFSSL_CRACEN_HOST_TEST)
    #define WOLFSSL_CRACEN_HOST_TEST
#endif

#if !defined(WOLFSSL_CRACEN_TRNG)   && \
    !defined(WOLFSSL_CRACEN_HASH)   && \
    !defined(WOLFSSL_CRACEN_CIPHER) && \
    !defined(WOLFSSL_CRACEN_CMAC)   && \
    !defined(WOLFSSL_CRACEN_PK)
    /* Enable each engine only when its wc_CryptoInfo union member exists. */
    #ifndef WC_NO_RNG
        #define WOLFSSL_CRACEN_TRNG
    #endif
    #if !defined(NO_SHA) || !defined(NO_SHA256) || \
        defined(WOLFSSL_SHA384) || defined(WOLFSSL_SHA512)
        #define WOLFSSL_CRACEN_HASH
    #endif
    #ifndef NO_AES
        #define WOLFSSL_CRACEN_CIPHER
        #ifdef WOLFSSL_CMAC
            #define WOLFSSL_CRACEN_CMAC
        #endif
    #endif
    #if defined(HAVE_ECC) || !defined(NO_RSA) || !defined(NO_DH) || \
        defined(HAVE_CURVE25519) || defined(HAVE_ED25519)
        #define WOLFSSL_CRACEN_PK
    #endif
#endif

/* Enable scalar/exponent, modulus and projective-coordinate randomization.
 * Blinding uses the TRNG even without WOLFSSL_CRACEN_TRNG; private operations
 * fall back to software if they cannot be blinded. */
#if defined(WOLFSSL_CRACEN_PK) && !defined(WOLFSSL_CRACEN_PK_NO_CM) && \
    !defined(WOLFSSL_CRACEN_PK_CM)
    #define WOLFSSL_CRACEN_PK_CM
#endif

#ifndef WOLFSSL_CRACEN_DEVID
    #define WOLFSSL_CRACEN_DEVID 0x4352 /* 'CR' */
#endif

#if !defined(WOLFSSL_CRACEN_HOST_TEST) || defined(WOLFSSL_CRACEN_HOST_EMULATE)
    #ifndef WC_USE_DEVID
        #define WC_USE_DEVID WOLFSSL_CRACEN_DEVID
    #endif
#endif

#ifndef WOLFSSL_CRACEN_HOST_TEST
    #if defined(WOLFSSL_CRACEN_TRNG) && !defined(WOLFSSL_CRACEN_NO_SEED) && \
        !defined(CUSTOM_RAND_GENERATE_SEED) && \
        !defined(CUSTOM_RAND_GENERATE_SEED_OS) && \
        !defined(CUSTOM_RAND_GENERATE_BLOCK) && \
        !defined(CUSTOM_RAND_GENERATE)
        #define CUSTOM_RAND_GENERATE_SEED wc_CracenGenerateSeed
        #ifdef __cplusplus
            extern "C" {
        #endif
        int wc_CracenGenerateSeed(unsigned char* output, unsigned int sz);
        #ifdef __cplusplus
            }
        #endif
    #endif
#endif /* !WOLFSSL_CRACEN_HOST_TEST */

#endif /* WOLFSSL_NRF54L_CRACEN */

#endif /* WOLFSSL_CRACEN_SETTINGS_H */
