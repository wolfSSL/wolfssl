/* wolfentropy.h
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

/*!
    \file wolfssl/wolfcrypt/wolfentropy.h
*/

#ifndef WOLFENTROPY_H
#define WOLFENTROPY_H

#include <wolfssl/wolfcrypt/types.h>

#ifdef HAVE_ENTROPY_MEMUSE

#include <wolfssl/wolfcrypt/entropy-timers.h>

#if defined(ENTROPY_SCALE_FACTOR) && FIPS_VERSION3_GE(5,2,4) && \
    FIPS_VERSION3_NE(6,0,0)
    #error "ENTROPY_SCALE_FACTOR defined elsewhere than wolfEntropy.h"
#endif

#if FIPS_VERSION3_GE(5,2,4) && FIPS_VERSION3_NE(6,0,0)
    /* Do not allow default fallback to /dev/urandom when in FIPS mode that
     * supports ESV */
    #define ENTROPY_MEMUSE_FORCE_FAILURE
#endif

#if defined(ENTROPY_MEMUSE_FORCE_FAILURE) && \
    !defined(ENTROPY_NO_PERMANENT_FAIL_LATCH)
    /* Latch persistent failure for sources with no fallback
     * (SP800-90B 4.3 req 2). */
    #define ENTROPY_PERMANENT_FAIL_LATCH
#endif

#ifdef ENTROPY_PERMANENT_FAIL_LATCH
    #ifndef ENTROPY_FAIL_WINDOW
        /* Sliding window of health-testing attempts (SP800-90B 4.3 req 2).
         * Power of two, multiple of 32: one bit per attempt. */
        #define ENTROPY_FAIL_WINDOW  4096
    #endif
    #ifndef ENTROPY_FAIL_CUTOFF
        /* Failures within the window that latch permanent failure
         * (SP800-90B 4.3 req 2).  16/4096 = 0.391%; false-alarm and
         * detection-power figures are derived in the module's public use
         * document, not duplicated here. */
        #define ENTROPY_FAIL_CUTOFF  16
    #endif
    #if ENTROPY_FAIL_CUTOFF < 1
        #error "ENTROPY_FAIL_CUTOFF must be at least 1."
    #endif
    #if ENTROPY_FAIL_CUTOFF > ENTROPY_FAIL_WINDOW
        #error "ENTROPY_FAIL_CUTOFF > ENTROPY_FAIL_WINDOW - latch unreachable."
    #endif
    #if (ENTROPY_FAIL_WINDOW & (ENTROPY_FAIL_WINDOW - 1)) != 0
        #error "ENTROPY_FAIL_WINDOW must be a power of two."
    #endif
    #if (ENTROPY_FAIL_WINDOW % 32) != 0
        #error "ENTROPY_FAIL_WINDOW must be a multiple of 32 (word32 packing)."
    #endif
    #if ENTROPY_FAIL_WINDOW > 65535
        #error "ENTROPY_FAIL_WINDOW exceeds the word16 failure count."
    #endif
#endif /* ENTROPY_PERMANENT_FAIL_LATCH */

#ifndef ENTROPY_SCALE_FACTOR
    /* The entropy scale factor should be the whole number inverse of the
     * minimum bits of entropy per bit of NDRNG output. */
    /* Full strength, conditioned entropy is requested of MemUse Entropy. */
    #if defined(HAVE_FIPS) && defined(HAVE_FIPS_VERSION) && \
        (HAVE_FIPS_VERSION >= 2)
        #define ENTROPY_SCALE_FACTOR 4
    #else
        #define ENTROPY_SCALE_FACTOR 1
    #endif
#endif

#ifdef __cplusplus
    extern "C" {
#endif

/* Maximum entropy bits that can be produced. */
#define MAX_ENTROPY_BITS    256

/* For generating data for assessment. */
WOLFSSL_API int wc_Entropy_GetRawEntropy(unsigned char* raw, int cnt);
/* Full-width variant: each sample is the complete 64-bit time delta, in host
 * byte order. Returns NOT_COMPILED_IN unless the time source is a free-running
 * 64-bit counter. */
WOLFSSL_API int wc_Entropy_GetRawEntropy64(word64* raw, int cnt);
WOLFSSL_API int wc_Entropy_Get(int bits, unsigned char* entropy, word32 len);
WOLFSSL_API int wc_Entropy_OnDemandTest(void);
WOLFSSL_API int wc_Entropy_Status(void);

WOLFSSL_LOCAL int Entropy_Init(void);
WOLFSSL_LOCAL void Entropy_Final(void);

WOLFSSL_API const char* wc_Entropy_GetVersion(void);

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* HAVE_ENTROPY_MEMUSE */
#endif /* WOLFENTROPY_H */
