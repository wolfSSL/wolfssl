/* fips_consumer.h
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

/* Tree-owned (never part of a FIPS distribution file set), and included by
 * consumer sources after the FIPS service headers, so that the regime
 * ladder below is evaluated with the pairing's WC_HAVE_FIPS_INDICATOR
 * visible. */

#ifndef WOLF_CRYPT_FIPS_CONSUMER_H
#define WOLF_CRYPT_FIPS_CONSUMER_H

#include <wolfssl/wolfcrypt/types.h>

#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    #include <wolfssl/wolfcrypt/fips_test.h>
#endif

/* Consumer-layer treatment of a non-approved-service indication, outside
 * the algorithm boundary and outside the test layer: the consuming layer
 * either has no return convention that can carry the indication
 * (OpenSSL-style and length-returning callers) or has adjudicated the
 * construction, as annotated at each fold site.  With
 * WC_FIPS_CONSUMER_INDICATION_FATAL, every such fold instead converts the
 * indication to the fatal FIPS_UNAPPROVED_E (logged, under ERR_TRACE, at
 * the fold site), to support audits of applications that reach
 * FIPS-unapproved constructions through these layers, and pedantically
 * compliant deployments. */
#if defined(WC_FIPS_HAVE_NATIVE_TAINT_TRACKING)
    #define WC_FIPS_CONSUMER_INDICATION WC_FIPS_SERVICE_INDICATION
    #define WC_FIPS_CONSUMER_INDICATED(ret) WC_FIPS_SERVICE_INDICATED(ret)
#elif defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0) && \
    defined(WC_HAVE_FIPS_INDICATOR) && !defined(FIPS_NO_WRAPPERS)
    #define WC_FIPS_CONSUMER_INDICATION WC_FIPS_NOT_APPROVED
    #define WC_FIPS_CONSUMER_INDICATED(ret) ((ret) == WC_FIPS_NOT_APPROVED)
#endif

#ifndef WC_FIPS_CONSUMER_INDICATION
    #define WC_FIPS_CONSUMER_FOLD(ret) do { (void)(ret); } while (0)
    #define WC_FIPS_CONSUMER_FOLD_WHEN(ret, cond) \
        do { (void)(ret); } while (0)
#elif defined(WC_FIPS_CONSUMER_INDICATION_FATAL)
    #define WC_FIPS_CONSUMER_FOLD(ret)                  \
        do {                                            \
            if (WC_FIPS_CONSUMER_INDICATED(ret)) {      \
                (ret) = FIPS_UNAPPROVED_E;              \
                WOLFSSL_ERROR_VERBOSE(ret);             \
            }                                           \
        } while (0)
    #define WC_FIPS_CONSUMER_FOLD_WHEN(ret, cond) WC_FIPS_CONSUMER_FOLD(ret)
#else
    #define WC_FIPS_CONSUMER_FOLD(ret)                  \
        do {                                            \
            if (WC_FIPS_CONSUMER_INDICATED(ret))        \
                (ret) = 0;                              \
        } while (0)
    #define WC_FIPS_CONSUMER_FOLD_WHEN(ret, cond)       \
        do {                                            \
            if (WC_FIPS_CONSUMER_INDICATED(ret)) {      \
                if (cond)                               \
                    (ret) = 0;                          \
                else {                                  \
                    (ret) = FIPS_UNAPPROVED_E;          \
                    WOLFSSL_ERROR_VERBOSE(ret);         \
                }                                       \
            }                                           \
        } while (0)
#endif

#endif /* WOLF_CRYPT_FIPS_CONSUMER_H */
