/* fips_test.h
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



#ifndef WOLF_CRYPT_FIPS_TEST_H
#define WOLF_CRYPT_FIPS_TEST_H

#include <wolfssl/wolfcrypt/types.h>


#ifdef __cplusplus
    extern "C" {
#endif

/* Added for FIPS v7.0.0 or later */
#if defined(FIPS_VERSION_GE) && FIPS_VERSION_GE(7,0)
    /* The v7 integrity test is HMAC-SHA-512 keyed with a full SHA-512
     * block-size (128-byte) key, so the key is used as-is rather than being
     * hashed down by HMAC. This makes FIPS_CAST_HMAC_SHA2_512 boot-critical;
     * it was FIPS_CAST_HMAC_SHA2_256 through v6.0.0. */
    #ifndef WOLFSSL_SHA512
        #error FIPS v7 in core integrity check requires SHA2-512
    #endif
    #define FIPS_IN_CORE_DIGEST_SIZE 64
    #define FIPS_IN_CORE_HASH_TYPE   WC_SHA512
    #define FIPS_IN_CORE_KEY_SZ      128
    #define FIPS_IN_CORE_VERIFY_SZ   FIPS_IN_CORE_KEY_SZ
/* Added for FIPS v5.3 or later */
#elif defined(FIPS_VERSION_GE) && FIPS_VERSION_GE(5,3)
    /* Determine FIPS in core hash type and size */
    #ifndef NO_SHA256
        #define FIPS_IN_CORE_DIGEST_SIZE 32
        #define FIPS_IN_CORE_HASH_TYPE   WC_SHA256
        #define FIPS_IN_CORE_KEY_SZ      32
        #define FIPS_IN_CORE_VERIFY_SZ   FIPS_IN_CORE_KEY_SZ
    #elif defined(WOLFSSL_SHA384)
        #define FIPS_IN_CORE_DIGEST_SIZE 48
        #define FIPS_IN_CORE_HASH_TYPE   WC_SHA384
        #define FIPS_IN_CORE_KEY_SZ      48
        #define FIPS_IN_CORE_VERIFY_SZ   FIPS_IN_CORE_KEY_SZ
    #else
        #error No FIPS hash (SHA2-256 or SHA2-384)
    #endif
#endif /* FIPS v5.3 or later */


enum FipsCastId {
    /* v5.2.0 & v5.2.1 + */
    FIPS_CAST_AES_CBC           =  0,
    FIPS_CAST_AES_GCM           =  1,
    FIPS_CAST_HMAC_SHA1         =  2,
    FIPS_CAST_HMAC_SHA2_256     =  3,
    FIPS_CAST_HMAC_SHA2_512     =  4,
    FIPS_CAST_HMAC_SHA3_256     =  5,
    FIPS_CAST_DRBG              =  6,
    FIPS_CAST_RSA_SIGN_PKCS1v15 =  7,
    FIPS_CAST_ECC_CDH           =  8,
    FIPS_CAST_ECC_PRIMITIVE_Z   =  9,
    FIPS_CAST_DH_PRIMITIVE_Z    = 10,
    FIPS_CAST_ECDSA             = 11,
    FIPS_CAST_KDF_TLS12         = 12,
    FIPS_CAST_KDF_TLS13         = 13,
    FIPS_CAST_KDF_SSH           = 14,
    /* v6.0.0 + */
    FIPS_CAST_KDF_SRTP          = 15,
    FIPS_CAST_ED25519           = 16,
    FIPS_CAST_ED448             = 17,
    FIPS_CAST_PBKDF2            = 18,
    /* v7.0.0 + */
    FIPS_CAST_AES_ECB           = 19,
    FIPS_CAST_ML_KEM            = 20,
    FIPS_CAST_ML_DSA            = 21,
    FIPS_CAST_LMS               = 22,
    FIPS_CAST_XMSS              = 23,
    FIPS_CAST_DRBG_SHA512       = 24,
    FIPS_CAST_SLH_DSA           = 25,
    /* Vendor-elected enhanced self-tests, appended so the ids above keep
     * their v7.0.0 values. */
    FIPS_CAST_AES_CMAC          = 26,
    FIPS_CAST_SHAKE             = 27,
    FIPS_CAST_AES_KW            = 28,
    FIPS_CAST_COUNT             = 29
};
#define WC_FIPS_ENUM_CAST_ID_DEFINED

enum FipsCastStateId {
    FIPS_CAST_STATE_INIT        = 0,
    FIPS_CAST_STATE_PROCESSING  = 1,
    FIPS_CAST_STATE_SUCCESS     = 2,
    FIPS_CAST_STATE_FAILURE     = 3
};

enum FipsModeId {
    FIPS_MODE_INIT              = 0,
    FIPS_MODE_NORMAL            = 1,
    FIPS_MODE_DEGRADED          = 2,
    FIPS_MODE_FAILED            = 3
};

/* FIPS failure callback */
typedef void(*wolfCrypt_fips_cb)(int ok, int err, const char* hash);

#ifdef WOLFSSL_FIPS_DEV_NO_POST
    #define wc_RunAllCast_fips() 0
    static WC_INLINE int wolfCrypt_SetCb_fips(wolfCrypt_fips_cb cbf) {
        (void)cbf;
        return 0;
    }
    #define wolfCrypt_GetVersion_fips() "wolfCrypt DEV_NO_POST"
    #define wolfCrypt_GetStatus_fips() 0
    #define wolfCrypt_GetCoreHash_fips() ""
    #define wolfCrypt_IntegrityTest_fips() 0
    #define fipsEntry() WC_DO_NOTHING
#else /* !WOLFSSL_FIPS_DEV_NO_POST */

/* Public set function */
WOLFSSL_API int wolfCrypt_SetCb_fips(wolfCrypt_fips_cb cbf);

/* Public get status functions */
WOLFSSL_API int wolfCrypt_GetStatus_fips(void);
WOLFSSL_API int wolfCrypt_GetMode_fips(void);
WOLFSSL_API const char* wolfCrypt_GetCoreHash_fips(void);
WOLFSSL_API const char* wolfCrypt_GetRawComputedHash_fips(void);

#ifdef HAVE_FORCE_FIPS_FAILURE
    /* Public function to force failure mode for operational testing */
    WOLFSSL_API int wolfCrypt_SetStatus_fips(int status);
#endif

WOLFSSL_LOCAL int DoPOST(char* base16_hash, int base16_hashSz);
WOLFSSL_LOCAL int DoCAST(int type);
#if FIPS_VERSION3_GE(7,1,0)
/* DoCAST() with rerun-ness as a parameter: with rerun set (a re-run of a
 * passed CAST, IG 10.3.E Res. 5), DoCAST_ex() stores nothing. */
WOLFSSL_LOCAL int DoCAST_ex(int type, int rerun);
#endif
WOLFSSL_LOCAL int DoKnownAnswerTests(char* base16_hash, int base16_hashSz); /* FIPSv1 and FIPSv2 */

WOLFSSL_API int wc_RunCast_fips(int type);
WOLFSSL_API int wc_GetCastStatus_fips(int type);
WOLFSSL_API int wc_RunAllCast_fips(void);

#ifdef NO_ATTRIBUTE_CONSTRUCTOR
    /* NOTE: Must be called in OS initialization section outside user control
     * and must prove during operational testing/code review with the lab that
     * this is outside user-control if called by the OS */
    void fipsEntry(void);
#endif

#endif /* !WOLFSSL_FIPS_DEV_NO_POST */

/* SSP taint (the key objects' fipsNotApproved member; cause bits and doctrine
 * in wolfssl/wolfcrypt/types.h): WC_FIPS_KEY_TAINT_SET() records a
 * provenance or exposure cause at the service that establishes it,
 * WC_FIPS_KEY_TAINT_CLEAR() retires the mark at re-genesis by an approved
 * method, and WC_FIPS_KEY_TAINT_RESULT() carries the non-approved
 * indication on an SSP-bearing service's success.  Services whose own
 * approval status does not depend on the SSP (verification, public-key
 * export) do not consult the mark, and nothing refuses: the mark is
 * indication, never custody.
 *
 * All-macro by necessity: fips.h includes this header before it defines
 * WC_FIPS_NOT_APPROVED, so the indication can only be named textually, at
 * expansion in a function body.  WC_FIPS_KEY_TAINT_RESULT() evaluates ret
 * twice: pass a plain variable, never a call. */
#ifdef WC_FIPS_HAVE_NATIVE_TAINT_TRACKING
    #ifdef WOLFSSL_FIPS_DEV_NO_POST
        /* No fips.c service layer: FIPS_UNAPPROVED_E (error-crypt.h). */
        #define WC_FIPS_KEY_TAINT_INDICATION FIPS_UNAPPROVED_E
    #else
        #define WC_FIPS_KEY_TAINT_INDICATION WC_FIPS_NOT_APPROVED
    #endif
    #define WC_FIPS_KEY_TAINTED(keyp) \
        (((keyp) != NULL) && ((keyp)->fipsNotApproved != WC_FIPS_TAINT_NONE))
    #define WC_FIPS_KEY_TAINT_RESULT(keyp, ret)       \
        ((((ret) == 0) && WC_FIPS_KEY_TAINTED(keyp)) ? \
            WC_FIPS_KEY_TAINT_INDICATION : (ret))
    #define WC_FIPS_KEY_TAINT_SET(keyp, bits)                 \
        do {                                                  \
            if ((keyp) != NULL)                               \
                (keyp)->fipsNotApproved |= (bits);            \
        } while (0)
    #define WC_FIPS_KEY_TAINT_CLEAR(keyp)                     \
        do {                                                  \
            if ((keyp) != NULL)                               \
                (keyp)->fipsNotApproved = WC_FIPS_TAINT_NONE; \
        } while (0)

    /* Homologs of the v7.x service layer's NewKeyResult() /
     * UsedKeyResult() / KeyExportRefused() (fips.c 459fb79a010), for the
     * in-tree treatments: same census and the same fixpoint -- any
     * indication marks the key -- with the cause recorded in the
     * WC_FIPS_TAINT_* bits.  WC_FIPS_KEY_TAINT_RESULT() above is the
     * MarkedResult() homolog.  These evaluate ret more than once: pass a
     * plain variable, never a call. */

    /* A key-creating service: a clean success retires any old mark, an
     * indicated success records the establishment's cause. */
    #define WC_FIPS_KEY_TAINT_NEWKEY(keyp, ret, bits)             \
        do {                                                      \
            if ((keyp) != NULL) {                                 \
                if ((ret) == 0)                                   \
                    (keyp)->fipsNotApproved = WC_FIPS_TAINT_NONE; \
                else if ((ret) == WC_FIPS_KEY_TAINT_INDICATION)   \
                    (keyp)->fipsNotApproved = (bits);             \
            }                                                     \
        } while (0)

    /* A key-using service: a success on a marked key indicates, and any
     * indication marks the key (assigns ret in place). */
    #define WC_FIPS_KEY_TAINT_USED(keyp, ret, bits)               \
        do {                                                      \
            (ret) = WC_FIPS_KEY_TAINT_RESULT(keyp, ret);          \
            if ((ret) == WC_FIPS_KEY_TAINT_INDICATION)            \
                WC_FIPS_KEY_TAINT_SET(keyp, bits);                \
        } while (0)

    /* Internal (non-service) use of a raising service folds the
     * establishment indication back to success: the enclosing service's
     * own treatment governs. */
    #define WC_FIPS_KEY_TAINT_ABSORB(ret)                     \
        do {                                                  \
            if ((ret) == WC_FIPS_KEY_TAINT_INDICATION)        \
                (ret) = 0;                                    \
        } while (0)

    /* For an internal (non-service) call of a service that raises and
     * marks: snapshot the mark, and afterwards fold the raise and restore
     * the snapshot, so the internal use neither indicates nor marks.  A
     * pre-existing mark still indicates through the inner service's own
     * filter, and the restore preserves it. */
    #define WC_FIPS_KEY_TAINT_FIXTURE_PRE(keyp, var)          \
        wc_fipsTainted_t var = ((keyp) != NULL) ?             \
            (keyp)->fipsNotApproved : (wc_fipsTainted_t)0
    #define WC_FIPS_KEY_TAINT_FIXTURE_POST(keyp, var, ret)    \
        do {                                                  \
            WC_FIPS_KEY_TAINT_ABSORB(ret);                    \
            if ((keyp) != NULL)                               \
                (keyp)->fipsNotApproved = (var);              \
        } while (0)

    /* A marked key's raw exports, private included, are computed and
     * delivered with the indication (WC_FIPS_KEY_TAINT_RESULT() at the
     * export tails, matching the v7.1 service layer's MarkedResult());
     * only certifiable DER forms are refused, with FIPS_BAD_VALUE_E
     * before any output is written.  FIPS 203 sec 3.3 keeps seeded
     * interfaces for testing, so a CAVP build is never refused. */
    #ifdef WOLFSSL_FIPS_CAVP_TESTING
        #define WC_FIPS_KEY_EXPORT_REFUSED(keyp) 0
    #else
        #define WC_FIPS_KEY_EXPORT_REFUSED(keyp) WC_FIPS_KEY_TAINTED(keyp)
    #endif

    /* Stateless service classifications: a service that is computed but is
     * not approved as called delivers the indication with its success, no
     * SSP mark involved -- the in-tree homolog of the v7.x wrappers' point
     * checks (fips.c NotApprovedResult()).  WC_FIPS_SERVICE_RESULT()
     * evaluates ret twice: pass a plain variable, never a call. */
    #define WC_FIPS_SERVICE_INDICATION WC_FIPS_KEY_TAINT_INDICATION
    #define WC_FIPS_SERVICE_RESULT(ret) \
        (((ret) == 0) ? WC_FIPS_SERVICE_INDICATION : (ret))

    /* An internal (non-service) use of an indicating service folds the
     * indication back to success: the enclosing service's own accounting
     * governs. */
    #define WC_FIPS_SERVICE_ABSORB(ret)              \
        do {                                         \
            if ((ret) == WC_FIPS_SERVICE_INDICATION) \
                (ret) = 0;                           \
        } while (0)
#else
    #define WC_FIPS_KEY_TAINTED(keyp) 0
    #define WC_FIPS_KEY_TAINT_RESULT(keyp, ret) (ret)
    #define WC_FIPS_KEY_TAINT_SET(keyp, bits) WC_DO_NOTHING
    #define WC_FIPS_KEY_TAINT_CLEAR(keyp) WC_DO_NOTHING
    #define WC_FIPS_SERVICE_RESULT(ret) (ret)
    #define WC_FIPS_SERVICE_ABSORB(ret) WC_DO_NOTHING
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
#elif defined(HAVE_FIPS) && FIPS_VERSION3_GE(7,0,0) && \
    defined(WC_HAVE_FIPS_INDICATOR) && !defined(FIPS_NO_WRAPPERS)
    #define WC_FIPS_CONSUMER_INDICATION WC_FIPS_NOT_APPROVED
#endif

#ifndef WC_FIPS_CONSUMER_INDICATION
    #define WC_FIPS_CONSUMER_FOLD(ret) do { (void)(ret); } while (0)
    #define WC_FIPS_CONSUMER_FOLD_WHEN(ret, cond) \
        do { (void)(ret); } while (0)
#elif defined(WC_FIPS_CONSUMER_INDICATION_FATAL)
    #define WC_FIPS_CONSUMER_FOLD(ret)                  \
        do {                                            \
            if ((ret) == WC_FIPS_CONSUMER_INDICATION) { \
                (ret) = FIPS_UNAPPROVED_E;              \
                WOLFSSL_ERROR_VERBOSE(ret);             \
            }                                           \
        } while (0)
    #define WC_FIPS_CONSUMER_FOLD_WHEN(ret, cond) WC_FIPS_CONSUMER_FOLD(ret)
#else
    #define WC_FIPS_CONSUMER_FOLD(ret)                  \
        do {                                            \
            if ((ret) == WC_FIPS_CONSUMER_INDICATION)   \
                (ret) = 0;                              \
        } while (0)
    #define WC_FIPS_CONSUMER_FOLD_WHEN(ret, cond)       \
        do {                                            \
            if ((ret) == WC_FIPS_CONSUMER_INDICATION) { \
                if (cond)                               \
                    (ret) = 0;                          \
                else {                                  \
                    (ret) = FIPS_UNAPPROVED_E;          \
                    WOLFSSL_ERROR_VERBOSE(ret);         \
                }                                       \
            }                                           \
        } while (0)
#endif

#ifdef __cplusplus
    } /* extern "C" */
#endif

#endif /* WOLF_CRYPT_FIPS_TEST_H */

