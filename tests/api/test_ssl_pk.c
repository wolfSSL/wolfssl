/* test_ssl_pk.c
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

#include <wolfssl/ssl.h>
#include <wolfssl/internal.h>
#include <wolfssl/openssl/ec.h>
#ifdef WOLFSSL_HAVE_PSA
    #include <wolfssl/wolfcrypt/port/psa/psa.h>
#endif

/* Must precede certs_test.h: defines USE_CERT_BUFFERS_256. */
#include <tests/api/api.h>
#include <wolfssl/certs_test.h>
#include <tests/utils.h>
#include <tests/api/test_ssl_pk.h>

/* Tests for the public-key APIs in src/ssl_api_pk.c (moved from ssl.c). */

int test_wolfSSL_CTX_SetMinEccKey_Sz(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));

    /* NULL context and negative size are rejected. */
    ExpectIntEQ(wolfSSL_CTX_SetMinEccKey_Sz(NULL, 256),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_SetMinEccKey_Sz(ctx, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Multiple-of-8 and non-multiple-of-8 bit sizes both succeed. */
    ExpectIntEQ(wolfSSL_CTX_SetMinEccKey_Sz(ctx, 256), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_SetMinEccKey_Sz(ctx, 255), WOLFSSL_SUCCESS);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_SetMinEccKey_Sz(void)
{
    EXPECT_DECLS;
#if defined(HAVE_ECC) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || !defined(NO_RSA)) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL object and negative size are rejected. */
    ExpectIntEQ(wolfSSL_SetMinEccKey_Sz(NULL, 256),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_SetMinEccKey_Sz(ssl, -1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Multiple-of-8 and non-multiple-of-8 bit sizes both succeed. */
    ExpectIntEQ(wolfSSL_SetMinEccKey_Sz(ssl, 256), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetMinEccKey_Sz(ssl, 255), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CTX_SetMinRsaKey_Sz(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));

    /* NULL context, negative size and non-multiple-of-8 size are rejected. */
    ExpectIntEQ(wolfSSL_CTX_SetMinRsaKey_Sz(NULL, 2048),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_SetMinRsaKey_Sz(ctx, -8),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_SetMinRsaKey_Sz(ctx, 1001),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wolfSSL_CTX_SetMinRsaKey_Sz(ctx, 2048), WOLFSSL_SUCCESS);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_SetMinRsaKey_Sz(void)
{
    EXPECT_DECLS;
#if !defined(NO_RSA) && !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL object, negative size and non-multiple-of-8 size are rejected. */
    ExpectIntEQ(wolfSSL_SetMinRsaKey_Sz(NULL, 2048),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_SetMinRsaKey_Sz(ssl, -8),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_SetMinRsaKey_Sz(ssl, 1001),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wolfSSL_SetMinRsaKey_Sz(ssl, 2048), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_SetEnableDhKeyTest(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && !defined(WOLFSSL_OLD_PRIME_CHECK) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST) && \
    !defined(NO_WOLFSSL_SERVER) && (defined(NO_CERTS) || !defined(NO_RSA)) && \
    !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL object is rejected. */
    ExpectIntEQ(wolfSSL_SetEnableDhKeyTest(NULL, 1),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Disable then enable the prime test. */
    ExpectIntEQ(wolfSSL_SetEnableDhKeyTest(ssl, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_SetEnableDhKeyTest(ssl, 1), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CTX_SetMinDhKey_Sz(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || !defined(NO_RSA)) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));

    /* NULL context, oversized and non-multiple-of-8 sizes are rejected. */
    ExpectIntEQ(wolfSSL_CTX_SetMinDhKey_Sz(NULL, 1024),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_SetMinDhKey_Sz(ctx, 16008),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_SetMinDhKey_Sz(ctx, 1001),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wolfSSL_CTX_SetMinDhKey_Sz(ctx, 1024), WOLFSSL_SUCCESS);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_SetMinDhKey_Sz(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || !defined(NO_RSA)) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL object, oversized and non-multiple-of-8 sizes are rejected. */
    ExpectIntEQ(wolfSSL_SetMinDhKey_Sz(NULL, 1024),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_SetMinDhKey_Sz(ssl, 16008),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_SetMinDhKey_Sz(ssl, 1001),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    ExpectIntEQ(wolfSSL_SetMinDhKey_Sz(ssl, 1024), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* The largest ceiling every build accepts: 4096 bits where the math reaches
 * it, otherwise what this build's math tops out at. */
#define TEST_MAX_DHKEY_BITS \
    ((MAX_DHKEY_SZ >= (4096 / 8)) ? 4096 : (MAX_DHKEY_SZ * 8))

int test_wolfSSL_CTX_SetMaxDhKey_Sz(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));

    /* NULL context, oversized and non-multiple-of-8 sizes are rejected. */
    ExpectIntEQ(wolfSSL_CTX_SetMaxDhKey_Sz(NULL, 4096),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_SetMaxDhKey_Sz(ctx, 16008),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_CTX_SetMaxDhKey_Sz(ctx, 1001),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Driven off MAX_DHKEY_SZ rather than a fixed 4096: a build whose math
     * tops out below that refuses the larger value, by design. */
    ExpectIntEQ(wolfSSL_CTX_SetMaxDhKey_Sz(ctx, (word16)TEST_MAX_DHKEY_BITS),
        WOLFSSL_SUCCESS);
    /* The value asked for is the value stored, not a silently reduced one. */
    ExpectIntEQ(ctx->maxDhKeySz, TEST_MAX_DHKEY_BITS / 8);

    /* A ceiling above what the build's math supports cannot be honoured, so
     * it is refused rather than accepted and quietly lowered. */
    if (MAX_DHKEY_SZ < (16000 / 8)) {
        ExpectIntEQ(wolfSSL_CTX_SetMaxDhKey_Sz(ctx,
            (word16)((MAX_DHKEY_SZ + 1) * 8)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* The refused call left the previous ceiling alone. */
        ExpectIntEQ(ctx->maxDhKeySz, TEST_MAX_DHKEY_BITS / 8);
    }

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_SetMaxDhKey_Sz(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || !defined(NO_RSA)) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL object, oversized and non-multiple-of-8 sizes are rejected. */
    ExpectIntEQ(wolfSSL_SetMaxDhKey_Sz(NULL, 4096),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_SetMaxDhKey_Sz(ssl, 16008),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_SetMaxDhKey_Sz(ssl, 1001),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Driven off MAX_DHKEY_SZ rather than a fixed 4096: a build whose math
     * tops out below that refuses the larger value, by design. */
    ExpectIntEQ(wolfSSL_SetMaxDhKey_Sz(ssl, (word16)TEST_MAX_DHKEY_BITS),
        WOLFSSL_SUCCESS);
    /* The value asked for is the value stored, not a silently reduced one. */
    ExpectIntEQ(ssl->options.maxDhKeySz, TEST_MAX_DHKEY_BITS / 8);

    /* A ceiling above what the build's math supports cannot be honoured, so
     * it is refused rather than accepted and quietly lowered. */
    if (MAX_DHKEY_SZ < (16000 / 8)) {
        ExpectIntEQ(wolfSSL_SetMaxDhKey_Sz(ssl,
            (word16)((MAX_DHKEY_SZ + 1) * 8)), WC_NO_ERR_TRACE(BAD_FUNC_ARG));
        /* The refused call left the previous ceiling alone. */
        ExpectIntEQ(ssl->options.maxDhKeySz, TEST_MAX_DHKEY_BITS / 8);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_GetDhKey_Sz(void)
{
    EXPECT_DECLS;
#if !defined(NO_DH) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || !defined(NO_RSA)) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL object is rejected. */
    ExpectIntEQ(wolfSSL_GetDhKey_Sz(NULL), WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Valid object returns the negotiated size (0 before a handshake). */
    ExpectIntGE(wolfSSL_GetDhKey_Sz(ssl), 0);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_get_privatekey(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_WOLFSSL_STUB)
    /* Stub for OpenSSL compatibility - always returns NULL. */
    ExpectNull(wolfSSL_get_privatekey(NULL));
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_get_signature_nid(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || !defined(NO_RSA)) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int nid = 0;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL object or output pointer is rejected. */
    ExpectIntEQ(wolfSSL_get_signature_nid(NULL, &nid), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_signature_nid(ssl, NULL), WOLFSSL_FAILURE);

    /* Valid object maps the hash algorithm to a NID. */
    ExpectIntEQ(wolfSSL_get_signature_nid(ssl, &nid), WOLFSSL_SUCCESS);

    /* Drive every hash-algorithm case (HashToNid). */
    if (EXPECT_SUCCESS()) {
        static const byte hashAlgos[] = {
            no_mac, md5_mac, sha_mac, sha224_mac, sha256_mac, sha384_mac,
            sha512_mac, rmd_mac, blake2b_mac, sm3_mac
        };
        size_t i;

        for (i = 0; i < sizeof(hashAlgos) / sizeof(hashAlgos[0]); i++) {
            ssl->options.hashAlgo = hashAlgos[i];
            ExpectIntEQ(wolfSSL_get_signature_nid(ssl, &nid), WOLFSSL_SUCCESS);
        }
        /* An unknown hash algorithm is rejected. */
        ssl->options.hashAlgo = 0xFF;
        ExpectIntEQ(wolfSSL_get_signature_nid(ssl, &nid), WOLFSSL_FAILURE);
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_get_signature_type_nid(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || !defined(NO_RSA)) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int nid = 0;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL object or output pointer is rejected. */
    ExpectIntEQ(wolfSSL_get_signature_type_nid(NULL, &nid), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_signature_type_nid(ssl, NULL), WOLFSSL_FAILURE);

    /* Valid object maps the signature algorithm to a NID. */
    ExpectIntEQ(wolfSSL_get_signature_type_nid(ssl, &nid), WOLFSSL_SUCCESS);

    /* Drive every signature-algorithm case (SaToNid). */
    if (EXPECT_SUCCESS()) {
        static const byte okAlgos[] = {
            anonymous_sa_algo, rsa_sa_algo, dsa_sa_algo, ecc_dsa_sa_algo,
            ecc_brainpool_sa_algo, rsa_pss_sa_algo, rsa_pss_pss_algo,
            falcon_level1_sa_algo, falcon_level5_sa_algo, mldsa_44_sa_algo,
            mldsa_65_sa_algo, mldsa_87_sa_algo,
            slhdsa_sha2_128s_sa_algo, slhdsa_sha2_128f_sa_algo,
            slhdsa_sha2_192s_sa_algo, slhdsa_sha2_192f_sa_algo,
            slhdsa_sha2_256s_sa_algo, slhdsa_sha2_256f_sa_algo,
            slhdsa_shake_128s_sa_algo, slhdsa_shake_128f_sa_algo,
            slhdsa_shake_192s_sa_algo, slhdsa_shake_192f_sa_algo,
            slhdsa_shake_256s_sa_algo, slhdsa_shake_256f_sa_algo,
            sm2_sa_algo
        };
        static const byte failAlgos[] = { invalid_sa_algo, any_sa_algo };
        size_t i;

        for (i = 0; i < sizeof(okAlgos) / sizeof(okAlgos[0]); i++) {
            ssl->options.sigAlgo = okAlgos[i];
            ExpectIntEQ(wolfSSL_get_signature_type_nid(ssl, &nid),
                WOLFSSL_SUCCESS);
        }
        /* Ed25519/Ed448 mappings depend on build configuration. */
        ssl->options.sigAlgo = ed25519_sa_algo;
    #ifdef HAVE_ED25519
        ExpectIntEQ(wolfSSL_get_signature_type_nid(ssl, &nid), WOLFSSL_SUCCESS);
    #else
        ExpectIntEQ(wolfSSL_get_signature_type_nid(ssl, &nid), WOLFSSL_FAILURE);
    #endif
        ssl->options.sigAlgo = ed448_sa_algo;
    #ifdef HAVE_ED448
        ExpectIntEQ(wolfSSL_get_signature_type_nid(ssl, &nid), WOLFSSL_SUCCESS);
    #else
        ExpectIntEQ(wolfSSL_get_signature_type_nid(ssl, &nid), WOLFSSL_FAILURE);
    #endif
        /* Unknown/placeholder algorithms are rejected. */
        for (i = 0; i < sizeof(failAlgos) / sizeof(failAlgos[0]); i++) {
            ssl->options.sigAlgo = failAlgos[i];
            ExpectIntEQ(wolfSSL_get_signature_type_nid(ssl, &nid),
                WOLFSSL_FAILURE);
        }
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_get_peer_signature_nid(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || !defined(NO_RSA)) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int nid = 0;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL object or output pointer is rejected. */
    ExpectIntEQ(wolfSSL_get_peer_signature_nid(NULL, &nid), WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_peer_signature_nid(ssl, NULL), WOLFSSL_FAILURE);

    /* Valid object maps the peer's hash algorithm to a NID. */
    ExpectIntEQ(wolfSSL_get_peer_signature_nid(ssl, &nid), WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_get_peer_signature_type_nid(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_WOLFSSL_SERVER) && \
    (defined(NO_CERTS) || !defined(NO_RSA)) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;
    int nid = 0;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
#ifndef NO_CERTS
    /* A server WOLFSSL needs a key and certificate set on the context. */
    ExpectIntEQ(wolfSSL_CTX_use_PrivateKey_file(ctx, svrKeyFile, CERT_FILETYPE),
        WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_use_certificate_file(ctx, svrCertFile,
        CERT_FILETYPE), WOLFSSL_SUCCESS);
#endif
    ExpectNotNull(ssl = wolfSSL_new(ctx));

    /* NULL object or output pointer is rejected. */
    ExpectIntEQ(wolfSSL_get_peer_signature_type_nid(NULL, &nid),
        WOLFSSL_FAILURE);
    ExpectIntEQ(wolfSSL_get_peer_signature_type_nid(ssl, NULL),
        WOLFSSL_FAILURE);

    /* Valid object maps the peer's signature algorithm to a NID. */
    ExpectIntEQ(wolfSSL_get_peer_signature_type_nid(ssl, &nid),
        WOLFSSL_SUCCESS);

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_SSL_CTX_set_tmp_ecdh(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC) && !defined(NO_WOLFSSL_SERVER) \
    && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL_EC_KEY* ecdh = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));
    ExpectNotNull(ecdh = wolfSSL_EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));

    /* NULL context or key is rejected. */
    ExpectIntEQ(wolfSSL_SSL_CTX_set_tmp_ecdh(NULL, ecdh),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));
    ExpectIntEQ(wolfSSL_SSL_CTX_set_tmp_ecdh(ctx, NULL),
        WC_NO_ERR_TRACE(BAD_FUNC_ARG));

    /* Valid key sets the curve. */
    ExpectIntEQ(wolfSSL_SSL_CTX_set_tmp_ecdh(ctx, ecdh), WOLFSSL_SUCCESS);

    wolfSSL_EC_KEY_free(ecdh);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_wolfSSL_CTX_set_dh_auto(void)
{
    EXPECT_DECLS;
#if defined(OPENSSL_EXTRA) && !defined(NO_WOLFSSL_SERVER) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_server_method()));

    /* Compatibility stub - always succeeds. */
    ExpectIntEQ(wolfSSL_CTX_set_dh_auto(ctx, 0), WOLFSSL_SUCCESS);
    ExpectIntEQ(wolfSSL_CTX_set_dh_auto(ctx, 1), WOLFSSL_SUCCESS);

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

/* The PSA verify callback with r and s of different sizes */
int test_wolfSSL_CTX_psa_enable_ecc_verify(void)
{
    EXPECT_DECLS;
#if defined(WOLFSSL_HAVE_PSA) && defined(HAVE_PK_CALLBACKS) && \
    !defined(WOLFSSL_PSA_NO_PKCBS) && defined(HAVE_ECC) && \
    (!defined(NO_ECC256) || defined(HAVE_ALL_CURVES)) && \
    ECC_MIN_KEY_SZ <= 256 && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    static const byte digest[] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    static const byte otherDigest[sizeof(digest)] = { 0 };
    /* Signatures of digest by certs/ecc-key.pem: r has 31 bytes */
    static const byte sigShortR[] = {
        0x30, 0x43, 0x02, 0x1f, 0x0e, 0xd9, 0xbd, 0x52, 0x69, 0xec, 0x1d, 0x0e,
        0x8c, 0xae, 0xf8, 0xff, 0x50, 0xa1, 0x46, 0xa3, 0xe0, 0x86, 0xa4, 0xb5,
        0x63, 0xc5, 0x87, 0xe5, 0xce, 0x90, 0x1f, 0x7d, 0xc5, 0xfe, 0x4a, 0x02,
        0x20, 0x53, 0xf5, 0x88, 0x60, 0x0c, 0x2a, 0xdf, 0xdf, 0xd9, 0x20, 0x91,
        0xbc, 0xe6, 0xd9, 0x8d, 0xdd, 0x23, 0xc1, 0xf9, 0x1c, 0x4d, 0x35, 0xd3,
        0x4c, 0x99, 0x03, 0xff, 0xef, 0x51, 0x9d, 0xb4, 0x8f
    };
    /* s has 31 bytes */
    static const byte sigShortS[] = {
        0x30, 0x44, 0x02, 0x21, 0x00, 0xa1, 0x0c, 0x76, 0xde, 0x09, 0xcd, 0x63,
        0xf3, 0x7d, 0x0a, 0xfb, 0xc8, 0xb4, 0x46, 0x58, 0xc9, 0x6a, 0xba, 0x3f,
        0x20, 0xf8, 0x6f, 0x16, 0x98, 0x9b, 0xa5, 0x9b, 0x6c, 0x0a, 0x82, 0xd8,
        0xb6, 0x02, 0x1f, 0x5f, 0x03, 0x6e, 0xc8, 0x28, 0xf0, 0x80, 0xe3, 0x9c,
        0x39, 0x39, 0x3f, 0x2a, 0x1a, 0xd4, 0x47, 0x32, 0xef, 0xba, 0x55, 0x5e,
        0x01, 0x81, 0x94, 0xb9, 0xdb, 0x2c, 0xfd, 0x8e, 0x7f, 0xce
    };
    /* r has 33 bytes, more than the key size */
    static const byte sigLongR[] = {
        0x30, 0x45, 0x02, 0x21, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x02, 0x20, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    static const struct {
        const byte* sig;
        word32 sz;
        const byte* hash;
        int ret;
        int result;
    } sigs[] = {
        { sigShortR, sizeof(sigShortR), digest, 0, 1 },
        { sigShortS, sizeof(sigShortS), digest, 0, 1 },
        { sigShortS, sizeof(sigShortS), otherDigest, 0, 0 },
        { sigLongR, sizeof(sigLongR), digest, WC_NO_ERR_TRACE(BUFFER_E), 0 }
    };
    WOLFSSL_CTX* ctx = NULL;
    size_t i;
    int result;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectIntEQ(wolfSSL_CTX_psa_enable(ctx), WOLFSSL_SUCCESS);

    for (i = 0; EXPECT_SUCCESS() && i < sizeof(sigs) / sizeof(*sigs); i++) {
        result = -1;
        ExpectIntEQ(ctx->EccVerifyCb(NULL, sigs[i].sig, sigs[i].sz,
            sigs[i].hash, sizeof(digest), ecc_key_pub_der_256,
            sizeof_ecc_key_pub_der_256, &result, NULL), sigs[i].ret);
        ExpectIntEQ(result, sigs[i].result);
    }

    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}

int test_private_key_callbacks(void)
{
    EXPECT_DECLS;
#if defined(HAVE_PK_CALLBACKS) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_TLS)
    WOLFSSL_CTX* ctx = NULL;
    WOLFSSL* ssl = NULL;

    ExpectNotNull(ctx = wolfSSL_CTX_new(wolfSSLv23_client_method()));
    ExpectNotNull(ssl = wolfSSL_new(ctx));
    /* Only the context reports a callback for a mismatched key type. */
#define CHECK_PK_CALLBACK(setter, cb, type) do {                            \
        if (EXPECT_SUCCESS()) {                                            \
            ssl->buffers.keyType = (type);                                 \
            ExpectIntEQ(wolfSSL_IsPrivatePkSet(ssl), 0);                   \
            ExpectIntEQ(wolfSSL_CTX_IsPrivatePkSet(ctx), 0);               \
            setter(ctx, cb);                                               \
            ExpectIntEQ(wolfSSL_IsPrivatePkSet(ssl), 1);                   \
            ExpectIntEQ(wolfSSL_CTX_IsPrivatePkSet(ctx), 1);               \
            ssl->buffers.keyType = anonymous_sa_algo;                      \
            ExpectIntEQ(wolfSSL_IsPrivatePkSet(ssl), 0);                   \
            ExpectIntEQ(wolfSSL_CTX_IsPrivatePkSet(ctx), 1);               \
            setter(ctx, NULL);                                             \
        }                                                                  \
    } while (0)
#ifdef HAVE_ECC
    CHECK_PK_CALLBACK(wolfSSL_CTX_SetEccSignCb, myEccSign, ecc_dsa_sa_algo);
#endif
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT) && \
    defined(HAVE_ED25519_SIGN)
    CHECK_PK_CALLBACK(wolfSSL_CTX_SetEd25519SignCb, myEd25519Sign,
        ed25519_sa_algo);
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT) && \
    defined(HAVE_ED448_SIGN)
    CHECK_PK_CALLBACK(wolfSSL_CTX_SetEd448SignCb, myEd448Sign, ed448_sa_algo);
#endif
#ifndef NO_RSA
    CHECK_PK_CALLBACK(wolfSSL_CTX_SetRsaSignCb, myRsaSign, rsa_sa_algo);
    CHECK_PK_CALLBACK(wolfSSL_CTX_SetRsaDecCb, myRsaDec, rsa_kea);
#ifdef WC_RSA_PSS
    CHECK_PK_CALLBACK(wolfSSL_CTX_SetRsaPssSignCb, myRsaPssSign,
        rsa_pss_sa_algo);
#endif
#endif
#undef CHECK_PK_CALLBACK
#if defined(WOLF_PRIVATE_KEY_ID) && !defined(NO_FILESYSTEM) && \
    !defined(NO_STDIO_FILESYSTEM) && !defined(NO_CERTS) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
    /* With no device ID the signing callback allows a public DER file to
     * stand in for the private key held by the application. */
#define CHECK_PUBLIC_DER(setter, cb, file, type) do {                     \
        ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl, file,                \
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_FAILURE);                     \
        setter(ctx, cb);                                                  \
        ExpectIntEQ(wolfSSL_use_PrivateKey_file(ssl, file,                \
            WOLFSSL_FILETYPE_ASN1), WOLFSSL_SUCCESS);                     \
        ExpectIntEQ(ssl->buffers.keyType, type);                          \
        ExpectIntEQ(wolfSSL_IsPrivatePkSet(ssl), 1);                      \
        setter(ctx, NULL);                                                \
    } while (0)
#ifndef NO_RSA
    CHECK_PUBLIC_DER(wolfSSL_CTX_SetRsaSignCb, myRsaSign,
        "certs/client-keyPub.der", rsa_sa_algo);
#endif
#ifdef HAVE_ECC
    CHECK_PUBLIC_DER(wolfSSL_CTX_SetEccSignCb, myEccSign,
        "certs/ecc-client-keyPub.der", ecc_dsa_sa_algo);
#endif
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT) && \
    defined(HAVE_ED25519_SIGN)
    CHECK_PUBLIC_DER(wolfSSL_CTX_SetEd25519SignCb, myEd25519Sign,
        "certs/ed25519/client-ed25519-key.der", ed25519_sa_algo);
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT) && \
    defined(HAVE_ED448_SIGN)
    CHECK_PUBLIC_DER(wolfSSL_CTX_SetEd448SignCb, myEd448Sign,
        "certs/ed448/client-ed448-key.der", ed448_sa_algo);
#endif
#undef CHECK_PUBLIC_DER
#endif
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
#endif
    return EXPECT_RESULT();
}
