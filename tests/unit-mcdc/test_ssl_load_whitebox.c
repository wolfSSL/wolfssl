/* test_ssl_load_whitebox.c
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

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#if !defined(NO_RSA) && !defined(NO_CERTS) && !defined(NO_TLS) && \
    !defined(WOLFCRYPT_ONLY) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(WC_STRICT_SIG) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#include <wolfssl/internal.h>
/* The certificate loader requests the modulus length alone. Report the
 * first size above the build limit without constructing a large key. */
static int wb_oversized;
static int wb_public_size(const byte* in, word32* idx, word32 sz,
    const byte** n, word32* nSz, const byte** e, word32* eSz)
{
    int ret = wc_RsaPublicKeyDecode_ex(in, idx, sz, n, nSz, e, eSz);

    if (ret == 0 && wb_oversized && n == NULL && nSz != NULL)
        *nSz = RSA_MAX_SIZE / 8 + 1;
    return ret;
}
#define wc_RsaPublicKeyDecode_ex wb_public_size
#endif

#if defined(OPENSSL_ALL) && !defined(NO_DH) && !defined(NO_RSA) && \
    !defined(NO_TLS) && !defined(NO_CERTS) && !defined(WOLFCRYPT_ONLY) && \
    !defined(NO_WOLFSSL_CLIENT) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS) && defined(WOLFSSL_SP_MATH_ALL)
#define WB_DH_ENCODE
#include <wolfssl/wolfcrypt/wolfmath.h>
#include "mcdc_fault_alloc.h"

#if !defined(WOLFSSL_OLD_PRIME_CHECK) && !defined(WC_NO_RNG)
#include <wolfssl/wolfcrypt/random.h>
static int wb_rng_error;
static int wb_init_rng(WC_RNG* rng)
{
    if (wb_rng_error)
        return WC_NO_ERR_TRACE(RNG_FAILURE_E);
    return wc_InitRng(rng);
}
#define wc_InitRng(rng) wb_init_rng(rng)
#endif

/* The first pass of BN_bn2bin only computes sizes. Fail one write on the
 * second pass, after the temporary buffers have been allocated. */
static int wb_fail_write;
static int wb_write_number(mp_int* n, byte* out)
{
    if (wb_fail_write > 0 && --wb_fail_write == 0)
        return WC_NO_ERR_TRACE(MP_VAL);
    return mp_to_unsigned_bin(n, out);
}
#undef mp_to_unsigned_bin
#define mp_to_unsigned_bin(n, out) wb_write_number((n), (out))
#endif

#include <src/ssl.c>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_TLS) && !defined(NO_CERTS) && \
    !defined(NO_RSA) && !defined(NO_WOLFSSL_CLIENT) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)

#ifndef USE_CERT_BUFFERS_2048
    #define USE_CERT_BUFFERS_2048
#endif
#include <wolfssl/certs_test.h>

/* Public loaders always supply the supported object and buffer combinations.
 * Exercise the helper contracts using the same DER fixtures as the API tests. */
static int test_process_buffer(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    const byte* cert = client_cert_der_2048;
    long size = sizeof_client_cert_der_2048;
    int failed = 0;

    if (ProcessBuffer(NULL, cert, size, WOLFSSL_FILETYPE_ASN1, CA_TYPE,
            ssl, NULL, 0, VERIFY, "test certificate") !=
                WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (ProcessBuffer(NULL, cert, size, -1, CA_TYPE,
            ssl, NULL, 0, VERIFY, "test certificate") !=
                WC_NO_ERR_TRACE(WOLFSSL_BAD_FILETYPE))
        failed = 1;
    if (ProcessBuffer(ctx, cert, size, WOLFSSL_FILETYPE_ASN1, CHAIN_CERT_TYPE,
            NULL, NULL, 0, VERIFY, "test certificate") !=
                WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (ProcessBuffer(ctx, cert, size, WOLFSSL_FILETYPE_ASN1, CERT_TYPE,
            NULL, NULL, 0, VERIFY, "test certificate") != WOLFSSL_SUCCESS)
        failed = 1;
    if (ProcessBuffer(ctx, ca_cert_der_2048, sizeof_ca_cert_der_2048,
            WOLFSSL_FILETYPE_ASN1, CA_TYPE, NULL, NULL, 0, VERIFY,
            "test CA") != WOLFSSL_SUCCESS)
        failed = 1;
    if (ProcessBuffer(NULL, cert, size, WOLFSSL_FILETYPE_ASN1, CERT_TYPE,
            ssl, NULL, 0, VERIFY, "test certificate") != WOLFSSL_SUCCESS)
        failed = 1;
    return failed;
}

static int test_decode_key(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    DerBuffer* der = NULL;
    int keyFormat = RSAk;
    int failed = 0;

    if (AllocDer(&der, sizeof_client_key_der_2048, PRIVATEKEY_TYPE, NULL) != 0)
        return 1;
    XMEMCPY(der->buffer, client_key_der_2048, sizeof_client_key_der_2048);
    if (ProcessBufferTryDecode(ctx, NULL, NULL, &keyFormat, NULL,
            PRIVATEKEY_TYPE) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (ProcessBufferTryDecode(ctx, NULL, der, NULL, NULL,
            PRIVATEKEY_TYPE) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (ProcessBufferTryDecode(NULL, NULL, der, &keyFormat, NULL,
            PRIVATEKEY_TYPE) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    if (ProcessBufferTryDecode(ctx, NULL, der, &keyFormat, NULL,
            PRIVATEKEY_TYPE) != 0 || keyFormat != RSAk)
        failed = 1;
    keyFormat = RSAk;
    if (ProcessBufferTryDecode(NULL, ssl, der, &keyFormat, NULL,
            PRIVATEKEY_TYPE) != 0 || keyFormat != RSAk)
        failed = 1;
    FreeDer(&der);
    return failed;
}

#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
static int test_der_credentials(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    static const struct {
        const char* path;
        int format;
        byte keyType;
        int keySize;
        int publicOnly;
    } cases[] = {
        { "certs/client-key.der", RSAk, rsa_sa_algo, 256, 0 },
        { "certs/client-keyPub.der", RSAk, rsa_sa_algo, 256, 1 },
#ifdef HAVE_ECC
        { "certs/ecc-client-key.der", ECDSAk, ecc_dsa_sa_algo, 32, 0 },
        { "certs/ecc-client-keyPub.der", ECDSAk, ecc_dsa_sa_algo, 32, 1 },
#endif
#if defined(HAVE_ED25519) && defined(HAVE_ED25519_KEY_IMPORT)
        { "certs/ed25519/client-ed25519-priv.der", ED25519k, ed25519_sa_algo,
            ED25519_KEY_SIZE, 0 },
        { "certs/ed25519/client-ed25519-key.der", ED25519k, ed25519_sa_algo,
            ED25519_KEY_SIZE, 1 },
#endif
#if defined(HAVE_ED448) && defined(HAVE_ED448_KEY_IMPORT)
        { "certs/ed448/client-ed448-priv.der", ED448k, ed448_sa_algo,
            ED448_KEY_SIZE, 0 },
        { "certs/ed448/client-ed448-key.der", ED448k, ed448_sa_algo,
            ED448_KEY_SIZE, 1 },
#endif
    };
    int savedDev = ssl->devId;
    size_t i;
    int failed = 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        DerBuffer der;
        size_t length = 0;
        int format = cases[i].format;
        int ret;

        XMEMSET(&der, 0, sizeof(der));
        if (wc_FileLoad(cases[i].path, &der.buffer, &length, ctx->heap) != 0) {
            failed = 1;
            break;
        }
        der.length = (word32)length;
        ssl->devId = INVALID_DEVID;
        ret = ProcessBufferTryDecode(NULL, ssl, &der, &format, ssl->heap,
            PRIVATEKEY_TYPE);
        if (cases[i].publicOnly) {
            if (ret >= 0)
                failed = 1;
#ifdef WOLF_PRIVATE_KEY_ID
            /* The device retains the private key and presents its public DER. */
            ssl->devId = 23;
            ret = ProcessBufferTryDecode(NULL, ssl, &der, &format, ssl->heap,
                PRIVATEKEY_TYPE);
            if (ret != 0 || format != cases[i].format ||
                ssl->buffers.keyType != cases[i].keyType ||
                ssl->buffers.keySz != cases[i].keySize)
                failed = 1;
#endif
        }
        else {
            if (ret != 0 || format != cases[i].format ||
                ssl->buffers.keyType != cases[i].keyType ||
                ssl->buffers.keySz != cases[i].keySize)
                failed = 1;
            format = 0;
            if (ProcessBufferTryDecode(ctx, NULL, &der, &format, ctx->heap,
                    PRIVATEKEY_TYPE) != 0 || format != cases[i].format ||
                ctx->privateKeyType != cases[i].keyType ||
                ctx->privateKeySz != cases[i].keySize)
                failed = 1;
        }
        format = -1;
        if (ProcessBufferTryDecode(ctx, NULL, &der, &format, ctx->heap,
                PRIVATEKEY_TYPE) != WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
            failed = 1;
        XFREE(der.buffer, ctx->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (failed) {
            printf("ssl_load white-box: unexpected key result for %s\n",
                cases[i].path);
            break;
        }
    }
    ssl->devId = savedDev;
    return failed;
}
#endif

static int test_copy_chain_entry(WOLFSSL_CTX* ctx)
{
    DerBuffer* der = NULL;
    byte output[sizeof(ca_cert_der_2048) + CERT_HEADER_SZ];
    word32 index = 0;
    int failed = 0;

    if (AllocCopyDer(&der, ca_cert_der_2048, sizeof_ca_cert_der_2048,
            CERT_TYPE, ctx->heap) != 0)
        return 1;
    if (ProcessUserCert(ctx->cm, &der, CERT_TYPE, VERIFY, output, &index,
            sizeof(output) - 1) != WC_NO_ERR_TRACE(BUFFER_E) || index != 0)
        failed = 1;
    if (ProcessUserCert(ctx->cm, &der, CERT_TYPE, VERIFY, output, &index,
            sizeof(output)) != 0 || index != sizeof(output) ||
        XMEMCMP(output + CERT_HEADER_SZ, ca_cert_der_2048,
            sizeof_ca_cert_der_2048) != 0)
        failed = 1;
    FreeDer(&der);
#ifdef OPENSSL_EXTRA
    /* Reject the appended length before inspecting the certificate. */
    if (wolfssl_add_to_chain(&der, 1, ca_cert_der_2048, WOLFSSL_MAX_32BIT,
            ctx->heap) != WOLFSSL_FAILURE || der != NULL)
        failed = 1;
    if (wolfssl_add_to_chain(&der, 1, ca_cert_der_2048,
            sizeof_ca_cert_der_2048, ctx->heap) != WOLFSSL_SUCCESS ||
            der == NULL || der->length != sizeof(output))
        failed = 1;
    FreeDer(&der);
#endif
    return failed;
}

#ifndef NO_WOLFSSL_CM_VERIFY
static int wb_reject_cert(int ok, WOLFSSL_X509_STORE_CTX* store)
{
    (void)ok;
    (void)store;
    return 0;
}
#endif

static int test_cert_type_errors(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    const byte bad[] = { 0x30, 0x00 };
    DerBuffer* der = NULL;
    WOLFSSL_CERT_MANAGER* saved = ctx->cm;
    int ret;
#ifndef NO_WOLFSSL_CM_VERIFY
    VerifyCallback cb = saved->verifyCallback;
#endif

    /* ProcessBuffer screens out non-certificate types before dispatch. */
    if (AllocCopyDer(&der, bad, sizeof(bad), CERT_TYPE, ctx->heap) != 0)
        return 1;
    if (ProcessBufferCertTypes(ctx, ssl, bad, sizeof(bad), der,
            WOLFSSL_FILETYPE_ASN1, CHAIN_CERT_TYPE, VERIFY) !=
            WC_NO_ERR_TRACE(WOLFSSL_BAD_CERTTYPE))
        return 1;

    /* A leaf decode error must survive the absence of a manager. The
     * connection owns the DER after ProcessBufferCertHandleDer. */
    if (AllocCopyDer(&der, bad, sizeof(bad), CERT_TYPE, ctx->heap) != 0)
        return 1;
    ctx->cm = NULL;
    ret = ProcessBufferCertTypes(ctx, ssl, bad, sizeof(bad), der,
        WOLFSSL_FILETYPE_ASN1, CERT_TYPE, VERIFY);
    ctx->cm = saved;
    if (ret != WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
        return 1;
#ifndef NO_WOLFSSL_CM_VERIFY
    if (AllocCopyDer(&der, bad, sizeof(bad), CA_TYPE, ctx->heap) != 0)
        return 1;
    saved->verifyCallback = wb_reject_cert;
    ret = ProcessBufferCertTypes(ctx, ssl, bad, sizeof(bad), der,
        WOLFSSL_FILETYPE_ASN1, CA_TYPE, VERIFY);
    saved->verifyCallback = cb;
    if (ret >= 0)
        return 1;
#endif
    return 0;
}

#if defined(WOLFSSL_ENCRYPTED_KEYS) && !defined(NO_PWDBASED)
static int wb_password(char* pw, int len, int rw, void* arg)
{
    (void)pw;
    (void)len;
    (void)rw;
    *(int*)arg = 1;
    return WC_NO_ERR_TRACE(BAD_FUNC_ARG);
}

static int test_key_password_retry(WOLFSSL_CTX* ctx)
{
    const byte bad[] = { 0x30, 0x00 };
    EncryptedInfo info;
    int called;
    int i;

    XMEMSET(&info, 0, sizeof(info));
    info.passwd_cb = wb_password;
    info.passwd_userdata = &called;
    /* A known algorithm means the PKCS8 header was already handled. */
    for (i = 0; i < 2; i++) {
        DerBuffer* der = NULL;
        int ret;

        if (AllocCopyDer(&der, bad, sizeof(bad), PRIVATEKEY_TYPE,
                ctx->heap) != 0)
            return 1;
        called = 0;
        ret = ProcessBufferPrivateKey(ctx, NULL, der, WOLFSSL_FILETYPE_ASN1,
            &info, ctx->heap, PRIVATEKEY_TYPE, i == 0 ? 0 : RSAk);
        if (ret >= 0 || called != (i == 0) ||
                (called && ret != WC_NO_ERR_TRACE(BAD_FUNC_ARG)))
            return 1;
    }
    return 0;
}
#endif

#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM) && \
    !defined(NO_CODING) && !defined(WOLFSSL_NO_PEM) && defined(WOLFSSL_PEM_TO_DER)
#ifndef NO_WOLFSSL_DIR
static int test_ca_path_flags(WOLFSSL_CTX* ctx)
{
    static const struct {
        const char* file;
        int flags;
        int errors;
        int loaded;
    } cases[] = {
        { "certs/ca-cert.pem", WOLFSSL_LOAD_FLAG_PEM_CA_ONLY, 0, 1 },
        { "certs/ca-cert.der", 0, 1, 0 },
        { "certs/ca-cert.der", WOLFSSL_LOAD_FLAG_PEM_CA_ONLY, 0, 0 },
        { "certs/does-not-exist", WOLFSSL_LOAD_FLAG_PEM_CA_ONLY, 1, 0 },
        { "certs/does-not-exist", WOLFSSL_LOAD_FLAG_IGNORE_ERR, 0, 0 }
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        int errors = 0;
        int loaded = 0;

        (void)wolfssl_ctx_load_path_file(ctx, cases[i].file, VERIFY,
            cases[i].flags, &errors, &loaded);
        if (errors != cases[i].errors || loaded != cases[i].loaded)
            return 1;
    }
    return 0;
}
#endif

static int test_pem_chain_tail(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    static const byte tail[] = "# end of certificate bundle\n";
    EncryptedInfo info;
    byte* pem = NULL;
    byte* chain = NULL;
    size_t pemSz = 0;
    long used = 0;
    int failed = 1;

    if (wc_FileLoad("certs/ca-cert.pem", &pem, &pemSz, ctx->heap) != 0)
        return 1;
    chain = (byte*)XMALLOC(pemSz + sizeof(tail), ctx->heap,
        DYNAMIC_TYPE_TMP_BUFFER);
    if (chain == NULL)
        goto done;
    XMEMCPY(chain, pem, pemSz);
    XMEMCPY(chain + pemSz, tail, sizeof(tail));

    XMEMSET(&info, 0, sizeof(info));
    if (ProcessUserChain(ctx, ssl, tail, sizeof(tail) - 1, WOLFSSL_FILETYPE_PEM,
            CERT_TYPE, &used, &info, VERIFY) !=
            WC_NO_ERR_TRACE(ASN_NO_PEM_HEADER) || used != 0)
        goto done;
    XMEMSET(&info, 0, sizeof(info));
    if (ProcessUserChain(ctx, ssl, chain, (long)(pemSz + sizeof(tail) - 1),
            WOLFSSL_FILETYPE_PEM, CERT_TYPE, &used, &info, VERIFY) != 0 ||
        used != (long)pemSz || ssl->buffers.certChainCnt != 1 ||
        ssl->buffers.certChain == NULL ||
        ssl->buffers.certChain->length != sizeof_ca_cert_der_2048 +
            CERT_HEADER_SZ ||
        XMEMCMP(ssl->buffers.certChain->buffer + CERT_HEADER_SZ,
            ca_cert_der_2048, sizeof_ca_cert_der_2048) != 0)
        goto done;
    failed = 0;
done:
    XFREE(chain, ctx->heap, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(pem, ctx->heap, DYNAMIC_TYPE_TMP_BUFFER);
    return failed;
}

static int test_detect_certificate_file(WOLFSSL_CTX* ctx)
{
    int failed = 0;

    if (ProcessFile(ctx, "./certs/ca-cert.pem", WOLFSSL_FILETYPE_PEM,
            DETECT_CERT_TYPE, NULL, 0, NULL, VERIFY) != WOLFSSL_SUCCESS)
        failed = 1;
    if (ProcessFile(ctx, "./certs/server-key.pem", WOLFSSL_FILETYPE_PEM,
            DETECT_CERT_TYPE, NULL, 0, NULL, VERIFY) !=
                WC_NO_ERR_TRACE(WOLFSSL_BAD_CERTTYPE))
        failed = 1;
    if (ProcessFile(ctx, "./certs/ca-cert.der", WOLFSSL_FILETYPE_ASN1,
            DETECT_CERT_TYPE, NULL, 0, NULL, VERIFY) !=
                WC_NO_ERR_TRACE(WOLFSSL_BAD_CERTTYPE))
        failed = 1;
    if (ProcessFile(ctx, "./certs/ca-cert.der", WOLFSSL_FILETYPE_ASN1,
            CA_TYPE, NULL, 0, NULL, VERIFY) != WOLFSSL_SUCCESS)
        failed = 1;
    if (ProcessFile(ctx, "./certs/does-not-exist", WOLFSSL_FILETYPE_PEM,
            DETECT_CERT_TYPE, NULL, 0, NULL, VERIFY) !=
                WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
        failed = 1;
#ifdef HAVE_CRL
    if (wolfSSL_CTX_EnableCRL(ctx, WOLFSSL_CRL_CHECK) != WOLFSSL_SUCCESS)
        failed = 1;
    else if (ProcessFile(ctx, "./certs/crl/crl.pem", WOLFSSL_FILETYPE_PEM,
            DETECT_CERT_TYPE, NULL, 0, ctx->cm->crl, VERIFY_SKIP_DATE) !=
            WOLFSSL_SUCCESS)
        failed = 1;
#endif
    return failed;
}
#endif

#if defined(WOLFSSL_SYS_CA_CERTS) && !defined(USE_WINDOWS_API) && \
    !defined(__APPLE__) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSL_DIR) && defined(WOLFSSL_PEM_TO_DER)
#ifndef NO_ASN_TIME
static time_t test_system_ca_time(time_t* now)
{
    /* 2026-01-01 UTC, within the bundled external roots' validity. */
    time_t sample = (time_t)1767225600;
    if (now != NULL)
        *now = sample;
    return sample;
}
#endif

static int test_system_ca_search(WOLFSSL_CTX* ctx)
{
    const char* saved[sizeof(systemCaDirs) / sizeof(systemCaDirs[0])];
    byte loaded = 0;
    size_t i;
    int failed = 0;

    if (LoadSystemCaCertsNix(NULL, &loaded) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
        LoadSystemCaCertsNix(ctx, NULL) != WC_NO_ERR_TRACE(WOLFSSL_FAILURE) ||
        wolfSSL_CTX_load_system_CA_certs(NULL) !=
            WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
        failed = 1;

    /* Give every entry a file path so the exhaustive search is independent
     * of the host trust store. A test directory then supplies one success. */
    for (i = 0; i < sizeof(saved) / sizeof(saved[0]); i++) {
        saved[i] = systemCaDirs[i];
        systemCaDirs[i] = "./certs/ca-cert.der";
    }
    if (wolfSSL_CTX_load_system_CA_certs(ctx) !=
        WC_NO_ERR_TRACE(WOLFSSL_BAD_PATH))
        failed = 1;

    systemCaDirs[0] = "./certs/external";
#ifndef NO_ASN_TIME
    (void)wc_SetTimeCb(test_system_ca_time);
#endif
    if (LoadSystemCaCertsNix(ctx, &loaded) != WOLFSSL_SUCCESS || loaded != 1 ||
        wolfSSL_CTX_load_system_CA_certs(ctx) != WOLFSSL_SUCCESS)
        failed = 1;
#ifndef NO_ASN_TIME
    (void)wc_SetTimeCb(NULL);
#endif
    for (i = 0; i < sizeof(saved) / sizeof(saved[0]); i++)
        systemCaDirs[i] = saved[i];
    return failed;
}
#endif

#ifndef WC_STRICT_SIG
static int test_cert_public_key(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    DecodedCert* cert = (DecodedCert*)XMALLOC(sizeof(*cert), ctx->heap,
        DYNAMIC_TYPE_DCERT);
    int failed = 1;

    if (cert == NULL)
        return 1;
    InitDecodedCert(cert, ca_cert_der_2048, sizeof_ca_cert_der_2048, ctx->heap);
    if (DecodeToKey(cert, 0) < 0)
        goto done;

    ProcessBufferCertSetHave(NULL, NULL, cert);
    ProcessBufferCertSetHave(ctx, NULL, cert);
    ProcessBufferCertSetHave(NULL, ssl, cert);
    if (ProcessBufferCertPublicKey(NULL, NULL, cert, 1) !=
        WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        ProcessBufferCertPublicKey(ctx, NULL, cert, 1) != 0 ||
        ProcessBufferCertPublicKey(NULL, ssl, cert, 1) != 0 ||
        !ctx->haveRSA || !ssl->options.haveRSA)
        goto done;
    {
        short saved = ctx->minRsaKeySz;
        ctx->minRsaKeySz = -1;
        failed = ProcessBufferCertPublicKey(ctx, NULL, cert, 1) !=
            WC_NO_ERR_TRACE(RSA_KEY_SIZE_E);
        ctx->minRsaKeySz = saved;
    }
    wb_oversized = 1;
    if (ProcessBufferCertPublicKey(ctx, NULL, cert, 1) !=
            WC_NO_ERR_TRACE(RSA_KEY_SIZE_E))
        failed = 1;
    wb_oversized = 0;

done:
    FreeDecodedCert(cert);
    XFREE(cert, ctx->heap, DYNAMIC_TYPE_DCERT);
    return failed;
}
#endif

#ifndef NO_DH
#ifdef WB_DH_ENCODE
static int test_tmp_dh_errors(WOLFSSL_CTX* ctx, WOLFSSL* ssl)
{
    WOLFSSL_DH* dh = wolfSSL_DH_new();
    int failed = 0;
    int n;

    if (dh == NULL || wolfSSL_DH_LoadDer(dh, dh_key_der_2048,
            sizeof_dh_key_der_2048) != WOLFSSL_SUCCESS) {
        wolfSSL_DH_free(dh);
        return 1;
    }

    /* Each adapter writes p then g. Exercise both failures independently. */
    for (n = 1; n <= 2; n++) {
        wb_fail_write = n;
        if (wolfSSL_CTX_set_tmp_dh(ctx, dh) !=
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR))
            failed = 1;
        wb_fail_write = n;
        if (wolfSSL_set_tmp_dh(ssl, dh) !=
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR))
            failed = 1;
    }
    wb_fail_write = 0;
#if !defined(WOLFSSL_OLD_PRIME_CHECK) && !defined(WC_NO_RNG)
    wb_rng_error = 1;
    if (wolfSSL_CTX_set_tmp_dh(ctx, dh) != WC_NO_ERR_TRACE(RNG_FAILURE_E))
        failed = 1;
    wb_rng_error = 0;
#endif
#ifndef MCDC_FA_UNAVAILABLE
    mcdc_fa_install();
    for (n = 1; n <= 2; n++) {
        mcdc_fa_arm_only(n);
        if (wolfSSL_CTX_set_tmp_dh(ctx, dh) != WC_NO_ERR_TRACE(MEMORY_E))
            failed = 1;
        mcdc_fa_arm_only(n);
        if (wolfSSL_set_tmp_dh(ssl, dh) != WC_NO_ERR_TRACE(MEMORY_E))
            failed = 1;
        /* DER input needs one allocation before the two parameter buffers. */
        mcdc_fa_arm_only(n + 1);
        if (wolfSSL_SetTmpDH_buffer(ssl, dh_key_der_2048,
                sizeof_dh_key_der_2048, WOLFSSL_FILETYPE_ASN1) !=
                WC_NO_ERR_TRACE(MEMORY_E))
            failed = 1;
        mcdc_fa_disarm();
    }
#if defined(WOLFSSL_SMALL_STACK) && !defined(WOLFSSL_OLD_PRIME_CHECK)
    /* The check key is allocated before the RNG is initialized. */
    mcdc_fa_arm_only(3);
    if (wolfSSL_CTX_set_tmp_dh(ctx, dh) != WC_NO_ERR_TRACE(MEMORY_E))
        failed = 1;
    mcdc_fa_disarm();
#endif
    /* Repeat the same load on the server side, first failing the suites
     * allocation after both DH parameter buffers have been copied. */
    {
        Suites* saved = ssl->suites;

        ssl->suites = NULL;
        ssl->options.side = WOLFSSL_SERVER_END;
        mcdc_fa_arm_only(3);
        if (wolfSSL_set_tmp_dh(ssl, dh) != WOLFSSL_FAILURE ||
                ssl->buffers.serverDH_P.buffer != NULL ||
                ssl->buffers.serverDH_G.buffer != NULL)
            failed = 1;
        mcdc_fa_disarm();
        if (wolfSSL_set_tmp_dh(ssl, dh) != WOLFSSL_SUCCESS ||
                ssl->suites == NULL)
            failed = 1;
        XFREE(ssl->suites, ssl->heap, DYNAMIC_TYPE_SUITES);
        ssl->suites = saved;
        ssl->options.side = WOLFSSL_CLIENT_END;
    }
    mcdc_fa_restore();
#endif
    /* The retry reaches the normal client-side and context checks. */
    if (wolfSSL_set_tmp_dh(ssl, dh) != WC_NO_ERR_TRACE(SIDE_ERROR) ||
            wolfSSL_SetTmpDH_buffer(ssl, dh_key_der_2048,
                sizeof_dh_key_der_2048, WOLFSSL_FILETYPE_ASN1) !=
                WC_NO_ERR_TRACE(SIDE_ERROR) ||
            wolfSSL_CTX_set_tmp_dh(ctx, dh) != WOLFSSL_SUCCESS)
        failed = 1;
    wolfSSL_DH_free(dh);
    return failed;
}
#endif

static int test_tmp_dh_helper(WOLFSSL_CTX* ctx)
{
    unsigned char p[1] = { 23 };
    unsigned char g[1] = { 2 };
    word16 min = ctx->minDhKeySz;
    int failed = 0;

    /* Public adapters have already checked pointers before this helper. */
    if (wolfssl_ctx_set_tmp_dh(NULL, p, sizeof(p), g, sizeof(g)) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        wolfssl_ctx_set_tmp_dh(ctx, NULL, sizeof(p), g, sizeof(g)) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        wolfssl_ctx_set_tmp_dh(ctx, p, sizeof(p), NULL, sizeof(g)) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;
    /* The minimum is checked before the helper can retain either pointer. */
    ctx->minDhKeySz = 1;
    if (wolfssl_ctx_set_tmp_dh(ctx, p, 0, g, sizeof(g)) !=
        WC_NO_ERR_TRACE(DH_KEY_SIZE_E))
        failed = 1;
    ctx->minDhKeySz = min;
    return failed;
}
#endif

int main(void)
{
    WOLFSSL_CTX* ctx;
    WOLFSSL* ssl;
    int failed = 1;

    if (wolfSSL_Init() != WOLFSSL_SUCCESS)
        return 1;
    ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    if (ssl != NULL) {
        failed = test_process_buffer(ctx, ssl);
        failed |= test_decode_key(ctx, ssl);
#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM)
        failed |= test_der_credentials(ctx, ssl);
#endif
#ifndef WC_STRICT_SIG
        failed |= test_cert_public_key(ctx, ssl);
#endif
#if defined(WOLFSSL_SYS_CA_CERTS) && !defined(USE_WINDOWS_API) && \
    !defined(__APPLE__) && !defined(NO_FILESYSTEM) && \
    !defined(NO_WOLFSSL_DIR) && defined(WOLFSSL_PEM_TO_DER)
        failed |= test_system_ca_search(ctx);
#endif
        failed |= test_copy_chain_entry(ctx);
        failed |= test_cert_type_errors(ctx, ssl);
#if defined(WOLFSSL_ENCRYPTED_KEYS) && !defined(NO_PWDBASED)
        failed |= test_key_password_retry(ctx);
#endif
#if !defined(NO_FILESYSTEM) && !defined(NO_STDIO_FILESYSTEM) && \
    !defined(NO_CODING) && !defined(WOLFSSL_NO_PEM) && defined(WOLFSSL_PEM_TO_DER)
        failed |= test_detect_certificate_file(ctx);
        failed |= test_pem_chain_tail(ctx, ssl);
#ifndef NO_WOLFSSL_DIR
        failed |= test_ca_path_flags(ctx);
#endif
#endif
#ifndef NO_DH
        failed |= test_tmp_dh_helper(ctx);
#ifdef WB_DH_ENCODE
        failed |= test_tmp_dh_errors(ctx, ssl);
#endif
#endif
    }

    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    wolfSSL_Cleanup();
    if (failed)
        puts("ssl_load white-box: unexpected certificate or key result");
    return failed;
}
#else
int main(void)
{
    return 0;
}
#endif
