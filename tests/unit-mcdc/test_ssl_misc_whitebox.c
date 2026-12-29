/* test_ssl_misc_whitebox.c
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
#include <wolfssl/wolfcrypt/wc_port.h>

#if defined(__linux__) && !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && \
    !defined(NO_FILESYSTEM) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)

#include <stdio.h>
#include <limits.h>
#include <wolfssl/internal.h>

static int failSeek = -1;
static int shortRead;

static int test_fseek(FILE* file, long offset, int whence)
{
    if (whence == failSeek)
        return -1;
    return fseek(file, offset, whence);
}

static size_t test_fread(void* buf, size_t size, size_t count, FILE* file)
{
    if (shortRead && count > 0)
        count--;
    return fread(buf, size, count, file);
}

#undef XFSEEK
#undef XFREAD
#define XFSEEK test_fseek
#define XFREAD test_fread
/* Limit the overrides to the selected operation. All other calls
 * delegate to the linked implementations. */
#ifndef NO_TLS
static WOLFSSL* wb_writer;
static int wb_written;
#define SendData(s, d, n) ((s) == wb_writer ? wb_written : SendData(s, d, n))
static int wb_reply;
#define ProcessReply(s) ((s) == wb_writer ? wb_reply : ProcessReply(s))
#define SendBuffered(s) ((s) == wb_writer ? WANT_WRITE : SendBuffered(s))
#endif
#if defined(WOLFSSL_REFCNT_ERROR_RETURN) && defined(OPENSSL_EXTRA) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT)
#define WB_STORE_REF
static wolfSSL_Ref* wb_fail_ref;
#undef wolfSSL_RefInc
#define wolfSSL_RefInc(r, e) do {                       \
    if ((r) == wb_fail_ref)                             \
        *(e) = BAD_MUTEX_E;                             \
    else                                                \
        wolfSSL_RefWithMutexInc((r), (e));              \
} while (0)
#endif
#if defined(OPENSSL_EXTRA) && defined(HAVE_ECC) && \
    defined(HAVE_SUPPORTED_CURVES) && !defined(WOLFSSL_OLD_SET_CURVES_LIST) && \
    !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT) && !defined(NO_ECC256)
#define WB_GROUP_FAILURE
static int wb_groups_error;
#define wolfSSL_set_groups(s, g, n) \
    (wb_groups_error ? WOLFSSL_FAILURE : wolfSSL_set_groups(s, g, n))
#define wolfSSL_CTX_set_groups(c, g, n) \
    (wb_groups_error ? WOLFSSL_FAILURE : wolfSSL_CTX_set_groups(c, g, n))
#endif
#include <src/ssl.c>
#undef SendData
#undef ProcessReply
#undef SendBuffered
#ifdef WB_STORE_REF
#undef wolfSSL_RefInc
#define wolfSSL_RefInc wolfSSL_RefWithMutexInc
#endif
#undef wolfSSL_set_groups
#undef wolfSSL_CTX_set_groups

#ifndef NO_TLS
static int wb_io_limits(void)
{
    static WOLFSSL ssl;
    byte msg[] = {1, 2};
    bufferStatic* in = &ssl.buffers.inputBuffer;
    byte buf[2];
    size_t written;
    int failed = 0;

    in->buffer = buf;
#if INT_MAX == 2147483647
    /* Both unsigned subtractions fit word32. Check the subsequent
     * conversion of the occupied and free lengths separately. */
    in->bufferSize = (word32)INT_MAX + 1U;
    in->length = in->bufferSize;
    if (wolfSSL_inject(&ssl, msg, 1) != WC_NO_ERR_TRACE(BUFFER_ERROR))
        return 1;
    in->length = 0;
    if (wolfSSL_inject(&ssl, msg, 1) != WC_NO_ERR_TRACE(BUFFER_ERROR))
        return 1;
#endif
    in->bufferSize = sizeof(buf);
    if (wolfSSL_inject(&ssl, msg, 1) != WOLFSSL_SUCCESS || buf[0] != msg[0])
        return 1;
    in->buffer = NULL;

    wb_writer = &ssl;
    wb_written = 1;
    if (wolfSSL_write_ex(&ssl, msg, 2, &written) != 0 || written != 1)
        failed = 1;
    if (wolfSSL_write_ex(&ssl, msg, 1, &written) != 1 || written != 1)
        failed = 1;
    ssl.options.partialWrite = 1;
    if (wolfSSL_write_ex(&ssl, msg, 2, &written) != 1 || written != 1)
        failed = 1;
    /* A pending write can be resumed. Only flush an actual buffered alert. */
    {
        int result = WOLFSSL_SUCCESS;
        ssl.error = WANT_WRITE;
        if (wolfssl_handshake_failed(&ssl) ||
                wolfssl_shutdown_flush_alert(&ssl, &result) != 0)
            failed = 1;
        ssl.buffers.outputBuffer.length = 1;
        if (wolfssl_shutdown_flush_alert(&ssl, &result) != 1 ||
                result != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR))
            failed = 1;
        ssl.buffers.outputBuffer.length = 0;
        ssl.error = VERSION_ERROR;
        if (!wolfssl_handshake_failed(&ssl))
            failed = 1;
        ssl.error = 0;
        wb_reply = APP_DATA_READY;
        if (wolfssl_shutdown_recv_close_notify(&ssl) !=
                WOLFSSL_SHUTDOWN_NOT_DONE)
            failed = 1;
        wb_reply = VERSION_ERROR;
        if (wolfssl_shutdown_recv_close_notify(&ssl) !=
                WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
                ssl.error != WC_NO_ERR_TRACE(VERSION_ERROR))
            failed = 1;
    }
    wb_writer = NULL;
    if (wolfSSL_get_shutdown(&ssl) != 0)
        failed = 1;
    ssl.options.connReset = 1;
    if (wolfSSL_get_shutdown(&ssl) != WOLFSSL_RECEIVED_SHUTDOWN)
        failed = 1;
    return failed;
}

#endif /* !NO_TLS */

static int wb_cert_arguments(void)
{
#ifdef HAVE_RPK
    {
        RpkConfig cfg;
        XMEMSET(&cfg, 0, sizeof(cfg));
        if (set_cert_type(NULL, 1, NULL, 0) != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
                set_cert_type(&cfg, 1, NULL, 0) != 1)
            return 1;
#ifndef NO_SHA256
        {
            const byte data = 1;
            if (rpk_add_expected(NULL, &data, 1) !=
                    WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
                    rpk_add_expected(&cfg, &data, 1) != 0)
                return 1;
        }
#endif
    }
#endif
#ifdef SESSION_CERTS
    {
        static WOLFSSL_X509 cert;
        const byte der[] = {0, 0};
        int bad = WC_NO_ERR_TRACE(BAD_FUNC_ARG);

        if (DecodeToX509(NULL, der, sizeof(der), NULL) != bad ||
            DecodeToX509(&cert, NULL, sizeof(der), NULL) != bad ||
            DecodeToX509(&cert, der, sizeof(der), NULL) >= 0)
            return 1;
    }
#endif
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_ALL)
    {
        static WOLFSSL_CTX ctx;
        static DerBuffer chain;
        WOLF_STACK_OF(X509)* list = NULL;
        byte data[] = {0};

        ctx.certChain = &chain;
        chain.buffer = data;
        if (wolfSSL_CTX_get_extra_chain_certs(&ctx, &list) !=
                WOLFSSL_SUCCESS || list != NULL)
            return 1;
        chain.length = 1; /* incomplete length prefix */
        if (wolfSSL_CTX_get_extra_chain_certs(&ctx, &list) !=
                WOLFSSL_FAILURE || list != NULL)
            return 1;
        ctx.certChain = NULL;
        chain.buffer = NULL;
    }
#endif
    return 0;
}

#if defined(OPENSSL_EXTRA) && !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT)
#if defined(WB_STORE_REF) && !defined(NO_RSA) && !defined(NO_SHA256)
static int wb_chain_reference(WOLFSSL_CTX* ctx)
{
    WOLFSSL_X509* cert = wolfSSL_X509_load_certificate_file(
        "./certs/ca-cert.der", WOLFSSL_FILETYPE_ASN1);
    int failed = 1;
    if (cert == NULL)
        return 1;
    /* The first certificate is installed on the context. Subsequent
     * additions take a reference for the chain. */
    if (wolfSSL_CTX_add1_chain_cert(ctx, cert) == 1) {
        wb_fail_ref = &cert->ref;
        if (wolfSSL_CTX_add1_chain_cert(ctx, cert) == 0 &&
                ctx->certChainCnt == 0) {
            wb_fail_ref = NULL;
            if (wolfSSL_CTX_add1_chain_cert(ctx, cert) == 1 &&
                    ctx->certChainCnt == 1)
                failed = 0;
        }
    }
    wb_fail_ref = NULL;
    wolfSSL_X509_free(cert);
    return failed;
}
#endif

static int wb_store_groups(void)
{
    WOLFSSL_CTX* ctx = wolfSSL_CTX_new(wolfSSLv23_client_method());
    WOLFSSL* ssl = ctx != NULL ? wolfSSL_new(ctx) : NULL;
    WOLFSSL_X509_STORE* store = wolfSSL_X509_STORE_new();
    int failed = 1;
    if (ssl == NULL || store == NULL)
        goto done;
#if defined(HAVE_RENEGOTIATION_INDICATION) && \
    defined(BUILD_TLS_AES_128_GCM_SHA256)
    /* Both views must omit the signaling value before the real suite. */
    if (AllocateSuites(ssl) != 0)
        goto done;
    ssl->suites->suites[0] = CIPHER_BYTE;
    ssl->suites->suites[1] = TLS_EMPTY_RENEGOTIATION_INFO_SCSV;
    ssl->suites->suites[2] = TLS13_BYTE;
    ssl->suites->suites[3] = TLS_AES_128_GCM_SHA256;
    ssl->suites->suiteSz = 4;
    if (wolfSSL_sk_SSL_CIPHER_num(wolfSSL_get_ciphers_compat(ssl)) != 1 ||
            wolfSSL_get_cipher_list_compat(ssl, 0) == NULL ||
            wolfSSL_get_cipher_list_compat(ssl, 1) != NULL)
        goto done;
#endif
#ifdef WB_STORE_REF
    wb_fail_ref = &store->ref;
    if (wolfSSL_set1_verify_cert_store(ssl, store) != 0 ||
            ssl->x509_store_pt != NULL)
        goto done;
    wb_fail_ref = NULL;
#endif
    if (wolfSSL_set1_verify_cert_store(ssl, store) != 1 ||
            ssl->x509_store_pt != store ||
            wolfSSL_set1_verify_cert_store(ssl, NULL) != 1 ||
            ssl->x509_store_pt != NULL)
        goto done;
    if (wolfSSL_set0_verify_cert_store(ssl, store) != 1)
        goto done;
    store = NULL; /* set0 transferred ownership */
#if defined(WB_STORE_REF) && !defined(NO_RSA) && !defined(NO_SHA256)
    if (wb_chain_reference(ctx))
        goto done;
#endif
#ifdef WB_GROUP_FAILURE
    wb_groups_error = 1;
    if (set_curves_list(NULL, NULL, "P-256", 1) != WOLFSSL_SUCCESS ||
            set_curves_list(ssl, NULL, "P-256", 1) != WOLFSSL_FAILURE ||
            set_curves_list(NULL, ctx, "P-256", 1) != WOLFSSL_FAILURE)
        goto done;
    wb_groups_error = 0;
    if (set_curves_list(ssl, NULL, "P-256", 1) != WOLFSSL_SUCCESS ||
            set_curves_list(NULL, ctx, "P-256", 1) != WOLFSSL_SUCCESS)
        goto done;
    ssl->options.handShakeDone = 1;
    ssl->specs.kea = ecdhe_psk_kea;
    ssl->ecdhCurveOID = 0;
    if (wolfSSL_get_negotiated_group(ssl) != 0)
        goto done;
    ssl->ecdhCurveOID = ECC_SECP256R1_OID;
    if (wolfSSL_get_negotiated_group(ssl) != WC_NID_X9_62_prime256v1)
        goto done;
    ssl->specs.kea = 0;
    if (wolfSSL_get_negotiated_group(ssl) != 0)
        goto done;
#endif
    failed = 0;
done:
#ifdef WB_GROUP_FAILURE
    wb_groups_error = 0;
#endif
#ifdef WB_STORE_REF
    wb_fail_ref = NULL;
#endif
    wolfSSL_X509_STORE_free(store);
    wolfSSL_free(ssl);
    wolfSSL_CTX_free(ctx);
    return failed;
}
#endif

#if defined(OPENSSL_EXTRA) && !defined(NO_BIO)
static int wb_chunk_read(const char* path, long size)
{
    WOLFSSL_BIO* bio = wolfSSL_BIO_new_file(path, "rb");
    char* data = NULL;
    int failed = 0;
    const int readError = -2;

    if (bio == NULL)
        return 1;
    if (wolfssl_read_bio_file(bio, &data) != size || data == NULL)
        failed = 1;
    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    data = NULL;
    if (wolfssl_read_bio_file(bio, &data) != 0 || data != NULL)
        failed = 1;
    wolfSSL_BIO_free(bio);

    /* Unlike file EOF, memory BIO exhaustion can report an error.
     * A failing read after a partial chunk must discard the prefix. */
    bio = wolfSSL_BIO_new_mem_buf("data", 4);
    if (bio == NULL)
        return 1;
    wolfSSL_BIO_set_mem_eof_return(bio, readError);
    if (wolfssl_read_bio_file(bio, &data) != readError || data != NULL)
        failed = 1;
    XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    wolfSSL_BIO_free(bio);
    return failed;
}
#endif

int main(void)
{
    static const char path[] = "./certs/ca-cert.der";
    FILE* file = fopen(path, "rb");
    StaticBuffer content;
#ifndef WOLFSSL_SMALL_STACK
    byte buffer[256];
#endif
    long size = 0;
    int failed = 0;

    if (file == NULL)
        return 1;
#ifndef NO_TLS
    if (wb_io_limits()) {
        puts("I/O boundary check failed");
        failed = 1;
    }
#endif
    if (wb_cert_arguments()) {
        puts("certificate boundary check failed");
        failed = 1;
    }
#if defined(OPENSSL_EXTRA) && !defined(NO_TLS) && !defined(NO_WOLFSSL_CLIENT)
    if (wb_store_groups()) {
        puts("certificate store or group selection failed");
        failed = 1;
    }
#endif
    if (wolfssl_file_len(NULL, &size) != WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
        failed = 1;
    if (wolfssl_file_len(file, &size) != 0 || size <= 0 || ftell(file) != 0)
        failed = 1;

#if defined(OPENSSL_EXTRA) || defined(PERSIST_CERT_CACHE)
    {
        char* data = NULL;
        int len = 0;

        if (wolfssl_read_file(NULL, &data, &len) !=
                WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
            failed = 1;
        shortRead = 1;
        if (wolfssl_read_file(file, &data, &len) !=
                WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE) || data != NULL || len != 0)
            failed = 1;
        shortRead = 0;
        rewind(file);
        if (wolfssl_read_file(file, &data, &len) != 0 || data == NULL ||
                len != size)
            failed = 1;
        XFREE(data, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        rewind(file);
    }
#endif
#if defined(OPENSSL_EXTRA) && !defined(NO_BIO)
    failed |= wb_chunk_read(path, size);
#endif

    failSeek = SEEK_END;
    if (wolfssl_file_len(file, &size) != WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
        failed = 1;
    failSeek = SEEK_SET;
    if (wolfssl_file_len(file, &size) != WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
        failed = 1;
    failSeek = -1;
    fclose(file);

#ifdef WOLFSSL_SMALL_STACK
    static_buffer_init(&content);
#else
    static_buffer_init(&content, buffer, (word32)sizeof(buffer));
#endif
    if (wolfssl_read_file_static(NULL, &content, NULL, DYNAMIC_TYPE_FILE,
            &size) != WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
        failed = 1;
    if (wolfssl_read_file_static("./certs/no-such-file.der", &content, NULL,
            DYNAMIC_TYPE_FILE, &size) != WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
        failed = 1;
    if (wolfssl_read_file_static(path, &content, NULL, DYNAMIC_TYPE_FILE,
            &size) != 0 || size <= 0)
        failed = 1;
    static_buffer_free(&content, NULL, DYNAMIC_TYPE_FILE);

#ifdef WOLFSSL_SMALL_STACK
    static_buffer_init(&content);
#else
    static_buffer_init(&content, buffer, (word32)sizeof(buffer));
#endif
    shortRead = 1;
    if (wolfssl_read_file_static(path, &content, NULL, DYNAMIC_TYPE_FILE,
            &size) != WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
        failed = 1;
    shortRead = 0;
    static_buffer_free(&content, NULL, DYNAMIC_TYPE_FILE);

    if (failed)
        puts("ssl_misc white-box: unexpected file I/O result");
    return failed;
}

#else
int main(void)
{
    return 0;
}
#endif
