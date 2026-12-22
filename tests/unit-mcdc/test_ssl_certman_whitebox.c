/* test_ssl_certman_whitebox.c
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
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA
 */

/* GetCAByName() walks the CertManager's CA hash table:
 *
 *     while (signers && ret == NULL) {
 *         if (XMEMCMP(hash, signers->subjectNameHash, ...) == 0)
 *             ret = signers;
 *         signers = signers->next;
 *     }
 *
 * The second operand is false only when a match was just assigned AND the
 * bucket still has an entry after it, so the loop condition gets re-evaluated
 * with ret set. If the match is the last entry in its bucket -- or the only
 * one -- signers goes NULL and the first operand short-circuits instead.
 *
 * That makes the operand a property of CA-table occupancy rather than of any
 * test: it needs two CAs that hash to the same row of CA_TABLE_SIZE, and the
 * lookup has to ask for the one that is not at the tail. Which certificates a
 * suite happens to load, and the order they were added in, decide whether that
 * ever happens. It is why this single condition was covered on one machine and
 * not on another from the same tree, the same tests and the same certificates
 * -- the 2026-09-05 and 2026-09-06 sweeps measured 49/113 where this host
 * measured 50/113, and the difference was exactly this line.
 *
 * Rather than leave it to whichever CAs a run happens to load, the bucket is
 * built here. GetCAByName reads only subjectNameHash and next and takes
 * cm->caLock, so two zeroed Signers linked head-to-tail are a complete and
 * safe fixture -- nothing else in either object is ever dereferenced. They
 * live on the stack, so the row is detached again before the CertManager is
 * freed; leaving them linked would send the teardown walking into this frame.
 *
 * Rules, as for the sibling drivers:
 *   - options.h FIRST, or the smoke build compiles this with the feature
 *     macros undefined and it silently becomes a no-op that still exits 0.
 */

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#include <wolfssl/wolfcrypt/wc_port.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && !defined(NO_SKID) && \
    !defined(NO_TLS) && !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#include <wolfssl/wolfcrypt/asn.h>
#if defined(__linux__) && !defined(NO_FILESYSTEM) && \
    !defined(NO_STDIO_FILESYSTEM) && (!defined(NO_WOLFSSL_CLIENT) || \
    !defined(WOLFSSL_NO_CLIENT_AUTH) || defined(OPENSSL_EXTRA))
    #define WB_CA_FILE
    static int wb_short_read;
    static size_t wb_read(void* buf, size_t size, size_t count, XFILE file)
    {
        if (wb_short_read && count > 0)
            count--;
        return XFREAD(buf, size, count, file);
    }
    #undef XFREAD
    #define XFREAD wb_read
#endif

#ifdef WOLFSSL_AKID_NAME
static int wb_hash_failure;
static int wb_hash_id(const byte* data, word32 len, byte* hash)
{
    if (wb_hash_failure > 0 && --wb_hash_failure == 0)
        return WC_NO_ERR_TRACE(WC_HW_E);
    return CalcHashId(data, len, hash);
}
#define CalcHashId wb_hash_id
#define WB_CA_HASH
#endif

#if defined(HAVE_CRL) && !defined(NO_RSA) && !defined(NO_WOLFSSL_CM_VERIFY) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
#include <wolfssl/crl.h>
static int wb_crl_error;
static int wb_check_crl(WOLFSSL_CERT_MANAGER* cm, WOLFSSL_CRL* crl,
    DecodedCert* cert, Signer* extraCa)
{
    if (wb_crl_error)
        return WC_NO_ERR_TRACE(BAD_MUTEX_E);
    return CheckCertCRLFromCm(cm, crl, cert, extraCa);
}
#define CheckCertCRLFromCm wb_check_crl
#define WB_CRL_ERRORS
#endif
#endif

#if defined(WOLFSSL_PTHREADS) && !defined(SINGLE_THREADED) && \
    !defined(NO_CERTS) && !defined(NO_SKID) && !defined(NO_TLS) && \
    !defined(WOLFCRYPT_ONLY) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    #define WB_CERTMAN_MUTEX_ERRORS
    static int wb_init_mutex(wolfSSL_Mutex* mutex);
    static int wb_lock_mutex(wolfSSL_Mutex* mutex);
    #define wc_InitMutex(mutex) wb_init_mutex(mutex)
    #define wc_LockMutex(mutex) wb_lock_mutex(mutex)
#endif
#include <src/ssl.c>
#ifdef WB_CA_HASH
    #undef CalcHashId
#endif
#ifdef WB_CRL_ERRORS
    #undef CheckCertCRLFromCm
#endif
#ifdef WB_CERTMAN_MUTEX_ERRORS
    #undef wc_InitMutex
    #undef wc_LockMutex
#endif
#include "mcdc_fault_alloc.h"

#include <stdio.h>
#include <string.h>

#if !defined(WOLFCRYPT_ONLY) && !defined(NO_CERTS) && !defined(NO_SKID)

static int g_checks;

#ifdef WB_CERTMAN_MUTEX_ERRORS
static int wb_fail_next_init;
static wolfSSL_Mutex* wb_failed_lock;
static int wb_locks_before_failure;

static int wb_init_mutex(wolfSSL_Mutex* mutex)
{
    if (wb_fail_next_init) {
        wb_fail_next_init = 0;
        return BAD_MUTEX_E;
    }
    return wc_InitMutex(mutex);
}

static int wb_lock_mutex(wolfSSL_Mutex* mutex)
{
    if (mutex == wb_failed_lock) {
        if (wb_locks_before_failure == 0)
            return WC_NO_ERR_TRACE(BAD_MUTEX_E);
        wb_locks_before_failure--;
    }
    return wc_LockMutex(mutex);
}

static int wb_certman_mutex_errors(WOLFSSL_CERT_MANAGER* cm)
{
    WOLFSSL_CERT_MANAGER* failedCm;
    int failed = 0;

    wb_fail_next_init = 1;
    failedCm = wolfSSL_CertManagerNew();
    if (failedCm != NULL || wb_fail_next_init != 0)
        failed = 1;
    wb_fail_next_init = 0;
    wolfSSL_CertManagerFree(failedCm);

    wb_failed_lock = &cm->caLock;
    if (wolfSSL_CertManagerUnloadCAs(cm) != WC_NO_ERR_TRACE(BAD_MUTEX_E) ||
        wolfSSL_CertManagerUnloadTypeCerts(cm,
            WOLFSSL_USER_CA) != WC_NO_ERR_TRACE(BAD_MUTEX_E))
        failed = 1;
    wb_failed_lock = NULL;

    if (wolfSSL_CertManagerUnloadCAs(NULL) != WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        wolfSSL_CertManagerUnloadTypeCerts(NULL, WOLFSSL_USER_CA) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        wolfSSL_CertManagerUnloadCAs(cm) != WOLFSSL_SUCCESS ||
        wolfSSL_CertManagerUnloadTypeCerts(cm, WOLFSSL_USER_CA) !=
            WOLFSSL_SUCCESS)
        failed = 1;
    return failed;
}
#endif

#if !defined(NO_RSA) && !defined(NO_TLS) && \
    !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
#ifndef USE_CERT_BUFFERS_2048
    #define USE_CERT_BUFFERS_2048
#endif
#include <wolfssl/certs_test.h>

#ifdef WB_CRL_ERRORS
/* The public verification wrapper merges the two results. Check the
 * separate outputs used by the internal caller for a prior CRL verdict,
 * a missing list, and a failure inside CRL processing. */
static int wb_crl_results(WOLFSSL_CERT_MANAGER* cm)
{
    const int format = WOLFSSL_FILETYPE_ASN1;
    const int verdict[] = { 0, WC_NO_ERR_TRACE(CRL_MISSING),
        WC_NO_ERR_TRACE(CRL_CERT_REVOKED), WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR) };
    const byte* cert = server_cert_der_2048;
    long len = sizeof_server_cert_der_2048;
    int crlErr;
    int ret;
    int failed = 0;
    size_t i;

    if (wolfSSL_CertManagerDisableCRL(cm) != WOLFSSL_SUCCESS ||
            wolfSSL_CertManagerLoadCABuffer(cm, ca_cert_der_2048,
                sizeof_ca_cert_der_2048, format) != WOLFSSL_SUCCESS)
        return 1;
    for (i = 0; i < XELEM_CNT(verdict); i++) {
        ret = CM_VerifyBuffer_ex(cm, cert, NULL, len, format, verdict[i],
            &crlErr);
        if (ret != WOLFSSL_SUCCESS || crlErr != verdict[i]) {
            printf("prior CRL result %d produced %d, %d\n", verdict[i],
                ret, crlErr);
            failed = 1;
        }
    }
    if (wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK) != WOLFSSL_SUCCESS)
        return 1;
    ret = CM_VerifyBuffer_ex(cm, cert, NULL, len, format, 0, &crlErr);
    if (ret != WOLFSSL_SUCCESS || crlErr != WC_NO_ERR_TRACE(CRL_MISSING)) {
        printf("missing CRL produced %d, %d\n", ret, crlErr);
        failed = 1;
    }
    wb_crl_error = 1;
    ret = CM_VerifyBuffer_ex(cm, cert, NULL, len, format, 0, &crlErr);
    if (ret != WC_NO_ERR_TRACE(BAD_MUTEX_E) || crlErr != 0) {
        printf("CRL lock error produced %d, %d\n", ret, crlErr);
        failed = 1;
    }
    wb_crl_error = 0;
    if (wolfSSL_CertManagerDisableCRL(cm) != WOLFSSL_SUCCESS ||
            wolfSSL_CertManagerUnloadCAs(cm) != WOLFSSL_SUCCESS)
        failed = 1;
    return failed;
}
#endif

static int wb_certman_alloc_errors(WOLFSSL_CERT_MANAGER* cm)
{
    const byte* cert = ca_cert_der_2048;
    long length = sizeof_ca_cert_der_2048;
    WOLFSSL_CERT_MANAGER* failedCm;
    int ret;
    int failed = 0;

    mcdc_fa_install();
    mcdc_fa_arm_only(1);
    failedCm = wolfSSL_CertManagerNew();
    mcdc_fa_restore();
    if (failedCm != NULL)
        failed = 1;
    wolfSSL_CertManagerFree(failedCm);

    mcdc_fa_install();
    mcdc_fa_arm_only(1);
    ret = wolfSSL_CertManagerLoadCABuffer(cm, cert, length,
        WOLFSSL_FILETYPE_ASN1);
    mcdc_fa_restore();

    if (ret != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
        wolfSSL_CertManagerLoadCABuffer(NULL, cert, length,
            WOLFSSL_FILETYPE_ASN1) != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) ||
        wolfSSL_CertManagerLoadCABuffer(cm, cert, length,
            WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
        wolfSSL_CertManagerUnloadCAs(cm) != WOLFSSL_SUCCESS)
        failed = 1;
    return failed;
}
#endif

#if defined(HAVE_CRL) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_crl_enable_failures(WOLFSSL_CERT_MANAGER* cm)
{
    static const byte der[] = {0x30, 0};
    int ret, failed = 0;

    if (wolfSSL_CertManagerLoadCRLBuffer(cm, NULL, sizeof(der),
            WOLFSSL_FILETYPE_ASN1) != WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;

    /* Fail before any of the loaders opens a file or decodes a CRL. */
    mcdc_fa_install();
    mcdc_fa_arm_only(1);
    ret = wolfSSL_CertManagerLoadCRLBuffer(cm, der, sizeof(der),
        WOLFSSL_FILETYPE_ASN1);
    mcdc_fa_restore();
    if (ret != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) || cm->crl != NULL)
        failed = 1;

    /* With allocation restored the loader reaches decoding. An empty DER
     * sequence is rejected there, and the initialized CRL store remains. */
    ret = wolfSSL_CertManagerLoadCRLBuffer(cm, der, sizeof(der),
        WOLFSSL_FILETYPE_ASN1);
    if (ret >= 0 || cm->crl == NULL)
        failed = 1;
    if (wolfSSL_CertManagerLoadCRLBuffer(cm, der, sizeof(der),
            WOLFSSL_FILETYPE_ASN1) >= 0)
        failed = 1;
    if (wolfSSL_CertManagerFreeCRL(cm) != WOLFSSL_SUCCESS)
        failed = 1;
#ifndef NO_FILESYSTEM
    if (wolfSSL_CertManagerLoadCRL(cm, NULL, WOLFSSL_FILETYPE_PEM, 0) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG) ||
        wolfSSL_CertManagerLoadCRLFile(cm, NULL, WOLFSSL_FILETYPE_PEM) !=
            WC_NO_ERR_TRACE(BAD_FUNC_ARG))
        failed = 1;

    mcdc_fa_install();
    mcdc_fa_arm_only(1);
    ret = wolfSSL_CertManagerLoadCRL(cm, "./certs/crl",
        WOLFSSL_FILETYPE_PEM, 0);
    mcdc_fa_restore();
    if (ret != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) || cm->crl != NULL)
        failed = 1;
    (void)wolfSSL_CertManagerLoadCRL(cm, "./certs/crl",
        WOLFSSL_FILETYPE_PEM, 0);
    if (cm->crl == NULL)
        failed = 1;
    else {
        (void)wolfSSL_CertManagerLoadCRL(cm, "./certs/no-such-directory",
            WOLFSSL_FILETYPE_PEM, 0);
    }
    if (wolfSSL_CertManagerFreeCRL(cm) != WOLFSSL_SUCCESS)
        failed = 1;

    mcdc_fa_install();
    mcdc_fa_arm_only(1);
    ret = wolfSSL_CertManagerLoadCRLFile(cm, "./certs/crl/crl.pem",
        WOLFSSL_FILETYPE_PEM);
    mcdc_fa_restore();
    if (ret != WC_NO_ERR_TRACE(WOLFSSL_FATAL_ERROR) || cm->crl != NULL)
        failed = 1;
    ret = wolfSSL_CertManagerLoadCRLFile(cm, "./certs/no-such-crl.pem",
        WOLFSSL_FILETYPE_PEM);
    if (ret >= 0 || cm->crl == NULL)
        failed = 1;
    if (wolfSSL_CertManagerLoadCRLFile(cm, "./certs/no-such-crl.pem",
            WOLFSSL_FILETYPE_PEM) != WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
        failed = 1;
    if (wolfSSL_CertManagerFreeCRL(cm) != WOLFSSL_SUCCESS)
        failed = 1;
#endif
    return failed;
}
#endif

#if defined(HAVE_OCSP) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
static int wb_ca_by_key_hash(WOLFSSL_CERT_MANAGER* cm)
{
    byte hash[KEYID_SIZE];
    Signer direct;
    Signer fallback;
    int failed = 0;

    XMEMSET(hash, 0, sizeof(hash));
    XMEMSET(&direct, 0, sizeof(direct));
    XMEMSET(&fallback, 0, sizeof(fallback));
    XMEMCPY(direct.subjectKeyIdHash, hash, sizeof(hash));
    XMEMCPY(direct.subjectKeyHash, hash, sizeof(hash));
    XMEMCPY(fallback.subjectKeyHash, hash, sizeof(hash));

    if (GetCAByKeyHash(NULL, hash) != NULL ||
            GetCAByKeyHash(cm, NULL) != NULL ||
            GetCAByKeyHash(cm, hash) != NULL)
        failed = 1;

    cm->caTable[HashSigner(hash)] = &direct;
    if (GetCAByKeyHash(cm, hash) != &direct)
        failed = 1;

#ifdef WB_CERTMAN_MUTEX_ERRORS
    /* A matching subject key ID with a different public-key hash requires
     * a second lookup. A lock failure on that lookup must return NULL. */
    direct.subjectKeyHash[0] = 1;
    wb_locks_before_failure = 1;
    wb_failed_lock = &cm->caLock;
    if (GetCAByKeyHash(cm, hash) != NULL || wb_locks_before_failure != 0)
        failed = 1;
    wb_failed_lock = NULL;
    wb_locks_before_failure = 0;
#endif

    /* A signer can be found through its public-key hash when its subject
     * key identifier differs. */
    direct.subjectKeyIdHash[0] = 1;
    direct.subjectKeyHash[0] = 1;
    fallback.subjectKeyIdHash[0] = 2;
    direct.next = &fallback;
    if (GetCAByKeyHash(cm, hash) != &fallback)
        failed = 1;

    cm->caTable[HashSigner(hash)] = NULL;
    return failed;
}
#endif

#if defined(WOLFSSL_CERT_GEN) && defined(WOLFSSL_PEM_TO_DER) && \
    !defined(NO_FILESYSTEM) && !defined(NO_RSA) && !defined(NO_TLS) && \
    !defined(HAVE_SELFTEST) && !defined(HAVE_FIPS)
#define WB_CA_IMPORT
static int wb_import(WOLFSSL_CERT_MANAGER* cm, const char* file, int type)
{
    DerBuffer* der = NULL;
    int ret = wc_PemCertToDer_ex(file, &der);

    if (ret == 0)
        ret = AddCA(cm, &der, type, VERIFY_SKIP_DATE);
    FreeDer(&der);
    return ret;
}

/* A negative minimum disables this key type. The public minimum setters
 * validate the size before it reaches the certificate manager. */
static int wb_ca_minimum(WOLFSSL_CERT_MANAGER* cm, const char* file,
    short* minimum, int error)
{
    short saved = *minimum;
    int failed = 0;

    *minimum = -1;
    if (wb_import(cm, file, WOLFSSL_USER_CA) != error)
        failed = 1;
    *minimum = saved;
    if (wb_import(cm, file, WOLFSSL_USER_CA) != WOLFSSL_SUCCESS)
        failed = 1;
    if (wolfSSL_CertManagerUnloadCAs(cm) != WOLFSSL_SUCCESS)
        failed = 1;
    if (failed)
        printf("unexpected CA minimum result for %s\n", file);
    return failed;
}

static int wb_ca_import(WOLFSSL_CERT_MANAGER* cm)
{
    const char* ca = "./certs/ca-cert.pem";
    const char* leaf = "./certs/intermediate/untrusted_anchor/leaf-cert.pem";
    int failed = 0;
    word32 row;

    failed |= wb_ca_minimum(cm, ca, &cm->minRsaKeySz,
        WC_NO_ERR_TRACE(RSA_KEY_SIZE_E));
#ifdef HAVE_ECC
    failed |= wb_ca_minimum(cm, "./certs/ca-ecc-cert.pem", &cm->minEccKeySz,
        WC_NO_ERR_TRACE(ECC_KEY_SIZE_E));
#endif
#ifdef HAVE_ED25519
    failed |= wb_ca_minimum(cm, "./certs/ed25519/ca-ed25519.pem",
        &cm->minEccKeySz, WC_NO_ERR_TRACE(ECC_KEY_SIZE_E));
#endif
#ifdef HAVE_ED448
    failed |= wb_ca_minimum(cm, "./certs/ed448/ca-ed448.pem",
        &cm->minEccKeySz, WC_NO_ERR_TRACE(ECC_KEY_SIZE_E));
#endif
#ifdef WB_CERTMAN_MUTEX_ERRORS
    wb_failed_lock = &cm->caLock;
    if (wb_import(cm, ca, WOLFSSL_USER_CA) != WC_NO_ERR_TRACE(BAD_MUTEX_E))
        failed = 1;
    wb_failed_lock = NULL;
#endif

    /* Only the chain cache requires a certificate with the CA bit set. */
    if (wb_import(cm, leaf, WOLFSSL_CHAIN_CA) != WC_NO_ERR_TRACE(NOT_CA_ERROR) ||
            wb_import(cm, leaf, WOLFSSL_USER_CA) != WOLFSSL_SUCCESS ||
            wolfSSL_CertManagerUnloadCAs(cm) != WOLFSSL_SUCCESS ||
            wb_import(cm, leaf, WOLFSSL_TEMP_CA) != WOLFSSL_SUCCESS ||
            wolfSSL_CertManagerUnloadCAs(cm) != WOLFSSL_SUCCESS ||
            wb_import(cm, ca, WOLFSSL_CHAIN_CA) != WOLFSSL_SUCCESS)
        return 1;

    for (row = 0; row < CA_TABLE_SIZE; row++) {
        byte hash[SIGNER_DIGEST_SIZE];
        Signer* signer = cm->caTable[row];

        if (signer == NULL)
            continue;
        XMEMCPY(hash, signer->subjectKeyIdHash, sizeof(hash));
        if (RemoveCA(cm, hash, WOLFSSL_USER_CA) !=
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
            return 1;
        /* HashSigner uses only the first word to select the row. */
        hash[sizeof(hash) - 1] ^= 1;
        if (RemoveCA(cm, hash, WOLFSSL_CHAIN_CA) !=
                WC_NO_ERR_TRACE(WOLFSSL_FAILURE))
            return 1;
        hash[sizeof(hash) - 1] ^= 1;
        if (RemoveCA(cm, hash, WOLFSSL_CHAIN_CA) != WOLFSSL_SUCCESS ||
                cm->caTable[row] != NULL)
            return 1;
        return failed;
    }
    return 1;
}
#endif

#ifdef WB_CA_HASH
static int wb_issuer_serial(WOLFSSL_CERT_MANAGER* cm)
{
    const byte issuer[] = "issuer";
    const byte serial[] = { 1 };
    Signer signer;
    int failed = 0;
    int i;

    XMEMSET(&signer, 0, sizeof(signer));
    if (CalcHashId(issuer, sizeof(issuer), signer.issuerNameHash) != 0 ||
            CalcHashId(serial, sizeof(serial), signer.serialHash) != 0)
        return 1;
    cm->caTable[0] = &signer;
    for (i = 0; i <= 2; i++) {
        wb_hash_failure = i;
        if (GetCAByAKID(cm, issuer, sizeof(issuer), serial, sizeof(serial)) !=
                (i == 0 ? &signer : NULL) || wb_hash_failure != 0)
            failed = 1;
    }
    wb_hash_failure = 0;
    cm->caTable[0] = NULL;
    return failed;
}
#endif

#if defined(OPENSSL_EXTRA) && !defined(NO_TLS) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
static int wb_aia_entries(void)
{
    static WOLFSSL_X509 x;
    byte uri[] = "http://example.test/a";
    byte fallback[] = "http://example.test/b";
    int i;

    /* Only a usable OCSP location takes precedence over the legacy field. */
    for (i = 0; i < 6; i++) {
        WOLFSSL_STACK* list;
        const byte* expected = i == 0 ? uri : fallback;
        int failed = 0;
        XMEMSET(&x, 0, sizeof(x));
        x.authInfoListSz = 1;
        x.authInfoList[0].method = i == 1 ? 0 : AIA_OCSP_OID;
        x.authInfoList[0].uri = i >= 3 ? NULL : uri;
        x.authInfoList[0].uriSz = i == 2 ? 0 : sizeof(uri) - 1;
        x.authInfo = i == 4 ? NULL : fallback;
        x.authInfoSz = i == 5 ? 0 : (int)sizeof(fallback) - 1;
        list = wolfSSL_X509_get1_ocsp(&x);
        if (i >= 4)
            failed = list != NULL;
        else if (wolfSSL_sk_num(list) != 1 || wolfSSL_sk_value(list, 0) == NULL ||
                XMEMCMP(wolfSSL_sk_value(list, 0), expected, sizeof(uri)) != 0)
            failed = 1;
        wolfSSL_X509_email_free(list);
        if (failed)
            return 1;
    }
    return 0;
}

static int wb_object_type(void)
{
    WOLFSSL_X509_OBJECT obj;
    static WOLFSSL_X509 cert;

    obj.type = WOLFSSL_X509_LU_X509;
    obj.data.x509 = &cert;
    if (wolfSSL_X509_OBJECT_get0_X509(NULL) != NULL ||
        wolfSSL_X509_OBJECT_get0_X509(&obj) != &cert ||
        wolfSSL_X509_OBJECT_get0_X509_CRL(NULL) != NULL ||
        wolfSSL_X509_OBJECT_get0_X509_CRL(&obj) != NULL)
        return 1;
    obj.type = WOLFSSL_X509_LU_CRL;
    obj.data.crl = NULL;
    return wolfSSL_X509_OBJECT_get0_X509(&obj) != NULL ||
           wolfSSL_X509_OBJECT_get0_X509_CRL(&obj) != NULL;
}

static int wb_eku_length(void)
{
    /* One complete serverAuth OID, followed by one trailing byte. */
    byte oid[] = { 6, 8, 0x2b, 6, 1, 5, 5, 7, 3, 1, 0 };
    static WOLFSSL_X509 x;
    WOLFSSL_STACK* sk;
    int failed = 0;

    XMEMSET(&x, 0, sizeof(x));
    x.extKeyUsageSrc = oid;
    x.extKeyUsageCount = 1;
    x.extKeyUsageSz = sizeof(oid) - 1;
    sk = (WOLFSSL_STACK*)wolfSSL_X509_get_ext_d2i(&x, EXT_KEY_USAGE_OID,
        NULL, NULL);
    if (sk == NULL || wolfSSL_sk_num(sk) != 1)
        failed = 1;
    wolfSSL_sk_ASN1_OBJECT_pop_free(sk, NULL);

    x.extKeyUsageSz++;
    sk = (WOLFSSL_STACK*)wolfSSL_X509_get_ext_d2i(&x, EXT_KEY_USAGE_OID,
        NULL, NULL);
    if (sk != NULL) {
        failed = 1;
        wolfSSL_sk_ASN1_OBJECT_pop_free(sk, NULL);
    }
    x.extKeyUsageSrc = NULL;
    return failed;
}

#ifndef NO_BIO
/* Check both sizing and writing. A space only needs a backslash at
 * either end, and a hash only at the beginning of the value. */
static int wb_name_escaping(void)
{
    static const struct {
        const char* value;
        unsigned long flags;
        const char* escaped;
    } cases[] = {
        { "a", WOLFSSL_ASN1_STRFLGS_ESC_2253, "a" },
        { "ab", WOLFSSL_ASN1_STRFLGS_ESC_2253, "ab" },
        { " a # b ", WOLFSSL_ASN1_STRFLGS_ESC_2253, "\\ a # b\\ " },
        { "#a,+\"\\<>;", WOLFSSL_ASN1_STRFLGS_ESC_2253,
          "\\#a\\,\\+\\\"\\\\\\<\\>\\;" },
        { "\\,", 0, "\\," },
        { "\\,", WOLFSSL_ASN1_STRFLGS_ESC_QUOTE, "\\\\," },
        { "a", WOLFSSL_ASN1_STRFLGS_ESC_CTRL, "a" },
        { "\001\177\200", WOLFSSL_ASN1_STRFLGS_ESC_CTRL, "\\01\\7F\200" },
        { "\200", WOLFSSL_ASN1_STRFLGS_ESC_MSB, "\\80" }
    };
    char out[64];
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        int len = (int)XSTRLEN(cases[i].value);
        int want = (int)XSTRLEN(cases[i].escaped);
        if (wolfssl_x509_name_esc_value(cases[i].value, len,
                cases[i].flags, NULL) != want ||
            wolfssl_x509_name_esc_value(cases[i].value, len,
                cases[i].flags, out) != want ||
            XMEMCMP(out, cases[i].escaped, (size_t)want) != 0)
            return 1;
    }
    return 0;
}

/* Exercise the print guards on internal entry fields which a successful
 * NAME_add_entry call cannot create. Restore them before freeing the name. */
static int wb_name_fields(void)
{
    WOLFSSL_X509_NAME* name = wolfSSL_X509_NAME_new();
    WOLFSSL_BIO* bio = wolfSSL_BIO_new(wolfSSL_BIO_s_mem());
    WOLFSSL_X509_NAME_ENTRY* ne;
    WOLFSSL_ASN1_STRING* str;
    int nid, len, failed = 1;

    if (name == NULL || bio == NULL ||
        wolfSSL_X509_NAME_add_entry_by_txt(name, "CN", WOLFSSL_MBSTRING_UTF8,
            (const byte*)"test", 4, -1, 0) != WOLFSSL_SUCCESS)
        goto done;
    ne = wolfSSL_X509_NAME_get_entry(name, 0);
    if (ne == NULL || (str = wolfSSL_X509_NAME_ENTRY_get_data(ne)) == NULL)
        goto done;
    len = str->length;
    nid = ne->nid;
    failed = wolfSSL_X509_NAME_print_ex(bio, name, 0, 0) != WOLFSSL_SUCCESS;
    failed |= wolfSSL_X509_NAME_print_ex(bio, NULL, 0, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    failed |= wolfSSL_X509_NAME_print_ex(NULL, name, 0, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    ne->nid = 0;
    failed |= wolfSSL_X509_NAME_print_ex(bio, name, 0, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    ne->nid = nid;
    str->length = -1;
    failed |= wolfSSL_X509_NAME_print_ex(bio, name, 0, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    str->length = INT_MAX / 4 + 1;
    failed |= wolfSSL_X509_NAME_print_ex(bio, name, 0, 0) !=
        WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    str->length = len;

done:
    wolfSSL_BIO_free(bio);
    wolfSSL_X509_NAME_free(name);
    return failed;
}
#endif

static int wb_other_name(void)
{
    /* User principal name, 1.3.6.1.4.1.311.20.2.3. */
    static const byte upn[] = { 6, 10, 0x2b, 6, 1, 4, 1, 0x82, 0x37, 20, 2, 3 };
    const byte* oid = upn;
    WOLFSSL_GENERAL_NAME src;
    WOLFSSL_GENERAL_NAME* copy;
    WOLFSSL_ASN1_OTHERNAME other;
    WOLFSSL_ASN1_TYPE value;
    WOLFSSL_ASN1_STRING* str;
    int failed = 0;

    XMEMSET(&src, 0, sizeof(src));
    XMEMSET(&other, 0, sizeof(other));
    XMEMSET(&value, 0, sizeof(value));
    src.type = WOLFSSL_GEN_OTHERNAME;
    if (wolfSSL_GENERAL_NAME_dup(&src) != NULL)
        return 1;
    src.d.otherName = &other;
    if (wolfSSL_GENERAL_NAME_dup(&src) != NULL)
        return 1;
    other.value = &value;
    value.type = WOLFSSL_V_ASN1_UTF8STRING;
    other.type_id = wolfSSL_d2i_ASN1_OBJECT(NULL, &oid, sizeof(upn));
    str = wolfSSL_ASN1_STRING_new();
    if (other.type_id == NULL || str == NULL ||
            wolfSSL_ASN1_STRING_set(str, "test", 4) != 1)
        failed = 1;
    else {
        if (wolfSSL_GENERAL_NAME_dup(&src) != NULL)
            failed = 1;
        value.value.asn1_string = str;
        copy = wolfSSL_GENERAL_NAME_dup(&src);
        if (copy == NULL || copy->d.otherName == &other ||
            copy->d.otherName->value->value.asn1_string == str)
            failed = 1;
        wolfSSL_GENERAL_NAME_free(copy);
#ifndef MCDC_FA_UNAVAILABLE
        {
            int n;
            /* Walk the allocations for the node, OID and nested value.
             * Stop at the first successful deep copy. */
            for (n = 1; n <= 16; n++) {
                mcdc_fa_install();
                mcdc_fa_arm_only(n);
                copy = wolfSSL_GENERAL_NAME_dup(&src);
                mcdc_fa_restore();
                if (copy != NULL) {
                    wolfSSL_GENERAL_NAME_free(copy);
                    break;
                }
            }
            if (n == 1 || n > 16)
                failed = 1;
        }
#endif
    }
    wolfSSL_ASN1_STRING_free(str);
    wolfSSL_ASN1_OBJECT_free(other.type_id);
    return failed;
}
#endif

int main(void)
{
    int failed = 0;
    WOLFSSL_CERT_MANAGER* cm = NULL;
    Signer head;
    Signer tail;
    byte   hashHead[SIGNER_DIGEST_SIZE];
    byte   hashTail[SIGNER_DIGEST_SIZE];
    byte   hashMiss[SIGNER_DIGEST_SIZE];
    Signer* got;

    wolfSSL_Init();

#if defined(OPENSSL_EXTRA) && !defined(NO_TLS) && !defined(HAVE_SELFTEST) && \
    !defined(HAVE_FIPS)
#ifndef NO_BIO
    if (wb_name_fields() || wb_name_escaping()) {
        puts("Unexpected name printing result");
        failed = 1;
    }
#endif
    if (wb_object_type() || wb_eku_length() || wb_aia_entries() ||
            wb_other_name()) {
        puts("Unexpected X509 object, EKU, AIA or otherName result");
        failed = 1;
    }
#endif
    cm = wolfSSL_CertManagerNew();
    if (cm == NULL) {
        printf("ssl_certman white-box: no CertManager\n");
        goto done;
    }

    XMEMSET(&head, 0, sizeof(head));
    XMEMSET(&tail, 0, sizeof(tail));
    XMEMSET(hashHead, 0x11, sizeof(hashHead));
    XMEMSET(hashTail, 0x22, sizeof(hashTail));
    XMEMSET(hashMiss, 0x33, sizeof(hashMiss));
    XMEMCPY(head.subjectNameHash, hashHead, SIGNER_DIGEST_SIZE);
    XMEMCPY(tail.subjectNameHash, hashTail, SIGNER_DIGEST_SIZE);

    /* One row, two entries: head -> tail. Which row does not matter; the walk
     * visits every row until it finds something. */
    head.next = &tail;
    tail.next = NULL;
    cm->caTable[0] = &head;

    /* (T,F): the match is the head, so a signer remains after it and the loop
     * condition is evaluated once more with ret already set. */
    got = GetCAByName(cm, hashHead);
    printf("  GetCAByName head of a two-entry row -> %s\n",
           got == &head ? "found" : "MISSED");
    g_checks++;

    /* (F,-): the match is the tail, so signers goes NULL and the first operand
     * ends the loop before the second is looked at. */
    got = GetCAByName(cm, hashTail);
    printf("  GetCAByName tail of a two-entry row -> %s\n",
           got == &tail ? "found" : "MISSED");
    g_checks++;

    /* No match anywhere: every row is walked to its end. */
    got = GetCAByName(cm, hashMiss);
    printf("  GetCAByName absent hash             -> %s\n",
           got == NULL ? "not found" : "UNEXPECTED");
    g_checks++;

    /* The NULL-manager guard above the walk. */
    got = GetCAByName(NULL, hashHead);
    printf("  GetCAByName NULL manager            -> %s\n",
           got == NULL ? "NULL" : "UNEXPECTED");
    g_checks++;

#if !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (GetCAByNameSkip(cm, hashHead, &head) != NULL ||
        GetCAByNameSkip(cm, hashHead, &tail) != &head) {
        puts("ssl_certman white-box: unexpected skipped signer result");
        failed = 1;
    }
#endif

    /* Detach before teardown: both Signers are on this stack frame. */
    cm->caTable[0] = NULL;

#ifdef WB_CA_FILE
    {
        const char* path = "./certs/ca-cert.der";
        int format = WOLFSSL_FILETYPE_ASN1;

        if (wolfSSL_CertManagerVerify(cm, NULL, format) !=
                WC_NO_ERR_TRACE(BAD_FUNC_ARG))
            failed = 1;
        wb_short_read = 1;
        if (wolfSSL_CertManagerVerify(cm, path, format) !=
                WC_NO_ERR_TRACE(WOLFSSL_BAD_FILE))
            failed = 1;
        wb_short_read = 0;
        /* A complete read reaches format validation. */
        if (wolfSSL_CertManagerVerify(cm, path, -1) !=
                WC_NO_ERR_TRACE(WOLFSSL_BAD_FILETYPE))
            failed = 1;
    }
#endif
#ifdef WB_CA_HASH
    if (wb_issuer_serial(cm)) {
        puts("ssl_certman white-box: unexpected issuer or serial lookup");
        failed = 1;
    }
#endif
#if defined(HAVE_CRL) && !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_crl_enable_failures(cm)) {
        puts("ssl_certman white-box: unexpected CRL allocation result");
        failed = 1;
    }
#endif

#if defined(HAVE_OCSP) && !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_ca_by_key_hash(cm)) {
        puts("ssl_certman white-box: unexpected signer lookup result");
        failed = 1;
    }
#endif

#ifdef WB_CERTMAN_MUTEX_ERRORS
    if (wb_certman_mutex_errors(cm)) {
        puts("ssl_certman white-box: unexpected mutex result");
        failed = 1;
    }
#endif
#if !defined(NO_RSA) && !defined(NO_TLS) && \
    !defined(MCDC_FA_UNAVAILABLE) && \
    !defined(HAVE_FIPS) && !defined(HAVE_SELFTEST)
    if (wb_certman_alloc_errors(cm)) {
        puts("ssl_certman white-box: unexpected allocation result");
        failed = 1;
    }
#ifdef WB_CRL_ERRORS
    if (wb_crl_results(cm)) {
        puts("ssl_certman white-box: unexpected CRL verification result");
        failed = 1;
    }
#endif
#endif

#ifdef WB_CA_IMPORT
    if (wb_ca_import(cm)) {
        puts("ssl_certman white-box: unexpected CA import or removal result");
        failed = 1;
    }
#endif

    printf("ssl_certman white-box: %d vectors driven\n", g_checks);

done:
    if (cm != NULL)
        wolfSSL_CertManagerFree(cm);
    wolfSSL_Cleanup();
    return failed;
}

#else

int main(void)
{
    printf("ssl_certman white-box: skipped (needs certs and SKID)\n");
    return 0;
}

#endif
