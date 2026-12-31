/* ssl_certman.c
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

#include <wolfssl/wolfcrypt/libwolfssl_sources.h>

#include <wolfssl/internal.h>

#if defined(WOLFSSL_RENESAS_TSIP_TLS) || defined(WOLFSSL_RENESAS_FSPSM_TLS)
#include <wolfssl/wolfcrypt/port/Renesas/renesas_cmn.h>
#endif

#if !defined(WOLFSSL_SSL_CERTMAN_INCLUDED)
    #ifndef WOLFSSL_IGNORE_FILE_WARN
        #warning ssl_certman.c not to be compiled separately from ssl.c
    #endif
#else

#ifndef NO_CERTS

/* Pick an available TLS method.
 *
 * Used when creating temporary WOLFSSL_CTX.
 *
 * @return  A TLS method on success.
 * @return  NULL when no TLS method built into wolfSSL.
 */
static WC_INLINE WOLFSSL_METHOD* cm_pick_method(void* heap)
{
    (void)heap;
    #ifndef NO_WOLFSSL_CLIENT
        #if !defined(NO_OLD_TLS) && defined(WOLFSSL_ALLOW_SSLV3)
            return wolfSSLv3_client_method_ex(heap);
        #elif !defined(NO_OLD_TLS) && defined(WOLFSSL_ALLOW_TLSV10)
            return wolfTLSv1_client_method_ex(heap);
        #elif !defined(NO_OLD_TLS)
            return wolfTLSv1_1_client_method_ex(heap);
        #elif !defined(WOLFSSL_NO_TLS12)
            return wolfTLSv1_2_client_method_ex(heap);
        #elif defined(WOLFSSL_TLS13)
            return wolfTLSv1_3_client_method_ex(heap);
        #else
            return NULL;
        #endif
    #elif !defined(NO_WOLFSSL_SERVER)
        #if !defined(NO_OLD_TLS) && defined(WOLFSSL_ALLOW_SSLV3)
            return wolfSSLv3_server_method_ex(heap);
        #elif !defined(NO_OLD_TLS) && defined(WOLFSSL_ALLOW_TLSV10)
            return wolfTLSv1_server_method_ex(heap);
        #elif !defined(NO_OLD_TLS)
            return wolfTLSv1_1_server_method_ex(heap);
        #elif !defined(WOLFSSL_NO_TLS12)
            return wolfTLSv1_2_server_method_ex(heap);
        #elif defined(WOLFSSL_TLS13)
            return wolfTLSv1_3_server_method_ex(heap);
        #else
            return NULL;
        #endif
    #else
        return NULL;
    #endif
}

static void DoCertManagerFree(WOLFSSL_CERT_MANAGER* cm);

/* Create a new certificate manager with a heap hint.
 *
 * @param [in] heap  Heap hint.
 * @return  Certificate manager object on success.
 * @return  NULL on failure.
 */
WOLFSSL_CERT_MANAGER* wolfSSL_CertManagerNew_ex(void* heap)
{
    int err = 0;
    WOLFSSL_CERT_MANAGER* cm;

    WOLFSSL_ENTER("wolfSSL_CertManagerNew");
    if (heap == NULL) {
         WOLFSSL_MSG("heap param is null");
    }
    else {
        /* Some systems may have heap in unexpected segments. (IRAM vs DRAM) */
        WOLFSSL_MSG_EX("heap param = %p", heap);
    }
    WOLFSSL_MSG_EX("DYNAMIC_TYPE_CERT_MANAGER Allocating = %d bytes",
                    (word32)sizeof(WOLFSSL_CERT_MANAGER));

    /* Allocate memory for certificate manager. */
    cm = (WOLFSSL_CERT_MANAGER*)XMALLOC(sizeof(WOLFSSL_CERT_MANAGER), heap,
        DYNAMIC_TYPE_CERT_MANAGER);
    if (cm == NULL) {
        WOLFSSL_MSG_EX("XMALLOC failed to allocate WOLFSSL_CERT_MANAGER %d "
                    "bytes.", (int)sizeof(WOLFSSL_CERT_MANAGER));
        err = 1;
    }
    if (!err) {
        /* Reset all fields. */
        XMEMSET(cm, 0, sizeof(WOLFSSL_CERT_MANAGER));
        /* Set heap hint early so cleanup can use it. */
        cm->heap = heap;

        /* Create a mutex for use when modify table of stored CAs. */
        if (wc_InitMutex(&cm->caLock) != 0) {
            WOLFSSL_MSG("Bad mutex init");
            err = 1;
        }
        else {
            cm->caLockInit = 1;
        }
    }
    if (!err) {
        /* Initialize reference count. */
        wolfSSL_RefInit(&cm->ref, &err);
    #ifdef WOLFSSL_REFCNT_ERROR_RETURN
        if (err != 0) {
            WOLFSSL_MSG("Bad reference count init");
        }
        else {
            cm->refInit = 1;
        }
    #else
        cm->refInit = 1;
    #endif
    }
#ifdef WOLFSSL_TRUST_PEER_CERT
    if (!err) {
        /* Create a mutex for use when modify table of trusted peers. */
        if (wc_InitMutex(&cm->tpLock) != 0) {
            WOLFSSL_MSG("Bad mutex init");
            err = 1;
        }
        else {
            cm->tpLockInit = 1;
        }
    }
#endif
    if (!err) {
        /* Set default minimum key sizes allowed. */
    #ifndef NO_RSA
        cm->minRsaKeySz = MIN_RSAKEY_SZ;
    #endif
    #ifdef HAVE_ECC
        cm->minEccKeySz = MIN_ECCKEY_SZ;
    #endif
    #ifdef HAVE_FALCON
        cm->minFalconKeySz = MIN_FALCONKEY_SZ;
    #endif /* HAVE_FALCON */
    #ifdef WOLFSSL_HAVE_MLDSA
        cm->minMlDsaKeySz = MIN_MLDSAKEY_SZ;
    #endif /* WOLFSSL_HAVE_MLDSA */
    }

    /* Dispose of certificate manager on error. The reference count may not
     * have been initialized, so bypass the ref check and free directly. */
    if (err && (cm != NULL)) {
        DoCertManagerFree(cm);
        cm = NULL;
    }
    return cm;
}

/* Create a new certificate manager.
 *
 * @return  Certificate manager object on success.
 * @return  NULL on failure.
 */
WOLFSSL_CERT_MANAGER* wolfSSL_CertManagerNew(void)
{
    /* No heap hint. */
    return wolfSSL_CertManagerNew_ex(NULL);
}

/* Unconditionally dispose of all resources owned by the certificate manager
 * and free cm itself, bypassing any reference count check. Only frees the
 * sub-resources that are marked as initialized in the cm bitfield, so it is
 * safe to call on a cm that was only partially initialized by
 * wolfSSL_CertManagerNew_ex.
 *
 * @param [in, out] cm  Certificate manager (must be non-NULL).
 */
static void DoCertManagerFree(WOLFSSL_CERT_MANAGER* cm)
{
#ifdef HAVE_CRL
    /* Dispose of CRL handler. */
    if (cm->crl != NULL) {
        /* Dispose of CRL object - indicating dynamically allocated. */
        FreeCRL(cm->crl, 1);
    }
#endif

#ifdef HAVE_OCSP
    /* Dispose of OCSP handler. */
    if (cm->ocsp != NULL) {
        FreeOCSP(cm->ocsp, 1);
    }
    /* Dispose of URL. */
    XFREE(cm->ocspOverrideURL, cm->heap, DYNAMIC_TYPE_URL);
#if !defined(NO_WOLFSSL_SERVER) && \
    (defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
     defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2))
    /* Dispose of OCSP stapling handler. */
    if (cm->ocsp_stapling) {
        FreeOCSP(cm->ocsp_stapling, 1);
    }
#endif
#endif /* HAVE_OCSP */

    /* Dispose of CA table and mutex. */
    FreeSignerTable(cm->caTable, CA_TABLE_SIZE, cm->heap);
    if (cm->caLockInit) {
        wc_FreeMutex(&cm->caLock);
    }

#ifdef WOLFSSL_TRUST_PEER_CERT
    /* Dispose of trusted peer table and mutex. */
    FreeTrustedPeerTable(cm->tpTable, TP_TABLE_SIZE, cm->heap);
    if (cm->tpLockInit) {
        wc_FreeMutex(&cm->tpLock);
    }
#endif

    /* Dispose of reference count. */
    if (cm->refInit) {
        wolfSSL_RefFree(&cm->ref);
    }
    /* Dispose of certificate manager memory. */
    XFREE(cm, cm->heap, DYNAMIC_TYPE_CERT_MANAGER);
}

/* Dispose of certificate manager.
 *
 * @param [in, out] cm  Certificate manager.
 */
void wolfSSL_CertManagerFree(WOLFSSL_CERT_MANAGER* cm)
{
    WOLFSSL_ENTER("wolfSSL_CertManagerFree");

    /* Validate parameter. */
    if (cm != NULL) {
        int doFree = 0;
        int ret;

        /* Decrement reference count and check if value is 0. */
        wolfSSL_RefDec(&cm->ref, &doFree, &ret);
    #ifdef WOLFSSL_REFCNT_ERROR_RETURN
        if (ret != 0) {
            WOLFSSL_MSG("Couldn't lock cm mutex");
        }
    #else
        (void)ret;
    #endif
        if (doFree) {
            DoCertManagerFree(cm);
        }
    }
}

/* Increase reference count on certificate manager.
 *
 * @param [in, out] cm  Certificate manager.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  0 when cm is NULL or locking mutex fails.
 */
int wolfSSL_CertManager_up_ref(WOLFSSL_CERT_MANAGER* cm)
{
    int ret = WOLFSSL_SUCCESS;

    /* Validate parameter. */
    if (cm == NULL) {
        ret = 0;
    }
    if (ret == WOLFSSL_SUCCESS) {
        int err;

        /* Increment reference. */
        wolfSSL_RefInc(&cm->ref, &err);
    #ifdef WOLFSSL_REFCNT_ERROR_RETURN
        if (err) {
            WOLFSSL_MSG("Failed to lock cm mutex");
            ret = 0;
        }
    #else
        (void)err;
    #endif
    }

    return ret;
}

#if defined(OPENSSL_EXTRA) && !defined(NO_FILESYSTEM)
#if defined(WOLFSSL_SIGNER_DER_CERT)
static WC_INLINE int wolfssl_cm_get_certs_der(WOLFSSL_CERT_MANAGER* cm,
    DerBuffer*** buffers, int* cnt)
{
    int err = 0;
    Signer* signers = NULL;
    DerBuffer** certBuffers = NULL;
    int i = 0;
    word32 row = 0;
    int numCerts = 0;

    /* Iterate once to get the number of certs, for memory allocation
     * purposes. */
    for (row = 0; row < CA_TABLE_SIZE; row++) {
        /* Get signer information of CAs in a row. */
        signers = cm->caTable[row];
        /* Count each signer in row that has a DER certificate buffer. A side
         * limit can't go with a copy, so only a CA that its own context
         * trusts is given out. */
        while ((signers != NULL) && (signers->derCert != NULL) &&
                (signers->derCert->buffer != NULL)) {
            if (SIGNER_NO_OWN_SIDE(signers) == 0) {
                ++numCerts;
            }
            signers = signers->next;
        }
    }
    /* Check we found certificates. */
    if (numCerts == 0) {
        err = 1;
    }

    if (!err) {
        /* Allocate memory for pointers to each DER buffer. */
        certBuffers = (DerBuffer**)XMALLOC(
            sizeof(DerBuffer*) * (size_t)numCerts, cm->heap,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (certBuffers == NULL) {
            err = 1;
        }
    }
    if (!err) {
        /* Reset pointers. */
        XMEMSET(certBuffers, 0, sizeof(DerBuffer*) * (size_t)numCerts);
    }

    /* Copy the certs locally so that we can release the caLock. If the lock
     * is held when wolfSSL_d2i_X509 is called, GetCA will also try to get
     * the lock, leading to deadlock. */
    for (row = 0; (!err) && (row < CA_TABLE_SIZE); row++) {
        /* Get signer information of CAs in a row. */
        signers = cm->caTable[row];
        /* Copy each DER certificate buffer of signers in a row. */
        while ((signers != NULL) && (signers->derCert != NULL) &&
                (signers->derCert->buffer != NULL) && (i < numCerts)) {
            int ret;

            if (SIGNER_NO_OWN_SIDE(signers) != 0) {
                signers = signers->next;
                continue;
            }
            /* Allocate memory to hold DER certificate buffer. */
            ret = AllocDer(&certBuffers[i], signers->derCert->length,
                CA_TYPE, cm->heap);
            if (ret < 0) {
                err = 1;
                break;
            }

            /* Copy buffer into array element. */
            XMEMCPY(certBuffers[i]->buffer, signers->derCert->buffer,
                signers->derCert->length);
            certBuffers[i]->length = signers->derCert->length;

            /* Store in next index. */
            ++i;
            /* Move on to next signer in row. */
            signers = signers->next;
        }
    }

    *buffers = certBuffers;
    *cnt = numCerts;
    return err;
}

/* Retrieve stack of X509 certificates in a certificate manager (CM).
 *
 * @param [in] cm  Certificate manager.
 *
 * @return  Stack of X509 certs on success
 * @return  NULL on failure.
 */
WOLFSSL_STACK* wolfSSL_CertManagerGetCerts(WOLFSSL_CERT_MANAGER* cm)
{
    WOLFSSL_STACK* sk = NULL;
    int numCerts = 0;
    DerBuffer** certBuffers = NULL;
    int i = 0;
    int err = 0;

    WOLFSSL_ENTER("wolfSSL_CertManagerGetCerts");

    /* Validate parameter. */
    if (cm == NULL) {
        err = 1;
    }
    if (!err) {
        /* Create an empty certificate stack to return. */
        sk = wolfSSL_sk_X509_new_null();
        if (sk == NULL) {
            err = 1;
        }
    }
    /* Lock CA table. */
    if ((!err) && (wc_LockMutex(&cm->caLock) != 0)) {
        err = 1;
    }
    if (!err) {
        err = wolfssl_cm_get_certs_der(cm, &certBuffers, &numCerts);
        /* Release CA lock. */
        wc_UnLockMutex(&cm->caLock);
    }

    /* Put each DER certificate buffer into a stack of WOLFSSL_X509 */
    for (i = 0; (!err) && (i < numCerts); ++i) {
        const byte* derBuffer = NULL;
        WOLFSSL_X509* x509 = NULL;

        /* Get pointer to DER encoding of certificate. */
        derBuffer = certBuffers[i]->buffer;
        /* Decode certificate. */
        wolfSSL_d2i_X509(&x509, &derBuffer, (int)certBuffers[i]->length);
        if (x509 == NULL) {
            err = 1;
        }

        /* Decode certificate. */
        if ((!err) && (wolfSSL_sk_X509_push(sk, x509) <= 0)) {
            wolfSSL_X509_free(x509);
            x509 = NULL;
            err = 1;
        }
    }

    if (certBuffers != NULL) {
        /* Dispose of temporary cert storage (for access outside of lock). */
        for (i = 0; i < numCerts && certBuffers[i] != NULL; ++i) {
            FreeDer(&certBuffers[i]);
        }
        XFREE(certBuffers, cm->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }

    /* Dispose of stack of certificates on error. */
    if (err && (sk != NULL)) {
        wolfSSL_sk_X509_pop_free(sk, NULL);
        sk = NULL;
    }
    return sk;
}

#endif /* WOLFSSL_SIGNER_DER_CERT */
#endif /* OPENSSL_EXTRA && !NO_FILESYSTEM */

/* Unload the CA signer table.
 *
 * @param [in] cm  Certificate manager.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 * @return  BAD_MUTEX_E when locking fails.
 */
int wolfSSL_CertManagerUnloadCAs(WOLFSSL_CERT_MANAGER* cm)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerUnloadCAs");

    /* Validate parameter. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    /* Lock CA table. */
    if ((ret == WOLFSSL_SUCCESS) && (wc_LockMutex(&cm->caLock) != 0)) {
        ret = BAD_MUTEX_E;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Dispose of CA table. */
        FreeSignerTable(cm->caTable, CA_TABLE_SIZE, cm->heap);

        /* Unlock CA table. */
        wc_UnLockMutex(&cm->caLock);
    }

    return ret;
}

int wolfSSL_CertManagerUnloadTypeCerts(
                                WOLFSSL_CERT_MANAGER* cm, byte type)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerUnloadTypeCerts");

    /* Validate parameter. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    /* Lock CA table. */
    if ((ret == WOLFSSL_SUCCESS) && (wc_LockMutex(&cm->caLock) != 0)) {
        ret = BAD_MUTEX_E;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Dispose of CA table. */
        FreeSignerTableType(cm->caTable, CA_TABLE_SIZE, type,
                cm->heap);

        /* Unlock CA table. */
        wc_UnLockMutex(&cm->caLock);
    }

    return ret;
}

#if defined(OPENSSL_EXTRA)
static int wolfSSL_CertManagerUnloadTempIntermediateCerts(
    WOLFSSL_CERT_MANAGER* cm)
{
    WOLFSSL_ENTER("wolfSSL_CertManagerUnloadTempIntermediateCerts");
    return wolfSSL_CertManagerUnloadTypeCerts(cm, WOLFSSL_TEMP_CA);
}
#endif

int wolfSSL_CertManagerUnloadIntermediateCerts(
    WOLFSSL_CERT_MANAGER* cm)
{
    WOLFSSL_ENTER("wolfSSL_CertManagerUnloadIntermediateCerts");
    return wolfSSL_CertManagerUnloadTypeCerts(cm, WOLFSSL_CHAIN_CA);
}

#ifdef WOLFSSL_TRUST_PEER_CERT
/* Unload the trusted peers table.
 *
 * @param [in] cm  Certificate manager.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 * @return  BAD_MUTEX_E when locking fails.
 */
int wolfSSL_CertManagerUnload_trust_peers(WOLFSSL_CERT_MANAGER* cm)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerUnload_trust_peers");

    /* Validate parameter. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    /* Lock trusted peers table. */
    if ((ret == WOLFSSL_SUCCESS) && (wc_LockMutex(&cm->tpLock) != 0)) {
        ret = BAD_MUTEX_E;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Dispose of trusted peers table. */
        FreeTrustedPeerTable(cm->tpTable, TP_TABLE_SIZE, cm->heap);

        /* Unlock trusted peers table. */
        wc_UnLockMutex(&cm->tpLock);
    }

    return ret;
}
#endif /* WOLFSSL_TRUST_PEER_CERT */

/* Load certificate/s from buffer with flags and type.
 *
 * @param [in] cm         Certificate manager.
 * @param [in] buff       Buffer holding encoding of certificate.
 * @param [in] sz         Length in bytes of data in buffer.
 * @param [in] format     Format of encoding. Valid values:
 *                          WOLFSSL_FILETYPE_ASN1, WOLFSSL_FILETYPE_PEM.
 * @param [in] userChain  Indicates buffer holds chain of certificates.
 * @param [in] flags      Flags to modify behaviour of loading. Valid flags:
 *                          WOLFSSL_LOAD_FLAG_IGNORE_ERR,
 *                          WOLFSSL_LOAD_FLAG_DATE_ERR_OKAY,
 *                          WOLFSSL_LOAD_FLAG_PEM_CA_ONLY,
 *                          WOLFSSL_LOAD_FLAG_IGNORE_BAD_PATH_ERR, and
 *                          WOLFSSL_LOAD_FLAG_IGNORE_ZEROFILE.
 * @param [in] type       The CA cert's type, used in the internal CA
                            table.  Defaults to WOLFSSL_USER_CA, passing
                            in WOLFSSL_USER_CA = noop.  Recommended to
                            set to WOLFSSL_USER_INTER when loading
                            intermediate certs to allow unloading via
                            wolfSSL_CertManagerUnloadTypeCerts.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FATAL_ERROR when cm is NULL or failed create WOLFSSL_CTX.
 * @return  Other values on loading failure.
 */
int wolfSSL_CertManagerLoadCABufferType(WOLFSSL_CERT_MANAGER* cm,
    const unsigned char* buff, long sz, int format, int userChain,
    word32 flags, int type)
{
    int ret = WOLFSSL_SUCCESS;
    WOLFSSL_CTX* tmp = NULL;
    DecodedCert* dCert = NULL;
    DerBuffer* der = NULL;

    WOLFSSL_ENTER("wolfSSL_CertManagerLoadCABufferType");

    /* Validate parameters. */
    if (cm == NULL) {
        WOLFSSL_MSG("No CertManager error");
        ret = WOLFSSL_FATAL_ERROR;
    }
    /* Allocate a temporary WOLFSSL_CTX to load with. */
    if ((ret == WOLFSSL_SUCCESS) && ((tmp =
        wolfSSL_CTX_new_ex(cm_pick_method(cm->heap), cm->heap)) == NULL)) {
        WOLFSSL_MSG("CTX new failed");
        ret = WOLFSSL_FATAL_ERROR;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Some configurations like OPENSSL_COMPATIBLE_DEFAULTS may turn off
         * verification by default. Let's restore our desired defaults. */
        wolfSSL_CTX_set_verify(tmp, WOLFSSL_VERIFY_DEFAULT, NULL);

        /* Replace certificate manager with one to load certificate/s into. */
        wolfSSL_CertManagerFree(tmp->cm);
        tmp->cm = cm;

#ifdef WOLFSSL_CHAIN_CA_DATES
        /* A chain CA is inserted as a chain CA, with its dates. A
         * temporary CA is inserted as a temporary CA. AddCA() as
         * WOLFSSL_USER_CA would promote an existing chain CA, and that
         * promotion would remain if the parse below fails. */
        if (type == WOLFSSL_CHAIN_CA || type == WOLFSSL_TEMP_CA)
            tmp->loadCaType = (byte)type;
#endif
        /* Load certificate buffer. */
        ret = wolfSSL_CTX_load_verify_buffer_ex(tmp, buff, sz, format,
            userChain, flags);

        /* Clear certificate manager in WOLFSSL_CTX so it won't be freed. */
        tmp->cm = NULL;
    }
    if (ret == WOLFSSL_SUCCESS && type != WOLFSSL_USER_CA) {
        dCert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), cm->heap,
                                                DYNAMIC_TYPE_DCERT);

        if (dCert == NULL) {
            ret = WOLFSSL_FATAL_ERROR;
        } else {
            XMEMSET(dCert, 0, sizeof(DecodedCert));
            if (format == WOLFSSL_FILETYPE_PEM) {
            #ifndef WOLFSSL_PEM_TO_DER
                ret = NOT_COMPILED_IN;
            #else
                ret = PemToDer(buff, sz, CERT_TYPE, &der, cm->heap, NULL, NULL);
                if (!ret) {
                    /* Replace buffer pointer and size with DER buffer. */
                    buff = der->buffer;
                    sz = (long)der->length;
                    ret = WOLFSSL_SUCCESS;
                } else {
                    WOLFSSL_ERROR(ret);
                    ret = WOLFSSL_FATAL_ERROR;
                }
            #endif
            }

            if (ret == WOLFSSL_SUCCESS) {
                wc_InitDecodedCert(dCert, buff,
                                (word32)sz, cm->heap);
                /* A chain CA is published from this decode. Parse it the
                 * way AddCA() parses a chain CA, so an inherited path
                 * length matches the signer's and an otherwise identical
                 * renewal is not refused for a different maxPathLen. */
                ret = wc_ParseCert(dCert,
                    (type == WOLFSSL_CHAIN_CA) ?
                        CHAIN_CERT_TYPE : CERT_TYPE, NO_VERIFY, cm);
                if (ret) {
                    ret = WOLFSSL_FATAL_ERROR;
                }
            #ifdef WOLFSSL_CHAIN_CA_DATES
                /* Publish the type and the dates under one lock. A chain CA
                 * with no dates is not visible to verification. */
                else if (type == WOLFSSL_CHAIN_CA) {
                    if (wolfssl_local_PublishChainCA(cm, dCert->extSubjKeyId,
                            dCert) != 0)
                        ret = WOLFSSL_FATAL_ERROR;
                    else
                        ret = WOLFSSL_SUCCESS;
                }
            #endif
                else {
                    ret = SetCAType(cm, dCert->extSubjKeyId, type);
                }
            }

            if (dCert) {
                wc_FreeDecodedCert(dCert);
                XFREE(dCert, cm->heap, DYNAMIC_TYPE_DCERT);
            }
            if (der) {
                FreeDer(&der);
            }
        }
    }

    /* Dispose of temporary WOLFSSL_CTX. */
    wolfSSL_CTX_free(tmp);
    return ret;

}

/* Load certificate/s from buffer with flags.
 *
 * @param [in] cm         Certificate manager.
 * @param [in] buff       Buffer holding encoding of certificate.
 * @param [in] sz         Length in bytes of data in buffer.
 * @param [in] format     Format of encoding. Valid values:
 *                          WOLFSSL_FILETYPE_ASN1, WOLFSSL_FILETYPE_PEM.
 * @param [in] userChain  Indicates buffer holds chain of certificates.
 * @param [in] flags      Flags to modify behaviour of loading. Valid flags:
 *                          WOLFSSL_LOAD_FLAG_IGNORE_ERR,
 *                          WOLFSSL_LOAD_FLAG_DATE_ERR_OKAY,
 *                          WOLFSSL_LOAD_FLAG_PEM_CA_ONLY,
 *                          WOLFSSL_LOAD_FLAG_IGNORE_BAD_PATH_ERR, and
 *                          WOLFSSL_LOAD_FLAG_IGNORE_ZEROFILE.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FATAL_ERROR when cm is NULL or failed create WOLFSSL_CTX.
 * @return  Other values on loading failure.
 */
int wolfSSL_CertManagerLoadCABuffer_ex(WOLFSSL_CERT_MANAGER* cm,
    const unsigned char* buff, long sz, int format, int userChain, word32 flags)
{
    return wolfSSL_CertManagerLoadCABufferType(cm, buff, sz, format, userChain,
        flags, WOLFSSL_USER_CA);
}

/* Load certificate/s from buffer into table.
 *
 * Uses default load verification flags and is not a user chain.
 *
 * @param [in] cm         Certificate manager.
 * @param [in] buff       Buffer holding encoding of certificate.
 * @param [in] sz         Length in bytes of data in buffer.
 * @param [in] format     Format of encoding. Valid values:
 *                          WOLFSSL_FILETYPE_ASN1, WOLFSSL_FILETYPE_PEM.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FATAL_ERROR when cm is NULL or failed create WOLFSSL_CTX.
 * @return  Other values on loading failure.
 */
int wolfSSL_CertManagerLoadCABuffer(WOLFSSL_CERT_MANAGER* cm,
    const unsigned char* buff, long sz, int format)
{
    return wolfSSL_CertManagerLoadCABuffer_ex(cm, buff, sz, format, 0,
        WOLFSSL_LOAD_VERIFY_DEFAULT_FLAGS);
}

#ifndef NO_WOLFSSL_CM_VERIFY
/* Set the verification callback into certificate manager.
 *
 * @param [in] cm  Certificate manager.
 * @param [in] vc  Verification callback.
 */
void wolfSSL_CertManagerSetVerify(WOLFSSL_CERT_MANAGER* cm, VerifyCallback vc)
{
    WOLFSSL_ENTER("wolfSSL_CertManagerSetVerify");
    if (cm != NULL) {
        cm->verifyCallback = vc;
    }
}
#endif /* !NO_WOLFSSL_CM_VERIFY */

#ifdef WC_ASN_UNKNOWN_EXT_CB
void wolfSSL_CertManagerSetUnknownExtCallback(WOLFSSL_CERT_MANAGER* cm,
        wc_UnknownExtCallback cb)
{
    WOLFSSL_ENTER("wolfSSL_CertManagerSetUnknownExtCallback");
    if (cm != NULL) {
        cm->unknownExtCallback = cb;
    }

}

void wolfSSL_CertManagerSetUnknownExtCallback32(WOLFSSL_CERT_MANAGER* cm,
        wc_UnknownExtCallback32 cb)
{
    WOLFSSL_ENTER("wolfSSL_CertManagerSetUnknownExtCallback32");
    if (cm != NULL) {
        cm->unknownExtCallback32 = cb;
    }
}

#ifdef HAVE_CRL
int wolfSSL_CertManagerSetCRLUnknownExtCallback(WOLFSSL_CERT_MANAGER* cm,
        wc_UnknownExtCallback cb)
{
    WOLFSSL_ENTER("wolfSSL_CertManagerSetCRLUnknownExtCallback");
    if (cm == NULL) {
        return BAD_FUNC_ARG;
    }
    cm->crlUnknownExtCallback = cb;
    return WOLFSSL_SUCCESS;
}

int wolfSSL_CertManagerSetCRLUnknownExtCallbackEx(WOLFSSL_CERT_MANAGER* cm,
        wc_UnknownExtCallbackEx cb, void* ctx)
{
    WOLFSSL_ENTER("wolfSSL_CertManagerSetCRLUnknownExtCallbackEx");
    if (cm == NULL) {
        return BAD_FUNC_ARG;
    }
    cm->crlUnknownExtCallbackEx = cb;
    cm->crlUnknownExtCallbackExCtx = ctx;
    return WOLFSSL_SUCCESS;
}

int wolfSSL_CertManagerSetCRLUnknownExtCallback32(WOLFSSL_CERT_MANAGER* cm,
        wc_UnknownExtCallback32 cb)
{
    WOLFSSL_ENTER("wolfSSL_CertManagerSetCRLUnknownExtCallback32");
    if (cm == NULL) {
        return BAD_FUNC_ARG;
    }
    cm->crlUnknownExtCallback32 = cb;
    return WOLFSSL_SUCCESS;
}

int wolfSSL_CertManagerSetCRLUnknownExtCallback32Ex(WOLFSSL_CERT_MANAGER* cm,
        wc_UnknownExtCallback32Ex cb,
        void* ctx)
{
    WOLFSSL_ENTER("wolfSSL_CertManagerSetCRLUnknownExtCallback32Ex");
    if (cm == NULL) {
        return BAD_FUNC_ARG;
    }
    cm->crlUnknownExtCallback32Ex  = cb;
    cm->crlUnknownExtCallback32ExCtx = ctx;
    return WOLFSSL_SUCCESS;
}
#endif /* HAVE_CRL */
#endif /* WC_ASN_UNKNOWN_EXT_CB */

#ifdef HAVE_CRL
/* Combine a certificate's date result with its CRL result.
 *
 * @param [in] ret     0 or the certificate's date error.
 * @param [in] crlRet  CRL result.
 * @return  The CRL result, or ret when the CRL result is 0 or CRL_MISSING.
 */
static int cm_crl_merge(int ret, int crlRet)
{
    /* A caller may waive the date error, so it may hide only a missing CRL. */
    if ((ret == 0) || ((crlRet != 0) &&
            (crlRet != WC_NO_ERR_TRACE(CRL_MISSING)))) {
        if (ret != 0) {
            WOLFSSL_ERROR(ret);
        }
        ret = crlRet;
    }
    else if (crlRet != 0) {
        WOLFSSL_ERROR(crlRet);
    }
    return ret;
}
#endif /* HAVE_CRL */

#if !defined(NO_WOLFSSL_CM_VERIFY) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
/* Certificate verdicts a verify callback may override, matching the errors the
 * TLS path also hands to it: validity dates, an untrusted or self-signed chain,
 * a failed signature, weak key sizes, name, path length, key usage, unhandled
 * critical extensions, and revocation. This is an allowlist, so any other error
 * such as a parse, algorithm, resource, or lock failure that left no verified
 * certificate fails closed and never reaches the callback. */
static int cm_verify_err_overridable(int err)
{
    return wolfssl_local_VerifyErrOverridable(err);
}
#endif

#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
#ifdef WOLFSSL_CHAIN_CA_DATES
/* The walk itself. wolfssl_local_CheckChainCADates() adds the NULL test.
 * Call this from CM_VerifyBuffer_ex(). Inlining that NULL test makes a
 * later use of cm a null dereference under -O2. */
static int cm_check_chain_ca_dates(WOLFSSL_CERT_MANAGER* cm, Signer* ca,
    Signer* pending, const ChainCADate* dates, time_t atTime,
    int* errOut, int errCap, int* errCount);
#endif
/* Verify the certificate.
 *
 * Uses the verification callback if available.
 *
 * @param [in] cm        Certificate manager.
 * @param [in] buff      Buffer holding encoded certificate.
 * @param [in] sz        Size in bytes of data in buffer.
 * @param [in] format    Format of encoding. Valid values:
 *                         WOLFSSL_FILETYPE_ASN1, WOLFSSL_FILETYPE_PEM.
 * @param [in] prev_err  Previous error. Passed to callback.
 * @param [in] extraCa   Signers to search besides the manager's. May be NULL.
 * @param [out] crlErr   CRL result, not merged into the return value. May be
 *                       NULL.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  NOT_COMPILED_IN when converting from PEM to DER is not a feature of
 *          the wolfSSL build.
 */
int CM_VerifyBuffer_ex(WOLFSSL_CERT_MANAGER* cm, const unsigned char* buff,
    Signer* extraCa, long sz, int format, int prev_err, int* crlErr,
    byte caSide, const struct CM_VerifyDateOpts* dateOpts)
{
    int ret = 0;
    int crlRet = 0;
    int caDateRet = 0;
    int fatal = 0;
#ifdef WOLFSSL_CHAIN_CA_DATES
    int localErrs[WOLFSSL_MAX_CHAIN_DEPTH];
    int localCount = 0;
    int dateCheck = 0;
    time_t atTime = 0;
    const struct ChainCADate* caDates = NULL;
    int* caDateOut = NULL;
    int* dateErrs = NULL;
    int dateErrCap = 0;
    int* dateErrCount = NULL;
#endif
    DerBuffer* der = NULL;
    WC_DECLARE_VAR(cert, DecodedCert, 1, 0);

    WOLFSSL_ENTER("CM_VerifyBuffer_ex");

    (void)prev_err;
#ifdef WOLFSSL_CHAIN_CA_DATES
    if (dateOpts != NULL) {
        dateCheck = dateOpts->dateCheck;
        atTime = dateOpts->atTime;
        caDates = dateOpts->caDates;
        caDateOut = dateOpts->caDateOut;
        dateErrs = dateOpts->dateErrs;
        dateErrCap = dateOpts->dateErrCap;
        dateErrCount = dateOpts->dateErrCount;
    }
    (void)localErrs;
    (void)localCount;
#else
    (void)dateOpts;
#endif

    if (crlErr != NULL) {
        *crlErr = 0;
    }

    /* Allocate memory for decoded certificate. */
    WC_ALLOC_VAR_EX(cert, DecodedCert, 1, cm->heap, DYNAMIC_TYPE_DCERT,
    {
        ret=MEMORY_E;
        fatal=1;
    });
    if (WC_VAR_OK(cert))
    {
        /* Reset fields of decoded certificate. */
        XMEMSET(cert, 0, sizeof(DecodedCert));

        if (format == WOLFSSL_FILETYPE_PEM) {
        #ifndef WOLFSSL_PEM_TO_DER
            ret = NOT_COMPILED_IN;
            fatal = 1;
        #else
            /* Convert to DER from PEM. */
            ret = PemToDer(buff, sz, CERT_TYPE, &der, cm->heap, NULL, NULL);
            if (ret != 0) {
                fatal = 1;
            }
            else {
                /* Replace buffer pointer and size with DER buffer. */
                buff = der->buffer;
                sz = (long)der->length;
            }
        #endif
        }
    }
    if (ret == 0) {
        /* Create a decoded certificate with DER buffer. */
        InitDecodedCert(cert, buff, (word32)sz, cm->heap);
    #ifdef WOLFSSL_SYS_CA_CERTS
        cert->sysCaSide = caSide;
    #else
        (void)caSide;
    #endif

        /* Parse DER into decoded certificate fields and verify signature
         * against a known CA. */
        ret = ParseCertRelative(cert, CERT_TYPE, VERIFY, cm, extraCa);
     }
#ifdef WOLFSSL_CHAIN_CA_DATES
    if (wolfssl_local_ChainCADateErrApplies(ret)) {
        /* A CA cached from a peer's chain may have expired since. An error
         * on cert does not hide that one: the callback is asked about it
         * after it accepts the error on cert. */
        if (dateCheck == 1)
            caDateRet = 0;
        else {
            int* useErrs = dateErrs;
            int useCap = dateErrCap;
            int* useCount = dateErrCount;

            /* The verify callback is asked once per cached chain CA. Collect
             * every date error for that. A caller that passes dateErrs does
             * the same outside this function. */
        #if !defined(NO_WOLFSSL_CM_VERIFY) && \
            (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
            if (useErrs == NULL && caDateOut == NULL &&
                    cm->verifyCallback != NULL) {
                useErrs = localErrs;
                useCap = WOLFSSL_MAX_CHAIN_DEPTH;
                useCount = &localCount;
            }
        #endif
            caDateRet = cm_check_chain_ca_dates(cm, cert->ca, extraCa, caDates,
                (dateCheck == 2) ? atTime : 0, useErrs, useCap, useCount);
        }
        /* An internal failure is not a certificate date the callback may
         * accept. Date errors stay out of ret when the caller asked to
         * handle them after its own date override. */
        if (caDateRet != 0 &&
                caDateRet != WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E) &&
                caDateRet != WC_NO_ERR_TRACE(ASN_AFTER_DATE_E)) {
            ret = caDateRet;
            caDateRet = 0;
            fatal = 1;
        }
        else if (caDateOut != NULL) {
            *caDateOut = caDateRet;
            caDateRet = 0;
        }
        else if (ret == 0) {
            ret = caDateRet;
            caDateRet = 0;
        }
    }
#endif

#ifdef HAVE_CRL
    if (cm->crlEnabled && ((ret == 0) ||
            (ret == WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E)) ||
            (ret == WC_NO_ERR_TRACE(ASN_AFTER_DATE_E)))) {
        crlRet = CheckCertCRLFromCm(cm, cm->crl, cert, extraCa);
        if (crlRet != 0) {
            WOLFSSL_MSG("CheckCertCRL failed");
        }
    }
#endif

    (void)fatal;
    (void)caDateRet;

#if !defined(NO_WOLFSSL_CM_VERIFY) && \
    (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH))
    /* Only a certificate-policy verdict may be handed to the callback; any
     * other error leaves no verified certificate and fails closed. Classify
     * this attempt's own result first so it cannot be lost. */
    if ((ret != 0) && !cm_verify_err_overridable(ret)) {
        fatal = 1;
    }
    if ((crlRet != 0) && !cm_verify_err_overridable(crlRet)) {
        ret = crlRet;
        crlRet = 0;
        fatal = 1;
    }
    /* A prior load failure is what the callback should see, but only when this
     * attempt did not fail closed; it too fails closed when not a verdict. */
    if ((!fatal) && (prev_err != 0)) {
#ifdef WOLFSSL_CHAIN_CA_DATES
        /* prev_err replaces ret. A cached CA date stays for its own
         * callback decision. */
        if (caDateRet == 0 &&
                (ret == WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E) ||
                 ret == WC_NO_ERR_TRACE(ASN_AFTER_DATE_E)))
            caDateRet = ret;
#endif
        ret = prev_err;
        crlRet = 0;
        if (!cm_verify_err_overridable(ret)) {
            fatal = 1;
        }
    }
    /* Use callback to perform verification too if available. */
    if ((!fatal) && cm->verifyCallback) {
        WC_DECLARE_VAR(args, ProcPeerCertArgs, 1, 0);
        buffer certBuf;

    #ifdef WOLFSSL_SMALL_STACK
        /* Allocate memory for object to hold arguments for callback. */
        args = (ProcPeerCertArgs*)XMALLOC(sizeof(ProcPeerCertArgs), cm->heap,
            DYNAMIC_TYPE_TMP_BUFFER);
        if (args == NULL) {
            ret = MEMORY_E;
            fatal = 1;
        }
        if (!fatal)
    #endif
        {
            XMEMSET(args, 0, sizeof(ProcPeerCertArgs));

            /* DER encoding. */
            certBuf.buffer = (byte*)buff;
            certBuf.length = (unsigned int)sz;

            /* One certificate available. */
            args->totalCerts = 1;
            args->certs = &certBuf;
            args->dCert = cert;
            args->dCertInit = 1;

            if (ret == 0) {
                ret = crlRet;
                crlRet = 0;
            }
            /* Use callback to verify certificate. */
            ret = DoVerifyCallback(cm, NULL, ret, args);
        #ifdef WOLFSSL_CHAIN_CA_DATES
            /* Waiving the date error on cert must not waive the one on a
             * cached chain CA. Each cached CA is its own decision. */
            if ((ret == 0) && (caDateRet != 0)) {
                int i;

                if (localCount == 0)
                    ret = DoVerifyCallback(cm, NULL, caDateRet, args);
                for (i = 0; (ret == 0) && (i < localCount); i++)
                    ret = DoVerifyCallback(cm, NULL, localErrs[i], args);
            }
            else if ((ret == 0) && (localCount > 1)) {
                int i;

                /* ret is already the first cached date error. */
                for (i = 1; (ret == 0) && (i < localCount); i++)
                    ret = DoVerifyCallback(cm, NULL, localErrs[i], args);
            }
        #endif
            /* Waiving the date error must not waive the CRL result. */
            if ((ret == 0) && (crlRet != 0)) {
                ret = DoVerifyCallback(cm, NULL, crlRet, args);
                crlRet = 0;
            }
        }
        WC_FREE_VAR_EX(args, cm->heap, DYNAMIC_TYPE_TMP_BUFFER);
    }
#endif
#ifdef HAVE_CRL
    if (!fatal) {
        if (crlErr != NULL) {
            if ((crlRet == 0) && ((ret == WC_NO_ERR_TRACE(CRL_MISSING)) ||
                    (ret == WC_NO_ERR_TRACE(CRL_CERT_REVOKED)) ||
                    (ret == WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR)))) {
                /* The callback rejected it. */
                crlRet = ret;
                ret = 0;
            }
            *crlErr = crlRet;
        }
        else {
            ret = cm_crl_merge(ret, crlRet);
        }
    }
#endif
    (void)crlRet;

    /* Dispose of allocated memory. */
    FreeDecodedCert(cert);
    FreeDer(&der);
    WC_FREE_VAR_EX(cert, cm->heap, DYNAMIC_TYPE_DCERT);

    /* Convert the ret value to a return value. */
    return (ret == 0) ? WOLFSSL_SUCCESS : ret;
}

/* Verify the certificate.
 *
 * Uses the verification callback if available.
 *
 * @param [in] cm        Certificate manager.
 * @param [in] buff      Buffer holding encoded certificate.
 * @param [in] sz        Size in bytes of data in buffer.
 * @param [in] format    Format of encoding. Valid values:
 *                         WOLFSSL_FILETYPE_ASN1, WOLFSSL_FILETYPE_PEM.
 * @param [in] prev_err  Previous error. Passed to callback.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm or buff is NULL or sz is negative or zero.
 * @return  WOLFSSL_BAD_FILETYPE when format is invalid.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  NOT_COMPILED_IN when converting from PEM to DER is not a feature of
 *          the wolfSSL build.
 */
int wolfSSL_CertManagerVerifyBuffer(WOLFSSL_CERT_MANAGER* cm,
    const unsigned char* buff, long sz, int format)
{
    int ret;

    WOLFSSL_ENTER("wolfSSL_CertManagerVerifyBuffer");

    /* Validate parameters. */
    if ((cm == NULL) || (buff == NULL) || (sz <= 0)) {
        ret = BAD_FUNC_ARG;
    }
    else if ((format != WOLFSSL_FILETYPE_ASN1) &&
             (format != WOLFSSL_FILETYPE_PEM)) {
        ret = WOLFSSL_BAD_FILETYPE;
    }
    else {
        /* No previous error. */
        ret = CM_VerifyBuffer_ex(cm, buff, NULL, sz, format, 0, NULL, 0, NULL);
    }

    return ret;
}
#endif /* (!NO_WOLFSSL_CLIENT || !WOLFSSL_NO_CLIENT_AUTH) || OPENSSL_EXTRA */

#ifndef NO_FILESYSTEM

#if (!defined(NO_WOLFSSL_CLIENT) || !defined(WOLFSSL_NO_CLIENT_AUTH)) || \
    defined(OPENSSL_EXTRA)
/* Verify the certificate loaded from a file.
 *
 * Uses the verification callback if available.
 *
 * @param [in] cm        Certificate manager.
 * @param [in] format    Format of encoding. Valid values:
 *                         WOLFSSL_FILETYPE_ASN1, WOLFSSL_FILETYPE_PEM.
 * @param [in] prev_err  Previous error. Passed to callback.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm or buff is NULL or sz is negative.
 * @return  WOLFSSL_BAD_FILETYPE when format is invalid.
 * @return  WOLFSSL_BAD_FILE when reading the certificate file fails.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  NOT_COMPILED_IN when converting from PEM to DER is not a feature of
 *          the wolfSSL build.
 */
int wolfSSL_CertManagerVerify(WOLFSSL_CERT_MANAGER* cm, const char* fname,
    int format)
{
    int    ret = WOLFSSL_SUCCESS;
#ifndef WOLFSSL_SMALL_STACK
    byte   staticBuffer[FILE_BUFFER_SIZE];
#endif
    byte*  buff = NULL;
    long   sz = 0;
    XFILE  file = XBADFILE;

    WOLFSSL_ENTER("wolfSSL_CertManagerVerify");

#ifndef WOLFSSL_SMALL_STACK
    buff = staticBuffer;
#endif

    /* Validate parameters. cm and format validated in:
     *   wolfSSL_CertManagerVerifyBuffer */
    if ((cm == NULL) || (fname == NULL)) {
        ret = BAD_FUNC_ARG;
    }

    /* Open the file containing a certificate. */
    if ((ret == WOLFSSL_SUCCESS) &&
            ((file = XFOPEN(fname, "rb")) == XBADFILE)) {
        ret = WOLFSSL_BAD_FILE;
    }
    /* Get the length of the file. */
    if (ret == WOLFSSL_SUCCESS) {
        ret = wolfssl_file_len(file, &sz);
        if (ret == 0) {
            ret = WOLFSSL_SUCCESS;
        }
    }
    /* Allocate dynamic memory for file contents if no static buffer or too
     * small. */
#ifndef WOLFSSL_SMALL_STACK
    if ((ret == WOLFSSL_SUCCESS) && (sz > (long)sizeof(staticBuffer)))
#else

    if (ret == WOLFSSL_SUCCESS)
#endif
    {
        WOLFSSL_MSG("Getting dynamic buffer");
        buff = (byte*)XMALLOC((size_t)sz, cm->heap, DYNAMIC_TYPE_FILE);
        if (buff == NULL) {
            ret = WOLFSSL_BAD_FILE;
        }
    }
    /* Read all the file into buffer. */
    if ((ret == WOLFSSL_SUCCESS) && (XFREAD(buff, 1, (size_t)sz, file) !=
            (size_t)sz)) {
        ret = WOLFSSL_BAD_FILE;
    }
    /* Close file if opened. */
    if (file != XBADFILE) {
        XFCLOSE(file);
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Verify the certificate read. */
        ret = wolfSSL_CertManagerVerifyBuffer(cm, buff, sz, format);
    }

    /* Dispose of buffer if it was allocated. */
#ifndef WOLFSSL_SMALL_STACK
    if (buff != staticBuffer)
#endif
    {
        if (cm != NULL) {
            XFREE(buff, cm->heap, DYNAMIC_TYPE_FILE);
        }
    }
    return ret;
}
#endif

/* Load the CA file and/or certificate files in a path.
 *
 * @param [in] cm    Certificate manager.
 * @param [in] file  Name of CA file.
 * @param [in] path  Path to a directory containing certificates.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FATAL_ERROR when cm is NULL or unable to create WOLFSSL_CTX.
 * @return  Otherwise failure.
 */
int wolfSSL_CertManagerLoadCA(WOLFSSL_CERT_MANAGER* cm, const char* file,
                             const char* path)
{
    int ret = WOLFSSL_SUCCESS;
    WOLFSSL_CTX* tmp = NULL;

    WOLFSSL_ENTER("wolfSSL_CertManagerLoadCA");

    /* Validate parameters. file and path validated in:
     *   wolfSSL_CTX_load_verify_locations*/
    if (cm == NULL) {
        WOLFSSL_MSG("No CertManager error");
        ret = WOLFSSL_FATAL_ERROR;
    }
    /* Create temporary WOLFSSL_CTX. */
    if ((ret == WOLFSSL_SUCCESS) && ((tmp =
        wolfSSL_CTX_new_ex(cm_pick_method(cm->heap), cm->heap)) == NULL)) {
        WOLFSSL_MSG("CTX new failed");
        ret = WOLFSSL_FATAL_ERROR;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Some configurations like OPENSSL_COMPATIBLE_DEFAULTS may turn off
         * verification by default. Let's restore our desired defaults. */
        wolfSSL_CTX_set_verify(tmp, WOLFSSL_VERIFY_DEFAULT, NULL);

        /* Replace certificate manager with one to load certificate/s into. */
        wolfSSL_CertManagerFree(tmp->cm);
        tmp->cm = cm;

        /* Load certificate from file and path. */
        ret = wolfSSL_CTX_load_verify_locations(tmp, file, path);

        /* Clear certificate manager in WOLFSSL_CTX so it won't be freed. */
        tmp->cm = NULL;
    }

    /* Dispose of temporary WOLFSSL_CTX. */
    wolfSSL_CTX_free(tmp);
    return ret;
}

#endif /* NO_FILESYSTEM */

#if defined(PERSIST_CERT_CACHE)

/* Version of layout of cache of CA certificates. */
#define WOLFSSL_CACHE_CERT_VERSION 3

/* CA certificates cache information. */
typedef struct {
    /* Cache certificate layout version id. */
    int version;
    /* Number of hash table rows. Maximum of CA_TABLE_SIZE. */
    int rows;
    /* Number of columns per row. */
    int columns[CA_TABLE_SIZE];
    /* Size of Signer object. */
    int signerSz;
} CertCacheHeader;

/* current cert persistence layout is:

   1) CertCacheHeader
   2) caTable

   update WOLFSSL_CERT_CACHE_VERSION if change layout for the following
   PERSIST_CERT_CACHE functions
*/


/* Return number of bytes of memory needed to persist this signer.
 *
 * Assumes we have locked CA table.
 *
 * @param [in] Signer  Signer entry in CA table.
 * @return  Number of bytes.
 */
static WC_INLINE int cm_get_signer_memory(Signer* signer)
{
    int sz = sizeof(signer->pubKeySize) + sizeof(signer->keyOID)
           + sizeof(signer->nameLen)    + sizeof(signer->subjectNameHash)
           + 1;   /* Side limit. */

#if !defined(NO_SKID)
        sz += (int)sizeof(signer->subjectKeyIdHash);
#endif

    /* Add dynamic bytes needed. */
    sz += (int)signer->pubKeySize;
    sz += signer->nameLen;

    return sz;
}


/* Return number of bytes of memory needed to persist this row.
 *
 * Assumes we have locked CA table.
 *
 * @param [in] row  A row of signers from the CA table.
 * @return  Number of bytes.
 */
static WC_INLINE int cm_get_cert_cache_row_memory(Signer* row)
{
    int sz = 0;

    /* Each signer in row. */
    while (row != NULL) {
        /* Add in size of this signer. */
        sz += cm_get_signer_memory(row);
        row = row->next;
    }

    return sz;
}


/* Return the number of bytes of memory to persist cert cache.
 *
 * Assumes we have locked CA table.
 *
 * @param [in] cm  Certificate manager.
 * @return  Number of bytes.
 */
static WC_INLINE int cm_get_cert_cache_mem_size(WOLFSSL_CERT_MANAGER* cm)
{
    int sz;
    int i;

    sz = sizeof(CertCacheHeader);

    /* Each row in table. */
    for (i = 0; i < CA_TABLE_SIZE; i++) {
        /* Add in size of this row. */
        sz += cm_get_cert_cache_row_memory(cm->caTable[i]);
    }

    return sz;
}


/* Get count of columns for each row.
 *
 * Assumes we have locked CA table.
 *
 * @param [in] cm       Certificate manager.
 * @param [in] columns  Array of row counts.
 */
static WC_INLINE void cm_set_cert_header_Columns(WOLFSSL_CERT_MANAGER* cm,
    int* columns)
{
    int     i;
    Signer* row;

    /* Each row in table. */
    for (i = 0; i < CA_TABLE_SIZE; i++) {
        int count = 0;

        /* Get row from table. */
        row = cm->caTable[i];
        /* Each entry in row. */
        while (row != NULL) {
            /* Update count. */
            ++count;
            row = row->next;
        }
        /* Store row count. */
        columns[i] = count;
    }
}


/* Restore whole cert row from memory,
 *
 * Assumes we have locked CA table.
 *
 * @param [in] cm       Certificate manager.
 * @param [in] current  Buffer containing rows.
 * @param [in] row      Row number being restored.
 * @param [in] listSz   Number of entries in row.
 * @param [in] end      End of data in buffer.
 * @return  Number of bytes consumed on success.
 * @return  PARSE_ERROR when listSz is less than zero.
 * @return  BUFFER_E when buffer is too small.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  Negative value on error.
 */
static WC_INLINE int cm_restore_cert_row(WOLFSSL_CERT_MANAGER* cm,
    byte* current, int row, int listSz, const byte* end)
{
    int ret = 0;
    int idx = 0;

    /* Validate parameters. */
    if (listSz < 0) {
        WOLFSSL_MSG("Row header corrupted, negative value");
        ret = PARSE_ERROR;
    }

    /* Process all entries. */
    while ((ret == 0) && (listSz > 0)) {
        Signer* signer = NULL;
        byte*   publicKey;
        byte*   start = current + idx;  /* for end checks on this signer */
        int     minSz = sizeof(signer->pubKeySize) + sizeof(signer->keyOID) +
                      sizeof(signer->nameLen) +
                      sizeof(signer->subjectNameHash) + 1;
        #ifndef NO_SKID
                minSz += (int)sizeof(signer->subjectKeyIdHash);
        #endif

        /* Check minimal size of bytes available. */
        if (start + minSz > end) {
            WOLFSSL_MSG("Would overread restore buffer");
            ret = BUFFER_E;
        }
        /* Make a new signer. */
        if ((ret == 0) && ((signer = wc_local_MakeSigner(cm->heap)) == NULL)) {
            ret = MEMORY_E;
        }

        if (ret == 0) {
            /* Copy in public key size. */
            XMEMCPY(&signer->pubKeySize, current + idx,
                sizeof(signer->pubKeySize));
            idx += (int)sizeof(signer->pubKeySize);

            /* Copy in public key OID. */
            XMEMCPY(&signer->keyOID, current + idx, sizeof(signer->keyOID));
            idx += (int)sizeof(signer->keyOID);

            /* Check bytes available for public key. */
            if (start + minSz + signer->pubKeySize > end) {
                WOLFSSL_MSG("Would overread restore buffer");
                ret = BUFFER_E;
            }
        }
        if (ret == 0) {
            /* Allocate memory for public key to be stored in. */
            publicKey = (byte*)XMALLOC(signer->pubKeySize, cm->heap,
                DYNAMIC_TYPE_KEY);
            if (publicKey == NULL) {
                ret = MEMORY_E;
            }
        }

        if (ret == 0) {
            /* Copy in public key. */
            XMEMCPY(publicKey, current + idx, signer->pubKeySize);
            signer->publicKey = publicKey;
            idx += (int)signer->pubKeySize;

            /* Copy in certificate name length. */
            XMEMCPY(&signer->nameLen, current + idx, sizeof(signer->nameLen));
            idx += (int)sizeof(signer->nameLen);

            /* Check bytes available for certificate name. */
            if (start + minSz + signer->pubKeySize + signer->nameLen > end) {
                WOLFSSL_MSG("Would overread restore buffer");
                ret = BUFFER_E;
            }
        }
        if (ret == 0) {
            /* Allocate memory for public key to be stored in. */
            signer->name = (char*)XMALLOC((size_t)signer->nameLen, cm->heap,
                DYNAMIC_TYPE_SUBJECT_CN);
            if (signer->name == NULL) {
                ret = MEMORY_E;
            }
        }

        if (ret == 0) {
            /* Copy in certificate name. */
            /* safe cast -- allocated by above XMALLOC(). */
            XMEMCPY((void *)(wc_ptr_t)signer->name, current + idx,
                    (size_t)signer->nameLen);
            idx += signer->nameLen;

            /* Copy in hash of subject name. */
            XMEMCPY(signer->subjectNameHash, current + idx, SIGNER_DIGEST_SIZE);
            idx += SIGNER_DIGEST_SIZE;

        #ifndef NO_SKID
            /* Copy in hash of subject key. */
            XMEMCPY(signer->subjectKeyIdHash, current + idx,SIGNER_DIGEST_SIZE);
            idx += SIGNER_DIGEST_SIZE;
        #endif

            /* Copy in the sides that may not anchor to it. */
        #ifdef WOLFSSL_SYS_CA_CERTS
            WOLFSSL_ATOMIC_STORE(signer->sysCaNoSides,
                (unsigned int)(current[idx] & WOLFSSL_CA_ALL_SIDES));
        #else
            if (current[idx] != 0) {
                WOLFSSL_MSG("Side limit of a cached CA not supported");
                ret = CACHE_MATCH_ERROR;
            }
        #endif
            idx++;
        }

        if (ret == 0) {
            /* Make next Signer the head of the row. */
            signer->next = cm->caTable[row];
            /* Add Signer to start of row. */
            cm->caTable[row] = signer;

            /* Done one more Signer. */
            --listSz;
        }

        if ((ret != 0) && (signer != NULL)) {
            /* Dispose of allocated signer. */
            wc_local_FreeSigner(signer, cm->heap);
        }
    }

    if (ret == 0) {
        /* Return the number of bytes used on success. */
        ret = idx;
    }
    return ret;
}


/* Store whole CA certificate row into memory.
 *
 * Assumes we have locked CA table.
 *
 * @param [in] cm       Certificate manager.
 * @param [in] current  Buffer to write to.
 * @param [in] row      Row number being stored.
 * @return  Number of bytes added.
 */
static WC_INLINE int cm_store_cert_row(WOLFSSL_CERT_MANAGER* cm, byte* current,
    int row)
{
    int     added  = 0;
    Signer* list;

    /* Get the row - a linked list. */
    list  = cm->caTable[row];
    /* Each certificate in row. */
    while (list != NULL) {
        /* Public key size. */
        XMEMCPY(current + added, &list->pubKeySize, sizeof(list->pubKeySize));
        added += (int)sizeof(list->pubKeySize);

        /* Public key OID. */
        XMEMCPY(current + added, &list->keyOID,     sizeof(list->keyOID));
        added += (int)sizeof(list->keyOID);

        /* Public key. */
        XMEMCPY(current + added, list->publicKey, (size_t)list->pubKeySize);
        added += (int)list->pubKeySize;

        /* Certificate name length. */
        XMEMCPY(current + added, &list->nameLen, sizeof(list->nameLen));
        added += (int)sizeof(list->nameLen);

        /* Certificate name. */
        XMEMCPY(current + added, list->name, (size_t)list->nameLen);
        added += list->nameLen;

        /* Hash of subject name. */
        XMEMCPY(current + added, list->subjectNameHash, SIGNER_DIGEST_SIZE);
        added += SIGNER_DIGEST_SIZE;

    #ifndef NO_SKID
        /* Hash of public key. */
        XMEMCPY(current + added, list->subjectKeyIdHash,SIGNER_DIGEST_SIZE);
        added += SIGNER_DIGEST_SIZE;
    #endif

        /* Sides that may not anchor to it. */
        current[added] = SIGNER_NO_SIDES(list);
        added++;

        /* Next certificate in row. */
        list = list->next;
    }

    return added;
}


/* Persist CA certificate cache to memory.
 *
 * Assumes we have locked CA table.
 *
 * @param [in] cm   Certificate manager.
 * @param [in] mem  Memory to persist into.
 * @param [in] sz   Size in bytes of memory.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BUFFER_E when memory is too small.
 */
static WC_INLINE int cm_do_mem_save_cert_cache(WOLFSSL_CERT_MANAGER* cm,
    void* mem, int sz)
{
    int ret = WOLFSSL_SUCCESS;
    int realSz;
    int i;

    WOLFSSL_ENTER("cm_do_mem_save_cert_cache");

    /* Calculate amount of memory required to store CA certificate table. */
    realSz = cm_get_cert_cache_mem_size(cm);
    if (realSz > sz) {
        WOLFSSL_MSG("Mem output buffer too small");
        ret = BUFFER_E;
    }
    if (ret == WOLFSSL_SUCCESS) {
        byte*           current;
        CertCacheHeader hdr;

        /* Create header for storage. */
        hdr.version  = WOLFSSL_CACHE_CERT_VERSION;
        hdr.rows     = CA_TABLE_SIZE;
        cm_set_cert_header_Columns(cm, hdr.columns);
        hdr.signerSz = (int)sizeof(Signer);

        /* Copy header into memory. */
        XMEMCPY(mem, &hdr, sizeof(CertCacheHeader));
        current = (byte*)mem + sizeof(CertCacheHeader);

        /* Each row of table. */
        for (i = 0; i < CA_TABLE_SIZE; ++i) {
            /* Append row to memory. */
            current += cm_store_cert_row(cm, current, i);
        }
    }

    return ret;
}


#if !defined(NO_FILESYSTEM)

/* Persist CA certificate cache to file.
 *
 * Locks CA table.
 *
 * @param [in] cm     Certificate manager.
 * @param [in] fname  File name to write to.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_BAD_FILE when opening file fails.
 * @return  BAD_MUTEX_E when locking fails.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  FWRITE_ERROR when writing to file fails.
 */
int CM_SaveCertCache(WOLFSSL_CERT_MANAGER* cm, const char* fname)
{
    XFILE file;
    int   ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("CM_SaveCertCache");

    /* Open file for writing. */
    file = XFOPEN(fname, "w+b");
    if (file == XBADFILE) {
       WOLFSSL_MSG("Couldn't open cert cache save file");
       ret = WOLFSSL_BAD_FILE;
    }

    /* Lock CA table. */
    if ((ret == WOLFSSL_SUCCESS) && (wc_LockMutex(&cm->caLock) != 0)) {
        WOLFSSL_MSG("wc_LockMutex on caLock failed");
        ret = BAD_MUTEX_E;
    }

    if (ret == WOLFSSL_SUCCESS) {
        byte* mem;
        /* Calculate size of memory required to store CA table. */
        size_t memSz = (size_t)cm_get_cert_cache_mem_size(cm);
        /* Allocate memory to hold CA table. */
        mem = (byte*)XMALLOC(memSz, cm->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (mem == NULL) {
            WOLFSSL_MSG("Alloc for tmp buffer failed");
            ret = MEMORY_E;
        }
        if (ret == WOLFSSL_SUCCESS) {
            /* Store CA table in memory. */
            ret = cm_do_mem_save_cert_cache(cm, mem, (int)memSz);
        }
        if (ret == WOLFSSL_SUCCESS) {
            /* Write memory to file. */
            int sz = (int)XFWRITE(mem, memSz, 1, file);
            if (sz != 1) {
                WOLFSSL_MSG("Cert cache file write failed");
                ret = FWRITE_ERROR;
            }
        }
        XFREE(mem, cm->heap, DYNAMIC_TYPE_TMP_BUFFER);

        /* Unlock CA table. */
        wc_UnLockMutex(&cm->caLock);
    }

    /* Close file. */
    if (file != XBADFILE) {
        XFCLOSE(file);
    }
    return ret;
}


/* Restore CA certificate cache from file.
 *
 * @param [in] cm     Certificate manager.
 * @param [in] fname  File name to write to.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_BAD_FILE when opening or using file fails.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  FREAD_ERROR when reading from file fails.
 */
int CM_RestoreCertCache(WOLFSSL_CERT_MANAGER* cm, const char* fname)
{
    XFILE file;
    int   ret = WOLFSSL_SUCCESS;
    int   memSz = 0;
    byte* mem = NULL;

    WOLFSSL_ENTER("CM_RestoreCertCache");

    /* Open file for reading. */
    file = XFOPEN(fname, "rb");
    if (file == XBADFILE) {
       WOLFSSL_MSG("Couldn't open cert cache save file");
       ret = WOLFSSL_BAD_FILE;
    }

    if (ret == WOLFSSL_SUCCESS) {
        /* Read file into allocated memory. */
        ret = wolfssl_read_file(file, (char**)&mem, &memSz);
        if (ret == 0) {
            ret = WOLFSSL_SUCCESS;
        }
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Create the CA certificate table from memory. */
        ret = CM_MemRestoreCertCache(cm, mem, memSz);
        if (ret != WOLFSSL_SUCCESS) {
            WOLFSSL_MSG("Mem restore cert cache failed");
        }
    }

    /* Dispose of dynamic memory read into. */
    XFREE(mem, cm->heap, DYNAMIC_TYPE_TMP_BUFFER);
    /* Close file. */
    if (file != XBADFILE) {
        XFCLOSE(file);
    }
    return ret;
}

#endif /* NO_FILESYSTEM */


/* Persist CA certificate cache to memory.
 *
 * Locks CA table.
 *
 * @param [in]  cm    Certificate manager.
 * @param [in]  mem   Memory to persist into.
 * @param [in]  sz    Size in bytes of memory.
 * @param [out] used  Number of bytes used when persisting cache.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_MUTEX_E when locking fails.
 * @return  BUFFER_E when memory is too small.
 */
int CM_MemSaveCertCache(WOLFSSL_CERT_MANAGER* cm, void* mem, int sz, int* used)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("CM_MemSaveCertCache");

    /* Lock CA table. */
    if (wc_LockMutex(&cm->caLock) != 0) {
        WOLFSSL_MSG("wc_LockMutex on caLock failed");
        ret = BAD_MUTEX_E;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Save CA table into memory. */
        ret = cm_do_mem_save_cert_cache(cm, mem, sz);
        if (ret == WOLFSSL_SUCCESS) {
            /* Get the number of bytes used. */
            *used  = cm_get_cert_cache_mem_size(cm);
        }

        /* Unlock CA table. */
        wc_UnLockMutex(&cm->caLock);
    }

    return ret;
}


/* Restore CA certificate table from memory,
 *
 * Locks CA table.
 *
 * @param [in] cm   Certificate manager.
 * @param [in] mem  Buffer containing rows.
 * @param [in] sz   Size in bytes of data in buffer.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BUFFER_E when buffer is too small.
 * @return  BAD_MUTEX_E when locking fails.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int CM_MemRestoreCertCache(WOLFSSL_CERT_MANAGER* cm, const void* mem, int sz)
{
    int ret = WOLFSSL_SUCCESS;
    int i;
    CertCacheHeader* hdr = (CertCacheHeader*)mem;
    byte*            current = (byte*)mem + sizeof(CertCacheHeader);
    byte*            end     = (byte*)mem + sz;  /* don't go over */

    WOLFSSL_ENTER("CM_MemRestoreCertCache");

    /* Check memory available is bigger than cache header. */
    if ((sz < (int)sizeof(CertCacheHeader)) || (current > end)) {
        WOLFSSL_MSG("Cert Cache Memory buffer too small");
        ret = BUFFER_E;
    }

    /* Validate the cache header. */
    if ((ret == WOLFSSL_SUCCESS) &&
            ((hdr->version  != WOLFSSL_CACHE_CERT_VERSION) ||
             (hdr->rows     != CA_TABLE_SIZE) ||
             (hdr->signerSz != (int)sizeof(Signer)))) {
        WOLFSSL_MSG("Cert Cache Memory header mismatch");
        ret = CACHE_MATCH_ERROR;
    }

    /* Lock CA table. */
    if ((ret == WOLFSSL_SUCCESS) && (wc_LockMutex(&cm->caLock) != 0)) {
        WOLFSSL_MSG("wc_LockMutex on caLock failed");
        ret = BAD_MUTEX_E;
    }

    if (ret == WOLFSSL_SUCCESS) {
        /* Dispose of current CA certificate table. */
        FreeSignerTable(cm->caTable, CA_TABLE_SIZE, cm->heap);

        /* Each row. */
        for (i = 0; i < CA_TABLE_SIZE; ++i) {
            /* Restore a row from memory. */
            int added = cm_restore_cert_row(cm, current, i, hdr->columns[i],
                end);
            /* Bail on error. */
            if (added < 0) {
                WOLFSSL_MSG("cm_restore_cert_row error");
                ret = added;
                break;
            }
            /* Update pointer to data of next row. */
            current += added;
        }

        /* Unlock CA table. */
        wc_UnLockMutex(&cm->caLock);
    }

    return ret;
}


/* Calculate size of CA certificate cache when persisted to memory.
 *
 * Locks CA table.
 *
 * @param [in] cm  Certificate manager.
 * @return  Number of bytes on success.
 * @return  BAD_MUTEX_E when locking fails.
 */
int CM_GetCertCacheMemSize(WOLFSSL_CERT_MANAGER* cm)
{
    int ret;

    WOLFSSL_ENTER("CM_GetCertCacheMemSize");

    /* Lock CA table. */
    if (wc_LockMutex(&cm->caLock) != 0) {
        WOLFSSL_MSG("wc_LockMutex on caLock failed");
        ret = BAD_MUTEX_E;
    }
    else {
        /* Calculate memory size. */
        ret = cm_get_cert_cache_mem_size(cm);

        /* Unlock CA table. */
        wc_UnLockMutex(&cm->caLock);
    }

    return ret;
}

#endif /* PERSIST_CERT_CACHE */

/*******************************************************************************
 * CRL handling
 ******************************************************************************/

/* Enables/disables the use of CRLs when validating certificates.
 *
 * @param [in] cm       Certificate manager.
 * @param [in] options  Options for using CRLs. Valid flags:
 *                        WOLFSSL_CRL_CHECKALL, WOLFSSL_CRL_CHECK.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FAILURE when initializing the CRL object fails.
 * @return  BAD_FUNC_ARG when cm is NULL.
 * @return  BAD_MUTEX_E when locking the certificate manager fails.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  NOT_COMPILED_IN when the CRL feature is disabled.
 */
int wolfSSL_CertManagerEnableCRL(WOLFSSL_CERT_MANAGER* cm, int options)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerEnableCRL");

    (void)options;

    /* Validate parameters. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }

#if defined(OPENSSL_COMPATIBLE_DEFAULTS)
    /* If disabling then don't worry about whether CRL feature is enabled. */
    if ((ret == WOLFSSL_SUCCESS) && (options == 0)) {
        /* Disable leaf CRL check. */
        cm->crlEnabled = 0;
        /* Disable all CRL checks. */
        cm->crlCheckAll = 0;
    }
    else
#endif
    if (ret == WOLFSSL_SUCCESS) {
#ifndef HAVE_CRL
        /* CRL feature not enabled. */
        ret = NOT_COMPILED_IN;
#else
        /* Create CRL object if not present. */
        if (cm->crl == NULL) {
            WOLFSSL_CRL* crl;

            /* Serialize creation so that concurrent callers cannot both
             * allocate a CRL object. */
            if (wc_LockMutex(&cm->caLock) != 0) {
                WOLFSSL_MSG("wc_LockMutex on caLock failed");
                ret = BAD_MUTEX_E;
            }
            else {
                /* Another thread may have created the object already. */
                if (cm->crl == NULL) {
                    /* Allocate memory for CRL object. */
                    crl = (WOLFSSL_CRL*)XMALLOC(sizeof(WOLFSSL_CRL), cm->heap,
                                                DYNAMIC_TYPE_CRL);
                    if (crl == NULL) {
                        ret = MEMORY_E;
                    }
                    else {
                        /* Reset fields of CRL object. */
                        XMEMSET(crl, 0, sizeof(WOLFSSL_CRL));
                        /* Initialize CRL object. */
                        if (InitCRL(crl, cm) != 0) {
                            WOLFSSL_MSG("Init CRL failed");
                            /* A failed InitCRL() has already released whatever
                             * it managed to take, so only the memory is left
                             * to dispose of. FreeCRL() would free the lock and
                             * the condition variable a second time. */
                            XFREE(crl, cm->heap, DYNAMIC_TYPE_CRL);
                            ret = WOLFSSL_FAILURE;
                        }
                        else {
                        #if defined(HAVE_CRL_IO) && defined(USE_WOLFSSL_IO)
                            /* Set before publishing: a thread that picks the
                             * object up must not find it without a lookup
                             * callback and fall back to CRL_MISSING. */
                            crl->crlIOCb = EmbedCrlLookup;
                        #endif
                            /* Publish only once fully initialized so that
                             * other threads never see a half-built object. */
                            cm->crl = crl;
                        }
                    }
                }
                wc_UnLockMutex(&cm->caLock);
            }
        }

        if (ret == WOLFSSL_SUCCESS) {
        #if defined(HAVE_CRL_IO) && defined(USE_WOLFSSL_IO)
            /* Redundant for an object created above, but the CRL object can
             * also have been published by wolfSSL_X509_STORE_add_crl(), which
             * does not set the lookup callback. */
            cm->crl->crlIOCb = EmbedCrlLookup;
        #endif
        #if defined(OPENSSL_COMPATIBLE_DEFAULTS)
            if ((options & WOLFSSL_CRL_CHECKALL) ||
                (options & WOLFSSL_CRL_CHECK))
        #endif
            {
                /* Enable leaf CRL check. */
                cm->crlEnabled = 1;
                if (options & WOLFSSL_CRL_CHECKALL) {
                    /* Enable all CRL check. */
                    cm->crlCheckAll = 1;
                }
            }
        }
#endif
    }

    return ret;
}


/* Disables the CRL checks.
 *
 * @param [in] cm  Certificate manager.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 */
int wolfSSL_CertManagerDisableCRL(WOLFSSL_CERT_MANAGER* cm)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerDisableCRL");

    /* Validate parameter. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Disable CRL checking. */
        cm->crlEnabled = 0;
        cm->crlCheckAll = 0;
    }

    return ret;
}

#ifdef HAVE_CRL

/* Load CRL for use.
 *
 * @param [in] cm    Certificate manager.
 * @param [in] buff  Buffer holding CRL.
 * @param [in] sz    Size in bytes of CRL in buffer.
 * @param [in] type  Format of encoding. Valid values:
 *                     WOLFSSL_FILETYPE_ASN1, WOLFSSL_FILETYPE_PEM.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm or buff is NULL or sz is negative or zero.
 * @return  DUPE_ENTRY_E if the same or a newer CRL already exists in the cm.
 * @return  WOLFSSL_FATAL_ERROR when creating CRL object fails.
 */
int wolfSSL_CertManagerLoadCRLBuffer(WOLFSSL_CERT_MANAGER* cm,
    const unsigned char* buff, long sz, int type)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerLoadCRLBuffer");

    /* Validate parameters. */
    if ((cm == NULL) || (buff == NULL) || (sz <= 0)) {
        ret = BAD_FUNC_ARG;
    }

    /* Create a CRL object if not available and enable CRL checking. */
    if ((ret == WOLFSSL_SUCCESS) && (cm->crl == NULL) &&
            (wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK) !=
             WOLFSSL_SUCCESS)) {
        WOLFSSL_MSG("Enable CRL failed");
        ret = WOLFSSL_FATAL_ERROR;
    }

    if (ret == WOLFSSL_SUCCESS) {
        /* Load CRL into CRL object of the certificate manager. */
        ret = BufferLoadCRL(cm->crl, buff, sz, type, VERIFY);
    }

    return ret;
}

/* Free the CRL object of the certificate manager.
 *
 * @param [in] cm  Certificate manager.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 */
int wolfSSL_CertManagerFreeCRL(WOLFSSL_CERT_MANAGER* cm)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerFreeCRL");

    /* Validate parameter. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    /* Check whether CRL object exists. */
    if ((ret == WOLFSSL_SUCCESS) && (cm->crl != NULL)) {
        /* Dispose of CRL object - indicating dynamically allocated. */
        FreeCRL(cm->crl, 1);
        cm->crl = NULL;
    }

    return ret;
}

/* Check DER encoded certificate against CRLs if checking enabled.
 *
 * @param [in] cm   Certificate manager.
 * @param [in] der  DER encode certificate.
 * @param [in] sz   Size in bytes of DER encode certificate.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm or der is NULL or sz is negative or zero.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int wolfSSL_CertManagerCheckCRL(WOLFSSL_CERT_MANAGER* cm,
    const unsigned char* der, int sz)
{
    int ret = 0;
    WC_DECLARE_VAR(cert, DecodedCert, 1, 0);

    WOLFSSL_ENTER("wolfSSL_CertManagerCheckCRL");

    /* Validate parameters. */
    if ((cm == NULL) || (der == NULL) || (sz <= 0)) {
        ret = BAD_FUNC_ARG;
    }

    /* Check if CRL checking enabled. */
    if ((ret == 0) && cm->crlEnabled) {
        /* Allocate memory for decoded certificate. */
        WC_ALLOC_VAR_EX(cert, DecodedCert, 1, NULL, DYNAMIC_TYPE_DCERT,
            ret=MEMORY_E);
        if (WC_VAR_OK(cert))
        {
            /* Initialize decoded certificate with buffer. */
            InitDecodedCert(cert, der, (word32)sz, NULL);

            /* Parse certificate and perform CRL checks. */
            ret = ParseCertRelative(cert, CERT_TYPE, VERIFY_CRL, cm, NULL);
            if ((ret != 0) &&
                    (ret != WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E)) &&
                    (ret != WC_NO_ERR_TRACE(ASN_AFTER_DATE_E))) {
                WOLFSSL_MSG("ParseCert failed");
            }
            else {
                /* A date error is returned only after the parse completed,
                 * so still answer the revocation question that was asked. */
                ret = cm_crl_merge(ret,
                    CheckCertCRLFromCm(cm, cm->crl, cert, NULL));
            }

            /* Dispose of dynamically allocated memory. */
            FreeDecodedCert(cert);
            WC_FREE_VAR_EX(cert, NULL, DYNAMIC_TYPE_DCERT);
        }
    }

    return (ret == 0) ? WOLFSSL_SUCCESS : ret;
}

/* Set the missing CRL callback.
 *
 * @param [in] cm  Certificate manager.
 * @param [in] cb  Missing CRL callback.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 */
int wolfSSL_CertManagerSetCRL_Cb(WOLFSSL_CERT_MANAGER* cm, CbMissingCRL cb)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerSetCRL_Cb");

    /* Validate parameters. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Store callback. */
        cm->cbMissingCRL = cb;
    }

    return ret;
}

int wolfSSL_CertManagerSetCRL_ErrorCb(WOLFSSL_CERT_MANAGER* cm, crlErrorCb cb,
                                      void* ctx)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerSetCRL_Cb");

    /* Validate parameters. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Store callback. */
        cm->crlCb = cb;
        cm->crlCbCtx = ctx;
    }

    return ret;
}

#ifdef HAVE_CRL_UPDATE_CB
int wolfSSL_CertManagerGetCRLInfo(WOLFSSL_CERT_MANAGER* cm, CrlInfo* info,
    const byte* buff, long sz, int type)
{
    return GetCRLInfo(cm->crl, info, buff, sz, type);
}

/* Set the callback to be called when a CRL entry has
 * been replaced by a newer CRL from the same issuer.
 *
 * @param [in] cm  Certificate manager.
 * @param [in] cb  CRL update callback.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 */
int wolfSSL_CertManagerSetCRLUpdate_Cb(WOLFSSL_CERT_MANAGER* cm, CbUpdateCRL cb)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerSetCRLUpdate_Cb");

    /* Validate parameters. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Store callback. */
        cm->cbUpdateCRL = cb;
    }

    return ret;
}
#endif

#ifdef HAVE_CRL_IO
/* Set the CRL I/O callback.
 *
 * @param [in] cm  Certificate manager.
 * @param [in] cb  CRL I/O callback.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 */
int wolfSSL_CertManagerSetCRL_IOCb(WOLFSSL_CERT_MANAGER* cm, CbCrlIO cb)
{
    int ret = WOLFSSL_SUCCESS;

    /* Validate parameters. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == WOLFSSL_SUCCESS) && (cm->crl != NULL)) {
        /* Store callback. */
        cm->crl->crlIOCb = cb;
    }

    return ret;
}
#endif

#ifndef NO_FILESYSTEM
/* Load CRL/s from path with the option of monitoring for changes.
 *
 * @param [in] cm       Certificate manager.
 * @param [in] path     Path to a directory containing CRLs.
 * @param [in] type     Format of encoding. Valid values:
 *                        WOLFSSL_FILETYPE_ASN1, WOLFSSL_FILETYPE_PEM.
 * @param [in] monitor  Whether to monitor path for changes to files.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm or path is NULL.
 * @return  WOLFSSL_FATAL_ERROR when enabling CRLs fails.
 */
int wolfSSL_CertManagerLoadCRL(WOLFSSL_CERT_MANAGER* cm, const char* path,
    int type, int monitor)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerLoadCRL");

    /* Validate parameters. */
    if ((cm == NULL) || (path == NULL)) {
        ret = BAD_FUNC_ARG;
    }

    /* Create a CRL object if not available. */
    if ((ret == WOLFSSL_SUCCESS) && (cm->crl == NULL) &&
            (wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK) !=
             WOLFSSL_SUCCESS)) {
        WOLFSSL_MSG("Enable CRL failed");
        ret = WOLFSSL_FATAL_ERROR;
    }

    if (ret == WOLFSSL_SUCCESS) {
        /* Load CRLs from path into CRL object of certificate manager. */
        ret = LoadCRL(cm->crl, path, type, monitor);
    }

    return ret;
}

/* Load CRL from file.
 *
 * @param [in] cm    Certificate manager.
 * @param [in] file  Path to a directory containing CRLs.
 * @param [in] type  Format of encoding. Valid values:
 *                       WOLFSSL_FILETYPE_ASN1, WOLFSSL_FILETYPE_PEM.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm or file is NULL.
 * @return  WOLFSSL_FATAL_ERROR when enabling CRLs fails.
 */
int wolfSSL_CertManagerLoadCRLFile(WOLFSSL_CERT_MANAGER* cm, const char* file,
    int type)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerLoadCRLFile");

    /* Validate parameters. */
    if ((cm == NULL) || (file == NULL)) {
        ret = BAD_FUNC_ARG;
    }

    /* Create a CRL object if not available. */
    if ((ret == WOLFSSL_SUCCESS) && (cm->crl == NULL) &&
            (wolfSSL_CertManagerEnableCRL(cm, WOLFSSL_CRL_CHECK) !=
             WOLFSSL_SUCCESS)) {
        WOLFSSL_MSG("Enable CRL failed");
        ret = WOLFSSL_FATAL_ERROR;
    }

    if (ret == WOLFSSL_SUCCESS) {
        /* Load CRL file into CRL object of certificate manager. */
        ret = ProcessFile(NULL, file, type, CRL_TYPE, NULL, 0, cm->crl, VERIFY);
    }

    return ret;
}
#endif /* !NO_FILESYSTEM */

#endif /* HAVE_CRL */

/*******************************************************************************
 * OCSP handling
 ******************************************************************************/

/* Enables OCSP when validating certificates and sets options.
 *
 * @param [in] cm       Certificate manager.
 * @param [in] options  Options for using OCSP. Valid flags:
 *                        WOLFSSL_OCSP_URL_OVERRIDE, WOLFSSL_OCSP_NO_NONCE,
 *                        WOLFSSL_OCSP_CHECKALL,
 *                        WOLFSSL_OCSP_FAIL_IF_NOT_SUPPORTED.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FAILURE when initializing the OCSP object fails.
 * @return  BAD_FUNC_ARG when cm is NULL.
 * @return  BAD_MUTEX_E when locking the certificate manager fails.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  NOT_COMPILED_IN when the OCSP feature is disabled.
 */
int wolfSSL_CertManagerEnableOCSP(WOLFSSL_CERT_MANAGER* cm, int options)
{
    int ret = WOLFSSL_SUCCESS;

    (void)options;

    WOLFSSL_ENTER("wolfSSL_CertManagerEnableOCSP");

    /* Validate parameters. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }

#ifndef HAVE_OCSP
    if (ret == WOLFSSL_SUCCESS) {
        /* OCSP feature not enabled. */
        ret = NOT_COMPILED_IN;
    }
#else
    if (ret == WOLFSSL_SUCCESS) {
        /* Check whether OCSP object is available. */
        if (cm->ocsp == NULL) {
            WOLFSSL_OCSP* ocsp;

            /* Serialize creation so that concurrent callers cannot both
             * allocate an OCSP object. */
            if (wc_LockMutex(&cm->caLock) != 0) {
                WOLFSSL_MSG("wc_LockMutex on caLock failed");
                ret = BAD_MUTEX_E;
            }
            else {
                /* Another thread may have created the object already. */
                if (cm->ocsp == NULL) {
                    /* Allocate memory for OCSP object. */
                    ocsp = (WOLFSSL_OCSP*)XMALLOC(sizeof(WOLFSSL_OCSP),
                        cm->heap, DYNAMIC_TYPE_OCSP);
                    if (ocsp == NULL) {
                        ret = MEMORY_E;
                    }
                    else {
                        /* Reset the fields of the OCSP object. */
                        XMEMSET(ocsp, 0, sizeof(WOLFSSL_OCSP));
                        /* Initialize the OCSP object. */
                        if (InitOCSP(ocsp, cm) != 0) {
                            WOLFSSL_MSG("Init OCSP failed");
                            /* InitOCSP() only fails when it could not create
                             * the lock, so there is nothing to release but the
                             * memory. FreeOCSP() would destroy a mutex that was
                             * never initialized. */
                            XFREE(ocsp, cm->heap, DYNAMIC_TYPE_OCSP);
                            ret = WOLFSSL_FAILURE;
                        }
                        else {
                            /* Publish only once fully initialized so that
                             * other threads never see a half-built object. */
                            cm->ocsp = ocsp;
                        }
                    }
                }
                wc_UnLockMutex(&cm->caLock);
            }
        }
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Enable OCSP checking. */
        cm->ocspEnabled = 1;
        /* Enable URL override if requested. */
        if (options & WOLFSSL_OCSP_URL_OVERRIDE) {
            cm->ocspUseOverrideURL = 1;
        }
        /* Set nonce option for creating OCSP requests. */
        cm->ocspSendNonce = (options & WOLFSSL_OCSP_NO_NONCE) !=
            WOLFSSL_OCSP_NO_NONCE;
        /* Set all OCSP checks on if requested. */
        if (options & WOLFSSL_OCSP_CHECKALL) {
            cm->ocspCheckAll = 1;
        }
        /* Fail closed on certs that advertise no OCSP responder if requested. */
        if (options & WOLFSSL_OCSP_FAIL_IF_NOT_SUPPORTED) {
            cm->ocspFailIfNotSupported = 1;
        }
    #ifndef WOLFSSL_USER_IO
        /* Set built-in OCSP lookup. */
        cm->ocspIOCb = EmbedOcspLookup;
        cm->ocspRespFreeCb = EmbedOcspRespFree;
        cm->ocspIOCtx = cm->heap;
    #endif /* WOLFSSL_USER_IO */
    }
#endif /* HAVE_OCSP */

    return ret;
}

/* Disables the OCSP checks.
 *
 * @param [in] cm  Certificate manager.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 */
int wolfSSL_CertManagerDisableOCSP(WOLFSSL_CERT_MANAGER* cm)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerDisableOCSP");

    /* Validate parameter. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Disable use of OCSP with certificate validation. */
        cm->ocspEnabled = 0;
    }

    return ret;
}

/* Enables OCSP stapling with certificates in manager.
 *
 * @param [in] cm       Certificate manager.
 * @param [in] options  Options for using OCSP. Valid flags:
 *                        WOLFSSL_OCSP_URL_OVERRIDE, WOLFSSL_OCSP_NO_NONCE,
 *                        WOLFSSL_OCSP_CHECKALL.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  WOLFSSL_FAILURE when initializing the OCSP stapling object fails.
 * @return  BAD_FUNC_ARG when cm is NULL.
 * @return  BAD_MUTEX_E when locking the certificate manager fails.
 * @return  MEMORY_E when dynamic memory allocation fails.
 * @return  NOT_COMPILED_IN when the OCSP stapling feature is disabled.
 */
int wolfSSL_CertManagerEnableOCSPStapling(WOLFSSL_CERT_MANAGER* cm)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerEnableOCSPStapling");

    /* Validate parameters. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }

#if !defined(HAVE_CERTIFICATE_STATUS_REQUEST) && \
    !defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)
    if (ret == WOLFSSL_SUCCESS) {
        /* OCSP stapling feature not enabled. */
        ret = NOT_COMPILED_IN;
    }
#else
#ifndef NO_WOLFSSL_SERVER
    if (ret == WOLFSSL_SUCCESS) {
        /* Check whether OCSP object is available. */
        if (cm->ocsp_stapling == NULL) {
            WOLFSSL_OCSP* ocsp;

            /* Serialize creation so that concurrent callers cannot both
             * allocate an OCSP stapling object. */
            if (wc_LockMutex(&cm->caLock) != 0) {
                WOLFSSL_MSG("wc_LockMutex on caLock failed");
                ret = BAD_MUTEX_E;
            }
            else {
                /* Another thread may have created the object already. */
                if (cm->ocsp_stapling == NULL) {
                    /* Allocate memory for OCSP stapling object. */
                    ocsp = (WOLFSSL_OCSP*)XMALLOC(sizeof(WOLFSSL_OCSP),
                        cm->heap, DYNAMIC_TYPE_OCSP);
                    if (ocsp == NULL) {
                        ret = MEMORY_E;
                    }
                    else {
                        /* Reset the fields of the OCSP object. */
                        XMEMSET(ocsp, 0, sizeof(WOLFSSL_OCSP));
                        /* Initialize the OCSP stapling object. */
                        if (InitOCSP(ocsp, cm) != 0) {
                            WOLFSSL_MSG("Init OCSP failed");
                            /* InitOCSP() only fails when it could not create
                             * the lock, so there is nothing to release but the
                             * memory. FreeOCSP() would destroy a mutex that was
                             * never initialized. */
                            XFREE(ocsp, cm->heap, DYNAMIC_TYPE_OCSP);
                            ret = WOLFSSL_FAILURE;
                        }
                        else {
                            /* Publish only once fully initialized so that
                             * other threads never see a half-built object. */
                            cm->ocsp_stapling = ocsp;
                        }
                    }
                }
                wc_UnLockMutex(&cm->caLock);
            }
        }
    }
#ifndef WOLFSSL_USER_IO
    if (ret == WOLFSSL_SUCCESS) {
        /* Set built-in OCSP lookup. */
        cm->ocspIOCb = EmbedOcspLookup;
        cm->ocspRespFreeCb = EmbedOcspRespFree;
        cm->ocspIOCtx = cm->heap;
    }
#endif /* WOLFSSL_USER_IO */
#endif /* NO_WOLFSSL_SERVER */
    if (ret == WOLFSSL_SUCCESS) {
        /* Enable OCSP stapling. */
        cm->ocspStaplingEnabled = 1;
    }
#endif /* HAVE_CERTIFICATE_STATUS_REQUEST ||
        * HAVE_CERTIFICATE_STATUS_REQUEST_V2 */

    return ret;
}

/* Disables OCSP Stapling.
 *
 * @param [in] cm  Certificate manager.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 */
int wolfSSL_CertManagerDisableOCSPStapling(WOLFSSL_CERT_MANAGER* cm)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerDisableOCSPStapling");

    /* Validate parameter. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == WOLFSSL_SUCCESS) {
    #if defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
        defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)
        /* Disable use of OCSP Stapling. */
        cm->ocspStaplingEnabled = 0;
    #else
        /* OCSP stapling feature not enabled. */
        ret = NOT_COMPILED_IN;
    #endif
    }

    return ret;
}

/* Enable the must use OCSP Stapling option.
 *
 * @param [in] cm  Certificate manager.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 */
int wolfSSL_CertManagerEnableOCSPMustStaple(WOLFSSL_CERT_MANAGER* cm)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerEnableOCSPMustStaple");

    /* Validate parameter. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == WOLFSSL_SUCCESS) {
#if defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)
    #ifndef NO_WOLFSSL_CLIENT
        /* Enable must use OCSP Stapling option. */
        cm->ocspMustStaple = 1;
    #endif
#else
        /* OCSP stapling feature not enabled. */
        ret = NOT_COMPILED_IN;
#endif
    }

    return ret;
}

/* Disable the must use OCSP Stapling option.
 *
 * @param [in] cm  Certificate manager.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 */
int wolfSSL_CertManagerDisableOCSPMustStaple(WOLFSSL_CERT_MANAGER* cm)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerDisableOCSPMustStaple");

    /* Validate parameter. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == WOLFSSL_SUCCESS) {
#if defined(HAVE_CERTIFICATE_STATUS_REQUEST) || \
    defined(HAVE_CERTIFICATE_STATUS_REQUEST_V2)
    #ifndef NO_WOLFSSL_CLIENT
        /* Disable must use OCSP Stapling option. */
        cm->ocspMustStaple = 0;
    #endif
#else
        /* OCSP stapling feature not enabled. */
        ret = NOT_COMPILED_IN;
#endif
    }

    return ret;
}

#ifdef HAVE_OCSP
/* Check DER encoded certificate against with OCSP if checking enabled.
 *
 * @param [in] cm   Certificate manager.
 * @param [in] der  DER encode certificate.
 * @param [in] sz   Size in bytes of DER encode certificate.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm or der is NULL or sz is negative or 0.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int wolfSSL_CertManagerCheckOCSP(WOLFSSL_CERT_MANAGER* cm,
    const unsigned char* der, int sz)
{
    int ret = 0;
    WC_DECLARE_VAR(cert, DecodedCert, 1, 0);

    WOLFSSL_ENTER("wolfSSL_CertManagerCheckOCSP");

    /* Validate parameters. */
    if ((cm == NULL) || (der == NULL) || (sz <= 0)) {
        ret = BAD_FUNC_ARG;
    }

    /* Check if OCSP checking enabled. */
    if ((ret == 0) && cm->ocspEnabled) {
        /* Allocate memory for decoded certificate. */
        WC_ALLOC_VAR_EX(cert, DecodedCert, 1, cm->heap, DYNAMIC_TYPE_DCERT,
            ret=MEMORY_E);
        if (WC_VAR_OK(cert))
        {
            /* Initialize decoded certificate with buffer. */
            InitDecodedCert(cert, der, (word32)sz, NULL);

            /* Parse certificate and perform CRL checks. */
            ret = ParseCertRelative(cert, CERT_TYPE, VERIFY_OCSP, cm, NULL);
            if (ret != 0) {
                WOLFSSL_MSG("ParseCert failed");
            }
            /* Do OCSP checks with decoded certificate. */
            else if ((ret = CheckCertOCSP(cm->ocsp, cert)) != 0) {
                /* Apply the caller's policy for a cert that advertises no
                 * responder rather than reporting a lookup failure. */
                if (ret == WC_NO_ERR_TRACE(OCSP_NO_URL))
                    ret = OcspNoUrlPolicy(cm);
                if (ret != 0)
                    WOLFSSL_MSG("CheckCertOCSP failed");
            }

            /* Dispose of dynamically allocated memory. */
            FreeDecodedCert(cert);
            WC_FREE_VAR_EX(cert, cm->heap, DYNAMIC_TYPE_DCERT);
        }
    }

    return (ret == 0) ? WOLFSSL_SUCCESS : ret;
}

/* Check OCSP response.
 *
 * @param [in] cm              Certificate manager.
 * @param [in] response        Buffer holding OCSP response.
 * @param [in] responseSz      Size in bytes of OCSP response.
 * @param [in] responseBuffer  Buffer to copy response into.
 * @param [in] status          Place to store certificate status.
 * @param [in] entry           Place to store OCSP entry.
 * @param [in] ocspRequest     OCSP request to match with response.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm or response is NULL.
 */
int wolfSSL_CertManagerCheckOCSPResponse(WOLFSSL_CERT_MANAGER *cm,
    byte *response, int responseSz, buffer *responseBuffer,
    CertStatus *status, OcspEntry *entry, OcspRequest *ocspRequest)
{
    int ret = 0;

    WOLFSSL_ENTER("wolfSSL_CertManagerCheckOCSPResponse");

    /* Validate parameters. */
    if ((cm == NULL) || (response == NULL)) {
        ret = BAD_FUNC_ARG;
    }
    if ((ret == 0) && cm->ocspEnabled) {
        /* Check OCSP response with OCSP object from certificate manager. */
        ret = CheckOcspResponse(cm->ocsp, response, responseSz, responseBuffer,
            status, entry, ocspRequest, NULL, NULL);
    }

    return (ret == 0) ? WOLFSSL_SUCCESS : ret;
}

/* Set the OCSP override URL.
 *
 * @param [in] cm   Certificate manager.
 * @param [in] url  URL to get an OCSP response from.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int wolfSSL_CertManagerSetOCSPOverrideURL(WOLFSSL_CERT_MANAGER* cm,
    const char* url)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerSetOCSPOverrideURL");

    /* Validate parameters. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }

    if (ret == WOLFSSL_SUCCESS) {
        /* Dispose of old URL. */
        XFREE(cm->ocspOverrideURL, cm->heap, DYNAMIC_TYPE_URL);
        if (url != NULL) {
            /* Calculate size of URL string. Include terminator character. */
            int urlSz = (int)XSTRLEN(url) + 1;
            /* Allocate memory for URL to be copied into. */
            cm->ocspOverrideURL = (char*)XMALLOC((size_t)urlSz, cm->heap,
                DYNAMIC_TYPE_URL);
            if (cm->ocspOverrideURL == NULL) {
                ret = MEMORY_E;
            }
            if (ret == WOLFSSL_SUCCESS) {
                /* Copy URL into certificate manager. */
                XMEMCPY(cm->ocspOverrideURL, url, (size_t)urlSz);
            }
        }
        else {
            /* No URL to set so make it NULL. */
            cm->ocspOverrideURL = NULL;
        }
    }

    return ret;
}

/* Set the OCSP I/O callback, OCSP response free callback and related data.
 *
 * @param [in] cm          Certificate manager.
 * @param [in] ioCb        OCSP callback.
 * @param [in] respFreeCb  Callback to free OCSP response buffer.
 * @param [in] ioCbCtx     Context data to pass to OCSP callbacks.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  BAD_FUNC_ARG when cm is NULL.
 */
int wolfSSL_CertManagerSetOCSP_Cb(WOLFSSL_CERT_MANAGER* cm, CbOCSPIO ioCb,
    CbOCSPRespFree respFreeCb, void* ioCbCtx)
{
    int ret = WOLFSSL_SUCCESS;

    WOLFSSL_ENTER("wolfSSL_CertManagerSetOCSP_Cb");

    /* Validate parameters. */
    if (cm == NULL) {
        ret = BAD_FUNC_ARG;
    }
    if (ret == WOLFSSL_SUCCESS) {
        /* Set callbacks and data into certificate manager. */
        cm->ocspIOCb = ioCb;
        cm->ocspRespFreeCb = respFreeCb;
        cm->ocspIOCtx = ioCbCtx;
    }

    return ret;
}

#endif /* HAVE_OCSP */

/******************************************************************************
 * Internal APIs that use WOLFSSL_CERT_MANAGER
 ******************************************************************************/

/* hash is the SHA digest of name, just use first 32 bits as hash */
static WC_INLINE word32 HashSigner(const byte* hash)
{
    return MakeWordFromHash(hash) % CA_TABLE_SIZE;
}


/* does CA already exist on signer list */
int AlreadySigner(WOLFSSL_CERT_MANAGER* cm, byte* hash)
{
    Signer* signers;
    int     ret = 0;
    word32  row;

    if (cm == NULL || hash == NULL) {
        return ret;
    }

    row = HashSigner(hash);

    if (wc_LockMutex(&cm->caLock) != 0) {
        return ret;
    }
    signers = cm->caTable[row];
    while (signers) {
        byte* subjectHash;

    #ifndef NO_SKID
        subjectHash = signers->subjectKeyIdHash;
    #else
        subjectHash = signers->subjectNameHash;
    #endif

        if (XMEMCMP(hash, subjectHash, SIGNER_DIGEST_SIZE) == 0) {
            ret = 1; /* success */
            break;
        }
        signers = signers->next;
    }
    wc_UnLockMutex(&cm->caLock);

    return ret;
}

/* 1 when a verify callback may accept err. Any other error fails closed. */
int wolfssl_local_VerifyErrOverridable(int err)
{
    switch (err) {
        case WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E):
        case WC_NO_ERR_TRACE(ASN_AFTER_DATE_E):
        case WC_NO_ERR_TRACE(ASN_NO_SIGNER_E):
        case WC_NO_ERR_TRACE(ASN_SELF_SIGNED_E):
        case WC_NO_ERR_TRACE(ASN_SIG_CONFIRM_E):
        case WC_NO_ERR_TRACE(BAD_PADDING_E):
        case WC_NO_ERR_TRACE(ASN_NAME_INVALID_E):
        case WC_NO_ERR_TRACE(ASN_PATHLEN_INV_E):
        case WC_NO_ERR_TRACE(ASN_PATHLEN_SIZE_E):
        case WC_NO_ERR_TRACE(ASN_CRIT_EXT_E):
        case WC_NO_ERR_TRACE(KEYUSAGE_E):
        case WC_NO_ERR_TRACE(EXTKEYUSAGE_E):
        case WC_NO_ERR_TRACE(RSA_KEY_SIZE_E):
        case WC_NO_ERR_TRACE(ECC_KEY_SIZE_E):
        case WC_NO_ERR_TRACE(FALCON_KEY_SIZE_E):
        case WC_NO_ERR_TRACE(MLDSA_KEY_SIZE_E):
#ifdef HAVE_CRL
        case WC_NO_ERR_TRACE(CRL_CERT_REVOKED):
        case WC_NO_ERR_TRACE(CRL_MISSING):
        case WC_NO_ERR_TRACE(CRL_CERT_DATE_ERR):
#endif
            return 1;

        default:
            return 0;
    }
}

#ifdef WOLFSSL_CHAIN_CA_DATES
/* Takes ownership of validity: on success it becomes the new value of the
 * cached CA, on any failure it is freed. The caller allocates it (a copy
 * when the value lives inside another structure) and validates cm, hash and
 * keyHash before allocating. retype is 1 when loading a chain CA may change
 * a user CA of the same key; cert is the certificate being loaded, read only
 * for a retype, and NULL otherwise. */
static int cm_store_chain_ca_renewal(WOLFSSL_CERT_MANAGER* cm,
    const byte* hash, const byte* keyHash, SignerValidity* validity,
    const byte* der, word32 derSz, const byte* serialHash, int retype,
    const DecodedCert* cert);

/* 1 when storing cert's dates would not change what the cached CA allows.
 * Defined below, with its other users. */
static int cm_chain_ca_auth_same(const Signer* signer,
    const DecodedCert* cert);

/* Find the signer that AddCA() filed under hash. Call with caLock held. */
static Signer* cm_find_signer_locked(WOLFSSL_CERT_MANAGER* cm,
    const byte* hash)
{
    Signer* signer = cm->caTable[HashSigner(hash)];

    while (signer != NULL) {
    #ifndef NO_SKID
        if (XMEMCMP(hash, signer->subjectKeyIdHash, SIGNER_DIGEST_SIZE) == 0)
    #else
        if (XMEMCMP(hash, signer->subjectNameHash, SIGNER_DIGEST_SIZE) == 0)
    #endif
            break;
        signer = signer->next;
    }

    return signer;
}

/* Returns 1 when the public key of signer hashes to keyHash. */
static int cm_signer_key_is(const Signer* signer, const byte* keyHash)
{
    byte hash[KEYID_SIZE];

    if (signer->publicKey == NULL || signer->pubKeySize == 0)
        return 0;
    if (CalcHashId(signer->publicKey, signer->pubKeySize, hash) != 0)
        return 0;

    return XMEMCMP(hash, keyHash, KEYID_SIZE) == 0;
}

/* Find the entry in dates for signer. AddCA() files a signer under the same
 * hash as the entry, and the entry also names the public key. */
static const ChainCADate* cm_find_chain_ca_date(const ChainCADate* dates,
    const Signer* signer)
{
    for (; dates != NULL; dates = dates->next) {
    #ifndef NO_SKID
        if (XMEMCMP(dates->hash, signer->subjectKeyIdHash,
                SIGNER_DIGEST_SIZE) == 0 &&
    #else
        if (XMEMCMP(dates->hash, signer->subjectNameHash,
                SIGNER_DIGEST_SIZE) == 0 &&
    #endif
                cm_signer_key_is(signer, dates->keyHash) &&
                XMEMCMP(dates->nameHash, signer->subjectNameHash,
                    SIGNER_DIGEST_SIZE) == 0) {
            break;
        }
    }

    return dates;
}

static int cm_validity_date_error(const SignerValidity* validity, time_t atTime)
{
#ifdef USE_WOLF_VALIDDATE
    /* wc_ValidateDateWithTime() exists only in this build. A user-supplied
     * XVALIDATE_DATE has no custom-time entry point, so atTime falls through
     * to that macro below. */
    if (atTime != 0) {
        if (wc_ValidateDateWithTime(&validity->notBefore[2],
                validity->notBefore[0], ASN_BEFORE, atTime,
                validity->notBefore[1]) < 1)
            return ASN_BEFORE_DATE_E;
        if (wc_ValidateDateWithTime(&validity->notAfter[2],
                validity->notAfter[0], ASN_AFTER, atTime,
                validity->notAfter[1]) < 1)
            return ASN_AFTER_DATE_E;
        return 0;
    }
#else
    (void)atTime;
#endif
    if (!XVALIDATE_DATE(&validity->notBefore[2], validity->notBefore[0],
            ASN_BEFORE, validity->notBefore[1]))
        return ASN_BEFORE_DATE_E;
    if (!XVALIDATE_DATE(&validity->notAfter[2], validity->notAfter[0],
            ASN_AFTER, validity->notAfter[1]))
        return ASN_AFTER_DATE_E;
    return 0;
}

/* Check the dates of each CA cached from a peer's chain on the path from ca up
 * to the trust anchor. Such a CA is not a trust anchor, so it is checked each
 * time it is used and not only when the peer that sent it was verified. Other
 * CAs keep no dates and are skipped. The walk stops at a self-signed CA and at
 * a CA the application loaded (WOLFSSL_USER_CA or WOLFSSL_USER_INTER): the
 * path ends at that trust anchor. A linkOnly entry stops the walk after ca:
 * the caller supplied that issuer and checks the CAs above it on their own
 * links. With IGNORE_NAME_CONSTRAINTS there is no issuer lookup and only ca
 * is checked.
 *
 * @param [in] cm       Certificate manager.
 * @param [in] ca       CA that verified the certificate. May be NULL.
 * @param [in] pending  Certificate Status Request v2 signers that are not in
 *                      the certificate manager yet. May be NULL.
 * @param [in] dates    Dates from this handshake. A CA with a waived entry is
 *                      not checked. A CA with renewed dates is checked against
 *                      them. May be NULL.
 * @param [out] errOut    Every date error on the path. NULL stops at the
 *                        first date error.
 * @param [in]  errCap    Number of entries errOut can hold.
 * @param [out] errCount  Number of date errors written. May be NULL when
 *                        errOut is NULL.
 * @return  0 when no cached chain CA on the path is out of date.
 * @return  ASN_BEFORE_DATE_E when a cached chain CA is not valid yet.
 * @return  ASN_AFTER_DATE_E when a cached chain CA has expired.
 *          The return is the first date error. errOut holds each one.
 * @return  BAD_MUTEX_E when the CA lock cannot be taken.
 * @return  MAX_CHAIN_ERROR when the path is longer than
 *          WOLFSSL_MAX_CHAIN_DEPTH.
 */
static int cm_check_chain_ca_dates(WOLFSSL_CERT_MANAGER* cm, Signer* ca,
    Signer* pending, const ChainCADate* dates, time_t atTime,
    int* errOut, int errCap, int* errCount)
{
    int ret = 0;
    int depth = 0;
    int type;
    int haveDates;
    Signer* prev = NULL;
    Signer* parent;
    const ChainCADate* entry;
    SignerValidity validity;

    if (errCount != NULL)
        *errCount = 0;
    if (wc_AsnGetSkipDateCheck())
        return 0;

    while (ret == 0 && ca != NULL) {
        entry = NULL;
        /* Another handshake can set the dates, and the application can
         * change the type. Read both under the lock. */
        if (wc_LockMutex(&cm->caLock) != 0) {
            ret = BAD_MUTEX_E;
            break;
        }
        type = ca->type;
        /* A connection-local signer carries the dates of the certificate
         * this handshake accepted. Check those dates unless the callback
         * already accepted the date error. */
        haveDates = (ca->validity != NULL &&
            (type == WOLFSSL_CHAIN_CA || type == WOLFSSL_TEMP_CA));
        if (haveDates)
            XMEMCPY(&validity, ca->validity, sizeof(validity));
        wc_UnLockMutex(&cm->caLock);

        if (type == WOLFSSL_USER_CA || type == WOLFSSL_USER_INTER)
            break;
        if (haveDates)
            entry = cm_find_chain_ca_date(dates, ca);
        /* This entry names the issuer the caller verifies next. Report
         * that certificate's dates then, at its own depth. */
        if (entry != NULL && entry->linkOnly)
            break;
        if (haveDates) {
            /* The callback accepted this certificate. Its dates can differ
             * from the cached certificate. Do not replace that acceptance
             * with the cached dates. */
            if (entry != NULL && entry->waived) {
                WOLFSSL_MSG("Date error of cached chain CA already accepted");
            }
            else {
                int dateErr;

                if (entry != NULL && !entry->waived)
                    XMEMCPY(&validity, &entry->validity, sizeof(validity));
                dateErr = cm_validity_date_error(&validity, atTime);
                if (dateErr == WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E))
                    WOLFSSL_MSG("Cached chain CA is not yet valid");
                else if (dateErr == WC_NO_ERR_TRACE(ASN_AFTER_DATE_E))
                    WOLFSSL_MSG("Cached chain CA has expired");
                if (dateErr != 0) {
                    /* One acceptance must not cover the next cached CA.
                     * Record this error and keep walking. */
                    if (errOut != NULL && errCount != NULL) {
                        if (*errCount >= errCap) {
                            ret = MAX_CHAIN_ERROR;
                            break;
                        }
                        errOut[*errCount] = dateErr;
                        (*errCount)++;
                    }
                    else {
                        ret = dateErr;
                        break;
                    }
                }
            }
        }
        if (ca->selfSigned)
            break;
        /* A handshake certificate for this key was verified by a different
         * issuer. Follow that issuer, not the cached certificate's. */
        if (entry != NULL && entry->haveIssuer) {
            parent = GetCA(cm, (byte*)entry->issuerHash);
            if (parent == NULL && pending != NULL) {
                Signer* s;
                for (s = pending; s != NULL; s = s->next) {
#ifndef NO_SKID
                    if (XMEMCMP(s->subjectKeyIdHash, entry->issuerHash,
                            SIGNER_DIGEST_SIZE) == 0) {
                        parent = s;
                        break;
                    }
#else
                    if (XMEMCMP(s->subjectNameHash, entry->issuerHash,
                            SIGNER_DIGEST_SIZE) == 0) {
                        parent = s;
                        break;
                    }
#endif
                }
            }
        }
        else {
    #ifndef IGNORE_NAME_CONSTRAINTS
            {
                int findErr = 0;

                parent = wolfssl_local_FindSignerByAkidOrName(cm, pending, ca,
                    0, &findErr);
                if (findErr != 0) {
                    ret = findErr;
                    break;
                }
            }
    #else
            (void)pending;
            parent = NULL;
    #endif
        }
        /* Stop on missing parent, self-loop, or A->B->A cycle. */
        if (parent == NULL || parent == ca || parent == prev)
            break;
        if (++depth >= WOLFSSL_MAX_CHAIN_DEPTH) {
            ret = MAX_CHAIN_ERROR;
            break;
        }
        prev = ca;
        ca = parent;
    }

    if (ret == 0 && errOut != NULL && errCount != NULL && *errCount > 0)
        ret = errOut[0];
    if (ret != 0)
        WOLFSSL_ERROR_VERBOSE(ret);

    return ret;
}

/* Returns 0 when cm is NULL. Otherwise runs the walk. The NULL test stays
 * here so it is not inlined into CM_VerifyBuffer_ex(). */
int wolfssl_local_CheckChainCADates(WOLFSSL_CERT_MANAGER* cm, Signer* ca,
    Signer* pending, const ChainCADate* dates,
    int* errOut, int errCap, int* errCount)
{
    if (cm == NULL)
        return 0;

    return cm_check_chain_ca_dates(cm, ca, pending, dates, 0,
        errOut, errCap, errCount);
}

/* Store validity on the CA cached from a peer's chain that AddCA() filed
 * under hash. A CA of any other type, or with a different public key, is left
 * unchanged.
 *
 * @param [in] cm        Certificate manager.
 * @param [in] hash      Hash identifying the CA, as AddCA() files it.
 * @param [in] keyHash   CalcHashId() of the public key of the CA.
 * @param [in] validity  Dates to store.
 * @return  0 on success, including when there is nothing to change.
 * @return  BAD_FUNC_ARG when an argument is NULL.
 * @return  BAD_MUTEX_E when the CA lock cannot be taken.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int wolfssl_local_SetChainCAValidity(WOLFSSL_CERT_MANAGER* cm,
    const byte* hash, const byte* keyHash, const SignerValidity* validity)
{
    int ret = 0;
    Signer* signer;

    if (cm == NULL || hash == NULL || keyHash == NULL || validity == NULL)
        return BAD_FUNC_ARG;

    if (wc_LockMutex(&cm->caLock) != 0)
        return BAD_MUTEX_E;
    signer = cm_find_signer_locked(cm, hash);
    if (signer != NULL && signer->type == WOLFSSL_CHAIN_CA &&
            cm_signer_key_is(signer, keyHash)) {
        if (signer->validity == NULL) {
            signer->validity = (SignerValidity*)XMALLOC(
                sizeof(SignerValidity), cm->heap, DYNAMIC_TYPE_SIGNER);
            if (signer->validity == NULL)
                ret = MEMORY_E;
            else
                XMEMCPY(signer->validity, validity, sizeof(*validity));
        }
        else if (XMEMCMP(signer->validity, validity,
                sizeof(*validity)) != 0) {
            XMEMCPY(signer->validity, validity, sizeof(*validity));
        }
    }
    wc_UnLockMutex(&cm->caLock);

    return ret;
}

/* Store the dates of cert on the CA cached from a peer's chain that it is the
 * certificate for. Used when an application loads a CA as WOLFSSL_CHAIN_CA.
 *
 * @param [in] cm    Certificate manager.
 * @param [in] hash  Hash identifying the CA, as AddCA() files it.
 * @param [in] cert  Certificate for the CA.
 * @return  0 on success, including when there is nothing to change.
 * @return  BAD_FUNC_ARG when cm, hash or cert is NULL.
 * @return  ASN_DATE_SZ_E when a date in cert is too long.
 * @return  BAD_MUTEX_E when the CA lock cannot be taken.
 * @return  MEMORY_E when dynamic memory allocation fails.
 */
int wolfssl_local_SetChainCADates(WOLFSSL_CERT_MANAGER* cm, const byte* hash,
    const DecodedCert* cert)
{
    int ret;
    byte keyHash[KEYID_SIZE];
    SignerValidity validity;

    if (cm == NULL || hash == NULL || cert == NULL ||
            cert->publicKey == NULL)
        return BAD_FUNC_ARG;

    ret = wolfssl_local_SetSignerValidity(&validity, cert);
    if (ret == 0)
        ret = CalcHashId(cert->publicKey, cert->pubKeySize, keyHash);
    if (ret == 0)
        ret = wolfssl_local_SetChainCAValidity(cm, hash, keyHash, &validity);

    return ret;
}

/* Make signer a chain CA and store its dates before any other thread can
 * observe the new type. The previous type stays when the dates cannot be
 * stored. */
int wolfssl_local_PublishChainCA(WOLFSSL_CERT_MANAGER* cm, const byte* hash,
    const DecodedCert* cert)
{
    int ret;
    byte keyHash[KEYID_SIZE];
    SignerValidity* validity = NULL;
#if defined(WOLFSSL_AKID_NAME) || defined(HAVE_CRL)
    byte serialHashBuf[SIGNER_DIGEST_SIZE];
#endif
    const byte* serialHash = NULL;

    if (cm == NULL || hash == NULL || cert == NULL ||
            cert->publicKey == NULL)
        return BAD_FUNC_ARG;

    validity = (SignerValidity*)XMALLOC(sizeof(*validity), cm->heap,
        DYNAMIC_TYPE_SIGNER);
    if (validity == NULL)
        return MEMORY_E;
    ret = wolfssl_local_SetSignerValidity(validity, cert);
    if (ret == 0)
        ret = CalcHashId(cert->publicKey, cert->pubKeySize, keyHash);
    if (ret != 0) {
        XFREE(validity, cm->heap, DYNAMIC_TYPE_SIGNER);
        return ret;
    }
#if defined(WOLFSSL_AKID_NAME) || defined(HAVE_CRL)
    /* The loader used to keep the old serial. CRL checks then missed a
     * revocation of the renewed certificate. */
    if (cert->serialSz > 0 &&
            CalcHashId(cert->serial, (word32)cert->serialSz,
                serialHashBuf) == 0)
        serialHash = serialHashBuf;
#endif
    /* Same rule as a handshake renewal. A different authorization must
     * not keep the old restrictions with the new dates. */
    ret = wolfssl_local_IsChainCARenewal(cm, hash, keyHash, cert, validity);
    if (ret != 0 && ret != 1) {
        XFREE(validity, cm->heap, DYNAMIC_TYPE_SIGNER);
        if (ret < 0)
            return ret;
        /* ret == 2: a different issuer or authorization. The dates stay
         * on this handshake only. */
        return 0;
    }
    /* ret == 0 is not a renewal. An explicit chain-CA load of a cached
     * trust anchor or user intermediate still changes that type.
     * cm_store_chain_ca_renewal() takes ownership of validity. */
    return cm_store_chain_ca_renewal(cm, hash, keyHash, validity,
        cert->source, cert->maxIdx, serialHash, ret == 0, cert);
}

/* 1 when a retype may swap cert's dates and DER onto the cached signer
 * without leaving another certificate's authority behind: the same
 * self-signed state and, when this build stores it, the same issuer.
 * Call with caLock held. */
static int cm_chain_ca_retype_same_authority(const Signer* signer,
    const DecodedCert* cert)
{
    if ((signer->selfSigned != 0) != (cert->selfSigned != 0))
        return 0;
#if defined(HAVE_OCSP) || defined(HAVE_CRL) || \
    defined(WOLFSSL_AKID_NAME) || !defined(IGNORE_NAME_CONSTRAINTS)
    /* A cross-signed copy of this CA names another issuer. The swap keeps
     * the cached issuer links, so the retype is refused. */
    if (XMEMCMP(signer->issuerNameHash, cert->issuerHash,
            SIGNER_DIGEST_SIZE) != 0)
        return 0;
#endif
    /* The swap keeps the cached signer's restrictions. A renewal that
     * changes what the CA may sign - key usage, path length, name
     * constraints - is a different authority: the retype is refused
     * rather than mixing one certificate's restrictions with another's
     * dates. */
    if (!cm_chain_ca_auth_same(signer, cert))
        return 0;
    return 1;
}

/* Publish dates, the certificate, and the serial under one lock.
 * Allocations happen first. A failure leaves the cached CA unchanged.
 * Takes ownership of validity (see the declaration above): it becomes the
 * new value of the cached CA on success and is freed on any failure. */
static int cm_store_chain_ca_renewal(WOLFSSL_CERT_MANAGER* cm,
    const byte* hash, const byte* keyHash, SignerValidity* validity,
    const byte* der, word32 derSz, const byte* serialHash, int retype,
    const DecodedCert* cert)
{
    Signer* signer;
    SignerValidity* oldVal = NULL;
#ifdef WOLFSSL_SIGNER_DER_CERT
    DerBuffer* freshDer = NULL;
    DerBuffer* oldDer = NULL;
#endif
    int ret = 0;

    if (cm == NULL || hash == NULL || keyHash == NULL || validity == NULL)
        return BAD_FUNC_ARG;

#ifdef WOLFSSL_SIGNER_DER_CERT
    if (der != NULL && derSz > 0) {
        /* A signer keeps a DER copy under WOLFSSL_SIGNER_DER_CERT. The
         * renewed certificate must replace that copy in the same lock
         * acquisition as the dates, or a concurrent verifier could see
         * the new dates with the old certificate, or the new
         * certificate with the old dates. Allocated here, before the
         * lock, so no failure can leave a half-updated signer. */
        ret = AllocDer(&freshDer, derSz, CA_TYPE, cm->heap);
        if (ret != 0)
            goto cleanup;
        XMEMCPY(freshDer->buffer, der, derSz);
    }
#else
    (void)der;
    (void)derSz;
#endif

    if (wc_LockMutex(&cm->caLock) != 0) {
        ret = BAD_MUTEX_E;
        goto cleanup;
    }
    signer = cm_find_signer_locked(cm, hash);
    if (signer == NULL || !cm_signer_key_is(signer, keyHash)) {
        ret = retype ? 0 : ASN_NO_SIGNER_E;
        goto unlock;
    }
    if (signer->type != WOLFSSL_CHAIN_CA) {
        /* A renewal stores dates only on a chain CA. An explicit load
         * may also replace a user CA, a user intermediate, or a
         * temporary CA. */
        if (!retype || (signer->type != WOLFSSL_USER_CA &&
                signer->type != WOLFSSL_USER_INTER &&
                signer->type != WOLFSSL_TEMP_CA)) {
            ret = retype ? 0 : ASN_NO_SIGNER_E;
            goto unlock;
        }
        /* The swap below replaces the dates and the DER but keeps the
         * cached signer's issuer links and restrictions. Only a
         * certificate that agrees with the cached signer on its
         * self-signed state and issuer may take the type, or the signer
         * would mix one certificate's authority with another's and later
         * verifications would follow the stale issuer. */
        if (!cm_chain_ca_retype_same_authority(signer, cert)) {
            ret = 0;
            goto unlock;
        }
        signer->type = WOLFSSL_CHAIN_CA;
    }
    else if (retype) {
        /* Already a chain CA. Renewal stores a changed certificate. */
        goto unlock;
    }
    /* Swap under the lock; the old values are freed after the unlock so
     * no other thread can touch them while they are being freed. */
    oldVal = signer->validity;
    signer->validity = validity;
    validity = NULL;
#ifdef WOLFSSL_SIGNER_DER_CERT
    if (freshDer != NULL) {
        oldDer = signer->derCert;
        signer->derCert = freshDer;
        freshDer = NULL;
    }
#endif
#if defined(WOLFSSL_AKID_NAME) || defined(HAVE_CRL)
    if (serialHash != NULL)
        XMEMCPY(signer->serialHash, serialHash, SIGNER_DIGEST_SIZE);
#else
    (void)serialHash;
#endif
    wc_UnLockMutex(&cm->caLock);
    XFREE(oldVal, cm->heap, DYNAMIC_TYPE_SIGNER);
#ifdef WOLFSSL_SIGNER_DER_CERT
    FreeDer(&oldDer);
#endif
    if (der != NULL && derSz > 0 && cm->caCacheCallback != NULL)
        cm->caCacheCallback((unsigned char*)der, (int)derSz, WOLFSSL_CHAIN_CA);
    return 0;

unlock:
    wc_UnLockMutex(&cm->caLock);
cleanup:
    XFREE(validity, cm->heap, DYNAMIC_TYPE_SIGNER);
#ifdef WOLFSSL_SIGNER_DER_CERT
    FreeDer(&freshDer);
#endif
    return ret;
}

int wolfssl_local_StoreChainCARenewal(WOLFSSL_CERT_MANAGER* cm,
    const byte* hash, const byte* keyHash, const SignerValidity* validity,
    const byte* der, word32 derSz, const byte* serialHash)
{
    SignerValidity* freshVal;

    if (cm == NULL || hash == NULL || keyHash == NULL || validity == NULL)
        return BAD_FUNC_ARG;

    /* The dates live inside the handshake's ChainCADate entry, so a copy
     * is what cm_store_chain_ca_renewal() takes ownership of. */
    freshVal = (SignerValidity*)XMALLOC(sizeof(*freshVal), cm->heap,
        DYNAMIC_TYPE_SIGNER);
    if (freshVal == NULL)
        return MEMORY_E;
    XMEMCPY(freshVal, validity, sizeof(*freshVal));

    return cm_store_chain_ca_renewal(cm, hash, keyHash, freshVal, der, derSz,
        serialHash, 0, NULL);
}

/* These results still allow the walk over cached chain CAs. A missing issuer
 * before the signature check has no signer, so that walk does nothing. The
 * verify callback is asked about the walk after it accepts this error.
 *
 * @param [in] ret  Result of parsing the certificate.
 * @return  1 when the walk applies to ret.
 */
int wolfssl_local_ChainCADateErrApplies(int ret)
{
    return ret == 0 ||
        ret == WC_NO_ERR_TRACE(ASN_BEFORE_DATE_E) ||
        ret == WC_NO_ERR_TRACE(ASN_AFTER_DATE_E) ||
        ret == WC_NO_ERR_TRACE(ASN_NAME_INVALID_E) ||
        ret == WC_NO_ERR_TRACE(ASN_PATHLEN_SIZE_E) ||
        ret == WC_NO_ERR_TRACE(ASN_CRIT_EXT_E) ||
        /* The ancestor walk returns this after the leaf signature has
         * already been checked. A missing issuer before that check has no
         * signer, so the date walk does nothing. */
        ret == WC_NO_ERR_TRACE(ASN_NO_SIGNER_E);
}

#ifndef IGNORE_NAME_CONSTRAINTS
/* 1 when the two name-constraint lists are the same sequence. */
static int cm_name_list_same(const Base_entry* a, const Base_entry* b)
{
    for (; a != NULL && b != NULL; a = a->next, b = b->next) {
        if (a->type != b->type || a->nameSz != b->nameSz)
            return 0;
        if (a->nameSz > 0 && (a->name == NULL || b->name == NULL ||
                XMEMCMP(a->name, b->name, (size_t)a->nameSz) != 0))
            return 0;
    }
    return a == NULL && b == NULL;
}
#endif

/* 1 when storing cert's dates would not change what the cached CA allows. */
static int cm_chain_ca_auth_same(const Signer* signer, const DecodedCert* cert)
{
    /* FillSigner() stores 0xFFFF when the certificate has no Key Usage. */
    word16 keyUsage = cert->extKeyUsageSet ? cert->extKeyUsage : 0xFFFF;

    /* The same key bytes can be an RSA key or an RSA-PSS key. The
     * algorithm is part of what the signer is allowed to verify. */
    if (signer->keyOID != cert->keyOID ||
            signer->keyUsage != keyUsage ||
            signer->extKeyUsage != cert->extExtKeyUsage ||
            signer->maxPathLen != cert->maxPathLen)
        return 0;
#ifdef WC_RSA_PSS
    /* The same RSA key under different PSS parameters authorizes a different
     * signature check. A renewal that tightens them is not the same
     * authorization. */
    if (signer->keyPssHash != cert->keyPssHash ||
            signer->keyPssMgf != cert->keyPssMgf ||
            signer->keyPssSaltLen != cert->keyPssSaltLen)
        return 0;
#endif
#ifndef IGNORE_NAME_CONSTRAINTS
    if (signer->extNameConstraintCrit != cert->extNameConstraintCrit ||
            signer->extNameConstraintHasUnsupported !=
                cert->extNameConstraintHasUnsupported)
        return 0;
    if (!cm_name_list_same(signer->permittedNames, cert->permittedNames) ||
            !cm_name_list_same(signer->excludedNames, cert->excludedNames))
        return 0;
#endif
#ifdef WOLFSSL_DUAL_ALG_CERTS
    /* The alternative key signs children too. A renewal that rotates only
     * that key must not extend the cached key's authorization. */
    if ((signer->sapkiDer != NULL) != (cert->extSapkiSet != 0))
        return 0;
    if (cert->extSapkiSet) {
        if (signer->sapkiOID != cert->sapkiOID ||
                signer->sapkiLen != cert->sapkiLen ||
                signer->sapkiDer == NULL || cert->sapkiDer == NULL ||
                signer->sapkiLen <= 0 ||
                XMEMCMP(signer->sapkiDer, cert->sapkiDer,
                    (size_t)cert->sapkiLen) != 0)
            return 0;
    }
#endif
    return 1;
}

/* 1 when cert names the same subject as the cached CA. */
static int cm_chain_ca_same_subject(const Signer* signer,
    const DecodedCert* cert)
{
    return XMEMCMP(signer->subjectNameHash, cert->subjectHash,
        SIGNER_DIGEST_SIZE) == 0;
}

/* 1 when issuer is the key that signed the cached CA.
 * 1 when this build does not store that key: the issuer name still decides. */
#if defined(HAVE_OCSP) || defined(HAVE_CRL) || \
    defined(WOLFSSL_AKID_NAME) || !defined(IGNORE_NAME_CONSTRAINTS)
static int cm_chain_ca_issuer_key_same(const Signer* cached,
    const Signer* issuer)
{
#ifdef HAVE_OCSP
    if (issuer == NULL)
        return 0;
    return XMEMCMP(cached->issuerKeyHash, issuer->subjectKeyHash,
        KEYID_SIZE) == 0;
#elif !defined(NO_SKID) && !defined(IGNORE_NAME_CONSTRAINTS)
    if (issuer == NULL || !cached->authKeyIdSet)
        return 1;
    return XMEMCMP(cached->authKeyIdHash, issuer->subjectKeyIdHash,
        SIGNER_DIGEST_SIZE) == 0;
#else
    (void)cached;
    (void)issuer;
    return 1;
#endif
}

#endif

/* 1 when cert is another certificate for the cached chain CA, and the
 * key that signed cert is not that CA's key. Call with caLock held. */
static int cm_chain_ca_peer_match(const Signer* signer, const Signer* issuer,
    const byte* keyHash, const DecodedCert* cert)
{
    if (signer == NULL || signer == issuer ||
            signer->type != WOLFSSL_CHAIN_CA || signer->validity == NULL ||
            !cm_signer_key_is(signer, keyHash) ||
            !cm_chain_ca_same_subject(signer, cert))
        return 0;
    /* The holder of the cached CA's key must not extend that CA. */
    if (issuer->pubKeySize == signer->pubKeySize &&
            XMEMCMP(issuer->publicKey, signer->publicKey,
                signer->pubKeySize) == 0)
        return 0;
    return 1;
}

/* Decide whether cert renews the CA cached from a peer's chain under hash.
 * The cached CA must be a WOLFSSL_CHAIN_CA with the same public key and the
 * same subject. The issuer of the cached CA must have signed cert. The key
 * that verified cert must not be the key of the cached CA. Same dates with
 * a different authorization apply to this handshake only.
 *
 * @param [in] cm        Certificate manager.
 * @param [in] hash      Hash identifying the CA, as AddCA() files it.
 * @param [in] keyHash   CalcHashId() of the public key of cert.
 * @param [in] cert      Verified certificate from the peer's chain.
 * @param [in] validity  Dates of cert.
 * @return  1 when cert renews the cached CA and the authorization fields
 *           match, so the new dates may be stored.
 * @return  2 for a different issuer or authorization. The dates apply
 *           to this handshake only.
 * @return  0 when no change applies.
 * @return  BAD_MUTEX_E when the CA lock cannot be taken.
 */
int wolfssl_local_IsChainCARenewal(WOLFSSL_CERT_MANAGER* cm,
    const byte* hash, const byte* keyHash, const DecodedCert* cert,
    const SignerValidity* validity)
{
    int ret = 0;
    Signer* signer;
    const Signer* issuer = cert->ca;

    if (cert->selfSigned || issuer == NULL || issuer->publicKey == NULL)
        return 0;

    if (wc_LockMutex(&cm->caLock) != 0)
        return BAD_MUTEX_E;
    signer = cm_find_signer_locked(cm, hash);
    if (cm_chain_ca_peer_match(signer, issuer, keyHash, cert)) {
        int authSame;
#if defined(HAVE_OCSP) || defined(HAVE_CRL) || \
    defined(WOLFSSL_AKID_NAME) || !defined(IGNORE_NAME_CONSTRAINTS)
        if (!cm_chain_ca_issuer_key_same(signer, issuer) ||
                XMEMCMP(signer->issuerNameHash, cert->issuerHash,
                    SIGNER_DIGEST_SIZE) != 0) {
            wc_UnLockMutex(&cm->caLock);
            return 2;
        }
#endif

        /* Dates and the rights they authorize come from one certificate.
         * A different authorization stays on this handshake, including
         * when the dates are unchanged. */
        authSame = cm_chain_ca_auth_same(signer, cert);
        if (!authSame)
            ret = 2;
        else if (XMEMCMP(signer->validity, validity,
                sizeof(*validity)) != 0)
            ret = 1;
#if !defined(HAVE_OCSP) && !defined(HAVE_CRL) && \
    !defined(WOLFSSL_AKID_NAME) && defined(IGNORE_NAME_CONSTRAINTS)
        /* This build stores no issuer name and no issuer key. A
         * cross-signed certificate must not replace the stored dates. */
        if (ret == 1)
            ret = 2;
#endif
    }
    wc_UnLockMutex(&cm->caLock);

    return ret;
}

/* 1 when the cached signer for hash is cert, and that signer is now a
 * user CA. 0 when hash names a different certificate. Negative on error.
 * A trust-anchor load calls this before it decides to add cert. */
static int cm_promote_matching_user_ca(WOLFSSL_CERT_MANAGER* cm,
    const byte* hash, const DecodedCert* cert)
{
    Signer* signer;
    byte keyHash[KEYID_SIZE];
    word32 row;
    int same;
    int ret;

    ret = CalcHashId(cert->publicKey, cert->pubKeySize, keyHash);
    if (ret != 0)
        return ret;
    if (wc_LockMutex(&cm->caLock) != 0)
        return BAD_MUTEX_E;

    row = HashSigner(hash);
    signer = cm->caTable[row];
    ret = 0;
    while (signer != NULL) {
    #ifndef NO_SKID
        same = XMEMCMP(hash, signer->subjectKeyIdHash,
            SIGNER_DIGEST_SIZE) == 0;
    #else
        same = XMEMCMP(hash, signer->subjectNameHash,
            SIGNER_DIGEST_SIZE) == 0;
    #endif
        if (same && cm_signer_key_is(signer, keyHash) &&
                cm_chain_ca_same_subject(signer, cert)) {
            signer->type = WOLFSSL_USER_CA;
            ret = WOLFSSL_SUCCESS;
            break;
        }
        signer = signer->next;
    }
    wc_UnLockMutex(&cm->caLock);
    return ret;
}
#endif /* WOLFSSL_CHAIN_CA_DATES */

/* Copy the signer's certificate while the CA lock is held.
 * Issuer lookup calls this with date checking compiled out. */
int wolfssl_local_CopySignerDer(WOLFSSL_CERT_MANAGER* cm, const Signer* signer,
    byte** der, word32* derSz)
{
#ifdef WOLFSSL_SIGNER_DER_CERT
    int ret = 0;

    if (der == NULL || derSz == NULL)
        return BAD_FUNC_ARG;
    *der = NULL;
    *derSz = 0;
    if (cm == NULL || signer == NULL)
        return BAD_FUNC_ARG;
    if (wc_LockMutex(&cm->caLock) != 0)
        return BAD_MUTEX_E;
    if (signer->derCert != NULL && signer->derCert->buffer != NULL &&
            signer->derCert->length > 0) {
        *derSz = signer->derCert->length;
        *der = (byte*)XMALLOC(*derSz, cm->heap, DYNAMIC_TYPE_TMP_BUFFER);
        if (*der == NULL)
            ret = MEMORY_E;
        else
            XMEMCPY(*der, signer->derCert->buffer, *derSz);
    }
    wc_UnLockMutex(&cm->caLock);
    return ret;
#else
    (void)cm;
    (void)signer;
    if (der == NULL || derSz == NULL)
        return BAD_FUNC_ARG;
    *der = NULL;
    *derSz = 0;
    return 0;
#endif
}

#ifdef WOLFSSL_TRUST_PEER_CERT
/* use the first 32 bits of the digest as the table row */
static WC_INLINE word32 TrustedPeerHashSigner(const byte* hash)
{
    return MakeWordFromHash(hash) % TP_TABLE_SIZE;
}

/* does trusted peer already exist in the table */
int AlreadyTrustedPeer(WOLFSSL_CERT_MANAGER* cm, DecodedCert* cert)
{
    TrustedPeerCert* tp;
    int     ret = 0;
    byte    certHash[KEYID_SIZE];
    word32  row;

    if (cert->source == NULL || cert->maxIdx == 0 ||
            CalcHashId(cert->source, cert->maxIdx, certHash) != 0)
        return ret;
    row = TrustedPeerHashSigner(certHash);

    if (wc_LockMutex(&cm->tpLock) != 0)
        return  ret;
    tp = cm->tpTable[row];
    while (tp) {
        if (XMEMCMP(tp->certHash, certHash, KEYID_SIZE) == 0)
            ret = 1;
        if (ret == 1)
            break;
        tp = tp->next;
    }
    wc_UnLockMutex(&cm->tpLock);

    return ret;
}

/* return Trusted Peer if found, otherwise NULL
    type is what to match on
 */
TrustedPeerCert* GetTrustedPeer(WOLFSSL_CERT_MANAGER* cm, DecodedCert* cert)
{
    TrustedPeerCert* ret = NULL;
    TrustedPeerCert* tp  = NULL;
    byte    certHash[KEYID_SIZE];
    word32  row;

    if (cm == NULL || cert == NULL)
        return NULL;

    /* whole-certificate identity test: index the table by the hash of the
     * presented certificate's exact bytes and compare the full digest */
    if (cert->source == NULL || cert->maxIdx == 0 ||
            CalcHashId(cert->source, cert->maxIdx, certHash) != 0)
        return NULL;

    row = TrustedPeerHashSigner(certHash);

    if (wc_LockMutex(&cm->tpLock) != 0)
        return ret;

    tp = cm->tpTable[row];
    while (tp) {
        if (XMEMCMP(tp->certHash, certHash, KEYID_SIZE) == 0)
            ret = tp;
        if (ret != NULL)
            break;
        tp = tp->next;
    }
    wc_UnLockMutex(&cm->tpLock);

    return ret;
}
#endif /* WOLFSSL_TRUST_PEER_CERT */

/* As GetCA() but never returns a CA system trust limits for any of the
 * WOLFSSL_CA_* bits in side. */
static Signer* GetCAEx(WOLFSSL_CERT_MANAGER* cm, byte* hash, byte side)
{
    Signer* ret = NULL;
    Signer* signers;
    word32  row = 0;

    if (cm == NULL || hash == NULL)
        return NULL;

    row = HashSigner(hash);

    if (wc_LockMutex(&cm->caLock) != 0)
        return ret;

    signers = cm->caTable[row];
    while (signers) {
        byte* subjectHash;
        #ifndef NO_SKID
            subjectHash = signers->subjectKeyIdHash;
        #else
            subjectHash = signers->subjectNameHash;
        #endif
        if ((XMEMCMP(hash, subjectHash, SIGNER_DIGEST_SIZE) == 0) &&
                ((SIGNER_NO_SIDES(signers) & side) == 0)) {
            ret = signers;
            break;
        }
        signers = signers->next;
    }
    wc_UnLockMutex(&cm->caLock);

    return ret;
}

/* return CA if found, otherwise NULL */
Signer* GetCA(WOLFSSL_CERT_MANAGER* cm, byte* hash)
{
    return GetCAEx(cm, hash, 0);
}

#ifdef WOLFSSL_SYS_CA_CERTS
/* As GetCA() but passes over a CA that the side asking may not use. */
Signer* GetCASide(WOLFSSL_CERT_MANAGER* cm, byte* hash, byte side)
{
    return GetCAEx(cm, hash, side);
}
#endif

#if defined(HAVE_OCSP)
Signer* GetCAByKeyHash(WOLFSSL_CERT_MANAGER* cm, const byte* keyHash)
{
    Signer* ret = NULL;
    Signer* signers;
    int row;

    if (cm == NULL || keyHash == NULL)
        return NULL;

    /* try lookup using keyHash as subjKeyID first */
    ret = GetCA(cm, (byte*)keyHash);
    if (ret != NULL && XMEMCMP(ret->subjectKeyHash, keyHash, KEYID_SIZE) == 0) {
        return ret;
    }

    /* if we can't find the cert, we have to scan the full table */
    if (wc_LockMutex(&cm->caLock) != 0)
        return NULL;

    /* Unfortunately we need to look through the entire table */
    for (row = 0; row < CA_TABLE_SIZE && ret == NULL; row++) {
        for (signers = cm->caTable[row]; signers != NULL;
                signers = signers->next) {
            if (XMEMCMP(signers->subjectKeyHash, keyHash, KEYID_SIZE) == 0) {
                ret = signers;
                break;
            }
        }
    }

    wc_UnLockMutex(&cm->caLock);
    return ret;
}
#endif
#ifdef WOLFSSL_AKID_NAME
Signer* GetCAByAKID(WOLFSSL_CERT_MANAGER* cm, const byte* issuer,
        word32 issuerSz, const byte* serial, word32 serialSz)
{
    Signer* ret = NULL;
    Signer* signers;
    byte nameHash[SIGNER_DIGEST_SIZE];
    byte serialHash[SIGNER_DIGEST_SIZE];
    word32 row;

    if (cm == NULL || issuer == NULL || issuerSz == 0 ||
            serial == NULL || serialSz == 0)
        return NULL;

    if (CalcHashId(issuer, issuerSz, nameHash) != 0 ||
            CalcHashId(serial, serialSz, serialHash) != 0)
        return NULL;

    if (wc_LockMutex(&cm->caLock) != 0)
        return ret;

    /* Unfortunately we need to look through the entire table */
    for (row = 0; row < CA_TABLE_SIZE && ret == NULL; row++) {
        for (signers = cm->caTable[row]; signers != NULL;
                signers = signers->next) {
            if (XMEMCMP(signers->issuerNameHash, nameHash, SIGNER_DIGEST_SIZE)
                    == 0 && XMEMCMP(signers->serialHash, serialHash,
                                    SIGNER_DIGEST_SIZE) == 0) {
                ret = signers;
                break;
            }
        }
    }

    wc_UnLockMutex(&cm->caLock);

    return ret;
}
#endif

#ifndef NO_SKID
/* return CA if found, otherwise NULL. Walk through hash table. */
Signer* GetCAByName(WOLFSSL_CERT_MANAGER* cm, byte* hash)
{
    return GetCAByNameSkip(cm, hash, NULL);
}

/* As GetCAByName() but never returns skip, nor a CA system trust limits for
 * any of the WOLFSSL_CA_* bits in side. */
static Signer* GetCAByNameEx(WOLFSSL_CERT_MANAGER* cm, byte* hash,
    const Signer* skip, byte side)
{
    Signer* ret = NULL;
    Signer* signers;
    word32  row;

    if (cm == NULL)
        return NULL;

    if (wc_LockMutex(&cm->caLock) != 0)
        return ret;

    for (row = 0; row < CA_TABLE_SIZE && ret == NULL; row++) {
        signers = cm->caTable[row];
        while (signers && ret == NULL) {
            if (signers != skip && XMEMCMP(hash, signers->subjectNameHash,
                        SIGNER_DIGEST_SIZE) == 0 &&
                    (SIGNER_NO_SIDES(signers) & side) == 0) {
                ret = signers;
            }
            signers = signers->next;
        }
    }
    wc_UnLockMutex(&cm->caLock);

    return ret;
}

/* As GetCAByName() but never returns skip. */
Signer* GetCAByNameSkip(WOLFSSL_CERT_MANAGER* cm, byte* hash,
    const Signer* skip)
{
    return GetCAByNameEx(cm, hash, skip, 0);
}

#ifdef WOLFSSL_SYS_CA_CERTS
/* As GetCAByNameSkip() but passes over a CA that the side asking may not
 * use. */
Signer* GetCAByNameSide(WOLFSSL_CERT_MANAGER* cm, byte* hash,
    const Signer* skip, byte side)
{
    return GetCAByNameEx(cm, hash, skip, side);
}
#endif
#endif

#ifdef WOLFSSL_TRUST_PEER_CERT
/* add a trusted peer cert to linked list */
int AddTrustedPeer(WOLFSSL_CERT_MANAGER* cm, DerBuffer** pDer, int verify)
{
    int ret = 0;
    int row = 0;
    TrustedPeerCert* peerCert;
    DecodedCert* cert;
    DerBuffer*   der = *pDer;

    WOLFSSL_MSG("Adding a Trusted Peer Cert");

    cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), cm->heap,
                                 DYNAMIC_TYPE_DCERT);
    if (cert == NULL) {
        FreeDer(&der);
        return MEMORY_E;
    }

    InitDecodedCert(cert, der->buffer, der->length, cm->heap);
    if ((ret = ParseCert(cert, TRUSTED_PEER_TYPE, verify, cm)) != 0) {
        FreeDecodedCert(cert);
        XFREE(cert, cm->heap, DYNAMIC_TYPE_DCERT);
        FreeDer(&der);
        return ret;
    }
    WOLFSSL_MSG("\tParsed new trusted peer cert");

    peerCert = (TrustedPeerCert*)XMALLOC(sizeof(TrustedPeerCert), cm->heap,
                                                             DYNAMIC_TYPE_CERT);
    if (peerCert == NULL) {
        FreeDecodedCert(cert);
        XFREE(cert, cm->heap, DYNAMIC_TYPE_DCERT);
        FreeDer(&der);
        return MEMORY_E;
    }
    XMEMSET(peerCert, 0, sizeof(TrustedPeerCert));

    /* hash of the whole certificate DER: table index and identity test */
    ret = CalcHashId(der->buffer, der->length, peerCert->certHash);
    if (ret != 0) {
        FreeDecodedCert(cert);
        XFREE(cert, cm->heap, DYNAMIC_TYPE_DCERT);
        FreeTrustedPeer(peerCert, cm->heap);
        FreeDer(&der);
        return ret;
    }

    if (AlreadyTrustedPeer(cm, cert)) {
        WOLFSSL_MSG("\tAlready have this CA, not adding again");
        FreeTrustedPeer(peerCert, cm->heap);
        (void)ret;
    }
    else {
        peerCert->next = NULL;
        row = (int)TrustedPeerHashSigner(peerCert->certHash);

        if (wc_LockMutex(&cm->tpLock) == 0) {
            peerCert->next = cm->tpTable[row];
            cm->tpTable[row] = peerCert;   /* takes ownership */
            wc_UnLockMutex(&cm->tpLock);
        }
        else {
            WOLFSSL_MSG("\tTrusted Peer Cert Mutex Lock failed");
            FreeDecodedCert(cert);
            XFREE(cert, cm->heap, DYNAMIC_TYPE_DCERT);
            FreeTrustedPeer(peerCert, cm->heap);
            FreeDer(&der);
            return BAD_MUTEX_E;
        }
    }

    WOLFSSL_MSG("\tFreeing parsed trusted peer cert");
    FreeDecodedCert(cert);
    XFREE(cert, cm->heap, DYNAMIC_TYPE_DCERT);
    WOLFSSL_MSG("\tFreeing der trusted peer cert");
    FreeDer(&der);
    WOLFSSL_MSG("\t\tOK Freeing der trusted peer cert");
    WOLFSSL_LEAVE("AddTrustedPeer", ret);

    return WOLFSSL_SUCCESS;
}
#endif /* WOLFSSL_TRUST_PEER_CERT */

int AddSigner(WOLFSSL_CERT_MANAGER* cm, Signer *s)
{
    byte*   subjectHash;
    Signer* signers;
    word32  row;

    if (cm == NULL || s == NULL)
        return BAD_FUNC_ARG;

#ifndef NO_SKID
    subjectHash = s->subjectKeyIdHash;
#else
    subjectHash = s->subjectNameHash;
#endif

    if (AlreadySigner(cm, subjectHash)) {
        wc_local_FreeSigner(s, cm->heap);
        return 0;
    }

    row = HashSigner(subjectHash);

    if (wc_LockMutex(&cm->caLock) != 0)
        return BAD_MUTEX_E;

    signers = cm->caTable[row];
    s->next = signers;
    cm->caTable[row] = s;

    wc_UnLockMutex(&cm->caLock);
    return 0;
}

/* owns der, internal now uses too */
/* type flag ids from user or from chain received during verify
   don't allow chain ones to be added w/o isCA extension */
int AddCA(WOLFSSL_CERT_MANAGER* cm, DerBuffer** pDer, int type, int verify)
{
    return wolfSSL_local_AddCA_ex(cm, pDer, type, verify, 0);
}

#ifdef WOLFSSL_SYS_CA_CERTS
/* Find the signer of the same name and key as a CA certificate.
 *
 * Assumes we have locked CA table.
 *
 * @param [in] cm    Certificate manager.
 * @param [in] cert  Decoded certificate of the CA.
 * @return  Signer, or NULL when the CA is not in the table.
 */
static Signer* cm_find_same_ca(WOLFSSL_CERT_MANAGER* cm,
    const DecodedCert* cert)
{
    Signer* s;
    const byte* hash;

#ifndef NO_SKID
    hash = cert->extSubjKeyId;
#else
    hash = cert->subjectHash;
#endif
    for (s = cm->caTable[HashSigner(hash)]; s != NULL; s = s->next) {
        if ((XMEMCMP(s->subjectNameHash, cert->subjectHash,
                SIGNER_DIGEST_SIZE) == 0) && (s->publicKey != NULL) &&
                (s->pubKeySize == cert->pubKeySize) &&
                (XMEMCMP(s->publicKey, cert->publicKey,
                cert->pubKeySize) == 0)) {
            break;
        }
    }

    return s;
}

/* Get the sides that may not anchor to an existing CA.
 *
 * @param [in] cm    Certificate manager.
 * @param [in] cert  Decoded certificate of the CA.
 * @return  Sides as WOLFSSL_CA_*_SIDE bits. 0 for none or no such CA.
 */
byte wolfSSL_local_CertManagerCaNoSides(WOLFSSL_CERT_MANAGER* cm,
    const DecodedCert* cert)
{
    byte ret = 0;
    Signer* s;

    if ((cm != NULL) && (cert != NULL) && (cert->publicKey != NULL) &&
            (wc_LockMutex(&cm->caLock) == 0)) {
        s = cm_find_same_ca(cm, cert);
        ret = SIGNER_NO_SIDES(s);
        wc_UnLockMutex(&cm->caLock);
    }

    return ret;
}

/* Keep only the sides both an existing CA and a new trust of it deny.
 *
 * @param [in] cm       Certificate manager.
 * @param [in] cert     Decoded certificate of the CA.
 * @param [in] noSides  Sides the new trust denies, as WOLFSSL_CA_*_SIDE bits.
 */
void wolfSSL_local_CertManagerLiftCaSides(WOLFSSL_CERT_MANAGER* cm,
    const DecodedCert* cert, byte noSides)
{
    Signer* s;

    if ((cm != NULL) && (cert != NULL) && (cert->publicKey != NULL) &&
            (wc_LockMutex(&cm->caLock) == 0)) {
        s = cm_find_same_ca(cm, cert);
        if (s != NULL) {
            WOLFSSL_ATOMIC_STORE(s->sysCaNoSides,
                (unsigned int)(SIGNER_NO_SIDES(s) & noSides));
        }
        wc_UnLockMutex(&cm->caLock);
    }
}
#endif

/* Add a CA that connections of some sides may not use as a trust anchor.
 *
 * @param [in] cm       Certificate manager.
 * @param [in] pDer     DER encoding of the CA certificate. Freed.
 * @param [in] type     Type of CA: WOLFSSL_USER_CA, WOLFSSL_CHAIN_CA, ...
 * @param [in] verify   Whether to verify the certificate.
 * @param [in] noSides  Sides, as WOLFSSL_CA_*_SIDE bits, that may not use it.
 * @return  WOLFSSL_SUCCESS on success.
 * @return  Negative on failure.
 */
int wolfSSL_local_AddCA_ex(WOLFSSL_CERT_MANAGER* cm, DerBuffer** pDer,
    int type, int verify, byte noSides)
{
    int         ret = 0;
    Signer*     signer = NULL;
    word32      row = 0;
    byte*       subjectHash = NULL;
    WC_DECLARE_VAR(cert, DecodedCert, 1, 0);
    DerBuffer*   der = *pDer;

    WOLFSSL_MSG_CERT_LOG("Adding a CA");

    if (cm == NULL) {
        FreeDer(pDer);
        return BAD_FUNC_ARG;
    }

    #ifdef WOLFSSL_SMALL_STACK
    cert = (DecodedCert*)XMALLOC(sizeof(DecodedCert), NULL, DYNAMIC_TYPE_DCERT);
    if (cert == NULL) {
        FreeDer(pDer);
        return MEMORY_E;
    }
    #endif

    InitDecodedCert(cert, der->buffer, der->length, cm->heap);
#if defined(OPENSSL_EXTRA) || defined(OPENSSL_EXTRA_X509_SMALL)
    /* A signer doesn't keep the X509_NAMEs, don't build them. */
    cert->noX509Name = 1;
#endif

    WOLFSSL_MSG_CERT("\tParsing new CA");
    ret = ParseCert(cert, CA_TYPE, verify, cm);
#ifdef WOLFSSL_DUAL_ALG_CERTS
    if (ret == 0) {
        ret = wc_local_CheckAltExtSet(cert);
    }
#endif

    WOLFSSL_MSG("\tParsed new CA");
#ifdef WOLFSSL_DEBUG_CERTS
    {
        const char*  err_msg;
        if (ret == 0) {
            WOLFSSL_MSG_CERT_EX(WOLFSSL_MSG_CERT_INDENT "issuer:  '%s'",
                cert->issuer);
            WOLFSSL_MSG_CERT_EX(WOLFSSL_MSG_CERT_INDENT "subject: '%s'",
                cert->subject);
        }
        else {
            WOLFSSL_MSG_CERT(
                WOLFSSL_MSG_CERT_INDENT "Failed during parse of new CA");
            err_msg = wc_GetErrorString(ret);
            WOLFSSL_MSG_CERT_EX(WOLFSSL_MSG_CERT_INDENT "error ret: %d; %s",
                ret, err_msg);
        }
    }
#endif /* WOLFSSL_DEBUG_CERTS */

#ifndef NO_SKID
    subjectHash = cert->extSubjKeyId;
#else
    subjectHash = cert->subjectHash;
#endif

    /* check CA key size */
    if (verify && (ret == 0 )) {
        switch (cert->keyOID) {
        #ifndef NO_RSA
            #ifdef WC_RSA_PSS
            case RSAPSSk:
            #endif
            case RSAk:
                if (cm->minRsaKeySz < 0 ||
                                   cert->pubKeySize < (word16)cm->minRsaKeySz) {
                    ret = RSA_KEY_SIZE_E;
                    WOLFSSL_MSG_CERT_LOG("\tCA RSA key size error");
                    WOLFSSL_MSG_CERT_EX("\tCA RSA pubKeySize = %d; "
                                                "minRsaKeySz = %d",
                                   cert->pubKeySize, cm->minRsaKeySz);
                }
                break;
        #endif /* !NO_RSA */
            #ifdef HAVE_ECC
            case ECDSAk:
                if (cm->minEccKeySz < 0 ||
                                   cert->pubKeySize < (word16)cm->minEccKeySz) {
                    ret = ECC_KEY_SIZE_E;
                    WOLFSSL_MSG_CERT_LOG("\tCA ECC key size error");
                    WOLFSSL_MSG_CERT_EX("\tCA ECC pubKeySize = %d; "
                                                 "minEccKeySz = %d",
                                   cert->pubKeySize, cm->minEccKeySz);
                }
                break;
            #endif /* HAVE_ECC */
            #ifdef HAVE_ED25519
            case ED25519k:
                if (cm->minEccKeySz < 0 ||
                                   ED25519_KEY_SIZE < (word16)cm->minEccKeySz) {
                    ret = ECC_KEY_SIZE_E;
                    WOLFSSL_MSG("\tCA ECC key size error");
                }
                break;
            #endif /* HAVE_ED25519 */
            #ifdef HAVE_ED448
            case ED448k:
                if (cm->minEccKeySz < 0 ||
                                     ED448_KEY_SIZE < (word16)cm->minEccKeySz) {
                    ret = ECC_KEY_SIZE_E;
                    WOLFSSL_MSG("\tCA ECC key size error");
                }
                break;
            #endif /* HAVE_ED448 */
            #if defined(HAVE_FALCON)
            case FALCON_LEVEL1k:
                if (cm->minFalconKeySz < 0 ||
                          FALCON_LEVEL1_KEY_SIZE < (word16)cm->minFalconKeySz) {
                    ret = FALCON_KEY_SIZE_E;
                    WOLFSSL_MSG("\tCA Falcon level 1 key size error");
                }
                break;
            case FALCON_LEVEL5k:
                if (cm->minFalconKeySz < 0 ||
                          FALCON_LEVEL5_KEY_SIZE < (word16)cm->minFalconKeySz) {
                    ret = FALCON_KEY_SIZE_E;
                    WOLFSSL_MSG("\tCA Falcon level 5 key size error");
                }
                break;
            #endif /* HAVE_FALCON */
            #if defined(WOLFSSL_HAVE_MLDSA)
            #ifdef WOLFSSL_MLDSA_FIPS204_DRAFT
            case DILITHIUM_LEVEL2k:
                if (cm->minMlDsaKeySz < 0 ||
                    WC_MLDSA_44_KEY_SIZE < (word16)cm->minMlDsaKeySz) {
                    ret = MLDSA_KEY_SIZE_E;
                    WOLFSSL_MSG("\tCA ML-DSA level 2 key size error");
                }
                break;
            case DILITHIUM_LEVEL3k:
                if (cm->minMlDsaKeySz < 0 ||
                    WC_MLDSA_65_KEY_SIZE < (word16)cm->minMlDsaKeySz) {
                    ret = MLDSA_KEY_SIZE_E;
                    WOLFSSL_MSG("\tCA ML-DSA level 3 key size error");
                }
                break;
            case DILITHIUM_LEVEL5k:
                if (cm->minMlDsaKeySz < 0 ||
                    WC_MLDSA_87_KEY_SIZE < (word16)cm->minMlDsaKeySz) {
                    ret = MLDSA_KEY_SIZE_E;
                    WOLFSSL_MSG("\tCA ML-DSA level 5 key size error");
                }
                break;
            #endif /* WOLFSSL_MLDSA_FIPS204_DRAFT */
            case ML_DSA_44k:
                if (cm->minMlDsaKeySz < 0 ||
                    WC_MLDSA_44_KEY_SIZE < (word16)cm->minMlDsaKeySz) {
                    ret = MLDSA_KEY_SIZE_E;
                    WOLFSSL_MSG("\tCA ML-DSA level 2 key size error");
                }
                break;
            case ML_DSA_65k:
                if (cm->minMlDsaKeySz < 0 ||
                    WC_MLDSA_65_KEY_SIZE < (word16)cm->minMlDsaKeySz) {
                    ret = MLDSA_KEY_SIZE_E;
                    WOLFSSL_MSG("\tCA ML-DSA level 3 key size error");
                }
                break;
            case ML_DSA_87k:
                if (cm->minMlDsaKeySz < 0 ||
                    WC_MLDSA_87_KEY_SIZE < (word16)cm->minMlDsaKeySz) {
                    ret = MLDSA_KEY_SIZE_E;
                    WOLFSSL_MSG("\tCA ML-DSA level 5 key size error");
                }
                break;
            #endif /* WOLFSSL_HAVE_MLDSA */

            default:
                WOLFSSL_MSG("\tNo key size check done on CA");
                break; /* no size check if key type is not in switch */
        }
    }

    if (ret == 0 && cert->isCA == 0 && type != WOLFSSL_USER_CA &&
        type != WOLFSSL_TEMP_CA) {
        WOLFSSL_MSG("\tCan't add as CA if not actually one");
        ret = NOT_CA_ERROR;
    }
    /* ALLOW_INVALID_CERTSIGN is a deliberate, RFC-non-conformant opt-out.
     * A CA the application loads (WOLFSSL_USER_CA) is not checked, on
     * purpose, intermediates included. */
#ifndef ALLOW_INVALID_CERTSIGN
    else if (ret == 0 && cert->isCA == 1 && type != WOLFSSL_USER_CA &&
        !cert->selfSigned && cert->extKeyUsageSet &&
        (cert->extKeyUsage & KEYUSE_KEY_CERT_SIGN) == 0) {
        WOLFSSL_MSG("\tDoesn't have key usage certificate signing");
        ret = NOT_CA_ERROR;
    }
#endif
    else if (ret == 0 && AlreadySigner(cm, subjectHash)) {
#ifdef WOLFSSL_CHAIN_CA_DATES
        int promoted = WOLFSSL_SUCCESS;

        /* A trust-anchor load replaces a cached CA only when the public
         * key and the subject are the same. A different certificate is
         * added, and the cached one keeps its type. */
        if (type == WOLFSSL_USER_CA)
            promoted = cm_promote_matching_user_ca(cm, subjectHash, cert);
        if (promoted == WOLFSSL_SUCCESS) {
            WOLFSSL_MSG("\tAlready have this CA, not adding again");
        }
        else if (promoted == 0) {
            signer = wc_local_MakeSigner(cm->heap);
            if (signer == NULL)
                ret = MEMORY_ERROR;
        }
        else
            ret = promoted;
#else
        WOLFSSL_MSG("\tAlready have this CA, not adding again");
#endif
    #ifdef WOLFSSL_SYS_CA_CERTS
        /* Trusting it again lifts the sides a load before denied. For a chain
         * CA the caller decides, as its stapled status may still be unknown.
         * A different certificate is added below, so the cached signer is
         * left unchanged. */
        if (ret == 0 && signer == NULL && type == WOLFSSL_USER_CA) {
            wolfSSL_local_CertManagerLiftCaSides(cm, cert, noSides);
        }
    #endif
    }
    else if (ret == 0) {
        /* take over signer parts */
        signer = wc_local_MakeSigner(cm->heap);
        if (!signer)
            ret = MEMORY_ERROR;
    }
    if (ret == 0 && signer != NULL) {
        ret = wc_local_FillSigner(signer, cert, type, der);
    #ifdef WOLFSSL_SYS_CA_CERTS
        WOLFSSL_ATOMIC_STORE(signer->sysCaNoSides,
            (unsigned int)(noSides & WOLFSSL_CA_ALL_SIDES));
    #else
        (void)noSides;
    #endif

        if (ret == 0){
        #ifndef NO_SKID
            row = HashSigner(signer->subjectKeyIdHash);
        #else
            row = HashSigner(signer->subjectNameHash);
        #endif
        }

    #if defined(WOLFSSL_RENESAS_TSIP_TLS) || defined(WOLFSSL_RENESAS_FSPSM_TLS)
        /* Verify CA by TSIP so that generated tsip key is going to          */
        /* be able to be used for peer's cert verification                   */
        /* TSIP is only able to handle USER CA, and only one CA.             */
        /* Therefore, it doesn't need to call TSIP again if there is already */
        /* verified CA.                                                      */
        if ( ret == 0 && signer != NULL ) {
            signer->cm_idx = row;
            if (type == WOLFSSL_USER_CA) {
                if ((ret = wc_Renesas_cmn_RootCertVerify(cert->source,
                        cert->maxIdx,
                        cert->sigCtx.CertAtt.pubkey_n_start,
                        cert->sigCtx.CertAtt.pubkey_n_len - 1,
                        cert->sigCtx.CertAtt.pubkey_e_start,
                        cert->sigCtx.CertAtt.pubkey_e_len - 1,
                     row/* cm index */))
                    < 0)
                    WOLFSSL_MSG("Renesas_RootCertVerify() failed");
                else
                    WOLFSSL_MSG("Renesas_RootCertVerify() succeed or skipped");
            }
        }
    #endif /* TSIP or SCE */

        if (ret == 0 && wc_LockMutex(&cm->caLock) == 0) {
            signer->next = cm->caTable[row];
            cm->caTable[row] = signer;   /* takes ownership */
            wc_UnLockMutex(&cm->caLock);
            if (cm->caCacheCallback)
                cm->caCacheCallback(der->buffer, (int)der->length, type);
        }
        else {
            WOLFSSL_MSG("\tCA Mutex Lock failed");
            ret = BAD_MUTEX_E;
        }
    }

    WOLFSSL_MSG("\tFreeing Parsed CA");
    FreeDecodedCert(cert);
    if (ret != 0 && signer != NULL)
        wc_local_FreeSigner(signer, cm->heap);
    WC_FREE_VAR_EX(cert, NULL, DYNAMIC_TYPE_DCERT);
    WOLFSSL_MSG("\tFreeing der CA");
    FreeDer(pDer);
    WOLFSSL_MSG("\t\tOK Freeing der CA");

    WOLFSSL_LEAVE("wolfSSL_local_AddCA_ex", ret);

    return ret == 0 ? WOLFSSL_SUCCESS : ret;
}

/* Removes the CA with the passed in subject hash from the
   cert manager's CA cert store. */
int RemoveCA(WOLFSSL_CERT_MANAGER* cm, byte* hash, int type)
{
    Signer* current;
    Signer** prev;
    int     ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    word32  row;

    WOLFSSL_MSG("Removing a CA");

    if (cm == NULL || hash == NULL) {
        return BAD_FUNC_ARG;
    }

    row = HashSigner(hash);

    if (wc_LockMutex(&cm->caLock) != 0) {
        return BAD_MUTEX_E;
    }
    current = cm->caTable[row];
    prev = &cm->caTable[row];
    while (current) {
        byte* subjectHash;

    #ifndef NO_SKID
        subjectHash = current->subjectKeyIdHash;
    #else
        subjectHash = current->subjectNameHash;
    #endif

        if ((current->type == type) &&
            (XMEMCMP(hash, subjectHash, SIGNER_DIGEST_SIZE) == 0)) {
            *prev = current->next;
            wc_local_FreeSigner(current, cm->heap);
            ret = WOLFSSL_SUCCESS;
            break;
        }
        prev = &current->next;
        current = current->next;
    }
    wc_UnLockMutex(&cm->caLock);

    WOLFSSL_LEAVE("RemoveCA", ret);

    return ret;
}

/* Sets the CA with the passed in subject hash
   to the provided type. */
int SetCAType(WOLFSSL_CERT_MANAGER* cm, byte* hash, int type)
{
    Signer* current;
    int     ret = WC_NO_ERR_TRACE(WOLFSSL_FAILURE);
    word32  row;

    WOLFSSL_MSG_EX("Setting CA to type %d", type);

    if (cm == NULL || hash == NULL ||
        type < WOLFSSL_USER_CA || type > WOLFSSL_USER_INTER) {
        return ret;
    }

    row = HashSigner(hash);

    if (wc_LockMutex(&cm->caLock) != 0) {
        return ret;
    }
    current = cm->caTable[row];
    while (current) {
        byte* subjectHash;

    #ifndef NO_SKID
        subjectHash = current->subjectKeyIdHash;
    #else
        subjectHash = current->subjectNameHash;
    #endif

        if (XMEMCMP(hash, subjectHash, SIGNER_DIGEST_SIZE) == 0) {
            current->type = (byte)type;
            ret = WOLFSSL_SUCCESS;
            break;
        }
        current = current->next;
    }
    wc_UnLockMutex(&cm->caLock);

    WOLFSSL_LEAVE("SetCAType", ret);

    return ret;
}

#endif /* NO_CERTS */

#endif /* !WOLFSSL_SSL_CERTMAN_INCLUDED */
